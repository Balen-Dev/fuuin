//! Firecracker under its jailer, configured over the API unix socket.
//!
//! The HTTP client is a minimal hand-rolled HTTP/1.1 over `UnixStream`: one
//! connection per request, `PUT` with a JSON body, status line parsed.

use super::evidence::memory::checkpoint::SnapshotApi;
use super::net::GuestNet;
use super::session::run_quiet;
use serde::Serialize;
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{PermissionsExt, chown};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

/// Boot line from the guest's init contract (guest/PINNED.md).
pub const BOOT_LINE: &str =
    "console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/sbin/init";

/// Unprivileged uid/gid Firecracker runs as. Sits in the gap Ubuntu leaves
/// between regular users (<= 60000) and systemd dynamic users (>= 61184).
pub const JAIL_UID: u32 = 60_500;
pub const JAIL_GID: u32 = 60_500;

/// Socket path inside the chroot.
const API_SOCK: &str = "/run/firecracker.socket";
/// File names inside the chroot. The guest never sees them; kept neutral.
const KERNEL_NAME: &str = "vmlinux";
const ROOTFS_NAME: &str = "rootfs.ext4";
const DATA_NAME: &str = "data.ext4";
const SCRATCH_NAME: &str = "scratch.ext4";
/// Firecracker's own log, inside the chroot, so stdout carries only the
/// guest serial console.
const LOG_NAME: &str = "firecracker.log";

#[derive(Debug, Serialize, PartialEq)]
pub struct MachineConfig {
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub smt: bool,
    pub track_dirty_pages: bool,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct BootSource {
    pub kernel_image_path: String,
    pub boot_args: String,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Drive {
    pub drive_id: String,
    pub path_on_host: String,
    pub is_root_device: bool,
    pub is_read_only: bool,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct NetworkInterface {
    pub iface_id: String,
    pub guest_mac: String,
    pub host_dev_name: String,
}

/// The guest NIC: a host tap and the MAC the guest sees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetIface {
    pub tap: String,
    pub mac: String,
}

/// A virtio-vsock device. Firecracker connects a guest connection to host
/// port `P` to the Unix socket `<uds_path>_P` (chroot-relative).
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct VsockSpec {
    pub guest_cid: u32,
    pub uds_path: String,
}

#[derive(Debug, Serialize, PartialEq)]
pub struct Action {
    pub action_type: String,
}

/// Everything needed to boot one guest. Paths are on the host; they are
/// hard-linked into the chroot at launch.
#[derive(Debug, Clone)]
pub struct VmConfig {
    pub cpus: u32,
    pub mem_mib: u32,
    pub kernel: PathBuf,
    pub rootfs: PathBuf,
    pub sample_disk: Option<PathBuf>,
    /// A writable third drive (`/dev/vdc`, after the sample disk) the
    /// guest can write raw bytes to; used by `__kernel-symbols`.
    pub scratch_disk: Option<PathBuf>,
    pub boot_args: String,
    /// Firecracker records which guest pages change (needed for diff snapshots).
    pub track_dirty_pages: bool,
    /// The guest's `eth0`. The tap must exist before `InstanceStart`.
    pub net: Option<NetIface>,
    /// The guest helper's channel to the host.
    pub vsock: Option<VsockSpec>,
}

impl VmConfig {
    /// The API calls, in order, that configure this VM (before InstanceStart).
    /// Paths are chroot-relative.
    pub fn api_requests(&self) -> Vec<(String, String)> {
        let mut reqs = vec![
            (
                "/machine-config".to_string(),
                json(&MachineConfig {
                    vcpu_count: self.cpus,
                    mem_size_mib: self.mem_mib,
                    smt: false,
                    track_dirty_pages: self.track_dirty_pages,
                }),
            ),
            (
                "/boot-source".to_string(),
                json(&BootSource {
                    kernel_image_path: KERNEL_NAME.into(),
                    boot_args: self.boot_args.clone(),
                }),
            ),
            (
                "/drives/rootfs".to_string(),
                json(&Drive {
                    drive_id: "rootfs".into(),
                    path_on_host: ROOTFS_NAME.into(),
                    is_root_device: true,
                    is_read_only: false,
                }),
            ),
        ];
        if self.sample_disk.is_some() {
            reqs.push((
                "/drives/data".to_string(),
                json(&Drive {
                    drive_id: "data".into(),
                    path_on_host: DATA_NAME.into(),
                    is_root_device: false,
                    is_read_only: true,
                }),
            ));
        }
        if self.scratch_disk.is_some() {
            reqs.push((
                "/drives/scratch".to_string(),
                json(&Drive {
                    drive_id: "scratch".into(),
                    path_on_host: SCRATCH_NAME.into(),
                    is_root_device: false,
                    is_read_only: false,
                }),
            ));
        }
        if let Some(v) = &self.vsock {
            reqs.push(("/vsock".to_string(), json(v)));
        }
        if let Some(n) = &self.net {
            reqs.push((
                "/network-interfaces/eth0".to_string(),
                json(&NetworkInterface {
                    iface_id: "eth0".into(),
                    guest_mac: n.mac.clone(),
                    host_dev_name: n.tap.clone(),
                }),
            ));
        }
        reqs
    }
}

/// Kernel command line: the PINNED boot line plus `tz=`, `time=` and the
/// guest network parameters (`net.addr=`, `net.gw=`, `net.dns=`). `quiet`
/// keeps the kernel's informational messages off the console (and makes the
/// boot faster, since every console line goes through an emulated UART); it
/// is an ordinary setting on stock distribution kernels.
///
/// `audit=1` turns kernel audit on from boot, so every process, including
/// those started before the guest helper registers as the audit daemon, can
/// be traced. Until the helper registers (or after it is gone) the kernel
/// prints audit records to the console: `audit: type=…` at `KERN_NOTICE`,
/// lost-record and backlog warnings at `KERN_WARNING`, all rate-limited by
/// `printk_ratelimit`. With no rules loaded that is only the init record.
/// A quiet boot pins `loglevel=4` (what `quiet` already means on a stock
/// config), so the console shows `KERN_ERR` and worse only: no audit record
/// or warning, even in a flood, while a kernel panic (`KERN_EMERG`, and
/// oopses switch the console to verbose anyway) still reaches it.
pub(crate) fn boot_args(
    tz: Option<&str>,
    epoch_secs: u64,
    net: &GuestNet,
    quiet: bool,
    freeze_on_panic: bool,
) -> String {
    // `panic=0` keeps a panicked guest's memory in place instead of rebooting.
    let mut s = if freeze_on_panic {
        BOOT_LINE.replace("panic=1", "panic=0")
    } else {
        String::from(BOOT_LINE)
    };
    s.push_str(" audit=1");
    if quiet {
        s.push_str(" quiet loglevel=4");
    }
    if let Some(tz) = tz.filter(|t| valid_tz(t)) {
        s.push_str(" tz=");
        s.push_str(tz);
    }
    s.push_str(&format!(" time={epoch_secs}"));
    s.push_str(&format!(
        " net.addr={} net.gw={} net.dns={}",
        net.addr, net.gw, net.dns
    ));
    s
}

/// A timezone name safe to put on the command line (`Area/City`).
pub fn valid_tz(tz: &str) -> bool {
    !tz.is_empty()
        && tz.len() <= 64
        && !tz.starts_with('/')
        && !tz.contains("..")
        && tz
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'/' | b'_' | b'-' | b'+'))
}

/// Host timezone from `/etc/timezone` or the `/etc/localtime` symlink.
pub fn host_timezone() -> Option<String> {
    let from_file = fs::read_to_string("/etc/timezone")
        .ok()
        .map(|s| s.trim().to_string());
    let from_link = || {
        let t = fs::read_link("/etc/localtime").ok()?;
        let s = t.to_str()?;
        let i = s.find("zoneinfo/")?;
        Some(s[i + "zoneinfo/".len()..].to_string())
    };
    from_file
        .filter(|s| valid_tz(s))
        .or_else(|| from_link().filter(|s| valid_tz(s)))
}

/// Formats one `PUT` request.
pub fn format_put(path: &str, body: &str) -> String {
    format_request("PUT", path, body)
}

/// Formats one request with a JSON body.
pub fn format_request(method: &str, path: &str, body: &str) -> String {
    format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

/// Status code from an HTTP/1.x status line.
pub fn parse_status_line(line: &str) -> Option<u16> {
    let mut parts = line.split_whitespace();
    let proto = parts.next()?;
    if !proto.starts_with("HTTP/1.") {
        return None;
    }
    parts.next()?.parse().ok()
}

/// One `PUT` over the API socket; errors on a non-2xx status.
pub fn api_put(sock: &Path, path: &str, body: &str) -> io::Result<()> {
    api_request(sock, "PUT", path, body)
}

/// Socket timeout of an ordinary API request.
const API_TIMEOUT: Duration = Duration::from_secs(10);
/// Socket timeout of a diff snapshot: writing gigabytes of guest RAM can
/// take far longer than an ordinary request.
pub const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(120);

/// One request over the API socket; errors on a non-2xx status.
pub fn api_request(sock: &Path, method: &str, path: &str, body: &str) -> io::Result<()> {
    api_request_timeout(sock, method, path, body, API_TIMEOUT)
}

/// [`api_request`] with its own socket read/write timeout.
pub fn api_request_timeout(
    sock: &Path,
    method: &str,
    path: &str,
    body: &str,
    timeout: Duration,
) -> io::Result<()> {
    let mut stream = UnixStream::connect(sock)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.write_all(format_request(method, path, body).as_bytes())?;
    let mut reader = BufReader::new(stream);
    let mut status = String::new();
    reader.read_line(&mut status)?;
    let code = parse_status_line(&status)
        .ok_or_else(|| io::Error::other(format!("bad API response line {status:?}")))?;
    let mut content_len = 0usize;
    loop {
        let mut h = String::new();
        if reader.read_line(&mut h)? == 0 || h == "\r\n" || h == "\n" {
            break;
        }
        if let Some((k, v)) = h.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().unwrap_or(0);
        }
    }
    let mut resp = vec![0u8; content_len.min(64 * 1024)];
    reader.read_exact(&mut resp)?;
    if (200..300).contains(&code) {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "Firecracker API {method} {path} returned {code}: {}",
            String::from_utf8_lossy(&resp).trim()
        )))
    }
}

/// Where and as whom the jailer runs Firecracker.
#[derive(Debug, Clone)]
pub struct JailSpec {
    pub id: String,
    pub chroot_base: PathBuf,
    pub uid: u32,
    pub gid: u32,
    pub jailer_bin: PathBuf,
    pub firecracker_bin: PathBuf,
    /// cgroup v2 limits for the jailer to set, as `<file>=<value>`
    /// ([`cgroup_limits`]).
    pub cgroup: Vec<String>,
    /// The largest file, in bytes, Firecracker may write or extend
    /// (`RLIMIT_FSIZE`), or `None` for no limit. [`Firecracker::launch_jailed`]
    /// raises it to cover every disk image linked into the jail, so the
    /// guest's own writes never reach it.
    pub fsize: Option<u64>,
}

impl JailSpec {
    /// The jailer's arguments. `--new-pid-ns` puts Firecracker in its own
    /// PID namespace, so code that escapes it sees no other process (not
    /// even another session's Firecracker, which runs as the same uid) to
    /// signal or trace. The `--cgroup` limits cap what it can pin, and the
    /// `--resource-limit` ones how many files it may hold open
    /// ([`NO_FILE_LIMIT`]) and how large a file it may write
    /// ([`JailSpec::fsize`]).
    ///
    /// Not used yet: `--netns` (the tap stays in the host's network
    /// namespace; the uid 60500 firewall rule is what keeps an escaped
    /// VMM off the network) and a `cpu.max` limit.
    pub fn jailer_args(&self) -> Vec<std::ffi::OsString> {
        let mut a: Vec<std::ffi::OsString> = vec![
            "--id".into(),
            self.id.clone().into(),
            "--exec-file".into(),
            self.firecracker_bin.clone().into(),
            "--uid".into(),
            self.uid.to_string().into(),
            "--gid".into(),
            self.gid.to_string().into(),
            "--chroot-base-dir".into(),
            self.chroot_base.clone().into(),
            "--cgroup-version".into(),
            "2".into(),
            "--new-pid-ns".into(),
            "--resource-limit".into(),
            format!("no-file={NO_FILE_LIMIT}").into(),
        ];
        if let Some(bytes) = self.fsize {
            a.push("--resource-limit".into());
            a.push(format!("fsize={bytes}").into());
        }
        for c in &self.cgroup {
            a.push("--cgroup".into());
            a.push(c.into());
        }
        a.push("--".into());
        for s in [
            "--api-sock",
            API_SOCK,
            "--log-path",
            &format!("/{LOG_NAME}"),
            "--level",
            "Warning",
        ] {
            a.push(s.into());
        }
        a
    }

    /// The file the jailer writes Firecracker's pid to (with
    /// `--new-pid-ns`): `<exec file name>.pid` in the chroot.
    pub fn pid_file(&self) -> PathBuf {
        let name = self
            .firecracker_bin
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        self.chroot_root().join(format!("{name}.pid"))
    }
    /// `<chroot_base>/firecracker/<id>/root`, as the jailer lays it out.
    pub fn chroot_root(&self) -> PathBuf {
        self.chroot_base
            .join("firecracker")
            .join(&self.id)
            .join("root")
    }

    /// The API socket as seen from the host.
    pub fn api_socket(&self) -> PathBuf {
        self.chroot_root().join(API_SOCK.trim_start_matches('/'))
    }
}

/// Open files the jailed Firecracker may hold (`RLIMIT_NOFILE`). It needs a
/// few dozen (disk images, the tap, KVM and vCPU descriptors, eventfds,
/// the API and vsock sockets, snapshot files); the jailer's own default
/// is 2048.
pub const NO_FILE_LIMIT: u32 = 1024;

/// The `fsize` limit for a jail: `floor_bytes`, raised to the largest of
/// `file_lens` (the images Firecracker writes into), so no write the
/// guest makes to its own disks can ever exceed it. A write past the
/// limit kills Firecracker with `SIGXFSZ`.
pub fn fsize_limit(floor_bytes: u64, file_lens: impl IntoIterator<Item = u64>) -> u64 {
    file_lens.into_iter().fold(floor_bytes, u64::max)
}

/// Room for Firecracker itself (its threads, page tables, KVM's own
/// accounted memory, the binary copy in the chroot) on top of what it
/// holds for the guest.
pub const VMM_OVERHEAD_MIB: u64 = 256;
/// Tasks (threads) the jailed Firecracker may have beyond one per vCPU.
/// It needs a handful (main, API, vCPUs, the jailer before its exec);
/// the cap only stops a VMM escape from forking without bound.
pub const PIDS_SLACK: u32 = 32;

/// Which cgroup v2 controllers the jailer can use on this host. The
/// jailer refuses to start when asked for a controller or file that is
/// not there, so only what is present is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CgroupSupport {
    pub memory: bool,
    /// `memory.swap.max` exists (swap accounting is on).
    pub swap: bool,
    pub pids: bool,
}

impl CgroupSupport {
    /// From the cgroup v2 root's `cgroup.controllers` text and whether any
    /// child cgroup has a `memory.swap.max` file.
    pub fn from(controllers: &str, swap_file: bool) -> CgroupSupport {
        let has = |c: &str| controllers.split_whitespace().any(|w| w == c);
        CgroupSupport {
            memory: has("memory"),
            swap: has("memory") && swap_file,
            pids: has("pids"),
        }
    }

    /// Probes `/sys/fs/cgroup` (where the jailer's cgroup is removed from
    /// in [`Firecracker::stop`] too).
    pub fn probe() -> CgroupSupport {
        let root = Path::new("/sys/fs/cgroup");
        let controllers = fs::read_to_string(root.join("cgroup.controllers")).unwrap_or_default();
        let swap_file = fs::read_dir(root)
            .map(|rd| {
                rd.flatten()
                    .any(|e| e.path().join("memory.swap.max").is_file())
            })
            .unwrap_or(false);
        CgroupSupport::from(&controllers, swap_file)
    }
}

/// The jailer's `--cgroup` values: `memory.max` at `mem_max_mib`,
/// `memory.swap.max=0` and `pids.max` at `pids_max`, each only when the
/// host supports it. `memory.max` has to cover more than the guest's RAM:
/// tmpfs pages Firecracker writes (the guest's disk writes, the memory
/// check's snapshots) are charged to its cgroup, so the caller passes the
/// guest RAM plus the whole session budget plus [`VMM_OVERHEAD_MIB`]. No
/// swap keeps guest memory off the disk and makes the limit a hard one.
pub fn cgroup_limits(sup: CgroupSupport, mem_max_mib: u64, pids_max: u32) -> Vec<String> {
    let mut v = Vec::new();
    if sup.memory {
        v.push(format!("memory.max={}", mem_max_mib * 1024 * 1024));
    }
    if sup.swap {
        v.push("memory.swap.max=0".to_string());
    }
    if sup.pids {
        v.push(format!("pids.max={pids_max}"));
    }
    v
}

/// A note for each limit the host could not take.
pub fn cgroup_notes(sup: CgroupSupport) -> Vec<String> {
    let mut v = Vec::new();
    if !sup.memory {
        v.push(
            "Firecracker runs without a cgroup memory limit: the cgroup v2 memory controller \
             is not available on this host"
                .to_string(),
        );
    } else if !sup.swap {
        v.push(
            "Firecracker's memory may be swapped: this host's kernel has no cgroup swap \
             accounting"
                .to_string(),
        );
    }
    if !sup.pids {
        v.push(
            "Firecracker runs without a cgroup task limit: the cgroup v2 pids controller \
             is not available on this host"
                .to_string(),
        );
    }
    v
}

/// Who else `uid` or `gid` belongs to: users and groups NSS knows by
/// those ids (local files, LDAP, SSSD, whatever `nsswitch.conf` lists;
/// see [`nss_conflicts`]), and live processes that run with either id
/// and are not Fuuin's own Firecracker. A zombie (another session's
/// Firecracker that exited and is not reaped yet) can no longer act and
/// is left out. An account on the jail uid could signal Firecracker,
/// reach its chroot through `/proc/<pid>/root` and rewrite the guest's
/// disk images, so the session refuses to start while any is found.
pub fn jail_id_conflicts(uid: u32, gid: u32) -> io::Result<Vec<String>> {
    let mut found = nss_conflicts(uid, gid)?;
    for dir in super::session::proc_dirs() {
        let Some((view, status)) = super::session::proc_view(&dir) else {
            continue;
        };
        if !status_uses_ids(&status, uid, gid)
            || status_is_zombie(&status)
            || super::session::vouched_id_of(&view).is_some()
        {
            continue;
        }
        let pid = dir
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        found.push(format!(
            "process {pid} ({}) runs as it",
            status_name(&status)
        ));
    }
    Ok(found)
}

/// The user NSS knows as `uid` and the group it knows as `gid`, as
/// [`jail_id_conflicts`] words them.
///
/// Asked through the host's own `getent` ([`getent_name`]): the release
/// binaries are static musl builds, and musl's `getpwuid_r` reads only
/// `/etc/passwd` and `/etc/group`, never the `sss` or `ldap` modules
/// `nsswitch.conf` lists. The in-process lookup runs too, as an extra
/// local check. Either failing is an error, so the check is never passed
/// on a lookup that did not happen.
pub fn nss_conflicts(uid: u32, gid: u32) -> io::Result<Vec<String>> {
    let getent = getent_bin()?;
    let mut found = Vec::new();
    let mut add = |line: String| {
        if !found.contains(&line) {
            found.push(line);
        }
    };
    if let Some(name) = getent_name(Command::new(&getent), "passwd", uid)? {
        add(format!("user {name} has uid {uid}"));
    }
    if let Some(name) = nss_name(uid, NssKind::User)? {
        add(format!("user {name} has uid {uid}"));
    }
    if let Some(name) = getent_name(Command::new(&getent), "group", gid)? {
        add(format!("group {name} has gid {gid}"));
    }
    if let Some(name) = nss_name(gid, NssKind::Group)? {
        add(format!("group {name} has gid {gid}"));
    }
    Ok(found)
}

/// `getent` in the runner's fixed system PATH
/// ([`SYSTEM_PATH`](super::SYSTEM_PATH)); the inherited PATH is never
/// searched. Missing is an error: without it the directory accounts
/// cannot be asked about.
fn getent_bin() -> io::Result<PathBuf> {
    std::env::split_paths(super::SYSTEM_PATH)
        .map(|d| d.join("getent"))
        .find(|p| p.is_file())
        .ok_or_else(|| {
            io::Error::other(format!(
                "getent was not found in {}; it is needed to check the jail ids against \
                 every account source nsswitch.conf lists (it comes with the C library)",
                super::SYSTEM_PATH
            ))
        })
}

/// Runs `cmd` (getent) with `<db> <id>` appended and reads its answer
/// ([`getent_outcome`]).
pub fn getent_name(mut cmd: Command, db: &str, id: u32) -> io::Result<Option<String>> {
    let out = cmd
        .arg(db)
        .arg(id.to_string())
        .env_clear()
        .env("PATH", super::SYSTEM_PATH)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .map_err(|e| io::Error::other(format!("could not run getent {db} {id}: {e}")))?;
    getent_outcome(out.status.code(), &out.stdout, db, id)
}

/// Reads `getent <db> <id>`'s exit code and output: 0 is an entry (its
/// name, the first `:` field, without control characters), 2 is "not
/// found", and anything else (an unknown database, a signal) is an error.
pub fn getent_outcome(
    code: Option<i32>,
    stdout: &[u8],
    db: &str,
    id: u32,
) -> io::Result<Option<String>> {
    match code {
        Some(0) => {
            let text = String::from_utf8_lossy(stdout);
            let name: String = text
                .lines()
                .next()
                .unwrap_or("")
                .split(':')
                .next()
                .unwrap_or("")
                .chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect();
            Ok(Some(if name.is_empty() {
                format!("#{id}")
            } else {
                name
            }))
        }
        Some(2) => Ok(None),
        other => Err(io::Error::other(format!(
            "getent {db} {id} failed ({}); the jail ids cannot be checked",
            other.map_or("killed by a signal".to_string(), |c| format!(
                "exit code {c}"
            ))
        ))),
    }
}

/// Whether `/proc/<pid>/status` text shows `uid` among its uids, or `gid`
/// among its gids or supplementary groups.
pub fn status_uses_ids(status: &str, uid: u32, gid: u32) -> bool {
    use super::session::status_ids;
    status_ids(status, "Uid").contains(&uid)
        || status_ids(status, "Gid").contains(&gid)
        || status_ids(status, "Groups").contains(&gid)
}

/// Whether `/proc/<pid>/status` text shows a zombie (`State: Z`) or a
/// dead task (`State: X`) with no thread left: it runs no code and holds
/// no files. A leader that called `pthread_exit` also shows `Z`, but its
/// other threads still run, so `Threads:` must say 1 as well.
pub fn status_is_zombie(status: &str) -> bool {
    let field = |name: &str| {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .map(str::trim_start)
    };
    field("State:")
        .and_then(|s| s.chars().next())
        .is_some_and(|c| c == 'Z' || c == 'X')
        && field("Threads:").is_some_and(|t| t.trim() == "1")
}

/// The `Name:` of `/proc/<pid>/status` text, without control characters.
pub fn status_name(status: &str) -> String {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Name:"))
        .unwrap_or("")
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(32)
        .collect()
}

#[derive(Clone, Copy)]
enum NssKind {
    User,
    Group,
}

/// The name NSS gives `id`, `None` when it knows none. An NSS failure
/// other than "not found" is an error: the check cannot be trusted then.
fn nss_name(id: u32, kind: NssKind) -> io::Result<Option<String>> {
    let mut buf = vec![0 as libc::c_char; 64 * 1024];
    // SAFETY: `pwd`/`grp` are plain data the *_r call fills in; `buf`
    // outlives every pointer stored there, and the name is copied out
    // before returning.
    let (rc, name) = unsafe {
        match kind {
            NssKind::User => {
                let mut pwd: libc::passwd = std::mem::zeroed();
                let mut res: *mut libc::passwd = std::ptr::null_mut();
                let rc = libc::getpwuid_r(id, &mut pwd, buf.as_mut_ptr(), buf.len(), &mut res);
                let name = (!res.is_null() && !pwd.pw_name.is_null()).then(|| {
                    std::ffi::CStr::from_ptr(pwd.pw_name)
                        .to_string_lossy()
                        .into_owned()
                });
                (rc, name)
            }
            NssKind::Group => {
                let mut grp: libc::group = std::mem::zeroed();
                let mut res: *mut libc::group = std::ptr::null_mut();
                let rc = libc::getgrgid_r(id, &mut grp, buf.as_mut_ptr(), buf.len(), &mut res);
                let name = (!res.is_null() && !grp.gr_name.is_null()).then(|| {
                    std::ffi::CStr::from_ptr(grp.gr_name)
                        .to_string_lossy()
                        .into_owned()
                });
                (rc, name)
            }
        }
    };
    nss_outcome(rc, name, id)
}

/// Reads a `get*id_r` result. `getpwuid_r(3)` lets "not found" come back
/// as 0 with no entry or as ENOENT, ESRCH, EBADF or EPERM.
fn nss_outcome(rc: libc::c_int, name: Option<String>, id: u32) -> io::Result<Option<String>> {
    match rc {
        0 => Ok(name.map(|n| {
            let n: String = n.chars().filter(|c| !c.is_control()).take(64).collect();
            if n.is_empty() { format!("#{id}") } else { n }
        })),
        libc::ENOENT | libc::ESRCH | libc::EBADF | libc::EPERM => Ok(None),
        e => Err(io::Error::other(format!(
            "could not look up id {id} through NSS: {}",
            io::Error::from_raw_os_error(e)
        ))),
    }
}

/// How long [`require_jail_ids_free`] waits before looking a second time.
const JAIL_IDS_RECHECK: Duration = Duration::from_millis(250);

/// Refuses (with what was found) when [`jail_id_conflicts`] finds anyone
/// else on the jail uid or gid twice in a row. The second look, a moment
/// later, lets a passing state go by: another session's jailer between
/// dropping to the jail ids and executing Firecracker. Anything that
/// stays is still refused.
pub fn require_jail_ids_free(uid: u32, gid: u32) -> io::Result<()> {
    let mut found = jail_id_conflicts(uid, gid)?;
    if !found.is_empty() {
        std::thread::sleep(JAIL_IDS_RECHECK);
        found = jail_id_conflicts(uid, gid)?;
    }
    if found.is_empty() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "the jail uid/gid {uid}/{gid} is not Fuuin's alone: {}",
            found.join("; ")
        )))
    }
}

/// Makes this process the reaper of its orphaned descendants. With
/// `--new-pid-ns` the jailer forks Firecracker and exits, so Firecracker
/// is reparented to the runner and can be waited for like a child.
#[cfg(target_os = "linux")]
fn become_subreaper() -> io::Result<()> {
    // SAFETY: prctl with integer arguments only; they are passed as
    // `unsigned long`, the width the kernel reads for each variadic one.
    let (on, unused): (libc::c_ulong, libc::c_ulong) = (1, 0);
    let r = unsafe { libc::prctl(libc::PR_SET_CHILD_SUBREAPER, on, unused, unused, unused) };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(not(target_os = "linux"))]
fn become_subreaper() -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "the jailer runs on Linux only",
    ))
}

/// Parses the jailer's pid file: one positive pid, nothing else.
pub fn parse_pid_file(text: &str) -> Option<libc::pid_t> {
    let pid: libc::pid_t = text.trim().parse().ok()?;
    (pid > 1).then_some(pid)
}

/// The `PPid:` of `/proc/<pid>/status` text.
pub fn status_ppid(status: &str) -> Option<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix("PPid:"))?
        .trim()
        .parse()
        .ok()
}

/// How Firecracker's stdin/stdout (the guest serial console) are wired.
///
/// Always pipes: guest output must pass the console bridge's escape filter
/// before it reaches a terminal, so Firecracker never inherits one.
pub enum ConsoleIo {
    /// Pipes, read by [`super::console::bridge`] or by a test.
    Piped,
}

/// A running jailed Firecracker. Stopped on drop.
#[derive(Debug)]
pub struct Firecracker {
    /// The jailer. It exits once it has started Firecracker in its own
    /// PID namespace; its pipes are the guest console.
    child: Child,
    /// Firecracker itself, reparented to this process ([`become_subreaper`])
    /// and waited for by pid. `None` until the jailer has started it.
    vmm: Option<libc::pid_t>,
    jail: JailSpec,
    exited: Option<ExitStatus>,
    /// Why the vsock device could not be added; the VM runs without it.
    vsock_error: Option<String>,
}

/// Whether a failed configuration request may be skipped: only the vsock
/// device, which carries guest-reported evidence the session can do
/// without. Machine, boot source, drives and network are fatal.
pub fn optional_request(path: &str) -> bool {
    path == "/vsock"
}

/// Sends `reqs` in order with `put`. The first error on a required request
/// is returned; an optional one's error is kept and returned as
/// `Ok(Some(_))` once the rest succeeded.
fn configure(
    reqs: &[(String, String)],
    mut put: impl FnMut(&str, &str) -> io::Result<()>,
) -> io::Result<Option<io::Error>> {
    let mut skipped = None;
    for (path, body) in reqs {
        match put(path, body) {
            Ok(()) => {}
            Err(e) if optional_request(path) => skipped = Some(e),
            Err(e) => return Err(e),
        }
    }
    Ok(skipped)
}

impl Firecracker {
    /// Lays out the chroot, starts the jailer, waits for the API socket, and
    /// configures machine, boot source, and drives. Does not start the VM.
    pub fn launch_jailed(jail: &JailSpec, vm: &VmConfig, io: ConsoleIo) -> io::Result<Firecracker> {
        let mut jail = jail.clone();
        let jail = &mut jail;
        let root = jail.chroot_root();
        fs::create_dir_all(&root)?;
        let mut links = vec![
            (&vm.kernel, KERNEL_NAME, 0o400),
            (&vm.rootfs, ROOTFS_NAME, 0o600),
        ];
        if let Some(d) = &vm.sample_disk {
            links.push((d, DATA_NAME, 0o400));
        }
        if let Some(d) = &vm.scratch_disk {
            links.push((d, SCRATCH_NAME, 0o600));
        }
        for (src, name, mode) in links {
            let dst = root.join(name);
            let _ = fs::remove_file(&dst);
            // Everything lives in the session tmpfs, so a link always
            // works; failing here means the layout is wrong, not a reason
            // to fall back to a copy outside the session's control.
            fs::hard_link(src, &dst).map_err(|e| {
                io::Error::other(format!(
                    "hard-link {} into the jail as {name}: {e}",
                    src.display()
                ))
            })?;
            chown(&dst, Some(jail.uid), Some(jail.gid))?;
            fs::set_permissions(&dst, fs::Permissions::from_mode(mode))?;
        }

        // The guest writes its disks at any offset up to their size, so
        // the file size limit always covers the largest of them.
        if let Some(floor) = jail.fsize {
            let mut lens = Vec::new();
            for p in [Some(&vm.rootfs), vm.scratch_disk.as_ref()]
                .into_iter()
                .flatten()
            {
                lens.push(fs::metadata(p)?.len());
            }
            jail.fsize = Some(fsize_limit(floor, lens));
        }

        let log = root.join(LOG_NAME);
        fs::File::create(&log)?;
        chown(&log, Some(jail.uid), Some(jail.gid))?;
        fs::set_permissions(&log, fs::Permissions::from_mode(0o600))?;

        // Checked again right before the jailer drops to the jail ids: an
        // account or process on them could reach this VM's chroot.
        require_jail_ids_free(jail.uid, jail.gid)?;
        become_subreaper()?;

        let mut cmd = Command::new(&jail.jailer_bin);
        cmd.args(jail.jailer_args());
        cmd.env_clear().env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
        match io {
            ConsoleIo::Piped => {
                cmd.stdin(Stdio::piped()).stdout(Stdio::piped());
            }
        }
        cmd.stderr(Stdio::inherit());
        // Own process group: a terminal's SIGINT goes to the runner, which
        // then stops the VM in order, not straight to Firecracker.
        cmd.process_group(0);
        let child = cmd.spawn()?;
        let mut fc = Firecracker {
            child,
            vmm: None,
            jail: jail.clone(),
            exited: None,
            vsock_error: None,
        };
        let sock = jail.api_socket();
        let configured = fc
            .wait_for_socket(Duration::from_secs(10))
            .and_then(|()| configure(&vm.api_requests(), |path, body| api_put(&sock, path, body)));
        fc.vsock_error = configured
            .map_err(|e| fc.with_log(e))?
            .map(|e| e.to_string());
        Ok(fc)
    }

    fn wait_for_socket(&mut self, limit: Duration) -> io::Result<()> {
        let sock = self.jail.api_socket();
        let start = Instant::now();
        loop {
            // The jailer exits 0 once Firecracker runs in its namespace.
            if self.vmm.is_none()
                && let Some(st) = self.child.try_wait()?
            {
                if !st.success() {
                    self.exited = Some(st);
                    return Err(io::Error::other(format!(
                        "the jailer exited before starting Firecracker ({st})"
                    )));
                }
                self.adopt_vmm()?;
            }
            if self.vmm.is_some() {
                if UnixStream::connect(&sock).is_ok() {
                    return Ok(());
                }
                if let Some(st) = self.try_wait()? {
                    return Err(io::Error::other(format!(
                        "Firecracker exited before the API came up ({st})"
                    )));
                }
            }
            if start.elapsed() > limit {
                return Err(io::Error::other(
                    "Firecracker API socket did not appear within 10 s",
                ));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// Takes on the Firecracker the jailer started: its pid from the
    /// jailer's pid file, accepted only if it is now this process's child
    /// (so the pid cannot name anything else, and `waitpid` works). When
    /// that fails, a child carrying this session's `--id` is killed, so
    /// no VM is left running without a handle.
    fn adopt_vmm(&mut self) -> io::Result<()> {
        let me = std::process::id();
        let path = self.jail.pid_file();
        let pid = fs::read_to_string(&path)
            .ok()
            .filter(|t| t.len() <= 32)
            .and_then(|t| parse_pid_file(&t))
            .filter(|pid| {
                fs::read_to_string(format!("/proc/{pid}/status"))
                    .ok()
                    .and_then(|s| status_ppid(&s))
                    == Some(me)
            });
        match pid {
            Some(pid) => {
                self.vmm = Some(pid);
                Ok(())
            }
            None => {
                self.kill_orphans(me);
                Err(io::Error::other(format!(
                    "the jailer started Firecracker but {} does not name a child of the runner",
                    path.display()
                )))
            }
        }
    }

    /// SIGKILLs and reaps every child of `me` that carries this session's
    /// `--id` (a Firecracker whose pid could not be read).
    fn kill_orphans(&self, me: u32) {
        for dir in super::session::proc_dirs() {
            let Some(pid) = dir
                .file_name()
                .and_then(|n| n.to_str())
                .and_then(|n| n.parse::<libc::pid_t>().ok())
            else {
                continue;
            };
            let ours = fs::read_to_string(dir.join("status"))
                .ok()
                .and_then(|s| status_ppid(&s))
                == Some(me);
            let id = fs::read(dir.join("cmdline"))
                .ok()
                .and_then(|c| super::session::cmdline_id(&c));
            if ours && id.as_deref() == Some(self.jail.id.as_str()) {
                // SAFETY: kill(2) on our own child's pid; it stays ours
                // (and its pid unused by anyone else) until reaped below.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                }
                let _ = wait_pid(pid, true);
            }
        }
    }

    /// When no Firecracker was adopted, kills any the jailer may still
    /// have started (it forks Firecracker, then exits or is killed), so a
    /// stopped session never leaves a VM running that nothing tracks.
    /// Call only once the jailer itself is reaped: it carries the same
    /// `--id`.
    fn sweep_unadopted(&self) {
        if self.vmm.is_none() {
            self.kill_orphans(std::process::id());
        }
    }

    /// The pid of Firecracker (the jailer's before it started it).
    pub fn pid(&self) -> u32 {
        match self.vmm {
            Some(pid) => pid as u32,
            None => self.child.id(),
        }
    }

    /// Appends the tail of Firecracker's log to `e`.
    fn with_log(&self, e: io::Error) -> io::Error {
        with_log(&self.jail, e)
    }

    /// Why the vsock device was left out, if it was asked for and refused.
    pub fn vsock_error(&self) -> Option<&str> {
        self.vsock_error.as_deref()
    }

    /// Mutable access to the child (to take piped stdin/stdout).
    pub fn child_mut(&mut self) -> &mut Child {
        &mut self.child
    }

    /// Boots the configured guest.
    pub fn instance_start(&self) -> io::Result<()> {
        self.api_action("InstanceStart")
    }

    fn api_action(&self, action: &str) -> io::Result<()> {
        api_put(
            &self.jail.api_socket(),
            "/actions",
            &json(&Action {
                action_type: action.into(),
            }),
        )
        .map_err(|e| self.with_log(e))
    }

    /// Pauses the guest's vCPUs.
    pub fn pause(&self) -> io::Result<()> {
        self.api().pause()
    }

    /// Resumes a paused guest.
    pub fn resume(&self) -> io::Result<()> {
        self.api().resume()
    }

    /// Writes a diff snapshot of a paused guest: only pages dirtied since the
    /// last snapshot (or boot) are non-zero in `mem_file`. Paths are
    /// chroot-relative, e.g. `/snap/mem`.
    pub fn snapshot_diff(&self, mem_file: &str, state_file: &str) -> io::Result<()> {
        self.api().snapshot_diff(mem_file, state_file)
    }

    /// A handle on this Firecracker's API socket that borrows nothing, so
    /// the memory checkpointer can hold it while the console bridge holds
    /// `&mut Firecracker`.
    pub fn api(&self) -> FcApi {
        FcApi {
            jail: self.jail.clone(),
        }
    }

    /// Asks the guest to reboot (x86_64 only; Firecracker on aarch64 has no
    /// such action and answers with an error).
    pub fn send_ctrl_alt_del(&self) -> io::Result<()> {
        self.api_action("SendCtrlAltDel")
    }

    /// Non-blocking exit check (of Firecracker once the jailer started it).
    ///
    /// A jailer that has exited 0 has started Firecracker, so its exit is
    /// never taken for Firecracker's: the VMM is adopted first (or, when
    /// its pid cannot be read, killed by [`Firecracker::adopt_vmm`]) and
    /// waited for. Without that, a launch that gave up just as the jailer
    /// finished would leave a running VM no one tracks.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.exited.is_none() && self.vmm.is_none() {
            match self.child.try_wait()? {
                None => return Ok(None),
                Some(st) if !st.success() => self.exited = Some(st),
                Some(st) => {
                    if self.adopt_vmm().is_err() {
                        // Whatever carried this session's id was killed.
                        self.exited = Some(st);
                    }
                }
            }
        }
        if self.exited.is_none()
            && let Some(pid) = self.vmm
        {
            self.exited = wait_pid(pid, false)?;
        }
        Ok(self.exited)
    }

    /// SIGKILL and reap.
    pub fn kill(&mut self) -> io::Result<()> {
        if self.try_wait()?.is_none() {
            match self.vmm {
                Some(pid) => {
                    // SAFETY: kill(2) on our own (adopted) child, not yet
                    // reaped, so the pid is still its.
                    unsafe {
                        libc::kill(pid, libc::SIGKILL);
                    }
                    self.exited = wait_pid(pid, true)?;
                }
                None => {
                    let _ = self.child.kill();
                    self.exited = Some(self.child.wait()?);
                }
            }
        }
        // The jailer itself is long gone once Firecracker runs; reap it if
        // it is not (a no-op when it already was).
        let _ = self.child.try_wait();
        self.sweep_unadopted();
        Ok(())
    }

    /// Graceful stop: Ctrl-Alt-Del on x86_64, then wait up to `grace`;
    /// SIGKILL after that, and at once on aarch64. Firecracker is PID 1 of
    /// its own namespace, so the kernel drops a SIGTERM it has no handler
    /// for; SIGKILL is what SIGTERM used to amount to (Firecracker never
    /// handled it). Removes the jailer's cgroup. Idempotent.
    pub fn stop(&mut self, grace: Duration) -> io::Result<()> {
        if self.try_wait()?.is_none() {
            let polite = if cfg!(target_arch = "x86_64") {
                self.send_ctrl_alt_del().is_ok()
            } else {
                false
            };
            if polite {
                let start = Instant::now();
                while self.try_wait()?.is_none() && start.elapsed() < grace {
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
            self.kill()?;
        }
        self.sweep_unadopted();
        // Jailer leaves <cgroupfs>/firecracker/<id> behind.
        let _ = fs::remove_dir(Path::new("/sys/fs/cgroup/firecracker").join(&self.jail.id));
        Ok(())
    }
}

/// `waitpid` on a child; `Ok(None)` when it still runs (`block` false).
fn wait_pid(pid: libc::pid_t, block: bool) -> io::Result<Option<ExitStatus>> {
    use std::os::unix::process::ExitStatusExt;
    let flags = if block { 0 } else { libc::WNOHANG };
    loop {
        let mut status: libc::c_int = 0;
        // SAFETY: waitpid on one pid, writing only into `status`.
        let r = unsafe { libc::waitpid(pid, &mut status, flags) };
        if r == pid {
            return Ok(Some(ExitStatus::from_raw(status)));
        }
        if r == 0 {
            return Ok(None);
        }
        let e = io::Error::last_os_error();
        if e.kind() != io::ErrorKind::Interrupted {
            return Err(e);
        }
    }
}

/// Appends the tail of the jailed Firecracker's log to `e`.
fn with_log(jail: &JailSpec, e: io::Error) -> io::Error {
    let log = fs::read_to_string(jail.chroot_root().join(LOG_NAME)).unwrap_or_default();
    let lines: Vec<&str> = log.lines().collect();
    let tail = lines[lines.len().saturating_sub(5)..].join("\n");
    if tail.is_empty() {
        e
    } else {
        // Keep the OS error kind (ENOSPC tells a full snapshot space apart).
        io::Error::new(e.kind(), format!("{e}\nFirecracker log:\n{tail}"))
    }
}

/// The pause/snapshot/resume calls of one jailed Firecracker.
#[derive(Debug, Clone)]
pub struct FcApi {
    jail: JailSpec,
}

impl FcApi {
    fn vm_state(&self, state: &str) -> io::Result<()> {
        api_request(
            &self.jail.api_socket(),
            "PATCH",
            "/vm",
            &format!("{{\"state\":\"{state}\"}}"),
        )
        .map_err(|e| with_log(&self.jail, e))
    }
}

impl SnapshotApi for FcApi {
    fn pause(&self) -> io::Result<()> {
        self.vm_state("Paused")
    }

    fn resume(&self) -> io::Result<()> {
        self.vm_state("Resumed")
    }

    fn snapshot_diff(&self, mem: &str, state: &str) -> io::Result<()> {
        let body = serde_json::json!({
            "snapshot_type": "Diff",
            "snapshot_path": state,
            "mem_file_path": mem,
        })
        .to_string();
        api_request_timeout(
            &self.jail.api_socket(),
            "PUT",
            "/snapshot/create",
            &body,
            SNAPSHOT_TIMEOUT,
        )
        .map_err(|e| with_log(&self.jail, e))
    }
}

impl SnapshotApi for Firecracker {
    fn pause(&self) -> io::Result<()> {
        Firecracker::pause(self)
    }

    fn resume(&self) -> io::Result<()> {
        Firecracker::resume(self)
    }

    fn snapshot_diff(&self, mem: &str, state: &str) -> io::Result<()> {
        Firecracker::snapshot_diff(self, mem, state)
    }
}

impl Drop for Firecracker {
    fn drop(&mut self) {
        let _ = self.stop(Duration::from_secs(3));
    }
}

fn json<T: Serialize>(v: &T) -> String {
    serde_json::to_string(v).expect("config structs always serialise")
}

/// Ensures `bin` exists and is executable, with a clear error otherwise.
pub fn require_binary(bin: &Path) -> io::Result<()> {
    run_quiet(
        Command::new(bin).arg("--version"),
        &format!("{}", bin.display()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_vm(boot: String) -> VmConfig {
        VmConfig {
            cpus: 2,
            mem_mib: 2048,
            kernel: PathBuf::from("/run/x/work/vmlinux-aarch64"),
            rootfs: PathBuf::from("/run/x/work/rootfs.ext4"),
            sample_disk: Some(PathBuf::from("/run/x/work/data.ext4")),
            scratch_disk: None,
            boot_args: boot,
            track_dirty_pages: false,
            net: Some(NetIface {
                tap: "fc-a1b2c3".into(),
                mac: "3c:fd:fe:12:34:56".into(),
            }),
            vsock: None,
        }
    }

    fn gnet(choice: crate::cli::NetChoice) -> GuestNet {
        super::super::net::guest_net(33, choice, Some("192.168.5.2"))
    }

    fn args(tz: Option<&str>, epoch: u64) -> String {
        boot_args(tz, epoch, &gnet(crate::cli::NetChoice::Off), false, false)
    }

    #[test]
    fn boot_args_quiet_only_when_asked() {
        let g = gnet(crate::cli::NetChoice::Off);
        let quiet = boot_args(None, 1, &g, true, false);
        assert!(quiet.starts_with(BOOT_LINE) && quiet.split(' ').any(|w| w == "quiet"));
        let loud = boot_args(None, 1, &g, false, false);
        assert!(!loud.split(' ').any(|w| w == "quiet"), "{loud}");
    }

    #[test]
    fn boot_args_has_contract_line_tz_time_and_no_branding() {
        let a = args(Some("Asia/Baghdad"), 1_763_700_000);
        assert!(a.starts_with(BOOT_LINE), "{a}");
        assert!(a.contains(" tz=Asia/Baghdad"), "{a}");
        assert!(a.contains(" time=1763700000"), "{a}");
        assert!(!a.to_lowercase().contains("fuuin"), "{a}");
        let no_tz = args(None, 5);
        assert!(no_tz.starts_with(BOOT_LINE) && !no_tz.contains("tz="));
        assert!(no_tz.contains(" time=5"));
        // An unsafe tz is dropped rather than injected.
        assert!(!args(Some("a b=c"), 5).contains("tz="));
    }

    #[test]
    fn boot_args_carry_network_in_both_modes() {
        use crate::cli::NetChoice;
        for (choice, dns) in [
            (NetChoice::On, "192.168.5.2"),
            (NetChoice::Off, "172.16.33.1"),
        ] {
            let a = boot_args(Some("Europe/Berlin"), 42, &gnet(choice), true, false);
            assert!(a.contains(" net.addr=172.16.33.2/30"), "{a}");
            assert!(a.contains(" net.gw=172.16.33.1"), "{a}");
            assert!(a.contains(&format!(" net.dns={dns}")), "{a}");
            assert!(!a.to_lowercase().contains("fuuin"), "{a}");
            // Every parameter is one whitespace-free word.
            for w in a.split(' ') {
                assert!(!w.is_empty(), "{a}");
            }
        }
    }

    #[test]
    fn api_requests_shape() {
        let reqs = sample_vm(args(None, 1)).api_requests();
        let paths: Vec<&str> = reqs.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/machine-config",
                "/boot-source",
                "/drives/rootfs",
                "/drives/data",
                "/network-interfaces/eth0"
            ]
        );
        let v: Vec<serde_json::Value> = reqs
            .iter()
            .map(|(_, b)| serde_json::from_str(b).unwrap())
            .collect();
        assert_eq!(v[0]["vcpu_count"], 2);
        assert_eq!(v[0]["mem_size_mib"], 2048);
        assert_eq!(v[1]["kernel_image_path"], "vmlinux");
        assert_eq!(v[2]["is_root_device"], true);
        assert_eq!(v[2]["is_read_only"], false);
        assert_eq!(v[2]["path_on_host"], "rootfs.ext4");
        assert_eq!(v[3]["is_read_only"], true);
        assert_eq!(v[3]["is_root_device"], false);
        assert_eq!(v[3]["path_on_host"], "data.ext4");
        assert_eq!(v[4]["iface_id"], "eth0");
        assert_eq!(v[4]["guest_mac"], "3c:fd:fe:12:34:56");
        assert_eq!(v[4]["host_dev_name"], "fc-a1b2c3");

        // The vsock device goes after the drives, before the NIC.
        let mut vm = sample_vm(args(None, 1));
        vm.vsock = Some(VsockSpec {
            guest_cid: 3,
            uds_path: "/vsock/v.sock".into(),
        });
        let reqs = vm.api_requests();
        let paths: Vec<&str> = reqs.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/machine-config",
                "/boot-source",
                "/drives/rootfs",
                "/drives/data",
                "/vsock",
                "/network-interfaces/eth0"
            ]
        );
        assert_eq!(reqs[4].1, r#"{"guest_cid":3,"uds_path":"/vsock/v.sock"}"#);
    }

    #[test]
    fn only_a_vsock_failure_is_skipped() {
        assert!(optional_request("/vsock"));
        for p in [
            "/machine-config",
            "/boot-source",
            "/drives/rootfs",
            "/drives/data",
            "/network-interfaces/eth0",
        ] {
            assert!(!optional_request(p), "{p}");
        }
        let mut vm = sample_vm(args(None, 1));
        vm.vsock = Some(VsockSpec {
            guest_cid: 3,
            uds_path: "/vsock/v.sock".into(),
        });
        let reqs = vm.api_requests();

        // The vsock PUT fails: the rest still go out, the error is kept.
        let mut sent = Vec::new();
        let r = configure(&reqs, |p, _| {
            sent.push(p.to_string());
            if p == "/vsock" {
                Err(io::Error::other("bind /vsock/v.sock: permission denied"))
            } else {
                Ok(())
            }
        })
        .unwrap();
        assert_eq!(sent.len(), reqs.len());
        assert!(r.unwrap().to_string().contains("permission denied"));

        // Any other failure is fatal, and stops there.
        let mut sent = Vec::new();
        let r = configure(&reqs, |p, _| {
            sent.push(p.to_string());
            if p == "/drives/data" {
                Err(io::Error::other("no such file"))
            } else {
                Ok(())
            }
        });
        assert!(r.is_err());
        assert_eq!(sent.last().map(String::as_str), Some("/drives/data"));

        // All fine: nothing skipped.
        assert!(configure(&reqs, |_, _| Ok(())).unwrap().is_none());
    }

    #[test]
    fn config_json_never_contains_the_password() {
        let password = format!("marker-{}", crate::persona::random_hex(16));
        // The password is in scope alongside the config, as in the runner.
        let _shadow_input = format!("root:{password}");
        let vm = sample_vm(args(Some("Europe/Berlin"), 42));
        let mut all = String::new();
        for (p, b) in vm.api_requests() {
            all.push_str(&p);
            all.push_str(&b);
        }
        all.push_str(&json(&Action {
            action_type: "InstanceStart".into(),
        }));
        assert!(!all.contains(&password));
        assert!(!all.to_lowercase().contains("fuuin"), "{all}");
    }

    #[test]
    fn no_drive_for_missing_sample() {
        let mut vm = sample_vm(args(None, 1));
        vm.sample_disk = None;
        vm.net = None;
        assert_eq!(vm.api_requests().len(), 3);
    }

    #[test]
    fn scratch_disk_is_a_third_writable_drive() {
        let mut vm = sample_vm(args(None, 1));
        vm.net = None;
        assert!(
            !vm.api_requests()
                .iter()
                .any(|(p, _)| p == "/drives/scratch")
        );
        vm.scratch_disk = Some(PathBuf::from("/run/x/work/scratch.img"));
        let reqs = vm.api_requests();
        let paths: Vec<&str> = reqs.iter().map(|(p, _)| p.as_str()).collect();
        assert_eq!(
            paths,
            [
                "/machine-config",
                "/boot-source",
                "/drives/rootfs",
                "/drives/data",
                "/drives/scratch"
            ]
        );
        let v: serde_json::Value = serde_json::from_str(&reqs[4].1).unwrap();
        assert_eq!(v["drive_id"], "scratch");
        assert_eq!(v["path_on_host"], "scratch.ext4");
        assert_eq!(v["is_read_only"], false);
        assert_eq!(v["is_root_device"], false);
    }

    #[test]
    fn http_helpers() {
        let r = format_put("/actions", "{}");
        assert!(r.starts_with("PUT /actions HTTP/1.1\r\n"));
        assert!(r.contains("Content-Length: 2\r\n"));
        assert!(r.ends_with("\r\n\r\n{}"));
        assert_eq!(parse_status_line("HTTP/1.1 204 No Content\r\n"), Some(204));
        assert_eq!(parse_status_line("HTTP/1.1 400 Bad Request"), Some(400));
        assert_eq!(parse_status_line("garbage"), None);
    }

    #[test]
    fn api_requests_carry_dirty_tracking() {
        let mut vm = sample_vm(args(None, 1));
        let off = vm.api_requests();
        assert!(
            off[0].1.contains("\"track_dirty_pages\":false"),
            "{}",
            off[0].1
        );
        vm.track_dirty_pages = true;
        let on = vm.api_requests();
        assert!(
            on[0].1.contains("\"track_dirty_pages\":true"),
            "{}",
            on[0].1
        );
    }

    #[test]
    fn format_request_patch_shape() {
        let body = "{\"state\":\"Paused\"}";
        let r = format_request("PATCH", "/vm", body);
        assert!(r.starts_with("PATCH /vm HTTP/1.1\r\n"), "{r}");
        assert!(r.contains(&format!("Content-Length: {}\r\n", body.len())));
        assert!(r.ends_with(&format!("\r\n\r\n{body}")));
        assert_eq!(format_put("/a", "{}"), format_request("PUT", "/a", "{}"));
    }

    #[test]
    fn boot_args_turn_audit_on_and_keep_its_records_off_a_quiet_console() {
        let g = gnet(crate::cli::NetChoice::Off);
        let words = |a: &str| a.split(' ').map(String::from).collect::<Vec<_>>();
        let quiet = words(&boot_args(None, 1, &g, true, false));
        let loud = words(&boot_args(None, 1, &g, false, false));
        for w in [&quiet, &loud] {
            assert!(w.contains(&"audit=1".to_string()), "{w:?}");
        }
        assert!(quiet.contains(&"loglevel=4".to_string()), "{quiet:?}");
        assert!(!loud.iter().any(|w| w.starts_with("loglevel=")), "{loud:?}");
    }

    #[test]
    fn boot_args_freeze_on_panic() {
        let g = gnet(crate::cli::NetChoice::Off);
        let on = boot_args(None, 1, &g, false, true);
        assert!(on.contains("panic=0") && !on.contains("panic=1"), "{on}");
        let off = boot_args(None, 1, &g, false, false);
        assert!(off.contains("panic=1") && !off.contains("panic=0"), "{off}");
        assert!(off.starts_with(BOOT_LINE));
    }

    fn sample_jail(cgroup: Vec<String>) -> JailSpec {
        JailSpec {
            id: "a1b2c3d4e5f6".into(),
            chroot_base: PathBuf::from("/run/fuuin/a1b2c3d4e5f6/jail"),
            uid: JAIL_UID,
            gid: JAIL_GID,
            jailer_bin: PathBuf::from("/usr/local/bin/jailer"),
            firecracker_bin: PathBuf::from("/usr/local/bin/firecracker"),
            cgroup,
            fsize: Some(1 << 30),
        }
    }

    fn strs(a: Vec<std::ffi::OsString>) -> Vec<String> {
        a.into_iter()
            .map(|s| s.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn jailer_args_use_a_pid_namespace_and_the_cgroup_limits() {
        let limits = cgroup_limits(
            CgroupSupport {
                memory: true,
                swap: true,
                pids: true,
            },
            4096,
            34,
        );
        let a = strs(sample_jail(limits).jailer_args());
        let sep = a.iter().position(|s| s == "--").unwrap();
        let (jailer, fc) = (&a[..sep], &a[sep + 1..]);
        assert!(jailer.contains(&"--new-pid-ns".to_string()), "{a:?}");
        let limits: Vec<&str> = jailer
            .windows(2)
            .filter(|w| w[0] == "--resource-limit")
            .map(|w| w[1].as_str())
            .collect();
        assert_eq!(limits, ["no-file=1024", "fsize=1073741824"]);
        assert!(
            jailer.windows(2).any(|w| w == ["--cgroup-version", "2"]),
            "{a:?}"
        );
        assert!(jailer.windows(2).any(|w| w == ["--uid", "60500"]));
        assert!(jailer.windows(2).any(|w| w == ["--gid", "60500"]));
        assert!(jailer.windows(2).any(|w| w == ["--id", "a1b2c3d4e5f6"]));
        let cg: Vec<&str> = jailer
            .windows(2)
            .filter(|w| w[0] == "--cgroup")
            .map(|w| w[1].as_str())
            .collect();
        assert_eq!(
            cg,
            ["memory.max=4294967296", "memory.swap.max=0", "pids.max=34"]
        );
        // Firecracker's own arguments are unchanged, after the separator.
        assert_eq!(
            fc,
            [
                "--api-sock",
                "/run/firecracker.socket",
                "--log-path",
                "/firecracker.log",
                "--level",
                "Warning"
            ]
        );
        // Never seccomp off.
        assert!(!a.iter().any(|s| s == "--no-seccomp"));

        // No limits the host cannot take: no `--cgroup` at all.
        let mut no_fsize = sample_jail(Vec::new());
        no_fsize.fsize = None;
        let bare = strs(no_fsize.jailer_args());
        assert!(!bare.iter().any(|s| s == "--cgroup"));
        assert!(!bare.iter().any(|s| s.starts_with("fsize=")));
        assert!(
            bare.windows(2)
                .any(|w| w == ["--resource-limit", "no-file=1024"])
        );
        assert!(bare.contains(&"--new-pid-ns".to_string()));
    }

    #[test]
    fn cgroup_limits_follow_what_the_host_supports() {
        let all = CgroupSupport::from("cpuset cpu io memory hugetlb pids rdma misc\n", true);
        assert_eq!(
            all,
            CgroupSupport {
                memory: true,
                swap: true,
                pids: true
            }
        );
        assert!(cgroup_notes(all).is_empty());
        // No swap accounting: memory.max only, and a note.
        let no_swap = CgroupSupport::from("memory pids", false);
        assert_eq!(
            cgroup_limits(no_swap, 1, 8),
            ["memory.max=1048576", "pids.max=8"]
        );
        assert_eq!(cgroup_notes(no_swap).len(), 1);
        // A swap file without the memory controller is not used.
        let none = CgroupSupport::from("cpu io", true);
        assert_eq!(none, CgroupSupport::default());
        assert!(cgroup_limits(none, 1, 8).is_empty());
        assert_eq!(cgroup_notes(none).len(), 2);
        // Whole words only.
        assert_eq!(
            CgroupSupport::from("memoryx pidsy", true),
            CgroupSupport::default()
        );
    }

    #[test]
    fn pid_file_and_status_parsing() {
        let j = sample_jail(Vec::new());
        assert_eq!(
            j.pid_file(),
            Path::new("/run/fuuin/a1b2c3d4e5f6/jail/firecracker/a1b2c3d4e5f6/root/firecracker.pid")
        );
        assert_eq!(parse_pid_file("4242\n"), Some(4242));
        assert_eq!(parse_pid_file("1"), None);
        assert_eq!(parse_pid_file("0"), None);
        assert_eq!(parse_pid_file("-5"), None);
        assert_eq!(parse_pid_file("12 13"), None);
        assert_eq!(parse_pid_file(""), None);
        assert_eq!(status_ppid("Name:\tx\nPPid:\t77\n"), Some(77));
        assert_eq!(status_ppid("Name:\tx\n"), None);
    }

    #[test]
    fn jail_ids_used_by_a_process() {
        let st = |uid: u32, gid: u32, groups: &str| {
            format!(
                "Name:\tsome\x1btool\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n\
                 Gid:\t{gid}\t{gid}\t{gid}\t{gid}\nGroups:\t{groups}\n"
            )
        };
        assert!(status_uses_ids(&st(60500, 1000, ""), JAIL_UID, JAIL_GID));
        assert!(status_uses_ids(&st(1000, 60500, ""), JAIL_UID, JAIL_GID));
        assert!(status_uses_ids(
            &st(1000, 1000, "4 60500"),
            JAIL_UID,
            JAIL_GID
        ));
        assert!(!status_uses_ids(
            &st(1000, 1000, "4 27"),
            JAIL_UID,
            JAIL_GID
        ));
        assert!(!status_uses_ids(&st(0, 0, ""), JAIL_UID, JAIL_GID));
        // The name is shown without control characters.
        assert_eq!(status_name(&st(0, 0, "")), "sometool");
    }

    #[test]
    fn nss_lookups() {
        assert_eq!(nss_outcome(0, None, 60500).unwrap(), None);
        assert_eq!(
            nss_outcome(0, Some("svc\x07ldap".into()), 60500).unwrap(),
            Some("svcldap".into())
        );
        assert_eq!(
            nss_outcome(0, Some(String::new()), 60500).unwrap(),
            Some("#60500".into())
        );
        for not_found in [libc::ENOENT, libc::ESRCH, libc::EBADF, libc::EPERM] {
            assert_eq!(nss_outcome(not_found, None, 1).unwrap(), None);
        }
        // Any other failure means the lookup cannot be trusted.
        assert!(nss_outcome(libc::EIO, None, 1).is_err());
        assert!(nss_outcome(libc::ERANGE, None, 1).is_err());
        // Root is known to NSS everywhere; the jail ids are not on a
        // stock machine. Without getent (macOS) the check refuses rather
        // than passing on the local files alone.
        if getent_bin().is_ok() {
            assert_eq!(
                nss_conflicts(0, 0).unwrap().len(),
                2,
                "root user and group resolve, each once"
            );
        } else {
            let e = nss_conflicts(0, 0).unwrap_err().to_string();
            assert!(e.contains("getent was not found"), "{e}");
        }
    }

    #[test]
    fn getent_answers() {
        let line = b"svc-ldap:*:60500:60500::/home/svc:/bin/sh\n";
        assert_eq!(
            getent_outcome(Some(0), line, "passwd", 60500).unwrap(),
            Some("svc-ldap".into())
        );
        assert_eq!(
            getent_outcome(Some(0), b"fc\x1b[31m:x:60500:\n", "group", 60500).unwrap(),
            Some("fc[31m".into())
        );
        assert_eq!(
            getent_outcome(Some(0), b"", "group", 60500).unwrap(),
            Some("#60500".into())
        );
        // 2 is "not found"; anything else is an error, never a pass.
        assert_eq!(getent_outcome(Some(2), b"", "passwd", 1).unwrap(), None);
        for bad in [Some(1), Some(3), Some(127), None] {
            assert!(getent_outcome(bad, b"", "passwd", 1).is_err(), "{bad:?}");
        }
    }

    /// A stand-in for getent: `sh -c <script> getent`, so the script sees
    /// the database and id as `$1` and `$2`.
    fn fake_getent(script: &str) -> Command {
        let mut c = Command::new("/bin/sh");
        c.arg("-c").arg(script).arg("getent");
        c
    }

    #[test]
    fn getent_is_run_with_the_database_and_id() {
        // An SSSD or LDAP account only getent can see.
        let sssd = "[ \"$1 $2\" = \"passwd 60500\" ] && \
                    { echo 'ad-user:*:60500:60500:AD:/home/ad:/bin/sh'; exit 0; }; exit 2";
        assert_eq!(
            getent_name(fake_getent(sssd), "passwd", 60500).unwrap(),
            Some("ad-user".into())
        );
        assert_eq!(
            getent_name(fake_getent(sssd), "group", 60500).unwrap(),
            None
        );
        // The environment is the fixed system PATH only.
        let env = "[ \"$PATH\" = '/usr/sbin:/usr/bin:/sbin:/bin' ] && exit 2; exit 9";
        assert_eq!(getent_name(fake_getent(env), "passwd", 1).unwrap(), None);
        // A broken lookup or a missing binary is an error.
        assert!(getent_name(fake_getent("exit 1"), "passwd", 1).is_err());
        assert!(getent_name(Command::new("/nonexistent/getent"), "passwd", 1).is_err());
    }

    #[test]
    fn zombies_are_not_jail_id_users() {
        let st = |state: &str, threads: u32| {
            format!("Name:\tfirecracker\nState:\t{state}\nUid:\t60500\nThreads:\t{threads}\n")
        };
        assert!(status_is_zombie(&st("Z (zombie)", 1)));
        assert!(status_is_zombie(&st("X (dead)", 1)));
        assert!(!status_is_zombie(&st("S (sleeping)", 1)));
        assert!(!status_is_zombie(&st("R (running)", 1)));
        assert!(!status_is_zombie("Name:\tx\nUid:\t60500\n"));
        // A leader that called pthread_exit: its other threads still run.
        assert!(!status_is_zombie(&st("Z (zombie)", 3)));
        assert!(!status_is_zombie("Name:\tx\nState:\tZ (zombie)\n"));
    }

    #[test]
    fn fsize_covers_every_disk_image() {
        assert_eq!(fsize_limit(100, []), 100);
        assert_eq!(fsize_limit(100, [40, 250, 90]), 250);
        assert_eq!(fsize_limit(300, [40, 250]), 300);
    }

    /// A `Firecracker` whose jailer is `jailer` (already spawned) and whose
    /// chroot is under `base`, nothing adopted yet.
    fn unadopted(jailer: Child, base: &Path) -> Firecracker {
        let mut jail = sample_jail(Vec::new());
        jail.chroot_base = base.to_path_buf();
        jail.id = format!("t{}", std::process::id());
        Firecracker {
            child: jailer,
            vmm: None,
            jail,
            exited: None,
            vsock_error: None,
        }
    }

    #[test]
    fn a_failed_jailer_is_not_taken_for_a_running_vm() {
        let base = std::env::temp_dir().join(format!("fc-unadopted-{}", std::process::id()));
        let jailer = Command::new("sh").args(["-c", "exit 4"]).spawn().unwrap();
        let mut fc = unadopted(jailer, &base);
        let st = loop {
            if let Some(st) = fc.try_wait().unwrap() {
                break st;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(st.code(), Some(4));
        assert!(fc.vmm.is_none());
        fc.stop(Duration::from_millis(10)).unwrap();
    }

    /// The jailer exits 0 after starting Firecracker; the launch gave up
    /// before adopting it. Stopping must still find and kill it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_vm_started_after_the_launch_gave_up_is_still_stopped() {
        let base = std::env::temp_dir().join(format!("fc-late-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        // The stand-in Firecracker is this process's child, as the real
        // one is once the jailer exits (the runner is its subreaper).
        let vm = Command::new("sleep").arg("60").spawn().unwrap();
        let vm_pid = vm.id() as libc::pid_t;
        let jailer = Command::new("true").spawn().unwrap();
        let mut fc = unadopted(jailer, &base);
        fs::create_dir_all(fc.jail.chroot_root()).unwrap();
        fs::write(fc.jail.pid_file(), format!("{vm_pid}\n")).unwrap();
        // Before the change, the jailer's exit 0 read as Firecracker's.
        while fc.vmm.is_none() {
            assert!(fc.try_wait().unwrap().is_none(), "the VM still runs");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(fc.vmm, Some(vm_pid));
        fc.stop(Duration::from_millis(10)).unwrap();
        assert!(fc.exited.is_some_and(|s| !s.success()), "killed");
        // Reaped: the pid is no longer this process's child.
        // SAFETY: waitpid on a pid we spawned, writing only `status`.
        let r = unsafe { libc::waitpid(vm_pid, std::ptr::null_mut(), libc::WNOHANG) };
        assert_eq!(r, -1);
        drop(vm);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn wait_pid_reports_a_childs_exit() {
        // Reaped by pid, as an adopted Firecracker is (the `Child` handle
        // is not used for that).
        let pid = Command::new("sh")
            .args(["-c", "exit 3"])
            .spawn()
            .unwrap()
            .id() as libc::pid_t;
        let st = wait_pid(pid, true).unwrap().unwrap();
        assert_eq!(st.code(), Some(3));
        let pid = Command::new("sleep").arg("30").spawn().unwrap().id() as libc::pid_t;
        assert!(wait_pid(pid, false).unwrap().is_none());
        // SAFETY: kill(2) on our own child.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
        let st = wait_pid(pid, true).unwrap().unwrap();
        assert!(!st.success());
    }

    #[test]
    fn tz_validation() {
        assert!(valid_tz("America/Argentina/Buenos_Aires"));
        assert!(valid_tz("Etc/GMT+3"));
        assert!(!valid_tz("../etc/passwd"));
        assert!(!valid_tz("a b"));
        assert!(!valid_tz(""));
    }
}
