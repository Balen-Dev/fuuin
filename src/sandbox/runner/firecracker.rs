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
}

impl JailSpec {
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
    child: Child,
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

        let log = root.join(LOG_NAME);
        fs::File::create(&log)?;
        chown(&log, Some(jail.uid), Some(jail.gid))?;
        fs::set_permissions(&log, fs::Permissions::from_mode(0o600))?;

        let mut cmd = Command::new(&jail.jailer_bin);
        cmd.arg("--id")
            .arg(&jail.id)
            .arg("--exec-file")
            .arg(&jail.firecracker_bin)
            .arg("--uid")
            .arg(jail.uid.to_string())
            .arg("--gid")
            .arg(jail.gid.to_string())
            .arg("--chroot-base-dir")
            .arg(&jail.chroot_base)
            .args(["--cgroup-version", "2", "--"])
            .args(["--api-sock", API_SOCK])
            .args(["--log-path", &format!("/{LOG_NAME}"), "--level", "Warning"]);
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
            if UnixStream::connect(&sock).is_ok() {
                return Ok(());
            }
            if let Some(st) = self.try_wait()? {
                return Err(io::Error::other(format!(
                    "jailer/Firecracker exited before the API came up ({st})"
                )));
            }
            if start.elapsed() > limit {
                return Err(io::Error::other(
                    "Firecracker API socket did not appear within 10 s",
                ));
            }
            std::thread::sleep(Duration::from_millis(50));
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

    /// Non-blocking exit check.
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        if self.exited.is_none() {
            self.exited = self.child.try_wait()?;
        }
        Ok(self.exited)
    }

    /// SIGKILL and reap.
    pub fn kill(&mut self) -> io::Result<()> {
        if self.try_wait()?.is_none() {
            let _ = self.child.kill();
            self.exited = Some(self.child.wait()?);
        }
        Ok(())
    }

    /// Graceful stop: Ctrl-Alt-Del on x86_64, SIGTERM otherwise; wait up to
    /// `grace`, then SIGKILL. Removes the jailer's cgroup. Idempotent.
    pub fn stop(&mut self, grace: Duration) -> io::Result<()> {
        if self.try_wait()?.is_none() {
            let polite = if cfg!(target_arch = "x86_64") {
                self.send_ctrl_alt_del().is_ok()
            } else {
                false
            };
            if !polite {
                // SAFETY: plain kill(2) on our own child's pid.
                unsafe {
                    libc::kill(self.child.id() as libc::pid_t, libc::SIGTERM);
                }
            }
            let start = Instant::now();
            while self.try_wait()?.is_none() && start.elapsed() < grace {
                std::thread::sleep(Duration::from_millis(50));
            }
            self.kill()?;
        }
        // Jailer leaves <cgroupfs>/firecracker/<id> behind.
        let _ = fs::remove_dir(Path::new("/sys/fs/cgroup/firecracker").join(&self.jail.id));
        Ok(())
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

    #[test]
    fn tz_validation() {
        assert!(valid_tz("America/Argentina/Buenos_Aires"));
        assert!(valid_tz("Etc/GMT+3"));
        assert!(!valid_tz("../etc/passwd"));
        assert!(!valid_tz("a b"));
        assert!(!valid_tz(""));
    }
}
