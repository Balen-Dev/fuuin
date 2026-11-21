//! Firecracker under its jailer, configured over the API unix socket.
//!
//! The HTTP client is a minimal hand-rolled HTTP/1.1 over `UnixStream`: one
//! connection per request, `PUT` with a JSON body, status line parsed.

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
/// Firecracker's own log, inside the chroot, so stdout carries only the
/// guest serial console.
const LOG_NAME: &str = "firecracker.log";

#[derive(Debug, Serialize, PartialEq)]
pub struct MachineConfig {
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub smt: bool,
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
    pub boot_args: String,
    /// The guest's `eth0`. The tap must exist before `InstanceStart`.
    pub net: Option<NetIface>,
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
pub(crate) fn boot_args(tz: Option<&str>, epoch_secs: u64, net: &GuestNet, quiet: bool) -> String {
    let mut s = String::from(BOOT_LINE);
    if quiet {
        s.push_str(" quiet");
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
    format!(
        "PUT {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\n\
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
    let mut stream = UnixStream::connect(sock)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    stream.write_all(format_put(path, body).as_bytes())?;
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
            "Firecracker API PUT {path} returned {code}: {}",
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
        };
        let configured = fc.wait_for_socket(Duration::from_secs(10)).and_then(|()| {
            let sock = jail.api_socket();
            vm.api_requests()
                .iter()
                .try_for_each(|(path, body)| api_put(&sock, path, body))
        });
        configured.map_err(|e| fc.with_log(e))?;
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
        let log = fs::read_to_string(self.jail.chroot_root().join(LOG_NAME)).unwrap_or_default();
        let lines: Vec<&str> = log.lines().collect();
        let tail = lines[lines.len().saturating_sub(5)..].join("\n");
        if tail.is_empty() {
            e
        } else {
            io::Error::other(format!("{e}\nFirecracker log:\n{tail}"))
        }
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
            boot_args: boot,
            net: Some(NetIface {
                tap: "fc-a1b2c3".into(),
                mac: "3c:fd:fe:12:34:56".into(),
            }),
        }
    }

    fn gnet(choice: crate::cli::NetChoice) -> GuestNet {
        super::super::net::guest_net(33, choice, Some("192.168.5.2"))
    }

    fn args(tz: Option<&str>, epoch: u64) -> String {
        boot_args(tz, epoch, &gnet(crate::cli::NetChoice::Off), false)
    }

    #[test]
    fn boot_args_quiet_only_when_asked() {
        let g = gnet(crate::cli::NetChoice::Off);
        let quiet = boot_args(None, 1, &g, true);
        assert!(quiet.starts_with(BOOT_LINE) && quiet.split(' ').any(|w| w == "quiet"));
        let loud = boot_args(None, 1, &g, false);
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
            let a = boot_args(Some("Europe/Berlin"), 42, &gnet(choice), true);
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
    fn tz_validation() {
        assert!(valid_tz("America/Argentina/Buenos_Aires"));
        assert!(valid_tz("Etc/GMT+3"));
        assert!(!valid_tz("../etc/passwd"));
        assert!(!valid_tz("a b"));
        assert!(!valid_tz(""));
    }
}
