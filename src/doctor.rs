//! `fuuin --doctor`: checks the sandbox prerequisites and prints the fix for each miss.

use std::fs::File;
use std::path::Path;
use std::process::{Command, ExitCode, Output};

use crate::sandbox::lima::{self, INSTANCE, LimaState};
use crate::ui::{self, Phase};

/// Host platform class for sandbox mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Platform {
    MacOs,
    Linux,
    Unsupported,
}

/// Outcome of a single check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckResult {
    Pass(String),
    Fail(String),
    /// Not applicable or not checkable right now.
    Skip(String),
}

/// A named prerequisite check with the command that fixes it.
pub struct Check {
    pub name: &'static str,
    pub run: fn() -> CheckResult,
    pub fix_hint: &'static str,
}

/// Platform this binary is running on. Intel macOS lacks nested virtualization.
pub fn current_platform() -> Platform {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Platform::MacOs
    } else if cfg!(target_os = "linux") {
        Platform::Linux
    } else {
        Platform::Unsupported
    }
}

/// Hint for the UFW check. It never fails today (see [`check_ufw`]), and
/// it deliberately does not suggest opening UFW's global forward policy:
/// that setting outlives the session and routes for every interface.
pub const UFW_HINT: &str = "nothing to change in UFW: Fuuin adds its own forwarding rules for the session's tap above UFW's and removes them when the session ends";

/// Shown before a `--net` run when UFW's forward policy is DROP.
pub const UFW_DROP_NOTE: &str = "UFW's forward policy is DROP. Fuuin adds its own rules for this session above UFW's, so only the guest's traffic is forwarded; UFW's policy is left as it is.";

/// The fix for an e2fsprogs older than [`crate::distro::E2FSPROGS_MIN`].
const E2FSPROGS_HINT: &str = "upgrade e2fsprogs to 1.47.0 or newer in /usr/sbin, /usr/bin, /sbin or /bin, the only directories the runner searches (Ubuntu 24.04 or later ships it); until then the disk comparison is refused and filesystem.json is left out";
/// The fix when another account or process uses the jail ids.
const JAIL_IDS_HINT: &str = "Firecracker runs as uid/gid 60500 and the sandbox refuses to start while a user, group (local, LDAP or SSSD) or other process has either id; remove or renumber it";

const INSTALL_MAC: &str = "run scripts/install-macos.sh";
const INSTALL_LINUX: &str = "run scripts/install-linux.sh";

fn check(name: &'static str, run: fn() -> CheckResult, fix_hint: &'static str) -> Check {
    Check {
        name,
        run,
        fix_hint,
    }
}

/// The ordered check list for `platform`.
pub fn checks_for(platform: Platform) -> Vec<Check> {
    match platform {
        Platform::MacOs => vec![
            check(
                "Host architecture",
                check_host_arch,
                "sandbox mode needs an M-series Mac (nested virtualization is not available on Intel)",
            ),
            check(
                "macOS 15 or newer",
                check_macos_version,
                "update macOS to 15 or newer (nested virtualization needs it)",
            ),
            check(
                "limactl installed",
                check_limactl,
                "run: brew install lima (or run scripts/install-macos.sh)",
            ),
            check("Lima instance \"fuuin\"", check_instance, INSTALL_MAC),
            check(
                "Lima VM kept apart from the Mac",
                check_lima_isolation,
                "rerun scripts/install-macos.sh, which updates the VM's settings (fuuin __harden-lima)",
            ),
            check(
                "KVM inside Lima",
                check_lima_kvm,
                "the Lima config must enable nestedVirtualization (vz driver, macOS 15+); rerun scripts/install-macos.sh",
            ),
            check("Firecracker in Lima", check_lima_firecracker, INSTALL_MAC),
            check("jailer in Lima", check_lima_jailer, INSTALL_MAC),
            check(
                "Jail uid/gid 60500 unused",
                check_lima_jail_ids,
                JAIL_IDS_HINT,
            ),
            check(
                "fuuin runner in Lima",
                check_lima_runner,
                "rerun scripts/install-macos.sh to rebuild the runner",
            ),
            check(
                "Tools in Lima",
                check_lima_tools,
                "in the VM run: sudo apt install iproute2 iptables e2fsprogs tcpdump util-linux (the runner only looks in /usr/sbin, /usr/bin, /sbin and /bin)",
            ),
            check(
                "e2fsprogs 1.47.0 or newer in Lima",
                check_lima_e2fsprogs,
                E2FSPROGS_HINT,
            ),
            check(
                "Unsaved sessions in the VM",
                check_unsaved_sessions,
                "they stay in the Linux VM under /var/lib/fuuin/sessions; run fuuin --doctor again to retry",
            ),
        ],
        Platform::Linux => vec![
            check(
                "Host architecture",
                check_host_arch,
                "sandbox mode runs on aarch64 and x86_64 Linux hosts with KVM",
            ),
            check(
                "WSL2",
                check_wsl,
                "on Windows, Fuuin runs inside the WSL2 distro as a Linux program (see README, Windows 11)",
            ),
            check(
                "Windows drives private to your user",
                check_wsl_drives,
                WSL_DRIVES_HINT,
            ),
            check(
                "/dev/kvm present and accessible",
                check_dev_kvm,
                "enable virtualization and make /dev/kvm accessible (the message above says how)",
            ),
            check("firecracker on PATH", check_firecracker, INSTALL_LINUX),
            check("jailer on PATH", check_jailer, INSTALL_LINUX),
            check("Jail uid/gid 60500 unused", check_jail_ids, JAIL_IDS_HINT),
            check(
                "Required tools",
                check_required_tools,
                "install the packages listed above with your package manager; the runner only looks in /usr/sbin, /usr/bin, /sbin and /bin",
            ),
            check("e2fsprogs 1.47.0 or newer", check_e2fsprogs, E2FSPROGS_HINT),
            check(
                "Kernel symbol map",
                check_kernel_map,
                "generate the map for this architecture and rebuild fuuin (the message above names the script)",
            ),
            check("UFW forward policy", check_ufw, UFW_HINT),
            check(
                "Leftovers from crashed sessions",
                check_leftovers,
                "the next sandbox run removes leftovers of sessions that are no longer running",
            ),
        ],
        Platform::Unsupported => vec![check(
            "Supported platform",
            check_unsupported,
            "sandbox mode needs Apple Silicon macOS 15+ or Linux with KVM; hash mode (fuuin <file>) still works everywhere",
        )],
    }
}

fn check_unsupported() -> CheckResult {
    CheckResult::Fail("this platform cannot run the sandbox".into())
}

/// The guest runs on the host's architecture; guest artifacts exist for
/// aarch64 and x86_64.
pub fn check_host_arch() -> CheckResult {
    match std::env::consts::ARCH {
        arch @ ("aarch64" | "x86_64") => CheckResult::Pass(arch.into()),
        other => CheckResult::Fail(format!("{other} is not supported")),
    }
}

/// WSL2 shows itself in the kernel release (`microsoft`) or through the
/// interop binfmt entry.
pub fn wsl_from(osrelease: &str, interop_exists: bool) -> bool {
    interop_exists || osrelease.to_ascii_lowercase().contains("microsoft")
}

/// True inside a WSL2 distro.
pub fn is_wsl() -> bool {
    let rel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    wsl_from(
        &rel,
        Path::new("/proc/sys/fs/binfmt_misc/WSLInterop").exists(),
    )
}

fn check_wsl() -> CheckResult {
    if is_wsl() {
        CheckResult::Pass("WSL2: Fuuin runs inside this distro as a Linux program".into())
    } else {
        CheckResult::Skip("not WSL".into())
    }
}

const WSL_DRIVES_HINT: &str = "rerun scripts/install-linux.sh, or put options = \"umask=077\" under [automount] in /etc/wsl.conf, then run wsl --shutdown from Windows and open the distro again";

/// Mount points of Windows drives in `/proc/mounts` text: a source such as
/// `C:\` (written `C:\134`), or a drvfs mount.
pub fn windows_drive_mounts(mounts: &str) -> Vec<String> {
    mounts
        .lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            let (src, at, fstype, opts) = (f.next()?, f.next()?, f.next()?, f.next()?);
            let b = src.as_bytes();
            let drive = b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':';
            (drive || fstype == "drvfs" || opts.contains("aname=drvfs")).then(|| at.to_string())
        })
        .collect()
}

/// The drives in `drives` whose mount point other users can reach.
fn open_drives(drives: &[String]) -> Vec<String> {
    use std::os::unix::fs::PermissionsExt;
    drives
        .iter()
        .filter(|d| {
            std::fs::metadata(d)
                .map(|m| m.permissions().mode() & 0o007 != 0)
                .unwrap_or(true)
        })
        .cloned()
        .collect()
}

/// Inside WSL2, the Windows drives open to every Linux user; empty
/// elsewhere.
pub fn open_windows_drives() -> Vec<String> {
    if !is_wsl() {
        return Vec::new();
    }
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    open_drives(&windows_drive_mounts(&mounts))
}

/// Inside WSL2 every Windows drive should be closed to other Linux users,
/// the jailer's user among them: by default they are open to everyone, so
/// code that escaped Firecracker could read and change the Windows user's
/// files and run Windows programs from them.
fn check_wsl_drives() -> CheckResult {
    if !is_wsl() {
        return CheckResult::Skip("not WSL".into());
    }
    let mounts = std::fs::read_to_string("/proc/mounts").unwrap_or_default();
    let drives = windows_drive_mounts(&mounts);
    if drives.is_empty() {
        return CheckResult::Pass("no Windows drives mounted".into());
    }
    let open = open_drives(&drives);
    if open.is_empty() {
        CheckResult::Pass(format!("{} closed to other users", drives.join(", ")))
    } else {
        CheckResult::Fail(format!("{} open to other users", open.join(", ")))
    }
}

/// What to do about a missing or inaccessible `/dev/kvm`.
pub fn kvm_hint(wsl: bool) -> String {
    if wsl {
        "inside WSL2 /dev/kvm needs nested virtualization, on by default on Windows 11; on Windows 10 add nestedVirtualization=true under [wsl2] in %UserProfile%\\.wslconfig, run wsl --shutdown from Windows and open the distro again. WSL2 distros usually have no kvm group and no udev, so make one rather than opening /dev/kvm to every user: run sudo groupadd -f kvm, sudo usermod -aG kvm $USER, sudo chgrp kvm /dev/kvm and sudo chmod 660 /dev/kvm, then open a new shell; to keep it across restarts add command = chgrp kvm /dev/kvm && chmod 660 /dev/kvm under [boot] in /etc/wsl.conf".to_string()
    } else {
        "enable virtualization in firmware and add your user to the kvm group: sudo usermod -aG kvm $USER (then log in again)".to_string()
    }
}

/// The kernel map compiled in for this architecture must be a real one.
fn check_kernel_map() -> CheckResult {
    use crate::sandbox::runner::evidence::memory::symbols;
    match symbols::embedded() {
        Ok(_) => CheckResult::Pass(symbols::embedded_label()),
        Err(e) => CheckResult::Fail(e),
    }
}

fn macos_major(version: &str) -> Option<u32> {
    version.trim().split('.').next()?.parse().ok()
}

fn check_macos_version() -> CheckResult {
    let out = match Command::new("sw_vers").arg("-productVersion").output() {
        Ok(o) if o.status.success() => o,
        _ => return CheckResult::Fail("could not run sw_vers".into()),
    };
    let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
    match macos_major(&v) {
        Some(m) if m >= 15 => CheckResult::Pass(v),
        Some(_) => CheckResult::Fail(format!("macOS {v}")),
        None => CheckResult::Fail(format!("unparseable version {v:?}")),
    }
}

fn check_limactl() -> CheckResult {
    if lima::limactl_available() {
        CheckResult::Pass("found on PATH".into())
    } else {
        CheckResult::Fail("limactl not on PATH".into())
    }
}

fn instance() -> Result<LimaState, String> {
    lima::instance_state(INSTANCE).map_err(|e| e.to_string())
}

fn check_lima_isolation() -> CheckResult {
    match instance() {
        Ok(LimaState::Running | LimaState::Stopped) => {}
        _ => return CheckResult::Skip("no instance".into()),
    }
    let globals = lima::global_overrides();
    let note = if globals.is_empty() {
        String::new()
    } else {
        let g: Vec<String> = globals.iter().map(|p| p.display().to_string()).collect();
        format!("; Lima also merges {} into it", g.join(" and "))
    };
    match lima::isolation_check(INSTANCE) {
        Ok(p) if p.is_empty() => CheckResult::Pass(format!(
            "no mounts, no port forwards, no agent forwarding{note}"
        )),
        Ok(p) => CheckResult::Fail(format!("{}{note}", p.join(", "))),
        Err(e) => CheckResult::Fail(e.to_string()),
    }
}

fn check_instance() -> CheckResult {
    match instance() {
        Ok(LimaState::Running) => CheckResult::Pass("running".into()),
        Ok(LimaState::Stopped) => CheckResult::Pass("stopped, will start on demand".into()),
        Ok(LimaState::Missing) => CheckResult::Fail("instance missing".into()),
        Ok(LimaState::Other(s)) => CheckResult::Fail(format!("status {s}")),
        Err(e) => CheckResult::Fail(e),
    }
}

/// Run `argv` in the VM, or `Err(Skip)` when the instance is not running.
fn in_vm(argv: &[&str]) -> Result<Output, CheckResult> {
    match instance() {
        Ok(LimaState::Running) => {}
        _ => return Err(CheckResult::Skip("instance not running".into())),
    }
    lima::shell(INSTANCE, argv).map_err(|e| CheckResult::Fail(e.to_string()))
}

/// First non-empty line of a `--version` output. Firecracker also logs an
/// "exiting successfully" line after its version, which is noise here.
fn first_line(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("")
        .to_string()
}

fn version_result(out: Result<Output, CheckResult>, what: &str) -> CheckResult {
    match out {
        Err(r) => r,
        Ok(o) if o.status.success() => {
            CheckResult::Pass(first_line(&String::from_utf8_lossy(&o.stdout)))
        }
        Ok(_) => CheckResult::Fail(format!("{what} not found")),
    }
}

fn check_lima_kvm() -> CheckResult {
    match in_vm(&["test", "-c", "/dev/kvm"]) {
        Err(r) => r,
        Ok(o) if o.status.success() => CheckResult::Pass("/dev/kvm present".into()),
        Ok(_) => CheckResult::Fail("/dev/kvm missing".into()),
    }
}

fn check_lima_firecracker() -> CheckResult {
    version_result(in_vm(&["firecracker", "--version"]), "firecracker")
}

fn check_lima_jailer() -> CheckResult {
    version_result(in_vm(&["jailer", "--version"]), "jailer")
}

fn runner_result(stdout: &str, expected: &str) -> CheckResult {
    let got = stdout.trim();
    if got == expected {
        CheckResult::Pass(format!("version {got}"))
    } else {
        CheckResult::Fail(format!("version {got}, expected {expected}"))
    }
}

fn check_lima_runner() -> CheckResult {
    match in_vm(&["fuuin", "__version"]) {
        Err(r) => r,
        Ok(o) if o.status.success() => {
            runner_result(&String::from_utf8_lossy(&o.stdout), crate::fuuin_version())
        }
        Ok(_) => CheckResult::Fail("fuuin runner not found".into()),
    }
}

/// Result of looking for the runner's tools; `hint` is the install command.
fn tools_result(missing: &[crate::distro::Pkg], distro: &crate::distro::Distro) -> CheckResult {
    if missing.is_empty() {
        return CheckResult::Pass("all present".into());
    }
    let names: Vec<&str> = missing
        .iter()
        .map(|p| crate::distro::package_name(distro, *p))
        .collect();
    let mut msg = format!("missing packages: {}", names.join(", "));
    if let Some(cmd) = crate::distro::install_command(distro, missing) {
        msg.push_str(&format!(" (run: {cmd})"));
    }
    CheckResult::Fail(msg)
}

/// Whether `tool` is in the runner's fixed
/// [`SYSTEM_PATH`](crate::sandbox::runner::SYSTEM_PATH). The runner pins
/// PATH to it, so a tool found only in the user's own PATH (such as
/// /usr/local/bin) would pass here and still be missing in a session.
fn on_path(tool: &str) -> bool {
    crate::distro::find_tool(
        std::ffi::OsStr::new(crate::sandbox::runner::SYSTEM_PATH),
        tool,
    )
    .is_some()
}

/// `script` for `sh -c` in the VM, run with the runner's fixed PATH.
fn with_system_path(script: &str) -> String {
    format!(
        "PATH={}; export PATH; {script}",
        crate::sandbox::runner::SYSTEM_PATH
    )
}

fn check_required_tools() -> CheckResult {
    let distro = crate::distro::detect().unwrap_or(crate::distro::Distro {
        id: String::new(),
        like: Vec::new(),
    });
    let missing = crate::distro::missing(crate::distro::RUNNER_TOOLS, &on_path);
    tools_result(&missing, &distro)
}

fn e2fsprogs_result(r: Result<String, String>) -> CheckResult {
    match r {
        Ok(v) => CheckResult::Pass(v),
        Err(e) => CheckResult::Fail(e),
    }
}

fn check_e2fsprogs() -> CheckResult {
    e2fsprogs_result(crate::distro::e2fsprogs_on_host())
}

fn check_lima_e2fsprogs() -> CheckResult {
    match in_vm(&["sh", "-c", &with_system_path("debugfs -V 2>&1")]) {
        Err(r) => r,
        Ok(o) => e2fsprogs_result(crate::distro::e2fsprogs_check(&String::from_utf8_lossy(
            &o.stdout,
        ))),
    }
}

fn check_ufw() -> CheckResult {
    ufw_result(crate::distro::ufw_state_on_host())
}

/// UFW's forward policy never blocks a session: the runner inserts its own
/// FORWARD rules above UFW's chains. DROP is the safer host setting, so it
/// passes and is not something to change.
fn ufw_result(state: crate::distro::UfwState) -> CheckResult {
    match state {
        crate::distro::UfwState::Drop => {
            CheckResult::Pass("DROP (Fuuin's own rules pass the session's traffic)".into())
        }
        crate::distro::UfwState::Accept => CheckResult::Pass("ACCEPT".into()),
        crate::distro::UfwState::Inactive | crate::distro::UfwState::Unknown => {
            CheckResult::Pass("inactive".into())
        }
    }
}

fn check_lima_tools() -> CheckResult {
    let names: Vec<&str> = crate::distro::RUNNER_TOOLS
        .iter()
        .map(|(n, _)| *n)
        .collect();
    let script = format!(
        "for c in {}; do command -v $c >/dev/null || echo $c; done",
        names.join(" ")
    );
    let out = match in_vm(&["sh", "-c", &with_system_path(&script)]) {
        Err(r) => return r,
        Ok(o) => o,
    };
    let absent: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| l.trim().to_string())
        .collect();
    let ubuntu = crate::distro::Distro {
        id: "ubuntu".into(),
        like: vec!["debian".into()],
    };
    let missing = crate::distro::missing(crate::distro::RUNNER_TOOLS, &|t| {
        !absent.iter().any(|a| a == t)
    });
    tools_result(&missing, &ubuntu)
}

/// The result for recovering `total` sessions, given the failures.
fn recovery_result(total: usize, failures: &[(String, String)]) -> CheckResult {
    match failures.first() {
        None if total == 0 => CheckResult::Pass("none".into()),
        None => CheckResult::Pass(format!("recovered {total}")),
        Some((name, e)) => CheckResult::Fail(format!(
            "recovered {} of {total}; {}: {e}",
            total - failures.len(),
            crate::ui::report::sanitize(name)
        )),
    }
}

/// Exports session folders left in the VM by runs that ended before their
/// export.
fn check_unsaved_sessions() -> CheckResult {
    match instance() {
        Ok(LimaState::Running) => {}
        _ => return CheckResult::Skip("instance not running".into()),
    }
    let names = match crate::sandbox::export::list_unsaved() {
        Ok(n) => n,
        Err(e) => return CheckResult::Fail(e.to_string()),
    };
    let failures: Vec<(String, String)> = names
        .iter()
        .filter_map(|n| {
            crate::sandbox::export::recover_session(n)
                .err()
                // Another fuuin saving it is not a failure.
                .filter(|e| !crate::sandbox::export::is_busy(e))
                .map(|e| (n.clone(), e.to_string()))
        })
        .collect();
    recovery_result(names.len(), &failures)
}

fn check_dev_kvm() -> CheckResult {
    let p = Path::new("/dev/kvm");
    if !p.exists() {
        return CheckResult::Fail(format!("/dev/kvm does not exist; {}", kvm_hint(is_wsl())));
    }
    match File::open(p) {
        Ok(_) => CheckResult::Pass("accessible".into()),
        Err(e) => CheckResult::Fail(format!("cannot open /dev/kvm: {e}; {}", kvm_hint(is_wsl()))),
    }
}

fn host_version(bin: &str) -> CheckResult {
    match Command::new(bin).arg("--version").output() {
        Ok(o) if o.status.success() => {
            CheckResult::Pass(first_line(&String::from_utf8_lossy(&o.stdout)))
        }
        _ => CheckResult::Fail(format!("{bin} not found on PATH")),
    }
}

fn check_firecracker() -> CheckResult {
    host_version("firecracker")
}

fn check_jailer() -> CheckResult {
    host_version("jailer")
}

/// Process names the doctor leaves out of the jail id check: Fuuin's own
/// Firecracker and jailer. Without root it cannot tell them apart from
/// look-alikes; the runner can, and checks again before every session.
const OWN_JAIL_PROCS: [&str; 2] = ["firecracker", "jailer"];

/// The result for what uses the jail ids (see
/// `firecracker::jail_id_conflicts`).
fn jail_ids_result(found: &[String]) -> CheckResult {
    if found.is_empty() {
        CheckResult::Pass("no user, group or other process has them".into())
    } else {
        CheckResult::Fail(crate::ui::report::sanitize(&found.join("; ")))
    }
}

/// Live processes in `/proc/<pid>/status` texts that run with the jail uid
/// or gid and are not named like Fuuin's own. Zombies are left out, as
/// the runner leaves them out: they can no longer act.
fn foreign_jail_procs(statuses: impl Iterator<Item = (String, String)>) -> Vec<String> {
    use crate::sandbox::runner::firecracker::{
        JAIL_GID, JAIL_UID, status_is_zombie, status_name, status_uses_ids,
    };
    statuses
        .filter(|(_, s)| status_uses_ids(s, JAIL_UID, JAIL_GID) && !status_is_zombie(s))
        .filter(|(_, s)| !OWN_JAIL_PROCS.contains(&status_name(s).as_str()))
        .map(|(pid, s)| format!("process {pid} ({}) runs as it", status_name(&s)))
        .collect()
}

fn check_jail_ids() -> CheckResult {
    use crate::sandbox::runner::firecracker::{JAIL_GID, JAIL_UID, nss_conflicts};
    let mut found = match nss_conflicts(JAIL_UID, JAIL_GID) {
        Ok(f) => f,
        Err(e) => return CheckResult::Fail(e.to_string()),
    };
    let statuses = crate::sandbox::runner::session::proc_dirs()
        .into_iter()
        .filter_map(|d| {
            let pid = d.file_name()?.to_string_lossy().into_owned();
            Some((pid, std::fs::read_to_string(d.join("status")).ok()?))
        });
    found.extend(foreign_jail_procs(statuses));
    jail_ids_result(&found)
}

/// Shell for the Lima VM: what NSS knows as the jail ids, then every
/// process's real and effective ids and name.
const LIMA_JAIL_IDS_SCRIPT: &str = "echo P; getent passwd 60500; echo G; getent group 60500; \
     echo S; ps -e -o ruid=,euid=,rgid=,egid=,comm=";

/// What [`LIMA_JAIL_IDS_SCRIPT`]'s output shows using the jail ids.
fn lima_jail_conflicts(out: &str) -> Vec<String> {
    use crate::sandbox::runner::firecracker::{JAIL_GID, JAIL_UID};
    let mut found = Vec::new();
    let mut section = "";
    for line in out.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if matches!(line, "P" | "G" | "S") {
            section = line;
            continue;
        }
        match section {
            "P" | "G" => {
                let name = line.split(':').next().unwrap_or("");
                found.push(if section == "P" {
                    format!("user {name} has uid {JAIL_UID}")
                } else {
                    format!("group {name} has gid {JAIL_GID}")
                });
            }
            "S" => {
                let mut w = line.split_whitespace();
                let ids: Vec<u32> = w.by_ref().take(4).filter_map(|v| v.parse().ok()).collect();
                let comm = w.collect::<Vec<_>>().join(" ");
                let uses = ids.len() == 4
                    && (ids[..2].contains(&JAIL_UID) || ids[2..].contains(&JAIL_GID));
                if uses && !OWN_JAIL_PROCS.contains(&comm.as_str()) {
                    found.push(format!("process {comm} runs as it"));
                }
            }
            _ => {}
        }
    }
    found
}

fn check_lima_jail_ids() -> CheckResult {
    match in_vm(&["sh", "-c", LIMA_JAIL_IDS_SCRIPT]) {
        Err(r) => r,
        Ok(o) => jail_ids_result(&lima_jail_conflicts(&String::from_utf8_lossy(&o.stdout))),
    }
}

/// Reports leftover `fc-*` taps; never asks for sudo and never removes
/// anything (the runner's startup sweep does, as root, once it has proven
/// the session dead).
fn leftover_result(taps: &[String]) -> CheckResult {
    match taps {
        [] => CheckResult::Pass("none".into()),
        [one] => CheckResult::Pass(format!("{one} (the next sandbox run removes it if dead)")),
        many => CheckResult::Pass(format!(
            "{} (the next sandbox run removes them if dead)",
            many.join(", ")
        )),
    }
}

fn check_leftovers() -> CheckResult {
    let names: Vec<String> = std::fs::read_dir("/sys/class/net")
        .map(|rd| {
            rd.flatten()
                .filter_map(|e| e.file_name().into_string().ok())
                .collect()
        })
        .unwrap_or_default();
    let taps: Vec<String> = crate::sandbox::runner::sweep::tap_ids(&names)
        .into_iter()
        .map(|(tap, _)| tap)
        .collect();
    leftover_result(&taps)
}

/// Count (pass, fail, skip) over named results.
pub(crate) fn summarize(results: &[(&str, CheckResult)]) -> (usize, usize, usize) {
    results.iter().fold((0, 0, 0), |(p, f, s), (_, r)| match r {
        CheckResult::Pass(_) => (p + 1, f, s),
        CheckResult::Fail(_) => (p, f + 1, s),
        CheckResult::Skip(_) => (p, f, s + 1),
    })
}

/// Run every check for this platform, print the report, exit 1 on any failure.
pub fn run_doctor() -> ExitCode {
    ui::banner();
    let mut results = Vec::new();
    for c in checks_for(current_platform()) {
        let phase = Phase::start(c.name);
        let result = (c.run)();
        match &result {
            CheckResult::Pass(d) => phase.ok_with(d.clone()),
            CheckResult::Fail(d) => phase.fail(d.clone(), c.fix_hint),
            CheckResult::Skip(d) => {
                drop(phase);
                ui::note(format!("{}: skipped ({d})", c.name));
            }
        }
        results.push((c.name, result));
    }
    let (pass, fail, skip) = summarize(&results);
    ui::note(format!("{pass} passed, {fail} failed, {skip} skipped"));
    if fail == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_drives_are_found_in_proc_mounts() {
        let m = "C:\\134 /mnt/c 9p rw,noatime,dirsync,aname=drvfs;path=C:\\;uid=1000 0 0\n\
                 drvfs /mnt/d drvfs rw 0 0\n\
                 none /mnt/wsl tmpfs rw 0 0\n\
                 /dev/sdc / ext4 rw 0 0\n";
        assert_eq!(windows_drive_mounts(m), ["/mnt/c", "/mnt/d"]);
        assert!(windows_drive_mounts("").is_empty());
    }

    #[test]
    fn summarize_counts() {
        let r = [
            ("a", CheckResult::Pass("x".into())),
            ("b", CheckResult::Fail("y".into())),
            ("c", CheckResult::Skip("z".into())),
            ("d", CheckResult::Pass("x".into())),
        ];
        assert_eq!(summarize(&r), (2, 1, 1));
    }

    #[test]
    fn platform_is_macos_here() {
        if cfg!(target_os = "macos") && cfg!(target_arch = "aarch64") {
            assert_eq!(current_platform(), Platform::MacOs);
        }
    }

    #[test]
    fn macos_checks_in_order() {
        let names: Vec<_> = checks_for(Platform::MacOs).iter().map(|c| c.name).collect();
        assert_eq!(
            names,
            [
                "Host architecture",
                "macOS 15 or newer",
                "limactl installed",
                "Lima instance \"fuuin\"",
                "Lima VM kept apart from the Mac",
                "KVM inside Lima",
                "Firecracker in Lima",
                "jailer in Lima",
                "Jail uid/gid 60500 unused",
                "fuuin runner in Lima",
                "Tools in Lima",
                "e2fsprogs 1.47.0 or newer in Lima",
                "Unsaved sessions in the VM",
            ]
        );
    }

    #[test]
    fn recovery_results() {
        assert_eq!(recovery_result(0, &[]), CheckResult::Pass("none".into()));
        assert_eq!(
            recovery_result(2, &[]),
            CheckResult::Pass("recovered 2".into())
        );
        let r = recovery_result(3, &[("fuuin_x_2026-11-21_10-00-00".into(), "boom".into())]);
        assert_eq!(
            r,
            CheckResult::Fail("recovered 2 of 3; fuuin_x_2026-11-21_10-00-00: boom".into())
        );
    }

    #[test]
    fn first_line_drops_firecracker_exit_log() {
        let out = "Firecracker v1.18.0\n\n2026-11-21T11:28:56.773080911 [anonymous-instance:main] Firecracker exiting successfully. exit_code=0\n";
        assert_eq!(first_line(out), "Firecracker v1.18.0");
        assert_eq!(first_line("\n  Jailer v1.18.0  \n"), "Jailer v1.18.0");
        assert_eq!(first_line(""), "");
    }

    #[test]
    fn e2fsprogs_results() {
        assert_eq!(
            e2fsprogs_result(crate::distro::e2fsprogs_check(
                "debugfs 1.47.0 (5-Feb-2023)\n\tUsing EXT2FS Library version 1.47.0\n"
            )),
            CheckResult::Pass("1.47.0".into())
        );
        assert_eq!(
            e2fsprogs_result(crate::distro::e2fsprogs_check(
                "debugfs 1.46.5 (30-Dec-2021)\n"
            )),
            CheckResult::Fail("e2fsprogs 1.46.5 is older than 1.47.0".into())
        );
    }

    /// The doctor looks for tools only where the runner does: its fixed
    /// PATH, never the user's own.
    #[test]
    fn tools_are_looked_up_on_the_runner_path() {
        let sys = crate::sandbox::runner::SYSTEM_PATH;
        // /bin/sh is in the fixed list on every supported host.
        assert!(on_path("sh"));
        assert!(!on_path("fuuin-no-such-tool"));
        // The VM scripts set the same PATH before they look anything up.
        let script = with_system_path("debugfs -V 2>&1");
        assert_eq!(script, format!("PATH={sys}; export PATH; debugfs -V 2>&1"));
        assert!(!sys.contains("local"));
    }

    #[test]
    fn jail_id_conflicts_in_the_lima_vm() {
        let clean = "P\nG\nS\n    0     0     0     0 systemd\n  501   501   501   501 bash\n60500 60500 60500 60500 firecracker\n";
        assert!(lima_jail_conflicts(clean).is_empty());
        assert_eq!(
            jail_ids_result(&lima_jail_conflicts(clean)),
            CheckResult::Pass("no user, group or other process has them".into())
        );
        let taken = "P\nsvc-ldap:*:60500:60500::/home/svc:/bin/sh\nG\nfc:x:60500:\nS\n\
                     60500 60500  1000  1000 sleep\n 1000  1000 60500 60500 my tool\n\
                     60500 60500 60500 60500 firecracker\n";
        assert_eq!(
            lima_jail_conflicts(taken),
            [
                "user svc-ldap has uid 60500",
                "group fc has gid 60500",
                "process sleep runs as it",
                "process my tool runs as it",
            ]
        );
        assert!(matches!(
            jail_ids_result(&lima_jail_conflicts(taken)),
            CheckResult::Fail(m) if m.contains("svc-ldap") && m.contains("sleep")
        ));
    }

    #[test]
    fn jail_id_conflicts_on_linux_from_proc_status() {
        let st = |name: &str, uid: u32, gid: u32, groups: &str| {
            format!(
                "Name:\t{name}\nPPid:\t1\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n\
                 Gid:\t{gid}\t{gid}\t{gid}\t{gid}\nGroups:\t{groups}\n"
            )
        };
        let procs = vec![
            ("1".to_string(), st("systemd", 0, 0, "")),
            ("20".to_string(), st("firecracker", 60500, 60500, "")),
            ("30".to_string(), st("sleep", 60500, 1000, "")),
            ("40".to_string(), st("bash", 1000, 1000, "27 60500")),
            (
                "50".to_string(),
                st("sleep", 60500, 60500, "")
                    .replace("PPid:", "State:\tZ (zombie)\nThreads:\t1\nPPid:"),
            ),
            // A leader that called pthread_exit: Z, but its threads run on.
            (
                "60".to_string(),
                st("sleep", 60500, 60500, "")
                    .replace("PPid:", "State:\tZ (zombie)\nThreads:\t2\nPPid:"),
            ),
        ];
        assert_eq!(
            foreign_jail_procs(procs.into_iter()),
            [
                "process 30 (sleep) runs as it",
                "process 40 (bash) runs as it",
                "process 60 (sleep) runs as it"
            ]
        );
    }

    #[test]
    fn leftover_results() {
        assert_eq!(leftover_result(&[]), CheckResult::Pass("none".into()));
        assert_eq!(
            leftover_result(&["fc-a1b2c3".to_string()]),
            CheckResult::Pass("fc-a1b2c3 (the next sandbox run removes it if dead)".into())
        );
        assert_eq!(
            leftover_result(&["fc-a1b2c3".to_string(), "fc-00ff00".to_string()]),
            CheckResult::Pass(
                "fc-a1b2c3, fc-00ff00 (the next sandbox run removes them if dead)".into()
            )
        );
    }

    #[test]
    fn ufw_drop_policy_passes_and_is_never_opened() {
        use crate::distro::UfwState;
        assert!(
            matches!(ufw_result(UfwState::Drop), CheckResult::Pass(d) if d.starts_with("DROP"))
        );
        assert_eq!(
            ufw_result(UfwState::Accept),
            CheckResult::Pass("ACCEPT".into())
        );
        assert_eq!(
            ufw_result(UfwState::Inactive),
            CheckResult::Pass("inactive".into())
        );
        assert_eq!(
            ufw_result(UfwState::Unknown),
            CheckResult::Pass("inactive".into())
        );
        for text in [UFW_HINT, UFW_DROP_NOTE] {
            assert!(!text.contains("DEFAULT_FORWARD_POLICY"), "{text}");
            assert!(!text.contains("ACCEPT"), "{text}");
        }
    }

    #[test]
    fn linux_checks_in_order() {
        let names: Vec<_> = checks_for(Platform::Linux).iter().map(|c| c.name).collect();
        assert_eq!(
            names,
            [
                "Host architecture",
                "WSL2",
                "Windows drives private to your user",
                "/dev/kvm present and accessible",
                "firecracker on PATH",
                "jailer on PATH",
                "Jail uid/gid 60500 unused",
                "Required tools",
                "e2fsprogs 1.47.0 or newer",
                "Kernel symbol map",
                "UFW forward policy",
                "Leftovers from crashed sessions",
            ]
        );
        assert_eq!(checks_for(Platform::Unsupported).len(), 1);
    }

    #[test]
    fn host_arch_check_accepts_both_guest_architectures() {
        assert_eq!(
            check_host_arch(),
            CheckResult::Pass(std::env::consts::ARCH.to_string())
        );
        assert!(matches!(std::env::consts::ARCH, "aarch64" | "x86_64"));
    }

    #[test]
    fn wsl_detection() {
        assert!(wsl_from("5.15.167.4-microsoft-standard-WSL2", false));
        assert!(wsl_from("6.6.87.2-Microsoft-standard-WSL2+", false));
        assert!(wsl_from("6.6.0", true));
        assert!(!wsl_from("6.6.0-arch1-1", false));
        assert!(!wsl_from("", false));
        let _ = is_wsl();
    }

    #[test]
    fn kvm_hints() {
        let wsl = kvm_hint(true);
        assert!(wsl.contains(".wslconfig"), "{wsl}");
        assert!(wsl.contains("nestedVirtualization=true"), "{wsl}");
        assert!(wsl.contains("wsl --shutdown"), "{wsl}");
        // A kvm group, never world access.
        assert!(!wsl.contains("666"), "{wsl}");
        assert!(wsl.contains("sudo groupadd -f kvm"), "{wsl}");
        assert!(wsl.contains("usermod -aG kvm"), "{wsl}");
        assert!(
            wsl.contains("chgrp kvm /dev/kvm && chmod 660 /dev/kvm"),
            "{wsl}"
        );
        assert!(wsl.contains("/etc/wsl.conf"), "{wsl}");
        let native = kvm_hint(false);
        assert!(native.contains("usermod -aG kvm"), "{native}");
        assert!(!native.contains(".wslconfig"), "{native}");
    }

    #[test]
    fn kernel_map_check_follows_the_embedded_map() {
        use crate::sandbox::runner::evidence::memory::symbols;
        match check_kernel_map() {
            CheckResult::Pass(s) => {
                assert!(!symbols::embedded_is_placeholder());
                assert_eq!(s, symbols::embedded_label());
            }
            CheckResult::Fail(s) => {
                assert!(symbols::embedded_is_placeholder());
                assert!(s.contains("placeholder"), "{s}");
                assert!(s.contains("guest/make-kernel-symbols-x86.sh"), "{s}");
            }
            CheckResult::Skip(s) => panic!("never skipped: {s}"),
        }
    }
}
