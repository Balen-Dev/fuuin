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

/// The fix for UFW dropping forwarded packets.
pub const UFW_HINT: &str = "set DEFAULT_FORWARD_POLICY=\"ACCEPT\" in /etc/default/ufw and run sudo ufw reload, or run the sandbox with --no-net";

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
                "fuuin runner in Lima",
                check_lima_runner,
                "rerun scripts/install-macos.sh to rebuild the runner",
            ),
            check(
                "Tools in Lima",
                check_lima_tools,
                "in the VM run: sudo apt install iproute2 iptables e2fsprogs tcpdump util-linux",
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
            check(
                "Required tools",
                check_required_tools,
                "install the packages listed above with your package manager",
            ),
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
        "inside WSL2 /dev/kvm needs nested virtualization, on by default on Windows 11; on Windows 10 add nestedVirtualization=true under [wsl2] in %UserProfile%\\.wslconfig, run wsl --shutdown from Windows and open the distro again. WSL2 distros usually have no kvm group and no udev: run sudo chmod 666 /dev/kvm, and to keep it across restarts add command = chmod 666 /dev/kvm under [boot] in /etc/wsl.conf".to_string()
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

fn on_path(tool: &str) -> bool {
    let mut dirs: Vec<std::path::PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    dirs.extend(["/usr/sbin", "/sbin"].map(std::path::PathBuf::from));
    dirs.iter().any(|d| d.join(tool).is_file())
}

fn check_required_tools() -> CheckResult {
    let distro = crate::distro::detect().unwrap_or(crate::distro::Distro {
        id: String::new(),
        like: Vec::new(),
    });
    let missing = crate::distro::missing(crate::distro::RUNNER_TOOLS, &on_path);
    tools_result(&missing, &distro)
}

fn check_ufw() -> CheckResult {
    match crate::distro::ufw_state_on_host() {
        crate::distro::UfwState::Drop => CheckResult::Fail("DROP".into()),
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
    let out = match in_vm(&["sh", "-c", &script]) {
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
            crate::sandbox::export::export_session(n)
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
                "fuuin runner in Lima",
                "Tools in Lima",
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
                "Required tools",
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
        assert!(wsl.contains("chmod 666 /dev/kvm"), "{wsl}");
        assert!(wsl.contains("/etc/wsl.conf"), "{wsl}");
        assert!(!wsl.contains("usermod"), "{wsl}");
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
