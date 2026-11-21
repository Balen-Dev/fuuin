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
                "Apple Silicon",
                check_apple_silicon,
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
        ],
        Platform::Linux => vec![
            check(
                "/dev/kvm present and accessible",
                check_dev_kvm,
                "enable virtualization in firmware and add your user to the kvm group: sudo usermod -aG kvm $USER (then log in again)",
            ),
            check("firecracker on PATH", check_firecracker, INSTALL_LINUX),
            check("jailer on PATH", check_jailer, INSTALL_LINUX),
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

fn check_apple_silicon() -> CheckResult {
    if cfg!(target_arch = "aarch64") {
        CheckResult::Pass("aarch64".into())
    } else {
        CheckResult::Fail("not aarch64".into())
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

fn check_dev_kvm() -> CheckResult {
    let p = Path::new("/dev/kvm");
    if !p.exists() {
        return CheckResult::Fail("/dev/kvm does not exist".into());
    }
    match File::open(p) {
        Ok(_) => CheckResult::Pass("accessible".into()),
        Err(e) => CheckResult::Fail(format!("cannot open /dev/kvm: {e}")),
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
                "Apple Silicon",
                "macOS 15 or newer",
                "limactl installed",
                "Lima instance \"fuuin\"",
                "KVM inside Lima",
                "Firecracker in Lima",
                "jailer in Lima",
                "fuuin runner in Lima",
            ]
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
    fn linux_has_three_checks() {
        assert_eq!(checks_for(Platform::Linux).len(), 3);
        assert_eq!(checks_for(Platform::Unsupported).len(), 1);
    }
}
