//! Thin wrappers around `limactl` for the Linux host VM that runs Firecracker on macOS.

use std::io;
use std::path::Path;
use std::process::{Command, ExitStatus, Output};

/// Name of the Lima instance Fuuin owns.
pub const INSTANCE: &str = "fuuin";

/// Lifecycle state of a Lima instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LimaState {
    Missing,
    Stopped,
    Running,
    /// Any other raw status (e.g. Broken, Installing).
    Other(String),
}

/// True when `limactl` is found on `PATH`.
pub fn limactl_available() -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|dir| dir.join("limactl").is_file())
}

fn limactl() -> io::Result<Command> {
    if !limactl_available() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "limactl not found on PATH",
        ));
    }
    Ok(Command::new("limactl"))
}

/// Pure parser for `limactl list --json` (JSON Lines) output.
pub(crate) fn parse_state(json_lines: &str, name: &str) -> LimaState {
    for line in json_lines.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        if v.get("name").and_then(|n| n.as_str()) != Some(name) {
            continue;
        }
        return match v.get("status").and_then(|s| s.as_str()) {
            Some("Running") => LimaState::Running,
            Some("Stopped") => LimaState::Stopped,
            Some(other) => LimaState::Other(other.to_string()),
            None => LimaState::Other("unknown".to_string()),
        };
    }
    LimaState::Missing
}

/// Ask `limactl` for the state of instance `name`.
pub fn instance_state(name: &str) -> io::Result<LimaState> {
    let out = limactl()?.args(["list", "--json"]).output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "limactl list failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(parse_state(&String::from_utf8_lossy(&out.stdout), name))
}

/// `limactl start <name>`, with progress shown on the terminal.
pub fn start(name: &str) -> io::Result<()> {
    let status = limactl()?.args(["start", name]).status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "limactl start exited with {status}"
        )))
    }
}

/// Copy a host file into the VM at `dest_in_vm`.
pub fn copy(src: &Path, dest_in_vm: &str) -> io::Result<()> {
    let status = limactl()?
        .arg("copy")
        .arg(src)
        .arg(format!("{INSTANCE}:{dest_in_vm}"))
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "limactl copy exited with {status}"
        )))
    }
}

/// Run `argv` inside the VM, capturing output.
pub fn shell(name: &str, argv: &[&str]) -> io::Result<Output> {
    limactl()?.args(["shell", name, "--"]).args(argv).output()
}

/// Run `argv` inside the VM attached to this terminal.
pub fn shell_interactive(name: &str, argv: &[&str]) -> io::Result<ExitStatus> {
    limactl()?.args(["shell", name, "--"]).args(argv).status()
}

#[cfg(test)]
mod tests {
    use super::*;

    const RUNNING: &str = r#"{"name":"fuuin","status":"Running","arch":"aarch64"}"#;
    const STOPPED: &str = "{\"name\":\"other\",\"status\":\"Running\"}\n{\"name\":\"fuuin\",\"status\":\"Stopped\"}\n";
    const ABSENT: &str = "{\"name\":\"default\",\"status\":\"Running\"}\n";

    #[test]
    fn parses_running() {
        assert_eq!(parse_state(RUNNING, "fuuin"), LimaState::Running);
    }
    #[test]
    fn parses_stopped() {
        assert_eq!(parse_state(STOPPED, "fuuin"), LimaState::Stopped);
    }
    #[test]
    fn parses_absent() {
        assert_eq!(parse_state(ABSENT, "fuuin"), LimaState::Missing);
    }
    #[test]
    fn parses_other_status() {
        let j = r#"{"name":"fuuin","status":"Broken"}"#;
        assert_eq!(parse_state(j, "fuuin"), LimaState::Other("Broken".into()));
    }
    #[test]
    fn parses_empty() {
        assert_eq!(parse_state("", "fuuin"), LimaState::Missing);
    }
}
