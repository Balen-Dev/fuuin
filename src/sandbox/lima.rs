//! Thin wrappers around `limactl` for the Linux host VM that runs Firecracker on macOS.

use std::io::{self, Write};
use std::path::Path;
use std::process::{Child, Command, ExitStatus, Output, Stdio};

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

/// Failure text for `limactl start`: the last 20 non-empty lines of the
/// captured output, sanitized (Lima echoes VM serial output).
pub(crate) fn start_failure_message(status: &str, captured: &str) -> String {
    let lines: Vec<&str> = captured.lines().filter(|l| !l.trim().is_empty()).collect();
    let tail: Vec<String> = lines[lines.len().saturating_sub(20)..]
        .iter()
        .map(|l| crate::ui::report::sanitize(l))
        .collect();
    format!(
        "limactl start exited with {status}; last lines:\n{}",
        tail.join("\n")
    )
}

/// Captured stdout then stderr, with a line break between them when stdout
/// does not end with one, so its last line and stderr's first stay apart.
fn join_captured(stdout: &str, stderr: &str) -> String {
    if stdout.is_empty() || stdout.ends_with('\n') {
        format!("{stdout}{stderr}")
    } else {
        format!("{stdout}\n{stderr}")
    }
}

/// `limactl start <name>`. Output is captured and shown only on failure,
/// unless `verbose`, which inherits stdio.
pub fn start(name: &str, verbose: bool) -> io::Result<()> {
    let mut cmd = limactl()?;
    cmd.args(["start", name]);
    if verbose {
        let status = cmd.status()?;
        return if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "limactl start exited with {status}"
            )))
        };
    }
    let out = cmd.output()?;
    if out.status.success() {
        return Ok(());
    }
    let captured = join_captured(
        &String::from_utf8_lossy(&out.stdout),
        &String::from_utf8_lossy(&out.stderr),
    );
    Err(io::Error::other(start_failure_message(
        &out.status.to_string(),
        &captured,
    )))
}

/// Copy the host file `src` into VM `name` at `dest_in_vm`. `--` keeps a
/// source path that starts with `-` from being read as a flag. A host path
/// containing `:` would be read as `<instance>:<path>`; callers reject it.
pub fn copy(name: &str, src: &Path, dest_in_vm: &str) -> io::Result<()> {
    let status = limactl()?
        .args(["copy", "--"])
        .arg(src)
        .arg(format!("{name}:{dest_in_vm}"))
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "limactl copy exited with {status}"
        )))
    }
}

fn shell_cmd(name: &str, argv: &[&str]) -> io::Result<Command> {
    let mut c = limactl()?;
    // The VM has no host mounts, so the host's cwd never exists there.
    c.args(["shell", "--workdir", "/", name, "--"]).args(argv);
    Ok(c)
}

/// Run `argv` inside the VM, capturing output.
pub fn shell(name: &str, argv: &[&str]) -> io::Result<Output> {
    shell_cmd(name, argv)?.stdin(Stdio::null()).output()
}

/// Run `argv` inside the VM with `input` on its stdin (over ssh, never on a
/// command line), capturing output.
pub fn shell_with_stdin(name: &str, argv: &[&str], input: &[u8]) -> io::Result<Output> {
    let mut child = shell_cmd(name, argv)?
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let written = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("no stdin pipe"))
        .and_then(|mut s| s.write_all(input));
    let out = child.wait_with_output()?;
    written.map(|()| out)
}

/// Run `argv` inside the VM with its stdout and stderr piped to the caller
/// and stdin closed, for output too large to buffer.
pub fn shell_stream(name: &str, argv: &[&str]) -> io::Result<Child> {
    shell_cmd(name, argv)?
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
}

/// Run `argv` inside the VM attached to this terminal.
pub fn shell_interactive(name: &str, argv: &[&str]) -> io::Result<ExitStatus> {
    shell_cmd(name, argv)?.status()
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
    fn start_failure_shows_last_20_lines() {
        let mut lines: Vec<String> = (1..=30).map(|i| format!("l{i}")).collect();
        lines.push(String::new());
        lines[20] = "\x1b[31mred".to_string();
        let msg = start_failure_message("exit status: 1", &lines.join("\n"));
        assert!(msg.starts_with("limactl start exited with exit status: 1; last lines:\n"));
        assert!(msg.contains("l11") && msg.contains("l30"));
        assert!(!msg.contains("l10\n"));
        assert_eq!(msg.lines().count(), 21);
        assert!(msg.contains("red") && !msg.contains('\x1b'));
    }
    #[test]
    fn captured_output_joins_on_a_line_break() {
        assert_eq!(
            join_captured("out last", "err first\n"),
            "out last\nerr first\n"
        );
        assert_eq!(join_captured("out\n", "err"), "out\nerr");
        assert_eq!(join_captured("", "err"), "err");
        assert_eq!(join_captured("out", ""), "out\n");
    }
    #[test]
    fn parses_empty() {
        assert_eq!(parse_state("", "fuuin"), LimaState::Missing);
    }
}
