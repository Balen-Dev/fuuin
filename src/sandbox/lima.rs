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

/// Ways the effective config of instance `name` lets the VM reach the Mac,
/// read from `limactl list --json` output. Lima merges
/// `$LIMA_HOME/_config/default.yaml` and `override.yaml` into every
/// instance, so `lima/fuuin.yaml` alone does not decide these settings.
/// Empty when the VM is set up as `lima/fuuin.yaml` asks: no host folders,
/// no extra networks, no agent or X11 forwarding, nothing copied to the Mac
/// and no port forwarded from the VM to the Mac.
pub(crate) fn isolation_problems(json_lines: &str, name: &str) -> Vec<String> {
    use serde_json::Value;
    let Some(cfg) = json_lines
        .lines()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .find(|v| v.get("name").and_then(Value::as_str) == Some(name))
        .map(|v| v.get("config").cloned().unwrap_or(Value::Null))
    else {
        return vec![format!("instance {name:?} not listed")];
    };
    if !cfg.is_object() {
        return vec!["limactl did not report the instance's config".into()];
    }
    let non_empty = |key: &str| match cfg.get(key) {
        None | Some(Value::Null) => false,
        Some(Value::Array(a)) => !a.is_empty(),
        Some(_) => true,
    };
    let mut problems = Vec::new();
    if non_empty("mounts") {
        problems.push("host folders are mounted into the VM (mounts)".into());
    }
    if non_empty("networks") {
        problems.push("extra networks are attached to the VM (networks)".into());
    }
    if non_empty("copyToHost") {
        problems.push("files are copied from the VM to the Mac (copyToHost)".into());
    }
    for key in ["forwardAgent", "forwardX11", "forwardX11Trusted"] {
        if cfg.pointer(&format!("/ssh/{key}")).and_then(Value::as_bool) != Some(false) {
            problems.push(format!("ssh.{key} is not false"));
        }
    }
    if cfg.get("plain").and_then(Value::as_bool) != Some(true) {
        let rules = cfg.get("portForwards").and_then(Value::as_array);
        let rules = rules.map(Vec::as_slice).unwrap_or_default();
        if rules
            .iter()
            .any(|r| r.get("ignore").and_then(Value::as_bool) != Some(true))
        {
            problems.push("a port forward rule forwards VM ports to the Mac (portForwards)".into());
        }
        if !rules.iter().any(ignores_every_port) {
            problems.push(
                "no rule stops VM ports from being forwarded to the Mac (portForwards)".into(),
            );
        }
    }
    problems
}

/// True for a port forward rule that ignores every TCP and UDP port on every
/// guest address, as `lima/fuuin.yaml` writes it.
fn ignores_every_port(rule: &serde_json::Value) -> bool {
    use serde_json::Value;
    let range = rule.get("guestPortRange").and_then(Value::as_array);
    let range: Option<Vec<u64>> = range.map(|r| r.iter().filter_map(Value::as_u64).collect());
    rule.get("ignore").and_then(Value::as_bool) == Some(true)
        && rule.get("guestIP").and_then(Value::as_str) == Some("0.0.0.0")
        && rule.get("guestIPMustBeZero").and_then(Value::as_bool) != Some(true)
        && rule.get("proto").and_then(Value::as_str) == Some("any")
        && matches!(range.as_deref(), None | Some([1, 65535]))
}

/// Ask `limactl` how instance `name` is set up and return what lets it reach
/// the Mac (see [`isolation_problems`]).
pub fn isolation_check(name: &str) -> io::Result<Vec<String>> {
    let out = limactl()?.args(["list", "--json"]).output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "limactl list failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(isolation_problems(
        &String::from_utf8_lossy(&out.stdout),
        name,
    ))
}

/// yq expression for `limactl edit --set` that writes the isolation settings
/// of `lima/fuuin.yaml` into an instance made from an older template.
pub const HARDEN_SET: &str = r#".mounts = [] | del(.networks) | del(.copyToHost) | .ssh.loadDotSSHPubKeys = false | .ssh.forwardAgent = false | .ssh.forwardX11 = false | .ssh.forwardX11Trusted = false | .portForwards = [{"guestIP": "0.0.0.0", "guestIPMustBeZero": false, "guestPortRange": [1, 65535], "proto": "any", "ignore": true}]"#;

fn limactl_ok(args: &[&str]) -> io::Result<()> {
    let out = limactl()?.args(args).output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "limactl {} failed: {}",
            args.first().copied().unwrap_or(""),
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

/// Bring instance `name` to the isolation settings of `lima/fuuin.yaml` when
/// [`isolation_check`] finds it open to the Mac: stop it if running, rewrite
/// its settings with [`HARDEN_SET`], and start it again if it was running.
/// Returns what was found before (empty when nothing had to change) or an
/// error naming what is still open, for example a mount that comes from a
/// global `_config/override.yaml` the instance file cannot remove.
pub fn harden(name: &str) -> io::Result<Vec<String>> {
    let before = isolation_check(name)?;
    if before.is_empty() {
        return Ok(before);
    }
    let was_running = instance_state(name)? == LimaState::Running;
    if was_running {
        limactl_ok(&["stop", name])?;
    }
    let edited = limactl_ok(&["edit", "--tty=false", name, "--set", HARDEN_SET]);
    if was_running {
        // Start again even when the edit failed, so the VM is left as found.
        start(name, false)?;
    }
    edited?;
    let after = isolation_check(name)?;
    if after.is_empty() {
        return Ok(before);
    }
    let globals: Vec<String> = global_overrides()
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    let hint = if globals.is_empty() {
        String::new()
    } else {
        format!(
            " (Lima merges {} into every instance; remove these settings there)",
            globals.join(" and ")
        )
    };
    Err(io::Error::other(format!(
        "the Lima VM is still open to the Mac after the update: {}{hint}",
        after.join(", ")
    )))
}

/// Global Lima config files that are merged into every instance. Their
/// settings reach the Fuuin VM too, so their presence is worth a look.
pub fn global_overrides() -> Vec<std::path::PathBuf> {
    let home = std::env::var_os("LIMA_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| Path::new(&h).join(".lima")));
    let Some(home) = home else {
        return Vec::new();
    };
    ["default.yaml", "override.yaml"]
        .iter()
        .map(|f| home.join("_config").join(f))
        .filter(|p| p.exists())
        .collect()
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
    fn listed(config: &str) -> String {
        format!(
            "{{\"name\":\"other\",\"config\":{{}}}}\n{{\"name\":\"fuuin\",\"config\":{config}}}\n"
        )
    }
    const SSH_OFF: &str =
        r#""ssh":{"forwardAgent":false,"forwardX11":false,"forwardX11Trusted":false}"#;
    const IGNORE_ALL: &str = r#"{"guestIP":"0.0.0.0","guestIPMustBeZero":false,"guestPortRange":[1,65535],"hostIP":"127.0.0.1","proto":"any","ignore":true}"#;

    #[test]
    fn hardened_config_has_no_problems() {
        let c =
            format!(r#"{{"mounts":null,"networks":[],{SSH_OFF},"portForwards":[{IGNORE_ALL}]}}"#);
        assert_eq!(
            isolation_problems(&listed(&c), "fuuin"),
            Vec::<String>::new()
        );
        let plain = format!(r#"{{{SSH_OFF},"plain":true}}"#);
        assert_eq!(
            isolation_problems(&listed(&plain), "fuuin"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn each_opening_to_the_mac_is_reported() {
        // Lima's defaults: every port forwarded, nothing else.
        let c = format!(r#"{{{SSH_OFF},"portForwards":null}}"#);
        let p = isolation_problems(&listed(&c), "fuuin");
        assert_eq!(p.len(), 1);
        assert!(p[0].starts_with("no rule stops"));

        // An override.yaml rule comes first and forwards a port.
        let fwd = r#"{"guestPort":8080,"hostPort":8080}"#;
        let c = format!(
            r#"{{"mounts":[{{"location":"~","writable":true}}],"networks":[{{"lima":"shared"}}],"copyToHost":[{{"guest":"/x","host":"/y"}}],"ssh":{{"forwardAgent":true}},"portForwards":[{fwd},{IGNORE_ALL}]}}"#
        );
        let p = isolation_problems(&listed(&c), "fuuin").join("\n");
        for want in [
            "mounts",
            "networks",
            "copyToHost",
            "ssh.forwardAgent",
            "ssh.forwardX11 ",
            "ssh.forwardX11Trusted",
            "forwards VM ports",
        ] {
            assert!(p.contains(want), "{want} missing from {p}");
        }
        assert!(!p.contains("no rule stops"));

        // A narrower ignore rule is not enough.
        for narrow in [
            IGNORE_ALL.replace("0.0.0.0", "127.0.0.1"),
            IGNORE_ALL.replace("\"any\"", "\"tcp\""),
            IGNORE_ALL.replace("65535", "1024"),
            IGNORE_ALL.replace("\"guestIPMustBeZero\":false", "\"guestIPMustBeZero\":true"),
        ] {
            let c = format!(r#"{{{SSH_OFF},"portForwards":[{narrow}]}}"#);
            let p = isolation_problems(&listed(&c), "fuuin");
            assert_eq!(p.len(), 1, "{narrow}: {p:?}");
        }
    }

    #[test]
    fn missing_instance_or_config_is_a_problem() {
        assert_eq!(isolation_problems("", "fuuin").len(), 1);
        assert_eq!(isolation_problems(r#"{"name":"fuuin"}"#, "fuuin").len(), 1);
        // ssh settings absent mean Lima did not report them as off.
        assert_eq!(
            isolation_problems(
                &listed(&format!(r#"{{"portForwards":[{IGNORE_ALL}]}}"#)),
                "fuuin"
            )
            .len(),
            3
        );
    }

    #[test]
    fn shipped_template_passes_the_check() {
        // lima/fuuin.yaml must carry every setting the check asks for.
        let y = include_str!("../../lima/fuuin.yaml");
        for want in [
            "mounts: []",
            "guestIP: \"0.0.0.0\"",
            "guestIPMustBeZero: false",
            "guestPortRange: [1, 65535]",
            "proto: any",
            "ignore: true",
            "forwardAgent: false",
            "forwardX11: false",
            "forwardX11Trusted: false",
        ] {
            assert!(y.contains(want), "{want}");
        }
        assert!(!y.contains("\nnetworks:") && !y.contains("copyToHost"));
    }

    #[test]
    fn harden_set_writes_what_the_check_asks_for() {
        for want in [
            ".mounts = []",
            "del(.networks)",
            "del(.copyToHost)",
            ".ssh.forwardAgent = false",
            ".ssh.forwardX11 = false",
            ".ssh.forwardX11Trusted = false",
            r#""guestIP": "0.0.0.0""#,
            r#""guestIPMustBeZero": false"#,
            r#""guestPortRange": [1, 65535]"#,
            r#""proto": "any""#,
            r#""ignore": true"#,
        ] {
            assert!(HARDEN_SET.contains(want), "{want}");
        }
    }
    #[test]
    fn parses_empty() {
        assert_eq!(parse_state("", "fuuin"), LimaState::Missing);
    }
}
