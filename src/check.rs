//! `fuuin --check <file>`: hash a file and look it up on VirusTotal.

use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::hash::sha256_file;
use crate::ui::report::print_report;
use crate::ui::vt_rail::FileFacts;
use crate::ui::{Phase, banner, error_panel, note, success_panel};
use crate::virustotal::{Report, VtOutcome, lookup};

const ENV_KEY: &str = "FUUIN_VT_API_KEY";

fn non_empty(s: &str) -> Option<String> {
    let t = s.trim();
    (!t.is_empty()).then(|| t.to_string())
}

/// Flag first, then `FUUIN_VT_API_KEY`; trimmed, empty counts as absent.
pub fn resolve_key(flag: Option<&str>) -> Option<String> {
    flag.and_then(non_empty)
        .or_else(|| std::env::var(ENV_KEY).ok().as_deref().and_then(non_empty))
}

fn json_line(sha256: &str, outcome: &str, error: Option<&str>) -> String {
    let mut v = serde_json::json!({ "sha256": sha256, "outcome": outcome });
    if let Some(e) = error {
        v["error"] = serde_json::Value::String(e.to_string());
    }
    v.to_string()
}

/// A `Found` report must describe the file we hashed; otherwise it is an error.
fn verify_hash(outcome: VtOutcome, local: &str) -> VtOutcome {
    match outcome {
        VtOutcome::Found(r) if !r.sha256.eq_ignore_ascii_case(local) => {
            VtOutcome::Network("response hash mismatch".to_string())
        }
        other => other,
    }
}

const HINT_PATH: &str = "Check the path and permissions.";
/// The hint on a `Failed` lookup whose key VirusTotal rejected.
pub const HINT_BAD_KEY: &str = "VirusTotal returned 401/403. Check the key or generate a new one.";
pub const HINT_NETWORK: &str =
    "Could not reach VirusTotal. The hash above was computed locally and is still valid.";

fn rate_limit_hint(retry_after_secs: Option<u64>) -> String {
    let mut hint = String::from(
        "The public quota is 4 requests/minute and 500/day. Wait a bit and try again.",
    );
    if let Some(s) = retry_after_secs {
        hint.push_str(&format!(" Retry after {s}s."));
    }
    hint
}

/// Outcome of one reusable hash + VirusTotal lookup.
pub enum CheckResult {
    Found {
        report: Report,
        facts: FileFacts,
        elapsed: Duration,
    },
    Unknown {
        sha256: String,
        elapsed: Duration,
    },
    /// No key: the file was hashed and no lookup was made.
    HashOnly {
        sha256: String,
    },
    Failed {
        sha256: Option<String>,
        msg: String,
        hint: String,
    },
    Cancelled,
}

fn lookup_blocking(file: &Path, key: &str) -> CheckResult {
    let start = Instant::now();
    let hash = match sha256_file(file) {
        Ok(h) => h,
        Err(e) => {
            return CheckResult::Failed {
                sha256: None,
                msg: e.to_string(),
                hint: HINT_PATH.to_string(),
            };
        }
    };
    if key.is_empty() {
        return CheckResult::HashOnly { sha256: hash };
    }
    let failed = |msg: &str, hint: &str| CheckResult::Failed {
        sha256: Some(hash.clone()),
        msg: msg.to_string(),
        hint: hint.to_string(),
    };
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => return failed(&e.to_string(), "Could not start the async runtime."),
    };
    match verify_hash(rt.block_on(lookup(key, &hash)), &hash) {
        VtOutcome::Found(report) => {
            let facts = FileFacts {
                name: file
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default(),
                size: std::fs::metadata(file).map(|m| m.len()).unwrap_or(0),
            };
            CheckResult::Found {
                report,
                facts,
                elapsed: start.elapsed(),
            }
        }
        VtOutcome::Unknown => CheckResult::Unknown {
            sha256: hash,
            elapsed: start.elapsed(),
        },
        VtOutcome::BadKey => failed("key rejected", HINT_BAD_KEY),
        VtOutcome::RateLimited { retry_after_secs } => {
            failed("rate limited", &rate_limit_hint(retry_after_secs))
        }
        VtOutcome::Network(e) => failed(&e, HINT_NETWORK),
    }
}

/// Hashes `file` and looks it up (an empty `key` hashes only). Runs on a
/// worker thread; the caller polls `cancel` every 50 ms and, once it is set,
/// returns `Cancelled` and leaves the worker detached.
pub fn lookup_file(file: &Path, key: &str, cancel: &AtomicBool) -> CheckResult {
    if cancel.load(Ordering::SeqCst) {
        return CheckResult::Cancelled;
    }
    let (tx, rx) = mpsc::channel();
    let (file, key) = (file.to_path_buf(), key.to_string());
    std::thread::spawn(move || {
        let _ = tx.send(lookup_blocking(&file, &key));
    });
    loop {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(r) => return r,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if cancel.load(Ordering::SeqCst) {
                    return CheckResult::Cancelled;
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return CheckResult::Failed {
                    sha256: None,
                    msg: "lookup worker stopped unexpectedly".to_string(),
                    hint: "Try again.".to_string(),
                };
            }
        }
    }
}

fn key_notice() {
    success_panel(
        "No VirusTotal key provided",
        &[
            "Get a free key: go to virustotal.com, create an account, then open".to_string(),
            "your profile and copy the API key.".to_string(),
            "Then supply it with either:".to_string(),
            "  --vt-key-file FILE (a file only you can read)".to_string(),
            "  env FUUIN_VT_API_KEY=KEY".to_string(),
        ],
    );
}

/// Reports a failed lookup: a failed phase, or a JSON error line.
fn lookup_failed(phase: Option<Phase>, hash: &str, msg: &str, hint: &str) -> ExitCode {
    match phase {
        Some(p) => p.fail(msg, hint),
        None => println!("{}", json_line(hash, "error", Some(msg))),
    }
    ExitCode::from(1)
}

pub fn run_check(file: &Path, vt_key: Option<&str>, json: bool) -> ExitCode {
    if !json {
        banner();
    }
    let phase = (!json).then(|| Phase::start("Computing SHA-256"));
    let hash = match sha256_file(file) {
        Ok(h) => h,
        Err(e) => {
            match phase {
                Some(p) => p.fail(e.to_string(), HINT_PATH),
                None => error_panel(e.to_string(), HINT_PATH),
            }
            return ExitCode::from(1);
        }
    };
    if let Some(p) = phase {
        p.ok_with(hash.clone());
    }

    let Some(key) = resolve_key(vt_key) else {
        if json {
            println!("{}", json_line(&hash, "no_key", None));
        } else {
            note(format!("SHA-256: {hash}"));
            key_notice();
        }
        return ExitCode::SUCCESS;
    };

    let phase = (!json).then(|| Phase::start("Querying VirusTotal"));
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            return lookup_failed(
                phase,
                &hash,
                &e.to_string(),
                "Could not start the async runtime.",
            );
        }
    };
    match verify_hash(rt.block_on(lookup(&key, &hash)), &hash) {
        VtOutcome::Found(report) => {
            if json {
                match serde_json::to_string_pretty(&report) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        error_panel(e.to_string(), "Could not serialize the report.");
                        return ExitCode::from(1);
                    }
                }
            } else {
                if let Some(p) = phase {
                    p.ok();
                }
                print_report(&report);
            }
            ExitCode::SUCCESS
        }
        VtOutcome::Unknown => {
            if json {
                println!("{}", json_line(&hash, "unknown", None));
            } else {
                if let Some(p) = phase {
                    p.ok_with("no record");
                }
                note(format!(
                    "This hash is unknown to VirusTotal. Try: fuuin --sandbox {}",
                    file.display()
                ));
            }
            ExitCode::SUCCESS
        }
        VtOutcome::BadKey => lookup_failed(phase, &hash, "key rejected", HINT_BAD_KEY),
        VtOutcome::RateLimited { retry_after_secs } => lookup_failed(
            phase,
            &hash,
            "rate limited",
            &rate_limit_hint(retry_after_secs),
        ),
        VtOutcome::Network(e) => lookup_failed(phase, &hash, &e, HINT_NETWORK),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ENV: &str = "FUUIN_VT_API_KEY";

    /// Restores the prior value of the env var on drop, even on panic.
    struct EnvGuard(Option<std::ffi::OsString>);

    impl Drop for EnvGuard {
        fn drop(&mut self) {
            // SAFETY: this is the only test touching FUUIN_VT_API_KEY; the
            // restore is guaranteed by this guard running on every exit path.
            unsafe {
                match self.0.take() {
                    Some(v) => std::env::set_var(ENV, v),
                    None => std::env::remove_var(ENV),
                }
            }
        }
    }

    #[test]
    fn resolve_key_flag_env_and_blanks() {
        let _guard = EnvGuard(std::env::var_os(ENV));
        // SAFETY: only test touching this variable; `_guard` restores it.
        unsafe { std::env::remove_var(ENV) };
        assert_eq!(resolve_key(None), None);
        assert_eq!(resolve_key(Some("")), None);
        assert_eq!(resolve_key(Some("  ")), None);
        assert_eq!(resolve_key(Some(" flagkey ")).as_deref(), Some("flagkey"));
        // SAFETY: only test touching this variable; `_guard` restores it.
        unsafe { std::env::set_var(ENV, " envkey\n") };
        assert_eq!(resolve_key(None).as_deref(), Some("envkey"));
        assert_eq!(resolve_key(Some("flagkey")).as_deref(), Some("flagkey"));
        assert_eq!(resolve_key(Some("")).as_deref(), Some("envkey"));
        // SAFETY: only test touching this variable; `_guard` restores it.
        unsafe { std::env::set_var(ENV, "   ") };
        assert_eq!(resolve_key(None), None);
    }

    #[test]
    fn json_outcome_labels() {
        let v = |s: String| serde_json::from_str::<serde_json::Value>(&s).unwrap();
        let nk = v(json_line("abc", "no_key", None));
        assert_eq!(nk["outcome"], "no_key");
        assert_eq!(nk["sha256"], "abc");
        assert!(nk.get("error").is_none());
        assert_eq!(v(json_line("abc", "unknown", None))["outcome"], "unknown");
        let e = v(json_line("abc", "error", Some("boom")));
        assert_eq!(e["outcome"], "error");
        assert_eq!(e["error"], "boom");
    }

    #[test]
    fn hash_mismatch_becomes_network_error() {
        let report = |h: &str| crate::virustotal::Report {
            sha256: h.to_string(),
            malicious: 0,
            suspicious: 0,
            undetected: 0,
            total_engines: 0,
            type_description: None,
            names: vec![],
            first_seen: None,
            last_seen: None,
            detections: vec![],
            undetected_engines: vec![],
        };
        assert_eq!(
            verify_hash(VtOutcome::Found(report("AB")), "ab"),
            VtOutcome::Found(report("AB"))
        );
        assert_eq!(
            verify_hash(VtOutcome::Found(report("cd")), "ab"),
            VtOutcome::Network("response hash mismatch".into())
        );
        assert_eq!(verify_hash(VtOutcome::Unknown, "ab"), VtOutcome::Unknown);
    }

    fn temp_file(tag: &str, bytes: &[u8]) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("fuuin-check-{}-{tag}", std::process::id()));
        std::fs::write(&p, bytes).unwrap();
        p
    }

    #[test]
    fn cancelled_lookup_returns_cancelled() {
        let p = temp_file("cancel", b"abc");
        let cancel = std::sync::atomic::AtomicBool::new(true);
        let t = std::time::Instant::now();
        let r = lookup_file(&p, "k", &cancel);
        assert!(matches!(r, CheckResult::Cancelled));
        assert!(t.elapsed() < std::time::Duration::from_secs(1));
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn empty_key_hashes_only() {
        let p = temp_file("empty", b"abc");
        let cancel = std::sync::atomic::AtomicBool::new(false);
        match lookup_file(&p, "", &cancel) {
            CheckResult::HashOnly { sha256 } => assert_eq!(
                sha256,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
            ),
            _ => panic!("expected HashOnly"),
        }
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn missing_file_is_failed_with_path_hint() {
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let p = std::env::temp_dir().join("fuuin-check-definitely-missing");
        match lookup_file(&p, "k", &cancel) {
            CheckResult::Failed { sha256, hint, .. } => {
                assert_eq!(sha256, None);
                assert_eq!(hint, "Check the path and permissions.");
            }
            _ => panic!("expected Failed"),
        }
    }
}
