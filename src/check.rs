//! `fuuin --check <file>`: hash a file and look it up on VirusTotal.

use std::path::Path;
use std::process::ExitCode;

use crate::hash::sha256_file;
use crate::ui::report::print_report;
use crate::ui::{Phase, banner, error_panel, note, success_panel};
use crate::virustotal::{VtOutcome, lookup};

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

fn json_line(sha256: &str, outcome: &str, error: Option<&str>) {
    let mut v = serde_json::json!({ "sha256": sha256, "outcome": outcome });
    if let Some(e) = error {
        v["error"] = serde_json::Value::String(e.to_string());
    }
    println!("{v}");
}

fn key_notice() {
    success_panel(
        "No VirusTotal key provided",
        &[
            "Get a free key: go to virustotal.com, create an account, then open".to_string(),
            "your profile and copy the API key.".to_string(),
            "Then supply it with either:".to_string(),
            "  --vt-key KEY".to_string(),
            "  env FUUIN_VT_API_KEY=KEY".to_string(),
        ],
    );
}

/// Reports a failed lookup: a failed phase, or a JSON error line.
fn lookup_failed(phase: Option<Phase>, hash: &str, msg: &str, hint: &str) -> ExitCode {
    match phase {
        Some(p) => p.fail(msg, hint),
        None => json_line(hash, "error", Some(msg)),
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
                Some(p) => p.fail(e.to_string(), "Check the path and permissions."),
                None => error_panel(e.to_string(), "Check the path and permissions."),
            }
            return ExitCode::from(1);
        }
    };
    if let Some(p) = phase {
        p.ok_with(hash.clone());
    }

    let Some(key) = resolve_key(vt_key) else {
        if json {
            json_line(&hash, "error", Some("no VirusTotal key provided"));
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
    match rt.block_on(lookup(&key, &hash)) {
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
                json_line(&hash, "unknown", None);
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
        VtOutcome::BadKey => lookup_failed(
            phase,
            &hash,
            "key rejected",
            "VirusTotal returned 401/403. Check the key or generate a new one.",
        ),
        VtOutcome::RateLimited { retry_after_secs } => {
            let mut hint = String::from(
                "The public quota is 4 requests/minute and 500/day. Wait a bit and try again.",
            );
            if let Some(s) = retry_after_secs {
                hint.push_str(&format!(" Retry after {s}s."));
            }
            lookup_failed(phase, &hash, "rate limited", &hint)
        }
        VtOutcome::Network(e) => lookup_failed(
            phase,
            &hash,
            &e,
            "Could not reach VirusTotal. The hash above was computed locally and is still valid.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_key_flag_env_and_blanks() {
        // SAFETY: single test owns this env var.
        unsafe { std::env::remove_var("FUUIN_VT_API_KEY") };
        assert_eq!(resolve_key(None), None);
        assert_eq!(resolve_key(Some("")), None);
        assert_eq!(resolve_key(Some("  ")), None);
        assert_eq!(resolve_key(Some(" flagkey ")).as_deref(), Some("flagkey"));
        unsafe { std::env::set_var("FUUIN_VT_API_KEY", " envkey\n") };
        assert_eq!(resolve_key(None).as_deref(), Some("envkey"));
        assert_eq!(resolve_key(Some("flagkey")).as_deref(), Some("flagkey"));
        assert_eq!(resolve_key(Some("")).as_deref(), Some("envkey"));
        unsafe { std::env::set_var("FUUIN_VT_API_KEY", "   ") };
        assert_eq!(resolve_key(None), None);
        unsafe { std::env::remove_var("FUUIN_VT_API_KEY") };
    }
}
