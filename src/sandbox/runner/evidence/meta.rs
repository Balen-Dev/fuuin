//! `meta.json`: the per-session summary written into the evidence folder.

use super::fsdiff;
use super::guest::{GUEST_FILES, GUEST_REPORTED, SYSCALLS_FILE};
use super::transcript::is_shutdown_command;
use crate::sandbox::runner::console::ExitReason;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitStatus;

/// `source` of a file the host observed itself. The guest helper's files
/// are [`super::guest::GUEST_REPORTED`] instead.
pub const HOST_OBSERVED: &str = "host-observed";

/// `accuracy` of `syscalls.jsonl`.
pub const SYSCALLS_ACCURACY: &str = "sample process tree only; see guest.json for caps and gaps";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SampleMeta {
    pub name: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettingsMeta {
    /// `"on"` or `"off"`.
    pub net: String,
    pub user: String,
    pub hostname: String,
    pub lived_in: bool,
    pub cpus: u32,
    pub mem_mib: u32,
    pub disk_gib: u32,
    /// `"off"`, `"end"` or `"every=N"`; absent in older sessions.
    #[serde(default = "memory_check_off")]
    pub memory_check: String,
}

fn memory_check_off() -> String {
    "off".to_string()
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EndMeta {
    pub reason: String,
    pub unexpected: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileMeta {
    pub bytes: u64,
    pub source: String,
    pub format: String,
    pub accuracy: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    pub fuuin_version: String,
    /// The guest's architecture (the host's: `aarch64` or `x86_64`), which
    /// names the syscall table `syscalls.jsonl` uses. Empty in sessions
    /// written before it was recorded.
    #[serde(default)]
    pub arch: String,
    pub session_id: String,
    pub name: String,
    pub sample: SampleMeta,
    pub started: String,
    pub ended: Option<String>,
    pub settings: SettingsMeta,
    pub end: Option<EndMeta>,
    pub files: BTreeMap<String, FileMeta>,
    pub notes: Vec<String>,
}

/// The `format` of a file in the folder, from its extension.
pub fn format_of(file_name: &str) -> &'static str {
    let ext = file_name.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    match ext {
        "log" => "text",
        "jsonl" => "jsonl",
        "json" => "json",
        e if e.starts_with("pcap") => "pcap",
        _ => "text",
    }
}

/// The `meta.json` entry for one file in the folder: guest files are
/// [`GUEST_REPORTED`], every other one [`HOST_OBSERVED`].
pub fn file_meta(name: &str, bytes: u64) -> FileMeta {
    let source = if GUEST_FILES.contains(&name) {
        GUEST_REPORTED
    } else {
        HOST_OBSERVED
    };
    let accuracy = match name {
        n if n == fsdiff::FILE_NAME => Some(fsdiff::ACCURACY),
        n if n == SYSCALLS_FILE => Some(SYSCALLS_ACCURACY),
        _ => None,
    };
    FileMeta {
        bytes,
        source: source.to_string(),
        format: format_of(name).to_string(),
        accuracy: accuracy.map(String::from),
    }
}

/// The `files` map of `meta.json` from the folder's file sizes, leaving out
/// `meta.json` itself and half-written `.tmp` files.
pub fn files_meta(sizes: BTreeMap<String, u64>) -> BTreeMap<String, FileMeta> {
    sizes
        .into_iter()
        .filter(|(n, _)| n != "meta.json" && !n.ends_with(".tmp"))
        .map(|(n, bytes)| {
            let m = file_meta(&n, bytes);
            (n, m)
        })
        .collect()
}

/// Process exit code of a session that ended unexpectedly.
pub const UNEXPECTED_END_EXIT: u8 = 3;

/// The `end` block for a session that ended for `reason`, with
/// Firecracker's exit status (if it had exited) and the analyst's last
/// logged command. A guest that shut down is expected only after a
/// shutdown command and with Firecracker exiting cleanly. `last_command`
/// must be one the analyst typed (`Transcript::last_command`): a command
/// read from a row the guest drew is the guest's word and passes as
/// `None`, so a guest cannot make its own shutdown look expected.
pub fn classify_end(
    reason: ExitReason,
    fc_status: Option<ExitStatus>,
    last_command: Option<&str>,
) -> EndMeta {
    let end = |reason: &str, unexpected: bool, detail: String| EndMeta {
        reason: reason.to_string(),
        unexpected,
        detail,
    };
    match reason {
        ExitReason::Detached => end("detached", false, String::new()),
        ExitReason::Signal => end("signal", false, String::new()),
        ExitReason::GuestExited => match (fc_status, last_command) {
            (Some(st), _) if !st.success() => {
                end("error", true, format!("Firecracker exited: {st}"))
            }
            (_, Some(cmd)) if is_shutdown_command(cmd) => end(
                "guest_exited",
                false,
                format!("the guest shut down after {cmd}"),
            ),
            _ => end(
                "guest_exited",
                true,
                "the guest shut down without a detach".to_string(),
            ),
        },
    }
}

/// The `end` block of `<session_dir>/meta.json`, if the file reads and parses.
pub fn read_end(session_dir: &Path) -> Option<EndMeta> {
    let bytes = std::fs::read(session_dir.join("meta.json")).ok()?;
    serde_json::from_slice::<Meta>(&bytes).ok()?.end
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) fn sample_meta(end: Option<EndMeta>) -> Meta {
        Meta {
            fuuin_version: "0.0.0".into(),
            arch: "aarch64".into(),
            session_id: "abc123".into(),
            name: "fuuin_x_2026-11-21_10-00-00".into(),
            sample: SampleMeta {
                name: "x".into(),
                sha256: "00".repeat(32),
                size: 3,
            },
            started: "2026-11-21T10:00:00Z".into(),
            ended: None,
            settings: SettingsMeta {
                net: "off".into(),
                user: "alice".into(),
                hostname: "web-02".into(),
                lived_in: false,
                cpus: 2,
                mem_mib: 1024,
                disk_gib: 4,
                memory_check: "off".into(),
            },
            end,
            files: BTreeMap::new(),
            notes: vec![],
        }
    }

    #[test]
    fn meta_round_trips_and_read_end() {
        let dir = std::env::temp_dir().join(format!("fuuin-meta-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let end = EndMeta {
            reason: "detached".into(),
            unexpected: false,
            detail: String::new(),
        };
        let m = sample_meta(Some(end.clone()));
        let json = serde_json::to_vec_pretty(&m).unwrap();
        assert_eq!(serde_json::from_slice::<Meta>(&json).unwrap(), m);
        std::fs::write(dir.join("meta.json"), json).unwrap();
        assert_eq!(read_end(&dir), Some(end));
        let empty = dir.join("empty");
        std::fs::create_dir_all(&empty).unwrap();
        assert_eq!(read_end(&empty), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn meta_records_the_architecture_and_reads_older_files_without_it() {
        let m = sample_meta(None);
        assert_eq!(m.arch, "aarch64");
        let v = serde_json::to_value(&m).unwrap();
        assert_eq!(v["arch"], "aarch64");
        let mut old = v.clone();
        old.as_object_mut().unwrap().remove("arch");
        let back: Meta = serde_json::from_value(old).unwrap();
        assert_eq!(back.arch, "", "a session written before arch existed");
    }

    #[test]
    fn meta_without_memory_check_still_parses_and_reads_end() {
        let m = sample_meta(Some(EndMeta {
            reason: "detached".into(),
            unexpected: false,
            detail: String::new(),
        }));
        let mut v = serde_json::to_value(&m).unwrap();
        v["settings"]
            .as_object_mut()
            .unwrap()
            .remove("memory_check");
        let old_json = serde_json::to_vec(&v).unwrap();
        let back: Meta = serde_json::from_slice(&old_json).unwrap();
        assert_eq!(back.settings.memory_check, "off");
        assert_eq!(back, m);
        let dir = std::env::temp_dir().join(format!("fuuin-meta-old-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("meta.json"), old_json).unwrap();
        assert_eq!(read_end(&dir), m.end);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn end(reason: &str, unexpected: bool, detail: &str) -> EndMeta {
        EndMeta {
            reason: reason.into(),
            unexpected,
            detail: detail.into(),
        }
    }

    #[test]
    fn classify_end_rules() {
        use std::os::unix::process::ExitStatusExt;
        let ok = Some(ExitStatus::from_raw(0));
        let code1 = ExitStatus::from_raw(1 << 8);
        assert_eq!(
            classify_end(ExitReason::Detached, None, Some("ls")),
            end("detached", false, "")
        );
        assert_eq!(
            classify_end(ExitReason::Signal, None, None),
            end("signal", false, "")
        );
        assert_eq!(
            classify_end(ExitReason::GuestExited, ok, Some("poweroff")),
            end("guest_exited", false, "the guest shut down after poweroff")
        );
        assert_eq!(
            classify_end(ExitReason::GuestExited, None, Some("sudo poweroff")),
            end(
                "guest_exited",
                false,
                "the guest shut down after sudo poweroff"
            )
        );
        assert_eq!(
            classify_end(ExitReason::GuestExited, ok, Some("ls")),
            end("guest_exited", true, "the guest shut down without a detach")
        );
        assert_eq!(
            classify_end(ExitReason::GuestExited, None, None),
            end("guest_exited", true, "the guest shut down without a detach")
        );
        assert_eq!(
            classify_end(ExitReason::GuestExited, Some(code1), Some("poweroff")),
            end("error", true, &format!("Firecracker exited: {code1}"))
        );
        assert_eq!(UNEXPECTED_END_EXIT, 3);
    }

    #[test]
    fn formats_from_extension() {
        assert_eq!(format_of("console.log"), "text");
        assert_eq!(format_of("commands.jsonl"), "jsonl");
        assert_eq!(format_of("dns.json"), "json");
        assert_eq!(format_of("capture.pcap"), "pcap");
        assert_eq!(format_of("capture.pcap12"), "pcap");
        assert_eq!(format_of("kallsyms.txt"), "text");
        assert_eq!(format_of("guest.json"), "json");
    }

    #[test]
    fn guest_files_are_guest_reported() {
        let sizes: BTreeMap<String, u64> = [
            "processes.jsonl",
            "file_events.jsonl",
            "syscalls.jsonl",
            "kallsyms.txt",
            "guest.json",
            "console.log",
            "filesystem.json",
            "meta.json",
            "guest.json.tmp",
        ]
        .iter()
        .map(|n| (n.to_string(), 7))
        .collect();
        let files = files_meta(sizes);
        assert!(!files.contains_key("meta.json"));
        assert!(!files.contains_key("guest.json.tmp"));
        for n in [
            "processes.jsonl",
            "file_events.jsonl",
            "syscalls.jsonl",
            "kallsyms.txt",
            "guest.json",
        ] {
            assert_eq!(files[n].source, "guest-reported", "{n}");
            assert_eq!(files[n].bytes, 7);
        }
        assert_eq!(files["console.log"].source, HOST_OBSERVED);
        assert_eq!(files["filesystem.json"].source, HOST_OBSERVED);
        assert_eq!(
            files["syscalls.jsonl"].accuracy.as_deref(),
            Some("sample process tree only; see guest.json for caps and gaps")
        );
        assert_eq!(
            files["filesystem.json"].accuracy.as_deref(),
            Some(fsdiff::ACCURACY)
        );
        assert_eq!(files["processes.jsonl"].accuracy, None);
        assert_eq!(files["processes.jsonl"].format, "jsonl");
        assert_eq!(files["kallsyms.txt"].format, "text");
        assert_eq!(files["guest.json"].format, "json");
    }
}
