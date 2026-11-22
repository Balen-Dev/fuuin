//! Reading a session's evidence folder for the report.
//!
//! Every file is opened without following symlinks and must be a regular
//! file. `meta.json` is the only required file; every other one is recorded
//! in [`Folder::coverage`] as present, missing or unreadable (with why).

use crate::sandbox::runner::evidence::LOCK_NAME;
use crate::sandbox::runner::evidence::meta::{HOST_OBSERVED, Meta, format_of};
use crate::ui::report::is_unsafe_char;
use serde::Serialize;
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// A JSON file larger than this is not read for scoring; its coverage
/// note starts with `too large`. Scoring reads the whole file up to this
/// cap; the page embeds only the first rows of each table (see
/// `html::data_object`).
pub const MAX_JSON_BYTES: u64 = 256 << 20;
/// At most this much of `console.log` (its head) is embedded.
pub const MAX_CONSOLE_BYTES: u64 = 4 << 20;

/// What became of one optional evidence file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageStatus {
    Present,
    Missing,
    Unreadable,
}

/// One optional file's coverage entry, with the reason when it is not
/// fully present.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Coverage {
    pub file: String,
    pub status: CoverageStatus,
    pub note: Option<String>,
}

/// The cleaned head of `console.log` and how many bytes were left out.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Console {
    pub text: String,
    pub cut_bytes: u64,
}

/// One regular file in the folder, as the page's Files section lists it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileEntry {
    pub name: String,
    pub bytes: u64,
    pub source: String,
    pub format: String,
    pub accuracy: Option<String>,
}

/// Everything the report reads from a session folder. An optional file is
/// `None` when missing or unreadable; [`Folder::coverage`] says which.
#[derive(Debug)]
pub struct Folder {
    pub dir: PathBuf,
    pub meta: Meta,
    pub memory: Option<Value>,
    pub filesystem: Option<Value>,
    pub connections: Option<Value>,
    pub dns: Option<Value>,
    pub virustotal: Option<Value>,
    /// Each readable line of `commands.jsonl`, in order.
    pub commands: Option<Vec<Value>>,
    pub console: Option<Console>,
    /// Every regular file except the lock and `*.tmp`, sorted by name.
    pub files: Vec<FileEntry>,
    /// One entry per optional file, in a fixed order.
    pub coverage: Vec<Coverage>,
}

const NOT_WRITTEN: &str = "not written";
const NOT_REGULAR: &str = "not a regular file";
/// The session summary; the runner writes it but leaves it out of its own
/// `files` list.
const META_NAME: &str = "meta.json";
/// Files written after the session, by the report or the guided front.
const DERIVED: [&str; 3] = ["report.html", "report.json", "virustotal.json"];

/// Why a file could not be opened.
enum OpenError {
    Missing,
    Unreadable(String),
}

/// Opens `path` for reading without following a symlink (or blocking on a
/// FIFO) and returns it with its length, if it is a regular file.
fn open_regular(path: &Path) -> Result<(File, u64), OpenError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => OpenError::Missing,
            _ if e.raw_os_error() == Some(libc::ELOOP) => {
                OpenError::Unreadable(NOT_REGULAR.to_string())
            }
            _ => OpenError::Unreadable(e.to_string()),
        })?;
    let md = file
        .metadata()
        .map_err(|e| OpenError::Unreadable(e.to_string()))?;
    if !md.is_file() {
        return Err(OpenError::Unreadable(NOT_REGULAR.to_string()));
    }
    Ok((file, md.len()))
}

/// Reads at most `max` bytes of `file`.
fn read_head(file: File, max: u64) -> Result<Vec<u8>, OpenError> {
    let mut buf = Vec::new();
    file.take(max)
        .read_to_end(&mut buf)
        .map_err(|e| OpenError::Unreadable(e.to_string()))?;
    Ok(buf)
}

/// The bytes of a file capped at [`MAX_JSON_BYTES`].
fn read_capped(path: &Path) -> Result<Vec<u8>, OpenError> {
    let (file, len) = open_regular(path)?;
    if len > MAX_JSON_BYTES {
        return Err(OpenError::Unreadable(format!("too large ({len} bytes)")));
    }
    read_head(file, MAX_JSON_BYTES)
}

fn read_json(path: &Path) -> Result<Value, OpenError> {
    let bytes = read_capped(path)?;
    serde_json::from_slice(&bytes).map_err(|e| OpenError::Unreadable(format!("invalid JSON: {e}")))
}

/// Each line of `commands.jsonl` that parses, and how many did not.
/// Blank lines are skipped.
fn read_commands(path: &Path) -> Result<(Vec<Value>, usize), OpenError> {
    let bytes = read_capped(path)?;
    let mut lines = Vec::new();
    let mut bad = 0;
    for line in bytes.split(|&b| b == b'\n') {
        if line.trim_ascii().is_empty() {
            continue;
        }
        match serde_json::from_slice(line) {
            Ok(v) => lines.push(v),
            Err(_) => bad += 1,
        }
    }
    Ok((lines, bad))
}

/// The length of `head` without a UTF-8 sequence cut off at its end.
fn char_boundary(head: &[u8]) -> usize {
    let len = head.len();
    // The start of the last character: back over at most 3 continuation bytes.
    let Some(start) = (len.saturating_sub(4)..len)
        .rev()
        .find(|&i| head[i] & 0xC0 != 0x80)
    else {
        return len;
    };
    let need = match head[start] {
        b if b >= 0xF0 => 4,
        b if b >= 0xE0 => 3,
        b if b >= 0xC0 => 2,
        _ => 1,
    };
    if start + need > len { start } else { len }
}

fn read_console(path: &Path) -> Result<Console, OpenError> {
    let (file, len) = open_regular(path)?;
    let mut head = read_head(file, MAX_CONSOLE_BYTES)?;
    let mut cut_bytes = 0;
    if len > MAX_CONSOLE_BYTES {
        head.truncate(char_boundary(&head));
        cut_bytes = len - head.len() as u64;
    }
    Ok(Console {
        text: clean_console(&head),
        cut_bytes,
    })
}

/// Console bytes made safe to show: invalid UTF-8 replaced, ANSI escapes
/// stripped, `\r` dropped, `\n` and `\t` kept, and every other control
/// character and bidi override or isolate replaced with U+FFFD.
pub fn clean_console(raw: &[u8]) -> String {
    let text = String::from_utf8_lossy(raw);
    console::strip_ansi_codes(&text)
        .chars()
        .filter(|&c| c != '\r')
        .map(|c| match c {
            '\n' | '\t' => c,
            c if is_unsafe_char(c) => '\u{FFFD}',
            c => c,
        })
        .collect()
}

/// Every regular file in `dir` except the lock and `*.tmp`, sorted by
/// name, described from `meta.files` when listed there. Unreadable entries
/// are skipped and an unreadable folder lists nothing: only `meta.json` is
/// required.
fn list_files(dir: &Path, meta: &Meta) -> Vec<FileEntry> {
    let mut out = Vec::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    for entry in rd {
        let Ok(entry) = entry else { continue };
        // `DirEntry::metadata` does not follow symlinks.
        let Ok(md) = entry.metadata() else { continue };
        let name = entry.file_name().to_string_lossy().into_owned();
        if !md.is_file() || name == LOCK_NAME || name.ends_with(".tmp") {
            continue;
        }
        let entry = match meta.files.get(&name) {
            Some(fm) => FileEntry {
                bytes: md.len(),
                source: fm.source.clone(),
                format: fm.format.clone(),
                accuracy: fm.accuracy.clone(),
                name,
            },
            None => FileEntry {
                bytes: md.len(),
                source: if name == META_NAME {
                    HOST_OBSERVED
                } else if DERIVED.contains(&name.as_str()) {
                    "derived"
                } else {
                    "unknown"
                }
                .to_string(),
                // The runner's `format_of` knows only evidence formats.
                format: if name == crate::report::HTML_NAME {
                    "html"
                } else {
                    format_of(&name)
                }
                .to_string(),
                accuracy: None,
                name,
            },
        };
        out.push(entry);
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Records `file`'s coverage and returns its contents when read.
fn record<T>(
    coverage: &mut Vec<Coverage>,
    file: &str,
    missing_note: &str,
    read: Result<T, OpenError>,
) -> Option<T> {
    let (status, note, value) = match read {
        Ok(v) => (CoverageStatus::Present, None, Some(v)),
        Err(OpenError::Missing) => (
            CoverageStatus::Missing,
            Some(missing_note.to_string()),
            None,
        ),
        Err(OpenError::Unreadable(why)) => (CoverageStatus::Unreadable, Some(why), None),
    };
    coverage.push(Coverage {
        file: file.to_string(),
        status,
        note,
    });
    value
}

/// Reads `<dir>/meta.json` as every other evidence file is read: without
/// following a symlink, as a regular file, within [`MAX_JSON_BYTES`].
/// `NotFound` when it is missing, `InvalidData` when it cannot be read or
/// parsed.
pub(crate) fn read_meta(dir: &Path) -> io::Result<Meta> {
    let meta_path = dir.join(META_NAME);
    match read_capped(&meta_path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("meta.json: {e}"))),
        Err(OpenError::Missing) => Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("{} not found", meta_path.display()),
        )),
        Err(OpenError::Unreadable(why)) => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("meta.json: {why}"),
        )),
    }
}

/// Reads the session folder `dir`. Fails only when `meta.json` is missing
/// (`NotFound`) or cannot be read or parsed; every other file's state is in
/// the returned coverage.
pub fn read_folder(dir: &Path) -> io::Result<Folder> {
    let meta = read_meta(dir)?;
    let mut cov = Vec::new();
    let memory_missing = if meta.settings.memory_check == "off" {
        "memory check was off"
    } else {
        NOT_WRITTEN
    };
    let memory = record(
        &mut cov,
        "memory.json",
        memory_missing,
        read_json(&dir.join("memory.json")),
    );
    let virustotal = record(
        &mut cov,
        crate::report::VT_NAME,
        "not checked in this run",
        read_json(&dir.join(crate::report::VT_NAME)),
    );
    let mut json = |name: &str| record(&mut cov, name, NOT_WRITTEN, read_json(&dir.join(name)));
    let connections = json("connections.json");
    let dns = json("dns.json");
    let filesystem = json("filesystem.json");
    let commands = match read_commands(&dir.join("commands.jsonl")) {
        Ok((lines, bad)) => {
            cov.push(Coverage {
                file: "commands.jsonl".to_string(),
                status: CoverageStatus::Present,
                note: (bad > 0)
                    .then(|| format!("{bad} unreadable line{}", if bad == 1 { "" } else { "s" })),
            });
            Some(lines)
        }
        Err(e) => record::<Vec<Value>>(&mut cov, "commands.jsonl", NOT_WRITTEN, Err(e)),
    };
    let console = record(
        &mut cov,
        "console.log",
        NOT_WRITTEN,
        read_console(&dir.join("console.log")),
    );
    let files = list_files(dir, &meta);
    Ok(Folder {
        dir: dir.to_path_buf(),
        meta,
        memory,
        filesystem,
        connections,
        dns,
        virustotal,
        commands,
        console,
        files,
        coverage: cov,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::fixture;
    use std::fs;

    fn status(f: &Folder, file: &str) -> Coverage {
        f.coverage.iter().find(|c| c.file == file).unwrap().clone()
    }

    #[test]
    fn busy_fixture_reads_everything_present() {
        let dir = fixture("busy");
        let f = read_folder(&dir).unwrap();
        let files: Vec<&str> = f.coverage.iter().map(|c| c.file.as_str()).collect();
        assert_eq!(
            files,
            [
                "memory.json",
                "virustotal.json",
                "connections.json",
                "dns.json",
                "filesystem.json",
                "commands.jsonl",
                "console.log"
            ]
        );
        for c in &f.coverage {
            assert_eq!(c.status, CoverageStatus::Present, "{c:?}");
        }
        assert_eq!(f.commands.as_ref().unwrap().len(), 3);
        assert_eq!(
            status(&f, "commands.jsonl").note.as_deref(),
            Some("1 unreadable line")
        );
        let console = f.console.as_ref().unwrap();
        assert_eq!(console.cut_bytes, 0);
        assert!(!console.text.contains('\u{1b}'));
        assert!(!console.text.contains('\r'));
        assert!(!console.text.contains('\0'));
        assert!(!console.text.contains('\u{202E}'));
        assert!(console.text.contains("</script>"));
        let log = f.files.iter().find(|e| e.name == "console.log").unwrap();
        assert_eq!(log.source, "host-observed");
        assert_eq!(log.format, "text");
        let meta = f.files.iter().find(|e| e.name == "meta.json").unwrap();
        assert_eq!(
            (meta.source.as_str(), meta.format.as_str(), &meta.accuracy),
            ("host-observed", "json", &None)
        );
        let vt = f
            .files
            .iter()
            .find(|e| e.name == "virustotal.json")
            .unwrap();
        assert_eq!(vt.source, "derived");
        let fs_entry = f
            .files
            .iter()
            .find(|e| e.name == "filesystem.json")
            .unwrap();
        assert!(fs_entry.accuracy.is_some());
        let names: Vec<&str> = f.files.iter().map(|e| e.name.as_str()).collect();
        let mut sorted = names.clone();
        sorted.sort();
        assert_eq!(names, sorted);
        assert!(names.contains(&"tcpdump.log"));
        assert_eq!(f.meta.settings.memory_check, "end");
        assert_eq!(f.virustotal.as_ref().unwrap()["report"]["malicious"], 7);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clean_fixture_notes_memory_off_from_old_meta() {
        let dir = fixture("clean");
        let f = read_folder(&dir).unwrap();
        assert_eq!(f.meta.settings.memory_check, "off");
        let mem = status(&f, "memory.json");
        assert_eq!(mem.status, CoverageStatus::Missing);
        assert_eq!(mem.note.as_deref(), Some("memory check was off"));
        let vt = status(&f, "virustotal.json");
        assert_eq!(vt.status, CoverageStatus::Missing);
        assert_eq!(vt.note.as_deref(), Some("not checked in this run"));
        assert!(f.memory.is_none() && f.virustotal.is_none());
        assert_eq!(status(&f, "dns.json").status, CoverageStatus::Present);
        assert_eq!(f.commands.as_ref().unwrap().len(), 2);
        assert_eq!(status(&f, "commands.jsonl").note, None);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_meta_is_the_only_error() {
        let dir = std::env::temp_dir().join(format!("fuuin-report-nometa-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(
            read_folder(&dir).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        let busy = fixture("busy");
        fs::copy(busy.join("meta.json"), dir.join("meta.json")).unwrap();
        let f = read_folder(&dir).unwrap();
        for c in &f.coverage {
            assert_eq!(c.status, CoverageStatus::Missing, "{c:?}");
        }
        assert_eq!(
            status(&f, "memory.json").note.as_deref(),
            Some("not written")
        );
        assert_eq!(status(&f, "dns.json").note.as_deref(), Some("not written"));
        assert!(f.commands.is_none() && f.console.is_none());
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&busy);
    }

    #[test]
    fn bad_json_and_oversize_are_unreadable() {
        let dir = fixture("clean");
        fs::write(dir.join("dns.json"), "{").unwrap();
        let big = fs::File::create(dir.join("connections.json")).unwrap();
        big.set_len(MAX_JSON_BYTES + 1).unwrap();
        let f = read_folder(&dir).unwrap();
        let dns = status(&f, "dns.json");
        assert_eq!(dns.status, CoverageStatus::Unreadable);
        assert!(
            dns.note.as_deref().unwrap().starts_with("invalid JSON"),
            "{dns:?}"
        );
        let conn = status(&f, "connections.json");
        assert_eq!(conn.status, CoverageStatus::Unreadable);
        assert_eq!(
            conn.note.as_deref(),
            Some(format!("too large ({} bytes)", MAX_JSON_BYTES + 1).as_str())
        );
        assert!(f.dns.is_none() && f.connections.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_meta_refuses_a_symlink() {
        let dir = fixture("busy");
        assert_eq!(read_meta(&dir).unwrap().sample.sha256, "ab".repeat(32));
        let outside = dir.with_extension("meta.json");
        fs::rename(dir.join("meta.json"), &outside).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("meta.json")).unwrap();
        let err = read_meta(&dir).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("not a regular file"), "{err}");
        assert!(read_folder(&dir).is_err());
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_file(&outside);
    }

    #[test]
    fn plural_unreadable_lines() {
        let dir = fixture("clean");
        fs::write(
            dir.join("commands.jsonl"),
            "{\n{\n{\"cmd\":\"/sample/x\"}\n",
        )
        .unwrap();
        let f = read_folder(&dir).unwrap();
        assert_eq!(
            status(&f, "commands.jsonl").note.as_deref(),
            Some("2 unreadable lines")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn symlinked_file_is_unreadable_not_followed() {
        let dir = fixture("clean");
        let outside = dir.with_extension("outside.json");
        fs::write(&outside, "{\"changes\":[]}").unwrap();
        fs::remove_file(dir.join("filesystem.json")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("filesystem.json")).unwrap();
        let f = read_folder(&dir).unwrap();
        let c = status(&f, "filesystem.json");
        assert_eq!(c.status, CoverageStatus::Unreadable);
        assert_eq!(c.note.as_deref(), Some("not a regular file"));
        assert!(f.filesystem.is_none());
        assert!(!f.files.iter().any(|e| e.name == "filesystem.json"));
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_file(&outside);
    }

    #[test]
    fn fifo_is_unreadable_without_blocking() {
        let dir = fixture("clean");
        let path = dir.join("dns.json");
        fs::remove_file(&path).unwrap();
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: `c` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        let f = read_folder(&dir).unwrap();
        let dns = status(&f, "dns.json");
        assert_eq!(dns.status, CoverageStatus::Unreadable);
        assert_eq!(dns.note.as_deref(), Some("not a regular file"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn files_skip_lock_and_tmp() {
        let dir = fixture("clean");
        fs::write(dir.join(".lock"), "").unwrap();
        fs::write(dir.join("dns.json.tmp"), "").unwrap();
        fs::write(dir.join("report.html"), "<html>").unwrap();
        fs::write(dir.join("stray.bin"), "x").unwrap();
        let f = read_folder(&dir).unwrap();
        let names: Vec<&str> = f.files.iter().map(|e| e.name.as_str()).collect();
        assert!(!names.contains(&".lock") && !names.contains(&"dns.json.tmp"));
        let html = f.files.iter().find(|e| e.name == "report.html").unwrap();
        assert_eq!(
            (html.source.as_str(), html.format.as_str(), html.bytes),
            ("derived", "html", 6)
        );
        let stray = f.files.iter().find(|e| e.name == "stray.bin").unwrap();
        assert_eq!(stray.source, "unknown");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn console_is_cut_at_the_cap() {
        let dir = fixture("clean");
        let mut raw = vec![b'a'; (MAX_CONSOLE_BYTES + 10) as usize];
        raw.push(b'\n');
        fs::write(dir.join("console.log"), raw).unwrap();
        let f = read_folder(&dir).unwrap();
        let c = f.console.unwrap();
        assert!(c.text.len() as u64 <= MAX_CONSOLE_BYTES);
        assert_eq!(c.cut_bytes, 11);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn console_cut_lands_on_a_char_boundary() {
        let dir = fixture("clean");
        let mut raw = vec![b'a'; (MAX_CONSOLE_BYTES - 1) as usize];
        raw.extend_from_slice("é".as_bytes());
        fs::write(dir.join("console.log"), raw).unwrap();
        let c = read_folder(&dir).unwrap().console.unwrap();
        assert_eq!(c.cut_bytes, 2);
        assert!(!c.text.contains('\u{FFFD}'));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clean_console_rules() {
        assert_eq!(
            clean_console(b"a\x1b[31mb\x1b[0m\r\n\tc\x00d\xe2\x80\xae"),
            "ab\n\tc\u{FFFD}d\u{FFFD}"
        );
        assert_eq!(
            clean_console("x\u{2066}y\u{2028}".as_bytes()),
            "x\u{FFFD}y\u{2028}"
        );
        assert_eq!(clean_console(b"\xff"), "\u{FFFD}");
    }
}
