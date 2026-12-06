//! Reading a session's evidence folder for the report.
//!
//! Every file is opened without following symlinks and must be a regular
//! file. `meta.json` is the only required file; every other one is recorded
//! in [`Folder::coverage`] as present, missing or unreadable (with why).

use crate::sandbox::runner::evidence::LOCK_NAME;
use crate::sandbox::runner::evidence::guest::summary::{
    KallsymsStatus, KsymExample, compare_kallsyms,
};
use crate::sandbox::runner::evidence::guest::{
    FILE_EVENTS_FILE, GUEST_JSON_FILE, KALLSYMS_FILE, PROCESSES_FILE, SYSCALLS_FILE,
};
use crate::sandbox::runner::evidence::memory::symbols::{self, KernelMap, parse_kallsyms_line};
use crate::sandbox::runner::evidence::meta::{HOST_OBSERVED, Meta, format_of};
use crate::ui::report::is_unsafe_char;
use serde::Serialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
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
/// A `kallsyms.txt` larger than this is not read (the runner caps it at
/// 8 MiB).
pub const MAX_KALLSYMS_BYTES: u64 = 16 << 20;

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

/// The parsed lines of a JSONL trace, in order.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Lines {
    pub rows: Vec<Value>,
    /// Lines that are not JSON.
    pub bad: usize,
    /// Parsed lines with `"truncated": true`.
    pub truncated: usize,
}

/// Whether the guest's kallsyms dump arrived whole, from `guest.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Completeness {
    Whole,
    Incomplete,
    /// No `guest.json`, or no `kallsyms.status` string in it.
    Unknown,
}

/// The report's own comparison of `kallsyms.txt` with the embedded map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KallsymsCheck {
    pub status: KallsymsStatus,
    /// Kallsyms lines in the text.
    pub symbols: u64,
    /// Embedded code symbols the guest lacks at their address.
    pub mismatched: u64,
    /// Of those, the ones the guest lists at another address.
    pub moved: u64,
    pub examples: Vec<KsymExample>,
    /// The first moved symbol in address order, which `examples` (the
    /// first mismatched ones, mostly missing) may not reach.
    pub first_moved: Option<KsymExample>,
    pub completeness: Completeness,
}

/// What became of the guest helper, from `guest.json` and how the session
/// ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum HelperState {
    /// No `guest.json`: a session from before the helper, or it was lost.
    Unknown,
    /// The helper never ran; `reason` is the runner's.
    Absent {
        reason: String,
    },
    Connected,
    /// It disconnected at `at` and was gone at detach.
    Died {
        at: String,
    },
    /// It disconnected at `at` and did not answer the sync at detach.
    Silent {
        at: String,
    },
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
    /// `guest.json`, the runner's summary of the guest channel.
    pub guest: Option<Value>,
    pub processes: Option<Lines>,
    pub file_events: Option<Lines>,
    pub syscalls: Option<Lines>,
    /// `kallsyms.txt` compared with the embedded kernel map.
    pub kallsyms: Option<KallsymsCheck>,
    pub helper: HelperState,
    /// Every regular file except the lock and `*.tmp`, sorted by name.
    pub files: Vec<FileEntry>,
    /// One entry per optional file, in a fixed order.
    pub coverage: Vec<Coverage>,
}

const NOT_WRITTEN: &str = "not written";
const NO_GUEST_EVIDENCE: &str = "not written: no guest helper evidence in this session";
const GUEST_JSON_UNREADABLE: &str = "not written: guest.json unreadable";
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

/// Each line of a JSONL file that parses, how many did not, and how many
/// say `"truncated": true`. Blank lines are skipped.
fn read_jsonl(path: &Path) -> Result<Lines, OpenError> {
    let bytes = read_capped(path)?;
    let mut lines = Lines::default();
    for line in bytes.split(|&b| b == b'\n') {
        if line.trim_ascii().is_empty() {
            continue;
        }
        match serde_json::from_slice::<Value>(line) {
            Ok(v) => {
                if v.get("truncated") == Some(&Value::Bool(true)) {
                    lines.truncated += 1;
                }
                lines.rows.push(v);
            }
            Err(_) => lines.bad += 1,
        }
    }
    Ok(lines)
}

/// `kallsyms.txt`, capped at [`MAX_KALLSYMS_BYTES`], compared with the
/// embedded map (parsed only once the file is open).
fn read_kallsyms(path: &Path, guest: Option<&Value>) -> Result<KallsymsCheck, OpenError> {
    let (file, len) = open_regular(path)?;
    if len > MAX_KALLSYMS_BYTES {
        return Err(OpenError::Unreadable(format!("too large ({len} bytes)")));
    }
    let bytes = read_head(file, MAX_KALLSYMS_BYTES)?;
    let map =
        symbols::embedded().map_err(|_| OpenError::Unreadable("no embedded map".to_string()))?;
    Ok(kallsyms_check(
        &String::from_utf8_lossy(&bytes),
        &map,
        guest,
    ))
}

/// What became of the helper: see [`HelperState`]. A disconnect counts
/// only when the session ended by detach or signal (or the end is
/// unknown); a guest that shut down or crashed takes its helper with it.
pub fn helper_state(meta: &Meta, guest: Option<&Value>) -> HelperState {
    let Some(g) = guest.filter(|g| g.is_object()) else {
        return HelperState::Unknown;
    };
    if let Some(reason) = g["absent"].as_str() {
        return HelperState::Absent {
            reason: reason.to_string(),
        };
    }
    let judged = meta
        .end
        .as_ref()
        .is_none_or(|e| e.reason == "detached" || e.reason == "signal");
    match (judged, g["disconnected"].as_str()) {
        (true, Some(at)) => match g["sync_at_detach"].as_str() {
            Some("not connected") => HelperState::Died { at: at.to_string() },
            Some("timed out") => HelperState::Silent { at: at.to_string() },
            _ => HelperState::Connected,
        },
        _ => HelperState::Connected,
    }
}

/// Compares the guest's kallsyms `text` with `embedded`, counts the
/// embedded code symbols the guest lists at another address (`moved`), and
/// takes the dump's completeness from `guest.json`.
pub fn kallsyms_check(text: &str, embedded: &KernelMap, guest: Option<&Value>) -> KallsymsCheck {
    let k = compare_kallsyms(text, embedded);
    let judged = matches!(k.status, KallsymsStatus::Match | KallsymsStatus::Mismatch);
    let mut moved = 0;
    let mut first_moved = None;
    if judged {
        let mut at: HashSet<(u64, &str)> = HashSet::new();
        let mut by_name: HashMap<&str, Vec<u64>> = HashMap::new();
        for (addr, _, name) in text.lines().filter_map(parse_kallsyms_line) {
            at.insert((addr, name));
            by_name.entry(name).or_default().push(addr);
        }
        let embedded_at: HashSet<(u64, &str)> = embedded
            .symbols()
            .iter()
            .map(|(a, n)| (*a, n.as_str()))
            .collect();
        for (addr, name) in embedded.symbols() {
            let name = name.as_str();
            if at.contains(&(*addr, name)) {
                continue;
            }
            let elsewhere = by_name
                .get(name)
                .and_then(|v| v.iter().find(|&&a| !embedded_at.contains(&(a, name))));
            if let Some(a) = elsewhere {
                moved += 1;
                first_moved.get_or_insert_with(|| KsymExample {
                    name: name.to_string(),
                    embedded: format!("{addr:#018x}"),
                    guest: Some(format!("{a:#018x}")),
                });
            }
        }
    }
    let completeness = match guest.and_then(|g| g["kallsyms"]["status"].as_str()) {
        Some("incomplete") => Completeness::Incomplete,
        Some(_) => Completeness::Whole,
        None => Completeness::Unknown,
    };
    let status = if judged && completeness == Completeness::Incomplete {
        KallsymsStatus::Incomplete
    } else {
        k.status
    };
    KallsymsCheck {
        status,
        symbols: k.symbols,
        mismatched: k.mismatched,
        moved,
        examples: k.examples,
        first_moved,
        completeness,
    }
}

/// Lines of a capped `stream` that `guest.json` says were dropped for
/// good: 0 when every line past the head fit in the tail. `None` for a
/// folder written before the count was kept, which may have lost some.
pub(crate) fn capped_dropped(g: &Value, stream: &str) -> Option<u64> {
    g["capped_dropped"][stream].as_u64()
}

/// "1 truncated line", "2 truncated lines".
fn plural(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// One guest file: its `guest.json` line-count key, its stream name and
/// how a missing note names its lines.
struct GuestFile {
    file: &'static str,
    stream: &'static str,
    lines: &'static str,
}

const GUEST_TRACES: [GuestFile; 4] = [
    GuestFile {
        file: PROCESSES_FILE,
        stream: "proc",
        lines: "processes",
    },
    GuestFile {
        file: FILE_EVENTS_FILE,
        stream: "file",
        lines: "file events",
    },
    GuestFile {
        file: SYSCALLS_FILE,
        stream: "sys",
        lines: "syscall",
    },
    GuestFile {
        file: KALLSYMS_FILE,
        stream: "ksym",
        lines: "kallsyms",
    },
];

impl GuestFile {
    /// How many lines `guest.json` says the helper sent for this file.
    fn sent<'a>(&self, g: &'a Value) -> &'a Value {
        match self.stream {
            "proc" => &g["lines"]["processes"],
            "file" => &g["lines"]["file_events"],
            "sys" => &g["lines"]["syscalls"],
            _ => &g["kallsyms"]["symbols"],
        }
    }

    /// Whether `guest.json` lists this stream as `unavailable`: its
    /// capture could not start in the guest.
    fn unavailable_note(&self, g: &Value) -> Option<String> {
        g["unavailable"]
            .as_array()
            .is_some_and(|u| u.iter().any(|s| s.as_str() == Some(self.stream)))
            .then(|| format!("the guest could not start the {} capture", self.lines))
    }

    /// Why the file is missing; `no_guest` when there is no `guest.json`
    /// to ask.
    fn missing_note(&self, guest: Option<&Value>, helper: &HelperState, no_guest: &str) -> String {
        let Some(g) = guest else {
            return no_guest.to_string();
        };
        if let HelperState::Absent { reason } = helper {
            return reason.clone();
        }
        if let Some(note) = self.unavailable_note(g) {
            return note;
        }
        if self.sent(g).as_u64() == Some(0) {
            return format!("the helper sent no {} lines", self.lines);
        }
        NOT_WRITTEN.to_string()
    }

    /// What the reader and `guest.json` say about the file that was read;
    /// `None` when there is nothing to say.
    fn present_note(
        &self,
        lines: Option<&Lines>,
        guest: Option<&Value>,
        helper: &HelperState,
    ) -> Option<String> {
        let mut parts = Vec::new();
        if let Some(l) = lines {
            if l.bad > 0 {
                parts.push(plural(l.bad as u64, "unreadable line", "unreadable lines"));
            }
            if l.truncated > 0 {
                parts.push(plural(
                    l.truncated as u64,
                    "truncated line",
                    "truncated lines",
                ));
            }
        }
        if let Some(g) = guest {
            parts.extend(self.unavailable_note(g));
            let capped = g["capped"]
                .as_array()
                .is_some_and(|c| c.iter().any(|s| s.as_str() == Some(self.stream)));
            if capped {
                parts.push(if self.stream == "ksym" {
                    "capped; later text was dropped".to_string()
                } else {
                    // The runner keeps the first lines and the newest ones
                    // past the cap; what came between, if anything, is gone.
                    let kept = self.sent(g).as_u64();
                    match (capped_dropped(g, self.stream), kept) {
                        (Some(0), _) => {
                            "head full; every later line fit in the tail, none dropped".to_string()
                        }
                        (Some(d), Some(n)) => format!(
                            "capped: {n} lines kept from the start and the end, {} between were dropped",
                            plural(d, "line", "lines")
                        ),
                        (Some(d), None) => format!(
                            "capped: {} between the start and the end were dropped",
                            plural(d, "line", "lines")
                        ),
                        (None, Some(n)) => format!(
                            "capped: {n} lines kept from the start and the end, lines between were dropped"
                        ),
                        (None, None) => {
                            "capped: lines between the start and the end were dropped".to_string()
                        }
                    }
                });
            }
            if self.stream == "sys" {
                let n = g["dropped"]["syscalls"].as_u64().unwrap_or(0);
                if n > 0 {
                    let loss = &g["syscall_loss"];
                    let c = |k: &str| loss[k].as_u64().unwrap_or(0);
                    parts.push(format!(
                        "{} lost in the guest (ring {}, incomplete {}, audit backlog {})",
                        plural(n, "syscall event", "syscall events"),
                        c("ring"),
                        c("incomplete"),
                        c("audit_lost")
                    ));
                }
            } else {
                let n = g["dropped"][self.stream].as_u64().unwrap_or(0);
                if n > 0 {
                    parts.push(format!(
                        "{} dropped in the guest",
                        plural(n, "line", "lines")
                    ));
                }
            }
            let gaps = g["gaps"].as_array().map_or(0u64, |gaps| {
                gaps.iter()
                    .filter(|x| x["stream"].as_str() == Some(self.stream))
                    .filter_map(|x| {
                        let (from, to) = (x["from"].as_u64()?, x["to"].as_u64()?);
                        to.checked_sub(from)?.checked_add(1)
                    })
                    .fold(0u64, u64::saturating_add)
            });
            if gaps > 0 {
                parts.push(format!("{} never arrived", plural(gaps, "line", "lines")));
            }
        }
        match helper {
            HelperState::Died { at } => parts.push(format!("the helper died at {at}")),
            HelperState::Silent { at } => parts.push(format!("the helper went silent at {at}")),
            _ => {}
        }
        (!parts.is_empty()).then(|| parts.join("; "))
    }

    /// Records the file's coverage with its notes and returns what was read.
    fn record<T>(
        &self,
        cov: &mut Vec<Coverage>,
        read: Result<T, OpenError>,
        lines: impl Fn(&T) -> Option<&Lines>,
        guest: Option<&Value>,
        helper: &HelperState,
        no_guest: &str,
    ) -> Option<T> {
        match read {
            Ok(v) => {
                cov.push(Coverage {
                    file: self.file.to_string(),
                    status: CoverageStatus::Present,
                    note: self.present_note(lines(&v), guest, helper),
                });
                Some(v)
            }
            Err(e) => record(
                cov,
                self.file,
                &self.missing_note(guest, helper, no_guest),
                Err(e),
            ),
        }
    }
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
    let commands = match read_jsonl(&dir.join("commands.jsonl")) {
        Ok(lines) => {
            cov.push(Coverage {
                file: "commands.jsonl".to_string(),
                status: CoverageStatus::Present,
                note: (lines.bad > 0)
                    .then(|| plural(lines.bad as u64, "unreadable line", "unreadable lines")),
            });
            Some(lines.rows)
        }
        Err(e) => record::<Vec<Value>>(&mut cov, "commands.jsonl", NOT_WRITTEN, Err(e)),
    };
    let console = record(
        &mut cov,
        "console.log",
        NOT_WRITTEN,
        read_console(&dir.join("console.log")),
    );
    let guest = record(
        &mut cov,
        GUEST_JSON_FILE,
        NO_GUEST_EVIDENCE,
        read_json(&dir.join(GUEST_JSON_FILE)),
    );
    let helper = helper_state(&meta, guest.as_ref());
    let g = guest.as_ref();
    let no_guest = match cov.last().map(|c| c.status) {
        Some(CoverageStatus::Unreadable) => GUEST_JSON_UNREADABLE,
        _ => NO_GUEST_EVIDENCE,
    };
    let [proc_f, file_f, sys_f, ksym_f] = &GUEST_TRACES;
    let mut trace = |f: &GuestFile| {
        f.record(
            &mut cov,
            read_jsonl(&dir.join(f.file)),
            |l| Some(l),
            g,
            &helper,
            no_guest,
        )
    };
    let processes = trace(proc_f);
    let file_events = trace(file_f);
    let syscalls = trace(sys_f);
    let kallsyms = ksym_f.record(
        &mut cov,
        read_kallsyms(&dir.join(KALLSYMS_FILE), g),
        |_| None,
        g,
        &helper,
        no_guest,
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
        guest,
        processes,
        file_events,
        syscalls,
        kallsyms,
        helper,
        files,
        coverage: cov,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::fixture;
    use crate::sandbox::runner::evidence::memory::symbols::EMBEDDED;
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
                "console.log",
                "guest.json",
                "processes.jsonl",
                "file_events.jsonl",
                "syscalls.jsonl",
                "kallsyms.txt"
            ]
        );
        for c in &f.coverage[..7] {
            assert_eq!(c.status, CoverageStatus::Present, "{c:?}");
        }
        for c in &f.coverage[7..] {
            assert_eq!(c.status, CoverageStatus::Missing, "{c:?}");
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
                "console.log",
                "guest.json",
                "processes.jsonl",
                "file_events.jsonl",
                "syscalls.jsonl",
                "kallsyms.txt"
            ]
        );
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

    const NO_GUEST: &str = "not written: no guest helper evidence in this session";

    fn guest_json(dir: &Path) -> Value {
        serde_json::from_slice(&fs::read(dir.join(GUEST_JSON_FILE)).unwrap()).unwrap()
    }

    fn write_guest_json(dir: &Path, v: &Value) {
        fs::write(dir.join(GUEST_JSON_FILE), serde_json::to_vec(v).unwrap()).unwrap();
    }

    /// The kallsyms section of the embedded map, without its iomem header.
    fn embedded_kallsyms() -> &'static str {
        EMBEDDED.split_once("# kallsyms\n").unwrap().1
    }

    #[test]
    fn guest_fixture_reads_the_guest_files() {
        if crate::sandbox::runner::evidence::memory::symbols::embedded_is_placeholder() {
            eprintln!("skipped: this host's kernel map is a placeholder");
            return;
        }
        let dir = fixture("guest");
        let f = read_folder(&dir).unwrap();
        let files: Vec<&str> = f.coverage.iter().map(|c| c.file.as_str()).collect();
        assert_eq!(
            files[files.len() - 5..],
            [
                "guest.json",
                "processes.jsonl",
                "file_events.jsonl",
                "syscalls.jsonl",
                "kallsyms.txt"
            ]
        );
        for c in &f.coverage[f.coverage.len() - 5..] {
            assert_eq!(c.status, CoverageStatus::Present, "{c:?}");
        }
        let p = f.processes.as_ref().unwrap();
        assert_eq!((p.rows.len(), p.bad, p.truncated), (15, 1, 1));
        let fe = f.file_events.as_ref().unwrap();
        assert_eq!((fe.rows.len(), fe.bad, fe.truncated), (8, 0, 1));
        let sy = f.syscalls.as_ref().unwrap();
        assert_eq!((sy.rows.len(), sy.bad, sy.truncated), (12, 0, 1));
        let hostile = "</script><!--\u{2028}\u{202E}\0x";
        let pid = |v: &Value| v["pid"] == 407;
        let row = p.rows.iter().find(|v| pid(v)).unwrap();
        assert_eq!(row["cmd"][1], hostile);
        assert_eq!(fe.rows[5]["path"], format!("/tmp/{hostile}"));
        assert_eq!(sy.rows[0]["comm"], hostile);
        let at = f.guest.as_ref().unwrap()["disconnected"]
            .as_str()
            .unwrap()
            .to_string();
        assert_eq!(f.helper, HelperState::Died { at: at.clone() });
        assert_eq!(
            status(&f, PROCESSES_FILE).note,
            Some(format!(
                "1 unreadable line; 1 truncated line; capped: 15 lines kept from the start and the end, 12 lines between were dropped; 2 lines dropped in the guest; the helper died at {at}"
            ))
        );
        assert_eq!(
            status(&f, FILE_EVENTS_FILE).note,
            Some(format!(
                "1 truncated line; 2 lines never arrived; the helper died at {at}"
            ))
        );
        let sys_note = status(&f, SYSCALLS_FILE).note.unwrap();
        assert!(
            sys_note.contains(
                "312 syscall events lost in the guest (ring 300, incomplete 2, audit backlog 10)"
            ),
            "{sys_note}"
        );
        assert_eq!(
            status(&f, KALLSYMS_FILE).note,
            Some(format!("the helper died at {at}"))
        );
        assert_eq!(status(&f, GUEST_JSON_FILE).note, None);
        let k = f.kallsyms.as_ref().unwrap();
        assert_eq!(k.status, KallsymsStatus::Mismatch);
        assert_eq!(k.symbols, 3);
        // No guest line sits at an embedded address.
        assert_eq!(
            k.mismatched,
            symbols::embedded().unwrap().symbols().len() as u64
        );
        assert_eq!(k.moved, 1);
        assert_eq!(k.completeness, Completeness::Whole);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn guest_clean_fixture_is_quiet() {
        if crate::sandbox::runner::evidence::memory::symbols::embedded_is_placeholder() {
            eprintln!("skipped: this host's kernel map is a placeholder");
            return;
        }
        let dir = fixture("guest-clean");
        let f = read_folder(&dir).unwrap();
        assert_eq!(f.helper, HelperState::Connected);
        for name in [
            GUEST_JSON_FILE,
            PROCESSES_FILE,
            FILE_EVENTS_FILE,
            SYSCALLS_FILE,
        ] {
            let c = status(&f, name);
            assert_eq!(
                (c.status, c.note),
                (CoverageStatus::Present, None),
                "{name}"
            );
        }
        // guest.json says 42707 kallsyms lines arrived, so the missing file
        // was simply not written.
        let k = status(&f, KALLSYMS_FILE);
        assert_eq!(k.status, CoverageStatus::Missing);
        assert_eq!(k.note.as_deref(), Some(NOT_WRITTEN));
        assert!(f.kallsyms.is_none());
        let mut g = guest_json(&dir);
        g["kallsyms"]["symbols"] = 0.into();
        write_guest_json(&dir, &g);
        let f = read_folder(&dir).unwrap();
        assert_eq!(
            status(&f, KALLSYMS_FILE).note.as_deref(),
            Some("the helper sent no kallsyms lines")
        );
        fs::write(dir.join(KALLSYMS_FILE), EMBEDDED).unwrap();
        let f = read_folder(&dir).unwrap();
        assert_eq!(status(&f, KALLSYMS_FILE).note, None);
        let k = f.kallsyms.unwrap();
        assert_eq!(k.status, KallsymsStatus::Match);
        assert_eq!((k.moved, k.mismatched), (0, 0));
        // The map's kallsyms section; its iomem header lines are not symbols.
        // The count is the host architecture's own (42683 on aarch64).
        assert_eq!(k.symbols as usize, embedded_kallsyms().lines().count());
        assert_eq!(k.completeness, Completeness::Whole);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pre_helper_session_notes_no_guest_evidence() {
        let dir = fixture("busy");
        let f = read_folder(&dir).unwrap();
        for name in [
            GUEST_JSON_FILE,
            PROCESSES_FILE,
            FILE_EVENTS_FILE,
            SYSCALLS_FILE,
            KALLSYMS_FILE,
        ] {
            let c = status(&f, name);
            assert_eq!(c.status, CoverageStatus::Missing, "{name}");
            assert_eq!(c.note.as_deref(), Some(NO_GUEST), "{name}");
        }
        assert_eq!(f.helper, HelperState::Unknown);
        assert!(f.guest.is_none());
        assert!(f.processes.is_none() && f.file_events.is_none() && f.syscalls.is_none());
        assert!(f.kallsyms.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn absent_helper_note_is_the_runner_reason() {
        let dir = fixture("guest-clean");
        let mut g = guest_json(&dir);
        g["absent"] = "the helper never connected".into();
        g["connected"] = Value::Null;
        write_guest_json(&dir, &g);
        for name in [PROCESSES_FILE, FILE_EVENTS_FILE, SYSCALLS_FILE] {
            fs::remove_file(dir.join(name)).unwrap();
        }
        let f = read_folder(&dir).unwrap();
        assert_eq!(
            f.helper,
            HelperState::Absent {
                reason: "the helper never connected".into()
            }
        );
        for name in [
            PROCESSES_FILE,
            FILE_EVENTS_FILE,
            SYSCALLS_FILE,
            KALLSYMS_FILE,
        ] {
            let c = status(&f, name);
            assert_eq!(c.status, CoverageStatus::Missing, "{name}");
            assert_eq!(
                c.note.as_deref(),
                Some("the helper never connected"),
                "{name}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn connected_helper_that_sent_nothing() {
        let dir = fixture("guest-clean");
        let mut g = guest_json(&dir);
        g["lines"]["processes"] = 0.into();
        g["lines"]["file_events"] = 0.into();
        write_guest_json(&dir, &g);
        for name in [PROCESSES_FILE, FILE_EVENTS_FILE, SYSCALLS_FILE] {
            fs::remove_file(dir.join(name)).unwrap();
        }
        let f = read_folder(&dir).unwrap();
        assert_eq!(
            status(&f, PROCESSES_FILE).note.as_deref(),
            Some("the helper sent no processes lines")
        );
        assert_eq!(
            status(&f, FILE_EVENTS_FILE).note.as_deref(),
            Some("the helper sent no file events lines")
        );
        assert_eq!(status(&f, SYSCALLS_FILE).note.as_deref(), Some(NOT_WRITTEN));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unavailable_capture_is_in_the_note() {
        let dir = fixture("guest-clean");
        let mut g = guest_json(&dir);
        g["unavailable"] = serde_json::json!(["sys"]);
        write_guest_json(&dir, &g);
        let f = read_folder(&dir).unwrap();
        assert_eq!(
            status(&f, SYSCALLS_FILE).note.as_deref(),
            Some("the guest could not start the syscall capture")
        );
        assert_eq!(status(&f, PROCESSES_FILE).note, None);
        fs::remove_file(dir.join(SYSCALLS_FILE)).unwrap();
        let f = read_folder(&dir).unwrap();
        assert_eq!(
            status(&f, SYSCALLS_FILE).note.as_deref(),
            Some("the guest could not start the syscall capture")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn present_note_parts_for_syscalls_and_kallsyms() {
        if crate::sandbox::runner::evidence::memory::symbols::embedded_is_placeholder() {
            eprintln!("skipped: this host's kernel map is a placeholder");
            return;
        }
        let dir = fixture("guest");
        let mut g = guest_json(&dir);
        g["capped"] = serde_json::json!(["sys", "ksym"]);
        g["capped_dropped"] = serde_json::json!({"sys": 5, "ksym": 1});
        g["dropped"]["ksym"] = 1.into();
        g["dropped"]["syscalls"] = 1.into();
        g["syscall_loss"] = serde_json::json!({"ring": 1, "incomplete": 0, "audit_lost": 0});
        g["gaps"] = serde_json::json!([
            {"stream": "sys", "from": 3, "to": 3},
            {"stream": "ksym", "from": 2, "to": 4},
            {"stream": "ksym", "from": 9, "to": 9}
        ]);
        g["sync_at_detach"] = "timed out".into();
        write_guest_json(&dir, &g);
        let f = read_folder(&dir).unwrap();
        let at = g["disconnected"].as_str().unwrap();
        assert_eq!(
            status(&f, SYSCALLS_FILE).note,
            Some(format!(
                "1 truncated line; capped: 12 lines kept from the start and the end, 5 lines between were dropped; 1 syscall event lost in the guest (ring 1, incomplete 0, audit backlog 0); 1 line never arrived; the helper went silent at {at}"
            ))
        );
        assert_eq!(
            status(&f, KALLSYMS_FILE).note,
            Some(format!(
                "capped; later text was dropped; 1 line dropped in the guest; 4 lines never arrived; the helper went silent at {at}"
            ))
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn capped_note_says_dropped_only_when_lines_were_lost() {
        let dir = fixture("guest");
        let note = |g: &Value| {
            write_guest_json(&dir, g);
            let f = read_folder(&dir).unwrap();
            status(&f, PROCESSES_FILE).note.unwrap_or_default()
        };
        let mut g = guest_json(&dir);
        g["capped"] = serde_json::json!(["proc"]);
        // The head filled and the tail kept every later line.
        g["capped_dropped"] = serde_json::json!({"proc": 0});
        let n = note(&g);
        assert!(
            n.contains("head full; every later line fit in the tail, none dropped"),
            "{n}"
        );
        assert!(!n.contains("were dropped"), "{n}");
        g["capped_dropped"] = serde_json::json!({"proc": 1});
        let n = note(&g);
        assert!(n.contains(", 1 line between were dropped"), "{n}");
        // A folder written before the count was kept.
        g.as_object_mut().unwrap().remove("capped_dropped");
        let n = note(&g);
        assert!(n.contains(", lines between were dropped"), "{n}");
        let _ = fs::remove_dir_all(&dir);
    }

    fn meta_with_end(reason: Option<&str>) -> Meta {
        let mut m = read_meta(&src_fixture("guest")).unwrap();
        m.end = reason.map(|r| crate::sandbox::runner::evidence::meta::EndMeta {
            reason: r.into(),
            unexpected: false,
            detail: String::new(),
        });
        m
    }

    fn src_fixture(name: &str) -> PathBuf {
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src/report/fixtures")).join(name)
    }

    #[test]
    fn helper_state_rules() {
        let at = "2026-11-21T20:30:50Z";
        let died = HelperState::Died { at: at.into() };
        let silent = HelperState::Silent { at: at.into() };
        let cases: [(Option<&str>, Option<&str>, &str, HelperState); 9] = [
            (Some("detached"), Some(at), "not connected", died.clone()),
            (Some("detached"), Some(at), "timed out", silent.clone()),
            (Some("detached"), Some(at), "done", HelperState::Connected),
            (Some("signal"), Some(at), "timed out", silent),
            (
                Some("guest_exited"),
                Some(at),
                "not connected",
                HelperState::Connected,
            ),
            (
                Some("error"),
                Some(at),
                "not connected",
                HelperState::Connected,
            ),
            (Some("error"), Some(at), "timed out", HelperState::Connected),
            (
                Some("detached"),
                None,
                "not connected",
                HelperState::Connected,
            ),
            (None, Some(at), "not connected", died),
        ];
        for (end, disconnected, sync, want) in cases {
            let g = serde_json::json!({
                "disconnected": disconnected,
                "sync_at_detach": sync,
                "absent": null,
            });
            assert_eq!(
                helper_state(&meta_with_end(end), Some(&g)),
                want,
                "{end:?} {disconnected:?} {sync}"
            );
        }
        let m = meta_with_end(Some("detached"));
        assert_eq!(helper_state(&m, None), HelperState::Unknown);
        let g = serde_json::json!({"absent": "no vsock", "disconnected": at, "sync_at_detach": "not connected"});
        assert_eq!(
            helper_state(&m, Some(&g)),
            HelperState::Absent {
                reason: "no vsock".into()
            }
        );
    }

    #[test]
    fn helper_state_of_a_non_object_guest_json_is_unknown() {
        let m = meta_with_end(Some("detached"));
        assert_eq!(
            helper_state(&m, Some(&serde_json::json!([]))),
            HelperState::Unknown
        );
        let dir = fixture("guest-clean");
        fs::write(dir.join(GUEST_JSON_FILE), "[]").unwrap();
        let f = read_folder(&dir).unwrap();
        assert_eq!(f.helper, HelperState::Unknown);
        assert_eq!(status(&f, GUEST_JSON_FILE).status, CoverageStatus::Present);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unreadable_guest_json_notes_the_traces() {
        let dir = fixture("guest-clean");
        fs::write(dir.join(GUEST_JSON_FILE), "{").unwrap();
        for name in [PROCESSES_FILE, FILE_EVENTS_FILE, SYSCALLS_FILE] {
            fs::remove_file(dir.join(name)).unwrap();
        }
        let f = read_folder(&dir).unwrap();
        assert_eq!(
            status(&f, GUEST_JSON_FILE).status,
            CoverageStatus::Unreadable
        );
        assert_eq!(f.helper, HelperState::Unknown);
        for name in [
            PROCESSES_FILE,
            FILE_EVENTS_FILE,
            SYSCALLS_FILE,
            KALLSYMS_FILE,
        ] {
            let c = status(&f, name);
            assert_eq!(c.status, CoverageStatus::Missing, "{name}");
            assert_eq!(
                c.note.as_deref(),
                Some("not written: guest.json unreadable"),
                "{name}"
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn capped_without_a_line_count() {
        let dir = fixture("guest");
        let mut g = guest_json(&dir);
        g["lines"]["processes"] = Value::Null;
        write_guest_json(&dir, &g);
        let f = read_folder(&dir).unwrap();
        let note = status(&f, PROCESSES_FILE).note.unwrap();
        assert!(
            note.starts_with(
                "1 unreadable line; 1 truncated line; capped: 12 lines between the start and the end were dropped; "
            ),
            "{note}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn helper_state_serializes_with_a_state_tag() {
        assert_eq!(
            serde_json::to_value(HelperState::Died { at: "T".into() }).unwrap(),
            serde_json::json!({"state": "died", "at": "T"})
        );
        assert_eq!(
            serde_json::to_value(HelperState::Unknown).unwrap(),
            serde_json::json!({"state": "unknown"})
        );
    }

    #[test]
    fn kallsyms_check_rules() {
        if crate::sandbox::runner::evidence::memory::symbols::embedded_is_placeholder() {
            eprintln!("skipped: this host's kernel map is a placeholder");
            return;
        }
        let map = symbols::embedded().unwrap();
        let whole = serde_json::json!({"kallsyms": {"status": "match"}});
        let incomplete = serde_json::json!({"kallsyms": {"status": "incomplete"}});
        let text = embedded_kallsyms();

        let k = kallsyms_check(text, &map, Some(&whole));
        assert_eq!(
            (k.status, k.mismatched, k.moved, k.completeness),
            (KallsymsStatus::Match, 0, 0, Completeness::Whole)
        );
        assert_eq!(k.symbols as usize, text.lines().count());

        // The first 100 lines never arrived.
        let lines: Vec<&str> = text.lines().collect();
        let (gone, kept) = lines.split_at(100);
        let kept_at: HashSet<(u64, &str)> = kept
            .iter()
            .filter_map(|l| parse_kallsyms_line(l))
            .map(|(a, _, n)| (a, n))
            .collect();
        let lost: HashSet<(u64, &str)> = gone
            .iter()
            .filter_map(|l| parse_kallsyms_line(l))
            .filter(|(_, t, _)| matches!(*t, "T" | "t" | "W" | "w"))
            .map(|(a, _, n)| (a, n))
            .filter(|s| !kept_at.contains(s))
            .collect();
        assert!(!lost.is_empty());
        let k = kallsyms_check(&kept.join("\n"), &map, Some(&incomplete));
        assert_eq!(k.status, KallsymsStatus::Incomplete);
        assert_eq!(k.completeness, Completeness::Incomplete);
        assert_eq!(k.mismatched, lost.len() as u64);
        assert_eq!(k.moved, 0);

        // commit_creds 0x1000 further on, wherever this architecture's
        // kernel has it.
        let at = text
            .lines()
            .filter_map(parse_kallsyms_line)
            .find(|(_, t, n)| *t == "T" && *n == "commit_creds")
            .map(|(a, _, _)| a)
            .expect("commit_creds in the embedded map");
        let moved = text.replace(
            &format!("{at:016x} T commit_creds"),
            &format!("{:016x} T commit_creds", at + 0x1000),
        );
        assert_ne!(moved, text);
        let k = kallsyms_check(&moved, &map, Some(&whole));
        assert_eq!(
            (k.status, k.mismatched, k.moved),
            (KallsymsStatus::Mismatch, 1, 1)
        );
        assert_eq!(k.examples[0].name, "commit_creds");

        let hidden: String = text
            .lines()
            .map(|l| format!("0000000000000000{}\n", &l[16..]))
            .collect();
        let k = kallsyms_check(&hidden, &map, Some(&whole));
        assert_eq!((k.status, k.moved), (KallsymsStatus::Hidden, 0));

        let k = kallsyms_check("not a kallsyms\n", &map, Some(&whole));
        assert_eq!((k.status, k.moved), (KallsymsStatus::Unparsed, 0));

        let k = kallsyms_check(text, &map, None);
        assert_eq!(
            (k.status, k.completeness),
            (KallsymsStatus::Match, Completeness::Unknown)
        );
        let odd = serde_json::json!({"kallsyms": {"status": 3}});
        assert_eq!(
            kallsyms_check(text, &map, Some(&odd)).completeness,
            Completeness::Unknown
        );

        // guest.json claims a match; the text says otherwise.
        let k = kallsyms_check(&moved, &map, Some(&whole));
        assert_eq!(
            (k.status, k.completeness),
            (KallsymsStatus::Mismatch, Completeness::Whole)
        );
        // Incomplete only overrides a judged comparison.
        let k = kallsyms_check("not a kallsyms\n", &map, Some(&incomplete));
        assert_eq!(
            (k.status, k.completeness),
            (KallsymsStatus::Unparsed, Completeness::Incomplete)
        );
    }

    #[test]
    fn too_large_guest_files_are_unreadable() {
        let dir = fixture("guest");
        let big = fs::File::create(dir.join(SYSCALLS_FILE)).unwrap();
        big.set_len(MAX_JSON_BYTES + 1).unwrap();
        let big = fs::File::create(dir.join(KALLSYMS_FILE)).unwrap();
        big.set_len(MAX_KALLSYMS_BYTES + 1).unwrap();
        let f = read_folder(&dir).unwrap();
        let c = status(&f, SYSCALLS_FILE);
        assert_eq!(c.status, CoverageStatus::Unreadable);
        assert_eq!(
            c.note,
            Some(format!("too large ({} bytes)", MAX_JSON_BYTES + 1))
        );
        let c = status(&f, KALLSYMS_FILE);
        assert_eq!(c.status, CoverageStatus::Unreadable);
        assert_eq!(
            c.note,
            Some(format!("too large ({} bytes)", MAX_KALLSYMS_BYTES + 1))
        );
        assert!(f.syscalls.is_none() && f.kallsyms.is_none());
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
