//! Appends guest stream lines to their files in the evidence folder.
//!
//! Each line is rewritten as `{"t":<host receive time>,"guest_t":…,"n":…,
//! …}` (the `s` tag dropped, the guest's field order kept) and written
//! with one `write` call, so a crash leaves whole lines. Files are created
//! on their first line: a helper that never connects leaves none. A line
//! numbered at or below the last one taken for its stream is a duplicate
//! (a resend after a reconnect) and is dropped; a jump in `n` is a gap.

use super::lines::{Parsed, Record, Stream};
use super::{FILE_EVENTS_FILE, KALLSYMS_FILE, PROCESSES_FILE, SYSCALLS_FILE};
use crate::sandbox::runner::evidence::{Evidence, Folder};
use serde::Serialize;
use std::fs::File;
use std::io::{self, Write};

/// Most gaps kept in detail; later ones are only counted.
pub const MAX_GAPS: usize = 1000;

/// Per-file limits. Past one, lines are dropped and counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Caps {
    pub proc: u64,
    pub file: u64,
    pub sys: u64,
    /// Bytes of `kallsyms.txt`.
    pub ksym_bytes: u64,
}

impl Default for Caps {
    fn default() -> Caps {
        Caps {
            proc: 50_000,
            file: 200_000,
            sys: 200_000,
            ksym_bytes: 8 * 1024 * 1024,
        }
    }
}

/// One number per stream: lines written, or the last `n` taken.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub proc: u64,
    pub file: u64,
    pub sys: u64,
    pub ksym: u64,
}

impl Counts {
    fn from_array(a: [u64; 4]) -> Counts {
        Counts {
            proc: a[0],
            file: a[1],
            sys: a[2],
            ksym: a[3],
        }
    }
}

/// Lines `from..=to` of `stream` never arrived.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Gap {
    pub stream: &'static str,
    pub from: u64,
    pub to: u64,
}

/// What [`Writer::write`] did with a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Written,
    /// `n` at or below the last taken for its stream.
    Duplicate,
    /// The stream's file is full.
    Capped,
    /// Not a stream line (hello, hb, ctl); nothing written.
    NotStream,
    /// The file could not be created or written.
    Failed,
}

/// The guest's lines going into the evidence folder.
pub struct Writer {
    folder: Folder,
    caps: Caps,
    files: [Option<File>; 4],
    /// Last `n` taken (written, capped or failed) per stream.
    last: [u64; 4],
    written: [u64; 4],
    /// The `ksym` text taken, at most `caps.ksym_bytes`: kept for the
    /// kallsyms comparison, and what the cap counts.
    ksym_text: String,
    /// The kallsyms cap was reached; every later text is refused.
    ksym_capped: bool,
    ksym_done: bool,
    duplicates: u64,
    gaps: Vec<Gap>,
    gaps_dropped: u64,
    capped: Vec<&'static str>,
    capped_lines: u64,
    bad_lines: u64,
    failed_lines: u64,
    error: Option<String>,
}

/// A stream line with the host's receive time in front.
#[derive(Serialize)]
struct Stamped<'a, T: Serialize> {
    t: &'a str,
    #[serde(flatten)]
    rec: &'a T,
}

fn file_name(s: Stream) -> &'static str {
    match s {
        Stream::Proc => PROCESSES_FILE,
        Stream::File => FILE_EVENTS_FILE,
        Stream::Sys => SYSCALLS_FILE,
        Stream::Ksym => KALLSYMS_FILE,
    }
}

impl Writer {
    /// A writer with the default [`Caps`]. Creates nothing yet.
    pub fn open(ev: &Evidence) -> io::Result<Writer> {
        Writer::with_caps(ev, Caps::default())
    }

    pub fn with_caps(ev: &Evidence, caps: Caps) -> io::Result<Writer> {
        Ok(Writer {
            folder: ev.folder(),
            caps,
            files: [None, None, None, None],
            last: [0; 4],
            written: [0; 4],
            ksym_text: String::new(),
            ksym_capped: false,
            ksym_done: false,
            duplicates: 0,
            gaps: Vec::new(),
            gaps_dropped: 0,
            capped: Vec::new(),
            capped_lines: 0,
            bad_lines: 0,
            failed_lines: 0,
            error: None,
        })
    }

    /// Takes one line received at unix time `now`.
    pub fn write(&mut self, now: i64, parsed: Parsed) -> Outcome {
        let Some(rec) = parsed.into_record() else {
            return Outcome::NotStream;
        };
        let stream = rec.stream();
        let i = stream.index();
        let n = rec.n();
        let last = self.last[i];
        if n <= last {
            self.duplicates += 1;
            return Outcome::Duplicate;
        }
        if n > last + 1 {
            if self.gaps.len() < MAX_GAPS {
                self.gaps.push(Gap {
                    stream: stream.name(),
                    from: last + 1,
                    to: n - 1,
                });
            } else {
                self.gaps_dropped += 1;
            }
        }
        // Taken from here on, whatever happens to it: the guest may free it.
        self.last[i] = n;
        let body = match self.body(now, &rec) {
            Some(b) => b,
            None => return self.cap(stream),
        };
        if body.is_empty() {
            // A `ksym` end marker without text.
            self.written[i] += 1;
            return Outcome::Written;
        }
        match self.append(stream, &body) {
            Ok(()) => {
                self.written[i] += 1;
                Outcome::Written
            }
            Err(e) => {
                self.failed_lines += 1;
                if self.error.is_none() {
                    self.error = Some(format!("could not write {}: {e}", file_name(stream)));
                }
                Outcome::Failed
            }
        }
    }

    /// The bytes to append for `rec`; `None` when its file is full.
    fn body(&mut self, now: i64, rec: &Record) -> Option<Vec<u8>> {
        let t = crate::clock::rfc3339_utc(now);
        let line = match rec {
            Record::Proc(r) => self.json_line(Stream::Proc, &t, r)?,
            Record::File(r) => self.json_line(Stream::File, &t, r)?,
            Record::Sys(r) => self.json_line(Stream::Sys, &t, r)?,
            Record::Ksym(r) => {
                if r.done {
                    self.ksym_done = true;
                }
                // Chunks split lines anywhere: appended exactly as sent.
                let Some(text) = r.text.as_ref().map(|s| s.as_str()) else {
                    return Some(Vec::new());
                };
                // Once full, always full: a smaller later chunk would
                // otherwise leave a hole in the middle of the text.
                let taken = (self.ksym_text.len() + text.len()) as u64;
                if self.ksym_capped || taken > self.caps.ksym_bytes {
                    self.ksym_capped = true;
                    return None;
                }
                // Kept even if the file write below fails: the comparison
                // judges what the guest sent, the write error has its note.
                self.ksym_text.push_str(text);
                text.as_bytes().to_vec()
            }
        };
        Some(line)
    }

    fn json_line<T: Serialize>(&self, s: Stream, t: &str, rec: &T) -> Option<Vec<u8>> {
        let cap = match s {
            Stream::Proc => self.caps.proc,
            Stream::File => self.caps.file,
            Stream::Sys => self.caps.sys,
            Stream::Ksym => u64::MAX,
        };
        if self.written[s.index()] >= cap {
            return None;
        }
        // Serializing plain structs of strings and numbers cannot fail.
        let mut v = serde_json::to_vec(&Stamped { t, rec }).unwrap_or_default();
        v.push(b'\n');
        Some(v)
    }

    fn cap(&mut self, s: Stream) -> Outcome {
        self.capped_lines += 1;
        if !self.capped.contains(&s.name()) {
            self.capped.push(s.name());
        }
        Outcome::Capped
    }

    fn append(&mut self, s: Stream, body: &[u8]) -> io::Result<()> {
        let slot = &mut self.files[s.index()];
        if slot.is_none() {
            *slot = Some(self.folder.create_file(file_name(s))?);
        }
        match slot.as_mut() {
            Some(f) => {
                f.write_all(body)?;
                f.flush()
            }
            None => Err(io::Error::other("file not open")),
        }
    }

    /// Counts a line that was not one of the known shapes.
    pub fn note_bad_line(&mut self) {
        self.bad_lines += 1;
    }

    /// The per-file limits.
    pub fn caps(&self) -> Caps {
        self.caps
    }

    /// Lines written per stream.
    pub fn counts(&self) -> Counts {
        Counts::from_array(self.written)
    }

    /// The last `n` taken per stream: what the host tells the guest it has.
    pub fn last_n(&self) -> Counts {
        Counts::from_array(self.last)
    }

    pub fn gaps(&self) -> &[Gap] {
        &self.gaps
    }

    /// Gaps past [`MAX_GAPS`], counted only.
    pub fn gaps_dropped(&self) -> u64 {
        self.gaps_dropped
    }

    pub fn duplicates(&self) -> u64 {
        self.duplicates
    }

    /// Streams whose file reached its cap, in the order they did.
    pub fn capped(&self) -> &[&'static str] {
        &self.capped
    }

    /// Lines dropped because their file was full.
    pub fn capped_lines(&self) -> u64 {
        self.capped_lines
    }

    pub fn bad_lines(&self) -> u64 {
        self.bad_lines
    }

    /// Lines lost to a create or write error.
    pub fn failed_lines(&self) -> u64 {
        self.failed_lines
    }

    /// The first create or write error.
    pub fn error(&self) -> Option<&str> {
        self.error.as_deref()
    }

    /// The `ksym` text taken so far (what `kallsyms.txt` holds unless a
    /// write failed), for the comparison at the end.
    pub fn ksym_text(&self) -> &str {
        &self.ksym_text
    }

    /// Whether a `ksym` line marked the end of a dump.
    pub fn ksym_done(&self) -> bool {
        self.ksym_done
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::runner::evidence::guest::lines::parse_line;
    use crate::sandbox::runner::evidence::guest::{
        FILE_EVENTS_FILE, KALLSYMS_FILE, PROCESSES_FILE, SYSCALLS_FILE,
    };
    use crate::sandbox::runner::evidence::{Evidence, EvidenceSpec};
    use std::fs;
    use std::path::PathBuf;

    struct Tmp {
        base: PathBuf,
        ev: Option<Evidence>,
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            self.ev.take();
            let _ = fs::remove_dir_all(&self.base);
        }
    }

    fn tmp(tag: &str) -> Tmp {
        let base = std::env::temp_dir().join(format!("fuuin-gw-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ev = Evidence::create(&EvidenceSpec {
            dir: base.clone(),
            name: "s".into(),
            owner: None,
        })
        .unwrap();
        Tmp { base, ev: Some(ev) }
    }

    fn proc_line(n: u64) -> Parsed {
        parse_line(&format!(
            r#"{{"s":"proc","guest_t":"2026-11-23T10:00:0{}Z","n":{n},"event":"start","pid":42,"ppid":1,"uid":0,"gid":0,"exe":"/bin/sh","cmd":["sh"],"cwd":"/","sample":true}}"#,
            n % 10
        ))
        .unwrap()
    }

    fn file_line(n: u64) -> Parsed {
        parse_line(&format!(
            r#"{{"s":"file","guest_t":"T","n":{n},"event":"create","path":"/tmp/x","kind":"file","pid":null,"sample":true}}"#
        ))
        .unwrap()
    }

    fn lines_of(t: &Tmp, name: &str) -> Vec<serde_json::Value> {
        let body = fs::read_to_string(t.ev.as_ref().unwrap().dir().join(name)).unwrap();
        body.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    #[test]
    fn writes_processes_jsonl_with_host_t() {
        let t = tmp("host-t");
        let mut w = Writer::open(t.ev.as_ref().unwrap()).unwrap();
        assert!(
            !t.ev.as_ref().unwrap().dir().join(PROCESSES_FILE).exists(),
            "files are created on the first line only"
        );
        assert_eq!(w.write(1_795_269_731, proc_line(1)), Outcome::Written);
        let body = fs::read_to_string(t.ev.as_ref().unwrap().dir().join(PROCESSES_FILE)).unwrap();
        assert!(
            body.starts_with(
                r#"{"t":"2026-11-21T14:02:11Z","guest_t":"2026-11-23T10:00:01Z","n":1,"event":"start","pid":42"#
            ),
            "{body}"
        );
        assert!(!body.contains("\"s\""), "{body}");
        assert!(body.ends_with("}\n"));
        let v = &lines_of(&t, PROCESSES_FILE)[0];
        assert_eq!(v["cmd"][0], "sh");
        assert_eq!(v["sample"], true);
        assert_eq!(w.counts().proc, 1);
        assert_eq!(w.last_n().proc, 1);
    }

    #[test]
    fn writer_drops_duplicates_and_backward_n() {
        let t = tmp("dups");
        let mut w = Writer::open(t.ev.as_ref().unwrap()).unwrap();
        let got: Vec<Outcome> = [1, 2, 2, 1, 3]
            .into_iter()
            .map(|n| w.write(0, proc_line(n)))
            .collect();
        assert_eq!(
            got,
            [
                Outcome::Written,
                Outcome::Written,
                Outcome::Duplicate,
                Outcome::Duplicate,
                Outcome::Written
            ]
        );
        let ns: Vec<u64> = lines_of(&t, PROCESSES_FILE)
            .iter()
            .map(|v| v["n"].as_u64().unwrap())
            .collect();
        assert_eq!(ns, [1, 2, 3]);
        assert!(w.gaps().is_empty());
        assert_eq!(w.counts().proc, 3);
        assert_eq!(w.duplicates(), 2);
    }

    #[test]
    fn records_gap_when_n_jumps() {
        let t = tmp("gap");
        let mut w = Writer::open(t.ev.as_ref().unwrap()).unwrap();
        w.write(0, proc_line(1));
        w.write(0, proc_line(4));
        assert_eq!(
            w.gaps(),
            [Gap {
                stream: "proc",
                from: 2,
                to: 3
            }]
        );
        assert_eq!(w.counts().proc, 2);
    }

    fn ksym_line(n: u64, text: &str) -> Parsed {
        parse_line(
            &serde_json::json!({"s": "ksym", "guest_t": "T", "n": n, "text": text, "done": false})
                .to_string(),
        )
        .unwrap()
    }

    #[test]
    fn ksym_chunks_are_appended_verbatim() {
        let t = tmp("ksym");
        let mut w = Writer::open(t.ev.as_ref().unwrap()).unwrap();
        // One symbol line split across two chunks.
        let a = "ffff800080000000 T _st";
        let b = "ext\nffff800080000010 t foo\n";
        assert_eq!(w.write(0, ksym_line(1, a)), Outcome::Written);
        assert_eq!(w.write(0, ksym_line(2, b)), Outcome::Written);
        let end = parse_line(r#"{"s":"ksym","guest_t":"T","n":3,"done":true}"#).unwrap();
        assert_eq!(w.write(0, end), Outcome::Written);
        let body = fs::read_to_string(t.ev.as_ref().unwrap().dir().join(KALLSYMS_FILE)).unwrap();
        assert_eq!(body, format!("{a}{b}"));
        // Kept for the comparison too.
        assert_eq!(w.ksym_text(), format!("{a}{b}"));
        assert!(w.ksym_done());
        assert_eq!(w.counts().ksym, 3);
    }

    #[test]
    fn replayed_ksym_lines_are_not_kept_twice() {
        let t = tmp("ksym-replay");
        let mut w = Writer::open(t.ev.as_ref().unwrap()).unwrap();
        assert_eq!(w.write(0, ksym_line(1, "a\n")), Outcome::Written);
        assert_eq!(w.write(0, ksym_line(2, "b\n")), Outcome::Written);
        // A reconnect resends from the host's last ack.
        assert_eq!(w.write(0, ksym_line(1, "a\n")), Outcome::Duplicate);
        assert_eq!(w.write(0, ksym_line(2, "b\n")), Outcome::Duplicate);
        assert_eq!(w.write(0, ksym_line(3, "c\n")), Outcome::Written);
        assert_eq!(w.ksym_text(), "a\nb\nc\n");
        let body = fs::read_to_string(t.ev.as_ref().unwrap().dir().join(KALLSYMS_FILE)).unwrap();
        assert_eq!(body, "a\nb\nc\n");
        assert_eq!(w.counts().ksym, 3);
    }

    #[test]
    fn ksym_cap_latches() {
        let t = tmp("ksym-cap");
        let mut w = Writer::with_caps(
            t.ev.as_ref().unwrap(),
            Caps {
                ksym_bytes: 10,
                ..Caps::default()
            },
        )
        .unwrap();
        assert_eq!(w.write(0, ksym_line(1, "12345678")), Outcome::Written);
        assert_eq!(w.write(0, ksym_line(2, "abcdef")), Outcome::Capped);
        // Would fit, but the text already has a hole: refused too.
        assert_eq!(w.write(0, ksym_line(3, "x")), Outcome::Capped);
        let body = fs::read_to_string(t.ev.as_ref().unwrap().dir().join(KALLSYMS_FILE)).unwrap();
        assert_eq!(body, "12345678");
        assert_eq!(w.ksym_text(), "12345678");
        assert_eq!(w.capped(), ["ksym"]);
        assert_eq!(w.capped_lines(), 2);
        assert_eq!(w.last_n().ksym, 3);
        assert_eq!(Caps::default().ksym_bytes, 8 * 1024 * 1024);
    }

    #[test]
    fn caps_file_events_lines() {
        let t = tmp("cap");
        let mut w = Writer::with_caps(
            t.ev.as_ref().unwrap(),
            Caps {
                file: 3,
                ..Caps::default()
            },
        )
        .unwrap();
        let got: Vec<Outcome> = (1..=5).map(|n| w.write(0, file_line(n))).collect();
        assert_eq!(&got[..3], [Outcome::Written; 3]);
        assert_eq!(&got[3..], [Outcome::Capped; 2]);
        assert_eq!(lines_of(&t, FILE_EVENTS_FILE).len(), 3);
        assert_eq!(w.capped(), ["file"]);
        assert_eq!(w.counts().file, 3);
        assert_eq!(w.capped_lines(), 2);
        // Capped lines still count as seen, so the guest can free them.
        assert_eq!(w.last_n().file, 5);
        assert_eq!(Caps::default().file, 200_000);
    }

    /// The spec's `execve` of the sample, as the helper sends it.
    fn sys_line(n: u64) -> Parsed {
        parse_line(&format!(
            r#"{{"s":"sys","guest_t":"2026-11-23T10:00:01Z","n":{n},"pid":412,"ppid":388,"uid":1000,"comm":"hello-elf","exe":"/sample/hello-elf","syscall":"execve","nr":221,"args":["0xaaaaf1c0","0xaaaaf1e0","0xffffd2a8","0x0"],"ret":0,"success":true,"cwd":"/home/alice","paths":["/sample/hello-elf"],"sockaddr":null,"argv":["/sample/hello-elf"]}}"#
        ))
        .unwrap()
    }

    #[test]
    fn writes_syscalls_jsonl() {
        let t = tmp("sys");
        let mut w = Writer::open(t.ev.as_ref().unwrap()).unwrap();
        assert_eq!(w.write(1_795_269_731, sys_line(1)), Outcome::Written);
        let connect = parse_line(
            r#"{"s":"sys","guest_t":"T","n":2,"pid":412,"ppid":388,"uid":1000,"comm":"hello-elf","exe":"/sample/hello-elf","syscall":"connect","nr":203,"args":["0x3","0xaaaae300","0x10","0x0"],"ret":-111,"success":false,"cwd":"/home/alice","paths":[],"sockaddr":{"family":"inet","addr":"93.184.216.34","port":443},"argv":null}"#,
        )
        .unwrap();
        assert_eq!(w.write(1_795_269_732, connect), Outcome::Written);
        // A resend after a reconnect is dropped.
        assert_eq!(w.write(1_795_269_733, sys_line(2)), Outcome::Duplicate);
        let body = fs::read_to_string(t.ev.as_ref().unwrap().dir().join(SYSCALLS_FILE)).unwrap();
        // The spec's field order, the host's `t` first, no `s` tag.
        assert!(
            body.starts_with(
                r#"{"t":"2026-11-21T14:02:11Z","guest_t":"2026-11-23T10:00:01Z","n":1,"pid":412,"ppid":388,"uid":1000,"comm":"hello-elf","exe":"/sample/hello-elf","syscall":"execve","nr":221,"args":["0xaaaaf1c0","0xaaaaf1e0","0xffffd2a8","0x0"],"ret":0,"success":true,"cwd":"/home/alice","paths":["/sample/hello-elf"],"sockaddr":null,"argv":["/sample/hello-elf"]}"#
            ),
            "{body}"
        );
        let v = lines_of(&t, SYSCALLS_FILE);
        assert_eq!(v.len(), 2);
        assert_eq!(v[1]["n"], 2);
        assert_eq!(v[1]["ret"], -111);
        assert_eq!(v[1]["success"], false);
        assert_eq!(
            v[1]["sockaddr"],
            serde_json::json!({"family": "inet", "addr": "93.184.216.34", "port": 443})
        );
        assert!(v[1]["argv"].is_null(), "argv is an explicit null");
        assert_eq!(w.counts().sys, 2);
        assert_eq!(w.last_n().sys, 2);
        assert_eq!(w.duplicates(), 1);
        // Other streams' files are not created.
        assert!(!t.ev.as_ref().unwrap().dir().join(PROCESSES_FILE).exists());
    }

    #[test]
    fn truncated_is_kept_only_when_sent() {
        let t = tmp("sys-trunc");
        let mut w = Writer::open(t.ev.as_ref().unwrap()).unwrap();
        let cut = parse_line(
            r#"{"s":"sys","guest_t":"T","n":1,"pid":412,"ppid":388,"uid":1000,"comm":"x","exe":"/sample/x","syscall":"execve","nr":221,"args":["0x1","0x2","0x3","0x0"],"ret":0,"success":true,"cwd":"/","paths":[],"sockaddr":null,"argv":["x"],"truncated":true}"#,
        )
        .unwrap();
        assert_eq!(w.write(0, cut), Outcome::Written);
        assert_eq!(w.write(0, sys_line(2)), Outcome::Written);
        let body = fs::read_to_string(t.ev.as_ref().unwrap().dir().join(SYSCALLS_FILE)).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        assert!(
            lines[0].ends_with(r#""argv":["x"],"truncated":true}"#),
            "{}",
            lines[0]
        );
        assert!(!lines[1].contains("truncated"), "{}", lines[1]);
    }

    #[test]
    fn proc_and_file_truncated_is_kept_only_when_sent() {
        let t = tmp("pf-trunc");
        let mut w = Writer::open(t.ev.as_ref().unwrap()).unwrap();
        let line = |l: &str| parse_line(l).unwrap();
        let start = r#"{"s":"proc","guest_t":"T","n":1,"event":"start","pid":7,"ppid":1,"uid":0,"gid":0,"exe":"/x","cmd":["x"],"cwd":"/","sample":true,"truncated":true}"#;
        let plain = r#"{"s":"proc","guest_t":"T","n":2,"event":"start","pid":8,"ppid":1,"uid":0,"gid":0,"exe":"/x","cmd":["x"],"cwd":"/","sample":true}"#;
        let file = r#"{"s":"file","guest_t":"T","n":1,"event":"create","path":"/tmp/x","kind":"file","pid":7,"sample":true,"truncated":true}"#;
        assert_eq!(w.write(0, line(start)), Outcome::Written);
        assert_eq!(w.write(0, line(plain)), Outcome::Written);
        assert_eq!(w.write(0, line(file)), Outcome::Written);
        let dir = t.ev.as_ref().unwrap().dir();
        let procs = fs::read_to_string(dir.join(PROCESSES_FILE)).unwrap();
        let procs: Vec<&str> = procs.lines().collect();
        assert!(
            procs[0].ends_with(r#""sample":true,"truncated":true}"#),
            "{}",
            procs[0]
        );
        assert!(!procs[1].contains("truncated"), "{}", procs[1]);
        let files = fs::read_to_string(dir.join(FILE_EVENTS_FILE)).unwrap();
        assert!(
            files
                .trim_end()
                .ends_with(r#""sample":true,"truncated":true}"#),
            "{files}"
        );
    }

    #[test]
    fn caps_syscall_lines() {
        let t = tmp("sys-cap");
        let mut w = Writer::with_caps(
            t.ev.as_ref().unwrap(),
            Caps {
                sys: 2,
                ..Caps::default()
            },
        )
        .unwrap();
        let got: Vec<Outcome> = [1, 2, 3, 5]
            .into_iter()
            .map(|n| w.write(0, sys_line(n)))
            .collect();
        assert_eq!(
            got,
            [
                Outcome::Written,
                Outcome::Written,
                Outcome::Capped,
                Outcome::Capped
            ]
        );
        assert_eq!(lines_of(&t, SYSCALLS_FILE).len(), 2);
        assert_eq!(w.capped(), ["sys"]);
        assert_eq!(w.counts().sys, 2);
        assert_eq!(w.capped_lines(), 2);
        // Capped lines still count as seen, and a jump is still a gap.
        assert_eq!(w.last_n().sys, 5);
        assert_eq!(
            w.gaps(),
            [Gap {
                stream: "sys",
                from: 4,
                to: 4
            }]
        );
        assert_eq!(Caps::default().sys, 200_000);
    }
}
