//! Console transcript: `console.log` (what the guest showed, as text) and
//! `commands.jsonl` (one line per command the analyst ran, plus `Ctrl-C`
//! and detach events).
//!
//! Typed input is never written as-is. A typed line becomes a command only
//! when the guest echoed the same text on the line it was typed into, so
//! input at a hidden prompt (a password) is dropped: the guest showed
//! nothing, so nothing is kept. `console.log` holds only guest output.
//!
//! A line edited with escape sequences (arrow keys, history recall) or
//! TAB (completion) differs from what the guest shows, so its command is
//! the text the guest displayed on the row instead: after the last prompt
//! marker (`$ ` or `# `) if one is shown, else all of it since the line's
//! first keystroke. A hidden prompt displays nothing, so nothing is kept.
//!
//! The guest draws that row, so such a command is only what the guest
//! claims was run: it is logged with [`Source::Shown`] and never decides
//! anything. Whether a line is a shutdown command (which runs the
//! shutdown memory check early) and whether the session ended after one
//! are decided only from bytes the analyst typed ([`Source::Typed`]).

use super::Evidence;
use crate::clock::{now_secs, rfc3339_utc};
use crate::sandbox::runner::console::{ConsoleEvent, ConsoleSink};
use serde::Serialize;
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;

/// Longest echo row tracked; output past it on one row is not tracked.
const ROW_MAX: usize = 16 * 1024;
/// Longest typed line kept; longer lines are dropped.
const LINE_MAX: usize = 16 * 1024;
/// Most typed lines waiting for their echo.
const PENDING_MAX: usize = 16;
/// Longest CSI parameter string parsed in guest output.
const CSI_MAX: usize = 32;

/// Where a logged command's text came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    /// The analyst typed exactly this text, and the guest echoed it.
    Typed,
    /// Taken from the row the guest drew (an edited line): the guest chose
    /// it, so it is the guest's claim, not proof of what the analyst ran.
    Shown,
}

/// One entry of `commands.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Logged {
    Command { text: String, source: Source },
    Event(&'static str),
}

#[derive(Serialize)]
struct CmdLine<'a> {
    t: String,
    cmd: &'a str,
    source: Source,
}

#[derive(Serialize)]
struct EventLine {
    t: String,
    event: &'static str,
}

/// The `commands.jsonl` line (without the newline) for `l` at unix time `t`.
pub fn to_jsonl_line(t: i64, l: &Logged) -> String {
    let t = rfc3339_utc(t);
    let r = match l {
        Logged::Command { text, source } => serde_json::to_string(&CmdLine {
            t,
            cmd: text,
            source: *source,
        }),
        Logged::Event(event) => serde_json::to_string(&EventLine { t, event }),
    };
    // Serializing a struct of strings cannot fail.
    r.unwrap_or_default()
}

/// Whether `cmd` powers off or restarts the guest: `poweroff`, `halt`,
/// `reboot`, `shutdown` (any arguments, optionally after `sudo`/`doas`
/// and their flags, by path or bare name), or `init 0` / `init 6`.
pub fn is_shutdown_command(cmd: &str) -> bool {
    let mut words = cmd.split_whitespace();
    let mut first = words.next();
    if matches!(first, Some("sudo" | "doas")) {
        first = words.find(|w| !w.starts_with('-'));
    }
    let Some(first) = first else {
        return false;
    };
    match first.rsplit('/').next().unwrap_or(first) {
        "poweroff" | "halt" | "reboot" | "shutdown" => true,
        "init" => matches!(words.next(), Some("0" | "6")),
        _ => false,
    }
}

/// A typed line waiting for its echo.
#[derive(Debug)]
enum Pending {
    /// Kept if the row ends with this typed text.
    Typed(Vec<u8>),
    /// Edited line: the row's displayed text is the command. Holds the
    /// typed bytes, so a row showing exactly them still counts as typed.
    Shown(Vec<u8>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Esc {
    None,
    Start,
    Csi,
}

/// Turns console traffic into transcript text and logged commands. Pure:
/// no files, no clock unless asked ([`Recorder::set_clock`]).
pub struct Recorder {
    clock: fn() -> i64,
    /// Guest output as text (CRLF to LF), not yet taken.
    console: String,
    /// A `\r` held to see whether `\n` follows.
    held_cr: bool,
    /// An incomplete UTF-8 sequence at the end of the last output.
    utf8_tail: Vec<u8>,
    /// The line being typed, and whether one has started.
    line: Vec<u8>,
    in_line: bool,
    /// The line contained an escape sequence or TAB.
    edited: bool,
    in_esc: Esc,
    /// The screen row the guest echoes the typed line into, from the
    /// line's first typed byte on, with the cursor column.
    row: Vec<u8>,
    col: usize,
    out_esc: Esc,
    csi: Vec<u8>,
    /// Typed lines whose echo has not been seen yet, with their end time.
    pending: VecDeque<(i64, Pending)>,
    logged: Vec<(i64, Logged)>,
    /// A line was entered after the last logged command and was never
    /// logged (the guest did not echo it, or it was pushed out of
    /// [`PENDING_MAX`]). Cleared when a command is logged.
    unlogged: bool,
}

impl Default for Recorder {
    fn default() -> Self {
        Self::new()
    }
}

impl Recorder {
    pub fn new() -> Recorder {
        Recorder {
            clock: now_secs,
            console: String::new(),
            held_cr: false,
            utf8_tail: Vec::new(),
            line: Vec::new(),
            in_line: false,
            edited: false,
            in_esc: Esc::None,
            row: Vec::new(),
            col: 0,
            out_esc: Esc::None,
            csi: Vec::new(),
            pending: VecDeque::new(),
            logged: Vec::new(),
            unlogged: false,
        }
    }

    /// Replaces the clock (unix seconds) used to time logged entries.
    pub fn set_clock(&mut self, clock: fn() -> i64) {
        self.clock = clock;
    }

    /// The console text recorded and not yet taken by [`Self::take_console`].
    pub fn console_text(&self) -> &str {
        &self.console
    }

    /// Takes the console text recorded so far.
    pub fn take_console(&mut self) -> String {
        std::mem::take(&mut self.console)
    }

    /// Everything logged, oldest first.
    pub fn commands(&self) -> &[(i64, Logged)] {
        &self.logged
    }

    /// The most recent logged command, typed or shown.
    pub fn last_command(&self) -> Option<&str> {
        self.last().map(|(c, _)| c)
    }

    /// The most recent logged command if the analyst typed it
    /// ([`Source::Typed`]); `None` when there is none or the most recent
    /// one was taken from a row the guest drew. An earlier typed command
    /// does not stand in for a later shown one, so a guest cannot have an
    /// old typed `poweroff` explain a shutdown it chose later.
    ///
    /// Nor does it stand in for a later line the guest never echoed: when
    /// a line was entered after it and was not logged (or is still waiting
    /// for its echo), this is `None`. Otherwise a guest could refuse a
    /// typed `reboot`, stop echoing, and power off later as if expected.
    /// A line typed at a hidden prompt counts the same way, as the guest
    /// showed nothing that tells it apart.
    pub fn last_typed_command(&self) -> Option<&str> {
        if self.unlogged || !self.pending.is_empty() {
            return None;
        }
        self.last()
            .and_then(|(c, s)| (s == Source::Typed).then_some(c))
    }

    fn last(&self) -> Option<(&str, Source)> {
        self.logged.iter().rev().find_map(|(_, l)| match l {
            Logged::Command { text, source } => Some((text.as_str(), *source)),
            Logged::Event(_) => None,
        })
    }

    /// Bytes the guest showed on the host terminal.
    pub fn output(&mut self, bytes: &[u8]) {
        self.append_text(bytes);
        for &b in bytes {
            self.echo_byte(b);
        }
    }

    /// Bytes forwarded to the guest.
    pub fn input(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.typed_byte(b);
        }
    }

    pub fn event(&mut self, ev: ConsoleEvent) {
        match ev {
            ConsoleEvent::Interrupt => {
                self.line.clear();
                self.in_line = false;
                self.edited = false;
                self.log(Logged::Event("interrupt"));
            }
            ConsoleEvent::Detached => {
                self.finish();
                self.log(Logged::Event("detached"));
            }
        }
    }

    /// Whether the line typed so far is a shutdown command
    /// ([`is_shutdown_command`]), asked just before its Enter is forwarded.
    /// Decided from the typed bytes alone (not blank, under [`LINE_MAX`],
    /// decoded lossily), without waiting for the guest's echo or for
    /// earlier lines: a `poweroff` sent with its Enter in one write reaches
    /// here before the guest has echoed it.
    ///
    /// The guest draws the row, so the row never makes a line a shutdown
    /// command: otherwise a root guest could answer an arrow key or TAB by
    /// drawing `# poweroff` and have the shutdown memory check run, and
    /// count as final, at a moment it chose. An edited line (history
    /// recall, completion) counts only when the analyst typed the whole
    /// shutdown command and the row shows exactly that, so a recalled `ls`
    /// over a typed `poweroff` is not one. A recalled or completed shutdown
    /// is therefore not seen here: the guest goes down without the early
    /// check, and that is reported rather than trusted.
    ///
    /// A shutdown command typed at a hidden prompt (as a password) also
    /// counts here and runs the shutdown hook early; [`Self::end_line`]
    /// still logs only what the guest echoed.
    pub fn current_line_is_shutdown(&self) -> bool {
        if !self.in_line {
            return false;
        }
        let typed = &self.line;
        if typed.iter().all(|c| c.is_ascii_whitespace()) || typed.len() >= LINE_MAX {
            return false;
        }
        let text = String::from_utf8_lossy(typed);
        if !is_shutdown_command(&text) {
            return false;
        }
        !self.edited || shown(&self.row).as_deref() == Some(text.trim())
    }

    /// Nothing more will be echoed: settles every line still waiting for
    /// its echo against the current row.
    pub fn finish(&mut self) {
        while let Some((t, p)) = self.pending.pop_front() {
            self.settle(t, &p);
        }
    }

    /// Logs a waiting line if the current row shows it.
    fn settle(&mut self, t: i64, p: &Pending) {
        let l = match p {
            Pending::Typed(typed) => echoed(&self.row, typed).then(|| command(typed)),
            Pending::Shown(typed) => shown(&self.row).map(|text| shown_command(text, typed)),
        };
        match l {
            Some(l) => self.log_command(t, l),
            None => self.unlogged = true,
        }
    }

    /// Logs a command entered at `t`; it is now the most recent line.
    fn log_command(&mut self, t: i64, l: Logged) {
        self.unlogged = false;
        self.logged.push((t, l));
    }

    /// The first typed byte of a line: its echo starts here, so forget
    /// the prompt.
    fn begin_line(&mut self) {
        if !self.in_line {
            self.in_line = true;
            self.row.clear();
            self.col = 0;
        }
    }

    fn log(&mut self, l: Logged) {
        let t = (self.clock)();
        self.logged.push((t, l));
    }

    fn append_text(&mut self, bytes: &[u8]) {
        let mut data = std::mem::take(&mut self.utf8_tail);
        for &b in bytes {
            if self.held_cr {
                self.held_cr = false;
                if b != b'\n' {
                    data.push(b'\r');
                }
            }
            if b == b'\r' {
                self.held_cr = true;
            } else {
                data.push(b);
            }
        }
        let mut rest = &data[..];
        loop {
            match std::str::from_utf8(rest) {
                Ok(s) => {
                    self.console.push_str(s);
                    break;
                }
                Err(e) => {
                    let (ok, bad) = rest.split_at(e.valid_up_to());
                    // `ok` was just validated.
                    self.console
                        .push_str(std::str::from_utf8(ok).unwrap_or_default());
                    match e.error_len() {
                        Some(n) => {
                            self.console.push('\u{FFFD}');
                            rest = &bad[n..];
                        }
                        None => {
                            // Incomplete at the end: wait for the rest.
                            self.utf8_tail = bad.to_vec();
                            break;
                        }
                    }
                }
            }
        }
    }

    fn typed_byte(&mut self, b: u8) {
        match self.in_esc {
            Esc::Start => {
                self.in_esc = if b == b'[' || b == b'O' {
                    Esc::Csi
                } else {
                    Esc::None
                };
                return;
            }
            Esc::Csi => {
                if (0x40..=0x7e).contains(&b) {
                    self.in_esc = Esc::None;
                }
                return;
            }
            Esc::None => {}
        }
        match b {
            0x1b | b'\t' => {
                self.begin_line();
                self.edited = true;
                if b == 0x1b {
                    self.in_esc = Esc::Start;
                }
            }
            b'\r' | b'\n' => self.end_line(),
            0x7f | 0x08 => {
                // One character, not one byte.
                while let Some(c) = self.line.pop() {
                    if c & 0xc0 != 0x80 {
                        break;
                    }
                }
            }
            0x15 => self.line.clear(),
            0x17 => {
                while self.line.last() == Some(&b' ') {
                    self.line.pop();
                }
                while self.line.last().is_some_and(|&c| c != b' ') {
                    self.line.pop();
                }
            }
            0x03 => {
                self.line.clear();
                self.in_line = false;
                self.edited = false;
            }
            0x20..=0x7e | 0x80..=0xff => {
                self.begin_line();
                if self.line.len() < LINE_MAX {
                    self.line.push(b);
                }
            }
            _ => {}
        }
    }

    fn end_line(&mut self) {
        let typed = std::mem::take(&mut self.line);
        let edited = std::mem::take(&mut self.edited);
        self.in_line = false;
        let t = (self.clock)();
        let p = if edited {
            // What the guest showed when Enter was pressed is the command;
            // an empty row may still be waiting for its echo.
            if self.pending.is_empty()
                && let Some(text) = shown(&self.row)
            {
                self.log_command(t, shown_command(text, &typed));
                return;
            }
            Pending::Shown(typed)
        } else {
            if typed.iter().all(|c| c.is_ascii_whitespace()) || typed.len() >= LINE_MAX {
                return;
            }
            if self.pending.is_empty() && echoed(&self.row, &typed) {
                self.log_command(t, command(&typed));
                return;
            }
            Pending::Typed(typed)
        };
        if self.pending.len() >= PENDING_MAX {
            self.pending.pop_front();
            self.unlogged = true;
        }
        self.pending.push_back((t, p));
    }

    fn echo_byte(&mut self, b: u8) {
        match self.out_esc {
            Esc::Start => {
                self.out_esc = if b == b'[' { Esc::Csi } else { Esc::None };
                self.csi.clear();
                return;
            }
            Esc::Csi => {
                if (0x40..=0x7e).contains(&b) {
                    self.out_esc = Esc::None;
                    self.csi_final(b);
                } else if self.csi.len() < CSI_MAX {
                    self.csi.push(b);
                }
                return;
            }
            Esc::None => {}
        }
        match b {
            0x1b => self.out_esc = Esc::Start,
            b'\r' => self.col = 0,
            b'\n' => {
                // The guest ended the row: the oldest waiting line is
                // either on it or was never shown.
                if let Some((t, p)) = self.pending.pop_front() {
                    self.settle(t, &p);
                }
                self.row.clear();
                self.col = 0;
            }
            0x08 => self.col = self.col.saturating_sub(1),
            0x20..=0x7e | 0x80..=0xff => self.put(b),
            _ => {}
        }
    }

    fn put(&mut self, b: u8) {
        if self.col >= ROW_MAX {
            return;
        }
        if self.col < self.row.len() {
            self.row[self.col] = b;
        } else {
            self.row.resize(self.col, b' ');
            self.row.push(b);
        }
        self.col += 1;
    }

    fn csi_final(&mut self, fin: u8) {
        let n = std::str::from_utf8(&self.csi)
            .ok()
            .and_then(|p| p.parse::<usize>().ok())
            .unwrap_or(1)
            .clamp(1, ROW_MAX);
        match fin {
            // Erase to the end of the line.
            b'K' if self.csi.is_empty() || self.csi == b"0" => self.row.truncate(self.col),
            b'D' => self.col = self.col.saturating_sub(n),
            b'C' => self.col = (self.col + n).min(ROW_MAX),
            // Delete characters at the cursor.
            b'P' if self.col < self.row.len() => {
                let end = (self.col + n).min(self.row.len());
                self.row.drain(self.col..end);
            }
            _ => {}
        }
    }
}

/// Whether the guest showed `typed` as the end of `row`.
fn echoed(row: &[u8], typed: &[u8]) -> bool {
    let end = row.iter().rposition(|&c| c != b' ').map_or(0, |i| i + 1);
    !typed.is_empty() && row[..end].ends_with(typed)
}

/// The command text the guest displays on `row`: after the last prompt
/// marker (`$ ` or `# `) if there is one, else the whole row; trimmed.
/// `None` if that is empty.
fn shown(row: &[u8]) -> Option<String> {
    let start = row
        .windows(2)
        .rposition(|w| w == b"$ " || w == b"# ")
        .map_or(0, |i| i + 2);
    let text = String::from_utf8_lossy(&row[start..]);
    let text = text.trim();
    (!text.is_empty()).then(|| text.to_string())
}

fn command(typed: &[u8]) -> Logged {
    Logged::Command {
        text: String::from_utf8_lossy(typed).into_owned(),
        source: Source::Typed,
    }
}

/// The command for an edited line whose row shows `text`: typed when the
/// analyst typed exactly that text (the guest can only have echoed it),
/// else shown, as the guest drew it.
fn shown_command(text: String, typed: &[u8]) -> Logged {
    let source = if String::from_utf8_lossy(typed).trim() == text {
        Source::Typed
    } else {
        Source::Shown
    };
    Logged::Command { text, source }
}

/// The session's console transcript files, fed by the console bridge.
/// Files are flushed after every call; a write error is kept for
/// [`Transcript::take_error`] and stops further writes.
pub struct Transcript {
    rec: Recorder,
    console: File,
    /// Where `console.log` is, for [`Transcript::tail_contains`].
    console_path: PathBuf,
    commands: File,
    written: usize,
    error: Option<io::Error>,
    /// Bytes of console text seen so far, written or not.
    console_bytes: u64,
    /// Most bytes of console text written to `console.log`.
    console_cap: u64,
}

/// Most console text kept in `console.log` (256 MiB); later output is
/// counted but not written, and `meta.json` gets a note.
pub const CONSOLE_CAP: u64 = 256 * 1024 * 1024;

impl Transcript {
    /// Creates `console.log` (with its header line) and `commands.jsonl`.
    pub fn open(ev: &Evidence) -> io::Result<Transcript> {
        let mut console = ev.create_file("console.log")?;
        writeln!(
            console,
            "# console transcript, started {}",
            rfc3339_utc(now_secs())
        )?;
        console.flush()?;
        let commands = ev.create_file("commands.jsonl")?;
        Ok(Transcript {
            rec: Recorder::new(),
            console,
            console_path: ev.dir().join("console.log"),
            commands,
            written: 0,
            error: None,
            console_bytes: 0,
            console_cap: CONSOLE_CAP,
        })
    }

    /// The note for `meta.json` when console text went past the cap.
    pub fn cap_note(&self) -> Option<String> {
        (self.console_bytes > self.console_cap).then(|| {
            format!(
                "console.log stopped at {} MiB; {} later bytes of console output were not saved",
                self.console_cap / (1024 * 1024),
                self.console_bytes - self.console_cap
            )
        })
    }

    /// The most recent command, only if the analyst typed it
    /// ([`Recorder::last_typed_command`]). It decides whether a guest
    /// shutdown was expected, so a command the guest drew never counts.
    pub fn last_command(&self) -> Option<String> {
        self.rec.last_typed_command().map(String::from)
    }

    /// Settles lines still waiting for their echo (the console has ended).
    pub fn finish(&mut self) {
        self.rec.finish();
        self.sync();
    }

    /// Whether the last `bytes` of `console.log` contain `needle` (a
    /// needle cut by the window's start does not count). The file is
    /// reopened read-only, never through a symlink, and must be the one
    /// being written; any error reads as false.
    pub fn tail_contains(&self, needle: &str, bytes: usize) -> bool {
        self.read_tail(bytes).is_ok_and(|tail| {
            let n = needle.as_bytes();
            !n.is_empty() && tail.windows(n.len()).any(|w| w == n)
        })
    }

    fn read_tail(&self, bytes: usize) -> io::Result<Vec<u8>> {
        let mut f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&self.console_path)?;
        let (ours, md) = (self.console.metadata()?, f.metadata()?);
        if (ours.dev(), ours.ino()) != (md.dev(), md.ino()) {
            return Err(io::Error::other("console.log was replaced"));
        }
        let len = md.len();
        let want = len.min(u64::try_from(bytes).unwrap_or(u64::MAX));
        f.seek(SeekFrom::Start(len - want))?;
        let mut tail = Vec::new();
        f.take(want).read_to_end(&mut tail)?;
        Ok(tail)
    }

    /// The first write error, if one stopped the transcript.
    pub fn take_error(&mut self) -> Option<io::Error> {
        self.error.take()
    }

    fn sync(&mut self) {
        let text = self.rec.take_console();
        let new = &self.rec.commands()[self.written..];
        self.written += new.len();
        if self.error.is_some() {
            return;
        }
        let mut lines = String::new();
        for (t, l) in new {
            lines.push_str(&to_jsonl_line(*t, l));
            lines.push('\n');
        }
        // Only what still fits under the cap is written (cut on a byte
        // boundary; the file is text for humans, a split character at the
        // very end is harmless).
        let room = self.console_cap.saturating_sub(self.console_bytes);
        let keep = &text.as_bytes()[..text.len().min(usize::try_from(room).unwrap_or(usize::MAX))];
        self.console_bytes = self.console_bytes.saturating_add(text.len() as u64);
        let r = (|| -> io::Result<()> {
            if !keep.is_empty() {
                self.console.write_all(keep)?;
                self.console.flush()?;
            }
            if !lines.is_empty() {
                self.commands.write_all(lines.as_bytes())?;
                self.commands.flush()?;
            }
            Ok(())
        })();
        if let Err(e) = r {
            self.error = Some(e);
        }
    }
}

impl ConsoleSink for Transcript {
    fn output(&mut self, shown: &[u8]) {
        self.rec.output(shown);
        self.sync();
    }

    fn input(&mut self, typed: &[u8]) {
        self.rec.input(typed);
        self.sync();
    }

    fn event(&mut self, ev: ConsoleEvent) {
        self.rec.event(ev);
        self.sync();
    }

    fn line_pending_shutdown(&self) -> bool {
        self.rec.current_line_is_shutdown()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::runner::console::ConsoleEvent;

    fn typed(text: &str) -> Logged {
        Logged::Command {
            text: text.into(),
            source: Source::Typed,
        }
    }

    fn shown_by_guest(text: &str) -> Logged {
        Logged::Command {
            text: text.into(),
            source: Source::Shown,
        }
    }

    #[test]
    fn console_log_stops_at_the_cap_and_keeps_counting() {
        use crate::sandbox::runner::evidence::EvidenceSpec;
        let base = std::env::temp_dir().join(format!("fuuin-tr-cap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ev = Evidence::create(&EvidenceSpec {
            dir: base.clone(),
            name: "fuuin_x_2026-11-21_10-00-00".into(),
            owner: None,
        })
        .unwrap();
        let mut t = Transcript::open(&ev).unwrap();
        t.console_cap = 10;
        assert_eq!(t.cap_note(), None);
        t.output(b"0123456");
        assert_eq!(t.cap_note(), None);
        t.output(b"789abcdef");
        t.output(b"more");
        let n = t.cap_note().unwrap();
        assert!(n.contains("10 later bytes"), "{n}");
        assert!(n.starts_with("console.log stopped at 0 MiB"), "{n}");
        let body = std::fs::read_to_string(ev.dir().join("console.log")).unwrap();
        assert!(body.ends_with("\n0123456789"), "{body:?}");
        assert!(t.take_error().is_none());
        drop(t);
        drop(ev);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn tail_contains_reads_only_the_tail() {
        use crate::sandbox::runner::evidence::EvidenceSpec;
        let base = std::env::temp_dir().join(format!("fuuin-tr-tail-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let ev = Evidence::create(&EvidenceSpec {
            dir: base.clone(),
            name: "fuuin_x_2026-11-21_10-00-00".into(),
            owner: None,
        })
        .unwrap();
        let mut t = Transcript::open(&ev).unwrap();
        assert!(!t.tail_contains("Kernel panic", 4096));
        t.output(b"[  12.5] Kernel panic - not syncing: Attempted to kill init!\r\n");
        assert!(t.tail_contains("Kernel panic", 4096));
        // 5000 bytes later the panic is out of the last 4 KiB.
        t.output(&[b'x'; 5000]);
        assert!(!t.tail_contains("Kernel panic", 4096));
        assert!(t.tail_contains("Kernel panic", 8192));
        // A needle cut by the window's start is not found.
        t.output(b"Kernel panic");
        assert!(t.tail_contains("Kernel panic", 12));
        assert!(!t.tail_contains("Kernel panic", 11));
        drop(t);
        drop(ev);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn echoed_line_is_a_command() {
        let mut r = Recorder::new();
        r.set_clock(|| 1_795_269_731);
        r.output(b"web-07:~$ ");
        r.input(b"ls -la");
        r.output(b"ls -la");
        r.input(b"\r");
        r.output(b"\r\ntotal 0\r\n");
        assert_eq!(r.commands(), &[(1_795_269_731, typed("ls -la"))]);
        assert_eq!(
            to_jsonl_line(1_795_269_731, &r.commands()[0].1),
            r#"{"t":"2026-11-21T14:02:11Z","cmd":"ls -la","source":"typed"}"#
        );
        assert_eq!(r.last_command(), Some("ls -la"));
        assert_eq!(r.last_typed_command(), Some("ls -la"));
        assert!(r.console_text().contains("web-07:~$ ls -la\ntotal 0\n"));
    }

    #[test]
    fn hidden_input_is_never_logged() {
        let mut r = Recorder::new();
        r.output(b"Password: ");
        r.input(b"hunter2");
        r.input(b"\r");
        r.output(b"\r\n# ");
        assert!(r.commands().is_empty());
        assert!(!r.console_text().contains("hunter2"));
    }

    #[test]
    fn backspace_and_events() {
        let mut r = Recorder::new();
        r.input(b"lx\x7fs");
        r.output(b"lx\x08 \x08s");
        r.input(b"\n");
        r.output(b"\r\n");
        assert_eq!(r.commands()[0].1, typed("ls"));
        r.event(ConsoleEvent::Interrupt);
        r.event(ConsoleEvent::Detached);
        assert_eq!(r.commands()[1].1, Logged::Event("interrupt"));
        assert_eq!(r.commands()[2].1, Logged::Event("detached"));
        assert!(to_jsonl_line(0, &r.commands()[2].1).contains(r#""event":"detached""#));
    }

    #[test]
    fn recalled_command_is_logged() {
        let mut r = Recorder::new();
        r.output(b"web-07:~$ ");
        r.input(b"\x1b[A");
        r.output(b"poweroff");
        r.input(b"\r");
        r.output(b"\r\n");
        assert_eq!(r.last_command(), Some("poweroff"));
        // Logged as the guest showed it, not as typed.
        assert_eq!(r.commands()[0].1, shown_by_guest("poweroff"));
        assert_eq!(r.last_typed_command(), None);
    }

    #[test]
    fn tab_completed_command_is_logged() {
        let mut r = Recorder::new();
        r.input(b"powe\t");
        r.output(b"poweroff");
        r.input(b"\r");
        assert_eq!(r.last_command(), Some("poweroff"));
        assert_eq!(r.last_typed_command(), None);
        assert_eq!(
            to_jsonl_line(1_795_269_731, &r.commands()[0].1),
            r#"{"t":"2026-11-21T14:02:11Z","cmd":"poweroff","source":"shown"}"#
        );
    }

    #[test]
    fn edited_line_showing_exactly_what_was_typed_is_typed() {
        // Typed in full, cursor moved left and back: the row shows the
        // typed text, which the guest can only have echoed.
        let mut r = Recorder::new();
        r.output(b"web-07:~$ ");
        r.input(b"poweroff");
        r.output(b"poweroff");
        r.input(b"\x1b[D\x1b[C");
        r.output(b"\x08f");
        assert!(r.current_line_is_shutdown());
        r.input(b"\r");
        assert_eq!(r.commands()[0].1, typed("poweroff"));
        assert_eq!(r.last_typed_command(), Some("poweroff"));
    }

    #[test]
    fn guest_drawn_shutdown_on_an_edited_line_is_never_trusted() {
        // The analyst types `ls` and presses TAB. The guest answers by
        // drawing `# poweroff` in concealed text, which the analyst does
        // not see but the row model reads.
        let mut r = Recorder::new();
        r.output(b"web-07:~$ ");
        r.input(b"ls\t");
        r.output(b"\x1b[8m\r# poweroff\x1b[0m");
        assert!(!r.current_line_is_shutdown());
        r.input(b"\r");
        r.output(b"\r\n");
        assert_eq!(r.commands()[0].1, shown_by_guest("poweroff"));
        assert_eq!(r.last_typed_command(), None);
        // An older typed shutdown does not explain a later guest-drawn one.
        let mut r = Recorder::new();
        r.output(b"web-07:~$ ");
        r.input(b"poweroff");
        r.output(b"poweroff");
        r.input(b"\r");
        r.output(b"\r\nweb-07:~$ ");
        assert_eq!(r.last_typed_command(), Some("poweroff"));
        r.input(b"\x1b[A");
        r.output(b"\r# reboot");
        r.input(b"\r");
        assert_eq!(r.last_typed_command(), None);
        // A line settled later from the row (an earlier line was still
        // waiting for its echo) is shown too.
        let mut r = Recorder::new();
        r.output(b"web-07:~$ ");
        r.input(b"ls\r");
        r.input(b"\t\r");
        r.output(b"ls\r\n# halt");
        r.finish();
        assert_eq!(r.commands()[1].1, shown_by_guest("halt"));
        assert_eq!(r.last_typed_command(), None);
    }

    #[test]
    fn unechoed_later_line_stops_an_old_typed_shutdown_counting() {
        // `sudo reboot` is echoed and logged. The guest refuses it, stops
        // echoing, and the analyst's `ps` is never shown.
        let mut r = Recorder::new();
        r.output(b"web-07:~$ ");
        r.input(b"sudo reboot");
        r.output(b"sudo reboot");
        r.input(b"\r");
        r.output(b"\r\nreboot: failed to talk to init\r\nweb-07:~$ ");
        assert_eq!(r.last_typed_command(), Some("sudo reboot"));
        r.input(b"ps\r");
        // Still waiting for its echo: the reboot is no longer the last line.
        assert_eq!(r.last_typed_command(), None);
        r.output(b"\r\n");
        r.finish();
        assert_eq!(r.last_command(), Some("sudo reboot"));
        assert_eq!(r.last_typed_command(), None);
        // A later echoed command is the last one again.
        r.output(b"web-07:~$ ");
        r.input(b"poweroff");
        r.output(b"poweroff");
        r.input(b"\r");
        assert_eq!(r.last_typed_command(), Some("poweroff"));
        // Blank lines are not commands and change nothing.
        r.input(b"\r  \r");
        r.finish();
        assert_eq!(r.last_typed_command(), Some("poweroff"));
    }

    #[test]
    fn unechoed_edited_line_also_counts() {
        // A recalled line at a row the guest leaves blank is a line the
        // analyst entered too.
        let mut r = Recorder::new();
        r.output(b"web-07:~$ ");
        r.input(b"halt");
        r.output(b"halt");
        r.input(b"\r");
        r.output(b"\r\n");
        assert_eq!(r.last_typed_command(), Some("halt"));
        r.input(b"\x1b[A\r");
        r.output(b"\r\n");
        r.finish();
        assert_eq!(r.last_typed_command(), None);
    }

    #[test]
    fn recall_at_hidden_prompt_logs_nothing() {
        let mut r = Recorder::new();
        r.output(b"Password: ");
        r.input(b"\x1b[A\r");
        r.output(b"\r\n");
        assert!(r.commands().is_empty());
        // A secret edited with an arrow key is still never shown.
        r.output(b"Password: ");
        r.input(b"hunter2\x1b[D\r");
        r.output(b"\r\n");
        r.finish();
        assert!(r.commands().is_empty());
        assert!(!r.console_text().contains("hunter2"));
    }

    #[test]
    fn recalled_line_redrawn_with_prompt_keeps_text_after_marker() {
        let mut r = Recorder::new();
        r.output(b"root@web-07:~# ");
        r.input(b"\x1b[A");
        r.output(b"\rroot@web-07:~# sudo poweroff\x1b[K");
        r.input(b"\r");
        r.output(b"\r\n");
        assert_eq!(r.last_command(), Some("sudo poweroff"));
    }

    #[test]
    fn finish_settles_pending_line() {
        let mut r = Recorder::new();
        r.output(b"web-07:~$ ");
        r.input(b"poweroff\r");
        r.output(b"poweroff");
        assert_eq!(r.last_command(), None);
        r.finish();
        assert_eq!(r.last_command(), Some("poweroff"));
        // Settled once: a second finish adds nothing.
        r.finish();
        assert_eq!(r.commands().len(), 1);
    }

    #[test]
    fn line_pending_shutdown_follows_end_line_rule() {
        let mut r = Recorder::new();
        assert!(!r.current_line_is_shutdown());
        // Typed and echoed.
        r.output(b"web-07:~$ ");
        r.input(b"poweroff");
        r.output(b"poweroff");
        assert!(r.current_line_is_shutdown());
        r.input(b"\r");
        r.output(b"\r\n");
        assert!(!r.current_line_is_shutdown());
        // Typed at a hidden prompt and never echoed: decided from the
        // typed bytes, so a typed shutdown line still is one.
        r.output(b"Password: ");
        r.input(b"reboot");
        assert!(r.current_line_is_shutdown());
        r.input(b"\r");
        r.output(b"\r\nweb-07:~$ ");
        // Not a shutdown command.
        r.input(b"ls");
        r.output(b"ls");
        assert!(!r.current_line_is_shutdown());
        r.input(b"\r");
        r.output(b"\r\nfile\r\nroot@web-07:~# ");
        // Recalled: the guest drew it, so it does not count.
        r.input(b"\x1b[A");
        r.output(b"\rroot@web-07:~# sudo poweroff\x1b[K");
        assert!(!r.current_line_is_shutdown());
        r.input(b"\r");
        r.output(b"\r\n");
        assert!(!r.current_line_is_shutdown());
    }

    #[test]
    fn typed_shutdown_counts_before_its_echo() {
        // `poweroff` and its Enter sent in one write: the Enter is handled
        // before the guest echoes the line.
        let mut r = Recorder::new();
        r.output(b"web-07:~$ ");
        r.input(b"poweroff");
        assert!(r.current_line_is_shutdown());
        // An earlier line still waiting for its echo does not matter.
        let mut r = Recorder::new();
        r.output(b"web-07:~$ ");
        r.input(b"ls\r");
        r.input(b"poweroff");
        assert!(r.current_line_is_shutdown());
        // Blank and over-long lines never are.
        let mut r = Recorder::new();
        r.input(b"   ");
        assert!(!r.current_line_is_shutdown());
        let mut r = Recorder::new();
        let mut long = b"poweroff ".to_vec();
        long.resize(LINE_MAX + 8, b'x');
        r.input(&long);
        assert!(!r.current_line_is_shutdown());
    }

    #[test]
    fn typed_password_without_echo_is_not_shutdown() {
        let mut r = Recorder::new();
        r.output(b"Password: ");
        r.input(b"e2e-root-pw");
        assert!(!r.current_line_is_shutdown());
    }

    #[test]
    fn edited_line_needs_the_typed_shutdown_and_a_matching_row() {
        // Typed `ls`, then recalled `poweroff` from history: the row alone
        // is the guest's word, so it is not a shutdown line.
        let mut r = Recorder::new();
        r.output(b"web-07:~$ ");
        r.input(b"ls");
        r.input(b"\x1b[A");
        r.output(b"\rweb-07:~$ poweroff\x1b[K");
        assert!(!r.current_line_is_shutdown());
        // Typed `poweroff`, then recalled `ls`: not a shutdown line,
        // although the typed bytes alone would be.
        let mut r = Recorder::new();
        r.output(b"web-07:~$ ");
        r.input(b"poweroff");
        r.input(b"\x1b[A");
        r.output(b"\rweb-07:~$ ls\x1b[K");
        assert!(!r.current_line_is_shutdown());
        // Edited, nothing shown yet: no command on the row.
        let mut r = Recorder::new();
        r.output(b"web-07:~$ ");
        r.input(b"\x1b[A");
        assert!(!r.current_line_is_shutdown());
    }

    #[test]
    fn shutdown_commands() {
        for c in [
            "poweroff",
            "sudo reboot -f",
            "halt",
            "shutdown -h now",
            "init 0",
            "init 6",
        ] {
            assert!(is_shutdown_command(c), "{c}");
        }
        for c in ["exit", "init 3", "ls", "cat poweroff.txt", ""] {
            assert!(!is_shutdown_command(c), "{c}");
        }
    }
}
