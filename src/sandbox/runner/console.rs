//! Guest serial console bridge: raw-mode terminal, escape filtering, detach.
//!
//! The guest is hostile, so nothing it prints reaches the analyst's terminal
//! unfiltered: [`EscapeFilter`] drops every control string (OSC, DCS, APC,
//! PM, SOS), every CSI sequence that asks the terminal for a report or flips
//! a mode, and stray control bytes, while passing text, colours, cursor
//! movement and erase. [`bridge`] shuttles bytes between the host terminal
//! and Firecracker's serial pipes until the analyst detaches (`Ctrl-]` three
//! times within [`DETACH_WINDOW`]), Firecracker exits, or a stop flag set by
//! a signal handler is seen. The terminal is put in raw mode for the
//! duration and restored by a guard on every path, including panics.
//!
//! The guest can still draw anything made of text and cursor movement,
//! including a copy of the runner's own end screen. So the bridge shows a
//! random session mark when the console opens and repeats it only when it
//! really closes ([`HostTerm`]); the guest never sees the mark.

use super::firecracker::Firecracker;
use crate::ui::Look;
use owo_colors::OwoColorize;
use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The detach key, `Ctrl-]`.
pub const DETACH_BYTE: u8 = 0x1d;
/// Presses of [`DETACH_BYTE`] needed to detach.
pub const DETACH_PRESSES: usize = 3;
/// Window, from the first press, within which all presses must land.
pub const DETACH_WINDOW: Duration = Duration::from_secs(2);

/// Most bytes queued for the guest. Host input is always read (so the
/// detach key is always seen) and waits here while the guest reads its
/// serial input, which is much slower than a terminal paste; the cap is
/// large enough that a paste of a few MiB into a guest that is reading
/// arrives whole. Past it the guest has stalled, and other bytes are
/// dropped, so memory stays bounded.
const GUEST_QUEUE_MAX: usize = 16 * 1024 * 1024;
/// Most bytes handed to one write to the guest, so a full queue is never
/// scanned or copied whole on each write.
const GUEST_WRITE_MAX: usize = 4096;
/// Poll timeout; bounds how late a stop flag or guest exit is noticed.
const POLL_MS: libc::c_int = 100;

/// Something the analyst did at the console, reported to a [`ConsoleSink`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConsoleEvent {
    /// The detach sequence fired.
    Detached,
    /// A `Ctrl-C` (0x03) was forwarded to the guest.
    Interrupt,
}

/// Observes what crossed the bridge, for the session transcript. It only
/// watches: it cannot change what is shown or forwarded.
pub trait ConsoleSink {
    /// Exactly the bytes written to the host terminal from the guest (after
    /// [`EscapeFilter`] and the boot gate); not the spinner or the reset.
    fn output(&mut self, shown: &[u8]);
    /// Bytes forwarded to the guest (detach presses never are).
    fn input(&mut self, typed: &[u8]);
    fn event(&mut self, ev: ConsoleEvent);
    /// Whether the line typed so far is a command that powers off or
    /// restarts the guest (checked before its Enter is forwarded).
    fn line_pending_shutdown(&self) -> bool {
        false
    }
}

/// Runner actions at points of the console session: when the guest
/// reaches its login line, every [`ConsoleHooks::interval`], and just
/// before a typed shutdown command's Enter reaches the guest.
///
/// Each hook returns bytes the bridge writes to the host terminal as they
/// are (runner text, not guest output: `\r\n` line ends, never filtered,
/// never reported to the [`ConsoleSink`]); empty for nothing. Hooks run on
/// the bridge's thread, so the console waits while one runs.
pub trait ConsoleHooks {
    /// Time between [`ConsoleHooks::on_tick`] calls; `None` for no ticks.
    fn interval(&self) -> Option<Duration> {
        None
    }
    /// Once, when the guest reaches its login line: when the boot gate
    /// opens, or without a boot screen when [`BOOT_MARKER`] is shown (or
    /// the boot timeout passes without it).
    fn on_login(&mut self) -> Vec<u8>;
    /// When [`ConsoleHooks::interval`] has passed since the last tick,
    /// shutdown hook or login.
    fn on_tick(&mut self, now: Instant) -> Vec<u8>;
    /// Before a typed shutdown command's Enter is forwarded; the Enter is
    /// forwarded afterwards whatever this returns.
    fn on_shutdown_command(&mut self) -> Vec<u8>;
    /// Before any other typed Enter is forwarded (only when a sink checks
    /// lines for shutdown commands).
    fn on_enter(&mut self) -> Vec<u8> {
        Vec::new()
    }
    /// Once per bridge loop iteration (at most every poll timeout, sooner
    /// when there is console traffic), for work driven from outside the
    /// console, such as requests from the guest helper. Must not block.
    /// Output means a checkpoint ran: after login it restarts the
    /// interval, as [`ConsoleHooks::on_shutdown_command`] does.
    fn on_poll(&mut self) -> Vec<u8> {
        Vec::new()
    }
}

/// Hooks that do nothing.
pub struct NoHooks;

impl ConsoleHooks for NoHooks {
    fn on_login(&mut self) -> Vec<u8> {
        Vec::new()
    }
    fn on_tick(&mut self, _now: Instant) -> Vec<u8> {
        Vec::new()
    }
    fn on_shutdown_command(&mut self) -> Vec<u8> {
        Vec::new()
    }
}

/// Why [`bridge`] returned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitReason {
    /// The analyst pressed the detach sequence.
    Detached,
    /// Firecracker exited (guest shutdown or crash) or closed its console.
    GuestExited,
    /// The stop flag was set (SIGINT/SIGTERM/SIGHUP).
    Signal,
}

/// Recognises `Ctrl-]` pressed three times within a window.
///
/// Presses are counted from the first one; a press arriving after the window
/// has run out starts a new count, and any other byte resets it. The bridge
/// holds counted presses back and forwards them to the guest only once they
/// can no longer be part of a detach ([`DetachDetector::pending`],
/// [`DetachDetector::flush_expired`]), so a single `Ctrl-]` still reaches it.
#[derive(Debug)]
pub struct DetachDetector {
    window: Duration,
    count: usize,
    first: Option<Instant>,
}

impl DetachDetector {
    pub fn new(window: Duration) -> Self {
        DetachDetector {
            window,
            count: 0,
            first: None,
        }
    }

    /// Feeds one input byte; true exactly when it completes the sequence.
    pub fn feed(&mut self, byte: u8, now: Instant) -> bool {
        if byte != DETACH_BYTE {
            self.reset();
            return false;
        }
        if self.expired(now) {
            self.reset();
        }
        if self.count == 0 {
            self.first = Some(now);
        }
        self.count += 1;
        if self.count >= DETACH_PRESSES {
            self.reset();
            return true;
        }
        false
    }

    /// Presses currently counted towards a detach.
    pub fn pending(&self) -> usize {
        self.count
    }

    /// If the window has run out, forgets the counted presses and returns
    /// how many there were (so the caller can forward them); otherwise 0.
    pub fn flush_expired(&mut self, now: Instant) -> usize {
        if self.expired(now) {
            let n = self.count;
            self.reset();
            n
        } else {
            0
        }
    }

    fn expired(&self, now: Instant) -> bool {
        match self.first {
            Some(t) if self.count > 0 => now.saturating_duration_since(t) > self.window,
            _ => false,
        }
    }

    fn reset(&mut self) {
        self.count = 0;
        self.first = None;
    }
}

/// Longest CSI parameter/intermediate run kept; longer ones are discarded.
const CSI_MAX: usize = 32;
/// Longest any escape sequence or control string may run before the filter
/// gives up on it and returns to ground state, so one stray introducer
/// cannot blank the rest of the session.
const SEQ_MAX: usize = 4096;

/// What the bridge knows about the analyst's terminal and session before
/// the guest prints anything.
#[derive(Debug, Clone)]
pub struct HostTerm {
    /// Random per-session mark, shown when the console opens and again
    /// when the runner really closes it. It is written only to the host
    /// terminal, never to the guest or the transcript, and the guest
    /// cannot query the terminal (the filter drops every report request),
    /// so a fake end screen drawn by the guest cannot carry it.
    pub mark: String,
    /// Whether the terminal decodes UTF-8 ([`locale_is_utf8`]). When it
    /// does not, only printable ASCII from the guest is passed.
    pub utf8: bool,
}

impl HostTerm {
    /// A fresh mark and the analyst terminal's encoding
    /// ([`terminal_is_utf8`]).
    pub fn detect() -> HostTerm {
        let hex = crate::persona::random_hex(8);
        HostTerm {
            mark: format!("{}-{}", &hex[..4], &hex[4..]),
            utf8: terminal_is_utf8(|k| std::env::var(k).ok()),
        }
    }

    /// Runner lines written when the console opens.
    fn opening(&self, look: Look) -> Vec<u8> {
        let mut out = note_line(
            look,
            &format!(
                "Session mark {}. Only fuuin's own end of the console repeats it; \
                 an end message without it was drawn by the guest.",
                self.mark
            ),
        );
        if !self.utf8 {
            out.extend(note_line(
                look,
                "The terminal locale (LC_ALL, LC_CTYPE, LANG) is not UTF-8, so guest \
                 characters outside ASCII are shown as ?.",
            ));
        }
        out
    }

    /// Runner lines written when the console closes, on a line of their own.
    fn closing(&self, look: Look, dropped: u64) -> Vec<u8> {
        let mut out = b"\r\n".to_vec();
        out.extend(note_line(
            look,
            &format!("Console closed by fuuin, session mark {}.", self.mark),
        ));
        if dropped > 0 {
            out.extend(note_line(
                look,
                &format!(
                    "{dropped} typed bytes were dropped because the guest was not reading its console."
                ),
            ));
        }
        out
    }
}

/// One runner note, in raw-mode line ends.
fn note_line(look: Look, msg: &str) -> Vec<u8> {
    let mut out = crlf(&crate::ui::render_note_look(look, msg));
    out.extend_from_slice(b"\r\n");
    out
}

/// Variable the unprivileged front sets to `1` or `0` from its own locale
/// ([`locale_is_utf8`]) before `sudo` and `limactl shell`. Neither carries
/// the analyst's locale reliably: `limactl shell` does not forward it, and
/// `sudo` may drop `LANG` or have PAM replace it with the system default.
pub const TERM_UTF8_ENV: &str = "FUUIN_TERM_UTF8";

/// Whether the analyst's terminal decodes UTF-8: [`TERM_UTF8_ENV`] when the
/// front set it to `1` or `0`, else this process's own locale (a runner
/// started some other way).
pub fn terminal_is_utf8(get: impl Fn(&str) -> Option<String>) -> bool {
    match get(TERM_UTF8_ENV).as_deref() {
        Some("1") => true,
        Some("0") => false,
        _ => locale_is_utf8(get),
    }
}

/// Whether the locale says the terminal decodes UTF-8: the first of
/// `LC_ALL`, `LC_CTYPE` and `LANG` that is set and not empty (POSIX
/// precedence) names a UTF-8 codeset (`en_US.UTF-8`, `C.utf8`, or macOS's
/// bare `UTF-8`). Unset everywhere is the POSIX locale: not UTF-8.
///
/// This matters because a valid UTF-8 character can contain bytes
/// 0x80..0x9f (U+06DD is `db 9d`). A terminal decoding an 8-bit charset
/// reads such a byte as a C1 control (0x9d is OSC, 0x9b is CSI), which
/// would bypass the escape allowlist.
pub fn locale_is_utf8(get: impl Fn(&str) -> Option<String>) -> bool {
    let Some(v) = ["LC_ALL", "LC_CTYPE", "LANG"]
        .into_iter()
        .find_map(|k| get(k).filter(|v| !v.is_empty()))
    else {
        return false;
    };
    let v = v.to_ascii_lowercase();
    let v = v.split('@').next().unwrap_or_default();
    let codeset = v.rsplit('.').next().unwrap_or_default();
    matches!(codeset, "utf-8" | "utf8")
}

/// Written to the host terminal whenever the bridge ends: default
/// attributes and a visible cursor. Undoes the allowlisted SGR and `?25l`
/// state the guest left behind.
pub const TERMINAL_RESET: &[u8] = b"\x1b[0m\x1b[?25h";

/// Written after [`TERMINAL_RESET`] only when the guest left the host on
/// the alternate screen. It is not sent otherwise: a terminal on its main
/// screen still restores the saved cursor on `?1049l` (home when none was
/// saved), and the runner's closing lines would be drawn over the console.
pub const LEAVE_ALT_SCREEN: &[u8] = b"\x1b[?1049l";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum State {
    #[default]
    Ground,
    /// Inside a multi-byte UTF-8 character.
    Utf8,
    /// After ESC.
    Esc,
    /// After ESC and an intermediate (e.g. `ESC (`); dropped.
    EscInter,
    /// Collecting a CSI sequence.
    Csi,
    /// Inside an over-long CSI sequence; dropped up to its final byte.
    CsiDiscard,
    /// Inside an OSC/DCS/APC/PM/SOS string; dropped up to ST or BEL.
    Str,
    /// ESC seen inside a string (possible ST).
    StrEsc,
}

/// Stateful streaming filter for guest console output.
///
/// Feed it each chunk read from the guest; it appends what is safe to show
/// to `out`. Sequences split across chunks are handled; an incomplete
/// sequence at the end of a chunk is held until the next one.
#[derive(Debug, Default)]
pub struct EscapeFilter {
    state: State,
    csi: Vec<u8>,
    utf8: [u8; 4],
    utf8_len: usize,
    utf8_need: usize,
    /// Bytes consumed by the current escape sequence or control string.
    seq_len: usize,
    /// Whether the last `?1049` sequence passed on was `h`: the host
    /// terminal is on the alternate screen.
    alt_screen: bool,
    /// The terminal is not UTF-8: every non-ASCII character is shown as
    /// `?`, so no byte of 0x80 or above reaches it.
    ascii_only: bool,
}

impl EscapeFilter {
    /// A filter for a terminal that decodes UTF-8 (`utf8`) or not.
    pub fn for_terminal(utf8: bool) -> EscapeFilter {
        EscapeFilter {
            ascii_only: !utf8,
            ..EscapeFilter::default()
        }
    }

    /// Whether the guest has put the host terminal on the alternate screen.
    pub fn alt_screen(&self) -> bool {
        self.alt_screen
    }

    pub fn feed(&mut self, input: &[u8], out: &mut Vec<u8>) {
        for &b in input {
            self.byte(b, out);
        }
    }

    fn byte(&mut self, b: u8, out: &mut Vec<u8>) {
        // Some states end on a byte that must then be looked at afresh.
        let mut b = b;
        loop {
            match self.step(b, out) {
                Some(again) => b = again,
                None => return,
            }
        }
    }

    /// Processes `b`; returns `Some(b)` if it must be reprocessed in the
    /// new state.
    fn step(&mut self, b: u8, out: &mut Vec<u8>) -> Option<u8> {
        const ESC: u8 = 0x1b;
        const CAN: u8 = 0x18;
        const SUB: u8 = 0x1a;
        if matches!(self.state, State::Ground | State::Utf8) {
            self.seq_len = 0;
        } else {
            self.seq_len += 1;
            if self.seq_len > SEQ_MAX {
                // Unterminated sequence: abandon it; `b` is looked at afresh.
                self.state = State::Ground;
                self.seq_len = 0;
                return Some(b);
            }
        }
        match self.state {
            State::Ground => match b {
                ESC => self.state = State::Esc,
                b'\r' | b'\n' | b'\t' | 0x08 | 0x07 => out.push(b),
                0x20..=0x7e => out.push(b),
                0x00..=0x1f | 0x7f => {}
                // A bare 0x80..0xbf is invalid UTF-8, including the 8-bit C1
                // controls (CSI 0x9b, OSC 0x9d, ...): drop just that byte.
                // Only 7-bit `ESC x` introduces a sequence.
                0x80..=0xbf | 0xc0 | 0xc1 | 0xf5..=0xff => {}
                0xc2..=0xf4 => {
                    self.utf8[0] = b;
                    self.utf8_len = 1;
                    self.utf8_need = match b {
                        0xc2..=0xdf => 2,
                        0xe0..=0xef => 3,
                        _ => 4,
                    };
                    self.state = State::Utf8;
                }
            },
            State::Utf8 => {
                if !(0x80..=0xbf).contains(&b) {
                    // Truncated character: drop it, look at `b` afresh.
                    self.state = State::Ground;
                    return Some(b);
                }
                self.utf8[self.utf8_len] = b;
                self.utf8_len += 1;
                if self.utf8_len == self.utf8_need {
                    self.state = State::Ground;
                    let bytes = &self.utf8[..self.utf8_len];
                    if let Ok(s) = std::str::from_utf8(bytes) {
                        // U+0080..U+009F are C1 controls in disguise.
                        let c1 = s.chars().all(|c| ('\u{80}'..='\u{9f}').contains(&c));
                        if !c1 && self.ascii_only {
                            // Its trailing bytes may be 8-bit C1 controls
                            // to a terminal that does not decode UTF-8.
                            out.push(b'?');
                        } else if !c1 {
                            out.extend_from_slice(bytes);
                        }
                    }
                }
            }
            State::Esc => match b {
                b'[' => {
                    self.csi.clear();
                    self.state = State::Csi;
                }
                b']' | b'P' | b'_' | b'^' | b'X' => self.state = State::Str,
                0x20..=0x2f => self.state = State::EscInter,
                ESC | 0x7f => {}
                CAN | SUB => self.state = State::Ground,
                0x30..=0x7e => self.state = State::Ground,
                _ => {
                    self.state = State::Ground;
                    return Some(b);
                }
            },
            State::EscInter => match b {
                0x20..=0x2f | 0x7f => {}
                0x30..=0x7e | CAN | SUB => self.state = State::Ground,
                ESC => self.state = State::Esc,
                _ => {
                    self.state = State::Ground;
                    return Some(b);
                }
            },
            State::Csi => match b {
                0x20..=0x3f => {
                    if self.csi.len() < CSI_MAX {
                        self.csi.push(b);
                    } else {
                        self.state = State::CsiDiscard;
                    }
                }
                0x40..=0x7e => {
                    self.state = State::Ground;
                    if csi_allowed(&self.csi, b) {
                        if self.csi == b"?1049" {
                            self.alt_screen = b == b'h';
                        }
                        out.extend_from_slice(b"\x1b[");
                        out.extend_from_slice(&self.csi);
                        out.push(b);
                    }
                }
                0x7f => {}
                ESC => self.state = State::Esc,
                CAN | SUB => self.state = State::Ground,
                _ => {
                    self.state = State::Ground;
                    return Some(b);
                }
            },
            State::CsiDiscard => match b {
                0x40..=0x7e | CAN | SUB => self.state = State::Ground,
                ESC => self.state = State::Esc,
                _ => {}
            },
            State::Str => match b {
                0x07 | 0x9c | CAN | SUB => self.state = State::Ground,
                ESC => self.state = State::StrEsc,
                _ => {}
            },
            State::StrEsc => {
                if b == b'\\' {
                    self.state = State::Ground;
                } else {
                    // ESC ended the string; it starts whatever follows.
                    self.state = State::Esc;
                    return Some(b);
                }
            }
        }
        None
    }
}

/// Whether a complete CSI sequence (`params` holds parameter and
/// intermediate bytes) may reach the host terminal.
fn csi_allowed(params: &[u8], fin: u8) -> bool {
    let plain = |p: &[u8]| {
        p.iter()
            .all(|c| c.is_ascii_digit() || matches!(c, b';' | b':'))
    };
    match fin {
        b'm' | b'A' | b'B' | b'C' | b'D' | b'H' | b'f' | b'G' | b'K' => plain(params),
        // `ED 3` erases the scrollback; only 0..2 (or none) may pass.
        b'J' => matches!(params, b"" | b"0" | b"1" | b"2"),
        // With several parameters `T` is xterm's mouse highlight tracking.
        b'S' | b'T' => params.iter().all(u8::is_ascii_digit),
        b'h' | b'l' => matches!(params, b"?25" | b"?1049"),
        _ => false,
    }
}

/// Text the guest's getty prints when it logs the console user in. It marks
/// the end of boot: everything before it is kernel and init chatter.
pub const BOOT_MARKER: &[u8] = b"(automatic login)";
/// Most boot output held back while waiting for [`BOOT_MARKER`]; older bytes
/// are dropped so a chatty or hostile guest cannot grow the buffer.
const BOOT_HOLD_MAX: usize = 256 * 1024;

/// Holds the guest's (already filtered) output back until boot finishes.
///
/// Until [`BOOT_MARKER`] appears nothing is shown; then output is shown from
/// the start of the marker's line, so the analyst sees the login line, the
/// welcome text and the prompt. [`BootGate::release`] shows what was held,
/// for when the guest never gets there (a failed boot, a timeout).
#[derive(Default)]
pub struct BootGate {
    held: Vec<u8>,
    open: bool,
}

impl BootGate {
    /// True once output passes straight through.
    pub fn is_open(&self) -> bool {
        self.open
    }

    /// Feeds guest output; appends what should be shown to `out`. Returns
    /// true on the call that opened the gate.
    pub fn feed(&mut self, bytes: &[u8], out: &mut Vec<u8>) -> bool {
        if self.open {
            out.extend_from_slice(bytes);
            return false;
        }
        self.held.extend_from_slice(bytes);
        if let Some(pos) = find(&self.held, BOOT_MARKER) {
            let line_start = self.held[..pos]
                .iter()
                .rposition(|&b| b == b'\n')
                .map_or(0, |i| i + 1);
            out.extend_from_slice(&self.held[line_start..]);
            self.held = Vec::new();
            self.open = true;
            return true;
        }
        if self.held.len() > BOOT_HOLD_MAX {
            let excess = self.held.len() - BOOT_HOLD_MAX;
            self.held.drain(..excess);
        }
        false
    }

    /// Stops holding: appends everything held to `out` and opens the gate.
    pub fn release(&mut self, out: &mut Vec<u8>) {
        out.append(&mut self.held);
        self.open = true;
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Longest the console waits for the login line before showing what the
/// guest printed. A nested-virtualization boot takes well under a minute.
const BOOT_TIMEOUT: Duration = Duration::from_secs(180);
const BOOT_LABEL: &str = "Booting guest";
const SPINNER: [&str; 10] = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];
const SPIN_EVERY: Duration = Duration::from_millis(80);
/// Erases the current line (the spinner).
const CLEAR_LINE: &[u8] = b"\r\x1b[2K";

/// The quiet boot view: one "Booting guest" spinner line instead of the boot
/// log, then the usage hint, then the console from the login line on.
///
/// Every string it returns is written by the runner itself, never by the
/// guest, and uses `\r\n` because the terminal is in raw mode.
pub struct BootScreen {
    gate: BootGate,
    look: Look,
    intro: String,
    started: Instant,
    frame: usize,
    last_tick: Option<Instant>,
}

impl BootScreen {
    /// `intro` is shown once boot finishes (the detach hint).
    pub fn new(look: Look, intro: impl Into<String>, now: Instant) -> BootScreen {
        BootScreen {
            gate: BootGate::default(),
            look,
            intro: intro.into(),
            started: now,
            frame: 0,
            last_tick: None,
        }
    }

    fn is_open(&self) -> bool {
        self.gate.is_open()
    }

    /// Spinner frame (or, plain, a single line) to draw now; empty if none.
    fn tick(&mut self, now: Instant) -> Vec<u8> {
        if self.is_open() {
            return Vec::new();
        }
        if self.look == Look::Plain {
            if self.last_tick.is_some() {
                return Vec::new();
            }
            self.last_tick = Some(now);
            return format!("{BOOT_LABEL}...\r\n").into_bytes();
        }
        if self
            .last_tick
            .is_some_and(|t| now.duration_since(t) < SPIN_EVERY)
        {
            return Vec::new();
        }
        self.last_tick = Some(now);
        self.frame = (self.frame + 1) % SPINNER.len();
        if self.look == Look::Rail {
            let secs = now.duration_since(self.started).as_secs();
            return format!("\r│  {} {BOOT_LABEL}  {secs}s", SPINNER[self.frame].cyan())
                .into_bytes();
        }
        format!("\r{} {BOOT_LABEL}", SPINNER[self.frame].cyan()).into_bytes()
    }

    fn timed_out(&self, now: Instant) -> bool {
        !self.is_open() && now.duration_since(self.started) >= BOOT_TIMEOUT
    }

    /// Guest output in, bytes to show out.
    fn feed(&mut self, bytes: &[u8], now: Instant) -> Vec<u8> {
        if self.is_open() {
            return bytes.to_vec();
        }
        let mut body = Vec::new();
        if !self.gate.feed(bytes, &mut body) {
            return Vec::new();
        }
        let elapsed = now.duration_since(self.started);
        let secs = format!("{}s", elapsed.as_secs());
        // The rail shows the elapsed time itself, so no detail there.
        let detail = (self.look != Look::Rail).then_some(secs.as_str());
        let mut out = self.line_start();
        out.extend(crlf(&crate::ui::render_phase_ok_look(
            self.look, BOOT_LABEL, detail, elapsed,
        )));
        out.extend_from_slice(b"\r\n");
        out.extend(crlf(&crate::ui::render_note_look(self.look, &self.intro)));
        out.extend_from_slice(b"\r\n\r\n");
        out.extend(body);
        out
    }

    /// Stops waiting: says why, then shows everything held back.
    fn give_up(&mut self, why: &str) -> Vec<u8> {
        if self.is_open() {
            return Vec::new();
        }
        let mut out = self.line_start();
        out.extend(crlf(&crate::ui::render_note_look(self.look, why)));
        out.extend_from_slice(b"\r\n");
        self.gate.release(&mut out);
        out
    }

    /// Erases the spinner line if one is drawn.
    fn line_start(&self) -> Vec<u8> {
        if self.look == Look::Plain {
            Vec::new()
        } else {
            CLEAR_LINE.to_vec()
        }
    }
}

/// Raw mode needs `\r\n` line ends.
fn crlf(text: &str) -> Vec<u8> {
    text.replace('\n', "\r\n").into_bytes()
}

/// Puts a terminal into raw mode; restores the saved settings on drop.
pub struct RawMode {
    fd: RawFd,
    saved: libc::termios,
}

impl RawMode {
    /// Raw mode on `fd` if it is a terminal; `None` if it is not.
    ///
    /// Raw mode clears ISIG, so `Ctrl-C` typed at the terminal arrives as
    /// byte 0x03 and is forwarded to the guest instead of interrupting the
    /// runner. A SIGINT sent with `kill` still reaches the runner.
    pub fn enter(fd: BorrowedFd<'_>) -> io::Result<Option<RawMode>> {
        let fd = fd.as_raw_fd();
        // SAFETY: isatty/tcgetattr/tcsetattr on a valid borrowed fd with a
        // properly sized termios out-parameter.
        unsafe {
            if libc::isatty(fd) == 0 {
                return Ok(None);
            }
            let mut saved: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut saved) != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut raw = saved;
            libc::cfmakeraw(&mut raw);
            if libc::tcsetattr(fd, libc::TCSANOW, &raw) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Some(RawMode { fd, saved }))
        }
    }
}

impl Drop for RawMode {
    fn drop(&mut self) {
        // SAFETY: restoring the termios saved from this same fd. The fd is
        // borrowed by the bridge, which outlives this guard.
        unsafe {
            libc::tcsetattr(self.fd, libc::TCSADRAIN, &self.saved);
        }
    }
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    // SAFETY: fcntl F_GETFL/F_SETFL on a valid fd we own.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

/// One `read(2)`. `Ok(None)` for EAGAIN/EINTR, `Ok(Some(0))` for EOF.
fn read_fd(fd: RawFd, buf: &mut [u8]) -> io::Result<Option<usize>> {
    // SAFETY: reading into a valid, writable buffer of the stated length.
    let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
    if n >= 0 {
        return Ok(Some(n as usize));
    }
    let e = io::Error::last_os_error();
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(None),
        _ => Err(e),
    }
}

/// One `write(2)`. `Ok(0)` for EAGAIN/EINTR.
fn write_fd(fd: RawFd, buf: &[u8]) -> io::Result<usize> {
    // SAFETY: writing from a valid buffer of the stated length.
    let n = unsafe { libc::write(fd, buf.as_ptr().cast(), buf.len()) };
    if n >= 0 {
        return Ok(n as usize);
    }
    let e = io::Error::last_os_error();
    match e.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => Ok(0),
        _ => Err(e),
    }
}

/// Writes all of `buf` to the host terminal, waiting if it is non-blocking.
/// Gives up silently once `give_up()` is true, so a stalled terminal cannot
/// hold off a stop request.
fn write_all_host(fd: RawFd, mut buf: &[u8], give_up: impl Fn() -> bool) -> io::Result<()> {
    while !buf.is_empty() {
        if give_up() {
            return Ok(());
        }
        let n = write_fd(fd, buf)?;
        if n == 0 {
            let mut p = libc::pollfd {
                fd,
                events: libc::POLLOUT,
                revents: 0,
            };
            // SAFETY: one valid pollfd.
            unsafe { libc::poll(&mut p, 1, POLL_MS) };
        }
        buf = &buf[n..];
    }
    Ok(())
}

/// Bridges the host terminal (`host_in`/`host_out`) to Firecracker's serial
/// console until the analyst detaches, Firecracker exits, or `stop` is set.
///
/// Takes Firecracker's piped stdin/stdout (launch it with
/// [`super::firecracker::ConsoleIo::Piped`]). If `host_in` is a terminal it
/// is put into raw mode and restored before returning, on every path.
/// Detach presses are consumed, not forwarded; every byte from the guest
/// passes through [`EscapeFilter`]. With `boot`, the boot log is held back
/// behind a spinner until the guest reaches its login line. With `sink`,
/// what is shown, what is forwarded and the detach and `Ctrl-C` events are
/// also reported to it. With `hooks`, they run at login, on their interval
/// and before a shutdown command's Enter (see [`ConsoleHooks`]).
pub fn bridge(
    fc: &mut Firecracker,
    host_in: BorrowedFd<'_>,
    host_out: BorrowedFd<'_>,
    stop: &AtomicBool,
    boot: Option<BootScreen>,
    sink: Option<&mut dyn ConsoleSink>,
    hooks: Option<&mut dyn ConsoleHooks>,
) -> io::Result<ExitReason> {
    let child = fc.child_mut();
    let (guest_in, guest_out) = match (child.stdin.take(), child.stdout.take()) {
        (Some(i), Some(o)) => (i, o),
        _ => return Err(io::Error::other("Firecracker console is not piped")),
    };
    set_nonblocking(guest_in.as_raw_fd())?;
    set_nonblocking(guest_out.as_raw_fd())?;
    let _raw = RawMode::enter(host_in)?;
    let fds = Fds {
        host_in: host_in.as_raw_fd(),
        host_out: host_out.as_raw_fd(),
        guest_in: guest_in.as_fd().as_raw_fd(),
        guest_out: guest_out.as_fd().as_raw_fd(),
    };
    let term = HostTerm::detect();
    shuttle_and_reset(fds, stop, boot, sink, hooks, &term, || {
        fc.try_wait().map(|s| s.is_some())
    })
    // `_raw` restores the terminal here; the pipes close after it.
}

/// The session mark line ([`HostTerm::opening`]), [`shuttle`], then
/// [`TERMINAL_RESET`] and the closing line with the mark to the host on
/// every outcome (still in raw mode, before any other runner message),
/// bounded to one second.
fn shuttle_and_reset(
    fds: Fds,
    stop: &AtomicBool,
    mut boot: Option<BootScreen>,
    sink: Option<&mut dyn ConsoleSink>,
    hooks: Option<&mut dyn ConsoleHooks>,
    term: &HostTerm,
    guest_gone: impl FnMut() -> io::Result<bool>,
) -> io::Result<ExitReason> {
    let look = boot.as_ref().map_or_else(crate::ui::look, |b| b.look);
    write_all_host(fds.host_out, &term.opening(look), || {
        stop.load(Ordering::SeqCst)
    })?;
    let mut filter = EscapeFilter::for_terminal(term.utf8);
    let mut dropped = 0;
    let reason = shuttle_with(
        fds,
        stop,
        boot.as_mut(),
        sink,
        hooks,
        guest_gone,
        &mut filter,
        &mut dropped,
    );
    let deadline = Instant::now() + Duration::from_secs(1);
    let mut tail = match &boot {
        // Detached or interrupted mid-boot: drop the spinner line.
        Some(b) if !b.is_open() => b.line_start(),
        _ => Vec::new(),
    };
    tail.extend_from_slice(TERMINAL_RESET);
    if filter.alt_screen() {
        tail.extend_from_slice(LEAVE_ALT_SCREEN);
    }
    tail.extend(term.closing(look, dropped));
    let reset = write_all_host(fds.host_out, &tail, || Instant::now() > deadline);
    let reason = reason?;
    reset?;
    Ok(reason)
}

#[derive(Clone, Copy)]
struct Fds {
    host_in: RawFd,
    host_out: RawFd,
    guest_in: RawFd,
    guest_out: RawFd,
}

/// Hook state for [`shuttle`]: when login fired, the last tick, and
/// whether the host terminal's cursor is at the start of a line (hook
/// lines go on a line of their own).
struct HookState<'h> {
    hooks: Option<&'h mut dyn ConsoleHooks>,
    /// When login fired or the last tick or shutdown hook ran; `None`
    /// until login.
    last: Option<Instant>,
    at_line_start: bool,
    /// The Enter at the front of the guest queue was checked already.
    enter_checked: bool,
}

impl HookState<'_> {
    /// Notes what was written to the host terminal.
    fn wrote(&mut self, bytes: &[u8]) {
        if let Some(&b) = bytes.last() {
            self.at_line_start = b == b'\n';
        }
    }

    /// The bytes to write for a hook's output: on a line of its own.
    fn framed(&mut self, out: Vec<u8>) -> Vec<u8> {
        if out.is_empty() {
            return out;
        }
        let mut framed = if self.at_line_start {
            Vec::new()
        } else {
            b"\r\n".to_vec()
        };
        framed.extend(out);
        self.wrote(&framed);
        framed
    }

    /// Runs the login hook once, if `open`.
    fn login(&mut self, open: bool) -> Vec<u8> {
        if !open || self.last.is_some() {
            return Vec::new();
        }
        let Some(h) = self.hooks.as_deref_mut() else {
            return Vec::new();
        };
        let out = h.on_login();
        self.last = Some(Instant::now());
        self.framed(out)
    }

    /// Runs the tick hook if its interval has passed since login.
    fn tick(&mut self, now: Instant) -> Vec<u8> {
        if self.until_tick(now) != Some(Duration::ZERO) {
            return Vec::new();
        }
        let Some(h) = self.hooks.as_deref_mut() else {
            return Vec::new();
        };
        let out = h.on_tick(now);
        self.last = Some(Instant::now());
        self.framed(out)
    }

    /// Time left until the next tick is due; `None` if none is planned.
    fn until_tick(&self, now: Instant) -> Option<Duration> {
        let last = self.last?;
        let every = self.hooks.as_deref()?.interval()?;
        Some((last + every).saturating_duration_since(now))
    }

    /// Runs the per-iteration poll hook. A poll that printed something ran
    /// a checkpoint (the guest helper's shutdown request): like the
    /// shutdown hook, it restarts the interval, so a tick does not follow
    /// at once and revoke it.
    fn poll(&mut self) -> Vec<u8> {
        let Some(h) = self.hooks.as_deref_mut() else {
            return Vec::new();
        };
        let out = h.on_poll();
        if !out.is_empty() && self.last.is_some() {
            self.last = Some(Instant::now());
        }
        self.framed(out)
    }

    /// Runs the shutdown hook if the sink says the line is one, else the
    /// Enter hook.
    fn shutdown(&mut self, sink: Option<&dyn ConsoleSink>) -> Vec<u8> {
        let (Some(h), Some(s)) = (self.hooks.as_deref_mut(), sink) else {
            return Vec::new();
        };
        if !s.line_pending_shutdown() {
            let out = h.on_enter();
            return self.framed(out);
        }
        let out = h.on_shutdown_command();
        if self.last.is_some() {
            self.last = Some(Instant::now());
        }
        self.framed(out)
    }
}

/// Without a boot screen (`--verbose`) nothing is held back, but the
/// login hook still waits for the guest's login line: this only watches
/// the shown output for [`BOOT_MARKER`], across chunk boundaries. If the
/// marker never comes, login counts as reached at [`BOOT_TIMEOUT`], as the
/// boot screen gives up then, so a session always gets its baseline.
struct LoginWatch {
    tail: Vec<u8>,
    seen: bool,
    started: Instant,
}

impl LoginWatch {
    fn new(now: Instant) -> LoginWatch {
        LoginWatch {
            tail: Vec::new(),
            seen: false,
            started: now,
        }
    }

    fn feed(&mut self, bytes: &[u8]) {
        if self.seen {
            return;
        }
        self.tail.extend_from_slice(bytes);
        if find(&self.tail, BOOT_MARKER).is_some() {
            self.seen = true;
            self.tail = Vec::new();
            return;
        }
        // Keep only what could be the start of a marker split here.
        let keep = BOOT_MARKER.len() - 1;
        if self.tail.len() > keep {
            self.tail.drain(..self.tail.len() - keep);
        }
    }

    fn reached(&self, now: Instant) -> bool {
        self.seen || now.duration_since(self.started) >= BOOT_TIMEOUT
    }
}

#[cfg(test)]
fn shuttle(
    fds: Fds,
    stop: &AtomicBool,
    boot: Option<&mut BootScreen>,
    sink: Option<&mut dyn ConsoleSink>,
    hooks: Option<&mut dyn ConsoleHooks>,
    guest_gone: impl FnMut() -> io::Result<bool>,
) -> io::Result<ExitReason> {
    let mut filter = EscapeFilter::default();
    let mut dropped = 0;
    shuttle_with(
        fds,
        stop,
        boot,
        sink,
        hooks,
        guest_gone,
        &mut filter,
        &mut dropped,
    )
}

/// Queues `n` copies of `b` for the guest, up to [`GUEST_QUEUE_MAX`];
/// counts the rest in `dropped`.
fn queue_capped(to_guest: &mut VecDeque<u8>, b: u8, n: usize, dropped: &mut u64) {
    let room = GUEST_QUEUE_MAX.saturating_sub(to_guest.len());
    let kept = n.min(room);
    to_guest.extend(std::iter::repeat_n(b, kept));
    *dropped += (n - kept) as u64;
}

const INPUT_DROPPED: &str = "The guest is not reading its console input, so typed input is \
     being dropped. Ctrl-] three times still ends the session.";

/// [`shuttle`] over the caller's `filter`, so the caller can ask it
/// afterwards what state the guest left the host terminal in. Typed bytes
/// dropped because the guest queue was full are added to `dropped`.
#[allow(clippy::too_many_arguments)]
fn shuttle_with(
    fds: Fds,
    stop: &AtomicBool,
    mut boot: Option<&mut BootScreen>,
    mut sink: Option<&mut dyn ConsoleSink>,
    hooks: Option<&mut dyn ConsoleHooks>,
    mut guest_gone: impl FnMut() -> io::Result<bool>,
    filter: &mut EscapeFilter,
    dropped: &mut u64,
) -> io::Result<ExitReason> {
    let look = boot.as_deref().map_or_else(crate::ui::look, |b| b.look);
    let mut detach = DetachDetector::new(DETACH_WINDOW);
    let mut to_guest: VecDeque<u8> = VecDeque::new();
    let mut shown: Vec<u8> = Vec::with_capacity(8192);
    let mut buf = [0u8; 4096];
    let mut host_open = true;
    let mut hk = HookState {
        hooks,
        last: None,
        at_line_start: true,
        enter_checked: false,
    };
    let give_up = || stop.load(Ordering::SeqCst);
    let mut watch = LoginWatch::new(Instant::now());

    loop {
        let polled = hk.poll();
        write_all_host(fds.host_out, &polled, give_up)?;
        if stop.load(Ordering::SeqCst) {
            return Ok(ExitReason::Signal);
        }
        if guest_gone()? {
            drain_guest(fds, stop, filter, &mut buf, &mut shown, boot, sink)?;
            return Ok(ExitReason::GuestExited);
        }
        if let Some(b) = boot.as_deref_mut() {
            let now = Instant::now();
            let timed_out = b.timed_out(now);
            let draw = if timed_out {
                b.give_up(&format!(
                    "The guest has not reached its login prompt after {} s; showing its output.",
                    BOOT_TIMEOUT.as_secs()
                ))
            } else {
                b.tick(now)
            };
            write_all_host(fds.host_out, &draw, || stop.load(Ordering::SeqCst))?;
            hk.wrote(&draw);
            // The released boot log is guest output; spinner frames are not.
            if let (true, Some(s)) = (timed_out, sink.as_deref_mut()) {
                s.output(&draw);
            }
        }
        let open = match boot.as_deref() {
            Some(b) => b.is_open(),
            None => watch.reached(Instant::now()),
        };
        let mut hooked = hk.login(open);
        hooked.extend(hk.tick(Instant::now()));
        write_all_host(fds.host_out, &hooked, give_up)?;
        let held = detach.flush_expired(Instant::now());
        queue_capped(&mut to_guest, DETACH_BYTE, held, dropped);

        // Host input is read even when the guest queue is full: a guest
        // that stops draining its serial input must not stop the host
        // from seeing the detach key. Bytes past the cap are dropped.
        let want_host = host_open;
        let mut pfds = [
            libc::pollfd {
                fd: if want_host { fds.host_in } else { -1 },
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: fds.guest_out,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: if to_guest.is_empty() {
                    -1
                } else {
                    fds.guest_in
                },
                events: libc::POLLOUT,
                revents: 0,
            },
        ];
        // A tick due sooner than the poll timeout shortens the wait.
        let wait = hk.until_tick(Instant::now()).map_or(POLL_MS, |d| {
            libc::c_int::try_from(d.as_millis()).map_or(POLL_MS, |ms| ms.min(POLL_MS))
        });
        // SAFETY: a valid array of pollfds; negative fds are ignored.
        let r = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, wait) };
        if r < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }
        let ready = |p: &libc::pollfd, ev: libc::c_short| {
            p.revents & (ev | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
        };

        if ready(&pfds[1], libc::POLLIN) {
            match read_fd(fds.guest_out, &mut buf)? {
                Some(0) => {
                    if let Some(b) = boot.as_deref_mut() {
                        let held = b.give_up(GUEST_STOPPED_DURING_BOOT);
                        write_all_host(fds.host_out, &held, || stop.load(Ordering::SeqCst))?;
                        if let Some(s) = sink.as_deref_mut() {
                            s.output(&held);
                        }
                    }
                    return Ok(ExitReason::GuestExited);
                }
                Some(n) => {
                    shown.clear();
                    filter.feed(&buf[..n], &mut shown);
                    let out = match boot.as_deref_mut() {
                        Some(b) => b.feed(&shown, Instant::now()),
                        None => std::mem::take(&mut shown),
                    };
                    write_all_host(fds.host_out, &out, || stop.load(Ordering::SeqCst))?;
                    hk.wrote(&out);
                    if let Some(s) = sink.as_deref_mut() {
                        s.output(&out);
                    }
                    // Right after the login line, when this opened the gate.
                    let open = match boot.as_deref() {
                        Some(b) => b.is_open(),
                        None => {
                            watch.feed(&out);
                            watch.reached(Instant::now())
                        }
                    };
                    let hooked = hk.login(open);
                    write_all_host(fds.host_out, &hooked, give_up)?;
                }
                None => {}
            }
        }

        if want_host && ready(&pfds[0], libc::POLLIN) {
            match read_fd(fds.host_in, &mut buf)? {
                Some(0) => host_open = false,
                Some(n) => {
                    let now = Instant::now();
                    let dropped_before = *dropped;
                    for &b in &buf[..n] {
                        let before = detach.pending();
                        if detach.feed(b, now) {
                            if let Some(s) = sink.as_deref_mut() {
                                s.event(ConsoleEvent::Detached);
                            }
                            return Ok(ExitReason::Detached);
                        }
                        let after = detach.pending();
                        // Presses that can no longer be part of a detach go
                        // to the guest, in order, ahead of `b`.
                        let released = if b == DETACH_BYTE {
                            before + 1 - after
                        } else {
                            before
                        };
                        queue_capped(&mut to_guest, DETACH_BYTE, released, dropped);
                        if b != DETACH_BYTE {
                            queue_capped(&mut to_guest, b, 1, dropped);
                        }
                    }
                    // Said once per session; the total is in the closing line.
                    if dropped_before == 0 && *dropped > 0 {
                        let notice = hk.framed(note_line(look, INPUT_DROPPED));
                        write_all_host(fds.host_out, &notice, give_up)?;
                    }
                }
                None => {}
            }
        }

        if !to_guest.is_empty() && ready(&pfds[2], libc::POLLOUT) {
            // An Enter goes on its own, after everything typed before it
            // (so the sink has seen the line) and after the shutdown hook.
            // It is forwarded whatever the hook did.
            let mut shown_err = Ok(());
            // The front slice is never empty while the queue is not.
            let (front, _) = to_guest.as_slices();
            let chunk = &front[..front.len().min(GUEST_WRITE_MAX)];
            let len = match chunk.iter().position(|&b| b == b'\r' || b == b'\n') {
                Some(0) => {
                    if !hk.enter_checked {
                        hk.enter_checked = true;
                        let hooked = hk.shutdown(sink.as_deref());
                        shown_err = write_all_host(fds.host_out, &hooked, give_up);
                    }
                    1
                }
                Some(i) => i,
                None => chunk.len(),
            };
            let sent = write_fd(fds.guest_in, &chunk[..len]);
            match sent {
                Ok(n) => {
                    if let Some(s) = sink.as_deref_mut() {
                        report_forwarded(s, &chunk[..n]);
                    }
                    if n > 0 && matches!(chunk[0], b'\r' | b'\n') {
                        hk.enter_checked = false;
                    }
                    to_guest.drain(..n);
                    shown_err?;
                }
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                    return Ok(ExitReason::GuestExited);
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Reports bytes written to the guest: the bytes, with an
/// [`ConsoleEvent::Interrupt`] after each `Ctrl-C`, in order.
fn report_forwarded(sink: &mut dyn ConsoleSink, sent: &[u8]) {
    for part in sent.split_inclusive(|&b| b == 0x03) {
        sink.input(part);
        if part.last() == Some(&0x03) {
            sink.event(ConsoleEvent::Interrupt);
        }
    }
}

const GUEST_STOPPED_DURING_BOOT: &str =
    "The guest stopped before reaching its login prompt; its output follows.";

/// Shows whatever the guest printed just before Firecracker exited, and,
/// if it never finished booting, the boot output held back until then.
fn drain_guest(
    fds: Fds,
    stop: &AtomicBool,
    filter: &mut EscapeFilter,
    buf: &mut [u8],
    shown: &mut Vec<u8>,
    mut boot: Option<&mut BootScreen>,
    mut sink: Option<&mut dyn ConsoleSink>,
) -> io::Result<()> {
    while let Some(n @ 1..) = read_fd(fds.guest_out, buf)? {
        shown.clear();
        filter.feed(&buf[..n], shown);
        let out = match boot.as_deref_mut() {
            Some(b) => b.feed(shown, Instant::now()),
            None => std::mem::take(shown),
        };
        write_all_host(fds.host_out, &out, || stop.load(Ordering::SeqCst))?;
        if let Some(s) = sink.as_deref_mut() {
            s.output(&out);
        }
    }
    if let Some(b) = boot {
        let held = b.give_up(GUEST_STOPPED_DURING_BOOT);
        write_all_host(fds.host_out, &held, || stop.load(Ordering::SeqCst))?;
        if let Some(s) = sink {
            s.output(&held);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: Duration = Duration::from_secs(2);

    fn ms(t0: Instant, n: u64) -> Instant {
        t0 + Duration::from_millis(n)
    }

    #[test]
    fn detach_three_presses_within_window_fire_once() {
        let t0 = Instant::now();
        let mut d = DetachDetector::new(W);
        assert!(!d.feed(DETACH_BYTE, t0));
        assert!(!d.feed(DETACH_BYTE, ms(t0, 300)));
        assert!(d.feed(DETACH_BYTE, ms(t0, 600)));
        assert_eq!(d.pending(), 0);
        // A fourth press starts a fresh count rather than firing again.
        assert!(!d.feed(DETACH_BYTE, ms(t0, 700)));
        assert_eq!(d.pending(), 1);
    }

    #[test]
    fn detach_presses_spread_beyond_window_do_not_fire() {
        let t0 = Instant::now();
        let mut d = DetachDetector::new(W);
        assert!(!d.feed(DETACH_BYTE, t0));
        assert!(!d.feed(DETACH_BYTE, ms(t0, 1500)));
        assert!(!d.feed(DETACH_BYTE, ms(t0, 3000)));
        assert!(!d.feed(DETACH_BYTE, ms(t0, 5500)));
        assert!(!d.feed(DETACH_BYTE, ms(t0, 8000)));
    }

    #[test]
    fn detach_interleaved_byte_resets() {
        let t0 = Instant::now();
        let mut d = DetachDetector::new(W);
        assert!(!d.feed(DETACH_BYTE, t0));
        assert!(!d.feed(DETACH_BYTE, ms(t0, 100)));
        assert!(!d.feed(b'a', ms(t0, 200)));
        assert_eq!(d.pending(), 0);
        assert!(!d.feed(DETACH_BYTE, ms(t0, 300)));
        assert!(!d.feed(DETACH_BYTE, ms(t0, 400)));
        assert!(d.feed(DETACH_BYTE, ms(t0, 500)));
    }

    #[test]
    fn detach_held_presses_expire() {
        let t0 = Instant::now();
        let mut d = DetachDetector::new(W);
        d.feed(DETACH_BYTE, t0);
        d.feed(DETACH_BYTE, ms(t0, 100));
        assert_eq!(d.flush_expired(ms(t0, 1000)), 0);
        assert_eq!(d.pending(), 2);
        assert_eq!(d.flush_expired(ms(t0, 2500)), 2);
        assert_eq!(d.pending(), 0);
    }

    fn pipe() -> (RawFd, RawFd) {
        let mut p = [0; 2];
        // SAFETY: pipe(2) fills two fds.
        assert_eq!(unsafe { libc::pipe(p.as_mut_ptr()) }, 0);
        (p[0], p[1])
    }

    fn read_avail(fd: RawFd) -> Vec<u8> {
        set_nonblocking(fd).unwrap();
        let mut out = Vec::new();
        let mut b = [0u8; 4096];
        while let Ok(Some(n @ 1..)) = read_fd(fd, &mut b) {
            out.extend_from_slice(&b[..n]);
        }
        out
    }

    #[test]
    fn boot_gate_holds_until_marker_then_shows_from_its_line() {
        let mut g = BootGate::default();
        let mut out = Vec::new();
        assert!(!g.feed(
            b"[    0.0] Booting Linux\r\n[ 17.5] Run /sbin/init\r\n",
            &mut out
        ));
        assert!(out.is_empty() && !g.is_open());
        // The marker arrives split across two reads.
        assert!(!g.feed(b"\r\nstorage-20 login: sophie (automatic", &mut out));
        assert!(out.is_empty());
        assert!(g.feed(b" login)\r\nWelcome.\r\n", &mut out));
        assert_eq!(
            out,
            b"storage-20 login: sophie (automatic login)\r\nWelcome.\r\n"
        );
        assert!(g.is_open());
        out.clear();
        assert!(!g.feed(b"$ ", &mut out));
        assert_eq!(out, b"$ ");
    }

    #[test]
    fn boot_gate_release_shows_what_was_held() {
        let mut g = BootGate::default();
        let mut out = Vec::new();
        g.feed(b"Kernel panic - not syncing\r\n", &mut out);
        assert!(out.is_empty());
        g.release(&mut out);
        assert_eq!(out, b"Kernel panic - not syncing\r\n");
        assert!(g.is_open());
    }

    #[test]
    fn boot_gate_hold_is_bounded_and_keeps_the_tail() {
        let mut g = BootGate::default();
        let mut out = Vec::new();
        let chunk = vec![b'x'; 4096];
        for _ in 0..(BOOT_HOLD_MAX / 4096 + 8) {
            g.feed(&chunk, &mut out);
        }
        g.feed(b"END", &mut out);
        g.release(&mut out);
        assert!(out.len() <= BOOT_HOLD_MAX);
        assert!(out.ends_with(b"END"));
    }

    #[test]
    fn boot_gate_marker_on_first_line_starts_at_zero() {
        let mut g = BootGate::default();
        let mut out = Vec::new();
        assert!(g.feed(b"h login: u (automatic login)\r\n", &mut out));
        assert_eq!(out, b"h login: u (automatic login)\r\n");
    }

    #[test]
    fn shuttle_quiet_boot_hides_kernel_log_and_shows_login_on() {
        let (hin_r, hin_w) = pipe();
        let (hout_r, hout_w) = pipe();
        let (gin_r, gin_w) = pipe();
        let (gout_r, gout_w) = pipe();
        let fds = Fds {
            host_in: hin_r,
            host_out: hout_w,
            guest_in: gin_w,
            guest_out: gout_r,
        };
        static STOP: AtomicBool = AtomicBool::new(false);
        let t = std::thread::spawn(move || {
            let mut boot = BootScreen::new(Look::Plain, "HINT", Instant::now());
            shuttle(fds, &STOP, Some(&mut boot), None, None, || Ok(false))
        });
        write_fd(
            gout_w,
            b"[    0.000000] Booting Linux\r\n[ 17.5] Run /sbin/init\r\n",
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(250));
        write_fd(
            gout_w,
            b"\r\nweb-3 login: bob (automatic login)\r\n\r\nweb-3:~$ ",
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(250));
        write_fd(hin_w, b"\x1d\x1d\x1d").unwrap();
        assert_eq!(t.join().unwrap().unwrap(), ExitReason::Detached);
        let shown = String::from_utf8(read_avail(hout_r)).unwrap();
        assert_eq!(
            shown,
            "Booting guest...\r\n[ok] Booting guest (0s)\r\nnote: HINT\r\n\r\n\
             web-3 login: bob (automatic login)\r\n\r\nweb-3:~$ "
        );
        for fd in [hin_r, hin_w, hout_r, hout_w, gin_r, gin_w, gout_r, gout_w] {
            // SAFETY: closing fds this test opened.
            unsafe { libc::close(fd) };
        }
    }

    #[test]
    fn boot_screen_rail_open_line() {
        let t0 = Instant::now();
        let mut b = BootScreen::new(Look::Rail, "HINT", t0);
        let out = b.feed(
            b"x login: bob (automatic login)\r\n",
            t0 + Duration::from_secs(3),
        );
        let out = console::strip_ansi_codes(&String::from_utf8(out).unwrap()).to_string();
        assert!(out.contains("│  ✓ Booting guest  3.0s"), "{out:?}");
        assert!(out.contains("│  HINT"), "{out:?}");
    }

    #[test]
    fn boot_screen_rail_spinner_line() {
        let t0 = Instant::now();
        let mut b = BootScreen::new(Look::Rail, "HINT", t0);
        let out = String::from_utf8(b.tick(t0)).unwrap();
        let out = console::strip_ansi_codes(&out).to_string();
        assert!(
            out.starts_with("\r│  ") && out.ends_with(" Booting guest  0s"),
            "{out:?}"
        );
    }

    #[test]
    fn boot_screen_shows_held_log_when_guest_stops_during_boot() {
        let mut b = BootScreen::new(Look::Plain, "HINT", Instant::now());
        assert!(b.feed(b"Kernel panic\r\n", Instant::now()).is_empty());
        let out = String::from_utf8(b.give_up(GUEST_STOPPED_DURING_BOOT)).unwrap();
        assert_eq!(
            out,
            format!("note: {GUEST_STOPPED_DURING_BOOT}\r\nKernel panic\r\n")
        );
        assert!(b.give_up("again").is_empty());
    }

    #[test]
    fn boot_screen_spinner_draws_frames_and_stops_when_open() {
        let t0 = Instant::now();
        let mut b = BootScreen::new(Look::Styled, "HINT", t0);
        let first = String::from_utf8(b.tick(t0)).unwrap();
        assert!(
            first.starts_with('\r') && first.ends_with(BOOT_LABEL),
            "{first:?}"
        );
        assert!(b.tick(t0 + Duration::from_millis(10)).is_empty());
        assert!(!b.tick(t0 + Duration::from_millis(100)).is_empty());
        assert!(!b.timed_out(t0 + Duration::from_secs(10)));
        assert!(b.timed_out(t0 + BOOT_TIMEOUT));
        b.feed(b"h login: u (automatic login)\r\n", t0);
        assert!(b.tick(t0 + Duration::from_secs(1)).is_empty());
        assert!(!b.timed_out(t0 + BOOT_TIMEOUT));
    }

    #[test]
    fn shuttle_filters_forwards_and_consumes_detach() {
        let (hin_r, hin_w) = pipe();
        let (hout_r, hout_w) = pipe();
        let (gin_r, gin_w) = pipe();
        let (gout_r, gout_w) = pipe();
        let fds = Fds {
            host_in: hin_r,
            host_out: hout_w,
            guest_in: gin_w,
            guest_out: gout_r,
        };
        static STOP: AtomicBool = AtomicBool::new(false);
        let t = std::thread::spawn(move || shuttle(fds, &STOP, None, None, None, || Ok(false)));
        write_fd(gout_w, b"hi\x1b]52;c;eA==\x07 \x1b[6nthere\r\n").unwrap();
        std::thread::sleep(Duration::from_millis(300));
        // A lone Ctrl-] followed by another key reaches the guest; Ctrl-C is
        // just a byte.
        write_fd(hin_w, b"ab\x1dc\x03").unwrap();
        std::thread::sleep(Duration::from_millis(300));
        write_fd(hin_w, b"\x1d\x1d\x1d").unwrap();
        assert_eq!(t.join().unwrap().unwrap(), ExitReason::Detached);
        assert_eq!(read_avail(hout_r), b"hi there\r\n");
        assert_eq!(read_avail(gin_r), b"ab\x1dc\x03");
        for fd in [hin_r, hin_w, hout_r, hout_w, gin_r, gin_w, gout_r, gout_w] {
            // SAFETY: closing fds this test opened.
            unsafe { libc::close(fd) };
        }
    }

    #[derive(Default)]
    struct Rec {
        out: Vec<u8>,
        inp: Vec<u8>,
        events: Vec<ConsoleEvent>,
        pending_shutdown: bool,
    }

    impl ConsoleSink for Rec {
        fn output(&mut self, shown: &[u8]) {
            self.out.extend_from_slice(shown);
        }
        fn input(&mut self, typed: &[u8]) {
            self.inp.extend_from_slice(typed);
        }
        fn event(&mut self, ev: ConsoleEvent) {
            self.events.push(ev);
        }
        fn line_pending_shutdown(&self) -> bool {
            self.pending_shutdown
        }
    }

    /// Records hook calls; each hook returns a fixed line.
    #[derive(Default)]
    struct FakeHooks {
        interval: Option<Duration>,
        logins: usize,
        ticks: usize,
        shutdowns: usize,
        enters: usize,
        shutdown_out: Vec<u8>,
        polls: usize,
        /// Returned by the first poll only.
        poll_out: Vec<u8>,
    }

    impl ConsoleHooks for FakeHooks {
        fn interval(&self) -> Option<Duration> {
            self.interval
        }
        fn on_login(&mut self) -> Vec<u8> {
            self.logins += 1;
            b"LOGIN\r\n".to_vec()
        }
        fn on_tick(&mut self, _now: Instant) -> Vec<u8> {
            self.ticks += 1;
            Vec::new()
        }
        fn on_shutdown_command(&mut self) -> Vec<u8> {
            self.shutdowns += 1;
            self.shutdown_out.clone()
        }
        fn on_enter(&mut self) -> Vec<u8> {
            self.enters += 1;
            Vec::new()
        }
        fn on_poll(&mut self) -> Vec<u8> {
            self.polls += 1;
            std::mem::take(&mut self.poll_out)
        }
    }

    fn pipes() -> (Fds, [RawFd; 4]) {
        let (hin_r, hin_w) = pipe();
        let (hout_r, hout_w) = pipe();
        let (gin_r, gin_w) = pipe();
        let (gout_r, gout_w) = pipe();
        let fds = Fds {
            host_in: hin_r,
            host_out: hout_w,
            guest_in: gin_w,
            guest_out: gout_r,
        };
        (fds, [hin_w, hout_r, gin_r, gout_w])
    }

    fn close_all(fds: Fds, ends: [RawFd; 4]) {
        for fd in [fds.host_in, fds.host_out, fds.guest_in, fds.guest_out]
            .into_iter()
            .chain(ends)
        {
            // SAFETY: closing fds this test opened.
            unsafe { libc::close(fd) };
        }
    }

    #[test]
    fn login_hook_fires_once_after_gate_opens() {
        let (fds, [hin_w, hout_r, _gin_r, gout_w]) = pipes();
        static STOP: AtomicBool = AtomicBool::new(false);
        let t = std::thread::spawn(move || {
            let mut boot = BootScreen::new(Look::Plain, "HINT", Instant::now());
            let mut hooks = FakeHooks::default();
            let r = shuttle(fds, &STOP, Some(&mut boot), None, Some(&mut hooks), || {
                Ok(false)
            });
            (r, hooks)
        });
        write_fd(gout_w, b"[    0.000000] Booting Linux\r\n").unwrap();
        std::thread::sleep(Duration::from_millis(250));
        assert!(
            !String::from_utf8(read_avail(hout_r))
                .unwrap()
                .contains("LOGIN")
        );
        write_fd(
            gout_w,
            b"web-3 login: bob (automatic login)\r\n\r\nweb-3:~$ ",
        )
        .unwrap();
        std::thread::sleep(Duration::from_millis(350));
        write_fd(gout_w, b"more\r\n").unwrap();
        std::thread::sleep(Duration::from_millis(250));
        write_fd(hin_w, b"\x1d\x1d\x1d").unwrap();
        let (r, hooks) = t.join().unwrap();
        assert_eq!(r.unwrap(), ExitReason::Detached);
        assert_eq!(hooks.logins, 1);
        let shown = String::from_utf8(read_avail(hout_r)).unwrap();
        // On its own line, right after the login output.
        assert!(
            shown.contains("(automatic login)\r\n\r\nweb-3:~$ \r\nLOGIN\r\nmore\r\n"),
            "{shown:?}"
        );
        assert_eq!(shown.matches("LOGIN").count(), 1);

        close_all(fds, [hin_w, hout_r, _gin_r, gout_w]);
    }

    #[test]
    fn verbose_login_hook_waits_for_the_marker() {
        let (fds, [hin_w, hout_r, gin_r, gout_w]) = pipes();
        static STOP: AtomicBool = AtomicBool::new(false);
        let t = std::thread::spawn(move || {
            let mut hooks = FakeHooks::default();
            let r = shuttle(fds, &STOP, None, None, Some(&mut hooks), || Ok(false));
            (r, hooks)
        });
        write_fd(gout_w, b"[    0.000000] Booting Linux\r\n").unwrap();
        std::thread::sleep(Duration::from_millis(250));
        // Shown at once (nothing held), but no login yet.
        assert_eq!(read_avail(hout_r), b"[    0.000000] Booting Linux\r\n");
        // The marker split across two chunks.
        write_fd(gout_w, b"web-07 login: bob (automatic").unwrap();
        std::thread::sleep(Duration::from_millis(250));
        assert_eq!(read_avail(hout_r), b"web-07 login: bob (automatic");
        write_fd(gout_w, b" login)").unwrap();
        std::thread::sleep(Duration::from_millis(250));
        write_fd(gout_w, b"\r\n(automatic login)\r\n").unwrap();
        std::thread::sleep(Duration::from_millis(250));
        write_fd(hin_w, b"\x1d\x1d\x1d").unwrap();
        let (r, hooks) = t.join().unwrap();
        assert_eq!(r.unwrap(), ExitReason::Detached);
        assert_eq!(hooks.logins, 1);
        let shown = String::from_utf8(read_avail(hout_r)).unwrap();
        assert_eq!(shown, " login)\r\nLOGIN\r\n\r\n(automatic login)\r\n");
        close_all(fds, [hin_w, hout_r, gin_r, gout_w]);
    }

    #[test]
    fn poll_hook_runs_every_loop_and_its_output_is_shown() {
        let (fds, [hin_w, hout_r, gin_r, gout_w]) = pipes();
        static STOP: AtomicBool = AtomicBool::new(false);
        let t = std::thread::spawn(move || {
            let mut hooks = FakeHooks {
                poll_out: b"POLL\r\n".to_vec(),
                ..FakeHooks::default()
            };
            let r = shuttle(fds, &STOP, None, None, Some(&mut hooks), || Ok(false));
            (r, hooks)
        });
        write_fd(gout_w, b"partial").unwrap();
        std::thread::sleep(Duration::from_millis(350));
        STOP.store(true, Ordering::SeqCst);
        let (r, hooks) = t.join().unwrap();
        assert_eq!(r.unwrap(), ExitReason::Signal);
        // Before login too: polling does not wait for the guest.
        assert_eq!(hooks.logins, 0);
        assert!(hooks.polls >= 3, "{} polls", hooks.polls);
        let shown = String::from_utf8(read_avail(hout_r)).unwrap();
        assert_eq!(shown.matches("POLL").count(), 1, "{shown:?}");
        close_all(fds, [hin_w, hout_r, gin_r, gout_w]);
    }

    #[test]
    fn poll_with_output_restarts_the_tick_interval() {
        let every = Duration::from_secs(60);
        let old = Instant::now() - Duration::from_secs(59);
        // Polls once with `out` from the hook and `last` set; returns the
        // new `last` and the time left until the next tick.
        let poll = |out: &[u8], last: Option<Instant>| {
            let mut hooks = FakeHooks {
                interval: Some(every),
                poll_out: out.to_vec(),
                ..FakeHooks::default()
            };
            let mut hs = HookState {
                hooks: Some(&mut hooks),
                last,
                at_line_start: true,
                enter_checked: false,
            };
            assert_eq!(hs.poll().is_empty(), out.is_empty());
            (hs.last, hs.until_tick(Instant::now()))
        };
        // A quiet poll leaves the interval alone.
        let (last, due) = poll(b"", Some(old));
        assert_eq!(last, Some(old));
        assert!(due.unwrap() <= Duration::from_secs(1), "{due:?}");
        // A poll that ran a checkpoint restarts it.
        let (_, due) = poll(b"CHECKPOINT\r\n", Some(old));
        assert!(due.unwrap() > Duration::from_secs(59), "{due:?}");
        // Before login there is no interval to restart.
        assert_eq!(poll(b"X\r\n", None), (None, None));
    }

    #[test]
    fn tick_hook_fires_on_interval() {
        let (fds, ends) = pipes();
        static STOP: AtomicBool = AtomicBool::new(false);
        let t = std::thread::spawn(move || {
            let mut hooks = FakeHooks {
                interval: Some(Duration::from_millis(50)),
                ..FakeHooks::default()
            };
            let r = shuttle(fds, &STOP, None, None, Some(&mut hooks), || Ok(false));
            (r, hooks)
        });
        // Ticks count from login.
        write_fd(ends[3], b"web-07 login: bob (automatic login)\r\n").unwrap();
        std::thread::sleep(Duration::from_millis(200));
        STOP.store(true, Ordering::SeqCst);
        let (r, hooks) = t.join().unwrap();
        assert_eq!(r.unwrap(), ExitReason::Signal);
        assert_eq!(hooks.logins, 1);
        assert!(hooks.ticks >= 3, "{} ticks", hooks.ticks);
        assert!(hooks.ticks <= 5, "{} ticks", hooks.ticks);
        close_all(fds, ends);
    }

    #[test]
    fn enter_is_forwarded_even_when_the_hook_fails() {
        let (fds, [hin_w, hout_r, gin_r, gout_w]) = pipes();
        static STOP: AtomicBool = AtomicBool::new(false);
        let t = std::thread::spawn(move || {
            let mut rec = Rec {
                pending_shutdown: true,
                ..Rec::default()
            };
            let mut hooks = FakeHooks {
                shutdown_out: b"ERR guest not resumed\r\n".to_vec(),
                ..FakeHooks::default()
            };
            let r = shuttle(fds, &STOP, None, Some(&mut rec), Some(&mut hooks), || {
                Ok(false)
            });
            (r, rec, hooks)
        });
        write_fd(gout_w, b"web-3:~$ ").unwrap();
        std::thread::sleep(Duration::from_millis(250));
        write_fd(hin_w, b"poweroff\r").unwrap();
        std::thread::sleep(Duration::from_millis(250));
        write_fd(hin_w, b"\x1d\x1d\x1d").unwrap();
        let (r, rec, hooks) = t.join().unwrap();
        assert_eq!(r.unwrap(), ExitReason::Detached);
        assert_eq!(hooks.shutdowns, 1);
        assert_eq!(hooks.enters, 0, "the shutdown's own Enter is not another");
        assert_eq!(read_avail(gin_r), b"poweroff\r");
        assert_eq!(rec.inp, b"poweroff\r");
        let shown = String::from_utf8(read_avail(hout_r)).unwrap();
        assert!(shown.ends_with("ERR guest not resumed\r\n"), "{shown:?}");
        close_all(fds, [hin_w, hout_r, gin_r, gout_w]);
    }

    #[test]
    fn no_hook_without_pending_shutdown() {
        let (fds, [hin_w, hout_r, gin_r, gout_w]) = pipes();
        static STOP: AtomicBool = AtomicBool::new(false);
        let t = std::thread::spawn(move || {
            let mut rec = Rec::default();
            let mut hooks = FakeHooks {
                shutdown_out: b"SHUT\r\n".to_vec(),
                ..FakeHooks::default()
            };
            let r = shuttle(fds, &STOP, None, Some(&mut rec), Some(&mut hooks), || {
                Ok(false)
            });
            (r, hooks)
        });
        write_fd(hin_w, b"ls\r").unwrap();
        std::thread::sleep(Duration::from_millis(250));
        write_fd(hin_w, b"\x1d\x1d\x1d").unwrap();
        let (r, hooks) = t.join().unwrap();
        assert_eq!(r.unwrap(), ExitReason::Detached);
        assert_eq!(hooks.shutdowns, 0);
        assert_eq!(hooks.enters, 1, "an ordinary Enter");
        assert_eq!(read_avail(gin_r), b"ls\r");
        assert!(
            !String::from_utf8(read_avail(hout_r))
                .unwrap()
                .contains("SHUT")
        );
        close_all(fds, [hin_w, hout_r, gin_r, gout_w]);
    }

    #[test]
    fn shuttle_feeds_sink() {
        let (hin_r, hin_w) = pipe();
        let (hout_r, hout_w) = pipe();
        let (gin_r, gin_w) = pipe();
        let (gout_r, gout_w) = pipe();
        let fds = Fds {
            host_in: hin_r,
            host_out: hout_w,
            guest_in: gin_w,
            guest_out: gout_r,
        };
        static STOP: AtomicBool = AtomicBool::new(false);
        let t = std::thread::spawn(move || {
            let mut rec = Rec::default();
            let r = shuttle(fds, &STOP, None, Some(&mut rec), None, || Ok(false));
            (r, rec)
        });
        write_fd(gout_w, b"hi\x1b]52;c;eA==\x07 \x1b[6nthere\r\n").unwrap();
        std::thread::sleep(Duration::from_millis(300));
        write_fd(hin_w, b"ab\x1dc\x03").unwrap();
        std::thread::sleep(Duration::from_millis(300));
        write_fd(hin_w, b"\x1d\x1d\x1d").unwrap();
        let (r, rec) = t.join().unwrap();
        assert_eq!(r.unwrap(), ExitReason::Detached);
        let shown = read_avail(hout_r);
        assert_eq!(shown, b"hi there\r\n");
        assert_eq!(rec.out, shown);
        assert_eq!(read_avail(gin_r), b"ab\x1dc\x03");
        assert_eq!(rec.inp, b"ab\x1dc\x03");
        assert_eq!(
            rec.events,
            [ConsoleEvent::Interrupt, ConsoleEvent::Detached]
        );

        // What `drain_guest` shows after the guest exits reaches the sink too.
        set_nonblocking(gout_r).unwrap();
        write_fd(gout_w, b"bye\x1b]0;t\x07\r\n").unwrap();
        let mut rec = Rec::default();
        let r = shuttle(fds, &STOP, None, Some(&mut rec), None, || Ok(true)).unwrap();
        assert_eq!(r, ExitReason::GuestExited);
        assert_eq!(read_avail(hout_r), b"bye\r\n");
        assert_eq!(rec.out, b"bye\r\n");
        assert!(rec.inp.is_empty() && rec.events.is_empty());
        for fd in [hin_r, hin_w, hout_r, hout_w, gin_r, gin_w, gout_r, gout_w] {
            // SAFETY: closing fds this test opened.
            unsafe { libc::close(fd) };
        }
    }

    #[test]
    fn shuttle_stops_on_flag_and_on_guest_exit() {
        let (hin_r, hin_w) = pipe();
        let (hout_r, hout_w) = pipe();
        let (gin_r, gin_w) = pipe();
        let (gout_r, gout_w) = pipe();
        let fds = Fds {
            host_in: hin_r,
            host_out: hout_w,
            guest_in: gin_w,
            guest_out: gout_r,
        };
        // As in `bridge`, the guest's output pipe is non-blocking.
        set_nonblocking(gout_r).unwrap();
        let stop = AtomicBool::new(true);
        assert_eq!(
            shuttle(fds, &stop, None, None, None, || Ok(false)).unwrap(),
            ExitReason::Signal
        );
        let stop = AtomicBool::new(false);
        write_fd(gout_w, b"bye\r\n").unwrap();
        assert_eq!(
            shuttle(fds, &stop, None, None, None, || Ok(true)).unwrap(),
            ExitReason::GuestExited
        );
        assert_eq!(read_avail(hout_r), b"bye\r\n");
        // SAFETY: closing fds this test opened.
        unsafe { libc::close(gout_w) };
        assert_eq!(
            shuttle(fds, &stop, None, None, None, || Ok(false)).unwrap(),
            ExitReason::GuestExited
        );
        for fd in [hin_r, hin_w, hout_r, hout_w, gin_r, gin_w, gout_r] {
            // SAFETY: closing fds this test opened.
            unsafe { libc::close(fd) };
        }
    }

    #[test]
    fn filter_recovers_from_stray_c1_and_unterminated_strings() {
        let mut s = b"\x9d".to_vec();
        s.extend(std::iter::repeat_n(b'a', 10_000));
        s.extend(b"\r\nPROMPT");
        let out = filt(&[&s]);
        assert!(out.ends_with(b"\r\nPROMPT"), "{:?}", &out[out.len() - 20..]);
        let mut s = b"\x1b]".to_vec();
        s.extend(std::iter::repeat_n(b'a', 10_000));
        s.extend(b"\r\nPROMPT");
        let out = filt(&[&s]);
        assert!(out.ends_with(b"\r\nPROMPT"));
        // The cap holds across feeds and for over-long CSI too.
        let mut f = EscapeFilter::default();
        let mut out = Vec::new();
        f.feed(b"\x1bP", &mut out);
        for _ in 0..10 {
            f.feed(&[b'x'; 1000], &mut out);
        }
        f.feed(b"\r\nPROMPT", &mut out);
        assert!(out.ends_with(b"\r\nPROMPT"));
        let mut s = b"\x1b[".to_vec();
        s.extend(std::iter::repeat_n(b'1', 10_000));
        s.extend(b"\r\nPROMPT");
        assert!(filt(&[&s]).ends_with(b"\r\nPROMPT"));
    }

    #[test]
    fn bridge_end_resets_terminal_state_left_by_guest() {
        let (hin_r, hin_w) = pipe();
        let (hout_r, hout_w) = pipe();
        let (gin_r, gin_w) = pipe();
        let (gout_r, gout_w) = pipe();
        set_nonblocking(gout_r).unwrap();
        let fds = Fds {
            host_in: hin_r,
            host_out: hout_w,
            guest_in: gin_w,
            guest_out: gout_r,
        };
        let term = test_term(true);
        let look = crate::ui::look();
        // Concealed text, hidden cursor, alternate screen, then the guest dies.
        write_fd(gout_w, b"\x1b[8m\x1b[?25l\x1b[?1049hbye").unwrap();
        let stop = AtomicBool::new(false);
        let r = shuttle_and_reset(fds, &stop, None, None, None, &term, || Ok(true)).unwrap();
        assert_eq!(r, ExitReason::GuestExited);
        let mut want = term.opening(look);
        want.extend_from_slice(b"\x1b[8m\x1b[?25l\x1b[?1049hbye");
        want.extend_from_slice(TERMINAL_RESET);
        want.extend_from_slice(LEAVE_ALT_SCREEN);
        want.extend(term.closing(look, 0));
        assert_eq!(read_avail(hout_r), want);
        // Also on the signal path. The guest never entered the alternate
        // screen here, so the host is not told to leave it: on a terminal
        // that is on its main screen, `?1049l` still restores the saved
        // cursor (home when none was saved), and the runner's closing lines
        // would then be drawn over the console.
        let stop = AtomicBool::new(true);
        let r = shuttle_and_reset(fds, &stop, None, None, None, &term, || Ok(false)).unwrap();
        assert_eq!(r, ExitReason::Signal);
        let mut want = TERMINAL_RESET.to_vec();
        want.extend(term.closing(look, 0));
        assert_eq!(read_avail(hout_r), want);
        assert!(find(TERMINAL_RESET, b"?1049").is_none());
        // Entered and left again by the guest itself: nothing to undo.
        write_fd(gout_w, b"\x1b[?1049hvi\x1b[?1049l").unwrap();
        let stop = AtomicBool::new(false);
        let r = shuttle_and_reset(fds, &stop, None, None, None, &term, || Ok(true)).unwrap();
        assert_eq!(r, ExitReason::GuestExited);
        let mut want = term.opening(look);
        want.extend_from_slice(b"\x1b[?1049hvi\x1b[?1049l");
        want.extend_from_slice(TERMINAL_RESET);
        want.extend(term.closing(look, 0));
        assert_eq!(read_avail(hout_r), want);
        for fd in [hin_r, hin_w, hout_r, hout_w, gin_r, gin_w, gout_r, gout_w] {
            // SAFETY: closing fds this test opened.
            unsafe { libc::close(fd) };
        }
    }

    fn test_term(utf8: bool) -> HostTerm {
        HostTerm {
            mark: "1a2b-3c4d".into(),
            utf8,
        }
    }

    #[test]
    fn session_mark_is_random_and_only_on_runner_lines() {
        let a = HostTerm::detect();
        let b = HostTerm::detect();
        assert_ne!(a.mark, b.mark);
        assert_eq!(a.mark.len(), 9);
        assert!(
            a.mark.bytes().enumerate().all(|(i, c)| if i == 4 {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }),
            "{}",
            a.mark
        );
        let term = test_term(true);
        for look in [Look::Plain, Look::Styled, Look::Rail] {
            let open = String::from_utf8(term.opening(look)).unwrap();
            assert!(open.contains("Session mark 1a2b-3c4d"), "{open:?}");
            assert!(open.ends_with("\r\n"));
            let close = String::from_utf8(term.closing(look, 0)).unwrap();
            assert!(close.starts_with("\r\n") && close.ends_with("\r\n"));
            assert!(close.contains("session mark 1a2b-3c4d"), "{close:?}");
            assert!(!close.contains("dropped"));
            let close = String::from_utf8(term.closing(look, 7)).unwrap();
            assert!(close.contains("7 typed bytes were dropped"), "{close:?}");
        }
        assert!(!term.opening(Look::Plain).windows(5).any(|w| w == b"UTF-8"));
        let open = String::from_utf8(test_term(false).opening(Look::Plain)).unwrap();
        assert!(open.contains("not UTF-8"), "{open:?}");
    }

    #[test]
    fn guest_drawn_end_screen_cannot_carry_the_mark() {
        // A guest that clears the screen and draws the runner's end lines
        // without the mark. The real end follows it with the mark, which
        // neither the guest nor the transcript ever sees.
        let (fds, [hin_w, hout_r, gin_r, gout_w]) = pipes();
        set_nonblocking(fds.guest_out).unwrap();
        let term = test_term(true);
        let fake = b"\x1b[2J\x1b[H\x1b[2m\xe2\x94\x82\x1b[0m  Console closed by fuuin, session mark ????.\r\n";
        write_fd(gout_w, fake).unwrap();
        let stop = AtomicBool::new(false);
        let mut rec = Rec::default();
        let r =
            shuttle_and_reset(fds, &stop, None, Some(&mut rec), None, &term, || Ok(true)).unwrap();
        assert_eq!(r, ExitReason::GuestExited);
        let shown = read_avail(hout_r);
        let text = String::from_utf8_lossy(&shown);
        assert_eq!(text.matches("1a2b-3c4d").count(), 2, "{text:?}");
        // The last mark comes after everything the guest drew.
        let last = text.rfind("1a2b-3c4d").unwrap();
        assert!(last > text.find("????").unwrap());
        assert!(find(&rec.out, b"1a2b-3c4d").is_none());
        assert!(rec.inp.is_empty());
        assert!(read_avail(gin_r).is_empty());
        close_all(fds, [hin_w, hout_r, gin_r, gout_w]);
    }

    #[test]
    fn host_input_is_read_and_detach_seen_when_the_guest_stops_reading() {
        let (fds, [hin_w, hout_r, gin_r, gout_w]) = pipes();
        // As in `bridge`; nothing ever reads `gin_r`, like a guest that
        // stopped draining its serial input.
        set_nonblocking(fds.guest_in).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            static STOP: AtomicBool = AtomicBool::new(false);
            let mut filter = EscapeFilter::default();
            let mut dropped = 0;
            let r = shuttle_with(
                fds,
                &STOP,
                None,
                None,
                None,
                || Ok(false),
                &mut filter,
                &mut dropped,
            );
            let _ = tx.send((r.map_err(|e| e.to_string()), dropped));
        });
        // A paste larger than the queue, the guest pipe and its buffer.
        let typed = GUEST_QUEUE_MAX as u64 + 1024 * 1024;
        let paste = vec![b'x'; typed as usize];
        let writer = std::thread::spawn(move || {
            let mut rest = &paste[..];
            while !rest.is_empty() {
                // SAFETY: writing from a valid buffer; `hin_w` is blocking.
                let n = unsafe { libc::write(hin_w, rest.as_ptr().cast(), rest.len()) };
                assert!(n > 0);
                rest = &rest[n as usize..];
            }
            write_fd(hin_w, b"\x1d\x1d\x1d").unwrap();
            hin_w
        });
        let (r, dropped) = rx
            .recv_timeout(Duration::from_secs(20))
            .expect("the detach key was not seen");
        assert_eq!(r.unwrap(), ExitReason::Detached);
        let hin_w = writer.join().unwrap();
        // Every typed byte was forwarded, left in the queue (at most the
        // cap) or dropped and counted.
        let forwarded = read_avail(gin_r).len() as u64;
        assert!(dropped > 0);
        assert!(dropped <= typed - forwarded, "{dropped} {forwarded}");
        assert!(
            dropped + forwarded + GUEST_QUEUE_MAX as u64 >= typed,
            "{dropped} {forwarded}"
        );
        let shown = String::from_utf8(read_avail(hout_r)).unwrap();
        assert_eq!(shown.matches("not reading its console input").count(), 1);
        close_all(fds, [hin_w, hout_r, gin_r, gout_w]);
    }

    #[test]
    fn large_paste_into_a_slow_but_reading_guest_arrives_whole() {
        let (fds, [hin_w, hout_r, gin_r, gout_w]) = pipes();
        set_nonblocking(fds.guest_in).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            static STOP: AtomicBool = AtomicBool::new(false);
            let mut filter = EscapeFilter::default();
            let mut dropped = 0;
            let r = shuttle_with(
                fds,
                &STOP,
                None,
                None,
                None,
                || Ok(false),
                &mut filter,
                &mut dropped,
            );
            let _ = tx.send((r.map_err(|e| e.to_string()), dropped));
        });
        // A 300 KB heredoc: many lines, far more than the guest pipe holds.
        let mut paste = b"base64 -d > tool <<'EOF'\r".to_vec();
        while paste.len() < 300 * 1024 {
            paste.extend_from_slice(&[b'A'; 76]);
            paste.push(b'\r');
        }
        paste.extend_from_slice(b"EOF\r");
        let want = paste.len();
        // The guest reads its serial input slowly, much slower than the
        // host delivers the paste.
        // It gives up after 3 s with nothing to read (bytes were lost).
        set_nonblocking(gin_r).unwrap();
        let reader = std::thread::spawn(move || {
            let mut got = Vec::with_capacity(want);
            let mut b = [0u8; 1024];
            let mut last = Instant::now();
            while got.len() < want && last.elapsed() < Duration::from_secs(3) {
                match read_fd(gin_r, &mut b) {
                    Ok(Some(n @ 1..)) => {
                        got.extend_from_slice(&b[..n]);
                        last = Instant::now();
                        std::thread::sleep(Duration::from_micros(500));
                    }
                    _ => std::thread::sleep(Duration::from_millis(1)),
                }
            }
            (got, gin_r)
        });
        let sent = paste.clone();
        let writer = std::thread::spawn(move || {
            let mut rest = &sent[..];
            while !rest.is_empty() {
                // SAFETY: writing from a valid buffer; `hin_w` is blocking.
                let n = unsafe { libc::write(hin_w, rest.as_ptr().cast(), rest.len()) };
                assert!(n > 0);
                rest = &rest[n as usize..];
            }
            hin_w
        });
        let hin_w = writer.join().unwrap();
        let (got, gin_r) = reader.join().unwrap();
        write_fd(hin_w, b"\x1d\x1d\x1d").unwrap();
        let (r, dropped) = rx
            .recv_timeout(Duration::from_secs(20))
            .expect("the detach key was not seen");
        assert_eq!(r.unwrap(), ExitReason::Detached);
        assert_eq!(dropped, 0);
        assert!(got == paste, "the paste arrived with holes");
        let shown = String::from_utf8(read_avail(hout_r)).unwrap();
        assert!(!shown.contains("not reading its console input"));
        close_all(fds, [hin_w, hout_r, gin_r, gout_w]);
    }

    #[test]
    fn queue_cap_drops_and_counts() {
        let mut q: VecDeque<u8> = std::iter::repeat_n(b'a', GUEST_QUEUE_MAX - 2).collect();
        let mut dropped = 0;
        queue_capped(&mut q, b'b', 1, &mut dropped);
        queue_capped(&mut q, DETACH_BYTE, 3, &mut dropped);
        assert_eq!(q.len(), GUEST_QUEUE_MAX);
        assert_eq!(
            q.range(GUEST_QUEUE_MAX - 2..).copied().collect::<Vec<_>>(),
            [b'b', DETACH_BYTE]
        );
        assert_eq!(dropped, 2);
    }

    #[test]
    fn utf8_locale_detection() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        for (pairs, want) in [
            (&[("LANG", "en_US.UTF-8")][..], true),
            (&[("LANG", "C.utf8")][..], true),
            (&[("LC_CTYPE", "UTF-8")][..], true),
            (&[("LANG", "de_DE.UTF-8@euro")][..], true),
            (&[("LANG", "en_US.ISO-8859-1")][..], false),
            (&[("LANG", "C")][..], false),
            (&[][..], false),
            // LC_ALL wins over the others, LC_CTYPE over LANG.
            (&[("LC_ALL", "C"), ("LANG", "en_US.UTF-8")][..], false),
            (&[("LC_CTYPE", "en_US.UTF-8"), ("LANG", "C")][..], true),
            (&[("LC_CTYPE", "POSIX"), ("LANG", "en_US.UTF-8")][..], false),
            // Set but empty does not count.
            (&[("LC_ALL", ""), ("LANG", "en_US.UTF-8")][..], true),
        ] {
            assert_eq!(locale_is_utf8(env(pairs)), want, "{pairs:?}");
        }
    }

    #[test]
    fn front_decision_overrides_the_runner_locale() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        for (pairs, want) in [
            // The Lima VM's C.UTF-8 under a Latin-1 terminal on the Mac.
            (&[(TERM_UTF8_ENV, "0"), ("LANG", "C.UTF-8")][..], false),
            // sudo dropped LANG under a UTF-8 terminal.
            (&[(TERM_UTF8_ENV, "1")][..], true),
            (&[(TERM_UTF8_ENV, "1"), ("LC_ALL", "C")][..], true),
            // Absent or not 0/1: the runner's own locale.
            (&[("LANG", "en_US.UTF-8")][..], true),
            (&[(TERM_UTF8_ENV, "yes"), ("LANG", "C")][..], false),
            (&[(TERM_UTF8_ENV, ""), ("LANG", "C.utf8")][..], true),
        ] {
            assert_eq!(terminal_is_utf8(env(pairs)), want, "{pairs:?}");
        }
    }

    #[test]
    fn non_utf8_terminal_gets_only_ascii() {
        let ascii = |chunks: &[&[u8]]| {
            let mut f = EscapeFilter::for_terminal(false);
            let mut out = Vec::new();
            for c in chunks {
                f.feed(c, &mut out);
            }
            out
        };
        // U+06DD is `db 9d`: 0x9d is OSC to an 8-bit terminal.
        assert_eq!(ascii(&[b"\xdb\x9d52.c.QQ==\x07"]), b"?52.c.QQ==\x07");
        // U+06DB is `db 9b`: 0x9b is CSI.
        assert_eq!(ascii(&[b"\xdb\x9b6n"]), b"?6n");
        // Ordinary characters, split across feeds too, become one `?` each.
        let s = "ünï 漢 🙂".as_bytes();
        assert_eq!(ascii(&[s]), b"?n? ? ?");
        assert_eq!(ascii(&[&s[..1], &s[1..]]), b"?n? ? ?");
        // No byte of 0x80 or above ever passes.
        let all: Vec<u8> = (0..=255u8).cycle().take(4096).collect();
        assert!(ascii(&[&all]).iter().all(|&b| b < 0x80));
        // A UTF-8 terminal keeps today's behaviour: the character decodes
        // back to a harmless printable mark there.
        assert_eq!(filt(&[b"\xdb\x9d52.c.QQ==\x07"]), b"\xdb\x9d52.c.QQ==\x07");
        assert_eq!(
            EscapeFilter::for_terminal(true).ascii_only,
            EscapeFilter::default().ascii_only
        );
    }

    fn filt(chunks: &[&[u8]]) -> Vec<u8> {
        let mut f = EscapeFilter::default();
        let mut out = Vec::new();
        for c in chunks {
            f.feed(c, &mut out);
        }
        out
    }

    #[test]
    fn filter_drops_osc52_clipboard_write() {
        // BEL- and ST-terminated, 7-bit and 8-bit introducers.
        assert_eq!(filt(&[b"a\x1b]52;c;ZXZpbA==\x07b"]), b"ab");
        assert_eq!(filt(&[b"a\x1b]52;c;ZXZpbA==\x1b\\b"]), b"ab");
        // 8-bit introducers are dropped as invalid bytes, not interpreted.
        assert_eq!(filt(&[b"a\x9d52;c;ZXZpbA==\x9cb"]), b"a52;c;ZXZpbA==b");
    }

    #[test]
    fn filter_drops_window_title_and_other_strings() {
        assert_eq!(filt(&[b"x\x1b]0;pwned\x07y"]), b"xy");
        assert_eq!(filt(&[b"x\x1b]2;pwned\x1b\\y"]), b"xy");
        assert_eq!(filt(&[b"x\x1bP$q\"p\x1b\\y"]), b"xy"); // DCS DECRQSS
        assert_eq!(filt(&[b"x\x1b_apc\x1b\\y"]), b"xy");
        assert_eq!(filt(&[b"x\x1b^pm\x1b\\y"]), b"xy");
        assert_eq!(filt(&[b"x\x1bXsos\x1b\\y"]), b"xy");
        assert_eq!(filt(&[b"x\x90dcs\x9cy"]), b"xdcsy");
    }

    #[test]
    fn filter_drops_device_attribute_and_status_requests() {
        assert_eq!(filt(&[b"a\x1b[cb"]), b"ab");
        assert_eq!(filt(&[b"a\x1b[0cb"]), b"ab");
        assert_eq!(filt(&[b"a\x1b[>cb"]), b"ab");
        assert_eq!(filt(&[b"a\x1b[6nb"]), b"ab");
        assert_eq!(filt(&[b"a\x1b[5nb"]), b"ab");
        assert_eq!(filt(&[b"a\x1b[1;1Rb"]), b"ab");
        assert_eq!(filt(&[b"a\x1b[21tb"]), b"ab");
        assert_eq!(filt(&[b"a\x9b6nb"]), b"a6nb"); // 8-bit CSI dropped
        assert_eq!(filt(&[b"a\x1b[2$pb"]), b"ab"); // DECRQM
        assert_eq!(filt(&[b"a\x1b[?1000hb"]), b"ab"); // mouse tracking
        assert_eq!(filt(&[b"a\x1b[1;2;3;4;5Tb"]), b"ab"); // xterm mouse hilite
    }

    #[test]
    fn filter_passes_sgr_and_cursor_unchanged() {
        let s: &[u8] = b"\x1b[1;31mred\x1b[0m \x1b[38;5;208mo\x1b[m";
        assert_eq!(filt(&[s]), s);
        let s: &[u8] =
            b"\x1b[2J\x1b[H\x1b[10;5f\x1b[3A\x1b[B\x1b[2C\x1b[D\x1b[7G\x1b[K\x1b[2S\x1b[T";
        assert_eq!(filt(&[s]), s);
        let s: &[u8] = b"\x1b[?25l\x1b[?25h\x1b[?1049h\x1b[?1049l";
        assert_eq!(filt(&[s]), s);
        // 8-bit CSI is dropped as an invalid byte, not normalised.
        assert_eq!(filt(&[b"\x9b1m"]), b"1m");
        // ED 0..2 pass; ED 3 (erase scrollback) does not.
        assert_eq!(filt(&[b"\x1b[0J\x1b[1J"]), b"\x1b[0J\x1b[1J");
        assert_eq!(filt(&[b"a\x1b[3Jb"]), b"ab");
    }

    #[test]
    fn filter_passes_text_and_allowed_controls() {
        let s = "line\r\n\ttab\x08\x07 ünïcødé 漢字 🙂".as_bytes();
        assert_eq!(filt(&[s]), s);
        // Other C0 controls and DEL are dropped.
        assert_eq!(filt(&[b"a\x00\x01\x0e\x0f\x7fb"]), b"ab");
        // UTF-8-encoded C1 controls are dropped too.
        assert_eq!(filt(&["a\u{9b}6nb".as_bytes()]), b"a6nb");
    }

    #[test]
    fn filter_handles_sequences_split_across_feeds() {
        assert_eq!(filt(&[b"a\x1b", b"]52;c;Zm9v", b"\x07b"]), b"ab");
        assert_eq!(filt(&[b"a\x1b]0;t\x1b", b"\\b"]), b"ab");
        assert_eq!(filt(&[b"a\x1b[", b"6", b"n", b"b"]), b"ab");
        assert_eq!(filt(&[b"\x1b[1;3", b"1mX"]), b"\x1b[1;31mX");
        let snow = "☃".as_bytes();
        assert_eq!(filt(&[&snow[..1], &snow[1..2], &snow[2..]]), snow);
    }

    #[test]
    fn filter_holds_raw_escape_at_end_of_input() {
        let mut f = EscapeFilter::default();
        let mut out = Vec::new();
        f.feed(b"abc\x1b", &mut out);
        assert_eq!(out, b"abc");
        // The next feed decides what the escape was.
        f.feed(b"[32mok", &mut out);
        assert_eq!(out, b"abc\x1b[32mok");
        let mut f = EscapeFilter::default();
        let mut out = Vec::new();
        f.feed(b"\x1b", &mut out);
        f.feed(b"]2;t\x07z", &mut out);
        assert_eq!(out, b"z");
    }

    #[test]
    fn filter_drops_other_escape_sequences_and_oversized_csi() {
        assert_eq!(filt(&[b"a\x1bcb"]), b"ab"); // RIS
        assert_eq!(filt(&[b"a\x1b(0b"]), b"ab"); // charset switch
        assert_eq!(filt(&[b"a\x1b#8b"]), b"ab"); // DECALN
        let mut long = b"a\x1b[".to_vec();
        long.extend(std::iter::repeat_n(b'1', 500));
        long.extend(b"mb");
        assert_eq!(filt(&[&long]), b"ab");
        // CAN aborts a sequence.
        assert_eq!(filt(&[b"a\x1b[6\x18nb"]), b"anb");
    }
}
