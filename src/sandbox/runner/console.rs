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

use super::firecracker::Firecracker;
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

/// Most bytes queued for the guest before host input is throttled.
const GUEST_QUEUE_MAX: usize = 64 * 1024;
/// Poll timeout; bounds how late a stop flag or guest exit is noticed.
const POLL_MS: libc::c_int = 100;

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

/// Written to the host terminal whenever the bridge ends: default
/// attributes, visible cursor, main screen. Undoes whatever allowlisted
/// state (SGR, `?25l`, `?1049h`) the guest left behind.
pub const TERMINAL_RESET: &[u8] = b"\x1b[0m\x1b[?25h\x1b[?1049l";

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
}

impl EscapeFilter {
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
                        if !s.chars().all(|c| ('\u{80}'..='\u{9f}').contains(&c)) {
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
/// passes through [`EscapeFilter`].
pub fn bridge(
    fc: &mut Firecracker,
    host_in: BorrowedFd<'_>,
    host_out: BorrowedFd<'_>,
    stop: &AtomicBool,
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
    shuttle_and_reset(fds, stop, || fc.try_wait().map(|s| s.is_some()))
    // `_raw` restores the terminal here; the pipes close after it.
}

/// [`shuttle`], then [`TERMINAL_RESET`] to the host on every outcome (still
/// in raw mode, before any runner message), bounded to one second.
fn shuttle_and_reset(
    fds: Fds,
    stop: &AtomicBool,
    guest_gone: impl FnMut() -> io::Result<bool>,
) -> io::Result<ExitReason> {
    let reason = shuttle(fds, stop, guest_gone);
    let deadline = Instant::now() + Duration::from_secs(1);
    let reset = write_all_host(fds.host_out, TERMINAL_RESET, || Instant::now() > deadline);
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

fn shuttle(
    fds: Fds,
    stop: &AtomicBool,
    mut guest_gone: impl FnMut() -> io::Result<bool>,
) -> io::Result<ExitReason> {
    let mut detach = DetachDetector::new(DETACH_WINDOW);
    let mut filter = EscapeFilter::default();
    let mut to_guest: Vec<u8> = Vec::new();
    let mut shown: Vec<u8> = Vec::with_capacity(8192);
    let mut buf = [0u8; 4096];
    let mut host_open = true;

    loop {
        if stop.load(Ordering::SeqCst) {
            return Ok(ExitReason::Signal);
        }
        if guest_gone()? {
            drain_guest(fds, stop, &mut filter, &mut buf, &mut shown)?;
            return Ok(ExitReason::GuestExited);
        }
        let held = detach.flush_expired(Instant::now());
        to_guest.extend(std::iter::repeat_n(DETACH_BYTE, held));

        let want_host = host_open && to_guest.len() < GUEST_QUEUE_MAX;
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
        // SAFETY: a valid array of pollfds; negative fds are ignored.
        let r = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, POLL_MS) };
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
                Some(0) => return Ok(ExitReason::GuestExited),
                Some(n) => {
                    shown.clear();
                    filter.feed(&buf[..n], &mut shown);
                    write_all_host(fds.host_out, &shown, || stop.load(Ordering::SeqCst))?;
                }
                None => {}
            }
        }

        if want_host && ready(&pfds[0], libc::POLLIN) {
            match read_fd(fds.host_in, &mut buf)? {
                Some(0) => host_open = false,
                Some(n) => {
                    let now = Instant::now();
                    for &b in &buf[..n] {
                        let before = detach.pending();
                        if detach.feed(b, now) {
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
                        to_guest.extend(std::iter::repeat_n(DETACH_BYTE, released));
                        if b != DETACH_BYTE {
                            to_guest.push(b);
                        }
                    }
                }
                None => {}
            }
        }

        if !to_guest.is_empty() && ready(&pfds[2], libc::POLLOUT) {
            match write_fd(fds.guest_in, &to_guest) {
                Ok(n) => {
                    to_guest.drain(..n);
                }
                Err(e) if e.kind() == io::ErrorKind::BrokenPipe => {
                    return Ok(ExitReason::GuestExited);
                }
                Err(e) => return Err(e),
            }
        }
    }
}

/// Shows whatever the guest printed just before Firecracker exited.
fn drain_guest(
    fds: Fds,
    stop: &AtomicBool,
    filter: &mut EscapeFilter,
    buf: &mut [u8],
    shown: &mut Vec<u8>,
) -> io::Result<()> {
    while let Some(n @ 1..) = read_fd(fds.guest_out, buf)? {
        shown.clear();
        filter.feed(&buf[..n], shown);
        write_all_host(fds.host_out, shown, || stop.load(Ordering::SeqCst))?;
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
        let t = std::thread::spawn(move || shuttle(fds, &STOP, || Ok(false)));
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
            shuttle(fds, &stop, || Ok(false)).unwrap(),
            ExitReason::Signal
        );
        let stop = AtomicBool::new(false);
        write_fd(gout_w, b"bye\r\n").unwrap();
        assert_eq!(
            shuttle(fds, &stop, || Ok(true)).unwrap(),
            ExitReason::GuestExited
        );
        assert_eq!(read_avail(hout_r), b"bye\r\n");
        // SAFETY: closing fds this test opened.
        unsafe { libc::close(gout_w) };
        assert_eq!(
            shuttle(fds, &stop, || Ok(false)).unwrap(),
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
        // Concealed text, hidden cursor, alternate screen, then the guest dies.
        write_fd(gout_w, b"\x1b[8m\x1b[?25l\x1b[?1049hbye").unwrap();
        let stop = AtomicBool::new(false);
        let r = shuttle_and_reset(fds, &stop, || Ok(true)).unwrap();
        assert_eq!(r, ExitReason::GuestExited);
        let mut want = b"\x1b[8m\x1b[?25l\x1b[?1049hbye".to_vec();
        want.extend_from_slice(TERMINAL_RESET);
        assert_eq!(read_avail(hout_r), want);
        // Also on the signal path.
        let stop = AtomicBool::new(true);
        let r = shuttle_and_reset(fds, &stop, || Ok(false)).unwrap();
        assert_eq!(r, ExitReason::Signal);
        assert_eq!(read_avail(hout_r), TERMINAL_RESET);
        for fd in [hin_r, hin_w, hout_r, hout_w, gin_r, gin_w, gout_r, gout_w] {
            // SAFETY: closing fds this test opened.
            unsafe { libc::close(fd) };
        }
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
