//! The host end of the vsock channel: a Unix socket in the jail that
//! Firecracker connects the guest's port 5100 to.
//!
//! One thread accepts and reads. A new connection is a candidate until it
//! proves itself: its first line, within [`AUTH_TIMEOUT`] and at most
//! [`lines::MAX_LINE`] bytes, must be a v1 hello carrying the session key
//! (written into the guest's rootfs for root to read). Only then does it
//! replace the current connection (which is closed), and the host answers
//! with its own hello carrying the last `n` it took per stream, so the
//! helper resends only what is missing. Anything else is closed, counted in
//! `rejected` and recorded as tamper, and the current connection never
//! notices. Candidates are read without blocking, beside the current
//! connection, so a stalled one delays nothing. A full candidate table
//! gives way to a newcomer silent candidates first, so a guest process
//! holding idle connections open cannot keep the helper from coming back
//! after a snapshot (see [`admit`]). Stream lines go to the
//! [`Writer`]; acks go back every [`ACK_EVERY_LINES`] lines or
//! [`ACK_EVERY`], whichever comes first. Nothing the guest sends can make
//! the thread panic or grow without bound.

use super::hooks::GuestHandle;
#[cfg(test)]
use super::lines::MAX_LINE;
use super::lines::{self, Parsed, Stream};
#[cfg(test)]
use super::summary::KallsymsStatus;
use super::summary::{
    Connection, GuestSummary, Heartbeat, MAX_BOOTS, MAX_CONNECTIONS, MAX_DEGRADED,
    MAX_DEGRADED_LEN, MAX_TAMPER, MAX_UNKNOWN_CTL,
};
use super::writer::{Outcome, Writer};
#[cfg(test)]
use super::{KALLSYMS_FILE, PROCESSES_FILE};
use crate::clock::{now_secs, rfc3339_utc};
use crate::sandbox::runner::evidence::Evidence;
use crate::sandbox::runner::evidence::memory::symbols;
use std::fs;
use std::io::{self, ErrorKind, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, PermissionsExt, chown};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Lines written between acks.
pub const ACK_EVERY_LINES: u64 = 256;
/// Longest time between acks while lines arrive.
pub const ACK_EVERY: Duration = Duration::from_secs(1);
/// Bad lines after which a connection is closed.
pub const MAX_BAD_LINES: u64 = 10_000;
/// The only protocol version the host speaks.
pub const PROTOCOL_VERSION: u32 = 1;
/// How long a new connection has to send its keyed hello.
pub const AUTH_TIMEOUT: Duration = Duration::from_secs(1);
/// Most connections awaiting their hello at once. Past this one is evicted
/// for a newcomer by the rule in [`admit`], or the newcomer is turned away.
const MAX_CANDIDATES: usize = 8;
/// A candidate that has started a hello and is this young is never evicted
/// for a newcomer (see [`admit`]), so a flood cannot evict a helper
/// mid-hello.
const MIN_CANDIDATE_AGE: Duration = Duration::from_millis(200);
/// How every hello the helper sends starts (serde writes the `s` tag
/// first, with no spaces).
const HELLO_PREFIX: &[u8] = br#"{"s":"hello""#;
/// Rejections within one second past which the channel counts as flooded.
/// A restarted helper that cannot authenticate retries at most a few
/// times a second, far below this.
const REJECT_SPIKE: u32 = 32;
/// While flooded, silent newcomers admitted per second. The rest are
/// closed at once without evicting anyone. A helper whose hello is
/// already waiting is not limited: it has spoken by the time it is
/// accepted.
const FLOOD_SILENT_ADMITS: u32 = 8;
/// How long a write to the guest may stall.
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
/// Poll timeout: bounds how late a stop, an ack or a candidate's deadline is.
const POLL_MS: libc::c_int = 100;

/// Compares two byte strings in time that depends only on their lengths:
/// false on a length mismatch, else every byte is looked at.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// How long candidates get: [`AUTH_TIMEOUT`] and [`MIN_CANDIDATE_AGE`]
/// unless a test says otherwise.
#[derive(Clone, Copy, Debug)]
struct Timing {
    /// A candidate's time to send its keyed hello.
    auth_timeout: Duration,
    /// A candidate this young is never evicted for a newcomer.
    min_age: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            auth_timeout: AUTH_TIMEOUT,
            min_age: MIN_CANDIDATE_AGE,
        }
    }
}

/// What a connection awaiting its hello has sent so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Said {
    /// Nothing yet: what a flood of idle sockets looks like.
    Nothing,
    /// The start of a hello, as the helper writes it.
    HelloPrefix,
    /// Bytes that cannot be the helper's hello.
    Other,
}

impl Said {
    fn of(buf: &[u8]) -> Said {
        let n = buf.len().min(HELLO_PREFIX.len());
        if buf.is_empty() {
            Said::Nothing
        } else if buf[..n] == HELLO_PREFIX[..n] {
            Said::HelloPrefix
        } else {
            Said::Other
        }
    }
}

/// What to do with a newly accepted connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Admit {
    /// There is room: add it.
    Add,
    /// Full: reject the candidate at this index, then add it.
    Evict(usize),
    /// Reject it.
    RejectNew,
}

/// The admission rule for a newcomer that has said `new`, given the
/// candidates' ages and what each has said (oldest first), at most `cap`
/// of them. `silent_ok` is false while flooded and the silent budget is
/// spent: a newcomer that has said nothing is then turned away at once.
///
/// When full, the oldest silent candidate goes first, whatever its age:
/// idle sockets cost a flooder nothing, so they must not be able to hold
/// every slot against a helper that speaks at once. Then the oldest one
/// that said something other than a hello. A candidate that started a
/// hello is evicted only once it is at least `min_age` old.
fn admit(
    table: &[(Duration, Said)],
    cap: usize,
    new: Said,
    min_age: Duration,
    silent_ok: bool,
) -> Admit {
    if new == Said::Nothing && !silent_ok {
        return Admit::RejectNew;
    }
    if table.len() < cap {
        return Admit::Add;
    }
    for want in [Said::Nothing, Said::Other] {
        if let Some(i) = table.iter().position(|(_, s)| *s == want) {
            return Admit::Evict(i);
        }
    }
    match table.first() {
        Some((age, _)) if *age >= min_age => Admit::Evict(0),
        _ => Admit::RejectNew,
    }
}

/// Rejections per second, to tell a flood from a helper that restarted.
#[derive(Debug)]
struct Flood {
    /// Start of the current one-second window.
    window: Instant,
    rejected: u32,
    /// Rejections in the window before, if it was the one just past.
    prev_rejected: u32,
    /// Silent newcomers admitted in this window.
    silent_admitted: u32,
}

impl Flood {
    fn new(now: Instant) -> Flood {
        Flood {
            window: now,
            rejected: 0,
            prev_rejected: 0,
            silent_admitted: 0,
        }
    }

    fn roll(&mut self, now: Instant) {
        let age = now.saturating_duration_since(self.window);
        if age < Duration::from_secs(1) {
            return;
        }
        self.prev_rejected = if age < Duration::from_secs(2) {
            self.rejected
        } else {
            0
        };
        self.rejected = 0;
        self.silent_admitted = 0;
        self.window = now;
    }

    fn note_rejected(&mut self, now: Instant) {
        self.roll(now);
        self.rejected = self.rejected.saturating_add(1);
    }

    fn flooded(&self) -> bool {
        self.rejected.max(self.prev_rejected) >= REJECT_SPIKE
    }

    /// Whether a silent newcomer may take a slot at `now`.
    fn silent_ok(&mut self, now: Instant) -> bool {
        self.roll(now);
        !self.flooded() || self.silent_admitted < FLOOD_SILENT_ADMITS
    }

    fn note_silent_admitted(&mut self) {
        self.silent_admitted = self.silent_admitted.saturating_add(1);
    }
}

/// The running channel. [`GuestChannel::finish`] stops it.
pub struct GuestChannel {
    handle: GuestHandle,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<GuestSummary>>,
}

impl GuestChannel {
    /// Binds `path` (a stale socket there is removed first), makes it 0600
    /// and, with `owner`, chowns it to that uid/gid (the jail's, so the
    /// jailed Firecracker can connect), then starts the reader thread.
    /// `key` is the session key a hello must carry; with none, every
    /// connection is rejected.
    pub fn start(
        ev: &Evidence,
        path: &Path,
        owner: Option<(u32, u32)>,
        key: Option<&str>,
    ) -> io::Result<GuestChannel> {
        Self::start_with(ev, path, owner, key, Timing::default())
    }

    /// [`GuestChannel::start`] with the candidate timing given (tests).
    fn start_with(
        ev: &Evidence,
        path: &Path,
        owner: Option<(u32, u32)>,
        key: Option<&str>,
        timing: Timing,
    ) -> io::Result<GuestChannel> {
        match fs::symlink_metadata(path) {
            Ok(md) if md.file_type().is_socket() => fs::remove_file(path)?,
            Ok(_) => {
                return Err(io::Error::new(
                    ErrorKind::AlreadyExists,
                    format!("{} exists and is not a socket", path.display()),
                ));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let listener = UnixListener::bind(path)?;
        let placed = (|| {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            if let Some((uid, gid)) = owner {
                chown(path, Some(uid), Some(gid))?;
            }
            listener.set_nonblocking(true)
        })();
        if let Err(e) = placed {
            let _ = fs::remove_file(path);
            return Err(e);
        }
        let writer = Writer::open(ev)?;
        let handle = GuestHandle::default();
        let stop = Arc::new(AtomicBool::new(false));
        let reader = Reader {
            handle: handle.clone(),
            writer,
            sum: GuestSummary::default(),
            conn: None,
            candidates: Vec::new(),
            key: key.map(|k| k.as_bytes().to_vec()),
            timing,
            generations: 0,
            flood: Flood::new(Instant::now()),
        };
        let st = Arc::clone(&stop);
        let thread = thread::Builder::new()
            .name("guest-channel".into())
            .spawn(move || reader.run(listener, &st))?;
        Ok(GuestChannel {
            handle,
            stop,
            thread: Some(thread),
        })
    }

    /// A handle for the console hooks.
    pub fn handle(&self) -> GuestHandle {
        self.handle.clone()
    }

    /// Stops the thread (listener and current connection closed) and
    /// returns what it recorded.
    pub fn finish(mut self) -> GuestSummary {
        self.stop_thread().unwrap_or_default()
    }

    fn stop_thread(&mut self) -> Option<GuestSummary> {
        self.stop.store(true, Ordering::SeqCst);
        let t = self.thread.take()?;
        match t.join() {
            Ok(s) => Some(s),
            Err(_) => {
                let mut s = GuestSummary::default();
                s.note("the guest channel stopped unexpectedly".into());
                Some(s)
            }
        }
    }
}

impl Drop for GuestChannel {
    fn drop(&mut self) {
        let _ = self.stop_thread();
    }
}

/// An accepted connection that has not yet sent its keyed hello. It owns
/// its own buffer; nothing about it touches the current connection.
struct Candidate {
    /// Non-blocking.
    stream: UnixStream,
    /// Bytes read so far (no newline yet).
    buf: Vec<u8>,
    accepted: Instant,
    /// `None`: never times out (a test's "forever").
    deadline: Option<Instant>,
}

/// What reading a candidate came to.
enum Auth {
    /// No full line yet; keep waiting until the deadline.
    Pending,
    /// A v1 hello with the right key, and the bytes that came after it.
    Accepted(lines::Hello, Vec<u8>),
    Rejected,
}

/// The current, authenticated connection.
struct Conn {
    stream: UnixStream,
    /// This connection's number in the [`GuestHandle`].
    generation: u64,
    /// Bytes of the line being read.
    buf: Vec<u8>,
    /// The current line passed [`lines::MAX_LINE`]: drop up to its newline.
    discarding: bool,
    bad: u64,
    /// Index in `sum.connections`, if still kept.
    slot: Option<usize>,
    since_ack: u64,
    last_ack: Instant,
    acked: super::writer::Counts,
}

struct Reader {
    handle: GuestHandle,
    writer: Writer,
    sum: GuestSummary,
    conn: Option<Conn>,
    /// Connections awaiting their hello, oldest first.
    candidates: Vec<Candidate>,
    /// The session key a hello must carry; `None` rejects every hello.
    key: Option<Vec<u8>>,
    timing: Timing,
    /// Connections accepted so far (the last generation handed out).
    generations: u64,
    flood: Flood,
}

impl Reader {
    fn run(mut self, listener: UnixListener, stop: &AtomicBool) -> GuestSummary {
        let mut chunk = vec![0u8; 16 * 1024];
        let mut pfds: Vec<libc::pollfd> = Vec::with_capacity(2 + MAX_CANDIDATES);
        while !stop.load(Ordering::SeqCst) {
            let pollfd = |fd| libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            pfds.clear();
            pfds.push(pollfd(listener.as_raw_fd()));
            pfds.push(pollfd(
                self.conn.as_ref().map_or(-1, |c| c.stream.as_raw_fd()),
            ));
            pfds.extend(self.candidates.iter().map(|c| pollfd(c.stream.as_raw_fd())));
            // SAFETY: a valid array of pollfds; a negative fd is ignored.
            let r = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, POLL_MS) };
            if r < 0 {
                if io::Error::last_os_error().kind() != ErrorKind::Interrupted {
                    // Poll itself failing should not spin the CPU.
                    thread::sleep(Duration::from_millis(POLL_MS as u64));
                }
                continue;
            }
            let ready = |p: &libc::pollfd| {
                p.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
            };
            // The current connection first: a candidate that wins replaces
            // it, and its fd in `pfds` would then be stale.
            if ready(&pfds[1]) && self.conn.is_some() {
                self.read_some(&mut chunk);
            }
            let cand_ready: Vec<bool> = pfds[2..].iter().map(ready).collect();
            self.check_candidates(&cand_ready, &mut chunk);
            if ready(&pfds[0]) {
                self.accept_some(&listener, &mut chunk);
            }
            self.maybe_ack(false);
        }
        self.maybe_ack(true);
        self.sum.ended_connected = self.conn.is_some();
        self.close("");
        // Candidates still waiting are closed without a verdict.
        self.candidates.clear();
        drop(listener);
        self.into_summary()
    }

    /// Accepts up to [`MAX_CANDIDATES`] connections this round (so a flood
    /// cannot starve the current connection). Each is read at once: one
    /// whose keyed hello is already there is adopted without needing a
    /// slot, the rest become candidates by the rule in [`admit`].
    fn accept_some(&mut self, listener: &UnixListener, chunk: &mut [u8]) {
        let mut taken = 0;
        while taken < MAX_CANDIDATES {
            match listener.accept() {
                Ok((s, _)) => {
                    taken += 1;
                    if s.set_nonblocking(true).is_err() {
                        self.reject(s);
                        continue;
                    }
                    let now = Instant::now();
                    let mut c = Candidate {
                        stream: s,
                        buf: Vec::new(),
                        accepted: now,
                        // Past what `Instant` can hold: no deadline.
                        deadline: now.checked_add(self.timing.auth_timeout),
                    };
                    match self.authenticate(&mut c, chunk) {
                        Auth::Accepted(h, rest) => {
                            self.adopt(c.stream, h, &rest);
                            continue;
                        }
                        Auth::Rejected => {
                            self.reject(c.stream);
                            continue;
                        }
                        Auth::Pending => {}
                    }
                    let said = Said::of(&c.buf);
                    let silent_ok = self.flood.silent_ok(now);
                    let table: Vec<(Duration, Said)> = self
                        .candidates
                        .iter()
                        .map(|k| (now.saturating_duration_since(k.accepted), Said::of(&k.buf)))
                        .collect();
                    match admit(&table, MAX_CANDIDATES, said, self.timing.min_age, silent_ok) {
                        Admit::Add => {}
                        Admit::Evict(i) => {
                            let old = self.candidates.remove(i);
                            self.reject(old.stream);
                        }
                        Admit::RejectNew => {
                            self.reject(c.stream);
                            continue;
                        }
                    }
                    if said == Said::Nothing {
                        self.flood.note_silent_admitted();
                    }
                    self.candidates.push(c);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                // WouldBlock, or an error on one connection attempt.
                Err(_) => return,
            }
        }
    }

    /// Reads the candidates poll found ready (`ready[i]` for
    /// `candidates[i]`), adopts one that authenticates, and rejects those
    /// that fail or ran out of time.
    fn check_candidates(&mut self, ready: &[bool], chunk: &mut [u8]) {
        let now = Instant::now();
        let all = std::mem::take(&mut self.candidates);
        let mut kept = Vec::with_capacity(all.len());
        for (i, mut c) in all.into_iter().enumerate() {
            let verdict = if ready.get(i).copied().unwrap_or(false) {
                self.authenticate(&mut c, chunk)
            } else {
                Auth::Pending
            };
            match verdict {
                Auth::Accepted(h, rest) => self.adopt(c.stream, h, &rest),
                Auth::Rejected => self.reject(c.stream),
                Auth::Pending if c.deadline.is_some_and(|d| now >= d) => self.reject(c.stream),
                Auth::Pending => kept.push(c),
            }
        }
        self.candidates = kept;
    }

    /// Reads what `c` has sent without blocking and judges its first line.
    fn authenticate(&self, c: &mut Candidate, chunk: &mut [u8]) -> Auth {
        loop {
            let n = match c.stream.read(chunk) {
                Ok(0) => return Auth::Rejected,
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Auth::Pending,
                Err(_) => return Auth::Rejected,
            };
            let data = &chunk[..n];
            if let Some(pos) = data.iter().position(|&b| b == b'\n') {
                if c.buf.len() + pos > lines::MAX_LINE {
                    return Auth::Rejected;
                }
                c.buf.extend_from_slice(&data[..pos]);
                return match self.check_hello(&c.buf) {
                    Some(h) => Auth::Accepted(h, data[pos + 1..].to_vec()),
                    None => Auth::Rejected,
                };
            }
            if c.buf.len() + data.len() > lines::MAX_LINE {
                return Auth::Rejected;
            }
            c.buf.extend_from_slice(data);
        }
    }

    /// `line` as a v1 hello carrying the session key, else `None`.
    fn check_hello(&self, line: &[u8]) -> Option<lines::Hello> {
        let expected = self.key.as_deref()?;
        let parsed = std::str::from_utf8(line)
            .ok()
            .and_then(|s| lines::parse_line(s).ok())?;
        let Parsed::Hello(h) = parsed else {
            return None;
        };
        let sent = h.key.as_ref()?;
        (h.v == PROTOCOL_VERSION && ct_eq(sent.as_bytes(), expected)).then_some(h)
    }

    /// Closes a connection that did not authenticate and records it. The
    /// current connection is not touched.
    fn reject(&mut self, s: UnixStream) {
        let _ = s.shutdown(std::net::Shutdown::Both);
        drop(s);
        self.flood.note_rejected(Instant::now());
        self.sum.rejected += 1;
        if self.sum.tamper.len() < MAX_TAMPER {
            self.sum.tamper.push(format!(
                "unauthenticated connection at {}",
                rfc3339_utc(now_secs())
            ));
        }
    }

    /// Makes the authenticated `s` the current connection, closing the old
    /// one, answers its hello `h`, then takes the lines in `rest` that
    /// came after the hello. If `s` cannot be set up, it is rejected and
    /// the old connection kept.
    fn adopt(&mut self, s: UnixStream, h: lines::Hello, rest: &[u8]) {
        let prepared = s
            .set_nonblocking(false)
            .and_then(|()| s.set_write_timeout(Some(WRITE_TIMEOUT)))
            .and_then(|()| s.set_read_timeout(Some(Duration::from_millis(POLL_MS as u64))))
            .and_then(|()| s.try_clone());
        let Ok(writer_half) = prepared else {
            return self.reject(s);
        };
        self.close("");
        let now = now_secs();
        let after_checkpoint = std::mem::take(&mut self.handle.state().checkpoint_since);
        if !self.sum.connections.is_empty() || self.sum.reconnects > 0 {
            self.sum.reconnects += 1;
            if after_checkpoint {
                self.sum.reconnects_after_checkpoint += 1;
            }
        }
        let slot = if self.sum.connections.len() < MAX_CONNECTIONS {
            self.sum.connections.push(Connection {
                connected: now,
                disconnected: None,
                version: Some(h.v),
            });
            Some(self.sum.connections.len() - 1)
        } else {
            None
        };
        self.generations += 1;
        let generation = self.generations;
        self.handle.install(generation, Some(writer_half));
        self.conn = Some(Conn {
            stream: s,
            generation,
            buf: Vec::new(),
            discarding: false,
            bad: 0,
            slot,
            since_ack: 0,
            last_ack: Instant::now(),
            acked: Default::default(),
        });
        self.hello(h);
        if self.conn.is_some() && !rest.is_empty() {
            self.feed(rest);
        }
    }

    /// Closes the current connection, if any, noting `why` unless empty.
    fn close(&mut self, why: &str) {
        let Some(c) = self.conn.take() else {
            return;
        };
        let _ = c.stream.shutdown(std::net::Shutdown::Both);
        self.handle.install(0, None);
        let now = now_secs();
        self.sum.last_close = Some(now);
        if let Some(conn) = c.slot.and_then(|i| self.sum.connections.get_mut(i)) {
            conn.disconnected = Some(now);
        }
        if !why.is_empty() {
            self.sum.note(why.to_string());
        }
    }

    fn read_some(&mut self, chunk: &mut [u8]) {
        let Some(c) = self.conn.as_mut() else {
            return;
        };
        let n = match c.stream.read(chunk) {
            Ok(0) => return self.close(""),
            Ok(n) => n,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) =>
            {
                return;
            }
            Err(_) => return self.close(""),
        };
        self.feed(&chunk[..n]);
    }

    /// Splits `data` from the current connection into lines.
    fn feed(&mut self, mut data: &[u8]) {
        while let Some(pos) = data.iter().position(|&b| b == b'\n') {
            let Some(c) = self.conn.as_mut() else {
                return;
            };
            if c.discarding {
                // The over-long line was counted when it passed the limit.
                c.discarding = false;
            } else if c.buf.len() + pos > lines::MAX_LINE {
                c.buf.clear();
                self.bad_line();
            } else {
                c.buf.extend_from_slice(&data[..pos]);
                let line = std::mem::take(&mut c.buf);
                self.line(&line);
            }
            data = &data[pos + 1..];
        }
        let Some(c) = self.conn.as_mut() else {
            return;
        };
        if !c.discarding {
            if c.buf.len() + data.len() > lines::MAX_LINE {
                c.buf = Vec::new();
                c.discarding = true;
                self.bad_line();
            } else {
                c.buf.extend_from_slice(data);
            }
        }
    }

    /// Counts a bad line; too many close the connection.
    fn bad_line(&mut self) {
        self.writer.note_bad_line();
        let Some(c) = self.conn.as_mut() else {
            return;
        };
        c.bad += 1;
        if c.bad >= MAX_BAD_LINES {
            self.sum.bad_line_closes += 1;
            self.close(&format!(
                "a guest connection sent {MAX_BAD_LINES} bad lines; it was closed"
            ));
        }
    }

    fn line(&mut self, bytes: &[u8]) {
        let parsed = std::str::from_utf8(bytes)
            .ok()
            .and_then(|s| lines::parse_line(s).ok());
        let Some(parsed) = parsed else {
            return self.bad_line();
        };
        if self.conn.is_none() {
            return;
        }
        let now = now_secs();
        match parsed {
            Parsed::Hb(hb) => {
                self.sum.last_heartbeat = Some(Heartbeat {
                    at: now,
                    uptime_s: hb.uptime_s,
                    queued: hb.queued,
                });
            }
            Parsed::Ctl(c) => self.ctl(c),
            // A second hello on one connection means nothing.
            Parsed::Hello(_) => {}
            rec => {
                let out = self.writer.write(now, rec);
                if out != Outcome::NotStream {
                    self.handle.state().seen = self.writer.last_n();
                }
                if out == Outcome::Written
                    && let Some(c) = self.conn.as_mut()
                {
                    c.since_ack += 1;
                }
                if self
                    .conn
                    .as_ref()
                    .is_some_and(|c| c.since_ack >= ACK_EVERY_LINES)
                {
                    self.maybe_ack(true);
                }
            }
        }
    }

    /// Records the authenticated v1 hello `h` and answers it.
    fn hello(&mut self, h: lines::Hello) {
        let Some(c) = self.conn.as_mut() else {
            return;
        };
        self.sum.helper = Some(h.helper.into_string());
        let boot = h.boot.into_string();
        if self.sum.boots.len() < MAX_BOOTS && !self.sum.boots.contains(&boot) {
            self.sum.boots.push(boot.clone());
        }
        self.sum.boot = Some(boot.clone());
        let seen = self.writer.last_n();
        let reply = serde_json::json!({ "c": "hello", "seen": seen }).to_string();
        let generation = c.generation;
        {
            let mut st = self.handle.state();
            st.seen = seen;
            if st.generation == generation {
                st.boot = Some(boot);
            }
        }
        // Written first, marked after: nothing else goes out before it.
        let sent = self.handle.send_on(generation, &reply);
        if sent {
            let mut st = self.handle.state();
            if st.generation == generation {
                st.hello_sent = true;
            }
        }
        if sent {
            // A `shutdown` ack this boot's helper missed (a checkpoint
            // reset the channel), now that it is back and authenticated.
            self.handle.send_pending_ack();
            if let Some(c) = self.conn.as_mut() {
                c.acked = seen;
                c.last_ack = Instant::now();
            }
        } else {
            self.close("");
        }
    }

    fn ctl(&mut self, c: lines::Ctl) {
        let stream = c
            .stream
            .as_ref()
            .and_then(|s| Stream::from_name(s.as_str()))
            .map_or("unknown", Stream::name)
            .to_string();
        let ctl = &mut self.sum.ctl;
        match c.event.as_str() {
            "shutdown" => {
                ctl.shutdown += 1;
                // A new request: an ack held for an earlier one must not
                // answer it before the host has.
                let mut st = self.handle.state();
                st.pending_ack = None;
                st.push_event("shutdown");
            }
            "synced" => {
                ctl.synced += 1;
                self.handle.state().push_event("synced");
            }
            "gap" => {
                let e = ctl.gap.entry(stream).or_default();
                *e = e.saturating_add(c.count.unwrap_or(0));
            }
            // The audit thread's carry the kernel's lost-record count; the
            // others (fanotify, connector) are one report each.
            "overflow" if stream == "sys" => {
                ctl.audit_lost = ctl.audit_lost.saturating_add(c.count.unwrap_or(0));
            }
            "overflow" => *ctl.overflow.entry(stream).or_default() += 1,
            "incomplete" => {
                let e = ctl.incomplete.entry(stream).or_default();
                *e = e.saturating_add(c.count.unwrap_or(0));
            }
            "unavailable" => {
                if !ctl.unavailable.contains(&stream) {
                    ctl.unavailable.push(stream);
                }
            }
            // The x86_64 helper's: its 32-bit compat rule pair was refused.
            "compat_unavailable" => ctl.compat_unavailable = true,
            // `degraded:<mount>` (the helper has no field for the mount).
            e if e == "degraded" || e.starts_with("degraded:") => {
                let what = e.strip_prefix("degraded:").unwrap_or(&stream);
                let mut end = what.len().min(MAX_DEGRADED_LEN);
                while !what.is_char_boundary(end) {
                    end -= 1;
                }
                let what = what[..end].to_string();
                if ctl.degraded.len() < MAX_DEGRADED && !ctl.degraded.contains(&what) {
                    ctl.degraded.push(what);
                }
            }
            e if e.starts_with("audit_") && self.sum.audit_ctl(e, c.count, now_secs()) => {}
            other => {
                let ctl = &mut self.sum.ctl;
                if ctl.unknown.len() < MAX_UNKNOWN_CTL && !ctl.unknown.iter().any(|u| u == other) {
                    ctl.unknown.push(other.to_string());
                }
            }
        }
    }

    /// Sends an ack if lines were taken since the last one and it is due
    /// (or `now` is set).
    fn maybe_ack(&mut self, now: bool) {
        let Some(c) = self.conn.as_mut() else {
            return;
        };
        let seen = self.writer.last_n();
        if seen == c.acked || !(now || c.last_ack.elapsed() >= ACK_EVERY) {
            return;
        }
        let line = serde_json::json!({ "c": "ack", "seen": seen }).to_string();
        let sent = self.handle.send_on(c.generation, &line);
        if sent {
            c.acked = seen;
            c.since_ack = 0;
            c.last_ack = Instant::now();
        } else {
            self.close("");
        }
    }

    fn into_summary(mut self) -> GuestSummary {
        // The newest lines past a full head go in after it now, so the
        // counts below include them.
        self.writer.flush_tails();
        let w = &self.writer;
        let mut s = self.sum;
        s.counts = w.counts();
        s.seen = w.last_n();
        s.duplicates = w.duplicates();
        s.gaps = w.gaps().to_vec();
        s.gaps_dropped = w.gaps_dropped();
        s.capped = w.capped().to_vec();
        s.capped_lines = w.capped_lines();
        s.bad_lines = w.bad_lines();
        s.failed_lines = w.failed_lines();
        s.write_error = w.error().map(String::from);
        s.ksym_done = w.ksym_done();
        s.caps = w.caps();
        // The embedded map is pinned and unit-tested; failing to parse it
        // only skips the comparison.
        match symbols::embedded() {
            Ok(map) => s.judge_kallsyms(w.ksym_text(), &map),
            Err(e) => s.note(format!("guest kallsyms not compared: {e}")),
        }
        s.finished = Some(now_secs());
        if let Some(e) = &s.write_error {
            s.note(format!("guest-reported evidence is incomplete: {e}"));
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::runner::evidence::{Evidence, EvidenceSpec};
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::time::Duration;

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
        // Short: a socket path has a length limit.
        let base = std::env::temp_dir().join(format!("fg-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let ev = Evidence::create(&EvidenceSpec {
            dir: base.clone(),
            name: "s".into(),
            owner: None,
        })
        .unwrap();
        Tmp { base, ev: Some(ev) }
    }

    /// The session key the tests' host expects.
    const KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const OTHER_KEY: &str = "f123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn hello_line(key: Option<&str>) -> String {
        let mut h = serde_json::json!({
            "s": "hello", "v": 1, "helper": "0.1.0", "boot": "2026-11-23T10:00:00Z"
        });
        if let Some(k) = key {
            h["key"] = k.into();
        }
        h.to_string()
    }

    fn sock(t: &Tmp) -> PathBuf {
        t.base.join("v.sock_5100")
    }

    struct Guest {
        r: BufReader<UnixStream>,
        w: UnixStream,
    }

    impl Guest {
        fn connect(path: &std::path::Path) -> Guest {
            let s = UnixStream::connect(path).unwrap();
            // macOS refuses (EINVAL) a timeout on a socket the listener has
            // already shut down (a turned-away newcomer); such a socket
            // reads EOF at once anyway.
            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
            Guest {
                w: s.try_clone().unwrap(),
                r: BufReader::new(s),
            }
        }
        fn say(&mut self, line: &str) {
            self.w.write_all(line.as_bytes()).unwrap();
            self.w.write_all(b"\n").unwrap();
        }
        fn read_json(&mut self) -> serde_json::Value {
            let mut l = String::new();
            self.r.read_line(&mut l).expect("guest read");
            serde_json::from_str(&l).unwrap_or_else(|e| panic!("bad line {l:?}: {e}"))
        }
        /// Sends the hello with the right key and returns the host's reply.
        fn hello(&mut self) -> serde_json::Value {
            self.say(&hello_line(Some(KEY)));
            self.read_json()
        }
        /// True only when the host closed this connection with no line
        /// sent: a 0-byte read or a reset. A read timeout is false, so a
        /// host that never closes a rejected candidate fails the test.
        fn eof(&mut self) -> bool {
            let mut rest = String::new();
            match self.r.read_line(&mut rest) {
                Ok(0) => true,
                Err(e) => e.kind() == ErrorKind::ConnectionReset && rest.is_empty(),
                Ok(_) => false,
            }
        }
        fn proc(&mut self, n: u64) {
            self.say(&proc_line(n));
        }
        /// Sends a line the host may already have refused: if it closed the
        /// connection first, the write fails (EPIPE or a reset), which is
        /// fine. Tests check the host never recorded the line.
        fn proc_after_rejection(&mut self, n: u64) {
            let _ = self.w.write_all(format!("{}\n", proc_line(n)).as_bytes());
        }
    }

    fn proc_line(n: u64) -> String {
        format!(
            r#"{{"s":"proc","guest_t":"T","n":{n},"event":"start","pid":{n},"ppid":1,"uid":0,"gid":0,"exe":"/x","cmd":[],"cwd":"/","sample":true}}"#
        )
    }

    /// Waits until the host has written `want` process lines.
    fn wait_proc(ch: &GuestChannel, want: u64) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while ch.handle().seen().proc < want {
            assert!(
                std::time::Instant::now() < deadline,
                "host never wrote line {want}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn accepts_hello_then_lines_over_a_unix_socket() {
        let t = tmp("hello");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY)).unwrap();
        let mut g = Guest::connect(&sock(&t));
        let reply = g.hello();
        assert_eq!(reply["c"], "hello");
        for s in ["proc", "file", "sys", "ksym"] {
            assert_eq!(reply["seen"][s], 0, "{reply}");
        }
        g.proc(1);
        g.proc(2);
        wait_proc(&ch, 2);
        let sum = ch.finish();
        assert_eq!(sum.counts.proc, 2);
        assert_eq!(sum.helper.as_deref(), Some("0.1.0"));
        assert_eq!(sum.connections.len(), 1);
        let body = fs::read_to_string(t.ev.as_ref().unwrap().dir().join(PROCESSES_FILE)).unwrap();
        assert_eq!(body.lines().count(), 2);
    }

    /// The pinned kernel's kallsyms text, as its guest dumps it.
    fn embedded_dump() -> &'static str {
        symbols::EMBEDDED.split_once("# kallsyms\n").unwrap().1
    }

    /// `dump` in 32 KiB chunks cut at line ends, as the helper sends it.
    fn ksym_chunks(dump: &str) -> Vec<&str> {
        let mut out = Vec::new();
        let mut rest = dump;
        while !rest.is_empty() {
            let cut = match rest.len() {
                l if l <= 32 * 1024 => l,
                _ => rest[..32 * 1024].rfind('\n').unwrap() + 1,
            };
            let (chunk, tail) = rest.split_at(cut);
            out.push(chunk);
            rest = tail;
        }
        out
    }

    /// Sends `chunks` as `ksym` lines numbered from 1, except the numbers
    /// in `skip` (their chunks are not sent), then the `done` line when
    /// `done`; waits until the host took the last; returns the summary.
    fn send_ksyms(tag: &str, chunks: &[&str], skip: &[u64], done: bool) -> GuestSummary {
        let t = tmp(tag);
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY)).unwrap();
        let mut g = Guest::connect(&sock(&t));
        g.hello();
        let mut n = 0;
        for chunk in chunks {
            n += 1;
            if skip.contains(&n) {
                continue;
            }
            let line = serde_json::json!({"s": "ksym", "guest_t": "T", "n": n, "text": chunk, "done": false});
            g.say(&line.to_string());
        }
        if done {
            n += 1;
            g.say(&format!(
                r#"{{"s":"ksym","guest_t":"T","n":{n},"done":true}}"#
            ));
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while ch.handle().seen().ksym < n {
            assert!(
                std::time::Instant::now() < deadline,
                "host never took ksym {n}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let sum = ch.finish();
        if skip.is_empty() {
            let file = t.ev.as_ref().unwrap().dir().join(KALLSYMS_FILE);
            assert_eq!(fs::read_to_string(file).unwrap(), chunks.concat());
        }
        sum
    }

    #[test]
    fn kallsyms_are_compared_with_the_embedded_map_at_finish() {
        if crate::sandbox::runner::evidence::memory::symbols::embedded_is_placeholder() {
            eprintln!("skipped: this host's kernel map is a placeholder");
            return;
        }
        let dump = embedded_dump();
        let sum = send_ksyms("ksym", &ksym_chunks(dump), &[], true);
        let k = sum.kallsyms.clone().unwrap();
        assert_eq!(k.status, KallsymsStatus::Match, "{k:?}");
        assert_eq!(k.symbols, dump.lines().count() as u64);
        assert!(!sum.notes().iter().any(|n| n.contains("kallsyms")));
    }

    #[test]
    fn kallsyms_without_done_or_with_a_hole_are_incomplete() {
        if crate::sandbox::runner::evidence::memory::symbols::embedded_is_placeholder() {
            eprintln!("skipped: this host's kernel map is a placeholder");
            return;
        }
        let chunks = ksym_chunks(embedded_dump());
        assert!(chunks.len() > 3);
        // Every chunk, but no end marker.
        let sum = send_ksyms("ksym-nd", &chunks, &[], false);
        let k = sum.kallsyms.clone().unwrap();
        assert_eq!(k.status, KallsymsStatus::Incomplete, "{k:?}");
        assert_eq!(k.mismatched, 0);
        // Line 2 never arrives; the end marker does. The hole is a gap,
        // so the missing symbols do not read as a whole `mismatch`.
        let sum = send_ksyms("ksym-gap", &chunks, &[2], true);
        let k = sum.kallsyms.clone().unwrap();
        assert_eq!(k.status, KallsymsStatus::Incomplete, "{k:?}");
        assert!(k.mismatched > 0);
        assert!(sum.ksym_done);
    }

    #[test]
    fn correct_key_replaces_connection() {
        let t = tmp("replace");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY)).unwrap();
        let mut a = Guest::connect(&sock(&t));
        a.hello();
        a.proc(1);
        wait_proc(&ch, 1);
        let mut b = Guest::connect(&sock(&t));
        b.hello();
        // The first connection is closed by the host.
        let mut rest = String::new();
        let n = a.r.read_line(&mut rest).unwrap_or(0);
        assert_eq!(n, 0, "old connection still open: {rest:?}");
        b.proc(2);
        wait_proc(&ch, 2);
        let sum = ch.finish();
        assert_eq!(sum.counts.proc, 2);
        assert_eq!(sum.reconnects, 1);
        assert_eq!(sum.connections.len(), 2);
        assert!(sum.connections[0].disconnected.is_some());
    }

    #[test]
    fn host_hello_reports_seen_after_reconnect() {
        let t = tmp("seen");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY)).unwrap();
        let mut a = Guest::connect(&sock(&t));
        a.hello();
        for n in 1..=3 {
            a.proc(n);
        }
        wait_proc(&ch, 3);
        drop(a);
        let mut b = Guest::connect(&sock(&t));
        let reply = b.hello();
        assert_eq!(reply["seen"]["proc"], 3, "{reply}");
        assert_eq!(reply["seen"]["file"], 0, "{reply}");
        let sum = ch.finish();
        assert_eq!(sum.counts.proc, 3);
    }

    #[test]
    fn first_line_must_be_hello_and_bad_lines_are_counted() {
        let t = tmp("bad");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY)).unwrap();
        let mut a = Guest::connect(&sock(&t));
        a.proc(1);
        assert!(a.eof());
        let mut b = Guest::connect(&sock(&t));
        b.hello();
        b.say("garbage");
        b.say(&format!(
            "{{\"s\":\"hb\",\"pad\":\"{}\"}}",
            "x".repeat(MAX_LINE + 10)
        ));
        b.say(r#"{"s":"ctl","event":"overflow","stream":"proc","at":"T"}"#);
        b.say(r#"{"s":"ctl","event":"gap","stream":"file","count":7,"at":"T"}"#);
        b.say(r#"{"s":"ctl","event":"brand-new","at":"T"}"#);
        // The audit thread's lines: a lost-record count, events dropped
        // half-assembled, and a tamper sign; an unknown audit event and a
        // non-numeric value stay unknown.
        b.say(r#"{"s":"ctl","event":"overflow","stream":"sys","count":40,"at":"T"}"#);
        b.say(r#"{"s":"ctl","event":"incomplete","stream":"sys","count":3,"at":"T"}"#);
        b.say(r#"{"s":"ctl","event":"audit_taken","stream":"sys","at":"T"}"#);
        b.say(r#"{"s":"ctl","event":"audit_tampered:enabled=x","stream":"sys","at":"T"}"#);
        b.say(r#"{"s":"ctl","event":"compat_unavailable","stream":"sys","at":"T"}"#);
        b.say(r#"{"s":"hb","uptime_s":9,"queued":1}"#);
        b.proc(1);
        wait_proc(&ch, 1);
        let sum = ch.finish();
        assert_eq!(sum.bad_lines, 2);
        assert_eq!(sum.ctl.overflow.get("proc"), Some(&1));
        assert_eq!(sum.ctl.gap.get("file"), Some(&7));
        assert_eq!(sum.ctl.unknown, ["brand-new", "audit_tampered:enabled=x"]);
        assert!(sum.ctl.compat_unavailable);
        assert_eq!(sum.ctl.audit_lost, 40);
        assert_eq!(
            sum.ctl.overflow.get("sys"),
            None,
            "kept apart from fanotify's"
        );
        assert_eq!(sum.to_json()["overflow"], 1, "the proc line only");
        assert_eq!(sum.ctl.incomplete.get("sys"), Some(&3));
        assert_eq!(sum.tamper.len(), 1, "{:?}", sum.tamper);
        assert_eq!(sum.audit_tamper.len(), 1, "{:?}", sum.audit_tamper);
        assert!(
            sum.audit_tamper[0].starts_with("audit_taken at "),
            "{:?}",
            sum.audit_tamper
        );
        assert_eq!(sum.to_json()["dropped"]["syscalls"], 43);
        assert_eq!(sum.last_heartbeat.map(|h| h.uptime_s), Some(9));
        // A first line that is not a hello is an unauthenticated connection.
        assert_eq!(sum.rejected, 1);
    }

    #[test]
    fn acks_taken_lines_and_sync_waits_for_the_hello() {
        let t = tmp("ack");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY)).unwrap();
        let h = ch.handle();
        assert!(!h.request_sync(), "no connection yet");
        let mut g = Guest::connect(&sock(&t));
        // Connected, but the host has not answered a hello yet.
        std::thread::sleep(Duration::from_millis(250));
        assert!(!h.request_sync());
        g.hello();
        g.proc(1);
        g.proc(2);
        let ack = g.read_json();
        assert_eq!(ack["c"], "ack", "{ack}");
        assert_eq!(ack["seen"]["proc"], 2, "{ack}");
        assert!(h.request_sync());
        assert_eq!(g.read_json(), serde_json::json!({"c": "sync"}));
        assert!(h.ack_shutdown());
        assert_eq!(
            g.read_json(),
            serde_json::json!({"c": "ack", "what": "shutdown"})
        );
        g.say(r#"{"s":"ctl","event":"shutdown","at":"T"}"#);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let mut events = Vec::new();
        while events.is_empty() && std::time::Instant::now() < deadline {
            events = h.take_events();
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(events, ["shutdown"]);
        assert_eq!(ch.finish().ctl.shutdown, 1);
    }

    #[test]
    fn acks_after_256_lines_without_waiting_for_the_timer() {
        let t = tmp("ack256");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY)).unwrap();
        let mut g = Guest::connect(&sock(&t));
        g.hello();
        let sent_at = std::time::Instant::now();
        for n in 1..=ACK_EVERY_LINES {
            g.proc(n);
        }
        let ack = g.read_json();
        assert!(
            sent_at.elapsed() < ACK_EVERY,
            "ack came from the timer, not the line count"
        );
        assert_eq!(ack["c"], "ack", "{ack}");
        assert_eq!(ack["seen"]["proc"], ACK_EVERY_LINES, "{ack}");
        assert_eq!(ch.finish().counts.proc, ACK_EVERY_LINES);
    }

    #[test]
    fn start_refuses_a_non_socket_at_the_path() {
        let t = tmp("notsock");
        fs::write(sock(&t), b"keep").unwrap();
        let e = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY))
            .err()
            .expect("a regular file must not be replaced");
        assert_eq!(e.kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read(sock(&t)).unwrap(), b"keep");
        // A stale socket, though, is replaced.
        fs::remove_file(sock(&t)).unwrap();
        drop(std::os::unix::net::UnixListener::bind(sock(&t)).unwrap());
        GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY))
            .unwrap()
            .finish();
    }

    #[test]
    fn finish_without_a_guest_leaves_no_files() {
        let t = tmp("none");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY)).unwrap();
        let sum = ch.finish();
        assert!(sum.connections.is_empty());
        let names: Vec<_> = fs::read_dir(t.ev.as_ref().unwrap().dir())
            .unwrap()
            .flatten()
            .map(|e| e.file_name())
            .filter(|n| n != ".lock")
            .collect();
        assert!(names.is_empty(), "{names:?}");
    }

    #[test]
    fn unauthenticated_hello_is_rejected_and_old_connection_kept() {
        let t = tmp("unauth");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY)).unwrap();
        let mut a = Guest::connect(&sock(&t));
        a.hello();
        a.proc(1);
        wait_proc(&ch, 1);
        let mut b = Guest::connect(&sock(&t));
        b.say(&hello_line(Some(OTHER_KEY)));
        // A forged line behind the hello is never written. The host may
        // close first, so the send itself may fail.
        b.proc_after_rejection(2);
        assert!(b.eof(), "a wrong key must be closed without a reply");
        // The first connection keeps working, numbering included.
        a.proc(2);
        wait_proc(&ch, 2);
        assert!(ch.handle().connected());
        let sum = ch.finish();
        assert_eq!(sum.counts.proc, 2);
        assert_eq!(sum.rejected, 1);
        assert_eq!(sum.reconnects, 0);
        assert_eq!(sum.connections.len(), 1);
        assert_eq!(sum.tamper.len(), 1);
        assert!(
            sum.tamper[0].starts_with("unauthenticated connection at "),
            "{:?}",
            sum.tamper
        );
        let j = sum.to_json();
        assert_eq!(j["rejected"], 1);
        let text = j.to_string();
        assert!(!text.contains(KEY) && !text.contains(OTHER_KEY), "{text}");
        let body = fs::read_to_string(t.ev.as_ref().unwrap().dir().join(PROCESSES_FILE)).unwrap();
        assert_eq!(body.lines().count(), 2);
    }

    #[test]
    fn missing_key_is_rejected() {
        let t = tmp("nokey");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY)).unwrap();
        let mut a = Guest::connect(&sock(&t));
        a.say(&hello_line(None));
        assert!(a.eof());
        // A key with the right length but different case is not the key.
        let mut b = Guest::connect(&sock(&t));
        b.say(&hello_line(Some(&KEY.to_uppercase())));
        assert!(b.eof());
        let sum = ch.finish();
        assert_eq!(sum.rejected, 2);
        assert!(sum.connections.is_empty());
        assert!(
            sum.notes()
                .iter()
                .any(|n| n == "2 connection(s) to the guest channel did not authenticate"),
            "{:?}",
            sum.notes()
        );
    }

    #[test]
    fn no_expected_key_rejects_every_hello() {
        let t = tmp("failclosed");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, None).unwrap();
        let mut a = Guest::connect(&sock(&t));
        a.say(&hello_line(Some(KEY)));
        assert!(a.eof());
        let mut b = Guest::connect(&sock(&t));
        b.say(&hello_line(None));
        assert!(b.eof());
        assert_eq!(ch.finish().rejected, 2);
    }

    #[test]
    fn silent_candidate_times_out_and_old_connection_kept() {
        let t = tmp("silent");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY)).unwrap();
        let mut a = Guest::connect(&sock(&t));
        a.hello();
        let mut b = Guest::connect(&sock(&t));
        // Half a hello, never finished: dropped after the deadline.
        b.w.write_all(br#"{"s":"hello""#).unwrap();
        let started = std::time::Instant::now();
        assert!(b.eof());
        assert!(started.elapsed() < Duration::from_secs(4));
        // Lines on the old connection flowed while the candidate waited.
        a.proc(1);
        wait_proc(&ch, 1);
        let sum = ch.finish();
        assert_eq!(sum.rejected, 1);
        assert_eq!(sum.connections.len(), 1);
    }

    #[test]
    fn lines_pipelined_behind_the_hello_are_kept() {
        let t = tmp("pipe");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY)).unwrap();
        let mut g = Guest::connect(&sock(&t));
        g.say(&hello_line(Some(KEY)));
        g.proc(1);
        assert_eq!(g.read_json()["c"], "hello");
        wait_proc(&ch, 1);
        assert_eq!(ch.finish().counts.proc, 1);
    }

    #[test]
    fn constant_time_eq_compares_whole_slices() {
        assert!(ct_eq(b"", b""));
        assert!(ct_eq(KEY.as_bytes(), KEY.as_bytes()));
        assert!(!ct_eq(KEY.as_bytes(), OTHER_KEY.as_bytes()));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"abc", b"abcd"));
        assert!(!ct_eq(b"abc", b""));
    }

    #[test]
    fn admit_rule() {
        use Said::{HelloPrefix as P, Nothing as N, Other as O};
        let min = MIN_CANDIDATE_AGE;
        let tick = Duration::from_nanos(1);
        let young = min - tick;
        let full = |s: Said, age: Duration| vec![(age, s); 8];
        // Room: anyone gets in, unless silent while flooded.
        assert_eq!(admit(&[], 8, N, min, true), Admit::Add);
        assert_eq!(
            admit(&[(Duration::ZERO, P); 7], 8, N, min, true),
            Admit::Add
        );
        assert_eq!(admit(&[], 8, N, min, false), Admit::RejectNew);
        assert_eq!(admit(&[], 8, P, min, false), Admit::Add);
        assert_eq!(admit(&[], 8, O, min, false), Admit::Add);
        // Full of young hello starts: they are protected.
        assert_eq!(admit(&full(P, young), 8, P, min, true), Admit::RejectNew);
        assert_eq!(admit(&full(P, min), 8, N, min, true), Admit::Evict(0));
        assert_eq!(admit(&full(P, min * 10), 8, P, min, true), Admit::Evict(0));
        // Silent candidates go first, however young, the oldest of them.
        let mut t = full(P, young);
        t[3] = (Duration::ZERO, N);
        t[5] = (Duration::ZERO, N);
        assert_eq!(admit(&t, 8, P, min, true), Admit::Evict(3));
        assert_eq!(
            admit(&full(N, Duration::ZERO), 8, N, min, true),
            Admit::Evict(0)
        );
        // Then those that said something that is not a hello.
        let mut t = full(P, young);
        t[6] = (Duration::ZERO, O);
        assert_eq!(admit(&t, 8, P, min, true), Admit::Evict(6));
        t[2] = (Duration::ZERO, N);
        assert_eq!(admit(&t, 8, P, min, true), Admit::Evict(2));
        assert_eq!(admit(&[], 0, P, min, true), Admit::RejectNew);
    }

    #[test]
    fn hello_prefix_is_recognised() {
        assert_eq!(Said::of(b""), Said::Nothing);
        assert_eq!(Said::of(b"{"), Said::HelloPrefix);
        assert_eq!(Said::of(br#"{"s":"hel"#), Said::HelloPrefix);
        // As the helper serializes it (the tag first; `hello_line` here
        // sorts keys, so it is not used).
        assert_eq!(
            Said::of(br#"{"s":"hello","v":1,"helper":"0.1.0","boot":"B","key":"k"}"#),
            Said::HelloPrefix
        );
        assert_eq!(Said::of(b"GET / HTTP/1.1"), Said::Other);
        assert_eq!(Said::of(br#"{"s":"proc""#), Said::Other);
    }

    #[test]
    fn flood_limits_silent_newcomers_after_a_spike() {
        let t0 = Instant::now();
        let mut f = Flood::new(t0);
        assert!(!f.flooded());
        // A helper that cannot authenticate retries a few times a second.
        for _ in 0..4 {
            f.note_rejected(t0);
        }
        assert!(!f.flooded());
        assert!(f.silent_ok(t0));
        for _ in 0..REJECT_SPIKE {
            f.note_rejected(t0);
        }
        assert!(f.flooded());
        for _ in 0..FLOOD_SILENT_ADMITS {
            assert!(f.silent_ok(t0));
            f.note_silent_admitted();
        }
        assert!(!f.silent_ok(t0), "silent budget spent");
        // The next second still counts as flooded, with a fresh budget.
        let t1 = t0 + Duration::from_millis(1500);
        assert!(f.silent_ok(t1));
        assert!(f.flooded());
        // A quiet second after that ends it.
        let t2 = t1 + Duration::from_millis(1100);
        assert!(f.silent_ok(t2));
        assert!(!f.flooded());
    }

    /// Candidates that never time out, with the given minimum age.
    fn flood_channel(t: &Tmp, min_age: Duration) -> GuestChannel {
        let timing = Timing {
            auth_timeout: Duration::MAX,
            min_age,
        };
        GuestChannel::start_with(t.ev.as_ref().unwrap(), &sock(t), None, Some(KEY), timing).unwrap()
    }

    /// Lets the host accept and read what was sent so far.
    fn settle() {
        std::thread::sleep(Duration::from_millis(300));
    }

    #[test]
    fn candidate_flood_turns_silent_newcomers_away_while_hellos_are_young() {
        let t = tmp("floody");
        let ch = flood_channel(&t, Duration::MAX);
        let mut a = Guest::connect(&sock(&t));
        a.hello();
        // Each has started a hello and never finishes it.
        let _started: Vec<Guest> = (0..MAX_CANDIDATES)
            .map(|_| {
                let mut g = Guest::connect(&sock(&t));
                g.w.write_all(br#"{"s":"hello","v":1"#).unwrap();
                g
            })
            .collect();
        settle();
        // A newcomer that says nothing cannot push them out.
        for _ in 0..3 {
            let mut late = Guest::connect(&sock(&t));
            assert!(late.eof(), "a newcomer got in");
        }
        a.proc(1);
        wait_proc(&ch, 1);
        let sum = ch.finish();
        // The waiting candidates are closed without a verdict at the end.
        assert_eq!(sum.rejected, 3);
        assert_eq!(sum.tamper.len(), 3);
        assert_eq!(sum.connections.len(), 1);
    }

    /// Idle connections cost a guest process nothing, so they never hold
    /// the table against the helper, however young they are.
    #[test]
    fn silent_candidates_give_way_to_the_helper_whatever_their_age() {
        let t = tmp("floods");
        let ch = flood_channel(&t, Duration::MAX);
        let mut a = Guest::connect(&sock(&t));
        a.hello();
        let mut silent: Vec<Guest> = (0..MAX_CANDIDATES)
            .map(|_| Guest::connect(&sock(&t)))
            .collect();
        settle();
        let mut b = Guest::connect(&sock(&t));
        assert_eq!(b.hello()["c"], "hello");
        b.proc(1);
        wait_proc(&ch, 1);
        let sum = ch.finish();
        assert_eq!(sum.connections.len(), 2, "the helper got back in");
        // At most the oldest silent one was evicted (none if the hello was
        // already there when the host accepted it).
        assert!(sum.rejected <= 1, "{}", sum.rejected);
        if sum.rejected == 1 {
            assert!(silent[0].eof(), "the oldest was not the one evicted");
        }
    }

    #[test]
    fn candidate_flood_evicts_the_oldest_once_old_enough() {
        let t = tmp("floodo");
        let ch = flood_channel(&t, Duration::ZERO);
        let mut a = Guest::connect(&sock(&t));
        a.hello();
        let mut silent: Vec<Guest> = (0..MAX_CANDIDATES)
            .map(|_| Guest::connect(&sock(&t)))
            .collect();
        settle();
        // Accepted after all of them (in order) and silent when accepted:
        // it evicts the oldest and, with the right key, gets in.
        let mut b = Guest::connect(&sock(&t));
        settle();
        assert_eq!(b.hello()["c"], "hello");
        assert!(silent[0].eof(), "the oldest was not the one evicted");
        b.proc(1);
        wait_proc(&ch, 1);
        let sum = ch.finish();
        // Only the evicted one: no candidate ever times out here.
        assert_eq!(sum.rejected, 1);
        assert_eq!(sum.tamper.len(), 1);
        assert_eq!(sum.connections.len(), 2);
    }

    #[test]
    fn over_long_candidate_line_is_rejected() {
        let t = tmp("long");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY)).unwrap();
        let mut a = Guest::connect(&sock(&t));
        a.hello();
        let mut g = Guest::connect(&sock(&t));
        // Past the cap with no newline.
        let _ = g.w.write_all(&vec![b'x'; MAX_LINE + 1]);
        assert!(g.eof());
        a.proc(1);
        wait_proc(&ch, 1);
        let sum = ch.finish();
        assert_eq!(sum.rejected, 1);
        assert_eq!(sum.connections.len(), 1);
    }

    const ACK: &str = r#"{"c":"ack","what":"shutdown"}"#;
    /// The boot in [`hello_line`].
    const BOOT: &str = "2026-11-23T10:00:00Z";

    /// Waits until the host has adopted connection `generation` and sent
    /// its hello.
    fn wait_hello(ch: &GuestChannel, generation: u64) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        let h = ch.handle();
        loop {
            let st = h.state();
            if st.generation == generation && st.hello_sent {
                return;
            }
            drop(st);
            assert!(std::time::Instant::now() < deadline, "no hello");
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// No line arrives on `g` within 200 ms.
    fn quiet(g: &mut Guest) {
        g.r.get_ref()
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut l = String::new();
        assert!(g.r.read_line(&mut l).is_err(), "unexpected line: {l:?}");
        g.r.get_ref()
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
    }

    /// The line after the host hello on a new connection.
    fn line_after_hello(g: &mut Guest) -> String {
        assert_eq!(g.hello()["c"], "hello");
        let mut l = String::new();
        g.r.read_line(&mut l).unwrap();
        l.trim_end().to_string()
    }

    /// A `shutdown` ack held after a snapshot (the channel was reset) is
    /// sent right after the host hello to each later connection of the boot
    /// that asked, once per connection.
    #[test]
    fn held_shutdown_ack_goes_to_each_later_connection_of_the_boot_once() {
        let t = tmp("ackheld");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY)).unwrap();
        let h = ch.handle();
        let mut a = Guest::connect(&sock(&t));
        a.hello();
        wait_hello(&ch, 1);
        // Written to the current (reset) connection, and held.
        assert!(h.ack_shutdown_or_hold(Some(BOOT.into()), true));
        assert_eq!(a.read_json()["what"], "shutdown");
        assert!(h.state().pending_ack.is_some());
        let mut b = Guest::connect(&sock(&t));
        assert_eq!(line_after_hello(&mut b), ACK);
        quiet(&mut b);
        let mut c = Guest::connect(&sock(&t));
        assert_eq!(line_after_hello(&mut c), ACK);
        quiet(&mut c);
        ch.finish();
    }

    /// A held ack is dropped, not sent, when a different boot connects.
    #[test]
    fn held_shutdown_ack_is_dropped_for_another_boot() {
        let t = tmp("ackboot");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY)).unwrap();
        let h = ch.handle();
        let mut a = Guest::connect(&sock(&t));
        a.hello();
        wait_hello(&ch, 1);
        h.ack_shutdown_or_hold(Some(BOOT.into()), true);
        let mut b = Guest::connect(&sock(&t));
        let mut hello: serde_json::Value = serde_json::from_str(&hello_line(Some(KEY))).unwrap();
        hello["boot"] = "2026-11-23T11:00:00Z".into();
        b.say(&hello.to_string());
        assert_eq!(b.read_json()["c"], "hello");
        wait_hello(&ch, 2);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while h.state().pending_ack.is_some() {
            assert!(std::time::Instant::now() < deadline, "ack still held");
            std::thread::sleep(Duration::from_millis(10));
        }
        quiet(&mut b);
        ch.finish();
    }

    /// A new shutdown request drops an ack held for an earlier one, so a
    /// later connection does not get it before the host answers.
    #[test]
    fn new_shutdown_request_drops_the_held_ack() {
        let t = tmp("acknew");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY)).unwrap();
        let h = ch.handle();
        let mut a = Guest::connect(&sock(&t));
        a.hello();
        wait_hello(&ch, 1);
        h.ack_shutdown_or_hold(Some(BOOT.into()), true);
        assert_eq!(a.read_json()["what"], "shutdown");
        assert!(h.state().pending_ack.is_some());
        a.say(r#"{"s":"ctl","event":"shutdown","at":"T"}"#);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while h.state().pending_ack.is_some() {
            assert!(std::time::Instant::now() < deadline, "ack still held");
            std::thread::sleep(Duration::from_millis(10));
        }
        let mut b = Guest::connect(&sock(&t));
        b.hello();
        quiet(&mut b);
        ch.finish();
    }

    /// The ack is tagged with the boot that asked, not the latest one: a
    /// request from an earlier boot is not held for a later one.
    #[test]
    fn held_shutdown_ack_keeps_the_boot_that_asked() {
        let t = tmp("ackasked");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY)).unwrap();
        let h = ch.handle();
        let mut a = Guest::connect(&sock(&t));
        a.hello();
        wait_hello(&ch, 1);
        h.ack_shutdown_or_hold(Some("2026-11-23T09:00:00Z".into()), true);
        // The current connection (boot BOOT) did not ask: dropped at once.
        assert!(h.state().pending_ack.is_none());
        assert_eq!(a.read_json()["what"], "shutdown");
        let mut b = Guest::connect(&sock(&t));
        b.hello();
        quiet(&mut b);
        ch.finish();
    }

    /// The helper came back before the checkpoint returned: the ack goes
    /// to its new connection at once, and only once.
    #[test]
    fn shutdown_ack_after_a_quick_reconnect_goes_to_the_new_connection() {
        let t = tmp("ackquick");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY)).unwrap();
        let h = ch.handle();
        let mut a = Guest::connect(&sock(&t));
        a.hello();
        wait_hello(&ch, 1);
        let mut b = Guest::connect(&sock(&t));
        b.hello();
        wait_hello(&ch, 2);
        assert!(h.ack_shutdown_or_hold(Some(BOOT.into()), true));
        assert_eq!(b.read_json()["what"], "shutdown");
        quiet(&mut b);
        ch.finish();
    }

    /// Without a snapshot, a written ack is not held.
    #[test]
    fn shutdown_ack_without_a_reset_is_not_held() {
        let t = tmp("acknoreset");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY)).unwrap();
        let h = ch.handle();
        let mut a = Guest::connect(&sock(&t));
        a.hello();
        wait_hello(&ch, 1);
        assert!(h.ack_shutdown_or_hold(Some(BOOT.into()), false));
        assert_eq!(a.read_json()["what"], "shutdown");
        assert!(h.state().pending_ack.is_none());
        ch.finish();
    }

    /// Reconnects after a noted snapshot are counted apart; others not.
    #[test]
    fn reconnects_after_a_snapshot_are_counted() {
        let t = tmp("ckreconn");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None, Some(KEY)).unwrap();
        let h = ch.handle();
        // A snapshot before the first connection is not a reconnect.
        h.note_snapshot();
        let mut a = Guest::connect(&sock(&t));
        a.hello();
        wait_hello(&ch, 1);
        let mut b = Guest::connect(&sock(&t));
        b.hello();
        wait_hello(&ch, 2);
        h.note_snapshot();
        let mut c = Guest::connect(&sock(&t));
        c.hello();
        wait_hello(&ch, 3);
        let sum = ch.finish();
        assert_eq!(sum.reconnects, 2);
        assert_eq!(sum.reconnects_after_checkpoint, 1);
        assert_eq!(sum.to_json()["reconnects_after_checkpoint"], 1);
    }
}
