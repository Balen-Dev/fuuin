//! The runner's side of the guest channel: what console hooks use to talk
//! to the helper. [`GuestHooks`] answers the helper's `shutdown` request
//! from the console bridge; [`GuestHandle::sync_at_detach`] asks it to
//! sync before the session stops.
//!
//! Two locks. [`State`] (connection state, `seen`, events) is only ever
//! held for a few field reads or writes, never across socket IO, so
//! [`GuestHandle::seen`] and friends never wait on a stalled guest. The
//! write half of the connection sits alone behind its own mutex, the only
//! lock held across a write; it serializes lines so they never interleave.
//! Each connection gets a generation number, kept in both, so a send can
//! tell that the connection it checked is the one it writes to.

use super::writer::Counts;
use crate::sandbox::runner::console::ConsoleHooks;
use crate::sandbox::runner::evidence::memory::checkpoint::{HooksOutcome, MemoryHooks};
use std::collections::VecDeque;
use std::io::Write;
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// Longest the host waits for the helper's `synced` at detach.
pub const SYNC_TIMEOUT: Duration = Duration::from_secs(5);
/// How often the detach sync looks for `synced`.
const SYNC_POLL: Duration = Duration::from_millis(20);
/// `guest.json.shutdown.checkpoint` when the memory check is off.
pub const CHECKPOINT_NOT_NEEDED: &str = "not needed";
/// `guest.json.shutdown.checkpoint` for a repeat request with no Enter or
/// tick since the last shutdown checkpoint.
pub const CHECKPOINT_ALREADY_TAKEN: &str = "skipped: shutdown checkpoint already taken";
/// `guest.json.shutdown.checkpoint` when Firecracker is gone.
pub const CHECKPOINT_NO_VM: &str = "skipped: Firecracker is not running";
/// `guest.json.shutdown.checkpoint` for a request that came in while the
/// session was detaching (the detach checkpoint follows).
pub const CHECKPOINT_AT_DETACH: &str = "skipped: requested while detaching";
/// `guest.json.shutdown.checkpoint` for a request refused because earlier
/// `guest_shutdown` checkpoints failed (see [`SHUTDOWN_RETRY_GAP`]).
pub const CHECKPOINT_REPEATED: &str = "skipped: repeated request after a failed checkpoint";

/// After a failed `guest_shutdown` checkpoint, the next request in this
/// long is acked without one. Each attempt pauses and may snapshot the
/// VM, and a guest can send `shutdown` as often as it likes.
const SHUTDOWN_RETRY_GAP: Duration = Duration::from_secs(30);
/// Failed `guest_shutdown` checkpoints after which no more are tried in
/// the session: the first attempt and one retry.
const MAX_FAILED_SHUTDOWN_CHECKPOINTS: u32 = 2;

/// The host's answer to a `shutdown` request.
const ACK_SHUTDOWN: &str = r#"{"c":"ack","what":"shutdown"}"#;

/// Most `ctl` events held for [`GuestHandle::take_events`].
const MAX_EVENTS: usize = 64;

/// Connection state, shared by the listener thread and handles.
#[derive(Default)]
pub(crate) struct State {
    /// Generation of the current connection; 0 when there is none.
    pub(crate) generation: u64,
    /// The host hello went out on connection `generation`.
    pub(crate) hello_sent: bool,
    /// Last `n` taken per stream.
    pub(crate) seen: Counts,
    /// `shutdown` and `synced` events, oldest first.
    pub(crate) events: VecDeque<String>,
    /// A `shutdown` was acked by [`GuestHandle::sync_at_detach`].
    pub(crate) detach_shutdown: bool,
    /// The boot id from the latest hello (kept across a reconnect until
    /// the new connection's hello replaces it).
    pub(crate) boot: Option<String>,
    /// A `shutdown` ack the helper may not have had: a snapshot ran for
    /// the request (it resets the channel) or the write failed. See
    /// [`GuestHandle::send_pending_ack`].
    pub(crate) pending_ack: Option<PendingAck>,
    /// A memory snapshot (which resets the channel) ran since the last
    /// connection was adopted.
    pub(crate) checkpoint_since: bool,
    /// Memory snapshots attempted so far.
    pub(crate) snapshots: u64,
}

/// A held `shutdown` ack: for the helper of `boot` (the one that asked),
/// last written to connection `sent_on` (0: none).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PendingAck {
    pub(crate) boot: String,
    pub(crate) sent_on: u64,
}

impl State {
    /// Queues `e` unless the same event is already waiting: a burst of
    /// identical requests (a guest repeating `shutdown`) is answered once
    /// per drain, not once per line.
    pub(crate) fn push_event(&mut self, e: &str) {
        if self.events.iter().any(|q| q == e) {
            return;
        }
        if self.events.len() >= MAX_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(e.to_string());
    }
}

/// The write half of the current connection.
#[derive(Default)]
pub(crate) struct WriteHalf {
    pub(crate) generation: u64,
    pub(crate) stream: Option<UnixStream>,
    /// A write to this connection failed (most often its timeout: a guest
    /// that stopped reading). Nothing more is written to it until a new
    /// connection is installed, so a stalled guest costs one timeout, not
    /// one per line the host would send.
    pub(crate) stalled: bool,
}

/// A cloneable handle on the guest channel.
#[derive(Clone, Default)]
pub struct GuestHandle {
    pub(crate) state: Arc<Mutex<State>>,
    pub(crate) out: Arc<Mutex<WriteHalf>>,
}

impl GuestHandle {
    pub(crate) fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn out(&self) -> MutexGuard<'_, WriteHalf> {
        self.out.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Installs `stream` as connection `generation`, shutting down the old
    /// one. No IO but the (non-blocking) shutdown.
    pub(crate) fn install(&self, generation: u64, stream: Option<UnixStream>) {
        {
            let mut o = self.out();
            if let Some(old) = o.stream.take() {
                let _ = old.shutdown(Shutdown::Both);
            }
            o.generation = generation;
            o.stream = stream;
            o.stalled = false;
        }
        let mut st = self.state();
        st.generation = generation;
        st.hello_sent = false;
    }

    /// Writes one line on connection `generation`; false if that is no
    /// longer the current connection, an earlier write to it failed, or
    /// this write failed (which marks it stalled).
    pub(crate) fn send_on(&self, generation: u64, line: &str) -> bool {
        let mut b = Vec::with_capacity(line.len() + 1);
        b.extend_from_slice(line.as_bytes());
        b.push(b'\n');
        let mut o = self.out();
        if o.generation != generation || o.stalled {
            return false;
        }
        let Some(s) = o.stream.as_mut() else {
            return false;
        };
        let ok = s.write_all(&b).and_then(|()| s.flush()).is_ok();
        if !ok {
            // A partial line may be in the socket now, and a guest that
            // stopped reading would hold every later write for the full
            // timeout on the console bridge thread.
            o.stalled = true;
        }
        ok
    }

    /// Whether a helper is connected and has had the host hello.
    pub fn connected(&self) -> bool {
        let st = self.state();
        st.generation != 0 && st.hello_sent
    }

    /// Whether the detach sync should be tried: the helper is connected, or
    /// a memory snapshot cut the channel and it is expected back
    /// ([`GuestHandle::sync_at_detach`] waits for it).
    pub fn worth_syncing(&self) -> bool {
        self.connected() || self.state().checkpoint_since
    }

    /// The last `n` taken per stream.
    pub fn seen(&self) -> Counts {
        self.state().seen
    }

    /// `shutdown` and `synced` events received since the last call.
    pub fn take_events(&self) -> Vec<String> {
        self.state().events.drain(..).collect()
    }

    /// Tells the helper its `shutdown` was seen. False if not sent.
    pub fn ack_shutdown(&self) -> bool {
        self.send_after_hello(ACK_SHUTDOWN).is_some()
    }

    /// Acks a `shutdown` request from the helper of `boot` (the boot that
    /// asked; `None` if unknown). `reset`: a snapshot ran for it, and a
    /// snapshot resets the guest channel, so an ack written now may reach a
    /// connection that is already dead even when the write succeeds. Such
    /// an ack, or one that could not be written, is held: every later
    /// connection of that boot gets it once, right after its host hello
    /// ([`GuestHandle::send_pending_ack`]), until another boot connects or
    /// the channel ends. A spare ack is harmless: the helper forgets old
    /// acks before each request. True if it was written somewhere.
    pub(crate) fn ack_shutdown_or_hold(&self, boot: Option<String>, reset: bool) -> bool {
        let sent_on = self.send_after_hello(ACK_SHUTDOWN);
        if sent_on.is_some() && !reset {
            return true;
        }
        let Some(boot) = boot else {
            return sent_on.is_some();
        };
        self.state().pending_ack = Some(PendingAck {
            boot,
            sent_on: sent_on.unwrap_or(0),
        });
        // A newer connection may have had its hello before the hold: the
        // listener has already passed the point where it would send it.
        self.send_pending_ack();
        sent_on.is_some()
    }

    /// Sends the held `shutdown` ack on the current connection if its host
    /// hello went out, it comes from the boot that asked, and it has not had
    /// the ack yet. A different boot drops the hold: that helper never
    /// asked. Called by the listener right after each hello it sends, so
    /// nothing reaches a connection that has not authenticated. True if it
    /// was sent.
    pub(crate) fn send_pending_ack(&self) -> bool {
        let generation = {
            let mut st = self.state();
            // `boot` is the current connection's only once its hello went
            // out; before that it is still the last one's.
            if st.generation == 0 || !st.hello_sent {
                return false;
            }
            let (generation, boot) = (st.generation, st.boot.clone());
            let Some(p) = st.pending_ack.as_mut() else {
                return false;
            };
            if boot.as_ref() != Some(&p.boot) {
                st.pending_ack = None;
                return false;
            }
            if p.sent_on >= generation {
                return false;
            }
            // Claimed before the write, so it goes out once per connection.
            p.sent_on = generation;
            generation
        };
        self.send_on(generation, ACK_SHUTDOWN)
    }

    /// The boot id from the latest hello.
    pub(crate) fn boot(&self) -> Option<String> {
        self.state().boot.clone()
    }

    /// Memory snapshots attempted so far.
    pub(crate) fn snapshots(&self) -> u64 {
        self.state().snapshots
    }

    /// Notes a memory snapshot, called while the guest is paused: it resets
    /// the guest channel, so the next reconnect is counted as following it.
    pub(crate) fn note_snapshot(&self) {
        let mut st = self.state();
        st.snapshots += 1;
        st.checkpoint_since = true;
    }

    /// Asks the helper to report what it has now (it answers `synced`).
    /// Never sent before the host hello. False if not sent.
    pub fn request_sync(&self) -> bool {
        self.send_after_hello(r#"{"c":"sync"}"#).is_some()
    }

    /// Asks the helper to sync (`{"c":"sync"}`) and waits up to `timeout`
    /// for its `synced`: the listener writes lines in the order they
    /// arrive, so every line the helper sent before it is written by then.
    /// `synced` answers left from before do not count. A `shutdown` request
    /// seen meanwhile is acked at once (no checkpoint: the detach one
    /// follows) and kept for [`GuestHandle::take_shutdown_seen`].
    ///
    /// A memory snapshot resets the channel, and the helper reconnects after
    /// a short backoff. When one did and the helper has not come back yet,
    /// the same `timeout` covers waiting for it, so a detach right after the
    /// login snapshot is not taken for a helper that died.
    pub fn sync_at_detach(&self, timeout: Duration) -> SyncOutcome {
        let deadline = Instant::now() + timeout;
        self.drain_for_sync();
        let reconnect_expected = self.state().checkpoint_since;
        while !self.request_sync() {
            if !reconnect_expected {
                return SyncOutcome::NotConnected;
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return SyncOutcome::NotConnected;
            };
            std::thread::sleep(left.min(SYNC_POLL));
        }
        loop {
            if self.drain_for_sync() {
                return SyncOutcome::Done;
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return SyncOutcome::TimedOut;
            };
            std::thread::sleep(left.min(SYNC_POLL));
        }
    }

    /// Drains events: true if one was `synced`; a `shutdown` is acked.
    fn drain_for_sync(&self) -> bool {
        let events = self.take_events();
        // One ack answers any number of requests in this drain.
        if events.iter().any(|e| e == "shutdown") {
            self.ack_shutdown();
            self.state().detach_shutdown = true;
        }
        events.iter().any(|e| e == "synced")
    }

    /// Whether [`GuestHandle::sync_at_detach`] acked a `shutdown` (once).
    pub fn take_shutdown_seen(&self) -> bool {
        std::mem::take(&mut self.state().detach_shutdown)
    }

    /// Sends on the current connection only if its hello went out. The
    /// generation check in [`GuestHandle::send_on`] stops the line from
    /// reaching a newer connection that has not had its hello yet. Returns
    /// the connection it was written to.
    fn send_after_hello(&self, line: &str) -> Option<u64> {
        let generation = {
            let st = self.state();
            if st.generation == 0 || !st.hello_sent {
                return None;
            }
            st.generation
        };
        self.send_on(generation, line).then_some(generation)
    }
}

/// How the sync at detach went (`guest.json.sync_at_detach`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncOutcome {
    /// The helper answered `synced`.
    Done,
    /// No `synced` within the wait.
    TimedOut,
    /// No helper connection to ask (or the VM was already gone).
    NotConnected,
}

impl SyncOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            SyncOutcome::Done => "done",
            SyncOutcome::TimedOut => "timed out",
            SyncOutcome::NotConnected => "not connected",
        }
    }
}

/// What became of the helper's `shutdown` request (`guest.json.shutdown`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShutdownRecord {
    /// When the request was taken (unix seconds, host clock).
    pub requested: i64,
    /// `done`, `skipped: <why>` or `not needed` (memory check off).
    pub checkpoint: String,
}

/// What [`GuestHooks::finish`] leaves for the runner.
#[derive(Debug, Default)]
pub struct GuestOutcome {
    /// The memory hooks' outcome (default without a memory check).
    pub memory: HooksOutcome,
    /// The first `shutdown` request, if one came.
    pub shutdown: Option<ShutdownRecord>,
    /// When the console first showed the login line (unix seconds).
    pub login: Option<i64>,
}

/// The console hooks of a session: the memory check's (when on), plus the
/// guest helper's requests, drained once per bridge loop
/// ([`ConsoleHooks::on_poll`]). A `shutdown` request gets a
/// `guest_shutdown` checkpoint (see [`MemoryHooks::guest_shutdown`]) and
/// then the ack; with no memory check, or with Firecracker gone, the ack is
/// immediate. After a failed checkpoint, later requests are acked without
/// one for a while ([`ShutdownRetries`]). Stray `synced` answers are
/// dropped. Nothing here waits on the guest: the helper's own 20 s wait
/// bounds a slow checkpoint.
pub struct GuestHooks<'c, 'a> {
    memory: Option<MemoryHooks<'c, 'a>>,
    guest: GuestHandle,
    /// Whether Firecracker is still running.
    alive: Box<dyn FnMut() -> bool + 'c>,
    clock: fn() -> i64,
    shutdown: Option<ShutdownRecord>,
    login: Option<i64>,
    retries: ShutdownRetries,
}

/// Bounds `guest_shutdown` checkpoints after failures: at most
/// [`MAX_FAILED_SHUTDOWN_CHECKPOINTS`] in the session, at least `gap`
/// apart. A successful one is not limited here: a repeat with nothing in
/// between is already skipped without a pause by the checkpointer.
#[derive(Debug)]
struct ShutdownRetries {
    failed: u32,
    /// When the last failed one ended.
    last_failed: Option<Instant>,
    gap: Duration,
}

impl ShutdownRetries {
    fn new(gap: Duration) -> ShutdownRetries {
        ShutdownRetries {
            failed: 0,
            last_failed: None,
            gap,
        }
    }

    /// Whether a checkpoint may be tried at `now`.
    fn allowed(&self, now: Instant) -> bool {
        self.failed < MAX_FAILED_SHUTDOWN_CHECKPOINTS
            && self
                .last_failed
                .is_none_or(|t| now.saturating_duration_since(t) >= self.gap)
    }

    /// Records a checkpoint's result (`done` or `skipped: <why>`) at `now`.
    fn note(&mut self, result: &str, now: Instant) {
        if result.starts_with("skipped:") && result != CHECKPOINT_ALREADY_TAKEN {
            self.failed += 1;
            self.last_failed = Some(now);
        }
    }
}

impl<'c, 'a> GuestHooks<'c, 'a> {
    pub fn new(
        mut memory: Option<MemoryHooks<'c, 'a>>,
        guest: GuestHandle,
        alive: Box<dyn FnMut() -> bool + 'c>,
    ) -> GuestHooks<'c, 'a> {
        if let Some(m) = memory.as_mut() {
            let g = guest.clone();
            m.set_on_snapshot(Box::new(move || g.note_snapshot()));
        }
        GuestHooks {
            memory,
            guest,
            alive,
            clock: crate::clock::now_secs,
            shutdown: None,
            login: None,
            retries: ShutdownRetries::new(SHUTDOWN_RETRY_GAP),
        }
    }

    /// Ends the hooks, giving the checkpointer back to the runner.
    pub fn finish(self) -> GuestOutcome {
        GuestOutcome {
            memory: self.memory.map(MemoryHooks::finish).unwrap_or_default(),
            shutdown: self.shutdown,
            login: self.login,
        }
    }

    /// One `shutdown` request: the checkpoint (if any), then the ack.
    fn guest_shutdown(&mut self) -> Vec<u8> {
        let requested = (self.clock)();
        // The boot that asked, before a snapshot can bring another hello.
        let boot = self.guest.boot();
        let before = self.guest.snapshots();
        let allowed = self.retries.allowed(Instant::now());
        let (out, checkpoint) = match self.memory.as_mut() {
            None => (Vec::new(), CHECKPOINT_NOT_NEEDED.to_string()),
            Some(_) if !(self.alive)() => (Vec::new(), CHECKPOINT_NO_VM.to_string()),
            // After a failure the checkpointer would pause (and maybe
            // snapshot) again for every request; bounded here instead.
            Some(_) if !allowed => (Vec::new(), CHECKPOINT_REPEATED.to_string()),
            Some(m) => {
                let (out, result) = m.guest_shutdown();
                self.retries.note(&result, Instant::now());
                (out, result)
            }
        };
        // Only a snapshot resets the channel; a checkpoint skipped before
        // the pause (no baseline, no space, already taken) does not.
        let reset = self.guest.snapshots() != before;
        self.guest.ack_shutdown_or_hold(boot, reset);
        if self.shutdown.is_none() {
            self.shutdown = Some(ShutdownRecord {
                requested,
                checkpoint,
            });
        }
        out
    }
}

impl ConsoleHooks for GuestHooks<'_, '_> {
    fn interval(&self) -> Option<Duration> {
        self.memory.as_ref().and_then(ConsoleHooks::interval)
    }

    fn on_login(&mut self) -> Vec<u8> {
        self.login.get_or_insert((self.clock)());
        self.memory
            .as_mut()
            .map(ConsoleHooks::on_login)
            .unwrap_or_default()
    }

    fn on_tick(&mut self, now: Instant) -> Vec<u8> {
        self.memory
            .as_mut()
            .map(|m| m.on_tick(now))
            .unwrap_or_default()
    }

    fn on_shutdown_command(&mut self) -> Vec<u8> {
        self.memory
            .as_mut()
            .map(ConsoleHooks::on_shutdown_command)
            .unwrap_or_default()
    }

    fn on_enter(&mut self) -> Vec<u8> {
        self.memory
            .as_mut()
            .map(ConsoleHooks::on_enter)
            .unwrap_or_default()
    }

    fn on_poll(&mut self) -> Vec<u8> {
        // At most one checkpoint and one ack per drain, however many
        // requests the guest queued since the last poll.
        if self.guest.take_events().iter().any(|e| e == "shutdown") {
            return self.guest_shutdown();
        }
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::runner::console::ConsoleHooks;
    use std::io::{BufRead, BufReader};
    use std::time::Duration;

    /// A handle on one end of a socket pair, its hello sent, and a reader
    /// on the other end standing in for the helper.
    fn pair() -> (GuestHandle, BufReader<UnixStream>) {
        let (host, guest) = UnixStream::pair().unwrap();
        guest
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let h = GuestHandle::default();
        h.install(1, Some(host));
        h.state().hello_sent = true;
        (h, BufReader::new(guest))
    }

    fn read_line(r: &mut BufReader<UnixStream>) -> String {
        let mut l = String::new();
        r.read_line(&mut l).unwrap();
        l.trim_end().to_string()
    }

    #[test]
    fn on_poll_acks_shutdown_without_memory_check() {
        let (h, mut peer) = pair();
        let mut hooks = GuestHooks::new(None, h.clone(), Box::new(|| true));
        assert_eq!(hooks.interval(), None);
        assert!(hooks.on_login().is_empty());
        // Nothing pending: nothing sent.
        assert!(hooks.on_poll().is_empty());
        h.state().push_event("synced");
        h.state().push_event("shutdown");
        assert!(hooks.on_poll().is_empty());
        assert_eq!(read_line(&mut peer), r#"{"c":"ack","what":"shutdown"}"#);
        assert!(h.take_events().is_empty(), "drained");
        let out = hooks.finish();
        assert!(!out.memory.shutdown_checked);
        let sd = out.shutdown.unwrap();
        assert_eq!(sd.checkpoint, "not needed");
        assert!(sd.requested > 0);
        assert!(out.login.is_some(), "the login time is kept");
    }

    /// A guest repeating `shutdown` gets one ack per drain, not one per
    /// line: each ack can stall the console bridge on a guest that stopped
    /// reading.
    #[test]
    fn repeated_shutdown_requests_are_acked_once_per_drain() {
        let (h, mut peer) = pair();
        let mut hooks = GuestHooks::new(None, h.clone(), Box::new(|| true));
        for _ in 0..50 {
            h.state().push_event("shutdown");
        }
        h.state().push_event("synced");
        h.state().push_event("shutdown");
        assert_eq!(h.state().events.len(), 2, "duplicates are not queued");
        assert!(hooks.on_poll().is_empty());
        assert_eq!(read_line(&mut peer), ACK_SHUTDOWN);
        peer.get_ref()
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let mut more = String::new();
        assert!(peer.read_line(&mut more).is_err(), "second ack: {more:?}");
    }

    /// After one failed write (a guest that stopped reading), nothing more
    /// is written to that connection, so each later send costs nothing;
    /// a new connection starts clean.
    #[test]
    fn a_failed_write_marks_the_connection_stalled() {
        let (host, _guest) = UnixStream::pair().unwrap();
        host.set_write_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let h = GuestHandle::default();
        h.install(1, Some(host));
        h.state().hello_sent = true;
        // Far more than the socket buffer holds, with nobody reading.
        let big = "x".repeat(8 << 20);
        assert!(!h.send_on(1, &big));
        let start = Instant::now();
        for _ in 0..20 {
            assert!(!h.ack_shutdown());
            assert!(!h.request_sync());
        }
        assert!(
            start.elapsed() < Duration::from_millis(50),
            "a stalled connection was written to again"
        );
        let (host2, guest2) = UnixStream::pair().unwrap();
        guest2
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        h.install(2, Some(host2));
        h.state().hello_sent = true;
        assert!(h.ack_shutdown());
        assert_eq!(read_line(&mut BufReader::new(guest2)), ACK_SHUTDOWN);
    }

    #[test]
    fn failed_shutdown_checkpoints_are_retried_once_after_a_gap() {
        let gap = Duration::from_secs(30);
        let t0 = Instant::now();
        let mut r = ShutdownRetries::new(gap);
        assert!(r.allowed(t0));
        // A success or a repeat already covered is not limited.
        r.note("done", t0);
        r.note(CHECKPOINT_ALREADY_TAKEN, t0);
        assert!(r.allowed(t0));
        r.note("skipped: no space for the snapshot", t0);
        assert!(!r.allowed(t0), "right after a failure");
        assert!(!r.allowed(t0 + gap - Duration::from_millis(1)));
        assert!(r.allowed(t0 + gap), "one retry after the gap");
        r.note("skipped: the snapshot failed", t0 + gap);
        // Two failures: no more, however long it waits.
        assert!(!r.allowed(t0 + gap * 100));
        assert_eq!(SHUTDOWN_RETRY_GAP, gap);
        assert_eq!(MAX_FAILED_SHUTDOWN_CHECKPOINTS, 2);
    }

    #[test]
    fn login_time_is_the_first_login() {
        let (h, _peer) = pair();
        let mut hooks = GuestHooks::new(None, h, Box::new(|| true));
        hooks.clock = || 100;
        assert!(hooks.on_login().is_empty());
        hooks.clock = || 200;
        assert!(hooks.on_login().is_empty());
        assert_eq!(hooks.finish().login, Some(100));
    }

    #[test]
    fn sync_request_is_acked() {
        let (h, mut peer) = pair();
        // A `synced` left over from before means nothing now.
        h.state().push_event("synced");
        let h2 = h.clone();
        let t = std::thread::spawn(move || {
            let l = read_line(&mut peer);
            std::thread::sleep(Duration::from_millis(50));
            h2.state().push_event("synced");
            l
        });
        assert_eq!(h.sync_at_detach(Duration::from_secs(5)), SyncOutcome::Done);
        assert_eq!(t.join().unwrap(), r#"{"c":"sync"}"#);
        assert_eq!(SyncOutcome::Done.as_str(), "done");
    }

    #[test]
    fn sync_times_out_and_ignores_a_stale_synced() {
        let (h, mut peer) = pair();
        h.state().push_event("synced");
        let r = h.sync_at_detach(Duration::from_millis(200));
        assert_eq!(r, SyncOutcome::TimedOut);
        assert_eq!(r.as_str(), "timed out");
        assert_eq!(read_line(&mut peer), r#"{"c":"sync"}"#);
    }

    #[test]
    fn sync_without_a_helper_is_not_connected() {
        let h = GuestHandle::default();
        let r = h.sync_at_detach(Duration::from_secs(5));
        assert_eq!(r, SyncOutcome::NotConnected);
        assert_eq!(r.as_str(), "not connected");
    }

    #[test]
    fn worth_syncing_when_connected_or_after_a_snapshot() {
        let h = GuestHandle::default();
        assert!(!h.worth_syncing(), "never connected");
        h.note_snapshot();
        assert!(h.worth_syncing(), "a snapshot cut the channel");
        let (h, _peer) = pair();
        assert!(h.worth_syncing(), "connected");
    }

    /// A memory snapshot cut the channel: the sync waits for the helper to
    /// come back, then asks it.
    #[test]
    fn sync_after_a_snapshot_waits_for_the_reconnect() {
        let h = GuestHandle::default();
        h.note_snapshot();
        let (host, guest) = UnixStream::pair().unwrap();
        guest
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let h2 = h.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            h2.install(2, Some(host));
            h2.state().hello_sent = true;
            let l = read_line(&mut BufReader::new(guest));
            h2.state().push_event("synced");
            l
        });
        assert_eq!(h.sync_at_detach(Duration::from_secs(5)), SyncOutcome::Done);
        assert_eq!(t.join().unwrap(), r#"{"c":"sync"}"#);
    }

    /// After a snapshot, a helper that never comes back is not connected,
    /// once the wait is over.
    #[test]
    fn sync_after_a_snapshot_without_a_reconnect_is_not_connected() {
        let h = GuestHandle::default();
        h.note_snapshot();
        let start = std::time::Instant::now();
        let r = h.sync_at_detach(Duration::from_millis(200));
        assert_eq!(r, SyncOutcome::NotConnected);
        assert!(start.elapsed() >= Duration::from_millis(200), "it waited");
    }

    #[test]
    fn shutdown_during_the_detach_sync_is_acked_and_reported() {
        let (h, mut peer) = pair();
        h.state().push_event("shutdown");
        let h2 = h.clone();
        let t = std::thread::spawn(move || {
            let a = read_line(&mut peer);
            let b = read_line(&mut peer);
            h2.state().push_event("synced");
            (a, b)
        });
        assert_eq!(h.sync_at_detach(Duration::from_secs(5)), SyncOutcome::Done);
        let (a, b) = t.join().unwrap();
        assert_eq!(a, r#"{"c":"ack","what":"shutdown"}"#);
        assert_eq!(b, r#"{"c":"sync"}"#);
        assert!(h.take_shutdown_seen());
        assert!(!h.take_shutdown_seen());
    }
}
