//! The sender: owns the host connection, sends the hello, applies acks,
//! resends unacknowledged lines after a reconnect, and backs off between tries.
//!
//! `run` takes a `UnixStream` on purpose. In production the daemon opens an
//! `AF_VSOCK` socket with libc and wraps the raw fd with
//! `UnixStream::from_raw_fd`; read, write and close do not depend on the
//! socket family. Tests inject a `UnixStream::pair()`.

use std::collections::{HashSet, VecDeque};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use crate::clock;
use crate::proto::{CtlLine, HelloKey, In, Out, PROTOCOL_VERSION, Seen, Stream, decode, encode};
use crate::queue::StreamQueue;

const STREAMS: [Stream; 4] = [Stream::Proc, Stream::File, Stream::Sys, Stream::Ksym];
/// Replay ring size per stream.
const QUEUE_CAP_BYTES: usize = 8 * 1024 * 1024;
/// How long the host has to answer our hello.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// A write stalled this long (host not reading) drops the connection.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

fn idx(s: Stream) -> usize {
    match s {
        Stream::Proc => 0,
        Stream::File => 1,
        Stream::Sys => 2,
        Stream::Ksym => 3,
    }
}

/// Reconnect delay: 250 ms doubling to 5 s, forever.
pub struct Backoff {
    cur: Duration,
}

impl Backoff {
    const MIN: Duration = Duration::from_millis(250);
    const MAX: Duration = Duration::from_secs(5);

    pub fn new() -> Self {
        Self { cur: Self::MIN }
    }

    /// The delay to wait now; the next call returns double, up to the cap.
    pub fn next(&mut self) -> Duration {
        let d = self.cur;
        self.cur = (self.cur * 2).min(Self::MAX);
        d
    }

    pub fn reset(&mut self) {
        self.cur = Self::MIN;
    }
}

struct State {
    queues: [StreamQueue; 4],
    /// Highest line number written on the current connection, per stream.
    sent: [u64; 4],
    /// hb and ctl lines for the current connection; never replayed.
    raw: VecDeque<Out>,
    /// Lines dropped to overflow, per stream, not yet reported in a ctl.
    gaps: [u64; 4],
    inbox: VecDeque<In>,
    acked_what: HashSet<String>,
    connected: bool,
    /// Bumped per connection so a stale reader thread cannot touch new state.
    generation: u64,
    reader_dead: bool,
}

pub struct Outbox {
    state: Mutex<State>,
    cv: Condvar,
    sync_handler: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
}

impl Outbox {
    pub fn new() -> Arc<Self> {
        Self::with_capacity(QUEUE_CAP_BYTES)
    }

    pub fn with_capacity(cap_bytes: usize) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(State {
                queues: [(); 4].map(|_| StreamQueue::new(cap_bytes)),
                sent: [0; 4],
                raw: VecDeque::new(),
                gaps: [0; 4],
                inbox: VecDeque::new(),
                acked_what: HashSet::new(),
                connected: false,
                generation: 0,
                reader_dead: false,
            }),
            cv: Condvar::new(),
            sync_handler: Mutex::new(None),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queues one event line. `body` is the serialized line without the
    /// newline, written with `"n":0`; the first `"n":0` is replaced by the
    /// number this stream's queue assigns. Wakes the sender.
    pub fn send(&self, stream: Stream, body: String) {
        debug_assert!(
            body.contains("\"n\":0"),
            "send body must carry \"n\":0: {body}"
        );
        let i = idx(stream);
        let mut st = self.lock();
        let q = &mut st.queues[i];
        let n = q.next_n();
        let line = body.replacen("\"n\":0", &format!("\"n\":{n}"), 1);
        q.push(line);
        let dropped = q.take_dropped();
        st.gaps[i] += dropped;
        if st.connected {
            flush_gaps(&mut st);
        }
        drop(st);
        self.cv.notify_all();
    }

    /// Sends an unnumbered line (hb, ctl) on the current connection only.
    /// It is never queued or resent; with no connection it is discarded.
    pub fn send_raw(&self, out: Out) {
        let mut st = self.lock();
        if st.connected {
            st.raw.push_back(out);
            drop(st);
            self.cv.notify_all();
        }
    }

    /// Lines held for replay across all streams (written or not, unacked).
    pub fn queued(&self) -> u64 {
        self.lock().queues.iter().map(|q| q.pending() as u64).sum()
    }

    pub fn connected(&self) -> bool {
        self.lock().connected
    }

    /// Forgets an `ack` carrying `what` received earlier, so the next
    /// [`Outbox::wait_ack`] waits for one sent after this call (a host may
    /// ack the same request twice; the spare must not answer a later one).
    pub fn forget_ack(&self, what: &str) {
        self.lock().acked_what.remove(what);
    }

    /// Waits for a host `ack` carrying `what`; consumes it.
    pub fn wait_ack(&self, what: &str, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut st = self.lock();
        loop {
            if st.acked_what.remove(what) {
                return true;
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            st = self
                .cv
                .wait_timeout(st, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// Waits until every queued line has been acked.
    pub fn wait_drained(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut st = self.lock();
        loop {
            if st.queues.iter().all(|q| q.pending() == 0) {
                return true;
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            st = self
                .cv
                .wait_timeout(st, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// Waits until `stream`'s replay ring can take a `send` body of
    /// `body_len` bytes (with its `"n":0` placeholder) without dropping an
    /// unacknowledged line (see `StreamQueue::has_room`). The room is
    /// checked for the line as `send` stores it, with the placeholder's `0`
    /// replaced by the next number. Exact for a stream with one producer.
    /// For a producer that would rather wait for the host than lose lines.
    pub fn wait_room(&self, stream: Stream, body_len: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        let mut st = self.lock();
        loop {
            let q = &st.queues[idx(stream)];
            let stored = body_len.saturating_sub(1) + q.next_n().to_string().len();
            if q.has_room(stored) {
                return true;
            }
            let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            st = self
                .cv
                .wait_timeout(st, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    /// Ring drops not yet reported to the host, all streams.
    #[cfg(test)]
    pub fn pending_gaps(&self) -> u64 {
        self.lock().gaps.iter().sum()
    }

    /// Runs `f` (on the sender thread) when the host sends `sync`; the sender
    /// then emits `ctl{event:"synced"}`. The handler may `send`/`send_raw` but
    /// must not call the Outbox's blocking methods (`wait_ack`, `wait_drained`).
    pub fn set_sync_handler(&self, f: Box<dyn Fn() + Send + Sync>) {
        *self.sync_handler.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::from(f));
    }
}

/// The sender loop. Never returns: any IO error drops the connection, waits
/// out the backoff and reconnects.
pub fn run(
    outbox: Arc<Outbox>,
    key: Option<String>,
    mut connect: impl FnMut() -> io::Result<UnixStream>,
) {
    let boot = boot_id();
    let mut backoff = Backoff::new();
    loop {
        if let Ok(stream) = connect() {
            // Result is only informational: every error means reconnect.
            let _ = session(&outbox, stream, &boot, key.as_deref(), &mut backoff);
            let mut st = outbox.lock();
            st.connected = false;
            drop(st);
            outbox.cv.notify_all();
        }
        thread::sleep(backoff.next());
    }
}

/// This helper start's id for the hello: 64 random bits from
/// `/dev/urandom` as 16 hex digits, so two starts within the same second
/// never look like one boot. Falls back to the clock's nanoseconds if
/// `/dev/urandom` cannot be read.
pub fn boot_id() -> String {
    let mut b = [0u8; 8];
    let random = std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .is_ok();
    let v = if random {
        u64::from_ne_bytes(b)
    } else {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64)
    };
    format!("{v:016x}")
}

fn reader(outbox: Arc<Outbox>, stream: UnixStream, generation: u64) {
    let mut lines = BufReader::new(stream);
    let mut buf = String::new();
    loop {
        buf.clear();
        let eof = !matches!(lines.read_line(&mut buf), Ok(n) if n > 0);
        let mut st = outbox.lock();
        if st.generation != generation {
            return;
        }
        if eof {
            st.reader_dead = true;
        } else if let Some(msg) = decode(&buf) {
            st.inbox.push_back(msg);
        }
        drop(st);
        outbox.cv.notify_all();
        if eof {
            return;
        }
    }
}

fn session(
    outbox: &Arc<Outbox>,
    mut stream: UnixStream,
    boot: &str,
    key: Option<&str>,
    backoff: &mut Backoff,
) -> io::Result<()> {
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    let hello = Out::Hello {
        v: PROTOCOL_VERSION,
        helper: env!("CARGO_PKG_VERSION").into(),
        boot: boot.into(),
        key: key.map(|k| HelloKey(k.to_string())),
    };
    stream.write_all(encode(&hello).as_bytes())?;
    stream.flush()?;

    let generation = {
        let mut st = outbox.lock();
        st.generation += 1;
        st.reader_dead = false;
        st.inbox.clear();
        st.raw.clear();
        st.generation
    };
    let read_half = stream.try_clone()?;
    let ob = Arc::clone(outbox);
    // A failed spawn (threads or pids exhausted) drops this connection and
    // reconnects after the backoff, never panics.
    thread::Builder::new()
        .name("reader".into())
        .spawn(move || reader(ob, read_half, generation))?;

    let result = pump(outbox, &mut stream, backoff);
    let _ = stream.shutdown(Shutdown::Both);
    result
}

fn pump(outbox: &Arc<Outbox>, stream: &mut UnixStream, backoff: &mut Backoff) -> io::Result<()> {
    let hello_deadline = Instant::now() + HELLO_TIMEOUT;
    let mut handshaken = false;
    loop {
        let mut buf = String::new();
        let mut sync = false;
        {
            let mut st = outbox.lock();
            loop {
                if st.reader_dead && st.inbox.is_empty() {
                    return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
                }
                let applied = !st.inbox.is_empty();
                while let Some(msg) = st.inbox.pop_front() {
                    match msg {
                        In::Hello { seen } if !handshaken => {
                            handshaken = true;
                            adopt_hello(&mut st, &seen);
                            backoff.reset();
                        }
                        In::Hello { .. } => {}
                        In::Ack { seen, what } => {
                            if let Some(seen) = seen {
                                for s in STREAMS {
                                    st.queues[idx(s)].ack(seen.get(s));
                                }
                            }
                            if let Some(what) = what {
                                st.acked_what.insert(what);
                            }
                        }
                        In::Sync => sync = true,
                    }
                }
                // Acks change what `wait_ack`/`wait_drained` wait for. Their
                // waiters may have woken on the reader's notify before the
                // ack was applied here; wake them again or, with nothing to
                // write, this loop waits below and they sleep to timeout.
                if applied {
                    outbox.cv.notify_all();
                }
                if handshaken {
                    st.connected = true;
                    for s in STREAMS {
                        let i = idx(s);
                        let from = st.sent[i];
                        let mut last = from;
                        for (n, line) in st.queues[i].unacked_from(from) {
                            buf.push_str(line);
                            buf.push('\n');
                            last = n;
                        }
                        st.sent[i] = last;
                    }
                    flush_gaps(&mut st);
                    while let Some(out) = st.raw.pop_front() {
                        buf.push_str(&encode(&out));
                    }
                } else if Instant::now() >= hello_deadline {
                    return Err(io::Error::from(io::ErrorKind::TimedOut));
                }
                if !buf.is_empty() || sync {
                    break;
                }
                st = if handshaken {
                    outbox.cv.wait(st).unwrap_or_else(|e| e.into_inner())
                } else {
                    let left = hello_deadline.saturating_duration_since(Instant::now());
                    outbox
                        .cv
                        .wait_timeout(st, left)
                        .unwrap_or_else(|e| e.into_inner())
                        .0
                };
            }
        }
        // Acks may have freed the queue.
        outbox.cv.notify_all();
        if !buf.is_empty() {
            stream.write_all(buf.as_bytes())?;
            stream.flush()?;
        }
        if sync {
            let handler = outbox
                .sync_handler
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone();
            if let Some(f) = handler {
                f();
            }
            outbox.send_raw(Out::Ctl(CtlLine {
                event: "synced".into(),
                stream: None,
                count: None,
                at: clock::guest_now(),
            }));
        }
    }
}

/// The host hello says what it already has: free those lines and resume
/// after them (the next pass of `pump` writes everything above).
fn adopt_hello(st: &mut State, seen: &Seen) {
    for s in STREAMS {
        let i = idx(s);
        // A host claiming more than we ever numbered must not wedge the stream.
        let seen = seen.get(s).min(st.queues[i].next_n().saturating_sub(1));
        st.queues[i].ack(seen);
        st.sent[i] = seen;
    }
}

/// Turns accumulated overflow counts into `gap` ctl lines.
fn flush_gaps(st: &mut State) {
    for s in STREAMS {
        let n = std::mem::take(&mut st.gaps[idx(s)]);
        if n > 0 {
            st.raw.push_back(Out::Ctl(CtlLine {
                event: "gap".into(),
                stream: Some(s.name().into()),
                count: Some(n),
                at: clock::guest_now(),
            }));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::ProcLine;
    use std::sync::mpsc;

    const T: Duration = Duration::from_secs(5);

    fn proc_body() -> String {
        let l = ProcLine {
            guest_t: "T".into(),
            n: 0,
            event: "start".into(),
            pid: 1,
            ppid: 0,
            uid: 0,
            gid: 0,
            exe: "/bin/x".into(),
            cmd: vec![],
            cwd: "/".into(),
            code: None,
            signal: None,
            from_uid: None,
            sample: true,
            truncated: false,
        };
        encode(&Out::Proc(l)).trim_end().to_string()
    }

    const TEST_KEY: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    struct Rig {
        outbox: Arc<Outbox>,
        inject: mpsc::Sender<UnixStream>,
    }

    fn rig() -> Rig {
        let outbox = Outbox::new();
        let (tx, rx) = mpsc::channel::<UnixStream>();
        let ob = Arc::clone(&outbox);
        thread::spawn(move || {
            run(ob, Some(TEST_KEY.into()), move || {
                rx.recv()
                    .map_err(|_| io::Error::from(io::ErrorKind::NotConnected))
            })
        });
        Rig { outbox, inject: tx }
    }

    struct Host {
        r: BufReader<UnixStream>,
        w: UnixStream,
    }

    impl Host {
        fn read_json(&mut self) -> serde_json::Value {
            let mut l = String::new();
            self.r.read_line(&mut l).expect("host read");
            serde_json::from_str(&l).unwrap_or_else(|e| panic!("bad line {l:?}: {e}"))
        }
        fn say(&mut self, line: &str) {
            self.w.write_all(line.as_bytes()).unwrap();
            self.w.write_all(b"\n").unwrap();
        }
    }

    fn connect(rig: &Rig) -> Host {
        let (guest, host) = UnixStream::pair().unwrap();
        host.set_read_timeout(Some(T)).unwrap();
        rig.inject.send(guest).unwrap();
        Host {
            w: host.try_clone().unwrap(),
            r: BufReader::new(host),
        }
    }

    fn handshake(h: &mut Host, seen: &str) -> serde_json::Value {
        let hello = h.read_json();
        h.say(&format!("{{\"c\":\"hello\",\"seen\":{seen}}}"));
        hello
    }

    #[test]
    fn boot_id_is_random_hex() {
        let a = boot_id();
        assert_eq!(a.len(), 16);
        assert!(
            a.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_ne!(a, boot_id(), "two starts in the same second differ");
    }

    #[test]
    fn sends_hello_first() {
        let rig = rig();
        rig.outbox.send(Stream::Proc, proc_body());
        let mut h = connect(&rig);
        let hello = h.read_json();
        assert_eq!(hello["s"], "hello");
        assert_eq!(hello["v"], PROTOCOL_VERSION);
        assert!(hello["boot"].is_string());
        assert_eq!(hello["key"], TEST_KEY);
    }

    #[test]
    fn resends_unacked_after_reconnect() {
        let rig = rig();
        for _ in 0..3 {
            rig.outbox.send(Stream::Proc, proc_body());
        }
        let mut h = connect(&rig);
        handshake(&mut h, r#"{"proc":0}"#);
        for want in 1..=3 {
            assert_eq!(h.read_json()["n"], want);
        }
        drop(h);

        let mut h2 = connect(&rig);
        handshake(&mut h2, r#"{"proc":1}"#);
        assert_eq!(h2.read_json()["n"], 2);
        assert_eq!(h2.read_json()["n"], 3);
        h2.r.get_ref()
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut extra = String::new();
        let e = h2.r.read_line(&mut extra).unwrap_err();
        assert!(
            matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
            ),
            "unexpected extra line {extra:?}"
        );
    }

    #[test]
    fn ack_drains_queue_and_reports_what() {
        let rig = rig();
        for _ in 0..3 {
            rig.outbox.send(Stream::Proc, proc_body());
        }
        let mut h = connect(&rig);
        handshake(&mut h, "{}");
        for _ in 0..3 {
            h.read_json();
        }
        assert_eq!(rig.outbox.queued(), 3);
        assert!(rig.outbox.connected());
        h.say(r#"{"c":"ack","seen":{"proc":3},"what":"x"}"#);
        assert!(rig.outbox.wait_drained(T));
        assert!(rig.outbox.wait_ack("x", T));
        assert_eq!(rig.outbox.queued(), 0);
    }

    #[test]
    fn ctl_and_hb_are_never_resent() {
        let rig = rig();
        let mut h = connect(&rig);
        handshake(&mut h, "{}");
        let ob = &rig.outbox;
        let wait_conn = Instant::now() + T;
        while !ob.connected() && Instant::now() < wait_conn {
            thread::sleep(Duration::from_millis(5));
        }
        ob.send_raw(Out::Hb {
            uptime_s: 1,
            queued: 0,
        });
        ob.send_raw(Out::Ctl(CtlLine {
            event: "e".into(),
            stream: None,
            count: None,
            at: "T".into(),
        }));
        assert_eq!(h.read_json()["s"], "hb");
        assert_eq!(h.read_json()["s"], "ctl");
        drop(h);

        let mut h2 = connect(&rig);
        handshake(&mut h2, "{}");
        ob.send(Stream::Sys, "{\"s\":\"sys\",\"n\":0}".into());
        let next = h2.read_json();
        assert_eq!(next["s"], "sys", "hb/ctl must not be replayed: {next}");
    }

    #[test]
    fn sync_runs_handler_then_sends_synced() {
        let rig = rig();
        let (tx, rx) = mpsc::channel();
        rig.outbox.set_sync_handler(Box::new(move || {
            let _ = tx.send(());
        }));
        let mut h = connect(&rig);
        handshake(&mut h, "{}");
        h.say(r#"{"c":"sync"}"#);
        rx.recv_timeout(T).unwrap();
        let ctl = h.read_json();
        assert_eq!(ctl["s"], "ctl");
        assert_eq!(ctl["event"], "synced");
    }

    #[test]
    fn events_from_sync_handler_precede_synced() {
        let rig = rig();
        let ob = Arc::clone(&rig.outbox);
        rig.outbox.set_sync_handler(Box::new(move || {
            ob.send(Stream::Proc, proc_body());
        }));
        let mut h = connect(&rig);
        handshake(&mut h, "{}");
        h.say(r#"{"c":"sync"}"#);
        assert_eq!(h.read_json()["s"], "proc");
        let ctl = h.read_json();
        assert_eq!(ctl["event"], "synced");
    }

    #[test]
    fn host_seen_beyond_ours_is_clamped() {
        let rig = rig();
        let mut h = connect(&rig);
        handshake(&mut h, r#"{"proc":99}"#);
        while !rig.outbox.connected() {
            thread::sleep(Duration::from_millis(5));
        }
        rig.outbox.send(Stream::Proc, proc_body());
        assert_eq!(h.read_json()["n"], 1);
    }

    #[test]
    fn overflow_while_disconnected_is_reported_after_connect() {
        let outbox = Outbox::with_capacity(20);
        outbox.send(Stream::Proc, "{\"n\":0,\"a\":1}".into());
        outbox.send(Stream::Proc, "{\"n\":0,\"a\":2}".into());
        let (tx, rx) = mpsc::channel::<UnixStream>();
        let ob = Arc::clone(&outbox);
        thread::spawn(move || {
            run(ob, Some(TEST_KEY.into()), move || {
                rx.recv()
                    .map_err(|_| io::Error::from(io::ErrorKind::NotConnected))
            })
        });
        let rig = Rig { outbox, inject: tx };
        let mut h = connect(&rig);
        handshake(&mut h, "{}");
        let line = h.read_json();
        assert_eq!(line["n"], 2);
        let ctl = h.read_json();
        assert_eq!(ctl["event"], "gap");
        assert_eq!(ctl["stream"], "proc");
        assert!(ctl["count"].as_u64().unwrap() >= 1);
    }

    #[test]
    fn wait_room_counts_the_line_number_the_queue_writes() {
        // Nine lines of `len` bytes (n 1..9 is as long as the `"n":0`
        // placeholder), then room for exactly one more `len`-byte line:
        // line 10 is stored as `"n":10`, one byte longer, so it does not fit.
        let body = "{\"n\":0,\"a\":1}".to_string();
        let len = body.len();
        let outbox = Outbox::with_capacity(len * 10);
        for _ in 0..9 {
            outbox.send(Stream::Ksym, body.clone());
        }
        let short = Duration::from_millis(50);
        assert!(!outbox.wait_room(Stream::Ksym, len, short));
        // A ring one byte larger takes it.
        let outbox = Outbox::with_capacity(len * 10 + 1);
        for _ in 0..9 {
            outbox.send(Stream::Ksym, body.clone());
        }
        assert!(outbox.wait_room(Stream::Ksym, len, short));
        outbox.send(Stream::Ksym, body);
        assert_eq!(outbox.pending_gaps(), 0);
        assert_eq!(outbox.queued(), 10);
    }

    #[test]
    fn backoff_doubles_to_cap_and_resets() {
        let mut b = Backoff::new();
        let got: Vec<u64> = (0..7).map(|_| b.next().as_millis() as u64).collect();
        assert_eq!(got, [250, 500, 1000, 2000, 4000, 5000, 5000]);
        b.reset();
        assert_eq!(b.next(), Duration::from_millis(250));
    }
}
