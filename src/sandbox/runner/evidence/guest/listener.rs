//! The host end of the vsock channel: a Unix socket in the jail that
//! Firecracker connects the guest's port 5100 to.
//!
//! One thread accepts and reads. A new connection replaces the current one
//! (which is closed). The first line must be a hello: with `v == 1` the
//! host answers with its own hello carrying the last `n` it took per
//! stream, so the helper resends only what is missing; another version is
//! noted and only `hb` and `ctl` lines are read from it. Stream lines go to
//! the [`Writer`]; acks go back every [`ACK_EVERY_LINES`] lines or
//! [`ACK_EVERY`], whichever comes first. Nothing the guest sends can make
//! the thread panic or grow without bound.

#[cfg(test)]
use super::PROCESSES_FILE;
use super::hooks::GuestHandle;
#[cfg(test)]
use super::lines::MAX_LINE;
use super::lines::{self, Parsed, Stream};
use super::summary::{
    Connection, GuestSummary, Heartbeat, MAX_BOOTS, MAX_CONNECTIONS, MAX_DEGRADED,
    MAX_DEGRADED_LEN, MAX_UNKNOWN_CTL,
};
use super::writer::{Outcome, Writer};
use crate::clock::now_secs;
use crate::sandbox::runner::evidence::Evidence;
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
/// How long a write to the guest may stall.
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);
/// Poll timeout: bounds how late a stop or an ack is.
const POLL_MS: libc::c_int = 100;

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
    pub fn start(
        ev: &Evidence,
        path: &Path,
        owner: Option<(u32, u32)>,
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
            generations: 0,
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

/// Where a connection is in its handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// No line yet; the first must be a hello.
    AwaitHello,
    /// A v1 hello was answered.
    Speaking,
    /// Another version: only `hb` and `ctl` are read.
    Foreign,
}

struct Conn {
    stream: UnixStream,
    /// This connection's number in the [`GuestHandle`].
    generation: u64,
    /// Bytes of the line being read.
    buf: Vec<u8>,
    /// The current line passed [`lines::MAX_LINE`]: drop up to its newline.
    discarding: bool,
    phase: Phase,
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
    /// Connections accepted so far (the last generation handed out).
    generations: u64,
}

impl Reader {
    fn run(mut self, listener: UnixListener, stop: &AtomicBool) -> GuestSummary {
        let mut chunk = vec![0u8; 16 * 1024];
        while !stop.load(Ordering::SeqCst) {
            let mut pfds = [
                libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.conn.as_ref().map_or(-1, |c| c.stream.as_raw_fd()),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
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
            if ready(&pfds[0]) {
                self.accept_all(&listener);
            }
            if ready(&pfds[1]) && self.conn.is_some() {
                self.read_some(&mut chunk);
            }
            self.maybe_ack(false);
        }
        self.maybe_ack(true);
        self.sum.ended_connected = self.conn.is_some();
        self.close("");
        drop(listener);
        self.into_summary()
    }

    fn accept_all(&mut self, listener: &UnixListener) {
        loop {
            match listener.accept() {
                Ok((s, _)) => self.adopt(s),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                // WouldBlock, or an error on one connection attempt.
                Err(_) => return,
            }
        }
    }

    /// Makes `s` the current connection, closing the old one.
    fn adopt(&mut self, s: UnixStream) {
        self.close("");
        let prepared = s
            .set_nonblocking(false)
            .and_then(|()| s.set_write_timeout(Some(WRITE_TIMEOUT)))
            .and_then(|()| s.set_read_timeout(Some(Duration::from_millis(POLL_MS as u64))))
            .and_then(|()| s.try_clone());
        let Ok(writer_half) = prepared else {
            return;
        };
        let now = now_secs();
        if !self.sum.connections.is_empty() || self.sum.reconnects > 0 {
            self.sum.reconnects += 1;
        }
        let slot = if self.sum.connections.len() < MAX_CONNECTIONS {
            self.sum.connections.push(Connection {
                connected: now,
                disconnected: None,
                version: None,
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
            phase: Phase::AwaitHello,
            bad: 0,
            slot,
            since_ack: 0,
            last_ack: Instant::now(),
            acked: Default::default(),
        });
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
        let mut data = &chunk[..n];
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
        if c.phase == Phase::AwaitHello {
            return self.close("a guest connection did not start with a hello; it was closed");
        }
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
        let Some(phase) = self.conn.as_ref().map(|c| c.phase) else {
            return;
        };
        let now = now_secs();
        match (phase, parsed) {
            (Phase::AwaitHello, Parsed::Hello(h)) => self.hello(h),
            (Phase::AwaitHello, _) => {
                self.close("a guest connection did not start with a hello; it was closed");
            }
            (_, Parsed::Hb(hb)) => {
                self.sum.last_heartbeat = Some(Heartbeat {
                    at: now,
                    uptime_s: hb.uptime_s,
                    queued: hb.queued,
                });
            }
            (_, Parsed::Ctl(c)) => self.ctl(c),
            // A second hello on one connection means nothing.
            (_, Parsed::Hello(_)) => {}
            (Phase::Foreign, _) => {}
            (Phase::Speaking, rec) => {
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

    fn hello(&mut self, h: lines::Hello) {
        let Some(c) = self.conn.as_mut() else {
            return;
        };
        if let Some(conn) = c.slot.and_then(|i| self.sum.connections.get_mut(i)) {
            conn.version = Some(h.v);
        }
        // A foreign version is noted from `connections` by the summary.
        if h.v != PROTOCOL_VERSION {
            c.phase = Phase::Foreign;
            return;
        }
        c.phase = Phase::Speaking;
        self.sum.helper = Some(h.helper.into_string());
        let boot = h.boot.into_string();
        if self.sum.boots.len() < MAX_BOOTS && !self.sum.boots.contains(&boot) {
            self.sum.boots.push(boot.clone());
        }
        self.sum.boot = Some(boot);
        let seen = self.writer.last_n();
        let reply = serde_json::json!({ "c": "hello", "seen": seen }).to_string();
        let generation = c.generation;
        self.handle.state().seen = seen;
        // Written first, marked after: nothing else goes out before it.
        let sent = self.handle.send_on(generation, &reply);
        if sent {
            let mut st = self.handle.state();
            if st.generation == generation {
                st.hello_sent = true;
            }
        }
        if sent {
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
                self.handle.state().push_event("shutdown");
            }
            "synced" => {
                ctl.synced += 1;
                self.handle.state().push_event("synced");
            }
            "gap" => {
                let e = ctl.gap.entry(stream).or_default();
                *e = e.saturating_add(c.count.unwrap_or(0));
            }
            "overflow" => *ctl.overflow.entry(stream).or_default() += 1,
            "unavailable" => {
                if !ctl.unavailable.contains(&stream) {
                    ctl.unavailable.push(stream);
                }
            }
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
            other => {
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
        if c.phase != Phase::Speaking {
            return;
        }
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

    fn into_summary(self) -> GuestSummary {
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
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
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
        /// Sends the hello and returns the host's reply.
        fn hello(&mut self) -> serde_json::Value {
            self.say(r#"{"s":"hello","v":1,"helper":"0.1.0","boot":"2026-11-23T10:00:00Z"}"#);
            self.read_json()
        }
        fn proc(&mut self, n: u64) {
            self.say(&format!(
                r#"{{"s":"proc","guest_t":"T","n":{n},"event":"start","pid":{n},"ppid":1,"uid":0,"gid":0,"exe":"/x","cmd":[],"cwd":"/","sample":true}}"#
            ));
        }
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
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None).unwrap();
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

    #[test]
    fn second_connection_replaces_the_first() {
        let t = tmp("replace");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None).unwrap();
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
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None).unwrap();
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
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None).unwrap();
        let mut a = Guest::connect(&sock(&t));
        a.proc(1);
        let mut rest = String::new();
        assert_eq!(a.r.read_line(&mut rest).unwrap_or(0), 0, "{rest:?}");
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
        b.say(r#"{"s":"hb","uptime_s":9,"queued":1}"#);
        b.proc(1);
        wait_proc(&ch, 1);
        let sum = ch.finish();
        assert_eq!(sum.bad_lines, 2);
        assert_eq!(sum.ctl.overflow.get("proc"), Some(&1));
        assert_eq!(sum.ctl.gap.get("file"), Some(&7));
        assert_eq!(sum.ctl.unknown, ["brand-new"]);
        assert_eq!(sum.last_heartbeat.map(|h| h.uptime_s), Some(9));
        assert!(
            sum.notes.iter().any(|n| n.contains("hello")),
            "{:?}",
            sum.notes
        );
    }

    #[test]
    fn acks_taken_lines_and_sync_waits_for_the_hello() {
        let t = tmp("ack");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None).unwrap();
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
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None).unwrap();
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
        let e = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None)
            .err()
            .expect("a regular file must not be replaced");
        assert_eq!(e.kind(), ErrorKind::AlreadyExists);
        assert_eq!(fs::read(sock(&t)).unwrap(), b"keep");
        // A stale socket, though, is replaced.
        fs::remove_file(sock(&t)).unwrap();
        drop(std::os::unix::net::UnixListener::bind(sock(&t)).unwrap());
        GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None)
            .unwrap()
            .finish();
    }

    #[test]
    fn finish_without_a_guest_leaves_no_files() {
        let t = tmp("none");
        let ch = GuestChannel::start(t.ev.as_ref().unwrap(), &sock(&t), None).unwrap();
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
}
