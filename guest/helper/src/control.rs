//! The control socket and the `--flush` shutdown handshake.
//!
//! Init's shutdown path runs `sysmond --flush`, which asks the daemon over
//! `/run/sysmond.sock` to request one final memory checkpoint from the host,
//! wait for the host's ack, sync the disk and drain the queues. One request
//! line, one reply line, per connection.

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use crate::clock;
use crate::proto::{CtlLine, Out};
use crate::sender::Outbox;

const SOCKET_PATH: &str = "/run/sysmond.sock";
/// How long the host has to ack the shutdown checkpoint request.
const SHUTDOWN_ACK_TIMEOUT: Duration = Duration::from_secs(20);
/// The whole flush must finish inside this; the drain gets what the ack left.
const FLUSH_BUDGET: Duration = Duration::from_secs(23);
/// Client read timeout: a little under init's `timeout 25`.
const CLIENT_TIMEOUT: Duration = Duration::from_secs(24);
/// A client that connects and says nothing must not wedge the accept loop.
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(5);

#[cfg(test)]
static TEST_PATH: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

#[cfg(not(test))]
fn socket_path() -> PathBuf {
    PathBuf::from(SOCKET_PATH)
}

#[cfg(test)]
fn socket_path() -> PathBuf {
    TEST_PATH
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_else(|| PathBuf::from(SOCKET_PATH))
}

/// Flushes filesystem buffers. `sync(2)` takes no arguments and cannot fail.
#[cfg(not(test))]
pub fn sync_disk() {
    // SAFETY: no pointers or preconditions; the call only schedules writeback.
    unsafe { libc::sync() }
}

/// Unit tests must not depend on the host disk's writeback latency (a real
/// `sync(2)` in the Docker VM can take seconds).
#[cfg(test)]
pub fn sync_disk() {}

fn ctl(event: &str) -> Out {
    Out::Ctl(CtlLine {
        event: event.to_string(),
        stream: None,
        count: None,
        at: clock::guest_now(),
    })
}

/// Binds the control socket (0600) and serves requests until `stop` is set.
/// `stop` is checked after each connection, so wake the loop with one.
pub fn serve(outbox: Arc<Outbox>, stop: Arc<AtomicBool>) -> io::Result<()> {
    let path = socket_path();
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    while !stop.load(Ordering::SeqCst) {
        let Ok((conn, _)) = listener.accept() else {
            // Persistent errors (EMFILE) must not spin the CPU.
            thread::sleep(Duration::from_millis(50));
            continue;
        };
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let _ = handle(&outbox, conn);
    }
    let _ = std::fs::remove_file(&path);
    Ok(())
}

fn handle(outbox: &Arc<Outbox>, conn: UnixStream) -> io::Result<()> {
    conn.set_read_timeout(Some(REQUEST_READ_TIMEOUT))?;
    let mut req = String::new();
    BufReader::new(&conn).read_line(&mut req)?;
    let reply = match req.trim() {
        "flush" => {
            do_flush(outbox);
            "ok"
        }
        "sync" => {
            sync_disk();
            outbox.send_raw(ctl("synced"));
            "synced"
        }
        _ => "err unknown request",
    };
    (&conn).write_all(format!("{reply}\n").as_bytes())
}

fn do_flush(outbox: &Arc<Outbox>) {
    let start = Instant::now();
    if outbox.connected() {
        // Only an ack to this request counts, not one left over from an
        // earlier flush in this boot. An earlier ack still in flight (in
        // the socket or the inbox, applied after this) can still answer
        // it: telling them apart needs request ids in the protocol.
        outbox.forget_ack("shutdown");
        outbox.send_raw(ctl("shutdown"));
        outbox.wait_ack("shutdown", SHUTDOWN_ACK_TIMEOUT);
    }
    sync_disk();
    if outbox.connected() {
        outbox.wait_drained(FLUSH_BUDGET.saturating_sub(start.elapsed()));
    }
}

/// The `--flush` client. Always returns 0: a dead daemon must not hold up
/// shutdown, so with no socket it syncs the disk itself and returns at once.
pub fn flush() -> i32 {
    match request("flush") {
        Ok(r) if r == "ok" => {}
        _ => sync_disk(),
    }
    0
}

fn request(line: &str) -> io::Result<String> {
    let mut conn = UnixStream::connect(socket_path())?;
    conn.set_read_timeout(Some(CLIENT_TIMEOUT))?;
    conn.write_all(format!("{line}\n").as_bytes())?;
    let mut reply = String::new();
    BufReader::new(&conn).read_line(&mut reply)?;
    Ok(reply.trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::Stream;
    use crate::sender;
    use std::sync::mpsc;

    const T: Duration = Duration::from_secs(5);
    /// Tests share the global socket path override.
    static SERIAL: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn temp_sock(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("sysmond-{tag}-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&p);
        p
    }

    fn set_path(p: &std::path::Path) {
        *TEST_PATH.lock().unwrap() = Some(p.to_path_buf());
    }

    #[test]
    fn flush_without_daemon_returns_quickly() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        set_path(&temp_sock("none"));
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || tx.send(flush()).unwrap());
        let code = rx
            .recv_timeout(Duration::from_secs(1))
            .expect("flush blocked");
        assert_eq!(code, 0);
    }

    fn flush_against_fake_server(tag: &str, reply: Option<&'static str>) {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let path = temp_sock(tag);
        set_path(&path);
        let listener = UnixListener::bind(&path).unwrap();
        thread::spawn(move || {
            let (conn, _) = listener.accept().unwrap();
            let mut req = String::new();
            BufReader::new(&conn).read_line(&mut req).unwrap();
            assert_eq!(req.trim(), "flush");
            if let Some(r) = reply {
                (&conn).write_all(r.as_bytes()).unwrap();
            }
            // Dropping the connection closes it: EOF when there is no reply.
        });
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || tx.send(flush()).unwrap());
        let code = rx
            .recv_timeout(Duration::from_secs(1))
            .expect("flush blocked");
        assert_eq!(code, 0);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn flush_syncs_when_reply_is_not_ok() {
        flush_against_fake_server("err", Some("err boom\n"));
    }

    #[test]
    fn flush_syncs_when_daemon_closes_without_reply() {
        flush_against_fake_server("eof", None);
    }

    fn read_json(r: &mut BufReader<UnixStream>) -> serde_json::Value {
        let mut l = String::new();
        r.read_line(&mut l).expect("host read");
        serde_json::from_str(&l).unwrap_or_else(|e| panic!("bad line {l:?}: {e}"))
    }

    #[test]
    fn flush_triggers_shutdown_then_drains() {
        let _g = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        let path = temp_sock("flush");
        set_path(&path);

        // A real Outbox and sender over a socketpair; this thread is the host.
        let outbox = Outbox::new();
        let (tx, rx) = mpsc::channel::<UnixStream>();
        let ob = Arc::clone(&outbox);
        thread::spawn(move || {
            sender::run(ob, None, move || {
                rx.recv()
                    .map_err(|_| io::Error::from(io::ErrorKind::NotConnected))
            })
        });
        let (guest, host) = UnixStream::pair().unwrap();
        host.set_read_timeout(Some(T)).unwrap();
        tx.send(guest).unwrap();
        let mut hw = host.try_clone().unwrap();
        let mut hr = BufReader::new(host);
        let _hello = read_json(&mut hr);
        hw.write_all(b"{\"c\":\"hello\",\"seen\":{}}\n").unwrap();
        while !outbox.connected() {
            thread::sleep(Duration::from_millis(5));
        }

        // One unacked event, so draining has something to wait for.
        outbox.send(Stream::Proc, "{\"n\":0}".to_string());
        assert_eq!(read_json(&mut hr)["n"], 1);

        let stop = Arc::new(AtomicBool::new(false));
        let (ob2, st2) = (Arc::clone(&outbox), Arc::clone(&stop));
        thread::spawn(move || serve(ob2, st2));
        // bind creates the file before the chmod; wait for the final mode.
        let deadline = Instant::now() + T;
        let mode = || {
            std::fs::metadata(&path)
                .map(|m| m.permissions().mode() & 0o777)
                .ok()
        };
        while mode() != Some(0o600) {
            assert!(Instant::now() < deadline, "socket never became 0600");
            thread::sleep(Duration::from_millis(5));
        }

        let (dtx, drx) = mpsc::channel();
        thread::spawn(move || dtx.send(flush()).unwrap());

        let ctl_line = read_json(&mut hr);
        assert_eq!(ctl_line["s"], "ctl");
        assert_eq!(ctl_line["event"], "shutdown");

        // Ack the checkpoint: the client must still wait for the drain.
        hw.write_all(b"{\"c\":\"ack\",\"what\":\"shutdown\"}\n")
            .unwrap();
        assert!(drx.recv_timeout(Duration::from_millis(400)).is_err());
        hw.write_all(b"{\"c\":\"ack\",\"seen\":{\"proc\":1}}\n")
            .unwrap();
        assert_eq!(drx.recv_timeout(T).expect("flush never finished"), 0);

        stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&path);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn second_flush_waits_for_a_fresh_ack() {
        // A real Outbox and sender over a socketpair; this thread is the host.
        let outbox = Outbox::new();
        let (tx, rx) = mpsc::channel::<UnixStream>();
        let ob = Arc::clone(&outbox);
        thread::spawn(move || {
            sender::run(ob, None, move || {
                rx.recv()
                    .map_err(|_| io::Error::from(io::ErrorKind::NotConnected))
            })
        });
        let (guest, host) = UnixStream::pair().unwrap();
        host.set_read_timeout(Some(T)).unwrap();
        tx.send(guest).unwrap();
        let mut hw = host.try_clone().unwrap();
        let mut hr = BufReader::new(host);
        let _hello = read_json(&mut hr);
        hw.write_all(b"{\"c\":\"hello\",\"seen\":{}}\n").unwrap();
        while !outbox.connected() {
            thread::sleep(Duration::from_millis(5));
        }
        // An ack left over from an earlier flush (the host acked twice),
        // then a marker that proves it was applied.
        hw.write_all(b"{\"c\":\"ack\",\"what\":\"shutdown\"}\n")
            .unwrap();
        hw.write_all(b"{\"c\":\"ack\",\"what\":\"m\"}\n").unwrap();
        assert!(outbox.wait_ack("m", T));

        let (dtx, drx) = mpsc::channel();
        let ob = Arc::clone(&outbox);
        thread::spawn(move || {
            do_flush(&ob);
            dtx.send(()).unwrap();
        });
        assert_eq!(read_json(&mut hr)["event"], "shutdown");
        assert!(
            drx.recv_timeout(Duration::from_millis(400)).is_err(),
            "flush returned on the stale ack"
        );
        hw.write_all(b"{\"c\":\"ack\",\"what\":\"shutdown\"}\n")
            .unwrap();
        drx.recv_timeout(T).expect("flush never finished");
    }
}
