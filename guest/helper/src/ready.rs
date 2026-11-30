//! Readiness of the watchers. The guest init starts the console login only
//! once the process, file and audit watchers are set up (or gave up), so a
//! command typed at the first prompt is not missed by them.
use std::io;
use std::path::Path;
use std::sync::mpsc::{Receiver, Sender};
use std::time::{Duration, Instant};

/// Written once the watchers are ready, or once [`READY_WAIT`] is over.
pub const READY_PATH: &str = "/run/sysmond.ready";
/// Longest the daemon waits for the watchers before writing the marker.
pub const READY_WAIT: Duration = Duration::from_secs(5);

/// One watcher's "set up", signalled once: by [`Ready::done`], or when it
/// is dropped (a watcher that returns early, panics, or never started).
pub struct Ready(Option<Sender<()>>);

impl Ready {
    pub fn done(&mut self) {
        if let Some(tx) = self.0.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for Ready {
    fn drop(&mut self) {
        self.done();
    }
}

/// `n` signals and the receiver that counts them.
pub fn signals(n: usize) -> (Vec<Ready>, Receiver<()>) {
    let (tx, rx) = std::sync::mpsc::channel();
    ((0..n).map(|_| Ready(Some(tx.clone()))).collect(), rx)
}

/// Waits until `n` signals arrived or `timeout` passed. Returns how many
/// arrived.
pub fn wait(rx: &Receiver<()>, n: usize, timeout: Duration) -> usize {
    let deadline = Instant::now() + timeout;
    let mut got = 0;
    while got < n {
        let Some(left) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        match rx.recv_timeout(left) {
            Ok(()) => got += 1,
            Err(_) => break,
        }
    }
    got
}

/// How long the marker stays before the daemon removes it: longer than the
/// guest init waits for it (6 s).
pub const MARK_TTL: Duration = Duration::from_secs(10);

/// Sleeps `delay`, then removes the marker (a missing one is fine). The
/// daemon removes it, not init: a command that names a file created after
/// boot is taken for the sample by the sample rule.
pub fn clear_after(path: &Path, delay: Duration) {
    std::thread::sleep(delay);
    let _ = std::fs::remove_file(path);
}

/// Creates the marker file (an existing one is replaced).
pub fn mark(path: &Path) -> io::Result<()> {
    std::fs::write(path, b"")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_done_ends_the_wait_at_once() {
        let (mut r, rx) = signals(3);
        for x in &mut r {
            x.done();
        }
        let start = Instant::now();
        assert_eq!(wait(&rx, 3, Duration::from_secs(5)), 3);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn done_twice_counts_once() {
        let (mut r, rx) = signals(2);
        r[0].done();
        r[0].done();
        assert_eq!(wait(&rx, 2, Duration::from_millis(100)), 1);
    }

    #[test]
    fn a_dropped_watcher_counts_as_ready() {
        let (r, rx) = signals(2);
        drop(r);
        assert_eq!(wait(&rx, 2, Duration::from_secs(5)), 2);
    }

    #[test]
    fn a_watcher_still_setting_up_times_out() {
        let (mut r, rx) = signals(2);
        r[0].done();
        let start = Instant::now();
        assert_eq!(wait(&rx, 2, Duration::from_millis(150)), 1);
        assert!(start.elapsed() >= Duration::from_millis(150));
    }

    #[test]
    fn a_signal_from_another_thread_is_waited_for() {
        let (mut r, rx) = signals(1);
        let mut one = r.pop().unwrap();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            one.done();
        });
        assert_eq!(wait(&rx, 1, Duration::from_secs(5)), 1);
        t.join().unwrap();
    }

    #[test]
    fn clear_after_removes_the_marker() {
        let p = std::env::temp_dir().join(format!("sysmond-clear-{}", std::process::id()));
        mark(&p).unwrap();
        clear_after(&p, Duration::from_millis(20));
        assert!(!p.exists());
        clear_after(&p, Duration::ZERO);
    }

    #[test]
    fn mark_writes_the_file() {
        let p = std::env::temp_dir().join(format!("sysmond-ready-{}", std::process::id()));
        let _ = std::fs::remove_file(&p);
        mark(&p).unwrap();
        assert!(p.is_file());
        mark(&p).unwrap();
        std::fs::remove_file(&p).unwrap();
    }
}
