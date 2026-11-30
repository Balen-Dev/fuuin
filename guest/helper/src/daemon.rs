//! Daemon start-up: shared state plus the sender, control, heartbeat,
//! kallsyms, process, file and syscall threads. The daemon has no console; it never prints.

use std::io;
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::proto::Out;
use crate::sample::Rule;
use crate::sender::{self, Outbox};
use crate::tree::Pids;
use crate::{audit, clock, control, files, key, ksyms, procs, ready};

/// The host side listens on this vsock port.
const HOST_PORT: u32 = 5100;
const HEARTBEAT: Duration = Duration::from_secs(5);

/// Opens a vsock stream to the host (CID 2) and hands it to the sender as a
/// `UnixStream`: both are plain connected stream sockets, and the sender only
/// reads, writes, clones and shuts it down.
fn connect_host() -> io::Result<UnixStream> {
    // SAFETY: plain syscall with integer arguments.
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` was just returned by socket(2) and is owned by nobody else;
    // the stream closes it on every path from here.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    // SAFETY: an all-zero `sockaddr_vm` is valid (it zeroes the reserved bytes).
    let mut sa: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    sa.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    sa.svm_cid = libc::VMADDR_CID_HOST;
    sa.svm_port = HOST_PORT;
    // SAFETY: `sa` is a valid `sockaddr_vm` of the stated length.
    let rc = unsafe {
        libc::connect(
            fd,
            (&raw const sa).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(stream)
}

/// Realtime seconds now. The sample rule's boot reference: anything whose
/// inode changed at or after daemon start is new. The daemon starts from init
/// before any workload, and the image's own files carry build-time ctimes.
fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

/// A named thread; failure is returned, never a panic.
fn spawn(name: &str, f: impl FnOnce() + Send + 'static) -> io::Result<()> {
    thread::Builder::new()
        .name(name.to_string())
        .spawn(f)
        .map(drop)
}

/// Starts every thread, then parks forever. Returns 1 only if the sender
/// thread cannot start.
pub fn run() -> i32 {
    let boot_ctime = now_secs();
    let self_pid = std::process::id();
    let outbox = Outbox::new();
    let pids = Arc::new(Mutex::new(Pids::new()));
    let rule = Arc::new(Rule::new(boot_ctime));
    let stop = Arc::new(AtomicBool::new(false));

    // The session key, read and removed before anything else runs: the
    // helper starts before the console login, so no user can race it. Without
    // it the host refuses the hello; the helper still runs and retries.
    let key = key::take_key(Path::new(key::KEY_PATH));

    // The host's `sync` must reach the disk before the sender acks it.
    outbox.set_sync_handler(Box::new(control::sync_disk));
    let o = Arc::clone(&outbox);
    // Without the sender nothing reaches the host: the one fatal failure.
    if spawn("sender", move || sender::run(o, key, connect_host)).is_err() {
        return 1;
    }

    // The rest degrade on their own: a missing control socket only costs the
    // flush handshake, a missing heartbeat or process thread only that data.
    let (o, s) = (Arc::clone(&outbox), Arc::clone(&stop));
    let _ = spawn("control", move || {
        let _ = control::serve(o, s);
    });

    let o = Arc::clone(&outbox);
    let _ = spawn("heartbeat", move || {
        loop {
            thread::sleep(HEARTBEAT);
            o.send_raw(Out::Hb {
                uptime_s: clock::uptime_s(),
                queued: o.queued(),
            });
        }
    });

    // Kernel symbols first: read once, before the console login.
    let (o, s) = (Arc::clone(&outbox), Arc::clone(&stop));
    let _ = spawn("ksyms", move || ksyms::run(o, s));

    // The watchers each signal once set up; a watcher that fails to start
    // drops its signal, which counts as one.
    let (signals, ready_rx) = ready::signals(3);
    let mut signals = signals.into_iter();
    let mut next = || signals.next().expect("three signals");

    let (o, p, s, r) = (
        Arc::clone(&outbox),
        Arc::clone(&pids),
        Arc::clone(&stop),
        next(),
    );
    let _ = spawn("procs", move || procs::run(o, p, rule, self_pid, s, r));

    let (o, p, s, r) = (
        Arc::clone(&outbox),
        Arc::clone(&pids),
        Arc::clone(&stop),
        next(),
    );
    let _ = spawn("files", move || files::run(o, p, self_pid, s, r));

    let (o, r) = (Arc::clone(&outbox), next());
    let _ = spawn("audit", move || audit::run(o, pids, self_pid, stop, r));

    // The guest init holds the console login until the marker exists, or
    // its own wait is over: written after the watchers, or after
    // READY_WAIT, whichever comes first.
    ready::wait(&ready_rx, 3, ready::READY_WAIT);
    let _ = ready::mark(Path::new(ready::READY_PATH));
    ready::clear_after(Path::new(ready::READY_PATH), ready::MARK_TTL);

    loop {
        thread::park();
    }
}
