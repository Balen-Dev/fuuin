//! The process thread: subscribes to the kernel's process connector and turns
//! fork/exec/exit/uid events into `proc` lines.
//!
//! Processes are tracked by tgid; events for non-leader threads are dropped.
//! The helper itself and everything it starts are never reported.
//!
//! Wire layout (include/uapi/linux/connector.h and cn_proc.h, kernel 6.1,
//! aarch64 little-endian, all fields native-endian). A datagram is an
//! `nlmsghdr` (see `nl`) whose payload is:
//!
//! `struct cn_msg` (20 bytes): `struct cb_id { u32 idx @0; u32 val @4 }`,
//! `u32 seq @8, u32 ack @12, u16 len @16, u16 flags @18`, data @20.
//!
//! `struct proc_event` (40 bytes) at cn_msg data: `u32 what @0, u32 cpu @4,
//! u64 timestamp_ns @8` (declared `aligned(8)`, already 8-aligned), then the
//! `event_data` union @16, offsets below relative to the union:
//! - fork: `parent_pid @0, parent_tgid @4, child_pid @8, child_tgid @12`
//! - exec: `process_pid @0, process_tgid @4`
//! - id:   `process_pid @0, process_tgid @4, r.ruid|rgid @8, e.euid|egid @12`
//! - exit: `process_pid @0, process_tgid @4, exit_code @8, exit_signal @12,
//!   parent_pid @16, parent_tgid @20`
//!
//! The largest union members (exit, comm) are 24 bytes, so
//! `sizeof(proc_event)` is 16 + 24 = 40 and the kernel always sends that much.

use std::collections::HashMap;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::clock;
use crate::nl;
use crate::proto::{self, CtlLine, Out, ProcLine, Stream};
use crate::sample::Rule;
use crate::sender::Outbox;
use crate::tree::{self, Pids};

/// `NETLINK_CONNECTOR` (netlink.h).
const NETLINK_CONNECTOR: i32 = 11;
/// `CN_IDX_PROC` / `CN_VAL_PROC` (connector.h); also the multicast group.
const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
/// `enum proc_cn_mcast_op` value that starts the event feed.
const PROC_CN_MCAST_LISTEN: u32 = 1;

/// `struct cn_msg` field offsets and size.
const CN_IDX: usize = 0;
const CN_VAL: usize = 4;
const CN_LEN: usize = 16;
const CN_MSG_SIZE: usize = 20;

/// `struct proc_event` offsets, relative to the start of cn_msg data.
const EV_WHAT: usize = 0;
const EV_DATA: usize = 16;
/// `sizeof(struct proc_event)` on 6.1.
const PROC_EVENT_SIZE: usize = 40;

/// `enum what` values (cn_proc.h).
const PROC_EVENT_FORK: u32 = 0x0000_0001;
const PROC_EVENT_EXEC: u32 = 0x0000_0002;
const PROC_EVENT_UID: u32 = 0x0000_0004;
const PROC_EVENT_GID: u32 = 0x0000_0040;
const PROC_EVENT_EXIT: u32 = 0x8000_0000;

/// Union member offsets (relative to `EV_DATA`) and the bytes each needs.
const FORK_PARENT_TGID: usize = 4;
const FORK_CHILD_PID: usize = 8;
const FORK_CHILD_TGID: usize = 12;
const FORK_SIZE: usize = 16;
const EXEC_PID: usize = 0;
const EXEC_TGID: usize = 4;
const EXEC_SIZE: usize = 8;
const ID_PID: usize = 0;
const ID_TGID: usize = 4;
const ID_REAL: usize = 8;
const ID_EFFECTIVE: usize = 12;
const ID_SIZE: usize = 16;
const EXIT_PID: usize = 0;
const EXIT_TGID: usize = 4;
const EXIT_CODE: usize = 8;
const EXIT_PARENT_TGID: usize = 20;
const EXIT_SIZE: usize = 24;

/// Caps on what one `start` line carries from `/proc/<pid>/cmdline`.
pub const MAX_CMD_WORDS: usize = 256;
pub const MAX_CMD_BYTES: usize = 8192;
/// Ancestry walks stop here (guards against a cycle from pid reuse).
const MAX_DEPTH: usize = 512;

/// One decoded connector event. Pids are kernel task ids; `tgid` is the
/// process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcEvent {
    Fork {
        parent_tgid: u32,
        child_pid: u32,
        child_tgid: u32,
    },
    Exec {
        pid: u32,
        tgid: u32,
    },
    /// Raw `task->exit_code` (a wait status) and the parent at exit time.
    Exit {
        pid: u32,
        tgid: u32,
        exit_code: u32,
        parent_tgid: u32,
    },
    Uid {
        pid: u32,
        tgid: u32,
        ruid: u32,
        euid: u32,
    },
    Gid {
        pid: u32,
        tgid: u32,
        rgid: u32,
        egid: u32,
    },
}

fn u32_at(buf: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

/// Decodes one `cn_msg` + `proc_event` (the payload of one nlmsghdr).
/// Anything else (another connector, the listen ack, comm/ptrace/sid
/// events, a short buffer) gives `None`.
pub fn parse_event(buf: &[u8]) -> Option<ProcEvent> {
    if buf.len() < CN_MSG_SIZE
        || u32_at(buf, CN_IDX) != CN_IDX_PROC
        || u32_at(buf, CN_VAL) != CN_VAL_PROC
    {
        return None;
    }
    let len = usize::from(u16::from_ne_bytes([buf[CN_LEN], buf[CN_LEN + 1]]));
    let data = &buf[CN_MSG_SIZE..];
    let data = &data[..len.min(data.len()).min(PROC_EVENT_SIZE)];
    if data.len() < EV_DATA {
        return None;
    }
    let what = u32_at(data, EV_WHAT);
    let ev = &data[EV_DATA..];
    let need = match what {
        PROC_EVENT_FORK => FORK_SIZE,
        PROC_EVENT_EXEC => EXEC_SIZE,
        PROC_EVENT_UID | PROC_EVENT_GID => ID_SIZE,
        PROC_EVENT_EXIT => EXIT_SIZE,
        _ => return None,
    };
    if ev.len() < need {
        return None;
    }
    Some(match what {
        PROC_EVENT_FORK => ProcEvent::Fork {
            parent_tgid: u32_at(ev, FORK_PARENT_TGID),
            child_pid: u32_at(ev, FORK_CHILD_PID),
            child_tgid: u32_at(ev, FORK_CHILD_TGID),
        },
        PROC_EVENT_EXEC => ProcEvent::Exec {
            pid: u32_at(ev, EXEC_PID),
            tgid: u32_at(ev, EXEC_TGID),
        },
        PROC_EVENT_UID => ProcEvent::Uid {
            pid: u32_at(ev, ID_PID),
            tgid: u32_at(ev, ID_TGID),
            ruid: u32_at(ev, ID_REAL),
            euid: u32_at(ev, ID_EFFECTIVE),
        },
        PROC_EVENT_GID => ProcEvent::Gid {
            pid: u32_at(ev, ID_PID),
            tgid: u32_at(ev, ID_TGID),
            rgid: u32_at(ev, ID_REAL),
            egid: u32_at(ev, ID_EFFECTIVE),
        },
        _ => ProcEvent::Exit {
            pid: u32_at(ev, EXIT_PID),
            tgid: u32_at(ev, EXIT_TGID),
            exit_code: u32_at(ev, EXIT_CODE),
            parent_tgid: u32_at(ev, EXIT_PARENT_TGID),
        },
    })
}

/// What `/proc/<pid>` said about a process; every field empty/`None` when it
/// had already gone.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub exe: String,
    pub cmd: Vec<String>,
    pub cwd: String,
    pub ppid: Option<u32>,
    /// Effective uid / gid.
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    /// A path that `stat` resolves to the running image even when `exe` has
    /// been deleted or replaced (`/proc/<pid>/exe`); checked by the sample rule.
    pub exe_link: Option<String>,
}

/// Known credentials per tracked process, to fill `uid`/`gid`/`from_uid`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cred {
    ruid: Option<u32>,
    euid: u32,
    gid: u32,
}

pub struct Creds {
    map: HashMap<u32, Cred>,
}

impl Creds {
    pub fn new() -> Self {
        Creds {
            map: HashMap::new(),
        }
    }

    fn set(&mut self, pid: u32, c: Cred) {
        if self.map.len() >= tree::MAX_ENTRIES && !self.map.contains_key(&pid) {
            // Bounded like the pid tree; losing one only drops a `from_uid`.
            if let Some(&k) = self.map.keys().next() {
                self.map.remove(&k);
            }
        }
        self.map.insert(pid, c);
    }
}

/// Splits `/proc/<pid>/cmdline` on NULs, capped at `MAX_CMD_WORDS` words and
/// `MAX_CMD_BYTES` bytes in all.
pub fn split_cmdline(raw: &[u8]) -> Vec<String> {
    let raw = &raw[..raw.len().min(MAX_CMD_BYTES)];
    let raw = raw.strip_suffix(b"\0").unwrap_or(raw);
    if raw.is_empty() {
        return Vec::new();
    }
    raw.split(|&b| b == 0)
        .take(MAX_CMD_WORDS)
        .map(|w| String::from_utf8_lossy(w).into_owned())
        .collect()
}

/// `(PPid, effective Uid, effective Gid)` from `/proc/<pid>/status`.
pub fn parse_status(s: &str) -> (Option<u32>, Option<u32>, Option<u32>) {
    let field = |key: &str, idx: usize| {
        s.lines()
            .find_map(|l| l.strip_prefix(key))
            .and_then(|v| v.split_whitespace().nth(idx))
            .and_then(|v| v.parse().ok())
    };
    (field("PPid:", 0), field("Uid:", 1), field("Gid:", 1))
}

/// Reads the real `/proc/<pid>`; any part that fails is left empty.
pub fn read_proc(pid: u32) -> Snapshot {
    let base = format!("/proc/{pid}");
    let link = |name: &str| {
        std::fs::read_link(format!("{base}/{name}"))
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    // The exe link first: a process that exits right after its exec loses
    // it (and its command line) with its memory, and the sample rule needs
    // it most.
    let exe = link("exe");
    let cmd = std::fs::read(format!("{base}/cmdline"))
        .map(|b| split_cmdline(&b))
        .unwrap_or_default();
    let (ppid, uid, gid) = std::fs::read_to_string(format!("{base}/status"))
        .map(|s| parse_status(&s))
        .unwrap_or_default();
    Snapshot {
        exe,
        cmd,
        cwd: link("cwd"),
        ppid,
        uid,
        gid,
        exe_link: Some(format!("{base}/exe")),
    }
}

/// `pid` is the helper or descends from it, as far as the tree knows.
pub(crate) fn is_ours(pids: &Pids, pid: u32, self_pid: u32) -> bool {
    let mut cur = pid;
    for _ in 0..MAX_DEPTH {
        if cur == self_pid {
            return true;
        }
        match pids.parent(cur) {
            Some(p) if p != 0 && p != cur => cur = p,
            _ => return false,
        }
    }
    false
}

/// Splits a wait status into `(code, signal)`: exactly one is set.
fn wait_status(status: u32) -> (Option<i32>, Option<i32>) {
    let sig = (status & 0x7f) as i32;
    if sig == 0 {
        (Some(((status >> 8) & 0xff) as i32), None)
    } else {
        (None, Some(sig))
    }
}

fn line(event: &str, pid: u32, ppid: u32, uid: u32, gid: u32, sample: bool) -> ProcLine {
    ProcLine {
        guest_t: clock::guest_now(),
        n: 0,
        event: event.to_string(),
        pid,
        ppid,
        uid,
        gid,
        exe: String::new(),
        cmd: Vec::new(),
        cwd: String::new(),
        code: None,
        signal: None,
        from_uid: None,
        sample,
        truncated: false,
    }
}

/// Applies one event to the tree and credentials, and builds its line, if
/// any. `reader` stands in for `/proc` reads (`read_proc` in the daemon).
pub fn emit_proc(
    event: ProcEvent,
    pids: &mut Pids,
    creds: &mut Creds,
    rule: &Rule,
    self_pid: u32,
    reader: &dyn Fn(u32) -> Snapshot,
) -> Option<ProcLine> {
    match event {
        ProcEvent::Fork {
            parent_tgid,
            child_pid,
            child_tgid,
        } => {
            // A new thread shares its process; only new processes are entries.
            if child_pid != child_tgid {
                return None;
            }
            pids.insert(
                child_tgid,
                parent_tgid,
                pids.exe(parent_tgid).unwrap_or_default().to_string(),
                pids.inherits(parent_tgid),
            );
            if let Some(&c) = creds.map.get(&parent_tgid) {
                creds.set(child_tgid, c);
            }
            None
        }
        ProcEvent::Exec { pid, tgid } => {
            if pid != tgid {
                return None;
            }
            let snap = reader(pid);
            let ppid = pids.parent(pid).or(snap.ppid).unwrap_or(0);
            if pid == self_pid || is_ours(pids, ppid, self_pid) {
                pids.insert(pid, ppid, snap.exe, false);
                return None;
            }
            let cwd = (!snap.cwd.is_empty()).then(|| Path::new(&snap.cwd));
            // The exe link of a process that already exited is gone: its
            // absolute argv[0] stands in for the rule. argv[0] is the
            // process's own claim, so this can only add a sample, and the
            // `exe` field stays empty.
            let argv0 = snap
                .cmd
                .first()
                .filter(|w| snap.exe.is_empty() && w.starts_with('/'));
            let sample = pids.inherits(ppid)
                || pids.is_sample(pid)
                || rule.exec_is_sample(&snap.exe, &snap.cmd, cwd)
                || argv0.is_some_and(|w| rule.is_new_file(w))
                || snap
                    .exe_link
                    .as_deref()
                    .is_some_and(|p| rule.is_new_file(p));
            pids.insert(pid, ppid, snap.exe.clone(), sample);
            let known = creds.map.get(&pid).copied();
            let cred = Cred {
                ruid: known.and_then(|c| c.ruid),
                euid: snap.uid.or(known.map(|c| c.euid)).unwrap_or(0),
                gid: snap.gid.or(known.map(|c| c.gid)).unwrap_or(0),
            };
            creds.set(pid, cred);
            let mut l = line("start", pid, ppid, cred.euid, cred.gid, sample);
            l.exe = snap.exe;
            l.cmd = snap.cmd;
            l.cwd = snap.cwd;
            Some(l)
        }
        ProcEvent::Exit {
            pid,
            tgid,
            exit_code,
            parent_tgid,
        } => {
            if pid != tgid {
                return None;
            }
            // The parent check covers a child of ours the tree never saw fork.
            let ours = is_ours(pids, pid, self_pid) || is_ours(pids, parent_tgid, self_pid);
            let sample = pids.is_sample(pid);
            let exe = pids.exe(pid).unwrap_or_default().to_string();
            let ppid = if parent_tgid != 0 {
                parent_tgid
            } else {
                pids.parent(pid).unwrap_or(0)
            };
            let cred = creds.map.remove(&pid);
            pids.remove(pid);
            if ours {
                return None;
            }
            let (uid, gid) = match cred {
                Some(c) => (c.euid, c.gid),
                None => {
                    let s = reader(pid);
                    (s.uid.unwrap_or(0), s.gid.unwrap_or(0))
                }
            };
            let mut l = line("exit", pid, ppid, uid, gid, sample);
            l.exe = exe;
            (l.code, l.signal) = wait_status(exit_code);
            Some(l)
        }
        ProcEvent::Uid {
            pid,
            tgid,
            ruid,
            euid,
        } => {
            if pid != tgid || is_ours(pids, pid, self_pid) {
                return None;
            }
            let old = creds.map.get(&pid).copied();
            if old.is_some_and(|c| c.euid == euid && c.ruid == Some(ruid)) {
                return None;
            }
            let snap = || reader(pid);
            let gid = match old {
                Some(c) => c.gid,
                None => snap().gid.unwrap_or(0),
            };
            creds.set(
                pid,
                Cred {
                    ruid: Some(ruid),
                    euid,
                    gid,
                },
            );
            let ppid = pids.parent(pid).or_else(|| snap().ppid).unwrap_or(0);
            let mut l = line("setuid", pid, ppid, euid, gid, pids.is_sample(pid));
            l.exe = pids
                .exe(pid)
                .map(str::to_string)
                .unwrap_or_else(|| snap().exe);
            l.from_uid = old.map(|c| c.euid);
            Some(l)
        }
        ProcEvent::Gid {
            pid, tgid, egid, ..
        } => {
            if pid == tgid
                && let Some(c) = creds.map.get_mut(&pid)
            {
                c.gid = egid;
            }
            None
        }
    }
}

fn encoded_len(l: &ProcLine) -> usize {
    proto::encode(&Out::Proc(l.clone())).len()
}

/// Bounds a line the way `audit` bounds `sys` lines, marking `truncated`
/// on any cut: `exe`, `cwd` and each `cmd` word are cut to the host's
/// field limit, then a line still over [`proto::MAX_LINE_BYTES`] (a
/// control byte is six bytes of JSON, so 8 KiB of argv alone can come to
/// about 48 KiB) loses `cmd` words from the end, by encoded size (the first word is
/// cut rather than dropped), and
/// finally has the longer of `exe` and `cwd` halved until it fits.
pub(crate) fn bound(l: &mut ProcLine) {
    let mut t = false;
    t |= proto::cut(&mut l.exe, proto::MAX_FIELD);
    t |= proto::cut(&mut l.cwd, proto::MAX_FIELD);
    if l.cmd.len() > MAX_CMD_WORDS {
        l.cmd.truncate(MAX_CMD_WORDS);
        t = true;
    }
    for w in &mut l.cmd {
        t |= proto::cut(w, proto::MAX_FIELD);
    }
    let over = encoded_len(l).saturating_sub(proto::MAX_LINE_BYTES);
    if over > 0 {
        t = true;
        proto::pop_by_size(&mut l.cmd, over);
    }
    while encoded_len(l) > proto::MAX_LINE_BYTES {
        t = true;
        if l.cmd.pop().is_some() {
            // Only the miscounted last comma can leave one word too many.
            continue;
        }
        let s = if l.exe.len() >= l.cwd.len() {
            &mut l.exe
        } else {
            &mut l.cwd
        };
        if s.is_empty() {
            break;
        }
        let half = s.len() / 2;
        proto::cut(s, half);
    }
    l.truncated |= t;
}

/// Serializes a line for `Outbox::send` (`"n":0` placeholder, no newline),
/// bounded first.
fn body(mut l: ProcLine) -> String {
    bound(&mut l);
    let mut s = proto::encode(&Out::Proc(l));
    s.pop();
    s
}

/// The datagram that starts the event feed: an nlmsghdr (type `NLMSG_DONE`,
/// `nlmsg_pid` 0) around a `cn_msg` carrying `PROC_CN_MCAST_LISTEN`.
fn listen_message() -> Vec<u8> {
    let mut cn = Vec::with_capacity(CN_MSG_SIZE + 4);
    cn.extend_from_slice(&CN_IDX_PROC.to_ne_bytes());
    cn.extend_from_slice(&CN_VAL_PROC.to_ne_bytes());
    cn.extend_from_slice(&0u32.to_ne_bytes()); // seq
    cn.extend_from_slice(&0u32.to_ne_bytes()); // ack
    cn.extend_from_slice(&4u16.to_ne_bytes()); // len
    cn.extend_from_slice(&0u16.to_ne_bytes()); // flags
    cn.extend_from_slice(&PROC_CN_MCAST_LISTEN.to_ne_bytes());
    nl::message(nl::NLMSG_DONE, 0, 0, &cn)
}

/// Connector receive buffer: bursts (a fork bomb, a big build) must not
/// overflow the default ~200 KiB.
const RCVBUF_BYTES: usize = 4 * 1024 * 1024;
/// How long a dead connector waits for a host to tell.
pub(crate) const UNAVAILABLE_REPORT_WINDOW: Duration = Duration::from_secs(60);

fn subscribe() -> io::Result<nl::Socket> {
    let sock = nl::Socket::open(NETLINK_CONNECTOR)?;
    sock.bind(CN_IDX_PROC)?;
    // Best effort: a smaller buffer only makes overflow likelier.
    let _ = sock.set_recv_buffer(RCVBUF_BYTES);
    sock.send(&listen_message())?;
    sock.set_recv_timeout(Duration::from_secs(1))?;
    Ok(sock)
}

/// A `ctl` line about `stream`.
pub(crate) fn ctl(event: &str, stream: Stream) -> Out {
    Out::Ctl(CtlLine {
        event: event.into(),
        stream: Some(stream.name().into()),
        count: None,
        at: clock::guest_now(),
    })
}

/// Tells the host `stream`'s capture is dead. `send_raw` drops lines while
/// disconnected and the sender keeps no state for this one-off, so this
/// thread (which has nothing else left to do) waits for a connection,
/// bounded, then sends it once.
pub(crate) fn report_unavailable(
    outbox: &Outbox,
    stop: &AtomicBool,
    window: Duration,
    stream: Stream,
) {
    let deadline = std::time::Instant::now() + window;
    while !outbox.connected() {
        if stop.load(Ordering::SeqCst) || std::time::Instant::now() >= deadline {
            return;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    outbox.send_raw(ctl("unavailable", stream));
}

/// The messages of a connector datagram from netlink port `from`: none
/// unless the kernel sent it, so a forged event cannot reach the pid tree.
fn kernel_messages(buf: &[u8], from: u32) -> Vec<(u16, &[u8])> {
    if nl::from_kernel(from) {
        nl::messages(buf)
    } else {
        Vec::new()
    }
}

/// The process thread. If the connector cannot be opened or subscribed (no
/// `CAP_NET_ADMIN`, kernel without `CONFIG_PROC_EVENTS`) it reports
/// `ctl{event:"unavailable"}` and returns. Also returns once `stop` is set.
pub fn run(
    outbox: Arc<Outbox>,
    pids: Arc<Mutex<Pids>>,
    rule: Arc<Rule>,
    self_pid: u32,
    stop: Arc<AtomicBool>,
    mut ready: crate::ready::Ready,
) {
    let Ok(sock) = subscribe() else {
        ready.done();
        report_unavailable(&outbox, &stop, UNAVAILABLE_REPORT_WINDOW, Stream::Proc);
        return;
    };
    // Subscribed: every exec from here on is seen.
    ready.done();
    let mut creds = Creds::new();
    let mut buf = vec![0u8; 16 * 1024];
    while !stop.load(Ordering::SeqCst) {
        let (n, from) = match sock.recv_from(&mut buf) {
            Ok(r) => r,
            Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                // The kernel dropped events on this socket (not the sender's
                // ring, which reports `gap`); how many is unknown.
                outbox.send_raw(ctl("overflow", Stream::Proc));
                continue;
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        for (ty, payload) in kernel_messages(&buf[..n], from) {
            if ty == nl::NLMSG_ERROR || ty == nl::NLMSG_NOOP {
                continue;
            }
            let Some(ev) = parse_event(payload) else {
                continue;
            };
            let l = {
                let mut p = pids.lock().unwrap_or_else(|e| e.into_inner());
                emit_proc(ev, &mut p, &mut creds, &rule, self_pid, &read_proc)
            };
            if let Some(l) = l {
                outbox.send(Stream::Proc, body(l));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_kernel_connector_datagrams_are_read() {
        let buf = nl::message(nl::NLMSG_DONE, 1, 0, &[0u8; 40]);
        assert_eq!(kernel_messages(&buf, 0).len(), 1, "port 0 is the kernel");
        assert!(kernel_messages(&buf, 777).is_empty(), "another process");
        assert!(kernel_messages(&buf, u32::MAX).is_empty(), "not netlink");
    }

    /// One `PROC_EVENT_EXEC` as the kernel delivers it after the nlmsghdr:
    /// `cn_msg` (20 bytes) then a full 40-byte `proc_event`.
    #[rustfmt::skip]
    const EXEC_EVENT: [u8; 60] = [
        // cn_msg: id.idx=CN_IDX_PROC, id.val=CN_VAL_PROC, seq=5, ack=0
        1, 0, 0, 0,  1, 0, 0, 0,  5, 0, 0, 0,  0, 0, 0, 0,
        // len=40 (u16), flags=0 (u16)
        40, 0, 0, 0,
        // proc_event: what=PROC_EVENT_EXEC, cpu=3, timestamp_ns
        2, 0, 0, 0,  3, 0, 0, 0,  0x10, 0x20, 0x30, 0x40, 0, 0, 0, 0,
        // exec: process_pid=0x1234, process_tgid=0x1234
        0x34, 0x12, 0, 0,  0x34, 0x12, 0, 0,
        // rest of the union
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    ];

    /// One `PROC_EVENT_EXIT` (`exit(3)`), parent 0x10.
    #[rustfmt::skip]
    const EXIT_EVENT: [u8; 60] = [
        1, 0, 0, 0,  1, 0, 0, 0,  6, 0, 0, 0,  0, 0, 0, 0,
        40, 0, 0, 0,
        // what=PROC_EVENT_EXIT (0x80000000), cpu=0, timestamp_ns
        0, 0, 0, 0x80,  0, 0, 0, 0,  1, 0, 0, 0, 0, 0, 0, 0,
        // exit: process_pid, process_tgid=0x1234, exit_code=0x0300, exit_signal=17,
        // parent_pid=0x10, parent_tgid=0x10
        0x34, 0x12, 0, 0,  0x34, 0x12, 0, 0,  0, 3, 0, 0,  17, 0, 0, 0,
        0x10, 0, 0, 0,  0x10, 0, 0, 0,
    ];

    fn snap(exe: &str, cmd: &[&str], ppid: u32, euid: u32) -> Snapshot {
        Snapshot {
            exe: exe.to_string(),
            cmd: cmd.iter().map(|s| s.to_string()).collect(),
            cwd: "/".to_string(),
            ppid: Some(ppid),
            uid: Some(euid),
            gid: Some(0),
            exe_link: None,
        }
    }

    fn gone(_: u32) -> Snapshot {
        Snapshot::default()
    }

    #[test]
    fn parse_exec_event() {
        assert_eq!(
            parse_event(&EXEC_EVENT),
            Some(ProcEvent::Exec {
                pid: 0x1234,
                tgid: 0x1234
            })
        );
    }

    #[test]
    fn parse_exit_event() {
        assert_eq!(
            parse_event(&EXIT_EVENT),
            Some(ProcEvent::Exit {
                pid: 0x1234,
                tgid: 0x1234,
                exit_code: 0x0300,
                parent_tgid: 0x10
            })
        );
    }

    #[test]
    fn short_or_foreign_buffers_are_ignored() {
        assert_eq!(parse_event(&EXEC_EVENT[..40]), None);
        let mut other = EXEC_EVENT;
        other[0] = 2; // a different connector index
        assert_eq!(parse_event(&other), None);
        let mut ack = EXEC_EVENT;
        ack[20] = 0; // PROC_EVENT_NONE (the listen ack)
        assert_eq!(parse_event(&ack), None);
    }

    #[test]
    fn exit_line_decodes_wait_status() {
        let mut pids = Pids::new();
        let mut creds = Creds::new();
        let rule = Rule::new(i64::MAX);
        let line = emit_proc(
            ProcEvent::Exit {
                pid: 7,
                tgid: 7,
                exit_code: 0x0300,
                parent_tgid: 1,
            },
            &mut pids,
            &mut creds,
            &rule,
            100,
            &gone,
        )
        .unwrap();
        assert_eq!(
            (line.event.as_str(), line.code, line.signal),
            ("exit", Some(3), None)
        );
        assert_eq!(line.ppid, 1);
    }

    #[test]
    fn signalled_exit_has_null_code() {
        let mut pids = Pids::new();
        let mut creds = Creds::new();
        let rule = Rule::new(i64::MAX);
        // SIGKILL with the core-dump bit clear.
        let line = emit_proc(
            ProcEvent::Exit {
                pid: 7,
                tgid: 7,
                exit_code: 9,
                parent_tgid: 1,
            },
            &mut pids,
            &mut creds,
            &rule,
            100,
            &gone,
        )
        .unwrap();
        assert_eq!((line.code, line.signal), (None, Some(9)));
        let body = crate::proto::encode(&crate::proto::Out::Proc(line));
        assert!(body.contains("\"code\":null,\"signal\":9"), "{body}");
        // SIGSEGV with a core dump (0x80) still decodes the signal.
        let line = emit_proc(
            ProcEvent::Exit {
                pid: 8,
                tgid: 8,
                exit_code: 0x80 | 11,
                parent_tgid: 1,
            },
            &mut pids,
            &mut creds,
            &rule,
            100,
            &gone,
        )
        .unwrap();
        assert_eq!((line.code, line.signal), (None, Some(11)));
    }

    #[test]
    fn self_and_children_are_never_reported() {
        let self_pid = 100;
        let mut pids = Pids::new();
        let mut creds = Creds::new();
        let rule = Rule::new(i64::MAX);
        let reader = |pid: u32| match pid {
            200 => snap("/bin/sh", &["sh"], self_pid, 0),
            300 => snap("/bin/true", &["true"], 200, 0),
            400 => snap("/bin/ls", &["ls"], 1, 0),
            _ => Snapshot::default(),
        };
        let mut emit = |ev| emit_proc(ev, &mut pids, &mut creds, &rule, self_pid, &reader);
        let fork = |p, c| ProcEvent::Fork {
            parent_tgid: p,
            child_pid: c,
            child_tgid: c,
        };
        let exec = |p| ProcEvent::Exec { pid: p, tgid: p };
        assert!(emit(exec(self_pid)).is_none());
        assert!(emit(fork(self_pid, 200)).is_none());
        assert!(emit(exec(200)).is_none(), "the helper's child");
        assert!(emit(fork(200, 300)).is_none());
        assert!(emit(exec(300)).is_none(), "the helper's grandchild");
        let exit = |p, pp| ProcEvent::Exit {
            pid: p,
            tgid: p,
            exit_code: 0,
            parent_tgid: pp,
        };
        assert!(emit(exit(300, 200)).is_none());
        let line = emit(exec(400)).expect("an unrelated process is reported");
        assert_eq!(
            (line.event.as_str(), line.pid, line.ppid),
            ("start", 400, 1)
        );
        assert_eq!(line.exe, "/bin/ls");
    }

    #[test]
    fn exit_of_an_unseen_child_of_ours_is_not_reported() {
        let mut pids = Pids::new();
        let mut creds = Creds::new();
        let rule = Rule::new(i64::MAX);
        let ev = ProcEvent::Exit {
            pid: 500,
            tgid: 500,
            exit_code: 0,
            parent_tgid: 100,
        };
        assert!(emit_proc(ev, &mut pids, &mut creds, &rule, 100, &gone).is_none());
    }

    /// The subscribe datagram, byte for byte.
    #[rustfmt::skip]
    const LISTEN: [u8; 40] = [
        // nlmsghdr: len=40, type=NLMSG_DONE(3), flags=0, seq=0, pid=0
        40, 0, 0, 0,  3, 0,  0, 0,  0, 0, 0, 0,  0, 0, 0, 0,
        // cn_msg: idx=CN_IDX_PROC, val=CN_VAL_PROC, seq=0, ack=0, len=4, flags=0
        1, 0, 0, 0,  1, 0, 0, 0,  0, 0, 0, 0,  0, 0, 0, 0,  4, 0,  0, 0,
        // PROC_CN_MCAST_LISTEN
        1, 0, 0, 0,
    ];

    #[test]
    fn listen_message_matches_the_abi() {
        assert_eq!(listen_message(), LISTEN);
    }

    #[test]
    fn unavailable_report_gives_up_without_a_host() {
        let outbox = Outbox::new();
        let stop = AtomicBool::new(false);
        let t = std::time::Instant::now();
        report_unavailable(&outbox, &stop, Duration::from_millis(300), Stream::Proc);
        assert!(t.elapsed() < Duration::from_secs(2));
        assert_eq!(outbox.queued(), 0, "a ctl line is never queued");
    }

    #[test]
    fn threads_produce_no_lines() {
        let mut pids = Pids::new();
        let mut creds = Creds::new();
        let rule = Rule::new(i64::MAX);
        let reader = |_| snap("/bin/x", &["x"], 1, 0);
        let thread_fork = ProcEvent::Fork {
            parent_tgid: 50,
            child_pid: 51,
            child_tgid: 50,
        };
        assert!(emit_proc(thread_fork, &mut pids, &mut creds, &rule, 1000, &reader).is_none());
        assert_eq!(pids.parent(51), None, "a thread is not a tree entry");
        let thread_exit = ProcEvent::Exit {
            pid: 51,
            tgid: 50,
            exit_code: 0,
            parent_tgid: 1,
        };
        assert!(emit_proc(thread_exit, &mut pids, &mut creds, &rule, 1000, &reader).is_none());
    }

    /// A process that exits right after its exec leaves no `exe` link to
    /// read: its absolute `argv[0]` is judged instead.
    #[test]
    fn exec_without_an_exe_is_judged_by_its_argv0() {
        let rule = Rule::new(0);
        let mut pids = Pids::new();
        let mut creds = Creds::new();
        let reader = |pid: u32| match pid {
            10 => snap("", &["/sample/hello-elf"], 1, 0),
            _ => snap("", &["sleep", "0.1"], 1, 0),
        };
        let exec = |p| ProcEvent::Exec { pid: p, tgid: p };
        let mut emit = |ev| emit_proc(ev, &mut pids, &mut creds, &rule, 1000, &reader);
        let l = emit(exec(10)).unwrap();
        assert!(l.sample, "argv[0] under /sample");
        assert_eq!(l.exe, "", "the exe stays unknown");
        assert!(!emit(exec(11)).unwrap().sample, "a relative argv[0]");
    }

    #[test]
    fn exec_of_new_file_is_sample_and_children_inherit() {
        let p = std::env::temp_dir().join(format!("sysmond-{}-procs", std::process::id()));
        std::fs::write(&p, b"x").unwrap();
        let ctime = {
            use std::os::unix::fs::MetadataExt;
            std::fs::metadata(&p).unwrap().ctime()
        };
        let path = p.to_str().unwrap().to_string();
        let rule = Rule::new(ctime);
        let mut pids = Pids::new();
        let mut creds = Creds::new();
        let reader = |pid: u32| match pid {
            10 => snap(&path, &["x"], 1, 0),
            11 => snap("/nonexistent/old", &["old"], 10, 0),
            _ => snap("/nonexistent/clean", &["clean"], 1, 0),
        };
        let exec = |p| ProcEvent::Exec { pid: p, tgid: p };
        let mut emit = |ev| emit_proc(ev, &mut pids, &mut creds, &rule, 1000, &reader);
        assert!(!emit(exec(12)).unwrap().sample, "clean exec");
        assert!(emit(exec(10)).unwrap().sample, "exec of a new file");
        assert!(
            emit(ProcEvent::Fork {
                parent_tgid: 10,
                child_pid: 11,
                child_tgid: 11
            })
            .is_none()
        );
        assert!(emit(exec(11)).unwrap().sample, "child of the sample");
        std::fs::remove_file(&p).unwrap();
    }

    #[test]
    fn vanished_pid_still_reports_what_the_event_carried() {
        let mut pids = Pids::new();
        let mut creds = Creds::new();
        let rule = Rule::new(i64::MAX);
        let line = emit_proc(
            ProcEvent::Exec { pid: 77, tgid: 77 },
            &mut pids,
            &mut creds,
            &rule,
            1000,
            &gone,
        )
        .unwrap();
        assert_eq!(line.pid, 77);
        assert_eq!((line.exe.as_str(), line.cwd.as_str()), ("", ""));
        assert!(line.cmd.is_empty());
    }

    #[test]
    fn uid_change_reports_setuid_with_from_uid() {
        let mut pids = Pids::new();
        let mut creds = Creds::new();
        let rule = Rule::new(i64::MAX);
        let reader = |_| snap("/bin/su", &["su"], 1, 1000);
        let start = emit_proc(
            ProcEvent::Exec { pid: 5, tgid: 5 },
            &mut pids,
            &mut creds,
            &rule,
            1000,
            &reader,
        )
        .unwrap();
        assert_eq!(start.uid, 1000);
        let line = emit_proc(
            ProcEvent::Uid {
                pid: 5,
                tgid: 5,
                ruid: 1000,
                euid: 0,
            },
            &mut pids,
            &mut creds,
            &rule,
            1000,
            &reader,
        )
        .unwrap();
        assert_eq!(
            (
                line.event.as_str(),
                line.uid,
                line.from_uid,
                line.exe.as_str()
            ),
            ("setuid", 0, Some(1000), "/bin/su")
        );
        // The same credentials again are not a change.
        let again = ProcEvent::Uid {
            pid: 5,
            tgid: 5,
            ruid: 1000,
            euid: 0,
        };
        assert!(emit_proc(again, &mut pids, &mut creds, &rule, 1000, &reader).is_none());
    }

    #[test]
    fn status_and_cmdline_parse() {
        let st = "Name:\tsh\nPPid:\t42\nUid:\t1000\t0\t0\t0\nGid:\t7\t8\t8\t8\n";
        assert_eq!(parse_status(st), (Some(42), Some(0), Some(8)));
        assert_eq!(split_cmdline(b"ls\0-l\0/tmp\0"), vec!["ls", "-l", "/tmp"]);
        assert!(split_cmdline(b"").is_empty());
        let long = vec![b'a'; MAX_CMD_BYTES * 2];
        assert!(split_cmdline(&long)[0].len() <= MAX_CMD_BYTES);
    }

    #[test]
    fn the_largest_proc_lines_fit_the_host_line() {
        // 8192 bytes of control bytes in argv (the read cap) and 4096-byte
        // exe and cwd of control bytes: about 98 KB once escaped.
        let ctl = |n: usize| "\u{1}".repeat(n);
        let mut raw = Vec::new();
        for _ in 0..MAX_CMD_WORDS {
            raw.extend_from_slice(ctl(MAX_CMD_BYTES / MAX_CMD_WORDS - 1).as_bytes());
            raw.push(0);
        }
        let cmd = split_cmdline(&raw);
        assert_eq!(cmd.len(), MAX_CMD_WORDS);
        let one_word = split_cmdline(ctl(MAX_CMD_BYTES).as_bytes());
        for (event, cmd) in [("start", cmd), ("start", one_word), ("exit", vec![])] {
            let mut l = line(event, u32::MAX, u32::MAX, u32::MAX, u32::MAX, true);
            l.exe = ctl(4096);
            l.cwd = ctl(4096);
            l.cmd = cmd;
            if event == "exit" {
                l.code = Some(i32::MIN);
            }
            let raw_len = proto::encode(&Out::Proc(l.clone())).len();
            let b = body(l);
            // As sent: the largest sequence number in place of the `0`.
            let sent = b.replacen("\"n\":0", &format!("\"n\":{}", u64::MAX), 1);
            // The budget plus the `truncated` key and a 20-digit `n`, with
            // kilobytes to spare under the host's 64 KiB.
            assert!(
                sent.len() < proto::MAX_LINE_BYTES + 64,
                "{event}: {} bytes",
                sent.len()
            );
            assert!(sent.len() + 1 < 63 * 1024);
            let v: serde_json::Value = serde_json::from_str(&sent).unwrap();
            assert_eq!(v["exe"].as_str().unwrap().len(), 4096, "{event}");
            assert_eq!(v["cwd"].as_str().unwrap().len(), 4096, "{event}");
            if raw_len > proto::MAX_LINE_BYTES {
                assert_eq!(v["truncated"], true, "{event}");
                assert!(!v["cmd"].as_array().unwrap().is_empty(), "words kept");
            }
        }
    }

    #[test]
    fn an_ordinary_proc_line_is_not_marked() {
        let mut l = line("start", 7, 1, 0, 0, false);
        l.exe = "/bin/sh".into();
        l.cmd = vec!["sh".into(), "-c".into(), "id".into()];
        l.cwd = "/root".into();
        let b = body(l);
        assert!(!b.contains("truncated"), "{b}");
        assert!(b.contains("\"cmd\":[\"sh\",\"-c\",\"id\"]"), "{b}");
        // A longer field is cut to the host's limit and marked.
        let mut l = line("start", 7, 1, 0, 0, false);
        l.cwd = "d".repeat(5000);
        let b = body(l);
        assert!(
            b.ends_with(",\"sample\":false,\"truncated\":true}"),
            "marked"
        );
    }
}
