//! The file thread: fanotify events on the guest's writable filesystems,
//! turned into `file` lines.
//!
//! Two fanotify groups. The main one reports directory handles plus names
//! (`FAN_REPORT_DFID_NAME`) and holds a filesystem mark on each distinct
//! filesystem under `/`, `/tmp`, `/run`, `/dev/shm` and `/home`. A
//! filesystem whose fsid is zero (or that lacks export ops) refuses such a
//! mark; that mount then gets a mount mark in a second, classic group
//! (events carry an open fd, only `FAN_MODIFY | FAN_CLOSE_WRITE` are
//! possible there) and the host is told with `ctl{event:"degraded:<mount>"}`.
//!
//! Wire layout (include/uapi/linux/fanotify.h, kernel 6.1, native-endian).
//! A read returns whole events back to back:
//!
//! `struct fanotify_event_metadata` (24 bytes): `u32 event_len @0,
//! u8 vers @4` (`FANOTIFY_METADATA_VERSION` = 3), `u8 reserved @5,
//! u16 metadata_len @6, u64 mask @8, i32 fd @16` (`FAN_NOFD` = -1 in a FID
//! group), `i32 pid @20`. Info records follow from `metadata_len` up to
//! `event_len`, each starting with
//! `struct fanotify_event_info_header { u8 info_type @0, u8 pad @1,
//! u16 len @2 }` (`len` covers the whole record, header included).
//!
//! `struct fanotify_event_info_fid`: header, then `__kernel_fsid_t fsid @4`
//! (2 x i32), then `struct file_handle @12 { u32 handle_bytes @12,
//! i32 handle_type @16, u8 f_handle[handle_bytes] @20 }`. For
//! `FAN_EVENT_INFO_TYPE_DFID_NAME` (2) the NUL-terminated name follows the
//! handle; for `FAN_EVENT_INFO_TYPE_DFID` (3) there is none (the event is
//! on the directory itself).
//!
//! Renames: on 6.1, with `FAN_REPORT_DFID_NAME` and no `FAN_RENAME`, the
//! two halves arrive as separate `FAN_MOVED_FROM` and `FAN_MOVED_TO`
//! events, each with its own DFID_NAME record. They are paired by arrival
//! order within one read: a MOVED_FROM immediately followed by a MOVED_TO
//! from the same pid is one `rename` (`old_path` the source). A MOVED_FROM
//! not followed that way is reported as a `delete` (moved out of sight),
//! and a MOVED_TO without its MOVED_FROM as a `create` (moved in).
//! Adjacency is not guaranteed: the two halves can land in different
//! reads, and fanotify's queue merging can fold an event into an earlier
//! one so another event sits between them. Either way the result is a
//! `delete` plus a `create` for the same move; nothing is lost.
//!
//! A `FAN_EVENT_INFO_TYPE_FID` (1) record (the object itself, no name) is
//! not expected with `FAN_REPORT_DFID_NAME` alone, but is accepted: its
//! handle is resolved like a directory's and used as the path as is.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::clock;
use crate::proto::{self, FileEventKind, FileKind, FileLine, Out};

#[cfg(test)]
use libc::FAN_NOFD;
use libc::{
    FAN_ATTRIB, FAN_CLOSE_WRITE, FAN_CREATE, FAN_DELETE, FAN_MODIFY, FAN_MOVED_FROM, FAN_MOVED_TO,
    FAN_ONDIR, FAN_Q_OVERFLOW,
};

/// `struct fanotify_event_metadata` offsets and size.
const META_EVENT_LEN: usize = 0;
const META_VERS: usize = 4;
const META_METADATA_LEN: usize = 6;
const META_MASK: usize = 8;
const META_FD: usize = 16;
const META_PID: usize = 20;
const META_SIZE: usize = 24;
/// `FANOTIFY_METADATA_VERSION`.
const METADATA_VERSION: u8 = 3;

/// `struct fanotify_event_info_header` offsets and size.
const INFO_TYPE: usize = 0;
const INFO_LEN: usize = 2;
/// `struct fanotify_event_info_fid` offsets (from the record start).
const FID_FSID: usize = 4;
const FID_HANDLE_BYTES: usize = 12;
const FID_HANDLE_TYPE: usize = 16;
const FID_HANDLE: usize = 20;
/// Info record types this group can get.
const INFO_TYPE_FID: u8 = 1;
const INFO_TYPE_DFID_NAME: u8 = 2;
const INFO_TYPE_DFID: u8 = 3;
/// `MAX_HANDLE_SZ` (fs.h): no real handle is longer.
const MAX_HANDLE_BYTES: usize = 128;

/// Events the FID group asks for on each filesystem.
pub const FID_MASK: u64 = FAN_CREATE
    | FAN_DELETE
    | FAN_MOVED_FROM
    | FAN_MOVED_TO
    | FAN_MODIFY
    | FAN_CLOSE_WRITE
    | FAN_ATTRIB
    | FAN_ONDIR;
/// Events the classic (fd-reporting) fallback group asks for on a mount.
pub const CLASSIC_MASK: u64 = FAN_MODIFY | FAN_CLOSE_WRITE;

/// At most one `modify` line per (pid, path) per this long.
const MODIFY_EVERY: Duration = Duration::from_secs(1);
/// Entries kept by the modify rate limiter.
pub const LIMITER_CAP: usize = 4096;

/// A directory's file handle from a DFID or DFID_NAME record.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct DirHandle {
    pub fsid: [i32; 2],
    pub handle_type: i32,
    pub bytes: Vec<u8>,
}

/// One decoded fanotify event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEvent {
    pub mask: u64,
    /// An open fd on the object (classic group), else `FAN_NOFD`.
    pub fd: i32,
    pub pid: i32,
    /// The parent directory (or the directory itself, with name `.`; or,
    /// from a FID record, the object itself with no name).
    pub dir: Option<DirHandle>,
    pub name: Option<String>,
}

/// One change, resolved to paths and paired.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub event: FileEventKind,
    pub path: String,
    pub old_path: Option<String>,
    pub dir: bool,
    pub pid: Option<u32>,
}

fn u16_at(b: &[u8], off: usize) -> u16 {
    u16::from_ne_bytes([b[off], b[off + 1]])
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn i32_at(b: &[u8], off: usize) -> i32 {
    i32::from_ne_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

fn u64_at(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_ne_bytes(a)
}

/// The directory handle and name from the first DFID / DFID_NAME record in
/// `info`, else the object handle of the first FID record (no name). A
/// malformed record ends the walk.
fn parse_info(mut info: &[u8]) -> (Option<DirHandle>, Option<String>) {
    let mut object = None;
    while info.len() >= FID_HANDLE {
        let ty = info[INFO_TYPE];
        let len = usize::from(u16_at(info, INFO_LEN));
        // A record is at least its 4-byte header.
        if len < 4 || len > info.len() {
            break;
        }
        let rec = &info[..len];
        let fid = ty == INFO_TYPE_DFID_NAME || ty == INFO_TYPE_DFID || ty == INFO_TYPE_FID;
        if fid && len >= FID_HANDLE {
            let hb = u32_at(rec, FID_HANDLE_BYTES) as usize;
            if hb > MAX_HANDLE_BYTES || FID_HANDLE + hb > len {
                break;
            }
            let dir = DirHandle {
                fsid: [i32_at(rec, FID_FSID), i32_at(rec, FID_FSID + 4)],
                handle_type: i32_at(rec, FID_HANDLE_TYPE),
                bytes: rec[FID_HANDLE..FID_HANDLE + hb].to_vec(),
            };
            let name = (ty == INFO_TYPE_DFID_NAME).then(|| {
                let tail = &rec[FID_HANDLE + hb..];
                let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
                String::from_utf8_lossy(&tail[..end]).into_owned()
            });
            if ty == INFO_TYPE_FID {
                object.get_or_insert(dir);
            } else {
                return (Some(dir), name);
            }
        }
        info = &info[len..];
    }
    (object, None)
}

/// Every event fd in a read, walking by `event_len` alone (no version or
/// info checks), so fds of events `decode_event` refused still get closed.
/// Stops at a length below the metadata size or past the end.
pub fn event_fds(buf: &[u8]) -> Vec<i32> {
    let mut out = Vec::new();
    let mut rest = buf;
    while rest.len() >= META_SIZE {
        let len = u32_at(rest, META_EVENT_LEN) as usize;
        if len < META_SIZE || len > rest.len() {
            break;
        }
        let fd = i32_at(rest, META_FD);
        if fd >= 0 {
            out.push(fd);
        }
        rest = &rest[len..];
    }
    out
}

/// Decodes every whole event in one read. `None` if the first event is not
/// whole or not metadata version 3; a malformed later event ends the walk.
pub fn decode_event(buf: &[u8]) -> Option<Vec<FileEvent>> {
    let mut out = Vec::new();
    let mut rest = buf;
    while rest.len() >= META_SIZE {
        let len = u32_at(rest, META_EVENT_LEN) as usize;
        let meta_len = usize::from(u16_at(rest, META_METADATA_LEN));
        if rest[META_VERS] != METADATA_VERSION
            || len < META_SIZE
            || len > rest.len()
            || meta_len < META_SIZE
            || meta_len > len
        {
            break;
        }
        let ev = &rest[..len];
        let (dir, name) = parse_info(&ev[meta_len..]);
        out.push(FileEvent {
            mask: u64_at(ev, META_MASK),
            fd: i32_at(ev, META_FD),
            pid: i32_at(ev, META_PID),
            dir,
            name,
        });
        rest = &rest[len..];
    }
    (!out.is_empty()).then_some(out)
}

/// Whether the kernel's queue overflowed (events were lost).
pub fn overflowed(events: &[FileEvent]) -> bool {
    events.iter().any(|e| e.mask & FAN_Q_OVERFLOW != 0)
}

/// `dir` + `/` + `name`; `.` (or no name) is the directory itself.
fn join(dir: &str, name: &str) -> String {
    match name {
        "" | "." => dir.to_string(),
        _ if dir.ends_with('/') => format!("{dir}{name}"),
        _ => format!("{dir}/{name}"),
    }
}

/// One mask bit, before rename pairing.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Kind(FileEventKind),
    MovedFrom,
    MovedTo,
}

/// The order merged mask bits are reported in: an object is created before
/// it is written, and written before it goes.
const ORDER: [(u64, Step); 7] = [
    (FAN_CREATE, Step::Kind(FileEventKind::Create)),
    (FAN_MOVED_TO, Step::MovedTo),
    (FAN_MODIFY, Step::Kind(FileEventKind::Modify)),
    (FAN_ATTRIB, Step::Kind(FileEventKind::Attrib)),
    (FAN_CLOSE_WRITE, Step::Kind(FileEventKind::CloseWrite)),
    (FAN_MOVED_FROM, Step::MovedFrom),
    (FAN_DELETE, Step::Kind(FileEventKind::Delete)),
];

/// Resolves paths and pairs renames for one read's events (see the module
/// comment). `dir_path` maps a directory handle to its path, `fd_path` an
/// event fd to its path. An event whose directory is gone is kept with
/// path `?/<name>`; nothing is dropped here. Overflow events give nothing.
pub fn changes(
    events: &[FileEvent],
    dir_path: &dyn Fn(&DirHandle) -> Option<String>,
    fd_path: &dyn Fn(i32) -> Option<String>,
) -> Vec<Change> {
    let mut steps: Vec<(Step, String, bool, Option<u32>)> = Vec::new();
    for ev in events {
        if ev.mask & FAN_Q_OVERFLOW != 0 {
            continue;
        }
        let path = if let Some(d) = &ev.dir {
            let name = ev.name.as_deref().unwrap_or(".");
            match dir_path(d) {
                Some(dir) => join(&dir, name),
                None => join("?", name),
            }
        } else if ev.fd >= 0 {
            fd_path(ev.fd).unwrap_or_else(|| "?".into())
        } else {
            "?".into()
        };
        let dir = ev.mask & FAN_ONDIR != 0;
        let pid = u32::try_from(ev.pid).ok().filter(|&p| p > 0);
        for (bit, step) in ORDER {
            if ev.mask & bit != 0 {
                steps.push((step, path.clone(), dir, pid));
            }
        }
    }
    let mut out = Vec::with_capacity(steps.len());
    let mut i = 0;
    while i < steps.len() {
        let (step, path, dir, pid) = steps[i].clone();
        let mk = |event, path, old_path| Change {
            event,
            path,
            old_path,
            dir,
            pid,
        };
        match step {
            Step::Kind(k) => out.push(mk(k, path, None)),
            Step::MovedFrom => match steps.get(i + 1) {
                Some((Step::MovedTo, to, _, to_pid)) if *to_pid == pid => {
                    out.push(mk(FileEventKind::Rename, to.clone(), Some(path)));
                    i += 1;
                }
                _ => out.push(mk(FileEventKind::Delete, path, None)),
            },
            Step::MovedTo => out.push(mk(FileEventKind::Create, path, None)),
        }
        i += 1;
    }
    out
}

/// Paths never reported: the kernel's own pseudo-filesystems.
pub fn excluded(path: &str) -> bool {
    ["/proc", "/sys"].iter().any(|p| {
        path.strip_prefix(p)
            .is_some_and(|r| r.is_empty() || r.starts_with('/'))
    })
}

/// At most one `modify` per (pid, path) per second; every other event
/// passes. Bounded: when full, entries older than a second are pruned, and
/// if that frees nothing the map starts over.
pub struct Limiter {
    last: HashMap<(u32, String), Instant>,
    cap: usize,
}

impl Limiter {
    pub fn new(cap: usize) -> Self {
        Limiter {
            last: HashMap::new(),
            cap: cap.max(1),
        }
    }

    pub fn allow(&mut self, c: &Change, now: Instant) -> bool {
        if c.event != FileEventKind::Modify {
            return true;
        }
        let key = (c.pid.unwrap_or(0), c.path.clone());
        if let Some(&t) = self.last.get(&key) {
            if now.saturating_duration_since(t) < MODIFY_EVERY {
                return false;
            }
        } else if self.last.len() >= self.cap {
            self.last
                .retain(|_, t| now.saturating_duration_since(*t) < MODIFY_EVERY);
            if self.last.len() >= self.cap {
                self.last.clear();
            }
        }
        self.last.insert(key, now);
        true
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.last.len()
    }
}

/// The `file` line for `c`, numbered by the sender (`"n":0`, no newline).
/// `path` and `old_path` are cut to the host's field limit (marked
/// `truncated`), so even two paths of control bytes (six bytes each once
/// escaped) stay under the host's line limit.
fn body(c: Change, sample: bool) -> String {
    let mut path = c.path;
    let mut old_path = c.old_path;
    let mut truncated = proto::cut(&mut path, proto::MAX_FIELD);
    if let Some(p) = old_path.as_mut() {
        truncated |= proto::cut(p, proto::MAX_FIELD);
    }
    let mut s = proto::encode(&Out::File(FileLine {
        guest_t: clock::guest_now(),
        n: 0,
        event: c.event,
        path,
        old_path,
        kind: if c.dir { FileKind::Dir } else { FileKind::File },
        pid: c.pid,
        sample,
        truncated,
    }));
    s.pop();
    s
}

pub use sys::run;

/// The kernel side: groups, marks, handle resolution and the read loop.
mod sys {
    use std::collections::{HashMap, HashSet};
    use std::ffi::CString;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::fs::MetadataExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use super::{
        CLASSIC_MASK, DirHandle, FID_MASK, LIMITER_CAP, Limiter, MAX_HANDLE_BYTES, body, changes,
        decode_event, event_fds, excluded, overflowed,
    };
    use crate::procs::{UNAVAILABLE_REPORT_WINDOW, ctl, is_ours, report_unavailable};
    use crate::proto::Stream;
    use crate::sender::Outbox;
    use crate::tree::Pids;

    /// Mount points watched, in order; ones on an already-marked
    /// filesystem are skipped.
    const MOUNTS: [&str; 5] = ["/", "/tmp", "/run", "/dev/shm", "/home"];
    const READ_BUF: usize = 64 * 1024;
    const POLL_MS: libc::c_int = 1000;

    fn init_group(flags: libc::c_uint) -> io::Result<OwnedFd> {
        let event_f_flags = (libc::O_RDONLY | libc::O_CLOEXEC | libc::O_LARGEFILE) as libc::c_uint;
        // SAFETY: plain syscall with integer arguments.
        let fd = unsafe { libc::fanotify_init(flags, event_f_flags) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just returned by fanotify_init and is owned here.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    fn mark(group: &OwnedFd, how: libc::c_uint, mask: u64, path: &CString) -> io::Result<()> {
        // SAFETY: `path` is a valid NUL-terminated string; the rest are integers.
        let rc = unsafe {
            libc::fanotify_mark(
                group.as_raw_fd(),
                libc::FAN_MARK_ADD | how,
                mask,
                libc::AT_FDCWD,
                path.as_ptr(),
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// An fd on the mount point (for `open_by_handle_at`) and its fsid.
    fn mount_fd(path: &CString) -> io::Result<(OwnedFd, [i32; 2])> {
        // SAFETY: `path` is a valid NUL-terminated string.
        let fd = unsafe {
            libc::open(
                path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just opened and is owned here.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: an all-zero `statfs` is a valid value for this plain C struct.
        let mut st: libc::statfs = unsafe { std::mem::zeroed() };
        // SAFETY: `fd` is open and `st` is a valid out-pointer.
        if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut st) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fsid_t` is `{ int __val[2]; }` (its fields are private in
        // the libc crate), so it reads as two i32s.
        let fsid = unsafe { std::ptr::read((&raw const st.f_fsid).cast::<[i32; 2]>()) };
        Ok((fd, fsid))
    }

    /// `/proc/self/fd/<fd>`'s target.
    pub(super) fn fd_link(fd: RawFd) -> Option<String> {
        std::fs::read_link(format!("/proc/self/fd/{fd}"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }

    /// The directory (or, for a FID record, the object) a handle names,
    /// through the mount fd of its fsid.
    fn resolve_dir(mounts: &HashMap<[i32; 2], OwnedFd>, d: &DirHandle) -> Option<String> {
        let mfd = mounts.get(&d.fsid)?;
        if d.bytes.len() > MAX_HANDLE_BYTES {
            return None;
        }
        // `struct file_handle` with its f_handle, in u32s for alignment.
        let mut raw = vec![0u32; 2 + d.bytes.len().div_ceil(4)];
        raw[0] = d.bytes.len() as u32;
        raw[1] = d.handle_type as u32;
        // SAFETY: `raw` has room for 8 + len bytes; the regions do not overlap.
        unsafe {
            std::ptr::copy_nonoverlapping(
                d.bytes.as_ptr(),
                raw.as_mut_ptr().cast::<u8>().add(8),
                d.bytes.len(),
            );
        }
        // SAFETY: `raw` is a valid `file_handle` of the stated size; the
        // kernel only reads it.
        let fd = unsafe {
            libc::open_by_handle_at(
                mfd.as_raw_fd(),
                raw.as_mut_ptr().cast::<libc::file_handle>(),
                libc::O_RDONLY | libc::O_PATH | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return None;
        }
        // SAFETY: `fd` was just opened and is owned here.
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        fd_link(fd.as_raw_fd())
    }

    /// What marking found: the groups, mount fds by fsid, and `degraded`
    /// notices for the host.
    struct Watch {
        fid: OwnedFd,
        classic: Option<OwnedFd>,
        mounts: HashMap<[i32; 2], OwnedFd>,
        notices: Vec<String>,
        marked: usize,
    }

    /// Whether a FID mark failure means "this filesystem cannot report
    /// FIDs" (zero fsid, no export ops, ...), so the classic group applies.
    fn fid_unsupported(e: &io::Error) -> bool {
        matches!(
            e.raw_os_error(),
            Some(libc::ENODEV | libc::EXDEV | libc::EOPNOTSUPP | libc::EINVAL)
        )
    }

    fn watch(fid: OwnedFd) -> Watch {
        let mut w = Watch {
            fid,
            classic: None,
            mounts: HashMap::new(),
            notices: Vec::new(),
            marked: 0,
        };
        let mut devs = HashSet::new();
        for m in MOUNTS {
            let Ok(md) = std::fs::metadata(m) else {
                continue;
            };
            if !devs.insert(md.dev()) {
                continue;
            }
            let Ok(path) = CString::new(m) else {
                continue;
            };
            match mark(&w.fid, libc::FAN_MARK_FILESYSTEM, FID_MASK, &path) {
                Ok(()) => {
                    w.marked += 1;
                    if let Ok((fd, fsid)) = mount_fd(&path) {
                        w.mounts.entry(fsid).or_insert(fd);
                    }
                }
                Err(e) if fid_unsupported(&e) => {
                    if w.classic.is_none() {
                        w.classic = init_group(
                            libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC | libc::FAN_NONBLOCK,
                        )
                        .ok();
                    }
                    let ok = w.classic.as_ref().is_some_and(|g| {
                        mark(g, libc::FAN_MARK_MOUNT, CLASSIC_MASK, &path).is_ok()
                    });
                    if ok {
                        w.marked += 1;
                        w.notices.push(format!("degraded:{m}"));
                    } else {
                        w.notices.push(format!("degraded:{m}:unwatched"));
                    }
                }
                Err(_) => w.notices.push(format!("degraded:{m}:unwatched")),
            }
        }
        w
    }

    /// Reads one group dry (it is non-blocking) and sends its lines.
    struct Loop {
        outbox: Arc<Outbox>,
        pids: Arc<Mutex<Pids>>,
        self_pid: u32,
        limiter: Limiter,
        buf: Vec<u8>,
    }

    impl Loop {
        fn drain(&mut self, group: RawFd, mounts: &HashMap<[i32; 2], OwnedFd>) {
            loop {
                // SAFETY: `buf` is valid for `len` bytes of writes.
                let n = unsafe { libc::read(group, self.buf.as_mut_ptr().cast(), self.buf.len()) };
                if n <= 0 {
                    return;
                }
                let got = &self.buf[..n as usize];
                // Every fd in the read, decoded or not, is closed below.
                let fds = event_fds(got);
                let events = decode_event(got).unwrap_or_default();
                if overflowed(&events) {
                    self.outbox.send_raw(ctl("overflow", Stream::File));
                }
                let cs = changes(&events, &|d| resolve_dir(mounts, d), &fd_link);
                for fd in fds {
                    // SAFETY: the kernel opened this fd for us; nothing
                    // else holds it.
                    unsafe { libc::close(fd) };
                }
                let now = Instant::now();
                for c in cs {
                    if excluded(&c.path) {
                        continue;
                    }
                    let sample = {
                        let p = self.pids.lock().unwrap_or_else(|e| e.into_inner());
                        match c.pid {
                            Some(pid) if is_ours(&p, pid, self.self_pid) => continue,
                            Some(pid) => p.is_sample(pid),
                            None => false,
                        }
                    };
                    if self.limiter.allow(&c, now) {
                        self.outbox.send(Stream::File, body(c, sample));
                    }
                }
            }
        }
    }

    /// The file thread. If no FID group can be made (kernel without
    /// fanotify, no `CAP_SYS_ADMIN`) or nothing could be marked, it reports
    /// `ctl{event:"unavailable",stream:"file"}` and returns. Also returns
    /// once `stop` is set.
    pub fn run(
        outbox: Arc<Outbox>,
        pids: Arc<Mutex<Pids>>,
        self_pid: u32,
        stop: Arc<AtomicBool>,
        mut ready: crate::ready::Ready,
    ) {
        let fid = init_group(
            libc::FAN_CLASS_NOTIF
                | libc::FAN_REPORT_DFID_NAME
                | libc::FAN_CLOEXEC
                | libc::FAN_NONBLOCK,
        );
        let Ok(fid) = fid else {
            ready.done();
            report_unavailable(&outbox, &stop, UNAVAILABLE_REPORT_WINDOW, Stream::File);
            return;
        };
        let w = watch(fid);
        // The marks are set (or failed): file events from here on are seen.
        ready.done();
        // `send_raw` drops lines while disconnected, and the marks are set
        // before the host is reached: notices wait for a connection.
        let mut pending = w.notices;
        if w.marked == 0 {
            report_unavailable(&outbox, &stop, UNAVAILABLE_REPORT_WINDOW, Stream::File);
            return;
        }
        let mut lp = Loop {
            outbox,
            pids,
            self_pid,
            limiter: Limiter::new(LIMITER_CAP),
            buf: vec![0u8; READ_BUF],
        };
        let classic = w.classic.as_ref().map_or(-1, |g| g.as_raw_fd());
        while !stop.load(Ordering::SeqCst) {
            if !pending.is_empty() && lp.outbox.connected() {
                for n in pending.drain(..) {
                    lp.outbox.send_raw(ctl(&n, Stream::File));
                }
            }
            let mut pfds = [
                libc::pollfd {
                    fd: w.fid.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: classic,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: a valid array of pollfds; a negative fd is ignored.
            let r = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, POLL_MS) };
            if r < 0 {
                if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    std::thread::sleep(Duration::from_millis(50));
                }
                continue;
            }
            if pfds[0].revents & libc::POLLIN != 0 {
                lp.drain(w.fid.as_raw_fd(), &w.mounts);
            }
            if pfds[1].revents & libc::POLLIN != 0 {
                lp.drain(classic, &w.mounts);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const FSID: [i32; 2] = [0x1234, 0x5678];
    /// `FILEID_INO32_GEN`: an ext4 directory handle (inode, generation).
    const INO32_GEN: i32 = 1;
    const TMP: [u8; 8] = [12, 0, 0, 0, 7, 0, 0, 0];
    const HOME: [u8; 8] = [13, 0, 0, 0, 9, 0, 0, 0];

    /// One `fanotify_event_metadata` (24 bytes) followed by `info`, laid
    /// out at the offsets the module documents.
    fn meta(mask: u64, fd: i32, pid: i32, info: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&((24 + info.len()) as u32).to_ne_bytes()); // event_len @0
        b.push(3); // vers @4 (FANOTIFY_METADATA_VERSION)
        b.push(0); // reserved @5
        b.extend_from_slice(&24u16.to_ne_bytes()); // metadata_len @6
        b.extend_from_slice(&mask.to_ne_bytes()); // mask @8
        b.extend_from_slice(&fd.to_ne_bytes()); // fd @16
        b.extend_from_slice(&pid.to_ne_bytes()); // pid @20
        b.extend_from_slice(info);
        b
    }

    /// One `FAN_EVENT_INFO_TYPE_DFID_NAME` record: header (4), fsid (8),
    /// `file_handle` (handle_bytes u32, handle_type i32, f_handle), the
    /// NUL-terminated name, padded to 4 bytes.
    fn dfid_name(handle: &[u8], name: &str) -> Vec<u8> {
        let mut r = vec![2u8, 0, 0, 0]; // info_type @0, pad @1, len @2 (below)
        r.extend_from_slice(&FSID[0].to_ne_bytes()); // fsid.val[0] @4
        r.extend_from_slice(&FSID[1].to_ne_bytes()); // fsid.val[1] @8
        r.extend_from_slice(&(handle.len() as u32).to_ne_bytes()); // handle_bytes @12
        r.extend_from_slice(&INO32_GEN.to_ne_bytes()); // handle_type @16
        r.extend_from_slice(handle); // f_handle @20
        r.extend_from_slice(name.as_bytes());
        r.push(0);
        while r.len() % 4 != 0 {
            r.push(0);
        }
        let len = r.len() as u16;
        r[2..4].copy_from_slice(&len.to_ne_bytes());
        r
    }

    fn dirs(d: &DirHandle) -> Option<String> {
        assert_eq!(d.fsid, FSID);
        assert_eq!(d.handle_type, INO32_GEN);
        match d.bytes.as_slice() {
            b if b == TMP => Some("/tmp".into()),
            b if b == HOME => Some("/home/alice".into()),
            _ => None,
        }
    }

    fn no_fd(_: i32) -> Option<String> {
        None
    }

    fn change(event: FileEventKind, path: &str, old: Option<&str>, pid: u32) -> Change {
        Change {
            event,
            path: path.into(),
            old_path: old.map(String::from),
            dir: false,
            pid: Some(pid),
        }
    }

    #[test]
    fn decode_create_event() {
        let buf = meta(FAN_CREATE, FAN_NOFD, 412, &dfid_name(&TMP, "x"));
        let evs = decode_event(&buf).unwrap();
        assert_eq!(
            evs,
            [FileEvent {
                mask: FAN_CREATE,
                fd: FAN_NOFD,
                pid: 412,
                dir: Some(DirHandle {
                    fsid: FSID,
                    handle_type: INO32_GEN,
                    bytes: TMP.to_vec(),
                }),
                name: Some("x".into()),
            }]
        );
        assert_eq!(
            changes(&evs, &dirs, &no_fd),
            [change(FileEventKind::Create, "/tmp/x", None, 412)]
        );
        // A directory, in a directory that has gone: kept, path `?/name`.
        let buf = meta(
            FAN_CREATE | FAN_ONDIR,
            FAN_NOFD,
            0,
            &dfid_name(&[1, 2, 3, 4, 5, 6, 7, 8], "d"),
        );
        let c = changes(&decode_event(&buf).unwrap(), &dirs, &no_fd);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].path, "?/d");
        assert!(c[0].dir);
        assert_eq!(c[0].pid, None, "pid 0 is unknown");
        // Another metadata version is not decoded.
        let mut bad = meta(FAN_CREATE, FAN_NOFD, 1, &dfid_name(&TMP, "x"));
        bad[4] = 2;
        assert!(decode_event(&bad).is_none());
        // A truncated buffer is not decoded either.
        assert!(decode_event(&buf[..10]).is_none());
    }

    #[test]
    fn merged_mask_expands_in_order() {
        let mask = FAN_CREATE | FAN_MODIFY | FAN_CLOSE_WRITE | FAN_ATTRIB;
        let buf = meta(mask, FAN_NOFD, 5, &dfid_name(&HOME, "f"));
        let kinds: Vec<_> = changes(&decode_event(&buf).unwrap(), &dirs, &no_fd)
            .into_iter()
            .map(|c| c.event)
            .collect();
        assert_eq!(
            kinds,
            [
                FileEventKind::Create,
                FileEventKind::Modify,
                FileEventKind::Attrib,
                FileEventKind::CloseWrite
            ]
        );
    }

    #[test]
    fn decode_rename_pairs_move_from_and_to() {
        let mut buf = meta(FAN_MOVED_FROM, FAN_NOFD, 77, &dfid_name(&TMP, "a"));
        buf.extend(meta(FAN_MOVED_TO, FAN_NOFD, 77, &dfid_name(&HOME, "b")));
        let evs = decode_event(&buf).unwrap();
        assert_eq!(evs.len(), 2);
        assert_eq!(
            changes(&evs, &dirs, &no_fd),
            [change(
                FileEventKind::Rename,
                "/home/alice/b",
                Some("/tmp/a"),
                77
            )]
        );
    }

    #[test]
    fn lone_moved_from_becomes_delete() {
        // MOVED_FROM then something else: a delete, then that event.
        let mut buf = meta(FAN_MOVED_FROM, FAN_NOFD, 5, &dfid_name(&TMP, "a"));
        buf.extend(meta(FAN_CREATE, FAN_NOFD, 5, &dfid_name(&TMP, "c")));
        assert_eq!(
            changes(&decode_event(&buf).unwrap(), &dirs, &no_fd),
            [
                change(FileEventKind::Delete, "/tmp/a", None, 5),
                change(FileEventKind::Create, "/tmp/c", None, 5),
            ]
        );
        // A MOVED_TO from another pid does not pair; alone it is a create.
        let mut buf = meta(FAN_MOVED_FROM, FAN_NOFD, 5, &dfid_name(&TMP, "a"));
        buf.extend(meta(FAN_MOVED_TO, FAN_NOFD, 6, &dfid_name(&TMP, "b")));
        assert_eq!(
            changes(&decode_event(&buf).unwrap(), &dirs, &no_fd),
            [
                change(FileEventKind::Delete, "/tmp/a", None, 5),
                change(FileEventKind::Create, "/tmp/b", None, 6),
            ]
        );
        // MOVED_FROM last in the batch.
        let buf = meta(FAN_MOVED_FROM, FAN_NOFD, 5, &dfid_name(&TMP, "a"));
        assert_eq!(
            changes(&decode_event(&buf).unwrap(), &dirs, &no_fd),
            [change(FileEventKind::Delete, "/tmp/a", None, 5)]
        );
    }

    #[test]
    fn classic_event_path_from_fd() {
        let buf = meta(FAN_MODIFY | FAN_CLOSE_WRITE, 9, 33, &[]);
        let evs = decode_event(&buf).unwrap();
        assert_eq!(evs[0].fd, 9);
        assert_eq!(evs[0].dir, None);
        let fds = |fd: i32| (fd == 9).then(|| "/run/x.pid".to_string());
        assert_eq!(
            changes(&evs, &dirs, &fds),
            [
                change(FileEventKind::Modify, "/run/x.pid", None, 33),
                change(FileEventKind::CloseWrite, "/run/x.pid", None, 33),
            ]
        );
    }

    /// A FID record (type 1): the object's own handle, no name join.
    fn fid(handle: &[u8]) -> Vec<u8> {
        let mut r = dfid_name(handle, "");
        r[0] = 1;
        // Drop the name's NUL and padding: header + fsid + handle only.
        r.truncate(20 + handle.len());
        let len = r.len() as u16;
        r[2..4].copy_from_slice(&len.to_ne_bytes());
        r
    }

    #[test]
    fn fid_record_resolves_object_without_join() {
        let buf = meta(FAN_ATTRIB, FAN_NOFD, 3, &fid(&TMP));
        let evs = decode_event(&buf).unwrap();
        assert_eq!(evs[0].name, None);
        assert_eq!(
            changes(&evs, &dirs, &no_fd),
            [change(FileEventKind::Attrib, "/tmp", None, 3)]
        );
        // DFID_NAME wins over a FID record in the same event.
        let mut info = fid(&HOME);
        info.extend(dfid_name(&TMP, "z"));
        let evs = decode_event(&meta(FAN_CREATE, FAN_NOFD, 3, &info)).unwrap();
        assert_eq!(changes(&evs, &dirs, &no_fd)[0].path, "/tmp/z");
    }

    #[test]
    fn malformed_input_terminates_without_panic() {
        let good = || meta(FAN_CREATE, FAN_NOFD, 1, &dfid_name(&TMP, "x"));
        let set_u16 =
            |b: &mut Vec<u8>, off: usize, v: u16| b[off..off + 2].copy_from_slice(&v.to_ne_bytes());
        let set_u32 =
            |b: &mut Vec<u8>, off: usize, v: u32| b[off..off + 4].copy_from_slice(&v.to_ne_bytes());
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("event_len 0", {
                let mut b = good();
                set_u32(&mut b, 0, 0);
                b
            }),
            ("metadata_len > event_len", {
                let mut b = good();
                set_u16(&mut b, 6, 200);
                b
            }),
            ("info len < 4", {
                let mut b = good();
                set_u16(&mut b, 24 + 2, 2);
                b
            }),
            ("info len past end", {
                let mut b = good();
                set_u16(&mut b, 24 + 2, 4000);
                b
            }),
            ("handle_bytes > 128", {
                let mut b = good();
                set_u32(&mut b, 24 + 12, 129);
                b
            }),
            ("event_len past end", {
                let mut b = good();
                set_u32(&mut b, 0, 10_000);
                b
            }),
        ];
        for (what, buf) in cases {
            let evs = decode_event(&buf);
            let cs = evs
                .as_deref()
                .map(|e| changes(e, &dirs, &no_fd))
                .unwrap_or_default();
            assert!(cs.len() <= 1, "{what}");
            // The fd walk ends too.
            assert!(event_fds(&buf).len() <= 1, "{what}");
        }
        // A bad info record keeps the event, just without a directory.
        let mut b = good();
        set_u16(&mut b, 24 + 2, 2);
        assert_eq!(
            changes(&decode_event(&b).unwrap(), &dirs, &no_fd)[0].path,
            "?"
        );
    }

    #[test]
    fn event_fds_cover_undecoded_events() {
        // A good classic event, then one with another metadata version:
        // decoding stops after the first, the fd walk does not.
        let mut buf = meta(FAN_MODIFY, 9, 1, &[]);
        let mut bad = meta(FAN_MODIFY, 11, 1, &[]);
        bad[4] = 2;
        buf.extend(bad);
        buf.extend(meta(FAN_CLOSE_WRITE, FAN_NOFD, 1, &[]));
        assert_eq!(decode_event(&buf).unwrap().len(), 1);
        assert_eq!(event_fds(&buf), [9, 11]);
        // Stops at a zero length instead of looping.
        let mut z = meta(FAN_MODIFY, 4, 1, &[]);
        z[0..4].copy_from_slice(&0u32.to_ne_bytes());
        assert!(event_fds(&z).is_empty());
    }

    #[test]
    fn overflow_is_flagged_not_a_change() {
        let buf = meta(FAN_Q_OVERFLOW, FAN_NOFD, 0, &[]);
        let evs = decode_event(&buf).unwrap();
        assert!(overflowed(&evs));
        assert!(changes(&evs, &dirs, &no_fd).is_empty());
    }

    #[test]
    fn proc_and_sys_are_excluded() {
        assert!(excluded("/proc/1/status"));
        assert!(excluded("/sys"));
        assert!(!excluded("/system"));
        assert!(!excluded("/tmp/proc"));
    }

    #[test]
    fn modify_is_rate_limited_per_pid_path() {
        let mut buf = meta(FAN_MODIFY, FAN_NOFD, 7, &dfid_name(&TMP, "x"));
        buf.extend(meta(FAN_MODIFY, FAN_NOFD, 7, &dfid_name(&TMP, "x")));
        buf.extend(meta(FAN_CLOSE_WRITE, FAN_NOFD, 7, &dfid_name(&TMP, "x")));
        buf.extend(meta(FAN_MODIFY, FAN_NOFD, 8, &dfid_name(&TMP, "x")));
        buf.extend(meta(FAN_MODIFY, FAN_NOFD, 7, &dfid_name(&TMP, "y")));
        let cs = changes(&decode_event(&buf).unwrap(), &dirs, &no_fd);
        assert_eq!(cs.len(), 5);
        let mut lim = Limiter::new(4096);
        let t0 = Instant::now();
        let passed: Vec<bool> = cs.iter().map(|c| lim.allow(c, t0)).collect();
        assert_eq!(passed, [true, false, true, true, true]);
        // A second later the same (pid, path) may report again.
        assert!(lim.allow(&cs[1], t0 + Duration::from_millis(1100)));
        assert!(!lim.allow(&cs[1], t0 + Duration::from_millis(1500)));
        // close_write is never limited.
        assert!(lim.allow(&cs[2], t0 + Duration::from_millis(1500)));

        // The map stays bounded.
        let mut lim = Limiter::new(2);
        for (i, p) in ["/a", "/b", "/c", "/d"].iter().enumerate() {
            let c = change(FileEventKind::Modify, p, None, 1);
            assert!(lim.allow(&c, t0 + Duration::from_millis(i as u64)));
            assert!(lim.len() <= 2);
        }
    }

    #[test]
    fn a_file_line_of_control_bytes_fits_the_host_line() {
        let ctl = "\u{1}".repeat(8192);
        let c = Change {
            event: FileEventKind::Rename,
            path: ctl.clone(),
            old_path: Some(ctl),
            dir: false,
            pid: Some(u32::MAX),
        };
        let mut l = body(c, true);
        l = l.replacen("\"n\":0", &format!("\"n\":{}", u64::MAX), 1);
        assert!(l.len() < proto::MAX_LINE_BYTES, "{} bytes", l.len());
        assert!(
            l.ends_with(",\"sample\":true,\"truncated\":true}"),
            "marked"
        );
        let ok = body(
            Change {
                event: FileEventKind::Create,
                path: "/tmp/x".into(),
                old_path: None,
                dir: false,
                pid: None,
            },
            false,
        );
        assert!(!ok.contains("truncated"), "{ok}");
    }
}
