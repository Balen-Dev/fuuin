//! `filesystem.json`: what changed on the guest's root disk during the
//! session, read from the ext4 image with `debugfs` (never mounted).

use crate::clock::rfc3339_utc;
use crate::ui::report::sanitize;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    File,
    Dir,
    Symlink,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub kind: Kind,
    pub inode: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub mtime: i64,
}

/// A path the comparison could not cover, and why. For a directory its
/// whole subtree is unknown; for a file, its content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Skipped {
    pub path: String,
    pub reason: String,
}

/// Every entry of one image, keyed by path, plus what could not be read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Manifest {
    pub entries: BTreeMap<String, Entry>,
    /// Directories whose children are not in `entries`: their listing was
    /// rejected, a budget ran out, or they sit below [`MAX_DEPTH`].
    pub skipped: Vec<Skipped>,
    /// SHA-256 (hex) of regular files at [`content_watched`] locations, so
    /// a rewrite that keeps size, mtime, mode, owner and inode still shows.
    pub content: BTreeMap<String, String>,
    /// Watched regular files the content caps left without a hash.
    pub content_unchecked: usize,
}

impl FromIterator<(String, Entry)> for Manifest {
    fn from_iter<I: IntoIterator<Item = (String, Entry)>>(iter: I) -> Manifest {
        Manifest {
            entries: iter.into_iter().collect(),
            ..Manifest::default()
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Change {
    Size,
    Mtime,
    Mode,
    Owner,
    Inode,
    Kind,
    /// Same metadata, different bytes (only for watched files).
    Content,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FsDiff {
    pub added: Vec<Entry>,
    pub modified: Vec<(Entry, Vec<Change>)>,
    pub deleted: Vec<Entry>,
    /// The baseline size of each modified file whose size changed, so a
    /// shrunk (wiped) log can be told from a grown one.
    pub size_before: BTreeMap<String, u64>,
    /// Paths of either image that could not be compared.
    pub skipped: Vec<Skipped>,
    /// Watched files present in both images with no metadata change whose
    /// after-content still has to be hashed ([`hash_added`] does it), with
    /// their baseline hash.
    pub pending: Vec<(Entry, String)>,
    /// Watched files the baseline hashed, and those its caps left out.
    pub content_hashed: usize,
    pub content_unchecked: usize,
}

/// `meta.json` accuracy for `filesystem.json`.
pub const ACCURACY: &str = "best-effort: unsynced guest writes may be missing";
/// The file this module writes into the evidence folder.
pub const FILE_NAME: &str = "filesystem.json";
/// Added regular files up to this size get a SHA-256.
pub const HASH_MAX_BYTES: u64 = 32 * 1024 * 1024;
/// At most this many added files are hashed.
pub const HASH_MAX_FILES: usize = 200;
/// Directory depth the walk stops at (a guard against a corrupt image).
/// Directories still queued there are recorded as skipped.
const MAX_DEPTH: usize = 128;
/// Wall-clock time one manifest (listing plus content hashes) may take.
const MANIFEST_TIMEOUT: Duration = Duration::from_secs(600);
/// Wall-clock time `e2fsck` and the post-run hashing may each take.
const TOOL_TIMEOUT: Duration = Duration::from_secs(300);
/// `debugfs` listing output one manifest may read in total. A normal guest
/// lists in a few MiB; the cap keeps a flood of file names from growing
/// the root runner without bound.
const MAX_LISTING_BYTES: u64 = 128 * 1024 * 1024;
/// Entries one manifest may hold.
const MAX_ENTRIES: usize = 1_000_000;
/// Watched files one manifest hashes, and their total size.
const CONTENT_MAX_FILES: usize = 20_000;
const CONTENT_MAX_BYTES: u64 = 256 * 1024 * 1024;
/// Files per `debugfs` cat batch: a file that cannot be read whole loses
/// only its own batch.
const CAT_BATCH: usize = 64;
/// Address space, CPU seconds and core size for every `debugfs` and
/// `e2fsck` child, which parse a guest-written image as root.
const TOOL_MAX_AS: u64 = 2 * 1024 * 1024 * 1024;
const TOOL_MAX_CPU_S: u64 = 600;
/// Individual "left out" notes per manifest; the rest are counted.
const MAX_SKIP_NOTES: usize = 10;

fn kind_of(mode: u32) -> Kind {
    match mode & 0o170_000 {
        0o040_000 => Kind::Dir,
        0o100_000 => Kind::File,
        0o120_000 => Kind::Symlink,
        _ => Kind::Other,
    }
}

fn child_path(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

/// One `ls -l -p` line, `/inode/mode/uid/gid/name/size/` (a directory's
/// size is empty). debugfs 1.47 prints no time in this form.
fn parse_parsable(line: &str) -> Option<(u64, u32, u32, u32, &str, u64)> {
    let rest = line.strip_prefix('/')?.strip_suffix('/')?;
    let mut it = rest.splitn(5, '/');
    let inode = it.next()?.parse().ok()?;
    let mode = u32::from_str_radix(it.next()?, 8).ok()?;
    let uid = it.next()?.parse().ok()?;
    let gid = it.next()?.parse().ok()?;
    let (name, size) = it.next()?.rsplit_once('/')?;
    let size = if size.is_empty() {
        0
    } else {
        size.parse().ok()?
    };
    // Inode 0 is an unused directory slot, printed with an empty name.
    (inode == 0 || !name.is_empty()).then_some((inode, mode, uid, gid, name, size))
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Hinnant).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `21-Nov-2026` and `17:44` (UTC, `TZ=GMT`) as unix seconds.
fn parse_date(date: &str, time: &str) -> Option<i64> {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let mut dp = date.splitn(3, '-');
    let d: i64 = dp.next()?.parse().ok()?;
    let mon = dp.next()?;
    let y: i64 = dp.next()?.parse().ok()?;
    let m = MONTHS.iter().position(|&n| n == mon)? as i64 + 1;
    let (h, min) = time.split_once(':')?;
    let (h, min): (i64, i64) = (h.parse().ok()?, min.parse().ok()?);
    if !(1..=31).contains(&d) || !(0..24).contains(&h) || !(0..60).contains(&min) {
        return None;
    }
    Some(days_from_civil(y, m, d) * 86_400 + h * 3_600 + min * 60)
}

/// One `ls -l` line, `inode mode (type) uid gid size dd-Mon-yyyy hh:mm
/// name`: the inode and its mtime (to the minute).
fn parse_long(line: &str) -> Option<(u64, i64)> {
    let tok: Vec<&str> = line.split_whitespace().collect();
    let inode = tok.first()?.parse().ok()?;
    let t = (5..tok.len().saturating_sub(1)).find_map(|i| parse_date(tok[i], tok[i + 1]))?;
    Some((inode, t))
}

/// Entries of directory `dir` from `debugfs` output of `ls -l -p` and
/// `ls -l` for it. The parsable listing gives every field but the time,
/// which comes from the long listing, matched by inode. `.` and `..` are
/// skipped. `None` when any line is neither an entry of either listing
/// nor blank: a guest file name with a newline in it splits its line and
/// could forge others, so such a listing is not trusted at all.
pub fn parse_listing(output: &str, dir: &str) -> Option<Vec<Entry>> {
    let mut entries = Vec::new();
    let mut mtimes = BTreeMap::new();
    for line in output.lines() {
        if line.is_empty() {
            continue;
        }
        if let Some((inode, mode, uid, gid, name, size)) = parse_parsable(line) {
            if inode != 0 && name != "." && name != ".." {
                entries.push(Entry {
                    path: child_path(dir, name),
                    kind: kind_of(mode),
                    inode,
                    mode,
                    uid,
                    gid,
                    size,
                    mtime: 0,
                });
            }
        } else if let Some((inode, t)) = parse_long(line) {
            mtimes.entry(inode).or_insert(t);
        } else if line.split_whitespace().next() != Some("0") {
            // Anything else but an unused slot (inode 0, no date) in the
            // long listing is not a listing line.
            return None;
        }
    }
    for e in &mut entries {
        if let Some(&t) = mtimes.get(&e.inode) {
            e.mtime = t;
        }
    }
    Some(entries)
}

/// Whether the parsable listing of directory `ino` holds its own `.`
/// entry. Every directory debugfs could read lists it, so a listing
/// without it failed, whatever it printed.
fn lists_self(section: &str, ino: u64) -> bool {
    section
        .lines()
        .filter_map(parse_parsable)
        .any(|(i, _, _, _, name, _)| i == ino && name == ".")
}

/// [`parse_listing`] for one directory's output with the echoed
/// `debugfs:` command lines left in; an untrusted listing gives nothing.
pub fn parse_ls(output: &str, dir: &str) -> Vec<Entry> {
    let body: String = output
        .lines()
        .filter(|l| !l.starts_with("debugfs: ls "))
        .flat_map(|l| [l, "\n"])
        .collect();
    parse_listing(&body, dir).unwrap_or_default()
}

/// Longest command line ever sent to debugfs. debugfs reads `-f` files
/// with `fgets` into a BUFSIZ buffer, so a longer line would be split
/// into several commands (and one starting with `!` is a shell escape).
const MAX_COMMAND_LINE: usize = 1000;

/// Refuses a debugfs command line that is too long or not one line.
fn guard_line(line: &str) -> io::Result<&str> {
    if line.len() > MAX_COMMAND_LINE || line.contains(['\n', '\r']) {
        return Err(io::Error::other("refusing an over-long debugfs command"));
    }
    Ok(line)
}

/// The two listing commands for the directory with inode `ino`. Guest
/// names never reach debugfs: directories are addressed by inode only.
fn ls_commands(ino: u64) -> (String, String) {
    (format!("ls -l -p <{ino}>"), format!("ls -l <{ino}>"))
}

/// The `debugfs -f` script listing every directory in `dirs` (path,
/// inode); only the inode goes into it.
fn ls_script(dirs: &[(String, u64)]) -> io::Result<String> {
    let mut script = String::new();
    for (_, ino) in dirs {
        let (p, l) = ls_commands(*ino);
        for line in [p, l] {
            script.push_str(guard_line(&line)?);
            script.push('\n');
        }
    }
    Ok(script)
}

/// The command that prints the file with inode `ino`.
fn cat_command(ino: u64) -> io::Result<String> {
    let c = format!("cat <{ino}>");
    guard_line(&c)?;
    Ok(c)
}

/// Splits one batch's stdout into each directory's part (by inode), using
/// the echoed commands as separators, in the order they were issued. An
/// echo out of order stays in the section, where [`parse_listing`]
/// rejects it. A guest file name can forge whole echo lines of
/// directories listed after its own, but a forgery always duplicates the
/// real echo, so a directory whose echo appears more than once is `None`:
/// its section cannot be told apart from forged lines.
fn split_sections(text: &str, inodes: &[u64]) -> Vec<Option<String>> {
    let echoes: Vec<(String, String)> = inodes
        .iter()
        .map(|&i| {
            let (p, l) = ls_commands(i);
            (format!("debugfs: {p}"), format!("debugfs: {l}"))
        })
        .collect();
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for line in text.lines() {
        *counts.entry(line).or_default() += 1;
    }
    let once = |e: &str| counts.get(e).copied().unwrap_or(0) <= 1;
    let mut sections = vec![String::new(); inodes.len()];
    let mut cur: Option<usize> = None;
    let mut next = 0;
    for line in text.lines() {
        if next < echoes.len() && line == echoes[next].0 {
            cur = Some(next);
            next += 1;
            continue;
        }
        if let Some(i) = cur {
            if line == echoes[i].1 {
                continue;
            }
            sections[i].push_str(line);
            sections[i].push('\n');
        }
    }
    sections
        .into_iter()
        .zip(&echoes)
        .map(|(sec, (p, l))| (once(p) && once(l)).then_some(sec))
        .collect()
}

/// Resource limits for one e2fsprogs child. The image it parses is written
/// by the guest, so a parser bug must not be able to take the root runner's
/// memory or CPU, write files, or leave a core dump of it.
#[derive(Debug, Clone, Copy)]
struct ToolLimits {
    max_as: u64,
    max_cpu_s: u64,
    /// Largest file the child may write: 0 for `debugfs` (it only writes
    /// to its stdout pipe), the image's length for `e2fsck` so a journal
    /// replay can never grow it.
    max_fsize: u64,
}

impl ToolLimits {
    fn debugfs() -> ToolLimits {
        ToolLimits {
            max_as: TOOL_MAX_AS,
            max_cpu_s: TOOL_MAX_CPU_S,
            max_fsize: 0,
        }
    }
}

/// Applies `l` in the child between fork and exec.
fn apply_limits(cmd: &mut Command, l: ToolLimits) {
    use std::os::unix::process::CommandExt;
    // SAFETY: the closure only calls setrlimit, which is async-signal-safe
    // and so fine between fork and exec.
    unsafe {
        cmd.pre_exec(move || {
            // The resource type differs between libcs; setrlimit's own
            // signature fixes it.
            let set = |res, v: u64| {
                let lim = libc::rlimit {
                    rlim_cur: v as libc::rlim_t,
                    rlim_max: v as libc::rlim_t,
                };
                if libc::setrlimit(res, &lim) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            };
            // The runner only runs on Linux. macOS (where the unit tests
            // also run) refuses RLIMIT_AS and would not enforce it anyway.
            #[cfg(target_os = "linux")]
            set(libc::RLIMIT_AS, l.max_as)?;
            #[cfg(not(target_os = "linux"))]
            let _ = l.max_as;
            set(libc::RLIMIT_CPU, l.max_cpu_s)?;
            set(libc::RLIMIT_FSIZE, l.max_fsize)?;
            set(libc::RLIMIT_CORE, 0)
        });
    }
}

/// Ends the disk comparison early when the runner is asked to stop.
///
/// The session may already have ended on a signal, so only a signal that
/// arrives after the step started counts: the counter is compared with the
/// value it had then. A stop is checked between batches and, every
/// [`CANCEL_POLL`], while a child runs, which is then killed.
#[derive(Debug, Clone, Copy)]
pub struct Cancel {
    count: fn() -> u64,
    base: u64,
}

impl Cancel {
    /// Stops on the runner's next SIGINT, SIGTERM or SIGHUP.
    pub fn on_signal() -> Cancel {
        Cancel::counting(crate::sandbox::runner::signal_count)
    }

    /// Stops once `count` returns something other than it does now.
    fn counting(count: fn() -> u64) -> Cancel {
        Cancel {
            count,
            base: count(),
        }
    }

    /// Never stops.
    #[cfg(test)]
    fn never() -> Cancel {
        Cancel::counting(|| 0)
    }

    fn requested(self) -> bool {
        (self.count)() != self.base
    }
}

/// Why a batch did not run, or was killed, after a stop request.
const STOPPED: &str = "the runner was asked to stop";

/// How often a running child checks for a stop request.
const CANCEL_POLL: Duration = Duration::from_millis(200);

/// How a bounded child ended.
#[derive(Debug)]
enum Ended {
    /// It ran to the end; stderr's first KiBs are kept for errors.
    Exited(ExitStatus, String),
    /// It was killed: it ran out of time, or `on_chunk` stopped it.
    Cut(String),
}

/// Runs `cmd` with `limits`, handing its stdout to `on_chunk` as it
/// arrives (nothing is buffered here). The child is killed when `timeout`
/// passes, `cancel` is requested, or `on_chunk` returns an error, which
/// becomes the reason.
///
/// Only the child itself is killed: it stays in the runner's process group
/// so a Ctrl-C at the terminal still reaches it. debugfs and e2fsck start
/// no children of their own here (no pager, see below), so the kill closes
/// the pipe and the read loop ends.
fn run_bounded(
    cmd: &mut Command,
    limits: ToolLimits,
    timeout: Duration,
    cancel: Cancel,
    mut on_chunk: impl FnMut(&[u8]) -> Result<(), String>,
) -> io::Result<Ended> {
    apply_limits(cmd, limits);
    let mut child = cmd
        // debugfs pipes `ls` through $PAGER when it thinks it may; never.
        .env("DEBUGFS_PAGER", "__none__")
        .env("PAGER", "__none__")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let pid = child.id() as libc::pid_t;
    // The watchdog kills the child once `timeout` passes or a stop is
    // requested. It is always stopped and joined before the child is
    // reaped, so the pid it signals is still this child's (a zombie at
    // worst), never a reused one.
    let (done, wait) = mpsc::channel::<()>();
    let fired: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let flag = fired.clone();
    let end = Instant::now() + timeout;
    let watchdog = std::thread::spawn(move || {
        let why = loop {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break format!("it ran longer than {} s and was stopped", timeout.as_secs());
            }
            match wait.recv_timeout(left.min(CANCEL_POLL)) {
                Err(mpsc::RecvTimeoutError::Timeout) if cancel.requested() => {
                    break STOPPED.to_string();
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                _ => return,
            }
        };
        *flag.lock().unwrap_or_else(|e| e.into_inner()) = Some(why);
        // SAFETY: plain kill(2) on our own unreaped child.
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
    });
    // stderr is drained on its own thread so a chatty child cannot block
    // on a full pipe; only the first 4 KiB are kept.
    let stderr = child.stderr.take().map(|mut e| {
        std::thread::spawn(move || {
            let mut kept = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                match e.read(&mut buf) {
                    Ok(0) => break,
                    Ok(k) => {
                        let room = 4096usize.saturating_sub(kept.len());
                        kept.extend_from_slice(&buf[..k.min(room)]);
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            String::from_utf8_lossy(&kept).into_owned()
        })
    });
    let mut stopped: Option<String> = None;
    if let Some(mut out) = child.stdout.take() {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match out.read(&mut buf) {
                Ok(0) => break,
                Ok(k) => {
                    if let Err(why) = on_chunk(&buf[..k]) {
                        stopped = Some(why);
                        break;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    stopped = Some(format!("reading its output failed: {e}"));
                    break;
                }
            }
        }
    }
    if stopped.is_some() {
        let _ = child.kill();
    }
    let _ = done.send(());
    let _ = watchdog.join();
    let status = child.wait()?;
    let err = stderr.and_then(|h| h.join().ok()).unwrap_or_default();
    if let Some(why) = fired.lock().unwrap_or_else(|e| e.into_inner()).take() {
        return Ok(Ended::Cut(why));
    }
    Ok(match stopped {
        Some(why) => Ended::Cut(why),
        None => Ended::Exited(status, err),
    })
}

/// One listing batch: its stdout, or why it was cut short.
enum Batch {
    Done(String),
    Cut(String),
}

/// The flags every `debugfs` run here starts with. `-c` is catastrophic
/// mode: read-only, no bitmaps, the least of the image parsed. `-n` skips
/// metadata checksum checks: with them, a directory block whose checksum
/// the guest broke lists nothing on stdout (only an error on stderr, and
/// debugfs still exits 0), so the directory would read as emptied.
const DEBUGFS_FLAGS: [&str; 2] = ["-c", "-n"];

/// Lists `dirs` with one `debugfs -c -n -f` (see [`DEBUGFS_FLAGS`]),
/// reading at most `max_bytes` of output within `timeout`.
fn debugfs_batch(
    image: &Path,
    cmdfile: &Path,
    dirs: &[(String, u64)],
    timeout: Duration,
    max_bytes: u64,
    cancel: Cancel,
) -> io::Result<Batch> {
    std::fs::write(cmdfile, ls_script(dirs)?)?;
    let mut cmd = Command::new("debugfs");
    cmd.args(DEBUGFS_FLAGS)
        .arg("-f")
        .arg(cmdfile)
        .arg(image)
        // `ls -l` prints times in local time unless TZ is GMT.
        .env("TZ", "GMT");
    let mut out = Vec::new();
    let ended = run_bounded(&mut cmd, ToolLimits::debugfs(), timeout, cancel, |chunk| {
        if (out.len() + chunk.len()) as u64 > max_bytes {
            return Err(format!(
                "its listing passed the {} MiB output budget",
                MAX_LISTING_BYTES / (1024 * 1024)
            ));
        }
        out.extend_from_slice(chunk);
        Ok(())
    })?;
    match ended {
        Ended::Cut(why) => Ok(Batch::Cut(why)),
        Ended::Exited(status, _) if status.success() => Ok(Batch::Done(
            // Valid UTF-8 (the usual case) is taken over without a copy.
            String::from_utf8(out)
                .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()),
        )),
        Ended::Exited(status, err) => Err(io::Error::other(format!(
            "debugfs exited with {status}: {}",
            err.trim()
        ))),
    }
}

/// Inserts `e` under its path, or, when another entry already has that
/// key (names that were not UTF-8 all read as U+FFFD), under
/// `<path>#<inode>` (then `#<inode>.<n>`), so no entry is lost. The
/// entry's `path` is set to its key, which is returned.
fn insert_unique(m: &mut BTreeMap<String, Entry>, mut e: Entry) -> String {
    let mut key = e.path.clone();
    if m.contains_key(&key) {
        key = format!("{}#{}", e.path, e.inode);
        let mut n = 2;
        while m.contains_key(&key) {
            key = format!("{}#{}.{n}", e.path, e.inode);
            n += 1;
        }
    }
    e.path = key.clone();
    m.insert(key.clone(), e);
    key
}

/// Inode of the root directory on ext4.
const ROOT_INODE: u64 = 2;

/// Refuses to parse a guest-written image with an e2fsprogs older than
/// [`crate::distro::E2FSPROGS_MIN`]; the error becomes a note in place of
/// `filesystem.json`. It checks the `debugfs` this process will run: the
/// first on its PATH, which the runner pins to
/// [`SYSTEM_PATH`](crate::sandbox::runner::SYSTEM_PATH), the one the
/// doctor checks too.
fn require_e2fsprogs() -> io::Result<()> {
    e2fsprogs_here()
        .map(|_| ())
        .map_err(|e| io::Error::other(format!("{e}; the disk comparison is refused")))
}

/// [`crate::distro::e2fsprogs_in`] on this process's own PATH.
fn e2fsprogs_here() -> Result<String, String> {
    crate::distro::e2fsprogs_in(&std::env::var_os("PATH").unwrap_or_default())
}

/// `<image><suffix>`, a scratch file next to the image.
fn beside(image: &Path, suffix: &str) -> PathBuf {
    let mut p = image.as_os_str().to_owned();
    p.push(suffix);
    PathBuf::from(p)
}

/// Every entry on the ext4 `image`, walked breadth first with one
/// `debugfs -f` per depth level, directories addressed by inode, then the
/// content hashes of watched files. Symlinks are listed, never followed.
/// A directory that cannot be listed (a rejected listing, a budget or the
/// time running out, a stop request, or the depth limit) is recorded in
/// `skipped`, with a note in `notes`.
pub fn manifest(image: &Path, notes: &mut Vec<String>, cancel: Cancel) -> io::Result<Manifest> {
    require_e2fsprogs()?;
    let cmdfile = beside(image, ".fsdiff-cmds");
    let deadline = Instant::now() + MANIFEST_TIMEOUT;
    let result = walk(image, &cmdfile, notes, deadline, cancel).map(|mut m| {
        hash_watched(image, &cmdfile, &mut m, deadline, cancel);
        m
    });
    let _ = std::fs::remove_file(&cmdfile);
    result
}

/// Records directories that could not be listed, with a note for the
/// first [`MAX_SKIP_NOTES`] of them and a count of the rest.
struct Skips<'a> {
    notes: &'a mut Vec<String>,
    noted: usize,
}

impl Skips<'_> {
    fn add(&mut self, m: &mut Manifest, dir: &str, ino: u64, reason: &str) {
        if self.noted < MAX_SKIP_NOTES {
            self.notes.push(format!(
                "disk comparison left out {} (inode {ino}): {reason}",
                sanitize(dir)
            ));
        }
        self.noted += 1;
        m.skipped.push(Skipped {
            path: dir.to_string(),
            reason: reason.to_string(),
        });
    }

    fn finish(self) {
        if self.noted > MAX_SKIP_NOTES {
            self.notes.push(format!(
                "disk comparison left out {} more directories (filesystem.json lists them under skipped)",
                self.noted - MAX_SKIP_NOTES
            ));
        }
    }
}

fn walk(
    image: &Path,
    cmdfile: &Path,
    notes: &mut Vec<String>,
    deadline: Instant,
    cancel: Cancel,
) -> io::Result<Manifest> {
    let mut out = Manifest::default();
    let mut skips = Skips { notes, noted: 0 };
    let mut seen = HashSet::from([ROOT_INODE]);
    let mut level = vec![("/".to_string(), ROOT_INODE)];
    let mut bytes_left = MAX_LISTING_BYTES;
    let entry_budget = format!("the disk comparison passed its {MAX_ENTRIES} entry budget");
    for depth in 0..MAX_DEPTH {
        if level.is_empty() {
            break;
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        let batch = if cancel.requested() {
            Batch::Cut(STOPPED.into())
        } else if remaining.is_zero() {
            Batch::Cut("the disk comparison ran out of time".into())
        } else {
            debugfs_batch(image, cmdfile, &level, remaining, bytes_left, cancel)?
        };
        let text = match batch {
            Batch::Done(text) => text,
            Batch::Cut(why) => {
                // A cut batch's output is not trusted at all; every
                // directory below this level is below one of these.
                for (dir, ino) in &level {
                    skips.add(&mut out, dir, *ino, &why);
                }
                level.clear();
                break;
            }
        };
        bytes_left = bytes_left.saturating_sub(text.len() as u64);
        let inodes: Vec<u64> = level.iter().map(|(_, i)| *i).collect();
        let sections = split_sections(&text, &inodes);
        drop(text);
        if depth == 0
            && !sections[0]
                .as_deref()
                .is_some_and(|s| s.lines().any(|l| l.starts_with('/')))
        {
            return Err(io::Error::other(format!(
                "debugfs could not list / on {}",
                image.display()
            )));
        }
        let mut next = Vec::new();
        let mut full = false;
        for ((dir, ino), section) in level.iter().zip(&sections) {
            let Some(section) = section.as_deref() else {
                skips.add(
                    &mut out,
                    dir,
                    *ino,
                    "its listing's echo appears more than once (a forged file name)",
                );
                continue;
            };
            // Every directory that can be read lists its own `.`. Without
            // it the listing failed (debugfs reports that on stderr only and
            // still exits 0), and an empty listing would read as every
            // child deleted.
            if !lists_self(section, *ino) {
                skips.add(&mut out, dir, *ino, "its listing is empty or unreadable");
                continue;
            }
            let Some(entries) = parse_listing(section, dir) else {
                skips.add(
                    &mut out,
                    dir,
                    *ino,
                    "its listing holds lines that are not directory entries",
                );
                continue;
            };
            // A directory is taken whole or not at all, so the budget never
            // leaves half a listing that would read as deletions.
            if full || out.entries.len() + entries.len() > MAX_ENTRIES {
                full = true;
                skips.add(&mut out, dir, *ino, &entry_budget);
                continue;
            }
            for e in entries {
                let (is_dir, inode) = (e.kind == Kind::Dir, e.inode);
                // The final key: a colliding name is renamed, and its
                // children are walked under the new name.
                let key = insert_unique(&mut out.entries, e);
                if is_dir && seen.insert(inode) {
                    next.push((key, inode));
                }
            }
        }
        if full {
            for (dir, ino) in &next {
                skips.add(&mut out, dir, *ino, &entry_budget);
            }
            next.clear();
        }
        level = next;
    }
    // Directories still queued sit below the depth limit: never listed, so
    // what they hold is unknown rather than absent.
    for (dir, ino) in &level {
        skips.add(
            &mut out,
            dir,
            *ino,
            &format!("it is deeper than {MAX_DEPTH} directories"),
        );
    }
    skips.finish();
    Ok(out)
}

/// Persistence locations whose files the baseline hashes, as the disk sign
/// "Added a persistence hook" watches them (`report::signs::disk` keeps
/// the same list; a test there checks they agree). A component may hold
/// one `*`.
pub const CONTENT_PERSISTENCE: &[&str] = &[
    "/etc/cron*",
    "/var/spool/cron",
    "/etc/systemd",
    "/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/etc/init.d",
    "/etc/rc*.d",
    "/etc/ld.so.preload",
    "/root/.ssh",
    "/home/*/.ssh",
    "/etc/profile*",
    "/etc/bash.bashrc",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers*",
];

/// System program and library directories whose files the baseline hashes,
/// as "Changed system programs" watches them.
pub const CONTENT_SYSTEM: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
    "/lib*",
    "/usr/lib*",
    "/boot",
];

fn component_matches(pat: &str, s: &str) -> bool {
    match pat.split_once('*') {
        Some((pre, post)) => {
            s.len() >= pre.len() + post.len() && s.starts_with(pre) && s.ends_with(post)
        }
        None => pat == s,
    }
}

fn matches_location(pat: &str, path: &str) -> bool {
    let mut parts = path.split('/');
    pat.split('/')
        .all(|p| parts.next().is_some_and(|s| component_matches(p, s)))
}

fn is_persistence_path(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path);
    matches!(name, ".bashrc" | ".profile")
        || CONTENT_PERSISTENCE
            .iter()
            .any(|p| matches_location(p, path))
}

/// Whether the content of a regular file at `path` is compared, not only
/// its metadata.
pub fn content_watched(path: &str) -> bool {
    is_persistence_path(path) || CONTENT_SYSTEM.iter().any(|p| matches_location(p, path))
}

/// The watched regular files of `m` to hash, persistence files first
/// (small, and the likeliest target), then by path, within
/// [`CONTENT_MAX_FILES`] and [`CONTENT_MAX_BYTES`]; and how many watched
/// files were left out.
fn content_candidates(m: &Manifest) -> (Vec<&Entry>, usize) {
    let mut watched: Vec<&Entry> = m
        .entries
        .values()
        .filter(|e| e.kind == Kind::File && content_watched(&e.path))
        .collect();
    watched.sort_by_key(|e| (!is_persistence_path(&e.path), e.path.as_str()));
    let (mut picked, mut left, mut bytes) = (Vec::new(), 0, 0u64);
    for e in watched {
        if e.size > HASH_MAX_BYTES
            || picked.len() >= CONTENT_MAX_FILES
            || bytes + e.size > CONTENT_MAX_BYTES
        {
            left += 1;
            continue;
        }
        bytes += e.size;
        picked.push(e);
    }
    (picked, left)
}

/// Fills `m.content` for the watched files within the caps.
fn hash_watched(image: &Path, cmdfile: &Path, m: &mut Manifest, deadline: Instant, cancel: Cancel) {
    let (picked, left) = content_candidates(m);
    let files: Vec<(String, u64, u64)> = picked
        .iter()
        .map(|e| (e.path.clone(), e.inode, e.size))
        .collect();
    let hashes = cat_hashes(image, cmdfile, &files, deadline, cancel);
    let mut missed = left;
    for ((path, _, _), h) in files.into_iter().zip(hashes) {
        match h {
            Some(h) => {
                m.content.insert(path, h);
            }
            None => missed += 1,
        }
    }
    m.content_unchecked = missed;
}

/// The `debugfs -f` script printing each of `inodes`.
fn cat_script(inodes: &[u64]) -> io::Result<String> {
    let mut script = String::new();
    for &ino in inodes {
        script.push_str(&cat_command(ino)?);
        script.push('\n');
    }
    Ok(script)
}

/// Splits the stdout of a `cat` batch into each file's SHA-256 as it
/// streams. debugfs echoes `debugfs: cat <N>` and then writes the file's
/// bytes, never more than its size. The stream must be exactly echo,
/// `size` bytes, echo, ... for every file in order: anything else (a file
/// that could not be read whole shifts every later byte, and the guest
/// controls those bytes) fails the whole batch.
struct CatStream<'a> {
    files: &'a [(u64, u64)],
    idx: usize,
    /// Bytes of the current echo matched so far, or `None` in a body.
    echo: Option<usize>,
    left: u64,
    hasher: Sha256,
    hashes: Vec<String>,
}

impl<'a> CatStream<'a> {
    fn new(files: &'a [(u64, u64)]) -> CatStream<'a> {
        CatStream {
            files,
            idx: 0,
            echo: Some(0),
            left: 0,
            hasher: Sha256::new(),
            hashes: Vec::new(),
        }
    }

    fn feed(&mut self, mut chunk: &[u8]) -> Result<(), String> {
        while !chunk.is_empty() {
            match self.echo {
                Some(at) => {
                    let Some(&(ino, size)) = self.files.get(self.idx) else {
                        return Err("debugfs wrote more than the files hold".into());
                    };
                    let want = format!("debugfs: cat <{ino}>\n");
                    let rest = &want.as_bytes()[at..];
                    let n = rest.len().min(chunk.len());
                    if chunk[..n] != rest[..n] {
                        return Err("debugfs output lost its framing".into());
                    }
                    chunk = &chunk[n..];
                    if at + n == want.len() {
                        self.echo = None;
                        self.left = size;
                        self.close_if_done();
                    } else {
                        self.echo = Some(at + n);
                    }
                }
                None => {
                    let n = self.left.min(chunk.len() as u64) as usize;
                    self.hasher.update(&chunk[..n]);
                    self.left -= n as u64;
                    chunk = &chunk[n..];
                    self.close_if_done();
                }
            }
        }
        Ok(())
    }

    /// Ends the current body once all its bytes arrived.
    fn close_if_done(&mut self) {
        if self.echo.is_none() && self.left == 0 {
            let h = std::mem::replace(&mut self.hasher, Sha256::new());
            self.hashes.push(format!("{:x}", h.finalize()));
            self.idx += 1;
            self.echo = Some(0);
        }
    }

    /// Every hash, only when each file came out whole and nothing else did.
    fn finish(self) -> Option<Vec<String>> {
        (self.echo == Some(0) && self.idx == self.files.len()).then_some(self.hashes)
    }
}

/// SHA-256 of each `(path, inode, size)`, read by inode in `debugfs -c`
/// batches of [`CAT_BATCH`] within `deadline`; `None` for each file of a
/// batch that failed, and for every file left once a stop is requested.
fn cat_hashes(
    image: &Path,
    cmdfile: &Path,
    files: &[(String, u64, u64)],
    deadline: Instant,
    cancel: Cancel,
) -> Vec<Option<String>> {
    let mut out = Vec::with_capacity(files.len());
    for chunk in files.chunks(CAT_BATCH) {
        if cancel.requested() {
            out.resize(files.len(), None);
            break;
        }
        let batch: Vec<(u64, u64)> = chunk.iter().map(|(_, i, s)| (*i, *s)).collect();
        match cat_batch(image, cmdfile, &batch, deadline, cancel)
            .ok()
            .flatten()
        {
            Some(h) => out.extend(h.into_iter().map(Some)),
            None => out.extend(std::iter::repeat_n(None, chunk.len())),
        }
    }
    out
}

fn cat_batch(
    image: &Path,
    cmdfile: &Path,
    files: &[(u64, u64)],
    deadline: Instant,
    cancel: Cancel,
) -> io::Result<Option<Vec<String>>> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Ok(None);
    }
    let inodes: Vec<u64> = files.iter().map(|(i, _)| *i).collect();
    std::fs::write(cmdfile, cat_script(&inodes)?)?;
    let mut cmd = Command::new("debugfs");
    cmd.args(DEBUGFS_FLAGS).arg("-f").arg(cmdfile).arg(image);
    let mut stream = CatStream::new(files);
    let ended = run_bounded(&mut cmd, ToolLimits::debugfs(), remaining, cancel, |c| {
        stream.feed(c)
    })?;
    Ok(match ended {
        Ended::Exited(status, _) if status.success() => stream.finish(),
        _ => None,
    })
}

fn changes(before: &Entry, after: &Entry) -> Vec<Change> {
    let mut c = Vec::new();
    // A directory's size and time move with its children, which are
    // listed themselves.
    let dir = before.kind == Kind::Dir && after.kind == Kind::Dir;
    if !dir && before.size != after.size {
        c.push(Change::Size);
    }
    if !dir && before.mtime != after.mtime {
        c.push(Change::Mtime);
    }
    if before.mode != after.mode {
        c.push(Change::Mode);
    }
    if (before.uid, before.gid) != (after.uid, after.gid) {
        c.push(Change::Owner);
    }
    if before.inode != after.inode {
        c.push(Change::Inode);
    }
    if before.kind != after.kind {
        c.push(Change::Kind);
    }
    c
}

/// Drops the guest helper's key file from a baseline taken after
/// `prepare_rootfs` wrote it: the helper removes it at start, so it would
/// otherwise show as deleted in every session. Only the baseline loses it,
/// so a file a sample later puts at that path is still "added".
pub fn forget_helper_key(mut baseline: Manifest) -> Manifest {
    let key = format!("/{}", crate::sandbox::runner::rootfs::HELPER_KEY_FILE);
    baseline.entries.remove(&key);
    baseline.content.remove(&key);
    baseline
}

/// Whether a directory strictly above `path` is in `dirs`.
fn under_any(path: &str, dirs: &HashSet<&str>) -> bool {
    if dirs.is_empty() {
        return false;
    }
    path.match_indices('/')
        .map(|(i, _)| if i == 0 { "/" } else { &path[..i] })
        .any(|anc| dirs.contains(anc))
}

/// What was added, modified (with how) and deleted between two
/// manifests, each list sorted by path. Nothing below a directory either
/// side could not list is compared: it is neither added nor deleted, and
/// the directory is carried into `skipped`. A watched file with unchanged
/// metadata is modified when its content hash differs; when the after
/// manifest did not hash it, it is left in `pending` for [`hash_added`].
pub fn diff(before: &Manifest, after: &Manifest) -> FsDiff {
    let mut d = FsDiff::default();
    let mut skipped_dirs: HashSet<&str> = HashSet::new();
    for s in before.skipped.iter().chain(&after.skipped) {
        if skipped_dirs.insert(s.path.as_str()) {
            d.skipped.push(s.clone());
        }
    }
    for (path, a) in &after.entries {
        match before.entries.get(path) {
            None if under_any(path, &skipped_dirs) => {}
            None => d.added.push(a.clone()),
            Some(b) => {
                let mut c = changes(b, a);
                if c.contains(&Change::Size) {
                    d.size_before.insert(path.clone(), b.size);
                }
                let file = b.kind == Kind::File && a.kind == Kind::File;
                if let (true, Some(hb)) = (file, before.content.get(path)) {
                    match after.content.get(path) {
                        Some(ha) if ha != hb => c.push(Change::Content),
                        Some(_) => {}
                        // Metadata already shows a change; only an
                        // otherwise identical file needs its bytes read.
                        None if c.is_empty() => d.pending.push((a.clone(), hb.clone())),
                        None => {}
                    }
                }
                if !c.is_empty() {
                    d.modified.push((a.clone(), c));
                }
            }
        }
    }
    d.deleted = before
        .entries
        .iter()
        .filter(|(p, _)| !after.entries.contains_key(*p) && !under_any(p, &skipped_dirs))
        .map(|(_, e)| e.clone())
        .collect();
    d.content_hashed = before.content.len();
    d.content_unchecked = before.content_unchecked;
    d
}

/// Reads back the watched files `diff` left pending and marks the ones
/// whose content changed as modified (`content`); one that cannot be read
/// is recorded as skipped. Then hashes added regular files of at most
/// [`HASH_MAX_BYTES`], the first [`HASH_MAX_FILES`] of them by path, into
/// `hashes` (path → hex). Every file is read by inode, in bounded
/// `debugfs` batches; others get no hash.
pub fn hash_added(
    image: &Path,
    diff: &mut FsDiff,
    hashes: &mut BTreeMap<String, String>,
    cancel: Cancel,
) {
    let cmdfile = beside(image, ".fsdiff-cat");
    let deadline = Instant::now() + TOOL_TIMEOUT;
    let pending = std::mem::take(&mut diff.pending);
    if !pending.is_empty() {
        let files: Vec<(String, u64, u64)> = pending
            .iter()
            .map(|(e, _)| (e.path.clone(), e.inode, e.size))
            .collect();
        let got = cat_hashes(image, &cmdfile, &files, deadline, cancel);
        for ((e, before), h) in pending.into_iter().zip(got) {
            match h {
                Some(h) if h != before => diff.modified.push((e, vec![Change::Content])),
                Some(_) => {}
                None => diff.skipped.push(Skipped {
                    path: e.path,
                    reason: "its content could not be read back for comparison".into(),
                }),
            }
        }
        diff.modified.sort_by(|a, b| a.0.path.cmp(&b.0.path));
    }
    let files: Vec<(String, u64, u64)> = diff
        .added
        .iter()
        .filter(|e| e.kind == Kind::File && e.size <= HASH_MAX_BYTES)
        .take(HASH_MAX_FILES)
        .map(|e| (e.path.clone(), e.inode, e.size))
        .collect();
    let got = cat_hashes(image, &cmdfile, &files, deadline, cancel);
    for ((path, _, _), h) in files.into_iter().zip(got) {
        if let Some(h) = h {
            hashes.insert(path, h);
        }
    }
    let _ = std::fs::remove_file(&cmdfile);
}

#[derive(Serialize)]
struct Summary {
    added: usize,
    modified: usize,
    deleted: usize,
}

#[derive(Serialize)]
struct ChangeOut {
    change: &'static str,
    path: String,
    kind: Kind,
    size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    size_before: Option<u64>,
    mode: String,
    uid: u32,
    gid: u32,
    mtime: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    changed: Option<Vec<Change>>,
}

/// How many watched files the baseline hashed, and how many its caps
/// left to metadata only.
#[derive(Serialize)]
struct Content {
    hashed: usize,
    unchecked: usize,
}

#[derive(Serialize)]
struct Doc<'a> {
    summary: Summary,
    accuracy: &'a str,
    content: Content,
    /// Paths that could not be compared; the disk signs read not checked
    /// while this is not empty.
    skipped: Vec<Skipped>,
    changes: Vec<ChangeOut>,
}

fn change_out(change: &'static str, e: &Entry) -> ChangeOut {
    ChangeOut {
        change,
        path: sanitize(&e.path),
        kind: e.kind,
        size: e.size,
        size_before: None,
        mode: format!("{:04o}", e.mode & 0o7777),
        uid: e.uid,
        gid: e.gid,
        mtime: rfc3339_utc(e.mtime),
        sha256: None,
        changed: None,
    }
}

/// `filesystem.json`: summary counts, the accuracy note, the content
/// coverage, what could not be compared, and every change sorted by path.
/// Paths are sanitised; a modified entry shows its new state, what
/// `changed`, and its old size when that changed; deleted entries show
/// their last state.
pub fn render_json(
    diff: &FsDiff,
    hashes: &BTreeMap<String, String>,
    accuracy_note: &str,
) -> String {
    let mut rows: Vec<(&str, ChangeOut)> = Vec::new();
    for e in &diff.added {
        let mut c = change_out("added", e);
        c.sha256 = hashes.get(&e.path).cloned();
        rows.push((&e.path, c));
    }
    for (e, ch) in &diff.modified {
        let mut c = change_out("modified", e);
        c.changed = Some(ch.clone());
        c.size_before = diff.size_before.get(&e.path).copied();
        rows.push((&e.path, c));
    }
    for e in &diff.deleted {
        rows.push((&e.path, change_out("deleted", e)));
    }
    rows.sort_by(|a, b| a.0.cmp(b.0));
    let doc = Doc {
        summary: Summary {
            added: diff.added.len(),
            modified: diff.modified.len(),
            deleted: diff.deleted.len(),
        },
        accuracy: accuracy_note,
        content: Content {
            hashed: diff.content_hashed,
            unchecked: diff.content_unchecked,
        },
        skipped: diff
            .skipped
            .iter()
            .map(|s| Skipped {
                path: sanitize(&s.path),
                reason: sanitize(&s.reason),
            })
            .collect(),
        changes: rows.into_iter().map(|(_, c)| c).collect(),
    };
    let mut s = serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string());
    s.push('\n');
    s
}

/// Replays the journal of the (throwaway) image so a guest that did not
/// shut down cleanly still reads consistently. Only the journal is
/// replayed (`-E journal_only`): no full check and no repairs, so far less
/// of e2fsck's code runs over guest-written metadata, and debugfs reads
/// the rest as it is. Exit codes 0, 1 and 2 mean clean or replayed.
pub fn repair(image: &Path, cancel: Cancel) -> io::Result<()> {
    require_e2fsprogs()?;
    let limits = ToolLimits {
        max_as: TOOL_MAX_AS,
        max_cpu_s: TOOL_MAX_CPU_S,
        // A replay rewrites blocks inside the image, never past its end.
        max_fsize: std::fs::metadata(image)?.len(),
    };
    let mut cmd = Command::new("e2fsck");
    cmd.arg("-y").arg("-E").arg("journal_only").arg(image);
    match run_bounded(&mut cmd, limits, TOOL_TIMEOUT, cancel, |_| Ok(()))? {
        Ended::Exited(status, _) => match status.code() {
            Some(0..=2) => Ok(()),
            _ => Err(io::Error::other(format!(
                "e2fsck -E journal_only exited with {status}"
            ))),
        },
        Ended::Cut(why) => Err(io::Error::other(format!("e2fsck was stopped: {why}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real `debugfs` 1.47.4 stdout (`TZ=GMT`) for `ls -l -p <14>` then
    /// `ls -l <14>` (`/tmp/drop`) on an image made with `mke2fs -d`.
    const FIXTURE: &str = include_str!("fixtures/debugfs_ls_tmp_drop.txt");
    /// 2026-11-21T17:44:00Z, the minute `ls -l` shows.
    const T: i64 = 1_795_283_040;

    fn entry(path: &str, kind: Kind, inode: u64, mode: u32, size: u64, mtime: i64) -> Entry {
        Entry {
            path: path.into(),
            kind,
            inode,
            mode,
            uid: 501,
            gid: 0,
            size,
            mtime,
        }
    }

    #[test]
    fn parse_ls_fixture() {
        let got = parse_ls(FIXTURE, "/tmp/drop");
        assert_eq!(
            got,
            vec![
                entry("/tmp/drop/cache", Kind::Dir, 15, 0o040755, 0, T),
                entry("/tmp/drop/pw", Kind::Symlink, 16, 0o120755, 11, T),
                entry("/tmp/drop/run.sh", Kind::File, 17, 0o100755, 7, T),
            ]
        );
        // The root's children have no doubled slash.
        let root = "/2/040755/0/0/.//\n/12/040755/0/0/etc//\n";
        assert_eq!(parse_ls(root, "/")[0].path, "/etc");
    }

    fn map(entries: &[Entry]) -> Manifest {
        entries
            .iter()
            .map(|e| (e.path.clone(), e.clone()))
            .collect()
    }

    #[test]
    fn helper_key_is_not_a_deletion_but_a_new_one_is_added() {
        let key = format!("/{}", crate::sandbox::runner::rootfs::HELPER_KEY_FILE);
        assert_eq!(key, "/etc/sysmond.key");
        let keep = entry("/etc/hostname", Kind::File, 20, 0o100644, 6, T);
        let before: Manifest = [
            (key.clone(), entry(&key, Kind::File, 21, 0o100600, 65, T)),
            (keep.path.clone(), keep.clone()),
        ]
        .into_iter()
        .collect();
        let after: Manifest = [(keep.path.clone(), keep.clone())].into_iter().collect();
        // Unfiltered: a deletion in every session.
        assert_eq!(diff(&before, &after).deleted.len(), 1);
        let base = forget_helper_key(before);
        assert_eq!(diff(&base, &after), FsDiff::default());
        // A file a sample puts there later is still added.
        let mut planted = after.clone();
        planted
            .entries
            .insert(key.clone(), entry(&key, Kind::File, 30, 0o100644, 3, T));
        let d = diff(&base, &planted);
        assert_eq!(d.added.len(), 1);
        assert_eq!(d.added[0].path, key);
        assert!(d.deleted.is_empty());
    }

    #[test]
    fn diff_classifies() {
        let same = entry("/etc/hostname", Kind::File, 20, 0o100644, 6, T);
        let gone = entry("/etc/old", Kind::File, 21, 0o100644, 1, T);
        let grown = entry("/var/log/messages", Kind::File, 22, 0o100640, 100, T);
        let swapped = entry("/usr/bin/ls", Kind::File, 23, 0o100755, 900, T);
        let before = map(&[same.clone(), gone.clone(), grown.clone(), swapped.clone()]);

        let new = entry("/tmp/x", Kind::File, 30, 0o100755, 123, T + 60);
        let grown2 = Entry {
            size: 200,
            mtime: T + 120,
            ..grown.clone()
        };
        let swapped2 = Entry {
            inode: 31,
            ..swapped.clone()
        };
        let after = map(&[same, new.clone(), grown2.clone(), swapped2.clone()]);

        let d = diff(&before, &after);
        assert_eq!(d.added, vec![new]);
        assert_eq!(d.deleted, vec![gone]);
        assert_eq!(
            d.modified,
            vec![
                (swapped2, vec![Change::Inode]),
                (grown2, vec![Change::Size, Change::Mtime]),
            ]
        );
    }

    #[test]
    fn json_shape_and_sanitize() {
        let mut d = FsDiff {
            added: vec![
                entry("/tmp/x", Kind::File, 30, 0o100755, 123, T),
                entry("/tmp/evil\u{202e}txt.sh", Kind::File, 32, 0o100644, 1, T),
            ],
            modified: vec![(
                entry("/var/log/messages", Kind::File, 22, 0o100640, 200, T),
                vec![Change::Size, Change::Mtime],
            )],
            deleted: vec![entry("/etc/old", Kind::File, 21, 0o100644, 1, T)],
            ..FsDiff::default()
        };
        d.added.sort_by(|a, b| a.path.cmp(&b.path));
        let mut hashes = BTreeMap::new();
        hashes.insert("/tmp/x".to_string(), "ab".repeat(32));
        let out = render_json(
            &d,
            &hashes,
            "best-effort: unsynced guest writes may be missing",
        );
        assert!(!out.contains('\u{202e}'));
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["summary"]["added"], 2);
        assert_eq!(v["summary"]["modified"], 1);
        assert_eq!(v["summary"]["deleted"], 1);
        assert_eq!(
            v["accuracy"],
            "best-effort: unsynced guest writes may be missing"
        );
        let changes = v["changes"].as_array().unwrap();
        assert_eq!(changes.len(), 4);
        let paths: Vec<&str> = changes
            .iter()
            .map(|c| c["path"].as_str().unwrap())
            .collect();
        let mut sorted = paths.clone();
        sorted.sort();
        assert_eq!(paths, sorted);
        assert!(!paths.iter().any(|p| p.contains('\u{202e}')));

        let x = changes.iter().find(|c| c["path"] == "/tmp/x").unwrap();
        assert_eq!(x["change"], "added");
        assert_eq!(x["kind"], "file");
        assert_eq!(x["size"], 123);
        assert_eq!(x["mode"], "0755");
        assert_eq!(x["uid"], 501);
        assert_eq!(x["gid"], 0);
        assert_eq!(x["mtime"], "2026-11-21T17:44:00Z");
        assert_eq!(x["sha256"], "ab".repeat(32));

        let m = changes
            .iter()
            .find(|c| c["path"] == "/var/log/messages")
            .unwrap();
        assert_eq!(m["change"], "modified");
        assert_eq!(m["changed"], serde_json::json!(["size", "mtime"]));

        let del = changes.iter().find(|c| c["path"] == "/etc/old").unwrap();
        assert_eq!(del["change"], "deleted");
    }

    #[test]
    fn commands_never_carry_paths() {
        let long = format!("/{}", "a".repeat(300));
        let dirs = [("/!echo PWNED #".to_string(), 13), (long, 14)];
        let script = ls_script(&dirs).unwrap();
        assert!(!script.contains("PWNED") && !script.contains("aaaa"));
        for line in script.lines() {
            let ino = line
                .strip_prefix("ls -l -p <")
                .or_else(|| line.strip_prefix("ls -l <"))
                .and_then(|r| r.strip_suffix('>'))
                .unwrap();
            assert!(ino.parse::<u64>().is_ok(), "{line}");
        }
        assert_eq!(cat_command(17).unwrap(), "cat <17>");
        assert!(guard_line(&"x".repeat(1001)).is_err());
        assert!(guard_line("ls -l <2>").is_ok());
    }

    /// Real `debugfs` 1.47.4 output for a directory holding a file named
    /// `a\nb`: the raw name splits the parsable line in two.
    const NEWLINE_FIXTURE: &str = include_str!("fixtures/debugfs_ls_newline_name.txt");

    #[test]
    fn forged_lines_reject_the_section() {
        let secs = split_sections(FIXTURE, &[14]);
        let sec = secs[0].as_deref().unwrap();
        assert_eq!(parse_listing(sec, "/tmp/drop").unwrap().len(), 3);
        // Unused slots (an empty lost+found) are listing lines, not junk.
        let slots = "/11/040700/0/0/.//\n/2/040755/0/0/..//\n/0/000000/0/0//0/\n\
                     \x20    11   40700 (2)      0      0   12288 21-Nov-2026 17:46 .\n\
                     \x20     0       0 (0)      0      0       0                   \n";
        assert_eq!(parse_listing(slots, "/lost+found"), Some(vec![]));
        let secs = split_sections(NEWLINE_FIXTURE, &[13]);
        assert_eq!(parse_listing(secs[0].as_deref().unwrap(), "/d"), None);
        // A name `x\n/99/100644/0/0/evil/5/\ndebugfs: ls -l -p <14>` forges
        // an entry and the next directory's echo: both sections go.
        let text = "debugfs: ls -l -p <13>\n/13/040755/0/0/.//\n/20/100644/0/0/x\n\
                    /99/100644/0/0/evil/5/\ndebugfs: ls -l -p <14>\n/21/100644/0/0/ok/1/\n\
                    debugfs: ls -l -p <14>\n/14/040755/0/0/.//\n";
        assert_eq!(accepted(text, &[13, 14]), vec![None, None]);
    }

    #[test]
    fn colliding_paths_keep_distinct_keys() {
        let mut m = BTreeMap::new();
        let a = entry("/d/\u{FFFD}", Kind::File, 15, 0o100644, 1, T);
        let b = entry("/d/\u{FFFD}", Kind::File, 16, 0o100644, 1, T);
        insert_unique(&mut m, a.clone());
        insert_unique(&mut m, b);
        insert_unique(
            &mut m,
            Entry {
                inode: 16,
                ..a.clone()
            },
        );
        assert_eq!(m.len(), 3);
        assert_eq!(m["/d/\u{FFFD}"].inode, 15);
        assert_eq!(m["/d/\u{FFFD}#16"].inode, 16);
        assert!(m.values().all(|e| m.get(&e.path) == Some(e)));
    }

    /// Accepted entries of every section `split_sections` keeps.
    fn accepted(text: &str, inodes: &[u64]) -> Vec<Option<Vec<Entry>>> {
        split_sections(text, inodes)
            .iter()
            .map(|s| s.as_deref().and_then(|s| parse_listing(s, "/x")))
            .collect()
    }

    #[test]
    fn duplicated_echoes_reject_the_directory() {
        // In directory 13 a file named
        // `x\ndebugfs: ls -l -p <14>\n/66/100644/0/0/forged/1/\ndebugfs: ls -l -p <15>\nzz`
        // forges the echoes of its siblings 14 and 15, which follow it in
        // the same batch.
        let text = "debugfs: ls -l -p <13>\n\
                    /13/040755/0/0/.//\n\
                    /20/100644/0/0/x\n\
                    debugfs: ls -l -p <14>\n\
                    /66/100644/0/0/forged/1/\n\
                    debugfs: ls -l -p <15>\n\
                    zz/1/\n\
                    debugfs: ls -l <13>\n\
                    \x20    13   40755 (2)      0      0    1024 21-Nov-2026 17:44 .\n\
                    debugfs: ls -l -p <14>\n\
                    /14/040755/0/0/.//\n\
                    /30/100644/0/0/real/4/\n\
                    debugfs: ls -l <14>\n\
                    debugfs: ls -l -p <15>\n\
                    /15/040755/0/0/.//\n\
                    debugfs: ls -l <15>\n";
        let got = accepted(text, &[13, 14, 15]);
        assert_eq!(got, vec![None, None, None]);
        // Without the forgery each directory is accepted.
        let clean = "debugfs: ls -l -p <14>\n/30/100644/0/0/real/4/\n\
                     debugfs: ls -l <14>\ndebugfs: ls -l -p <15>\n/15/040755/0/0/.//\n";
        let got = accepted(clean, &[14, 15]);
        assert_eq!(got[0].as_ref().unwrap().len(), 1);
        assert_eq!(got[1], Some(vec![]));
    }

    #[test]
    fn insert_unique_returns_the_final_key() {
        let mut m = BTreeMap::new();
        let a = entry("/d/\u{FFFD}", Kind::Dir, 15, 0o040755, 0, T);
        assert_eq!(insert_unique(&mut m, a.clone()), "/d/\u{FFFD}");
        let b = Entry { inode: 16, ..a };
        assert_eq!(insert_unique(&mut m, b), "/d/\u{FFFD}#16");
    }

    /// Real `debugfs -c -f` 1.47.4 stdout for `cat <15>`, `cat <14>`,
    /// `cat <16>`: a 30-byte file, an empty one and an 18-byte one.
    const CAT_FIXTURE: &[u8] = include_bytes!("fixtures/debugfs_cat_batch.txt");
    const CAT_FILES: [(u64, u64); 3] = [(15, 30), (14, 0), (16, 18)];

    fn sha(b: &[u8]) -> String {
        format!("{:x}", Sha256::digest(b))
    }

    fn cat(bytes: &[u8], files: &[(u64, u64)], step: usize) -> Option<Vec<String>> {
        let mut s = CatStream::new(files);
        for c in bytes.chunks(step.max(1)) {
            s.feed(c).ok()?;
        }
        s.finish()
    }

    #[test]
    fn cat_stream_splits_real_debugfs_output() {
        let want = vec![
            sha(b"root:x:0:0:root:/root:/bin/sh\n"),
            sha(b""),
            sha(b"#!/bin/sh\necho hi\n"),
        ];
        // However the pipe splits it.
        for step in [1, 2, 7, 64, 4096] {
            assert_eq!(cat(CAT_FIXTURE, &CAT_FILES, step), Some(want.clone()));
        }
        // Stopped early, or one byte long: nothing is trusted.
        assert_eq!(
            cat(&CAT_FIXTURE[..CAT_FIXTURE.len() - 1], &CAT_FILES, 64),
            None
        );
        let mut long = CAT_FIXTURE.to_vec();
        long.push(b'x');
        assert_eq!(cat(&long, &CAT_FILES, 64), None);
        // Another order or another inode than asked for.
        assert_eq!(cat(CAT_FIXTURE, &[(15, 30), (16, 0), (14, 18)], 64), None);
    }

    #[test]
    fn cat_stream_rejects_a_short_file_and_forged_echoes() {
        // File 20 (10 bytes) could not be read and came out empty. The
        // guest controls file 21's bytes and forges the echo of 21 inside
        // them, so a parser that trusted echoes would re-sync and give 21
        // the hash of bytes the guest chose. The total length shows it:
        // debugfs never writes more than a file's size.
        let evil = b"ORIGINAL\n";
        let mut body = b"debugfs: cat <21>\n".to_vec();
        body.extend_from_slice(evil);
        let mut stream = b"debugfs: cat <20>\n".to_vec();
        stream.extend_from_slice(b"debugfs: cat <21>\n");
        stream.extend_from_slice(&body);
        let files = [(20, 10), (21, body.len() as u64)];
        assert_eq!(cat(&stream, &files, 64), None);
        let files = [(20, 10), (21, evil.len() as u64)];
        assert_eq!(cat(&stream, &files, 3), None);
    }

    fn sh(script: &str) -> Command {
        let mut c = Command::new("sh");
        c.arg("-c").arg(script);
        c
    }

    #[test]
    fn bounded_children_are_killed_on_time_and_on_output() {
        let start = Instant::now();
        let ended = run_bounded(
            // `exec`, so the shell is the process that sleeps.
            &mut sh("exec sleep 30"),
            ToolLimits::debugfs(),
            Duration::from_millis(300),
            Cancel::never(),
            |_| Ok(()),
        )
        .unwrap();
        assert!(start.elapsed() < Duration::from_secs(10));
        assert!(
            matches!(&ended, Ended::Cut(why) if why.contains("ran longer")),
            "{ended:?}"
        );
        // A flood is cut by the reader, without waiting for the timeout.
        let mut seen = 0usize;
        let ended = run_bounded(
            &mut sh("yes"),
            ToolLimits::debugfs(),
            Duration::from_secs(60),
            Cancel::never(),
            |c| {
                seen += c.len();
                if seen > 1 << 20 {
                    Err("too much".into())
                } else {
                    Ok(())
                }
            },
        )
        .unwrap();
        assert!(
            matches!(&ended, Ended::Cut(why) if why == "too much"),
            "{ended:?}"
        );
        // A normal run hands over stdout and keeps stderr.
        let mut out = Vec::new();
        let ended = run_bounded(
            &mut sh("printf abc; echo oops >&2; exit 3"),
            ToolLimits::debugfs(),
            Duration::from_secs(60),
            Cancel::never(),
            |c| {
                out.extend_from_slice(c);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(out, b"abc");
        match ended {
            Ended::Exited(st, err) => {
                assert_eq!(st.code(), Some(3));
                assert_eq!(err.trim(), "oops");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn bounded_children_cannot_write_files() {
        // debugfs only ever writes to its stdout pipe; RLIMIT_FSIZE 0 makes
        // any file write fail instead of landing on disk.
        let dir = std::env::temp_dir().join(format!("fuuin-fsize-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("x");
        let ended = run_bounded(
            &mut sh(&format!("printf data > '{}'", f.display())),
            ToolLimits::debugfs(),
            Duration::from_secs(60),
            Cancel::never(),
            |_| Ok(()),
        )
        .unwrap();
        let wrote = std::fs::metadata(&f).map(|m| m.len()).unwrap_or(0);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(wrote, 0);
        assert!(matches!(ended, Ended::Exited(st, _) if !st.success()));
    }

    /// A stand-in for the runner's signal counter, one per test.
    static KILL_SIGNALS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static SKIP_SIGNALS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    #[test]
    fn a_stop_request_kills_the_running_child() {
        use std::sync::atomic::Ordering::SeqCst;
        // A signal from before the step does not count.
        KILL_SIGNALS.fetch_add(1, SeqCst);
        let cancel = Cancel::counting(|| KILL_SIGNALS.load(SeqCst));
        assert!(!cancel.requested());
        let bump = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(300));
            KILL_SIGNALS.fetch_add(1, SeqCst);
        });
        let start = Instant::now();
        let ended = run_bounded(
            &mut sh("exec sleep 30"),
            ToolLimits::debugfs(),
            Duration::from_secs(60),
            cancel,
            |_| Ok(()),
        )
        .unwrap();
        bump.join().unwrap();
        assert!(start.elapsed() < Duration::from_secs(10));
        assert!(
            matches!(&ended, Ended::Cut(why) if why == STOPPED),
            "{ended:?}"
        );
        assert!(cancel.requested());
    }

    #[test]
    fn after_a_stop_request_nothing_more_runs_and_all_is_skipped() {
        use std::sync::atomic::Ordering::SeqCst;
        let cancel = Cancel::counting(|| SKIP_SIGNALS.load(SeqCst));
        SKIP_SIGNALS.fetch_add(1, SeqCst);
        // No such image: any debugfs that ran would fail the walk.
        let tmp = std::env::temp_dir().join(format!("fuuin-stop-{}", std::process::id()));
        let image = tmp.join("none.img");
        let mut notes = Vec::new();
        let deadline = Instant::now() + Duration::from_secs(60);
        let m = walk(&image, &tmp.join("cmds"), &mut notes, deadline, cancel).unwrap();
        assert!(m.entries.is_empty());
        assert_eq!(m.skipped.len(), 1);
        assert_eq!(m.skipped[0].path, "/");
        assert_eq!(m.skipped[0].reason, STOPPED);
        // Every file of every batch is left unhashed, none is lost.
        let files: Vec<(String, u64, u64)> = (0..CAT_BATCH as u64 * 2 + 5)
            .map(|i| (format!("/f{i}"), 20 + i, 1))
            .collect();
        let got = cat_hashes(&image, &tmp.join("cmds"), &files, deadline, cancel);
        assert_eq!(got.len(), files.len());
        assert!(got.iter().all(Option::is_none));
    }

    #[test]
    fn a_listing_without_its_own_dot_entry_is_not_trusted() {
        let section: String = FIXTURE
            .lines()
            .filter(|l| !l.starts_with("debugfs: "))
            .flat_map(|l| [l, "\n"])
            .collect();
        assert!(lists_self(&section, 14));
        // Another directory's `.` is not this one's.
        assert!(!lists_self(&section, 13));
        // What debugfs prints for a block it cannot read: nothing on
        // stdout (the error goes to stderr).
        assert!(!lists_self("", 14));
        assert!(!lists_self("\n\n", 14));
        // `..` alone, or `.` only in the long listing, is not enough.
        assert!(!lists_self("/13/040755/501/0/..//\n", 14));
        assert!(!lists_self(
            "     14   40755 (2)    501      0    1024 21-Nov-2026 17:44 .\n",
            14
        ));
    }

    fn file(path: &str, inode: u64, size: u64) -> Entry {
        entry(path, Kind::File, inode, 0o100755, size, T)
    }

    fn manifest_of(entries: &[&Entry]) -> Manifest {
        entries
            .iter()
            .map(|e| (e.path.clone(), (*e).clone()))
            .collect()
    }

    #[test]
    fn content_only_rewrites_are_modified() {
        let ssh = file("/usr/bin/ssh", 40, 900);
        let cron = file("/etc/crontabs/root", 41, 20);
        let other = file("/opt/app/x", 42, 5);
        let mut before = manifest_of(&[&ssh, &cron, &other]);
        before.content.insert(ssh.path.clone(), "aa".into());
        before.content.insert(cron.path.clone(), "bb".into());
        before.content_unchecked = 4;
        let mut after = before.clone();
        after.content.insert(ssh.path.clone(), "ff".into());
        // The after manifest did not get to the cron file (its caps were
        // spent on files the guest added): it is read back later.
        after.content.remove(&cron.path);
        let d = diff(&before, &after);
        assert_eq!(d.modified, vec![(ssh.clone(), vec![Change::Content])]);
        assert_eq!(d.pending, vec![(cron.clone(), "bb".to_string())]);
        assert!(d.added.is_empty() && d.deleted.is_empty());
        assert_eq!((d.content_hashed, d.content_unchecked), (2, 4));
        let json: serde_json::Value =
            serde_json::from_str(&render_json(&d, &BTreeMap::new(), ACCURACY)).unwrap();
        assert_eq!(
            json["changes"][0]["changed"],
            serde_json::json!(["content"])
        );
        assert_eq!(json["content"]["hashed"], 2);
        assert_eq!(json["content"]["unchecked"], 4);
        // A metadata change needs no read-back, and keeps the old size.
        let mut after2 = after.clone();
        after2.entries.insert(
            cron.path.clone(),
            Entry {
                size: 3,
                ..cron.clone()
            },
        );
        let d = diff(&before, &after2);
        assert!(d.pending.is_empty());
        assert_eq!(d.size_before.get(&cron.path), Some(&20));
        let json: serde_json::Value =
            serde_json::from_str(&render_json(&d, &BTreeMap::new(), ACCURACY)).unwrap();
        let row = json["changes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["path"] == "/etc/crontabs/root")
            .unwrap();
        assert_eq!(row["size"], 3);
        assert_eq!(row["size_before"], 20);
    }

    #[test]
    fn watched_locations_and_caps() {
        for p in [
            "/usr/bin/ssh",
            "/bin/busybox",
            "/lib/ld-musl-aarch64.so.1",
            "/usr/lib/python3.12/os.py",
            "/etc/passwd",
            "/etc/crontabs/root",
            "/etc/rc3.d/S01x",
            "/etc/systemd/system/x.service",
            "/home/alice/.ssh/authorized_keys",
            "/home/alice/.bashrc",
            "/etc/profile.d/x.sh",
        ] {
            assert!(content_watched(p), "{p}");
        }
        for p in [
            "/opt/x",
            "/tmp/a",
            "/etc/hosts",
            "/var/log/messages",
            "/usr/share/x",
        ] {
            assert!(!content_watched(p), "{p}");
        }
        // Persistence files first; oversized files and the rest counted.
        let link = entry("/usr/bin/link", Kind::Symlink, 4, 0o120777, 7, T);
        let m = manifest_of(&[
            &file("/usr/bin/a", 1, 10),
            &file("/etc/passwd", 2, 10),
            &file("/usr/bin/huge", 3, HASH_MAX_BYTES + 1),
            &link,
            &file("/opt/x", 5, 1),
        ]);
        let (picked, left) = content_candidates(&m);
        let paths: Vec<&str> = picked.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(paths, ["/etc/passwd", "/usr/bin/a"]);
        assert_eq!(left, 1);
    }

    #[test]
    fn skipped_directories_make_no_fake_changes() {
        let unit = file("/etc/systemd/system/old.service", 50, 10);
        let keep = file("/etc/hostname", 51, 6);
        let before = manifest_of(&[&unit, &keep]);
        // The guest's newline name rejected /etc/systemd/system's listing,
        // so its children are missing from the after manifest.
        let mut after = manifest_of(&[&keep]);
        after.skipped.push(Skipped {
            path: "/etc/systemd/system".into(),
            reason: "its listing holds lines that are not directory entries".into(),
        });
        let d = diff(&before, &after);
        assert!(d.deleted.is_empty(), "{:?}", d.deleted);
        assert_eq!(d.skipped.len(), 1);
        // A directory the baseline could not list hides nothing as added
        // below it, and only below it.
        let mut base2 = before.clone();
        base2.skipped.push(Skipped {
            path: "/opt".into(),
            reason: "x".into(),
        });
        let mut after2 = before.clone();
        after2
            .entries
            .insert("/opt/a/b".into(), file("/opt/a/b", 60, 1));
        after2.entries.insert("/optx".into(), file("/optx", 61, 1));
        let d = diff(&base2, &after2);
        let added: Vec<&str> = d.added.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(added, ["/optx"]);
        // "/" skipped covers everything, and is written out.
        let mut all = Manifest::default();
        all.skipped.push(Skipped {
            path: "/".into(),
            reason: "x".into(),
        });
        let d = diff(&before, &all);
        assert!(d.deleted.is_empty() && d.added.is_empty());
        let json: serde_json::Value =
            serde_json::from_str(&render_json(&d, &BTreeMap::new(), ACCURACY)).unwrap();
        assert_eq!(json["skipped"][0]["path"], "/");
        assert_eq!(json["skipped"][0]["reason"], "x");
    }

    /// Whether `tool -V` runs from PATH (for the tests that need e2fsprogs).
    fn have(tool: &str) -> bool {
        Command::new(tool)
            .arg("-V")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok()
    }

    /// An ext4 image of `dir` made with `mke2fs -d`, without root.
    fn image_of(dir: &Path, img: &Path) {
        let ok = Command::new("mke2fs")
            .args(["-q", "-F", "-t", "ext4", "-d"])
            .arg(dir)
            .arg(img)
            .arg("16M")
            .status()
            .unwrap()
            .success();
        assert!(ok);
    }

    fn put(root: &Path, rel: &str, body: &[u8]) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, body).unwrap();
        // The same minute on both sides, so only the bytes differ.
        let t = std::time::UNIX_EPOCH + Duration::from_secs(1_795_283_040);
        std::fs::File::options()
            .write(true)
            .open(&p)
            .unwrap()
            .set_modified(t)
            .unwrap();
    }

    /// End to end with the real e2fsprogs when it is installed (1.47+).
    #[test]
    fn real_images_show_content_rewrites_and_skipped_directories() {
        if !have("debugfs") || !have("mke2fs") || e2fsprogs_here().is_err() {
            eprintln!("skipped: e2fsprogs 1.47 or newer is not on PATH");
            return;
        }
        let tmp = std::env::temp_dir().join(format!("fuuin-fsdiff-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let (a, b) = (tmp.join("a"), tmp.join("b"));
        for (root, tool) in [(&a, b"AAAA"), (&b, b"BBBB")] {
            put(root, "etc/passwd", b"root:x:0:0\n");
            put(root, "usr/bin/tool", tool);
        }
        let (ia, ib) = (tmp.join("a.img"), tmp.join("b.img"));
        image_of(&a, &ia);
        image_of(&b, &ib);
        // The journal replay runs under its limits and leaves a clean
        // image as it was.
        let img = std::fs::read(&ib).unwrap();
        repair(&ib, Cancel::never()).unwrap();
        assert!(std::fs::read(&ib).unwrap() == img);
        let mut notes = Vec::new();
        let before = manifest(&ia, &mut notes, Cancel::never()).unwrap();
        let after = manifest(&ib, &mut notes, Cancel::never()).unwrap();
        assert!(before.content.contains_key("/usr/bin/tool"));
        let mut d = diff(&before, &after);
        hash_added(&ib, &mut d, &mut BTreeMap::new(), Cancel::never());
        let modified: Vec<(&str, &[Change])> = d
            .modified
            .iter()
            .map(|(e, c)| (e.path.as_str(), c.as_slice()))
            .collect();
        assert_eq!(modified, [("/usr/bin/tool", &[Change::Content][..])]);
        assert!(d.skipped.is_empty() && notes.is_empty(), "{notes:?}");
        // Read back when the after manifest has no hash for it.
        let mut bare = after.clone();
        bare.content.clear();
        let mut d = diff(&before, &bare);
        assert_eq!(d.pending.len(), 2);
        hash_added(&ib, &mut d, &mut BTreeMap::new(), Cancel::never());
        assert_eq!(d.modified.len(), 1);
        assert!(d.pending.is_empty() && d.skipped.is_empty());

        // A newline name blinds one directory and a deep chain sits below
        // the depth limit: both are skipped, nothing reads as deleted.
        let c = tmp.join("c");
        put(&c, "etc/passwd", b"root:x:0:0\n");
        put(&c, "etc/systemd/system/old.service", b"[Unit]\n");
        let ic = tmp.join("c.img");
        image_of(&c, &ic);
        put(&c, "etc/systemd/system/a\nb", b"x");
        put(&c, "etc/systemd/system/evil.service", b"[Service]\n");
        let deep: String = (1..=130).map(|i| format!("d{i}/")).collect();
        put(&c, &format!("tmp/{deep}x"), b"#!/bin/sh\n");
        let id = tmp.join("d.img");
        image_of(&c, &id);
        let before = manifest(&ic, &mut notes, Cancel::never()).unwrap();
        let after = manifest(&id, &mut notes, Cancel::never()).unwrap();
        let d = diff(&before, &after);
        let skipped: Vec<&str> = d.skipped.iter().map(|s| s.path.as_str()).collect();
        assert!(skipped.contains(&"/etc/systemd/system"), "{skipped:?}");
        assert!(
            d.skipped
                .iter()
                .any(|s| s.reason.contains("deeper than 128")),
            "{skipped:?}"
        );
        assert!(d.deleted.is_empty(), "{:?}", d.deleted);
        assert!(!d.added.iter().any(|e| e.path.ends_with("evil.service")));
        assert!(notes.iter().any(|n| n.contains("deeper than 128")));

        // A directory block whose checksum the guest broke (one byte of
        // an entry's name) is still listed in full, so a unit added next
        // to it shows, and the old one reads as renamed, not as the whole
        // directory deleted.
        let e = tmp.join("e");
        put(&e, "etc/passwd", b"root:x:0:0\n");
        put(&e, "etc/systemd/system/old.service", b"[Unit]\n");
        let ie = tmp.join("e.img");
        image_of(&e, &ie);
        put(&e, "etc/systemd/system/evil.service", b"[Service]\n");
        let ig = tmp.join("g.img");
        image_of(&e, &ig);
        let mut bytes = std::fs::read(&ig).unwrap();
        let name = b"old.service";
        let at: Vec<usize> = bytes
            .windows(name.len())
            .enumerate()
            .filter(|(_, w)| w == name)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(at.len(), 1, "{at:?}");
        bytes[at[0]] = b'X';
        std::fs::write(&ig, bytes).unwrap();
        let mut notes = Vec::new();
        let before = manifest(&ie, &mut notes, Cancel::never()).unwrap();
        let after = manifest(&ig, &mut notes, Cancel::never()).unwrap();
        let d = diff(&before, &after);
        assert!(d.skipped.is_empty() && notes.is_empty(), "{notes:?}");
        let added: Vec<&str> = d.added.iter().map(|e| e.path.as_str()).collect();
        assert!(
            added.contains(&"/etc/systemd/system/evil.service"),
            "{added:?}"
        );
        let deleted: Vec<&str> = d.deleted.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(deleted, ["/etc/systemd/system/old.service"]);
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
