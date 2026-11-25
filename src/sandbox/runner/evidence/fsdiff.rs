//! `filesystem.json`: what changed on the guest's root disk during the
//! session, read from the ext4 image with `debugfs` (never mounted).

use crate::clock::rfc3339_utc;
use crate::ui::report::sanitize;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{self, Read};
use std::path::Path;
use std::process::{Command, Stdio};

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

pub type Manifest = BTreeMap<String, Entry>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Change {
    Size,
    Mtime,
    Mode,
    Owner,
    Inode,
    Kind,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FsDiff {
    pub added: Vec<Entry>,
    pub modified: Vec<(Entry, Vec<Change>)>,
    pub deleted: Vec<Entry>,
}

/// `meta.json` accuracy for `filesystem.json`.
pub const ACCURACY: &str = "best-effort: unsynced guest writes may be missing";
/// The file this module writes into the evidence folder.
pub const FILE_NAME: &str = "filesystem.json";
/// Added regular files up to this size get a SHA-256.
pub const HASH_MAX_BYTES: u64 = 32 * 1024 * 1024;
/// At most this many added files are hashed (one `debugfs` each).
pub const HASH_MAX_FILES: usize = 200;
/// Directory depth the walk stops at (a guard against a corrupt image).
const MAX_DEPTH: usize = 128;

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

fn debugfs_batch(image: &Path, cmdfile: &Path, dirs: &[(String, u64)]) -> io::Result<String> {
    std::fs::write(cmdfile, ls_script(dirs)?)?;
    let out = Command::new("debugfs")
        .arg("-f")
        .arg(cmdfile)
        .arg(image)
        // `ls -l` prints times in local time unless TZ is GMT.
        .env("TZ", "GMT")
        .stdin(Stdio::null())
        .output()?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "debugfs exited with {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Inserts `e` under its path, or, when another entry already has that
/// key (names that were not UTF-8 all read as U+FFFD), under
/// `<path>#<inode>` (then `#<inode>.<n>`), so no entry is lost. The
/// entry's `path` is set to its key, which is returned.
fn insert_unique(m: &mut Manifest, mut e: Entry) -> String {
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

/// Every entry on the ext4 `image`, walked breadth first with one
/// `debugfs -f` per depth level, directories addressed by inode.
/// Symlinks are listed, never followed. A directory whose listing holds
/// lines that are not entries is left out, with a note in `notes`.
pub fn manifest(image: &Path, notes: &mut Vec<String>) -> io::Result<Manifest> {
    let mut cmdfile = image.as_os_str().to_owned();
    cmdfile.push(".fsdiff-cmds");
    let cmdfile = std::path::PathBuf::from(cmdfile);
    let result = walk(image, &cmdfile, notes);
    let _ = std::fs::remove_file(&cmdfile);
    result
}

fn walk(image: &Path, cmdfile: &Path, notes: &mut Vec<String>) -> io::Result<Manifest> {
    let mut out = Manifest::new();
    let mut seen = HashSet::from([ROOT_INODE]);
    let mut level = vec![("/".to_string(), ROOT_INODE)];
    for depth in 0..MAX_DEPTH {
        if level.is_empty() {
            break;
        }
        let text = debugfs_batch(image, cmdfile, &level)?;
        let inodes: Vec<u64> = level.iter().map(|(_, i)| *i).collect();
        let sections = split_sections(&text, &inodes);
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
        for ((dir, ino), section) in level.iter().zip(&sections) {
            let entries = match section.as_deref().map(|s| parse_listing(s, dir)) {
                Some(Some(entries)) => entries,
                why => {
                    let reason = if why.is_none() {
                        "its listing's echo appears more than once (a forged file name)"
                    } else {
                        "its listing holds lines that are not directory entries"
                    };
                    notes.push(format!(
                        "disk comparison left out {} (inode {ino}): {reason}",
                        sanitize(dir)
                    ));
                    continue;
                }
            };
            for e in entries {
                let (is_dir, inode) = (e.kind == Kind::Dir, e.inode);
                // The final key: a colliding name is renamed, and its
                // children are walked under the new name.
                let key = insert_unique(&mut out, e);
                if is_dir && seen.insert(inode) {
                    next.push((key, inode));
                }
            }
        }
        level = next;
    }
    Ok(out)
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
    baseline.remove(&format!(
        "/{}",
        crate::sandbox::runner::rootfs::HELPER_KEY_FILE
    ));
    baseline
}

/// What was added, modified (with how) and deleted between two
/// manifests, each list sorted by path.
pub fn diff(before: &Manifest, after: &Manifest) -> FsDiff {
    let mut d = FsDiff::default();
    for (path, a) in after {
        match before.get(path) {
            None => d.added.push(a.clone()),
            Some(b) => {
                let c = changes(b, a);
                if !c.is_empty() {
                    d.modified.push((a.clone(), c));
                }
            }
        }
    }
    d.deleted = before
        .iter()
        .filter(|(p, _)| !after.contains_key(*p))
        .map(|(_, e)| e.clone())
        .collect();
    d
}

/// SHA-256 of the file with `inode` via `debugfs -R "cat <inode>"`,
/// streamed. `None` unless exactly `size` bytes came out.
fn hash_one(image: &Path, inode: u64, size: u64) -> Option<String> {
    let mut child = Command::new("debugfs")
        .arg("-R")
        .arg(cat_command(inode).ok()?)
        .arg(image)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut n: u64 = 0;
    let read = loop {
        match stdout.read(&mut buf) {
            Ok(0) => break Ok(()),
            Ok(k) => {
                n += k as u64;
                if n > size {
                    break Err(());
                }
                hasher.update(&buf[..k]);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break Err(()),
        }
    };
    drop(stdout);
    if read.is_err() {
        let _ = child.kill();
    }
    let status = child.wait().ok()?;
    (read.is_ok() && status.success() && n == size).then(|| format!("{:x}", hasher.finalize()))
}

/// Hashes added regular files of at most [`HASH_MAX_BYTES`], the first
/// [`HASH_MAX_FILES`] of them by path, into `hashes` (path → hex), each
/// read by inode. Others get no hash.
pub fn hash_added(image: &Path, diff: &mut FsDiff, hashes: &mut BTreeMap<String, String>) {
    let candidates = diff
        .added
        .iter()
        .filter(|e| e.kind == Kind::File && e.size <= HASH_MAX_BYTES)
        .take(HASH_MAX_FILES);
    for e in candidates {
        if let Some(h) = hash_one(image, e.inode, e.size) {
            hashes.insert(e.path.clone(), h);
        }
    }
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
    mode: String,
    uid: u32,
    gid: u32,
    mtime: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    changed: Option<Vec<Change>>,
}

#[derive(Serialize)]
struct Doc<'a> {
    summary: Summary,
    accuracy: &'a str,
    changes: Vec<ChangeOut>,
}

fn change_out(change: &'static str, e: &Entry) -> ChangeOut {
    ChangeOut {
        change,
        path: sanitize(&e.path),
        kind: e.kind,
        size: e.size,
        mode: format!("{:04o}", e.mode & 0o7777),
        uid: e.uid,
        gid: e.gid,
        mtime: rfc3339_utc(e.mtime),
        sha256: None,
        changed: None,
    }
}

/// `filesystem.json`: summary counts, the accuracy note, and every change
/// sorted by path. Paths are sanitised; a modified entry shows its new
/// state and what `changed`; deleted entries show their last state.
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
        changes: rows.into_iter().map(|(_, c)| c).collect(),
    };
    let mut s = serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".to_string());
    s.push('\n');
    s
}

/// `e2fsck -fy` on the (throwaway) image so a guest that did not shut
/// down cleanly still reads consistently. Exit codes 0, 1 and 2 mean
/// clean or corrected.
pub fn repair(image: &Path) -> io::Result<()> {
    let status = Command::new("e2fsck")
        .arg("-fy")
        .arg(image)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    match status.code() {
        Some(0..=2) => Ok(()),
        _ => Err(io::Error::other(format!("e2fsck -fy exited with {status}"))),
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
        planted.insert(key.clone(), entry(&key, Kind::File, 30, 0o100644, 3, T));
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
        let mut m = Manifest::new();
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
        let mut m = Manifest::new();
        let a = entry("/d/\u{FFFD}", Kind::Dir, 15, 0o040755, 0, T);
        assert_eq!(insert_unique(&mut m, a.clone()), "/d/\u{FFFD}");
        let b = Entry { inode: 16, ..a };
        assert_eq!(insert_unique(&mut m, b), "/d/\u{FFFD}#16");
    }
}
