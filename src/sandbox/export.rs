//! Moving finished session folders out of the Lima VM (macOS).
//!
//! The VM streams `<name>/` as a tar archive over `limactl shell`. The
//! archive is hostile input: only plain files and directories under
//! `<name>/` are accepted, each written fresh with private modes, into
//! `<name>.partial`, which becomes `<name>` only once the whole stream was
//! read and `tar` in the VM exited 0. The VM copy is deleted after that.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use crate::home::is_session_name;
use crate::sandbox::lima::{self, INSTANCE};
use crate::ui::report::sanitize;

/// Where the runner keeps live evidence inside the VM.
pub const VM_SESSIONS: &str = "/var/lib/fuuin/sessions";

/// Most bytes of file data one exported session may hold (8 GiB); a
/// bigger archive is refused rather than allowed to fill the Mac's disk.
pub const MAX_EXPORT_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// The runner's lock file inside a session folder; never evidence.
const LOCK_NAME: &str = ".lock";

/// Most bytes accepted after the end-of-archive marker (GNU tar pads to a
/// 10 KiB record); all must be zero.
const MAX_TRAILER: u64 = 1024 * 1024;

fn invalid(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn check_name(name: &str) -> io::Result<()> {
    if is_session_name(name) {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{:?} is not a session name", sanitize(name)),
        ))
    }
}

/// `<VM_SESSIONS>/<name>` for a valid session name.
fn vm_path(name: &str) -> io::Result<String> {
    check_name(name)?;
    Ok(format!("{VM_SESSIONS}/{name}"))
}

/// Creates `dir` with mode 0700 if missing (its parents with the default
/// mode). An existing `dir` is left as it is.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => Ok(()),
        r => r,
    }
}

/// Remembers whether the stream hit end-of-file, which the tar crate treats
/// like an end-of-archive marker.
struct EofReader<R> {
    inner: R,
    eof: bool,
}

impl<R: Read> Read for EofReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n == 0 && !buf.is_empty() {
            self.eof = true;
        }
        Ok(n)
    }
}

/// Where an archive path lands under `root`: `<name>` is `root` itself,
/// `<name>/a/b` is `root/a/b`. Anything else is refused.
fn map_entry_path(path: &Path, name: &str, root: &Path) -> Result<PathBuf, &'static str> {
    let mut comps = path.components();
    match comps.next() {
        Some(Component::Normal(first)) if first == name => {}
        _ => return Err("outside the session folder"),
    }
    let mut out = root.to_path_buf();
    for c in comps {
        match c {
            Component::Normal(part) => out.push(part),
            _ => return Err("not a plain relative path"),
        }
    }
    Ok(out)
}

fn create_private_dir_all(root: &Path, dir: &Path) -> io::Result<()> {
    if dir == root || dir.is_dir() {
        return Ok(());
    }
    if let Some(parent) = dir.parent() {
        create_private_dir_all(root, parent)?;
    }
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => Ok(()),
        r => r,
    }
}

/// Unpacks every entry into `partial` (which must exist and be empty), then
/// checks the stream ended at an end-of-archive marker followed by zeros.
/// `<name>/.lock` is skipped; file data beyond `cap` bytes in all is
/// refused before it is written.
fn unpack_into<R: Read>(archive: R, name: &str, partial: &Path, cap: u64) -> io::Result<()> {
    let mut total: u64 = 0;
    let mut ar = tar::Archive::new(EofReader {
        inner: archive,
        eof: false,
    });
    for entry in ar.entries()? {
        let mut entry = entry?;
        let raw = String::from_utf8_lossy(&entry.path_bytes()).into_owned();
        let shown = sanitize(&raw);
        let refuse = |why: &str| invalid(format!("refused archive entry {shown:?}: {why}"));
        let path = entry.path().map_err(|_| refuse("unreadable path"))?;
        if path.is_absolute() {
            return Err(refuse("absolute path"));
        }
        let dest = map_entry_path(&path, name, partial).map_err(refuse)?;
        if dest == partial.join(LOCK_NAME) {
            continue;
        }
        match entry.header().entry_type() {
            tar::EntryType::Directory => create_private_dir_all(partial, &dest)?,
            tar::EntryType::Regular => {
                if dest == partial {
                    return Err(refuse("the session folder must be a directory"));
                }
                if let Some(parent) = dest.parent() {
                    create_private_dir_all(partial, parent)?;
                }
                let want = entry.size();
                total = total.saturating_add(want);
                if total > cap {
                    return Err(invalid(format!(
                        "the session folder is larger than {} GiB; not exported",
                        cap as f64 / (1024.0 * 1024.0 * 1024.0)
                    )));
                }
                let mut f = fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&dest)
                    .map_err(|e| invalid(format!("archive entry {shown:?}: {e}")))?;
                let got = io::copy(&mut entry, &mut f)?;
                if got != want {
                    return Err(invalid(format!(
                        "archive entry {shown:?} is truncated ({got} of {want} bytes)"
                    )));
                }
                f.flush()?;
            }
            other => return Err(refuse(&format!("entry type {other:?} is not allowed"))),
        }
    }
    let mut inner = ar.into_inner();
    if inner.eof {
        return Err(invalid(
            "the archive stream ended without an end-of-archive marker".into(),
        ));
    }
    // What follows the marker is record padding: zeros only.
    let mut rest = Vec::new();
    (&mut inner).take(MAX_TRAILER + 1).read_to_end(&mut rest)?;
    if rest.len() as u64 > MAX_TRAILER || rest.iter().any(|&b| b != 0) {
        return Err(invalid(
            "unexpected data after the end of the archive".into(),
        ));
    }
    Ok(())
}

/// Unpacks `archive` into a fresh `<sessions>/<name>.partial` (0700) and
/// returns its path; on any error (including more than `cap` bytes of file
/// data) the partial dir is removed.
fn unpack_partial<R: Read>(
    archive: R,
    name: &str,
    sessions: &Path,
    cap: u64,
) -> io::Result<PathBuf> {
    check_name(name)?;
    let partial = sessions.join(format!("{name}.partial"));
    match fs::symlink_metadata(&partial) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(&partial)?,
        Ok(_) => fs::remove_file(&partial)?,
        Err(_) => {}
    }
    fs::DirBuilder::new().mode(0o700).create(&partial)?;
    match unpack_into(archive, name, &partial, cap) {
        Ok(()) => Ok(partial),
        Err(e) => {
            let _ = fs::remove_dir_all(&partial);
            Err(e)
        }
    }
}

/// Replaces any existing `<sessions>/<name>` with `partial` (the VM copy
/// wins) and returns the final path.
fn promote(partial: &Path, name: &str, sessions: &Path) -> io::Result<PathBuf> {
    let dest = sessions.join(name);
    match fs::symlink_metadata(&dest) {
        Ok(m) if m.is_dir() => fs::remove_dir_all(&dest)?,
        Ok(_) => fs::remove_file(&dest)?,
        Err(_) => {}
    }
    if let Err(e) = fs::rename(partial, &dest) {
        let _ = fs::remove_dir_all(partial);
        return Err(e);
    }
    Ok(dest)
}

/// Unpacks a tar stream of `<name>/` into `<sessions>/<name>`, replacing
/// any existing folder of that name. Only regular files and directories
/// under `<name>/` are accepted; files get mode 0600 and dirs 0700 whatever
/// the archive says; the runner's `.lock` is skipped. Any refused entry,
/// read error, missing end marker or more than [`MAX_EXPORT_BYTES`] of
/// data leaves nothing behind.
pub fn unpack_session<R: Read>(archive: R, name: &str, sessions: &Path) -> io::Result<PathBuf> {
    let partial = unpack_partial(archive, name, sessions, MAX_EXPORT_BYTES)?;
    promote(&partial, name, sessions)
}

/// Why an export did not run: another fuuin process is exporting the same
/// session (or already did). Not a failure; see [`is_busy`].
#[derive(Debug)]
struct ExportBusy;

impl std::fmt::Display for ExportBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("export in progress elsewhere")
    }
}

impl std::error::Error for ExportBusy {}

fn busy() -> io::Error {
    io::Error::new(io::ErrorKind::WouldBlock, ExportBusy)
}

/// Whether `e` means another fuuin process is exporting (or exported) the
/// session: callers skip it rather than report a failure.
pub fn is_busy(e: &io::Error) -> bool {
    e.get_ref().is_some_and(|i| i.is::<ExportBusy>())
}

/// `<sessions>/.<name>.export.lock`, held with an exclusive `flock` for a
/// whole export so two exports of one session never interleave.
struct ExportLock {
    file: fs::File,
    path: PathBuf,
}

impl ExportLock {
    /// Takes the lock without waiting; held elsewhere is [`is_busy`].
    fn acquire(sessions: &Path, name: &str) -> io::Result<ExportLock> {
        use std::os::fd::AsRawFd;
        check_name(name)?;
        let path = sessions.join(format!(".{name}.export.lock"));
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)?;
        // SAFETY: flock on a descriptor we own.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let e = io::Error::last_os_error();
            return Err(if e.kind() == io::ErrorKind::WouldBlock {
                busy()
            } else {
                e
            });
        }
        Ok(ExportLock { file, path })
    }

    /// Unlinks the lock file while still holding the lock, then unlocks.
    fn remove(self) {
        let _ = fs::remove_file(&self.path);
        drop(self.file);
    }
}

/// Streams `<VM_SESSIONS>/<name>` out of the VM into the local sessions
/// folder, then deletes the VM copy. Another fuuin process exporting the
/// same session, or a session that left the VM since it was listed, is an
/// [`is_busy`] error.
pub fn export_session(name: &str) -> io::Result<PathBuf> {
    check_name(name)?;
    let sessions = crate::home::sessions_dir()?;
    ensure_private_dir(&sessions)?;
    let lock = ExportLock::acquire(&sessions, name)?;
    // An export that finished just before this lock was taken has already
    // moved the folder out.
    if !exists_in_vm(name)? {
        lock.remove();
        return Err(busy());
    }
    let dest = export_locked(name, &sessions)?;
    lock.remove();
    Ok(dest)
}

/// [`export_session`] once the export lock is held.
fn export_locked(name: &str, sessions: &Path) -> io::Result<PathBuf> {
    let mut child = lima::shell_stream(
        INSTANCE,
        &["sudo", "tar", "-cf", "-", "-C", VM_SESSIONS, name],
    )?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("no stdout pipe"))?;
    let stderr = child.stderr.take();
    let err_reader = std::thread::spawn(move || {
        let mut s = Vec::new();
        if let Some(e) = stderr {
            let _ = e.take(64 * 1024).read_to_end(&mut s);
        }
        String::from_utf8_lossy(&s).trim().to_string()
    });
    let unpacked = unpack_partial(stdout, name, sessions, MAX_EXPORT_BYTES);
    if unpacked.is_err() {
        let _ = child.kill();
    }
    let status = child.wait();
    let err_text = err_reader.join().unwrap_or_default();
    let partial = unpacked?;
    let status = match status {
        Ok(s) => s,
        Err(e) => {
            let _ = fs::remove_dir_all(&partial);
            return Err(e);
        }
    };
    if !status.success() {
        let _ = fs::remove_dir_all(&partial);
        return Err(io::Error::other(format!(
            "tar in the Linux VM exited with {status}: {}",
            sanitize(&err_text)
        )));
    }
    let dest = promote(&partial, name, sessions)?;
    delete_in_vm(name)?;
    Ok(dest)
}

fn vm_ok(out: io::Result<std::process::Output>, what: &str) -> io::Result<String> {
    let out = out?;
    if !out.status.success() {
        return Err(io::Error::other(format!(
            "{what} failed: {}",
            sanitize(String::from_utf8_lossy(&out.stderr).trim())
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Whether `<VM_SESSIONS>/<name>` exists in the VM.
pub fn exists_in_vm(name: &str) -> io::Result<bool> {
    let path = vm_path(name)?;
    let out = lima::shell(INSTANCE, &["sudo", "test", "-d", &path])?;
    match out.status.code() {
        Some(0) => Ok(true),
        Some(1) => Ok(false),
        _ => Err(io::Error::other(format!(
            "checking {path} in the Linux VM failed: {}",
            sanitize(String::from_utf8_lossy(&out.stderr).trim())
        ))),
    }
}

/// Removes `<VM_SESSIONS>/<name>` in the VM.
pub fn delete_in_vm(name: &str) -> io::Result<()> {
    let path = vm_path(name)?;
    vm_ok(
        lima::shell(INSTANCE, &["sudo", "rm", "-rf", "--", &path]),
        "removing the session folder in the Linux VM",
    )
    .map(|_| ())
}

/// Lists the folders in `$1` that no running session holds: a folder
/// whose `.lock` cannot be `flock`ed is being written and is skipped; one
/// without a `.lock` (finished, or crashed before the lock was removed) is
/// listed. The path is an argument, never part of the script text.
const UNSAVED_SCRIPT: &str = "test -d \"$1\" || exit 0; cd -- \"$1\" || exit 1; \
    for d in *; do [ -d \"$d\" ] || continue; \
    if [ -e \"$d/.lock\" ] && ! flock -n \"$d/.lock\" true; then continue; fi; \
    printf '%s\\n' \"$d\"; done";

/// Session names in `<VM_SESSIONS>` that no live session is writing,
/// filtered by `is_session_name`; a missing folder is an empty list.
pub fn list_unsaved() -> io::Result<Vec<String>> {
    let out = vm_ok(
        lima::shell(
            INSTANCE,
            &["sudo", "sh", "-c", UNSAVED_SCRIPT, "sh", VM_SESSIONS],
        ),
        "listing sessions in the Linux VM",
    )?;
    Ok(parse_listing(&out))
}

fn parse_listing(out: &str) -> Vec<String> {
    out.lines()
        .map(str::trim)
        .filter(|l| is_session_name(l))
        .map(str::to_string)
        .collect()
}

/// Exports every session folder still in the VM (from a run that ended
/// before its export). A failed listing is one entry with an empty name.
pub fn recover_unsaved() -> Vec<(String, io::Result<PathBuf>)> {
    match list_unsaved() {
        Ok(names) => names
            .into_iter()
            .map(|n| {
                let r = export_session(&n);
                (n, r)
            })
            .collect(),
        Err(e) => vec![(String::new(), Err(e))],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const NAME: &str = "fuuin_x_2026-11-21_10-00-00";

    /// A private `sessions` dir under a pid-tagged parent, so a test that
    /// checks nothing escaped into the parent never sees a stranger's `x`.
    fn scratch(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("fuuin-export-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        let s = p.join("sessions");
        fs::create_dir_all(&s).unwrap();
        s
    }

    fn dir_header(path: &str) -> tar::Header {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Directory);
        h.set_path(path).unwrap();
        h.set_size(0);
        h.set_mode(0o777);
        h.set_cksum();
        h
    }

    fn file_header(path: &str, len: usize) -> tar::Header {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Regular);
        h.set_path(path).unwrap();
        h.set_size(len as u64);
        h.set_mode(0o777);
        h.set_cksum();
        h
    }

    /// Writes a raw header name, bypassing `set_path`'s own checks.
    fn raw_file_header(path: &str, len: usize) -> tar::Header {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(tar::EntryType::Regular);
        let name = &mut h.as_old_mut().name;
        name[..path.len()].copy_from_slice(path.as_bytes());
        h.set_size(len as u64);
        h.set_mode(0o644);
        h.set_cksum();
        h
    }

    /// A good archive: `<NAME>/`, `<NAME>/sub/`, `<NAME>/sub/file`.
    fn good_archive(extra: Option<(tar::Header, &[u8])>) -> Vec<u8> {
        let mut b = tar::Builder::new(Vec::new());
        b.append(&dir_header(&format!("{NAME}/")), io::empty())
            .unwrap();
        b.append(&dir_header(&format!("{NAME}/sub/")), io::empty())
            .unwrap();
        let data = b"evidence";
        b.append(
            &file_header(&format!("{NAME}/sub/file"), data.len()),
            &data[..],
        )
        .unwrap();
        if let Some((h, d)) = extra {
            b.append(&h, d).unwrap();
        }
        b.into_inner().unwrap()
    }

    #[test]
    fn unpack_rejects_hostile_entries() {
        let s = scratch("hostile");
        let fine = unpack_session(&good_archive(None)[..], NAME, &s).unwrap();
        assert_eq!(fine, s.join(NAME));
        let f = s.join(NAME).join("sub").join("file");
        assert_eq!(fs::read(&f).unwrap(), b"evidence");
        assert_eq!(
            fs::metadata(&f).unwrap().permissions().mode() & 0o777,
            0o600
        );
        for d in [s.join(NAME), s.join(NAME).join("sub")] {
            assert_eq!(
                fs::metadata(&d).unwrap().permissions().mode() & 0o777,
                0o700
            );
        }
        assert!(!s.join(format!("{NAME}.partial")).exists());
        fs::remove_dir_all(s.join(NAME)).unwrap();

        let mut link = tar::Header::new_gnu();
        link.set_entry_type(tar::EntryType::Symlink);
        link.set_path(format!("{NAME}/link")).unwrap();
        link.set_link_name("/etc/passwd").unwrap();
        link.set_size(0);
        link.set_cksum();
        let mut hard = tar::Header::new_gnu();
        hard.set_entry_type(tar::EntryType::Link);
        hard.set_path(format!("{NAME}/hard")).unwrap();
        hard.set_link_name("/etc/passwd").unwrap();
        hard.set_size(0);
        hard.set_cksum();
        let hostile = [
            raw_file_header("../x", 1),
            raw_file_header("/abs", 1),
            raw_file_header(&format!("{NAME}/../../x"), 1),
            raw_file_header("other/x", 1),
            raw_file_header(&format!("{NAME}x/y"), 1),
            raw_file_header(NAME, 1),
            link,
            hard,
        ];
        for h in hostile {
            let what = String::from_utf8_lossy(&h.path_bytes()).into_owned();
            let a = good_archive(Some((h, b"z")));
            let e = unpack_session(&a[..], NAME, &s).unwrap_err();
            assert!(e.to_string().contains(&what), "{what}: {e}");
            let left: Vec<_> = fs::read_dir(&s).unwrap().collect();
            assert!(left.is_empty(), "{what}: {left:?}");
            assert!(!s.parent().unwrap().join("x").exists());
            assert!(!Path::new("/abs").exists());
        }
        // A bad name is refused before anything is created.
        assert!(unpack_session(&good_archive(None)[..], "../evil", &s).is_err());
        assert_eq!(fs::read_dir(&s).unwrap().count(), 0);
        fs::remove_dir_all(&s).unwrap();
    }

    #[test]
    fn unpack_replaces_existing() {
        let s = scratch("replace");
        fs::create_dir_all(s.join(NAME)).unwrap();
        fs::write(s.join(NAME).join("old"), b"old").unwrap();
        let p = unpack_session(&good_archive(None)[..], NAME, &s).unwrap();
        let mut names: Vec<String> = fs::read_dir(&p)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        assert_eq!(names, ["sub"]);
        // A stale partial dir from an earlier attempt does not get in the way.
        fs::create_dir_all(s.join(format!("{NAME}.partial")).join("junk")).unwrap();
        unpack_session(&good_archive(None)[..], NAME, &s).unwrap();
        assert!(!s.join(format!("{NAME}.partial")).exists());
        fs::remove_dir_all(&s).unwrap();
    }

    #[test]
    fn unpack_truncated_stream_fails() {
        let s = scratch("trunc");
        let a = good_archive(None);
        // Cut in the middle, and cut cleanly at a header boundary (no end
        // marker): both are incomplete streams.
        for cut in [a.len() / 2 + 100, 512 * 3, 512 * 4] {
            let e = unpack_session(&a[..cut], NAME, &s);
            assert!(e.is_err(), "cut at {cut} accepted");
            assert_eq!(fs::read_dir(&s).unwrap().count(), 0, "cut at {cut}");
        }
        assert!(!s.join(NAME).exists());
        fs::remove_dir_all(&s).unwrap();
    }

    #[test]
    fn trailing_garbage_after_end_marker_fails() {
        let s = scratch("trail");
        let mut a = good_archive(None);
        a.extend_from_slice(b"not zeros");
        assert!(unpack_session(&a[..], NAME, &s).is_err());
        assert_eq!(fs::read_dir(&s).unwrap().count(), 0);
        fs::remove_dir_all(&s).unwrap();
    }

    #[test]
    fn unpack_skips_the_lock_file() {
        let s = scratch("lock");
        let a = good_archive(Some((file_header(&format!("{NAME}/.lock"), 0), b"")));
        let p = unpack_session(&a[..], NAME, &s).unwrap();
        assert!(!p.join(".lock").exists());
        assert_eq!(fs::read(p.join("sub").join("file")).unwrap(), b"evidence");
        fs::remove_dir_all(&s).unwrap();
    }

    #[test]
    fn unpack_caps_total_bytes() {
        assert_eq!(MAX_EXPORT_BYTES, 8 * 1024 * 1024 * 1024);
        let s = scratch("cap");
        // 8 bytes of evidence plus 2 more: exactly at a 10-byte cap.
        let a = good_archive(Some((file_header(&format!("{NAME}/b"), 2), b"zz")));
        let p = unpack_partial(&a[..], NAME, &s, 10).unwrap();
        fs::remove_dir_all(&p).unwrap();
        // One byte over: refused, nothing left behind.
        let a = good_archive(Some((file_header(&format!("{NAME}/b"), 3), b"zzz")));
        let e = unpack_partial(&a[..], NAME, &s, 10).unwrap_err();
        assert!(e.to_string().contains("larger than"), "{e}");
        assert_eq!(fs::read_dir(&s).unwrap().count(), 0);
        fs::remove_dir_all(&s).unwrap();
    }

    #[test]
    fn unsaved_listing_skips_locked_folders() {
        let s = scratch("listlock");
        let vm = s.join("vm");
        let bin = s.join("bin");
        fs::create_dir_all(&bin).unwrap();
        // Stand-in for util-linux flock: a lock is "held" when its path
        // contains "held".
        let stub = bin.join("flock");
        fs::write(
            &stub,
            "#!/bin/sh\n[ \"$1\" = -n ] || exit 2\ncase \"$2\" in *held*) exit 1;; esac\nexec \"$3\"\n",
        )
        .unwrap();
        fs::set_permissions(&stub, fs::Permissions::from_mode(0o755)).unwrap();
        let run = || {
            let out = std::process::Command::new("sh")
                .args(["-c", UNSAVED_SCRIPT, "sh"])
                .arg(&vm)
                .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            parse_listing(&String::from_utf8_lossy(&out.stdout))
        };
        assert!(run().is_empty(), "missing folder is an empty list");
        let names = [
            "fuuin_free_2026-11-21_10-00-00",
            "fuuin_held_2026-11-21_10-00-00",
            "fuuin_nolock_2026-11-21_10-00-00",
        ];
        for n in names {
            fs::create_dir_all(vm.join(n)).unwrap();
        }
        fs::write(vm.join(names[0]).join(".lock"), b"").unwrap();
        fs::write(vm.join(names[1]).join(".lock"), b"").unwrap();
        let mut got = run();
        got.sort();
        assert_eq!(got, [names[0], names[2]]);
        fs::remove_dir_all(&s).unwrap();
    }

    #[test]
    fn export_lock_is_exclusive_and_removed_after_success() {
        let s = scratch("exlock");
        let a = ExportLock::acquire(&s, NAME).unwrap();
        let path = s.join(format!(".{NAME}.export.lock"));
        assert!(path.is_file());
        let e = ExportLock::acquire(&s, NAME).err().expect("held elsewhere");
        assert!(is_busy(&e), "{e}");
        assert_eq!(e.to_string(), "export in progress elsewhere");
        assert!(!is_busy(&io::Error::other("boom")));
        // Another session's export is independent.
        drop(ExportLock::acquire(&s, "fuuin_y_2026-11-21_10-00-00").unwrap());
        // A failed export unlocks but leaves the file; it is reused.
        drop(a);
        let b = ExportLock::acquire(&s, NAME).unwrap();
        b.remove();
        assert!(!path.exists(), "removed after success");
        assert!(ExportLock::acquire(&s, "../x").is_err());
        fs::remove_dir_all(&s).unwrap();
    }

    #[test]
    fn listing_keeps_only_session_names() {
        let got = parse_listing(&format!(
            "{NAME}\n{NAME}.partial\n../x\nfuuin_y_2026-11-21_10-00-00-2\n\n"
        ));
        assert_eq!(got, [NAME, "fuuin_y_2026-11-21_10-00-00-2"]);
    }

    #[test]
    fn vm_commands_refuse_bad_names() {
        assert!(export_session("../x").is_err());
        assert!(delete_in_vm("fuuin_x_2026-11-21_10-00-00/..").is_err());
        assert!(vm_path("bad name").is_err());
        assert_eq!(
            vm_path(NAME).unwrap(),
            format!("/var/lib/fuuin/sessions/{NAME}")
        );
    }
}
