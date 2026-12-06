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
/// mode), then refuses it unless [`check_owned_dir`] passes. An existing
/// `dir` that this user owns but that its group or others can write is
/// first tightened (group and other bits cleared, so 0775 becomes 0700):
/// earlier versions created the cache folder with the default mode, which
/// is 0775 under the common umask 002. An existing `dir` is otherwise left
/// as it is.
pub fn ensure_private_dir(dir: &Path) -> io::Result<()> {
    if let Some(parent) = dir.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::DirBuilder::new().mode(0o700).create(dir) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => tighten_own_dir(dir)?,
        r => r?,
    }
    check_owned_dir(dir)
}

/// Clears the group and other bits of `dir` when it is a real directory
/// owned by this user that its group or others can write. Works on a
/// descriptor opened without following symlinks, so a path swapped in the
/// meantime cannot redirect the change. Anything else is left for
/// [`check_owned_dir`] to judge.
fn tighten_own_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let Ok(f) = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)
    else {
        // A symlink, something that is not a folder, or a folder that
        // cannot be opened: check_owned_dir reports it.
        return Ok(());
    };
    let md = f.metadata()?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    if md.is_dir() && md.uid() == me && md.mode() & 0o022 != 0 {
        f.set_permissions(fs::Permissions::from_mode(md.mode() & 0o7700))?;
    }
    Ok(())
}

fn untrusted(dir: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!(
            "{} {why}; another local user could replace what Fuuin saves there",
            sanitize(&dir.display().to_string())
        ),
    )
}

/// Refuses a folder another local user could fill or swap, for example a
/// `FUUIN_HOME` under /tmp that someone else created first. `dir` itself
/// must be a real directory (not a symlink), owned by this user, with no
/// group or other write bit. Every folder above it (after resolving
/// symlinks) must be owned by this user or root, and must not be writable
/// by others unless it has the sticky bit, as /tmp does. Group write on a
/// parent is allowed: with per-user groups a home folder is often g+w and
/// that group holds only its owner.
pub fn check_owned_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    let md = fs::symlink_metadata(dir)?;
    if md.file_type().is_symlink() {
        return Err(untrusted(dir, "is a symbolic link"));
    }
    if !md.is_dir() {
        return Err(untrusted(dir, "is not a folder"));
    }
    if md.uid() != me {
        return Err(untrusted(dir, &format!("is owned by uid {}", md.uid())));
    }
    if md.mode() & 0o022 != 0 {
        return Err(untrusted(
            dir,
            &format!("is writable by other users (mode {:o})", md.mode() & 0o7777),
        ));
    }
    let real = fs::canonicalize(dir)?;
    for parent in real.ancestors().skip(1) {
        let pm = fs::metadata(parent)?;
        if pm.uid() != me && pm.uid() != 0 {
            return Err(untrusted(parent, &format!("is owned by uid {}", pm.uid())));
        }
        if pm.mode() & 0o002 != 0 && pm.mode() & 0o1000 == 0 {
            return Err(untrusted(
                parent,
                "is writable by every user and has no sticky bit",
            ));
        }
    }
    Ok(())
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

/// Renames `from` to `to` only if nothing exists at `to`, atomically where
/// the platform allows it (macOS `RENAME_EXCL`, Linux `RENAME_NOREPLACE`).
/// An existing `to` is an `AlreadyExists` error.
fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()> {
    #[cfg(any(target_vendor = "apple", target_os = "linux"))]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let f = CString::new(from.as_os_str().as_bytes())?;
        let t = CString::new(to.as_os_str().as_bytes())?;
        // SAFETY: both pointers are NUL-terminated strings that outlive
        // the call.
        #[cfg(target_vendor = "apple")]
        let r = unsafe { libc::renamex_np(f.as_ptr(), t.as_ptr(), libc::RENAME_EXCL) };
        // SAFETY: as above; AT_FDCWD resolves both paths as given. Called
        // through syscall(2): the musl the release binaries link against
        // has no renameat2 wrapper.
        #[cfg(target_os = "linux")]
        let r = unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                libc::AT_FDCWD,
                f.as_ptr(),
                libc::AT_FDCWD,
                t.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        };
        if r == 0 {
            return Ok(());
        }
        let e = io::Error::last_os_error();
        // A file system or kernel without the flag says EINVAL, ENOTSUP
        // or ENOSYS; fall back to checking first, below.
        if !matches!(
            e.raw_os_error(),
            Some(libc::EINVAL) | Some(libc::ENOTSUP) | Some(libc::ENOSYS)
        ) {
            return Err(e);
        }
    }
    if fs::symlink_metadata(to).is_ok() {
        return Err(io::Error::from(io::ErrorKind::AlreadyExists));
    }
    fs::rename(from, to)
}

/// Most names tried for a recovered session before giving up.
const MAX_RECOVERY_NAMES: u32 = 1000;

/// Moves `partial` to `<sessions>/<name>` without ever replacing an
/// existing entry: when `<name>` is taken, the copy lands at the first free
/// `<base>-N`, where `<base>` is `name` without its own `-N` suffix.
/// Returns the final path. On any error `partial` is removed.
fn promote_new(partial: &Path, name: &str, sessions: &Path) -> io::Result<PathBuf> {
    let base = crate::home::session_base(name);
    let candidates = std::iter::once(name.to_string())
        .chain((2..MAX_RECOVERY_NAMES).map(|n| format!("{base}-{n}")));
    for cand in candidates {
        if !is_session_name(&cand) {
            continue;
        }
        let dest = sessions.join(&cand);
        match rename_noreplace(partial, &dest) {
            Ok(()) => return Ok(dest),
            Err(e)
                if e.kind() == io::ErrorKind::AlreadyExists
                    || e.raw_os_error() == Some(libc::ENOTEMPTY) => {}
            Err(e) => {
                let _ = fs::remove_dir_all(partial);
                return Err(e);
            }
        }
    }
    let _ = fs::remove_dir_all(partial);
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("no free folder name for {}", sanitize(name)),
    ))
}

/// What to do when the local sessions folder already has the name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Existing {
    /// The VM copy replaces it. Only for the session this front just ran:
    /// the front picked a name free on this machine, so a local folder of
    /// that name can only be an earlier, partial save of the same session.
    Replace,
    /// The local folder is kept and the VM copy is saved beside it under
    /// a `-N` name. For recovery, where the name comes from the VM and a
    /// VM that is no longer trusted could name an earlier session to wipe
    /// its evidence.
    Keep,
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
/// folder, then deletes the VM copy. A local folder of the same name is
/// replaced, so this is only for the session this front just ran and
/// named; recovery uses [`recover_session`]. Another fuuin process
/// exporting the same session, or a session that left the VM since it was
/// listed, is an [`is_busy`] error.
pub fn export_session(name: &str) -> io::Result<PathBuf> {
    export_with(name, Existing::Replace)
}

/// Like [`export_session`] for a session left in the VM by an earlier run,
/// whose name the VM supplied. An existing local folder of that name is
/// never touched: the VM copy is saved as `<name>-N` instead, and the
/// returned path says where.
pub fn recover_session(name: &str) -> io::Result<PathBuf> {
    export_with(name, Existing::Keep)
}

fn export_with(name: &str, existing: Existing) -> io::Result<PathBuf> {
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
    let dest = export_locked(name, &sessions, existing)?;
    lock.remove();
    Ok(dest)
}

/// [`export_with`] once the export lock is held.
fn export_locked(name: &str, sessions: &Path, existing: Existing) -> io::Result<PathBuf> {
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
    let dest = match existing {
        Existing::Replace => promote(&partial, name, sessions)?,
        Existing::Keep => promote_new(&partial, name, sessions)?,
    };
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
/// before its export), never over an existing local folder (see
/// [`recover_session`]). A failed listing is one entry with an empty name.
pub fn recover_unsaved() -> Vec<(String, io::Result<PathBuf>)> {
    match list_unsaved() {
        Ok(names) => names
            .into_iter()
            .map(|n| {
                let r = recover_session(&n);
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

    /// Unpacks the good archive the way recovery does.
    fn recover_into(s: &Path, name: &str) -> io::Result<PathBuf> {
        let mut b = tar::Builder::new(Vec::new());
        b.append(&dir_header(&format!("{name}/")), io::empty())
            .unwrap();
        b.append(&file_header(&format!("{name}/new"), 3), &b"new"[..])
            .unwrap();
        let a = b.into_inner().unwrap();
        let partial = unpack_partial(&a[..], name, s, MAX_EXPORT_BYTES)?;
        promote_new(&partial, name, s)
    }

    #[test]
    fn recovery_never_replaces_an_existing_session() {
        let s = scratch("recover-keep");
        // A free name is used as it is.
        assert_eq!(recover_into(&s, NAME).unwrap(), s.join(NAME));
        fs::write(s.join(NAME).join("real"), b"real").unwrap();
        // The same name again: the local folder stays, the copy goes beside it.
        let second = recover_into(&s, NAME).unwrap();
        assert_eq!(second, s.join(format!("{NAME}-2")));
        assert_eq!(fs::read(s.join(NAME).join("real")).unwrap(), b"real");
        assert_eq!(fs::read(second.join("new")).unwrap(), b"new");
        // An empty folder, a plain file or a symlink at the name is not
        // replaced either.
        fs::create_dir(s.join(format!("{NAME}-3"))).unwrap();
        fs::write(s.join(format!("{NAME}-4")), b"file").unwrap();
        std::os::unix::fs::symlink("/nonexistent", s.join(format!("{NAME}-5"))).unwrap();
        assert_eq!(recover_into(&s, NAME).unwrap(), s.join(format!("{NAME}-6")));
        assert!(
            fs::read_dir(s.join(format!("{NAME}-3")))
                .unwrap()
                .next()
                .is_none()
        );
        assert_eq!(fs::read(s.join(format!("{NAME}-4"))).unwrap(), b"file");
        assert!(
            fs::symlink_metadata(s.join(format!("{NAME}-5")))
                .unwrap()
                .file_type()
                .is_symlink()
        );
        // A VM name that already has a suffix numbers from its base, so the
        // result is still a session name.
        let suffixed = format!("{NAME}-2");
        let got = recover_into(&s, &suffixed).unwrap();
        assert_eq!(got, s.join(format!("{NAME}-7")));
        assert!(crate::home::is_session_name(&format!("{NAME}-7")));
        // Nothing partial is left behind.
        assert!(!s.join(format!("{NAME}.partial")).exists());
        assert!(!s.join(format!("{suffixed}.partial")).exists());
        fs::remove_dir_all(s.parent().unwrap()).unwrap();
    }

    #[test]
    fn rename_noreplace_refuses_any_existing_target() {
        let s = scratch("noreplace");
        let from = s.join("from");
        fs::create_dir(&from).unwrap();
        let to = s.join("to");
        fs::create_dir(&to).unwrap();
        let e = rename_noreplace(&from, &to).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists, "{e}");
        assert!(from.is_dir());
        let free = s.join("free");
        rename_noreplace(&from, &free).unwrap();
        assert!(free.is_dir() && !from.exists());
        fs::remove_dir_all(s.parent().unwrap()).unwrap();
    }

    #[test]
    fn owned_dir_check_refuses_shared_or_foreign_folders() {
        let s = scratch("owned");
        let mine = s.join("mine");
        ensure_private_dir(&mine).unwrap();
        assert_eq!(
            fs::metadata(&mine).unwrap().permissions().mode() & 0o777,
            0o700
        );
        // Group or other write on the folder itself is refused by the
        // check (ensure_private_dir tightens the user's own folder first).
        for mode in [0o770, 0o707, 0o777, 0o720] {
            fs::set_permissions(&mine, fs::Permissions::from_mode(mode)).unwrap();
            let e = check_owned_dir(&mine).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::PermissionDenied, "{mode:o}");
            assert!(e.to_string().contains("writable by other users"), "{e}");
        }
        fs::set_permissions(&mine, fs::Permissions::from_mode(0o700)).unwrap();
        // Read and search for others is fine: only writes let them swap
        // evidence.
        fs::set_permissions(&mine, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&mine).unwrap();
        // A symlink to a good folder is refused.
        let link = s.join("link");
        std::os::unix::fs::symlink(&mine, &link).unwrap();
        let e = ensure_private_dir(&link).unwrap_err();
        assert!(e.to_string().contains("symbolic link"), "{e}");
        // A plain file is refused.
        let file = s.join("file");
        fs::write(&file, b"").unwrap();
        assert!(ensure_private_dir(&file).is_err());
        // A world-writable parent without the sticky bit is refused; with
        // the sticky bit (like /tmp) it is fine.
        let open = s.join("open");
        fs::create_dir(&open).unwrap();
        let inner = open.join("sessions");
        ensure_private_dir(&inner).unwrap();
        fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).unwrap();
        let e = ensure_private_dir(&inner).unwrap_err();
        assert!(e.to_string().contains("no sticky bit"), "{e}");
        fs::set_permissions(&open, fs::Permissions::from_mode(0o1777)).unwrap();
        ensure_private_dir(&inner).unwrap();
        fs::remove_dir_all(s.parent().unwrap()).unwrap();
    }

    #[test]
    fn ensure_private_dir_tightens_own_shared_folder() {
        // A cache folder an earlier version made under umask 002 is 0775.
        // It is the user's own, so it is tightened rather than refused.
        let s = scratch("tighten");
        let old = s.join("cache");
        fs::create_dir(&old).unwrap();
        for mode in [0o775, 0o770, 0o777, 0o720, 0o707] {
            fs::set_permissions(&old, fs::Permissions::from_mode(mode)).unwrap();
            ensure_private_dir(&old).unwrap();
            assert_eq!(
                fs::metadata(&old).unwrap().permissions().mode() & 0o7777,
                0o700,
                "{mode:o}"
            );
        }
        // A folder others cannot write keeps its mode.
        fs::set_permissions(&old, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_private_dir(&old).unwrap();
        assert_eq!(
            fs::metadata(&old).unwrap().permissions().mode() & 0o7777,
            0o755
        );
        // A symlink to a shared folder is refused and its target untouched.
        fs::set_permissions(&old, fs::Permissions::from_mode(0o775)).unwrap();
        let link = s.join("link");
        std::os::unix::fs::symlink(&old, &link).unwrap();
        let e = ensure_private_dir(&link).unwrap_err();
        assert!(e.to_string().contains("symbolic link"), "{e}");
        assert_eq!(
            fs::metadata(&old).unwrap().permissions().mode() & 0o7777,
            0o775
        );
        fs::remove_dir_all(s.parent().unwrap()).unwrap();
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
