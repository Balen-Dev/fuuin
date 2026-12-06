//! RAM-backed session directory: a private tmpfs under `/run/fuuin/<id>`.
//!
//! Everything belonging to one sandbox session (rootfs copy, sample disk,
//! jailer chroot) lives in this tmpfs, so unmounting it frees every byte at
//! once and nothing ever reaches a physical disk.

use crate::persona::random_hex;
use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Parent of all session directories.
pub const SESSION_ROOT: &str = "/run/fuuin";
/// Headroom left to the Lima VM's own Ubuntu when sizing the tmpfs.
pub const LIMA_HEADROOM_MIB: u64 = 1024;
/// Headroom left to a native Linux host when sizing the tmpfs.
pub const NATIVE_HEADROOM_MIB: u64 = 2048;
/// Smallest tmpfs worth starting a session with (base rootfs plus slack).
pub const MIN_SESSION_MIB: u64 = 768;

/// Session tmpfs budget: available host RAM minus MicroVM RAM minus
/// headroom. `host_mem_mib` is `MemAvailable`, not `MemTotal`, so memory
/// the host already uses (the Lima or WSL userland, the analyst's own
/// programs on native Linux) is never handed to the session.
///
/// `None` when the result is below [`MIN_SESSION_MIB`].
pub fn session_budget_mib(host_mem_mib: u64, vm_mem_mib: u64, headroom_mib: u64) -> Option<u64> {
    let budget = host_mem_mib
        .checked_sub(vm_mem_mib)?
        .checked_sub(headroom_mib)?;
    (budget >= MIN_SESSION_MIB).then_some(budget)
}

/// One `<key>:  <n> kB` line of `/proc/meminfo` text, in MiB.
fn parse_meminfo_mib(meminfo: &str, key: &str) -> Option<u64> {
    let line = meminfo.lines().find(|l| l.split(':').next() == Some(key))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib / 1024)
}

/// `MemTotal` from `/proc/meminfo` text, in MiB.
pub fn parse_meminfo_total_mib(meminfo: &str) -> Option<u64> {
    parse_meminfo_mib(meminfo, "MemTotal")
}

/// `MemAvailable` from `/proc/meminfo` text, in MiB.
pub fn parse_meminfo_available_mib(meminfo: &str) -> Option<u64> {
    parse_meminfo_mib(meminfo, "MemAvailable")
}

/// How the session budget is shared between the session tmpfs and the
/// memory check's snapshot tmpfs. The two together never exceed the
/// budget, so the snapshot space is not extra RAM on top of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Budget {
    /// Size of the session tmpfs.
    pub session_mib: u64,
    /// Size of the snapshot tmpfs, when the memory check gets one.
    pub snap_mib: Option<u64>,
}

/// Session tmpfs the snapshot space always leaves: a 1 GiB guest disk
/// plus [`DISK_RESERVE_MIB`], the smallest session [`disk_gib_for`] grows
/// the disk in. The memory check never costs the guest its disk.
pub const MIN_DISK_SESSION_MIB: u64 = DISK_RESERVE_MIB + 1024;

/// Splits `total_mib` (from [`session_budget_mib`]). With `want_snap` the
/// snapshot tmpfs gets [`snap_cap_mib`], at most half the budget, and the
/// session tmpfs the rest, never less than [`MIN_DISK_SESSION_MIB`]. When
/// that leaves the snapshot space under [`MIN_SNAP_MIB`] there is none
/// and the memory check is skipped.
pub fn split_budget(total_mib: u64, guest_mib: u64, want_snap: bool) -> Budget {
    let snap_mib = want_snap
        .then(|| snap_cap_mib(total_mib, guest_mib))
        .flatten()
        .map(|c| {
            c.min(total_mib / 2)
                .min(total_mib.saturating_sub(MIN_DISK_SESSION_MIB))
        })
        .filter(|c| *c >= MIN_SNAP_MIB && total_mib - c >= MIN_SESSION_MIB);
    Budget {
        session_mib: total_mib - snap_mib.unwrap_or(0),
        snap_mib,
    }
}

/// Session tmpfs space kept back from the guest disk for everything else
/// in the session (kernel, sample disk, Firecracker's copy, the guest
/// helper's socket folder).
pub const DISK_RESERVE_MIB: u64 = 512;

/// The size, in GiB, to grow the rootfs copy to: the asked `disk_gib`,
/// cut to what the session tmpfs can back. A larger sparse disk would
/// promise the guest space that exists only as host RAM the budget does
/// not have. `None` when no whole GiB above the base image (`base_bytes`)
/// fits: the copy then keeps its base size and is never truncated below it.
pub fn disk_gib_for(disk_gib: u32, session_mib: u64, base_bytes: u64) -> Option<u32> {
    let fits = session_mib.saturating_sub(DISK_RESERVE_MIB) / 1024;
    let gib = u64::from(disk_gib).min(fits);
    // `gib <= disk_gib`, so it always fits a u32.
    (gib * 1024 * 1024 * 1024 > base_bytes).then_some(gib as u32)
}

/// Headroom for this host: Lima guests carry a cidata mount.
pub fn host_headroom_mib() -> u64 {
    if Path::new("/mnt/lima-cidata").exists() {
        LIMA_HEADROOM_MIB
    } else {
        NATIVE_HEADROOM_MIB
    }
}

/// RAM this host can still give out, in MiB (`MemAvailable`). There is
/// no fallback to `MemTotal`: that would size the session from memory
/// that is already in use.
pub fn host_available_mib() -> io::Result<u64> {
    let text = fs::read_to_string("/proc/meminfo")?;
    parse_meminfo_available_mib(&text)
        .ok_or_else(|| io::Error::other("could not read MemAvailable from /proc/meminfo"))
}

/// `flock(fd, op)` as an `io::Result`.
fn flock(fd: RawFd, op: libc::c_int) -> io::Result<()> {
    // SAFETY: flock on a descriptor we own; no memory is passed.
    if unsafe { libc::flock(fd, op) } == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn would_block(e: &io::Error) -> bool {
    e.raw_os_error() == Some(libc::EWOULDBLOCK)
}

/// An exclusive `flock` on a lock file, held for this value's lifetime.
/// Dropping it (or [`LockFile::release`]) unlinks the file, then closes
/// the descriptor. The descriptor is close-on-exec, so no child (the
/// jailer, tcpdump) inherits the lock.
#[derive(Debug)]
pub struct LockFile {
    file: Option<File>,
    path: PathBuf,
}

impl LockFile {
    /// Creates `path` (0600, never through a symlink, never an existing
    /// file) and takes `LOCK_EX | LOCK_NB` on it. A sweep can unlink a
    /// lock file in the instant between its creation and the `flock`; the
    /// inode is checked after locking and the whole step retried then.
    pub fn acquire(path: &Path) -> io::Result<LockFile> {
        let mut last = None;
        for _ in 0..3 {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)?;
            if let Err(e) = flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) {
                // Someone else holds a file we just created: leave it.
                return Err(io::Error::other(format!(
                    "could not lock {}: {e}",
                    path.display()
                )));
            }
            let ours = file.metadata()?;
            match fs::symlink_metadata(path) {
                Ok(m) if m.dev() == ours.dev() && m.ino() == ours.ino() => {
                    return Ok(LockFile {
                        file: Some(file),
                        path: path.to_path_buf(),
                    });
                }
                Ok(_) => {
                    return Err(io::Error::other(format!(
                        "{} was replaced while it was being locked",
                        path.display()
                    )));
                }
                Err(e) => last = Some(e),
            }
        }
        Err(io::Error::other(format!(
            "{} kept disappearing while it was being locked: {}",
            path.display(),
            last.map(|e| e.to_string()).unwrap_or_default()
        )))
    }

    /// Records that the file now lives at `path` (its folder was renamed
    /// while the lock was held), so a release unlinks the right name.
    pub fn moved_to(&mut self, path: PathBuf) {
        self.path = path;
    }

    /// Unlinks the lock file, then drops the lock. Idempotent.
    pub fn release(&mut self) -> io::Result<()> {
        let Some(file) = self.file.take() else {
            return Ok(());
        };
        let removed = match fs::remove_file(&self.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            r => r,
        };
        drop(file);
        removed
    }
}

impl AsRawFd for LockFile {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_ref().map_or(-1, |f| f.as_raw_fd())
    }
}

impl AsFd for LockFile {
    /// Panics after [`LockFile::release`].
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_ref().expect("lock released").as_fd()
    }
}

impl Drop for LockFile {
    fn drop(&mut self) {
        let _ = self.release();
    }
}

/// Whether someone holds an exclusive or shared `flock` on `path`.
/// `Ok(false)` when the file exists and is free; an error (`NotFound`
/// among them) when it cannot be probed. The probe never creates the file.
pub fn lock_is_held(path: &Path) -> io::Result<bool> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    match flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) {
        Ok(()) => {
            let _ = flock(f.as_raw_fd(), libc::LOCK_UN);
            Ok(false)
        }
        Err(e) if would_block(&e) => Ok(true),
        Err(e) => Err(e),
    }
}

/// `/run/fuuin/<id>.lock`.
pub fn lock_path(id: &str) -> PathBuf {
    Path::new(SESSION_ROOT).join(format!("{id}.lock"))
}

/// Whether session `id` is still running: its lock is held, or the
/// session's own jailer or Firecracker still runs ([`proc_ids`]).
pub fn is_live(id: &str) -> bool {
    is_live_at(&lock_path(id), id)
}

/// [`is_live`] with the lock file at `lock`. A lock that cannot be probed
/// for any reason other than being absent counts as live: never sweep what
/// cannot be proven dead.
pub fn is_live_at(lock: &Path, id: &str) -> bool {
    match lock_is_held(lock) {
        Ok(true) => true,
        Ok(false) => proc_has_id(id),
        Err(e) if e.kind() == io::ErrorKind::NotFound => proc_has_id(id),
        Err(_) => true,
    }
}

/// The argument after `--id` in a NUL-separated `/proc/<pid>/cmdline`.
pub fn cmdline_id(cmdline: &[u8]) -> Option<String> {
    let mut args = cmdline.split(|&b| b == 0);
    while let Some(a) = args.next() {
        if a == b"--id" {
            let v = args.next()?;
            return (!v.is_empty()).then(|| String::from_utf8_lossy(v).into_owned());
        }
    }
    None
}

/// Folder inside a session directory that the jailer builds its chroot in
/// (`<session>/jail/firecracker/<id>/root`).
pub const JAIL_DIR: &str = "jail";

/// The copy of Firecracker the jailer places in session `id`'s chroot,
/// which is what that session's Firecracker process executes. It lives in
/// the root-only session tmpfs, so no other user can run it.
pub fn jail_exec_copy(id: &str) -> PathBuf {
    let exe = Path::new(super::FIRECRACKER_BIN)
        .file_name()
        .unwrap_or_default();
    Path::new(SESSION_ROOT)
        .join(id)
        .join(JAIL_DIR)
        .join("firecracker")
        .join(id)
        .join("root")
        .join(exe)
}

/// Every value of the `key:` line of `/proc/<pid>/status` text (`Uid`,
/// `Gid`: real, effective, saved, filesystem; `Groups`: supplementary).
pub fn status_ids(status: &str, key: &str) -> Vec<u32> {
    status
        .lines()
        .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
        .map(|rest| {
            rest.split_whitespace()
                .filter_map(|v| v.parse().ok())
                .collect()
        })
        .unwrap_or_default()
}

/// A file's identity (device, inode).
pub type FileId = (u64, u64);

/// What a process looks like to the liveness scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcView {
    /// The `Uid:` values of its status (real, effective, saved, fs).
    pub uids: Vec<u32>,
    /// Identity of the file it executes (`/proc/<pid>/exe`, followed).
    pub exe: Option<FileId>,
    /// Its `--id` argument.
    pub id: Option<String>,
}

/// The session id `p` may vouch for, or `None` when it is not one of
/// Fuuin's own processes. Anyone can put `--id <id>` on a command line,
/// so the argument alone proves nothing: the process must also be
/// - the jailer: every uid root, executing `jailer` (the configured
///   binary, root-owned), or
/// - that session's Firecracker: every uid the jail uid, executing the
///   copy in that session's root-only chroot (`exec_copy(id)`).
///
/// The id must be a 12-hex session id, so it cannot steer `exec_copy`
/// to a path outside `/run/fuuin`. Executables are compared by device
/// and inode, which `/proc/<pid>/exe` gives whatever mount namespace the
/// process is in.
pub fn vouched_id(
    p: &ProcView,
    jail_uid: u32,
    jailer: Option<FileId>,
    exec_copy: &dyn Fn(&str) -> Option<FileId>,
) -> Option<String> {
    let id = p.id.as_deref()?;
    if !(id.len() == 12 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))) {
        return None;
    }
    let exe = p.exe?;
    let all = |uid: u32| !p.uids.is_empty() && p.uids.iter().all(|u| *u == uid);
    let ours = (all(0) && jailer == Some(exe)) || (all(jail_uid) && exec_copy(id) == Some(exe));
    ours.then(|| id.to_string())
}

fn file_id(path: &Path) -> Option<FileId> {
    fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// [`ProcView`] of the process at `/proc/<pid>`; `None` once it is gone.
pub fn proc_view(dir: &Path) -> Option<(ProcView, String)> {
    let status = fs::read_to_string(dir.join("status")).ok()?;
    let id = fs::read(dir.join("cmdline"))
        .ok()
        .and_then(|c| cmdline_id(&c));
    Some((
        ProcView {
            uids: status_ids(&status, "Uid"),
            exe: file_id(&dir.join("exe")),
            id,
        },
        status,
    ))
}

/// `/proc/<pid>` of every process.
pub fn proc_dirs() -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    rd.flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
        })
        .map(|e| e.path())
        .collect()
}

/// The session id the process seen as `view` vouches for
/// ([`vouched_id`]), checked against the configured jailer and the
/// session's chroot copy of Firecracker.
pub fn vouched_id_of(view: &ProcView) -> Option<String> {
    vouched_id(
        view,
        super::firecracker::JAIL_UID,
        file_id(Path::new(super::JAILER_BIN)),
        &|id| file_id(&jail_exec_copy(id)),
    )
}

/// The session ids of every running jailer or Firecracker of Fuuin's
/// ([`vouched_id`]). A process another user started with `--id <id>` on
/// its command line is not counted, so it cannot keep a dead session's
/// tmpfs, tap or cgroup from being swept.
pub fn proc_ids() -> Vec<String> {
    proc_dirs()
        .iter()
        .filter_map(|d| proc_view(d))
        .filter_map(|(v, _)| vouched_id_of(&v))
        .collect()
}

/// Whether session `id`'s own jailer or Firecracker still runs.
pub fn proc_has_id(id: &str) -> bool {
    proc_ids().iter().any(|p| p == id)
}

/// RAM kept back from the session budget when sizing the snapshot tmpfs.
pub const SNAP_RESERVE_MIB: u64 = 512;
/// Smallest snapshot tmpfs worth mounting.
pub const MIN_SNAP_MIB: u64 = 64;

/// Size of the memory check's snapshot tmpfs: the smaller of the guest's
/// RAM and the session budget minus [`SNAP_RESERVE_MIB`]. `None` when that
/// is under [`MIN_SNAP_MIB`].
pub fn snap_cap_mib(budget_mib: u64, guest_mib: u64) -> Option<u64> {
    budget_mib
        .checked_sub(SNAP_RESERVE_MIB)
        .map(|b| b.min(guest_mib))
        .filter(|c| *c >= MIN_SNAP_MIB)
}

/// Creates `<root>/snap` and mounts a private tmpfs of `cap_mib` there,
/// owned by `uid`/`gid` (the jailed Firecracker) with mode 0700, so
/// snapshot files stay in RAM and cannot starve the session tmpfs.
/// Returns the host path of the mount; the caller hands it to
/// [`Session::track_mount`] so teardown unmounts it.
pub fn mount_snap(root: &Path, cap_mib: u64, uid: u32, gid: u32) -> io::Result<PathBuf> {
    let dir = root.join("snap");
    // `create` (not recursive): a name already there, symlink included, is
    // refused rather than mounted over.
    fs::DirBuilder::new().mode(0o700).create(&dir)?;
    run_quiet(
        Command::new("mount")
            .args(["-t", "tmpfs", "-o"])
            .arg(format!("mode=0700,uid={uid},gid={gid},size={cap_mib}m"))
            .arg("tmpfs")
            .arg(&dir),
        "mount snapshot tmpfs",
    )?;
    Ok(dir)
}

/// `umount`, falling back to a lazy unmount when something holds it.
fn unmount(dir: &Path, what: &str) -> io::Result<()> {
    if run_quiet(Command::new("umount").arg(dir), what).is_err() {
        run_quiet(Command::new("umount").arg("-l").arg(dir), what)?;
    }
    Ok(())
}

/// A mounted session tmpfs. Unmounted by [`Session::teardown`] or on drop.
#[derive(Debug)]
pub struct Session {
    id: String,
    dir: PathBuf,
    size_mib: u64,
    /// The snapshot tmpfs's share of the budget, if it has one.
    snap_mib: Option<u64>,
    /// Mounts inside the session (the snapshot tmpfs), unmounted first.
    inner_mounts: Vec<PathBuf>,
    mounted: bool,
    dir_exists: bool,
    /// Held from before the mount until teardown; proves the session live
    /// to a concurrent startup sweep.
    lock: Option<LockFile>,
}

impl Session {
    /// Creates `/run/fuuin/<id>` and mounts a `mode=0700` tmpfs of the
    /// budget's session share. Its snapshot share is kept for
    /// [`Session::snap_mib`].
    pub fn create(budget: Budget) -> io::Result<Session> {
        let size_mib = budget.session_mib;
        let mut root = fs::DirBuilder::new();
        root.recursive(true).mode(0o700);
        root.create(SESSION_ROOT)?;
        fs::set_permissions(SESSION_ROOT, fs::Permissions::from_mode(0o700))?;

        let id = random_hex(12);
        // Lock first: a sweep must never see this session's directory
        // without a held lock.
        let lock = LockFile::acquire(&lock_path(&id))?;
        let dir = Path::new(SESSION_ROOT).join(&id);
        fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let mut s = Session {
            id,
            dir,
            size_mib,
            snap_mib: budget.snap_mib,
            inner_mounts: Vec::new(),
            mounted: false,
            dir_exists: true,
            lock: Some(lock),
        };
        run_quiet(
            Command::new("mount")
                .args(["-t", "tmpfs", "-o"])
                .arg(format!("mode=0700,size={size_mib}m"))
                .arg("tmpfs")
                .arg(&s.dir),
            "mount session tmpfs",
        )?;
        s.mounted = true;
        Ok(s)
    }

    /// The 12-hex-character session id.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The mounted session directory.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Size of the session tmpfs (the session budget), in MiB.
    pub fn size_mib(&self) -> u64 {
        self.size_mib
    }

    /// Size the snapshot tmpfs may take, set aside from the budget when
    /// the session was sized; `None` when there is no room for one.
    pub fn snap_mib(&self) -> Option<u64> {
        self.snap_mib
    }

    /// Records a mount inside the session directory so teardown unmounts
    /// it before the session tmpfs.
    pub fn track_mount(&mut self, dir: PathBuf) {
        self.inner_mounts.push(dir);
    }

    /// Unmounts the tmpfs and removes the directory, then releases and
    /// removes the lock file. On a failure the lock stays held until the
    /// `Session` is dropped. Safe to call repeatedly.
    pub fn teardown(&mut self) -> io::Result<()> {
        // An inner mount that will not go is taken along by the session
        // tmpfs's lazy unmount below (it detaches the whole subtree).
        for inner in self.inner_mounts.drain(..).rev() {
            let _ = unmount(&inner, "unmount snapshot tmpfs");
        }
        if self.mounted {
            // Something may still hold it open; a lazy unmount then frees
            // the RAM as soon as the last user goes away.
            unmount(&self.dir, "unmount session tmpfs")?;
            self.mounted = false;
        }
        if self.dir_exists {
            match fs::remove_dir(&self.dir) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            self.dir_exists = false;
        }
        if let Some(mut lock) = self.lock.take() {
            lock.release()?;
        }
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.teardown();
    }
}

/// Runs `cmd`, mapping a non-zero exit to an error carrying its stderr.
pub(crate) fn run_quiet(cmd: &mut Command, what: &str) -> io::Result<()> {
    cmd.env_remove(super::ROOT_PASSWORD_ENV);
    let out = cmd.output()?;
    if out.status.success() {
        Ok(())
    } else {
        Err(io::Error::other(format!(
            "{what} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1024;

    #[test]
    fn budget_matches_spec_worked_example() {
        // 12 GiB Lima VM, 2 GiB MicroVM, 1 GiB headroom: about 9 GiB.
        assert_eq!(
            session_budget_mib(12 * GIB, 2 * GIB, LIMA_HEADROOM_MIB),
            Some(9 * GIB)
        );
        // Native: 2 GiB headroom.
        assert_eq!(
            session_budget_mib(16 * GIB, 4 * GIB, NATIVE_HEADROOM_MIB),
            Some(10 * GIB)
        );
    }

    #[test]
    fn budget_refuses_when_too_small() {
        assert_eq!(
            session_budget_mib(4 * GIB, 4 * GIB, LIMA_HEADROOM_MIB),
            None
        );
        assert_eq!(session_budget_mib(GIB, 4 * GIB, LIMA_HEADROOM_MIB), None);
        assert_eq!(
            session_budget_mib(3 * GIB + 767, 2 * GIB, LIMA_HEADROOM_MIB),
            None
        );
        assert_eq!(
            session_budget_mib(3 * GIB + 768, 2 * GIB, LIMA_HEADROOM_MIB),
            Some(768)
        );
    }

    fn lock_scratch(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("fuuin-lock-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn held_lock_means_live() {
        let d = lock_scratch("live");
        // An id no process carries on its command line.
        let id = "0123456789ab";
        let path = d.join(format!("{id}.lock"));
        assert!(!is_live_at(&path, id), "no lock file, no process");
        let held = LockFile::acquire(&path).unwrap();
        assert!(path.exists());
        assert!(is_live_at(&path, id), "lock held");
        // A second holder is refused while the first lives.
        assert!(LockFile::acquire(&path).is_err());
        drop(held);
        assert!(!path.exists(), "released lock removes its file");
        // A lock file nobody holds (a crashed runner) is not live.
        fs::write(&path, b"").unwrap();
        assert!(!is_live_at(&path, id));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn lock_fd_is_close_on_exec() {
        use std::os::fd::AsRawFd;
        let d = lock_scratch("cloexec");
        let held = LockFile::acquire(&d.join("x.lock")).unwrap();
        let flags = unsafe { libc::fcntl(held.as_raw_fd(), libc::F_GETFD) };
        assert!(flags & libc::FD_CLOEXEC != 0);
        drop(held);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn cmdline_id_parse() {
        assert_eq!(
            cmdline_id(b"/usr/local/bin/jailer\0--id\0a1b2c3d4e5f6\0--exec-file\0fc\0"),
            Some("a1b2c3d4e5f6".to_string())
        );
        assert_eq!(cmdline_id(b"jailer\0--id\0"), None);
        assert_eq!(cmdline_id(b"vim\0--idea\0x\0"), None);
        assert_eq!(cmdline_id(b""), None);
    }

    #[test]
    fn meminfo_parse() {
        let text = "MemTotal:       12219392 kB\nMemFree:        10701020 kB\n\
                    MemAvailable:    6291456 kB\n";
        assert_eq!(parse_meminfo_total_mib(text), Some(11933));
        assert_eq!(parse_meminfo_total_mib("MemFree: 1 kB\n"), None);
        // The budget is sized from what is available, not the total.
        assert_eq!(parse_meminfo_available_mib(text), Some(6 * GIB));
        assert_eq!(parse_meminfo_available_mib("MemTotal: 1 kB\n"), None);
        // A key is matched whole, not by prefix.
        assert_eq!(
            parse_meminfo_available_mib("MemAvailableX: 2048 kB\n"),
            None
        );
    }

    #[test]
    fn snapshot_space_comes_out_of_the_budget() {
        // No memory check: the session gets it all.
        assert_eq!(
            split_budget(9 * GIB, 2 * GIB, false),
            Budget {
                session_mib: 9 * GIB,
                snap_mib: None
            }
        );
        // With it: the guest's RAM, and the two add up to the budget.
        let b = split_budget(9 * GIB, 2 * GIB, true);
        assert_eq!(b.snap_mib, Some(2 * GIB));
        assert_eq!(b.session_mib + b.snap_mib.unwrap(), 9 * GIB);
        // Never more than half the budget.
        let b = split_budget(3 * GIB, 2 * GIB, true);
        assert_eq!(b.snap_mib, Some(1536));
        assert_eq!(b.session_mib, 1536);
        // Too little for both: no snapshot space, the session keeps all.
        assert_eq!(
            split_budget(MIN_SESSION_MIB + 100, 2 * GIB, true),
            Budget {
                session_mib: MIN_SESSION_MIB + 100,
                snap_mib: None
            }
        );
        // Enough for a session but not for a 1 GiB disk beside a snapshot
        // space: the disk wins.
        assert_eq!(split_budget(1550, 4 * GIB, true).snap_mib, None);
        for total in [MIN_SESSION_MIB, 1000, 1536, 1600, 2000, 2250, 5000, 20_000] {
            let b = split_budget(total, 4 * GIB, true);
            assert_eq!(b.session_mib + b.snap_mib.unwrap_or(0), total);
            assert!(b.session_mib >= MIN_SESSION_MIB);
            assert!(b.snap_mib.is_none_or(|s| s >= MIN_SNAP_MIB));
            // The snapshot space never shrinks the guest disk below 1 GiB
            // when the budget alone would give it one.
            if total >= MIN_DISK_SESSION_MIB {
                assert!(b.session_mib >= MIN_DISK_SESSION_MIB, "{total}: {b:?}");
            }
        }
    }

    #[test]
    fn memory_check_leaves_a_guest_disk_on_a_16_gib_mac() {
        // The default setup on the recommended Mac: Lima gets 8 GiB, the
        // guest 4 GiB, and about 7370 MiB is available in the VM.
        let total = session_budget_mib(7370, 4 * GIB, LIMA_HEADROOM_MIB).unwrap();
        assert_eq!(total, 2250);
        let base = 256 * 1024 * 1024;
        let plain = split_budget(total, 4 * GIB, false);
        let checked = split_budget(total, 4 * GIB, true);
        assert_eq!(checked.snap_mib, Some(total - MIN_DISK_SESSION_MIB));
        assert_eq!(disk_gib_for(16, plain.session_mib, base), Some(1));
        // With the memory check the disk is the same 1 GiB, not the base.
        assert_eq!(disk_gib_for(16, checked.session_mib, base), Some(1));
        // A larger budget still gives the snapshot space up to half.
        let big = split_budget(9 * GIB, 2 * GIB, true);
        assert_eq!(big.snap_mib, Some(2 * GIB));
    }

    #[test]
    fn guest_disk_is_cut_to_the_session() {
        let base = 256 * 1024 * 1024;
        // Plenty of room: as asked.
        assert_eq!(disk_gib_for(16, 20 * GIB, base), Some(16));
        // 9 GiB session: 8 GiB after the reserve.
        assert_eq!(disk_gib_for(16, 9 * GIB, base), Some(8));
        // Not even one GiB fits: left at the base size, never truncated.
        assert_eq!(disk_gib_for(16, 1200, base), None);
        // A base image of a whole GiB is not grown to the same size.
        assert_eq!(disk_gib_for(16, 1536, 1024 * 1024 * 1024), None);
        assert_eq!(disk_gib_for(0, 20 * GIB, base), None);
    }

    #[test]
    fn status_id_lines() {
        let st = "Name:\tfirecracker\nUid:\t60500\t60500\t60500\t60500\n\
                  Gid:\t60500\t60500\t60500\t60500\nGroups:\t27 100\n";
        assert_eq!(status_ids(st, "Uid"), [60500; 4]);
        assert_eq!(status_ids(st, "Groups"), [27, 100]);
        assert!(status_ids(st, "Gi").is_empty());
        assert!(status_ids("Groups:\n", "Groups").is_empty());
    }

    #[test]
    fn only_fuuins_own_processes_vouch_for_a_session() {
        let id = "a1b2c3d4e5f6";
        let jailer = Some((1, 10));
        let copy = (2, 20);
        let exec_copy = |i: &str| (i == id).then_some(copy);
        let view = |uid: u32, exe: (u64, u64), id: &str| ProcView {
            uids: vec![uid; 4],
            exe: Some(exe),
            id: Some(id.to_string()),
        };
        let vouch = |p: &ProcView| vouched_id(p, 60500, jailer, &exec_copy);

        // The jailer as root, and the session's Firecracker as the jail uid.
        assert_eq!(vouch(&view(0, (1, 10), id)), Some(id.to_string()));
        assert_eq!(vouch(&view(60500, copy, id)), Some(id.to_string()));

        // Any other user's process with `--id <id>` in its argv.
        assert_eq!(vouch(&view(1000, (9, 9), id)), None);
        assert_eq!(vouch(&view(1000, (1, 10), id)), None);
        // Root running something else (a shell given `--id`).
        assert_eq!(vouch(&view(0, (9, 9), id)), None);
        // The jail uid running the jailer or another session's copy.
        assert_eq!(vouch(&view(60500, (1, 10), id)), None);
        assert_eq!(vouch(&view(60500, copy, "0123456789ab")), None);
        // Mixed uids (a setuid helper) are not root or the jail uid.
        let mut mixed = view(0, (1, 10), id);
        mixed.uids = vec![1000, 0, 0, 0];
        assert_eq!(vouch(&mixed), None);
        // No readable exe, no uids, no id, or an id that is not a session id.
        let mut no_exe = view(0, (1, 10), id);
        no_exe.exe = None;
        assert_eq!(vouch(&no_exe), None);
        let mut no_uids = view(0, (1, 10), id);
        no_uids.uids.clear();
        assert_eq!(vouch(&no_uids), None);
        let mut no_id = view(0, (1, 10), id);
        no_id.id = None;
        assert_eq!(vouch(&no_id), None);
        let traversal = |i: &str| {
            assert!(!i.contains('/'), "path built from {i:?}");
            Some(copy)
        };
        let p = view(60500, copy, "../../../tmp");
        assert_eq!(vouched_id(&p, 60500, jailer, &traversal), None);
        assert_eq!(vouch(&view(0, (1, 10), "A1B2C3D4E5F6")), None);
    }

    #[test]
    fn exec_copy_is_inside_the_session_chroot() {
        assert_eq!(
            jail_exec_copy("a1b2c3d4e5f6"),
            Path::new("/run/fuuin/a1b2c3d4e5f6/jail/firecracker/a1b2c3d4e5f6/root/firecracker")
        );
    }

    #[test]
    fn a_decoy_with_the_id_in_its_argv_does_not_keep_a_session_live() {
        // Any user can run a process whose command line carries
        // `--id <id>`; it must not make a dead session look live.
        let id = "fedcba987654";
        // `sleep` is not the last command, so the shell cannot exec it in
        // place of itself (bash does, and so does the sh of newer Ubuntu
        // releases), and the shell's argv stays readable.
        let mut decoy = Command::new("sh")
            .args(["-c", "sleep 30; exit 0", "sh", "--id", id])
            .spawn()
            .unwrap();
        // Read once the shell has had time to start its command, so a
        // shell that replaced itself would show here, not only on CI.
        std::thread::sleep(std::time::Duration::from_millis(200));
        let cmdline = fs::read(format!("/proc/{}/cmdline", decoy.id()));
        if let Ok(c) = &cmdline {
            // Linux: the scan sees the argument, and still does not count it.
            assert_eq!(cmdline_id(c).as_deref(), Some(id));
        }
        assert!(!proc_has_id(id));
        let d = lock_scratch("decoy");
        assert!(!is_live_at(&d.join(format!("{id}.lock")), id));
        let _ = decoy.kill();
        let _ = decoy.wait();
        let _ = fs::remove_dir_all(&d);
    }
}
