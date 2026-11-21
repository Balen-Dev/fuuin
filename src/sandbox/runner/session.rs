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

/// Session tmpfs budget: host RAM minus MicroVM RAM minus headroom.
///
/// `None` when the result is below [`MIN_SESSION_MIB`].
pub fn session_budget_mib(host_mem_mib: u64, vm_mem_mib: u64, headroom_mib: u64) -> Option<u64> {
    let budget = host_mem_mib
        .checked_sub(vm_mem_mib)?
        .checked_sub(headroom_mib)?;
    (budget >= MIN_SESSION_MIB).then_some(budget)
}

/// `MemTotal` from `/proc/meminfo` text, in MiB.
pub fn parse_meminfo_total_mib(meminfo: &str) -> Option<u64> {
    let line = meminfo.lines().find(|l| l.starts_with("MemTotal:"))?;
    let kib: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib / 1024)
}

/// Headroom for this host: Lima guests carry a cidata mount.
pub fn host_headroom_mib() -> u64 {
    if Path::new("/mnt/lima-cidata").exists() {
        LIMA_HEADROOM_MIB
    } else {
        NATIVE_HEADROOM_MIB
    }
}

/// Total RAM of this host in MiB.
pub fn host_mem_mib() -> io::Result<u64> {
    let text = fs::read_to_string("/proc/meminfo")?;
    parse_meminfo_total_mib(&text)
        .ok_or_else(|| io::Error::other("could not read MemTotal from /proc/meminfo"))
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

/// Whether session `id` is still running: its lock is held, or a process
/// carries `--id <id>` (the jailer and Firecracker do).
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

/// Every `--id` value on a running process's command line.
pub fn proc_ids() -> Vec<String> {
    let Ok(rd) = fs::read_dir("/proc") else {
        return Vec::new();
    };
    rd.flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
        })
        .filter_map(|e| fs::read(e.path().join("cmdline")).ok())
        .filter_map(|c| cmdline_id(&c))
        .collect()
}

/// Whether a process's command line contains `--id <id>`.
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
    /// Mounts inside the session (the snapshot tmpfs), unmounted first.
    inner_mounts: Vec<PathBuf>,
    mounted: bool,
    dir_exists: bool,
    /// Held from before the mount until teardown; proves the session live
    /// to a concurrent startup sweep.
    lock: Option<LockFile>,
}

impl Session {
    /// Creates `/run/fuuin/<id>` and mounts a `mode=0700` tmpfs of `size_mib`.
    pub fn create(size_mib: u64) -> io::Result<Session> {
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
        let text = "MemTotal:       12219392 kB\nMemFree:        10701020 kB\n";
        assert_eq!(parse_meminfo_total_mib(text), Some(11933));
        assert_eq!(parse_meminfo_total_mib("MemFree: 1 kB\n"), None);
    }
}
