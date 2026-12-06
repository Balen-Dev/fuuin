//! The per-session evidence folder the runner writes: private (0700 folder,
//! 0600 files), owned by the invoking user when one is given.
//!
//! With an owner (native Linux, the folder lives in the user's home), every
//! file operation on the folder runs as that user ([`AsOwner`]): the folder
//! and its files are born theirs, and a path the user planted (a symlink
//! for the folder or any file in it) can only reach what the user could
//! reach anyway. Nothing is ever chowned by path.

pub mod dns;
pub mod fsdiff;
pub mod guest;
pub mod memory;
pub mod meta;
pub mod pcap;
pub mod transcript;

use super::assets::AsOwner;
use super::session::LockFile;
use meta::Meta;
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Where the folder goes and who owns it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceSpec {
    /// The parent (the sessions folder).
    pub dir: PathBuf,
    /// The session folder name, created under `dir`.
    pub name: String,
    pub owner: Option<(u32, u32)>,
}

/// Name of the lock file inside an evidence folder. Never evidence: the
/// export skips it and [`Evidence::file_sizes`] does not list it.
pub const LOCK_NAME: &str = ".lock";

/// An open evidence folder. While it lives, `<dir>/.lock` is held with an
/// exclusive `flock`, so the macOS front never exports (and deletes) a
/// folder a running session is still writing. Dropping it removes the lock.
#[derive(Debug)]
pub struct Evidence {
    dir: PathBuf,
    owner: Option<(u32, u32)>,
    lock: LockFile,
}

impl Evidence {
    /// Creates `<dir>/<name>` without following anything already there: the
    /// folder is made as `<dir>/.<name>.new` (which must not exist), locked,
    /// then renamed to `<name>` (which must not exist either). With an
    /// owner, `dir` must already exist and every step runs as the owner;
    /// without one (the VM's root-owned folder) `dir` is created if missing.
    pub fn create(spec: &EvidenceSpec) -> io::Result<Evidence> {
        if spec.owner.is_none() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&spec.dir)?;
        }
        let _as = AsOwner::enter(spec.owner)?;
        let staging = spec.dir.join(format!(".{}.new", spec.name));
        let dir = spec.dir.join(&spec.name);
        fs::DirBuilder::new().mode(0o700).create(&staging)?;
        let mut lock = match LockFile::acquire(&staging.join(LOCK_NAME)) {
            Ok(l) => l,
            Err(e) => {
                let _ = fs::remove_dir(&staging);
                return Err(e);
            }
        };
        let placed = match fs::symlink_metadata(&dir) {
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} already exists", dir.display()),
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => fs::rename(&staging, &dir),
            Err(e) => Err(e),
        };
        if let Err(e) = placed {
            let _ = lock.release();
            let _ = fs::remove_dir(&staging);
            return Err(e);
        }
        lock.moved_to(dir.join(LOCK_NAME));
        Ok(Evidence {
            dir,
            owner: spec.owner,
            lock,
        })
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Who the folder belongs to (`None`: root, the runner itself).
    pub fn owner(&self) -> Option<(u32, u32)> {
        self.owner
    }

    /// Creates `name` (0600) in the folder, as the owner. A symlink planted
    /// at `name` is refused (`O_NOFOLLOW`), never written through.
    pub fn create_file(&self, name: &str) -> io::Result<File> {
        create_in(&self.dir, self.owner, name)
    }

    /// A handle that can create files in the folder from another thread
    /// (the guest listener). It holds no lock: use it only while this
    /// [`Evidence`] lives.
    pub fn folder(&self) -> Folder {
        Folder {
            dir: self.dir.clone(),
            owner: self.owner,
        }
    }

    /// Makes a file someone else wrote into the folder (tcpdump's
    /// rotations) private, as the owner. Only a regular file is touched; a
    /// symlink is refused, not followed.
    pub fn adopt(&self, path: &Path) -> io::Result<()> {
        let _as = AsOwner::enter(self.owner)?;
        let f = open_regular(path)?;
        f.set_permissions(fs::Permissions::from_mode(0o600))
    }

    /// Opens a regular file in the folder for reading, as the owner, never
    /// through a symlink. For files too large to hold in memory at once
    /// (the packet capture rotations), read the handle in pieces.
    pub fn open(&self, path: &Path) -> io::Result<File> {
        let _as = AsOwner::enter(self.owner)?;
        open_regular(path)
    }

    /// Reads a regular file in the folder, as the owner, never through a
    /// symlink.
    pub fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        let mut f = self.open(path)?;
        let mut out = Vec::new();
        f.read_to_end(&mut out)?;
        Ok(out)
    }

    /// Writes `meta.json` atomically: `meta.json.tmp`, then rename.
    pub fn write_meta(&self, m: &Meta) -> io::Result<()> {
        let mut body = serde_json::to_vec_pretty(m).map_err(io::Error::other)?;
        body.push(b'\n');
        self.write_atomic("meta.json", &body)
    }

    /// Writes `name` atomically: `<name>.tmp` (0600, as the owner), then
    /// rename, so a crash leaves the previous version whole.
    pub fn write_atomic(&self, name: &str, body: &[u8]) -> io::Result<()> {
        let tmp = format!("{name}.tmp");
        let mut f = self.create_file(&tmp)?;
        f.write_all(body)?;
        f.sync_all()?;
        let _as = AsOwner::enter(self.owner)?;
        fs::rename(self.dir.join(&tmp), self.dir.join(name))
    }

    /// Size in bytes of each regular file in the folder, by name.
    pub fn file_sizes(&self) -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        let Ok(_as) = AsOwner::enter(self.owner) else {
            return out;
        };
        if let Ok(rd) = fs::read_dir(&self.dir) {
            for e in rd.flatten() {
                if let (Some(name), Ok(md)) =
                    (e.file_name().to_str().map(String::from), e.metadata())
                    && md.is_file()
                    && name != LOCK_NAME
                {
                    out.insert(name, md.len());
                }
            }
        }
        out
    }
}

impl Drop for Evidence {
    /// The lock file is unlinked as the owner too.
    fn drop(&mut self) {
        let _as = AsOwner::enter(self.owner);
        let _ = self.lock.release();
    }
}

/// Where an open [`Evidence`] folder is, and as whom to write in it.
#[derive(Debug, Clone)]
pub struct Folder {
    dir: PathBuf,
    owner: Option<(u32, u32)>,
}

impl Folder {
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// As [`Evidence::create_file`].
    pub fn create_file(&self, name: &str) -> io::Result<File> {
        create_in(&self.dir, self.owner, name)
    }
}

/// Creates `dir/name` (0600) as `owner`, never through a symlink.
fn create_in(dir: &Path, owner: Option<(u32, u32)>, name: &str) -> io::Result<File> {
    let _as = AsOwner::enter(owner)?;
    OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join(name))
}

/// Opens `path` for reading without following a final symlink or blocking
/// on a FIFO, and only if it is a regular file.
fn open_regular(path: &Path) -> io::Result<File> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::other(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    Ok(f)
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAME: &str = "fuuin_x_2026-11-21_10-00-00";

    fn scratch(tag: &str) -> PathBuf {
        let base = std::env::temp_dir().join(format!("fuuin-ev-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        base
    }

    fn spec(base: &Path, owner: Option<(u32, u32)>) -> EvidenceSpec {
        EvidenceSpec {
            dir: base.to_path_buf(),
            name: NAME.into(),
            owner,
        }
    }

    fn me() -> Option<(u32, u32)> {
        // SAFETY: plain getters.
        Some(unsafe { (libc::geteuid(), libc::getegid()) })
    }

    #[test]
    fn evidence_creates_private_folder() {
        let base = scratch("plain");
        let ev = Evidence::create(&spec(&base, None)).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(ev.dir()), 0o700);
        let mut f = ev.create_file("console.log").unwrap();
        f.write_all(b"hello").unwrap();
        drop(f);
        assert_eq!(mode(&ev.dir().join("console.log")), 0o600);
        assert_eq!(ev.file_sizes().get("console.log"), Some(&5));
        assert_eq!(ev.read(&ev.dir().join("console.log")).unwrap(), b"hello");
        assert!(
            !base.join(format!(".{NAME}.new")).exists(),
            "the staging name is gone after the rename"
        );
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn planted_symlinks_are_never_followed() {
        let base = scratch("link");
        let ev = Evidence::create(&spec(&base, None)).unwrap();
        let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let target = base.join("victim");
        fs::write(&target, b"keep").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(ev.dir().join("capture.pcap0"), b"").unwrap();
        let link = ev.dir().join("capture.pcap1");
        std::os::unix::fs::symlink(&target, &link).unwrap();

        assert!(ev.adopt(&link).is_err());
        assert!(ev.read(&link).is_err());
        assert!(ev.open(&link).is_err());
        assert_eq!(mode(&target), 0o644);
        let listed = pcap::rotated_files(ev.dir());
        assert_eq!(listed, vec![ev.dir().join("capture.pcap0")]);

        let tlink = ev.dir().join("dns.json");
        std::os::unix::fs::symlink(&target, &tlink).unwrap();
        assert!(ev.create_file("dns.json").is_err());
        assert_eq!(fs::read(&target).unwrap(), b"keep");
        assert_eq!(mode(&target), 0o644);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn a_planted_session_folder_is_refused_not_followed() {
        let base = scratch("plant");
        fs::create_dir_all(&base).unwrap();
        let elsewhere = base.join("elsewhere");
        fs::create_dir(&elsewhere).unwrap();
        // A symlink at the session name: never written through.
        std::os::unix::fs::symlink(&elsewhere, base.join(NAME)).unwrap();
        let e = Evidence::create(&spec(&base, None)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
        assert!(
            !base.join(format!(".{NAME}.new")).exists(),
            "staging cleaned"
        );
        // An empty folder at the session name is refused too.
        fs::remove_file(base.join(NAME)).unwrap();
        fs::create_dir(base.join(NAME)).unwrap();
        assert!(Evidence::create(&spec(&base, None)).is_err());
        assert_eq!(fs::read_dir(base.join(NAME)).unwrap().count(), 0);
        fs::remove_dir(base.join(NAME)).unwrap();
        // A planted staging name (or a symlink there) is refused.
        std::os::unix::fs::symlink(&elsewhere, base.join(format!(".{NAME}.new"))).unwrap();
        assert!(Evidence::create(&spec(&base, None)).is_err());
        assert_eq!(fs::read_dir(&elsewhere).unwrap().count(), 0);
        assert!(!base.join(NAME).exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn with_an_owner_the_parent_is_never_created() {
        let base = scratch("owned");
        let e = Evidence::create(&spec(&base, me())).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
        assert!(!base.exists());
        fs::create_dir(&base).unwrap();
        let ev = Evidence::create(&spec(&base, me())).unwrap();
        assert_eq!(ev.owner(), me());
        ev.create_file("console.log").unwrap();
        assert!(ev.dir().join("console.log").is_file());
        drop(ev);
        assert!(!base.join(NAME).join(LOCK_NAME).exists());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn evidence_folder_is_locked_while_open() {
        let base = scratch("lock");
        let ev = Evidence::create(&spec(&base, None)).unwrap();
        let lock = ev.dir().join(".lock");
        assert!(lock.exists());
        assert!(
            crate::sandbox::runner::session::lock_is_held(&lock).unwrap(),
            "the folder lock is held while the Evidence lives"
        );
        ev.create_file("console.log").unwrap();
        assert!(!ev.file_sizes().contains_key(".lock"));
        let dir = ev.dir().to_path_buf();
        drop(ev);
        assert!(!lock.exists(), "dropping the Evidence removes the lock");
        assert!(dir.join("console.log").exists());
        let _ = fs::remove_dir_all(&base);
    }
}
