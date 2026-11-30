//! Guest asset cache: kernel, rootfs and optional persona pack.
//!
//! Artifacts are downloaded into a cache directory on demand and are only ever
//! used when their SHA-256 matches the manifest embedded in this binary. A
//! cached file that does not match (an older release, a corrupt copy) is
//! removed and downloaded again in the same run, unless it came from
//! `FUUIN_ASSET_DIR`; then it is removed and the run stops. A download that
//! does not match is always an error.

use crate::hash::{sha256_file, sha256_reader};
use sha2::{Digest, Sha256};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// GitHub release tag that hosts the aarch64 kernel, rootfs and persona artifacts.
pub const GUEST_RELEASE_TAG: &str = "guest-v2";

/// GitHub release tag that hosts the x86_64 artifacts. Each architecture has
/// its own release series, so one can move without touching the other.
pub const GUEST_RELEASE_TAG_X86_64: &str = "guest-x86_64-v2";

/// One pinned artifact: file name, expected lowercase hex SHA-256 and size in
/// bytes. A size of 0 means the size is not checked (test fixtures and the
/// development rootfs override).
pub struct ArtifactSpec {
    pub name: &'static str,
    pub sha256: &'static str,
    pub size: u64,
}

/// The artifacts required for one architecture and the release they live in.
pub struct Manifest {
    pub tag: &'static str,
    pub kernel: ArtifactSpec,
    pub rootfs: ArtifactSpec,
    pub persona: Option<ArtifactSpec>,
}

static AARCH64: Manifest = Manifest {
    tag: GUEST_RELEASE_TAG,
    kernel: ArtifactSpec {
        name: "vmlinux-aarch64",
        sha256: "e3544b10603acbf3db492cb52e000d22ba202cb4b63b9add027565683e11c591",
        size: 17111552,
    },
    rootfs: ArtifactSpec {
        name: "rootfs-aarch64.ext4",
        sha256: "b9886de8c1fecdba0edc5e6ffca4c1238fb347eedfc84d6452a647a1a159da68",
        size: 268435456,
    },
    persona: Some(ArtifactSpec {
        name: "persona-aarch64.tar",
        sha256: "7b81c35177f4ffd32675537ca85cad0691cf9479e5922fa62b3e46d891f12984",
        size: 552960,
    }),
};

static X86_64: Manifest = Manifest {
    tag: GUEST_RELEASE_TAG_X86_64,
    kernel: ArtifactSpec {
        name: "vmlinux-x86_64",
        sha256: "e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2",
        size: 44279576,
    },
    rootfs: ArtifactSpec {
        name: "rootfs-x86_64.ext4",
        sha256: "1c23b9dc046f55e05a4f80435920892c8b2d3acfdf09d428379b7f1d1b73221c",
        size: 268435456,
    },
    persona: Some(ArtifactSpec {
        name: "persona-x86_64.tar",
        sha256: "93bcca3624e54812bd823d67bd7b87ab43b392b47e180cc9b9c5cac00ca59b97",
        size: 552960,
    }),
};

/// Returns the embedded manifest for `arch`, if artifacts are published for it.
/// The host architecture (`std::env::consts::ARCH`) selects it at run time.
pub fn manifest_for(arch: &str) -> Option<&'static Manifest> {
    match arch {
        "aarch64" => Some(&AARCH64),
        "x86_64" => Some(&X86_64),
        _ => None,
    }
}

/// The release tag the host architecture downloads from. An architecture
/// without a manifest falls back to the aarch64 tag; [`ensure_assets`]
/// refuses it before any download happens.
pub fn release_tag_for_host() -> &'static str {
    manifest_for(std::env::consts::ARCH).map_or(GUEST_RELEASE_TAG, |m| m.tag)
}

/// Paths of verified assets in the cache, with the pinned SHA-256 each copy
/// taken from the cache is checked against again.
#[derive(Debug)]
pub struct Assets {
    pub kernel: PathBuf,
    pub rootfs: PathBuf,
    pub persona: Option<PathBuf>,
    pub kernel_sha256: &'static str,
    pub rootfs_sha256: &'static str,
    pub persona_sha256: Option<&'static str>,
    /// Identity the cache is read as ([`open_cached`]); `None` reads as the
    /// runner itself.
    pub owner: Option<(u32, u32)>,
    /// What happened to the old cache, for the user: moved artifacts, or why
    /// they could not be moved.
    pub notes: Vec<String>,
    /// True when `rootfs_sha256` is the development override
    /// (`FUUIN_DEV_ROOTFS_SHA256`) rather than the manifest's hash.
    pub dev_rootfs: bool,
}

/// The development rootfs-hash override as the caller found it in the
/// environment. It only takes effect when `asset_dir_set`: a download is
/// always verified against the manifest.
#[derive(Debug, Default, Clone, Copy)]
pub struct DevRootfs<'a> {
    /// `FUUIN_ASSET_DIR` is set (artifacts come from a local directory).
    pub asset_dir_set: bool,
    /// The value of `FUUIN_DEV_ROOTFS_SHA256`, if set.
    pub sha256: Option<&'a std::ffi::OsStr>,
}

impl DevRootfs<'_> {
    /// The hash to verify the rootfs against instead of the manifest's, and
    /// a note when the variable was set but ignored.
    fn resolve(&self) -> io::Result<(Option<&'static str>, Option<String>)> {
        let Some(hash) = self.sha256 else {
            return Ok((None, None));
        };
        if !self.asset_dir_set {
            return Ok((
                None,
                Some(
                    "FUUIN_DEV_ROOTFS_SHA256 is ignored because FUUIN_ASSET_DIR is not set; \
                     the rootfs is checked against the release's hash"
                        .to_string(),
                ),
            ));
        }
        let Some(hash) = hash.to_str() else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "FUUIN_DEV_ROOTFS_SHA256 must be 64 lowercase hexadecimal characters (a SHA-256)",
            ));
        };
        if hash.len() != 64 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "FUUIN_DEV_ROOTFS_SHA256 must be 64 lowercase hexadecimal characters (a SHA-256)",
            ));
        }
        // One short string per process run; the pinned hashes are 'static too.
        Ok((Some(Box::leak(hash.to_owned().into_boxed_str())), None))
    }
}

/// Fetches a named artifact to `dest`. No progress hook for now.
pub trait Downloader {
    fn fetch(&self, name: &str, dest: &Path) -> io::Result<()>;
}

/// Runs this thread's file-system access as `owner` until dropped (Linux
/// `setfsgid` + `setfsuid`; dropping restores the previous ids, 0/0 in the
/// root runner). With a non-zero fsuid the kernel also drops the
/// file-system capabilities, so a cache path the user controls (a symlinked
/// cache folder, an `XDG_CACHE_HOME` of their choosing, a planted `.part`)
/// can only reach what the user could reach anyway.
///
/// fsuid is per-thread: only file operations on the thread holding the
/// guard are affected. The runner does all cache I/O on its main thread; the
/// only other thread at that point is the progress spinner's ticker, which
/// touches no files and keeps root. A no-op for `None`, or when `owner` is
/// already the effective identity.
#[must_use]
pub struct AsOwner {
    prev: Option<(u32, u32)>,
}

impl AsOwner {
    pub fn enter(owner: Option<(u32, u32)>) -> io::Result<AsOwner> {
        let Some((uid, gid)) = owner else {
            return Ok(AsOwner { prev: None });
        };
        // SAFETY: geteuid/getegid cannot fail and touch no memory.
        let current = unsafe { (libc::geteuid(), libc::getegid()) };
        if current == (uid, gid) {
            return Ok(AsOwner { prev: None });
        }
        fsid::switch(uid, gid).map(|prev| AsOwner { prev: Some(prev) })
    }
}

impl Drop for AsOwner {
    fn drop(&mut self) {
        if let Some((uid, gid)) = self.prev
            && let Err(e) = fsid::switch(uid, gid)
        {
            // Failing to get back can only leave this thread with fewer
            // rights than root; later steps then fail on their own.
            eprintln!("fuuin: could not restore the file-system identity: {e}");
        }
    }
}

#[cfg(target_os = "linux")]
mod fsid {
    use std::io;

    /// Sets fsgid then fsuid, checking each took effect (the calls return
    /// the previous id, so a second call reads back the current one).
    /// Returns the previous `(uid, gid)`.
    pub fn switch(uid: u32, gid: u32) -> io::Result<(u32, u32)> {
        // SAFETY: setfsgid/setfsuid only change this thread's credentials.
        unsafe {
            let prev_gid = libc::setfsgid(gid) as u32;
            if libc::setfsgid(gid) as u32 != gid {
                libc::setfsgid(prev_gid);
                return Err(io::Error::other(format!("setfsgid({gid}) was refused")));
            }
            let prev_uid = libc::setfsuid(uid) as u32;
            if libc::setfsuid(uid) as u32 != uid {
                libc::setfsuid(prev_uid);
                libc::setfsgid(prev_gid);
                return Err(io::Error::other(format!("setfsuid({uid}) was refused")));
            }
            Ok((prev_uid, prev_gid))
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod fsid {
    use std::io;

    pub fn switch(_uid: u32, _gid: u32) -> io::Result<(u32, u32)> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "acting as another user is only supported on Linux",
        ))
    }
}

/// Opens `path` for reading without following a final symlink or blocking
/// on a FIFO, and only if it is a regular file.
fn open_regular(path: &Path) -> io::Result<File> {
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                io::Error::other(format!(
                    "{} is a symbolic link; refusing to use it (remove it and run again)",
                    path.display()
                ))
            } else {
                e
            }
        })?;
    if !f.metadata()?.is_file() {
        return Err(io::Error::other(format!(
            "{} is not a regular file; refusing to use it (remove it and run again)",
            path.display()
        )));
    }
    Ok(f)
}

/// Opens a cached artifact as `owner` (see [`AsOwner`]) with the checks of
/// [`open_regular`]. The open file stays usable after the guard is gone.
pub fn open_cached(path: &Path, owner: Option<(u32, u32)>) -> io::Result<File> {
    let _as = AsOwner::enter(owner)?;
    open_regular(path)
}

/// Copies the cached file at `src` (opened as `owner`) into a new file `dst`
/// written as the runner; `dst` must not exist yet.
pub fn copy_out(src: &Path, dst: &Path, owner: Option<(u32, u32)>) -> io::Result<()> {
    let mut from = open_cached(src, owner)?;
    let mut to = create_new_file(dst)?;
    io::copy(&mut from, &mut to)?;
    Ok(())
}

/// Creates `path` as a new file, never following or replacing anything.
fn create_new_file(path: &Path) -> io::Result<File> {
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o644)
        .open(path)
}

/// Clears a stale regular `.part` and creates it afresh; anything else at
/// that path (a symlink, a folder) is refused, not removed.
fn fresh_part(part: &Path) -> io::Result<File> {
    match fs::symlink_metadata(part) {
        Ok(m) if m.file_type().is_file() => fs::remove_file(part)?,
        Ok(_) => {
            return Err(io::Error::other(format!(
                "{} is not a regular file; refusing to use it (remove it and run again)",
                part.display()
            )));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    create_new_file(part)
}

/// The note (rail and `meta.json`) for a session that used a development
/// guest image (`FUUIN_ASSET_DIR` with `FUUIN_DEV_ROOTFS_SHA256`).
pub const DEV_IMAGE_NOTE: &str = "development guest image";

/// Ensures all required assets for `arch` are cached and verified.
///
/// `legacy` is an older cache directory to migrate verified artifacts from
/// (see [`migrate_cache`]); `owner` is the identity every cache read and
/// write runs as (see [`AsOwner`]), so the files are theirs.
pub fn ensure_assets(
    arch: &str,
    need_persona: bool,
    cache_dir: &Path,
    legacy: Option<&Path>,
    owner: Option<(u32, u32)>,
    dl: &dyn Downloader,
) -> io::Result<Assets> {
    let manifest = manifest_for(arch).ok_or_else(|| {
        io::Error::other(format!("no guest artifacts are published for {arch} yet"))
    })?;
    let asset_dir_set = std::env::var_os("FUUIN_ASSET_DIR").is_some();
    let dev_hash = std::env::var_os("FUUIN_DEV_ROOTFS_SHA256");
    let dev = DevRootfs {
        asset_dir_set,
        sha256: dev_hash.as_deref(),
    };
    ensure_assets_with(manifest, need_persona, cache_dir, legacy, owner, dl, dev)
}

/// Core of [`ensure_assets`] with an injectable manifest and the development
/// override (see [`DevRootfs`]); only the rootfs is affected.
pub fn ensure_assets_with(
    manifest: &Manifest,
    need_persona: bool,
    cache_dir: &Path,
    legacy: Option<&Path>,
    owner: Option<(u32, u32)>,
    dl: &dyn Downloader,
    dev: DevRootfs<'_>,
) -> io::Result<Assets> {
    let (dev_hash, dev_note) = dev.resolve()?;
    let run = || -> io::Result<Assets> {
        let persona_spec =
            if need_persona {
                Some(manifest.persona.as_ref().ok_or_else(|| {
                    io::Error::other("persona pack is not available for this build")
                })?)
            } else {
                None
            };
        let lacks = {
            let _as = AsOwner::enter(owner)?;
            fs::create_dir_all(cache_dir)?;
            artifacts(manifest).any(|a| fs::symlink_metadata(cache_dir.join(a.name)).is_err())
        };
        let mut notes: Vec<String> = dev_note.into_iter().collect();
        if lacks && let Some(old) = legacy.filter(|o| *o != cache_dir && o.is_dir()) {
            match migrate_cache(old, cache_dir, manifest, owner) {
                Ok(moved) => notes.extend(moved.into_iter().map(|name| {
                    format!(
                        "moved {name} from {} to {}",
                        old.display(),
                        cache_dir.display()
                    )
                })),
                Err(e) => notes.push(format!(
                    "could not move the old guest-image cache {}: {e}; downloading instead",
                    old.display()
                )),
            }
        }
        let _as = AsOwner::enter(owner)?;
        // With FUUIN_ASSET_DIR the files are the user's own: a mismatch stops
        // the run instead of fetching again.
        let refetch = !dev.asset_dir_set;
        let kernel = ensure_one(
            &manifest.kernel,
            manifest.kernel.name,
            false,
            refetch,
            cache_dir,
            dl,
            &mut notes,
        )?;
        let rootfs_spec = ArtifactSpec {
            name: manifest.rootfs.name,
            sha256: dev_hash.unwrap_or(manifest.rootfs.sha256),
            size: if dev_hash.is_some() {
                0
            } else {
                manifest.rootfs.size
            },
        };
        // A development image is cached under its own name, so it never replaces
        // or is mistaken for the release image, and a rebuilt image gets a new one.
        let rootfs_cache_name = match dev_hash {
            Some(h) => format!("{}.dev-{}", rootfs_spec.name, &h[..12]),
            None => rootfs_spec.name.to_string(),
        };
        let rootfs = ensure_one(
            &rootfs_spec,
            &rootfs_cache_name,
            dev_hash.is_some(),
            refetch,
            cache_dir,
            dl,
            &mut notes,
        )?;
        if dev_hash.is_some() {
            prune_dev_siblings(cache_dir, rootfs_spec.name, &rootfs_cache_name);
            notes.push(DEV_IMAGE_NOTE.to_string());
        }
        let persona = match persona_spec {
            Some(spec) => Some(ensure_one(
                spec, spec.name, false, refetch, cache_dir, dl, &mut notes,
            )?),
            None => None,
        };
        Ok(Assets {
            kernel,
            rootfs,
            persona,
            kernel_sha256: manifest.kernel.sha256,
            rootfs_sha256: rootfs_spec.sha256,
            persona_sha256: persona_spec.map(|s| s.sha256),
            owner,
            notes,
            dev_rootfs: dev_hash.is_some(),
        })
    };
    run().map_err(|e| {
        if dev_hash.is_some() {
            io::Error::new(
                e.kind(),
                format!(
                    "{e} (a development guest image was in use: FUUIN_DEV_ROOTFS_SHA256 with FUUIN_ASSET_DIR)"
                ),
            )
        } else {
            e
        }
    })
}

/// Removes the regular files `<name>.dev-*` in `cache_dir` other than `keep`
/// (older development images). Never touches `name` itself. Best effort.
fn prune_dev_siblings(cache_dir: &Path, name: &str, keep: &str) {
    let prefix = format!("{name}.dev-");
    let Ok(entries) = fs::read_dir(cache_dir) else {
        return;
    };
    for e in entries.flatten() {
        let file = e.file_name();
        let Some(f) = file.to_str() else { continue };
        if f.starts_with(&prefix)
            && f != keep
            && !f.starts_with(&format!("{keep}."))
            && fs::symlink_metadata(e.path()).is_ok_and(|m| m.file_type().is_file())
        {
            let _ = fs::remove_file(e.path());
        }
    }
}

fn artifacts(manifest: &Manifest) -> impl Iterator<Item = &ArtifactSpec> {
    [&manifest.kernel, &manifest.rootfs]
        .into_iter()
        .chain(manifest.persona.as_ref())
}

fn valid_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('/') && !name.contains("..")
}

/// Moves each manifest artifact in `old` that is a regular file (opened
/// without following symlinks, by the runner) whose SHA-256 matches into
/// `new`: the new file is created as `owner` (`<name>.part`, `create_new`,
/// then renamed), the bytes are copied and hashed again on the way, and only
/// then is the old file removed. Returns the names moved. Artifacts that are
/// missing, not regular files, do not match, or already exist in `new` are
/// left where they are.
pub fn migrate_cache(
    old: &Path,
    new: &Path,
    manifest: &Manifest,
    owner: Option<(u32, u32)>,
) -> io::Result<Vec<String>> {
    let mut moved = Vec::new();
    for spec in artifacts(manifest) {
        if !valid_name(spec.name) {
            continue;
        }
        let src = old.join(spec.name);
        let mut from = match open_regular(&src) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            // A symlink or non-file in the old cache is left alone.
            Err(_) if fs::symlink_metadata(&src).is_ok() => continue,
            Err(e) => return Err(e),
        };
        if sha256_reader(&mut from)? != spec.sha256 {
            continue;
        }
        from.rewind()?;
        {
            let _as = AsOwner::enter(owner)?;
            let dst = new.join(spec.name);
            if fs::symlink_metadata(&dst).is_ok() {
                continue;
            }
            let part = new.join(format!("{}.part", spec.name));
            let mut to = fresh_part(&part)?;
            let copied = copy_hashing(&mut from, &mut to).and_then(|actual| {
                if actual == spec.sha256 {
                    fs::rename(&part, &dst)
                } else {
                    Err(mismatch(&dst, spec.sha256, &actual))
                }
            });
            if let Err(e) = copied {
                let _ = fs::remove_file(&part);
                return Err(e);
            }
        }
        fs::remove_file(&src)?;
        moved.push(spec.name.to_string());
    }
    Ok(moved)
}

/// Copies `from` into `to`, returning the hex SHA-256 of what was copied.
fn copy_hashing(from: &mut File, to: &mut File) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        hasher.update(&buf[..n]);
        to.write_all(&buf[..n])?;
    }
    to.sync_all()?;
    Ok(format!("{:x}", hasher.finalize()))
}

fn mismatch(path: &Path, expected: &str, actual: &str) -> io::Error {
    io::Error::other(format!(
        "checksum mismatch for downloaded {}: expected sha256 {expected}, got {actual}",
        path.display()
    ))
}

/// Ok when `path` hashes to `sha256`; otherwise the checksum-mismatch error.
/// Used on the copies inside the session, after they leave the cache.
pub fn verify_file(path: &Path, sha256: &str) -> io::Result<()> {
    let actual = sha256_file(path)?;
    if actual == sha256 {
        Ok(())
    } else {
        Err(mismatch(path, sha256, &actual))
    }
}

/// One artifact into the cache. Runs under the caller's [`AsOwner`] guard.
///
/// A cached file whose SHA-256 does not match is always removed. With
/// `refetch` (artifacts come from the release, not `FUUIN_ASSET_DIR`) the
/// pinned copy is then downloaded in the same run and a note says so;
/// without it the run stops with an error.
fn ensure_one(
    spec: &ArtifactSpec,
    cache_name: &str,
    dev: bool,
    refetch: bool,
    cache_dir: &Path,
    dl: &dyn Downloader,
    notes: &mut Vec<String>,
) -> io::Result<PathBuf> {
    if !valid_name(spec.name) || !valid_name(cache_name) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid artifact name {:?}", spec.name),
        ));
    }
    let final_path = cache_dir.join(cache_name);
    match fs::symlink_metadata(&final_path) {
        Ok(_) => {
            let actual = sha256_reader(open_regular(&final_path)?)?;
            if actual == spec.sha256 {
                return Ok(final_path);
            }
            fs::remove_file(&final_path)?;
            if !refetch {
                let again = if dev {
                    "run again to copy the development image from FUUIN_ASSET_DIR"
                } else {
                    "run again to copy a fresh one from FUUIN_ASSET_DIR"
                };
                return Err(io::Error::other(format!(
                    "cached file {} was removed: expected sha256 {}, got {}; {again}",
                    final_path.display(),
                    spec.sha256,
                    actual
                )));
            }
            notes.push(format!(
                "cached {} did not match this release (an older or corrupt copy); \
                 removed it and downloaded the pinned one",
                final_path.display()
            ));
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let part = cache_dir.join(format!("{cache_name}.part"));
    drop(fresh_part(&part)?);
    if let Err(e) = dl.fetch(spec.name, &part) {
        let _ = fs::remove_file(&part);
        return Err(e);
    }
    // The size is checked before the hash: a truncated or oversized download
    // is named as such instead of as a checksum mismatch.
    if spec.size != 0 {
        let got = match fs::symlink_metadata(&part) {
            Ok(m) => m.len(),
            Err(e) => {
                let _ = fs::remove_file(&part);
                return Err(e);
            }
        };
        if got != spec.size {
            let _ = fs::remove_file(&part);
            return Err(io::Error::other(format!(
                "{}: {got} bytes, expected {} (the download or copy is incomplete)",
                spec.name, spec.size
            )));
        }
    }
    let actual = match open_regular(&part).and_then(sha256_reader) {
        Ok(h) => h,
        Err(e) => {
            let _ = fs::remove_file(&part);
            return Err(e);
        }
    };
    if actual != spec.sha256 {
        let _ = fs::remove_file(&part);
        return Err(mismatch(&final_path, spec.sha256, &actual));
    }
    if let Err(e) = fs::rename(&part, &final_path) {
        let _ = fs::remove_file(&part);
        return Err(e);
    }
    Ok(final_path)
}

/// The cache the Lima VM's root runner (and a root runner without a known
/// home) has always used; on Linux it is migrated into the user's cache.
pub const SYSTEM_CACHE_DIR: &str = "/var/cache/fuuin";

/// Default cache directory when the front passes none (the Lima VM on
/// macOS, tests). Root only gets a Fuuin home from an absolute
/// `FUUIN_HOME`, which `sudo` does not preserve, so the VM keeps
/// [`SYSTEM_CACHE_DIR`]; other users get `<FUUIN_HOME or ~/.config/fuuin>/cache`.
pub fn default_cache_dir() -> PathBuf {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let is_root = unsafe { libc::geteuid() } == 0;
    let xdg = std::env::var("XDG_CACHE_HOME").ok();
    let home = std::env::var("HOME").ok();
    let fuuin_env = std::env::var("FUUIN_HOME").ok();
    let fuuin_home = if is_root {
        crate::home::home_dir_from(fuuin_env.as_deref(), None)
    } else {
        crate::home::home_dir_from(fuuin_env.as_deref(), home.as_deref())
    };
    cache_dir_for(
        is_root,
        xdg.as_deref(),
        home.as_deref(),
        fuuin_home.as_deref(),
    )
}

/// Cache rules: `$XDG_CACHE_HOME/fuuin` when set (absolute, for root);
/// otherwise `<fuuin_home>/cache` when the Fuuin home is known; otherwise
/// [`SYSTEM_CACHE_DIR`] for root and `~/.cache/fuuin` for others.
pub fn cache_dir_for(
    is_root: bool,
    xdg: Option<&str>,
    home: Option<&str>,
    fuuin_home: Option<&Path>,
) -> PathBuf {
    let xdg = xdg.filter(|v| !v.is_empty());
    let xdg = if is_root {
        xdg.filter(|v| Path::new(v).is_absolute())
    } else {
        xdg
    };
    if let Some(x) = xdg {
        return PathBuf::from(x).join("fuuin");
    }
    if let Some(f) = fuuin_home {
        return f.join("cache");
    }
    if is_root {
        return PathBuf::from(SYSTEM_CACHE_DIR);
    }
    PathBuf::from(home.unwrap_or_default())
        .join(".cache")
        .join("fuuin")
}

/// GitHub repository whose public release hosts the guest artifacts.
pub const GUEST_RELEASE_REPO: &str = "Balen-Dev/fuuin";

/// Upper bound on one artifact download (the rootfs is 256 MiB). The checksum
/// is the real gate; this only stops a runaway download filling the disk.
const MAX_ARTIFACT_BYTES: &str = "1073741824";

/// Public HTTPS URL of a guest artifact in the release `tag`.
pub fn guest_artifact_url(tag: &str, name: &str) -> String {
    format!("https://github.com/{GUEST_RELEASE_REPO}/releases/download/{tag}/{name}")
}

/// curl arguments that fetch `url` into `dest` over HTTPS only (redirects
/// included), failing on any HTTP error instead of saving an error page.
fn curl_args(url: &str, dest: &Path) -> Vec<OsString> {
    let mut args: Vec<OsString> = [
        "--fail",
        "--location",
        "--silent",
        "--show-error",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--tlsv1.2",
        "--retry",
        "3",
        "--connect-timeout",
        "20",
        "--max-filesize",
        MAX_ARTIFACT_BYTES,
        "--output",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    args.push(dest.as_os_str().to_owned());
    args.push(OsString::from(url));
    args
}

/// How the release downloader runs curl: its arguments, and the identity it
/// runs as (the cache owner, so `--output` only reaches what they could).
#[derive(Debug, PartialEq, Eq)]
pub struct CurlInvocation {
    pub args: Vec<OsString>,
    pub ids: Option<(u32, u32)>,
}

impl CurlInvocation {
    fn command(&self) -> Command {
        let mut c = Command::new("curl");
        c.args(&self.args);
        if let Some((uid, gid)) = self.ids {
            // std also drops root's supplementary groups when it sets uid.
            c.uid(uid).gid(gid);
        }
        c
    }
}

fn curl_invocation(url: &str, dest: &Path, owner: Option<(u32, u32)>) -> CurlInvocation {
    CurlInvocation {
        args: curl_args(url, dest),
        ids: owner,
    }
}

/// Downloads from the public GitHub release over HTTPS with `curl`, run as
/// `owner` when set. No login is needed; every file is still checked
/// against the embedded SHA-256. curl writes into the `.part` path that
/// [`ensure_assets_with`] created first (`create_new`, `O_NOFOLLOW`).
pub struct ReleaseDownloader {
    pub owner: Option<(u32, u32)>,
    /// Release tag the artifacts are fetched from (the host architecture's).
    pub tag: &'static str,
}

impl Downloader for ReleaseDownloader {
    fn fetch(&self, name: &str, dest: &Path) -> io::Result<()> {
        let url = guest_artifact_url(self.tag, name);
        let out = curl_invocation(&url, dest, self.owner)
            .command()
            .output()
            .map_err(|e| match e.kind() {
                io::ErrorKind::NotFound => io::Error::new(
                    io::ErrorKind::NotFound,
                    "curl not found; install curl to download the guest artifacts",
                ),
                _ => e,
            })?;
        if !out.status.success() {
            return Err(io::Error::other(format!(
                "download of {name} from {url} failed: {} (the {} release must exist and the repository must be public; or set FUUIN_ASSET_DIR to a directory holding the artifacts)",
                String::from_utf8_lossy(&out.stderr).trim(),
                self.tag
            )));
        }
        Ok(())
    }
}

/// Development downloader: copies artifacts from a local directory. It runs
/// under the caller's [`AsOwner`] guard, so it reads and writes as the owner.
pub struct LocalDirDownloader(pub PathBuf);

impl Downloader for LocalDirDownloader {
    fn fetch(&self, name: &str, dest: &Path) -> io::Result<()> {
        fs::copy(self.0.join(name), dest).map(|_| ())
    }
}

/// `FUUIN_ASSET_DIR` selects the local downloader; otherwise the release
/// one, running curl as `owner` when set.
pub fn downloader_from_env(owner: Option<(u32, u32)>) -> Box<dyn Downloader> {
    match std::env::var_os("FUUIN_ASSET_DIR") {
        Some(dir) => Box::new(LocalDirDownloader(PathBuf::from(dir))),
        None => Box::new(ReleaseDownloader {
            owner,
            tag: release_tag_for_host(),
        }),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn cache_dir_rules() {
        use super::cache_dir_for;
        use std::path::{Path, PathBuf};
        let fh = Some(Path::new("/home/u/.config/fuuin"));
        // (is_root, xdg, home, fuuin_home) -> expected
        type Row<'a> = (
            bool,
            Option<&'a str>,
            Option<&'a str>,
            Option<&'a Path>,
            &'a str,
        );
        let table: &[Row] = &[
            // XDG_CACHE_HOME still wins when set.
            (true, Some("/srv/c"), Some("/root"), fh, "/srv/c/fuuin"),
            (false, Some("/x"), Some("/home/u"), fh, "/x/fuuin"),
            // Otherwise <fuuin_home>/cache for everyone when known.
            (true, None, Some("/root"), fh, "/home/u/.config/fuuin/cache"),
            (
                false,
                None,
                Some("/home/u"),
                fh,
                "/home/u/.config/fuuin/cache",
            ),
            (true, Some("rel"), None, fh, "/home/u/.config/fuuin/cache"),
            // Root without a known home keeps the system cache.
            (true, None, Some("/root"), None, "/var/cache/fuuin"),
            (true, Some("rel"), None, None, "/var/cache/fuuin"),
            (true, Some(""), None, None, "/var/cache/fuuin"),
            // A user without a known Fuuin home keeps the user cache.
            (false, None, Some("/home/u"), None, "/home/u/.cache/fuuin"),
        ];
        for (root, xdg, home, fuuin, want) in table {
            assert_eq!(
                cache_dir_for(*root, *xdg, *home, *fuuin),
                PathBuf::from(want),
                "root={root} xdg={xdg:?} home={home:?} fuuin_home={fuuin:?}"
            );
        }
    }

    #[test]
    fn migrate_moves_only_verified() {
        let old = tmp();
        let new = tmp();
        fs::write(old.join("k"), b"kernel").unwrap();
        fs::write(old.join("r"), b"corrupt").unwrap();
        let moved = migrate_cache(&old, &new, &manifest(), None).unwrap();
        assert_eq!(moved, vec!["k".to_string()]);
        assert_eq!(fs::read(new.join("k")).unwrap(), b"kernel");
        assert!(!old.join("k").exists());
        assert!(old.join("r").exists(), "corrupt artifact is left behind");
        assert!(!new.join("r").exists());
    }

    #[test]
    fn ensure_assets_migrates_from_the_old_cache_first() {
        let old = tmp();
        let new = tmp().join("cache");
        fs::write(old.join("k"), b"kernel").unwrap();
        fs::write(old.join("r"), b"rootfs").unwrap();
        let f = fake(false);
        let a = ensure_assets_with(
            &manifest(),
            false,
            &new,
            Some(&old),
            None,
            &f,
            DevRootfs::default(),
        )
        .unwrap();
        assert_eq!(f.calls.get(), 0);
        assert_eq!(a.kernel, new.join("k"));
        assert!(!old.join("k").exists() && !old.join("r").exists());
    }

    fn me() -> Option<(u32, u32)> {
        // SAFETY: geteuid/getegid cannot fail and touch no memory.
        Some(unsafe { (libc::geteuid(), libc::getegid()) })
    }

    #[test]
    fn guard_is_a_no_op_for_none_and_the_current_identity() {
        drop(AsOwner::enter(None).unwrap());
        drop(AsOwner::enter(me()).unwrap());
    }

    #[test]
    fn planted_part_symlink_is_refused() {
        let d = tmp();
        let victim = tmp().join("victim");
        fs::write(&victim, b"keep").unwrap();
        std::os::unix::fs::symlink(&victim, d.join("k.part")).unwrap();
        let f = fake(false);
        let err = ensure_assets_with(&manifest(), false, &d, None, me(), &f, DevRootfs::default())
            .unwrap_err();
        assert!(err.to_string().contains("k.part"), "{err}");
        assert_eq!(f.calls.get(), 0);
        assert_eq!(fs::read(&victim).unwrap(), b"keep");
        assert!(
            fs::symlink_metadata(d.join("k.part"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    #[test]
    fn symlinked_final_file_is_refused() {
        let d = tmp();
        let target = tmp().join("kernel");
        // Even with the right bytes, a symlink in the cache is not followed.
        fs::write(&target, b"kernel").unwrap();
        std::os::unix::fs::symlink(&target, d.join("k")).unwrap();
        let f = fake(false);
        let err = ensure_assets_with(&manifest(), false, &d, None, me(), &f, DevRootfs::default())
            .unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        assert_eq!(f.calls.get(), 0);
        assert_eq!(fs::read(&target).unwrap(), b"kernel");
    }

    #[test]
    fn open_cached_refuses_links_dirs_and_fifos() {
        let d = tmp();
        fs::write(d.join("file"), b"x").unwrap();
        std::os::unix::fs::symlink(d.join("file"), d.join("link")).unwrap();
        fs::create_dir(d.join("dir")).unwrap();
        let fifo = std::ffi::CString::new(d.join("fifo").as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) }, 0);
        assert!(open_cached(&d.join("file"), me()).is_ok());
        for bad in ["link", "dir", "fifo"] {
            assert!(open_cached(&d.join(bad), me()).is_err(), "{bad}");
        }
    }

    #[test]
    fn copy_out_copies_a_regular_file_into_a_new_path() {
        let d = tmp();
        fs::write(d.join("src"), b"kernel").unwrap();
        copy_out(&d.join("src"), &d.join("dst"), me()).unwrap();
        verify_file(&d.join("dst"), hex(b"kernel")).unwrap();
        // The destination is never overwritten or followed.
        assert!(copy_out(&d.join("src"), &d.join("dst"), me()).is_err());
    }

    #[test]
    fn download_runs_curl_as_the_owner() {
        let dest = Path::new("/c/k.part");
        let inv = curl_invocation("https://example.invalid/k", dest, Some((1000, 1001)));
        assert_eq!(inv.ids, Some((1000, 1001)));
        assert_eq!(inv.args, curl_args("https://example.invalid/k", dest));
        assert_eq!(curl_invocation("https://e/k", dest, None).ids, None);
    }

    #[test]
    fn migration_failure_is_a_note_and_download_proceeds() {
        use std::os::unix::fs::PermissionsExt;
        let old = tmp();
        let new = tmp();
        fs::write(old.join("k"), b"kernel").unwrap();
        // A read-only old cache: the copy works, removing the old file fails.
        fs::set_permissions(&old, fs::Permissions::from_mode(0o555)).unwrap();
        let f = fake(false);
        let r = ensure_assets_with(
            &manifest(),
            false,
            &new,
            Some(&old),
            None,
            &f,
            DevRootfs::default(),
        );
        fs::set_permissions(&old, fs::Permissions::from_mode(0o755)).unwrap();
        let a = r.unwrap();
        assert_eq!(a.notes.len(), 1, "{:?}", a.notes);
        assert!(a.notes[0].contains("could not move"), "{:?}", a.notes);
        assert_eq!(f.calls.get(), 1, "the rest is downloaded as usual");
        assert!(old.join("k").exists(), "old copy kept when the move failed");
        verify_file(&a.kernel, hex(b"kernel")).unwrap();
    }

    #[test]
    fn migration_reports_moved_names_as_notes() {
        let old = tmp();
        let new = tmp();
        fs::write(old.join("k"), b"kernel").unwrap();
        let f = fake(false);
        let a = ensure_assets_with(
            &manifest(),
            false,
            &new,
            Some(&old),
            None,
            &f,
            DevRootfs::default(),
        )
        .unwrap();
        assert_eq!(f.calls.get(), 1, "only the rootfs is downloaded");
        assert_eq!(a.notes.len(), 1);
        assert!(a.notes[0].contains('k'), "{:?}", a.notes);
    }

    #[test]
    fn verify_file_detects_swap() {
        let d = tmp();
        let p = d.join("copy");
        fs::write(&p, b"kernel").unwrap();
        verify_file(&p, hex(b"kernel")).unwrap();
        fs::write(&p, b"kernex").unwrap();
        let msg = verify_file(&p, hex(b"kernel")).unwrap_err().to_string();
        assert!(msg.contains("checksum mismatch"), "{msg}");
        assert!(msg.contains(&p.display().to_string()), "{msg}");
        assert!(
            msg.contains(hex(b"kernel")) && msg.contains(hex(b"kernex")),
            "{msg}"
        );
    }

    use super::*;
    use crate::hash::sha256_file;
    use sha2::{Digest, Sha256};
    use std::cell::Cell;
    use std::sync::atomic::{AtomicU32, Ordering};

    static COUNTER: AtomicU32 = AtomicU32::new(0);

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "fuuin-assets-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn hex(b: &[u8]) -> &'static str {
        Box::leak(format!("{:x}", Sha256::digest(b)).into_boxed_str())
    }

    fn manifest() -> Manifest {
        Manifest {
            tag: "test",
            kernel: ArtifactSpec {
                name: "k",
                sha256: hex(b"kernel"),
                size: 0,
            },
            rootfs: ArtifactSpec {
                name: "r",
                sha256: hex(b"rootfs"),
                size: 0,
            },
            persona: None,
        }
    }

    struct Fake {
        calls: Cell<u32>,
        bad: bool,
    }

    impl Downloader for Fake {
        fn fetch(&self, name: &str, dest: &Path) -> io::Result<()> {
            self.calls.set(self.calls.get() + 1);
            let bytes: &[u8] = if self.bad {
                b"tampered"
            } else if name == "k" {
                b"kernel"
            } else {
                b"rootfs"
            };
            fs::write(dest, bytes)
        }
    }

    fn fake(bad: bool) -> Fake {
        Fake {
            calls: Cell::new(0),
            bad,
        }
    }

    #[test]
    fn cached_file_with_right_checksum_is_accepted() {
        let d = tmp();
        fs::write(d.join("k"), b"kernel").unwrap();
        fs::write(d.join("r"), b"rootfs").unwrap();
        let f = fake(false);
        let a = ensure_assets_with(&manifest(), false, &d, None, None, &f, DevRootfs::default())
            .unwrap();
        assert_eq!(a.kernel, d.join("k"));
        assert!(a.persona.is_none());
        assert_eq!(f.calls.get(), 0);
    }

    #[test]
    fn cached_file_with_wrong_checksum_is_replaced_by_a_download() {
        // An older release's file under the same name (the guest-v1 rootfs
        // after an upgrade) is removed and the pinned one fetched in one run.
        let d = tmp();
        fs::write(d.join("k"), b"kernel").unwrap();
        fs::write(d.join("r"), b"old rootfs").unwrap();
        let f = fake(false);
        let a = ensure_assets_with(&manifest(), false, &d, None, None, &f, DevRootfs::default())
            .unwrap();
        assert_eq!(f.calls.get(), 1);
        assert_eq!(a.rootfs, d.join("r"));
        assert_eq!(sha256_file(&a.rootfs).unwrap(), hex(b"rootfs"));
        assert!(!d.join("r.part").exists());
        let path = d.join("r").display().to_string();
        assert!(
            a.notes
                .iter()
                .any(|n| n.contains(&path) && n.contains("downloaded")),
            "{:?}",
            a.notes
        );
    }

    #[test]
    fn cached_mismatch_then_bad_download_leaves_nothing() {
        let d = tmp();
        fs::write(d.join("k"), b"corrupt").unwrap();
        let f = fake(true);
        let err = ensure_assets_with(&manifest(), false, &d, None, None, &f, DevRootfs::default())
            .unwrap_err();
        assert!(err.to_string().contains("checksum mismatch"), "{err}");
        assert!(!d.join("k").exists());
        assert!(!d.join("k.part").exists());
        assert_eq!(f.calls.get(), 1);
    }

    #[test]
    fn cached_mismatch_with_asset_dir_is_removed_and_rejected_without_fetching() {
        let d = tmp();
        fs::write(d.join("k"), b"corrupt").unwrap();
        let f = fake(false);
        let err = ensure_assets_with(&manifest(), false, &d, None, None, &f, dev(true, None))
            .unwrap_err();
        let msg = err.to_string();
        let path = d.join("k");
        assert!(msg.contains(&path.display().to_string()), "{msg}");
        assert!(msg.contains(hex(b"kernel")), "{msg}");
        assert!(msg.contains(hex(b"corrupt")), "{msg}");
        assert!(msg.contains("cached") && msg.contains("removed"), "{msg}");
        assert!(msg.contains("FUUIN_ASSET_DIR"), "{msg}");
        assert!(!d.join("k").exists());
        assert_eq!(f.calls.get(), 0);
    }

    #[test]
    fn missing_file_is_downloaded_verified_and_no_part_left() {
        let d = tmp();
        let f = fake(false);
        let a = ensure_assets_with(&manifest(), false, &d, None, None, &f, DevRootfs::default())
            .unwrap();
        assert_eq!(f.calls.get(), 2);
        assert_eq!(sha256_file(&a.kernel).unwrap(), hex(b"kernel"));
        assert!(!d.join("k.part").exists());
        assert!(!d.join("r.part").exists());
    }

    #[test]
    fn download_with_wrong_bytes_is_rejected_cleanly() {
        let d = tmp();
        let f = fake(true);
        let err = ensure_assets_with(&manifest(), false, &d, None, None, &f, DevRootfs::default())
            .unwrap_err();
        assert!(err.to_string().contains("checksum mismatch"));
        assert!(!d.join("k.part").exists());
        assert!(!d.join("k").exists());
        assert_eq!(f.calls.get(), 1);
    }

    fn dev(asset_dir_set: bool, sha256: Option<&str>) -> DevRootfs<'_> {
        DevRootfs {
            asset_dir_set,
            sha256: sha256.map(std::ffi::OsStr::new),
        }
    }

    #[test]
    fn dev_hash_overrides_rootfs_only_with_asset_dir() {
        let custom = hex(b"dev rootfs");
        struct F;
        impl Downloader for F {
            fn fetch(&self, name: &str, dest: &Path) -> io::Result<()> {
                fs::write(
                    dest,
                    if name == "k" {
                        &b"kernel"[..]
                    } else {
                        b"dev rootfs"
                    },
                )
            }
        }
        // Both set: the rootfs is verified against the dev hash; the kernel
        // keeps the manifest's.
        let d = tmp();
        let a = ensure_assets_with(
            &manifest(),
            false,
            &d,
            None,
            None,
            &F,
            dev(true, Some(custom)),
        )
        .unwrap();
        assert!(a.dev_rootfs);
        assert_eq!(a.rootfs_sha256, custom);
        assert_eq!(a.kernel_sha256, hex(b"kernel"));
        assert!(a.notes.iter().any(|n| n == "development guest image"));
        // Only the hash: ignored, with a note; the manifest hash applies.
        let d = tmp();
        let err = ensure_assets_with(
            &manifest(),
            false,
            &d,
            None,
            None,
            &F,
            dev(false, Some(custom)),
        )
        .unwrap_err();
        assert!(err.to_string().contains("checksum mismatch"), "{err}");
        let d = tmp();
        let f = fake(false);
        let a = ensure_assets_with(
            &manifest(),
            false,
            &d,
            None,
            None,
            &f,
            dev(false, Some(custom)),
        )
        .unwrap();
        assert!(!a.dev_rootfs);
        assert_eq!(a.rootfs_sha256, hex(b"rootfs"));
        assert!(
            a.notes
                .iter()
                .any(|n| n.contains("FUUIN_DEV_ROOTFS_SHA256") && n.contains("ignored")),
            "{:?}",
            a.notes
        );
        assert!(!a.notes.iter().any(|n| n == "development guest image"));
        // Asset dir only: nothing changes.
        let d = tmp();
        let a =
            ensure_assets_with(&manifest(), false, &d, None, None, &f, dev(true, None)).unwrap();
        assert!(!a.dev_rootfs && a.notes.is_empty());
    }

    struct DevF;
    impl Downloader for DevF {
        fn fetch(&self, name: &str, dest: &Path) -> io::Result<()> {
            fs::write(
                dest,
                if name == "k" {
                    &b"kernel"[..]
                } else {
                    b"dev rootfs"
                },
            )
        }
    }

    #[test]
    fn official_cached_file_survives_a_dev_run_and_release_run_reuses_it() {
        let d = tmp();
        fs::write(d.join("k"), b"kernel").unwrap();
        fs::write(d.join("r"), b"rootfs").unwrap();
        let custom = hex(b"dev rootfs");
        let a = ensure_assets_with(
            &manifest(),
            false,
            &d,
            None,
            None,
            &DevF,
            dev(true, Some(custom)),
        )
        .unwrap();
        assert_eq!(a.rootfs, d.join(format!("r.dev-{}", &custom[..12])));
        assert_eq!(fs::read(d.join("r")).unwrap(), b"rootfs");
        assert_eq!(fs::read(&a.rootfs).unwrap(), b"dev rootfs");
        // Back to release: the official file is used as is, no fetch.
        let f = fake(false);
        let b =
            ensure_assets_with(&manifest(), false, &d, None, None, &f, dev(false, None)).unwrap();
        assert_eq!(b.rootfs, d.join("r"));
        assert_eq!(f.calls.get(), 0);
        assert!(!b.dev_rootfs);
        assert_eq!(fs::read(d.join("r")).unwrap(), b"rootfs");
    }

    #[test]
    fn a_second_dev_hash_gets_a_new_file_and_prunes_the_old_one() {
        let d = tmp();
        fs::write(d.join("r"), b"rootfs").unwrap();
        let h1 = hex(b"dev rootfs");
        let h2 = hex(b"dev rootfs 2");
        struct F2;
        impl Downloader for F2 {
            fn fetch(&self, name: &str, dest: &Path) -> io::Result<()> {
                fs::write(
                    dest,
                    if name == "k" {
                        &b"kernel"[..]
                    } else {
                        b"dev rootfs 2"
                    },
                )
            }
        }
        let a = ensure_assets_with(
            &manifest(),
            false,
            &d,
            None,
            None,
            &DevF,
            dev(true, Some(h1)),
        )
        .unwrap();
        assert!(a.rootfs.exists());
        let b = ensure_assets_with(&manifest(), false, &d, None, None, &F2, dev(true, Some(h2)))
            .unwrap();
        assert_ne!(a.rootfs, b.rootfs);
        assert!(b.rootfs.exists());
        assert!(!a.rootfs.exists(), "old dev image is pruned");
        assert_eq!(
            fs::read(d.join("r")).unwrap(),
            b"rootfs",
            "official untouched"
        );
    }

    #[test]
    fn dev_hash_equal_to_manifest_hash_still_uses_the_dev_name() {
        let d = tmp();
        let same = hex(b"rootfs");
        let f = fake(false);
        let a = ensure_assets_with(
            &manifest(),
            false,
            &d,
            None,
            None,
            &f,
            dev(true, Some(same)),
        )
        .unwrap();
        assert!(a.dev_rootfs);
        assert_eq!(a.rootfs, d.join(format!("r.dev-{}", &same[..12])));
        assert!(a.rootfs.exists());
        assert!(!d.join("r").exists());
    }

    #[test]
    fn corrupt_dev_cache_file_gives_a_dev_aware_error() {
        let d = tmp();
        let custom = hex(b"dev rootfs");
        fs::write(d.join(format!("r.dev-{}", &custom[..12])), b"corrupt").unwrap();
        let err = ensure_assets_with(
            &manifest(),
            false,
            &d,
            None,
            None,
            &DevF,
            dev(true, Some(custom)),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("development"), "{err}");
        assert!(!err.contains("download a fresh copy"), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn non_utf8_dev_hash_is_an_error_with_asset_dir_and_a_note_without() {
        use std::os::unix::ffi::OsStrExt;
        let bad = std::ffi::OsStr::from_bytes(b"\xff\xfe");
        let d = tmp();
        let with = DevRootfs {
            asset_dir_set: true,
            sha256: Some(bad),
        };
        let err =
            ensure_assets_with(&manifest(), false, &d, None, None, &fake(false), with).unwrap_err();
        assert!(err.to_string().contains("FUUIN_DEV_ROOTFS_SHA256"), "{err}");
        let d = tmp();
        let without = DevRootfs {
            asset_dir_set: false,
            sha256: Some(bad),
        };
        let a =
            ensure_assets_with(&manifest(), false, &d, None, None, &fake(false), without).unwrap();
        assert!(a.notes.iter().any(|n| n.contains("ignored")));
    }

    #[test]
    fn dev_mode_failures_say_a_development_image_was_in_use() {
        let d = tmp();
        let f = fake(true);
        let err = ensure_assets_with(
            &manifest(),
            false,
            &d,
            None,
            None,
            &f,
            dev(true, Some(hex(b"x"))),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("development guest image"), "{err}");
    }

    #[test]
    fn dev_hash_must_be_hex() {
        let f = fake(false);
        let long = "a".repeat(65);
        let upper = "A".repeat(64);
        for bad in ["", "abc", "zz", long.as_str(), upper.as_str(), "../x"] {
            let d = tmp();
            let err =
                ensure_assets_with(&manifest(), false, &d, None, None, &f, dev(true, Some(bad)))
                    .unwrap_err();
            assert!(
                err.to_string().contains("FUUIN_DEV_ROOTFS_SHA256"),
                "{bad:?}: {err}"
            );
            assert_eq!(f.calls.get(), 0);
        }
    }

    #[test]
    fn persona_required_but_unavailable_is_error() {
        let d = tmp();
        let f = fake(false);
        let mut m = manifest();
        m.persona = None;
        let err =
            ensure_assets_with(&m, true, &d, None, None, &f, DevRootfs::default()).unwrap_err();
        assert!(err.to_string().contains("persona"));
        assert_eq!(f.calls.get(), 0);
    }

    #[test]
    fn aarch64_manifest_has_a_persona_entry() {
        let m = manifest_for("aarch64").unwrap();
        let p = m.persona.as_ref().expect("persona pinned");
        assert_eq!(p.name, "persona-aarch64.tar");
        assert_eq!(p.sha256.len(), 64);
        assert!(p.sha256.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn persona_is_fetched_only_when_requested() {
        let d = tmp();
        let mut m = manifest();
        m.persona = Some(ArtifactSpec {
            name: "p",
            sha256: hex(b"persona"),
            size: 0,
        });
        struct F(Cell<Vec<String>>);
        impl Downloader for F {
            fn fetch(&self, name: &str, dest: &Path) -> io::Result<()> {
                let mut v = self.0.take();
                v.push(name.to_string());
                self.0.set(v);
                fs::write(
                    dest,
                    if name == "p" {
                        &b"persona"[..]
                    } else if name == "k" {
                        b"kernel"
                    } else {
                        b"rootfs"
                    },
                )
            }
        }
        let f = F(Cell::new(vec![]));
        let a = ensure_assets_with(&m, false, &d, None, None, &f, DevRootfs::default()).unwrap();
        assert!(a.persona.is_none());
        assert!(!f.0.take().contains(&"p".to_string()));
        let a = ensure_assets_with(&m, true, &d, None, None, &f, DevRootfs::default()).unwrap();
        assert_eq!(a.persona, Some(d.join("p")));
        assert_eq!(f.0.take(), vec!["p".to_string()]);
    }

    #[test]
    fn traversal_artifact_name_is_rejected() {
        let d = tmp();
        let mut m = manifest();
        m.kernel.name = "../k";
        let err = ensure_assets_with(
            &m,
            false,
            &d,
            None,
            None,
            &fake(false),
            DevRootfs::default(),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn unpublished_arch_is_error() {
        let d = tmp();
        let f = fake(false);
        let err = ensure_assets("riscv64", false, &d, None, None, &f).unwrap_err();
        assert!(err.to_string().contains("riscv64"));
    }

    #[test]
    fn both_architectures_have_a_manifest_with_their_own_tag() {
        let a = manifest_for("aarch64").unwrap();
        let x = manifest_for("x86_64").unwrap();
        assert_eq!(a.tag, "guest-v2");
        assert_eq!(x.tag, "guest-x86_64-v2");
        assert_eq!(x.kernel.name, "vmlinux-x86_64");
        assert_eq!(x.rootfs.name, "rootfs-x86_64.ext4");
        assert_eq!(x.persona.as_ref().unwrap().name, "persona-x86_64.tar");
        assert_eq!(
            a.kernel.sha256,
            "e3544b10603acbf3db492cb52e000d22ba202cb4b63b9add027565683e11c591"
        );
        assert_eq!(a.kernel.size, 17111552);
        assert_eq!(a.rootfs.size, 268435456);
        assert_eq!(a.persona.as_ref().unwrap().size, 552960);
        assert_eq!(
            x.kernel.sha256,
            "e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2"
        );
        assert_eq!(x.kernel.size, 44279576);
        assert!(manifest_for("riscv64").is_none());
        for m in [a, x] {
            for s in [&m.kernel, &m.rootfs, m.persona.as_ref().unwrap()] {
                assert_eq!(s.sha256.len(), 64, "{}", s.name);
                assert!(
                    s.sha256.bytes().all(|b| b.is_ascii_hexdigit()),
                    "{}",
                    s.name
                );
                assert!(s.size > 0, "{} has no size", s.name);
                assert!(guest_artifact_url(m.tag, s.name).contains(&format!("/{}/", m.tag)));
            }
        }
    }

    #[test]
    fn this_host_has_a_manifest() {
        let m = manifest_for(std::env::consts::ARCH).expect("a manifest for this host");
        assert_eq!(release_tag_for_host(), m.tag);
    }

    #[test]
    fn wrong_size_is_an_error_naming_the_artifact_before_the_hash() {
        let d = tmp();
        let mut m = manifest();
        m.kernel.name = "vmlinux";
        m.kernel.size = 5;
        struct Short;
        impl Downloader for Short {
            fn fetch(&self, name: &str, dest: &Path) -> io::Result<()> {
                fs::write(
                    dest,
                    if name == "vmlinux" {
                        &b"ker"[..]
                    } else {
                        b"rootfs"
                    },
                )
            }
        }
        let err = ensure_assets_with(&m, false, &d, None, None, &Short, DevRootfs::default())
            .unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("vmlinux"), "{msg}");
        assert!(msg.contains("3 bytes"), "{msg}");
        assert!(msg.contains("expected 5"), "{msg}");
        assert!(!msg.contains("sha256"), "{msg}");
        assert!(fs::symlink_metadata(d.join("vmlinux.part")).is_err());
        assert!(fs::symlink_metadata(d.join("vmlinux")).is_err());
    }

    #[test]
    fn guest_url_points_at_the_pinned_release() {
        assert_eq!(
            guest_artifact_url("guest-v2", "vmlinux-aarch64"),
            "https://github.com/Balen-Dev/fuuin/releases/download/guest-v2/vmlinux-aarch64"
        );
        assert_eq!(
            guest_artifact_url("guest-x86_64-v2", "vmlinux-x86_64"),
            "https://github.com/Balen-Dev/fuuin/releases/download/guest-x86_64-v2/vmlinux-x86_64"
        );
        let m = manifest_for("aarch64").unwrap();
        for spec in [&m.kernel, &m.rootfs, m.persona.as_ref().unwrap()] {
            assert!(guest_artifact_url(m.tag, spec.name).contains("/guest-v2/"));
        }
    }

    #[test]
    fn curl_args_are_https_only_fail_on_http_errors_and_write_dest() {
        let dest = Path::new("/cache/vmlinux-aarch64.part");
        let args: Vec<String> = curl_args("https://example.invalid/x", dest)
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let has = |flag: &str, value: &str| args.windows(2).any(|w| w[0] == flag && w[1] == value);
        assert!(args.iter().any(|a| a == "--fail"));
        assert!(args.iter().any(|a| a == "--location"));
        assert!(has("--proto", "=https"));
        assert!(has("--proto-redir", "=https"));
        assert!(has("--max-filesize", MAX_ARTIFACT_BYTES));
        assert!(has("--output", "/cache/vmlinux-aarch64.part"));
        assert_eq!(
            args.last().map(String::as_str),
            Some("https://example.invalid/x")
        );
    }
}
