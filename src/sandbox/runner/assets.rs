//! Guest asset cache: kernel, rootfs and optional persona pack.
//!
//! Artifacts are downloaded into a cache directory on demand and are only ever
//! used when their SHA-256 matches the manifest embedded in this binary. A
//! mismatch is always an error; it is never tolerated or silently retried.

use crate::hash::sha256_file;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Command;

/// GitHub release tag that hosts the guest artifacts.
pub const GUEST_RELEASE_TAG: &str = "guest-v1";

/// One pinned artifact: file name and expected lowercase hex SHA-256.
pub struct ArtifactSpec {
    pub name: &'static str,
    pub sha256: &'static str,
}

/// The artifacts required for one architecture.
pub struct Manifest {
    pub kernel: ArtifactSpec,
    pub rootfs: ArtifactSpec,
    pub persona: Option<ArtifactSpec>,
}

static AARCH64: Manifest = Manifest {
    kernel: ArtifactSpec {
        name: "vmlinux-aarch64",
        sha256: "e3544b10603acbf3db492cb52e000d22ba202cb4b63b9add027565683e11c591",
    },
    rootfs: ArtifactSpec {
        name: "rootfs-aarch64.ext4",
        sha256: "2dec7a2f985a652057118402cb408ec7f4f105d2f2eef84ac72e305b1ae055d6",
    },
    persona: Some(ArtifactSpec {
        name: "persona-aarch64.tar",
        sha256: "7b81c35177f4ffd32675537ca85cad0691cf9479e5922fa62b3e46d891f12984",
    }),
};

/// Returns the embedded manifest for `arch`, if artifacts are published for it.
pub fn manifest_for(arch: &str) -> Option<&'static Manifest> {
    match arch {
        "aarch64" => Some(&AARCH64),
        _ => None,
    }
}

/// Paths of verified assets in the cache.
#[derive(Debug)]
pub struct Assets {
    pub kernel: PathBuf,
    pub rootfs: PathBuf,
    pub persona: Option<PathBuf>,
}

/// Fetches a named artifact to `dest`. No progress hook for now.
pub trait Downloader {
    fn fetch(&self, name: &str, dest: &Path) -> io::Result<()>;
}

/// Ensures all required assets for `arch` are cached and verified.
pub fn ensure_assets(
    arch: &str,
    need_persona: bool,
    cache_dir: &Path,
    dl: &dyn Downloader,
) -> io::Result<Assets> {
    let manifest = manifest_for(arch).ok_or_else(|| {
        io::Error::other(format!("no guest artifacts are published for {arch} yet"))
    })?;
    ensure_assets_with(manifest, need_persona, cache_dir, dl)
}

/// Core of [`ensure_assets`] with an injectable manifest.
pub fn ensure_assets_with(
    manifest: &Manifest,
    need_persona: bool,
    cache_dir: &Path,
    dl: &dyn Downloader,
) -> io::Result<Assets> {
    let persona_spec = if need_persona {
        Some(
            manifest
                .persona
                .as_ref()
                .ok_or_else(|| io::Error::other("persona pack is not available for this build"))?,
        )
    } else {
        None
    };
    fs::create_dir_all(cache_dir)?;
    let kernel = ensure_one(&manifest.kernel, cache_dir, dl)?;
    let rootfs = ensure_one(&manifest.rootfs, cache_dir, dl)?;
    let persona = match persona_spec {
        Some(spec) => Some(ensure_one(spec, cache_dir, dl)?),
        None => None,
    };
    Ok(Assets {
        kernel,
        rootfs,
        persona,
    })
}

fn mismatch(path: &Path, expected: &str, actual: &str) -> io::Error {
    io::Error::other(format!(
        "checksum mismatch for downloaded {}: expected sha256 {expected}, got {actual}",
        path.display()
    ))
}

fn ensure_one(spec: &ArtifactSpec, cache_dir: &Path, dl: &dyn Downloader) -> io::Result<PathBuf> {
    if spec.name.is_empty() || spec.name.contains('/') || spec.name.contains("..") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid artifact name {:?}", spec.name),
        ));
    }
    let final_path = cache_dir.join(spec.name);
    if final_path.exists() {
        let actual = sha256_file(&final_path)?;
        if actual == spec.sha256 {
            return Ok(final_path);
        }
        fs::remove_file(&final_path)?;
        return Err(io::Error::other(format!(
            "cached file {} was removed: expected sha256 {}, got {}; run again to download a fresh copy",
            final_path.display(),
            spec.sha256,
            actual
        )));
    }
    let part = cache_dir.join(format!("{}.part", spec.name));
    let _ = fs::remove_file(&part);
    if let Err(e) = dl.fetch(spec.name, &part) {
        let _ = fs::remove_file(&part);
        return Err(e);
    }
    let actual = match sha256_file(&part) {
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

/// Default cache directory. Root uses `$XDG_CACHE_HOME/fuuin` when that is an
/// absolute path, else `/var/cache/fuuin`; others use the user cache.
pub fn default_cache_dir() -> PathBuf {
    // SAFETY: geteuid has no preconditions and cannot fail.
    let is_root = unsafe { libc::geteuid() } == 0;
    let xdg = std::env::var("XDG_CACHE_HOME").ok();
    let home = std::env::var("HOME").ok();
    cache_dir_for(is_root, xdg.as_deref(), home.as_deref())
}

fn cache_dir_for(is_root: bool, xdg: Option<&str>, home: Option<&str>) -> PathBuf {
    let xdg = xdg.filter(|v| !v.is_empty());
    if is_root {
        return match xdg.filter(|v| Path::new(v).is_absolute()) {
            Some(x) => PathBuf::from(x).join("fuuin"),
            None => PathBuf::from("/var/cache/fuuin"),
        };
    }
    if let Some(x) = xdg {
        return PathBuf::from(x).join("fuuin");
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

/// Public HTTPS URL of a guest artifact in the pinned release.
pub fn guest_artifact_url(name: &str) -> String {
    format!("https://github.com/{GUEST_RELEASE_REPO}/releases/download/{GUEST_RELEASE_TAG}/{name}")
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

/// Downloads from the public GitHub release over HTTPS with `curl`. No login
/// is needed; every file is still checked against the embedded SHA-256.
pub struct ReleaseDownloader;

impl Downloader for ReleaseDownloader {
    fn fetch(&self, name: &str, dest: &Path) -> io::Result<()> {
        let url = guest_artifact_url(name);
        let out = Command::new("curl")
            .args(curl_args(&url, dest))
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
                "download of {name} from {url} failed: {} (the {GUEST_RELEASE_TAG} release must exist and the repository must be public; or set FUUIN_ASSET_DIR to a directory holding the artifacts)",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(())
    }
}

/// Development downloader: copies artifacts from a local directory.
pub struct LocalDirDownloader(pub PathBuf);

impl Downloader for LocalDirDownloader {
    fn fetch(&self, name: &str, dest: &Path) -> io::Result<()> {
        fs::copy(self.0.join(name), dest).map(|_| ())
    }
}

/// `FUUIN_ASSET_DIR` selects the local downloader; otherwise the release one.
pub fn downloader_from_env() -> Box<dyn Downloader> {
    match std::env::var_os("FUUIN_ASSET_DIR") {
        Some(dir) => Box::new(LocalDirDownloader(PathBuf::from(dir))),
        None => Box::new(ReleaseDownloader),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn cache_dir_root_and_user_resolution() {
        use super::cache_dir_for;
        use std::path::PathBuf;
        assert_eq!(
            cache_dir_for(true, Some("/srv/c"), Some("/root")),
            PathBuf::from("/srv/c/fuuin")
        );
        assert_eq!(
            cache_dir_for(true, None, Some("/root")),
            PathBuf::from("/var/cache/fuuin")
        );
        assert_eq!(
            cache_dir_for(true, Some("rel"), None),
            PathBuf::from("/var/cache/fuuin")
        );
        assert_eq!(
            cache_dir_for(false, Some("/x"), Some("/home/u")),
            PathBuf::from("/x/fuuin")
        );
        assert_eq!(
            cache_dir_for(false, None, Some("/home/u")),
            PathBuf::from("/home/u/.cache/fuuin")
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
            kernel: ArtifactSpec {
                name: "k",
                sha256: hex(b"kernel"),
            },
            rootfs: ArtifactSpec {
                name: "r",
                sha256: hex(b"rootfs"),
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
        let a = ensure_assets_with(&manifest(), false, &d, &f).unwrap();
        assert_eq!(a.kernel, d.join("k"));
        assert!(a.persona.is_none());
        assert_eq!(f.calls.get(), 0);
    }

    #[test]
    fn cached_file_with_wrong_checksum_is_removed_and_rejected() {
        let d = tmp();
        fs::write(d.join("k"), b"corrupt").unwrap();
        let f = fake(false);
        let err = ensure_assets_with(&manifest(), false, &d, &f).unwrap_err();
        let msg = err.to_string();
        let path = d.join("k");
        assert!(msg.contains(&path.display().to_string()), "{msg}");
        assert!(msg.contains(hex(b"kernel")), "{msg}");
        assert!(msg.contains(hex(b"corrupt")), "{msg}");
        assert!(msg.contains("cached") && msg.contains("removed"), "{msg}");
        assert!(!d.join("k").exists());
        assert_eq!(f.calls.get(), 0);
    }

    #[test]
    fn missing_file_is_downloaded_verified_and_no_part_left() {
        let d = tmp();
        let f = fake(false);
        let a = ensure_assets_with(&manifest(), false, &d, &f).unwrap();
        assert_eq!(f.calls.get(), 2);
        assert_eq!(sha256_file(&a.kernel).unwrap(), hex(b"kernel"));
        assert!(!d.join("k.part").exists());
        assert!(!d.join("r.part").exists());
    }

    #[test]
    fn download_with_wrong_bytes_is_rejected_cleanly() {
        let d = tmp();
        let f = fake(true);
        let err = ensure_assets_with(&manifest(), false, &d, &f).unwrap_err();
        assert!(err.to_string().contains("checksum mismatch"));
        assert!(!d.join("k.part").exists());
        assert!(!d.join("k").exists());
        assert_eq!(f.calls.get(), 1);
    }

    #[test]
    fn persona_required_but_unavailable_is_error() {
        let d = tmp();
        let f = fake(false);
        let mut m = manifest();
        m.persona = None;
        let err = ensure_assets_with(&m, true, &d, &f).unwrap_err();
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
        let a = ensure_assets_with(&m, false, &d, &f).unwrap();
        assert!(a.persona.is_none());
        assert!(!f.0.take().contains(&"p".to_string()));
        let a = ensure_assets_with(&m, true, &d, &f).unwrap();
        assert_eq!(a.persona, Some(d.join("p")));
        assert_eq!(f.0.take(), vec!["p".to_string()]);
    }

    #[test]
    fn traversal_artifact_name_is_rejected() {
        let d = tmp();
        let mut m = manifest();
        m.kernel.name = "../k";
        let err = ensure_assets_with(&m, false, &d, &fake(false)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
    }

    #[test]
    fn unpublished_arch_is_error() {
        let d = tmp();
        let f = fake(false);
        let err = ensure_assets("x86_64", false, &d, &f).unwrap_err();
        assert!(err.to_string().contains("x86_64"));
    }

    #[test]
    fn guest_url_points_at_the_pinned_release() {
        assert_eq!(
            guest_artifact_url("vmlinux-aarch64"),
            "https://github.com/Balen-Dev/fuuin/releases/download/guest-v1/vmlinux-aarch64"
        );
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
