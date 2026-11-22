//! The session report: a scored summary of an evidence folder.

pub mod folder;
pub mod signs;
pub mod verdict;

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// The report page written into the session folder.
pub const HTML_NAME: &str = "report.html";
/// The machine-readable report written beside the page.
pub const JSON_NAME: &str = "report.json";
/// The VirusTotal result for the session's sample, when one was checked.
pub const VT_NAME: &str = "virustotal.json";

/// Writes `body` to `<dir>/<name>` through `<name>.tmp` (created new,
/// mode 0600, so a planted `.tmp` is refused), synced and renamed into
/// place. A symlink at `<name>` is refused with `AlreadyExists`; a regular
/// file there is replaced. Returns the final path.
pub fn write_private(dir: &Path, name: &str, body: &[u8]) -> io::Result<PathBuf> {
    let tmp = dir.join(format!("{name}.tmp"));
    let path = dir.join(name);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let written = f.write_all(body).and_then(|()| f.sync_all());
    drop(f);
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if fs::symlink_metadata(&path).is_ok_and(|md| md.file_type().is_symlink()) {
        let _ = fs::remove_file(&tmp);
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            format!("{} is a symlink", path.display()),
        ));
    }
    if let Err(e) = fs::rename(&tmp, &path) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(path)
}

/// A fresh copy of `src/report/fixtures/<name>` in its own temp dir, so
/// tests can change it freely. The caller removes it.
#[cfg(test)]
pub(crate) fn fixture(name: &str) -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let src = std::path::Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/src/report/fixtures"))
        .join(name);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("fuuin-report-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for entry in std::fs::read_dir(&src).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), dir.join(entry.file_name())).unwrap();
    }
    dir
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn write_private_refuses_symlink_and_replaces() {
        let dir = std::env::temp_dir().join(format!("fuuin-write-private-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("target");
        fs::write(&target, "keep").unwrap();
        symlink(&target, dir.join(JSON_NAME)).unwrap();
        let err = write_private(&dir, JSON_NAME, b"{}").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
        assert!(!dir.join("report.json.tmp").exists());

        fs::remove_file(dir.join(JSON_NAME)).unwrap();
        let path = write_private(&dir, JSON_NAME, b"one").unwrap();
        assert_eq!(path, dir.join(JSON_NAME));
        let path = write_private(&dir, JSON_NAME, b"two").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "two");
        let md = fs::symlink_metadata(&path).unwrap();
        assert!(md.is_file());
        assert_eq!(md.permissions().mode() & 0o777, 0o600);
        assert!(!dir.join("report.json.tmp").exists());

        // A planted `.tmp` is refused, not followed.
        symlink(&target, dir.join("report.json.tmp")).unwrap();
        assert!(write_private(&dir, JSON_NAME, b"three").is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
        let _ = fs::remove_dir_all(&dir);
    }
}
