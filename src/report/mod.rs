//! The session report: a scored summary of an evidence folder.

pub mod folder;
pub mod html;
pub mod signs;
pub mod verdict;
pub mod virustotal;

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use verdict::Verdict;

/// The report page written into the session folder.
pub const HTML_NAME: &str = "report.html";
/// The machine-readable report written beside the page.
pub const JSON_NAME: &str = "report.json";
/// The VirusTotal result for the session's sample, when one was checked.
pub const VT_NAME: &str = "virustotal.json";

/// Opens `tmp` for writing, created new with mode 0600.
fn create_tmp(tmp: &Path) -> io::Result<fs::File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(tmp)
}

/// Writes `body` to `<dir>/<name>` through `<name>.tmp` (created new,
/// mode 0600), synced and renamed into place. A stale regular `.tmp` left
/// by an interrupted write is removed and the create retried once; a
/// symlink or anything else there is refused. A symlink at `<name>` is
/// refused with `AlreadyExists`; a regular file there is replaced.
/// Returns the final path.
pub fn write_private(dir: &Path, name: &str, body: &[u8]) -> io::Result<PathBuf> {
    let tmp = dir.join(format!("{name}.tmp"));
    let path = dir.join(name);
    let mut f = match create_tmp(&tmp) {
        Err(e)
            if e.kind() == io::ErrorKind::AlreadyExists
                && fs::symlink_metadata(&tmp).is_ok_and(|md| md.file_type().is_file()) =>
        {
            fs::remove_file(&tmp)?;
            create_tmp(&tmp)?
        }
        other => other?,
    };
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

/// What [`generate`] wrote, and the verdict it reached.
#[derive(Debug)]
pub struct Generated {
    pub html: PathBuf,
    pub json: PathBuf,
    pub verdict: Verdict,
}

/// Reads the session folder `dir`, scores it and writes `report.json`
/// then `report.html` into it, both mode 0600.
pub fn generate(dir: &Path) -> io::Result<Generated> {
    let folder = folder::read_folder(dir)?;
    let r = verdict::build(&folder, crate::clock::now_secs());
    let json = write_private(dir, JSON_NAME, verdict::render_json(&r).as_bytes())?;
    let html = write_private(dir, HTML_NAME, html::render_html(&folder, &r).as_bytes())?;
    Ok(Generated {
        html,
        json,
        verdict: r.verdict,
    })
}

/// `fuuin --report <FOLDER>`: writes the report files and prints the page's
/// path on stdout (exit 0), or `error: <e>` on stderr (exit 1).
pub fn run_report_flag(dir: &Path) -> std::process::ExitCode {
    let result = generate(dir).and_then(|g| {
        let mut out = io::stdout().lock();
        writeln!(out, "{}", g.html.display())?;
        out.flush()
    });
    match result {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::ExitCode::FAILURE
        }
    }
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

    #[test]
    fn write_private_replaces_a_stale_regular_tmp() {
        let dir = std::env::temp_dir().join(format!("fuuin-write-stale-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("report.json.tmp"), "stale").unwrap();
        let path = write_private(&dir, JSON_NAME, b"fresh").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "fresh");
        assert!(!dir.join("report.json.tmp").exists());
        let md = fs::symlink_metadata(&path).unwrap();
        assert_eq!(md.permissions().mode() & 0o777, 0o600);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn generate_writes_both_files_private_and_twice() {
        let dir = fixture("busy");
        for _ in 0..2 {
            let g = generate(&dir).unwrap();
            assert_eq!(g.html, dir.join(HTML_NAME));
            assert_eq!(g.json, dir.join(JSON_NAME));
            assert_eq!(g.verdict.band, signs::Band::Critical);
            for p in [&g.html, &g.json] {
                let md = fs::symlink_metadata(p).unwrap();
                assert!(md.is_file());
                assert_eq!(md.permissions().mode() & 0o777, 0o600);
            }
        }
        for entry in fs::read_dir(&dir).unwrap() {
            let name = entry.unwrap().file_name();
            assert!(!name.to_string_lossy().ends_with(".tmp"), "{name:?}");
        }
        let json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.join(JSON_NAME)).unwrap()).unwrap();
        assert_eq!(json["signs"].as_array().unwrap().len(), 12);
        assert!(
            fs::read_to_string(dir.join(HTML_NAME))
                .unwrap()
                .starts_with("<!doctype html>")
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn generate_without_meta_fails() {
        let dir = std::env::temp_dir().join(format!("fuuin-generate-empty-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        assert_eq!(generate(&dir).unwrap_err().kind(), io::ErrorKind::NotFound);
        assert!(!dir.join(HTML_NAME).exists() && !dir.join(JSON_NAME).exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
