//! The session report: a scored summary of an evidence folder.

pub mod folder;
pub mod signs;

/// The report page written into the session folder.
pub const HTML_NAME: &str = "report.html";
/// The machine-readable report written beside the page.
pub const JSON_NAME: &str = "report.json";
/// The VirusTotal result for the session's sample, when one was checked.
pub const VT_NAME: &str = "virustotal.json";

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
