//! `virustotal.json`: the VirusTotal result kept beside a session's report.

use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use super::folder::read_meta;
use super::{Generated, VT_NAME, generate, write_private};
use crate::virustotal::Report;

/// One VirusTotal check of the session's sample, as written to
/// `virustotal.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VtRecord {
    /// Always `"virustotal"`.
    pub source: String,
    /// When the check ran, RFC 3339 UTC.
    pub checked: String,
    pub sha256: String,
    pub found: bool,
    pub report: Option<Report>,
}

impl VtRecord {
    /// VirusTotal knows the file; the hash is the report's.
    pub fn found(report: Report, now_secs: i64) -> VtRecord {
        VtRecord {
            source: SOURCE.to_string(),
            checked: crate::clock::rfc3339_utc(now_secs),
            sha256: report.sha256.clone(),
            found: true,
            report: Some(report),
        }
    }

    /// VirusTotal has never seen the file.
    pub fn unknown(sha256: &str, now_secs: i64) -> VtRecord {
        VtRecord {
            source: SOURCE.to_string(),
            checked: crate::clock::rfc3339_utc(now_secs),
            sha256: sha256.to_string(),
            found: false,
            report: None,
        }
    }
}

const SOURCE: &str = "virustotal";

/// The SHA-256 of the sample recorded in `<dir>/meta.json`, read as the
/// report reads it (no symlink, regular file, capped).
pub fn sample_sha256(dir: &Path) -> io::Result<String> {
    Ok(read_meta(dir)?.sample.sha256)
}

/// Writes `rec` to `<dir>/virustotal.json` and regenerates the report.
/// Refuses with `InvalidInput`, writing nothing, when `rec` is for a file
/// other than the session's sample.
pub fn attach_virustotal(dir: &Path, rec: &VtRecord) -> io::Result<Generated> {
    if sample_sha256(dir)? != rec.sha256 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "virustotal.json is for another file",
        ));
    }
    let mut body = serde_json::to_string_pretty(rec).map_err(io::Error::other)?;
    body.push('\n');
    write_private(dir, VT_NAME, body.as_bytes())?;
    generate(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{JSON_NAME, fixture};
    use std::fs;

    fn vt_sign(dir: &Path) -> serde_json::Value {
        let json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(dir.join(JSON_NAME)).unwrap()).unwrap();
        json["signs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["id"] == "vt_detections")
            .unwrap()
            .clone()
    }

    #[test]
    fn records_carry_source_time_and_hash() {
        let r = VtRecord::unknown(&"ab".repeat(32), 0);
        assert_eq!(r.source, "virustotal");
        assert_eq!(r.checked, "1970-01-01T00:00:00Z");
        assert_eq!(r.sha256, "ab".repeat(32));
        assert!(!r.found && r.report.is_none());
    }

    fn fixture_meta() -> std::path::PathBuf {
        std::path::Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/report/fixtures/busy/meta.json"
        ))
        .to_path_buf()
    }

    #[test]
    fn sample_sha256_reads_meta() {
        let dir = fixture("busy");
        assert_eq!(sample_sha256(&dir).unwrap(), "ab".repeat(32));
        fs::write(dir.join("meta.json"), "not json").unwrap();
        assert!(sample_sha256(&dir).is_err());
        // A symlinked meta.json is refused, not followed.
        let outside = dir.with_extension("meta.json");
        fs::copy(fixture_meta(), &outside).unwrap();
        fs::remove_file(dir.join("meta.json")).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("meta.json")).unwrap();
        assert!(sample_sha256(&dir).is_err());
        let _ = fs::remove_file(&outside);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn attach_writes_and_regenerates_when_the_hash_matches() {
        let dir = fixture("busy");
        fs::remove_file(dir.join(VT_NAME)).unwrap();
        let rec = VtRecord::unknown(&"ab".repeat(32), 1_700_000_000);
        let g = attach_virustotal(&dir, &rec).unwrap();
        assert_eq!(g.json, dir.join(JSON_NAME));
        let back: VtRecord =
            serde_json::from_str(&fs::read_to_string(dir.join(VT_NAME)).unwrap()).unwrap();
        assert_eq!(back, rec);
        assert_eq!(vt_sign(&dir)["status"], "noted");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn attach_refuses_another_hash() {
        let dir = fixture("busy");
        fs::remove_file(dir.join(VT_NAME)).unwrap();
        let rec = VtRecord::unknown(&"cd".repeat(32), 1_700_000_000);
        let err = attach_virustotal(&dir, &rec).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!dir.join(VT_NAME).exists());
        assert!(!dir.join(JSON_NAME).exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
