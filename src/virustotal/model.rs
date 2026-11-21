//! VirusTotal v3 `files/{id}` response model.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// One engine's verdict on a file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Detection {
    pub engine: String,
    pub label: String,
    /// `"malicious"` or `"suspicious"`.
    #[serde(default = "default_category")]
    pub category: String,
}

fn default_category() -> String {
    "malicious".into()
}

/// Summary of a VirusTotal file report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Report {
    pub sha256: String,
    pub malicious: u32,
    pub suspicious: u32,
    pub undetected: u32,
    pub total_engines: u32,
    pub type_description: Option<String>,
    pub names: Vec<String>,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub detections: Vec<Detection>,
    /// Engines whose category is `"undetected"`, sorted.
    #[serde(default)]
    pub undetected_engines: Vec<String>,
}

#[derive(Deserialize)]
struct Response {
    data: Data,
}

#[derive(Deserialize)]
struct Data {
    attributes: Attributes,
}

#[derive(Deserialize)]
struct Attributes {
    sha256: String,
    last_analysis_stats: BTreeMap<String, u32>,
    type_description: Option<String>,
    #[serde(default)]
    names: Vec<String>,
    first_submission_date: Option<i64>,
    last_analysis_date: Option<i64>,
    #[serde(default)]
    last_analysis_results: BTreeMap<String, EngineResult>,
}

#[derive(Deserialize)]
struct EngineResult {
    category: String,
    result: Option<String>,
}

/// Renders unix seconds as a `YYYY-MM-DD` UTC date.
fn iso_date(secs: i64) -> String {
    // Civil-from-days (Howard Hinnant's algorithm).
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Parses a VirusTotal v3 `files/{id}` response body.
pub fn parse_report(body: &str) -> Result<Report, serde_json::Error> {
    let a = serde_json::from_str::<Response>(body)?.data.attributes;
    let stat = |k: &str| a.last_analysis_stats.get(k).copied().unwrap_or(0);
    let undetected_engines = a
        .last_analysis_results
        .iter()
        .filter(|(_, r)| r.category == "undetected")
        .map(|(e, _)| e.clone())
        .collect();
    let detections = a
        .last_analysis_results
        .into_iter()
        .filter(|(_, r)| r.category == "malicious" || r.category == "suspicious")
        .map(|(engine, r)| Detection {
            engine,
            label: r.result.unwrap_or_else(|| r.category.clone()),
            category: r.category,
        })
        .collect();
    Ok(Report {
        sha256: a.sha256,
        malicious: stat("malicious"),
        suspicious: stat("suspicious"),
        undetected: stat("undetected"),
        total_engines: a.last_analysis_stats.values().sum(),
        type_description: a.type_description,
        names: a.names,
        first_seen: a.first_submission_date.map(iso_date),
        last_seen: a.last_analysis_date.map(iso_date),
        detections,
        undetected_engines,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const FOUND: &str = include_str!("fixtures/found.json");

    #[test]
    fn parses_found_fixture() {
        let r = parse_report(FOUND).unwrap();
        assert_eq!(
            r.sha256,
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
        );
        assert_eq!(r.malicious, 3);
        assert_eq!(r.suspicious, 1);
        assert_eq!(r.undetected, 2);
        assert_eq!(r.total_engines, 6);
        assert_eq!(r.type_description.as_deref(), Some("ELF"));
        assert_eq!(r.names, vec!["dropper.bin", "update.elf"]);
        assert_eq!(r.first_seen.as_deref(), Some("2023-11-14"));
        assert_eq!(r.last_seen.as_deref(), Some("2025-01-01"));
        let mut d: Vec<(String, String)> = r
            .detections
            .iter()
            .map(|d| (d.engine.clone(), d.label.clone()))
            .collect();
        d.sort();
        assert_eq!(r.undetected_engines, vec!["EngineE", "EngineF"]);
        let cat = |e: &str| {
            r.detections
                .iter()
                .find(|d| d.engine == e)
                .unwrap()
                .category
                .clone()
        };
        assert_eq!(cat("EngineD"), "suspicious");
        assert_eq!(cat("EngineA"), "malicious");
        assert_eq!(
            d,
            vec![
                ("EngineA".into(), "Trojan.Linux.Gen".into()),
                ("EngineB".into(), "ELF/Backdoor.X".into()),
                ("EngineC".into(), "malicious".into()),
                ("EngineD".into(), "Heur.Suspicious".into()),
            ]
        );
    }

    #[test]
    fn old_json_without_new_fields_still_parses() {
        let old = r#"{"sha256":"ab","malicious":1,"suspicious":0,"undetected":0,
            "total_engines":1,"type_description":null,"names":[],"first_seen":null,
            "last_seen":null,"detections":[{"engine":"E","label":"L"}]}"#;
        let r: Report = serde_json::from_str(old).unwrap();
        assert!(r.undetected_engines.is_empty());
        assert_eq!(r.detections[0].category, "malicious");
    }

    #[test]
    fn malformed_is_error() {
        assert!(parse_report("{}").is_err());
    }
}
