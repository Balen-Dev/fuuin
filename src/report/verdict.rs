//! The verdict over a session's signs, and `report.json`.

use crate::report::folder::{Coverage, Folder};
use crate::report::signs::{Band, Sign, Status, TOO_LARGE, sample_ran, signs};
use serde::Serialize;
use std::collections::HashSet;

/// The score above which the sum of fired signs' points is cut.
const MAX_SCORE: u32 = 100;

/// The summary when no sign fired and the sample was not seen to run.
const INCONCLUSIVE: &str =
    "Inconclusive: no command ran the sample; a dormant sample is not a clean one";

/// The band, the score and one sentence saying why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Verdict {
    pub band: Band,
    pub score: u32,
    pub inconclusive: bool,
    pub summary: String,
}

/// Everything `report.json` holds.
#[derive(Debug, Clone, Serialize)]
pub struct ReportJson {
    pub fuuin_version: String,
    pub generated: String,
    pub session: String,
    pub verdict: Verdict,
    pub sample_ran: bool,
    pub signs: Vec<Sign>,
    pub coverage: Vec<Coverage>,
}

/// The band for a score alone: None below 10, Low to 19, Medium to 39,
/// High to 69, Critical from 70.
pub fn band_for(score: u32) -> Band {
    match score {
        0..=9 => Band::None,
        10..=19 => Band::Low,
        20..=39 => Band::Medium,
        40..=69 => Band::High,
        _ => Band::Critical,
    }
}

/// Where a band sits from None (0) to Critical (4), for raising to a floor.
fn rank(band: Band) -> u8 {
    match band {
        Band::None | Band::Inconclusive => 0,
        Band::Low => 1,
        Band::Medium => 2,
        Band::High => 3,
        Band::Critical => 4,
    }
}

/// `n` with `word`, plural unless `n` is 1.
fn count(n: usize, word: &str) -> String {
    if n == 1 {
        format!("1 {word}")
    } else {
        format!("{n} {word}s")
    }
}

/// How many evidence files were too large for a sign that did not run:
/// the first file of each such sign, counted once.
fn too_large_files(signs: &[Sign]) -> usize {
    signs
        .iter()
        .filter(|s| {
            s.status == Status::NotChecked
                && s.note.as_deref().is_some_and(|n| n.starts_with(TOO_LARGE))
        })
        .filter_map(|s| s.evidence.first())
        .collect::<HashSet<_>>()
        .len()
}

/// The verdict over `signs`: the fired signs' points capped at 100, the
/// band for that score raised to any fired sign's floor, or Inconclusive
/// when nothing fired and either the sample was not seen to run or some
/// evidence was too large to read.
pub fn verdict(signs: &[Sign], sample_ran: bool) -> Verdict {
    let fired = signs.iter().filter(|s| s.status == Status::Fired).count();
    let inconclusive = |summary: String| Verdict {
        band: Band::Inconclusive,
        score: 0,
        inconclusive: true,
        summary,
    };
    if fired == 0 && !sample_ran {
        return inconclusive(INCONCLUSIVE.to_string());
    }
    let too_large = too_large_files(signs);
    if fired == 0 && too_large > 0 {
        return inconclusive(format!(
            "Inconclusive: {too_large} evidence file(s) were too large to read; see the coverage list"
        ));
    }
    let score = signs
        .iter()
        .filter(|s| s.status == Status::Fired)
        .map(|s| s.points)
        .sum::<u32>()
        .min(MAX_SCORE);
    let band = signs
        .iter()
        .filter_map(|s| s.floor)
        .fold(band_for(score), |band, floor| {
            if rank(floor) > rank(band) {
                floor
            } else {
                band
            }
        });
    let not_run = signs
        .iter()
        .filter(|s| s.status == Status::NotChecked)
        .count();
    Verdict {
        band,
        score,
        inconclusive: false,
        summary: format!(
            "{}: {} fired, {} did not run",
            band.word(),
            count(fired, "sign"),
            count(not_run, "check"),
        ),
    }
}

/// The report for the folder `f`, generated at `now_secs`.
pub fn build(f: &Folder, now_secs: i64) -> ReportJson {
    let signs = signs(f);
    let sample_ran = sample_ran(f);
    ReportJson {
        fuuin_version: crate::fuuin_version().to_string(),
        generated: crate::clock::rfc3339_utc(now_secs),
        session: f.meta.name.clone(),
        verdict: verdict(&signs, sample_ran),
        sample_ran,
        signs,
        coverage: f.coverage.clone(),
    }
}

/// `r` as pretty JSON with a trailing newline.
pub fn render_json(r: &ReportJson) -> String {
    let mut s = serde_json::to_string_pretty(r).unwrap_or_else(|_| "{}".to_string());
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::fixture;
    use crate::report::folder::read_folder;
    use crate::report::signs::Size;
    use serde_json::{Value, json};
    use std::fs;
    use std::path::Path;

    const NOW: i64 = 1_795_341_600;

    fn report_of(dir: &Path) -> ReportJson {
        build(&read_folder(dir).unwrap(), NOW)
    }

    #[test]
    fn bands() {
        for (s, b) in [
            (0, Band::None),
            (9, Band::None),
            (10, Band::Low),
            (19, Band::Low),
            (20, Band::Medium),
            (39, Band::Medium),
            (40, Band::High),
            (69, Band::High),
            (70, Band::Critical),
            (100, Band::Critical),
        ] {
            assert_eq!(band_for(s), b, "score {s}");
        }
    }

    #[test]
    fn busy_is_critical_and_capped() {
        let dir = fixture("busy");
        let r = report_of(&dir);
        let v = &r.verdict;
        assert_eq!(
            (v.score, v.band, v.inconclusive),
            (100, Band::Critical, false)
        );
        assert!(v.summary.starts_with("Critical: 11 signs fired"), "{v:?}");
        assert!(r.sample_ran);
        assert_eq!(r.signs.len(), 28);
        assert_eq!(r.fuuin_version, crate::fuuin_version());
        assert_eq!(r.generated, crate::clock::rfc3339_utc(NOW));
        assert_eq!(r.session, read_folder(&dir).unwrap().meta.name);
        assert!(!r.coverage.is_empty());
        let json: Value = serde_json::from_str(&render_json(&r)).unwrap();
        assert!(render_json(&r).ends_with("}\n"));
        assert_eq!(json["verdict"]["band"], "critical");
        assert_eq!(json["verdict"]["score"], 100);
        assert_eq!(json["sample_ran"], true);
        assert_eq!(json["signs"].as_array().unwrap().len(), 28);
        assert!(json["coverage"][0]["file"].is_string());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clean_with_sample_run_is_none() {
        let dir = fixture("clean");
        let v = report_of(&dir).verdict;
        assert_eq!(
            v,
            Verdict {
                band: Band::None,
                score: 0,
                inconclusive: false,
                summary: "None: 0 signs fired, 20 checks did not run".to_string(),
            }
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clean_without_sample_run_is_inconclusive() {
        let dir = fixture("clean");
        fs::remove_file(dir.join("commands.jsonl")).unwrap();
        let r = report_of(&dir);
        assert!(!r.sample_ran);
        assert_eq!(
            r.verdict,
            Verdict {
                band: Band::Inconclusive,
                score: 0,
                inconclusive: true,
                summary: INCONCLUSIVE.to_string(),
            }
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_fired_sign_beats_inconclusive() {
        let dir = fixture("clean");
        fs::remove_file(dir.join("commands.jsonl")).unwrap();
        let meta = dir.join("meta.json");
        let mut v: Value = serde_json::from_slice(&fs::read(&meta).unwrap()).unwrap();
        v["end"]["unexpected"] = json!(true);
        fs::write(&meta, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
        let v = report_of(&dir).verdict;
        assert_eq!((v.band, v.score, v.inconclusive), (Band::Medium, 20, false));
        assert!(v.summary.starts_with("Medium: 1 sign fired, "), "{v:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn too_large_evidence_is_inconclusive_not_none() {
        let dir = fixture("clean");
        fs::File::create(dir.join("filesystem.json"))
            .unwrap()
            .set_len(crate::report::folder::MAX_JSON_BYTES + 1)
            .unwrap();
        let r = report_of(&dir);
        assert!(r.sample_ran);
        assert_eq!(
            r.verdict,
            Verdict {
                band: Band::Inconclusive,
                score: 0,
                inconclusive: true,
                summary:
                    "Inconclusive: 1 evidence file(s) were too large to read; see the coverage list"
                        .to_string(),
            }
        );
        let _ = fs::remove_dir_all(&dir);
    }

    fn sign(status: Status, size: Size, floor: Option<Band>) -> Sign {
        Sign {
            id: "test",
            title: "Test",
            section: "test",
            status,
            size: Some(size),
            points: if status == Status::Fired {
                size.points()
            } else {
                0
            },
            floor,
            detail: String::new(),
            evidence: Vec::new(),
            source: "host-observed",
            attack: Vec::new(),
            note: None,
        }
    }

    #[test]
    fn floor_raises_the_band() {
        let s = [sign(Status::Fired, Size::Strong, Some(Band::Critical))];
        let v = verdict(&s, true);
        assert_eq!((v.score, v.band), (40, Band::Critical));
        assert_eq!(v.summary, "Critical: 1 sign fired, 0 checks did not run");
        // A floor below the computed band leaves it alone.
        let s = [
            sign(Status::Fired, Size::Strong, None),
            sign(Status::Fired, Size::Strong, Some(Band::Low)),
        ];
        assert_eq!(verdict(&s, true).band, Band::Critical);
    }

    #[test]
    fn summary_counts_checks_that_did_not_run() {
        let s = [
            sign(Status::Fired, Size::Weak, None),
            sign(Status::NotChecked, Size::Strong, None),
            sign(Status::Noted, Size::Weak, None),
        ];
        let v = verdict(&s, false);
        assert_eq!(v.summary, "Low: 1 sign fired, 1 check did not run");
        assert!(!v.inconclusive);
    }
}
