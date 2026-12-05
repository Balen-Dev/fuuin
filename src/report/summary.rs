//! The summary over a session's signs, and `report.json`.
//!
//! The report lists what was seen. It does not score or rank a session:
//! the summary only counts the signs that fired and the checks that did
//! not run, and says when nothing can be concluded.

use crate::report::folder::{Coverage, Folder};
use crate::report::signs::{Sign, Status, TOO_LARGE, sample_ran, signs};
use serde::Serialize;
use std::collections::HashSet;

/// The text when no sign fired and the sample was not seen to run.
const INCONCLUSIVE: &str =
    "Inconclusive: no command ran the sample; a dormant sample is not a clean one";

/// How many signs fired, how many checks did not run, and one sentence
/// saying so.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Summary {
    pub fired: usize,
    pub not_run: usize,
    pub inconclusive: bool,
    pub text: String,
}

/// Everything `report.json` holds.
#[derive(Debug, Clone, Serialize)]
pub struct ReportJson {
    pub fuuin_version: String,
    pub generated: String,
    pub session: String,
    pub summary: Summary,
    pub sample_ran: bool,
    pub signs: Vec<Sign>,
    pub coverage: Vec<Coverage>,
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

/// The summary over `signs`: the counts of fired signs and of checks that
/// did not run. Inconclusive when nothing fired and either the sample was
/// not seen to run or some evidence was too large to read.
pub fn summary(signs: &[Sign], sample_ran: bool) -> Summary {
    let fired = signs.iter().filter(|s| s.status == Status::Fired).count();
    let not_run = signs
        .iter()
        .filter(|s| s.status == Status::NotChecked)
        .count();
    let inconclusive = |text: String| Summary {
        fired,
        not_run,
        inconclusive: true,
        text,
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
    Summary {
        fired,
        not_run,
        inconclusive: false,
        text: format!(
            "{} fired, {} did not run",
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
        summary: summary(&signs, sample_ran),
        sample_ran,
        signs,
        coverage: f.coverage.clone(),
    }
}

/// `r` with every owned string sanitised the way report.html and the
/// terminal show it: control and bidi characters become U+FFFD. Sign
/// details, notes and coverage file names can carry guest-chosen text, and
/// a consumer that decodes report.json (`jq -r`) would otherwise print it
/// raw. The `&'static str` fields are Fuuin's own text and stay as they are.
fn sanitized(r: &ReportJson) -> ReportJson {
    use crate::ui::report::sanitize;
    let mut r = r.clone();
    for s in [
        &mut r.fuuin_version,
        &mut r.generated,
        &mut r.session,
        &mut r.summary.text,
    ] {
        *s = sanitize(s);
    }
    for sign in &mut r.signs {
        sign.detail = sanitize(&sign.detail);
        if let Some(n) = &mut sign.note {
            *n = sanitize(n);
        }
    }
    for c in &mut r.coverage {
        c.file = sanitize(&c.file);
        if let Some(n) = &mut c.note {
            *n = sanitize(n);
        }
    }
    r
}

/// `r` as pretty JSON with a trailing newline, its strings sanitised.
pub fn render_json(r: &ReportJson) -> String {
    let mut s = serde_json::to_string_pretty(&sanitized(r)).unwrap_or_else(|_| "{}".to_string());
    s.push('\n');
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::fixture;
    use crate::report::folder::read_folder;
    use serde_json::{Value, json};
    use std::fs;
    use std::path::Path;

    const NOW: i64 = 1_795_341_600;

    fn report_of(dir: &Path) -> ReportJson {
        build(&read_folder(dir).unwrap(), NOW)
    }

    #[test]
    fn busy_counts_its_fired_signs() {
        let dir = fixture("busy");
        let r = report_of(&dir);
        let v = &r.summary;
        assert_eq!((v.fired, v.inconclusive), (11, false));
        assert!(v.text.starts_with("11 signs fired, "), "{v:?}");
        assert!(r.sample_ran);
        assert_eq!(r.signs.len(), 28);
        assert_eq!(r.fuuin_version, crate::fuuin_version());
        assert_eq!(r.generated, crate::clock::rfc3339_utc(NOW));
        assert_eq!(r.session, read_folder(&dir).unwrap().meta.name);
        assert!(!r.coverage.is_empty());
        let json: Value = serde_json::from_str(&render_json(&r)).unwrap();
        assert!(render_json(&r).ends_with("}\n"));
        assert_eq!(json["summary"]["fired"], 11);
        assert_eq!(json["sample_ran"], true);
        assert_eq!(json["signs"].as_array().unwrap().len(), 28);
        assert!(json["coverage"][0]["file"].is_string());
        let _ = fs::remove_dir_all(&dir);
    }

    /// Every string in `v`, object keys included.
    fn all_strings(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::String(s) => out.push(s.clone()),
            Value::Array(a) => a.iter().for_each(|i| all_strings(i, out)),
            Value::Object(m) => {
                for (k, i) in m {
                    out.push(k.clone());
                    all_strings(i, out);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn report_json_strings_are_sanitised_like_the_page() {
        use crate::ui::report::sanitize;
        let dir = fixture("busy");
        let mut r = report_of(&dir);
        let hostile = "evil\u{1b}]0;x\u{7}\u{202e}gpj.exe\u{9b}\n";
        r.session = hostile.into();
        r.summary.text = hostile.into();
        r.signs[0].detail = hostile.into();
        r.signs[0].note = Some(hostile.into());
        r.coverage[0].file = hostile.into();
        r.coverage[0].note = Some(hostile.into());
        let text = render_json(&r);
        let json: Value = serde_json::from_str(&text).unwrap();
        let mut strings = Vec::new();
        all_strings(&json, &mut strings);
        for s in &strings {
            assert_eq!(&sanitize(s), s, "unsanitised string in report.json: {s:?}");
        }
        assert_eq!(json["signs"][0]["detail"], sanitize(hostile));
        assert_eq!(json["coverage"][0]["file"], sanitize(hostile));
        // The order of the top-level fields is kept.
        let first = text.lines().nth(1).unwrap();
        assert!(first.contains("\"fuuin_version\""), "{first}");
        let _ = fs::remove_dir_all(&dir);
    }

    /// The report carries no score: no band, score, points, size or floor
    /// anywhere in `report.json`.
    #[test]
    fn report_json_has_no_score_fields() {
        let dir = fixture("busy");
        let json: Value = serde_json::from_str(&render_json(&report_of(&dir))).unwrap();
        assert!(json.get("verdict").is_none());
        let keys: Vec<&String> = json["summary"].as_object().unwrap().keys().collect();
        assert_eq!(keys, ["fired", "inconclusive", "not_run", "text"]);
        for sign in json["signs"].as_array().unwrap() {
            for gone in ["points", "size", "floor", "band", "score"] {
                assert!(sign.get(gone).is_none(), "{gone} in {sign}");
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clean_with_sample_run_fires_nothing() {
        let dir = fixture("clean");
        let v = report_of(&dir).summary;
        assert_eq!(
            v,
            Summary {
                fired: 0,
                not_run: 20,
                inconclusive: false,
                text: "0 signs fired, 20 checks did not run".to_string(),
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
        let v = r.summary;
        assert_eq!((v.fired, v.inconclusive), (0, true));
        assert_eq!(v.text, INCONCLUSIVE);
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
        let v = report_of(&dir).summary;
        assert_eq!((v.fired, v.inconclusive), (1, false));
        assert!(v.text.starts_with("1 sign fired, "), "{v:?}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn too_large_evidence_is_inconclusive() {
        let dir = fixture("clean");
        fs::File::create(dir.join("filesystem.json"))
            .unwrap()
            .set_len(crate::report::folder::MAX_JSON_BYTES + 1)
            .unwrap();
        let r = report_of(&dir);
        assert!(r.sample_ran);
        assert!(r.summary.inconclusive);
        assert_eq!(
            r.summary.text,
            "Inconclusive: 1 evidence file(s) were too large to read; see the coverage list"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    fn sign(status: Status) -> Sign {
        Sign {
            id: "test",
            title: "Test",
            section: "test",
            status,
            detail: String::new(),
            evidence: Vec::new(),
            source: "host-observed",
            attack: Vec::new(),
            note: None,
        }
    }

    #[test]
    fn text_counts_checks_that_did_not_run() {
        let s = [
            sign(Status::Fired),
            sign(Status::NotChecked),
            sign(Status::Noted),
        ];
        let v = summary(&s, false);
        assert_eq!(v.text, "1 sign fired, 1 check did not run");
        assert_eq!((v.fired, v.not_run, v.inconclusive), (1, 1, false));
    }
}
