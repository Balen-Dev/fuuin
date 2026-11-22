//! Rendering of a VirusTotal [`Report`].

use comfy_table::{Cell, Table, presets};
use owo_colors::OwoColorize;

use crate::virustotal::Report;

const MAX_NAMES: usize = 3;

/// Whether `c` is a control character or a bidi override/isolate
/// character: what [`sanitize`] and the report's console cleaning replace.
pub fn is_unsafe_char(c: char) -> bool {
    c.is_control() || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Replaces control characters and bidi override/isolate characters with
/// U+FFFD. VirusTotal strings are attacker-controlled and must not reach the
/// terminal raw.
pub fn sanitize(s: &str) -> String {
    s.chars()
        .map(|c| if is_unsafe_char(c) { '\u{FFFD}' } else { c })
        .collect()
}

fn names_line(names: &[String]) -> String {
    if names.is_empty() {
        return "-".to_string();
    }
    let mut out = names
        .iter()
        .take(MAX_NAMES)
        .map(|n| sanitize(n))
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > MAX_NAMES {
        out.push_str(", …");
    }
    out
}

fn verdict(r: &Report, plain: bool) -> String {
    let (word, level) = if r.malicious > 0 {
        ("MALICIOUS", 2)
    } else if r.suspicious > 0 {
        ("SUSPICIOUS", 1)
    } else {
        ("CLEAN", 0)
    };
    let ratio = format!("{}/{} engines flagged", r.malicious, r.total_engines);
    if plain {
        return format!("{word}  {ratio}");
    }
    let w = match level {
        2 => word.red().bold().to_string(),
        1 => word.yellow().bold().to_string(),
        _ => word.green().bold().to_string(),
    };
    format!("{w}  {ratio}")
}

pub(crate) fn render_report(r: &Report, plain: bool) -> String {
    let opt = |v: &Option<String>| v.as_deref().map_or_else(|| "-".to_string(), sanitize);
    let mut out = vec![verdict(r, plain)];
    let kv = |k: &str, v: String| {
        if plain {
            format!("{k:<11}{v}")
        } else {
            format!("{:<11}{v}", k.dimmed())
        }
    };
    out.push(kv("SHA-256", sanitize(&r.sha256)));
    out.push(kv("Type", opt(&r.type_description)));
    out.push(kv("Known names", names_line(&r.names)));
    out.push(kv("First seen", opt(&r.first_seen)));
    out.push(kv("Last seen", opt(&r.last_seen)));
    if !r.detections.is_empty() {
        let mut t = Table::new();
        t.load_preset(if plain {
            presets::ASCII_MARKDOWN
        } else {
            presets::UTF8_FULL
        });
        t.set_header(vec!["Engine", "Label"]);
        for d in &r.detections {
            t.add_row(vec![
                Cell::new(sanitize(&d.engine)),
                Cell::new(sanitize(&d.label)),
            ]);
        }
        out.push(String::new());
        out.push(t.to_string());
    }
    out.join("\n")
}

/// Print the report to stdout.
pub fn print_report(r: &Report) {
    println!("{}", render_report(r, super::is_plain()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virustotal::Detection;

    fn sample() -> Report {
        Report {
            sha256: "ab".repeat(32),
            malicious: 2,
            suspicious: 0,
            undetected: 4,
            total_engines: 6,
            type_description: Some("Win32 EXE".into()),
            names: vec![
                "a.exe".into(),
                "b.exe".into(),
                "c.exe".into(),
                "d.exe".into(),
            ],
            first_seen: Some("2024-01-01".into()),
            last_seen: Some("2024-02-02".into()),
            detections: vec![
                Detection {
                    engine: "EngineOne".into(),
                    label: "Trojan.Gen".into(),
                    category: "malicious".into(),
                },
                Detection {
                    engine: "EngineTwo".into(),
                    label: "Win32.Bad".into(),
                    category: "malicious".into(),
                },
            ],
            undetected_engines: vec![],
        }
    }

    fn clean() -> Report {
        Report {
            sha256: "cd".repeat(32),
            malicious: 0,
            suspicious: 0,
            undetected: 6,
            total_engines: 6,
            type_description: None,
            names: vec![],
            first_seen: None,
            last_seen: None,
            detections: vec![],
            undetected_engines: vec![],
        }
    }

    #[test]
    fn malicious_plain_report() {
        let s = render_report(&sample(), true);
        assert!(s.contains("MALICIOUS"));
        assert!(s.contains("2/6"));
        assert!(s.contains("EngineOne") && s.contains("EngineTwo"));
        assert!(s.contains("a.exe, b.exe, c.exe, …"));
        assert!(!s.contains("d.exe"));
        assert!(!s.contains('\x1b'));
    }

    #[test]
    fn hostile_strings_are_sanitized() {
        let mut r = sample();
        r.names[0] = "\x1b[31mEVIL\x1b[0m".into();
        r.type_description = Some("t\x1b]0;x\x07".into());
        r.detections[0].label = "a\u{202e}b".into();
        r.detections[1].engine = "e\nf".into();
        for plain in [true, false] {
            let s = render_report(&r, plain);
            assert!(!s.contains('\u{202e}'));
            assert!(!s.contains('\x07'));
            if plain {
                assert!(!s.contains('\x1b'));
            }
        }
        assert!(
            sanitize("a\x1bb\u{2067}")
                .chars()
                .all(|c| c != '\x1b' && c != '\u{2067}')
        );
    }

    #[test]
    fn unsafe_chars() {
        for c in [
            '\0', '\x1b', '\n', '\u{7f}', '\u{202A}', '\u{202E}', '\u{2066}', '\u{2069}',
        ] {
            assert!(is_unsafe_char(c), "{c:?}");
        }
        for c in ['a', ' ', '\u{2028}', '\u{FFFD}', 'é'] {
            assert!(!is_unsafe_char(c), "{c:?}");
        }
    }

    #[test]
    fn styled_report_has_color_and_verdict() {
        let s = render_report(&sample(), false);
        assert!(s.contains("MALICIOUS") && s.contains('\x1b'));
    }

    #[test]
    fn suspicious_verdict() {
        let mut r = clean();
        r.suspicious = 1;
        assert!(render_report(&r, true).contains("SUSPICIOUS"));
    }

    #[test]
    fn clean_report_has_no_table() {
        let s = render_report(&clean(), true);
        assert!(s.contains("CLEAN"));
        assert!(!s.contains("Engine"));
    }

    #[test]
    fn report_json_round_trips() {
        let r = sample();
        let j = serde_json::to_string(&r).unwrap();
        assert_eq!(serde_json::from_str::<Report>(&j).unwrap(), r);
    }
}
