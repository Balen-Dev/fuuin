//! VirusTotal answer screens on the rail. Pure renderers; every string from
//! the report or the file name is sanitized before display.

use std::time::Duration;

use owo_colors::OwoColorize;

use crate::ui::rail::{self, Tone};
use crate::ui::report::sanitize;
use crate::virustotal::Report;

pub struct FileFacts {
    pub name: String,
    pub size: u64,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Verdict {
    Malicious,
    Suspicious,
    Clean,
}

pub fn verdict(r: &Report) -> Verdict {
    if r.malicious > 0 {
        Verdict::Malicious
    } else if r.suspicious > 0 {
        Verdict::Suspicious
    } else {
        Verdict::Clean
    }
}

/// (filled, empty) cells for the detection bar.
pub fn detection_bar(flagged: u32, total: u32, width: usize) -> (usize, usize) {
    if total == 0 || width == 0 {
        return (0, width);
    }
    let mut filled = ((flagged as f64 / total as f64) * width as f64).round() as usize;
    if flagged > 0 && filled == 0 {
        filled = 1;
    }
    let filled = filled.min(width);
    (filled, width - filled)
}

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else if v < 10.0 {
        format!("{v:.1} {}", UNITS[i])
    } else {
        format!("{:.0} {}", v, UNITS[i])
    }
}

pub fn short_sha(sha: &str) -> String {
    let chars: Vec<char> = sha.chars().collect();
    if chars.len() <= 16 {
        return sha.to_string();
    }
    let head: String = chars[..8].iter().collect();
    let tail: String = chars[chars.len() - 8..].iter().collect();
    format!("{head}…{tail}")
}

/// (label, hint) rows: malicious, then suspicious, then undetected.
pub fn engine_rows(r: &Report) -> Vec<(String, String)> {
    let mut rows = Vec::new();
    for cat in ["malicious", "suspicious"] {
        for d in r.detections.iter().filter(|d| d.category == cat) {
            let dot = if cat == "malicious" {
                "●".red().to_string()
            } else {
                "●".yellow().to_string()
            };
            rows.push((
                format!("{dot} {:<16}{}", sanitize(&d.engine), sanitize(&d.label)),
                sanitize(&d.category),
            ));
        }
    }
    for e in &r.undetected_engines {
        rows.push((
            format!("{} {}", "○".dimmed(), sanitize(e)),
            "undetected".to_string(),
        ));
    }
    rows
}

fn bar() -> String {
    "│".dimmed().to_string()
}

fn kv(key: &str, value: &str) -> String {
    format!("{}  {}{value}", bar(), format!("{key:<10}").dimmed())
}

pub fn render_found(r: &Report, f: &FileFacts, elapsed: Duration, width: usize) -> String {
    let v = verdict(r);
    let tone = match v {
        Verdict::Malicious => Tone::Bad,
        Verdict::Suspicious => Tone::Warn,
        Verdict::Clean => Tone::Good,
    };
    let mut out = vec![
        rail::header(
            &format!("VirusTotal answered ({})", rail::fmt_elapsed(elapsed)),
            tone,
        ),
        bar(),
    ];
    let total = r.total_engines;
    let (word, count, tail) = match v {
        Verdict::Malicious => (
            "MALICIOUS".red().bold().to_string(),
            r.malicious,
            "flag this file",
        ),
        Verdict::Suspicious => (
            "SUSPICIOUS".yellow().bold().to_string(),
            r.suspicious,
            "are unsure about this file",
        ),
        Verdict::Clean => ("CLEAN".green().bold().to_string(), 0, "flag this file"),
    };
    out.push(format!(
        "{}  {word}  {count} of {total} engines {tail}",
        bar()
    ));
    let bw = width.saturating_sub(8).clamp(10, 40);
    let (filled, empty) = detection_bar(count, total, bw);
    let fill = "█".repeat(filled);
    let fill = match v {
        Verdict::Malicious => fill.red().to_string(),
        Verdict::Suspicious => fill.yellow().to_string(),
        Verdict::Clean => fill.green().to_string(),
    };
    out.push(format!("{}  {fill}{}", bar(), "░".repeat(empty).dimmed()));
    out.push(bar());
    out.push(kv(
        "File",
        &format!("{} · {}", sanitize(&f.name), human_size(f.size)),
    ));
    if let Some(t) = &r.type_description {
        out.push(kv("Type", &sanitize(t)));
    }
    out.push(kv("SHA-256", &short_sha(&sanitize(&r.sha256))));
    if !r.names.is_empty() {
        let mut names: Vec<String> = r.names.iter().take(3).map(|n| sanitize(n)).collect();
        if r.names.len() > 3 {
            names.push("…".to_string());
        }
        out.push(kv("Also seen", &names.join(", ")));
    }
    if r.first_seen.is_some() || r.last_seen.is_some() {
        let g = |o: &Option<String>| o.as_deref().map(sanitize).unwrap_or_else(|| "-".into());
        out.push(kv(
            "Seen",
            &format!("first {} · last {}", g(&r.first_seen), g(&r.last_seen)),
        ));
    }
    out.push(bar());
    if v == Verdict::Clean {
        out.push(rail::note(
            "Clean means no engine knows it as bad, not that it's safe.",
        ));
    } else {
        out.push(format!("{}  Top detections", bar()));
        let flagged: Vec<(String, String)> = engine_rows(r)
            .into_iter()
            .filter(|(_, h)| h != "undetected")
            .collect();
        for (label, hint) in flagged.iter().take(4) {
            out.push(format!("{}    {label}  {}", bar(), hint.dimmed()));
        }
        if flagged.len() > 4 {
            out.push(format!(
                "{}    {}",
                bar(),
                format!("+ {} more · choose \"Show all engines\"", flagged.len() - 4).dimmed()
            ));
        }
        out.push(format!(
            "{}  {}",
            bar(),
            format!("virustotal.com/gui/file/{}", sanitize(&r.sha256)).dimmed()
        ));
    }
    out.join("\n")
}

pub fn render_unknown(sha256: &str, elapsed: Duration) -> String {
    [
        rail::header(
            &format!("VirusTotal answered ({})", rail::fmt_elapsed(elapsed)),
            Tone::Neutral,
        ),
        bar(),
        format!(
            "{}  {}  VirusTotal has never seen this file",
            bar(),
            "UNKNOWN".bold()
        ),
        format!(
            "{}  {}{}",
            bar(),
            format!("{:<10}", "SHA-256").dimmed(),
            short_sha(&sanitize(sha256))
        ),
        bar(),
        rail::note("Nothing was uploaded; only the hash left your machine."),
        rail::note("New or targeted files often look like this."),
    ]
    .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virustotal::Detection;
    fn s(x: &str) -> String {
        console::strip_ansi_codes(x).into_owned()
    }

    fn det(e: &str, l: &str, c: &str) -> Detection {
        Detection {
            engine: e.into(),
            label: l.into(),
            category: c.into(),
        }
    }

    fn report(mal: u32, sus: u32, dets: Vec<Detection>) -> Report {
        Report {
            sha256: "ab".repeat(32),
            malicious: mal,
            suspicious: sus,
            undetected: 10,
            total_engines: 72,
            type_description: Some("Win32 EXE".into()),
            names: vec!["a.exe".into()],
            first_seen: Some("2026-01-01".into()),
            last_seen: Some("2026-02-01".into()),
            detections: dets,
            undetected_engines: vec!["Zeta".into()],
        }
    }

    fn facts() -> FileFacts {
        FileFacts {
            name: "invoice.pdf.exe".into(),
            size: 421_888,
        }
    }

    #[test]
    fn bar_rules() {
        assert_eq!(detection_bar(43, 72, 40), (24, 16));
        assert_eq!(detection_bar(1, 72, 40), (1, 39));
        assert_eq!(detection_bar(0, 72, 40), (0, 40));
        assert_eq!(detection_bar(0, 0, 40), (0, 40));
    }

    #[test]
    fn sizes() {
        assert_eq!(human_size(500), "500 B");
        assert_eq!(human_size(421_888), "412 KB");
        assert_eq!(human_size(9_961_472), "9.5 MB");
    }

    #[test]
    fn short_sha_shape() {
        let t = short_sha(&"a".repeat(64));
        assert_eq!(t.chars().count(), 17);
        assert_eq!(t.chars().nth(8), Some('…'));
    }

    #[test]
    fn malicious_layout() {
        let dets = (0..6)
            .map(|i| det(&format!("Eng{i}"), "Trojan.X", "malicious"))
            .collect();
        let r = report(43, 0, dets);
        let out = s(&render_found(&r, &facts(), Duration::from_millis(800), 80));
        assert!(out.contains("MALICIOUS  43 of 72 engines flag this file"));
        assert!(out.contains("File      invoice.pdf.exe · 412 KB"));
        assert_eq!(out.lines().filter(|l| l.contains('●')).count(), 4);
        assert!(out.contains("+ 2 more"));
        assert!(out.contains(&format!("virustotal.com/gui/file/{}", r.sha256)));
    }

    #[test]
    fn found_shortens_sha_but_link_keeps_it_full() {
        let r = report(43, 0, vec![]);
        let out = s(&render_found(&r, &facts(), Duration::ZERO, 80));
        assert!(
            out.contains(&format!("SHA-256   {}", short_sha(&r.sha256))),
            "{out}"
        );
        // The full hash appears once: in the virustotal.com link.
        assert_eq!(out.matches(r.sha256.as_str()).count(), 1, "{out}");
        assert!(out.contains(&format!("virustotal.com/gui/file/{}", r.sha256)));
    }

    #[test]
    fn bar_matches_tag_line_count() {
        let r = report(43, 5, vec![]);
        let out = s(&render_found(&r, &facts(), Duration::ZERO, 80));
        let filled = out.chars().filter(|c| *c == '█').count();
        assert_eq!(filled, 24);
    }

    #[test]
    fn clean_layout() {
        let r = report(0, 0, vec![]);
        let out = s(&render_found(&r, &facts(), Duration::from_secs(1), 80));
        assert!(out.contains("CLEAN  0 of 72"));
        assert!(out.contains("Clean means no engine knows it as bad, not that it's safe."));
        assert!(!out.contains("Top detections"));
    }

    #[test]
    fn unknown_layout() {
        let out = s(&render_unknown(&"c".repeat(64), Duration::from_secs(1)));
        assert!(out.contains("UNKNOWN"));
        assert!(out.contains("only the hash left your machine"));
    }

    #[test]
    fn rail_report_sanitizes_hostile_strings() {
        let bad = "\x1b[31mEVIL\u{202e}x\ny";
        let mut r = report(1, 0, vec![det(bad, bad, "malicious")]);
        r.names = vec![bad.into()];
        r.type_description = Some(bad.into());
        let f = FileFacts {
            name: bad.into(),
            size: 1,
        };
        let raw = render_found(&r, &f, Duration::ZERO, 80);
        assert!(!raw.contains("\x1b[31mEVIL"));
        assert!(!raw.contains('\u{202e}'));
        assert!(!s(&raw).contains("EVIL\u{202e}"));
        assert!(!s(&raw).contains("x\ny"));
    }

    #[test]
    fn engine_rows_are_sanitized() {
        let bad = "E\u{202e}v\nil";
        let mut r = report(
            1,
            1,
            vec![
                det("Sus", "l", "suspicious"),
                det(bad, "lab\nel", "malicious"),
            ],
        );
        r.undetected_engines = vec![bad.into()];
        let rows = engine_rows(&r);
        assert_eq!(rows.len(), 3);
        for (l, h) in &rows {
            assert!(!l.contains('\u{202e}') && !l.contains('\n'));
            assert!(!h.contains('\n'));
        }
        assert_eq!(rows[0].1, "malicious");
        assert_eq!(rows[1].1, "suspicious");
        assert_eq!(rows[2].1, "undetected");
    }
}
