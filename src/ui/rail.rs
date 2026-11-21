//! Rail renderers: the guided, vertical-rail look. Pure functions returning
//! strings so tests can compare them after stripping ANSI codes.

use std::time::Duration;

use owo_colors::OwoColorize;

/// Colour for a section-header glyph.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Tone {
    Good,
    Warn,
    Bad,
    Neutral,
    Active,
}

/// Format elapsed time: one decimal under 10 s, whole seconds under a
/// minute, else `4m 12s`.
pub fn fmt_elapsed(d: Duration) -> String {
    let secs = d.as_secs_f64();
    if d < Duration::from_secs(1) {
        format!("{}ms", d.as_millis())
    } else if secs < 10.0 {
        format!("{:.1}s", (secs * 10.0).floor() / 10.0)
    } else if secs < 60.0 {
        format!("{}s", d.as_secs())
    } else {
        format!("{}m {}s", d.as_secs() / 60, d.as_secs() % 60)
    }
}

fn hint_lines(prefix: &str, hint: &str) -> String {
    hint.lines()
        .map(|l| format!("{}{prefix}{l}", "│".dimmed()))
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn intro(version: &str) -> String {
    format!(
        "{}  {}  {}",
        "┌".dimmed(),
        "fuuin".black().on_cyan(),
        format!("privacy-first malware analysis · v{version}").dimmed()
    )
}

pub fn answered(prompt: &str, answer: &str) -> String {
    format!(
        "{}  {prompt}\n{}  {}\n{}",
        "◇".green(),
        "│".dimmed(),
        answer.dimmed(),
        "│".dimmed()
    )
}

pub fn header(title: &str, colour: Tone) -> String {
    let glyph = match colour {
        Tone::Good => "◇".green().to_string(),
        Tone::Warn => "◇".yellow().to_string(),
        Tone::Bad => "◇".red().to_string(),
        Tone::Neutral => "◇".dimmed().to_string(),
        Tone::Active => "◇".cyan().to_string(),
    };
    format!("{glyph}  {title}")
}

pub fn phase_ok(label: &str, detail: Option<&str>, elapsed: Duration) -> String {
    let el = fmt_elapsed(elapsed);
    let tail = match detail {
        Some(d) => format!("{d} · {el}"),
        None => el,
    };
    format!(
        "{}  {} {label}  {}",
        "│".dimmed(),
        "✓".green(),
        tail.dimmed()
    )
}

/// Lines 2..N of a multi-line message, on the rail under `prefix`, in red.
fn rest_lines(prefix: &str, rest: &str) -> String {
    rest.lines()
        .map(|l| format!("{}{prefix}{}", "│".dimmed(), l.red()))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Splits a message into its first line and the rest (possibly empty).
fn split_first(msg: &str) -> (&str, &str) {
    msg.split_once('\n').unwrap_or((msg, ""))
}

pub fn phase_fail(label: &str, msg: &str, hint: &str) -> String {
    let (first, rest) = split_first(msg);
    let mut out = format!("{}  {}", "│".dimmed(), format!("■ {label}: {first}").red());
    if !rest.is_empty() {
        out.push('\n');
        out.push_str(&rest_lines("    ", rest));
    }
    if !hint.is_empty() {
        out.push('\n');
        out.push_str(&hint_lines("    ", hint));
    }
    out
}

pub fn note(msg: &str) -> String {
    format!("{}  {}", "│".dimmed(), msg.dimmed())
}

/// A rail line for a caution, yellow like a `Tone::Warn` header.
pub fn warn(msg: &str) -> String {
    format!("{}  {} {}", "│".dimmed(), "⚠".yellow(), msg.yellow())
}

pub fn error(msg: &str, hint: &str) -> String {
    let (first, rest) = split_first(msg);
    let mut out = format!("{}  {}", "■".red(), first.red());
    if !rest.is_empty() {
        out.push('\n');
        out.push_str(&rest_lines("  ", rest));
    }
    if !hint.is_empty() {
        out.push('\n');
        out.push_str(&hint_lines("  ", hint));
    }
    out
}

pub fn success(title: &str, lines: &[String]) -> String {
    let mut out = format!("{}  {}", "◇".green(), title.green());
    for l in lines {
        out.push('\n');
        out.push_str(&format!("{}  {l}", "│".dimmed()));
    }
    out
}

pub fn outro() -> String {
    outro_with("done")
}

/// The closing line with a custom message: `└  <msg>`, dim.
pub fn outro_with(msg: &str) -> String {
    format!("{}  {}", "└".dimmed(), msg.dimmed())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::Look;
    use console::strip_ansi_codes as s;
    use std::time::Duration;

    #[test]
    fn warn_is_a_yellow_rail_line() {
        let w = warn("hello");
        assert_eq!(s(&w), "│  ⚠ hello");
        assert!(w.contains('\x1b'), "{w:?}");
    }

    #[test]
    fn fmt_elapsed_rules() {
        assert_eq!(fmt_elapsed(Duration::ZERO), "0ms");
        assert_eq!(fmt_elapsed(Duration::from_micros(3_700)), "3ms");
        assert_eq!(fmt_elapsed(Duration::from_millis(400)), "400ms");
        assert_eq!(fmt_elapsed(Duration::from_millis(999)), "999ms");
        assert_eq!(fmt_elapsed(Duration::from_millis(1_000)), "1.0s");
        assert_eq!(fmt_elapsed(Duration::from_millis(9_940)), "9.9s");
        assert_eq!(fmt_elapsed(Duration::from_secs(14)), "14s");
        assert_eq!(fmt_elapsed(Duration::from_secs(252)), "4m 12s");
    }

    #[test]
    fn rail_lines_match_glyph_table() {
        assert_eq!(
            s(&phase_ok(
                "MicroVM started",
                None,
                Duration::from_millis(800)
            )),
            "│  ✓ MicroVM started  800ms"
        );
        assert_eq!(
            s(&phase_ok(
                "Computing SHA-256",
                Some("ab12"),
                Duration::from_millis(200)
            )),
            "│  ✓ Computing SHA-256  ab12 · 200ms"
        );
        assert_eq!(
            s(&phase_fail("Lookup", "rate limited", "Wait.\nTry again.")),
            "│  ■ Lookup: rate limited\n│    Wait.\n│    Try again."
        );
        assert_eq!(s(&note("hi")), "│  hi");
        assert_eq!(s(&error("boom", "fix it")), "■  boom\n│  fix it");
        assert_eq!(
            s(&success("Session ended", &["a".into()])),
            "◇  Session ended\n│  a"
        );
        assert_eq!(
            s(&answered("Which file?", "/tmp/x")),
            "◇  Which file?\n│  /tmp/x\n│"
        );
        assert_eq!(s(&header("Verdict", Tone::Good)), "◇  Verdict");
        assert_eq!(s(&outro()), "└  done");
        assert_eq!(s(&outro_with("opening x")), "└  opening x");
        assert!(
            s(&intro("0.1.0")).starts_with("┌  fuuin  privacy-first malware analysis · v0.1.0")
        );
    }

    #[test]
    fn multi_line_messages_stay_on_the_rail() {
        let captured: Vec<String> = (1..=25).map(|i| format!("vm line {i}")).collect();
        let msg =
            crate::sandbox::lima::start_failure_message("exit status: 1", &captured.join("\n"));
        assert_eq!(msg.lines().count(), 21);

        let out = s(&phase_fail("Starting the VM", &msg, "Run fuuin --doctor.")).to_string();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 22, "{out}");
        assert_eq!(
            lines[0],
            "│  ■ Starting the VM: limactl start exited with exit status: 1; last lines:"
        );
        assert_eq!(lines[1], "│    vm line 6");
        assert_eq!(lines[20], "│    vm line 25");
        assert_eq!(lines[21], "│    Run fuuin --doctor.");

        let out = s(&error(&msg, "Run fuuin --doctor.")).to_string();
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 22, "{out}");
        assert_eq!(
            lines[0],
            "■  limactl start exited with exit status: 1; last lines:"
        );
        assert_eq!(lines[1], "│  vm line 6");
        assert_eq!(lines[20], "│  vm line 25");
        assert_eq!(lines[21], "│  Run fuuin --doctor.");

        // No hint: the message lines still stay on the rail.
        assert_eq!(s(&error("a\nb", "")), "■  a\n│  b");
        assert_eq!(s(&phase_fail("L", "a\nb", "")), "│  ■ L: a\n│    b");
    }

    #[test]
    fn look_renderers_keep_plain_text() {
        assert_eq!(
            crate::ui::render_phase_ok_look(Look::Plain, "X", None, Duration::ZERO),
            "[ok] X"
        );
        assert_eq!(crate::ui::render_note_look(Look::Plain, "m"), "note: m");
    }
}
