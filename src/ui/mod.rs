//! Terminal UI primitives: banner, phase spinners, panels, plain-text fallback.
//!
//! All output is built by `render_*` functions that return strings, so tests
//! never depend on a real terminal. Public wrappers print the result.

pub mod rail;
pub mod report;
pub mod vt_rail;

use std::io::IsTerminal;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use indicatif::{ProgressBar, ProgressStyle};
use owo_colors::OwoColorize;

/// Pure core of [`is_plain`]: `NO_COLOR` set (any value, even empty) or
/// `FUUIN_PLAIN=1` or a non-terminal stdout all mean plain output.
fn plain_from(no_color: Option<&str>, forced: Option<&str>, is_tty: bool) -> bool {
    no_color.is_some() || forced == Some("1") || !is_tty
}

/// True when output must be plain text (no colour, no spinner, no glyphs).
pub fn is_plain() -> bool {
    plain_for(std::io::stdout().is_terminal())
}

/// Like [`is_plain`] but keyed on whether stderr is a terminal.
pub fn is_plain_stderr() -> bool {
    plain_for(std::io::stderr().is_terminal())
}

/// Output style: plain text, the classic styled look, or the guided rail.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Look {
    Plain,
    Styled,
    Rail,
}

static LOOK: OnceLock<Look> = OnceLock::new();

/// Select the look for this process. The first call wins.
pub fn set_look(l: Look) {
    let _ = LOOK.set(l);
}

/// The selected look, else `Plain` when [`is_plain`], else `Styled`.
pub fn look() -> Look {
    LOOK.get().copied().unwrap_or_else(|| {
        if is_plain() {
            Look::Plain
        } else {
            Look::Styled
        }
    })
}

pub fn is_rail() -> bool {
    look() == Look::Rail
}

/// Render a finished phase line for `look`. `elapsed` only shows in `Rail`.
pub fn render_phase_ok_look(
    look: Look,
    label: &str,
    detail: Option<&str>,
    elapsed: Duration,
) -> String {
    match look {
        Look::Plain => render_phase_ok(true, label, detail),
        Look::Styled => render_phase_ok(false, label, detail),
        Look::Rail => rail::phase_ok(label, detail, elapsed),
    }
}

/// Render a note line for `look`.
pub fn render_note_look(look: Look, msg: &str) -> String {
    match look {
        Look::Plain => render_note(true, msg),
        Look::Styled => render_note(false, msg),
        Look::Rail => rail::note(msg),
    }
}

fn plain_for(is_tty: bool) -> bool {
    let no_color = std::env::var_os("NO_COLOR").is_some();
    let forced = std::env::var("FUUIN_PLAIN").ok();
    plain_from(no_color.then_some(""), forced.as_deref(), is_tty)
}

fn indent(text: &str) -> String {
    text.lines()
        .map(|l| format!("  {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

pub(crate) fn render_banner(plain: bool) -> String {
    let version = crate::fuuin_version();
    if plain {
        format!("fuuin {version}\nprivate local malware analysis")
    } else {
        format!(
            "{} {}\n{}",
            "fuuin".bold().cyan(),
            version.dimmed(),
            "private local malware analysis".dimmed()
        )
    }
}

pub(crate) fn render_phase_ok(plain: bool, label: &str, detail: Option<&str>) -> String {
    if plain {
        match detail {
            Some(d) => format!("[ok] {label} ({d})"),
            None => format!("[ok] {label}"),
        }
    } else {
        let base = format!("{} {}", "✔".green(), label.green());
        match detail {
            Some(d) => format!("{base} {}", d.dimmed()),
            None => base,
        }
    }
}

pub(crate) fn render_phase_fail(plain: bool, label: &str, msg: &str, what_to_do: &str) -> String {
    if plain {
        format!("[fail] {label}: {msg}\n{}", indent(what_to_do))
    } else {
        format!(
            "{} {}\n{}",
            "✘".red(),
            format!("{label}: {msg}").red(),
            indent(what_to_do)
        )
    }
}

pub(crate) fn render_error_panel(plain: bool, msg: &str, what_to_do: &str) -> String {
    if plain {
        format!("error: {msg}\n{}", indent(what_to_do))
    } else {
        format!("{} {}\n{}", "error:".red().bold(), msg, indent(what_to_do))
    }
}

pub(crate) fn render_note(plain: bool, msg: &str) -> String {
    if plain {
        format!("note: {msg}")
    } else {
        msg.dimmed().to_string()
    }
}

pub(crate) fn render_success_panel(plain: bool, title: &str, lines: &[String]) -> String {
    let head = if plain {
        title.to_string()
    } else {
        title.green().bold().to_string()
    };
    let mut out = head;
    for l in lines {
        out.push('\n');
        out.push_str(&indent(l));
    }
    out
}

/// Print the banner.
pub fn banner() {
    if is_rail() {
        return;
    }
    println!("{}", render_banner(is_plain()));
}

/// Print a red error line plus an indented what-to-do paragraph.
pub fn error_panel(msg: impl AsRef<str>, what_to_do: impl AsRef<str>) {
    if is_rail() {
        eprintln!("{}", rail::error(msg.as_ref(), what_to_do.as_ref()));
        return;
    }
    eprintln!(
        "{}",
        render_error_panel(is_plain_stderr(), msg.as_ref(), what_to_do.as_ref())
    );
}

/// Print a dim informational line.
pub fn note(msg: impl AsRef<str>) {
    println!("{}", render_note_look(look(), msg.as_ref()));
}

/// Print a green title followed by indented lines.
pub fn success_panel(title: impl AsRef<str>, lines: &[String]) {
    if is_rail() {
        println!("{}", rail::success(title.as_ref(), lines));
        return;
    }
    println!(
        "{}",
        render_success_panel(is_plain(), title.as_ref(), lines)
    );
}

/// One unit of work: a spinner while running, then a check or cross line.
pub struct Phase {
    label: String,
    plain: bool,
    rail: bool,
    started: Instant,
    bar: Option<ProgressBar>,
}

impl Phase {
    pub fn start(label: impl Into<String>) -> Phase {
        let label = label.into();
        let plain = is_plain();
        let rail = is_rail();
        let started = Instant::now();
        let bar = if plain {
            None
        } else {
            let pb = ProgressBar::new_spinner();
            pb.set_style(
                ProgressStyle::with_template(if rail {
                    "│  {spinner:.cyan} {msg}"
                } else {
                    "{spinner:.cyan} {msg}"
                })
                .expect("valid spinner template"),
            );
            pb.set_message(label.clone());
            pb.enable_steady_tick(Duration::from_millis(80));
            Some(pb)
        };
        Phase {
            label,
            plain,
            rail,
            started,
            bar,
        }
    }

    fn clear(&mut self) {
        if let Some(bar) = self.bar.take() {
            bar.finish_and_clear();
        }
    }

    pub fn ok(self) {
        self.finish_ok(None);
    }

    pub fn ok_with(self, detail: impl Into<String>) {
        let d = detail.into();
        self.finish_ok(Some(&d));
    }

    fn finish_ok(mut self, detail: Option<&str>) {
        self.clear();
        if self.rail {
            println!(
                "{}",
                rail::phase_ok(&self.label, detail, self.started.elapsed())
            );
            return;
        }
        println!("{}", render_phase_ok(self.plain, &self.label, detail));
    }

    pub fn fail(mut self, msg: impl Into<String>, what_to_do: impl Into<String>) {
        self.clear();
        if self.rail {
            println!(
                "{}",
                rail::phase_fail(&self.label, &msg.into(), &what_to_do.into())
            );
            return;
        }
        println!(
            "{}",
            render_phase_fail(self.plain, &self.label, &msg.into(), &what_to_do.into())
        );
    }
}

impl Drop for Phase {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_when_no_color_set() {
        assert!(plain_from(Some("1"), None, true));
        assert!(plain_from(Some(""), None, true));
    }

    #[test]
    fn plain_when_not_tty() {
        assert!(plain_from(None, None, false));
    }

    #[test]
    fn plain_when_forced() {
        assert!(plain_from(None, Some("1"), true));
    }

    #[test]
    fn not_plain_on_tty_without_overrides() {
        assert!(!plain_from(None, None, true));
        assert!(!plain_from(None, Some("0"), true));
    }

    #[test]
    fn is_plain_wrapper_does_not_panic() {
        let _ = is_plain();
    }

    #[test]
    fn plain_renders_have_no_escape_bytes() {
        let lines = vec!["a".to_string(), "b".to_string()];
        let all = [
            render_phase_ok(true, "Hashing", None),
            render_phase_ok(true, "Hashing", Some("abc")),
            render_phase_fail(true, "Hashing", "boom", "try again"),
            render_error_panel(true, "boom", "try again"),
            render_success_panel(true, "Done", &lines),
            render_note(true, "hello"),
            render_banner(true),
        ];
        for s in all {
            assert!(!s.contains('\x1b'), "escape in {s:?}");
        }
    }

    #[test]
    fn plain_phase_formats() {
        assert_eq!(render_phase_ok(true, "Hashing", None), "[ok] Hashing");
        assert!(
            render_phase_fail(true, "Hashing", "boom", "fix").starts_with("[fail] Hashing: boom")
        );
    }

    #[test]
    fn fail_contains_message_and_hint() {
        for plain in [true, false] {
            let s = render_phase_fail(plain, "Lookup", "network down", "check your connection");
            assert!(s.contains("network down"));
            assert!(s.contains("check your connection"));
            let e = render_error_panel(plain, "bad thing", "do the thing");
            assert!(e.contains("bad thing") && e.contains("do the thing"));
        }
    }

    #[test]
    fn banner_contains_version() {
        for plain in [true, false] {
            let b = render_banner(plain);
            assert!(b.contains(crate::fuuin_version()));
            assert!(b.contains("private local malware analysis"));
        }
    }

    #[test]
    fn styled_uses_glyphs() {
        assert!(render_phase_ok(false, "X", None).contains('✔'));
        assert!(render_phase_fail(false, "X", "m", "h").contains('✘'));
    }
}
