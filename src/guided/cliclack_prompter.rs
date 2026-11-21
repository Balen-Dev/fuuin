//! The terminal prompter: `Prompter` on top of cliclack.

use std::io;
use std::path::PathBuf;

use cliclack::{Theme, ThemeState};

use super::file_input::{complete_path, normalize_dropped_path, validate_file};
use super::prompt::{Cancel, Item, Prompter, Validator};
use crate::ui::rail;

const FILE_PLACEHOLDER: &str = "type a path or drop a file here";
const MISMATCH: &str = "The passwords did not match.";

/// cliclack's default look, except that a cancelled prompt keeps the rail
/// open (`│`) instead of closing it with `└  Operation cancelled.`: the
/// guided loop draws its own `└  done`, and Esc in the engine list only
/// goes back.
struct RailTheme;

impl Theme for RailTheme {
    fn format_footer_with_message(&self, state: &ThemeState, message: &str) -> String {
        let line = match state {
            ThemeState::Active => format!("└  {message}"),
            ThemeState::Cancel | ThemeState::Submit => "│".to_string(),
            ThemeState::Error(err) => format!("└  {err}"),
        };
        format!("{}\n", self.bar_color(state).apply_to(line))
    }
}

/// Real prompts on the terminal. Esc and Ctrl-C answer `Cancel`; any other
/// terminal error is shown as a rail error, answers `Cancel`, and marks the
/// prompter failed so the session exits 1.
pub struct ClackPrompter {
    home: PathBuf,
    failed: bool,
}

impl ClackPrompter {
    pub fn new() -> Self {
        cliclack::set_theme(RailTheme);
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/"));
        Self {
            home,
            failed: false,
        }
    }
}

impl Default for ClackPrompter {
    fn default() -> Self {
        Self::new()
    }
}

impl ClackPrompter {
    fn done<T>(&mut self, r: io::Result<T>) -> Result<T, Cancel> {
        r.map_err(|e| {
            if e.kind() != io::ErrorKind::Interrupted {
                println!("{}", rail::error(&e.to_string(), ""));
                self.failed = true;
            }
            Cancel
        })
    }
}

impl Prompter for ClackPrompter {
    fn failed(&self) -> bool {
        self.failed
    }

    fn select(&mut self, prompt: &str, items: &[Item], initial: usize) -> Result<usize, Cancel> {
        if items.is_empty() {
            return Err(Cancel);
        }
        let rows: Vec<(usize, &str, &str)> = items
            .iter()
            .enumerate()
            .map(|(i, it)| (i, it.label.as_str(), it.hint.as_str()))
            .collect();
        self.done(
            cliclack::select(prompt)
                .items(&rows)
                .initial_value(initial.min(items.len() - 1))
                .interact(),
        )
    }

    fn input(
        &mut self,
        prompt: &str,
        default: Option<&str>,
        validate: Validator,
    ) -> Result<String, Cancel> {
        let mut q = cliclack::input(prompt).required(false);
        if let Some(d) = default {
            q = q.default_input(d);
        }
        q = q.validate(move |s: &String| validate(s));
        self.done(q.interact::<String>())
    }

    fn file(&mut self, prompt: &str) -> Result<PathBuf, Cancel> {
        let (h1, h2) = (self.home.clone(), self.home.clone());
        let raw = self.done(
            cliclack::input(prompt)
                .placeholder(FILE_PLACEHOLDER)
                .autocomplete(move |q: &str| complete_path(q, &h1))
                .validate(move |s: &String| validate_file(&normalize_dropped_path(s, &h2)))
                .interact::<String>(),
        )?;
        Ok(normalize_dropped_path(&raw, &self.home))
    }

    fn password(&mut self, prompt: &str, confirm: &str) -> Result<String, Cancel> {
        if confirm.is_empty() {
            return self.done(
                cliclack::password(prompt)
                    .mask('•')
                    .allow_empty()
                    .interact(),
            );
        }
        loop {
            let first = self.done(cliclack::password(prompt).mask('•').interact())?;
            let second = self.done(cliclack::password(confirm).mask('•').interact())?;
            if first == second {
                return Ok(first);
            }
            let _ = cliclack::log::error(MISMATCH);
        }
    }

    fn confirm(&mut self, prompt: &str, default: bool) -> Result<bool, Cancel> {
        self.done(cliclack::confirm(prompt).initial_value(default).interact())
    }

    fn list(&mut self, prompt: &str, rows: &[(String, String)]) -> Result<(), Cancel> {
        if rows.is_empty() {
            return Ok(());
        }
        let items: Vec<(usize, &str, &str)> = rows
            .iter()
            .enumerate()
            .map(|(i, (l, h))| (i, l.as_str(), h.as_str()))
            .collect();
        self.done(
            cliclack::select(prompt)
                .items(&items)
                .filter_mode()
                .max_rows(12)
                .interact(),
        )
        .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use console::strip_ansi_codes as strip;

    #[test]
    fn cancel_keeps_the_rail_open() {
        let t = RailTheme;
        assert_eq!(strip(&t.format_footer(&ThemeState::Cancel)), "│\n");
        assert_eq!(strip(&t.format_footer(&ThemeState::Submit)), "│\n");
        assert_eq!(
            strip(&t.format_footer(&ThemeState::Error("bad".into()))),
            "└  bad\n"
        );
    }

    #[test]
    fn other_errors_print_and_cancel() {
        let mut p = ClackPrompter {
            home: PathBuf::from("/"),
            failed: false,
        };
        let r: io::Result<u8> = Err(io::ErrorKind::Interrupted.into());
        assert_eq!(p.done(r), Err(Cancel));
        assert!(!p.failed(), "Esc/Ctrl-C is not a failure");
        assert_eq!(p.done(Ok(3u8)), Ok(3));
        assert!(!p.failed());
        let r: io::Result<u8> = Err(io::Error::other("tty gone"));
        assert_eq!(p.done(r), Err(Cancel));
        assert!(p.failed(), "a terminal error marks the prompter failed");
    }
}
