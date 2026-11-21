//! Opening the analyst's shell inside a session folder.

use std::io;
use std::path::Path;
use std::process::{Command, ExitStatus};

/// `$SHELL` when set and non-empty, else `/bin/sh`.
pub fn shell_program(shell_env: Option<&str>) -> String {
    match shell_env {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => "/bin/sh".to_string(),
    }
}

/// Runs the user's shell in `dir`, with `FUUIN_SESSION` set to its absolute
/// path, and waits for it to exit.
pub fn open_in(dir: &Path) -> io::Result<ExitStatus> {
    let abs = std::path::absolute(dir)?;
    let program = shell_program(std::env::var("SHELL").ok().as_deref());
    Command::new(program)
        .current_dir(&abs)
        .env("FUUIN_SESSION", &abs)
        .status()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shell_program_fallback() {
        assert_eq!(shell_program(Some("/bin/zsh")), "/bin/zsh");
        assert_eq!(shell_program(Some("")), "/bin/sh");
        assert_eq!(shell_program(None), "/bin/sh");
    }
}
