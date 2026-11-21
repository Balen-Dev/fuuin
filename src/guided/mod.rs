//! Guided mode: the rail and the menu, shown only when the TTY gate passes.

pub mod cliclack_prompter;
pub mod file_input;
pub mod menus;
pub mod prompt;
pub mod settings;

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use indicatif::{ProgressBar, ProgressStyle};

use owo_colors::OwoColorize;

use crate::check::{self, CheckResult};
use crate::sandbox::front::{self, SandboxOutcome, SandboxQuestions, SandboxRequest};
use crate::sandbox::runner::install_stop_handlers;
use crate::ui::rail::{self, Tone};
use crate::ui::report::sanitize;
use crate::ui::{self, Look, vt_rail};
use crate::virustotal::Report;

use cliclack_prompter::ClackPrompter;
use menus::{Action, Next};
use prompt::{Cancel, Item, Prompter, Validator};
use settings::GuidedQuestions;

/// The rail and menu are shown only when stdin, stdout and stderr are all
/// terminals (the prompts are drawn on stderr), plain output is not forced,
/// and `--json` is not set.
pub fn gate(stdin_tty: bool, stdout_tty: bool, stderr_tty: bool, plain: bool, json: bool) -> bool {
    stdin_tty && stdout_tty && stderr_tty && !plain && !json
}

/// Where guided mode begins: the menu, or straight into a flag-given action.
#[derive(Debug, Clone)]
pub enum Start {
    Menu,
    Check {
        file: PathBuf,
        vt_key: Option<String>,
    },
    Sandbox(SandboxRequest),
    Doctor,
}

/// What the guided loop can do; faked in tests.
pub trait Actions {
    fn check(&mut self, file: &Path, key: &str, cancel: &AtomicBool) -> CheckResult;
    fn sandbox(&mut self, req: &SandboxRequest, q: &mut dyn SandboxQuestions) -> SandboxOutcome;
    fn doctor(&mut self) -> ExitCode;
}

/// The real actions. `stop` is the process stop flag set by SIGINT/SIGTERM/
/// SIGHUP; a check clears it first and stops when it is set again.
pub struct RealActions {
    pub stop: &'static AtomicBool,
}

impl Actions for RealActions {
    fn check(&mut self, file: &Path, key: &str, cancel: &AtomicBool) -> CheckResult {
        if cancel.load(Ordering::SeqCst) {
            return CheckResult::Cancelled;
        }
        self.stop.store(false, Ordering::SeqCst);
        // A transient spinner on the rail; cleared so it leaves no line.
        let spin = ProgressBar::new_spinner();
        spin.set_style(
            ProgressStyle::with_template("│  {spinner:.cyan} {msg}")
                .expect("valid spinner template"),
        );
        spin.set_message(if key.is_empty() {
            "Hashing"
        } else {
            "Checking with VirusTotal"
        });
        spin.enable_steady_tick(Duration::from_millis(80));
        let r = check::lookup_file(file, key, self.stop);
        spin.finish_and_clear();
        r
    }
    fn sandbox(&mut self, req: &SandboxRequest, q: &mut dyn SandboxQuestions) -> SandboxOutcome {
        front::run_sandbox_with(req, q)
    }
    fn doctor(&mut self) -> ExitCode {
        crate::doctor::run_doctor()
    }
}

const ASK_ACTION: &str = "What do you want to do?";
const ASK_FILE: &str = "Which file?";
const ASK_NEXT: &str = "What next?";
const ASK_KEY: &str = "VirusTotal API key";
const KEEP_KEY: &str = "To keep it, add to your shell profile: export FUUIN_VT_API_KEY=…";
const NO_KEY: &str = "No VirusTotal key, so only the hash was computed. Get a free key at \
                      virustotal.com (your profile, API key).";

/// One screen of the loop.
enum State {
    Menu,
    AskFile(Action),
    Check(PathBuf),
    Sandbox(SandboxRequest),
    Doctor,
    AfterCheck {
        file: PathBuf,
        items: Vec<(Next, Item)>,
    },
    AfterSandbox(SandboxRequest),
    AfterDoctor,
}

/// Wraps the prompter to remember whether the user left at a question.
struct Tracking<'a> {
    inner: &'a mut dyn Prompter,
    cancelled: bool,
}

impl Tracking<'_> {
    fn track<T>(&mut self, r: Result<T, Cancel>) -> Result<T, Cancel> {
        if r.is_err() {
            self.cancelled = true;
        }
        r
    }
}

impl Prompter for Tracking<'_> {
    fn select(&mut self, prompt: &str, items: &[Item], initial: usize) -> Result<usize, Cancel> {
        let r = self.inner.select(prompt, items, initial);
        self.track(r)
    }
    fn input(
        &mut self,
        prompt: &str,
        default: Option<&str>,
        validate: Validator,
    ) -> Result<String, Cancel> {
        let r = self.inner.input(prompt, default, validate);
        self.track(r)
    }
    fn file(&mut self, prompt: &str) -> Result<PathBuf, Cancel> {
        let r = self.inner.file(prompt);
        self.track(r)
    }
    fn password(&mut self, prompt: &str, confirm: &str) -> Result<String, Cancel> {
        let r = self.inner.password(prompt, confirm);
        self.track(r)
    }
    fn confirm(&mut self, prompt: &str, default: bool) -> Result<bool, Cancel> {
        let r = self.inner.confirm(prompt, default);
        self.track(r)
    }
    fn list(&mut self, prompt: &str, rows: &[(String, String)]) -> Result<(), Cancel> {
        let r = self.inner.list(prompt, rows);
        self.track(r)
    }
    fn failed(&self) -> bool {
        self.inner.failed()
    }
}

fn non_empty(s: Option<&str>) -> Option<String> {
    s.map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string)
}

fn blank_request(file: PathBuf) -> SandboxRequest {
    SandboxRequest {
        file,
        net: None,
        root_password: None,
        user: None,
        hostname: None,
        lived_in: false,
        cpus: None,
        mem: None,
        disk: None,
        verbose: false,
    }
}

fn action_label(a: Action) -> String {
    menus::action_items()
        .into_iter()
        .find(|(x, _)| *x == a)
        .map(|(_, i)| i.label)
        .unwrap_or_default()
}

fn term_width() -> usize {
    console::Term::stdout()
        .size_checked()
        .map(|(_, w)| w as usize)
        .unwrap_or(80)
}

/// The guided loop's session: what it remembers between actions.
struct Session<'a> {
    p: &'a mut dyn Prompter,
    a: &'a mut dyn Actions,
    out: &'a mut dyn Write,
    /// The VirusTotal key for this process; never written to disk.
    key: Option<String>,
    checked: HashSet<PathBuf>,
    last_report: Option<Report>,
    last_code: Option<ExitCode>,
}

impl Session<'_> {
    fn put(&mut self, s: &str) {
        let _ = writeln!(self.out, "{s}");
        let _ = self.out.flush();
    }

    fn pick(&mut self, prompt: &str, items: &[(Next, Item)]) -> Result<Next, Cancel> {
        let rows: Vec<Item> = items.iter().map(|(_, i)| i.clone()).collect();
        let i = self.p.select(prompt, &rows, 0)?;
        Ok(items.get(i).map(|(n, _)| *n).unwrap_or(Next::Quit))
    }

    /// Runs one screen; `Err(Cancel)` means leave.
    fn step(&mut self, state: State) -> Result<State, Cancel> {
        match state {
            State::Menu => {
                let items = menus::action_items();
                let rows: Vec<Item> = items.iter().map(|(_, i)| i.clone()).collect();
                let i = self.p.select(ASK_ACTION, &rows, 0)?;
                match items.get(i).map(|(a, _)| *a).unwrap_or(Action::Quit) {
                    Action::Check => Ok(State::AskFile(Action::Check)),
                    Action::Sandbox => Ok(State::AskFile(Action::Sandbox)),
                    Action::Doctor => Ok(State::Doctor),
                    Action::Quit => Err(Cancel),
                }
            }
            State::AskFile(action) => {
                let file = self.p.file(ASK_FILE)?;
                Ok(match action {
                    Action::Sandbox => State::Sandbox(blank_request(file)),
                    _ => State::Check(file),
                })
            }
            State::Check(file) => self.check(file),
            State::Sandbox(req) => self.sandbox(req),
            State::Doctor => {
                self.last_code = Some(self.a.doctor());
                Ok(State::AfterDoctor)
            }
            State::AfterCheck { file, items } => match self.pick(ASK_NEXT, &items)? {
                Next::Sandbox => Ok(State::Sandbox(blank_request(file))),
                Next::ShowEngines => {
                    if let Some(r) = &self.last_report {
                        let title = format!(
                            "All {} engines · type to filter · esc back",
                            r.total_engines
                        );
                        let rows = vt_rail::engine_rows(r);
                        // A pick or Esc both go back to "What next?".
                        let _ = self.p.list(&title, &rows);
                    }
                    Ok(State::AfterCheck { file, items })
                }
                Next::CheckAnother => Ok(State::AskFile(Action::Check)),
                _ => Err(Cancel),
            },
            State::AfterSandbox(req) => {
                let items = menus::next_after_sandbox(self.checked.contains(&req.file));
                match self.pick(ASK_NEXT, &items)? {
                    Next::SandboxAgain => Ok(State::Sandbox(req)),
                    Next::CheckThis => Ok(State::Check(req.file)),
                    Next::CheckAnother => Ok(State::AskFile(Action::Check)),
                    _ => Err(Cancel),
                }
            }
            State::AfterDoctor => match self.pick(ASK_NEXT, &menus::next_after_doctor())? {
                Next::Menu => Ok(State::Menu),
                _ => Err(Cancel),
            },
        }
    }

    fn check(&mut self, file: PathBuf) -> Result<State, Cancel> {
        let key = match &self.key {
            Some(k) => k.clone(),
            None => {
                // An empty confirm prompt means: ask once, no repeat.
                let k = self.p.password(ASK_KEY, "")?;
                let k = k.trim().to_string();
                if !k.is_empty() {
                    self.put(&rail::note(KEEP_KEY));
                    self.key = Some(k.clone());
                }
                k
            }
        };
        let cancel = AtomicBool::new(false);
        let started = Instant::now();
        let result = self.a.check(&file, &key, &cancel);
        let (found, unknown) = match result {
            CheckResult::Found {
                report,
                facts,
                elapsed,
            } => {
                self.put(&vt_rail::render_found(
                    &report,
                    &facts,
                    elapsed,
                    term_width(),
                ));
                self.checked.insert(file.clone());
                self.last_report = Some(report);
                self.last_code = Some(ExitCode::SUCCESS);
                (true, false)
            }
            CheckResult::Unknown { sha256, elapsed } => {
                self.put(&vt_rail::render_unknown(&sha256, elapsed));
                self.checked.insert(file.clone());
                self.last_report = None;
                self.last_code = Some(ExitCode::SUCCESS);
                (false, true)
            }
            CheckResult::HashOnly { sha256 } => {
                let line = rail::phase_ok(
                    "Computing SHA-256",
                    Some(&sanitize(&sha256)),
                    started.elapsed(),
                );
                self.put(&line);
                self.put(&rail::note(NO_KEY));
                self.last_report = None;
                self.last_code = Some(ExitCode::SUCCESS);
                (false, false)
            }
            CheckResult::Failed { sha256, msg, hint } => {
                // The hash was computed locally before the lookup failed;
                // the hints (e.g. HINT_NETWORK) point at it, so show it.
                if let Some(h) = &sha256 {
                    self.put(&rail::phase_ok(
                        "Computing SHA-256",
                        Some(&sanitize(h)),
                        started.elapsed(),
                    ));
                }
                self.put(&rail::error(&sanitize(&msg), &sanitize(&hint)));
                if hint == check::HINT_BAD_KEY {
                    // A rejected key is forgotten, so the next check asks again.
                    self.key = None;
                }
                self.last_report = None;
                self.last_code = Some(ExitCode::from(1));
                (false, false)
            }
            CheckResult::Cancelled => {
                self.put(&rail::note("Cancelled."));
                self.last_report = None;
                self.last_code = Some(ExitCode::SUCCESS);
                (false, false)
            }
        };
        self.put(&"│".dimmed().to_string());
        Ok(State::AfterCheck {
            file,
            items: menus::next_after_check(found, unknown),
        })
    }

    fn sandbox(&mut self, req: SandboxRequest) -> Result<State, Cancel> {
        self.put(&rail::header("Preparing the sandbox", Tone::Active));
        let mut tp = Tracking {
            inner: &mut *self.p,
            cancelled: false,
        };
        let outcome = {
            let mut q = GuidedQuestions {
                p: &mut tp,
                out: &mut *self.out,
            };
            self.a.sandbox(&req, &mut q)
        };
        if tp.cancelled {
            return Err(Cancel);
        }
        self.last_code = Some(outcome.code);
        self.put(&"│".dimmed().to_string());
        Ok(State::AfterSandbox(req))
    }
}

/// The guided loop: intro, the prefilled steps, actions and "What next?",
/// until the user quits or leaves at a question. Returns 1 if a prompt
/// failed (a terminal error, not Esc), else `SUCCESS` if no action ran,
/// else the last action's exit code.
pub fn run_with(
    start: Start,
    p: &mut dyn Prompter,
    a: &mut dyn Actions,
    out: &mut dyn Write,
    env_key: Option<String>,
) -> ExitCode {
    let mut s = Session {
        p,
        a,
        out,
        key: non_empty(env_key.as_deref()),
        checked: HashSet::new(),
        last_report: None,
        last_code: None,
    };
    s.put(&rail::intro(env!("CARGO_PKG_VERSION")));
    s.put(&"│".dimmed().to_string());
    let mut state = match start {
        Start::Menu => State::Menu,
        Start::Check { file, vt_key } => {
            if let Some(k) = non_empty(vt_key.as_deref()) {
                s.key = Some(k);
            }
            s.put(&rail::answered(ASK_ACTION, &action_label(Action::Check)));
            s.put(&rail::answered(
                ASK_FILE,
                &sanitize(&file.display().to_string()),
            ));
            State::Check(file)
        }
        Start::Sandbox(req) => {
            s.put(&rail::answered(ASK_ACTION, &action_label(Action::Sandbox)));
            s.put(&rail::answered(
                ASK_FILE,
                &sanitize(&req.file.display().to_string()),
            ));
            State::Sandbox(req)
        }
        Start::Doctor => {
            s.put(&rail::answered(ASK_ACTION, &action_label(Action::Doctor)));
            State::Doctor
        }
    };
    while let Ok(next) = s.step(state) {
        state = next;
    }
    s.put(&rail::outro());
    if s.p.failed() {
        return ExitCode::from(1);
    }
    s.last_code.unwrap_or(ExitCode::SUCCESS)
}

/// Runs guided mode on the terminal.
pub fn run(start: Start) -> ExitCode {
    ui::set_look(Look::Rail);
    let stop = install_stop_handlers();
    let flag = match &start {
        Start::Check { vt_key, .. } => vt_key.clone(),
        _ => None,
    };
    let env_key = check::resolve_key(flag.as_deref());
    let mut p = ClackPrompter::new();
    let mut a = RealActions { stop };
    let mut out = std::io::stdout();
    run_with(start, &mut p, &mut a, &mut out, env_key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::NetChoice;
    use crate::sandbox::front::Resources;
    use crate::virustotal::Report;
    use console::strip_ansi_codes as strip;
    use prompt::{Answer, Scripted};
    use std::collections::VecDeque;
    use std::time::Duration;

    const PW: &str = "Root password for the sandbox (used for su inside it)";

    #[derive(Default)]
    struct FakeActions {
        results: VecDeque<CheckResult>,
        checks: Vec<(PathBuf, String)>,
        /// (request after settings, net, password) per sandbox run.
        sandboxes: Vec<(SandboxRequest, NetChoice, String)>,
        doctors: usize,
    }

    impl Actions for FakeActions {
        fn check(&mut self, file: &Path, key: &str, _cancel: &AtomicBool) -> CheckResult {
            self.checks.push((file.to_path_buf(), key.to_string()));
            self.results.pop_front().unwrap_or(CheckResult::Unknown {
                sha256: "ab".repeat(32),
                elapsed: Duration::from_millis(300),
            })
        }
        fn sandbox(
            &mut self,
            req: &SandboxRequest,
            q: &mut dyn SandboxQuestions,
        ) -> SandboxOutcome {
            let failed = SandboxOutcome {
                code: ExitCode::FAILURE,
                elapsed: Duration::ZERO,
                clean: false,
            };
            let mut r = req.clone();
            let defaults = Resources {
                cpus: 2,
                mem_mib: 2048,
                disk_gib: 16,
            };
            if q.settings(&mut r, defaults).is_err() {
                return failed;
            }
            let Ok(net) = q.net(r.net) else { return failed };
            let Ok(pw) = q.password(r.root_password.as_deref()) else {
                return failed;
            };
            self.sandboxes.push((r, net, pw));
            SandboxOutcome {
                code: ExitCode::SUCCESS,
                elapsed: Duration::from_secs(5),
                clean: true,
            }
        }
        fn doctor(&mut self) -> ExitCode {
            self.doctors += 1;
            ExitCode::SUCCESS
        }
    }

    fn sreq(file: &str) -> SandboxRequest {
        SandboxRequest {
            file: PathBuf::from(file),
            net: None,
            root_password: None,
            user: None,
            hostname: None,
            lived_in: false,
            cpus: None,
            mem: None,
            disk: None,
            verbose: false,
        }
    }

    fn drive(
        start: Start,
        answers: Vec<Answer>,
        a: &mut FakeActions,
        env_key: Option<&str>,
    ) -> (ExitCode, Vec<String>, String) {
        let mut p = Scripted::new(answers);
        let mut out = Vec::new();
        let code = run_with(start, &mut p, a, &mut out, env_key.map(String::from));
        assert!(p.answers.is_empty(), "unused answers: {:?}", p.answers);
        let text = strip(&String::from_utf8(out).unwrap()).to_string();
        (code, p.asked, text)
    }

    #[test]
    fn esc_at_first_question_exits_zero() {
        let mut a = FakeActions::default();
        let (code, asked, out) = drive(Start::Menu, vec![Answer::Cancel], &mut a, None);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(asked, vec!["What do you want to do?"]);
        assert!(out.trim_end().ends_with("└  done"), "{out}");
        assert!(out.starts_with("┌  fuuin"), "{out}");
        assert!(a.checks.is_empty() && a.sandboxes.is_empty() && a.doctors == 0);
    }

    #[test]
    fn prompter_failure_exits_one() {
        let mut a = FakeActions::default();
        let (code, asked, out) = drive(Start::Menu, vec![Answer::Fail], &mut a, None);
        assert_eq!(code, ExitCode::from(1));
        assert_eq!(asked, vec!["What do you want to do?"]);
        assert!(out.trim_end().ends_with("└  done"), "{out}");
    }

    #[test]
    fn prompter_failure_after_an_action_still_exits_one() {
        let mut a = FakeActions::default();
        let start = Start::Check {
            file: PathBuf::from("/tmp/f"),
            vt_key: Some("k".into()),
        };
        let (code, _, _) = drive(start, vec![Answer::Fail], &mut a, None);
        assert_eq!(code, ExitCode::from(1));
    }

    #[test]
    fn check_flag_prefills_and_shows_next() {
        let mut a = FakeActions::default();
        let start = Start::Check {
            file: PathBuf::from("/tmp/invoice.pdf.exe"),
            vt_key: Some("k".into()),
        };
        // Unknown → [Sandbox, CheckAnother, Quit].
        let (code, asked, out) = drive(start, vec![Answer::Pick(2)], &mut a, None);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(asked, vec!["What next?"]);
        assert!(
            out.contains("◇  What do you want to do?\n│  Check a file"),
            "{out}"
        );
        assert!(
            out.contains("◇  Which file?\n│  /tmp/invoice.pdf.exe"),
            "{out}"
        );
        assert!(out.contains("VirusTotal has never seen this file"), "{out}");
        assert_eq!(
            a.checks,
            vec![(PathBuf::from("/tmp/invoice.pdf.exe"), "k".to_string())]
        );
    }

    #[test]
    fn flag_given_file_names_are_sanitized() {
        let bad = "/tmp/\x1b[31mEVIL\u{202e}exe.pdf\nx";
        let mut a = FakeActions::default();
        let start = Start::Check {
            file: PathBuf::from(bad),
            vt_key: Some("k".into()),
        };
        let mut p = Scripted::new(vec![Answer::Pick(2)]);
        let mut out = Vec::new();
        let _ = run_with(start, &mut p, &mut a, &mut out, None);
        let raw = String::from_utf8(out).unwrap();
        assert!(!raw.contains("\x1b[31mEVIL"), "{raw:?}");
        assert!(!raw.contains('\u{202e}'), "{raw:?}");
        assert!(raw.contains("pdf\u{FFFD}x"), "{raw:?}");

        let mut a = FakeActions::default();
        let answers = vec![Answer::Text("pw".into()), Answer::Pick(3)];
        let mut r = sreq(bad);
        r.net = Some(NetChoice::Off);
        r.user = Some("u".into());
        r.hostname = Some("h".into());
        r.cpus = Some(2);
        r.mem = Some("2G".into());
        r.disk = Some("16G".into());
        r.lived_in = true;
        r.verbose = true;
        let mut p = Scripted::new(answers);
        let mut out = Vec::new();
        let _ = run_with(Start::Sandbox(r), &mut p, &mut a, &mut out, None);
        let raw = String::from_utf8(out).unwrap();
        assert!(!raw.contains("\x1b[31mEVIL"), "{raw:?}");
        assert!(!raw.contains('\u{202e}'), "{raw:?}");
    }

    #[test]
    fn env_key_is_used_without_asking() {
        let mut a = FakeActions::default();
        let start = Start::Check {
            file: PathBuf::from("/tmp/f"),
            vt_key: None,
        };
        let (_, asked, _) = drive(start, vec![Answer::Pick(2)], &mut a, Some("envk"));
        assert_eq!(asked, vec!["What next?"]);
        assert_eq!(a.checks[0].1, "envk");
    }

    #[test]
    fn key_asked_once_per_process() {
        let mut a = FakeActions::default();
        let answers = vec![
            Answer::Pick(0),
            Answer::Path("/tmp/a".into()),
            Answer::Text("abc".into()),
            Answer::Pick(1), // CheckAnother
            Answer::Path("/tmp/b".into()),
            Answer::Pick(2), // Quit
        ];
        let (code, asked, out) = drive(Start::Menu, answers, &mut a, None);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            asked.iter().filter(|s| *s == "VirusTotal API key").count(),
            1
        );
        assert_eq!(
            asked,
            vec![
                "What do you want to do?",
                "Which file?",
                "VirusTotal API key",
                "What next?",
                "Which file?",
                "What next?",
            ]
        );
        assert!(a.checks.iter().all(|(_, k)| k == "abc"));
        assert_eq!(a.checks.len(), 2);
        assert!(
            out.contains("To keep it, add to your shell profile: export FUUIN_VT_API_KEY=…"),
            "{out}"
        );
        assert!(!out.contains("abc"), "the key must never be echoed: {out}");
    }

    #[test]
    fn empty_key_hashes_only_and_asks_again() {
        let mut a = FakeActions::default();
        a.results.push_back(CheckResult::HashOnly {
            sha256: "cd".repeat(32),
        });
        let answers = vec![
            Answer::Pick(0),
            Answer::Path("/tmp/a".into()),
            Answer::Text("".into()),
            Answer::Pick(1), // CheckAnother
            Answer::Path("/tmp/b".into()),
            Answer::Cancel, // at the key prompt again: leave
        ];
        let (code, asked, out) = drive(Start::Menu, answers, &mut a, None);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            asked.iter().filter(|s| *s == "VirusTotal API key").count(),
            2
        );
        assert_eq!(a.checks, vec![(PathBuf::from("/tmp/a"), String::new())]);
        assert!(out.contains(&"cd".repeat(32)), "{out}");
        assert!(out.trim_end().ends_with("└  done"));
    }

    #[test]
    fn exit_code_is_last_action() {
        let mut a = FakeActions::default();
        a.results.push_back(CheckResult::Failed {
            sha256: None,
            msg: "key rejected".into(),
            hint: "Check the key.".into(),
        });
        let start = Start::Check {
            file: PathBuf::from("/tmp/f"),
            vt_key: Some("k".into()),
        };
        // Failed → [Sandbox, CheckAnother, Quit].
        let (code, asked, out) = drive(start, vec![Answer::Pick(2)], &mut a, None);
        assert_eq!(code, ExitCode::from(1));
        assert_eq!(asked, vec!["What next?"]);
        assert!(out.contains("■  key rejected\n│  Check the key."), "{out}");
    }

    #[test]
    fn failure_with_hash_still_shows_the_hash() {
        let mut a = FakeActions::default();
        a.results.push_back(CheckResult::Failed {
            sha256: Some("ab".repeat(32)),
            msg: "network down".into(),
            hint: check::HINT_NETWORK.into(),
        });
        let start = Start::Check {
            file: PathBuf::from("/tmp/f"),
            vt_key: Some("k".into()),
        };
        let (code, _, out) = drive(start, vec![Answer::Pick(2)], &mut a, None);
        assert_eq!(code, ExitCode::from(1));
        let hash_at = out
            .find(&format!("│  ✓ Computing SHA-256  {}", "ab".repeat(32)))
            .unwrap_or_else(|| panic!("hash line missing: {out}"));
        let err_at = out.find("■  network down").expect("error line");
        assert!(hash_at < err_at, "the hash comes before the error: {out}");
    }

    #[test]
    fn rejected_key_is_forgotten_and_asked_again() {
        let mut a = FakeActions::default();
        a.results.push_back(CheckResult::Failed {
            sha256: Some("ab".repeat(32)),
            msg: "key rejected".into(),
            hint: check::HINT_BAD_KEY.into(),
        });
        let answers = vec![
            Answer::Pick(0),
            Answer::Path("/tmp/a".into()),
            Answer::Pick(1), // Failed → [Sandbox, CheckAnother, Quit]: CheckAnother
            Answer::Path("/tmp/b".into()),
            Answer::Text("good".into()),
            Answer::Pick(2), // Quit
        ];
        let (code, asked, out) = drive(Start::Menu, answers, &mut a, Some("envk"));
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            asked,
            vec![
                "What do you want to do?",
                "Which file?",
                "What next?",
                "Which file?",
                "VirusTotal API key",
                "What next?",
            ]
        );
        assert_eq!(
            a.checks,
            vec![
                (PathBuf::from("/tmp/a"), "envk".to_string()),
                (PathBuf::from("/tmp/b"), "good".to_string()),
            ]
        );
        assert!(out.contains("■  key rejected"), "{out}");
    }

    #[test]
    fn other_failures_keep_the_key() {
        let mut a = FakeActions::default();
        a.results.push_back(CheckResult::Failed {
            sha256: Some("ab".repeat(32)),
            msg: "rate limited".into(),
            hint: "Wait a bit.".into(),
        });
        let answers = vec![
            Answer::Pick(1), // CheckAnother
            Answer::Path("/tmp/b".into()),
            Answer::Pick(2), // Quit
        ];
        let start = Start::Check {
            file: PathBuf::from("/tmp/a"),
            vt_key: Some("k".into()),
        };
        let (_, asked, _) = drive(start, answers, &mut a, None);
        assert!(
            !asked.iter().any(|s| s == "VirusTotal API key"),
            "{asked:?}"
        );
        assert!(a.checks.iter().all(|(_, k)| k == "k"));
    }

    #[test]
    fn cancel_during_check_returns_to_menu() {
        let mut a = FakeActions::default();
        a.results.push_back(CheckResult::Cancelled);
        let start = Start::Check {
            file: PathBuf::from("/tmp/f"),
            vt_key: Some("k".into()),
        };
        let (code, asked, out) = drive(start, vec![Answer::Cancel], &mut a, None);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(asked, vec!["What next?"]);
        assert!(out.contains("│  Cancelled."), "{out}");
    }

    #[test]
    fn show_engines_returns_to_same_menu() {
        let mut a = FakeActions::default();
        a.results.push_back(CheckResult::Found {
            report: Report {
                sha256: "ef".repeat(32),
                malicious: 1,
                suspicious: 0,
                undetected: 1,
                total_engines: 2,
                type_description: None,
                names: vec![],
                first_seen: None,
                last_seen: None,
                detections: vec![],
                undetected_engines: vec!["EngineB".into()],
            },
            facts: crate::ui::vt_rail::FileFacts {
                name: "f".into(),
                size: 3,
            },
            elapsed: Duration::from_millis(1200),
        });
        let start = Start::Check {
            file: PathBuf::from("/tmp/f"),
            vt_key: Some("k".into()),
        };
        // Found → [Sandbox, ShowEngines, CheckAnother, Quit].
        let answers = vec![
            Answer::Pick(1),
            Answer::Cancel, // esc back from the list
            Answer::Pick(3),
        ];
        let (code, asked, _) = drive(start, answers, &mut a, None);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(
            asked,
            vec![
                "What next?",
                "All 2 engines · type to filter · esc back",
                "What next?"
            ]
        );
    }

    #[test]
    fn sandbox_all_flags_asks_only_password() {
        let mut r = sreq("/tmp/s");
        r.net = Some(NetChoice::Off);
        r.user = Some("bob".into());
        r.hostname = Some("web-1".into());
        r.lived_in = true;
        r.cpus = Some(2);
        r.mem = Some("2G".into());
        r.disk = Some("16G".into());
        r.verbose = true;
        let mut a = FakeActions::default();
        // After a sandbox: [SandboxAgain, CheckThis, CheckAnother, Quit].
        let answers = vec![Answer::Text("pw".into()), Answer::Pick(3)];
        let (code, asked, out) = drive(Start::Sandbox(r), answers, &mut a, None);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(asked, vec![PW, "What next?"]);
        assert!(out.contains("◇  Which file?\n│  /tmp/s"), "{out}");
        assert!(out.contains("Preparing the sandbox"), "{out}");
        assert_eq!(a.sandboxes.len(), 1);
        assert_eq!(a.sandboxes[0].2, "pw");
    }

    #[test]
    fn sandbox_defaults_still_asks_password() {
        let mut a = FakeActions::default();
        let answers = vec![Answer::Pick(0), Answer::Text("pw".into()), Answer::Pick(3)];
        let (_, asked, _) = drive(Start::Sandbox(sreq("/tmp/s")), answers, &mut a, None);
        assert_eq!(asked, vec!["Settings", PW, "What next?"]);
        assert_eq!(a.sandboxes[0].1, NetChoice::Off);
    }

    #[test]
    fn customize_skips_flagged_settings() {
        let mut r = sreq("/tmp/s");
        r.hostname = Some("web-1".into());
        let mut a = FakeActions::default();
        let answers = vec![
            Answer::Pick(1), // Customize
            Answer::Yes(false),
            Answer::Text("".into()),
            Answer::Yes(false),
            Answer::Text("2".into()),
            Answer::Text("2048M".into()),
            Answer::Text("16G".into()),
            Answer::Yes(false),
            Answer::Text("pw".into()),
            Answer::Pick(3),
        ];
        let (_, asked, out) = drive(Start::Sandbox(r), answers, &mut a, None);
        assert!(!asked.iter().any(|s| s == "Hostname"), "{asked:?}");
        assert!(asked.iter().any(|s| s == "User name"), "{asked:?}");
        assert!(out.contains("◇  Hostname\n│  web-1"), "{out}");
        assert_eq!(a.sandboxes[0].0.hostname.as_deref(), Some("web-1"));
    }

    #[test]
    fn cancel_at_password_leaves() {
        let mut a = FakeActions::default();
        let answers = vec![Answer::Pick(0), Answer::Cancel];
        let (code, asked, out) = drive(Start::Sandbox(sreq("/tmp/s")), answers, &mut a, None);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(asked, vec!["Settings", PW]);
        assert!(out.trim_end().ends_with("└  done"), "{out}");
        assert!(a.sandboxes.is_empty());
    }

    #[test]
    fn sandbox_again_reruns() {
        let mut a = FakeActions::default();
        let answers = vec![
            Answer::Pick(0),
            Answer::Text("pw".into()),
            Answer::Pick(0), // SandboxAgain
            Answer::Pick(0),
            Answer::Text("pw2".into()),
            Answer::Pick(3), // Quit
        ];
        let (code, _, _) = drive(Start::Sandbox(sreq("/tmp/s")), answers, &mut a, None);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(a.sandboxes.len(), 2);
        assert_eq!(a.sandboxes[1].2, "pw2");
    }

    #[test]
    fn check_this_after_sandbox_then_menu_hides_it() {
        let mut a = FakeActions::default();
        let answers = vec![
            Answer::Pick(0),
            Answer::Text("pw".into()),
            Answer::Pick(1), // CheckThis
            Answer::Pick(0), // Open it in the sandbox
            Answer::Pick(0),
            Answer::Text("pw".into()),
            Answer::Pick(2), // [SandboxAgain, CheckAnother, Quit] → Quit
        ];
        let (_, _, _) = drive(Start::Sandbox(sreq("/tmp/s")), answers, &mut a, Some("k"));
        assert_eq!(a.checks, vec![(PathBuf::from("/tmp/s"), "k".to_string())]);
        assert_eq!(a.sandboxes.len(), 2);
    }

    #[test]
    fn doctor_then_menu_then_quit() {
        let mut a = FakeActions::default();
        let answers = vec![
            Answer::Pick(0), // Back to the menu
            Answer::Pick(3), // Quit
        ];
        let (code, asked, out) = drive(Start::Doctor, answers, &mut a, None);
        assert_eq!(code, ExitCode::SUCCESS);
        assert_eq!(a.doctors, 1);
        assert_eq!(asked, vec!["What next?", "What do you want to do?"]);
        assert!(
            out.contains("◇  What do you want to do?\n│  Health check"),
            "{out}"
        );
    }

    #[test]
    fn gate_rules() {
        assert!(gate(true, true, true, false, false));
        assert!(!gate(false, true, true, false, false));
        assert!(!gate(true, false, true, false, false));
        assert!(!gate(true, true, false, false, false));
        assert!(!gate(true, true, true, true, false));
        assert!(!gate(true, true, true, false, true));
    }
}
