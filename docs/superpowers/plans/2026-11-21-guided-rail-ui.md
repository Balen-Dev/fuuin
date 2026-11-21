# Guided Rail Interface Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn Fuuin's terminal output into the guided "rail" flow. Plain
`fuuin` opens a menu, flags pre-answer its steps, a "What next?" loop runs
after every result, VirusTotal answers render on the rail, and Lima's output
stays quiet unless `--verbose` is given. Scripted and plain output stays
byte-for-byte as today.

**Architecture:** All existing output already goes through `crate::ui`:
`Phase`, `note`, `error_panel`, `success_panel` and the `render_*`
functions. A process-wide `Look` (`Plain`, `Styled`, `Rail`) selects how
those primitives draw, so the front and the runner inside Lima both draw the
rail without changing their call sites. The runner learns the look from a
hidden `--rail` flag. A new `guided` module holds the menu loop. It reaches
the user only through a `Prompter` trait (implemented with cliclack, plus a
scripted one for tests) and does its work only through an `Actions` trait
(check, sandbox, doctor), so every decision is unit-tested without a
terminal.

**Tech Stack:** Rust 2024. Existing crates: clap, owo-colors, indicatif
0.18, dialoguer, tokio, reqwest. New crates: `cliclack = "0.5.7"` (prompts;
it shares indicatif 0.18) and `console = "0.16"` (used directly only for
`strip_ansi_codes` in tests and the terminal width).

**Spec:** `docs/superpowers/specs/2026-11-21-guided-rail-ui-design.md`

## Global Constraints

- **The gate:** rail and menu only when stdin and stdout are both terminals,
  `ui::is_plain()` is false, and `--json` is not set. Otherwise the output
  is exactly today's, with no menu and no prompts beyond today's
  (`choose_net` and `choose_password` keep their non-TTY fallbacks).
- Plain output strings are unchanged: `[ok] …`, `[fail] …`, `note: …`,
  `error: …`, `MALICIOUS  2/6 engines flagged`, and the ASCII table. All
  existing tests and the e2e transcript must keep passing.
- Every VirusTotal or guest string goes through `ui::report::sanitize`
  before display, in every look.
- The guest console bridge, escape filter and detach handling do not change.
  Only the lines drawn before and after them change.
- The root password is always asked (hidden, twice) unless `--root-password`
  is given, even with "Use defaults". It is asked after the Lima state
  checks.
- The VirusTotal key, once typed, is kept in memory for the process. It is
  never written to disk.
- Any file type can be sandboxed. There is no ELF check.
- `--json` output: existing fields are unchanged. New fields are additive
  only: `undetected_engines`, and `category` on each detection.
- Quiet by default: `limactl start` output is captured. On failure the last
  20 lines are shown. `--verbose`, or "Show full setup details?" answered
  Yes, streams it.
- Leaving at the first question exits 0. Otherwise the exit code is that of
  the last action run.
- Commits are GPG-signed, with no AI attribution lines. Balen commits
  himself if signing needs a TTY.

**Rail glyphs (exact; tests compare after `console::strip_ansi_codes`):**

| Element | Text | Colour |
|---|---|---|
| intro | `┌  fuuin  privacy-first malware analysis · v{version}` | `fuuin` black on cyan, rest dim |
| answered step | `◇  {prompt}` then `│  {answer}` then `│` | ◇ green, answer dim |
| section header | `◇  {title}` | ◇ coloured by caller |
| phase running | `│  {spinner} {label}` | spinner cyan |
| phase ok | `│  ✓ {label}  {detail}` (detail = `{d} · {elapsed}` or `{elapsed}`) | ✓ green, detail dim |
| phase fail | `│  ■ {label}: {msg}` then `│    {hint line}` for each line | red |
| note | `│  {msg}` | dim |
| error panel | `■  {msg}` then `│  {hint line}` for each line | ■ and msg red |
| success panel | `◇  {title}` then `│  {line}` for each line | ◇ and title green |
| outro | `└  done` | dim |

Elapsed format (`ui::rail::fmt_elapsed`): under 10 s is one decimal (`0.4s`,
`9.9s`), under 60 s is whole seconds (`14s`), otherwise `4m 12s`.

## Review Focus

1. **A path dropped from Finder or iTerm** (`'/Users/x/My File.bin'`,
   `/Users/x/My\ File.bin`, a trailing space) must be accepted as that file.
   Pinned in Task 8 (`normalizes_dropped_paths`).
2. **Ctrl-C while hashing a large file or waiting on VirusTotal** must return
   to "What next?". It must not kill Fuuin or leave the terminal raw. Pinned
   in Task 6 (`cancelled_lookup_returns_cancelled`) and Task 9
   (`cancel_during_check_returns_to_menu`).
3. **A hostile VirusTotal string** (ANSI, bidi or newline in an engine name,
   label or file name) must not reach the terminal raw in the rail look or
   in the engine list. Pinned in Task 5 (`rail_report_sanitizes_hostile_strings`)
   and Task 5 (`engine_rows_are_sanitized`).
4. **`fuuin --check F | cat` or `fuuin --check F --json` on a terminal** must
   print today's output and exit. There must be no menu waiting on stdin.
   Pinned in Task 7 (`gate_rules`) and Task 7 (`piped_check_output_unchanged`).
5. **A Lima start that fails while quiet** must still show why. Pinned in
   Task 3 (`start_failure_shows_last_20_lines`).

---

### Task 1: The `Look` seam and rail renderers

**Files:**
- Create: `src/ui/rail.rs`
- Modify: `src/ui/mod.rs`, `Cargo.toml` (add `console = "0.16"`)

**Interfaces:**
- Produces:
  - `pub enum Look { Plain, Styled, Rail }` (`Copy, PartialEq, Debug`)
  - `pub fn set_look(l: Look)`: first call wins (`OnceLock`). Tests use
    the pure renderers, not the global.
  - `pub fn look() -> Look`: the set value, else `Plain` if `is_plain()`,
    else `Styled`.
  - `pub fn is_rail() -> bool`
  - In `ui::rail`, pure renderers returning `String`, matching the glyph
    table: `intro(version: &str)`, `answered(prompt: &str, answer: &str)`,
    `header(title: &str, colour: Tone)`, `phase_ok(label, detail:
    Option<&str>, elapsed: Duration)`, `phase_fail(label, msg, hint)`,
    `note(msg)`, `error(msg, hint)`, `success(title, lines: &[String])`,
    `outro()`, `fmt_elapsed(Duration)`, plus
    `pub enum Tone { Good, Warn, Bad, Neutral, Active }`.
  - `ui::render_phase_ok_look(look: Look, label, detail, elapsed) -> String`
    and `ui::render_note_look(look, msg) -> String`. `Plain` and `Styled`
    delegate to the existing `render_phase_ok(plain, …)` and
    `render_note(plain, …)`, ignoring elapsed. `Rail` uses `rail::*`. The
    runner's `BootScreen` (Task 2) uses these two.
  - `Phase` keeps its API. In `Rail` it uses the spinner template
    `"│  {spinner:.cyan} {msg}"`, records `Instant` at start, and finishes
    with `rail::phase_ok` or `rail::phase_fail`. `note`, `error_panel`,
    `success_panel` and `banner` dispatch on `look()`. `banner()` in `Rail`
    prints nothing, because guided prints the intro.

- [ ] **Step 1: Write failing tests in `src/ui/rail.rs`**

```rust
use console::strip_ansi_codes as s;
#[test] fn fmt_elapsed_rules() {
    assert_eq!(fmt_elapsed(Duration::from_millis(400)), "0.4s");
    assert_eq!(fmt_elapsed(Duration::from_millis(9_940)), "9.9s");
    assert_eq!(fmt_elapsed(Duration::from_secs(14)), "14s");
    assert_eq!(fmt_elapsed(Duration::from_secs(252)), "4m 12s");
}
#[test] fn rail_lines_match_glyph_table() {
    assert_eq!(s(&phase_ok("MicroVM started", None, Duration::from_millis(800))), "│  ✓ MicroVM started  0.8s");
    assert_eq!(s(&phase_ok("Computing SHA-256", Some("ab12"), Duration::from_millis(200))), "│  ✓ Computing SHA-256  ab12 · 0.2s");
    assert_eq!(s(&phase_fail("Lookup", "rate limited", "Wait.\nTry again.")), "│  ■ Lookup: rate limited\n│    Wait.\n│    Try again.");
    assert_eq!(s(&note("hi")), "│  hi");
    assert_eq!(s(&error("boom", "fix it")), "■  boom\n│  fix it");
    assert_eq!(s(&success("Session ended", &["a".into()])), "◇  Session ended\n│  a");
    assert_eq!(s(&answered("Which file?", "/tmp/x")), "◇  Which file?\n│  /tmp/x\n│");
    assert_eq!(s(&outro()), "└  done");
    assert!(s(&intro("0.1.0")).starts_with("┌  fuuin  privacy-first malware analysis · v0.1.0"));
}
#[test] fn look_renderers_keep_plain_text() {
    assert_eq!(super::render_phase_ok_look(Look::Plain, "X", None, Duration::ZERO), "[ok] X");
    assert_eq!(super::render_note_look(Look::Plain, "m"), "note: m");
}
```

- [ ] **Step 2: Run** `cargo test --lib ui::` and check that it fails to compile because `rail` is missing.
- [ ] **Step 3: Implement** `src/ui/rail.rs` and the `Look` plumbing in `src/ui/mod.rs` as listed in Interfaces. Colour with owo-colors, as the module does today.
- [ ] **Step 4: Run** `cargo test --lib` and check that everything passes, including the existing `ui` tests.
- [ ] **Step 5: Commit** `feat(ui): add rail look alongside plain and styled`

---

### Task 2: Runner draws the rail (`--rail`, BootScreen)

**Files:**
- Modify: `src/sandbox/runner/mod.rs` (RunnerArgs, RawRunnerArgs, `run_cli`, `attach`), `src/sandbox/runner/console.rs` (BootScreen)
- Test: same files' test modules

**Interfaces:**
- Consumes: `Look`, `set_look`, `look`, `render_phase_ok_look`, `render_note_look` (Task 1).
- Produces:
  - `RunnerArgs.rail: bool`. `to_args` appends `--rail` when true, and `parse` reads it.
  - `run_cli` calls `ui::set_look(Look::Rail)` when `parsed.rail && !ui::is_plain()`.
  - `BootScreen::new(look: Look, intro: impl Into<String>, now: Instant)`
    replaces the `plain: bool` parameter. `Look::Plain` behaves exactly as
    `plain = true` did. Its open line uses
    `render_phase_ok_look(look, "Booting guest", Some(secs), elapsed)`, and
    its intro or give-up lines use `render_note_look`. In `Rail` the spinner
    frame is drawn as `"│  {frame} Booting guest  {secs}s"`.
  - `attach` passes `crate::ui::look()`. Its closing notes go through `note()` unchanged, so they become rail notes automatically.

- [ ] **Step 1: Write failing tests**
  - `runner_args_round_trip_rail`: `full()` with `rail: true` gives `to_args()` containing `"--rail"`, and `parse(to_args())` equals the original. `minimal` with `rail: false` has no `"--rail"`.
  - `boot_screen_rail_open_line`: `BootScreen::new(Look::Rail, "HINT", t0)`. Feed the bytes `b"x login: bob (automatic login)\r\n"` at `t0 + 3s`. After `strip_ansi_codes`, the output contains `"│  ✓ Booting guest  3s"` and `"│  HINT"`.
  - Update existing BootScreen tests: `new(true, …)` becomes `new(Look::Plain, …)` and `new(false, …)` becomes `new(Look::Styled, …)`, with the expected strings unchanged.
- [ ] **Step 2: Run** `cargo test --lib sandbox::runner` and check that it fails.
- [ ] **Step 3: Implement** as listed in Interfaces.
- [ ] **Step 4: Run** `cargo test --lib` and check that everything passes.
- [ ] **Step 5: Commit** `feat(runner): draw boot and phases on the rail with --rail`

---

### Task 3: Quiet Lima start

**Files:**
- Modify: `src/sandbox/lima.rs` (`start`), `src/sandbox/front.rs` (caller)

**Interfaces:**
- Produces:
  - `pub fn start(name: &str, verbose: bool) -> io::Result<()>`. When verbose, it inherits stdio as today. Otherwise it uses `.output()`, and on failure returns `io::Error::other(start_failure_message(status_text, &stdout_and_stderr))`.
  - `pub(crate) fn start_failure_message(status: &str, captured: &str) -> String`, formatted as `"limactl start exited with {status}; last lines:\n{tail}"`, where tail is the last 20 non-empty lines of `captured`, each passed through `ui::report::sanitize` (Lima echoes VM serial output).
  - The front calls `lima::start(INSTANCE, req.verbose)`.

- [ ] **Step 1: Write failing test** `start_failure_shows_last_20_lines`: `captured` is 30 lines `"l1".."l30"`. The message contains `"l11"` and `"l30"`, does not contain `"l10\n"`, and has exactly 20 lines after the first. A line holding `"\x1b[31m"` comes out without `\x1b`.
- [ ] **Step 2: Run** `cargo test --lib sandbox::lima` and check that it fails.
- [ ] **Step 3: Implement** as listed in Interfaces.
- [ ] **Step 4: Run** `cargo test --lib` and check that everything passes.
- [ ] **Step 5: Commit** `feat(sandbox): keep limactl start quiet unless --verbose`

---

### Task 4: VirusTotal model keeps categories and undetected engines

**Files:**
- Modify: `src/virustotal/model.rs`, `src/ui/report.rs` (test fixtures construct `Detection`/`Report`)

**Interfaces:**
- Produces:
  - `Detection { engine, label, category: String }`, where `category` is `"malicious"` or `"suspicious"`, with `#[serde(default = "default_category")]`, where `fn default_category() -> String` returns `"malicious"`.
  - `Report.undetected_engines: Vec<String>` with `#[serde(default)]`. It holds the engines whose category is `"undetected"`, sorted.

- [ ] **Step 1: Extend the fixture test** `parses_found_fixture`. Add an `"undetected"` engine to `fixtures/found.json` only if it doesn't already have two (it has `undetected: 2` in stats, so check for matching results entries and add them if missing). Assert `r.undetected_engines` equals the sorted names, and that `EngineD` has `category == "suspicious"`.
- [ ] **Step 2: Add** `old_json_without_new_fields_still_parses`: a `Report` JSON lacking `undetected_engines` and `category` deserializes.
- [ ] **Step 3: Run** `cargo test --lib virustotal` and check that it fails.
- [ ] **Step 4: Implement**, then fix the struct literals in `report.rs` tests.
- [ ] **Step 5: Run** `cargo test --lib` and check that everything passes.
- [ ] **Step 6: Commit** `feat(vt): keep detection category and undetected engines`

---

### Task 5: VirusTotal answer on the rail

**Files:**
- Create: `src/ui/vt_rail.rs` (declared in `src/ui/mod.rs`)

**Interfaces:**
- Consumes: `Report`, `Detection.category`, `undetected_engines` (Task 4); `rail::*`, `Tone`, `fmt_elapsed` (Task 1); `report::sanitize` (make it `pub(crate)`).
- Produces:
  - `pub struct FileFacts { pub name: String, pub size: u64 }`
  - `pub enum Verdict { Malicious, Suspicious, Clean }` and `pub fn verdict(r: &Report) -> Verdict`, using today's rules.
  - `pub fn render_found(r: &Report, f: &FileFacts, elapsed: Duration, width: usize) -> String`
  - `pub fn render_unknown(sha256: &str, elapsed: Duration) -> String`
  - `pub fn detection_bar(flagged: u32, total: u32, width: usize) -> (usize, usize)`. `width` is `min(term_cols - 8, 40)`, floored at 10. `filled = round(flagged/total*width)`, at least 1 when flagged > 0. `total == 0` gives `(0, width)`.
  - `pub fn human_size(bytes: u64) -> String`: 1024 base with the units `B`, `KB`, `MB`, `GB`, one decimal below 10 (e.g. `"9.5 MB"`), otherwise an integer (`"412 KB"`).
  - `pub fn short_sha(sha: &str) -> String`: the first 8 characters, `…`, then the last 8.
  - `pub fn engine_rows(r: &Report) -> Vec<(String, String)>`: (label, hint) rows for the engine list. Malicious rows come first, then suspicious, then undetected. The label is `"{dot} {engine:<16}{label}"` (dot `●` red or yellow, `○` dim for undetected). The hint is the category. Everything is sanitized.
  - Layout of `render_found`, top to bottom, all on the rail:
    - the header `◇  VirusTotal answered ({elapsed})`, its tone set by the verdict
    - a blank `│`
    - the tag line: `│  MALICIOUS  N of T engines flag this file`. Suspicious reads `… are unsure about this file`. Clean reads `0 of T engines flag this file`.
    - the bar line
    - `│`
    - key/value lines with dim keys padded to 10: `File` (`{name} · {size}`), `Type`, `SHA-256`, `Also seen` (up to 3 names, then `…`), `Seen` (`first X · last Y`)
    - for malicious or suspicious: `│  Top detections`, up to 4 rows, then `│    + K more · choose "Show all engines"` when there are more, then `│  virustotal.com/gui/file/{full sha}`
    - for clean: `│  Clean means no engine knows it as bad, not that it's safe.`
  - `render_unknown`: the header (Neutral), `│  UNKNOWN  VirusTotal has never seen this file`, `│  SHA-256   {short}`, `│  Nothing was uploaded; only the hash left your machine.`, `│  New or targeted files often look like this.`

- [ ] **Step 1: Write failing tests** (on `strip_ansi_codes` output):
  - `bar_rules`: `detection_bar(43,72,40) == (24,16)`, `(1,72,40) == (1,39)`, `(0,72,40) == (0,40)`, `(0,0,40) == (0,40)`.
  - `sizes`: `human_size(500) == "500 B"`, `human_size(421_888) == "412 KB"`, `human_size(9_961_472) == "9.5 MB"`.
  - `short_sha_shape`: 64 hex characters give 17 chars with `…` at index 8.
  - `malicious_layout`: a report with malicious 43 of 72 and 6 detections contains `"MALICIOUS  43 of 72 engines flag this file"`, `"File      invoice.pdf.exe · 412 KB"`, exactly 4 detection rows, `"+ 2 more"`, and `"virustotal.com/gui/file/"` followed by the full sha.
  - `clean_layout` contains `"CLEAN  0 of 72"` and the reminder line, and no `"Top detections"`.
  - `unknown_layout` contains `"UNKNOWN"` and `"only the hash left your machine"`.
  - `rail_report_sanitizes_hostile_strings`: names, engine names and labels with `\x1b[31m`, `\u{202e}` and `\n` produce no `\u{202e}` and no raw `\x1b[31m` from the data. Check this on the output before stripping, by asserting that the data's escape sequence does not appear.
  - `engine_rows_are_sanitized`: the same hostile engine name gives no `\u{202e}` or `\n` in the row labels. Order is malicious, then suspicious, then undetected.
- [ ] **Step 2: Run** `cargo test --lib ui::vt_rail` and check that it fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test --lib` and check that everything passes.
- [ ] **Step 5: Commit** `feat(ui): render VirusTotal answers on the rail`

---

### Task 6: Reusable, cancellable check

**Files:**
- Modify: `src/check.rs`

**Interfaces:**
- Consumes: `VtOutcome`, `lookup`, `sha256_file`, and `verify_hash` (existing).
- Produces:
  - `pub enum CheckResult { Found { report: Report, facts: FileFacts, elapsed: Duration }, Unknown { sha256: String, elapsed: Duration }, HashOnly { sha256: String }, Failed { sha256: Option<String>, msg: String, hint: String }, Cancelled }`. `HashOnly` is returned when `key` is empty: the file is hashed with no lookup.
  - `pub fn lookup_file(file: &Path, key: &str, cancel: &AtomicBool) -> CheckResult`. Hashing and lookup run on a worker thread, and the caller polls `cancel` every 50 ms; when it's set, it returns `Cancelled` and detaches the worker. The `Failed` hints are today's exact strings (bad key, rate limit with retry-after, network, hash mismatch).
  - `run_check` (the flag path) keeps its exact output and behaviour. Its internals may call shared helpers, but the existing `check.rs` tests stay unchanged.

- [ ] **Step 1: Write failing tests**
  - `cancelled_lookup_returns_cancelled`: with `cancel` set to true before calling, a temp file and key `"k"` return `CheckResult::Cancelled` within 1 s, with no network needed.
  - `empty_key_hashes_only`: a temp file containing `abc` with key `""` gives `HashOnly { sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad" }`.
  - `missing_file_is_failed_with_path_hint`: a nonexistent path gives `Failed { sha256: None, hint == "Check the path and permissions.", .. }`.
- [ ] **Step 2: Run** `cargo test --lib check` and check that it fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test --lib` and check that everything passes.
- [ ] **Step 5: Commit** `refactor(check): expose a cancellable lookup_file`

---

### Task 7: The gate, CLI changes, and the sandbox front seam

**Files:**
- Modify: `src/cli.rs`, `src/main.rs`, `src/sandbox/front.rs`, `src/lib.rs`
- Create: `src/guided/mod.rs` (only `gate` and the `Start` type in this task)
- Test: `src/cli.rs`, `src/guided/mod.rs`, `src/sandbox/front.rs` tests

**Interfaces:**
- Produces:
  - `pub fn guided::gate(stdin_tty: bool, stdout_tty: bool, plain: bool, json: bool) -> bool`
  - `Mode::Menu`, returned by `cli::parse_from` when no `--check`, `--sandbox` or `--doctor` is given. The `mode` ArgGroup becomes `required(false)`. `pub fn cli::missing_mode_error() -> clap::Error` reproduces today's "required arguments" error (`ErrorKind::MissingRequiredArgument` from `Cli::command()`).
  - `pub enum guided::Start { Menu, Check { file: PathBuf, vt_key: Option<String> }, Sandbox(SandboxRequest), Doctor }`
  - `main` behaves as follows:
    - `Mode::Menu` with the gate passing: `guided::run(Start::Menu)` (Task 9; until then a `todo!()`-free stub that prints the outro and returns `SUCCESS`).
    - `Mode::Menu` with the gate failing: `missing_mode_error().exit()`.
    - flag modes with the gate passing: `guided::run(Start::…)`.
    - otherwise the existing functions, unchanged.
  - Help text:
    - `--sandbox`: `/// Open FILE in a disposable MicroVM sandbox (any file type)`
    - `long_about` sandbox line: `--sandbox opens any file inside a Linux Firecracker MicroVM.`
  - Front seam:
    - `pub trait SandboxQuestions { fn settings(&mut self, req: &mut SandboxRequest, defaults: Resources) -> Result<(), ()>; fn net(&mut self, given: Option<NetChoice>) -> Result<NetChoice, ()>; fn password(&mut self, given: Option<&str>) -> Result<String, ()>; }`
    - `pub struct ClassicQuestions;` wraps today's `choose_net` and `choose_password`, and `settings` is a no-op.
    - `pub struct SandboxOutcome { pub code: ExitCode, pub elapsed: Duration, pub clean: bool }`
    - `pub fn run_sandbox_with(req: &SandboxRequest, q: &mut dyn SandboxQuestions) -> SandboxOutcome`. The call order is:
      1. the Lima state checks (macOS) or nothing (Linux)
      2. `q.settings(&mut req_clone, defaults)`, where `defaults` comes from `default_resources(host)`
      3. `prepare`
      4. `q.net`
      5. `q.password`
      6. the rest as today

      `RunnerArgs.rail = ui::is_rail()`. In `Rail`, `finish` prints `rail::header("Sandbox session ended ({elapsed} · torn down cleanly)", Good)` plus today's three teardown lines as rail notes, or `rail::error("Sandbox session ended with an error", …)` on failure. It also prints the "Linux VM is left running…" note.
    - `run_sandbox(req)` is now `ui::banner(); run_sandbox_with(&req, &mut ClassicQuestions).code`, with the same output as today.

- [ ] **Step 1: Write failing tests**
  - `gate_rules`: `gate(true,true,false,false)` is true. Each of `(false,true,false,false)`, `(true,false,false,false)`, `(true,true,true,false)` and `(true,true,false,true)` is false.
  - `no_mode_parses_to_menu`: `p(&[])` gives `Mode::Menu`. The existing `--check`, `--sandbox` and `--doctor` parse tests are unchanged.
  - `sandbox_help_says_any_file`: the rendered `Cli::command()` help contains `"any file type"` and not `"Linux ELF"`.
  - `piped_check_output_unchanged`: run the built binary (`env!("CARGO_BIN_EXE_fuuin")`) with `--check <tempfile>`, piped stdout, and `FUUIN_VT_API_KEY` removed. Stdout starts with `"fuuin "` and contains `"No VirusTotal key provided"`, with no `"┌"` and no `"◆"`. Put it in `tests/cli_plain.rs`.
- [ ] **Step 2: Run** `cargo test` and check that it fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test` and check that everything passes, including `tests/sandbox_boot.rs`.
- [ ] **Step 5: Commit** `feat(cli): add the menu mode, the rail gate and the sandbox question seam`

---

### Task 8: Guided building blocks: prompts, file input, menus

**Files:**
- Create: `src/guided/prompt.rs`, `src/guided/file_input.rs`, `src/guided/menus.rs`

**Interfaces:**
- Produces:
  - `pub struct Cancel;` (Esc or Ctrl-C at a prompt).
  - `pub trait Prompter { fn select(&mut self, prompt: &str, items: &[Item], initial: usize) -> Result<usize, Cancel>; fn input(&mut self, prompt: &str, default: Option<&str>, validate: &dyn Fn(&str) -> Result<(), String>) -> Result<String, Cancel>; fn file(&mut self, prompt: &str) -> Result<PathBuf, Cancel>; fn password(&mut self, prompt: &str, confirm: &str) -> Result<String, Cancel>; fn confirm(&mut self, prompt: &str, default: bool) -> Result<bool, Cancel>; fn list(&mut self, prompt: &str, rows: &[(String, String)]) -> Result<(), Cancel>; }`, with `pub struct Item { pub label: String, pub hint: String }`.
  - `pub struct Scripted { pub answers: VecDeque<Answer>, pub asked: Vec<String> }`, where `pub enum Answer { Pick(usize), Text(String), Path(PathBuf), Yes(bool), Cancel, Done }`. It records every prompt text it was asked and panics if a prompt arrives with no answer queued (that catches an unexpected question).
  - `pub fn normalize_dropped_path(raw: &str, home: &Path) -> PathBuf`: trims whitespace, removes one level of matching `'…'` or `"…"`, unescapes `\<char>` to `<char>` when not quoted, and expands a leading `~/` with `home`.
  - `pub fn validate_file(p: &Path) -> Result<(), String>`. The errors are `"{p} does not exist"`, `"{p} is a folder; choose a file"` and `"{p} cannot be read"`.
  - `pub fn complete_path(query: &str, home: &Path) -> Vec<String>`: entries of the query's parent directory whose names start with the query's last component, folders suffixed `/`, sorted, at most 20, hidden entries only if the component starts with `.`.
  - `pub enum Action { Check, Sandbox, Doctor, Quit }` and `pub fn action_items() -> Vec<(Action, Item)>`, in that order, with these hints:
    - Check: `look up its hash on VirusTotal`
    - Sandbox: `open it in a disposable MicroVM`
    - Doctor: `make sure everything is set up`
  - `pub enum Next { Sandbox, ShowEngines, CheckAnother, CheckThis, SandboxAgain, Menu, Quit }`
  - `pub fn next_after_check(found: bool, unknown: bool) -> Vec<(Next, Item)>`. The order is:
    - `[Sandbox, ShowEngines (only if found), CheckAnother, Quit]`
    - when `unknown`, the Sandbox hint is `"recommended"`; otherwise `"disposable MicroVM, no network"`
    - the labels are `Open it in the sandbox`, `Show all engines`, `Check another file`, `Quit`
  - `pub fn next_after_sandbox(already_checked: bool) -> Vec<(Next, Item)>`: `[SandboxAgain "Sandbox it again", CheckThis "Check this file on VirusTotal" (only if !already_checked), CheckAnother, Quit]`.
  - `pub fn next_after_doctor() -> Vec<(Next, Item)>`: `[Menu "Back to the menu", Quit]`.

- [ ] **Step 1: Write failing tests**
  - `normalizes_dropped_paths`, with home `/Users/x`:
    - `"'/Users/x/My File.bin'"` → `/Users/x/My File.bin`
    - `"/Users/x/My\\ File.bin "` → `/Users/x/My File.bin`
    - `"\"/a b\""` → `/a b`
    - `"~/f"` → `/Users/x/f`
    - `"'/it\\'s'"` stays the quoted content minus the outer quotes (`/it\'s`)
  - `validate_file_messages`: a temp dir gives the folder message, a missing path gives the not-exist message, and a temp file is Ok.
  - `complete_path_lists_matches`: in a temp dir holding `alpha.bin`, `alps/` and `beta`, the query `"{dir}/al"` gives `["{dir}/alpha.bin", "{dir}/alps/"]`.
  - `menus_order_and_hints`: `next_after_check(false, true)` gives `[Sandbox, CheckAnother, Quit]` with the Sandbox hint `"recommended"`. `next_after_check(true, false)` includes ShowEngines second. `next_after_sandbox(true)` has no CheckThis.
  - `scripted_records_prompts_and_cancels`: a `Scripted` with `[Cancel]` makes `select` return `Err(Cancel)`, and `asked == ["What do you want to do?"]`.
- [ ] **Step 2: Run** `cargo test --lib guided` and check that it fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test --lib` and check that everything passes.
- [ ] **Step 5: Commit** `feat(guided): add prompt trait, file input and menus`

---

### Task 9: The guided loop

**Files:**
- Modify: `src/guided/mod.rs`
- Create: `src/guided/settings.rs`

**Interfaces:**
- Consumes: `Prompter`, `Scripted`, the menus (Task 8); `CheckResult`, `lookup_file` (Task 6); `SandboxQuestions`, `run_sandbox_with`, `SandboxOutcome`, `Resources`, `resolve_resources`, `parse_size_mib` (Task 7); `rail::*`, `vt_rail::*` (Tasks 1 and 5); `rootfs::valid_hostname`, `valid_username`, `valid_password`.
- Produces:
  - `pub trait Actions { fn check(&mut self, file: &Path, key: &str, cancel: &AtomicBool) -> CheckResult; fn sandbox(&mut self, req: &SandboxRequest, q: &mut dyn SandboxQuestions) -> SandboxOutcome; fn doctor(&mut self) -> ExitCode; }`, with `pub struct RealActions` delegating to `check::lookup_file`, `front::run_sandbox_with` and `doctor::run_doctor`.
  - `pub fn run_with(start: Start, p: &mut dyn Prompter, a: &mut dyn Actions, out: &mut dyn Write, env_key: Option<String>) -> ExitCode`. It owns the loop, session memory (`key: Option<String>`, `checked: HashSet<PathBuf>`, `last_report: Option<Report>`) and the exit-code rule.
  - `pub fn run(start: Start) -> ExitCode`: sets `ui::set_look(Look::Rail)`, installs the cliclack prompter (Task 10) and `install_stop_handlers()`, then calls `run_with(…, RealActions, stdout, check::resolve_key(flag))`.
  - In `settings.rs`: `pub struct GuidedQuestions<'a> { pub p: &'a mut dyn Prompter, pub out: &'a mut dyn Write }`, implementing `SandboxQuestions`:
    - `settings`:
      - If every one of net, user, hostname, lived-in, cpus, mem, disk and verbose was given by flags, it writes `rail::answered("Settings", summary)` and asks nothing.
      - Otherwise it shows the select `"Settings"` with `[Use defaults (hint = summary), Customize]`.
      - Customize asks only the settings not given by flags, in this order:
        - `"Allow the sandbox to reach the internet?"` (confirm, default No)
        - `"Hostname"` (blank = random, `valid_hostname`)
        - `"User name"` (blank = random, `valid_username`)
        - `"Add lived-in files?"` (confirm, default No)
        - `"CPUs"` (default from `defaults`, ≥ 1)
        - `"Memory"` (default `"{mem_mib}M"`, `resolve_resources` rules)
        - `"Disk"` (default `"{disk_gib}G"`)
        - `"Show full setup details?"` (confirm, default No → `req.verbose`)
      - Answers are written into `req`.
    - `net`: returns the value settled in `settings`, defaulting to Off.
    - `password`: `given` if valid. Otherwise `p.password("Root password for the sandbox (used for su inside it)", "Repeat the password")`, re-asking with the error `"Use a non-empty password on a single line."` until valid. Cancel → `Err(())`.
    - `pub fn summary(net: NetChoice, user: Option<&str>, host: Option<&str>, r: Resources) -> String`, e.g. `"no network · random persona · 2 CPUs · 2 GiB · 16 GiB disk"`. A given user or hostname replaces `random persona` with `"{user}@{host}"`, each defaulting to `random`.
  - Loop behaviour:
    - Intro first.
    - Prefilled steps are written with `rail::answered`. `Start::Check` writes `answered("What do you want to do?", "Check a file")` and `answered("Which file?", path)`.
    - When no key is available, it asks `"VirusTotal API key"` with a password prompt (empty allowed, meaning skip) and then writes the note `rail::note("To keep it, add to your shell profile: export FUUIN_VT_API_KEY=…")`. An empty answer writes the hash phase result plus a note, as today's no-key path does. For that, guided calls the check action with key `""`, which returns `CheckResult::HashOnly` (Task 6). The empty key is not cached, so the next check asks again.
    - Before a sandbox run it writes `rail::header("Preparing the sandbox", Active)`.
    - `CheckResult::Cancelled` writes `rail::note("Cancelled.")` and goes to the menu that fits.
    - Esc or Cancel at any question writes `rail::outro()` and returns. The exit code is `SUCCESS` if no action ran, else the last action's code (check: Found, Unknown or HashOnly give 0, Failed gives 1, Cancelled gives 0).
    - `ShowEngines` calls `p.list("All {T} engines · type to filter · esc back", engine_rows(report))`. Either a pick or Cancel returns to the same "What next?" (Cancel here is not a quit).

- [ ] **Step 1: Write failing tests**, using `Scripted` and a `FakeActions` that records calls and returns canned results:
  - `esc_at_first_question_exits_zero`: `Start::Menu` with `[Cancel]` returns code 0, the output ends with `"└  done"`, and there are no actions.
  - `check_flag_prefills_and_shows_next`: `Start::Check{file, vt_key: Some("k")}` with `[Pick(<Quit index>)]`. `asked == ["What next?"]`. The output contains `"◇  Which file?"` and the file path. `FakeActions` saw one check with key `"k"`.
  - `key_asked_once_per_process`: `Start::Menu`, no env key, the answers Check → path → key `"abc"` → CheckAnother → path → Quit. `asked` contains `"VirusTotal API key"` once, and both checks used `"abc"`.
  - `exit_code_is_last_action`: a check returns `Failed` and the user quits, which gives code 1.
  - `cancel_during_check_returns_to_menu`: `FakeActions` returns `Cancelled`, and the next prompt asked is `"What next?"`.
  - `sandbox_all_flags_asks_only_password`: `Start::Sandbox(req)` with every setting given by flags and no password. `asked == ["Root password for the sandbox (used for su inside it)", "What next?"]`.
  - `sandbox_defaults_still_asks_password`: no settings flags, `[Pick(0) /*Use defaults*/, Text("pw"), Pick(quit)]`. The password is asked and `req.net == Off`.
  - `customize_skips_flagged_settings`: `req.hostname = Some("web-1")`, Customize. `asked` has no `"Hostname"`.
  - `summary_text`: `summary(Off, None, None, Resources{cpus:2, mem_mib:2048, disk_gib:16}) == "no network · random persona · 2 CPUs · 2 GiB · 16 GiB disk"`.
  - `sandbox_again_reruns`: after a sandbox outcome, `Pick(SandboxAgain)` then Quit gives two sandbox calls.
- [ ] **Step 2: Run** `cargo test --lib guided` and check that it fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test --lib` and check that everything passes.
- [ ] **Step 5: Commit** `feat(guided): add the menu loop, settings and session memory`

---

### Task 10: The cliclack prompter, wiring, and docs

**Files:**
- Create: `src/guided/cliclack_prompter.rs`
- Modify: `Cargo.toml` (`cliclack = "0.5.7"`), `src/guided/mod.rs` (`run`), `src/sandbox/front.rs` (drop `dialoguer` only if nothing uses it any more; `ClassicQuestions` still does, so keep it), `README.md`, `tests/sandbox_e2e.rs`

**Interfaces:**
- Consumes: `Prompter`, `Cancel`, `complete_path`, `normalize_dropped_path`, `validate_file` (Task 8).
- Produces: `pub struct ClackPrompter;` implementing `Prompter`. The mapping is:
  - `Err(e)` with `e.kind() == Interrupted` becomes `Cancel`; any other error also becomes `Cancel`, after writing `rail::error` with the message.
  - `select` → `cliclack::select(...).items(...).initial_value(...)`.
  - `input` → `cliclack::input(prompt).default_input(d).validate(...)`.
  - `file` → `cliclack::input(prompt).placeholder("type a path or drop a file here").autocomplete(move |q: &str| complete_path(q, &home)).validate(|s| validate_file(&normalize_dropped_path(s, &home)))`, then normalize the result.
  - `password` → `cliclack::password(prompt).mask('•')` twice; on a mismatch it shows `cliclack::log::error("The passwords did not match.")` and asks again.
  - `confirm` → `cliclack::confirm(prompt).initial_value(default)`.
  - `list` → `cliclack::select(prompt).filter_mode().max_rows(12)` over the rows.

- [ ] **Step 1: Build:** `cargo build` succeeds, and `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` are clean.
- [ ] **Step 2: Manual run on the Mac**, in a real terminal: `cargo run --release`. Expected:
  - the intro, then the menu
  - Check a file: drop a file from Finder onto the window, and it's accepted
  - with no key set, the hidden key prompt appears
  - the result is drawn as in Task 5
  - Show all engines scrolls and filters, and Esc goes back
  - Quit ends with `└  done`
  - Sandbox a file (a text file is fine): Settings → Use defaults → password, then the rail phases, including the runner's in Lima, and `✓ Booting guest`, then the guest prompt
  - Ctrl-] three times gives `◇  Sandbox session ended (… · torn down cleanly)` and the menu
  - Esc at "What next?" ends with `└  done`
- [ ] **Step 3: Manual checks of the gate:** `fuuin --check README.md | cat` prints today's text, `fuuin | cat` prints today's missing-argument error, and `NO_COLOR=1 fuuin` prints the same error.
- [ ] **Step 4: Add the e2e rail assertion** in `tests/sandbox_e2e.rs` (still `#[ignore]`). The existing pty run keeps its flags. Add a second run with `FUUIN_PLAIN` unset that sends `--sandbox <sample> --no-net --root-password x`, then the detach bytes, then Esc at "What next?". Assert the transcript contains `"◇  Which file?"`, `"✓ Booting guest"`, `"Sandbox session ended"` and `"└  done"`, and does not contain `"Booting Linux"`. Run with `cargo test --test sandbox_e2e -- --ignored --nocapture`, which needs the Lima VM. Reinstall the runner first with `scripts/install-macos.sh`, so the VM has the `--rail`-aware runner.
- [ ] **Step 5: Update the docs.** In `README.md`, add a "Guided mode" section: run `fuuin`, flags pre-answer, `--verbose` shows Lima and boot logs, piped or `--json` output is unchanged. Fix the "Linux ELF" sandbox scope wording to say any file.
- [ ] **Step 6: Commit** `feat(guided): add cliclack prompts and guided mode docs`

---

## Rulings

- Three looks rather than two. `Styled` is kept because the gate sends a
  terminal-stdout, non-terminal-stdin run to "exactly today's" output, which
  is styled. Cost if wrong: one unused enum arm.
- `Detection.category` is a second additive JSON field. It isn't named in
  the spec, but is needed for the dot colours and fits the narrowed non-goal.
- The engine list uses cliclack's `select` with filter mode. There's no
  `12 / 72` counter (cliclack has no hook for one). Grouping is shown by row
  order and dot colour. The spec left the widget to the builder.
- `HashOnly` is a new `CheckResult` arm for an empty key, so the no-key path
  needs no separate hashing code in guided.
