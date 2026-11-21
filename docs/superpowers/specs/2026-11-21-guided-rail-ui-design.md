# Fuuin guided "rail" interface: design

Date: 2026-11-21. Status: awaiting Balen's approval.

## Intent

Fuuin works, but using it means remembering flags and reading plain status
lines. Balen wants it to feel polished, clear and easy, "very aesthetic", in
the style of a guided prompt flow rather than a full-screen app. One look is
used everywhere, both when Fuuin asks questions and when the answers come from
flags.

The look was chosen from browser mockups. It is the "rail" style: one thin
vertical line ties every step of a session together, finished steps collapse
to a single line, and colour appears only where it means something. Red is
bad, yellow is unsure, green is done or clean, cyan is the active question.

```
┌  fuuin  privacy-first malware analysis · v0.1.0
│
◇  What do you want to do?
│  Check a file
│
◇  Which file?
│  ~/Downloads/invoice.pdf.exe
│
◇  VirusTotal answered (1.2s)
│  MALICIOUS  43 of 72 engines flag this file
│  ...
◆  What next?
│  ● Open it in the sandbox
│  ○ Show all engines
│  ○ Check another file
│  ○ Quit
└  ↑↓ move · enter select · esc back
```

## Goals

1. Running `fuuin` with no arguments in a terminal starts a guided flow. It
   asks what to do (check a file, sandbox a file, health check, quit), then
   asks only for what it needs.
2. Flags count as answers already given. `fuuin --sandbox FILE --net` draws
   the same rail. "What do you want to do?", "Which file?" and the network
   setting appear as answered steps, and nothing already answered is asked
   again.
3. After any result, whether the run started from the menu or from flags,
   Fuuin shows a "What next?" menu. The session continues until the user
   picks Quit, or presses Esc or Ctrl-C at the menu.
4. The VirusTotal answer is shown on the rail as in the approved mockup (see
   "VirusTotal result").
5. Sandbox settings: one step asks "Use defaults" or "Customize". Customize
   walks through each setting with its default already filled in, so Enter
   keeps it.
6. Sandbox setup progress (Lima VM, guest image, MicroVM, boot) is drawn on
   the rail with a spinner, then a check mark and the time taken.
7. When the guest is ready, the rail steps aside and the terminal goes to the
   guest console exactly as today: the same escape filter, Ctrl-] three times
   to leave, and Ctrl-C passed to the guest. After detaching, the rail
   resumes with a session summary and "What next?".

## Non-goals

- A full-screen app, mouse support, or panels and windows (ratatui-style).
  Approach A was considered and not chosen.
- Showing the guest shell inside the interface. The guest keeps the raw
  console.
- Changing what any flag does, or changing or removing any existing `--json`
  field. One additive field is allowed; see below.
- Saving the VirusTotal key to disk.

## Anti-goals (failure even if it "works")

- Scripts, CI or tests break because output changed when not on a terminal.
- Any VirusTotal or guest string reaches the terminal unsanitized, because
  the prettier rendering bypassed `sanitize`.
- The guest console's escape filter or detach handling is weakened or
  duplicated.
- A flag-driven run blocks forever when stdin is not a terminal. With no
  terminal, the "What next?" menu must never appear.

## Constraints

- Rust 2024. Existing crates: clap, owo-colors, indicatif, dialoguer,
  comfy-table, reqwest/rustls, tokio.
- The plain-output rules already in `ui::is_plain()` stay authoritative
  (`NO_COLOR`, `FUUIN_PLAIN=1`, or stdout not a terminal). Plain mode keeps
  today's exact text (`[ok] ...`, `MALICIOUS  2/6 engines flagged`, the
  ASCII table) so existing tests and the e2e transcript stay valid.
- On macOS the sandbox runner runs inside Lima through `limactl shell` and
  prints its own progress. The front cannot redraw that output; the runner
  must draw rail-style lines itself.
- The runner's terminal handoff (`console::bridge`, BootScreen, raw mode)
  must not change behaviour, only the lines drawn before and after it.
- Any file can be opened in the sandbox: programs, documents, images,
  archives. The guest is a Linux system, so the user can do whatever Linux
  can do with the file. Nothing in the code limits it to ELF. Only the
  `--sandbox` help text says "Linux ELF, host architecture only", and that
  text is updated as part of this work, for example to "any file; it is
  opened inside a Linux MicroVM".

## Approaches considered

- **A. Full-screen app (ratatui).** A home screen, panels and a live step
  list. When the guest is ready, the app leaves full screen and hands over the
  terminal. This is the most app-like option. It needs the runner to send
  structured progress events and adds a large new UI layer. Not chosen.
- **B. Guided prompts on a rail (chosen).** Questions, spinners and results
  print inline, one after another, in the style of `npm init` or clack. It
  needs no structured events from the runner, only a rail drawing mode, and
  it keeps the guest handoff simple. Balen chose B, then picked the "Rail"
  look over the boxed "Panels" look.
- **C. Guest shell inside a panel.** Dropped. It needs an embedded terminal
  emulator and would redo the escape-filter security work. There is little
  gain, since leaving the interface for the guest is fine.

## Decisions made with Balen

- Approach B, rail look.
- Flags pre-answer steps, and the steps still show as answered.
- The "What next?" menu appears after flag-driven runs too (Option 2).
- Settings: one "Use defaults / Customize" step. Customize asks each value
  with its default pre-filled. Settings given as flags show as answered and
  are skipped.
- The VirusTotal result layouts below were approved as mocked.
- Root password: always asked (hidden, twice) unless `--root-password` is
  given, even with "Use defaults".

## The flow

### Entry

- `fuuin` with no mode flag, on a terminal (stdin and stdout both TTYs):
  intro line, then "What do you want to do?" with these choices:
  - Check a file (look up its hash on VirusTotal)
  - Sandbox a file (open it in a disposable MicroVM)
  - Health check (the current `--doctor`)
  - Quit
- `fuuin` with no mode flag and not on a terminal: today's clap error and
  help, unchanged in substance.
- `fuuin --check F`, `--sandbox F` or `--doctor` on a terminal: the same
  rail, with the action and file steps drawn as already answered.
- Any mode flag when not on a terminal, or with `--json`: exactly today's
  behaviour and output. No intro, no rail, no menu.

### Which file?

A text input. It accepts a typed path, or a path dropped onto the terminal
(macOS pastes it quoted or backslash-escaped, so the input strips one level
of surrounding quotes and unescapes `\ `). `~` expands. The step validates
that the path is an existing, readable regular file before accepting it.
Tab completes paths.

### Check a file

1. The file is hashed, with a spinner.
2. The key comes from `--vt-key`, then the existing resolution
   (`check::resolve_key`). If there is no key, a hidden input asks for one for
   this session only. Fuuin then prints the one line the user can add to keep
   it (the env var the resolver already reads). It is never written to disk.
   An empty answer skips the lookup and shows the hash with a note, as
   today's no-key path does.
3. VirusTotal lookup, with a spinner and the elapsed time on completion.
4. Result (see below), then "What next?".

### VirusTotal result

Every string from VirusTotal passes through `report::sanitize` before
display, as today.

Header step: `◇  VirusTotal answered (1.2s)`. The diamond is coloured by the
verdict.

- **Malicious** (`malicious > 0`): a red `MALICIOUS` tag, then "N of T
  engines flag this file", then a proportional bar (red filled, dim empty).
  Key/value block:
  - File: name and human size
  - Type
  - SHA-256, shortened to the first and last characters
  - Also seen: up to 3 names, then "…"
  - Seen: first date and last date
  Then "Top detections": up to 4 rows of engine and label. Malicious rows
  have a red dot. Suspicious rows have a yellow dot and "(suspicious)". A dim
  "+ K more · choose Show all engines" line follows when there are more. Then
  a dim link `virustotal.com/gui/file/<sha256>` (the full hash in the link,
  shortened for display only if the terminal is narrow).
- **Suspicious** (`malicious == 0 && suspicious > 0`): the same layout in
  yellow, with "N of T engines are unsure about this file".
- **Clean**: a green `CLEAN` tag, "0 of T engines flag this file", and a full
  green bar. File, type and seen lines. Then a dim reminder: "Clean means no
  engine knows it as bad, not that it's safe."
- **Never seen** (the current "unknown" outcome): a grey `UNKNOWN` tag, "VirusTotal
  has never seen this file", the short SHA-256, "Nothing was uploaded; only
  the hash left your machine.", and "New or targeted files often look like
  this." "Open it in the sandbox" comes first in "What next?" and is
  labelled "recommended".

"What next?" after a check offers:
- Open it in the sandbox
- Show all engines (only when there was a report)
- Check another file
- Quit

**Show all engines** opens a scrollable list inside the rail:
- Grouped as Malicious (N), Suspicious (N) and Undetected (N).
- Undetected engines are shown compactly, joined by " · ".
- ↑↓ scroll, `/` filters by engine or label, and Esc goes back to "What
  next?".
- A position counter such as `12 / 72` sits on the closing line.

This needs `Report` to also keep undetected engine names. That is a small
model change: collect `category == "undetected"` engine names into a new
field. `#[serde(default)]` keeps `--json` consumers working; the JSON gains
one field.

### Sandbox a file

1. "Which file?" (skipped if given).
2. **Settings.** One select:
   - `Use defaults`, with a dim summary line of the actual defaults such as
     "no network · random persona · N CPUs · M GiB · D GiB disk", computed
     from `default_resources` for this host.
   - `Customize`. Asks, one step each, with the default pre-filled:
     - network (a confirm, default No, with today's note about what network
       means)
     - hostname and user (blank = random persona)
     - lived-in files (confirm)
     - CPUs, memory and disk (validated with the existing
       `resolve_resources` rules)
     - "Show full setup details?" (confirm, default No). This is the same
       switch as `--verbose`; see "Quiet by default".

   Settings already given by flags show as answered and are not asked. If
   every setting was given by flags, the select is skipped and only the
   answered summary is drawn. `--net`/`--no-net` both count as a network
   answer.
3. **Root password.** Not part of the Defaults/Customize split, because it
   has no default. It is asked as a hidden input with confirmation, as today,
   unless `--root-password` was given. Balen chose this over generating a
   random password.
4. **Preparing the sandbox.** Rail steps with a spinner, then a check mark
   and the time taken. The step names are those the runner and front already
   use, such as Lima VM running, guest image verified, MicroVM started, and
   Booting guest.
5. A rail closing line with the attach hint: "Ctrl-] three times leaves the
   guest · Ctrl-C goes to the guest". Then the guest console, exactly as
   today.
6. After detach and teardown: `◇  Sandbox session ended (4m 12s · torn down
   cleanly)`, or a red step with today's error text if teardown failed.
   Then "What next?":
   - Sandbox it again
   - Check this file on VirusTotal (if not already checked this session)
   - Check another file
   - Quit

### Quiet by default

Today `limactl start` (when the Linux VM was stopped) prints Lima's own log
lines straight to the terminal, and `--verbose` already controls the guest
boot log. Both become one switch:

- **Default:** Lima's output is captured, not shown. The rail shows only
  `Starting Linux VM` with a spinner, then a check mark and the time taken.
  If the start fails, the last 20 captured lines are shown under the red
  step with today's what-to-do text, so failures stay debuggable.
- **`--verbose`, or "Show full setup details?" = Yes in Customize:** Lima's
  output streams as it does today, and the guest boot log shows in full, as
  `--verbose` already does. The rail steps still frame it.
- `--verbose` given as a flag shows as an answered setting and is not asked.

### Health check

The existing doctor checks are drawn as rail steps, followed by "What next?"
(Back to the menu, Quit).

### Leaving

Quit, or Esc or Ctrl-C at any question, closes the rail with `└  done` and
exits 0. A failure step stays visible in red with its what-to-do text, and
the menu still follows. The process exit code is that of the last action
(today's codes) when the user quits right after it.

### Errors

Today's `error_panel` texts are kept word for word. On the rail they become a
red `■` step with the message, plus the indented what-to-do lines under the
rail.

## How it gets made (Claude's calls; Balen can override)

- **Prompt library:** `cliclack` (0.5.x), a Rust port of clack that draws
  exactly this rail (intro, outro, select, input, password, confirm,
  spinner, progress, notes). It replaces `dialoguer` in the interactive
  paths. `dialoguer` stays only if something still needs it after the move.
- **One rendering seam:** the `ui` module gains a rail style alongside plain
  and the current styled output. A small `Surface` enum (`Plain`, `Rail`)
  is chosen once at start from `is_plain()` and whether stdin is a TTY. All
  `render_*` functions keep returning strings so they stay unit-testable.
  The current non-rail "styled" look is folded into Rail, since a TTY now
  always gets the rail.
- **Runner drawing:** the runner gets a hidden `--rail` flag in
  `RunnerArgs::to_args`, which the front passes whenever the front itself is
  on the rail. In that mode `Phase` and the boot screen (`BootScreen`: its
  spinner line and its `[ok] Booting guest` line) draw rail glyphs (`│`, `◇`,
  `✓`, braille spinner) instead of today's lines. Version-mismatch checks
  between front and runner already exist; the new flag ships in the same
  version.
- **Detection bar:** a fixed width of 40 cells, scaled down for narrow
  terminals. The filled length is `round(flagged / total × width)`, with a
  minimum of 1 cell when flagged > 0.
- **Undetected engines in `Report`:** a new `undetected_engines: Vec<String>`
  with `#[serde(default)]`.
- **Testing:** render functions are tested as strings in both Plain and Rail
  (and with hostile VirusTotal strings in Rail). Flag pre-answering and the
  "no TTY means no menu" rule are tested on the flow's decision logic with
  the prompts behind a trait so tests can script answers. The existing e2e
  transcript test keeps passing in plain mode. One added e2e check drives a
  pty and asserts the rail glyphs and the session-ended step.

## Settled after the builder review (Claude's calls)

- **One process, one loop.** The menu loop runs in a single process. The
  sandbox paths (`run_sandbox`, `run_macos`, `run_linux`) are refactored into
  a repeatable unit that returns an outcome (exit code and duration) and
  cleans up its own scratch on every return. Stop handlers are installed once
  per process. Each sandbox run gets its own fresh stop flag. The Lima
  precheck, runner-version check and sample staging rerun on each "Sandbox it
  again"; they are cheap and keep each run independent.
- **"Torn down cleanly"** is inferred from runner exit code 0. Any other
  code gives a red "Sandbox session ended with an error" step. The runner's
  own teardown output stays as is, drawn in rail style.
- **Ctrl-C and Esc.**
  - At any question, Esc and Ctrl-C both mean leave: close the rail with
    `└  done`.
  - During local work (hashing, the VirusTotal lookup, Lima prechecks),
    Ctrl-C cancels that action and returns to "What next?".
  - Once the sandbox is starting or running, today's stop handlers apply
    unchanged. Ctrl-C stops and tears down, then the rail resumes with the
    ended step and the menu.
  - The footer at "What next?" reads `esc quit`. At inner steps such as
    the engine list, it reads `esc back`.
- **Exit codes.** Leaving at the first question gives exit 0. Otherwise,
  leaving gives the exit code of the last action that ran: 0 for success,
  today's codes for failures.
- **Who may show the rail and the menu.** One gate: stdin and stdout are both
  terminals, `is_plain()` is false, and `--json` is not set. If the gate
  fails, the output is exactly today's, there is no menu, and the non-TTY
  fallbacks in `choose_net` and `choose_password` stay untouched.
- **Ordering.** Password and settings are asked after the Lima state checks,
  keeping today's fail-fast order. Runs with every setting given by flags go
  straight into the sandbox, then the menu.
- **Front and runner split.** The front draws everything up to and
  including its own phases. The runner, in `--rail` mode, draws its phases,
  the boot spinner and step, and the attach-hint closing line, because only
  it knows when the guest is ready. Both use the same glyph and indent
  helpers from `ui`, so the rail looks continuous across the process
  boundary. After the runner exits, the front draws the ended step and the
  menu.
- **Input widgets.** Use cliclack where it fits. "Which file?" (Tab
  completion, quote and escape stripping, `~`) and the engine scroller may
  be small custom widgets on crossterm, as long as they draw the same glyphs
  and colours. If Tab completion proves costly, it can be dropped; the other
  file-input behaviours cannot.
- **Session memory.** The VirusTotal key, once entered, is kept in memory
  for the rest of the process, so later checks don't ask again. Reports are
  kept in memory per file hash, which drives the "if not already checked"
  rule. Nothing is written to disk.
- **JSON.** `undetected_engines` is added to `--json` output. It is an
  additive field, so existing consumers are unaffected. This narrows the
  non-goal to "no existing field changes or disappears".

## Left to the builder

- Exact intro wording and spacing; truncation rules for long file names and
  labels on narrow terminals.
- Whether "Show all engines" is built from cliclack primitives or a small
  custom scroller drawn with the same glyphs.
- How the flow loop is structured (a state machine or a loop over an
  enum of screens), as long as the decision logic is testable without a
  terminal.
