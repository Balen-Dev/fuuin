# Guest Evidence in the Scored Report Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** The report reads the guest helper's five files, scores sixteen new guest-reported signs on the same scale as the host-observed ones, shows the process tree, file timeline and syscall trace on the page, and says plainly what the helper could not cover.

**Architecture:** `folder.rs` gains the five guest files (three parsed JSONL traces, `guest.json`, and a kallsyms comparison against the embedded kernel map) with coverage notes built from `guest.json`; `signs/guest.rs` holds the new rules over one shared pass of the traces and appends them to the fixed sign list; `html.rs` embeds the traces with a sample-first row cap; `template.html` gains three sections, a guest-helper block and a kernel-symbols block. `report.json` keeps its shape.

**Tech Stack:** Rust 2024, serde_json; the runner's `evidence::guest::summary::{compare_kallsyms, Kallsyms, KallsymsStatus, KsymExample}` and `evidence::memory::symbols::{embedded, parse_kallsyms_line, KernelMap}`; vanilla HTML/CSS/JS in the one template.

**Spec:** `docs/superpowers/specs/2026-11-27-guest-report-design.md`

## Global Constraints

- `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` stay clean after every task. No new crates.
- `report.json` keeps its shape: new signs and coverage entries only. snake_case fields, RFC 3339 UTC times.
- Every new sign has `source: "guest-reported"`; sizes strong 40 / medium 20 / weak 10; no new floor.
- Process and file rules read only lines with `"sample": true`; syscall rules read every line.
- The page: one file, `createElement`/`textContent` only, no `innerHTML`, no inline handlers, no attribute from data except `class` from a fixed set; CSP meta unchanged; works at phone width; dark only.
- Caps: JSONL traces read up to `MAX_JSON_BYTES` (256 MiB; over that `unreadable: too large (N bytes)`); `kallsyms.txt` read up to `MAX_KALLSYMS_BYTES = 16 << 20`; the page embeds at most `MAX_TRACE_ROWS = 20_000` rows per trace; `kallsyms.txt` is never embedded.
- The verdict summary never carries a guest string.
- Work on a feature branch Balen creates (`feat/guest-report`); Balen commits: never run `git add`/`git commit`/`git checkout` yourself. At each commit point write the message to a file in the scratchpad and present `git add …` and `git commit -S -F <file>`; no Co-Authored-By or AI attribution lines; wait for "Committed".
- `tests/sandbox_e2e.rs` runs only with `--ignored`, one test at a time, about six minutes each; run it once, in the background, in the final task only.

## Review Focus

1. A `processes.jsonl` where the sample's lines come after 20,000 analyst lines: the page still shows the whole sample tree. Pinned in Task 3 (`sample_tree_rows_are_kept_first`).
2. A detached session with the memory check on: the final checkpoint resets the channel after the sync, so `disconnected` is set but the helper did not die. Pinned in Task 1 (`helper_state_rules`) and Task 2 (`helper_died_rules`).
3. A `kallsyms.txt` with a hole (incomplete dump) but no moved symbol: noted, never a Rootkit sign. Pinned in Task 1 (`kallsyms_check_rules`) and Task 2 (`kallsyms_mismatch_rules`).
4. A syscall line whose `args` are not hex, whose `sockaddr` lacks `addr`, or whose `paths` is not an array: the rule skips the field, never panics. Pinned in Task 2 (`malformed_syscall_lines_do_not_panic`).
5. A session from before the helper (no `guest.json`, no traces): every guest sign is `not_checked` with the predates note, the band is unchanged, the page draws every section with its empty state. Pinned in Task 2 (`busy_fixture_fires_every_sign` update) and Task 3 (`absent_files_are_null`).

---

## File Structure

- Modify `src/report/folder.rs`: `Lines`, `KallsymsCheck`, `Completeness`, `HelperState`, `helper_state`, `kallsyms_check`, `read_jsonl`, guest coverage notes, five new `Folder` fields.
- Create `src/report/signs/guest.rs`: `Facts` (one pass over the traces), the sixteen rules, `guest_signs`.
- Modify `src/report/signs/mod.rs`: `mod guest;`, `signs()` appends `guest_signs`, `sample_ran` reads `processes.jsonl`, `Sign::guest` constructor.
- Modify `src/report/signs/disk.rs`: `persistence_technique` becomes `pub(super)`.
- Modify `src/report/verdict.rs`: test expectations for the new counts.
- Modify `src/report/html.rs`: `MAX_TRACE_ROWS`, `cap_trace`, new data keys, `cut`/`cut_sample`.
- Modify `src/report/template.html`: three sections, Session guest block, Memory kernel-symbols block, fourth glance tile.
- Create `src/report/fixtures/guest/` and `src/report/fixtures/guest-clean/`.
- Modify `src/report/mod.rs` (test: 28 signs), `tests/sandbox_e2e.rs`, `README.md`.

---

### Task 1: Read the guest files

**Files:**
- Modify: `src/report/folder.rs`
- Create: `src/report/fixtures/guest/{meta.json,memory.json,filesystem.json,connections.json,dns.json,commands.jsonl,console.log,guest.json,processes.jsonl,file_events.jsonl,syscalls.jsonl,kallsyms.txt}` and `src/report/fixtures/guest-clean/{meta.json,filesystem.json,connections.json,dns.json,commands.jsonl,console.log,guest.json,processes.jsonl,file_events.jsonl,syscalls.jsonl}`

**Interfaces:**
- Consumes: `crate::sandbox::runner::evidence::guest::summary::{compare_kallsyms, Kallsyms, KallsymsStatus, KsymExample}`, `crate::sandbox::runner::evidence::memory::symbols::{embedded, parse_kallsyms_line, KernelMap, EMBEDDED}`, `crate::sandbox::runner::evidence::guest::{PROCESSES_FILE, FILE_EVENTS_FILE, SYSCALLS_FILE, KALLSYMS_FILE, GUEST_JSON_FILE}`.
- Produces, in `folder.rs`:
  ```rust
  pub const MAX_KALLSYMS_BYTES: u64 = 16 << 20;
  /// The parsed lines of a JSONL trace, in order.
  #[derive(Debug, Default, Clone, PartialEq, Eq)]
  pub struct Lines { pub rows: Vec<Value>, pub bad: usize, pub truncated: usize }
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)] #[serde(rename_all = "snake_case")]
  pub enum Completeness { Whole, Incomplete, Unknown }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
  pub struct KallsymsCheck {
      pub status: KallsymsStatus, pub symbols: u64, pub mismatched: u64, pub moved: u64,
      pub examples: Vec<KsymExample>, pub completeness: Completeness,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize)] #[serde(tag = "state", rename_all = "snake_case")]
  pub enum HelperState { Unknown, Absent { reason: String }, Connected, Died { at: String }, Silent { at: String } }
  pub fn helper_state(meta: &Meta, guest: Option<&Value>) -> HelperState;
  pub fn kallsyms_check(text: &str, embedded: &KernelMap, guest: Option<&Value>) -> KallsymsCheck;
  // Folder gains:
  pub guest: Option<Value>, pub processes: Option<Lines>, pub file_events: Option<Lines>,
  pub syscalls: Option<Lines>, pub kallsyms: Option<KallsymsCheck>, pub helper: HelperState,
  ```

Rules the implementer follows:
- `read_jsonl(path) -> Result<Lines, OpenError>` generalises `read_commands`: capped at `MAX_JSON_BYTES`, blank lines skipped, a bad line counted in `bad`, a parsed line whose `truncated` is `true` counted in `truncated`. `commands` keeps its `Option<Vec<Value>>` type (`Lines::rows`).
- `guest.json` is read with `read_json`; `helper` is computed from it before the traces so their notes can use it.
- `helper_state`: no `guest.json` → `Unknown`; `guest["absent"]` a string → `Absent { reason }`; else when `meta.end` is `None` or its `reason` is `detached` or `signal`, and `guest["disconnected"]` is a string `at`: `sync_at_detach == "not connected"` → `Died { at }`, `== "timed out"` → `Silent { at }`, else `Connected`; every other case → `Connected`.
- `kallsyms_check`: `compare_kallsyms(text, embedded)` gives status, symbols, mismatched, examples. `moved` is the report's own pass: parse every line with `parse_kallsyms_line`, build `by_name: HashMap<&str, Vec<u64>>` and `embedded_at: HashSet<(u64, &str)>` from `embedded.symbols()`; for each embedded `(addr, name)` not listed by the guest at `addr`, `moved += 1` when `by_name[name]` has an address not in `embedded_at` for that name. `completeness`: `guest["kallsyms"]["status"]` is `"incomplete"` → `Incomplete` and `status` is set to `KallsymsStatus::Incomplete` when it was `Match` or `Mismatch`; any other string → `Whole`; missing or not a string → `Unknown`. The embedded map is parsed once per `read_folder` call, only when `kallsyms.txt` is present; a parse failure makes the file `unreadable: no embedded map`. A file over `MAX_KALLSYMS_BYTES` is `unreadable: too large (N bytes)`.
- Coverage entries, in this order after `console.log`: `guest.json` (missing note `not written: no guest helper evidence in this session`), `processes.jsonl`, `file_events.jsonl`, `syscalls.jsonl`, `kallsyms.txt`. Missing note for the four guest files: no `guest.json` → `not written: no guest helper evidence in this session`; `Absent { reason }` → `reason`; `guest["lines"][key]` is 0 (keys `processes`, `file_events`, `syscalls`; for `kallsyms.txt` use `guest["kallsyms"]["symbols"]`) → `the helper sent no <processes|file events|syscall|kallsyms> lines`; else `not written`. Present note, parts joined with `; `, `None` when empty: `N unreadable line(s)`, `N truncated line(s)`, `capped at <guest.lines.key> lines; later lines were dropped` when `guest["capped"]` contains the stream name (`proc`, `file`, `sys`, `ksym`; for `ksym` the part is `capped; later text was dropped`), `N line(s) dropped in the guest` from `guest["dropped"][proc|file|ksym]` or, for syscalls, `N syscall event(s) lost in the guest (ring R, incomplete I, audit backlog A)` from `dropped.syscalls` and `syscall_loss`, `N line(s) never arrived` as the sum of `to - from + 1` over `guest["gaps"]` for the stream, and last, for every guest file, `the helper died at <at>` or `the helper went silent at <at>` from `helper`. Plurals: `1 truncated line`, `2 truncated lines`.
- `list_files` is unchanged; `meta.files` already describes the guest files.
- Fixture `guest`: host files copied from `busy` but `meta.json` `end` is `{reason: "detached", unexpected: false, detail: ""}`, `settings.memory_check: "end"`, and `files` lists the five guest files with `source: "guest-reported"` (`syscalls.jsonl` with the runner's accuracy string). `guest.json`: `connected` and `disconnected` set, `sync_at_detach: "not connected"`, `helper {version: "0.1.0", protocol: 1, boot: "b1"}`, `lines {processes: 15, file_events: 8, syscalls: 12}`, `dropped {proc: 2, file: 0, ksym: 0, syscalls: 312}`, `syscall_loss {ring: 300, incomplete: 2, audit_lost: 10}`, `capped: ["proc"]`, `bad_lines: 1`, `gaps: [{stream: "file", from: 4, to: 5}]`, `rejected: 1`, `tamper: ["audit_tampered:enabled=0 at 2026-11-21T20:30:50Z"]`, `audit_tamper_events: 1`, `overflow: 0`, `overflow_streams: []`, `unavailable: []`, `degraded: []`, `kallsyms: {status: "mismatch", symbols: 3, mismatched: 42705, examples: []}`, `shutdown: null`, `absent: null`, `reconnects: 1`, `reconnects_after_checkpoint: 1`, `last_heartbeat`, `silent_s: 20`. `processes.jsonl` (every line `sample: true` unless said), 16 lines: twelve `start` lines forming a tree 5 deep rooted at pid 400 `/tmp/u` (`cmd: ["/tmp/u"]`, uid 1000) → 401 `/bin/busybox` with `cmd: ["sh", "-c", "…"]` → 402 `/usr/bin/python3` → 403 (child of 402) → 404 (child of 403), and 405..411 children of 402; the children's `cmd[0]` are plain non-shell names (`worker1` …), one of them carries `"truncated": true` and one has a `cmd` word equal to `</script><!-- ‮\u0000x`; one `setuid` line for pid 401 with `uid: 0, from_uid: 1000`; one `exit` for 400 with `code: 0, signal: null`; one analyst line `sample: false` for `/bin/busybox` `cmd ["ls"]`; one line that is not JSON. So 15 rows parse, `bad == 1`, `truncated == 1`. `file_events.jsonl` (`sample: true` unless said): `create /etc/cron.d/x`, `close_write /etc/ld.so.preload`, `rename /tmp/y old_path /tmp/x`, `delete /sample/evil.bin`, `rename /tmp/gone old_path /tmp/u`, `create /tmp/</script><!-- ‮\u0000x` with `truncated: true`, `create /tmp/e2e-marker` with `sample: false`, `attrib /home/peter/.ssh/authorized_keys`. `syscalls.jsonl`, 12 lines, one each for `execve` (`argv: ["/tmp/u"]`, `comm` `</script><!-- ‮\u0000x`), `ptrace` (`success: false, ret: -1`), `finit_module` (`success: false, ret: -38`), `mount` (`paths: ["/proc"]`), `socket` with `args: ["0x11","0x3","0x300","0x0"]`, `socket` with `args: ["0x2","0x1","0x0","0x0"]`, `bpf` (`success: true`), `memfd_create`, `mprotect`, `connect` with `sockaddr {family: "inet", addr: "93.184.216.34", port: 443}` and `ret: -111`, `connect` with `sockaddr {family: "unix", path: "/run/</script>"}`, `sendto` with `sockaddr {family: "inet", addr: "172.16.3.1", port: 53}`; the `mprotect` line carries `"truncated": true`. `kallsyms.txt`: three lines, one of which is an embedded code symbol at another address (take any `T` line from `guest/kernel-symbols-aarch64.txt` and add `0x1000` to its address) and two that are not in the map.
- Fixture `guest-clean`: host files copied from `clean` (`memory_check` absent, `end` detached) plus `guest.json` with `connected` set, `disconnected: null`, `sync_at_detach: "done"`, `lines {processes: 3, file_events: 2, syscalls: 2}`, every count 0, `capped: []`, `gaps: []`, `tamper: []`, `rejected: 0`, `kallsyms: {status: "match", symbols: 42707, mismatched: 0, examples: []}`, `shutdown: null`, `absent: null`; `processes.jsonl`: `start` of `/sample/report-viewer` pid 500 `sample: true`, its `exit` code 0, and one `sample: false` analyst `ls`; `file_events.jsonl`: `create /tmp/viewer.lock` `sample: true` and `create /home/alice/.ash_history` `sample: false`; `syscalls.jsonl`: `execve` of `/sample/report-viewer` and an `openat` of `/tmp/viewer.lock`. No `kallsyms.txt` in the fixture: the tests that need a match write `symbols::EMBEDDED` into the temp copy.

- [ ] **Step 1: Write the fixtures and the failing tests** in `folder.rs` `mod tests`:

```rust
#[test] fn guest_fixture_reads_the_guest_files() { /* read_folder(fixture("guest")): coverage order ends with guest.json, processes.jsonl, file_events.jsonl, syscalls.jsonl, kallsyms.txt, all Present; processes.rows.len()==15, bad==1, truncated==1; file_events.rows.len()==8, truncated==1; syscalls.rows.len()==12, truncated==1; helper==Died{at: <guest.json disconnected>}; processes.jsonl note == "1 unreadable line; 1 truncated line; capped at 15 lines; later lines were dropped; 2 lines dropped in the guest; the helper died at <at>"; file_events.jsonl note contains "2 lines never arrived"; syscalls.jsonl note contains "312 syscall events lost in the guest (ring 300, incomplete 2, audit backlog 10)"; kallsyms: status Mismatch, symbols==3, mismatched==symbols::embedded().unwrap().symbols().len() as u64 (no guest line sits at an embedded address), moved==1, completeness Whole */ }
#[test] fn guest_clean_fixture_is_quiet() { /* helper==Connected; every guest note None except kallsyms.txt Missing with note "the helper sent no kallsyms lines"; after writing symbols::EMBEDDED to kallsyms.txt: status Match, moved 0, mismatched 0, symbols 42707, completeness Whole */ }
#[test] fn pre_helper_session_notes_no_guest_evidence() { /* fixture("busy"): guest.json and the four files Missing with note "not written: no guest helper evidence in this session"; helper==Unknown; guest, processes, file_events, syscalls, kallsyms all None */ }
#[test] fn absent_helper_note_is_the_runner_reason() { /* guest-clean with guest.json {"absent":"the helper never connected", ...} and the traces removed: each trace Missing with that note; helper==Absent */ }
#[test] fn connected_helper_that_sent_nothing() { /* guest-clean, lines.processes=0, processes.jsonl removed → note "the helper sent no processes lines"; lines.syscalls>0 and syscalls.jsonl removed → "not written" */ }
#[test] fn helper_state_rules() { /* table over (end.reason, disconnected, sync_at_detach): ("detached", Some, "not connected") Died; ("detached", Some, "timed out") Silent; ("detached", Some, "done") Connected; ("guest_exited", Some, "not connected") Connected; ("error", Some, _) Connected; ("detached", None, _) Connected; end None with Some+"not connected" Died */ }
#[test] fn kallsyms_check_rules() { /* embedded text → Match/Whole; embedded text minus its first 100 lines with guest.kallsyms.status "incomplete" → status Incomplete, mismatched 100 (or the number of code symbols among them), moved 0; same text with one line's address changed → moved 1; all addresses "0000000000000000" → Hidden; "not a kallsyms\n" → Unparsed; no guest.json → completeness Unknown; status "match" in guest.json but text mismatching → status Mismatch, Whole */ }
#[test] fn too_large_guest_files_are_unreadable() { /* set_len(MAX_JSON_BYTES+1) on syscalls.jsonl → Unreadable "too large (…)"; set_len(MAX_KALLSYMS_BYTES+1) on kallsyms.txt → Unreadable "too large (…)" */ }
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test --lib report::folder`
Expected: compile errors (new fields and functions missing).

- [ ] **Step 3: Implement `Lines`, `read_jsonl`, `HelperState`, `helper_state`, `KallsymsCheck`, `kallsyms_check`, the guest coverage notes and the new `Folder` fields**

The embedded map: `let embedded = symbols::embedded();` evaluated lazily with a local `OnceCell<Result<KernelMap, String>>` inside `read_folder`.

- [ ] **Step 4: Run the tests, clippy and fmt**

Run: `cargo test --lib report && cargo clippy --all-targets -- -D warnings && cargo fmt --check`
Expected: all pass (existing tests untouched; `busy` and `clean` coverage lists grow by five entries, so update `busy_fixture_reads_everything_present` and `missing_meta_is_the_only_error` to the new list).

- [ ] **Step 5: Commit point**

Write `<scratchpad>/commit-1.txt`: `feat(report): read the guest helper's files with coverage notes`. Present:

```bash
git add src/report/folder.rs src/report/fixtures
git commit -S -F <scratchpad>/commit-1.txt
```

Wait for "Committed".

---

### Task 2: Guest sign rules

**Files:**
- Create: `src/report/signs/guest.rs`
- Modify: `src/report/signs/mod.rs`, `src/report/signs/disk.rs` (`persistence_technique` → `pub(super)`), `src/report/verdict.rs` (tests), `src/report/mod.rs` (test: 28 signs)

**Interfaces:**
- Consumes: `Folder` fields from Task 1; `Sign`, `Size`, `Status`, `Attack`, `not_read`, `plural`, `some_of`, `is_local_destination`, `Distinct` from `signs/mod.rs`; `disk::persistence_technique`.
- Produces:
  ```rust
  // signs/mod.rs
  pub const GUEST: &str = "guest-reported";
  impl Sign { fn guest(id, title, section, status) -> Sign /* like new, source GUEST */ }
  // signs/guest.rs
  pub(super) fn guest_signs(f: &Folder) -> Vec<Sign>; // 16 signs in the spec's order
  pub const SHELLS: &[&str]; pub const INTERPRETERS: &[&str]; // name prefixes
  pub fn program_name(line: &Value) -> &str; // base name of cmd[0], else of exe
  ```
  `signs()` becomes the 12 rules followed by `guest_signs(f)`.

Rules the implementer follows:
- `Facts::new(f)` makes one pass over `processes`, `file_events` and `syscalls` and holds what every rule needs: sample-tree starts (pid, ppid, uid, exe, program name), `setuid` lines, exits, sample exe set, the file events by kind, and per-syscall counts plus the matched lines for the rules (ptrace/process_vm_writev, init_module/finit_module, mount/umount2, raw sockets, bpf/perf_event_open/kexec_load/reboot, memfd_create, mprotect, outbound connect/sendto with success flags and distinct addresses). `guest_signs` builds it once.
- A rule whose file is `None` returns `not_checked` with `not_read(f, file)`; the evidence list names the file(s) read.
- Program names: `SHELLS = ["sh","ash","dash","bash","zsh","ksh"]` (exact), `INTERPRETERS = ["python","perl","ruby","php","node","lua","tclsh","awk","gawk"]` (prefix). `program_name` is the base name of `cmd[0]` when `cmd` is non-empty, else of `exe`; a line matches when either its `cmd[0]` base or its `exe` base matches.
- `process_tree`: distinct sample pids; depth is the longest `ppid` chain among them (a root is depth 1); running at the end = sample pids with a `start` and no `exit`. Fired weak when pids ≥ 10 or depth ≥ 4; detail `N processes, depth D, M still running at the end` in both states.
- `gained_root`: a sample `setuid` with `uid == 0`: `from_uid` present and non-zero → fired; absent → noted `uid became 0; the previous uid is unknown`; `from_uid == 0` ignored.
- `guest_persistence`: events `create|modify|close_write|rename|attrib` with `sample: true` whose `path` matches `persistence_technique`; attack list deduplicated like `persistence`.
- `deleted_itself`: `delete` with `path`, or `rename` with `old_path`, under `/sample/` or equal to a sample start's `exe`.
- Hex args: `u64::from_str_radix(s.trim_start_matches("0x"), 16).ok()`; a non-hex arg is skipped. `raw_sockets`: `socket` with `args[0] == 17` or `args[1] & 0xf == 3`.
- `fileless_code`: any `memfd_create` → fired medium; else any `mprotect` → fired weak; else clear.
- `guest_outbound`: `connect`/`sendto` with `sockaddr.family` `inet`/`inet6` and `is_local_destination(addr) == Some(false)`; distinct addresses in first-seen order; detail `N destination(s): a, b` + `, all failed` when every matching call has `success: false`.
- `kallsyms_mismatch`, `helper_died`, `audit_tampered`, `trace_gaps`: exactly the spec table rows (status per case, details as given; `trace_gaps` is `Noted` when any of `dropped.*`, `gaps`, `capped`, `bad_lines`, `overflow`, `syscall_loss.*` is non-zero or `sync_at_detach == "timed out"`, else `Clear` with `every line arrived`). These four read `guest.json` and `kallsyms.txt` through `f.guest`, `f.kallsyms`, `f.helper`.
- `sample_ran(f)` returns true also when `f.processes` has a `start` with `sample: true`.
- Verdict tests: `clean_with_sample_run_is_none` expects `"None: 0 signs fired, 20 checks did not run"`; `busy_is_critical_and_capped` expects 28 signs; `generate_writes_both_files_private_and_twice` expects 28.

- [ ] **Step 1: Write the failing tests** in `signs/guest.rs` `mod tests` (reuse `by_id`, `edit`, `signs_of` from `signs::tests`; add a `jsonl(dir, file, lines: &[Value])` writer helper):

```rust
#[test] fn guest_fixture_fires_every_guest_sign() { /* fixture("guest"): ids after vt_detections == [spawned_shell, process_tree, gained_root, guest_persistence, deleted_itself, process_injection, kernel_module, mounts, raw_sockets, kernel_interfaces, fileless_code, guest_outbound, kallsyms_mismatch, helper_died, audit_tampered, trace_gaps]; every one source "guest-reported"; statuses: all Fired except trace_gaps Noted; points 20,10,40,40,20,20,40,20,20,20,20,10,40,20,40,0; spawned_shell detail "2 processes: sh, python3" (busybox sh counted via cmd[0]); process_tree detail starts "12 processes, depth 5"; gained_root attack T1548; guest_persistence attacks contain T1053.003 and T1098.004; deleted_itself detail contains "/sample/evil.bin" and "/tmp/u"; kernel_module detail contains "all failed"; raw_sockets detail "1 socket"; fileless_code size Medium; guest_outbound detail "1 destination: 93.184.216.34, all failed" (172.16.3.1 is inside, unix is skipped); kallsyms_mismatch detail contains "(1 moved)"; helper_died detail contains "did not come back"; audit_tampered detail contains "audit_tampered:enabled=0"; trace_gaps detail contains "312 syscall events lost" */ }
#[test] fn guest_clean_fixture_is_clear() { /* every guest sign Clear, points 0, except kallsyms_mismatch NotChecked with note "the helper sent no kallsyms lines"; after writing EMBEDDED to kallsyms.txt it is Clear; process_tree detail "1 process, depth 1, 0 still running at the end" */ }
#[test] fn busy_fixture_guest_signs_are_not_checked() { /* every guest sign NotChecked with note "not written: no guest helper evidence in this session" */ }
#[test] fn shell_and_interpreter_names() { /* program_name on cmd ["sh","-c"] exe /bin/busybox → "sh"; cmd [] exe /usr/bin/python3.11 → "python3.11" and matches; "/opt/nodejs/node" matches; "shell-helper" does not; sample:false sh never fires */ }
#[test] fn process_tree_thresholds() { /* one root with 8 flat children (9 pids, depth 2) → Clear "9 processes, depth 2, 9 still running at the end"; one root with 9 flat children (10 pids) → Fired; a chain of 3 (depth 3) → Clear; a chain of 4 (depth 4) → Fired; a pid that execs twice counts once */ }
#[test] fn gained_root_rules() { /* from_uid 1000 → Fired; absent → Noted; from_uid 0 → Clear; uid 1000 → Clear */ }
#[test] fn file_rules() { /* close_write /etc/ld.so.preload sample:true → guest_persistence Fired T1574.006; the same sample:false → Clear; delete of a sample start's exe /tmp/u → deleted_itself Fired; delete /tmp/other → Clear */ }
#[test] fn syscall_rules() { /* socket args ["0x2","0x1",…] → raw_sockets Clear; ["0x2","0x3",…] → Fired; ["0x11","0x1",…] → Fired; mprotect only → fileless_code Weak; memfd_create → Medium; reboot success:true → kernel_interfaces attack T1529; bpf only → no attack; connect inet 172.16.3.1 → guest_outbound Clear; inet6 2606:4700::1111 → Fired */ }
#[test] fn malformed_syscall_lines_do_not_panic() { /* lines with args ["zz"], args "x", sockaddr {} , paths 7, missing syscall key: signs_of returns 28 signs, no panic */ }
#[test] fn kallsyms_mismatch_rules() { /* guest fixture → Fired; guest.json kallsyms.status "incomplete" and kallsyms.txt rewritten so moved==0 → Noted detail starts "the dump is not whole"; moved==1 with incomplete → Fired; no guest.json entry (completeness Unknown) and moved 0 → Noted; hidden → Noted; unparsed → Noted; missing → NotChecked */ }
#[test] fn helper_died_rules() { /* guest fixture → Fired; sync_at_detach "done" → Clear; "timed out" → Noted "did not answer the sync at detach"; end.reason guest_exited → Clear "the guest closed the channel itself"; absent → Noted; no guest.json → NotChecked */ }
#[test] fn audit_tampered_rules() { /* tamper [] and audit_tamper_events 0 and rejected 1 → Noted "1 connection did not authenticate…"; tamper non-empty → Fired strong; all zero → Clear */ }
#[test] fn sample_ran_from_processes() { /* guest-clean with commands.jsonl removed → sample_ran true; with processes.jsonl removed too → false */ }
#[test] fn too_large_traces_leave_signs_not_checked_and_inconclusive() { /* guest-clean, set_len(MAX_JSON_BYTES+1) on the three traces, commands.jsonl removed: process/file/syscall signs NotChecked with note starting "too large"; verdict Inconclusive mentions "3 evidence file(s)" */ }
#[test] fn twenty_thousand_syscalls_score_in_time() { /* 20,000 openat lines: guest_signs under 1 s */ }
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test --lib report::signs`
Expected: compile error (`guest` module missing).

- [ ] **Step 3: Implement `signs/guest.rs`, wire `guest_signs` and `GUEST` into `signs/mod.rs`, widen `persistence_technique`, update `sample_ran`, and update the count expectations in `verdict.rs`, `mod.rs` and `busy_fixture_fires_every_sign` (guest signs are `NotChecked` on `busy`)**

- [ ] **Step 4: Run the tests, clippy and fmt**

Run: `cargo test --lib report && cargo clippy --all-targets -- -D warnings && cargo fmt --check`
Expected: all pass.

- [ ] **Step 5: Commit point** — `<scratchpad>/commit-2.txt`: `feat(report): sixteen guest-reported signs`; `git add src/report`; wait for "Committed".

---

### Task 3: Embed the traces

**Files:**
- Modify: `src/report/html.rs`

**Interfaces:**
- Consumes: `Folder::{guest, processes, file_events, syscalls, kallsyms, helper}`, `Lines`.
- Produces:
  ```rust
  pub const MAX_TRACE_ROWS: usize = 20_000;
  /// The rows kept for the page: sample-tree rows first when `sample_first`, then the rest, sorted by `n`. Returns (rows, cut, cut_sample).
  fn cap_trace(lines: Option<&Lines>, sample_first: bool) -> (Value, usize, usize);
  ```
  Data object keys added: `guest`, `processes`, `file_events`, `syscalls`, `kallsyms`, `helper`, `cut.processes`, `cut.file_events`, `cut.syscalls`, `cut_sample.processes`, `cut_sample.file_events`. Absent files are `null`; `helper` is always an object.

Rules the implementer follows:
- `cap_trace` with `sample_first`: take every row with `"sample": true` up to the cap (cut ones count in `cut_sample`), then rows with any other `sample` value in order until the cap, then sort the kept rows by `n` (missing or non-numeric `n` sorts last, stable). Without `sample_first`: the first `MAX_TRACE_ROWS` rows. `cut` is the total rows left out.
- `syscalls` uses `sample_first = false`; the other two `true`.
- `sanitize_value` covers the new keys as before; nothing bypasses it.

- [ ] **Step 1: Write the failing tests** in `html.rs` `mod tests`:

```rust
#[test] fn guest_page_is_safe_and_has_the_guest_keys() { /* fixture("guest"): page "</script>" count == template's; no "<img"; data block parses; data.processes is array of 15 rows; data.file_events, data.syscalls arrays; data.guest object; data.kallsyms.status == "mismatch"; data.helper.state == "died" with at; the cmd word, path, comm and sockaddr.path hostile strings come back sanitised ("</script><!-- \u{FFFD}\u{FFFD}x" and "/run/</script>"); cut == {…, processes:0, file_events:0, syscalls:0}; cut_sample == {processes:0, file_events:0} */ }
#[test] fn sample_tree_rows_are_kept_first() { /* guest-clean processes.jsonl rewritten as 25,000 sample:false starts (n 1..25000) then 100 sample:true starts (n 25001..): embedded 20,000 rows; every sample:true row present; rows sorted by n; cut.processes 5100; cut_sample.processes 0. Then 20,100 sample:true rows alone: 20,000 kept, cut_sample 100 */ }
#[test] fn syscalls_keep_the_first_rows() { /* 20,005 lines → 20,000 kept, cut.syscalls 5, first row n == 1 */ }
#[test] fn absent_guest_files_are_null() { /* fixture("clean"): guest, processes, file_events, syscalls, kallsyms null; helper == {"state":"unknown"} */ }
```

- [ ] **Step 2: Run them to see them fail** — `cargo test --lib report::html`; expected: assertion failures on missing keys.

- [ ] **Step 3: Implement `cap_trace` and the new keys in `data_object`**

- [ ] **Step 4: Run the tests, clippy and fmt** — `cargo test --lib report && cargo clippy --all-targets -- -D warnings && cargo fmt --check`; expected: all pass.

- [ ] **Step 5: Commit point** — `<scratchpad>/commit-3.txt`: `feat(report): embed the guest traces, sample tree first`; `git add src/report/html.rs`; wait for "Committed".

---

### Task 4: The page

**Files:**
- Modify: `src/report/template.html`
- Modify: `src/report/html.rs` (only if a test needs a new `TEMPLATE` assertion)

**Interfaces:**
- Consumes: the data keys from Task 3; `R.signs` entries for the new ids; `R.coverage` for the five new files.
- Produces: `renderProcesses`, `renderFileEvents`, `renderSyscalls` in `SECTIONS` after `disk` with ids `processes`, `file_events`, `syscalls` and titles `Processes`, `File timeline`, `Syscalls`; a `Guest helper` block in `renderSession`; a `Guest kernel symbols` block in `renderMemory` (also when `D.memory` is null: the section then shows the block and the `missing` empty state); a fourth tile `Guest` in `glancePanel`.

Rules the implementer follows (the spec's "The page" section is the full description; these pin the parts a reader could do two ways):
- Processes: roots are sample-tree starts whose `ppid` is not a sample-tree pid; children nest under their parent; a pid with several `start` lines (exec) shows each as its own node under the same parent; end states from the pid's last `exit` line: `exit N`, `killed by signal N`, else `still running at the end`; `setuid` lines render as an indented line `uid X → Y` under the process, red when `Y === 0`. The "All processes" table has the `Sample tree | All` segment (default `Sample tree`) and a text filter over exe, cmd and cwd. Header count: `N in the sample tree`.
- File timeline: table columns time, event tag (`create` → `tag add`, `delete` → `tag del`, `rename` → `tag ev`, others `tag mod`), path (`old → new` for rename), kind, pid, sample tag; segment `Sample | All` (default `Sample`), event-kind segment (`All | create | modify | close_write | delete | rename | attrib`), text filter over `path` and `old_path`; a `truncated` row appends a `tag` reading `cut`.
- Syscalls: chip row of the top 12 syscall names by count (the rest `… and N more`); clicking a chip sets the text filter to the name; table columns time, pid, comm, syscall, result (`ok` or the errno number in red), detail cell (argv joined by space for `execve`/`execveat`; `sockaddr` as `family addr:port` or `unix path`; else the first three `paths` joined by `, `), cwd; text filter over syscall, comm, exe, paths, argv, sockaddr; a `Failed only` checkbox-styled button; the accuracy callout from `META.files["syscalls.jsonl"].accuracy`. Header count: `N calls`.
- Each of the three: the coverage note as a `callout info` when present; the cut note (`Showing 20,000 of N lines (every sample-tree line is kept); the full list is in <file>.`, or `Showing the first 20,000 sample-tree lines of N; …` when `cut_sample` is non-zero, or the plain `Showing the first 20,000 of N; …` for syscalls); the `missing` empty state when the file is `null`.
- Session's `Guest helper` block: a `kv` grid with state (`Connected` / `Died at <t>` red / `Went silent at <t>` amber / `Never connected: <reason>` / `No guest.json`), helper version + protocol, connected, disconnected, last heartbeat and silent seconds, reconnects (`N, M after a checkpoint`), lines per file, dropped per stream, capped streams, bad lines, gaps count, rejected, shutdown request and checkpoint, sync at detach; each `tamper` entry a red `callout`.
- Memory's `Guest kernel symbols` block (before Checkpoints): status word coloured (`mismatch` red, `match` green, else grey), symbols received, mismatched and moved counts, completeness word, and the examples table (symbol, embedded address, guest address or `missing`).
- Glance tile `Guest`: big number = sample-tree process count; text `M file events, K syscalls`; when `helper.state` is `died`/`absent`/`unknown`, big `—` dimmed and the state sentence. `.tiles` becomes `repeat(4, minmax(0,1fr))` at desktop, `1fr` on phone (already).
- No new CSS colours outside the existing variables; the nested list uses `border-left: 1px solid var(--edge)` indentation.

- [ ] **Step 1: Extend the template test** in `html.rs`: `template_lists_the_new_sections` asserts `TEMPLATE` contains `id: 'processes'`, `id: 'file_events'`, `id: 'syscalls'`, `Guest helper`, `Guest kernel symbols`, and still none of `innerHTML`, `onerror`, `onclick`, `http://`, `https://`, `src="`, `href="`.

- [ ] **Step 2: Run it to see it fail** — `cargo test --lib report::html::tests::template_lists_the_new_sections`; expected: FAIL.

- [ ] **Step 3: Write the three renderers, the two blocks and the tile in `template.html`**, using the frontend-design skill for the look and the existing helpers (`el`, `add`, `table`, `kv`, `emptyState`, `missing`, `cutNote`, `fmtClock`, `words`).

- [ ] **Step 4: Render both fixtures and check them in a browser**

Run: copy `src/report/fixtures/guest` and `guest-clean` into the scratchpad (write `symbols::EMBEDDED` as `kallsyms.txt` into the clean copy with a small `cargo test`-free script: `cp guest/kernel-symbols-aarch64.txt <copy>/kallsyms.txt`), then `cargo run -- --report <copy>` for each, and open each `report.html` with the built-in browser (`file://`). Check at desktop and phone widths: the three sections draw with counts, filters and chips work, the hostile strings show as text, the Guest tile and blocks are right, no console errors (`read_console_messages`). Expected: no errors; a screenshot of each section saved to the scratchpad for the final report.

- [ ] **Step 5: Run the tests, clippy and fmt** — `cargo test --lib report && cargo clippy --all-targets -- -D warnings && cargo fmt --check`; expected: all pass.

- [ ] **Step 6: Commit point** — `<scratchpad>/commit-4.txt`: `feat(report): process tree, file timeline and syscall sections`; `git add src/report/template.html src/report/html.rs`; wait for "Committed".

---

### Task 5: README, e2e assertions, final verification

**Files:**
- Modify: `README.md` (Report section), `tests/sandbox_e2e.rs`

Rules the implementer follows:
- README "Report": the sign table becomes "The twenty-eight signs", grouped by section with the sixteen guest rows (title, fires when, size, ATT&CK) and a `guest-reported` mark; the "Trust" paragraph at line 243 is rewritten as in the spec (same scale, tier on every card, the channel signs say when the helper was silenced, the four guest coverage notes); the caps sentence in the first bullet adds `20,000 lines of each of processes.jsonl, file_events.jsonl and syscalls.jsonl (the sample's own lines first)` and `kallsyms.txt is compared with the built-in kernel map, not embedded`; the Inconclusive paragraph adds `or processes.jsonl shows no process running the sample`; the "did not run" example sentence stays.
- e2e: `the_session` asserts `signs.len() == 28`; `sandbox_end_to_end_guest_helper` asserts `sign_status` `spawned_shell`, `kallsyms_mismatch`, `helper_died`, `audit_tampered`, `trace_gaps` are `clear` and `report.html` contains `/sample/hello-elf`; `sandbox_end_to_end_memory_check_at_shutdown` and `sandbox_end_to_end_guest_shutdown_checkpoint` assert `helper_died` is `clear`; the memory-check detached assertion goes wherever a detached run with `--memory-check` exists (`sandbox_end_to_end_no_net` if it sets the flag, else the shutdown-checkpoint run's detached variant); no new runs.

- [ ] **Step 1: Update `README.md` and `tests/sandbox_e2e.rs`**

- [ ] **Step 2: Compile the e2e target and run the fast checks**

Run: `cargo test --no-run && cargo clippy --all-targets -- -D warnings && cargo fmt --check && cargo test`
Expected: all pass.

- [ ] **Step 3: Run the macOS e2e suite once, in the background** (`cargo test --test sandbox_e2e -- --ignored --test-threads=1`, `run_in_background: true`, timeout 600000 ms per call; it needs the Lima VM and the guest-v2 image, see the test module docs). Expected: every run passes; the guest run prints the verdict with 28 signs. If the VM is not available, say so in the final report rather than claiming a pass.

- [ ] **Step 4: Commit point** — `<scratchpad>/commit-5.txt`: `docs: guest evidence in the report, with e2e assertions`; `git add README.md tests/sandbox_e2e.rs docs/superpowers/specs/2026-11-27-guest-report-design.md docs/superpowers/plans/2026-11-27-guest-report.md`; wait for "Committed".
