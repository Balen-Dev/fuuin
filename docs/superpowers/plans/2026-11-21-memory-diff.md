# Memory and Kernel Diffing Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** An opt-in memory check that, at login, at optional intervals and at the end of a session, finds every guest RAM page written since the previous checkpoint, sorts it by kernel region, compares kernel code and read-only data with its login state, and writes `memory.json`; off by default.

**Architecture:** Firecracker's dirty-page tracking plus Diff snapshots into a separate, capped tmpfs inside the jail give the written pages as a sparse file; a `memory` module under the runner's `evidence` walks the file's data extents, maps guest physical addresses to regions and symbols using a pinned kernel map artifact, keeps a cumulative baseline of kernel pages, and classifies differences. The console bridge gains hooks (login, interval tick, shutdown command) that run checkpoints synchronously on the bridge thread. A hidden runner command produces the kernel map artifact once per pinned kernel.

**Tech Stack:** Rust 2024; existing crates (serde_json, libc, sha2). Firecracker v1.18 API over the existing hand-rolled HTTP client (`api_put`; `PATCH` added). Linux `SEEK_DATA`/`SEEK_HOLE` (tmpfs supports them; APFS does for the macOS unit tests).

**Spec:** `docs/superpowers/specs/2026-11-21-memory-diff-design.md`

## Global Constraints

- Modes: `off` (default), `end`, `every=<N>` with N in 1..=120 minutes. Flag `--memory-check <MODE>`; guided select `Memory check` with `Off` (default), `At the end`, `Every N minutes` (then `Minutes between checkpoints`, default 5). Warning text for periodic, verbatim: `Each checkpoint pauses the guest for a few seconds, keeps the changed pages in RAM until they are analysed, and a sample can notice the pause.` Summary words: `no memory check` / `memory check at end` / `every N min`.
- When the mode is not `off`: machine config `track_dirty_pages: true`; boot line `panic=0` instead of `panic=1`; a tmpfs at `<chroot>/snap` owned by the jail uid/gid, mode 0700, sized to the smaller of the guest RAM and (session budget − 512 MB); snapshot files only there; deleted after analysis.
- Checkpoint = `PATCH /vm {"state":"Paused"}` → `PUT /snapshot/create {"snapshot_type":"Diff","snapshot_path":"/snap/state","mem_file_path":"/snap/mem"}` → `PATCH /vm {"state":"Resumed"}` (no resume at detach). The guest is always resumed if it was paused, on every error path. Triggers: `login`, `interval`, `detach`, `shutdown`.
- Memory file offset 0 = guest physical `0x8000_0000`; the kernel Image is loaded at `0x8020_0000` with `text_offset` 0 (verified from the Image header); pages are 4096 bytes.
- Regions come from the kernel map artifact's `/proc/iomem` lines (`Kernel code`, `Kernel rodata`, `Kernel data`, `Kernel bss`, physical ranges); symbols from its `/proc/kallsyms` lines; virtual→physical offset = `virt(_text) − phys(Kernel code start)`. Without the artifact, findings carry only physical addresses and `"symbols": null`.
- Self-patch classification (ruling; the CI kernel lacks `CONFIG_KALLSYMS_ALL`, so the jump-table bounds are not in the map): a code difference is `"class": "self_patch"` only when it is exactly 4 bytes, 4-byte aligned, and both old and new instruction are in {NOP `0xd503201f`, an unconditional `B` (top 6 bits `000101`)}; everything else in code or rodata is `"class": "modified"`. Self-patch is yellow on the rail, modified is red.
- Findings are cumulative versus the login state: the runner keeps the current bytes of every kernel code/rodata page written so far; a page back to its login state leaves `findings` and is listed in `restored`.
- `memory.json` shape is the spec's, with `final_check` set to `"done"` or `"missed: the guest shut down before the final check"`; every file is host-observed; `meta.json.settings.memory_check` records the mode.
- Rail lines: green `✓ Memory check  kernel unchanged · N pages written (user space)`; yellow `Memory check: kernel self-patch at <symbol>+0x<off> (N sites)`; red `■ Memory check: kernel code modified at <symbol>+0x<off> (<len> bytes)`; yellow `Memory check skipped: <reason>`.
- A checkpoint that fails (no space, API error) is recorded as `"skipped": "<reason>"` and never ends the session or starves other evidence.
- Plain/scripted output of existing flags unchanged when the mode is `off`.
- No git commits by the implementer; the user commits, GPG-signed, no attribution lines.

## Review Focus

1. **An API error between pause and resume** must leave the guest running and the session usable. Pinned in Task 6 (`guest_is_resumed_after_a_failed_snapshot`).
2. **A diff bigger than the snap tmpfs** must be recorded as skipped while the transcript, capture and disk diff still complete. Pinned in Task 6 (`oversized_checkpoint_is_skipped_not_fatal`).
3. **A shutdown command typed while the checkpoint fails** must still reach the guest; the held Enter is forwarded on every path. Pinned in Task 7 (`enter_is_forwarded_even_when_the_hook_fails`).
4. **A garbage or hostile kernel map file** (binary junk, huge lines, addresses out of range, duplicate symbols) must not panic or hang. Pinned in Task 4 (`map_parser_survives_garbage`).
5. **A page written with all zeros** must count as written (it is data, not a hole). Pinned in Task 3 (`zero_filled_page_counts_as_written`).

---

### Task 1: Firecracker API: dirty tracking, pause, resume, diff snapshot

**Files:**
- Modify: `src/sandbox/runner/firecracker.rs`

**Interfaces:**
- Produces:
  - `MachineConfig.track_dirty_pages: bool` (serialised always); `VmConfig.track_dirty_pages: bool`.
  - `pub fn format_request(method: &str, path: &str, body: &str) -> String` (generalises `format_put`; `format_put` stays as a wrapper).
  - `pub fn api_request(sock: &Path, method: &str, path: &str, body: &str) -> io::Result<()>`; `api_put` becomes a wrapper.
  - `impl Firecracker { pub fn pause(&self) -> io::Result<()>; pub fn resume(&self) -> io::Result<()>; pub fn snapshot_diff(&self, mem_file: &str, state_file: &str) -> io::Result<()> }` (paths are chroot-relative, e.g. `/snap/mem`).
  - `pub fn boot_args(tz, epoch, net, quiet, freeze_on_panic: bool) -> String`: `panic=0` replaces `panic=1` in the boot line when `freeze_on_panic`.

- [ ] **Step 1: Write the failing tests:** `api_requests_carry_dirty_tracking` (the machine-config JSON contains `"track_dirty_pages":true` when set, `false` otherwise), `format_request_patch_shape` (`PATCH /vm HTTP/1.1` first line, `Content-Length` correct), `boot_args_freeze_on_panic` (contains `panic=0` and not `panic=1` when true; unchanged when false; the existing `boot_args_*` tests updated for the new parameter).
- [ ] **Step 2: Run** `cargo test --lib sandbox::runner::firecracker` → fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` → clean.

---

### Task 2: The `Memory check` setting end to end

**Files:**
- Modify: `src/cli.rs` (`--memory-check`), `src/main.rs`, `src/sandbox/front.rs` (`SandboxRequest.memory_check`, `runner_args`, settings summary), `src/sandbox/runner/mod.rs` (`RunnerArgs`, `RawRunnerArgs`, `RunOpts.memory_check`, `to_args`/`parse`/`opts`), `src/guided/settings.rs` (Customize step, warning, summary), `src/guided/mod.rs` (tests), `src/sandbox/runner/evidence/meta.rs` (`SettingsMeta.memory_check`), `tests/sandbox_boot.rs` (literals)

**Interfaces:**
- Produces:
  - `pub enum MemoryCheck { Off, End, Every(u32) }` in `src/cli.rs` (`Copy, PartialEq, Debug`), `impl FromStr` accepting `off|end|every=<N>` (N 1..=120, else an error naming the rule), `impl Display` giving the same words; `pub fn summary_word(&self) -> String` → `no memory check` / `memory check at end` / `every N min`.
  - `SandboxRequest.memory_check: Option<MemoryCheck>` (None = not given by flag); `RunOpts.memory_check: MemoryCheck` (default Off); `RunnerArgs.memory_check: MemoryCheck` with `--memory-check` emitted only when not Off.
  - Guided Customize: after `Show full setup details?`, `self.p.select("Memory check", [Off, At the end, Every N minutes], 0)`; `Every` asks `self.ask_valid("Minutes between checkpoints", "5", rule 1..=120)` and then writes `rail::note(WARNING)` with the verbatim warning; a flag-given value shows as an answered step, and a periodic value (flag or prompt) always writes the warning note once, before `Preparing the sandbox`. `settings::summary(...)` gains the memory word at the end.
  - `SettingsMeta.memory_check: String` (`off|end|every=N`).

- [ ] **Step 1: Write the failing tests:** `memory_check_parses_and_prints` (`"off"`, `"end"`, `"every=5"` round-trip; `"every=0"`, `"every=121"`, `"later"` are errors), `runner_args_round_trip_memory_check`, `customize_asks_memory_check_and_warns` (Scripted: Pick(2) → asked `Minutes between checkpoints` → `Text("10")` → request has `Every(10)` and the output contains the warning text), `customize_default_is_off` (Pick(0) → `Off`, no warning), `summary_text` extended with ` · no memory check`.
- [ ] **Step 2: Run** → fails.
- [ ] **Step 3: Implement.** `tests/sandbox_boot.rs` literals gain `memory_check: MemoryCheck::Off` (edit by inspection; Linux-only).
- [ ] **Step 4: Run** `cargo test`, clippy, fmt → clean.

---

### Task 3: Written pages from a sparse memory file

**Files:**
- Create: `src/sandbox/runner/evidence/memory/mod.rs` (module root; declares the submodules), `src/sandbox/runner/evidence/memory/sparse.rs`
- Modify: `src/sandbox/runner/evidence/mod.rs` (`pub mod memory;`)

**Interfaces:**
- Produces:
  - `pub const PAGE: u64 = 4096; pub const GPA_BASE: u64 = 0x8000_0000;`
  - `pub fn data_extents(file: &File) -> io::Result<Vec<(u64, u64)>>`: `(offset, len)` of every data extent via `lseek(SEEK_DATA)`/`lseek(SEEK_HOLE)` (libc), merged and sorted; a file with no holes gives one extent; `ENXIO` ends the walk.
  - `pub fn written_pages(extents: &[(u64, u64)]) -> Vec<u64>`: page-aligned offsets covered by any extent, deduplicated and sorted.
  - `pub fn read_page(file: &File, offset: u64) -> io::Result<[u8; 4096]>` (`pread`).
  - `pub fn gpa_of(offset: u64) -> u64` (= `GPA_BASE + offset`) and `pub fn offset_of(gpa: u64) -> Option<u64>`.

- [ ] **Step 1: Write the failing tests** (temp files; `set_len` to 1 MiB, write at offsets): `extents_find_written_runs` (writes at 8192..8200 and 65536..70000 → pages {8192} and {65536, 69632}), `zero_filled_page_counts_as_written` (write 4096 zero bytes at offset 16384 → page 16384 present), `gpa_mapping` (`gpa_of(0x20_0000) == 0x8020_0000`; `offset_of(0x7fff_f000) == None`), `written_pages_merges_overlaps`.
- [ ] **Step 2: Run** → fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test`, clippy, fmt → clean.

---

### Task 4: Kernel map: regions and symbols

**Files:**
- Create: `src/sandbox/runner/evidence/memory/symbols.rs`
- Modify: `src/sandbox/runner/assets.rs` (`Manifest.symbols: Option<ArtifactSpec>`, fetched only when requested, like persona; name `kernel-symbols-aarch64.txt`, sha256 filled in by Task 8), `guest/PINNED.md` (entry)

**Interfaces:**
- Produces:
  - `pub enum Region { Code, Rodata, Data, Bss, Other }` (serialises lowercase).
  - `pub struct KernelMap { … }` with `pub fn parse(text: &str) -> Result<KernelMap, String>`: the file has a `# iomem` section (lines as in `/proc/iomem`, e.g. `80200000-813bffff : Kernel code`) and a `# kallsyms` section (`ffff800008010000 T _text`); it needs the four kernel ranges and `_text`; lines over 512 bytes, non-hex addresses, and duplicate names are skipped; a missing required item is an error naming it. Bounded work: at most 2,000,000 lines.
  - `pub fn region(&self, gpa: u64) -> Region`; `pub fn kernel_bounds(&self) -> (u64, u64)` (physical start/end of code..bss); `pub fn virt_to_phys(&self, va: u64) -> Option<u64>`; `pub fn phys_to_virt(&self, pa: u64) -> Option<u64>`; `pub fn nearest_symbol(&self, va: u64) -> Option<(&str, u64)>` (name, offset into it; code symbols only, binary search); `pub fn describe(&self, gpa: u64) -> String` → `symbol+0x<off>` or `code+0x<off>`/`rodata+0x<off>` relative to the region start when no symbol applies.
  - `pub fn load(path: &Path) -> io::Result<KernelMap>` (file size cap 64 MiB).

- [ ] **Step 1: Write the failing tests:** `parses_minimal_map` (a 12-line fixture with the four iomem ranges, `_text`, `foo`, `bar`; `region(0x8020_0000) == Code`; `nearest_symbol(virt of foo+8) == ("foo", 8)`; `describe` formats), `map_parser_survives_garbage` (random bytes, a 1 MB single line, addresses `ffffffffffffffff`, 100k duplicate `foo` lines → `Err` or a usable map, never a panic, under 2 s), `missing_text_symbol_is_an_error`.
- [ ] **Step 2: Run** → fails.
- [ ] **Step 3: Implement.** The manifest entry's sha256 is a placeholder constant `SYMBOLS_SHA256_PENDING` until Task 8 fills it; `ensure_assets` must not require it unless asked.
- [ ] **Step 4: Run** `cargo test`, clippy, fmt → clean.

---

### Task 5: Baseline, comparison and findings

**Files:**
- Create: `src/sandbox/runner/evidence/memory/diff.rs`

**Interfaces:**
- Consumes: `sparse::{PAGE, read_page, gpa_of}`, `symbols::{KernelMap, Region}`.
- Produces:
  - `pub struct Baseline { … }`: `pub fn from_image_and_login(image: &[u8], image_load_gpa: u64, login_pages: &BTreeMap<u64, [u8; 4096]>, map: Option<&KernelMap>) -> Baseline`. For a kernel code/rodata page: the login page bytes if present, else the Image bytes at `gpa − image_load_gpa` (zero-filled beyond the image length). Pages outside code/rodata are not stored. `pub fn page(&self, gpa: u64) -> Option<&[u8; 4096]>`.
  - `pub struct State { … }`: current bytes of every code/rodata page written since login (`BTreeMap<u64, [u8;4096]>`).
  - `#[derive(Serialize)] pub struct Finding { pub region: Region, pub class: Class, pub symbol: String, pub offset: u64, pub address: String (hex virtual or physical), pub length: u64, pub before: String (hex, ≤16 bytes), pub after: String }`, `pub enum Class { Modified, SelfPatch }` (snake_case).
  - `pub fn is_self_patch(old: &[u8], new: &[u8], aligned: bool) -> bool` (the Global Constraints rule).
  - `pub fn compare(baseline: &Baseline, state: &State, map: Option<&KernelMap>) -> (Vec<Finding>, Vec<String> /* restored addresses */)`: for every page in `state`, byte-diff against the baseline page into maximal differing ranges; classify each; ranges in `rodata` are always `Modified`; findings sorted by address; capped at 500 with a final `Finding` whose `symbol` is `"… and N more"`.
  - `pub struct PageCounts { pub code: u64, pub rodata: u64, pub data: u64, pub other: u64 }` and `pub fn count_pages(gpas: &[u64], map: Option<&KernelMap>) -> PageCounts` (`Other` for everything when `map` is None).

- [ ] **Step 1: Write the failing tests:** `baseline_prefers_login_page_over_image`, `self_patch_rule` (NOP→B true, B→NOP true, NOP→other false, 8-byte change false, unaligned false), `compare_finds_and_classifies` (a baseline page; a state page with one 8-byte change at offset 64 → `Modified`, symbol from a fixture map, `before`/`after` hex; a second page with a NOP→B at offset 128 → `SelfPatch`), `restored_page_leaves_findings` (state page equal to baseline → no finding, address in restored), `findings_are_capped`, `count_pages_by_region`.
- [ ] **Step 2: Run** → fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test`, clippy, fmt → clean.

---

### Task 6: The checkpointer, `memory.json`, snap tmpfs and runner wiring

**Files:**
- Create: `src/sandbox/runner/evidence/memory/checkpoint.rs`
- Modify: `src/sandbox/runner/mod.rs` (`boot_and_attach`: tracking, snap tmpfs, login/detach checkpoints, `memory.json`, rail lines), `src/sandbox/runner/session.rs` (`mount_snap(chroot_root, cap_mib, uid, gid)` / unmount in teardown), `src/sandbox/runner/evidence/meta.rs` (`FileMeta` for `memory.json`)

**Interfaces:**
- Consumes: Task 1 API, Task 3–5 modules, `evidence::Evidence::create_file`, `meta::Meta.notes`.
- Produces:
  - `pub trait SnapshotApi { fn pause(&self) -> io::Result<()>; fn resume(&self) -> io::Result<()>; fn snapshot_diff(&self, mem: &str, state: &str) -> io::Result<()>; }` implemented by `Firecracker` and by a test fake.
  - `pub struct Checkpointer { … }`: `pub fn new(api: &dyn SnapshotApi, snap_dir: PathBuf /* host path of <chroot>/snap */, cap_bytes: u64, image: Vec<u8>, map: Option<KernelMap>, mode: MemoryCheck) -> Checkpointer`.
  - `pub fn login(&mut self, now: i64) -> Entry`: pause → diff → resume; read kernel-region pages into the login baseline; delete the files; `Entry { trigger: "login", pages, pause_ms, skipped: None, findings: [], … }`.
  - `pub fn checkpoint(&mut self, trigger: &str, now: i64, resume: bool) -> Entry`: free space check (`statvfs` of `snap_dir` ≥ 64 MiB headroom; else `skipped: "not enough session memory (<cap> MB)"`), pause → diff → (resume if `resume`); on any error after pause, resume is attempted and the error becomes `skipped`; the written pages update `State`, `compare` produces findings, counts per region, files deleted.
  - `#[derive(Serialize)] pub struct Entry { pub t: String, pub trigger: String, pub pause_ms: u64, pub pages: PageCounts, pub kernel_modified: bool, pub findings: Vec<Finding>, pub restored: Vec<String>, pub data_pages: Vec<DataPage>, pub skipped: Option<String> }`, `pub struct DataPage { pub symbol: String, pub address: String }` (nearest symbol per data page; capped at 500).
  - `#[derive(Serialize)] pub struct MemoryJson { pub mode: String, pub symbols: Option<String>, pub final_check: String, pub checkpoints: Vec<Entry> }`; `pub fn write(&self, ev: &Evidence) -> io::Result<()>` (`memory.json`, rewritten after every checkpoint so a crash keeps the last one).
  - `pub fn rail_line(entry: &Entry, look: Look) -> String` producing the Global Constraints lines (plain look: `[ok]`/`[warn]`/`[fail] Memory check …`).
  - `session::mount_snap(root: &Path, cap_mib: u64, uid: u32, gid: u32) -> io::Result<PathBuf>` (`mount -t tmpfs -o mode=0700,uid=,gid=,size=<cap>m tmpfs <root>/snap`), `session::snap_cap_mib(budget_mib: u64, guest_mib: u64) -> Option<u64>` (= min(guest, budget − 512); None when < 64).
  - Wiring in `boot_and_attach` when mode ≠ Off and evidence exists: `track_dirty_pages` + `freeze_on_panic` in the VM config; `mount_snap` after the jail root exists; the `Checkpointer` built after launch with the kernel Image bytes (`assets.kernel`) and the map (`assets.symbols` when present, else None with a note `kernel symbol map unavailable: findings carry addresses only`); passed to `attach` via Task 7's hooks; the detach checkpoint (`resume: false`) runs right after the bridge returns and before `fc.stop` when Firecracker is still alive, else `final_check` is set to the missed text; `memory.json` written; `FileMeta` for it host-observed. Rail lines printed through `note`/`error_panel` as today's phases do.

- [ ] **Step 1: Write the failing tests** with a `FakeApi` that writes a sparse memory file itself (a small file standing in for guest RAM, with chosen pages written) and can be told to fail at pause, at snapshot or at resume:
  - `login_builds_baseline_and_counts`
  - `guest_is_resumed_after_a_failed_snapshot` (snapshot fails → `resume` was called, `skipped` set, no panic)
  - `oversized_checkpoint_is_skipped_not_fatal` (cap 1 MiB, the fake writes 2 MiB → `skipped` contains `not enough session memory`; a following `checkpoint` still works)
  - `detach_does_not_resume` (`resume: false` → the fake records no resume)
  - `findings_are_cumulative_across_checkpoints` (page modified at checkpoint 1, untouched at 2 → still in findings at 2; restored at 3 → in `restored`, `kernel_modified` false)
  - `memory_json_shape` (serialises; `final_check` and `mode` present; parses back)
  - `snap_cap_rules` (`snap_cap_mib(3072, 4096) == Some(2560)`, `(600, 4096) == Some(88)`, `(500, 4096) == None`)
- [ ] **Step 2: Run** → fails.
- [ ] **Step 3: Implement.** The checkpointer needs the whole memory file only through `sparse::*` and `read_page`; never load the file into memory.
- [ ] **Step 4: Run** `cargo test`, clippy, fmt → clean.

---

### Task 7: Console hooks: login, interval tick, shutdown command

**Files:**
- Modify: `src/sandbox/runner/console.rs` (`bridge`, `shuttle`, `ConsoleSink`), `src/sandbox/runner/evidence/transcript.rs` (`line_pending_shutdown`), `src/sandbox/runner/mod.rs` (`attach` passes the hooks)

**Interfaces:**
- Produces:
  - `pub trait ConsoleHooks { fn on_login(&mut self) -> Vec<u8>; fn on_tick(&mut self, now: Instant) -> Vec<u8>; fn on_shutdown_command(&mut self) -> Vec<u8>; }` — each returns bytes the bridge writes to the host terminal (a rail line, or empty). A `NoHooks` default.
  - `ConsoleSink::line_pending_shutdown(&self) -> bool` (default false): true when the current typed line, by the same rule `end_line` uses, is a shutdown command. `Transcript`/`Recorder` implement it.
  - `bridge(…, sink, hooks: Option<&mut dyn ConsoleHooks>)`:
    - `on_login` fires once, right after the boot gate opens (or immediately when there is no boot screen).
    - `on_tick` fires when `interval` (a field on the hooks, exposed as `fn interval(&self) -> Option<Duration>`) has elapsed since the last tick or login; the poll loop checks it each iteration.
    - When a host `\r` or `\n` is about to be forwarded and `sink.line_pending_shutdown()` is true, `on_shutdown_command` runs first, its bytes are written to the host, and then the keystroke is forwarded. The keystroke is forwarded even if the hook returns nothing or an error line.
  - `attach(…, hooks)`; `boot_and_attach` passes a `MemoryHooks` (in `checkpoint.rs`) wrapping the `Checkpointer`: login → `login()`; tick → `checkpoint("interval", resume: true)`; shutdown → `checkpoint("shutdown", resume: true)` and a flag so the detach checkpoint is skipped afterwards (`final_check: "done"`).

- [ ] **Step 1: Write the failing tests** in `console.rs` with a recording hooks fake on the existing piped-shuttle harness: `login_hook_fires_once_after_gate_opens`, `tick_hook_fires_on_interval` (interval 50 ms, run 200 ms → ≥ 3 ticks), `enter_is_forwarded_even_when_the_hook_fails` (sink says pending shutdown; hook returns an error line; the guest side still receives `\r`; the host received the line), `no_hook_without_pending_shutdown`; in `transcript.rs`: `line_pending_shutdown_follows_end_line_rule` (typed `poweroff` echoed → true; `ls` → false; recalled line shown after a marker → true).
- [ ] **Step 2: Run** → fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test`, clippy, fmt → clean; the e2e test still compiles.

---

### Task 8: Kernel symbol map artifact: extraction tool and pin

**Files:**
- Modify: `src/sandbox/runner/mod.rs` (hidden command `__kernel-symbols <out-path>`), `src/sandbox/runner/firecracker.rs` (`VmConfig.scratch_disk: Option<PathBuf>` as a third, writable drive `/dev/vdc`), `src/cli.rs` (hidden subcommand, dispatched in `main.rs` like `__run-sandbox`)
- Create: `guest/make-kernel-symbols.sh`, entry in `guest/PINNED.md`; `src/sandbox/runner/assets.rs` gets the real sha256 after the artifact is produced

**Interfaces:**
- Produces:
  - `fuuin __kernel-symbols <out>` (root, Linux): boots the pinned guest with a 64 MiB zero-filled scratch image as `/dev/vdc`, with the console in `Console::Piped` mode driven by a script: wait for the login prompt, send `su -\r`, wait for `Password:`, send the root password, wait for `# `, send `( echo '# iomem'; cat /proc/iomem; echo '# kallsyms'; cat /proc/kallsyms; printf '\\0' ) > /dev/vdc\r`, wait for `# `, then detach. After teardown it reads the scratch image up to the first NUL, validates it with `KernelMap::parse`, writes `<out>`, and prints its sha256 and size. Each wait is bounded (120 s).
  - `guest/make-kernel-symbols.sh`: runs the command inside the Lima VM (`limactl shell fuuin -- sudo fuuin __kernel-symbols /tmp/kernel-symbols-aarch64.txt`), copies the file to `guest/out/`, prints the sha256 for `PINNED.md` and `assets.rs`.
  - `guest/PINNED.md`: a "Kernel symbol map" entry (source, how produced, sha256, size) and a note that it belongs to the `guest-v2` release; `assets.rs`: `GUEST_RELEASE_TAG = "guest-v2"` and the real sha256.

- [ ] **Step 1: Write the failing tests:** `scratch_disk_is_a_third_writable_drive` (`api_requests` has a drive `scratch` with `is_read_only: false` when set), `symbol_dump_is_cut_at_nul_and_validated` (a buffer with the map text, a NUL and junk → the parsed map), `console_script_steps` (the scripted driver's step table, pure).
- [ ] **Step 2: Run** → fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Controller step, on the Mac:** `bash guest/make-kernel-symbols.sh` (needs the Lima VM); fill in the sha256 and size in `PINNED.md` and `assets.rs`; publish `guest-v2` with the four artifacts following README's "Publishing a release" (the user runs `gh release create`); until then the e2e uses `FUUIN_ASSET_DIR`.
- [ ] **Step 5: Run** `cargo test`, clippy, fmt → clean.

---

### Task 9: README and e2e

**Files:**
- Modify: `README.md`, `tests/sandbox_e2e.rs`

- [ ] **Step 1: README.** A "Memory check" subsection under "Session evidence": the three modes, the cost warning, what green/yellow/red mean, the missed-final-check case, the `memory.json` fields, and that the guest is frozen on a kernel panic when the check is on.
- [ ] **Step 2: e2e.** The detach test gets a fourth run `--memory-check end --no-net` (plain) asserting: `memory.json` exists, parses, `mode == "end"`, two checkpoints (`login`, `detach`), `kernel_modified == false` on the last one, `final_check == "done"`, every `trigger` string valid, and the rail/plain transcript has a `Memory check` line. A fifth run types `poweroff` with `--memory-check end` and asserts the last checkpoint's trigger is `shutdown` and `final_check == "done"`. Both runs set `FUUIN_ASSET_DIR` to a dir holding the four artifacts when `guest-v2` is not published yet (document how in the test's module doc). `cargo test --test sandbox_e2e --no-run` compiles; the controller runs it.
- [ ] **Step 3:** `cargo test`, clippy, fmt → clean.

---

## Rulings

- Region bounds come from `/proc/iomem` (physical) rather than linker symbols, and self-patch classification uses the instruction-pair rule, because the CI kernel config has `CONFIG_KALLSYMS_ALL` unset and the jump-table bounds are not in `/proc/kallsyms`. The spec is amended to say so.
- The symbol map is produced by driving the guest console through the existing bridge in piped mode with a scratch block device, so no guest-side helper or network is needed.
- `panic=0` applies only when the memory check is on; the default boot line is unchanged.
- Checkpoints run synchronously on the bridge thread; the terminal is unresponsive for the pause duration, which the warning already states.
