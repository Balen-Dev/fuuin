# Session Evidence Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every sandbox run leaves a folder under `~/.config/fuuin/sessions/` with host-observed evidence (console transcript, typed commands, packet capture, DNS log, disk diff, metadata), unexpected ends are flagged, old sessions can be opened from the menu, crashed runs are swept up, and the environment checks grow.

**Architecture:** The runner (root; inside Lima on macOS, on the host on Linux) writes evidence files as the session runs into a folder it is told about (`--evidence-dir`, `--session-name`, `--owner`). A new `evidence` module under the runner owns those files; the console bridge gets a sink it feeds with what crossed it. On macOS the front streams the finished folder out of the VM as a tar archive and unpacks it under the user's home; on Linux the runner writes there directly. A `home` module is the single source of truth for paths, session names and the sessions listing; the guided menu and two plain flags read it.

**Tech Stack:** Rust 2024; existing crates clap, cliclack, serde/serde_json, tar, libc, sha2. External tools on the runner side: `tcpdump`, `debugfs` and `e2fsck` (e2fsprogs), `iptables`, `ip`, `flock(2)` via libc.

**Spec:** `docs/superpowers/specs/2026-11-21-session-evidence-design.md`

## Global Constraints

- Root folder `FUUIN_HOME`, default `~/.config/fuuin`; `sessions/` (0700) and, on Linux, `cache/`. The Lima VM keeps `/var/cache/fuuin`; `mounts: []` in `lima/fuuin.yaml` stays.
- Session folder name: `fuuin_<staged_name(file)>_<YYYY-MM-DD>_<HH-MM-SS>` in local time, with `-2`, `-3` suffixes on collision. The name pattern is `fuuin_[A-Za-z0-9._+-]+_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}(-\d+)?`; anything else is never created, exported, listed or deleted.
- In the VM, live evidence lives at `/var/lib/fuuin/sessions/<name>/` (0700, root). Exported folders are 0700 with files 0600.
- Files written by this project: `console.log` (text), `commands.jsonl` (JSON Lines), `capture.pcap` (plus `capture.pcap1…` rotations at 512 MB), `dns.json`, `connections.json`, `filesystem.json`, `meta.json` (single JSON documents with a top-level object). Every file's `source` in `meta.json` is `"host-observed"` and `format` is one of `text|jsonl|json|pcap`. Field names are lowercase snake_case; wall-clock times are RFC 3339 UTC strings, packet times are seconds from the first packet as floats. The HTML dashboard (project 4) will embed these JSON files, so their shapes are part of the contract.
- The sample, or a copy of it, never lands in the session folder. Hidden-prompt input never lands in `commands.jsonl` or `console.log`.
- The guest disk image is never mounted; it is read with `debugfs`, after `e2fsck -fy` on the throwaway copy.
- Unexpected end: `GuestExited` whose last typed command is not a shutdown command (`poweroff`, `halt`, `reboot`, `shutdown`, `init 0`, `init 6`, any arguments), or Firecracker exiting with an error. Exit code 3. `Detached` and `Signal` are expected.
- Alert copy: `Session ended unexpectedly: <detail>` with the hint `Evidence was saved; treat this sample as hostile.` Details: `the guest shut down without a detach`, `Firecracker exited: <status>`.
- Sweep liveness: `flock` on `/run/fuuin/<id>.lock` held by the runner, process scan (`--id <id>` in `/proc/*/cmdline`) as fallback. Only dead ids are swept. Doctor on Linux only reports.
- `tcpdump -i <tap> -U -Z root -s 0 -C 512 -w <file>`; a missing `tcpdump` refuses the session before any guest work; a capture that dies mid-session does not end the session.
- Export verification: tar stream ended cleanly and every entry unpacked; unpack into `<name>.partial`, rename to `<name>`, VM copy wins on retry, VM folder deleted only after the rename.
- Teardown wording: `The sample was never uploaded or copied out.` / `Evidence from the session was saved to <folder>.` / `The MicroVM and its RAM-backed session were destroyed; nothing else was kept.`
- Plain, piped and `--json` output of existing flags is unchanged except the wording above; `tests/sandbox_boot.rs`, `tests/cli_plain.rs` and the e2e test keep passing (the e2e expectations are updated in Task 12).
- Every guest-, VirusTotal- or VM-derived string reaching the terminal goes through `ui::report::sanitize`.
- No git commits by the implementer unless the controller says otherwise; the user commits himself, GPG-signed, no attribution lines.

## Review Focus

1. **A sample named `../../x` or `a:b` or 200 characters long** must yield a session name inside the pattern and inside `sessions/`. Pinned in Task 1 (`session_names_are_safe`).
2. **A hostile tar stream from the VM** (`../etc/x`, `/abs`, a symlink, a second top-level dir) must be rejected with nothing written outside `<name>.partial`. Pinned in Task 7 (`unpack_rejects_hostile_entries`).
3. **A password typed at a hidden prompt inside the guest** must not appear in `commands.jsonl`. Pinned in Task 3 (`hidden_input_is_never_logged`).
4. **A truncated or garbage pcap** (cut mid-record, bogus lengths, a DNS name pointer loop) must not panic or hang the DNS parser. Pinned in Task 5 (`parser_survives_garbage`).
5. **A second terminal starting a session while the first is between tmpfs creation and Firecracker launch** must not sweep the first. Pinned in Task 8 (`held_lock_means_live`).

---

### Task 1: Paths, clock and session names (`home`)

**Files:**
- Create: `src/home.rs`, `src/clock.rs`
- Modify: `src/lib.rs` (add `pub mod home; pub mod clock;`)

**Interfaces:**
- Produces, in `clock`:
  - `pub fn rfc3339_utc(epoch_secs: i64) -> String` → `2026-11-21T14:02:11Z` (reuse the civil-from-days algorithm from `virustotal::model::iso_date`; move it here and have `iso_date` call it).
  - `pub fn local_date_time(epoch_secs: i64) -> (String, String)` → (`2026-11-21`, `14-02-11`) via `libc::localtime_r`.
  - `pub fn now_secs() -> i64`.
- Produces, in `home`:
  - `pub fn home_dir_from(fuuin_home: Option<&str>, home: Option<&str>) -> Option<PathBuf>`: `FUUIN_HOME` if absolute, else `<home>/.config/fuuin`, else `None`.
  - `pub fn fuuin_home() -> io::Result<PathBuf>` (reads the two env vars; `NotFound` error "HOME is not set").
  - `pub fn sessions_dir() -> io::Result<PathBuf>`, `pub fn cache_dir() -> io::Result<PathBuf>` (`<home>/sessions`, `<home>/cache`; not created here).
  - `pub fn session_name(file_name: &str, date: &str, time: &str) -> String` using `sandbox::front::staged_name` for the file part, truncating the file part to 64 characters.
  - `pub fn is_session_name(s: &str) -> bool` (the pattern in Global Constraints, hand-rolled, no regex crate).
  - `pub fn unique_dir(parent: &Path, name: &str) -> PathBuf` (`name`, else `name-2`, `name-3`, …).
  - `pub struct SessionEntry { pub name: String, pub path: PathBuf, pub modified: SystemTime }`
  - `pub fn list_sessions(dir: &Path) -> io::Result<Vec<SessionEntry>>`: directories whose names pass `is_session_name`, newest `modified` first; a missing `dir` gives an empty list.

- [ ] **Step 1: Write the failing tests** in both files:

```rust
#[test] fn rfc3339_and_local_shape() {
    assert_eq!(rfc3339_utc(1_795_270_931), "2026-11-21T14:02:11Z"); // check with `date -u -r 1795270931`
    let (d, t) = local_date_time(1_795_270_931);
    assert_eq!(d.len(), 10); assert_eq!(t.len(), 8); assert_eq!(&d[4..5], "-"); assert_eq!(&t[2..3], "-");
}
#[test] fn home_rules() {
    assert_eq!(home_dir_from(Some("/x"), Some("/h")), Some("/x".into()));
    assert_eq!(home_dir_from(Some("rel"), Some("/h")), Some("/h/.config/fuuin".into()));
    assert_eq!(home_dir_from(None, None), None);
}
#[test] fn session_names_are_safe() {
    let n = session_name("../../x", "2026-11-21", "14-02-11");
    assert_eq!(n, "fuuin_.._.._x_2026-11-21_14-02-11"); // staged_name maps '/' to '_'; no path separator survives
    assert!(is_session_name(&n) && !n.contains('/'));
    assert!(is_session_name(&session_name(&"a".repeat(300), "2026-11-21", "14-02-11")));
    assert!(session_name(&"a".repeat(300), "2026-11-21", "14-02-11").len() < 100);
    assert!(is_session_name("fuuin_x_2026-11-21_14-02-11-2"));
    for bad in ["fuuin_x_2026-11-21_14-02-11/..", "../fuuin_x_2026-11-21_14-02-11", "fuuin__2026-11-21_14-02-11", "x"] { assert!(!is_session_name(bad), "{bad}"); }
}
#[test] fn unique_dir_adds_suffixes() { /* temp dir: create name and name-2, expect name-3 */ }
#[test] fn list_sessions_newest_first_and_filters() { /* temp dir with two valid names (set mtimes apart) and one junk dir */ }
```

- [ ] **Step 2: Run** `cargo test --lib home clock` and see the compile failure.
- [ ] **Step 3: Implement** both modules as in Interfaces. Work out the exact expected string in `session_names_are_safe` from `staged_name`'s rules before asserting it.
- [ ] **Step 4: Run** `cargo test --lib` → all pass; `cargo clippy --all-targets -- -D warnings`; `cargo fmt`.

---

### Task 2: Runner evidence folder and `meta.json`

**Files:**
- Create: `src/sandbox/runner/evidence/mod.rs`, `src/sandbox/runner/evidence/meta.rs`
- Modify: `src/sandbox/runner/mod.rs` (`RunOpts`, `RunnerArgs`, `RawRunnerArgs`, `to_args`, `parse`, `opts`, `session_main`), `src/sandbox/front.rs` (`runner_args`, the `RunnerArgs` literal and tests)

**Interfaces:**
- Consumes: `clock::{now_secs, rfc3339_utc}`, `hash::sha256_file`.
- Produces:
  - `pub struct EvidenceSpec { pub dir: PathBuf, pub name: String, pub owner: Option<(u32, u32)> }` (in `evidence`).
  - `RunOpts.evidence: Option<EvidenceSpec>`; `RunnerArgs` gains `evidence_dir: Option<PathBuf>`, `session_name: Option<String>`, `owner: Option<(u32, u32)>` (`--evidence-dir`, `--session-name`, `--owner uid:gid`; `parse` rejects a `--session-name` failing `home::is_session_name`, and `--evidence-dir` without `--session-name`).
  - `pub struct Evidence { … }` with `pub fn create(spec: &EvidenceSpec) -> io::Result<Evidence>` (creates `<dir>/<name>` 0700, chowns dir to `owner`), `pub fn dir(&self) -> &Path`, `pub fn create_file(&self, name: &str) -> io::Result<File>` (0600, chowned), `pub fn write_meta(&self, m: &Meta) -> io::Result<()>` (atomic: write `meta.json.tmp`, rename), `pub fn file_sizes(&self) -> BTreeMap<String, u64>`.
  - In `meta`: `#[derive(Serialize, Deserialize)] pub struct Meta { fuuin_version, session_id, name, sample: SampleMeta { name, sha256, size }, started, ended: Option<String>, settings: SettingsMeta { net: String ("on"/"off"), user, hostname, lived_in, cpus, mem_mib, disk_gib }, end: Option<EndMeta>, files: BTreeMap<String, FileMeta>, notes: Vec<String> }`, `pub struct EndMeta { pub reason: String, pub unexpected: bool, pub detail: String }`, `pub struct FileMeta { pub bytes: u64, pub source: String, pub format: String, pub accuracy: Option<String> }`, `pub fn read_end(session_dir: &Path) -> Option<EndMeta>`, `pub const HOST_OBSERVED: &str = "host-observed"`.
  - `session_main`: after `Session::create`, `if let Some(spec) = &opts.evidence { Evidence::create(spec) }` as the step `Opening evidence folder`; `Meta` written with `started` and the sample's sha256/size (the sample is hashed here with `sha256_file`); at the end (after teardown), `ended`, `files` from `file_sizes()` (each `source: HOST_OBSERVED`, `format` from the extension: `.log`→`text`, `.jsonl`→`jsonl`, `.json`→`json`, `.pcap*`→`pcap`), and `end` (for now `reason` from `ExitReason`, `unexpected: false`; Task 4 sets it properly).

- [ ] **Step 1: Write the failing tests:** `runner_args_round_trip_evidence` (all three flags survive `to_args`→`parse`; `--owner 501:20` parses to `(501, 20)`; a bad session name is an `Err`), `meta_round_trips_and_read_end` (serialize a `Meta` with an `EndMeta`, write it to a temp dir, `read_end` returns it; a dir without `meta.json` gives `None`), `evidence_creates_private_folder` (temp dir; folder mode 0700; `create_file` 0600; `file_sizes` lists it).
- [ ] **Step 2: Run** `cargo test --lib sandbox::runner` → fails.
- [ ] **Step 3: Implement.** `front.rs` passes `evidence_dir: None, session_name: None, owner: None` for now (Task 7 fills them).
- [ ] **Step 4: Run** `cargo test`, clippy, fmt → clean.

---

### Task 3: Console transcript and `commands.jsonl`

**Files:**
- Create: `src/sandbox/runner/evidence/transcript.rs`
- Modify: `src/sandbox/runner/console.rs` (`bridge`, `shuttle`, `shuttle_and_reset`, `drain_guest`), `src/sandbox/runner/mod.rs` (`attach`, `boot_and_attach`)

**Interfaces:**
- Consumes: `Evidence::create_file`, `clock::{now_secs, rfc3339_utc}`.
- Produces, in `console`:
  - `pub enum ConsoleEvent { Detached, Interrupt }`
  - `pub trait ConsoleSink { fn output(&mut self, shown: &[u8]); fn input(&mut self, typed: &[u8]); fn event(&mut self, ev: ConsoleEvent); }`
  - `bridge(fc, host_in, host_out, stop, boot, sink: Option<&mut dyn ConsoleSink>)`; `shuttle` calls `sink.output(&out)` with exactly the bytes written to the host (after filter and gate, including `drain_guest`), `sink.input(&bytes)` with the bytes forwarded to the guest (detach presses excluded), `sink.event(Detached)` when the detach fires and `event(Interrupt)` when a `0x03` is forwarded.
- Produces, in `transcript`:
  - `pub struct Recorder { … }` (pure): `new()`, `output(&mut self, bytes: &[u8])`, `input(&mut self, bytes: &[u8])`, `event(ConsoleEvent)`, `console_text(&self) -> &str` (CRLF→LF, lossy UTF-8), `commands(&self) -> &[(i64, String)]`, `last_command(&self) -> Option<&str>`, `set_clock(fn() -> i64)` for tests.
  - Echo rule (the test pins the behaviour, the builder the mechanism): `input` keeps a line buffer (printable bytes append, `0x7f`/`0x08` delete, `\r` or `\n` ends it). On line end, the line is logged only if the same text was seen in `output` since the line started; otherwise it is dropped. `Interrupt` logs the event `interrupt`; `Detached` logs `detached`.
  - `pub enum Logged { Command(String), Event(&'static str) }`; `commands(&self) -> &[(i64, Logged)]`; `pub fn to_jsonl_line(t: i64, l: &Logged) -> String` → `{"t":"<rfc3339>","cmd":"…"}` or `{"t":"<rfc3339>","event":"interrupt"}` (serde_json, so quoting is right).
  - `pub fn is_shutdown_command(cmd: &str) -> bool`: first word (after optional `sudo`/`doas`) in `poweroff|halt|reboot|shutdown`, or `init` with a next word `0` or `6`.
  - `pub struct Transcript { … }` implementing `ConsoleSink`, wrapping a `Recorder` and the two files `console.log` and `commands.jsonl`: `pub fn open(ev: &Evidence) -> io::Result<Transcript>` (writes a first line `# console transcript, started <rfc3339>` to `console.log`), appends one JSONL line per logged item and flushes after every call, `pub fn last_command(&self) -> Option<String>`.
  - `attach(…, sink: Option<&mut dyn ConsoleSink>)`; `boot_and_attach` opens a `Transcript` when evidence exists and returns `(ExitReason, Option<String> /* last command */)` to `session_main` (Task 4 widens this).

- [ ] **Step 1: Write the failing tests** on `Recorder`:

```rust
#[test] fn echoed_line_is_a_command() {
    let mut r = Recorder::new(); r.set_clock(|| 1_795_270_931);
    r.output(b"web-07:~$ "); r.input(b"ls -la"); r.output(b"ls -la"); r.input(b"\r"); r.output(b"\r\ntotal 0\r\n");
    assert_eq!(r.commands(), &[(1_795_270_931, Logged::Command("ls -la".into()))]);
    assert_eq!(to_jsonl_line(1_795_270_931, &r.commands()[0].1), r#"{"t":"2026-11-21T14:02:11Z","cmd":"ls -la"}"#);
    assert_eq!(r.last_command(), Some("ls -la"));
    assert!(r.console_text().contains("web-07:~$ ls -la\ntotal 0\n"));
}
#[test] fn hidden_input_is_never_logged() {
    let mut r = Recorder::new();
    r.output(b"Password: "); r.input(b"hunter2"); r.input(b"\r"); r.output(b"\r\n# ");
    assert!(r.commands().is_empty()); assert!(!r.console_text().contains("hunter2"));
}
#[test] fn backspace_and_events() {
    let mut r = Recorder::new();
    r.input(b"lx\x7fs"); r.output(b"lx\x08 \x08s"); r.input(b"\n"); r.output(b"\r\n");
    assert_eq!(r.commands()[0].1, Logged::Command("ls".into()));
    r.event(ConsoleEvent::Interrupt); r.event(ConsoleEvent::Detached);
    assert_eq!(r.commands()[1].1, Logged::Event("interrupt")); assert_eq!(r.commands()[2].1, Logged::Event("detached"));
    assert!(to_jsonl_line(0, &r.commands()[2].1).contains(r#""event":"detached""#));
}
#[test] fn shutdown_commands() {
    for c in ["poweroff", "sudo reboot -f", "halt", "shutdown -h now", "init 0", "init 6"] { assert!(is_shutdown_command(c), "{c}"); }
    for c in ["exit", "init 3", "ls", "cat poweroff.txt", ""] { assert!(!is_shutdown_command(c), "{c}"); }
}
```
  Plus in `console.rs` tests: `shuttle_feeds_sink` — reuse the existing piped-shuttle test harness with a recording sink; assert `output` received the guest bytes shown, `input` received the typed bytes minus the detach presses, and `Detached` fired once. Existing tests pass `None`.
- [ ] **Step 2: Run** `cargo test --lib sandbox::runner` → fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test`, clippy, fmt → clean; the e2e/boot tests still compile (they use the public `run_session`/`bridge` paths; update call sites).

---

### Task 4: Unexpected end and exit code 3

**Files:**
- Modify: `src/sandbox/runner/mod.rs` (`boot_and_attach`, `session_main`, `run_cli`, `run_with`), `src/sandbox/runner/evidence/meta.rs` (helpers)

**Interfaces:**
- Consumes: `Transcript::last_command`, `is_shutdown_command`, `EndMeta`.
- Produces:
  - `pub const UNEXPECTED_END_EXIT: u8 = 3;`
  - `pub fn classify_end(reason: ExitReason, fc_status: Option<ExitStatus>, last_command: Option<&str>) -> EndMeta` (pure, in `meta.rs`): `Detached` → `("detached", false, "")`; `Signal` → `("signal", false, "")`; `GuestExited` with a shutdown last command → `("guest_exited", false, "the guest shut down after <cmd>")`; `GuestExited` otherwise → `("guest_exited", true, "the guest shut down without a detach")`; any `fc_status` that is not success with `GuestExited` → `("error", true, "Firecracker exited: <status>")`.
  - `boot_and_attach` returns `(ExitReason, Option<ExitStatus>, Option<String> /* last command */)`.
  - `session_main` returns `Result<(ExitReason, Option<EndMeta>), ()>`; it writes `end` from `classify_end` into `meta.json`, and when `unexpected`: `error_panel("Session ended unexpectedly: <detail>", "Evidence was saved; treat this sample as hostile.")` (rail: red `■` step via `error_panel`'s existing dispatch). `run_cli` and `run_with` return `ExitCode::from(UNEXPECTED_END_EXIT)` when `end.unexpected`.
  - `run_session` keeps its signature (maps the tuple to its `ExitReason`); add `pub fn run_session_meta(opts, console, stop) -> Result<(ExitReason, Option<EndMeta>), ()>` for tests.

- [ ] **Step 1: Write the failing test** `classify_end_rules` with one assertion per rule above, including `fc_status` = exit code 1 → `error`/`unexpected`, and `GuestExited` + `"sudo poweroff"` → expected.
- [ ] **Step 2: Run** → fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test`, clippy, fmt → clean.

---

### Task 5: Packet capture, `dns.json` and `connections.json`

**Files:**
- Create: `src/sandbox/runner/evidence/pcap.rs`, `src/sandbox/runner/evidence/dns.rs`
- Modify: `src/sandbox/runner/mod.rs` (`boot_and_attach`: start after `setup_net`, stop after `fc.stop`, before `netdev.teardown`; refuse early if `tcpdump` is missing), `src/sandbox/runner/evidence/mod.rs` (`Meta.notes`)

**Interfaces:**
- Produces, in `pcap`:
  - `pub fn tcpdump_args(tap: &str, file: &Path) -> Vec<String>` → `["-i", tap, "-U", "-Z", "root", "-s", "0", "-C", "512", "-w", file]`.
  - `pub struct Capture { child: Child, file: PathBuf }`, `pub fn start(tap: &str, file: &Path) -> io::Result<Capture>` (spawn with stdout/stderr to a `tcpdump.log` in the evidence dir, wait 200 ms, error if it already exited), `pub fn stop(self) -> io::Result<ExitStatus>` (`libc::kill(pid, SIGINT)`, wait up to 5 s polling `try_wait`, then `SIGKILL`), `pub fn rotated_files(dir: &Path) -> Vec<PathBuf>` (`capture.pcap`, `capture.pcap1`, …).
  - `pub fn tcpdump_available() -> bool` (`PATH` search, as `lima::limactl_available`).
- Produces, in `dns`:
  - `#[derive(Serialize)] pub struct DnsRecord { pub t: f64, pub name: String, #[serde(rename = "type")] pub qtype: String, pub status: DnsStatus, pub rcode: u8, pub answers: Vec<String> }`, `#[derive(Serialize)] #[serde(rename_all = "snake_case")] pub enum DnsStatus { Answered, NoAnswer, Refused, Error }` (`rcode` carries the code; `Error` for any non-zero rcode other than 5).
  - `#[derive(Serialize)] pub struct Connection { pub proto: String, pub dst: String, pub port: u16, pub first: f64, pub last: f64, pub packets: u64, pub bytes: u64, pub replied: bool }`.
  - `pub struct PcapSummary { pub queries: Vec<DnsRecord>, pub connections: Vec<Connection> }`.
  - `pub fn parse_pcap(bytes: &[u8], guest_addr: &str) -> PcapSummary`: pcap magic `0xa1b2c3d4`/`0xd4c3b2a1` (both endiannesses), link type 1 (Ethernet) only, IPv4, UDP port 53 fully, TCP port 53 when one segment holds a whole length-prefixed message; queries are matched to responses by transaction id and name; a query with no response in the file is `NoAnswer`; RCODE 5 → `Refused`, other non-zero → `Error(rcode)`; answers are A/AAAA addresses, CNAME targets as `CNAME x`, other types as the type name. Names are decoded with compression pointers; a pointer that goes forward or repeats aborts that record. Every length is bounds-checked; malformed records are skipped. Connections: every IPv4 packet whose source is `guest_addr` creates or updates the `(proto, dst, port)` entry (`port` 0 for ICMP and other protocols, `proto` `tcp|udp|icmp|other`); a packet from that `dst` back to the guest sets `replied`. Times are seconds since the first packet in the file. The result is sorted by `first`.
  - `pub fn dns_json(s: &PcapSummary) -> String` → `{"queries":[…]}` and `pub fn connections_json(s: &PcapSummary) -> String` → `{"connections":[…]}` (serde_json, pretty-printed; names and addresses through `ui::report::sanitize` before serialising).
  - `session_main`/`boot_and_attach`: when evidence exists, `Capture::start` right after `setup_net` (a start failure is a note in `Meta.notes`: `packet capture unavailable: <err>`, and the session continues); after `fc.stop`, `stop()`, then write `dns.json` and `connections.json` from `parse_pcap` over every rotated file in order (one `PcapSummary`, merged), with `guest_addr` from `netdev.guest().addr` without its prefix length. Before any guest work (next to `Checking Firecracker`), fail the step `Checking tcpdump` when `!tcpdump_available()` with the hint `Install tcpdump (rerun scripts/install-macos.sh or scripts/install-linux.sh).`

- [ ] **Step 1: Write the failing tests** with a test-only builder `fn pcap(records: &[(f64, Vec<u8>)]) -> Vec<u8>` and `fn udp_dns(src, dst, sport, dport, payload) -> Vec<u8>` (Ethernet+IPv4+UDP framing) and a hand-built DNS query/response for `example.com A` → `93.184.216.34` using a compression pointer in the answer:
  - `tcpdump_args_exact`
  - `parses_query_and_answer` (one record, `Answered`, answer `93.184.216.34`, `t` 0.0; `dns_json` output parses back with `serde_json` and has `queries[0].type == "A"` and `status == "answered"`)
  - `connections_summarise_flows` (two guest→8.8.8.8:53 UDP packets and one reply → one entry with `packets 2`, `replied true`; a guest→1.2.3.4:443 SYN with no reply → `replied false`; sorted by `first`; `connections_json` parses back)
  - `unanswered_and_refused` (`NoAnswer`; RCODE 5 → `Refused`)
  - `parser_survives_garbage`: the valid file cut at every byte offset from 0 to its length, a record header claiming 10 MB, and a name with a self-pointing compression pointer — none panic, each returns within the test timeout, and the self-pointer file yields no record.
  - `json_sanitizes_names` (a name containing `\x1b[31m` serialises without `\x1b`).
- [ ] **Step 2: Run** → fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test`, clippy, fmt → clean.

---

### Task 6: Disk diff (`filesystem.json`)

**Files:**
- Create: `src/sandbox/runner/evidence/fsdiff.rs`
- Modify: `src/sandbox/runner/mod.rs` (`boot_and_attach`: baseline after `prepare_rootfs`, final after `fc.stop`)

**Interfaces:**
- Produces:
  - `pub enum Kind { File, Dir, Symlink, Other }`, `pub struct Entry { pub path: String, pub kind: Kind, pub inode: u64, pub mode: u32, pub uid: u32, pub gid: u32, pub size: u64, pub mtime: i64 }`, `pub type Manifest = BTreeMap<String, Entry>`.
  - `pub fn parse_ls(output: &str, dir: &str) -> Vec<Entry>`: parses `debugfs` `ls -l -p` lines for directory `dir` (skip `.` and `..`). The builder confirms the exact field order against real `debugfs` output (`/inode/mode/uid/gid/name/size/date/` is expected) and keeps a captured real sample as the test fixture.
  - `pub fn manifest(image: &Path) -> io::Result<Manifest>`: breadth-first, one `debugfs -f <cmdfile> <image>` call per depth level listing every directory discovered at that level (commands are echoed in the output and act as separators); symlinks are not followed.
  - `pub struct FsDiff { pub added: Vec<Entry>, pub modified: Vec<(Entry, Vec<Change>)>, pub deleted: Vec<Entry> }`, `pub enum Change { Size, Mtime, Mode, Owner, Inode, Kind }`, `pub fn diff(before: &Manifest, after: &Manifest) -> FsDiff` (sorted by path).
  - `pub fn hash_added(image: &Path, diff: &mut FsDiff, hashes: &mut BTreeMap<String, String>)`: for added regular files ≤ 32 MB, up to 200 of them, `debugfs -R "cat <path>" <image>` piped into `sha2`; larger or later files get no hash.
  - `pub fn render_json(diff: &FsDiff, hashes: &BTreeMap<String, String>, accuracy_note: &str) -> String`: `{"summary":{"added":n,"modified":n,"deleted":n},"accuracy":"…","changes":[{"change":"added","path":"/tmp/x","kind":"file","size":123,"mode":"0755","uid":0,"gid":0,"mtime":"<rfc3339>","sha256":"…"}, {"change":"modified",…,"changed":["size","mtime"]}, {"change":"deleted","path":…}]}` sorted by path, paths sanitised, pretty-printed with serde_json (`Change` serialises as `size|mtime|mode|owner|inode|kind`).
  - `pub fn repair(image: &Path) -> io::Result<()>`: `e2fsck -fy <image>`; exit codes 0, 1 and 2 are success (e2fsck's "errors corrected"), others an error.
  - In `boot_and_attach`: baseline manifest after `Personalising guest` (step `Recording disk baseline`); after `fc.stop`: `repair`, manifest, `diff`, `hash_added`, write `filesystem.json` (step `Comparing guest disk`); `Meta.files["filesystem.json"].accuracy = Some("best-effort: unsynced guest writes may be missing")`. Rule from the spec: this is a plan narrowing of "SHA-256 for regular files up to 32 MB" to added files only (one `debugfs` process per hashed file is too slow for the whole tree).

- [ ] **Step 1: Write the failing tests:** `parse_ls_fixture` (a captured `ls -l -p` sample with a file, a dir, a symlink → three `Entry`s with the right fields), `diff_classifies` (before/after maps: one added, one deleted, one with size+mtime change → `[Size, Mtime]`, one replaced inode → `[Inode]`, unchanged ignored), `json_shape_and_sanitize` (the output parses back with `serde_json`; `summary` counts match; a path containing `\u{202e}` serialises without it; the `modified` entry's `changed` is `["size","mtime"]`).
- [ ] **Step 2: Run** → fails.
- [ ] **Step 3: Implement.** On a Mac, `brew install e2fsprogs` provides `debugfs` for the fixture capture; the tree walk itself is exercised by the e2e test in Task 12.
- [ ] **Step 4: Run** `cargo test`, clippy, fmt → clean.

---

### Task 7: Export from the VM, recovery, and the front's new ending

**Files:**
- Create: `src/sandbox/export.rs` (declared in `src/sandbox/mod.rs`)
- Modify: `src/sandbox/lima.rs` (`shell_stream`), `src/sandbox/front.rs` (`run_macos`, `run_linux`, `runner_args`, `finish`, `render_rail_finish`, `TEARDOWN_LINES`, `SandboxOutcome`), `src/doctor.rs` (macOS recovery note)

**Interfaces:**
- Consumes: `home::{sessions_dir, session_name, unique_dir, is_session_name}`, `clock::{now_secs, local_date_time}`, `evidence::meta::{read_end, EndMeta}`, `UNEXPECTED_END_EXIT`.
- Produces, in `lima`: `pub fn shell_stream(name: &str, argv: &[&str]) -> io::Result<Child>` (stdout piped, stdin null, stderr piped).
- Produces, in `export`:
  - `pub const VM_SESSIONS: &str = "/var/lib/fuuin/sessions";`
  - `pub fn unpack_session<R: Read>(archive: R, name: &str, sessions: &Path) -> io::Result<PathBuf>`: creates `<sessions>/<name>.partial` (0700); iterates `tar::Archive::entries`; accepts only regular files and directories whose path is `<name>` or starts with `<name>/`, has no `..` component and is relative; unpacks each with mode 0600/0700 ignoring the archive's modes and owners; any rejected entry or read error removes the partial dir and returns an error naming the entry; on success removes any existing `<sessions>/<name>` and renames the partial dir to it (the VM copy wins). Returns the final path.
  - `pub fn export_session(name: &str) -> io::Result<PathBuf>`: requires `is_session_name`; runs `shell_stream(INSTANCE, ["sudo", "tar", "-cf", "-", "-C", VM_SESSIONS, name])`, feeds stdout to `unpack_session`, waits for the child (non-zero exit → error, and the partial dir is removed), then `delete_in_vm(name)`.
  - `pub fn delete_in_vm(name: &str) -> io::Result<()>` (`sudo rm -rf -- /var/lib/fuuin/sessions/<name>`, name validated again).
  - `pub fn list_unsaved() -> io::Result<Vec<String>>` (`sudo ls -1 /var/lib/fuuin/sessions`, names filtered by `is_session_name`; a missing dir is an empty list).
  - `pub fn recover_unsaved() -> Vec<(String, io::Result<PathBuf>)>`.
- Produces, in `front`:
  - `SandboxOutcome.evidence: Option<PathBuf>`.
  - `run_macos`: after the Lima state check and before `settle`, `recover_unsaved()` with one rail note per recovered session `Recovered 1 unsaved session: <name>` (or the error with the VM path); session name = `home::session_name(file, local date, time)` made unique against `sessions_dir()`; runner args carry `--evidence-dir /var/lib/fuuin/sessions --session-name <name>`; after the runner returns, step `Saving session evidence` runs `export_session`; `finish` gets the exported path and `read_end`.
  - `run_linux`: creates `sessions_dir()` (0700) if missing; passes `--evidence-dir <sessions_dir> --session-name <name> --owner <getuid>:<getgid>`; evidence path is `<sessions_dir>/<name>`.
  - `finish(status, elapsed, evidence: Option<PathBuf>, end: Option<EndMeta>) -> SandboxOutcome`: `Ended::Unexpected { detail }` when `end.unexpected` or the runner exited 3 → rail `rail::error("Session ended unexpectedly: <detail>", "Evidence was saved; treat this sample as hostile.\nSaved to <path>")`, plain `error_panel` with the same text, code 3; `Ended::Clean` prints the three new teardown lines with the folder path substituted; a failed export is a red note and the outcome keeps the runner's code.
  - `doctor` on macOS: a check `Unsaved sessions in the VM` that recovers them (Pass `none` or `recovered N`).

- [ ] **Step 1: Write the failing tests:** `unpack_rejects_hostile_entries` (build archives in memory with `tar::Builder`: `../x`, `/abs`, a symlink entry, `other/x`, a `name/sub/file` that is fine; the hostile ones error and leave no file outside the partial dir, which is gone; the fine one lands at `<sessions>/<name>/sub/file` with mode 0600 and the dir 0700), `unpack_replaces_existing` (pre-create `<name>/old`; after unpack only the archive's files remain), `unpack_truncated_stream_fails` (cut the archive in half → error, no final dir), `finish_unexpected_is_code_3` (plain mode: `finish(Ok(exit 3), …, Some(end{unexpected:true}))` → code 3 and the alert text in the rendered rail finish).
- [ ] **Step 2: Run** → fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test`, clippy, fmt → clean; `tests/cli_plain.rs` still passes.

---

### Task 8: Lock files and the startup sweep

**Files:**
- Create: `src/sandbox/runner/sweep.rs`
- Modify: `src/sandbox/runner/session.rs` (`Session::create`/`teardown`, `is_live`), `src/sandbox/runner/net.rs` (`.net` note), `src/sandbox/runner/mod.rs` (call the sweep first thing in `session_main`), `src/doctor.rs` (Linux leftovers check)

**Interfaces:**
- Produces, in `session`: `Session` holds an `OwnedFd` on `/run/fuuin/<id>.lock` with `flock(LOCK_EX | LOCK_NB)` taken in `create` (before the mount) and released plus unlinked in `teardown`; `pub fn is_live(id: &str) -> bool` (try `LOCK_EX | LOCK_NB` on the lock file: failure with `EWOULDBLOCK` → live; no file → fall back to the process scan `proc_has_id(id)`); `pub fn proc_has_id(id: &str) -> bool` (`/proc/*/cmdline` contains `--id\0<id>\0`).
- Produces, in `net`: `setup_net` writes `/run/fuuin/<id>.net` with `tap=<tap>\nsubnet=<subnet>\niface=<iface>\n` right after the tap is created; `teardown` removes it; `pub fn parse_net_note(text: &str) -> Option<(String, String, String)>`.
- Produces, in `sweep`:
  - `pub fn tap_ids(sys_class_net: &[String]) -> Vec<(String /*tap*/, String /*6-hex*/)>` for names `fc-[0-9a-f]{6}`.
  - `pub fn session_ids(run_fuuin: &[String]) -> Vec<String>` (12-hex dir names under `/run/fuuin`).
  - `pub fn rules_naming_tap(iptables_s: &str, tap: &str) -> Vec<Vec<String>>`: each `-A …` line containing ` -i <tap> ` or ` -o <tap> ` becomes the argv `["-D", <chain>, <rest…>]`.
  - `pub fn masquerade_rules(nat_s: &str, subnet: &str) -> Vec<Vec<String>>` (lines with `-s <subnet> … -j MASQUERADE` → `-D` argv for table `nat`).
  - `pub fn sweep(live: &dyn Fn(&str) -> bool) -> Vec<String>`: performs the six steps of the spec in order (tap ids match a session id by 6-hex prefix; a tap with no matching session dir is dead when `proc_has_id` finds nothing for any id with that prefix), returning one note per removal (`swept leftover tap fc-a1b2c3`, `unmounted leftover session <id>`, `restored ip_forward`, …); every failure becomes a note `could not remove <x>: <err>` and the sweep continues.
  - `session_main` calls `sweep(&session::is_live)` as its first step and prints each note with `note`.
  - Doctor (Linux): check `Leftovers from crashed sessions`: Pass `none` when no `fc-*` tap exists, otherwise Pass with detail `fc-a1b2c3 (the next sandbox run removes it if dead)`.

- [ ] **Step 1: Write the failing tests:** `held_lock_means_live` (temp lock file: hold `flock` in the test, `is_live_at(path, id)` is true; release → false when no process matches), `parse_rules` (an `iptables -S` sample with FORWARD/INPUT lines for `fc-a1b2c3` and another tap → only the right ones, as `-D` argv, chain preserved), `masquerade_parse`, `tap_and_session_ids`, `net_note_round_trip`.
- [ ] **Step 2: Run** → fails.
- [ ] **Step 3: Implement.** The lock fd must not be inherited by the jailer (`FD_CLOEXEC`).
- [ ] **Step 4: Run** `cargo test`, clippy, fmt → clean.

---

### Task 9: Environment checks (packages, UFW, forwarding prompt)

**Files:**
- Create: `src/distro.rs` (declared in `src/lib.rs`)
- Modify: `src/doctor.rs`, `src/sandbox/front.rs` (`SandboxQuestions`, `ClassicQuestions`, `run_linux`), `src/guided/settings.rs` (`GuidedQuestions`)

**Interfaces:**
- Produces, in `distro`:
  - `pub struct Distro { pub id: String, pub like: Vec<String> }`, `pub fn parse_os_release(text: &str) -> Distro`, `pub fn detect() -> Option<Distro>` (reads `/etc/os-release`).
  - `pub enum Pkg { Iptables, Iproute2, E2fsprogs, Tcpdump, UtilLinux, Curl, Sudo }`, `pub fn package_name(d: &Distro, p: Pkg) -> &'static str` (fedora/rhel: `iproute`; everything else `iproute2`; the rest identical across distros), `pub fn install_command(d: &Distro, pkgs: &[Pkg]) -> Option<String>` (`sudo apt install <…>` for debian/ubuntu, `sudo pacman -S <…>` arch, `sudo dnf install <…>` fedora/rhel/centos, `sudo zypper install <…>` suse, `sudo apk add <…>` alpine; `ID_LIKE` decides when `ID` is unknown; `None` otherwise).
  - `pub const RUNNER_TOOLS: &[(&str, Pkg)]` = `ip`→Iproute2, `iptables`→Iptables, `mkfs.ext4`→E2fsprogs, `debugfs`→E2fsprogs, `e2fsck`→E2fsprogs, `tcpdump`→Tcpdump, `mount`→UtilLinux; `pub fn missing(tools: &[(&str, Pkg)], exists: &dyn Fn(&str) -> bool) -> Vec<Pkg>` (deduplicated, in table order).
  - `pub enum UfwState { Inactive, Accept, Drop, Unknown }`, `pub fn ufw_state(ufw_conf: Option<&str>, default_ufw: Option<&str>) -> UfwState` (`ENABLED=no`/missing → Inactive; `DEFAULT_FORWARD_POLICY="DROP"` → Drop; `"ACCEPT"` → Accept), `pub fn ufw_state_on_host() -> UfwState`.
- Doctor: Linux check `Required tools` (Pass `all present` / Fail listing the missing packages with hint = `install_command` or the package names); macOS check `Tools in Lima` (same table via `in_vm(["sh","-c","command -v …"])`); Linux check `UFW forward policy` (Pass `inactive`/`ACCEPT`; Fail `DROP` with hint `set DEFAULT_FORWARD_POLICY="ACCEPT" in /etc/default/ufw and run sudo ufw reload, or run the sandbox with --no-net`).
- Front: `SandboxQuestions::allow_forwarding(&mut self) -> Result<bool, ()>` with a default `Ok(true)`; `ClassicQuestions`: on a TTY a dialoguer confirm with the text `Allow IPv4 forwarding on this host for this session? It is turned off again when the session ends.` default No, off a TTY a note and `Ok(true)`; `GuidedQuestions`: `p.confirm(same text, false)`. `run_linux`, when `net == On`: if `ufw_state_on_host() == Drop` → `error_panel("UFW blocks forwarding, so the sandbox cannot reach the internet", <the doctor hint>)` and `Err`; else if `/proc/sys/net/ipv4/ip_forward` reads `0` and `!q.allow_forwarding()?` → `note("Forwarding was not allowed; run again with --no-net or allow it.")` and `Err`.

- [ ] **Step 1: Write the failing tests:** `os_release_and_install_commands` (ubuntu → `sudo apt install tcpdump e2fsprogs`; `ID=pop ID_LIKE="ubuntu debian"` → apt; fedora → `dnf`, with `iproute`; alpine → `apk add`; `ID=nixos` → None), `missing_dedupes` (fake `exists` lacking `debugfs` and `e2fsck` → `[E2fsprogs]` once), `ufw_rules` (four cases), `forwarding_prompt_is_asked_only_when_needed` (a scripted `GuidedQuestions`: confirm text asked; `Yes(false)` → `Ok(false)`).
- [ ] **Step 2: Run** → fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test`, clippy, fmt → clean.

---

### Task 10: Session browser, "Go to the session folder", plain flags

**Files:**
- Create: `src/guided/shell.rs`
- Modify: `src/guided/menus.rs`, `src/guided/mod.rs` (`State`, `Actions`, `RealActions`, `step`, `run_with`), `src/cli.rs` (`Mode::Sessions`, `Mode::SessionDir`, flags `--sessions`, `--session-dir`), `src/main.rs`, `src/ui/rail.rs` (`outro_with`)

**Interfaces:**
- Consumes: `home::{list_sessions, sessions_dir}`, `SandboxOutcome.evidence`.
- Produces:
  - `menus::Action::Sessions` with `Item::new("Past sessions", "open a previous run's folder")` between Sandbox and Doctor; `menus::Next::GoToFolder` with `Item::new("Go to the session folder", "")` first in `next_after_sandbox(already_checked, has_folder: bool)` when `has_folder` (existing callers and tests pass `false`/`true` explicitly).
  - `rail::outro_with(msg: &str) -> String` → `└  <msg>` dim.
  - `shell::shell_program(shell_env: Option<&str>) -> String` (`$SHELL` if non-empty, else `/bin/sh`), `shell::open_in(dir: &Path) -> io::Result<ExitStatus>` (`Command::new(program).current_dir(dir).env("FUUIN_SESSION", dir).status()`).
  - `Actions::open_shell(&mut self, dir: &Path) -> io::Result<()>` (`RealActions` → `shell::open_in`; `FakeActions` records the dir).
  - Guided states: `State::Sessions` (lists `list_sessions(sessions_dir())` names in a filterable select `Past sessions`; empty → `rail::note("No sessions yet. Run a sandbox first.")` and back to `Menu`; Esc → `Menu`), `State::OpenShell(PathBuf)` (writes `outro_with("opening <name>")`, calls `open_shell`, and ends the loop with exit code 0; the session's `last_code` is not used). `AfterSandbox` remembers the outcome's `evidence` for `GoToFolder`.
  - CLI: `--sessions` and `--session-dir` join the mode group; `Mode::Sessions` prints each session path newest first, `Mode::SessionDir` prints the root; both plain, no gate, exit 0, exit 1 with `error:` when `HOME` is unset.

- [ ] **Step 1: Write the failing tests:** `menu_has_sessions_between_sandbox_and_doctor`, `go_to_folder_first_when_folder_exists` (and absent otherwise), `sessions_screen_lists_and_opens` (temp `FUUIN_HOME` with two session dirs; Scripted picks the second; `FakeActions.opened == [that path]`; output ends with `└  opening <name>`; code 0), `empty_sessions_returns_to_menu`, `shell_program_fallback`, `sessions_flag_prints_paths` (in `tests/cli_plain.rs` with `FUUIN_HOME` pointing at a temp dir holding one valid and one junk dir → exactly one line).
- [ ] **Step 2: Run** → fails.
- [ ] **Step 3: Implement.** Tests that touch `FUUIN_HOME` must not race: pass the sessions dir into the state explicitly (`State::Sessions { dir }`) and only `run` reads the env.
- [ ] **Step 4: Run** `cargo test`, clippy, fmt → clean.

---

### Task 11: Linux cache under `~/.config/fuuin/cache`, verify after copy

**Files:**
- Modify: `src/sandbox/runner/assets.rs` (`default_cache_dir`, `cache_dir_for`, migration), `src/sandbox/runner/mod.rs` (`RunnerArgs.cache_dir`, `--cache-dir`; `boot_and_attach` verify-after-copy), `src/sandbox/runner/rootfs.rs` (`copy_rootfs` split), `src/sandbox/front.rs` (`run_linux` passes `--cache-dir`)

**Interfaces:**
- Produces:
  - `cache_dir_for(is_root, xdg, home, fuuin_home)`: `FUUIN_ASSET_DIR` is unchanged; `XDG_CACHE_HOME` still wins when set; otherwise `<fuuin_home>/cache` for everyone on Linux when `fuuin_home` is known; root without a known home keeps `/var/cache/fuuin`. The runner receives `--cache-dir` from the Linux front (`home::cache_dir()`), and `RunOpts.cache_dir: Option<PathBuf>` overrides `default_cache_dir()`.
  - `pub fn migrate_cache(old: &Path, new: &Path, manifest: &Manifest, owner: Option<(u32,u32)>) -> io::Result<Vec<String>>`: for each manifest artifact present in `old` whose sha256 matches, move it into `new` (rename, falling back to copy+remove), chown to `owner`, and return the moved names; called by `ensure_assets_with` when `new` lacks an artifact and `old` exists.
  - `rootfs::copy_rootfs(src, dst, disk_gib)` becomes `copy_sparse(src, dst)` + `grow(dst, disk_gib)`; `boot_and_attach` does `copy_sparse`, then `verify_copy(&dst, spec.sha256)` (a new `assets::verify_file(path, sha256) -> io::Result<()>` with the existing mismatch message), then `grow`; the kernel copy is verified the same way. The `ensure_one` hash check on the cache file stays (it still catches corrupt downloads early).
  - Cache files are chowned to `owner` when the runner creates them.

- [ ] **Step 1: Write the failing tests:** `cache_dir_rules` (table over the four inputs), `migrate_moves_only_verified` (temp old/new dirs with one matching and one corrupt artifact → only the good one moved, the corrupt one left), `verify_file_detects_swap` (write file, verify ok; change a byte, verify errors with the existing message).
- [ ] **Step 2: Run** → fails.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run** `cargo test`, clippy, fmt → clean; `tests/sandbox_boot.rs` still compiles.

---

### Task 12: Installers, Lima provisioning, README, e2e

**Files:**
- Modify: `lima/fuuin.yaml` (add `tcpdump` to the apt list), `scripts/install-macos.sh` (after the runner install: `limactl shell "$INSTANCE" -- sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tcpdump`), `scripts/install-linux.sh` (install `iptables iproute2 e2fsprogs tcpdump util-linux` with the detected package manager; die with the exact command when none is known), `scripts/test-install-linux.sh` (assert the detection helper maps ubuntu→apt, arch→pacman), `README.md`, `tests/sandbox_e2e.rs`

- [ ] **Step 1: Update the installers and the Lima provisioning** as above; `bash scripts/test-install-linux.sh` passes.
- [ ] **Step 2: README.** New sections: "Where Fuuin keeps things" (`~/.config/fuuin/`, `sessions/`, `cache/` on Linux, the macOS cache note, `FUUIN_HOME`), "Session evidence" (one line per file with its format, the trust note, the best-effort note for `filesystem.json`, unexpected-end exit code 3, and that every non-binary file is JSON for tooling), "Past sessions" (the menu entry opens your shell in the folder, `exit` returns; `fuuin --sessions`, `fuuin --session-dir`). Replace the "nothing retained" promise with the new wording. Mention the forwarding prompt and the UFW check under Linux requirements, and that reinstalling adds `tcpdump`.
- [ ] **Step 3: e2e test.** Both runs set `FUUIN_HOME` to a fresh temp dir. After the plain run: exactly one session dir exists under `<home>/sessions`, named `fuuin_<sample>_…`, containing `console.log` (contains `sample-ran-ok`), `commands.jsonl` (a line whose `cmd` ran the sample; every line parses as JSON), `capture.pcap` (24-byte header at least), `dns.json` and `connections.json` (parse as JSON with the top-level keys), `filesystem.json` (parses; `summary` present), `meta.json` (`end.reason == "detached"`, `unexpected == false`, every listed file `source == "host-observed"`). `fuuin --sessions` with that `FUUIN_HOME` prints the path. The VM has no folder left under `/var/lib/fuuin/sessions`. Add a third run: `--sandbox` with the sample, then type `poweroff` instead of detaching → runner exit 3, `meta.json.end.unexpected == false` and reason `guest_exited`; and a fourth that kills Firecracker from inside the VM (`limactl shell fuuin -- sudo pkill -f 'firecracker --id'`) → exit 3 and `unexpected == true`. `cargo test --test sandbox_e2e --no-run` compiles; the controller runs it.
- [ ] **Step 4: Manual checks** (controller, on the Mac, after `scripts/install-macos.sh`): a guided sandbox run ends with the folder path and `Go to the session folder` opens a shell there; `Past sessions` lists it; `--doctor` shows the new checks; a run with `--net` captures DNS lines in `dns.json`.
- [ ] **Step 5:** `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` clean.

---

## Rulings

- `filesystem.json` hashes only added files (≤ 32 MB, ≤ 200), not every file ≤ 32 MB as the spec said: one `debugfs` process per file makes a whole-tree hash take minutes. Modified files are detected by metadata (size, mtime, mode, owner, inode).
- `Transcript` lives in the runner process and writes through `Evidence`; the front never parses console bytes.
- `commands.jsonl` timestamps are the host's UTC clock at the Enter keypress.
- The doctor's macOS tools check runs inside the VM, because that is where the runner needs them.
- `--sessions`/`--session-dir` are mode flags (mutually exclusive with the others), not options, so the gate never sees them.
