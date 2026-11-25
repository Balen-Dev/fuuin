# Guest Helper Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A small helper (`sysmond`) baked into a new `guest-v2` rootfs streams process starts and exits, a live file timeline, a filtered syscall trace of the sample's process tree and the guest's own `/proc/kallsyms` to the host over vsock, where the runner writes `processes.jsonl`, `file_events.jsonl`, `syscalls.jsonl`, `kallsyms.txt` and `guest.json` into the session folder, and the guest asks the host for a final memory checkpoint before an orderly shutdown.

**Architecture:** A standalone Rust crate at `guest/helper/` (threads, `libc` + serde, static musl aarch64) reads the process connector, fanotify and the kernel audit socket, numbers every line per stream, keeps a replay ring until the host acknowledges, and reconnects after every snapshot reset. On the host, `src/sandbox/runner/evidence/guest/` binds the Firecracker vsock Unix socket inside the jail before launch, runs one listener thread that parses bounded lines into typed records and appends them to the evidence files, and hands `shutdown` and `sync` requests to the console bridge through a new poll hook. The helper's silence, death or tampering is recorded in `guest.json` and `meta.json` notes; the sandbox's outcome and exit codes never change.

**Tech Stack:** Rust 2024 (main crate and helper), `libc`, `serde`, `serde_json`; Firecracker v1.18 vsock (`PUT /vsock`); Linux kernel 6.1 proc connector, fanotify (`FAN_REPORT_DFID_NAME`), `NETLINK_AUDIT`; Docker multi-stage build (`rust:*-alpine3.22`, arm64) producing the helper for the Alpine rootfs; e2e in `tests/sandbox_e2e.rs`.

**Spec:** `docs/superpowers/specs/2026-11-23-guest-helper-design.md`

## Global Constraints

- `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check` must stay clean after every task, in the main crate and in `guest/helper/`.
- Balen commits: never run `git add`, `git commit` or any other mutating git command. At each commit step write the message to `.superpowers/commit.txt` (gitignored), present `git add …` and `git commit -S -F .superpowers/commit.txt`, and wait for "Committed". No Co-Authored-By or AI attribution lines, ever.
- The helper never prints to the console, carries no project string (`strings` of the binary must not match `fuuin`, case-insensitive), and is installed as `/usr/sbin/sysmond`. Control socket `/run/sysmond.sock`. Vsock port `5100`, host CID `2`, guest CID `3`.
- Protocol version `1`. Streams and sequence names: `proc`, `file`, `sys`, `ksym`. `hb` and `ctl` lines carry no `n` and are never replayed.
- Replay ring `8 MiB` per stream. Host ack after every `256` lines or `1 s`. Reconnect backoff `250 ms` doubling to `5 s`, forever. Heartbeat every `5 s`. Audit watchdog every `5 s`. `--flush` waits at most `20 s` for the shutdown ack; init bounds it with `timeout 25`.
- Host caps: `64 KiB` per line, `50_000` process lines, `200_000` file events, `200_000` syscall lines, `8 MiB` of kallsyms, `10_000` bad lines close the connection. Sync at detach waits `5 s`. "Never connected" note after login + `30 s`; "died" when closed and not back within `15 s`; "went quiet" when the last heartbeat is older than `15 s` and the last `4 KiB` of `console.log` contain `Kernel panic`.
- Every evidence file is created through `Evidence::create_file` (0600, `O_NOFOLLOW`); `guest.json` through `Evidence::write_atomic`. Field names snake_case; `t` is host receive time (`crate::clock::rfc3339_utc`), `guest_t` the guest clock, `n` the helper's sequence number. Guest strings go into files raw and through `crate::ui::report::sanitize` before any terminal text.
- `meta.json` lists `processes.jsonl`, `file_events.jsonl`, `syscalls.jsonl`, `kallsyms.txt`, `guest.json` with `"source": "guest-reported"`; `syscalls.jsonl` has `"accuracy": "sample process tree only; see guest.json for caps and gaps"`.
- `main` keeps `GUEST_RELEASE_TAG = "guest-v1"` until the last task. Development images are used through `FUUIN_ASSET_DIR` plus `FUUIN_DEV_ROOTFS_SHA256` (64 lowercase hex), honoured only together, never for a download; the rail notes `development guest image`.
- The guest kernel does not change. `guest/kernel-symbols-aarch64.txt` and the memory check stay as they are.
- `tests/sandbox_e2e.rs` runs only with `--ignored`, one test at a time, about six minutes each; run it in the background (`timeout 1800`) and never two at once. It needs the development image placed in the Lima VM (built in Task 10).
- Helper tests run on Linux only: on the Mac through Docker (`guest/helper/check.sh`), in CI natively on Ubuntu.

## Review Focus

- A sample that copies itself with `cp -p` keeps the old mtime, so a rule on mtime would miss it: the sample rule uses the inode change time (`st_ctime`), which user space cannot set. (Task 4, test `sample_rule_uses_ctime_not_mtime`.)
- Audit hex-encodes any `name=` or `proctitle=` value holding a space, quote or control byte; the decoder must unhex those or paths with spaces vanish from `syscalls.jsonl`. (Task 12, test `path_names_are_unhexed`.)
- `sysmond --flush` runs from init's shutdown path; with the daemon dead (killed by the sample) it must return at once, or every shutdown waits 25 s. (Task 3, test `flush_without_daemon_returns_quickly`.)
- After a reconnect the helper resends from the host's `seen`; a stale `seen` makes `n` repeat. Lines at or below the last written `n` are dropped as duplicates and never counted as a gap. (Task 6, test `writer_drops_duplicates_and_backward_n`.)
- A guest that powers off before its login line sends `shutdown` with no memory baseline: the checkpoint is `skipped: no login baseline (...)`, the ack still goes out, nothing panics. (Task 12, test `guest_shutdown_before_login_is_skipped_and_acked`.)

---

## File map

Helper crate (`guest/helper/`, its own workspace):

| File | Responsibility |
|---|---|
| `Cargo.toml`, `Cargo.lock` | package `sysmond` 0.1.0, edition 2024, deps `libc`, `serde`, `serde_json`; empty `[workspace]`; release profile `panic = "abort"`, `opt-level = "s"`, `lto = true`, `codegen-units = 1`, `strip = true` |
| `check.sh` | fmt, clippy, test inside `rust:<pinned>-alpine3.22` via Docker (arm64) |
| `src/main.rs` | no args → `daemon::run`; `--flush` → `control::flush()`; exit codes |
| `src/clock.rs` | `guest_now() -> String` (RFC 3339 UTC), `uptime_s() -> u64` |
| `src/proto.rs` | sent/received line types, encode/decode |
| `src/queue.rs` | per-stream sequence numbers, replay ring, drop accounting |
| `src/sender.rs` | vsock connection, hello/ack, resend, backoff |
| `src/control.rs` | `/run/sysmond.sock` server and `--flush` client |
| `src/nl.rs` | shared netlink socket helpers |
| `src/tree.rs` | pid tree with sample membership |
| `src/sample.rs` | the sample rule |
| `src/procs.rs` | process connector thread |
| `src/files.rs` | fanotify thread |
| `src/ksyms.rs` | kallsyms stream (slice 2) |
| `src/audit.rs` | audit socket, rules, record parsing, event assembly (slice 3) |
| `src/daemon.rs` | thread start-up, shared state, the flush sequence |

Host (`src/sandbox/runner/evidence/guest/`):

| File | Responsibility |
|---|---|
| `mod.rs` | constants (`VSOCK_PORT`, file names, caps, `GUEST_REPORTED`), re-exports |
| `lines.rs` | typed records, `parse_line`, host→guest command lines |
| `writer.rs` | the four files, host rewrite of each line, caps, duplicates, gaps, counts |
| `listener.rs` | the Unix socket in the jail, the thread, `GuestHandle` |
| `hooks.rs` | `GuestHooks`: wraps the memory hooks, drains guest events each poll |
| `summary.rs` | `GuestSummary` (`guest.json`), kallsyms comparison, notes |

Touched elsewhere: `firecracker.rs` (`VsockSpec`), `console.rs` (poll hook, `on_guest_shutdown`), `memory/checkpoint.rs` (`guest_shutdown`), `memory/symbols.rs` (`symbols()` accessor), `transcript.rs` (`tail_contains`), `runner/mod.rs` (wiring), `assets.rs` + `front.rs` (dev override), `guest/Dockerfile`, `guest/.dockerignore`, `guest/init/init`, `guest/verify-rootfs.sh`, `guest/PINNED.md`, `.github/workflows/ci.yml`, `README.md`, `tests/sandbox_e2e.rs`.

---

## Slice 1: channel, processes, files

### Task 1: Helper crate, protocol lines, replay queue

**Files:**
- Create: `guest/helper/Cargo.toml`, `guest/helper/Cargo.lock`, `guest/helper/check.sh`, `guest/helper/src/main.rs`, `guest/helper/src/clock.rs`, `guest/helper/src/proto.rs`, `guest/helper/src/queue.rs`, `guest/.dockerignore`
- Modify: `.github/workflows/ci.yml`

**Interfaces:**
- Produces `proto::Stream { Proc, File, Sys, Ksym }` with `fn name(self) -> &'static str`.
- Produces `proto::Out` (`#[serde(tag="s", rename_all="lowercase")]`): `Hello { v, helper, boot }`, `Proc(ProcLine)`, `File(FileLine)`, `Sys(SysLine)`, `Ksym(KsymLine)`, `Hb { uptime_s, queued }`, `Ctl(CtlLine)`. Each stream line struct puts `guest_t: String` then `n: u64` first. `ProcLine`: `event` (`start`/`exit`/`setuid`), `pid`, `ppid`, `uid`, `gid`, `exe`, `cmd: Vec<String>`, `cwd`, `code: Option<i32>`, `signal: Option<i32>`, `from_uid: Option<u32>`, `sample: bool`; `code`/`signal` always serialized on `exit`, other options `skip_serializing_if="Option::is_none"`. `FileLine`, `SysLine`, `KsymLine { n, text: Option<String>, done: bool }`, `CtlLine { event, stream: Option<String>, count: Option<u64>, at }` per the spec's line formats.
- Produces `proto::In` (`#[serde(tag="c", rename_all="lowercase")]`): `Hello { seen: Seen }`, `Ack { seen: Option<Seen>, what: Option<String> }`, `Sync`. `Seen { proc, file, sys, ksym }` with `fn get(&self, Stream) -> u64`.
- Produces `proto::encode(&Out) -> String` (`\n`-ended) and `proto::decode(&str) -> Option<In>`.
- Produces `queue::StreamQueue::new(cap_bytes: usize)`, `push(&mut self, String) -> u64`, `ack(&mut self, seen: u64)`, `unacked_from(&self, seen: u64) -> Vec<(u64, &str)>`, `take_dropped(&mut self) -> u64`, `next_n(&self) -> u64`, `pending(&self) -> usize`.
- Produces `clock::guest_now() -> String`, `clock::uptime_s() -> u64`.

- [ ] **Step 1: Create the crate and `check.sh`.** `Cargo.toml` as in the file map with an empty `[workspace]` table so cargo does not climb to the repo root. `check.sh` runs fmt, clippy and test inside `rust:<pinned>-alpine3.22` (`--platform linux/arm64`), adding `musl-dev`. Use the newest `rust:1.x-alpine3.22` tag that exists at build time and reuse it in the Dockerfile (Task 9).

- [ ] **Step 2: Write the failing tests.** In `proto.rs`: `hello_line_shape` (exact bytes of the hello line), `proc_start_line_has_guest_t_and_n_first` (starts with `{"s":"proc","guest_t":...,"n":...,"event":"start"` and contains `"sample":true`), `exit_line_keeps_null_signal` (`"code":0,"signal":null`), `decodes_host_hello_ack_and_sync` (hello/ack/sync parse, junk and unknown `c` give `None`). In `queue.rs`: `numbers_lines_from_one`, `ack_frees_and_unacked_from_replays` (acked lines gone even if the host asks below them), `ring_overflow_drops_oldest_and_counts` (`take_dropped` returns the count once then 0; `next_n` keeps climbing so the host sees the gap).

- [ ] **Step 3: Run to verify they fail.** Run: `cd guest/helper && ./check.sh` — Expected: type/compile errors.

- [ ] **Step 4: Implement `proto.rs`, `queue.rs`, `clock.rs`, and a `main.rs` that only recognizes `--flush` (returns 0; no daemon yet).** `clock::guest_now` formats civil UTC with the same days-from-civil arithmetic as `src/clock.rs`, no dependency. `queue` holds a `VecDeque<(u64, String)>` and a running byte total.

- [ ] **Step 5: Run to verify they pass.** Run: `cd guest/helper && ./check.sh` — Expected: all pass, fmt/clippy clean.

- [ ] **Step 6: Add the CI job.** `.github/workflows/ci.yml`: job `helper` (`ubuntu-latest`, `working-directory: guest/helper`) running fmt, clippy, test; add it to `build.needs`.

- [ ] **Step 7: Commit.** Message `feat(guest): helper crate with protocol lines and replay queue`. Present `git add guest/helper guest/.dockerignore .github/workflows/ci.yml` and the signed commit; wait for "Committed".

### Task 2: Sender — vsock connection, hello, acks, resend, backoff

**Files:**
- Create: `guest/helper/src/sender.rs`
- Test: in `sender.rs` (over a `UnixStream` pair, connection injected)

**Interfaces:**
- Consumes `proto::*`, `queue::StreamQueue`.
- Produces `sender::Outbox` (shared `Arc`): `send(&self, Stream, body: String)` (numbers through that stream's queue, wakes the sender), `send_raw(&self, Out)` (hb/ctl, not queued), `queued(&self) -> Queued`, `connected(&self) -> bool`, `wait_ack(&self, what: &str, Duration) -> bool`, `wait_drained(&self, Duration) -> bool`, `set_sync_handler(&self, Box<dyn Fn() + Send + Sync>)`.
- Produces `sender::Backoff` with `next(&mut self) -> Duration` (250 ms→5 s) and `reset`.
- Produces `sender::run(outbox: Arc<Outbox>, connect: impl FnMut() -> io::Result<UnixStream>)` — the sender loop, so the test injects a socketpair and the daemon injects a real `AF_VSOCK` connect.

- [ ] **Step 1: Write the failing tests.** `sends_hello_first` (first line decodes to the hello, `v:1`). `resends_unacked_after_reconnect` (push three on `proc`, let one connection take them, drop it, on the next connection the sender reads the host hello with `seen.proc = 1` and resends lines 2 and 3 only). `drops_duplicates_on_host_seen` is a host test (Task 6); here assert the wire: after `ack` with `seen.proc = 3` the queue is drained (`wait_drained` true). `ctl_and_hb_are_never_resent` (a `Hb` sent on one connection is not replayed on the next).

- [ ] **Step 2: Run to verify they fail.** Run: `cd guest/helper && ./check.sh` — Expected: `sender` undefined.

- [ ] **Step 3: Implement `sender.rs`.** One sender thread owns the stream; `Outbox` holds the four queues behind a `Mutex` and a `Condvar`. On connect it writes the hello, reads the host hello, resends each stream's `unacked_from(seen)`, then streams new lines and applies incoming `ack`/`sync`. Any IO error drops the connection, backs off, reconnects. `set_sync_handler`'s closure runs on a received `Sync` and then the handler sends `Ctl{event:"synced"}`.

- [ ] **Step 4: Run to verify they pass.** Run: `cd guest/helper && ./check.sh` — Expected: pass.

- [ ] **Step 5: Commit.** Message `feat(guest): vsock sender with at-least-once resend`. Present `git add guest/helper` and the signed commit; wait for "Committed".

### Task 3: Control socket and the flush sequence

**Files:**
- Create: `guest/helper/src/control.rs`
- Test: in `control.rs`

**Interfaces:**
- Consumes `sender::Outbox`.
- Produces `control::serve(outbox: Arc<Outbox>, stop: Arc<AtomicBool>)` — binds `/run/sysmond.sock` (0600), and on a `flush` request sends `Ctl{event:"shutdown"}`, waits up to 20 s for `wait_ack("shutdown")`, calls `libc::sync()`, waits up to the remaining time for `wait_drained`, and replies `ok` to the client; a `sync` request calls `sync()` and replies.
- Produces `control::flush() -> i32` — the `--flush` client: connects to `/run/sysmond.sock`, sends `flush`, waits for `ok` (returns 0); if the socket is missing or the connect fails, calls `sync()` itself and returns 0 at once.

- [ ] **Step 1: Write the failing tests.** `flush_without_daemon_returns_quickly` (no socket present: `flush()` returns 0 in well under a second — bound it with a thread + timeout in the test). `flush_triggers_shutdown_then_drains` (a fake Outbox records the `shutdown` ctl line; a fake host acks; the client gets `ok`). Point both at a temp socket path via a `#[cfg(test)]` override of the socket path constant.

- [ ] **Step 2: Run to verify they fail.** Run: `cd guest/helper && ./check.sh` — Expected: `control` undefined.

- [ ] **Step 3: Implement `control.rs`.** `serve` uses a blocking accept loop on its own thread; each connection is one request line and one reply line. Keep the 20 s and remaining-time budgets as named constants.

- [ ] **Step 4: Run to verify they pass.** Run: `cd guest/helper && ./check.sh` — Expected: pass.

- [ ] **Step 5: Commit.** Message `feat(guest): control socket and --flush shutdown handshake`. Present `git add guest/helper` and the signed commit; wait for "Committed".

### Task 4: Pid tree and the sample rule

**Files:**
- Create: `guest/helper/src/tree.rs`, `guest/helper/src/sample.rs`
- Test: in both

**Interfaces:**
- Produces `tree::Pids`: `insert(&mut self, pid, ppid, exe: String, sample: bool)`, `remove(&mut self, pid)`, `parent(&self, pid) -> Option<u32>`, `is_sample(&self, pid) -> bool`, `set_sample(&mut self, pid)`, `inherits(&self, ppid) -> bool` (a new child is sample when its parent is). Bounded (cap entries; drop oldest dead-leaf on overflow).
- Produces `sample::Rule::new(boot_ctime: i64)`, `fn is_new_file(&self, path: &str) -> bool` (the file's `st_ctime >= boot_ctime`, read with `lstat`; a file under `/sample/` is always new), `fn exec_is_sample(&self, exe: &str, cmd: &[String]) -> bool` (the exe is a new file, or any argv word names an existing new file). `boot_ctime` is captured once at daemon start.

- [ ] **Step 1: Write the failing tests.** `tree.rs`: `child_inherits_sample`, `remove_prunes_and_keeps_parent_lookup`, `bounded_tree_drops_dead_leaves`. `sample.rs`: `sample_rule_uses_ctime_not_mtime` (write a file, record `boot_ctime` after it, `touch -d` an old mtime — `is_new_file` still true because ctime is recent; a file created before `boot_ctime` is not new), `path_under_sample_is_always_new`, `exec_is_sample_when_argv_names_new_file` (`python3 /tmp/x.py` where `/tmp/x.py` is new → true; `python3 /usr/bin/thing` where both are old → false).

- [ ] **Step 2: Run to verify they fail.** Run: `cd guest/helper && ./check.sh` — Expected: undefined.

- [ ] **Step 3: Implement `tree.rs` and `sample.rs`.** Use `libc::lstat` for `st_ctime`; treat a stat error as "not new" (gone files were reported from the event). `/sample/` prefix check before the stat.

- [ ] **Step 4: Run to verify they pass.** Run: `cd guest/helper && ./check.sh` — Expected: pass.

- [ ] **Step 5: Commit.** Message `feat(guest): pid tree and the sample-membership rule`. Present `git add guest/helper` and the signed commit; wait for "Committed".

### Task 5: Process connector thread, netlink helper, daemon start-up

**Files:**
- Create: `guest/helper/src/nl.rs`, `guest/helper/src/procs.rs`
- Modify: `guest/helper/src/daemon.rs`, `guest/helper/src/main.rs`
- Test: in `nl.rs` and `procs.rs`

**Interfaces:**
- Produces `nl::Socket::open(protocol: i32) -> io::Result<Socket>` (a `NETLINK_*` socket with `recv`/`send` of raw buffers), `nl::align(len) -> usize` (NLMSG_ALIGN).
- Produces `procs::parse_event(buf: &[u8]) -> Option<ProcEvent>` — decodes one `cn_msg` + `proc_event` into `ProcEvent { kind: Fork|Exec|Exit|Uid|Gid, pid, ppid/tgid, extra }` for the aarch64 struct layout.
- Produces `procs::run(outbox, pids: Arc<Mutex<Pids>>, rule: Arc<Rule>, self_pid: u32, stop)` — subscribes to `CN_IDX_PROC`, and for each event reads `/proc/<pid>/{exe,cmdline,cwd,status}`, updates the tree, and sends a `proc` line (start/exit/setuid); never reports `self_pid` or its descendants.
- Produces `daemon::run() -> i32` — captures `boot_ctime`, builds the shared `Outbox`, `Pids`, `Rule`, spawns the sender (real `AF_VSOCK` connect to CID 2 port 5100), the control server, the heartbeat thread and the process thread, then parks.

- [ ] **Step 1: Write the failing tests.** `nl.rs`: `align_rounds_up_to_four`. `procs.rs`: `parse_exec_event` and `parse_exit_event` over recorded connector bytes (build the byte buffers in the test from the documented struct offsets; keep them as `const` arrays with a comment), `self_and_children_are_never_reported` (feed an exec for `self_pid`'s child through a seam that takes a decoded event and the tree, assert no line).

- [ ] **Step 2: Run to verify they fail.** Run: `cd guest/helper && ./check.sh` — Expected: undefined.

- [ ] **Step 3: Implement `nl.rs`, `procs.rs`, and wire `daemon.rs`/`main.rs`.** Put the proc-line assembly behind a small function `emit_proc(event, pids, rule, reader) -> Option<ProcLine>` so the test drives it without real `/proc`. The real thread reads `/proc/<pid>/*`; a vanished pid is reported with what the event carried.

- [ ] **Step 4: Run to verify they pass.** Run: `cd guest/helper && ./check.sh` — Expected: pass.

- [ ] **Step 5: Commit.** Message `feat(guest): process connector thread and daemon start-up`. Present `git add guest/helper` and the signed commit; wait for "Committed".

### Task 6: Host side — vsock device, listener, writer, wiring (processes and files visible end to end)

**Files:**
- Create: `src/sandbox/runner/evidence/guest/mod.rs`, `lines.rs`, `writer.rs`, `listener.rs`, `hooks.rs`, `summary.rs`
- Modify: `src/sandbox/runner/firecracker.rs`, `src/sandbox/runner/evidence/mod.rs` (`pub mod guest;`), `src/sandbox/runner/console.rs`, `src/sandbox/runner/mod.rs`
- Test: in `lines.rs`, `writer.rs`, `listener.rs`

**Interfaces:**
- Produces `firecracker::VsockSpec { guest_cid: u32, uds_path: String }`; `VmConfig.vsock: Option<VsockSpec>`; `api_requests` emits `("/vsock", {"guest_cid":3,"uds_path":"/v.sock"})` after the drives, before the net interface. (Update `sample_vm` and the `api_requests_shape` test to carry `vsock: None`.)
- Produces `guest::VSOCK_PORT: u32 = 5100`, file-name consts, `GUEST_REPORTED: &str = "guest-reported"`.
- Produces `lines::Record` (typed `serde` structs mirroring `proto::Out`'s stream lines, unknown fields ignored, every string capped at a const length), `lines::parse_line(&str) -> Result<Parsed, ()>` where `Parsed` is one of hello/proc/file/sys/ksym/hb/ctl.
- Produces `writer::Writer::open(ev: &Evidence) -> io::Result<Writer>`; `write(&mut self, now: i64, parsed: Parsed) -> Outcome` appends to the right file, rewriting the line as `{"t":...,"guest_t":...,"n":...,...}`, dropping any `n` at or below the last written for that stream (duplicate), recording a gap when `n` jumps, enforcing the per-file line caps; `counts(&self) -> Counts`, `gaps(&self)`, `bad_lines`, `capped`.
- Produces `console::ConsoleHooks::on_poll(&mut self) -> Vec<u8>` (default empty), called once per bridge loop. Slice 2's `GuestHooks` uses it to drain the guest's shutdown and sync requests; no separate shutdown hook is added.
- Produces `listener::GuestChannel::start(ev, uds_path, owner, jail_uid) -> io::Result<GuestChannel>` (binds the Unix socket, chowns it, spawns the accept/read thread) and `GuestChannel::finish(self) -> GuestSummary`; `GuestHandle` shared with the hooks for shutdown/sync requests and acks.

- [ ] **Step 1: Write the failing tests.** `firecracker.rs`: extend `api_requests_shape` so a `vsock: Some(...)` config emits the `/vsock` request in order. `lines.rs`: `parses_proc_start`, `caps_long_strings`, `ignores_unknown_fields`, `rejects_non_json`. `writer.rs`: `writes_processes_jsonl_with_host_t` (the written line has `t`, `guest_t`, `n` and the fields), `writer_drops_duplicates_and_backward_n` (lines `n=1,2,2,1,3` leave three records and one gap-free sequence; duplicates are not gaps), `records_gap_when_n_jumps` (`n=1,4` → gap `{from:2,to:3}`), `caps_file_events_lines`. `listener.rs`: `accepts_hello_then_lines_over_a_unix_socket` (connect a fake guest, send hello + two proc lines, `finish` reports two process lines), `second_connection_replaces_the_first`.

- [ ] **Step 2: Run to verify they fail.** Run: `cargo test guest:: firecracker::api_requests` (and the new names) — Expected: FAIL (types missing).

- [ ] **Step 3: Implement the host side and wire it into `boot_and_attach`.** Add `vsock` to `VmConfig`. In `boot_and_attach`, when there is an evidence folder, after the jail is created and before `launch_jailed`, start the `GuestChannel` on `<chroot_root>/v.sock_5100` (bind as the jail uid, 0600) and set `vm.vsock = Some(VsockSpec{ guest_cid: 3, uds_path: "/v.sock".into() })`; Firecracker connects the guest's port 5100 to `<uds_path>_5100`. Add `ConsoleHooks::on_poll` as a trait method (default empty) and call it once at the top of the `shuttle` loop, writing its bytes to the host like the other hook output; here the default is empty, so nothing happens until slice 2's `GuestHooks` fills it (Task 12). After the console returns, call `GuestChannel::finish` to get the `GuestSummary`. No evidence folder → no vsock device, no listener; the guest helper retries quietly.

- [ ] **Step 4: Run to verify they pass.** Run: `cargo test guest:: firecracker::` — Expected: PASS. Then `cargo clippy --all-targets -- -D warnings` and `cargo fmt --check`.

- [ ] **Step 5: Commit.** Message `feat(sandbox): vsock guest channel, line writer and listener`. Present `git add src/sandbox/runner/evidence/guest src/sandbox/runner/firecracker.rs src/sandbox/runner/evidence/mod.rs src/sandbox/runner/console.rs src/sandbox/runner/mod.rs` and the signed commit; wait for "Committed".

### Task 7: Fanotify file-events thread (guest), and `guest.json` + `meta.json` for slice 1

**Files:**
- Create: `guest/helper/src/files.rs`
- Modify: `guest/helper/src/daemon.rs`
- Modify (host): `src/sandbox/runner/evidence/guest/summary.rs`, `src/sandbox/runner/evidence/meta.rs` or `src/sandbox/runner/mod.rs` (meta listing), `src/sandbox/runner/evidence/guest/hooks.rs`
- Test: in `files.rs` and `summary.rs`

**Interfaces:**
- Produces `files::decode_event(buf: &[u8]) -> Option<Vec<FileEvent>>` for the `FAN_REPORT_DFID_NAME` record layout; `files::run(outbox, pids, rule, stop)` marks the filesystem (`FAN_MARK_FILESYSTEM`) on `/`, `/tmp`, `/run`, `/dev/shm`, `/home`, resolves paths via `open_by_handle_at`, rate-limits `FAN_MODIFY` to 1/s per (pid, path), excludes `/proc`, `/sys` and the helper's own writes, and emits `file` lines; overflow → a `ctl` overflow line.
- Produces `summary::GuestSummary` (serde) matching the spec's `guest.json`; `GuestSummary::write(&self, ev)`; `GuestSummary::notes(&self) -> Vec<String>` (never connected / died / caps / sync timeout, and in later slices tamper, kallsyms, audit-taken).
- Produces the meta listing: the five guest files carry `source: "guest-reported"`; `syscalls.jsonl` carries the accuracy string. (Extend the `m.files` builder in `session_main` so a file name in a `GUEST_FILES` set gets `guest-reported` instead of `host-observed`.)

- [ ] **Step 1: Write the failing tests.** `files.rs`: `decode_create_event`, `decode_rename_pairs_move_from_and_to`, `modify_is_rate_limited_per_pid_path` over recorded fanotify bytes. `summary.rs`: `guest_json_shape_when_connected`, `absent_when_never_connected` (`absent` set, no other guest files), `notes_name_death_and_caps`. A host meta test: `guest_files_are_guest_reported` (build a folder with `processes.jsonl` + `guest.json`, assert the meta source).

- [ ] **Step 2: Run to verify they fail.** Run: `cd guest/helper && ./check.sh` and `cargo test guest::` — Expected: FAIL.

- [ ] **Step 3: Implement `files.rs`, spawn it in `daemon.rs`, finish `summary.rs` and the meta listing.** The host `GuestSummary` is filled by the listener thread as lines arrive and returned by `finish`.

- [ ] **Step 4: Run to verify they pass.** Run: `cd guest/helper && ./check.sh`; `cargo test guest::`; `cargo clippy --all-targets -- -D warnings`; `cargo fmt --check` — Expected: PASS.

- [ ] **Step 5: Commit.** Message `feat: fanotify file timeline and guest.json summary`. Present `git add guest/helper src/sandbox/runner/evidence` and the signed commit; wait for "Committed".

### Task 8: Bake the helper into the rootfs (Dockerfile, init, verify, PINNED)

**Files:**
- Modify: `guest/Dockerfile`, `guest/init/init`, `guest/verify-rootfs.sh`, `guest/PINNED.md`

**Interfaces:** none (image build).

- [ ] **Step 1: Dockerfile build stage.** Add a first stage `FROM rust:<pinned>-alpine3.22 AS helper` (the tag from Task 1), `apk add musl-dev`, `COPY helper /helper`, build `--release` for the host arch (the build runs under `--platform linux/arm64`, so native), `RUSTFLAGS="-C panic=abort --remap-path-prefix=/helper=helper -C strip=symbols"`. In the Alpine stage, `COPY --from=helper /helper/target/release/sysmond /usr/sbin/sysmond`, `chmod 0755`. `guest/.dockerignore` already excludes `helper/target`.

- [ ] **Step 2: init.** In `guest/init/init`, start the helper after `/run` and `/proc` are mounted and before the agetty loop: `/usr/sbin/sysmond &`. In `shutdown_now`, before the existing `sync`, run `timeout 25 /usr/sbin/sysmond --flush`. Nothing else changes.

- [ ] **Step 3: verify-rootfs.sh.** Add checks: `/usr/sbin/sysmond` exists, is executable, is statically linked (`file` says "statically linked" or `ldd` says "not a dynamic executable"), and `strings` of it has no `fuuin` (case-insensitive); init references `sysmond`. Keep the existing project-name sweep (it already greps `/usr/sbin`).

- [ ] **Step 4: PINNED.md.** Add a `## Guest-v2` section: the helper version, `/usr/sbin/sysmond` 0755, the init contract additions (helper started before agetty; `timeout 25 /usr/sbin/sysmond --flush` on shutdown), and a note that the rootfs hash and `GUEST_RELEASE_TAG` flip to `guest-v2` only at release. Leave `assets.rs` on `guest-v1` here.

- [ ] **Step 5: Commit.** Message `feat(guest): bake sysmond into the rootfs and run it from init`. Present `git add guest/Dockerfile guest/init/init guest/verify-rootfs.sh guest/PINNED.md` and the signed commit; wait for "Committed". (The image is built in Task 10; no rebuilt image is committed.)

### Task 9: Development rootfs-hash override

**Files:**
- Modify: `src/sandbox/runner/assets.rs`, `src/sandbox/front.rs`
- Test: in `assets.rs` and `front.rs`

**Interfaces:**
- Produces, in `assets.rs`: when `FUUIN_ASSET_DIR` is set and `FUUIN_DEV_ROOTFS_SHA256` holds 64 lowercase hex, `ensure_assets`/`copy_out` verify the rootfs against that hash instead of the manifest's, and `Assets` gains `dev_rootfs: bool` (true when the override was used). `FUUIN_DEV_ROOTFS_SHA256` without `FUUIN_ASSET_DIR` is ignored (a note). The override never applies to a download.
- Produces a rail note `development guest image` when `dev_rootfs` is true (added to `assets.notes`).
- Produces, in `front.rs`: `FUUIN_DEV_ROOTFS_SHA256` passed into the VM next to `FUUIN_ASSET_DIR` (hex only, same plain-value guard), added to `PRESERVE_ENV`.

**Interfaces consumed later:** the e2e (Task 10) sets both variables.

- [ ] **Step 1: Write the failing tests.** `assets.rs`: `dev_hash_overrides_rootfs_only_with_asset_dir` (both set → rootfs verified against the dev hash; only the hash set → ignored, manifest hash used), `dev_hash_must_be_hex`. `front.rs`: `dev_rootfs_sha256_is_passed_through`, `non_hex_dev_hash_is_refused`.

- [ ] **Step 2: Run to verify they fail.** Run: `cargo test assets:: front::` — Expected: FAIL.

- [ ] **Step 3: Implement the override.** Thread a `rootfs_sha256_override: Option<&str>` through `ensure_assets_with`; the copy-out verify in `boot_and_attach` uses `assets.rootfs_sha256` (now the override when set), so that path needs no change.

- [ ] **Step 4: Run to verify they pass.** Run: `cargo test assets:: front::`; clippy; fmt — Expected: PASS.

- [ ] **Step 5: Commit.** Message `feat(sandbox): FUUIN_DEV_ROOTFS_SHA256 dev-image override`. Present `git add src/sandbox/runner/assets.rs src/sandbox/front.rs` and the signed commit; wait for "Committed".

### Task 10: Build the first development image and the slice-1 e2e

**Files:**
- Modify: `tests/sandbox_e2e.rs`, `README.md` (Session evidence table + guest-reported trust note)

**Interfaces consumed:** the helper and host side from Tasks 1–9.

- [ ] **Step 1: Build the development image.** Run `bash guest/build-rootfs.sh aarch64` (Docker on the Mac builds the Alpine tree with the helper; `mkfs.ext4 -d` runs in the Lima VM). Then `bash guest/verify-rootfs.sh aarch64` must pass. Record the printed sha256; copy `guest/out/rootfs-aarch64.ext4` and the existing `vmlinux-aarch64`/`persona-aarch64.tar` into a directory inside the Lima VM (the e2e's `FUUIN_ASSET_DIR`). This is a dev image; the `guest-v2` release stays Balen's.

- [ ] **Step 2: Add the slice-1 e2e assertions.** In the existing `spawn_plain` detach test (or a new `sandbox_end_to_end_guest_helper`), after the sample runs assert the session folder has `processes.jsonl`, `file_events.jsonl`, `guest.json`; `guest.json.connected` is set and `absent` is null; `processes.jsonl` has a `start` line for `/sample/hello-elf` with `sample:true`; creating a file from the console (`touch /tmp/e2e-marker`) yields a `file_events.jsonl` create line for `/tmp/e2e-marker`. Pass `FUUIN_DEV_ROOTFS_SHA256` (from Step 1) alongside `FUUIN_ASSET_DIR` in `spawn_plain`/`spawn_memory`. Update `the_session`'s required-files list and its `source` assertion to allow `guest-reported` for the guest files.

- [ ] **Step 3: Run the e2e in the background (one test).** Run: `timeout 1800 cargo test --test sandbox_e2e sandbox_end_to_end_guest_helper -- --ignored --nocapture` with `FUUIN_ASSET_DIR` and `FUUIN_DEV_ROOTFS_SHA256` set. Expected: PASS. Fix the helper or host until it does (rebuild the image on any guest-side change, re-verify, re-copy).

- [ ] **Step 4: README.** Add the five files to the Session evidence table with their formats and "guest-reported"; extend the trust note to explain guest-reported evidence (the guest wrote it; a root sample can lie to or kill the helper, and that is recorded in `guest.json`). Document the `processes.jsonl` and `file_events.jsonl` line shapes.

- [ ] **Step 5: Commit.** Message `feat: stream processes and file events from the guest (slice 1)`. Present `git add tests/sandbox_e2e.rs README.md` and the signed commit; wait for "Committed". Note in the hand-off that a new `guest-v2` build is needed before merge (Task 16).

---

## Slice 2: kallsyms and shutdown (no image change beyond slice 1's helper rebuild)

### Task 11: Kallsyms stream and the host comparison

**Files:**
- Create: `guest/helper/src/ksyms.rs`
- Modify: `guest/helper/src/daemon.rs`
- Modify (host): `src/sandbox/runner/evidence/guest/summary.rs`, `src/sandbox/runner/evidence/memory/symbols.rs`
- Test: in `ksyms.rs` and `summary.rs`

**Interfaces:**
- Produces `ksyms::run(outbox, stop)` — once at start, as root, reads `/proc/kallsyms` and sends it as `ksym` lines (`text` chunks of 32 KiB, then one `done: true`); if every address is zero it still sends them.
- Produces, in `symbols.rs`, `KernelMap::symbols(&self) -> &[(u64, String)]` (read-only accessor over the existing `syms`) so the host can compare without re-parsing privately.
- Produces `summary::compare_kallsyms(guest_text: &str, embedded: &KernelMap) -> Kallsyms` → `{ status: match|mismatch|hidden|missing|unparsed|incomplete, symbols, mismatched, examples }`. `hidden` = all addresses zero; `incomplete` = the `done` chunk never arrived; `mismatch` adds a note.

- [ ] **Step 1: Write the failing tests.** `ksyms.rs`: `chunks_are_32k_and_end_with_done` over a fake `/proc/kallsyms` reader. `summary.rs`: `kallsyms_match`, `kallsyms_mismatch_lists_examples` (a symbol at a different address → mismatch, example carries both), `kallsyms_hidden_when_all_zero`, `kallsyms_incomplete_without_done`. `symbols.rs`: `symbols_accessor_returns_sorted_pairs`.

- [ ] **Step 2: Run to verify they fail.** Run: `cd guest/helper && ./check.sh`; `cargo test guest:: symbols::` — Expected: FAIL.

- [ ] **Step 3: Implement.** The host accumulates `ksym` text in the listener; `finish` runs `compare_kallsyms` against `symbols::embedded()`. Write `kallsyms.txt` verbatim (capped at 8 MiB). The comparison result goes in `guest.json.kallsyms`; `memory.json` is untouched.

- [ ] **Step 4: Run to verify they pass.** Run both; clippy; fmt — Expected: PASS.

- [ ] **Step 5: Commit.** Message `feat: stream guest kallsyms and compare with the embedded map`. Present `git add guest/helper src/sandbox/runner/evidence` and the signed commit; wait for "Committed".

### Task 12: Shutdown request, the guest_shutdown checkpoint, sync at detach, the went-quiet note

**Files:**
- Modify: `src/sandbox/runner/evidence/guest/hooks.rs`, `listener.rs`, `src/sandbox/runner/console.rs`, `src/sandbox/runner/evidence/memory/checkpoint.rs`, `src/sandbox/runner/evidence/transcript.rs`, `src/sandbox/runner/mod.rs`
- Test: in `hooks.rs`, `checkpoint.rs`, `transcript.rs`

**Interfaces:**
- Produces `GuestHooks` implementing `ConsoleHooks` by delegating `interval`/`on_login`/`on_tick`/`on_enter`/`on_shutdown_command` to the inner `MemoryHooks` and adding `on_poll`: drains the `GuestHandle`'s pending requests each loop — a `shutdown` request runs the guest-shutdown checkpoint (below) then acks the guest; a `sync` request acks after the memory work is idle. When there is no memory check, the shutdown/sync acks are immediate.
- Produces `Checkpointer::checkpoint("guest_shutdown", now, true)` reuse (no new method; the trigger string is new and documented); after it, `final_check` is `done` unless skipped, same as `on_shutdown_command`. The guest-shutdown checkpoint is skipped (not re-run) if a `shutdown` checkpoint already ran and nothing happened since.
- Produces `transcript::Transcript::tail_contains(&self, needle: &str, bytes: usize) -> bool` (reads the last `bytes` of `console.log`).
- Produces, at detach in `boot_and_attach`: if the helper is connected, send `sync`, wait ≤5 s for `synced` (a `Phase::start("Syncing guest disk")` spinner), then the final checkpoint; a timeout is a note. The went-quiet note is added when the last heartbeat is >15 s old and `tail_contains("Kernel panic", 4096)`.

- [ ] **Step 1: Write the failing tests.** `checkpoint.rs`: `guest_shutdown_trigger_sets_final_done`, `guest_shutdown_before_login_is_skipped_and_acked` (no baseline → entry `skipped`, `final_check` is `missed: ...`, the ack still returns). `hooks.rs`: `on_poll_acks_shutdown_without_memory_check` (no checkpointer → immediate ack), `sync_request_is_acked`. `transcript.rs`: `tail_contains_reads_only_the_tail`.

- [ ] **Step 2: Run to verify they fail.** Run: `cargo test guest:: checkpoint:: transcript::` — Expected: FAIL.

- [ ] **Step 3: Implement.** `GuestHooks` owns the inner `MemoryHooks` (or `None`) plus the `GuestHandle`; `on_poll` is called at the top of each bridge loop (wire the call in `shuttle`). Keep the helper's 20 s wait as the guest-side bound; the host never blocks on the guest beyond the 5 s sync wait. `guest.json.shutdown` and `sync_at_detach` are filled from what happened.

- [ ] **Step 4: Run to verify they pass.** Run: `cargo test`; clippy; fmt — Expected: PASS.

- [ ] **Step 5: Commit.** Message `feat(sandbox): guest-shutdown checkpoint and sync at detach`. Present `git add src/sandbox/runner` and the signed commit; wait for "Committed".

### Task 13: Slice-2 e2e (rebuild the image, poweroff run)

**Files:**
- Modify: `tests/sandbox_e2e.rs`, `README.md` (kallsyms.txt, guest.json fields, the shutdown/sync behaviour)

- [ ] **Step 1: Rebuild and place the development image.** The helper changed (kallsyms, shutdown), so re-run `bash guest/build-rootfs.sh aarch64`, `bash guest/verify-rootfs.sh aarch64`, record the new sha256, re-copy into the VM's asset dir. Update the e2e's `FUUIN_DEV_ROOTFS_SHA256`.

- [ ] **Step 2: Add assertions.** In the memory-check poweroff e2e, assert `guest.json.shutdown.checkpoint == "done"`, `kallsyms.txt` exists and `guest.json.kallsyms.status == "match"`, and `sync_at_detach`/`shutdown` are populated. (These run inside the existing `sandbox_end_to_end_memory_check_at_shutdown`, extended, or a new guest-helper poweroff test.)

- [ ] **Step 3: Run the e2e in the background.** Run: `timeout 1800 cargo test --test sandbox_e2e <the poweroff test> -- --ignored --nocapture`. Expected: PASS.

- [ ] **Step 4: README.** Document `kallsyms.txt`, the `guest.json` fields, and that the guest asks the host for a final memory checkpoint before an orderly shutdown and is synced at detach.

- [ ] **Step 5: Commit.** Message `feat: guest kallsyms and shutdown checkpoint (slice 2)`. Present `git add tests/sandbox_e2e.rs README.md` and the signed commit; wait for "Committed".

---

## Slice 3: syscalls (needs a rebuilt image: new helper)

### Task 14: Audit thread — socket, rules, record parsing, event assembly, sample filter

**Files:**
- Create: `guest/helper/src/audit.rs`
- Modify: `guest/helper/src/daemon.rs`
- Test: in `audit.rs`

**Interfaces:**
- Produces `audit::run(outbox, pids, stop)` — opens `NETLINK_AUDIT`, `AUDIT_SET` with its own pid and `enabled = 1`, `AUDIT_STATUS_BACKLOG_LIMIT = 8192`, failure mode `0`, adds `AUDIT_ADD_RULE` exit rules (arch `AUDIT_ARCH_AARCH64`, `AUDIT_ALWAYS`) for the spec's syscall set, reassembles each event's records by serial (holding an incomplete event ~1 s), keeps events whose pid is in the sample tree, and emits one `sys` line per event. Every 5 s it `AUDIT_GET`s and compares the daemon pid; a change is a `ctl` `audit_taken` line and one attempt to reclaim the socket.
- Produces `audit::parse_record(line: &str) -> Record` and `audit::Event::assemble(records: &[Record]) -> SysLine` (pure, testable), with `unhex(value) -> String` for hex-encoded `name=`/`proctitle=` fields and `decode_sockaddr(hex) -> Sockaddr`.
- Produces `audit::SYSCALLS: &[(&str, u32)]` — the name/number table for aarch64 (the spec's set), used both to build rules and to name `syscall` in the line.

- [ ] **Step 1: Write the failing tests.** `parses_syscall_and_path_records` (recorded `type=SYSCALL`/`type=PATH`/`type=CWD`/`type=EOE` text → a `SysLine` with `syscall`, `nr`, `args`, `ret`, `success`, `paths`), `execve_fills_argv` (`type=EXECVE a0=... a1=...` → `argv`), `path_names_are_unhexed` (a hex `name=` with a space decodes to the real path), `connect_decodes_sockaddr` (`type=SOCKADDR saddr=...` → `{family:"inet", addr, port}`), `only_sample_tree_events_are_kept` (an event whose pid is not in the tree is dropped), `aarch64_has_no_open_only_openat` (the table has `openat`/`openat2`, not `open`).

- [ ] **Step 2: Run to verify they fail.** Run: `cd guest/helper && ./check.sh` — Expected: FAIL.

- [ ] **Step 3: Implement `audit.rs` and spawn it in `daemon.rs`.** Keep record assembly pure (slice tests drive it); the thread wraps it around the socket and the tree. Rule building and the syscall table are data-driven from `SYSCALLS`.

- [ ] **Step 4: Run to verify they pass.** Run: `cd guest/helper && ./check.sh` — Expected: PASS.

- [ ] **Step 5: Commit.** Message `feat(guest): kernel-audit syscall trace of the sample tree`. Present `git add guest/helper` and the signed commit; wait for "Committed".

### Task 15: Host syscalls.jsonl, tamper note, and the slice-3 e2e

**Files:**
- Modify: `src/sandbox/runner/evidence/guest/writer.rs`, `lines.rs`, `summary.rs`, `tests/sandbox_e2e.rs`, `README.md`
- Test: in `writer.rs` and `summary.rs`

**Interfaces:**
- Produces the `sys` branch of the writer (append to `syscalls.jsonl`, cap 200,000, same host rewrite, duplicate/gap handling) and the `audit_taken` tamper note in `summary` (`guest.json.tamper`).

- [ ] **Step 1: Write the failing tests.** `writer.rs`: `writes_syscalls_jsonl`, `caps_syscall_lines`. `summary.rs`: `audit_taken_is_a_tamper_note`.

- [ ] **Step 2: Run to verify they fail.** Run: `cargo test guest::` — Expected: FAIL.

- [ ] **Step 3: Implement the `sys` writer branch and the tamper note.**

- [ ] **Step 4: Rebuild the development image and run the slice-3 e2e.** Re-run `build-rootfs.sh`/`verify-rootfs.sh`, record the sha256, re-copy into the VM, update `FUUIN_DEV_ROOTFS_SHA256`. Extend the guest-helper e2e: after the sample runs, `syscalls.jsonl` has an `execve` line for `/sample/hello-elf`. Run: `timeout 1800 cargo test --test sandbox_e2e <guest-helper test> -- --ignored --nocapture`. Expected: PASS.

- [ ] **Step 5: README + commit.** Document the `syscalls.jsonl` line shape and the sample-tree accuracy note. Message `feat: syscall trace via kernel audit (slice 3)`. Present `git add src/sandbox/runner/evidence tests/sandbox_e2e.rs README.md` and the signed commit; wait for "Committed".

---

## Release (last, so main stays installable throughout)

### Task 16: Hand off the guest-v2 build; flip the pin

**Files:**
- Modify: `src/sandbox/runner/assets.rs`, `guest/PINNED.md`, `README.md`

- [ ] **Step 1: Hand off to Balen.** Give him the final `guest/out/rootfs-aarch64.ext4` sha256 and the publish commands (the README "Publishing a release" `guest-v2` form): he builds and publishes the `guest-v2` release (kernel, rootfs, persona re-hosted under the new tag, or per-artifact tags per PINNED.md). This is the one step that is entirely his.

- [ ] **Step 2: Flip the pin.** Once the release exists, set `GUEST_RELEASE_TAG = "guest-v2"` and the new `rootfs` sha256 in `assets.rs` (kernel and persona hashes unchanged unless the release re-hosts them). Update `guest/PINNED.md`'s built-artifacts section and `README.md`'s publishing note.

- [ ] **Step 3: Verify.** Run: `cargo test`; `cargo clippy --all-targets -- -D warnings`; `cargo fmt --check`. Then, with no `FUUIN_DEV_ROOTFS_SHA256`, the e2e downloads the published `guest-v2` rootfs: `timeout 1800 cargo test --test sandbox_e2e sandbox_end_to_end_no_net -- --ignored --nocapture`. Expected: PASS.

- [ ] **Step 4: Commit (the last commit).** Message `release: pin guest-v2 with the baked-in helper`. Present `git add src/sandbox/runner/assets.rs guest/PINNED.md README.md` and the signed commit; wait for "Committed".

- [ ] **Step 5: Tell the report project.** Message the scored-report session (`local_83e84ffa-6675-4b67-9b18-a86c471c42cd`): the five new guest-reported files, their line shapes, and the new `guest_shutdown` memory-checkpoint trigger value, so project 4 can add signs over them later.
