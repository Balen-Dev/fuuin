# Guest helper: processes, files, syscalls and the kernel's own view

Date: 2026-11-23. Status: awaiting Balen's approval.
Project 3 of 4 (project 1: session evidence; project 2: memory and kernel
diffing; project 4: the scored report, already on `main`).

## Intent

Everything Fuuin records today is seen from outside the guest: the console,
the network tap, the disk image, the hypervisor's memory. That view cannot
say which program opened which file, which process called home, or what the
sample started. Balen wants a second view from inside the guest, streamed
out as it happens so the sample cannot erase it: process starts and exits, a
live file timeline, a syscall trace of the sample's process tree, the
guest's own kernel symbol table (so the memory check can tell whether the
kernel it is looking at is the one it expects), and a word from the guest
when it is about to shut down, so the final memory checkpoint can run before
the memory is gone.

This view is **guest-reported**: a root sample can lie to it or kill it.
That is accepted and labelled. The host-observed evidence from projects 1
and 2 stays the foundation; the helper adds detail, and its silence or death
is itself recorded.

## Goals

1. A small helper runs in the guest from boot and streams events to the
   host over virtio-vsock. The host writes them into the session folder as
   they arrive, so a crash loses at most the last lines.
2. New files in the session folder, all guest-reported:
   - `processes.jsonl`: every process start and exit in the guest, with
     parent, command line and user, plus uid changes.
   - `file_events.jsonl`: every file created, written, renamed, deleted or
     changed in attributes, with the path and the process that did it.
   - `syscalls.jsonl`: a filtered syscall trace of the sample's process
     tree, from the kernel's audit subsystem.
   - `kallsyms.txt`: the guest's `/proc/kallsyms` as root, read at boot.
   - `guest.json`: the host's summary of the helper session (connection,
     counts, caps hit, tamper notes, the kallsyms comparison, the shutdown
     request).
3. The helper tells the host when the guest shuts down in an orderly way
   (`poweroff`, `reboot`, `halt`, whoever typed or called them), and waits
   for the host to run its final memory checkpoint first.
4. On detach, the host asks the helper to `sync` before the guest is
   stopped, so `filesystem.json` (project 1) loses fewer unsynced writes.
5. The memory check compares the guest's kallsyms with the embedded map and
   records whether they agree.
6. The sandbox runs exactly as before when the helper is absent, never
   connects, or dies mid-session: the evidence degrades with a note, never a
   crash or a hang.
7. Line formats are documented in the README so the report (project 4) can
   consume them.

## Non-goals

- eBPF. The pinned kernel cannot attach BPF programs to anything (see
  Constraints). Audit is the mechanism; eBPF would need a kernel Balen
  builds himself, which is a separate decision for a later pin.
- Tracing the analyst's own commands at syscall level. Processes and file
  events cover the whole guest; the syscall trace is for the sample tree.
- Changing the report. New signs from these files are project 4's follow-up;
  this project only promises stable files and names them in `meta.json`.
- Changing how a session's `end.reason` is classified. A likely kernel panic
  is recorded as a note (see "A guest that went quiet"), not as a new reason.
- Hiding the helper from the sample. The guest already shows a hypervisor
  (virtio devices, no modules); the helper carries a bland name and no
  project strings, and that is all.
- x86_64 guests, as before.

## Anti-goals

- Guest strings reach the analyst's terminal unsanitised. Every line the
  helper sends is data: it goes into files raw (the report sanitises for the
  page) and is sanitised before any console or rail text.
- A hostile line crashes or stalls the runner: every line is bounded, parsed
  into typed records, and a bad one is counted and dropped.
- The helper's absence changes the session's outcome: no new failure path,
  no new exit code.
- The project name appears anywhere in the guest image (a path, a string in
  the helper binary, a text file). `guest/verify-rootfs.sh` already checks;
  the helper build adds a `strings` check.
- Anything new is written to the Mac's disk besides the session folder.

## Constraints

Checked on 2026-11-23 (notes in the shared side-session folder):

- **Guest kernel 6.1.155 (Firecracker's CI build, config
  `microvm-kernel-ci-aarch64-6.1.config` at firecracker v1.15.0, cross-checked
  against the committed symbol map).** Has: `VSOCKETS`, `VIRTIO_VSOCKETS`,
  `CONNECTOR` + `PROC_EVENTS`, `FANOTIFY` (+ access permissions),
  `INOTIFY_USER`, `AUDIT` + `AUDITSYSCALL`, `BPF_SYSCALL`, `CGROUP_BPF`,
  `PERF_EVENTS`, `KALLSYMS` (not `_ALL`), `DEBUG_FS`. Lacks: `FTRACE`,
  `TRACEPOINTS`, `BPF_EVENTS`, `KPROBES`, `UPROBES`, BTF, `MODULES`,
  `RANDOMIZE_BASE`. So: no eBPF tracing, no ftrace, no modules; audit,
  the process connector and fanotify are the tools.
- **Firecracker v1.18 vsock (docs/vsock.md).** `PUT /vsock
  {"guest_cid": 3, "uds_path": "<path>"}` before `InstanceStart`. When the
  guest connects to CID 2 port P, Firecracker connects to the host Unix
  socket `<uds_path>_P`, which must already be listening (else the guest
  gets a reset). Paths are chroot-relative under the jailer; Firecracker
  runs as the jail uid, so the socket file must be connectable by it.
- **Snapshots reset vsock (docs/snapshotting/snapshot-support.md).** Every
  checkpoint (Diff included) sends a transport reset; open connections are
  dropped on resume, listen sockets survive. The helper must reconnect and
  resend what it buffered; the host must accept a new connection at any
  time.
- **The rootfs.** Alpine 3.24, busybox init script `guest/init/init`,
  built by `guest/Dockerfile` + `guest/build-rootfs.sh` (Docker on the Mac,
  `mkfs.ext4 -d` in the Lima VM), verified by `guest/verify-rootfs.sh`,
  pinned by sha256 in `src/sandbox/runner/assets.rs`, published as a GitHub
  release (`GUEST_RELEASE_TAG`). The runner loop-mounts the per-session
  copy before boot to personalise it (`rootfs::prepare_rootfs`).
- **Balen builds and publishes guest images himself.** This project needs
  a new rootfs (`guest-v2`): the helper binary and an init that starts it
  and runs it at shutdown. The kernel is unchanged, so the committed symbol
  map and the memory check stay valid.
- Offline-friendly: no new downloads at run time. Everything the guest
  needs is in the image; everything the host needs is in the binary.
- Rust 2024 in the main crate; `cargo clippy --all-targets -- -D warnings`
  and `cargo fmt --check` clean; CI on every push; macOS e2e in
  `tests/sandbox_e2e.rs` (about six minutes, one at a time).
- Git: Balen runs every git command himself (GPG-signed); no AI attribution
  lines.

## Approaches

### Syscall capture

- **Kernel audit over netlink (chosen).** `AUDITSYSCALL` is on. The helper
  registers as the audit daemon, installs exit rules for a fixed syscall
  set, and filters records to the sample tree in user space. Records carry
  the syscall, arguments, result, pid, ppid, uid, comm, exe, the resolved
  paths (`PATH` records) and socket addresses (`SOCKADDR`), which is richer
  than a raw trace. Invisible in the sample's `/proc/self/status`. A root
  sample can take the audit socket; the helper checks and the host notes it.
- **A ptrace wrapper (strace-like) run by the helper.** Visible as
  `TracerPid`, slows the sample, and the analyst already has `strace` in
  `devtools`. Dropped.
- **Build our own kernel with tracing on, then eBPF.** The most capable
  option, but a new kernel pin, build script, release and symbol map.
  Dropped for this project; noted as a later pin decision.

Balen chose audit.

### Which processes are "the sample"

- **Anything that runs a file that was not in the clean image (chosen).**
  The guest boots from a fixed image, so any file that appears after boot
  is new: the sample, a copy (made by the analyst or by the sample), a
  renamed copy, a download, an unpacked payload, a script the sample wrote.
  A process joins the sample tree when it executes a file under `/sample/`
  or a file created or modified since boot, or when its command line names
  such a file (`python3 /tmp/x.py`, `bash /sample/run.sh`). Children of
  tree processes inherit membership. Syscalls are kept for the tree only;
  processes and file events are kept for the whole guest with a
  `sample` flag.
- **Everything the console shell runs.** Simpler, but the analyst's own
  commands flood the trace. Dropped.
- **Every process in the guest.** Same, plus init and the helper. Dropped.

Known gap, accepted: piping the sample's bytes into an interpreter
(`cat /sample/x | sh`) runs no new file, so that shell is not traced; it is
still in `commands.jsonl` and `processes.jsonl`, and its file writes are in
`file_events.jsonl`.

### Getting the helper into the guest

- **Bake it into a new guest image (chosen).** The helper's source lives in
  this repo under `guest/helper/`; the Docker build compiles it into a
  static aarch64 musl binary and installs it; init starts it. Nothing to
  inject or download at run time. A helper change means a new image.
- **A fourth release artifact the runner injects into the session copy
  before boot.** The runner already loop-mounts that copy, so it could, but
  init must change anyway, and it adds a pinned download and more runner
  code. Dropped.
- **Reuse the Fuuin binary as the helper.** Large, full of the project
  name, and the Lima build is glibc, not musl. Dropped.

Balen chose baking it in, for offline friendliness.

## Decisions made with Balen

- Syscalls come from the kernel audit subsystem, not eBPF or ptrace.
- The sample tree is "anything that runs a file not in the clean image",
  with children inheriting; syscalls for the tree only, everything else for
  the whole guest with a `sample` flag.
- The helper is baked into a `guest-v2` rootfs that Balen builds and
  publishes; the kernel stays pinned.

## Design

### The helper (in the guest)

A standalone Rust crate at `guest/helper/` (its own `Cargo.toml` and
`Cargo.lock`, excluded from the root workspace so the Docker build needs
only that folder; CI gets a job that runs `fmt`, `clippy -D warnings` and
`test` for it on Ubuntu). Dependencies: `libc`, `serde`, `serde_json`;
plain threads, no async runtime. Built as `aarch64-unknown-linux-musl`,
static, `panic = "abort"`, `--remap-path-prefix` so no build path leaks,
stripped. The build script greps the binary for the project name and fails
if found. Installed as `/usr/sbin/sysmond` (a bland name; `ps` shows it as
a system monitor daemon). It never prints to the console.

Threads, each feeding one bounded in-memory queue to the sender:

- **Processes.** A `NETLINK_CONNECTOR` socket subscribed to `CN_IDX_PROC`:
  `PROC_EVENT_FORK`, `EXEC`, `EXIT`, `UID`, `GID`. On `EXEC` it reads
  `/proc/<pid>/exe`, `cmdline`, `cwd`, `status` (uid, gid, ppid) at once; a
  process gone before the read is reported with what the event carried. It
  keeps the pid tree (pid → parent, exe, sample flag) for the other threads
  and prunes it on `EXIT`. The helper and its children are never reported.
- **Files.** One fanotify group with `FAN_REPORT_DFID_NAME`, filesystem
  marks (`FAN_MARK_FILESYSTEM`) on `/`, `/tmp`, `/run`, `/dev/shm` and
  `/home` if separate, for `FAN_CREATE | FAN_DELETE | FAN_MOVED_FROM |
  FAN_MOVED_TO | FAN_MODIFY | FAN_CLOSE_WRITE | FAN_ATTRIB | FAN_ONDIR`.
  Paths come from the directory file handle (`open_by_handle_at`) plus the
  name. `FAN_MODIFY` is rate-limited per (pid, path) to one line per
  second; `FAN_CLOSE_WRITE` always goes through. `/proc`, `/sys` and the
  helper's own writes are excluded. A queue overflow (`FAN_Q_OVERFLOW`)
  becomes a `ctl` line (`"event":"overflow"`).
- **Syscalls.** A `NETLINK_AUDIT` socket: `AUDIT_SET` with its own pid and
  `enabled = 1`, then `AUDIT_ADD_RULE` entries (`AUDIT_FILTER_EXIT`,
  `AUDIT_ALWAYS`, arch `AUDIT_ARCH_AARCH64`) for the set below. It
  reassembles the records of one event (`SYSCALL`, `EXECVE`, `PATH`,
  `SOCKADDR`, `CWD`, `EOE`) by serial, keeps events whose pid is in the
  sample tree, and emits one line per event. Every 5 s it sends `AUDIT_GET`
  and compares the reported `pid` with its own; a change is a `ctl` line
  (`"event":"audit_taken"`), and the helper tries once to take the socket
  back. Audit's own backlog is set to 8192 with `AUDIT_STATUS_BACKLOG_LIMIT`
  and failure mode `0` (silent), so a flood never panics the guest.
  Syscall set: process (`execve`, `execveat`, `ptrace`, `kill`, `tkill`,
  `prctl`, `setuid`, `setgid`, `setresuid`, `setresgid`, `setsid`),
  files (`openat`, `openat2`, `unlinkat`, `renameat`, `renameat2`,
  `linkat`, `symlinkat`, `fchmodat`, `fchownat`, `mount`, `umount2`,
  `memfd_create`, `truncate`, `ftruncate`), network (`socket`, `connect`,
  `bind`, `listen`, `accept4`, `sendto`, `sendmsg`), kernel-facing
  (`init_module`, `finit_module`, `bpf`, `perf_event_open`, `kexec_load`,
  `reboot`, `mprotect` with `PROT_EXEC`, `process_vm_writev`). aarch64 has
  no `open`, `unlink`, `rename`, `chmod`, `fork`; the `at` forms are the
  real ones. Reads, writes, `mmap`, `ioctl` and the like are left out.
- **Kallsyms.** Once at start, as root, before the console login: reads
  `/proc/kallsyms` and sends it as `ksym` chunks (text, 32 KiB each) ended
  by a `done` chunk. If the addresses are all zero (`kptr_restrict`), it
  still sends them; the host notices.
- **Heartbeat.** A `hb` line every 5 s with uptime and the queue sizes.
- **Control.** A Unix socket at `/run/sysmond.sock` (0600, root). Init's
  shutdown path runs `/usr/sbin/sysmond --flush`, which connects to it; the
  daemon then sends `{"s":"ctl","event":"shutdown"}` to the host, waits up
  to 20 s for `{"c":"ack","what":"shutdown"}`, runs `sync(2)`, drains its
  queues, and replies to `--flush`, which exits; init goes on. Without a
  host connection `--flush` only syncs and exits. A host `{"c":"sync"}`
  makes the daemon `sync(2)` and answer `{"s":"ctl","event":"synced"}`.

The sender owns the vsock connection: `AF_VSOCK` to CID 2, port 5100
(`SOCK_STREAM`). It sends `{"s":"hello","v":1,"helper":"<version>",
"boot":"<random id>"}` first; the host answers `{"c":"hello","seen":
{"proc":N,"file":N,"sys":N,"ksym":N}}` with the last sequence number it
has written per stream (all zero on the first connection). Delivery is
at-least-once: every line carries a per-stream sequence number `n`, the
helper keeps every sent line in a bounded replay ring (8 MiB per stream)
until the host acknowledges it (`{"c":"ack","seen":{…}}`, sent after every
256 lines or every second), and after a reconnect it resends from the
host's `seen` onward. The host drops any line whose `n` it has already
written. So a checkpoint's transport reset loses nothing that still fits
the ring; only when a ring overflows are the oldest unacknowledged lines
dropped, with a `ctl` line (`"event":"dropped","stream":"sys","count":N`)
and a gap in `n` the host records. On any error the sender reconnects with
backoff (250 ms doubling to 5 s, forever).

Rootfs changes for `guest-v2` (`guest/`):

- `Dockerfile`: a first stage (`rust:<pinned>-alpine3.22`, arm64, digest
  pinned) builds `guest/helper`; the Alpine stage copies the binary to
  `/usr/sbin/sysmond` (0755, root).
- `init/init`: starts `/usr/sbin/sysmond` before the console loop
  (after `/run` and `/proc` are mounted, before agetty); `shutdown_now`
  runs `timeout 25 /usr/sbin/sysmond --flush` before its `sync`. Nothing
  else changes.
- `verify-rootfs.sh`: the binary exists, is static, has no project string;
  init references it.
- `PINNED.md`: a `guest-v2` section (rootfs hash, helper version, the init
  contract additions); `assets.rs`: `GUEST_RELEASE_TAG = "guest-v2"` and
  the new rootfs sha256. Kernel and persona entries unchanged (the release
  re-hosts them under the new tag, or the manifest keeps per-artifact
  tags; builder's call, documented in PINNED.md).

### The host side (runner)

`src/sandbox/runner/evidence/guest/` (`mod.rs`, `listener.rs`,
`lines.rs`, `writer.rs`, `summary.rs`):

- **Device.** `VmConfig` gains `vsock: Option<VsockSpec>`; `api_requests`
  emits `PUT /vsock {"guest_cid":3,"uds_path":"/v.sock"}` after the drives.
  With an evidence folder the runner binds a `UnixListener` at
  `<chroot_root>/v.sock_5100` before `launch_jailed`, chowned to the jail
  uid (0600), so Firecracker can connect to it. Without an evidence folder
  the device is not configured and the helper in the guest just keeps
  retrying quietly.
- **Listener thread.** Accepts connections one at a time (a new one
  replaces the old: after a checkpoint the guest reconnects), reads lines
  with a 64 KiB cap per line, parses each into a typed record
  (`serde_json` with unknown fields ignored, strings capped), and hands it
  to the writer. A line that does not parse is counted
  (`guest.json.bad_lines`) and dropped; ten thousand bad lines close the
  connection and note it. The first line must be `hello` with `v: 1`; any
  other version is noted and the connection kept for `hb` only. The
  published `guest-v2` helper speaks v1 for as long as that image exists
  and retries silently when unanswered, so every future host must keep
  accepting v1 hellos (see `guest/PINNED.md`).
- **Writer.** Appends to `processes.jsonl`, `file_events.jsonl`,
  `syscalls.jsonl` and `kallsyms.txt` in the evidence folder (opened once
  through `Evidence::create_file`, flushed per line). Each JSON line is
  rewritten by the host as `{"t": <host receive time, RFC 3339 UTC>,
  "guest_t": <guest's own time>, "n": <seq>, ...fields}`. Caps: 50,000
  process lines, 200,000 file events, 200,000 syscall lines, 8 MiB of
  kallsyms; past a cap the stream is dropped with a count in `guest.json`
  and a `meta.json` note. Strings go in raw (the report sanitises for the
  page; `report.json` already carries raw guest strings by design).
- **Requests to the bridge.** `shutdown` and `sync` are not writer work:
  the listener posts them on an `mpsc` channel the console bridge drains
  once per loop (the bridge already polls at 100 ms). A new hook,
  `ConsoleHooks::on_guest_shutdown`, runs on the bridge thread: with the
  memory check on and Firecracker alive it runs a checkpoint with trigger
  `"guest_shutdown"` unless a `shutdown` checkpoint already ran and nothing
  (no Enter, no tick) happened since; then the bridge answers the listener,
  which writes the `ack` to the guest. With the check off, the ack is
  immediate. The rail prints the memory line as for a typed shutdown.
  The helper's 20 s wait bounds a stuck checkpoint on the guest side; the
  host side never waits on the guest. The guest chose when to ask, so a
  `guest_shutdown` checkpoint stands as the final memory check only if
  Firecracker exits within 30 s of it (init's 25 s flush bound plus
  unmount and reboot). A guest that runs on longer and then goes down by
  itself gets `final_check: missed: the guest shut down before the final
  check`, the yellow `the guest shut down before the final check` line,
  and a note with how long it ran on. A guest still running at detach gets
  the detach checkpoint regardless. A typed `shutdown` checkpoint is not
  timed (the analyst chose it).
- **At detach.** Before `Stopping MicroVM` and before the final
  checkpoint: if the helper is connected, send `sync`, wait up to 5 s for
  `synced` (a spinner line `Syncing guest disk`), then proceed. A timeout
  is a note, not an error. Then the final checkpoint, then stop.
- **Kallsyms comparison.** When the `ksym` stream completes, the host
  parses it with the existing `KernelMap` parser's symbol reader and
  compares it with the embedded map: for every symbol in the embedded map,
  same address or not. Result in `guest.json.kallsyms`: `"status":
  "match" | "mismatch" | "hidden" | "missing" | "unparsed"`, `symbols`
  (count received), `mismatched` (count), `examples` (first 20 names with
  both addresses). `hidden` means every address was zero (kptr_restrict or
  a non-root reader). Anything but `match` adds a `meta.json` note
  (`guest kallsyms: mismatch at N symbols`). `memory.json` is unchanged
  (its `symbols` field still names the embedded map).
- **`guest.json`** (written at the end, host-observed about the helper):

  ```json
  {
    "helper": {"version": "0.1.0", "protocol": 1, "boot": "…"},
    "connected": "2026-11-23T10:00:14Z", "disconnected": "…" | null,
    "reconnects": 2, "reconnects_after_checkpoint": 2,
    "last_heartbeat": "…", "silent_s": 0.4,
    "lines": {"processes": 212, "file_events": 1480, "syscalls": 9021},
    "dropped": {"proc": 0, "file": 0, "ksym": 0, "syscalls": 0},
    "syscall_loss": {"ring": 0, "incomplete": 0, "audit_lost": 0},
    "capped": [], "bad_lines": 0,
    "gaps": [{"stream": "syscalls", "from": 9001, "to": 9020}],
    "tamper": ["audit_taken at 2026-11-23T10:04:02Z"], "audit_tamper_events": 1,
    "overflow": 0,
    "kallsyms": {"status": "match", "symbols": 108321, "mismatched": 0, "examples": []},
    "shutdown": {"requested": "…", "checkpoint": "done" | "skipped: …" | "not needed"} | null,
    "sync_at_detach": "done" | "timed out" | "not connected",
    "absent": null | "the helper never connected"
  }
  ```

  `dropped.proc`, `.file` and `.ksym` sum the helper's ring drops (`gap`
  ctl lines). `dropped.syscalls` is the single total of syscall events
  lost in the guest; `syscall_loss` only breaks it down: `ring` (ring
  drops of the sys stream), `incomplete` (`incomplete` ctl: events whose
  `EOE` never came) and `audit_lost` (the `count` of the sys stream's
  `overflow` ctl lines: the kernel's `lost` counter). The last two are
  guest-wide, so they can include non-sample events. `overflow` counts
  the other streams' overflow lines (fanotify queue, connector), one per
  line; audit's lost records are never in it.
  The audit thread's tamper signs (`audit_taken`, `audit_reset`,
  `audit_tampered:enabled=<v>`, `audit_tampered:failure=<v>`,
  `audit_tampered:remove_rule` with `count`) become `tamper` entries
  (`<event> at <host time>`, `remove_rule count=<n>`), rebuilt from known
  words and numbers only, listed after the connection entries and bounded
  apart from them (16 each), so connection spam cannot crowd them out.
  `audit_tamper_events` counts every one received; each kept entry adds a
  `meta.json` note, and those past the bound one more.

  `reconnects_after_checkpoint` counts the reconnects that followed a
  memory snapshot (which resets vsock) with no other reconnect in between;
  a checkpoint skipped before the pause does not count. The rest of
  `reconnects` did not follow a snapshot.

- **`meta.json`.** The five files are listed with `"source":
  "guest-reported"`; `syscalls.jsonl` carries `"accuracy": "sample process
  tree only; see guest.json for caps and gaps"`. Notes: the helper never
  connected (after login + 30 s), the helper died (connection closed and no
  reconnect within 15 s, with the time), caps, kallsyms mismatch, sync
  timeout, audit taken.
- **A guest that went quiet.** Heartbeats let the host tell a frozen guest
  from a live one. At detach, if the last heartbeat is older than 15 s
  and the console transcript's last 4 KiB contain `Kernel panic`, a note
  is added: `the guest stopped responding at <t>; the console shows a
  kernel panic` (`end.reason` stays `detached`). This is the parked ruling
  from project 2, settled as a note; the report may weigh it.

### Line formats (README "Session evidence")

All lines: lowercase snake_case, `t` host receive time (RFC 3339 UTC),
`guest_t` the guest clock, `n` the helper's sequence number for the file.

`processes.jsonl`:

```json
{"t":"…","guest_t":"…","n":1,"event":"start","pid":412,"ppid":388,"uid":1000,"gid":1000,"exe":"/sample/hello-elf","cmd":["/sample/hello-elf"],"cwd":"/home/alice","sample":true}
{"t":"…","guest_t":"…","n":2,"event":"exit","pid":412,"ppid":388,"code":0,"signal":null,"sample":true}
{"t":"…","guest_t":"…","n":3,"event":"setuid","pid":413,"uid":0,"from_uid":1000,"sample":true}
```

`file_events.jsonl`:

```json
{"t":"…","guest_t":"…","n":1,"event":"create","path":"/tmp/x","kind":"file","pid":412,"sample":true}
{"t":"…","guest_t":"…","n":2,"event":"rename","path":"/tmp/y","old_path":"/tmp/x","kind":"file","pid":412,"sample":true}
```

`event` is one of `create`, `modify`, `close_write`, `delete`, `rename`,
`attrib`; `kind` is `file` or `dir`; `pid` is `null` when the kernel gave
none.

`syscalls.jsonl`:

```json
{"t":"…","guest_t":"…","n":1,"pid":412,"ppid":388,"uid":1000,"comm":"hello-elf","exe":"/sample/hello-elf","syscall":"openat","nr":56,"args":["0xffffff9c","0xaaaae2f0","0x241","0x1b6"],"ret":3,"success":true,"cwd":"/home/alice","paths":["/tmp/x"],"sockaddr":null,"argv":null}
{"t":"…","guest_t":"…","n":2,"pid":412,"ppid":388,"uid":1000,"comm":"hello-elf","exe":"/sample/hello-elf","syscall":"connect","nr":203,"args":["0x3","0xaaaae300","0x10","0x0"],"ret":-111,"success":false,"cwd":"/home/alice","paths":[],"sockaddr":{"family":"inet","addr":"93.184.216.34","port":443},"argv":null}
```

`argv` is filled for `execve`/`execveat`. The helper bounds every
variable-length field to the host's field limits (`comm`, `exe`, `cwd`,
each `paths` entry, `sockaddr.path` and each argument at 4096 bytes;
`paths` at 256 items; `argv` at 256 arguments and 24 KiB of JSON), then
the encoded line to 60 KiB (dropping `argv` entries from the end, keeping
16 `paths`, then halving the longest string), so it always fits the
host's 64 KiB line even when every byte is escaped. A line with any cut
ends with an optional `"truncated":true`, absent otherwise.
`sockaddr.family` is `inet`,
`inet6`, `unix` (with `path`) or the numeric family.

`kallsyms.txt`: the guest's `/proc/kallsyms` verbatim (`address type name`
per line).

### On the rail

- No new step on a normal run. `Syncing guest disk` as a short spinner at
  detach when the helper is connected.
- Yellow notes when the helper never connected, died, or was tampered
  with; the kallsyms mismatch note; a cap note. Text is sanitised. Every
  note of `guest.json`'s summary goes both to the rail (at detach) and to
  `meta.json`, including bad lines, proc/file gaps and kernel overflow
  reports. The `development guest image` note also goes to `meta.json`.

### Degradation

| Situation | What happens |
|---|---|
| No evidence folder | No vsock device; the helper retries quietly in the guest; nothing written. |
| Helper never connects | After login + 30 s: note; `guest.json.absent` set; no other files. Within 30 s of login: `absent` only. With no login line seen at all: the note says so (`… (no console login was seen)`). |
| Helper dies | Connection closes; note with the time; files keep what arrived; `guest.json.disconnected`. |
| Checkpoint drops the connection | Helper reconnects; buffered lines follow; gaps are recorded. |
| Flood | Per-stream caps; helper-side buffer caps; audit backlog silent; fanotify overflow counted. |
| Hostile lines | Bounded, typed, counted, dropped; the runner never panics on input. |
| Old image without the helper | Fails the sha256 pin before boot, as any wrong image does. |

### Slices

1. **Channel, processes, files.** Helper crate with the sender, control
   socket, heartbeat, processes and file events; host listener, writer,
   `guest.json`, `meta.json`, README; Dockerfile, init, verify script,
   PINNED; e2e assertions (a `start` of `/sample/hello-elf` with
   `sample: true`, a file event for a file the test creates). Needs the
   first `guest-v2` build to run the e2e.
2. **Kallsyms and shutdown.** `ksym` stream and the comparison; the
   `shutdown` request and `guest_shutdown` checkpoint; `sync` at detach;
   e2e for the poweroff run (`guest.json.shutdown.checkpoint == "done"`).
   No image change beyond slice 1's helper.
3. **Syscalls.** The audit thread, rule set, event assembly, the sample
   tree filter, `syscalls.jsonl`; e2e asserts an `execve` of
   `/sample/hello-elf`. Needs a rebuilt image (new helper).

So two image builds during development at least (after slice 1 and after
slice 3). The `guest-v2` release is published once, at the end, and the
pin flip in `assets.rs` (`GUEST_RELEASE_TAG = "guest-v2"`, the new rootfs
sha256) is the last commit before it, so `main` keeps a downloadable
`guest-v1` pin throughout. In between, a development image is used
through `FUUIN_ASSET_DIR` plus a new `FUUIN_DEV_ROOTFS_SHA256` variable
that overrides the pinned rootfs hash; it is honoured only together with
`FUUIN_ASSET_DIR` (a local directory the operator already chose to trust),
never for a download, and the rail notes `development guest image` when
it is in use. The e2e tests pass both through, as they pass
`FUUIN_ASSET_DIR` today.

## Settled after the builder review (Claude's calls)

- **At-least-once delivery.** A checkpoint's transport reset must not cost
  lines, and the protocol is baked into a published image, so the helper
  keeps a replay ring of sent lines and resends from the host's last-seen
  sequence number on reconnect (see "The helper"). The kallsyms stream
  therefore survives the login checkpoint; an incomplete `ksym` stream at
  the end is reported as `"status": "incomplete"`, never re-read later (a
  later read is weaker evidence than the one at boot).
- **`main` stays installable.** The `guest-v2` pin is the last commit
  before the release; development images are used through
  `FUUIN_ASSET_DIR` with `FUUIN_DEV_ROOTFS_SHA256`, honoured only together
  (see "Slices").
- **Development images are built in-session.** Balen allowed the builder
  to run `guest/build-rootfs.sh` (Docker on the Mac, `mkfs` in the Lima
  VM) and place the result in the VM's `FUUIN_ASSET_DIR` for the e2e.
  Publishing the `guest-v2` release, and every git command, stay Balen's.

## Left to the builder

- Exact netlink struct layouts for the connector, audit (`audit_rule_data`
  for aarch64) and fanotify event decoding; how event records are grouped
  by audit serial and how long an incomplete event is held (suggest 1 s).
- The helper's queue sizes and the backoff details, within the stated caps.
- How the listener thread, the bridge and the final-checkpoint code share
  the channel; whether `sync` at detach lives in the bridge or in
  `boot_and_attach`.
- How the Docker stage pins the Rust image and passes `RUSTFLAGS`
  (`-C panic=abort`, `--remap-path-prefix`, `-C strip=symbols`).
- The release layout for `guest-v2` (re-host kernel and persona under the
  new tag, or per-artifact tags in the manifest), documented in PINNED.md.
- Test fixtures: recorded audit text, connector and fanotify bytes for the
  helper's unit tests; recorded JSON lines for the host's parser and writer
  tests; a fake guest over a Unix socket for the listener.
