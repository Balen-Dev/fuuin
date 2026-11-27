# Guest evidence in the scored report: design

Date: 2026-11-27. Status: draft for Balen's approval.
Project 5 (follows the report, project 4, and the guest helper, project 3;
both on `main` as v0.2.1).

## Intent

The guest helper now leaves five more files in every session folder:
`processes.jsonl`, `file_events.jsonl`, `syscalls.jsonl`, `kallsyms.txt`
and `guest.json`. Today the report reads none of them. Balen wants the
analyst who opens `report.html` to see what the sample did inside the
guest (which processes it started, which files it touched and when, which
syscalls it made), to have those facts count toward the verdict as signs
with a weight and a one-line reason, and to be told plainly what the
helper could not cover: a file that is missing, lines that were cut or
dropped, a helper that died or was tampered with. The verdict stays a sum
of listed signs; every string from the guest is hostile input to the page;
a huge trace cannot bloat the page.

## Goals

1. The folder reader learns the five guest files. Each gets a coverage
   entry; the note says why a file is missing (helper never connected,
   helper sent no lines, session predates the helper), when lines were
   cut (`"truncated":true`), capped, dropped in the guest or unreadable,
   and when the helper died mid-session.
2. New sign rules over the guest files, each `guest-reported`, each with a
   size, a plain detail and an ATT&CK technique where one fits. The verdict
   stays explainable: every sign, fired or not, is listed with its points.
3. Three new page sections (process tree, file timeline, syscall trace), a
   guest-helper block under Session, and the kallsyms result under Memory,
   with the same escaping discipline as the rest of the page.
4. Bounded page size: the three traces are embedded up to the same row cap
   the report uses for disk changes and commands, with a cut note naming
   the file. `kallsyms.txt` is never embedded; only its comparison is.
5. Unit tests over fixture sessions with guest evidence; the macOS e2e
   assertions updated where a guest-v2 run now produces these files; the
   README's Report section updated; design doc and plan under
   `docs/superpowers/`.

## Non-goals

- Changing what the runner or the helper writes. The files are read as they
  are (v0.2.1 shapes, documented in the README's "Guest-reported evidence").
- Scoring the analyst's own activity. Process and file signs read only
  lines the helper marked `sample: true`; the syscall trace is already the
  sample tree only.
- A graph drawing of the process tree. A nested list with indentation is
  enough and stays readable at phone width.
- Re-reading the memory check. `kallsyms.txt` gets its own sign in the
  Memory section; the existing kernel signs are unchanged.
- A new Inconclusive rule for a session with no guest evidence. An old
  session simply has its guest signs `not_checked`.

## Anti-goals

- A guest string (a command word, a path, an `argv` entry, a `comm`, a
  socket path, a kallsyms symbol) runs as script, breaks the page's
  structure or reaches the terminal unsanitised.
- A sign fires on the analyst's shell, `touch`, `ls` or the guest's own
  boot.
- The helper's silence reads as a clean sample. A dead helper, a tampered
  audit subsystem or dropped lines are shown on the page and in the signs.
- A session from before the helper (or one run with an old image) fails to
  generate a report or reads worse than before.

## Constraints

- Rust 2024, existing crates only. `cargo clippy --all-targets -- -D
  warnings` and `cargo fmt --check` stay clean. CI runs on every push.
- The macOS e2e tests gain assertions only; they take about six minutes and
  never run concurrently.
- `report.json` keeps its shape: adding signs and coverage entries never
  changes it. Field names snake_case, times RFC 3339 UTC.
- The page stays one self-contained file, dark only, `createElement` and
  `textContent` only, no attribute from data except `class` from a fixed
  set, CSP meta unchanged.
- The embedded kernel map (`symbols::embedded()`, 1.6 MiB, 42,707 lines) and
  `summary::compare_kallsyms` exist in the runner's evidence module and
  compile on both platforms; the report reuses them rather than copying.
- Balen runs every git command himself (GPG-signed). No Co-Authored-By or
  AI attribution lines.

## Approaches

**How guest-reported signs score** (Balen chose 1, 2026-11-27):

1. **Same scale (chosen).** A guest-reported sign is strong 40, medium 20
   or weak 10 like a host-observed one; the card shows `guest-reported`.
   A session can reach Critical on guest evidence alone. A sample lying to
   the helper only makes itself look worse; suppression is caught by the
   channel signs (helper died, audit tampered), which score on their own.
2. Cap guest-reported signs at medium. Only host-observed evidence could
   reach Critical. Safer against a forged line, but a kernel module load or
   a kallsyms mismatch would read milder than it is. Not chosen.
3. A separate guest sub-score beside the main one. Two numbers to explain.
   Not chosen.

**Where the kallsyms verdict comes from** (Claude's call, open to change):

1. **The report compares `kallsyms.txt` itself against the embedded map
   (chosen)** with the runner's `compare_kallsyms`, and takes only
   completeness (`done`, gaps, cap, a second helper boot) from
   `guest.json.kallsyms.status`. Rust decides from the raw file; a stale or
   missing `guest.json` cannot hide a mismatch.
2. Read `guest.json.kallsyms` and trust it. One line of code, but the
   report would repeat the runner's judgment instead of making its own.
   Not chosen.

**Where the guest-helper summary is shown** (Claude's call):

1. **A "Guest helper" block under the Session section (chosen)**, with
   the channel facts the analyst needs to weigh the guest signs. The brief
   asked for three sections; the summary is context for the session, not
   evidence of its own.
2. A tenth top-level section. One more fold for a dozen numbers. Not
   chosen.

## Design

### Reading the folder

`Folder` gains:

| Field | From | Shape |
|---|---|---|
| `guest` | `guest.json` | `Option<Value>` |
| `processes` | `processes.jsonl` | `Option<Lines>` |
| `file_events` | `file_events.jsonl` | `Option<Lines>` |
| `syscalls` | `syscalls.jsonl` | `Option<Lines>` |
| `kallsyms` | `kallsyms.txt` | `Option<KallsymsCheck>` |

`Lines` is the parsed lines in order plus two counts: lines that did not
parse (`bad`) and lines carrying `"truncated": true` (`truncated`). JSONL
files are read like `commands.jsonl` today: capped at 256 MiB (over that,
`unreadable: too large (N bytes)`), blank lines skipped, a bad line counted
and skipped.

`KallsymsCheck` holds the runner's `summary::Kallsyms` (status, symbols,
mismatched, examples) computed by `compare_kallsyms(text, &embedded_map)`,
plus `moved: u64`, counted by the report's own pass over the text: the
embedded code symbols whose name the guest lists only at another address
(a hole in the dump makes symbols *missing*; only a changed table makes
one *move*). The status becomes `incomplete` when `guest.json.kallsyms.status`
says so (the raw text cannot show a hole, a missing end marker or a second
helper boot; the runner saw them), and `unknown_completeness` is recorded
beside it when there is no `guest.json` or its `kallsyms` is null.
`kallsyms.txt` is read up to 16 MiB (twice the writer's cap); larger is
`unreadable`. A text that parses to no kallsyms line is `unparsed`; one
whose addresses are all zero is `hidden`. When the embedded map itself
fails to parse (it cannot; the build pins it by hash), the file is
`unreadable: no embedded map`.

**Coverage notes.** Five new entries in a fixed order after `console.log`:
`guest.json`, `processes.jsonl`, `file_events.jsonl`, `syscalls.jsonl`,
`kallsyms.txt`. A missing file's note depends on `guest.json`:

| `guest.json` says | note for a missing guest file |
|---|---|
| file missing too | `not written: no guest helper evidence in this session` |
| `absent` is set | that reason, as the runner wrote it (`the helper never connected`, or the setup failure) |
| connected, `lines.<file>` is 0 | `the helper sent no <processes> lines` |
| connected, lines were sent | `not written` (the file was lost; unexpected) |

A present file's note joins, with `; `, whatever applies: `N unreadable
line(s)`, `N truncated line(s)`, `capped at N lines; later lines were
dropped` (from `guest.json.capped`), `N line(s) dropped in the guest`
(`dropped.<stream>`, and for syscalls `dropped.syscalls` with its
`syscall_loss` breakdown), `N line(s) never arrived` (`gaps`), and for
every guest file `the helper died at <t>` when it did. `None` when nothing
applies.

**The helper died** when `meta.json.end.reason` is `detached` (or
`signal`), `guest.json.disconnected` is set, and `sync_at_detach` is
`not connected`: at detach the runner asks the helper to sync *before* the
final memory checkpoint, so a live helper always answers `done` even
though the checkpoint then resets the channel and leaves `disconnected`
set. (`disconnected` alone would call every memory-check session a
death.) A guest that shut down (`guest_exited`) or a Firecracker error
closes the channel itself: not a death. `sync_at_detach: timed out` with
`disconnected` set is `Silent(at)`: the helper was there but stopped
answering. `helper_state(f)` returns one of `Absent(reason)`, `Died(at)`,
`Silent(at)`, `Connected`, `Unknown` (no `guest.json`) and is used by the
coverage notes, the signs and the page.

### Signs

All new signs have `source: "guest-reported"`. Process and file rules read
only lines with `sample: true`; syscall rules read every line (the trace
is the sample tree only). A rule whose file is missing or unreadable is
`not_checked` with the coverage note; a too-large file keeps the existing
`too large` note so the Inconclusive rule still applies.

Sections: `processes`, `file_events`, `syscalls`, `memory` (kallsyms),
`guest` (the channel). In the fixed order below, after `vt_detections`:

| id | title | fires when | size | ATT&CK |
|---|---|---|---|---|
| `spawned_shell` | Spawned a shell or interpreter | a sample-tree `start` whose `cmd[0]` or `exe` base name is a shell (`sh`, `ash`, `dash`, `bash`, `zsh`, `ksh`, `busybox` with a shell as `cmd[0]`) or an interpreter (`python*`, `perl`, `ruby`, `php`, `node`, `lua*`, `tclsh`, `awk`, `gawk`); detail: `N process(es): sh, python3` | medium | T1059.004 Unix Shell, plus T1059.006 Python when one ran |
| `process_tree` | Started many processes | the sample tree (every `sample: true` start, linked by `pid`/`ppid`) has 10 or more processes or a depth of 4 or more; detail: `N processes, depth D, M still running at the end`; otherwise `clear` with the same detail | weak | none |
| `gained_root` | Gained root | a sample-tree `setuid` event with `uid` 0 and `from_uid` present and not 0; `noted` when `uid` 0 and `from_uid` absent (`uid became 0; the previous uid is unknown`) | strong | T1548 Abuse Elevation Control Mechanism |
| `guest_persistence` | Wrote to a persistence location (guest-reported) | a sample-tree `create`, `modify`, `close_write`, `rename` (new path) or `attrib` whose path matches the disk rules' persistence table (`disk::persistence_technique`); detail lists paths | strong | the same per-path techniques as `persistence` |
| `deleted_itself` | Deleted its own file | a sample-tree `delete` (or `rename` away, `old_path`) of a path under `/sample/` or equal to the `exe` of any sample-tree start; detail: the path(s) | medium | T1070.004 File Deletion |
| `process_injection` | Traced or wrote another process | any `ptrace` or `process_vm_writev`; detail counts calls and says `all failed` when none succeeded | medium | T1055.008 Ptrace System Calls |
| `kernel_module` | Tried to load a kernel module | any `init_module` or `finit_module`; detail: `N call(s), all failed (the pinned kernel has no module support)` or `N succeeded` | strong | T1547.006 Kernel Modules and Extensions |
| `mounts` | Mounted or unmounted filesystems | any `mount` or `umount2`; detail: the first paths | medium | none |
| `raw_sockets` | Opened raw or packet sockets | a `socket` whose `args[0]` is `AF_PACKET` (17) or whose `args[1]` type bits (`& 0xf`) are `SOCK_RAW` (3); detail: `N socket(s)` | medium | T1040 Network Sniffing |
| `kernel_interfaces` | Used kernel-facing calls | any `bpf`, `perf_event_open`, `kexec_load` or `reboot`; detail names which, with success | medium | T1529 when `reboot` succeeded, else none |
| `fileless_code` | Ran code from memory | any `memfd_create` (medium) or, failing that, any `mprotect` (the helper traces it only with `PROT_EXEC`; weak); detail says which | medium or weak | T1620 Reflective Code Loading |
| `guest_outbound` | Tried to connect out (guest-reported) | a `connect` or `sendto` whose `sockaddr.family` is `inet`/`inet6` and whose `addr` is outside the sandbox (`signs::is_local_destination`); detail: `N destination(s): a, b` and `all failed` when every one failed. Weak because `outbound_attempts` (host-observed, from the packet capture) already scores the same behaviour; this one adds attempts the network stack never turned into a packet. | weak | T1071 Application Layer Protocol |
| `kallsyms_mismatch` | Guest kernel symbols differ from the pinned kernel | `KallsymsCheck.status` is `mismatch` (the dump is whole: every missing or moved symbol counts), or the dump's completeness is `incomplete` or unknown and `moved > 0` (a hole can only make symbols missing; a moved one is a changed table); detail: `N of 42,707 code symbols missing or moved (M moved), e.g. do_sys_openat2 0xffff… → 0xffff…`; `clear` on `match`; `noted` on `incomplete` or unknown completeness with `moved == 0` (`the dump is not whole; N symbols missing, none moved`), `hidden` (`every address is zero: kptr_restrict was raised before the helper read the table`) and `unparsed`; `not_checked` when missing. No floor: the host-observed memory check keeps the Critical floor; this sign is guest-reported. | strong | T1014 Rootkit |
| `helper_died` | Guest helper stopped reporting | `helper_state` is `Died(at)`; detail: `disconnected at <t> and did not come back`. `noted` when `Silent(at)` (`did not answer the sync at detach`) and when `Absent(reason)` (`the helper never connected`: it starts before login, so this is a setup or image problem rather than the sample's doing). `clear` when `Connected`, or when the end was a guest shutdown or an error (`the guest closed the channel itself`). `not_checked` with no `guest.json`. | medium | T1562.001 Disable or Modify Tools |
| `audit_tampered` | Guest audit or channel was tampered with | `guest.json.tamper` is non-empty or `audit_tamper_events > 0`; detail: the first entries. `noted` when only `rejected > 0` (`N connection(s) did not authenticate: a restarted helper or a forged client`; a restarted helper cannot re-authenticate, so this alone is not proof of tampering, and a killed helper already fires `helper_died`). | strong | T1562.006 Indicator Blocking |
| `trace_gaps` | Guest trace has holes | `noted` when any of `dropped.*`, `gaps`, `capped`, `bad_lines`, `overflow`, `syscall_loss.*` is non-zero or `sync_at_detach` is `timed out`; detail sums them: `312 syscall events lost in the guest, proc capped at 50,000, 2 bad lines`; `clear` otherwise (`every line arrived`) | noted | none |

Sixteen new signs; twenty-eight in all. `spawned_shell` counts the sample
itself when it is a script (`sh /sample/x.sh` is a sample-tree start of a
shell): that is correct, the sample ran as a shell.

`sample_ran` (the Inconclusive heuristic) is also true when
`processes.jsonl` has any `sample: true` start: the helper saw the sample
run, whatever the transcript says. The page's "ran" line says which
evidence showed it.

The verdict summary (`High: 3 signs fired, 2 checks did not run`) never
carries a guest string. Sign details do, and go into `report.json` raw and
into the page sanitised, as today. The "did not run" count stays honest:
a session from before the helper now says `20 checks did not run` (16 of
them guest checks with the note `no guest helper evidence in this
session`). Its band is unchanged, so it does not read worse; it reads as
what it is, a session the new image would have covered better. The
existing test and README examples that quote the count are updated.

### The page

The data object gains `guest` (the `guest.json` value or `null`),
`processes`, `file_events`, `syscalls` (each at most `MAX_TRACE_ROWS` =
20,000 lines or `null`), `kallsyms` (the `KallsymsCheck` or `null`),
`helper` (`helper_state` as `{"state": "died", "at": "…"}` and so on, so
the page displays what Rust decided), and `cut.processes`,
`cut.file_events`, `cut.syscalls`. Every row is sanitised by
`sanitize_value` like the rest; the escaping of the whole block is
unchanged.

New sections, after Disk and before Commands:

7. **Processes.** Header count: `N in the sample tree`. A callout with the
   coverage note when there is one. A nested list of the sample tree:
   roots are sample-tree starts whose parent is not a sample-tree pid;
   each node shows `exe` (mono), the command line, uid (red when 0 and the
   root was not), the start clock, and its end (`exit 0`, `killed by
   signal 9`, or `still running at the end`), with children indented. A
   `setuid` event is a line under its process. Then "All processes": a
   table of every `start` line (time, pid, ppid, uid, exe, cmd, cwd, exit,
   sample tag) with a segment filter `Sample tree | All` (default sample
   tree) and a text filter over exe, cmd and cwd; the same `shown` counter
   as Disk. Empty states: no file (the coverage note as headline), no
   sample-tree process (`The helper saw no process run the sample`).
8. **File timeline.** Header count: `N events`. Table in order: time,
   event tag (`create` green, `modify`/`close_write`/`attrib` amber,
   `delete` red, `rename` blue with `old → new`), path (mono), kind, pid,
   sample tag. Filters: `Sample | All` (default sample), event-kind
   segment, text filter over paths. A `truncated` row shows a `cut` tag.
9. **Syscalls.** Header count: `N calls`. A row of chips with the counts
   per syscall name (sorted by count, the top 12, the rest as `… and N
   more`); clicking a chip sets the text filter to that name. Table: time,
   pid, comm, syscall, result (`ok` or the errno as a number, red when
   failed), paths or sockaddr or argv (one cell: `argv` for exec calls,
   `sockaddr` as `inet 93.184.216.34:443` or `unix /path`, else the first
   paths), cwd. Filters: text filter over syscall, comm, exe, paths, argv
   and sockaddr; a `Failed only` toggle. A `truncated` row shows a `cut`
   tag. The accuracy note (`sample process tree only…`) is a callout.

**Which rows are embedded.** `syscalls.jsonl` is the sample tree only, so
its first 20,000 lines are kept, like the other tables. `processes.jsonl`
and `file_events.jsonl` hold the guest's boot and the analyst's own
activity first, and a long analyst session could push the sample's lines
past the cap and leave the tree and the default views empty while the
signs fired. So for those two the report keeps every `sample: true` line
first (up to the cap), fills the rest of the cap with the other lines in
order, and embeds the kept rows sorted by `n` so the tables stay
chronological. The cut note says so: `Showing 20,000 of N lines (every
sample-tree line is kept); the full list is in <file>.`, or, when the
sample-tree lines alone exceed the cap, `Showing the first 20,000
sample-tree lines of N; …`. `cut.processes` and `cut.file_events` count
the lines left out; a new `cut_sample.processes` / `cut_sample.file_events`
says how many of those were sample-tree lines (normally 0).

**Session gains a "Guest helper" block** (key/value grid, after Settings):
state (`Connected`, `Died at <t>` in red, `Never connected: <reason>`,
`No guest.json`), helper version and protocol, connected and disconnected
times, last heartbeat and `silent_s`, reconnects (and how many after a
checkpoint), lines per file, dropped per stream, capped, bad lines, gaps,
rejected connections, tamper entries (each a red callout), shutdown
request and its checkpoint, sync at detach.

**Memory gains a "Guest kernel symbols" block** (before Checkpoints):
status word (coloured: mismatch red, match green, others grey), symbols
received, mismatched count, and the examples table (symbol, embedded
address, guest address or `missing`). When `memory.json` is absent the
Memory section still shows this block, so a session with the check off
keeps a kernel integrity line.

**The glance panel** gets a fourth tile, `Guest`: `N` processes in the
sample tree (big), `M file events, K syscalls` (text), or the helper
state when absent or dead (`—`, dimmed, `helper died at hh:mm:ss`). Four
tiles in a row at desktop width, one per row on a phone.

**Verdict cards** for the new signs look like the others; the tier column
already says `guest-reported`.

### Escaping and hostile strings

Unchanged mechanism; the new fixture pins it for the new fields: a `cmd`
word, a `path`, an `old_path`, an `argv` entry, a `comm`, a
`sockaddr.path` and a `cwd` each containing `</script>`, `<!--`, `<img
onerror=…>`, U+2028, a bidi override and a NUL. The page test asserts the
closing `</script>` count, no `<img`, and that the embedded block parses
back to the sanitised strings. Sign details that quote guest strings
(`spawned_shell`, `deleted_itself`, `mounts`, `guest_outbound`) are
asserted to carry the raw string in `report.json` and the sanitised one
in the page.

### Tests

- Fixtures beside the existing ones: `src/report/fixtures/guest/` (a
  session where every guest sign fires: a shell and `python3` in the
  sample tree, a 12-process tree 5 deep, a `setuid` to 0, a cron write,
  the sample deleting `/sample/evil.bin`, `ptrace`, `finit_module`,
  `mount`, an `AF_PACKET` socket, `bpf`, `memfd_create`, a `connect` to
  `93.184.216.34`, a short `kallsyms.txt` that mismatches, a `guest.json`
  with `tamper` entries, `disconnected` set on a detached session, caps
  and drops; hostile strings as above; the host files from `busy`) and
  `src/report/fixtures/guest-clean/` (the helper connected throughout, the
  sample ran as one process and exited 0, a few benign file events and
  syscalls, `guest.json` clean, `sync_at_detach: done`; `kallsyms.txt` is
  written by the test from the embedded map so it matches, since the
  matching file is 1.6 MiB). `busy` and `clean` stay without guest files
  and pin the "session predates the helper" path.
- Folder: each guest file present, missing (with each of the four notes),
  unreadable, too large, with bad and truncated lines; the died rule for
  `detached`, `guest_exited` and `error` ends; the kallsyms statuses
  (`match` from the embedded text, `mismatch`, `hidden`, `unparsed`,
  `incomplete` from `guest.json`, missing).
- Signs: every new rule on the `guest` fixture (fired, with its points and
  detail) and on `guest-clean` (clear); `spawned_shell` on `busybox` with
  `cmd[0]` `sh`; the shell and interpreter name lists; `process_tree` just
  under and at the thresholds; `gained_root` with and without `from_uid`;
  `raw_sockets` on `AF_PACKET`, `SOCK_RAW`, and a plain `SOCK_STREAM`;
  `fileless_code` medium and weak; `guest_outbound` inside and outside
  addresses and `unix` sockets; `kallsyms_mismatch` per status, and on an
  incomplete dump with missing-only (noted) and with one moved symbol
  (fired); `helper_died` per end reason, and `clear` on a detached
  memory-check session whose channel the final checkpoint reset
  (`disconnected` set, `sync_at_detach: done`); `audit_tampered` `noted`
  on `rejected` alone and fired on a tamper entry; `sample: false`
  lines never fire the process and file rules; too-large guest files
  leave the signs `not_checked` with the `too large` note and the verdict
  Inconclusive when nothing else fired; `sample_ran` from
  `processes.jsonl` alone; the `busy` fixture's guest signs are
  `not_checked` with the predates-the-helper note; 20,000 syscall lines
  score in under a second.
- HTML: the `guest` fixture page is safe (above); the three traces are
  capped at 20,000 with `cut` counts; a `processes.jsonl` with 25,000
  analyst lines before 100 sample-tree lines embeds all 100 sample-tree
  lines, sorted by `n`, with `cut_sample.processes` 0; the data object has
  `guest`, `kallsyms`, `helper` and the three trace keys, and `null` for
  each on `clean`.
- `generate` on both new fixtures writes both files; `report.json` lists
  28 signs.
- e2e (`tests/sandbox_e2e.rs`): `the_session` asserts 28 signs; the
  guest-helper run asserts `report.json` has `spawned_shell` `clear` (the
  sample is one static binary), `kallsyms_mismatch` `clear`,
  `helper_died` `clear`, `audit_tampered` `clear`, `trace_gaps` `clear`,
  and that `report.html` contains `/sample/hello-elf`; the memory-check
  detached run asserts `helper_died` is `clear` (the final checkpoint
  resets the channel after the sync, which is not a death); the
  memory-check shutdown run asserts `helper_died` is `clear` too (a guest
  shutdown is not a death). No new runs.

### README

The Report section's sign table grows to twenty-eight rows, grouped by
section, with the guest-reported ones marked. The "Trust" paragraph is
rewritten: guest-reported signs score on the same scale, the tier is on
every card, and the channel signs say when the helper was silenced. The
caps paragraph adds the three traces (20,000 lines each) and says
`kallsyms.txt` is compared, not embedded. The Inconclusive paragraph adds
the `processes.jsonl` rule.

## Settled after the builder review (Claude's calls)

- **A live helper at detach is told apart by the sync, not the
  connection.** The runner syncs before the final checkpoint, and the
  checkpoint resets the channel, so `disconnected` is set on every
  memory-check session. `sync_at_detach: not connected` on a detached
  session is the death; `timed out` is "silent".
- **An incomplete kallsyms dump fires only on a moved symbol.** A hole
  makes symbols missing, never moved; a moved one is a changed table.
  Missing-only on an incomplete or unknown-completeness dump is noted.
- **The "checks did not run" count stays honest** on sessions without
  guest evidence; the band is what must not read worse, and it does not.
- **Sample-tree lines are embedded first** for the process and file
  tables, so the tree is never empty while its signs fired.
- **Unauthenticated connections alone are noted, not strong.** A restarted
  helper cannot re-authenticate; a tamper entry is the strong signal.

## Left to the builder

- The exact CSS of the nested process list and the chip row, within the
  existing visual direction (glass, band colour, mono for paths).
- How `Lines` and `KallsymsCheck` are typed, and whether the syscall rules
  share one pass over the lines (they should; 200,000 lines must not be
  walked once per rule).
- The wording of each detail and note, in the plain style of the rail.
- Whether `helper_state` lives in `folder.rs` or `signs/guest.rs`.
