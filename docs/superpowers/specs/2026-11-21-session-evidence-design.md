# Session evidence: folder, host-side logs, browser, sweep, checks

Date: 2026-11-21. Status: awaiting Balen's approval.
Project 1 of 4 (then: memory and kernel diffing; the guest helper; the report).

## Intent

Today a sandbox run leaves nothing behind. Balen wants every run to leave
evidence a sample cannot erase: what was typed and shown, what went over the
network, what changed on disk, and whether the session ended the way the
analyst meant it to. This project builds the place that evidence lives, the
host-side logs that need no cooperation from the guest, a way to get back to
old sessions, and the housekeeping that keeps crashed runs from leaving junk
behind. Later projects add memory diffing, a guest helper (processes,
syscalls, a live file timeline) and the scored report; they all write into the
folder this project creates.

## Goals

1. Everything Fuuin keeps lives under one folder, `~/.config/fuuin/`:
   - `sessions/<name>/` for each sandbox run, on both platforms.
   - `cache/` for the guest images on Linux. On macOS the images stay inside
     the Lima VM (see Constraints).
2. Each sandbox run produces `~/.config/fuuin/sessions/fuuin_<file>_<YYYY-MM-DD>_<HH-MM-SS>/`
   holding, after this project:
   - `console.log`: the full screen transcript, as filtered for the terminal.
   - `commands.jsonl`: the lines the analyst typed that the guest echoed back.
   - `capture.pcap0` (up to `capture.pcap3`): every packet on the session's
     tap, with or without network access.
   - `dns.json`: DNS queries from the capture.
   - `connections.json`: every destination the guest tried to reach.
   - `filesystem.json`: files added, changed and removed on the guest disk.
   - `meta.json`: what ran, when, with which settings, and how it ended.
   Every file except `console.log` and `capture.pcap` is JSON, so a later
   single-file HTML dashboard can read it with vanilla JavaScript (see
   "Machine-readable formats").
3. The evidence survives a crash on either side, and leftovers inside the
   Lima VM are recovered on the next start.
4. "Past sessions" in the guided menu lists the session folders; choosing one
   leaves Fuuin and opens the analyst's shell inside that folder. "What
   next?" after a sandbox run offers the same for the run that just ended.
5. Unexpected session ends are detected and reported loudly.
6. On startup the runner removes leftovers from crashed sessions, but only
   what it can prove is dead.
7. Doctor and the sandbox front check more of the environment: UFW's forward
   policy, which packages are missing with the exact install command for the
   distro, and a confirmation before IPv4 forwarding is turned on.

## Non-goals

- Processes, syscalls, a live file timeline, memory diffs, the risk score and
  the HTML report. Those are projects 2 to 4.
- `config.toml` and a saved VirusTotal key. The folder layout leaves room for
  them.
- Making the Lima VM share any Mac folder.
- A shell function that `cd`s the analyst's own shell. The opened-shell
  approach was chosen; the function can be added later.

## Anti-goals

- The sample, or any copy of it, ends up in the session folder or anywhere on
  the Mac besides where the analyst already had it.
- Something typed at a hidden prompt inside the guest (a password for `su`)
  lands in `commands.jsonl` or `console.log`.
- A hostile guest disk image is mounted by a host kernel.
- The startup sweep tears down a session that is still running in another
  terminal.
- Guest or VirusTotal strings reach the terminal unsanitized through the new
  code paths (the browser, the alert, the summary lines).
- Scripted and plain output of existing flags changes.

## Constraints

- `lima/fuuin.yaml` has `mounts: []` with the comment "the VM must never see
  the user's files". That rule stays. So on macOS the guest image cache and
  the live evidence folder live inside the VM, and evidence is copied out.
- The runner runs as root (via `sudo` on Linux, inside the VM on macOS).
  Files it creates are root-owned; the export path must not depend on the
  unprivileged Lima user being able to read them.
- The session's working data (rootfs copy, sample, jail) stays on the RAM
  tmpfs under `/run/fuuin/<id>` and is destroyed as today. The evidence
  folder is the only thing written to a disk.
- Firecracker's tap is named `fc-<6 hex>`; iptables rules are inserted with
  `-I` and tracked per session (see `net.rs`). The sweep must recognise both.
- Rust 2024; existing crates (clap, cliclack, serde_json, tar, libc). The
  `tar` crate is already a dependency and can unpack archives.
- Plain-output and `--json` behaviour of existing flags is unchanged.

## Approaches

- **A. Write in the VM, copy out at the end (chosen).** The runner writes the
  logs to `/var/lib/fuuin/sessions/<name>/` on the VM's disk as the session
  runs. When the session ends, the front exports the folder to the Mac and
  deletes it in the VM. On Linux the runner writes straight into the final
  folder. One mechanism, crash-safe on either side.
- **B. Stream live to the Mac.** A second channel beside the console bridge
  carries every log line as it happens; the Mac writes the files. Nothing
  touches the VM's disk and files grow in real time, but it needs a protocol
  for several files, a second connection, and a different Linux path. Not
  chosen: more moving parts for a benefit the analyst rarely sees.
- **C. Mount `~/.config/fuuin` into the VM.** Dropped: it breaks the
  `mounts: []` rule.

Balen chose A.

## Decisions made with Balen

- One root folder, `~/.config/fuuin/`, for sessions and (on Linux) the cache,
  even though `~/.cache` is the usual place for caches: one folder is simpler
  to explain and delete.
- Session folder name: `fuuin_<file>_<YYYY-MM-DD>_<HH-MM-SS>`.
- The browser lists folder names only; choosing one leaves Fuuin and opens
  the analyst's shell inside the folder.
- Evidence is copied out at the end of the session (approach A); VM folders
  are deleted after a verified copy, and leftovers are recovered on the next
  start.
- Packets are captured even with network off: the attempts are the evidence.

## Design

### Machine-readable formats

Balen will build a single-file HTML dashboard with vanilla JavaScript that
shows everything collected. So:

- Records that accumulate during the session are **JSON Lines** (one JSON
  object per line, appended and flushed as it happens, so a crash loses at
  most one line): `commands.jsonl` now, the helper's `processes.jsonl` and
  `syscalls.jsonl` later.
- Results produced at the end are **single JSON documents** with a top-level
  object: `dns.json`, `connections.json`, `filesystem.json`, `meta.json`.
- `console.log` stays plain text (the transcript, with the terminal colour
  codes the filter allows); `capture.pcap` stays binary for Wireshark.
- Field names are lowercase snake_case; times are RFC 3339 UTC strings for
  wall-clock events and seconds-from-session-start floats for packet times.
- A browser opening a local HTML file cannot read files beside it, so the
  report generator (project 4) embeds the JSON into the HTML at generation
  time. The per-file JSON stays for the analyst and for scripts.

### Paths

- `FUUIN_HOME` overrides the root; default `~/.config/fuuin`. `$HOME` comes
  from the real user: on Linux the front resolves it before `sudo`, and
  passes it to the runner as `--evidence-dir <path>`, so the runner never
  guesses a home under root.
- `sessions/` (0700) holds one folder per run.
- `cache/` on Linux replaces today's `/var/cache/fuuin` and `~/.cache/fuuin`
  (`assets::default_cache_dir` changes; `FUUIN_ASSET_DIR` and
  `XDG_CACHE_HOME` keep their meaning as overrides). The front passes it to
  the runner as `--cache-dir`, separate from `--evidence-dir`. The cache is
  user-owned (files chowned to `--owner`), so the runner verifies each
  image's SHA-256 **after** copying it into the root-owned session tmpfs,
  not on the cache file, which closes the swap-between-verify-and-use window
  a user-owned cache would open. On first use, verified files found in the
  old `/var/cache/fuuin` are moved into the new cache so existing installs
  do not re-download. On macOS the VM keeps `/var/cache/fuuin`; the README
  says why in one paragraph.
- Inside the Lima VM: `/var/lib/fuuin/sessions/<name>/` (0700, root) during
  a run.
- Session name: `fuuin_<staged_name(file)>_<local date>_<local time>`, using
  the existing `staged_name` sanitiser for the file part. If the name exists
  (two runs in one second) a `-2`, `-3` suffix is added.

### What the runner writes, and when

The runner creates the evidence folder right after the session id is known
and before any guest work starts, so every later step can log into it. Each
file is opened once and flushed line by line, so a crash loses at most the
last line.

- **`console.log`**: the bytes the console bridge sends to the analyst's
  terminal, after the escape filter, with CRLF normalised to LF. In verbose
  mode the boot log is included; in quiet mode only what the gate released
  (the same as the screen). A header line gives the start time.
- **`commands.jsonl`**: one line per command,
  `{"t":"2026-11-21T14:02:11Z","cmd":"ls -la /sample"}`, and one per event,
  `{"t":"…","event":"interrupt"}` / `{"t":"…","event":"detached"}`.
  Built host-side from the console's *output*: when the guest echoes a line
  ending in a newline that matches what the analyst just typed, it is a
  command. Input the guest did not echo (hidden prompts) is never written.
  The builder picks the matching rule; the test is that a line typed while
  echo is off never appears.
- **`capture.pcap0..3`**: `tcpdump -i <tap> -U -Z <user> -s 0 -C 512 -W 4
  -w capture.pcap` started after the tap is up and before the MicroVM
  starts, stopped (SIGINT, then wait) after Firecracker exits and before the
  tap is deleted. The capture is a ring of four 512 MB files, so a flood
  cannot fill the disk; `meta.json` notes when it rolled over. `<user>` is
  the evidence owner on Linux (tcpdump drops to that user before opening
  its files) and `root` inside the Lima VM. The runner refuses to start the
  session if `tcpdump` is missing (doctor reports it). Upgrade path: the Lima
  provisioning block installs it for new VMs, and `install-macos.sh` runs an
  idempotent `apt-get install -y tcpdump` in existing VMs on every run;
  `install-linux.sh` installs it with the distro's package manager. Doctor's
  install-command table stays advisory. 
- **`dns.json`**: written by the runner after the capture stops, parsed in
  Rust from the pcap: `{"queries":[{"t":1.234,"name":"example.com","type":"A",
  "status":"answered|no_answer|refused|error","rcode":0,"answers":["93.184.216.34"]}]}`.
  Only UDP/TCP port 53 is parsed. Names are sanitised. Parsing errors are
  skipped records, not a failure.
- **`connections.json`**: from the same pcap pass, one entry per
  (protocol, destination address, port) the guest sent to:
  `{"connections":[{"proto":"tcp","dst":"1.2.3.4","port":443,"first":0.5,
  "last":2.1,"packets":7,"bytes":1234,"replied":false}]}`, sorted by
  `first`. `replied` is true when any packet came back from that
  destination; with network off it is always false, which is the
  "tried to call home" signal. ICMP is listed with `"proto":"icmp"` and
  `"port":0`.
- **`filesystem.json`**: a manifest of the personalised session rootfs is
  taken after `prepare_rootfs` and before boot, and again after Firecracker
  exits. Both are produced with `debugfs` (e2fsprogs) from userspace, never
  by mounting. Each manifest line: path, type, size, mode, uid, mtime, and a
  SHA-256 for regular files up to 32 MB (larger files compare on size and
  mtime). The document is `{"summary":{"added":n,"modified":n,"deleted":n},
  "accuracy":"…","changes":[{"change":"added|modified|deleted","path":"/tmp/x",
  "kind":"file","size":…,"mode":"0755","uid":0,"gid":0,"mtime":"…",
  "sha256":"…","changed":["size","mtime"]}]}`, sorted by path. Paths under `/proc`, `/sys`, `/dev`, `/run` and `/tmp` are not
  on the disk and never appear.
  Only `rootfs.ext4` is compared; the sample disk is read-only. Because the
  session ends by stopping Firecracker, not by a guest shutdown, the image
  may hold an unreplayed journal: the runner runs `e2fsck -fy` on the
  throwaway copy before the second manifest (a userspace write to a file
  that is about to be destroyed, never a mount). Writes still in the guest's
  page cache are lost either way; `meta.json` marks the log
  `"accuracy": "best-effort: unsynced guest writes may be missing"`. The
  guest helper (project 3) will add a sync before detach. Parsing a hostile
  image with `debugfs`/`e2fsck` in userspace is accepted; the anti-goal
  forbids only mounting.
- **`meta.json`**: written at start and rewritten at the end:
  `fuuin_version`, `session_id`, `name`, `sample {name, sha256, size}`,
  `started`, `ended`, `settings {net, user, hostname, lived_in, cpus, mem_mib,
  disk_gib}`, `end {reason: detached|guest_exited|signal|error, unexpected:
  bool, detail}`, `files {"console.log": {bytes, source: "host-observed",
  format: "text|jsonl|json|pcap"}, …}`.
  The `source` field is the trust tier; everything in this project is
  host-observed.

On native Linux the evidence folder lives in a directory the analyst owns,
so the root runner performs every evidence-folder operation (creating the
folder, opening files, renaming) under the analyst's filesystem identity
(`setfsuid`/`setfsgid`), creates the folder non-recursively and never
follows symlinks there. The same rule applies to the Linux cache (see
"Settled after the builder review"). Concurrent exports of one session are
serialised by an exclusive lock file beside the folder; the runner holds a
lock inside the evidence folder for the session's life, and recovery skips
folders whose lock is held.

### Export on macOS

After the runner exits (any exit code), the front runs
`limactl shell fuuin -- sudo tar -cf - -C /var/lib/fuuin/sessions <name>`
and unpacks the stream with the `tar` crate into
`~/.config/fuuin/sessions/<name>.partial/` (0700, files 0600), refusing
entries with `..` or absolute paths, links, or any entry outside `<name>/`.
The export is verified when the tar stream ends cleanly (the end-of-archive
marker was read, `tar` exited 0) and every entry unpacked without error;
`meta.json` is not used for this, because after a runner crash it is the
start-of-run version. Then `<name>.partial` is renamed to `<name>`; if
`<name>` already exists from an earlier partial run, the VM copy wins and
replaces it file by file. Only after the rename does the front delete
`/var/lib/fuuin/sessions/<name>` in the VM. If anything fails, the VM folder
stays, the `.partial` folder is removed, and the front says so with the VM
path.

`tar` over `sudo` is used instead of `limactl copy` because the files are
root-owned 0700 inside the VM and `limactl copy` runs as the Lima user.

On Linux the runner writes directly to `<evidence-dir>/sessions/<name>/`,
creates files with the invoking user's uid/gid (`SUDO_UID`/`SUDO_GID`, passed
explicitly as `--owner uid:gid`), and there is no export step.

### Recovery

At the start of every macOS sandbox run, before anything else, the front
lists `/var/lib/fuuin/sessions/` in the VM. Any folder found is exported
exactly as above (it is a session whose export never finished) and the rail
shows `Recovered 1 unsaved session: <name>`. The same happens on
`fuuin --doctor` on macOS.

### Hijack detection

The runner already knows how the console ended: `Detached`, `GuestExited`,
`Signal`. `Detached` and `Signal` (the analyst's own Ctrl-C or a lost
terminal) are expected. `GuestExited` is expected only when the analyst
asked for it: the last command in `commands.jsonl` is a shutdown command
(`poweroff`, `halt`, `reboot`, `shutdown`, `init 0`, `init 6`, with any
arguments). Any other `GuestExited` (the guest died, a kernel panic, the
sample killed the console, Firecracker crashed) is **unexpected**. Then:

- the rail shows a red step: `■  Session ended unexpectedly: the guest shut
  down without a detach` (or `Firecracker exited: <status>`), followed by the
  note `Evidence was saved; treat this sample as hostile.`;
- `meta.json.end.unexpected` is `true`, with the detail;
- the exit code of the run is 3 (distinct from errors, 1, and usage, 2), so
  scripts can tell. `limactl shell` passes the remote exit status through,
  but the front does not rely on it: after the export it reads
  `meta.json.end` and draws the step from that, and uses 3 as its own exit
  code when `unexpected` is true. `finish()` in `front.rs` treats 3 as
  "ended unexpectedly", not as a runner error.
Teardown and export run exactly as for a normal end.

### Session browser

- Main menu gains `Past sessions` (hint: `open a previous run's folder`)
  between Sandbox and Health check. It lists folder names under `sessions/`,
  newest first by folder mtime, in the filterable list, with `esc back`. An
  empty list shows a note and returns to the menu.
- Choosing a folder: the rail closes with `└  opening <name>`, then Fuuin
  starts `$SHELL` (fallback `/bin/sh`) with that folder as the working
  directory and `FUUIN_SESSION=<absolute path>` in its environment. When the
  shell exits, Fuuin exits with 0. It does not return to the menu.
- After a sandbox run, "What next?" gains `Go to the session folder` as the
  first item (before `Sandbox it again`). It does the same.
- Flags: `fuuin --sessions` prints the folder paths newest first, one per
  line, nothing else; plain output, no menu. `fuuin --session-dir` prints the
  sessions root. Both work piped.
- Sessions are never deleted by Fuuin in this project (the analyst uses the
  shell). A `Delete` action is a later addition if wanted.

### Startup sweep (runner, root, every run)

Liveness rule: the runner takes an exclusive `flock` on
`/run/fuuin/<id>.lock` in `Session::create` and holds it until teardown; the
lock file is removed with the session. A session id is live when that lock
is held (a non-blocking `flock` fails), or, as a fallback, when a process
whose command line contains `--id <id>` exists in `/proc`. Only dead ids
are touched. This closes the window between creating the tmpfs and
launching the jailer, when no Firecracker process exists yet.

In order:
1. `/run/fuuin/<id>` mounts whose id is dead: unmount, remove the directory.
2. Taps `fc-*` whose id prefix matches no live id: delete the tap, then
   delete every iptables/ip6tables rule (filter and nat tables, from `-S`
   output) that names the tap in `-i`/`-o`, and every nat MASQUERADE rule for
   the session's `172.16.<x>.0/30` subnet (recovered from the tap's address
   when it still has one, else from a `/run/fuuin/<id>.net` note the runner
   writes at setup: tap, subnet, iface).
3. When no `fc-*` tap remains and `/run/fuuin/ip_forward.orig` exists,
   restore `ip_forward` from it and remove the marker.
4. `/sys/fs/cgroup/firecracker/<id>` for dead ids: remove.
5. `/dev/shm/fuuin-stage-*` and `/dev/shm/fuuin-pw-*` older than one hour:
   remove.
6. macOS front: recover unexported evidence (see Recovery).

Each removal is one rail note (`│  swept leftover tap fc-a1b2c3`); nothing
is printed when there is nothing to sweep. Failures are notes, never
fatal. `fuuin --doctor` on Linux runs unprivileged, so it only reports what
it would sweep (`leftover tap fc-a1b2c3 from a crashed session; the next
sandbox run removes it`); it never asks for sudo.

### Environment checks

- **Packages**: a table of needed commands per platform (runner side:
  `firecracker`, `jailer`, `ip`, `iptables`, `mkfs.ext4`, `debugfs`,
  `tcpdump`, `mount`; front side on Linux: `sudo`, `curl`). Doctor reports
  each missing one with the exact install command for the detected distro,
  from `/etc/os-release` (`ID`, then `ID_LIKE`): `apt install …`,
  `pacman -S …`, `dnf install …`, `zypper install …`, `apk add …`. Unknown
  distro: the package names only. Doctor never installs anything.
- **UFW**: on Linux, if `ufw` exists and `ufw status` says active, read
  `DEFAULT_FORWARD_POLICY` from `/etc/default/ufw`. If it is `DROP` and the
  analyst wants `--net`, the sandbox cannot forward; doctor reports it with
  the fix (`ufw route allow in on fc-* out on <iface>` is not expressible; the
  documented fix is setting `DEFAULT_FORWARD_POLICY="ACCEPT"` or adding the
  session's rules to `ufw`'s `before.rules`). The sandbox front checks the
  same thing before a `--net` run and fails with that message rather than
  starting a guest with no internet.
- **ip_forward prompt**: on native Linux, when the session needs to turn
  `ip_forward` on (it is off and `--net` was chosen), the front asks once:
  `Allow IPv4 forwarding on this host for this session? It is turned off
  again when the session ends.` Default No; No aborts the run with a note.
  Not asked when it is already on, inside the Lima VM (our VM), or with
  `--no-net`. With no terminal, the run proceeds as today and prints a note,
  so scripts keep working.

### Wording changes

- README "Downloads"/privacy text and the teardown lines: "The sample was
  never uploaded or copied out. Evidence from the session was saved to
  <folder>. The MicroVM and its RAM-backed session were destroyed; nothing
  else was kept."
- README gains "Where Fuuin keeps things" (the folder layout, the macOS cache
  note) and "Session evidence" (one line per file).

### Trust note

Every file this project writes is host-observed: produced by the host from
what crossed the console, the tap or the disk. `meta.json` says so per file,
so the later report can show tiers without guessing.

## Settled after the builder review (Claude's calls)

- Sweep liveness uses an `flock` lock file per session, with the process
  scan as fallback, so a session that has not launched Firecracker yet is
  never swept. Doctor on Linux only reports leftovers.
- "Unexpected end" excludes a shutdown the analyst typed; everything else
  that ends without a detach is unexpected. `meta.json.end` is the source
  of truth; exit code 3 is for scripts.
- `filesystem.json` compares `rootfs.ext4` only, after `e2fsck -fy` on the
  throwaway copy, and is labelled best-effort.
- Export success is judged from the tar stream, not `meta.json`; unpack into
  `<name>.partial`, rename on success, VM copy wins on retry.
- The Linux cache moves to `~/.config/fuuin/cache` as Balen asked; the
  runner verifies images after copying them into the root-owned tmpfs, and
  migrates `/var/cache/fuuin` once.
- `tcpdump` runs with `-Z root`; install scripts add the package to existing
  installs.

## Left to the builder

- The exact echo-matching rule for `commands.jsonl` and how timestamps are
  taken (host clock, UTC).
- The debugfs walk (which commands, how recursion and symlinks are handled)
  and the manifest format, as long as two manifests diff deterministically.
- The DNS parser's handling of compression pointers and truncated packets.
- How the runner learns the session name and evidence dir (`--evidence-dir`
  and `--session-name` arguments are the suggestion).
- Whether `tcpdump` rotation files beyond the first are listed in
  `meta.json` (they should be exported either way).
