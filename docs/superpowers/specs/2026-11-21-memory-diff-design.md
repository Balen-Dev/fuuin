# Memory and kernel diffing: design

Date: 2026-11-21. Status: awaiting Balen's approval.
Project 2 of 4 (project 1: session evidence; then the guest helper; the report).

## Intent

A rootkit can live only in memory and leave the disk untouched. Balen wants
Fuuin to tell, after a session, whether the sample changed the guest kernel
in memory: which pages of guest RAM were written during the session, what
kernel regions they belong to, and whether kernel code or read-only data
differs from the pristine kernel. This must be host-observed evidence: the
guest cannot influence it, and the user keeps full control of its cost,
because the feature pauses the guest and needs RAM that a small machine may
not have.

## Goals

1. A `Memory check` setting with three modes:
   - **Off** (default): nothing is tracked; no pauses, no extra RAM.
   - **At the end**: one comparison at detach.
   - **Every N minutes**: checkpoints during the session plus the one at
     detach, with a warning about the cost before the run starts.
2. Each checkpoint reports the pages written since the previous one, sorted
   by region (kernel code, kernel read-only data, kernel data, other), and
   whether kernel code or read-only data differs from its state at login,
   with the symbol name of each difference.
3. Results go into `memory.json` in the session folder, as host-observed
   evidence; snapshot files never land there.
4. On the rail, one `Memory check` step per checkpoint: green when the
   kernel is unchanged, red when kernel code or read-only data differs.
5. A machine that cannot afford a checkpoint (not enough RAM in the session
   budget) skips it with a note instead of failing the session.

## Non-goals

- The guest's own view (its symbol table, its loaded eBPF programs): project
  3's helper adds those as guest-reported checks.
- Interpreting changes in kernel mutable data (lists, counters): without a
  "before" copy those pages can only be counted. The report (project 4) may
  weigh them.
- User-space memory analysis.
- Snapshot restore, or keeping snapshots for later.

## Anti-goals

- Guest memory contents reach a physical disk. Snapshot files live only in
  the RAM-backed session folder and are deleted after analysis.
- A checkpoint makes the session fail or hang; the console must stay usable
  and the session must end cleanly even if a snapshot errors.
- A sample influences the verdict: everything compared comes from the
  hypervisor's view and the host's copy of the kernel.
- The feature costs a small machine its ability to sandbox at all: it is
  off unless chosen.

## Constraints

- Firecracker v1.18, aarch64, under the jailer. Facts checked in its docs and
  source: `track_dirty_pages` is set in the machine config before boot;
  creating any snapshot requires the guest to be paused and resets the dirty
  tracking; a **Diff** snapshot writes only the pages dirtied since the last
  snapshot into a file pre-sized to the full guest memory, seeking over
  clean pages, so on tmpfs the untouched parts are holes that cost no RAM;
  the memory file must be a regular file (the writer calls `set_len` and
  seeks); creating a snapshot resets the vsock device, which project 3's
  helper must tolerate.
- Guest memory file offset 0 is guest physical address `0x8000_0000`; the
  kernel image is loaded at `0x8020_0000` (file offset `0x20_0000`). The
  guest kernel has no address randomization, so kernel addresses are the
  same on every boot.
- The guest kernel cannot load modules; eBPF is the remaining kernel-level
  vector and belongs to project 3.
- The session folder is a RAM tmpfs sized from the host's RAM minus the
  guest's; on a 16 GB Mac with the default 4 GB guest about 3 GB is spare.
- All snapshot work happens in the runner (root, in the Lima VM on macOS),
  through the Firecracker API socket it already uses.
- The kernel itself patches some of its own code at boot (alternatives,
  jump labels), so the pristine image file is not a valid baseline for code
  pages; the state at login is.

## Approaches

- **Dirty-page diff snapshots, host-side analysis (chosen).** Tracking from
  boot, a reset at login, diffs at each checkpoint, comparison against the
  login state. Costs: a pause of a few seconds per checkpoint and the
  changed pages' size in RAM until analysed.
- **Full dumps before and after.** Two writes the size of guest RAM; does
  not fit the RAM budget, and writing to the VM's disk would put guest
  memory on the Mac's disk. Dropped.
- **Guest-side checks only.** A root sample can fake everything the guest
  reports. Kept for project 3 as a second view, not as the foundation.

Balen chose the first, with the three-mode setting.

## Decisions made with Balen

- Three modes, default "Off" so a small machine is never caught out;
  "Every N minutes" shows a cost warning.
- Checkpoints pause the guest briefly; that is accepted and stated.
- Guest-reported kernel readings (symbol table, eBPF) wait for project 3.

## Design

### The setting

- Flag: `--memory-check <MODE>` with `off` (default), `end` or `every=<N>`
  (minutes, 1 to 120). Shown as an answered step when given.
- Guided Customize gains `Memory check` as a select: `Off` (default),
  `At the end`, `Every N minutes`. Picking "Every N minutes" asks
  `Minutes between checkpoints` (default 5) and then writes a yellow note:
  `Each checkpoint pauses the guest for a few seconds, keeps the changed
  pages in RAM until they are analysed, and a sample can notice the pause.`
- `Use defaults` means "Off". The settings summary line shows
  `no memory check` / `memory check at end` / `every 5 min`.
- `meta.json.settings.memory_check` records the mode.

### Runner flow

1. **Boot:** when the mode is not `off`, the machine config carries
   `track_dirty_pages: true`.
2. **Login reset:** when the boot gate opens (the login line), the runner
   pauses the guest, writes a Diff snapshot into the jail (`/snap/` inside
   the chroot, which is on the session tmpfs), resumes, then reads the
   kernel-region pages present in that file into memory as the **login
   baseline** (they are the pages the kernel patched or wrote during boot;
   every other kernel page equals the image file) and deletes the file.
   The guest sees a short stall right after login, before any command.
3. **Checkpoints:** at every interval tick (the console loop keeps running
   so the terminal stays responsive) and at detach, before Firecracker is
   stopped: pause, Diff snapshot, resume (not at detach), analyse, delete.
4. **Budget guard:** before each snapshot the runner checks the session
   tmpfs has at least 512 MB free; otherwise the checkpoint is skipped and
   `memory.json` records `"skipped": "not enough session memory"`. A
   snapshot that fails for any other reason is recorded the same way with
   Firecracker's message; the session continues. The guest is always resumed
   if it was paused, even on error.
5. **Teardown:** unchanged; the snapshot directory goes with the tmpfs.

### Finding the written pages

The memory file is sparse; the runner walks it with `SEEK_DATA`/`SEEK_HOLE`
and treats every 4 KB page inside a data extent as written. A page that was
written with all zeros still counts (it is data, not a hole). The builder
confirms this on the Lima VM's tmpfs; if the filesystem reports no holes,
the fallback is scanning the kernel region only and counting the rest as
unknown, with a note.

### Regions and symbols

- A **kernel symbol map** for the pinned guest kernel is a new guest
  artifact (`kernel-symbols-aarch64.txt`, pinned and checksummed like the
  kernel, published in its own `guest-v2` release while the kernel, rootfs
  and persona pack stay in `guest-v1`; fetched best effort when the check
  is on and the map is pinned), produced once at kernel pin
  time by a hidden runner command that boots the guest clean in the Lima
  VM and reads `/proc/iomem` and `/proc/kallsyms` as root into a scratch
  block device, since the kernel has no address randomization. Without the map (an older release), findings carry only
  physical offsets and the region names below are unavailable; `memory.json`
  says so.
- Region bounds come from the map's `/proc/iomem` lines (physical ranges),
  which the extraction tool records next to the symbol table; everything
  else is `other`. `Kernel code` and `Kernel data` are required; `Kernel
  rodata` and `Kernel bss` are optional. (Final-review ruling: the arm64
  guest kernel registers only `Kernel code`, from `_stext` through
  `.rodata`, and `Kernel data`, from `_sdata` through `.bss`.) Without a
  `Kernel rodata` line, the code/rodata split comes from symbols present
  without `CONFIG_KALLSYMS_ALL`: `__start_rodata`..`__end_rodata` if both
  exist (code is `_stext`..`__start_rodata`), else `_etext` (rodata runs
  from `_etext` to the end of `Kernel code`), else all of `Kernel code` is
  code. Without a `Kernel bss` line all of `Kernel data` is data.
  Virtual-to-physical offset = `virtual(_stext) − physical(Kernel code
  start)` (`Kernel code` starts at `_stext`, 64 KiB after `_text` on
  arm64); a map without `_stext`, with a derived bound outside `Kernel
  code`, or with a kernel range outside `0x8000_0000 + 64 GiB` or longer
  than 1 GiB is rejected.
- For every written page inside code or read-only data, the page is compared
  to the baseline (the login-baseline page if the page was written during
  boot, else the image file bytes at the same offset). Each differing range
  is reported with the nearest symbol at or below its start, the offset into
  that symbol, the length, and the first 16 bytes before and after in hex.
- Written pages in kernel data are counted and listed by symbol (nearest
  symbol per page), not compared.
- A page inside code or read-only data that was written but is byte-equal to
  the baseline is reported as `written, unchanged` (a write-then-restore or
  a benign rewrite).

### `memory.json`

```json
{
  "mode": "end",
  "symbols": "kallsyms-aarch64.txt sha256=…" | null,
  "final_check": "done" | "missed: <reason>",
  "tracking_gap": false,
  "skipped": "<reason>",   // only when the check never ran
  "checkpoints": [
    {"t": "2026-11-21T14:05:11Z", "trigger": "login|interval|detach",
     "pause_ms": 1840,
     "pages": {"code": 2, "rodata": 0, "data": 311, "other": 48210},
     "kernel_modified": true,
     "findings": [
       {"region": "code", "symbol": "some_function", "offset": 64,
        "address": "0xffff8000081a2c40", "length": 8,
        "before": "…", "after": "…"}
     ],
     "data_pages": [{"symbol": "…", "address": "0x…"}],
     "skipped": null}
  ]
}
```

`t` and the other field conventions follow project 1 (snake_case, RFC 3339).
The `login` entry carries the baseline's page counts and no findings.
Every entry is host-observed; `meta.json` lists `memory.json` with
`source: "host-observed"`.

### On the rail

- Login reset: part of the `Booting guest` step; no separate line.
- Each checkpoint: `✓ Memory check  kernel unchanged · 48,523 pages written
  (user space)` in green, or `■ Memory check: kernel code modified at
  some_function+0x40 (8 bytes)` in red, plus a note when it was skipped.
  Interval checkpoints print their line into the console flow between
  guest output; the step at detach appears after `Stopping MicroVM`.
- The yellow cost warning appears once, before `Preparing the sandbox`.

### Ending

The unexpected-end rules from project 1 are unchanged. A session that ends
unexpectedly still gets its detach checkpoint when Firecracker is alive;
when Firecracker is gone, `memory.json` records the last successful
checkpoint only.

## Settled after the builder review (Claude's calls)

- **A typed shutdown gets its checkpoint first.** The console bridge
  already recognises a shutdown command (`poweroff`, `halt`, `reboot`,
  `shutdown`, `init 0/6`) when Enter is pressed. In a mode other than Off,
  the bridge holds that Enter, runs the final checkpoint (trigger
  `"shutdown"`), and only then forwards the keystroke, so the guest powers
  off with the check done. The rail shows the `Memory check` line before
  the guest's shutdown output. Balen asked for this.
- **A crashed guest stays frozen instead of rebooting.** The boot line's
  `panic=1` (reboot one second after a kernel panic, which makes Firecracker
  exit) becomes `panic=0` when the memory check is on: the panicked guest
  stays frozen, Firecracker stays alive, the analyst sees the panic on the
  console and detaches, and the detach checkpoint runs on the frozen
  memory. With the check off the boot line is unchanged.
- **A sample's own shutdown is the remaining gap.** When the sample itself
  powers off or reboots the guest, Firecracker exits before any snapshot.
  `memory.json` gets `"final_check": "missed: the guest shut down before
  the final check"` and the rail shows a yellow `Memory check skipped: the
  guest shut down before the final check`; project 1 already marks that
  session as an unexpected end (red), and the report (project 4) should
  treat the two together as a strong signal. Project 3's helper will hook
  the guest's orderly shutdown path to request a checkpoint first, which
  narrows the gap to a sample that forces an immediate reboot.
- **Kernel self-patching is classed separately.** The kernel flips static
  keys and jump labels during ordinary activity, which rewrites single
  instructions in kernel code. A difference whose address lies inside
  kernel code, is exactly one aligned 4-byte instruction, flips a NOP
  (`0xd503201f`) to an unconditional `B` or a `B` to a NOP (never `B` to
  `B`), and whose `B` jumps inside kernel code (target `pc +
  sign_extend(imm26) * 4`, `pc` the virtual address of the patched word),
  is reported as `"class": "self_patch"` and shown yellow on the rail
  (`kernel self-patch at <symbol>`, counted, not red). The jump-table
  bounds are not available without `CONFIG_KALLSYMS_ALL`, so this is an
  instruction-pattern rule, not a site list; it is why self-patch is
  yellow rather than green. Every other
  difference in code or read-only data is `"class": "modified"` and red.
  Green therefore means "no change outside the kernel's own patch sites".
- **Snapshot space is separate and capped.** `/snap/` inside the jail is
  its own tmpfs, sized to the smaller of the guest's RAM and the session
  budget minus 512 MB, mounted by the runner next to the session tmpfs and
  unmounted with it. A checkpoint that does not fit fails inside that
  mount only; it is recorded as `"skipped": "not enough session memory
  (<cap> MB)"`, and the evidence files on the main tmpfs are never starved.
  The budget guard checks that mount's free space, not the main one.
- **The verdict is cumulative.** Each checkpoint's `pages` counts are the
  pages written since the previous checkpoint, but `kernel_modified` and
  `findings` describe the kernel's state *now* compared with login: the
  runner keeps the current bytes of every kernel code/read-only page
  written so far, carries findings forward, and a page restored to its
  login state drops out of the findings (and is listed under
  `"restored": [...]` for that checkpoint). The detach line's colour is
  therefore the session's verdict.
- **A lost snapshot leaves a gap.** If a checkpoint after login fails once
  the guest is paused (a timeout or API error, but not a confirmed lack of
  space), Firecracker may still have written the diff and reset its dirty
  tracking, so those pages are never compared. `memory.json` then has
  `"tracking_gap": true`, and a later checkpoint that would be green is
  yellow instead: `Memory check: kernel unchanged since <trigger> · an
  earlier snapshot was lost` (red and self-patch lines are unchanged). The
  snapshot file itself is opened without following symlinks or blocking on
  a FIFO and used only if it is a regular file exactly the guest RAM size.
- **The final check is `done` only when analysed.** A skipped detach
  checkpoint makes `final_check` `missed: <reason>`. A `shutdown`
  checkpoint's `done` is provisional: an Enter or interval tick after it
  (the guest kept running) resets it to missed until a later checkpoint.
- **Skipped before boot.** When the check cannot run at all (no snapshot
  space, a failed mount, an unreadable Image, or a piped console with no
  bridge to see the login), `memory.json` is still written with no
  checkpoints, `"symbols": null`, `final_check` missed, and a top-level
  `"skipped"` reason.

## Left to the builder

- Exact API sequence and error handling around pause/create/resume; how
  the console loop schedules interval ticks without blocking I/O, and how
  it holds the Enter keystroke of a shutdown command while the checkpoint
  runs (the typed bytes before it have already been forwarded; only the
  final `\r`/`\n` is delayed).
- The symbol-map artifact's production script under `guest/` and its
  release entry, following `guest/PINNED.md`.
- Whether the login baseline is kept as a page map in memory or as a small
  file in the session tmpfs.
- Truncation rules for `findings` (cap the list at 500 entries with a count
  of the rest).
- Confirming on the Lima VM: that the pinned `vmlinux-aarch64` is a flat
  arm64 Image (Firecracker on aarch64 loads the Image format), and so how
  file bytes map onto the load address (`text_offset` in the Image
  header); the VM's page size; whether the symbol map lists data symbols
  (`CONFIG_KALLSYMS_ALL` was not set in the CI config, so data-region
  attribution may be coarser); ownership of the snapshot directory for the
  jail user; and how the symbol map joins the compiled-in artifact manifest
  and the release tag in `assets.rs` (it may need a `guest-v2` release).
