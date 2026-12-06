# Fuuin

Fuuin is a command-line tool for looking at suspicious files privately, on your own machine. It is **defensive security tooling**: it helps you decide whether a file is malicious and watch what a Linux binary does, without sending the file anywhere.

It has two modes:

- **Hash check** (`--check`): computes the file's SHA-256 and asks VirusTotal whether it has seen that hash. Works for any file type.
- **Sandbox** (`--sandbox`): runs the file inside a throwaway Firecracker MicroVM and attaches your terminal to the guest's console, so you can run the sample and watch it with tools like `strace`.

## Privacy model

- **Hash mode sends only a hash.** The file is read locally and hashed; only the SHA-256 goes to VirusTotal. The file is never uploaded. A `--check` run never contacts anything else.
- **The sample is never uploaded or copied out, and the session runs in RAM.** Each sandbox session lives in a RAM-backed tmpfs (`/run/fuuin/<session>/`): the sample, the guest's writable root, and everything the guest writes or downloads. When the session ends the guest is destroyed and the tmpfs is unmounted. The sample is staged, and the guest root password is handed over, through files in `/dev/shm` (tmpfs) that are removed as soon as they are read. The password is never on the runner's command line, in `sudo`'s environment, or on the kernel command line. Only the discouraged `--root-password` flag puts it on the command line of your own `fuuin` process. The password is set inside the guest, so the sample can see it: never reuse a real password there. **Swap caveat:** tmpfs, `/dev/shm` and `/run` pages can be swapped out to disk under memory pressure unless swap is disabled or encrypted. For the strongest guarantee, disable swap (`sudo swapoff -a`) or use encrypted swap.
- **A session leaves its evidence folder and nothing else.** What the host observed during the run (the console, the packets, the disk changes; see [Session evidence](#session-evidence)) is saved to `~/.config/fuuin/sessions/<name>/`. The sample, or any copy of it, never goes there. Every run ends by saying so: "The sample was never uploaded or copied out. Evidence from the session was saved to `<folder>`. The MicroVM and its RAM-backed session were destroyed; nothing else was kept."
- **The other thing kept on disk is Fuuin's own guest artifacts.** The guest kernel, base root filesystem and (if you use `--lived-in`) the persona pack are downloaded once into a cache directory: `~/.config/fuuin/cache` on native Linux (or `$XDG_CACHE_HOME/fuuin` when `XDG_CACHE_HOME` is set to an absolute path), and `/var/cache/fuuin` inside the Lima VM on macOS (see [Where Fuuin keeps things](#where-fuuin-keeps-things)). On Linux the cache is owned by you, so the runner checks each file's SHA-256 after copying it into the root-owned session tmpfs, not on the cache file; artifacts already in the old `/var/cache/fuuin` are moved over on first use, so an upgrade does not download them again. The front keeps `FUUIN_ASSET_DIR` (a directory holding the artifacts) and `XDG_CACHE_HOME` when it runs the runner through `sudo`, so setting either in your shell pins the location explicitly. The artifacts contain nothing about you or your samples, and each is used only if its SHA-256 matches the checksum embedded in the `fuuin` binary. When an upgrade pins new artifacts, a cached file that no longer matches is removed and the new one is downloaded in the same run; with `FUUIN_ASSET_DIR` set, Fuuin never downloads, so it removes the file and stops, and the next run copies it again from that directory.
- Fuuin does not store your VirusTotal key, hashes or reports. Session folders stay until you delete them; Fuuin never deletes them.

## Where Fuuin keeps things

Everything Fuuin keeps on your machine is under one folder, `~/.config/fuuin/`. Set `FUUIN_HOME` to an absolute path to use another one. Fuuin refuses a sessions or cache folder that is not yours or is a symbolic link, and one that sits under a folder another user owns or a world-writable folder without the sticky bit, so a shared place such as `/tmp/fuuin` cannot be prepared in advance by someone else. A folder of yours that your group or other users can write to (as earlier versions made the cache folder under umask 002) is made private (0700) instead.

On macOS a session the Linux VM still holds from an earlier run is saved by the next session or `fuuin --doctor`. If a local session folder of that name already exists it is never replaced: the recovered copy is saved beside it as `<name>-2` (or the next free number) with a note.

```text
~/.config/fuuin/
├── sessions/                                   one folder per sandbox run (0700)
│   └── fuuin_<file>_<YYYY-MM-DD>_<HH-MM-SS>/   files 0600; see Session evidence
└── cache/                                      guest images, Linux only
```

A session folder is named after the sample and the local start time, for example `fuuin_hello-elf_2026-11-21_14-02-11`; a second run in the same second gets `-2`. Deleting `~/.config/fuuin` removes everything Fuuin keeps.

**On macOS the guest images stay in the Lima VM**, at `/var/cache/fuuin`. The VM has no host mounts, so it cannot read a cache on the Mac, and copying the images in for every run would cost time for nothing. `limactl delete fuuin` removes the VM together with its cache. Evidence is written inside the VM at `/var/lib/fuuin/sessions/<name>/` while the session runs and copied to the Mac when it ends; the VM copy is deleted only after the copy is verified. If the copy fails, or the Mac side crashes, the next sandbox run (or `fuuin --doctor`) recovers it and says `Recovered 1 unsaved session: <name>`. On native Linux the runner writes straight into the session folder, owned by you.

## Session evidence

Each sandbox run leaves one folder with these files:

| File | Format | What it holds |
|---|---|---|
| `console.log` | text | The full console transcript as your terminal showed it (with `--verbose`, the boot log too), up to 256 MiB; `meta.json` notes anything cut. |
| `commands.jsonl` | JSON Lines | Each command you typed that the guest echoed back, with a UTC timestamp, plus `interrupt` and `detached` events. Input typed at a hidden prompt (a password for `su`) is never written. `source` is `typed` when the command is exactly the bytes you typed, or `shown` when it was read from the line the guest drew (a line edited with arrow keys, history recall or Tab): the guest chose that text, so treat it as the guest's claim. |
| `capture.pcap0` … `capture.pcap3` | pcap | Every packet on the guest's network interface, with or without `--net`: with `--no-net` the attempts are the evidence. A ring of four 512 MB files: `capture.pcap0` first, then `capture.pcap1`, ...; once all four are full the oldest is overwritten (and `meta.json` notes it). Open them with Wireshark or `tcpdump -r`. |
| `capture-head.pcap` | pcap | The first 100,000 IPv4 packets other than bulk TCP data (UDP, ICMP and every other protocol, DNS over TCP, and TCP packets with SYN, FIN or RST), never overwritten. A sample that floods the ring to push its first lookups out of it cannot erase them here. Its packets from before the ring's oldest packet are added to `dns.json` and `connections.json`. |
| `tcpdump.log` | text | `tcpdump`'s own messages. |
| `dns.json` | JSON | DNS queries found in the capture: name, type, status and answers. `complete` is `false` (with `lost` saying why) when some packets may never have been read: the ring filled all four files (so bulk TCP data from before its oldest packet may be gone), `capture-head.pcap` filled up before the ring's oldest packet, a capture stopped early or a file could not be read, the kernel dropped packets, or a record cap was reached. At most 100,000 queries are kept, each with at most 16 answers; `queries_dropped` counts new queries seen past the cap and `answers_dropped` counts answers left off. |
| `connections.json` | JSON | Every destination the guest tried to reach (protocol, address, port, packets, bytes) and whether it ever answered. A packet the guest sent from an address that is not its own (a raw socket or an added alias) is listed too, with that address in `spoofed_src`. At most 100,000 destinations are kept; `packets_dropped` counts the packets to new destinations past the cap. `complete` and `lost` as in `dns.json`. |
| `filesystem.json` | JSON | Files added, modified and deleted on the guest's disk, with a summary; added files carry a SHA-256. Files under the system and persistence locations the disk signs watch are also compared by content, so a rewrite that keeps size, time, mode and owner shows as modified with `"changed": ["content"]` (`content` gives how many watched files the baseline hashed and how many its caps left out). A modified file whose size changed carries `size_before`. `skipped` lists the directories the comparison could not read (a listing it rejected, the depth limit of 128, or a time, output or entry budget running out) and files whose content could not be read back. |
| `processes.jsonl` | JSON Lines | Guest-reported: every process start and exit in the guest, and uid changes, as the guest helper saw them. See [Guest-reported evidence](#guest-reported-evidence). |
| `file_events.jsonl` | JSON Lines | Guest-reported: every file created, written, renamed, deleted or changed in attributes in the guest, with the process that did it when the kernel says. |
| `syscalls.jsonl` | JSON Lines | Guest-reported: a filtered syscall trace of the sample's process tree, from the guest kernel's audit subsystem (process, file, network and kernel-facing calls; reads, writes and `mmap` are left out). |
| `kallsyms.txt` | text | Guest-reported: the guest's `/proc/kallsyms` as the helper read it at boot, as root, byte for byte as received (capped at 8 MiB). `guest.json` (`kallsyms`) says how it compares with the kernel map built into `fuuin`. |
| `guest.json` | JSON | Guest-reported: the host's summary of the guest helper's channel: the guest's architecture (`arch`), when it connected, line counts, drops and caps, syscall events lost in the guest (`dropped.syscalls`), connections that failed to authenticate, signs of tampering (`tamper`, including the guest's audit settings being changed), and `absent` with the reason when the helper never ran, how `kallsyms.txt` compares with the built-in kernel map (`kallsyms`), the guest's shutdown request (`shutdown`) and the sync at detach (`sync_at_detach`). |
| `meta.json` | JSON | What ran (sample name, SHA-256, size), on which guest architecture (`arch`), when, with which settings, how the session ended, and a list of the files with their format and source. |
| `report.html` | HTML | Derived: the report page, written after the session from the files above. See [Report](#report). |
| `report.json` | JSON | Derived: the summary and every sign, for scripts. |
| `virustotal.json` | JSON | Derived: the VirusTotal result for the sample, only after a guided check of the same file in the same run. |

Apart from the two plain-text logs, the packet capture and `report.html`, every file is JSON (one document, or one JSON object per line for the `.jsonl` files) with lowercase field names and RFC 3339 UTC times, so `jq`, scripts and the HTML report can read it directly.

- **Trust.** Most evidence files are *host-observed*: produced by the host from what crossed the console, the network interface or the disk, never reported by the guest. The guest can still print misleading text to its own console, but it cannot edit these files. `processes.jsonl`, `file_events.jsonl`, `syscalls.jsonl`, `kallsyms.txt` and `guest.json` are *guest-reported*: a small helper inside the guest (it starts at boot) watches processes and files and streams what it sees to the host over a private virtio-vsock channel, and the host writes it down as it arrives. The guest wrote that evidence, so weigh it accordingly: a sample running as root can lie to the helper, feed it false events, or kill it. The host cannot prevent that, but it records what it can see in `guest.json`: connections that did not present the session's key (`rejected`, `tamper`), the helper disconnecting and not coming back, lines dropped or out of order, and a helper that never connected (`absent`; noted once 30 s have passed since the console login, or at once when no login line was seen). Those also appear as notes in `meta.json` and, at detach, as yellow notes on the rail. `meta.json` gives each file's source (`"source": "host-observed"` or `"guest-reported"`).
- **`filesystem.json` is best-effort.** The disk image is read with `debugfs` after the session (it is never mounted), and writes still in the guest's page cache when it stopped are lost. `meta.json` marks it `"accuracy": "best-effort: unsynced guest writes may be missing"`. The guest wrote every byte of that image, so the runner only replays its journal (`e2fsck -E journal_only`, no repairs), reads it with `debugfs` in read-only catastrophic mode without checksum checks (so a directory whose checksum the guest broke is still listed, and one that cannot be read is recorded as skipped rather than as emptied), and runs both with a time limit, an output budget and memory, CPU and file size limits. A Ctrl-C or SIGTERM during the comparison stops it between steps, and what was not compared is listed as skipped. It refuses to read the image at all with an e2fsprogs older than 1.47.0 (`fuuin --doctor` checks the version), and `filesystem.json` is then left out with a note.
- **Protocol.** The helper speaks protocol version 1 (`"v":1` in its hello). A published guest image keeps its helper, so future versions of `fuuin` keep accepting v1 hellos.
- **Unexpected ends.** A session that ends without a detach and without a shutdown you typed (`poweroff`, `halt`, `reboot`, `shutdown`, `init 0`, `init 6`), or because Firecracker exited with an error, is reported as `Session ended unexpectedly: ...` with `Evidence was saved; treat this sample as hostile.` `meta.json` records it in `end` (`"unexpected": true`), and `fuuin` exits with code **3**, so scripts can tell it apart from errors (1) and usage mistakes (2). Only a shutdown typed in full counts: one recalled from history or completed with Tab is text the guest drew, so it gets no early `shutdown` checkpoint and the end counts as unexpected. Type the command out to end a session cleanly that way. The shutdown must also be the last line you entered: a line typed after it that the guest never echoed (including one typed at a hidden prompt, such as a `sudo` password) means the end counts as unexpected.

### Guest-reported evidence

The guest helper's lines are written one JSON object per line, in the order they arrived. Every line starts with `t` (when the host received it, RFC 3339 UTC), `guest_t` (the guest's clock, which the guest controls) and `n` (the helper's sequence number for that file; the host drops repeats and records gaps in `guest.json`). `sample` is `true` when the process runs a file that was not in the clean boot image (a file under `/sample/`, or one created or changed after boot) or descends from one that does; for a file event, when the process that caused it is such a process.

`processes.jsonl`:

```json
{"t":"…","guest_t":"…","n":7,"event":"start","pid":412,"ppid":388,"uid":1000,"gid":1000,"exe":"/sample/hello-elf","cmd":["/sample/hello-elf"],"cwd":"/home/alice","sample":true}
{"t":"…","guest_t":"…","n":8,"event":"exit","pid":412,"ppid":388,"uid":1000,"gid":1000,"exe":"/sample/hello-elf","cmd":[],"cwd":"","code":0,"signal":null,"sample":true}
```

`event` is `start`, `exit` or `setuid`. Only a `start` line carries `cmd` and `cwd`; `exit` and `setuid` lines have `"cmd":[]` and `"cwd":""` and keep `exe` from the start. The helper reads `exe`, `cmd` and `cwd` from `/proc` right after the exec, so for a process that exits within microseconds any of them can be empty on a `start` line. They are then empty, never wrong, and the `execve` line in `syscalls.jsonl` still has the program and its arguments. An `exit` line always has `code` and `signal` (one of them `null`); a `setuid` line adds `from_uid`, the effective uid before the change, when the helper knows it. It learns a process's ids when the process forks, execs or changes uid while the helper runs, in a bounded table, so `from_uid` is missing for a process it never saw and can be missing when the table was full. The helper bounds each line: `exe`, `cwd` and each `cmd` word at 4096 bytes, `cmd` at 256 words and 8 KiB as read, and the whole line at 60 KiB (a control byte takes six bytes once JSON-escaped, so a hostile command line or path could otherwise outgrow the host's 64 KiB line limit); over that, `cmd` loses words from the end and then its first word is shortened. A line with any cut ends with `"truncated":true`; the key is absent otherwise.

`file_events.jsonl`:

```json
{"t":"…","guest_t":"…","n":1,"event":"create","path":"/tmp/x","kind":"file","pid":412,"sample":true}
{"t":"…","guest_t":"…","n":2,"event":"rename","path":"/tmp/y","old_path":"/tmp/x","kind":"file","pid":412,"sample":true}
```

`event` is one of `create`, `modify`, `close_write`, `delete`, `rename` (with `old_path`) or `attrib`; `kind` is `file` or `dir`; `pid` is `null` when the kernel gave none. `path` and `old_path` are cut at 4096 bytes; a line with a cut ends with `"truncated":true`.

`syscalls.jsonl`:

```json
{"t":"…","guest_t":"…","n":1,"pid":412,"ppid":388,"uid":1000,"comm":"hello-elf","exe":"/sample/hello-elf","syscall":"execve","nr":221,"abi":"aarch64","args":["0xaaaaf1c0","0xaaaaf1e0","0xffffd2a8","0x0"],"ret":0,"success":true,"cwd":"/home/alice","paths":["/sample/hello-elf"],"sockaddr":null,"argv":["/sample/hello-elf"]}
{"t":"…","guest_t":"…","n":2,"pid":412,"ppid":388,"uid":1000,"comm":"hello-elf","exe":"/sample/hello-elf","syscall":"connect","nr":203,"abi":"aarch64","args":["0x3","0xaaaae300","0x10","0x0"],"ret":-111,"success":false,"cwd":"/home/alice","paths":[],"sockaddr":{"family":"inet","addr":"93.184.216.34","port":443},"argv":null}
```

One line per traced syscall of a process in the sample's tree (the sample and everything it starts), never the helper's own or your shell's. The helper registers as the guest kernel's audit daemon and loads syscall-exit rules; the guest boots with `audit=1`, so processes started before the helper are covered too. `syscall` and `nr` are the name and number of the guest's architecture, which `guest.json` and `meta.json` record as `arch` (the guest runs on the host's architecture): on aarch64 there is no `open`, `unlink` or `fork` and the `at` forms are the real ones, on x86_64 the legacy calls `open`, `creat`, `unlink`, `rename`, `link`, `symlink`, `chmod`, `chown`, `mkdir`, `rmdir`, `access`, `readlink`, `mknod`, `fork`, `vfork` and `accept` are traced next to the `at` forms, so a sample built against an old libc still shows its file and process calls. The x86_64 guest kernel also runs 32-bit code (`CONFIG_IA32_EMULATION`), and syscalls made through the 32-bit compat ABI (`int 0x80` from any process, or a 32-bit ELF) are traced too. The helper loads a second rule pair for that ABI (`AUDIT_ARCH_I386`) with the i386 numbers of the same calls plus the forms i386 has of its own: the 16-bit and 32-bit uid calls (`setuid` and `setuid32`, likewise `setgid`, `setresuid`, `setresgid`, `chown` and `lchown`), `truncate64` and `ftruncate64`, and `socketcall`, the multiplexed socket call whose sub-call is the first argument (i386 has no `accept`, which goes through `socketcall` or `accept4`). `abi` names the ABI each line's `nr` and `syscall` belong to, `x86_64`, `i386` or `aarch64`, so a number is never read against the wrong table. If the guest kernel refuses the 32-bit rules the helper reports `compat_unavailable`, `guest.json` records it under that key with a note, and the 64-bit trace goes on without it. `args` are the first four raw arguments in hex; `ret` is the return value (a negative errno on failure) and `success` the kernel's verdict; `paths` are the names the kernel resolved; `sockaddr` is the address given to `connect`, `bind` or `sendto` (`family` is `inet`, `inet6`, `unix` with `path`, or the numeric family), else `null`; `argv` is filled for `execve`/`execveat`, else `null`. The helper bounds each line: `comm`, `exe`, `cwd`, each `paths` entry, `sockaddr.path` and each argument at 4096 bytes, `paths` at 256 items, `argv` at 256 arguments and about 24 KiB, and the whole line at 60 KiB. A line with any cut ends with `"truncated":true`; the key is absent otherwise. Traced: process calls (`execve`, `execveat`, `ptrace`, `kill`, `tkill`, `prctl`, `setuid`, `setgid`, `setresuid`, `setresgid`, `setsid`), files (`openat`, `openat2`, `unlinkat`, `renameat`, `renameat2`, `linkat`, `symlinkat`, `fchmodat`, `fchownat`, `mount`, `umount2`, `memfd_create`, `truncate`, `ftruncate`), network (`socket`, `connect`, `bind`, `listen`, `accept4`, `sendto`, `sendmsg`) and kernel-facing calls (`init_module`, `finit_module`, `bpf`, `perf_event_open`, `kexec_load`, `reboot`, `mprotect` with `PROT_EXEC`, `process_vm_writev`).

`meta.json` marks the file `"accuracy": "sample process tree only; see guest.json for caps and gaps"`. Events the guest lost never reach the host as lines; `guest.json` counts them in one total, `dropped.syscalls`, broken down in `syscall_loss`: `ring` (lines the helper's resend buffer had to drop), `incomplete` (events whose records never all arrived) and `audit_lost` (records the kernel's audit backlog dropped in a flood). The last two count every audited event in the guest, so they can include processes outside the sample tree; the `meta.json` note (`guest syscall trace lost N event(s) in the guest …`) says so. They are not in `overflow`, which counts the file watcher's and process watcher's own overflow reports.

A sample running as root can take the audit socket, switch audit off, change its failure mode or delete the rules. The helper checks every 5 s, tries once to restore each setting and reloads the rules, and reports what it saw; the host records each as a `guest.json` `tamper` entry with the host's time, and a `meta.json` note (`guest audit tampered with: …; the syscall trace may be incomplete`). These entries have their own bound of 16, apart from the 16 entries for unauthenticated connections, so a flood of bad connections cannot hide them; `audit_tamper_events` counts them all, and any past the bound add one more note:

- `audit_taken at <t>`: another process registered as the audit daemon.
- `audit_reset at <t>`: no process holds the audit socket any more.
- `audit_tampered:enabled=<v> at <t>`: audit was switched off (`0`) or locked (`2`).
- `audit_tampered:failure=<v> at <t>`: the failure mode is no longer silent (`1` logs, `2` panics the guest on a lost record).
- `audit_tampered:remove_rule count=<n> at <t>`: `n` of the helper's rules were removed.

On a quiet boot (no `--verbose`) the guest console shows kernel errors and worse only (`loglevel=4`), so audit records the kernel prints while no audit daemon is registered never reach the console; a kernel panic still does.

`kallsyms.txt` is plain text, not JSON: the helper reads `/proc/kallsyms` once at boot, before the console login, and sends it in chunks that the host appends as they arrive. The host compares it with the map of the pinned guest kernel built into `fuuin` and records the result in `guest.json` as `kallsyms`:

```json
"kallsyms": {"status": "mismatch", "symbols": 42707, "mismatched": 1,
             "examples": [{"name": "do_sys_openat2", "embedded": "0xffff8000082a1b40", "guest": "0xffff800009000000"}]}
```

`symbols` is the number of kallsyms lines received. `mismatched` is how many code symbols of the built-in map the guest does not list at the same address. `examples` shows the first 20 of them, with the map's address and, when the symbol moved, the guest's (`null` when it is missing). `status` is one of:

- `match`: every code symbol of the built-in map is in the guest at the same address. This is the kernel `fuuin` expects, unmodified as far as its symbol table shows.
- `mismatch`: some are missing or moved: a different kernel, or one whose symbol table was changed (a rootkit).
- `hidden`: every address was zero (`kptr_restrict`, or a reader without the privilege to see them).
- `missing`: no kallsyms text arrived.
- `unparsed`: text arrived, but none of it is kallsyms lines.
- `incomplete`: the dump is not whole (no end marker, a hole in its line numbers, the 8 MiB cap, or a second helper start), so it is not judged `match` or `mismatch`. `mismatched` still counts what the part that arrived shows.

When the helper never connected, the status is `missing` and the never-connected note explains it; any other status but `match` adds a `meta.json` note (`guest kallsyms: …`).

Each file has a size cap, and `guest.json` (`capped`) and a `meta.json` note say when one was reached. For `processes.jsonl`, `file_events.jsonl` and `syscalls.jsonl` the cap is on the first lines (the head): 50,000 lines for `processes.jsonl` and 200,000 for the other two, and at most 160 MiB per file and 384 MiB for the three together, whichever comes first. Past the head the host keeps the newest lines (the tail, at most 10,000 lines or 16 MiB per file) and writes them after the head when the session ends, so activity at the end of a run survives a flood early in it; any lines between head and tail are dropped, their sequence numbers jump, and `guest.json` (`capped_dropped`) counts them per stream (0 when every line past the head fit in the tail). `kallsyms.txt` is capped at 8 MiB and has no tail. The helper already bounds its lines (and marks them `"truncated":true`, see above); the host also cuts any longer string field to 4096 bytes and any longer list (`cmd`, `args`, `paths`, `argv`) to 256 items, and those host cuts are silent. A line over the host's 64 KiB limit, or one that is not a known shape, is dropped and counted in `guest.json` (`bad_lines`), and its sequence number shows as a gap; bad lines, gaps and `overflow` reports each add a `meta.json` note.

When the guest shuts down from inside (`poweroff`, `reboot`, or a sample that does), init asks the helper to flush, and the helper asks the host for a last memory checkpoint first (`guest_shutdown` in `memory.json`); `guest.json` (`shutdown`) records when it asked (`requested`) and whether that checkpoint (`checkpoint`) was `done`, `skipped: …` or `not needed` (memory check off), and is `null` when the guest never asked:

```json
"shutdown": {"requested": "2026-11-24T10:15:02Z", "checkpoint": "done"}, "sync_at_detach": "not connected"
```

After a shutdown you typed, the host has already taken its own `shutdown` checkpoint. That checkpoint resets the guest channel (every checkpoint does; the helper reconnects), so the helper's request often never reaches the host and `shutdown` stays `null`; when it does, it is recorded as `skipped: shutdown checkpoint already taken`. A shutdown the console did not show as typed (a sample's, or a line such as `sleep 1; poweroff`) usually gets the `guest_shutdown` checkpoint, and the session still counts as an unexpected end. The helper asks only while it is connected: a shutdown that starts while it is reconnecting after a checkpoint gets no `guest_shutdown` checkpoint (`shutdown` is `null` and `final_check` is `missed`). The `guest_shutdown` checkpoint resets the channel too, so the host sends its answer again to the helper of the boot that asked, right after it reconnects, and the guest then goes down without waiting. A guest can ask as often as it likes, so after a `guest_shutdown` checkpoint fails the host takes at most one more, at least 30 s later, and answers other requests without one. Because the guest chooses when to ask, its `guest_shutdown` checkpoint counts as the final memory check only if Firecracker exits within 30 s of it (init's 25 s flush bound plus unmount and reboot). A guest that keeps running longer and then goes down by itself gets `final_check: missed: the guest shut down before the final check` in `memory.json`, the same yellow line on the rail, and a `meta.json` note saying how many seconds it ran past its checkpoint; a guest still running at detach gets the detach checkpoint as usual.

Each memory snapshot resets the guest channel and the helper reconnects; nothing is lost, as it resends what the host has not confirmed. `guest.json` counts all reconnects in `reconnects`, and in `reconnects_after_checkpoint` those that followed a memory snapshot with no other reconnect in between (a checkpoint skipped before pausing the guest does not count). The other reconnects were not caused by the memory check and are worth a look.

At detach, the host asks the helper to sync the guest disk and send what it still holds, and waits up to 5 s (`Syncing guest disk`); `guest.json` (`sync_at_detach`) says `done`, `timed out` (also a `meta.json` note) or `not connected` (the guest was already gone, as after a shutdown, or the helper never connected). If the helper's last heartbeat is more than 15 s old at detach and the end of `console.log` shows `Kernel panic`, a `meta.json` note says the guest stopped responding.

### Memory check

The memory check looks for a sample that patched the guest kernel (a rootkit hooking the kernel's code or read-only data). It compares the kernel's memory with its state at login, using Firecracker's diff snapshots, and writes `memory.json`.

| `--memory-check` | When the guest is checked |
|---|---|
| `off` (default) | Never. No `memory.json`. |
| `end` | At login (the baseline) and once more when the session ends (detach or shutdown). |
| `every=N` | As `end`, plus about every N minutes while the session runs. Each interval is shortened by a random amount of up to 20 % (never lengthened), drawn again after every checkpoint, so the guest cannot predict the next one. |

**Cost.** Each checkpoint pauses the guest for a few seconds, keeps the changed pages in RAM until they are analysed, and a sample can notice the pause. The terminal does not respond while a checkpoint runs. With the check on, a kernel panic freezes the guest (`panic=0`) instead of rebooting it, so the evidence stays in memory; the default boot line is unchanged when the check is off.

**Reading the result.** The check prints a `Memory check` line per checkpoint:

- Green (`kernel unchanged`): kernel code and read-only data match login. Pages written in user space are counted but are not findings.
- Yellow:
  - `Memory check skipped: ...`: the check could not give a verdict (for example no free room for the snapshot).
  - `kernel self-patch at <symbol>+<offset> (N sites)`: the only changes in kernel code are the kernel's own patching, at the sites the pinned kernel image lists. A jump label site (static keys, both architectures) may only flip between a NOP and a jump to that site's own target. A static call site or trampoline (x86_64) may only hold a NOP, a padded `ret`, `xor %eax,%eax`, or a call or jump to the start of a kernel function. Fuuin finds the sites in the image itself (the `__jump_table` array, and on x86_64 the static call list in the vmlinux symbol table) and records how many in `patch_sites`. The same change anywhere else is red. It is still shown, not passed as green: a guest with kernel write could flip a static key or retarget a static call to another function.
  - `kernel unchanged since <checkpoint> · an earlier snapshot was lost`: no change was found, but an earlier checkpoint failed after the guest was paused, so pages written before it may never have been compared (`tracking_gap` in `memory.json`).
  - No symbol map: changes inside the kernel image span are reported without regions.
- Red (`kernel code modified at <symbol>+<offset>`): kernel code or read-only data differs from login in any other way, including a branch flipped to a target outside kernel code or a branch retargeted to another branch.

**Limits.** The check compares the kernel as it is at each checkpoint. A change made and undone between two checkpoints leaves no finding, but the page it was in was written and holds its login bytes again: it is listed in `restored`, and any restored page makes "Kernel code was changed" noted rather than clear (the kernel's own patching can also toggle a site and back, so it is not red). A page written since the previous checkpoint that holds the same bytes as then is listed too, even when another change on it still differs from login (a lasting self-patch, say). Such a change goes unseen only when the same page also gets a new difference before the same checkpoint, which is then reported in its own right. The guest can tell that a checkpoint just ran, as every snapshot resets the helper's channel and a paused VM shows in its clock; this is accepted, and the random interval and the `restored` list are what keep that knowledge from hiding a patch. A page with more than 64 modified runs is reported as one `modified` finding from its first changed byte to its last, so a rewritten page does not fill the findings.

**A missed final check.** If the guest shuts down before the final checkpoint can run, `final_check` says `missed: the guest shut down before the final check`, and the earlier checkpoints stand. A session killed before then keeps that value on disk. A final check that was skipped (for example for lack of snapshot space) in a session that ended normally makes the "Final memory check was missed" sign noted, and any checkpoint skipped after the last compared one makes "Kernel code was changed" noted rather than clear.

**`memory.json`**:

| Field | Meaning |
|---|---|
| `mode` | `end`, `every=N` or `off`. |
| `symbols` | The kernel symbol map used, or `null` when there was none. |
| `final_check` | `done`, or the `missed: ...` reason (also when the final checkpoint was skipped). |
| `tracking_gap` | `true` when a checkpoint after login failed once the guest was paused (running out of snapshot space included, which a guest can force): its pages may never have been analysed, so later "unchanged" lines are yellow and the "Kernel code was changed" sign is noted, not clear. |
| `patch_sites` | How many jump label and static call sites the self-patch class was checked against (`{"jump_labels": N, "static_calls": N}`), or `null` when the image's sites were not found and a self-patch is only an instruction pattern. |
| `skipped` | Present only when the check did not run at all (for example on a piped console): the reason, with no checkpoints. |
| `checkpoints[].trigger` | `login`, `interval`, `detach`, `shutdown` (a typed shutdown command) or `guest_shutdown` (the guest helper asked, from init's shutdown path). |
| `checkpoints[].pages` | Pages written since the previous checkpoint, by region. |
| `checkpoints[].kernel_modified` | Kernel code or read-only data differs from login (self-patches excepted). |
| `checkpoints[].findings[].class` | `modified` (red), or `self_patch` (yellow): a change at a listed patch site, as above. |
| `checkpoints[].findings` | Every difference from login now (cumulative), the first 500 by address, then one `… and N more` entry whose class is the worst of those cut. |
| `checkpoints[].restored` | Kernel code or rodata pages put back: back to their login bytes after being in the previous checkpoint's findings or written since it, or written since it and holding the same bytes as at the previous checkpoint (written and put back between two checkpoints, even on a page that still differs from login). |
| `checkpoints[].skipped` | Why the checkpoint did not run, or `null`. |

## Report

At the end of every sandbox run Fuuin reads the session folder and writes two files into it:

- **`report.html`**: one self-contained page. Open it in any browser; it needs no server and loads nothing from the network. It has a dark theme. The evidence files are embedded in it (`console.log` up to its first 4 MiB, the packet captures by name and size only; `kallsyms.txt` is compared with the built-in kernel map, not embedded), so the page alone is enough to read the session. Long tables are cut to their first rows (5,000 connections, 5,000 DNS queries, 20,000 disk changes, 20,000 command lines, 500 findings per memory checkpoint, 20,000 lines of each of `processes.jsonl`, `file_events.jsonl` and `syscalls.jsonl`, the sample's own process and file lines first, and at most 16 MiB of each of those three, since the guest writes them) with a note naming the file that holds the rest; the signs still read every row.
- **`report.json`**: the same summary and signs, for scripts.

When the run ends, the rail shows `Report: <folder>/report.html` and the summary in one sentence, for example `3 signs fired, 2 checks did not run`. A report is also written after an unexpected end. Neither file is evidence: both are derived from the evidence after the session, and `meta.json` does not list them.

### Signs and the summary

A sign is a rule over the evidence. The report lists every sign, fired or not, so you can see what was checked: `fired`, `clear` (checked, nothing found), `noted` (shown for context, not counted as fired) or `not_checked` (the file was missing or unreadable; the note says why).

The report does not score a session and gives no verdict. A fired sign says what was seen, not that the sample is malicious: a harmless script that pings a host fires the network signs too. The summary only counts the signs that fired and the checks that did not run, and `report.json` carries it as `summary` (`fired`, `not_run`, `inconclusive`, `text`). Read the fired signs and their evidence and judge the sample yourself.

**Inconclusive** means no sign fired and nothing showed the sample running: no command mentioned `/sample` or the sample's name (a command with `"source": "shown"` in `commands.jsonl` does not count, since the guest drew it), and `processes.jsonl` shows no process running the sample. A dormant sample is not a clean one: run it, then read the report. Listing `/sample` counts as running it, since the command check only reads the transcript; a sample started some other way counts once the guest helper reports its process. Once any sign fires, the summary is no longer Inconclusive, whether or not the sample was seen to run.

The twenty-eight signs, by section. The sixteen marked `guest-reported` come from the guest helper's files; the rest are host-observed, except "Flagged by VirusTotal".

| Sign | Fires when | ATT&CK |
|---|---|---|
| **Memory** | | |
| Kernel code was changed | the last memory checkpoint found kernel code or read-only data changed (noted when a kernel page was written and put back to its login bytes) | T1014 |
| Kernel self-patches only | every memory finding is a kernel self-patch (only ever noted) | T1014 |
| Final memory check was missed | the final memory check was missed and the session ended unexpectedly | T1529 |
| **Session** | | |
| Session ended unexpectedly | `meta.json` records an unexpected end | T1529 when the guest exited |
| **Network** | | |
| Tried to reach the outside | the guest tried a destination outside the sandbox, network on or off | T1071 |
| Looked up DNS names | the guest made any DNS query | T1071.004 |
| **Disk** | | |
| Added a persistence hook | a cron, systemd, init, `ld.so.preload`, SSH key, shell profile or account file was added or changed | T1053.003, T1543.002, T1037, T1574.006, T1098.004, T1546.004 or T1136.001, by path |
| Changed system programs | a file under `/bin`, `/sbin`, `/usr/bin`, `/usr/sbin`, `/usr/local/bin`, `/usr/local/sbin`, `/lib*`, `/usr/lib*` or `/boot` was added or changed | T1554 |
| Dropped new executables | an executable file was added elsewhere | T1105 |
| Created hidden files | a path with a component starting with `.` was added (shell dotfiles count as persistence instead) | T1564.001 |
| Deleted or emptied logs | a file under `/var/log` was deleted, or is smaller than it was (truncated in place) | T1070.002 |
| **VirusTotal** | | |
| Flagged by VirusTotal | engines flag the sample: 5 or more malicious, 1 to 4 malicious, or suspicious only | none |
| **Processes** | | |
| Spawned a shell or interpreter · `guest-reported` | a process in the sample's tree runs a shell (`sh`, `ash`, `dash`, `bash`, `zsh`, `ksh`, or `busybox` as one) or an interpreter (`python*`, `perl`, `ruby`, `php`, `node`, `lua*`, `tclsh`, `awk`, `gawk`), by the name in `cmd[0]` or `exe`; a sample that is itself a script counts | T1059.004, plus T1059.006 when a Python ran |
| Started many processes · `guest-reported` | the sample's tree has 10 or more processes or is 4 or more deep; the detail gives the count, the depth and how many were still running at the end | none |
| Gained root · `guest-reported` | a process in the sample's tree changed its uid to 0 from a known uid that was not 0 (noted when the previous uid is unknown) | T1548 |
| **File events** | | |
| Wrote to a persistence location (guest-reported) | a process in the sample's tree created, changed, renamed onto or changed the attributes of a path that "Added a persistence hook" watches | the same techniques as "Added a persistence hook", by path |
| Deleted its own file · `guest-reported` | a process in the sample's tree deleted, or renamed away, a file under `/sample/` or a program the tree ran | T1070.004 |
| **Syscalls** | | |
| Traced or wrote another process · `guest-reported` | any `ptrace` or `process_vm_writev`; the detail says when all of them failed | T1055.008 |
| Tried to load a kernel module · `guest-reported` | any `init_module` or `finit_module` (the pinned kernel has no module support, so they fail) | T1547.006 |
| Mounted or unmounted filesystems · `guest-reported` | any `mount` or `umount2` | none |
| Opened raw or packet sockets · `guest-reported` | a `socket` call for `AF_PACKET` or of type `SOCK_RAW` | T1040 |
| Used kernel-facing calls · `guest-reported` | any `bpf`, `perf_event_open`, `kexec_load` or `reboot`; the detail names which, and how many succeeded | T1529 when a `reboot` succeeded, else none |
| Ran code from memory · `guest-reported` | any `memfd_create`, or else any `mprotect` that makes memory executable | T1620 |
| Tried to connect out (guest-reported) | a `connect` or `sendto` to an IPv4 or IPv6 address outside the sandbox; it also counts attempts that never became a packet, while "Tried to reach the outside" covers what reached the wire | T1071 |
| **Memory** (guest kernel) | | |
| Guest kernel symbols differ from the pinned kernel · `guest-reported` | `kallsyms.txt` lists code symbols missing or moved against the built-in kernel map, with the detail `N of 42,682 code symbols missing or moved (M moved)` and an example; from a dump that is not whole, only a moved symbol fires it (noted when none moved, when every address is zero, or when the text is not a kallsyms table) | T1014 |
| **Guest channel** | | |
| Guest helper stopped reporting · `guest-reported` | the session was detached (or stopped by a signal, or its end is not recorded, which is judged like a detach), and the helper had disconnected and was gone by the sync at detach (noted when it was still connected but did not answer the sync, or never connected; clear when the guest shut down or Firecracker exited with an error, which close the channel themselves) | T1562.001 |
| Guest audit or channel was tampered with · `guest-reported` | `guest.json` records a tamper entry other than an unauthenticated connection, or an audit tamper event (the guest's audit settings being changed); noted when connections only failed to authenticate, which is all an `unauthenticated connection at …` entry records: a restarted helper cannot authenticate again | T1562.006 |
| Guest trace has holes · `guest-reported` | lines were dropped, capped, never arrived or were unreadable, the helper reported an overflow, syscall events were lost in the guest, a stream's capture could not start (`unavailable`), the x86_64 guest kernel refused the 32-bit syscall rules (`compat_unavailable`), or the sync at detach timed out; the detail sums them. Fires when `processes.jsonl`, `file_events.jsonl` or `syscalls.jsonl` reached its cap and lost lines between head and tail, since any guest process can flood a stream to hide what follows; otherwise only noted | T1562.006 |

An evidence file over 256 MiB is not read: a too-large `connections.json` or `dns.json` fires its network sign anyway (that much traffic is itself activity), a too-large `filesystem.json` leaves the disk signs not checked, and when nothing fired because of it the summary is Inconclusive.

If only the login checkpoint was taken (with `--memory-check end`, the guest died before the final check), the kernel signs are not checked: the login checkpoint is the baseline and nothing was compared against it.

A session with the memory check on that dies fires both "Final memory check was missed" and "Session ended unexpectedly": two mediums, High. The same end with the check off is Medium.

**Guest housekeeping is not counted.** The guest's own boot and your shell history change a few files in every session. The disk signs skip these paths, and the page lists them:

`/etc/localtime`, `/etc/timezone`, `/etc/resolv.conf`, `/etc/hostname`, `/etc/machine-id`, anything under `/run`, anything under `/var/log`, and `.ash_history`, `.bash_history`, `.sh_history` or `.lesshst` directly in `/root` or a home directory under `/home`.

An executable file that was added or changed is never skipped, wherever it is and whatever it is called. Under `/var/log`, a deleted log and a log that shrank still count ("Deleted or emptied logs"). Nothing else is skipped: a persistence hit under `/etc` is still a hit.

When `filesystem.json` lists `skipped` paths, a disk sign that found nothing is not checked rather than clear, with a note naming them: what it looks for may sit in a directory that could not be read.

**Trust.** Each sign says where its evidence came from, and the tier is on every card: `host-observed`, `virustotal` ("Flagged by VirusTotal") or `guest-reported` (the sixteen signs over the guest helper's files). Guest-reported signs are listed with the others, but the guest wrote their evidence, so weigh them accordingly: a sample running as root can lie to the helper or silence it. The channel signs say when it was silenced: "Guest helper stopped reporting" when the helper disconnected and did not come back, "Guest audit or channel was tampered with" when `guest.json` records tampering, and "Guest trace has holes" when lines are missing. When a guest file is missing, its signs are not checked and the coverage list says why: `not written: no guest helper evidence in this session` (no `guest.json` either, as in a session from before the helper), the helper's absence reason as `guest.json` records it (`the helper never connected`, or the setup failure), `the helper sent no <stream> lines` (it was connected but sent none), or `not written` (lines were sent but the file was lost, which is unexpected). A session from before the helper therefore counts 16 more checks that did not run (the guest checks, each with that first note); its band is unchanged.

### `--report` and `virustotal.json`

`fuuin --report <folder>` writes the report for a saved session folder again and prints the path of `report.html`. The folder can be anywhere, as long as it holds a `meta.json`.

```sh
fuuin --report ~/.config/fuuin/sessions/fuuin_hello-elf_2026-11-21_14-02-11
open "$(fuuin --report "$(fuuin --sessions | head -n1)")"   # macOS
```

`virustotal.json` appears only after a guided check of the same file (same SHA-256) in the same run, in either order: check then sandbox, or sandbox then check. Fuuin then writes it and rewrites the report. It is written also when VirusTotal has never seen the file; the report shows that as "not known to VirusTotal", not as a check that did not run. Plain `--check` and `--sandbox` runs never write it.

## Past sessions

In guided mode, `Past sessions` lists the session folders, newest first. Choosing one leaves Fuuin and opens your shell (`$SHELL`) inside that folder, with `FUUIN_SESSION` set to its path; type `exit` to return to where you started. After a sandbox run, `Go to the session folder` under "What next?" does the same for the run that just ended.

```sh
fuuin --sessions      # session folder paths, newest first, one per line
fuuin --session-dir   # the sessions folder itself
cd "$(fuuin --sessions | head -n1)"
fuuin --report "$(fuuin --sessions | head -n1)"   # rewrite the newest session's report
```

## Usage

### Guided mode

Run `fuuin` with no arguments in a terminal for a guided menu: check a file, sandbox a file, or run a health check. Drop a file from Finder onto the window (or type a path; pick a suggestion with the arrow keys and Tab) when it asks "Which file?". The VirusTotal key, if you type it there, is kept in memory for that run only and never written to disk.

- Flags pre-answer the questions: `fuuin --sandbox ./sample --no-net` skips straight past those steps, and the root password is still asked (hidden, twice) unless `--root-password-file` or `--root-password` is given.
- `--verbose` (or answering Yes to "Show full setup details?") shows the Lima setup output and the guest's boot log; by default each step is one line.
- Esc goes back or leaves; leaving at the first question exits 0, otherwise the exit code is that of the last action.
- Guided mode is used only when both stdin and stdout are terminals. Piped output, `--json`, `NO_COLOR` or `FUUIN_PLAIN=1` give exactly the plain, scriptable output described below, with no menu.

Hash check (a free VirusTotal key is needed; get one from your VirusTotal profile):

```sh
export FUUIN_VT_API_KEY=your-key
fuuin --check ./suspicious.bin
fuuin --check ./suspicious.bin --json        # one JSON line, for scripts
fuuin --check ./suspicious.bin --vt-key-file ~/.vt-key   # key read from a file (- reads piped stdin)
```

Prefer the environment variable, the hidden prompt in guided mode, or `--vt-key-file` (keep that file private, for example `chmod 600`, as Fuuin warns when other users can read it). `--vt-key KEY` still works but is discouraged: a key on the command line is visible to other local users in `ps` for as long as `fuuin` runs, and it stays in your shell history.

Sandbox:

```sh
fuuin --sandbox ./sample.elf                 # asks about network and root password
fuuin --sandbox ./sample.elf --no-net        # no internet for the guest
fuuin --sandbox ./sample.elf --net --lived-in --cpus 4 --mem 4G
fuuin --doctor                               # check that this host can run the sandbox
```

Sandbox flags:

| Flag | Meaning |
|---|---|
| `--net` / `--no-net` | Give the guest internet access, or none. If neither is given you are asked; the default is no. With `--no-net` the guest still sees a configured network interface, but connections fail at the host. |
| `--root-password-file FILE` | Read the guest root password, a single line, from `FILE`, or from stdin with `-`. Keeps it off the command line. `-` must be a pipe: a terminal on stdin is refused, since it would show what you type. |
| `--root-password PW` | Guest root password. Discouraged: **visible in local `ps` and your shell history**. Leave it out and you are prompted (hidden, asked twice), or use `--root-password-file`. Either way the sample can see the password inside the guest, so never reuse a real one. |
| `--user NAME`, `--hostname NAME` | Override the console user and hostname. Otherwise they are picked at random from server-style names. |
| `--lived-in` | Apply the opt-in persona pack: shell history, logs spanning months, login records, aged file timestamps, and a believable amount of used disk. Downloaded on first use. |
| `--cpus N`, `--mem SIZE`, `--disk SIZE` | MicroVM resources (`2G`, `2048M`). Defaults: 2 vCPUs and 2 GiB, or 4 and 4 GiB on hosts with 8+ cores and 16+ GiB; disk 16 GiB (sparse, so it costs RAM only as the guest writes, and cut to what the session's RAM can hold; see Memory below). |

Inside the console, detach (ending the session) with `Ctrl-]` pressed three times within two seconds. When the console opens, fuuin prints a random `Session mark` for that session, and its own end of the console (`Console closed by fuuin, session mark ...`) repeats it. The guest can draw anything on your terminal, including a fake end screen or a fake host prompt, but it never sees the mark: until you see your mark again you are still typing into the guest, so never type a host password there. Typed and pasted input waits in a queue while the guest reads it. If the guest stops reading its input, typed bytes beyond 16 MiB are dropped (fuuin says so once, and the closing line gives the count), and `Ctrl-]` still works. When the locale of the shell you run `fuuin` from (`LC_ALL`, `LC_CTYPE`, `LANG`) is not UTF-8, guest characters outside ASCII are shown as `?`, so no 8-bit control byte can reach the terminal. Analysis tools (`strace`, `ltrace`, `tcpdump`, ...) are kept off the normal PATH; run `devtools` in the guest shell to enable them.

**Memory.** The session's RAM budget is the host's available RAM (`MemAvailable`, so memory other programs already use is not counted twice) minus the MicroVM's RAM minus headroom (1 GiB inside the Lima VM on macOS, 2 GiB on native Linux). With `--memory-check`, the snapshot space comes out of that budget too, at most half of it, and always leaves the session enough for a 1 GiB guest disk; when there is not enough for both, the memory check is skipped with a note. The guest's disk is cut to the session's share of the budget minus 512 MiB, in whole GiB, and a note says so when that is less than `--disk`. If the guest writes more than its share, it sees a full disk. Firecracker also runs in a cgroup whose memory limit is the guest's RAM plus the session budget plus 256 MiB, with no swap (where the kernel accounts for swap), a cap on its number of tasks, at most 1024 open files and no file larger than the session can hold, so the session cannot take more RAM than it was given even if the code in it escapes the VM. A host without the cgroup v2 memory or pids controller runs without that limit, and the session's notes say so. Sandbox mode wants about 16 GiB of RAM on a Mac; hash mode has no such requirement.

**Firecracker's jail.** The jailer runs Firecracker as uid and gid 60500, in its own PID namespace, so code that escapes Firecracker sees no other process on the host to signal or trace, not even another session's Firecracker. That uid must be Fuuin's alone: a session refuses to start when a user or group with id 60500 exists (in `/etc/passwd` or through LDAP, SSSD or anything else `nsswitch.conf` lists; the ids are looked up with the host's own `getent`, so a host without `getent` refuses to start a session), or when a live process other than Fuuin's own Firecracker runs with it. `fuuin --doctor` checks the same ("Jail uid/gid 60500 unused").

## Scope: what the sandbox can run

Any file can be put in the sandbox; it appears read-only at `/sample/` inside the guest. What can actually *run* there is set by the guest, which is Linux with the host's CPU architecture: **Linux ELF binaries of the host architecture**, plus shell scripts and whatever else the guest's interpreters can run. Other files (documents, archives, ...) can still be opened and inspected with the guest's tools. The guest is arm64 on Apple Silicon and on aarch64 Linux, and x86-64 on x86-64 Linux (natively or inside WSL2 on Windows 11). **Windows malware (PE files) never runs.** An x86-64 Linux sample will not run on an Apple Silicon Mac, and an arm64 sample will not run on an x86-64 host. Hash mode works for any file type.

## Install

### macOS (Apple Silicon M3 or newer, macOS 15+)

Nested virtualization is needed for the MicroVM, so Intel Macs and M1/M2 are not supported for sandbox mode. Needs Homebrew and a Rust toolchain.

```sh
scripts/install-macos.sh
```

This installs Lima if missing, creates a Lima VM named `fuuin` (Ubuntu 24.04, **no host mounts**, so the VM cannot see your files), installs pinned and checksum-verified Firecracker and jailer in it, builds the runner there, builds the macOS `fuuin` into `~/.local/bin`, and runs `fuuin --doctor`. It is safe to rerun. Rerunning it on an existing VM also brings the VM's isolation settings up to date (see below) and installs `tcpdump` there, which session evidence needs (new VMs get it at creation).

**How the Lima VM is kept apart from the Mac.** The VM is the second wall behind Firecracker, so it is set up to give code that escaped Firecracker as little as possible:

- No folder of the Mac is mounted, no SSH agent or X11 display is forwarded, and nothing is copied from the VM to the Mac.
- No port is forwarded. By default Lima forwards every TCP and UDP port opened in a VM to the Mac's `127.0.0.1`; `lima/fuuin.yaml` ignores all of them. `limactl shell` and `limactl copy` use Lima's SSH port, which these rules do not touch.
- Lima merges `~/.lima/_config/default.yaml` and `override.yaml` into every instance, and a VM made from an older `lima/fuuin.yaml` keeps its old settings. So the installer reads the settings back from Lima (`fuuin __harden-lima`), rewrites them in the instance when they are open, restarting the VM once, and fails when a global Lima file keeps a setting open. Every sandbox run checks the same settings and refuses to start when one is open, and `fuuin --doctor` shows them as "Lima VM kept apart from the Mac".
- Before every session the runner puts a rule first in the VM's firewall that drops every packet sent by the jailer's user (uid 60500), which Firecracker runs as. Firecracker needs no sockets of its own, so code that escaped Firecracker and the jailer cannot reach the internet, your LAN or the Mac's loopback (Lima's `192.168.5.2`). The same rule is set on Linux and WSL2 hosts.

What this does not cover: code that becomes root in the VM after escaping can remove the firewall rule and reach services that listen only on the Mac's `127.0.0.1` through `192.168.5.2`. The port forward rules are applied by Lima on the Mac and stay in force.

The Lima VM is the Linux host, not the sandbox. Fuuin starts it when needed and leaves it running between sessions. Stop it with:

```sh
limactl stop fuuin
```

### Linux (KVM)

Needs `/dev/kvm` readable and writable by you (join the `kvm` group if not), `sudo`, `curl`, and a Rust toolchain unless you use `--release`, which needs the GitHub CLI (`gh`) logged in instead (see below). The runner also needs `iptables`, `iproute2`, `e2fsprogs` (1.47.0 or newer, for the disk comparison), `tcpdump` and `util-linux`, found in `/usr/sbin`, `/usr/bin`, `/sbin` or `/bin` (the runner searches only those, and `fuuin --doctor` checks the same places); the installer adds them with your distribution's package manager (apt, pacman, dnf, zypper or apk), and stops with the package names if it does not recognise the distribution.

```sh
scripts/install-linux.sh             # builds fuuin from source
scripts/install-linux.sh --release   # or download the prebuilt release binary
scripts/install-linux.sh --dry-run   # show the plan, change nothing
```

This installs the packages above if any of their tools are missing, pinned Firecracker and jailer v1.18.0 into `/usr/local/bin` (SHA-256 verified), installs `fuuin` there, and runs `fuuin --doctor`. It is safe to rerun; rerunning an existing install adds `tcpdump`. On Linux there is no Lima layer: `fuuin --sandbox` runs the runner under `sudo` on the same machine, which the jailer needs.

**Release binary checks.** `--release` installs the version in the `Cargo.toml` next to the script, or the one given with `--version X.Y.Z`. Run on its own, without a checkout, the script needs `--version`: it does not install whatever the latest release happens to be, and it prints the latest version for you to pass. The download is checked against the release's `SHA256SUMS`, and then against its build provenance attestation with `gh attestation verify` (it must have been built by this repository's `release.yml` for that tag), so `--release` needs the GitHub CLI (`gh`) installed and logged in to github.com (`gh auth login`). A checksum file from the same release cannot catch a release whose files were replaced, so the script fails closed: a binary that fails the attestation check is not installed, and when the check cannot run (no `gh`, or `gh` not logged in) the install stops before anything is changed. Releases up to v0.6.0 carry no attestation, so the script refuses them too. Build those from source, or pass `--skip-provenance` to install after the `SHA256SUMS` check alone; the script then warns that the provenance was not verified.

**Forwarding and firewall.** A `--net` session needs IPv4 forwarding. If it is off, Fuuin asks first (`Allow IPv4 forwarding on this host for this session? It is turned off again when the session ends.`; the default is No, which stops the run); it is not asked with `--no-net`, or when forwarding is already on. Without a terminal to ask on, the run goes ahead and prints a note. Fuuin puts its own rules for the session's tap above UFW's, so a `--net` run works with UFW's `DEFAULT_FORWARD_POLICY="DROP"` and prints a note; leave that policy as it is. Those rules forward only packets the guest sends from its own address out of the host's default interface and their replies, refuse new connections toward the guest, and drop anything for the host itself, private, link-local, CGNAT and loopback ranges and the other IANA special-purpose ranges (for example `198.18.0.0/15`, which fake-IP proxies use), except DNS to the guest's nameserver. That nameserver is the first one in the host's `/etc/resolv.conf` that is neither loopback nor one of the host's own addresses (so WSL2's DNS tunnel at `10.255.255.254` is skipped), else `1.1.1.1`. The first of these drops sit in the `raw` table, which Docker does not reorder. A firewall reload or flush still removes them: `firewall-cmd --reload` with firewalld's iptables backend flushes every table, and so does `iptables -F`. Fuuin therefore checks the session's rules every few seconds while it runs. If one is gone, it stops the VM, and the session's notes (`meta.json`) say that isolation was lost. `fuuin --doctor` also lists any missing package with the exact install command for your distribution.

**Architecture note.** Guest artifacts exist for aarch64 (release `guest-v3`) and x86_64 (release `guest-x86_64-v3`). The guest runs on the host's architecture: the first `--sandbox` run downloads the kernel, rootfs and persona pack for the host and checks their size and SHA-256 against the values built into `fuuin`. The syscall trace names the calls of that architecture (see [Guest-reported evidence](#guest-reported-evidence)), and `guest.json` and `meta.json` record it as `arch`.

**Downloads.** The prebuilt binary (`--release`) and the guest artifacts are fetched over public HTTPS with `curl`, so the downloads need no GitHub login, but the repository must be public. Verifying the prebuilt binary's provenance does use `gh`, logged in, as described above. For an offline or private setup, set `FUUIN_ASSET_DIR` to a directory holding the kernel, rootfs and persona files (the kernel symbol map for the memory check is compiled into the binary and is never downloaded). On macOS the runner runs inside the Lima VM, so the path must name a directory inside the VM; the front forwards the variable set on the Mac, and accepts only an absolute path of letters, digits, `.`, `_`, `/` and `-`.

**Status of the native Linux path.** The native path on x86_64 is exercised by the `x86 guest` workflow (`.github/workflows/x86-guest.yml`, on a GitHub hosted runner with `/dev/kvm`) and by `scripts/verify-x86.sh`, which runs the boot and end to end tests and one real session on a fresh x86_64 Linux machine with KVM and checks the evidence it leaves. The macOS path has been exercised against a live Lima VM. It was run on an x86_64 laptop with KVM on 2026-11-30: the end to end suite passed, and the boot suite passed except for the test that needs a public DNS server, which that network blocked. The same holds for a WSL2 distro on Windows 11, tested the same day. The x86_64 kernel symbol map was generated there (twice, with identical results) and is compiled into the binary.

### Windows 11 (WSL2)

On Windows, Fuuin runs inside a WSL2 distro as a Linux program, not as a Windows program. The Linux (KVM) section above applies inside the distro, with these differences:

- Nested virtualization gives the distro its `/dev/kvm`. Windows 11 has it on by default. Windows 10 needs `nestedVirtualization=true` under `[wsl2]` in `%UserProfile%\.wslconfig`, then `wsl --shutdown` from Windows and a fresh start of the distro.
- `/dev/kvm` must exist inside the distro and be readable and writable by you. WSL2 distros usually have no `kvm` group and no udev. Create the group rather than opening `/dev/kvm` to every user: `sudo groupadd -f kvm`, `sudo usermod -aG kvm $USER`, `sudo chgrp kvm /dev/kvm` and `sudo chmod 660 /dev/kvm`, then open a new shell. To keep it across restarts add `command = chgrp kvm /dev/kvm && chmod 660 /dev/kvm` under `[boot]` in `/etc/wsl.conf`. `fuuin --doctor` detects WSL2 and prints these hints when `/dev/kvm` is missing or not accessible.
- `scripts/install-linux.sh` is the install path, run inside the distro. It builds `fuuin`, installs Firecracker and jailer and the runner's packages, and runs `fuuin --doctor`.
- WSL2 mounts the Windows drives (`/mnt/c` and so on) open to every user in the distro, so code that escaped Firecracker as the jailer's user could read and change your Windows files and start Windows programs from them. The installer closes them to other users: it sets `umask=077` in the `[automount]` options of `/etc/wsl.conf`, keeps your other options and saves the old file as `/etc/wsl.conf.fuuin-bak`. Run `wsl --shutdown` from Windows and open the distro again for it to take effect. `fuuin --doctor` checks the mounted drives ("Windows drives private to your user"). Pass `--no-wsl-harden` to leave `/etc/wsl.conf` alone.
- Windows interop stays on, so you can still start Windows programs from the distro. Closing the drives keeps the jailer's user away from the program files on them, but interop itself is a way from the distro into Windows that Fuuin does not test. To close it for certain, set `enabled = false` under `[interop]` in `/etc/wsl.conf`.
- WSL2 has no second VM of Fuuin's own, as Lima is on macOS. The distro is the Linux host, shared with whatever else you run in it, so treat it like a native Linux host and keep its own services off.
- Swap is on by default in WSL2, so the swap caveat in the trust section applies: disable it with `swap=0` under `[wsl2]` in `.wslconfig`, or accept that session pages can reach the Windows swap file.
- Mirrored networking mode (`networkingMode=mirrored` in `.wslconfig`) is untested. The default NAT mode is what the native Linux path expects.
- Tested on 2026-11-30 on Windows 11 with an Ubuntu WSL2 distro in the default NAT mode: `scripts/verify-x86.sh` installed Fuuin, generated the same kernel symbol map as a native Linux host, and the end to end suite passed.

## Anti-evasion posture, and its limits

Some samples check whether they are in a sandbox and go dormant. Fuuin makes the guest look like a boring small cloud server that has been in service a while: an ordinary random console user and hostname (never `analyst`, `sandbox`, `fuuin`, ...), analysis tools off the normal PATH, the host's real timezone and clock, an always-configured network interface, a real-vendor MAC address, a fresh machine-id per session, and (with `--lived-in`) history, logs and file ages.

**Honest limits.** Fuuin does not and cannot fully hide the sandbox:

- **Uptime is seconds after boot** and cannot be faked cleanly. A sample that waits for a machine that has been up for days will notice.
- **A traced process can see that it is traced** (`TracerPid` in `/proc/self/status`). Running a sample under `strace` is visible to it.
- **The guest is detectably a KVM virtual machine**: the hypervisor flag, DMI strings, boot log and missing PCI bus all say so. Fuuin does not try to hide this; for Linux malware it matters little, since most Linux targets are cloud VMs.
- A sample run as root can inspect anything in the guest.
- `--root-password` is visible in local `ps` and shell history. Prefer the prompt or `--root-password-file`.
- **The sample sees the guest root password.** It is set inside the guest, where a sample running as root can read its hash or capture it when you type it for `su`. Use a throwaway password, never one you use anywhere else.
- **The sample sees your timezone.** The guest uses the host's real timezone so it looks lived in, which tells a sample roughly where you are, and with `--net` it can send that out. This is by design.

Treat a sample that does nothing as inconclusive, not as clean. A sample you run with `--net` talks to the internet from your connection.

## Publishing a release

There are two kinds of release, and they are published differently.

**Fuuin binaries (`vX.Y.Z`), automated.** Set `version` in `Cargo.toml`, merge to `main`, then push a matching tag:

```sh
git tag -s v0.1.0 -m "Fuuin v0.1.0"
git push origin v0.1.0
```

The `Release` workflow checks that the tag matches `Cargo.toml`, runs the full CI (fmt, clippy, test, builds), and publishes a GitHub Release with `fuuin-linux-x86_64`, `fuuin-linux-aarch64`, `fuuin-macos-aarch64` and their `SHA256SUMS`, plus a signed build provenance attestation for each binary (`actions/attest-build-provenance`). `scripts/install-linux.sh --release` downloads from it and verifies the attestation. Check a binary by hand with `gh attestation verify fuuin-linux-x86_64 --repo Balen-Dev/fuuin`.

The build is pinned: every third-party action is referenced by full commit SHA (Dependabot proposes updates), `rust-toolchain.toml` names an exact Rust version that the workflows install too, the builds run with `--locked`, and `Cross.toml` pins the cross images by digest. To move to a new Rust version, change `rust-toolchain.toml` and the `toolchain:` lines in the workflows together.

**Guest artifacts (`guest-vN` and `guest-x86_64-vN`), by hand.** The kernel, rootfs and persona pack are built locally (they need Docker) and change rarely. Each architecture has its own release series: the runner downloads from the release named by the host architecture's manifest in `src/sandbox/runner/assets.rs` (`guest-v3` for aarch64, `guest-x86_64-v3` for x86_64) and uses each file only if its size and SHA-256 match the values embedded there. The kernel symbol maps for the memory check are not release artifacts: `guest/make-kernel-symbols.sh` (aarch64, on the Mac) and `guest/make-kernel-symbols-x86.sh` (x86_64, on an x86_64 Linux host with KVM) write them to `guest/kernel-symbols-<arch>.txt`, which are committed and compiled into every build (`MAP_AARCH64` and `MAP_X86_64` in `src/sandbox/runner/evidence/memory/symbols.rs`, each checked against its pinned checksum by a unit test). A new kernel needs a new map. To publish the three downloaded artifacts of one architecture:

```sh
(cd guest/out && shasum -a 256 -c SHA256SUMS)   # must match the checksums in assets.rs
gh release create guest-v3 guest/out/vmlinux-aarch64 guest/out/rootfs-aarch64.ext4 \
  guest/out/persona-aarch64.tar guest/out/SHA256SUMS \
  --target <full 40-hex commit id> --title "Guest artifacts v3" \
  --notes "Guest kernel, rootfs (with the sysmond helper) and persona pack for aarch64." --latest=false
```

For x86_64 the tag is `guest-x86_64-v3`, the files are `vmlinux-x86_64`, `rootfs-x86_64.ext4` and `persona-x86_64.tar`, and the `SHA256SUMS` in the release should list only that architecture's three files. The target is the full commit id the image was built from (GitHub rejects a short id), and that commit must already be pushed.

A rebuilt guest changes its checksums, so it ships as a new tag (`guest-v4` or `guest-x86_64-v4` next) together with a Fuuin release whose `assets.rs` carries the new tag and checksums. Never replace files in an existing guest release: binaries already in use would reject them.

## License

Dual-licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option, as stated in `Cargo.toml`.
