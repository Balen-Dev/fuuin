# Fuuin design

Date: 2026-10-24
Status: draft, awaiting approval
Author: Balen Abdalla, with Claude

## Intent

Fuuin ("seal" in Japanese) is a privacy-first, local, open-source malware
analysis CLI. It is the Capstone II implementation of the Capstone I design
report (`report/balen_abdalla_fuuin_final_report.pdf`).

Two modes:

1. **Hash check.** Compute the SHA-256 of a file locally and look it up on
   VirusTotal. Only the hash leaves the machine, never the file.
2. **Sandbox.** Boot a Firecracker MicroVM, attach the file as a read-only
   disk, hand the analyst an interactive shell over the serial console, and
   destroy everything on exit.

The why: existing tools are either expensive black boxes (WildFire), publish
your samples (ANY.RUN free tier), or are dead and heavy (Cuckoo). Fuuin is
free, local, interactive, and ephemeral.

## Goals

- Hash check works on macOS and Linux with no setup beyond a VirusTotal key.
- Sandbox works on macOS (Apple Silicon, via Lima) and Linux (native KVM).
- The analyst gets a real root shell inside the MicroVM with analysis tools
  preinstalled.
- Nothing about the sample, the lookup, or the session is written to a
  physical disk by Fuuin. Sessions live entirely in RAM. The only thing on
  disk is the cached guest kernel and root filesystem, which are Fuuin's own
  release artifacts, not user data.
- The CLI feels polished: clear prompts, spinners, coloured status panels,
  helpful error messages that say what to do next.
- Firecracker always runs under its jailer.

## Non-goals (for this capstone)

- Windows host support. The architecture allows it later via WSL2, which
  exposes KVM, but no Windows work is done now.
- Running Windows malware. Firecracker boots Linux guests only.
- Automated behavioural reports. Fuuin gives the analyst a shell, not a
  verdict.
- A GUI or web interface.
- Intel Macs. Lima's nested virtualization needs Apple Silicon (M3 or newer,
  macOS 15 or newer).

## Anti-goals

- Ever uploading the sample anywhere. A build that sends file contents to any
  network service has failed, regardless of what else works.
- Running Firecracker without the jailer "just for now".
- Storing the VirusTotal key, hashes, reports, or session history on disk.

## Scope of what the sandbox can execute

The guest is Linux, and its CPU architecture matches the host: arm64 on Apple
Silicon, x86-64 on an x86 Linux host. So the sandbox executes Linux ELF
binaries of the host architecture, plus anything the guest's interpreters can
run (shell scripts, and Python if included). Hash mode works for any file
type. The CLI states this scope in its help text and in the README.

## Constraints

- Language: Rust (stable, edition 2024). Chosen in Capstone I.
- Firecracker requires Linux with `/dev/kvm`. On macOS this comes from a Lima
  VM using the `vz` driver with nested virtualization enabled.
- Firecracker's jailer requires root (or `CAP_SYS_ADMIN` and friends) inside
  the Linux host. The Lima VM user has passwordless sudo; on native Linux the
  user runs the inner step with sudo.
- VirusTotal public API: 4 requests/minute, 500/day. One request per hash
  check is fine.
- Git commits must be GPG signed. The project owner runs all git commands that
  mutate state.

## Architecture

### One binary, two roles

Fuuin ships as a single Rust binary that runs in two roles:

- **Front** (what the user runs, on macOS or Linux). Parses flags, runs hash
  mode entirely by itself, and for sandbox mode orchestrates the Linux side.
- **Host-side runner** (runs on the Linux host that has KVM). Prepares disks,
  launches jailer + Firecracker, bridges the serial console to its own
  stdin/stdout, and tears down. Invoked by the front, never directly by users.
  Exposed as a hidden subcommand (`fuuin __run-sandbox`), so it never appears
  in help output.

On native Linux, front and runner are the same process on the same machine
(the front re-executes itself under sudo for the runner step). On macOS, the
front executes the runner inside the Lima VM through `limactl shell`, and the
runner is a Linux build of the same binary that lives in the VM.

Rationale: the user types one command on their Mac and gets a shell in a
MicroVM. They never touch Lima by hand after installation.

### Hash check mode

```
fuuin --check <file> [--vt-key KEY]
```

1. Read the file, compute SHA-256 (streaming, so large files are fine).
2. Resolve the API key: `--vt-key` flag, else `FUUIN_VT_API_KEY` env var.
   If neither is present: print the hash, print a clear notice explaining that
   a VirusTotal key is needed for the lookup, how to get one (free account at
   virustotal.com), and both ways to supply it. Exit 0. Do not refuse: the
   hash alone is useful.
3. GET `https://www.virustotal.com/api/v3/files/{sha256}` with header
   `x-apikey`.
4. On 200: render a report panel. Detection ratio (malicious / total engines),
   top-level verdict colouring (red if any malicious, yellow if suspicious
   only, green if clean), file type and names VirusTotal knows, first/last
   seen dates, and a table of the engines that flagged it with their labels.
5. On 404: print "unknown to VirusTotal" and suggest
   `fuuin --sandbox <file>`.
6. On 401/403: key rejected, say so. On 429: rate limited, say so with the
   quota numbers. On network error: say so, and remind the user the hash was
   still computed locally and show it.

Nothing is written to disk. The key is never echoed.

### Sandbox mode

```
fuuin --sandbox <file> [--net | --no-net] [--root-password PW]
                       [--user NAME] [--hostname NAME] [--lived-in]
                       [--cpus N] [--mem SIZE] [--disk SIZE]
```

Front side:

1. Check prerequisites for this platform (see "Platform setup" below). If
   something is not installed, print exactly what to run and exit. If the
   Lima VM merely is stopped, start it with a progress phase and continue.
2. If neither `--net` nor `--no-net` was given, prompt: "Allow the sandbox to
   reach the internet?" with a one-line explanation of the trade-off. Default
   is no.
3. Make the sample available to the runner. On Linux, pass the path. On
   macOS, the Lima VM has no host mounts at all (see "Platform setup"), so
   the sample is always copied in with `limactl copy` into a RAM-backed
   staging area inside the VM that the runner moves into the session tmpfs.
   Nothing else of the user's machine is ever visible to the Lima VM.
3a. Collect the root password for the MicroVM: from `--root-password` if
   given, otherwise prompt with hidden input, asking twice to confirm. It is
   passed to the runner over an environment variable, never as an argument,
   so it does not show in process listings.
4. Execute the runner with an inherited TTY so the console bridge works.
5. When the runner exits, print the teardown confirmation panel.

Runner side (Linux, root via sudo):

1. Ensure the guest kernel and base rootfs are present in the cache dir
   (`$XDG_CACHE_HOME/fuuin` or `~/.cache/fuuin`); if not, download the
   release artifacts for this architecture and verify SHA-256 against a
   checksum manifest embedded in the binary at build time. Show a progress
   bar.
2. Create a per-session directory under `/run/fuuin/<session-id>/` and
   mount a private tmpfs on it, sized to the session budget (see "Memory
   budget"). The jailer's chroot base also lives inside this tmpfs. Nothing
   belonging to a session ever touches a physical disk: the sample image, the
   guest's writable root, and everything the guest writes live in RAM and
   vanish on unmount.
3. Copy the base rootfs into the tmpfs as a sparse file and grow it to the
   guest disk size (default 16 GiB, flag to override). Only blocks the guest
   actually writes consume RAM, so a quiet session costs about the base image
   size while a session that downloads a lot grows accordingly. If the guest
   writes more than the budget allows, the guest sees a full disk; the host
   never runs out of memory. This copy is the guest's writable root.
3b. Loop-mount the copy and prepare it before boot: hash the root password
   (SHA-512 crypt or yescrypt, whichever the guest's login supports) and
   write it into `/etc/shadow`; create the console user with the chosen
   name; set hostname, timezone, and a fresh machine-id; and if `--lived-in`
   was given, extract the persona pack and `fallocate` the filler files.
   Then unmount. The password never appears on the kernel command line,
   which the guest can read from `/proc/cmdline`.
4. Build the sample disk: a small ext4 image (sample size + slack, minimum
   4 MiB) containing the file at `/sample/<original-name>`, created without
   root mounts using an ext4 image-building tool or by writing the image
   directly. Attached read-only.
5. Always create a tap device and give the guest an address, gateway, and DNS
   server via boot args, so the guest looks connected. If `--net`: enable IP
   forwarding and add an iptables/nftables MASQUERADE rule on the host's
   default interface. If `--no-net`: add a DROP rule for the tap so nothing
   leaves the host; the guest's connections time out or are refused.
6. Write the jailer + Firecracker config, start jailer. Jailer chroots into
   `/srv/jailer/firecracker/<id>/root`, drops to an unprivileged uid/gid,
   applies cgroups and seccomp, and execs Firecracker. Kernel, rootfs copy,
   and sample disk are hard-linked or copied into the chroot.
7. Configure the VM over the Firecracker API socket: machine config (2 vCPU,
   2 GiB default, `--cpus` and `--mem` to override), boot source with
   `console=ttyS0 reboot=k panic=1 pci=off` and the network args if enabled,
   root drive, sample drive read-only, network interface if enabled. Send
   `InstanceStart`.
8. Put the controlling terminal into raw mode and bridge stdin/stdout to the
   Firecracker process's stdin/stdout (the serial console). The guest
   auto-logs-in the unprivileged console user on ttyS0 and prints a banner
   telling the analyst where the sample is, how to enable the analysis
   tools, that `su` needs the root password they set, and how to detach.
9. Detach sequence: `Ctrl-]` pressed three times within two seconds. On
   detach, or if the Firecracker process exits on its own (guest shutdown),
   proceed to teardown.
10. Teardown: send `SendCtrlAltDel`, wait up to 3 s, then SIGKILL
    Firecracker. Remove tap device and NAT rule. Unmount the session tmpfs,
    which frees every byte of the session at once, and remove the empty
    directory.
11. Teardown runs on every exit path, including Ctrl-C and panics, via a
    guard that executes on drop and a signal handler.

### Looking like a real machine (anti-evasion)

Some samples check whether they are in a sandbox and go dormant if so. What
Fuuin can and cannot do about that:

**Cannot hide, and does not try:** that the guest is a KVM virtual machine.
The hypervisor flag, DMI strings, boot log, and missing PCI bus all say so.
For Linux malware this matters little, since nearly every Linux target is a
cloud VM. The guest therefore presents as a boring small cloud server that
has been in service for a while, not as a desktop and not as bare metal.

**Always on (cheap, no flag):**

- Console user is an ordinary name picked at random from a built-in list of
  server-style accounts and common first names; `--user` overrides. Never
  `analyst`, `sandbox`, `malware`, `test`, `vm`, `fuuin`, or similar.
- Hostname picked the same way (`web-02`, `srv-prod-1` style); `--hostname`
  overrides.
- Analysis tools live off the normal PATH in an unremarkable directory. A
  short shell function enables them for the console session. Nothing named
  strace, ltrace, tcpdump, or gdb sits in `/usr/bin` or `/usr/sbin`.
- Real timezone and correct wall clock, copied from the host at boot.
- A network interface with address, gateway, and DNS is always configured,
  even in no-internet mode, where connections simply fail at the host. The
  guest never looks disconnected.
- MAC address uses a real vendor prefix, not Firecracker's default. The
  machine-id is regenerated per session.
- Resource floor of 2 vCPU and 2 GiB; the installer sets defaults of 4 vCPU
  and 4 GiB when the host has at least 8 cores and 16 GiB. Guest disk
  reports 16 GiB.

**Opt-in with `--lived-in`:** a "persona pack" applied to the session's
rootfs copy before boot, by the runner, which has root and can loop-mount the
image. It contains a home directory with shell history, SSH known_hosts, a
few documents and downloads, logs under `/var/log` spanning months, login
records in wtmp and lastlog, package manager history, and file timestamps
spread across the past year (tar preserves mtimes; the pack is built with
aged timestamps). Disk usage is inflated to a believable few gigabytes with
`fallocate`d files, which mark blocks as used inside the guest's filesystem
without writing data, so they cost almost nothing in the session tmpfs. The
pack is a separate release artifact, downloaded on first use, so users who
never pass the flag never fetch it.

**Inherent limits, stated in the README:** uptime is seconds after boot and
cannot be faked cleanly; a process being traced can see its TracerPid; a
sample run as root can inspect anything.

**Future work, not in this capstone:** a fake-internet mode where DNS
resolves everything and a local sink accepts any connection, so samples that
phone home believe they succeeded. Would be a third network option beside
`--net` and `--no-net`.

### Memory budget

Two VMs are involved on macOS and it matters to keep them apart:

- The **Lima VM** is the Linux host. It stays running between sessions. It is
  started automatically by Fuuin if stopped ("Starting Linux VM" phase, about
  30 to 60 seconds), left running afterwards, and Fuuin prints a one-line hint
  on how to stop it. It is never the sandbox.
- The **MicroVM** is the sandbox. It is created fresh from the pristine base
  image for every session and destroyed at the end. No state carries over
  between sessions.

The Lima VM's RAM must hold: Ubuntu itself (about 0.5 GiB), the MicroVM's RAM,
and the session tmpfs (base rootfs copy, about 0.3 GiB, plus everything the
guest writes or downloads). The install script sizes the Lima VM to half the
Mac's physical RAM, with a floor of 6 GiB, and gives it half the CPU cores.
The session tmpfs budget is Lima RAM minus MicroVM RAM minus 1 GiB headroom.

Worked example on a 24 GiB Mac: Lima gets 12 GiB and 7 cores. With the
default 2 GiB MicroVM, the session can hold about 9 GiB of guest writes.
Recommended minimum for the sandbox mode is a 16 GiB Mac; hash mode has no
such requirement. All three numbers (Lima RAM, MicroVM RAM, guest disk size)
are overridable.

On native Linux the same formula applies without the Lima layer: the tmpfs
budget is host RAM minus MicroVM RAM minus 2 GiB headroom.

### Guest image

Two release artifacts per architecture, built by scripts in `guest/`:

- `vmlinux-<arch>`: a Firecracker-compatible Linux kernel. Taken from
  Firecracker's own published CI kernels, not compiled by us.
- `rootfs-<arch>.ext4`: built in Docker from an Alpine base. Contents:
  - busybox plus bash as root's shell, with history enabled for the session
  - strace, ltrace, tcpdump, lsof, procps, file, binutils (strings, readelf,
    objdump), inotify-tools, curl, python3
  - two accounts: `root`, whose password is set per session by the runner
    (the base image ships with root locked), and one unprivileged console
    user whose name is chosen per session (see "Looking like a real
    machine"), created by the runner in the rootfs copy before boot, with no
    password and auto-logged-in on the console. `su` is available; `sudo` is
    not installed. The sample mount is readable by that user, so the default
    is to run the sample unprivileged, and the analyst switches to root
    deliberately when needed.
  - an init that mounts `/proc`, `/sys`, `/dev`, mounts the sample disk at
    `/sample` read-only, configures `eth0` from the kernel boot args, sets
    hostname and clock, and runs an auto-login shell for the console user on
    ttyS0 with a banner
  - analysis tools installed off PATH (see "Looking like a real machine")
  - no sshd, no users besides those two

Why a root password at all: it does not stop a sample already running as
root, but it means a sample run as the console user cannot tamper with the
analysis tools, install persistence, or escalate without a secret it cannot
read.
  - target size: under 300 MiB uncompressed

Artifacts are published on GitHub Releases with a `SHA256SUMS` file. The
checksums for the artifact versions a given Fuuin build expects are embedded
in the binary so a tampered download is rejected.

The repository is `Balen-Dev/fuuin`; the final version is public. The asset
downloader and the Linux installer's `--release` fetch over public HTTPS with
`curl` (HTTPS-only, including redirects), so no login is needed. The earlier
`gh release download` path for the private phase was dropped on 2026-11-21:
the owner makes the repository public to test downloads, and `FUUIN_ASSET_DIR`
covers offline or private setups.

### Binaries and version drift

- Development: `install-macos.sh` installs a Rust toolchain inside the Lima VM
  during provisioning and builds the runner from the mounted repo checkout.
  The macOS front is built locally with `cargo`.
- Released: both scripts download prebuilt binaries from GitHub Releases
  (macOS arm64 front, Linux arm64 and x86-64 runner).
- Every sandbox run begins with the front asking the runner for its version
  (`fuuin __version`). A mismatch stops with a message naming the fix
  (rerun the install script). `--doctor` reports the same check.
- Guest kernel and rootfs are released on their own tag series (`guest-vN`)
  so a Fuuin release can pin a guest version without rebuilding images.

### Platform setup

`scripts/install-macos.sh` and `scripts/install-linux.sh` (Windows later):

macOS (Apple Silicon, macOS 15+):

1. Install Lima via Homebrew if missing.
2. Create a Lima instance named `fuuin` from `lima/fuuin.yaml`: `vmType: vz`,
   `nestedVirtualization: true`, Ubuntu LTS image, CPUs and memory computed
   from the host as described in "Memory budget", **no host mounts**
   (`mounts: []`, so the VM cannot see any of the user's files), a
   provisioning script that installs Firecracker and jailer binaries (pinned
   version, checksum verified), enables `/dev/kvm` permissions, and installs
   the Linux build of `fuuin` for the runner role. During development the
   install script copies the source tree into the VM with `limactl copy`
   and builds there, since nothing is mounted.
3. Install the macOS `fuuin` binary to `/usr/local/bin` or `~/.local/bin`.
4. Run `fuuin --doctor` to verify: Lima instance exists and is running,
   `/dev/kvm` present inside it, Firecracker version matches, runner binary
   present.

Linux (x86-64 or arm64):

1. Check `/dev/kvm` exists and is accessible.
2. Download Firecracker and jailer binaries to `/usr/local/bin` (pinned,
   checksummed).
3. Install `fuuin`.
4. `fuuin --doctor` verifies the same list minus Lima.

`fuuin --doctor` exists as a user-facing command and is what `--sandbox` runs
internally before starting.

### CLI and user experience

- `clap` for argument parsing with derived help. Top-level flags: `--check`,
  `--sandbox`, `--doctor`, `--version`. Exactly one mode flag is required.
- `dialoguer` for prompts, `indicatif` for spinners and progress bars,
  `console`/`owo-colors` for colour, `comfy-table` for the detection table.
  Respect `NO_COLOR` and non-TTY output (plain text, no spinners).
- A consistent visual language: a short banner on start, one spinner per
  phase ("Computing SHA-256", "Querying VirusTotal", "Booting MicroVM"),
  phases that complete turn into a green check line, failures turn into a red
  cross line followed by a "what to do" paragraph.
- Every error message names the fix: missing key says how to get one, missing
  Lima says which script to run, KVM missing says the Mac needs M3+ and
  macOS 15+.
- The sandbox banner inside the guest and the teardown panel outside it both
  restate the privacy guarantee: file never uploaded, VM destroyed, nothing
  retained.
- `--json` on `--check` emits the report as JSON for scripting. Nice to have,
  low cost.

### Repository layout

```
fuuin/
  Cargo.toml
  src/
    main.rs            entry, role dispatch
    cli.rs             clap definitions
    ui/                banner, panels, spinners, error rendering
    hash.rs            streaming SHA-256
    virustotal.rs      client + report model
    sandbox/
      front.rs         platform detection, Lima bridging, prompts
      runner.rs        host-side orchestration
      firecracker.rs   API client over unix socket
      jailer.rs        jailer invocation and chroot prep
      disk.rs          sample ext4 image builder
      net.rs           tap + NAT
      console.rs       raw-mode TTY bridge and detach sequence
      assets.rs        cache, download, checksum verification
    doctor.rs
  guest/
    build-rootfs.sh
    Dockerfile
    init/              guest init and banner
  lima/fuuin.yaml
  scripts/install-macos.sh, install-linux.sh
  docs/superpowers/specs/   this document
  report/                   Capstone I PDF
  .github/workflows/        build + release artifacts
```

### Testing approach

- Unit tests: hash computation against known vectors, VirusTotal response
  parsing from recorded JSON fixtures, detach-sequence detection, ext4 image
  builder produces a mountable image (verified inside Lima in CI-like
  scripts), argument parsing.
- Integration: a script that runs `fuuin --sandbox` against a benign test
  binary inside Lima, sends a few commands over the console, detaches, and
  asserts the session tmpfs is unmounted and the tap device is gone. This is
  a manual pre-release check run on the owner's Mac, not a CI gate: GitHub's
  macOS runners cannot do nested virtualization. CI gates on unit tests and
  on building all three targets. Running the native Linux path on a KVM
  capable Linux CI runner is a later improvement.
- Hash mode is tested against VirusTotal with a known hash (EICAR) when a key
  is present in the environment, skipped otherwise.

## Build order

1. Repository scaffold, CI building macOS arm64 and Linux arm64/x86-64.
2. Hash check mode end to end, with the full UI treatment.
3. Lima config and macOS install script; `--doctor`.
4. Guest kernel + rootfs build scripts and a manual first release of
   artifacts.
5. Runner: assets, disk, jailer + Firecracker, console bridge, teardown. No
   networking.
6. Front-to-runner bridging over Lima.
7. Networking toggle.
8. Linux install script and native Linux path.
9. Polish, README, Capstone II report material.

## Decisions made in conversation (owner's)

- Lima for the Linux host on macOS.
- Serial console for shell access.
- Jailer always.
- Mode selected by flags.
- VirusTotal key by flag; no key means inform and explain, not refuse.
- Internet toggle asked before launch; full internet when enabled, no egress
  filtering.
- Fuuin runs natively on the Mac and drives Lima itself (option A).
- Detach with a key sequence, which triggers teardown.
- Tool list in the guest as listed above.
- Windows deferred.
- Sessions are RAM-backed; the sample never touches a physical disk.
- Repository `Balen-Dev/fuuin`, private for now.
- Lima VM auto-starts; the MicroVM is fresh every session.
- The Lima VM mounts nothing from the host; the sample is always copied in.
- The MicroVM root account has a per-session password chosen by the user
  (flag or hidden prompt); the console logs in as an unprivileged user.
- The console user never has a giveaway name like `analyst`.
- The lived-in filesystem (fake history, logs, documents, aged timestamps,
  inflated disk usage) is opt-in via `--lived-in`.

## Calls made by Claude (owner can override)

- Also accept the key from `FUUIN_VT_API_KEY`.
- Prompt-driven UI, not a full-screen TUI.
- Alpine base for the guest; Firecracker's published kernels rather than a
  custom build.
- Sparse copy of the rootfs per session rather than an overlay.
- 2 vCPU / 2 GiB default MicroVM size, 16 GiB guest disk, all overridable.
- Lima sized to half the host's RAM and cores, floor 6 GiB.
- Runner built from source in Lima during development, downloaded from
  Releases once released; version handshake on every run.
- Guest artifacts on their own `guest-vN` tag series.
- End-to-end sandbox test is a manual pre-release script, not a CI gate.
- Lima VM left running after a session, with a hint on how to stop it.
- `Ctrl-]` three times as the detach sequence.
- Sample appears at `/sample/<original-name>` as a read-only disk.
- Hidden `__run-sandbox` subcommand for the runner role.
- Lima instance name `fuuin`, Ubuntu LTS guest for the Lima VM, 4 CPU / 4 GiB.
- Checksums for guest artifacts embedded in the binary.
- `--json` output for hash mode.
- Console auto-logs-in an unprivileged user rather than root, so the root
  password actually guards something; `su` present, `sudo` absent.
- Guest poses as a small cloud server, not a desktop.
- Random ordinary user and hostname, hidden tool path, real-vendor MAC,
  per-session machine-id, and an always-present network interface are on by
  default because they cost nothing.
- Persona pack is its own release artifact, applied at session time, with
  `fallocate` filler so inflated disk usage costs no RAM.
- Fake-internet mode is future work.
- Password hash injected into the session rootfs copy, not the kernel
  command line.

## Left to the builder

- Exact crate choices beyond those named, and the HTTP client (`reqwest` with
  rustls is the expected default).
- How the ext4 sample image is produced without root (candidate: write it
  with an ext4 library crate, or shell out to `mkfs.ext4 -d` inside the
  runner, which already has root).
- Jailer uid/gid and cgroup version handling.
- Exact iptables versus nftables choice for NAT, detected at runtime.
- Signal handling details for a clean teardown on Ctrl-C.
- CI matrix specifics and release automation.
