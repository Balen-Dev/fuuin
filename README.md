# Fuuin

Fuuin is a command-line tool for looking at suspicious files privately, on your own machine. It is **defensive security tooling**: it helps you decide whether a file is malicious and watch what a Linux binary does, without sending the file anywhere.

It has two modes:

- **Hash check** (`--check`): computes the file's SHA-256 and asks VirusTotal whether it has seen that hash. Works for any file type.
- **Sandbox** (`--sandbox`): runs the file inside a throwaway Firecracker MicroVM and attaches your terminal to the guest's console, so you can run the sample and watch it with tools like `strace`.

## Privacy model

- **Hash mode sends only a hash.** The file is read locally and hashed; only the SHA-256 goes to VirusTotal. The file is never uploaded. A `--check` run never contacts anything else.
- **Nothing about a sample or a session is deliberately written to physical disk.** Each sandbox session lives in a RAM-backed tmpfs (`/run/fuuin/<session>/`): the sample, the guest's writable root, and everything the guest writes or downloads. When the session ends the guest is destroyed and the tmpfs is unmounted. The sample is staged, and the guest root password is handed over, through files in `/dev/shm` (tmpfs) that are removed as soon as they are read. The password is never on a command line, in `sudo`'s environment, or on the kernel command line. **Swap caveat:** tmpfs, `/dev/shm` and `/run` pages can be swapped out to disk under memory pressure unless swap is disabled or encrypted. For the strongest guarantee, disable swap (`sudo swapoff -a`) or use encrypted swap.
- **The one on-disk cache is Fuuin's own guest artifacts.** The guest kernel, base root filesystem and (if you use `--lived-in`) the persona pack are downloaded once into a cache directory. The runner does the download, and on native Linux it runs under `sudo`, so the cache resolves as root: `/var/cache/fuuin` by default, or `$XDG_CACHE_HOME/fuuin` when `XDG_CACHE_HOME` is set to an absolute path. It is not your own `~/.cache/fuuin`. On native Linux the front keeps `FUUIN_ASSET_DIR` (a directory holding the artifacts) and `XDG_CACHE_HOME` when it runs the runner through `sudo`, so setting either in your shell pins the location explicitly. The artifacts contain nothing about you or your samples, and each is used only if its SHA-256 matches the checksum embedded in the `fuuin` binary.
- Fuuin does not store your VirusTotal key, hashes, reports or session history.

## Usage

Hash check (a free VirusTotal key is needed; get one from your VirusTotal profile):

```sh
export FUUIN_VT_API_KEY=your-key
fuuin --check ./suspicious.bin
fuuin --check ./suspicious.bin --json        # one JSON line, for scripts
fuuin --check ./suspicious.bin --vt-key KEY  # key on the command line
```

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
| `--root-password PW` | Guest root password. **Visible in local `ps` and your shell history**; leave it out and you are prompted (hidden, asked twice), which is safer. |
| `--user NAME`, `--hostname NAME` | Override the console user and hostname. Otherwise they are picked at random from server-style names. |
| `--lived-in` | Apply the opt-in persona pack: shell history, logs spanning months, login records, aged file timestamps, and a believable amount of used disk. Downloaded on first use. |
| `--cpus N`, `--mem SIZE`, `--disk SIZE` | MicroVM resources (`2G`, `2048M`). Defaults: 2 vCPUs and 2 GiB, or 4 and 4 GiB on hosts with 8+ cores and 16+ GiB; disk 16 GiB (sparse, so it costs RAM only as the guest writes). |

Inside the console, detach (ending the session) with `Ctrl-]` pressed three times within two seconds. Analysis tools (`strace`, `ltrace`, `tcpdump`, ...) are kept off the normal PATH; run `devtools` in the guest shell to enable them.

**Memory.** The session tmpfs is sized as host RAM minus the MicroVM's RAM minus headroom (1 GiB inside the Lima VM on macOS, 2 GiB on native Linux). If the guest writes more than that, it sees a full disk; the session is sized so that it should not exhaust host memory. Sandbox mode wants about 16 GiB of RAM on a Mac; hash mode has no such requirement.

## Scope: what the sandbox can run

The guest is Linux and its CPU architecture matches the host, so the general rule is **Linux ELF binaries of the host architecture**. Today that means **arm64 on Apple Silicon** only: x86-64 sandboxing is **not shipped yet** (the guest artifacts are aarch64-only). The sandbox executes **Linux ELF binaries of the host architecture** (plus shell scripts and whatever else the guest's interpreters can run). **Windows malware (PE files) never runs.** An x86-64 Linux sample will not run on an Apple Silicon Mac. Hash mode works for any file type.

## Install

### macOS (Apple Silicon M3 or newer, macOS 15+)

Nested virtualization is needed for the MicroVM, so Intel Macs and M1/M2 are not supported for sandbox mode. Needs Homebrew and a Rust toolchain.

```sh
scripts/install-macos.sh
```

This installs Lima if missing, creates a Lima VM named `fuuin` (Ubuntu 24.04, **no host mounts**, so the VM cannot see your files), installs pinned and checksum-verified Firecracker and jailer in it, builds the runner there, builds the macOS `fuuin` into `~/.local/bin`, and runs `fuuin --doctor`. It is safe to rerun.

The Lima VM is the Linux host, not the sandbox. Fuuin starts it when needed and leaves it running between sessions. Stop it with:

```sh
limactl stop fuuin
```

### Linux (KVM)

Needs `/dev/kvm` readable and writable by you (join the `kvm` group if not), `sudo`, `curl`, and either a Rust toolchain or the `gh` CLI.

```sh
scripts/install-linux.sh             # builds fuuin from source
scripts/install-linux.sh --release   # or download the prebuilt release (needs gh auth)
scripts/install-linux.sh --dry-run   # show the plan, change nothing
```

This installs pinned Firecracker and jailer v1.18.0 into `/usr/local/bin` (SHA-256 verified), installs `fuuin` there, and runs `fuuin --doctor`. On Linux there is no Lima layer: `fuuin --sandbox` runs the runner under `sudo` on the same machine, which the jailer needs.

**Architecture note.** The guest artifacts are published for **aarch64 only** at present. On an x86-64 Linux host the installer works and hash mode works, but `--sandbox` stops with a clear message that x86-64 guest artifacts are not available yet.

**Known limitations.** While the GitHub repository is private, the runner's guest-artifact download uses the `gh` CLI and runs as root (under `sudo`), so it needs `gh` authenticated for root, or `FUUIN_ASSET_DIR` pre-seeded with the kernel, rootfs and persona files, or the repository made public. Otherwise the first `--sandbox` will fail at the download step. The macOS/Lima path has the same caveat: the runner inside the VM needs `gh` authenticated there, or the artifacts pre-seeded in the VM's cache (a variable set on the Mac is not forwarded over ssh into the VM).

**Status of the native Linux path.** It is implemented and its platform selection, argument building, staging and password handoff are unit-tested, but it has not yet been run end to end on a Linux/KVM host. The macOS path has been exercised against a live Lima VM.

## Anti-evasion posture, and its limits

Some samples check whether they are in a sandbox and go dormant. Fuuin makes the guest look like a boring small cloud server that has been in service a while: an ordinary random console user and hostname (never `analyst`, `sandbox`, `fuuin`, ...), analysis tools off the normal PATH, the host's real timezone and clock, an always-configured network interface, a real-vendor MAC address, a fresh machine-id per session, and (with `--lived-in`) history, logs and file ages.

**Honest limits.** Fuuin does not and cannot fully hide the sandbox:

- **Uptime is seconds after boot** and cannot be faked cleanly. A sample that waits for a machine that has been up for days will notice.
- **A traced process can see that it is traced** (`TracerPid` in `/proc/self/status`). Running a sample under `strace` is visible to it.
- **The guest is detectably a KVM virtual machine**: the hypervisor flag, DMI strings, boot log and missing PCI bus all say so. Fuuin does not try to hide this; for Linux malware it matters little, since most Linux targets are cloud VMs.
- A sample run as root can inspect anything in the guest.
- `--root-password` is visible in local `ps` and shell history. Prefer the prompt.

Treat a sample that does nothing as inconclusive, not as clean. A sample you run with `--net` talks to the internet from your connection.

## Publishing a release

There are two kinds of release, and they are published differently.

**Fuuin binaries (`vX.Y.Z`), automated.** Set `version` in `Cargo.toml`, merge to `main`, then push a matching tag:

```sh
git tag -s v0.1.0 -m "Fuuin v0.1.0"
git push origin v0.1.0
```

The `Release` workflow checks that the tag matches `Cargo.toml`, runs the full CI (fmt, clippy, test, builds), and publishes a GitHub Release with `fuuin-linux-x86_64`, `fuuin-linux-aarch64`, `fuuin-macos-aarch64` and their `SHA256SUMS`. `scripts/install-linux.sh --release` downloads from it.

**Guest artifacts (`guest-vN`), by hand.** The kernel, rootfs and persona pack are built locally (they need Docker) and change rarely. The runner downloads them from the release named by `GUEST_RELEASE_TAG` in `src/sandbox/runner/assets.rs` and uses each one only if its SHA-256 matches the checksum embedded there. To publish:

```sh
(cd guest/out && shasum -a 256 -c SHA256SUMS)   # must match the checksums in assets.rs
gh release create guest-v1 guest/out/vmlinux-aarch64 guest/out/rootfs-aarch64.ext4 \
  guest/out/persona-aarch64.tar guest/out/SHA256SUMS \
  --target main --title "Guest artifacts v1" --notes "Guest kernel, rootfs and persona pack for aarch64." --latest=false
```

A rebuilt guest changes its checksums, so it ships as a new tag (`guest-v2`) together with a Fuuin release whose `assets.rs` carries the new tag and checksums. Never replace files in an existing guest release: binaries already in use would reject them.

## License

Dual-licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option, as stated in `Cargo.toml`.
