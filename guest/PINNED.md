# Pinned guest inputs

Trust on first use (TOFU): the kernel hash below was recorded the first time the
object was downloaded (2026-11-21); there is no upstream signature check.
`fetch-kernel.sh` verifies against it and refuses a mismatch.

## Kernel (aarch64)

- Source: Firecracker CI bucket, newest 6.1 kernel at the time (v1.16+ prefixes had no kernels yet)
- Key: `firecracker-ci/v1.15/aarch64/vmlinux-6.1.155`
- URL: `https://s3.amazonaws.com/spec.ccfc.min/firecracker-ci/v1.15/aarch64/vmlinux-6.1.155`
- sha256: `e3544b10603acbf3db492cb52e000d22ba202cb4b63b9add027565683e11c591`
- Size: 17111552 bytes. Date pinned: 2026-11-21
- x86_64: not pinned yet.

## Rootfs base

- `alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf` (multi-arch index)
- Packages are pinned to exact apk versions in the Dockerfile (hadolint DL3018); a rebuild fails if the Alpine repo drops a version. The built image is also checksummed.
- ltrace is available for aarch64 in Alpine 3.24 and is included.
- shadow (useradd/chpasswd) is installed; busybox applets also remain.

## Hidden analysis tools

- Directory: `/usr/lib/lsb-compat` (flat; tools moved out of /usr/bin, /usr/sbin, /bin, /sbin)
- Contents: strace, strace-log-merge, ltrace, tcpdump, lsof, inotifywait, inotifywatch, objdump, readelf, strings, nm, objcopy, addr2line, c++filt, elfedit, size
- Enable with the shell function `devtools` (defined in `/etc/profile.d/devtools.sh`, exported for bash); the banner (`/etc/motd`) names it.
- Left on PATH by design: bash, curl, python3, file, ps/procps, ip, su, useradd.

## Built artifacts (aarch64, not committed)

Published in the `guest-v2` release (`GUEST_RELEASE_TAG = "guest-v2"`, 2026-11-25, tag at commit `28ed778`). The kernel and persona pack are unchanged from `guest-v1` and re-hosted under the new tag; only the rootfs changed (it now carries the `sysmond` helper, see Guest-v2 below).

- `rootfs-aarch64.ext4` sha256 `b9886de8c1fecdba0edc5e6ffca4c1238fb347eedfc84d6452a647a1a159da68` (2026-11-25), 268435456 bytes apparent (256 MiB, sparse), no journal. The `guest-v1` rootfs was `2dec7a2f985a652057118402cb408ec7f4f105d2f2eef84ac72e305b1ae055d6` (2026-11-21).
- `vmlinux-aarch64`: as above
- `persona-aarch64.tar` sha256 `7b81c35177f4ffd32675537ca85cad0691cf9479e5922fa62b3e46d891f12984`, 552960 bytes, uncompressed GNU tar (numeric owners, all 0:0, mtimes backdated 2 to 330 days). The opt-in `--lived-in` pack, built by `guest/persona/build-persona.sh` (GNU tar + python3; on macOS it runs inside the Lima VM). Non-reproducible like the rootfs: file mtimes follow the build date (content is seeded). Benign filler only. Home contents sit under `home/__user__/`; `__user__` and `__host__` in `/var/log` text and `__user__` in wtmp are filled in by the runner. The `fallocate` disk filler is not in the tar; the runner adds it.

## Init contract (for the runner)

- Boot line: `console=ttyS0 reboot=k panic=1 pci=off root=/dev/vda rw init=/sbin/init`, plus optional parameters below.
- Kernel cmdline parameters (all optional): `net.addr=<addr/prefix>`, `net.gw=<addr>`, `net.dns=<addr>`, `tz=<Area/City>`, `time=<epoch seconds>`.
- Console user: `/etc/default/console` with a line `USER=<name>` (default `ubuntu`).
- Hostname: `/etc/hostname` (image ships `localhost`). `/etc/hosts` ships localhost entries; `/etc/resolv.conf` ships a placeholder comment.
- Sample disk: `/dev/vdb` mounted read-only at `/sample` if present.
- `/etc/default/useradd` ships `SHELL=/bin/bash`; the runner should still pass `-s /bin/bash` explicitly to `useradd`.
- `/sbin/init` is the real init script; `/init` is a symlink to it. No path or text file in the image carries the project name.

## Kernel symbol map

- `kernel-symbols-aarch64.txt`: text artifact with the guest kernel's `/proc/iomem` ranges (`# iomem` section) and `/proc/kallsyms` symbols (`# kallsyms` section), used by the memory check to name regions and symbols.
- Source: produced by `fuuin __kernel-symbols <out>` from the pinned kernel and rootfs above. It boots the guest once (no network, no evidence), becomes root on the console, writes both files into a 64 MiB scratch drive (`/dev/vdc`) ended by a NUL, powers off, and validates the dump with the runner's own kernel-map parser before writing it.
- How produced: `bash guest/make-kernel-symbols.sh` on the Mac (runs the command inside the Lima VM `fuuin` and copies the result to `guest/kernel-symbols-aarch64.txt`, which is committed). Then rebuild: the map is compiled into the binary.
- sha256: `3957ab1c9ada5a37550407f861de3319f27e11eda91b44b091523cf8daa8079f` (`EMBEDDED_SHA256` in `src/sandbox/runner/evidence/memory/symbols.rs`; a unit test checks the committed file against it)
- Size: 1677348 bytes
- Release: none. The map is embedded in every build (`include_str!`), never downloaded. The kernel, rootfs and persona pack above are downloaded from `guest-v2`.
- Format note: only the `Kernel code` and `Kernel data` iomem lines are required. The arm64 guest kernel registers no `Kernel rodata` or `Kernel bss` lines (its `Kernel code` runs from `_stext` through `.rodata`, its `Kernel data` from `_sdata` through `.bss`), so the parser locates `.rodata` from the `__start_rodata`/`__end_rodata` symbols (else `_etext`), and anchors virtual addresses on `_stext`.

## Guest-v2

- Helper: `sysmond` (crate `guest/helper`, 0.1.0), built in the `helper` Dockerfile stage (`rust:1.100-alpine3.22` pinned by index digest, already ships musl-dev, `cargo build --release --locked`, static musl, stripped, paths remapped). Installed at `/usr/sbin/sysmond`, mode 0755.
- Init contract additions: init starts `/usr/sbin/sysmond </dev/null >/dev/null 2>&1 &` after the clock is set (`date -s`, the `time=` boot value plus the kernel's uptime in whole seconds) and the `/sample` mount, before the agetty loop. `shutdown_now` runs `timeout -k 5 25 /usr/sbin/sysmond --flush </dev/null >/dev/null 2>&1` before its first `sync`. The helper's stdio is never the console.
- Protocol: the helper speaks protocol version 1 (`"v":1` in its hello), and the published `guest-v2` helper will speak v1 for as long as that image exists. A helper that gets no host hello back retries silently forever, so any future host must keep accepting v1 hellos (a later protocol is an addition next to v1, never a replacement).
- `/tmp` is no longer tmpfs (it is a plain 1777 root directory on the root fs, empty in the image), so files a sample drops there also show in `filesystem.json`. `/run` and `/dev/shm` stay tmpfs; on kernel 6.1.155 the helper's fanotify filesystem marks work on them (checked in the guest: non-zero fsid, no degraded mounts).
- `/etc/sysmond.key`: written by the runner into each session's rootfs copy, root 0600, per session. The helper reads it once at start and unlinks it. It must not exist in the built image (verify-rootfs checks). No key value is recorded anywhere.
- Released as `guest-v2`; `assets.rs` pins its tag and rootfs hash. A gitleaks scan of the image reports one `private-key` match: it is the `file` command's compiled magic database (signature strings such as "OpenSSH private key (with password)" after a bare `BEGIN ... PRIVATE KEY` header, no key body), not a key.
