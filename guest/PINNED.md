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

## Built artifacts (aarch64, 2026-11-21, not committed)

- `rootfs-aarch64.ext4` sha256 `2dec7a2f985a652057118402cb408ec7f4f105d2f2eef84ac72e305b1ae055d6`, 268435456 bytes apparent (256 MiB, sparse), ~101 MiB content, no journal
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
