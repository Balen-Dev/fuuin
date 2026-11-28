#!/usr/bin/env bash
# Build rootfs-<arch>.ext4: Docker builds + exports the Alpine filesystem on the
# host, then the ext4 image is created with `mkfs.ext4 -d`: inside the Lima VM
# on macOS, or directly on a Linux host (needs sudo, tar and mkfs.ext4).
# Root (sudo) is used for tar extraction and mkfs so file ownership and modes
# (root-owned files, setuid bits) are preserved in the image.
# Either architecture builds on either host: Docker emulates the other
# platform (slowly) and the ext4 step does not depend on the architecture.
set -euo pipefail

ARCH="${1:-$(uname -m)}"
case "$ARCH" in arm64) ARCH=aarch64 ;; amd64) ARCH=x86_64 ;; esac
case "$ARCH" in
  aarch64) PLATFORM=linux/arm64 ;;
  x86_64)  PLATFORM=linux/amd64 ;;
  *) echo "build-rootfs: unsupported arch $ARCH" >&2; exit 2 ;;
esac
SIZE_MIB="${ROOTFS_SIZE_MIB:-256}"   # apparent (sparse) size; spec target < 300 MiB
LIMA_INSTANCE="${FUUIN_LIMA_INSTANCE:-fuuin}"

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/out"
IMG="rootfs-$ARCH.ext4"
TAR="rootfs-$ARCH.tar"
mkdir -p "$OUT"

echo "build-rootfs: docker build ($PLATFORM)"
docker build --platform "$PLATFORM" -t fuuin-guest-rootfs:"$ARCH" "$HERE"
CID="$(docker create --platform "$PLATFORM" fuuin-guest-rootfs:"$ARCH" /bin/true)"
trap 'docker rm -f "$CID" >/dev/null 2>&1 || true' EXIT
docker export "$CID" > "$OUT/$TAR"

# The ext4 step, run with SIZE_MIB and W0 (a scratch directory holding in.tar).
# shellcheck disable=SC2016
MKFS_STEP='
set -eu
W=$W0
sudo mkdir -p "$W/tree"
sudo tar -xpf "$W/in.tar" -C "$W/tree" --numeric-owner
# strip container fingerprints and give /etc sane placeholder files
sudo rm -f "$W/tree/.dockerenv"
printf "127.0.0.1\tlocalhost\n::1\t\tlocalhost\n" | sudo tee "$W/tree/etc/hosts" >/dev/null
printf "# placeholder; written at boot\n" | sudo tee "$W/tree/etc/resolv.conf" >/dev/null
printf "localhost\n" | sudo tee "$W/tree/etc/hostname" >/dev/null
sudo chmod 0644 "$W/tree/etc/hosts" "$W/tree/etc/resolv.conf" "$W/tree/etc/hostname"
sudo chown 0:0 "$W/tree/etc/hosts" "$W/tree/etc/resolv.conf" "$W/tree/etc/hostname"
rm -f "$W/out.ext4"; truncate -s "${SIZE_MIB}M" "$W/out.ext4"
sudo mkfs.ext4 -q -F -O ^has_journal -L rootfs -d "$W/tree" "$W/out.ext4"
sudo chown "$(id -u):$(id -g)" "$W/out.ext4"
sudo rm -rf "$W/tree" "$W/in.tar"'

if command -v limactl >/dev/null 2>&1; then
  vm() { limactl shell "$LIMA_INSTANCE" -- "$@"; }
  REMOTE="/tmp/fuuin-build-$$"
  vm mkdir -p "$REMOTE"
  limactl copy "$OUT/$TAR" "$LIMA_INSTANCE:$REMOTE/in.tar"
  vm env SIZE_MIB="$SIZE_MIB" W0="$REMOTE" bash -c "$MKFS_STEP"
  limactl copy "$LIMA_INSTANCE:$REMOTE/out.ext4" "$OUT/$IMG"
  vm rm -rf "$REMOTE"
elif [ "$(uname -s)" = Linux ]; then
  command -v mkfs.ext4 >/dev/null || { echo 'build-rootfs: mkfs.ext4 not found (install e2fsprogs)' >&2; exit 3; }
  WORK="$(mktemp -d /tmp/fuuin-build-XXXXXX)"
  mv "$OUT/$TAR" "$WORK/in.tar"
  env SIZE_MIB="$SIZE_MIB" W0="$WORK" bash -c "$MKFS_STEP"
  mv "$WORK/out.ext4" "$OUT/$IMG"
  rm -rf "$WORK"
else
  echo 'build-rootfs: need Lima (macOS) or a Linux host for the ext4 step' >&2
  exit 3
fi
rm -f "$OUT/$TAR"

SUM="$(shasum -a 256 "$OUT/$IMG" 2>/dev/null || sha256sum "$OUT/$IMG")"
SUM="${SUM%% *}"
touch "$OUT/SHA256SUMS"
grep -v "  $IMG\$" "$OUT/SHA256SUMS" > "$OUT/SHA256SUMS.tmp" || true
echo "$SUM  $IMG" >> "$OUT/SHA256SUMS.tmp"
sort -k2 "$OUT/SHA256SUMS.tmp" > "$OUT/SHA256SUMS"; rm -f "$OUT/SHA256SUMS.tmp"
echo "build-rootfs: $OUT/$IMG sha256=$SUM apparent=$(( $(stat -f %z "$OUT/$IMG" 2>/dev/null || stat -c %s "$OUT/$IMG") / 1048576 )) MiB"
