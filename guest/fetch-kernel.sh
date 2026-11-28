#!/usr/bin/env bash
# Fetch Firecracker's published CI kernel (not compiled by us), pinned by key.
# Trust on first use: the sha256 below was recorded when first downloaded
# (see PINNED.md). Re-running verifies against it instead of re-downloading.
set -euo pipefail

ARCH="${1:-$(uname -m)}"
case "$ARCH" in arm64) ARCH=aarch64 ;; amd64) ARCH=x86_64 ;; esac

# Pinned objects, one per guest architecture (see PINNED.md).
case "$ARCH" in
  aarch64)
    KEY="firecracker-ci/v1.15/aarch64/vmlinux-6.1.155"
    SHA256="e3544b10603acbf3db492cb52e000d22ba202cb4b63b9add027565683e11c591"
    ;;
  x86_64)
    KEY="firecracker-ci/v1.15/x86_64/vmlinux-6.1.155"
    SHA256="e20e46d0c36c55c0d1014eb20576171b3f3d922260d9f792017aeff53af3d4f2"
    ;;
  *) echo "fetch-kernel: no pinned kernel for $ARCH" >&2; exit 2 ;;
esac

HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$HERE/out"
DEST="$OUT/vmlinux-$ARCH"
URL="https://s3.amazonaws.com/spec.ccfc.min/$KEY"
mkdir -p "$OUT"

sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

if [ -f "$DEST" ] && [ "$(sha "$DEST")" = "$SHA256" ]; then
  echo "fetch-kernel: $DEST verified ($SHA256)"
else
  rm -f "$DEST"
  echo "fetch-kernel: downloading $URL"
  curl -fL --proto '=https' --tlsv1.2 -o "$DEST.part" "$URL"
  GOT="$(sha "$DEST.part")"
  if [ "$GOT" != "$SHA256" ]; then
    echo "fetch-kernel: SHA-256 mismatch: expected $SHA256 got $GOT" >&2
    rm -f "$DEST.part"; exit 1
  fi
  mv "$DEST.part" "$DEST"
  echo "fetch-kernel: $DEST verified ($SHA256)"
fi

# Maintain this artifact's line in out/SHA256SUMS
touch "$OUT/SHA256SUMS"
grep -v "  vmlinux-$ARCH\$" "$OUT/SHA256SUMS" > "$OUT/SHA256SUMS.tmp" || true
echo "$SHA256  vmlinux-$ARCH" >> "$OUT/SHA256SUMS.tmp"
sort -k2 "$OUT/SHA256SUMS.tmp" > "$OUT/SHA256SUMS"; rm -f "$OUT/SHA256SUMS.tmp"
