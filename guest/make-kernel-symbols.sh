#!/usr/bin/env bash
# Produce the kernel symbol map artifact (kernel-symbols-aarch64.txt) from
# the pinned kernel and rootfs, by booting the guest once inside the Lima VM
# with `fuuin __kernel-symbols`. Run on the Mac after scripts/install-macos.sh
# (the VM's /usr/local/bin/fuuin must be a build that has the command).
# The x86_64 map is produced by its sibling, make-kernel-symbols-x86.sh, on an
# x86_64 Linux host with KVM.
#
# The runner fetches the guest artifacts as usual: from its cache, from the
# release named by GUEST_RELEASE_TAG, or from FUUIN_ASSET_DIR when set (a
# directory inside the VM holding the artifacts), which is passed through.
#
# Writes guest/kernel-symbols-aarch64.txt, which is committed and compiled
# into the binary (MAP_AARCH64 in src/sandbox/runner/evidence/memory/symbols.rs),
# and prints the sha256 and size to paste into guest/PINNED.md and
# EMBEDDED_SHA256 there; a unit test checks the file against that pin.
# The runner's parser needs only the `Kernel code` and `Kernel data` iomem
# lines plus `_stext` in kallsyms.
set -euo pipefail

INSTANCE="${FUUIN_LIMA_INSTANCE:-fuuin}"
NAME="kernel-symbols-aarch64.txt"
VM_OUT="/tmp/$NAME"

HERE="$(cd "$(dirname "$0")" && pwd)"
DEST="$HERE/$NAME"

sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

if ! command -v limactl >/dev/null 2>&1; then
  echo "make-kernel-symbols: limactl not found; run scripts/install-macos.sh first" >&2
  exit 1
fi

ENV_ARGS=()
if [ -n "${FUUIN_ASSET_DIR:-}" ]; then
  ENV_ARGS=("FUUIN_ASSET_DIR=$FUUIN_ASSET_DIR")
fi

trap 'rm -f "$DEST.part"' EXIT

echo "make-kernel-symbols: booting the pinned guest in '$INSTANCE'..."
# The command ends by printing "<sha256>  <size>"; the output is shown and
# kept to check the copy against it.
RUN_LOG="$(limactl shell "$INSTANCE" -- sudo env ${ENV_ARGS[@]+"${ENV_ARGS[@]}"} fuuin __kernel-symbols "$VM_OUT" | tee /dev/stderr)"
VM_SHA="$(printf '%s\n' "$RUN_LOG" | tr -d '\r' | grep -E '^[0-9a-f]{64}  [0-9]+$' | tail -n 1 | cut -d' ' -f1 || true)"
if [ -z "$VM_SHA" ]; then
  echo "make-kernel-symbols: the VM printed no sha256 line" >&2
  exit 1
fi

# The VM has no mounts of the Mac's folders: copy the file out through cat,
# then remove it from the VM.
limactl shell "$INSTANCE" -- cat "$VM_OUT" > "$DEST.part"
limactl shell "$INSTANCE" -- sudo rm -f "$VM_OUT"
GOT_SHA="$(sha "$DEST.part")"
if [ "$GOT_SHA" != "$VM_SHA" ]; then
  echo "make-kernel-symbols: copy mismatch: the VM wrote $VM_SHA, the copy is $GOT_SHA" >&2
  exit 1
fi
mv "$DEST.part" "$DEST"

SHA="$(sha "$DEST")"
SIZE="$(wc -c < "$DEST" | tr -d ' ')"
echo "make-kernel-symbols: wrote $DEST"
echo "sha256: $SHA"
echo "size:   $SIZE bytes"
echo "Paste the sha256 into PIN_AARCH64 (src/sandbox/runner/evidence/memory/symbols.rs)"
echo "and the sha256 and size into guest/PINNED.md (Kernel symbol map), then rebuild:"
echo "the map is compiled into the binary (scripts/install-macos.sh rebuilds the VM's)."
