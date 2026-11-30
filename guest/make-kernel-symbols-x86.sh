#!/usr/bin/env bash
# Produce the x86_64 kernel symbol map artifact (kernel-symbols-x86_64.txt)
# from the pinned kernel and rootfs, by booting the guest once with
# `fuuin __kernel-symbols`. Run on an x86_64 Linux host with KVM (the laptop,
# a WSL2 distro, or the x86 guest workflow), as the user: the one command that
# needs root runs under sudo.
#
# The runner fetches the guest artifacts as usual: from its cache, from the
# guest-x86_64-v3 release, or from FUUIN_ASSET_DIR when set (a directory
# holding the artifacts, guest/out after guest/fetch-kernel.sh and the rootfs
# and persona builds), which is passed through to the root command.
#
# FUUIN_BIN names the fuuin binary to run (default target/release/fuuin next to
# this checkout, built with `cargo build --release` when it is missing).
#
# Writes guest/kernel-symbols-x86_64.txt, which is committed and compiled into
# the binary (MAP_X86_64 in src/sandbox/runner/evidence/memory/symbols.rs), and
# prints the sha256 and size to paste into PIN_X86_64 there and into
# guest/PINNED.md; a unit test checks the file against that pin.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
NAME="kernel-symbols-x86_64.txt"
DEST="$HERE/$NAME"
FUUIN_BIN="${FUUIN_BIN:-$ROOT/target/release/fuuin}"

sha() { if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

case "$(uname -s)/$(uname -m)" in
  Linux/x86_64) ;;
  *) echo "make-kernel-symbols-x86: needs an x86_64 Linux host (this is $(uname -s)/$(uname -m))" >&2; exit 2 ;;
esac
[ -e /dev/kvm ] || { echo "make-kernel-symbols-x86: /dev/kvm is missing (see fuuin --doctor)" >&2; exit 2; }

if [ ! -x "$FUUIN_BIN" ]; then
  echo "make-kernel-symbols-x86: $FUUIN_BIN is missing; building it (cargo build --release)"
  (cd "$ROOT" && cargo build --release)
fi
[ -x "$FUUIN_BIN" ] || { echo "make-kernel-symbols-x86: no fuuin binary at $FUUIN_BIN" >&2; exit 1; }

ENV_ARGS=()
if [ -n "${FUUIN_ASSET_DIR:-}" ]; then
  ENV_ARGS=("FUUIN_ASSET_DIR=$FUUIN_ASSET_DIR")
  # A locally built rootfs is accepted by its own hash (see assets.rs).
  if [ -n "${FUUIN_DEV_ROOTFS_SHA256:-}" ]; then
    ENV_ARGS+=("FUUIN_DEV_ROOTFS_SHA256=$FUUIN_DEV_ROOTFS_SHA256")
  fi
fi

trap 'sudo rm -f "$DEST.part" 2>/dev/null || true' EXIT

echo "make-kernel-symbols-x86: booting the pinned x86_64 guest..."
# The command ends by printing "<sha256>  <size>"; the output is shown and
# kept to check the file against it.
RUN_LOG="$(sudo env ${ENV_ARGS[@]+"${ENV_ARGS[@]}"} "$FUUIN_BIN" __kernel-symbols "$DEST.part" | tee /dev/stderr)"
RUN_SHA="$(printf '%s\n' "$RUN_LOG" | tr -d '\r' | grep -E '^[0-9a-f]{64}  [0-9]+$' | tail -n 1 | cut -d' ' -f1 || true)"
if [ -z "$RUN_SHA" ]; then
  echo "make-kernel-symbols-x86: fuuin printed no sha256 line" >&2
  exit 1
fi
sudo chown "$(id -u):$(id -g)" "$DEST.part"
GOT_SHA="$(sha "$DEST.part")"
if [ "$GOT_SHA" != "$RUN_SHA" ]; then
  echo "make-kernel-symbols-x86: file mismatch: fuuin wrote $RUN_SHA, the file is $GOT_SHA" >&2
  exit 1
fi
if head -n 1 "$DEST.part" | grep -q '^# placeholder'; then
  echo "make-kernel-symbols-x86: the generated file looks like a placeholder" >&2
  exit 1
fi
mv "$DEST.part" "$DEST"

SHA="$(sha "$DEST")"
SIZE="$(wc -c < "$DEST" | tr -d ' ')"
echo "make-kernel-symbols-x86: wrote $DEST"
echo "sha256: $SHA"
echo "size:   $SIZE bytes"
echo "Paste the sha256 into PIN_X86_64 (src/sandbox/runner/evidence/memory/symbols.rs, as Some(\"...\"))"
echo "and the sha256 and size into guest/PINNED.md (Kernel symbol map), then rebuild:"
echo "the map is compiled into the binary."
