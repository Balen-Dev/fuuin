#!/bin/sh
# Runs fmt, clippy and tests inside the same toolchain image the guest build uses.
# Pinned image tag (the guest Dockerfile reuses it): rust:1.100-alpine3.22
# Usage: check.sh [aarch64|x86_64]  (default: aarch64). The tests select the
# syscall table by target architecture, so run both before a release.
set -eu
cd "$(dirname "$0")"
case "${1:-aarch64}" in
  aarch64|arm64) PLATFORM=linux/arm64 ;;
  x86_64|amd64)  PLATFORM=linux/amd64 ;;
  *) echo "check.sh: unsupported arch $1" >&2; exit 2 ;;
esac
exec docker run --rm --platform "$PLATFORM" \
  -v "$PWD":/work -w /work \
  -e CARGO_TARGET_DIR=/tmp/target \
  rust:1.100-alpine3.22 sh -ec '
    apk add --no-cache musl-dev >/dev/null
    rustup component add rustfmt clippy >/dev/null 2>&1 || true
    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
  '
