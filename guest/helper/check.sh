#!/bin/sh
# Runs fmt, clippy and tests inside the same toolchain image the guest build uses.
# Pinned image tag (Task 9's Dockerfile reuses it): rust:1.100-alpine3.22
set -eu
cd "$(dirname "$0")"
exec docker run --rm --platform linux/arm64 \
  -v "$PWD":/work -w /work \
  -e CARGO_TARGET_DIR=/tmp/target \
  rust:1.100-alpine3.22 sh -ec '
    apk add --no-cache musl-dev >/dev/null
    rustup component add rustfmt clippy >/dev/null 2>&1 || true
    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
  '
