#!/usr/bin/env bash
# Runs the two sandbox test suites on a Linux host with KVM, Firecracker and
# the guest assets: tests/sandbox_boot.rs as root and tests/sandbox_e2e.rs as
# the user (its front runs the runner under sudo). Both are `#[ignore]`d, so
# plain `cargo test` never boots a guest; this script runs them on purpose.
#
# Usage: scripts/run-sandbox-tests.sh [boot|e2e|all]   (default: all)
#
# Environment passed through: FUUIN_ASSET_DIR (a directory with the guest
# artifacts, else they are downloaded from the release), FUUIN_DEV_ROOTFS_SHA256
# (with FUUIN_ASSET_DIR, for a rootfs built locally), FUUIN_ROOT_PASSWORD (the
# boot tests' guest root password, a throwaway default is used when unset).
# sudo must not prompt: `sudo -v` is run first, and CI uses passwordless sudo.
# The full output goes to run-sandbox-tests.log next to this script's parent
# (the repository root), one summary line per suite is printed at the end.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WHICH="${1:-all}"
case "$WHICH" in boot|e2e|all) ;; *) echo "usage: $0 [boot|e2e|all]" >&2; exit 2 ;; esac
LOG="$ROOT/run-sandbox-tests.log"
: > "$LOG"

die() { echo "run-sandbox-tests: $*" >&2; exit 1; }
[ "$(uname -s)" = Linux ] || die "the sandbox tests boot a guest on a Linux host (on the Mac, see tests/sandbox_e2e.rs for the Lima path)"
[ -e /dev/kvm ] || die "/dev/kvm is missing (see fuuin --doctor)"
command -v cargo >/dev/null || die "cargo not found"
command -v python3 >/dev/null || die "python3 is needed to read cargo's build output"
command -v firecracker >/dev/null || die "firecracker not on PATH (run scripts/install-linux.sh)"
command -v jailer >/dev/null || die "jailer not on PATH (run scripts/install-linux.sh)"

export FUUIN_ROOT_PASSWORD="${FUUIN_ROOT_PASSWORD:-e2e-root-pw}"
PASS_ENV=()
for k in FUUIN_ASSET_DIR FUUIN_DEV_ROOTFS_SHA256 FUUIN_ROOT_PASSWORD; do
  if [ -n "${!k:-}" ]; then PASS_ENV+=("$k=${!k}"); fi
done

echo "run-sandbox-tests: building the test binaries"
cd "$ROOT"
BINS="$(cargo test --no-run --message-format=json --test sandbox_boot --test sandbox_e2e 2>>"$LOG" \
  | python3 -I -c '
import json, sys
for line in sys.stdin:
    try:
        m = json.loads(line)
    except ValueError:
        continue
    if m.get("reason") == "compiler-artifact" and m.get("executable") and m["target"]["kind"] == ["test"]:
        print(m["target"]["name"], m["executable"])
')"
BOOT_BIN="$(printf '%s\n' "$BINS" | awk '$1 == "sandbox_boot" { print $2 }')"
E2E_BIN="$(printf '%s\n' "$BINS" | awk '$1 == "sandbox_e2e" { print $2 }')"
[ -x "${BOOT_BIN:-}" ] || die "no sandbox_boot test binary was built"
[ -x "${E2E_BIN:-}" ] || die "no sandbox_e2e test binary was built"

echo "run-sandbox-tests: sudo must not prompt during the runs"
sudo -v
# The end to end front runs the runner under sudo on a terminal of its own.
# Where sudo keeps its ticket per terminal (Arch's default), that sudo
# prompts there with nobody to answer, and every test times out. `script`
# opens a fresh terminal the same way, so this is the same check.
if ! script -qec 'sudo -n true' /dev/null >/dev/null 2>&1; then
  die "sudo still prompts on a fresh terminal. For this run, allow it without a password: \
echo \"$(id -un) ALL=(ALL) NOPASSWD: ALL\" | sudo tee /etc/sudoers.d/90-fuuin-tests, \
and remove that file afterwards"
fi

SUMMARY=()
run_suite() {
  local name="$1"; shift
  echo "run-sandbox-tests: $name"
  if "$@" --test-threads=1 --ignored --nocapture >>"$LOG" 2>&1; then
    SUMMARY+=("$name: PASS")
  else
    SUMMARY+=("$name: FAIL (see $LOG)")
    FAILED=1
  fi
}
FAILED=0
if [ "$WHICH" = boot ] || [ "$WHICH" = all ]; then
  run_suite "sandbox_boot (as root)" sudo env "${PASS_ENV[@]}" "$BOOT_BIN"
fi
if [ "$WHICH" = e2e ] || [ "$WHICH" = all ]; then
  run_suite "sandbox_e2e (as $(id -un))" env "${PASS_ENV[@]}" "$E2E_BIN"
fi
printf '%s\n' "${SUMMARY[@]}"
grep -E '^test result:' "$LOG" || true
exit "$FAILED"
