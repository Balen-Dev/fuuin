#!/usr/bin/env bash
# Offline checks for the pure logic in install-linux.sh (no KVM, no network).
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
# shellcheck disable=SC1091
source ./install-linux.sh

fails=0
eq() { # got want label
  if [ "$1" != "$2" ]; then echo "FAIL: $3: got '$1' want '$2'" >&2; fails=$((fails + 1)); fi
}

eq "$(host_arch x86_64)" x86_64 "x86_64"
eq "$(host_arch amd64)" x86_64 "amd64"
eq "$(host_arch aarch64)" aarch64 "aarch64"
eq "$(host_arch arm64)" aarch64 "arm64"
eq "$(host_arch riscv64)" "" "riscv64 unsupported"
eq "$(fc_sha256 aarch64)" "2a6130ff0338901ff9d7fbd73ce046c6b1c6123889dc84a34d678aa53bd0c0c2" "aarch64 pin"
eq "$(fc_sha256 x86_64)" "1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd" "x86_64 pin"
eq "$(fc_sha256 s390x || echo none)" none "unknown arch has no pin"
eq "$(release_asset aarch64)" fuuin-linux-aarch64 "asset name"
eq "$(release_base_url 0.1.0)" "https://github.com/Balen-Dev/fuuin/releases/download/v0.1.0" "pinned release url"
eq "$(release_base_url "")" "https://github.com/Balen-Dev/fuuin/releases/latest/download" "latest release url"

# The aarch64 pin must agree with the Lima provisioning block.
grep -q "FC_SHA256=\"$FC_SHA256_AARCH64\"" ../lima/fuuin.yaml || { echo "FAIL: pin differs from lima/fuuin.yaml" >&2; fails=$((fails + 1)); }
grep -q "FC_VERSION=\"$FC_VERSION\"" ../lima/fuuin.yaml || { echo "FAIL: version differs from lima/fuuin.yaml" >&2; fails=$((fails + 1)); }

# --dry-run needs no root, no KVM and changes nothing (Linux only).
if [ "$(uname -s)" = Linux ]; then
  out="$(./install-linux.sh --dry-run)"
  case "$out" in *"nothing will be changed"*) ;; *) echo "FAIL: dry run output" >&2; fails=$((fails + 1)) ;; esac
fi

[ "$fails" -eq 0 ] && echo "install-linux.sh checks passed"
exit "$fails"
