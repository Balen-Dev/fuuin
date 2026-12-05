#!/usr/bin/env bash
# Verifies the x86_64 guest on a fresh x86_64 Linux machine with KVM: the
# laptop running Arch, or a WSL2 distro on Windows 11. Each stage prints what
# it does and can be run alone. The stages, in order:
#
#   prereqs    refuse a non x86_64 host, check /dev/kvm, name what is missing
#   install    scripts/install-linux.sh (builds fuuin, Firecracker, jailer)
#   assets     the x86_64 kernel, rootfs and persona pack into guest/out
#   symbols    the x86_64 kernel symbol map, generated twice and compared
#   tests      scripts/run-sandbox-tests.sh (boot and end to end suites)
#   session    one real sandbox session on a harmless sample, run by hand
#   check DIR  the evidence folder of that session
#   copy-back  which files to carry back to the Mac
#
# Usage: scripts/verify-x86.sh [stage]      (default: all stages but session,
#        check and copy-back, which it then explains)
#
# FUUIN_COPY_FROM names a directory holding the x86_64 artifacts (a USB stick,
# an scp target) to use instead of downloading the release.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$ROOT/guest/out"
TAG="guest-x86_64-v3"
REPO="Balen-Dev/fuuin"
MAP="$ROOT/guest/kernel-symbols-x86_64.txt"
STAGE="${1:-all}"

say() { printf '\n== verify-x86: %s\n' "$*"; }
die() { echo "verify-x86: $*" >&2; exit 1; }
sha() { sha256sum "$1" | cut -d' ' -f1; }
is_wsl() { grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null || [ -e /proc/sys/fs/binfmt_misc/WSLInterop ]; }

stage_prereqs() {
  say "prereqs"
  case "$(uname -s)/$(uname -m)" in
    Linux/x86_64) echo "host: x86_64 Linux ($(uname -r))" ;;
    *) die "this script is for an x86_64 Linux host, this is $(uname -s)/$(uname -m)" ;;
  esac
  if is_wsl; then echo "WSL2 detected: Fuuin runs inside this distro as a Linux program"; fi
  if [ ! -e /dev/kvm ]; then
    if is_wsl; then
      die "/dev/kvm is missing: nested virtualization is off. Windows 11 has it on by default. On Windows 10 add [wsl2] nestedVirtualization=true to %UserProfile%\\.wslconfig, run wsl --shutdown from Windows and open the distro again."
    fi
    die "/dev/kvm is missing: enable virtualization (VT-x/AMD-V) in firmware and load the kvm module (modprobe kvm_intel or kvm_amd)"
  fi
  if [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
    if is_wsl; then
      die "/dev/kvm is not readable and writable by $(id -un): run sudo groupadd -f kvm, sudo usermod -aG kvm $(id -un), sudo chgrp kvm /dev/kvm and sudo chmod 660 /dev/kvm, then open a new shell, and add command = chgrp kvm /dev/kvm && chmod 660 /dev/kvm under [boot] in /etc/wsl.conf to keep it"
    fi
    die "/dev/kvm is not readable and writable by $(id -un): sudo usermod -aG kvm $(id -un), then log out and in again"
  fi
  echo "/dev/kvm: accessible"
  if command -v cargo >/dev/null; then
    echo "cargo: $(cargo --version)"
  else
    echo "cargo is missing. Install Rust first, then rerun:"
    echo "  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
    echo "  source \"\$HOME/.cargo/env\""
    exit 1
  fi
  for t in curl sha256sum sudo python3; do
    command -v "$t" >/dev/null || die "$t is missing"
  done
  if command -v docker >/dev/null; then
    echo "docker: present (only needed to rebuild the guest)"
  else
    echo "docker: absent (fine, the guest artifacts are downloaded or copied)"
  fi
}

stage_install() {
  say "install"
  # The health check is skipped here: the x86_64 kernel map is still the
  # placeholder at this point, so it would fail and stop the script. The
  # symbols stage runs the health check after the map is generated and pinned.
  bash "$ROOT/scripts/install-linux.sh" --no-doctor
}

# Fetches one file of the release into $OUT/dl-<name>. Plain curl works when
# the repository is public. While it is private the download answers 404,
# and gh (logged in) fetches it instead.
download_release_file() {
  local f="$1" base="$2"
  if curl -fL --proto '=https' --tlsv1.2 -o "$OUT/dl-$f" "$base/$f" 2>/dev/null; then
    return
  fi
  rm -f "$OUT/dl-$f"
  if command -v gh >/dev/null; then
    echo "$base/$f answered an error (a private repository answers 404): fetching it with gh"
    gh release download "$TAG" --repo "$REPO" --pattern "$f" --output "$OUT/dl-$f" --clobber \
      || die "gh could not fetch $f from the $TAG release: run gh auth login, or set FUUIN_COPY_FROM to a directory holding the files"
    return
  fi
  die "$base/$f is not there: the $TAG release is not published, or the repository is private (install and log in to gh, or set FUUIN_COPY_FROM to a directory holding the files)"
}

stage_assets() {
  say "assets"
  mkdir -p "$OUT"
  bash "$ROOT/guest/fetch-kernel.sh" x86_64
  local f
  if [ -n "${FUUIN_COPY_FROM:-}" ]; then
    echo "copying rootfs and persona pack from $FUUIN_COPY_FROM"
    for f in rootfs-x86_64.ext4 persona-x86_64.tar; do
      cp "$FUUIN_COPY_FROM/$f" "$OUT/$f"
    done
    [ -f "$FUUIN_COPY_FROM/SHA256SUMS" ] || die "$FUUIN_COPY_FROM has no SHA256SUMS"
    grep -E '  (rootfs-x86_64\.ext4|persona-x86_64\.tar)$' "$FUUIN_COPY_FROM/SHA256SUMS" > "$OUT/release-sums"
  else
    local base="https://github.com/$REPO/releases/download/$TAG"
    echo "downloading rootfs and persona pack from $base"
    for f in rootfs-x86_64.ext4 persona-x86_64.tar SHA256SUMS; do
      download_release_file "$f" "$base"
    done
    mv "$OUT/dl-rootfs-x86_64.ext4" "$OUT/rootfs-x86_64.ext4"
    mv "$OUT/dl-persona-x86_64.tar" "$OUT/persona-x86_64.tar"
    grep -E '  (rootfs-x86_64\.ext4|persona-x86_64\.tar)$' "$OUT/dl-SHA256SUMS" > "$OUT/release-sums"
    rm -f "$OUT/dl-SHA256SUMS"
  fi
  grep -v -E '  (rootfs-x86_64\.ext4|persona-x86_64\.tar)$' "$OUT/SHA256SUMS" > "$OUT/SHA256SUMS.tmp" || true
  cat "$OUT/release-sums" >> "$OUT/SHA256SUMS.tmp"
  sort -k2 "$OUT/SHA256SUMS.tmp" > "$OUT/SHA256SUMS"
  rm -f "$OUT/SHA256SUMS.tmp" "$OUT/release-sums"
  (cd "$OUT" && sha256sum -c SHA256SUMS)
  echo "the artifacts are in $OUT; the stages below use FUUIN_ASSET_DIR=$OUT"
}

stage_symbols() {
  say "symbols"
  export FUUIN_ASSET_DIR="$OUT"
  local first second
  first="$(mktemp -d)"
  second="$(mktemp -d)"
  # The map must be the same on every boot (the kernel loads at its link
  # address, so KASLR does not move it): generate it twice and compare.
  echo "generating the map a first time"
  FUUIN_BIN="$ROOT/target/release/fuuin" bash "$ROOT/guest/make-kernel-symbols-x86.sh"
  cp "$MAP" "$first/map"
  echo "generating the map a second time"
  FUUIN_BIN="$ROOT/target/release/fuuin" bash "$ROOT/guest/make-kernel-symbols-x86.sh"
  cp "$MAP" "$second/map"
  if cmp -s "$first/map" "$second/map"; then
    echo "the two generations are identical: the map is stable across boots"
  else
    die "the two generations differ (kept at $first/map and $second/map): the kernel map is not stable, do not pin it"
  fi
  cp "$first/map" "$MAP"
  rm -rf "$second"
  local s
  s="$(sha "$MAP")"
  echo "map: $MAP"
  echo "sha256: $s"
  echo "size:   $(wc -c < "$MAP" | tr -d ' ') bytes"
  echo "pinning it in symbols.rs for this build (commit this change with the map)"
  python3 -I "$ROOT/scripts/pin-x86-map.py" "$s" "$ROOT/src/sandbox/runner/evidence/memory/symbols.rs"
  (cd "$ROOT" && cargo fmt --check && cargo test --lib symbols:: && cargo build --release)
  sudo install -m 0755 "$ROOT/target/release/fuuin" /usr/local/bin/fuuin
  fuuin --doctor
}

stage_tests() {
  say "tests"
  export FUUIN_ASSET_DIR="$OUT"
  bash "$ROOT/scripts/run-sandbox-tests.sh"
}

stage_session() {
  say "session"
  local sample="$ROOT/verify-x86-sample.sh"
  cat > "$sample" <<'SAMPLE'
#!/bin/sh
# A harmless sample: prints where it runs, touches a file, tries a file it may not read.
hostname
uname -m
ls /
touch /tmp/verify-x86-was-here
cat /etc/shadow
echo verify-x86-sample-done
SAMPLE
  chmod +x "$sample"
  echo "the sample is $sample. Run this by hand (the session is interactive):"
  echo
  echo "  FUUIN_ASSET_DIR=$OUT fuuin --sandbox $sample --no-net --memory-check end --root-password verify-x86"
  echo
  echo "At the guest prompt run /sample/$(basename "$sample"), then detach with Ctrl-] pressed three times."
  echo "The front prints the folder the evidence was saved to. Then run:"
  echo
  echo "  $0 check <that folder>"
}

stage_check() {
  local dir="${1:-}"
  say "check"
  [ -n "$dir" ] || die "usage: $0 check <session folder>"
  [ -d "$dir" ] || die "$dir is not a directory"
  python3 -I - "$dir" <<'PY'
import json, os, sys
d = sys.argv[1]
fails = []
def need(cond, what):
    if not cond:
        fails.append(what)
def load(name):
    with open(os.path.join(d, name)) as f:
        return json.load(f)
try:
    with open(os.path.join(d, "syscalls.jsonl")) as f:
        lines = [l for l in f if l.strip()]
    need(len(lines) >= 1, "syscalls.jsonl is empty")
    names = {json.loads(l).get("syscall") for l in lines}
    need("execve" in names, "syscalls.jsonl has no execve line")
except FileNotFoundError:
    fails.append("syscalls.jsonl is missing")
try:
    g = load("guest.json")
    need(g.get("connected") is not None, "guest.json: connected is null (the helper never connected)")
    need(g.get("absent") is None, "guest.json: absent = %r" % g.get("absent"))
    need((g.get("kallsyms") or {}).get("status") == "match", "guest.json: kallsyms.status = %r" % (g.get("kallsyms") or {}).get("status"))
    need(g.get("arch") == "x86_64", "guest.json: arch = %r" % g.get("arch"))
    need(not g.get("tamper"), "guest.json: tamper = %r" % g.get("tamper"))
except FileNotFoundError:
    fails.append("guest.json is missing")
try:
    m = load("meta.json")
    need(m.get("arch") == "x86_64", "meta.json: arch = %r" % m.get("arch"))
except FileNotFoundError:
    fails.append("meta.json is missing")
try:
    mem = load("memory.json")
    sym = mem.get("symbols") or ""
    need(sym.startswith("kernel-symbols-x86_64.txt"), "memory.json: symbols = %r" % sym)
except FileNotFoundError:
    fails.append("memory.json is missing (run the session with --memory-check end)")
if fails:
    print("FAIL: " + fails[0])
    for f in fails[1:]:
        print("      " + f)
    sys.exit(1)
print("PASS: the x86_64 guest ran the sample, the helper connected, kallsyms matched the map")
PY
}

stage_copy_back() {
  say "copy-back"
  echo "Copy these files back to the Mac (scp, or a USB stick):"
  echo
  if [ -f "$MAP" ] && ! head -n 1 "$MAP" | grep -q '^# placeholder'; then
    echo "  $MAP"
    echo "      sha256 $(sha "$MAP"), $(wc -c < "$MAP" | tr -d ' ') bytes"
    echo "      goes to guest/kernel-symbols-x86_64.txt; paste the sha256 into PIN_X86_64"
    echo "      (src/sandbox/runner/evidence/memory/symbols.rs) and the sha256, size and"
    echo "      date into guest/PINNED.md (Kernel symbol map). The symbols stage already"
    echo "      wrote the pin into this checkout's symbols.rs: copy that file too, or redo the edit."
  else
    echo "  (no generated kernel map yet: run the symbols stage first)"
  fi
  echo "  $ROOT/run-sandbox-tests.log      the boot and end to end test output"
  echo "  <session folder>/guest.json, meta.json, syscalls.jsonl, memory.json"
  echo "      the evidence of the hand run session (the folder the front printed)"
  echo
  echo "Nothing from guest/out needs to go back unless the artifacts were rebuilt here:"
  echo "the kernel is pinned by key and the rootfs and persona pack come from the $TAG release."
}

case "$STAGE" in
  prereqs) stage_prereqs ;;
  install) stage_install ;;
  assets) stage_assets ;;
  symbols) stage_symbols ;;
  tests) stage_tests ;;
  session) stage_session ;;
  check) stage_check "${2:-}" ;;
  copy-back) stage_copy_back ;;
  all)
    stage_prereqs
    stage_install
    stage_assets
    stage_symbols
    stage_tests
    stage_session
    echo
    echo "After the hand run session and its check, run: $0 copy-back"
    ;;
  *) die "unknown stage $STAGE (prereqs, install, assets, symbols, tests, session, check DIR, copy-back)" ;;
esac
