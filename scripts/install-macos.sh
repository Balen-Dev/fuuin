#!/usr/bin/env bash
# Fuuin macOS installer: creates/starts the "fuuin" Lima VM (Firecracker host),
# checks and fixes its isolation from the Mac, builds the Linux runner inside it, installs the runner's packages there
# (tcpdump for existing VMs), builds the macOS CLI, and runs --doctor.
# Idempotent: re-running on a running instance only rebuilds and reinstalls.
set -euo pipefail

INSTANCE="fuuin"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
START_TS=$SECONDS

die() { echo "error: $*" >&2; exit 1; }

# 1. Platform checks
[ "$(uname -m)" = "arm64" ] || die "Apple Silicon (arm64) is required; Intel Macs are not supported (nested virtualization needs M3 or newer)."
macos_major="$(sw_vers -productVersion | cut -d. -f1)"
[ "$macos_major" -ge 15 ] || die "macOS 15 or newer is required (found $(sw_vers -productVersion))."

command -v cargo >/dev/null || die "cargo not found; install Rust from https://rustup.rs"

# 2. Lima
if ! command -v limactl >/dev/null 2>&1; then
  command -v brew >/dev/null 2>&1 || die "Homebrew is required to install Lima (https://brew.sh)."
  brew install lima
fi

# 3. Resources: half the cores (min 2), half the RAM (min 6 GiB)
ncpu="$(sysctl -n hw.ncpu)"
mem_gib=$(( $(sysctl -n hw.memsize) / 1073741824 ))
CPUS=$(( ncpu / 2 )); [ "$CPUS" -ge 2 ] || CPUS=2
MEM_GIB=$(( mem_gib / 2 )); [ "$MEM_GIB" -ge 6 ] || MEM_GIB=6

# 4. Host binary first: it checks and fixes the VM's isolation settings below.
echo "Building the macOS binary..."
(cd "$ROOT" && cargo build --release)
HOST_BIN="$ROOT/target/release/fuuin"

# 5. Instance
status="$(limactl list --format '{{.Status}}' "$INSTANCE" 2>/dev/null || true)"
if [ -z "$status" ]; then
  echo "Creating Lima instance '$INSTANCE' (${CPUS} CPUs, ${MEM_GIB} GiB)..."
  limactl create --name "$INSTANCE" --cpus "$CPUS" --memory "$MEM_GIB" --tty=false "$ROOT/lima/fuuin.yaml"
  limactl start "$INSTANCE"
elif [ "$status" != "Running" ]; then
  echo "Starting Lima instance '$INSTANCE' (was $status)..."
  limactl start "$INSTANCE"
fi

# 6. Isolation: no host folders, no port forwards to the Mac, no agent or X11
# forwarding. Lima merges ~/.lima/_config/default.yaml and override.yaml into
# every instance, and VMs made from an older lima/fuuin.yaml lack the port
# forward rule, so the effective settings are read back from Lima and, when
# they are open, rewritten (the VM restarts once). Fails when a global Lima
# file keeps a setting open.
echo "Checking the VM's isolation settings..."
"$HOST_BIN" __harden-lima || die "the Lima VM could not be isolated from the Mac (see above)."

# 7. Build the runner inside the VM from a fresh copy of the source
echo "Copying source into the VM..."
# limactl copy with a relative target ("$INSTANCE:fuuin-src/") can exit 0 and
# copy nothing (limactl 2.2.1), so every path here is absolute.
VM_HOME="$(limactl shell "$INSTANCE" -- bash -c 'printf %s "$HOME"')"
case "$VM_HOME" in
  /*) ;;
  *) die "could not find the home folder inside the VM (got '$VM_HOME')." ;;
esac
case "$VM_HOME" in
  *[!A-Za-z0-9._/-]*) die "unexpected home folder inside the VM: '$VM_HOME'." ;;
esac
VM_SRC="$VM_HOME/fuuin-src"
limactl shell "$INSTANCE" -- rm -rf "$VM_SRC"
limactl shell "$INSTANCE" -- mkdir -p "$VM_SRC"
(cd "$ROOT" && limactl copy -r Cargo.toml Cargo.lock src guest/kernel-symbols-aarch64.txt guest/kernel-symbols-x86_64.txt "$INSTANCE:$VM_SRC/")
limactl shell "$INSTANCE" -- test -f "$VM_SRC/Cargo.toml" \
  || die "copying the source into the VM failed: $VM_SRC/Cargo.toml is missing."
# include_str! wants both maps under guest/; limactl copy lands them in fuuin-src/
limactl shell "$INSTANCE" -- bash -lc 'cd ~/fuuin-src && mkdir -p guest && mv kernel-symbols-aarch64.txt kernel-symbols-x86_64.txt guest/'
echo "Building the runner inside the VM..."
limactl shell "$INSTANCE" -- bash -lc 'cd ~/fuuin-src && CARGO_TARGET_DIR=$HOME/fuuin-target cargo build --release'
limactl shell "$INSTANCE" -- sudo install -m 0755 fuuin-target/release/fuuin /usr/local/bin/fuuin
# VMs created before session evidence lack tcpdump (packet capture); new ones
# get it from lima/fuuin.yaml. apt-get keeps an installed package as is.
echo "Installing the runner's packages in the VM..."
# The package lists may be stale (or absent) in an old VM: refresh them first.
limactl shell "$INSTANCE" -- sudo env DEBIAN_FRONTEND=noninteractive apt-get update
limactl shell "$INSTANCE" -- sudo env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends tcpdump

# 8. Host binary
mkdir -p "$HOME/.local/bin"
install -m 0755 "$HOST_BIN" "$HOME/.local/bin/fuuin"
case ":$PATH:" in
  *":$HOME/.local/bin:"*) ;;
  *) echo "note: $HOME/.local/bin is not on your PATH; add it to your shell profile." ;;
esac

echo "Install took $(( SECONDS - START_TS ))s."

# 9. Verify
"$HOME/.local/bin/fuuin" --doctor
