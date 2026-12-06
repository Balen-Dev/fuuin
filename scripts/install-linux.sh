#!/usr/bin/env bash
# Fuuin Linux installer: checks /dev/kvm, installs the runner's packages
# (iptables, iproute2, e2fsprogs, tcpdump, util-linux) with the distro's
# package manager, installs pinned and checksum-verified Firecracker + jailer
# into /usr/local/bin, installs fuuin (built from source, or downloaded from
# the GitHub release with --release), and runs --doctor.
# Idempotent: packages whose tools are present are not reinstalled, and pinned
# binaries already present at the right version are kept.
#
# Usage: scripts/install-linux.sh [--release [--version X.Y.Z] [--skip-provenance]] [--dry-run] [--no-doctor] [--no-wsl-harden]
#
# --release downloads over public HTTPS with curl. Without --version it
# installs the version in the Cargo.toml next to this script. Used on its own
# (no Cargo.toml), it needs --version: it never falls back to whatever the
# latest release is. The binary's build provenance attestation is verified
# with the GitHub CLI (gh, installed and logged in to github.com) before it
# is installed. When that cannot be done (no gh, gh not logged in, or a
# release from before attestations, v0.6.0 and older) the install stops,
# unless --skip-provenance is given, which installs after the release's own
# SHA256SUMS check only.
#
# The Firecracker pin below matches the one in lima/fuuin.yaml (v1.18.0).
set -euo pipefail

FC_VERSION="v1.18.0"
# sha256 of the release tarballs, from the v1.18.0 release's .sha256.txt files
# (checked against the downloaded tarballs on 2026-11-21).
FC_SHA256_X86_64="1ac8eec866dd5eea14efecf6323e22b23eea24054545338a5b34bc5bca6623cd"
FC_SHA256_AARCH64="2a6130ff0338901ff9d7fbd73ce046c6b1c6123889dc84a34d678aa53bd0c0c2"
FC_BASE="https://github.com/firecracker-microvm/firecracker/releases/download/${FC_VERSION}"
RELEASE_REPO="Balen-Dev/fuuin"
BIN_DIR="${FUUIN_BIN_DIR:-/usr/local/bin}"

die() { echo "error: $*" >&2; exit 1; }
say() { echo "==> $*"; }

# Maps `uname -m` to the release arch name; empty output means unsupported.
host_arch() {
  case "$1" in
    x86_64 | amd64) echo "x86_64" ;;
    aarch64 | arm64) echo "aarch64" ;;
    *) echo "" ;;
  esac
}

# Pinned Firecracker tarball sha256 for an arch.
fc_sha256() {
  case "$1" in
    x86_64) echo "$FC_SHA256_X86_64" ;;
    aarch64) echo "$FC_SHA256_AARCH64" ;;
    *) return 1 ;;
  esac
}

# Release asset name of the prebuilt fuuin for an arch.
release_asset() { echo "fuuin-linux-$1"; }

# Download base URL for a release version. A version is required: the
# latest release is whatever was published last, so installing it without
# naming it would install a root-run binary nobody chose.
release_base_url() {
  [ -n "$1" ] || return 1
  echo "https://github.com/${RELEASE_REPO}/releases/download/v$1"
}

# A release version as the tags use it (X.Y.Z, with an optional pre-release
# or build suffix). It ends up in a URL and in the tag ref given to gh, so
# nothing else passes.
valid_version() {
  [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][0-9A-Za-z.-]+)?$ ]]
}

# The version in the URL that github.com/<repo>/releases/latest redirects to
# (".../releases/tag/vX.Y.Z"). Empty when it does not look like a release tag.
version_from_tag_url() {
  local url="${1%$'\r'}" v
  v="${url##*/releases/tag/v}"
  if [ "$v" != "$url" ] && valid_version "$v"; then echo "$v"; fi
}

# The latest release's version, only to tell the user what to pass to
# --version. Best effort: empty when it cannot be resolved.
latest_release_version() {
  local url
  url="$(curl --silent --show-error --proto '=https' --tlsv1.2 --connect-timeout 20 \
    --output /dev/null --write-out '%{redirect_url}' \
    "https://github.com/${RELEASE_REPO}/releases/latest" 2>/dev/null)" || return 0
  version_from_tag_url "$url"
}

# Fetches a URL to a file over HTTPS only (redirects included), failing on
# HTTP errors instead of saving an error page.
fetch() {
  curl --fail --location --silent --show-error --proto '=https' --proto-redir '=https' \
    --tlsv1.2 --retry 3 --connect-timeout 20 -o "$2" "$1"
}

# One cleanup list and one EXIT trap for all temp dirs. make_tmp sets $TMP
# (no subshell, so the list is really extended).
TMP_DIRS=()
cleanup() { [ "${#TMP_DIRS[@]}" -eq 0 ] || rm -rf "${TMP_DIRS[@]}"; }
trap cleanup EXIT
make_tmp() { TMP="$(mktemp -d)"; TMP_DIRS+=("$TMP"); }

# The package manager for an os-release file (default /etc/os-release, or
# $FUUIN_OS_RELEASE): apt, pacman, dnf, zypper or apk, from ID and then each
# ID_LIKE word. Empty output means unknown. Mirrors src/distro.rs.
pkg_manager() {
  local file="${1:-${FUUIN_OS_RELEASE:-/etc/os-release}}" id="" like="" line w
  local -a words
  [ -r "$file" ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in
      ID=*) id="${line#ID=}" ;;
      ID_LIKE=*) like="${line#ID_LIKE=}" ;;
    esac
  done <"$file"
  read -r -a words <<<"$(printf '%s %s' "$id" "$like" | tr -d "\"'" | tr '[:upper:]' '[:lower:]')"
  for w in "${words[@]}"; do
    case "$w" in
      debian | ubuntu) echo apt; return ;;
      arch) echo pacman; return ;;
      fedora | rhel | centos) echo dnf; return ;;
      opensuse | opensuse-leap | opensuse-tumbleweed | sles | suse) echo zypper; return ;;
      alpine) echo apk; return ;;
    esac
  done
}

# The packages the runner needs, with the manager's names (Fedora/RHEL call
# iproute2 "iproute").
runner_packages() {
  case "$1" in
    dnf) echo "iptables iproute e2fsprogs tcpdump util-linux" ;;
    *) echo "iptables iproute2 e2fsprogs tcpdump util-linux" ;;
  esac
}

# The command a person would type to install the runner's packages.
pkg_install_hint() {
  local pkgs
  pkgs="$(runner_packages "$1")"
  case "$1" in
    apt) echo "sudo apt install $pkgs" ;;
    pacman) echo "sudo pacman -S $pkgs" ;;
    dnf) echo "sudo dnf install $pkgs" ;;
    zypper) echo "sudo zypper install $pkgs" ;;
    apk) echo "sudo apk add $pkgs" ;;
    *) echo "install these packages with your package manager: $(runner_packages "")" ;;
  esac
}

# The tools the runner calls (src/distro.rs RUNNER_TOOLS). sbin directories
# are searched too: they are not on every user's PATH.
RUNNER_TOOLS=(ip iptables mkfs.ext4 debugfs e2fsck tcpdump mount flock)
missing_runner_tools() {
  local t
  for t in "${RUNNER_TOOLS[@]}"; do
    PATH="$PATH:/usr/local/sbin:/usr/sbin:/sbin" command -v "$t" >/dev/null 2>&1 || echo "$t"
  done
}

# Prints "$@" prefixed with sudo unless already root.
as_root() {
  if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi
}

is_wsl() {
  grep -qi microsoft /proc/sys/kernel/osrelease 2>/dev/null || [ -e /proc/sys/fs/binfmt_misc/WSLInterop ]
}

check_kvm() {
  if [ ! -e /dev/kvm ]; then
    if is_wsl; then
      die "/dev/kvm does not exist inside WSL2: nested virtualization is off. Windows 11 has it on by default. On Windows 10 add [wsl2] nestedVirtualization=true to %UserProfile%\\.wslconfig, run wsl --shutdown from Windows and open the distro again."
    fi
    die "/dev/kvm does not exist. Enable virtualization (VT-x/AMD-V) in firmware and load the kvm module (modprobe kvm_intel or kvm_amd)."
  fi
  if [ ! -r /dev/kvm ] || [ ! -w /dev/kvm ]; then
    if is_wsl; then
      die "/dev/kvm is not readable and writable by $(id -un). WSL2 distros usually have no kvm group and no udev, so make one rather than opening /dev/kvm to every user: sudo groupadd -f kvm, sudo usermod -aG kvm \"$(id -un)\", sudo chgrp kvm /dev/kvm and sudo chmod 660 /dev/kvm, then open a new shell. To keep it across restarts add command = chgrp kvm /dev/kvm && chmod 660 /dev/kvm under [boot] in /etc/wsl.conf. Then rerun."
    fi
    die "/dev/kvm is not readable and writable by $(id -un). Join the kvm group: sudo usermod -aG kvm \"$(id -un)\" then log out and in again, and rerun."
  fi
}

# /etc/wsl.conf content ($1, or nothing when the file is absent) with every
# Windows drive mount closed to other Linux users: the [automount] options
# keep what they had except umask, fmask and dmask, and end in umask=077.
# The section is added when missing. Without this, drvfs mounts are open to
# every user in the distro, the jailer's user among them.
wsl_conf_hardened() {
  local f="${1:-/dev/null}"
  [ -e "$f" ] || f=/dev/null
  awk '
    function fix(v,   n, i, a, k, out) {
      gsub(/^"|"$/, "", v)
      n = split(v, a, ",")
      out = ""
      for (i = 1; i <= n; i++) {
        k = a[i]
        gsub(/^[ \t]+|[ \t]+$/, "", k)
        if (k == "" || k ~ /^(umask|fmask|dmask)=/) continue
        out = out (out == "" ? "" : ",") k
      }
      return out (out == "" ? "" : ",") "umask=077"
    }
    { sub(/\r$/, "") }
    /^[ \t]*\[/ {
      if (insec && !done) { print "options = \"umask=077\""; done = 1 }
      insec = (tolower($0) ~ /^[ \t]*\[automount\][ \t]*([#;].*)?$/)
      print
      next
    }
    insec && tolower($0) ~ /^[ \t]*options[ \t]*=/ {
      v = $0
      sub(/^[^=]*=[ \t]*/, "", v)
      sub(/[ \t]+$/, "", v)
      print "options = \"" fix(v) "\""
      done = 1
      next
    }
    { print }
    END {
      if (insec && !done) { print "options = \"umask=077\""; done = 1 }
      if (!done) { print ""; print "[automount]"; print "options = \"umask=077\"" }
    }
  ' "$f"
}

# True when wsl.conf ($1) already closes the Windows drives as above
# (spacing aside).
wsl_conf_is_hardened() {
  local f="$1" cur
  [ -e "$f" ] || return 1
  cur="$(tr -d ' \t\r' <"$f")"
  [ "$cur" = "$(wsl_conf_hardened "$f" | tr -d ' \t\r')" ]
}

# Inside WSL2, close the Windows drives to other Linux users in
# /etc/wsl.conf (a copy of the old file is kept as wsl.conf.fuuin-bak). The
# new mount options apply after `wsl --shutdown` from Windows.
harden_wsl() {
  local conf="${FUUIN_WSL_CONF:-/etc/wsl.conf}" tmp
  if wsl_conf_is_hardened "$conf"; then
    say "Windows drives already closed to other users in $conf"
    return
  fi
  make_tmp
  tmp="$TMP/wsl.conf"
  wsl_conf_hardened "$conf" >"$tmp"
  if [ -e "$conf" ]; then as_root cp -p "$conf" "$conf.fuuin-bak"; fi
  as_root install -m 0644 "$tmp" "$conf"
  say "Closed the Windows drives to other Linux users in $conf (old file: $conf.fuuin-bak)"
  echo "note: run wsl --shutdown from Windows and open the distro again for this to take effect; fuuin --doctor checks it."
}

install_packages() {
  local mgr missing pkgs
  missing="$(missing_runner_tools | tr '\n' ' ')"
  if [ -z "$missing" ]; then
    say "Runner packages already installed"
    return
  fi
  mgr="$(pkg_manager)"
  [ -n "$mgr" ] || die "missing tools: ${missing% }; this distro's package manager is unknown, so $(pkg_install_hint "")"
  # shellcheck disable=SC2207
  pkgs=($(runner_packages "$mgr"))
  say "Installing ${pkgs[*]} with $mgr (missing: ${missing% })"
  case "$mgr" in
    apt)
      as_root env DEBIAN_FRONTEND=noninteractive apt-get update \
        && as_root env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${pkgs[@]}"
      ;;
    pacman) as_root pacman -S --needed --noconfirm "${pkgs[@]}" ;;
    dnf) as_root dnf install -y "${pkgs[@]}" ;;
    zypper) as_root zypper --non-interactive install "${pkgs[@]}" ;;
    apk) as_root apk add "${pkgs[@]}" ;;
  esac || die "installing packages failed; run it yourself: $(pkg_install_hint "$mgr")"
}

install_firecracker() {
  local arch="$1" sha tgz tmp
  local want="${FC_VERSION}"
  if "$BIN_DIR/firecracker" --version 2>/dev/null | grep -qE "(^|[^0-9.])${want//./\.}([^0-9.]|$)" \
    && "$BIN_DIR/jailer" --version 2>/dev/null | grep -qE "(^|[^0-9.])${want//./\.}([^0-9.]|$)"; then
    say "Firecracker and jailer $FC_VERSION already installed"
    return
  fi
  sha="$(fc_sha256 "$arch")"
  tgz="firecracker-${FC_VERSION}-${arch}.tgz"
  make_tmp
  tmp="$TMP"
  say "Downloading Firecracker $FC_VERSION ($arch)"
  curl -fsSL -o "$tmp/$tgz" "${FC_BASE}/${tgz}"
  echo "${sha}  $tmp/$tgz" | sha256sum -c - >/dev/null || die "checksum mismatch for $tgz; refusing to install"
  tar -xzf "$tmp/$tgz" -C "$tmp"
  as_root install -m 0755 "$tmp/release-${FC_VERSION}-${arch}/firecracker-${FC_VERSION}-${arch}" "$BIN_DIR/firecracker"
  as_root install -m 0755 "$tmp/release-${FC_VERSION}-${arch}/jailer-${FC_VERSION}-${arch}" "$BIN_DIR/jailer"
  say "Installed firecracker and jailer to $BIN_DIR"
}

install_fuuin_source() {
  local root="$1"
  command -v cargo >/dev/null || die "cargo not found; install Rust from https://rustup.rs (or use --release)."
  say "Building fuuin from source"
  (cd "$root" && cargo build --release)
  as_root install -m 0755 "$root/target/release/fuuin" "$BIN_DIR/fuuin"
}

# gh is installed and logged in to github.com (gh attestation verify calls
# the GitHub API). Only github.com is asked about: a plain `gh auth status`
# also fails when some other host or account has a stale login.
gh_installed() { command -v gh >/dev/null; }
gh_logged_in() { gh auth status --hostname github.com >/dev/null 2>&1; }

# True when a release version was published before build provenance
# attestations existed (v0.6.0 and older), so there is nothing to verify.
predates_attestations() {
  local major minor rest
  major="${1%%.*}"
  rest="${1#*.}"
  minor="${rest%%.*}"
  [[ "$major" =~ ^[0-9]+$ && "$minor" =~ ^[0-9]+$ ]] || return 1
  [ "$((10#$major))" -eq 0 ] && [ "$((10#$minor))" -le 6 ]
}

# Stops before any download when a release cannot have an attestation and
# the user has not said to go without one.
require_attestable_release() {
  local version="$1" skip="$2"
  [ "$skip" -eq 1 ] && return 0
  predates_attestations "$version" || return 0
  die "fuuin v$version was released before build provenance attestations existed (v0.6.0 and older have none), so where the binary came from cannot be verified. Build from source instead (run without --release), install a newer release with --version, or rerun with --skip-provenance to install it after the SHA256SUMS check alone."
}

# Stops when gh cannot verify an attestation ($1 names what was to be
# verified). main calls it before anything is installed, so a missing gh
# is reported before the packages and Firecracker go in.
require_provenance_tools() {
  gh_installed ||
    die "gh (the GitHub CLI) is not installed, so the build provenance of $1 cannot be verified and it was not installed. Install gh (https://cli.github.com), run 'gh auth login' and rerun, or build from source (run without --release). To install it after the SHA256SUMS check alone, rerun with --skip-provenance."
  gh_logged_in ||
    die "gh is not logged in to github.com, so the build provenance of $1 cannot be verified and it was not installed. Run 'gh auth login' and rerun, or build from source (run without --release). To install it after the SHA256SUMS check alone, rerun with --skip-provenance."
}

# The warning printed when the provenance check is skipped on purpose.
warn_provenance_skipped() {
  echo "warning: --skip-provenance: the build provenance of $1 was NOT verified." >&2
  echo "warning: only the SHA256SUMS published in the same release was checked. That catches a damaged download, not a release whose files were replaced." >&2
}

# Checks the downloaded binary against its build provenance attestation: it
# must have been built by this repository's release.yml for tag v<version>.
# SHA256SUMS comes from the same release as the binary, so anyone able to
# edit the release can replace both and still pass the checksum. The
# attestation is signed through Sigstore with the workflow's identity, which
# release write access cannot forge. When the check cannot run the install
# stops (fails closed); only an explicit --skip-provenance ($3 = 1) goes on,
# and then it says plainly that nothing beyond the checksum was checked.
verify_release_attestation() {
  local file="$1" version="$2" skip="${3:-0}" name
  name="$(basename "$file")"
  if [ "$skip" -eq 1 ]; then
    warn_provenance_skipped "$name"
    return 0
  fi
  require_attestable_release "$version" 0
  require_provenance_tools "$name v$version"
  say "Verifying the build provenance of $name (gh attestation verify)"
  gh attestation verify "$file" --repo "$RELEASE_REPO" \
    --signer-workflow "$RELEASE_REPO/.github/workflows/release.yml" \
    --source-ref "refs/tags/v$version" >/dev/null ||
    die "$name v$version failed build provenance verification, so it was not installed. Either it was not built by the ${RELEASE_REPO} release workflow for tag v$version, or gh is too old for these flags. Build from source instead (run without --release)."
}

install_fuuin_release() {
  local arch="$1" version="$2" skip="${3:-0}" asset tmp base
  asset="$(release_asset "$arch")"
  base="$(release_base_url "$version")" || die "no release version given, pass --version X.Y.Z"
  make_tmp
  tmp="$TMP"
  say "Downloading fuuin v$version ($arch) from $base"
  fetch "$base/$asset" "$tmp/$asset" || die "could not download $asset from $base (the release must exist and the repository must be public)"
  fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS" || die "could not download SHA256SUMS from $base"
  (cd "$tmp" && grep -F "  $asset" SHA256SUMS | sha256sum -c - >/dev/null) || die "checksum mismatch or missing entry for $asset in SHA256SUMS"
  verify_release_attestation "$tmp/$asset" "$version" "$skip"
  say "fuuin v$version: sha256 $(sha256sum "$tmp/$asset" | cut -d' ' -f1)"
  as_root install -m 0755 "$tmp/$asset" "$BIN_DIR/fuuin"
}

# Stops a --release install that has no version to install. When the latest
# release can be looked up, its version is printed so the user can pass it
# on purpose.
require_release_version() {
  local version="$1" latest
  [ -z "$version" ] || return 0
  latest="$(latest_release_version)"
  if [ -n "$latest" ]; then
    die "--release needs a version and there is no Cargo.toml next to this script. The latest release is v$latest: rerun with --version $latest to install it."
  fi
  die "--release needs a version and there is no Cargo.toml next to this script. Rerun with --version X.Y.Z (see https://github.com/${RELEASE_REPO}/releases)."
}

usage() {
  echo "Usage: $0 [--release [--version X.Y.Z] [--skip-provenance]] [--dry-run] [--no-doctor] [--no-wsl-harden]"
  echo "  --release          download the prebuilt fuuin from the GitHub release instead of building;"
  echo "                     its build provenance is verified with gh, which must be installed and logged in"
  echo "  --version X.Y.Z    release version for --release (default: the version in Cargo.toml, required without one)"
  echo "  --skip-provenance  with --release, install without the provenance check (SHA256SUMS only);"
  echo "                     needed without gh and for v0.6.0 and older, which have no attestation"
  echo "  --dry-run          print the plan and change nothing"
  echo "  --no-doctor        skip the fuuin --doctor run at the end (CI runs it separately)"
  echo "  --no-wsl-harden    inside WSL2, leave /etc/wsl.conf as it is (Windows drives stay open to every Linux user)"
}

main() {
  local root release=0 dry=0 version="" arch doctor=1 wsl_harden=1 skip_prov=0
  root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
  while [ $# -gt 0 ]; do
    case "$1" in
      --release) release=1 ;;
      --version) shift; version="${1:-}"; [ -n "$version" ] || die "--version needs a value" ;;
      --skip-provenance) skip_prov=1 ;;
      --dry-run) dry=1 ;;
      --no-doctor) doctor=0 ;;
      --no-wsl-harden) wsl_harden=0 ;;
      -h | --help) usage; exit 0 ;;
      *) usage >&2; die "unknown argument: $1" ;;
    esac
    shift
  done

  [ "$(uname -s)" = "Linux" ] || die "this installer is for Linux; on macOS run scripts/install-macos.sh."
  arch="$(host_arch "$(uname -m)")"
  [ -n "$arch" ] || die "unsupported architecture $(uname -m); x86_64 and aarch64 are supported."

  if [ -z "$version" ] && [ -f "$root/Cargo.toml" ]; then
    version="$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -n1)"
  fi
  if [ "$release" -eq 1 ]; then
    require_release_version "$version"
    valid_version "$version" || die "not a release version: '$version' (expected X.Y.Z)"
    require_attestable_release "$version" "$skip_prov"
  elif [ "$skip_prov" -eq 1 ]; then
    die "--skip-provenance only applies to --release"
  fi

  if [ "$dry" -eq 1 ]; then
    say "dry run: nothing will be changed"
    say "arch: $arch"
    say "check /dev/kvm is present and accessible"
    if is_wsl && [ "$wsl_harden" -eq 1 ]; then
      say "close the Windows drives to other Linux users in /etc/wsl.conf (umask=077 under [automount])"
    fi
    local mgr
    mgr="$(pkg_manager)"
    say "install missing runner packages with ${mgr:-an unknown package manager}: $(pkg_install_hint "$mgr")"
    say "install firecracker + jailer $FC_VERSION (sha256 $(fc_sha256 "$arch")) to $BIN_DIR"
    if [ "$release" -eq 1 ]; then
      if [ "$skip_prov" -eq 1 ]; then
        say "download $(release_asset "$arch") v$version from $(release_base_url "$version"), check it against SHA256SUMS only (--skip-provenance: build provenance NOT verified), and install to $BIN_DIR/fuuin"
      else
        say "download $(release_asset "$arch") v$version from $(release_base_url "$version"), check it against SHA256SUMS and its build provenance (gh attestation verify; stops if gh is missing or not logged in), and install to $BIN_DIR/fuuin"
      fi
    else
      say "cargo build --release in $root and install to $BIN_DIR/fuuin"
    fi
    [ "$doctor" -eq 1 ] && say "run fuuin --doctor"
    exit 0
  fi

  check_kvm
  command -v curl >/dev/null || die "curl is required."
  command -v sha256sum >/dev/null || die "sha256sum is required."
  if [ "$(id -u)" -ne 0 ]; then command -v sudo >/dev/null || die "sudo is required to install into $BIN_DIR."; fi
  if [ "$release" -eq 1 ] && [ "$skip_prov" -eq 0 ]; then require_provenance_tools "fuuin v$version"; fi

  install_packages
  if is_wsl && [ "$wsl_harden" -eq 1 ]; then harden_wsl; fi
  install_firecracker "$arch"
  if [ "$release" -eq 1 ]; then
    install_fuuin_release "$arch" "$version" "$skip_prov"
  else
    [ -f "$root/Cargo.toml" ] || die "no source tree next to this script; use --release."
    install_fuuin_source "$root"
  fi

  case "$arch" in
    x86_64) echo "note: the x86_64 guest artifacts come from the guest-x86_64-v3 release; the first --sandbox run downloads them." ;;
  esac

  if [ "$doctor" -eq 1 ]; then
    "$BIN_DIR/fuuin" --doctor
  fi
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
