#!/usr/bin/env bash
# Offline checks for the pure logic in install-linux.sh (no KVM, no network).
# The tests replace functions inside subshells to stub the network and gh,
# and ShellCheck cannot see that those stubs are called.
# shellcheck disable=SC2329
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
eq "$(release_base_url "" || echo none)" none "no silent fallback to the latest release"

# Release versions: only X.Y.Z (with an optional suffix) reaches a URL or a tag ref.
for v in 0.6.0 1.2.3 10.0.1-rc.1 1.0.0+build.5; do
  valid_version "$v" || { echo "FAIL: valid version $v rejected" >&2; fails=$((fails + 1)); }
done
for v in "" latest v0.6.0 0.6 "0.6.0/../../x" "0.6.0 x" "0.6.0?a=b" "0.6.0;id"; do
  valid_version "$v" && { echo "FAIL: invalid version '$v' accepted" >&2; fails=$((fails + 1)); }
done
eq "$(version_from_tag_url "https://github.com/Balen-Dev/fuuin/releases/tag/v0.6.0")" 0.6.0 "latest tag url"
eq "$(version_from_tag_url "$(printf 'https://github.com/Balen-Dev/fuuin/releases/tag/v1.2.3\r')")" 1.2.3 "latest tag url with CR"
eq "$(version_from_tag_url "https://github.com/Balen-Dev/fuuin/releases")" "" "no tag in url"
eq "$(version_from_tag_url "")" "" "no redirect"
eq "$(version_from_tag_url "https://github.com/Balen-Dev/fuuin/releases/tag/vnope")" "" "tag that is not a version"

# A --release install without a version stops and names the latest release
# (lookup stubbed, run in a subshell because die exits).
out="$( (latest_release_version() { echo 9.8.7; }; require_release_version "") 2>&1)" && { echo "FAIL: missing version accepted" >&2; fails=$((fails + 1)); }
case "$out" in *"--version 9.8.7"*) ;; *) echo "FAIL: missing version message: $out" >&2; fails=$((fails + 1)) ;; esac
out="$( (latest_release_version() { :; }; require_release_version "") 2>&1)" && { echo "FAIL: missing version accepted offline" >&2; fails=$((fails + 1)); }
case "$out" in *"--version X.Y.Z"*) ;; *) echo "FAIL: offline missing version message: $out" >&2; fails=$((fails + 1)) ;; esac
(latest_release_version() { echo "FAIL: looked up latest with a version" >&2; }; require_release_version 0.6.0) || { echo "FAIL: given version rejected" >&2; fails=$((fails + 1)); }

# Package manager detection from a fake os-release (never the real file).
osr="$(mktemp -d)"
trap 'rm -rf "$osr"' EXIT
printf 'NAME="Ubuntu"\nID=ubuntu\nID_LIKE=debian\n' >"$osr/ubuntu"
printf 'NAME="Arch Linux"\nID=arch\n' >"$osr/arch"
printf 'ID="fedora"\n' >"$osr/fedora"
printf 'ID=linuxmint\nID_LIKE="ubuntu debian"\n' >"$osr/mint"
printf 'ID=opensuse-tumbleweed\nID_LIKE="opensuse suse"\n' >"$osr/suse"
printf 'ID=alpine\n' >"$osr/alpine"
printf 'ID=plan9\n' >"$osr/unknown"
eq "$(pkg_manager "$osr/ubuntu")" apt "ubuntu -> apt"
eq "$(pkg_manager "$osr/arch")" pacman "arch -> pacman"
eq "$(pkg_manager "$osr/fedora")" dnf "fedora -> dnf"
eq "$(pkg_manager "$osr/mint")" apt "ID_LIKE ubuntu -> apt"
eq "$(pkg_manager "$osr/suse")" zypper "opensuse -> zypper"
eq "$(pkg_manager "$osr/alpine")" apk "alpine -> apk"
eq "$(pkg_manager "$osr/unknown")" "" "unknown distro"
eq "$(pkg_manager "$osr/missing")" "" "missing os-release"
eq "$(FUUIN_OS_RELEASE="$osr/arch" pkg_manager)" pacman "FUUIN_OS_RELEASE override"
eq "$(runner_packages apt)" "iptables iproute2 e2fsprogs tcpdump util-linux" "apt packages"
eq "$(runner_packages dnf)" "iptables iproute e2fsprogs tcpdump util-linux" "dnf packages"
eq "$(pkg_install_hint pacman)" "sudo pacman -S iptables iproute2 e2fsprogs tcpdump util-linux" "pacman hint"

# WSL hardening of /etc/wsl.conf (fake files only, never the real one).
w="$osr/wsl"
eq "$(wsl_conf_hardened "$w/missing")" "$(printf '\n[automount]\noptions = "umask=077"')" "wsl.conf absent"
mkdir -p "$w"
printf '[boot]\ncommand = chmod 666 /dev/kvm\n' >"$w/boot"
eq "$(wsl_conf_hardened "$w/boot")" "$(printf '[boot]\ncommand = chmod 666 /dev/kvm\n\n[automount]\noptions = "umask=077"')" "section appended"
printf '[automount]\nenabled = true\n[network]\nhostname = x\n' >"$w/noopts"
eq "$(wsl_conf_hardened "$w/noopts")" "$(printf '[automount]\nenabled = true\noptions = "umask=077"\n[network]\nhostname = x')" "options added in section"
printf '[automount]\noptions = "metadata,uid=1000,umask=22,fmask=11"\n' >"$w/open"
eq "$(wsl_conf_hardened "$w/open")" "$(printf '[automount]\noptions = "metadata,uid=1000,umask=077"')" "open options closed"
wsl_conf_is_hardened "$w/open" && { echo "FAIL: open wsl.conf counted as hardened" >&2; fails=$((fails + 1)); }
wsl_conf_hardened "$w/open" >"$w/closed"
wsl_conf_is_hardened "$w/closed" || { echo "FAIL: hardened wsl.conf not recognised" >&2; fails=$((fails + 1)); }
printf '[automount]\noptions="metadata,umask=077"\n' >"$w/tight"
wsl_conf_is_hardened "$w/tight" || { echo "FAIL: spacing changes the verdict" >&2; fails=$((fails + 1)); }
printf '[automount] # Windows drives\r\nOptions = "metadata"\r\n' >"$w/crlf"
eq "$(wsl_conf_hardened "$w/crlf")" "$(printf '[automount] # Windows drives\noptions = "metadata,umask=077"')" "CRLF, header comment and capital Options"
wsl_conf_is_hardened "$w/missing" && { echo "FAIL: absent wsl.conf counted as hardened" >&2; fails=$((fails + 1)); }

# Build provenance check with gh stubbed (never the real gh or network).
att="$osr/att"
mkdir -p "$att"
: >"$att/fuuin-linux-x86_64"
# gh logged in and the attestation verifies: passes, with the exact identity checks.
out="$( (gh_installed() { return 0; }; gh_logged_in() { return 0; }; gh() { printf '%s\n' "$*" >"$att/args"; return 0; }; verify_release_attestation "$att/fuuin-linux-x86_64" 0.7.0) 2>&1)" ||
  { echo "FAIL: verified attestation rejected: $out" >&2; fails=$((fails + 1)); }
eq "$(cat "$att/args")" "attestation verify $att/fuuin-linux-x86_64 --repo Balen-Dev/fuuin --signer-workflow Balen-Dev/fuuin/.github/workflows/release.yml --source-ref refs/tags/v0.7.0" "gh attestation verify arguments"
# gh logged in and verification fails: the install stops.
out="$( (gh_installed() { return 0; }; gh_logged_in() { return 0; }; gh() { return 1; }; verify_release_attestation "$att/fuuin-linux-x86_64" 0.7.0) 2>&1)" &&
  { echo "FAIL: failed attestation accepted" >&2; fails=$((fails + 1)); }
case "$out" in *"failed build provenance verification"*) ;; *) echo "FAIL: failed attestation message: $out" >&2; fails=$((fails + 1)) ;; esac
# No gh: fails closed, names --skip-provenance, and never calls gh.
out="$( (gh_installed() { return 1; }; gh() { echo "FAIL: gh called while not installed" >&2; }; verify_release_attestation "$att/fuuin-linux-x86_64" 0.7.0) 2>&1)" &&
  { echo "FAIL: missing gh did not stop the install" >&2; fails=$((fails + 1)); }
case "$out" in *"gh (the GitHub CLI) is not installed"*"--skip-provenance"*) ;; *) echo "FAIL: missing gh message: $out" >&2; fails=$((fails + 1)) ;; esac
case "$out" in *FAIL*) echo "$out" >&2; fails=$((fails + 1)) ;; esac
# gh installed but not logged in to github.com: fails closed too.
out="$( (gh_installed() { return 0; }; gh() { case "$1" in auth) return 1 ;; *) echo "FAIL: gh $1 called while logged out" >&2 ;; esac; }; verify_release_attestation "$att/fuuin-linux-x86_64" 0.7.0) 2>&1)" &&
  { echo "FAIL: logged out gh did not stop the install" >&2; fails=$((fails + 1)); }
case "$out" in *"not logged in to github.com"*"--skip-provenance"*) ;; *) echo "FAIL: logged out gh message: $out" >&2; fails=$((fails + 1)) ;; esac
case "$out" in *FAIL*) echo "$out" >&2; fails=$((fails + 1)) ;; esac
# The login check asks about github.com only, so a stale login on another host does not count.
(gh() { printf '%s\n' "$*" >"$att/auth"; }; gh_logged_in) || { echo "FAIL: gh_logged_in with gh ok" >&2; fails=$((fails + 1)); }
eq "$(cat "$att/auth")" "auth status --hostname github.com" "gh auth status asks about github.com only"
# --skip-provenance: installs after a loud warning, without calling gh.
out="$( (gh_installed() { return 1; }; gh() { echo "FAIL: gh called with --skip-provenance" >&2; }; verify_release_attestation "$att/fuuin-linux-x86_64" 0.7.0 1) 2>&1)" ||
  { echo "FAIL: --skip-provenance stopped the install: $out" >&2; fails=$((fails + 1)); }
case "$out" in *"was NOT verified"*"only the SHA256SUMS"*) ;; *) echo "FAIL: --skip-provenance warning: $out" >&2; fails=$((fails + 1)) ;; esac
case "$out" in *FAIL*) echo "$out" >&2; fails=$((fails + 1)) ;; esac

# Releases from before attestations (v0.6.0 and older) need --skip-provenance.
for v in 0.6.0 0.5.2 0.1.0 0.6.1-rc.1 0.06.0; do
  predates_attestations "$v" || { echo "FAIL: $v should predate attestations" >&2; fails=$((fails + 1)); }
done
for v in 0.7.0 0.7.0-rc.1 0.10.0 1.0.0 1.6.0 10.0.0; do
  predates_attestations "$v" && { echo "FAIL: $v counted as predating attestations" >&2; fails=$((fails + 1)); }
done
out="$( (require_attestable_release 0.6.0 0) 2>&1)" && { echo "FAIL: v0.6.0 accepted without --skip-provenance" >&2; fails=$((fails + 1)); }
case "$out" in *"before build provenance attestations existed"*"--skip-provenance"*) ;; *) echo "FAIL: pre-attestation message: $out" >&2; fails=$((fails + 1)) ;; esac
(require_attestable_release 0.6.0 1) || { echo "FAIL: v0.6.0 with --skip-provenance rejected" >&2; fails=$((fails + 1)); }
(require_attestable_release 0.7.0 0) || { echo "FAIL: v0.7.0 rejected" >&2; fails=$((fails + 1)); }
# Even with gh logged in, an old release stops before gh is asked.
out="$( (gh_installed() { return 0; }; gh_logged_in() { return 0; }; gh() { echo "FAIL: gh called for v0.6.0" >&2; }; verify_release_attestation "$att/fuuin-linux-x86_64" 0.6.0) 2>&1)" &&
  { echo "FAIL: v0.6.0 installed without --skip-provenance" >&2; fails=$((fails + 1)); }
case "$out" in *"before build provenance attestations existed"*) ;; *) echo "FAIL: v0.6.0 message: $out" >&2; fails=$((fails + 1)) ;; esac
case "$out" in *FAIL*) echo "$out" >&2; fails=$((fails + 1)) ;; esac

# The Lima template keeps the VM apart from the Mac (checked again at run time).
grep -q "ignore: true" ../lima/fuuin.yaml || { echo "FAIL: lima/fuuin.yaml forwards ports to the Mac" >&2; fails=$((fails + 1)); }

# The Lima VM installs tcpdump for new VMs.
grep -q "util-linux tcpdump" ../lima/fuuin.yaml || { echo "FAIL: lima/fuuin.yaml does not install tcpdump" >&2; fails=$((fails + 1)); }

# The Lima VM installs rustup from a pinned, hash-checked rustup-init, never curl|sh.
grep -qE "https://sh\.rustup\.rs *\| *sh" ../lima/fuuin.yaml && { echo "FAIL: lima/fuuin.yaml pipes sh.rustup.rs into sh" >&2; fails=$((fails + 1)); }
grep -qE 'RUSTUP_SHA256="[0-9a-f]{64}"' ../lima/fuuin.yaml || { echo "FAIL: lima/fuuin.yaml has no rustup-init pin" >&2; fails=$((fails + 1)); }
grep -q 'sha256sum -c -' ../lima/fuuin.yaml || { echo "FAIL: lima/fuuin.yaml does not check downloads" >&2; fails=$((fails + 1)); }

# The aarch64 pin must agree with the Lima provisioning block.
grep -q "FC_SHA256=\"$FC_SHA256_AARCH64\"" ../lima/fuuin.yaml || { echo "FAIL: pin differs from lima/fuuin.yaml" >&2; fails=$((fails + 1)); }
grep -q "FC_VERSION=\"$FC_VERSION\"" ../lima/fuuin.yaml || { echo "FAIL: version differs from lima/fuuin.yaml" >&2; fails=$((fails + 1)); }

# --dry-run needs no root, no KVM and changes nothing (Linux only).
if [ "$(uname -s)" = Linux ]; then
  out="$(./install-linux.sh --dry-run)"
  case "$out" in *"nothing will be changed"*) ;; *) echo "FAIL: dry run output" >&2; fails=$((fails + 1)) ;; esac
fi

# Argument handling in main (dry runs, so nothing is installed; Linux only
# because main stops elsewhere). An old release stops unless the flag is given,
# and the flag is refused without --release.
if [ "$(uname -s)" = Linux ]; then
  out="$(./install-linux.sh --dry-run --release --version 0.6.0 2>&1)" && { echo "FAIL: dry run of v0.6.0 accepted" >&2; fails=$((fails + 1)); }
  case "$out" in *"--skip-provenance"*) ;; *) echo "FAIL: dry run v0.6.0 message: $out" >&2; fails=$((fails + 1)) ;; esac
  out="$(./install-linux.sh --dry-run --release --version 0.6.0 --skip-provenance 2>&1)" || { echo "FAIL: dry run with --skip-provenance: $out" >&2; fails=$((fails + 1)); }
  case "$out" in *"SHA256SUMS only"*) ;; *) echo "FAIL: dry run --skip-provenance plan: $out" >&2; fails=$((fails + 1)) ;; esac
  out="$(./install-linux.sh --dry-run --release --version 0.7.0 2>&1)" || { echo "FAIL: dry run of v0.7.0: $out" >&2; fails=$((fails + 1)); }
  case "$out" in *"build provenance (gh attestation verify"*) ;; *) echo "FAIL: dry run v0.7.0 plan: $out" >&2; fails=$((fails + 1)) ;; esac
  out="$(./install-linux.sh --dry-run --skip-provenance 2>&1)" && { echo "FAIL: --skip-provenance without --release accepted" >&2; fails=$((fails + 1)); }
  case "$out" in *"only applies to --release"*) ;; *) echo "FAIL: --skip-provenance without --release message: $out" >&2; fails=$((fails + 1)) ;; esac
fi

[ "$fails" -eq 0 ] && echo "install-linux.sh checks passed"
exit "$fails"
