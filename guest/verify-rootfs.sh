#!/usr/bin/env bash
# Verify guest/out/rootfs-<arch>.ext4 by loop-mounting it read-only: inside the
# Lima VM on macOS, or directly on a Linux host (sudo mount) when limactl is
# absent. Usage: guest/verify-rootfs.sh [arch]
set -uo pipefail
ARCH="${1:-$(uname -m)}"
case "$ARCH" in arm64) ARCH=aarch64 ;; amd64) ARCH=x86_64 ;; esac
case "$ARCH" in
  aarch64) MACHINE="ARM aarch64" ;;
  x86_64)  MACHINE="x86-64" ;;
  *) echo "verify: unsupported arch $ARCH" >&2; exit 2 ;;
esac
LIMA_INSTANCE="${FUUIN_LIMA_INSTANCE:-fuuin}"
HERE="$(cd "$(dirname "$0")" && pwd)"
IMG="$HERE/out/rootfs-$ARCH.ext4"
[ -f "$IMG" ] || { echo "verify: $IMG missing" >&2; exit 2; }

R="/tmp/fuuin-verify-$$"
if command -v limactl >/dev/null 2>&1; then
  limactl shell "$LIMA_INSTANCE" -- mkdir -p "$R"
  limactl copy "$IMG" "$LIMA_INSTANCE:$R/rootfs.ext4" >/dev/null
  run_checks() { limactl shell "$LIMA_INSTANCE" -- env R="$R" MACHINE="$MACHINE" bash -s; }
  cleanup() { limactl shell "$LIMA_INSTANCE" -- rm -rf "$R" 2>/dev/null; }
elif [ "$(uname -s)" = Linux ]; then
  mkdir -p "$R"
  cp "$IMG" "$R/rootfs.ext4"
  run_checks() { env R="$R" MACHINE="$MACHINE" bash -s; }
  cleanup() { rm -rf "$R" 2>/dev/null; }
else
  echo "verify: need Lima (macOS) or a Linux host" >&2; exit 2
fi
run_checks <<'VM'
fail=0
ok()  { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }
M="$R/mnt"; mkdir -p "$M"
sudo mount -o loop,ro "$R/rootfs.ext4" "$M" || { echo "FAIL mount"; exit 1; }
trap 'sudo umount "$M" 2>/dev/null; rm -rf "$R"' EXIT
ok "image mounts read-only"

# links are absolute inside the image, so inspect them relative to the mount
[ -f "$M/sbin/init" ] && [ ! -L "$M/sbin/init" ] && [ -x "$M/sbin/init" ] && ok "/sbin/init is a real executable file" || bad "/sbin/init"
[ "$(readlink "$M/init")" = "/sbin/init" ] && ok "/init -> /sbin/init" || bad "/init"
head -c 20 "$M/sbin/init" | grep -q '^#!/bin/sh' && ok "init is a /bin/sh script" || bad "init shebang"
[ ! -e "$M/.dockerenv" ] && ok ".dockerenv absent" || bad ".dockerenv present"
grep -q localhost "$M/etc/hosts" && ok "/etc/hosts has localhost" || bad "/etc/hosts"
for f in hosts resolv.conf hostname; do
  [ "$(stat -c %a:%u "$M/etc/$f")" = "644:0" ] && [ -s "$M/etc/$f" ] && ok "/etc/$f 0644 root, non-empty" || bad "/etc/$f mode/content"
done
grep -q '^SHELL=/bin/bash' "$M/etc/default/useradd" && ok "useradd default shell bash" || bad "/etc/default/useradd"
[ ! -e "$M/etc/fuuin" ] && ok "no /etc/fuuin" || bad "/etc/fuuin exists"
n=$(sudo find "$M" -iname '*fuuin*' | wc -l); [ "$n" = 0 ] && ok "no path contains fuuin" || bad "$n paths contain fuuin"
n=$(sudo grep -rIil fuuin "$M/etc" "$M/sbin" "$M/usr/sbin" "$M/usr/lib/lsb-compat" 2>/dev/null | wc -l); [ "$n" = 0 ] && ok "no text file in /etc,/sbin names the project" || bad "$n files mention fuuin"
[ -f "$M/usr/sbin/sysmond" ] && [ -x "$M/usr/sbin/sysmond" ] && ok "sysmond present and executable" || bad "sysmond missing/not executable"
[ "$(stat -c %a:%u "$M/usr/sbin/sysmond")" = "755:0" ] && ok "sysmond 0755 root" || bad "sysmond mode/owner"
if file "$M/usr/sbin/sysmond" | grep -Eq 'statically linked|static-pie linked'; then ok "sysmond statically linked"; else bad "sysmond not static: $(file "$M/usr/sbin/sysmond")"; fi
if file "$M/usr/sbin/sysmond" | grep -q "$MACHINE"; then ok "sysmond built for $MACHINE"; else bad "sysmond machine: $(file "$M/usr/sbin/sysmond")"; fi
n=$(grep -aic fuuin "$M/usr/sbin/sysmond"); [ "$n" = 0 ] && ok "sysmond strings clean" || bad "sysmond strings mention project ($n)"
grep -qx '/usr/sbin/sysmond </dev/null >/dev/null 2>&1 &' "$M/sbin/init" && ok "init starts sysmond" || bad "init start line missing"
grep -q '^    timeout -k 5 25 /usr/sbin/sysmond --flush </dev/null >/dev/null 2>&1$' "$M/sbin/init" && ok "shutdown_now flushes sysmond" || bad "shutdown_now flush line missing"
[ ! -e "$M/etc/sysmond.key" ] && ok "no /etc/sysmond.key in image" || bad "/etc/sysmond.key present"
[ -d "$M/tmp" ] && [ "$(stat -c %a:%u "$M/tmp")" = "1777:0" ] && ok "/tmp 1777 root" || bad "/tmp mode/owner"
[ -z "$(ls -A "$M/tmp")" ] && ok "/tmp empty" || bad "/tmp not empty"
grep -Eq 'mount .*tmpfs.* /tmp( |$)' "$M/sbin/init" && bad "init mounts tmpfs on /tmp" || ok "init has no tmpfs on /tmp"
for t in timeout; do
  found=0; for d in usr/bin usr/sbin bin sbin; do [ -e "$M/$d/$t" ] || [ -L "$M/$d/$t" ] && found=1; done
  [ $found = 1 ] && ok "on PATH: $t" || bad "missing from PATH: $t"
done
[ -d "$M/sample" ] && ok "/sample mountpoint" || bad "/sample missing"
[ -f "$M/etc/motd" ] && ok "banner at /etc/motd" || bad "banner missing"
grep -q devtools "$M/etc/profile.d/devtools.sh" && ok "devtools function in profile.d" || bad "devtools function missing"
[ -x "$M/bin/bash" ] && ok "bash present" || bad "bash missing"

H=/usr/lib/lsb-compat
for t in strace ltrace tcpdump lsof inotifywait inotifywatch objdump readelf strings; do
  [ -x "$M$H/$t" ] && ok "hidden: $t" || bad "not in hidden dir: $t"
  for d in usr/bin usr/sbin bin sbin; do
    if [ -e "$M/$d/$t" ] || [ -L "$M/$d/$t" ]; then bad "$t visible in /$d"; fi
  done
done
for t in gdb; do
  for d in usr/bin usr/sbin bin sbin; do
    [ -e "$M/$d/$t" ] || [ -L "$M/$d/$t" ] && bad "$t visible in /$d"
  done
done
[ -z "$(ls "$M"/usr/bin/*-readelf "$M"/usr/bin/*-objdump 2>/dev/null)" ] && ok "no prefixed binutils aliases on PATH" || bad "prefixed binutils aliases on PATH"
for t in curl python3 file ps ip bash agetty login useradd chpasswd su; do
  found=0; for d in usr/bin usr/sbin bin sbin; do [ -e "$M/$d/$t" ] && found=1; done
  [ $found = 1 ] && ok "on PATH: $t" || bad "missing from PATH: $t"
done
for t in sudo sshd; do
  for d in usr/bin usr/sbin bin sbin; do [ -e "$M/$d/$t" ] && bad "$t installed"; done
done

root=$(sudo grep '^root:' "$M/etc/shadow" | cut -d: -f2)
case "$root" in '!'*|'*'*) ok "root locked in /etc/shadow ($root)";; *) bad "root not locked: '$root'";; esac
[ "$(sudo stat -c %u:%a "$M/etc/shadow")" = "0:640" ] && ok "shadow root-owned, not world-readable" || bad "shadow ownership/mode"
sudo grep -q '^root:.*:/bin/bash$' "$M/etc/passwd" && ok "root shell bash" || bad "root shell"
[ "$(awk -F: '$3>=1000 && $3<60000' "$M/etc/passwd" | wc -l)" = 0 ] && ok "no pre-existing console user" || bad "unexpected user"

size=$(stat -c %s "$R/rootfs.ext4"); used=$(sudo du -sm "$M" | cut -f1)
echo "info image apparent=$((size/1048576)) MiB, content=${used} MiB"
[ "$size" -lt $((300*1048576)) ] && ok "image < 300 MiB" || bad "image >= 300 MiB"
exit $fail
VM
rc=$?
cleanup
[ $rc = 0 ] && echo "verify-rootfs: PASS" || echo "verify-rootfs: FAIL"
exit $rc
