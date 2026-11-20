#!/bin/sh
# Move analysis tools off the normal PATH into an unremarkable directory.
# Also removes busybox applet symlinks of the same names (e.g. strings).
set -eu
HIDDEN=/usr/lib/lsb-compat
mkdir -p "$HIDDEN"
NAMES="strace strace-log-merge ltrace tcpdump lsof inotifywait inotifywatch
 objdump readelf strings nm objcopy addr2line c++filt elfedit size gdb"
for d in /usr/bin /usr/sbin /bin /sbin /usr/local/bin /usr/local/sbin; do
  [ -d "$d" ] || continue
  for n in $NAMES; do
    for f in "$d/$n" "$d"/*-"$n"; do
      [ -e "$f" ] || [ -L "$f" ] || continue
      if [ -L "$f" ]; then
        # busybox applet or alias link; real targets are moved by name
        rm -f "$f"
      else
        mv -f "$f" "$HIDDEN/$(basename "$f")"
      fi
    done
  done
done
chmod 0755 "$HIDDEN"
