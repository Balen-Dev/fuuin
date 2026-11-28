#!/usr/bin/env python3
"""Writes the x86_64 kernel map's sha256 into PIN_X86_64 in symbols.rs.

Usage: python3 -I scripts/pin-x86-map.py <sha256> [path to symbols.rs]

The constant is written on two lines, the form rustfmt keeps, so the tree
stays fmt clean. Used by the x86 guest workflow and scripts/verify-x86.sh
after guest/make-kernel-symbols-x86.sh has produced the map.
"""
import os
import re
import sys


def main() -> int:
    if len(sys.argv) < 2 or not re.fullmatch(r"[0-9a-f]{64}", sys.argv[1]):
        print("usage: pin-x86-map.py <sha256> [symbols.rs]", file=sys.stderr)
        return 2
    sha = sys.argv[1]
    path = (
        sys.argv[2]
        if len(sys.argv) > 2
        else os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "..",
            "src",
            "sandbox",
            "runner",
            "evidence",
            "memory",
            "symbols.rs",
        )
    )
    with open(path) as f:
        src = f.read()
    new, n = re.subn(
        r'pub const PIN_X86_64: Option<&str> =\s*(None|Some\("[0-9a-f]{64}"\));',
        'pub const PIN_X86_64: Option<&str> =\n    Some("%s");' % sha,
        src,
    )
    if n != 1:
        print("PIN_X86_64 not found in " + path, file=sys.stderr)
        return 1
    with open(path, "w") as f:
        f.write(new)
    print("PIN_X86_64 = %s in %s" % (sha, path))
    return 0


if __name__ == "__main__":
    sys.exit(main())
