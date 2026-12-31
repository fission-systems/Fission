#!/usr/bin/env python3
"""68HC11 BRSET as `(M & mask) == mask`.

The same test as `(~M & mask) == 0`, in the form source code uses: `BRSET 0,X,#$80` decompiled to
`~*x & 0x80`.

Usage: apply_m68hc11_brset_compare.py mc68hc11.sinc   (in place; idempotent)
After it, recompile and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import sys

if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    for operand in ("OP1", "OP1X", "OP1Y"):
        old = "    if ((~%s & MASK) == 0)\n" % operand
        new = "    if ((%s & MASK) == MASK)\n" % operand
        if new not in text:
            assert text.count(old) == 1, "unexpected source for %s" % operand
            text = text.replace(old, new)
    with open(path, "w", newline="") as f:
        f.write(text)
