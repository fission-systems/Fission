#!/usr/bin/env python3
"""FT32 bins and flip compute in p-code instead of user operations.

Behaviour of the GNU sim (binutils-gdb sim/ft32/interp.c, `bins` and `flip`; read for
behaviour only). bins inserts the bits of RIMM above bit 9 into R1 at the position and width
RIMM's low bits name (width 0 means 16). flip swaps adjacent groups of 1, 2, 4, 8 and 16 bits
of R1, each when the matching bit of RIMM is set.

Usage: apply_ft32_bins_flip.py ft32.slaspec   (in place; idempotent)
After it, recompile ft32.slaspec and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import sys

BINS_OLD = "{ Rd = bit_insert(R1, RIMM); }\n"
BINS_NEW = """{
  local w = (RIMM >> 5) & 0xf;
  w = w + 16 * zext(w == 0);
  local p = RIMM & 31;
  local mask = ((1 << w) - 1) << p;
  Rd = (R1 & ~mask) | (((RIMM >> 10) << p) & mask);
}
"""

FLIP_OLD = "{ Rd = flip(R1, RIMM); }\n"
STEPS = ((1, 0x55555555), (2, 0x33333333), (4, 0x0F0F0F0F), (8, 0x00FF00FF), (16, 0x0000FFFF))
FLIP_NEW = "{\n  local b = RIMM;\n  local x = R1;\n" + "".join(
    "  local m%d = 0 - ((b >> %d) & 1);\n"
    "  x = (x & ~m%d) | ((((x & 0x%08x) << %d) | ((x >> %d) & 0x%08x)) & m%d);\n"
    % (i, i, i, low, shift, shift, low, i)
    for i, (shift, low) in enumerate(STEPS)
) + "  Rd = x;\n}\n"


def rewrite(text):
    for old, new in ((BINS_OLD, BINS_NEW), (FLIP_OLD, FLIP_NEW)):
        if new not in text:
            assert text.count(old) == 1, "unexpected source near %r" % old
            text = text.replace(old, new)
    return text


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    with open(path, "w", newline="") as f:
        f.write(rewrite(text))
