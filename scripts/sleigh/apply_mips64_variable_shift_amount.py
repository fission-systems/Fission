#!/usr/bin/env python3
"""MIPS64 DSLLV, DSRLV and DSRAV shifted by the whole of rs.

MIPS64 Architecture for Programmers, Volume II: the three doubleword variable shifts take the
shift amount from the low-order 6 bits of GPR rs. The constructors used all 64 bits, and a
p-code shift by 64 or more is zero (or the sign), so code that relies on the hardware mask, as
GCC's does, lifted wrongly. The 32-bit forms of this spec already mask to 5 bits.

Usage: apply_mips64_variable_shift_amount.py mips64Instructions.sinc   (in place; idempotent)
After it, recompile the MIPS slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import sys

SHIFTS = (("dsllv", "<<"), ("dsrlv", ">>"), ("dsrav", "s>>"))


def rewrite(text):
    for mnemonic, operator in SHIFTS:
        old = "    RD = RTsrc %s RSsrc;\n" % operator
        new = "    RD = RTsrc %s (RSsrc & 0x3f);\n" % operator
        start = text.index("\n:%s " % mnemonic)
        end = text.index("\n}", start) + 1
        body = text[start:end]
        assert (old in body) != (new in body), "%s: unexpected body" % mnemonic
        text = text[:start] + body.replace(old, new) + text[end:]
    return text


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    with open(path, "w", newline="") as f:
        f.write(rewrite(text))
