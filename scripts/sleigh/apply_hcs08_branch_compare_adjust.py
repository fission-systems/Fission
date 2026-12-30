#!/usr/bin/env python3
"""HC05/HC08/HCS08 BGE, CPHX direct, DAA and TPA.

Freescale CPU08RM (and HCS08RM):
- BGE branches when N xor V is 0. It branched when it was 1, the same as BLT.
- CPHX opr8a compares H:X with the word at the direct address. The operand already exports that
  word, and the constructor dereferenced it again.
- DAA: add 0x06 when H is set or the low digit is above 9, 0x60 (and set C) when C is set or A is
  above 0x99. It was two opaque user operations, the second given the already adjusted A.
- TPA: CCR bits 6 and 5 read as 1.

shc08 (uCsim 4.2.0) agrees on BGE, CPHX and TPA; it leaves A unchanged on DAA, so DAA rests on
the manual alone. fission-emulator's `mcu8_semantics` holds the values.

Usage: apply_hcs08_branch_compare_adjust.py HCS_HC.sinc   (in place; idempotent)
"""
import re
import sys

EDITS = (
    (
        r"(:BGE REL .*?\n\{\n\tif \(\(\$\(N\) \^ \$\(V\)\) == )1(\) goto REL;)",
        r"\g<1>0\g<2>",
        r":BGE REL .*?\n\{\n\tif \(\(\$\(N\) \^ \$\(V\)\) == 0\) goto REL;",
    ),
    (
        r"(:CPHX opr8a_16 .*?\n\{ *\n\top1:2 = )\*:2 (opr8a_16;)",
        r"\g<1>\g<2>",
        r":CPHX opr8a_16 .*?\n\{ *\n\top1:2 = opr8a_16;",
    ),
    (
        r"\tA = decimalAdjustAccumulator\(A, \$\(C\), \$\(H\)\);\n"
        r"\t\$\(C\) = decimalAdjustCarry\(A, \$\(C\), \$\(H\)\);\n",
        "\tlocal low:1 = $(H) || ((A & 0x0f) > 9);\n"
        "\tlocal high:1 = $(C) || (A > 0x99);\n"
        "\tA = A + (low * 0x06) + (high * 0x60);\n"
        "\t$(C) = high;\n",
        r"\tA = A \+ \(low \* 0x06\) \+ \(high \* 0x60\);\n",
    ),
    (
        r"(:TPA .*?\n\{\n\tA = CCR)(;)",
        r"\g<1> | 0x60\g<2>",
        r":TPA .*?\n\{\n\tA = CCR \| 0x60;",
    ),
)


def rewrite(text):
    for old, new, done in EDITS:
        if re.search(done, text):
            continue
        text, count = re.subn(old, new, text)
        assert count == 1, old
    return text


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    new_text = rewrite(text)
    with open(path, "w", newline="") as f:
        f.write(new_text)
