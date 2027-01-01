#!/usr/bin/env python3
"""Xtensa: b4constu[1], NSA, and the SAR and loop special registers.

Xtensa Instruction Set Architecture Reference Manual:

- table of B4CONSTU encodings: entry 1 is 65536, the lift had 0x1000, so BGEUI and BLTUI
  with that immediate compared against 4096.
- NSA: the left shift that normalizes `as`, that is the number of leading bits equal to the
  sign bit, minus one (31 for 0 and -1). The lift was the leading zero count of `~as`.
- RSR/WSR/XSR of LBEG (0), LEND (1), LCOUNT (2) and SAR (3) read and write the registers the
  loop option and the shift instructions already use, not an opaque user operation. SAR is 6
  bits wide.

Usage: apply_xtensa_constants_and_special_registers.py Xtensa
       (the language directory, in place; idempotent)
"""
import sys
from pathlib import Path

MARK = "# Fission: SAR and the loop registers are registers"
SPECIAL = ((0, "LBEG"), (1, "LEND"), (2, "LCOUNT"), (3, "SAR"))


def replace(text, old, new):
    if new in text:
        return text
    assert text.count(old) == 1, (text.count(old), old)
    return text.replace(old, new)


def main_sinc(text):
    return replace(
        text,
        "r_b4constu: tmp is ar = 1         [ tmp = 0x1000; ]",
        "r_b4constu: tmp is ar = 1         [ tmp = 0x10000; ]",
    )


def special_registers():
    out = [MARK]
    for number, name in SPECIAL:
        value = "at & 0x3f" if name == "SAR" else "at"
        out.append(
            ":rsr at, sr is op0 = 0 & op1 = 0b0011 & op2 = 0 & sr & at & sr = %d {\n\tat = %s;\n}\n"
            % (number, name)
        )
        out.append(
            ":wsr at, sr is op2 = 0b0001 & op1 = 0b0011 & sr & at & op0 = 0 & sr = %d {\n\t%s = %s;\n}\n"
            % (number, name, value)
        )
        out.append(
            ":xsr at, sr is op2 = 0b0110 & op1 = 0b0001 & sr & at & op0 = 0 & sr = %d {\n"
            "\tlocal old:4 = %s;\n\t%s = %s;\n\tat = old;\n}\n" % (number, name, name, value)
        )
    return "\n".join(out) + "\n"


def instructions(text):
    text = replace(
        text,
        "    at = lzcount(~as);\n",
        "    at = lzcount(as ^ (as s>> 31)) - 1;\n",
    )
    if MARK in text:
        return text
    anchor = "# RSYNC - Register Read Synchronize (RRR), pg. 502.\n"
    assert text.count(anchor) == 1
    return text.replace(anchor, special_registers() + "\n" + anchor)


if __name__ == "__main__":
    root = Path(sys.argv[1])
    for name, rewrite in (("xtensaMain.sinc", main_sinc), ("xtensaInstructions.sinc", instructions)):
        path = root / name
        with open(path, newline="") as f:
            text = f.read()
        with open(path, "w", newline="") as f:
            f.write(rewrite(text))
