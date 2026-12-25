#!/usr/bin/env python3
"""Require reg_opcode=0 on x86 memory-operand INC constructors in lockable.sinc.

Intel SDM Vol. 2, opcode map groups 4 and 5:
- FE /0 is INC r/m8; FE /1 is DEC r/m8; FE /2-/7 are invalid (#UD).
- FF /0 is INC r/m{16,32,64}; FF /7 is invalid (#UD).

Upstream Ghidra's lockable.sinc omitted `reg_opcode=0` on `:INC^lockx`
m8/m16/m32/m64, so FE /2-/7 and FF /7 with a memory operand matched INC
instead of failing decode. That also showed up as `x86_64 accepts rexrex+inc`
in the decode differential once repeated REX prefixes were allowed (#2888).

Usage: apply_x86_inc_reg_opcode.py IN.sinc OUT.sinc   (IN is lockable.sinc)
It is idempotent.
"""
import sys

REPLACEMENTS = [
    (
        ":INC^lockx  m8\tis vexMode=0 & lockx & unlock & byte=0xfe; m8 ...\t\t\t\t\n",
        ":INC^lockx  m8\tis vexMode=0 & lockx & unlock & byte=0xfe; m8 & reg_opcode=0 ...\t\t\t\t\n",
        "INC m8",
    ),
    (
        ":INC^lockx m16\tis vexMode=0 & lockx & unlock & opsize=0 & byte=0xff; m16 ...\t\n",
        ":INC^lockx m16\tis vexMode=0 & lockx & unlock & opsize=0 & byte=0xff; m16 & reg_opcode=0 ...\t\n",
        "INC m16",
    ),
    (
        ":INC^lockx m32\tis vexMode=0 & lockx & unlock & opsize=1 & byte=0xff; m32 ...\t\n",
        ":INC^lockx m32\tis vexMode=0 & lockx & unlock & opsize=1 & byte=0xff; m32 & reg_opcode=0 ...\t\n",
        "INC m32",
    ),
    (
        ":INC^lockx m64\tis $(LONGMODE_ON) & vexMode=0 & lockx & unlock & opsize=2 & byte=0xff; m64 ... \n",
        ":INC^lockx m64\tis $(LONGMODE_ON) & vexMode=0 & lockx & unlock & opsize=2 & byte=0xff; m64 & reg_opcode=0 ... \n",
        "INC m64",
    ),
]


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    src, dst = sys.argv[1:3]
    text = open(src).read()
    for old, new, what in REPLACEMENTS:
        if new in text and old not in text:
            continue
        assert text.count(old) == 1, f"{what}: found {text.count(old)} times"
        text = text.replace(old, new)
    open(dst, "w").write(text)
    print("applied")


if __name__ == "__main__":
    main()
