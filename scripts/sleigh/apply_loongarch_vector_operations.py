"""LoongArch LSX and LASX: semantics, as p-code with Fission's lane operations (ADR 0036).

`lsx.sinc` and `lasx.sinc` had a user operation for each of their 1,442 instructions, loads and
stores included, so a vector instruction ended the analysis. Each is now p-code: the lane operations
of ADR 0036 for integers, scalar p-code for each element of a float vector. Most LASX instructions
work on the two 128-bit halves apart, and are written once with LSX.

Loongson has not published the volume of the manual for the vector extensions, so QEMU 8.2.2 is the
only reference for these instructions. Where the scalar instruction of the same operation is in
Volume 1 and QEMU differs from it (`fcmp.cne`, `flogb`), the vector one follows Volume 1. The
rounding mode is FCSR.RM; the exception flags of FCSR are not set. LSX leaves bits 128 to 255 of the
register as they were; what they become is not known.

`vldrepl`, `vstelm` and their LASX forms show their offset in bytes, as assemblers do.

These scalar instructions computed something else (Volume 1, 3.2 and 2.2):

- `fmax`, `fmin`, `fmaxa` and `fmina` gave the second operand for a NaN in either, not the number.
- `fcmp.cne` and `fcmp.sne` held for unordered operands.
- `movcf2gr` kept the upper bits of the register, and `ldle.d` loaded a byte.
- `fclass` and `flogb` were user operations.

Usage: apply_loongarch_vector_operations.py Loongarch   (the language directory, in place; idempotent)
"""
import re
import sys
from pathlib import Path

import loongarch_float
import loongarch_integer
import loongarch_moves
import loongarch_scalar
from loongarch_bodies import Vector

MARK = "# Fission: lane operations (ADR 0036)"
FIELDS = """	imm0_15   = ( 0,14)
	imm5_8    = ( 5,12)
	simm5_10  = ( 5,14) signed
	imm13_4   = (13,16)
	imm17_1   = (17,17)
"""


def vectors(directory):
    """Rewrite both files, and give what they and the macros now use."""
    texts = {}
    for width, name in ((16, "lsx.sinc"), (32, "lasx.sinc")):
        vector = Vector(width)
        for family in loongarch_integer.FAMILIES + loongarch_moves.FAMILIES + loongarch_float.FAMILIES:
            family(vector)
        texts[name] = vector.rewrite((directory / name).read_text())
    # lasx.sinc is the first of the two that a language includes.
    texts["lasx.sinc"] = loongarch_moves.OPERANDS + loongarch_moves.immediate_modes() + "\n" + texts["lasx.sinc"]
    for name, text in texts.items():
        (directory / name).write_text(text)
    return "".join(texts.values())


def main(directory):
    directory = Path(directory)
    path = directory / "loongarch_main.sinc"
    text = path.read_text()
    if MARK in text:
        return
    macros = loongarch_float.macros()
    used = sorted(set(re.findall(r"\blane_\w+", vectors(directory) + macros)))
    field = "\timm0_15   = ( 0,14)\n"
    assert text.count(field) == 1
    text = text.replace(field, FIELDS).replace("define pcodeop f_logb;\ndefine pcodeop f_class;\n", "")
    declared = "".join(f"define pcodeop {name};\n" for name in used)
    path.write_text(f"{text.rstrip()}\n\n{MARK}\n{declared}{macros}\n")
    for family in loongarch_scalar.FAMILIES:
        family(directory)


if __name__ == "__main__":
    main(sys.argv[1])
