#!/usr/bin/env python3
"""Preserve SRC1 upper lanes in 128-bit VEX scalar FP arithmetic.

SDM Vol. 2A VADDSD/VADDSS/VMULSD/VMULSS/VSUBSD/VSUBSS (VEX.128 encoded):
the low scalar element receives the arithmetic result and bits 127:64 (SD) or
127:32 (SS) are copied from the first source operand (`vexVVVV`). Bits above
128 are zeroed. Upstream wrote `ZmmReg1 = zext(tmp)` from the scalar result,
zeroing the preserved SRC1 lanes. Found by the native differential (#1807).

Usage: apply_x86_vex_scalar_preserve.py AVX.sinc (rewritten in place).
It is idempotent.
"""
import sys

EDITS = [
    (
        "\tlocal tmp:8 = vexVVVV_XmmReg[0,64] f+ XmmReg2_m64[0,64];\n\tZmmReg1 = zext(tmp);",
        "\tlocal tmp:8 = vexVVVV_XmmReg[0,64] f+ XmmReg2_m64[0,64];\n\tXmmReg1[0,64] = tmp;\n\tXmmReg1[64,64] = vexVVVV_XmmReg[64,64];\n\tZmmReg1 = zext(XmmReg1);",
    ),
    (
        "\tlocal tmp:4 = vexVVVV_XmmReg[0,32] f+ XmmReg2_m32[0,32];\n\tZmmReg1 = zext(tmp);",
        "\tlocal tmp:4 = vexVVVV_XmmReg[0,32] f+ XmmReg2_m32[0,32];\n\tXmmReg1[0,32] = tmp;\n\tXmmReg1[32,96] = vexVVVV_XmmReg[32,96];\n\tZmmReg1 = zext(XmmReg1);",
    ),
    (
        "\tlocal tmp:8 =  vexVVVV_XmmReg[0,64] f* XmmReg2_m64[0,64];\n\tZmmReg1 = zext(tmp);",
        "\tlocal tmp:8 =  vexVVVV_XmmReg[0,64] f* XmmReg2_m64[0,64];\n\tXmmReg1[0,64] = tmp;\n\tXmmReg1[64,64] = vexVVVV_XmmReg[64,64];\n\tZmmReg1 = zext(XmmReg1);",
    ),
    (
        "\tlocal tmp:4 = vexVVVV_XmmReg[0,32] f* XmmReg2_m32[0,32];\n\tZmmReg1 = zext(tmp);",
        "\tlocal tmp:4 = vexVVVV_XmmReg[0,32] f* XmmReg2_m32[0,32];\n\tXmmReg1[0,32] = tmp;\n\tXmmReg1[32,96] = vexVVVV_XmmReg[32,96];\n\tZmmReg1 = zext(XmmReg1);",
    ),
    (
        "\tlocal tmp:8 = vexVVVV_XmmReg[0,64] f- XmmReg2_m64[0,64];\n\tZmmReg1 = zext(tmp);",
        "\tlocal tmp:8 = vexVVVV_XmmReg[0,64] f- XmmReg2_m64[0,64];\n\tXmmReg1[0,64] = tmp;\n\tXmmReg1[64,64] = vexVVVV_XmmReg[64,64];\n\tZmmReg1 = zext(XmmReg1);",
    ),
    (
        "\tlocal tmp:4 = vexVVVV_XmmReg[0,32] f- XmmReg2_m32[0,32];\n\tZmmReg1 = zext(tmp);",
        "\tlocal tmp:4 = vexVVVV_XmmReg[0,32] f- XmmReg2_m32[0,32];\n\tXmmReg1[0,32] = tmp;\n\tXmmReg1[32,96] = vexVVVV_XmmReg[32,96];\n\tZmmReg1 = zext(XmmReg1);",
    ),
]


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} AVX.sinc")
    path = sys.argv[1]
    text = open(path, encoding="utf-8").read()
    for old, new in EDITS:
        if new in text:
            continue
        assert text.count(old) == 1, old
        text = text.replace(old, new, 1)
    open(path, "w", encoding="utf-8", newline="\n").write(text)
    print("applied")


if __name__ == "__main__":
    main()
