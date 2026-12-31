#!/usr/bin/env python3
"""RISC-V FMIN and FMAX: the canonical NaN for two NaNs, and -0.0 below +0.0.

Unprivileged ISA, "F" (and "D"), Computational Instructions: FMIN.S/FMAX.S implement
minimumNumber/maximumNumber; -0.0 is considered less than +0.0; if both inputs are NaNs the
result is the canonical NaN, and if only one is, the result is the other operand. The lift
returned the first operand when both were NaNs, and the second whenever the two compared
equal, so FMIN(-0.0, +0.0) was +0.0.

Usage: apply_riscv_fmin_fmax.py RISCV   (the language directory, in place; idempotent)
"""
import re
import sys
from pathlib import Path

MARK = "# Fission: minimumNumber/maximumNumber"

FORMATS = (
    ("riscv.rv32f.sinc", "s", "S", 4, "0x7fc00000", "\tfassignS(frd, r);\n"),
    ("riscv.rv32d.sinc", "d", "D", 8, "0x7ff8000000000000", "\tfrd = r;\n"),
)


def body(suffix, size, nan, assign, is_max):
    compare = "b f> r" if is_max else "b f< r"
    # Of two zeros FMIN takes the negative one and FMAX the positive one.
    zero = "r s< 0" if is_max else "b s< 0"
    return (
        "{\n"
        "\t%s\n"
        "\tlocal r:%d = frs1%s;\n"
        "\tlocal b:%d = frs2%s;\n"
        "\tif (!nan(r)) goto <first>;\n"
        "\tr = b;\n"
        "\tif (!nan(b)) goto <done>;\n"
        "\tr = %s;\n"
        "\tgoto <done>;\n"
        "\t<first>\n"
        "\tif (nan(b)) goto <done>;\n"
        "\tif (%s) goto <second>;\n"
        "\tif (b f!= r) goto <done>;\n"
        "\tif (!(%s)) goto <done>;\n"
        "\t<second>\n"
        "\tr = b;\n"
        "\t<done>\n"
        "%s"
        "}" % (MARK, size, suffix, size, suffix, nan, compare, zero, assign)
    )


if __name__ == "__main__":
    root = Path(sys.argv[1])
    for name, fmt, suffix, size, nan, assign in FORMATS:
        path = root / name
        with open(path, newline="") as f:
            text = f.read()
        if MARK in text:
            continue
        for mnemonic in ("fmin", "fmax"):
            head = r"^:%s\.%s frd,.*\n" % (mnemonic, fmt)
            new = body(suffix, size, nan, assign, mnemonic == "fmax")
            text, count = re.subn(
                "(" + head + r")\{\n(?:.*\n)*?\}", lambda m: m[1] + new, text, flags=re.M
            )
            assert count == 1, (name, mnemonic, count)
        with open(path, "w", newline="") as f:
            f.write(text)
