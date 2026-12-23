#!/usr/bin/env python3
"""Declare the NEON_fpmuladd / NEON_fpmulsub userops that the fused FMA lifts call.

`apply_aarch64_fpmuladd_fused.py` rewrites the scalar FMA and the vector FMLA/FMLS
constructors (AARCH64neon.sinc) to call `NEON_fpmuladd` / `NEON_fpmulsub`; both are
`define pcodeop`s in AARCH64instructions.sinc, next to the other NEON_* userops, in
alphabetical-ish position after `NEON_fmov`.

Usage: apply_aarch64_fpmuladd_pcodeops.py IN.sinc OUT.sinc   (IN is
AARCH64instructions.sinc). It is idempotent.
"""
import sys

ANCHOR = "define pcodeop NEON_fmov;\n"
DEFINES = "define pcodeop NEON_fpmuladd;\ndefine pcodeop NEON_fpmulsub;\n"


def patch(text):
    if DEFINES in text:
        return text
    assert "NEON_fpmuladd" not in text and "NEON_fpmulsub" not in text, "partly declared"
    assert text.count(ANCHOR) == 1, "expected one `define pcodeop NEON_fmov;`"
    return text.replace(ANCHOR, ANCHOR + DEFINES)


def main():
    src, dst = sys.argv[1:3]
    with open(src, encoding="utf-8") as f:
        text = f.read()
    with open(dst, "w", encoding="utf-8", newline="\n") as f:
        f.write(patch(text))
    print("applied")


main()
