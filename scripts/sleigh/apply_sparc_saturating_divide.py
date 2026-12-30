#!/usr/bin/env python3
"""State the saturating quotient of SPARC UDIV and SDIV as one operation.

`apply_sparc_muldiv32_and_fsr.py` clamps a quotient that does not fit in 32 bits (V9 A.10) with
branches inside the instruction, which is right for execution but reaches the decompiler as a
choice between the quotient and the overflow flag where the source has `a / b`.
`saturating_divide(n, d)` and `signed_saturating_divide(n, d)` compute the same value, and are
the quotient to the decompiler (`crates/fission-pcode/src/midend/pure_userops.rs`). The cc forms
set icc.V when the quotient is not the value they give.

Usage: apply_sparc_saturating_divide.py SparcV9.sinc   (in place; idempotent)
After it, recompile the SPARC slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import sys
from pathlib import Path

AFTER = "define pcodeop reset;\n"
DECLARED = (
    "# Fission: an 8-byte dividend by an 8-byte divisor, as the nearest 4-byte value\n"
    "define pcodeop saturating_divide;\n"
    "define pcodeop signed_saturating_divide;\n"
)
# mnemonic, extension, the plain division, the operation
DIVIDES = (
    ("udiv", "zext", "/", "saturating_divide"),
    ("sdiv", "sext", "s/", "signed_saturating_divide"),
)


def set_body(text, mnemonic, lines):
    start = text.index("\n:%s " % mnemonic)
    brace = text.index("{", start)
    end = text.index("\n}", brace) + 2
    body = "".join("\t%s\n" % line for line in lines)
    return text[:brace] + "{\n" + body + "}" + text[end:]


def rewrite(text):
    if DECLARED not in text:
        assert text.count(AFTER) == 1
        text = text.replace(AFTER, AFTER + DECLARED)
    for mnemonic, extend, operator, operation in DIVIDES:
        quotient = [
            "numerator:8 = (%s(Y) << 32) + zext(RS1:4);" % extend,
            "denom:8 = %s(regorimm:4);" % extend,
            "local res:4 = %s(numerator, denom);" % operation,
        ]
        text = set_body(text, mnemonic, quotient + ["RD = %s(res);" % extend])
        flags = [
            "local wide:8 = %s(res);" % extend,
            "zeroflags(wide);",
            "RD = %s(res);" % extend,
            "i_vf = (numerator %s denom) != wide;" % operator,
            "i_cf = 0;",
            "x_vf = 0;",
            "x_cf = 0;",
        ]
        text = set_body(text, mnemonic + "cc", quotient + flags)
    return text


if __name__ == "__main__":
    path = Path(sys.argv[1])
    path.write_bytes(rewrite(path.read_bytes().decode()).encode())
