#!/usr/bin/env python3
"""MIPS Release 6 MADDF, MSUBF, SELEQZ and SELNEZ with a second source other than `$f0`.

MIPS Architecture for Programmers, Volume II: these take `ft` in bits 20..16. The spec also
required those bits to be zero (`cop1code=0x0`), so only `ft = $f0` decoded. MADDF and MSUBF
are fused: `fd + fs * ft` and `fd - fs * ft` round once. A NaN keeps its sign, so MSUBF negates
`fs` only when it is a number.

Usage: apply_mips_r6_fp_ternary.py <MIPS directory>   (edited in place; idempotent)
After it, recompile the MIPS slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import re
import sys
from pathlib import Path

BODIES = {
    "    fd[0,32] = fd:4 f+ (fs:4 f* ft:4);": "    fd[0,32] = fused_multiply_add(fs:4, ft:4, fd:4);",
    "    fdD = fdD f+ (fsD f* ftD);": "    fdD = fused_multiply_add(fsD, ftD, fdD);",
    "    fd[0,32] = fd:4 f- (fs:4 f* ft:4);": (
        "    local flip:4 = zext(!nan(fs:4)) << 31;\n    local negated:4 = fs:4 ^ flip;\n"
        "    fd[0,32] = fused_multiply_add(negated, ft:4, fd:4);"
    ),
    "    fdD = fdD f- (fsD f* ftD);": (
        "    local flip:8 = zext(!nan(fsD)) << 63;\n    local negated:8 = fsD ^ flip;\n"
        "    fdD = fused_multiply_add(negated, ftD, fdD);"
    ),
}


def main():
    path = Path(sys.argv[1]) / "mipsfloat.sinc"
    text = path.read_bytes().decode()
    header = re.compile(r"^(:(?:maddf|msubf|seleqz|selnez)\.[SD] [^\n]*?) & cop1code=0x0 &", re.M)
    text = header.sub(r"\1 &", text)
    for old, new in BODIES.items():
        if new not in text:
            assert text.count(old) == 1, old
            text = text.replace(old, new)
    declared = "define pcodeop fused_multiply_add;\n"
    if declared not in text:
        at = "define pcodeop mipsFloatPS;\n"
        assert text.count(at) == 1, at
        text = text.replace(at, at + declared)
    path.write_bytes(text.encode())


if __name__ == "__main__":
    main()
