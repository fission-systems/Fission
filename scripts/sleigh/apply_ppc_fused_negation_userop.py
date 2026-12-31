#!/usr/bin/env python3
"""State the NaN-preserving negation of PowerPC's scalar FNMADD and FNMSUB forms as one operation.

`apply_ppc_fnm_nan_and_single_format.py` spells it `x ^ (zext(!nan(x)) << 63)` (Power ISA
4.6.6.2, 7.6.3), which is right for execution but reaches the decompiler as an integer XOR of a
float where the source has `-(a * b + c)`. `negate_unless_nan(x)` computes the same value and is
a negation to the decompiler (`crates/fission-pcode/src/midend/pure_userops.rs`).

Usage: apply_ppc_fused_negation_userop.py <PowerPC languages directory>   (in place; idempotent)
After it, recompile the PowerPC slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import re
import sys
from pathlib import Path

NEGATION = re.compile(r"(?P<x>\w+) \^ \(zext\(!nan\((?P=x)\)\) << 63\);")
AFTER = "define pcodeop fused_multiply_sub;\n"
DECLARED = (
    "# -x, and a NaN x unchanged, its sign included\n"
    "define pcodeop negate_unless_nan;\n"
)


def main(directory):
    path = directory / "ppc_common.sinc"
    text = path.read_bytes().decode()
    if DECLARED not in text:
        assert text.count(AFTER) == 1
        path.write_bytes(text.replace(AFTER, AFTER + DECLARED).encode())
    for name in ("ppc_instructions.sinc", "vsx.sinc"):
        path = directory / name
        text = NEGATION.sub(r"negate_unless_nan(\g<x>);", path.read_bytes().decode())
        assert text.count("= negate_unless_nan(") == 8, name
        path.write_bytes(text.encode())


if __name__ == "__main__":
    main(Path(sys.argv[1]))
