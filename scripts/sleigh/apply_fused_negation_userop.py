#!/usr/bin/env python3
"""State the NaN-preserving negation of LoongArch FNMADD/FNMSUB and MIPS R6 MSUBF as one operation.

`apply_loongarch_fnmadd_nan.py` and `apply_mips_r6_fp_ternary.py` spell it
`x ^ (zext(!nan(x)) << 63)`, which is right for execution but reaches the decompiler as an
integer XOR of a float: `-(a * b + c)` printed as C that does not compile, with an integer
return type. `negate_unless_nan(x)` computes the same value and is a negation to the
decompiler (`crates/fission-pcode/src/midend/pure_userops.rs`).

Usage: apply_fused_negation_userop.py <languages/Loongarch> <languages/MIPS>
(edited in place; idempotent)
After it, recompile the LoongArch and MIPS slaspecs and refresh compiled.sha256 and
MANIFEST.sha256.json (specs/README.md, "Changing a spec").
"""
import re
import sys
from pathlib import Path

FILES = {
    "Loongarch": ("loongarch_float.sinc", "loongarch_double.sinc", "lsx.sinc", "lasx.sinc"),
    "MIPS": ("mipsfloat.sinc",),
}
DECLARED = "define pcodeop negate_unless_nan;\n"
# Where the operation is declared: the file, and the line it follows.
DECLARATION = {
    "Loongarch": ("loongarch_main.sinc", "define pcodeop fused_multiply_sub;\n"),
    "MIPS": ("mipsfloat.sinc", "define pcodeop fused_multiply_add;\n"),
}
# `local flip:N = zext(!nan(x)) << sign; y = x ^ flip;`
FLIP = re.compile(
    r"^(?P<indent>[ \t]+)local (?P<flip>\w+):(?P<size>[48]) = zext\(!nan\((?P<x>[\w:]+)\)\) << (?:31|63);\n"
    r"[ \t]+(?P<y>(?:local )?[\w:]+) = (?P=x) \^ (?P=flip);$",
    re.M,
)


def declare(path, after):
    text = path.read_bytes().decode()
    if DECLARED in text:
        return
    assert text.count(after) == 1, path
    note = "# -x, and a NaN x unchanged, its sign included\n"
    path.write_bytes(text.replace(after, after + note + DECLARED).encode())


def main():
    for directory in map(Path, sys.argv[1:]):
        name, after = DECLARATION[directory.name]
        declare(directory / name, after)
        found = 0
        for name in FILES[directory.name]:
            text = (directory / name).read_bytes().decode()
            text, count = FLIP.subn(r"\g<indent>\g<y> = negate_unless_nan(\g<x>);", text)
            assert "!nan(r" not in text and "!nan(fs" not in text, name
            found += count + text.count("= negate_unless_nan(")
            (directory / name).write_bytes(text.encode())
        assert found, f"{directory}: no negated fused operation found"


if __name__ == "__main__":
    main()
