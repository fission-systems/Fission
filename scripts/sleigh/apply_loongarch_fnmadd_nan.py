#!/usr/bin/env python3
"""LoongArch FNMADD/FNMSUB and their LSX and LASX forms do not negate a NaN result.

Volume 1 defines them as the negation of FMADD/FMSUB; the sign of a NaN after that negation is
what LA464 and QEMU leave unchanged, default NaN included. The spec flipped it.

Usage: apply_loongarch_fnmadd_nan.py <Loongarch directory>   (edited in place; idempotent)
After it, recompile the LoongArch slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import re
import sys
from pathlib import Path

SCALAR = re.compile(r"^\t(frD|drD) = f- (fused_multiply_(?:add|sub)\([^)]*\));$", re.M)
LANE = re.compile(
    r"^(\tlocal (r_\d+):(\d) = fused_multiply_(?:add|sub)\([^)]*\);\n)\t\2 = f- \2;$", re.M
)


def scalar(match):
    size = 4 if match[1] == "frD" else 8
    return (
        f"\tlocal r:{size} = {match[2]};\n"
        f"\tlocal flip:{size} = zext(!nan(r)) << {8 * size - 1};\n"
        f"\t{match[1]} = r ^ flip;"
    )


def lane(match):
    name, size = match[2], int(match[3])
    return (
        f"{match[1]}\tlocal flip_{name}:{size} = zext(!nan({name})) << {8 * size - 1};\n"
        f"\t{name} = {name} ^ flip_{name};"
    )


def main():
    found = 0
    for name in ("loongarch_float.sinc", "loongarch_double.sinc", "lsx.sinc", "lasx.sinc"):
        path = Path(sys.argv[1]) / name
        text = path.read_bytes().decode()
        text, scalars = SCALAR.subn(scalar, text)
        text, lanes = LANE.subn(lane, text)
        found += scalars + lanes + text.count("!nan(r")
        path.write_bytes(text.encode())
    assert found, "no negated fused multiply-add found"


if __name__ == "__main__":
    main()
