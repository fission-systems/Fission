#!/usr/bin/env python3
"""LoongArch MOVCF2FR writes the whole floating-point register.

The spec wrote bit 0 and kept the rest, so a later MOVFR2GR read stale bits. Volume 1 names the
lowest bit and does not state the others; LA464 and QEMU write the condition flag zero-extended.

Usage: apply_loongarch_movcf2fr.py <Loongarch directory>   (edited in place; idempotent)
After it, recompile the LoongArch slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import sys
from pathlib import Path

OLD = "\tFRD[0,1] = fccJ[0,1];\n"
NEW = "\tFRD = zext(fccJ);\n"


def main():
    path = Path(sys.argv[1]) / "loongarch_float.sinc"
    text = path.read_bytes().decode()
    if NEW not in text:
        assert text.count(OLD) == 1, "movcf2fr body not found"
        text = text.replace(OLD, NEW)
    path.write_bytes(text.encode())


if __name__ == "__main__":
    main()
