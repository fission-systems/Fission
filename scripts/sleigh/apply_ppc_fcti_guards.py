#!/usr/bin/env python3
"""Guard PowerPC fctid/fctidz/fctiw/fctiwz (and their record forms) against a raw FLOAT_TRUNC.

Power ISA (Book I, Floating-Point Convert To Integer instructions): the converted value
saturates to the signed range of the result (word: 0x7FFFFFFF / 0x80000000, doubleword:
0x7FFFFFFFFFFFFFFF / 0x8000000000000000) and a NaN gives the most negative value
(0x80000000 / 0x8000000000000000), with VXCVI set. The section number the review cited
(4.6.7) is not confirmed against the PDF.

Upstream wrote `fD = trunc(fB)` (doubleword) and `intres:4 = trunc(fB); fD = sext(intres)`
(word). FLOAT_TRUNC has no defined result for a NaN or an out-of-range value, and the
same raw trunc is used elsewhere in this ISA family with other meanings (the e500 SPE
`efdctsiz` clips an unsigned compare, where a NaN must come out as 0), so no one
arch-wide rule fits both. The constructors select the result themselves instead, the
shape of the AArch64 `# Fission: FPToFixed` blocks.

Usage: apply_ppc_fcti_guards.py ppc_instructions.sinc   (in place; idempotent)
After it, recompile the PowerPC slaspecs and refresh compiled.sha256 and
MANIFEST.sha256.json (specs/README.md, "Changing a spec").
"""
import sys

D_OLD = "\tfD = trunc(fB);\n"
D_NEW = (
    "\t# Fission: FPToFixed (Power ISA: saturate; a NaN is the most negative value)\n"
    "\tlocal fi_l:1 = fB f< 0xc3e0000000000000:8;\n"
    "\tlocal fi_g:1 = fB f>= 0x43e0000000000000:8;\n"
    "\tlocal fi_n:1 = nan(fB);\n"
    "\tlocal fi_i:1 = !(fi_n || fi_l || fi_g);\n"
    "\tfD = (trunc(fB) * zext(fi_i)) | (zext(fi_g) * 0x7fffffffffffffff:8) | (zext(fi_l || fi_n) * 0x8000000000000000:8);\n"
)
W_OLD = "\tlocal intres:4;\n\tintres = trunc(fB);\n\tfD = sext(intres);\n"
W_NEW = (
    "\t# Fission: FPToFixed (Power ISA: saturate; a NaN is the most negative value)\n"
    "\tlocal fi_l:1 = fB f< 0xc1e0000000000000:8;\n"
    "\tlocal fi_g:1 = fB f>= 0x41e0000000000000:8;\n"
    "\tlocal fi_n:1 = nan(fB);\n"
    "\tlocal fi_i:1 = !(fi_n || fi_l || fi_g);\n"
    "\tlocal intres:4 = (trunc(fB) * zext(fi_i)) | (zext(fi_g) * 0x7fffffff:4) | (zext(fi_l || fi_n) * 0x80000000:4);\n"
    "\tfD = sext(intres);\n"
)


def main():
    path = sys.argv[1]
    text = open(path, encoding="utf-8").read()
    start = text.index("#fctid fr0,fr0")
    end = text.index("#fctiwz. fr0,fr0")
    end = text.index("\n}\n", end) + 3
    block = text[start:end]
    if D_NEW in block and W_NEW in block and D_OLD not in block and W_OLD not in block:
        print("already applied")
        return
    assert block.count(D_OLD) == 4, block.count(D_OLD)
    assert block.count(W_OLD) == 4, block.count(W_OLD)
    block = block.replace(D_OLD, D_NEW).replace(W_OLD, W_NEW)
    open(path, "w", encoding="utf-8", newline="\n").write(text[:start] + block + text[end:])
    print("applied")


if __name__ == "__main__":
    main()
