#!/usr/bin/env python3
"""Fix MIPS CLZ/CLO on 64-bit registers, DROTRV and the FP condition codes 1-7.

MIPS Architecture For Programmers, Volume II-A:

- CLZ/CLO count in GPR[rs][31:0]. The lift counted in the whole register, so a MIPS64 `clz`
  of 1 gave 63 instead of 31 (both the pre-R6 and the R6 encodings).
- DROTRV rotates the doubleword: the left shift is by 64 - s, not 32 - s.
- C.cond.{S,D}, BC1{F,T}[L], MOVF, MOVT and MOV{F,T}.{S,D} name one of eight condition codes.
  FCSR holds condition 0 in bit 23 and condition n in bit 24 + n (Volume I-A, FCSR). The lift
  used bit 23 whatever the cc field said, so two compares into $fcc0 and $fcc1 overwrote
  each other. C.cond now also prints a non-zero cc, as BC1 and MOVF/MOVT already did.
- C.UEQ is true for unordered operands; the lift had the plain ordered compare.

The paired-single forms stay user operations on bit 23, and microMIPS is not touched.

Usage: apply_mips_word_count_and_fcc.py MIPS_LANG_DIR   (in place; idempotent)
"""
import re
import sys
from pathlib import Path

MARK = "# Fission: the eight FP condition codes"

TABLES = f"""{MARK}
fccTest:           is fccTestBit         {{ tmp:1 = ((fcsr >> fccTestBit) & 1) != 0; export tmp; }}

# The cc of a compare is printed only when it is not 0.
fccSet:            is spec3=0            {{ }}
fccSet: spec3^","  is spec3              {{ }}

macro setFpCondition(keep, bit, value) {{
    fcsr = (fcsr & keep) | (zext(value) << bit);
}}

"""

# condition code n -> its FCSR bit, and the mask that clears it
BITS = [23, 25, 26, 27, 28, 29, 30, 31]
FIELDS = [
    ("    cc          = (18,20)\n", "    cc          = (18,20)\n    fccTestBit  = (18,20)\n"),
    (
        "    spec3       = (8,10)\n",
        "    spec3       = (8,10)\n    fccSetBit   = (8,10)\n    fccSetKeep  = (8,10)\n",
    ),
    (
        "# Only a few Floating Point Control (FCR) registers are defined\n",
        f"{MARK}: FCSR bit 23 for 0, 24 + n for the others\n"
        f"attach values [ fccTestBit fccSetBit ] [ {' '.join(map(str, BITS))} ];\n"
        f"attach values [ fccSetKeep ] [ {' '.join(hex(0xFFFFFFFF ^ 1 << b) for b in BITS)} ];\n\n"
        "# Only a few Floating Point Control (FCR) registers are defined\n",
    ),
]

COMPARE = re.compile(
    r"^(:c\.\w+\.[SD]) fs, ft( +is [^{\n]*) \{\n((?:    [^\n]*\n)*?)    fcsr\[23,1\] = ([^;\n]*);([^\n]*)\n\}\n", re.M
)
USE = re.compile(
    r"^(:(?:bc1[ft]l?|mov[ft](?:\.[SD])?) [^{\n]*) \{\n((?:    [^\n]*\n)*?)    tmp:1 = fcsr\[23,1\];[^\n]*\n", re.M
)
STALE = "    # tmp:1 = getFpCondition(cc:1);"


def compare(m):
    head, pattern, before, value, comment = m.groups()
    if value == "0":
        value = "0:1"
    if ".ueq." in head:
        a, b = re.fullmatch(r"\((\S+) f== (\S+)\)", value).groups()
        value = f"(({a} f== {b}) || nan({a}) || nan({b}))"
    return (
        f"{head} fccSet^fs, ft{pattern} & fccSet & fccSetBit & fccSetKeep {{\n{before}"
        f"    setFpCondition(fccSetKeep, fccSetBit, {value});{comment}\n}}\n"
    )


def use(m):
    head, before = m.groups()
    before = "".join(l for l in before.splitlines(True) if not l.startswith(STALE))
    return f"{head} & fccTest {{\n{before}    tmp:1 = fccTest;\n"


def fp(text):
    text, n = COMPARE.subn(compare, text)
    assert n == 32, n
    text, n = USE.subn(use, text)
    assert n == 14, n
    anchor = "####\n#\n# Pre-6 semantics\n#\n####\n"
    assert text.count(anchor) == 1
    return text.replace(anchor, anchor + TABLES)



def count32(text):
    text, n = re.subn(
        r"^(:cl[oz] RD, )RSsrc( [^{\n]*& )RSsrc \{\n((?:    #[^\n]*\n)?)    RD = lzcount\( (~?)RSsrc \);\n",
        r"\1RS32src\2RS32src {\n\3    tmp:4 = lzcount( \4RS32src );\n    RD = zext(tmp);\n",
        text,
        flags=re.M,
    )
    assert n == 4, n
    return text


def drotrv(text):
    old = "    shift:8 = RSsrc & 0x3f;\n    tmp:8 = RTsrc;\n    tmp1:8 = tmp >> shift;\n    tmp2:8 = tmp << (32 - shift);\n"
    assert text.count(old) == 1
    return text.replace(old, old.replace("(32 - shift)", "(64 - shift)"))


def fields(text):
    for old, new in FIELDS:
        assert text.count(old) == 1, (text.count(old), old)
        text = text.replace(old, new)
    return text


FILES = {
    "mips.sinc": (MARK, fields),
    "mipsfloat.sinc": (MARK, fp),
    "mips32Instructions.sinc": ("    tmp:4 = lzcount( RS32src );\n", count32),
    "mips64Instructions.sinc": (
        "    shift:8 = RSsrc & 0x3f;\n    tmp:8 = RTsrc;\n    tmp1:8 = tmp >> shift;\n    tmp2:8 = tmp << (64 - shift);\n",
        drotrv,
    ),
}


def main():
    root, changed = Path(sys.argv[1]), False
    for name, (mark, fix) in FILES.items():
        text = open(root / name, encoding="utf-8", newline="").read()
        if mark in text:
            continue
        open(root / name, "w", encoding="utf-8", newline="").write(fix(text))
        changed = True
    print("applied" if changed else "already applied")


if __name__ == "__main__":
    main()
