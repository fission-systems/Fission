#!/usr/bin/env python3
"""MIPS RECIP/RSQRT, NMADD.S/NMSUB.S and the 32-bit EXT, INS and WSBH of MIPS64.

MIPS Architecture for Programmers, Volume II:
  - RECIP.fmt and RSQRT.fmt divide 1.0. The spec divided the integer 1, a bit pattern that is a
    denormal in either format, so the result was 0.
  - NMADD.S and NMSUB.S negate the whole sum or difference, as the .D forms of this spec do; the
    spec negated the product only.
  - EXT, INS and WSBH produce a word, which a 64-bit processor sign-extends into the register.

Usage: apply_mips_reciprocal_negation_word_results.py <MIPS directory>   (edited in place;
idempotent). After it, recompile the MIPS slaspecs and refresh compiled.sha256 and
MANIFEST.sha256.json (specs/README.md, "Changing a spec").
"""
import sys
from pathlib import Path


def word(old, target, value):
    """`old`, the last line of a constructor body, with a sign-extending MIPS64 form."""
    return (
        old,
        "@ifdef MIPS64\n    local low:4 = %s:4;\n    %s = sext(low);\n@else\n%s\n@endif" % (value, target, old),
    )


FLOAT = [
    ("    fd[0,32] = 1:4 f/ fs:4;", "    local one:4 = int2float(1:4);\n    fd[0,32] = one f/ fs:4;"),
    ("    fdD = 1:8 f/ fsD;", "    local one:8 = int2float(1:4);\n    fdD = one f/ fsD;"),
    ("    fd[0,32] = 1:4 f/ sqrt(fs:4);", "    local one:4 = int2float(1:4);\n    fd[0,32] = one f/ sqrt(fs:4);"),
    ("    fdD = 1:8 f/ sqrt(fsD);", "    local one:8 = int2float(1:4);\n    fdD = one f/ sqrt(fsD);"),
    ("    fd[0,32] = f- (fs:4 f* ft:4) f+ fr:4;", "    fd[0,32] = f- ((fs:4 f* ft:4) f+ fr:4);"),
    ("    fd[0,32] = f- (fs:4 f* ft:4) f- fr:4;", "    fd[0,32] = f- ((fs:4 f* ft:4) f- fr:4);"),
]

MICRO = [
    ("    fd_tmp:4 = 1:4 f/ mic_fs:4;", "    local one:4 = int2float(1:4);\n    fd_tmp:4 = one f/ mic_fs:4;"),
    ("    mic_ftD_5 = 1:8 f/ mic_fsD;", "    local one:8 = int2float(1:4);\n    mic_ftD_5 = one f/ mic_fsD;"),
    ("    fd_tmp:4 = 1:4 f/ sqrt(mic_fs:4);", "    local one:4 = int2float(1:4);\n    fd_tmp:4 = one f/ sqrt(mic_fs:4);"),
    ("    mic_ftD_5 = 1:8 f/ sqrt( mic_fsD );", "    local one:8 = int2float(1:4);\n    mic_ftD_5 = one f/ sqrt( mic_fsD );"),
]

WORD = [
    word("    RT = zext(rs_tmp);", "RT", "rs_tmp"),
    (
        "    RT = (RT & tmpa) | tmpb;",
        "@ifdef MIPS64\n    local merged:8 = (RT & tmpa) | tmpb;\n    local low:4 = merged:4;\n"
        "    RT = sext(low);\n@else\n    RT = (RT & tmpa) | tmpb;\n@endif",
    ),
    (
        "    RD = (tmp3 << 24) | (tmp4 << 16) | (tmp1 << 8) | (tmp2); ",
        "@ifdef MIPS64\n    local swapped:8 = (tmp3 << 24) | (tmp4 << 16) | (tmp1 << 8) | (tmp2);\n"
        "    local low:4 = swapped:4;\n    RD = sext(low);\n@else\n"
        "    RD = (tmp3 << 24) | (tmp4 << 16) | (tmp1 << 8) | (tmp2); \n@endif",
    ),
]

# The first line of each constructor whose last line `WORD` replaces, in order.
CONSTRUCTORS = [":ext RT, RSsrc", ":ins RT, RSsrc", ":wsbh RD, RTsrc"]


def replace_once(text, old, new, start=0):
    if new in text:
        return text
    at = text.index(old, start)
    return text[:at] + new + text[at + len(old):]


def main():
    directory = Path(sys.argv[1])
    for name, edits in (("mipsfloat.sinc", FLOAT), ("mipsmicro.sinc", MICRO)):
        path = directory / name
        text = path.read_bytes().decode()
        for old, new in edits:
            assert new in text or text.count(old) == 1, (name, old)
            text = replace_once(text, old, new)
        path.write_bytes(text.encode())
    path = directory / "mips32Instructions.sinc"
    text = path.read_bytes().decode()
    for constructor, (old, new) in zip(CONSTRUCTORS, WORD):
        assert text.count("\n" + constructor) >= 1, constructor
        text = replace_once(text, old, new, text.index("\n" + constructor))
    path.write_bytes(text.encode())


if __name__ == "__main__":
    main()
