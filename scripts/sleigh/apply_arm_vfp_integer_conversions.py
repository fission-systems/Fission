#!/usr/bin/env python3
"""ARM: VFP conversion of a floating-point value to a 32-bit integer.

VCVT and VCVTR to an integer (Arm ARM DDI 0487, F6.1.61 and F6.1.75) give 0 for a NaN and
saturate to the integer's range. Of the four VCVT forms the ARMv7 language, which Cortex-M4 and Cortex-M7 images use, had only `.s32.f32`: a C cast to
`unsigned`, or of a `double`, was the userop `VectorFloatToUnsigned`/`VectorFloatToSigned`.
VCVTR from a double was that userop in every language.

ARMv8's `.u32.f32` subtracted 2^31 from an operand of 2^31 or more, selecting the subtrahend
with an integer multiplication of its bits, which printed as C that subtracts 1325400064.0. An
8-byte truncation holds the whole unsigned range and needs neither.

Usage: apply_arm_vfp_integer_conversions.py ARM   (the language directory, in place; idempotent)
After it, recompile the ARM slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import re
import sys
from pathlib import Path

MARK = "\t# Fission: VFP conversion to a 32-bit integer\n"
HEAD = ':vcvt^roundMode^COND^".%s.%s"'


def convert(signed, size, operand):
    """`Sd` = `operand`, a `size`-byte float, truncated and saturated."""
    low, high = {
        (True, 4): ("0xcf000000", "0x4f000000"),
        (True, 8): ("0xc1e0000000000000", "0x41e0000000000000"),
        (False, 4): ("0", "0x4f800000"),
        (False, 8): ("0", "0x41f0000000000000"),
    }[signed, size]
    lines = [
        "local cl:1 = %s f< %s:%d;" % (operand, low, size),
        "local cg:1 = %s f>= %s:%d;" % (operand, high, size),
        "local ci:1 = !(nan(%s) || cl || cg);" % operand,
        "local ct:8 = trunc(%s) * zext(ci);" % operand,
    ]
    if signed:
        lines.append("Sd = ct:4 | (zext(cg) * 0x7fffffff:4) | (zext(cl) * 0x80000000:4);")
    else:
        lines.append("Sd = ct:4 | (zext(cg) * 0xffffffff:4);")
    return MARK + "".join("\t%s\n" % line for line in lines)


def constructor(text, head):
    """(start, brace, end) of the one constructor whose line starts with `head`."""
    found = [m.start() for m in re.finditer("^" + re.escape(head), text, flags=re.M)]
    assert len(found) == 1, (len(found), head)
    brace = re.compile(r"^[ \t]*\{", re.M).search(text, found[0]).start()
    end = re.compile(r"^[ \t]*\}", re.M).search(text, brace).end()
    return found[0], brace, end


def neon(text):
    build = "{\n\tbuild COND;\n\tbuild Sd;\n\tbuild %s;\n\tbuild roundMode;\n"
    # `.u32.f32`, bit 7 set: the ARMv7 VCVT.
    head = HEAD % ("u32", "f32") + " Sd,Sm"
    pattern = "c0606=1 & c0707=1 &"
    starts = [m.start() for m in re.finditer("^" + re.escape(head), text, flags=re.M)]
    start = next(s for s in starts if pattern in text[s : text.index("{", s)])
    brace, end = text.index("{", start), text.index("\n}", start) + 2
    text = text[:brace] + build % "Sm" + convert(False, 4, "Sm") + "}" + text[end:]
    # From a double: split VCVT (ARMv8.sinc has its own) from VCVTR.
    for name, signed in (("s32", True), ("u32", False)):
        start, brace, end = constructor(text, HEAD % (name, "f64"))
        pattern = text[start:brace]
        assert pattern.count("c0606=1 &") == 2, pattern
        vcvt = pattern.replace(" c0606=1 &", " c0606=1 & c0707=1 &", 1)
        vcvt = vcvt.replace("thv_c0606=1 &", "thv_c0606=1 & thv_c0707=1 &", 1)
        vcvtr = pattern.replace(" c0606=1 &", " c0606=1 & c0707=0 &", 1)
        vcvtr = vcvtr.replace("thv_c0606=1 &", "thv_c0606=1 & thv_c0707=0 &", 1)
        text = (
            text[:start]
            + "@ifndef VERSION_8\n"
            + vcvt + build % "Dm" + convert(signed, 8, "Dm") + "}\n"
            + "@endif # VERSION_8\n\n"
            + vcvtr + build % "Dm"
            + "\t# RMode 0 nearest even, 1 up, 2 down, 3 zero, as round_to_integral's mode\n"
            + "\tlocal rmode:1 = (0x78:1 >> (roundMode * 2)) & 3;\n"
            + "\tlocal rounded:8 = round_to_integral(Dm, rmode);\n"
            + convert(signed, 8, "rounded") + "}"
            + text[end:]
        )
    return text


def armv8(text):
    start, brace, end = constructor(text, ':vcvt^COND^".u32.f32"\tSd,Sm')
    body = "\t{\n\tbuild COND;\n" + convert(False, 4, "Sm") + "\t}"
    return text[:brace] + body + text[end:]


def main():
    root = Path(sys.argv[1])
    for name, rewrite in (("ARMneon.sinc", neon), ("ARMv8.sinc", armv8)):
        path = root / name
        text = path.read_bytes().decode()
        if MARK not in text:
            path.write_bytes(rewrite(text).encode())


if __name__ == "__main__":
    main()
