#!/usr/bin/env python3
"""Dalvik shift counts, neg-double, float remainder and the NaN result of cmpg.

From the Dalvik bytecode reference (arithmetic is that of the Java operators, JLS 15.19 and
15.17.3):
  - int shifts use the low 5 bits of the count and long shifts the low 6; the constructors
    shifted by the whole register or literal.
  - neg-double negates a register pair; it negated the low word as a float.
  - rem-float and rem-double are the floating-point remainder (sign of the dividend); they
    were an integer signed remainder of the bit patterns. They now call the same userops as
    the JVM's frem and drem.
  - cmpg-float and cmpg-double give 1 when either operand is NaN; they gave -1, as cmpl does.

Usage: apply_dalvik_arithmetic_semantics.py Dalvik_Base.sinc   (in place; idempotent)
After it, recompile the Dalvik slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import re
import sys


def body_of(text, mnemonic):
    match = re.search(r"\n:%s\s" % mnemonic, text)
    assert match, "%s: constructor not found" % mnemonic
    start = match.start()
    return start, text.index("\n}", start) + 1


def edit(text, mnemonic, old, new):
    start, end = body_of(text, mnemonic)
    body = text[start:end]
    assert (old in body) != (new in body), "%s: unexpected body" % mnemonic
    return text[:start] + body.replace(old, new) + text[end:]


def rewrite(text):
    for op, operator in (("shl", "<<"), ("shr", "s>>"), ("ushr", ">>")):
        for width, mask, w in (("int", "0x1f", ""), ("long", "0x3f", "w")):
            for mnemonic, src, count in (
                ("%s_%s" % (op, width), "registerB8" + w, "registerC8"),
                ("%s_%s_2addr" % (op, width), "registerA4" + w, "registerB4"),
            ):
                text = edit(
                    text,
                    mnemonic,
                    "%s %s %s;" % (src, operator, count),
                    "%s %s (%s & %s);" % (src, operator, count, mask),
                )
        text = edit(
            text,
            "%s_int_lit8" % op,
            "registerB8 %s C_BITS_0_7_S;" % operator,
            "registerB8 %s (C_BITS_0_7_S & 0x1f);" % operator,
        )

    old = ":neg_double registerA4,registerB4 is inst0=0x80 ; registerA4 & registerB4\n{\n\tregisterA4 = f-registerB4;\n}"
    new = ":neg_double registerA4w,registerB4w is inst0=0x80 ; registerA4w & registerB4w\n{\n\tregisterA4w = f-registerB4w;\n}"
    assert (old in text) != (new in text), "neg_double: unexpected constructor"
    text = text.replace(old, new)

    for kind, userop, w in (("float", "fremOp", ""), ("double", "dremOp", "w")):
        text = edit(
            text,
            "rem_%s" % kind,
            "registerA8%s = registerB8%s s%% registerC8%s;#TODO how to tell floating point??" % (w, w, w),
            "registerA8%s = %s(registerB8%s, registerC8%s);" % (w, userop, w, w),
        )
        text = edit(
            text,
            "rem_%s_2addr" % kind,
            "registerA4%s = registerA4%s s%% registerB4%s;" % (w, w, w),
            "registerA4%s = %s(registerA4%s, registerB4%s);" % (w, userop, w, w),
        )

    for kind, w in (("float", ""), ("double", "w")):
        old = "zext( registerC8{w} f< registerB8{w}) - 1;".format(w=w)
        new = "zext( registerC8{w} f< registerB8{w}) - 1 + 2 * zext( nan(registerB8{w}) || nan(registerC8{w}));".format(w=w)
        text = edit(text, "cmpg_%s" % kind, old, new)

    declarations = "define pcodeop fremOp;\ndefine pcodeop dremOp;\n"
    if declarations not in text:
        anchor = text.index("\ndefine pcodeop ") + 1
        text = text[:anchor] + declarations + text[anchor:]
    return text


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    text = rewrite(text)
    with open(path, "w", newline="") as f:
        f.write(text)
