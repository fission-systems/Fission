#!/usr/bin/env python3
"""JVM float-to-integer conversions and the NaN result of fcmpg/dcmpg.

JVMS 6.5: f2i, f2l, d2i and d2l round toward zero, saturate at the limits of the result
type and give 0 for NaN. The constructors used `round`, which rounds to nearest and gives a
floating-point value, so the pushed word held float bits. `trunc` with the result's size is
the conversion; the emulator's JVM description already saturates and maps NaN to 0.

JVMS 6.5 (fcmp<op>, dcmp<op>): with a NaN operand, fcmpg/dcmpg push 1 and fcmpl/dcmpl push
-1. The g forms had the same p-code as the l forms.

Usage: apply_jvm_float_semantics.py JVM.slaspec   (in place; idempotent)
After it, recompile JVM and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import re
import sys

EDITS = (
    ("f2i", "\t_result = round(_value);\n", "\t_result = trunc(_value);\n"),
    # No widening first: a NaN operand would have to pass through `float2float`, which the
    # emulator refuses on a machine whose NaN propagation it has not checked.
    (
        "f2l",
        "\t_value2 :$(DOUBLE_SIZE) = 0;\n\t_result :$(DOUBLE_SIZE) = 0;\n\tpop(_value);\n"
        "\t_value2 = float2float(_value);\n\t_result = round(_value2);\n",
        "\t_result :$(DOUBLE_SIZE) = 0;\n\tpop(_value);\n\t_result = trunc(_value);\n",
    ),
    (
        "d2i",
        "\t_int :$(DOUBLE_SIZE) = 0;\n\tpop2(_double);\n\t_int = round(_double);\n\tpush(_int:$(SIZE));\n",
        "\t_int :$(SIZE) = 0;\n\tpop2(_double);\n\t_int = trunc(_double);\n\tpush(_int);\n",
    ),
    ("d2l", "\t_long = round(_double);\n", "\t_long = trunc(_double);\n"),
) + tuple(
    (
        mnemonic,
        "\t_result = zext(_value1 f> _value2) + zext(_value1 f>= _value2) - 1;\n",
        "\t_result = zext(_value1 f> _value2) + zext(_value1 f>= _value2) - 1"
        " + 2 * zext(nan(_value1) || nan(_value2));\n",
    )
    for mnemonic in ("fcmpg", "dcmpg")
)


def rewrite(text):
    for mnemonic, old, new in EDITS:
        match = re.search(r"\n:%s\s" % mnemonic, text)
        assert match, "%s: constructor not found" % mnemonic
        start = match.start()
        end = text.index("\n}", start) + 1
        body = text[start:end]
        assert (old in body) != (new in body), "%s: unexpected body" % mnemonic
        text = text[:start] + body.replace(old, new) + text[end:]
    return text


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    text = rewrite(text)
    with open(path, "w", newline="") as f:
        f.write(text)
