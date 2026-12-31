#!/usr/bin/env python3
"""8085 borrow as a comparison instead of a 16-bit difference.

The values do not change. `CMP C ; RC` is how 8085 code writes `if (a < c)`, and with the borrow
taken from bit 8 of a 16-bit difference it decompiled to `if ((ushort)(a - c) > 255)`.

Usage: apply_8085_borrow_compare.py 8085.slaspec   (in place; idempotent)
After it, recompile and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import re
import sys

BORROW = (
    "\tlocal diff:2 = zext(A) - zext(value) - zext(cin);\n"
    "\tAC_flag = (((A & 0xf) + (~value & 0xf) + (cin ^ 1)) & 0x10) != 0;\n"
    "\tCY_flag = diff > 0xff;\n"
    "\tresult = diff:1;\n"
)
COMPARE = (
    "\tlocal diff:1 = A - value;\n"
    "\tAC_flag = (((A & 0xf) + (~value & 0xf) + (cin ^ 1)) & 0x10) != 0;\n"
    "\tCY_flag = (A < value) || (diff < cin);\n"
    "\tresult = diff - cin;\n"
)
SUB = """macro subA(value, result) {
	AC_flag = (((A & 0xf) + (~value & 0xf) + 1) & 0x10) != 0;
	CY_flag = A < value;
	result = A - value;
	setResultFlags(result);
}

"""


def rewrite(text):
    if SUB in text:
        return text
    assert text.count(BORROW) == 1, "unexpected subA body"
    text = text.replace(BORROW, COMPARE)
    text = text.replace("macro subA(value, cin, result) {", SUB + "macro sbbA(value, cin, result) {")
    text, plain = re.subn(r"subA\((\w+), 0:1, r\)", r"subA(\1, r)", text)
    text, borrow = re.subn(r"\bsubA\((\w+), c, r\)", r"sbbA(\1, c, r)", text)
    assert (plain, borrow) == (6, 3), "unexpected callers: %d, %d" % (plain, borrow)
    return text


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    with open(path, "w", newline="") as f:
        f.write(rewrite(text))
