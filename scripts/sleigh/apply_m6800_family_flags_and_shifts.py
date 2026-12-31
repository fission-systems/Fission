#!/usr/bin/env python3
"""MC6800, MC6801, HD6301 and MC68HC11 shift, flag and bit-instruction semantics.

M6800 Programming Reference Manual and M68HC11 Reference Manual, instruction glossary:

- LSRD shifts D right (it shifted left), clearing N.
- ROR is a logical rotate through C: bit 7 is the old C, not a copy of the sign.
- Every shift and rotate sets V = N xor C from its own result.
- TST clears C as well as V.
- DAA never clears a carry it was given.
- ABA sets H, as ADDA and ADDB do.
- TAP loads all six flags; TPA reads bits 7 and 6 as ones. On the 68HC11 bits 7 and 6 are S
  and X, which TPA reads as they are, and software cannot set X.
- MUL copies bit 7 of the product (bit 7 of B) into C.
- 68HC11 BRSET branches when every masked bit is set.
- 68HC11 BSET and BCLR set N and Z from the result and clear V.

Usage: apply_m6800_family_flags_and_shifts.py M6800   (the directory, in place; idempotent)
After it, recompile the four M6800 slaspecs and refresh compiled.sha256 and
MANIFEST.sha256.json (specs/README.md, "Changing a spec").
"""
import os
import sys


def replace(text, old, new, count=1):
    """`old` becomes `new`, `count` times; text that already has `new` is left alone."""
    if text.count(new) == count:
        return text
    assert text.count(old) == count, "unexpected source near %r: %d" % (old, text.count(old))
    return text.replace(old, new)


def mc6800(text):
    text = replace(
        text,
        "    op = op >> 1;\n    Z = (op == 0);\n    N = 0;\n}",
        "    op = op >> 1;\n    Z = (op == 0);\n    N = 0;\n    V = C;\n}",
    )
    text = replace(
        text,
        "    op = (op s>> 1) | carryOut;\n    setNZFlags(op);\n}",
        "    op = (op >> 1) | carryOut;\n    setNZFlags(op);\n    V = N ^ C;\n}",
    )
    text = replace(
        text,
        "    op = (op << 1) | carryIn;\n    setNZFlags(op);\n}",
        "    op = (op << 1) | carryIn;\n    setNZFlags(op);\n    V = N ^ C;\n}",
    )
    text = replace(
        text,
        "    op = (op s>> 1);\n    setNZFlags(op);\n}",
        "    op = (op s>> 1);\n    setNZFlags(op);\n    V = N ^ C;\n}",
    )
    text = replace(
        text,
        "    op = op << 1;\n    Z = (op == 0);\n    N = (op >> 7);\n}",
        "    op = op << 1;\n    Z = (op == 0);\n    N = (op >> 7);\n    V = N ^ C;\n}",
    )
    text = replace(
        text,
        "macro test(op)\n{\n    V = 0;\n",
        "macro test(op)\n{\n    V = 0;\n    C = 0;\n",
    )
    text = replace(
        text,
        ":TAP        is op=0x06\n{\n    CC = A & 0x1F;\n}\n\n"
        ":TPA        is op=0x07\n{\n    A = CC;\n}",
        "@ifdef HAS_Y_REGISTER\n"
        ":TAP        is op=0x06\n{\n    CC = A & (0xBF | CC);\n}\n\n"
        ":TPA        is op=0x07\n{\n    A = CC;\n}\n"
        "@else\n"
        ":TAP        is op=0x06\n{\n    CC = A & 0x3F;\n}\n\n"
        ":TPA        is op=0x07\n{\n    A = CC | 0xC0;\n}\n"
        "@endif",
    )
    # DAA: cc1 is the manual's carry-out, and it includes an incoming carry.
    for adjust in ("0x66", "0x60", "0x06"):
        line = "    C = carry(A, %s);\n" % adjust
        assert text.count(line) <= 1
        text = text.replace(line, "")
    text = replace(
        text,
        "    local cc2 = (H == 1 | lowA > 9);\n\n",
        "    local cc2 = (H == 1 | lowA > 9);\n    C = cc1;\n\n",
    )
    text = replace(
        text,
        ":ABA        is op=0x1B\n{\n    addition(A, B);\n}",
        ":ABA        is op=0x1B\n{\n    setHFlag(A, B);\n    addition(A, B);\n}",
    )
    return text


def mc6801(text):
    text = replace(
        text,
        "    D = D << 1;\n    Z = (D == 0);\n    N = D[15, 1];\n}\n\n:BRN",
        "    D = D << 1;\n    Z = (D == 0);\n    N = D[15, 1];\n    V = N ^ C;\n}\n\n:BRN",
    )
    text = replace(
        text,
        ":LSRD       is op=0x04\n{\n    C = D[0, 1];\n    D = D << 1;\n    Z = (D == 0);\n"
        "    N = D[15, 1];\n}",
        ":LSRD       is op=0x04\n{\n    C = D[0, 1];\n    D = D >> 1;\n    Z = (D == 0);\n"
        "    N = 0;\n    V = C;\n}",
    )
    return replace(text, "    C = D[15,1];\n}", "    C = D[7,1];\n}")


def mc68hc11(text):
    for operand in ("OP1", "OP1X", "OP1Y"):
        text = replace(
            text,
            "    if ((%s & MASK) != 0)\n" % operand,
            "    if ((~%s & MASK) == 0)\n" % operand,
        )
        for operator in ("| MASK", "& ~MASK"):
            line = "    %s = %s %s;\n" % (operand, operand, operator)
            flags = (
                "    local result:1 = %s %s;\n    %s = result;\n    setNZFlags(result);\n"
                "    V = 0;\n" % (operand, operator, operand)
            )
            text = replace(text, line, flags)
    return text


if __name__ == "__main__":
    root = sys.argv[1]
    for name, rewrite in (("mc6800.sinc", mc6800), ("mc6801.sinc", mc6801), ("mc68hc11.sinc", mc68hc11)):
        path = os.path.join(root, name)
        with open(path, newline="") as f:
            text = f.read()
        with open(path, "w", newline="") as f:
            f.write(rewrite(text))
