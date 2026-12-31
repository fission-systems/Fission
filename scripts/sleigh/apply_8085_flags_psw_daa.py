#!/usr/bin/env python3
"""Intel 8085 flags, against the Intel 8080/8085 Assembly Language Programming Manual.

ADC and SBB (register, immediate, memory) added the carry they had just computed; P and AC were
never computed; PUSH PSW and POP PSW moved the F byte without the flags, which live in separate
registers; DAA was a user operation; STC and the rotates cleared AC.

Usage: apply_8085_flags_psw_daa.py FILE   (in place; idempotent)
After it, recompile and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import sys

def edit(text, header, old, new):
    """Replace `old` by `new` inside the block that starts at the line `header`; no-op if done."""
    start = text.index("\n" + header) + 1
    end = text.index("\n}", start) + 2
    body = text[start:end]
    if old in new and new in body:
        return text
    if old in body:
        assert body.count(old) == 1, "%s: ambiguous %r" % (header, old)
        body = body.replace(old, new)
    else:
        assert new in body, "%s: unexpected body" % header
    return text[:start] + body + text[end:]


def line(text, old, new):
    """Replace one whole line or block `old` by `new`; no-op if done."""
    if old in new and new in text:
        return text
    if old in text:
        assert text.count(old) == 1, "ambiguous %r" % old
        return text.replace(old, new)
    assert new in text, "anchor not found %r" % old
    return text


import re

MACROS = """macro setResultFlags(result) {
	Z_flag = (result == 0);
	S_flag = (result s< 0);
	local p = result ^ (result >> 4);
	p = p ^ (p >> 2);
	p = p ^ (p >> 1);
	P_flag = ((p & 1) == 0);
}

# Subtraction adds the one's complement, so AC is the carry out of bit 3 of that addition.
macro addA(value, cin) {
	local sum:2 = zext(A) + zext(value) + zext(cin);
	AC_flag = (((A & 0xf) + (value & 0xf) + cin) & 0x10) != 0;
	CY_flag = sum > 0xff;
	A = sum:1;
	setResultFlags(A);
}

macro subA(value, cin, result) {
	local diff:2 = zext(A) - zext(value) - zext(cin);
	AC_flag = (((A & 0xf) + (~value & 0xf) + (cin ^ 1)) & 0x10) != 0;
	CY_flag = diff > 0xff;
	result = diff:1;
	setResultFlags(result);
}

macro addHL(value) {
	CY_flag = carry(HL, value);
}

macro packPSW() {
	F = (F & 0x2a) | (S_flag << 7) | (Z_flag << 6) | (AC_flag << 4) | (P_flag << 2) | CY_flag;
}

macro unpackPSW() {
	S_flag = (F >> 7) & 1;
	Z_flag = (F >> 6) & 1;
	AC_flag = (F >> 4) & 1;
	P_flag = (F >> 2) & 1;
	CY_flag = F & 1;
}
"""

OPERANDS = (("reg0_3", "reg0_3"), ("imm8", "n"), ("(HL)", "val"))


def block(text, header, body):
    """Make the block that starts at `header` read `body`."""
    start = text.index("\n" + header) + 1
    end = text.index("\n}", start) + 2
    head = text[start:text.index("\n", start) + 1]
    return text[:start] + head + body + "}" + text[end:]


def rewrite(text):
    first = text.index("macro setResultFlags(result) {")
    last = text.index("macro push16(val16) {")
    text = text[:first] + MACROS + "\n" + text[last:]

    load = {"(HL)": "	val:1 = *:1 HL;\n", "imm8": "	local n:1 = imm8;\n"}
    arithmetic = (
        (("ADD ", "ADI ", "ADD "), "	addA(%s, 0:1);\n"),
        (("ADC ", "ACI ", "ADC "), "	local c = CY_flag;\n	addA(%s, c);\n"),
        (("SUB ", "SUI ", "SUB "), "	local r:1 = 0;\n	subA(%s, 0:1, r);\n	A = r;\n"),
        (("SBB ", "SBI ", "SBB "), "	local c = CY_flag;\n	local r:1 = 0;\n	subA(%s, c, r);\n	A = r;\n"),
        (("CMP ", "CPI ", "CMP "), "	local r:1 = 0;\n	subA(%s, 0:1, r);\n"),
    )
    for names, body in arithmetic:
        for name, (operand, value) in zip(names, OPERANDS):
            text = block(text, ":%s%s " % (name, operand), load.get(operand, "") + body % value)

    # Logic: P comes from setResultFlags.
    text = text.replace("	P_flag = 0;\n", "")
    for reg in ("reg3_3", "(HL)"):
        for mnemonic, delta, half in (("INR", "+", "== 0"), ("DCR", "-", "!= 0xf")):
            if reg == "reg3_3":
                body = ("	reg3_3 = reg3_3 %s 1;\n	AC_flag = (reg3_3 & 0xf) %s;\n"
                        "	setResultFlags(reg3_3);\n" % (delta, half))
            else:
                body = ("	val:1 = *:1 HL;\n	val = val %s 1;\n	AC_flag = (val & 0xf) %s;\n"
                        "	*:1 HL = val;\n	setResultFlags(val);\n" % (delta, half))
            text = block(text, ":%s %s " % (mnemonic, reg), body)

    text = block(text, ":DAA ", """	local low:1 = A & 0xf;
	local lowadj:1 = AC_flag | (low > 9);
	local highadj:1 = CY_flag | (A > 0x99);
	local adj:1 = (lowadj * 0x06) | (highadj * 0x60);
	AC_flag = ((low + (adj & 0xf)) & 0x10) != 0;
	CY_flag = highadj;
	A = A + adj;
	setResultFlags(A);
""")
    for name in (":STC ", ":RLC ", ":RAL ", ":RRC ", ":RAR "):
        start = text.index("\n" + name) + 1
        end = text.index("\n}", start) + 2
        text = text[:start] + text[start:end].replace("	AC_flag = 0;\n", "") + text[end:]
    text = text.replace("	setAddFlags(HL,sRegPair4_2);\n", "	addHL(sRegPair4_2);\n")

    # PSW is the pair PUSH and POP name `AF`; its bits 1, 3 and 5 stay in F.
    psw = (":PUSH AF  is op0_8=0xf5 & AF {\n	packPSW();\n	push16(AF);\n}\n\n"
           ":POP AF  is op0_8=0xf1 & AF {\n	pop16(AF);\n	unpackPSW();\n}\n\n")
    text = line(text, ":XCHG ", psw + ":XCHG ")
    text = re.sub(r"\ndefine pcodeop (BCDadjust|hasEvenParity);", "", text)
    return text


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    text = rewrite(text)
    with open(path, "w", newline="") as f:
        f.write(text)
