#!/usr/bin/env python3
"""Z80 flag and decode defects, against the Zilog Z80 CPU User Manual (UM0080).

ADC HL,ss added the carry it had just computed instead of the carry-in and left P/V alone;
ADC A,(IX+d) and ADC A,(IY+d) added the byte at (HL); INC r wrote C; CCF did not copy the old
C to H; DAA enumerated the documented input states only; CPIR and CPDR repeated while either
A != (HL) or BC != 0, where the instruction stops at the first of the two; RLC (IX+d) left P/V;
ADD IY,IY added IX.

Usage: apply_z80_carry_daa_cpir.py FILE   (in place; idempotent)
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


DAA = """	# The correction is defined for every state of N, C, H and A.
	local low:1 = a_temp & 0xF;
	local lowadj:1 = $(H_flag) | (low > 9);
	local highadj:1 = $(C_flag) | (a_temp > 0x99);
	local adj:1 = (lowadj * 0x06) | (highadj * 0x60);
	local sub:1 = $(N_flag);
	$(H_flag) = (sub & $(H_flag) & (low < 6)) | ((sub == 0) & (low > 9));
	$(C_flag) = highadj;
	a_temp = a_temp + adj - ((adj * sub) * 2);
"""


def daa(text):
    start = text.index("\n:DAA ") + 1
    end = text.index("\n}", start) + 2
    body = text[start:end]
    if DAA in body:
        return text
    first = body.index("\tHN:1 = a_temp >> 4;")
    last = body.index("   <exit>")
    # The label after the enumeration has no jump left.
    body = body[:first] + DAA + "\n" + body[body.index("\n", last) + 1:]
    return text[:start] + body + text[end:]


def rewrite(text):
    text = edit(text, ":ADC HL,sRegPair4_2",
                "	additionFlagsNoPV(HL_temp, Reg_temp);\n	HL_temp = HL_temp + Reg_temp + zext($(C_flag));\n",
                "	additionWithCarry(HL_temp, Reg_temp, HL_temp);\n")
    for reg in ("ix", "iy"):
        text = edit(text, ":ADC A, %sMem8" % reg,
                    "	val:1 = %sMem8;\n	MemRead(val,HL);\n" % reg,
                    "	val:1 = %sMem8;\n" % reg)
    text = edit(text, ":INC reg3_3", "additionFlags(r_temp, 1);", "additionFlagsNoC(r_temp, 1);")
    text = edit(text, ":CCF ", "	$(C_flag) = !$(C_flag);\n",
                "	$(H_flag) = $(C_flag);\n	$(C_flag) = !$(C_flag);\n")
    for name in (":CPIR", ":CPDR"):
        text = edit(text, name, "if (cmp != 0 || test != 0) goto inst_start;",
                    "if (cmp != 0 && test != 0) goto inst_start;")
    text = edit(text, ":RLC ixMem8", "	$(H_flag) = 0;\n", "	$(H_flag) = 0;\n	setParity(val);\n")
    # FD 09..39 is ADD IY,rr: rr names IY, not IX, in the third place.
    start = text.find("\n:ADD IY,pRegPair4_2")
    if start >= 0:
        end = text.index("\n}", start) + 2
        text = text[:start] + text[start:end].replace("pRegPair4_2", "rRegPair4_2") + text[end:]
    assert "\n:ADD IY,rRegPair4_2" in text
    return daa(text)


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    text = rewrite(text)
    with open(path, "w", newline="") as f:
        f.write(text)
