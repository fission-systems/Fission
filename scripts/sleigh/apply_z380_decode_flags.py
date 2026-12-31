#!/usr/bin/env python3
"""Z380 decode and flag defects, against the Zilog Z380 User's Manual (DC-8297) and UM0080.

JR cc took every opcode from 20 to 3F, so DD-prefixed index instructions became branches; many
base Z80 IX/IY instructions were missing; ADC and SBC folded the carry into the operand, losing
C, H and P/V when that wrapped; ADC/SBC HL left H; RLC left H; POP AF/PUSH AF cleared F's bits
3 and 5; DAA was a user operation that nothing answers.

Usage: apply_z380_decode_flags.py z380.slaspec   (in place; idempotent)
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


MACROS = """# ADC and SBC take the carry-in separately: `operand + C` in the operand width wraps to zero.
macro adc8(v) {
  local c = C_flag; local o = A; local t = o + v;
  H_flag = (((o & 0xf) + (v & 0xf) + c) & 0x10) != 0;
  C_flag = carry(o, v) || carry(t, c);
  PV_flag = scarry(o, v) ^^ scarry(t, c);
  A = t + c; N_flag = 0; setResultFlags(A);
}
macro sbc8(v) {
  local c = C_flag; local o = A; local t = o - v;
  H_flag = (((o & 0xf) - (v & 0xf) - c) & 0x10) != 0;
  C_flag = (o < v) || (t < c);
  PV_flag = sborrow(o, v) ^^ sborrow(t, c);
  A = t - c; N_flag = 1; setResultFlags(A);
}
macro adcHL(v) {
  local c = zext(C_flag); local o = HL; local t = o + v;
  H_flag = (((o & 0xfff) + (v & 0xfff) + c) & 0x1000) != 0;
  C_flag = carry(o, v) || carry(t, c);
  PV_flag = scarry(o, v) ^^ scarry(t, c);
  HL = t + c; N_flag = 0; setResultFlags(HL);
}
macro sbcHL(v) {
  local c = zext(C_flag); local o = HL; local t = o - v;
  H_flag = (((o & 0xfff) - (v & 0xfff) - c) & 0x1000) != 0;
  C_flag = (o < v) || (t < c);
  PV_flag = sborrow(o, v) ^^ sborrow(t, c);
  HL = t - c; N_flag = 1; setResultFlags(HL);
}
macro addXY(x, v) {
  H_flag = (((x & 0xfff) + (v & 0xfff)) & 0x1000) != 0;
  C_flag = carry(x, v); x = x + v; N_flag = 0;
}
"""

INDEX = """# Base Z80 IX/IY instructions. ADD IX/IY is 16-bit here, so it does not decode in Extended mode.
:ADD XY,dd4 is XY; op6_2=0 & dd4 & op0_4=9 & (dd4=0 | dd4=1 | dd4=3) & xm=0 { local v = dd4; addXY(XY, v); }
:ADD "IX","IX" is op0_8=0xDD; op0_8=0x29 & xm=0 { local v = IX; addXY(IX, v); }
:ADD "IY","IY" is op0_8=0xFD; op0_8=0x29 & xm=0 { local v = IY; addXY(IY, v); }
:LD mem16,XY is XY; op0_8=0x22 & ((ddw=0 & lw=0) | ddw=1); mem16 { mem16 = XY; }
:LD mem32,XYX is XYX; op0_8=0x22 & ((ddw=0 & lw=1) | ddw=2); mem32 { mem32 = XYX; }
:LD XY,mem16 is XY; op0_8=0x2A & ((ddw=0 & lw=0) | ddw=1); mem16 { XY = mem16; }
:LD XYX,mem32 is XYX; op0_8=0x2A & ((ddw=0 & lw=1) | ddw=2); mem32 { XYX = mem32; }
:LD "SP",XY is XY; op0_8=0xF9 & ((ddw=0 & lw=0) | ddw=1) { SP = XY; }
:EX "(SP)",XY is XY; op0_8=0xE3 & ((ddw=0 & lw=0) | ddw=1) { local t = *:2 SPX; *:2 SPX = XY; XY = t; }
:INC "("^XYX^simm8^")" is XYX; op0_8=0x34; simm8 { local a = XYX + simm8; local v = *:1 a; H_flag = (v & 0xf) == 0xf; PV_flag = v == 0x7f; v = v + 1; *:1 a = v; setResultFlags(v); N_flag = 0; }
:DEC "("^XYX^simm8^")" is XYX; op0_8=0x35; simm8 { local a = XYX + simm8; local v = *:1 a; H_flag = (v & 0xf) == 0; PV_flag = v == 0x80; v = v - 1; *:1 a = v; setResultFlags(v); N_flag = 1; }
:ADC "A","("^XYX^simm8^")" is XYX; op0_8=0x8E; simm8 { local v = *:1 (XYX + simm8); adc8(v); }
:SBC "A","("^XYX^simm8^")" is XYX; op0_8=0x9E; simm8 { local v = *:1 (XYX + simm8); sbc8(v); }
:AND "("^XYX^simm8^")" is XYX; op0_8=0xA6; simm8 { A = A & *:1 (XYX + simm8); logicFlags(A); H_flag = 1; }
:XOR "("^XYX^simm8^")" is XYX; op0_8=0xAE; simm8 { A = A ^ *:1 (XYX + simm8); logicFlags(A); H_flag = 0; }
:OR "("^XYX^simm8^")" is XYX; op0_8=0xB6; simm8 { A = A | *:1 (XYX + simm8); logicFlags(A); H_flag = 0; }

"""

DAA = """:DAA is op0_8=0x27 {
  local low:1 = A & 0xf;
  local lowadj:1 = H_flag | (low > 9);
  local highadj:1 = C_flag | (A > 0x99);
  local adj:1 = (lowadj * 0x06) | (highadj * 0x60);
  local sub:1 = N_flag;
  H_flag = (sub & H_flag & (low < 6)) | ((sub == 0) & (low > 9));
  C_flag = highadj;
  A = A + adj - ((adj * sub) * 2);
  setResultFlags(A); setParity(A);
}
"""


def rewrite(text):
    text = line(text, "macro packF() {\n", MACROS + "macro packF() {\n")
    text = line(text, "  F = (S_flag << 7) | (Z_flag << 6) | (H_flag << 4)",
                "  F = (F & 0x28) | (S_flag << 7) | (Z_flag << 6) | (H_flag << 4)")
    # JR cc is 20/28/30/38 only; without op0_3=0 it took every opcode from 20 to 3F.
    for tail in ("rel {", "rel16 {", "rel24 {"):
        width = tail[:-2]
        prefix = {"rel": "", "rel16": "op0_8=0xDD; ", "rel24": "op0_8=0xFD; "}[width]
        text = line(text, ":JR jcc,%s is %sop5_3=1 & jcc; %s" % (width, prefix, width),
                    ":JR jcc,%s is %sop5_3=1 & op0_3=0 & jcc; %s" % (width, prefix, width))
    for mnemonic, macro in (("ADC", "adc8"), ("SBC", "sbc8")):
        op = 1 if mnemonic == "ADC" else 3
        sign = "+" if mnemonic == "ADC" else "-"
        flags = "addFlags" if mnemonic == "ADC" else "subFlags"
        text = line(text, ':%s "A",src8 is op6_2=2 & op3_3=%d & src8 { local v = src8 + C_flag; %s(A, v); A = A %s v; setResultFlags(A); }' % (mnemonic, op, flags, sign),
                    ':%s "A",src8 is op6_2=2 & op3_3=%d & src8 { local v = src8; %s(v); }' % (mnemonic, op, macro))
        byte = 0xCE if mnemonic == "ADC" else 0xDE
        text = line(text, ':%s "A",imm8 is op0_8=0x%X; imm8 { local v:1 = imm8 + C_flag; %s(A, v); A = A %s v; setResultFlags(A); }' % (mnemonic, byte, flags, sign),
                    ':%s "A",imm8 is op0_8=0x%X; imm8 { %s(imm8:1); }' % (mnemonic, byte, macro))
    start = text.index('\n:SBC "HL",dd4 ') + 1
    end = text.index("\n:LDIR ", start) + 1
    text = (text[:start]
            + ':SBC "HL",dd4 is op0_8=0xED; op6_2=1 & dd4 & op0_4=2 { local v = dd4; sbcHL(v); }\n'
            + ':ADC "HL",dd4 is op0_8=0xED; op6_2=1 & dd4 & op0_4=10 { local v = dd4; adcHL(v); }\n'
            + text[end:])
    text = line(text, "src8 = v; logicFlags(v); C_flag = (v & 1) != 0; }",
                "src8 = v; logicFlags(v); C_flag = (v & 1) != 0; H_flag = 0; }")
    text = line(text, ":DAA is op0_8=0x27 { A = decimalAdjust(A, C_flag, H_flag, N_flag); setResultFlags(A); setParity(A); }\n", DAA)
    text = text.replace("define pcodeop decimalAdjust;\n", "")
    return line(text, "# Z380 mode control.\n", INDEX + "# Z380 mode control.\n")


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    text = rewrite(text)
    with open(path, "w", newline="") as f:
        f.write(text)
