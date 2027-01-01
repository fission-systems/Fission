#!/usr/bin/env python3
"""eZ80: ADC HL and SBC HL take H from bit 11, and DAA is p-code (Zilog UM0077).

The 8-bit carry macros masked 0xf whatever the operand width; DAA was two user operations that
nothing answers.

Usage: apply_ez80_hl_half_carry_daa.py eZ80   (the directory, in place; idempotent)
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


from pathlib import Path

WIDE = """macro additionWithCarryW(operand1, operand2, result) {
  local Ccopy = zext($(C_flag));
  $(H_flag) = (((operand1 & 0xfff) + (operand2 & 0xfff) + Ccopy) & 0x1000) != 0;
  $(PV_flag) = scarry(operand1, operand2);
  $(C_flag) = carry(operand1, operand2);
  local tempResult = operand1 + operand2;
  $(C_flag) = $(C_flag) || carry(tempResult, Ccopy);
  $(PV_flag) = $(PV_flag) ^^ scarry(tempResult, Ccopy);
  $(N_flag) = 0;
  result = tempResult + Ccopy;
}

macro subtractionWithCarryW(operand1, operand2, result) {
  local Ccopy = zext($(C_flag));
  $(H_flag) = (((operand1 & 0xfff) - (operand2 & 0xfff) - Ccopy) & 0x1000) != 0;
  $(PV_flag) = sborrow(operand1, operand2);
  $(C_flag) = operand1 < operand2;
  local tempResult = operand1 - operand2;
  $(C_flag) = $(C_flag) || (tempResult < Ccopy);
  $(PV_flag) = $(PV_flag) ^^ sborrow(tempResult, Ccopy);
  $(N_flag) = 1;
  result = tempResult - Ccopy;
}

"""

DAA = """:DAA  is op0_8=0x27 {
  local low:1 = A & 0xf;
  local lowadj:1 = $(H_flag) | (low > 9);
  local highadj:1 = $(C_flag) | (A > 0x99);
  local adj:1 = (lowadj * 0x06) | (highadj * 0x60);
  local sub:1 = $(N_flag);
  $(H_flag) = (sub & $(H_flag) & (low < 6)) | ((sub == 0) & (low > 9));
  $(C_flag) = highadj;
  A = A + adj - ((adj * sub) * 2);
  setResultFlags(A);
  setParity(A);
}
"""

OLD_DAA = ":DAA  is op0_8=0x27 { A = BCDadjust(A, F); $(C_flag) = BCDadjustCarry(A, F); setResultFlags(A); setParity(A); }\n"


def spec(text):
    """ez80.slaspec: the macros, and the two user operations DAA no longer needs."""
    text = line(text, "macro logicFlags(res, hval) {", WIDE + "macro logicFlags(res, hval) {")
    return text.replace("define pcodeop BCDadjust;\ndefine pcodeop BCDadjustCarry;\n", "")


def common(text):
    return line(text, OLD_DAA, DAA)


def pair(text):
    for name in ("additionWithCarry", "subtractionWithCarry"):
        if name + "W(HL" not in text:
            assert text.count(name + "(HL") == 1
            text = text.replace(name + "(HL", name + "W(HL")
    return text


if __name__ == "__main__":
    root = Path(sys.argv[1])
    for name, rewrite in (("ez80.slaspec", spec), ("ez80_common.sinc", common),
                          ("ez80_adl.sinc", pair), ("ez80_z80.sinc", pair)):
        path = root / name
        with open(path, newline="") as f:
            text = f.read()
        text = rewrite(text)
        with open(path, "w", newline="") as f:
            f.write(text)
