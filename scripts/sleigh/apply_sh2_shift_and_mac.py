#!/usr/bin/env python3
"""SH-2/SH-2A SHAD and SHLD by zero, and the MAC.W and MAC.L accumulators.

SH-2A software manual:
- SHAD/SHLD shift left when Rm >= 0. The constructors tested `Rm > 0`, so a count of 0 took the
  right shift by 32 and cleared (SHLD) or sign-filled (SHAD) Rn. SHLD also shifts by 32 when
  Rm < 0 and Rm[4:0] == 0, not when Rm <= -32 (Rm = -33 is a shift by 1).
- MAC.W with S=0 adds the sign-extended product to MACH:MACL; it added -1 to MACH when the
  product was not negative. With S=1 it saturates MACL at 32 bits (only the SH-1 path sets
  MACH's LSB on overflow, as before).
- MAC.L with S=0 adds the 64-bit product to MACH:MACL, and with S=1 saturates the 48-bit sum in
  MACH[15:0]:MACL. The word-by-word sequence lost a carry. The same p-code as SuperH4's.

Usage: apply_sh2_shift_and_mac.py superh.sinc   (in place; idempotent)
After it, recompile the SuperH slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import sys


def lines(*parts):
    return "".join(part + "\n" for part in parts)


def swap(text, old, new, count=1):
    assert text.count(old) == count, "unexpected spec text near: %r" % old[:80]
    return text.replace(old, new)


def block(text, mnemonic_line, body):
    """Replace the body of the one constructor that starts with `mnemonic_line`."""
    assert text.count(mnemonic_line) == 1, "constructor not unique: %r" % mnemonic_line
    start = text.index(mnemonic_line)
    end = text.index("\n}", start) + 3
    return text[:start] + mnemonic_line + "{\n" + body + "}\n" + text[end:]


MAC_L = lines(
    "\tlocal tmpN:8 = sext(*:4 rn_08_11);",
    "\trn_08_11 = rn_08_11 + 4;",
    "\tlocal tmpM:8 = sext(*:4 rm_04_07);",
    "\trm_04_07 = rm_04_07 + 4;",
    "\tlocal mac:8 = zext(macl) + (zext(mach) << 32);",
    "\tlocal product:8 = tmpM * tmpN;",
    "\tif ($(S_FLAG) == 0) goto <unsaturated>;",
    "\t# S=1: MACH[15:0]:MACL saturates at 48 bits; MACH[31:16] is kept.",
    "\tmac = ((mac << 16) s>> 16) + product;",
    "\tif (mac s>= 0xffff800000000000) goto <notBelow>;",
    "\tmac = 0xffff800000000000;",
    "\t<notBelow>",
    "\tif (mac s<= 0x00007fffffffffff) goto <notAbove>;",
    "\tmac = 0x00007fffffffffff;",
    "\t<notAbove>",
    "\tmacl = mac[0,32];",
    "\tmach = (mach & 0xffff0000) | (mac[32,32] & 0x0000ffff);",
    "\tgoto <end>;",
    "\t<unsaturated>",
    "\tmac = mac + product;",
    "\tmacl = mac[0,32];",
    "\tmach = mac[32,32];",
    "\t<end>",
)

MAC_W = lines(
    "\tlocal tmpN:4 = sext(*:2 rn_08_11);",
    "\trn_08_11 = rn_08_11 + 2;",
    "\tlocal tmpM:4 = sext(*:2 rm_04_07);",
    "\trm_04_07 = rm_04_07 + 2;",
    "\tlocal product:4 = tmpM * tmpN;",
    "\tif ($(S_FLAG) == 0) goto <unsaturated>;",
    "\t# S=1: MACL saturates at 32 bits.",
    "\tlocal sum:8 = sext(macl) + sext(product);",
    "\tmacl = sum:4;",
    "\tif (sum == sext(sum:4)) goto <end>;",
    '@if SH_VERSION == "1"',
    "\tmach = mach | 1;",
    "@endif",
    "\tmacl = 0x80000000;",
    "\tif (sum s< 0) goto <end>;",
    "\tmacl = 0x7fffffff;",
    "\tgoto <end>;",
    "\t<unsaturated>",
    "\tlocal mac:8 = zext(macl) + (zext(mach) << 32);",
    "\tmac = mac + sext(product);",
    "\tmacl = mac[0,32];",
    "\tmach = mac[32,32];",
    "\t<end>",
)


def rewrite(text):
    if "saturates at 48 bits" in text:
        return text
    text = block(
        text,
        ":mac.l  @rm_04_07+,@rn_08_11+  is opcode_12_15=0b0000 & rn_08_11 & rm_04_07 & "
        "opcode_00_03=0b1111 \n",
        MAC_L)
    text = block(
        text,
        ":mac.w  @rm_04_07+,@rn_08_11+  is opcode_12_15=0b0100 & rn_08_11 & rm_04_07 & "
        "opcode_00_03=0b1111 \n",
        MAC_W)
    text = swap(text, "if (rm_04_07 s> 0) goto <shift_left>;",
                "if (rm_04_07 s>= 0) goto <shift_left>;", 2)
    text = swap(text, "if (rm_04_07 s<= -32) goto <shift_right_32>;",
                "if ((rm_04_07 & 0x1f) == 0) goto <shift_right_32>;")
    return text


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    text = rewrite(text)
    with open(path, "w", newline="") as f:
        f.write(text)
