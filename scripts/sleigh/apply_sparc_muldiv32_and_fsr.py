#!/usr/bin/env python3
"""SPARC 32-bit multiply condition codes, divide overflow, and FSR loads and stores.

The SPARC Architecture Manual, Version 9, appendix A:

- A.38 (UMULcc, SMULcc): xcc.N and xcc.Z come from the 64-bit product. The constructors took
  them from the low word.
- A.10 (UDIV, SDIV and their cc forms, table 23/24): a quotient that does not fit in 32 bits is
  replaced by 2^32-1, or by 2^31-1 or -2^31, and the cc forms set icc.V for it. The
  constructors truncated, and SDIVcc tested the negative bound wrongly.
- A.25 (LDFSR, LDXFSR) and A.54 (STFSR, STXFSR): LDFSR replaces FSR bits 31:0 and LDXFSR all 64,
  STFSR stores 4 bytes and STXFSR 8. The loads read 2 bytes and the stores wrote the register
  width, so FSR.RD, the rounding direction, was never set.

Usage: apply_sparc_muldiv32_and_fsr.py SparcV9.sinc   (in place; idempotent)
After it, recompile the SPARC slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import sys


def constructor(text, mnemonic):
    start = text.index("\n:%s " % mnemonic)
    brace = text.index("{", start)
    end = text.index("\n}", brace) + 2
    return brace, end


def set_body(text, mnemonic, lines):
    brace, end = constructor(text, mnemonic)
    newline = "\r\n" if "\r\n" in text else "\n"
    return text[:brace] + newline.join(["{"] + ["\t" + l if l[0] != "<" and l[0] != "@" else l for l in lines] + ["}"]) + text[end:]


UNSIGNED = [
    "numerator:8 = (zext(Y) << 32) + zext(RS1:4);",
    "denom:8 = zext(regorimm:4);",
    "local res:8 = numerator / denom;",
    "local over:1 = res > 0xffffffff;",
    "if (!over) goto <fits>;",
    "res = 0xffffffff;",
    "<fits>",
]
# -2^63 / -1 is the one quotient that does not fit in 64 bits either.
SIGNED = [
    "numerator:8 = (sext(Y) << 32) + zext(RS1:4);",
    "denom:8 = sext(regorimm:4);",
    "local most:1 = (numerator == 0x8000000000000000) && (denom == 0xffffffffffffffff);",
    "local res:8 = numerator s/ denom;",
    "local high:1 = most || (res s> 0x7fffffff);",
    "local low:1 = !most && (res s< 0xffffffff80000000);",
    "local over:1 = high || low;",
    "if (!high) goto <not_high>;",
    "res = 0x7fffffff;",
    "<not_high>",
    "if (!low) goto <fits>;",
    "res = 0xffffffff80000000;",
    "<fits>",
]
CC = ["zeroflags(res);", "RD = %s(res:4);", "i_vf = over;", "i_cf = 0;", "x_vf = 0;", "x_cf = 0;"]


def rewrite(text):
    for mnemonic in ("umulcc", "smulcc"):
        brace, end = constructor(text, mnemonic)
        body = text[brace:end].replace("zeroflags(res:4);", "zeroflags(res);")
        text = text[:brace] + body + text[end:]
    for mnemonic, head, extend in (("udiv", UNSIGNED, "zext"), ("sdiv", SIGNED, "sext")):
        text = set_body(text, mnemonic, head + ["RD = %s(res:4);" % extend])
        flags = [line % extend if "%s" in line else line for line in CC]
        text = set_body(text, mnemonic + "cc", head + flags)

    newline = "\r\n" if "\r\n" in text else "\n"
    loads = {
        'ld  ea,"%fsr"': ['@if SIZE=="4"', "\tfsr = *:4 ea;", "@else", "\tfsr[0,32] = *:4 ea;", "@endif"],
        'ldx ea,"%fsr"': ['@if SIZE=="4"', "\tfsr = *:4 ea;", "@else", "\tfsr = *:8 ea;", "@endif"],
        'st  "%fsr",ea': ["\t*:4 ea = fsr:4;"],
        'stx "%fsr",ea': ['@if SIZE=="4"', "\t*:4 ea = fsr;", "@else", "\t*:8 ea = fsr;", "@endif"],
    }
    for head, body in loads.items():
        start = text.index("\n:%s " % head) + 1
        stop = text.index("\n", start)
        line = text[start:stop].rstrip("\r")
        if "{" not in line:
            continue
        display = line[: line.index("{")].rstrip()
        text = text[:start] + newline.join([display, "{"] + body + ["}"]) + text[start + len(line):]
    return text


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    with open(path, "w", newline="") as f:
        f.write(rewrite(text))
