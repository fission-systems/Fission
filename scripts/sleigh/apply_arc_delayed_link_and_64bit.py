#!/usr/bin/env python3
"""ARC: fix the link register of delayed calls and add the 64-bit forms GCC emits.

Synopsys ARCv2 Programmer's Reference Manual:

- BLcc.D / JLcc.D: BLINK receives the address after the delay slot instruction. In a
  SLEIGH constructor with `delayslot`, that address is `inst_next`; `inst_next2` is one
  instruction further.
- MPYD / MPYDU (major 0x05, minor 0x18 / 0x19): the 64-bit product goes to a register
  pair and to the accumulator (ACCL = r58, ACCH = r59).
- LDD / STD (size field ZZ = 3): two 32-bit words, the lower address in the
  even-numbered register.

Not added: the `.f` forms, the `.as` scaled forms of LDD / STD, and STD of an immediate,
neither the w6 form nor a long immediate (C = 62, which names no register pair).

Usage: apply_arc_delayed_link_and_64bit.py ARC_LANG_DIR   (in place; idempotent)
"""
import sys
from pathlib import Path

MARK = "# Fission: 64-bit register pairs"

REGS = (
    "r0 r1 r2 r3 r4 r5 r6 r7 r8 r9 r10 r11 r12 r13 r14 r15 r16 r17 r18 r19 r20 r21 r22 r23 "
    "r24 r25 gp fp sp ilink r30 blink r32 r33 r34 r35 r36 r37 r38 r39 r40 r41 r42 r43 r44 r45 "
    "r46 r47 r48 r49 r50 r51 r52 r53 r54 r55 r56 r57 r58 r59 lp_count r61 r62 pcl"
).split()


def replace(text, old, new, count=1):
    assert text.count(old) == count, (text.count(old), old)
    return text.replace(old, new)


def fields():
    upper = REGS[1:] + ["_"]
    h1 = [f"  bpair{n} = (8,10)" for n in range(8)] + ["  blo0    = (8,8)"]
    h2 = ["  areg0   = (0,0)", "  apair   = (0,5)", "  creg0   = (6,6)", "  cpair   = (6,11)"]
    attach = [MARK, f"attach variables [ apair cpair ] [ {' '.join(upper)} ];"]
    attach += [f"attach variables [ bpair{n} ] [ {' '.join(upper[8 * n:8 * n + 8])} ];"
               for n in range(8)]
    return h1, h2, "\n".join(attach) + "\n\n"


def operands():
    out = [MARK + ": the odd register of the pair named by A, B or C"]
    out.append("dstAhi: apair is maj ; areg0=0 & apair { export apair; }")
    out.append('dstAhi: "0" is maj ; areg=62 { local t:4 = 0; export t; }')
    for n in range(8):
        out.append(f"dstBhi: bpair{n} is blo0=0 & bpair{n} ; bhi={n} {{ export bpair{n}; }}")
    return "\n".join(out) + "\n\n"


MULTIPLIES = []
for name, sub, ext in (("mpyd", "0x18", "sext"), ("mpydu", "0x19", "zext")):
    body = (f"local p:8 = {ext}(srcB) * {ext}(src2); local lo:4 = p:4; local hi:4 = p(4); "
            "r58 = lo; r59 = hi;")
    MULTIPLIES.append((name, sub, body))


def multiplies():
    out = [MARK + ": MPYD / MPYDU"]
    for name, sub, body in MULTIPLIES:
        for pp in (0, 1):
            out.append(
                f":{name} dstA, srcB, src2 is (maj=5 & sub={sub} & pp={pp} ; F=0) ... & dstA ... "
                f"& dstAhi ... & srcB ... & src2 ... {{ {body} dstA = lo; dstAhi = hi; }}")
        for pp in (2, 3):
            out.append(
                f":{name}^docc dstB, srcB, src2 is (maj=5 & sub={sub} & pp={pp} ; F=0) ... "
                f"& docc ... & dstB ... & dstBhi ... & srcB ... & src2 ... "
                f"{{ {body} dstB = lo; dstBhi = hi; }}")
    return "@ifndef ARCOMPACT\n" + "\n".join(out) + "\n@endif\n\n"


LOADS = f"""@ifndef ARCOMPACT
{MARK}: LDD / STD
:ldd^ldsfx dstA, ldEA is (maj=2 ; ldzz=3 & ldx=0 & areg0=0) ... & ldsfx ... & dstA ... & dstAhi ... & ldEA ... {{ local ea:4 = ldEA; local lo:4 = *:4 ea; local hi:4 = *:4 (ea + 4); dstA = lo; dstAhi = hi; }}
:ldd^rrsfx dstA, rrEA is maj=4 ... & rrsub=6 ... & rrzz=3 ... & rrx=0 ... & rrsfx ... & dstA ... & dstAhi ... & rrEA ... {{ local ea:4 = rrEA; local lo:4 = *:4 ea; local hi:4 = *:4 (ea + 4); dstA = lo; dstAhi = hi; }}
stValHi: cpair is maj ; creg0=0 & cpair {{ export cpair; }}
:std^stsfx srcC, stEA is (maj=3 ; stzz=3 & stw=0 & creg0=0 & cpair!=62) ... & stsfx ... & srcC ... & stValHi ... & stEA ... & stWB ... {{ local lo:4 = srcC; local hi:4 = stValHi; local ea:4 = stEA; build stWB; *:4 ea = lo; *:4 (ea + 4) = hi; }}
@endif

"""


def main(lang_dir):
    path = Path(lang_dir) / "arcv2.sinc"
    text = path.read_text()
    if MARK in text:
        return
    assert text.count("inst_next2") == 5
    text = text.replace("inst_next2", "inst_next")
    h1, h2, attach = fields()
    text = replace(text, "  maj     = (11,15)\n", "  maj     = (11,15)\n" + "\n".join(h1) + "\n")
    text = replace(text, "  F       = (15,15)\n", "  F       = (15,15)\n" + "\n".join(h2) + "\n")
    text = replace(text, "macro flagsZN(r)", attach + "macro flagsZN(r)")
    text = replace(text, "immU6: u6 is maj ; u6", operands() + "immU6: u6 is maj ; u6")
    text = replace(text, "\n# ---- jumps ----\n", "\n" + multiplies() + "# ---- jumps ----\n")
    text = replace(text, "@ifdef ARCOMPACT\nstVal:", LOADS + "@ifdef ARCOMPACT\nstVal:")
    path.write_text(text)


if __name__ == "__main__":
    main(sys.argv[1])
