#!/usr/bin/env python3
"""SPARC VIS: the graphics status register, the pdist accumulator and the EDGE condition codes.

UltraSPARC VIS Instruction Set User's Manual (UltraSPARC Architecture, GSR, ALIGNADDRESS,
FALIGNDATA, FPACK, PDIST, EDGE): these instructions use state that was not in their p-code.

- ALIGNADDRESS[_LITTLE] writes GSR.align (bits 2:0), from the sum or its negation; only the
  general register was written. Both are now p-code.
- FALIGNDATA reads GSR.align. It is now the p-code of the byte extraction it performs.
- FPACK16, FPACK32 and FPACKFIX read GSR.scale: GSR is now an operand of their user ops.
- PDIST adds to rd: rd is now an operand of its user op.
- EDGE8/16/32[L] set icc and xcc as SUBcc rs1, rs2 does. The flags are now written; the edge
  mask stays a user op.
- ALIGNADDRESS[_LITTLE] and EDGE* wrote the raw `rd` field, so a destination of %g0 was stored
  into it (`alignaddr %o1,%g0,%g0` sets GSR.align alone and left the sum in %g0). They write
  through the RD subtable, which discards a write to %g0.

Usage: apply_sparc_vis_state.py SparcVIS.sinc   (edited in place; idempotent)
After it, recompile the SPARC V9 slaspecs and refresh compiled.sha256 and
MANIFEST.sha256.json (specs/README.md, "Changing a spec").
"""
import sys

MARKER = "# Fission: VIS implicit state (apply_sparc_vis_state.py)\n"

EDGES = ("edge8cc", "edge8lcc", "edge16cc", "edge16lcc", "edge32cc", "edge32lcc")


def replace(text, old, new):
    found = text.count(old)
    assert found == 1, "%r: %d matches" % (old, found)
    return text.replace(old, new)


def through_rd(text, mnemonic):
    """The destination of `mnemonic` becomes the RD subtable, which discards a write to %g0."""
    head = ":%s RS1,RS2,rd is " % mnemonic
    start = text.index(head)
    end = text.index("\n", start)
    line = text[start:end]
    assert line.endswith(" & rd"), line
    new = line.replace("RS1,RS2,rd is ", "RS1,RS2,RD is ")[: -len("rd")] + "RD"
    return replace(text, line + "\n", new + "\n")


def body(mnemonic, old, new):
    """The statement of the constructor `mnemonic` and what replaces it."""
    return "{\n\t%s\n}\n" % old, "{\n%s}\n" % "".join("\t%s\n" % line for line in new)


def rewrite(text):
    if MARKER in text:
        return text
    bodies = [
        body(
            "alignaddr",
            "rd = alignaddr(RS1,RS2);",
            [
                "# Fission: GSR.align takes the low three bits of the sum (VIS, ALIGNADDRESS)",
                "local sum:$(SIZE) = RS1 + RS2;",
                "RD = sum & ~7;",
                "GSR = (GSR & ~7) | (sum & 7);",
            ],
        ),
        body(
            "alignaddrl",
            "rd = alignaddrl(RS1,RS2);",
            [
                "# Fission: the little-endian form records the negated offset (VIS,",
                "# ALIGNADDRESS_LITTLE)",
                "local sum:$(SIZE) = RS1 + RS2;",
                "RD = sum & ~7;",
                "GSR = (GSR & ~7) | ((-sum) & 7);",
            ],
        ),
        body(
            "faligndata",
            "fdrd = faligndata(fdrs1,fdrs2);",
            [
                "# Fission: the eight bytes of rs1:rs2 from byte GSR.align on (VIS, FALIGNDATA).",
                "# A p-code shift by 64 is zero, so offset zero is rs1.",
                "local shift:$(SIZE) = (GSR & 7) * 8;",
                "fdrd = (fdrs1 << shift) | (fdrs2 >> (64 - shift));",
            ],
        ),
        ("fsrd = fpack16(fdrs2);", "fsrd = fpack16(fdrs2, GSR);"),
        ("fdrd = fpack32(fdrs1,fdrs2);", "fdrd = fpack32(fdrs1, fdrs2, GSR);"),
        ("fsrd = fpackfix(fdrs2);", "fsrd = fpackfix(fdrs2, GSR);"),
        ("fdrd = pdist(fdrs1,fdrs2);", "fdrd = pdist(fdrs1, fdrs2, fdrd);"),
    ]
    for edge in EDGES:
        bodies.append(
            body(
                edge,
                "rd = %s(RS1,RS2);" % edge,
                [
                    "# Fission: icc and xcc as SUBcc rs1,rs2 sets them (VIS, EDGE)",
                    "subflags(RS1,RS2);",
                    "local diff:$(SIZE) = RS1 - RS2;",
                    "zeroflags(diff);",
                    "RD = %s(RS1,RS2);" % edge,
                ],
            )
        )
    for old, new in bodies:
        text = replace(text, old, new)
    for mnemonic in ("alignaddr", "alignaddrl") + EDGES:
        text = through_rd(text, mnemonic)
    # p-code now; the declarations stay so the other user ops keep their numbers.
    for name in ("alignaddr", "alignaddrl", "faligndata"):
        line = "define pcodeop %s;\n" % name
        text = replace(text, line, "# Fission: unused, kept for user op numbering\n" + line)
    first = "define pcodeop array16;\n"
    return replace(text, first, MARKER + first)


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    with open(path, "w", newline="") as f:
        f.write(rewrite(text))
