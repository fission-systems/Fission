#!/usr/bin/env python3
"""FR-V `movgs` and `movsg` of CCR and CCCR reach the condition-code registers.

CCR is the eight four-bit fields ICC3..ICC0, FCC3..FCC0 (ICC3 in bits 31..28) and CCCR the
eight two-bit fields CC7..CC0 (CC7 in bits 15..14): FR-V Instruction Set Manual, and the GNU
sim's spr_ccr and spr_cccr handlers. The specification gave the two registers storage of their
own, so a branch or a CR logic operation after `movgs gr,ccr` read the old conditions.

Usage: apply_frv_ccr_moves.py frv.slaspec   (in place; idempotent)
After it, recompile frv.slaspec and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import sys

ANCHOR = (
    ":movsg^o_pack o_spr,o_GRj is m_6_11=0x7 & m_18_24=0x3 & o_pack & o_spr & o_GRj"
    " { o_GRj = o_spr; }\n"
)
CCR = ("icc3", "icc2", "icc1", "icc0", "fcc3", "fcc2", "fcc1", "fcc0")
CCCR = ("cc7", "cc6", "cc5", "cc4", "cc3", "cc2", "cc1", "cc0")


def moves(name, low, fields, width):
    """The two constructors of the packed register `name`, whose first field is the highest."""
    per_byte = 8 // width
    count = len(fields) // per_byte
    unpack = ["local v:4 = o_GRj;"]
    for byte in reversed(range(count)):
        unpack.append("local b%d:1 = v(%d);" % (byte, byte) if byte else "local b0:1 = v:1;")
    pack = []
    for index, field in enumerate(fields):
        shift = width * (len(fields) - 1 - index)
        byte, within = divmod(shift, 8)
        value = "(b%d >> %d)" % (byte, within) if within else "b%d" % byte
        top = within + width == 8
        unpack.append("%s = %s;" % (field, value if top else "%s & %#x" % (value, (1 << width) - 1)))
        pack.append("(zext(%s) << %d)" % (field, shift) if shift else "zext(%s)" % field)
    where = "& m_18_24=0x3 & o_pack & o_GRj & f_sprh=4 & f_sprl=%d" % low
    return ':movgs^o_pack o_GRj,"%s" is m_6_11=0x6 %s { %s }\n' % (
        name, where, " ".join(unpack)
    ) + ':movsg^o_pack "%s",o_GRj is m_6_11=0x7 %s { o_GRj = %s; }\n' % (
        name, where, " | ".join(pack)
    )


NEW = moves("ccr", 0, CCR, 4) + moves("cccr", 7, CCCR, 2)


def rewrite(text):
    if NEW not in text:
        assert text.count(ANCHOR) == 1, "unexpected source near %r" % ANCHOR
        text = text.replace(ANCHOR, ANCHOR + NEW)
    return text


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    with open(path, "w", newline="") as f:
        f.write(rewrite(text))
