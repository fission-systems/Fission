#!/usr/bin/env python3
"""TriCore 64-bit products, the or.<cond> register forms and SHUFFLE.

TriCore V1.6.2 instruction set manual:
- MUL, MUL.U, MADD(.U), MSUB(.U), MUL.Q, MADD.Q, MSUB.Q with an E[c] result, the D[c] forms of
  the .Q instructions and MULM/MADDM/MSUBM.H all form the product in the width of the result. The
  constructors multiplied (or shifted, or added) in 32 bits and then extended, so the high word of
  an unsigned divide by a constant (`mul.u`) was always 0.
- A halfword product (16 * 16, the .H forms and the UU and LL forms of .Q) is 32 bits. It was
  formed in 16 bits and then extended.
- The rounding forms add D[d]'s halfwords as the upper halves of 32-bit terms, and MULR.Q
  returns its result in D[c][31:16]. Both shifted 16-bit values left by 16, which left 0.
- MUL.Q, MSUB.Q and MSUBS.Q with a D[c] result take bits 47..16 or 63..32 of the 64-bit product.
  They shifted a 32-bit product right by 16 or by 32.
- MSUBMS.H writes E[c]. It wrote its accumulator E[d].
- OR.GE, OR.LT, OR.LT.U and OR.NE (RR) compare D[a] with D[b]; they compared D[a] with itself.
- SHUFFLE D[c], D[a], const9 (RC) had no constructor. const9[2i+1:2i] selects the source byte of
  result byte i, and const9[8] reverses the bits inside each byte.

Usage: apply_tricore_wide_products_and_or_compare.py tricore.sinc   (in place; idempotent)
After it, recompile the tricore slaspec and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import re
import sys

PRODUCTS = (
    # E[c] = D[a] * D[b] / const9, and the accumulating forms.
    (r"sext\(Rd0811 \* (const1220S|Rd1215)\)", r"(sext(Rd0811) * sext(\1))", None),
    (r"zext\(Rd0811 \* (const1220Z|Rd1215)\)", r"(zext(Rd0811) * zext(\1))", None),
    # .Q: D[a] times a half or a whole of D[b].
    (r"sext\(Rd0811 \* sext\(Rd1215\[(16|0),16\]\)\)",
     r"(sext(Rd0811) * sext(Rd1215[\1,16]))", None),
    (r"sext\(\(Rd0811 \* sext\(Rd1215\[(16|0),16\]\)\) << const1617Z\)",
     r"((sext(Rd0811) * sext(Rd1215[\1,16])) << const1617Z)", None),
    (r"sext\(\(Rd0811 \* Rd1215\) << const1617Z\)",
     r"((sext(Rd0811) * sext(Rd1215)) << const1617Z)", None),
    # .Q with a D[c] result: the upper part of the 64-bit product.
    (r"(\n\t)([^\n]*)\(\(\(Rd0811 \* sext\(Rd1215\[(16|0),16\]\)\) << const1617Z\) s>> 16\);",
     r"\1local wide:8 = (sext(Rd0811) * sext(Rd1215[\3,16])) << const1617Z;\1\2wide[16,32];", 4),
    (r"(\n\t)([^\n]*)\(\(\(Rd0811 \* Rd1215\) << const1617Z\) s>> 32\);",
     r"\1local wide:8 = (sext(Rd0811) * sext(Rd1215)) << const1617Z;\1\2wide[32,32];", 2),
    (r"\n\tRd2831 = \(\(Rd0811 \* sext\(Rd1215\[(16|0),16\]\)\) << const1617Z\) s>> 16;",
     r"\n\tlocal wide:8 = (sext(Rd0811) * sext(Rd1215[\1,16])) << const1617Z;"
     r"\n\tRd2831 = wide[16,32];", 2),
    (r"\n\tRd2831 = \(\(Rd0811 \* Rd1215\) << const1617Z\) s>> 32;",
     r"\n\tlocal wide:8 = (sext(Rd0811) * sext(Rd1215)) << const1617Z;"
     r"\n\tRd2831 = wide[32,32];", 1),
    # A halfword product, in the shared macros and in MULR.H and MULR.Q.
    (r"sext\(\((rega|regb)\[(16|0),16\] \* (rega|regb)\[(16|0),16\]\) << n\)",
     r"((sext(\1[\2,16]) * sext(\3[\4,16])) << n)", 10),
    (r"sext\(\(\(Rd0811\[(16|0),16\] \* Rd1215\[(16|0),16\]\) << const1617Z\) \+ 0x8000\)",
     r"(((sext(Rd0811[\1,16]) * sext(Rd1215[\2,16])) << const1617Z) + 0x8000)", 8),
    (r"\(sext\(Rd0811\[(16|0),16\] \* Rd1215\[(16|0),16\]\) << const1617Z\)",
     r"((sext(Rd0811[\1,16]) * sext(Rd1215[\2,16])) << const1617Z)", 2),
    (r"sext\(Rd2427\[(16|0),16\] << 16\)", r"(sext(Rd2427[\1,16]) << 16)", 56),
    (r"Rd2831 = zext\(res\[16,16\] << 16\);", r"Rd2831 = zext(res[16,16]) << 16;", 2),
    # .H: the halfword products are widened before they are shifted or summed.
    (r"sext\(mres << 16\)", r"(sext(mres) << 16)", None),
    (r"sext\(\(mres1 ([+-]) mres0\) << 16\)", r"((sext(mres1) \1 sext(mres0)) << 16)", None),
    (r"sext\(mres1 ([+-]) mres0\) << 16", r"(sext(mres1) \1 sext(mres0)) << 16", None),
    (r"ssov\(Re2427, res, 64\)", r"ssov(Re2831, res, 64)", 4),
)

OR_COMPARE = ("s>=", "s<", "<", "!=")

SHUFFLE = """@if defined(TRICORE_RIDER_B) || defined(TRICORE_RIDER_D) || defined(TRICORE_V2)
# SHUFFLE D[c], D[a], const9 (RC)
macro shuffle_byte(res, src, ctl, at) {
	local from:4 = ((ctl >> at) & 3) * 8;
	res = res | (((src >> from) & 0xff) << (at * 4));
}

:shuffle Rd2831,Rd0811,const1220Z is PCPMode=0 & ( Rd0811 & op0007=0x8f ; Rd2831 & op2127=0x7 ) & const1220Z
{
	local ctl:4 = const1220Z;
	local src:4 = Rd0811;
	local res:4 = 0;
	shuffle_byte(res, src, ctl, 0);
	shuffle_byte(res, src, ctl, 2);
	shuffle_byte(res, src, ctl, 4);
	shuffle_byte(res, src, ctl, 6);
	if ((ctl & 0x100) == 0) goto <done>;
	res = ((res & 0xf0f0f0f0) >> 4) | ((res & 0x0f0f0f0f) << 4);
	res = ((res & 0xcccccccc) >> 2) | ((res & 0x33333333) << 2);
	res = ((res & 0xaaaaaaaa) >> 1) | ((res & 0x55555555) << 1);
	<done>
	Rd2831 = res;
}
@endif

"""


def rewrite(text):
    if "macro shuffle_byte" in text:
        return text
    for pattern, replacement, expected in PRODUCTS:
        text, count = re.subn(pattern, replacement, text)
        assert count, "no match: %s" % pattern
        assert expected is None or count == expected, "%s: %d matches" % (pattern, count)
    for op in OR_COMPARE:
        old = "Rd2831[0,1] = Rd2831[0,1] | (Rd0811 %s Rd0811);" % op
        assert text.count(old) == 1, old
        text = text.replace(old, "Rd2831[0,1] = Rd2831[0,1] | (Rd0811 %s Rd1215);" % op)
    anchor = "# MADD D[c], D[d], D[a], D[b] (RRR2)"
    assert text.count(anchor) == 1
    return text.replace(anchor, SHUFFLE + anchor)


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    text = rewrite(text)
    with open(path, "w", newline="") as f:
        f.write(text)
