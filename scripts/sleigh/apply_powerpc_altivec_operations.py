#!/usr/bin/env python3
"""PowerPC AltiVec out of extended p-code operations, and the lifts that were wrong.

Nine in ten constructors of `altivec.sinc` were stubs (`# TODO definition`) that handed the whole
instruction to a user operation of its own, which nothing could evaluate. Each is now a
composition of Fission's extended p-code operations (`fission-pcode-ir`, `ExtendedOp`; ADR 0036),
written from the Power ISA 2.07 B, Book I, chapter 6. The instructions ISA 3.0 added are not in
that manual; they were checked against QEMU only.

The manual numbers elements from the most significant end, an extended operation from the least:
element `i` of `k` is lane `k - 1 - i`, so the manual's even elements are the odd lanes.

These computed something else:

- `vcmp*.` never wrote CR6, which is all its record form is for.
- `vextractub`, `vextractuh` and `vextractuw` shifted by 16 bits a byte, and all four
  `vextract*` left the element at the wrong end of the register.
- `vclzlsbb` and `vctzlsbb` write a general register, not a vector register.
- `vmsumudm` multiplied the low words of its doublewords.
- `vminud` threw its result away.
- `lvebx` cleared the other elements; `lvehx`, `lvewx`, `lvsl` and `lvxl` read r0 where RA = 0
  means zero; `stvehx` did not align its address.

Not changed: BCD arithmetic, the AES rounds and `vsbox`, the four estimates, VSCR (neither SAT nor
NJ is modelled: a denormal is not flushed), and the data stream hints.

Usage: apply_powerpc_altivec_operations.py PowerPC   (the language directory, in place; idempotent)
"""
import re
import sys
from itertools import product
from pathlib import Path

from powerpc_bodies import LANE_OPERATIONS, LETTER, Bodies, drop_unused_operations, joined, splat

MARK = "# Fission: AltiVec out of extended p-code operations (ADR 0036)."
MACROS = """
# CR6 of a compare: bit 0 when it holds in every element, bit 2 when in none
macro vectorCompareRecord(mask)
{
	local others:16 = ~mask;
	cr6 = ((others == 0) << 3) | ((mask == 0) << 1);
}

# The larger of two singles. The first NaN wins, quieted, and +0 is above -0.
macro vectorMaximumElement(d, a, b)
{
	local less:4 = -zext(a f< b);
	local same:4 = -zext(a f== b);
	local nana:4 = -zext(nan(a));
	local nanb:4 = -zext(nan(b)) & ~nana;
	local value:4 = (b & less) | (a & b & same) | (a & ~(less | same));
	d = (value & ~(nana | nanb)) | (nana & (a | 0x400000)) | (nanb & (b | 0x400000));
}

macro vectorMinimumElement(d, a, b)
{
	local less:4 = -zext(b f< a);
	local same:4 = -zext(a f== b);
	local nana:4 = -zext(nan(a));
	local nanb:4 = -zext(nan(b)) & ~nana;
	local value:4 = (b & less) | ((a | b) & same) | (a & ~(less | same));
	d = (value & ~(nana | nanb)) | (nana & (a | 0x400000)) | (nanb & (b | 0x400000));
}

# The bits mb to me of an element, counted from its top, round the end where mb > me
macro vectorRotateMask(mask, control, lane, low)
{
	local tops:16 = lane_splat(low, lane);
	local first:16 = lane_shr_u(control, 16:1, lane);
	local last:16 = lane_shr_u(control, 8:1, lane);
	first = first & tops;
	last = last & tops;
	local after:16 = lane_sub(tops, last, lane);
	local ones:16 = lane_eq(control, control, lane);
	local from:16 = lane_shrv_u(ones, first, lane);
	local upto:16 = lane_shlv(ones, after, lane);
	local wraps:16 = lane_lt_u(last, first, lane);
	mask = (from & upto) | (wraps & (from | upto));
}
"""

BODIES = Bodies()
body = BODIES.add
EXTEND = (("u", "zext"), ("s", "sext"))


def element(op, name, first=""):
    """`op`, which sets `d` from `a`, `b` and `c`, on each word of the registers."""
    registers = [x for x in "abc" if re.search(rf"\b{x}\b", op)]
    lines = [first]
    for i in range(4):
        lines += [f"local {x}_{i}:4 = vr{x.upper()}[{96 - 32 * i},32];" for x in registers]
        lines.append(f"local d_{i}:4 = 0;\n" + re.sub(r"\b([a-dnx])\b", rf"\1_{i}", op))
    body(name, "\n".join(lines) + f"\nvrD = {joined([f'd_{i}' for i in range(4)], 4)};", head=(r"(?:\s*&\s*vr[A-D]_32_\d)+", ""))


def record(name, code):
    """The form of `name` that also sets CR6, by `code`."""
    plain = BODIES.bodies[name]
    body(name + ".", plain.code + "\n" + code, also=plain.also, head=plain.head)


def saturating_sums():
    for (sign, extend), x, op in product(EXTEND, "bhw", ("add", "sub")):
        n = LETTER[x]
        # An unsigned difference is negative in the wide lane: saturate it as signed.
        saturate = "lane_sat_s" if sign == "s" else "lane_sat_su"
        body(f"v{op}{sign}{x}s", f"""
            local a:32 = lane_{extend}(vrA, {n}:1);
            local b:32 = lane_{extend}(vrB, {n}:1);
            local wide:32 = lane_{op}(a, b, {2 * n}:1);
            vrD = {saturate}(wide, {2 * n}:1);""")


def averages():
    for (sign, extend), x in product(EXTEND, "bhw"):
        n = LETTER[x]
        body(f"vavg{sign}{x}", f"""
            local a:32 = lane_{extend}(vrA, {n}:1);
            local b:32 = lane_{extend}(vrB, {n}:1);
            local one:32 = {splat(1, 2 * n)};
            local sum:32 = lane_add(a, b, {2 * n}:1);
            sum = lane_add(sum, one, {2 * n}:1);
            sum = lane_shr_{sign}(sum, 1:1, {2 * n}:1);
            vrD = lane_trunc(sum, {2 * n}:1);""")


def lane_sums():
    for sign, x, op in product("us", "bhwd", ("min", "max")):
        body(f"v{op}{sign}{x}", f"vrD = lane_{op}_{sign}(vrA, vrB, {LETTER[x]}:1);")
    listed = (r"(?:\s*&\s*(?:vr[A-D]_\d+_\d|vaddubm_part\d))+", "")
    for op, x in product(("add", "sub"), "bhw"):
        body(f"v{op}u{x}m", f"vrD = lane_{op}(vrA, vrB, {LETTER[x]}:1);", head=listed)
    for op in ("add", "sub"):
        body(f"v{op}udm", f"vrD = lane_{op}(vrA, vrB, 8:1);")
    for x in "wd":
        body(f"vneg{x}", f"local none:16 = 0; vrD = lane_sub(none, vrB, {LETTER[x]}:1);")
    for x in "bhw":
        n = LETTER[x]
        body(f"vabsdu{x}", f"""
            local high:16 = lane_max_u(vrA, vrB, {n}:1);
            local low:16 = lane_min_u(vrA, vrB, {n}:1);
            vrD = lane_sub(high, low, {n}:1);""")


def carries():
    body("vaddcuw", """
        local over:16 = lane_lt_u(~vrB, vrA, 4:1);
        vrD = lane_shr_u(over, 31:1, 4:1);""")
    body("vsubcuw", """
        local under:16 = lane_lt_u(vrA, vrB, 4:1);
        vrD = lane_shr_u(~under, 31:1, 4:1);""")
    body("vadduqm", "vrD = vrA + vrB;")
    body("vaddcuq", "vrD = zext(carry(vrA, vrB));")
    body("vaddeuqm", "vrD = vrA + vrB + (vrC & 1);")
    body("vsubuqm", "vrD = vrA - vrB;")
    body("vsubcuq", "vrD = zext(vrB <= vrA);")
    body("vsubeuqm", "vrD = vrA + ~vrB + (vrC & 1);")
    for name, b in (("vaddecuq", "vrB"), ("vsubecuq", "~vrB")):
        body(name, f"""
            local b:16 = {b};
            local sum:16 = vrA + b;
            local in:16 = vrC & 1;
            vrD = zext(carry(vrA, b) | carry(sum, in));""")
    # A decimal digit more, and what it carries out of the top
    for name, digit in (("uq", ""), ("euq", " + (vrB & 0xf)")):
        body(f"vmul10{name}", f"vrD = vrA * 10{digit};")
        body(f"vmul10{name.replace('uq', 'cuq')}", f"""
            local bottom:8 = vrA:8; local top:8 = vrA(8);
            local low:16 = zext(bottom) * 10{digit};
            local high:16 = zext(top) * 10 + (low >> 64);
            vrD = high >> 64;""")


def multiplies():
    for (sign, extend), x, (which, lanes) in product(EXTEND, "bhw", (("e", "odd"), ("o", "even"))):
        n = LETTER[x]
        body(f"vmul{which}{sign}{x}", f"""
            local a:8 = lane_{lanes}(vrA, {n}:1);
            local b:8 = lane_{lanes}(vrB, {n}:1);
            local widea:16 = lane_{extend}(a, {n}:1);
            local wideb:16 = lane_{extend}(b, {n}:1);
            vrD = lane_mul(widea, wideb, {2 * n}:1);""")
    body("vmuluwm", "vrD = lane_mul(vrA, vrB, 4:1);")
    body("vmladduhm", "local product:16 = lane_mul(vrA, vrB, 2:1); vrD = lane_add(product, vrC, 2:1);")
    for r, rounding in (("", ""), ("r", f"local half:32 = {splat('0x4000', 4)}; product = lane_add(product, half, 4:1);")):
        body(f"vmh{r}addshs", f"""
            local a:32 = lane_sext(vrA, 2:1);
            local b:32 = lane_sext(vrB, 2:1);
            local c:32 = lane_sext(vrC, 2:1);
            local product:32 = lane_mul(a, b, 4:1);
            {rounding}
            product = lane_shr_s(product, 15:1, 4:1);
            product = lane_add(product, c, 4:1);
            vrD = lane_sat_s(product, 4:1);""")


def widened(a, b, n):
    return f"""local a:32 = lane_{a}(vrA, {n}:1);
        local b:32 = lane_{b}(vrB, {n}:1);
        local product:32 = lane_mul(a, b, {2 * n}:1);"""


def multiply_sums():
    for name, a, b in (("vmsummbm", "sext", "zext"), ("vmsumubm", "zext", "zext")):
        body(name, f"""{widened(a, b, 1)}
            local wide:64 = lane_{a}(product, 2:1);
            local pairs:32 = lane_add_pairs(wide, 4:1);
            local sum:16 = lane_add_pairs(pairs, 4:1);
            vrD = lane_add(sum, vrC, 4:1);""")
    for s, ext in (("s", "sext"), ("u", "zext")):
        body(f"vmsum{s}hm", f"""{widened(ext, ext, 2)}
            local sum:16 = lane_add_pairs(product, 4:1);
            vrD = lane_add(sum, vrC, 4:1);""")
        body(f"vmsum{s}hs", f"""{widened(ext, ext, 2)}
            local wide:64 = lane_{ext}(product, 4:1);
            local sum:32 = lane_add_pairs(wide, 8:1);
            local c:32 = lane_{ext}(vrC, 4:1);
            sum = lane_add(sum, c, 8:1);
            vrD = lane_sat_{s}(sum, 8:1);""")
    # It multiplied the low words of the doublewords
    body("vmsumudm", """
        local a0:8 = vrA:8; local b0:8 = vrB:8; local a1:8 = vrA(8); local b1:8 = vrB(8);
        local low:16 = zext(a0) * zext(b0);
        local high:16 = zext(a1) * zext(b1);
        vrD = low + high + vrC;""")


def sums_across():
    """Across a word, a doubleword and the register, saturated once."""
    across = "local c:32 = lane_{0}(vrB, 4:1);\nlocal wide:32 = lane_{0}(sum, 4:1);\nwide = lane_add(wide, c, 8:1);\nvrD = lane_sat_{1}(wide, 8:1);"
    for s, ext in (("s", "sext"), ("u", "zext")):
        body(f"vsum4{s}bs", f"""
            local a:32 = lane_{ext}(vrA, 1:1);
            local pairs:16 = lane_add_pairs(a, 2:1);
            local b:32 = lane_{ext}(pairs, 2:1);
            local sum:16 = lane_add_pairs(b, 4:1);
            """ + across.format(ext, s))
    body("vsum4shs", """
        local a:32 = lane_sext(vrA, 2:1);
        local sum:16 = lane_add_pairs(a, 4:1);
        """ + across.format("sext", "s"))
    body("vsum2sws", """
        local a:32 = lane_sext(vrA, 4:1);
        local sum:16 = lane_add_pairs(a, 8:1);
        local b:8 = lane_even(vrB, 4:1);
        local c:16 = lane_sext(b, 4:1);
        sum = lane_add(sum, c, 8:1);
        local value:8 = lane_sat_s(sum, 8:1);
        vrD = lane_zext(value, 4:1);""")
    body("vsumsws", """
        local a:32 = lane_sext(vrA, 4:1);
        local pairs:16 = lane_add_pairs(a, 8:1);
        local sum:8 = lane_add_pairs(pairs, 8:1);
        sum = sum + sext(vrB:4);
        local value:4 = lane_sat_s(sum, 8:1);
        vrD = zext(value);""")


def carryless_products():
    for x in "bhwd":
        n = LETTER[x]
        terms = []
        for i in range(16 // n):
            place = i // 2 * 2 * n
            a, b = (f"{v}({i * n})" for v in ("vrA", "vrB"))
            terms.append(f"local a{i}:{n} = {a}; local b{i}:{n} = {b}; local p{i}:{2 * n} = carryless_multiply(a{i}, b{i});")
            terms.append(f"sum = sum ^ (zext(p{i}) << {place * 8});" if n < 8 else f"sum = sum ^ p{i};")
        body(f"vpmsum{x}", "local sum:16 = 0;\n" + "\n".join(terms) + "\nvrD = sum;")


def logic():
    body("vand", "vrD = vrA & vrB;")
    body("vandc", "vrD = vrA & ~vrB;")
    body("veqv", "vrD = ~(vrA ^ vrB);")
    body("vnand", "vrD = ~(vrA & vrB);")
    body("vorc", "vrD = vrA | ~vrB;")
    body("vsel", "vrD = (vrA & ~vrC) | (vrB & vrC);")


def compare(name, value):
    body(name, value)
    record(name, "vectorCompareRecord(vrD);")


def compares():
    for x in "bhwd":
        n = LETTER[x]
        compare(f"vcmpequ{x}", f"vrD = lane_eq(vrA, vrB, {n}:1);")
        for sign in "su":
            compare(f"vcmpgt{sign}{x}", f"vrD = lane_lt_{sign}(vrB, vrA, {n}:1);")
    for x in "bhw":
        n = LETTER[x]
        compare(f"vcmpne{x}", f"local same:16 = lane_eq(vrA, vrB, {n}:1); vrD = ~same;")
        compare(f"vcmpnez{x}", f"""
            local none:16 = 0;
            local same:16 = lane_eq(vrA, vrB, {n}:1);
            vrD = ~same | lane_eq(vrA, none, {n}:1) | lane_eq(vrB, none, {n}:1);""")
    for name, test in (("vcmpeqfp", "a f== b"), ("vcmpgefp", "b f<= a"), ("vcmpgtfp", "b f< a")):
        element(f"d = -zext({test});", name)
        record(name, "vectorCompareRecord(vrD);")
    # Out of bounds above, and below; a NaN is both. The record form says that no element is.
    element("d = (zext(!(a f<= b)) << 31) | (zext(!(f- b f<= a)) << 30);", "vcmpbfp")
    record("vcmpbfp", "cr6 = (vrD == 0) << 1;")


def permutes():
    body("vsldoi", "", variants=[
        ([], "vrD = (vrA << (SHB:1 * 8)) | (vrB >> (128 - SHB:1 * 8));"),
        ([(",SHB", ",0"), ("& SHB &", "& SHB=0 &")], "vrD = vrA;")])
    # Byte 0 of the pair is its most significant: ~i is 31 - i
    # Bytes 0 to 15 of the pair are vrA's; a place outside a table gives zero
    for name, order in (("vperm", "~vrC"), ("vpermr", "vrC")):
        body(name, f"""
            local index:16 = {order} & {splat('0x1f', 1)};
            local other:16 = index ^ {splat('0x10', 1)};
            vrD = lane_lookup(vrB, index, 1:1) | lane_lookup(vrA, other, 1:1);""")
    body("vpermxor", f"""
        local low:16 = ~vrC & {splat('0xf', 1)};
        local high:16 = lane_shr_u(~vrC, 4:1, 1:1);
        vrD = lane_lookup(vrA, high, 1:1) ^ lane_lookup(vrB, low, 1:1);""")


def merges():
    for (which, at), x in product((("h", 8), ("l", 0)), "bhw"):
        body(f"vmrg{which}{x}", f"local a:8 = vrA({at}); local b:8 = vrB({at}); vrD = lane_interleave(b, a, {LETTER[x]}:1);")
    for which, lanes in (("e", "odd"), ("o", "even")):
        body(f"vmrg{which}w", f"local a:8 = lane_{lanes}(vrA, 4:1); local b:8 = lane_{lanes}(vrB, 4:1); vrD = lane_interleave(b, a, 4:1);")


def packs():
    pair = "local pair:32 = (zext(vrA) << 128) | zext(vrB);"
    for name, op, n in (
        ("vpkshss", "sat_s", 2), ("vpkshus", "sat_su", 2), ("vpkswss", "sat_s", 4), ("vpkswus", "sat_su", 4),
        ("vpkuhum", "trunc", 2), ("vpkuhus", "sat_u", 2), ("vpkuwum", "trunc", 4), ("vpkuwus", "sat_u", 4),
        ("vpksdss", "sat_s", 8), ("vpksdus", "sat_su", 8), ("vpkudum", "trunc", 8), ("vpkudus", "sat_u", 8),
    ):
        body(name, f"{pair}\nvrD = lane_{op}(pair, {n}:1);")
    # Pixels: 1/5/5/5 bits in a halfword, 8/8/8/8 in a word
    body("vpkpx", f"""{pair}
        local red:32 = lane_shr_u(pair, 9:1, 4:1) & {splat('0xfc00', 4)};
        local green:32 = lane_shr_u(pair, 6:1, 4:1) & {splat('0x3e0', 4)};
        local blue:32 = lane_shr_u(pair, 3:1, 4:1) & {splat('0x1f', 4)};
        local pixel:32 = red | green | blue;
        vrD = lane_trunc(pixel, 4:1);""")


def unpacks():
    for which, at in (("h", 8), ("l", 0)):
        half = f"local half:8 = vrB({at});"
        for x in "bhw":
            body(f"vupk{which}s{x}", f"{half} vrD = lane_sext(half, {LETTER[x]}:1);")
        body(f"vupk{which}px", f"""{half}
            local wide:16 = lane_sext(half, 2:1);
            vrD = (wide & {splat('0xff00001f', 4)}) | (lane_shl(wide, 6:1, 4:1) & {splat('0x1f0000', 4)}) | (lane_shl(wide, 3:1, 4:1) & {splat('0x1f00', 4)});""")
    body("vsplth", "local value:16 = vrB >> ((7 - UIMH) * 16); vrD = lane_splat(value:2, 2:1);")
    body("vspltisb", "local value:1 = A_BITSS; vrD = lane_splat(value, 1:1);")
    body("vspltish", "local value:2 = sext(A_BITSS:1); vrD = lane_splat(value, 2:1);")


def extracts():
    # ISA 3.0: the element goes to, and comes from, the low end of doubleword 0
    for x, n in (("ub", 1), ("uh", 2), ("uw", 4), ("d", 8)):
        body(f"vextract{x}", f"local value:16 = vrB >> ({16 - n} - UIMB) * 8; vrD = zext(value:{n}) << 64;")
    for x in "bhwd":
        n = LETTER[x]
        body(f"vinsert{x}", f"""
            local value:{n} = vrB(8);
            local ones:{n} = ~0;
            local shift:1 = ({16 - n} - UIMB) * 8;
            vrD = (vrD & ~(zext(ones) << shift)) | (zext(value) << shift);""")
    for x, side in product("bhw", "lr"):
        n = LETTER[x]
        shift = f"({16 - n} - zext(A[0,4]))" if side == "l" else "zext(A[0,4])"
        body(f"vextu{x}{side}x", f"""
            local shift:2 = {shift} * 8;
            local value:16 = vrB >> shift;
            D = zext(value:{n});""")
    for x, y in (("b", "w"), ("h", "w"), ("b", "d"), ("h", "d"), ("w", "d")):
        n, shift = LETTER[y], (LETTER[y] - LETTER[x]) * 8
        body(f"vexts{x}2{y}", f"local high:16 = lane_shl(vrB, {shift}:1, {n}:1); vrD = lane_shr_s(high, {shift}:1, {n}:1);")


def shifts():
    for x in "bhwd":
        n = LETTER[x]
        count = f"local count:16 = vrB & {splat(n * 8 - 1, n)};"
        for name, op in ((f"vsl{x}", "shlv"), (f"vsr{x}", "shrv_u"), (f"vsra{x}", "shrv_s")):
            body(name, f"{count} vrD = lane_{op}(vrA, count, {n}:1);")
        body(f"vrl{x}", f"""{count}
            local back:16 = lane_sub({splat(n * 8, n)}, count, {n}:1);
            vrD = lane_shlv(vrA, count, {n}:1) | lane_shrv_u(vrA, back, {n}:1);""")


def rotates_with_mask():
    for x in "wd":
        n = LETTER[x]
        rotated = f"""
            local count:16 = vrB & {splat(n * 8 - 1, n)};
            local back:16 = lane_sub({splat(n * 8, n)}, count, {n}:1);
            local value:16 = lane_shlv(vrA, count, {n}:1) | lane_shrv_u(vrA, back, {n}:1);
            local mask:16; vectorRotateMask(mask, vrB, {n}:1, {n * 8 - 1}:{n});
            """
        body(f"vrl{x}nm", rotated + "vrD = value & mask;")
        body(f"vrl{x}mi", rotated + "vrD = (value & mask) | (vrD & ~mask);")


def register_shifts():
    for d, op in (("l", "<<"), ("r", ">>")):
        body(f"vs{d}", f"local count:1 = vrB:1 & 7; vrD = vrA {op} count;")
        body(f"vs{d}o", f"local count:1 = vrB:1 & 0x78; vrD = vrA {op} count;")
    for d, op, near, far in (("l", "<<", "shlv", "shrv_u"), ("r", ">>", "shrv_u", "shlv")):
        body(f"vs{d}v", f"""
            local count:16 = vrB & {splat(7, 1)};
            local back:16 = lane_sub({splat(8, 1)}, count, 1:1);
            local next:16 = vrA {op} 8;
            vrD = lane_{near}(vrA, count, 1:1) | lane_{far}(next, back, 1:1);""")


def bits():
    for x in "bhwd":
        n = LETTER[x]
        body(f"vclz{x}", f"vrD = lane_clz(vrB, {n}:1);")
        body(f"vpopcnt{x}", f"vrD = lane_popcount(vrB, {n}:1);")
        body(f"vctz{x}", f"local below:16 = ~vrB & lane_sub(vrB, {splat(1, n)}, {n}:1); vrD = lane_popcount(below, {n}:1);")
    # How many bytes from either end have an even value
    for name, count in (("vclzlsbb", "lzcount(odd)"), ("vctzlsbb", "popcount(~odd & (odd - 1))")):
        body(name, f"""
            local low:16 = lane_shl(vrB, 7:1, 1:1);
            local odd:2 = lane_sign_mask(low, 1:1);
            D = {count};""", head=("vrD", "D"))
    for x in "wdq":
        n = LETTER[x]
        body(f"vprtyb{x}", f"""
            local low:16 = vrB & {splat(1, 1)};
            vrD = lane_popcount(low, {n}:1) & {splat(1, n) if n < 16 else '1'};""")
    body("vgbbd", "local value:16 = vrB;\nlocal swap:16;\n" + "\n".join(f"""
        swap = (value ^ lane_shr_u(value, {s}:1, 8:1)) & {splat(mask, 8)};
        value = value ^ swap ^ lane_shl(swap, {s}:1, 8:1);""" for s, mask in (
        (7, "0x00aa00aa00aa00aa"), (14, "0x0000cccc0000cccc"), (28, "0x00000000f0f0f0f0"))) + "\nvrD = value;")


def gather(table, indices, size):
    """Bit `index` of the table, from the top, for each byte of `indices`: the byte, then the bit
    to its top."""
    return f"""
        local place:{size} = lane_sub({splat(size - 1, 1)}, lane_shr_u({indices}, 3:1, 1:1), 1:1);
        local bytes:{size} = lane_lookup({table}, place, 1:1);
        bytes = lane_shlv(bytes, {indices} & {splat(7, 1)}, 1:1);"""


def bit_permutes():
    body("vbpermq", gather("vrA", "vrB", 16) + "\nlocal bits:2 = lane_sign_mask(bytes, 1:1);\nvrD = zext(bits) << 64;")
    half = lambda i: re.sub(r"\b(place|bytes)\b", rf"\g<1>{i}", gather(f"a{i}", f"b{i}", 8))
    body("vbpermd", "\n".join(f"local a{i}:8 = vrA({8 * i}); local b{i}:8 = vrB({8 * i});{half(i)}\nlocal bits{i}:1 = lane_sign_mask(bytes{i}, 1:1);" for i in (0, 1))
         + "\nvrD = (zext(bits1) << 64) | zext(bits0);", hoisted=8)


def rotr(n, count):
    return f"(lane_shr_u(vrA, {count}:1, {n}:1) | lane_shl(vrA, {n * 8 - count}:1, {n}:1))"


def sigma(n, counts, last):
    x, y, z = counts
    return f"{rotr(n, x)} ^ {rotr(n, y)} ^ {last(z)}"


def hash_functions():
    """The small sigmas of SHA-256 and SHA-512, which end with a shift, and the big ones."""
    for x, small0, small1, big0, big1, select in (
        ("w", (7, 18, 3), (17, 19, 10), (2, 13, 22), (6, 11, 25), "SIX"),
        ("d", (1, 8, 7), (19, 61, 6), (28, 34, 39), (14, 18, 41), "((SIX >> 1) & 1) | ((SIX >> 2) & 2)"),
    ):
        n = LETTER[x]
        variants = []
        for st, zero, one, last in (
            (0, small0, small1, lambda c, n=n: f"lane_shr_u(vrA, {c}:1, {n}:1)"),
            (1, big0, big1, lambda c, n=n: rotr(n, c)),
        ):
            place = [(",ST,", f",{st},"), ("& ST &", f"& ST={st} &")]
            variants.append((place, f"""
                local which:1 = {select};
                local mask:16 = lane_expand_mask(which, {n}:1);
                local zero:16 = {sigma(n, zero, last)};
                local one:16 = {sigma(n, one, last)};
                vrD = (zero & ~mask) | (one & mask);"""))
        body(f"vshasigma{x}", "", variants=variants)


def floats():
    element("d = a f+ b;", "vaddfp")
    element("d = a f- b;", "vsubfp")
    element("d = fused_multiply_add(a, c, b);", "vmaddfp")
    element("d = fused_multiply_sub(a, c, b); d = d ^ (zext(!nan(d)) << 31);", "vnmsubfp")
    element("vectorMaximumElement(d, a, b);", "vmaxfp")
    element("vectorMinimumElement(d, a, b);", "vminfp")
    element("d = roundeven(b);", "vrfin")
    for name, mode in (("vrfiz", 1), ("vrfip", 2), ("vrfim", 3)):
        element(f"d = round_to_integral(b, {mode}:1);", name)
    # The product with 2^UIM is exact in a double, and trunc saturates like the conversion
    for name, op in (("vctsxs", "sat_s"), ("vctuxs", "sat_su")):
        element(f"local x:8 = float2float(b); x = x f* scale; local n:8 = trunc(x); d = lane_{op}(n, 8:1);",
                name, "local scale:8 = zext(1023 + A_BITS:2) << 52;")
    for name, x in (("vcfsx", "sext"), ("vcfux", "zext")):
        element(f"local n:8 = {x}(b); local x:4 = int2float(n); d = x f* scale;",
                name, "local scale:4 = (127 - A_BITS:4) << 23;")


def storage():
    ea = "local ea:$(REGISTER_SIZE) = RA_OR_ZERO + B;"
    big = lambda text: f'@if ENDIAN == "big"\n{text}\n@endif'
    # The element of the register that `lvx` would put the bytes at EA in
    place = lambda n: f"""{ea}
        ea = ea & ~{n - 1};
        local place:1 = ea:1 & 0xf;
        """ + big(f"place = {16 - n} - place;") + "\nplace = place * 8;"
    for x, n in (("b", 1), ("h", 2), ("w", 4)):
        body(f"lve{x}x", place(n) + f"""
            local ones:{n} = ~0;
            local value:{n} = *[ram]:{n} ea;
            vrD = (vrD & ~(zext(ones) << place)) | (zext(value) << place);""", head=(r"\bA\b", "RA_OR_ZERO"))
        body(f"stve{x}x", place(n) + f"""
            local value:16 = vrS >> place;
            *[ram]:{n} ea = value:{n};""")
    body("lvxl", f"{ea}\nea = ea & ~0xf;\nvrD = *[ram]:16 ea;", head=(r"\bA\b", "RA_OR_ZERO"))
    for name, first in (("lvsl", "value:1 & 0xf"), ("lvsr", "0x10 - (value:1 & 0xf)")):
        body(name, f"""
            local value:$(REGISTER_SIZE) = RA_OR_ZERO + B;
            local first:1 = {first};
            local bytes:16 = (zext(0x0001020304050607:8) << 64) | zext(0x08090a0b0c0d0e0f:8);
            local starts:16 = lane_splat(first, 1:1);
            vrD = lane_add(bytes, starts, 1:1);""", head=(r"\bA\b", "RA_OR_ZERO"))


FAMILIES = (
    saturating_sums, averages, lane_sums, carries, multiplies, multiply_sums, sums_across, carryless_products,
    logic, compares, permutes, merges, packs, unpacks, extracts, shifts, rotates_with_mask, register_shifts,
    bits, bit_permutes, hash_functions, floats, storage,
)


def rewrite(text):
    for family in FAMILIES:
        family()
    text, done = BODIES.rewrite(text)
    assert done == BODIES.names(), sorted(BODIES.names() - done)
    # What the byte sums listed their lanes in
    text, count = re.subn(r"^vaddubm_part\d:[^{]*\{[^}]*\}\n+", "", text, flags=re.M)
    assert count == 2
    return f"{MARK}\n\n{drop_unused_operations(text)}"


def main(directory):
    directory = Path(directory)
    path, common, lanes = (directory / name for name in ("altivec.sinc", "ppc_common.sinc", "ppc_lanes.sinc"))
    text = path.read_text()
    if MARK in text:
        return
    path.write_text(rewrite(text))
    declared = "".join(f"define pcodeop {op};\n" for op in LANE_OPERATIONS)
    lanes.write_text(f"# Fission: extended p-code operations (ADR 0036), and macros over them.\n{declared}{MACROS}")
    text = common.read_text()
    before = "define pcodeop clearHistory;\n"
    assert text.count(before) == 1
    common.write_text(text.replace(before, f'@include "ppc_lanes.sinc"\n\n{before}'))


if __name__ == "__main__":
    main(sys.argv[1])
