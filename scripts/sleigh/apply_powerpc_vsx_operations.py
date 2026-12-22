#!/usr/bin/env python3
"""PowerPC VSX and the Power ISA 2.05 to 3.0 instructions: semantics, and in the default languages.

`PowerPC:{BE,LE}:64:default`, which every ppc64 ELF file loads as, stopped at AltiVec: it had no
VSX and none of the integer and float instructions added since ISA 2.05, though the ELF V2 ABI
requires POWER8. They were in `ppc_isa.sinc` (which includes `vsx.sinc`) and `FPRC.sinc`, for the
A2 languages only. The 64-bit default languages now include both.

Most of `vsx.sinc` was a user operation per instruction. Each is now p-code, with Fission's extended
operations (ADR 0036) where a lane is not a float, from the Power ISA 2.07 B, Book I, chapter 7; the
ISA 3.0 instructions are not in that manual and were checked against QEMU only. A scalar uses
doubleword 0 of a register, where the floating-point registers are. Doubleword 1 of a scalar result
is undefined in ISA 2.07, and is left alone. The word next to a word result is too, but a processor
puts a copy there and compiled code reads it (`xscvdpspn` then `mffprwz`), so that is what it gets.

These computed something else:

- `xsadddp` added doublewords 1 and wrote doubleword 1; `lxsdx`, `lxsd` and `xscvdpspn` wrote the
  wrong element too.
- `stxvw4x` stored the words of a little-endian register in reverse.
- `divwe[u]` divided zero by zero, and `divde[u]` divided the operand itself instead of the operand
  shifted up by 64 bits.
- `friz`, `frin`, `frip` and `frim` were p-code `trunc`, which gives an integer, and roundings that
  Ghidra does not define for a halfway case.
- `fctiduz` and its kin lost half of the unsigned range, `fcfidu` read its operand as signed.
- `fmrgew` and `fmrgow` swapped the halves of the result and the first took the wrong words.
- `lbarx`, `lharx` and the `l*cix`, `st*cix` overwrote the base register, with an address that took
  r0 where RA = 0 means zero; `stbcx.`, `sthcx.` and `stqcx.` stored whether or not there was a
  reservation.
- `sradi.` left CR0 alone, `setb` read CR0 whatever field it named, and `ftdiv` and `ftsqrt` tested
  for NaN and zero only.
- `cnttzw` counted in the whole doubleword; `bpermd` and `addg6s` had no result; `cmpb` listed its
  operands out of order; `addpcis` ignored where the instruction is.

Not changed: quad precision and decimal arithmetic, estimates, `l[x]vl` and `st[x]vl`, privileged and
transactional instructions. FPSCR is not updated by a VSX instruction. `xscvdpspn` and `xscvspdpn`
are p-code `float2float`, as `stfs` and `lfs` are: exact for the single-precision values they are
for, but a signaling NaN becomes quiet. A scalar `[xs|f]nm*` is a p-code negation, which also negates
a NaN; the manual keeps its sign.

Usage: apply_powerpc_vsx_operations.py PowerPC   (the language directory, in place; idempotent;
after apply_powerpc_altivec_operations.py)
"""
import re
import sys
from pathlib import Path

from powerpc_bodies import LETTER, Bodies, drop_unused_operations, joined, splat

MARK = "# Fission: Power ISA 2.05 to 3.0 (apply_powerpc_vsx_operations.py)."
SIGN = {4: "0x80000000:4", 8: "0x8000000000000000:8"}
QUIET = {4: "0x400000:4", 8: "0x8000000000000:8"}
INFINITY = {4: "0x7f800000:4", 8: "0x7ff0000000000000:8"}
FRACTION = {4: (23, "0x7fffff:4", "0xff:4"), 8: (52, "0xfffffffffffff:8", "0x7ff:8")}

VSX = Bodies()
ISA = Bodies()
CONVERT = Bodies()


def macros():
    out = [f"""
# {MARK[2:]}

# A float to an integer: truncated from low up to high, else one of three constants
macro floatToInteger(d, x, low, high, below, above, isnan)
{{
	d = (trunc(x) & -zext((x f>= low) & (x f< high))) | (below & -zext(x f< low)) | (above & -zext(x f>= high)) | (isnan & -zext(nan(x)));
}}
macro doubleToSignedDoubleword(d, x)
{{
	floatToInteger(d, x, 0xc3e0000000000000:8, 0x43e0000000000000:8, 0x8000000000000000:8, 0x7fffffffffffffff:8, 0x8000000000000000:8);
}}
macro doubleToSignedWord(d, x)
{{
	floatToInteger(d, x, 0xc1e0000000000000:8, 0x41e0000000000000:8, 0x80000000:4, 0x7fffffff:4, 0x80000000:4);
}}
macro doubleToUnsignedWord(d, x)
{{
	local wide:8 = 0;
	floatToInteger(wide, x, 0:8, 0x41f0000000000000:8, 0:8, 0xffffffff:8, 0:8);
	d = wide:4;
}}
macro doubleToUnsignedDoubleword(d, x)
{{
	local low:8 = 0;
	local high:8 = 0;
	floatToInteger(low, x, 0:8, 0x43e0000000000000:8, 0:8, 0:8, 0:8);
	local rest:8 = x f- 0x43e0000000000000:8;
	floatToInteger(high, rest, 0:8, 0x43e0000000000000:8, 0:8, 0x7fffffffffffffff:8, 0:8);
	d = low | high | (-zext(x f>= 0x43e0000000000000:8) & 0x8000000000000000:8);
}}
"""]
    for n, half, name in ((4, "0x3f000000:4", "Single"), (8, "0x3fe0000000000000:8", "Double")):
        sign, quiet = SIGN[n], QUIET[n]
        out.append(f"""
# To an integral value, a half away from zero
macro roundAway{name}(d, x)
{{
	local size:{n} = abs(x);
	local whole:{n} = round_to_integral(size, 1:1);
	local more:{n} = zext((size f- whole) f>= {half});
	local up:{n} = int2float(more);
	d = (whole f+ up) | (x & {sign});
}}
# -x, but a NaN as it is
macro negateNumber{name}(d, x)
{{
	d = x ^ (zext(!nan(x)) << {n * 8 - 1});
}}""")
        shift, fraction, exponent = FRACTION[n]
        bias = int(exponent[2:exponent.index(":")], 16) // 2
        out.append(f"""
# May a / b, or the square root of b, need more than the estimate and its refinement?
# `special` and `general` are the flags fe and fg of the manual, and are only ever set.
macro testDivide{name}(special, general, a, b)
{{
	local ea:{n} = (a >> {shift}) & {exponent};
	local eb:{n} = (b >> {shift}) & {exponent};
	local difference:{n} = ea - eb;
	local far:1 = (difference s>= {bias}) | (difference s<= -{bias - 2}) | (ea <= {shift + 1});
	special = special | (ea == {exponent}) | (eb <= 1) | (eb >= {2 * bias - 2}) | ((a f!= 0) & far);
	general = general | ((a << 1) == ({INFINITY[n]} << 1)) | ((b << 1) == ({INFINITY[n]} << 1)) | (eb == 0);
}}
macro testSquareRoot{name}(special, general, b)
{{
	local eb:{n} = (b >> {shift}) & {exponent};
	special = special | (b s< 0) | (eb == {exponent}) | (eb <= {shift + 1});
	general = general | ((b << 1) == ({INFINITY[n]} << 1)) | (eb == 0);
}}""")
        for which, compare, zeros in (("Maximum", "a f< b", "(a & b & same)"), ("Minimum", "b f< a", "((a | b) & same)")):
            out.append(f"""
# maxNum and minNum: a number over a quiet NaN, a signaling NaN over both, +0 above -0
macro number{which}{name}(d, a, b)
{{
	local signala:{n} = -zext(nan(a) & ((a & {quiet}) == 0));
	local signalb:{n} = -zext(nan(b) & ((b & {quiet}) == 0)) & ~signala;
	local second:{n} = -zext(({compare}) | (nan(a) & !nan(b)));
	local same:{n} = -zext(a f== b);
	local value:{n} = (b & second) | {zeros} | (a & ~(second | same));
	d = (value & ~(signala | signalb)) | (signala & (a | {quiet})) | (signalb & (b | {quiet}));
}}""")
    return "\n".join(out) + "\n"


def at(register, n, i):
    """Element `i` of `register`, from the most significant end."""
    return f"{register}[{128 - 8 * n * (i + 1)},{8 * n}]"


def elements(name, n, lanes, code, reads="AB", target="XT", source=None, out=None, also=""):
    """`code`, which makes `r` from `a`, `b` and `t`, on the lanes given. Every read comes before
    every write: the target may be a source. `source` and `out` give another size and places."""
    size_in, places = source or (n, lanes)
    size_out, targets = out or (n, lanes)
    # ISA 2.07 leaves the other word of a word result's doubleword undefined, where a processor puts
    # a copy. Compilers read it.
    copied = size_out == 4 and len(targets) < 4
    lines, writes = [], []
    for i, (p, q) in enumerate(zip(places, targets, strict=True)):
        def rename(text, i=i):
            for x in "abtrxyz":
                text = re_word(x, f"{x}_{i}", text)
            return text
        for r in reads:
            lines.append(f"local {r.lower()}_{i}:{size_in} = {at('XT' if r == 'T' else 'X' + r, size_in, p)};")
        lines += [rename(line.strip()) + ";" for line in code.split(";") if line.strip()]
        if copied:
            lines.append(f"local w_{i}:8 = (zext(r_{i}) << 32) | zext(r_{i});")
        writes.append(f"{at(target, 8, q // 2)} = w_{i};" if copied else f"{at(target, size_out, q)} = r_{i};")
    if copied and len(targets) == 2:
        writes = [f"{target} = {joined(('w_0', 'w_1'), 8)};"]
    if size_out * len(targets) == 16:
        writes = [f"{target} = {joined([f'r_{i}' for i in range(len(targets))], size_out)};"]
    VSX.add(name, "\n".join(lines + writes) + "\n" + also)


def re_word(word, by, text):
    return re.sub(rf"\b{word}\b", by, text)


# What a float form works on: its suffix, element size and lanes, and how a scalar single rounds.
FORMS = (("xs", "dp", 8, (0,)), ("xv", "dp", 8, (0, 1)), ("xv", "sp", 4, (0, 1, 2, 3)))


def arithmetic():
    for op, sign in (("add", "f+"), ("sub", "f-"), ("mul", "f*"), ("div", "f/")):
        for prefix, x, n, lanes in FORMS:
            elements(f"{prefix}{op}{x}", n, lanes, f"local r:{n} = a {sign} b")
        elements(f"xs{op}sp", 8, (0,), f"local x:4 = float2float(a {sign} b); local r:8 = float2float(x)")
    for prefix, x, n, lanes in FORMS:
        elements(f"{prefix}sqrt{x}", n, lanes, f"local r:{n} = sqrt(b)", "B")
        elements(f"{prefix}abs{x}", n, lanes, f"local r:{n} = abs(b)", "B")
        elements(f"{prefix}nabs{x}", n, lanes, f"local r:{n} = b | {SIGN[n]}", "B")
        elements(f"{prefix}neg{x}", n, lanes, f"local r:{n} = f- b", "B")
        elements(f"{prefix}cpsgn{x}", n, lanes, f"local r:{n} = (a & {SIGN[n]}) | (b & ~{SIGN[n]})")
        name = "Double" if n == 8 else "Single"
        elements(f"{prefix}max{x}", n, lanes, f"local r:{n} = 0; numberMaximum{name}(r, a, b)")
        elements(f"{prefix}min{x}", n, lanes, f"local r:{n} = 0; numberMinimum{name}(r, a, b)")
        # Type A adds the target, type M multiplies by it
        for form, product, addend in (("a", "a, b", "t"), ("m", "a, t", "b")):
            for op in ("add", "sub"):
                fused = f"fused_multiply_{op}({product}, {addend})"
                elements(f"{prefix}m{op}{form}{x}", n, lanes, f"local r:{n} = {fused}", "ABT")
                if prefix == "xv":
                    elements(f"xvnm{op}{form}{x}", n, lanes,
                             f"local x:{n} = {fused}; local r:{n} = 0; negateNumber{name}(r, x)", "ABT")
                else:
                    elements(f"xsnm{op}{form}dp", 8, (0,), f"local x:8 = {fused}; local r:8 = f- x", "ABT")
                if prefix == "xs":
                    elements(f"xsm{op}{form}sp", 8, (0,), f"local x:4 = {fused}; local r:8 = float2float(x)", "ABT")
                    elements(f"xsnm{op}{form}sp", 8, (0,), f"local x:4 = {fused}; local r:8 = f- float2float(x)", "ABT")
    elements("xssqrtsp", 8, (0,), "local x:4 = float2float(sqrt(b)); local r:8 = float2float(x)", "B")
    # C's `a >= b ? a : b` and `a < b ? a : b`, and Java's, where the first NaN wins
    for op, first, compare, zeros in (("max", "a f>= b", "a f> b", "a & b"), ("min", "a f< b", "a f< b", "a | b")):
        elements(f"xs{op}cdp", 8, (0,), f"local x:8 = -zext({first}); local r:8 = (a & x) | (b & ~x)")
        elements(f"xs{op}jdp", 8, (0,), f"""local x:8 = -zext(({compare}) | nan(a)); local y:8 = -zext(a f== b);
            local r:8 = (a & x & ~y) | (b & ~x & ~y) | (({zeros}) & y)""")


def compares():
    unordered = "nan(a) | nan(b)"
    for name in ("xscmpudp", "xscmpodp"):
        VSX.add(name, f"""
            local a:8 = {at('XA', 8, 0)};
            local b:8 = {at('XB', 8, 0)};
            CRFD = ((a f< b) << 3) | ((a f> b) << 2) | ((a f== b) << 1) | ({unordered});""")
    for op, test in (("eq", "a f== b"), ("ge", "a f>= b"), ("gt", "a f> b"), ("ne", "a f!= b")):
        for prefix, x, n, lanes in FORMS[1:]:
            code = f"local r:{n} = -zext({test})"
            elements(f"{prefix}cmp{op}{x}", n, lanes, code)
            elements(f"{prefix}cmp{op}{x}.", n, lanes, code, also="vectorCompareRecord(XT);")
        # Both doublewords: the scalar compares give a mask
        VSX.add(f"xscmp{op}dp", f"""
            local a:8 = {at('XA', 8, 0)};
            local b:8 = {at('XB', 8, 0)};
            local mask:8 = -zext({test});
            XT = zext(mask) << 64;""")
    for prefix, x, n, lanes in FORMS:
        name = "Double" if n == 8 else "Single"
        for op, macro, reads in (("div", "testDivide", "AB"), ("sqrt", "testSquareRoot", "B")):
            lines = ["local special:1 = 0;", "local general:1 = 0;"]
            for i in lanes:
                lines += [f"local {r.lower()}_{i}:{n} = {at('X' + r, n, i)};" for r in reads]
                lines.append(f"{macro}{name}(special, general, {', '.join(f'{r.lower()}_{i}' for r in reads)});")
            VSX.add(f"{prefix}t{op}{x}", "\n".join(lines) + "\nCRFD = 8 | (general << 2) | (special << 1);")
    VSX.add("xscmpexpdp", f"""
        local a:8 = {at('XA', 8, 0)};
        local b:8 = {at('XB', 8, 0)};
        local ea:8 = (a >> 52) & 0x7ff;
        local eb:8 = (b >> 52) & 0x7ff;
        local neither:1 = {unordered};
        cr_field = (((ea < eb) << 3) | ((ea > eb) << 2) | ((ea == eb) << 1)) * !neither | neither;""".replace("cr_field", "CRFD"),
            head=("BF2", "CRFD"))


def conversions():
    one, two, four = (0,), (0, 1), (0, 1, 2, 3)
    # To integers. A word result is in word 1 of the register, or in words 0 and 2; see `elements`.
    wide = {8: "", 4: "local z:8 = float2float(b); "}
    integer = {("s", "ds"): (8, "SignedDoubleword"), ("u", "ds"): (8, "UnsignedDoubleword"),
               ("s", "ws"): (4, "SignedWord"), ("u", "ws"): (4, "UnsignedWord")}
    for (sign, suffix), (size, kind) in integer.items():
        def convert(n):
            return f"{wide[n]}local r:{size} = 0; doubleTo{kind}(r, {'b' if n == 8 else 'z'})"
        elements(f"xscvdp{sign}x{suffix}", size, one, convert(8), "B", source=(8, one), out=(size, one if size == 8 else (1,)))
        elements(f"xvcvdp{sign}x{suffix}", size, two, convert(8), "B", source=(8, two), out=(size, two if size == 8 else (0, 2)))
        elements(f"xvcvsp{sign}x{suffix}", size, two, convert(4), "B",
                 source=(4, (0, 2) if size == 8 else four), out=(size, two if size == 8 else four))
    # From integers
    for sign, extend in (("s", "sext"), ("u", "zext")):
        x = {n: f"local x:16 = {extend}(b); " for n in (4, 8)}
        elements(f"xscv{sign}xddp", 8, one, x[8] + "local r:8 = int2float(x)", "B")
        elements(f"xscv{sign}xdsp", 8, one, x[8] + "local y:4 = int2float(x); local r:8 = float2float(y)", "B")
        elements(f"xvcv{sign}xddp", 8, two, x[8] + "local r:8 = int2float(x)", "B")
        elements(f"xvcv{sign}xdsp", 4, two, x[8] + "local r:4 = int2float(x)", "B", source=(8, two), out=(4, (0, 2)))
        elements(f"xvcv{sign}xwdp", 8, two, x[4] + "local r:8 = int2float(x)", "B", source=(4, (0, 2)), out=(8, two))
        elements(f"xvcv{sign}xwsp", 4, four, x[4] + "local r:4 = int2float(x)", "B")
    # Between floats
    narrow, widen = "local r:4 = float2float(b)", "local r:8 = float2float(b)"
    for name in ("xscvdpsp", "xscvdpspn"):
        elements(name, 4, one, narrow, "B", source=(8, one), out=(4, one))
    for name in ("xscvspdp", "xscvspdpn"):
        elements(name, 8, one, widen, "B", source=(4, one), out=(8, one))
    elements("xvcvdpsp", 4, two, narrow, "B", source=(8, two), out=(4, (0, 2)))
    elements("xvcvspdp", 8, two, widen, "B", source=(4, (0, 2)), out=(8, two))
    elements("xsrsp", 8, one, "local x:4 = float2float(b); local r:8 = float2float(x)", "B")
    # Half precision, in the low halves of the elements
    elements("xscvhpdp", 8, one, widen, "B", source=(2, (3,)), out=(8, one))
    elements("xscvdphp", 8, one, "local x:2 = float2float(b); local r:8 = zext(x)", "B")
    elements("xvcvhpsp", 4, four, narrow, "B", source=(2, (1, 3, 5, 7)), out=(4, four))
    elements("xvcvsphp", 4, four, "local x:2 = float2float(b); local r:4 = zext(x)", "B")
    # To integral values, in the way the instruction or FPSCR.RN says
    for prefix, x, n, lanes in FORMS:
        stem = f"{prefix}r{x}i"
        for suffix, mode in (("z", "1:1"), ("p", "2:1"), ("m", "3:1"), ("c", "(fp_rn0 << 1) | fp_rn1")):
            elements(stem + suffix, n, lanes, f"local r:{n} = round_to_integral(b, {mode})", "B")
        elements(stem, n, lanes, f"local r:{n} = 0; roundAway{'Double' if n == 8 else 'Single'}(r, b)", "B")


def fields():
    """The parts of a float."""
    for x, n, lanes in (("sp", 4, (0, 1, 2, 3)), ("dp", 8, (0, 1))):
        shift, fraction, exponent = FRACTION[n]
        exp = f"(b >> {shift}) & {exponent}"
        # The implicit bit of a normal number
        sig = f"local x:{n} = {exp}; local r:{n} = (b & {fraction}) | (zext((x != 0) & (x != {exponent})) << {shift})"
        elements(f"xvxexp{x}", n, lanes, f"local r:{n} = {exp}", "B")
        elements(f"xvxsig{x}", n, lanes, sig, "B")
        elements(f"xviexp{x}", n, lanes, f"local r:{n} = (a & ({SIGN[n]} | {fraction})) | ((b & {exponent}) << {shift})")
        if n == 8:
            first = f"local b:8 = {at('XB', 8, 0)};"
            VSX.add("xsxexpdp", f"{first} D = {exp};")
            VSX.add("xsxsigdp", f"{first} {sig}; D = r;")
            VSX.add("xsiexpdp", f"{at('XT', 8, 0)} = (A & ({SIGN[n]} | {fraction})) | ((B & {exponent}) << {shift});")
        # Data classes, from bit 0: -denormal, +denormal, -0, +0, -infinity, +infinity, NaN
        test = (f"local x:{n} = b & ~{SIGN[n]}; local y:1 = b s< 0; "
                f"local z:1 = ((x > {INFINITY[n]}) << 6) | ((x == {INFINITY[n]}) << (5 - y)) | ((x == 0) << (3 - y)) "
                f"| (((x != 0) & (x <= {fraction})) << (1 - y))")
        elements(f"xvtstdc{x}", n, lanes, f"{test}; local r:{n} = -zext((z & DBUILD) != 0)", "B")
        if n == 8:
            VSX.add("xststdcdp", f"""local b:8 = {at('XB', 8, 0)}; {test};
                CRFD = (y << 3) | (((z & DCMX) != 0) << 1);""", head=("BF2", "CRFD"))
            # A denormal is one of single precision, and bit 3 says that it is not a single at all
            single = test.replace(f"(x <= {fraction})", "(x < 0x3810000000000000:8)")
            VSX.add("xststdcsp", f"""local b:8 = {at('XB', 8, 0)}; {single};
                local narrow:4 = float2float(b);
                local again:8 = float2float(narrow);
                CRFD = (y << 3) | (((z & DCMX) != 0) << 1) | (!nan(b) & (b f!= again));""", head=("BF2", "CRFD"))
    quad = "0x8000000000000000:8"
    VSX.add("xsabsqp", f"vrD = vrB; {at('vrD', 8, 0)} = {at('vrB', 8, 0)} & ~{quad};")
    VSX.add("xsnabsqp", f"vrD = vrB; {at('vrD', 8, 0)} = {at('vrB', 8, 0)} | {quad};")
    VSX.add("xsnegqp", f"vrD = vrB; {at('vrD', 8, 0)} = {at('vrB', 8, 0)} ^ {quad};")
    VSX.add("xscpsgnqp", f"local top:8 = ({at('vrA', 8, 0)} & {quad}) | ({at('vrB', 8, 0)} & ~{quad}); vrD = vrB; {at('vrD', 8, 0)} = top;")


def moves():
    VSX.add("mfvsrd", "A = XSF;")
    VSX.add("mfvsrwz", "A = zext(XSF:4);")
    VSX.add("mfvsrld", f"A = {at('XS', 8, 1)};", head=("XSF", "XS"))
    VSX.add("mtvsrdd", f"XT = {joined(('RA_OR_ZERO', 'B'), 8)};",
            head=(r"XTF(.*?)\bA\b(.*)XTF(.*?)\bA\b", r"XT\1RA_OR_ZERO\2XT\3RA_OR_ZERO"))
    VSX.add("mtvsrws", "local value:4 = A:4; XT = lane_splat(value, 4:1);", head=("XTF", "XT"))
    VSX.add("xxsel", "XT = (XA & ~XC) | (XB & XC);")
    VSX.add("xxpermdi", "", variants=[
        ([(",DM", f",{dm}"), ("& DM &", f"& DM={dm} &")], f"""
            local high:8 = {at('XA', 8, dm >> 1)};
            local low:8 = {at('XB', 8, dm & 1)};
            XT = {joined(('high', 'low'), 8)};""") for dm in range(4)])
    for which, place in (("h", 0), ("l", 1)):
        VSX.add(f"xxmrg{which}w", f"local a:8 = {at('XA', 8, place)}; local b:8 = {at('XB', 8, place)}; XT = lane_interleave(b, a, 4:1);")
    VSX.add("xxspltw", "local value:16 = XB >> ((3 - UIM) * 32); XT = lane_splat(value:4, 4:1);")
    VSX.add("xxextractuw", f"local value:16 = XB >> ((12 - UIMB) * 8); local word:4 = value:4; XT = zext(word) << 64;")
    VSX.add("xxinsertw", f"""
        local value:4 = {at('XB', 4, 1)};
        local ones:4 = ~0;
        local shift:1 = (12 - UIMB) * 8;
        XT = (XT & ~(zext(ones) << shift)) | (zext(value) << shift);""")
    # Bytes 0 to 15 of the pair are XA's and the rest are XT's; a place outside a table gives zero
    for name, order in (("xxperm", "~XB"), ("xxpermr", "XB")):
        VSX.add(name, f"""
            local index:16 = {order} & {splat('0x1f', 1)};
            local other:16 = index ^ {splat('0x10', 1)};
            XT = lane_lookup(XT, index, 1:1) | lane_lookup(XA, other, 1:1);""")
    VSX.add("xxsldwi", "", variants=[
        ([(",SHW", f",{n}"), ("& SHW &", f"& SHW={n} &")], f"XT = (XA << {32 * n}) | (XB >> {128 - 32 * n});" if n else "XT = XA;")
        for n in range(4)])
    for x in "hwdq":
        VSX.add(f"xxbr{x}", reverse("XT", "XB", LETTER[x]))


def reverse(target, value, n):
    """The bytes of each element, the other way round."""
    lines = [f"local bytes:16 = {value};"]
    for m in (1, 2, 4, 8):
        if m < n:
            lines.append(f"bytes = lane_shl(bytes, {8 * m}:1, {2 * m}:1) | lane_shr_u(bytes, {8 * m}:1, {2 * m}:1);")
    return "\n".join(lines) + f"\n{target} = bytes;"


def storage():
    ea = "local ea:$(REGISTER_SIZE) = RA_OR_ZERO + B;"
    base = (r"\bA\b", "RA_OR_ZERO")

    def add(name, text, address=ea, head=base):
        VSX.add(name, f"{address}\n{text}", head=head)

    double, displaced = at("XT", 8, 0), "local ea:$(REGISTER_SIZE) = RA_OR_ZERO + (DSs << 2);"
    add("lxsdx", f"{double} = *:8 ea;")
    add("lxsspx", f"{double} = float2float(*:4 ea);")
    add("lxsiwax", f"{double} = sext(*:4 ea);")
    add("lxsiwzx", f"{double} = zext(*:4 ea);")
    add("lxsibzx", f"{double} = zext(*:1 ea);")
    add("lxsihzx", f"{double} = zext(*:2 ea);")
    add("lxsd", f"{at('vrD', 8, 0)} = *:8 ea;", displaced)
    add("lxssp", f"{at('vrD', 8, 0)} = float2float(*:4 ea);", displaced)
    add("lxvdsx", "local value:8 = *:8 ea; XT = lane_splat(value, 8:1);")
    add("lxvwsx", "local value:4 = *:4 ea; XT = lane_splat(value, 4:1);")
    for x, n in (("d", 8), ("w", 4)):
        parts = [f"value{i}" for i in range(16 // n)]
        loads = "\n".join(f"local {part}:{n} = *:{n} (ea + {n * i});" for i, part in enumerate(parts))
        big_endian, little_endian = '@if ENDIAN == "big"', "@else"
        add(f"lxv{x}{16 // n}x", f"{big_endian}\nXT = *:16 ea;\n{little_endian}\n{loads}\nXT = {joined(parts, n)};\n@endif")
    # Elements in storage order, each in the byte order of the machine
    big, little = '@if ENDIAN == "big"', "@else"
    add("lxvb16x", f"local value:16 = *:16 ea;\n{big}\nXT = value;\n{little}\n{reverse('XT', 'value', 16)}\n@endif")
    add("stxvb16x", f"{big}\n*:16 ea = XS;\n{little}\n{reverse('*:16 ea', 'XS', 16)}\n@endif")

    def halves(value):
        """A halfword at a time from the other end: reverse the bytes, then those of each halfword."""
        return reverse("bytes", value, 16) + "\nbytes = lane_shl(bytes, 8:1, 2:1) | lane_shr_u(bytes, 8:1, 2:1);"
    add("lxvh8x", f"local value:16 = *:16 ea;\n{big}\nXT = value;\n{little}\n{halves('value')}\nXT = bytes;\n@endif")
    add("stxvh8x", f"{big}\n*:16 ea = XS;\n{little}\n{halves('XS')}\n*:16 ea = bytes;\n@endif")
    add("stxvw4x", "\n".join(f"*:4 (ea + {4 * i}) = {at('XS', 4, i)};" for i in range(4)))
    add("stxsdx", f"*:8 ea = {double};")
    single = f"local value:8 = {at('XS', 8, 0)};"
    add("stxsspx", f"{single}\nlocal narrow:4 = float2float(value);\n*:4 ea = narrow;")
    add("stxsiwx", f"{single}\n*:4 ea = value:4;")
    add("stxsibx", f"{single}\n*:1 ea = value:1;")
    add("stxsihx", f"{single}\n*:2 ea = value:2;")
    add("stxsd", f"*:8 ea = {at('vrS', 8, 0)};", displaced)
    add("stxssp", f"local value:8 = {at('vrS', 8, 0)};\nlocal narrow:4 = float2float(value);\n*:4 ea = narrow;", displaced)


def fixed_point():
    # Divide extended: the dividend is the operand with as many zeros below it.
    for x, n in (("w", 4), ("d", 8)):
        for u, extend, divide in (("", "sext", "s/"), ("u", "zext", "/")):
            target = "TH" if x == "w" else "RT"
            value = "zext(quotient:4)" if x == "w" else "quotient:8"
            code = f"""
                local a:{n} = A{':4' if x == 'w' else ''};
                local b:{n} = B{':4' if x == 'w' else ''};
                local dividend:{2 * n} = {extend}(a) << {8 * n};
                local divisor:{2 * n} = {extend}(b);
                """
            overflow = f"""
                xer_ov = (b == 0) | ({extend}(quotient:{n}) != quotient);
                xer_so = xer_so | xer_ov;"""
            divided = f"local quotient:{2 * n} = dividend {divide} divisor;"
            for o in ("", "o"):
                for dot in ("", "."):
                    ISA.add(f"div{x}e{u}{o}{dot}", code + divided + (overflow if o else "") + f"\n{target} = {value};"
                            + (f"\ncr0flags({target});" if dot else ""))
    ISA.add("prtyd", "A = popcount(S & 0x0101010101010101) & 1;")
    ISA.add("prtyw", "local bits:8 = S & 0x0101010101010101; A = lane_popcount(bits, 4:1) & 0x100000001;")
    ISA.add("popcntb", "A = lane_popcount(S, 1:1);")
    ISA.add("popcntw", "A = lane_popcount(S, 4:1);")
    ISA.add("cmpb", "A = lane_eq(S, B, 1:1);", head=("S,A,B", "A,S,B"))
    ISA.add("bpermd", f"""
        local place:8 = {splat(7, 1)};
        place = lane_sub(place, lane_shr_u(S, 3:1, 1:1), 1:1);
        local bytes:8 = lane_lookup(B, place, 1:1);
        local shift:8 = S & 0x0707070707070707;
        bytes = lane_shlv(bytes, shift, 1:1);
        local bits:1 = lane_sign_mask(bytes, 1:1);
        A = zext(bits);""", hoisted=8)
    # A six in each digit that carried nothing out
    ISA.add("addg6s", """
        local sum:16 = zext(A) + zext(B);
        local carries:16 = (sum ^ zext(A) ^ zext(B)) >> 4;
        TH = (~carries:8 & 0x1111111111111111) * 6;""")
    for x, value, width in (("w", "S:4", 32), ("d", "S", 64)):
        for dot in ("", "."):
            ISA.add(f"cnttz{x}{dot}", f"local value:{width // 8} = {value}; A = popcount(~value & (value - 1));"
                    + ("\ncr0flags(A);" if dot else ""))
    ISA.add("setb", "D = zext((BFA2 & 4) != 0) | -zext((BFA2 & 8) != 0);", head=("BFA", "BFA2"))
    ISA.add("addpcis", "D = inst_next + sext(OFF16SH);")


def loads():
    base = (r"\bA\b", "RA_OR_ZERO")
    ea = "ea:$(REGISTER_SIZE) = RA_OR_ZERO + B;\n"
    swapped = lambda value: "\n".join(["local bytes:8 = " + value + ";"] + [
        f"bytes = lane_shl(bytes, {8 * m}:1, {2 * m}:1) | lane_shr_u(bytes, {8 * m}:1, {2 * m}:1);" for m in (1, 2, 4)])
    ISA.add("ldbrx", f"{ea}{swapped('*:8 ea')}\nD = bytes;", head=base)
    ISA.add("stdbrx", f"{ea}{swapped('S')}\n*:8 ea = bytes;")
    for x, n in (("b", 1), ("h", 2)):
        ISA.add(f"l{x}arx", f"{ea}RESERVE = 1;\nRESERVE_LENGTH = {n};\nRESERVE_ADDRESS = ea;\nRT = zext(*:{n} ea);", head=base)
        ISA.add(f"st{x}cx.", f"""{ea}
            local performed:1 = RESERVE;
            RESERVE = 0;
            cr0 = (performed << 1) | (xer_so & 1);
            if (performed == 0) goto inst_next;
            *:{n} ea = S:{n};""")
    ISA.add("lqarx", f"""{ea}
        RESERVE = 1;
        RESERVE_LENGTH = 16;
        RESERVE_ADDRESS = ea;
        local value:16 = *:16 ea;
        D = value(8);
        regp = value:8;""")
    ISA.add("stqcx.", f"""{ea}
        local performed:1 = RESERVE;
        RESERVE = 0;
        cr0 = (performed << 1) | (xer_so & 1);
        if (performed == 0) goto inst_next;
        *:16 ea = (zext(S) << 64) | zext(regp);""")
    for x, n in (("bz", 1), ("hz", 2), ("wz", 4), ("d", 8)):
        target = "TH" if x == "wz" else "RT"
        ISA.add(f"l{x}cix", f"{ea}{target} = {'*:8 ea' if n == 8 else f'zext(*:{n} ea)'};", head=base)
        ISA.add(f"st{x[0]}cix", f"{ea}*:{n} ea = S{'' if n == 8 else f':{n}'};", head=base)


def floats():
    for name, mode in (("friz", 1), ("frip", 2), ("frim", 3), ("frin", None)):
        for dot in ("", "."):
            value = f"round_to_integral(fB, {mode}:1)" if mode else "rounded"
            ISA.add(name + dot, ("local rounded:8 = 0;\nroundAwayDouble(rounded, fB);\n" if mode is None else "")
                    + f"fT = {value};\nsetFPRF(fT);\nsetSummaryFPSCR();" + ("\ncr1flags();" if dot else ""))
    ISA.add("fmrgew", "local a:4 = fA(4); local b:4 = fB(4); fT = (zext(a) << 32) | zext(b);")
    ISA.add("fmrgow", "local a:4 = fA:4; local b:4 = fB:4; fT = (zext(a) << 32) | zext(b);")
    for x, n, kind in (("d", 8, "UnsignedDoubleword"), ("w", 4, "UnsignedWord")):
        for z in ("", "z"):
            source = "fB" if z else "round_to_integral(fB, (fp_rn0 << 1) | fp_rn1)"
            CONVERT.add(f"fcti{x}u{z}", f"""
                local value:8 = {source};
                fp_vxsnan = fp_vxsnan | nan(fB);
                local result:{n} = 0;
                doubleTo{kind}(result, value);
                fT = {'result' if n == 8 else 'zext(result)'};
                build period;""")
    for name, macro, reads in (("ftdiv", "testDivide", "fA, fB"), ("ftsqrt", "testSquareRoot", "fB")):
        CONVERT.add(name, f"""
            local special:1 = 0;
            local general:1 = 0;
            {macro}Double(special, general, {reads});
            CRFD = 8 | (general << 2) | (special << 1);""")
    for name, extend, single in (("fcfidu", "zext", 0), ("fcfids", "sext", 1), ("fcfidus", "zext", 1)):
        value = f"local value:16 = {extend}(fB);\n"
        CONVERT.add(name, value + ("local narrow:4 = int2float(value);\nfT = float2float(narrow);" if single else "fT = int2float(value);")
                    + "\nsetFPRF(fT);\nbuild period;")


def main(directory):
    directory = Path(directory)
    lanes = directory / "ppc_lanes.sinc"
    text = lanes.read_text()
    if MARK[2:] in text:
        return
    lanes.write_text(text + macros())
    for family in (arithmetic, compares, conversions, fields, moves, storage, fixed_point, loads, floats):
        family()
    for name, bodies in (("vsx.sinc", VSX), ("ppc_isa.sinc", ISA), ("FPRC.sinc", CONVERT)):
        path = directory / name
        text, done = bodies.rewrite(path.read_text())
        assert done == bodies.names(), (name, sorted(bodies.names() - done))
        path.write_text(drop_unused_operations(text))
    for name, old, new in (
        ("ppc_common.sinc", "attach variables [ BFA BI_CR", "attach variables [ BFA BFA2 BI_CR"),
        ("ppc_instructions.sinc", "\tshiftCarry(S,SH);\n\tA = S s>> SH;\n}\n\n@endif", "\tshiftCarry(S,SH);\n\tA = S s>> SH;\n\tcr0flags(A);\n}\n\n@endif"),
    ):
        path = directory / name
        text = path.read_text()
        assert text.count(old) == 1, old
        path.write_text(text.replace(old, new))
    for endian in ("be", "le"):
        path = directory / f"ppc_64_{endian}.slaspec"
        text = path.read_text()
        old = '@include "altivec.sinc"\n@include "g2.sinc"\n'
        assert text.count(old) == 1
        text = text.replace(old, '@include "ppc_isa.sinc"\n@include "FPRC.sinc"\n' + old)
        text = text.replace('@define REGISTER_SIZE "8"\n', '@define IS_ISA "1"\n@define REGISTER_SIZE "8"\n')
        path.write_text(text)


if __name__ == "__main__":
    main(sys.argv[1])
