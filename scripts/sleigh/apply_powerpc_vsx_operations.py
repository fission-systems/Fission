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
- The quad decimal instructions and `lfdp[x]`, `stfdp[x]` accepted an odd register where the manual
  has an even-odd pair, and `mfdcrx` a nonzero reserved field.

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
from collections import namedtuple
from itertools import product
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
    for n, name in ((4, "Single"), (8, "Double")):
        out += [rounding_macros(n, name), estimate_macros(n, name)]
        out += [extremum_macro(n, name, how) for how in EXTREMA]
    return "\n".join(out) + "\n"


def rounding_macros(n, name):
    half = {4: "0x3f000000:4", 8: "0x3fe0000000000000:8"}[n]
    sign = SIGN[n]
    return f"""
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
}}"""


def estimate_macros(n, name):
    shift, fraction, exponent = FRACTION[n]
    bias = int(exponent[2:exponent.index(":")], 16) // 2
    return f"""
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
}}"""


EXTREMA = (("Maximum", "a f< b", "(a & b & same)"), ("Minimum", "b f< a", "((a | b) & same)"))


def extremum_macro(n, name, how):
    which, compare, zeros = how
    quiet = QUIET[n]
    return f"""
# maxNum and minNum: a number over a quiet NaN, a signaling NaN over both, +0 above -0
macro number{which}{name}(d, a, b)
{{
	local signala:{n} = -zext(nan(a) & ((a & {quiet}) == 0));
	local signalb:{n} = -zext(nan(b) & ((b & {quiet}) == 0)) & ~signala;
	local second:{n} = -zext(({compare}) | (nan(a) & !nan(b)));
	local same:{n} = -zext(a f== b);
	local value:{n} = (b & second) | {zeros} | (a & ~(second | same));
	d = (value & ~(signala | signalb)) | (signala & (a | {quiet})) | (signalb & (b | {quiet}));
}}"""


def at(register, n, i):
    """Element `i` of `register`, from the most significant end."""
    return f"{register}[{128 - 8 * n * (i + 1)},{8 * n}]"


def renamed(code, i):
    """The statements of `code` with the names of element `i`."""
    code = re.sub(r"\b([abtrxyz])\b", rf"\1_{i}", code)
    return [line.strip() + ";" for line in code.split(";") if line.strip()]


def stores(size, places):
    """The statements that put `r_0`, `r_1`, ... in the elements `places` of XT."""
    if copied(size, places):
        name, size, places = "w", 8, [place // 2 for place in places]
    else:
        name = "r"
    results = [f"{name}_{i}" for i in range(len(places))]
    if size * len(places) == 16:
        return [f"XT = {joined(results, size)};"]
    return [f"{at('XT', size, place)} = {r};" for r, place in zip(results, places, strict=True)]


def copied(size, places):
    """Whether a word result leaves the other word of its doubleword: undefined in ISA 2.07, but a
    processor puts a copy there and compilers read it."""
    return size == 4 and len(places) < 4


def elements(name, shape, code, **options):
    """`code`, which makes `r` from `a`, `b` and `t`, on the elements of `shape`, a size and places.
    Every read comes before every write: the target may be a source. `reads` lists the registers
    read, and `source` is their shape where it is another."""
    size, places = options.get("source", shape)
    lines = []
    for i, place in enumerate(places):
        for r in options.get("reads", "AB"):
            lines.append(f"local {r.lower()}_{i}:{size} = {at('X' + r, size, place)};")
        lines += renamed(code, i)
        if copied(*shape):
            lines.append(f"local w_{i}:8 = (zext(r_{i}) << 32) | zext(r_{i});")
    VSX.add(name, "\n".join(lines + stores(*shape)) + "\n" + options.get("also", ""))


# A form of a float instruction: what is before and after its operation, and the elements it works on.
Form = namedtuple("Form", "prefix suffix shape")
ONE, TWO, FOUR = (0,), (0, 1), (0, 1, 2, 3)
SCALAR, DOUBLES, SINGLES = Form("xs", "dp", (8, ONE)), Form("xv", "dp", (8, TWO)), Form("xv", "sp", (4, FOUR))
FORMS = (SCALAR, DOUBLES, SINGLES)
NAME = {4: "Single", 8: "Double"}


def arithmetic():
    signs = (("add", "f+"), ("sub", "f-"), ("mul", "f*"), ("div", "f/"))
    for (op, sign), (prefix, x, shape) in product(signs, FORMS):
        elements(f"{prefix}{op}{x}", shape, f"local r:{shape[0]} = a {sign} b")
    for op, sign in signs:
        elements(f"xs{op}sp", SCALAR.shape, f"local x:4 = float2float(a {sign} b); local r:8 = float2float(x)")
    elements("xssqrtsp", SCALAR.shape, "local x:4 = float2float(sqrt(b)); local r:8 = float2float(x)", reads="B")


def signs():
    for prefix, x, shape in FORMS:
        n = shape[0]
        for op, value in (("sqrt", "sqrt(b)"), ("abs", "abs(b)"), ("nabs", f"b | {SIGN[n]}"), ("neg", "f- b")):
            elements(f"{prefix}{op}{x}", shape, f"local r:{n} = {value}", reads="B")
        elements(f"{prefix}cpsgn{x}", shape, f"local r:{n} = (a & {SIGN[n]}) | (b & ~{SIGN[n]})")


def extrema():
    for (prefix, x, shape), op in product(FORMS, ("Maximum", "Minimum")):
        n = shape[0]
        elements(f"{prefix}{op[:3].lower()}{x}", shape, f"local r:{n} = 0; number{op}{NAME[n]}(r, a, b)")
    # C's `a >= b ? a : b` and `a < b ? a : b`, and Java's, where the first NaN wins
    for op, first, compare, zeros in (("max", "a f>= b", "a f> b", "a & b"), ("min", "a f< b", "a f< b", "a | b")):
        elements(f"xs{op}cdp", SCALAR.shape, f"local x:8 = -zext({first}); local r:8 = (a & x) | (b & ~x)")
        elements(f"xs{op}jdp", SCALAR.shape, f"""local x:8 = -zext(({compare}) | nan(a)); local y:8 = -zext(a f== b);
            local r:8 = (a & x & ~y) | (b & ~x & ~y) | (({zeros}) & y)""")


def fused():
    # Type A adds the target, type M multiplies by it
    types = (("a", "a, b", "t"), ("m", "a, t", "b"))
    for (form, factors, addend), op in product(types, ("add", "sub")):
        value = f"fused_multiply_{op}({factors}, {addend})"
        for prefix, x, shape in FORMS:
            elements(f"{prefix}m{op}{form}{x}", shape, f"local r:{shape[0]} = {value}", reads="ABT")
        for _, x, (n, places) in (DOUBLES, SINGLES):
            elements(f"xvnm{op}{form}{x}", (n, places),
                     f"local x:{n} = {value}; local r:{n} = 0; negateNumber{NAME[n]}(r, x)", reads="ABT")
        for name, n, result in (
            (f"xsnm{op}{form}dp", 8, "f- x"),
            (f"xsm{op}{form}sp", 4, "float2float(x)"),
            (f"xsnm{op}{form}sp", 4, "f- float2float(x)"),
        ):
            elements(name, SCALAR.shape, f"local x:{n} = {value}; local r:8 = {result}", reads="ABT")


FIRST = f"local a:8 = {at('XA', 8, 0)};\nlocal b:8 = {at('XB', 8, 0)};\n"


def compares():
    unordered = "nan(a) | nan(b)"
    for name in ("xscmpudp", "xscmpodp"):
        VSX.add(name, f"{FIRST}CRFD = ((a f< b) << 3) | ((a f> b) << 2) | ((a f== b) << 1) | ({unordered});")
    VSX.add("xscmpexpdp", f"""{FIRST}
        local ea:8 = (a >> 52) & 0x7ff;
        local eb:8 = (b >> 52) & 0x7ff;
        local neither:1 = {unordered};
        CRFD = (((ea < eb) << 3) | ((ea > eb) << 2) | ((ea == eb) << 1)) * !neither | neither;""", head=("BF2", "CRFD"))


def compares_to_masks():
    for op, test in (("eq", "a f== b"), ("ge", "a f>= b"), ("gt", "a f> b"), ("ne", "a f!= b")):
        for _, x, shape in (DOUBLES, SINGLES):
            code = f"local r:{shape[0]} = -zext({test})"
            elements(f"xvcmp{op}{x}", shape, code)
            elements(f"xvcmp{op}{x}.", shape, code, also="vectorCompareRecord(XT);")
        # Both doublewords: the scalar compares give a mask
        VSX.add(f"xscmp{op}dp", f"{FIRST}local mask:8 = -zext({test});\nXT = zext(mask) << 64;")


def estimate_tests():
    tests = (("div", "testDivide", "AB"), ("sqrt", "testSquareRoot", "B"))
    for (prefix, x, (n, places)), (op, macro, reads) in product(FORMS, tests):
        lines = ["local special:1 = 0;", "local general:1 = 0;"]
        for i in places:
            operands = ", ".join(f"{r.lower()}_{i}" for r in reads)
            lines += [f"local {r.lower()}_{i}:{n} = {at('X' + r, n, i)};" for r in reads]
            lines.append(f"{macro}{NAME[n]}(special, general, {operands});")
        VSX.add(f"{prefix}t{op}{x}", "\n".join(lines) + "\nCRFD = 8 | (general << 2) | (special << 1);")


def to_integers():
    """A word result is in word 1 of the register, or in words 0 and 2; see `copied`."""
    kinds = (("s", "ds", "SignedDoubleword"), ("u", "ds", "UnsignedDoubleword"),
             ("s", "ws", "SignedWord"), ("u", "ws", "UnsignedWord"))
    for sign, suffix, kind in kinds:
        n = 8 if suffix == "ds" else 4
        scalar, doubles, singles = ((8, ONE), (8, TWO), (8, TWO)) if n == 8 else ((4, (1,)), (4, (0, 2)), (4, FOUR))
        code = f"local r:{n} = 0; doubleTo{kind}(r, b)"
        wide = f"local z:8 = float2float(b); local r:{n} = 0; doubleTo{kind}(r, z)"
        elements(f"xscvdp{sign}x{suffix}", scalar, code, reads="B", source=(8, ONE))
        elements(f"xvcvdp{sign}x{suffix}", doubles, code, reads="B", source=(8, TWO))
        elements(f"xvcvsp{sign}x{suffix}", singles, wide, reads="B", source=(4, (0, 2) if n == 8 else FOUR))


def from_integers():
    double, single = "local r:8 = int2float(x)", "local r:4 = int2float(x)"
    for sign, extend in (("s", "sext"), ("u", "zext")):
        x = f"local x:16 = {extend}(b); "
        elements(f"xscv{sign}xddp", (8, ONE), x + double, reads="B")
        elements(f"xscv{sign}xdsp", (8, ONE), x + "local y:4 = int2float(x); local r:8 = float2float(y)", reads="B")
        elements(f"xvcv{sign}xddp", (8, TWO), x + double, reads="B")
        elements(f"xvcv{sign}xdsp", (4, (0, 2)), x + single, reads="B", source=(8, TWO))
        elements(f"xvcv{sign}xwdp", (8, TWO), x + double, reads="B", source=(4, (0, 2)))
        elements(f"xvcv{sign}xwsp", (4, FOUR), x + single, reads="B")


def between_floats():
    narrow, widen = "local r:4 = float2float(b)", "local r:8 = float2float(b)"
    for signaling in ("", "n"):
        elements("xscvdpsp" + signaling, (4, ONE), narrow, reads="B", source=(8, ONE))
        elements("xscvspdp" + signaling, (8, ONE), widen, reads="B", source=(4, ONE))
    elements("xvcvdpsp", (4, (0, 2)), narrow, reads="B", source=(8, TWO))
    elements("xvcvspdp", (8, TWO), widen, reads="B", source=(4, (0, 2)))
    elements("xsrsp", (8, ONE), "local x:4 = float2float(b); local r:8 = float2float(x)", reads="B")
    # Half precision, in the low halves of the elements
    elements("xscvhpdp", (8, ONE), widen, reads="B", source=(2, (3,)))
    elements("xscvdphp", (8, ONE), "local x:2 = float2float(b); local r:8 = zext(x)", reads="B")
    elements("xvcvhpsp", (4, FOUR), narrow, reads="B", source=(2, (1, 3, 5, 7)))
    elements("xvcvsphp", (4, FOUR), "local x:2 = float2float(b); local r:4 = zext(x)", reads="B")


def to_integral():
    """In the way the instruction or FPSCR.RN says."""
    for prefix, x, shape in FORMS:
        n = shape[0]
        for suffix, mode in (("z", "1:1"), ("p", "2:1"), ("m", "3:1"), ("c", "(fp_rn0 << 1) | fp_rn1")):
            elements(f"{prefix}r{x}i{suffix}", shape, f"local r:{n} = round_to_integral(b, {mode})", reads="B")
        elements(f"{prefix}r{x}i", shape, f"local r:{n} = 0; roundAway{NAME[n]}(r, b)", reads="B")


def exponent_and_fraction(n):
    """The code for the two parts of `b`. The fraction has the implicit bit of a normal number."""
    shift, fraction, exponent = FRACTION[n]
    exp = f"(b >> {shift}) & {exponent}"
    hidden = f"(zext((x != 0) & (x != {exponent})) << {shift})"
    return f"local r:{n} = {exp}", f"local x:{n} = {exp}; local r:{n} = (b & {fraction}) | {hidden}"


def data_classes(n, denormal):
    """The class of `b` in `z`, from bit 0: -denormal, +denormal, -0, +0, -infinity, +infinity, NaN."""
    return (f"local x:{n} = b & ~{SIGN[n]}; local y:1 = b s< 0; "
            f"local z:1 = ((x > {INFINITY[n]}) << 6) | ((x == {INFINITY[n]}) << (5 - y)) | ((x == 0) << (3 - y)) "
            f"| (((x != 0) & {denormal}) << (1 - y))")


def assembled(n, a, b):
    """The sign and fraction of `a` with the exponent `b`."""
    shift, fraction, exponent = FRACTION[n]
    return f"({a} & ({SIGN[n]} | {fraction})) | (({b} & {exponent}) << {shift})"


def fields():
    """The parts of a float."""
    for _, x, shape in (DOUBLES, SINGLES):
        n = shape[0]
        exponent, significand = exponent_and_fraction(n)
        elements(f"xvxexp{x}", shape, exponent, reads="B")
        elements(f"xvxsig{x}", shape, significand, reads="B")
        elements(f"xviexp{x}", shape, f"local r:{n} = {assembled(n, 'a', 'b')}")
        test = data_classes(n, f"(x <= {FRACTION[n][1]})")
        elements(f"xvtstdc{x}", shape, f"{test}; local r:{n} = -zext((z & DBUILD) != 0)", reads="B")


def scalar_fields():
    first = f"local b:8 = {at('XB', 8, 0)};"
    exponent, significand = exponent_and_fraction(8)
    VSX.add("xsxexpdp", f"{first} {exponent.replace('local r:8', 'D')};")
    VSX.add("xsxsigdp", f"{first} {significand}; D = r;")
    VSX.add("xsiexpdp", f"{at('XT', 8, 0)} = {assembled(8, 'A', 'B')};")
    test = data_classes(8, f"(x <= {FRACTION[8][1]})")
    VSX.add("xststdcdp", f"""{first} {test};
        CRFD = (y << 3) | (((z & DCMX) != 0) << 1);""", head=("BF2", "CRFD"))
    # A denormal is one of single precision, and bit 3 says that it is not a single at all
    single = data_classes(8, "(x < 0x3810000000000000:8)")
    VSX.add("xststdcsp", f"""{first} {single};
        local narrow:4 = float2float(b);
        local again:8 = float2float(narrow);
        CRFD = (y << 3) | (((z & DCMX) != 0) << 1) | (!nan(b) & (b f!= again));""", head=("BF2", "CRFD"))


def quad_signs():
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
    VSX.add("xxextractuw", "local value:16 = XB >> ((12 - UIMB) * 8); local word:4 = value:4; XT = zext(word) << 64;")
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


def divide_extended(n, unsigned):
    """The dividend is the operand with as many zeros below it."""
    extend, divide = ("zext", "/") if unsigned else ("sext", "s/")
    low = ":4" if n == 4 else ""
    return f"""
        local a:{n} = A{low};
        local b:{n} = B{low};
        local dividend:{2 * n} = {extend}(a) << {8 * n};
        local divisor:{2 * n} = {extend}(b);
        local quotient:{2 * n} = dividend {divide} divisor;"""


def divisions():
    for (x, n, target, value), u in product((("w", 4, "TH", "zext(quotient:4)"), ("d", 8, "RT", "quotient:8")), ("", "u")):
        code, result = divide_extended(n, u), f"\n{target} = {value};"
        overflow = f"""
            xer_ov = (b == 0) | ({'zext' if u else 'sext'}(quotient:{n}) != quotient);
            xer_so = xer_so | xer_ov;"""
        for name, text in ((f"div{x}e{u}", code + result), (f"div{x}e{u}o", code + overflow + result)):
            ISA.add(name, text)
            ISA.add(name + ".", f"{text}\ncr0flags({target});")


def fixed_point():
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
    for x, n, value in (("w", 4, "S:4"), ("d", 8, "S")):
        code = f"local value:{n} = {value}; A = popcount(~value & (value - 1));"
        ISA.add(f"cnttz{x}", code)
        ISA.add(f"cnttz{x}.", code + "\ncr0flags(A);")
    ISA.add("setb", "D = zext((BFA2 & 4) != 0) | -zext((BFA2 & 8) != 0);", head=("BFA", "BFA2"))
    ISA.add("addpcis", "D = inst_next + sext(OFF16SH);")


BASE = (r"\bA\b", "RA_OR_ZERO")
INDEXED = "ea:$(REGISTER_SIZE) = RA_OR_ZERO + B;\n"


def swapped(value):
    """The bytes of a doubleword, the other way round, in `bytes`."""
    return "\n".join([f"local bytes:8 = {value};"] + [
        f"bytes = lane_shl(bytes, {8 * m}:1, {2 * m}:1) | lane_shr_u(bytes, {8 * m}:1, {2 * m}:1);" for m in (1, 2, 4)])


def loads():
    ISA.add("ldbrx", f"{INDEXED}{swapped('*:8 ea')}\nD = bytes;", head=BASE)
    ISA.add("stdbrx", f"{INDEXED}{swapped('S')}\n*:8 ea = bytes;")
    for x, n, target in (("bz", 1, "RT"), ("hz", 2, "RT"), ("wz", 4, "TH")):
        ISA.add(f"l{x}cix", f"{INDEXED}{target} = zext(*:{n} ea);", head=BASE)
        ISA.add(f"st{x[0]}cix", f"{INDEXED}*:{n} ea = S:{n};", head=BASE)
    ISA.add("ldcix", f"{INDEXED}RT = *:8 ea;", head=BASE)
    ISA.add("stdcix", f"{INDEXED}*:8 ea = S;", head=BASE)


def reservations():
    for x, n in (("b", 1), ("h", 2)):
        ISA.add(f"l{x}arx", f"{INDEXED}RESERVE = 1;\nRESERVE_LENGTH = {n};\nRESERVE_ADDRESS = ea;\nRT = zext(*:{n} ea);", head=BASE)
        ISA.add(f"st{x}cx.", f"""{INDEXED}
            local performed:1 = RESERVE;
            RESERVE = 0;
            cr0 = (performed << 1) | (xer_so & 1);
            if (performed == 0) goto inst_next;
            *:{n} ea = S:{n};""")
    ISA.add("lqarx", f"""{INDEXED}
        RESERVE = 1;
        RESERVE_LENGTH = 16;
        RESERVE_ADDRESS = ea;
        local value:16 = *:16 ea;
        D = value(8);
        regp = value:8;""")
    ISA.add("stqcx.", f"""{INDEXED}
        local performed:1 = RESERVE;
        RESERVE = 0;
        cr0 = (performed << 1) | (xer_so & 1);
        if (performed == 0) goto inst_next;
        *:16 ea = (zext(S) << 64) | zext(regp);""")


def floats():
    rounded = [(name, "", f"round_to_integral(fB, {mode}:1)") for name, mode in (("friz", 1), ("frip", 2), ("frim", 3))]
    away = "local rounded:8 = 0;\nroundAwayDouble(rounded, fB);\n"
    for name, before, value in (*rounded, ("frin", away, "rounded")):
        code = f"{before}fT = {value};\nsetFPRF(fT);\nsetSummaryFPSCR();"
        ISA.add(name, code)
        ISA.add(name + ".", code + "\ncr1flags();")
    ISA.add("fmrgew", "local a:4 = fA(4); local b:4 = fB(4); fT = (zext(a) << 32) | zext(b);")
    ISA.add("fmrgow", "local a:4 = fA:4; local b:4 = fB:4; fT = (zext(a) << 32) | zext(b);")


def float_conversions():
    kinds = (("d", 8, "UnsignedDoubleword", "result"), ("w", 4, "UnsignedWord", "zext(result)"))
    ways = (("", "round_to_integral(fB, (fp_rn0 << 1) | fp_rn1)"), ("z", "fB"))
    for (x, n, kind, result), (z, source) in product(kinds, ways):
        CONVERT.add(f"fcti{x}u{z}", f"""
            local value:8 = {source};
            fp_vxsnan = fp_vxsnan | nan(fB);
            local result:{n} = 0;
            doubleTo{kind}(result, value);
            fT = {result};
            build period;""")
    double = "fT = int2float(value);"
    single = "local narrow:4 = int2float(value);\nfT = float2float(narrow);"
    for name, extend, convert in (("fcfidu", "zext", double), ("fcfids", "sext", single), ("fcfidus", "zext", single)):
        CONVERT.add(name, f"local value:16 = {extend}(fB);\n{convert}\nsetFPRF(fT);\nbuild period;")
    for name, macro, reads in (("ftdiv", "testDivide", "fA, fB"), ("ftsqrt", "testSquareRoot", "fB")):
        CONVERT.add(name, f"""
            local special:1 = 0;
            local general:1 = 0;
            {macro}Double(special, general, {reads});
            CRFD = 8 | (general << 2) | (special << 1);""")


# The operands that are an even-odd pair of FPRs, FRTp, FRAp and FRBp in the manual: an odd number
# is an invalid form.
PAIRS = {
    "TAB": "daddq dsubq dmulq ddivq dquaq",
    "TA": "dscliq dscriq",
    "TB": "drrndq dquaiq drintxq drintnq drdpq ddedpdq denbcdq diexq",
    "AB": "dcmpoq dcmpuq dtstexq",
    "T": "dctqpq dcffixq lfdp lfdpx stfdp stfdpx",
    "A": "dtstdcq dtstdgq",
    "B": "dctfixq dxexq dtstsfq dtstsfiq",
}
LOWEST_BIT = {"T": "BIT_L=0", "A": "BIT_16=0", "B": "BIT_11=0"}


def even_pairs(text):
    for operands, names in PAIRS.items():
        even = "".join(f" & {LOWEST_BIT[operand]}" for operand in operands)
        for name in names.split():
            text, count = re.subn(rf"^(:{name}\.?\s[^{{\n]*?)(\s*\{{)", rf"\1{even}\2", text, flags=re.M)
            assert count in (1, 2), (name, count)
    return text.replace("XOP_1_9=259 & Rc=0 {", "XOP_1_9=259 & Rc=0 & BITS_11_15=0 {")


def edit(path, *replacements):
    text = path.read_text()
    for old, new in replacements:
        assert text.count(old) == 1, old
        text = text.replace(old, new)
    path.write_text(text)


FAMILIES = (
    arithmetic, signs, extrema, fused, compares, compares_to_masks, estimate_tests,
    to_integers, from_integers, between_floats, to_integral, fields, scalar_fields, quad_signs,
    moves, storage, divisions, fixed_point, loads, reservations, floats, float_conversions,
)


def main(directory):
    directory = Path(directory)
    lanes = directory / "ppc_lanes.sinc"
    text = lanes.read_text()
    if MARK[2:] in text:
        return
    lanes.write_text(text + macros())
    for family in FAMILIES:
        family()
    for name, bodies in (("vsx.sinc", VSX), ("ppc_isa.sinc", ISA), ("FPRC.sinc", CONVERT)):
        path = directory / name
        text, done = bodies.rewrite(path.read_text())
        assert done == bodies.names(), (name, sorted(bodies.names() - done))
        text = drop_unused_operations(text)
        path.write_text(even_pairs(text) if bodies is ISA else text)
    edit(directory / "ppc_common.sinc", ("attach variables [ BFA BI_CR", "attach variables [ BFA BFA2 BI_CR"))
    shift = "\tshiftCarry(S,SH);\n\tA = S s>> SH;\n"
    edit(directory / "ppc_instructions.sinc", (shift + "}\n\n@endif", shift + "\tcr0flags(A);\n}\n\n@endif"))
    includes = '@include "altivec.sinc"\n@include "g2.sinc"\n'
    size = '@define REGISTER_SIZE "8"\n'
    for endian in ("be", "le"):
        edit(directory / f"ppc_64_{endian}.slaspec",
             (includes, '@include "ppc_isa.sinc"\n@include "FPRC.sinc"\n' + includes),
             (size, '@define IS_ISA "1"\n' + size))


if __name__ == "__main__":
    main(sys.argv[1])
