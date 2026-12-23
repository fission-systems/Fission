"""LSX and LASX floating point, element by element, and the macros the scalar instructions share."""
from itertools import product

from loongarch_bodies import BLOCK

FORMATS = {"s": 4, "d": 8}
NAME = {4: "Single", 8: "Double"}
HIDDEN = {4: (23, 127, 0x7f800000, 0x400000), 8: (52, 1023, 0x7ff0000000000000, 0x8000000000000)}
# The limits of a signed word and doubleword, in each format
LIMIT = {(4, 4): (0xcf000000, 0x4f000000), (8, 4): (0xc1e0000000000000, 0x41e0000000000000),
         (4, 8): (0xdf000000, 0x5f000000), (8, 8): (0xc3e0000000000000, 0x43e0000000000000)}
DYNAMIC = "fcsr[8,2]"
ROUNDINGS = (("", DYNAMIC), ("rne", "0:1"), ("rz", "1:1"), ("rp", "2:1"), ("rm", "3:1"))

# False for unordered operands unless there is a `u`
CONDITIONS = {
    "af": "0", "lt": "j f< k", "eq": "j f== k", "le": "j f<= k", "un": "nan(j) | nan(k)", "ne": "(j f< k) | (k f< j)",
    "or": "!(nan(j) | nan(k))", "ult": "!(k f<= j)", "ueq": "!((j f< k) | (k f< j))", "ule": "!(k f< j)", "une": "!(j f== k)",
}


def macros():
    return "\n# Fission: floating point that p-code has no operator for" + "".join(
        extremum(n, "Maximum", "{0} f< {1}", "a & b") + extremum(n, "Minimum", "{1} f< {0}", "a | b") + classify(n) + logarithm(n)
        for n in (4, 8))


def extremum(n, name, second_wins, zeros):
    quiet = f"{hex(HIDDEN[n][3])}:{n}"
    kind = NAME[n]
    return f"""
# {name[:3].lower()}Num: a number over a quiet NaN, a signaling NaN over both, zeros by their sign
macro number{name}{kind}(d, a, b) {{
	local signala:{n} = -zext(nan(a) & ((a & {quiet}) == 0));
	local signalb:{n} = -zext(nan(b) & ((b & {quiet}) == 0)) & ~signala;
	local signals:{n} = signala | signalb;
	local nana:{n} = -zext(nan(a)) & ~signals;
	local nanb:{n} = -zext(nan(b)) & ~(signals | nana);
	local usesb:{n} = signalb | (nana & -zext(!nan(b))) | -zext({second_wins.format('a', 'b')});
	usesb = usesb & ~(signala | nanb);
	local same:{n} = -zext(a f== b);
	d = (b & usesb) | (a & ~(usesb | same)) | (({zeros}) & same) | (signals & {quiet});
}}
# The same by magnitude; equal magnitudes and NaNs as above
macro magnitude{name}{kind}(d, a, b) {{
	local sizea:{n} = abs(a);
	local sizeb:{n} = abs(b);
	local first:{n} = -zext({second_wins.format('sizeb', 'sizea')});
	local second:{n} = -zext({second_wins.format('sizea', 'sizeb')});
	local tied:{n} = 0;
	number{name}{kind}(tied, a, b);
	d = (a & first) | (b & second) | (tied & ~(first | second));
}}"""


def classify(n):
    _, _, infinity, quiet = HIDDEN[n]
    below_sign = f"{hex((1 << 8 * n - 1) - 1)}:{n}"
    return f"""
# Bits 0 to 9: signaling NaN, quiet NaN, then infinity, normal, subnormal and zero, negative and positive
macro floatClass{NAME[n]}(d, x) {{
	local size:{n} = x & {below_sign};
	local quiet:{n} = zext(nan(x)) & zext((x & {hex(quiet)}:{n}) != 0);
	local kind:{n} = zext(size == {hex(infinity)}:{n}) << 2;
	kind = kind | (zext((size >= {hex(quiet * 2)}:{n}) & (size < {hex(infinity)}:{n})) << 3);
	kind = kind | (zext((size != 0) & (size < {hex(quiet * 2)}:{n})) << 4);
	kind = kind | (zext(size == 0) << 5);
	local shift:1 = (x s>= 0) * 4;
	d = (kind << shift) | (quiet << 1) | (zext(nan(x)) & ~quiet);
}}"""


def logarithm(n):
    bits, bias, infinity, quiet = HIDDEN[n]
    return f"""
# logB of IEEE 754-2008: the exponent of the magnitude, as a float
macro floatExponent{NAME[n]}(d, x) {{
	local size:{n} = abs(x);
	local zeros:{n} = lane_clz(size, {n}:1);
	local small:{n} = -zext(size < {hex(quiet * 2)}:{n});
	local exponent:{n} = ((size >> {bits}) & ~small) | (({8 * n - bits} - zeros) & small);
	exponent = exponent - {bias};
	local value:{n} = int2float(exponent);
	local special:{n} = -zext((size == 0) | (size >= {hex(infinity)}:{n}));
	local other:{n} = size | {hex(infinity)}:{n} | (zext(size == 0) << {8 * n - 1}) | (zext(nan(x)) * {hex(quiet)}:{n}) | (x & -zext(nan(x)));
	d = (value & ~special) | (other & special);
}}"""


def arithmetic(v):
    one = "local one:4 = 1; "
    for x, n in FORMATS.items():
        for op, sign in (("add", "f+"), ("sub", "f-"), ("mul", "f*"), ("div", "f/")):
            v.add_elements(f"f{op}.{x}", n, f"local r:{n} = j {sign} k;")
        v.add_elements(f"fsqrt.{x}", n, f"local r:{n} = sqrt(j);")
        v.add_elements(f"frecip.{x}", n, f"{one}local unit:{n} = int2float(one); local r:{n} = unit f/ j;")
        v.add_elements(f"frsqrt.{x}", n, f"{one}local unit:{n} = int2float(one); local root:{n} = sqrt(j); local r:{n} = unit f/ root;")
        for op in ("add", "sub"):
            fused = f"local r:{n} = fused_multiply_{op}(j, k, a);"
            v.add_elements(f"fm{op}.{x}", n, fused)
            v.add_elements(f"fnm{op}.{x}", n, f"{fused} r = f- r;")
        for name, macro in (("fmax", "numberMaximum"), ("fmin", "numberMinimum"), ("fmaxa", "magnitudeMaximum"), ("fmina", "magnitudeMinimum")):
            v.add_elements(f"{name}.{x}", n, f"local r:{n} = 0; {macro}{NAME[n]}(r, j, k);")
        for name, macro in (("fclass", "floatClass"), ("flogb", "floatExponent")):
            v.add_elements(f"{name}.{x}", n, f"local r:{n} = 0; {macro}{NAME[n]}(r, j);")


def compares(v):
    # The quiet and the signaling comparison differ in FCSR only.
    for (x, n), kind, (name, test) in product(FORMATS.items(), "cs", CONDITIONS.items()):
        code = f"local r:{n} = 0;" if test == "0" else f"local r:{n} = -zext({test});"
        v.add_elements(f"fcmp.{kind}{name}.{x}", n, code)


def to_integral(v):
    for (x, n), (suffix, mode) in product(FORMATS.items(), ROUNDINGS):
        v.add_elements(f"frint{suffix}.{x}", n, f"local mode:1 = {mode}; local r:{n} = round_to_integral(j, mode);")


def to_signed(source, target):
    """`r` from the integral `x`: the nearest value in range, and 0 for a NaN."""
    low, high = (f"{hex(limit)}:{source}" for limit in LIMIT[source, target])
    bottom = 1 << 8 * target - 1
    return f"""local r:{target} = (trunc(x) & -zext((x f>= {low}) & (x f< {high})))
        | ({hex(bottom)}:{target} & -zext(x f< {low})) | ({hex(bottom - 1)}:{target} & -zext(x f>= {high}));"""


def to_unsigned(n):
    if n == 4:
        return """local wide:8 = trunc(x) & -zext((x f>= 0:4) & (x f< 0x4f800000:4));
            wide = wide | (0xffffffff:8 & -zext(x f>= 0x4f800000:4)); local r:4 = wide:4;"""
    top = "0x43e0000000000000:8"
    return f"""local low:8 = trunc(x) & -zext((x f>= 0:8) & (x f< {top}));
        local above:8 = x & -zext(x f>= {top}); local rest:8 = above f- ({top} & -zext(x f>= {top}));
        local high:8 = trunc(rest) & -zext((rest f>= 0:8) & (rest f< {top}));
        high = high | (0x7fffffffffffffff:8 & -zext(rest f>= {top}));
        local r:8 = low | ((high | 0x8000000000000000:8) & -zext(x f>= {top}));"""


def integral(n, mode):
    """`x`, the source rounded. A NaN becomes 0 first: the result of its conversion."""
    return f"local number:{n} = y & -zext(!nan(y)); local mode:1 = {mode}; local x:{n} = round_to_integral(number, mode);"


def narrow(size):
    """Each half of `D` from the elements of `size` bytes of `K`, then those of `J`."""
    per_half = BLOCK // size

    def source(i):
        half, at = divmod(i, 2 * per_half)
        return ("K" if at < per_half else "J", half * BLOCK + at % per_half * size, size)
    return {"y": source}


def half_of(size, high):
    """The elements of `size` bytes in the low or the high doubleword of each half of `J`."""
    per_half = 8 // size

    def source(i):
        half, at = divmod(i, per_half)
        return ("J", half * BLOCK + (8 if high else 0) + at * size, size)
    return {"y": source}


def same(size):
    return {"y": lambda i: ("J", i * size, size)}


def to_integers(v):
    for suffix, mode in ROUNDINGS:
        v.add_elements(f"ftint{suffix}.w.s", 4, integral(4, mode) + to_signed(4, 4), same(4))
        v.add_elements(f"ftint{suffix}.l.d", 8, integral(8, mode) + to_signed(8, 8), same(8))
        v.add_elements(f"ftint{suffix}.w.d", 4, integral(8, mode) + to_signed(8, 4), narrow(8))
        for which, high in (("l", False), ("h", True)):
            v.add_elements(f"ftint{suffix}{which}.l.s", 8, integral(4, mode) + to_signed(4, 8), half_of(4, high))
    for suffix, mode in (("", DYNAMIC), ("rz", "1:1")):
        v.add_elements(f"ftint{suffix}.wu.s", 4, integral(4, mode) + to_unsigned(4), same(4))
        v.add_elements(f"ftint{suffix}.lu.d", 8, integral(8, mode) + to_unsigned(8), same(8))


def from_integers(v):
    for (x, y), n in product((("s", "w"), ("d", "l")), (4, 8)):
        if n == FORMATS[x]:
            v.add_elements(f"ffint.{x}.{y}", n, f"local r:{n} = int2float(y);", same(n))
            v.add_elements(f"ffint.{x}.{y}u", n, f"local wide:16 = zext(y); local r:{n} = int2float(wide);", same(n))
    v.add_elements("ffint.s.l", 4, "local r:4 = int2float(y);", narrow(8))
    for which, high in (("l", False), ("h", True)):
        v.add_elements(f"ffint{which}.d.w", 8, "local r:8 = int2float(y);", half_of(4, high))


def between_formats(v):
    for name, n in (("h.s", 2), ("s.d", 4)):
        v.add_elements(f"fcvt.{name}", n, f"local r:{n} = float2float(y);", narrow(2 * n))
    for (name, n), (which, high) in product((("s.h", 4), ("d.s", 8)), (("l", False), ("h", True))):
        v.add_elements(f"fcvt{which}.{name}", n, f"local r:{n} = float2float(y);", half_of(n // 2, high))


FAMILIES = (arithmetic, compares, to_integral, to_integers, from_integers, between_formats)
