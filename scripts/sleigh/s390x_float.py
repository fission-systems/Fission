"""Binary floating point of s390x: rounding, conversion and the fused operations, scalar and vector."""
import re
from itertools import product

from s390x_bodies import BLOCK, condition

# A BFP format: the letters of its scalar and vector mnemonics, sign, one, half, and the magnitude from
# which every value is integral
FORMATS = {
    4: ("e", "sb", "0x80000000:4", "0x3f800000:4", "0x3f000000:4", "0x4b000000:4"),
    8: ("d", "db", "0x8000000000000000:8", "0x3ff0000000000000:8", "0x3fe0000000000000:8", "0x4330000000000000:8"),
}
# The least and the first too large value of a signed integer, by size of the float and of the integer
SIGNED = {
    (4, 4): ("0xcf000000", "0x4f000000"), (4, 8): ("0xdf000000", "0x5f000000"),
    (8, 4): ("0xc1e0000000000000", "0x41e0000000000000"), (8, 8): ("0xc3e0000000000000", "0x43e0000000000000"),
}
UNSIGNED = {(4, 4): "0x4f800000", (4, 8): "0x5f800000", (8, 4): "0x41f0000000000000", (8, 8): "0x43f0000000000000"}
HALFWAY = {4: "0x5f000000:4", 8: "0x43e0000000000000:8"}
METHODS = (0, 1, 3, 4, 5, 6, 7)


def rounded(n, method):
    """`x`, the float `y` rounded to an integral value by a rounding method (M3, or M5 of a vector)."""
    _, _, sign, one, half, integral = FORMATS[n]
    directed = {0: "fpc[0,3]", 4: "0:1", 5: "1:1"}
    if method in directed:
        return f"local mode:1 = {directed[method]}; local x:{n} = round_to_integral(y, mode);"
    if method in (6, 7):
        return f"local x:{n} = {'ceil' if method == 6 else 'floor'}(y);"
    # Nearest with ties away from zero, and to prepare for shorter precision: an inexact result is odd
    size = f"local size:{n} = abs(y); local whole:{n} = -zext(size f>= {integral}); local part:{n} = y & ~whole; \
        local toward:1 = 1; local cut:{n} = round_to_integral(part, toward);"
    if method == 1:
        step = f"local rest:{n} = part f- cut; rest = abs(rest); local step:{n} = {one} & -zext(rest f>= {half});"
    else:
        step = f"local low:8 = trunc(cut); local step:{n} = {one} & -zext((cut f!= part) & ((low & 1) == 0));"
    return f"{size} {step} step = step | (y & {sign}); local near:{n} = cut f+ step; local x:{n} = (near & ~whole) | (y & whole);"


def to_signed(source, target):
    low, high = (f"{limit}:{source}" for limit in SIGNED[source, target])
    bottom = 1 << 8 * target - 1
    return f"""local res:{target} = (trunc(x) & -zext((x f>= {low}) & (x f< {high})))
        | ({hex(bottom)}:{target} & -zext((x f< {low}) | nan(input))) | ({hex(bottom - 1)}:{target} & -zext(x f>= {high}));
        local special:1 = nan(input) | (x f< {low}) | (x f>= {high});"""


def to_unsigned(source, target):
    top = f"{UNSIGNED[source, target]}:{source}"
    special = f"local special:1 = nan(input) | (x f< 0:{source}) | (x f>= {top});"
    if target == 4:
        return f"""local wide:8 = trunc(x) & -zext((x f>= 0:{source}) & (x f< {top}));
            wide = wide | (0xffffffff:8 & -zext(x f>= {top})); local res:4 = wide:4; {special}"""
    middle = HALFWAY[source]
    return f"""local below:8 = trunc(x) & -zext((x f>= 0:{source}) & (x f< {middle}));
        local above:{source} = x & -zext(x f>= {middle}); local left:{source} = above f- ({middle} & -zext(x f>= {middle}));
        local high:8 = trunc(left) & -zext(left f< {middle}); high = high | (0x7fffffffffffffff:8 & -zext(left f>= {middle}));
        local res:8 = below | ((high | 0x8000000000000000:8) & -zext(x f>= {middle})); {special}"""


def converted(source, target, unsigned, method):
    """`r`, the integer from the float `input`, and `special` where the condition code is 3."""
    to_integer = to_unsigned if unsigned else to_signed
    return f"local y:{source} = input & -zext(!nan(input)); {rounded(source, method)} {to_integer(source, target)}"


def scalar_conversions(spec):
    code = condition("(input f== 0) & !special", "(input f< 0) & !special", "(input f> 0) & !special", "special")
    for (n, (x, *_)), (target, letter), unsigned in product(FORMATS.items(), ((4, "f"), (8, "g")), (False, True)):
        source = "b_fsF" if n == 4 else "b_fF"
        result = "b_rlE" if target == 4 else "b_rE"
        spec.split(f"c{'l' if unsigned else ''}{letter}{x}br", "b_nC", {
            method: f"local input:{n} = {source}; {converted(n, target, unsigned, method)} {code} {result} = res;" for method in METHODS})


def scalar_rounding(spec):
    for n, (x, *_) in FORMATS.items():
        s = "s" if n == 4 else ""
        spec.split(f"fi{x}br", "b_nC", {method: f"local y:{n} = b_f{s}F; {rounded(n, method)} b_f{s}E = x;" for method in METHODS})
        for op, name in (("add", "ma"), ("sub", "ms")):
            spec.add(f"{name}{x}br", f"b_f{s}C = fused_multiply_{op}(b_f{s}E, b_f{s}F, b_f{s}C);")


def scalar_fused_from_storage(spec):
    for (n, (x, *_)), (op, name) in product(FORMATS.items(), (("add", "ma"), ("sub", "ms"))):
        s = "s" if n == 4 else ""
        spec.add(f"{name}{x}b", f"local v:{n} = *:{n} Ac_28_16_x32; c_yf{s}12 = fused_multiply_{op}(c_yf{s}36, v, c_yf{s}12);")


def elements(n, code):
    """`code` for each element: it sets `res` from `a`, `b` and `c`."""
    used = [x for x in "abc" if re.search(rf"\b{x}\b", code)]
    names = {*used, *re.findall(r"\blocal (\w+):", code)}
    lines = [f"local all_{x}:{BLOCK} = {x.upper()};" for x in used]
    parts = []
    for i in range(BLOCK // n):
        lines += [f"local {x}_{i}:{n} = all_{x}({i * n});" for x in used]
        lines.append(re.sub(r"\b[a-z]\w*\b", lambda m: f"{m[0]}_{i}" if m[0] in names else m[0], code))
        parts.append(f"(zext(res_{i}) << {8 * n * i})" if i else "zext(res_0)")
    return f"{' '.join(lines)} D = {' | '.join(parts)};"


def one(code, n):
    """`code` for the leftmost element alone, in the registers of a `w` instruction."""
    used = [x for x in "abc" if re.search(rf"\b{x}\b", code)]
    return " ".join(f"local {x}:{n} = {x.upper()};" for x in used) + f" {code} D = res;"


def both(spec, name, n, code):
    spec.add(f"v{name}", elements(n, code))
    spec.add(f"w{name}", one(code, n))


def vector_fused(spec):
    for n, (_, z, sign, *_) in FORMATS.items():
        for op, name in (("add", "ma"), ("sub", "ms")):
            # The third operand before the second, as in the scalar forms: the order picks the NaN that is passed on
            fused = f"local res:{n} = fused_multiply_{op}(b, a, c);"
            both(spec, f"f{name}{z}", n, fused)
            # The sign of a NaN result stays (p. 24-43)
            both(spec, f"fn{name}{z}", n, f"{fused} res = res ^ ({sign} & -zext(!nan(res)));")


def vector_rounding(spec):
    for n, (_, z, *_) in FORMATS.items():
        from_float = "gdb" if n == 8 else "feb"
        families = {f"fi{z}": lambda method, n=n: f"local y:{n} = a; {rounded(n, method)} local res:{n} = x;"}
        for unsigned in (False, True):
            families[f"c{'l' if unsigned else ''}{from_float}"] = lambda method, n=n, u=unsigned: \
                f"local input:{n} = a; {converted(n, n, u, method)}"
        for name, code in families.items():
            spec.split(f"v{name}", "c_k20_23", {method: elements(n, code(method)) for method in METHODS})
            spec.split(f"w{name}", "c_k20_23", {method: one(code(method), n) for method in METHODS})


def vector_narrowing(spec):
    """Element 0 of each doubleword of the result. Rounding methods other than the current mode's stay user operations."""
    for method in (0, 4):
        spec.alternative("vledb", f"c_x20_23={method}", """local a:16 = A; local x1:8 = a(8); local x0:8 = a:8;
            local n1:4 = float2float(x1); local n0:4 = float2float(x0); D = (zext(n1) << 96) | (zext(n0) << 32);""")
        spec.alternative("wledb", f"c_x20_23={method}", "local x:8 = A; local res:4 = float2float(x); D = res;")


def signaling_compares(spec):
    """They differ from the quiet ones in the exceptions alone."""
    for (n, (_, z, *_)), (name, test) in product(FORMATS.items(), (("fke", "f=="), ("fkh", "f>"), ("fkhe", "f>="))):
        code = f"local res:{n} = -zext(a {test} b);"
        for s in ("", "s"):
            all_of = "local all:16 = D; " + condition("all == ~0", "(all != 0) && (all != ~0)", three="all == 0")
            spec.add(f"v{name}{z}{s}", elements(n, code) + (all_of if s else ""))
            holds = condition("res != 0", three="res == 0")
            spec.add(f"w{name}{z}{s}", one(code, n) + (holds if s else ""))


def extremum(n, maximum, kind):
    """The function that M6 selects of `a` and `b`: IEEE maxNum (8: of magnitudes), Java, C macro, C++, C fmax."""
    quiet = f"{hex(1 << (22 if n == 4 else 51))}:{n}"
    over, under = ("f>", "f<") if maximum else ("f<", "f>")
    if kind == 2:
        return f"local first:{n} = -zext(a {over} b); local res:{n} = (a & first) | (b & ~first);"
    if kind == 3:
        return f"local first:{n} = -zext(a {under} b); local res:{n} = (b & first) | (a & ~first);"
    order = f"local over:1 = a {over} b; local equal:1 = a f== b;"
    if kind == 8:
        order = f"local sa:{n} = abs(a); local sb:{n} = abs(b); local over:1 = (sa {over} sb) | ((sa f== sb) & (a {over} b)); local equal:1 = a f== b;"
    # Of two zeros the positive one is the larger
    number = f"""{order} local first:{n} = -zext(over); local same:{n} = -zext(equal);
        local res:{n} = (a & first) | ((a {'&' if maximum else '|'} b) & same) | (b & ~(first | same));
        local nana:{n} = -zext(nan(a)); local nanb:{n} = -zext(nan(b));"""
    if kind == 4:
        return f"{number} res = (res & ~(nana | nanb)) | (a & nanb) | (b & nana & ~nanb);"
    signals = f"local signala:{n} = nana & -zext((a & {quiet}) == 0); local signalb:{n} = nanb & -zext((b & {quiet}) == 0) & ~signala;"
    taken = "nana & ~signalb" if kind == 1 else "signala | (nana & nanb & ~signalb)"
    other = "signalb | (nanb & ~nana)" if kind == 1 else "signalb"
    result = f"""{number} {signals} local taken:{n} = {taken}; local other:{n} = {other};
        res = (res & ~(nana | nanb)) | ((a | {quiet}) & taken) | ((b | {quiet}) & other)"""
    if kind == 1:
        return f"{result};"
    return f"{result} | (b & nana & ~nanb & ~signala) | (a & nanb & ~nana & ~signalb);"


def extrema(spec):
    for (n, (_, z, *_)), (name, maximum) in product(FORMATS.items(), (("fmax", True), ("fmin", False))):
        for kind in (0, 1, 2, 3, 4, 8, 9, 10, 11, 12):
            size = "a = abs(a); b = abs(b); " if kind > 8 else ""
            code = size + extremum(n, maximum, kind if kind <= 8 else kind & 7)
            spec.alternative(f"v{name}{z}", f"c_x20_23={kind}", elements(n, code))
            spec.alternative(f"w{name}{z}", f"c_x20_23={kind}", one(code, n))




SCALAR = (scalar_conversions, scalar_rounding)
VECTOR = (vector_fused, vector_rounding, vector_narrowing, signaling_compares, extrema)
OTHER = (scalar_fused_from_storage,)
