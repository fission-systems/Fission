"""LSX and LASX integer arithmetic, shifts and bit operations."""
from itertools import product
from typing import NamedTuple

from loongarch_bodies import LANE, lane, splat

SIGNS = (("", "s", "sext"), ("u", "u", "zext"))
WIDER = {"b": "h", "h": "w", "w": "d", "d": "q"}


def sizes():
    """Each lane size, with and without `u`."""
    return [(x + u, LANE[x], s, extend) for x, (u, s, extend) in product("bhwd", SIGNS)]


def sums(v):
    for op, x in product(("add", "sub"), "bhwd"):
        v.add(f"{op}.{x}", f"D = {lane(op, 'J', 'K', n=LANE[x])};")
        v.add(f"{op}i.{x}u", f"local i:{LANE[x]} = imm10_5; D = {lane(op, 'J', splat('i', LANE[x]), n=LANE[x])};")
    for op in ("add", "sub"):
        v.add(f"{op}.q", f"D = {lane(op, 'J', 'K', n=16)};")
    for x in "bhwd":
        n = LANE[x]
        v.add(f"neg.{x}", f"local none:V = 0; D = {lane('sub', 'none', 'J', n=n)};")
        v.add(f"adda.{x}", f"{magnitude('j', 'J', n)} {magnitude('k', 'K', n)} D = {lane('add', 'j', 'k', n=n)};")
        v.add(f"signcov.{x}", f"""
            local none:V = 0;
            local negative:V = {lane('lt_s', 'J', 'none', n=n)};
            local flipped:V = K ^ negative;
            D = {lane('sub', 'flipped', 'negative', n=n)} & ~{lane('eq', 'J', 'none', n=n)};""")


def magnitude(name, register, n):
    return f"local {name}0:V = 0; {name}0 = {lane('sub', name + '0', register, n=n)}; local {name}:V = {lane('max_s', register, name + '0', n=n)};"


def widened(extend, n):
    return f"local j:VV = {lane(extend, 'J', n=n)}; local k:VV = {lane(extend, 'K', n=n)};"


def wide_sums(v):
    """Sums that need one bit more than the lane."""
    for (x, n, s, extend), op in product(sizes(), ("add", "sub")):
        # An unsigned difference is negative in the wide lane: saturate it as signed.
        saturate = "sat_s" if s == "s" else "sat_su"
        v.add(f"s{op}.{x}", f"{widened(extend, n)} local wide:VV = {lane(op, 'j', 'k', n=2 * n)}; D = {lane(saturate, 'wide', n=2 * n)};")
    for (x, n, s, extend), (name, round_up) in product(sizes(), (("avg", ""), ("avgr", "sum = lane_add(sum, one, {0}:1);"))):
        v.add(f"{name}.{x}", f"""
            {widened(extend, n)}
            local sum:VV = {lane('add', 'j', 'k', n=2 * n)};
            {f"local one:VV = {splat(1, 2 * n)};" if round_up else ""} {round_up.format(2 * n)}
            sum = {lane('shr_' + s, 'sum', '1:1', n=2 * n)};
            D = {lane('trunc', 'sum', n=2 * n)};""")
    for x, n, s, extend in sizes():
        v.add(f"muh.{x}", f"""
            {widened(extend, n)}
            local wide:VV = {lane('mul', 'j', 'k', n=2 * n)};
            wide = {lane('shr_u', 'wide', f'{8 * n}:1', n=2 * n)};
            D = {lane('trunc', 'wide', n=2 * n)};""")


def extrema(v):
    for (x, n, s, _), op in product(sizes(), ("max", "min")):
        v.add(f"{op}.{x}", f"D = {lane(f'{op}_{s}', 'J', 'K', n=n)};")
        v.add(f"{op}i.{x}", f"local i:{n} = {immediate(s)}; D = {lane(f'{op}_{s}', 'J', splat('i', n), n=n)};")
    for x, n, s, _ in sizes():
        v.add(f"absd.{x}", f"local high:V = {lane('max_' + s, 'J', 'K', n=n)}; local low:V = {lane('min_' + s, 'J', 'K', n=n)}; D = {lane('sub', 'high', 'low', n=n)};")


def immediate(s):
    return "simm10_5" if s == "s" else "imm10_5"


def compares(v):
    for x in "bhwd":
        n = LANE[x]
        v.add(f"seq.{x}", f"D = {lane('eq', 'J', 'K', n=n)};")
        v.add(f"seqi.{x}", f"local i:{n} = simm10_5; D = {lane('eq', 'J', splat('i', n), n=n)};")
    for x, n, s, _ in sizes():
        v.add(f"slt.{x}", f"D = {lane('lt_' + s, 'J', 'K', n=n)};")
        v.add(f"sle.{x}", f"D = ~{lane('lt_' + s, 'K', 'J', n=n)};")
        value = f"local i:{n} = {immediate(s)}; local k:V = {splat('i', n)};"
        v.add(f"slti.{x}", f"{value} D = {lane('lt_' + s, 'J', 'k', n=n)};")
        v.add(f"slei.{x}", f"{value} D = ~{lane('lt_' + s, 'k', 'J', n=n)};")


def by_halves(v):
    """The even or the odd lanes of the operands, made twice as wide."""
    kinds = [(f"{x}{u}", extend, extend, x) for x, (u, _, extend) in product("bhwd", SIGNS)]
    mixed = [(f"{x}u.{x}", "zext", "sext", x) for x in "bhwd"]
    for (name, j, k, x), which in product(kinds + mixed, (("ev", "even"), ("od", "odd"))):
        n, suffix, picked = LANE[x], f"w{which[0]}.{WIDER[x]}.{name}", halves((j, which[1]), (k, which[1]), LANE[x])
        for op in ("add", "sub", "mul"):
            if op != "sub" or "." not in name:
                v.add(op + suffix, f"{picked} D = {lane(op, 'j', 'k', n=2 * n)};")
        v.add("madd" + suffix, f"{picked} local product:V = {lane('mul', 'j', 'k', n=2 * n)}; D = {lane('add', 'D', 'product', n=2 * n)};")
    for (u, _, extend), x, op in product(SIGNS, "bhwd", ("add", "sub")):
        v.add(f"h{op}w.{WIDER[x]}{u}.{x}{u}", f"{halves((extend, 'odd'), (extend, 'even'), LANE[x])} D = {lane(op, 'j', 'k', n=2 * LANE[x])};")


def halves(j, k, n):
    """Each operand is (how to extend, which elements)."""
    return f"""local halfj:H = {lane(j[1], 'J', n=n)}; local halfk:H = {lane(k[1], 'K', n=n)};
        local j:V = {lane(j[0], 'halfj', n=n)}; local k:V = {lane(k[0], 'halfk', n=n)};"""


def products(v):
    for x in "bhwd":
        n = LANE[x]
        v.add(f"mul.{x}", f"D = {lane('mul', 'J', 'K', n=n)};")
        for op in ("add", "sub"):
            v.add(f"m{op}.{x}", f"local product:V = {lane('mul', 'J', 'K', n=n)}; D = {lane(op, 'D', 'product', n=n)};")
    for x, n, s, _ in sizes():
        v.add(f"div.{x}", f"D = {lane('div_' + s, 'J', 'K', n=n)};")
        v.add(f"mod.{x}", f"""
            local none:V = 0;
            local quotient:V = {lane('div_' + s, 'J', 'K', n=n)};
            local product:V = {lane('mul', 'quotient', 'K', n=n)};
            D = {lane('sub', 'J', 'product', n=n)} & ~{lane('eq', 'K', 'none', n=n)};""")


class Shift(NamedTuple):
    """Right shifts of lanes of `n` bytes by `count`: a register of counts if `each`, else a byte."""
    kind: str
    n: int
    each: bool = False
    at: str = ""  # the suffix of its temporaries

    def plain(self, x):
        """`wide`, `x` shifted."""
        v = "v" if self.each else ""
        return f"local wide{self.at}:V = {lane(f'shr{v}_{self.kind}', x, 'count', n=self.n)};"

    def rounded(self, x):
        """The same plus the last bit shifted out. A count of zero makes the count of that bit too
        large, so it is zero."""
        n, at = self.n, self.at
        if self.each:
            op, before = "shrv_u", f"before{at}:V = {lane('sub', 'count', splat(1, n), n=n)}"
        else:
            op, before = "shr_u", f"before{at}:1 = count - 1"
        return f"""{self.plain(x)}
            local {before};
            local out{at}:V = {lane(op, x, f'before{at}', n=n)} & {splat(1, n)};
            wide{at} = {lane('add', f'wide{at}', f'out{at}', n=n)};"""


def shifts(v):
    for x, (name, op) in product("bhwd", (("sll", "shl"), ("srl", "shr_u"), ("sra", "shr_s"))):
        n = LANE[x]
        each = op.replace("shl", "shlv").replace("shr", "shrv")
        v.add(f"{name}.{x}", f"{counts(n)} D = {lane(each, 'J', 'count', n=n)};")
        v.add(f"{name}i.{x}", f"{count(n)} D = {lane(op, 'J', 'count', n=n)};")
        if name != "sll":
            v.add(f"{name}r.{x}", f"{counts(n)} {Shift(op[-1], n, each=True).rounded('J')} D = wide;")
            v.add(f"{name}ri.{x}", f"{count(n)} {Shift(op[-1], n).rounded('J')} D = wide;")
    for x in "bhwd":
        n = LANE[x]
        v.add(f"rotr.{x}", f"""{counts(n)}
            local back:V = {lane('sub', splat(8 * n, n), 'count', n=n)};
            D = {lane('shrv_u', 'J', 'count', n=n)} | {lane('shlv', 'J', 'back', n=n)};""")
        v.add(f"rotri.{x}", f"{count(n)} local back:1 = {8 * n} - count; D = {lane('shr_u', 'J', 'count', n=n)} | {lane('shl', 'J', 'back', n=n)};")
    for x, (u, _, extend) in product("bhw", SIGNS):
        n = LANE[x]
        v.add(f"sllwil.{WIDER[x]}{u}.{x}{u}", f"""{count(n)}
            local half:H = {lane('even', 'J', n=8)};
            local wide:V = {lane(extend, 'half', n=n)};
            D = {lane('shl', 'wide', 'count', n=2 * n)};""")


def counts(n):
    return f"local count:V = K & {splat(8 * n - 1, n)};"


def count(n):
    bits = {1: 3, 2: 4, 4: 5, 8: 6, 16: 7}[n]
    return f"local count:1 = imm10_{bits};"


NARROWING = (("srl", "u", "", "trunc"), ("sra", "s", "", "trunc"), ("ssrl", "u", "", "sat_u"),
             ("ssra", "s", "", "sat_s"), ("ssrl", "u", "u", "sat_u"), ("ssra", "s", "u", "sat_su"))


def narrowed(way, r, shift, source):
    """`half`: `source` shifted right, then made narrow."""
    name, _, u, narrow = way
    n, at = shift.n, shift.at
    # A logical shift saturated to a signed lane is no lane operation: limit it first.
    top = splat(hex((1 << 4 * n - 1) - 1), n)
    clamp = f"wide{at} = {lane('min_u', f'wide{at}', top, n=n)};" if (name, u) == ("ssrl", "") else ""
    shifted = shift.rounded(source) if r else shift.plain(source)
    return f"{shifted} {clamp} local half{at}:H = {lane(narrow, f'wide{at}', n=n)};"


def narrowing_shifts(v):
    for way, x, r in product(NARROWING, "bhwd", ("", "r")):
        w = 2 * LANE[x]
        name, suffix = way[0] + r, f"{x}{way[2]}.{WIDER[x]}"
        if x != "d":
            v.add(f"{name}n.{suffix}", f"""{counts(w)}
                {narrowed(way, r, Shift(way[1], w, each=True), 'J')}
                D = {lane('zext', 'half', n=8)};""")
        v.add(f"{name}ni.{suffix}", f"""{count(w)}
            {narrowed(way, r, Shift(way[1], w, at='0'), 'J')}
            {narrowed(way, r, Shift(way[1], w, at='1'), 'D')}
            D = {lane('interleave', 'half0', 'half1', n=8)};""")


def saturations(v):
    for x, n, s, _ in sizes():
        if s == "u":
            code = f"local top:{n} = (2 << count) - 1; D = {lane('min_u', 'J', splat('top', n), n=n)};"
        else:
            code = f"""local top:{n} = (1 << count) - 1; local bottom:{n} = ~top;
                local low:V = {lane('min_s', 'J', splat('top', n), n=n)};
                D = {lane('max_s', 'low', splat('bottom', n), n=n)};"""
        v.add(f"sat.{x}", f"{count(n)} {code}")


def bits(v):
    for x, (name, change) in product("bhwd", (("clr", "J & ~bit"), ("set", "J | bit"), ("rev", "J ^ bit"))):
        n = LANE[x]
        v.add(f"bit{name}.{x}", f"{counts(n)} local bit:V = {lane('shlv', splat(1, n), 'count', n=n)}; D = {change};")
        v.add(f"bit{name}i.{x}", f"{count(n)} local bit:V = {lane('shl', splat(1, n), 'count', n=n)}; D = {change};")
    for x in "bhwd":
        n = LANE[x]
        v.add(f"clz.{x}", f"D = {lane('clz', 'J', n=n)};")
        v.add(f"clo.{x}", f"D = {lane('clz', '~J', n=n)};")
        v.add(f"pcnt.{x}", f"D = {lane('popcount', 'J', n=n)};")


def logic(v):
    for name, value in (("and", "J & {}"), ("or", "J | {}"), ("xor", "J ^ {}"), ("nor", "~(J | {})")):
        v.add(f"{name}.v", f"D = {value.format('K')};")
        v.add(f"{name}i.b", f"local i:1 = imm10_8; local k:V = {splat('i', 1)}; D = {value.format('k')};")
    v.add("andn.v", "D = ~J & K;")
    v.add("orn.v", "D = J | ~K;")
    v.add("bitsel.v", "D = (J & ~A) | (K & A);")
    v.add("bitseli.b", f"local i:1 = imm10_8; local k:V = {splat('i', 1)}; D = (J & ~D) | (k & D);")


FAMILIES = (sums, wide_sums, extrema, compares, by_halves, products, shifts, narrowing_shifts, saturations, bits, logic)
