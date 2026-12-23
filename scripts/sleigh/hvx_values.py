"""Bodies of SLEIGH macros out of expressions, for `apply_hexagon_hvx.py`.

A `Value` is a varnode and its size in bytes. A method writes one statement, `local tN:size = ...;`,
into the body it belongs to and gives the new value; the same expression is written once.
Lane 0 is the least significant, as in ADR 0036.
"""
import re

VECTOR = 128
PAIR = 2 * VECTOR
PREDICATE = 16


class Body:
    def __init__(self):
        self.lines, self.made = [], {}

    def local(self, text, size):
        if (text, size) not in self.made:
            name = f"t{len(self.made)}"
            self.made[text, size] = Value(self, name, size)
            self.lines.append(f"local {name}:{size} = {text};")
        return self.made[text, size]

    def value(self, name, size):
        return Value(self, name, size)

    def lanes(self, number, lane, size=VECTOR):
        """`number` in every lane."""
        number &= (1 << 8 * lane) - 1
        return self.local(f"lane_splat({number:#x}:{lane}, {lane}:1)", size)


def binary(op, keeps=True):
    def method(self, other, lane):
        assert not keeps or other.size == self.size, (op, self.size, other.size)
        return self.call(op, lane, self.size, other)

    return method


def by_count(op):
    def method(self, count, lane):
        count = f"{count}:1" if isinstance(count, int) else count
        return self.call(op, lane, self.size, count)

    return method


def unary(op, scale=lambda size: size):
    def method(self, lane):
        return self.call(op, lane, scale(self.size))

    return method


def narrowing(op):
    def method(self, lane, to):
        return self.call(op, lane, self.size * to // lane)

    return method


def bitwise(sign):
    def method(self, other):
        assert self.size == other.size, (sign, self.size, other.size)
        return self.body.local(f"{self} {sign} {other}", self.size)

    return method


class Value:
    def __init__(self, body, name, size):
        self.body, self.name, self.size = body, name, size

    def __str__(self):
        return self.name

    def call(self, op, lane, size, *others):
        arguments = ", ".join(map(str, (self, *others)))
        return self.body.local(f"lane_{op}({arguments}, {lane}:1)", size)

    add, sub, mul = binary("add"), binary("sub"), binary("mul")
    min_s, min_u = binary("min_s"), binary("min_u")
    max_s, max_u = binary("max_s"), binary("max_u")
    eq, lt_s, lt_u = binary("eq"), binary("lt_s"), binary("lt_u")
    shl, shr_s, shr_u = by_count("shl"), by_count("shr_s"), by_count("shr_u")
    shlv, shrv_s, shrv_u = binary("shlv"), binary("shrv_s"), binary("shrv_u")
    sext, zext = (unary(op, lambda size: 2 * size) for op in ("sext", "zext"))
    even, odd = (unary(op, lambda size: size // 2) for op in ("even", "odd"))
    popcount, clz = unary("popcount"), unary("clz")
    trunc, sat_s = narrowing("trunc"), narrowing("sat_s")
    sat_su, sat_u = narrowing("sat_su"), narrowing("sat_u")
    __and__, __or__, __xor__ = bitwise("&"), bitwise("|"), bitwise("^")

    def __invert__(self):
        return self.body.local(f"~{self}", self.size)

    def interleave(self, other, lane):
        return self.call("interleave", lane, 2 * self.size, other)

    def splat(self, lane, size=VECTOR):
        return self.call("splat", lane, size)

    def widened(self, lane, sign):
        """Every lane in one twice as wide; `sign` is "s" or "u"."""
        return self.sext(lane) if sign == "s" else self.zext(lane)

    def evens(self, lane, sign):
        """Lanes 0, 2, ... each in the place of two."""
        return self.even(lane).widened(lane, sign)

    def odds(self, lane, sign):
        return self.odd(lane).widened(lane, sign)

    def low(self, size=None):
        size = size or self.size // 2
        return self.body.local(f"{self}:{size}", size)

    def high(self):
        return self.body.local(f"{self}({self.size // 2})", self.size // 2)

    def pair(self, high):
        """This value below `high`."""
        wide = [x.scalar("zext(@)", 2 * x.size) for x in (self, high)]
        return wide[0] | wide[1].shifted("<<", 8 * self.size)

    def shifted(self, sign, bits):
        """The whole value shifted by `bits`."""
        return self.body.local(f"{self} {sign} {bits}", self.size)

    def scalar(self, code, size):
        """`code`, with `@` for this value."""
        return self.body.local(code.replace("@", str(self)), size)

    def word(self):
        """A small immediate as a word."""
        return self if self.size == 4 else self.scalar("zext(@)", 4)

    def mask(self):
        """A predicate as a byte mask."""
        return self.call("expand_mask", 1, VECTOR)

    def predicate(self):
        """The top bit of every byte."""
        return self.call("sign_mask", 1, PREDICATE)

    def choose(self, yes, no):
        return (yes & self) | (no & ~self)


def by_halves(make, *operands):
    """`make` on each vector of pairs: a temporary holds at most 256 bytes."""
    if operands[0].size < PAIR:
        return make(*operands)
    return make(*(x.low() for x in operands)).pair(make(*(x.high() for x in operands)))


# The operand classes of the specification: what a call's operand is, by its name
SIZES = [
    (r"~?qv\d+|Q[dv]\w*", PREDICATE),
    (r"V(dd|ss|uu|vv)\w*|vdd4_|pair", PAIR),
    (r"V[dsuvz]\w*|VAlign\w+|v[su]5|vd5_|tmpvreg_", VECTOR),
    (r"Rtt\w+", 8),
    (r"R\w+|r[tx]\d+", 4),
    (r"Uimm\w+", 1),
]


def size_of(operand):
    for pattern, size in SIZES:
        if re.fullmatch(pattern, operand):
            return size
    raise AssertionError(operand)


OPERATIONS = []


def operation(pattern):
    """Registers the maker of the operations whose names match `pattern`."""
    def register(maker):
        OPERATIONS.append((re.compile(pattern), maker))
        return maker

    return register


def maker_of(name):
    for pattern, maker in OPERATIONS:
        if m := pattern.fullmatch(name):
            return maker, m
    return None


def macro(name, sizes):
    """The macro `name(dst, a, b, ...)` for operands of `sizes` bytes."""
    maker, match = maker_of(name)
    body = Body()
    operands = [body.value("abcd"[i], size) for i, size in enumerate(sizes)]
    result = maker(match, *operands)
    parameters = ", ".join(["dst", *map(str, operands)])
    lines = "".join(f"\t{line}\n" for line in [*body.lines, f"dst = {result};"])
    return f"macro {name}({parameters}) {{\n{lines}}}\n"
