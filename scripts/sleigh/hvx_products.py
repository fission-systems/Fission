"""HVX multiplications, and the sums of products and of differences."""
from hvx_values import VECTOR, by_halves, operation

LANE = {"b": 1, "h": 2, "w": 4}


def scalar_lanes(r, lane, sign, wide=None):
    """The lanes of a scalar register, over and over, each in one of `wide` bytes."""
    wide = wide or 2 * lane
    x = r.splat(r.size, VECTOR * lane // wide)
    while lane < wide:
        x = x.widened(lane, sign)
        lane *= 2
    return x


def everywhere(lane, sign, wide):
    """A scalar value of one lane in every lane of a vector, of `wide` bytes."""
    return lane.scalar(f"{'sext' if sign == 's' else 'zext'}(@)", wide).splat(wide)


def as_vector(operand):
    """A scalar operand as a vector of its lanes, over and over."""
    return operand if operand.size >= VECTOR else operand.splat(operand.size)


def middle(pair, lane):
    """The vector that starts one lane up, in twos: lanes 1, 0', 3, 2', ... of the two of a pair."""
    return pair.low().odd(lane).interleave(pair.high().even(lane), lane)


def products(u, v, lane, signs):
    """The products of the even lanes and of the odd lanes."""
    return [getattr(u, half)(lane, signs[0]).mul(getattr(v, half)(lane, signs[1]), 2 * lane) for half in ("evens", "odds")]


def dot(u, v, lane, signs):
    even, odd = products(u, v, lane, signs)
    return even.add(odd, 2 * lane)


def saturated_sum(terms, lane):
    """The sum of `terms`, exact, then saturated."""

    def saturating(first, *rest):
        total = first.sext(lane)
        for term in rest:
            total = total.add(term.sext(lane), 2 * lane)
        return total.sat_s(2 * lane, lane)

    return by_halves(saturating, *terms)


def signs_of(first, second):
    return first or "s", second or "s"


@operation(r"vmpy(acc)?_(?:Wu?[hw])?V(u?)([bh])([VR])(u?)\3(_sat)?")
def multiply(m, *operands):
    """Every lane, those with even numbers in the low vector."""
    u, v = operands[-2:]
    lane = LANE[m[3]]
    even, odd = products(u, as_vector(v), lane, signs_of(m[2], m[5]))
    both = even.pair(odd)
    if not m[1]:
        return both
    return saturated_sum([operands[0], both], 2 * lane) if m[6] else operands[0].add(both, 2 * lane)


@operation(r"vmpy_VhVh_rndsat|vmpy_VhRh_s1(_rnd)?_sat")
def multiply_fraction(m, u, v):
    halves = []
    for product in products(u, as_vector(v), 2, "ss"):
        if m[1] or m[0] == "vmpy_VhVh_rndsat":
            product = product.shr_s(14, 4).add(u.body.lanes(1, 4), 4).shr_s(1, 4)
        else:
            product = product.shr_s(15, 4)
        halves.append(product.sat_s(4, 2))
    return halves[0].interleave(halves[1], 2)


@operation(r"vmpy_VuhVuh_rs16")
def multiply_high(_, u, v):
    even, odd = products(u, v, 2, "uu")
    return even.odd(2).interleave(odd.odd(2), 2)


@operation(r"vmpye(acc)?_(?:Vuw)?VuhRuh")
def multiply_even(m, *operands):
    u, r = operands[-2:]
    product = u.evens(2, "u").mul(everywhere(r.scalar("@(0)", 2), "u", 4), 4)
    return operands[0].add(product, 4) if m[1] else product


@operation(r"vmpyi(acc)?_(?:V[hw])?V([hw])([VR])(u?)([bh])")
def multiply_low(m, *operands):
    """The low half of the product; the scalar's lanes widened to those of the vector."""
    u, v = operands[-2:]
    lane = LANE[m[2]]
    if m[3] == "R":
        v = scalar_lanes(v, LANE[m[5]], m[4] or "s", lane)
    product = u.mul(v, lane)
    return operands[0].add(product, lane) if m[1] else product


@operation(r"vmpyi([eo])(acc)?_(?:Vw)?VwV(u?)h")
def multiply_word_low(m, *operands):
    u, v = operands[-2:]
    half = v.evens(2, m[3] or "s") if m[1] == "e" else v.odds(2, "s")
    product = u.mul(half, 4)
    return operands[0].add(product, 4) if m[2] else product


@operation(r"vmpyieo_VhVh")
def multiply_across(_, u, v):
    return u.evens(2, "s").mul(v.odds(2, "s"), 4).shl(16, 4)


def word_by_half(u, v, half, sign):
    """The whole products, 48 bits in lanes of 8 bytes."""
    return u.sext(4).mul(getattr(v, half)(2, sign).widened(4, sign), 8)


@operation(r"(W_)?vmpye_VwVuh")
def multiply_word_even(m, u, v):
    product = word_by_half(u, v, "evens", "u")
    high = product.shr_s(16, 8).trunc(8, 4)
    return product.shl(16, 8).trunc(8, 4).pair(high) if m[1] else high


@operation(r"vmpyo_VwVh_s1(_rnd)?_sat|vmpyoacc_VwVwVh_s1(_rnd)?_sat_shift")
def multiply_word_odd(m, *operands):
    total = word_by_half(*operands[-2:], "odds", "s")
    if len(operands) == 3:
        total = total.add(operands[0].sext(4), 8)
    if m[1] or m[2]:
        total = total.shr_s(14, 8).add(total.body.lanes(1, 8, total.size), 8).shr_s(1, 8)
    else:
        total = total.shr_s(15, 8)
    return total.sat_s(8, 4)


@operation(r"vmpyoacc_WVwVh")
def multiply_word_whole(_, x, u, v):
    """The odd half of a 32 by 32 product, after `vmpye` left the even one in `x`."""
    total = word_by_half(u, v, "odds", "s").add(x.high().sext(4), 8)
    low = x.low().shr_u(16, 4) | total.shl(16, 8).trunc(8, 4)
    return low.pair(total.shr_s(16, 8).trunc(8, 4))


@operation(r"(?:Ww_|Vw_)?vdmpy(acc)?_(?:[VW][hw])?([VW])(u?)([bh])([VR])(u?)([bh])(_sat)?")
def dot_product(m, *operands):
    u, r = operands[-2:]
    x = [operands[0]] if m[1] else []
    lane, narrow = LANE[m[4]], LANE[m[7]]
    signs = signs_of(m[3], m[6])
    if narrow < lane:
        r, signs = scalar_lanes(r, narrow, signs[1], lane), (signs[0], "s")
    else:
        r = as_vector(r)
    if m[8]:
        # `Vuu` is read from its second halfword on
        u = middle(u, lane) if m[2] == "W" else u
        return saturated_sum([*x, *products(u, r, lane, signs)], 2 * lane)
    if m[2] == "V":
        total = dot(u, r, lane, signs)
    else:
        total = dot(u.low(), r, lane, signs).pair(dot(middle(u, lane), r, lane, signs))
    return x[0].add(total, 2 * lane) if x else total


@operation(r"vtmpy(acc)?_(?:W[hw])?W(u?)([bh])Rb")
def three_tap(m, *operands):
    """`vdmpy` with a third factor of 1."""
    u, r = operands[-2:]
    lane, sign = LANE[m[3]], m[2] or "s"
    r = scalar_lanes(r, 1, "s", lane) if lane > 1 else r.splat(4)
    low = dot(u.low(), r, lane, (sign, "s")).add(u.high().evens(lane, sign), 2 * lane)
    high = dot(middle(u, lane), r, lane, (sign, "s")).add(u.high().odds(lane, sign), 2 * lane)
    both = low.pair(high)
    return operands[0].add(both, 2 * lane) if m[1] else both


@operation(r"vmpa(acc)?_(?:W[hw])?W(u?)([bh])([RW])(u?)b")
def multiply_pairs(m, *operands):
    """Products of the lanes in the same place of the two vectors, added."""
    u, r = operands[-2:]
    lane, signs = LANE[m[3]], signs_of(m[2], m[5])
    halves = []
    for number, half in enumerate(("evens", "odds")):
        if m[4] == "W":
            factors = [getattr(x, half)(lane, signs[1]) for x in (r.low(), r.high())]
        else:
            factors = [everywhere(r.scalar(f"@({2 * number + i})", 1), signs[1], 2 * lane) for i in range(2)]
        first, second = (getattr(x, half)(lane, signs[0]).mul(f, 2 * lane) for x, f in zip((u.low(), u.high()), factors))
        halves.append(first.add(second, 2 * lane))
    both = halves[0].pair(halves[1])
    return operands[0].add(both, 2 * lane) if m[1] else both


@operation(r"vmp([as])_VhVhV(u?)hPu?h_sat")
def multiply_and_look_up(m, x, u, table):
    sign = m[2] or "s"
    addend = table.call("lookup", 2, VECTOR, u.shr_u(14, 2))
    halves = []
    for half in ("evens", "odds"):
        product = getattr(x, half)(2, "s").sext(4).mul(getattr(u, half)(2, sign).widened(4, sign), 8)
        if sign == "s":
            product = product.shl(1, 8)
        offset = getattr(addend, half)(2, sign).widened(4, sign).shl(15, 8)
        total = product.add(offset, 8) if m[1] == "a" else product.sub(offset, 8)
        halves.append(total.shr_s(16, 8).sat_s(8, 2))
    return halves[0].interleave(halves[1], 2)


def four_products(u, v, signs):
    """The sum of the four products of bytes in every word."""
    total = None
    for product in products(u, v, 1, signs):
        sign = "s" if "s" in signs else "u"
        pairs = product.evens(2, sign).add(product.odds(2, sign), 4)
        total = total.add(pairs, 4) if total else pairs
    return total


@operation(r"(?:Vu?w_)?vrmpy(acc)?_(?:Vu?w)?V(u?)b[VR](u?)b")
def four_way(m, *operands):
    u, v = operands[-2:]
    total = four_products(u, as_vector(v), signs_of(m[2], m[3]))
    return operands[0].add(total, 4) if m[1] else total


def around(u, r, odd):
    """The two vectors and factors of `vrmpy` and `vrsad` on a pair.

    `odd`, 0 or 1, turns the factors by one byte, and the byte that then lacks its neighbour
    comes from the other vector.
    """
    body = u.body
    low, high = u.low(), u.high()
    taken = body.local(f"-({odd}:1)", 1).splat(1)
    other = taken.choose(high, low)
    first, third, last = (body.lanes(0xff << shift, 4) for shift in (0, 16, 24))
    turned = r.scalar(f"(@ << ({odd} * 8)) | (@ >> (32 - {odd} * 8))", 4)
    half = turned.scalar("(@ << 16) | (@ >> 16)", 4)
    below = first.choose(other, low)
    above = last.choose(low, third.choose(other, high))
    return (below, turned.splat(4)), (above, half.splat(4))


@operation(r"vrmpy(acc)?_(?:Wu?w)?WubR(u?)bI")
def four_way_pair(m, *operands):
    u, r, odd = operands[-3:]
    low, high = (four_products(x, y, ("u", m[2] or "s")) for x, y in around(u, r, odd))
    both = low.pair(high)
    return operands[0].add(both, 4) if m[1] else both


def distance(u, v, lane):
    return u.max_u(v, lane).sub(u.min_u(v, lane), lane)


@operation(r"vrsad(acc)?_(?:Wuw)?WubRubI")
def sum_of_differences(m, *operands):
    u, r, odd = operands[-3:]
    halves = []
    for x, y in around(u, r, odd):
        bytes_ = distance(x, y, 1)
        pairs = bytes_.evens(1, "u").add(bytes_.odds(1, "u"), 2)
        halves.append(pairs.evens(2, "u").add(pairs.odds(2, "u"), 4))
    both = halves[0].pair(halves[1])
    return operands[0].add(both, 4) if m[1] else both


@operation(r"vdsad(acc)?_(?:Wuw)?WuhRuh")
def differences_of_halves(m, *operands):
    u, r = operands[-2:]
    halves = []
    for x in (u.low(), middle(u, 2)):
        differences = distance(x, r.splat(4), 2)
        halves.append(differences.evens(2, "u").add(differences.odds(2, "u"), 4))
    both = halves[0].pair(halves[1])
    return operands[0].add(both, 4) if m[1] else both


# The terms of `v6mpy`, by form and immediate: those of the result's high vector, then those of the
# low one. A row is the vector its three coefficients come from and the bytes they multiply, "13"
# being byte 3 of the high vector.
ROWS = {
    ("h", 0): ([(1, "13 11 03"), (0, "12 10 02")], [(1, "12 10 02")]),
    ("h", 1): ([(0, "13 11 03")], [(1, "13 11 03"), (0, "12 10 02")]),
    ("h", 2): ([(1, "11 03 01"), (0, "10 02 00")], [(1, "10 02 00")]),
    ("h", 3): ([(0, "11 03 01")], [(1, "11 03 01"), (0, "10 02 00")]),
    ("v", 0): ([(1, "03 12 13"), (0, "01 10 11")], [(1, "01 10 11")]),
    ("v", 1): ([(0, "03 12 13")], [(1, "03 12 13"), (0, "01 10 11")]),
    ("v", 2): ([(1, "02 03 12"), (0, "00 01 10")], [(1, "00 01 10")]),
    ("v", 3): ([(0, "02 03 12")], [(1, "02 03 12"), (0, "00 01 10")]),
}


def six_way_byte(u, name):
    """The byte `name` of every word, unsigned."""
    vector = u.high() if name[0] == "1" else u.low()
    return vector.shr_u(8 * int(name[1]), 4) & u.body.lanes(0xFF, 4)


def six_way_coefficient(v, which, index):
    """A signed coefficient of ten bits, the upper two in the fourth byte of the word."""
    word = v.high() if which else v.low()
    upper = word.shr_u(24 + 2 * index, 4).shl(30, 4).shr_s(22, 4)
    return upper | (word.shr_u(8 * index, 4) & v.body.lanes(0xFF, 4))


def six_way_sum(u, v, rows):
    terms = [(which, *term) for which, names in rows for term in enumerate(names.split())]
    products_ = [six_way_byte(u, name).mul(six_way_coefficient(v, which, i), 4) for which, i, name in terms]
    total = products_[0]
    for product in products_[1:]:
        total = total.add(product, 4)
    return total


@operation(r"Ww_v6mpy(acc)?_(?:Ww)?WubWbI_([hv])([0-3])")
def six_way(m, *operands):
    high, low = (six_way_sum(*operands[-2:], rows) for rows in ROWS[m[2], int(m[3])])
    both = low.pair(high)
    return operands[0].add(both, 4) if m[1] else both
