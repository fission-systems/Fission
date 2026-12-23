"""HVX operations on integer lanes: sums, averages, compares, shifts and counts."""
from hvx_values import VECTOR, by_halves, operation

LANE = {"b": 1, "h": 2, "w": 4}


def saturated(wide, lane, unsigned):
    """`wide`, a signed result in lanes twice as large, back in lanes of `lane` bytes."""
    return wide.sat_su(2 * lane, lane) if unsigned else wide.sat_s(2 * lane, lane)


@operation(r"(?:Ww_(?=v..._W))?v(add|sub)_[VW](u?)([bhw])[VW](u?)\3(_sat)?")
def sum_(m, u, v):
    lane = LANE[m[3]]
    if not m[5]:
        return getattr(u, m[1])(v, lane)

    def saturating(u, v):
        wide = getattr(u.widened(lane, m[2] or "s"), m[1])(v.widened(lane, m[4] or "s"), 2 * lane)
        return saturated(wide, lane, m[2])

    return by_halves(saturating, u, v)


@operation(r"W[wh]_v(add|sub)(acc)?_(?:W[wh])?V(u?)([bh])Vu?[bh]")
def widening_sum(m, *operands):
    u, v = operands[-2:]
    lane, sign = LANE[m[4]], m[3] or "s"
    even, odd = (getattr(getattr(u, half)(lane, sign), m[1])(getattr(v, half)(lane, sign), 2 * lane) for half in ("evens", "odds"))
    both = even.pair(odd)
    return operands[0].add(both, 2 * lane) if m[2] else both


def carry_in(body, q, subtracting):
    """The predicate's carries, or none: a difference is a sum with the complement and 1."""
    if q:
        return q.mask() & body.lanes(1, 4)
    return body.lanes(int(subtracting), 4)


@operation(r"v(add|sub)_VwVw(?:Q_carry|_carryResult)(_sat|_out)?")
def carry(m, u, v, q=None):
    """Words plus a carry. `_out` is the carry of each, in the four bits of its bytes."""
    body, subtracting = u.body, m[1] == "sub"
    first = carry_in(body, q, subtracting)
    v = ~v if subtracting else v
    sign = "s" if m[2] == "_sat" else "u"
    total = u.widened(4, sign).add(v.widened(4, sign), 8).add(first.zext(4), 8)
    if sign == "s":
        return total.sat_s(8, 4)
    if q and not m[2]:
        return total.trunc(8, 4)
    return body.lanes(0, 4).sub(total.shr_u(32, 8).trunc(8, 4), 4).predicate()


@operation(r"v(n?)avg_V(u?)([bhw])Vu?\3(_rnd)?")
def average(m, u, v):
    lane, sign = LANE[m[3]], m[2] or "s"
    u, v = u.widened(lane, sign), v.widened(lane, sign)
    total = u.sub(v, 2 * lane) if m[1] else u.add(v, 2 * lane)
    if m[4]:
        total = total.add(u.body.lanes(1, 2 * lane, total.size), 2 * lane)
    return total.shr_s(1, 2 * lane).trunc(2 * lane, lane)


@operation(r"v(min|max)_V(u?)([bhw])Vu?\3")
def extremum(m, u, v):
    return getattr(u, f"{m[1]}_{m[2] or 's'}")(v, LANE[m[3]])


@operation(r"vabs_V([bhw])(_sat)?")
def absolute(m, u):
    lane = LANE[m[1]]
    if m[2]:
        wide = u.sext(lane)
        zero = u.body.lanes(0, 2 * lane, wide.size)
        return saturated(wide.max_s(zero.sub(wide, 2 * lane), 2 * lane), lane, "")
    # The lowest value, which has no opposite, stays
    zero = u.body.lanes(0, lane)
    negative = zero.sub(u, lane)
    return u.lt_s(zero, lane).choose(negative, u)


@operation(r"Vu[bhw]_vabsdiff_V(u?)([bhw])Vu?\2")
def difference(m, u, v):
    lane, sign = LANE[m[2]], m[1] or "s"
    return getattr(u, f"max_{sign}")(v, lane).sub(getattr(u, f"min_{sign}")(v, lane), lane)


@operation(r"vcmp_(eq|gt)(and|or|xacc)?_Q?V(u?)([bhw])Vu?\4")
def compare(m, *operands):
    u, v = operands[-2:]
    lane = LANE[m[4]]
    if m[1] == "eq":
        found = u.eq(v, lane)
    else:
        found = v.lt_u(u, lane) if m[3] else v.lt_s(u, lane)
    found = found.predicate()
    if not m[2]:
        return found
    old = operands[0]
    return {"and": old & found, "or": old | found}.get(m[2]) or old ^ found


def one_count(r, lane):
    return r.scalar(f"@:1 & {8 * lane - 1:#x}", 1)


@operation(r"v(asr|asl|lsr)(acc)?_(?:V[hw])?V(u?)([bhw])R")
def shift_by_register(m, *operands):
    *x, u, r = operands
    lane = LANE[m[4]]
    shifted = getattr(u, {"asr": "shr_s", "asl": "shl", "lsr": "shr_u"}[m[1]])(one_count(r, lane), lane)
    return x[0].add(shifted, lane) if m[2] else shifted


@operation(r"v(asr|asl|lsr)_V([hw])V\2")
def shift_by_lanes(m, u, v):
    """The count has one bit more than a lane's width needs: a negative one shifts the other way."""
    lane = LANE[m[2]]
    unused = 8 * lane - (5 if lane == 2 else 6)
    zero = u.body.lanes(0, lane)
    count = v.shl(unused, lane).shr_s(unused, lane)
    ahead, back = count.max_s(zero, lane), zero.sub(count, lane).max_s(zero, lane)
    right = u.shrv_u if m[1] == "lsr" else u.shrv_s
    if m[1] == "asl":
        return count.lt_s(zero, lane).choose(right(back, lane), u.shlv(ahead, lane))
    return count.lt_s(zero, lane).choose(u.shlv(back, lane), right(ahead, lane))


def rounded(x, count, lane, sign, shift):
    """`x` shifted right by `count`, half added first; a count of 0 changes nothing."""
    wide = getattr(x.shl(1, lane), f"{shift}_{sign}")(count, lane)
    wide = wide.add(x.body.lanes(1, lane, wide.size), lane)
    return getattr(wide, f"shr_{sign}")(1, lane)


def narrowed(x, lane, to, signed_from, signed_to):
    """Lanes of `lane` bytes saturated to `to` bytes."""
    if not signed_from:
        return x.sat_u(lane, to)
    return x.sat_s(lane, to) if signed_to else x.sat_su(lane, to)


@operation(r"(?:V(u?)[bh]_)?v(asr|round)_V(u?)([hw])Vu?\4(R?)(_rnd)?(_sat)?")
def narrowing_shift(m, u, v, r=None):
    lane, sign = LANE[m[4]], m[3] or "s"
    # This one's name lacks its operands: it is the form of unsigned words.
    if m[0] == "vasr_VhVhR_rnd_sat":
        lane, sign = 4, "u"
        signed_to = False
    else:
        signed_to = not m[1]
    to = lane // 2
    count = one_count(r, to) if r else 8 * to
    halves = []
    for x in (v, u):
        if m[6] or m[2] == "round":
            x = rounded(x.widened(lane, sign), count, 2 * lane, sign, "shr")
            size = 2 * lane
        else:
            x = getattr(x, f"shr_{sign}")(count, lane)
            size = lane
        halves.append(narrowed(x, size, to, sign == "s", signed_to) if m[7] else x.trunc(size, to))
    return halves[0].interleave(halves[1], to)


@operation(r"Vu[bh]_vasr_W(u?)([hw])Vu[bh](_rnd)?_sat")
def narrowing_shift_by_lanes(m, uu, v):
    lane, sign = LANE[m[2]], m[1] or "s"
    to = lane // 2
    halves = []
    for x, counts in ((uu.low(), v.evens(to, "u")), (uu.high(), v.odds(to, "u"))):
        counts = counts & v.body.lanes(8 * to - 1, lane)
        size = lane
        if m[3]:
            size, counts = 2 * lane, counts.zext(lane)
            x = rounded(x.widened(lane, sign), counts, size, sign, "shrv")
        else:
            x = getattr(x, f"shrv_{sign}")(counts, lane)
        halves.append(narrowed(x, size, to, sign == "s", False))
    return halves[0].interleave(halves[1], to)


@operation(r"Vuw_vrotr_VuwVuw")
def rotate(_, u, v):
    count = v & v.body.lanes(31, 4)
    return u.shrv_u(count, 4) | u.shlv(v.body.lanes(32, 4).sub(count, 4), 4)


@operation(r"vasrinto_WwVwVw")
def shift_into(_, x, u, v):
    """Words of `u` above those of `x`'s low vector shifted as 64 bits; the vacated bits come from `x`."""
    body = u.body
    old = x.low()
    count = v.shl(25, 4).shr_s(25, 4)
    zero = body.lanes(0, 4)
    ahead, back = (c.zext(4) for c in (count.max_s(zero, 4), zero.sub(count, 4).max_s(zero, 4)))
    source, filled = zero.interleave(u, 4), old.interleave(old, 4)
    ones = body.lanes(0xffffffff, 8, 2 * VECTOR)
    left = source.shlv(back, 8) | (filled & ones.shlv(back, 8))
    right = source.shrv_s(ahead, 8) | (filled & ones.shrv_u(ahead, 8))
    negative = count.lt_s(zero, 4).sext(4)
    result = negative.choose(left, right)
    return result.even(4).pair(result.odd(4))


def same_bits(u, lane):
    """The number of leading bits equal to the sign."""
    return (u ^ u.shr_s(8 * lane - 1, lane)).clz(lane)


@operation(r"Vu?[hw]_v(cl0|popcount|normamt)_Vu?([hw])")
def count(m, u):
    lane = LANE[m[2]]
    if m[1] == "normamt":
        return same_bits(u, lane).sub(u.body.lanes(1, lane), lane)
    return u.clz(lane) if m[1] == "cl0" else u.popcount(lane)


@operation(r"vadd_vclb_V([hw])V\1")
def add_leading(m, u, v):
    lane = LANE[m[1]]
    return same_bits(u, lane).add(v, lane)
