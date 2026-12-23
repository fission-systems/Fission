"""HVX operations that move lanes, and those on predicates."""
from hvx_values import PREDICATE, VECTOR, operation

LANE = {"b": 1, "h": 2, "w": 4}


@operation(r"vcombine")
def combine(_, high, low):
    return low.pair(high)


@operation(r"vshuff([eo])_V([bh])V\2")
def shuffle_half(m, u, v):
    lane = LANE[m[2]]
    if m[1] == "e":
        return v.even(lane).interleave(u.even(lane), lane)
    return v.odd(lane).interleave(u.odd(lane), lane)


@operation(r"vshuffoe_V([bh])V\1")
def shuffle_both(m, u, v):
    lane = LANE[m[1]]
    even = v.even(lane).interleave(u.even(lane), lane)
    return even.pair(v.odd(lane).interleave(u.odd(lane), lane))


@operation(r"vdeal_V([bh])")
def deal(m, u):
    lane = LANE[m[1]]
    return u.even(lane).pair(u.odd(lane))


@operation(r"vshuff_V([bh])")
def shuffle(m, u):
    return u.low().interleave(u.high(), LANE[m[1]])


@operation(r"vdeale_VbVb")
def deal_even_bytes(_, u, v):
    u, v = u.even(1), v.even(1)
    return v.even(1).pair(v.odd(1)).pair(u.even(1).pair(u.odd(1)))


@operation(r"V[bh]_vpack([eo])_V([hw])V\2")
def pack(m, u, v):
    lane = LANE[m[2]] // 2
    whole = v.pair(u)
    return whole.even(lane) if m[1] == "e" else whole.odd(lane)


@operation(r"V(b|ub|h|uh)_vsat_V(u?)([hw])V\2\3|V(b|ub|h|uh)_vpack[o]?_V()([hw])V\6_sat")
def saturate(m, u, v):
    """`vsat` interleaves the narrow lanes of its operands, `vpack` puts them one after the other."""
    to, unsigned, lane = (m[1], m[2], LANE[m[3]]) if m[1] else (m[4], "", LANE[m[6]])
    # `Vb_vpack_VhVh_sat` is the specification's name of the form to unsigned bytes.
    signed = to in ("b", "h") and m[0] != "Vb_vpack_VhVh_sat"
    kind = "sat_u" if unsigned else "sat_s" if signed else "sat_su"
    if m[1]:
        low, high = (getattr(x, kind)(lane, lane // 2) for x in (v, u))
        return low.interleave(high, lane // 2)
    return getattr(v.pair(u), kind)(lane, lane // 2)


@operation(r"vsatdw_VwVw")
def saturate_words(_, u, v):
    return v.interleave(u, 4).sat_s(8, 4)


@operation(r"(?:W\w+_vunpack|vzxt|vsxt|Ww_vsxt)_V(u?)([bh])")
def extend(m, u):
    lane, sign = LANE[m[2]], m[1] or "s"
    if "unpack" in m[0]:
        return u.widened(lane, sign)
    return u.evens(lane, sign).pair(u.odds(lane, sign))


@operation(r"vunpackoor_W[hw]V([bh])")
def unpack_odd(m, x, u):
    lane = LANE[m[1]]
    return x | u.zext(lane).shl(8 * lane, 2 * lane)


@operation(r"v(deal|shuff)_VV?R|v(deal|shuff)_VwVwR")
def exchange(m, u, v, control):
    """The odd blocks of `v` and the even ones of `u` change places, for every size in `control`."""
    for bit in reversed(range(7)) if "deal" in m[0] else range(7):
        size = 1 << bit
        taken = control.scalar(f"-((@:1 >> {bit}) & 1)", 1).splat(1)
        low, high = even_blocks(v, u, size), odd_blocks(v, u, size)
        v, u = taken.choose(low, v), taken.choose(high, u)
    return v.pair(u)


@operation(r"(?:V([hb])|V)_vsplat_R")
def splat(m, r):
    if not m[1]:
        return r.splat(4)
    lane = LANE[m[1]]
    return r.low(lane).splat(lane)


@operation(r"vinsert_VwR")
def insert(_, x, r):
    kept = x.shifted(">>", 32).shifted("<<", 32)
    return kept | r.scalar("zext(@)", VECTOR)


@operation(r"V?_?v(l?)align_VV[RI]")
def align(m, u, v, count):
    """The bytes from `count` on of `u` above `v`; `vlalign` counts from the top."""
    bytes_ = count.word().scalar("128 - (@ & 0x7f)" if m[1] else "@ & 0x7f", 4)
    return v.pair(u).shifted(">>", bytes_.scalar("@ * 8", 4)).low()


@operation(r"vror_VR")
def rotate(_, u, count):
    return u.pair(u).shifted(">>", count.scalar("(@ & 0x7f) * 8", 4)).low()


def exchanged(x, size):
    """Neighbouring blocks of `size` bytes in each other's place."""
    if size <= LANE_LIMIT:
        return x.odd(size).interleave(x.even(size), size)
    low = low_blocks(x.body, size)
    return (x.shifted(">>", 8 * size) & low) | (x & low).shifted("<<", 8 * size)


# The largest lane of a lane operation; wider blocks are masked and shifted.
LANE_LIMIT = 16


def low_blocks(body, size):
    """The mask of every other block of `size` bytes, 32 or 64."""
    ones = "0xffffffff:8" if size == 32 else "0xffffffffffffffff:8"
    bits = body.local(f"lane_splat({ones}, 8:1)" if size == 32 else f"zext({ones})", PREDICATE)
    return bits.mask()


def even_blocks(v, u, size):
    """The even blocks of `v`, each followed by that of `u`."""
    if size <= LANE_LIMIT:
        return v.even(size).interleave(u.even(size), size)
    low = low_blocks(v.body, size)
    return (v & low) | (u & low).shifted("<<", 8 * size)


def odd_blocks(v, u, size):
    if size <= LANE_LIMIT:
        return v.odd(size).interleave(u.odd(size), size)
    low = low_blocks(v.body, size)
    return (v.shifted(">>", 8 * size) & low) | (u & ~low)


@operation(r"v(r?)delta_VV")
def delta(m, u, v):
    """Byte `k` comes from byte `k ^ offset` where its control has the bit of the offset."""
    for bit in range(7) if m[1] else reversed(range(7)):
        control = v.shl(7 - bit, 1).shr_s(7, 1)
        u = control.choose(exchanged(u, 1 << bit), u)
    return u


def index_bits(lane):
    """A half of the table has 32 bytes or 16 halfwords that an index numbers."""
    return 5 if lane == 1 else 4


def lookup(u, table, count, lane):
    """The lanes of one half of `table` that `u` numbers, and where the upper bits of `u` are those of `count`."""
    body, count, bits = u.body, count.word(), index_bits(lane)
    odd = count.scalar("(@ >> 1) & 1", 4).low(lane).splat(lane)
    index = (u.shl(1, lane) & body.lanes((1 << bits + 2) - 2, lane)) | odd
    wanted = count.scalar(f"(@ << {bits}) & 0xff", 4).low(lane).splat(lane)
    matches = (u & body.lanes(0x100 - (1 << bits), lane)).eq(wanted, lane)
    return table.call("lookup", lane, VECTOR, index), matches


def chosen(u, count, lane):
    """`u` with its upper bits replaced by those of `count`."""
    bits = index_bits(lane)
    upper = count.word().scalar(f"(@ << {bits}) & 0xff", 4).low(lane).splat(lane)
    return (u & u.body.lanes((1 << bits) - 1, lane)) | upper


@operation(r"(?:Vb_)?vlut32(or)?_\w+?[RI](_nomatch)?")
def look_up_bytes(m, *operands):
    *x, u, table, count = operands
    if m[2]:
        return lookup(chosen(u, count, 1), table, count, 1)[0]
    found, matches = lookup(u, table, count, 1)
    return x[0] | (found & matches) if m[1] else found & matches


@operation(r"vlut16(or)?_\w+?[RI](_nomatch)?")
def look_up_halves(m, *operands):
    u, table, count = operands[-3:]
    halves = []
    for index in (u.evens(1, "u"), u.odds(1, "u")):
        if m[2]:
            halves.append(lookup(chosen(index, count, 2), table, count, 2)[0])
        else:
            found, matches = lookup(index, table, count, 2)
            halves.append(found & matches)
    both = halves[0].pair(halves[1])
    return operands[0] | both if m[1] else both


@operation(r"vlut4_VuhPh")
def look_up_quarter(_, u, table):
    return table.call("lookup", 2, VECTOR, u.shr_u(14, 2))


@operation(r"vand_QV")
def and_predicate(_, q, u):
    return q.mask() & u


@operation(r"vmux_QVV")
def choose(_, q, u, v):
    return q.mask().choose(u, v)


@operation(r"vswap_QVwVw")
def swap(_, q, u, v):
    mask = q.mask()
    return mask.choose(u, v).pair(mask.choose(v, u))


def nonzero(u, r):
    bytes_ = u & r.splat(4)
    return ~bytes_.eq(u.body.lanes(0, 1), 1).predicate()


@operation(r"Q_vand(or)?_Q?VR")
def test_bytes(m, *operands):
    found = nonzero(*operands[-2:])
    return operands[0] | found if m[1] else found


@operation(r"V_vand(or)?_V?QR")
def spread_predicate(m, *operands):
    bytes_ = operands[-2].mask() & operands[-1].splat(4)
    return operands[0] | bytes_ if m[1] else bytes_


@operation(r"Q_vsetq(2?)_R")
def set_predicate(m, r):
    if m[1]:
        ones = r.body.local(f"~0:{PREDICATE}", PREDICATE)
        return ones.shifted(">>", r.scalar("127 - ((@ - 1) & 0x7f)", 4))
    one = r.body.local(f"1:{PREDICATE}", PREDICATE)
    return one.shifted("<<", r.scalar("@ & 0x7f", 4)).scalar("@ - 1", PREDICATE)


@operation(r"vshuffe_Q([hw])Q\1")
def shuffle_predicate(m, s, t):
    lane = LANE[m[1]] // 2
    return t.mask().even(lane).interleave(s.mask().even(lane), lane).predicate()


@operation(r"V([bhw])_prefixsum_Q")
def prefix_sum(m, q):
    lane = LANE[m[1]]
    counts = q.mask() & q.body.lanes(1, 1)
    for half in (1, 2)[:lane // 2]:
        counts = counts.evens(half, "u").add(counts.odds(half, "u"), 2 * half)
    step = lane
    while step < VECTOR:
        counts = counts.add(counts.shifted("<<", 8 * step), lane)
        step *= 2
    return counts


@operation(r"condnac_(Qn|Q)V([bhw])V\2")
def conditional_sum(m, q, x, u):
    lane = LANE[m[2]]
    # `Qn` is in the names of the forms that add.
    changed = x.add(u, lane) if m[1] == "Qn" else x.sub(u, lane)
    return q.mask().choose(changed, x)
