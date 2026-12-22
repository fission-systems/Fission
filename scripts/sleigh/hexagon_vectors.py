"""Hexagon macros: lane sums, signs, shifts, compares and moves."""
from hexagon_macros import COUNT, body, family, pair


LANE = {"b": 1, "h": 2, "w": 4}


@family(r"v(add|sub)ub(Sat)?$")
def add_bytes(m):
    if not m[2]:
        return "dst, a, b", body(f"dst = lane_{m[1]}(a, b, 1);")
    return "dst, a, b", body(f"""
        wa:16 = lane_zext(a, 1);
        wb:16 = lane_zext(b, 1);
        wa = lane_{m[1]}(wa, wb, 2);
        dst = lane_sat_su(wa, 2);""")


@family(r"vaddhub_sat$")
def add_halves_to_bytes(m):
    return "dst, a, b", body("""
        wa:16 = lane_sext(a, 2);
        wb:16 = lane_sext(b, 2);
        wa = lane_add(wa, wb, 4);
        dst = lane_sat_su(wa, 4);""")


@family(r"v(min|max)(u?)([bhw])$")
def extrema(m):
    return "dst, a, b", body(f"dst = lane_{m[1]}_{m[2] or 's'}(a, b, {LANE[m[3]]});")


@family(r"vabs([hw])(Sat)?$")
def absolute(m):
    lane = LANE[m[1]]
    return "dst, a", body(f"""
        wide:16 = lane_sext(a, {lane});
        zero:16 = 0;
        negative:16 = lane_sub(zero, wide, {2 * lane});
        wide = lane_max_s(wide, negative, {2 * lane});
        dst = lane_{'sat_s' if m[2] else 'trunc'}(wide, {2 * lane});""")


@family(r"vabsdiff(u?)([bhw])$")
def absolute_difference(m):
    lane, sign = LANE[m[2]], m[1] or "s"
    return "dst, a, b", body(f"""
        most:8 = lane_max_{sign}(a, b, {lane});
        least:8 = lane_min_{sign}(a, b, {lane});
        dst = lane_sub(most, least, {lane});""")


@family(r"vr(add|sad)ub(Acc)?$")
def reduce_bytes(m):
    return "dst, a, b" + (", acc" if m[2] else ""), body("""
        ?1 most:8 = lane_max_u(a, b, 1);
        ?1 least:8 = lane_min_u(a, b, 1);
        ?1 least = lane_sub(most, least, 1);
        ?1 halves:16 = lane_zext(least, 1);
        ?0 wa:16 = lane_zext(a, 1);
        ?0 halves:16 = lane_zext(b, 1);
        ?0 halves = lane_add(wa, halves, 2);
        pairs:8 = lane_add_pairs(halves, 2);
        words:16 = lane_zext(pairs, 2);
        sum:8 = lane_add_pairs(words, 4);
        ?2 sum = lane_add(sum, acc, 4);
        dst = sum;""", m[1] == "add", m[1] == "sad", m[2])


@family(r"vradduh$")
def reduce_halves(m):
    return "dst, a, b", body("""
        wa:16 = lane_zext(a, 2);
        wb:16 = lane_zext(b, 2);
        wa = lane_add(wa, wb, 4);
        pairs:8 = lane_add_pairs(wa, 4);
        dst = lane_add_pairs(pairs, 4);""")


@family(r"v(n?)avg([hw])(Rnd|Crnd)?(Sat)?$")
def average(m):  # Crnd: halves to even
    negative, lane, rnd = m[1], LANE[m[2]], m[3]
    wide = 2 * lane
    return "dst, a, b", body(f"""
        sum:16 = lane_sext(a, {lane});
        term:16 = lane_sext(b, {lane});
        sum = lane_{'sub' if negative else 'add'}(sum, term, {wide});
        ?0 term = lane_splat(1:{wide}, {wide});
        ?1 up:16 = lane_shr_u(sum, 1:1, {wide});
        ?1 term = term & up;
        ?0 sum = lane_add(sum, term, {wide});
        sum = lane_shr_s(sum, 1:1, {wide});
        dst = lane_{'sat_s' if m[4] else 'trunc'}(sum, {wide});""", rnd, rnd == "Crnd")


@family(r"vnavghR$")
def average_register(m):
    return "dst, a, b", body("""
        sum:8 = lane_sext(a, 2);
        term:8 = lane_sext(b, 2);
        sum = lane_sub(sum, term, 4);
        sum = lane_shr_s(sum, 1:1, 4);
        dst = lane_trunc(sum, 4);""")


@family(r"vx(add|sub)(add|sub)([hw])(RndX2)?Sat$")
def cross(m):  # the even lanes get the first operation, the odd the second
    lane = LANE[m[3]]
    wide = 2 * lane
    return "dst, a, b", body(f"""
        even:4 = lane_even(b, {lane});
        odd:4 = lane_odd(b, {lane});
        swapped:8 = lane_interleave(odd, even, {lane});
        wa:16 = lane_sext(a, {lane});
        wb:16 = lane_sext(swapped, {lane});
        evens:16 = lane_{m[1]}(wa, wb, {wide});
        odds:16 = lane_{m[2]}(wa, wb, {wide});
        ?0 one:16 = lane_splat(1:{wide}, {wide});
        ?0 evens = lane_add(evens, one, {wide});
        ?0 odds = lane_add(odds, one, {wide});
        ?0 evens = lane_shr_s(evens, 1:1, {wide});
        ?0 odds = lane_shr_s(odds, 1:1, {wide});
        ea:8 = lane_even(evens, {wide});
        oa:8 = lane_odd(odds, {wide});
        evens = lane_interleave(ea, oa, {wide});
        dst = lane_sat_s(evens, {wide});""", m[4])


@family(r"vr(min|max)(u?)([hw])$")
def reduce_extrema(m):  # Rxx: the extremum so far, below the address it came from
    lane, sign = LANE[m[3]], m[2] or "s"
    before = {("max", "s"): "best s< x", ("max", "u"): "best < x", ("min", "s"): "x s< best", ("min", "u"): "x < best"}
    lines = body("""
        best:4 = START;
        from:4 = acc[32,32];
        x:4 = 0;
        better:4 = 0;""".replace("START", "acc[0,32]" if lane == 4 else f"{'z' if m[2] else 's'}ext(acc[0,16])"))
    for i in range(8 // lane):
        element = f"a[{8 * lane * i},{8 * lane}]"
        widened = element if lane == 4 else f"{'z' if m[2] else 's'}ext({element})"
        lines += body(f"""
            x = {widened};
            better = zext({before[m[1], sign]});
            from = (better * (address | {lane * i})) + ((1 - better) * from);
            best = lane_{m[1]}_{sign}(best, x, 4);""")
    return "dst, a, address, acc", lines + [pair("from", "best")]


@family(r"vacshSum$")
def add_compare_select(m):
    return "dst, bits, a, b, acc", body("""
        x:16 = lane_sext(acc, 2);
        y:16 = lane_sext(a, 2);
        step:16 = lane_sext(b, 2);
        x = lane_add(x, step, 4);
        y = lane_sub(y, step, 4);
        less:16 = lane_lt_s(y, x, 4);
        chosen:8 = lane_trunc(less, 4);
        bits = lane_sign_mask(chosen, 1);
        x = lane_max_s(x, y, 4);
        dst = lane_sat_s(x, 4);""")


@family(r"vminubPred$")
def min_predicate(m):
    return "bits, a, b", body("""
        less:8 = lane_lt_u(b, a, 1);
        bits = lane_sign_mask(less, 1);""")


# ---- Lane signs and rotations -------------------------------------------------------------


@family(r"vconjSat$")
def conjugate(m):
    return "dst, a", body("""
        even:4 = lane_even(a, 2);
        odd:4 = lane_odd(a, 2);
        wide:8 = lane_sext(odd, 2);
        zero:8 = 0;
        wide = lane_sub(zero, wide, 4);
        odd = lane_sat_s(wide, 4);
        dst = lane_interleave(even, odd, 2);""")


NEGATE = """
    wide:16 = lane_sext({x}, 2);
    zero:16 = 0;
    wide = lane_sub(zero, wide, 4);
    negated:8 = lane_sat_s(wide, 4);
    where:8 = lane_expand_mask({bits}, 2);
    dst = (negated & where) | ({x} & ~where);"""


@family(r"vcnegh$")
def negate_some(m):
    return "dst, a, bits", body(NEGATE.format(x="a", bits="bits"))


@family(r"vrcneghAcc$")
def reduce_negate_some(m):
    return "dst, a, bits, acc", body("""
        wide:16 = lane_sext(a, 2);
        where:16 = lane_expand_mask(bits, 4);
        wide = wide ^ where;
        wide = lane_sub(wide, where, 4);
        words:8 = lane_add_pairs(wide, 4);
        sums:16 = lane_sext(words, 4);
        sum:8 = lane_add_pairs(sums, 8);
        dst = acc + sum;""")


# Two bits a complex number: 1 multiplies by -i, 2 by i, 3 by -1. So 1 and 2 swap its halves,
# then 2 and 3 negate the real part, 1 and 3 the imaginary.
ROTATE = """
    swap:1 = turns & {ones};
    minus:1 = (turns >> 1) & {ones};
    minus = minus | (swap << 1);
    swap = (turns ^ (turns >> 1)) & {ones};
    swap = swap | (swap << 1);"""


@family(r"vcrotate$")
def rotate(m):
    return "dst, a, turns", body(ROTATE.format(ones="5") + """
        even:4 = lane_even(a, 2);
        odd:4 = lane_odd(a, 2);
        swapped:8 = lane_interleave(odd, even, 2);
        moved:8 = lane_expand_mask(swap, 2);
        moved = (swapped & moved) | (a & ~moved);""" + NEGATE.format(x="moved", bits="minus"))


@family(r"vrcrotate(Acc)?$")
def reduce_rotate(m):
    return "dst, a, b, n" + (", acc" if m[1] else ""), body("""
        picked:4 = b >> (n * 8);
        turns:1 = picked:1;""" + ROTATE.format(ones="0x55") + """
        even:4 = lane_even(a, 1);
        odd:4 = lane_odd(a, 1);
        swapped:8 = lane_interleave(odd, even, 1);
        moved:8 = lane_expand_mask(swap, 1);
        moved = (swapped & moved) | (a & ~moved);
        wide:16 = lane_sext(moved, 1);
        where:16 = lane_expand_mask(minus, 2);
        wide = wide ^ where;
        wide = lane_sub(wide, where, 2);
        reals:8 = lane_even(wide, 2);
        imags:8 = lane_odd(wide, 2);
        realw:16 = lane_sext(reals, 2);
        imagw:16 = lane_sext(imags, 2);
        real2:8 = lane_add_pairs(realw, 4);
        imag2:8 = lane_add_pairs(imagw, 4);
        real:4 = lane_add_pairs(real2, 4);
        imag:4 = lane_add_pairs(imag2, 4);
        ?0 real = real + acc[0,32];
        ?0 imag = imag + acc[32,32];
        """ + pair("imag", "real"), m[1])


# ---- Lane shifts, compares, moves -------------------------------------------------------


@family(r"v(asl|asr|lsl|lsr)([hw])R$")
def shift_register(m):  # by a signed seven-bit count
    lane = LANE[m[2]]
    first, second = ("ahead", "back") if m[1] in ("asl", "lsl") else ("back", "ahead")
    return "dst, x, t", body(f"""{COUNT}
        moved:8 = lane_shl(x, {first}, {lane});
        dst = lane_shr_{'s' if m[1][0] == 'a' else 'u'}(moved, {second}, {lane});""")


@family(r"vasrwPack$")
def shift_pack(m):
    return "dst, x, t", body(f"""{COUNT}
        wide:16 = lane_sext(x, 4);
        wide = lane_shl(wide, back, 8);
        wide = lane_shr_s(wide, ahead, 8);
        dst = lane_trunc(wide, 8);""")


@family(r"vlsr([hw])$")
def shift_right(m):
    return "dst, x, n", body(f"dst = lane_shr_u(x, n, {LANE[m[1]]});")


@family(r"vasrhRound$")
def shift_round(m):
    return "dst, x, n", body("""
        wide:16 = lane_sext(x, 2);
        one:16 = lane_splat(1:4, 4);
        wide = lane_shr_s(wide, n, 4);
        wide = lane_add(wide, one, 4);
        wide = lane_shr_s(wide, 1:1, 4);
        dst = lane_trunc(wide, 4);""")


@family(r"vasrhub_(sat|raw)$")
def shift_to_bytes(m):  # raw: rounded, the count one less than written
    return "dst, x, n", body("""
        wide:16 = lane_sext(x, 2);
        wide = lane_shr_s(wide, n, 4);
        ?0 one:16 = lane_splat(1:4, 4);
        ?0 wide = lane_add(wide, one, 4);
        ?0 wide = lane_shr_s(wide, 1:1, 4);
        dst = lane_sat_su(wide, 4);""", m[1] == "raw")


@family(r"vcmp([bhw])\.(eq|gtu?)(Imm)?$")
def compare(m):  # a predicate bit for every byte
    lane = LANE[m[1]]
    unsigned = m[2] == "gtu" or (m[1] == "b" and m[2] == "eq")
    test = {"eq": "eq(a, {b}", "gt": "lt_s({b}, a", "gtu": "lt_u({b}, a"}[m[2]].format(b="with" if m[3] else "b")
    return "bits, a, b", body(f"""
        ?0 with:8 = lane_splat(b, 1);
        ?1 one:{lane} = {'z' if unsigned else 's'}ext(b);
        ?1 with:8 = lane_splat(one, {lane});
        where:8 = lane_{test}, {lane});
        bits = lane_sign_mask(where, 1);""", m[3] and lane == 1, m[3] and lane > 1)


@family(r"vmux$")
def mux(m):
    return "dst, bits, a, b", body("""
        where:8 = lane_expand_mask(bits, 1);
        dst = (a & where) | (b & ~where);""")


@family(r"maskPredicate$")
def mask(m):
    return "dst, bits", body("dst = lane_expand_mask(bits, 1);")


@family(r"shuff([eo])([bh])$")
def shuffle(m):  # e(Rss,Rtt) and o(Rtt,Rss): the lanes of the second operand below
    lane, which = LANE[m[2]], "even" if m[1] == "e" else "odd"
    return "dst, a, b", body(f"""
        low:4 = lane_{which}(b, {lane});
        high:4 = lane_{which}(a, {lane});
        dst = lane_interleave(low, high, {lane});""")


@family(r"packhl$")
def pack_halves(m):
    return "dst, a, b", body("dst = lane_interleave(b, a, 2);")


@family(r"vsplat([bh])$")
def splat(m):
    lane = LANE[m[1]]
    return "dst, x", body(f"""
        one:{lane} = x(0);
        dst = lane_splat(one, {lane});""")


@family(r"v([sz])xtbh$")
def extend_bytes(m):
    return "dst, x", body(f"dst = lane_{m[1]}ext(x, 1);")


@family(r"vtrun([eo])hb$")
def truncate_bytes(m):
    return "dst, x", body(f"dst = lane_{'even' if m[1] == 'e' else 'odd'}(x, 1);")


@family(r"vrndwh(Sat)?$")
def round_words(m):
    return "dst, x", body("""
        wide:16 = lane_sext(x, 4);
        rounding:16 = lane_splat(0x8000:8, 8);
        wide = lane_add(wide, rounding, 8);
        word:8 = lane_TO(wide, 8);
        dst = lane_odd(word, 2);""".replace("TO", "sat_s" if m[1] else "trunc"))


@family(r"vsat(hb|hub|wh|wuh)(Wide)?$")
def saturate_lanes(m):  # Wide: every result in the low half of its source's lane
    wide, narrow = LANE[m[1][0]], LANE[m[1][-1]]
    unsigned = "u" in m[1]
    return "dst, x", body(f"""
        ?0 narrow:4 = lane_sat_s{'u' if unsigned else ''}(x, {wide});
        ?0 dst = lane_{'z' if unsigned else 's'}ext(narrow, {narrow});
        ?1 dst = lane_sat_s{'u' if unsigned else ''}(x, {wide});""", m[2], not m[2])


@family(r"vsat(hb|hub)R$")
def saturate_register(m):
    return "dst, x", body(f"""
        narrow:2 = lane_sat_s{'u' if m[1] == 'hub' else ''}(x, 2);
        dst = zext(narrow);""")
