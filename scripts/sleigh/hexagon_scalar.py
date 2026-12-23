"""Hexagon macros: saturation, rounding and bits."""
from hexagon_macros import COUNT, body, family


@family(r"(u?)saturate(8|16|32)$")
def saturate(m):
    wide = {"8": 4, "16": 4, "32": 8}[m[2]]
    return "dst, x", body(f"dst = lane_sat_s{'u' if m[1] else ''}(x, {wide});")


@family(r"roundArithmetic$")
def round_arithmetic(m):  # half up; a count of 0 makes the second shift too far, so adds 0
    return "dst, x, n", body("""
        up:1 = n - 1;
        dst = (x s>> n) + ((x >> up) & 1);""")


@family(r"roundArithmeticSaturate$")
def round_arithmetic_saturate(m):
    return "dst, x, n", body("""
        half:8 = (1 << n) >> 1;
        sum:8 = sext(x) + half;
        sat:4 = lane_sat_s(sum, 8);
        dst = sat s>> n;""")


@family(r"roundArithmeticPSat$")
def round_pair_saturate(m):
    return "dst, x", body("""
        half:16 = 0x80000000;
        sum:16 = sext(x) + half;
        sat:8 = lane_sat_s(sum, 16);
        dst = sat(4);""")


@family(r"roundConvergent$")
def round_convergent(m):  # halves to even
    return "dst, x, n", body("""
        one:8 = 1 << n;
        half:8 = one >> 1;
        wide:8 = sext(x);
        quotient:8 = wide s>> n;
        rest:8 = (wide & (one - 1)) + (quotient & 1);
        up:1 = (half != 0) && (rest > half);
        quotient = quotient + zext(up);
        dst = quotient:4;""")


@family(r"roundConvergentPair$")
def round_convergent_pair(m):
    pattern = round_convergent(m)[1]
    pattern[2:4] = ["quotient:8 = x s>> n;"]
    return "dst, x, n", [l.replace("wide", "x").replace("quotient:4", "quotient") for l in pattern]


@family(r"addSat$")
def add_sat(m):
    return "dst, a, b", body("""
        sum:16 = sext(a) + sext(b);
        dst = lane_sat_s(sum, 16);""")


@family(r"subSatX16$")
def sub_sat_x16(m):
    return "dst, a, b", body("""
        difference:4 = sext(a) - sext(b);
        half:2 = lane_sat_s(difference, 4);
        dst = zext(half) << 16;""")


@family(r"(asl|asr)Sat$")
def shift_sat(m):  # by a signed seven-bit count
    first, second = ("ahead", "back") if m[1] == "asl" else ("back", "ahead")
    return "dst, x, t", body(f"""{COUNT}
        wide:16 = sext(x);
        wide = (wide << {first}) s>> {second};
        dst = lane_sat_s(wide, 16);""")


@family(r"clip$|vclip$")
def clip(m):
    size = 8 if m[0] == "vclip" else 4
    return "dst, x, n", body(f"""
        top:4 = (1 << n) - 1;
        bottom:4 = ~top;
        tops:{size} = lane_splat(top, 4);
        bottoms:{size} = lane_splat(bottom, 4);
        least:{size} = lane_min_s(x, tops, 4);
        dst = lane_max_s(least, bottoms, 4);""")


@family(r"countLeadingBits$")
def leading_bits(m):  # one of the counts is zero
    return "dst, x", body("dst = lzcount(x) + lzcount(~x);")


@family(r"countTrailing(Zeros|Ones)$")
def trailing(m):
    ones = "~x & (x - 1)" if m[1] == "Zeros" else "x & ~(x + 1)"
    return "dst, x", body(f"dst = popcount({ones});")


@family(r"bitReverse$")
def bit_reverse(m):
    return "dst, x, size", body("dst = lane_bit_reverse(x, size);")


@family(r"parity$")
def parity(m):
    return "dst, a, b", body("dst = popcount(a & b) & 1;")


@family(r"lfs$")
def lfs(m):
    return "dst, a, b", body("""
        odd:8 = popcount(a & b) & 1;
        dst = (a >> 1) | (odd << 63);""")


@family(r"modwrap$")
def modwrap(m):
    return "dst, a, b", body("""
        below:1 = a s< 0;
        above:1 = !below && (a >= b);
        dst = a + (zext(below) * b) - (zext(above) * b);""")


@family(r"fastcorner9$")
def fastcorner9(m):  # nine set bits in a row somewhere in the ring of sixteen
    return "dst, a, b", body("""
        run:4 = (zext(a) << 8) | zext(b);
        run = run | (run << 16);
        run = run & (run >> 1);
        run = run & (run >> 2);
        run = run & (run >> 4);
        run = run & (run >> 1);
        dst = (run != 0) * 0xff;""")


@family(r"interleave$")
def interleave(m):  # squaring a polynomial over GF(2) puts a zero after every bit
    return "dst, x", body("""
        low:4 = x(0);
        high:4 = x(4);
        even:8 = carryless_multiply(low, low);
        odd:8 = carryless_multiply(high, high);
        dst = (odd << 1) | even;""")


@family(r"deinterleave$")
def deinterleave(m):
    steps = [(1, 0x2222222222222222), (2, 0x0C0C0C0C0C0C0C0C), (4, 0x00F000F000F000F0), (8, 0x0000FF000000FF00), (16, 0x00000000FFFF0000)]
    lines = ["bits:8 = x;", "moved:8 = 0;"]
    for by, mask in steps:
        lines += [f"moved = ((bits >> {by}) ^ bits) & {mask:#x};", f"bits = bits ^ moved ^ (moved << {by});"]
    return "dst, x", lines + ["dst = bits;"]


@family(r"pmpyw$")
def pmpyw(m):
    return "dst, a, b", body("dst = carryless_multiply(a, b);")


@family(r"vpmpyh(XorAcc)?$")
def vpmpyh(m):
    return "dst, a, b" + (", acc" if m[1] else ""), body("""
        la:2 = a(0);
        ha:2 = a(2);
        lb:2 = b(0);
        hb:2 = b(2);
        low:4 = carryless_multiply(la, lb);
        high:4 = carryless_multiply(ha, hb);
        product:8 = lane_interleave(low, high, 2);
        ?0 product = product ^ acc;
        dst = product;""", m[1])
