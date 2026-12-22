"""Hexagon macros: scalar, complex and lane products."""
from hexagon_macros import body, family, pair


@family(r"mpy(X2)?(Rnd)?Sat(Add|Sub)?$")
def mpy_half(m):
    sign = "-" if m[3] == "Sub" else "+"
    return "dst, a, b" + (", acc" if m[3] else ""), body(f"""
        product:8 = sext(a) * sext(b);
        ?0 product = product << 1;
        ?1 product = product + 0x8000;
        ?2 product = sext(acc) {sign} product;
        dst = lane_sat_s(product, 8);""", m[1], m[2], m[3])


@family(r"mpyX2SatUpper$")
def mpy_upper(m):  # n: the bits of b
    return "dst, a, b, n", body("""
        product:8 = sext(a) * sext(b);
        product = product s>> (n - 1);
        dst = lane_sat_s(product, 8);""")


@family(r"mpyX2RndSatUpper$")
def mpy_upper_round(m):
    return "dst, a, b, n", body("""
        product:8 = sext(a) * sext(b);
        product = ((product << 1) + 0x8000) s>> n;
        dst = lane_sat_s(product, 8);""")


@family(r"mpyX2Sat(Add|Sub)Upper$")
def mpy_upper_accumulate(m):
    add = m[1] == "Add"
    return "dst, a, b" + (", n, acc" if add else ", acc"), body(f"""
        product:8 = sext(a) * sext(b);
        product = sext(acc) {'+' if add else '-'} (product s>> 31);
        dst = lane_sat_s(product, 8);""")


# ---- Complex products: the imaginary part is the upper half -------------------------------


def complex_parts(size, bits, names, at=0):
    """The product, its real and imaginary part named by `names`, of the complex numbers at bit `at` of a and b."""
    real, imag = names
    parts = [f"{v}{p}:{size} = sext({v}[{at + shift},{bits}]);" for v in "ab" for p, shift in (("r", 0), ("i", bits))]
    out = []
    if real:
        out.append(f"{real}:{size} = (ar * br) - (ai * bi);")
    if imag:
        out.append(f"{imag}:{size} = (ai * br) + (ar * bi);")
    return parts, out


def conjugated(parts, conj):
    return parts + (["bi = -bi;"] if conj else [])


@family(r"cmpy(X2)?(Rnd)?Sat(Add|Sub)?(Conj)?$")
def cmpy(m):
    x2, rnd, acc, conj = m.groups()
    parts, out = complex_parts(8, 16, ("real", "imag"))
    sign = "-" if acc == "Sub" else "+"
    lines = conjugated(parts, conj) + out
    for part, at in (("real", 0), ("imag", 32)):
        lines += body(f"""
            ?0 {part} = {part} << 1;
            ?1 {part} = {part} + 0x8000;
            ?2 {part} = sext(acc[{at},32]) {sign} {part};""", x2, rnd, acc)
    lines += body("""
        low:4 = lane_sat_s(real, 8);
        high:4 = lane_sat_s(imag, 8);""")
    lines.append("dst = (high & 0xffff0000) | (low >> 16);" if rnd else pair("high", "low"))
    return "dst, a, b" + (", acc" if acc else ""), lines


@family(r"cmpy([ir])w(X2)?(Rnd)?(Sat|Add)?(Conj)?$")
def cmpy_word(m):
    part, x2, rnd, kind, conj = m.groups()
    acc, sat = kind == "Add", kind == "Sat"
    parts, out = complex_parts(16, 32, ("part", None) if part == "r" else (None, "part"))
    return ("dst, acc, a, b" if acc else "dst, a, b"), conjugated(parts, conj) + out + body("""
        ?0 part = part << 1;
        ?1 part = part + 0x80000000;
        ?2 part = part s>> 32;
        ?2 dst = lane_sat_s(part, 16);
        ?3 dst = acc + part:8;
        ?4 dst = part:8;""", x2, rnd, sat, acc, not kind)


@family(r"cmpy([ir])whX2RndSat(Conj)?$")
def cmpy_word_half(m):  # a: words, b: halfwords
    sign = lambda negative: "-" if negative else "+"
    first, second, negative = ("br", "bi", not m[2]) if m[1] == "r" else ("bi", "br", False)
    first = f"-({first} * ar)" if m[1] == "i" and m[2] else f"({first} * ar)"
    return "dst, old, a, b", body(f"""
        ar:8 = sext(a[0,32]);
        ai:8 = sext(a[32,32]);
        br:8 = sext(b[0,16]);
        bi:8 = sext(b[16,16]);
        part:8 = {first} {sign(negative)} ({second} * ai);
        part = (part + 0x4000) s>> 15;
        dst = lane_sat_s(part, 8);""")


@family(r"vcmpy([ir])(X2)?Sat(Acc)?$")
def vcmpy(m):
    part = "i" if m[0].startswith("vcmpyi") else "r"
    acc = m[0].endswith("Acc")
    lines = []
    for name, at in (("low", 0), ("high", 32)):
        parts, out = complex_parts(8, 16, ("part", None) if part == "r" else (None, "part"), at)
        lines += [l if not lines or ":8" not in l else l.replace(":8", "", 1) for l in parts + out]
        lines += body(f"""
            ?0 part = part << 1;
            ?1 part = part + sext(acc[{at},32]);
            {name}:4 = lane_sat_s(part, 8);""", m[2], acc)
    return "dst, a, b" + (", acc" if acc else ""), lines + [pair("high", "low")]


@family(r"vrcmpy([ir])(Add)?(Conj)?$")
def vrcmpy(m):
    part, acc, conj = m.groups()
    lines = []
    for name, at in (("low", 0), ("high", 32)):
        parts, out = complex_parts(8, 16, (name, None) if part == "r" else (None, name), at)
        parts = conjugated(parts, conj)
        lines += [l.replace(":8", "", 1) for l in parts] if lines else parts
        lines += out
    return "dst, a, b" + (", acc" if acc else ""), lines + body("""
        ?0 low = low + acc;
        dst = low + high;""", acc)


@family(r"vrcmpysX2(Rnd)?Sat(Acc)?(Hi|Lo)$")
def vrcmpys(m):  # both complex numbers of a, scaled by the halves of one word of b
    rnd, acc, which = m.groups()
    at = 32 if which == "Hi" else 0
    lines = body(f"""
        b0:8 = sext(b[{at},16]);
        b1:8 = sext(b[{at + 16},16]);
        real:8 = (sext(a[0,16]) * b0) + (sext(a[32,16]) * b1);
        imag:8 = (sext(a[16,16]) * b0) + (sext(a[48,16]) * b1);""")
    for part, word in (("real", 0), ("imag", 32)):
        lines += body(f"""
            {part} = {part} << 1;
            ?0 {part} = {part} + 0x8000;
            ?1 {part} = {part} + sext(acc[{word},32]);""", rnd, acc)
    lines += body("""
        low:4 = lane_sat_s(real, 8);
        high:4 = lane_sat_s(imag, 8);""")
    lines.append("dst = (high & 0xffff0000) | (low >> 16);" if rnd else pair("high", "low"))
    return "dst, a, b" + (", acc" if acc else ""), lines


# ---- Lane products ----------------------------------------------------------------------


@family(r"vmpyw([eo])(u?)h(X2)?(Rnd)?Sat(Add|Acc)?$")
def vmpy_word_half(m):
    odd, u, x2, rnd, acc = m[1] == "o", m[2], m[3], m[4], m[5]
    return "dst, a, b" + (", acc" if acc else ""), body(f"""
        words:16 = lane_sext(a, 4);
        half:4 = lane_{'odd' if odd else 'even'}(b, 2);
        halves:16 = lane_{'z' if u else 's'}ext(half, 2);
        product:16 = lane_mul(words, halves, 8);
        ?0 product = lane_shl(product, 1:1, 8);
        ?1 rounding:16 = lane_splat(0x8000:8, 8);
        ?1 product = lane_add(product, rounding, 8);
        product = lane_shr_s(product, 16:1, 8);
        ?2 old:16 = lane_sext(acc, 4);
        ?2 product = lane_add(product, old, 8);
        dst = lane_sat_s(product, 8);""", x2, rnd, acc)


@family(r"vrmpyw([eo])h(X2)?(Acc)?$")
def vrmpy_word_half(m):
    return "dst, a, b" + (", acc" if m[3] else ""), body(f"""
        words:16 = lane_sext(a, 4);
        half:4 = lane_{'odd' if m[1] == 'o' else 'even'}(b, 2);
        halves:16 = lane_sext(half, 2);
        product:16 = lane_mul(words, halves, 8);
        ?0 product = lane_shl(product, 1:1, 8);
        sum:8 = lane_add_pairs(product, 8);
        ?1 sum = sum + acc;
        dst = sum;""", m[2], m[3])


@family(r"vrmpyh(Add)?$")
def vrmpy_half(m):
    return "dst, a, b" + (", acc" if m[1] else ""), body("""
        wa:16 = lane_sext(a, 2);
        wb:16 = lane_sext(b, 2);
        product:16 = lane_mul(wa, wb, 4);
        even:8 = lane_even(product, 4);
        odd:8 = lane_odd(product, 4);
        evens:16 = lane_sext(even, 4);
        odds:16 = lane_sext(odd, 4);
        pairs:16 = lane_add(evens, odds, 8);
        sum:8 = lane_add_pairs(pairs, 8);
        ?0 sum = sum + acc;
        dst = sum;""", m[1])


@family(r"vrmpyb([su])u?(Acc)?$")
def vrmpy_byte(m):
    return "dst, a, b" + (", acc" if m[2] else ""), body(f"""
        wa:16 = lane_{'s' if m[1] == 's' else 'z'}ext(a, 1);
        wb:16 = lane_zext(b, 1);
        product:16 = lane_mul(wa, wb, 2);
        even:8 = lane_even(product, 2);
        odd:8 = lane_odd(product, 2);
        evens:16 = lane_{'s' if m[1] == 's' else 'z'}ext(even, 2);
        odds:16 = lane_{'s' if m[1] == 's' else 'z'}ext(odd, 2);
        pairs:16 = lane_add(evens, odds, 4);
        sum:8 = lane_add_pairs(pairs, 4);
        ?0 sum = lane_add(sum, acc, 4);
        dst = sum;""", m[2])


@family(r"vdmpybsuSat(Add)?$")
def vdmpy_byte(m):
    return "dst, a, b" + (", acc" if m[1] else ""), body("""
        wa:16 = lane_sext(a, 1);
        wb:16 = lane_zext(b, 1);
        product:16 = lane_mul(wa, wb, 2);
        even:8 = lane_even(product, 2);
        odd:8 = lane_odd(product, 2);
        sum:16 = lane_sext(even, 2);
        term:16 = lane_sext(odd, 2);
        sum = lane_add(sum, term, 4);
        ?0 term = lane_sext(acc, 2);
        ?0 sum = lane_add(sum, term, 4);
        dst = lane_sat_s(sum, 4);""", m[1])


@family(r"vmpyb([su])u?(Acc|Add)?$")
def vmpy_byte(m):
    return "dst, a, b" + (", acc" if m[2] else ""), body(f"""
        wa:8 = lane_{'s' if m[1] == 's' else 'z'}ext(a, 1);
        wb:8 = lane_zext(b, 1);
        product:8 = lane_mul(wa, wb, 2);
        ?0 product = lane_add(product, acc, 2);
        dst = product;""", m[2])


@family(r"vmpy(e?)h(su)?(X2)?(Rnd)?(Sat)?(Add)?$")
def vmpy_half(m):
    even, su, x2, rnd, sat, acc = m.groups()
    a, b = ("ha", "hb") if even else ("a", "b")
    return "dst, a, b" + (", acc" if acc else ""), body(f"""
        ?0 ha:4 = lane_even(a, 2);
        ?0 hb:4 = lane_even(b, 2);
        wa:16 = lane_sext({a}, 2);
        wb:16 = lane_{'z' if su else 's'}ext({b}, 2);
        product:16 = lane_mul(wa, wb, 8);
        ?1 product = lane_shl(product, 1:1, 8);
        ?2 term:16 = lane_splat(0x8000:8, 8);
        ?3 term:16 = lane_sext(acc, 4);
        ?4 product = lane_add(product, term, 8);
        ?5 word:8 = lane_sat_s(product, 8);
        ?5 dst = lane_odd(word, 2);
        ?6 dst = lane_{'sat_s' if sat else 'trunc'}(product, 8);""",
        even, x2, rnd, acc, rnd or acc, rnd, not rnd)


@family(r"vdmpy(X2)?(Rnd)?Sat(Add)?$")
def vdmpy(m):
    x2, rnd, acc = m.groups()
    return "dst, a, b" + (", acc" if acc else ""), body("""
        wa:16 = lane_sext(a, 2);
        wb:16 = lane_sext(b, 2);
        product:16 = lane_mul(wa, wb, 4);
        even:8 = lane_even(product, 4);
        odd:8 = lane_odd(product, 4);
        sum:16 = lane_sext(even, 4);
        term:16 = lane_sext(odd, 4);
        sum = lane_add(sum, term, 8);
        ?0 sum = lane_shl(sum, 1:1, 8);
        ?1 term = lane_splat(0x8000:8, 8);
        ?2 term = lane_sext(acc, 4);
        ?3 sum = lane_add(sum, term, 8);
        ?1 word:8 = lane_sat_s(sum, 8);
        ?1 dst = lane_odd(word, 2);
        ?4 dst = lane_sat_s(sum, 8);""", x2, rnd, acc, rnd or acc, not rnd)
