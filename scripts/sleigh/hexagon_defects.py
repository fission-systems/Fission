"""Constructors of `hexagon.sinc` and `hexagon_float.sinc` that computed something else.

`apply_hexagon_lane_operations.py` lists them.
"""
import re
from itertools import product

def replace(text, old, new, count=1):
    assert text.count(old) == count, (text.count(old), old)
    return text.replace(old, new)


def sub(text, pattern, new, count):
    text, n = re.subn(pattern, new, text, flags=re.M)
    assert n == count, (n, count, pattern)
    return text


def constructors(text, display, edit, count):
    """`edit` the constructors whose display matches, its first line and its body."""
    pattern = re.compile(rf"^:{display}\s+EndPacket\s+is [^{{]*\{{[^}}]*\}}", re.M)
    text, n = pattern.subn(lambda m: edit(m[0]), text)
    assert n == count, (n, count, display)
    return text


def with_body(statements):
    lines = "".join(f"\t{s}\n" for s in statements)
    return lambda c: c[: c.index("{")] + "{\n" + lines + "\tbuild EndPacket;\n}"


def rounded_products(text):
    whole = r"\1\tRd5 = (sext(Rs5HL06) * sext(Rt5HL05)) + 0x8000;\n"
    twice = r"\1\tRd5 = ((sext(Rs5HL06) * sext(Rt5HL05)) << 1) + 0x8000;\n"
    tail = r"\n\s*Rdd?5 = tmp >> (?:16|32);.*\n"
    head = r"^(:mpy\^\":{}\" {},Rs5HL06,Rt5HL05 .*\n?.*\{{\n)\s*tmp:\d = .*" + tail
    text = sub(text, head.format("<<1:rnd", "Rd5"), twice, 1)
    text = sub(text, head.format("rnd", "Rd5"), whole, 1)
    text = sub(text, head.format("<<1:rnd", "Rdd5"), r"\1\tRdd5 = ((sext(Rs5HL06) * sext(Rt5HL05)) << 1) + 0x8000;\n", 1)
    text = sub(text, head.format("rnd", "Rdd5"), r"\1\tRdd5 = (sext(Rs5HL06) * sext(Rt5HL05)) + 0x8000;\n", 1)

    return text


def scalar_results(text):
    text = replace(text, "Rd5 = rd5 - rs5 + Simm32_0512x;", "Rd5 = rd5 - (rs5 + Simm32_0512x);")

    text = sub(text, r"^(:normamt [^{]*\{[^}]*?)countLeadingBits\((\w+)\);", r"\1lzcount(\2) + lzcount(~\2) - 1;", 2)
    text = replace(text, "{ tmp:1 = !pu1617; export tmp; }", "{ tmp:1 = ~pu1617; export tmp; }")
    extend = [("addSat16(temp, Rs5HL06, rt5L);\n\tRd5 = zext(temp);", "addSat16(temp, Rs5HL06, rt5L);\n\tRd5 = sext(temp);"),
        ("subSat16(Rd5, rt5L, Rs5HL06);", "local difference:2;\n\tsubSat16(difference, rt5L, Rs5HL06);\n\tRd5 = sext(difference);")]
    for old, new in extend:
        text = replace(text, old, new)

    return text


def fields(text):
    # The field `width` bits wide at `offset`, a width of 0 giving 0. The register forms
    # take both from Rtt; a negative offset moves the source left.
    forms = [("Rd5", "rs5", "Uimm8_0812", "Uimm8_2122_0507", 4), ("Rdd5", "rss5", "Uimm8_0813", "Uimm8_2123_0507", 8)]
    for d, s, width, offset, size in forms:
        bits = 8 * size
        by_register = [
            "local width:1 = rtt5h:1 & 0x3f;",
            "local offset:1 = (rt5:1 << 1) s>> 1;",
            "local right:1 = zext(offset s>= 0) * offset;",
            "local left:1 = zext(offset s< 0) * -offset;",
        ]
        usource = "zext(rs5)" if size == 4 else "rss5"
        keep = "local unused:1 = 64 - width;"
        result = "Rd5 = field:4;" if size == 4 else "Rdd5 = field;"
        for name, shift in (("extract", "s>>"), ("extractu", ">>")):
            text = constructors(text, f"{name} {d},{s},{width},{offset}", with_body([
                f"local unused:1 = {bits} - {width};",
                f"local field:{size} = {s} >> {offset};",
                f"{d} = (field << unused) {shift} unused;",
            ]), 1)
            text = constructors(text, f"{name} {d},{s},rtt5", with_body(by_register + [
                f"local source:8 = {usource};",
                "local field:8 = (source >> right) << left;",
                keep,
                f"field = (field << unused) {shift} unused;",
                result,
            ]), 1)
        text = constructors(text, f"insert {d},{s},rtt5", with_body(by_register[:2] + [
            "local mask:8 = (1 << width) - 1;",
            f"local source:8 = {usource};",
            f"local old:8 = {'zext(rd5)' if size == 4 else 'rdd5'};",
            "local field:8 = (old & ~(mask << offset)) | ((source & mask) << offset);",
            "field = zext(offset s>= 0) * field;",
            result,
        ]), 1)

    return text


def table_indexes(text):
    for lane, scale in (("b", 0), ("h", 1), ("w", 2), ("d", 3)):
        text = constructors(text, rf'tableidx{lane}\^":raw" Rd5,rs5,Uimm8_21_0507,Simm8_0813', with_body([
            f"local offset:1 = Simm8_0813 + {scale};",
            "local right:1 = zext(offset s>= 0) * offset;",
            "local left:1 = zext(offset s< 0) * -offset;",
            f"local mask:4 = ((1 << Uimm8_21_0507) - 1) << {scale};",
            f"local index:4 = ((rs5 >> right) << left) << {scale};",
            "Rd5 = (rd5 & ~mask) | (index & mask);",
        ]), 1)

    return text


def lanes(text):
    text = constructors(text, r"packhl(?:\^\":deprecated\")? Rdd5,rs5,rt5", with_body(["packhl(Rdd5, rs5, rt5);"]), 2)
    text = constructors(text, "mask Rdd5,pu0809", with_body(["maskPredicate(Rdd5, pu0809);"]), 1)
    text = sub(text, r"^(:mask Rd5,Uimm8_0812,.*\n?.*\{[^}]*?;)\s*\}", r"\1\n\tbuild EndPacket;\n}", 1)
    text = constructors(text, "or Rx5,Uimm32_2123_13_0507_03x,ShiftRx_D04_I0812", lambda c: replace(c, "03x & ShiftRx_D04_I0812;", "03x | ShiftRx_D04_I0812;"), 1)

    text = constructors(text, "vnavgh Rd5,rt5,rs5", with_body(["vnavghR(Rd5, rt5, rs5);"]), 1)
    text = constructors(text, "vnavgh Rdd5,rtt5,rss5", with_body(["vnavgh(Rdd5, rtt5, rss5);"]), 1)
    text = constructors(text, "vnavgw Rdd5,rtt5,rss5", with_body(["vnavgw(Rdd5, rtt5, rss5);"]), 1)
    text = constructors(text, 'vavgh":crnd" Rdd5,rss5,rtt5', with_body(["vavghCrnd(Rdd5, rss5, rtt5);"]), 1)
    text = constructors(text, 'vavgw":crnd" Rdd5,rss5,rtt5', with_body(["vavgwCrnd(Rdd5, rss5, rtt5);"]), 1)
    text = constructors(text, 'vasrh":raw" Rdd5,rss5,Uimm8_0811', with_body(["vasrhRound(Rdd5, rss5, Uimm8_0811);"]), 1)
    for op in ("vaslh", "vaslw", "vasrh", "vasrw", "vlslh", "vlslw", "vlsrh", "vlsrw"):
        text = constructors(text, f"{op} Rdd5,rss5,rt5", with_body([f"{op}R(Rdd5, rss5, rt5:1);"]), 1)
    text = constructors(text, "vasrw Rd5,rss5,rt5", with_body(["vasrwPack(Rd5, rss5, rt5:1);"]), 1)

    text = replace(text, "sat:1 = (rs5 > 0x7f);", "sat:1 = (rs5 > 0xff);")
    text = replace(text, "sat:1 = (rs5 > 0x7fff);", "sat:1 = (rs5 > 0xffff);")

    return text


def byte_loads(text):
    # A pair of bytes, or four, each to a halfword.
    text = sub(text, r"^macro unpack(16to32|32to64)\((\w+), (\w+)\) \{[^}]*\}", r"macro unpack\1(\2, \3) {\n\t\3 = lane_zext(\2, 1:1);\n}", 2)
    text = sub(text, r"^define pcodeop membh(32|64);.*\n", "", 2)
    operand = lambda m, lane: re.sub(r"b\d?$", lane, m)
    text = sub(text, r"^(:membh (Rdd?5),)(\w+)( EndPacket\s+is .*& )\3( .*\{\n)\s*\2 = membh\d\d\(\3\);",
        lambda m: f"{m[1]}{(o := operand(m[3], 'w' if m[2] == 'Rdd5' else 'h'))}{m[4]}{o}{m[5]}\t{m[2]} = lane_sext({o}, 1:1);", 14)

    text = sub(text, r"^LdMem(?:RsRelx|AIS4|AIS4CircMu)C9b[12]:.*\n", "", 6)

    text = sub(text, r"^\tptr:4 = \(rx5 & 0xffff0000\) \+ bitReverse\(rx5 & 0x0ffff\);",
        "\tlocal low:2 = lane_bit_reverse(rx5:2, 2:1);\n\tptr:4 = (rx5 & 0xffff0000) + zext(low);", 4)

    return text


def encodings(text):
    text = sub(text, r'^(:cmpy[ir]w":<<1:(?:rnd:)?sat" )Rdd5(.*) Rdd5 (.*\{\n\s*)Rdd5 ', r"\1Rd5\2 Rd5 \3Rd5 ", 8)
    plain, conjugate = "op2127=0x4c & op13=0 & op0507=4", "op2127=0x4d & op13=0 & op0507=0"
    named = r':cmpyiw":<<1:rnd:sat" Rd5,rss5,{} EndPacket  is iclass=0xe & '
    text = sub(text, re.escape(named.format("rtt5") + plain), named.format("rtt5") + conjugate, 1)
    text = sub(text, re.escape(named.format('Rtt5Conjugate^"*"') + conjugate), named.format('Rtt5Conjugate^"*"') + plain, 1)
    text = replace(text, 'Rtt5Conjugate^"*"', "Rtt5Conjugate", text.count('Rtt5Conjugate^"*"'))
    text = sub(text, r"^(Rtt?5Conjugate:.*)\{ tmp:\d = conjugate\((\w+)\); export tmp; \}", r"\1{ export \2; }", 2)
    text = replace(text, "define pcodeop conjugate;", "")

    return text


def accumulators(text):
    text = sub(text, r"^\tRdd5 = vacshSum\(rss5, rtt5, Rdd5\);\n\tpu0506_ = vacshPred\(rss5, rtt5\);", "\tvacshSum(Rdd5, pu0506_, rss5, rtt5, rdd5);", 1)
    text = sub(text, r"^(:vacsh Rdd5,.*& pu0506_ & )(Rdd5 )", r"\1rdd5 & \2", 1)
    # The register of the last packet, not the one this packet has yet to write
    text = sub(text, r"^(:vr(?:min|max)u?[hw] Rdd0812,.*& )(Rdd0812 & .*\{\n.*, )R(dd0812\);)", r"\1rdd0812 & \2r\3", 8)
    text = sub(text, r"^(:mem[bh]_fifo Rdd5,.*& )(Rdd5 & [^{]*\{[^}]*= \()Rdd5 >>", r"\1rdd5 & \2rdd5 >>", 14)
    text = sub(text, r"^define pcodeop vacshPred;.*\n", "", 1)
    return text


def defects(text):
    for fix in (rounded_products, scalar_results, fields, table_indexes, lanes, byte_loads, encodings, accumulators):
        text = fix(text)
    return text


MODE = ["local mode:1 = USR[22,2];", "mode = mode ^ (mode >> 1);"]  # to nearest, zero, down, up


SINGLE, DOUBLE = ("sf", "rs5", 4), ("df", "rss5", 8)


def unsigned_word(d):
    return ["local wide:8 = trunc(value);", "local low:4 = lane_sat_su(wide, 8:1);", f"{d} = low | invalid;"]


def unsigned_double_word(d, size):
    """`trunc` is signed: the upper half of the range goes through the lower."""
    top = {4: "0x5f000000:4", 8: "0x43e0000000000000:8"}[size]
    return [
        f"local top:{size} = {top};",
        "local low:8 = trunc(value);",
        "local high:8 = trunc(value f- top);",
        "local large:1 = top f<= value;",
        f"local negative:1 = value f< 0:{size};",
        "low = (zext(!large && !negative) * low) | (zext(large) * (high ^ 0x8000000000000000));",
        f"{d} = low | invalid;",
    ]


def conversion(text, source, target, chop):
    s, x, size = source
    d, suffix, bits = target
    rounded = [f"local value:{size} = {x};"] if chop else [*MODE, f"local value:{size} = round_to_integral({x}, mode);"]
    head = [*rounded, f"local invalid:{bits // 8} = -zext(nan({x}));"]
    name = f"convert_{s}2{{}}{suffix}" + re.escape(f"^{chop}" if chop else "") + f" {d},{x}"
    text = constructors(text, name.format(""), with_body([*head, f"{d} = trunc(value) | invalid;"]), 1)
    unsigned = unsigned_word(d) if suffix == "w" else unsigned_double_word(d, size)
    return constructors(text, name.format("u"), with_body([*head, *unsigned]), 1)


def classification(text, source):
    s, x, size = source
    one, infinity = {4: ("0x00800000", "0x7f800000"), 8: ("0x0010000000000000", "0x7ff0000000000000")}[size]
    mask = "Uimm8_0812" if size == 4 else "Uimm8_0509"
    text = constructors(text, f"{s}class Pd2,{x},{mask}", with_body([
        f"local magnitude:{size} = {x} & {'0x7fffffff' if size == 4 else '0x7fffffffffffffff'};",
        "local class:1 = magnitude == 0;",
        f"class = class | ((magnitude >= {one} && magnitude < {infinity}) << 1);",
        f"class = class | ((magnitude != 0 && magnitude < {one}) << 2);",
        f"class = class | ((magnitude == {infinity}) << 3);",
        f"class = class | ((magnitude > {infinity}) << 4);",
        f"Pd2 = Pd2 & (((class & {mask}) != 0) * 0xff);",
    ]), 1)
    return text


def unordered(text, source):
    s, x, _ = source
    # The operands went through a conversion to their own size, an operation a NaN has no
    # defined result for.
    y = x.replace("s", "t")
    text = constructors(text, f"{s}cmp.uo Pd2,{x},{y}", with_body([
        f"local unordered:1 = nan({x}) || nan({y});",
        "Pd2 = Pd2 & (unordered * 0xff);",
    ]), 1)
    return text


def extrema(text, source):
    s, x, _ = source
    y = x.replace("s", "t")
    # A NaN gives way to a number, and -0 is below +0.
    d = x.replace("s", "D", 1).replace("s", "d").replace("rD", "Rd")
    for op, first, second, zeros in (("max", y, x, "&"), ("min", x, y, "|")):
        text = constructors(text, f"{s}{op} {d},{x},{y}", with_body([
            f"if (nan({y})) goto <first>;",
            f"if (nan({x}) || ({second} f< {first})) goto <second>;",
            f"if ({first} f< {second}) goto <first>;",
            f"{d} = {x} {zeros} {y};",
            "goto <done>;",
            "<second>",
            f"{d} = {y};",
            "goto <done>;",
            "<first>",
            f"{d} = {x};",
            f"if (!nan({x})) goto <done>;",
            f"{d} = -1;",
            "<done>",
        ]), 1)
    return text


def products(text):
    infinite = "(({} & 0x7fffffff) == 0x7f800000)"
    for sign, minus in (("+", ""), ("-", "f- ")):
        accumulate = f"Rd5 = fused_multiply_add({minus}rs5, rt5, rd5);"
        text = constructors(text, re.escape(f"sfmpy{sign}=") + " Rd5,rs5,rt5", with_body([accumulate]), 1)
        # :lib: a finite sum too large gives the largest number, a zero product leaves a zero's
        # sign alone, and in `+=` infinities of unlike sign add to 0. In `-=` they do not in QEMU.
        text = constructors(text, re.escape(f'sfmpy{sign}=^":lib"') + " Rd5,rs5,rt5", with_body([
            *(f"local {x}:1 = {infinite.format(r)};" for x, r in (("infs", "rs5"), ("inft", "rt5"), ("infx", "rd5"))),
            *([] if minus else [
                "local product:1 = (infs && (rt5 f!= 0:4)) || (inft && (rs5 f!= 0:4));",
                "local opposite:1 = (rs5 ^ rt5 ^ rd5) s< 0;",
                "product = product && !nan(rs5) && !nan(rt5);",
                "Rd5 = 0;",
                "if (infx && product && opposite) goto <done>;",
            ]),
            "local nothing:1 = (rd5 f== 0:4) && ((rs5 f== 0:4) || (rt5 f== 0:4));",
            "nothing = nothing && !(infs || inft || nan(rs5) || nan(rt5));",
            "Rd5 = rd5;",
            "if (nothing) goto <done>;",
            accumulate,
            f"local over:1 = {infinite.format('Rd5')} && !(infs || inft || infx);",
            "Rd5 = Rd5 - zext(over);",
            "<done>",
        ]), 1)
    return text


def float_defects(text):
    for source in (SINGLE, DOUBLE):
        for target, chop in product((("Rd5", "w", 32), ("Rdd5", "d", 64)), ("", '":chop"')):
            text = conversion(text, source, target, chop)
        for fix in (classification, unordered, extrema):
            text = fix(text, source)
    text = products(text)
    text = sub(text, r"^define pcodeop (convertFloat2UInt|chopFloat2UInt|isClassifiedFloat);.*\n", "", 3)
    return text
