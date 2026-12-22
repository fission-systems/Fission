"""LSX and LASX moves between lanes, registers and memory."""
from itertools import product

from loongarch_bodies import BLOCK, LANE, lane, splat

WIDER = {"b": "h", "h": "w", "w": "d", "d": "q"}
ONES = {n: hex((1 << 8 * n) - 1) for n in (1, 2, 4, 8)}
INDEX_BITS = {1: 4, 2: 3, 4: 2, 8: 1}


def packs(v):
    for x, (which, op) in product("bhwd", (("ev", "even"), ("od", "odd"))):
        n = LANE[x]
        pick = f"local k:H = {lane(op, 'K', n=n)}; local j:H = {lane(op, 'J', n=n)};"
        v.add(f"pack{which}.{x}", f"{pick} D = {lane('interleave', 'k', 'j', n=n)};")
        v.add(f"pick{which}.{x}", f"{pick} D = {lane('interleave', 'k', 'j', n=8)};")
    for x, (which, op) in product("bhwd", (("l", "even"), ("h", "odd"))):
        v.add(f"ilv{which}.{x}", f"""local k:H = {lane(op, 'K', n=8)}; local j:H = {lane(op, 'J', n=8)};
            D = {lane('interleave', 'k', 'j', n=LANE[x])};""")


def extensions(v):
    for x, (u, extend) in product("bhwd", (("", "sext"), ("u", "zext"))):
        v.add(f"exth.{WIDER[x]}{u}.{x}{u}", f"local half:H = {lane('odd', 'J', n=8)}; D = {lane(extend, 'half', n=LANE[x])};")
    for u, extend in (("", "sext"), ("u", "zext")):
        v.add(f"extl.q{u}.d{u}", f"local half:H = {lane('even', 'J', n=8)}; D = {lane(extend, 'half', n=8)};")


def general(n):
    """The low `n` bytes of a general register, which has four on LA32."""
    return "sext(RJsrc)" if n == 8 else f"RJsrc:{n}"


def copies(v):
    """One element of each 128-bit half in all of its elements."""
    by_number = "replvei" if v.width == BLOCK else "repl128vei"
    for x in "bhwd":
        n = LANE[x]
        copy = f"local all:16 = j >> (at * {8 * n}); local one:{n} = all:{n}; local r:16 = {lane('splat', 'one', n=n)};"
        v.add_blocks(f"replve.{x}", f"local at:1 = RKsrc:1 & {BLOCK // n - 1}; {copy}")
        v.add_blocks(f"{by_number}.{x}", f"local at:1 = imm10_{INDEX_BITS[n]}; {copy}" if n < 8 else f"local at:1 = imm10_1; {copy}")
        v.add(f"replgr2vr.{x}", f"local one:{n} = {general(n)}; D = {lane('splat', 'one', n=n)};")


def looked_up(v):
    v.add_blocks("shuf.b", f"""
        local table:32 = zext(k) | (zext(j) << 128);
        local index:16 = a & {splat('0x1f', 1)};
        local r:16 = {lane('lookup', 'table', 'index', n=1)};""")
    for x in "hwd":
        n = LANE[x]
        v.add_blocks(f"shuf.{x}", f"""
            local table:32 = zext(k) | (zext(j) << 128);
            local index:16 = o & {splat(2 * BLOCK // n - 1, n)};
            local r:16 = {lane('lookup', 'table', 'index', n=n)};""")


def index(fields, n):
    """Lane numbers, `(first bit, base)` each, from the immediate."""
    size = n * len(fields)
    parts = [f"((((control >> {bit}) & 3) + {base}) << {8 * n * i})" for i, (bit, base) in enumerate(fields)]
    return f"local control:{size} = imm10_8; local index:{size} = {' | '.join(parts)};"


def by_immediate(v):
    for x in "bhw":
        n = LANE[x]
        group, one = 4 * n, splat(ONES[n], 4 * n)
        lines = ["local control:1 = imm10_8;"]
        for i in range(4):
            lines.append(f"""local from{i}:1 = ((control >> {2 * i}) & 3) * {8 * n};
                local one{i}:V = {lane('shr_u', 'J', f'from{i}', n=group)} & {one};
                one{i} = {lane('shl', f'one{i}', f'{8 * n * i}:1', n=group)};""")
        v.add(f"shuf4i.{x}", "\n".join(lines) + "\nD = one0 | one1 | one2 | one3;")
    v.add_blocks("shuf4i.d", f"""
        local table:32 = zext(o) | (zext(j) << 128);
        {index([(0, 0), (2, 0)], 8)}
        local r:16 = {lane('lookup', 'table', 'index', n=8)};""")
    v.add_blocks("permi.w", f"""
        local table:32 = zext(j) | (zext(o) << 128);
        {index([(0, 0), (2, 0), (4, 4), (6, 4)], 4)}
        local r:16 = {lane('lookup', 'table', 'index', n=4)};""")
    for x in "bhwd":
        n = LANE[x]
        last, ones = BLOCK // n - 1, splat(ONES[n], 16)
        v.add(f"extrins.{x}", f"""
            local from:1 = (imm10_8 & {last}) * {8 * n};
            local to:1 = ((imm10_8 >> 4) & {last}) * {8 * n};
            local one:V = {lane('shr_u', 'J', 'from', n=16)} & {ones};
            one = {lane('shl', 'one', 'to', n=16)};
            local mask:V = {lane('shl', ones, 'to', n=16)};
            D = (D & ~mask) | one;""")


def whole_shifts(v):
    # QEMU ignores the top bit of the count.
    for name, op in (("sll", "shl"), ("srl", "shr_u")):
        v.add(f"b{name}.v", f"local count:1 = (imm10_5 & 15) * 8; D = {lane(op, 'J', 'count', n=16)};")


def single_elements(v):
    """An element by its number in the whole register."""
    elements = "bhwd" if v.width == BLOCK else "wd"
    for x in elements:
        n = LANE[x]
        bits = (v.width // n).bit_length() - 1
        at = f"local at:1 = imm10_{bits} * {8 * n};"
        v.add(f"insgr2vr.{x}", f"{at} {replaced(general(n), n, v)}")
        for u, extend in (("", "sext"), ("u", "zext")):
            value = "RD = one:$(REGSIZE);" if n == 8 else f"RD = {extend}(one);"
            v.add(f"pickve2gr.{x}{u}", f"{at} local all:V = J >> at; local one:{n} = all:{n}; {value}")


def replaced(value, n, v):
    return f"""local mask:V = {ONES[n]}; mask = mask << at;
        local one:{n} = {value}; D = (D & ~mask) | (zext(one) << at);"""


def whole_register(v):
    """LASX only: elements that cross the halves."""
    if v.width == BLOCK:
        return
    for x in "wd":
        n = LANE[x]
        at = f"local at:1 = imm10_{5 - n.bit_length() + 1} * {8 * n};"
        v.add(f"insve0.{x}", f"{at} {replaced(f'J:{n}', n, v)}")
        v.add(f"pickve.{x}", f"{at} local all:V = J >> at; local one:{n} = all:{n}; D = zext(one);")
    for x in "bhwdq":
        n = LANE[x]
        v.add(f"replve0.{x}", f"D = {splat('J', n)};")
    v.add("perm.w", f"local index:V = K & {splat(7, 4)}; D = {lane('lookup', 'J', 'index', n=4)};")
    v.add("permi.d", f"{index([(0, 0), (2, 0), (4, 0), (6, 0)], 8)} D = {lane('lookup', 'J', 'index', n=8)};")
    v.add("permi.q", f"""
        local table:VV = zext(J) | (zext(D) << 256);
        {index([(0, 0), (4, 0)], 16)}
        D = {lane('lookup', 'table', 'index', n=16)};""")


def whole_extensions(v):
    """LASX only: the lowest elements of the register, two to eight times as wide."""
    if v.width == BLOCK:
        return
    order = "bhwd"
    for (i, x), (j, y), (u, extend) in product(enumerate(order), enumerate(order), (("", "sext"), ("u", "zext"))):
        if i >= j:
            continue
        size = v.width >> (j - i)
        lines = [f"local x{i}part:{size} = J:{size};"]
        for step in range(i, j):
            size *= 2
            lines.append(f"local x{step + 1}part:{size} = {lane(extend, f'x{step}part', n=1 << step)};")
        v.add(f"ext2xv.{y}{u}.{x}{u}", " ".join(lines) + f" D = x{j}part;", prefix="v")


def masks(v):
    """The bits of each half in its low halfword."""
    for x in "bhwd":
        v.add_blocks(f"mskltz.{x}", f"local bits:2 = {lane('sign_mask', 'j', n=LANE[x])}; local r:16 = zext(bits);")
    v.add_blocks("mskgez.b", f"local other:16 = ~j; local bits:2 = {lane('sign_mask', 'other', n=1)}; local r:16 = zext(bits);")
    v.add_blocks("msknz.b", f"""
        local none:16 = 0; local other:16 = {lane('eq', 'j', 'none', n=1)}; other = ~other;
        local bits:2 = {lane('sign_mask', 'other', n=1)}; local r:16 = zext(bits);""")
    v.add("seteqz.v", "fccD = J == 0;")
    v.add("setnez.v", "fccD = J != 0;")
    for x in "bhwd":
        zeros = f"local none:V = 0; local zeros:V = {lane('eq', 'J', 'none', n=LANE[x])};"
        v.add(f"setanyeqz.{x}", f"{zeros} fccD = zeros != 0;")
        v.add(f"setallnez.{x}", f"{zeros} fccD = zeros == 0;")


def first_negative(v):
    """The number of the first negative element, or how many there are, put into an element."""
    for x, (name, number) in product("bh", (("frstp", "k:1"), ("frstpi", "imm10_5"))):
        n = LANE[x]
        v.add_blocks(f"{name}.{x}", f"""
            local signs:4 = {lane('sign_mask', 'j', n=n)};
            signs = signs | {hex(1 << BLOCK // n)};
            local below:4 = (signs & -signs) - 1;
            local first:4 = popcount(below);
            local at:1 = ({number} & {BLOCK // n - 1}) * {8 * n};
            local mask:16 = {ONES[n]}; mask = mask << at;
            local r:16 = (o & ~mask) | (zext(first) << at);""")


def memory(v):
    size = v.width
    offset = "local ea:$(REGSIZE) = RJsrc + simm10_12;"
    indexed = "local ea:$(REGSIZE) = RJsrc + RKsrc;"
    for suffix, address in (("", offset), ("x", indexed)):
        v.add(f"ld{suffix}", f"{address} D = *:{size} ea;")
        v.add(f"st{suffix}", f"{address} *:{size} ea = D;")
    for x, scale in zip("bhwd", range(4)):
        n = LANE[x]
        by = f"by{n}" if scale else ""
        field = f"simm10_{12 - scale}"
        v.add(f"ldrepl.{x}", f"local ea:$(REGSIZE) = RJsrc + {f"load{by}" if by else field}; local one:{n} = *:{n} ea; D = {lane('splat', 'one', n=n)};",
              [(field, f"load{by}")] if by else ())
        bits = (size // n).bit_length() - 1
        v.add(f"stelm.{x}", f"""local ea:$(REGSIZE) = RJsrc + {f'store{by}' if by else 'simm10_8'};
            local at:1 = imm18_{bits} * {8 * n}; local all:V = D >> at; *:{n} ea = all:{n};""",
              [("simm10_8", f"store{by}")] if by else ())


def constants(v):
    v.add("ldi", f"D = {lane('splat', 'vldi_value', n=8)};", [("& simm5_13", "& simm5_13 & vldi_value")])


FAMILIES = (packs, extensions, copies, looked_up, by_immediate, whole_shifts, single_elements, whole_register, whole_extensions,
            masks, first_negative, memory, constants)

# Offsets are in elements, and assembly gives them in bytes. The immediate of [x]vldi is a mode and a value.
OPERANDS = """
loadby2: off is simm10_11 [ off = simm10_11 << 1; ] { export *[const]:$(REGSIZE) off; }
loadby4: off is simm10_10 [ off = simm10_10 << 2; ] { export *[const]:$(REGSIZE) off; }
loadby8: off is simm10_9 [ off = simm10_9 << 3; ] { export *[const]:$(REGSIZE) off; }
storeby2: off is simm10_8 [ off = simm10_8 << 1; ] { export *[const]:$(REGSIZE) off; }
storeby4: off is simm10_8 [ off = simm10_8 << 2; ] { export *[const]:$(REGSIZE) off; }
storeby8: off is simm10_8 [ off = simm10_8 << 3; ] { export *[const]:$(REGSIZE) off; }
"""


def immediate_modes():
    """What each mode of [x]vldi makes of its eight bits, as a doubleword."""
    words, halfs = "0x100000001", "0x1000100010001"
    sign = "((imm5_8 >> 7) << {0})"
    single = f"({sign.format(31)} | (((imm5_8 >> 6) & 1) * 0x3e000000) | ((((imm5_8 >> 6) & 1) ^ 1) << 30) | ((imm5_8 & 0x3f) << 19))"
    double = f"({sign.format(63)} | (((imm5_8 >> 6) & 1) * 0x3fc0000000000000) | ((((imm5_8 >> 6) & 1) ^ 1) << 62) | ((imm5_8 & 0x3f) << 48))"
    every_bit = " | ".join(f"(((imm5_8 >> {b}) & 1) * {hex(0xff << 8 * b)})" for b in range(8))
    modes = [f"imm5_8 * {hex(int(words, 16) << 8 * i)}" for i in range(4)]
    modes += [f"imm5_8 * {hex(int(halfs, 16) << 8 * i)}" for i in range(2)]
    modes += [f"((imm5_8 << 8) | 0xff) * {words}", f"((imm5_8 << 16) | 0xffff) * {words}", "imm5_8 * 0x101010101010101"]
    modes += [every_bit, f"{single} * {words}", single, double]
    simple = ("(simm5_10 & 0xff) * 0x101010101010101", f"(simm5_10 & 0xffff) * {halfs}", f"(simm5_10 & 0xffffffff) * {words}", "simm5_10 * 1")
    lines = [("imm17_1=1 & imm13_4=%d & imm5_8" % i, value) for i, value in enumerate(modes)]
    lines += [("imm17_1=0 & imm15_2=%d & simm5_10" % i, value) for i, value in enumerate(simple)]
    return "".join(f"vldi_value: value is {pattern} [ value = {value}; ] {{ export *[const]:8 value; }}\n" for pattern, value in lines)
