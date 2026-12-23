"""Storage-to-storage, string and decimal-digit instructions of s390x as p-code."""
from s390x_bodies import condition, flat, lane

# Lengths that are moved in pieces of up to 8 bytes, the others by a loop over the bytes
STRAIGHT = [*range(1, 33), 40, 48, 56, 64]
CLEARED = [*STRAIGHT, *range(72, 257, 8)]
OPERATIONS = {"nc": ("&", 0xD4), "oc": ("|", 0xD6), "xc": ("^", 0xD7)}
SAME_BASE = "c_nC=c_nG & GAP"
# How far the first operand is past the second, where both have one base register
GAP = "GAP: gap is c_d12 & c_d12g [ gap = c_d12 - c_d12g; ] { export *[const]:8 gap; }\n"
LOOP = "local i:8 = 0; <next> {step} i = i + 1; if (i < {n}) goto <next>;"
UNSIGNED = condition("x == y", "x < y", "x > y")


def pieces(n):
    """Offsets and sizes that cover `n` bytes."""
    done, out = 0, []
    while done < n:
        size = next(s for s in (8, 4, 2, 1) if s <= n - done)
        out.append((done, size))
        done += size
    return out


def loads(name, pointer, n):
    return " ".join(f"local {name}_{at}:{size} = *:{size} ({pointer} + {at});" for at, size in pieces(n))


def moved(n):
    return loads("v", "from", n) + " ".join(f" *:{size} (to + {at}) = v_{at};" for at, size in pieces(n))


def move_loop(n):
    return LOOP.format(step="*:1 (to + i) = *:1 (from + i);", n=n)


def combined(op, n):
    code = f"{loads('v', 'from', n)} {loads('w', 'to', n)} local any:8 = 0;"
    return code + " ".join(f" w_{at} = w_{at} {op} v_{at}; any = any | zext(w_{at}); *:{size} (to + {at}) = w_{at};" for at, size in pieces(n))


def combine_loop(op, n):
    step = f"local b:1 = *:1 (to + i) {op} *:1 (from + i); any = any | b; *:1 (to + i) = b;"
    return f"local any:1 = 0; {LOOP.format(step=step, n=n)}"


def cleared(n):
    return " ".join(f"*:{size} (to + {at}) = 0;" for at, size in pieces(n))


def number(name, pointer, start, n):
    """The `n` bytes from `start` as one big-endian number."""
    parts = [(start + at, size, 8 * (n - at - size)) for at, size in pieces(n)]
    code = " ".join(f"local {name}_{at}:{size} = *:{size} ({pointer} + {at});" for at, size, _ in parts)
    value = " | ".join(f"(zext({name}_{at}) << {shift})" if size < 8 else f"{name}_{at}" for at, size, shift in parts)
    return f"{code} local {name}{'' if start else 0}:8 = {value};"


def compared(n):
    if n <= 8:
        return f"{number('x', 'to', 0, n)} {number('y', 'from', 0, n)} " + condition("x0 == y0", "x0 < y0", "x0 > y0")
    code = " ".join(number(name, pointer, start, size) for start, size in ((0, 8), (8, n - 8)) for name, pointer in (("x", "to"), ("y", "from")))
    return code + "local eq:1 = x0 == y0;" + condition("eq & (x == y)", "(x0 < y0) | (eq & (x < y))", "(x0 > y0) | (eq & (x > y))")


COMPARE_LOOP = f"""local i:8 = 0; <next> local x:1 = *:1 (to + i); local y:1 = *:1 (from + i); i = i + 1;
    if ((x == y) && (i < len)) goto <next>; {UNSIGNED}"""


OPCODES = {"mvc": 0xD2, "clc": 0xD5, **{name: opcode for name, (_, opcode) in OPERATIONS.items()}}


def length(n):
    """How the length `n`, or any length, shows among the operands and constrains the encoding."""
    if n in (1, 2, 4, 8):
        return "", f"c_i8={n - 1} & BDA6 & BDB6"
    return ",len", f"c_i8={n - 1} & BDA6 & BDB6 & c_i8" if n else "c_i8 & BDA6 & BDB6"


def constructor(name, shown, constraint, code):
    return (f":{name} BDA6,BDB6{shown} is c_op8={OPCODES[name]:#x} & {constraint} {'[ len = c_i8 + 1; ] ' if shown else ''}"
            f"{{ local to:8 = BDA6; local from:8 = BDB6; {flat(code)}}}")


class Storage:
    """MVC, CLC, NC, OC and XC. Operands with the same base register overlap by a distance known here, and are then
    processed byte by byte, as the manual has it; with different ones an overlap within a piece is not modelled."""

    def __init__(self):
        self.lines = []

    def add(self, name, code, n=None):
        self.lines.append(constructor(name, *length(n), code))

    def add_overlapping(self, name, code, n):
        shown, constraint = length(n)
        self.lines.append(constructor(name, shown, f"{constraint} & {SAME_BASE}", code))

    def moves(self):
        for n in STRAIGHT:
            self.add("mvc", moved(n), n)
            if n > 1:
                self.add_overlapping("mvc", either(n, moved(n), move_loop(f"{n}:8")), n)
        self.add("mvc", move_loop("len"))

    def compares(self):
        for n in range(1, 17):
            self.add("clc", compared(n), n)
        self.add("clc", COMPARE_LOOP)

    def combines(self, name, op):
        code = condition("any == 0", "any != 0")
        for n in STRAIGHT:
            self.add(name, f"{combined(op, n)} {code}", n)
            if n > 1 and name != "xc":
                straight = combined(op, n) + " all = any != 0;"
                self.add_overlapping(name, f"local all:1; {either(n, straight, combine_all(op, n))} {ALL}", n)
        self.add(name, f"{combine_loop(op, 'len')} {code}")

    def clears(self):
        for n in CLEARED:
            start = f"local all:1 = 0; if (GAP != 0) goto <other>; {cleared(n)} goto <done>; <other>"
            self.add_overlapping("xc", f"{start} {combine_all('^', n)} <done> {ALL}", n)


# The condition code of a combination whose result is not zero when `all`
ALL = condition("!all", "all")


def combine_all(op, n):
    return combine_loop(op, f"{n}:8").replace("any", "one") + " all = one != 0;"


def either(n, straight, loop):
    return f"if ((GAP - 1) < {n - 1}:8) goto <bytes>; {straight} goto <done>; <bytes> {loop} <done>"


def storage_constructors():
    storage = Storage()
    storage.moves()
    storage.compares()
    for name, (op, _) in OPERATIONS.items():
        storage.combines(name, op)
    storage.clears()
    return GAP + "\n".join(storage.lines) + "\n"


def strings(spec):
    spec.add("srst", f"""local at:8 = b_rF; local end:8 = b_rE; local c:1 = r0l:1; local hit:1 = 0;
        <next> if (at == end) goto <done>; hit = *:1 at == c; if (hit) goto <done>; at = at + 1; goto <next>;
        <done> b_rE = at; {condition(one='hit', two='!hit')}""")
    spec.add("clst", f"""local p:8 = b_rE; local q:8 = b_rF; local c:1 = r0l:1; local x:1; local y:1;
        <next> x = *:1 p; y = *:1 q; if (x != y) goto <differ>; if (x == c) goto <equal>; p = p + 1; q = q + 1; goto <next>;
        <differ> b_rE = p; b_rF = q; <equal> local low:1 = (x != y) & (y != c) & ((x == c) | (x < y));
        {condition('x == y', 'low', '(x != y) & !low')}""")
    spec.add("mvst", f"""local to:8 = b_rE; local from:8 = b_rF; local c:1 = r0l:1;
        <next> local b:1 = *:1 from; *:1 to = b; if (b == c) goto <done>; to = to + 1; from = from + 1; goto <next>;
        <done> b_rE = to; {condition(one='1')}""")
    spec.add("popcnt", f"local res:8 = {lane('popcount', 'b_rF', n=1)}; ccLogic(res); b_rE = res;", "b_op16=0xb9e1 & b_rE")


def long_operands(spec):
    """MOVE and COMPARE LOGICAL LONG, which may stop early on a machine, here always run to their end."""
    ends = condition("n1 == n2", "n1 < n2", "n1 > n2")
    copy = """<next> if (n1 == 0) goto <done>; local b:1 = pad; if (n2 == 0) goto <store>; b = *:1 from; from = from + 1; n2 = n2 - 1;
        <store> *:1 to = b; to = to + 1; n1 = n1 - 1; goto <next>; <done>"""
    compare = """local x:1 = pad; local y:1 = pad; <next> x = pad; y = pad; if ((n1 | n2) == 0) goto <done>; if (n1 == 0) goto <second>; x = *:1 to;
        <second> if (n2 == 0) goto <both>; y = *:1 from; <both> if (x != y) goto <done>;
        local s1:8 = zext(n1 != 0); local s2:8 = zext(n2 != 0); to = to + s1; n1 = n1 - s1; from = from + s2; n2 = n2 - s2; goto <next>; <done>"""
    wide = "local to:8 = b_yr20; local n1:8 = b_yrp20; local from:8 = b_yr16; local n2:8 = b_yrp16; local pad:1 = Ab_12_0:1;"
    wide_out = "b_yr20 = to; b_yrp20 = n1; b_yr16 = from; b_yrp16 = n2;"
    spec.add("mvcle", f"{wide} {ends} {copy} {wide_out}")
    spec.add("clcle", f"{wide} {compare} {UNSIGNED} {wide_out}")
    # The lengths are the low 24 bits, and the padding byte is above that of the second operand
    short = """local to:8 = a_yr4; local n1:8 = a_yrp4 & 0xffffff; local from:8 = a_yr0; local n2:8 = a_yrp0 & 0xffffff;
        local word:8 = a_yrp0 >> 24; local pad:1 = word:1;"""
    short_out = "a_yr4 = to; a_yrp4 = (a_yrp4 & ~0xffffff) | n1; a_yr0 = from; a_yrp0 = (a_yrp0 & ~0xffffff) | n2;"
    destructive = """local used:8 = n1; if (n1 <= n2) goto <known>; used = n2; <known> local ahead:8 = to - from;
        CC3 = (ahead != 0) & (ahead < used); CC0 = CC0 & !CC3; CC1 = CC1 & !CC3; CC2 = CC2 & !CC3; ccAux(); if (CC3) goto <refused>;"""
    spec.add("mvcl", f"{short} {ends} {destructive} {copy} {short_out} <refused>")
    spec.add("clcl", f"{short} {compare} {UNSIGNED} {short_out}")
    spec.add("cksm", f"""local at:8 = b_yr0; local n:8 = b_yrp0; local sum:8 = zext(b_yrl4); local k:8 = 0;
        <next> if (n == 0) goto <done>; sum = sum + (zext(*:1 at) << (24 - (k * 8))); sum = (sum & 0xffffffff) + (sum >> 32);
        k = (k + 1) & 3; at = at + 1; n = n - 1; goto <next>; <done> b_yrl4 = sum:4; b_yr0 = at; b_yrp0 = n; {condition('1')}""")


def bytes_of(spec):
    pointers = "local to:8 = Ac_28_16_l32; local from:8 = Ac_12_0; local n:8 = c_y32_39; n = n + 1;"
    spec.add("mvcin", f"{pointers} {LOOP.format(step='*:1 (to + i) = *:1 (from - i);', n='n')}")
    for name, kept, taken in (("mvn", "0xf0", "0x0f"), ("mvz", "0x0f", "0xf0")):
        spec.add(name, f"{pointers} {LOOP.format(step=f'*:1 (to + i) = (*:1 (to + i) & {kept}) | (*:1 (from + i) & {taken});', n='n')}")
    entry = "local b:1 = *:1 (to + i); local v:1 = *:1 (from + zext(b));"
    spec.add("tr", f"{pointers} {LOOP.format(step=f'{entry} *:1 (to + i) = v;', n='n')}")
    spec.add("trt", f"""{pointers} local i:8 = 0; <next> {entry} if (v != 0) goto <hit>; i = i + 1; if (i < n) goto <next>; goto <done>;
        <hit> r1 = to + i; r2 = (r2 & ~0xff) | zext(v); <done> {condition('i == n', '(i + 1) < n', '(i + 1) == n')}""")
    spec.add("mvcrl", """local to:8 = Ac_28_16; local from:8 = Ac_12_0; local n:1 = r0l:1; local i:8 = zext(n);
        <next> *:1 (to + i) = *:1 (from + i); i = i - 1; if (i s>= 0) goto <next>;""")


def digits(spec):
    ten = " ".join(f"d = d | ((u % 10) << {4 * i}); u = u / 10;" for i in range(1, 11))
    for name, source, address in (("cvd", "b_yrl20", "Ab_12_0_x16"), ("cvdy", "c_yrl36", "Ac_28_8_x32")):
        spec.add(name, f"""local v:8 = sext({source}); local negative:8 = zext(v s< 0); local u:8 = (v ^ (-negative)) + negative;
            local d:8 = 12 + negative; {ten} *:8 {address} = d;""")
    ends = """local n:8 = c_y36_39; local m:8 = c_y32_35; local to:8 = Ac_28_16_l36 + n; local from:8 = Ac_12_0_l32 + m;
        local b:1 = *:1 from; *:1 to = (b << 4) | (b >> 4); local r:1;"""
    fetch = "if (m == 0) goto <{to}>; m = m - 1; from = from - 1; b = *:1 from;"
    spec.add("pack", f"""{ends} <next> if (n == 0) goto <done>; r = 0; {fetch.format(to='store')} r = b & 0xf;
        {fetch.format(to='store')} r = r | (b << 4); <store> n = n - 1; to = to - 1; *:1 to = r; goto <next>; <done>""")
    spec.add("unpk", f"""{ends} <next> if (n == 0) goto <done>; b = 0; {fetch.format(to='low')} <low>
        n = n - 1; to = to - 1; *:1 to = b | 0xf0; if (n == 0) goto <done>; n = n - 1; to = to - 1; *:1 to = (b >> 4) | 0xf0; goto <next>; <done>""")


GENERAL = (strings,)
OTHER = (long_operands, bytes_of, digits)
