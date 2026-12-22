"""Vector instructions of s390x that move elements: pack, merge, permute, and between storage and registers."""
from itertools import product

from s390x_bodies import CONSTRUCTOR, LANE, condition, lane


def merges(spec):
    halves = (("vmrh", "(8)"), ("vmrl", ":8"))
    for x, (name, half) in product("bhfg", halves):
        n = LANE[x]
        spec.add(f"{name}{x}", f"local a:16 = A; local b:16 = B; local x:8 = a{half}; local y:8 = b{half}; D = {lane('interleave', 'y', 'x', n=n)};")
    unpacks = (("vuph", "sext", "(8)"), ("vuplh", "zext", "(8)"), ("vupl", "sext", ":8"), ("vupll", "zext", ":8"))
    for (name, op, half), (x, n) in product(unpacks, (("b", 1), ("h", 2), ("f", 4))):
        suffix = "hw" if (name, x) == ("vupl", "h") else x
        spec.add(f"{name}{suffix}", f"local a:16 = A; local x:8 = a{half}; D = {lane(op, 'x', n=n)};")
    for x, n in (("b", 1), ("h", 2), ("f", 4)):
        up = 8 * (8 - n)
        spec.add(f"vseg{x}", f"local up:16 = {lane('shl', 'A', f'{up}:1', n=8)}; D = {lane('shr_s', 'up', f'{up}:1', n=8)};")


def packs(spec):
    for x, n in (("h", 2), ("f", 4), ("g", 8)):
        for name, op, back in (("vpk", "trunc", None), ("vpks", "sat_s", "sext"), ("vpkls", "sat_u", "zext")):
            code = f"local x:8 = {lane(op, 'A', n=n)}; local y:8 = {lane(op, 'B', n=n)};"
            spec.add(f"{name}{x}", f"{code} D = (zext(x) << 64) | zext(y);")
            if not back:
                continue
            # An element that saturates is the one that its narrow form does not give back
            kept = f"""local a:16 = A; local b:16 = B; local xa:16 = {lane(back, 'x', n=n // 2)}; local yb:16 = {lane(back, 'y', n=n // 2)};
                local ka:16 = {lane('eq', 'xa', 'a', n=n)}; local kb:16 = {lane('eq', 'yb', 'b', n=n)};"""
            code += f"{kept} D = (zext(x) << 64) | zext(y);"
            spec.add(f"{name}{x}s", code + condition("(ka & kb) == ~0", "((ka & kb) != ~0) && ((ka | kb) != 0)", three="(ka | kb) == 0"))


def permutes(spec):
    # Lane i of the lookup is byte 31 - i of the 32 bytes A || B, so an index counts from the other end
    spec.add("vperm", f"""local flip:1 = 0x1f; local table:32 = (zext(A) << 128) | zext(B); local flips:16 = {lane('splat', 'flip', n=1)};
        local indices:16 = ~C & flips; D = {lane('lookup', 'table', 'indices', n=1)};""")
    spec.add("vbperm", f"""local flip:1 = 0x0f; local flips:16 = {lane('splat', 'flip', n=1)}; local seven:1 = 7;
        local b:16 = B; local indices:16 = {lane('shr_u', 'b', '3:1', n=1)} ^ flips; local bits:16 = b & {lane('splat', 'seven', n=1)};
        local bytes:16 = {lane('lookup', 'A', 'indices', n=1)}; bytes = {lane('shlv', 'bytes', 'bits', n=1)};
        local mask:2 = {lane('sign_mask', 'bytes', n=1)}; D = zext(mask) << 64;""")
    count = "local n:1 = c_x16_23; n = n & 7; local back:1 = 128 - n;"
    spec.add("vsld", f"{count} D = (A << n) | (B >> back);")
    spec.add("vsrd", f"{count} D = (A << back) | (B >> n);")


def blocks(spec):
    """Up to 16 bytes from an address, and not past the next multiple of 64 << M3."""
    count = "local ea:8 = XBDE6; local size:8 = 64 << c_x12_15; local n:8 = size - (ea & (size - 1));"
    spec.add("lcbb", f"{count} if (n < 16) goto <short>; n = 16; <short> c_rlA = n:4; {condition('n == 16', three='n != 16')}")
    load = """local v:16 = 0; local i:8 = 0; <next> v = v << 8; if (i >= n) goto <pad>; v = v | zext(*:1 (ea + i));
        <pad> i = i + 1; if (i < 16) goto <next>; D = v;"""
    spec.add("vlbb", f"{count} {load}")
    spec.add("vll", f"local ea:8 = BDA6; local n:8 = zext(c_rlB) + 1; {load}")
    spec.add("vstl", """local ea:8 = BDA6; local last:8 = zext(c_rlB); if (last <= 15) goto <go>; last = 15;
        <go> local v:16 = D; local i:8 = 0; <next> local b:1 = v(15); *:1 (ea + i) = b; v = v << 8; i = i + 1; if (i <= last) goto <next>;""")


def gathers(spec):
    for x, n in (("f", 4), ("g", 8)):
        top = 16 // n - 1
        start = f"""local bits:1 = c_x12_15; bits = ({top} - (bits & {top})) * {8 * n}; local index:16 = VRQ_32_10; index = index >> bits;
            local ix:{n} = index:{n}; local ea:8 = VBD_VRQ_32_10 + {'zext(ix)' if n == 4 else 'ix'};"""
        spec.add(f"vge{x}", f"{start} local v:{n} = *:{n} ea; local mask:16 = {(1 << 8 * n) - 1:#x}; mask = mask << bits; D = (D & ~mask) | (zext(v) << bits);")
        spec.add(f"vsce{x}", f"{start} local source:16 = D; source = source >> bits; *:{n} ea = source:{n};")


# The base and displacement alone; the index element depends on the instruction and its M3
GATHER_ADDRESS = """VBD_VRQ_32_10: c_d12(VRQ_32_10,c_rC) is c_rC & c_d12 & VRQ_32_10 { local ea:8 = c_rC + c_d12; export ea; }
VBD_VRQ_32_10: c_d12(VRQ_32_10) is c_nC=0 & c_d12 & VRQ_32_10 { export *[const]:8 c_d12; }
"""


def one_of_many(r):
    """Whether register `r` is among V1 to V3: the fields and the high bits of both."""
    k = r & 15
    if r < 16:
        first, last = [f"c_x11_11=0 & c_nA<={k}"], ["c_x10_10=1", f"c_x10_10=0 & c_nB>={k}"]
    else:
        first, last = ["c_x11_11=0", f"c_x11_11=1 & c_nA<={k}"], [f"c_x10_10=1 & c_nB>={k}"]
    return " | ".join(f"({a} & {b})" for a in first for b in last)


def multiple_registers():
    """VLM and VSTM: each register in V1 to V3 is a load or a store of its own."""
    lines = []
    for r in range(32):
        offset = f"[ off = ({r} - (c_x11_11 * 16 + c_nA)) * 16; ]"
        for name, body in (("vlm", f"v{r} = *:16 (multi_addr + off);"), ("vstm", f"*:16 (multi_addr + off) = v{r};")):
            lines.append(f"{name}_{r}: is c_nA {{ }}")
            lines.append(f"{name}_{r}: off is ({one_of_many(r)}) & c_nA & c_x11_11 {offset} {{ {body} }}")
    return "\n".join(lines) + "\n"


def with_subtables(text):
    """VLM and VSTM over those subtables, and the index register itself for VECTOR GATHER and SCATTER."""
    def constructor(m):
        if m[1] in ("vgef", "vgeg", "vscef", "vsceg"):
            return m[0].replace("VBD_VRQ_32_10 &", "VBD_VRQ_32_10 & VRQ_32_10 &")
        if m[1] not in ("vlm", "vstm"):
            return m[0]
        tables = [f"{m[1]}_{r}" for r in range(32)]
        builds = " ".join(f"build {table};" for table in tables)
        return f":{m[1]}{m[2]} is {m[3].strip()} & {' & '.join(tables)} {{ multi_addr = BDA6; {builds} }}"

    return CONSTRUCTOR.sub(constructor, text)


MOVES = (merges, packs, permutes, blocks, gathers)
