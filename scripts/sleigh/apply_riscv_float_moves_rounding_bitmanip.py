#!/usr/bin/env python3
"""Fix RISC-V FP moves and conversions, `c.jalr ra`, and lift Zba, Zbb and Zbs.

The RISC-V Instruction Set Manual, Volume I (unprivileged, 20240411):

- 21.5/22.5 `FMV.X.W` and `FMV.X.D` copy the bits of f[rs1]; FMV.X.W sign-extends on RV64.
  The lift took the address of a temporary (`&frs1D`) and read register space at that
  address, which gave 0.
- 21.7/22.6 `FCVT.{W,WU,L,LU}.{S,D}` round in the mode the rm field (or frm, for
  rm = DYN) names, then saturate (Table 29): a NaN and a value above the range give the
  maximum, a value below it the minimum (0 for the unsigned forms). The lift always rounded
  toward zero, did not saturate, and tested the sign of an unsigned operand on its bits.
  The rounding steps are the exact IEEE constructions of apply_aarch64_fcvt_saturate.py.
- 16.5 `C.JALR` reads rs1 before it writes x1; `c.jalr ra` called its own return address.
- 28 (Zba, Zbb, Zbs): the instructions were `unimpl` placeholders from the 0.92 draft. The ones
  whose encodings were ratified get their semantics and ratified mnemonics (`sbset` is
  `bset`, `sbext` `bext`, `pcnt` `cpop`, `addu.w` `add.uw`, ...). `rev8`, `orc.b` and `zext.h`
  are single points of the draft's `grevi`, `gorci` and `pack[w]`, which stay unimplemented
  otherwise, as do the draft-only instructions and Zbc.

Usage: apply_riscv_float_moves_rounding_bitmanip.py RISCV_LANG_DIR   (in place; idempotent)
"""
import re
import sys
from pathlib import Path

MARK = "# Fission: "

# ---- float to integer -------------------------------------------------------------------

# float bytes -> (sign, one, half, exponent bias, mantissa bits)
FLOAT = {
    4: (0x80000000, 0x3F800000, 0x3F000000, 127, 23),
    8: (0x8000000000000000, 0x3FF0000000000000, 0x3FE0000000000000, 1023, 52),
}


def pow2(fb, k):
    return (FLOAT[fb][3] + k) << FLOAT[fb][4]


def nearest(fb, src):
    """RNE and RMM of `src` as locals r_e and r_a."""
    sign, one, half = FLOAT[fb][:3]
    even = f"""	local e_f:{fb} = floor({src});
	local e_d:{fb} = {src} f- e_f;
	local e_h:{fb} = e_f f* {half:#x}:{fb};
	local e_u:1 = (e_d f> {half:#x}:{fb}) || ((e_d f== {half:#x}:{fb}) && ((e_h f- floor(e_h)) f!= 0:{fb}));
	local r_e:{fb} = (e_f f+ (zext(e_u) * {one:#x}:{fb})) | ({src} & {sign:#x}:{fb});
"""
    away = f"""	local a_x:{fb} = {src} & {sign - 1:#x}:{fb};
	local a_f:{fb} = floor(a_x);
	local a_u:1 = (a_x f- a_f) f>= {half:#x}:{fb};
	local r_a:{fb} = (a_f f+ (zext(a_u) * {one:#x}:{fb})) | ({src} & {sign:#x}:{fb});
"""
    return even, away


def rounding_table(letter, fb):
    src, name = f"frs1{letter}", f"frs1{letter}rm"
    even, away = nearest(fb, src)
    pick = " | ".join(
        f"({v} * zext(rm == {n}))" for n, v in ((0, "r_e"), (1, src), (2, "r_m"), (3, "r_p"), (4, "r_a"))
    )
    return f"""
{MARK}frs1{letter} rounded to an integral value in the mode of the rm field
{name}: frs1{letter} is op1214=0 & frs1{letter}
{{
{even}	export r_e;
}}
{name}: frs1{letter} is op1214=1 & frs1{letter} {{ export frs1{letter}; }} # trunc rounds toward zero itself
{name}: frs1{letter} is op1214=2 & frs1{letter} {{ local r_m:{fb} = floor({src}); export r_m; }}
{name}: frs1{letter} is op1214=3 & frs1{letter} {{ local r_p:{fb} = ceil({src}); export r_p; }}
{name}: frs1{letter} is op1214=4 & frs1{letter}
{{
{away}	export r_a;
}}
{name}: frs1{letter} is op1214=7 & frs1{letter}
{{
	local rm:1 = frm[0,3];
{even}{away}	local r_m:{fb} = floor({src});
	local r_p:{fb} = ceil({src});
	local r_y:{fb} = {pick};
	export r_y;
}}
"""


def convert(letter, fb, kind):
    x = f"frs1{letter}rm"
    sign, big = FLOAT[fb][0], pow2(fb, 63)
    out = [MARK + "round, then saturate; a NaN gives the maximum"]
    if kind in ("w", "l"):
        nb, bits = (4, 32) if kind == "w" else (8, 64)
        top = pow2(fb, bits - 1)
        out += [
            f"local r:{fb} = {x};",
            f"local hi:1 = !(r f< {top:#x}:{fb});",
            f"local lo:1 = r f< {top | sign:#x}:{fb};",
            f"local v:{nb} = (trunc(r) * zext(!(hi || lo))) | (zext(hi) * {(1 << (bits - 1)) - 1:#x}:{nb})"
            f" | (zext(lo) * {1 << (bits - 1):#x}:{nb});",
        ]
    elif kind == "wu":
        out += [
            f"local r:{fb} = {x};",
            f"local hi:1 = !(r f< {pow2(fb, 32):#x}:{fb});",
            f"local lo:1 = r f< 0:{fb};",
            "local wide:8 = trunc(r);",
            "local v:4 = (wide:4 * zext(!(hi || lo))) | (zext(hi) * 0xffffffff:4);",
        ]
    else:
        out += [
            f"local r:{fb} = {x};",
            f"local hi:1 = !(r f< {pow2(fb, 64):#x}:{fb});",
            f"local lo:1 = r f< 0:{fb};",
            f"local top:1 = r f>= {big:#x}:{fb};",
            f"local part:8 = trunc(r f- (zext(top) * {big:#x}:{fb})) ^ (zext(top) << 63);",
            "local v:8 = (part * zext(!(hi || lo))) | (zext(hi) * 0xffffffffffffffff:8);",
        ]
    out.append("rd = sext(v);" if kind in ("w", "wu") else "rdL = v;")
    return "".join(f"\t{line}\n" for line in out)


def fix_convert(text, letter, fb, kinds):
    for kind in kinds:
        pat = re.compile(rf"^(:fcvt\.{kind}\.{letter.lower()} rdL?,frs1{letter},FRM is )frs1{letter}( [^\n]*\n)\{{\n.*?^\}}\n", re.M | re.S)
        body = convert(letter, fb, kind)
        text, n = pat.subn(lambda m: f"{m.group(1)}frs1{letter} & frs1{letter}rm{m.group(2)}{{\n{body}}}\n", text)
        assert n == 1, (kind, letter, n)
    return text


def replace(text, old, new):
    assert text.count(old) == 1, (text.count(old), old)
    return text.replace(old, new)


def table(text):
    dyn = 'FRM: "dyn" is op1214=7 { local tmp:1 = 7; export tmp; }\n'
    double = '@if ((FPSIZE == "64") || (FPSIZE == "128"))\n' + rounding_table("D", 8) + "@endif\n"
    return replace(text, dyn, dyn + rounding_table("S", 4) + double)


def rv32f(text):
    text = replace(
        text,
        "\tlocal tmpreg:4 = &frs1S;\n\tlocal tmp:4 = *[register]:4 tmpreg;\n\trd = zext(tmp);\n",
        f"\t{MARK}the bits of the operand, sign-extended\n\tassignW(rd, frs1S);\n",
    )
    return fix_convert(text, "S", 4, ("w", "wu"))


def rv64d(text):
    text = replace(
        text,
        "\tlocal tmpreg:4 = &frs1D;\n\tlocal tmp:8 = *[register]:8 tmpreg;\n\trdL = tmp;\n",
        f"\t{MARK}the bits of the operand\n\trdL = frs1D;\n",
    )
    return fix_convert(text, "D", 8, ("l", "lu"))


def rvc(text):
    return replace(
        text,
        "\tra = inst_next;\n\tcall [crd];\n",
        f"\t{MARK}read the target before ra is written (c.jalr ra)\n"
        "\tlocal target:$(XLEN) = crd;\n\tra = inst_next;\n\tcall [target];\n",
    )


# ---- Zba, Zbb, Zbs ----------------------------------------------------------------------

BIT = "(1 << (rs2 & $(SHMASK)))"
IMM = "(1 << shamt6)"


def choose(op):
    return f"local a:$(XLEN) = rs1;\n\tlocal b:$(XLEN) = rs2;\n\trd = a;\n\tif (a {op} b) goto inst_next;\n\trd = b;"


# draft mnemonic -> (ratified mnemonic, body)
RV32B = {
    "andn": ("andn", "rd = rs1 & ~rs2;"),
    "orn": ("orn", "rd = rs1 | ~rs2;"),
    "xnor": ("xnor", "rd = ~(rs1 ^ rs2);"),
    "clz": ("clz", "rd = lzcount(rs1);"),
    "ctz": ("ctz", "rd = popcount(~rs1 & (rs1 - 1));"),
    "pcnt": ("cpop", "rd = popcount(rs1);"),
    "max": ("max", choose("s>=")),
    "maxu": ("maxu", choose(">=")),
    "min": ("min", choose("s<=")),
    "minu": ("minu", choose("<=")),
    "rol": ("rol", "local sh:$(XLEN) = rs2 & $(SHMASK);\n\trd = (rs1 << sh) | (rs1 >> ($(XBITS) - sh));"),
    "ror": ("ror", "local sh:$(XLEN) = rs2 & $(SHMASK);\n\trd = (rs1 >> sh) | (rs1 << ($(XBITS) - sh));"),
    "rori": ("rori", "rd = (rs1 >> shamt6) | (rs1 << ($(XBITS) - shamt6));"),
    "sbclr": ("bclr", f"rd = rs1 & ~{BIT};"),
    "sbclri": ("bclri", f"rd = rs1 & ~{IMM};"),
    "sbext": ("bext", "rd = (rs1 >> (rs2 & $(SHMASK))) & 1;"),
    "sbexti": ("bexti", "rd = (rs1 >> shamt6) & 1;"),
    "sbinv": ("binv", f"rd = rs1 ^ {BIT};"),
    "sbinvi": ("binvi", f"rd = rs1 ^ {IMM};"),
    "sbset": ("bset", f"rd = rs1 | {BIT};"),
    "sbseti": ("bseti", f"rd = rs1 | {IMM};"),
    "sext.b": ("sext.b", "rd = sext(rs1:1);"),
    "sext.h": ("sext.h", "rd = sext(rs1:2);"),
    "sh1add": ("sh1add", "rd = (rs1 << 1) + rs2;"),
    "sh2add": ("sh2add", "rd = (rs1 << 2) + rs2;"),
    "sh3add": ("sh3add", "rd = (rs1 << 3) + rs2;"),
}
W = "local w:4 = rs1:4;\n\t"
WSH = W + "local sh:4 = rs2:4 & 0x1f;\n\t"
RV64B = {
    "addu.w": ("add.uw", W + "rd = zext(w) + rs2;"),
    "sh1addu.w": ("sh1add.uw", W + "rd = (zext(w) << 1) + rs2;"),
    "sh2addu.w": ("sh2add.uw", W + "rd = (zext(w) << 2) + rs2;"),
    "sh3addu.w": ("sh3add.uw", W + "rd = (zext(w) << 3) + rs2;"),
    "slliu.w": ("slli.uw", W + "rd = zext(w) << shamt6;"),
    "clzw": ("clzw", W + "local n:4 = lzcount(w);\n\trd = zext(n);"),
    "ctzw": ("ctzw", W + "local n:4 = popcount(~w & (w - 1));\n\trd = zext(n);"),
    "pcntw": ("cpopw", W + "local n:4 = popcount(w);\n\trd = zext(n);"),
    "rolw": ("rolw", WSH + "w = (w << sh) | (w >> (32 - sh));\n\trd = sext(w);"),
    "rorw": ("rorw", WSH + "w = (w >> sh) | (w << (32 - sh));\n\trd = sext(w);"),
    "roriw": ("roriw", W + "w = (w >> shamt5) | (w << (32 - shamt5));\n\trd = sext(w);"),
}

SHIFT_DEFINES = f"""{MARK}bits of a register, and the mask of a bit index into one
@if ADDRSIZE == "32"
@define XBITS "32"
@define SHMASK "0x1f"
@else
@define XBITS "64"
@define SHMASK "0x3f"
@endif

"""


def swap_bytes(n):
    terms = []
    for i in range(n):
        to, frm = 8 * (n - 1 - i), 8 * i
        shift = f"(x << {to - frm})" if to > frm else f"(x >> {frm - to})"
        terms.append(f"({shift} & {0xFF << to:#x})")
    return " | ".join(terms)


def or_combine(n):
    low, top = int("7f" * n, 16), int("80" * n, 16)
    return f"((((x & {low:#x}) + {low:#x}) | x) & {top:#x})"


ORC = "local x:$(XLEN) = rs1;\n\tlocal set:$(XLEN) = {};\n\trd = (set >> 7) * 0xff;"


def ctor(head, body):
    return f"{head}\n{{\n\t{body}\n}}\n"


# single points of draft instructions that were ratified under their own names
RV32B_POINTS = (
    '@if ADDRSIZE == "32"\n'
    + ctor(":rev8 rd, rs1 is op0006=0x13 & op1214=0x5 & op2031=0x698 & rd & rs1", f"local x:4 = rs1;\n\trd = {swap_bytes(4)};")
    + "\n"
    + ctor(":orc.b rd, rs1 is op0006=0x13 & op1214=0x5 & op2031=0x287 & rd & rs1", ORC.format(or_combine(4)))
    + "\n"
    + ctor(":zext.h rd, rs1 is op0006=0x33 & op1214=0x4 & op2031=0x080 & rd & rs1", "rd = zext(rs1:2);")
    + "@else\n"
    + ctor(":rev8 rd, rs1 is op0006=0x13 & op1214=0x5 & op2031=0x6b8 & rd & rs1", f"local x:8 = rs1;\n\trd = {swap_bytes(8)};")
    + "\n"
    + ctor(":orc.b rd, rs1 is op0006=0x13 & op1214=0x5 & op2031=0x287 & rd & rs1", ORC.format(or_combine(8)))
    + "\n"
    + ctor(":zext.h rd, rs1 is op0006=0x3b & op1214=0x4 & op2031=0x080 & rd & rs1", "rd = zext(rs1:2);")
    + "@endif\n\n"
)


def bitmanip(text, bodies):
    for old, (name, body) in bodies.items():
        pat = re.compile(rf"^:{re.escape(old)} +(rd, [^\n]*?) is ([^\n]*?) unimpl$", re.M)
        m = pat.findall(text)
        assert len(m) == 1, (old, m)
        operands, pattern = m[0]
        if "shamt" in body:
            shamt = "shamt6" if "shamt6" in body else "shamt5"
            operands = re.sub(r"op202\d", shamt, operands)
            # the shift amount is 6 bits, not the draft's 7
            pattern = re.sub(r"op2731=(0x[0-9a-f]+)", lambda k: f"op2631={int(k.group(1), 16) * 2:#x}", pattern)
            pattern = re.sub(r"op202\d(?= )", shamt, pattern)
        text = pat.sub(lambda _: ctor(f":{name} {operands} is {pattern}", body).rstrip("\n"), text)
    # the draft notes sat above the immediates that now use a shift-amount table
    return re.sub(r"^#TODO +fix op202\d\n(?=:(?:rori|b\w+i|slli\.uw|roriw) )", "", text, flags=re.M)


def rv32b(text):
    first = "# RV32 Bitmanip Extension\n\n"
    text = bitmanip(text, RV32B)
    return replace(text, first, first + SHIFT_DEFINES + RV32B_POINTS)


def rv64b(text):
    text = bitmanip(text, RV64B)
    return MARK + "Zba and Zbb word forms carry semantics, see riscv.rv32b.sinc\n" + text


FILES = {
    "riscv.table.sinc": table,
    "riscv.rv32f.sinc": rv32f,
    "riscv.rv64f.sinc": lambda t: fix_convert(t, "S", 4, ("l", "lu")),
    "riscv.rv32d.sinc": lambda t: fix_convert(t, "D", 8, ("w", "wu")),
    "riscv.rv64d.sinc": rv64d,
    "riscv.rvc.sinc": rvc,
    "riscv.rv32b.sinc": rv32b,
    "riscv.rv64b.sinc": rv64b,
}


def main():
    root, changed = Path(sys.argv[1]), False
    for name, fix in FILES.items():
        text = open(root / name, encoding="utf-8", newline="").read()
        if MARK in text:
            continue
        open(root / name, "w", encoding="utf-8", newline="").write(fix(text))
        changed = True
    print("applied" if changed else "already applied")


if __name__ == "__main__":
    main()
