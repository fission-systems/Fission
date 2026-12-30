#!/usr/bin/env python3
"""68000 family: instructions whose p-code disagreed with the hardware.

References: M68000 Family Programmer's Reference Manual (M68000PM/AD), instruction
descriptions, Table 3-19 (FPSR condition codes) and Table 3-23 (FPU conditional tests),
Table 2-2 (IS-I/IS memory indirect actions). Each difference was also observed against
qemu-m68k.

Integer: CMP/CMPA/CMPI/CMPM leave X alone; LSL/LSR clear V; ASL sets V when the sign bit
changes at any point; ASR takes C from the sign past the operand width; register-count
rotates reduce the count; ADDX sets X; NEGX and SUBX include X in C and V; MULS.L/MULU.L
set V; a divide that overflows sets V and leaves its operands; the bit-field instructions
reduce offset and width, wrap in a data register and reach a fifth byte in memory; the
memory indirect pre-indexed and post-indexed forms were swapped; ABCD/SBCD/NBCD are p-code.

FPU: conditional tests leave the condition codes alone and follow Table 3-23; operations
with a floating-point destination set the codes, stores do not; FDSUB rounds to double;
FMOVE to an integer and FINT round by FPCR; FINTRZ keeps large values and NaNs, and both keep the sign of a zero; the
extended memory format is 96 bits with a zero word; (d16,PC) after an extension word is
relative to the word that holds the displacement.

Usage: apply_68000_integer_and_fpu_semantics.py 68000.sinc   (in place; idempotent)
After it, recompile the 68000 slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import re
import sys

APPLIED = "# Fission: 68000 integer and FPU semantics"


def sub(text, old, new, count=1):
    found = text.count(old)
    assert found == count, "expected %d of %r, found %d" % (count, old, found)
    return text.replace(old, new)


def block(text, start, end, new):
    """Replace from the line starting `start` up to the line starting `end`."""
    i = text.index("\n" + start) + 1
    j = text.index("\n" + end, i) + 1
    return text[:i] + new + text[j:]


MACROS = r"""# The 96-bit memory format of an extended value: sign and exponent, a zero word, the
# mantissa. C's `long double` is that format, so the decompiler reads both as a copy.
define pcodeop m68k_memory_from_extended;
define pcodeop m68k_extended_from_memory;

macro addxflags(op1, op2) {
	local opSum = op1 + op2;
	CF = carry(op1, op2) || carry(opSum, zext(XF));
	VF = scarry(op1, op2) ^^ scarry(opSum, zext(XF));
}

# CMP leaves X unaffected.
macro cmpflags(op1,op2) {
	CF = op1 < op2;
	VF = sborrow(op1,op2);
}

macro fstore_x(ea, v) {
	*:12 ea = m68k_memory_from_extended(v);
}

macro fload_x(v, ea) {
	local image:12 = *:12 ea;
	v = m68k_extended_from_memory(image);
}

"""

SHIFTS = r"""macro arithmeticShiftLeft(count, register, width) {
	local modcount = count & 63;
	local lbit:1 = ((register >> (width - modcount) & 1) != 0);
	local source = register;
	register = register << modcount;
	resflags(register);
	local top = source s>> (width - 1 - modcount);
	VF = ((modcount < width) && (top != 0) && (top != -1)) || ((modcount >= width) && (source != 0));
	CF = (modcount != 0) * lbit;
	XF = ((modcount == 0) * XF) + ((modcount != 0) * CF);
}

macro arithmeticShiftRight(count, register, width) {
	local modcount = count & 63;
	local lbit:1 = ((register s>> (modcount-1) & 1) != 0);
	register = register s>> modcount;
	resflags(register);
	VF = 0;
	CF = (modcount != 0) * lbit;
	XF = ((modcount == 0) * XF) + ((modcount != 0) * CF);
}

macro logicalShiftLeft(count, register, width) {
	local modcount = count & 63;
	local lbit:1 = ((register >> (width - modcount) & 1) != 0);
	register = register << modcount;
	resflags(register);
	VF = 0;
	CF = (modcount != 0) * lbit;
	XF = ((modcount == 0) * XF) + ((modcount != 0) * CF);
}

macro logicalShiftRight(count, register, width) {
	local modcount = count & 63;
	local lbit:1 = ((register >> (modcount-1) & 1) != 0);
	register = register >> modcount;
	resflags(register);
	VF = 0;
	CF = (modcount != 0) * lbit;
	XF = ((modcount == 0) * XF) + ((modcount != 0) * CF);
}

macro rotateLeft(count, register, width) {
	local modcount = count & 63;
	local turn = count & (width - 1);
	register = (register << turn) | (register >> (width - turn));
	resflags(register);
	CF = (modcount != 0) && ((register & 1) != 0);
	VF = 0;
}

macro rotateRight(count, register, width) {
	local modcount = count & 63;
	local turn = count & (width - 1);
	register = (register << (width - turn)) | (register >> turn);
	resflags(register);
	CF = (modcount != 0) && (register s< 0);
	VF = 0;
}

macro rotateLeftExtended(count, register, width) {
	local modcount = (count & 63) % (width + 1);
"""

# ── Bit fields ──────────────────────────────────────────────────────────────

BF_HEAD = r"""@ifndef CPU32
bfOffWd: {f_off:f_wd} is f_off & f_wd { }

# The address of a bit field operand in memory.
bfea: (regsan)		is savmod2=2 & regsan			{ export regsan; }
bfea: (d16,regsan)	is savmod2=5 & regsan; d16		{ local tmp = regsan + d16; export tmp; }
bfea: (extw)		is savmod2=6; extw			[ pcmode=0; eanum=1; ] { build extw; export extw; }
bfea: (d16,PC)		is PC & savmod2=7 & regsan=2; d16	{ tmp:4 = inst_next - 2 + d16; export tmp; }
bfea: (extw)		is savmod2=7 & regsan=3; extw		[ pcmode=1; ] { build extw; export extw; }
bfea: (d16)".w"		is savmod2=7 & regsan=0; d16		{ export *[const]:4 d16; }
bfea: (d32)".l"		is savmod2=7 & regsan=1; d32		{ export *[const]:4 d32; }

# A bit field instruction is decoded twice. The first pass leaves in bfkind whether the field
# is immediate and inside one longword (1), as compilers emit it, or anything else (2): in a
# register, wrapping around a data register, or running into a fifth byte of memory.
:^instruction	is (bfkind=0 & op=14 & op11=1 & op67=3 & mode=0; flddo=0 & flddw=0 & fldoffdat & fldwddat) ... & instruction
		[ bfkind = 1 + ((fldoffdat + ((fldwddat - 1) $and 31)) >> 5); ]	{}
:^instruction	is (bfkind=0 & op=14 & op11=1 & op67=3 & (mode=2 | mode=5 | mode=6 | mode=7); flddo=0 & flddw=0 & fldoffdat & fldwddat) ... & instruction
		[ bfkind = 1 + (((fldoffdat $and 7) + ((fldwddat - 1) $and 31)) >> 5); ]	{}
:^instruction	is (bfkind=0 & op=14 & op11=1 & op67=3 & (mode=0 | mode=2 | mode=5 | mode=6 | mode=7); (flddo=1 | flddw=1)) ... & instruction
		[ bfkind = 2; ]	{}

# A field of kind 1, in disassembly-time values. In its longword it starts at bit bfbit (0 is the
# sign) and bfafter bits follow it; bfrest is 32 less its width, bfbits its bits in place and
# bfones the same bits at the bottom.
bfbyte: val	is fldoffdat			[ val = fldoffdat >> 3; ]			{ export *[const]:4 val; }
bfbit: val	is savmod1=0 & fldoffdat	[ val = fldoffdat + 0; ]			{ export *[const]:4 val; }
bfbit: val	is fldoffdat			[ val = fldoffdat $and 7; ]			{ export *[const]:4 val; }
bfrest: val	is fldwddat			[ val = (32 - fldwddat) $and 31; ]		{ export *[const]:4 val; }
bfafter: val	is savmod1=0 & fldoffdat & fldwddat	[ val = ((32 - fldwddat) $and 31) - fldoffdat; ]		{ export *[const]:4 val; }
bfafter: val	is fldoffdat & fldwddat		[ val = ((32 - fldwddat) $and 31) - (fldoffdat $and 7); ]	{ export *[const]:4 val; }
bfones: val	is fldwddat			[ val = 0xffffffff >> ((32 - fldwddat) $and 31); ]	{ export *[const]:4 val; }
bfbits: val	is savmod1=0 & fldoffdat & fldwddat
		[ val = (0xffffffff >> ((32 - fldwddat) $and 31)) << (((32 - fldwddat) $and 31) - fldoffdat); ]	{ export *[const]:4 val; }
bfbits: val	is fldoffdat & fldwddat
		[ val = (0xffffffff >> ((32 - fldwddat) $and 31)) << (((32 - fldwddat) $and 31) - (fldoffdat $and 7)); ]	{ export *[const]:4 val; }
# The bit after a field that starts at the top of a longword, where a search for a one ends.
bfstop: 0	is fldwddat=0			{ export 0:4; }
bfstop: val	is fldwddat			[ val = 0x80000000 >> fldwddat; ]		{ export *[const]:4 val; }
"""

BF_OPS = ("bfchg", 0xEA), ("bfclr", 0xEC), ("bfexts", 0xEB), ("bfextu", 0xE9), \
    ("bfffo", 0xED), ("bfins", 0xEF), ("bfset", 0xEE), ("bftst", 0xE8)


BF_TAKES_REG = ("bfexts", "bfextu", "bfffo", "bfins")
BF_FLAGS = "NF = top s< 0; ZF = field == 0; VF = 0; CF = 0;"
BF_SOURCE = ["local source:4 = f_reg << %s;", "NF = source s< 0; ZF = source == 0; VF = 0; CF = 0;"]


def bf_shown(name, operand):
    if name == "bfins":
        return "f_reg,%s^bfOffWd" % operand
    return "%s^bfOffWd%s" % (operand, ",f_reg" if name in BF_TAKES_REG else "")


def bf_constructor(name, opbig, memory, kind, operands, lines):
    reg = " & f_reg" if name in BF_TAKES_REG else ""
    operands = "".join(" & " + operand for operand in operands) + reg
    if memory:
        pattern = ("bfkind=%d & opbig=0x%x & op67=3 & (mode=2 | mode=5 | mode=6 | mode=7); "
                   "bfOffWd%s; bfea\t[ savmod2=savmod1; regtsan=regtfan; ]") % (kind, opbig, operands)
    else:
        pattern = "bfkind=%d & opbig=0x%x & op67=3 & mode=0 & regdn; bfOffWd%s" % (kind, opbig, operands)
    body = "".join(line + "\n" if line.startswith("<") else "\t" + line + "\n" for line in lines)
    return ":%s %s\tis %s {\n%s}\n" % (name, bf_shown(name, "bfea" if memory else "regdn"), pattern, body)


# The operations on a field of kind 1: the longword's update, and its operands.
BF_UPDATES = {
    "bfchg": ("%s ^ bfbits", ["bfbits"]),
    "bfclr": ("%s & ~bfbits", ["bfbits"]),
    "bfset": ("%s | bfbits", ["bfbits"]),
    "bfins": ("(%s & ~bfbits) | ((f_reg & bfones) << bfafter)", ["bfbits", "bfones", "bfafter"]),
}


def bf_in_a_longword(name, opbig, memory):
    data = "data" if memory else "regdn"
    lines = ["local ea = bfea + bfbyte;", "local data:4 = *:4 ea;"] if memory else []
    operands = ["bfbyte"] if memory else []
    if name == "bfins":
        lines += [BF_SOURCE[0] % "bfrest", BF_SOURCE[1]]
        operands += ["bfrest"]
    else:
        lines += ["local top:4 = %s << bfbit;" % data, "local field = top >> bfrest;", BF_FLAGS]
        operands += ["bfbit", "bfrest"]
    if name in BF_UPDATES:
        update, more = BF_UPDATES[name]
        lines.append("%s = %s;" % ("*:4 ea" if memory else "regdn", update % data))
        operands += more
    elif name == "bfextu":
        lines.append("f_reg = field;")
    elif name == "bfexts":
        lines.append("f_reg = top s>> bfrest;")
    elif name == "bfffo":
        lines.append("f_reg = f_off + lzcount(top | bfstop);")
        operands += ["f_off", "bfstop"]
    return bf_constructor(name, opbig, memory, 1, operands, lines)


# A field of kind 2: how the operand is read, and the width the field is extracted from.
BF_REGISTER_LOAD = [
    "local off = f_off & 31;",
    "local top:4 = (regdn << off) | (regdn >> (32 - off));",
]
BF_MEMORY_LOAD = [
    "local ea = bfea + (f_off s>> 3);",
    "local bit = f_off & 7;",
    "local span = bit + wd;",
    "local data:8 = zext(*:4 ea) << 32;",
    "if (span <= 32) goto <have>;",
    "data = data | (zext(*:1 (ea + 4)) << 24);",
    "<have>",
    "local top:8 = data << bit;",
]

BF_REGISTER_STORE = ["regdn = (top >> off) | (top << (32 - off));"]
BF_MEMORY_STORE = [
    "*:4 ea = data(4);",
    "if (span <= 32) goto inst_next;",
    "local tail:4 = data(3);",
    "*:1 (ea + 4) = tail:1;",
]

BF_REGISTER_MASK = "local mask:4 = 0xffffffff:4 << (32 - wd);"
BF_MEMORY_MASK = "local mask:8 = (0xffffffffffffffff:8 << (64 - wd)) >> bit;"

# The operations that write the operand: the update of a register and of memory.
BF_ROTATED_UPDATES = {
    "bfchg": ("top = top ^ mask;", "data = data ^ mask;"),
    "bfclr": ("top = top & ~mask;", "data = data & ~mask;"),
    "bfset": ("top = top | mask;", "data = data | mask;"),
    "bfins": ("top = (top & ~mask) | source;",
              "data = (data & ~mask) | ((zext(source) << 32) >> bit);"),
}


def bf_result(name, memory):
    if name == "bfextu":
        return ["f_reg = field:4;" if memory else "f_reg = field;"]
    if name == "bfexts" and memory:
        return ["local signed:8 = top s>> (64 - wd);", "f_reg = signed:4;"]
    if name == "bfexts":
        return ["f_reg = top s>> (32 - wd);"]
    if name == "bfffo":
        # A data register counts the offset modulo 32, memory does not.
        return ["f_reg = %s + zext(field != 0) * lzcount(top) + zext(field == 0) * wd;"
                % ("f_off" if memory else "off")]
    if name in BF_ROTATED_UPDATES:
        return [BF_MEMORY_MASK if memory else BF_REGISTER_MASK, BF_ROTATED_UPDATES[name][memory]] \
            + (BF_MEMORY_STORE if memory else BF_REGISTER_STORE)
    return []


def bf_anywhere(name, opbig, memory):
    lines = ["local wd = ((f_wd - 1) & 31) + 1;"] + (BF_MEMORY_LOAD if memory else BF_REGISTER_LOAD)
    if name == "bfins":
        lines += [BF_SOURCE[0] % "(32 - wd)", BF_SOURCE[1]]
    else:
        lines += ["local field = top >> (%d - wd);" % (64 if memory else 32), BF_FLAGS]
    return bf_constructor(name, opbig, memory, 2, ["f_off", "f_wd"], lines + bf_result(name, memory))


def bit_fields():
    parts = [BF_HEAD]
    for name, opbig in BF_OPS:
        for memory in (False, True):
            parts.append(bf_in_a_longword(name, opbig, memory))
            parts.append(bf_anywhere(name, opbig, memory))
    return "\n".join(parts) + "@endif # CPU32 - no bitfield instructions\n"


# ── Divide and multiply ─────────────────────────────────────────────────────

DIVW = r"""# division_result(overflow, old, new): what a divide leaves in its destination, which
# is `old` when the quotient does not fit. A compiler's division never relies on that (C leaves
# it undefined), so the decompiler reads the operation as `new`.
define pcodeop division_result;

:divs.w eaw,reg9dn		is (op=8 & reg9dn & op68=7)... & eaw	{
	local denom = sext(eaw);
	local divis = reg9dn;
	local div = divis s/ denom;
	local rem = divis s% denom;
	CF=0;
	VF = div != sext(div:2);
	local low:2 = div:2;
	resflags(low);
	reg9dn = division_result(VF, divis, (rem << 16) | (div & 0xffff));
}

:divu.w eaw,reg9dn		is (op=8 & reg9dn & op68=3)... & eaw
{
	local denom = zext(eaw);
	local divis = reg9dn;
	local div = divis / denom;
	local rem = divis % denom;
	CF=0;
	VF = div > 0xffff;
	local low:2 = div:2;
	resflags(low);
	reg9dn = division_result(VF, divis, (rem << 16) | (div & 0xffff));
}

"""

SUBDIV = r"""subdiv: regdr:regdq		is regdq & regdr & divsz=0 & divsgn=0 {
	local divis = regdq;
	local denom = glbdenom;
	local rem = divis % denom;
	local quot = divis / denom;
	VF = 0;
	regdr = rem;
	regdq = quot;
	export regdq;
}

subdiv: regdr:regdq		is regdq & regdr & divsz=1 & divsgn=0 {
	divi:8 = (zext(regdr) << 32) | zext(regdq);
	denom:8 = zext(glbdenom);
	local quot = divi / denom;
	local rem = divi % denom;
	VF = quot > 0xffffffff;
	regdr = division_result(VF, regdr, rem:4);
	regdq = division_result(VF, regdq, quot:4);
	export regdq;
}

#subdiv: regdq			is regdq & regdr=regdq & divsz=0 & divsgn=1			{ regdq = regdq s/ glbdenom; export regdq; }

# 0x80000000 / -1 overflows: the quotient wraps back to the dividend and the
# remainder is 0, so only the remainder register needs its old value put back.
subdiv: regdr:regdq		is regdq & regdr & divsz=0 & divsgn=1 {
	local divis = regdq;
	local denom = glbdenom;
	local rem = divis s% denom;
	local quot = divis s/ denom;
	VF = (divis == 0x80000000) && (denom == 0xffffffff);
	regdr = division_result(VF, regdr, rem);
	regdq = quot;
	export regdq;
}

subdiv: regdr:regdq		is regdq & regdr & divsz=1 & divsgn=1 {
	divi:8 = (sext(regdr)<<32)|zext(regdq);
	denom:8=sext(glbdenom);
	local quot=divi s/ denom;
	local rem=divi s% denom;
	VF = quot != sext(quot:4);
	regdr = division_result(VF, regdr, rem:4);
	regdq = division_result(VF, regdq, quot:4);
	export regdq;
}

"""

NBCD = r""":nbcd eab	is (opbig=0x48 & op67=0 & $(DAT_ALTER_ADDR_MODES))... & eab {
	local source:2 = zext(eab);
	local low:2 = 0 - (source & 0xf) - zext(XF);
	local result:2 = 0 - source - zext(XF) - (zext(low s< 0) * 6);
	CF = (source != 0) || (XF != 0);
	result = result - (zext(CF) * 0x60);
	local byte:1 = result:1;
	eab = byte;
	XF = CF;
	ZF = ZF && (byte == 0);
}

"""

ABCD = r""":abcd Tyb,Txb			is op=12 & op48=16 & Tyb & Txb {
	local source:2 = zext(Tyb);
	local dest:2 = zext(Txb);
	local low:2 = (dest & 0xf) + (source & 0xf) + zext(XF);
	local sum:2 = low + (zext(low > 9) * 6) + (dest & 0xf0) + (source & 0xf0);
	CF = sum > 0x99;
	sum = sum + (zext(CF) * 0x60);
	local byte:1 = sum:1;
	Txb = byte;
	XF = CF;
	ZF = ZF && (byte == 0);
}

"""

SBCD = r""":sbcd Tyb,Txb		is op=8 & op48=16 & Txb & Tyb {
	local source:2 = zext(Tyb);
	local dest:2 = zext(Txb);
	local low:2 = (dest & 0xf) - (source & 0xf) - zext(XF);
	local result:2 = dest - source - zext(XF) - (zext(low s< 0) * 6);
	CF = dest < (source + zext(XF));
	result = result - (zext(CF) * 0x60);
	local byte:1 = result:1;
	Txb = byte;
	XF = CF;
	ZF = ZF && (byte == 0);
}

"""

NEGX = r""":negx.b eab		is (opbig=0x40 & op67=0 & $(DAT_ALTER_ADDR_MODES))... & eab
					{ local source = eab; local result = -source - XF; CF = (source != 0) || (XF != 0); VF = (source & result) s< 0; XF = CF; eab = result; extendedResultFlags(result); }
:negx.w eaw		is (opbig=0x40 & op67=1 & $(DAT_ALTER_ADDR_MODES))... & eaw
					{ local source = eaw; local result = -source - zext(XF); CF = (source != 0) || (XF != 0); VF = (source & result) s< 0; XF = CF; eaw = result; extendedResultFlags(result); }
:negx.l eal		is (opbig=0x40 & op67=2 & $(DAT_ALTER_ADDR_MODES))... & eal
					{ local source = eal; local result = -source - zext(XF); CF = (source != 0) || (XF != 0); VF = (source & result) s< 0; XF = CF; eal = result; extendedResultFlags(result); }

"""


def subx(text):
    def constructor(size, mnemonic, dst, src):
        extend = "XF" if size == 1 else "zext(XF)"
        return (
            ":subx.%s %s,%s\t\tis op=9 & op8=1 & op67=%d & op45=0 & %s & %s\n"
            "\t{ local source = %s; local dest = %s; local result = dest - source - %s;\n"
            "\t  CF = (dest < source) || ((XF != 0) && (dest == source));\n"
            "\t  VF = ((dest ^ source) & (dest ^ result)) s< 0; XF = CF;\n"
            "\t  %s = result; extendedResultFlags(result); }\n\n"
        ) % (mnemonic, src, dst, {1: 0, 2: 1, 4: 2}[size], src, dst, src, dst, extend, dst)

    new = (constructor(1, "b", "Txb", "Tyb") + constructor(2, "w", "Txw", "Tyw")
           + constructor(4, "l", "Tx", "Ty"))
    return block(text, ":subx.b ", ":swap regdn", new + "\n")


# ── FPU ─────────────────────────────────────────────────────────────────────

PREDICATES = (
    # code, name, expression (Z, N, A = NAN). The tables 3-23 to 3-25 test N with !Z and !NAN
    # where that matters; N_FP is only set without them (see FP_FLAGS).
    (0x01, "eq", "Z"), (0x0e, "ne", "!Z"),
    (0x12, "gt", "!(A || Z || N)"), (0x1d, "ngt", "A || Z || N"),
    (0x13, "ge", "Z || !(A || N)"), (0x1c, "nge", "A || N"),
    (0x14, "lt", "N"), (0x1b, "nlt", "!N"),
    (0x15, "le", "Z || N"), (0x1a, "nle", "A || !(N || Z)"),
    (0x16, "gl", "!(A || Z)"), (0x19, "ngl", "A || Z"),
    (0x17, "gle", "!A"), (0x18, "ngle", "A"),
    (0x02, "ogt", "!(A || Z || N)"), (0x0d, "ule", "A || Z || N"),
    (0x03, "oge", "Z || !(A || N)"), (0x0c, "ult", "A || N"),
    (0x04, "olt", "N"), (0x0b, "uge", "!N"),
    (0x05, "ole", "Z || N"), (0x0a, "ugt", "A || !(N || Z)"),
    (0x06, "ogl", "!(A || Z)"), (0x09, "ueq", "A || Z"),
    (0x07, "or", "!A"), (0x08, "un", "A"),
    (0x00, "f", None), (0x0f, "t", None), (0x10, "sf", None), (0x1f, "st", None),
    (0x11, "seq", "Z"), (0x1e, "sne", "!Z"),
)


def predicate_body(code, expression):
    if expression is None:
        return "{ export %d:1; }" % (code & 1)
    bits = {"Z": "$(Z_FP)", "N": "$(N_FP)", "A": "$(NAN_FP)"}
    return "{ tmp:1 = %s; export tmp; }" % re.sub(r"\b[ZNA]\b", lambda m: bits[m[0]], expression)


def predicates():
    out = ['fcc: "%s"\tis fcode=0x%02x\t\t\t%s\n' % (name, code, predicate_body(code, expression))
           for code, name, expression in PREDICATES]
    return "".join(out) + "\n"


FP_FLAGS = r"""# N is the sign bit, Z either zero, NAN any NaN (Table 3-19). No conditional test reads N when
# Z or NAN is set, so N_FP, which the tests read, is only set without them: it is a comparison
# with zero. S_FP is the sign itself, which FPSR shows.
macro resflags_fp(result) {
 $(I_FP) = 0;
 $(NAN_FP) = nan(result);
 local high:2 = result(8);
 $(S_FP) = high s< 0;
 local zero:10 = int2float(0:4);
 $(N_FP) = result f< zero;
 $(Z_FP) = result f== zero;
}

# FCMP compares; it does not subtract, so equal infinities are equal.
macro cmpflags_fp(dest, source) {
 $(I_FP) = 0;
 $(NAN_FP) = nan(dest) || nan(source);
 $(N_FP) = dest f< source;
 $(S_FP) = $(N_FP);
 $(Z_FP) = dest f== source;
}

# FPSR's condition code byte is kept in the flag registers.
macro packFPSR() {
 FPSR = (FPSR & 0xf0ffffff) | (zext($(S_FP)) << 27) | (zext($(Z_FP)) << 26)
        | (zext($(I_FP)) << 25) | (zext($(NAN_FP)) << 24);
}

macro unpackFPSR() {
 $(S_FP) = (FPSR & 0x08000000) != 0;
 $(N_FP) = (FPSR & 0x0d000000) == 0x08000000;
 $(Z_FP) = (FPSR & 0x04000000) != 0;
 $(I_FP) = (FPSR & 0x02000000) != 0;
 $(NAN_FP) = (FPSR & 0x01000000) != 0;
}
"""

FP_HELPERS = r"""# round_to_integral(x, mode): x rounded to an integral value of its format; mode 0 is to
# nearest, 1 toward zero, 2 up and 3 down.
define pcodeop round_to_integral;
# __m68k_fround(x, FPCR): x rounded by FPCR.RND to an integer, saturated at its size.
define pcodeop __m68k_fround;

# FPCR.RND (bits 5-4) counts up and down the other way round.
macro fint(dest, source) {
	local rnd:4 = (FPCR >> 4) & 3;
	dest = round_to_integral(source, rnd ^ (rnd >> 1));
}

macro fintrz(dest, source) {
	dest = round_to_integral(source, 1:4);
}

"""

EXTENDED_SOURCE = r"""# The 96-bit extended format: sign and exponent, a zero word, the mantissa.
e2xa: (regsan)		is savmod2=2 & regsan			{ export regsan; }
e2xa: (regsan)+		is savmod2=3 & regsan			{ local tmp = regsan; regsan = regsan + 12; export tmp; }
e2xa: -(regsan)		is savmod2=4 & regsan			{ regsan = regsan - 12; export regsan; }
e2xa: (d16,regsan)	is savmod2=5 & regsan; d16		{ local tmp = regsan + d16; export tmp; }
e2xa: (extw)		is savmod2=6; extw			[ pcmode=0; eanum=1; ] { build extw; export extw; }
e2xa: (d16,PC)		is PC & savmod2=7 & regsan=2; d16	{ tmp:4 = inst_next - 2 + d16; export tmp; }
e2xa: (extw)		is savmod2=7 & regsan=3; extw		[ pcmode=1; ] { build extw; export extw; }
e2xa: (d16)".w"		is savmod2=7 & regsan=0; d16		{ export *[const]:4 d16; }
e2xa: (d32)".l"		is savmod2=7 & regsan=1; d32		{ export *[const]:4 d32; }

"""


def fpu_conditions(text):
    text = block(text, "macro resflags_fp(result)", "macro clearflags_fp()", FP_FLAGS + "\n")
    i = text.index("\nmacro clearflags_fp()") + 1
    j = text.index("\n}\n", i) + 4
    text = text[:i] + text[j:]

    text = block(text, 'fcc: "eq"', "@define FormatByteWordLongSimple", predicates())

    return text


def fpu_sources(text):
    text = sub(text, "f_mem: e2x is ffmt=2; e2x { tmp:10 = float2float(e2x); export tmp; }\n",
               "f_mem: e2xa is ffmt=2; e2xa { tmp:10 = 0; fload_x(tmp, e2xa); export tmp; }\n"
               'f_mem: "#( -1E"^signX^" * 2E"^exp^"*1."^mantissaX) is ffmt=2 & savmod1=7 & regtfan=4; signX & exponentX; expintbitX & mantissaX\n'
               "\t\t[ exp=exponentX-0x3FFF; ]\n"
               "\t\t{ local upper:2 = (signX << 15) | exponentX; local whole:8 = (expintbitX << 63) | mantissaX;\n"
               "\t\t  tmp:10 = (zext(upper) << 64) | zext(whole); export tmp; }\n")

    # The helpers go ahead of their first users.
    anchor = "f_mem: e2l is ffmt=0; e2l { val:4 = e2l;"
    text = text.replace(anchor, FP_HELPERS + EXTENDED_SOURCE + anchor, 1)

    text = sub(text, "{ local result = fdst f- f_mem; resflags_fp(result); }",
               "{ cmpflags_fp(fdst, f_mem); }")
    text = sub(text, "{ local result=fdst f- fsrc; resflags_fp(result); }",
               "{ cmpflags_fp(fdst, fsrc); }")

    return text


def fpu_rounding(text):
    # FINT and FINTRZ.
    text = sub(text, "{ fdst = fint(f_mem, FPCR); }", "{ fint(fdst, f_mem); }")
    text = sub(text, "{ fdst = fint(fsrc); }", "{ fint(fdst, fsrc); }")
    text = sub(text, "{ tmp:8 = trunc(f_mem); fdst = int2float(tmp); }", "{ fintrz(fdst, f_mem); }")
    text = sub(text, "{ tmp:8 = trunc(fsrc); fdst = int2float(tmp); }", "{ fintrz(fdst, fsrc); }")
    text = sub(text, "define pcodeop fint;\n", "")

    # FMOVE to an integer rounds by FPCR and saturates at the destination.
    for size in ("b", "w", "l"):
        text = sub(text, "{ e2%s = trunc(fdst); }" % size, "{ e2%s = __m68k_fround(fdst, FPCR); }" % size)

    return text


def fpu_stores(text):
    # Stores leave the condition codes alone.
    text = sub(text, "{ e2l = float2float(fdst); resflags_fp(e2l); }", "{ e2l = float2float(fdst); }")
    text = sub(text, "; e2x\n\t\t\t\t\t\t\t[ savmod2=savmod1; regtsan=regtfan; ] { e2x = float2float(fdst); resflags_fp(e2x); }",
               "; e2xa\n\t\t\t\t\t\t\t[ savmod2=savmod1; regtsan=regtfan; ] { local value:10 = fdst; fstore_x(e2xa, value); }")
    text = sub(text, ":fmove.^fprec fdst, e2x\t\t", ":fmove.^fprec fdst, e2xa\t\t")
    text = sub(text, "{ e2d = float2float(fdst); resflags_fp(e2d); }", "{ e2d = float2float(fdst); }")

    return text


def with_flags(line):
    """An instruction line with a floating-point destination also sets the codes."""
    if re.match(r"f\w*rnd:", line) or line.startswith("macro") or "resflags_fp" in line \
            or not line.rstrip().endswith("}"):
        return line
    if re.search(r"(\bfdst = |\bfint\(fdst|\bfintrz\(fdst)", line):
        register = "fdst"
    elif "fdsin = " in line:
        register = "fdsin"
    else:
        return line
    head = line.rstrip()[:-1].rstrip()
    return "%s resflags_fp(%s); }" % (head, register)


def fpu_destinations(text):
    # Everything else with a floating-point destination sets them.
    text = "\n".join(with_flags(line) for line in text.split("\n"))
    text = sub(text, 'fsubrnd: "d"\tis fdst & fopmode=0x6c\t\t{ tmp:4 =',
               'fsubrnd: "d"\tis fdst & fopmode=0x6c\t\t{ tmp:8 =')

    return text


def fpu_register_moves(text):
    # FMOVEM of the data registers uses the same 96-bit format.
    text, loads = re.subn(r"\{ (movemptr = movemptr - 12; )?(FP[0-7]) = \*movemptr;",
                          lambda m: "{ %sfload_x(%s, movemptr);" % (m[1] or "", m[2]), text)
    text, stores = re.subn(r"\{ (movemptr = movemptr - 12; )?\*movemptr = (FP[0-7]);",
                           lambda m: "{ %sfstore_x(movemptr, %s);" % (m[1] or "", m[2]), text)
    assert (loads, stores) == (16, 16), (loads, stores)
    return text


def fpu_status(text):
    # The condition codes in registers of their own, as the integer ones are.
    text = sub(text, "define register offset=0xe0 size=8   [ CRP ];",
               "define register offset=0xc0 size=1   [ FPCC_N FPCC_Z FPCC_I FPCC_NAN FPCC_S ];	# FPSR condition codes\n"
               "define register offset=0xe0 size=8   [ CRP ];")
    for name, bit in (("N", 27), ("Z", 26), ("I", 25), ("NAN", 24)):
        text, found = re.subn(r'(@define %s_FP\t+)"FPSR\[%d,1\]"' % (name, bit), r'\1"FPCC_%s"' % name, text)
        assert found == 1, name
    text = sub(text, '"FPCC_NAN"\n', '"FPCC_NAN"\n@define S_FP				"FPCC_S"\n')
    text = sub(text, "{ FPSR = e2l; }", "{ FPSR = e2l; unpackFPSR(); }")
    text = sub(text, "{ e2l = FPSR; }", "{ packFPSR(); e2l = FPSR; }")
    text = sub(text, "{ FPSR = *movemptr; movemptr = movemptr + 12; }",
               "{ FPSR = *movemptr; unpackFPSR(); movemptr = movemptr + 12; }")
    text = sub(text, "{ *movemptr = FPSR; movemptr = movemptr + 12; }",
               "{ packFPSR(); *movemptr = FPSR; movemptr = movemptr + 12; }")

    return text


def fpu(text):
    for step in (fpu_status, fpu_conditions, fpu_sources, fpu_rounding, fpu_stores, fpu_destinations,
                 fpu_register_moves):
        text = step(text)
    return text


def rewrite(text):
    if APPLIED in text:
        return text
    # Integer condition codes.
    text = block(text, "macro addxflags(op1, op2)", "macro add(op1, op2res)", MACROS)
    start = text.index("\n:cmp.b eab,reg9dnb") + 1
    end = text.index("\n# cpBcc", start) + 1
    compares = text[start:end]
    assert compares.count("subflags(") == 11, compares.count("subflags(")
    text = text[:start] + compares.replace("subflags(", "cmpflags(") + text[end:]
    text = block(text, "macro arithmeticShiftLeft(", "\tlocal xflag = (register & (1 << (width - modcount))) != 0;", SHIFTS)
    text = sub(text, "macro rotateRightExtended(count, register, width) {\n\tlocal modcount = count & 63;\n",
               "macro rotateRightExtended(count, register, width) {\n\tlocal modcount = (count & 63) % (width + 1);\n")
    for dst, src, size in (("Txb", "Tyb", "b"), ("Txw", "Tyw", "w"), ("Tx", "Ty", "l")):
        text = sub(text, "%s=%s+%s+zext(XF); extendedResultFlags(%s);" % (dst, src, dst, dst),
                   "%s=%s+%s+zext(XF); XF=CF; extendedResultFlags(%s);" % (dst, src, dst, dst))
    text = subx(text)
    text = block(text, ":negx.b eab", ":nop", NEGX)
    text = block(text, ":abcd Tyb,Txb", ":add.b eab,reg9dnb", ABCD)
    text = block(text, ":sbcd Tyb,Txb", ":s^cc eab", SBCD)
    text = block(text, ":nbcd eab", "# NB: For the neg insn", NBCD)
    text = sub(text, "define pcodeop bcdAdjust;\n\n", "")

    # Multiply and divide overflow.
    for extend, sign in (("sext", 1), ("zext", 0)):
        text = sub(text, "submul: regdq\t\t\tis regdq & divsgn=%d & divsz=0\t\t\t"
                         "{ regdq = glbdenom * regdq; resflags(regdq); CF=0; }" % sign,
                   "submul: regdq\t\t\tis regdq & divsgn=%d & divsz=0\t\t\t"
                   "{ tmp1:8 = %s(glbdenom); tmp2:8 = %s(regdq); local res = tmp1 * tmp2; regdq = glbdenom * regdq; "
                   "resflags(regdq); VF = res != %s(regdq); CF=0; }" % (sign, extend, extend, extend))
    text = block(text, ":divs.w eaw,reg9dn", '#remyes: "s"', DIVW)
    text = block(text, "subdiv: regdr:regdq\t\tis regdq & regdr & divsz=0 & divsgn=0", "# when divsgn=0", SUBDIV)

    # Bit fields.
    text = sub(text, "  extGUARD = (14,14)        # guard for saving off modes before starting instructions\n",
               "  extGUARD = (14,14)        # guard for saving off modes before starting instructions\n"
               "  bfkind = (15,16)          # the kind of a bit field, once it is known (see bfbit)\n")
    i = text.index("\n@ifndef CPU32\nbfOffWd:") + 1
    tail = "@endif # CPU32 - no bitfield instructions\n"
    j = text.index(tail, i) + len(tail)
    text = text[:i] + bit_fields() + text[j:]

    # Memory indirect: I/IS 001-011 are pre-indexed, 101-111 post-indexed.
    swapped = 0
    lines = text.split("\n")
    for n, line in enumerate(lines):
        m = re.search(r"IS=0 & iis=([123567])\b", line)
        if line.startswith("extw: [") and m:
            old = int(m[1])
            lines[n] = line[:m.start(1)] + str(old + 4 if old < 4 else old - 4) + line[m.end(1):]
            swapped += 1
    assert swapped == 18, swapped
    text = "\n".join(lines)
    text = sub(text, "  # Memory Indirect Postindexed Mode", "  # Memory Indirect Preindexed Mode (swapped below)")
    text = sub(text, "  # Memory Indirect Preindexed Mode\n", "  # Memory Indirect Postindexed Mode\n")
    text = sub(text, "  # Memory Indirect Preindexed Mode (swapped below)", "  # Memory Indirect Preindexed Mode")

    # (d16,PC) is relative to the word holding d16, which is the last of the
    # instruction, not always the second.
    text, moved = re.subn(r"(?m)^(e2[ldwbx]: \(d16,PC\).*)inst_start \+ 2 \+ d16",
                          r"\1inst_next - 2 + d16", text)
    assert moved == 5, moved

    text = fpu(text)
    return text.replace("define endian=big;", APPLIED + "\ndefine endian=big;", 1)


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    with open(path, "w", newline="") as f:
        f.write(rewrite(text))
