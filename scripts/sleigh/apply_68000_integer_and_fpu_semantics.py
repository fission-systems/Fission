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
FMOVE to an integer and FINT round by FPCR; FINTRZ keeps large values and NaNs; the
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


MACROS = r"""macro addxflags(op1, op2) {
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
	# A truncation of the parameter itself would take the leading bytes of a
	# register argument on this big-endian space, so go through a temporary.
	local value:10 = v;
	*:2 ea = value(8);
	*:2 (ea + 2) = 0:2;
	*:8 (ea + 4) = value:8;
}

macro fload_x(v, ea) {
	local hi:2 = *:2 ea;
	local lo:8 = *:8 (ea + 4);
	v = (zext(hi) << 64) | zext(lo);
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
	local turn = modcount & (width - 1);
	register = (register << turn) | (register >> (width - turn));
	resflags(register);
	CF = (modcount != 0) && ((register & 1) != 0);
	VF = 0;
}

macro rotateRight(count, register, width) {
	local modcount = count & 63;
	local turn = modcount & (width - 1);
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
"""

BF_OPS = ("bfchg", 0xEA), ("bfclr", 0xEC), ("bfexts", 0xEB), ("bfextu", 0xE9), \
    ("bfffo", 0xED), ("bfins", 0xEF), ("bfset", 0xEE), ("bftst", 0xE8)


def bit_field(name, opbig, memory):
    """One constructor. A data register wraps around; memory starts at the byte
    holding the first bit and may run into a fifth one."""
    takes_reg = name in ("bfexts", "bfextu", "bfffo", "bfins")
    operand = "bfea" if memory else "regdn"
    shown = {
        "bfins": "f_reg,%s^bfOffWd" % operand,
    }.get(name, "%s^bfOffWd%s" % (operand, ",f_reg" if takes_reg else ""))
    reg = " & f_reg" if takes_reg else ""
    if memory:
        pattern = ("opbig=0x%x & op67=3 & (mode=2 | mode=5 | mode=6 | mode=7); "
                   "bfOffWd & f_off & f_wd%s; bfea\t[ savmod2=savmod1; regtsan=regtfan; ]") % (opbig, reg)
    else:
        pattern = "opbig=0x%x & op67=3 & mode=0 & regdn; bfOffWd & f_off & f_wd%s" % (opbig, reg)
    lines = ["local wd = ((f_wd - 1) & 31) + 1;"]
    if memory:
        lines += [
            "local ea = bfea + (f_off s>> 3);",
            "local bit = f_off & 7;",
            "local span = bit + wd;",
            "local data:8 = zext(*:4 ea) << 32;",
            "if (span <= 32) goto <have>;",
            "data = data | (zext(*:1 (ea + 4)) << 24);",
            "<have>",
            "local top:8 = data << bit;",
        ]
        width, size = 64, ":8"
    else:
        lines += [
            "local off = f_off & 31;",
            "local top:4 = (regdn << off) | (regdn >> (32 - off));",
        ]
        width, size = 32, ":4"
    lines.append("local field = top >> (%d - wd);" % width)
    if name == "bfins":
        lines.append("local source:4 = f_reg << (32 - wd);")
        lines.append("NF = source s< 0; ZF = source == 0; VF = 0; CF = 0;")
    else:
        lines.append("NF = top s< 0; ZF = field == 0; VF = 0; CF = 0;")
    if name == "bfextu":
        lines.append("f_reg = field:4;" if memory else "f_reg = field;")
    elif name == "bfexts":
        lines.append("local signed%s = top s>> (%d - wd);" % (size, width))
        lines.append("f_reg = signed:4;" if memory else "f_reg = signed;")
    elif name == "bfffo":
        # A data register counts the offset modulo 32, memory does not.
        start = "f_off" if memory else "off"
        lines.append("f_reg = %s + zext(field != 0) * lzcount(top) + zext(field == 0) * wd;" % start)
    elif name in ("bfchg", "bfclr", "bfset", "bfins"):
        ones = "0xffffffffffffffff:8" if memory else "0xffffffff:4"
        if memory:
            lines.append("local mask:8 = (%s << (64 - wd)) >> bit;" % ones)
        else:
            lines.append("local mask:4 = %s << (32 - wd);" % ones)
        value = "data" if memory else "top"
        if name == "bfchg":
            lines.append("%s = %s ^ mask;" % (value, value))
        elif name == "bfclr":
            lines.append("%s = %s & ~mask;" % (value, value))
        elif name == "bfset":
            lines.append("%s = %s | mask;" % (value, value))
        elif memory:
            lines.append("data = (data & ~mask) | ((zext(source) << 32) >> bit);")
        else:
            lines.append("top = (top & ~mask) | source;")
        if memory:
            lines += [
                "*:4 ea = data(4);",
                "if (span <= 32) goto inst_next;",
                "local tail:4 = data(3);",
                "*:1 (ea + 4) = tail:1;",
            ]
        else:
            lines.append("regdn = (top >> off) | (top << (32 - off));")
    body = "".join(line + "\n" if line.startswith("<") else "\t" + line + "\n" for line in lines)
    return ":%s %s\tis %s {\n%s}\n" % (name, shown, pattern, body)


def bit_fields():
    parts = [BF_HEAD]
    for name, opbig in BF_OPS:
        parts.append(bit_field(name, opbig, False))
        parts.append(bit_field(name, opbig, True))
    return "\n".join(parts) + "@endif # CPU32 - no bitfield instructions\n"


# ── Divide and multiply ─────────────────────────────────────────────────────

DIVW = r""":divs.w eaw,reg9dn		is (op=8 & reg9dn & op68=7)... & eaw	{
	local denom = sext(eaw);
	local divis = reg9dn;
	local div = divis s/ denom;
	local rem = divis s% denom;
	CF=0;
	VF = div != sext(div:2);
	local low:2 = div:2;
	resflags(low);
	local keep = 0 - zext(VF);
	reg9dn = (divis & keep) | (((rem << 16) | (div & 0xffff)) & ~keep);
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
	local keep = 0 - zext(VF);
	reg9dn = (divis & keep) | (((rem << 16) | (div & 0xffff)) & ~keep);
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
	local keep:4 = 0 - zext(VF);
	regdr = (regdr & keep) | (rem:4 & ~keep);
	regdq = (regdq & keep) | (quot:4 & ~keep);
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
	regdr = rem | (regdr & (0 - zext(VF)));
	regdq = quot;
	export regdq;
}

subdiv: regdr:regdq		is regdq & regdr & divsz=1 & divsgn=1 {
	divi:8 = (sext(regdr)<<32)|zext(regdq);
	denom:8=sext(glbdenom);
	local quot=divi s/ denom;
	local rem=divi s% denom;
	VF = quot != sext(quot:4);
	local keep:4 = 0 - zext(VF);
	regdr = (regdr & keep) | (rem:4 & ~keep);
	regdq = (regdq & keep) | (quot:4 & ~keep);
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
    # code, name, expression (Z, N, A = NAN)
    (0x01, "eq", "Z"), (0x0e, "ne", "!Z"),
    (0x12, "gt", "!(A || Z || N)"), (0x1d, "ngt", "A || Z || N"),
    (0x13, "ge", "Z || !(A || N)"), (0x1c, "nge", "A || (N && !Z)"),
    (0x14, "lt", "N && !(A || Z)"), (0x1b, "nlt", "A || Z || !N"),
    (0x15, "le", "Z || (N && !A)"), (0x1a, "nle", "A || !(N || Z)"),
    (0x16, "gl", "!(A || Z)"), (0x19, "ngl", "A || Z"),
    (0x17, "gle", "!A"), (0x18, "ngle", "A"),
    (0x02, "ogt", "!(A || Z || N)"), (0x0d, "ule", "A || Z || N"),
    (0x03, "oge", "Z || !(A || N)"), (0x0c, "ult", "A || (N && !Z)"),
    (0x04, "olt", "N && !(A || Z)"), (0x0b, "uge", "A || Z || !N"),
    (0x05, "ole", "Z || (N && !A)"), (0x0a, "ugt", "A || !(N || Z)"),
    (0x06, "ogl", "!(A || Z)"), (0x09, "ueq", "A || Z"),
    (0x07, "or", "!A"), (0x08, "un", "A"),
    (0x00, "f", None), (0x0f, "t", None), (0x10, "sf", None), (0x1f, "st", None),
    (0x11, "seq", "Z"), (0x1e, "sne", "!Z"),
)


def predicates():
    out = []
    for code, name, expression in PREDICATES:
        if expression is None:
            body = "{ export %d:1; }" % (code & 1)
        else:
            for letter, bit in (("Z", "$(Z_FP)"), ("N", "$(N_FP)"), ("A", "$(NAN_FP)")):
                expression = re.sub(r"\b%s\b" % letter, lambda _: bit, expression)
            body = "{ tmp:1 = %s; export tmp; }" % expression
        out.append('fcc: "%s"\tis fcode=0x%02x\t\t\t%s\n' % (name, code, body))
    return "".join(out) + "\n"


FP_FLAGS = r"""# N is the sign bit, Z either zero, NAN any NaN (Table 3-19).
macro resflags_fp(result) {
 $(I_FP) = 0;
 $(NAN_FP) = nan(result);
 local high:2 = result(8);
 $(N_FP) = high s< 0;
 local zero:10 = int2float(0:4);
 $(Z_FP) = result f== zero;
}

# FCMP compares; it does not subtract, so equal infinities are equal.
macro cmpflags_fp(dest, source) {
 $(I_FP) = 0;
 $(NAN_FP) = nan(dest) || nan(source);
 $(N_FP) = dest f< source;
 $(Z_FP) = dest f== source;
}
"""

FP_HELPERS = r"""# FINT rounds to an integral value by FPCR; FINTRZ always toward zero. A NaN, an
# infinity and anything of magnitude 2^63 or more is already integral.
define pcodeop __m68k_fround;

macro fintrz(dest, source) {
	local value:10 = source;
	dest = value;
	local two62:10 = int2float(0x4000000000000000:8);
	local two:10 = int2float(2:4);
	local limit:10 = two62 f* two;
	if (nan(value) || (limit f<= abs(value))) goto <done>;
	local whole:8 = trunc(value);
	dest = int2float(whole);
	<done>
}

macro fint(dest, source) {
	local value:10 = source;
	dest = value;
	local two62:10 = int2float(0x4000000000000000:8);
	local two:10 = int2float(2:4);
	local limit:10 = two62 f* two;
	if (nan(value) || (limit f<= abs(value))) goto <done>;
	local whole:8 = __m68k_fround(value, FPCR);
	dest = int2float(whole);
	<done>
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


def fpu(text):
    text = block(text, "macro resflags_fp(result)", "macro clearflags_fp()", FP_FLAGS + "\n")
    i = text.index("\nmacro clearflags_fp()") + 1
    j = text.index("\n}\n", i) + 4
    text = text[:i] + text[j:]

    text = block(text, 'fcc: "eq"', "@define FormatByteWordLongSimple", predicates())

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

    # FINT and FINTRZ.
    text = sub(text, "{ fdst = fint(f_mem, FPCR); }", "{ fint(fdst, f_mem); }")
    text = sub(text, "{ fdst = fint(fsrc); }", "{ fint(fdst, fsrc); }")
    text = sub(text, "{ tmp:8 = trunc(f_mem); fdst = int2float(tmp); }", "{ fintrz(fdst, f_mem); }")
    text = sub(text, "{ tmp:8 = trunc(fsrc); fdst = int2float(tmp); }", "{ fintrz(fdst, fsrc); }")
    text = sub(text, "define pcodeop fint;\n", "")

    # FMOVE to an integer rounds by FPCR and saturates at the destination.
    for size in ("b", "w", "l"):
        text = sub(text, "{ e2%s = trunc(fdst); }" % size, "{ e2%s = __m68k_fround(fdst, FPCR); }" % size)

    # Stores leave the condition codes alone.
    text = sub(text, "{ e2l = float2float(fdst); resflags_fp(e2l); }", "{ e2l = float2float(fdst); }")
    text = sub(text, "; e2x\n\t\t\t\t\t\t\t[ savmod2=savmod1; regtsan=regtfan; ] { e2x = float2float(fdst); resflags_fp(e2x); }",
               "; e2xa\n\t\t\t\t\t\t\t[ savmod2=savmod1; regtsan=regtfan; ] { local value:10 = fdst; fstore_x(e2xa, value); }")
    text = sub(text, ":fmove.^fprec fdst, e2x\t\t", ":fmove.^fprec fdst, e2xa\t\t")
    text = sub(text, "{ e2d = float2float(fdst); resflags_fp(e2d); }", "{ e2d = float2float(fdst); }")

    # Everything else with a floating-point destination sets them.
    lines = text.split("\n")
    for n, line in enumerate(lines):
        if re.match(r"f\w*rnd:", line) or line.startswith("macro") or "resflags_fp" in line \
                or not line.rstrip().endswith("}"):
            continue
        if re.search(r"(\bfdst = |\bfint\(fdst|\bfintrz\(fdst)", line):
            register = "fdst"
        elif "fdsin = " in line:
            register = "fdsin"
        else:
            continue
        head = line.rstrip()[:-1].rstrip()
        lines[n] = "%s resflags_fp(%s); }" % (head, register)
    text = "\n".join(lines)

    text = sub(text, 'fsubrnd: "d"\tis fdst & fopmode=0x6c\t\t{ tmp:4 =',
               'fsubrnd: "d"\tis fdst & fopmode=0x6c\t\t{ tmp:8 =')

    # FMOVEM of the data registers uses the same 96-bit format.
    text, loads = re.subn(r"\{ (movemptr = movemptr - 12; )?(FP[0-7]) = \*movemptr;",
                          lambda m: "{ %sfload_x(%s, movemptr);" % (m[1] or "", m[2]), text)
    text, stores = re.subn(r"\{ (movemptr = movemptr - 12; )?\*movemptr = (FP[0-7]);",
                           lambda m: "{ %sfstore_x(movemptr, %s);" % (m[1] or "", m[2]), text)
    assert (loads, stores) == (16, 16), (loads, stores)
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
                   "{ tmp1:8 = %s(glbdenom); tmp2:8 = %s(regdq); local res = tmp1 * tmp2; regdq = res:4; "
                   "resflags(regdq); VF = res != %s(regdq); CF=0; }" % (sign, extend, extend, extend))
    text = block(text, ":divs.w eaw,reg9dn", '#remyes: "s"', DIVW)
    text = block(text, "subdiv: regdr:regdq\t\tis regdq & regdr & divsz=0 & divsgn=0", "# when divsgn=0", SUBDIV)

    # Bit fields.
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
