#!/usr/bin/env python3
"""MOS 6502 family fixes: 6502, 65C02, HuC6280 and 65816.

6502 / 65C02 (upstream Ghidra 12.2 text):
- ADC adds the carry-in into C and sets V to the signed overflow; SBC leaves C as
  "no borrow"; both honour decimal mode, with the NMOS or the 65C02 flags.
- JSR pushes the address of its last byte and RTS adds one; BRK pushes PC+2.
- PHP and BRK push bit 4 set.
- NMOS `JMP ($xxFF)` and every zero-page pointer at $FF wrap inside their page.
- 65C02 TSB/TRB set Z from A & M; BIT #imm changes only Z.

HuC6280: ADC/SBC honour decimal mode, PHP pushes bit 4 set.

65816: CMP/CPX/CPY set carry by unsigned comparison; XBA swaps; JMP/JML/JSR/JSL
branch to their target instead of the offset of a temporary; the program bank of a
return or an indirect jump, and the one a native BRK/COP pushes, is the bank of the
instruction; PHP/BRK/COP push M and X
as decoded (both set in emulation mode); a native PLP/RTI that keeps the decoded
widths no longer needs the unmodelled userop.

Usage: apply_mos6502_family.py LANGUAGE_DIR... (6502, 65816, HuC6280)
It is idempotent.
"""
import pathlib
import re
import sys

MARK = "# fission: mos6502-family"


def sub(text, old, new, count=1):
    found = text.count(old)
    if found != count:
        raise SystemExit(f"expected {count} of {old!r}, found {found}")
    return text.replace(old, new)


# ---------------------------------------------------------------- 6502 / 65C02

ARITH = """# Decimal mode follows the algorithms of B. Clark, "Decimal Mode" (6502.org).
# The NMOS part takes Z from the binary sum and N/V from the sum before the high
# digit is corrected; the 65C02 takes N and Z from the decimal result.
macro addWithCarry(operand) {
	local a:1 = A;
	local m:1 = operand;
	local carryIn:1 = C;
	local sum:2 = zext(a) + zext(m) + zext(carryIn);
	local bin:1 = sum:1;
	V = ((~(a ^ m)) & (a ^ bin) & 0x80) != 0;
	C = sum > 0xff;
	A = bin;
	resultFlags(bin);
	if (D == 0) goto <done>;
	local lo:2 = zext(a & 0x0f) + zext(m & 0x0f) + zext(carryIn);
	if (lo < 0x0a) goto <low_ok>;
	lo = ((lo + 0x06) & 0x0f) + 0x10;
	<low_ok>
	local total:2 = zext(a & 0xf0) + zext(m & 0xf0) + lo;
	local mid:1 = total:1;
	V = ((~(a ^ m)) & (a ^ mid) & 0x80) != 0;
@ifndef CMOS
	N = (mid s< 0);
@endif
	if (total < 0xa0) goto <high_ok>;
	total = total + 0x60;
	<high_ok>
	C = total > 0xff;
	local dec:1 = total:1;
	A = dec;
@ifdef CMOS
	resultFlags(dec);
@endif
	<done>
}

# C is "no borrow". The NMOS part takes all flags from the binary difference.
macro subtractWithBorrow(operand) {
	local a:1 = A;
	local m:1 = operand;
	local carryIn:1 = C;
	local diff:2 = zext(a) - zext(m) - zext(carryIn == 0);
	local bin:1 = diff:1;
	V = ((a ^ m) & (a ^ bin) & 0x80) != 0;
	C = (diff & 0xff00) == 0;
	A = bin;
	resultFlags(bin);
	if (D == 0) goto <done>;
	local lo:2 = zext(a & 0x0f) - zext(m & 0x0f) - zext(carryIn == 0);
@ifdef CMOS
	local total:2 = diff;
	if (total s>= 0) goto <high_ok>;
	total = total - 0x60;
	<high_ok>
	if (lo s>= 0) goto <low_ok>;
	total = total - 0x06;
	<low_ok>
	local dec:1 = total:1;
	A = dec;
	resultFlags(dec);
@else
	if (lo s>= 0) goto <low_ok>;
	lo = ((lo - 0x06) & 0x0f) - 0x10;
	<low_ok>
	local total:2 = zext(a & 0xf0) - zext(m & 0xf0) + lo;
	if (total s>= 0) goto <high_ok>;
	total = total - 0x60;
	<high_ok>
	A = total:1;
@endif
	<done>
}
"""


def patch_6502(path):
    text = path.read_text()
    if MARK in text:
        return "already applied"
    start = text.index("macro subtraction_flags1(")
    end = text.index("################################################################\n# Pseudo")
    text = text[:start] + MARK + "\n" + ARITH + "\n\n" + text[end:]
    text = sub(text, "\tccr[4,1] = B;\n", "\t# bit 4 (B) stays set: only PHP and BRK push the status.\n")
    text = sub(text, "\timm16 = (0,15)\n;", "\timm16 = (0,15)\n\timm16lo = (0,7)\n;")
    text = sub(text, "   rel\t\t= (0,7) signed\n;", "   rel\t\t= (0,7) signed\n   imm8all\t= (0,7)\n;")

    # Zero-page pointers wrap inside the zero page.
    text = sub(
        text,
        "OP1: (imm8,X)   is bbb=0 & X; imm8		{ addr:2 = zext(imm8 + X); tmp:2 = *:2 addr; export *:1 tmp; }",
        "OP1: (imm8,X)   is bbb=0 & X; imm8		{ lowAt:1 = imm8 + X; highAt:1 = lowAt + 1; lowPtr:2 = zext(lowAt); highPtr:2 = zext(highAt); low:1 = *:1 lowPtr; high:1 = *:1 highPtr; tmp:2 = (zext(high) << 8) | zext(low); export *:1 tmp; }",
    )
    indirect_y = "OP1: (imm8),Y   is bbb=4 & Y; imm8		{ addr:2 = imm8; tmp:2 = *:2 addr; tmp = tmp + zext(Y); export *:1 tmp; }\n"
    text = sub(
        text,
        indirect_y,
        indirect_y
        + "OP1: (imm8),Y   is bbb=4 & Y; imm8 & imm8all=0xff	{ lowAt:2 = 0xff; highAt:2 = 0; low:1 = *:1 lowAt; high:1 = *:1 highAt; tmp:2 = (zext(high) << 8) | zext(low); tmp = tmp + zext(Y); export *:1 tmp; }\n",
    )
    addri = "ADDRI:  (imm16)   is imm16    { tmp:2 = imm16; export *:2 tmp; }\n"
    text = sub(
        text,
        addri,
        addri
        + """@ifndef CMOS
# NMOS: the high byte of a pointer at $xxFF is read from the start of the same page.
ADDRI:  (imm16)   is imm16 & imm16lo=0xff { lowAt:2 = imm16; highAt:2 = imm16 & 0xff00; low:1 = *:1 lowAt; high:1 = *:1 highAt; tmp:2 = (zext(high) << 8) | zext(low); export tmp; }
@endif
""",
    )

    adc = re.search(r":ADC OP1 .*?\n}\n", text, re.S).group(0)
    text = sub(text, adc, ":ADC OP1     is (cc=1 & aaa=3) ... & OP1\n{\n\taddWithCarry(OP1);\n}\n")
    sbc = re.search(r":SBC OP1 .*?\n}\n", text, re.S).group(0)
    text = sub(text, sbc, ":SBC OP1     is (cc=1 & aaa=7) ... & OP1\n{\n\tsubtractWithBorrow(OP1);\n}\n")

    text = sub(
        text,
        "	*:2 (SP - 1) = inst_next;\n	SP = SP - 2;\n	B = 1;\n",
        "	# BRK skips a signature byte: the pushed address is its own plus 2.\n	*:2 (SP - 1) = inst_next + 1;\n	SP = SP - 2;\n	B = 1;\n",
    )
    text = sub(text, "	I = 1;\n	local target:2 = 0xFFFE;", "	I = 1;\n@ifdef CMOS\n	D = 0;\n@endif\n	local target:2 = 0xFFFE;")
    text = sub(
        text,
        "	*:2 (SP-1) = inst_next;\n",
        "	# The pushed address is that of the last byte of JSR; RTS adds one.\n	local ret:2 = inst_next - 1;\n	*:2 (SP-1) = ret;\n",
    )
    text = sub(
        text,
        ":RTS      is op=0x60\n{\n	SP = SP+1;\n	tmp:2 = *:2 SP;\n	SP = SP+1;\n	\n	return [tmp];",
        ":RTS      is op=0x60\n{\n	SP = SP+1;\n	tmp:2 = *:2 SP;\n	SP = SP+1;\n	tmp = tmp + 1;\n	\n	return [tmp];",
    )
    path.write_text(text)
    return "applied"


def patch_65c02(path):
    text = path.read_text()
    if MARK in text:
        return "already applied"
    text = sub(text, '@include "6502.slaspec"\n', f'{MARK}\n@define CMOS "1"\n@include "6502.slaspec"\n')

    zp_indirect = "ZIOP:   (imm8)    is bbb=4; imm8  { addr:2 = imm8; tmp:2 = *:2 addr; export *:1 tmp; }\n"
    text = sub(
        text,
        zp_indirect,
        zp_indirect
        + "ZIOP:   (imm8)    is bbb=4; imm8 & imm8all=0xff { lowAt:2 = 0xff; highAt:2 = 0; low:1 = *:1 lowAt; high:1 = *:1 highAt; tmp:2 = (zext(high) << 8) | zext(low); export *:1 tmp; }\n",
    )
    adc = re.search(r":ADC ZIOP .*?\n}\n", text, re.S).group(0)
    text = sub(text, adc, ":ADC ZIOP                      is (cc=2 & aaa=3) ... & ZIOP\n{\n    addWithCarry(ZIOP);\n}\n")
    sbc = re.search(r":SBC ZIOP .*?\n}\n", text, re.S).group(0)
    text = sub(text, sbc, ":SBC ZIOP                      is (cc=2 & aaa=7) ... & ZIOP\n{\n    subtractWithBorrow(ZIOP);\n}\n")

    # BIT immediate has no memory operand to take N and V from: only Z changes.
    text = sub(
        text,
        "    local value:1 = imm8;\n    N = (value & 0x80) == 0x80;\n    V = (value & 0x40) == 0x40;\n    value = A & value;\n",
        "    local value:1 = A & imm8;\n",
    )
    text = sub(
        text,
        "    local result = (~A) & op1;\n    OPTB = result;\n    Z = result == 0;\n",
        "    Z = (A & op1) == 0;\n    OPTB = (~A) & op1;\n",
    )
    text = sub(
        text,
        "    local result = A | op1;\n    OPTB = result;\n    Z = result == 0;\n",
        "    Z = (A & op1) == 0;\n    OPTB = A | op1;\n",
    )
    path.write_text(text)
    return "applied"


# ---------------------------------------------------------------- HuC6280

HUC_DECIMAL = """# Decimal mode, as on the 65C02 it extends: A, C, N and Z from the BCD result.
# V keeps the binary overflow computed above.
macro addDecimal(d, s, carryIn, res) {
  local lo:2 = zext(d & 0x0f) + zext(s & 0x0f) + zext(carryIn);
  if (lo < 0x0a) goto <low_ok>;
  lo = ((lo + 0x06) & 0x0f) + 0x10;
  <low_ok>
  local total:2 = zext(d & 0xf0) + zext(s & 0xf0) + lo;
  if (total < 0xa0) goto <high_ok>;
  total = total + 0x60;
  <high_ok>
  C = total > 0xff;
  res = total:1;
}

macro subtractDecimal(d, s, carryIn, res) {
  local lo:2 = zext(d & 0x0f) - zext(s & 0x0f) - zext(carryIn == 0);
  local total:2 = zext(d) - zext(s) - zext(carryIn == 0);
  if (total s>= 0) goto <high_ok>;
  total = total - 0x60;
  <high_ok>
  if (lo s>= 0) goto <low_ok>;
  total = total - 0x06;
  <low_ok>
  res = total:1;
}
"""


def patch_huc6280(path):
    text = path.read_text()
    if MARK in text:
        return "already applied"
    group1 = "################################################################\n# Group 1\n"
    text = sub(text, group1, f"{MARK}\n{HUC_DECIMAL}\n{group1}")
    add = """  local r:2 = zext(d) + zext(s) + zext(C);
  local res:1 = r:1;
  V = ((~(d ^ s)) & (d ^ res) & 0x80) != 0;
  C = r > 0xff;
  DST = res; setNZ(res); T = 0;
"""
    add_new = """  local carryIn:1 = C;
  local r:2 = zext(d) + zext(s) + zext(carryIn);
  local res:1 = r:1;
  V = ((~(d ^ s)) & (d ^ res) & 0x80) != 0;
  C = r > 0xff;
  if (D == 0) goto <binary>;
  addDecimal(d, s, carryIn, res);
  <binary>
  DST = res; setNZ(res); T = 0;
"""
    text = sub(text, add, add_new, 2)
    subtract = """  local r:2 = zext(d) - zext(s) - zext(!C);
  local res:1 = r:1;
  V = ((d ^ s) & (d ^ res) & 0x80) != 0;
  C = (r & 0xff00) == 0;
  DST = res; setNZ(res); T = 0;
"""
    subtract_new = """  local carryIn:1 = C;
  local r:2 = zext(d) - zext(s) - zext(!carryIn);
  local res:1 = r:1;
  V = ((d ^ s) & (d ^ res) & 0x80) != 0;
  C = (r & 0xff00) == 0;
  if (D == 0) goto <binary>;
  subtractDecimal(d, s, carryIn, res);
  <binary>
  DST = res; setNZ(res); T = 0;
"""
    text = sub(text, subtract, subtract_new, 2)
    text = sub(
        text,
        ":PHP is op=0x08 { T = 0; local p:1 = 0; packP(p); push1(p); }",
        ":PHP is op=0x08 { T = 0; local p:1 = 0; packP(p); p = p | 0x10; push1(p); }",
    )
    path.write_text(text)
    return "applied"


# ---------------------------------------------------------------- 65816

WIDTH_BITS = """# The M and X bits of the status byte, as this instruction was decoded.
WidthBits: is ctx_MF=0 & ctx_XF=0  { export 0x00:1; }
WidthBits: is ctx_MF=0 & ctx_XF=1  { export 0x10:1; }
WidthBits: is ctx_MF=1 & ctx_XF=0  { export 0x20:1; }
WidthBits: is ctx_MF=1 & ctx_XF=1  { export 0x30:1; }

"""


def patch_658xx(path):
    text = path.read_text()
    if MARK in text:
        return "already applied"

    # Compare: carry is the unsigned reg >= data.
    for old, new, count in [
        ("    result = sext(A) - sext(data);\n    flag8_NZ(result:1);\n    CF = result s>= 0;\n",
         "    result = sext(A) - sext(data);\n    flag8_NZ(result:1);\n    CF = A >= data;\n", 1),
        ("    result = sext(C) - sext(data);\n    flag16_NZ(result:2);\n    CF = result s>= 0;\n",
         "    result = sext(C) - sext(data);\n    flag16_NZ(result:2);\n    CF = C >= data;\n", 1),
    ]:
        text = sub(text, old, new, count)
    for reg, width in [("XLow", 8), ("X", 16), ("YLow", 8), ("Y", 16)]:
        result_bytes = 1 if width == 8 else 2
        text = sub(
            text,
            f"    local result:4 = sext({reg}) - sext(data);\n    flag{width}_NZ(result:{result_bytes});\n    CF = result s>= 0;\n",
            f"    local result:4 = sext({reg}) - sext(data);\n    flag{width}_NZ(result:{result_bytes});\n    CF = {reg} >= data;\n",
        )

    text = sub(
        text,
        "    local old_b:1 = A;\n    B = A;\n    A = old_b;\n",
        "    local old_b:1 = B;\n    B = A;\n    A = old_b;\n",
    )

    # Direct jumps and calls go to the address; indirect ones to the value read.
    text = sub(
        text,
        """JMP_OP: MemAbsJmp    is op=0x4c; MemAbsJmp  { export MemAbsJmp; }
JMP_OP: MemAbsIndJmp    is op=0x6c; MemAbsIndJmp  { export MemAbsIndJmp; }
""",
        """JMP_OP: MemAbsIndJmp    is op=0x6c; MemAbsIndJmp  { export MemAbsIndJmp; }
""",
    )
    text = sub(
        text,
        ":JMP JMP_OP    is (op=0x4c | op=0x6c | op=0x7c) ... & JMP_OP\n{\n    goto JMP_OP;\n}\n",
        ":JMP MemAbsJmp    is op=0x4c; MemAbsJmp\n{\n    goto MemAbsJmp;\n}\n\n:JMP JMP_OP    is (op=0x6c | op=0x7c) ... & JMP_OP\n{\n    goto [JMP_OP];\n}\n",
    )
    text = sub(text, "JML_OP: MemAbsLongJmp    is op=0x5c; MemAbsLongJmp  { export MemAbsLongJmp; }\n", "")
    text = sub(
        text,
        ":JML JML_OP    is (op=0x5c | op=0xdc) ... & JML_OP\n{\n    goto JML_OP;\n}\n",
        ":JML MemAbsLongJmp    is op=0x5c; MemAbsLongJmp\n{\n    goto MemAbsLongJmp;\n}\n\n:JML JML_OP    is op=0xdc ... & JML_OP\n{\n    goto [JML_OP];\n}\n",
    )
    text = sub(text, "JSR_OP: MemAbsJmp    is op=0x20; MemAbsJmp  { export MemAbsJmp; }\n", "")
    jsr_native = ":JSR JSR_OP    is ctx_EF=0 & (op=0x20 | op=0xfc) ... & JSR_OP\n{\n    local push_addr:2; jsr_calculate_push_addr(push_addr);\n    push16_native(push_addr);\n    call JSR_OP;\n}\n"
    text = sub(
        text,
        jsr_native,
        ":JSR MemAbsJmp    is ctx_EF=0 & op=0x20; MemAbsJmp\n{\n    local push_addr:2; jsr_calculate_push_addr(push_addr);\n    push16_native(push_addr);\n    call MemAbsJmp;\n}\n\n:JSR JSR_OP    is ctx_EF=0 & op=0xfc ... & JSR_OP\n{\n    local push_addr:2; jsr_calculate_push_addr(push_addr);\n    push16_native(push_addr);\n    call [JSR_OP];\n}\n",
    )
    text = sub(
        text,
        ":JSR JSR_OP    is ctx_EF=1 & op=0x20 ... & JSR_OP\n{\n    local push_addr:2; jsr_calculate_push_addr(push_addr);\n    push16_emulation(push_addr);\n    call JSR_OP;\n}\n",
        ":JSR MemAbsJmp    is ctx_EF=1 & op=0x20; MemAbsJmp\n{\n    local push_addr:2; jsr_calculate_push_addr(push_addr);\n    push16_emulation(push_addr);\n    call MemAbsJmp;\n}\n",
    )
    text = sub(text, "    SPHigh = 1;\n    call JSR_OP;\n", "    SPHigh = 1;\n    call [JSR_OP];\n")

    # The program bank is the bank the instruction is fetched from. Nothing
    # writes PBR on a long call or jump, so it is not read back.
    for head in [":RTS    is ctx_EF=0 & op=0x60\n", ":RTS    is ctx_EF=1 & op=0x60\n",
                 ":RTI    is (ctx_EF=1 & op=0x40)\n"]:
        start = text.index(head)
        end = text.index("\n}\n", start)
        body = sub(
            text[start:end],
            "    local ret_addr:3 = (zext(PBR) << 16)",
            "    local here:3 = inst_start;\n    local bank:1 = here(2);\n    local ret_addr:3 = (zext(bank) << 16)",
        )
        text = text[:start] + body + text[end:]
    for head in [":PHK    is ctx_EF=0 & op=0x4b\n", ":PHK    is ctx_EF=1 & op=0x4b\n"]:
        start = text.index(head)
        end = text.index("\n}\n", start)
        body = text[start:end]
        body = sub(body, "(PBR);", "(bank);")
        body = sub(body, "{\n", "{\n    local here:3 = inst_start;\n    local bank:1 = here(2);\n")
        text = text[:start] + body + text[end:]

    # Status pushes carry M and X.
    text = sub(text, "    push_status_native();\n    IF = 1;", "    push_status_native(WidthBits);\n    IF = 1;", 2)
    text = sub(text, ":BRK $unused8    is (ctx_EF=0 & op=0x00); unused8\n", ":BRK $unused8    is (ctx_EF=0 & op=0x00) & WidthBits; unused8\n")
    text = sub(text, ":COP $unused8    is (ctx_EF=0 & op=0x02); unused8\n", ":COP $unused8    is (ctx_EF=0 & op=0x02) & WidthBits; unused8\n")
    # A native interrupt pushes the program bank, which RTI pulls.
    for head in [":BRK $unused8    is (ctx_EF=0", ":COP $unused8    is (ctx_EF=0"]:
        start = text.index(head)
        end = text.index("\n}\n", start)
        body = sub(text[start:end], "push8_native(PBR);", "push8_native(bank);")
        body = sub(body, "{\n", "{\n    local here:3 = inst_start;\n    local bank:1 = here(2);\n")
        text = text[:start] + body + text[end:]
    text = sub(
        text,
        ":PHP    is (ctx_EF=0 & op=0x08)\n{\n    push_status_native();",
        ":PHP    is (ctx_EF=0 & op=0x08) & WidthBits\n{\n    push_status_native(WidthBits);",
    )

    keep_widths = """    local status:1 = 0;
    pull_status_native(status);
    # The decoder cannot follow a width change made by a pulled status.
    if ((status & 0x30) == WidthBits) goto <widths_kept>;
    unknown_native_status_pull();
    <widths_kept>
"""
    plp = re.search(r":PLP    is \(ctx_EF=0 & op=0x28\)\n\{\n.*?\n}\n", text, re.S).group(0)
    text = sub(text, plp, ":PLP    is (ctx_EF=0 & op=0x28) & WidthBits\n{\n" + keep_widths + "}\n")
    start = text.index(":RTI    is (ctx_EF=0 & op=0x40)\n")
    end = text.index("    local pc:2;\n", start)
    text = text[:start] + ":RTI    is (ctx_EF=0 & op=0x40) & WidthBits\n{\n" + keep_widths + "\n" + text[end:]

    anchor = "# BRK native.\n"
    text = sub(text, anchor, f"{MARK}\n{WIDTH_BITS}{anchor}")
    path.write_text(text)
    return "applied"


def patch_memaccess(path):
    text = path.read_text()
    if MARK in text:
        return "already applied"
    start = text.index("macro push_status_native() {")
    end = text.index("# Combine a low byte and a high byte", start)
    body = text[start:end]
    body = sub(
        body,
        "macro push_status_native() {\n    local status:1;\n",
        f"{MARK}\nmacro push_status_native(widths) {{\n    local status:1 = widths;\n",
    )
    body = sub(body, "    status[5,1] = $(MF);\n    status[4,1] = $(XF);\n", "")
    body = sub(body, "    local status:1 = 0;\n", "    # Instructions push bits 4 (B) and 5 set in emulation mode.\n    local status:1 = 0x30;\n")
    body = sub(body, "    # bit 5 unused\n    status[4,1] = BF;\n", "")
    body = sub(
        body,
        "# UNSUPPORTED: pulling the context flags MF and XF.\nmacro pull_status_native() {\n    local status:1;\n",
        "# UNSUPPORTED: pulling the context flags MF and XF.\nmacro pull_status_native(status) {\n",
    )
    body = sub(body, "    # MF = status[5,1];\n    # XF = status[4,1];\n", "")
    path.write_text(text[:start] + body + text[end:])
    return "applied"


def patch_memaccess_pc(path):
    text = path.read_text()
    if MARK in text:
        return "already applied"
    text = sub(
        text,
        """MemAbsJmp: !$imm16    is imm16  {
    local offset:2 = imm16;
    local address:3 = (zext(PBR) << 16) | zext(offset);
    export *:3 address;
}
""",
        f"""{MARK}
MemAbsJmp: !$reloc    is imm16
    [ reloc = (inst_start $and 0xff0000) $or imm16; ]
{{
    export *:3 reloc;
}}
""",
    )
    text = sub(
        text,
        "MemAbsLongJmp: !>$imm24    is imm24  {\n    local address:3 = imm24;\n    export *:3 address;\n}\n",
        "MemAbsLongJmp: !>$imm24    is imm24  {\n    export *:3 imm24;\n}\n",
    )
    # The indirect forms export the target read from the pointer.
    text = sub(text, "    export *:3 address;\n", "    export address;\n", 3)
    bank = "    local here:3 = inst_start;\n    local bank:3 = here & 0xff0000;\n"
    for table in ["MemAbsIdxIndJmp: ", "MemAbsIndJmp: "]:
        start = text.index(table)
        end = text.index("    export address;\n", start)
        body = sub(text[start:end], "{\n", "{\n" + bank)
        body = body.replace("(zext(PBR) << 16) |", "bank |")
        text = text[:start] + body + text[end:]
    path.write_text(text)
    return "applied"


PATCHES = {
    "6502": [("6502.slaspec", patch_6502), ("65c02.slaspec", patch_65c02)],
    "65816": [("658xx.sinc", patch_658xx), ("658xx_memaccess.sinc", patch_memaccess),
              ("658xx_memaccess_pc.sinc", patch_memaccess_pc)],
    "HuC6280": [("huc6280.slaspec", patch_huc6280)],
}


def main():
    for directory in map(pathlib.Path, sys.argv[1:]):
        for name, patch in PATCHES[directory.name]:
            print(f"{name}: {patch(directory / name)}")


if __name__ == "__main__":
    main()
