#!/usr/bin/env python3
"""STM8 SBC, SUBW H, JRH/JRNH and indexed/indirect JP/CALL.

ST PM0044, "STM8 CPU programming manual":
- SBC A,mem: A <- A - mem - C. `substractCarry` overwrote its saved copy of C with `a < b`, so
  the incoming carry was lost.
- SUBW: H is the borrow from bit 7 of the 16-bit subtraction. `&` bound tighter than `|`, so a
  term of the expression was not masked to bit 7.
- JRH/JRNH test H. They tested V.
- JP/CALL with an indexed or indirect operand branch to the effective address (in the large
  model within the current 64K section). They reused the data operand table, which exports the
  byte *at* that address, so the branch took the offset of that temporary as its target.

sstm8 (uCsim 4.2.0) agrees with the first three; fission-emulator's `mcu8_semantics` holds the
values.

It also writes STM8.opinion, which the import did not have: SDCC's ELF output (EM_STM8 = 186,
binutils include/elf/common.h) selects the medium model, SDCC's default.

Usage: apply_stm8_carry_halfcarry_indirect_flow.py STM8_DIR   (in place; idempotent)
"""
import sys
from pathlib import Path

OPINION = """<opinions>
    <constraint loader="Executable and Linking Format (ELF)" compilerSpecID="default">
        <constraint primary="186"    processor="STM8"    endian="big"    size="16" variant="default"/>
    </constraint>
</opinions>
"""

SBC_OLD = """\tlocal cc_c = $(CC_C);
\tcc_c = a < b;
\t$(CC_V) = sborrow(a, b);
\tlocal result = a - b;
\t$(CC_C) = $(CC_C) || (result < cc_c);
"""
SBC_NEW = """\tlocal cc_c = $(CC_C);
\t$(CC_V) = sborrow(a, b);
\tlocal result = a - b;
\t$(CC_C) = (a < b) || (result < cc_c);
"""

SUBW_OLD = "\t$(CC_H) = ( (a&b&(a-b)) | (~a&(b|(a-b))) & 0x80 ) != 0;\n"
SUBW_NEW = "\t$(CC_H) = (a & 0xff) < (b & 0xff);\n"

JP_OLD = """:JP TwoOp			is op0_4=0xC ... & TwoOp {
	goto TwoOp;
}
"""
JP_NEW = """# Indexed and indirect JP/CALL: the operand is the address branched to, not the byte there.
# PCE (bits 23..16) is kept.
FlowOp:	[Addr16W]	is Pre72 & op4_4=0xC ; Addr16W			{ local t:$(RAM_W) = (inst_start & 0xff0000) | zext(Addr16W); export t; }
FlowOp:	[Addr8W]	is Pre92 & op4_4=0xC ; Addr8W			{ local t:$(RAM_W) = (inst_start & 0xff0000) | zext(Addr8W); export t; }
FlowOp:	(Addr16B, X_Y)	is op4_4=0xD & X_Y; Addr16B			{ local ea:$(RAM_W) = zext(X_Y) + &Addr16B; local t:$(RAM_W) = (inst_start & 0xff0000) | (ea & 0xffff); export t; }
FlowOp:	([Addr16W], X) is Pre72 & op4_4=0xD & X; Addr16W	{ local ea:2 = X + Addr16W; local t:$(RAM_W) = (inst_start & 0xff0000) | zext(ea); export t; }
FlowOp:	([Addr8W], X_Y_92) is op4_4=0xD & X_Y_92; Addr8W	{ local ea:2 = X_Y_92 + Addr8W; local t:$(RAM_W) = (inst_start & 0xff0000) | zext(ea); export t; }
FlowOp:	(val8u, X_Y) is op4_4=0xE & X_Y ; val8u				{ local ea:2 = X_Y + val8u; local t:$(RAM_W) = (inst_start & 0xff0000) | zext(ea); export t; }
FlowOp:	(X_Y)		is op4_4=0xF & X_Y						{ local t:$(RAM_W) = (inst_start & 0xff0000) | zext(X_Y); export t; }

:JP Addr16B			is Pre00 & op0_8=0xCC ; Addr16B {
	goto Addr16B;
}
:JP FlowOp			is op0_4=0xC ... & FlowOp {
	goto [FlowOp];
}
"""

CALL_OLD = """:CALL TwoOp		is op0_4=0xD ... & TwoOp {
	local pc:2 = inst_next;
	pushw(pc);
	call TwoOp;
}
"""
CALL_NEW = """:CALL Addr16B		is Pre00 & op0_8=0xCD ; Addr16B {
	local pc:2 = inst_next;
	pushw(pc);
	call Addr16B;
}
:CALL FlowOp		is op0_4=0xD ... & FlowOp {
	local target:$(RAM_W) = FlowOp;
	local pc:2 = inst_next;
	pushw(pc);
	call [target];
}
"""

HC_OLD = (
    'Jcond: "NH"\t\tis Pre90 & op0_4=0x8\t{ local x:1 = !$(CC_V); export x; }',
    'Jcond: "H"\t\tis Pre90 & op0_4=0x9\t{ local x:1 =  $(CC_V); export x; }',
)


def replace(text, old, new):
    if new in text:
        assert old not in text, old
        return text
    assert text.count(old) == 1, "expected once: %r" % old
    return text.replace(old, new)


def rewrite(text):
    for old, new in ((SBC_OLD, SBC_NEW), (SUBW_OLD, SUBW_NEW), (JP_OLD, JP_NEW), (CALL_OLD, CALL_NEW)):
        text = replace(text, old, new)
    for old in HC_OLD:
        text = replace(text, old, old.replace("CC_V", "CC_H"))
    return text


if __name__ == "__main__":
    directory = Path(sys.argv[1])
    path = directory / "STM8.sinc"
    with open(path, newline="") as f:
        text = f.read()
    new_text = rewrite(text)
    with open(path, "w", newline="") as f:
        f.write(new_text)
    (directory / "STM8.opinion").write_text(OPINION, newline="")
