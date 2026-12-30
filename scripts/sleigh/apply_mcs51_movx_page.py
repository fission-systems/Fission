#!/usr/bin/env python3
"""MCS-51 MOVX @Ri takes the high address byte from P2, direct address 0x81 is SP and 0-7 are R0-R7.

Intel MCS-51 Family User's Manual, "Accessing External Memory": during MOVX @Ri the P2 pins keep
the contents of the P2 SFR, which is how paged (pdata) access selects the 256-byte page. The
operand zero-extended Ri alone. Only the MCS51 build changes: the CIP-51 and the flat variants
page by other means.

SP is SFR 0x81. A direct operand at that address read and wrote a byte of the SFR space that
push, call and ret never look at, so `mov sp,#n` (SDCC's startup code) did not move the stack.
PSW, ACC, B and DPTR already alias their registers; SP now does too in the builds whose SP is one
byte (MCS51, CIP51, 80390), as the Si4440 spec already did.

Direct addresses 0x00-0x07 are register bank 0. They were INTMEM bytes apart from the registers
R0-R7, so `push ar4` (SDCC's way of saving a register across a call) pushed a stale byte and the
`pop` did not restore it. They export the registers now, again as the Si4440 spec does. As for
`Rn` itself, this is bank 0 whatever PSW.RS0/RS1 say.

s51 (uCsim 4.2.0) agrees; fission-emulator's `mcu8_semantics` holds the values.

Usage: apply_mcs51_movx_page.py 8051_main.sinc   (in place; idempotent)
"""
import sys

OLD = """@elif defined(MCS51)  || defined(CIP51)
RiX:     @ri       is ri      { ptr:2 = zext(ri); export *[EXTMEM]:1 ptr; } # limited to 8-bit external data address (I/O state can be used to produce 16-bit addr)
"""
NEW = """@elif defined(MCS51)
RiX:     @ri       is ri      { ptr:2 = (zext(*[SFR]:1 0xA0:1) << 8) | zext(ri); export *[EXTMEM]:1 ptr; } # P2 is the page
@elif defined(CIP51)
RiX:     @ri       is ri      { ptr:2 = zext(ri); export *[EXTMEM]:1 ptr; } # limited to 8-bit external data address (I/O state can be used to produce 16-bit addr)
"""


SP_ALIASES = tuple(
    (
        """%s is bank%s=1 & %s=0x82 & DPL 	{ export DPL; }\n""" % (table, suffix, field),
        """@if defined(MCS51) || defined(MCS80390) || defined(CIP51)
%s SP      is bank%s=1 & %s=0x81 & SP  { export SP;  }
@endif
""" % (head, suffix, field),
    )
    for table, head, suffix, field in (
        ("Direct:  DPL      ", "Direct: ", "", "direct"),
        ("Direct2:  DPL     ", "Direct2:", "2", "direct2"),
    )
)


def bank0(table, field):
    return "@if defined(MCS51) || defined(MCS80390) || defined(CIP51)\n%s@endif\n" % "".join(
        "%s R%d        is bank%s=0 & %s=0x0%d & R%d { export R%d; }\n"
        % (table, n, field[1], field[0], n, n, n)
        for n in range(8)
    )


BANK0 = (
    ("Direct:  direct    is bank=1 & direct ", bank0("Direct: ", ("mainreg", ""))),
    ("Direct2: direct2   is bank2=1 & direct2  ", bank0("Direct2:", ("mainreg2", "2"))),
)


def rewrite(text):
    if NEW not in text:
        assert text.count(OLD) == 1
        text = text.replace(OLD, NEW)
    for anchor, alias in SP_ALIASES:
        if alias not in text:
            assert text.count(anchor) == 1, anchor
            text = text.replace(anchor, alias + anchor)
    for anchor, block in BANK0:
        if block not in text:
            assert text.count(anchor) == 1, anchor
            text = text.replace(anchor, block + anchor)
    return text


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    new_text = rewrite(text)
    with open(path, "w", newline="") as f:
        f.write(new_text)
