#!/usr/bin/env python3
"""MCS-51 MOVX @Ri takes the high address byte from P2.

Intel MCS-51 Family User's Manual, "Accessing External Memory": during MOVX @Ri the P2 pins keep
the contents of the P2 SFR, which is how paged (pdata) access selects the 256-byte page. The
operand zero-extended Ri alone. Only the MCS51 build changes: the CIP-51 and the flat variants
page by other means.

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


def rewrite(text):
    if NEW in text:
        return text
    assert text.count(OLD) == 1
    return text.replace(OLD, NEW)


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    new_text = rewrite(text)
    with open(path, "w", newline="") as f:
        f.write(new_text)
