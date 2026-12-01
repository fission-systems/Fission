#!/usr/bin/env python3
"""Fix EXTRACTPS with a memory destination in ia.sinc (fission-systems/Fission#1355).

Intel SDM Vol. 2A, EXTRACTPS: `66 0F 3A 17 /r ib  EXTRACTPS reg/m32, xmm1, imm8`
(Operation: `SRC_OFFSET := imm8[1:0]; IF (64-Bit Mode and DEST is register) DEST[31:0] :=
(SRC[127:0] >> (SRC_OFFSET*32)) AND 0FFFFFFFFH; DEST[63:32] := ZERO_FILL; ELSE
DEST[31:0] := ...`). The destination is a register (r32, or r64 zero-extended) or a
32-bit memory location.

Upstream's 64-bit constructor takes `rm64` for every ModRM destination, so with a memory
operand it stores 8 bytes: `extractps qword ptr [rdi], xmm2, 2` overwrote the four bytes
after the destination with the zero upper half. The native differential on an x86-64 host
shows the extra four bytes being written. The constructor now requires mod=3 and takes
`Rmr64`; memory forms fall through to the `rm32` constructor, which stores 32 bits.

Usage: apply_x86_extractps_memory_form.py IN.sinc OUT.sinc   (IN is ia.sinc)
It is idempotent. Recompile x86.slaspec and x86-64.slaspec with the Ghidra
`support/sleigh` of the same release and refresh MANIFEST.sha256.json.
"""
import sys

OLD = (
    ":EXTRACTPS rm64, XmmReg, imm8  is $(LONGMODE_ON) & vexMode=0 & bit64=1 & $(PRE_66)"
    " & byte=0x0F; byte=0x3A; byte=0x17; XmmReg ... & rm64; imm8"
    " { rm64 = extractps(XmmReg, imm8:8); }\n"
)
NEW = (
    ":EXTRACTPS Rmr64, XmmReg, imm8  is $(LONGMODE_ON) & vexMode=0 & bit64=1 & $(PRE_66)"
    " & byte=0x0F; byte=0x3A; byte=0x17; mod=3 & XmmReg & Rmr64; imm8"
    " { Rmr64 = extractps(XmmReg, imm8:8); }\n"
)


def main():
    src, dst = sys.argv[1:3]
    text = open(src).read()
    if NEW in text and OLD not in text:
        pass
    else:
        assert text.count(OLD) == 1, f"EXTRACTPS rm64: found {text.count(OLD)} times"
        text = text.replace(OLD, NEW)
    open(dst, "w").write(text)
    print("applied")


main()
