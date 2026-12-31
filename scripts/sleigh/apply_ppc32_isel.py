#!/usr/bin/env python3
"""Add Power ISA `isel` to the default PowerPC 32-bit specs (`ppc_32_be`, `ppc_32_le`).

`gcc -mcpu=e500mc`, `e5500` and `e6500` emit `isellt`/`iselgt`/`iseleq` in ordinary 32-bit ELF
objects, whose header names no processor, so they load as `PowerPC:BE:32:default`. Upstream
defines `isel` only in `quicciii.sinc`, which the default specs do not include. The e500mc spec
that has it lacks AltiVec, which e6500 code uses, so the instruction is added here rather than
the language switched (`apply_ppc64_isel.py` did the same for 64 bits).

Usage: apply_ppc32_isel.py PowerPC   (in place; idempotent)
After it, recompile the PowerPC slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec"). Only `ppc_32_be` and `ppc_32_le` move.
"""
import os
import sys

ISEL = """
# RA = 0 reads as zero; the CR bit chooses RA, otherwise RB (Power ISA, "Integer Select").
:isel^CC_X_OPm D,RA_OR_ZERO,B,CC_X_OP  is OP=31 & D & RA_OR_ZERO & B & CC_X_OP & CC_X_OPm & XOP_1_5=15
{
\tlocal tmp:$(REGISTER_SIZE) = RA_OR_ZERO;
\tD = B;
\tif (!CC_X_OP) goto inst_next;
\tD = tmp;
}
"""

if __name__ == "__main__":
    for name in ("ppc_32_be.slaspec", "ppc_32_le.slaspec"):
        path = os.path.join(sys.argv[1], name)
        with open(path, newline="") as f:
            text = f.read()
        if ":isel^CC_X_OPm" in text:
            continue
        with open(path, "w", newline="") as f:
            f.write(text.rstrip() + "\n" + ISEL)
