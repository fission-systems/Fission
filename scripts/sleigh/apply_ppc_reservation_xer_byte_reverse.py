#!/usr/bin/env python3
"""Fix PowerPC reservations, XER moves, little-endian byte-reverse loads and CR1 records.

Power ISA (Book I unless noted):

- Book II, Load and Reserve / Store Conditional: `lwarx`/`ldarx` create a reservation, and
  `stwcx.`/`stdcx.` store RS if it is held, clear it, and set CR0 to
  0b00 || store_performed || XER[SO]. Upstream never set RESERVE in `lwarx` (the assignment
  was commented out), left CR0 alone when the store was not performed, and stored the result
  of a user op, so every atomic retry loop either span forever or stored an unknown value.
  `ldarx` existed only in the ISA (`ppc_isa.sinc`) variants, not next to the `stdcx.` of
  the classic 64-bit ones.
- 3.3.17 Move To/From System Register: SPR 1 is the XER, whose SO, OV, CA, OV32 and CA32
  bits the lift keeps in their own one-byte registers. `mfxer` read, and `mtxer` wrote,
  only the separate XER varnode, so neither saw or changed the flags. (OV32 and CA32 are
  written by `mtxer` for `mcrxrx`; no arithmetic lift computes them, so `mfxer` returns
  them as last written.)
- 3.3.5 Load Halfword/Word Byte-Reverse Indexed: the bytes are reversed relative to the
  current byte order, so little-endian mode reads big-endian data. The lift hard-coded the
  big-endian case.
- 4.6 (Rc = 1): CR1 receives FX, FEX, VX and OX; OX went to CR3[2].

Usage: apply_ppc_reservation_xer_byte_reverse.py POWERPC_LANG_DIR   (in place; idempotent)
"""
import sys
from pathlib import Path

LHBRX = (
    "\ttmp:$(REGISTER_SIZE) = zext(*:1(ea+1)) << 8;\n"
    "\tD = tmp | zext(*:1(ea));\n"
)
LWBRX = (
    "\ttmp1:$(REGISTER_SIZE) = zext(*:1(ea+3)) << 24;\n"
    "\ttmp2:$(REGISTER_SIZE) = zext(*:1(ea+2)) << 16;\n"
    "\ttmp3:$(REGISTER_SIZE) = zext(*:1(ea+1)) << 8;\n"
    "\tD = tmp1 | tmp2 | tmp3 | zext(*:1(ea));\n"
)


def conditional_store(size, user_op):
    head = "\tEA:$(REGISTER_SIZE) = RA_OR_ZERO + B;\n"
    old = (
        head + "\tif (RESERVE == 0) goto inst_next;\n"
        f"\t*[ram]:{size} EA = {user_op}(S,RA_OR_ZERO,B);\n"
        "\t# set when a stwcx. or stdcx. successfully completes\n"
        "\tcr0flags(0:$(REGISTER_SIZE));\n"
    )
    value = "S:4" if size == 4 else "S"
    new = (
        head + "\tlocal performed:1 = RESERVE;\n"
        "\tRESERVE = 0;\n"
        "\t# CR0 = 0b00 || store_performed || XER[SO]\n"
        "\tcr0 = (performed << 1) | (xer_so & 1);\n"
        "\tif (performed == 0) goto inst_next;\n"
        f"\t*[ram]:{size} EA = {value};\n"
    )
    return old, new


EDITS = {
    "ppc_common.sinc": [("\tsetCrBit(cr3, 2, fp_ox);\n", "\tsetCrBit(cr1, 3, fp_ox);\n")],
    "ppc_instructions.sinc": [
        (
            "\t#RESERVE = 1;\n\t#RESERVE_ADDRSS:$(REGISTER_SIZE) = ea;\n@ifdef BIT_64\n\tD = zext(*:4(ea));\n",
            "\tRESERVE = 1;\n@ifdef BIT_64\n\tD = zext(*:4(ea));\n",
        ),
        # the ISA variants have their own ldarx (ppc_isa.sinc); the guard takes
        # the two blank lines so that no later line moves
        (
            "\n##ldarx r0,r0,r0	 0x7c 00 00 a8\n"
            "#:ldarx T,RA_OR_ZERO,B	is $(NOTVLE) & OP=31 & T & RA_OR_ZERO & B & XOP_1_10=84 & TX\n"
            "#{\n#	ea = RA_OR_ZERO+B;\n#	RESERVE = 1;\n#	RESERVE_ADDRSS = ea;\n#	T = *:8(ea);\n#}\n\n",
            "@ifndef IS_ISA\n"
            "#ldarx r0,r0,r0	 0x7c 00 00 a8\n"
            ":ldarx D,RA_OR_ZERO,B	is OP=31 & D & RA_OR_ZERO & B & XOP_1_10=84 & BIT_0=0\n"
            "{\n\tea:$(REGISTER_SIZE) = RA_OR_ZERO+B;\n\tRESERVE = 1;\n\tD = *:8(ea);\n}\n"
            "@endif\n",
        ),
        (LHBRX, '@if ENDIAN == "big"\n' + LHBRX + "@else\n"
         "\ttmp:$(REGISTER_SIZE) = zext(*:1(ea)) << 8;\n"
         "\tD = tmp | zext(*:1(ea+1));\n@endif\n"),
        (LWBRX, '@if ENDIAN == "big"\n' + LWBRX + "@else\n"
         "\ttmp1:$(REGISTER_SIZE) = zext(*:1(ea)) << 24;\n"
         "\ttmp2:$(REGISTER_SIZE) = zext(*:1(ea+1)) << 16;\n"
         "\ttmp3:$(REGISTER_SIZE) = zext(*:1(ea+2)) << 8;\n"
         "\tD = tmp1 | tmp2 | tmp3 | zext(*:1(ea+3));\n@endif\n"),
        conditional_store(4, "storeWordConditionalIndexed"),
        conditional_store(8, "storeDoubleWordConditionalIndexed"),
    ],
    "ppc_embedded.sinc": [
        (
            "#mftb r0,TBLr	0x7c 0c 42 e6\n",
            "# XER (SPR 1): SO, OV and CA live in xer_so, xer_ov and xer_ca\n"
            ":mfspr D,SPRVAL		is OP=31 & D & BITS_11_20=0x20 & SPRVAL & XOP_1_10=339 & BIT_0=0\n"
            "{\n"
            "\tD = (SPRVAL & 0x1fffffff) | (zext(xer_so) << 31) | (zext(xer_ov) << 30) | (zext(xer_ca) << 29);\n"
            "}\n\n"
            "#mftb r0,TBLr	0x7c 0c 42 e6\n",
        ),
        (
            ":mtspr SPRVAL,S		is OP=31 & BITS_11_20=0x100 &",
            "# XER (SPR 1): see mfspr\n"
            ":mtspr SPRVAL,S		is OP=31 & BITS_11_20=0x20 & SPRVAL & S & XOP_1_10=467 & BIT_0=0\n"
            "{\n"
            "\tSPRVAL = S;\n"
            "\txer_so = S[31,1];\n"
            "\txer_ov = S[30,1];\n"
            "\txer_ca = S[29,1];\n"
            "\txer_ov32 = S[19,1];\n"
            "\txer_ca32 = S[18,1];\n"
            "}\n\n"
            ":mtspr SPRVAL,S		is OP=31 & BITS_11_20=0x100 &",
        ),
    ],
}


def edit(path, edits):
    text = open(path, encoding="utf-8", newline="").read()
    if all(text.count(new) == 1 for _, new in edits):
        return False
    for old, new in edits:
        assert text.count(old) == 1, (path.name, text.count(old), old)
        text = text.replace(old, new)
    open(path, "w", encoding="utf-8", newline="").write(text)
    return True


def main():
    root = Path(sys.argv[1])
    changed = [edit(root / name, edits) for name, edits in EDITS.items()]
    print("applied" if any(changed) else "already applied")


if __name__ == "__main__":
    main()
