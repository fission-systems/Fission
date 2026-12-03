#!/usr/bin/env python3
"""ARM A32/Thumb: VCMP carry, int-to-float VCVT, coprocessor selectors, Thumb MRRC/MCRR
under CDE, MRS banked decode, and the CPSR GE/control bits of MRS/MSR.

Arm ARM (DDI 0487 / ARMv7-A DDI 0406), pseudocode of each instruction:

* VCMP/VCMPE: `FPSCR<31:28> = FPCompare(...)`; unordered operands give NZCV = 0011 (C and
  V set), equal 0110, less 1000, greater 0010. Upstream computed C as `op2 f<= op1`, false
  for a NaN, so after `vmrs APSR_nzcv, fpscr` every hi/ls/cs/cc decided an unordered
  compare the opposite way. C is now `!(op1 f< op2)` (greater, equal and unordered).
* VCVT (integer to float, single/double): `S[d] = FPConvert(...)` of the 32-bit signed or
  unsigned integer, rounded by FPSCR.RMode. Upstream lifted it to the user ops
  VectorSignedToFloat/VectorUnsignedToFloat, which neither the emulator nor the decompiler
  can evaluate; it is now `int2float` (round to nearest, the default RMode; the other
  rounding modes are not modelled). The half-precision forms are left as upstream.
* MCR/MRC/MCR2/MRC2: CRn and CRm are the 4-bit coprocessor register selectors of the
  encoding. Upstream passed the attached `cr0`..`cr15` pseudo-registers (never written,
  so decompiled as uninitialised locals); the selectors are now passed as constants.
  CDP, LDC, STC, MCRR and MRRC keep upstream's operands.
* MRRC/MRRC2/MCRR/MCRR2 (Thumb): bits 11:8 of the second halfword (the coprocessor) are
  0b1110 for CDE (CX1/CX2/CX3) and for MCR/MRC, never for the 64-bit transfers, so they
  are not CDE encodings and decode on v8-M too (upstream hid them in `@ifndef CDE`).
* MRS (Banked register), A1: `cond 00010 R 00 M1 Rd 001 M 0000 0000` with SYSm = M:M1
  (B9.2.3): reads r8-r12/SP/LR of usr, fiq and the SP/LR of irq/svc/abt/und/mon/hyp.
  The value is a user op of SYSm, since the banked registers are not modelled.
* POP {pc} / LDR PC, [SP], #4 (A32): `LoadWritePC(MemA[SP])` then `SP = SP + 4`, the
  return idiom of a function that saved only LR. Upstream lifted it as `goto [pc]` like
  any `ldr pc`, which the decompiler shows as a call through the never-assigned LR; it is
  now `return [pc]` (same value and interworking as before), unless `LRset` says LR was
  just prepared for an indirect call.
* MRS Rd, CPSR reads the whole register: N Z C V Q, GE<3:0> in bits 19:16 (v6+) and the
  control bits (mode, I, A, F, T, E, IT) in the rest. MSR CPSR_<fields>, Rm / #imm writes
  the fields its mask selects, GE included. Upstream returned only NZCVQ and dropped GE
  and the control bits; the immediate form updated none of the flag bytes. The control
  bits are the user ops readCPSRControl/writeCPSRControl (not modelled).

Usage: apply_arm_architectural_state_and_coprocessor.py LANGUAGES_ARM_DIR
Idempotent; edits ARM.sinc, ARMinstructions.sinc, ARMTHUMBinstructions.sinc and ARMneon.sinc.
Then recompile the sixteen `.sla` with the release's Java compiler.
"""
import re
import sys
from pathlib import Path


def sub1(text, old, new):
    if new in text:
        return text
    assert text.count(old) == 1, (text.count(old), old[:90])
    return text.replace(old, new, 1)


def neon(t):
    t = sub1(
        t,
        "\tlocal tCY = op2 f<= op1;\n",
        "\tlocal tCY = !tNG;  # C is set for greater, equal and unordered (NZCV=0011)\n",
    )
    tmpl = [
        ("Dd", "Dd", "VectorSignedToFloat", "sext", True),
        ("Sd", "Sd", "VectorSignedToFloat", "sext", False),
        ("Sd", "Sd", "VectorUnsignedToFloat", "zext", False),
        ("Dd", "Dd", "VectorUnsignedToFloat", "zext", True),
    ]
    for dst, _, op, ext, colon in tmpl:
        old = (
            f"\t{'' if colon else ''}mode:1 = $(FPSCR_RMODE);\n"
            f"\t{dst} = {op}(Sm,mode);\n"
        )
        new = (
            "\t# int2float rounds to nearest (the default FPSCR.RMode); other modes are not modelled\n"
            f"\tlocal tmp:8 = {ext}(Sm);\n"
            f"\t{dst} = int2float(tmp);\n"
        )
        if new in t and old not in t:
            continue
        # each pattern occurs once per (dst, op) pair
        assert t.count(old) == 1, (dst, op, t.count(old))
        t = t.replace(old, new, 1)
    return t


def block_sub(text, start_re, fn):
    """Apply fn to the constructor (header line through the closing `}` line) that starts at
    a line matching start_re; every match."""
    lines = text.split("\n")
    out, i, hits = [], 0, 0
    while i < len(lines):
        if re.match(start_re, lines[i]):
            j = i
            while lines[j] != "}":
                j += 1
            out.extend(fn(lines[i : j + 1]))
            i, hits = j + 1, hits + 1
        else:
            out.append(lines[i])
            i += 1
    return "\n".join(out), hits


def thumb(t):
    t = sub1(t, "  thCRn=(0,3)\n  thCRm=(0,3)\n",
             "  thCRn=(0,3)\n  thCRnNum=(0,3)\n  thCRm=(0,3)\n  thCRmNum=(0,3)\n")

    def sel(block):
        if "thCRnNum" in block[0]:
            return block
        head = block[0].replace(" & thCRn;", " & thCRn & thCRnNum;")
        head = re.sub(r" & thCRm$", " & thCRm & thCRmNum", head)
        assert head.count("Num") == 2, head
        body = [l.replace("thCRn,thCRm)", "thCRnNum:4,thCRmNum:4)") for l in block[1:]]
        return [head] + body

    t, n = block_sub(t, r"^:(mcr2?|mrc2?)\^ItCond thcpn,thc0507,", sel)
    assert n == 6, n
    # MCRR/MRRC are not CDE encodings: close the `@ifndef CDE` before them.
    note_m = (
        "# MCRR/MCRR2 (op4=0xec4/0xfc4, coprocessor field 0xc) are not CDE encodings (CDE\n"
        "# needs 0xe): only the 32-bit MCR/MCR2 (op8=0xee/0xfe) collide, so these stay on v8-M.\n"
    )
    if note_m not in t:
        old = "}\n\n:mcrr^ItCond thcpn,thopcode1,Rt1215,Rn0003,thCRm   is TMode=1 & ItCond & op4=0xec4"
        assert t.count(old) == 1
        t = t.replace(old, "}\n@endif # CDE\n\n" + note_m + old[3:], 1)
        old = "  coprocessor_moveto2(t_cpn,t_op,Rt1215,Rn0003,thCRm);\n}\n@endif # CDE\n"
        assert t.count(old) == 1
        t = t.replace(old, "  coprocessor_moveto2(t_cpn,t_op,Rt1215,Rn0003,thCRm);\n}\n", 1)
    note_r = (
        "# MRRC/MRRC2 (op4=0xec5/0xfc5, coprocessor field 0xc) are not CDE encodings either.\n"
    )
    if note_r not in t:
        old = "}\n\n:mrrc^ItCond thcpn,thopcode1,Rt1215,Rn0003,thCRm   is TMode=1 & ItCond & op4=0xec5"
        assert t.count(old) == 1
        t = t.replace(old, "}\n@endif #CDE\n\n" + note_r + old[3:], 1)
        old = "  Rn0003 = coprocessor_movefromRt2(t_cpn,t_op,thCRm);\n}\n@endif #CDE\n"
        assert t.count(old) == 1
        t = t.replace(old, old[: -len("@endif #CDE\n")], 1)
    return t


def arm_a32(t):
    t = sub1(t, "    CRn=(16,19)\n    CRm=(0,3)\n",
             "    CRn=(16,19)\n    CRnNum=(16,19)\n    CRm=(0,3)\n    CRmNum=(0,3)\n")
    t = sub1(t, "    c1619=(16,19)\n",
             "    bankRegM0=(16,19)\t# MRS/MSR (Banked register) name field, M(bit8)=0\n"
             "    bankRegM1=(16,19)\t# MRS/MSR (Banked register) name field, M(bit8)=1\n"
             "    mrsBankIdx=(16,19)\t# numeric M1 field for the SYSm id passed to readBankedReg\n"
             "    c1619=(16,19)\n")

    def sel(block):
        if "CRnNum" in block[0]:
            return block
        head = block[0] + " & CRnNum & CRmNum"
        body = [l.replace("CRn,CRm)", "CRnNum:4,CRmNum:4)") for l in block[1:]]
        return [head] + body

    n = 0
    for pat in (
        r"^:mcr2 cpn,opc1,Rd,CRn,CRm,opc2 is ",
        r"^:mcr\^COND cpn,opc1,Rd,CRn,CRm,opc2 is ",
        r"^:mrc2 cpn,opc1,Rd,CRn,CRm,opc2 is ",
        r"^:mrc\^COND cpn,opc1,Rd,CRn,CRm,opc2 is ",
    ):
        t, k = block_sub(t, pat, sel)
        assert k == 1, (pat, k)
    # banked registers
    t = sub1(
        t,
        "attach names [ dbOption ] [ opt0 opt1 OSHST OSH opt4 opt5 NSHST NSH opt8 opt9 ISHST ISH opt12 opt13 ST SY ];\n",
        "attach names [ dbOption ] [ opt0 opt1 OSHST OSH opt4 opt5 NSHST NSH opt8 opt9 ISHST ISH opt12 opt13 ST SY ];\n\n"
        "# MRS (Banked register): banked GPR names selected by SYSm = {M(bit8) : M1(bits19:16)}.\n"
        "attach names [ bankRegM0 ] [ r8_usr r9_usr r10_usr r11_usr r12_usr sp_usr lr_usr _ r8_fiq r9_fiq r10_fiq r11_fiq r12_fiq sp_fiq lr_fiq _ ];\n"
        "attach names [ bankRegM1 ] [ lr_irq sp_irq lr_svc sp_svc lr_abt sp_abt lr_und sp_und _ _ _ _ lr_mon sp_mon elr_hyp sp_hyp ];\n",
    )
    t = sub1(t, "define pcodeop coproc_moveto_Main_ID;\n",
             "define pcodeop readBankedReg;\t\t# MRS (Banked register): read the banked register by SYSm\n"
             "define pcodeop coproc_moveto_Main_ID;\n")
    t = sub1(
        t,
        ":mrs^COND Rd,spsr \t\tis $(AMODE) & ARMcond=1 & COND & c2027=20 & c1619=15 & Rd & offset_12=0 & spsr\n"
        "{\n  build COND;\n  Rd = spsr;\n}\n",
        ":mrs^COND Rd,spsr \t\tis $(AMODE) & ARMcond=1 & COND & c2027=20 & c1619=15 & Rd & offset_12=0 & spsr\n"
        "{\n  build COND;\n  Rd = spsr;\n}\n\n"
        "# MRS (Banked register), ARMv7VE/v8: cond 00010 R 00 M1 Rd 001 M 0000 0000, R=0.\n"
        "# e.g. e1090200 is mrs r0,r9_fiq. The banked register is not a varnode: a user op of SYSm.\n"
        ":mrs^COND Rd,bankRegM0 \tis $(AMODE) & ARMcond=1 & COND & c2327=2 & c2222=0 & c2021=0 & bankRegM0 & mrsBankIdx & Rd & c1011=0 & c0909=1 & c0808=0 & c0407=0 & c0003=0\n"
        "{\n  build COND;\n  Rd = readBankedReg(mrsBankIdx:1);\n}\n\n"
        ":mrs^COND Rd,bankRegM1 \tis $(AMODE) & ARMcond=1 & COND & c2327=2 & c2222=0 & c2021=0 & bankRegM1 & mrsBankIdx & Rd & c1011=0 & c0909=1 & c0808=1 & c0407=0 & c0003=0\n"
        "{\n  build COND;\n  local sysm:1 = mrsBankIdx + 16;\n  Rd = readBankedReg(sysm);\n}\n",
    )
    # single-register POP: a return, not a jump
    t = sub1(
        t,
        "\n} # End with : ARMcondCk=1\n",
        "\n# Single-register POP alias, unless LR was just prepared for an indirect call.\n"
        ":ldr^COND pc,addrmode2 is $(AMODE) & pc & ARMcond=1 & COND & LRset=0 & c2627=1 & I25=0 & B22=0 & L20=1 & Rn=13 & Rd=15 & P24=0 & U23=1 & W21=0 & c0011=4 & addrmode2\n"
        "{\n  build COND;\n  build addrmode2;\n  dest:4=*addrmode2;\n  BXWritePC(dest);\n  return [pc];\n}\n\n} # End with : ARMcondCk=1\n",
    )
    # CPSR: MRS
    t = sub1(
        t,
        "# TODO: GE bits have not been included\n  build COND;\n"
        "  Rd = zext( (NG<<4) | (ZR<<3) | (CY<<2) | (OV<<1) | (Q) ) << 27;\n}\n",
        "  build COND;\n  local control:4 = readCPSRControl();\n"
        "@if defined(VERSION_6)\n"
        "  control = (control & 0x07f0ffff) | (zext(GE1) << 16) | (zext(GE2) << 17) | (zext(GE3) << 18) | (zext(GE4) << 19);\n"
        "@else\n  control = control & 0x07ffffff;\n@endif\n"
        "  Rd = control | (zext( (NG<<4) | (ZR<<3) | (CY<<2) | (OV<<1) | (Q) ) << 27);\n}\n",
    )

    def fields(src):
        return (
            "  local controlMask:4 = cpsrmask & 0x07ffffff;\n"
            "@if defined(VERSION_6)\n  controlMask = controlMask & 0x07f0ffff;\n@endif\n"
            "  if (controlMask == 0) goto <ge_fields>;\n"
            f"  writeCPSRControl({src} & controlMask, controlMask);\n"
            "<ge_fields>\n"
            "@if defined(VERSION_6)\n"
            "  if ((cpsrmask & 0x000f0000) == 0) goto <flags_only>;\n"
            f"  GE1 = ({src} & 0x00010000) != 0;\n  GE2 = ({src} & 0x00020000) != 0;\n"
            f"  GE3 = ({src} & 0x00040000) != 0;\n  GE4 = ({src} & 0x00080000) != 0;\n"
            "<flags_only>\n@endif\n"
            "  if ((cpsrmask & 0xf8000000) == 0) goto <done>;\n"
            f"  local tmp = {src} >> 27 & 0x1f;\n"
            "  Q  = ((tmp     ) & 0x1) != 0;\n  OV = ((tmp >> 1) & 0x1) != 0;\n"
            "  CY = ((tmp >> 2) & 0x1) != 0;\n  ZR = ((tmp >> 3) & 0x1) != 0;\n"
            "  NG = ((tmp >> 4) & 0x1) != 0;\n<done>\n}\n"
        )

    t = sub1(
        t,
        "  build shift1;\n  cpsr = (cpsr& ~cpsrmask) | (shift1 & cpsrmask);\n}\n\n:msr^COND cpsrmask,rm",
        "  build shift1;\n  cpsr = (cpsr& ~cpsrmask) | (shift1 & cpsrmask);\n" + fields("shift1") + "\n:msr^COND cpsrmask,rm",
    )
    t = sub1(
        t,
        "# TODO: GE bits have not been included\n  build COND;\n  build cpsrmask;\n"
        "  cpsr = (cpsr& ~cpsrmask) | (rm & cpsrmask);\n"
        "  local tmp = cpsr >> 27 & 0x1f;\n"
        "  Q  = ((tmp     ) & 0x1) != 0;\n  OV = ((tmp >> 1) & 0x1) != 0;\n"
        "  CY = ((tmp >> 2) & 0x1) != 0;\n  ZR = ((tmp >> 3) & 0x1) != 0;\n"
        "  NG = ((tmp >> 4) & 0x1) != 0;\n}\n",
        "  build COND;\n  build cpsrmask;\n  cpsr = (cpsr& ~cpsrmask) | (rm & cpsrmask);\n" + fields("rm"),
    )
    return t


def main():
    d = Path(sys.argv[1])
    def pcodeops(t):
        return sub1(t, "define pcodeop setISAMode;\n",
                    "define pcodeop setISAMode;\ndefine pcodeop readCPSRControl;\ndefine pcodeop writeCPSRControl;\n")

    edits = {}
    for name, fn in (
        ("ARMneon.sinc", neon),
        ("ARMTHUMBinstructions.sinc", thumb),
        ("ARMinstructions.sinc", arm_a32),
        ("ARM.sinc", pcodeops),
    ):
        p = d / name
        edits[p] = fn(p.read_text())
    for p, t in edits.items():
        p.write_text(t)
    print("applied")


main()
