#!/usr/bin/env python3
"""Give AArch64 MSR NZCV, Xt and MRS Xt, NZCV dedicated constructors backed by NG/ZR/CY/OV.

Arm ARM (DDI 0487), C5.2 NZCV (Condition Flags):
- MSR NZCV, Xt sets PSTATE.{N,Z,C,V} from Xt<31:28> (N=31, Z=30, C=29, V=28);
  bits 63:32 and 27:0 are ignored.
- MRS Xt, NZCV reads PSTATE.{N,Z,C,V} into Xt<31:28> with all other bits zero.

Upstream Ghidra routes NZCV through the generic CopReg MSR/MRS constructors, which
copy to/from an isolated 64-bit `nzcv` pseudo-register that no flag reader or writer
touches, leaving NG/ZR/CY/OV unchanged on MSR and returning stale/zero on MRS
(fission-systems/Fission#1794, native differential on Apple M4 Pro).

This script replaces the `CopReg: nzcv` entry with a comment (preserving all existing
line numbers in AARCH64base.sinc) and appends dedicated `:mrs Rt_GPR64, nzcv` and
`:msr nzcv, Rt_GPR64` constructors (more specific than the generic CopReg forms) so
all other system-register accesses are untouched.

Usage: apply_aarch64_msr_mrs_nzcv.py IN.sinc OUT.sinc   (IN is AARCH64base.sinc)
It is idempotent.
"""
import sys

OLD_COPREG = (
    "CopReg: nzcv is Op0=3 & Op1_uimm3=3 & CRn=4 & CRm=2 & Op2_uimm3=0 & nzcv"
    " { export nzcv; }\n"
)

NEW_COPREG = (
    "# nzcv uses dedicated :mrs/:msr constructors at the end of this file"
    " (Arm ARM C5.2 NZCV, #1794)\n"
)

APPEND_BLOCK = """
# Arm ARM C5.2 NZCV: MRS Xt, NZCV reads PSTATE.{N,Z,C,V} into bits 31:28, rest zero.
:mrs Rt_GPR64, nzcv
is b_2431=0xd5 & b_2223=0 & l=1 & Op0=3 & Op1_uimm3=3 & CRn=4 & CRm=2 & Op2_uimm3=0 & nzcv & Rt_GPR64
{
\tlocal flags:1 = (NG << 3) | (ZR << 2) | (CY << 1) | OV;
\tlocal wide:8 = zext(flags);
\tRt_GPR64 = wide << 28;
}

# Arm ARM C5.2 NZCV: MSR NZCV, Xt sets PSTATE.{N,Z,C,V} from bits 31:28.
:msr nzcv, Rt_GPR64
is b_2431=0xd5 & b_2223=0 & l=0 & Op0=3 & Op1_uimm3=3 & CRn=4 & CRm=2 & Op2_uimm3=0 & nzcv & Rt_GPR64
{
\tlocal shifted:8 = Rt_GPR64 >> 28;
\tlocal flags:1 = shifted:1;
\tNG = (flags >> 3) & 1;
\tZR = (flags >> 2) & 1;
\tCY = (flags >> 1) & 1;
\tOV = flags & 1;
}
"""


def main():
    src, dst = sys.argv[1:3]
    text = open(src, encoding="utf-8").read()
    if NEW_COPREG in text and APPEND_BLOCK in text and OLD_COPREG not in text:
        open(dst, "w", encoding="utf-8", newline="\n").write(text)
        print("already applied")
        return
    assert text.count(OLD_COPREG) == 1, f"expected 1 CopReg: nzcv, got {text.count(OLD_COPREG)}"
    assert ":mrs Rt_GPR64, nzcv" not in text
    assert ":msr nzcv, Rt_GPR64" not in text
    text = text.replace(OLD_COPREG, NEW_COPREG, 1)
    if not text.endswith("\n"):
        text += "\n"
    text += APPEND_BLOCK
    open(dst, "w", encoding="utf-8", newline="\n").write(text)
    print("applied")


if __name__ == "__main__":
    main()
