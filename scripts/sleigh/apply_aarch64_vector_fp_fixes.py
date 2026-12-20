#!/usr/bin/env python3
"""Fix AArch64 vector/SIMD and FP semantic defects found by the native differential.

Evidence: Apple M4 Pro execution of the instructions through
crates/fission-emulator/tests/native_differential (the curated cases added in
the same change, plus its constructor-directed cases); Arm ARM (DDI 0487)
sections cited inline. Issues: fission-systems/Fission#1793, #1796-#1800,
#1871.

AArch64neon.sinc:
- BIF/BIT/BSL 64-bit (`Rd_VPR64.8B`) forms write 64 bits but kept bits
  127:64; they now call `zext_zd(Zd)`, like the spec's other 64-bit SIMD
  results (#1793).
- SABD `.4S` lane 2 read `TMPQ2[94,32]` instead of `TMPQ2[64,32]` (#1800).
- FMOV (vector, immediate) `.4H`/`.8H` used `int2float` on the FP32-expanded
  immediate instead of the half-precision 8-bit immediate expansion
  (#1799). Add `NeonImm_fmov16` (a:NOT(b):bb:c:d:efgh:000000) and use it.
- FMOV `Wd, Hn`, `Xd, Hn`, `Hd, Wn`, `Hd, Xn` used `float2float`, numerically
  converting half/single/double, instead of bitwise transfer (#1799).
- FCVTXN/FCVTXN2 used `float2float` (round to nearest even) instead of the
  architectural round-to-odd conversion (#1797): call `NEON_fcvtxn`.
- FJCVTZS used `trunc` and wrote no NZCV (#1798): call `NEON_fjcvtzs`.
- BFCVT/BFCVTN/BFCVTN2 used `float2float` (IEEE half) instead of BFloat16,
  and BFCVTN/BFCVTN2 had the operand roles reversed (#1796): call
  `NEON_bfcvt` / `NEON_bfcvtn`.
AARCH64instructions.sinc:
- Add the pcodeops NEON_bfcvt, NEON_bfcvtn, NEON_fcvtxn and NEON_fjcvtzs.
- Add the `Rd_VPR128.4H` display token for BFCVTN's `.4H` destination.
- `set_NZCV` (used by RMIF) copied NG into ZR/CY/OV when a flag was not
  selected, clearing unselected flags (#1871).

Usage: apply_aarch64_vector_fp_fixes.py NEON.sinc INSTRUCTIONS.sinc
(AARCH64neon.sinc and AARCH64instructions.sinc, rewritten in place).
It is idempotent.
"""
import re
import sys

PCODEOP_MARK = "define pcodeop NEON_bfcvt;"


def apply(text: str, old: str, new: str) -> str:
    if new in text:
        return text
    assert text.count(old) == 1, f"expected 1 occurrence of:\n{old[:200]}"
    return text.replace(old, new, 1)


def patch_instructions(text: str) -> str:
    if PCODEOP_MARK not in text:
        text = apply(
            text,
            "define pcodeop NEON_aesd;\n",
            "define pcodeop NEON_bfcvt;\ndefine pcodeop NEON_bfcvtn;\n"
            "define pcodeop NEON_fcvtxn;\ndefine pcodeop NEON_fjcvtzs;\n"
            "define pcodeop NEON_aesd;\n",
        )
    if "Rd_VPR128.4H:" not in text:
        text = apply(
            text,
            'Rd_VPR128.8H: vRd_VPR128^".8H" is Rd_VPR128 & vRd_VPR128 { export Rd_VPR128; }\n',
            'Rd_VPR128.8H: vRd_VPR128^".8H" is Rd_VPR128 & vRd_VPR128 { export Rd_VPR128; }\n'
            'Rd_VPR128.4H: vRd_VPR128^".4H" is Rd_VPR128 & vRd_VPR128 { export Rd_VPR128; }\n',
        )
    old_macro = """macro set_NZCV(value, condMask)
{
    setNG:1 = (condMask & 0x8) == 0x8;
\tNG = ((setNG==0) * NG) | ((setNG==1) * (((value >> 3) & 1) ==1));
\tsetZR:1 = (condMask & 0x4) == 0x4;
\tZR = ((setZR==0) * NG) | ((setZR==1) * (((value >> 2) & 1) ==1));
\tsetCY:1 = (condMask & 0x2) == 0x2;
\tCY = ((setCY==0) * NG) | ((setCY==1) * (((value >> 1) & 1) == 1));
\tsetOV:1 = (condMask & 0x1) == 0x1;
\tOV = ((setOV==0) * NG) | ((setOV==1) * (((value >> 0) & 1) == 1));
}"""
    new_macro = old_macro.replace(
        "ZR = ((setZR==0) * NG)", "ZR = ((setZR==0) * ZR)"
    ).replace("CY = ((setCY==0) * NG)", "CY = ((setCY==0) * CY)").replace(
        "OV = ((setOV==0) * NG)", "OV = ((setOV==0) * OV)"
    )
    text = apply(text, old_macro, new_macro)
    return text


BIF_BIT_BSL = re.compile(
    r"(:b(?:if|it|sl) Rd_VPR64\.8B, Rn_VPR64\.8B, Rm_VPR64\.8B\n"
    r"is [^\n]*\n\{\n)(.*?)(\n\}\n)",
    re.S,
)


def patch_neon(text: str) -> str:
    def add_zext(m: re.Match[str]) -> str:
        body = m.group(2)
        if "zext_zd(Zd)" in body:
            return m.group(0)
        return m.group(1) + body + "\n\tzext_zd(Zd); # zero upper 24 bytes of Zd" + m.group(3)

    text = BIF_BIT_BSL.sub(add_zext, text)
    assert text.count("zext_zd(Zd); # zero upper 24 bytes of Zd") >= 3

    text = apply(
        text,
        "TMPQ2[64,32] = TMPQ2[94,32] * 2:4;",
        "TMPQ2[64,32] = TMPQ2[64,32] * 2:4;",
    )

    token = """# Half-precision FMOV immediate: a:NOT(b):Replicate(b,2):c:d:e:f:g:h:Zeros(6)
NeonImm_fmov16: "#"^imm is b_18 & b_17 & b_16 & b_09 & b_08 & b_07 & b_06 & b_05
[ imm = (b_18 << 15) | ((b_17 $xor 1) << 14) | ((b_17 * 0x3) << 12) | (b_16 << 11) | (b_09 << 10) | (b_08 << 9) | (b_07 << 8) | (b_06 << 7) | (b_05 << 6); ]
{ export *[const]:2 imm; }

"""
    marker = "# C7.2.129 FMOV (vector, immediate) page C7-2308 line 135048 MATCH x0f00f4"
    if "NeonImm_fmov16:" not in text:
        assert marker in text
        text = text.replace(marker, token + marker, 1)

    text = apply(
        text,
        """:fmov Rd_VPR64.4H, Imm_neon_uimm8Shift
is b_31=0 & b_30=0 & b_1929=0b00111100000 & b_1015=0b111111 & Rd_VPR64.4H & Imm_neon_uimm8Shift & Zd
{
\tlocal tmp1:2 = int2float(Imm_neon_uimm8Shift);
\t# simd duplicate Rd_VPR64.4H = all elements tmp1 (lane size 2)
\tRd_VPR64.4H[0,16] = tmp1;
\tRd_VPR64.4H[16,16] = tmp1;
\tRd_VPR64.4H[32,16] = tmp1;
\tRd_VPR64.4H[48,16] = tmp1;
\tzext_zd(Zd); # zero upper 24 bytes of Zd
}""",
        """:fmov Rd_VPR64.4H, NeonImm_fmov16
is b_31=0 & b_30=0 & b_1929=0b00111100000 & b_1015=0b111111 & Rd_VPR64.4H & NeonImm_fmov16 & Zd
{
\t# simd duplicate Rd_VPR64.4H = all elements imm (lane size 2)
\tRd_VPR64.4H[0,16] = NeonImm_fmov16;
\tRd_VPR64.4H[16,16] = NeonImm_fmov16;
\tRd_VPR64.4H[32,16] = NeonImm_fmov16;
\tRd_VPR64.4H[48,16] = NeonImm_fmov16;
\tzext_zd(Zd); # zero upper 24 bytes of Zd
}""",
    )
    text = apply(
        text,
        """:fmov Rd_VPR128.8H, Imm_neon_uimm8Shift
is b_31=0 & b_30=1 & b_1929=0b00111100000 & b_1015=0b111111 & Rd_VPR128.8H & Imm_neon_uimm8Shift & Zd
{
\tlocal tmp1:2 = int2float(Imm_neon_uimm8Shift);
\t# simd duplicate Rd_VPR128.8H = all elements tmp1 (lane size 2)
\tRd_VPR128.8H[0,16] = tmp1;
\tRd_VPR128.8H[16,16] = tmp1;
\tRd_VPR128.8H[32,16] = tmp1;
\tRd_VPR128.8H[48,16] = tmp1;
\tRd_VPR128.8H[64,16] = tmp1;
\tRd_VPR128.8H[80,16] = tmp1;
\tRd_VPR128.8H[96,16] = tmp1;
\tRd_VPR128.8H[112,16] = tmp1;
\tzext_zq(Zd); # zero upper 16 bytes of Zd
}""",
        """:fmov Rd_VPR128.8H, NeonImm_fmov16
is b_31=0 & b_30=1 & b_1929=0b00111100000 & b_1015=0b111111 & Rd_VPR128.8H & NeonImm_fmov16 & Zd
{
\t# simd duplicate Rd_VPR128.8H = all elements imm (lane size 2)
\tRd_VPR128.8H[0,16] = NeonImm_fmov16;
\tRd_VPR128.8H[16,16] = NeonImm_fmov16;
\tRd_VPR128.8H[32,16] = NeonImm_fmov16;
\tRd_VPR128.8H[48,16] = NeonImm_fmov16;
\tRd_VPR128.8H[64,16] = NeonImm_fmov16;
\tRd_VPR128.8H[80,16] = NeonImm_fmov16;
\tRd_VPR128.8H[96,16] = NeonImm_fmov16;
\tRd_VPR128.8H[112,16] = NeonImm_fmov16;
\tzext_zq(Zd); # zero upper 16 bytes of Zd
}""",
    )

    # FMOV bitwise GPR <-> half moves
    text = apply(
        text,
        """\tRd_GPR32 = float2float(Rn_FPR16);
\tzext_rs(Rd_GPR64); # zero upper 28 bytes of Rd_GPR64""",
        """\tRd_GPR64 = zext(Rn_FPR16);
\tzext_rs(Rd_GPR64); # zero upper 28 bytes of Rd_GPR64""",
    )
    text = apply(
        text,
        """\tRd_GPR64 = float2float(Rn_FPR16);
}""",
        """\tRd_GPR64 = zext(Rn_FPR16);
}""",
    )
    text = apply(
        text,
        """\tRd_FPR16 = float2float(Rn_GPR32);
\tzext_zh(Zd); # zero upper 30 bytes of Zd""",
        """\tRd_FPR16 = Rn_GPR32[0,16];
\tzext_zh(Zd); # zero upper 30 bytes of Zd""",
    )
    text = apply(
        text,
        """\tRd_FPR16 = float2float(Rn_GPR64);
\tzext_zh(Zd); # zero upper 30 bytes of Zd""",
        """\tRd_FPR16 = Rn_GPR64[0,16];
\tzext_zh(Zd); # zero upper 30 bytes of Zd""",
    )

    # FCVTXN / FCVTXN2 round to odd (scalar + vector)
    text = apply(
        text,
        """:fcvtxn Rd_FPR32, Rn_FPR64
is b_2331=0b011111100 & b_22=1 & b_1021=0b100001011010 & Rd_FPR32 & Rn_FPR64 & Zd
{
\tRd_FPR32 = float2float(Rn_FPR64);
\tzext_zs(Zd); # zero upper 28 bytes of Zd
}""",
        """:fcvtxn Rd_FPR32, Rn_FPR64
is b_2331=0b011111100 & b_22=1 & b_1021=0b100001011010 & Rd_FPR32 & Rn_FPR64 & Zd
{
\tRd_FPR32 = NEON_fcvtxn(Rn_FPR64);
\tzext_zs(Zd); # zero upper 28 bytes of Zd
}""",
    )
    text = apply(
        text,
        """:fcvtxn Rd_VPR64.2S, Rn_VPR128.2D
is b_31=0 & b_30=0 & b_2329=0b1011100 & b_22=1 & b_1021=0b100001011010 & Rd_VPR64.2S & Rd_VPR128 & Rn_VPR128.2D & Zd
{
\tTMPQ1 = Rn_VPR128.2D;
\t# simd resize Rd_VPR64.2S = float2float(TMPQ1) (lane size 8 to 4)
\tRd_VPR64.2S[0,32] = float2float(TMPQ1[0,64]);
\tRd_VPR64.2S[32,32] = float2float(TMPQ1[64,64]);
\tzext_zd(Zd); # zero upper 24 bytes of Zd
}""",
        """:fcvtxn Rd_VPR64.2S, Rn_VPR128.2D
is b_31=0 & b_30=0 & b_2329=0b1011100 & b_22=1 & b_1021=0b100001011010 & Rd_VPR64.2S & Rd_VPR128 & Rn_VPR128.2D & Zd
{
\tTMPD1 = NEON_fcvtxn(Rn_VPR128.2D);
\tRd_VPR64.2S = TMPD1;
\tzext_zd(Zd); # zero upper 24 bytes of Zd
}""",
    )
    text = apply(
        text,
        """:fcvtxn2 Rd_VPR128.4S, Rn_VPR128.2D
is b_31=0 & b_30=1 & b_2329=0b1011100 & b_22=1 & b_1021=0b100001011010 & Rd_VPR128.4S & Rn_VPR128.2D & Rd_VPR128 & Zd
{
\t# simd resize TMPD1 = float2float(Rn_VPR128.2D) (lane size 8 to 4)
\tTMPD1[0,32] = float2float(Rn_VPR128.2D[0,64]);
\tTMPD1[32,32] = float2float(Rn_VPR128.2D[64,64]);
\t# simd copy Rd_VPR128.4S element 1:1 = TMPD1 (lane size 8)
\tRd_VPR128.4S[64,64] = TMPD1;
\tzext_zq(Zd); # zero upper 16 bytes of Zd
}""",
        """:fcvtxn2 Rd_VPR128.4S, Rn_VPR128.2D
is b_31=0 & b_30=1 & b_2329=0b1011100 & b_22=1 & b_1021=0b100001011010 & Rd_VPR128.4S & Rn_VPR128.2D & Rd_VPR128 & Zd
{
\tTMPD1 = NEON_fcvtxn(Rn_VPR128.2D);
\tRd_VPR128.4S[64,64] = TMPD1;
\tzext_zq(Zd); # zero upper 16 bytes of Zd
}""",
    )

    # FJCVTZS
    text = apply(
        text,
        """:fjcvtzs Rd_GPR32, Rn_FPR64
is b_1031=0b0001111001111110000000 & Rd_GPR32 & Rn_FPR64 & Rd_GPR64
{
\tRd_GPR32 = trunc(Rn_FPR64);
\tzext_rs(Rd_GPR64); # zero upper 28 bytes of Rd_GPR64
}""",
        """:fjcvtzs Rd_GPR32, Rn_FPR64
is b_1031=0b0001111001111110000000 & Rd_GPR32 & Rn_FPR64 & Rd_GPR64
{
\tTMPD1 = NEON_fjcvtzs(Rn_FPR64);
\tRd_GPR32 = TMPD1[0,32];
\tNG = 0;
\tZR = TMPD1[32,8];
\tCY = 0;
\tOV = 0;
\tzext_rs(Rd_GPR64); # zero upper 28 bytes of Rd_GPR64
}""",
    )

    # BFCVT / BFCVTN / BFCVTN2
    text = apply(
        text,
        """:bfcvt Rd_FPR16, Rn_FPR32
is b_1031=0b0001111001100011010000 & Rd_FPR16 & Rn_FPR32 & Zd
{
\tRd_FPR16 = float2float(Rn_FPR32);
\tzext_zh(Zd); # zero upper 30 bytes of Zd
}""",
        """:bfcvt Rd_FPR16, Rn_FPR32
is b_1031=0b0001111001100011010000 & Rd_FPR16 & Rn_FPR32 & Zd
{
\tRd_FPR16 = NEON_bfcvt(Rn_FPR32);
\tzext_zh(Zd); # zero upper 30 bytes of Zd
}""",
    )
    text = apply(
        text,
        """:bfcvtn Rd_VPR128.4S, Rn_VPR128.4H
is b_3131=0b0 & Q=0 & b_1029=0b00111010100001011010 & Rn_VPR128.4H & Rd_VPR128.4S & Zd
{
\tTMPQ1 = Rn_VPR128.4H;
\t# simd resize Rd_VPR128.4S = float2float(TMPQ1) (lane size 4 to 4)
\tRd_VPR128.4S[0,32] = float2float(TMPQ1[0,32]);
\tRd_VPR128.4S[32,32] = float2float(TMPQ1[32,32]);
\tRd_VPR128.4S[64,32] = float2float(TMPQ1[64,32]);
\tRd_VPR128.4S[96,32] = float2float(TMPQ1[96,32]);
\tzext_zq(Zd); # zero upper 16 bytes of Zd
}""",
        """:bfcvtn Rd_VPR128.4H, Rn_VPR128.4S
is b_3131=0b0 & Q=0 & b_1029=0b00111010100001011010 & Rn_VPR128.4S & Rd_VPR128.4H & Zd
{
\tTMPD1 = NEON_bfcvtn(Rn_VPR128.4S);
\tRd_VPR128.4H[0,16] = TMPD1[0,16];
\tRd_VPR128.4H[16,16] = TMPD1[16,16];
\tRd_VPR128.4H[32,16] = TMPD1[32,16];
\tRd_VPR128.4H[48,16] = TMPD1[48,16];
\tzext_zd(Zd); # zero upper 24 bytes of Zd
}""",
    )
    text = apply(
        text,
        """:bfcvtn2 Rd_VPR128.4S, Rn_VPR128.8H
is b_3131=0b0 & Q=1 & b_1029=0b00111010100001011010 & Rn_VPR128.8H & Rd_VPR128.4S & Zd
{
\tTMPQ1 = Rn_VPR128.8H;
\t# simd resize Rd_VPR128.4S = float2float(TMPQ1) (lane size 4 to 4)
\tRd_VPR128.4S[0,32] = float2float(TMPQ1[0,32]);
\tRd_VPR128.4S[32,32] = float2float(TMPQ1[32,32]);
\tRd_VPR128.4S[64,32] = float2float(TMPQ1[64,32]);
\tRd_VPR128.4S[96,32] = float2float(TMPQ1[96,32]);
\tzext_zq(Zd); # zero upper 16 bytes of Zd
}""",
        """:bfcvtn2 Rd_VPR128.8H, Rn_VPR128.4S
is b_3131=0b0 & Q=1 & b_1029=0b00111010100001011010 & Rn_VPR128.4S & Rd_VPR128.8H & Zd
{
\tTMPD1 = NEON_bfcvtn(Rn_VPR128.4S);
\tRd_VPR128.8H[64,16] = TMPD1[0,16];
\tRd_VPR128.8H[80,16] = TMPD1[16,16];
\tRd_VPR128.8H[96,16] = TMPD1[32,16];
\tRd_VPR128.8H[112,16] = TMPD1[48,16];
}""",
    )
    return text


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(f"usage: {sys.argv[0]} NEON.sinc INSTRUCTIONS.sinc")
    neon, instructions = sys.argv[1:3]
    text = open(instructions, encoding="utf-8").read()
    text = patch_instructions(text)
    open(instructions, "w", encoding="utf-8", newline="\n").write(text)
    text = open(neon, encoding="utf-8").read()
    text = patch_neon(text)
    open(neon, "w", encoding="utf-8", newline="\n").write(text)
    print("applied")


if __name__ == "__main__":
    main()
