#!/usr/bin/env python3
"""AArch64 SVE: dataflow of the scalar counts and zeroing loads, WHILE* flags, SVE2 EOR3,
and the XZR half of a CASP register pair.

Arm ARM (DDI 0487), pseudocode of each instruction:

* CNTB/CNTH/CNTW/CNTD (scalar): `X[d] = count * imm`. The result does not depend on the
  old X[d]; upstream's user op took it as an argument, so a function that only queries
  the vector length gained a register argument. The user ops now take (pattern, mul).
* LD1W {Zt.S}, Pg/Z, ... (scalar plus immediate / scalar plus scalar) and
  DUP Zd.S, Wn|WSP: every element is either loaded or set to zero (Pg/Z), or broadcast
  from the register; none keeps a bit of the old Z register. The user ops no longer take it.
* WHILELO/WHILELS/WHILELT/WHILELE: `PredTest` sets N = first element active, Z = no
  element active, C = NOT last element active, V = 0 (`NZCV = PredTest(...)` in the
  operation). Upstream lifted only the predicate and left NZCV from an earlier
  instruction, so a loop branching on b.first / b.last tested a stale flag. Element e is
  active when every earlier element is and `first + e` compares true with `limit`, so
  (away from the maximum limit) the active prefix has length min(distance, lanes) for `<`
  (distance = limit - first) and min(distance + 1, lanes) for `<=`; the last element is
  active exactly when that count reaches the lane count, which `SVE_cntb` (all lanes,
  mul 1) divided by the element size gives. The pseudocode's `operand1 = operand1 + 1`
  wraps at the scalar width, so for LS/LE with limit = UINT_MAX / INT_MAX every compare
  stays true: all lanes active, NZCV = 1000 (`atmax`). The distance is compared
  rather than incremented, so no other case depends on the wrap.
* EOR3 (SVE2, unpredicated): `Zdn = Zdn EOR Zm EOR Zk`. Upstream 12.2 has no SVE2, so the
  word is undecoded and the function stops there. Only EOR3 is added (new
  AARCH64sve2.sinc, included after AARCH64instructions.sinc by the three slaspecs).
* PACIA/PACIB/PACDA/PACDB (and the Z forms), AUTIA/AUTIB/AUTDA/AUTDB (and Z), PACIA1716,
  PACIB1716, AUTIA1716, AUTIB1716, XPACI, XPACD (ShowPAC=0, Fission's setting): each
  writes its register (`X[d] = Auth/Add PAC(X[d], ...)`). Upstream's hidden form is
  empty, so a function whose only write to x0 was a PAC instruction decompiled as
  `void f(void)`, dropping the argument and the return value. The hidden form is now a
  copy of the register onto itself (a signed pointer is modelled as the pointer; the PAC
  bits are not). The x30/sp forms, RETAA/RETAB and the authenticating branches and loads
  stay empty. This is a modelling choice, not a hardware result: an Apple M4 does change
  the register, with a key the process owns.
* CASP Xs, Xs+1, Xt, Xt+1 (and the W form): with Rs or Rt = 30 the second register of the pair is R31 =
  XZR: it reads as zero and a write to it is discarded. The attached `xzr` varnode was
  read and written as a real register instead.

Usage: apply_aarch64_sve_dataflow_and_while_flags.py LANGUAGES_AARCH64_DIR
Idempotent; edits AARCH64sve.sinc, AARCH64base.sinc, the three AARCH64*.slaspec and
creates AARCH64sve2.sinc. Then recompile the three `.sla` with the release's Java compiler.
"""
import re
import sys
from pathlib import Path


def sub1(text, old, new):
    if new in text:
        return text
    assert text.count(old) == 1, (text.count(old), old[:80])
    return text.replace(old, new, 1)


def sve(text):
    for n in "bdhw":
        text = sub1(
            text,
            f"Rd_GPR64 = SVE_cnt{n}(Rd_GPR64, sve_mul_pattern, sve_imm4_1_1to16:1);",
            f"Rd_GPR64 = SVE_cnt{n}(sve_mul_pattern, sve_imm4_1_1to16:1);",
        )
    # DUP (scalar) .S
    text = sub1(
        text,
        "is sve_b_2431=0b00000101 & (b_23=0 | b_22=0) & sve_b_1021=0b100000001110 & sve_rn_0509 & sve_zd_0004 & Rn_GPR32xsp & Zd.T\n"
        "{\n\tZd.T = SVE_dup(Zd.T, Rn_GPR32xsp);\n}\n",
        "is sve_b_2431=0b00000101 & b_23=0 & sve_b_1021=0b100000001110 & sve_rn_0509 & sve_zd_0004 & Rn_GPR32xsp & Zd.T\n"
        "{\n\tZd.T = SVE_dup(Zd.T, Rn_GPR32xsp);\n}\n\n"
        "define pcodeop SVE_dup_s;\n\n"
        ":dup Zd.S, Rn_GPR32xsp\n"
        "is sve_b_2431=0b00000101 & sve_size_2223=0b10 & sve_b_1021=0b100000001110 & sve_rn_0509 & sve_zd_0004 & Rn_GPR32xsp & Zd.S\n"
        "{\n\tZd.S = SVE_dup_s(Rn_GPR32xsp);\n}\n",
    )
    # LD1W (zeroing, 32-bit elements)
    text = sub1(
        text,
        "# ld1w_z_p_bi.xml: LD1W (scalar plus immediate) variant 32-bit element\n",
        "define pcodeop SVE_ld1w_s_vl;\ndefine pcodeop SVE_ld1w_s_index;\n\n"
        "# ld1w_z_p_bi.xml: LD1W (scalar plus immediate) variant 32-bit element\n",
    )
    text = sub1(
        text,
        "\tZd.S = SVE_ld1w(Zd.S, Pg3_z, Rn_GPR64xsp, sve_mul4_1_m8to7);\n",
        "\tlocal offset:8 = sext(sve_mul4_1_m8to7);\n\tZd.S = SVE_ld1w_s_vl(Pg3_z, Rn_GPR64xsp, offset);\n",
    )
    text = sub1(
        text,
        "\tZd.S = SVE_ld1w(Zd.S, Pg3_z, Rn_GPR64xsp, Rm_GPR64);\n",
        "\tZd.S = SVE_ld1w_s_index(Pg3_z, Rn_GPR64xsp, Rm_GPR64);\n",
    )
    # WHILE*
    macros = ""
    for name, cmp_, extra, atmax in [
        ("lo", "<", "", ""),
        ("ls", "<=", " - 1", "\tlocal atmax = (limit + 1) == 0;\n"),
        ("lt", "s<", "", ""),
        ("le", "s<=", " - 1", "\tlocal inc = limit + 1;\n\tlocal atmax = inc s< limit;\n"),
    ]:
        last = "(zext(distance) < ((bytes >> size)" + extra + "))"
        if atmax:
            last = "(!atmax && " + last + ")"
        macros += (
            f"macro sveWhile{name}(pd, first, limit, size) {{\n"
            f"\tpd = SVE_while{name}(first, limit, size);\n"
            f"\tNG = first {cmp_} limit;\n"
            "\tZR = !NG;\n"
            "\tlocal bytes:8 = SVE_cntb(0x1f:1, 1:1);\n"
            "\tlocal distance = limit - first;\n"
            + atmax
            + f"\tCY = ZR || {last};\n"
            "\tOV = 0;\n"
            "}\n\n"
        )
    header = (
        "# PredTest flags of WHILE*: N first lane active, Z none active, C last lane not\n"
        "# active, V clear. The active lanes are a prefix: compare its length with the\n"
        "# lane count. For <= the pseudocode's `operand1 + 1` wraps at the scalar width, so\n"
        "# with limit at the maximum every lane is active (atmax).\n"
    )
    macros = header + macros
    first_while = "# whilele_p_p_rr.xml: WHILELE variant SVE\n"
    if "macro sveWhilelo" in text:
        a = text.index("# PredTest flags of WHILE*")
        b = text.index(first_while)
        text = text[:a] + text[b:]
    assert text.count(first_while) == 2
    text = text.replace(first_while, macros + first_while, 1)
    for name in ("lo", "ls", "lt", "le"):
        for reg in ("GPR64", "GPR32"):
            text = sub1(
                text,
                f"\tPd.T = SVE_while{name}(Pd.T, Rn_{reg}, Rm_{reg});\n",
                f"\tsveWhile{name}(Pd.T, Rn_{reg}, Rm_{reg}, sve_size_2223:1);\n",
            )
    return text


CASP_OLD = """:casp^cas_var aa_Xs, aa_Xss, aa_Xt, aa_Xtt, [Rn_GPR64xsp]
is b_3031=0b01 & b_2329=0b0010000 & b_21=1 & b_1014=0b11111 & b_16=0 & b_00=0 & cas_var & aa_Xs & aa_Xss & aa_Xt & aa_Xtt & Rn_GPR64xsp
{
	local tmp_s:8 = aa_Xs;
	local tmp_ss:8 = aa_Xss;
	local tmp_t:8 = aa_Xt;
	local tmp_tt:8 = aa_Xtt;

	local tmp_addr:8 = Rn_GPR64xsp;
	local tmp_d:8 = *:8 tmp_addr;
	tmp_addr = tmp_addr + 8;
	local tmp_dd:8 = *:8 tmp_addr;

	if (tmp_d != tmp_s) goto <skip>;
	if (tmp_dd != tmp_ss) goto <skip>;

	tmp_addr = Rn_GPR64xsp;
	*:8 tmp_addr = tmp_t;
	tmp_addr = tmp_addr + 8;
	*:8 tmp_addr = tmp_tt;
<skip>
	aa_Xs = tmp_d;
	aa_Xss = tmp_dd;
}
"""
CASP_NEW = """:casp^cas_var aa_Xs, Xs_pair2, aa_Xt, Xt_pair2, [Rn_GPR64xsp]
is b_3031=0b01 & b_2329=0b0010000 & b_21=1 & b_1014=0b11111 & b_16=0 & b_00=0 & cas_var & aa_Xs & Xs_pair2 & aa_Xt & Xt_pair2 & Rn_GPR64xsp
{
	local tmp_s:8 = aa_Xs;
	local tmp_ss:8 = Xs_pair2;
	local tmp_t:8 = aa_Xt;
	local tmp_tt:8 = Xt_pair2;

	local tmp_addr:8 = Rn_GPR64xsp;
	local tmp_d:8 = *:8 tmp_addr;
	tmp_addr = tmp_addr + 8;
	local tmp_dd:8 = *:8 tmp_addr;

	if (tmp_d != tmp_s) goto <skip>;
	if (tmp_dd != tmp_ss) goto <skip>;

	tmp_addr = Rn_GPR64xsp;
	*:8 tmp_addr = tmp_t;
	tmp_addr = tmp_addr + 8;
	*:8 tmp_addr = tmp_tt;
<skip>
	aa_Xs = tmp_d;
	Xs_pair2 = tmp_dd;
}
"""

CASPW_OLD_HEAD = """:casp^cas_var aa_Ws, aa_Wss, aa_Wt, aa_Wtt, [Rn_GPR64xsp]
is b_3031=0b00 & b_2329=0b0010000 & b_21=1 & b_1014=0b11111 & b_16=0 & b_00=0 & cas_var & aa_Ws & aa_Wss & aa_Wt & aa_Wtt & Rn_GPR64xsp & aa_Xs & aa_Xss
{"""
CASPW_NEW_HEAD = """# Rs+1 / Rt+1 is R31 = XZR for Rs / Rt = 30: it reads as zero and a write is discarded.
Xs_pair2: aa_Xss is aa_Xss { export aa_Xss; }
Xs_pair2: xzr is aa_Xss=30 & xzr { tmp:8 = 0; export tmp; }
Xt_pair2: aa_Xtt is aa_Xtt { export aa_Xtt; }
Xt_pair2: xzr is aa_Xtt=30 & xzr { export 0:8; }

# (the W form uses the X tables for its writeback, so they come first)
# Rs+1 / Rt+1 is R31 for Rs / Rt = 30: WZR reads zero and the X[s+1] writeback is dropped.
Ws_pair2: aa_Wss is aa_Wss { export aa_Wss; }
Ws_pair2: wzr is aa_Wss=30 & wzr { export 0:4; }
Wt_pair2: aa_Wtt is aa_Wtt { export aa_Wtt; }
Wt_pair2: wzr is aa_Wtt=30 & wzr { export 0:4; }

:casp^cas_var aa_Ws, Ws_pair2, aa_Wt, Wt_pair2, [Rn_GPR64xsp]
is b_3031=0b00 & b_2329=0b0010000 & b_21=1 & b_1014=0b11111 & b_16=0 & b_00=0 & cas_var & aa_Ws & Ws_pair2 & aa_Wt & Wt_pair2 & Rn_GPR64xsp & aa_Xs & Xs_pair2
{"""


def caspw(t):
    if CASPW_NEW_HEAD in t:
        return t
    a = t.index(CASPW_OLD_HEAD)
    b = t.index("\n}\n", a) + 3
    body = t[a + len(CASPW_OLD_HEAD) : b]
    body = body.replace("zext(aa_Wss)", "zext(Ws_pair2)").replace("zext(aa_Wtt)", "zext(Wt_pair2)")
    body = body.replace("aa_Xss =", "Xs_pair2 =")
    assert "aa_Wss" not in body and "aa_Xss" not in body
    return t[:a] + CASPW_NEW_HEAD + body + t[b:]


SVE2 = """# eor3_z_zzz: EOR3 (vectors, unpredicated) variant SVE2
# PATTERN x04203800/mask=xffe0fc00
# Not in upstream Ghidra 12.2 (no SVE2): added by Fission.

:eor3 Zd.D, Zd^".D", Zm.D, Zn.D
is ImmS_ImmR_TestSet=1 & sve_b_2131=0x21 & sve_b_1015=0xe & Zd.D & Zd & Zm.D & Zn.D
{
	Zd.D = (Zd ^ Zm.D) ^ Zn.D;
}
"""


def pac(text):
    lines = text.split("\n")
    shown = {}
    for ln in lines:
        m = re.match(r"^(\w+)__PACpart: \"show_and_clobber\" is .*\{ (Rd_GPR64|x17) = ", ln)
        if m:
            shown[m.group(1)] = m.group(2)
    out = []
    for ln in lines:
        m = re.match(r"^(\w+)__PACpart: \"hide\" is ShowPAC=0 \{ \}$", ln)
        if m and m.group(1) in shown:
            reg = shown[m.group(1)]
            if reg == "x17":
                ln = f'{m.group(1)}__PACpart: "hide" is ShowPAC=0 {{ x17 = x17; }}'
            else:
                ln = f'{m.group(1)}__PACpart: "hide" is ShowPAC=0 & Rd_GPR64 {{ Rd_GPR64 = Rd_GPR64; }}'
        out.append(ln)
    return "\n".join(out)


def main():
    d = Path(sys.argv[1])
    p = d / "AARCH64_base_PACoptions.sinc"
    p.write_text(pac(p.read_text()))
    p = d / "AARCH64sve.sinc"
    p.write_text(sve(p.read_text()))
    p = d / "AARCH64base.sinc"
    t = p.read_text()
    if CASP_NEW not in t:
        assert t.count(CASP_OLD) == 1
        t = t.replace(CASP_OLD, CASP_NEW)
    t = caspw(t)
    p.write_text(t)
    (d / "AARCH64sve2.sinc").write_text(SVE2)
    for name in ("AARCH64.slaspec", "AARCH64BE.slaspec", "AARCH64_AppleSilicon.slaspec"):
        p = d / name
        t = p.read_text()
        if "AARCH64sve2.sinc" not in t:
            t = t.rstrip("\n") + '\n@include "AARCH64sve2.sinc"\n'
        p.write_text(t)
    print("applied")


main()
