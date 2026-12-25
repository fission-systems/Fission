#!/usr/bin/env python3
"""Give RISC-V `FCLASS`, `FCVT.D.Q` and the vector configuration instructions their semantics.

The RISC-V Instruction Set Manual, Volume I (unprivileged, 20240411):

- "F", "Single-Precision Floating-Point Classify Instruction" (and its "D" and "Q" forms):
  `FCLASS.{S,D,Q}` writes a ten-bit mask with exactly one bit set, from bit 0: negative
  infinity, negative normal, negative subnormal, -0, +0, positive subnormal, positive
  normal, positive infinity, signaling NaN, quiet NaN. Upstream left all three bodies empty,
  so rd kept its old value.
- "D", "NaN Boxing of Narrower Values": a single that is not NaN-boxed reads as the
  canonical NaN. Applied to `FCLASS.S` only; the other single-precision instructions read the
  low word of the register as before.
- "Q": `FCVT.D.Q` converts a quad to a double, which is NaN-boxed in the 128-bit register.
  Upstream's body was empty. No entry spec includes the Q files (`FPSIZE` is 64 in all of
  them), and they do not compile as upstream wrote them, so neither Q body is lifted today.
- "V", "Configuration-Setting Instructions (vsetvli/vsetivli/vsetvl)": upstream left
  `vsetvli` and `vsetvl` `unimpl`, losing rd, and had no `vsetivli`. All three now write rd,
  vl, vtype and vstart. vl is implementation-defined within "Constraints on Setting vl", so
  it is the user operation `vsetvl(AVL, vtype)`; `vsetvl_vtype(vtype)` is vtype as it reads
  back, with only vill set for a type the implementation does not support. The AVL is rs1,
  VLMAX (all ones) for rs1 = x0, or the current vl for rd = rs1 = x0.

The other vector instructions stay `unimpl`.

Usage: apply_riscv_fclass_and_vector_config.py RISCV_LANG_DIR   (in place; idempotent)
"""
import sys
from pathlib import Path


def replace(text, old, new):
    assert text.count(old) == 1, (text.count(old), old)
    return text.replace(old, new)


# ---- operand tables, macros and state ---------------------------------------------------

MACROS = """# Fission: a single in a wider register that is not NaN-boxed reads as the canonical NaN
macro unboxS(dest, src) {
@if FPSIZE == "32"
	dest = src;
@else
	local boxed:4 = -zext(src[32,32] == 0xffffffff:4);
	dest = (src[0,32] & boxed) | (0x7fc00000:4 & ~boxed);
@endif
}

# Fission: the FCLASS mask, one of ten bits: -inf, -normal, -subnormal, -0, +0, +subnormal,
# +normal, +inf, signaling NaN, quiet NaN
macro fclassMask(dest, negative, exponent_max, exponent_zero, fraction, quiet) {
	local infinite:1 = exponent_max && !fraction;
	local nan_value:1 = exponent_max && fraction;
	local normal:1 = !exponent_max && !exponent_zero;
	local subnormal:1 = exponent_zero && fraction;
	local zero_value:1 = exponent_zero && !fraction;
	local mask:$(XLEN) = zext(negative && infinite);
	mask = mask | (zext(negative && normal) << 1);
	mask = mask | (zext(negative && subnormal) << 2);
	mask = mask | (zext(negative && zero_value) << 3);
	mask = mask | (zext(!negative && zero_value) << 4);
	mask = mask | (zext(!negative && subnormal) << 5);
	mask = mask | (zext(!negative && normal) << 6);
	mask = mask | (zext(!negative && infinite) << 7);
	mask = mask | (zext(nan_value && !quiet) << 8);
	mask = mask | (zext(nan_value && quiet) << 9);
	dest = mask;
}


"""

VTYPE = "vtypei: op2030 is op2030 { local tmp:$(XLEN) = op2030; export tmp; }\n"
VSETIVLI_OPERANDS = """# Fission: the operands of vsetivli
vtypei10: op2029 is op2029 { local tmp:$(XLEN) = op2029; export tmp; }
uimm5: op1519 is op1519 { local tmp:$(XLEN) = op1519; export tmp; }
"""


def table(text):
    text = replace(text, "macro assignW(dest, src) {", MACROS + "macro assignW(dest, src) {")
    return replace(text, VTYPE, VTYPE + VSETIVLI_OPERANDS)


def reg(text):
    text = replace(text, "  op2030=(20,30)\n", "  op2029=(20,29)\n  op2030=(20,30)\n")
    # name the CSRs the vector configuration instructions write
    text = replace(
        text,
        "# 0x008\n _       _       _       _       _       _       _       _      \n",
        "# 0x008\n vstart  _       _       _       _       _       _       _      \n",
    )
    return replace(
        text,
        "# 0xc20\n _       _       _       _       _       _       _       _\n",
        "# 0xc20\n vl      vtype   vlenb   _       _       _       _       _\n",
    )


# ---- FCLASS and FCVT.D.Q ----------------------------------------------------------------


def body(text, head, new_head, new_body):
    """Replace the constructor that starts with `head` and has only comments for a body."""
    start = text.index(head)
    assert text.count(head) == 1, head
    open_brace = text.index("{\n", start)
    close_brace = text.index("\n}\n", open_brace)
    old = text[open_brace + 2 : close_brace]
    assert all(line.strip().startswith("#") or not line.strip() for line in old.split("\n")), head
    pattern = text[start + len(head) : open_brace]
    return text[:start] + new_head + pattern + "{\n" + new_body + text[close_brace:]


def classify(bits, size, exponent, fraction, quiet):
    return f"""	local negative:1 = {bits} s< 0;
	local emax:1 = ({bits} & {exponent:#0{2 * size + 2}x}) == {exponent:#0{2 * size + 2}x};
	local ezero:1 = ({bits} & {exponent:#0{2 * size + 2}x}) == 0;
	local frac:1 = ({bits} & {fraction:#0{2 * size + 2}x}) != 0;
	local quiet:1 = ({bits} & {quiet:#0{2 * size + 2}x}) != 0;
	fclassMask(rd, negative, emax, ezero, frac, quiet);"""


def rv32f(text):
    lift = (
        "\t# Fission: exactly one bit of the class of the (NaN-unboxed) operand\n"
        "\tlocal bits:4 = 0;\n\tunboxS(bits, frs1);\n"
        + classify("bits", 4, 0x7F800000, 0x007FFFFF, 0x00400000)
    )
    return body(text, ":fclass.s rd,frs1S is frs1S & rd", ":fclass.s rd,frs1S is frs1S & frs1 & rd", lift)


def rv32d(text):
    lift = "\t# Fission: exactly one bit of the class of the operand\n\tlocal bits:8 = frs1D;\n" + classify(
        "bits", 8, 0x7FF0000000000000, 0x000FFFFFFFFFFFFF, 0x0008000000000000
    )
    return body(text, ":fclass.d rd,frs1D is frs1D & rd", ":fclass.d rd,frs1D is frs1D & rd", lift)


def rv32q(text):
    lift = """	# Fission: exactly one bit of the class of the operand
	local high:8 = frs1(8);
	local low:8 = frs1:8;
	local negative:1 = high s< 0;
	local emax:1 = (high & 0x7fff000000000000) == 0x7fff000000000000;
	local ezero:1 = (high & 0x7fff000000000000) == 0;
	local frac:1 = ((high & 0x0000ffffffffffff) != 0) || (low != 0);
	local quiet:1 = (high & 0x0000800000000000) != 0;
	fclassMask(rd, negative, emax, ezero, frac, quiet);"""
    text = body(text, ":fclass.q rd,frs1 is frs1 & rd", ":fclass.q rd,frs1 is frs1 & rd", lift)
    convert = """	# Fission: the double, NaN-boxed in the quad register
	local tmp:8 = float2float(frs1);
	frd[0,64] = tmp;
	frd[64,64] = 0xffffffffffffffff;"""
    head = ":fcvt.d.q frd,frs1,FRM is frs1 & frd & FRM"
    return body(text, head, head, convert)


# ---- vsetvli, vsetivli, vsetvl ----------------------------------------------------------

DEFINES = """# Fission: the vector configuration instructions. vl is implementation-defined within
# "Constraints on Setting vl", so it is a user operation of the AVL and vtype; so is the vtype
# that reads back, whose vill bit marks a type the implementation does not support.
define pcodeop vsetvl;
define pcodeop vsetvl_vtype;

# Fission: the AVL and the type are read before rd, which may be either source, is written
macro vsetConfig(dest, avl, setting) {
	local granted:$(XLEN) = vsetvl(avl, setting);
	local settled:$(XLEN) = vsetvl_vtype(setting);
	vtype = settled;
	vl = granted;
	vstart = 0;
	dest = granted;
}

"""


def configure(head, setting):
    """The three AVL forms of the constructor `head`, which takes its AVL from rs1."""
    return f"""{head}
{{
	vsetConfig(rd, rs1, {setting});
}}
# rs1 = x0 asks for VLMAX
{head} & op1519=0x0
{{
	local avl:$(XLEN) = -1;
	vsetConfig(rd, avl, {setting});
}}
# rd = rs1 = x0 changes the type and keeps vl
{head} & op1519=0x0 & op0711=0x0
{{
	vsetConfig(rd, vl, {setting});
}}
"""


VSETVL_HEAD = (
    ":vsetvl   rd, rs1, rs2     is op3131=0x1 & op2530=0x0 & rs2 & rs1 & op1214=0x7 & rd & op0006=0x57"
)
VSETVLI_HEAD = (
    ":vsetvli  rd, rs1, vtypei  is op3131=0x0 & vtypei & rs1 & op1214=0x7 & rd & op0006=0x57"
)
VSETIVLI = """# vsetivli     31..30=0x3 vtypei uimm 14..12=0x7 rd 6..0=0x57
# vsetivli rd, uimm, vtypei # rd = new vl, uimm = AVL, vtypei = new vtype setting
:vsetivli rd, uimm5, vtypei10 is op3031=0x3 & vtypei10 & uimm5 & op1214=0x7 & rd & op0006=0x57
{
	vsetConfig(rd, uimm5, vtypei10);
}
"""


def rvv(text):
    first = text.index("\n:")
    # before the comment block of the first constructor
    anchor = text.rfind("\n\n", 0, first) + 2
    text = text[:anchor] + DEFINES + text[anchor:]
    text = replace(text, VSETVL_HEAD + "  unimpl\n", configure(VSETVL_HEAD, "rs2"))
    return replace(
        text,
        VSETVLI_HEAD + "  unimpl\n",
        configure(VSETVLI_HEAD, "vtypei") + "\n" + VSETIVLI,
    )


# file -> (edit, text only the edit writes)
FILES = {
    "riscv.reg.sinc": (reg, "op2029=(20,29)"),
    "riscv.table.sinc": (table, "macro fclassMask("),
    "riscv.rv32f.sinc": (rv32f, "fclassMask("),
    "riscv.rv32d.sinc": (rv32d, "fclassMask("),
    "riscv.rv32q.sinc": (rv32q, "fclassMask("),
    "riscv.rvv.sinc": (rvv, "define pcodeop vsetvl;"),
}


def main():
    root, changed = Path(sys.argv[1]), False
    for name, (fix, done) in FILES.items():
        text = open(root / name, encoding="utf-8", newline="").read()
        if done in text:
            continue
        open(root / name, "w", encoding="utf-8", newline="").write(fix(text))
        changed = True
    print("applied" if changed else "already applied")


if __name__ == "__main__":
    main()
