#!/usr/bin/env python3
"""Close x86-64 decode gaps found by comparing Fission's SLEIGH decode with iced-x86.

Run over system x86-64 libraries (about 2.5M instructions), Fission and iced-x86 agreed on the
length of every compiler-emitted instruction. What differed:

1. `0F 18 /0../3` (PREFETCHNTA/T0/T1/T2) decoded as the reserved NOP `NOP rm32`. Both
   constructors match for opsize 1, and neither pattern is contained in the other (the NOP
   one fixes opsize, the PREFETCH one does not), so the NOP won. The PREFETCH constructors now
   name opsize too, which makes each a strict subset of the NOP pattern. Intel SDM Vol. 2B,
   PREFETCHh: `0F 18 /0..3` with a memory operand; `/4../7` and the register forms stay NOPs.

2. A REX prefix followed by another REX prefix failed with `DecodeNoMatch` (`41 45 53`).
   Intel SDM Vol. 2A, 2.2.1.1: a REX that is not immediately before the opcode is ignored.
   The spec already undid a REX followed by a legacy prefix; a REX followed by a REX is
   now undone the same way. 0x40-0x4F are never INC/DEC in 64-bit mode.

3. AMD FMA4 (VEX.66.0F3A 5C-5F, 68-6F, 78-7F with an imm8[7:4] register) was absent, so
   `vfmaddsd` and 19 siblings failed with `DecodeNoMatch` (the FMA4 ifunc variants in glibc's
   libm). Added: packed 128/256-bit and scalar forms, both VEX.W layouts. Like the FMA3
   macros, a*b +/- c is a separate multiply and add. The scalar forms write a zeroed 16-byte
   temporary, so the destination's bits above the result are cleared (GCC `fma4i_vmfmadd`,
   AMD APM Vol. 4). Encoding and operand order are checked against GNU as/objdump and
   iced-x86; there was no FMA4 hardware to run them on.

4. EVEX `VPBROADCAST{B,W,D,Q} {x,y,z}mm1 {k1}{z}, r32/r64` (EVEX.66.0F38 7A/7B/7C) were
   emitted without their source operand and without semantics (`XmmResult =
   vpbroadcastq_avx512vl();`; upstream's own `WARNING: did not recognize operand`). They now
   take the register, replicate its low element across the lanes and merge through the
   opmask like the other EVEX forms.

5. Scalar VEX instructions (VADDSD, VSUBSS, VCOMISD, VCVTSI2SD, VSQRTSS, ...) required VEX.L = 0, so
   an encoding with L = 1 failed with `DecodeNoMatch`. The Intel SDM lists them as VEX.LIG: the
   hardware ignores L. Their `$(VEX_L128)` is now `$(VEX_LIG)`.

Usage: apply_x86_decode_gaps.py SPEC_X86_DIR   (the directory holding ia.sinc, fma.sinc, avx512.sinc, avx.sinc)
It is idempotent. Recompile x86.slaspec and x86-64.slaspec with `fission-slacomp`, update their
digests in `compiled.sha256` and refresh MANIFEST.sha256.json (see specs/README.md).
"""
import sys
from pathlib import Path

# ---- ia.sinc -------------------------------------------------------------------------------

PREFETCH = [
    ("PREFETCHT0", 1, ":PREFETCHT0 m8  is vexMode=0 & byte=0x0f; byte=0x18; ( mod != 0b11 & reg_opcode=1 ) ... & m8 { }"),
    ("PREFETCHT1", 2, ":PREFETCHT1 m8  is vexMode=0 & byte=0x0f; byte=0x18; ( mod != 0b11 & reg_opcode=2 ) ... & m8 { }"),
    ("PREFETCHT2", 3, ":PREFETCHT2 m8  is vexMode=0 & byte=0x0f; byte=0x18; ( mod != 0b11 & reg_opcode=3 ) ... & m8 { }"),
    ("PREFETCHNTA", 0, ":PREFETCHNTA m8 is vexMode=0 & byte=0x0f; byte=0x18; ( mod != 0b11 & reg_opcode=0 ) ... & m8 { }"),
]

REX_ANCHOR = "# TODO I don't think the following line can really happen because the 66 67 prefix must come before REX prefix\n"
REX_BLOCK = (
    "# A REX prefix followed by another REX prefix is likewise not the last prefix before the opcode, so the\n"
    "# CPU ignores the first (Intel SDM Vol. 2A, 2.2.1.1): undo it and decode on from the second.  0x40-0x4F\n"
    "# are never INC/DEC in 64-bit mode, so the next byte is always a REX here.\n"
    ":^instruction is $(LONGMODE_ON) & instrPhase=1 & rexprefix=1 & row=0x4 & instruction [ instrPhase=0; rexprefix=0; opsize=1 $xor prefix_66; rexWprefix=0; rexRprefix=0; rexXprefix=0; rexBprefix=0; ] {}\n"
)


def patch_ia(text: str) -> str:
    for name, reg, old in PREFETCH:
        new = (
            f":{name} m8 is vexMode=0 & (opsize=0 | opsize=1 | opsize=2) & byte=0x0f; byte=0x18; "
            f"( mod != 0b11 & reg_opcode={reg} ) ... & m8 {{ }}"
        )
        if new in text:
            continue
        assert text.count(old) == 1, f"{name}: upstream line not found exactly once"
        text = text.replace(old, new)
    if REX_BLOCK not in text:
        assert text.count(REX_ANCHOR) == 1, "REX anchor not found exactly once"
        text = text.replace(REX_ANCHOR, REX_BLOCK + REX_ANCHOR)
    return text


# ---- fma.sinc ------------------------------------------------------------------------------

FMA4_MARK = "# AMD FMA4 (four-operand fused multiply-add)"

FMA4_HEADER = """
#
# AMD FMA4 (four-operand fused multiply-add), VEX.66.0F3A map, imm8[7:4] selects the fourth register
# (is4).  Assembly order is  dest, a, b, c  and the result is a*b +/- c in that order; VEX.W picks
# which of the last two operands is the ModRM r/m one (W0: b, W1: c).  The packed forms clear the
# destination's bits above the vector length.  The scalar forms clear the destination's bits
# above the result element (GCC's `fma4i_vmfmadd` merges with zero; AMD APM Vol. 4).
# Like the FMA3 macros above, a*b +/- c is written as a separate multiply and add.
#
macro fma4_addsub_even(dest, a, b, c) { dest = (a f* b) f- c; }
macro fma4_addsub_odd(dest, a, b, c)  { dest = (a f* b) f+ c; }
"""

PACKED_OPS = [  # name, PS opcode, PD opcode, kind
    ("VFMADDSUB", 0x5C, 0x5D, "addsub"),
    ("VFMSUBADD", 0x5E, 0x5F, "subadd"),
    ("VFMADD", 0x68, 0x69, "fmadd"),
    ("VFMSUB", 0x6C, 0x6D, "fmsub"),
    ("VFNMADD", 0x78, 0x79, "fnmadd"),
    ("VFNMSUB", 0x7C, 0x7D, "fnmsub"),
]
SCALAR_OPS = [
    ("VFMADD", 0x6A, 0x6B, "fmadd"),
    ("VFMSUB", 0x6E, 0x6F, "fmsub"),
    ("VFNMADD", 0x7A, 0x7B, "fnmadd"),
    ("VFNMSUB", 0x7E, 0x7F, "fnmsub"),
]


def _element(kind, mac, d, a, b, c, i, size):
    if kind == "addsub":
        m = "fma4_addsub_even" if i % 2 == 0 else "fma4_addsub_odd"
    elif kind == "subadd":
        m = "fma4_addsub_odd" if i % 2 == 0 else "fma4_addsub_even"
    else:
        m = mac
    s = i * size
    return f"\t{m}({d}[{s},{size}], {a}[{s},{size}], {b}[{s},{size}], {c}[{s},{size}]);\n"


def _packed(name, op, size, kind, vec):
    reg, rname, bits = ("XmmReg", "Xmm", 128) if vec == 128 else ("YmmReg", "Ymm", 256)
    suffix = "PS" if size == 32 else "PD"
    out = ""
    for w in (0, 1):
        rm, is4, vv = f"{reg}2_m{bits}", f"{rname}_imm8_7_4", f"vexVVVV_{reg}"
        third, fourth = (rm, is4) if w == 0 else (is4, rm)
        out += (
            f":{name}{suffix} {reg}1, {vv}, {third}, {fourth} is $(VEX_NDS) & $(VEX_L{vec}) & $(VEX_PRE_66) & "
            f"$(VEX_0F3A) & $(VEX_W{w}) & {vv}; byte=0x{op:02x}; ({reg}1 & ZmmReg1) ... & {rm}; {is4}\n{{\n"
            f"\tlocal res:{bits // 8} = 0;\n"
        )
        mac = kind if kind in ("fmadd", "fmsub", "fnmadd", "fnmsub") else ""
        for i in range(bits // size):
            out += _element(kind, mac, "res", vv, third, fourth, i, size)
        out += "\tZmmReg1 = zext(res);\n}\n\n"
    return out


def _scalar(name, op, size, mac):
    suffix = "SS" if size == 32 else "SD"
    out = ""
    for w in (0, 1):
        rm, is4 = f"XmmReg2_m{size}", "Xmm_imm8_7_4"
        third, fourth = (rm, is4) if w == 0 else (is4, rm)
        out += (
            f":{name}{suffix} XmmReg1, vexVVVV_XmmReg, {third}, {fourth} is $(VEX_NDS) & $(VEX_LIG) & $(VEX_PRE_66) & "
            f"$(VEX_0F3A) & $(VEX_W{w}) & vexVVVV_XmmReg; byte=0x{op:02x}; (XmmReg1 & ZmmReg1) ... & {rm}; {is4}\n{{\n"
            f"\tlocal res:16 = 0;\n"
            f"\t{mac}(res[0,{size}], vexVVVV_XmmReg[0,{size}], {third}[0,{size}], {fourth}[0,{size}]);\n"
            f"\tZmmReg1 = zext(res);\n}}\n\n"
        )
    return out


def patch_fma(text: str) -> str:
    if FMA4_MARK in text:
        return text
    out = [FMA4_HEADER]
    for name, ps, pd, kind in PACKED_OPS:
        for vec in (128, 256):
            out.append(_packed(name, ps, 32, kind, vec))
            out.append(_packed(name, pd, 64, kind, vec))
    for name, ps, pd, mac in SCALAR_OPS:
        out.append(_scalar(name, ps, 32, mac))
        out.append(_scalar(name, pd, 64, mac))
    return text + "".join(out)


# ---- avx512.sinc ---------------------------------------------------------------------------

BCAST_FIRST = "# VPBROADCASTB/W/D/Q 5-328 PAGE 2152 LINE 110617"
BCAST_NEXT = "# VPBROADCAST 5-331 PAGE 2155 LINE 110780"
BCAST_DONE = "# VPBROADCASTB/W/D/Q 5-328 PAGE 2152: broadcast of a general-purpose register"


def patch_avx512(text: str) -> str:
    if BCAST_DONE in text:
        return text
    lines = text.split("\n")
    start = next(i for i, l in enumerate(lines) if l.startswith(BCAST_FIRST))
    end = next(i for i, l in enumerate(lines) if i > start and l.startswith(BCAST_NEXT))
    block = lines[start:end]
    assert sum("WARNING: did not recognize operand" in l for l in block) == 12, "unexpected stub block"
    defs = [l for l in block if l.startswith("define pcodeop")]
    out = [
        BCAST_DONE + " (EVEX.66.0F38 7A/7B/7C).",
        "# Upstream left these without their source operand and without any semantics; each now broadcasts",
        "# the low element of the register and merges through the opmask like the other EVEX forms.",
        "# The pcodeops are kept: the xmm/m forms below still use them.",
    ] + defs
    for suf, op, w, esz, src, mk in [
        ("B", 0x7A, 0, 8, "Rmr32", "OpMask8"),
        ("W", 0x7B, 0, 16, "Rmr32", "OpMask16"),
        ("D", 0x7C, 0, 32, "Rmr32", "OpMask32"),
        ("Q", 0x7C, 1, 64, "Rmr64", "OpMask64"),
    ]:
        if suf == "Q":
            out.append("@ifdef IA64")
        for vec, reg, bits in ((128, "Xmm", 128), (256, "Ymm", 256), (512, "Zmm", 512)):
            lcls = {128: "$(VEX_L128)", 256: "$(VEX_L256)", 512: "$(EVEX_L512)"}[vec]
            regs = f"({reg}Reg1 & ZmmReg1 & {reg}{mk})" if reg != "Zmm" else f"(ZmmReg1 & Zmm{mk})"
            out.append(
                f":VPBROADCAST{suf} {reg}Reg1^{reg}{mk}, {src}  is $(EVEX_NONE) & {lcls} & $(VEX_PRE_66) & "
                f"$(VEX_0F38) & $(VEX_W{w}); byte=0x{op:02x}; {regs} & mod=3 & {src}"
            )
            out.append("[ evexD8Type = 1; evexTType = 3; ] # (TupleType T1S)")
            out.append("{")
            out.append(f"\tlocal elem:{esz // 8} = {src}[0,{esz}];")
            for i in range(bits // esz):
                out.append(f"\t{reg}Result[{i * esz},{esz}] = elem;")
            out.append(f"\t{reg}Mask = {reg}Reg1;")
            out.append(f"\tbuild {reg}{mk};")
            out.append(f"\tZmmReg1 = {'ZmmResult' if reg == 'Zmm' else 'zext(' + reg + 'Result)'};")
            out.append("}\n")
        if suf == "Q":
            out.append("@endif\n")
    lines[start:end] = out + [""]
    return "\n".join(lines)


# ---- avx.sinc ------------------------------------------------------------------------------

SCALAR_VEX = (
    "VADDSD VADDSS VCOMISD VCOMISS VCVTSD2SS VCVTSI2SD VCVTSI2SS VCVTSS2SD VDIVSD VDIVSS "
    "VMAXSD VMAXSS VMINSD VMINSS VMULSD VMULSS VSQRTSD VSQRTSS VSUBSD VSUBSS VUCOMISD VUCOMISS"
).split()


def patch_avx(text: str) -> str:
    lines = text.split("\n")
    changed = 0
    for i, line in enumerate(lines):
        head = line.split(" ", 1)[0]
        if head.startswith(":") and head[1:] in SCALAR_VEX and "$(VEX_L128)" in line:
            lines[i] = line.replace("$(VEX_L128)", "$(VEX_LIG)", 1)
            changed += 1
    return "\n".join(lines)


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    root = Path(sys.argv[1])
    for name, patch in (("ia.sinc", patch_ia), ("fma.sinc", patch_fma), ("avx512.sinc", patch_avx512), ("avx.sinc", patch_avx)):
        path = root / name
        old = path.read_text()
        new = patch(old)
        if new != old:
            path.write_text(new)
            print(f"patched {path}")
        else:
            print(f"unchanged {path}")


if __name__ == "__main__":
    main()
