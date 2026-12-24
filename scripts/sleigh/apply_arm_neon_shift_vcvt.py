#!/usr/bin/env python3
"""A32/T32 NEON saturating shifts and fixed-point VCVT, and VFP integer to half precision.

Arm ARM (DDI 0487), Advanced SIMD and floating-point instructions:

- VQSHL / VQRSHL (register) lifted to the same user op as VSHL, so saturation was lost, and
  VQRSHL (register) was modelled with the immediate tables: its count came out of the
  instruction bits instead of Vn, and the 8-bit forms with Vn below d8 did not decode.
  VQSHL (immediate) and VQSHLU lifted to VSHL's user op too. All are now lane
  operations (ADR 0036): per lane the register count is the signed low byte of Vn, a positive
  count shifts left and saturates, a negative one shifts right (VQRSHL rounds it). FPSCR.QC
  is not modelled, as for the other saturating operations of this spec.
- VCVT between floating-point and fixed-point: the half-precision Advanced SIMD forms lifted
  exactly like the single-precision ones (no element size) and the Q-register
  `.f16.{s16,u16}` patterns matched opcode 0 (VSHR), so `vshr.{s,u}32 qd, qm, #imm` lifted as
  a conversion. The VFP forms did not say half precision, and every unsigned fixed to
  floating-point VFP form lifted as floating-point to unsigned fixed. Half-precision forms are
  now `FPToFixed`/`FixedToFP(x, M, N, fbits, unsigned, rounding)`.
- VCVT.F16.{S32,U32} (VFP) converted only the low 16 bits of the integer.

Usage: apply_arm_neon_shift_vcvt.py ARMneon.sinc ARMv8.sinc   (edited in place; idempotent)
After it, recompile the ARM6/7/8/8m slaspecs and refresh compiled.sha256 and
MANIFEST.sha256.json (specs/README.md, "Changing a spec").
"""
import re
import sys

MARKER = "# Fission: saturating shifts (apply_arm_neon_shift_vcvt.py)"

LANE_OPS = (
    "lane_add",
    "lane_max_s",
    "lane_min_s",
    "lane_min_u",
    "lane_sat_s",
    "lane_sat_su",
    "lane_sat_u",
    "lane_sext",
    "lane_shl",
    "lane_shlv",
    "lane_shr_s",
    "lane_shr_u",
    "lane_shrv_s",
    "lane_shrv_u",
    "lane_sub",
    "lane_zext",
)


def tables():
    """Subtables of constants sized to the lane of an instruction."""
    out = [MARKER]
    out += ["define pcodeop %s;" % name for name in LANE_OPS]
    out += [
        "",
        "# Register forms, by the size field: the lane twice as wide, the shift that leaves a",
        "# lane's top bit, log2 of the lane width in bits and the shift that sign-extends its low",
        "# byte. A table exports one size, so these are counts of lane shifts.",
    ]
    register = {
        "vqsW": ["2:4", "4:4", "8:4", "16:4"],
        "vqsTop": ["7:4", "15:4", "31:4", "63:4"],
        "vqsLog": ["3:4", "4:4", "5:4", "6:4"],
        "vqsSext": ["0:4", "8:4", "24:4", "56:4"],
    }
    for name, values in register.items():
        for field, mode in (("c2021", "0"), ("thv_c2021", "1")):
            for size, value in enumerate(values):
                out.append("%s: is TMode=%s & %s=%d { export %s; }" % (name, mode, field, size, value))
    out.append("")
    out.append("# Immediate forms, by L:imm6 as ShiftSize: the lane and the lane twice as wide.")
    lanes = (("c1921=1 & L7=0", "1"), ("c2021=1 & L7=0", "2"), ("c2121=1 & L7=0", "4"), ("L7=1", "8"))
    for name, factor in (("vqsImmE", 1), ("vqsImmW", 2)):
        for pattern, size in lanes:
            out.append("%s: is TMode=0 & %s { export %d:4; }" % (name, pattern, int(size) * factor))
        for pattern, size in lanes:
            thumb = " & ".join("thv_" + term for term in pattern.split(" & "))
            out.append("%s: is TMode=1 & %s { export %d:4; }" % (name, thumb, int(size) * factor))
    return "\n".join(out) + "\n"


def register_shift(mnemonic, opc, q, unsigned):
    """VQSHL or VQRSHL (register)."""
    reg = "Q" if q else "D"
    n, w = (16, 32) if q else (8, 16)
    ext, shift, sat = ("lane_zext", "lane_shrv_u", "lane_sat_u") if unsigned else (
        "lane_sext",
        "lane_shrv_s",
        "lane_sat_s",
    )
    rounding = mnemonic == "vqrshl"
    head = (
        ":{m}.^udt^esize2021 {r}d, {r}m, {r}n is ( ($(AMODE) & ARMcond=0 & cond=15 & c2527=1 & c2424={u} "
        "& c2323=0 & c0811={opc} & c0606={q} & c0404=1) |\n"
        "                                       ($(TMODE_EorF) & thv_c2828={u} & thv_c2327=0x1e "
        "& thv_c0811={opc} & thv_c0606={q} & thv_c0404=1) ) & udt & esize2021 & vqsW & vqsTop "
        "& vqsLog & vqsSext & {r}d & {r}m & {r}n"
    ).format(m=mnemonic, r=reg, u=int(unsigned), opc=opc, q=q)
    zero, ones = ("zext(0:8)", "sext(-1:8)") if q else ("0", "-1")
    body = [
        "{",
        "\t# Fission: the count is the signed low byte of each lane; a positive one shifts left and",
        "\t# saturates, a negative one shifts right"
        + (", rounding" if rounding else "")
        + " (Arm ARM, %s (register))." % mnemonic.upper(),
        "\tlocal qsCnt:%d = lane_shl(%sn, vqsSext, esize2021);" % (n, reg),
        "\tqsCnt = lane_shr_s(qsCnt, vqsSext, esize2021);",
        "\tlocal qsZero:%d = %s;" % (n, zero),
        "\tlocal qsDown:%d = lane_min_s(qsCnt, qsZero, esize2021);" % n,
        "\tqsDown = lane_sub(qsZero, qsDown, esize2021);",
        "\tlocal qsUp:%d = lane_max_s(qsCnt, qsZero, esize2021);" % n,
        "\t# One, and the lane width in bits, in every lane.",
        "\tlocal qsOnes:%d = %s;" % (n, ones),
        "\tlocal qsOne:%d = lane_shr_u(qsOnes, vqsTop, esize2021);" % n,
        "\tlocal qsBits:%d = lane_shl(qsOne, vqsLog, esize2021);" % n,
        "\tqsUp = lane_min_s(qsUp, qsBits, esize2021);",
    ]
    if rounding:
        body += [
            "\t# (x + 2^(k-1)) >> k is ((x >> (k-1)) + 1) >> 1: half is 1 in the lanes that shift right.",
            "\tlocal qsHalf:%d = lane_min_u(qsDown, qsOne, esize2021);" % n,
            "\tqsDown = lane_sub(qsDown, qsHalf, esize2021);",
        ]
    body += [
        "\tlocal qsVal:%d = %s(%sm, qsDown, esize2021);" % (n, shift, reg),
        "\tlocal qsWide:%d = %s(qsVal, esize2021);" % (w, ext),
    ]
    if rounding:
        body += [
            "\tlocal qsBias:%d = lane_zext(qsHalf, esize2021);" % w,
            "\tqsWide = lane_add(qsWide, qsBias, vqsW);",
            "\tqsWide = %s(qsWide, qsBias, vqsW);" % shift,
        ]
    body += [
        "\tlocal qsWup:%d = lane_zext(qsUp, esize2021);" % w,
        "\tqsWide = lane_shlv(qsWide, qsWup, vqsW);",
        "\t%sd = %s(qsWide, vqsW);" % (reg, sat),
        "}",
    ]
    return head + "\n" + "\n".join(body) + "\n"


def immediate_body(q, ext, sat):
    reg = "Q" if q else "D"
    w = 32 if q else 16
    return "\n".join(
        [
            "{",
            "\t# Fission: shift in a lane twice as wide, then saturate (Arm ARM, VQSHL, VQSHLU).",
            "\tlocal qsWide:%d = %s(%sm, vqsImmE);" % (w, ext, reg),
            "\tqsWide = lane_shl(qsWide, ShiftImmLLI, vqsImmW);",
            "\t%sd = %s(qsWide, vqsImmW);" % (reg, sat),
            "}",
        ]
    ) + "\n"


def immediate_vqshl(q, unsigned):
    reg = "Q" if q else "D"
    head = (
        ":vqshl.^udt^ShiftSize {r}d, {r}m, ShiftImmLLI is ( ($(AMODE) & ARMcond=0 & cond=15 & c2527=1 "
        "& c2424={u} & c2323=1 & c1621 & c0811=7 & c0606={q} & c0404=1) |\n"
        "                                       ($(TMODE_EorF) & thv_c2828={u} & thv_c2327=0x1f "
        "& thv_c1621 & thv_c0811=7 & thv_c0606={q} & thv_c0404=1) ) & udt & ShiftSize & ShiftImmLLI "
        "& vqsImmE & vqsImmW & {r}d & {r}m"
    ).format(r=reg, u=int(unsigned), q=q)
    ext, sat = ("lane_zext", "lane_sat_u") if unsigned else ("lane_sext", "lane_sat_s")
    return head + "\n" + immediate_body(q, ext, sat)


def constructor(text, header):
    """(start, end) of the constructor whose first line starts with `header`."""
    matches = [m.start() for m in re.finditer("^" + re.escape(header), text, re.M)]
    assert len(matches) == 1, "%s: %d matches" % (header, len(matches))
    end = text.index("\n}\n", matches[0]) + 3
    return matches[0], end


def cut(text, header):
    start, end = constructor(text, header)
    return text[start:end], text[:start], text[end:]


def saturating_shifts(text):
    if MARKER in text:
        return text
    anchor = "define pcodeop VectorRoundShiftRightAccumulate;\n"
    assert text.count(anchor) == 1
    # The tables use ShiftImmLLI's fields: declare them after it.
    at = text.index("\n:vqrshl.^udt^ShiftSize Qd, Qm, ShiftImmLLI")
    text = text[:at] + "\n" + tables() + text[at:]

    for q, reg in ((1, "Q"), (0, "D")):
        # VQRSHL (register), replacing the immediate-table model.
        _, before, after = cut(text, ":vqrshl.^udt^ShiftSize %sd, %sm, ShiftImmLLI" % (reg, reg))
        new = register_shift("vqrshl", 5, q, False) + "\n" + register_shift("vqrshl", 5, q, True)
        text = before + new + after

        _, before, after = cut(text, ":vqshl.^udt^ShiftSize %sd, %sm, ShiftImmLLI" % (reg, reg))
        text = before + immediate_vqshl(q, False) + "\n" + immediate_vqshl(q, True) + after

        block, before, after = cut(text, ":vqshlu.^udt^ShiftSize %sd, %sm, ShiftImmLLI" % (reg, reg))
        head = block[: block.index("\n{\n")]
        head = head.replace("ShiftImmLLI & %sd" % reg, "ShiftImmLLI & vqsImmE & vqsImmW & %sd" % reg)
        assert "vqsImmW" in head
        text = before + head + "\n" + immediate_body(q, "lane_sext", "lane_sat_su") + after

        _, before, after = cut(text, ":vqshl.^udt^esize2021 %sd, %sm, %sn is" % (reg, reg, reg))
        new = register_shift("vqshl", 4, q, False) + "\n" + register_shift("vqshl", 4, q, True)
        text = before + new + after
    return text


def body_line(text, header, line):
    """Replace the statement that assigns the destination of constructor `header`."""
    block, before, after = cut(text, header)
    block, count = re.subn(r"\n\t([SDQ]d) = [^\n]*;(?=\n\}\n)", lambda m: "\n\t%s = %s;" % (m[1], line), block)
    assert count == 1, header
    return before + block + after


def vector_fixed_point(text):
    for reg in ("D", "Q"):
        for name, unsigned in (("s16", 0), ("u16", 1)):
            to_fixed = ":vcvt.%s.f16 %sd,%sm,fbits " % (name, reg, reg)
            to_float = ":vcvt.f16.%s %sd,%sm,fbits " % (name, reg, reg)
            for header, op, rounding in (
                (to_fixed, "FPToFixed", "$(FPRounding_ZERO)"),
                (to_float, "FixedToFP", "$(FPRounding_TIEEVEN)"),
            ):
                # One upstream header has a single space after `fbits`, others two.
                found = re.search("^" + re.escape(header.rstrip()) + r" +is", text, re.M)
                assert found, header
                header = text[found.start() : found.end()]
                value = "%s(%sm, 16:1, 16:1, fbits, %d:1, %s)" % (op, reg, unsigned, rounding)
                text = body_line(text, header, value)
                if reg == "Q" and op == "FixedToFP":
                    # Opcode 0b1100, as the D form: 0b0000 is VSHR.
                    block, before, after = cut(text, header)
                    block = block.replace("c0911=0 ", "c0911=6 ")
                    text = before + block + after
    return text


def vfp_fixed_point(text):
    zero, even = "$(FPRounding_ZERO)", "$(FPRounding_TIEEVEN)"
    # (types, destination, source, immediate, op, M, N, unsigned)
    half = []
    for name, size, unsigned in (("s16", 16, 0), ("u16", 16, 1), ("s32", 32, 0), ("u32", 32, 1)):
        half.append((".%s.f16" % name, "S", "fbits%d" % size, "FPToFixed", 16, size, unsigned, zero))
        half.append((".f16.%s" % name, "S", "fbits%d" % size, "FixedToFP", size, 16, unsigned, even))
    for types, reg, fbits, op, m, n, unsigned, rounding in half:
        header = ':vcvt^COND^"%s" %sd,%sd2,%s is' % (types, reg, reg, fbits)
        value = "%s(%sd2, %d:1, %d:1, %s, %d:1, %s)" % (op, reg, m, n, fbits, unsigned, rounding)
        text = body_line(text, header, value)
    for fp, reg in (("f32", "S"), ("f64", "D")):
        for size in (16, 32):
            header = ':vcvt^COND^".%s.u%d" %sd,%sd2,fbits%d is' % (fp, size, reg, reg, size)
            value = "VectorUnsignedFixedToFloat(%sd2,%d:1,fbits%d)" % (reg, size, size)
            text = body_line(text, header, value)
    return text


def vfp_int_to_half(text):
    for name, extend in (("s32", "sext"), ("u32", "zext")):
        header = ':vcvt^COND^".f16.%s" Sd,Sm ' % name
        block, before, after = cut(text, header)
        body = (
            "\t# int2float rounds to nearest (the default FPSCR.RMode); other modes are not modelled\n"
            "\tlocal intVal:8 = %s(Sm);\n"
            "\tlocal halfVal:2 = int2float(intVal);\n"
            "\tSd = zext(halfVal);\n}\n" % extend
        )
        head = block[: block.index("\tbuild Sm;\n") + len("\tbuild Sm;\n")]
        text = before + head + body + after
    return text


def v8_vector_fixed_point(text):
    """The ARMv8 copy of the half-precision Advanced SIMD forms: 16-bit lanes, not 32."""
    for width in ("32", "64"):
        for types in (".f16.s16", ".f16.u16", ".s16.f16", ".u16.f16"):
            header = 'vcvt_59_%s_dt: "%s"' % (width, types)
            start = text.index(header)
            end = text.index("}\n", start)
            block = text[start:end]
            assert re.search(r"(?:FixedToFP|FPToFixed)\([DQ]m, (32:1, 32:1|16:1, 16:1), ", block), header
            text = text[:start] + block.replace("32:1, 32:1, ", "16:1, 16:1, ") + text[end:]
    return text


def main(neon_path, v8_path):
    with open(neon_path, newline="") as f:
        neon = f.read()
    neon = saturating_shifts(neon)
    neon = vector_fixed_point(neon)
    neon = vfp_fixed_point(neon)
    neon = vfp_int_to_half(neon)
    with open(neon_path, "w", newline="") as f:
        f.write(neon)
    with open(v8_path, newline="") as f:
        v8 = f.read()
    v8 = v8_vector_fixed_point(v8)
    with open(v8_path, "w", newline="") as f:
        f.write(v8)


if __name__ == "__main__":
    main(*sys.argv[1:3])
