#!/usr/bin/env python3
"""Model Arm ARM FPProcessNaNs3 (sNaN priority) and inf*0 default NaN for
AArch64 scalar FMADD/FMSUB/FNMADD/FNMSUB and widening FMLAL/FMLAL2/FMLSL/FMLSL2.

Found by the native differential on an Apple M4 host (#1397).

Arm ARM (DDI 0487), FPMulAdd(addend, op1, op2, fpcr):
- FPProcessNaNs3 gives a signalling NaN in any operand priority over a quiet
  NaN, in the order: addend, element1, element2 (then quiet NaNs in the same
  order), returning the selected NaN with its quiet bit set (FPCR.DN = 0).
- When addend is a quiet NaN and element1 * element2 is infinity * zero, the
  result is the default NaN rather than addend.
- For widening FMLAL/FMLAL2/FMLSL/FMLSL2 (FP16 -> FP32 accumulate), signalling
  status of each FP16 element is checked on the raw 16-bit operand before
  widening, and FMLSL* negates element1 before FPMulAdd.

Usage: apply_aarch64_fpmuladd_nans3.py IN.sinc OUT.sinc   (IN is AARCH64neon.sinc)
It is idempotent.
"""
import re
import sys

MARK = "# Fission: FPMulAdd with Arm ARM FPProcessNaNs3"

SCALAR_SIZES = {
    # reg: (bytes, zext, quiet_mask, inf_bits, abs_mask, default_nan)
    "FPR64": (
        8,
        "zd",
        "0x0008000000000000",
        "0x7ff0000000000000",
        "0x7fffffffffffffff",
        "0x7ff8000000000000",
    ),
    "FPR32": (4, "zs", "0x00400000", "0x7f800000", "0x7fffffff", "0x7fc00000"),
    "FPR16": (2, "zh", "0x0200", "0x7c00", "0x7fff", "0x7e00"),
}

SCALAR_OPS = {
    # op: (negate_addend, negate_op1)
    "fmadd": (False, False),
    "fmsub": (False, True),
    "fnmadd": (True, True),
    "fnmsub": (True, False),
}


def scalar_body(op: str, reg: str) -> str:
    n, zext, fq, finf, fabs_mask, def_nan = SCALAR_SIZES[reg]
    neg_a, neg_b = SCALAR_OPS[op]
    init_a = f"(f- Ra_{reg})" if neg_a else f"Ra_{reg}"
    init_b = f"(f- Rn_{reg})" if neg_b else f"Rn_{reg}"
    lines = [
        "{",
        f"\t{MARK}",
        f"\tlocal fa:{n} = {init_a};",
        f"\tlocal fb:{n} = {init_b};",
        f"\tlocal fc:{n} = Rm_{reg};",
        f"\tlocal fq:{n} = {fq};",
        f"\tlocal fr:{n} = 0;",
        "\tif (nan(fa) || nan(fb) || nan(fc)) goto <fp_nan>;",
        "\tfr = fa f+ (fb f* fc);",
        "\tgoto <fp_done>;",
        "<fp_nan>",
        "\t# FPProcessNaNs3: signalling addend, op1, op2 first",
        "\tfr = fa;",
        "\tif (nan(fa) && ((fa & fq) == 0)) goto <fp_quiet>;",
        "\tfr = fb;",
        "\tif (nan(fb) && ((fb & fq) == 0)) goto <fp_quiet>;",
        "\tfr = fc;",
        "\tif (nan(fc) && ((fc & fq) == 0)) goto <fp_quiet>;",
        "\t# Quiet addend with inf * 0 product raises Invalid -> default NaN",
        f"\tlocal fb_abs:{n} = fb & {fabs_mask};",
        f"\tlocal fc_abs:{n} = fc & {fabs_mask};",
        f"\tif (nan(fa) && (((fb_abs == {finf}) && (fc_abs == 0)) || ((fb_abs == 0) && (fc_abs == {finf})))) goto <fp_defnan>;",
        "\tfr = fa;",
        "\tif (nan(fa)) goto <fp_quiet>;",
        "\tfr = fb;",
        "\tif (nan(fb)) goto <fp_quiet>;",
        "\tfr = fc;",
        "<fp_quiet>",
        "\tfr = fr | fq;",
        "\tgoto <fp_done>;",
        "<fp_defnan>",
        f"\tfr = {def_nan};",
        "<fp_done>",
        f"\tRd_{reg} = fr;",
        f"\tzext_{zext}(Zd); # zero upper bytes of Zd",
        "}",
    ]
    return "\n".join(lines) + "\n"


WIDE_CTOR = re.compile(
    r"^(?P<head>:(?:fmlal2?|fmlsl2?) [^\n]*\n)(?P<pat>is [^\n]*\n)\{\n(?P<body>.*?)\n\}\n",
    re.M | re.S,
)
TMP_MUL = re.compile(
    r"^\tTMP\w+\[\d+,32\] = (?P<a>[^;]+?) f\* (?P<b>[^;]+?);$"
)
RD_ACC = re.compile(
    r"^\t(?P<dst>Rd_\S+\[\d+,32\]) = (?P=dst) f\+ TMP\w+\[\d+,32\];$"
)
F16_SRC = re.compile(r"float2float\((?P<src>[^)]+)\)")


def unwrap_f16_expr(expr: str) -> tuple[str, bool]:
    expr = expr.strip()
    if expr.startswith("(f- ") and expr.endswith(")"):
        m = F16_SRC.fullmatch(expr[4:-1].strip())
        assert m, expr
        return m.group("src"), True
    m = F16_SRC.fullmatch(expr)
    assert m, expr
    return m.group("src"), False


def patch_widening(m: re.Match) -> str:
    head, pat, body = m.group("head"), m.group("pat"), m.group("body")
    if MARK in body:
        return m.group(0)

    prelude = []
    lane_muls = []
    lane_accs = []
    zext_line = None

    for line in body.split("\n"):
        mm = TMP_MUL.match(line)
        if mm:
            lane_muls.append((mm.group("a"), mm.group("b")))
            continue
        am = RD_ACC.match(line)
        if am:
            lane_accs.append(am.group("dst"))
            continue
        if line.lstrip().startswith("zext_"):
            zext_line = line
            continue
        if (
            line.lstrip().startswith("# Fission: FPMulAdd")
            or line.lstrip().startswith("# simd resize ")
            or line.lstrip().startswith("# simd infix ")
        ):
            continue
        prelude.append(line)

    assert len(lane_muls) in (2, 4) and len(lane_muls) == len(lane_accs), (head, len(lane_muls), len(lane_accs))
    assert zext_line is not None, head
    lanes = len(lane_muls)

    out = ["{", f"\t{MARK}"]
    out.extend(prelude)
    out.extend(
        [
            "\tlocal fp_h1:2 = 0;",
            "\tlocal fp_h2:2 = 0;",
            "\tlocal fa:4 = 0;",
            "\tlocal fb:4 = 0;",
            "\tlocal fc:4 = 0;",
            "\tlocal fb_abs:4 = 0;",
            "\tlocal fc_abs:4 = 0;",
            "\tlocal fr:4 = 0;",
        ]
    )
    for i in range(lanes):
        src1, neg1 = unwrap_f16_expr(lane_muls[i][0])
        src2, neg2 = unwrap_f16_expr(lane_muls[i][1])
        assert not neg2, lane_muls[i]
        fb_init = "(f- float2float(fp_h1))" if neg1 else "float2float(fp_h1)"
        out.extend(
            [
                f"\tfp_h1 = {src1};",
                f"\tfp_h2 = {src2};",
                f"\tfa = {lane_accs[i]};",
                f"\tfb = {fb_init};",
                "\tfc = float2float(fp_h2);",
                f"\tif (nan(fa) || nan(fp_h1) || nan(fp_h2)) goto <fp_nan_{i}>;",
                "\tfr = fa f+ (fb f* fc);",
                f"\tgoto <fp_done_{i}>;",
                f"<fp_nan_{i}>",
                "\tfr = fa;",
                f"\tif (nan(fa) && ((fa & 0x00400000) == 0)) goto <fp_quiet_{i}>;",
                "\tfr = fb;",
                f"\tif (nan(fp_h1) && ((fp_h1 & 0x0200) == 0)) goto <fp_quiet_{i}>;",
                "\tfr = fc;",
                f"\tif (nan(fp_h2) && ((fp_h2 & 0x0200) == 0)) goto <fp_quiet_{i}>;",
                "\tfb_abs = fb & 0x7fffffff;",
                "\tfc_abs = fc & 0x7fffffff;",
                f"\tif (nan(fa) && (((fb_abs == 0x7f800000) && (fc_abs == 0)) || ((fb_abs == 0) && (fc_abs == 0x7f800000)))) goto <fp_defnan_{i}>;",
                "\tfr = fa;",
                f"\tif (nan(fa)) goto <fp_quiet_{i}>;",
                "\tfr = fb;",
                f"\tif (nan(fp_h1)) goto <fp_quiet_{i}>;",
                "\tfr = fc;",
                f"<fp_quiet_{i}>",
                "\tfr = fr | 0x00400000;",
                f"\tgoto <fp_done_{i}>;",
                f"<fp_defnan_{i}>",
                "\tfr = 0x7fc00000;",
                f"<fp_done_{i}>",
                f"\tlocal res_{i}:4 = fr;",
            ]
        )
    for i in range(lanes):
        out.append(f"\t{lane_accs[i]} = res_{i};")
    out.append(zext_line)
    out.append("}")
    return head + pat + "\n".join(out) + "\n"


def main() -> None:
    src, dst = sys.argv[1:3]
    text = open(src).read()

    scalar_count = 0
    for op in SCALAR_OPS:
        for reg in SCALAR_SIZES:
            head = f":{op} Rd_{reg}, Rn_{reg}, Rm_{reg}, Ra_{reg}\n"
            ctor = re.compile(
                "^" + re.escape(head) + r"(is [^\n]*& Zd\n)\{\n(.*?)\n\}\n",
                re.M | re.S,
            )
            found = list(ctor.finditer(text))
            assert len(found) == 1, (op, reg, len(found))
            m = found[0]
            scalar_count += 1
            if MARK not in m.group(2):
                text = (
                    text[: m.start()]
                    + head
                    + m.group(1)
                    + scalar_body(op, reg)
                    + text[m.end() :]
                )
    assert scalar_count == 12, scalar_count

    text, wide_count = WIDE_CTOR.subn(patch_widening, text)
    assert wide_count == 16, wide_count

    open(dst, "w").write(text)
    print(f"applied (scalar={scalar_count}, widening={wide_count})")


if __name__ == "__main__":
    main()
