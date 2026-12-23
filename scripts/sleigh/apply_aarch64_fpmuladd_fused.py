#!/usr/bin/env python3
"""Replace two-rounding AArch64 FMA / FMLA / FMLS lifts with fused NEON_fpmuladd / NEON_fpmulsub.

Found by the native differential (an Apple M4 host) at the nightly case count
(fission-systems/Fission#1072):

1. Scalar FMADD, FMSUB, FNMADD, FNMSUB (H, S, D; 12 constructors):
   These already perform FPNeg operand preparation and Arm ARM FPProcessNaNs3
   before computing the result, but evaluated `fr = fa f+ (fb f* fc)` with two
   IEEE roundings. Replace that statement with `fr = NEON_fpmuladd(fa, fb, fc);`
   so there is a single rounding with no intermediate overflow/underflow.

2. Vector and by-element FMLA / FMLS (H, S, D scalar/4H/8H/2S/4S/2D; 26 constructors):
   Upstream evaluates per-lane `f*` followed by `f+`/`f-`, rounding twice, lacks
   `FPProcessNaNs3` semantics on vector/element forms, used 32-bit lanes on
   vector `.4H`/`.8H` FMLA/FMLS, and used `Rd` instead of `Rm` in vector `.2D`
   FMLS. Replace the arithmetic with `NEON_fpmuladd` / `NEON_fpmulsub` (which
   applies `FPNeg` to op1, `FPProcessNaNs3`, and fused `mul_add` per lane).

Usage: apply_aarch64_fpmuladd_fused.py IN.sinc OUT.sinc (IN is AARCH64neon.sinc).
It is idempotent.
"""
import re
import sys

MARK = "# Fission: fused single-rounding NEON_fpmuladd/NEON_fpmulsub (#1072)"

SCALAR_FMA_CTOR = re.compile(
    r"^(?P<head>:fn?m(?:add|sub) Rd_FPR(?:16|32|64), [^\n]*\nis [^\n]*\n)"
    r"\{\n(?P<body>(?:(?!\}\n)[^\n]*\n)*?)\}\n",
    re.M,
)

FMLA_FMLS_CTOR = re.compile(
    r"^(?P<head>:(?P<op>fml[as]) (?P<rd>Rd_(?:FPR(?:16|32|64)|VPR(?:64|128)\.(?:2D|2S|4S|4H|8H))), "
    r"(?P<rn>Rn_(?:FPR(?:16|32|64)|VPR(?:64|128)\.(?:2D|2S|4S|4H|8H))), "
    r"(?P<third>(?:Rm_VPR(?:64|128)\.(?:2D|2S|4S|4H|8H)|Re_VPR128(?:Lo)?\.[HSD]\.vIndex(?:HLM)?))\n"
    r"is [^\n]*\n)\{\n(?P<body>(?:(?!\}\n)[^\n]*\n)*?)\}\n",
    re.M,
)


def esize_for_operand(operand: str) -> int:
    for suffix, sz in (("16", 2), (".H", 2), ("4H", 2), ("8H", 2), ("32", 4), (".S", 4), ("2S", 4), ("4S", 4), ("64", 8), (".D", 8), ("2D", 8)):
        if suffix in operand:
            return sz
    raise AssertionError(f"unexpected operand width: {operand}")


def patch_scalar_fma(src: str) -> tuple[str, int]:
    seen = 0

    def repl(m: re.Match[str]) -> str:
        nonlocal seen
        seen += 1
        body = m.group("body")
        if "NEON_fpmuladd(" in body:
            return m.group(0)
        old = "\tfr = fa f+ (fb f* fc);\n"
        new = f"\t{MARK}\n\tfr = NEON_fpmuladd(fa, fb, fc);\n"
        assert body.count(old) == 1, f"expected 1 `{old.strip()}` in:\n{m.group(0)}"
        return m.group("head") + "{\n" + body.replace(old, new, 1) + "}\n"

    out = SCALAR_FMA_CTOR.sub(repl, src)
    assert seen == 12, f"expected 12 scalar FMA constructors, saw {seen}"
    return out, seen


def patch_fmla_fmls(src: str) -> tuple[str, int]:
    seen = 0

    def repl(m: re.Match[str]) -> str:
        nonlocal seen
        seen += 1
        op = m.group("op")
        rd = m.group("rd")
        rn = m.group("rn")
        third = m.group("third")
        body = m.group("body")
        if MARK in body:
            return m.group(0)

        userop = "NEON_fpmuladd" if op == "fmla" else "NEON_fpmulsub"
        esize = esize_for_operand(rd)
        lines = body.splitlines()
        zext_lines = [line for line in lines if line.strip().startswith("zext_")]
        assert len(zext_lines) == 1, f"expected 1 zext line in:\n{m.group(0)}"
        zext_line = zext_lines[0]

        if third.startswith("Re_VPR"):
            elem_lines = [
                line
                for line in lines
                if line.strip().startswith("# simd element") or line.strip().startswith("local tmp1:")
            ]
            assert len(elem_lines) == 2, f"expected `# simd element` + `local tmp1:` in:\n{m.group(0)}"
            if rd.startswith("Rd_FPR"):
                call = f"\t{rd} = {userop}({rd}, {rn}, tmp1);"
            else:
                call = f"\t{rd} = {userop}({rd}, {rn}, tmp1, {esize}:1);"
            new_body = "\n".join([*elem_lines, f"\t{MARK}", call, zext_line]) + "\n"
        else:
            call = f"\t{rd} = {userop}({rd}, {rn}, {third}, {esize}:1);"
            new_body = "\n".join([f"\t{MARK}", call, zext_line]) + "\n"

        return m.group("head") + "{\n" + new_body + "}\n"

    out = FMLA_FMLS_CTOR.sub(repl, src)
    assert seen == 26, f"expected 26 FMLA/FMLS constructors, saw {seen}"
    return out, seen


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(f"usage: {sys.argv[0]} IN.sinc OUT.sinc")
    with open(sys.argv[1], "r", encoding="utf-8") as f:
        src = f.read()
    out, n_scalar = patch_scalar_fma(src)
    out, n_vec = patch_fmla_fmls(out)
    with open(sys.argv[2], "w", encoding="utf-8") as f:
        f.write(out)
    print(f"Patched {n_scalar} scalar FMA + {n_vec} FMLA/FMLS constructors cleanly.")


if __name__ == "__main__":
    main()
