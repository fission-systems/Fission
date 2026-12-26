#!/usr/bin/env python3
"""Zero the rest of the register after AArch64 narrow destinations.

Arm ARM: `V[d, width] = value` stores `ZeroExtend(value, MaxVL)` into Z[d],
and `X[d, 32] = value` zero-extends into X[d]. Plain p-code forms of the spec
do this; the constructors below wrote only the named width, so the old upper
bits survived in the lift:

- NEON and SVE userop forms with a B, H, S, D or 64-bit vector destination
  (CLS, REV64, FMAX, UADDLV, SQSHRN, ANDV, UADDV, LASTA, ...);
- the SVE scalar forms writing a W register (CLASTA, LASTB, UQINCB, ...);
- the FEAT_CSSC W forms (ABS, CNT, SMAX, UMIN, ...).

128-bit destinations are not touched: their SVE bits are a separate,
ISA-wide gap that plain forms share.

SQRDMLAH and SQRDMLSH name their destination through a subtable that writes
the whole V register for every width, so one constructor covers several
destination widths. Each is split, on the size field for the scalar forms
and on Q for the vector forms, to zero what that width leaves.

Usage: apply_aarch64_userop_dest_zero_extend.py FILE...   (AARCH64neon.sinc,
AARCH64sve.sinc and AARCH64base.sinc; run after the other AArch64 edits)
It is idempotent.
"""
import re
import sys

VECTOR = {"FPR8": "zext_zb", "FPR16": "zext_zh", "FPR32": "zext_zs", "FPR64": "zext_zd", "VPR64": "zext_zd"}
VECTOR_WRITE = re.compile(r"^\s*Rd_(FPR8|FPR16|FPR32|FPR64|VPR64)(?:\.\w+)?\s*=\s*(?:NEON|SVE)_\w+\(")
W_WRITE = re.compile(r"^\s*Rd_GPR32\s*=")


def require(pattern, symbol):
    """`pattern` constraining `symbol`, so the body may name it."""
    if re.search(rf"& {symbol}\b", pattern):
        return pattern
    return pattern.rstrip("\n") + f" & {symbol}\n"


def extend(pattern, body):
    text = "".join(body)
    for line in body:
        vector = VECTOR_WRITE.match(line)
        if vector:
            macro = VECTOR[vector.group(1)]
            if f"{macro}(Zd)" in text:
                return pattern, body
            return require(pattern, "Zd"), body + [f"\t{macro}(Zd);\n"]
    if any(W_WRITE.match(line) for line in body) and "Rd_GPR64" not in text:
        return require(pattern, "Rd_GPR64"), body + ["\tzext_rs(Rd_GPR64);\n"]
    return pattern, body


SPLIT = ":sqrdml^sqrdml_subop sqrdml_vd, "


def split(pattern, body):
    """The (pattern, body) pairs that replace one SQRDMLAH/SQRDMLSH
    constructor, or None when it is already split."""
    if re.search(r"& (b_2223=0b|b_30=)", pattern):
        return None
    base = pattern.rstrip("\n")
    if re.search(r"\bb_31=0\b", pattern):
        widths = (("b_30=0", "zext_zd"), ("b_30=1", None))
    else:
        widths = (("b_2223=0b01", "zext_zh"), ("b_2223=0b10", "zext_zs"))
    return [
        (f"{base} & {bits}\n", body + ([f"\t{macro}(Zd);\n"] if macro else []))
        for bits, macro in widths
    ]


def rewrite_all(text):
    out, lines, i = [], text.splitlines(keepends=True), 0
    while i < len(lines):
        if not lines[i].startswith(":"):
            out.append(lines[i])
            i += 1
            continue
        brace = next((j for j in range(i + 1, len(lines)) if lines[j].rstrip() == "{"), None)
        end = None
        if brace is not None:
            end = next((j for j in range(brace + 1, len(lines)) if lines[j].rstrip() == "}"), None)
        # `:name ... unimpl` and one-line constructors have no body to edit.
        if end is None or any(lines[j].startswith(":") for j in range(i + 1, end)):
            out.append(lines[i])
            i += 1
            continue
        pattern = "".join(lines[i + 1 : brace])
        body = lines[brace + 1 : end]
        parts = split(pattern, body) if lines[i].startswith(SPLIT) else None
        if parts is None:
            parts = [extend(pattern, body)]
        for n, (pattern, body) in enumerate(parts):
            if n:
                out.append("\n")
            out.append(lines[i])
            out.append(pattern)
            out.append(lines[brace])
            out.extend(body)
            out.append(lines[end])
        i = end + 1
    return "".join(out)


def main():
    for path in sys.argv[1:]:
        with open(path, encoding="utf-8") as f:
            text = f.read()
        with open(path, "w", encoding="utf-8") as f:
            f.write(rewrite_all(text))


if __name__ == "__main__":
    main()
