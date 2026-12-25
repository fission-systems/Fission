#!/usr/bin/env python3
"""Pass AArch64 Advanced SIMD userops the operands the instruction reads.

A userop has no p-code body, so a constructor that passes it the wrong
operands, calls the wrong one or writes the wrong register states the wrong
instruction, and no later stage can tell. Each edit follows the instruction's
operation in the Arm ARM (C7.2), checked against `qemu-aarch64`:

- accumulating forms read `Vd`: SDOT, UDOT, FCMLA, BFDOT and UQRSHRN2;
- the by-element SUDOT, USDOT and BFDOT forms passed a subtable with no
  export and did not decode to p-code; they pass the 4-byte element group,
  and FCMLA passes the complex pair (not one lane);
- the Q=0 BFDOT, SUDOT and USDOT forms write 64 bits, not 128;
- FCMLA passes its arrangement's lane size, URHADD .2S passes 4;
- UQRSHRN2 .2D, SQRSHRN .8B, SMAXP .16B and FMAXP .2D call their own
  userop, not the low-half, element-wise or FMAXNMV one;
- SRHADD writes `Vd`, not `Vn`; half-precision FRSQRTS reads `Vm`;
- the scalar SQSHRN and SQSHRUN forms read `Vn`, not `Vd`;
- scalar URSHR takes the 64-bit shift immediate.

The destinations these writes leave partly unchanged are zeroed by
apply_aarch64_userop_dest_zero_extend.py, which runs after.

Usage: apply_aarch64_neon_operands.py IN.sinc OUT.sinc   (IN is
AARCH64neon.sinc). It is idempotent.
"""
import sys


def blocks(text):
    """header line -> (start, end) offsets of each constructor."""
    found = {}
    start = None
    header = None
    offset = 0
    for line in text.splitlines(keepends=True):
        if line.startswith(":"):
            start, header = offset, line.rstrip("\n")
        offset += len(line)
        if start is not None and line.rstrip("\n") == "}":
            found.setdefault(header, []).append((start, offset))
            start = None
    return found


def edit(text, header, replacements, new_header=None):
    """Apply (old, new) pairs inside the one constructor headed `header`."""
    found = blocks(text)
    key = header if header in found else new_header
    spans = found.get(key, [])
    if len(spans) != 1:
        sys.exit(f"{header!r}: {len(spans)} constructors")
    start, end = spans[0]
    block = text[start:end]
    if new_header is not None and key == header:
        block = block.replace(header, new_header, 1)
    for old, new in replacements:
        if new in block:
            continue
        if block.count(old) != 1:
            sys.exit(f"{header!r}: {old!r} occurs {block.count(old)} times")
        block = block.replace(old, new)
    return text[:start] + block + text[end:]


def dot_products(text):
    for name in ("sdot", "udot"):
        for d, n, lanes in (("VPR64.2S", "VPR64.8B", "8B"), ("VPR128.4S", "VPR128.16B", "16B")):
            call = f"NEON_{name}("
            text = edit(
                text,
                f":{name} Rd_{d}, Rn_{n}, Re_VPR128.B.vIndex",
                [(f"{call}Rn_{n}, tmp1", f"{call}Rd_{d}, Rn_{n}, tmp1")],
            )
            text = edit(
                text,
                f":{name} Rd_{d}, Rn_{n}, Rm_{n}",
                [(f"{call}Rn_{n}, Rm_{n}", f"{call}Rd_{d}, Rn_{n}, Rm_{n}")],
            )

    # SUDOT and USDOT by element: the index picks a 4-byte group, H:L, as in
    # SDOT. The .2S form is Q=0.
    for name in ("sudot", "usdot"):
        for d, n, new_d, new_n in (
            ("VPR128.2S", "VPR128.8B", "VPR64.2S", "VPR64.8B"),
            ("VPR128.4S", "VPR128.16B", "VPR128.4S", "VPR128.16B"),
        ):
            old_header = f":{name} Rd_{d}, Rn_{n}, Re_VPR128.H.vIndexHL"
            text = edit(
                text,
                old_header,
                [
                    (
                        f"& Re_VPR128.H.vIndexHL & b_1215=0b1111 & b_1010=0b0 & Rn_{n} & Rd_{d}\n",
                        f"& Re_VPR128.B.vIndex & Re_VPR128.S & vIndex & b_1215=0b1111 & b_1010=0b0 & Rn_{new_n} & Rd_{new_d} & Zd\n",
                    ),
                    (
                        f"\tRd_{d} = NEON_{name}(Rd_{d}, Rn_{n}, Re_VPR128.H.vIndexHL);",
                        "\tlocal tmp1:4 = SIMD_PIECE(Re_VPR128.S, vIndex:1);\n"
                        f"\tRd_{new_d} = NEON_{name}(Rd_{new_d}, Rn_{new_n}, tmp1);",
                    ),
                ],
                new_header=f":{name} Rd_{new_d}, Rn_{new_n}, Re_VPR128.B.vIndex",
            )

    # USDOT (vector), .2S: Q=0 reads and writes 64 bits.
    text = edit(
        text,
        ":usdot Rd_VPR128.2S, Rn_VPR128.8B, Rm_VPR128.8B",
        [
            ("Rm_VPR128.8B & b_1015", "Rm_VPR64.8B & b_1015"),
            ("Rn_VPR128.8B & Rd_VPR128.2S\n", "Rn_VPR64.8B & Rd_VPR64.2S & Zd\n"),
            (
                "Rd_VPR128.2S = NEON_usdot(Rd_VPR128.2S, Rn_VPR128.8B, Rm_VPR128.8B);",
                "Rd_VPR64.2S = NEON_usdot(Rd_VPR64.2S, Rn_VPR64.8B, Rm_VPR64.8B);",
            ),
        ],
        new_header=":usdot Rd_VPR64.2S, Rn_VPR64.8B, Rm_VPR64.8B",
    )

    # BFDOT (vector): .2S is Q=0, both read Vd.
    text = edit(
        text,
        ":bfdot Rd_VPR128.2S, Rn_VPR128.4H, Rm_VPR128.4H",
        [
            ("Rm_VPR128.4H & b_1015", "Rm_VPR64.4H & b_1015"),
            ("Rn_VPR128.4H & Rd_VPR128.2S\n", "Rn_VPR64.4H & Rd_VPR64.2S & Zd\n"),
            (
                "Rd_VPR128.2S = NEON_bfdot(Rn_VPR128.4H, Rm_VPR128.4H);",
                "Rd_VPR64.2S = NEON_bfdot(Rd_VPR64.2S, Rn_VPR64.4H, Rm_VPR64.4H);",
            ),
        ],
        new_header=":bfdot Rd_VPR64.2S, Rn_VPR64.4H, Rm_VPR64.4H",
    )
    text = edit(
        text,
        ":bfdot Rd_VPR128.4S, Rn_VPR128.8H, Rm_VPR128.8H",
        [
            (
                "NEON_bfdot(Rn_VPR128.8H, Rm_VPR128.8H)",
                "NEON_bfdot(Rd_VPR128.4S, Rn_VPR128.8H, Rm_VPR128.8H)",
            )
        ],
    )

    # BFDOT (by element): the element is a pair of halves, H:L.
    for old_header, new_header, old_d, old_n, d, n in (
        (
            ":bfdot Rd_VPR128.2S, Rn_VPR128.4H, , Re_VPR128.H.vIndexHL",
            ":bfdot Rd_VPR64.2S, Rn_VPR64.4H, Re_VPR128.H.vIndexHL",
            "VPR128.2S",
            "VPR128.4H",
            "VPR64.2S",
            "VPR64.4H",
        ),
        (
            ":bfdot Rd_VPR128.4S, Rn_VPR128.8H, Re_VPR128.H.vIndexHL",
            ":bfdot Rd_VPR128.4S, Rn_VPR128.8H, Re_VPR128.H.vIndexHL",
            "VPR128.4S",
            "VPR128.8H",
            "VPR128.4S",
            "VPR128.8H",
        ),
    ):
        text = edit(
            text,
            old_header,
            [
                (
                    f"& Re_VPR128.H.vIndexHL & b_1215=0b1111 & b_1010=0b0 & Rn_{old_n} & Rd_{old_d}\n",
                    f"& Re_VPR128.H.vIndexHL & Re_VPR128.S & vIndexHL & b_1215=0b1111 & b_1010=0b0 & Rn_{n} & Rd_{d} & Zd\n",
                ),
                (
                    f"\tRd_{old_d} = NEON_bfdot(Rn_{old_n}, Re_VPR128.H.vIndexHL);",
                    "\tlocal tmp1:4 = SIMD_PIECE(Re_VPR128.S, vIndexHL:1);\n"
                    f"\tRd_{d} = NEON_bfdot(Rd_{d}, Rn_{n}, tmp1);",
                ),
            ],
            new_header=new_header,
        )
    return text


def fcmla(text):
    for d, lane in (("VPR64.4H", 2), ("VPR128.8H", 2), ("VPR64.2S", 4), ("VPR128.4S", 4), ("VPR128.2D", 8)):
        m = d.replace("VPR", "Rm_VPR")
        n = f"Rn_{d}"
        text = edit(
            text,
            f":fcmla Rd_{d}, {n}, {m}, fcmla_rotate",
            [
                (
                    f"NEON_fcmla({n}, {m}, fcmla_rotate, 4:1)",
                    f"NEON_fcmla(Rd_{d}, {n}, {m}, fcmla_rotate, {lane}:1)",
                )
            ],
        )
    # By element: the indexed element is a complex pair of lanes.
    for d in ("VPR64.4H", "VPR128.8H"):
        text = edit(
            text,
            f":fcmla Rd_{d}, Rn_{d}, Re_VPR128.H.vIndexHL, fcmla_rotate",
            [
                ("& Re_VPR128.H & vIndexHL & Zd", "& Re_VPR128.S & vIndexHL & Zd"),
                (
                    "local tmp1:2 = SIMD_PIECE(Re_VPR128.H, vIndexHL:1);",
                    "local tmp1:4 = SIMD_PIECE(Re_VPR128.S, vIndexHL:1);",
                ),
                (
                    f"NEON_fcmla(Rn_{d}, tmp1, fcmla_rotate, 2:1)",
                    f"NEON_fcmla(Rd_{d}, Rn_{d}, tmp1, fcmla_rotate, 2:1)",
                ),
            ],
        )
    text = edit(
        text,
        ":fcmla Rd_VPR128.4S, Rn_VPR128.4S, Re_VPR128.S.vIndex, fcmla_rotate",
        [
            (
                "& Re_VPR128.S.vIndex & Re_VPR128.S & vIndex & Zd",
                "& Re_VPR128.S & Re_VPR128.D & vIndexHL & Zd",
            ),
            (
                "local tmp1:4 = SIMD_PIECE(Re_VPR128.S, vIndex:1);",
                "local tmp1:8 = SIMD_PIECE(Re_VPR128.D, vIndexHL:1);",
            ),
            (
                "NEON_fcmla(Rn_VPR128.4S, tmp1, fcmla_rotate, 4:1)",
                "NEON_fcmla(Rd_VPR128.4S, Rn_VPR128.4S, tmp1, fcmla_rotate, 4:1)",
            ),
        ],
        new_header=':fcmla Rd_VPR128.4S, Rn_VPR128.4S, Re_VPR128.S^"["^vIndexHL^"]", fcmla_rotate',
    )
    return text


def narrowing_and_pairwise(text):
    for d, imm, lane in (("VPR128.16B", "Imm_shr_imm8", "2:1"), ("VPR128.8H", "Imm_shr_imm16", "4:1")):
        n = {"VPR128.16B": "Rn_VPR128.8H", "VPR128.8H": "Rn_VPR128.4S"}[d]
        text = edit(
            text,
            f":uqrshrn2 Rd_{d}, {n}, {imm}",
            [(f"NEON_uqrshrn2({n}, ", f"NEON_uqrshrn2(Rd_{d}, {n}, ")],
        )
    text = edit(
        text,
        ":uqrshrn2 Rd_VPR128.4S, Rn_VPR128.2D, Imm_shr_imm32",
        [("NEON_uqrshrn(Rn_VPR128.2D, ", "NEON_uqrshrn2(Rd_VPR128.4S, Rn_VPR128.2D, ")],
    )
    text = edit(
        text,
        ":sqrshrn Rd_VPR64.8B, Rn_VPR128.8H, Imm_shr_imm8",
        [("NEON_sqrshrn2(", "NEON_sqrshrn(")],
    )
    for name in ("sqshrn", "sqshrun"):
        for d, src, imm in (
            ("FPR8", "FPR16", "Imm_shr_imm8"),
            ("FPR16", "FPR32", "Imm_shr_imm16"),
            ("FPR32", "FPR64", "Imm_shr_imm32"),
        ):
            text = edit(
                text,
                f":{name} Rd_{d}, Rd_{src}, {imm}",
                [
                    (f"Rd_{d} & Rd_{src} & {imm}", f"Rd_{d} & Rn_{src} & {imm}"),
                    (f"NEON_{name}(Rd_{d}, Rd_{src}, ", f"NEON_{name}(Rd_{d}, Rn_{src}, "),
                ],
                new_header=f":{name} Rd_{d}, Rn_{src}, {imm}",
            )
    text = edit(
        text,
        ":urshr Rd_FPR64, Rn_FPR64, Imm_shr_imm32",
        [
            ("& Imm_shr_imm32 & Zd", "& Imm_shr_imm64 & Zd"),
            ("NEON_urshr(Rn_FPR64, Imm_shr_imm32:1)", "NEON_urshr(Rn_FPR64, Imm_shr_imm64:1)"),
        ],
        new_header=":urshr Rd_FPR64, Rn_FPR64, Imm_shr_imm64",
    )
    text = edit(
        text,
        ":smaxp Rd_VPR128.16B, Rn_VPR128.16B, Rm_VPR128.16B",
        [("NEON_smax(", "NEON_smaxp(")],
    )
    for d in ("VPR64.8B", "VPR128.16B", "VPR64.4H", "VPR128.8H", "VPR64.2S", "VPR128.4S"):
        n, m = f"Rn_{d}", f"Rm_{d}"
        text = edit(
            text,
            f":srhadd Rd_{d}, {n}, {m}",
            [(f"\t{n} = NEON_srhadd(", f"\tRd_{d} = NEON_srhadd(")],
        )
    text = edit(
        text,
        ":urhadd Rd_VPR64.2S, Rn_VPR64.2S, Rm_VPR64.2S",
        [("Rm_VPR64.2S, 2:1)", "Rm_VPR64.2S, 4:1)")],
    )
    text = edit(
        text,
        ":frsqrts Rd_FPR16, Rn_FPR16, Rm_FPR16",
        [("NEON_frsqrts(Rn_FPR16);", "NEON_frsqrts(Rn_FPR16, Rm_FPR16);")],
    )
    text = edit(
        text,
        ":fmaxp Rd_FPR64, Rn_VPR128.2D",
        [("NEON_fmaxnmv(", "NEON_fmaxp(")],
    )
    return text


def main():
    src, dst = sys.argv[1], sys.argv[2]
    with open(src, encoding="utf-8") as f:
        text = f.read()
    text = narrowing_and_pairwise(fcmla(dot_products(text)))
    with open(dst, "w", encoding="utf-8") as f:
        f.write(text)


if __name__ == "__main__":
    main()
