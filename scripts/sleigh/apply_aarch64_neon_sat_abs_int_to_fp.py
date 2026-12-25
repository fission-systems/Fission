#!/usr/bin/env python3
"""Fix AArch64 SQABS and the operands of the SIMD&FP-source SCVTF/UCVTF.

SQABS lifted to the wrapping `MP_INT_ABS` user op, so `INT_MIN` stayed
`INT_MIN`. Arm ARM SQABS: `element = abs(SInt(x))` then `SignedSatQ`.
FPSR.QC is not modelled.

- A vector form calls `NEON_sqabs(Vn, lane size)` on the whole arrangement.
  It is one operation on one register, not a part write per lane: the
  decompiler does not put lane writes back together, so it lost the value.
- A scalar form is plain p-code: `m = (x ^ s) - s` (s the sign spread of x)
  and `m + (m s>> bits-1)`, which maps `INT_MIN` to `INT_MAX` and leaves
  every other value alone.

SCVTF and UCVTF from a SIMD&FP register stay user ops for the same reason;
their operands were wrong:

- the fixed-point 4H and 8H forms read the shift with the 32-bit immediate
  table and passed fbits + 16; they use the 16-bit table;
- the fixed-point UCVTF forms passed fbits as one byte, the size of the lane
  size constant, so `ucvtf d0, d1, #2` read like a conversion of 2-byte
  lanes. fbits is 4 bytes, as for SCVTF.

Checked lane by lane against `qemu-aarch64`
(crates/fission-emulator/tests/integration/aarch64_isa_semantics.rs).

Usage: apply_aarch64_neon_sat_abs_int_to_fp.py NEON.sinc INSTRUCTIONS.sinc
It is idempotent.
"""
import re
import sys

MARK = "# Fission: SatQ"
DEFINE = "define pcodeop NEON_sqabs;\n"
# Anchor: the NEON user ops are declared in name order.
ANCHOR = "define pcodeop NEON_sqadd;\n"

ZEXT = {"FPR8": "zext_zb", "FPR16": "zext_zh", "FPR32": "zext_zs", "FPR64": "zext_zd"}


def scalar_sqabs(dest, src, bits):
    size = bits // 8
    return [
        f"\tlocal ax:{size} = {src};\n",
        f"\tlocal as:{size} = ax s>> {bits - 1};\n",
        f"\tlocal am:{size} = (ax ^ as) - as;\n",
        f"\t{dest} = am + (am s>> {bits - 1});\n",
    ]


def sqabs(header, pattern, body):
    """The new (pattern, body) of one SQABS constructor."""
    dest, src = [o.strip() for o in header.split(None, 1)[1].split(",")]
    vector = re.match(r"Rd_VPR(?:64|128)\.(\d+)([BHSD])$", dest)
    if vector:
        size = {"B": 1, "H": 2, "S": 4, "D": 8}[vector.group(2)]
        lines = [f"\t{dest} = NEON_sqabs({src}, {size}:1);\n"]
    else:
        kind = re.match(r"Rd_(FPR\d+)$", dest).group(1)
        lines = scalar_sqabs(dest, src, int(kind[3:]))
    kept = [
        line
        for line in body
        if not line.lstrip().startswith("#") and "MP_INT_ABS" not in line
    ]
    if "& Zd" not in pattern:
        pattern = pattern.rstrip("\n") + " & Zd\n"
    if not any("zext_" in line for line in kept):
        kept.append(f"\t{ZEXT[kind]}(Zd);\n")
    return pattern, [f"\t{MARK}\n"] + lines + kept


def conversion(header, pattern, body):
    """The new (header, pattern, body) of one SCVTF/UCVTF constructor."""
    operands = header.split(None, 1)[1]
    if re.match(r"Rd_VPR(64|128)\.[48]H,", operands):
        header, pattern, body = (
            header.replace("Imm_shr_imm32", "Imm_shr_imm16"),
            pattern.replace("Imm_shr_imm32", "Imm_shr_imm16"),
            [line.replace("Imm_shr_imm32", "Imm_shr_imm16") for line in body],
        )
    body = [re.sub(r"(Imm_shr_imm\d+):1\b", r"\1:4", line) for line in body]
    return header, pattern, body


def rewrite_all(text):
    out, lines, i = [], text.splitlines(keepends=True), 0
    while i < len(lines):
        line = lines[i]
        if not re.match(r":(sqabs|scvtf|ucvtf) Rd_", line):
            out.append(line)
            i += 1
            continue
        brace = next(j for j in range(i, len(lines)) if lines[j] == "{\n")
        end = next(j for j in range(brace, len(lines)) if lines[j] == "}\n")
        header = line
        pattern = "".join(lines[i + 1 : brace])
        body = lines[brace + 1 : end]
        if not header.startswith(":sqabs "):
            header, pattern, body = conversion(header, pattern, body)
        elif any("MP_INT_ABS" in b for b in body):
            pattern, body = sqabs(header.rstrip("\n"), pattern, body)
        out += [header, pattern, "{\n", *body, "}\n"]
        i = end + 1
    return "".join(out)


def main():
    neon, instructions = sys.argv[1], sys.argv[2]
    with open(neon, encoding="utf-8") as f:
        text = f.read()
    with open(neon, "w", encoding="utf-8") as f:
        f.write(rewrite_all(text))
    with open(instructions, encoding="utf-8") as f:
        text = f.read()
    if DEFINE not in text:
        if text.count(ANCHOR) != 1:
            sys.exit("anchor for the NEON_sqabs declaration not found")
        with open(instructions, "w", encoding="utf-8") as f:
            f.write(text.replace(ANCHOR, DEFINE + ANCHOR))


if __name__ == "__main__":
    main()
