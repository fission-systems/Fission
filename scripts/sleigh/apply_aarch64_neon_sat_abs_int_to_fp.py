#!/usr/bin/env python3
"""Lift AArch64 SQABS and the SIMD&FP-source SCVTF/UCVTF to plain p-code.

SQABS lifted to the wrapping `MP_INT_ABS` user op, so `INT_MIN` stayed
`INT_MIN`. Arm ARM SQABS: `element = abs(SInt(x))` then `SignedSatQ`; per
lane this is `m = (x ^ s) - s` (s the sign spread of x) and
`m + (m s>> bits-1)`, which maps `INT_MIN` to `INT_MAX` and leaves every
other value alone. FPSR.QC is not modelled.

SCVTF and UCVTF from a SIMD&FP register lifted to the `NEON_scvtf` and
`NEON_ucvtf` user ops, while the general-register forms are `INT2FLOAT`.
Arm ARM FixedToFP: the integer, scaled by 2^-fbits, rounded once to the
destination format. Each lane is converted the way the general-register
forms are:

- an unsigned lane is zero-extended first (INT2FLOAT is signed);
- a fixed-point lane is converted to single (or double) precision, divided
  by 2^fbits, and narrowed to half for H lanes. A 16-bit integer converts
  to single exactly and division by a power of two is exact, so the value is
  rounded once;
- the divisor is a float constant built from immh:immb, not an integer
  shift, so fbits = 64 does not overflow.

The 4H and 8H fixed-point forms also read their shift with the 32-bit
immediate table, giving fbits + 16; they use the 16-bit table.

Checked lane by lane against `qemu-aarch64`
(crates/fission-emulator/tests/integration/aarch64_isa_semantics.rs).

Usage: apply_aarch64_neon_sat_abs_int_to_fp.py NEON.sinc INSTRUCTIONS.sinc
It is idempotent.
"""
import re
import sys

MARK = "# Fission: SatQ / FixedToFP"

SCALES = """
# Fission: 2^fbits of the Advanced SIMD fixed-point conversions, as a float
# of the width the lift divides in. fbits = 2*esize - immh:immb.
SimdFixedScale16: bits is b_1922 & b_1618 [ bits = (127 + (32 - (b_1922 << 3 | b_1618))) << 23; ] { export *[const]:4 bits; }
SimdFixedScale32: bits is b_1922 & b_1618 [ bits = (127 + (64 - (b_1922 << 3 | b_1618))) << 23; ] { export *[const]:4 bits; }
SimdFixedScale64: bits is b_1922 & b_1618 [ bits = (1023 + (128 - (b_1922 << 3 | b_1618))) << 52; ] { export *[const]:8 bits; }
"""

# Anchor: the scale tables follow the shift-immediate tables.
ANCHOR = 'Imm_shr_imm64: "#"^val is b_1922 & b_1618 [ val = (64*2) - (b_1922 << 3 | b_1618); ] { export *[const]:4 val; }\n'

ZEXT = {"FPR8": "zext_zb", "FPR16": "zext_zh", "FPR32": "zext_zs", "FPR64": "zext_zd", "VPR64": "zext_zd", "VPR128": "zext_zq"}


def lanes(dest):
    """(lane bits, [(bit offset or None, ...)]) of a destination operand."""
    m = re.match(r"Rd_VPR(64|128)\.(\d+)([BHSD])", dest)
    if m:
        bits = {"B": 8, "H": 16, "S": 32, "D": 64}[m.group(3)]
        return bits, [f"[{i * bits},{bits}]" for i in range(int(m.group(2)))]
    bits = int(re.match(r"Rd_FPR(\d+)", dest).group(1))
    return bits, [""]


def saturating_abs(dest, src):
    bits, parts = lanes(dest)
    size = bits // 8
    out = []
    for i, part in enumerate(parts):
        out += [
            f"\tlocal ax{i}:{size} = {src}{part};",
            f"\tlocal as{i}:{size} = ax{i} s>> {bits - 1};",
            f"\tlocal am{i}:{size} = (ax{i} ^ as{i}) - as{i};",
            f"\t{dest}{part} = am{i} + (am{i} s>> {bits - 1});",
        ]
    return out


def int_to_float(dest, src, unsigned, fbits_table):
    bits, parts = lanes(dest)
    size = bits // 8
    wide = {2: 4, 4: 8, 8: 9}[size]
    out = []
    for i, part in enumerate(parts):
        lane = f"{src}{part}"
        if unsigned:
            out.append(f"\tlocal cz{i}:{wide} = zext({lane});")
            lane = f"cz{i}"
        if fbits_table is None:
            out.append(f"\t{dest}{part} = int2float({lane});")
            continue
        fsize = max(size, 4)
        out.append(f"\tlocal cf{i}:{fsize} = int2float({lane});")
        quotient = f"cf{i} f/ {fbits_table}"
        if size == 2:
            quotient = f"float2float({quotient})"
        out.append(f"\t{dest}{part} = {quotient};")
    return out


def rewrite(header, pattern, body):
    """The new (header, pattern, body) of one constructor, or None to keep it."""
    mnemonic, operands = header[1:].split(None, 1)
    ops = [o.strip() for o in operands.split(",")]
    dest, src = ops[0], ops[1]
    text = "".join(body)
    fixed = len(ops) == 3 and ops[2].startswith("Imm_shr_imm")
    if mnemonic == "sqabs" and "MP_INT_ABS" in text:
        lines = saturating_abs(dest, src)
    elif mnemonic in ("scvtf", "ucvtf") and f"NEON_{mnemonic}(" in text:
        table = None
        if fixed:
            bits, _ = lanes(dest)
            old, new = ops[2], f"Imm_shr_imm{bits}"
            header = header.replace(old, new)
            pattern = pattern.replace(f"& {old} ", f"& {new} ")
            table = f"SimdFixedScale{bits}"
            pattern = pattern.replace(f"& {new} ", f"& {new} & {table} ")
        lines = int_to_float(dest, src, mnemonic == "ucvtf", table)
    else:
        return None
    if "& Zd" not in pattern:
        pattern = pattern.rstrip("\n") + " & Zd\n"
    kind = re.match(r"Rd_(FPR\d+|VPR64|VPR128)", dest).group(1)
    body = [f"\t{MARK}\n"] + [line + "\n" for line in lines]
    body.append(f"\t{ZEXT[kind]}(Zd);\n")
    return header, pattern, body


def rewrite_all(text):
    out, lines, i = [], text.splitlines(keepends=True), 0
    while i < len(lines):
        line = lines[i]
        if not re.match(r":(sqabs|scvtf|ucvtf) Rd_", line):
            out.append(line)
            i += 1
            continue
        start = i
        brace = next(j for j in range(i, len(lines)) if lines[j] == "{\n")
        end = next(j for j in range(brace, len(lines)) if lines[j] == "}\n")
        header = line.rstrip("\n")
        pattern = "".join(lines[start + 1 : brace])
        body = lines[brace + 1 : end]
        new = None if any(MARK in b for b in body) else rewrite(header, pattern, body)
        if new is None:
            out.extend(lines[start : end + 1])
        else:
            header, pattern, body = new
            out.append(header + "\n")
            out.append(pattern)
            out.append("{\n")
            out.extend(body)
            out.append("}\n")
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
    if "SimdFixedScale16:" not in text:
        if text.count(ANCHOR) != 1:
            sys.exit("anchor for the fixed-point scale tables not found")
        text = text.replace(ANCHOR, ANCHOR + SCALES)
        with open(instructions, "w", encoding="utf-8") as f:
            f.write(text)


if __name__ == "__main__":
    main()
