#!/usr/bin/env python3
"""Give the byte and bit userops of Hexagon, sBPF and AMDGPU their p-code.

Each of these had a `define pcodeop` with no semantics. An emulator that answers an
unknown userop with zero then computes a silently wrong result.

- Hexagon `swiz` (Programmer's Reference Manual, "Swizzle bytes"): the four bytes reversed.
- sBPF `be64` (Solana sBPF ISA, byte swap): the eight bytes reversed.
- AMD GCN / RDNA instruction set architecture:
  `*_BFREV_*` reverses the bits, which is the extended operation `lane_bit_reverse`
  (ADR 0036) on one lane; `*_FF1_*` / `V_FFBL_B32` count from bit 0 to the first set
  bit (`*_FF0_*`: clear bit) and `*_FLBIT_I32_B*` / `V_FFBH_U32` count from the top bit,
  both -1 when there is none; `*_FLBIT_I32[_I64]` / `V_FFBH_I32` count from the top to the
  first bit that differs from the sign, -1 when every bit equals it.

The other userops of these specs stay opaque. That includes `V_PERM_B32`: spelled out, its
four selections of thirteen cases each hide a byte swap that `perm(0, x, 0x00010203)` shows,
and `call` reports a run that went past it.

Usage: apply_byte_and_bit_userops.py PATH...   (files or language dirs; in place; idempotent)
"""
import re
import sys
from pathlib import Path


def reverse_bytes(name, width):
    terms = []
    for i in range(width):
        terms.append(f"((({name} >> {8 * i}) & 0xff) << {8 * (width - 1 - i)})")
    return " | ".join(terms)


def reverse_bits(source, width):
    return f"r = lane_bit_reverse({source}, {width}:1);"


def first_set(source, width):
    return f"local qv:{width} = {source}; r = popcount((qv & (0 - qv)) - 1) | (0 - zext(qv == 0));"


def last_set(source, width):
    return f"local qv:{width} = {source}; r = lzcount(qv) | (0 - zext(qv == 0));"


def last_differs_from_sign(source, width):
    return (f"local qv:{width} = {source}; qv = qv ^ (0 - zext(qv s< 0)); "
            "r = lzcount(qv) | (0 - zext(qv == 0));")


BIT_CALL = re.compile(r"r = (bitreverse|find_first|find_last|find_last_signed)\((~?)a\);")
BIT_BODIES = {
    "bitreverse": reverse_bits,
    "find_first": first_set,
    "find_last": last_set,
    "find_last_signed": last_differs_from_sign,
}


def amdgpu_line(line):
    if line == "define pcodeop bitreverse;\n":
        return "define pcodeop lane_bit_reverse;\n"
    match = BIT_CALL.search(line)
    if not match:
        return line
    name, invert = match.groups()
    width = int(re.search(r"\ba:(\d) = ", line).group(1))
    body = BIT_BODIES[name]("~a" if invert else "a", width)
    return line[: match.start()] + body + line[match.end():]


def rewrite(path):
    text = path.read_text()
    if "AMDGPU" in path.parts:
        new = "".join(amdgpu_line(line) for line in text.splitlines(keepends=True))
    else:
        new = text.replace("Rd5 = swizzle(rs5);",
                           f"local v:4 = rs5; Rd5 = {reverse_bytes('v', 4)};")
        new = new.replace("dst = byteSwap64(dst);",
                          f"local v:8 = dst; dst = {reverse_bytes('v', 8)};")
    if new != text:
        path.write_text(new)


def main(args):
    for arg in map(Path, args):
        files = sorted([*arg.glob("*.slaspec"), *arg.glob("*.sinc")]) if arg.is_dir() else [arg]
        for path in files:
            rewrite(path)


if __name__ == "__main__":
    main(sys.argv[1:])
