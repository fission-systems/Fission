#!/usr/bin/env python3
"""Give the byte and bit userops of Hexagon, sBPF and AMDGPU their p-code.

Each of these had a `define pcodeop` with no semantics. An emulator that answers an
unknown userop with zero then computes a silently wrong result.

- Hexagon `swiz` (Programmer's Reference Manual, "Swizzle bytes"): the four bytes reversed.
- sBPF `be64` (Solana sBPF ISA, byte swap): the eight bytes reversed.
- AMD GCN / RDNA instruction set architecture:
  `*_BFREV_*` reverses the bits; `*_FF1_*` / `V_FFBL_B32` count from bit 0 to the first set
  bit (`*_FF0_*`: clear bit) and `*_FLBIT_I32_B*` / `V_FFBH_U32` count from the top bit,
  both -1 when there is none; `*_FLBIT_I32[_I64]` / `V_FFBH_I32` count from the top to the
  first bit that differs from the sign, -1 when every bit equals it; `V_PERM_B32` selects
  each result byte from {S0, S1} (0-7), a replicated sign bit of bytes 1, 3, 5, 7 (8-11),
  0x00 (12) or 0xff (13 and above).

The other userops of these specs stay opaque.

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
    """p-code statements leaving the bit reversal of `source` in r."""
    bits = 8 * width
    out = [f"local qv:{width} = {source};"]
    step = 1
    while step < bits:
        mask = 0
        for i in range(0, bits, 2 * step):
            mask |= ((1 << step) - 1) << i
        out.append(f"qv = ((qv >> {step}) & {mask:#x}) | ((qv & {mask:#x}) << {step});")
        step *= 2
    out.append("r = qv;")
    return " ".join(out)


def first_set(source, width):
    return f"local qv:{width} = {source}; r = popcount((qv & (0 - qv)) - 1) | (0 - zext(qv == 0));"


def last_set(source, width):
    return f"local qv:{width} = {source}; r = lzcount(qv) | (0 - zext(qv == 0));"


def last_differs_from_sign(source, width):
    return (f"local qv:{width} = {source}; qv = qv ^ (0 - zext(qv s< 0)); "
            "r = lzcount(qv) | (0 - zext(qv == 0));")


def permute(a, b, c):
    out = [f"local qd:8 = (zext({a}) << 32) | zext({b});", "r = 0;"]
    for lane in range(4):
        sel = f"qs{lane}"
        out.append(f"local {sel}:4 = ({c} >> {8 * lane}) & 0xff;")
        # A shift by 64 or more is 0, so each arm only has to clear itself when not selected.
        out.append(f"local qp{lane}:8 = (qd >> ({sel} * 8)) & (0xff * zext({sel} < 8));")
        out.append(f"local qg{lane}:8 = (qd >> ((({sel} - 8) * 16) + 15)) & "
                   f"zext(({sel} >= 8) && ({sel} < 12));")
        out.append(f"local qb{lane}:8 = qp{lane} | (qg{lane} * 0xff) | (0xff * zext({sel} >= 13));")
        out.append(f"local qt{lane}:4 = qb{lane}:4;")
        out.append(f"r = r | (qt{lane} << {8 * lane});")
    return " ".join(out)


BIT_CALL = re.compile(r"r = (bitreverse|find_first|find_last|find_last_signed)\((~?)a\);")
BIT_BODIES = {
    "bitreverse": reverse_bits,
    "find_first": first_set,
    "find_last": last_set,
    "find_last_signed": last_differs_from_sign,
}


def amdgpu_line(line):
    if "r = perm(a, b, c);" in line:
        return line.replace("r = perm(a, b, c);", permute("a", "b", "c"))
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
