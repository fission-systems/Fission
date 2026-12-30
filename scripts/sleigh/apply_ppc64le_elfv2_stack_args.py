#!/usr/bin/env python3
"""PPC64 ELFv2 passed its stack arguments at the ELFv1 offset.

The first stack argument lies past the linkage area (48 bytes in ELFv1, 32 in ELFv2) and the
64-byte parameter save area: r1+112 in ELFv1, r1+96 in ELFv2 (64-Bit ELF V2 ABI
Specification, "Parameter Passing"). ppc_64_le.cspec, the little-endian ELFv2 compiler spec,
declared 112, so the ninth and later arguments were read two slots off.

Usage: apply_ppc64le_elfv2_stack_args.py ppc_64_le.cspec   (in place; idempotent)
After it, refresh MANIFEST.sha256.json (specs/README.md, "Changing a spec").
"""
import sys

OLD = '<addr offset="112" space="stack"/>'
NEW = '<addr offset="96" space="stack"/>'


def rewrite(text):
    assert (OLD in text) != (NEW in text), "unexpected stack pentry"
    return text.replace(OLD, NEW)


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    with open(path, "w", newline="") as f:
        f.write(rewrite(text))
