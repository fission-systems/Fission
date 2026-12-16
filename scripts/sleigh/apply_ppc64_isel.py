#!/usr/bin/env python3
"""Add Power ISA `isel` to default PowerPC 64-bit specs (`ppc_64_le`, `ppc_64_be`).

Clang (`--target=powerpc64le -O2`) emits Power ISA v2.03+ `iselgt` / `isel` in
ordinary 64-bit ELF binaries. Upstream Ghidra defines `isel` only in `quicciii.sinc`
(included by `ppc_64_isa_*.slaspec`), omitting it from `ppc_64_{le,be}.slaspec` which
ELF auto-detection selects (`PowerPC:LE:64:default` / `PowerPC:BE:64:default`).

Usage: apply_ppc64_isel.py POWERPC_LANG_DIR
It is idempotent.
"""
import pathlib
import sys

ISEL_BLOCK = """
:isel^CC_X_OPm D,RA_OR_ZERO,B,CC_X_OP  is OP=31 & D & RA_OR_ZERO & B & CC_X_OP & CC_X_OPm & XOP_1_5=15
{
\tlocal tmp:$(REGISTER_SIZE) = RA_OR_ZERO;
\tD = B;
\tif (!CC_X_OP) goto inst_next;
\tD = tmp;
}
"""


def patch_file(path: pathlib.Path) -> str:
    text = path.read_text()
    if ":isel^CC_X_OPm" in text:
        return f"{path.name}: already applied"
    text = text.rstrip() + "\n" + ISEL_BLOCK.lstrip("\n")
    path.write_text(text)
    return f"{path.name}: applied"


def main() -> None:
    lang_dir = pathlib.Path(sys.argv[1])
    for name in ("ppc_64_le.slaspec", "ppc_64_be.slaspec"):
        print(patch_file(lang_dir / name))


if __name__ == "__main__":
    main()
