#!/usr/bin/env python3
"""Fix LoongArch fused multiply-add, store-conditional, byte-pick and halfword-reverse lifts.

LoongArch Reference Manual, Volume 1 (v1.10):

- 3.2.1.2 `F{MADD,MSUB,NMADD,NMSUB}.{S,D}`: the addend is FR[fa]. `frA` and `drA` (bits
  15-19) were in no `attach variables` list, so the lift added the register *number*.
- 2.2.7.1 `SC.{W,D}`: rd receives 1 when the store was performed. Upstream stored and left rd
  holding the stored value, so a `beqz rd, retry` loop depended on the data. The store is
  modelled as always succeeding, as upstream's unconditional store already did.
- 2.2.3.6 `BYTEPICK.{W,D}`: the low N bits of (rk << 8*sa) | (rj >> (N - 8*sa)), sign-extended
  for `.W`; sa = 0 gives rk. Upstream masked the two halves the wrong way round.
- 2.2.3.5 `REVH.D` reverses the four halfwords (upstream reassembled them in place), and
  `REVH.2W` swaps the halfwords of each word (upstream shifted the upper one by 8, not 16).

Usage: apply_loongarch_fma_sc_bytepick.py LOONGARCH_LANG_DIR   (in place; idempotent)
"""
import sys
from pathlib import Path

EDITS = {
    "loongarch_main.sinc": [
        ("attach variables [ frD frJ frK ] [\n", "attach variables [ frD frJ frK frA ] [\n", 2),
        ("attach variables [ drD drJ drK ] [\n", "attach variables [ drD drJ drK drA ] [\n", 2),
    ],
    "loongarch32_instructions.sinc": [
        (
            "\t*[ram]:4 ldstptr_addr = RD:4;\n",
            "\t*[ram]:4 ldstptr_addr = RD:4;\n\tRD = 1; # the store was performed\n",
            1,
        ),
        (
            "\tlocal bitstop:1 = 8 * (4 - imm15_2);\n"
            "\tlocal mask:4 = (1 <<  bitstop) - 1;\n"
            "\tlocal tmp_hi:4 = RK32src & ~mask;\n"
            "\tlocal tmp_lo:4 = (RJ32src & (mask << (32-bitstop)) >> (32-bitstop));\n"
            "\tRD = sext(tmp_hi + tmp_lo);\n",
            "\tlocal pick:4 = (RK32src << (8 * imm15_2)) | (RJ32src >> (32 - 8 * imm15_2));\n"
            "\tRD = sext(pick);\n",
            1,
        ),
    ],
    "loongarch64_instructions.sinc": [
        (
            "\t*[ram]:8 ldstptr_addr = RD;\n}\n\n\n#la-atomics-64.txt amswap.d",
            "\t*[ram]:8 ldstptr_addr = RD;\n\tRD = 1; # the store was performed\n}\n\n\n#la-atomics-64.txt amswap.d",
            1,
        ),
        (
            "\ttmp1:8 = (zext(RJsrc[32,16]) << 8) + zext(RJsrc[48,16]);\n",
            "\ttmp1:8 = (zext(RJsrc[32,16]) << 16) + zext(RJsrc[48,16]);\n",
            1,
        ),
        (
            "\ttmp3:8 = zext(RJsrc[48,16]);\n\n\tRD = (tmp3 << 48) + (tmp2 << 32) + (tmp1 << 16) + tmp0;\n",
            "\ttmp3:8 = zext(RJsrc[48,16]);\n\n\tRD = (tmp0 << 48) + (tmp1 << 32) + (tmp2 << 16) + tmp3;\n",
            1,
        ),
        (
            "\tlocal bitstop:1 = 8 * (8 - imm15_3);\n"
            "\tlocal mask:8 = (1 <<  bitstop) - 1;\n"
            "\tlocal tmp_hi:8 = RKsrc & ~mask;\n"
            "\tlocal tmp_lo:8 = (RJsrc & (mask << (64-bitstop)) >> (64-bitstop));\n"
            "\tRD = tmp_hi + tmp_lo;\n",
            "\tRD = (RKsrc << (8 * imm15_3)) | (RJsrc >> (64 - 8 * imm15_3));\n",
            1,
        ),
    ],
}


def edit(path, edits):
    text = open(path, encoding="utf-8", newline="").read()
    if all(text.count(new) == n for _, new, n in edits):
        return False
    for old, new, n in edits:
        assert text.count(old) == n, (path.name, text.count(old), old)
        text = text.replace(old, new)
    open(path, "w", encoding="utf-8", newline="").write(text)
    return True


def main():
    root = Path(sys.argv[1])
    changed = [edit(root / name, edits) for name, edits in EDITS.items()]
    print("applied" if any(changed) else "already applied")


if __name__ == "__main__":
    main()
