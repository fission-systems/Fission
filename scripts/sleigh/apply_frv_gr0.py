#!/usr/bin/env python3
"""FR-V gr0 reads as zero and discards writes, as a destination too.

FR-V Instruction Set Manual: GR0 always reads as zero. The source operands (o_GRi, o_GRj,
o_GRkS) exported the constant; the destination operands (o_GRk, and o_GRdk for the even/odd
pair) exported the register, so `subicc gr4,21,gr0` stored a value that `stdi gr0` then wrote
to memory. A destination of gr0 is now a temporary holding zero.

Usage: apply_frv_gr0.py frv.slaspec   (in place; idempotent)
After it, recompile frv.slaspec and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import sys

EDITS = (
    (
        "o_GRk: f_grk is f_grk { export f_grk; }\n",
        'o_GRk: "gr0" is f_grk=0 { local zero:4 = 0; export zero; }\n',
    ),
    (
        "o_GRdk: f_grk is f_grk & f_grkd { export f_grkd; }\n",
        'o_GRdk: "gr0" is f_grk=0 { local zero:8 = 0; export zero; }\n',
    ),
)


def rewrite(text):
    for general, zero in EDITS:
        if zero not in text:
            assert text.count(general) == 1, "unexpected source near %r" % general
            text = text.replace(general, zero + general)
    return text


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    with open(path, "w", newline="") as f:
        f.write(rewrite(text))
