#!/usr/bin/env python3
"""Alpha STL_C and STQ_C write their success flag into Ra.

Alpha Architecture Handbook, "Store Integer Register Longword/Quadword Conditional": the lock
flag is returned in Ra (1 if the store happened, 0 if not). The constructors only stored, so
Ra kept the stored value and a `stq_c; beq Ra, retry` loop that stores zero never exited.

The store always succeeds here, as the emulator has one memory observer at an instruction
boundary; losing the lock between LDx_L and STx_C is not modelled. With Ra=31 the flag is
discarded.

Usage: apply_alpha_store_conditional.py alpha.sinc   (in place; idempotent)
After it, recompile the Alpha slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import sys

STORES = (("STL_C", "0x2e", "*:4 disp_regb = Ra:4;"), ("STQ_C", "0x2f", "*disp_regb = Ra;"))


def rewrite(text):
    for mnemonic, opcode, store in STORES:
        head = ":%s  Ra, disp_regb is opcode=%s & Ra & " % (mnemonic, opcode)
        old = "%sdisp_regb { %s }\n" % (head, store)
        new = "%sRa_lhs & disp_regb { %s Ra_lhs = 1; }\n%srega=31 & disp_regb { %s }\n" % (
            head, store, head, store)
        assert (old in text) != (new in text), "%s: unexpected constructor" % mnemonic
        text = text.replace(old, new)
    return text


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    with open(path, "w", newline="") as f:
        f.write(rewrite(text))
