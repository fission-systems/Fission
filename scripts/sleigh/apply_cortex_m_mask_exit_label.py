#!/usr/bin/env python3
"""End both arms of the Cortex-M `msr primask` and `msr faultmask` at a label of the instruction.

`apply_arm_mprofile_and_vfp.py` made the two writes set or clear the mask by bit 0. Its set arm
left with `goto inst_next`, which lifts to a jump to the address of the next instruction. The
decompiler takes only a label inside an instruction as control flow inside that instruction, so
it dropped the jump and printed `if (x & 1) { disableIRQinterrupts(); } enableIRQinterrupts();`,
which unmasks interrupts in both cases. A jump to a label at the end is the same semantics.

Usage: apply_cortex_m_mask_exit_label.py <languages/ARM directory>   (edited in place; idempotent)
After it, recompile the ARM slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import sys
from pathlib import Path

NAME = "ARMTHUMBinstructions.sinc"


def main():
    path = Path(sys.argv[1]) / NAME
    text = path.read_text(encoding="utf-8")
    for line in ("IRQ", "FIQ"):
        old = (
            f"  disable{line}interrupts();\n  goto inst_next;\n"
            f"  <unmask>\n  enable{line}interrupts();\n}}\n"
        )
        new = (
            f"  disable{line}interrupts();\n  goto <done>;\n"
            f"  <unmask>\n  enable{line}interrupts();\n  <done>\n}}\n"
        )
        assert text.count(old) + text.count(new) == 1, line
        text = text.replace(old, new)
    path.write_text(text, encoding="utf-8")


if __name__ == "__main__":
    main()
