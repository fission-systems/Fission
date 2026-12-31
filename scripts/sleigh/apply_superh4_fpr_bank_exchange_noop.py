#!/usr/bin/env python3
"""Declare `exchangeFPRbanks` a no-op for the decompiler in the SuperH-4 compiler specs.

`LDS` to FPSCR exchanges the two banks of floating-point registers when it changes FPSCR.FR
(`apply_superh4_fp_and_mac_semantics.py`), and calls `exchangeFPRbanks(changed)` for it, because
the loaded value is only known when it runs. The emulator runs the exchange. The SuperH ABI
keeps FR 0 at every function boundary (SH-4 Generic and C Specific ABI, "Floating-Point
Status/Control Register"), and a compiler loads FPSCR to change PR and SZ, so the decompiler
models no effect for it: `<callotherfixup>` with an empty body, Ghidra's contract for that.
The lifted p-code and every digest are unchanged.

Usage: apply_superh4_fpr_bank_exchange_noop.py LANGDIR   (LANGDIR is
crates/fission-sleigh/specs/languages/SuperH4). It is idempotent.
"""
import sys
from pathlib import Path

END = "</compiler_spec>"
NOOP = """  <!-- Fission: LDS to FPSCR exchanges the floating-point register banks when it changes
       FPSCR.FR. The ABI keeps FR 0, so the decompiler models no effect for it. -->
  <callotherfixup targetop="exchangeFPRbanks">
    <pcode>
      <body><![CDATA[
      ]]></body>
    </pcode>
  </callotherfixup>
"""


def patch(text, name):
    if "exchangeFPRbanks" in text:
        assert text.count(NOOP) == 1, f"{name}: the no-op is present but not the expected one"
        return text
    assert text.count(END) == 1, f"{name}: expected one {END}"
    return text.replace(END, NOOP + END)


def main():
    files = sorted(Path(sys.argv[1]).glob("*.cspec"))
    assert files, f"no .cspec files in {sys.argv[1]}"
    for path in files:
        path.write_text(patch(path.read_text(encoding="utf-8"), path.name), encoding="utf-8")
    print(f"applied to {len(files)} cspec files")


main()
