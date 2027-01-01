#!/usr/bin/env python3
"""Say that PA-RISC FTEST nullifies conditionally.

`apply_pa_risc_semantics.py` gives every instruction that may nullify the next one
`setsNullify`, so that in the delay slot of a taken branch it nullifies the branch target.
FTEST was left out: there it nullified nothing.

qemu-hppa agrees that it does: `b 1f; ftest` with a true condition skips the instruction at
`1:` (crates/fission-emulator/fixtures/parisc/semantics.s).

Usage: apply_pa_risc_ftest_nullify.py <languages/PA-RISC directory>   (edited in place; idempotent)
After it, recompile the PA-RISC slaspecs and refresh compiled.sha256 and
MANIFEST.sha256.json (specs/README.md, "Changing a spec").
"""
import re
import sys
from pathlib import Path

NAME = "pa-riscInstructions.sinc"
FTEST = re.compile(
    rb"(:FTEST\^fptest[^\[]*\[\s*nullifyEnable = 1;\s*globalset\(inst_next, nullifyEnable\);)"
    rb"(\n[ \t]*setsNullify = 1;)?"
)


def main():
    path = Path(sys.argv[1]) / NAME
    text = path.read_bytes()
    text, count = FTEST.subn(rb"\1\n\t  setsNullify = 1;", text)
    assert count == 1, count
    path.write_bytes(text)


if __name__ == "__main__":
    main()
