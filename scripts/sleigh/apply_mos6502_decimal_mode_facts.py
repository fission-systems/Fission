#!/usr/bin/env python3
"""Tell the decompiler that compiled 6502 and HuC6280 code runs with decimal mode off.

`apply_mos6502_family.py` models the decimal mode of ADC and SBC on the 6502, 65C02 and
HuC6280 as a branch on the D flag, which put a decimal path beside every addition in the
decompiled output. Every calling convention for these processors keeps D clear at function
boundaries: a runtime clears it once at reset, and code that wants decimal arithmetic
brackets it with SED and CLD. The compiler specs now say so with Fission's own
`<fission_register_state>` element (specs/README.md, "Local deviations"): D is 0 on entry
and after a call. The decompiler proves the branch from it (`KnownBitsAnalysis` in
`fission-pcode-ir`), so the decimal path is only printed where the function itself can have
set D.

The 65816 is left as it was: upstream already modelled its decimal mode, and its compiler
spec names no result register, so there the paths are all that shows what a function adds.

The lifted p-code and every digest are unchanged, and the emulator does not read this.

Usage: apply_mos6502_decimal_mode_facts.py 6502 HuC6280   (language directories under
crates/fission-sleigh/specs/languages; idempotent)
"""
import pathlib
import sys

END = "</compiler_spec>"
# The compiler spec of each directory.
SPECS = {"6502": "6502.cspec", "HuC6280": "huc6280.cspec"}
FACTS = """  <!-- Fission: decimal mode is off at function boundaries. The decompiler proves
       the decimal paths of ADC and SBC away from this unless the function sets D. -->
  <fission_register_state>
    <entry>
      <register name="D" mask="0xff" value="0x0"/>
    </entry>
    <callreturn>
      <state>
        <register name="D" mask="0xff" value="0x0"/>
      </state>
    </callreturn>
  </fission_register_state>
"""


def patch(text, name):
    if "fission_register_state" in text:
        assert text.count(FACTS) == 1, f"{name}: a register state is present but not this one"
        return text
    assert text.count(END) == 1, f"{name}: expected one {END}"
    return text.replace(END, FACTS + END)


def main():
    for directory in map(pathlib.Path, sys.argv[1:]):
        name = SPECS[directory.name]
        path = directory / name
        with open(path, encoding="utf-8", newline="") as source:
            text = source.read()
        with open(path, "w", encoding="utf-8", newline="") as target:
            target.write(patch(text, name))
        print(f"{name}: applied")


main()
