#!/usr/bin/env python3
"""Add the two Fission x87 facts that the decompiler reads to every x86 compiler spec.

Both go at the end of each `x86/*.cspec` (all ten), in front of `</compiler_spec>`. The
lifted p-code and every digest are unchanged; `fission-cspec` reads them, the SLEIGH
compiler does not (crates/fission-sleigh/specs/README.md, "Local deviations"):

- `<callotherfixup targetop="x87CheckPending">` with an empty body, Ghidra's contract for
  an op the decompiler models no effect for. `apply_x86_x87_stack_faults.py` makes the
  waiting x87 instructions call `x87CheckPending()`; the emulator delivers the pending
  unmasked #MF, so the decompiler treats the check as a no-op.
- `<fission_register_state>` (Fission's own element): the x87 state the calling convention
  fixes. An empty stack with TOP 0 on entry, and after a call an empty stack or one or two
  return values (ST0, or ST0 and ST1). The decompiler proves the stack-fault checks from
  it (`KnownBitsAnalysis` in `fission-pcode-ir`).

Usage: apply_x86_x87_cspec_facts.py LANGDIR   (LANGDIR is
crates/fission-sleigh/specs/languages/x86). It is idempotent.
"""
import sys
from pathlib import Path

END = "</compiler_spec>"
FACTS = """  <!-- Fission: a pending unmasked x87 exception (#MF) is delivered by the
       emulator; the decompiler models no effect for the check. -->
  <callotherfixup targetop="x87CheckPending">
    <pcode>
      <body><![CDATA[
      ]]></body>
    </pcode>
  </callotherfixup>
  <!-- Fission: the x87 register-stack state the calling convention fixes.
       The stack is empty (every tag 3, TOP 0) on entry. A call returns
       with it empty, or holding a return value in ST0, or in ST0 and ST1.
       The decompiler proves x87 stack-fault checks from these facts. -->
  <fission_register_state>
    <entry>
      <register name="FPUTagWord" mask="0xffff" value="0xffff"/>
      <register name="FPUStatusWord" mask="0x3800" value="0x0"/>
    </entry>
    <callreturn>
      <state>
        <register name="FPUTagWord" mask="0xffff" value="0xffff"/>
        <register name="FPUStatusWord" mask="0x3800" value="0x0"/>
      </state>
      <state>
        <register name="FPUTagWord" mask="0x3fff" value="0x3fff"/>
        <register name="FPUStatusWord" mask="0x3800" value="0x3800"/>
      </state>
      <state>
        <register name="FPUTagWord" mask="0x0fff" value="0x0fff"/>
        <register name="FPUStatusWord" mask="0x3800" value="0x3000"/>
      </state>
    </callreturn>
  </fission_register_state>
"""


def patch(text, name):
    if "x87CheckPending" in text or "fission_register_state" in text:
        assert text.count(FACTS) == 1, f"{name}: x87 facts are present but not the expected ones"
        return text
    assert text.count(END) == 1, f"{name}: expected one {END}"
    return text.replace(END, FACTS + END)


def main():
    files = sorted(Path(sys.argv[1]).glob("*.cspec"))
    assert files, f"no .cspec files in {sys.argv[1]}"
    for path in files:
        path.write_text(patch(path.read_text(encoding="utf-8"), path.name), encoding="utf-8")
    print(f"applied to {len(files)} cspec files")


main()
