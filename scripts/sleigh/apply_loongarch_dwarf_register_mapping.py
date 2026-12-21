#!/usr/bin/env python3
"""Give the four LoongArch languages a DWARF register mapping.

Upstream Ghidra 12.2 ships no `loongarch.dwarf`, so `Loongarch/loongarch.ldefs` names none
and DWARF-described LoongArch binaries have no DWARF-to-register table. This adds
`Loongarch/loongarch.dwarf` and an
`<external_name tool="DWARF.register.mapping.file" name="loongarch.dwarf"/>` line after the
`gnu` external name of each of the four `<language>` entries. The table is the LoongArch ELF
psABI's DWARF register numbering: 0-31 are the integer registers `r0`-`r31` (`zero`, `ra`,
`tp`, `sp`, `a0`-`a7`, `t0`-`t8`, `r21`, `fp`, `s0`-`s8`), 32-63 are `f0`-`f31` (`fa0`-`fa7`,
`ft0`-`ft15`, `fs0`-`fs7`), and the CFA is `sp` + 0. No `.slaspec` changes, so no digest
changes (crates/fission-sleigh/specs/README.md, "Local deviations").

Usage: apply_loongarch_dwarf_register_mapping.py LANGDIR   (LANGDIR is
crates/fission-sleigh/specs/languages/Loongarch). It is idempotent.
"""
import re
import sys
from pathlib import Path

DWARF = '<dwarf>\n  <register_mappings>\n    <register_mapping dwarf="0" ghidra="zero"/>\n    <register_mapping dwarf="1" ghidra="ra"/>\n    <register_mapping dwarf="2" ghidra="tp"/>\n    <register_mapping dwarf="3" ghidra="sp" stackpointer="true"/>\n    <register_mapping dwarf="4" ghidra="a0" auto_count="8"/>\n    <register_mapping dwarf="12" ghidra="t0" auto_count="9"/>\n    <register_mapping dwarf="21" ghidra="r21"/>\n    <register_mapping dwarf="22" ghidra="fp"/>\n    <register_mapping dwarf="23" ghidra="s0" auto_count="9"/>\n    <register_mapping dwarf="32" ghidra="fa0" auto_count="8"/>\n    <register_mapping dwarf="40" ghidra="ft0" auto_count="16"/>\n    <register_mapping dwarf="56" ghidra="fs0" auto_count="8"/>\n  </register_mappings>\n  <call_frame_cfa value="0"/>\n</dwarf>\n'

EXTERNAL = '    <external_name tool="DWARF.register.mapping.file" name="loongarch.dwarf"/>\n'
GNU = re.compile(r'    <external_name tool="gnu" name="Loongarch(?:32|64)"/>\n')


def patch_ldefs(text):
    if "DWARF.register.mapping.file" in text:
        assert text.count(EXTERNAL) == 4, "the DWARF mapping is present but not on all four languages"
        return text
    assert len(GNU.findall(text)) == 4, "expected four gnu external names"
    return GNU.sub(lambda m: m.group(0) + EXTERNAL, text)


def main():
    lang = Path(sys.argv[1])
    dwarf = lang / "loongarch.dwarf"
    if dwarf.exists():
        assert dwarf.read_text() == DWARF, f"{dwarf} is present but not the expected table"
    else:
        dwarf.write_text(DWARF)
    ldefs = lang / "loongarch.ldefs"
    text = ldefs.read_text()
    patched = patch_ldefs(text)
    if patched != text:
        ldefs.write_text(patched)


if __name__ == "__main__":
    main()
