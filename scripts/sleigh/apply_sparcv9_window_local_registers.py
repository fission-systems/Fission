#!/usr/bin/env python3
"""Save and restore every SPARC local register in the register-window macros.

SPARC V9 ABI: locals `%l0`-`%l7` are callee-saved. The `save`/`restore` macros
in Ghidra's SparcV9.sinc spill and reload the caller's window through the
`w010..w737` backing array. Upstream has two copy-paste mistakes:

- `save` writes slot `+2+LOCALOFF` from `l3` instead of `l2`, so the caller's
  `%l2` is never saved (its window slot keeps stale data);
- `restore` loads `l7` from slot `+6+LOCALOFF` instead of `+7+LOCALOFF`, so
  every function that runs `save`/`restore` returns with `%l7 = %l6`.

The effect is visible in Fission's emulator on a plain leaf with
`save %sp, -0xb0, %sp; ...; ret; restore`: `%l2` and `%l7` change across the
call even though the callee never writes them (verify reports an ABI violation
on sparc64 `compute`, and the reload from `%l6` also corrupts nested windows).

Usage: apply_sparcv9_window_local_registers.py SparcV9.sinc   (in place; idempotent)
After it, recompile `Sparc/SparcV9_{32,64}.slaspec` and refresh
`compiled.sha256`, `MANIFEST.sha256.json`, and the deviation note in
`crates/fission-sleigh/specs/README.md`.
"""
import pathlib
import sys

SAVE_OLD = (
    "\t*[register]:$(SIZE) (&w010 + (CWP:4*$(REGWINSZ)+2+$(LOCALOFF))*$(SIZE)) = l3;\n"
    "\t*[register]:$(SIZE) (&w010 + (CWP:4*$(REGWINSZ)+3+$(LOCALOFF))*$(SIZE)) = l3;\n"
)
SAVE_NEW = (
    "\t*[register]:$(SIZE) (&w010 + (CWP:4*$(REGWINSZ)+2+$(LOCALOFF))*$(SIZE)) = l2;\n"
    "\t*[register]:$(SIZE) (&w010 + (CWP:4*$(REGWINSZ)+3+$(LOCALOFF))*$(SIZE)) = l3;\n"
)
RESTORE_OLD = (
    "\tl6 = *[register]:$(SIZE) ((&w010) + ((CWP:4*$(REGWINSZ)+6+$(LOCALOFF))*$(SIZE)));\n"
    "\tl7 = *[register]:$(SIZE) ((&w010) + ((CWP:4*$(REGWINSZ)+6+$(LOCALOFF))*$(SIZE)));\n"
)
RESTORE_NEW = (
    "\tl6 = *[register]:$(SIZE) ((&w010) + ((CWP:4*$(REGWINSZ)+6+$(LOCALOFF))*$(SIZE)));\n"
    "\tl7 = *[register]:$(SIZE) ((&w010) + ((CWP:4*$(REGWINSZ)+7+$(LOCALOFF))*$(SIZE)));\n"
)


def main() -> None:
    path = pathlib.Path(sys.argv[1])
    text = path.read_text(encoding="utf-8")
    if SAVE_NEW in text and RESTORE_NEW in text and SAVE_OLD not in text and RESTORE_OLD not in text:
        print("already applied")
        return
    assert text.count(SAVE_OLD) == 1, "upstream save local spill not found exactly once"
    assert text.count(RESTORE_OLD) == 1, "upstream restore l6/l7 reload not found exactly once"
    text = text.replace(SAVE_OLD, SAVE_NEW).replace(RESTORE_OLD, RESTORE_NEW)
    path.write_text(text, encoding="utf-8", newline="\n")
    print("applied")


if __name__ == "__main__":
    main()
