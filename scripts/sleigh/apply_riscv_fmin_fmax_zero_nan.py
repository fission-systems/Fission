#!/usr/bin/env python3
"""RISC-V FMIN and FMAX: signed zeros and two NaN operands.

The RISC-V Instruction Set Manual, Volume I, "F", "Single-Precision Floating-Point
Computational Instructions" (and the "D" form): for FMIN and FMAX the value -0.0 is
considered to be less than the value +0.0, and if both inputs are NaNs the result is the
canonical NaN. The constructors chose with f>= and f<=, under which the two zeros are equal,
and returned rs1, payload and all, for two NaNs.

Usage: apply_riscv_fmin_fmax_zero_nan.py RISCV_LANG_DIR   (in place; idempotent)
After it, recompile the RISCV slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import sys
from pathlib import Path


def rewrite(text, suffix, size, nan_bits):
    operand = suffix.upper()
    assign = "fassignS(frd, %s);" if suffix == "s" else "frd = %s;"
    newline = "\r\n" if "\r\n" in text else "\n"
    # Equal ordered operands differ only when they are the two zeros.
    for mnemonic, better, merge in (("fmax", "f>", "&"), ("fmin", "f<", "|")):
        start = text.index("%s:%s.%s " % (newline, mnemonic, suffix))
        brace = text.index("{", start)
        end = text.index("%s}" % newline, brace) + len(newline) + 1
        if "0x%x" % nan_bits in text[brace:end]:
            continue
        assert "#TODO  redo this" in text[brace:end], (mnemonic, suffix)
        body = [
            "{",
            "\tlocal tmpfrs1 = frs1%s;" % operand,
            "\tlocal tmpfrs2 = frs2%s;" % operand,
            "\t" + assign % "tmpfrs1",
            "\tif (nan(tmpfrs1) && nan(tmpfrs2)) goto <both>;",
            "\tif (nan(tmpfrs2)) goto inst_next;",
            "\t" + assign % "tmpfrs2",
            "\tif (nan(tmpfrs1)) goto inst_next;",
            "\tif (tmpfrs1 f== tmpfrs2) goto <equal>;",
            "\tif (tmpfrs2 %s tmpfrs1) goto inst_next;" % better,
            "\t" + assign % "tmpfrs1",
            "\tgoto inst_next;",
            "<equal>",
            "\tlocal merged:%d = tmpfrs1 %s tmpfrs2;" % (size, merge),
            "\t" + assign % "merged",
            "\tgoto inst_next;",
            "<both>",
            "\tlocal canonical:%d = 0x%x;" % (size, nan_bits),
            "\t" + assign % "canonical",
            "}",
        ]
        text = text[:brace] + newline.join(body) + text[end:]
    return text


def main(directory):
    for name, suffix, size, nan_bits in (
        ("riscv.rv32f.sinc", "s", 4, 0x7FC00000),
        ("riscv.rv32d.sinc", "d", 8, 0x7FF8000000000000),
    ):
        path = directory / name
        with open(path, newline="") as f:
            text = f.read()
        with open(path, "w", newline="") as f:
            f.write(rewrite(text, suffix, size, nan_bits))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
