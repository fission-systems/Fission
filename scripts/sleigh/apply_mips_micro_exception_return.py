#!/usr/bin/env python3
"""microMIPS ERET, ERETNC and DERET, which lifted to nothing.

MIPS32 Architecture for Programmers, Volume II: ERET and ERETNC return to EPC and DERET to
DEPC, taking the ISA mode from bit 0 of that register. The three microMIPS constructors had
empty bodies, so control fell through to the next instruction. They now return the way the
MIPS32 ERET of this spec does.

Usage: apply_mips_micro_exception_return.py mipsmicro.sinc   (edited in place; idempotent)
After it, recompile the MIPS slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import re
import sys

RETURNS = (("deret", "DEPC"), ("eret", "EPC"), ("eretnc", "EPC"))


def rewrite(text):
    for mnemonic, register in RETURNS:
        pattern = re.compile(r"^(:%s[ \t]+is ISA_MODE=1 [^\n]*?) \{\}$" % mnemonic, re.M)
        body = (
            r"\1 {\n\t# Fission: an exception return (MIPS32 Vol. II, %s)\n"
            r"\tJXWritePC(%s);\n\treturn[%s];\n}" % (mnemonic.upper(), register, register)
        )
        text, count = pattern.subn(body, text)
        done = re.search(r"^:%s[ \t]+is ISA_MODE=1 [^\n]*\{\n\t# Fission: " % mnemonic, text, re.M)
        assert count == 1 or done, "%s: constructor not found" % mnemonic
    return text


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    with open(path, "w", newline="") as f:
        f.write(rewrite(text))
