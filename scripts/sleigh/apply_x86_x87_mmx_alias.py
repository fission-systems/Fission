#!/usr/bin/env python3
"""Reapply the bounded x87/MMX physical-alias correction after stack faults."""
import re
import sys
from pathlib import Path

PATH = Path(__file__).resolve().parents[2] / "crates/fission-sleigh/specs/languages/x86/ia.sinc"

def transform(s: str) -> str:
    if "macro mmx_enter()" in s:
        return s
    s = s.replace("  mmxreg2       = (0,2)", "  mmxreg2       = (0,2)\n  mmxhigh       = (3,5)\n  mmxhigh2      = (0,2)")
    s = s.replace("attach variables [ mmxreg mmxreg1 mmxreg2 ] [ MM0 MM1 MM2 MM3 MM4 MM5 MM6 MM7 ];",
                  "attach variables [ mmxreg mmxreg1 mmxreg2 ] [ MM0 MM1 MM2 MM3 MM4 MM5 MM6 MM7 ];\nattach variables [ mmxhigh mmxhigh2 ] [ ST0h ST1h ST2h ST3h ST4h ST5h ST6h ST7h ];")
    s = s.replace("# Although not currently modeled, the 2-byte ST0h..ST7h registers are provided for that purpose.",
                  "# ST0h..ST7h overlap the exponent/sign of the logical ST views.")
    s = s.replace("define pcodeop x87CheckPending;", """define pcodeop x87CheckPending;

# MMX names physical slots. Rotate logical ST views back to TOP=0 before
# consuming MMX operands; every MMX destination writes its upper word.
macro mmx_enter() {
    x87CheckPending();
    fsettop(0:2);
    FPUTagWord = 0;
}

""")
    s,n = re.subn(r"(^:EMMS[^\n{]*\{) FPUTagWord = 0xFFFF; \}",r"\1 x87CheckPending(); fsettop(0:2); FPUTagWord = 0xFFFF; }",s,flags=re.M)
    assert n == 1
    # Deliberately limit this patch to move and common packed integer forms.
    # Mixed FP conversions, other packed arithmetic and 3DNow stay separate.
    names = {"MOVD", "MOVQ", "MOVNTQ", "MOVQ2DQ", "MOVDQ2Q", "PAND", "PANDN", "POR", "PXOR",
             "PADDB", "PADDW", "PADDD", "PADDQ", "PSUBB", "PSUBW", "PSUBD", "PSUBQ"}
    count=0
    def patch(m):
        nonlocal count
        header, body = m.group(1), m.group(2)
        name=header.split()[0][1:]
        if name not in names or not re.search(r"\bmmxreg[12]?\b", header):
            return m.group(0)
        # The first displayed operand is the destination of these forms.
        dest=re.match(r":\w+\s+(mmxreg[12]?)\s*,",header)
        high = "mmxhigh2" if dest and dest[1]=="mmxreg2" else "mmxhigh"
        if dest:
            display, pattern = re.split(r"\bis\b", header, maxsplit=1)
            pattern, n = re.subn(r"\b"+dest[1]+r"\b( *\.\.\.)?", lambda m: dest[1]+(m[1] or "")+" & "+high+(m[1] or ""), pattern, count=1)
            assert n == 1, header
            header = display+"is"+pattern
        count+=1
        if name == "MOVDQ2Q":
            body=" "+dest[1]+" = XmmReg1[0,64]; "
        if "\n" in body:
            return header+"{\n    mmx_enter();"+body+("    "+high+" = 0xffff;\n" if dest else "")+"}"
        return header+"{ mmx_enter();"+body+(" "+high+" = 0xffff; " if dest else "")+"}"
    s=re.sub(r"(^:[^{}\n]*(?:\n[^:{}\n][^{}\n]*)*?\s*)\{([^{}]*)\}", patch,s,flags=re.M)
    assert count == 35, count
    return s

if __name__ == "__main__":
    # Usage: apply_x86_x87_mmx_alias.py [ia.sinc]; the series runner passes the path.
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else PATH
    target.write_text(transform(target.read_text()))
