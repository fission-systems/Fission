#!/usr/bin/env python3
"""Track physical x87 tags and TOP with the existing logical ST views.

Intel SDM Vol. 1, x87 FPU register stack and tag word. ST(i) addresses
physical R[(TOP+i)&7]. Rotating the logical views on TOP changes must
preserve physical bytes, while Tag Word fields are always physical.

Usage: apply_x86_x87_stack_state.py IN.sinc OUT.sinc
Recompile x86 and x86-64, update the pinned stream digests and provenance.
The change describes non-faulting stack transitions; stack fault delivery,
MMX aliasing and alternative environment layouts are separate.
"""
import re
import sys
from pathlib import Path


STACK = """# Physical Tag Word fields are indexed by (TOP + logical_index) mod 8.
# The ST registers remain logical views: rotate them when TOP changes.
macro fsettagraw(index, tag) {
    local shift:2 = ((((FPUStatusWord >> 11) + index) & 7) << 1);
    FPUTagWord = (FPUTagWord & ~(3:2 << shift)) | (tag << shift);
}

macro fsettag(index, value) {
    local exp:2 = value[64,15];
    local sig:8 = value[0,64];
    local valid:1 = (exp != 0) && (exp != 0x7fff) && ((sig >> 63) != 0);
    local zero:1 = (exp == 0) && (sig == 0);
    # valid -> 0, zero -> 1, special -> 2. Written as a product so the tag of
    # a stored value is visibly never 3 (empty): valid and zero exclude
    # each other, which a non-relational analysis cannot see in 2 - 2v - z.
    local tag:2 = zext(!valid) * (2 - zext(zero));
    fsettagraw(index, tag);
}

macro fclearc1() {
    FPUStatusWord = FPUStatusWord & 0xfdff;
    C1 = 0;
}

macro fdec() {
    local tmp = ST7;
    ST7 = ST6;
    ST6 = ST5;
    ST5 = ST4;
    ST4 = ST3;
    ST3 = ST2;
    ST2 = ST1;
    ST1 = ST0;
    ST0 = tmp;
    FPUStatusWord = (FPUStatusWord & 0xc7ff) | ((FPUStatusWord - 0x0800) & 0x3800);
}

macro finc() {
    local tmp = ST0;
    ST0 = ST1;
    ST1 = ST2;
    ST2 = ST3;
    ST3 = ST4;
    ST4 = ST5;
    ST5 = ST6;
    ST6 = ST7;
    ST7 = tmp;
    FPUStatusWord = (FPUStatusWord & 0xc7ff) | ((FPUStatusWord + 0x0800) & 0x3800);
}

# Restore a different TOP without moving the physical register contents.
macro fsettop(new_status) {
    local desired:2 = new_status & 0x3800;
    <rotate>
    if ((FPUStatusWord & 0x3800) == desired) goto <done>;
    finc();
    goto <rotate>;
    <done>
}

macro fsyncflags() {
    C0 = FPUStatusWord[8,1];
    C1 = FPUStatusWord[9,1];
    C2 = FPUStatusWord[10,1];
    C3 = FPUStatusWord[14,1];
}

macro fpop() {
    fsettagraw(0:2, 3:2);
    finc();
}

macro fpushv(val) {
    local pushed:10 = val;
    fdec();
    ST0 = pushed;
    fsettag(0:2, ST0);
    fclearc1();
}

macro fpopv(val) {
    val = ST0;
    fclearc1();
    fpop();
}

"""


def apply(text):
    if "macro fsettagraw(" in text:
        return text
    original_lines = set(text.splitlines())
    assert text.count("  freg          = (0,2)") == 1
    text = text.replace("  freg          = (0,2)", "  freg          = (0,2)\n  freg_index    = (0,2)")
    start = text.index("macro fdec() {")
    end = text.index("macro fcom(val)", start)
    text = text[:start] + STACK + text[end:]
    # Comparison/FXAM condition-code updates must not erase TOP or sticky bits.
    old = "FPUStatusWord = (zext(C0)<<8) | (zext(C1)<<9) | (zext(C2)<<10) | (zext(C3)<<14);"
    assert text.count(old) == 2
    text = text.replace(old, old.replace("= (", "= (FPUStatusWord & 0xb8ff) | (", 1))
    begin = text.index(":F2XM1")
    end = text.index("# MMX instructions", begin)
    before, body, after = text[:begin], text[begin:end], text[end:]
    # Convert the older push sequences into the single checked-width push macro.
    body, n = re.subn(r"fdec\(\);\s*ST0 = (from_bcd\(m80\)|int2float\(m(?:16|32|64)\)|float2float\(m(?:32|64)fp\));", r"local pushed:10 = \1; fpushv(pushed);", body)
    assert n == 6, n
    # Set the physical tag for FFREE without treating its value as a register index.
    body, n = re.subn(r"FPUTagWord = ffree\(freg\);[^\n]*", "fsettagraw(freg_index:2, 3:2);", body)
    assert n == 2, n
    # Register FSTP needs to tag the destination *before* advancing TOP.
    assert body.count("fpopv(freg);") == 1
    body = body.replace("fpopv(freg); ", "freg = ST0;\n    fpop();")
    # Retag results immediately, before any subsequent pop. FRSTOR already
    # restores its explicit tags from the saved image; don't reclassify them.
    chunks = re.split(r"(?m)(?=^:F[A-Z0-9]+\b)", body)
    for i, chunk in enumerate(chunks):
        if not chunk.startswith(":F"):
            continue
        name = chunk.split(None, 1)[0]
        if name == ":FRSTOR":
            # The saved stack image contains logical ST(i) values, so no
            # rotation is needed; synchronize the separate C0..C3 views.
            chunks[i] = chunk.replace(
                "FPUStatusWord            = *:2  (Mem +  4);",
                "FPUStatusWord            = *:2  (Mem +  4); fsyncflags();",
            )
            continue
        if name == ":FLDENV":
            old_status = "FPUStatusWord            = *:2 (Mem +  4);"
            assert old_status in chunk
            chunk = chunk.replace(old_status, "local restored:2 = *:2 (Mem + 4);\n  fsettop(restored);\n  FPUStatusWord = restored; fsyncflags();")
        if name in (":FINIT", ":FNINIT", ":FSAVE", ":FNSAVE"):
            chunk = re.sub(
                r"(FPUStatusWord = 0x0000;)",
                r"fsettop(0:2); \1 fsyncflags();",
                chunk,
                count=1,
            )
        # Explicit register destinations and FFREE use the unattached token
        # field; keep the existing freg display and attached register meaning.
        has_index = "fsettagraw(freg_index" in chunk
        def retag(match):
            nonlocal has_index
            reg = match.group(1)
            if reg == "freg":
                has_index = True
                index = "freg_index:2"
            else:
                index = reg[2:] + ":2"
            return match.group(0) + " fsettag(" + index + ", " + reg + ");"
        chunk = re.sub(r"(?m)^\s*(ST[01]|freg)\s*=\s*[^;\n]+;", retag, chunk)
        if has_index:
            header, sep, rest = chunk.partition("{")
            assert sep and "& freg" in header, name
            header = re.sub(r"& freg\b", "& freg & freg_index", header, count=1)
            chunk = header + sep + rest
        if name == ":FINCSTP":
            chunk = chunk.replace("finc();", "finc(); fclearc1();")
        if name in (":FST", ":FSTP") and has_index:
            chunk = re.sub(r"(fsettag\(freg_index:2, freg\);)", r"\1 fclearc1();", chunk, count=1)
        if name == ":FXCH":
            # FPU condition C1 is cleared on successful exchange.
            chunk = re.sub(r"(fsettag\([^;]+;)(\s*})", r"\1 fclearc1();\2", chunk, count=1)
        chunks[i] = chunk
    result = before + "".join(chunks) + after
    # New/changed lines must not inherit upstream trailing whitespace.
    return "".join(
        line if line.rstrip("\n") in original_lines else line.rstrip() + "\n"
        for line in result.splitlines(keepends=True)
    )


if __name__ == "__main__":
    src, dst = map(Path, sys.argv[1:3])
    dst.write_text(apply(src.read_text()))
