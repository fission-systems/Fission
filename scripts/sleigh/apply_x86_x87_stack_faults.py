#!/usr/bin/env python3
"""Model x87 stack faults for non-composite pushes and ext80/register stores.

The processor marks IE/SF and C1 (overflow=1, underflow=0). A masked
fault commits the indefinite result; an unmasked fault marks ES/B and
leaves TOP/destination unchanged. Waiting instructions deliver a pending
#MF via the explicit x87CheckPending userop, not an eager host exception.

The existing composite arithmetic and other underflow paths are separate.
Run after apply_x86_x87_stack_state.py; recompile both x86 entry streams.
"""
import re
import sys
from pathlib import Path

MACROS = """define pcodeop x87CheckPending;

macro fgettag(index, result) {
    local shift:2 = ((((FPUStatusWord >> 11) + index) & 7) << 1);
    result = (FPUTagWord >> shift) & 3;
}

macro findefinite(result) {
    local indef:10 = 0;
    indef[0,64] = 0xc000000000000000;
    indef[64,16] = 0xffff;
    result = indef;
}

macro fstackfault(overflow) {
    FPUStatusWord = (FPUStatusWord & 0xfdff) | 0x0041 | (zext(overflow) << 9);
    C1 = overflow;
    local unmasked:1 = ((FPUControlWord & 1) == 0);
    FPUStatusWord = FPUStatusWord | (zext(unmasked) * 0x8080);
}

macro fpushchecked(val, source_empty) {
    local pushed:10 = val;
    local next_tag:2 = 0;
    fgettag(7:2, next_tag);
    if (next_tag != 3) goto <push_overflow>;
    if (source_empty) goto <push_underflow>;
    fclearc1();
    goto <push_commit>;
    <push_overflow>
    fstackfault(1:1);
    goto <push_fault>;
    <push_underflow>
    fstackfault(0:1);
    <push_fault>
    if ((FPUControlWord & 1) == 0) goto <push_done>;
    findefinite(pushed);
    <push_commit>
    fdec();
    ST0 = pushed;
    fsettag(0:2, ST0);
    <push_done>
}

macro fpushv(val) {
    fpushchecked(val, 0:1);
}

macro fstore80(val) {
    local stored:10 = ST0;
    local source_tag:2 = 0;
    fgettag(0:2, source_tag);
    if (source_tag != 3) goto <store80_normal>;
    fstackfault(0:1);
    if ((FPUControlWord & 1) == 0) goto <store80_done>;
    findefinite(stored);
    goto <store80_commit>;
    <store80_normal>
    fclearc1();
    <store80_commit>
    val = stored;
    fpop();
    <store80_done>
}

macro fstorereg(val, index, pop) {
    local stored:10 = ST0;
    local source_tag:2 = 0;
    fgettag(0:2, source_tag);
    if (source_tag != 3) goto <storereg_normal>;
    fstackfault(0:1);
    if ((FPUControlWord & 1) == 0) goto <storereg_done>;
    findefinite(stored);
    goto <storereg_commit>;
    <storereg_normal>
    fclearc1();
    <storereg_commit>
    val = stored;
    fsettag(index, val);
    if (!pop) goto <storereg_done>;
    fpop();
    <storereg_done>
}

"""


def apply(text):
    if "macro fpushchecked(" in text:
        return text
    start = text.index("macro fpushv(val)")
    end = text.index("macro fcom(val)", start)
    # Retain the preexisting logical push for composite instructions whose
    # other destination writes precede the push. Do not claim their faults.
    old_push = text[start:text.index("macro fpopv", start)].replace("macro fpushv(", "macro fpush_composite(")
    text = text[:start] + MACROS + old_push + text[end:]
    wait = ":WAIT           is vexMode=0 & byte=0x9b                        { }"
    assert text.count(wait) == 1
    text = text.replace(wait, wait.replace("{ }", "{ x87CheckPending(); }"))
    begin = text.index(":F2XM1")
    end = text.index("# MMX instructions", begin)
    before, body, after = text[:begin], text[begin:end], text[end:]
    original_lines = set(body.splitlines())
    chunks = re.split(r"(?m)(?=^:F[A-Z0-9]+\b)", body)
    for i, chunk in enumerate(chunks):
        if not chunk.startswith(":F"):
            continue
        name = chunk.split(None, 1)[0]
        if name == ":FLD" and "freg" in chunk.split("{", 1)[0]:
            chunk = chunk.replace("& freg ", "& freg & freg_index ", 1)
            chunk = chunk.replace("{ tmp:10 = freg; fpushv(tmp); }",
                "{ local source_tag:2 = 0; fgettag(freg_index:2, source_tag); fpushchecked(freg, source_tag == 3); }")
        elif name in (":FST", ":FSTP") and "freg_index" in chunk.split("{", 1)[0]:
            pop = "1" if name == ":FSTP" else "0"
            chunk = re.sub(r"freg = ST0; fsettag\(freg_index:2, freg\); fclearc1\(\);(?:\s*fpop\(\);)?",
                f"fstorereg(freg, freg_index:2, {pop}:1);",chunk,count=1)
        elif name == ":FSTP" and "fpopv(m80fp)" in chunk:
            chunk = chunk.replace("fpopv(m80fp)", "fstore80(m80fp)")
        elif name in (":FPTAN", ":FSINCOS", ":FXTRACT"):
            chunk = chunk.replace("fpushv(", "fpush_composite(")
        # F[N] waiting vs non-waiting forms; FXSAVE/FXRSTOR explicitly
        # do not check for pending x87 faults. FNOP is a waiting instruction.
        no_wait = {":FNCLEX", ":FNINIT", ":FNSTCW", ":FNSTSW",
                   ":FNSTENV", ":FNSAVE", ":FNDISI", ":FNENI",
                   ":FXSAVE", ":FXSAVE64", ":FXRSTOR", ":FXRSTOR64"}
        if name not in no_wait:
            header, sep, rest = chunk.partition("{")
            assert sep, name
            if "\n" in rest[:2]:
                chunk = header + sep + "\n    x87CheckPending();" + rest
            else:
                chunk = header + sep + " x87CheckPending();" + rest
        chunks[i] = chunk
    new_body = "".join(chunks)
    new_body = "".join(line if line.rstrip("\n") in original_lines else line.rstrip()+"\n"
                      for line in new_body.splitlines(keepends=True))
    return before + new_body + after


if __name__ == "__main__":
    src, dst = map(Path, sys.argv[1:3])
    dst.write_text(apply(src.read_text()))
