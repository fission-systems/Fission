#!/usr/bin/env python3
"""EVEX memory destinations under an opmask write the enabled elements only.

The Intel SDM (Vol. 1, 15.6.1, and the Operation section of each instruction) leaves a disabled
element of a masked memory destination alone: it is not written, and a fault on it is suppressed.
The spec did not: the `VMOVDQ{A,U}*`, `VMOVS{D,H}`, `VPCOMPRESS*` and `VPMOVUSQD` memory forms
stored every element (or a userop's result, or memory's old value) and the others merged by
reading and rewriting the whole destination.

1. Every EVEX constructor with an opmask and a memory destination (moves, scalar moves,
   compresses, truncating moves, `VEXTRACT*`, `VCVTPS2PH`) is split. With no mask (k0) the
   constructor is what it was, except the broken ones in 2. With a mask it reads no memory.
   A scalar stores its one element under an intra-instruction branch. More elements are one
   user operation, `masked_store` or `compress_store` (contract in macros.sinc), so that an
   instruction with 64 byte lanes stays one statement in decompiled code; `fission-emulator`
   expands it into one guarded store per element. Truncations, extracts and `VCVTPS2PH` still
   take their value from their own userop.

2. Unmasked forms that were wrong: `VMOVSD m64` stored back what memory held (the merge was
   inverted), `VPMOVUSQD m64` overwrote its own result with a stale pseudo register, and
   `VPMOVQD xmm` wrote 16 bytes where the instruction writes 8.

3. Compressed 8-bit displacements: `VPCOMPRESSB/W` scale by the element (1, 2), not 4;
   `VMOVSH` had no tuple type (it scaled by 16) and scales by 2; `VEXTRACT*32X4` scale by 16,
   `*32X8` and `*64X4` by 32.

4. Register destinations of the same families: the store-direction register encodings of
   `VMOVDQ{A,U}*` ignored the mask and left the upper bits; `VMOVUP{D,S}` and `VPCOMPRESS{D,Q}`
   on ZMM registers decoded as XMM; `VMOVSD` by opcode 0x11 wrote the source register field's
   register; `VPCOMPRESSQ xmm` wrote back a stale pseudo register; `VPCOMPRESSD xmm` merged
   from its source, not its destination; `VPMOVDW` and `VCVTPS2PH` from YMM kept 64 of their
   128 result bits; `VPMOVQD xmm` kept old bits above its two elements.

5. Register destinations that lost the merge value: `VPCOMPRESSB/W` and `VPEXPANDB/W` never
   read their destination, so their userop now takes it (zero under `{z}`) after the mask;
   `VSQRTSD/SS/SH` overwrote the zero of `{z}` with the old destination element.

Usage: apply_x86_evex_masked_stores.py SPEC_X86_DIR
It is idempotent. Recompile x86.slaspec and x86-64.slaspec with `fission-slacomp`, update their
digests in `compiled.sha256` and refresh MANIFEST.sha256.json (see specs/README.md).
"""
import re
import sys
from pathlib import Path

# ---- macros.sinc ---------------------------------------------------------------------------

MASKED_STORE = """
# EVEX memory destinations under an opmask write the enabled elements only: a disabled
# element is neither read nor written and cannot fault (Intel SDM Vol. 1, 15.6.1).
# One element is a guarded store (maskedStore). More elements are one user operation, whose
# lanes are `lane` bytes wide, as many as `value` holds, lane i under mask bit i:
#   masked_store(address, value, mask, lane)    stores each enabled lane i at
#                                               address + i * lane
#   compress_store(address, value, mask, lane)  stores the enabled lanes contiguously from
#                                               address, in lane order
# fission-emulator expands both into one guarded store per lane.
define pcodeop masked_store;
define pcodeop compress_store;

macro maskedStore(cond, ptr, value) {
    if (!cond) goto <disabled>;
    *ptr = value;
    <disabled>
}
"""

# ---- which constructors --------------------------------------------------------------------

# Element width in bits of the moves; the scalar ones store one element.
MOVES = {
    "VMOVAPD": 64, "VMOVAPS": 32, "VMOVUPD": 64, "VMOVUPS": 32,
    "VMOVDQA32": 32, "VMOVDQA64": 64,
    "VMOVDQU8": 8, "VMOVDQU16": 16, "VMOVDQU32": 32, "VMOVDQU64": 64,
    "VMOVSD": 64, "VMOVSS": 32, "VMOVSH": 16,
}
SCALARS = {"VMOVSD", "VMOVSS", "VMOVSH"}
COMPRESSES = {
    "VCOMPRESSPD": 64, "VCOMPRESSPS": 32,
    "VPCOMPRESSB": 8, "VPCOMPRESSW": 16, "VPCOMPRESSD": 32, "VPCOMPRESSQ": 64,
}
TRUNCATE = re.compile(r"VPMOV(?:S|US)?([DQW])([BWD])$")
EXTRACT = re.compile(r"VEXTRACT[FI](32|64)[Xx]([248])$")
BITS = {"B": 8, "W": 16, "D": 32, "Q": 64}
VECTOR = {"Xmm": 128, "Ymm": 256, "Zmm": 512}
SIZE_NAME = {16: "word", 32: "dword", 64: "qword", 128: "xmmword", 256: "ymmword", 512: "zmmword"}
# One per memory-destination constructor with an opmask.
TARGETS = 120

HEAD = re.compile(r"^:(\S+) (.*?)\s+is\s+(.*)$")
DEST = re.compile(r"^(?:m(\d+)|(?:Xmm|Ymm|Zmm)Reg2_m(\d+))[\^ ](Xmm|Ymm|Zmm)OpMask\d*$")
OPMASK = re.compile(r"\b(Xmm|Ymm|Zmm)OpMask\d+\b")

# Tuple types (N of disp8*N) that were wrong; see ia.sinc's evexDisp8N table.
TUPLE_TYPE = {
    "VPCOMPRESSB": (1, "T1S"), "VPCOMPRESSW": (2, "T1S"), "VMOVSH": (2, "T1S"),
    "VEXTRACTF32X4": (7, "T4"), "VEXTRACTF32x4": (7, "T4"),
    "VEXTRACTI32X4": (7, "T4"), "VEXTRACTI32x4": (7, "T4"),
    "VEXTRACTF32X8": (8, "T8"), "VEXTRACTI32X8": (8, "T8"),
    "VEXTRACTF64x4": (7, "T4"), "VEXTRACTI64x4": (7, "T4"),
}


def constructors(lines):
    """(head, body open, body close) line indices of the EVEX constructors."""
    for i, line in enumerate(lines):
        if not (line.startswith(":") and "EVEX" in line and HEAD.match(line)):
            continue
        j = i + 1
        while lines[j].strip() != "{":
            if not (lines[j].startswith("[") or lines[j].startswith("#")):
                break
            j += 1
        if lines[j].strip() != "{":
            continue
        k = j
        while lines[k].strip() != "}":
            k += 1
        yield i, j, k


def context_line(mnemonic, lines):
    """The lines between the head and the body, with the tuple type corrected."""
    if mnemonic not in TUPLE_TYPE:
        return lines
    ttype, name = TUPLE_TYPE[mnemonic]
    fixed = f"[ evexD8Type = 1; evexTType = {ttype}; ] # (TupleType {name})"
    if mnemonic == "VMOVSH":
        assert not lines, "VMOVSH m16 had no tuple type"
        return [fixed]
    assert len(lines) == 1 and lines[0].startswith("[ evexD8Type = 1;"), (mnemonic, lines)
    return [fixed]


def assemble(mnemonic, dest, operands, pattern, context, body):
    head = f":{mnemonic} {', '.join([dest] + operands)}  is {pattern}"
    return [head] + context + ["{"] + body + ["}"]


def masked_body(mnemonic, source, original_body, mask_table):
    """One conditional store per element of the destination."""
    register = re.match(r"(Xmm|Ymm|Zmm)Reg1$", source)
    assert register, source
    length = register.group(1)
    bits = VECTOR[length]
    compute = []
    values = source
    truncate = TRUNCATE.match(mnemonic)
    extract = EXTRACT.match(mnemonic)
    compress = mnemonic in COMPRESSES
    if mnemonic in MOVES:
        width = MOVES[mnemonic]
        count = 1 if mnemonic in SCALARS else bits // width
    elif compress:
        width = COMPRESSES[mnemonic]
        count = bits // width
    else:
        if truncate:
            width = BITS[truncate.group(2)]
            count = bits // BITS[truncate.group(1)]
        elif extract:
            width = int(extract.group(1))
            count = int(extract.group(2))
        else:
            assert mnemonic == "VCVTPS2PH", mnemonic
            width = 16
            count = bits // 32
        # The value is the userop's, computed as before.
        calls = [line.strip() for line in original_body if re.search(r"= v\w+_avx\w*\(", line)]
        assert len(calls) == 1, (mnemonic, original_body)
        values, call = calls[0].split(" = ", 1)
        if values.startswith("m"):
            values = "XmmResult"
        assert values in ("XmmResult", "YmmResult"), (mnemonic, calls)
        assert width * count <= VECTOR[values[:3]], (mnemonic, width, count, values)
        compute = [f"\t{values} = {call}"]
    if mnemonic in SCALARS:
        body = [
            f"\tlocal mask = {mask_table};",
            "\tlocal ptr:$(SIZE) = Mem;",
            f"\tmaskedStore(mask[0,1], ptr, {values}[0,{width}]);",
        ]
    else:
        operation = "compress_store" if compress else "masked_store"
        stored = width * count
        value = values if stored == VECTOR[values[:3]] else f"{values}[0,{stored}]"
        body = compute + [f"\t{operation}(Mem, {value}, {mask_table}, {width // 8}:1);"]
    return body, width * count


def memory_only(pattern, token):
    """`pattern` with its ModRM byte restricted to a memory operand (mod != 3).

    The register form of the opcode is another constructor. It was the more specific of the
    two while the memory form had no context constraint; once that is split on
    `evexOpmask` the two overlap, so the memory forms must say they are memory forms.
    """
    head, operand, tail = pattern.partition(f"... & {token}")
    before, semicolon, modrm = head.rpartition(";")
    assert operand and semicolon, pattern
    return f"{before}; (mod!=3 & {modrm.strip()}) {operand}{tail}"


def rewrite(lines, i, j, k):
    """The constructors that replace the memory-destination constructor at lines[i..k]."""
    mnemonic, operands, pattern = HEAD.match(lines[i]).groups()
    operands = [op.strip() for op in operands.split(",")]
    dest, rest = operands[0], operands[1:]
    target = DEST.match(dest)
    size = int(target.group(1) or target.group(2))
    shared = target.group(2) is not None
    context = context_line(mnemonic, lines[i + 1 : j])
    body = lines[j + 1 : k]
    # The memory operand's token in the display and in the pattern.
    token = dest.split("^")[0].split(" ")[0]
    out = []

    if shared:
        vector = token[:3]
        register = f"{vector}Reg2"
        match = f"(mod=3 & {register} & ZmmReg2)" if vector != "Zmm" else "(mod=3 & ZmmReg2)"
        assert pattern.count(f"... & {token}") == 1, lines[i]
        register_pattern = pattern.replace(f"... & {token}", f"& {match}")
        if mnemonic.startswith("VMOVDQ"):
            mask_table = OPMASK.search(pattern).group(0)
            merge = [
                f"\t{vector}Result = {vector}Reg1;",
                f"\t{vector}Mask = {register};",
                f"\tbuild {mask_table};",
                "\tZmmReg2 = ZmmResult;" if vector == "Zmm" else f"\tZmmReg2 = zext({vector}Result);",
            ]
        else:
            merge = [line.replace(token, register) for line in body]
        out += assemble(mnemonic, dest.replace(token, register), rest, register_pattern, context, merge)
        out.append("")
        memory = f"m{size}"
        dest = dest.replace(token, memory)
        pattern = pattern.replace(f"... & {token}", f"... & {memory}")
        body = [line.replace(token, memory) for line in body]
        token = memory

    # Unmasked forms that were wrong.
    if mnemonic == "VMOVSD":
        body = ["\tm64 = XmmReg1[0,64];"]
    if mnemonic == "VPMOVUSQD" and size == 64:
        assert "\tm64 = vpmovusqd_avx512vl( XmmReg1 );" in body, body
        body = [line.replace("\tm64 = vpmovusqd", "\tXmmResult = vpmovusqd") for line in body]
    if mnemonic == "VPMOVQD" and rest == ["XmmReg1"]:
        assert size == 128, lines[i]
        size = 64
        dest = dest.replace("m128", "m64")
        pattern = pattern.replace("... & m128", "... & m64")
        token = "m64"
        body = [
            "\tXmmResult = vpmovqd_avx512vl( XmmReg1 );",
            "\tXmmMask = zext(m64);",
            "\tbuild XmmOpMask32;",
            "\tm64 = XmmResult[0,64];",
        ]

    assert pattern.count(f"... & {token}") == 1, lines[i]
    pattern = memory_only(pattern, token)
    out += assemble(mnemonic, dest, rest, f"evexOpmask=0 & {pattern}", context, body)
    out.append("")

    masked_pattern = OPMASK.sub(r"\1OpMask", pattern.replace(f"... & {token}", "... & Mem"))
    mask_tables = set(re.findall(r"\b(?:Xmm|Ymm|Zmm)OpMask\b", masked_pattern))
    assert len(mask_tables) == 1, lines[i]
    mask_table = mask_tables.pop()
    stores, stored = masked_body(mnemonic, rest[0], body, mask_table)
    if mnemonic not in COMPRESSES:
        assert stored == size, (lines[i], stored, size)
    masked_dest = f'"{SIZE_NAME[size]} ptr" Mem^{mask_table}'
    out += assemble(mnemonic, masked_dest, rest, f"evexOpmask!=0 & {masked_pattern}", context, stores)
    return out


# ---- register destinations -----------------------------------------------------------------

# (file, a unique part of the constructor's head, old text in the constructor, new text)
REGISTER_FIXES = [
    ("avx512.sinc", ":VMOVSD XmmReg2^XmmOpMask, evexV5_XmmReg, XmmReg1 ",
     "byte=0x11; XmmReg1 & ZmmReg1 & XmmOpMask & (mod=0x3 & XmmReg2)",
     "byte=0x11; XmmReg1 & XmmOpMask & (mod=0x3 & (XmmReg2 & ZmmReg2))"),
    ("avx512.sinc", ":VMOVSD XmmReg2^XmmOpMask, evexV5_XmmReg, XmmReg1 ",
     "\tZmmReg1 = zext(XmmResult);", "\tZmmReg2 = zext(XmmResult);"),
    ("avx512.sinc", ":VPCOMPRESSD XmmReg2^XmmOpMask32, XmmReg1 ",
     "\tXmmMask = XmmReg1;", "\tXmmMask = XmmReg2;"),
    ("avx512.sinc", ":VPCOMPRESSQ XmmReg2^XmmOpMask64, XmmReg1 ",
     "\tXmmReg2 = vpcompressq_avx512vl( XmmReg1 );\n\tXmmMask = XmmReg1;",
     "\tXmmResult = vpcompressq_avx512vl( XmmReg1 );\n\tXmmMask = XmmReg2;"),
    # `{z}` sets XmmMask=0 when the mask table is built: the merge value must come first.
    *(
        ("avx512.sinc", f":VSQRT{scalar} XmmReg1^XmmOpMask, evexV5_XmmReg, ",
         "\tXmmMask = XmmReg1;\n\tconditionalAssign(",
         "\tXmmMask = XmmReg1;\n\tbuild XmmOpMask;\n\tconditionalAssign(")
        for scalar in ("SD", "SS", "SH")
    ),
    ("avx512_manual.sinc", ":VPMOVDW XmmReg2^XmmOpMask16, YmmReg1 ",
     "ZmmReg2 = zext(XmmResult[0,64]);", "ZmmReg2 = zext(XmmResult);"),
    ("avx512_manual.sinc", ":VCVTPS2PH XmmReg2^XmmOpMask, YmmReg1,",
     "ZmmReg2 = zext(XmmResult[0,64]);", "ZmmReg2 = zext(XmmResult);"),
    ("avx512_manual.sinc", ":VPMOVQD XmmReg2^XmmOpMask32, XmmReg1 ",
     "ZmmReg2 = zext(XmmResult);", "ZmmReg2 = zext(XmmResult[0,64]);"),
]


def fix_registers(name, text):
    for file, head, old, new in REGISTER_FIXES:
        if file != name:
            continue
        start = text.find("\n" + head)
        assert start >= 0 and text.find("\n" + head, start + 1) < 0, head
        end = text.index("\n}\n", start)
        block = text[start:end]
        if new in block:
            continue
        assert block.count(old) == 1, (head, old)
        text = text[:start] + block.replace(old, new) + text[end:]
    return text


# The byte and word compress and expand forms with a register destination: the userop is the
# only statement that could merge, and it did not take the destination.
UNMERGED_HEAD = re.compile(r"^:VP(?:COMPRESS|EXPAND)[BW] ((Xmm|Ymm|Zmm)Reg\d)\^")
UNMERGED = 12


def fix_unmerged(lines):
    """Pass the destination (zero under `{z}`) to the userop of the forms that lost it."""
    edits = []
    for i, j, k in constructors(lines):
        head = UNMERGED_HEAD.match(lines[i])
        if not head:
            continue
        destination, length = head.groups()
        call = re.compile(rf"^(\t{length}Result = v\w+\( \w+, {length}OpMask)( \);)$")
        for n in range(j + 1, k):
            matched = call.match(lines[n])
            if matched:
                edits.append((n, [
                    f"\t{length}Mask = {destination};",
                    f"\tbuild {length}OpMask;",
                    f"{matched.group(1)}, {length}Mask{matched.group(2)}",
                ]))
    for n, new in reversed(edits):
        lines[n : n + 1] = new
    return len(edits)


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    root = Path(sys.argv[1])
    macros = root / "macros.sinc"
    text = macros.read_text()
    if "macro maskedStore(" not in text:
        macros.write_text(text.rstrip("\n") + "\n" + MASKED_STORE)
        print(f"patched {macros}")
    else:
        print(f"unchanged {macros}")

    found = 0
    unmerged = 0
    for name in ("avx512.sinc", "avx512_manual.sinc"):
        path = root / name
        old = path.read_text()
        lines = fix_registers(name, old).split("\n")
        unmerged += fix_unmerged(lines)
        targets = []
        for i, j, k in constructors(lines):
            head = HEAD.match(lines[i])
            if "evexOpmask" in head.group(3):
                continue
            if DEST.match(head.group(2).split(",")[0].strip()):
                targets.append((i, j, k))
        found += len(targets)
        for i, j, k in reversed(targets):
            lines[i : k + 1] = rewrite(lines, i, j, k)
        new = "\n".join(lines)
        if new != old:
            path.write_text(new)
            print(f"patched {path}: {len(targets)} memory destinations")
        else:
            print(f"unchanged {path}")
    assert found in (0, TARGETS), f"{found} constructors to patch, expected {TARGETS}"
    assert unmerged in (0, UNMERGED), f"{unmerged} unmerged forms, expected {UNMERGED}"


if __name__ == "__main__":
    main()
