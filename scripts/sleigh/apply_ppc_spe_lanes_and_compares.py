#!/usr/bin/env python3
"""PowerPC SPE vector word operations, compares, signed word multiplies and brinc.

EREF (Book E and e500), SPE APU:
- The word lanes are independent. evaddw, evsubfw, evnand, evnor, evorc, eveqv and evneg computed
  in 64 bits, so a carry, borrow or complement of the low lane overwrote the high one. evslwi,
  evaddiw and evsubifw did the same, and evsubifw masked its low lane to zero. evaddw,
  evsubfw, evand and evandc also wrote ACC, which they do not. evxor wrote an AltiVec register.
- evslw, evrlw, evsrws and evsrwu take the count from the low 6 bits (evrlw: 5) of the same lane
  of rB. evslw and evrlw read the high bits of the lane, evsrws/evsrwu read 5 bits.
- evextsb and evextsh extended the most significant byte or halfword of each lane instead of the
  least significant one.
- evcntlsw, evsrwis, evsrwiu, evsplati, evsplatfi and evrlw(i) were opaque userops, and evabs and
  evrndw computed wrong values.
- evcmp{eq,gts,gtu,lts,ltu} wrote the CR field number (a constant) instead of the CR field, always
  found both lanes true, and did not build ch || cl || (ch|cl) || (ch&cl).
- evmwsmi, evmwsmia, evmwsmiaa and evmwsmian multiply the low words of rA and rB as signed values.
- efscfui and evfscfui convert an unsigned word.
- efscfsi and evfscfsi converted 0x80000000 to +2^31.
- brinc (16 bits, as e500 implements it) was not reachable from the e500 languages. It writes the
  low word of rD only.

Usage: apply_ppc_spe_lanes_and_compares.py PowerPC   (in place; idempotent)
After it, recompile the PowerPC slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import os
import re
import sys

MARK = "# Fission: word lanes (apply_ppc_spe_lanes_and_compares.py)"


def replace_constructor(text, mnemonic, new):
    """Replace the whole constructor `:mnemonic ... { ... }` by `new`."""
    found = list(re.finditer(r"^:%s[ \t][^{]*\{" % re.escape(mnemonic), text, re.M))
    assert len(found) == 1, "%s: %d constructors" % (mnemonic, len(found))
    start = found[0].start()
    end = text.index("\n}", found[0].end()) + 3
    return text[:start] + new + text[end:]


def lanes(head, body, operands="ab", setup=()):
    """A constructor computing `lo` and `hi` from `body`, with `{a}`/`{b}` the lane's words."""
    out = [head + " {"]
    out += ["\t" + line for line in setup]
    for lane, part in (("lo", "%s:4"), ("hi", "%s(4)")):
        names = {}
        for operand in operands:
            name = operand + lane
            out.append("\tlocal %s:4 = %s;" % (name, part % operand.upper()))
            names[operand] = name
        out.append("\tlocal %s:4 = 0;" % lane)
        for line in body:
            out.append("\t" + line.format(r=lane, lane=lane, **names))
    out.append("\tD = (zext(hi) << 32) | zext(lo);")
    out.append("}")
    return "\n".join(out) + "\n"


def word_ops():
    d_ab = ":%s D,A,B is OP=4 & D & A & B & XOP_0_10=0x%X"
    d_a = ":%s D,A is OP=4 & D & A & XOP_0_10=0x%X & BITS_11_15=0"
    d_a_imm = ":%s D,A,EVUIMM is OP=4 & D & A & EVUIMM & XOP_0_10=0x%X"
    yield "evand", lanes(d_ab % ("evand", 0x211), ["{r} = {a} & {b};"])
    yield "evandc", lanes(d_ab % ("evandc", 0x212), ["{r} = {a} & ~{b};"])
    yield "evxor", lanes(d_ab % ("evxor", 534), ["{r} = {a} ^ {b};"])
    yield "evcntlzw", lanes(d_a % ("evcntlzw", 0x20D), ["{r} = lzcount({a});"], "a")
    yield "evaddw", lanes(d_ab % ("evaddw", 0x200), ["{r} = {a} + {b};"])
    yield "evsubfw", lanes(d_ab % ("evsubfw", 0x204), ["{r} = {b} - {a};"])
    yield "evnand", lanes(d_ab % ("evnand", 0x21E), ["{r} = ~({a} & {b});"])
    yield "evnor", lanes(d_ab % ("evnor", 0x218), ["{r} = ~({a} | {b});"])
    yield "evorc", lanes(d_ab % ("evorc", 0x21B), ["{r} = {a} | ~{b};"])
    yield "eveqv", lanes(d_ab % ("eveqv", 0x219), ["{r} = ~({a} ^ {b});"])
    yield "evneg", lanes(d_a % ("evneg", 0x209), ["{r} = -{a};"], "a")
    yield "evabs", lanes(
        d_a % ("evabs", 0x208),
        ["local sign_{lane}:4 = {a} s>> 31;", "{r} = ({a} ^ sign_{lane}) - sign_{lane};"], "a")
    yield "evextsb", lanes(d_a % ("evextsb", 0x20A), ["{r} = sext({a}:1);"], "a")
    yield "evextsh", lanes(d_a % ("evextsh", 0x20B), ["{r} = sext({a}:2);"], "a")
    yield "evslw", lanes(d_ab % ("evslw", 0x224), ["{r} = {a} << ({b} & 0x3f);"])
    yield "evrlw", lanes(
        d_ab % ("evrlw", 0x228),
        ["local n_{lane}:4 = {b} & 0x1f;",
         "{r} = ({a} << n_{lane}) | ({a} >> (32 - n_{lane}));"])
    yield "evrlwi", lanes(
        d_a_imm % ("evrlwi", 0x22A),
        ["local n_{lane}:4 = EVUIMM;",
         "{r} = ({a} << n_{lane}) | ({a} >> (32 - n_{lane}));"], "a")
    yield "evsrws", lanes(
        ":evsrws D,A,B is OP=4 & D & A & B & XOP_0_10=545", ["{r} = {a} s>> ({b} & 0x3f);"])
    yield "evsrwu", lanes(
        ":evsrwu D,A,B is OP=4 & D & A & B & XOP_0_10=544", ["{r} = {a} >> ({b} & 0x3f);"])
    yield "evslwi", lanes(d_a_imm % ("evslwi", 0x226), ["{r} = {a} << EVUIMM;"], "a")
    yield "evaddiw", lanes(
        ":evaddiw D,B,BU_UIMM is OP=4 & D & BU_UIMM & B & XOP_0_10=0x202",
        ["{r} = {b} + zext(uimm);"], "b", setup=("local uimm:1 = BU_UIMM;",))
    yield "evsubifw", lanes(
        ":evsubifw D,BITS_16_20,B is OP=4 & D & BITS_16_20 & B & XOP_0_10=0x206",
        ["{r} = {b} - uimm;"], "b", setup=("local uimm:4 = BITS_16_20;",))
    yield "evsrwis", lanes(d_a_imm % ("evsrwis", 0x223), ["{r} = {a} s>> EVUIMM;"], "a")
    yield "evsrwiu", lanes(d_a_imm % ("evsrwiu", 0x222), ["{r} = {a} >> EVUIMM;"], "a")
    yield "evrndw", lanes(
        ":evrndw D,A is OP=4 & A & D & UIMM & XOP_0_10=0x20C",
        ["{r} = ({a} + 0x8000) & 0xffff0000;"], "a")
    yield "evcntlsw", lanes(
        d_a % ("evcntlsw", 0x20E), ["{r} = lzcount({a} ^ ({a} s>> 31));"], "a")
    for name, opcode, value in (("evsplati", 0x229, "sext(field)"),
                                ("evsplatfi", 0x22B, "zext(field) << 27")):
        yield name, (
            ":%s D,BU_SIMM is OP=4 & D & BU_SIMM & XOP_0_10=0x%X {\n"
            "\tlocal field:1 = BU_SIMM;\n%s"
            "\tlocal value:4 = %s;\n\tD = (zext(value) << 32) | zext(value);\n}\n" % (
                name, opcode,
                "\tfield = (field << 3) s>> 3;\n" if name == "evsplati" else "", value))


def compares():
    for name, opcode, op in (("evcmpeq", 0x234, "=="), ("evcmpgts", 0x231, "s>"),
                             ("evcmpgtu", 0x230, ">"), ("evcmplts", 0x233, "s<"),
                             ("evcmpltu", 0x232, "<")):
        yield name, (
            ":%s CRFD,A,B is OP=4 & CRFD & A & B & XOP_0_10=0x%X & BITS_21_22=0 {\n"
            "\tlocal ah:4 = A(4);\n\tlocal al:4 = A:4;\n"
            "\tlocal bh:4 = B(4);\n\tlocal bl:4 = B:4;\n"
            "\tlocal ch:1 = ah %s bh;\n\tlocal cl:1 = al %s bl;\n"
            "\tCRFD = (ch << 3) | (cl << 2) | ((ch | cl) << 1) | (ch & cl);\n}\n"
            % (name, opcode, op, op))


def signed_multiplies():
    for name, opcode, last in (("evmwsmi", 1113, "D = product;"),
                               ("evmwsmia", 0x479, "D = product;\n\tACC = D;"),
                               ("evmwsmiaa", 1369, "D = ACC + product;\n\tACC = D;"),
                               ("evmwsmian", 1497, "D = ACC - product;\n\tACC = D;")):
        number = "0x%X" % opcode if opcode == 0x479 else str(opcode)
        yield name, (
            ":%s D,A,B is OP=4 & D & A & B & XOP_0_10=%s {\n"
            "\tlocal al:4 = A:4;\n\tlocal bl:4 = B:4;\n"
            "\tlocal product:8 = sext(al) * sext(bl);\n\t%s\n}\n" % (name, number, last))


BRINC = """
# Bit Reversed Increment over the 16 bits e500 implements. The languages that
# include ppc_isa.sinc have its brinc.
@ifdef E500
macro reverse16(value) {
	value = ((value & 0xff00) >> 8) | ((value & 0x00ff) << 8);
	value = ((value & 0xf0f0) >> 4) | ((value & 0x0f0f) << 4);
	value = ((value & 0xcccc) >> 2) | ((value & 0x3333) << 2);
	value = ((value & 0xaaaa) >> 1) | ((value & 0x5555) << 1);
}

:brinc D,A,B is OP=4 & XOP_0_10=527 & D & A & B {
	local a:2 = A:2;
	local mask:2 = B:2;
	local value:2 = a | ~mask;
	reverse16(value);
	value = value + 1;
	reverse16(value);
	local low:4 = (A:4 & 0xffff0000) | zext(value & mask);
	D = (D & 0xffffffff00000000) | zext(low);
}
@endif
"""


def signed_conversion(text, mnemonic):
    """`int2float` is signed already; negating first turns INT_MIN into +2^31."""
    start = text.index(":%s " % mnemonic)
    end = text.index("\n}", start)
    body = re.sub(
        r"(tmp\w) = int2float\( -\( ([^;]+?) \) \);(.*?)\n[ \t]*# negate the float\n[ \t]*\1 = f-\( \1 \);",
        r"\1 = int2float( \2 );\3", text[start:end], flags=re.S)
    return text[:start] + body + text[end:]


def rewrite_apu(text):
    if MARK in text:
        return text
    for name, new in list(word_ops()) + list(compares()):
        text = replace_constructor(text, name, new)
    text = replace_constructor(text, "evmwsmia", dict(signed_multiplies())["evmwsmia"])
    return text + "\n" + MARK + "\n" + BRINC


def rewrite_efv(text):
    text = signed_conversion(text, "evfscfsi")
    if "sext(al) * sext(bl)" in text:
        return text
    multiplies = dict(signed_multiplies())
    for name in ("evmwsmi", "evmwsmiaa", "evmwsmian"):
        text = replace_constructor(text, name, multiplies[name])
    start = text.index(":evfscfui ")
    end = text.index("\n}", start)
    body = text[start:end]
    for name in ("tmpC", "tmpD"):
        source = "%s:4 = int2float( tmpE );" % name
        assert body.count(source) == 1, source
        wide = "wide%s:8 = zext(tmpE);\n   %s:4 = int2float( wide%s );" % (name, name, name)
        body = body.replace(source, wide)
    return text[:start] + body + text[end:]


def rewrite_scalar(text):
    text = signed_conversion(text, "efscfsi")
    old = "   tmp:4 = int2float( B:4 );\n"
    start = text.index(":efscfui ")
    end = text.index("\n}", start)
    body = text[start:end + 1]
    if "zext(B:4)" in body:
        return text
    assert body.count(old) == 1
    body = body.replace(old, "   wide:8 = zext(B:4);\n   tmp:4 = int2float( wide );\n")
    return text[:start] + body + text[end + 1:]


if __name__ == "__main__":
    root = sys.argv[1]
    for name, rewrite in (("SPE_APU.sinc", rewrite_apu), ("SPE_EFV.sinc", rewrite_efv),
                          ("Scalar_SPFP.sinc", rewrite_scalar)):
        path = os.path.join(root, name)
        with open(path, newline="") as f:
            text = f.read()
        text = rewrite(text)
        with open(path, "w", newline="") as f:
            f.write(text)
