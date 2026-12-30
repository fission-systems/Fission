#!/usr/bin/env python3
"""AVR8 lifts that the AVR Instruction Set Manual (and QEMU) contradict.

* CALL, RCALL, ICALL, EICALL and RET/RETI kept the return address little-endian in data
  memory. The hardware pushes the low byte first, so it sits at the higher address. Push and
  pop cancelled each other, but `pop`ping a return address (setjmp) read the bytes reversed.
* ADD, ADC, SUB, SBC, SUBI, SBCI, CP, CPC, CPI and NEG never wrote the half-carry flag H.
* ADIW computed V from the register pair it had already updated.
* LDS/STS of the data addresses of SPL, SPH and SREG reached plain memory, not the stack
  pointer or the flags (only IN/OUT did).
* FMUL, FMULS and FMULSU lifted to an opaque user operation (and were named `fracmul*`).
* ELPM decoded only with a 3-byte program counter; the parts with 128 KiB of flash have a
  2-byte one. `codebyte` is now 3 bytes wide in every variant so that RAMPZ:Z fits.

Usage: apply_avr8_flags_stack_and_fmul.py avr8.sinc   (in place; idempotent)
After it, recompile the AVR8 slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import sys

MARK = "macro setHflag("


def replace(text, old, new, count=1):
    found = text.count(old)
    assert found == count, "expected %d of %r, found %d" % (count, old, found)
    return text.replace(old, new)


def between(text, start, end, new):
    """Replace from the unique line `start` up to (not including) the unique `end`."""
    assert text.count(start) == 1, start
    assert text.count(end) == 1, end
    head, tail = text.index(start), text.index(end)
    assert head < tail, (start, end)
    return text[:head] + new + text[tail:]


STACK = """@if PCBYTESIZE == "2"
# The return address is big-endian in memory: the low byte is pushed first.
macro pushPC(val) {
	local swapped:2 = (val << 8) | (val >> 8);
	SP = SP - 1;
	*[mem]:2 SP = swapped;
	SP = SP - 1;
}

macro popPC(val) {
	SP = SP + 1;
	local swapped:2 = *[mem]:2 SP;
	val = (swapped << 8) | (swapped >> 8);
	SP = SP + 1;
}

@else # PCBYTESIZE == 3
macro pushPC(val) {
	local swapped:3 = (val << 16) | (val & 0xff00) | (val >> 16);
	SP = SP - 2;
	*[mem]:3 SP = swapped;
	SP = SP - 1;
}

macro popPC(val) {
	SP = SP + 1;
	local swapped:3 = *[mem]:3 SP;
	val = (swapped << 16) | (swapped & 0xff00) | (swapped >> 16);
	SP = SP + 2;
}

@endif

"""

HFLAG = """# Carry out of, or borrow into, bit 3 of an 8-bit add or subtract.
macro setHflag(a,b,result) {
	$(Hflag) = ((a ^ b ^ result) & 0x10) != 0;
}

macro setSflag() {"""

FRACMUL = """# Fractional multiply: C is bit 15 of the product, R1:R0 is the product shifted left once.
macro setFracMul(product) {
	$(Cflag) = (product s< 0);
	R1R0 = product << 1;
	$(Zflag) = (R1R0 == 0);
}

:fmul RdHi3,RrHi3                is phase=1 & ophi8=0x3 & opbit7=0 & opbit3=1 & RdHi3 & RrHi3 {
	a:2 = zext(RdHi3);
	b:2 = zext(RrHi3);
	local product:2 = a * b;
	setFracMul(product);
}
:fmuls RdHi3,RrHi3               is phase=1 & ophi8=0x3 & opbit7=1 & opbit3=0 & RdHi3 & RrHi3 {
	a:2 = sext(RdHi3);
	b:2 = sext(RrHi3);
	local product:2 = a * b;
	setFracMul(product);
}
:fmulsu RdHi3,RrHi3              is phase=1 & ophi8=0x3 & opbit7=1 & opbit3=1 & RdHi3 & RrHi3 {
	a:2 = sext(RdHi3);
	b:2 = zext(RrHi3);
	local product:2 = a * b;
	setFracMul(product);
}

"""

DATA_DEFINES = """# Data addresses of SPL, SPH and SREG: I/O addresses 0x3d-0x3f plus IO_START.
@if IO_START == "0"
@define SPL_DATA "0x3d"
@define SPH_DATA "0x3e"
@define SREG_DATA "0x3f"
@else
@define SPL_DATA "0x5d"
@define SPH_DATA "0x5e"
@define SREG_DATA "0x5f"
@endif

"""

TOUCH = """# The word of program memory a byte address falls in, read for reference recovery only.
macro touchFlashWord(byteptr) {
	local word:3 = byteptr >> 1;
@if PCBYTESIZE == "2"
	local falseRead:1 = *[code]:1 word:2;
@else
	local falseRead:1 = *[code]:1 word;
@endif
}

"""

LDS_SPECIAL = """:lds RdFull,SPL                  is phase=1 & ophi7=0x48 & oplow4=0 & RdFull; next16=$(SPL_DATA) & SPL {
	RdFull = SPL;
}
:lds RdFull,SPH                  is phase=1 & ophi7=0x48 & oplow4=0 & RdFull; next16=$(SPH_DATA) & SPH {
	RdFull = SPH;
}
:lds RdFull,SREG                 is phase=1 & ophi7=0x48 & oplow4=0 & RdFull; next16=$(SREG_DATA) & SREG {
	loadSREG(RdFull);
}
"""

STS_SPECIAL = """:sts SPL,RdFull                  is phase=1 & ophi7=0x49 & oplow4=0 & RdFull; next16=$(SPL_DATA) & SPL {
	SPL = RdFull;
}
:sts SPH,RdFull                  is phase=1 & ophi7=0x49 & oplow4=0 & RdFull; next16=$(SPH_DATA) & SPH {
	SPH = RdFull;
}
:sts SREG,RdFull                 is phase=1 & ophi7=0x49 & oplow4=0 & RdFull; next16=$(SREG_DATA) & SREG {
	storeSREG(RdFull);
}
"""


def return_address_order(text):
    # Return address byte order.
    text = between(text, '@if PCBYTESIZE == "2"\nmacro pushPC(val) {', "macro push8(val) {", STACK)
    return text


def half_carry(text):
    # Half-carry.
    text = replace(text, "# .slaspec shortcoming: Hflag isn't computed for most results\nmacro setSflag() {", HFLAG)
    text = replace(
        text,
        "	$(Cflag) = (pre < sub);\n	setResultFlags(x);\n	$(Sflag) = pre s< sub;\n",
        "	$(Cflag) = (pre < sub);\n	setHflag(pre,sub,x);\n	setResultFlags(x);\n	$(Sflag) = pre s< sub;\n",
    )
    text = replace(
        text,
        "	$(Cflag) = (pre < sub) || (partial < $(Cflag));\n",
        "	$(Cflag) = (pre < sub) || (partial < $(Cflag));\n	setHflag(pre,sub,x);\n",
    )
    text = replace(
        text,
        "	$(Vflag) = scarry(RdFull, RrFull) ^^ scarry(RdFull + RrFull, $(Cflag));\n",
        "	$(Vflag) = scarry(RdFull, RrFull) ^^ scarry(RdFull + RrFull, $(Cflag));\n"
        "	setHflag(RdFull,RrFull,res);\n",
    )
    # ADC read the new C for V: the flags must see the carry that went in.
    text = replace(
        text,
        "	$(Cflag) = carry(RdFull, RrFull) || carry(RdFull + RrFull, $(Cflag));\n"
        "	$(Vflag) = scarry(RdFull, RrFull) ^^ scarry(RdFull + RrFull, $(Cflag));\n",
        "	local carryIn = $(Cflag);\n"
        "	$(Cflag) = carry(RdFull, RrFull) || carry(RdFull + RrFull, carryIn);\n"
        "	$(Vflag) = scarry(RdFull, RrFull) ^^ scarry(RdFull + RrFull, carryIn);\n",
    )
    text = replace(
        text,
        "	$(Vflag) = scarry(RdFull,RrFull);\n	setResultFlags(res);\n",
        "	$(Vflag) = scarry(RdFull,RrFull);\n	setHflag(RdFull,RrFull,res);\n	setResultFlags(res);\n",
    )
    # CP does not go through the subtract macro.
    text = replace(
        text,
        "	$(Vflag) = sborrow(RdFull,RrFull);\n	setResultFlags(x);\n",
        "	$(Vflag) = sborrow(RdFull,RrFull);\n	setHflag(RdFull,RrFull,x);\n	setResultFlags(x);\n",
    )
    text = replace(
        text,
        "	RdFull = -RdFull;\n	$(Vflag) = (RdFull == 0x80);\n",
        "	$(Hflag) = ((RdFull & 0x0f) != 0);\n	RdFull = -RdFull;\n	$(Vflag) = (RdFull == 0x80);\n",
    )
    return text


def adiw_overflow(text):
    # ADIW overflow.
    text = replace(text, "	$(Vflag) = scarry(Rdw2,zext(K6));\n", "	$(Vflag) = scarry(pre,zext(K6));\n")
    return text


def special_data_addresses(text):
    # SPL, SPH and SREG by data address.
    text = replace(text, "# mem space should really be the default", DATA_DEFINES + "# mem space should really be the default")
    lds = ":lds RdFull,next16memPtrVal1     is"
    text = replace(text, lds, LDS_SPECIAL + lds)
    sts = ":sts next16memPtrVal1,RdFull     is"
    text = replace(text, sts, STS_SPECIAL + sts)
    return text


def fractional_multiplies(text):
    # Fractional multiplies.
    text = between(
        text,
        "# Manual uses fmul.  I prefer fracmul",
        ":icall                           is",
        FRACMUL,
    )
    return text


def codebyte_pointers(text):
    # Every pointer into `codebyte` is now 3 bytes, and `code` pointers stay PC-sized.
    text = replace(text, "macro push8(val) {", TOUCH + "macro push8(val) {")
    for indent in ("\t", "    "):
        for size in (1, 2):
            old = "%slocal falseRead:1 = *[code]:%d (ptr >> 1);\n" % (indent, size)
            text = text.replace(old, "%stouchFlashWord(ptr);\n" % indent)
    text = text.replace("  local falseRead:1 = *[code]:1 (ptr >> 1);\n", "  touchFlashWord(ptr);\n")
    text = replace(text, "local falseWrite:1 = *[code]:1 (ptr >> 1);", "touchFlashWord(ptr);", 2)
    assert "falseRead:1 = *[code]:1 (ptr" not in text and "*[code]:2 (ptr" not in text
    for old in ("ptr:$(PCBYTESIZE) = zext(Z);\n\ttouch", "ptr:$(PCBYTESIZE) = zext(Z);\n  touch"):
        text = text.replace(old, old.replace("$(PCBYTESIZE)", "3"))
    text = replace(text, "ptr:$(PCBYTESIZE) = zext(Z) << 1;", "ptr:3 = zext(Z) << 1;", 2)
    return text


def elpm_two_byte_pc(text):
    # ELPM with a 2-byte program counter.
    text = replace(
        text,
        "define space codebyte type=ram_space size=$(PCBYTESIZE) wordsize=1;",
        "# RAMPZ:Z is 24 bits, whatever the program counter's width.\n"
        "define space codebyte type=ram_space size=3 wordsize=1;",
    )
    text = replace(text, '@if PCBYTESIZE == "3"\n:elpm ', ":elpm ")
    text = replace(text, "	RAMPZ = ptr[16,8];\n}\n\n@endif\n", "	RAMPZ = ptr[16,8];\n}\n")
    return text


def rewrite(text):
    if MARK in text:
        return text
    for fix in (
        return_address_order,
        half_carry,
        adiw_overflow,
        special_data_addresses,
        fractional_multiplies,
        codebyte_pointers,
        elpm_two_byte_pc,
    ):
        text = fix(text)
    return text


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    with open(path, "w", newline="") as f:
        f.write(rewrite(text))
