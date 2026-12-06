#!/usr/bin/env python3
"""Seven x86 lifts that disagree with the Intel SDM (found by triaging the fixes the
Kuna decompiler made to its copy of the Ghidra specs against Fission's 12.2 files).

Each item is judged by what the instruction does (Intel SDM), not by Kuna's text.
Evidence: the SDM sections named below plus a before/after lift of the encodings in
`crates/fission-sleigh/tests/integration/x86_kuna_parity.rs`; no x86 host was available for a native run.

1. A REX prefix followed by a legacy prefix (Vol. 2A, 2.2.1: "a REX prefix must immediately
   precede the opcode byte or the two-byte opcode escape; if it is followed by another
   prefix, it is ignored"). Upstream reads the second prefix byte as the opcode and the
   decode fails: `f3 48 67 ab` and `48 67 f3 48 a5` were not instructions. A constructor,
   x86-64 only, now undoes the REX (its bits and its operand size, which was 16 bits after a
   0x66 and is 32 otherwise) and decodes on from the legacy prefix.

2. VMX status flags (Vol. 3C, 31.2 "Conventions": VMsucceed clears CF, PF, AF, ZF, SF and
   OF; VMfailInvalid sets CF and clears the others; VMfailValid sets ZF and clears the
   others). Upstream wrote no flag, so a `jbe`/`setna`/`jc`/`jz` after VMWRITE, VMXON,
   VMLAUNCH, ... tested whatever was there before. The userops of INVEPT, INVVPID, VMCLEAR,
   VMLAUNCH, VMRESUME, VMPTRLD, VMWRITE, VMXOFF and VMXON now return the status (0 = success,
   1 = VMfailValid, 2 = VMfailInvalid, the values the `__vmx_*` intrinsics return) and
   `vmxflags` sets the flags from it; VMREAD keeps its value result and takes the status from
   the new `vmx_status` userop. VMPTRST stores the VMCS pointer to its operand (upstream
   passed the operand to the userop as an input, so no write was visible) and always
   succeeds.

3. UIRET and TESTUI (Vol. 2B). UIRET pops RIP, RFLAGS and RSP, in that order, and RSP
   becomes the third value. Upstream popped straight into RSP, and the macro's `RSP = RSP +
   8` then ran on the new value, leaving RSP 8 too high. TESTUI is "CF := UIF; ZF := AF :=
   OF := PF := SF := 0"; upstream wrote CF only.

4. The AVX-512PF gather prefetches VGATHERPF{0,1}{D,Q}P{S,D} (Vol. 2C). Their operand is a
   VSIB memory operand (base + vector index * scale), as VSCATTERPF's already is. Upstream
   decoded them as a plain `m32`/`m64`, so the ZMM/YMM index register was read as a general
   register (`[RAX + RAX*4]`) and a dword was loaded that the instruction never reads. They
   now take the `z_vm32z`/`y_vm32y`/`z_vm64z` operand, and a prefetch hint reads nothing.
   In a 32-bit build `z_vm64z` is defined (as `vMem32z`) because these forms are legal
   there.

5. BOUND (Vol. 2A): "if the index is outside the bounds [lower, upper] (signed, inclusive),
   #BR is raised"; the operand is two adjacent 16- or 32-bit signed limits. Upstream lifted
   it to no operations, so the check disappeared. It now loads both limits at the operand
   width and calls the side-effecting userops `x86_bound_check16`/`x86_bound_check32`
   (index, lower, upper), with no output. Invalid in 64-bit mode, so only `x86.sla` changes.

6. 32-bit register results of RDTSC, RDPMC and XGETBV (Vol. 2B/2A: the 64-bit result is
   placed in EDX:EAX, and "in 64-bit mode the high-order 32 bits of RAX and RDX are
   cleared", like every 32-bit register write there). Upstream wrote EAX/EDX as bare
   subregisters and kept the old RAX[63:32] and RDX[63:32]; they now `build check_EAX_dest`
   and `check_EDX_dest` as the other 32-bit writes do. RDTSC is Kuna's #574; RDPMC and
   XGETBV had the same shape.

7. Near CALL/JMP/Jcc/XBEGIN with a 16-bit operand size in 32-bit protected mode (Vol. 2A,
   CALL/JMP/Jcc: "IF OperandSize = 16 THEN tempEIP := tempEIP AND 0000FFFFH"): the target is
   the sum truncated to 16 bits. Upstream's `rel16` kept the high half of the next
   instruction's address, so `66 e8 00 00` at 0x401000 branched to 0x401004 instead of
   0x1004. The mask applies only after a 0x66 prefix (`prefix_66=1`) in the 32-bit
   build: the 32-bit default operand size was overridden. The 16-bit modes, where 16 bits is
   the default, keep upstream's flat-address arithmetic (the segment is part of the flat
   address there; `x86.pspec` leaves `protectedMode` at 0, so that field cannot tell them
   apart), and the 64-bit build is untouched.

Usage: apply_x86_kuna_parity.py LANG_DIR      (LANG_DIR is crates/fission-sleigh/specs/languages/x86)
It edits ia.sinc and avx512.sinc in place and is idempotent. Recompile x86.slaspec and
x86-64.slaspec with the Ghidra `support/sleigh` of the same release and refresh
MANIFEST.sha256.json.
"""
import re
import sys
from pathlib import Path


def edit(text, name, old, new):
    if new in text:
        return text
    assert text.count(old) == 1, f"{name}: found {text.count(old)} times"
    return text.replace(old, new)


VMX_OLD_NEW = [
    # 64-bit build
    (
        "INVEPT64",
        "m128 { invept(Reg64, m128); }\n",
        "m128 { local status:4 = invept(Reg64, m128); vmxflags(status); }\n",
    ),
    (
        "INVVPID64",
        "m128 { invvpid(Reg64, m128); }\n",
        "m128 { local status:4 = invvpid(Reg64, m128); vmxflags(status); }\n",
    ),
    (
        "VMCLEAR64",
        "reg_opcode=6 ) ... & m64 { vmclear(m64); }\n#TODO: this launches",
        "reg_opcode=6 ) ... & m64 { local status:4 = vmclear(m64); vmxflags(status); }\n#TODO: this launches",
    ),
    (
        "VMLAUNCH64",
        "byte=0xc2                          { vmlaunch(); }\n#TODO: this resumes",
        "byte=0xc2                          { local status:4 = vmlaunch(); vmxflags(status); }\n#TODO: this resumes",
    ),
    (
        "VMRESUME64",
        "byte=0xc3                          { vmresume(); }\n#TODO: this loads",
        "byte=0xc3                          { local status:4 = vmresume(); vmxflags(status); }\n#TODO: this loads",
    ),
    (
        "VMPTRLD64",
        "& m64 { vmptrld(m64); }\n#TODO: stores",
        "& m64 { local status:4 = vmptrld(m64); vmxflags(status); }\n#TODO: stores",
    ),
    (
        "VMPTRST64",
        "reg_opcode=7 ) ... & m64  { vmptrst(m64); }\n:VMREAD rm64",
        "reg_opcode=7 ) ... & m64  { m64 = vmptrst(); vmxsucceed(); }\n:VMREAD rm64",
    ),
    (
        "VMREAD64",
        "rm64 & Reg64 ...     { rm64 = vmread(Reg64); }\n",
        "rm64 & Reg64 ...     { rm64 = vmread(Reg64); local status:4 = vmx_status(); vmxflags(status); }\n",
    ),
    (
        "VMWRITE64",
        "rm64 & Reg64 ...    { vmwrite(rm64,Reg64); }\n",
        "rm64 & Reg64 ...    { local status:4 = vmwrite(rm64,Reg64); vmxflags(status); }\n",
    ),
    (
        "VMXOFF64",
        "byte=0xc4                           { vmxoff(); }\n:VMXON m64      is $(LONGMODE_ON)",
        "byte=0xc4                           { local status:4 = vmxoff(); vmxflags(status); }\n:VMXON m64      is $(LONGMODE_ON)",
    ),
    (
        "VMXON64",
        "& m64  { vmxon(m64); }\n@else",
        "& m64  { local status:4 = vmxon(m64); vmxflags(status); }\n@else",
    ),
    # 32-bit build
    (
        "INVEPT32",
        "m128 { invept(Reg32, m128); }\n",
        "m128 { local status:4 = invept(Reg32, m128); vmxflags(status); }\n",
    ),
    (
        "INVVPID32",
        "m128 { invvpid(Reg32, m128); }\n",
        "m128 { local status:4 = invvpid(Reg32, m128); vmxflags(status); }\n",
    ),
    (
        "VMCLEAR32",
        ":VMCLEAR m64    is vexMode=0 & $(PRE_66) & byte=0x0f; byte=0xc7; ( mod != 0b11 & reg_opcode=6 ) ... & m64 { vmclear(m64); }\n",
        ":VMCLEAR m64    is vexMode=0 & $(PRE_66) & byte=0x0f; byte=0xc7; ( mod != 0b11 & reg_opcode=6 ) ... & m64 { local status:4 = vmclear(m64); vmxflags(status); }\n",
    ),
    (
        "VMLAUNCH32",
        ":VMLAUNCH       is vexMode=0 & byte=0x0f; byte=0x01; byte=0xc2                          { vmlaunch(); }\n",
        ":VMLAUNCH       is vexMode=0 & byte=0x0f; byte=0x01; byte=0xc2                          { local status:4 = vmlaunch(); vmxflags(status); }\n",
    ),
    (
        "VMRESUME32",
        ":VMRESUME       is vexMode=0 & byte=0x0f; byte=0x01; byte=0xc3                          { vmresume(); }\n",
        ":VMRESUME       is vexMode=0 & byte=0x0f; byte=0x01; byte=0xc3                          { local status:4 = vmresume(); vmxflags(status); }\n",
    ),
    (
        "VMPTRLD32",
        ":VMPTRLD m64    is vexMode=0 & byte=0x0f; byte=0xc7; ( mod != 0b11 & reg_opcode=6 ) ... & m64 { vmptrld(m64); }\n",
        ":VMPTRLD m64    is vexMode=0 & byte=0x0f; byte=0xc7; ( mod != 0b11 & reg_opcode=6 ) ... & m64 { local status:4 = vmptrld(m64); vmxflags(status); }\n",
    ),
    (
        "VMPTRST32",
        ":VMPTRST m64    is vexMode=0 & byte=0x0f; byte=0xc7; ( mod != 0b11 & reg_opcode=7 ) ... & m64  { vmptrst(m64); }\n",
        ":VMPTRST m64    is vexMode=0 & byte=0x0f; byte=0xc7; ( mod != 0b11 & reg_opcode=7 ) ... & m64  { m64 = vmptrst(); vmxsucceed(); }\n",
    ),
    (
        "VMREAD32",
        "{ rm32 = vmread(Reg32); build check_rm32_dest; }\n",
        "{ rm32 = vmread(Reg32); build check_rm32_dest; local status:4 = vmx_status(); vmxflags(status); }\n",
    ),
    (
        "VMWRITE32",
        "{ vmwrite(rm32,Reg32); build check_Reg32_dest; }\n",
        "{ local status:4 = vmwrite(rm32,Reg32); build check_Reg32_dest; vmxflags(status); }\n",
    ),
    (
        "VMXOFF32",
        ":VMXOFF         is vexMode=0 & byte=0x0f; byte=0x01; byte=0xc4                           { vmxoff(); }\n",
        ":VMXOFF         is vexMode=0 & byte=0x0f; byte=0x01; byte=0xc4                           { local status:4 = vmxoff(); vmxflags(status); }\n",
    ),
    (
        "VMXON32",
        ":VMXON m64      is vexMode=0 & $(PRE_F3) & byte=0x0f; byte=0xc7; ( mod != 0b11 & reg_opcode=6 ) ... & m64  { vmxon(m64); }\n",
        ":VMXON m64      is vexMode=0 & $(PRE_F3) & byte=0x0f; byte=0xc7; ( mod != 0b11 & reg_opcode=6 ) ... & m64  { local status:4 = vmxon(m64); vmxflags(status); }\n",
    ),
]

VMX_MACROS_OLD = "# Intel hardware assisted virtualization opcodes\n\n# All except VMCALL"
VMX_MACROS_NEW = """# Intel hardware assisted virtualization opcodes
#
# Every VMX instruction reports VMsucceed, VMfailValid or VMfailInvalid in the flags (Intel
# SDM Vol. 3C, 31.2): the user-op returns that status as 0, 1 or 2 and vmxflags sets ZF for
# VMfailValid, CF for VMfailInvalid and clears the rest.  VMREAD also produces a value, so
# its status comes from the separate vmx_status user-op.
define pcodeop vmx_status;

macro vmxflags(status) {
	ZF = (status == 1);
	CF = (status == 2);
	OF = 0; SF = 0; AF = 0; PF = 0;
}
macro vmxsucceed() {
	ZF = 0; CF = 0; OF = 0; SF = 0; AF = 0; PF = 0;
}

# All except VMCALL"""

REX_OLD = (
    "# TODO I don't think the following line can really happen because the 66 67 prefix must come before REX prefix\n"
    ":^instruction is $(LONGMODE_ON) & instrPhase=0 & over=0x66 & opsize=2;"
)
REX_NEW = (
    "# A REX prefix followed by a legacy prefix is not the last prefix before the opcode, so the CPU\n"
    "# ignores it (Intel SDM Vol. 2A, 2.2.1): undo it and decode on from the legacy prefix.  Its operand\n"
    "# size is 16 bits after a 0x66 and 32 bits otherwise.\n"
    ":^instruction is $(LONGMODE_ON) & instrPhase=1 & rexprefix=1 & (over=0x66 | over=0x67 | over=0xf2 | over=0xf3 | over=0xf0 | over=0x2e | over=0x36 | over=0x3e | over=0x26 | over=0x64 | over=0x65) & instruction [ instrPhase=0; rexprefix=0; opsize=1 $xor prefix_66; rexWprefix=0; rexRprefix=0; rexXprefix=0; rexBprefix=0; ] {}\n"
    + REX_OLD
)

GATHER = [
    # name, mnemonic, old operand, new vsib operand, mask register old/new
    ("0DPS", "m32", "z_vm32z", "XmmOpMask", "ZmmOpMask"),
    ("0QPS", "m64", "z_vm64z", "XmmOpMask", "ZmmOpMask"),
    ("0DPD", "m32", "y_vm32y", "XmmOpMask", "YmmOpMask"),
    ("0QPD", "m64", "z_vm64z", "XmmOpMask", "ZmmOpMask"),
    ("1DPS", "m32", "z_vm32z", "XmmOpMask", "ZmmOpMask"),
    ("1QPS", "m64", "z_vm64z", "XmmOpMask", "ZmmOpMask"),
    ("1DPD", "m32", "y_vm32y", "XmmOpMask", "YmmOpMask"),
    ("1QPD", "m64", "z_vm64z", "XmmOpMask", "ZmmOpMask"),
]


def fix_gather(text):
    for suffix, old_mem, new_mem, old_mask, new_mask in GATHER:
        op = f"vgatherpf{suffix.lower()}_avx512pf"
        hdr_old = (
            f":VGATHERPF{suffix} {old_mem}^{old_mask}  is $(EVEX_NONE) & $(EVEX_L512) & $(VEX_PRE_66) & $(VEX_0F38)"
        )
        hdr_new = (
            f":VGATHERPF{suffix} {new_mem}^{new_mask}  is $(EVEX_NONE) & $(EVEX_L512) & $(VEX_PRE_66) & $(VEX_0F38)"
        )
        i = text.find(hdr_old)
        if i < 0:
            assert hdr_new in text, f"VGATHERPF{suffix}: neither form found"
            continue
        j = text.index("\n}\n", i)
        block = text[i : j + 3]
        new_block = block.replace(hdr_old, hdr_new, 1)
        new_block = new_block.replace(f" & {old_mask}; byte=", f" & {new_mask}; byte=", 1)
        new_block = new_block.replace(f"... & {old_mem}\n", f"... & {new_mem}\n", 1)
        new_block = re.sub(
            rf"\t{op}\(\s*{old_mem}\s*,\s*{old_mask}\s*\);\n\t# TODO missing destination or side effects\n",
            f"\t{op}( {new_mem}, {new_mask} );\n",
            new_block,
        )
        assert new_block != block and f"{op}( {new_mem}, {new_mask} );" in new_block, suffix
        text = text[:i] + new_block + text[j + 3 :]
    return text


def main():
    lang = Path(sys.argv[1])
    ia_path, avx_path = lang / "ia.sinc", lang / "avx512.sinc"
    ia = ia_path.read_text()
    avx = avx_path.read_text()

    # 1. REX before a legacy prefix
    ia = edit(ia, "REX before a legacy prefix", REX_OLD, REX_NEW)

    # 2. VMX status
    ia = edit(ia, "VMX macros", VMX_MACROS_OLD, VMX_MACROS_NEW)
    for name, old, new in VMX_OLD_NEW:
        ia = edit(ia, name, old, new)

    # 3. UIRET, TESTUI
    ia = edit(
        ia,
        "TESTUI",
        "byte=0x01; byte=0xED { CF = testui(); }\n",
        "byte=0x01; byte=0xED { CF = testui(); OF = 0; SF = 0; ZF = 0; AF = 0; PF = 0; }\n",
    )
    ia = edit(
        ia,
        "UIRET",
        "{ pop88(RIP); pop88(rflags); pop88(RSP); unpackflags(rflags); unpackeflags(rflags); setui(); return [RIP]; }\n",
        "{ pop88(RIP); pop88(rflags); unpackflags(rflags); unpackeflags(rflags); local tmprsp:8 = 0; pop88(tmprsp); RSP = tmprsp; setui(); return [RIP]; }\n",
    )

    # 4. VGATHERPF VSIB operand
    ia = edit(
        ia,
        "z_vm64z in the 32-bit build",
        'z_vm64z: "zmmword ptr "^vMem64z is vMem64z { export vMem64z; }\n@endif\n',
        'z_vm64z: "zmmword ptr "^vMem64z is vMem64z { export vMem64z; }\n@else\nz_vm64z: "zmmword ptr "^vMem32z is vMem32z { export vMem32z; }\n@endif\n',
    )
    avx = fix_gather(avx)

    # 5. BOUND
    ia = edit(
        ia,
        "BOUND16",
        ":BOUND Reg16,m16    is $(LONGMODE_OFF) & vexMode=0 & bit64=0 & opsize=0 & byte=0x62; m16 & Reg16 ...      { }\n",
        ":BOUND Reg16,\"word ptr\" Mem    is $(LONGMODE_OFF) & vexMode=0 & bit64=0 & opsize=0 & byte=0x62; Mem & Reg16 ...      {\n"
        "  local bounds:$(SIZE) = Mem;\n"
        "  local lower:2 = *:2 bounds;\n"
        "  local upper:2 = *:2 (bounds + 2);\n"
        "  x86_bound_check16(Reg16, lower, upper);\n"
        "}\n",
    )
    ia = edit(
        ia,
        "BOUND32",
        ":BOUND Reg32,m32    is $(LONGMODE_OFF) & vexMode=0 & bit64=0 & opsize=1 & byte=0x62; m32 & Reg32 ...      { }\n",
        ":BOUND Reg32,\"dword ptr\" Mem    is $(LONGMODE_OFF) & vexMode=0 & bit64=0 & opsize=1 & byte=0x62; Mem & Reg32 ...      {\n"
        "  local bounds:$(SIZE) = Mem;\n"
        "  local lower:4 = *:4 bounds;\n"
        "  local upper:4 = *:4 (bounds + 4);\n"
        "  x86_bound_check32(Reg32, lower, upper);\n"
        "}\n",
    )
    ia = edit(
        ia,
        "BOUND userops",
        "define pcodeop XRELEASE;   # for XRELEASE prefix\n",
        "define pcodeop XRELEASE;   # for XRELEASE prefix\n"
        "# BOUND raises #BR for an index outside the signed limits [lower, upper] (Intel SDM Vol. 2A).\n"
        "# Defined after XRELEASE so the ids of swi..XRELEASE (X86_FALLBACK_USEROPS) do not move.\n"
        "define pcodeop x86_bound_check16;\n"
        "define pcodeop x86_bound_check32;\n",
    )

    # 6. RDTSC, RDPMC, XGETBV: the 32-bit results zero-extend in 64-bit mode
    ia = edit(
        ia,
        "RDTSC",
        ":RDTSC          is vexMode=0 & byte=0xf; byte=0x31                  { tmp:8 = rdtsc(); EDX = tmp(4); EAX = tmp(0); }\n",
        ":RDTSC          is vexMode=0 & byte=0xf; byte=0x31 & check_EAX_dest & check_EDX_dest {\n"
        "\ttmp:8 = rdtsc();\n"
        "\tEDX = tmp(4); build check_EDX_dest;\n"
        "\tEAX = tmp(0); build check_EAX_dest;\n"
        "}\n",
    )
    ia = edit(
        ia,
        "RDPMC",
        ":RDPMC          is vexMode=0 & byte=0xf; byte=0x33 { tmp:8 = rdpmc(ECX); EDX = tmp(4); EAX = tmp:4; }\n",
        ":RDPMC          is vexMode=0 & byte=0xf; byte=0x33 & check_EAX_dest & check_EDX_dest {\n"
        "\ttmp:8 = rdpmc(ECX);\n"
        "\tEDX = tmp(4); build check_EDX_dest;\n"
        "\tEAX = tmp:4; build check_EAX_dest;\n"
        "}\n",
    )
    ia = edit(
        ia,
        "XGETBV",
        ":XGETBV         is vexMode=0 & byte=0x0F; byte=0x01; byte=0xD0  { local test",
        ":XGETBV         is vexMode=0 & byte=0x0F; byte=0x01; byte=0xD0 & check_EAX_dest & check_EDX_dest { local test",
    )
    ia = edit(
        ia,
        "XGETBV result",
        "local tmp = tXCR0 >> 32; EDX = tmp:4;  EAX = tXCR0:4; }\n",
        "local tmp = tXCR0 >> 32; EDX = tmp:4; build check_EDX_dest;  EAX = tXCR0:4; build check_EAX_dest; }\n",
    )

    # 7. rel16 in 32-bit protected mode
    ia = edit(
        ia,
        "rel16",
        "rel16: reloc is simm16      [ reloc=((inst_next >> 16) << 16) | ((inst_next + simm16) & 0xFFFF); ] { export *[ram]:$(SIZE) reloc; }\n",
        "@ifdef IA64\n"
        "rel16: reloc is simm16      [ reloc=((inst_next >> 16) << 16) | ((inst_next + simm16) & 0xFFFF); ] { export *[ram]:$(SIZE) reloc; }\n"
        "@else\n"
        "# A 16-bit operand size reached through a 0x66 prefix (the 32-bit default was overridden) truncates the\n"
        "# target to 16 bits (SDM: tempEIP AND 0000FFFFH).  Without the prefix the default is 16 bits (real and\n"
        "# 16-bit protected mode), whose flat addresses keep the segment bits.\n"
        "rel16: reloc is prefix_66=1 & simm16      [ reloc=(inst_next + simm16) & 0xFFFF; ] { export *[ram]:$(SIZE) reloc; }\n"
        "rel16: reloc is prefix_66=0 & simm16      [ reloc=((inst_next >> 16) << 16) | ((inst_next + simm16) & 0xFFFF); ] { export *[ram]:$(SIZE) reloc; }\n"
        "@endif\n",
    )

    ia_path.write_text(ia)
    avx_path.write_text(avx)
    print("applied")


main()
