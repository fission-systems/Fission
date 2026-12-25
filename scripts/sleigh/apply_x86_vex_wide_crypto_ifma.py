#!/usr/bin/env python3
"""Instructions that had no constructor, so that they did not decode (Intel SDM Vol. 2C).

1. VEX.256 `VAESENC`, `VAESENCLAST`, `VAESDEC`, `VAESDECLAST` (CPUID VAES): one AES round on
   each 128-bit lane, with the userops the 128-bit forms use.
2. VEX.256 `VPCLMULQDQ` (CPUID VPCLMULQDQ): one carry-less multiply per lane; imm8[0] and
   imm8[4] select the quadword of the lane in the first and second source. One loop computes
   both lanes.
3. VEX `VPMADD52LUQ` and `VPMADD52HUQ` (CPUID AVX-IFMA), 128 and 256 bits: for each quadword,
   the low or high 52 bits of the 104-bit product of the sources' low 52 bits are added to the
   destination.

All of them clear the destination register above the result. Each result is built from whole
values (`zext`, shift, or) rather than written into a temporary lane by lane: the decompiler
drops a value that is written in parts and then read whole, and would print code that lacks
the computation.

Usage: apply_x86_vex_wide_crypto_ifma.py SPEC_X86_DIR
It is idempotent. Recompile x86.slaspec and x86-64.slaspec with `fission-slacomp`, update their
digests in `compiled.sha256` and refresh MANIFEST.sha256.json (see specs/README.md).
"""
import re
import sys
from pathlib import Path

MARKER = "apply_x86_vex_wide_crypto_ifma.py"

# VEX.256 AES round: the 128-bit userop on each lane.
AES = """
# VEX.256 form: one round per 128-bit lane (apply_x86_vex_wide_crypto_ifma.py).
:{mnemonic} YmmReg1, vexVVVV_YmmReg, YmmReg2_m256 is $(VEX_NDS) & $(VEX_L256) & $(VEX_PRE_66) & $(VEX_0F38) & $(VEX_WIG) & vexVVVV_YmmReg; byte={opcode}; (YmmReg1 & ZmmReg1) ... & YmmReg2_m256 {{
	local src1:32 = vexVVVV_YmmReg;
	local src2:32 = YmmReg2_m256;
	local low:16 = {userop}(src1[0,128], src2[0,128]);
	local high:16 = {userop}(src1[128,128], src2[128,128]);
	local upper:32 = zext(high);
	upper = upper << 128;
	local result:32 = zext(low) | upper;
	ZmmReg1 = zext(result);
}}
"""
AES_FORMS = [
    ("VAESDEC", "0xde", "aesdec"),
    ("VAESDECLAST", "0xdf", "aesdeclast"),
    ("VAESENC", "0xdc", "aesenc"),
    ("VAESENCLAST", "0xdd", "aesenclast"),
]

CLMUL = """
# VEX.256 form: one carry-less multiply per 128-bit lane, with the same quadword selectors
# in each. One loop computes both, because the decompiler loses the second of two loops in
# an instruction (apply_x86_vex_wide_crypto_ifma.py).
:VPCLMULQDQ YmmReg1, vexVVVV_YmmReg, YmmReg2_m256, imm8 is $(VEX_NDS) & $(VEX_L256) & $(VEX_PRE_66) & $(VEX_0F3A) & $(VEX_WIG) & vexVVVV_YmmReg; byte=0x44; (YmmReg1 & ZmmReg1) ... & YmmReg2_m256; imm8 & imm8_4 & imm8_0
{
	local src1:32 = vexVVVV_YmmReg;
	local src2:32 = YmmReg2_m256;
	local shift1:4 = imm8_0 * 64;
	local shift2:4 = imm8_4 * 64;

	local lane:16 = src1[0,128];
	lane = lane >> shift1;
	local a0:16 = zext(lane[0,64]);
	lane = src2[0,128];
	lane = lane >> shift2;
	local b0:16 = zext(lane[0,64]);
	lane = src1[128,128];
	lane = lane >> shift1;
	local a1:16 = zext(lane[0,64]);
	lane = src2[128,128];
	lane = lane >> shift2;
	local b1:16 = zext(lane[0,64]);

	local i:4 = 0;
	local product0:16 = 0;
	local product1:16 = 0;
	<start>
	if (i > 63) goto <end>;
		if ((a0 & (1 << i)) == 0) goto <skip0>;
			product0 = product0 ^ (b0 << i);
	<skip0>
		if ((a1 & (1 << i)) == 0) goto <skip1>;
			product1 = product1 ^ (b1 << i);
	<skip1>
		i = i + 1;
		goto <start>;
	<end>

	local low:32 = zext(product0);
	local upper:32 = zext(product1);
	upper = upper << 128;
	local result:32 = low | upper;
	ZmmReg1 = zext(result);
}
"""

# AVX-IFMA. The product of two 52-bit integers has 104 bits.
IFMA_MACROS = """
# AVX-IFMA, VEX forms of VPMADD52LUQ/VPMADD52HUQ (apply_x86_vex_wide_crypto_ifma.py).
# Intel SDM Vol. 2C: the low or high 52 bits of the 104-bit product of the sources' low
# 52 bits are added to the destination quadword.
macro vpmadd52lo(acc, x, y) {
	local a:16 = zext(x & 0xfffffffffffff);
	local b:16 = zext(y & 0xfffffffffffff);
	local product:16 = a * b;
	local part:8 = product[0,64];
	acc = acc + (part & 0xfffffffffffff);
}
macro vpmadd52hi(acc, x, y) {
	local a:16 = zext(x & 0xfffffffffffff);
	local b:16 = zext(y & 0xfffffffffffff);
	local product:16 = a * b;
	product = product >> 52;
	acc = acc + product[0,64];
}
"""


def ifma(mnemonic: str, opcode: str, macro: str, bits: int) -> str:
    """One VEX.128 or VEX.256 constructor, one `macro` per quadword."""
    reg = "Xmm" if bits == 128 else "Ymm"
    lanes = bits // 64
    operand = f"{reg}Reg2_m{bits}"
    lines = [
        f":{mnemonic} {reg}Reg1, vexVVVV_{reg}Reg, {operand} is $(VEX_NDS) & $(VEX_L{bits}) & $(VEX_PRE_66) & $(VEX_0F38) & $(VEX_W1) & vexVVVV_{reg}Reg; byte={opcode}; ({reg}Reg1 & ZmmReg1) ... & {operand}",
        "{",
        f"\tlocal src1:{bits // 8} = vexVVVV_{reg}Reg;",
        f"\tlocal src2:{bits // 8} = {operand};",
        f"\tlocal dest:{bits // 8} = {reg}Reg1;",
    ]
    for lane in range(lanes):
        at = lane * 64
        lines += [
            f"\tlocal acc{lane}:8 = dest[{at},64];",
            f"\t{macro}(acc{lane}, src1[{at},64], src2[{at},64]);",
        ]
    lines.append(f"\tlocal result:{bits // 8} = zext(acc0);")
    for lane in range(1, lanes):
        lines += [
            f"\tlocal part{lane}:{bits // 8} = zext(acc{lane});",
            f"\tresult = result | (part{lane} << {lane * 64});",
        ]
    lines += ["\tZmmReg1 = zext(result);", "}", ""]
    return "\n".join(lines)


def patch(path: Path, rewrite) -> None:
    text = path.read_text()
    if MARKER in text:
        print(f"unchanged {path}")
        return
    path.write_text(rewrite(text))
    print(f"patched {path}")


def add_aes(text: str) -> str:
    for mnemonic, opcode, userop in AES_FORMS:
        narrow = re.compile(rf"^:{mnemonic} XmmReg1, .*?^\}}\n", re.M | re.S)
        found = narrow.findall(text)
        if len(found) != 1:
            sys.exit(f"ia.sinc: {len(found)} VEX.128 {mnemonic} constructors, expected 1")
        block = AES.format(mnemonic=mnemonic, opcode=opcode, userop=userop)
        text = text.replace(found[0], found[0] + block)
    return text


def add_clmul(text: str) -> str:
    if "\n:VPCLMULQDQ XmmReg1, vexVVVV_XmmReg, XmmReg2, imm8 " not in text:
        sys.exit("pclmulqdq.sinc: the VEX.128 VPCLMULQDQ constructor is missing")
    return text.rstrip("\n") + "\n" + CLMUL


def add_ifma(text: str) -> str:
    blocks = [IFMA_MACROS]
    for bits in (128, 256):
        blocks.append(ifma("VPMADD52LUQ", "0xb4", "vpmadd52lo", bits))
        blocks.append(ifma("VPMADD52HUQ", "0xb5", "vpmadd52hi", bits))
    return text.rstrip("\n") + "\n" + "\n".join(blocks)


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    directory = Path(sys.argv[1])
    patch(directory / "ia.sinc", add_aes)
    patch(directory / "pclmulqdq.sinc", add_clmul)
    patch(directory / "avx2.sinc", add_ifma)


if __name__ == "__main__":
    main()
