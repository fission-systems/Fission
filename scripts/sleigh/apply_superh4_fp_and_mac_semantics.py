#!/usr/bin/env python3
"""SuperH-4 lifted differently from the SH-4 Software Manual (REJ09B0318, rev. 5.0).

- Little endian listed XF0..XF15 unswapped, so XDn = {XF[n], XF[n+1]} had its halves exchanged.
- FIPR and FTRV addressed FVn elements by byte offset 4*i, which little endian pair-swaps; FIPR
  wrote FR[n+2] instead of FR[n+3].
- FRCHG flipped FPSCR.FR without exchanging the register banks, and LDS/LDS.L to FPSCR changed
  FPSCR.FR without exchanging them.
- FSCHG and FPCHG flipped FPSCR but not the FPSCR_SZ / FPSCR_PR bytes the FP constructors test.
- FMAC rounded twice; the manual rounds once.
- LDC Rm,SR split the flag bytes from the old SR.
- MAC.W multiplied @Rn by itself; MAC.L/MAC.W read both operands before either post-increment
  (wrong for m == n); S=1 saturation was an opaque user operation.
- MOV.x @Rm+,Rn and MOV.x Rm,@-Rn were wrong for m == n.

Usage: apply_superh4_fp_and_mac_semantics.py SuperH4.sinc   (in place; idempotent)
After it, recompile the SuperH4 slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import re
import sys


def lines(*parts):
    return "".join(part + "\n" for part in parts)


def swap(text, old, new, count=1):
    """Replace `old` (found `count` times) by `new`, or accept an already replaced text."""
    if text.count(new) == count:
        return text
    assert text.count(old) == count, "unexpected spec text near: %r" % old[:80]
    return text.replace(old, new)


def block(text, mnemonic_line, body):
    """Replace the constructor that starts with `mnemonic_line` up to its closing brace."""
    assert text.count(mnemonic_line) == 1, "constructor not unique: %r" % mnemonic_line
    start = text.index(mnemonic_line)
    end = text.index("\n}", start) + 3
    return text[:start] + mnemonic_line + body + "}\n" + text[end:]


def register_layout(text):
    elements = '@define FV_E0 "%s"\n@define FV_E1 "%s"\n@define FV_E2 "%s"\n@define FV_E3 "%s"\n'
    xf_plain = "\txf0  xf1  xf2  xf3  xf4  xf5  xf6  xf7  xf8  xf9  xf10 xf11 xf12 xf13 xf14 xf15\n];\n"
    xf_swapped = "\txf1  xf0  xf3  xf2  xf5  xf4  xf7  xf6  xf9  xf8  xf11 xf10 xf13 xf12 xf15 xf14\n];\n"
    if "@define FV_E0" in text:
        return text
    head, little = text.split('@if ENDIAN == "little"\n')
    little, tail = little.split("@endif\n", 1)
    assert little.count(xf_plain) == 1 and head.count(xf_plain) == 1
    head = swap(head, xf_plain, xf_plain + "# Byte offset of element i of an FVn.\n" + elements % (0, 4, 8, 12))
    little = little.replace(xf_plain, xf_swapped + "# Byte offset of element i of an FVn.\n" + elements % (4, 0, 12, 8))
    return head + '@if ENDIAN == "little"\n' + little + "@endif\n" + tail


def vectors(text):
    def element(match):
        return "%s_2t + $(FV_E%d))" % (match.group(1), int(match.group(2)) // 4)

    for start_of in (":fipr FVM_2t,FVN_2t", ":ftrv XMTRX_t,FVN_2t"):
        start = text.index(start_of)
        end = text.index("\n}", start)
        body = re.sub(r"(FV[NM])_2t \+ +(0|4|8|12)\)", element, text[start:end])
        text = text[:start] + body + text[end:]
    return text


def bank_swap(text):
    macro = lines(
        "# FPSCR.FR selects which bank is FR0-FR15 and which is XF0-XF15; model a change of it",
        "# as an exchange of the two banks' contents.",
        "macro swapFPRbanks() {",
        "\tbankTemp:8 = dr0;\tdr0 = xd0;\txd0 = bankTemp;",
        *("\tbankTemp = dr%d;\tdr%d = xd%d;\txd%d = bankTemp;" % (n, n, n, n) for n in range(2, 16, 2)),
        "}",
        "",
    )
    anchor = "# FR Bit Inversion\n"
    if "macro swapFPRbanks()" not in text:
        text = swap(text, anchor, macro + anchor)
    text = swap(
        text,
        lines("\tFPSCR = FPSCR ^ 0x00200000;", "\t<skip>"),
        lines("\tFPSCR = FPSCR ^ 0x00200000;", "\tswapFPRbanks();", "\t<skip>"),
    )
    text = swap(
        text,
        lines("\tFPSCR = FPSCR ^ 0x00100000;", "\t<skip>"),
        lines("\tFPSCR = FPSCR ^ 0x00100000;", "\t$(FPSCR_SZ) = !$(FPSCR_SZ);", "\t<skip>"),
    )
    return swap(
        text,
        lines("\tFPSCR = FPSCR ^ 0x00080000;", "}"),
        lines("\tFPSCR = FPSCR ^ 0x00080000;", "\t$(FPSCR_PR) = !$(FPSCR_PR);", "}"),
    )


def lds_fpscr(text):
    declaration = "define pcodeop exchangeFPRbanks;\n"
    comment = lines(
        "# exchangeFPRbanks(changed): the exchange of swapFPRbanks when `changed` is not 0. LDS to",
        "# FPSCR calls it, because the loaded value is only known when it runs. The .cspec files give",
        "# it an empty <callotherfixup>: the ABI keeps FPSCR.FR 0, so compiled code never exchanges.",
    )
    anchor = "# FR Bit Inversion\n"
    if declaration not in text:
        text = swap(text, anchor, comment + declaration + "\n" + anchor)
    for source in ("N_0t_fpscr", "(*:4 ( N_0t_fpscr1 ))"):
        text = swap(
            text,
            lines("\tFPSCR = %s & 0x003FFFFF;" % source, "\tsplitFPSCRregister();"),
            lines(
                "\tlocal loaded:4 = %s & 0x003FFFFF;" % source,
                "\texchangeFPRbanks((FPSCR ^ loaded) & 0x00200000);",
                "\tFPSCR = loaded;",
                "\tsplitFPSCRregister();",
            ),
        )
    return text


def fmac(text):
    declaration = "define pcodeop fused_multiply_add;\n\n"
    anchor = "# Floating-Point Multiply and Accumulate\n"
    if declaration not in text:
        text = swap(text, anchor, declaration + anchor)
    return swap(
        text,
        "\tFRN_0t = ( FR0_t f* FRM_0t ) f+ FRN_0t;\n",
        "\tFRN_0t = fused_multiply_add(FR0_t, FRM_0t, FRN_0t);\n",
    )


def ldc_sr(text):
    return swap(
        text,
        lines("\tsplitSRregister();", "\tSR = (N_0t_sr & 0x700083f3);"),
        lines("\tSR = (N_0t_sr & 0x700083f3);", "\tsplitSRregister();"),
    )


def mac(text):
    text = text.replace("define pcodeop mac_lOp;\n", "").replace("define pcodeop mac_wOp;\n", "")
    text = block(
        text,
        ":mac.l M_0t_at,N_0t_at      is OP_0=0x0 &  OP_1=0xf &  M_0t_at &  N_0t_at {\n",
        lines(
            "\tlocal tmpN:8 = sext(*:4 N_0t_at);",
            "\tN_0t_at = N_0t_at + 4;",
            "\tlocal tmpM:8 = sext(*:4 M_0t_at);",
            "\tM_0t_at = M_0t_at + 4;",
            "\tlocal mac:8 = zext(MACL) + (zext(MACH) << 32);",
            "\tlocal product:8 = tmpM * tmpN;",
            "\tif ($(S_FLAG) == 0) goto <unsaturated>;",
            "\t# S=1: MACH[15:0]:MACL saturates at 48 bits; MACH[31:16] is kept.",
            "\tmac = ((mac << 16) s>> 16) + product;",
            "\tif (mac s>= 0xffff800000000000) goto <notBelow>;",
            "\tmac = 0xffff800000000000;",
            "\t<notBelow>",
            "\tif (mac s<= 0x00007fffffffffff) goto <notAbove>;",
            "\tmac = 0x00007fffffffffff;",
            "\t<notAbove>",
            "\tMACL = mac[0,32];",
            "\tMACH = (MACH & 0xffff0000) | (mac[32,32] & 0x0000ffff);",
            "\tgoto <end>;",
            "\t<unsaturated>",
            "\tmac = mac + product;",
            "\tMACL = mac[0,32];",
            "\tMACH = mac[32,32];",
            "\t<end>",
        ),
    )
    return block(
        text,
        ":mac.w M_0t_at,N_0t_at      is OP_0=0x4 &  OP_1=0xf &  M_0t_at &  N_0t_at {\n",
        lines(
            "\tlocal tmpN:4 = sext(*:2 N_0t_at);",
            "\tN_0t_at = N_0t_at + 2;",
            "\tlocal tmpM:4 = sext(*:2 M_0t_at);",
            "\tM_0t_at = M_0t_at + 2;",
            "\tlocal product:4 = tmpM * tmpN;",
            "\tif ($(S_FLAG) == 0) goto <unsaturated>;",
            "\t# S=1: MACL saturates at 32 bits, and an overflow sets MACH's LSB.",
            "\tlocal sum:8 = sext(MACL) + sext(product);",
            "\tMACL = sum:4;",
            "\tif (sum == sext(sum:4)) goto <end>;",
            "\tMACH = MACH | 1;",
            "\tMACL = 0x80000000;",
            "\tif (sum s< 0) goto <end>;",
            "\tMACL = 0x7fffffff;",
            "\tgoto <end>;",
            "\t<unsaturated>",
            "\tlocal mac:8 = zext(MACL) + (zext(MACH) << 32);",
            "\tmac = mac + sext(product);",
            "\tMACL = mac[0,32];",
            "\tMACH = mac[32,32];",
            "\t<end>",
        ),
    )


def moves(text):
    """MOV.x @Rm+,Rn and MOV.x Rm,@-Rn with one register get their own constructors: the load
    skips the increment, and the store writes the value from before the decrement."""
    for size, width, load in ((1, "b", "sext( *:1 ( M_0t_at ) )"), (2, "w", "sext( *:2 ( M_0t_at ) )"), (4, "l", "*:4 ( M_0t_at )")):
        opcode = {1: "0x4", 2: "0x5", 4: "0x6"}[size]
        head = ":mov.%s M_0t_at,N_0t         is OP_0=0x6 & N_0t & M_0t_at & OP_1=%s" % (width, opcode)
        body = lines("", "\tN_0t = %s;" % load, "\tM_0t_at = M_0t_at + %d;" % size, "}")
        text = swap(
            text,
            head + " {\n" + body,
            head + " {\n" + body + "\n" + head + " & M_0=N_0 {\n" + lines("", "\tN_0t = %s;" % load, "}"),
        )
        source = "M_0t" if size == 4 else "M_0t:%d" % size
        head = ":mov.%s M_0t,N_0t_at_neg     is OP_0=0x2 & N_0t_at_neg & M_0t & OP_1=%s" % (width, opcode)
        body = lines(
            "",
            "\tN_0t_at_neg = N_0t_at_neg - %d;" % size,
            "\t*:%d ( N_0t_at_neg ) = %s;" % (size, source),
            "}",
        )
        text = swap(
            text,
            head + " {\n" + body,
            head + " {\n" + body + "\n" + head + " & M_0=N_0 {\n" + lines(
                "",
                "\tlocal stored:%d = %s;" % (size, source),
                "\tN_0t_at_neg = N_0t_at_neg - %d;" % size,
                "\t*:%d ( N_0t_at_neg ) = stored;" % size,
                "}",
            ),
        )
    return text


def rewrite(text):
    for step in (register_layout, vectors, bank_swap, lds_fpscr, fmac, ldc_sr, mac, moves):
        text = step(text)
    return text


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    with open(path, "w", newline="") as f:
        f.write(rewrite(text))
