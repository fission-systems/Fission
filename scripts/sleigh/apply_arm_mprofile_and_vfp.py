#!/usr/bin/env python3
"""ARM: LSR.W #32, the M-profile APSR and interrupt masks, VFP fused and rounding forms.

Arm Architecture Reference Manual (ARMv7-M DDI 0403, ARMv8-M DDI 0553):

- LSR (immediate), T2: imm3:imm2 = 0 encodes a shift by 32 (DecodeImmShift). The result is 0
  and the carry is bit 31. The 32-bit constructor shifted by 0.
- MSR APSR_nzcvq replaces N, Z, C, V and Q. The lift ORed them into the old value.
- PRIMASK and FAULTMASK read 1 when exceptions are masked, and MSR masks on bit 0 = 1. MRS
  returned the "enabled" sense and MSR passed the bit as an operand of the enable userop.
- VFMA, VFMS, VFNMA, VFNMS round once (FPMulAdd); they are `fused_multiply_add(n, m, d)`.
- VMLS, VNMLA and VNMLS negate with FPNeg and then add, which gives the sign of a NaN.
- VCVTR (to 32-bit integer from single) rounds by FPSCR.RMode before converting.
- A store-exclusive succeeds only while the local monitor is open. Every load-exclusive now
  says `ExclusiveAccess(address)`; only the Thumb LDREX forms did. STLEX* stored
  unconditionally and left the monitor alone; it now passes the same check as STREX*.
- STLEXD stores Rt at the lower address and LDAEXD loads Rt from it, in either byte order.
  Little-endian STLEXD stored the pair swapped, and big-endian LDAEXD loaded it swapped.

Usage: apply_arm_mprofile_and_vfp.py ARM   (the language directory, in place; idempotent)
"""
import re
import sys
from pathlib import Path

MARK = "# Fission: ARM M-profile and VFP fixes"


def replace(text, old, new, count=1):
    assert text.count(old) == count, (text.count(old), old)
    return text.replace(old, new)


def mark_load_exclusive(text, names, address, condition, count):
    """`ExclusiveAccess(address)` after `build <condition>;` in every constructor in `names`."""
    total = 0
    for name in names:
        starts = [m.start() for m in re.finditer(r"^:%s\b" % name + address[1], text, flags=re.M)]
        for start in reversed(starts):
            end = text.index("\n}", start)
            at = text.index("build %s;\n" % condition, start, end) + len("build %s;\n" % condition)
            text = text[:at] + "\tExclusiveAccess(%s);\n" % address[0] + text[at:]
            total += 1
    assert total == count, (total, count, names)
    return text


LOAD_EXCLUSIVE = ("ldrex", "ldrexb", "ldrexd", "ldrexh")
LOAD_ACQUIRE_EXCLUSIVE = ("ldaex", "ldaexb", "ldaexh")


def arm(text):
    return mark_load_exclusive(text, LOAD_EXCLUSIVE, ("Rn", r"\^COND"), "COND", 4)


def set_inline_body(text, head, lines):
    """`set_body` for a constructor whose brace ends its pattern line."""
    found = [m.start() for m in re.finditer("^" + re.escape(head), text, flags=re.M)]
    assert len(found) == 1, (len(found), head)
    start = text.index("{", found[0])
    end = text.index("\n}", start) + 2
    return text[:start] + "{\n" + "".join("\t%s\n" % line for line in lines) + "}" + text[end:]


def store_exclusive(condition, address, status, stores):
    """The body of a store-release-exclusive: `stores` are (offset, register, size)."""
    lines = ["build %s;" % condition, "local addr:4 = %s;" % address]
    lines += ["local data%d:%d = %s%s;" % (i, size, reg, "" if size == 4 else ":%d" % size)
              for i, (_, reg, size) in enumerate(stores)]
    lines += ["access:1 = hasExclusiveAccess(addr);", "%s = 1;" % status,
              "if (!access) goto inst_next;", "%s = 0;" % status]
    for i, (offset, _, size) in enumerate(stores):
        if offset:
            lines.append("addr = addr + %d;" % offset)
        lines.append("*%s addr = data%d;" % ("" if size == 4 else ":%d" % size, i))
    return lines


def load_pair(text, head, condition, address, first, second):
    """LDAEXD: `first` from the address and `second` from the word after it."""
    return set_inline_body(
        text,
        head,
        [
            "local addr:4 = %s;" % address,
            "build %s;" % condition,
            "ExclusiveAccess(%s);" % address,
            "%s = *(addr);" % first,
            "%s = *(addr + 4);" % second,
        ],
    )


def armv8(text):
    for suffix, size in (("", 4), ("b", 1), ("h", 2)):
        text = set_inline_body(
            text,
            ":stlex%s^COND " % suffix,
            store_exclusive("COND", "Rn", "Rd", [(0, "Rm", size)]),
        )
        text = set_inline_body(
            text,
            ":stlex%s thv_Rm" % suffix,
            store_exclusive("ItCond", "thv_Rn", "thv_Rm", [(0, "thv_Rt", size)]),
        )
    text = set_inline_body(
        text,
        ":stlexd^COND ",
        store_exclusive("COND", "Rn", "Rd", [(0, "Rm", 4), (4, "Rm2", 4)]),
    )
    text = set_inline_body(
        text,
        ":stlexd thv_Rm",
        store_exclusive("ItCond", "thv_Rn", "thv_Rm", [(0, "thv_Rt", 4), (4, "thv_Rt2", 4)]),
    )
    text = load_pair(text, ":ldaexd^COND ", "COND", "Rn", "Rd", "Rd2")
    text = load_pair(text, ":ldaexd thv_Rt", "ItCond", "thv_Rn", "thv_Rt", "thv_Rt2")
    text = mark_load_exclusive(text, LOAD_ACQUIRE_EXCLUSIVE, ("Rn", r"\^COND"), "COND", 3)
    return mark_load_exclusive(text, LOAD_ACQUIRE_EXCLUSIVE, ("thv_Rn", r" thv_"), "ItCond", 3)


def body_of(text, head):
    """The (start, end) of the braces of the one constructor whose line starts with `head`."""
    found = [m.start() for m in re.finditer("^" + re.escape(head), text, flags=re.M)]
    assert len(found) == 1, (len(found), head)
    start = text.index("\n{", found[0]) + 1
    end = text.index("\n}", start) + 2
    return start, end


def set_body(text, head, lines):
    start, end = body_of(text, head)
    return text[:start] + "{\n" + "".join("\t%s\n" % line for line in lines) + "}" + text[end:]


def thumb(text):
    text = replace(text, "define pcodeop ExclusiveAccess;\n", "")
    head = ':lsr^thSBIT_CZN^ItCond^".w"  Rd0811,Rm0003,thLsbImm'
    wide32 = (
        ':lsr^thSBIT_CZN^ItCond^".w"  Rd0811,Rm0003,"#0x20"  is TMode=1 & ItCond & op11=0x1d'
        " & thc0910=1 & sop0508=2 & thSBIT_CZN & sop0003=15; thc1515=0 & Rd0811 & thc0405=1"
        " & imm3_shft=0 & imm2_shft=0 & Rm0003 {\n"
        "  build ItCond;\n"
        "  th_set_carry_for_lsr(Rm0003,32:4);\n"
        "  Rd0811 = 0;\n"
        "  resflags(Rd0811);\n"
        "  build thSBIT_CZN;\n"
        "}\n\n"
    )
    text = replace(text, head, wide32 + head)
    text = replace(
        text,
        "\tcpsr = cpsr | (Rn0003 & 0xf8000000);\n",
        "\tcpsr = (cpsr & 0x07ffffff) | (Rn0003 & 0xf8000000);\n",
    )
    for query in ("isIRQinterruptsEnabled", "isFIQinterruptsEnabled"):
        register = "primask" if query == "isIRQinterruptsEnabled" else "faultmask"
        text = replace(
            text,
            "  Rd0811 = %s(); # should reflect %s register/bit\n" % (query, register),
            "  local enabled:1 = %s();\n  Rd0811 = zext(enabled == 0);\n" % query,
        )
    for enable, disable, note in (
        ("enableIRQinterrupts", "disableIRQinterrupts", " # should set/clear primask register/bit"),
        ("enableFIQinterrupts", "disableFIQinterrupts", ""),
    ):
        text = replace(
            text,
            "  %s((Rn0003 & 1) == 1);%s\n" % (enable, note),
            "  if ((Rn0003 & 1) == 0) goto <unmask>;\n  %s();\n  goto inst_next;\n"
            "  <unmask>\n  %s();\n" % (disable, enable),
        )
    return text


def neon(text):
    # Fused multiply-accumulate: (mnemonic, negate the addend, negate the first factor)
    for mnemonic, neg_d, neg_n in (
        ("vfma", False, False),
        ("vfms", False, True),
        ("vfnma", True, True),
        ("vfnms", True, False),
    ):
        for suffix, d, n, m, size in (
            ("f16", "Sd", "Sn", "Sm", 2),
            ("f32", "Sd", "Sn", "Sm", 4),
            ("f64", "Dd", "Dn", "Dm", 8),
        ):
            low = ":2" if size == 2 else ""
            lines = []
            first, addend = n + low, d + low
            if neg_n:
                lines.append("local negn:%d = f- %s;" % (size, first))
                first = "negn"
            if neg_d:
                lines.append("local negd:%d = f- %s;" % (size, addend))
                addend = "negd"
            lines.append(
                "local fres:%d = fused_multiply_add(%s, %s, %s);" % (size, first, m + low, addend)
            )
            lines.append("%s = %s;" % (d, "zext(fres)" if size == 2 else "fres"))
            text = set_body(text, ':%s^COND^".%s"' % (mnemonic, suffix), lines)

    for d, n, m, suffix, size in (("Sd", "Sn", "Sm", "f32", 4), ("Dd", "Dn", "Dm", "f64", 8)):
        text = set_body(
            text,
            ':vmls^COND^".%s" %s,%s,%s' % (suffix, d, n, m),
            [
                "local product:%d = %s f* %s;" % (size, n, m),
                "%s = %s f+ (f- product);" % (d, d),
            ],
        )
        text = set_body(
            text,
            ':vnmls^COND^".%s"' % suffix,
            [
                "build COND;",
                "local product:%d = %s f* %s;" % (size, n, m),
                "%s = (f- %s) f+ product;" % (d, d),
            ],
        )
    text = set_body(
        text,
        ':vnmls^COND^".f16"',
        [
            "build COND;",
            "local product:2 = Sn:2 f* Sm:2;",
            "product = (f- Sd:2) f+ product;",
            "Sd = zext(product);",
        ],
    )

    # VCVTR: the constructors of VCVT to a 32-bit integer from single matched both forms
    # and always truncated. Keep them for VCVT (bit 7 set) and add VCVTR.
    for signed, opc2 in (("s32", 5), ("u32", 4)):
        head = ':vcvt^roundMode^COND^".%s.f32" Sd,Sm' % signed
        start = text.index("\n" + head) + 1
        assert text.count("\n" + head) == 1
        brace, end = body_of(text, head)
        pattern = text[start:brace]
        assert pattern.count("c0606=1 &") == 2, pattern
        vcvt = pattern.replace("c0606=1 &", "c0606=1 & c0707=1 &", 1)
        vcvt = vcvt.replace("thv_c0606=1 &", "thv_c0606=1 & thv_c0707=1 &", 1)
        vcvtr = pattern.replace("c0606=1 &", "c0606=1 & c0707=0 &", 1)
        vcvtr = vcvtr.replace("thv_c0606=1 &", "thv_c0606=1 & thv_c0707=0 &", 1)
        old_body = text[brace:end]
        head_lines = (
            "{\n\tbuild COND;\n\tbuild Sd;\n\tbuild Sm;\n\tbuild roundMode;\n"
            "\t# RMode 0 nearest even, 1 up, 2 down, 3 zero, as round_to_integral's mode\n"
            "\tlocal rmode:1 = (0x78:1 >> (roundMode * 2)) & 3;\n"
            "\tlocal rounded:4 = round_to_integral(Sm, rmode);\n"
        )
        if signed == "s32":
            convert = (
                "\tlocal cl:1 = rounded f< 0xcf000000:4;\n\tlocal cg:1 = rounded f>= 0x4f000000:4;\n"
                "\tlocal ci:1 = !(nan(rounded) || cl || cg);\n"
                "\tlocal cv:4 = (trunc(rounded) * zext(ci)) | (zext(cg) * 0x7fffffff:4)"
                " | (zext(cl) * 0x80000000:4);\n\tSd = cv;\n}"
            )
        else:
            convert = (
                "\tlocal fzero:4 = 0;\n\tlocal cl:1 = rounded f< fzero;\n"
                "\tlocal cg:1 = rounded f>= 0x4f800000:4;\n\tlocal ci:1 = !(nan(rounded) || cl || cg);\n"
                "\tlocal wide:8 = trunc(rounded);\n"
                "\tlocal cv:4 = (wide:4 * zext(ci)) | (zext(cg) * 0xffffffff:4);\n\tSd = cv;\n}"
            )
        # ARMv8.sinc has its own VCVT constructors, which truncate.
        constructors = (
            "@ifndef VERSION_8\n" + vcvt + old_body + "\n@endif # VERSION_8\n\n"
            + vcvtr + head_lines + convert
        )
        text = text[:start] + constructors + text[end:]
    return text


if __name__ == "__main__":
    root = Path(sys.argv[1])
    table = root / "ARM.sinc"
    with open(table, newline="") as f:
        text = f.read()
    if MARK in text:
        sys.exit(0)
    anchor = "define pcodeop setISAMode;\n"
    declarations = (
        "\n%s\n# a * b + c rounded once\ndefine pcodeop fused_multiply_add;\n"
        "# x rounded to an integral value: mode 0 nearest even, 1 zero, 2 up, 3 down\n"
        "define pcodeop round_to_integral;\n"
        "# a load-exclusive opens the local monitor\n"
        "define pcodeop ExclusiveAccess;\n" % MARK
    )
    text = replace(text, anchor, anchor + declarations)
    rewritten = [(table, text)]
    for name, rewrite in (
        ("ARMTHUMBinstructions.sinc", thumb),
        ("ARMneon.sinc", neon),
        ("ARMinstructions.sinc", arm),
        ("ARMv8.sinc", armv8),
    ):
        path = root / name
        with open(path, newline="") as f:
            rewritten.append((path, rewrite(f.read())))
    for path, content in rewritten:
        with open(path, "w", newline="") as f:
            f.write(content)
