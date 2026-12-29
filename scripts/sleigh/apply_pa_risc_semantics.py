#!/usr/bin/env python3
"""PA-RISC 1.1 semantic fixes, each observed against qemu-hppa (PA-RISC 1.1 manual).

* Nullification set by a delay-slot instruction also applies to a taken branch target.
* BV (RB), BE, BE,L and B,GATE with ,N transfer at once and no longer nullify inst_next.
* Add conditions come from the wide sum (Table 5-4); sh*add conditions use the shifted operand;
  add conditions are evaluated on copies, so the destination may alias a source.
* sub,b, add,c carry and conditions include carry-in; ds keeps the carry for a zero divisor.
* comib/subi/comiclr signed-overflow conditions use sborrow.
* movib moves the low-sign-extended immediate field.
* FP load/store base modification happens once; indexed scaling follows the completer.
* fcpy sgl/dbl, sgl fsqrt/fabs/frnd, conversion widths, fcmp unordered bit.
* stbys byte order and address alignment.
* Writes to r0 go to a scratch register.

Usage: apply_pa_risc_semantics.py PA-RISC   (in place; idempotent)
After it, recompile pa-risc32be and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec").
"""
import os
import re
import sys

MARK = "setsNullify"


def sub(text, old, new, count=1):
    found = text.count(old)
    assert found == count, "%r: expected %d, found %d" % (old, count, found)
    return text.replace(old, new)


def constructors(text):
    """(start, end) of every ':' constructor: header line through its closing brace."""
    for match in re.finditer(r"^:[^\n]*", text, re.M):
        end = text.index("\n}", match.start()) + 2
        yield match.start(), end


def edit_each(text, predicate, edit):
    """Rewrite every constructor the predicate accepts; returns (text, count)."""
    spans = [(a, b) for a, b in constructors(text) if predicate(text[a:b])]
    for a, b in reversed(spans):
        text = text[:a] + edit(text[a:b]) + text[b:]
    return text, len(spans)


def header(block):
    return block.split("\n", 1)[0]


def body(block, new_lines):
    """Replace a constructor's body."""
    return block[: block.index("{")] + "{\n" + "".join("\t%s\n" % l for l in new_lines) + "}"


# --- conditions ---------------------------------------------------------------

WIDE = ("res:4 = addCondA + addCondB + addCondC;"
        " wide:8 = sext(addCondA) + sext(addCondB) + zext(addCondC);"
        " carryOut:8 = (zext(addCondA) + zext(addCondB) + zext(addCondC)) >> 32;")

ADD_CONDS = {
    1: "tmp:1 = (res == 0);",
    2: "tmp:1 = (wide s< 0);",
    3: "tmp:1 = (wide s<= 0);",
    4: "tmp:1 = (carryOut == 0);",
    5: "tmp:1 = (res == 0) || (carryOut == 0);",
    6: "tmp:1 = (wide != sext(res));",
    7: "tmp:1 = ((res & 1) != 0);",
}

SUBB_CONDS = dict(ADD_CONDS)
SUBB_CONDS[4] = "tmp:1 = (carryOut == 0);"
SUBB_CONDS[5] = "tmp:1 = (carryOut == 0) || (res == 0);"


def subb_tables():
    out = ["", "# sub,b conditions: the adder computes R1 + ~R2 + CB."]
    out.append("SubbCond0:\tis c=0 { export 0:1; }")
    for c, expr in SUBB_CONDS.items():
        out.append("SubbCond0:\tis c=%d { %s %s export tmp; }" % (c, WIDE, expr))
    out.append("SubbCond:\tis fv=0 & SubbCond0 { export SubbCond0; }")
    out.append("SubbCond:\tis fv=1 & SubbCond0 { tmp:1 = ! SubbCond0; export tmp; }")
    out.append("SubbCondNullify:\tis c=0 & fv=0 { }")
    out.append("SubbCondNullify:\tis SubbCond [ nullifyEnable = 1; globalset(inst_next, nullifyEnable);"
               " setsNullify = 1; ]\n{\n\tnullifyNextCond = SubbCond;\n}")
    return "\n".join(out) + "\n"


# --- floating-point compare ---------------------------------------------------

def fcmp_table(text, table, first, second):
    pattern = re.compile(r'^(%s: ",[^"]*"\s+is fpcond=(\d+)) [^\n]*$' % table, re.M)

    def rewrite(m):
        c = int(m.group(2))
        terms = []
        if c & 0x10:
            terms.append("(%s f> %s)" % (second, first))
        if c & 0x08:
            terms.append("(%s f< %s)" % (second, first))
        if c & 0x04:
            terms.append("(%s f== %s)" % (second, first))
        if c & 0x02:
            terms.append("nan(%s) || nan(%s)" % (second, first))
        if not terms:
            return "%s { result:1 = 0; export result; }" % m.group(1)
        return "%s & %s & %s { result:1 = %s; export result; }" % (
            m.group(1), first, second, " || ".join(terms))

    text, n = pattern.subn(rewrite, text)
    assert n == 32, "%s: %d rows" % (table, n)
    return text


# --- delay-slot transfers -----------------------------------------------------

def redirect_table(name, operands, transfer, setup=""):
    """Before a taken transfer: go to target+4 when the delay slot nullified the target."""
    and_ops = "".join(" & %s" % o for o in operands)
    return (
        "%s: is setsNullify=1%s {\n"
        "\tif (!(nullifyNextCond && branchTaken)) goto <plain>;\n"
        "\tnullifyNextCond = 0;\n"
        "\t%s%s;\n"
        "\t<plain>\n"
        "}\n"
        "%s: is setsNullify=0%s { }\n"
    ) % (name, and_ops, setup, transfer, name, and_ops)


def delay_tables():
    ind = "dest:$(ADDRSIZE) = branchIndDest + 4; "
    return (
        "\n# A delay-slot instruction that nullifies conditionally nullifies the next instruction\n"
        "# executed, which after a taken branch is the target. Calls are left alone: the\n"
        "# callee's first instruction is not a place compilers nullify.\n"
        "nullSkipDest: skipDest is branchImmDest [ skipDest = branchImmDest + 4; ] "
        "{ export *:$(ADDRSIZE) skipDest; }\n"
        + redirect_table("delayGoto", ["nullSkipDest"], "goto nullSkipDest")
        + redirect_table("delayGotoInd", [], "goto [dest]", ind)
        + redirect_table("delayReturn", [], "return [dest]", ind)
    )


TRANSFERS = (
    ("goto immediateDest;", "delayGoto"),
    ("goto [branchIndDest];", "delayGotoInd"),
    ("return [branchIndDest];", "delayReturn"),
)


def delay_wrappers(text):
    def edit(block):
        head, rest = block.split("{", 1)
        for statement, table in TRANSFERS:
            line = re.search(r"^([ \t]+)(?:if \( ?([^\n]*?) ?\) )?%s" % re.escape(statement),
                             rest, re.M)
            if not line:
                continue
            head = head.replace(" [ phase=1; ]", " & %s [ phase=1; ]" % table)
            indent = line.group(1)
            rest = (rest[: line.start()]
                    + "%sbranchTaken = %s;\n%sbuild %s;\n" % (
                        indent, line.group(2) or "1", indent, table)
                    + rest[line.start():])
        return head + "{" + rest

    text, n = edit_each(
        text, lambda b: b.startswith(":^instruction") and "branchEnable=1" in header(b), edit)
    assert n >= 30, n
    return text


def semantics_sinc(text):
    text = sub(text, " branchIsReturn  = (10,10) noflow # used for returns\n",
               " branchIsReturn  = (10,10) noflow # used for returns\n"
               " setsNullify   = (11,11) noflow # the parsed instruction nullifies conditionally\n")
    text = sub(text, "[branchIndDest nullifyCondResult];",
               "[branchIndDest nullifyCondResult addCondA addCondB addCondC zeroSink];")
    text = sub(text, "branchCond branchExecuted];", "branchCond branchExecuted branchTaken];")
    text = sub(text, "RT:\tt\t\t\t\t\t\tis t { export t; }",
               "RT:\tt\t\t\t\t\t\tis t { export t; }\nRT:\tt\t\t\t\t\t\tis t & t=0 { export zeroSink; }")
    for name, field in (("R1dst", "reg1"), ("R2dst", "reg2")):
        line = "%s: %s\t\t\t\t\tis %s { export %s; }" % (name, field, field, field)
        text = sub(text, line, "%s\n%s: %s\t\t\t\t\tis %s & %s=0 { export zeroSink; }"
                   % (line, name, field, field, field))

    text, n = re.subn(r"globalset\(inst_next, nullifyEnable\); \]",
                      "globalset(inst_next, nullifyEnable); setsNullify = 1; ]", text)
    assert n == 10, n
    text = sub(text, '[ nullifyEnable = 1; globalset(inst_next, nullifyEnable); setsNullify = 1; ] { export 1:1; }',
               '[ nullifyEnable = 1; globalset(inst_next, nullifyEnable); ] { export 1:1; }')

    # add conditions: every form reads the copies the instruction made
    for table in ("RegAddCond", "RegAddCondI", "RegAddCondI11"):
        pattern = re.compile(r"^(%s:[^\n{]*?c ?= ?([1-7])\b[^\n{]*?)\{[^}]*\}[^\n]*$" % table, re.M)
        text, n = pattern.subn(
            lambda m: "%s{ %s %s export tmp; }" % (m.group(1), WIDE, ADD_CONDS[int(m.group(2))]), text)
        assert n == 7, "%s: %d" % (table, n)

    text, n = re.subn(r"local diff = \(val - R2\); tmp:1 = [^\n]*?; export tmp; \}[^\n]*",
                      "tmp:1 = sborrow(val, R2); export tmp; } # overflow", text)
    assert n == 2, n

    text = fcmp_table(text, "fpcmp", "FPR132", "FPR232")
    text = fcmp_table(text, "fpcmp64", "FPR164", "FPR264")

    text = sub(text, "\n#\n#### Logical Conditions\n", subb_tables() + "\n#\n#### Logical Conditions\n")

    marker = "# previous instruction was a branch, but this instruction was not nullified\n# but branch"
    text = sub(text, marker, delay_tables().lstrip("\n") + "\n" + marker)
    return delay_wrappers(text)


def set_operands(a, b, c="0"):
    return "addCondA = %s; addCondB = %s; addCondC = %s;" % (a, b, c)


def instructions_sinc(text):
    # ,N forms that transfer in the same instruction
    for start in (":BV^nullifyForBranch (RB)", ":BE^nullifyForBranch", ':BE^",L"^nullifyForBranch',
                  ':B^",GATE"^nullifyForBranch'):
        text, n = edit_each(
            text,
            lambda b: header(b).startswith(start) and "n=1" in header(b),
            lambda b: b.replace("nullifyForBranch", "nullifySymForBranch"))
        assert n == 1, (start, n)

    # movib
    text, n = edit_each(
        text, lambda b: header(b).startswith(":MOVIB^"),
        lambda b: b.replace("im5,R2dst", "highlse5,R2dst").replace("& im5 &", "& highlse5 &")
        .replace("sext(im5:1)", "sext(highlse5)"))
    assert n == 2, n

    # compare-and-branch adds
    def branch_add(block):
        imm = "RegAddCondI" in header(block)
        table = "RegAddCondI" if imm else "RegAddCond"
        setup = set_operands("sext(highlse5)" if imm else "R1", "R2")
        return block.replace("\tbuild %s;" % table, "\t%s\n\tbuild %s;" % (setup, table))

    text, n = edit_each(text, lambda b: re.match(r":ADDI?B[TF]\^", b) is not None, branch_add)
    assert n == 8, n

    # three-register adds
    shifts = {"ADD": 0, "SH1ADD": 1, "SH2ADD": 2, "SH3ADD": 3}

    def register_add(block):
        name = re.match(r":(SH[123]ADD|ADD)", block).group(1)
        first = "R1" if not shifts[name] else "R1 << %d" % shifts[name]
        carry_in = "zext(pswCB)" if header(block).startswith((':ADD^",C"', ':ADD^",CO"')) else "0"
        head, rest = block.split("{\n", 1)
        return head + "{\n\t" + set_operands(first, "R2", carry_in) + "\n" + rest

    text, n = edit_each(
        text,
        lambda b: re.match(r":(SH[123]ADD[LO]?|ADDO?)\^", b) is not None and "R1,R2,RT" in header(b),
        register_add)
    assert n == 14, n
    text = sub(text, "\tlocal partialSum = R2 + zext(pswCB);\n\tpswCB = carry(partialSum, R1);\n"
                     "\tRT = partialSum + R1;\n",
               "\twide:8 = zext(addCondA) + zext(addCondB) + zext(addCondC);\n"
               "\tRT = wide:4;\n\tpswCB = wide(4);\n")

    # immediate adds
    def immediate_add(block):
        head, rest = block.split("{\n", 1)
        return head + "{\n\t" + set_operands("sext(lse11)", "R2") + "\n" + rest

    text, n = edit_each(text, lambda b: b.startswith(":ADDI^") and "lse11,R2" in header(b),
                        immediate_add)
    assert n == 4, n

    # compare/subtract: conditions read the sources before the destination is written
    def condition_first(block):
        for line in ("\tbuild CSCondNullify;\n", "\tbuild CSCondI11Nullify;\n", "\tbuild CSCond;\n"):
            if line in block:
                block = block.replace(line, "")
                dest = re.search(r"^[ \t]+R(T|1dst) = [^\n]*\n", block, re.M)
                block = block[: dest.start()] + line + block[dest.start():]
        return block

    text, n = edit_each(
        text,
        lambda b: re.match(r':SUB(\^CS|",[OT]|",TO"|I\^)', b) is not None,
        condition_first)
    assert n >= 6, n

    # sub,b and sub,bo
    borrow = ["addCondA = R1; addCondB = ~R2; addCondC = zext(pswCB);"]
    wide = ["wide:8 = zext(addCondA) + zext(addCondB) + zext(addCondC);"]
    text, n = edit_each(
        text, lambda b: header(b).startswith(':SUB",B"'),
        lambda b: body(b.replace("CSCondNullify", "SubbCondNullify"),
                       borrow + wide + ["build SubbCondNullify;", "RT = wide:4;", "pswCB = wide(4);"]))
    assert n == 1, n
    text, n = edit_each(
        text, lambda b: header(b).startswith(':SUB",BO"'),
        lambda b: body(b.replace("CSCondNullify", "SubbCondNullify"),
                       borrow + wide + [
                           "signedWide:8 = sext(addCondA) + sext(addCondB) + zext(addCondC);",
                           "if (signedWide != sext(wide:4)) goto <TRAP>;",
                           "build SubbCondNullify;", "RT = wide:4;", "pswCB = wide(4);",
                           "goto <DONE>;", "<TRAP>", "trap();", "<DONE>"]))
    assert n == 1, n

    # divide step
    text = sub(text, "\tif (pswV) goto <MINUS>;\n\t\tright:$(REGSIZE) = R2;\n\t\tgoto <CONTINUE>;\n"
                     "\t<MINUS>\n\t\tright = ~R2 + 1;\n\t<CONTINUE>\t\n\n\tRT = left + right;\n\n"
                     "\tpswCB = carry(left,right);\n",
               "\tright:$(REGSIZE) = R2;\n\tcarryIn:8 = 0;\n\tif (!pswV) goto <CONTINUE>;\n"
               "\t\tright = ~R2;\n\t\tcarryIn = 1;\n\t<CONTINUE>\n\n"
               "\twide:8 = zext(left) + zext(right) + carryIn;\n\tRT = wide:4;\n\n"
               "\tpswCB = wide(4);\n")

    # stbys: register byte k+i goes to address+i (,B) / byte i to word+i (,E)
    store_loop = ["<LOOP>", "if (finalAddr == addr) goto <DONE>;", "finalAddr = finalAddr - 1;",
                  "*[ram]:1 finalAddr = data:1;", "data = data >> 8;", "goto <LOOP>;", "<DONE>"]
    text, n = edit_each(
        text, lambda b: header(b).startswith(":STBYS^") and "u=0" in header(b),
        lambda b: body(b, ["addr:$(ADDRSIZE) = storeBytesShortCmplt;",
                           "data:$(REGSIZE) = RR;",
                           "local finalAddr = (addr & 0xfffffffc) + 4;"] + store_loop))
    assert n == 1, n
    text, n = edit_each(
        text, lambda b: header(b).startswith(":STBYS^") and "u=1" in header(b),
        lambda b: body(b, ["addr:$(ADDRSIZE) = storeBytesShortCmplt;",
                           "local numBytes = addr & 0x3;",
                           "data:$(REGSIZE) = RR >> ((4 - numBytes) * 8);",
                           "addr = addr & 0xfffffffc;",
                           "local finalAddr = addr + numBytes;"] + store_loop))
    assert n == 1, n

    # FP load/store: the completer owns the address and the base update
    def fp_memory(block):
        completer = re.search(
            r"\b(indexedWordAccessCmplt|indexedDoublewordAccessCmplt|shortDispCmplt)\^", header(block))
        block = re.sub(r"(addr:\$\(ADDRSIZE\) = )[^;]*;", r"\g<1>%s;" % completer.group(1), block)
        return re.sub(r"^[ \t]+RB = RB \+ [^\n]*\n", "", block, flags=re.M)

    text, n = edit_each(text, lambda b: re.match(r":F(LD|ST)[WD]\^", b) is not None, fp_memory)
    assert n == 28, n

    # format 0x0C copies and unary functions select by precision
    text, n = edit_each(
        text, lambda b: header(b).startswith(":FCPY^") and "fpsfraw=1" in header(b),
        lambda b: body(b, ["FPRT64 = FPR264;"]))
    assert n == 1, n
    text, n = edit_each(
        text, lambda b: header(b).startswith(":FCPY^") and "fpsfraw=0" in header(b),
        lambda b: body(b, ["fptsgl = freg2sgl;"]))
    assert n == 1, n
    for mnemonic, op in (("FABS", "abs"), ("FSQRT", "sqrt"), ("FRND", "round")):
        def split(block, op=op):
            head = header(block)
            single = head.replace("& fpfmt", "& fpfmt & fpsfraw=0 & fptsgl & freg2sgl")
            double = head.replace("& fpfmt", "& fpfmt & fpsfraw=1")
            return "%s {\n\tfptsgl = %s(freg2sgl);\n}\n\n%s {\n\tFPRT64 = %s(FPR264);\n}" % (
                single.rstrip(" {"), op, double.rstrip(" {"), op)

        text, n = edit_each(
            text, lambda b: header(b).startswith(":%s^" % mnemonic) and "opfam=0x0C" in header(b), split)
        assert n == 1, (mnemonic, n)

    # fixed-point conversions: source and destination widths are independent
    for mnemonic, sub_op, rounded in (("FCNVFX", 2, True), ("FCNVFXT", 3, False)):
        old = [(a, b) for a, b in constructors(text)
               if text[a:b].startswith(":%s^fpsf^fixeddf FPR264,FPRT64" % mnemonic)]
        assert len(old) == 2, (mnemonic, old)
        new = []
        for sf, source in ((0, "freg2sgl"), (1, "FPR264")):
            for df, dest, size in ((0, "fptsgl", 4), (1, "FPRT64", 8)):
                lines = ["local value = %s;" % source]
                if rounded:
                    lines.append("value = round(value);")
                lines.append("%s = trunc(value);" % dest)
                new.append(
                    ":%s^fpsf^fixeddf FPR264,FPRT64\t\t\t\t\t\tis opfam=0x0C & fpclass=1 & "
                    "fpc1sub=%d & fpc1sub2=0 & sfu=0 & FPR264 & FPRT64 & fpsf & fpsfraw=%d & "
                    "fixeddf & fpdfraw=%d & fptsgl & freg2sgl {\n%s}" % (
                        mnemonic, sub_op, sf, df, "".join("\t%s\n" % l for l in lines)))
        text = text[: old[0][0]] + "\n\n".join(new) + text[old[1][1]:]

    # format 0x0E conversions: a double operand is the whole register
    for mnemonic, lines in (
        ("FCNV", ["{dest} = float2float({source});"]),
        ("FCNVXF", ["{dest} = int2float({source});"]),
        ("FCNVFX", ["local value = {source};", "value = round(value);", "{dest} = trunc(value);"]),
        ("FCNVFXT", ["{dest} = trunc({source});"]),
    ):
        def widths(block, lines=lines):
            head = header(block).rstrip(" {")
            out = []
            for sf, source, src_extra in ((0, "FPR232", ""), (1, "FPR264", " & FPR264 & fpr2x=0")):
                for df, dest, dst_extra in ((0, "FPRT32", ""), (1, "FPRT64", " & FPRT64 & fptx=0")):
                    body_lines = "".join(
                        "\t%s\n" % l.format(source=source, dest=dest) for l in lines)
                    out.append("%s & fpsfraw=%d & fpdfraw=%d%s%s {\n%s}" % (
                        head, sf, df, src_extra, dst_extra, body_lines))
            return "\n\n".join(out)

        text, n = edit_each(
            text,
            lambda b: header(b).startswith(":%s^" % mnemonic) and "opfam=0x0E" in header(b),
            widths)
        assert n == 1, (mnemonic, n)
    return text


def cspec(text):
    for reg in ("r1", "rp", "r19", "r20", "r21", "r22", "r31"):
        text = sub(text, '        <register name="%s"/>\n        <register name=' % reg,
                   "        <register name=") if reg != "r31" else sub(
                       text, '        <register name="r31"/>\n', "")
    return sub(text, '      <output>\n',
               '      <output>\n'
               '        <pentry minsize="5" maxsize="8">\n'
               '          <addr space="join" piece1="r28" piece2="r29"/>\n'
               '        </pentry>\n')


def main(directory):
    for name, rewrite in (("pa-risc.sinc", semantics_sinc),
                          ("pa-riscInstructions.sinc", instructions_sinc)):
        path = os.path.join(directory, name)
        with open(path, newline="") as f:
            text = f.read()
        if name == "pa-risc.sinc" and MARK in text:
            return
        text = rewrite(text)
        with open(path, "w", newline="") as f:
            f.write(text)
    path = os.path.join(directory, "pa-risc32.cspec")
    with open(path, newline="") as f:
        text = f.read()
    text = cspec(text)
    with open(path, "w", newline="") as f:
        f.write(text)


if __name__ == "__main__":
    main(sys.argv[1])
