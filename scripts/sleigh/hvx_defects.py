"""What the specification of HVX has wrong, or spells so that no operation can say it."""
import re


def replace(text, old, new, count=1):
    assert text.count(old) == count, (text.count(old), old)
    return text.replace(old, new)


def align_to_vector(text):
    """An aligned access ignores the low bits of a vector's size, 128 bytes (5.3)."""
    return replace(text, "~(0x3F)", "~(0x7F)", 6)


def plain_tables(text):
    """These two forms of `vlut16` do not accumulate."""
    for call in ("vlut16_VbVhR_nomatch", "vlut16_VbVhI"):
        text = replace(text, f"= {call}(Vss_0004,", f"= {call}(")
    return text


CARRY = """\
   VdW_0004 = {wrong}(VuW_0812,VvW_1620,qv0506);
   build EndPacket;
}}
"""
CARRY_OUT = """\
   tmpQ:$(HVX_PREDICATE_SIZE) = {name}_out(VuW_0812,VvW_1620,qv0506);
   VdW_0004 = {name}(VuW_0812,VvW_1620,qv0506);
   build EndPacket;
 <<COMMIT>>
   qv0506 = tmpQ;
}}
"""


def carry_forms(text):
    """`Vd.w=vadd(Vu.w,Vv.w,Qx4):carry` writes `Qx4`, and each form called its neighbour's operation."""
    wrong = {"vadd_VwVwQ_carry": "vsub_VwVwQ_carry", "vsub_VwVwQ_carry": "vsub_VwVwQ_carry_sat"}
    for name, called in wrong.items():
        text = replace(text, CARRY.format(wrong=called), CARRY_OUT.format(name=name))
    text = re.sub(r"^define pcodeop vsub_VwVwQ_carry(_sat)?;\n\n", "", text, flags=re.M)
    return text


def condition_of_vcombine(text):
    """`if (Ps) Vdd=vcombine(Vu,Vv)` has 1 in bit 21, unlike `if (Ps) Vd=Vu`."""
    start = text.index('VPuCond0506_S21: ".if("')
    end = text.index("# Predicate Register Condition", start)
    table = text[start:end].replace("VPuCond0506_S21", "VPuCond0506_N21")
    table = re.sub(r"op21=([01])", lambda m: f"op21={1 - int(m[1])}", table)
    assert table.count("op21=0") == table.count("op21=1") == 1
    text = text[:end] + "# the same with bit 21 the other way round, as `vcombine` has it\n" + table + text[end:]

    def renamed(m):
        return m[0].replace("VPuCond0506_S21", "VPuCond0506_N21")

    text, count = re.subn(r"^:vcombine\^VPuCond0506_S21 .*?^\}$", renamed, text, flags=re.M | re.S)
    assert count == 2, count
    return text


def shuffled_words(text):
    """`Qd.h=vshuffe(Qs.w,Qt.w)` called the operation of `Qd.b=vshuffe(Qs.h,Qt.h)`."""
    head, tail = text.split("define pcodeop vshuffe_QwQw;")
    return head + "define pcodeop vshuffe_QwQw;" + tail.replace("vshuffe_QhQh(", "vshuffe_QwQw(", 1)


def unfinished_packet(text):
    """`valign4` alone does not build the end of its packet."""
    call = "   Vd5 = valign4(Vu_0812,Vz_1923,rt1618);\n"
    return replace(text, call, call + "   build EndPacket;\n")


def weights_by_immediate(text):
    """`vwhist128(#u1)` counts the buckets whose low bit is the immediate."""
    for call in ("vwhist128u(", "vwhist128qu(qv2223, "):
        text = replace(text, f"{call}tmpvreg_);", f"{call}tmpvreg_, i8:1);")
    return text


def stores_by_predicate(text):
    """A store under a predicate writes back the bytes it does not select."""
    text = re.sub(r"vmemStoreIf\((\w+), (\w+), (\w+)\);", r"\2 = vmux_QVV(\1, \3, \2);", text)
    return re.sub(r"^define pcodeop vmemStoreIf;.*\n\n", "", text, flags=re.M)


def by_immediate(text):
    """A constructor of `v6mpy` for each immediate, which selects the bytes it multiplies."""
    pattern = r"^:v6mpy.*Uimm2_0506.*\{\n.*\n   build EndPacket;\n\}\n"

    def split(m):
        forms = []
        for number in range(4):
            form = m[0].replace("Uimm2_0506 EndPacket", f'"#{number}" EndPacket')
            form = form.replace("& Uimm2_0506", f"& op0506={number}").replace(",Uimm2_0506)", ")")
            forms.append(re.sub(r"(= Ww_v6mpy\w+)\(", rf"\g<1>{number}(", form))
        return "\n".join(forms)

    text, count = re.subn(pattern, split, text, flags=re.M)
    assert count == 4, count
    return re.sub(r"^define pcodeop Ww_v6mpy\w+;\n\n", "", text, flags=re.M)


RESULT = re.compile(r"^   Vdd?([A-Z]+\d*)_0004 = (v_\w+)\(", re.M)


def one_name_for_a_format(text):
    """An operation whose results have different formats, `vabs` to `hf` and to `qf16`, needs a name for each."""
    formats = {}
    for result, name in RESULT.findall(text):
        formats.setdefault(name, []).append(result.lower())
    for name in (name for name, results in formats.items() if len(set(results)) > 1):
        text = re.sub(
            rf"^   Vdd?([A-Z]+\d*)_0004 = {name}\(",
            lambda m, name=name: f"{m[0][:-1]}_{m[1].lower()}(",
            text,
            flags=re.M,
        )
        declared = "".join(f"define pcodeop {name}_{result};\n" for result in sorted(set(formats[name])))
        text = replace(text, f"define pcodeop {name};\n", declared)
    return text


STEPS = {
    "hexagon_hvx.sinc": (
        align_to_vector,
        plain_tables,
        carry_forms,
        condition_of_vcombine,
        shuffled_words,
        unfinished_packet,
        weights_by_immediate,
        stores_by_predicate,
        by_immediate,
    ),
    "hexagon_hvx2.sinc": (one_name_for_a_format,),
}


def correct(languages):
    for name, steps in STEPS.items():
        path = languages / name
        text = path.read_text()
        for step in steps:
            text = step(text)
        path.write_text(text)
