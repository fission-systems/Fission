#!/usr/bin/env python3
"""Let the vector instructions of a Hexagon packet read the packet's `.cur` and `.tmp` vectors.

    python3 scripts/sleigh/apply_hexagon_hvx_forwarding.py [HEXAGON_DIR]

`{ v1.w = vadd(v0.w,v2.w); v0.tmp = vmem(r8+#4) }` adds the loaded vector (80-N2040-54, 5.2), and
the load is the last word of the packet. The end of the packet therefore gets three sections in
front of EXEC_COND and COMMIT:

    FORWARD  the register takes the `.cur` or `.tmp` value
    EXEC     the vector instructions read their sources and compute
    RESTORE  the register of a `.tmp` value takes back what it held
"""
import re
import sys
from pathlib import Path

DEFAULT = Path(__file__).resolve().parents[2] / "crates/fission-sleigh/specs/languages/Hexagon"
CONSTRUCTOR = re.compile(r"^(\w*:.*?\s+is [^{]*?)\{([^}]*)\}", re.M | re.S)
SOURCE = re.compile(r"(?:V[suvz]|Vss|Vuu|Vvv)_\d{4}:")
FORWARDING = re.compile(r"\bVd5(?:cur|tmp)\b|\bVdd5tmp\b")
DECLARED = re.compile(r"^(\s*)(?:local )?(tmp:\S+) = (.*)$", re.M)


def replace(text, old, new, count):
    assert text.count(old) == count, (text.count(old), old)
    return text.replace(old, new)


def source(body):
    """A source operand reads its register in EXEC; its main section only declares the copy."""
    first, export = body.split("export tmp;")
    indent, name, value = DECLARED.search(first).groups()
    rest = first[DECLARED.search(first).end():].rstrip()
    copy = "" if value == "0;" else f"{indent}tmp = {value}"
    return f"\n{indent[-3:]}local {name};\n   export tmp;{export.rstrip()}\n <<EXEC>>{copy}{rest}\n"


def computation(body):
    """An instruction computes in EXEC what its main section computed."""
    main, build, sections = body.partition("build EndPacket;")
    # a result that COMMIT writes is declared in the main section
    lines = re.sub(r"(local \w+:\S+;)[ \t]*(?=\w)", r"\1\n   ", main).split("\n")
    kept = [line for line in lines if re.match(r"\s*(build \w+;|local \w+:\S+;)", line)]
    moved = [line for line in lines if line.strip() and line not in kept]
    if not moved:
        return body
    declared = "".join(f"\n{line}" for line in kept)
    work = "\n".join(moved)
    return f"{declared}\n   {build}\n <<EXEC>>\n{work}{sections.rstrip()}\n"


def conditional_forwarding(body):
    """A conditional `.cur` or `.tmp` load takes place in FORWARD, and forwards if it does."""
    operand = FORWARDING.search(body)[0]
    body = replace(body, "<<EXEC_COND>>", "<<FORWARD>>", 1)
    body = replace(body, "\n  <skip>", f"\n   build {operand};\n  <skip>", 1)
    return re.sub(r"\n   build Vd5cur; +# conditionally commit Vd", "", body)


def forwarding(head, body):
    if "<<EXEC_COND>>" in body:
        return head, conditional_forwarding(body)
    # a source of `Vd.tmp=Vu` is read here, ahead of EXEC
    for operand, field in (("Vu_0812", "vu5"), ("Vv_1620", "vv5")):
        head = head.replace(operand, field)
        body = body.replace(operand, field)
    return head, body


def constructor(m):
    head, body = m.groups()
    if SOURCE.match(head):
        # a table that only names the lanes of another has nothing to read
        if "tmp" in body:
            body = source(body)
    elif head.startswith(":") and "build EndPacket;" in body:
        if FORWARDING.search(head) and "vgather" not in head:
            head, body = forwarding(head, body)
        else:
            body = computation(body)
    return f"{head}{{{body}}}"


def destinations(text):
    """The `.cur` and `.tmp` operands hand their value to the packet."""
    text = replace(text, "# - The vector .cur update is taken to mean a non-forwarding register update that is\n"
                   "#   committed to the register file at the end of the execute packet and not available for \n"
                   "#   reading via a .new access.  \n",
                   "# - A .cur or .tmp value is a source of the other vector instructions of its packet: the\n"
                   "#   register takes it in <<FORWARD>>, they read and compute in <<EXEC>>, and a register with\n"
                   "#   a .tmp value gets back what it held in <<RESTORE>>.\n", 1)
    text = replace(text, """\
   export vd5_; # must be updated unconditionally
 <<COMMIT>>
   vd5 = vd5_;
}
# Vector .cur conditional""", """\
   export vd5_; # must be updated unconditionally
 <<FORWARD>>
   vd5 = vd5_;
}
# Vector .cur conditional""", 1)
    text = replace(text, """\
   export vd5_;
 <<COMMIT_COND>>
   if (ConditionReg == 0) goto <nocommit>;
   vd5 = vd5_;
  <nocommit>
}""", """\
   export vd5_;
 <<FORWARD>>
   vd5 = vd5_;
}""", 1)
    text = replace(text, """[ tmpvreg=vd5; ] {
   export vd5_;
}""", """[ tmpvreg=vd5; tmpnew=1; ] {
   local held:$(HVX_VECTOR_SIZE) = vd5;
   export vd5_;
 <<FORWARD>>
   vd5 = vd5_;
 <<RESTORE>>
   vd5 = held;
}""", 1)
    text = replace(text, """\
Vdd5tmp: vdd4^".tmp"  is vdd4 & vdd4_ & vddM=0 & SetVNRegVd5 {
   export vdd4_; # must be updated unconditionally
}""", """\
Vdd5tmp: vdd4^".tmp"  is vdd4 & vdd4_ & vddM=0 & SetVNRegVd5 {
   local held:$(HVX_VECTOR_PAIR_SIZE) = vdd4;
   export vdd4_; # must be updated unconditionally
 <<FORWARD>>
   vdd4 = vdd4_;
 <<RESTORE>>
   vdd4 = held;
}""", 1)
    return replace(text, """\
Vdd5tmp: vdd4R^".tmp"  is vdd4R & vdd4_ & vddM=1 & SetVNRegVd5 {
   export vdd4_; # must be updated unconditionally
}""", """\
Vdd5tmp: vdd4R^".tmp"  is vdd4R & vdd4h & vdd4l & vdd4_ & vddM=1 & SetVNRegVd5 {
   local heldl:$(HVX_VECTOR_SIZE) = vdd4l;
   local heldh:$(HVX_VECTOR_SIZE) = vdd4h;
   export vdd4_; # must be updated unconditionally
 <<FORWARD>>
   vdd4l = vdd4_($(HVX_VECTOR_SIZE));
   vdd4h = vdd4_:$(HVX_VECTOR_SIZE);
 <<RESTORE>>
   vdd4l = heldl;
   vdd4h = heldh;
}""", 1)


def new_values(text):
    """A packet with a `.tmp` value stores a `.new` one from the shadow, where every value is."""
    text = replace(text, "\tunused2 \t = (61,63) noflow", "\ttmpnew       = (61,61) noflow # the packet has a .tmp vector\n"
                   "\tunused2 \t = (62,63) noflow", 1)
    old = "is GetVN{}Reg & vnreg_ & vnreg & nreg_0002lsb={} & nreg_0002 ["
    for alternate, lsb in (("", 0), ("Alt", 1)):
        head = old.format(alternate, lsb)
        line = next(line for line in text.split("\n") if head in line)
        shadow = replace(line, "export vnreg;", "export vnreg_;", 1)
        both = [replace(kept, head, f"{head[:-2]} & tmpnew={flag} [", 1) for flag, kept in enumerate((line, shadow))]
        text = replace(text, line, "\n".join(both), 1)
    return text


def conditions(text):
    """The condition of a load is known in FORWARD too."""
    section = " <<{}>>\n   ConditionReg = condition;\n"
    old = section.format("EXEC_COND")
    return replace(text, old, section.format("FORWARD") + old, 6)


def packet(text):
    """Every packet runs the new sections of its words ahead of EXEC_COND."""
    def phases(m):
        words = re.findall(r"crossbuild (CrossBuildAddr\d),EXEC_COND;", m[0])
        def run(section):
            return "".join(f"\tcrossbuild {word},{section};\n" for word in words)
        return run("FORWARD") + run("EXEC") + m[0] + run("RESTORE")
    text, count = re.subn(r"(?:[ \t]+crossbuild CrossBuildAddr\d,EXEC_COND;\n)+", phases, text)
    assert count == 4, count
    return text


def rewrite(path, *steps):
    text = path.read_text()
    for step in steps:
        text = step(text)
    path.write_text(text)


def main():
    languages = Path(sys.argv[1] if len(sys.argv) > 1 else DEFAULT)
    if "<<FORWARD>>" in (languages / "hexagon_hvx.sinc").read_text():
        print("already applied")
        return

    def constructors(text):
        return CONSTRUCTOR.sub(constructor, text)

    rewrite(languages / "hexagon.slaspec", new_values)
    rewrite(languages / "hexagon.sinc", packet)
    rewrite(languages / "hexagon_hvx.sinc", constructors, destinations, conditions)
    rewrite(languages / "hexagon_hvx2.sinc", constructors)


if __name__ == "__main__":
    main()
