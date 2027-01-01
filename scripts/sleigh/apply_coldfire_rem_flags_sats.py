#!/usr/bin/env python3
"""ColdFire REMS.L/REMU.L, MVS, MVZ, MOV3Q and SATS.

ColdFire Family Programmer's Reference Manual (CFPRM):
- REMS.L/REMU.L <ea>,Dw:Dx with Dw != Dx write the remainder to Dw and leave Dx unchanged; with
  Dw == Dx the encoding is DIVS.L/DIVU.L and writes the quotient. The constructor wrote both, as
  the 68020 DIVSL.L does. Flags follow the quotient.
- MVS, MVZ and MOV3Q set N and Z and clear V and C. They set no flag.
- SATS with V set writes 0x7fffffff when bit 31 of Dx is set and 0x80000000 when it is clear; it
  chose by `Dx == 0`. It sets N and Z and clears V and C whether or not V was set.

Usage: apply_coldfire_rem_flags_sats.py 68000.sinc   (in place; idempotent)
After it, recompile the 68000 slaspecs and refresh compiled.sha256 and MANIFEST.sha256.json
(specs/README.md, "Changing a spec"). Only the ColdFire entry moves.
"""
import sys


def swap(text, old, new):
    assert text.count(old) == 1, "unexpected spec text near: %r" % old[:80]
    return text.replace(old, new)


def divide_32(sign):
    """The 32/32 `subdiv` constructors of the given `divsgn`, as ColdFire reads them."""
    if sign == 0:
        divide = ["\tlocal rem = divis % denom;", "\tlocal quot = divis / denom;", "\tVF = 0;"]
        remainder = "\tregdr = rem;"
    else:
        divide = [
            "\tlocal rem = divis s% denom;",
            "\tlocal quot = divis s/ denom;",
            "\tVF = (divis == 0x80000000) && (denom == 0xffffffff);",
        ]
        # The old value on overflow; the decompiler reads this userop as the remainder.
        remainder = "\tregdr = division_result(VF, regdr, rem);"
    head = ["\tlocal divis = regdq;", "\tlocal denom = glbdenom;"] + divide
    out = []
    # Dw != Dx: the remainder form.
    out.append("subdiv: regdr:regdq\t\tis regdq & regdr & divsz=0 & divsgn=%d {" % sign)
    out += head + [remainder, "\texport quot;", "}", ""]
    # Dw == Dx: the quotient form, one constructor per register.
    for n in range(8):
        out.append("subdiv: regdr:regdq\t\tis regdq & regdr & divsz=0 & divsgn=%d & regdr=%d & regdq=%d {"
                   % (sign, n, n))
        out += head + ["\tregdq = quot;", "\texport regdq;", "}", ""]
    return "\n".join(out)


def guard(text, first_line):
    """Keep the constructor starting with `first_line` for the 68000 family only and
    add the ColdFire constructors after it."""
    start = text.index(first_line)
    end = text.index("\n}\n", start) + 3
    sign = int(first_line.split("divsgn=")[1].split()[0])
    body = text[start:end]
    return (text[:start] + "@ifndef COLDFIRE\n" + body + "@else\n" + divide_32(sign) +
            "@endif\n" + text[end:])


def rewrite(text):
    if "REMS.L/REMU.L" in text:
        return text
    unsigned = "subdiv: regdr:regdq\t\tis regdq & regdr & divsz=0 & divsgn=0 {\n"
    signed = "subdiv: regdr:regdq\t\tis regdq & regdr & divsz=0 & divsgn=1 {\n"
    assert text.count(unsigned) == 1 and text.count(signed) == 1
    text = guard(text, unsigned)
    text = guard(text, signed)
    text = swap(text, "# when divsgn=0\n# divu.l is",
                "# ColdFire REMS.L/REMU.L export the quotient for the flags only.\n"
                "# when divsgn=0\n# divu.l is")
    for name, size, extend in (("mvs.b: eab", "eab", "sext"), ("mvs.w: eaw", "eaw", "sext"),
                               ("mvz.b: eab", "eab", "zext"), ("mvz.w: eaw", "eaw", "zext")):
        start = text.index(":" + name + ",")
        line = text[start:text.index("\n", start)]
        old = "{ reg9dn = %s(%s); }" % (extend, size)
        assert line.endswith(old), line
        text = swap(text, line, line[:-len(old)] +
                    "{ reg9dn = %s(%s); resflags(reg9dn); logflags(); }" % (extend, size))
    text = swap(text, "{ eal = d911; }",
                "{ eal = d911; local value:4 = d911; resflags(value); logflags(); }")
    text = swap(
        text,
        "{ if (VF == 0) goto inst_next; regdn = (zext(regdn == 0 ) * 0x80000000) + "
        "(zext(regdn != 0) * 0x7fffffff); VF=0; CF=0; }",
        "{\n"
        "\tif (VF == 0) goto <flags>;\n"
        "\tregdn = (regdn s>> 31) ^ 0x80000000;\n"
        "\t<flags>\n"
        "\tresflags(regdn); logflags();\n"
        "}")
    return text


if __name__ == "__main__":
    path = sys.argv[1]
    with open(path, newline="") as f:
        text = f.read()
    text = rewrite(text)
    with open(path, "w", newline="") as f:
        f.write(text)
