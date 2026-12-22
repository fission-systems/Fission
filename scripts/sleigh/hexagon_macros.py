"""The macros of Hexagon's `hexagon_lanes.sinc`: a function for every family of names.

The families are in `hexagon_scalar.py`, `hexagon_products.py` and `hexagon_vectors.py`, which
register here; the first pattern that matches a name gives the macro.
"""
import re

FAMILIES = []

COUNT = """
    count:1 = (t << 1) s>> 1;
    back:1 = -count;
    zero:1 = 0;
    ahead:1 = lane_max_s(count, zero, 1);
    back = lane_max_s(back, zero, 1);"""


def family(pattern):
    def register(f):
        FAMILIES.append((re.compile(pattern), f))
        return f

    return register


def body(text, *flags):
    """Lines of `text`. One led by `?i` is kept when `flags[i]` holds."""
    lines = []
    for line in text.strip().split("\n"):
        line = line.strip()
        guard = re.match(r"\?(\d) ", line)
        if guard and not flags[int(guard[1])]:
            continue
        lines.append(line[guard.end():] if guard else line)
    return lines


def pair(high, low):
    return f"dst = (zext({high}) << 32) | zext({low});"


def lines_of(name):
    """The parameters and the statements of the macro `name`, or None."""
    for pattern, build in FAMILIES:
        if m := pattern.match(name):
            return build(m)
    return None


def macro(name):
    if (found := lines_of(name)) is None:
        return None
    params, lines = found
    out, declared = [], set()
    for line in lines:
        if d := re.match(r"(\w+):(\d+) = ", line):
            assert d[1] not in declared, (name, line)
            declared.add(d[1])
            line = "local " + line
        line = re.sub(r"(lane_\w+\([^;]*, )(\d+)\)", r"\1\2:1)", line)
        out.append(f"\t{line}\n")
    return f"macro {name}({params}) {{\n{''.join(out)}}}\n"
