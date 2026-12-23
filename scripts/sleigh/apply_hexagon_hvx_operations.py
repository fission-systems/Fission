#!/usr/bin/env python3
"""Move Hexagon's HVX operations onto the extended p-code operations of ADR 0036.

    python3 scripts/sleigh/apply_hexagon_hvx_operations.py [HEXAGON_DIR]

A user operation `x = op(a, b)` becomes the macro call `op(x, a, b)`; the macros are written to
`hexagon_hvx_lanes.sinc` from the definitions in `hvx_moves.py`, `hvx_integer.py` and
`hvx_products.py`. `hvx_defects.py` first corrects what the specification had wrong.
Source: Hexagon V73 HVX Programmer's Reference Manual, 80-N2040-54.
"""
import re
import sys
from pathlib import Path

import hvx_integer  # noqa: F401
import hvx_moves  # noqa: F401
import hvx_products  # noqa: F401
from hvx_defects import correct
from hvx_values import macro, maker_of, size_of

DEFAULT = Path(__file__).resolve().parents[2] / "crates/fission-sleigh/specs/languages/Hexagon"
CALL = re.compile(r"^(\s+)(.+?) = (\w+)\((.*)\);", re.M)
HEADER = """\
# The HVX operations of the vector files as macros over the lane operations of ADR 0036
# (docs/adr/0036-extended-pcode-operations.md). Written by
# scripts/sleigh/apply_hexagon_hvx_operations.py; change the definitions there.

"""


class Rewriter:
    def __init__(self):
        self.sizes = {}

    def call(self, m):
        indent, target, name, arguments = m.groups()
        if not maker_of(name):
            return m[0]
        operands = [a.strip() for a in arguments.split(",")]
        sizes = tuple(map(size_of, operands))
        assert self.sizes.setdefault(name, sizes) == sizes, name
        if ":" in target:
            declared, size = target.split(":", 1)
            return f"{indent}local {target};{indent}{name}({declared}, {', '.join(operands)});"
        return f"{indent}{name}({target}, {', '.join(operands)});"

    def file(self, text):
        text = CALL.sub(self.call, text)
        for name in self.sizes:
            text = re.sub(rf"^define pcodeop {name};.*\n\n?", "", text, flags=re.M)
        return text


def register(languages, text):
    """The lane operations `text` calls and the macro file, in the specification."""
    lanes = languages / "hexagon_lanes.sinc"
    old = lanes.read_text()
    known = set(re.findall(r"^define pcodeop (lane_\w+);", old, re.M))
    names = sorted(known | set(re.findall(r"\b(lane_\w+)\(", text)))
    block = "".join(f"define pcodeop {name};\n" for name in names)
    lanes.write_text(re.sub(r"(?:^define pcodeop lane_\w+;\n)+", block, old, count=1, flags=re.M))
    main = languages / "hexagon.slaspec"
    include = '@include "hexagon_hvx.sinc"\n'
    main.write_text(main.read_text().replace(include, '@include "hexagon_hvx_lanes.sinc"\n' + include, 1))


def main():
    languages = Path(sys.argv[1] if len(sys.argv) > 1 else DEFAULT)
    output = languages / "hexagon_hvx_lanes.sinc"
    if output.exists():
        print("already applied")
        return
    correct(languages)
    rewriter = Rewriter()
    for name in ("hexagon_hvx.sinc", "hexagon_hvx2.sinc"):
        path = languages / name
        path.write_text(rewriter.file(path.read_text()))
    text = HEADER + "\n".join(macro(name, sizes) for name, sizes in sorted(rewriter.sizes.items()))
    output.write_text(text)
    register(languages, text)
    print(f"{len(rewriter.sizes)} operations")


if __name__ == "__main__":
    main()
