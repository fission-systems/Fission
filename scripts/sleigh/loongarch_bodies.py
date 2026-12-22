"""Constructor bodies by mnemonic, for `apply_loongarch_vector_operations.py`.

A body is written once for LSX and LASX: `D`, `J`, `K` and `A` stand for the registers, and the sizes
`:H`, `:V` and `:VV` for half a register, a register and two. `b`, `h`, `w`, `d` and `q` lanes are 1
to 16 bytes, and most LASX instructions work on each 128-bit half alone.
"""
import re

from powerpc_bodies import hoist, splat

LANE = {"b": 1, "h": 2, "w": 4, "d": 8, "q": 16}
BLOCK = 16


def lane(op, *operands, n):
    return f"lane_{op}({', '.join(operands)}, {n}:1)"


def renamed(code, operands, suffix):
    """`code` with its locals and `operands` renamed for one element."""
    names = set(re.findall(r"\blocal (\w+):", code)) | set(operands)
    return re.sub(r"\b(\w+)\b", lambda m: m[1] + suffix if m[1] in names else m[1], code)


class Vector:
    """The bodies of one extension: `width` bytes, in registers `<letter>rD`, ..."""

    def __init__(self, width):
        self.width = width
        self.prefix = "v" if width == BLOCK else "xv"
        self.letter = "v" if width == BLOCK else "x"
        self.bodies = {}

    def lanes(self, n):
        return self.width // n

    def concrete(self, code):
        code = re.sub(r"\b([DJKA])\b", rf"{self.letter}r\1", code)
        for name, size in (("VV", 2 * self.width), ("V", self.width), ("H", self.width // 2)):
            code = re.sub(rf":{name}\b", f":{size}", code)
        return code

    def add(self, name, code, head=(), prefix=None):
        """`head` is a list of (old, new) for the display and the pattern."""
        name = (prefix or self.prefix) + name
        assert name not in self.bodies, name
        lines = [line.strip() for line in self.concrete(code).strip().splitlines()]
        lines = hoist([line for line in lines if line], self.width, "part")
        self.bodies[name] = "".join(f"\t{line}\n" for line in lines), head

    def add_blocks(self, name, code, head=()):
        """`code` sets `r` from the 16-byte `j`, `k`, `a` and, for the old `D`, `o`."""
        reads = {x: (lambda i, register=x.upper().replace("O", "D"): (register, i * BLOCK, BLOCK)) for x in "jkao"}
        self.add_elements(name, BLOCK, code, reads, head)

    def add_elements(self, name, n, code, reads=None, head=()):
        """`code` sets `r`, an element of `n` bytes. `reads` maps an operand to the register, offset and
        size that element `i` reads; without it `j`, `k`, `a` and `o` are the elements there."""
        same = {x: (lambda i, register=x.upper().replace("O", "D"): (register, i * n, n)) for x in "jkao"}
        reads = reads or same
        used = [x for x in reads if re.search(rf"\b{x}\b", code)]
        lines, parts = [], []
        for i in range(self.lanes(n)):
            for x in used:
                register, offset, size = reads[x](i)
                lines.append(f"local {x}_{i}:{size} = {register}({offset});")
            lines.append(renamed(code, used, f"_{i}"))
            parts.append(f"(zext(r_{i}) << {8 * n * i})" if i else (f"zext(r_{i})" if n < self.width else f"r_{i}"))
        self.add(name, "\n".join(lines) + f"\nD = {' | '.join(parts)};", head)

    def rewrite(self, text):
        """`text` with the bodies in and the operations they replace gone."""
        done = set()

        def constructor(m):
            if m[1] not in self.bodies:
                return m[0]
            done.add(m[1])
            code, head = self.bodies[m[1]]
            rest = m[2]
            for old, new in head:
                assert old in rest, (m[1], old, rest)
                rest = rest.replace(old, new)
            return f":{m[1]}{rest}{{\n{code}}}"

        text = re.sub(r"^:([a-z0-9.]+)( [^{]*)\{\n[^}]*\}", constructor, text, flags=re.M)
        assert done == set(self.bodies), sorted(set(self.bodies) - done)
        return re.sub(r"^define pcodeop ([\w.]+);\n\n?", lambda m: "" if m[1] in done else m[0], text, flags=re.M)
