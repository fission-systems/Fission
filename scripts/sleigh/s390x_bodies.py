"""Editing the one-line constructors of the s390x specification, for `apply_s390x_operations.py`.

In a body `D`, `A`, `B` and `C` stand for the first to the fourth vector operand of an instruction.
Element 0 of an s390x vector is its leftmost, the highest lane of ADR 0036.
"""
import re

LANE = {"b": 1, "h": 2, "f": 4, "g": 8, "q": 16}
BLOCK = 16
# Where the encoding has each operand, as the specification names it
OPERAND = {"D": "36_11", "A": "32_10", "B": "28_9", "C": "12_8"}
CONSTRUCTOR = re.compile(r"^:(\S+)( [^\n]*?)? is ([^{\n]*)\{([^\n]*)\}$", re.M)


def lane(op, *operands, n):
    return f"lane_{op}({', '.join(operands)}, {n}:1)"


def condition(zero="0", one="0", two="0", three="0"):
    return f"CC0 = {zero}; CC1 = {one}; CC2 = {two}; CC3 = {three}; ccAux();"


def flat(code):
    return " ".join(code.split())


def closing(text, start):
    """The end of the call whose name starts at `start`."""
    depth = 0
    for i in range(text.index("(", start), len(text)):
        depth += {"(": 1, ")": -1}.get(text[i], 0)
        if not depth:
            return i + 1
    raise AssertionError(text)


def unnested(code):
    """Each lane operation inside another call in a local of its own: SLEIGH does not infer its size there."""
    out, made = [], 0
    for statement in code.split(";"):
        calls = [m.start() for m in re.finditer(r"\b(?:lane_\w+|lzcount)\(", statement)]
        # From the innermost, which starts last
        for start in reversed(calls):
            if any(other < start < closing(statement, other) for other in calls):
                end = closing(statement, start)
                out.append(f" local lanes_{made}:{BLOCK} = {statement[start:end]}")
                statement = f"{statement[:start]}lanes_{made}{statement[end:]}"
                made += 1
        out.append(statement)
    return ";".join(out)


def concrete(code, pattern):
    """`code` with the operands of the constructor that `pattern` selects."""
    code = unnested(code)
    for letter, field in OPERAND.items():
        operand = re.search(rf"\bVR[QDS]_{field}\b", pattern)
        if operand:
            code = re.sub(rf"\b{letter}\b", operand[0], code)
    return flat(code)


class Bodies:
    """New bodies by mnemonic. `where` is a field constraint that picks one of several constructors."""

    def __init__(self):
        self.bodies = {}
        self.splits = {}
        self.alternatives = {}

    def add(self, name, code, where=""):
        assert (name, where) not in self.bodies, (name, where)
        self.bodies[name, where] = code

    def alternative(self, name, choice, code):
        """One more constructor of `name`, for `choice` (`field=value`) of an operand it already has."""
        self.alternatives.setdefault(name, []).append((choice, code))

    def split(self, name, field, codes):
        """Replace every constructor of `name` by one for each value of `field` in `codes`."""
        assert name not in self.splits, name
        self.splits[name] = (field, codes)

    def with_body(self, m, done):
        """The constructor `m` with its new body, if it has one."""
        line = m[0]
        for (name, where), code in self.bodies.items():
            if name == m[1] and where in m[3]:
                done.add((name, where))
                line = f":{m[1]}{m[2] or ''} is {m[3]}{{ {concrete(code, m[3])} }}"
        return line

    def rewrite(self, text):
        done, split = set(), {}

        def constructor(m):
            if m[1] in self.splits:
                known = split.setdefault(m[1], shape(m, self.splits[m[1]][0]))
                assert known == shape(m, self.splits[m[1]][0]), m[0]
                return "" if ("split", m[1]) in done else done.add(("split", m[1])) or self.by_value(m)
            line = self.with_body(m, done)
            if m[1] in self.alternatives:
                done.add(("alternative", m[1]))
                line = "\n".join([line, *(constructor_for(m, choice, code) for choice, code in self.alternatives[m[1]])])
            return line

        text = CONSTRUCTOR.sub(constructor, text)
        wanted = {*self.bodies, *(("split", name) for name in self.splits), *(("alternative", name) for name in self.alternatives)}
        assert wanted <= done, sorted(wanted - done)
        return re.sub(r"\n{3,}", "\n\n", text)

    def by_value(self, m):
        field, codes = self.splits[m[1]]
        return "\n".join(constructor_for(m, f"{field}={value}", code) for value, code in codes.items())


def constructor_for(m, choice, code):
    """The constructor `m` for one value of a field, which it still shows."""
    field, value = choice.split("=")
    shown = field.replace("_k", "_x")
    pattern = re.sub(rf" & {field}=\d+\b| & {field}\b(?!=)", "", m[3]).strip()
    head = re.sub(rf"\b{shown}\b", value, m[2]) if shown in m[2] else re.sub(r",\d+(,b_\w+)$", rf",{value}\1", m[2])
    pattern = re.sub(rf" & {shown}\b(?!=)", "", pattern)
    return f":{m[1]}{head} is {pattern} & {field}={value} {{ {concrete(code, m[3])} }}"


def shape(m, field):
    """The constraints of a constructor other than on `field`."""
    return sorted(term.strip() for term in m[3].split("&") if "=" in term and field not in term)


def without_unused_operations(text, whole):
    """`text` without its declarations of user operations that nothing in `whole` calls."""
    def declaration(m):
        return m[0] if re.search(rf"\b{m[1]}\(", whole) else ""
    return re.sub(r"^define pcodeop (\w+);\n", declaration, text, flags=re.M)
