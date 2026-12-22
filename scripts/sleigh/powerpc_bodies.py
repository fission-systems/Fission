"""Constructor bodies by mnemonic, for the PowerPC `apply_*.py` scripts that rewrite a spec's stubs."""
import re
from dataclasses import dataclass

BYTE, HALF, WORD, DOUBLE, QUAD = 1, 2, 4, 8, 16
LETTER = {"b": BYTE, "h": HALF, "w": WORD, "d": DOUBLE, "q": QUAD}

LANE_OPERATIONS = """lane_sext lane_zext lane_trunc lane_sat_s lane_sat_su lane_sat_u lane_add lane_sub lane_mul
lane_min_s lane_min_u lane_max_s lane_max_u lane_eq lane_lt_s lane_lt_u lane_shl lane_shr_u lane_shr_s
lane_shlv lane_shrv_u lane_shrv_s lane_add_pairs lane_even lane_odd lane_interleave lane_splat
lane_sign_mask lane_expand_mask lane_popcount lane_clz lane_lookup carryless_multiply""".split()


def splat(value, n):
    return f"lane_splat({value}:{n}, {n}:1)"


def joined(parts, n):
    """The register whose elements of `n` bytes are `parts`, from the most significant end. A target
    is written whole: a consumer that follows the register would lose a value put in by pieces."""
    size = 8 * n
    return " | ".join(f"(zext({x}) << {128 - size * (i + 1)})" if (i + 1) * n < 16 else f"zext({x})"
                      for i, x in enumerate(parts))


def close(text, at):
    """The end of the parenthesis that opened just before `at`."""
    depth = 1
    while depth:
        depth += {"(": 1, ")": -1}.get(text[at], 0)
        at += 1
    return at


def innermost(statement):
    """The first operation that is an operand of another and has none itself, as a span."""
    calls = re.finditer(r"\b(?:lane_\w+|carryless_multiply)\(", statement)
    spans = [(m.start(), close(statement, m.end())) for m in calls]

    def holds(outer, inner):
        return outer[0] < inner[0] and inner[1] <= outer[1]

    for span in spans:
        if any(holds(o, span) for o in spans) and not any(holds(span, o) for o in spans):
            return span
    return None


def statements(line):
    found = re.findall(r"[^;{}]+(?:;|$)", line) if ";" in line else [line]
    return [statement.strip() for statement in found]


def hoist(lines, size, name="t"):
    """Give each operand that is itself an operation a temporary: SLEIGH cannot size it."""
    out, count = [], 0
    for statement in (s for line in lines for s in statements(line)):
        while span := innermost(statement):
            start, end = span
            out.append(f"local {name}{count}:{size} = {statement[start:end]};")
            statement = f"{statement[:start]}{name}{count}{statement[end:]}"
            count += 1
        out.append(statement)
    return out


@dataclass
class Body:
    """`also` is appended to the pattern and `head` is a (regex, text) for the display and the
    pattern. `variants` gives several constructors: a list of (replacements, p-code)."""
    code: str
    also: str = ""
    head: tuple = ()
    hoisted: int = 16
    variants: tuple = ()

    def constructor(self, name, rest, code):
        lines = [line.strip() for line in code.strip().splitlines()]
        lines = hoist([line for line in lines if line], self.hoisted)
        rest = re.sub(r"\s+$", "", rest) + (f"\n\t& {self.also}" if self.also else "")
        lines = [line if line.startswith("@") else "\t" + line for line in lines]
        return f":{name}{rest}\n{{\n" + "\n".join(lines) + "\n}"

    def constructors(self, name, rest):
        if self.head:
            rest = re.sub(*self.head, rest)
        out = []
        for replacements, code in self.variants or [((), self.code)]:
            one = rest
            for old, new in replacements:
                assert one.count(old) == 1, (name, old)
                one = one.replace(old, new)
            out.append(self.constructor(name, one, code))
        return "\n\n".join(out)


class Bodies:
    """Mnemonic to p-code. A mnemonic is replaced in every constructor that has it."""

    def __init__(self):
        self.bodies = {}

    def add(self, name, code, **options):
        """`options` are the other fields of `Body`."""
        assert name not in self.bodies, name
        self.bodies[name] = Body(code, **options)

    def names(self):
        return set(self.bodies)

    def rewrite(self, text):
        """`text` with the bodies in, and the names that were found."""
        done = set()

        def constructor(m):
            name = m[1]
            if name not in self.bodies:
                return m[0]
            done.add(name)
            return self.bodies[name].constructors(name, m[2])

        text = re.sub(r"^:([a-z0-9]+\.?)((?:\^period)?[ \t][^{]*)\{[^}]*\}", constructor, text, flags=re.M)
        return text, done


def drop_unused_operations(text):
    """`text` without the user operations it declares and never uses."""
    code = re.sub(r"#.*", "", text)
    for op in re.findall(r"^define pcodeop (\w+);", text, re.M):
        if len(re.findall(rf"\b{op}\b", code)) == 1:
            text = re.sub(rf"^define pcodeop {op};.*\n", "", text, flags=re.M)
    return text
