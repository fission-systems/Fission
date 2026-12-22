"""Constructor bodies by mnemonic, for the PowerPC `apply_*.py` scripts that rewrite a spec's stubs."""
import re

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


def hoist(lines, size):
    """Give each operand that is itself an operation a temporary: SLEIGH cannot size it."""
    out, count = [], 0
    for line in lines:
        for statement in re.findall(r"[^;{}]+(?:;|$)", line) if ";" in line else [line]:
            statement = statement.strip()
            while True:
                calls = [m for m in re.finditer(r"\b(?:lane_\w+|carryless_multiply)\(", statement)]
                spans = [(m.start(), close(statement, m.end())) for m in calls]
                inner = [s for s in spans if any(o[0] < s[0] and s[1] <= o[1] for o in spans)
                         and not any(s[0] < o[0] and o[1] <= s[1] for o in spans)]
                if not inner:
                    break
                start, end = inner[0]
                name = f"t{count}"
                count += 1
                out.append(f"local {name}:{size} = {statement[start:end]};")
                statement = statement[:start] + name + statement[end:]
            out.append(statement)
    return out


class Bodies:
    """Mnemonic to p-code. A mnemonic is replaced in every constructor that has it."""

    def __init__(self):
        self.bodies = {}

    def add(self, name, text, also="", head=None, hoisted=16, variants=None):
        """`also` is appended to the pattern and `head` is a (regex, text) for the display and the
        pattern. `variants` gives several constructors: a list of (replacements, p-code)."""
        assert name not in self.bodies, name
        self.bodies[name] = (text, also, head, hoisted, variants)

    def names(self):
        return set(self.bodies)

    def rewrite(self, text):
        """`text` with the bodies in, and the names that were found."""
        done = set()

        def emit(name, rest, code, also, hoisted):
            lines = [line.strip() for line in code.strip().splitlines()]
            lines = hoist([line for line in lines if line], hoisted)
            rest = re.sub(r"\s+$", "", rest) + (f"\n\t& {also}" if also else "")
            lines = [line if line.startswith("@") else "\t" + line for line in lines]
            return f":{name}{rest}\n{{\n" + "\n".join(lines) + "\n}"

        def constructor(m):
            name, rest = m[1], m[2]
            if name not in self.bodies:
                return m[0]
            done.add(name)
            code, also, head, hoisted, variants = self.bodies[name]
            if head:
                rest = re.sub(head[0], head[1], rest)
            if not variants:
                return emit(name, rest, code, also, hoisted)
            out = []
            for replacements, code in variants:
                one = rest
                for old, new in replacements:
                    assert one.count(old) == 1, (name, old)
                    one = one.replace(old, new)
                out.append(emit(name, one, code, also, hoisted))
            return "\n\n".join(out)

        text = re.sub(r"^:([a-z0-9]+\.?)((?:\^period)?[ \t][^{]*)\{[^}]*\}", constructor, text, flags=re.M)
        return text, done


def drop_unused_operations(text):
    """`text` without the user operations it declares and never uses."""
    code = re.sub(r"#.*", "", text)
    for op in re.findall(r"^define pcodeop (\w+);", text, re.M):
        if len(re.findall(rf"\b{op}\b", code)) == 1:
            text = re.sub(rf"^define pcodeop {op};.*\n", "", text, flags=re.M)
    return text
