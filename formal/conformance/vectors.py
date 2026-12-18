"""FVI scalar conformance corpus v1. No dependency on the two backends."""

from dataclasses import dataclass
from itertools import product
import random

WORD = "Fission.Solver.Word."
OPS = "add sub xor mul and or shl lshr ashr eq neq ult ule slt sle sgt".split()
COMPARE = set(OPS[9:])
COMMUTATIVE = {"add", "xor", "mul", "and", "or", "eq", "neq"}
PREFIX = "solver.rewrite."
VERSION = 1


def fixed(n, bits):
    return f"0x{n:0{(bits + 3) // 4}x}"


def reference(op, w, a, b):
    """Independent integer definitions. Bound shift counts before shifting."""
    mod = 1 << w
    x, y = a % mod, b % mod
    sx, sy = (z if z < mod // 2 else z - mod for z in (x, y))
    n = min(y, w)
    v = {
        "add": x + y, "sub": x - y, "mul": x * y, "xor": x ^ y,
        "and": x & y, "or": x | y, "shl": x << n, "lshr": x >> n,
        "ashr": sx // (1 << n), "eq": x == y, "neq": x != y,
        "ult": x < y, "ule": x <= y, "slt": sx < sy, "sle": sx <= sy,
        "sgt": sx > sy,
    }[op]
    return int(v) % mod


@dataclass(frozen=True)
class Case:
    family: str
    op: str
    wa: int
    wb: int
    a: int | str
    b: int | str
    rule: str
    shape: str
    binding: int = 0
    swap_of: int | None = None

    def wire(self, i):
        return f"{i} {self.op} {self.wa} {self.wb} {self.a} {self.b}\n"

    def expected(self):
        if self.shape == "miss":
            return "-", "miss", 0, 0
        w = 1 if self.op in COMPARE else self.wa
        a, b = (self.binding if isinstance(x, str) else x for x in (self.a, self.b))
        return self.rule, self.shape, w, reference(self.op.removeprefix("budget_"), self.wa, a, b)

    def vector(self, i):
        def leaf(x, width):
            node = {"sort": "bv", "width": width}
            if isinstance(x, str):
                node["variable"] = x
            else:
                node["raw_u64"] = fixed(x, 64)
            return node

        if self.family == "budget":
            theorem = WORD + "checked_sound"
        elif self.rule.endswith(".fold") and self.op not in ("add", "sub", "xor") and self.shape == "miss":
            theorem = WORD + ("compare_eval" if self.op in COMPARE else "binary_eval")
        elif self.family in ("guard", "identity"):
            theorem = "Fission.Solver.localRewrite_sound"
            if self.shape == "miss" and (self.wa != self.wb or not 1 <= self.wa <= 64):
                theorem = "Fission.Solver.reject_widths"
        else:
            theorem = WORD + ("hostCompare_sound" if self.op in COMPARE else "hostFold_sound")
        return {
            "case_id": i, "family": self.family, "operation_id": "bv." + self.op.removeprefix("budget_"),
            "rule_id": PREFIX + self.rule, "theorem": theorem, "swap_of": self.swap_of,
            "inputs": [leaf(self.a, self.wa), leaf(self.b, self.wb)],
            "bindings": {x: fixed(self.binding, 64) for x in (self.a, self.b) if isinstance(x, str)},
            "expected": result(*self.expected()),
        }


def result(rule, shape, width, value):
    if shape == "miss":
        if (rule, width, value) != ("-", 0, 0):
            raise ValueError("malformed miss")
        return {"rule_id": None, "shape": "miss", "output": None}
    if shape not in ("const", "x", "y", "original") or not 1 <= width <= 64 or not 0 <= value < 1 << width:
        raise ValueError("invalid result shape, width or payload")
    return {"rule_id": PREFIX + rule, "shape": shape,
            "output": {"sort": "bv", "width": width, "value": fixed(value, width)}}


def folds(w, x, y, family):
    for op in OPS:
        yield Case(family, op, w, w, x, y, op + ".fold", "const")


def generate(seed):
    # Preserve FVI-04's original iteration order and population as the prefix.
    cases = []
    for w in (1, 2, 3, 4, 8, 16, 32, 64):
        s, m = 1 << (w - 1), (1 << w) - 1
        data = range(1 << w) if w <= 4 else [0, 1, 2, s - 1, s, s + 1, m - 1, m, w - 1, w, w + 1]
        for x, y in product(data, repeat=2):
            cases.extend(folds(w, x, y, "exhaustive" if w <= 4 else "boundary"))

    rng = random.Random(seed)
    for w in range(1, 65):
        for case in folds(w, rng.getrandbits(w), rng.getrandbits(w), "seeded"):
            cases.append(case)
            if case.op in COMMUTATIVE:
                cases.append(Case("swap", case.op, w, w, case.b, case.a, case.rule,
                                  "const", swap_of=len(cases) - 1))
        for op in ("add", "sub", "xor"):
            zero = 1 << w if w < 64 else 0
            binding = rng.getrandbits(w)
            for side in (["right"] if op == "sub" else ["right", "left"]):
                target = f"{op}.zero_{side}"
                for literal, shape in ((zero, "x"), (zero + 1, "miss")):
                    a, b = ("x", literal) if side == "right" else (literal, "x")
                    cases.append(Case("guard" if shape == "miss" else "identity",
                                      op, w, w, a, b, target, shape, binding))
            if op != "add":
                cases.append(Case("identity", op, w, w, "x", "x", op + ".self", "const", binding))
                cases.append(Case("guard", op, w, w, "x", "y", op + ".self", "miss", binding))

    for op in OPS:
        cases.append(Case("guard", op, 8, 8, "x", "y", op + ".fold", "miss"))
    for op in ("add", "sub", "xor"):
        for a, b in ((0, 0), (65, 65), (8, 16)):
            cases.append(Case("guard", op, a, b, "x", 0, op + ".zero_right", "miss"))
    for w in (1, 8, 32, 64):
        cases.append(Case("budget", "budget_add", w, w, "x", 0, "pass.intern_failure",
                          "original", (1 << w) - 1))
    return cases
