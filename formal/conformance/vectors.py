"""FVI scalar conformance corpus v1. No dependency on the two backends."""

from dataclasses import dataclass
from itertools import product
import random

import circuits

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
        op = self.rule if self.family == "circuit" else self.op
        return f"{i} {op} {self.wa} {self.wb} {self.a} {self.b}\n"

    def expected(self):
        if self.family == "circuit":
            return self.rule, self.shape, *circuits.reference(self.op, self.wa, self.wb, self.a, self.b)
        if self.shape == "miss":
            return "-", "miss", 0, 0
        w = 1 if self.op in COMPARE else self.wa
        a, b = (self.binding if isinstance(x, str) else x for x in (self.a, self.b))
        return self.rule, self.shape, w, reference(self.op.removeprefix("budget_"), self.wa, a, b)

    def theorem(self):
        if self.family == "circuit":
            return "Fission.Solver.AIG." + circuits.THEOREMS[self.op]
        if self.family == "budget":
            return WORD + "checked_sound"
        if self.family not in ("guard", "identity"):
            return WORD + ("hostCompare_sound" if self.op in COMPARE else "hostFold_sound")
        if self.op not in ("add", "sub", "xor"):
            return WORD + ("compare_eval" if self.op in COMPARE else "binary_eval")
        if self.wa != self.wb or not 1 <= self.wa <= 64:
            return "Fission.Solver.reject_widths"
        return "Fission.Solver.localRewrite_sound"

    def vector(self, i):
        if self.family == "circuit":
            return {
                "case_id": i, "family": self.family, "operation_id": self.rule,
                "rule_id": PREFIX + self.rule, "theorem": self.theorem(),
                "inputs": {"widths": [self.wa, self.wb], "a": self.a, "b": self.b},
                "expected": result(*self.expected()),
            }

        def leaf(x, width):
            node = {"sort": "bv", "width": width}
            if isinstance(x, str):
                node["variable"] = x
            else:
                node["raw_u64"] = fixed(x, 64)
            return node

        return {
            "case_id": i, "family": self.family, "operation_id": "bv." + self.op.removeprefix("budget_"),
            "rule_id": PREFIX + self.rule, "theorem": self.theorem(), "swap_of": self.swap_of,
            "inputs": [leaf(self.a, self.wa), leaf(self.b, self.wb)],
            "bindings": {x: fixed(self.binding, 64) for x in (self.a, self.b) if isinstance(x, str)},
            "expected": result(*self.expected()),
        }


def result(rule, shape, width, value):
    if shape == "miss":
        if (rule, width, value) != ("-", 0, 0):
            raise ValueError("malformed miss")
        return {"rule_id": None, "shape": "miss", "output": None}
    validate_payload(shape, width, value)
    return {"rule_id": PREFIX + rule, "shape": shape,
            "output": {"sort": "bv", "width": width, "value": fixed(value, width)}}


def validate_payload(shape, width, value):
    if shape not in ("const", "x", "y", "original", "observation"):
        raise ValueError("invalid result shape, width or payload")
    if not 1 <= width <= 64:
        raise ValueError("invalid result shape, width or payload")
    if not 0 <= value < 1 << width:
        raise ValueError("invalid result shape, width or payload")


def folds(w, x, y, family):
    for op in OPS:
        yield Case(family, op, w, w, x, y, op + ".fold", "const")


def fixed_pairs(w):
    if w <= 4:
        return range(1 << w), "exhaustive"
    sign, last = 1 << (w - 1), (1 << w) - 1
    return [0, 1, 2, sign - 1, sign, sign + 1, last - 1, last, w - 1, w, w + 1], "boundary"


def fixed_cases(w):
    data, family = fixed_pairs(w)
    for x, y in product(data, repeat=2):
        yield from folds(w, x, y, family)


def seeded_cases(w, rng, start):
    index = start
    for case in folds(w, rng.getrandbits(w), rng.getrandbits(w), "seeded"):
        yield case
        if case.op in COMMUTATIVE:
            yield Case("swap", case.op, w, w, case.b, case.a, case.rule, "const", swap_of=index)
            index += 1
        index += 1


def identity_cases(w, op, binding):
    zero = 1 << w if w < 64 else 0
    for side in (["right"] if op == "sub" else ["right", "left"]):
        target = f"{op}.zero_{side}"
        for literal, shape in ((zero, "x"), (zero + 1, "miss")):
            a, b = ("x", literal) if side == "right" else (literal, "x")
            yield Case("guard" if shape == "miss" else "identity",
                       op, w, w, a, b, target, shape, binding)
    if op != "add":
        yield Case("identity", op, w, w, "x", "x", op + ".self", "const", binding)
        yield Case("guard", op, w, w, "x", "y", op + ".self", "miss", binding)


def controls():
    for op in OPS:
        yield Case("guard", op, 8, 8, "x", "y", op + ".fold", "miss")
    for op, (a, b) in product(("add", "sub", "xor"), ((0, 0), (65, 65), (8, 16))):
        yield Case("guard", op, a, b, "x", 0, op + ".zero_right", "miss")
    for w in (1, 8, 32, 64):
        yield Case("budget", "budget_add", w, w, "x", 0, "pass.intern_failure",
                   "original", (1 << w) - 1)


def generate(seed):
    # Preserve FVI-04's original iteration order and population as the prefix.
    cases = []
    for w in (1, 2, 3, 4, 8, 16, 32, 64):
        cases.extend(fixed_cases(w))
    rng = random.Random(seed)
    for w in range(1, 65):
        cases.extend(seeded_cases(w, rng, len(cases)))
        for op in ("add", "sub", "xor"):
            cases.extend(identity_cases(w, op, rng.getrandbits(w)))
    cases.extend(controls())
    cases.extend(Case("circuit", op, u, v, a, b, "circuit." + op, "observation")
                 for op, u, v, a, b in circuits.inputs(seed))
    return cases
