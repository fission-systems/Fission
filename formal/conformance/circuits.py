"""Inputs and independent Boolean/integer oracles for the FVI-12 fragment."""

from itertools import product
from random import Random

THEOREMS = {
    "polarity": "flip_read", "sharing": "lookup_sound", "and": "addAnd_sound",
    "blast": "blastAll_sound", "or": "disj_eval", "xor": "xor_eval", "mux": "mux_eval",
    "equal": "equalBits_sound", "adder": "fullAdder_sound", "ripple": "ripple_mod",
    "rename": "rename_read", "gate": "three_clauses", "assert": "assert_exact",
    "delta": "delta_exact", "graph": "graph_exact", "project": "recover",
    "sat": "pinned_iff", "query": "query_iff", "unit": "RUP.conflict_sound",
    "proof": "RUP.check_sound", "refute": "RUP.no_query",
}


def inputs(seed):
    # Fixed input mask (little endian) and fixture selector. Neither is a verdict.
    sizes = {
        "polarity": (4, 6), "sharing": (4, 2), "and": (4, 36),
        "blast": (4, 1), "or": (4, 1), "xor": (4, 1), "mux": (8, 1),
        "adder": (8, 1), "rename": (4, 4), "gate": (8, 4), "assert": (4, 6),
        "delta": (32, 1), "graph": (32, 1), "project": (8, 1),
        "sat": (8, 2), "query": (4, 2), "unit": (2, 2),
        "proof": (2, 3), "refute": (2, 2),
    }
    for op, (masks, variants) in sizes.items():
        for mask, variant in product(range(masks), range(variants)):
            yield op, 1, 1, mask, variant
    yield from exhaustive_words()
    yield from sampled_words(seed)


def exhaustive_words():
    for u, v in product(range(1, 4), repeat=2):
        for x, y in product(range(1 << u), range(1 << v)):
            yield from words(u, v, x, y)


def sampled_words(seed):
    rng = Random(seed)
    for u, v in ((4, 8), (8, 4), (8, 8)):
        for x, y in [(0, 0), ((1 << u) - 1, (1 << v) - 1)] + [
                (rng.getrandbits(u), rng.getrandbits(v)) for _ in range(8)]:
            yield from words(u, v, x, y)


def words(u, v, x, y):
    yield "equal", u, v, x, y
    for carry in (0, 1):
        yield "ripple", u, v, x, y | (carry << v)


def signed(token, x, y):
    return (0, x, y)[token // 2] ^ (token & 1)


def folded_and(left, right):
    if 0 in (left, right) or left == (right ^ 1):
        return 0
    if left == 1:
        return right
    if right == 1 or right == left:
        return left
    return 6  # the next fresh node after two inputs


def reference(case):
    """Return output width and packed value without inspecting backend results."""
    op, a, b = case.op, case.a, case.b
    u, v = case.wa, case.wb
    if op == "ripple":
        n = max(u, v)
        return n, (a + b % (1 << v) + (b >> v)) % (1 << n)
    if op == "equal":
        return 1, int(a == b)
    return gate_reference(op, a, b)


def gate_reference(op, a, b):
    wires = tuple((a >> i) & 1 for i in range(5))
    x, y, c = wires[:3]
    if op == "and":
        left, right = divmod(b, 6)
        value = signed(left, x, y) & signed(right, x, y)
        return 4, 2 * folded_and(left, right) + value
    if op == "blast":
        return 2, (x & y) + 2 * (x ^ y)
    if op == "adder":
        return 2, x + y + c
    first = x & (1 - y)
    if op == "sharing":
        second = (x ^ b) & (1 - y)
        return 3, first + 2 * second + 4 * (b == 0)
    if op == "project":
        return 2, first + 2 * (first & c)
    return 1, predicate(op, wires, b)


def predicate(op, wires, b):
    """Truth table for one-bit observations, including candidate gate values."""
    x, y, c, d, e = wires
    first = x & (1 - y)
    if op in ("polarity", "assert"):
        return signed(b, x, y) ^ int(op == "polarity")
    return int({
        "or": x | y, "xor": x ^ y, "mux": y if x else c,
        "rename": (x if b < 2 else y) ^ (b & 1),
        "gate": c == ((x ^ (b & 1)) & (y ^ (b >> 1))),
        "delta": e == d & c, "graph": d == first and e == first & c,
        "sat": (first & c) ^ b, "query": x & y & ((x ^ y) ^ b),
        "unit": x != b, "proof": b == 0, "refute": b == 1,
    }[op])
