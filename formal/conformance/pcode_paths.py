"""P-code programs with input bytes (FVI-18), and what their paths must be.

A program names some bytes as inputs and gives a few values for them, its
probes. A symbolic run from one probe records a decision at each conditional
branch that depends on an input. The oracle has no expressions: it runs each
probe on its own and compares the runs.
"""

from dataclasses import dataclass, replace
from itertools import islice, product

import pcode_vectors as v
from pcode_vectors import COUNTER, ENDIANS, RAM, REG, TEMP, Op, cond, goto, mark, number

CLAIMS = ("path_condition", "path_state", "one_path")
# Errors planted in the evaluation of a path, never in the runs it must match.
MUTANTS = ("order", "low_byte", "unsigned", "wrapped", "bitwise", "late_read", "concrete_test",
           "concrete_load", "unrecorded_inside")
WEIGHT = 20_000  # The largest expression a program may build, in operand bytes.


def given(program, probe):
    """The program with the input bytes set to `probe`."""
    values = dict(zip(program.inputs, probe, strict=True))
    windows = tuple((s, o, bytes(values.get((s, o + i), b) for i, b in enumerate(data)))
                    for s, o, data in program.windows)
    return replace(program, windows=windows)


class Watched(v.Machine):
    """A concrete machine that also keeps how each byte depends on the input.

    `weight` is the size of the expression of a byte. A byte without one is the
    same for every input. `decisions` has the truth of each symbolic condition.
    """

    def __init__(self, program, mutant=None):
        super().__init__(program, mutant)
        self.weight = dict.fromkeys(program.inputs, 1)
        self.decisions, self.asked = [], []  # `asked`: the operations that read a symbolic value.
        self.goes_by_input = False  # A jump to an address that depends on the input.

    def weights(self, operand, size):
        space, at = operand
        return [self.weight.get((space, at + i), 0) for i in range(size)]

    def moved(self, op):
        """The weights of the bytes `op` writes. COPY and STORE move single bytes."""
        operands = [self.weights(x, op.size) for x in op.reads()]
        if op.kind in ("copy", "store"):
            return operands[0]
        copies = 3 if op.kind in v.CARRIES else 1  # How often the expression has an operand.
        total = min(copies * sum(map(sum, operands)), WEIGHT)
        return [total + 1 if total else 0] * op.out

    def step(self, op):
        moved = self.moved(op)
        super().step(op)
        if any(moved):
            self.asked.append(op)
        space, at = op.writes()
        for i, weight in enumerate(moved):
            self.weight[space, at + i] = weight

    def control(self, op, i, count):
        if self.symbolic(op):
            self.decide(op)
        return super().control(op, i, count)

    def decide(self, op):
        if op.kind == "cond":
            self.decisions.append(self.truth(op))
            self.asked.append(op)
        else:
            self.goes_by_input = True

    def symbolic(self, op):
        return any(any(self.weights(x, op.size)) for x in op.reads())

    def truth(self, op):
        value = self.value(*op.reads()[0], op.size)
        return (value % 256 if self.mutant == "low_byte" else value) != 0


@dataclass(frozen=True)
class Traced:
    """The concrete run of one probe and the machine that watched it."""
    start: v.Program
    machine: Watched
    run: v.Run

    @property
    def decisions(self):
        return self.machine.decisions


def trace(program, probe):
    start = given(program, probe)
    machine = Watched(start)
    return Traced(start, machine, v.run_on(machine, start))


def traces(program):
    return [trace(program, probe) for probe in program.probes]


def parted(mine, other):
    """The first decision of `mine` that `other` does not make, if any."""
    pairs = enumerate(zip(mine.decisions, other.decisions))
    return next((k for k, (a, b) in pairs if a != b), None)


def cell(mine, other):
    """How far the input of `other` goes along the path of `mine`: the first decision
    it does not make, or the bytes it ends with."""
    k = parted(mine, other)
    return shown(other.run.windows) if k is None else str(k)


def shown(windows):
    return "=" + ".".join(w.hex() for w in windows)


def answer(program):
    """One row per probe: how its run went, then one cell per probe."""
    made = traces(program)
    rows = [f"{len(t.run.moves)}:{t.run.stop}:{len(t.decisions)}:"
            + "|".join(cell(t, other) for other in made) for t in made]
    return "/".join(rows) or "-"


def claims_of(program):
    """The claims of FVI-18 that this program's probes exercise."""
    made = traces(program)
    pairs = [(a, b, parted(a, b)) for a, b in product(made, repeat=2)]
    shared = [(a, b) for a, b, k in pairs if k is None]
    exercised = dict(
        path_condition=len(shared) < len(pairs),
        path_state=any(a.run.windows != b.run.windows for a, b in shared),
        one_path=len(made) < len(shared) < len(pairs))
    return {name for name, holds in exercised.items() if holds}


def symbolic_cells(program):
    """(operation, width, byte order) of everything that read an input-dependent value."""
    return {(op.kind, op.size, program.endian) for t in traces(program) for op in t.machine.asked}


# --- Planted errors

def keeps(mutant, op):
    """Whether the planted error loses the expression of what `op` writes."""
    return (mutant == "concrete_test" and op.kind in v.TESTS
            or mutant == "concrete_load" and op.kind == "load")


class Pair:
    """The run a path comes from and the state of another probe, one step at a time."""

    def __init__(self, start, probe, mutant):
        self.mine, self.other = Watched(start), Watched(given(start, probe), mutant)
        self.mutant = mutant

    def step(self, op):
        self.mine.step(op)
        self.other.step(op)
        if keeps(self.mutant, op):
            space, at = op.writes()
            self.other.bytes.update({(space, at + i): self.mine.bytes[space, at + i]
                                     for i in range(op.out)})

    def decides(self, op, inside):
        """Whether the path has a decision for a control operation."""
        unrecorded = self.mutant == "unrecorded_inside" and inside
        return op.kind == "cond" and self.mine.symbolic(op) and not unrecorded

    def agreements(self, moves):
        """Go along the path. At each decision, say whether the probe makes it too."""
        for op, _, to in moves:
            if isinstance(op, Op):
                self.step(op)
            elif self.decides(op, to is not None):
                yield self.mine.truth(op) == self.other.truth(op)


def follow(mine, probe, mutant=None):
    """Evaluate the path of `mine` at `probe`, the way expressions do. Without a
    planted error this is `cell` for the run of that probe."""
    pair = Pair(mine.start, probe, mutant)
    k = next((k for k, same in enumerate(pair.agreements(mine.run.moves)) if not same), None)
    if k is not None:
        return str(k)
    return shown(tuple(bytes(pair.other.bytes[s, o + i] for i in range(len(d)))
                       for s, o, d in mine.start.windows))


def misled(program, mutant):
    """Whether the planted error changes what a path of the program says."""
    made = traces(program)
    return any(follow(mine, probe, mutant) != cell(mine, other)
               for mine in made for other, probe in zip(made, program.probes))


# --- Programs

FLAG = f"r{REG + 20}"


def word(slot, n):
    space, at = v.place(slot)
    return tuple((space, at + i) for i in range(n))


def takes(program, inputs, probes):
    """The program with these inputs. Its plain run is the run of the first probe."""
    return given(replace(program, inputs=tuple(inputs), probes=tuple(probes)), probes[0])


def told(flag, k=0):
    """An instruction that leaves a mark when `flag` is 0."""
    return [cond(1, flag, "+2"), mark(k)]


def test_paths(b):
    """A branch on each test, with an input on the left, on the right and on both sides."""
    kinds = (*v.COMPARISONS, *v.CARRIES)
    for endian, n, kind in product(ENDIANS, range(1, 9), kinds):
        values = [number(endian, n, x) for x in v.boundary(n)]
        fixed = f"i{b.rng.choice(v.boundary(n))}"
        other = f"u{TEMP + 2}"
        for x, y in ((COUNTER, fixed), (fixed, COUNTER)):
            yield takes(b.block(endian, [[Op(kind, n, FLAG, x, y)], told(FLAG)]),
                        word(COUNTER, n), values)
        yield takes(b.block(endian, [[Op(kind, n, FLAG, COUNTER, other)], told(FLAG)]),
                    word(COUNTER, n) + word(other, n),
                    b.rng.sample([x + y for x, y in product(values, repeat=2)], 6))


def boolean_paths(b):
    """Operands that are 0, 1 or another nonzero byte. The answer is read as a value too."""
    pairs = [bytes(x) for x in ((0, 0), (0, 2), (1, 1), (1, 2), (2, 2), (3, 128), (255, 0))]
    for endian, kind in product(ENDIANS, v.BOOLEANS):
        x, y = COUNTER, None if kind == "not" else f"r{REG + 1}"
        sums = [Op(kind, 1, FLAG, x, y), Op("add", 1, f"r{REG + 21}", FLAG, "i7")]
        for ops in ([*sums, *told(FLAG)], [sums[0], cond(2, FLAG, "+2"), mark(0)]):
            yield takes(b.block(endian, [ops]), word(COUNTER, 2), pairs)


ROUTES = dict(
    copy=lambda n: [Op("copy", n, f"u{TEMP + 9}", COUNTER)],
    memory=lambda n: [Op("store", n, RAM + 5, COUNTER), Op("load", n, f"u{TEMP + 9}", RAM + 5)],
    store=lambda n: [Op("store", n, RAM + 5, COUNTER), Op("load", 1, f"u{TEMP + 9}", RAM + 5),
                     Op("copy", n, f"u{TEMP + 9}", COUNTER)],
    add=lambda n: [Op("add", n, f"u{TEMP + 9}", COUNTER, "i0")])


def partial_paths(b):
    """One input byte at each place of a word, moved by each route. A branch asks for
    the whole word and for each byte of it."""
    for endian, n, route in product(ENDIANS, range(1, 9), ROUTES):
        for at, rest in product(range(n), (bytes(n), b.rng.randbytes(n))):
            asks = [ask for i in range(n) for ask in told(f"u{TEMP + 9 + i}", i)]
            insns = [ROUTES[route](n), [cond(n, f"u{TEMP + 9}", "+2"), mark(8)], asks]
            slot = f"r{REG + at}"
            yield takes(b.block(endian, insns, **{COUNTER: rest}), word(slot, 1),
                        (b"\0", b"\1", b"\x80"))


def place_paths(b):
    """A symbolic branch from one operation to another in instructions of up to five."""
    corners = [(count, i, j) for count in range(1, 6) for i in range(count)
               for j in range(count + 1)]
    for endian, (at, (count, i, j)) in product(ENDIANS, enumerate(corners)):
        n = 1 + at % 8
        ops = [mark(k) for k in range(count)]
        ops[i] = cond(n, COUNTER, f"{j - i:+}")
        if j < i:
            ops[i - 1] = v.down(n)
        # A counter goes around once per unit. A branch taken to itself never ends.
        rounds = (1, 2, 3, 4) if j < i else (0,) if j == i else (0, 1, 1 << 8 * n - 1)
        yield takes(b.block(endian, [[mark(8)], ops, [mark(9)]]), word(COUNTER, n),
                    [number(endian, n, x) for x in rounds])


def exit_paths(b):
    """Two decisions, the second of which leaves the block, in one or two instructions."""
    probes = [bytes(x) for x in ((0, 0), (0, 1), (1, 0), (1, 1), (2, 128))]
    for endian, a in product(ENDIANS, v.ADDRESSES):
        first = [cond(1, COUNTER, "+2"), mark(0)]
        second = [cond(1, f"r{REG + 1}", f"@{a}"), mark(1)]
        for insns in ([first, second, [mark(2)]], [[*first, *second], [mark(2)]],
                      [second, first, [goto(f"@{a}")]]):
            yield takes(b.block(endian, insns), word(COUNTER, 2), probes)


def fault_paths(b):
    """One side of a branch is refused by a page. What the path did before stays."""
    probes = [bytes((x, y)) for x, y in product((0, 1), (0, 7))]
    for endian, n, kind, second in product(ENDIANS, range(2, 9), ("store", "load"), (None, "n", "r", "w")):
        at, value = 2 * v.PAGE - 1, f"r{REG + 1}"
        access = Op("store", n, at, value) if kind == "store" else Op("load", n, f"r{REG + 12}", at)
        ops = [Op("add", 1, f"r{REG + 11}", value, "i1"), cond(1, COUNTER, "+2"), access,
               cond(1, value, "+2"), mark(0)]
        program = b.block(endian, [ops, [mark(1)]])
        pages = ((1, "rw"), *(((2, second),) if second else ()))
        yield takes(replace(program, pages=pages), word(COUNTER, 2), probes)


def overlap_paths(b):
    """Operations that write over their own symbolic operands, then a branch on the result."""
    dst = REG + 8
    for endian, n in product(ENDIANS, range(1, 9)):
        for delta in range(-n + 1, n):
            src = f"r{dst + delta}"
            for op in (Op("copy", n, f"r{dst}", src), Op("add", n, f"r{dst}", src, f"r{dst}"),
                       Op(b.rng.choice(("ult", "scarry")), n, f"r{dst}", f"r{dst}", src)):
                program = b.block(endian, [[op, cond(op.out, f"r{dst}", "+2"), mark(10)]])
                base = b.rng.randbytes(n)
                yield takes(program, word(src, n), (base, bytes(n), b"\xff" * n, base[:-1] + b"\0"))


def near(b, base):
    """A value that differs from `base` in one byte, so that some probes share a path."""
    at = b.rng.randrange(len(base))
    return base[:at] + bytes([b.rng.choice((0, 1, base[at] ^ 1, b.rng.randrange(256)))]) + base[at + 1:]


def random_input(b, program, asked):
    """Some bytes of the operand `asked`, which a branch reads, and two others."""
    places = [(s, o + i) for s, o, data in program.windows for i in range(len(data))]
    bytes_asked = b.rng.sample(word(asked.a, asked.size), b.rng.randrange(1, asked.size + 1))
    inputs = tuple(dict.fromkeys((*bytes_asked, *b.rng.sample(places, 2))))
    base = b.rng.randbytes(len(inputs))
    return takes(program, inputs, (base, near(b, base), near(b, base), near(b, base), bytes(len(base))))


def fine(t):
    """Whether a run ends, at an address that no input decides, with small expressions."""
    return (t.run.stop != "endless" and not t.machine.goes_by_input
            and max(t.machine.weight.values(), default=0) <= WEIGHT)


def usable(program):
    return all(fine(trace(program, probe)) for probe in program.probes)


def random_block(b):
    insns = []
    for _ in range(b.rng.randrange(1, 5)):
        count = b.rng.randrange(1, 7)
        insns.append([v.random_control(b, i, count) if b.rng.random() < .3 else v.random_op(b)
                      for i in range(count)])
    return replace(b.block(b.rng.choice(ENDIANS), insns), pages=v.random_pages(b.rng))


def branches(program):
    """The conditional branches that read a register."""
    return [op for insn in program.insns for op in insn if op.kind == "cond" and op.a[0] == "r"]


def candidates(b):
    """Random programs with an input byte in the operand of some branch."""
    while True:
        block = random_block(b)
        asked = branches(block)
        if asked:
            yield random_input(b, block, b.rng.choice(asked))


def flow_paths(b):
    """Random instructions with random branches and random input bytes."""
    deciding = (p for p in candidates(b) if usable(p) and any(t.decisions for t in traces(p)))
    return islice(deciding, 1024)


FAMILIES = dict(test_paths=test_paths, boolean_paths=boolean_paths, partial_paths=partial_paths,
                place_paths=place_paths, exit_paths=exit_paths, fault_paths=fault_paths,
                overlap_paths=overlap_paths, flow_paths=flow_paths)


def generate(seed):
    b = v.Builder(seed)
    return [replace(p, family=name) for name, make in FAMILIES.items() for p in make(b)]
