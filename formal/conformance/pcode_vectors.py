"""P-code programs (FVI-16 to FVI-18) and an integer oracle. No dependency on the two backends.

A program is a list of guest instructions, each a list of operations. The
oracle runs them the way SLEIGH defines them, one instruction at a time.
"""

from dataclasses import dataclass, replace
import hashlib
from itertools import product
import random

PAGE = 0x1000
TOP = 1 << 64
ENDIANS = ("le", "be")
OPS = ("copy", "add", "load", "store")
CONTROL = ("cond", "jump", "ret")  # Sized control operations. BRANCH has no operand.


def signed(value, bits):
    return value - (value >> bits - 1 << bits)


def fits(value, bits):
    """Whether an exact signed result has the width's range."""
    return -(1 << bits - 1) <= value < 1 << bits - 1


# Yes-or-no operations on two values of `bits` bits. They write one byte, 1 or 0.
COMPARISONS = dict(
    eq=lambda a, b, bits: a == b, ne=lambda a, b, bits: a != b,
    ult=lambda a, b, bits: a < b, ule=lambda a, b, bits: a <= b,
    slt=lambda a, b, bits: signed(a, bits) < signed(b, bits),
    sle=lambda a, b, bits: signed(a, bits) <= signed(b, bits))
CARRIES = dict(
    carry=lambda a, b, bits: a + b >> bits != 0,
    scarry=lambda a, b, bits: not fits(signed(a, bits) + signed(b, bits), bits),
    sborrow=lambda a, b, bits: not fits(signed(a, bits) - signed(b, bits), bits))
# Any nonzero byte is true, as in the emulator. `not` has one operand.
BOOLEANS = {
    "and": lambda a, b, bits: a != 0 and b != 0, "or": lambda a, b, bits: a != 0 or b != 0,
    "xor": lambda a, b, bits: (a != 0) != (b != 0), "not": lambda a, b, bits: a == 0}
TESTS = COMPARISONS | CARRIES | BOOLEANS
# What planted errors compute instead.
UNSIGNED = dict(slt="ult", sle="ule", scarry="carry", sborrow="ult")
BITWISE = {"and": int.__and__, "or": int.__or__, "xor": int.__xor__}
LIMIT = 512  # Operations a generated program may run.
# `n` is mapped without any access. An absent page is not mapped at all.
PERMISSIONS = ("n", "r", "w", "rw")
MUTANTS = ("order", "last_byte", "subtract", "partial_store", "late_read", "base_address",
           "lost_prefix", "from_next", "from_start", "low_byte", "address_is_distance",
           "end_leaves_block", "signed_jump", "wide_answer", "unsigned", "wrapped", "bitwise")
OP_CLAIMS = {"add": "int_add", "cond": "cond_branch", "jump": "exit_indirect",
             "ret": "exit_indirect", **dict.fromkeys(COMPARISONS, "compare"),
             **dict.fromkeys(CARRIES, "carry"), **dict.fromkeys(BOOLEANS, "boolean")}
CLAIMS = ("copy", "int_add", "load", "store", "overlap", "round_trip", "sequence",
          "fault_read", "fault_write", "goto", "cond_branch", "exit_direct", "exit_indirect",
          "loop", "block", "compare", "carry", "boolean")


@dataclass(frozen=True)
class Op:
    kind: str
    size: int
    dst: str | int  # a slot, or the RAM address of a store
    a: str | int
    b: str | None = None

    def wire(self):
        return ":".join(str(x) for x in (self.kind, self.size, self.dst, self.a, self.b)
                        if x is not None)

    def reads(self):
        if self.kind == "load":
            return [("m", self.a)]
        return [place(x) for x in (self.a, self.b) if x is not None]

    def writes(self):
        return ("m", self.dst) if self.kind == "store" else place(self.dst)

    @property
    def out(self):
        """How many bytes it writes."""
        return 1 if self.kind in TESTS else self.size


@dataclass(frozen=True)
class Control:
    """`to` is `@a` for guest address a, `+k` or `-k` for a distance in operations."""
    kind: str
    size: int | None = None
    a: str | None = None
    to: str | None = None

    def wire(self):
        return ":".join(str(x) for x in (self.kind, self.size, self.a, self.to) if x is not None)

    def reads(self):
        return [place(self.a)] if self.a else []


def goto(to):
    return Control("goto", to=to)


def cond(size, a, to):
    return Control("cond", size, a, to)


@dataclass(frozen=True)
class Program:
    endian: str
    pages: tuple    # (page number, permission)
    windows: tuple  # (space, offset, initial bytes)
    insns: tuple    # of tuples of operations
    family: str = ""
    inputs: tuple = ()  # (space, offset) of each byte that is an input
    probes: tuple = ()  # values for all of them

    @property
    def ops(self):
        return tuple(op for insn in self.insns for op in insn)

    def wire(self, i):
        pages = ",".join(f"{n}={p}" for n, p in self.pages) or "-"
        windows = ",".join(f"{s}:{o}:{d.hex()}" for s, o, d in self.windows)
        insns = "|".join(";".join(op.wire() for op in insn) or "-" for insn in self.insns)
        inputs = ",".join(f"{s}{o}" for s, o in self.inputs) or "-"
        probes = ",".join(probe.hex() for probe in self.probes) or "-"
        return f"{i} {self.endian} {pages} {windows} {insns} {inputs} {probes}\n"


def place(operand):
    """(space, offset) of a slot, or a constant's payload under space `i`."""
    return operand[0], int(operand[1:])


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


class Refused(Exception):
    pass


class Left(Exception):
    """Control left the block for a guest address."""


class Endless(Exception):
    """The program ran past `LIMIT`."""


class Machine:
    """Byte dictionaries and Python integers. `mutant` plants one deliberate error."""

    def __init__(self, program, mutant=None):
        self.order = {"le": "little", "be": "big"}[program.endian]
        self.pages = dict(program.pages)
        self.bytes = {(s, o + i): b for s, o, d in program.windows for i, b in enumerate(d)}
        self.mutant = mutant

    def check(self, mode, space, base, size):
        if space != "m":
            return
        span = size - (self.mutant == "last_byte" and size > 1)
        for at in range(base, base + span):
            if mode not in self.pages.get(at // PAGE, ""):
                raise Refused(mode, base if self.mutant == "base_address" else at)

    def value(self, space, where, size):
        if space == "i":
            return where % (1 << 8 * size)
        self.check("r", space, where, size)
        order = "little" if self.mutant == "order" else self.order
        return int.from_bytes(bytes(self.bytes[space, where + i] for i in range(size)), order)

    def store(self, space, where, size, value):
        data = (value % (1 << 8 * size)).to_bytes(size, self.order)
        if self.mutant == "partial_store":
            for i, b in enumerate(data):
                self.check("w", space, where + i, 1)
                self.bytes[space, where + i] = b
            return
        self.check("w", space, where, size)
        for i, b in enumerate(data):
            self.bytes[space, where + i] = b

    def answer(self, op, values):
        """1 or 0 for a comparison, carry or boolean operation."""
        a, b, bits = values[0], values[-1], 8 * op.size
        if self.mutant == "bitwise" and op.kind in BITWISE:
            return BITWISE[op.kind](a, b)
        if self.mutant == "wrapped" and op.kind in CARRIES:
            return 0  # A result that is cut to the width first always fits.
        kind = UNSIGNED.get(op.kind, op.kind) if self.mutant == "unsigned" else op.kind
        return int(TESTS[kind](a, b, bits))

    def result(self, op):
        if op.kind == "add" and self.mutant == "late_read":
            # Commit the first operand before reading the second.
            self.store(*op.writes(), op.size, self.value(*op.reads()[0], op.size))
            return self.value(*op.writes(), op.size) + self.value(*op.reads()[1], op.size)
        values = [self.value(*x, op.size) for x in op.reads()]
        if op.kind in TESTS:
            return self.answer(op, values)
        if self.mutant == "subtract" and len(values) == 2:
            values[1] = -values[1]
        return sum(values)

    def step(self, op):
        value = self.result(op)
        self.store(*op.writes(), op.size if self.mutant == "wide_answer" else op.out, value)

    def distance(self, op, i, count):
        """How far a direct branch at operation `i` of `count` goes. An address leaves."""
        address, k = op.to[0] == "@", int(op.to.replace("@", ""))
        if address and not (self.mutant == "address_is_distance" and 0 < i + k <= count):
            raise Left(k)
        return k + (self.mutant == "from_next") - i * (self.mutant == "from_start")

    def control(self, op, i, count):
        """The next operation of the instruction after the control operation `op`."""
        if op.kind == "goto":
            return i + self.distance(op, i, count)
        value = self.value(*op.reads()[0], op.size)
        if op.kind != "cond":
            wide = self.mutant == "signed_jump" and value >> 8 * op.size - 1
            raise Left((value - (wide << 8 * op.size)) % TOP)
        if self.mutant == "low_byte":
            value %= 256
        return i + (self.distance(op, i, count) if value else 1)

    def next(self, op, i, count):
        if isinstance(op, Control):
            return self.control(op, i, count)
        self.step(op)
        return i + 1


@dataclass
class Run:
    """What a run shows, and the moves it made: (operation, its index, the next index)."""
    moves: list
    insns: int = 0
    stop: str = "ok"
    windows: tuple = ()

    def seen(self):
        return len(self.moves), self.insns, self.stop, self.windows


def run_insn(m, insn, moves):
    """Run one instruction from its first operation to its end, and record each move."""
    i = 0
    while 0 <= i < len(insn):
        if len(moves) == LIMIT:
            raise Endless
        try:
            to = m.next(insn[i], i, len(insn))
        except Left:
            moves.append((insn[i], i, None))
            raise
        moves.append((insn[i], i, to))
        i = to


def skipped(insn, moves):
    """Whether a branch, not the last operation, ended the instruction that just ran."""
    return bool(insn) and moves[-1][2] != moves[-1][1] + 1


def simulate(program, mutant=None):
    return run_on(Machine(program, mutant), program)


def run_on(m, program):
    start, run = dict(m.bytes), Run([])
    try:
        for insn in program.insns:
            run_insn(m, insn, run.moves)
            run.insns += 1
            if m.mutant == "end_leaves_block" and skipped(insn, run.moves):
                break
    except Left as left:
        run.stop = f"j@{left.args[0]}"
    except Refused as fault:
        run.stop = "{}@{}".format(*fault.args)
        if m.mutant == "lost_prefix":
            m.bytes = start
    except Endless:
        run.stop = "endless"
    run.windows = tuple(bytes(m.bytes[s, o + i] for i in range(len(d)))
                        for s, o, d in program.windows)
    return run


def overlapping(op):
    """Whether the destination shares a byte with an input without being the same range."""
    space, at = op.writes()
    return any(s == space and (x, op.size) != (at, op.out)
               and x < at + op.out and at < x + op.size for s, x in op.reads())


def reloads(store, load):
    """Whether two operations in a row store a word and load the same word back."""
    return ((store.kind, load.kind) == ("store", "load")
            and (store.dst, store.size) == (load.a, load.size))


def ran(program):
    """Every operation that completed, in order."""
    return [op for op, _, _ in simulate(program).moves]


def claims_of(program):
    """The claims whose statement this program's observed run exercises."""
    run = simulate(program)
    done = [op for op, _, _ in run.moves]
    data = [op for op in done if isinstance(op, Op)]
    straight = len(data) == len(done)
    branches = [move for move in run.moves if move[0].kind in ("goto", "cond")]
    inside = [(i, to) for op, i, to in branches if to is not None]
    exercised = dict(
        overlap=any(map(overlapping, data)), round_trip=any(map(reloads, done, done[1:])),
        fault_read=run.stop[0] == "r", fault_write=run.stop[0] == "w",
        sequence=run.stop[0] in "rw" and bool(done) and straight,
        exit_direct=len(inside) < len(branches), loop=any(to < i for i, to in inside),
        block=bool(inside) and len(program.insns) > 1)
    return ({OP_CLAIMS.get(op.kind, op.kind) for op in done}
            | {name for name, holds in exercised.items() if holds})


# --- Programs ---------------------------------------------------------------

REG, TEMP, RAM = 64, 4090, 2 * PAGE - 8
SPAN = 24


class Builder:
    def __init__(self, seed):
        self.rng = random.Random(seed)

    def windows(self, *extra):
        """Register, temporary (across a page of the flat store) and RAM (across a guest page)."""
        base = [("r", REG), ("u", TEMP), ("m", RAM)]
        return tuple((s, o, self.rng.randbytes(SPAN)) for s, o in [*base, *extra])

    def program(self, endian, ops, pages=((1, "rw"), (2, "rw")), extra=()):
        """A straight line of instructions with one operation each."""
        return Program(endian, tuple(pages), self.windows(*extra), tuple((op,) for op in ops))

    def block(self, endian, insns, **slots):
        """`slots` gives initial bytes to registers, such as `r64=b"\\1"`."""
        windows = []
        for space, base, data in self.windows():
            data = bytearray(data)
            for name, value in slots.items():
                if name[0] == space:
                    at = int(name[1:]) - base
                    data[at:at + len(value)] = value
            windows.append((space, base, bytes(data)))
        return Program(endian, ((1, "rw"), (2, "rw")), tuple(windows), tuple(map(tuple, insns)))

    def constant(self, size):
        """Extremes, sign boundaries, carries, and payloads wider than the operand."""
        top = 1 << 8 * size
        return "i" + str(self.rng.choice((0, 1, top - 1, top // 2, top // 2 - 1,
                                          self.rng.randrange(top), self.rng.getrandbits(64))))


def value_programs(b):
    for endian, n in product(ENDIANS, range(1, 9)):
        for i in range(4):
            r, u, m = f"r{REG + i}", f"u{TEMP + i + 2}", RAM + 4 + i
            other = f"r{REG + 12}"
            yield b.program(endian, [Op("copy", n, r, b.constant(n))])
            yield b.program(endian, [Op("copy", n, r, u)])
            yield b.program(endian, [Op("copy", n, u, r)])
            yield b.program(endian, [Op("add", n, r, u, b.constant(n))])
            yield b.program(endian, [Op("add", n, u, r, other)])
            yield b.program(endian, [Op("add", n, r, b.constant(n), b.constant(n))])
            yield b.program(endian, [Op("load", n, r, m)])
            yield b.program(endian, [Op("load", n, u, m)])
            yield b.program(endian, [Op("store", n, m, b.constant(n))])
            yield b.program(endian, [Op("store", n, m, r)])
            yield b.program(endian, [Op("store", n, m, u), Op("load", n, r, m)])


def boundary(n):
    """Zero, one, and both sides of the signed and the unsigned wrap."""
    half = 1 << 8 * n - 1
    return 0, 1, half - 1, half, 2 * half - 1


def test_programs(b):
    """Every pair of boundary values, five answers in one instruction each."""
    for endian, n, kind in product(ENDIANS, range(1, 9), (*COMPARISONS, *CARRIES)):
        for x in boundary(n):
            ops = [Op(kind, n, f"r{REG + 8 + k}", COUNTER, f"i{y}") for k, y in enumerate(boundary(n))]
            yield b.block(endian, [ops], **{COUNTER: number(endian, n, x)})
        yield b.program(endian, [Op(kind, n, f"u{TEMP + 12}", f"r{REG}", f"u{TEMP + k}")
                                 for k in range(4)])


def boolean_programs(b):
    """Operands of 0, 1 and other nonzero bytes, with and without a common bit."""
    values = (0, 1, 2, 3, 128, 255)
    for endian, kind, x in product(ENDIANS, BOOLEANS, values):
        others = (None,) if kind == "not" else [f"i{y}" for y in values]
        ops = [Op(kind, 1, f"r{REG + 8 + k}", COUNTER, y) for k, y in enumerate(others)]
        yield b.block(endian, [ops], **{COUNTER: bytes([x])})


def overlap_programs(b):
    """Every offset between a destination and one input, in the same space."""
    for endian, n in product(ENDIANS, range(1, 9)):
        for delta in range(-n + 1, n):
            for space, base in (("r", REG + 8), ("u", TEMP + 8)):
                dst, src = f"{space}{base}", f"{space}{base + delta}"
                yield b.program(endian, [Op("copy", n, dst, src)])
                yield b.program(endian, [Op("add", n, dst, b.constant(n), src)])
                yield b.program(endian, [Op("add", n, dst, src, dst)])
                yield b.program(endian, [Op(b.rng.choice(("sle", "sborrow")), n, dst, src, dst)])


def page_programs(b):
    """Each split of an access over two pages, under every pair of permissions."""
    layouts = [[(n, p) for n, p in ((1, x), (2, y)) if p] for x, y in
               product((None, *PERMISSIONS), repeat=2)]
    for endian, n in product(ENDIANS, range(1, 9)):
        for before in range(n + 1):
            at = 2 * PAGE - before
            for pages in layouts:
                first = Op("copy", 1, f"r{REG + 20}", "i165")
                yield b.program(endian, [first, Op("store", n, at, f"r{REG}")], pages)
                yield b.program(endian, [first, Op("load", n, f"r{REG}", at)], pages)


def edge_programs(b):
    """The last bytes of each space. Page 2^52 - 1 is never mapped by the emulator."""
    for endian, n in product(ENDIANS, range(1, 9)):
        at = TOP - n
        window = [("r", TOP - SPAN), ("u", TOP - SPAN)]
        for slot in ("r", "u"):
            yield b.program(endian, [Op("copy", n, f"{slot}{at}", b.constant(n)),
                                     Op("add", n, f"r{REG}", f"{slot}{at}", "i1")],
                            extra=window)
        yield b.program(endian, [Op("store", n, at, "i1")])
        yield b.program(endian, [Op("load", n, f"r{REG}", at)])


def random_op(b):
    rng, n = b.rng, b.rng.randrange(1, 9)

    def slot():
        space, base = rng.choice((("r", REG), ("u", TEMP)))
        return f"{space}{base + rng.randrange(SPAN - n + 1)}"

    def source():
        return slot() if rng.random() < .7 else b.constant(n)

    def pointer():
        return RAM + rng.randrange(SPAN - n + 1)

    kind = rng.choice((*OPS, *OPS, rng.choice((*COMPARISONS, *CARRIES))))
    binary = lambda: (slot(), source(), source())
    return Op(kind, n, *{
        "copy": lambda: (slot(), source()),
        "load": lambda: (slot(), pointer()),
        "store": lambda: (pointer(), source()),
    }.get(kind, binary)())


def random_pages(rng):
    second = rng.choice(("rw", "rw", "rw", "r", "w", "n"))
    return tuple([(1, "rw"), (2, second)][:rng.choice((1, 2, 2, 2))])


def random_programs(b):
    for _ in range(1024):
        ops = [random_op(b) for _ in range(b.rng.randrange(2, 9))]
        yield b.program(b.rng.choice(ENDIANS), ops, random_pages(b.rng))


# --- Programs with control flow. `mark(k)` counts how often operation k runs.

COUNTER = f"r{REG}"
# Small addresses look like distances. So do these after a cut to 32 bits.
ADDRESSES = (*range(7), 0x10_0000, 2**32 - 1, 2**32 + 1, 2**32 + 2, 2**63, TOP - 2, TOP - 1)


def mark(k):
    return Op("add", 1, f"r{REG + 8 + k}", f"r{REG + 8 + k}", "i1")


def down(n):
    return Op("add", n, COUNTER, COUNTER, f"i{TOP - 1}")


def number(endian, n, value):
    return (value % (1 << 8 * n)).to_bytes(n, {"le": "little", "be": "big"}[endian])


def place_programs(b):
    """Every branch from one operation to another in instructions of up to five."""
    corners = [(count, i, j) for count in range(1, 6) for i in range(count)
               for j in range(count + 1)]
    for endian, (at, (count, i, j)) in product(ENDIANS, enumerate(corners)):
        n, to = 1 + at % 8, f"{j - i:+}"
        for taken in (0, 1, 3) if j != i else (0,):  # A branch taken to itself never ends.
            ops = [mark(k) for k in range(count)]
            ops[i] = cond(n, COUNTER, to)
            if j < i:
                ops[i - 1] = down(n)
            yield b.block(endian, [[mark(8)], ops, [mark(9)]],
                          **{COUNTER: number(endian, n, taken + (j < i))})
        if j > i:
            ops[i] = goto(to)
            yield b.block(endian, [[mark(8)], ops, [mark(9)]])


def lone_bytes(b, n):
    """Words with one nonzero byte, at each place, and the zero word."""
    for at in range(n + 1):
        yield bytes(b.rng.randrange(1, 256) if i == at else 0 for i in range(n))


def slot_conditions(b):
    for endian, n, slot in product(ENDIANS, range(1, 9), (COUNTER, f"u{TEMP + 2}")):
        for word, to in ((word, to) for word in lone_bytes(b, n) for to in ("+2", "@4096")):
            yield b.block(endian, [[cond(n, slot, to), mark(0)], [mark(1)]], **{slot: word})


def constant_conditions(b):
    """Constants with and without a nonzero low byte."""
    for endian, n, value, mask in product(ENDIANS, range(1, 9), (0, 1, TOP - 1), (TOP - 1, ~255)):
        yield b.block(endian, [[cond(n, f"i{value & mask}", "+2"), mark(0)], [mark(1)]])


def cond_programs(b):
    """One byte decides, wherever it is in the operand."""
    yield from slot_conditions(b)
    yield from constant_conditions(b)


def direct_exits(b):
    for endian, a, i, rest in product(ENDIANS, ADDRESSES, range(3), range(3)):
        for branch in (goto(f"@{a}"), cond(1, "i1", f"@{a}")):
            ops = [mark(k) for k in range(i + rest)]
            yield b.block(endian, [[mark(8)], [*ops[:i], branch, *ops[i:]], [mark(9)]])


def indirect_exits(b):
    for endian, n, kind in product(ENDIANS, range(1, 9), ("jump", "ret")):
        values = (0, 1, -1, 1 << 8 * n - 1, b.rng.getrandbits(64))
        for value, slot in product(values, (COUNTER, f"u{TEMP + 2}", None)):
            slots = {slot: number(endian, n, value)} if slot else {}
            leave = Control(kind, n, slot or f"i{value % TOP}")
            yield b.block(endian, [[mark(0), leave, mark(1)], [mark(2)]], **slots)


def exit_programs(b):
    """Direct and indirect exits. The rest of the block does not run."""
    yield from direct_exits(b)
    yield from indirect_exits(b)


def loop_programs(b):
    """Loops into the middle of straight code, over bodies of any operations."""
    for endian, n, rounds, size in product(ENDIANS, range(1, 9), (1, 2, 5), range(5)):
        lead = [mark(k) for k in range(b.rng.randrange(4))]
        body = [op for op in (random_op(b) for _ in range(size)) if not clobbers(op, n)]
        # The second write to the same register makes the first one dead.
        body += [mark(6), Op("copy", 1, f"r{REG + 21}", "i1"), Op("copy", 1, f"r{REG + 21}", "i2")]
        back = len(body) + 1
        until = [*lead, *body, down(n), cond(n, COUNTER, f"-{back}"), mark(7)]
        test = [*lead, *body, down(n), cond(n, COUNTER, "+2"), goto("+2"), goto(f"-{back + 2}")]
        for ops in (until, test):
            yield b.block(endian, [[mark(8)], ops, [mark(9)]],
                          **{COUNTER: number(endian, n, rounds)})


def clobbers(op, n):
    space, at = op.writes()
    return space == "r" and at < REG + n


def empty_programs(b):
    """Instructions without operations, also right where a branch ends."""
    skip, stay = [goto("+2"), mark(0)], [cond(1, "i0", "+0"), mark(1)]
    for endian, insns in product(ENDIANS, (
            [[]], [[], []], [[], [mark(0)]], [[mark(0)], []], [[mark(0)], [], [], [mark(1)]],
            [skip, [], [mark(2)]], [skip, []], [[], skip, [], stay], [skip, skip, [], skip],
            [[], [goto("@1")], []], [[], [], [Control("jump", 4, COUNTER)], [mark(0)]])):
        yield b.block(endian, insns)


def random_control(b, i, count):
    rng, n = b.rng, b.rng.randrange(1, 9)
    kind = rng.choice(("goto", "goto", "cond", "cond", "cond", "jump", "ret"))
    a = rng.choice((f"r{REG + rng.randrange(SPAN - n + 1)}", b.constant(n)))
    away = rng.random() < .1
    to = f"@{rng.choice(ADDRESSES)}" if away else f"{rng.randrange(count + 1) - i:+}"
    return {"goto": goto(to), "cond": cond(n, a, to)}.get(kind, Control(kind, n, a))


def flow_programs(b):
    """Random instructions with random branches, if they end."""
    found = 0
    while found < 2048:
        insns = []
        for _ in range(b.rng.randrange(1, 5)):
            count = b.rng.randrange(7)
            insns.append([random_control(b, i, count) if b.rng.random() < .3 else random_op(b)
                          for i in range(count)])
        program = replace(b.block(b.rng.choice(ENDIANS), insns), pages=random_pages(b.rng))
        if simulate(program).stop != "endless":
            found += 1
            yield program


FAMILIES = dict(value=value_programs, test=test_programs, boolean=boolean_programs,
                overlap=overlap_programs, page=page_programs, edge=edge_programs,
                random=random_programs, place=place_programs, cond=cond_programs,
                exit=exit_programs, loop=loop_programs, empty=empty_programs, flow=flow_programs)


def generate(seed):
    b = Builder(seed)
    return [replace(p, family=name) for name, make in FAMILIES.items() for p in make(b)]

