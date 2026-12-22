"""FVI-16 scalar P-code programs and an integer oracle. No dependency on the two backends."""

from dataclasses import dataclass, replace
import hashlib
from itertools import product
import random

PAGE = 0x1000
TOP = 1 << 64
ENDIANS = ("le", "be")
OPS = ("copy", "add", "load", "store")
# `n` is mapped without any access. An absent page is not mapped at all.
PERMISSIONS = ("n", "r", "w", "rw")
MUTANTS = ("order", "last_byte", "subtract", "partial_store", "late_read", "base_address",
           "lost_prefix")
OP_CLAIMS = {"add": "int_add"}
CLAIMS = ("copy", "int_add", "load", "store", "overlap", "round_trip", "sequence",
          "fault_read", "fault_write")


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


@dataclass(frozen=True)
class Program:
    endian: str
    pages: tuple    # (page number, permission)
    windows: tuple  # (space, offset, initial bytes)
    ops: tuple
    family: str = ""

    def wire(self, i):
        pages = ",".join(f"{n}={p}" for n, p in self.pages) or "-"
        windows = ",".join(f"{s}:{o}:{d.hex()}" for s, o, d in self.windows)
        return f"{i} {self.endian} {pages} {windows} {';'.join(op.wire() for op in self.ops)}\n"


def place(operand):
    """(space, offset) of a slot, or a constant's payload under space `i`."""
    return operand[0], int(operand[1:])


def sha256(text):
    return hashlib.sha256(text.encode()).hexdigest()


class Refused(Exception):
    pass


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

    def step(self, op):
        if op.kind == "add" and self.mutant == "late_read":
            # Commit the first operand before reading the second.
            self.store(*op.writes(), op.size, self.value(*op.reads()[0], op.size))
            total = self.value(*op.writes(), op.size) + self.value(*op.reads()[1], op.size)
        else:
            values = [self.value(*x, op.size) for x in op.reads()]
            if self.mutant == "subtract" and len(values) == 2:
                values[1] = -values[1]
            total = sum(values)
        self.store(*op.writes(), op.size, total)


def simulate(program, mutant=None):
    """(completed instructions, stop, final bytes of every window)."""
    m = Machine(program, mutant)
    start = dict(m.bytes)
    done, stop = 0, "ok"
    for op in program.ops:
        try:
            m.step(op)
        except Refused as fault:
            stop = "{}@{}".format(*fault.args)
            if mutant == "lost_prefix":
                m.bytes = start
            break
        done += 1
    return done, stop, tuple(bytes(m.bytes[s, o + i] for i in range(len(d)))
                             for s, o, d in program.windows)


def overlapping(op):
    """Whether the destination shares a byte with an input without being the same range."""
    space, at = op.writes()
    return any(s == space and x != at and abs(x - at) < op.size for s, x in op.reads())


def reloads(store, load):
    """Whether two neighbours store a word and load the same word back."""
    return ((store.kind, load.kind) == ("store", "load")
            and (store.dst, store.size) == (load.a, load.size))


def completed(program):
    return program.ops[:simulate(program)[0]]


def claims_of(program):
    """The claims whose statement this program's observed run exercises."""
    done, stop, _ = simulate(program)
    ran = program.ops[:done]
    exercised = dict(overlap=any(map(overlapping, ran)),
                     round_trip=any(map(reloads, ran, ran[1:])),
                     fault_read=stop.startswith("r"), fault_write=stop.startswith("w"),
                     sequence=0 < done < len(program.ops))
    return ({OP_CLAIMS.get(op.kind, op.kind) for op in ran}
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
        return Program(endian, tuple(pages), self.windows(*extra), tuple(ops))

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


def overlap_programs(b):
    """Every offset between a destination and one input, in the same space."""
    for endian, n in product(ENDIANS, range(1, 9)):
        for delta in range(-n + 1, n):
            for space, base in (("r", REG + 8), ("u", TEMP + 8)):
                dst, src = f"{space}{base}", f"{space}{base + delta}"
                yield b.program(endian, [Op("copy", n, dst, src)])
                yield b.program(endian, [Op("add", n, dst, b.constant(n), src)])
                yield b.program(endian, [Op("add", n, dst, src, dst)])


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


def random_programs(b):
    rng = b.rng
    for _ in range(1024):
        def slot(n):
            space, base = rng.choice((("r", REG), ("u", TEMP)))
            return f"{space}{base + rng.randrange(SPAN - n + 1)}"

        def source(n):
            return slot(n) if rng.random() < .7 else b.constant(n)

        def pointer(n):
            return RAM + rng.randrange(SPAN - n + 1)

        ops = []
        for _ in range(rng.randrange(2, 9)):
            kind, n = rng.choice(OPS), rng.randrange(1, 9)
            ops.append({
                "copy": lambda: Op(kind, n, slot(n), source(n)),
                "add": lambda: Op(kind, n, slot(n), source(n), source(n)),
                "load": lambda: Op(kind, n, slot(n), pointer(n)),
                "store": lambda: Op(kind, n, pointer(n), source(n)),
            }[kind]())
        second = rng.choice(("rw", "rw", "rw", "r", "w", "n"))
        pages = [(1, "rw"), (2, second)][:rng.choice((1, 2, 2, 2))]
        yield b.program(rng.choice(ENDIANS), ops, pages)


FAMILIES = dict(value=value_programs, overlap=overlap_programs, page=page_programs,
                edge=edge_programs, random=random_programs)


def generate(seed):
    b = Builder(seed)
    return [replace(p, family=name) for name, make in FAMILIES.items() for p in make(b)]

