"""Debugging sessions for the comparison of time travel (FVI-19), and their oracle.

The oracle has no snapshots. It keeps the changes that were made by hand and
runs the program from its start for every answer, which is what the Lean
theorems say an answer must be. Its notes on the recorder are a list of steps.
"""

from collections import defaultdict
from dataclasses import dataclass
from itertools import product
import random

CLAIMS = ("straight", "arrive", "refuse", "return", "leave", "untouched", "snapshots", "bounded",
          "labels", "checkpoint")
WINDOW, REGISTERS, LABELS = 32, 4, 4
MASK = (1 << 64) - 1
STORES = {"s1": 1, "s2": 2, "s4": 4, "s8": 8}
KINDS = (*STORES, "load", "add")
# Places of a machine's labels and memory in one numbering of all its bytes.
MARKS, MARKS_OF_REGISTERS = WINDOW, 2 * WINDOW
SIZE = MARKS_OF_REGISTERS + 8 * REGISTERS


@dataclass(frozen=True)
class Machine:
    """A program counter (the number of an instruction), registers, and the
    bytes of memory followed by the labels of each byte."""
    at: int
    registers: tuple
    cells: bytes

    def text(self):
        def digits(start, count):
            return "".join(f"{x:x}" for x in self.cells[start:start + count])
        return ":".join((str(self.at), show(self.registers), self.cells[:WINDOW].hex(),
                         digits(MARKS_OF_REGISTERS, 8 * REGISTERS), digits(MARKS, WINDOW)))


def show(registers):
    return ".".join(f"{x:016x}" for x in registers)


START = Machine(0, tuple(0x0102030405060708 * i for i in range(3, 3 + REGISTERS)), bytes(SIZE))


def union(labels):
    found = 0
    for x in labels:
        found |= x
    return found


def register_labels(r):
    return range(MARKS_OF_REGISTERS + 8 * r, MARKS_OF_REGISTERS + 8 * r + 8)


def execute(program, m):
    """One instruction: the new counter and registers, and what it writes. A
    result takes the labels of all bytes that went into it."""
    if m.at == len(program):
        return 0, m.registers, []
    kind, r, at = program[m.at]
    memory = int.from_bytes(m.cells[at:at + 8], "little")
    from_memory = union(m.cells[MARKS + at:MARKS + at + 8])
    size = STORES.get(kind, 8)
    from_register = union(m.cells[i] for i in register_labels(r)[:size])
    if kind == "load":
        registers = (*m.registers[:r], memory, *m.registers[r + 1:])
        return m.at + 1, registers, [(i, from_memory) for i in register_labels(r)]
    value, labels = m.registers[r], from_register
    if kind == "add":
        value, labels = (value + memory) & MASK, labels | from_memory
    return m.at + 1, m.registers, stored(at, value, size) + [(MARKS + at + i, labels) for i in range(size)]


def stored(at, value, size):
    return [(at + i, value >> 8 * i & 255) for i in range(size)]


def touch(action, m):
    """A change by hand. A value that is written has no label."""
    kind, *args = action
    if kind == "hand":
        r, value, at, byte = args
        registers = (*m.registers[:r], value, *m.registers[r + 1:])
        return m.at, registers, [*((i, 0) for i in register_labels(r)), (at, byte), (MARKS + at, 0)]
    at, count, label = args
    return m.at, m.registers, [(MARKS + i, 1 << label) for i in range(at, at + count)]


def made(m, effect):
    at, registers, writes = effect
    cells = bytearray(m.cells)
    for i, x in writes:
        cells[i] = x
    return Machine(at, registers, bytes(cells))


@dataclass(frozen=True)
class Session:
    family: str
    program: tuple
    actions: tuple
    kind: str = "travel"  # Or "branch", with checkpoints in place of a recorder.
    cap: int = 1000       # How many snapshots the recorder keeps.
    interval: int = 0     # Rust records again at about this distance, unless 0.

    def wire(self, i):
        def items(rows):
            return ",".join(":".join(map(str, row)) for row in rows)
        return f"{i} {self.kind} {self.cap} {self.interval} {items(self.program)} {items(self.actions)}\n"


class Straight:
    """The program run from its start, with the changes made at their steps."""

    def __init__(self, program):
        self.program, self.changes, self.line = program, defaultdict(list), []

    def machine(self, step):
        while len(self.line) <= step:
            self.line.append(self.following())
        return self.line[step]

    def following(self):
        """The machine of the first step that is not in `line` yet."""
        m = made(self.line[-1], execute(self.program, self.line[-1])) if self.line else START
        for action in filter(None, self.changes.get(len(self.line), ())):
            m = made(m, touch(action, m))
        return m

    def cut(self, step):
        """Forget the changes from `step` on."""
        self.changes = defaultdict(list, {k: v for k, v in self.changes.items() if k < step})
        del self.line[step:]

    def add(self, step, action):
        """One more change at `step`. It replaces those after it."""
        here = [*self.changes[step], action]
        self.cut(step)
        self.changes[step] = here

    def changed(self, after, upto):
        return min((k for k, v in self.changes.items() if after < k <= upto and v), default=None)


class Oracle:
    """What a session must answer. `seen` collects the situations it was in."""

    def __init__(self, session):
        self.session, self.run = session, Straight(session.program)
        self.now, self.anchor, self.held = 0, 0, [0]
        self.left = None  # The step that a seek just went away from.
        self.seen = set()

    def forward(self, count):
        to = self.now + count
        k = self.run.changed(self.now, to)
        passed = any(self.now < h <= to for h in self.held)
        self.seen.add("run over a change" if k else "run over a snapshot" if passed else "run")
        if k is not None:
            self.run.cut(k)
            self.held = [h for h in self.held if h < k]
        self.now = to
        return True

    def commit(self, action):
        """Record the current step, with a change unless `action` is None."""
        self.note(action)
        again = self.anchor == self.now
        self.held = [h for h in self.held if h <= self.anchor and h < self.now]
        if action or again:
            self.run.add(self.now, action)
        else:
            self.run.cut(self.now + 1)
        if not again and len(self.held) >= self.session.cap:
            self.seen.add("evict")
            del self.held[0]
        self.held.append(self.now)
        self.anchor = self.now
        return True

    def note(self, action):
        """The situation in which something is recorded."""
        new = "change" if action else "record"
        places = {"": self.anchor < self.now, " where one is": self.anchor == self.now,
                  " after running past a snapshot": any(self.anchor < h <= self.now for h in self.held),
                  " before a recorded future": self.held[-1] > self.now}
        self.seen.update(new + place for place, there in places.items() if there)

    def seek(self, target):
        if target < self.held[0]:
            self.seen.add("refuse")
            return False
        ahead = any(self.now < h <= target for h in self.held)
        if ahead or target < self.now:
            self.restore(target, "ahead" if ahead else "back")
        else:
            self.seen.add("seek on")
        if target == self.left != self.now:
            self.seen.add("seek there and back")
        self.left, self.now = self.now, target
        return True

    def restore(self, target, way):
        self.anchor = max(h for h in self.held if h <= target)
        place = "onto a snapshot" if self.anchor == target else "between"
        self.seen.add(f"seek {way} {place}")

    def squeeze(self):
        self.commit(None)
        if self.held[1:]:
            self.seen.add("squeeze")
        self.held = [self.now]
        return True

    def act(self, action):
        kind, *args = action
        if kind != "seek":
            self.left = None
        if kind in ("run", "step"):
            return self.forward(*args)
        if kind in ("hand", "mark"):
            return self.commit(action)
        return dict(record=lambda: self.commit(None), seek=self.seek, squeeze=self.squeeze)[kind](*args)

    def answer(self, action):
        verdict = "+" if self.act(action) else "-"
        held = ".".join(map(str, self.held))
        return f"{verdict}{self.now}:{self.run.machine(self.now).text()}:{held}"

    def snapshots(self):
        machines = [self.run.machine(h) for h in self.held]
        writes = ["-", *(difference(a, b) for a, b in zip(machines, machines[1:]))]
        return "/".join(f"{h}:{int(bool(self.run.changes.get(h)))}:{show(m.registers)}:{w}"
                        for h, m, w in zip(self.held, machines, writes))

    def text(self):
        return "|".join(map(self.answer, self.session.actions)) + " " + self.snapshots()


def difference(a, b):
    """Every byte and label that differs between two machines."""
    def cell(i):
        old, new = a.cells[i], b.cells[i]
        if i < MARKS:
            return f"m{i}={old:02x}>{new:02x}"
        name, base = ("l", MARKS) if i < MARKS_OF_REGISTERS else ("r", MARKS_OF_REGISTERS)
        return f"{name}{i - base}={old:x}>{new:x}"
    order = [*range(MARKS, MARKS_OF_REGISTERS), *range(MARKS), *range(MARKS_OF_REGISTERS, SIZE)]
    return ";".join(cell(i) for i in order if a.cells[i] != b.cells[i]) or "-"


class Branches:
    """A session with checkpoints: the actions since the start that count."""

    def __init__(self, session):
        self.session, self.done, self.saved = session, (), []
        self.known = {(): (0, START)}

    def machine(self, done):
        if done not in self.known:
            step, m = self.machine(done[:-1])
            if done[-1] == "go":
                self.known[done] = step + 1, made(m, execute(self.session.program, m))
            else:
                self.known[done] = step, made(m, touch(done[-1], m))
        return self.known[done]

    def answer(self, action):
        kind, *args = action
        if kind == "save":
            self.saved.append(self.done)
        elif kind == "load":
            self.done = self.saved[args[0]]
        else:
            for item in ["go"] * args[0] if kind in ("run", "step") else [action]:
                self.done = (*self.done, item)
                self.machine(self.done)
        step, m = self.machine(self.done)
        return f"+{step}:{m.text()}:-"

    def text(self):
        return "|".join(map(self.answer, self.session.actions)) + " -"


ORACLES = dict(travel=Oracle, branch=Branches)


def expected(session):
    return ORACLES[session.kind](session).text()


SITUATIONS = {
    "run", "run over a snapshot", "run over a change",
    *(new + place for new in ("record", "change") for place in (
        "", " where one is", " after running past a snapshot", " before a recorded future")),
    "evict", "squeeze", "refuse", "seek on", "seek there and back",
    *(f"seek {way} {place}" for way in ("back", "ahead") for place in ("onto a snapshot", "between"))}


def situations(session):
    """What happens in a session with a recorder."""
    oracle = Oracle(session)
    oracle.text()
    return oracle.seen | ({"two snapshots"} if oracle.held[1:] else set())


def any_of(seen, *starts):
    return any(place.startswith(starts) for place in seen)


def claims_of(session):
    """The claims that a passing session is an observation of."""
    kinds = {kind for kind, *_ in session.actions}
    if session.kind == "branch":
        return {"checkpoint"} if "load" in kinds else set()
    seen = situations(session)
    restored = any_of(seen, "seek back", "seek ahead")
    holds = {"straight": True, "arrive": any_of(seen, "seek"), "refuse": "refuse" in seen,
             "return": "seek there and back" in seen, "leave": "run over a change" in seen,
             "untouched": not kinds & {"hand", "mark"}, "snapshots": "two snapshots" in seen,
             "bounded": "evict" in seen, "labels": "mark" in kinds and restored}
    return {claim for claim, held in holds.items() if held}


class Maker:
    """Random programs and actions from one seed."""

    def __init__(self, seed):
        self.rng = random.Random(seed)

    def instruction(self, kind=None, r=None):
        rng = self.rng
        # Half of the accesses share a few bytes, so that they overlap.
        at = rng.randrange(12) if rng.random() < 0.5 else rng.randrange(WINDOW - 7)
        return kind or rng.choice(KINDS), rng.randrange(REGISTERS) if r is None else r, at

    def program(self):
        rows = [self.instruction() for _ in range(self.rng.randint(2, 7))]
        # One that reads and one that writes memory, or nothing would change.
        rows += [self.instruction("load"), self.instruction(self.rng.choice((*STORES, "add")))]
        self.rng.shuffle(rows)
        return tuple(rows)

    def hand(self):
        rng = self.rng
        return "hand", rng.randrange(REGISTERS), rng.getrandbits(64), rng.randrange(WINDOW), rng.randrange(256)

    def mark(self):
        count = self.rng.randint(1, 8)
        return "mark", self.rng.randrange(WINDOW + 1 - count), count, self.rng.randrange(LABELS)

    def change(self):
        return self.rng.choice((self.hand, self.mark))()

    def forward(self):
        return self.rng.choice(("run", "step")), self.rng.randint(1, 12)

    def session(self, family, actions, **settings):
        return Session(family, self.program(), tuple(actions), **settings)


def short_sessions(b):
    """Every order of four actions after a start with two snapshots and a change."""
    choices = ("run", "record", "change", "seek back", "seek ahead", "seek far")
    for order in product(choices, repeat=4):
        now = dict(zip(choices, (("run", 4), ("record",), b.change(), ("seek", 1), ("seek", 7), ("seek", 11))))
        start = (("run", 3), ("record",), ("run", 4), b.change())
        yield b.session("short", (*start, *(now[name] for name in order)))


def random_action(b, furthest):
    kind = b.rng.choice(("forward", "forward", "record", "change", "seek", "seek", "seek"))
    if kind == "record":
        return ("record",)
    return ("seek", b.rng.randrange(furthest + 6)) if kind == "seek" else getattr(b, kind)()


def random_sessions(b, count):
    for i in range(count):
        actions, furthest = [], 0
        for _ in range(12):
            action = random_action(b, furthest)
            actions.append(action)
            furthest += action[1] if action[0] in ("run", "step") else 0
            furthest = min(furthest, 40)
        yield b.session("random", actions, cap=(1000, 2, 3, 5)[i % 4])


def ahead_sessions(b, count):
    """Record several steps, go back, run past some of them, then seek on or ahead."""
    for _ in range(count):
        rng = b.rng
        actions, end = [], 0
        for _ in range(rng.randint(3, 5)):
            n = rng.randint(1, 5)
            actions += [("run", n), rng.choice((("record",), ("record",), b.change()))]
            end += n
        back = rng.randrange(end)
        actions += [("seek", back), ("step", rng.randint(1, end - back))]
        actions += [("seek", rng.randrange(back, end + 3)) for _ in range(2)]
        yield b.session("ahead", [*actions, ("record",), ("seek", rng.randrange(end + 1))])


def return_sessions(b, count):
    """Every trip goes there and back, between other actions."""
    for i in range(count):
        actions, now = [], 0
        for _ in range(4):
            n = b.rng.randint(1, 6)
            now += n
            there = b.rng.randrange(now + 6)
            actions += [("run", n), b.change() if i % 2 else ("record",), ("seek", there), ("seek", now)]
        yield b.session("return", actions, cap=(1000, 3)[i // 2 % 2])


def squeeze_sessions(b, count):
    """All snapshots but the newest go, and what is before it is out of reach."""
    for _ in range(count):
        n, m = b.rng.randint(1, 9), b.rng.randint(1, 9)
        yield b.session("squeeze", (
            ("run", n), b.change(), ("run", m), ("squeeze",), ("seek", n), ("seek", n + m - 1),
            ("run", 3), b.change(), ("seek", n + m), ("seek", n + m + 5), ("squeeze",), ("seek", n + m)))


def recording_sessions(b, count):
    """Rust runs these again with snapshots of its own choice on the way.

    Those replace a recorded future as soon as the machine runs. So here a run
    is always followed by a record or a change, which does the same."""
    for _ in range(count):
        actions, furthest = [], 0
        for _ in range(6):
            n = b.rng.randint(1, 12)
            furthest = min(furthest + n, 40)
            actions += [("run", n), b.rng.choice((("record",), b.change())),
                        ("seek", b.rng.randrange(furthest + 6))]
        yield b.session("recording", actions, interval=b.rng.randint(1, 9))


def branch_sessions(b, count):
    """Checkpoints of the symbolic explorer: save, go on, and come back in any order."""
    for _ in range(count):
        actions, saves = [], 0
        for _ in range(12):
            choices = ("forward", "change", "save", "load") if saves else ("forward", "change", "save")
            kind = b.rng.choice(choices)
            if kind in ("save", "load"):
                actions.append(("save",) if kind == "save" else ("load", b.rng.randrange(saves)))
                saves += kind == "save"
            else:
                actions.append(getattr(b, kind)())
        yield b.session("branch", actions, kind="branch")


def generate(seed):
    b = Maker(seed)
    return [*short_sessions(b), *random_sessions(b, 1000), *ahead_sessions(b, 400), *return_sessions(b, 200),
            *squeeze_sessions(b, 100), *recording_sessions(b, 200), *branch_sessions(b, 300)]
