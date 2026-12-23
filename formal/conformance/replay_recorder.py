"""A recorder with snapshots, and with errors planted in it on request.

It works as the emulator does: a snapshot holds the counter, the registers and
the writes since the one before it, and a seek takes writes back or makes them
again. Without an error it answers like the oracle, which has no snapshots.
The runner requires sessions that tell each planted error apart.
"""

from dataclasses import dataclass, replace

import replay_vectors as v

# The errors that apply to sessions of each kind.
ERRORS = dict(
    travel=("undo_in_order", "keep_trace", "last_only", "from_here", "keep_future", "keep_missed",
            "keep_passed", "unmarked", "run_on", "replace_writes", "forget_old", "one_too_many",
            "evict_none", "strict", "move_and_refuse", "labels_stay", "registers_stay",
            "counter_stays", "land_late"),
    branch=("shared", "first_only", "labels_stay", "registers_stay"))


@dataclass(frozen=True)
class Snapshot:
    step: int
    at: int
    registers: tuple
    writes: tuple
    changed: bool


class Bench:
    """A machine that runs and is changed by hand."""

    def __init__(self, session, error=None):
        self.session, self.error = session, error
        self.now, self.step = v.START, 0

    def write(self, effect):
        self.now = v.made(self.now, effect)

    def touch(self, action):
        self.write(v.touch(action, self.now))

    def advance(self, count):
        for _ in range(count):
            self.write(v.execute(self.session.program, self.now))
            self.step += 1

    def put_back(self, at, registers, cells):
        """The state of a snapshot or checkpoint, less what an error forgets."""
        old = self.now
        if self.error == "labels_stay":
            cells = cells[:v.MARKS] + old.cells[v.MARKS:]
        self.now = v.Machine(old.at if self.error == "counter_stays" else at,
                             old.registers if self.error == "registers_stay" else registers, cells)


class Recorder(Bench):
    def __init__(self, session, error=None):
        super().__init__(session, error)
        self.anchor, self.trace = 0, []
        self.held = [Snapshot(0, 0, self.now.registers, (), False)]

    def write(self, effect):
        cells = bytearray(self.now.cells)
        for i, new in effect[2]:
            self.trace.append((i, cells[i], new))
            cells[i] = new
        super().write(effect)

    def passed(self, changed=False):
        """The first snapshot, or change, that the machine ran past since its anchor."""
        passed = (x for x in self.held if self.anchor < x.step <= self.step)
        return next((x.step for x in passed if x.changed or not changed), None)

    def drop(self, step):
        if step is not None:
            self.held = [x for x in self.held if x.step < step]

    def forward(self, count):
        self.advance(count)
        if self.error != "keep_missed":
            self.drop(self.passed(changed=True))

    def commit(self, changed):
        """Record the current step."""
        if self.error != "keep_passed":
            self.drop(self.passed())
        here = next((x for x in self.held if x.step == self.step), None)
        writes = tuple(self.trace)
        if here:
            writes, changed = here.writes + writes, True
            if self.error == "replace_writes":
                writes = tuple(self.trace)
        self.insert(Snapshot(self.step, self.now.at, self.now.registers, writes,
                             changed and self.error != "unmarked"), new=not here)
        self.anchor, self.trace = self.step, []

    def insert(self, snapshot, new):
        future = [x for x in self.held if x.step > self.step and self.error == "keep_future"]
        self.held = [x for x in self.held if x.step < self.step]
        if new:
            self.make_room()
        self.held += [snapshot, *future]

    def make_room(self):
        limit = self.session.cap + (self.error == "one_too_many")
        if len(self.held) >= limit and self.error != "evict_none":
            del self.held[0]

    def squeeze(self):
        self.commit(False)
        self.held = self.held[-1:]

    def between(self, a, b):
        return [w for x in self.held if a < x.step <= b for w in x.writes]

    def undone(self, base, step):
        """The writes to take back, newest first."""
        writes = self.between(step, base) + (self.trace if self.error != "keep_trace" else [])
        return writes if self.error == "undo_in_order" else writes[::-1]

    def redone(self, base, x):
        writes = self.between(base, x.step)
        return writes[-len(x.writes):] if self.error == "last_only" else writes

    def restore(self, x):
        cells = bytearray(self.now.cells)
        base = self.step if self.error == "from_here" else self.anchor
        for i, old, _ in self.undone(base, x.step):
            cells[i] = old
        for i, _, new in self.redone(base, x):
            cells[i] = new
        self.put_back(x.at, x.registers, bytes(cells))
        self.step = self.anchor = x.step
        self.trace = []
        if self.error == "forget_old":
            self.held = [y for y in self.held if y.step >= x.step]

    def on_the_way(self, target):
        """Whether to run on from here."""
        if self.error != "run_on" and any(self.step < x.step <= target for x in self.held):
            return False
        return self.step <= target and self.passed(changed=True) is None

    def seek(self, target):
        if not self.on_the_way(target):
            known = [x for x in self.held if x.step < target + (self.error != "strict")]
            if not known:
                if self.error == "move_and_refuse":
                    self.restore(self.held[0])
                return False
            self.restore(known[-1])
        self.advance(target - self.step + (self.error == "land_late" and target % 7 == 6))
        return True

    def act(self, action):
        kind, *args = action
        if kind == "seek":
            return self.seek(*args)
        if kind in ("run", "step"):
            self.forward(*args)
        elif kind in ("hand", "mark"):
            self.touch(action)
            self.commit(True)
        else:
            self.squeeze() if kind == "squeeze" else self.commit(False)
        return True

    def answer(self, action):
        verdict = "+" if self.act(action) else "-"
        return f"{verdict}{self.step}:{self.now.text()}:{'.'.join(str(x.step) for x in self.held)}"

    def text(self):
        rows = "|".join(map(self.answer, self.session.actions))
        return rows + " " + "/".join(
            f"{x.step}:{int(x.changed)}:{v.show(x.registers)}:{net(x.writes) if i else '-'}"
            for i, x in enumerate(self.held))


def net(writes):
    """The first old and last new value of each byte, where they differ."""
    before, after = bytearray(v.SIZE), bytearray(v.SIZE)
    for i, old, _ in reversed(writes):
        before[i] = old
    for i, _, new in writes:
        after[i] = new
    return v.difference(replace(v.START, cells=bytes(before)), replace(v.START, cells=bytes(after)))


class Checkpoints(Bench):
    def __init__(self, session, error=None):
        super().__init__(session, error)
        self.saved = []

    def load(self, i):
        self.step, m = self.saved[0 if self.error == "first_only" else i]
        self.put_back(m.at, m.registers, m.cells)

    def answer(self, action):
        kind, *args = action
        if kind == "save":
            self.saved.append((self.step, self.now))
        elif kind == "load":
            self.load(*args)
        elif kind in ("run", "step"):
            self.advance(*args)
        else:
            self.touch(action)
        if self.error == "shared" and self.saved:
            self.saved[-1] = self.step, self.now
        return f"+{self.step}:{self.now.text()}:-"

    def text(self):
        return "|".join(map(self.answer, self.session.actions)) + " -"


def simulate(session, error=None):
    return dict(travel=Recorder, branch=Checkpoints)[session.kind](session, error).text()
