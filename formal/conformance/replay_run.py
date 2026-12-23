#!/usr/bin/env python3
"""Compare time travel in the emulator and in Lean with runs from the start (FVI-19)."""

from collections import Counter
import re
import sys

import replay_recorder as recorder
import replay_vectors as vectors
from emulator_suite import Suite, first
from run import HERE, main

NUMBER = "(?:0|[1-9][0-9]*)"
REGISTERS = "[0-9a-f]{16}" + r"\.[0-9a-f]{16}" * (vectors.REGISTERS - 1)
MACHINE = (f"{NUMBER}:{NUMBER}:{REGISTERS}:[0-9a-f]{{{2 * vectors.WINDOW}}}:"
           f"[0-9a-f]{{{8 * vectors.REGISTERS}}}:[0-9a-f]{{{vectors.WINDOW}}}")
DIFFERENCE = f"[lmr]{NUMBER}=[0-9a-f]{{1,2}}>[0-9a-f]{{1,2}}"
SNAPSHOT = f"{NUMBER}:[01]:{REGISTERS}:(?:-|{DIFFERENCE}(?:;{DIFFERENCE})*)"
STEPS = rf"{NUMBER}(?:\.{NUMBER})*"
# A checkpoint is not in the recorder, so those sessions show no snapshots.
ANSWERS = dict(travel=(re.compile(rf"[+-]{MACHINE}:({STEPS})"), re.compile(SNAPSHOT)),
               branch=(re.compile(rf"\+{MACHINE}:(-)"), re.compile("-")))


def matches(pattern, text, separator):
    """A match for every part of `text`, or none at all."""
    found = [pattern.fullmatch(part) for part in text.split(separator)]
    return found if all(found) else []


def decode(line, i, session):
    """Accept only a well-formed answer to session `i`, so a blank stream cannot agree."""
    fields = re.fullmatch(rf"{i} (\S+) (\S+)\n", line)
    if fields is None:
        raise ValueError(f"missing, reordered or malformed row {i}: {line[:100]!r}")
    row, snapshot = ANSWERS[session.kind]
    seen = matches(row, fields[1], "|")
    if len(seen) != len(session.actions):
        raise ValueError(f"wrong observations in row {i}: {line[:100]!r}")
    held = seen[-1][1].split(".")
    if len(matches(snapshot, fields[2], "/")) != len(held):
        raise ValueError(f"wrong snapshots in row {i}: {line[-100:]!r}")
    return " ".join(fields.groups())


def measure(sessions):
    """How many sessions were in each situation."""
    return dict(situations=dict(Counter(
        name for s in sessions if s.kind == "travel" for name in vectors.situations(s))))


def require_population(stats):
    missing = vectors.SITUATIONS - set(stats["situations"])
    if missing:
        raise ValueError(f"no passing session has: {', '.join(sorted(missing))}")


def apart(kind, error, answers):
    """The first session that tells a planted error apart from the oracle."""
    return first(error, (s.kind == kind and recorder.simulate(s, error) != good for s, good in answers))


def controls(sessions):
    """Each planted error with the first session that detects it."""
    answers = [(s, vectors.expected(s)) for s in sessions]
    for i, (s, good) in enumerate(answers):
        if recorder.simulate(s) != good:
            raise ValueError(f"the recorder without an error differs from the oracle in session {i}")
    return {kind: {error: apart(kind, error, answers) for error in errors}
            for kind, errors in recorder.ERRORS.items()}


SUITE = Suite(
    name="replay", claims=vectors.CLAIMS, record=HERE / "replay_claims.json",
    export="formal_replay::export_replay_sessions", observer="conformance/ReplayObserve.lean",
    corpus=vectors.generate, decode=decode, expected=vectors.expected, claims_of=vectors.claims_of,
    measure=measure, require=require_population, controls=controls)


if __name__ == "__main__":
    sys.exit(main(SUITE.run, __doc__))
