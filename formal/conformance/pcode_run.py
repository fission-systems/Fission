#!/usr/bin/env python3
"""Compare P-code execution in Rust and Lean with an integer oracle (FVI-16 to FVI-18)."""

import re
import sys

import pcode_paths as paths
import pcode_vectors as vectors
from emulator_suite import Suite, first
from run import HERE, main

NUMBER = "(?:0|[1-9][0-9]*)"
STOP = f"(?:ok|[rwj]@{NUMBER})"
CELL = f"(?:{NUMBER}|=[0-9a-f.]+)"
ROW = f"{NUMBER}:{STOP}:{NUMBER}:{CELL}(?:\\|{CELL})*"
ANSWER = re.compile(f"({NUMBER}) {NUMBER} ({NUMBER}) ({STOP}) ([0-9a-f,]+) (-|{ROW}(?:/{ROW})*)\n")


def decode(line, i, program):
    """Accept only a well-formed answer to program `i`, so a blank stream cannot agree."""
    match = ANSWER.fullmatch(line)
    if match is None or match[1] != str(i):
        raise ValueError(f"missing, reordered or malformed row {i}: {line[:100]!r}")
    finished = int(match[2]) == len(program.insns)
    if finished != (match[3] == "ok"):
        raise ValueError(f"inconsistent outcome in row {i}: {line[:100]!r}")
    sizes = [2 * len(data) for _, _, data in program.windows]
    if list(map(len, match[4].split(","))) != sizes:
        raise ValueError(f"wrong windows in row {i}: {line[:100]!r}")
    check_paths(i, match[5], program)
    return line.rstrip("\n").split(" ", 1)[1]


def check_paths(i, field, program):
    """One row per probe with one cell per probe. A probe is on its own path."""
    made = [row.rsplit(":", 1)[1].split("|") for row in field.split("/")] if field != "-" else []
    n = len(program.probes)
    if [len(row) for row in made] != [n] * n:
        raise ValueError(f"wrong paths in row {i}: {field[:100]!r}")
    if any(not row[k].startswith("=") for k, row in enumerate(made)):
        raise ValueError(f"a run leaves its own path in row {i}: {field[:100]!r}")


def corpus(seed):
    return vectors.generate(seed) + paths.generate(seed)


def claims_of(program):
    return vectors.claims_of(program) | paths.claims_of(program)


def expected(program):
    steps, insns, stop, windows = vectors.simulate(program).seen()
    return f"{steps} {insns} {stop} {','.join(w.hex() for w in windows)} {paths.answer(program)}"


def measure(programs):
    """Which operations ran at which width and byte order, on any operand and on symbolic ones."""
    cells = {(op.kind, op.size, p.endian) for p in programs for op in vectors.ran(p)}
    symbolic = set().union(*map(paths.symbolic_cells, programs))
    return dict(cells=len(cells), symbolic_cells=len(symbolic))


# Kind and width of each operation that reads a value.
SYMBOLIC = {(kind, n) for kind in (*vectors.OPS, "cond", *vectors.COMPARISONS, *vectors.CARRIES)
            for n in range(1, 9)} | {(kind, 1) for kind in vectors.BOOLEANS}
SIZED = SYMBOLIC | {(kind, n) for kind in vectors.CONTROL for n in range(1, 9)}


def require_population(stats):
    # BRANCH has no width. No program jumps to an address that depends on an input.
    wanted = dict(cells=len(SIZED) + 1, symbolic_cells=len(SYMBOLIC))
    for name, one_order in wanted.items():
        if stats[name] != one_order * len(vectors.ENDIANS):
            raise ValueError(f"{stats[name]} {name} of operation, width and byte order, "
                             f"not {one_order * len(vectors.ENDIANS)}")


def controls(programs):
    """Each planted error with the first program that tells it apart from the oracle."""
    seen = [vectors.simulate(p).seen() for p in programs]
    runs = {name: first(name, (vectors.simulate(p, name).seen() != good
                               for p, good in zip(programs, seen))) for name in vectors.MUTANTS}
    followed = {name: first(name, (paths.misled(p, name) for p in programs)) for name in paths.MUTANTS}
    return dict(run=runs, path=followed)


SUITE = Suite(
    name="pcode", claims=vectors.CLAIMS + paths.CLAIMS, record=HERE / "pcode_claims.json",
    export="formal_pcode::export_pcode_programs", observer="conformance/PCodeObserve.lean",
    corpus=corpus, decode=decode, expected=expected, claims_of=claims_of, measure=measure,
    require=require_population, controls=controls)


if __name__ == "__main__":
    sys.exit(main(SUITE.run, __doc__))
