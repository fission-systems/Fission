#!/usr/bin/env python3
"""Compare P-code execution in Rust and Lean with an integer oracle (FVI-16 to FVI-18)."""

from collections import Counter
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys

import pcode_paths as paths
import pcode_vectors as vectors
from run import FORMAL, HERE, ROOT, canonical, command, digest, main

RECORD = HERE / "pcode_claims.json"
CLAIMS = vectors.CLAIMS + paths.CLAIMS
EXPORT = "formal_pcode::export_pcode_programs"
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


def answers(path, programs):
    with path.open() as stream:
        rows = [decode(stream.readline(), i, p) for i, p in enumerate(programs)]
        if stream.read(1):
            raise ValueError("unexpected trailing observations")
    return rows


def corpus(seed):
    return vectors.generate(seed) + paths.generate(seed)


def claims_of(program):
    return vectors.claims_of(program) | paths.claims_of(program)


def expected(program):
    steps, insns, stop, windows = vectors.simulate(program).seen()
    return f"{steps} {insns} {stop} {','.join(w.hex() for w in windows)} {paths.answer(program)}"


def observation(i, program, rust, lean):
    wanted = expected(program)
    return dict(program=program.wire(i).rstrip(), family=program.family,
                claims=sorted(claims_of(program)), expected=wanted, rust=rust, lean=lean,
                status="pass" if rust == wanted == lean else "fail")


def summary(programs, rows):
    passing = [(p, row) for p, row in zip(programs, rows) if row["status"] == "pass"]
    cells = {(op.kind, op.size, p.endian) for p, _ in passing for op in vectors.ran(p)}
    symbolic = set().union(*(paths.symbolic_cells(p) for p, _ in passing))
    return dict(count=len(rows), families=dict(Counter(p.family for p in programs)),
                claims=dict(Counter(name for _, row in passing for name in row["claims"])),
                cells=len(cells), symbolic_cells=len(symbolic), mismatches=len(rows) - len(passing))


def compare(programs, output):
    """Require one answer per program from each side, equal to the oracle's."""
    if not programs:
        raise ValueError("empty corpus")
    rust, lean = (answers(output / name, programs) for name in ("rust.txt", "lean.txt"))
    rows = [observation(i, *row) for i, row in enumerate(zip(programs, rust, lean))]
    failures = [row for row in rows if row["status"] == "fail"]
    for name, selected in (("results.jsonl", rows), ("failures.jsonl", failures)):
        with (output / name).open("x") as stream:
            stream.writelines(map(canonical, selected))
    return summary(programs, rows)


# Kind and width of each operation that reads a value.
SYMBOLIC = {(kind, n) for kind in (*vectors.OPS, "cond", *vectors.COMPARISONS, *vectors.CARRIES)
            for n in range(1, 9)} | {(kind, 1) for kind in vectors.BOOLEANS}
SIZED = SYMBOLIC | {(kind, n) for kind in vectors.CONTROL for n in range(1, 9)}


def require_population(stats):
    if set(stats["claims"]) != set(CLAIMS):
        raise ValueError("a claim has no passing observation")
    # BRANCH has no width. No program jumps to an address that depends on an input.
    wanted = dict(cells=len(SIZED) + 1, symbolic_cells=len(SYMBOLIC))
    for name, one_order in wanted.items():
        if stats[name] != one_order * len(vectors.ENDIANS):
            raise ValueError(f"{stats[name]} {name} of operation, width and byte order, "
                             f"not {one_order * len(vectors.ENDIANS)}")


def first(name, found):
    """The first program that a planted error answers wrongly."""
    i = next((i for i, differs in enumerate(found) if differs), None)
    if i is None:
        raise ValueError(f"no program detects the {name} error")
    return i


def controls(programs):
    """Each planted error with the first program that tells it apart from the oracle."""
    seen = [vectors.simulate(p).seen() for p in programs]
    runs = {name: first(name, (vectors.simulate(p, name).seen() != good
                               for p, good in zip(programs, seen))) for name in vectors.MUTANTS}
    followed = {name: first(name, (paths.misled(p, name) for p in programs)) for name in paths.MUTANTS}
    return dict(run=runs, path=followed)


def theorems(record):
    """Every theorem named by the reviewed claims, which must match the compared ones."""
    claims = record["claims"]
    if set(claims) != set(CLAIMS):
        raise ValueError("claims differ from the compared population")
    named = [claim["theorems"] for claim in claims.values()]
    if not all(named):
        raise ValueError("a claim names no theorem")
    return set().union(*named)


def refresh(record, live):
    """The record with live statement digests. Equal to the reviewed one unless stale."""
    if set(live) != theorems(record):
        raise ValueError("incomplete theorem inspection")
    return dict(record, statements=live)


class Session:
    """The external commands of one run, sharing its directory, timeout and report."""

    def __init__(self, output, timeout, report):
        self.output, self.timeout, self.report = output, timeout, report
        self.lake = os.environ.get("FISSION_LAKE", "lake")

    def text(self, args, cwd=ROOT, **kwargs):
        return command(args, cwd, self.timeout, stdout=subprocess.PIPE, **kwargs).decode().strip()

    def tree(self):
        return self.text(["git", "rev-parse", "HEAD"]), self.text(["git", "status", "--porcelain"])

    def tools(self):
        lean = self.text([self.lake, "env", "lean", "--version"], FORMAL)
        pin = (FORMAL / "lean-toolchain").read_text().strip()
        if f"version {pin.split(':v')[-1]}," not in lean:
            raise ValueError(f"Lean version does not match {pin}: {lean}")
        return dict(python=platform.python_version(), lean=lean,
                    rustc=self.text(["rustc", "--version"]), cargo=self.text(["cargo", "--version"]))

    def statements(self, names, log):
        out = self.text([self.lake, "env", "lean", "conformance/PCodeTheorems.lean"], FORMAL,
                        env={**os.environ, "FVI_THEOREMS": " ".join(sorted(names))}, stderr=log)
        rows = [json.loads(line[4:]) for line in out.splitlines() if line.startswith("FVI ")]
        return {name: vectors.sha256(statement) for name, statement in rows}

    def reviewed(self, log):
        """Whether the live theorem statements are the reviewed ones."""
        self.report["stage"] = "theorems"
        record = json.loads(RECORD.read_text())
        proposed = refresh(record, self.statements(theorems(record), log))
        if proposed != record:
            (self.output / "proposed_claims.json").write_text(json.dumps(proposed, indent=2) + "\n")
            self.report.update(status="stale",
                               error="review the changed statements in proposed_claims.json")
        self.report["claims_sha256"] = digest(RECORD)
        return proposed == record

    def backends(self, log):
        self.report["stage"] = "rust"
        command(["cargo", "test", "--locked", "-p", "fission-emulator", "--test", "integration",
                 EXPORT, "--", "--ignored", "--exact", "--test-threads=1"], ROOT, self.timeout,
                env={**os.environ, "FISSION_FVI_DIR": str(self.output)}, stdout=log,
                stderr=subprocess.STDOUT)
        self.report["stage"] = "lean"
        with (self.output / "input.txt").open() as stream, \
                (self.output / "lean.txt").open("x") as answered:
            command([self.lake, "env", "lean", "--run", "conformance/PCodeObserve.lean"], FORMAL,
                    self.timeout, stdin=stream, stdout=answered, stderr=log)

    def build_and_answer(self):
        """Run both backends unless a theorem statement needs review."""
        self.report["stage"] = "lake_build"
        with (self.output / "build.log").open("x") as log:
            command([self.lake, "build"], FORMAL, self.timeout, stdout=log, stderr=subprocess.STDOUT)
            current = self.reviewed(log)
            if current:
                self.backends(log)
        return current


def conclude(report):
    """A level needs a full passing population and belongs to one committed revision."""
    report.update(stage="complete", status="fail" if report["mismatches"] else "pass")
    if report["mismatches"]:
        return 1
    require_population(report)
    if report["clean_tree"]:
        report["levels"] = dict.fromkeys(CLAIMS, "F3")
    return 0


def run(output, seed, timeout, report):
    session = Session(output, timeout, report)
    report.update(stage="provenance", suite="pcode", seed=seed, schema_version=1)
    before = session.tree()
    report.update(source_revision=before[0], clean_tree=not before[1], tools=session.tools())
    programs = corpus(seed)
    wire = output / "input.txt"
    with wire.open("x") as stream:
        stream.writelines(p.wire(i) for i, p in enumerate(programs))
    report.update(wire_sha256=digest(wire), controls=controls(programs))
    if not session.build_and_answer():
        return 4
    report["stage"] = "compare"
    if (session.tree(), digest(wire)) != (before, report["wire_sha256"]):
        raise ValueError("source or input changed during run")
    report.update(compare(programs, output), results_sha256=digest(output / "results.jsonl"))
    return conclude(report)


if __name__ == "__main__":
    sys.exit(main(run, __doc__))
