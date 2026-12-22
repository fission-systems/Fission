#!/usr/bin/env python3
"""Compare P-code execution in Rust and Lean with an integer oracle (FVI-16, FVI-17)."""

from collections import Counter
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys

import pcode_vectors as vectors
from run import FORMAL, HERE, ROOT, canonical, command, digest, main

CLAIMS = HERE / "pcode_claims.json"
EXPORT = "formal_pcode::export_pcode_programs"
NUMBER = "(0|[1-9][0-9]*)"
ANSWER = re.compile(f"{NUMBER} {NUMBER} {NUMBER} (ok|[rwj]@{NUMBER}) ([0-9a-f,]+)\n")


def decode(line, i, program):
    """Accept only a well-formed answer to program `i`, so a blank stream cannot agree."""
    match = ANSWER.fullmatch(line)
    if match is None or match[1] != str(i):
        raise ValueError(f"missing, reordered or malformed row {i}: {line[:100]!r}")
    finished = int(match[3]) == len(program.insns)
    if finished != (match[4] == "ok"):
        raise ValueError(f"inconsistent outcome in row {i}: {line[:100]!r}")
    sizes = [2 * len(data) for _, _, data in program.windows]
    if list(map(len, match[6].split(","))) != sizes:
        raise ValueError(f"wrong windows in row {i}: {line[:100]!r}")
    return line.rstrip("\n").split(" ", 1)[1]


def answers(path, programs):
    with path.open() as stream:
        rows = [decode(stream.readline(), i, p) for i, p in enumerate(programs)]
        if stream.read(1):
            raise ValueError("unexpected trailing observations")
    return rows


def expected(program):
    steps, insns, stop, windows = vectors.simulate(program).seen()
    return f"{steps} {insns} {stop} {','.join(w.hex() for w in windows)}"


def observation(i, program, rust, lean):
    wanted = expected(program)
    return dict(program=program.wire(i).rstrip(), family=program.family,
                claims=sorted(vectors.claims_of(program)), expected=wanted, rust=rust, lean=lean,
                status="pass" if rust == wanted == lean else "fail")


def summary(programs, rows):
    passing = [(p, row) for p, row in zip(programs, rows) if row["status"] == "pass"]
    cells = {(op.kind, op.size, p.endian) for p, _ in passing for op in vectors.ran(p)}
    return dict(count=len(rows), families=dict(Counter(p.family for p in programs)),
                claims=dict(Counter(name for _, row in passing for name in row["claims"])),
                cells=len(cells), mismatches=len(rows) - len(passing))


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


def require_population(stats):
    if set(stats["claims"]) != set(vectors.CLAIMS):
        raise ValueError("a claim has no passing observation")
    # Each sized operation at each width, and BRANCH, in both byte orders.
    wanted = (len(vectors.OPS + vectors.CONTROL) * 8 + 1) * len(vectors.ENDIANS)
    if stats["cells"] != wanted:
        raise ValueError(f"{stats['cells']} of {wanted} operation, width and byte order cells")


def controls(programs):
    """The first program that tells each planted error apart from the oracle."""
    found, seen = {}, [vectors.simulate(p).seen() for p in programs]
    for mutant in vectors.MUTANTS:
        differs = (vectors.simulate(p, mutant).seen() != good for p, good in zip(programs, seen))
        found[mutant] = next((i for i, differ in enumerate(differs) if differ), None)
        if found[mutant] is None:
            raise ValueError(f"no program detects the {mutant} error")
    return found


def theorems(record):
    """Every theorem named by the reviewed claims, which must match the compared ones."""
    claims = record["claims"]
    if set(claims) != set(vectors.CLAIMS):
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
        record = json.loads(CLAIMS.read_text())
        proposed = refresh(record, self.statements(theorems(record), log))
        if proposed != record:
            (self.output / "proposed_claims.json").write_text(json.dumps(proposed, indent=2) + "\n")
            self.report.update(status="stale",
                               error="review the changed statements in proposed_claims.json")
        self.report["claims_sha256"] = digest(CLAIMS)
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
        report["levels"] = dict.fromkeys(vectors.CLAIMS, "F3")
    return 0


def run(output, seed, timeout, report):
    session = Session(output, timeout, report)
    report.update(stage="provenance", suite="pcode", seed=seed, schema_version=1)
    before = session.tree()
    report.update(source_revision=before[0], clean_tree=not before[1], tools=session.tools())
    programs = vectors.generate(seed)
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
