"""One comparison of the emulator with a Lean model and a Python oracle.

`pcode_run.py` and `replay_run.py` say what is compared. This runs the backends
and joins their answers, and gives a claim its level only for a full passing
population at one committed revision whose theorem statements were reviewed.
"""

from collections import Counter
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess
from typing import Callable

from run import FORMAL, ROOT, canonical, command, digest


@dataclass(frozen=True)
class Suite:
    name: str
    claims: tuple
    record: Path        # The reviewed claims with their theorems.
    export: str         # The Rust test that answers `input.txt`.
    observer: str       # The Lean program that does.
    corpus: Callable    # From a seed to cases. `case.wire(i)` is an input line.
    decode: Callable    # A well-formed answer to case `i`, or an error.
    expected: Callable  # The oracle's answer.
    claims_of: Callable
    measure: Callable   # What the passing cases cover, for `require`.
    require: Callable   # Refuses a report whose population is too thin.
    controls: Callable  # The first case that detects each planted error.

    def run(self, output, seed, timeout, report):
        session = Session(self, output, timeout, report)
        report.update(stage="provenance", suite=self.name, seed=seed, schema_version=1)
        before = session.tree()
        report.update(source_revision=before[0], clean_tree=not before[1], tools=session.tools())
        cases = self.corpus(seed)
        wire = output / "input.txt"
        with wire.open("x") as stream:
            stream.writelines(case.wire(i) for i, case in enumerate(cases))
        report.update(wire_sha256=digest(wire), controls=self.controls(cases))
        if not session.build_and_answer():
            return 4
        report["stage"] = "compare"
        if (session.tree(), digest(wire)) != (before, report["wire_sha256"]):
            raise ValueError("source or input changed during run")
        report.update(self.compare(cases, output), results_sha256=digest(output / "results.jsonl"))
        return self.conclude(report)

    def answers(self, path, cases):
        with path.open() as stream:
            rows = [self.decode(stream.readline(), i, case) for i, case in enumerate(cases)]
            if stream.read(1):
                raise ValueError("unexpected trailing observations")
        return rows

    def observation(self, i, case, rust, lean):
        wanted = self.expected(case)
        return dict(case=case.wire(i).rstrip(), family=case.family,
                    claims=sorted(self.claims_of(case)), expected=wanted, rust=rust, lean=lean,
                    status="pass" if rust == wanted == lean else "fail")

    def summary(self, cases, rows):
        passing = [(case, row) for case, row in zip(cases, rows) if row["status"] == "pass"]
        return dict(count=len(rows), families=dict(Counter(case.family for case in cases)),
                    claims=dict(Counter(name for _, row in passing for name in row["claims"])),
                    mismatches=len(rows) - len(passing),
                    **self.measure([case for case, _ in passing]))

    def compare(self, cases, output):
        """Require one answer per case from each side, equal to the oracle's."""
        if not cases:
            raise ValueError("empty corpus")
        rust, lean = (self.answers(output / name, cases) for name in ("rust.txt", "lean.txt"))
        rows = [self.observation(i, *row) for i, row in enumerate(zip(cases, rust, lean))]
        failures = [row for row in rows if row["status"] == "fail"]
        for name, selected in (("results.jsonl", rows), ("failures.jsonl", failures)):
            with (output / name).open("x") as stream:
                stream.writelines(map(canonical, selected))
        return self.summary(cases, rows)

    def conclude(self, report):
        """A level needs a full passing population and belongs to one committed revision."""
        report.update(stage="complete", status="fail" if report["mismatches"] else "pass")
        if report["mismatches"]:
            return 1
        if set(report["claims"]) != set(self.claims):
            raise ValueError("a claim has no passing observation")
        self.require(report)
        if report["clean_tree"]:
            report["levels"] = dict.fromkeys(self.claims, "F3")
        return 0

    def theorems(self, record):
        """Every theorem named by the reviewed claims, which must match the compared ones."""
        claims = record["claims"]
        if set(claims) != set(self.claims):
            raise ValueError("claims differ from the compared population")
        named = [claim["theorems"] for claim in claims.values()]
        if not all(named):
            raise ValueError("a claim names no theorem")
        return set().union(*named)

    def refresh(self, record, live):
        """The record with live statement digests. Equal to the reviewed one unless stale."""
        if set(live) != self.theorems(record):
            raise ValueError("incomplete theorem inspection")
        return dict(record, statements=live)


def first(name, found):
    """The index of the first case that a planted error answers wrongly."""
    i = next((i for i, differs in enumerate(found) if differs), None)
    if i is None:
        raise ValueError(f"no case detects the {name} error")
    return i


class Session:
    """The external commands of one run, sharing its directory, timeout and report."""

    def __init__(self, suite, output, timeout, report):
        self.suite, self.output, self.timeout, self.report = suite, output, timeout, report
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
        out = self.text([self.lake, "env", "lean", "conformance/EmulatorTheorems.lean"], FORMAL,
                        env={**os.environ, "FVI_THEOREMS": " ".join(sorted(names))}, stderr=log)
        rows = [json.loads(line[4:]) for line in out.splitlines() if line.startswith("FVI ")]
        return {name: hashlib.sha256(statement.encode()).hexdigest() for name, statement in rows}

    def reviewed(self, log):
        """Whether the live theorem statements are the reviewed ones."""
        self.report["stage"] = "theorems"
        path = self.suite.record
        record = json.loads(path.read_text())
        proposed = self.suite.refresh(record, self.statements(self.suite.theorems(record), log))
        if proposed != record:
            (self.output / "proposed_claims.json").write_text(json.dumps(proposed, indent=2) + "\n")
            self.report.update(status="stale",
                               error="review the changed statements in proposed_claims.json")
        self.report["claims_sha256"] = digest(path)
        return proposed == record

    def backends(self, log):
        self.report["stage"] = "rust"
        command(["cargo", "test", "--locked", "-p", "fission-emulator", "--test", "integration",
                 self.suite.export, "--", "--ignored", "--exact", "--test-threads=1"], ROOT,
                self.timeout, env={**os.environ, "FISSION_FVI_DIR": str(self.output)}, stdout=log,
                stderr=subprocess.STDOUT)
        self.report["stage"] = "lean"
        with (self.output / "input.txt").open() as stream, \
                (self.output / "lean.txt").open("x") as answered:
            command([self.lake, "env", "lean", "--run", self.suite.observer], FORMAL,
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
