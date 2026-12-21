#!/usr/bin/env python3
"""Compare scalar P-code execution in Rust and Lean with an integer oracle (FVI-16)."""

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
STOP = re.compile(r"ok|[rw]@(0|[1-9][0-9]*)")


def decode(line, i, program):
    """Accept only a well-formed answer to program `i`, so a blank stream cannot agree."""
    fields = line.rstrip("\n").split(" ")
    if len(fields) != 4 or fields[0] != str(i) or not line.endswith("\n"):
        raise ValueError(f"missing, reordered or malformed row {i}: {line[:100]!r}")
    _, completed, stop, windows = fields
    if not completed.isdecimal() or not STOP.fullmatch(stop):
        raise ValueError(f"malformed outcome in row {i}: {line[:100]!r}")
    if (int(completed) == len(program.ops)) != (stop == "ok"):
        raise ValueError(f"inconsistent outcome in row {i}: {line[:100]!r}")
    sizes = [2 * len(data) for _, _, data in program.windows]
    if [len(w) for w in windows.split(",")] != sizes:
        raise ValueError(f"wrong windows in row {i}: {line[:100]!r}")
    return f"{completed} {stop} {windows}"


def expected(program):
    completed, stop, windows = vectors.simulate(program)
    return f"{completed} {stop} {','.join(w.hex() for w in windows)}"


def compare(programs, output):
    """Require one answer per program from each side, equal to the oracle's."""
    if not programs:
        raise ValueError("empty corpus")
    families, claims, cells = Counter(), Counter(), set()
    failures = 0
    with (output / "rust.txt").open() as rust, (output / "lean.txt").open() as lean, \
            (output / "results.jsonl").open("x") as results, \
            (output / "failures.jsonl").open("x") as errors:
        for i, program in enumerate(programs):
            row = dict(program=program.wire(i).rstrip(), family=program.family,
                       claims=sorted(vectors.claims_of(program)), expected=expected(program),
                       rust=decode(rust.readline(), i, program),
                       lean=decode(lean.readline(), i, program))
            ok = row["rust"] == row["expected"] == row["lean"]
            row["status"] = "pass" if ok else "fail"
            families[program.family] += 1
            if ok:
                claims.update(row["claims"])
                done = int(row["expected"].split(" ")[0])
                cells.update((op.kind, op.size, program.endian) for op in program.ops[:done])
            else:
                failures += 1
                errors.write(canonical(row))
            results.write(canonical(row))
        if rust.read(1) or lean.read(1):
            raise ValueError("unexpected trailing observations")
    return dict(count=len(programs), families=dict(families), claims=dict(claims),
                cells=len(cells), mismatches=failures)


def require_population(stats):
    if set(stats["claims"]) != set(vectors.CLAIMS):
        raise ValueError("a claim has no passing observation")
    wanted = len(vectors.OPS) * len(vectors.ENDIANS) * 8
    if stats["cells"] != wanted:
        raise ValueError(f"{stats['cells']} of {wanted} operation, width and byte order cells")


def controls(programs):
    """The first program that tells each planted error apart from the oracle."""
    found = {}
    for mutant in vectors.MUTANTS:
        found[mutant] = next((i for i, p in enumerate(programs)
                              if vectors.simulate(p, mutant) != vectors.simulate(p)), None)
        if found[mutant] is None:
            raise ValueError(f"no program detects the {mutant} error")
    return found


def reviewed(text, live):
    """The reviewed claims with live statement digests. Equal to the input unless stale."""
    record = json.loads(text)
    if set(record["claims"]) != set(vectors.CLAIMS):
        raise ValueError("claims differ from the compared population")
    names = {n for claim in record["claims"].values() for n in claim["theorems"]}
    if not all(claim["theorems"] for claim in record["claims"].values()):
        raise ValueError("a claim names no theorem")
    if live is None:
        return names
    if set(live) != names:
        raise ValueError("incomplete theorem inspection")
    return dict(record, statements=live)


def inspect(lake, names, timeout, log):
    out = command([lake, "env", "lean", "conformance/PCodeTheorems.lean"], FORMAL, timeout,
                  env={**os.environ, "FVI_THEOREMS": " ".join(sorted(names))},
                  stdout=subprocess.PIPE, stderr=log).decode()
    rows = [json.loads(line[4:]) for line in out.splitlines() if line.startswith("FVI ")]
    return {name: vectors.sha256(statement) for name, statement in rows}


def run(output, seed, timeout, report):
    lake = os.environ.get("FISSION_LAKE", "lake")
    report.update(stage="provenance", suite="pcode", seed=seed, schema_version=1)

    def text(args, cwd=ROOT):
        return command(args, cwd, timeout, stdout=subprocess.PIPE).decode().strip()

    def tree():
        return text(["git", "rev-parse", "HEAD"]), text(["git", "status", "--porcelain"])

    before = tree()
    lean = text([lake, "env", "lean", "--version"], FORMAL)
    pin = (FORMAL / "lean-toolchain").read_text().strip()
    if f"version {pin.split(':v')[-1]}," not in lean:
        raise ValueError(f"Lean version does not match {pin}: {lean}")
    report.update(source_revision=before[0], clean_tree=not before[1],
                  tools=dict(python=platform.python_version(), lean=lean,
                             rustc=text(["rustc", "--version"]), cargo=text(["cargo", "--version"])))
    programs = vectors.generate(seed)
    with (output / "input.txt").open("x") as wire:
        wire.writelines(p.wire(i) for i, p in enumerate(programs))
    report["wire_sha256"] = digest(output / "input.txt")
    report["controls"] = controls(programs)
    with (output / "build.log").open("x") as log:
        report["stage"] = "lake_build"
        command([lake, "build"], FORMAL, timeout, stdout=log, stderr=subprocess.STDOUT)
        report["stage"] = "theorems"
        claims = CLAIMS.read_text()
        proposed = reviewed(claims, inspect(lake, reviewed(claims, None), timeout, log))
        if proposed != json.loads(claims):
            (output / "proposed_claims.json").write_text(json.dumps(proposed, indent=2) + "\n")
            report.update(status="stale", error="review the changed statements in proposed_claims.json")
            return 4
        report["claims_sha256"] = digest(CLAIMS)
        report["stage"] = "rust"
        command(["cargo", "test", "--locked", "-p", "fission-emulator", "--test", "integration",
                 EXPORT, "--", "--ignored", "--exact", "--test-threads=1"], ROOT, timeout,
                env={**os.environ, "FISSION_FVI_DIR": str(output)}, stdout=log,
                stderr=subprocess.STDOUT)
        report["stage"] = "lean"
        with (output / "input.txt").open() as stream, (output / "lean.txt").open("x") as answers:
            command([lake, "env", "lean", "--run", "conformance/PCodeObserve.lean"], FORMAL,
                    timeout, stdin=stream, stdout=answers, stderr=log)
    report["stage"] = "compare"
    if tree() != before or digest(output / "input.txt") != report["wire_sha256"]:
        raise ValueError("source or input changed during run")
    report.update(compare(programs, output), results_sha256=digest(output / "results.jsonl"))
    if not report["mismatches"]:
        require_population(report)
        if report["clean_tree"]:
            # A level belongs to one revision, so uncommitted sources earn none.
            report["levels"] = dict.fromkeys(vectors.CLAIMS, "F3")
    report.update(stage="complete", status="fail" if report["mismatches"] else "pass")
    return int(bool(report["mismatches"]))


if __name__ == "__main__":
    sys.exit(main(run, __doc__))
