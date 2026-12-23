"""Live proof inspection and read-only replay of scalar evidence."""

import hashlib
import json
import os
import platform
import shutil
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from catalog import (FORMAL, HERE, PREFIX, ROOT, SEMANTICS, fingerprint, generate,
                     read, require, scalar)


def capture(args, timeout, cwd=ROOT, **kwargs):
    # The runner owns process groups and enforces timeout cleanup.
    with TemporaryDirectory() as tmp:
        with (Path(tmp) / "output").open("w+b") as stream:
            try:
                scalar.command(args, cwd, timeout, stdout=stream, stderr=subprocess.STDOUT, **kwargs)
            except subprocess.CalledProcessError as error:
                stream.seek(0)
                error.output = stream.read().decode(errors="replace")[-4000:]
                raise
            stream.seek(0)
            return stream.read().decode().strip()


def inputs(timeout):
    return dict(source_revision=capture(["git", "rev-parse", "HEAD"], timeout),
                source_sha256=scalar.sources(), semantics_version=SEMANTICS,
                registry_sha256=fingerprint({p.name: scalar.digest(p) for p in
                    [FORMAL / "SOLVER_REWRITES.md", HERE / "rules.tsv", HERE / "Inspect.lean",
                     HERE / "catalog.py", HERE / "evidence.py", HERE / "check.py"]}))


def inspect(targets, timeout):
    names = sorted({n for t in targets.values() for n in t["theorems"]})
    lake = os.environ.get("FISSION_LAKE", "lake")
    lean = capture([lake, "env", "lean", "--version"], timeout, FORMAL)
    pin = (FORMAL / "lean-toolchain").read_text().strip()
    require(f"version {pin.split(':v')[-1]}," in lean, "Lean toolchain mismatch")
    capture([lake, "build"], timeout, FORMAL)
    output = capture([lake, "env", "lean", "registry/Inspect.lean"], timeout, FORMAL,
                     env={**os.environ, "FVI_THEOREMS": " ".join(names)})
    proofs = {}
    for line in output.splitlines():
        if line.startswith("FVI "):
            name, module, statement = json.loads(line[4:])
            require(name not in proofs and module.startswith("FissionFormal.Solver."),
                    f"unexpected declaration {name}")
            proofs[name] = dict(lean_module=module,
                                statement_sha256=hashlib.sha256(statement.encode()).hexdigest())
    require(proofs.keys() == set(names), "incomplete theorem inspection")
    return lean, proofs


def review(targets, meta, proofs):
    # HEAD and run outcomes never appear in the checked-in review.
    return dict(schema_version=1, semantics_version=SEMANTICS, source_sha256=meta["source_sha256"],
                profile="strict", theorems=proofs,
                rule_map_sha256=scalar.digest(FORMAL / "SOLVER_REWRITES.md"),
                inspector_sha256=scalar.digest(HERE / "Inspect.lean"),
                targets={k: fingerprint(t) for k, t in targets.items()})


def replay(path, report, targets):
    seed = report["seed"]
    require(type(seed) is int and 0 <= seed < 2**64, "invalid seed")
    cases = generate(seed)
    meta = {k: report[k] for k in ("schema_version", "semantics_version", "source_revision",
                                   "source_sha256", "seed")}
    wire, vectors = hashlib.sha256(), hashlib.sha256()
    for i, case in enumerate(cases):
        vector = case.vector(i)
        require(vector["theorem"] in targets[vector["rule_id"]]["theorems"],
                f"unregistered theorem at row {i}")
        wire.update(case.wire(i).encode())
        vectors.update(scalar.canonical({**meta, **vector}).encode())
    for name, field, expected in (("input.txt", "wire_sha256", wire),
                                  ("vectors.jsonl", "vectors_sha256", vectors)):
        require(scalar.digest(path / name) == report[field] == expected.hexdigest(),
                f"changed {name}")
    with TemporaryDirectory() as tmp:
        out = Path(tmp)
        for name in ("rust.txt", "lean.txt"):
            shutil.copyfile(path / name, out / name)
        stats = scalar.compare(cases, out, meta)
        for name in ("results.jsonl", "failures.jsonl"):
            require(scalar.digest(path / name) == scalar.digest(out / name), f"changed {name}")
        require(scalar.digest(out / "results.jsonl") == report["results_sha256"], "results digest")
    for key, value in stats.items():
        require(scalar.canonical(report[key]) == scalar.canonical(value), f"incorrect {key}")
    require(report["status"] == ("fail" if stats["mismatches"] else "pass"), "incorrect status")
    if not stats["mismatches"]:
        tested = {k for k, t in targets.items() if t["test_ids"]}
        scalar.require_population(cases, stats)
        circuit = {k for k in tested if targets[k]["kind"] == "circuit"}
        require(set(stats["near_misses"]) == tested - circuit, "missing scalar coverage")
        require(set(stats["circuit_zero"]) == circuit, "missing circuit coverage")
        require(set(stats["hits"]) == tested | {PREFIX + "pass.intern_failure"}, "unknown hits")


def conformance(args, targets, meta, lean):
    path = args.evidence
    if path is None:
        return dict(status="not_run", reason="no conformance evidence supplied", stale=False)
    report = read(path / "report.json")
    states = {"pass": "passed", "fail": "failed", "error": "tool_error", "timeout": "timeout"}
    status = states[report["status"]]
    attempt = dict(status=status, artifact=str(path), report=report, stale=False,
                   report_sha256=scalar.digest(path / "report.json"))
    if status in ("tool_error", "timeout"):
        attempt["reason"] = report["error"]
        return attempt
    require(report["stage"] == "complete" and type(report["schema_version"]) is int
            and report["schema_version"] == 1, "incomplete or incompatible report")
    changes = changed_inputs(report, meta, lean, args.timeout)
    if changes:
        attempt.update(stale=True, reason="changed " + ", ".join(changes))
    else:
        replay(path, report, targets)
        attempt["reason"] = f"{report['mismatches']} mismatches in {report['count']} observations"
    return attempt


def changed_inputs(report, meta, lean, timeout):
    tools = dict(lean=lean, python=platform.python_version(),
                 rustc=capture(["rustc", "--version"], timeout),
                 cargo=capture(["cargo", "--version"], timeout))
    expected = dict(tools=tools, **{k: meta[k] for k in
                                   ("source_revision", "source_sha256", "semantics_version")})
    return [k for k, v in expected.items() if scalar.canonical(report[k]) != scalar.canonical(v)]


def retry(args, previous):
    """Only a new execution may discharge a failed base. Saved bundles are for replay."""
    require(previous["status"] in ("failed", "timeout", "tool_error"), "expected failed base")
    require(args.evidence is None, "cannot replay saved evidence for a rerun")
    seed = previous["report"].get("seed", 504)
    require(type(seed) is int and 0 <= seed < 2**64, "invalid rerun seed")
    out = args.retry_output
    out.mkdir(parents=True, exist_ok=False)
    key = fingerprint(previous)
    record = dict(status="error", stage="startup", seed=seed, rerun_of=key)
    try:
        scalar.run(out.resolve(), seed, args.timeout, record)
    except subprocess.TimeoutExpired as error:
        record.update(status="timeout", error=str(error))
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        record.update(status="error", error=str(error))
    with (out / "report.json").open("x") as stream:
        stream.write(scalar.canonical(record))
    args.evidence = out
    return key
