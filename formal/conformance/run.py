#!/usr/bin/env python3
"""Run both scalar adapters, retaining deterministic, revision-bound evidence."""

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import platform
import signal
import subprocess
import sys

from vectors import PREFIX, VERSION, generate, result

HERE = Path(__file__).resolve().parent
FORMAL = HERE.parent
ROOT = FORMAL.parent
EXPORT = "simplify::conformance::export_vectors"


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def sources():
    """Hash relevant working files as HEAD alone does not identify local edits."""
    files = [ROOT / "Cargo.toml", ROOT / "Cargo.lock", FORMAL / "lean-toolchain",
             FORMAL / "lakefile.toml", FORMAL / "lake-manifest.json",
             ROOT / "crates/fission-solver/Cargo.toml"]
    files.extend((ROOT / "crates/fission-solver/src").rglob("*.rs"))
    for path in (FORMAL, HERE, FORMAL / "Tests", FORMAL / "FissionFormal"):
        files.extend(path.glob("*.lean") if path == FORMAL else path.rglob("*.lean"))
    files.extend(HERE.glob("*.py"))
    names = {str(p.relative_to(ROOT)): digest(p) for p in files}
    return hashlib.sha256(canonical(names).encode()).hexdigest()


def command(args, cwd, timeout, **kwargs):
    # Keep a timed-out backend from writing late evidence into this run.
    with subprocess.Popen(args, cwd=cwd, start_new_session=True, **kwargs) as child:
        try:
            stdout, _ = child.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            if os.name == "posix":
                os.killpg(child.pid, signal.SIGKILL)
            else:
                child.kill()
            child.wait()
            raise
        if child.returncode:
            raise subprocess.CalledProcessError(child.returncode, args)
        return stdout


def decode(line, index, case):
    fields = line.split()
    if len(fields) != 5 or fields[0] != str(index):
        raise ValueError(f"missing, reordered or malformed row {index}: {line[:100]!r}")
    _, rule, shape, width, raw = fields
    width, raw = int(width), int(raw)
    return result(rule, shape, width, resolve_payload(index, case, shape, raw))


def resolve_payload(index, case, shape, raw):
    if shape == "original":
        if (case.op, raw) != ("budget_add", 0):
            raise ValueError(f"unexpected fallback in row {index}")
        return case.binding
    if shape not in ("x", "y"):
        return raw
    if shape not in (case.a, case.b) or raw != 0:
        raise ValueError(f"invalid alias in row {index}")
    return case.binding


def check_pair(row, case, originals, swapped):
    pair = row["rust"], row["lean"]
    if row["case_id"] in swapped:
        originals[row["case_id"]] = pair
    if case.swap_of is not None and originals[case.swap_of] != pair:
        return False
    return row["rust"] == row["expected"] == row["lean"]


def swap_sources(cases):
    return {c.swap_of for c in cases if c.swap_of is not None}


def check_end(rust, lean):
    if rust.read(1) or lean.read(1):
        raise ValueError("unexpected trailing observations")


def compare(cases, output, metadata):
    """Require a 1:1 join including misses, shape, width, value and rule."""
    if not cases:
        raise ValueError("empty corpus")
    counts, hits, misses = Counter(), Counter(), Counter()
    failures = 0
    swapped = swap_sources(cases)
    originals = {}
    with (output / "rust.txt").open() as rust, (output / "lean.txt").open() as lean, \
            (output / "results.jsonl").open("x") as results, \
            (output / "failures.jsonl").open("x") as errors:
        for i, case in enumerate(cases):
            row = {**metadata, **case.vector(i)}
            row["rust"] = decode(rust.readline(), i, case)
            row["lean"] = decode(lean.readline(), i, case)
            ok = check_pair(row, case, originals, swapped)
            row["status"] = "pass" if ok else "fail"
            counts[case.family] += 1
            if ok:
                (misses if case.shape == "miss" else hits)[row["rule_id"]] += 1
            else:
                failures += 1
                errors.write(canonical(row))
            results.write(canonical(row))
        check_end(rust, lean)
    return {"count": len(cases), "families": dict(counts), "hits": dict(hits),
            "near_misses": dict(misses), "mismatches": failures}


def write_vectors(output, cases, meta, report):
    with (output / "input.txt").open("x") as wire, (output / "vectors.jsonl").open("x") as vectors:
        for i, case in enumerate(cases):
            wire.write(case.wire(i))
            vectors.write(canonical({**meta, **case.vector(i)}))
    report["vectors_sha256"] = digest(output / "vectors.jsonl")
    report["wire_sha256"] = digest(output / "input.txt")


def require_population(cases, report):
    expected = {PREFIX + c.rule for c in cases if c.family != "budget"}
    if len(expected) != 23 or expected != set(report["near_misses"]):
        raise ValueError("incomplete v1 rule population")
    if not expected <= report["hits"].keys():
        raise ValueError("incomplete v1 rule population")


def run(output, seed, timeout, report):
    lake = os.environ.get("FISSION_LAKE", "lake")
    report["stage"] = "provenance"

    def version(args, cwd=ROOT):
        return command(args, cwd, timeout, stdout=subprocess.PIPE).decode().strip()

    revision = version(["git", "rev-parse", "HEAD"])
    pin = (FORMAL / "lean-toolchain").read_text().strip()
    lean = version([lake, "env", "lean", "--version"], FORMAL)
    if f"version {pin.split(':v')[-1]}," not in lean:
        raise ValueError(f"Lean version does not match {pin}: {lean}")
    report["tools"] = {"python": platform.python_version(), "lean": lean,
                       "rustc": version(["rustc", "--version"]), "cargo": version(["cargo", "--version"])}
    meta = {"source_revision": revision, "source_sha256": sources(), "seed": seed,
            "semantics_version": VERSION, "schema_version": 1}
    report.update(meta)
    cases = generate(seed)
    write_vectors(output, cases, meta, report)
    report["stage"] = "lake_build"
    with (output / "build.log").open("x") as log:
        command([lake, "build"], FORMAL, timeout, stdout=log, stderr=subprocess.STDOUT)
        report["stage"] = "rust"
        command(["cargo", "test", "--locked", "-p", "fission-solver", "--lib", EXPORT,
                 "--", "--ignored", "--exact", "--test-threads=1"], ROOT, timeout,
                env={**os.environ, "FISSION_FVI_DIR": str(output)}, stdout=log, stderr=subprocess.STDOUT)
        report["stage"] = "lean"
        with (output / "input.txt").open() as stream, (output / "lean.txt").open("x") as answers:
            command([lake, "env", "lean", "--run", "conformance/Observe.lean"], FORMAL,
                    timeout, stdin=stream, stdout=answers, stderr=log)
    report["stage"] = "compare"
    if sources() != meta["source_sha256"] or version(["git", "rev-parse", "HEAD"]) != revision:
        raise ValueError("source changed during run")
    if (digest(output / "input.txt") != report["wire_sha256"]
            or digest(output / "vectors.jsonl") != report["vectors_sha256"]):
        raise ValueError("input changed during run")
    report.update(compare(cases, output, meta))
    report["results_sha256"] = digest(output / "results.jsonl")
    if not report["mismatches"]:
        require_population(cases, report)
    report["stage"] = "complete"
    report["status"] = "fail" if report["mismatches"] else "pass"
    return int(bool(report["mismatches"]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True, help="new evidence directory")
    parser.add_argument("--seed", type=int, default=504)
    parser.add_argument("--timeout", type=int, default=300, help="seconds per subprocess")
    args = parser.parse_args()
    if not 0 <= args.seed < 2**64 or args.timeout <= 0:
        parser.error("expected a u64 seed and a positive timeout")
    out = args.output.resolve()
    try:
        out.mkdir(parents=True, exist_ok=False)
    except OSError as error:
        parser.error(str(error))
    report = {"status": "error", "stage": "startup"}
    try:
        code = run(out, args.seed, args.timeout, report)
    except subprocess.TimeoutExpired as error:
        report.update(status="timeout", error=str(error))
        code = 3
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        report["error"] = str(error)
        code = 2
    (out / "report.json").write_text(canonical(report))
    print(canonical(report), end="")
    return code


if __name__ == "__main__":
    sys.exit(main())
