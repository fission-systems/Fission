#!/usr/bin/env python3
"""Measure fission-solver against z3 on a corpus of recorded queries.

A corpus is a directory tree of files written by `FISSION_SOLVER_RECORD`
(see `crates/fission-solver/src/record.rs`): `.smt2` for a query the printer
could express, `.unsupported` for one it could not. Each `.smt2` file is
solved from scratch by both solvers, one process per file:

* fission-solver through `cargo run --release -p fission-solver --example
  solve_smt2` (pass the built binary with --runner);
* z3, an external process only (`--z3`), never linked.

  solver_corpus.py measure CORPUS --runner target/release/examples/solve_smt2 \\
      --z3 /path/to/z3 --timeout 60 --out results.jsonl
  solver_corpus.py summary results.jsonl

Every file is counted: unsupported queries, read errors, timeouts and
`unknown` answers are reported next to the solved ones, never dropped. Times
are each solver's own (fission's `solve_us`, z3's `:total-time`), so process
start-up is not in either; the wall limit is --timeout for both.

The first directory under CORPUS names a row's workload in the summary.
"""

from __future__ import annotations

import argparse
import json
import re
import statistics
import subprocess
import sys
import time
from pathlib import Path


def header(path: Path) -> dict[str, str]:
    """The `; key: value` lines a recorded file starts with."""
    fields: dict[str, str] = {}
    with path.open(encoding="utf-8", errors="replace") as handle:
        for line in handle:
            if not line.startswith("; "):
                break
            key, sep, value = line[2:].rstrip("\n").partition(": ")
            if sep:
                fields[key] = value
    return fields


def workload(corpus: Path, path: Path) -> str:
    parts = path.relative_to(corpus).parts
    return parts[0] if len(parts) > 1 else "."


def run_fission(runner: str, path: Path, timeout: float) -> dict:
    started = time.monotonic()
    try:
        done = subprocess.run(
            [runner, str(path)], capture_output=True, text=True, timeout=timeout
        )
    except subprocess.TimeoutExpired:
        return {"verdict": "timeout", "seconds": timeout}
    wall = time.monotonic() - started
    line = done.stdout.strip().splitlines()[-1] if done.stdout.strip() else ""
    if done.returncode != 0 or not line:
        return {"verdict": "crash", "seconds": wall, "reason": done.stderr[-2000:]}
    row = json.loads(line)
    row["seconds"] = row.get("solve_us", 0) / 1e6
    return row


RATIO_FLOOR = 0.05

Z3_TIME = re.compile(r":total-time\s+([0-9.]+)")


def run_z3(z3: str, path: Path, timeout: float) -> dict:
    started = time.monotonic()
    try:
        done = subprocess.run(
            [z3, "-st", f"-T:{int(timeout)}", str(path)],
            capture_output=True,
            text=True,
            timeout=timeout + 10,
        )
    except subprocess.TimeoutExpired:
        return {"verdict": "timeout", "seconds": timeout}
    wall = time.monotonic() - started
    first = done.stdout.strip().splitlines()[0] if done.stdout.strip() else ""
    verdict = first if done.returncode == 0 and first in ("sat", "unsat", "unknown") else "error"
    if first == "timeout":
        verdict = "timeout"
    found = Z3_TIME.search(done.stdout)
    seconds = float(found.group(1)) if found else wall
    row = {"verdict": verdict, "seconds": seconds}
    if verdict == "error":
        row["reason"] = (done.stdout + done.stderr)[-2000:]
    return row


def validate_model(z3: str, path: Path, model: dict, timeout: float) -> str:
    """Check a complete scalar witness, not literal equality with Z3's model."""
    if not model.get("model_complete"):
        return "unavailable"
    # Parser accepts non-incremental scripts only. Preserve the original
    # assertions and pin values before its unique check-sat.
    source = path.read_text(encoding="utf-8")
    # Limit this simple splice to an unambiguous standalone command.
    matches = list(re.finditer(r"(?m)^\s*\(check-sat\)\s*$", source))
    if len(matches) != 1:
        return "unavailable"
    pos = matches[0].start()
    source = source[:pos] + "\n" + "\n".join(model["model_pins"]) + "\n(check-sat)\n"
    try:
        done = subprocess.run([z3, "-in"], input=source, capture_output=True,
                              text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return "timeout"
    lines = done.stdout.strip().splitlines()
    if done.returncode or len(lines) != 1 or lines[0] not in ("sat", "unsat", "unknown"):
        return "error"
    return lines[0]


def measure(args: argparse.Namespace) -> int:
    corpus = Path(args.corpus)
    files = sorted(p for p in corpus.rglob("*") if p.suffix in (".smt2", ".unsupported"))
    if args.limit_per_workload is not None:
        counts: dict[str, int] = {}
        selected = []
        for path in files:
            name = workload(corpus, path)
            if counts.get(name, 0) < args.limit_per_workload:
                selected.append(path)
                counts[name] = counts.get(name, 0) + 1
        print(f"Deterministic bounded sample: {len(selected)}/{len(files)} files", file=sys.stderr)
        files = selected
    with open(args.out, "w", encoding="utf-8") as out:
        for index, path in enumerate(files):
            meta = header(path)
            row = {
                "file": str(path.relative_to(corpus)),
                "workload": workload(corpus, path),
                "recorded": meta,
            }
            if path.suffix == ".unsupported":
                row["kind"] = "unsupported"
            else:
                row["kind"] = "query"
                source = path.read_text(encoding="utf-8", errors="replace")
                status = re.search(r"(?m)^\s*\(set-info\s+:status\s+(sat|unsat|unknown)\s*\)", source)
                if status:
                    row["expected_status"] = status.group(1)
                row["fission"] = run_fission(args.runner, path, args.timeout)
                if args.z3:
                    row["z3"] = run_z3(args.z3, path, args.timeout)
                    if row["fission"]["verdict"] == "sat":
                        row["model_validation"] = validate_model(args.z3, path, row["fission"], args.timeout)
            out.write(json.dumps(row) + "\n")
            out.flush()
            if (index + 1) % 50 == 0:
                print(f"{index + 1}/{len(files)}", file=sys.stderr)
    return 0


def quantiles(values: list[float]) -> str:
    if not values:
        return "n=0"
    values = sorted(values)
    p90 = values[min(len(values) - 1, int(len(values) * 0.9))]
    return (
        f"n={len(values)} total={sum(values):.3f}s median={statistics.median(values) * 1e3:.2f}ms "
        f"p90={p90 * 1e3:.2f}ms max={values[-1] * 1e3:.2f}ms"
    )


def summary(args: argparse.Namespace) -> int:
    rows = [json.loads(line) for line in open(args.results, encoding="utf-8")]
    by_workload: dict[str, list[dict]] = {}
    for row in rows:
        by_workload.setdefault(row["workload"], []).append(row)
    for name, group in sorted(by_workload.items()) + [("ALL", rows)]:
        queries = [r for r in group if r["kind"] == "query"]
        unsupported = [r for r in group if r["kind"] == "unsupported"]
        print(f"== {name}: {len(group)} recorded, {len(queries)} printable, {len(unsupported)} unsupported")
        recorded = {}
        for r in group:
            verdict = r["recorded"].get("verdict", "?")
            recorded[verdict] = recorded.get(verdict, 0) + 1
        print(f"   recorded verdicts (in process): {dict(sorted(recorded.items()))}")
        in_process = [int(r["recorded"].get("elapsed-us", 0)) / 1e6 for r in group]
        print(f"   in-process time: {quantiles(in_process)}")
        for solver in ("fission", "z3"):
            verdicts: dict[str, int] = {}
            for r in queries:
                if solver in r:
                    v = r[solver]["verdict"]
                    verdicts[v] = verdicts.get(v, 0) + 1
            if verdicts:
                print(f"   {solver} from scratch: {dict(sorted(verdicts.items()))}")
        both = [
            r for r in queries
            if r.get("fission", {}).get("verdict") in ("sat", "unsat")
            and r.get("z3", {}).get("verdict") in ("sat", "unsat")
        ]
        disagree = [r for r in both if r["fission"]["verdict"] != r["z3"]["verdict"]]
        status_mismatch = [
            r for r in queries
            if r["recorded"].get("verdict") in ("sat", "unsat")
            and r["recorded"].get("oracle") == "false"
            and r.get("fission", {}).get("verdict") in ("sat", "unsat")
            and r["fission"]["verdict"] != r["recorded"]["verdict"]
        ]
        print(f"   decided by both: {len(both)}, disagreements: {len(disagree)}, "
              f"recorded-vs-fresh mismatches: {len(status_mismatch)}")
        for r in disagree[:10]:
            print(f"     DISAGREE {r['file']}: fission {r['fission']['verdict']} z3 {r['z3']['verdict']}")
        models = {}
        for row in queries:
            if "model_validation" in row:
                outcome = row["model_validation"]
                models[outcome] = models.get(outcome, 0) + 1
        if models:
            print(f"   pinned scalar model validation: {dict(sorted(models.items()))}")
        expected = [r for r in queries if r.get("expected_status", r.get("fission", {}).get("status")) in ("sat", "unsat")]
        if expected:
            matches = sum(r.get("expected_status", r["fission"].get("status")) == r["fission"]["verdict"] for r in expected)
            print(f"   SMT-LIB status match: {matches}/{len(expected)}")
        if both:
            fission_t = [r["fission"]["seconds"] for r in both]
            z3_t = [r["z3"]["seconds"] for r in both]
            print(f"   fission (decided by both): {quantiles(fission_t)}")
            print(f"   z3      (decided by both): {quantiles(z3_t)}")
            # z3's `:total-time` has a resolution of 10 ms, so a ratio is
            # only read where both solvers took at least RATIO_FLOOR.
            pairs = [(f, z) for f, z in zip(fission_t, z3_t) if min(f, z) >= RATIO_FLOOR]
            if pairs:
                ratios = sorted(f / z for f, z in pairs)
                geo = statistics.geometric_mean(ratios)
                print(f"   fission/z3 where both >= {RATIO_FLOOR * 1e3:.0f}ms: n={len(ratios)} "
                      f"geomean={geo:.2f}x median={statistics.median(ratios):.2f}x "
                      f"max={ratios[-1]:.2f}x")
            for floor in (0.01, 0.1, 1.0):
                tail = [(f, z) for f, z in zip(fission_t, z3_t) if f >= floor]
                if tail:
                    print(f"   fission >= {floor * 1e3:g}ms: {len(tail)} queries, "
                          f"fission {sum(f for f, _ in tail):.2f}s, z3 {sum(z for _, z in tail):.2f}s")
            slow = sorted(both, key=lambda r: r["fission"]["seconds"], reverse=True)[:5]
            for r in slow:
                print(f"     slowest {r['file']}: fission {r['fission']['seconds'] * 1e3:.1f}ms "
                      f"z3 {r['z3']['seconds'] * 1e3:.1f}ms aig={r['fission'].get('aig_nodes')} "
                      f"conflicts={r['fission'].get('conflicts')}")
        unresolved = [
            r for r in queries
            if r.get("fission", {}).get("verdict") not in ("sat", "unsat")
        ]
        for r in unresolved[:10]:
            print(f"     fission {r['fission']['verdict']} {r['file']}: "
                  f"z3 {r.get('z3', {}).get('verdict')} {str(r['fission'].get('reason', ''))[:160]}")
        reasons: dict[str, int] = {}
        for r in unsupported:
            reason = r["recorded"].get("unsupported", "?")
            reason = re.sub(r"\d+", "N", reason)[:120]
            reasons[reason] = reasons.get(reason, 0) + 1
        for reason, count in sorted(reasons.items(), key=lambda kv: -kv[1])[:8]:
            print(f"     unsupported x{count}: {reason}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    m = sub.add_parser("measure", help="solve every recorded query with both solvers")
    m.add_argument("corpus")
    m.add_argument("--runner", required=True, help="the built solve_smt2 example")
    m.add_argument("--z3", help="a z3 binary (optional)")
    m.add_argument("--timeout", type=float, default=60.0, help="seconds per file and solver")
    m.add_argument("--out", required=True)
    m.add_argument("--limit-per-workload", type=int, help="deterministic first N files per first subdirectory")
    s = sub.add_parser("summary", help="summarise a results file")
    s.add_argument("results")
    args = parser.parse_args()
    return measure(args) if args.command == "measure" else summary(args)


if __name__ == "__main__":
    sys.exit(main())
