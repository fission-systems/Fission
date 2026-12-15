#!/usr/bin/env python3
"""Paired cold-process solver measurements, with Mac/Linux peak RSS.

Run each solver on exactly the same unmodified SMT-LIB input. One process at a
time, alternating order each iteration; timeouts kill only the spawned process
group. AIG counters are Fission-specific and not equated with Z3 SAT variables.
"""
import argparse
import collections
import hashlib
import json
import os
import platform
import re
import signal
import statistics
import subprocess
import time
from pathlib import Path


def run(argv, timeout):
    mac = platform.system() == "Darwin"
    timing = ["/usr/bin/time", "-l" if mac else "-v"]
    start = time.monotonic_ns()
    proc = subprocess.Popen(timing + argv, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, start_new_session=True)
    try:
        out, err = proc.communicate(timeout=timeout)
        timed_out = False
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        out, err = proc.communicate()
        timed_out = True
    row = {"wall_ms": (time.monotonic_ns() - start) / 1e6,
           "exit": proc.returncode, "timed_out": timed_out}
    if mac:
        rss = re.search(r"(\d+)\s+maximum resident set size", err)
        cpu = re.search(r"([0-9.]+) user\s+([0-9.]+) sys", err)
        if rss:
            row["rss_bytes"] = int(rss[1])
        if cpu:
            row["cpu_ms"] = 1000 * (float(cpu[1]) + float(cpu[2]))
    else:
        rss = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", err)
        user = re.search(r"User time \(seconds\):\s*([0-9.]+)", err)
        sys = re.search(r"System time \(seconds\):\s*([0-9.]+)", err)
        if rss:
            row["rss_bytes"] = int(rss[1]) * 1024
        if user and sys:
            row["cpu_ms"] = 1000 * (float(user[1]) + float(sys[1]))
    if timed_out:
        row["verdict"] = "timeout"
    return row, out, err


def measure(args):
    root = Path(args.corpus)
    paths = sorted(root.rglob("*.smt2"))
    manifest_path = root / "manifest.json"
    manifest = {row["file"]: row for row in json.loads(manifest_path.read_text())} if manifest_path.is_file() else {}
    if not paths:
        raise SystemExit("no SMT-LIB input files")
    with open(args.out, "w") as handle:
        for repeat in range(args.repeat):
            for path in paths:
                data = path.read_bytes()
                status = re.search(rb"\(set-info\s+:status\s+(sat|unsat|unknown)\s*\)", data)
                row = {"file": str(path.relative_to(root)), "repeat": repeat,
                       "sha256": hashlib.sha256(data).hexdigest(),
                       "expected": status[1].decode() if status else None}
                if row["file"] in manifest:
                    info = manifest[row["file"]]
                    if info["sha256"] != row["sha256"]:
                        raise ValueError(f"manifest digest mismatch: {row['file']}")
                    if row["expected"] is None and info["status"] in ("sat", "unsat", "unknown"):
                        row["expected"] = info["status"]
                    row["source"] = info["source"]
                order = ["fission", "z3"] if repeat % 2 == 0 else ["z3", "fission"]
                for solver in order:
                    argv = [args.runner, str(path)] if solver == "fission" else [
                        args.z3, "-st", f"-t:{max(1, int(args.timeout * 900))}", str(path)]
                    result, out, err = run(argv, args.timeout)
                    if not result["timed_out"]:
                        if solver == "fission":
                            try:
                                report = json.loads(out.strip().splitlines()[-1])
                                result.update({k: v for k, v in report.items()
                                               if k not in ("file", "model_pins")})
                                if result["exit"]:
                                    result["verdict"] = "error"
                            except (IndexError, ValueError):
                                result.update(verdict="error", reason=err[-500:])
                        else:
                            verdict = next((s for s in out.splitlines()
                                            if s in ("sat", "unsat", "unknown")), None)
                            result["verdict"] = verdict if result["exit"] == 0 and verdict else "error"
                            result["stats"] = dict(re.findall(r":([\w.-]+)\s+([0-9.]+)", out))
                            for field, keys in (("conflicts", ("sat-conflicts", "conflicts")),
                                                ("sat_vars", ("sat-mk-var", "mk-var"))):
                                for key in keys:
                                    if key in result["stats"]:
                                        result[field] = int(float(result["stats"][key]))
                                        break
                            if result["verdict"] == "error":
                                result["reason"] = (out + err)[-500:]
                    row[solver] = result
                handle.write(json.dumps(row) + "\n")
                handle.flush()


def summarize(args):
    rows = [json.loads(line) for line in Path(args.results).read_text().splitlines()]
    groups = collections.defaultdict(list)
    for row in rows:
        groups[row["file"].split("/")[0]].append(row)
    groups["ALL"] = rows
    for name, group in sorted(groups.items()):
        print(name, "queries", len({r["file"] for r in group}), "trials", len(group))
        for solver in ("fission", "z3"):
            counts = collections.Counter(r[solver]["verdict"] for r in group)
            decided = [r[solver] for r in group if r[solver]["verdict"] in ("sat", "unsat")]
            print(" ", solver, dict(sorted(counts.items())),
                  "decisions_per_wall_second", round(len(decided) / (sum(r[solver]["wall_ms"] for r in group)/1000), 2))
            for field in ("wall_ms", "cpu_ms", "rss_bytes", "solve_us", "lowering_ns", "analysis_ns", "aig_nodes", "sat_vars", "conflicts"):
                values = [r[field] for r in decided if field in r]
                if values:
                    print("   ", field, "median", round(statistics.median(values), 2), "max", max(values))
        pairs = [r for r in group if all(r[s]["verdict"] in ("sat", "unsat") for s in ("fission", "z3"))]
        print("  paired decisions", len(pairs), "disagreements", sum(r["fission"]["verdict"] != r["z3"]["verdict"] for r in pairs))
        if pairs:
            ratios = [r["fission"]["wall_ms"] / r["z3"]["wall_ms"] for r in pairs]
            print("  paired Fission/Z3 wall median", round(statistics.median(ratios), 3), "geomean", round(statistics.geometric_mean(ratios), 3))
        for solver in ("fission", "z3"):
            known = [r for r in group if r["expected"] in ("sat", "unsat")]
            wrong = [r for r in known if r[solver]["verdict"] in ("sat", "unsat") and r[solver]["verdict"] != r["expected"]]
            print("  ", solver, "known status matches", sum(r[solver]["verdict"] == r["expected"] for r in known), "/", len(known), "wrong", len(wrong))


def compare(args):
    paths = sorted(Path(args.corpus).rglob("*.smt2"))
    if not paths:
        raise SystemExit("no SMT-LIB input files")
    # Warm each binary once to exclude first-execution code-sign/cache costs.
    for binary in (args.baseline, args.candidate):
        run([binary, str(paths[0])], args.timeout)
    with open(args.out, "w") as handle:
        for i in range(args.repeat):
            for path in paths:
                row = {"file": str(path.relative_to(args.corpus)), "repeat": i,
                       "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
                order = ("baseline", "candidate") if i % 2 == 0 else ("candidate", "baseline")
                for mode in order:
                    binary = getattr(args, mode)
                    result, out, err = run([binary, str(path)], args.timeout)
                    if not result["timed_out"]:
                        try:
                            result.update(json.loads(out.strip().splitlines()[-1]))
                        except (IndexError, ValueError):
                            result.update(verdict="error", reason=err[-500:])
                        if result["exit"]:
                            result["verdict"] = "error"
                    result.pop("model_pins", None)
                    row[mode] = result
                keys = ("verdict", "conflicts", "aig_nodes", "analysis_reason_literals")
                row["counters_equal"] = (
                    row["baseline"]["verdict"] in ("sat", "unsat")
                    and all(k in row["baseline"] and k in row["candidate"]
                            and row["baseline"][k] == row["candidate"][k] for k in keys)
                )
                handle.write(json.dumps(row) + "\n")
                handle.flush()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    m = sub.add_parser("measure")
    m.add_argument("corpus")
    m.add_argument("--runner", required=True)
    m.add_argument("--z3", required=True)
    m.add_argument("--repeat", type=int, default=3)
    m.add_argument("--timeout", type=float, default=2)
    m.add_argument("--out", required=True)
    a = sub.add_parser("ab", help="interleave two Fission binaries on the same inputs")
    a.add_argument("corpus")
    a.add_argument("--baseline", required=True)
    a.add_argument("--candidate", required=True)
    a.add_argument("--repeat", type=int, default=5)
    a.add_argument("--timeout", type=float, default=3)
    a.add_argument("--out", required=True)
    s = sub.add_parser("summary")
    s.add_argument("results")
    args = parser.parse_args()
    if args.mode in ("measure", "ab"):
        if args.repeat < 1 or args.timeout <= 0:
            parser.error("repeat and timeout must be positive")
        (measure if args.mode == "measure" else compare)(args)
    else:
        summarize(args)


if __name__ == "__main__":
    main()
