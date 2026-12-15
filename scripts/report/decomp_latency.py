#!/usr/bin/env python3
"""Per-function latency, phase time and pass time from `decomp --benchmark` output.

Reads the JSON that `fission_cli decomp <bin> --all --benchmark` writes
(`{"_meta": {...}, "functions": [...]}`) and prints a Markdown report:

- run totals from `_meta`: functions, wall and CPU seconds, effective
  parallelism, failures;
- per-function `decomp_sec`: mean, P50/P95/P99 (nearest rank) and max;
- the disjoint phases from each function's `preview_build_stats` (`build`,
  `structuring`, `normalize`, `render`; the raw durations nest:
  `build_duration_ms` contains structuring and normalize), summed and at P95;
- the normalize passes that took the most time, summed over functions (pass
  times nest: a stage pass includes the passes it runs).

With `--before OLD.json` it compares two runs. Latency percentiles are taken
over the functions both runs decompiled (matched by address), so a run that
dropped its slowest functions does not look faster. Functions only one run
has are counted and listed by number, not hidden.

`--time-log FILE` adds peak RSS from `/usr/bin/time -v` (GNU) or
`/usr/bin/time -l` (BSD/macOS) output captured for the same run.

This is a measurement tool, not a verdict: wall time depends on the machine
and its load. See docs/PERFORMANCE_BASELINE.md for how to take numbers worth
comparing.

    decomp_latency.py after.json
    decomp_latency.py after.json --before before.json --time-log after.time
    decomp_latency.py after.json --json-out summary.json
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from pathlib import Path

PHASES = ("build", "structuring", "normalize", "render")
TOP_PASSES = 15


def load_run(path: Path) -> dict:
    data = json.loads(path.read_text())
    if isinstance(data, list):  # `--json` without `--benchmark`: no timings
        raise ValueError(f"{path}: no benchmark envelope; rerun with --benchmark")
    if "functions" not in data or "_meta" not in data:
        raise ValueError(f"{path}: expected {{'_meta': ..., 'functions': [...]}}")
    return data


def percentile(values: list[float], q: float) -> float | None:
    """Nearest-rank percentile: the smallest value with at least q% at or below it."""
    if not values:
        return None
    ordered = sorted(values)
    rank = max(1, math.ceil(q / 100.0 * len(ordered)))
    return ordered[rank - 1]


def failed(record: dict) -> bool:
    return "error" in record or record.get("fallback") == "assembly"


def phase_ms(stats: dict) -> dict[str, int]:
    build = int(stats.get("build_duration_ms", 0))
    normalize = int(stats.get("normalize_duration_ms", 0))
    structuring = int(stats.get("structuring_duration_ms", 0))
    render = int(stats.get("render_duration_ms", 0))
    return {
        "build": max(0, build - normalize - structuring),
        "structuring": structuring,
        "normalize": normalize,
        "render": render,
    }


def peak_rss_kb(text: str) -> int | None:
    """Peak RSS in KiB from GNU `time -v` (kbytes) or BSD `time -l` (bytes)."""
    gnu = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", text)
    if gnu:
        return int(gnu.group(1))
    bsd = re.search(r"^\s*(\d+)\s+maximum resident set size", text, re.M)
    if bsd:
        return int(bsd.group(1)) // 1024
    return None


def summarize(run: dict, only: set[str] | None = None) -> dict:
    meta = run["_meta"]
    functions = run["functions"]
    picked = [f for f in functions if only is None or f.get("address") in only]
    secs = [float(f["decomp_sec"]) for f in picked if "decomp_sec" in f]
    phases = {name: [] for name in PHASES}
    passes: dict[str, dict] = {}
    for record in picked:
        stats = record.get("preview_build_stats")
        if not isinstance(stats, dict):
            continue
        for name, value in phase_ms(stats).items():
            phases[name].append(value)
        for name, agg in (stats.get("pass_metrics") or {}).items():
            row = passes.setdefault(name, {"total_ms": 0.0, "invocations": 0, "changed": 0})
            row["total_ms"] += float(agg.get("total_time_ms", 0.0))
            row["invocations"] += int(agg.get("total_invocations", 0))
            row["changed"] += int(agg.get("changed_count", 0))
    return {
        "functions": len(picked),
        "failures": sum(1 for f in picked if failed(f)),
        "wall_clock_sec": meta.get("wall_clock_sec"),
        "cpu_total_sec": meta.get("cpu_total_sec"),
        "effective_parallelism": meta.get("effective_parallelism"),
        "worker_count": meta.get("worker_count"),
        "decomp_sec": {
            "total": sum(secs),
            "mean": sum(secs) / len(secs) if secs else None,
            "p50": percentile(secs, 50),
            "p95": percentile(secs, 95),
            "p99": percentile(secs, 99),
            "max": max(secs) if secs else None,
        },
        "phase_ms": {
            name: {"total": sum(values), "p95": percentile(values, 95)}
            for name, values in phases.items()
        },
        "passes": dict(
            sorted(passes.items(), key=lambda item: (-item[1]["total_ms"], item[0]))
        ),
    }


def fmt(value, digits: int = 3) -> str:
    if value is None:
        return "n/a"
    if isinstance(value, float):
        return f"{value:.{digits}f}"
    return str(value)


def change(before, after) -> str:
    if before in (None, 0) or after is None:
        return "n/a"
    return f"{(after - before) / before * 100:+.1f}%"


def report(after: dict, before: dict | None, extra: dict) -> str:
    out = []
    cols = ["metric", "after"] if before is None else ["metric", "before", "after", "change"]
    out.append("| " + " | ".join(cols) + " |")
    out.append("|" + "---|" * len(cols))

    def row(label, get, digits=3):
        a = get(after)
        if before is None:
            out.append(f"| {label} | {fmt(a, digits)} |")
        else:
            b = get(before)
            out.append(f"| {label} | {fmt(b, digits)} | {fmt(a, digits)} | {change(b, a)} |")

    row("functions", lambda s: s["functions"])
    row("failures", lambda s: s["failures"])
    row("wall clock (s, whole run)", lambda s: s["wall_clock_sec"])
    row("CPU (s, whole run)", lambda s: s["cpu_total_sec"])
    row("effective parallelism", lambda s: s["effective_parallelism"], 2)
    for key in ("total", "mean", "p50", "p95", "p99", "max"):
        row(f"decomp_sec {key}", lambda s, k=key: s["decomp_sec"][k], 4)
    for name in PHASES:
        row(f"{name} ms total", lambda s, n=name: s["phase_ms"][n]["total"])
        row(f"{name} ms p95", lambda s, n=name: s["phase_ms"][n]["p95"])
    if "peak_rss_kb" in extra:
        row("peak RSS (KiB)", lambda s: s.get("peak_rss_kb"))

    out.append("")
    out.append(
        f"Top {TOP_PASSES} normalize passes by summed time (after). Pass times nest: "
        "a stage pass such as `merge` includes the passes it runs, so do not add rows up."
    )
    out.append("")
    out.append("| pass | total ms | runs | changed |")
    out.append("|---|---|---|---|")
    for name, agg in list(after["passes"].items())[:TOP_PASSES]:
        out.append(
            f"| {name} | {agg['total_ms']:.3f} | {agg['invocations']} | {agg['changed']} |"
        )
    for note in extra.get("notes", []):
        out.append("")
        out.append(note)
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("after", type=Path, help="decomp --all --benchmark JSON")
    parser.add_argument("--before", type=Path, help="an earlier run to compare against")
    parser.add_argument("--time-log", type=Path, help="/usr/bin/time -v or -l output of `after`")
    parser.add_argument("--before-time-log", type=Path, help="the same for --before")
    parser.add_argument("--json-out", type=Path, help="also write the summary as JSON")
    args = parser.parse_args(argv)

    try:
        after_run = load_run(args.after)
        before_run = load_run(args.before) if args.before else None
    except (OSError, ValueError) as err:
        print(err, file=sys.stderr)
        return 2

    notes = []
    only = None
    if before_run is not None:
        a = {f.get("address") for f in after_run["functions"]}
        b = {f.get("address") for f in before_run["functions"]}
        only = a & b
        if a != b:
            notes.append(
                f"Function sets differ: {len(a - b)} only after, {len(b - a)} only before. "
                f"Per-function rows cover the {len(only)} both runs have; "
                "whole-run wall/CPU cover everything each run did."
            )
    after = summarize(after_run, only)
    before = summarize(before_run, only) if before_run is not None else None

    extra: dict = {"notes": notes}
    for summary, log in ((after, args.time_log), (before, args.before_time_log)):
        if summary is not None and log is not None:
            rss = peak_rss_kb(log.read_text())
            if rss is None:
                print(f"{log}: no peak RSS line found", file=sys.stderr)
                return 2
            summary["peak_rss_kb"] = rss
            extra["peak_rss_kb"] = True

    sys.stdout.write(report(after, before, extra))
    if args.json_out:
        args.json_out.write_text(
            json.dumps({"after": after, "before": before, "notes": notes}, indent=2) + "\n"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
