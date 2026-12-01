#!/usr/bin/env python3
"""CI side of the FreshBench sweep (docs/BENCHMARK_FRESHBENCH.md).

The nightly sweep runs one shard per M1 build. Fast Gate's smoke runs one
binary through the same jobs when the sweep's definition changes. The
decompiling and scoring are `freshbench sweep run`, built at the commit
pinned in freshbench_corpus.py; this script fetches what a shard needs and
reads the results.

    freshbench_sweep.py builds                  JSON list of every M1 build, longest shard first
    freshbench_sweep.py archs [--build B]       JSON list of the architectures those builds are for
    freshbench_sweep.py arch --build B          the one architecture of build B
    freshbench_sweep.py fetch-sources --arch A [--build B [--only S]]
                                                the preprocessed sources every build of A shares
    freshbench_sweep.py fetch --data D --build B [--only S]
    freshbench_sweep.py smoke RUN               require every stage to have produced data
    freshbench_sweep.py score-cache-runs --branch B --exclude RUN < runs.json
                                                runs whose score cache a shard may restore, newest first
    freshbench_sweep.py report --freshbench F --input DIR [--baseline DIR] --out DIR

`report` fails on a missing shard or on a row that had output on the last
passing main sweep and has none now; score deltas never fail it.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

import freshbench_corpus as corpus


def builds(entries: list[dict]) -> list[str]:
    return sorted({corpus.build_of(e) for e in entries if e["kind"] == "ground_truth"})


# Minutes each shard's job took in the nightly sweep run 46637838134
# (2026-12-01, every shard green). Only the order of the matrix reads them.
# Shards took 4.8-19.6 min; in name order the slowest builds (i686-gcc-O2/O3)
# started last and the run waited 70 min for them after the build job. A
# matrix starts its jobs in list order, so listing the longest first (LPT)
# lets the short ones fill in around them: simulated on these times with 12
# runners, 42.4 -> 35.9 min (the bound is 32.3, the sum over 12); with 7,
# 63.2 -> 56.8. The set of shards and what each one measures do not change.
# A build missing here goes first: its time is unknown.
SHARD_MINUTES = {
    "aarch64-clang-O0": 6.4, "aarch64-clang-O1": 8.1, "aarch64-clang-O2": 8.4,
    "aarch64-clang-O2-noinline": 6.5, "aarch64-clang-O3": 5.9, "aarch64-clang-Os": 9.0,
    "aarch64-gcc-O0": 10.6, "aarch64-gcc-O1": 7.8, "aarch64-gcc-O2": 14.9,
    "aarch64-gcc-O2-noinline": 5.3, "aarch64-gcc-O3": 19.6, "aarch64-gcc-Os": 5.1,
    "armv7-clang-O0": 7.6, "armv7-clang-O1": 6.0, "armv7-clang-O2": 5.8,
    "armv7-clang-O2-noinline": 4.9, "armv7-clang-O3": 6.1, "armv7-clang-Os": 5.5,
    "armv7-gcc-O0": 7.6, "armv7-gcc-O1": 5.0, "armv7-gcc-O2": 6.3, "armv7-gcc-O2-noinline": 5.6,
    "armv7-gcc-O3": 9.0, "armv7-gcc-Os": 11.3, "clang-O0": 8.3, "clang-O1": 7.0, "clang-O2": 6.4,
    "clang-O2-noinline": 6.5, "clang-O3": 7.2, "clang-Os": 7.2, "gcc-O0": 6.6, "gcc-O1": 7.1,
    "gcc-O2": 11.4, "gcc-O2-noinline": 5.8, "gcc-O3": 12.5, "gcc-Os": 5.0, "i686-clang-O0": 5.2,
    "i686-clang-O1": 5.6, "i686-clang-O2": 6.4, "i686-clang-O2-noinline": 4.8,
    "i686-clang-O3": 6.7, "i686-clang-Os": 5.6, "i686-gcc-O0": 9.2, "i686-gcc-O1": 10.2,
    "i686-gcc-O2": 13.1, "i686-gcc-O2-noinline": 14.0, "i686-gcc-O3": 17.4, "i686-gcc-Os": 10.5,
}


def shard_order(names: list[str]) -> list[str]:
    """Longest measured shard first; unmeasured ones before all of them; name breaks ties."""
    return sorted(names, key=lambda b: (-SHARD_MINUTES.get(b, float("inf")), b))


def arch_of(entries: list[dict], build: str) -> str:
    found = {e["arch"] for e in entries if e["kind"] == "ground_truth" and corpus.build_of(e) == build}
    if len(found) != 1:
        raise SystemExit(f"build {build!r} has {len(found)} architectures in the manifest, expected one")
    return found.pop()


def archs(entries: list[dict], build: str | None) -> list[str]:
    if build:
        return [arch_of(entries, build)]
    return sorted({e["arch"] for e in entries if e["kind"] == "ground_truth"})


def source_files(entries: list[dict], arch: str, build: str | None, only: str | None) -> list[dict]:
    """The sources a shard of `arch` reads. Every build of an architecture
    reads the same ones (88% of a shard's files), so one job per architecture
    fetches them for all its shards instead of each shard asking the dataset
    for them again. With `build`, only what that one shard can select."""
    if build:
        units = units_for(entries, build, only)
    else:
        units = {(corpus.build_of(e), e["project"]) for e in entries
                 if e["kind"] == "ground_truth" and e["arch"] == arch}
    return [e for e in corpus.scoring_files(entries, units) if e["kind"] == "source" and e["arch"] == arch]


def units_for(entries: list[dict], build: str, only: str | None) -> set[tuple[str, str]]:
    """The build's (build, project) units that `sweep run --builds build --only
    only` can select: `only` is a substring of `<build>/<project>/<binary>`,
    so a unit is needed when the substring could fall inside it."""
    chosen = set()
    for entry in entries:
        if entry["kind"] != "ground_truth" or corpus.build_of(entry) != build:
            continue
        unit = f"{build}/{entry['project']}"
        if only is None or only in unit or only.startswith(unit + "/") or "/" not in only:
            chosen.add((build, entry["project"]))
    return chosen


# The events a run of the nightly workflow can only have when someone with
# write access started it, on this repository's own code. A pull request,
# from a fork above all, can name its branch `main` and upload an artifact
# with the score cache's name; restored, its scores would stand for every row
# whose key they claim, and the carried file would keep them.
TRUSTED_SWEEP_EVENTS = ("schedule", "workflow_dispatch")


def score_cache_runs(runs: list[dict], branch: str, exclude: int) -> list[int]:
    """Runs of the nightly sweep workflow (a `workflow_runs` list from the
    REST API) a shard may take its score cache from, newest first: finished,
    on `branch`, started by a trusted event, built from this repository and
    not a fork, and not the run asking."""
    ok = [r for r in runs
          if r.get("status") == "completed"
          and r.get("head_branch") == branch
          and r.get("event") in TRUSTED_SWEEP_EVENTS
          and r.get("id") != exclude
          and (r.get("head_repository") or {}).get("id") is not None
          and (r.get("head_repository") or {}).get("id") == (r.get("repository") or {}).get("id")]
    return [r["id"] for r in sorted(ok, key=lambda r: r["created_at"], reverse=True)]


def smoke(report: dict) -> list[str]:
    """Reasons a smoke run did not exercise every stage: decompiled functions,
    GED against a source CFG, a type score, and no failed tool call. A broken
    scorer shows up as rows with no scores, not as an error."""
    overall, timing = report["overall"], report["timing"]
    problems = []
    if not overall["rows"]:
        problems.append("no rows")
    if not overall["scored"]:
        problems.append("no row scored for GED")
    if not overall["types_perfect"]:
        problems.append("no row got a perfect type score")
    if timing["failed_calls"]:
        problems.append(f"{timing['failed_calls']} failed tool calls")
    return problems


def table(reports: dict[str, dict]) -> str:
    lines = ["| build | rows | perfect | distance | scored | types perfect | failed calls | CPU s |",
             "|---|---:|---:|---:|---:|---:|---:|---:|"]
    for build, r in sorted(reports.items()):
        o, t = r["overall"], r["timing"]
        lines.append(f"| {build} | {o['rows']} | {o['perfect']} | {o['distance']:g} | {o['scored']} | "
                     f"{o['types_perfect']} | {t['failed_calls']} | {t['decompile_cpu_s']:.0f} |")
    total = {k: sum(r["overall"][k] for r in reports.values()) for k in ("rows", "perfect", "scored", "types_perfect")}
    distance = sum(r["overall"]["distance"] for r in reports.values())
    failed = sum(r["timing"]["failed_calls"] for r in reports.values())
    cpu = sum(r["timing"]["decompile_cpu_s"] for r in reports.values())
    lines.append(f"| **all** | {total['rows']} | {total['perfect']} | {distance:g} | {total['scored']} | "
                 f"{total['types_perfect']} | {failed} | {cpu:.0f} |")
    return "\n".join(lines) + "\n"


def run_json(freshbench: Path, *args: str) -> dict:
    out = subprocess.run([str(freshbench), *args, "--json"], check=True, capture_output=True, text=True,
                         env=corpus.telemetry_free_env()).stdout
    return json.loads(out)


def report(args) -> int:
    expected = builds(corpus.manifest(args.data))
    runs = {p.name: p for p in sorted(args.input.iterdir()) if (p / "meta.json").exists()}
    reports = {name: run_json(args.freshbench, "sweep", "report", str(path)) for name, path in runs.items()}
    missing = [b for b in expected if b not in runs]
    args.out.mkdir(parents=True, exist_ok=True)
    text = "### FreshBench M1 sweep\n\n" + table(reports)
    if missing:
        text += f"\n**Missing shards:** {', '.join(missing)}\n"
    diffs = {}
    if args.baseline and args.baseline.is_dir():
        for name, path in runs.items():
            base = args.baseline / name
            if (base / "meta.json").exists():
                try:
                    diffs[name] = run_json(args.freshbench, "sweep", "diff", str(base), str(path))
                except subprocess.CalledProcessError as err:
                    # Different scorer: no comparison, said so instead.
                    diffs[name] = {"error": (err.stderr or "").strip()[:500]}
        changed = {n: d for n, d in diffs.items() if "error" not in d}
        if changed:
            text += ("\n### Against the last passing main sweep\n\n"
                     "| build | changed outputs | perfect gained | perfect lost | distance delta |\n"
                     "|---|---:|---:|---:|---:|\n")
            for name, d in sorted(changed.items()):
                text += (f"| {name} | {d['changed_outputs']} | {d['perfect_gained']} | {d['perfect_lost']} | "
                         f"{d['distance_delta']:+g} |\n")
        refused = sorted(n for n, d in diffs.items() if "error" in d)
        if refused:
            text += f"\nNot compared (different scorer or function set): {', '.join(refused)}\n"
        lost = {n: d["lost_output"] for n, d in changed.items() if d["lost_output"]}
        if lost:
            text += "\n**Rows that had output on the baseline and lost it:** " + ", ".join(
                f"{n} ({count})" for n, count in sorted(lost.items())) + "\n"
    else:
        text += "\nNo baseline sweep to compare with.\n"
    lost_total = sum(d.get("lost_output", 0) for d in diffs.values() if "error" not in d)
    lost_builds = sorted(n for n, d in diffs.items() if "error" not in d and d.get("lost_output"))
    baseline_commit = ""
    for name in lost_builds:
        meta = args.baseline / name / "meta.json"
        if meta.exists():
            baseline_commit = json.loads(meta.read_text()).get("git", {}).get("commit", "")
            break
    if os.environ.get("GITHUB_OUTPUT"):
        # For the nightly's bisect: which build lost rows, and since when.
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            out.write(f"lost={lost_total}\nlost_build={lost_builds[0] if lost_builds else ''}\n"
                      f"baseline_commit={baseline_commit}\n")
    (args.out / "summary.json").write_text(json.dumps({"reports": reports, "diffs": diffs, "missing": missing,
                                                       "lost_output": lost_total}, indent=2) + "\n")
    (args.out / "summary.md").write_text(text)
    print(text)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
            out.write(text)
    # Blocking: a missing shard, or a row that had output on the last passing
    # main sweep and has none now. Score deltas are reported, never blocking.
    return 1 if missing or lost_total else 0


def fetch_or_annotate(files: list[dict], data: Path) -> None:
    """`corpus.fetch_all`, and a download that cannot be completed ends the
    step with a GitHub error annotation naming what failed, ahead of anything
    that would later look like a missing result."""
    try:
        corpus.fetch_all(files, data)
    except SystemExit as err:
        if os.environ.get("GITHUB_ACTIONS") and err.code not in (None, 0):
            print(f"::error title=FreshBench corpus fetch failed::{err.code}", flush=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--data", type=Path, default=Path(os.environ.get("RUNNER_TEMP", ".")) / "freshbench")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("builds")
    fetch = sub.add_parser("fetch")
    fetch.add_argument("--build", required=True)
    fetch.add_argument("--only")
    arch_list = sub.add_parser("archs")
    arch_list.add_argument("--build")
    arch_one = sub.add_parser("arch")
    arch_one.add_argument("--build", required=True)
    sources = sub.add_parser("fetch-sources")
    sources.add_argument("--arch", required=True)
    sources.add_argument("--build")
    sources.add_argument("--only")
    check = sub.add_parser("smoke")
    check.add_argument("run", type=Path)
    check.add_argument("--freshbench", type=Path, required=True)
    cache_runs = sub.add_parser("score-cache-runs")
    cache_runs.add_argument("--branch", required=True)
    cache_runs.add_argument("--exclude", type=int, required=True)
    rep = sub.add_parser("report")
    rep.add_argument("--freshbench", type=Path, required=True)
    rep.add_argument("--input", type=Path, required=True)
    rep.add_argument("--baseline", type=Path)
    rep.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()

    if args.command == "builds":
        print(json.dumps(shard_order(builds(corpus.manifest(args.data)))))
        return 0
    if args.command == "archs":
        print(json.dumps(archs(corpus.manifest(args.data), args.build)))
        return 0
    if args.command == "arch":
        print(arch_of(corpus.manifest(args.data), args.build))
        return 0
    if args.command == "fetch-sources":
        files = source_files(corpus.manifest(args.data), args.arch, args.build, args.only)
        if not files:
            raise SystemExit(f"no sources for {args.arch} (build {args.build!r}, only {args.only!r})")
        fetch_or_annotate(files, args.data)
        print(f"{args.arch}: {len(files)} source files, {sum(f['size'] for f in files) / 1e6:.0f} MB", flush=True)
        return 0
    if args.command == "fetch":
        entries = corpus.manifest(args.data)
        units = units_for(entries, args.build, args.only)
        if not units:
            raise SystemExit(f"no units in build {args.build} for {args.only!r}")
        files = corpus.scoring_files(entries, units)
        fetch_or_annotate(files, args.data)
        print(f"{args.build}: {len(units)} units, {len(files)} files, "
              f"{sum(f['size'] for f in files) / 1e6:.0f} MB", flush=True)
        return 0
    if args.command == "score-cache-runs":
        for run in score_cache_runs(json.load(sys.stdin)["workflow_runs"], args.branch, args.exclude):
            print(run)
        return 0
    if args.command == "smoke":
        problems = smoke(run_json(args.freshbench, "sweep", "report", str(args.run)))
        if problems:
            raise SystemExit("smoke run did not exercise every sweep stage: " + "; ".join(problems))
        print("smoke: every stage produced data")
        return 0
    return report(args)


if __name__ == "__main__":
    sys.exit(main())
