# SPDX-License-Identifier: Apache-2.0
"""Semantic verification gate: `fission_cli verify` over checked-in fixtures.

`fission_cli verify` checks a decompiled function against the machine code it
came from: the concrete tier compares PreHIR with HIR on sampled inputs, the
ground-truth tier runs the machine code in Fission's emulator (sandboxed; the
host never executes the fixture) and compares the HIR's result, and the
symbolic tier asks Fission's solver whether PreHIR and HIR are equivalent.

This script runs it over the fixtures listed in the manifest and compares
every `diverged` result with the checked-in baseline:

  run       verify every function of every manifest fixture, write
            <out>/<slug>.verify.jsonl and <slug>.meta.json (the shape
            sentry_defects.py reads) and <slug>.stderr
  check     fail on a divergence missing from the baseline and on a baseline
            entry that no longer reproduces; print equivalent / diverged /
            inconclusive counts per tier (and to $GITHUB_STEP_SUMMARY)
  baseline  print baseline lines for the current divergences
  delta     per-function category changes between two result directories
            (a base run and a head run); --require-coverage rejects lost
            equivalence, without treating an unsupported tier as a divergence

Only `diverged` is a defect. `suspect` (the HIR runs a recovered prototype),
`unsupported`, `inconclusive`, `harness` and a decompile `error` are counted
and reported but never fail the gate, exactly as the Sentry defect reporter
treats them.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import json
import os
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
TIERS = ("concrete", "ground_truth", "symbolic")
# Every category `fission_cli verify` prints, in report order.
CATEGORIES = ("equivalent", "diverged", "suspect", "inconclusive", "unsupported", "harness", "error")
ADDRESS = re.compile(r"^0x[0-9a-f]{1,16}$")
TIER_ARGS = {"all", "concrete", "ground-truth", "symbolic"}


@dataclass(frozen=True)
class Fixture:
    binary: str  # repository-relative path
    arch: str
    tier: str = "all"
    runs: int | None = None  # ground-truth runs per function; None: the CLI's default

    @property
    def slug(self) -> str:
        return re.sub(r"[^A-Za-z0-9_.-]", "_", self.binary)


@dataclass(frozen=True)
class BaselineEntry:
    binary: str
    address: str
    tier: str
    note: str
    line: int


def read_manifest(path: Path) -> list[Fixture]:
    """`<repo-relative binary> <arch> [tier=<all|concrete|ground-truth|symbolic>] [runs=<n>]` per line."""
    fixtures = []
    seen = set()
    for number, raw in enumerate(path.read_text().splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        fields = line.split()
        if len(fields) < 2:
            raise ValueError(f"{path}:{number}: expected '<binary> <arch> [tier=...]'")
        options = dict(field.split("=", 1) for field in fields[2:] if "=" in field)
        unknown = set(options) - {"tier", "runs"} or {f for f in fields[2:] if "=" not in f}
        if unknown:
            raise ValueError(f"{path}:{number}: unknown option(s) {sorted(unknown)}")
        tier = options.get("tier", "all")
        if tier not in TIER_ARGS:
            raise ValueError(f"{path}:{number}: tier must be one of {sorted(TIER_ARGS)}")
        runs = options.get("runs")
        if runs is not None and (not runs.isdigit() or int(runs) < 1):
            raise ValueError(f"{path}:{number}: runs must be a positive integer")
        binary = fields[0]
        if binary.startswith("/") or ".." in Path(binary).parts:
            raise ValueError(f"{path}:{number}: fixtures are repository-relative paths")
        if binary in seen:
            raise ValueError(f"{path}:{number}: {binary} is listed twice")
        seen.add(binary)
        fixtures.append(Fixture(binary, fields[1], tier, int(runs) if runs else None))
    if not fixtures:
        raise ValueError(f"{path}: no fixtures")
    return fixtures


def read_baseline(path: Path) -> list[BaselineEntry]:
    """`<binary> <address> <tier> <note...>` per line; the note names the issue."""
    entries = []
    keys = set()
    for number, raw in enumerate(path.read_text().splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split(None, 3)
        if len(fields) < 4:
            raise ValueError(f"{path}:{number}: expected '<binary> <address> <tier> <#issue reason>'")
        binary, address, tier, note = fields
        if not ADDRESS.fullmatch(address):
            raise ValueError(f"{path}:{number}: address {address!r} is not lower-case 0x hex")
        if tier not in TIERS:
            raise ValueError(f"{path}:{number}: tier must be one of {TIERS}")
        if (binary, address, tier) in keys:
            raise ValueError(f"{path}:{number}: duplicate entry")
        keys.add((binary, address, tier))
        entries.append(BaselineEntry(binary, address, tier, note, number))
    return entries


def run_one(cli: Path, fixture: Fixture, out: Path, timeout: int, resource_root: Path | None = None) -> dict:
    binary = REPO_ROOT / fixture.binary
    if not binary.is_file():
        raise FileNotFoundError(f"manifest fixture {fixture.binary} does not exist")
    jsonl = out / f"{fixture.slug}.verify.jsonl"
    stderr = out / f"{fixture.slug}.stderr"
    # A base build in base-vs-head reads the base checkout's utils/.
    command = [str(cli)] + (["--resource-root", str(resource_root)] if resource_root else [])
    command += ["verify", str(binary), "--all", "--tier", fixture.tier, "--json"]
    if fixture.runs is not None:
        command += ["--runs", str(fixture.runs)]
    start = time.monotonic()
    with jsonl.open("wb") as stdout_file, stderr.open("wb") as stderr_file:
        proc = subprocess.run(
            command,
            stdout=stdout_file, stderr=stderr_file, timeout=timeout, check=False,
        )
    seconds = time.monotonic() - start
    # sentry_defects.py names the fixture by this path and reads `arch`.
    (out / f"{fixture.slug}.meta.json").write_text(json.dumps(
        {"binary": fixture.binary, "arch": fixture.arch, "tier": fixture.tier, "runs": fixture.runs,
         "exit_code": proc.returncode, "seconds": round(seconds, 2)},
        indent=2, sort_keys=True) + "\n")
    return {"fixture": fixture.binary, "exit_code": proc.returncode, "seconds": seconds}


def cmd_run(args: argparse.Namespace) -> int:
    fixtures = read_manifest(args.manifest)
    args.out.mkdir(parents=True, exist_ok=True)
    failed = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = {pool.submit(run_one, args.cli, f, args.out, args.timeout, args.resource_root): f
                   for f in fixtures}
        for future in concurrent.futures.as_completed(futures):
            fixture = futures[future]
            try:
                result = future.result()
            except subprocess.TimeoutExpired:
                print(f"::error::verify timed out after {args.timeout} s on {fixture.binary}")
                failed.append(fixture.binary)
                continue
            print(f"{result['seconds']:7.1f} s  exit {result['exit_code']}  {fixture.binary}")
            if result["exit_code"] != 0:
                print(f"::error::fission_cli verify exited {result['exit_code']} on {fixture.binary}"
                      f" (see {fixture.slug}.stderr)")
                failed.append(fixture.binary)
    return 1 if failed else 0


def load_results(out: Path) -> tuple[dict[tuple[str, str, str], str], dict[str, list[str]]]:
    """{(binary, address, tier): category} and the problems that make a run unusable."""
    results: dict[tuple[str, str, str], str] = {}
    problems: dict[str, list[str]] = collections.defaultdict(list)
    metas = sorted(out.glob("*.meta.json"))
    if not metas:
        problems["<run>"].append(f"no results in {out}")
    seen_binaries = set()
    for meta_path in metas:
        meta = json.loads(meta_path.read_text())
        if not isinstance(meta, dict) or not isinstance(meta.get("binary"), str):
            problems["<run>"].append(f"invalid metadata in {meta_path.name}")
            continue
        binary = meta["binary"]
        if binary in seen_binaries:
            problems[binary].append("duplicate fixture metadata")
            continue
        seen_binaries.add(binary)
        seen_addresses = set()
        if meta.get("exit_code") != 0:
            problems[binary].append(f"fission_cli verify exited {meta.get('exit_code')}")
        jsonl = meta_path.with_name(meta_path.name[: -len(".meta.json")] + ".verify.jsonl")
        lines = [line for line in jsonl.read_text().splitlines() if line.strip()] if jsonl.exists() else []
        if not lines:
            problems[binary].append("no functions verified")
        for line in lines:
            try:
                record = json.loads(line)
            except ValueError:
                problems[binary].append("a verify line is not JSON")
                continue
            if not isinstance(record, dict):
                problems[binary].append("a verify record is not an object")
                continue
            address = record.get("address")
            if not isinstance(address, str) or not ADDRESS.fullmatch(address):
                problems[binary].append(f"a record has no hex address: {address!r}")
                continue
            if address in seen_addresses:
                problems[binary].append(f"duplicate verify record at {address}")
                continue
            seen_addresses.add(address)
            present = False
            for tier in (*TIERS, "decompile"):
                if tier not in record:
                    continue
                present = True
                result = record[tier]
                category = result.get("category") if isinstance(result, dict) else None
                if category not in CATEGORIES:
                    problems[binary].append(f"invalid {tier} category at {address}: {category!r}")
                    continue
                results[(binary, address, tier)] = category
            if not present:
                problems[binary].append(f"no verification tiers at {address}")
    return results, problems


def counts_of(results: dict[tuple[str, str, str], str]) -> dict[str, collections.Counter]:
    counts: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    for (_, _, tier), category in results.items():
        counts[tier][category] += 1
    return counts


def counts_table(results: dict[tuple[str, str, str], str]) -> list[str]:
    counts = counts_of(results)
    functions = len({(b, a) for b, a, _ in results})
    binaries = len({b for b, _, _ in results})
    present = [c for c in CATEGORIES if any(counts[t][c] for t in counts)]
    present += sorted({c for t in counts for c in counts[t]} - set(CATEGORIES))
    rows = [f"{functions} functions in {binaries} fixtures", "",
            "| tier | " + " | ".join(present) + " |",
            "|---|" + "---:|" * len(present)]
    for tier in (*TIERS, "decompile"):
        if tier in counts:
            rows.append(f"| {tier} | " + " | ".join(str(counts[tier][c]) for c in present) + " |")
    return rows


def compare(results: dict[tuple[str, str, str], str], baseline: list[BaselineEntry],
            ) -> tuple[list[tuple[str, str, str]], list[BaselineEntry]]:
    """(divergences missing from the baseline, baseline entries that no longer reproduce)."""
    # An entry for a fixture the manifest dropped is stale too: nothing checks it.
    diverged = {key for key, category in results.items() if category == "diverged" and key[2] in TIERS}
    listed = {(e.binary, e.address, e.tier) for e in baseline}
    new = sorted(diverged - listed)
    stale = [e for e in baseline if (e.binary, e.address, e.tier) not in diverged]
    return new, stale


def write_summary(lines: list[str]) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write("\n".join(lines) + "\n")


def cmd_check(args: argparse.Namespace) -> int:
    manifest = read_manifest(args.manifest)
    baseline = read_baseline(args.baseline)
    results, problems = load_results(args.out)
    missing = sorted({f.binary for f in manifest} - {b for b, _, _ in results} - set(problems))
    for binary in missing:
        problems[binary].append("listed in the manifest but has no results")
    new, stale = compare(results, baseline)
    report = ["## Semantic verification (`fission_cli verify`)", ""]
    report += counts_table(results)
    report.append("")
    status = 0
    for binary, messages in sorted(problems.items()):
        for message in messages:
            print(f"::error::{binary}: {message}")
            report.append(f"- **run problem** `{binary}`: {message}")
            status = 1
    for binary, address, tier in new:
        print(f"::error::new divergence: {binary} {address} {tier} "
              f"(fission_cli verify {binary} --addr {address} --tier {tier.replace('_', '-')} --json)")
        report.append(f"- **new divergence** `{binary}` `{address}` {tier}")
        status = 1
    for entry in stale:
        found = results.get((entry.binary, entry.address, entry.tier), "not verified")
        print(f"::error file={args.baseline},line={entry.line}::baseline entry no longer reproduces "
              f"({entry.tier} is now {found}); remove the line if the divergence is fixed")
        report.append(f"- **stale baseline** `{entry.binary}` `{entry.address}` {entry.tier}: now {found}")
        status = 1
    if status == 0:
        report.append(f"No new divergence; all {len(baseline)} baseline entries reproduce.")
    if args.defects:
        write_defects(args.out, args.defects, set(new))
    print("\n".join(report))
    write_summary(report)
    return status


def write_defects(out: Path, defects: Path, new: set[tuple[str, str, str]]) -> None:
    """Copy only the records of new divergences, without their baselined tiers.

    The Sentry defect reporter sends every `diverged` tier it reads; handing it
    the whole run would re-send every known divergence on each failure.
    """
    defects.mkdir(parents=True, exist_ok=True)
    binaries = {binary for binary, _, _ in new}
    for meta_path in sorted(out.glob("*.meta.json")):
        meta = json.loads(meta_path.read_text())
        if meta["binary"] not in binaries:
            continue
        jsonl = meta_path.with_name(meta_path.name[: -len(".meta.json")] + ".verify.jsonl")
        kept = []
        for line in jsonl.read_text().splitlines():
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if not isinstance(record, dict):
                continue
            address = record.get("address")
            if not isinstance(address, str):
                continue
            tiers = [t for t in TIERS if (meta["binary"], address, t) in new]
            if tiers:
                kept.append(json.dumps({k: v for k, v in record.items() if k not in TIERS or k in tiers}))
        (defects / jsonl.name).write_text("".join(line + "\n" for line in kept))
        (defects / meta_path.name).write_text(meta_path.read_text())


def cmd_baseline(args: argparse.Namespace) -> int:
    results, problems = load_results(args.out)
    if problems:
        for binary, messages in sorted(problems.items()):
            print(f"{binary}: {'; '.join(messages)}", file=sys.stderr)
        return 1
    notes = {}
    if args.baseline and args.baseline.exists():
        notes = {(e.binary, e.address, e.tier): e.note for e in read_baseline(args.baseline)}
    for key in sorted(k for k, c in results.items() if c == "diverged" and k[2] in TIERS):
        print(" ".join(key), notes.get(key, "#? untriaged"))
    return 0


def cmd_delta(args: argparse.Namespace) -> int:
    base, base_problems = load_results(args.base)
    head, head_problems = load_results(args.head)
    mode = "coverage gate" if args.require_coverage else "report-only"
    lines = [f"## Verify delta (base → head, {mode})", ""]
    for label, problems in (("base", base_problems), ("head", head_problems)):
        for binary, messages in sorted(problems.items()):
            lines.append(f"- {label} run problem `{binary}`: {'; '.join(messages)}")
    changes = collections.Counter()
    examples = []
    for key in sorted(set(base) | set(head)):
        before, after = base.get(key, "absent"), head.get(key, "absent")
        if before != after:
            changes[(key[2], before, after)] += 1
            if len(examples) < args.limit:
                examples.append(f"| `{key[0]}` | `{key[1]}` | {key[2]} | {before} | {after} |")
    if not changes:
        lines.append(f"No per-function change across {len(head)} tier results.")
    else:
        lines += ["| tier | base | head | functions |", "|---|---|---|---:|"]
        for (tier, before, after), n in sorted(changes.items()):
            lines.append(f"| {tier} | {before} | {after} | {n} |")
        lines += ["", "| fixture | address | tier | base | head |", "|---|---|---|---|---|", *examples]
    status = 0
    if args.require_coverage:
        lost = [key for key, category in base.items()
                if key[2] in TIERS and category == "equivalent"
                and head.get(key) != "equivalent"]
        if base_problems or head_problems or lost:
            status = 1
        lines.append(f"Coverage gate: {len(lost)} previously equivalent tier results lost.")
        for binary, address, tier in sorted(lost)[:args.limit]:
            lines.append(f"- **coverage regression** `{binary}` `{address}` {tier}: "
                         f"{head.get((binary, address, tier), 'absent')}")
    print("\n".join(lines))
    write_summary(lines)
    return status


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    gate_dir = REPO_ROOT / ".github" / "verify-gate"

    run = sub.add_parser("run")
    run.add_argument("--cli", type=Path, required=True)
    run.add_argument("--manifest", type=Path, default=gate_dir / "manifest.txt")
    run.add_argument("--out", type=Path, required=True)
    run.add_argument("--jobs", type=int, default=os.cpu_count() or 2)
    run.add_argument("--resource-root", type=Path, help="the CLI's --resource-root (default: its own lookup)")
    # Static musl fixtures take ~170-355 s under multi-core CI contention once
    # `memset`/`memcpy` run their full sampled suite; a hang still shows up
    # well before the 30-minute job timeout.
    run.add_argument("--timeout", type=int, default=600, help="seconds per fixture")
    run.set_defaults(func=cmd_run)

    check = sub.add_parser("check")
    check.add_argument("--manifest", type=Path, default=gate_dir / "manifest.txt")
    check.add_argument("--baseline", type=Path, default=gate_dir / "baseline.txt")
    check.add_argument("--out", type=Path, required=True)
    check.add_argument("--defects", type=Path,
                       help="write the records of new divergences here, for the Sentry defect reporter")
    check.set_defaults(func=cmd_check)

    base = sub.add_parser("baseline")
    base.add_argument("--out", type=Path, required=True)
    base.add_argument("--baseline", type=Path, default=gate_dir / "baseline.txt",
                      help="keep the notes of entries already listed here")
    base.set_defaults(func=cmd_baseline)

    delta = sub.add_parser("delta")
    delta.add_argument("--base", type=Path, required=True)
    delta.add_argument("--head", type=Path, required=True)
    delta.add_argument("--limit", type=int, default=40, help="example rows to print")
    delta.add_argument("--require-coverage", action="store_true",
                       help="fail if a previously equivalent tier is no longer equivalent or is absent")
    delta.set_defaults(func=cmd_delta)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError) as err:
        print(f"::error::{err}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
