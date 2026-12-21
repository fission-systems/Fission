#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Verify coverage on the FreshBench sample: how much of what Fission prints
`fission_cli verify` can decide at all (ADR 0021, roadmap item 5).

The sample is the one the per-PR output diff decompiles: the (build, project)
units `output_diff.units()` picks from the pinned M1 corpus. `run` asks
`verify` about every sample function, one stripped binary at a time, and
writes the result layout `verify_gate.py` reads, so `verify_gate.py delta`
compares two runs. `report` turns a result directory into coverage numbers.

The ground-truth tier runs each function's machine code in Fission's
emulator. No corpus binary is executed natively. Report-only: nothing here is
a gate, and a `diverged` here is untriaged until someone classifies it.
"""

from __future__ import annotations

import argparse
import collections
import concurrent.futures
import json
import re
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import freshbench_corpus as corpus
import output_diff
from verify_gate import CATEGORIES, TIERS

# `verify`'s categories, plus one for a requested function with no result.
REPORT_CATEGORIES = (*CATEGORIES, "absent")
# The strongest verdict per function, strongest first (see `strongest`).
STRONGEST = ("diverged", "sampled", "sampled_thin", "prehir_hir_proved", "concrete_only", "refused")
TIER_ARGS = {"all": TIERS, "concrete": ("concrete",), "ground-truth": ("ground_truth",), "symbolic": ("symbolic",)}
SPLITS = ("arch", "compiler", "config")
REPO_ROOT = Path(__file__).resolve().parents[2]
TOP_REASONS = 15


@dataclass(frozen=True)
class SampleBinary:
    """One stripped corpus binary and the sample functions asked of it."""

    path: str  # manifest path: stripped/<build>/<project>/<binary>
    arch: str
    compiler: str
    config: str
    addresses: tuple[int, ...]  # sorted, distinct; Thumb entries carry bit 0

    @property
    def slug(self) -> str:
        # The rule of verify_gate.Fixture.slug.
        return re.sub(r"[^A-Za-z0-9_.-]", "_", self.path)


def binaries_from_targets(targets: dict, truth: dict, stripped_paths: set[str]) -> list[SampleBinary]:
    """The binaries one `targets.json` names. `truth` is its manifest entry.

    A Thumb function is requested as `address | 1`, FreshBench's convention.
    Two names at one address (aliases) are one request."""
    build = corpus.build_of(truth)
    binaries = []
    for name, binary in targets["binaries"].items():
        path = f"stripped/{build}/{targets['project']}/{name}"
        if path not in stripped_paths:
            raise ValueError(f"{truth['path']} names {name}, but the manifest has no {path}")
        addresses = {f["address"] | 1 if f.get("thumb") else f["address"] for f in binary["functions"]}
        binaries.append(SampleBinary(path, truth["arch"], truth["compiler"], truth["config"],
                                     tuple(sorted(addresses))))
    return sorted(binaries, key=lambda b: b.path)


def sample_binaries(entries: list[dict], root: Path, budget: int) -> list[SampleBinary]:
    """The sample's binaries, fetched under `<root>/m1/`."""
    chosen = output_diff.units(entries, root, budget)
    stripped = {e["path"]: e for e in corpus.stripped(entries)}
    binaries = []
    for truth in entries:
        if truth["kind"] != "ground_truth" or (corpus.build_of(truth), truth["project"]) not in chosen:
            continue
        targets = json.loads(corpus.fetch(truth, root).read_text())
        binaries += binaries_from_targets(targets, truth, set(stripped))
    binaries.sort(key=lambda b: b.path)
    corpus.fetch_all([stripped[b.path] for b in binaries], root)
    return binaries


def run_binary(cli: Path, sample: SampleBinary, root: Path, out: Path, *, tier: str, runs: int | None,
               seed: int | None, timeout: int, resource_root: Path | None) -> dict:
    """Run `verify` on the sample functions of one binary and write its result
    in `verify_gate.py`'s layout: `<slug>.verify.jsonl`, `<slug>.stderr` and
    `<slug>.meta.json`. A timeout is recorded, not raised: the functions of a
    binary that timed out still count, as `absent`."""
    addresses = out / f"{sample.slug}.addresses.txt"
    requested = [f"0x{address:x}" for address in sample.addresses]
    addresses.write_text("".join(f"{a}\n" for a in requested))
    command = [str(cli)] + (["--resource-root", str(resource_root)] if resource_root else [])
    command += ["verify", str(root / "m1" / sample.path), "--addresses-file", str(addresses),
                "--tier", tier, "--json"]
    if runs is not None:
        command += ["--runs", str(runs)]
    if seed is not None:
        command += ["--seed", str(seed)]
    exit_code, timed_out = None, False
    start = time.monotonic()
    with (out / f"{sample.slug}.verify.jsonl").open("wb") as stdout, \
            (out / f"{sample.slug}.stderr").open("wb") as stderr:
        try:
            exit_code = subprocess.run(command, stdout=stdout, stderr=stderr, timeout=timeout, check=False,
                                       env=corpus.telemetry_free_env()).returncode
        except subprocess.TimeoutExpired:
            timed_out = True
    meta = {"binary": sample.path, "arch": sample.arch, "compiler": sample.compiler, "config": sample.config,
            "tier": tier, "runs": runs, "seed": seed, "requested": requested, "exit_code": exit_code,
            "timed_out": timed_out, "seconds": round(time.monotonic() - start, 2)}
    (out / f"{sample.slug}.meta.json").write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n")
    return meta


@dataclass(frozen=True)
class TierResult:
    category: str
    reason: str
    checked: int | None  # ground-truth runs checked; None for the other tiers
    planned: int | None  # ground-truth runs planned; None for the other tiers


@dataclass(frozen=True)
class Row:
    """One requested sample function and what each selected tier said."""

    binary: str
    address: int
    arch: str
    compiler: str
    config: str
    tiers: dict[str, TierResult]


def reason_key(reason: str) -> str:
    """`verify_reason_key` of crates/fission-cli/src/cli/oneshot/mod.rs: a
    single-quoted name becomes `'_'` and a number becomes `N`, so reasons that
    differ per function count together. The key stops growing at 160
    characters."""
    key = []
    length = 0
    i = 0
    while i < len(reason):
        if length >= 160:
            break
        c = reason[i]
        i += 1
        if c == "'":
            end = reason.find("'", i)
            i = len(reason) if end < 0 else end + 1
            piece = "'_'"
        elif "0" <= c <= "9":
            while i < len(reason) and (reason[i] in "0123456789abcdefABCDEF" or reason[i] == "x"):
                i += 1
            piece = "N"
        else:
            piece = c
        key.append(piece)
        length += len(piece)
    return "".join(key)


def selected_tiers(tier_arg: str) -> tuple[str, ...]:
    """The tiers a `--tier` value runs, by the names `verify` prints."""
    if tier_arg not in TIER_ARGS:
        raise ValueError(f"unknown tier {tier_arg!r}")
    return TIER_ARGS[tier_arg]


def _tier_result(tier: str, result: dict) -> TierResult:
    checked = planned = None
    if tier == "ground_truth":
        denominators = result.get("denominators") or {}
        checked, planned = denominators.get("checked_runs"), denominators.get("planned_runs")
    return TierResult(result["category"], str(result.get("reason") or ""), checked, planned)


def load_rows(out: Path) -> tuple[list[Row], dict[str, list[str]]]:
    """One Row per requested address of every binary in `out`, and the
    problems found, by binary.

    A requested function with no result is `absent` in every selected tier,
    so a crash or timeout never shrinks the denominator. A function that did
    not decompile is `error` in every selected tier. A record for an address
    nobody asked for is left out and reported.

    When `out/run.json` lists the run's binaries, that list decides what
    counts: a listed binary with no result (the run was killed or raised
    before writing it) is `absent`, and a result for a binary the run did
    not list is left out."""
    rows: list[Row] = []
    problems: dict[str, list[str]] = collections.defaultdict(list)
    run_path = out / "run.json"
    run = json.loads(run_path.read_text()) if run_path.exists() else {}
    expected = run.get("binaries")
    metas: dict[str, tuple[dict, Path | None]] = {}
    for meta_path in sorted(out.glob("*.meta.json")):
        meta = json.loads(meta_path.read_text())
        binary = meta["binary"]
        if expected is not None and binary not in expected:
            problems[binary].append("result is not part of this run (not in run.json)")
        elif binary in metas:
            problems[binary].append(f"duplicate result {meta_path.name}")
        else:
            metas[binary] = (meta, meta_path.with_name(meta_path.name[: -len(".meta.json")] + ".verify.jsonl"))
    for binary, info in sorted((expected or {}).items()):
        if binary not in metas:
            problems[binary].append("no result: the run ended before this binary finished")
            metas[binary] = ({"binary": binary, **info, "tier": run.get("tier", "all"), "missing": True}, None)
    for binary, (meta, jsonl) in sorted(metas.items()):
        arch = meta["arch"]
        tiers = selected_tiers(meta.get("tier", "all"))
        if meta.get("missing"):
            pass
        elif meta.get("timed_out"):
            problems[binary].append("fission_cli verify timed out")
        elif meta.get("exit_code") != 0:
            problems[binary].append(f"fission_cli verify exited {meta.get('exit_code')}")

        # verify may print a Thumb entry without the mode bit it was asked with.
        def key(address: int) -> int:
            return address & ~1 if arch == "armv7" else address

        requested = [int(a, 16) for a in meta["requested"]]
        wanted = {key(a) for a in requested}
        records: dict[int, dict] = {}
        lines = jsonl.read_text().splitlines() if jsonl is not None and jsonl.exists() else []
        for line in filter(str.strip, lines):
            try:
                record = json.loads(line)
            except ValueError:
                problems[binary].append("a verify line is not JSON")
                continue
            address = record.get("address") if isinstance(record, dict) else None
            if not isinstance(address, str) or not re.fullmatch(r"0x[0-9a-f]{1,16}", address):
                problems[binary].append(f"a record has no hex address: {address!r}")
                continue
            k = key(int(address, 16))
            if k not in wanted:
                problems[binary].append(f"record for unrequested address {address}")
            elif k in records:
                problems[binary].append(f"duplicate record at {address}")
            else:
                records[k] = record
        for address in requested:
            record = records.get(key(address))
            results: dict[str, TierResult] = {}
            for tier in tiers:
                if record is None:
                    results[tier] = TierResult("absent", "", None, None)
                elif isinstance(record.get("decompile"), dict):
                    results[tier] = TierResult("error", str(record["decompile"].get("reason") or ""), None, None)
                elif isinstance(record.get(tier), dict) and record[tier].get("category") in CATEGORIES:
                    results[tier] = _tier_result(tier, record[tier])
                else:
                    problems[binary].append(f"no valid {tier} result at 0x{address:x}")
                    results[tier] = TierResult("absent", "", None, None)
            rows.append(Row(binary, address, arch, meta["compiler"], meta["config"], results))
    rows.sort(key=lambda r: (r.binary, r.address))
    return rows, dict(problems)


def strongest(row: Row) -> str:
    """The strongest thing `verify` said about the function, one of STRONGEST.

    A divergence in any tier wins. Only the ground-truth tier checks the
    printed tree against the oracle, the p-code run by the emulator (ADR
    0021), so its `equivalent` comes next; without full denominators it is
    thin, because fewer runs checked than planned is weaker evidence. The
    symbolic and concrete tiers compare PreHIR with HIR and are blind to a
    bug both share: a symbolic proof holds for every input but never consults
    the oracle, and a concrete `equivalent` alone is the weakest verdict."""
    category = {tier: result.category for tier, result in row.tiers.items()}
    if "diverged" in category.values():
        return "diverged"
    ground_truth = row.tiers.get("ground_truth")
    if ground_truth is not None and ground_truth.category == "equivalent":
        full = bool(ground_truth.planned) and ground_truth.checked == ground_truth.planned
        return "sampled" if full else "sampled_thin"
    if category.get("symbolic") == "equivalent":
        return "prehir_hir_proved"
    if category.get("concrete") == "equivalent":
        return "concrete_only"
    return "refused"


def _verdicts(rows: list[Row]) -> dict[str, int]:
    counts = collections.Counter(strongest(row) for row in rows)
    return {verdict: counts[verdict] for verdict in STRONGEST}


def _decided(rows: list[Row], tiers: list[str]) -> dict[str, int]:
    return {tier: sum(row.tiers[tier].category in ("equivalent", "diverged")
                      for row in rows if tier in row.tiers) for tier in tiers}


def summarize(rows: list[Row], problems: dict[str, list[str]], run: dict) -> dict:
    """Coverage numbers for `rows`. The result does not depend on row order."""
    rows = sorted(rows, key=lambda r: (r.binary, r.address))
    tiers = [tier for tier in TIERS if any(tier in row.tiers for row in rows)]
    tier_counts = {}
    reasons = {}
    for tier in tiers:
        results = [row.tiers[tier] for row in rows if tier in row.tiers]
        counts = collections.Counter(result.category for result in results)
        tier_counts[tier] = {category: counts[category] for category in REPORT_CATEGORIES}
        tier_counts[tier]["decided"] = counts["equivalent"] + counts["diverged"]
        keys = collections.Counter(reason_key(result.reason) if result.reason else f"({result.category})"
                                   for result in results if result.category != "equivalent")
        reasons[tier] = [[k, n] for k, n in sorted(keys.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP_REASONS]]
    ground_truth = [row.tiers["ground_truth"] for row in rows
                    if "ground_truth" in row.tiers and row.tiers["ground_truth"].category == "equivalent"]
    full = sum(bool(g.planned) and g.checked == g.planned for g in ground_truth)
    planned = collections.Counter("unknown" if g.planned is None else str(g.planned) for g in ground_truth)
    checked = [g.checked for g in ground_truth if g.checked is not None]
    splits = {}
    for dimension in SPLITS:
        groups = collections.defaultdict(list)
        for row in rows:
            groups[getattr(row, dimension)].append(row)
        splits[dimension] = {value: {"rows": len(group), "strongest": _verdicts(group),
                                     "decided": _decided(group, tiers)}
                             for value, group in sorted(groups.items())}
    return {
        "rows": len(rows),
        "binaries": len({row.binary for row in rows}),
        "tiers": tier_counts,
        "strongest": _verdicts(rows),
        "ground_truth_runs": {"equivalent": len(ground_truth), "full": full, "thin": len(ground_truth) - full,
                              "planned": dict(planned), "checked_min": min(checked) if checked else None},
        "splits": splits,
        "reasons": reasons,
        "problems": {binary: list(messages) for binary, messages in sorted(problems.items())},
        "run": run,
    }


def _share(n: int, total: int) -> str:
    return f"{n} / {total} ({100 * n / total:.1f}%)" if total else f"{n} / 0"


def render(summary: dict) -> str:
    """The summary as Markdown. Every count carries its denominator."""
    total = summary["rows"]
    run = summary["run"]
    lines = ["## Verify coverage on the FreshBench sample", "",
             f"{total} functions in {summary['binaries']} binaries.",
             *(f"- {name}: `{run[name]}`" for name in ("commit", "cli_sha256", "corpus_revision", "tier",
                                                         "runs", "seed") if name in run),
             "", "### Per tier", "",
             "| tier | decided | " + " | ".join(REPORT_CATEGORIES) + " |",
             "|---|" + "---:|" * (len(REPORT_CATEGORIES) + 1)]
    for tier, counts in summary["tiers"].items():
        cells = [_share(counts["decided"], total)] + [_share(counts[c], total) for c in REPORT_CATEGORIES]
        lines.append(f"| {tier} | " + " | ".join(cells) + " |")
    lines += ["", "### Strongest verdict per function", "", "| verdict | functions |", "|---|---:|"]
    lines += [f"| {verdict} | {_share(n, total)} |" for verdict, n in summary["strongest"].items()]
    runs = summary["ground_truth_runs"]
    lines += ["", f"Ground-truth `equivalent`: {runs['equivalent']} functions; all planned runs checked on "
                  f"{_share(runs['full'], runs['equivalent'])}, fewer on {_share(runs['thin'], runs['equivalent'])}."]
    if runs["planned"]:
        by_count = sorted(runs["planned"].items(), key=lambda kv: (not kv[0].isdigit(), int(kv[0]) if kv[0].isdigit() else 0))
        lines.append("Of those, planned runs per function: "
                     + ", ".join(f"{count} on {n}" for count, n in by_count)
                     + f"; fewest runs checked: {runs['checked_min']}.")
    for dimension, groups in summary["splits"].items():
        lines += ["", f"### By {dimension}", "", f"| {dimension} | functions | " + " | ".join(STRONGEST) + " |",
                  "|---|---:|" + "---:|" * len(STRONGEST)]
        for value, group in groups.items():
            cells = [_share(group["strongest"][v], group["rows"]) for v in STRONGEST]
            lines.append(f"| {value} | {group['rows']} | " + " | ".join(cells) + " |")
    lines += ["", "### Most common non-equivalent reasons"]
    for tier, reasons in summary["reasons"].items():
        lines += ["", f"{tier}:", "", "| functions | reason |", "|---:|---|"]
        lines += [f"| {n} | {key} |" for key, n in reasons]
    if summary["problems"]:
        lines += ["", "### Problems", ""]
        lines += [f"- `{binary}`: {'; '.join(messages)}" for binary, messages in summary["problems"].items()]
    lines += ["", "A `diverged` here is untriaged: the oracle has produced false verdicts before."]
    return "\n".join(lines) + "\n"


def _git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(REPO_ROOT), *args], check=True, capture_output=True,
                          text=True).stdout.strip()


def cmd_run(args: argparse.Namespace) -> int:
    if (args.out / "run.json").exists() or any(args.out.glob("*.meta.json")):
        raise ValueError(f"{args.out} already holds a run; give a new --out")
    samples = sample_binaries(corpus.manifest(args.root), args.root, args.budget)
    args.out.mkdir(parents=True, exist_ok=True)
    run = {"cli_sha256": corpus.digest(args.cli), "commit": _git("rev-parse", "HEAD"),
           "dirty": bool(_git("status", "--porcelain")), "corpus_revision": corpus.REVISION,
           "freshbench_commit": corpus.FRESHBENCH_COMMIT, "budget": args.budget, "tier": args.tier,
           "runs": args.runs, "seed": args.seed, "timeout": args.timeout,
           "units": sorted({"/".join(sample.path.split("/")[1:3]) for sample in samples}),
           # What the report counts, written before any binary runs, so one
           # that never finishes is still counted (as absent).
           "binaries": {sample.path: {"arch": sample.arch, "compiler": sample.compiler, "config": sample.config,
                                      "requested": [f"0x{a:x}" for a in sample.addresses]} for sample in samples}}
    # Not `*.meta.json`: verify_gate.load_results reads those as binaries.
    (args.out / "run.json").write_text(json.dumps(run, indent=2, sort_keys=True) + "\n")
    print(f"{len(samples)} binaries, {sum(len(s.addresses) for s in samples)} functions", flush=True)
    failed = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = [pool.submit(run_binary, args.cli, sample, args.root, args.out, tier=args.tier, runs=args.runs,
                               seed=args.seed, timeout=args.timeout, resource_root=args.resource_root)
                   for sample in samples]
        for future in concurrent.futures.as_completed(futures):
            meta = future.result()
            print(f"{meta['seconds']:8.1f} s  {len(meta['requested']):4d} functions  "
                  f"exit {meta['exit_code']}  {meta['binary']}", flush=True)
            if meta["timed_out"] or meta["exit_code"] != 0:
                failed += 1
                print(f"::warning::verify {'timed out' if meta['timed_out'] else 'failed'} on {meta['binary']}; "
                      "its functions count as absent", flush=True)
    return 1 if failed else 0


def cmd_report(args: argparse.Namespace) -> int:
    if not args.out.is_dir():
        raise FileNotFoundError(f"{args.out} is not a result directory")
    rows, problems = load_rows(args.out)
    run_path = args.out / "run.json"
    run = json.loads(run_path.read_text()) if run_path.exists() else {}
    if not run:
        problems = {**problems, "<run>": ["no run.json"]}
    summary = summarize(rows, problems, run)
    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    else:
        print(render(summary), end="")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="verify every sample function")
    run.add_argument("--cli", type=Path, required=True)
    run.add_argument("--root", type=Path, required=True, help="corpus cache; files land under <root>/m1/")
    run.add_argument("--out", type=Path, required=True)
    run.add_argument("--budget", type=int, default=output_diff.BUDGET,
                     help="sample size, as output_diff.py chooses it (default: %(default)s functions)")
    run.add_argument("--tier", choices=sorted(TIER_ARGS), default="all")
    run.add_argument("--runs", type=int, help="ground-truth runs per function (default: the CLI's)")
    run.add_argument("--seed", type=int, help="ground-truth seed (default: the CLI's)")
    run.add_argument("--jobs", type=int, default=2, help="binaries verified at once")
    run.add_argument("--timeout", type=int, default=1800, help="seconds per binary")
    run.add_argument("--resource-root", type=Path, help="the CLI's --resource-root (default: its own lookup)")
    run.set_defaults(func=cmd_run)

    report = sub.add_parser("report", help="coverage numbers for a result directory")
    report.add_argument("--out", type=Path, required=True)
    report.add_argument("--json", action="store_true")
    report.set_defaults(func=cmd_report)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (OSError, ValueError) as err:
        print(f"::error::{err}")
        return 2


if __name__ == "__main__":
    sys.exit(main())
