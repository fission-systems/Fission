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
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import freshbench_corpus as corpus
import output_diff
from verify_gate import CATEGORIES, TIERS

# `verify`'s categories, plus one for a requested function with no result.
REPORT_CATEGORIES = (*CATEGORIES, "absent")
# The strongest verdict per function, strongest first (see `strongest`).
STRONGEST = ("diverged", "sampled", "sampled_thin", "prehir_hir_proved", "prehir_hir_conditional", "concrete_only",
             "refused")
# The symbolic tier's assurance bands, strongest first
# (`AssuranceBand` in crates/fission-dir/src/product.rs). `none`: no band given.
SYMBOLIC_BANDS = ("proven", "conditionally_proven", "path_validated", "trace_validated", "unverified", "none")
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


@dataclass(frozen=True)
class RunConfig:
    """Where `run_binary` finds the CLI and the corpus, where it writes, and
    how it calls `verify`."""

    cli: Path
    root: Path  # corpus cache; binaries under <root>/m1/
    out: Path
    tier: str  # a TIER_ARGS key
    runs: int | None  # None: the CLI's default
    seed: int | None  # None: the CLI's default
    timeout: int  # seconds per binary
    resource_root: Path | None  # None: the CLI's own lookup
    # The run's own SLEIGH frontend cache. That cache is keyed by spec, not by
    # code version, so a shared one would let this CLI decode with frontends
    # another build compiled (output_diff.py keeps base and head apart too).
    sleigh_cache: Path

    @classmethod
    def from_args(cls, args: argparse.Namespace, sleigh_cache: Path) -> RunConfig:
        return cls(args.cli, args.root, args.out, args.tier, args.runs, args.seed, args.timeout, args.resource_root,
                   sleigh_cache)

    def env(self) -> dict[str, str]:
        """The environment `verify` runs in: telemetry off, this run's cache."""
        return {**corpus.telemetry_free_env(), "FISSION_SLEIGH_CACHE_DIR": str(self.sleigh_cache)}

    def command(self, sample: SampleBinary, addresses: Path) -> list[str]:
        """The `verify` command line for the functions listed in `addresses`."""
        command = [str(self.cli)] + (["--resource-root", str(self.resource_root)] if self.resource_root else [])
        command += ["verify", str(self.root / "m1" / sample.path), "--addresses-file", str(addresses),
                    "--tier", self.tier, "--json"]
        if self.runs is not None:
            command += ["--runs", str(self.runs)]
        if self.seed is not None:
            command += ["--seed", str(self.seed)]
        return command


def run_binary(sample: SampleBinary, config: RunConfig) -> dict:
    """Run `verify` on the sample functions of one binary and write its result
    in `verify_gate.py`'s layout: `<slug>.verify.jsonl`, `<slug>.stderr` and
    `<slug>.meta.json`. A timeout is recorded, not raised: the functions of a
    binary that timed out still count, as `absent`."""
    out = config.out
    addresses = out / f"{sample.slug}.addresses.txt"
    requested = [f"0x{address:x}" for address in sample.addresses]
    addresses.write_text("".join(f"{a}\n" for a in requested))
    exit_code, timed_out = None, False
    start = time.monotonic()
    with (out / f"{sample.slug}.verify.jsonl").open("wb") as stdout, \
            (out / f"{sample.slug}.stderr").open("wb") as stderr:
        try:
            exit_code = subprocess.run(config.command(sample, addresses), stdout=stdout, stderr=stderr,
                                       timeout=config.timeout, check=False,
                                       env=config.env()).returncode
        except subprocess.TimeoutExpired:
            timed_out = True
    meta = {"binary": sample.path, "arch": sample.arch, "compiler": sample.compiler, "config": sample.config,
            "tier": config.tier, "runs": config.runs, "seed": config.seed, "requested": requested,
            "exit_code": exit_code, "timed_out": timed_out, "seconds": round(time.monotonic() - start, 2)}
    (out / f"{sample.slug}.meta.json").write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n")
    return meta


@dataclass(frozen=True)
class TierResult:
    category: str
    reason: str
    checked: int | None  # ground-truth runs checked; None for the other tiers
    planned: int | None  # ground-truth runs planned; None for the other tiers
    band: str | None = None  # symbolic assurance band; None for the other tiers or when verify gave none

    @property
    def all_runs_checked(self) -> bool:
        """Runs were planned and every one was checked."""
        return bool(self.planned) and self.checked == self.planned


@dataclass(frozen=True)
class Row:
    """One requested sample function and what each selected tier said."""

    binary: str
    address: int
    arch: str
    compiler: str
    config: str
    tiers: dict[str, TierResult]


# A quoted name (to the closing quote, or the end), a number (a digit and the
# hex digits or `x` after it), or any other single character.
REASON_TOKEN = re.compile(r"(?P<quoted>'[^']*'?)|(?P<number>[0-9][0-9a-fA-Fx]*)|.", re.S)
REASON_PIECES = {"quoted": "'_'", "number": "N"}


def reason_key(reason: str) -> str:
    """`verify_reason_key` of crates/fission-cli/src/cli/oneshot/mod.rs: a
    single-quoted name becomes `'_'` and a number becomes `N`, so reasons that
    differ per function count together. The key stops growing at 160
    characters."""
    key = ""
    for token in REASON_TOKEN.finditer(reason):
        if len(key) >= 160:
            break
        key += REASON_PIECES.get(token.lastgroup, token.group())
    return key


def selected_tiers(tier_arg: str) -> tuple[str, ...]:
    """The tiers a `--tier` value runs, by the names `verify` prints."""
    if tier_arg not in TIER_ARGS:
        raise ValueError(f"unknown tier {tier_arg!r}")
    return TIER_ARGS[tier_arg]


def _symbolic_band(result: dict) -> str | None:
    """The assurance band `verify` gives a symbolic result: whether an
    `equivalent` holds for every input or rests on assumptions or bounds."""
    assurance = result.get("assurance")
    band = assurance.get("band") if isinstance(assurance, dict) else None
    return band if isinstance(band, str) else None


def _tier_result(tier: str, result: dict) -> TierResult:
    checked = planned = band = None
    if tier == "ground_truth":
        denominators = result.get("denominators") or {}
        checked, planned = denominators.get("checked_runs"), denominators.get("planned_runs")
    if tier == "symbolic":
        band = _symbolic_band(result)
    return TierResult(result["category"], str(result.get("reason") or ""), checked, planned, band)


ABSENT = TierResult("absent", "", None, None)


def read_run(out: Path) -> dict:
    """`out/run.json`, or `{}` when the run wrote none."""
    run_path = out / "run.json"
    return json.loads(run_path.read_text()) if run_path.exists() else {}


def _listed_results(out: Path, expected: dict | None,
                    problems: dict[str, list[str]]) -> dict[str, tuple[dict, Path | None]]:
    """The `*.meta.json` results in `out` that count, with their JSONL path,
    by binary: one per binary, and only binaries in `expected` when the run
    listed them."""
    results: dict[str, tuple[dict, Path | None]] = {}
    for meta_path in sorted(out.glob("*.meta.json")):
        meta = json.loads(meta_path.read_text())
        binary = meta["binary"]
        if expected is not None and binary not in expected:
            problems[binary].append("result is not part of this run (not in run.json)")
        elif binary in results:
            problems[binary].append(f"duplicate result {meta_path.name}")
        else:
            results[binary] = (meta, meta_path.with_name(meta_path.name[: -len(".meta.json")] + ".verify.jsonl"))
    return results


def _add_missing_results(results: dict[str, tuple[dict, Path | None]], run: dict,
                         problems: dict[str, list[str]]) -> None:
    """A stand-in result, with no records, for each binary the run listed but
    never wrote a result for."""
    for binary, info in sorted((run.get("binaries") or {}).items()):
        if binary not in results:
            problems[binary].append("no result: the run ended before this binary finished")
            results[binary] = ({"binary": binary, **info, "tier": run.get("tier", "all"), "missing": True}, None)


def _exit_problem(meta: dict) -> str | None:
    if meta.get("missing"):
        return None
    if meta.get("timed_out"):
        return "fission_cli verify timed out"
    if meta.get("exit_code") != 0:
        return f"fission_cli verify exited {meta.get('exit_code')}"
    return None


def _address_key(arch: str, address: int) -> int:
    """The address a record and its request share: verify may print a Thumb
    entry without the mode bit it was asked with."""
    return address & ~1 if arch == "armv7" else address


def _parse_record(line: str) -> tuple[dict, str]:
    """A verify JSONL line as (record, hex address). Raises ValueError,
    worded as a problem, when the line is not a record."""
    try:
        record = json.loads(line)
    except ValueError:
        raise ValueError("a verify line is not JSON") from None
    address = record.get("address") if isinstance(record, dict) else None
    if not isinstance(address, str) or not re.fullmatch(r"0x[0-9a-f]{1,16}", address):
        raise ValueError(f"a record has no hex address: {address!r}")
    return record, address


def _jsonl_lines(jsonl: Path | None) -> list[str]:
    if jsonl is None or not jsonl.exists():
        return []
    return [line for line in jsonl.read_text().splitlines() if line.strip()]


def _read_records(jsonl: Path | None, arch: str, wanted: set[int], problems: list[str]) -> dict[int, dict]:
    """The records of the requested functions, by address key."""
    records: dict[int, dict] = {}
    for line in _jsonl_lines(jsonl):
        try:
            record, address = _parse_record(line)
        except ValueError as err:
            problems.append(str(err))
            continue
        key = _address_key(arch, int(address, 16))
        if key not in wanted:
            problems.append(f"record for unrequested address {address}")
        elif key in records:
            problems.append(f"duplicate record at {address}")
        else:
            records[key] = record
    return records


def _tier_results(record: dict | None, tiers: tuple[str, ...], address: int,
                  problems: list[str]) -> dict[str, TierResult]:
    """What each selected tier said about one requested function."""
    if record is None:
        return dict.fromkeys(tiers, ABSENT)
    if isinstance(record.get("decompile"), dict):
        return dict.fromkeys(tiers, TierResult("error", str(record["decompile"].get("reason") or ""), None, None))
    results: dict[str, TierResult] = {}
    for tier in tiers:
        result = record.get(tier)
        if isinstance(result, dict) and result.get("category") in CATEGORIES:
            results[tier] = _tier_result(tier, result)
        else:
            problems.append(f"no valid {tier} result at 0x{address:x}")
            results[tier] = ABSENT
    return results


def _binary_rows(meta: dict, jsonl: Path | None, problems: list[str]) -> list[Row]:
    """One Row per function one binary's result requested."""
    arch = meta["arch"]
    tiers = selected_tiers(meta.get("tier", "all"))
    exit_problem = _exit_problem(meta)
    if exit_problem:
        problems.append(exit_problem)
    requested = [int(a, 16) for a in meta["requested"]]
    records = _read_records(jsonl, arch, {_address_key(arch, a) for a in requested}, problems)
    return [Row(meta["binary"], address, arch, meta["compiler"], meta["config"],
                _tier_results(records.get(_address_key(arch, address)), tiers, address, problems))
            for address in requested]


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
    problems: dict[str, list[str]] = collections.defaultdict(list)
    run = read_run(out)
    results = _listed_results(out, run.get("binaries"), problems)
    _add_missing_results(results, run, problems)
    rows: list[Row] = []
    for binary, (meta, jsonl) in sorted(results.items()):
        found: list[str] = []
        rows += _binary_rows(meta, jsonl, found)
        if found:
            problems[binary] += found
    rows.sort(key=lambda r: (r.binary, r.address))
    return rows, dict(problems)


def strongest(row: Row) -> str:
    """The strongest thing `verify` said about the function, one of STRONGEST.

    A divergence in any tier wins. Only the ground-truth tier checks the
    printed tree against the oracle, the p-code run by the emulator (ADR
    0021), so its `equivalent` comes next; without full denominators it is
    thin, because fewer runs checked than planned is weaker evidence. The
    symbolic and concrete tiers compare PreHIR with HIR and are blind to a
    bug both share. A symbolic `equivalent` is a proof for every input only in
    the `proven` assurance band; in any other band it rests on assumptions,
    bounded paths or traces, so it ranks below. Neither consults the oracle,
    and a concrete `equivalent` alone is the weakest verdict."""
    if any(result.category == "diverged" for result in row.tiers.values()):
        return "diverged"
    for verdict in (_ground_truth_verdict(row), _symbolic_verdict(row)):
        if verdict is not None:
            return verdict
    return "concrete_only" if _equivalent(row, "concrete") else "refused"


def _equivalent(row: Row, tier: str) -> TierResult | None:
    """The tier's result when it said `equivalent`, else None."""
    result = row.tiers.get(tier)
    return result if result is not None and result.category == "equivalent" else None


def _ground_truth_verdict(row: Row) -> str | None:
    result = _equivalent(row, "ground_truth")
    if result is None:
        return None
    return "sampled" if result.all_runs_checked else "sampled_thin"


def _symbolic_verdict(row: Row) -> str | None:
    result = _equivalent(row, "symbolic")
    if result is None:
        return None
    return "prehir_hir_proved" if result.band == "proven" else "prehir_hir_conditional"


def _verdicts(rows: list[Row]) -> dict[str, int]:
    counts = collections.Counter(strongest(row) for row in rows)
    return {verdict: counts[verdict] for verdict in STRONGEST}


def _decided(rows: list[Row], tiers: list[str]) -> dict[str, int]:
    return {tier: sum(row.tiers[tier].category in ("equivalent", "diverged")
                      for row in rows if tier in row.tiers) for tier in tiers}


def _tier_counts(results: list[TierResult]) -> dict[str, int]:
    counts = collections.Counter(result.category for result in results)
    tally = {category: counts[category] for category in REPORT_CATEGORIES}
    tally["decided"] = counts["equivalent"] + counts["diverged"]
    return tally


def _top_reasons(results: list[TierResult]) -> list[list]:
    """The most common reasons a tier gave for anything but `equivalent`, as
    [key, functions], most common first. A result with no reason counts
    under its category."""
    keys = collections.Counter(reason_key(result.reason) if result.reason else f"({result.category})"
                               for result in results if result.category != "equivalent")
    return [[key, n] for key, n in sorted(keys.items(), key=lambda kv: (-kv[1], kv[0]))[:TOP_REASONS]]


def _ground_truth_runs(rows: list[Row]) -> dict:
    """How many runs backed each ground-truth `equivalent`."""
    ground_truth = [result for result in (_equivalent(row, "ground_truth") for row in rows) if result is not None]
    full = sum(g.all_runs_checked for g in ground_truth)
    planned = collections.Counter("unknown" if g.planned is None else str(g.planned) for g in ground_truth)
    checked = [g.checked for g in ground_truth if g.checked is not None]
    return {"equivalent": len(ground_truth), "full": full, "thin": len(ground_truth) - full,
            "planned": dict(planned), "checked_min": min(checked) if checked else None}


def _symbolic_bands(rows: list[Row]) -> dict[str, int]:
    """The assurance bands of the symbolic `equivalent` results."""
    bands = collections.Counter(result.band or "none"
                                for result in (_equivalent(row, "symbolic") for row in rows) if result is not None)
    return dict(sorted(bands.items()))


def _splits(rows: list[Row], tiers: list[str]) -> dict:
    """The strongest verdicts and decided counts by arch, compiler and config."""
    splits = {}
    for dimension in SPLITS:
        groups = collections.defaultdict(list)
        for row in rows:
            groups[getattr(row, dimension)].append(row)
        splits[dimension] = {value: {"rows": len(group), "strongest": _verdicts(group),
                                     "decided": _decided(group, tiers)}
                             for value, group in sorted(groups.items())}
    return splits


def _results_by_tier(rows: list[Row]) -> dict[str, list[TierResult]]:
    """The results of each tier some row has, in TIERS order."""
    results = {tier: [row.tiers[tier] for row in rows if tier in row.tiers] for tier in TIERS}
    return {tier: tier_results for tier, tier_results in results.items() if tier_results}


def summarize(rows: list[Row], problems: dict[str, list[str]], run: dict) -> dict:
    """Coverage numbers for `rows`. The result does not depend on row order."""
    rows = sorted(rows, key=lambda r: (r.binary, r.address))
    results = _results_by_tier(rows)
    return {
        "rows": len(rows),
        "binaries": len({row.binary for row in rows}),
        "tiers": {tier: _tier_counts(tier_results) for tier, tier_results in results.items()},
        "strongest": _verdicts(rows),
        "ground_truth_runs": _ground_truth_runs(rows),
        "symbolic_bands": _symbolic_bands(rows),
        "splits": _splits(rows, list(results)),
        "reasons": {tier: _top_reasons(tier_results) for tier, tier_results in results.items()},
        "problems": {binary: list(messages) for binary, messages in sorted(problems.items())},
        "run": run,
    }


def _share(n: int, total: int) -> str:
    return f"{n} / {total} ({100 * n / total:.1f}%)" if total else f"{n} / 0"


def _render_header(summary: dict) -> list[str]:
    run = summary["run"]
    return ["## Verify coverage on the FreshBench sample", "",
            f"{summary['rows']} functions in {summary['binaries']} binaries.",
            *(f"- {name}: `{run[name]}`" for name in ("commit", "cli_sha256", "corpus_revision", "tier",
                                                        "runs", "seed") if name in run)]


def _render_tiers(summary: dict) -> list[str]:
    total = summary["rows"]
    lines = ["", "### Per tier", "",
             "| tier | decided | " + " | ".join(REPORT_CATEGORIES) + " |",
             "|---|" + "---:|" * (len(REPORT_CATEGORIES) + 1)]
    for tier, counts in summary["tiers"].items():
        cells = [_share(counts["decided"], total)] + [_share(counts[c], total) for c in REPORT_CATEGORIES]
        lines.append(f"| {tier} | " + " | ".join(cells) + " |")
    return lines


def _render_strongest(summary: dict) -> list[str]:
    total = summary["rows"]
    return ["", "### Strongest verdict per function", "", "| verdict | functions |", "|---|---:|",
            *(f"| {verdict} | {_share(n, total)} |" for verdict, n in summary["strongest"].items())]


def _planned_order(item: tuple[str, int]) -> tuple[bool, int]:
    """Numeric planned-run counts in order, then `unknown`."""
    count = item[0]
    return (False, int(count)) if count.isdigit() else (True, 0)


def _render_ground_truth_runs(summary: dict) -> list[str]:
    runs = summary["ground_truth_runs"]
    equivalent = runs["equivalent"]
    lines = ["", f"Ground-truth `equivalent`: {equivalent} functions; all planned runs checked on "
                 f"{_share(runs['full'], equivalent)}, fewer on {_share(runs['thin'], equivalent)}."]
    if runs["planned"]:
        by_count = sorted(runs["planned"].items(), key=_planned_order)
        lines.append("Of those, planned runs per function: "
                     + ", ".join(f"{count} on {n}" for count, n in by_count)
                     + f"; fewest runs checked: {runs['checked_min']}.")
    return lines


def _band_order(item: tuple[str, int]) -> tuple[int, str]:
    """Known bands strongest first, then any other band verify prints."""
    band = item[0]
    return (SYMBOLIC_BANDS.index(band) if band in SYMBOLIC_BANDS else len(SYMBOLIC_BANDS), band)


def _render_symbolic_bands(summary: dict) -> list[str]:
    bands = summary["symbolic_bands"]
    if not bands:
        return []
    by_band = sorted(bands.items(), key=_band_order)
    return ["", f"Symbolic `equivalent`: {sum(bands.values())} functions; by assurance band: "
                + ", ".join(f"{band} on {n}" for band, n in by_band)
                + ". Only `proven` holds for every input; the others count as `prehir_hir_conditional`."]


def _render_splits(summary: dict) -> list[str]:
    lines = []
    for dimension, groups in summary["splits"].items():
        lines += ["", f"### By {dimension}", "", f"| {dimension} | functions | " + " | ".join(STRONGEST) + " |",
                  "|---|---:|" + "---:|" * len(STRONGEST)]
        for value, group in groups.items():
            cells = [_share(group["strongest"][v], group["rows"]) for v in STRONGEST]
            lines.append(f"| {value} | {group['rows']} | " + " | ".join(cells) + " |")
    return lines


def _render_reasons(summary: dict) -> list[str]:
    total = summary["rows"]
    lines = ["", "### Most common non-equivalent reasons"]
    for tier, reasons in summary["reasons"].items():
        lines += ["", f"{tier}:", "", "| functions | reason |", "|---:|---|"]
        lines += [f"| {_share(n, total)} | {key} |" for key, n in reasons]
    return lines


def _render_problems(summary: dict) -> list[str]:
    if not summary["problems"]:
        return []
    return ["", "### Problems", "",
            *(f"- `{binary}`: {'; '.join(messages)}" for binary, messages in summary["problems"].items())]


RENDER_SECTIONS = (_render_header, _render_tiers, _render_strongest, _render_ground_truth_runs,
                   _render_symbolic_bands, _render_splits, _render_reasons, _render_problems)


def render(summary: dict) -> str:
    """The summary as Markdown. Every count carries its denominator."""
    lines = [line for section in RENDER_SECTIONS for line in section(summary)]
    lines += ["", "A `diverged` here is untriaged: the oracle has produced false verdicts before."]
    return "\n".join(lines) + "\n"


def _git(*args: str) -> str:
    return subprocess.run(["git", "-C", str(REPO_ROOT), *args], check=True, capture_output=True,
                          text=True).stdout.strip()


def _run_record(args: argparse.Namespace, samples: list[SampleBinary]) -> dict:
    """What `run.json` records: the inputs of the run and, written before any
    binary runs, what the report counts, so one that never finishes is still
    counted (as absent)."""
    return {"cli_sha256": corpus.digest(args.cli), "commit": _git("rev-parse", "HEAD"),
            "dirty": bool(_git("status", "--porcelain")), "corpus_revision": corpus.REVISION,
            "freshbench_commit": corpus.FRESHBENCH_COMMIT, "budget": args.budget, "tier": args.tier,
            "runs": args.runs, "seed": args.seed, "timeout": args.timeout,
            "units": sorted({"/".join(sample.path.split("/")[1:3]) for sample in samples}),
            "binaries": {sample.path: {"arch": sample.arch, "compiler": sample.compiler, "config": sample.config,
                                       "requested": [f"0x{a:x}" for a in sample.addresses]} for sample in samples}}


def _run_all(samples: list[SampleBinary], config: RunConfig, jobs: int):
    """Each binary's meta, as its `verify` finishes."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as pool:
        futures = [pool.submit(run_binary, sample, config) for sample in samples]
        for future in concurrent.futures.as_completed(futures):
            yield future.result()


def _print_result(meta: dict) -> bool:
    """Print one binary's result; False when `verify` failed or timed out."""
    print(f"{meta['seconds']:8.1f} s  {len(meta['requested']):4d} functions  "
          f"exit {meta['exit_code']}  {meta['binary']}", flush=True)
    if not meta["timed_out"] and meta["exit_code"] == 0:
        return True
    print(f"::warning::verify {'timed out' if meta['timed_out'] else 'failed'} on {meta['binary']}; "
          "its functions count as absent", flush=True)
    return False


def cmd_run(args: argparse.Namespace) -> int:
    if (args.out / "run.json").exists() or any(args.out.glob("*.meta.json")):
        raise ValueError(f"{args.out} already holds a run; give a new --out")
    samples = sample_binaries(corpus.manifest(args.root), args.root, args.budget)
    args.out.mkdir(parents=True, exist_ok=True)
    # Not `*.meta.json`: verify_gate.load_results reads those as binaries.
    (args.out / "run.json").write_text(json.dumps(_run_record(args, samples), indent=2, sort_keys=True) + "\n")
    print(f"{len(samples)} binaries, {sum(len(s.addresses) for s in samples)} functions", flush=True)
    sleigh_cache = Path(tempfile.mkdtemp(prefix="verify-coverage-sleigh-cache-"))
    try:
        config = RunConfig.from_args(args, sleigh_cache)
        failed = sum(not _print_result(meta) for meta in _run_all(samples, config, args.jobs))
    finally:
        shutil.rmtree(sleigh_cache, ignore_errors=True)
    return 1 if failed else 0


def cmd_report(args: argparse.Namespace) -> int:
    if not args.out.is_dir():
        raise FileNotFoundError(f"{args.out} is not a result directory")
    rows, problems = load_rows(args.out)
    run = read_run(args.out)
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
