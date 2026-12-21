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

import collections
import json
import re
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

import freshbench_corpus as corpus
import output_diff
from verify_gate import CATEGORIES, TIERS

# `verify`'s categories, plus one for a requested function with no result.
REPORT_CATEGORIES = (*CATEGORIES, "absent")
# The strongest verdict per function, strongest first (see `strongest`).
STRONGEST = ("diverged", "proved", "sampled", "sampled_thin", "concrete_only", "refused")
TIER_ARGS = {"all": TIERS, "concrete": ("concrete",), "ground-truth": ("ground_truth",), "symbolic": ("symbolic",)}
SPLITS = ("arch", "compiler", "config")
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
    nobody asked for is left out and reported."""
    rows: list[Row] = []
    problems: dict[str, list[str]] = collections.defaultdict(list)
    for meta_path in sorted(out.glob("*.meta.json")):
        meta = json.loads(meta_path.read_text())
        binary, arch = meta["binary"], meta["arch"]
        tiers = selected_tiers(meta.get("tier", "all"))
        if meta.get("timed_out"):
            problems[binary].append("fission_cli verify timed out")
        elif meta.get("exit_code") != 0:
            problems[binary].append(f"fission_cli verify exited {meta.get('exit_code')}")

        # verify may print a Thumb entry without the mode bit it was asked with.
        def key(address: int) -> int:
            return address & ~1 if arch == "armv7" else address

        requested = [int(a, 16) for a in meta["requested"]]
        wanted = {key(a) for a in requested}
        records: dict[int, dict] = {}
        jsonl = meta_path.with_name(meta_path.name[: -len(".meta.json")] + ".verify.jsonl")
        lines = jsonl.read_text().splitlines() if jsonl.exists() else []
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

    A divergence in any tier wins. A ground-truth `equivalent` without full
    denominators counts as thin: fewer runs checked than planned is weaker
    evidence. The concrete tier is blind to a bug PreHIR and HIR share, so
    its `equivalent` alone is the weakest verdict."""
    category = {tier: result.category for tier, result in row.tiers.items()}
    if "diverged" in category.values():
        return "diverged"
    if category.get("symbolic") == "equivalent":
        return "proved"
    ground_truth = row.tiers.get("ground_truth")
    if ground_truth is not None and ground_truth.category == "equivalent":
        full = bool(ground_truth.planned) and ground_truth.checked == ground_truth.planned
        return "sampled" if full else "sampled_thin"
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
        "ground_truth_runs": {"equivalent": len(ground_truth), "full": full, "thin": len(ground_truth) - full},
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
