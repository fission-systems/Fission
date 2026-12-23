#!/usr/bin/env python3
"""Measure how close each non-x86 build of a fixture is to its x86-64 build.

For every source in SOURCES and every target suffix in TARGETS, runs

    <cli> verify crates/fission-dir/fixtures/multi_arch_<source>_<suffix>_o2.elf \
        --all --tier ground-truth --runs 64 --json

and counts the functions (except `_start`, the harness entry) per verify
category. A row is "at x86 level" when it has no Diverged function and at
least as many Equivalent functions as the x86-64 build of the same source.
That is the bar of docs/superpowers/specs/2026-12-21-multi-arch-x86-parity-design.md;
the table measures it, it does not prove semantic equivalence beyond what
`verify` checked.

Usage:
    python3 scripts/test/multi_arch_parity.py --cli target/quick-release/fission_cli \
        [--label <commit>] [--write docs/validation/multi-arch-parity.md] [--json]
        [--require-no-divergence]

Stdlib only. Missing fixtures are reported as rows with `missing` set.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import shlex
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
FIXTURES = Path("crates/fission-dir/fixtures")
SOURCES = ("core", "calls")
TARGETS = (
    "x86_64",
    "i686",
    "aarch64",
    "arm32",
    "thumbv7",
    "riscv32",
    "riscv64",
    "loongarch64",
    "s390x",
    "ppc32",
    "ppc64",
    "ppc64le",
    "mips32be",
    "mips32le",
    "mips64le",
    "sparc64",
)
CATEGORIES = ("equivalent", "diverged", "suspect", "inconclusive", "unsupported", "harness")
RUNS = 64
REFERENCE = "x86_64"


def parse_records(text: str) -> list[dict]:
    """Split the concatenated JSON objects `verify --json` prints."""
    decoder = json.JSONDecoder()
    records: list[dict] = []
    index = 0
    while index < len(text):
        while index < len(text) and text[index].isspace():
            index += 1
        if index >= len(text):
            break
        record, index = decoder.raw_decode(text, index)
        records.append(record)
    return records


def summarize(records: list[dict]) -> dict[str, int]:
    """Count verify categories over every function but `_start`.

    A record without a ground-truth category (a function verify could not
    even start on) counts as unsupported.
    """
    counts = {category: 0 for category in CATEGORIES}
    for record in records:
        if record.get("name") == "_start":
            continue
        category = (record.get("ground_truth") or {}).get("category")
        counts[category if category in counts else "unsupported"] += 1
    return counts


def parity_rows(results: dict[tuple[str, str], dict[str, int]]) -> list[dict]:
    """One row per (source, suffix), compared with that source's x86-64 row."""
    rows: list[dict] = []
    for (source, suffix), counts in results.items():
        reference = results.get((source, REFERENCE))
        reference_equivalent = None if reference is None else reference.get("equivalent", 0)
        row = {"source": source, "suffix": suffix}
        for category in CATEGORIES:
            row[category] = counts.get(category, 0)
        row["missing"] = bool(counts.get("missing", False))
        row["x86_64_equivalent"] = reference_equivalent
        row["at_x86_level"] = (
            not row["missing"]
            and reference_equivalent is not None
            and row["diverged"] == 0
            and row["equivalent"] >= reference_equivalent
        )
        rows.append(row)
    return rows


def fixture_path(source: str, suffix: str) -> Path:
    return FIXTURES / f"multi_arch_{source}_{suffix}_o2.elf"


def verify(cli: str, elf: Path) -> list[dict]:
    completed = subprocess.run(
        [cli, "verify", str(elf), "--all", "--tier", "ground-truth", "--runs", str(RUNS), "--json"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    records = parse_records(completed.stdout)
    if not records:
        raise RuntimeError(
            f"verify printed no records for {elf} (exit {completed.returncode}): "
            f"{completed.stderr.strip()[-400:]}"
        )
    return records


def measure(cli: str) -> dict[tuple[str, str], dict[str, int]]:
    results: dict[tuple[str, str], dict[str, int]] = {}
    for source in SOURCES:
        for suffix in TARGETS:
            elf = fixture_path(source, suffix)
            if not (REPO_ROOT / elf).is_file():
                results[(source, suffix)] = {"missing": True}
                continue
            results[(source, suffix)] = summarize(verify(cli, elf))
    return results


def cli_version(cli: str) -> str:
    completed = subprocess.run([cli, "--version"], capture_output=True, text=True, check=False)
    return completed.stdout.strip() or completed.stderr.strip()


def render_markdown(rows: list[dict], version: str, command: str, label: str | None = None) -> str:
    lines = [
        "# Multi-architecture parity with x86-64",
        "",
        "Generated by `scripts/test/multi_arch_parity.py`; do not edit by hand.",
        "",
        f"- Date: {_dt.date.today().isoformat()}",
        f"- CLI: `{version}`" + (f" ({label})" if label else ""),
        f"- Command: `{command}`",
        f"- Each fixture: `fission_cli verify <elf> --all --tier ground-truth --runs {RUNS} --json`;"
        " counts exclude `_start`.",
        "- At x86 level: no Diverged function and at least as many Equivalent functions as the"
        " x86-64 build of the same source.",
        "",
        "| Source | Target | Equivalent | Diverged | Suspect | Inconclusive | Unsupported | Harness"
        " | x86-64 Equivalent | At x86 level |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|:---:|",
    ]
    for row in rows:
        if row["missing"]:
            lines.append(f"| {row['source']} | {row['suffix']} | missing fixture |||||||| no |")
            continue
        reference = "-" if row["x86_64_equivalent"] is None else str(row["x86_64_equivalent"])
        cells = [str(row[category]) for category in CATEGORIES]
        lines.append(
            f"| {row['source']} | {row['suffix']} | "
            + " | ".join(cells)
            + f" | {reference} | {'yes' if row['at_x86_level'] else 'no'} |"
        )
    at_level = sum(1 for row in rows if row["at_x86_level"])
    lines += ["", f"{at_level} of {len(rows)} rows at x86 level.", ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--cli", required=True, help="path to fission_cli")
    parser.add_argument("--write", type=Path, help="write the Markdown table to this path")
    parser.add_argument("--json", action="store_true", help="print the rows as JSON")
    parser.add_argument("--label", help="which build the CLI is, e.g. its commit")
    parser.add_argument(
        "--require-no-divergence",
        action="store_true",
        help="exit 1 when any row has a Diverged function",
    )
    args = parser.parse_args(argv)

    rows = parity_rows(measure(args.cli))
    command = shlex.join(
        ["python3", "scripts/test/multi_arch_parity.py"]
        + [a for a in (argv if argv is not None else sys.argv[1:]) if a != "--json"]
    )
    markdown = render_markdown(rows, cli_version(args.cli), command, args.label)
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        print(markdown)
    if args.write:
        (REPO_ROOT / args.write).write_text(markdown, encoding="utf-8")
    if args.require_no_divergence and any(row["diverged"] for row in rows):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
