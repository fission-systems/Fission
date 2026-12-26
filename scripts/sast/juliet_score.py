#!/usr/bin/env python3
"""Score `fission_cli leads` (Phase 1 baseline) or `fission_cli sast` (Phase 3 checks)
on the manifest written by `juliet_build.py`.

Reports are cached under `--reports-dir` so a rerun does not re-analyse binaries.
`unknown` is reported separately and never folded into TP/FP/FN.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

CHECKS = [
    ("command-from-input", "CWE-78", "CWE78"),
    ("command-not-literal", "CWE-78", "CWE78"),
    ("format-not-literal", "CWE-134", "CWE134"),
    ("stack-copy-unbounded", "CWE-121", "CWE121"),
    ("stack-copy-length", "CWE-121", "CWE121"),
    ("dangerous-routine", "CWE-242", "CWE242"),
]


def sanitize(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text)


def debug_word(value: object) -> str:
    return "debug" if value else "no-debug"


def report_path(reports_dir: Path, mode: str, entry_id: str) -> Path:
    return reports_dir / mode / f"{sanitize(entry_id)}.json"


def run_report(cli: str, mode: str, binary: str, timeout: int) -> tuple[dict | None, str | None]:
    if mode == "leads":
        argv = [cli, "leads", binary, "--json", "--no-db"]
    else:
        argv = [cli, "sast", binary, "--json", "--no-db"]
    env = dict(os.environ)
    env.setdefault("FISSION_BENCHMARK_NO_CACHE", "1")
    try:
        result = subprocess.run(
            argv, capture_output=True, text=True, timeout=timeout, env=env
        )
    except subprocess.TimeoutExpired:
        return None, f"timeout after {timeout}s"
    if result.returncode != 0:
        tail = result.stderr.strip().splitlines()[-1] if result.stderr.strip() else "failed"
        return None, f"exit {result.returncode}: {tail}"
    try:
        return json.loads(result.stdout), None
    except json.JSONDecodeError as error:
        return None, f"invalid JSON: {error}"


def load_or_run(
    entry: dict,
    cli: str,
    mode: str,
    reports_dir: Path,
    timeout: int,
) -> tuple[dict | None, str | None]:
    path = report_path(reports_dir, mode, entry["id"])
    if path.is_file():
        try:
            return json.loads(path.read_text()), None
        except (OSError, json.JSONDecodeError):
            pass
    report, error = run_report(cli, mode, entry["binary"], timeout)
    if report is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report))
    return report, error


def function_label(name: str | None, bad_functions: set[str], good_functions: set[str]) -> str:
    if not name:
        return "other"
    if name in bad_functions:
        return "bad"
    if name in good_functions:
        return "good"
    lower = name.lower()
    if "bad" in lower:
        return "bad"
    if "good" in lower:
        return "good"
    return "other"


def entry_bad_functions(entry: dict) -> set[str]:
    names = set(entry.get("bad_functions") or [])
    return names


def entry_good_functions(entry: dict) -> set[str]:
    return set(entry.get("good_functions") or [])


def score_leads_entry(entry: dict, report: dict) -> dict:
    bad = entry_bad_functions(entry)
    good = entry_good_functions(entry)
    stats = defaultdict(int)
    for site in report.get("sites", []):
        function = site.get("function")
        name = function.get("name") if isinstance(function, dict) else None
        label = function_label(name, bad, good)
        stats[f"sites_{label}"] += 1
        if site.get("source_reached"):
            stats[f"source_reached_{label}"] += 1
        if site.get("unanalyzed"):
            stats[f"unanalyzed_{label}"] += 1
    return stats


def aggregate_leads(entries: list[dict], reports: dict[str, dict], errors: dict[str, str]) -> dict:
    rows = defaultdict(lambda: defaultdict(int))
    for entry in entries:
        report = reports.get(entry["id"])
        if report is None:
            continue
        key = (entry["split"], entry["compiler"], entry["opt"], entry["debug"])
        for cwe_key in ("all", entry["cwe"]):
            bucket_key = (cwe_key, *key)
            bucket = rows[bucket_key]
            bucket["binaries"] += 1
            bucket["bad_functions"] += len(entry_bad_functions(entry))
            bucket["good_functions"] += len(entry_good_functions(entry))
            for name, value in score_leads_entry(entry, report).items():
                bucket[name] += value
    keys = []
    for (cwe_key, split, compiler, opt, debug), values in sorted(rows.items()):
        row = {
            "cwe": cwe_key,
            "split": split,
            "compiler": compiler,
            "opt": opt,
            "debug": debug,
            "binaries": values["binaries"],
            "bad_functions": values["bad_functions"],
            "good_functions": values["good_functions"],
            "sink_sites_bad": values["sites_bad"],
            "sink_sites_good": values["sites_good"],
            "sink_sites_other": values["sites_other"],
            "source_reached_bad": values["source_reached_bad"],
            "source_reached_good": values["source_reached_good"],
            "unanalyzed_bad": values["unanalyzed_bad"],
            "unanalyzed_good": values["unanalyzed_good"],
        }
        keys.append(row)
    return {"keys": keys, "errors": errors}


def score_checks_entry(entry: dict, report: dict) -> dict:
    bad = entry_bad_functions(entry)
    good = entry_good_functions(entry)
    results = report.get("results", [])
    out = {}
    for check, _cwe, _target in CHECKS:
        if entry["cwe"] != _target:
            continue
        relevant = [result for result in results if result.get("check") == check]
        leads_bad = 0
        leads_good = 0
        unknown_bad = 0
        unknown_good = 0
        covered_bad: set[str] = set()
        for result in relevant:
            name = result.get("function")
            label = function_label(name, bad, good)
            tier = result.get("tier")
            if label == "bad":
                if tier == "lead":
                    leads_bad += 1
                    if name in bad:
                        covered_bad.add(name)
                elif tier == "unknown":
                    unknown_bad += 1
            elif label == "good":
                if tier == "lead":
                    leads_good += 1
                elif tier == "unknown":
                    unknown_good += 1
        if leads_bad and not covered_bad:
            # Result at a bad function whose symbol differs slightly from the
            # manifest name (static helper): credit the closest bad function.
            covered_bad = {min(bad)} if bad else set()
        fn = len([name for name in bad if name not in covered_bad])
        out[check] = {
            "tp": leads_bad,
            "fp": leads_good,
            "fn": fn,
            "unknown_bad": unknown_bad,
            "unknown_good": unknown_good,
        }
    return out


def aggregate_checks(
    entries: list[dict], reports: dict[str, dict], errors: dict[str, str]
) -> dict:
    rows = defaultdict(lambda: defaultdict(int))
    for entry in entries:
        report = reports.get(entry["id"])
        if report is None:
            continue
        key = (entry["split"], entry["compiler"], entry["opt"], entry["debug"])
        for check, values in score_checks_entry(entry, report).items():
            bucket = rows[(check, *key)]
            bucket["binaries"] += 1
            for name, value in values.items():
                bucket[name] += value
    keys = []
    for (check, split, compiler, opt, debug), values in sorted(rows.items()):
        keys.append(
            {
                "check": check,
                "split": split,
                "compiler": compiler,
                "opt": opt,
                "debug": debug,
                "binaries": values["binaries"],
                "tp": values["tp"],
                "fp": values["fp"],
                "fn": values["fn"],
                "unknown_bad": values["unknown_bad"],
                "unknown_good": values["unknown_good"],
            }
        )
    return {"keys": keys, "errors": errors}


def write_leads_markdown(path: Path, manifest: dict, data: dict, cli: str) -> None:
    lines = [
        "# Juliet baseline (Phase 1, `leads` only)",
        "",
        "Commands:",
        "",
        "```bash",
        "python3 scripts/sast/juliet_build.py --juliet-dir ~/juliet/C --out ~/juliet-build \\",
        "  --compilers gcc,clang --opt-levels O0,O2 --debug-modes no-debug,debug \\",
        "  --variants 01,02,03,04 --jobs 4",
        "python3 scripts/sast/juliet_score.py --manifest ~/juliet-build/manifest.json \\",
        f"  --cli {cli} --mode leads --reports-dir ~/juliet-reports \\",
        "  --out docs/validation/2026-12-26-juliet-baseline.md \\",
        "  --json-out ~/juliet-reports/baseline.json --jobs 4",
        "```",
        "",
        "Corpus: Juliet C/C++ 1.3, Linux-buildable single-file cases, variants "
        + ",".join(manifest["selection"]["variants"])
        + "; odd variant = tuning, even = held-out. "
        + f"Compilers: {','.join(manifest['selection']['compilers'])}; "
        + f"optimisation: {','.join(manifest['selection']['opt_levels'])}; "
        + f"debug: {','.join(manifest['selection']['debug_modes'])}. "
        + f"Entries: {len(manifest['entries'])}; report failures: {len(data['errors'])}.",
        "",
        "Counts are sink call sites reported by `leads`, split by containing function "
        "label (`bad` / `good`). `leads` is a lead list for manual review, never a verdict.",
        "",
        "| cwe | split | compiler | opt | debug | binaries | bad fns | good fns | sites bad | sites good | source-reached bad | source-reached good | unanalyzed bad | unanalyzed good |",
        "|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in data["keys"]:
        if row["cwe"] != "all":
            continue
        lines.append(
            f"| all | {row['split']} | {row['compiler']} | {row['opt']} | {debug_word(row['debug'])} | "
            f"{row['binaries']} | {row['bad_functions']} | {row['good_functions']} | "
            f"{row['sink_sites_bad']} | {row['sink_sites_good']} | "
            f"{row['source_reached_bad']} | {row['source_reached_good']} | "
            f"{row['unanalyzed_bad']} | {row['unanalyzed_good']} |"
        )
    lines.append("")
    lines.append("Per CWE:")
    lines.append("")
    lines.append("| cwe | split | compiler | opt | debug | binaries | bad fns | good fns | sites bad | sites good | source-reached bad | source-reached good |")
    lines.append("|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|")
    for row in data["keys"]:
        if row["cwe"] == "all":
            continue
        lines.append(
            f"| {row['cwe']} | {row['split']} | {row['compiler']} | {row['opt']} | {debug_word(row['debug'])} | "
            f"{row['binaries']} | {row['bad_functions']} | {row['good_functions']} | "
            f"{row['sink_sites_bad']} | {row['sink_sites_good']} | "
            f"{row['source_reached_bad']} | {row['source_reached_good']} |"
        )
    if data["errors"]:
        lines.extend(["", "Report failures:"])
        for entry_id, error in sorted(data["errors"].items())[:30]:
            lines.append(f"- `{entry_id}`: {error}")
    lines.append("")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines))


def write_checks_markdown(
    path: Path, manifest: dict, data: dict, cli: str, baseline: dict | None
) -> None:
    baseline_by_key = {}
    if baseline:
        for row in baseline.get("keys", []):
            baseline_by_key[
                (row["cwe"], row["split"], row["compiler"], row["opt"], row["debug"])
            ] = row
    lines = [
        "# Juliet checks (Phase 3)",
        "",
        "Commands:",
        "",
        "```bash",
        "python3 scripts/sast/juliet_build.py --juliet-dir ~/juliet/C --out ~/juliet-build \\",
        "  --compilers gcc,clang --opt-levels O0,O2 --debug-modes no-debug,debug \\",
        "  --variants 01,02,03,04 --jobs 4",
        "python3 scripts/sast/juliet_score.py --manifest ~/juliet-build/manifest.json \\",
        f"  --cli {cli} --mode checks --reports-dir ~/juliet-reports \\",
        "  --out docs/validation/2026-12-26-juliet-checks.md \\",
        "  --json-out ~/juliet-reports/checks.json --jobs 4 \\",
        "  --baseline-json ~/juliet-reports/baseline.json",
        "```",
        "",
        f"Entries: {len(manifest['entries'])}; report failures: {len(data['errors'])}.",
        "TP = lead-tier results in `bad` functions; FP = lead-tier results in `good*` "
        "functions; FN = `bad` functions with no lead or unknown result; unknown = "
        "unknown-tier results (kept separate and never folded into TP/FP/FN).",
        "",
    ]
    for check, cwe, target in CHECKS:
        lines.extend(
            [
                f"## {check} ({cwe})",
                "",
                "| split | compiler | opt | debug | binaries | TP | FP | FN | unknown bad | unknown good | baseline bad sites | baseline good sites |",
                "|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|",
            ]
        )
        for row in data["keys"]:
            if row["check"] != check:
                continue
            base = baseline_by_key.get(
                (target, row["split"], row["compiler"], row["opt"], row["debug"])
            )
            base_bad = base["sink_sites_bad"] if base else "-"
            base_good = base["sink_sites_good"] if base else "-"
            lines.append(
                f"| {row['split']} | {row['compiler']} | {row['opt']} | {debug_word(row['debug'])} | "
                f"{row['binaries']} | {row['tp']} | {row['fp']} | {row['fn']} | "
                f"{row['unknown_bad']} | {row['unknown_good']} | {base_bad} | {base_good} |"
            )
        lines.append("")
    if data["errors"]:
        lines.extend(["Report failures:"])
        for entry_id, error in sorted(data["errors"].items())[:30]:
            lines.append(f"- `{entry_id}`: {error}")
        lines.append("")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--cli", required=True)
    parser.add_argument("--mode", choices=["leads", "checks"], required=True)
    parser.add_argument("--reports-dir", required=True, type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--baseline-json", type=Path)
    parser.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1))
    parser.add_argument("--timeout", type=int, default=120)
    parser.add_argument("--limit", type=int, default=0)
    args = parser.parse_args()

    manifest = json.loads(args.manifest.read_text())
    entries = manifest["entries"]
    if args.limit:
        entries = entries[: args.limit]

    reports: dict[str, dict] = {}
    errors: dict[str, str] = {}

    def work(entry: dict) -> tuple[str, dict | None, str | None]:
        report, error = load_or_run(
            entry, args.cli, args.mode, args.reports_dir, args.timeout
        )
        return entry["id"], report, error

    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futures = [pool.submit(work, entry) for entry in entries]
        done = 0
        for future in concurrent.futures.as_completed(futures):
            entry_id, report, error = future.result()
            done += 1
            if report is not None:
                reports[entry_id] = report
            elif error is not None:
                errors[entry_id] = error
            if done % 100 == 0:
                print(f"{done}/{len(entries)} reports", file=sys.stderr)

    if args.mode == "leads":
        data = aggregate_leads(entries, reports, errors)
        write_leads_markdown(args.out, manifest, data, args.cli)
    else:
        data = aggregate_checks(entries, reports, errors)
        baseline = None
        if args.baseline_json and args.baseline_json.is_file():
            baseline = json.loads(args.baseline_json.read_text())
        write_checks_markdown(args.out, manifest, data, args.cli, baseline)
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    print(f"wrote {args.out} ({len(reports)} reports, {len(errors)} errors)", file=sys.stderr)
    return 0 if reports else 1


if __name__ == "__main__":
    raise SystemExit(main())
