#!/usr/bin/env python3
"""Phase 4 Juliet observation check.

Builds a small static, OMITGOOD harness subset of Juliet cases whose source
kind is console (stdin) or file (/tmp/file.txt), runs them under
`fission_cli sandbox --taint-evidence`, then reads the evidence ledger back
with `fission_cli sast --evidence` and counts observed results. Also reports
static check leads on entries without a harness when `--checks-reports-dir`
holds the Phase 3 reports.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from pathlib import Path

HARNESS_SOURCES = ("console", "file")


def sanitize(text: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", text)


def config_tag(entry: dict) -> str:
    debug = "debug" if entry.get("debug") else "no-debug"
    return f"{entry['compiler']}-{entry['opt']}-{debug}"


def compile_support(juliet_dir: Path, out_dir: Path, entry: dict) -> list[Path]:
    support = juliet_dir / "testcasesupport"
    directory = out_dir / "support" / config_tag(entry)
    directory.mkdir(parents=True, exist_ok=True)
    objects = []
    debug_flag = ["-g"] if entry.get("debug") else []
    for name in ("io.c", "std_thread.c"):
        obj = directory / name.replace(".c", ".o")
        if not obj.is_file():
            command = [
                entry["compiler"],
                "-c",
                f"-{entry['opt']}",
                *debug_flag,
                "-static",
                "-I",
                str(support),
                str(support / name),
                "-o",
                str(obj),
            ]
            result = subprocess.run(command, capture_output=True, text=True)
            if result.returncode != 0:
                raise RuntimeError(f"support compile failed: {result.stderr.strip()}")
        objects.append(obj)
    return objects


def compile_harness(
    entry: dict, juliet_dir: Path, out_dir: Path, support: list[Path]
) -> Path:
    directory = out_dir / "bin" / config_tag(entry)
    directory.mkdir(parents=True, exist_ok=True)
    binary = directory / sanitize(entry["id"])
    if binary.is_file():
        return binary
    debug_flag = ["-g"] if entry.get("debug") else []
    command = [
        entry["compiler"],
        f"-{entry['opt']}",
        *debug_flag,
        "-static",
        "-DOMITGOOD",
        "-DINCLUDEMAIN",
        "-I",
        str(juliet_dir / "testcasesupport"),
        entry["source_file"],
        *[str(obj) for obj in support],
        "-lpthread",
        "-lm",
        "-o",
        str(binary),
    ]
    result = subprocess.run(command, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(
            f"harness compile failed: {result.stderr.strip().splitlines()[-1] if result.stderr else 'failed'}"
        )
    return binary


def run_cli(argv: list[str], timeout: int) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env.setdefault("FISSION_BENCHMARK_NO_CACHE", "1")
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env)


def observe_entry(
    entry: dict,
    juliet_dir: Path,
    out_dir: Path,
    cli: str,
    timeout: int,
) -> dict:
    try:
        support = compile_support(juliet_dir, out_dir, entry)
        binary = compile_harness(entry, juliet_dir, out_dir, support)
    except Exception as error:  # noqa: BLE001 - report per entry
        return {"id": entry["id"], "cwe": entry["cwe"], "source_kind": entry["source_kind"],
                "compiled": False, "error": str(error)}
    ledger = out_dir / "ledgers" / f"{sanitize(entry['id'])}.json"
    ledger.parent.mkdir(parents=True, exist_ok=True)
    if ledger.exists():
        ledger.unlink()
    sandbox_args = [
        cli,
        "sandbox",
        str(binary),
        "--taint-evidence",
        str(ledger),
        "--max-inst",
        "5000000",
        "--json",
    ]
    if entry["source_kind"] == "console":
        sandbox_args.extend(["--stdin-mock", "TEST_INPUT\n"])
    try:
        run = run_cli(sandbox_args, timeout)
    except subprocess.TimeoutExpired:
        return {"id": entry["id"], "cwe": entry["cwe"], "source_kind": entry["source_kind"],
                "compiled": True, "error": f"sandbox timeout after {timeout}s"}
    claims = 0
    if ledger.is_file():
        try:
            claims = len(json.loads(ledger.read_text()).get("claims", []))
        except json.JSONDecodeError:
            claims = 0
    sast = None
    if ledger.is_file():
        try:
            sast = run_cli(
                [cli, "sast", str(binary), "--evidence", str(ledger), "--json", "--no-db"],
                timeout,
            )
        except subprocess.TimeoutExpired:
            sast = None
    results = []
    if sast is not None and sast.returncode == 0:
        try:
            results = json.loads(sast.stdout).get("results", [])
        except json.JSONDecodeError:
            results = []
    bad_names = set(entry.get("bad_functions") or [])
    relevant = [
        result
        for result in results
        if result.get("function") in bad_names
        or "bad" in (result.get("function") or "").lower()
    ]
    observed = [result for result in relevant if result.get("tier") == "observed"]
    unknown = [result for result in relevant if result.get("tier") == "unknown"]
    leads = [result for result in relevant if result.get("tier") == "lead"]
    return {
        "id": entry["id"],
        "cwe": entry["cwe"],
        "source_kind": entry["source_kind"],
        "compiled": True,
        "sandbox_exit": run.returncode,
        "claims": claims,
        "bad_results": len(relevant),
        "lead_results": len(leads),
        "unknown_results": len(unknown),
        "observed_results": len(observed),
        "observed_checks": sorted({result["check"] for result in observed}),
        "error": None if run.returncode == 0 else (run.stderr.strip().splitlines()[-1] if run.stderr.strip() else "sandbox failed"),
    }


def harness_classes(entries: list[dict], config: str) -> dict:
    out = {"console": 0, "file": 0, "no_harness": 0}
    for entry in entries:
        if config_tag(entry) != config:
            continue
        if entry["source_kind"] in HARNESS_SOURCES:
            out[entry["source_kind"]] += 1
        else:
            out["no_harness"] += 1
    return out


def count_cached_leads(entries: list[dict], config: str, reports_dir: Path) -> dict:
    totals = defaultdict(lambda: defaultdict(int))
    for entry in entries:
        if config_tag(entry) != config:
            continue
        path = reports_dir / f"{sanitize(entry['id'])}.json"
        if not path.is_file():
            continue
        try:
            report = json.loads(path.read_text())
        except json.JSONDecodeError:
            continue
        klass = entry["source_kind"] if entry["source_kind"] in HARNESS_SOURCES else "no_harness"
        bucket = totals[klass]
        bucket["binaries"] += 1
        for result in report.get("results", []):
            tier = result.get("tier")
            if tier == "lead":
                bucket["lead_results"] += 1
            elif tier == "unknown":
                bucket["unknown_results"] += 1
            elif tier == "observed":
                bucket["observed_results"] += 1
    return {klass: dict(values) for klass, values in totals.items()}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--juliet-dir", required=True, type=Path)
    parser.add_argument("--cli", required=True)
    parser.add_argument("--config", default="gcc-O0-no-debug")
    parser.add_argument("--variants", default="01,02,03,04")
    parser.add_argument("--out-dir", required=True, type=Path)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--json-out", type=Path)
    parser.add_argument("--checks-reports-dir", type=Path)
    parser.add_argument("--jobs", type=int, default=min(4, os.cpu_count() or 1))
    parser.add_argument("--timeout", type=int, default=120)
    args = parser.parse_args()

    manifest = json.loads(args.manifest.read_text())
    variants = {v.strip() for v in args.variants.split(",") if v.strip()}
    selected = [
        entry
        for entry in manifest["entries"]
        if config_tag(entry) == args.config
        and entry["variant"] in variants
        and entry["source_kind"] in HARNESS_SOURCES
    ]
    args.out_dir.mkdir(parents=True, exist_ok=True)
    # Juliet file-source cases read /tmp/file.txt on Linux.
    file_fixture = Path("/tmp/file.txt")
    if not file_fixture.exists():
        try:
            file_fixture.write_text("TEST_INPUT\n")
        except OSError:
            pass

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futures = [
            pool.submit(
                observe_entry, entry, args.juliet_dir, args.out_dir, args.cli, args.timeout
            )
            for entry in selected
        ]
        for future in concurrent.futures.as_completed(futures):
            results.append(future.result())
    results.sort(key=lambda row: row["id"])

    classes = harness_classes(manifest["entries"], args.config)
    cached = (
        count_cached_leads(manifest["entries"], args.config, args.checks_reports_dir)
        if args.checks_reports_dir
        else {}
    )
    totals = {
        "selected": len(selected),
        "compiled": sum(1 for row in results if row.get("compiled")),
        "with_claims": sum(1 for row in results if row.get("claims", 0) > 0),
        "bad_results": sum(row.get("bad_results", 0) for row in results),
        "lead_results": sum(row.get("lead_results", 0) for row in results),
        "unknown_results": sum(row.get("unknown_results", 0) for row in results),
        "observed_results": sum(row.get("observed_results", 0) for row in results),
    }
    data = {
        "config": args.config,
        "variants": sorted(variants),
        "classes": classes,
        "totals": totals,
        "cached_leads": cached,
        "entries": results,
    }
    lines = [
        "# Juliet emulator observation (Phase 4)",
        "",
        "Commands:",
        "",
        "```bash",
        "python3 scripts/sast/juliet_observe.py \\",
        "  --manifest ~/juliet-build/manifest.json --juliet-dir ~/juliet/C \\",
        "  --cli ~/Fission/target/quick-release/fission_cli \\",
        "  --config gcc-O0-no-debug --variants 01,02,03,04 \\",
        "  --out-dir ~/juliet-observe \\",
        "  --checks-reports-dir ~/juliet-reports/checks \\",
        "  --out docs/validation/2026-12-26-juliet-observation.md \\",
        "  --json-out ~/juliet-observe/observation.json --jobs 4",
        "```",
        "",
        "Harness subset: static `-DOMITGOOD` binaries so only the `bad` function runs; "
        "console cases use `--stdin-mock TEST_INPUT`, file cases read `/tmp/file.txt`. "
        "Results are restricted to the testcase's `bad` function(s).",
        "",
        f"Config `{args.config}`, variants `{','.join(sorted(variants))}`: "
        f"{classes['console']} console-harness entries, {classes['file']} file-harness entries, "
        f"{classes['no_harness']} entries without a harness.",
        "",
        "| cwe | source | binaries | compiled | with taint claims | bad-fn results | lead tier | unknown tier | observed tier |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    by_cwe = defaultdict(lambda: defaultdict(int))
    for row in results:
        key = (row["cwe"], row["source_kind"])
        bucket = by_cwe[key]
        bucket["binaries"] += 1
        if row.get("compiled"):
            bucket["compiled"] += 1
        if row.get("claims", 0) > 0:
            bucket["with_claims"] += 1
        for field in ("bad_results", "lead_results", "unknown_results", "observed_results"):
            bucket[field] += row.get(field, 0)
    for (cwe, source_kind), bucket in sorted(by_cwe.items()):
        lines.append(
            f"| {cwe} | {source_kind} | {bucket['binaries']} | {bucket['compiled']} | "
            f"{bucket['with_claims']} | {bucket['bad_results']} | {bucket['lead_results']} | "
            f"{bucket['unknown_results']} | {bucket['observed_results']} |"
        )
    lines.extend(
        [
            "",
            f"Totals: {totals['compiled']}/{totals['selected']} compiled, "
            f"{totals['with_claims']} with taint claims, {totals['bad_results']} bad-function "
            f"results ({totals['lead_results']} lead, {totals['unknown_results']} unknown, "
            f"{totals['observed_results']} observed).",
            "",
        ]
    )
    if cached:
        lines.extend(
            [
                "## Static leads by harness availability (from Phase 3 reports)",
                "",
                "| harness | binaries | lead results | unknown results | observed results |",
                "|---|---:|---:|---:|---:|",
            ]
        )
        for klass in ("console", "file", "no_harness"):
            bucket = cached.get(klass, {})
            lines.append(
                f"| {klass} | {bucket.get('binaries', 0)} | {bucket.get('lead_results', 0)} | "
                f"{bucket.get('unknown_results', 0)} | {bucket.get('observed_results', 0)} |"
            )
        lines.append("")
    errors = [row for row in results if row.get("error") or not row.get("compiled")]
    if errors:
        lines.append("Failures:")
        for row in errors[:30]:
            lines.append(f"- `{row['id']}`: {row.get('error')}")
        lines.append("")
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text("\n".join(lines))
    if args.json_out:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")
    print(
        f"wrote {args.out}: {totals['with_claims']}/{totals['selected']} with claims, "
        f"{totals['observed_results']} observed results",
        file=sys.stderr,
    )
    return 0 if results else 1


if __name__ == "__main__":
    raise SystemExit(main())
