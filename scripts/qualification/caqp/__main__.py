"""CLI for the Cross-Architecture Qualification Program.

Examples::

    PYTHONPATH=scripts/qualification python3 -m caqp inventory
    PYTHONPATH=scripts/qualification python3 -m caqp plan
    PYTHONPATH=scripts/qualification python3 -m caqp report \
        --json /tmp/caqp.json --markdown /tmp/caqp.md
    PYTHONPATH=scripts/qualification python3 -m caqp report --execute
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .evidence import write_evidence
from .inventory import REPO_ROOT, load_inventory
from .qualification import build_report, qualification_context
from .report import render_markdown, write_json
from .runner import evidence_from_check_results, plan_checks, run_checks


def _cmd_inventory(args: argparse.Namespace) -> int:
    inventory = load_inventory(Path(args.root))
    payload = {
        "rows_total": len(inventory.rows),
        "rows_mapped": len(inventory.mapped_rows),
        "rows_skipped": len(inventory.skipped_rows),
        "executable_entries": len(inventory.promoted_entries),
        "languages": len(inventory.manifest_languages),
        "profiles": [profile.name for profile in inventory.profiles],
    }
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


def _cmd_plan(_args: argparse.Namespace) -> int:
    payload = [
        {
            "name": check.name,
            "command": list(check.command),
            "description": check.description,
            "levels": list(check.levels),
        }
        for check in plan_checks()
    ]
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    root = Path(args.root)
    results = []
    if args.execute:
        results = run_checks(root, args.only_check or None)
        inventory = load_inventory(root)
        context = qualification_context(root)
        records = evidence_from_check_results(
            inventory,
            results,
            revision=context["revision"],
            fixture_digest=context["fixture_digest"],
            toolchain_fingerprint=context["toolchain_fingerprint"],
        )
        if args.evidence_out:
            write_evidence(Path(args.evidence_out), records)
    report = build_report(
        root,
        evidence_paths=[Path(p) for p in args.evidence],
        check_results=results,
    )
    if args.json:
        write_json(report, Path(args.json))
    if args.markdown:
        path = Path(args.markdown)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(render_markdown(report), encoding="utf-8")
    if not args.json and not args.markdown:
        print(render_markdown(report))
    if args.strict:
        failed_level = any(
            cell["levels"][str(level)]["verdict"] == "fail"
            for cell in report["cells"]
            for level in range(8)
        )
        failed_check = any(result.status in {"fail", "error"} for result in results)
        if failed_level or failed_check:
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="caqp", description=__doc__)
    parser.add_argument("--root", default=str(REPO_ROOT), help="repository root")
    sub = parser.add_subparsers(dest="command", required=True)

    p_inv = sub.add_parser("inventory", help="print canonical CAQP inventory counts")
    p_inv.set_defaults(func=_cmd_inventory)

    p_plan = sub.add_parser("plan", help="print the existing checks CAQP reuses")
    p_plan.set_defaults(func=_cmd_plan)

    p_report = sub.add_parser("report", help="build a CAQP matrix report")
    p_report.add_argument("--evidence", action="append", default=[], help="evidence JSONL file")
    p_report.add_argument("--json", help="write matrix JSON here")
    p_report.add_argument("--markdown", help="write Markdown report here")
    p_report.add_argument("--execute", action="store_true", help="run the existing checks first")
    p_report.add_argument("--only-check", action="append", default=[], help="run only this check name")
    p_report.add_argument("--evidence-out", help="write runner evidence JSONL here")
    p_report.add_argument(
        "--strict",
        action="store_true",
        help="qualification gate mode: exit nonzero when a check or level fails",
    )
    p_report.set_defaults(func=_cmd_report)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
