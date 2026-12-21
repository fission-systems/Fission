"""Render CAQP matrix reports as JSON-compatible data or Markdown."""

from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any


def write_json(report: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    import json

    path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _table(headers: list[str], rows: list[list[str]]) -> list[str]:
    lines = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    for row in rows:
        lines.append("| " + " | ".join(row) + " |")
    return lines


def render_markdown(report: dict[str, Any]) -> str:
    inventory = report["inventory"]
    summary = report["summary"]
    lines: list[str] = [
        "# CAQP matrix report",
        "",
        "Generated from the checked-in rows, executable-entry promotion list, and",
        "language manifest. This is a mechanical CAQP evidence report, not an L7",
        "qualification claim and not a release gate.",
        "",
        "## Inventory",
        "",
    ]
    lines += _table(
        ["Item", "Count"],
        [
            ["Total rows", str(inventory["rows_total"])],
            ["Mapped rows", str(inventory["rows_mapped"])],
            ["Skipped rows", str(inventory["rows_skipped"])],
            ["Executable-entry promotion lines", str(inventory["executable_entries"])],
            ["Promoted processors", str(inventory["executable_processors"])],
            ["Mapped languages", str(inventory["languages"])],
            ["Loader records missing", str(summary.get("loader_evidence_missing", 0))],
        ],
    )
    lines += ["", "## Profile distribution", ""]
    profile_rows: list[list[str]] = []
    for profile, counts in summary["by_profile"].items():
        total = sum(counts.values())
        profile_rows.append(
            [
                profile,
                str(total),
                str(counts.get("pass", 0)),
                str(counts.get("xfail", 0)),
                str(counts.get("skip", 0)),
                str(counts.get("unknown", 0)),
            ]
        )
    lines += _table(
        ["Profile", "Rows", "Pass at achieved level", "Xfail", "Skip", "Unknown"],
        profile_rows,
    )
    lines += ["", "## Verdicts and achieved levels", ""]
    lines += _table(
        ["Verdict", "Rows"],
        [[key, str(value)] for key, value in summary["by_verdict"].items()],
    )
    lines += [""]
    lines += _table(
        ["Achieved level", "Rows"],
        [[key, str(value)] for key, value in sorted(summary["by_level"].items(), key=lambda kv: int(kv[0]))],
    )

    level_verdicts: dict[str, Counter[str]] = {str(level): Counter() for level in range(8)}
    for cell in report["cells"]:
        if cell["verdict"] == "skip":
            for level in range(8):
                level_verdicts[str(level)]["skip"] += 1
            continue
        for level in range(8):
            level_verdicts[str(level)][cell["levels"][str(level)]["verdict"]] += 1
    lines += ["", "## Per-level evidence", ""]
    rows = []
    for level in range(8):
        counts = level_verdicts[str(level)]
        rows.append(
            [
                f"L{level}",
                str(counts.get("pass", 0)),
                str(counts.get("xfail", 0)),
                str(counts.get("na", 0)),
                str(counts.get("refused", 0)),
                str(counts.get("unknown", 0)),
                str(counts.get("skip", 0)),
            ]
        )
    lines += _table(["Level", "Pass", "Xfail", "NA", "Refused", "Unknown", "Skip"], rows)

    lines += [
        "",
        "## Oracle scope",
        "",
        f"{len(report['oracles'])} entry-level promotion lines name execution-oracle tests.",
        "Those records prove only their recorded oracle cases; a promotion line does not",
        "upgrade every fixture row of that entry to L5, and row-level L5 remains unknown",
        "unless per-row evidence is supplied.",
        "",
        "## Command",
        "",
        "`PYTHONPATH=scripts/qualification python3 -m caqp report --json <out.json> --markdown <out.md>`",
        "",
    ]
    return "\n".join(lines)
