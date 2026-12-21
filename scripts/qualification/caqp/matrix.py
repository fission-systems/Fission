"""Build the CAQP combination matrix from canonical inventory and evidence."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from .evidence import EvidenceBook, EvidenceRecord
from .inventory import FixtureRow, Inventory
from .oracles import entry_oracles

SCHEMA_VERSION = 1
PROGRAM = "caqp"


def _level_result(verdict: str, evidence: list[str], note: str | None = None) -> dict[str, Any]:
    result: dict[str, Any] = {"verdict": verdict, "evidence": evidence}
    if note is not None:
        result["note"] = note
    return result


def _book_result(
    book: EvidenceBook, row_id: str, level: int
) -> tuple[str, list[str], str | None]:
    record = book.row_level(row_id, level)
    if record is None:
        return "unknown", [], None
    return record.verdict, list(record.evidence), record.note


def _row_cell(
    row: FixtureRow,
    inventory: Inventory,
    book: EvidenceBook,
) -> dict[str, Any]:
    profile = inventory.profile_for_processor(row.processor)
    levels: dict[str, dict[str, Any]] = {}
    if not row.mapped:
        for level in range(8):
            levels[str(level)] = _level_result(
                "skip",
                [f"rows.json skip: {row.skip or 'unmapped'}"],
                "row has no mapped Fission language/entry",
            )
        return {
            "profile": "unassigned",
            "language": row.language or "",
            "entry": row.entry or "",
            "processor": row.processor or "",
            "endian": row.endian,
            "address_bits": row.address_bits,
            "word_size": None,
            "abi": None,
            "compiler": None,
            "format": None,
            "opt_level": None,
            "provenance": "unlace-skipped-row",
            "loader": {"evidence": [], "relocations": None},
            "row_id": row.row_id,
            "level": -1,
            "verdict": "skip",
            "evidence": [f"skip: {row.skip or 'unmapped'}"],
            "levels": levels,
            "xfail": row.xfail,
            "not_run": [f"L{level}: skipped row" for level in range(8)],
        }

    registered = row.language in inventory.manifest_languages
    l0_record = book.row_level(row.row_id, 0)
    if l0_record is None:
        levels["0"] = _level_result(
            "unknown",
            [],
            (
                "no L0 qualification evidence; language is not in "
                "ghidra_language_manifest.json"
                if not registered
                else "manifest registration alone is not L0 qualification evidence"
            ),
        )
    elif l0_record.verdict == "fail":
        levels["0"] = _level_result("fail", list(l0_record.evidence), l0_record.note)
    elif l0_record.verdict == "pass" and not registered:
        levels["0"] = _level_result(
            "fail",
            list(l0_record.evidence),
            "L0 pass evidence contradicts missing language_manifest registration",
        )
    else:
        verdict = l0_record.verdict
        note = l0_record.note
        if registered:
            evidence = list(l0_record.evidence) + ["language_manifest"]
        else:
            evidence = list(l0_record.evidence)
            note = note or "language is not in ghidra_language_manifest.json"
        levels["0"] = _level_result(verdict, evidence, note)
    for level in (1, 2, 3):
        verdict, evidence, note = _book_result(book, row.row_id, level)
        levels[str(level)] = _level_result(verdict, evidence, note)

    if not row.has_emulate:
        levels["4"] = _level_result(
            "na",
            ["rows.json: no emulate cases"],
            "no mechanical execution case for this row",
        )
    else:
        verdict, evidence, note = _book_result(book, row.row_id, 4)
        levels["4"] = _level_result(verdict, evidence, note)

    for level in (5, 6, 7):
        verdict, evidence, note = _book_result(book, row.row_id, level)
        if level == 5 and verdict == "unknown":
            entry_tests = inventory.oracle_tests_for_entry(row.entry)
            if entry_tests:
                note = (
                    "entry-level oracle "
                    + ",".join(entry_tests)
                    + " does not establish row-level L5"
                )
            else:
                note = "no row-level independent oracle evidence"
        if level == 7 and verdict == "unknown":
            note = "matrix qualification is computed for cells/profiles, not single rows"
        levels[str(level)] = _level_result(verdict, evidence, note)

    # Highest contiguous level: `na` does not block progress, `unknown` does.
    achieved = -1
    for level in range(8):
        verdict = levels[str(level)]["verdict"]
        if verdict == "pass":
            achieved = level
        elif verdict == "na":
            continue
        else:
            break

    all_verdicts = [levels[str(level)]["verdict"] for level in range(8)]
    if "fail" in all_verdicts:
        verdict = "fail"
    elif "xfail" in all_verdicts:
        verdict = "xfail"
    elif achieved >= 0:
        verdict = "pass"
    else:
        verdict = "unknown"

    evidence: list[str] = []
    for level in range(8):
        entry = levels[str(level)]
        if entry["verdict"] in {"pass", "xfail", "refused", "na"}:
            for item in entry["evidence"]:
                if item not in evidence:
                    evidence.append(item)
    not_run = []
    for level in range(8):
        entry = levels[str(level)]
        if entry["verdict"] == "unknown":
            not_run.append(f"L{level}: no evidence")
        elif entry["verdict"] == "na":
            not_run.append(f"L{level}: {entry.get('note') or 'not applicable'}")

    return {
        "profile": profile.name if profile else "unknown",
        "language": row.language or "",
        "entry": row.entry or "",
        "processor": row.processor or "",
        "endian": row.endian,
        "address_bits": row.address_bits,
        "word_size": None,
        "abi": None,
        "compiler": None,
        "format": "raw",
        "opt_level": None,
        "provenance": "unlace-fixture",
        "loader": {"evidence": [], "relocations": None},
        "row_id": row.row_id,
        "level": achieved,
        "verdict": verdict,
        "evidence": evidence,
        "levels": levels,
        "xfail": row.xfail,
        "not_run": not_run,
    }


def build_matrix(
    inventory: Inventory,
    evidence_records: list[EvidenceRecord],
    *,
    generated_from: dict[str, str] | None = None,
    revision: str | None = None,
    fixture_digest: str | None = None,
    toolchain_fingerprint: str | None = None,
) -> dict[str, Any]:
    book = EvidenceBook(
        revision=revision,
        fixture_digest=fixture_digest,
        toolchain_fingerprint=toolchain_fingerprint,
    )
    book.extend(evidence_records)
    cells = [_row_cell(row, inventory, book) for row in inventory.rows]
    profiles = [profile.to_dict() for profile in inventory.profiles]

    by_profile: dict[str, Counter[str]] = defaultdict(Counter)
    by_verdict: Counter[str] = Counter()
    by_level: Counter[int] = Counter()
    for cell in cells:
        by_profile[cell["profile"]][cell["verdict"]] += 1
        by_verdict[cell["verdict"]] += 1
        by_level[cell["level"]] += 1

    oracle_records = entry_oracles(inventory)
    loader_missing = sum(1 for cell in cells if cell["verdict"] != "skip" and not cell["loader"]["evidence"])
    return {
        "schema_version": SCHEMA_VERSION,
        "program": PROGRAM,
        "generated_from": generated_from or {
            "rows": "crates/fission-sleigh/fixtures/unlace_processors/rows.json",
            "executable_entries": "crates/fission-sleigh/specs/executable-imported-entries.txt",
            "language_manifest": "crates/fission-sleigh/specs/ghidra_language_manifest.json",
        },
        "profiles": profiles,
        "inventory": {
            "rows_total": len(inventory.rows),
            "rows_mapped": len(inventory.mapped_rows),
            "rows_skipped": len(inventory.skipped_rows),
            "executable_entries": len(inventory.promoted_entries),
            "executable_processors": len({p.processor for p in inventory.promoted_entries}),
            "languages": len({row.language for row in inventory.mapped_rows if row.language}),
        },
        "oracles": oracle_records,
        "cells": cells,
        "summary": {
            "by_profile": {name: dict(counter) for name, counter in sorted(by_profile.items())},
            "by_verdict": dict(sorted(by_verdict.items())),
            "by_level": {str(level): count for level, count in sorted(by_level.items())},
            "loader_evidence_missing": loader_missing,
            "entry_oracles": len(oracle_records),
        },
    }
