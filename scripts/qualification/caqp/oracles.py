"""Entry-level execution-oracle promotion records.

An entry line in ``executable-imported-entries.txt`` proves the recorded oracle
case for that entry, not every fixture row of that processor/language. CAQP
keeps these records separate from row-level L5 evidence for exactly that
reason.
"""

from __future__ import annotations

from typing import Any

from .inventory import Inventory


def entry_oracles(inventory: Inventory) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for promoted in inventory.promoted_entries:
        profile = inventory.profile_for_processor(promoted.processor)
        records.append(
            {
                "entry": promoted.entry,
                "processor": promoted.processor,
                "profile": profile.name if profile else "unknown",
                "oracle_tests": list(promoted.oracle_tests),
                "oracle_symbol_found": promoted.oracle_symbol_found,
                "scope": "entry-recorded-cases",
                "source": "crates/fission-sleigh/specs/executable-imported-entries.txt",
            }
        )
    return records
