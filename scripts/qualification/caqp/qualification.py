"""Top-level CAQP orchestration."""

from __future__ import annotations

from pathlib import Path
from typing import Iterable, Sequence

from .evidence import EvidenceBook, load_evidence, static_evidence
from .inventory import REPO_ROOT, load_inventory
from .matrix import build_matrix
from .runner import CheckResult, evidence_from_check_results


def build_report(
    root: Path = REPO_ROOT,
    *,
    evidence_paths: Sequence[Path] = (),
    check_results: Sequence[CheckResult] = (),
    profiles_dir: Path | None = None,
) -> dict:
    inventory = load_inventory(root, profiles_dir=profiles_dir)
    book = EvidenceBook()
    book.extend(evidence_from_check_results(inventory, check_results))
    if evidence_paths:
        book.extend(load_evidence(evidence_paths))
    # Static xfail/skip markers are applied last so an xfail marker can never
    # be overridden by a coarse runner pass.
    book.extend(static_evidence(inventory))
    return build_matrix(inventory, book.records)
