"""Top-level CAQP orchestration."""

from __future__ import annotations

from dataclasses import replace
from functools import lru_cache
import hashlib
import os
from pathlib import Path
import platform
import subprocess
from typing import Iterable, Sequence

from .evidence import EvidenceBook, EvidenceRecord, load_evidence, static_evidence
from .inventory import (
    EXECUTABLE_ENTRIES_REL,
    MANIFEST_REL,
    REPO_ROOT,
    ROWS_REL,
    load_inventory,
)
from .matrix import build_matrix
from .runner import CheckResult, evidence_from_check_results


def detect_revision(root: Path) -> str | None:
    """Current git revision for the repository at ``root`` (env override allowed)."""
    override = os.environ.get("FISSION_CAQP_REVISION")
    if override:
        return override
    try:
        completed = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            capture_output=True,
            text=True,
            check=False,
            timeout=5,
        )
    except OSError:
        return None
    if completed.returncode != 0:
        return None
    revision = completed.stdout.strip()
    return revision or None


def compute_fixture_digest(root: Path) -> str:
    digest = hashlib.sha256()
    for relative in (ROWS_REL, EXECUTABLE_ENTRIES_REL, MANIFEST_REL):
        path = root / relative
        digest.update(str(relative).encode("utf-8"))
        digest.update(b"\0")
        if path.exists():
            digest.update(path.read_bytes())
        else:
            digest.update(b"<missing>")
        digest.update(b"\0")
    return digest.hexdigest()


@lru_cache(maxsize=1)
def toolchain_fingerprint() -> str:
    override = os.environ.get("FISSION_CAQP_TOOLCHAIN")
    if override:
        return override
    parts = [f"python={platform.python_version()}"]
    for command in (("cargo", "--version"), ("rustc", "--version")):
        try:
            completed = subprocess.run(
                list(command),
                capture_output=True,
                text=True,
                check=False,
                timeout=5,
            )
        except OSError:
            continue
        if completed.returncode == 0 and completed.stdout.strip():
            parts.append(f"{command[0]}={completed.stdout.strip()}")
    return ";".join(parts)


def qualification_context(root: Path) -> dict[str, str | None]:
    return {
        "revision": detect_revision(root),
        "fixture_digest": compute_fixture_digest(root),
        "toolchain_fingerprint": toolchain_fingerprint(),
    }


def bind_records(
    records: Iterable[EvidenceRecord],
    *,
    revision: str | None,
    fixture_digest: str | None,
    toolchain: str | None,
) -> list[EvidenceRecord]:
    bound: list[EvidenceRecord] = []
    for record in records:
        bound.append(
            replace(
                record,
                revision=record.revision if record.revision is not None else revision,
                fixture_digest=(
                    record.fixture_digest if record.fixture_digest is not None else fixture_digest
                ),
                toolchain_fingerprint=(
                    record.toolchain_fingerprint
                    if record.toolchain_fingerprint is not None
                    else toolchain
                ),
            )
        )
    return bound


def build_report(
    root: Path = REPO_ROOT,
    *,
    evidence_paths: Sequence[Path] = (),
    check_results: Sequence[CheckResult] = (),
    profiles_dir: Path | None = None,
) -> dict:
    inventory = load_inventory(root, profiles_dir=profiles_dir)
    context = qualification_context(root)
    revision = context["revision"]
    fixture_digest = context["fixture_digest"]
    toolchain = context["toolchain_fingerprint"]
    current_checks = bind_records(
        evidence_from_check_results(
            inventory,
            check_results,
            revision=revision,
            fixture_digest=fixture_digest,
            toolchain_fingerprint=toolchain,
        ),
        revision=revision,
        fixture_digest=fixture_digest,
        toolchain=toolchain,
    )
    current_static = bind_records(
        static_evidence(inventory),
        revision=revision,
        fixture_digest=fixture_digest,
        toolchain=toolchain,
    )
    external = list(load_evidence(evidence_paths)) if evidence_paths else []
    book = EvidenceBook(
        revision=revision,
        fixture_digest=fixture_digest,
        toolchain_fingerprint=toolchain,
    )
    # External evidence is historical: current execution results override it,
    # and stale-revision records are filtered by EvidenceBook. Static xfail/skip
    # markers come last so an xfail marker can never be overridden by a pass.
    book.extend(external)
    book.extend(current_checks)
    book.extend(current_static)
    return build_matrix(
        inventory,
        book.records,
        revision=revision,
        fixture_digest=fixture_digest,
        toolchain_fingerprint=toolchain,
    )
