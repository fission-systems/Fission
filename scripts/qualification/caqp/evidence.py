"""CAQP evidence records and validation."""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from pathlib import Path
from typing import Any, Iterable

SCHEMA_VERSION = 1
LEVELS = tuple(range(8))
VERDICTS = frozenset({"pass", "fail", "xfail", "skip", "refused", "na", "unknown"})
SCOPES = frozenset({"row", "entry", "cell", "profile"})


class EvidenceError(ValueError):
    """Raised when an evidence record is malformed."""


@dataclass(frozen=True)
class EvidenceRecord:
    level: int
    verdict: str
    evidence: tuple[str, ...]
    source: str
    scope: str = "row"
    row_id: str | None = None
    entry: str | None = None
    language: str | None = None
    command: str | None = None
    exit_code: int | None = None
    note: str | None = None
    schema_version: int = SCHEMA_VERSION

    def validate(self) -> None:
        if self.schema_version != SCHEMA_VERSION:
            raise EvidenceError(f"unsupported evidence schema_version {self.schema_version}")
        if self.level not in LEVELS:
            raise EvidenceError(f"evidence level {self.level} is outside 0..7")
        if self.verdict not in VERDICTS:
            raise EvidenceError(f"invalid evidence verdict {self.verdict!r}")
        if self.scope not in SCOPES:
            raise EvidenceError(f"invalid evidence scope {self.scope!r}")
        if not self.evidence:
            raise EvidenceError("evidence record must name at least one evidence source")
        if self.scope == "row" and not self.row_id:
            raise EvidenceError("row-scoped evidence needs a row_id")
        if self.scope == "entry" and not self.entry:
            raise EvidenceError("entry-scoped evidence needs an entry")

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        return {
            "schema_version": self.schema_version,
            "level": self.level,
            "verdict": self.verdict,
            "evidence": list(self.evidence),
            "source": self.source,
            "scope": self.scope,
            "row_id": self.row_id,
            "entry": self.entry,
            "language": self.language,
            "command": self.command,
            "exit_code": self.exit_code,
            "note": self.note,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EvidenceRecord":
        if not isinstance(data, dict):
            raise EvidenceError("evidence record must be a JSON object")
        evidence = data.get("evidence")
        if not isinstance(evidence, list) or not all(isinstance(x, str) for x in evidence):
            raise EvidenceError("evidence must be a list of strings")
        try:
            record = cls(
                schema_version=int(data.get("schema_version", SCHEMA_VERSION)),
                level=int(data["level"]),
                verdict=str(data["verdict"]),
                evidence=tuple(evidence),
                source=str(data["source"]),
                scope=str(data.get("scope", "row")),
                row_id=data.get("row_id"),
                entry=data.get("entry"),
                language=data.get("language"),
                command=data.get("command"),
                exit_code=data.get("exit_code"),
                note=data.get("note"),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise EvidenceError(f"malformed evidence record: {exc}") from exc
        record.validate()
        return record


@dataclass
class EvidenceBook:
    records: list[EvidenceRecord] = field(default_factory=list)

    def add(self, record: EvidenceRecord) -> None:
        record.validate()
        self.records.append(record)

    def row_level(self, row_id: str, level: int) -> EvidenceRecord | None:
        """Latest row-scoped record for ``(row_id, level)``; entry records never match."""
        found: EvidenceRecord | None = None
        for record in self.records:
            if record.scope == "row" and record.row_id == row_id and record.level == level:
                found = record
        return found

    def entry_records(self) -> list[EvidenceRecord]:
        return [record for record in self.records if record.scope == "entry"]

    def extend(self, records: Iterable[EvidenceRecord]) -> None:
        for record in records:
            self.add(record)


def load_evidence(paths: Iterable[Path]) -> list[EvidenceRecord]:
    records: list[EvidenceRecord] = []
    for path in paths:
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                records.append(EvidenceRecord.from_dict(json.loads(line)))
            except (json.JSONDecodeError, EvidenceError) as exc:
                raise EvidenceError(f"{path}:{line_number}: {exc}") from exc
    return records


def write_evidence(path: Path, records: Iterable[EvidenceRecord]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for record in records:
            handle.write(json.dumps(record.to_dict(), sort_keys=True) + "\n")


def static_evidence(inventory) -> list[EvidenceRecord]:
    """Evidence already stated by checked-in row metadata.

    This records only xfails (never a pass) and skips; actual check results
    come from ``runner.py`` or an evidence JSONL file.
    """
    records: list[EvidenceRecord] = []
    for row in inventory.rows:
        if not row.mapped:
            # Skip is represented at the matrix cell level; keep one record
            # so an evidence file dump still explains why the row is excluded.
            records.append(
                EvidenceRecord(
                    level=0,
                    verdict="skip",
                    evidence=(f"rows.json skip: {row.skip}",),
                    source="rows.json",
                    scope="row",
                    row_id=row.row_id,
                    language=row.language,
                )
            )
            continue
        xfails = row.xfail_dict()
        if "decode" in xfails:
            reason = xfails["decode"]
            for level in (1, 2):
                records.append(
                    EvidenceRecord(
                        level=level,
                        verdict="xfail",
                        evidence=(f"rows.json xfail.decode: {reason}",),
                        source="rows.json",
                        scope="row",
                        row_id=row.row_id,
                        language=row.language,
                        note="decode/lift xfail marker",
                    )
                )
        if "decomp" in xfails:
            reason = xfails["decomp"]
            records.append(
                EvidenceRecord(
                    level=3,
                    verdict="xfail",
                    evidence=(f"rows.json xfail.decomp: {reason}",),
                    source="rows.json",
                    scope="row",
                    row_id=row.row_id,
                    language=row.language,
                    note="decompile xfail marker",
                )
            )
        for reason in row.emulate_xfail_reasons():
            records.append(
                EvidenceRecord(
                    level=4,
                    verdict="xfail",
                    evidence=(f"rows.json emulate xfail: {reason}",),
                    source="rows.json",
                    scope="row",
                    row_id=row.row_id,
                    language=row.language,
                    note="mechanical emulation xfail marker",
                )
            )
    return records
