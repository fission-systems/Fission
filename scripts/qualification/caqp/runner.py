"""Run or plan the existing Fission checks that feed CAQP evidence.

No second test framework is introduced: these are the checked-in Cargo
nextest targets and oracle suites.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import subprocess
import tempfile
from typing import Callable, Iterable, Sequence

from .evidence import EvidenceRecord
from .inventory import Inventory


@dataclass(frozen=True)
class CheckSpec:
    name: str
    command: tuple[str, ...]
    description: str
    levels: tuple[int, ...]


@dataclass(frozen=True)
class RowResult:
    row_id: str
    outcome: str  # pass | fail | xfail | unknown
    detail: str = ""


@dataclass(frozen=True)
class CheckResult:
    name: str
    command: tuple[str, ...]
    executed: bool
    exit_code: int | None
    status: str  # pass | fail | not-run | error
    row_results: tuple[RowResult, ...] = ()
    diagnostic: str | None = None

    @property
    def passed(self) -> bool:
        return self.status == "pass"


CHECKS: tuple[CheckSpec, ...] = (
    CheckSpec(
        name="spec_compile",
        command=("cargo", "nextest", "run", "-p", "fission-slacomp"),
        description="Compile checked-in SLEIGH specs and check pinned digests",
        levels=(0,),
    ),
    CheckSpec(
        name="spec_manifest",
        command=("cargo", "nextest", "run", "-p", "fission-sleigh-specs"),
        description="Packaged spec/manifest tests",
        levels=(0,),
    ),
    CheckSpec(
        name="check_a",
        command=(
            "cargo",
            "nextest",
            "run",
            "-p",
            "fission-sleigh",
            "--lib",
            "unlace_processor_smoke",
        ),
        description="Unlace row decode/lift smoke checks (a)",
        levels=(1, 2),
    ),
    CheckSpec(
        name="check_b",
        command=(
            "cargo",
            "nextest",
            "run",
            "-p",
            "fission-cli",
            "--test",
            "integration",
            "unlace_processor_smoke_cli",
        ),
        description="Unlace row decompile envelope/refusal checks (b)",
        levels=(3,),
    ),
    CheckSpec(
        name="check_c",
        command=(
            "cargo",
            "nextest",
            "run",
            "-p",
            "fission-cli",
            "--test",
            "integration",
            "unlace_processor_smoke_cli::emulated_rows_match_their_documented_intent",
        ),
        description="Unlace row mechanical emulation-intent checks (c)",
        levels=(4,),
    ),
    CheckSpec(
        name="oracles",
        command=(
            "cargo",
            "nextest",
            "run",
            "-p",
            "fission-emulator",
            "--test",
            "integration",
            "imported_elf_oracles",
        ),
        description="Imported-architecture execution oracle tests",
        levels=(5,),
    ),
)


def plan_checks(names: Iterable[str] | None = None) -> list[CheckSpec]:
    selected = set(names) if names is not None else None
    return [check for check in CHECKS if selected is None or check.name in selected]


ROW_RESULT_ENV = "FISSION_CAQP_ROW_RESULTS_DIR"
STRUCTURED_ROW_CHECKS = frozenset({"check_a", "check_b", "check_c"})


def _read_row_results(directory: Path) -> tuple[tuple[RowResult, ...], str | None]:
    by_row: dict[str, RowResult] = {}
    diagnostics: list[str] = []
    if not directory.exists():
        return (), None
    for path in sorted(directory.glob("*.jsonl")):
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                data = json.loads(line)
                row_id = str(data["row_id"])
                outcome = str(data["outcome"])
                detail = str(data.get("detail") or "")
            except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
                diagnostics.append(f"{path.name}:{line_number}: malformed row result: {exc}")
                continue
            if outcome not in {"pass", "fail", "xfail", "unknown"}:
                diagnostics.append(f"{path.name}:{line_number}: invalid row outcome {outcome!r}")
                outcome = "unknown"
            result = RowResult(row_id=row_id, outcome=outcome, detail=detail)
            previous = by_row.get(row_id)
            if previous is None or result.outcome == "fail":
                by_row[row_id] = result
    return tuple(by_row[key] for key in sorted(by_row)), ("; ".join(diagnostics) if diagnostics else None)


def run_checks(
    root: Path,
    names: Iterable[str] | None = None,
    *,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> list[CheckResult]:
    results: list[CheckResult] = []
    for check in plan_checks(names):
        structured = check.name in STRUCTURED_ROW_CHECKS
        row_results: tuple[RowResult, ...] = ()
        diagnostic: str | None = None
        with tempfile.TemporaryDirectory(prefix="caqp-row-results-") as temp_dir:
            row_result_dir = Path(temp_dir)
            env = os.environ.copy()
            if structured:
                env[ROW_RESULT_ENV] = str(row_result_dir)
            try:
                completed = runner(
                    list(check.command),
                    cwd=Path(root),
                    check=False,
                    capture_output=True,
                    text=True,
                    env=env,
                )
                status = "pass" if completed.returncode == 0 else "fail"
                exit_code = completed.returncode
            except (FileNotFoundError, OSError) as exc:
                status = "error"
                exit_code = None
                diagnostic = f"{type(exc).__name__}: {exc}"
            if structured:
                row_results, parse_diagnostic = _read_row_results(row_result_dir)
                if parse_diagnostic:
                    diagnostic = (
                        f"{diagnostic}; {parse_diagnostic}" if diagnostic else parse_diagnostic
                    )
        results.append(
            CheckResult(
                name=check.name,
                command=check.command,
                executed=True,
                exit_code=exit_code,
                status=status,
                row_results=row_results,
                diagnostic=diagnostic,
            )
        )
    return results


def _xfail_blocks(row, level: int) -> bool:
    xfails = row.xfail_dict()
    if level in (1, 2) and "decode" in xfails:
        return True
    if level == 3 and "decomp" in xfails:
        return True
    if level == 4 and row.emulate_xfail_reasons():
        return True
    return False


def evidence_from_check_results(
    inventory: Inventory,
    results: Sequence[CheckResult],
    *,
    revision: str | None = None,
    fixture_digest: str | None = None,
    toolchain_fingerprint: str | None = None,
) -> list[EvidenceRecord]:
    """Map check results to row-level evidence records.

    L0 requires both spec checks to pass; failed checks are explicit ``fail``,
    missing/infrastructure-failed checks are ``unknown``. Row-level checks
    consume structured results emitted by the test shards, so one failing row
    never turns every other row into a failure and a row that did not run is
    reported as ``unknown`` instead of inheriting a process exit code.
    Entry-level L5 oracle records stay ``scope="entry"`` and never become
    row-level L5 evidence.
    """
    records: list[EvidenceRecord] = []

    def bound(record: EvidenceRecord) -> EvidenceRecord:
        return EvidenceRecord(
            level=record.level,
            verdict=record.verdict,
            evidence=record.evidence,
            source=record.source,
            scope=record.scope,
            row_id=record.row_id,
            entry=record.entry,
            language=record.language,
            command=record.command,
            exit_code=record.exit_code,
            note=record.note,
            revision=revision,
            fixture_digest=fixture_digest,
            toolchain_fingerprint=toolchain_fingerprint,
            schema_version=record.schema_version,
        )

    by_name = {result.name: result for result in results}
    l0_names = ("spec_compile", "spec_manifest")
    l0_results = [(name, by_name.get(name)) for name in l0_names]
    if any(result is not None for _, result in l0_results):
        for row in inventory.mapped_rows:
            present = [(name, result) for name, result in l0_results if result is not None]
            failed = [(name, result) for name, result in present if result.status == "fail"]
            missing = [
                name
                for name, result in l0_results
                if result is None
                or not result.executed
                or result.status in {"error", "not-run"}
            ]
            evidence = tuple(
                f"{name}: {' '.join(result.command)}"
                for name, result in present
                if result.status != "not-run"
            )
            if failed:
                commands = " ; ".join(" ".join(result.command) for _, result in failed)
                note = "; ".join(
                    result.diagnostic
                    for _, result in failed
                    if result.diagnostic
                ) or "L0 spec compilation or digest validation failed"
                records.append(
                    bound(
                        EvidenceRecord(
                            level=0,
                            verdict="fail",
                            evidence=evidence or (f"{failed[0][0]}: failed",),
                            source="caqp-runner",
                            scope="row",
                            row_id=row.row_id,
                            language=row.language,
                            command=commands,
                            exit_code=failed[0][1].exit_code,
                            note=note,
                        )
                    )
                )
            elif not missing and all(result.status == "pass" for _, result in present):
                command = " ; ".join(" ".join(result.command) for _, result in present)
                records.append(
                    bound(
                        EvidenceRecord(
                            level=0,
                            verdict="pass",
                            evidence=evidence,
                            source="caqp-runner",
                            scope="row",
                            row_id=row.row_id,
                            language=row.language,
                            command=command,
                            exit_code=0,
                            note=None,
                        )
                    )
                )
            else:
                unknown_names = sorted(
                    set(missing)
                    | {
                        name
                        for name, result in present
                        if result.status in {"error", "not-run"}
                    }
                )
                diagnostic = "; ".join(
                    f"{name}: {result.diagnostic}"
                    for name, result in present
                    if result.diagnostic
                )
                note = "missing or unexecuted L0 evidence: " + ", ".join(
                    unknown_names or ["required L0 checks"]
                )
                if diagnostic:
                    note += f" ({diagnostic})"
                records.append(
                    bound(
                        EvidenceRecord(
                            level=0,
                            verdict="unknown",
                            evidence=evidence or ("L0 qualification checks not run",),
                            source="caqp-runner",
                            scope="row",
                            row_id=row.row_id,
                            language=row.language,
                            command=None,
                            exit_code=None,
                            note=note,
                        )
                    )
                )

    for result in results:
        if result.name in l0_names:
            continue
        if not result.executed:
            continue
        evidence = (f"{result.name}: {' '.join(result.command)}",)
        command = " ".join(result.command)
        if result.name == "oracles":
            if result.passed:
                for promoted in inventory.promoted_entries:
                    records.append(
                        bound(
                            EvidenceRecord(
                                level=5,
                                verdict="pass",
                                evidence=evidence,
                                source="caqp-runner",
                                scope="entry",
                                entry=promoted.entry,
                                language=None,
                                command=command,
                                exit_code=result.exit_code,
                                note="entry-scoped oracle result; does not upgrade fixture rows",
                            )
                        )
                    )
            continue
        if result.name not in STRUCTURED_ROW_CHECKS:
            continue

        if result.name == "check_a":
            target_rows = inventory.mapped_rows
            levels = (1, 2)
        elif result.name == "check_b":
            target_rows = inventory.mapped_rows
            levels = (3,)
        else:
            target_rows = [row for row in inventory.mapped_rows if row.has_emulate]
            levels = (4,)

        rows_by_id = {row.row_id: row for row in target_rows}
        structured_by_id = {item.row_id: item for item in result.row_results}
        for row in target_rows:
            structured = structured_by_id.get(row.row_id)
            verdict: str
            note: str | None
            if structured is None:
                verdict = "unknown"
                note = (
                    result.diagnostic
                    or (
                        f"no structured row result from {result.name} "
                        f"(command exit {result.exit_code}); process status is not row evidence"
                    )
                )
            elif structured.outcome == "pass":
                if result.name == "check_b" and row.runtime_status != "executable_candidate":
                    verdict = "refused"
                    note = "compile-only id is expected to be refused"
                else:
                    verdict = "pass"
                    note = structured.detail or None
            elif structured.outcome == "xfail":
                verdict = "xfail"
                note = structured.detail or None
            elif structured.outcome == "fail":
                verdict = "fail"
                note = structured.detail or None
            else:
                verdict = "unknown"
                note = structured.detail or f"unrecognized row outcome {structured.outcome!r}"
            row_evidence = evidence + (
                (f"row result: {structured.outcome}",)
                if structured is not None and structured.outcome != "pass"
                else ()
            )
            for level in levels:
                records.append(
                    bound(
                        EvidenceRecord(
                            level=level,
                            verdict=verdict,
                            evidence=row_evidence,
                            source="caqp-runner",
                            scope="row",
                            row_id=row.row_id,
                            language=row.language,
                            command=command,
                            exit_code=result.exit_code,
                            note=note,
                        )
                    )
                )
    return records
