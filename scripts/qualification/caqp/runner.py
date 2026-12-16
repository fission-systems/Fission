"""Run or plan the existing Fission checks that feed CAQP evidence.

No second test framework is introduced: these are the checked-in Cargo
nextest targets and oracle suites.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
import subprocess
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
class CheckResult:
    name: str
    command: tuple[str, ...]
    executed: bool
    exit_code: int | None
    status: str  # pass | fail | not-run | error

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


def run_checks(
    root: Path,
    names: Iterable[str] | None = None,
    *,
    runner: Callable[..., subprocess.CompletedProcess] = subprocess.run,
) -> list[CheckResult]:
    results: list[CheckResult] = []
    for check in plan_checks(names):
        try:
            completed = runner(
                list(check.command),
                cwd=Path(root),
                check=False,
                capture_output=True,
                text=True,
            )
            status = "pass" if completed.returncode == 0 else "fail"
            exit_code = completed.returncode
        except FileNotFoundError:
            status = "error"
            exit_code = None
        results.append(
            CheckResult(
                name=check.name,
                command=check.command,
                executed=True,
                exit_code=exit_code,
                status=status,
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
) -> list[EvidenceRecord]:
    """Map coarse existing check results to row-level evidence records.

    Entry-level L5 records are emitted with ``scope="entry"`` so they can
    never be mistaken for row-level L5 evidence.
    """
    records: list[EvidenceRecord] = []
    for result in results:
        if not result.executed:
            continue
        evidence = (f"{result.name}: {' '.join(result.command)}",)
        command = " ".join(result.command)
        if result.name in ("spec_compile", "spec_manifest"):
            if result.passed:
                for row in inventory.mapped_rows:
                    records.append(
                        EvidenceRecord(
                            level=0,
                            verdict="pass",
                            evidence=evidence,
                            source="caqp-runner",
                            scope="row",
                            row_id=row.row_id,
                            language=row.language,
                            command=command,
                            exit_code=result.exit_code,
                        )
                    )
            continue
        if result.name == "check_a":
            for row in inventory.mapped_rows:
                if _xfail_blocks(row, 1):
                    continue
                for level in (1, 2):
                    records.append(
                        EvidenceRecord(
                            level=level,
                            verdict=result.status,
                            evidence=evidence,
                            source="caqp-runner",
                            scope="row",
                            row_id=row.row_id,
                            language=row.language,
                            command=command,
                            exit_code=result.exit_code,
                        )
                    )
        elif result.name == "check_b":
            for row in inventory.mapped_rows:
                if row.runtime_status != "executable_candidate":
                    records.append(
                        EvidenceRecord(
                            level=3,
                            verdict="refused" if result.passed else result.status,
                            evidence=evidence,
                            source="caqp-runner",
                            scope="row",
                            row_id=row.row_id,
                            language=row.language,
                            command=command,
                            exit_code=result.exit_code,
                            note="compile-only id is expected to be refused",
                        )
                    )
                    continue
                if _xfail_blocks(row, 3):
                    continue
                records.append(
                    EvidenceRecord(
                        level=3,
                        verdict=result.status,
                        evidence=evidence,
                        source="caqp-runner",
                        scope="row",
                        row_id=row.row_id,
                        language=row.language,
                        command=command,
                        exit_code=result.exit_code,
                    )
                )
        elif result.name == "check_c":
            for row in inventory.mapped_rows:
                if not row.has_emulate or _xfail_blocks(row, 4):
                    continue
                records.append(
                    EvidenceRecord(
                        level=4,
                        verdict=result.status,
                        evidence=evidence,
                        source="caqp-runner",
                        scope="row",
                        row_id=row.row_id,
                        language=row.language,
                        command=command,
                        exit_code=result.exit_code,
                    )
                )
        elif result.name == "oracles":
            if result.passed:
                for promoted in inventory.promoted_entries:
                    records.append(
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
    return records
