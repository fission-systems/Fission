import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SCRIPTS))

from caqp.evidence import (
    EvidenceBook,
    EvidenceError,
    EvidenceRecord,
    load_evidence,
    static_evidence,
    write_evidence,
)
from caqp.inventory import REPO_ROOT, load_inventory
from caqp.matrix import build_matrix
from caqp.oracles import entry_oracles
from caqp.qualification import build_report
from caqp.report import render_markdown
from caqp.runner import (
    CheckResult,
    RowResult,
    evidence_from_check_results,
    plan_checks,
    run_checks,
)


ROWS = {
    "rows": [
        {
            "id": "row_plain",
            "family": "demo",
            "language": "Demo:LE:32:default",
            "entry": "Demo/demo",
            "runtime_status": "executable_candidate",
            "base": "0x1000",
            "address": "0x1000",
            "fixture": "demo.bin",
        },
        {
            "id": "row_xfail",
            "family": "demo",
            "language": "Demo:LE:32:default",
            "entry": "Demo/demo",
            "runtime_status": "executable_candidate",
            "base": "0x1000",
            "address": "0x1010",
            "fixture": "demo.bin",
            "xfail": {"decode": "probe failure"},
        },
        {
            "id": "row_emulate",
            "family": "demo",
            "language": "Demo:LE:32:default",
            "entry": "Demo/demo",
            "runtime_status": "executable_candidate",
            "base": "0x1000",
            "address": "0x1020",
            "fixture": "demo.bin",
            "emulate": [{"args": [], "returns": "0x1", "intent": "increment"}],
        },
        {
            "id": "row_skipped",
            "family": "demo",
            "upstream_language": "Demo:LE:32:default",
            "skip": "container row, not a raw image",
        },
    ]
}


def make_fixture_repo() -> tempfile.TemporaryDirectory:
    temp = tempfile.TemporaryDirectory()
    root = Path(temp.name)
    (root / "crates/fission-sleigh/fixtures/unlace_processors").mkdir(parents=True)
    (root / "crates/fission-sleigh/fixtures/unlace_processors/rows.json").write_text(
        json.dumps(ROWS), encoding="utf-8"
    )
    specs = root / "crates/fission-sleigh/specs"
    specs.mkdir(parents=True)
    (specs / "executable-imported-entries.txt").write_text(
        "Demo/demo # oracle_test\n", encoding="utf-8"
    )
    (specs / "ghidra_language_manifest.json").write_text(
        json.dumps(
            {
                "entries": [
                    {
                        "processor": "Demo",
                        "entry_id": "demo",
                        "language_ids": ["Demo:LE:32:default"],
                        "language_aliases": [],
                        "runtime_status": "executable_candidate",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    oracle = root / "crates/fission-emulator/tests/integration"
    oracle.mkdir(parents=True)
    (oracle / "imported_elf_oracles.rs").write_text("fn oracle_test() {}\n", encoding="utf-8")
    return temp


def pass_results():
    all_rows = (
        RowResult("row_plain", "pass"),
        RowResult("row_xfail", "xfail"),
        RowResult("row_emulate", "pass"),
    )
    return [
        CheckResult("spec_compile", ("cargo", "test"), True, 0, "pass"),
        CheckResult("spec_manifest", ("cargo", "test"), True, 0, "pass"),
        CheckResult("check_a", ("cargo", "test"), True, 0, "pass", all_rows),
        CheckResult("check_b", ("cargo", "test"), True, 0, "pass", all_rows),
        CheckResult("check_c", ("cargo", "test"), True, 0, "pass", (RowResult("row_emulate", "pass"),)),
        CheckResult("oracles", ("cargo", "test"), True, 0, "pass"),
    ]


class CaqpTests(unittest.TestCase):
    def test_real_inventory_profiles_and_oracles(self):
        inventory = load_inventory(REPO_ROOT)
        self.assertEqual(len(inventory.rows), 448)
        self.assertEqual(len(inventory.mapped_rows), 304)
        self.assertEqual(len(inventory.promoted_entries), 244)
        by_id = {row.row_id: row for row in inventory.rows}
        gpu = inventory.profile_for_processor(by_id["nova_operate_add"].processor)
        self.assertEqual(gpu.name, "cpu")
        self.assertEqual(
            inventory.profile_for_processor("AMDGPU").name, "gpu"
        )
        self.assertEqual(
            inventory.profile_for_processor("Wasm").name, "vm-bytecode"
        )
        oracle = entry_oracles(inventory)
        self.assertTrue(any(item["entry"] == "StarCore/sc140" for item in oracle))
        self.assertTrue(all(item["scope"] == "entry-recorded-cases" for item in oracle))

    def test_matrix_keeps_l4_na_and_l5_entry_oracle_row_unknown(self):
        with make_fixture_repo() as dirname:
            root = Path(dirname)
            inventory = load_inventory(
                root, profiles_dir=REPO_ROOT / "scripts/qualification/profiles"
            )
            records = evidence_from_check_results(inventory, pass_results())
            records.extend(static_evidence(inventory))
            report = build_matrix(inventory, records)
            cells = {cell["row_id"]: cell for cell in report["cells"]}

            plain = cells["row_plain"]
            self.assertEqual(plain["levels"]["1"]["verdict"], "pass")
            self.assertEqual(plain["levels"]["3"]["verdict"], "pass")
            self.assertEqual(plain["levels"]["4"]["verdict"], "na")
            self.assertEqual(plain["levels"]["5"]["verdict"], "unknown")
            self.assertEqual(plain["level"], 3)
            self.assertEqual(plain["loader"], {"evidence": [], "relocations": None})
            self.assertEqual(plain["format"], "raw")

            xfail = cells["row_xfail"]
            self.assertEqual(xfail["levels"]["1"]["verdict"], "xfail")
            self.assertEqual(xfail["verdict"], "xfail")

            emulate = cells["row_emulate"]
            self.assertEqual(emulate["levels"]["4"]["verdict"], "pass")
            self.assertEqual(emulate["level"], 4)
            self.assertEqual(emulate["levels"]["5"]["verdict"], "unknown")

            skipped = cells["row_skipped"]
            self.assertEqual(skipped["verdict"], "skip")
            self.assertEqual(skipped["level"], -1)

            # An entry-scoped oracle pass must not become row-level L5 evidence.
            oracle_records = [r for r in records if r.scope == "entry"]
            self.assertTrue(oracle_records)
            self.assertTrue(all(r.level == 5 for r in oracle_records))
            self.assertTrue(all(r.row_id is None for r in oracle_records))
            self.assertNotIn("oracles", plain["evidence"])
            self.assertEqual(report["summary"]["loader_evidence_missing"], 3)
            self.assertIn("oracle scope", render_markdown(report).lower())

    def test_static_xfail_wins_over_coarse_runner_pass(self):
        with make_fixture_repo() as dirname:
            root = Path(dirname)
            report = build_report(root, check_results=pass_results())
            cells = {cell["row_id"]: cell for cell in report["cells"]}
            self.assertEqual(cells["row_xfail"]["levels"]["2"]["verdict"], "xfail")

    def test_evidence_roundtrip_and_validation(self):
        record = EvidenceRecord(
            level=6,
            verdict="pass",
            evidence=("fission_cli verify --tier symbolic",),
            source="test",
            row_id="r",
            note="checked=12",
            revision="abc123",
            fixture_digest="fixture-sha",
            toolchain_fingerprint="toolchain",
        )
        with tempfile.TemporaryDirectory() as dirname:
            path = Path(dirname) / "evidence.jsonl"
            write_evidence(path, [record])
            self.assertEqual(load_evidence([path]), [record])
        with self.assertRaises(EvidenceError):
            EvidenceRecord(level=8, verdict="pass", evidence=("x",), source="test", row_id="r").validate()
        with self.assertRaises(EvidenceError):
            EvidenceRecord(level=1, verdict="pass", evidence=(), source="test", row_id="r").validate()

    def test_runner_plan_and_execution(self):
        names = [check.name for check in plan_checks()]
        self.assertEqual(names, ["spec_compile", "spec_manifest", "check_a", "check_b", "check_c", "oracles"])
        with make_fixture_repo() as dirname:
            root = Path(dirname)
            calls = []

            def fake_runner(command, **kwargs):
                calls.append((tuple(command), kwargs["cwd"]))
                return subprocess.CompletedProcess(command, 0, "", "")

            results = run_checks(root, ["check_a"], runner=fake_runner)
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0][1], root)
            self.assertTrue(results[0].passed)

    def test_cli_report_outputs_json_and_markdown(self):
        with make_fixture_repo() as dirname:
            root = Path(dirname)
            out_json = root / "report.json"
            out_md = root / "report.md"
            completed = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "caqp",
                    "--root",
                    str(root),
                    "report",
                    "--json",
                    str(out_json),
                    "--markdown",
                    str(out_md),
                ],
                cwd=SCRIPTS,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            report = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(report["schema_version"], 1)
            self.assertEqual(report["program"], "caqp")
            self.assertIn("cells", report)
            self.assertIn("CAQP matrix report", out_md.read_text(encoding="utf-8"))


    def test_l0_requires_qualification_evidence_and_fail_is_explicit(self):
        with make_fixture_repo() as dirname:
            root = Path(dirname)
            inventory = load_inventory(
                root, profiles_dir=REPO_ROOT / "scripts/qualification/profiles"
            )
            # Manifest registration alone is not L0 qualification.
            report = build_matrix(inventory, [])
            cells = {cell["row_id"]: cell for cell in report["cells"]}
            self.assertEqual(cells["row_plain"]["levels"]["0"]["verdict"], "unknown")
            self.assertEqual(cells["row_plain"]["level"], -1)

            failed = [
                CheckResult(
                    "spec_compile",
                    ("cargo", "test"),
                    True,
                    1,
                    "fail",
                    diagnostic="digest mismatch",
                ),
                CheckResult("spec_manifest", ("cargo", "test"), True, 0, "pass"),
            ]
            records = evidence_from_check_results(inventory, failed)
            report = build_matrix(inventory, records)
            cells = {cell["row_id"]: cell for cell in report["cells"]}
            self.assertEqual(cells["row_plain"]["levels"]["0"]["verdict"], "fail")
            self.assertEqual(cells["row_plain"]["verdict"], "fail")

            # One required L0 check missing leaves L0 unknown, not pass.
            partial = [failed[1]]
            records = evidence_from_check_results(inventory, partial)
            report = build_matrix(inventory, records)
            cells = {cell["row_id"]: cell for cell in report["cells"]}
            self.assertEqual(cells["row_plain"]["levels"]["0"]["verdict"], "unknown")
            self.assertIn("missing", cells["row_plain"]["levels"]["0"]["note"])

    def test_revision_bound_evidence_ignores_stale_pass_and_keeps_fail(self):
        with make_fixture_repo() as dirname:
            root = Path(dirname)
            old_pass = EvidenceRecord(
                level=1,
                verdict="pass",
                evidence=("old run",),
                source="history",
                row_id="row_plain",
                revision="old-revision",
                fixture_digest="fixture",
                toolchain_fingerprint="toolchain",
            )
            path = root / "old.jsonl"
            write_evidence(path, [old_pass])
            with mock.patch.dict(
                os.environ,
                {
                    "FISSION_CAQP_REVISION": "new-revision",
                    "FISSION_CAQP_TOOLCHAIN": "toolchain",
                },
            ):
                report = build_report(root, evidence_paths=[path])
                cells = {cell["row_id"]: cell for cell in report["cells"]}
                # Stale pass is filtered out; manifest registration alone is unknown.
                self.assertEqual(cells["row_plain"]["levels"]["1"]["verdict"], "unknown")

                current_fail = [
                    CheckResult("spec_compile", ("cargo", "test"), True, 0, "pass"),
                    CheckResult("spec_manifest", ("cargo", "test"), True, 0, "pass"),
                    CheckResult(
                        "check_a",
                        ("cargo", "test"),
                        True,
                        1,
                        "fail",
                        (RowResult("row_plain", "fail", "row failed"),),
                    ),
                ]
                report = build_report(
                    root, evidence_paths=[path], check_results=current_fail
                )
                cells = {cell["row_id"]: cell for cell in report["cells"]}
                self.assertEqual(cells["row_plain"]["levels"]["1"]["verdict"], "fail")
                self.assertEqual(cells["row_plain"]["levels"]["2"]["verdict"], "fail")
        # Same-binding fail is not masked even if a later pass record is appended.
        fail = EvidenceRecord(
            level=1,
            verdict="fail",
            evidence=("run",),
            source="caqp-runner",
            row_id="r",
            revision="rev",
            fixture_digest="fix",
            toolchain_fingerprint="tc",
        )
        passing = EvidenceRecord(
            level=1,
            verdict="pass",
            evidence=("run",),
            source="caqp-runner",
            row_id="r",
            revision="rev",
            fixture_digest="fix",
            toolchain_fingerprint="tc",
        )
        book = EvidenceBook(
            revision="rev", fixture_digest="fix", toolchain_fingerprint="tc"
        )
        book.extend([fail, passing])
        self.assertEqual(book.row_level("r", 1).verdict, "fail")

    def test_structured_row_results_avoid_process_failure_fanout(self):
        with make_fixture_repo() as dirname:
            root = Path(dirname)

            def fake_runner(command, **kwargs):
                import json as _json

                out_dir = Path(kwargs["env"]["FISSION_CAQP_ROW_RESULTS_DIR"])
                rows = [
                    {"row_id": "row_plain", "outcome": "pass", "detail": "ok"},
                ]
                (out_dir / "check_a_0.jsonl").write_text(
                    "".join(_json.dumps(row) + "\n" for row in rows),
                    encoding="utf-8",
                )
                return subprocess.CompletedProcess(command, 1, "", "one row failed")

            results = run_checks(root, ["check_a"], runner=fake_runner)
            self.assertEqual(results[0].status, "fail")
            self.assertEqual(
                [item.row_id for item in results[0].row_results], ["row_plain"]
            )
            inventory = load_inventory(
                root, profiles_dir=REPO_ROOT / "scripts/qualification/profiles"
            )
            records = evidence_from_check_results(inventory, results)
            by_key = {
                (record.row_id, record.level): record.verdict
                for record in records
                if record.scope == "row"
            }
            self.assertEqual(by_key[("row_plain", 1)], "pass")
            self.assertEqual(by_key[("row_plain", 2)], "pass")
            # A row missing from the structured output is unknown, not failed
            # just because the process exited nonzero.
            self.assertEqual(by_key[("row_xfail", 1)], "unknown")
            self.assertEqual(by_key[("row_emulate", 1)], "unknown")

    def test_infrastructure_error_becomes_unknown_not_invalid_verdict(self):
        with make_fixture_repo() as dirname:
            root = Path(dirname)

            def missing_runner(command, **kwargs):
                raise FileNotFoundError("cargo-not-on-path")

            results = run_checks(root, ["check_a"], runner=missing_runner)
            self.assertEqual(results[0].status, "error")
            self.assertIn("cargo-not-on-path", results[0].diagnostic or "")
            inventory = load_inventory(
                root, profiles_dir=REPO_ROOT / "scripts/qualification/profiles"
            )
            records = evidence_from_check_results(inventory, results)
            plain = [r for r in records if r.row_id == "row_plain" and r.level == 1]
            self.assertEqual(plain[-1].verdict, "unknown")
            # Constructing/writing the records must not raise EvidenceError.
            with tempfile.TemporaryDirectory() as out:
                write_evidence(Path(out) / "evidence.jsonl", records)

            l0_error = [
                CheckResult(
                    "spec_compile",
                    ("cargo", "test"),
                    True,
                    None,
                    "error",
                    diagnostic="cargo-not-on-path",
                ),
                CheckResult("spec_manifest", ("cargo", "test"), True, 0, "pass"),
            ]
            l0_records = evidence_from_check_results(inventory, l0_error)
            row = [
                r
                for r in l0_records
                if r.row_id == "row_plain" and r.level == 0
            ][-1]
            self.assertEqual(row.verdict, "unknown")
            self.assertIn("cargo-not-on-path", row.note or "")

    def test_cli_strict_exit_status(self):
        with make_fixture_repo() as dirname:
            root = Path(dirname)
            evidence = root / "evidence.jsonl"
            write_evidence(
                evidence,
                [
                    EvidenceRecord(
                        level=1,
                        verdict="fail",
                        evidence=("probe",),
                        source="test",
                        row_id="row_plain",
                    )
                ],
            )
            base = [
                sys.executable,
                "-m",
                "caqp",
                "--root",
                str(root),
                "report",
                "--evidence",
                str(evidence),
            ]
            report_only = subprocess.run(
                base, cwd=SCRIPTS, capture_output=True, text=True, check=False
            )
            self.assertEqual(report_only.returncode, 0, report_only.stderr)
            strict = subprocess.run(
                base + ["--strict"],
                cwd=SCRIPTS,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(strict.returncode, 1, strict.stderr)


if __name__ == "__main__":
    unittest.main()
