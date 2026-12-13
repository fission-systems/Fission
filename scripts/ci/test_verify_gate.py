# SPDX-License-Identifier: Apache-2.0
"""Tests for verify_gate.py: the comparison against the baseline, on synthetic results."""

import contextlib
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import verify_gate as vg

BIN = "crates/fission-dir/testdata/metamorphic_x64_o2.elf"
OTHER = "crates/fission-sleigh/testdata/x64_stale_arg_register.elf"


def record(address, concrete="equivalent", ground_truth="equivalent", symbolic="unsupported"):
    return {"address": address, "name": "", "seed": 1,
            "concrete": {"category": concrete}, "ground_truth": {"category": ground_truth},
            "symbolic": {"category": symbolic}}


class Workspace:
    """A temporary manifest, baseline and results directory."""

    def __init__(self, test: unittest.TestCase):
        self.tmp = tempfile.TemporaryDirectory()
        test.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.out = self.root / "out"
        self.out.mkdir()
        self.manifest = self.root / "manifest.txt"
        self.baseline = self.root / "baseline.txt"
        self.manifest.write_text(f"{BIN} x86_64\n{OTHER} x86_64 tier=all\n")
        self.baseline.write_text("# header\n")

    def results(self, binary, records, exit_code=0):
        slug = vg.Fixture(binary, "x86_64").slug
        (self.out / f"{slug}.verify.jsonl").write_text("".join(json.dumps(r) + "\n" for r in records))
        (self.out / f"{slug}.meta.json").write_text(json.dumps(
            {"binary": binary, "arch": "x86_64", "exit_code": exit_code}))

    def check(self):
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}):
            status = vg.main(["check", "--manifest", str(self.manifest), "--baseline", str(self.baseline),
                              "--out", str(self.out)])
        return status, stdout.getvalue()


class VerifyGateTests(unittest.TestCase):
    def test_no_divergence_passes_and_reports_counts(self):
        ws = Workspace(self)
        ws.results(BIN, [record("0x401000"), record("0x401100", ground_truth="inconclusive")])
        ws.results(OTHER, [record("0x401000")])
        status, out = ws.check()
        self.assertEqual(status, 0, out)
        self.assertIn("3 functions in 2 fixtures", out)
        self.assertIn("| ground_truth | 2 | 1 |", out)

    def test_a_divergence_missing_from_the_baseline_fails(self):
        ws = Workspace(self)
        ws.results(BIN, [record("0x401000", ground_truth="diverged")])
        ws.results(OTHER, [record("0x401000")])
        status, out = ws.check()
        self.assertEqual(status, 1)
        self.assertIn(f"new divergence: {BIN} 0x401000 ground_truth", out)
        self.assertIn("--tier ground-truth", out)

    def test_defect_evidence_holds_only_new_divergences(self):
        ws = Workspace(self)
        ws.baseline.write_text(f"{BIN} 0x401000 ground_truth #1 known\n")
        ws.results(BIN, [record("0x401000", concrete="diverged", ground_truth="diverged"),
                         record("0x401100", ground_truth="diverged"), record("0x401200")])
        ws.results(OTHER, [record("0x401000")])
        defects = ws.root / "defects"
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}):
            vg.main(["check", "--manifest", str(ws.manifest), "--baseline", str(ws.baseline),
                     "--out", str(ws.out), "--defects", str(defects)])
        slug = vg.Fixture(BIN, "x86_64").slug
        kept = [json.loads(line) for line in (defects / f"{slug}.verify.jsonl").read_text().splitlines()]
        self.assertEqual([(r["address"], sorted(k for k in r if k in vg.TIERS)) for r in kept],
                         [("0x401000", ["concrete"]), ("0x401100", ["ground_truth"])])
        self.assertTrue((defects / f"{slug}.meta.json").exists())
        self.assertFalse((defects / f"{vg.Fixture(OTHER, 'x86_64').slug}.meta.json").exists())
        # sentry_defects.py, which reads them, sends one event per new divergence.
        import sentry_defects as sd
        ledger = sd.parse_verify(defects / f"{slug}.verify.jsonl", sd.RunContext.from_env({
            "GITHUB_EVENT_NAME": "push", "GITHUB_REPOSITORY": "fission-systems/Fission",
            "GITHUB_SHA": "0" * 39 + "1", "GITHUB_RUN_ID": "1", "GITHUB_REF": "refs/heads/main",
            "GITHUB_REF_TYPE": "branch", "GITHUB_REF_NAME": "main"}), BIN, "x86_64")
        self.assertEqual(sorted(d.repro_id for d in ledger.defects),
                         [f"fixture:{BIN}@0x401000", f"fixture:{BIN}@0x401100"])

    def test_a_listed_divergence_passes(self):
        ws = Workspace(self)
        ws.baseline.write_text(f"{BIN} 0x401000 ground_truth #1 known\n")
        ws.results(BIN, [record("0x401000", ground_truth="diverged")])
        ws.results(OTHER, [record("0x401000")])
        status, out = ws.check()
        self.assertEqual(status, 0, out)

    def test_a_baseline_entry_that_no_longer_reproduces_fails(self):
        ws = Workspace(self)
        ws.baseline.write_text(f"{BIN} 0x401000 concrete #1 fixed by now\n")
        ws.results(BIN, [record("0x401000")])
        ws.results(OTHER, [record("0x401000")])
        status, out = ws.check()
        self.assertEqual(status, 1)
        self.assertIn("baseline entry no longer reproduces (concrete is now equivalent)", out)

    def test_non_defect_categories_never_fail(self):
        ws = Workspace(self)
        ws.results(BIN, [record("0x401000", concrete="unsupported", ground_truth="suspect",
                                symbolic="inconclusive"),
                         record("0x401100", ground_truth="harness")])
        ws.results(OTHER, [{"address": "0x401000", "name": "", "decompile": {"category": "error"}}])
        status, out = ws.check()
        self.assertEqual(status, 0, out)

    def test_duplicate_record_cannot_hide_divergence(self):
        ws = Workspace(self)
        ws.results(BIN, [record("0x401000", ground_truth="diverged"), record("0x401000")])
        ws.results(OTHER, [record("0x401000")])
        status, out = ws.check()
        self.assertEqual(status, 1, out)
        self.assertIn("duplicate verify record", out)
        self.assertIn("new divergence", out)

    def test_invalid_records_fail_closed(self):
        for invalid in ([], {"address": "0x401000"},
                        {"address": "0x401000", "concrete": {"category": "typo"}},
                        {"address": "0x401000", "concrete": None}):
            with self.subTest(invalid=invalid):
                ws = Workspace(self)
                ws.results(BIN, [invalid])
                ws.results(OTHER, [record("0x401000")])
                self.assertEqual(ws.check()[0], 1)

    def test_coverage_gate_rejects_lost_equivalence(self):
        ws = Workspace(self)
        ws.results(BIN, [record("0x401000"), record("0x401100")])
        base = ws.out
        ws.out = ws.root / "head"
        ws.out.mkdir()
        ws.results(BIN, [record("0x401000", concrete="unsupported")])
        args = ["delta", "--base", str(base), "--head", str(ws.out), "--require-coverage"]
        with contextlib.redirect_stdout(io.StringIO()), mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}):
            self.assertEqual(vg.main(args), 1)
            ws.results(BIN, [record("0x401000"), record("0x401100")])
            self.assertEqual(vg.main(args), 0)

    def test_a_crashed_or_missing_fixture_fails(self):
        ws = Workspace(self)
        ws.results(BIN, [record("0x401000")], exit_code=101)
        status, out = ws.check()
        self.assertEqual(status, 1)
        self.assertIn("fission_cli verify exited 101", out)
        self.assertIn(f"{OTHER}: listed in the manifest but has no results", out)

    def test_an_empty_result_is_not_a_pass(self):
        ws = Workspace(self)
        ws.results(BIN, [])
        ws.results(OTHER, [record("0x401000")])
        status, out = ws.check()
        self.assertEqual(status, 1)
        self.assertIn("no functions verified", out)

    def test_baseline_lines_keep_existing_notes(self):
        ws = Workspace(self)
        ws.baseline.write_text(f"{BIN} 0x401000 ground_truth #42 kept\n")
        ws.results(BIN, [record("0x401000", ground_truth="diverged"), record("0x401100", concrete="diverged")])
        ws.results(OTHER, [record("0x401000")])
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            vg.main(["baseline", "--out", str(ws.out), "--baseline", str(ws.baseline)])
        self.assertEqual(stdout.getvalue().splitlines(), [
            f"{BIN} 0x401000 ground_truth #42 kept",
            f"{BIN} 0x401100 concrete #? untriaged",
        ])

    def test_delta_reports_category_changes(self):
        ws = Workspace(self)
        head = ws.root / "head"
        head.mkdir()
        ws.results(BIN, [record("0x401000"), record("0x401100")])
        base = ws.out
        ws.out = head
        ws.results(BIN, [record("0x401000", ground_truth="diverged")])
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout), mock.patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}):
            self.assertEqual(vg.main(["delta", "--base", str(base), "--head", str(head)]), 0)
        text = stdout.getvalue()
        self.assertIn("| ground_truth | equivalent | diverged | 1 |", text)
        self.assertIn("| concrete | equivalent | absent | 1 |", text)

    def test_manifest_and_baseline_are_validated(self):
        ws = Workspace(self)
        for text in ("/abs/path x86_64\n", "../x x86_64\n", f"{BIN}\n", f"{BIN} x86_64 tier=fast\n",
                     f"{BIN} x86_64 runs=0\n", f"{BIN} x86_64 runs=many\n", f"{BIN} x86_64 seed=3\n",
                     f"{BIN} x86_64\n{BIN} x86_64\n"):
            ws.manifest.write_text(text)
            with self.assertRaises(ValueError, msg=text):
                vg.read_manifest(ws.manifest)
        for text in (f"{BIN} 401000 concrete #1 x\n", f"{BIN} 0x401000 decompile #1 x\n",
                     f"{BIN} 0x401000 concrete\n",
                     f"{BIN} 0x401000 concrete #1 x\n{BIN} 0x401000 concrete #1 y\n"):
            ws.baseline.write_text(text)
            with self.assertRaises(ValueError, msg=text):
                vg.read_baseline(ws.baseline)

    def test_runs_reach_the_command_line(self):
        ws = Workspace(self)
        ws.manifest.write_text(f"{BIN} x86_64 runs=16\n{OTHER} x86_64\n")
        fixtures = vg.read_manifest(ws.manifest)
        self.assertEqual([f.runs for f in fixtures], [16, None])
        calls = []

        def fake_run(command, **kwargs):
            calls.append(command)
            return mock.Mock(returncode=0)

        with mock.patch.object(vg.subprocess, "run", fake_run), \
                mock.patch.object(vg, "REPO_ROOT", Path(__file__).resolve().parents[2]):
            for fixture in fixtures:
                vg.run_one(Path("fission_cli"), fixture, ws.out, timeout=5)
        self.assertEqual(calls[0][-2:], ["--runs", "16"])
        self.assertNotIn("--runs", calls[1])
        self.assertNotIn("--resource-root", calls[1])

    def test_a_resource_root_is_a_global_flag_before_the_subcommand(self):
        ws = Workspace(self)
        calls = []
        with mock.patch.object(vg.subprocess, "run", lambda command, **kw: calls.append(command) or mock.Mock(returncode=0)), \
                mock.patch.object(vg, "REPO_ROOT", Path(__file__).resolve().parents[2]):
            vg.run_one(Path("fission_cli"), vg.Fixture(BIN, "x86_64"), ws.out, timeout=5,
                       resource_root=Path("/base/utils"))
        self.assertEqual(calls[0][:4], ["fission_cli", "--resource-root", "/base/utils", "verify"])

    def test_the_checked_in_manifest_and_baseline_parse_and_name_real_fixtures(self):
        fixtures = vg.read_manifest(vg.REPO_ROOT / ".github" / "verify-gate" / "manifest.txt")
        for fixture in fixtures:
            self.assertTrue((vg.REPO_ROOT / fixture.binary).is_file(), fixture.binary)
        listed = {f.binary for f in fixtures}
        for entry in vg.read_baseline(vg.REPO_ROOT / ".github" / "verify-gate" / "baseline.txt"):
            self.assertIn(entry.binary, listed)


if __name__ == "__main__":
    unittest.main()
