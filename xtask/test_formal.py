"""Contract tests for cargo xtask formal. No Lean installation required."""

import contextlib
import csv
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

import formal


class Interface(unittest.TestCase):
    def invoke(self, *argv):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = formal.main(list(argv))
        return code, out.getvalue()

    def test_snapshots(self):
        plan = dict(source_revision="abc", selected=["a"], full=True, reason="shared inputs")
        with patch("formal.impact", return_value=plan):
            self.assertEqual(self.invoke("impact"), (0, "formal impact planned\nshared inputs\n"
                                                     "revision abc\nselected 1 full\na\n"))
            self.assertEqual(self.invoke("impact", "--json"), (0,
                '{"command":"impact","full":true,"reason":"shared inputs","schema_version":1,'
                '"selected":["a"],"source_revision":"abc","status":"planned"}\n'))

    def test_usage(self):
        for args in ([], ["oops"], ["check", "--timeout", "0"], ["report", "--replay"],
                     ["audit", "--base", "HEAD"], ["conformance", "--seed", "-1"],
                     ["conformance", "--evidence", "prior"], ["impact", "--output", "out"],
                     ["check", "--suite", "pcode"], ["prove", "--suite", "replay"],
                     ["conformance", "--suite", "other"],
                     ["conformance", "--base", "HEAD"],
                     ["conformance", "--suite", "pcode", "--evidence", "prior"],
                     ["conformance", "--suite", "pcode", "--base-report", "prior"]):
            code, text = self.invoke(*args, "--json")
            self.assertEqual((code, json.loads(text)["status"]), (2, "invalid"))

    def test_missing_tool(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(
                os.environ, FISSION_LAKE=str(Path(tmp) / "absent")):
            code, text = self.invoke("check", "--json")
            self.assertEqual((code, json.loads(text)["status"]), (2, "tool_error"))
            self.assertIn("absent", text)

    def test_timeout_and_failure(self):
        for error, expected in ((subprocess.TimeoutExpired(["lake"], 1), (3, "timeout")),
                                (subprocess.CalledProcessError(1, ["lake", "env", "leanchecker"]),
                                 (1, "failed"))):
            with patch("formal.check.check", side_effect=error):
                code, text = self.invoke("prove", "--replay", "--json")
                self.assertEqual((code, json.loads(text)["status"]), expected)

    def test_bad_csv_is_invalid_input(self):
        with patch("formal.check.check", side_effect=csv.Error("field too large")):
            code, text = self.invoke("audit", "--json")
            self.assertEqual((code, json.loads(text)["status"]), (2, "invalid"))

    def test_replay_includes_every_family_and_rejects_a_missing_one(self):
        with patch("formal.evidence.capture") as capture:
            modules = formal.replay(30)
            for suffix in ("PCode", "PCode.Memory", "PCode.Execution", "PCode.Observe", "PCode.Flow",
                           "Replay.Machine", "Replay.Session", "Replay.Travel", "Replay.Checkpoint"):
                name = "FissionFormal." + suffix
                self.assertIn(name, modules)
                capture.assert_any_call([os.environ.get("FISSION_LAKE", "lake"),
                                         "env", "leanchecker", name], 30, formal.FORMAL)
        with tempfile.TemporaryDirectory() as tmp, patch("formal.FORMAL", Path(tmp)), \
                patch("formal.evidence.capture"):
            for family in ("Foundation", "Solver"):
                directory = Path(tmp) / "FissionFormal" / family
                directory.mkdir(parents=True)
                (directory / "Example.lean").touch()
            with self.assertRaisesRegex(formal.Incomplete, "empty PCode replay"):
                formal.replay(30)
            (Path(tmp) / "FissionFormal/PCode").mkdir()
            (Path(tmp) / "FissionFormal/PCode/Example.lean").touch()
            with self.assertRaisesRegex(formal.Incomplete, "empty Replay replay"):
                formal.replay(30)

    def test_empty_suite_is_incomplete(self):
        record = dict(status="passed", metrics=dict(registered=1, proven=1))
        with patch("formal.check.check", return_value=(record, 0)), patch(
                "formal.evidence.capture", return_value="Ran 0 tests in 0s\nOK"):
            code, text = self.invoke("audit", "--json")
            self.assertEqual((code, json.loads(text)["status"]), (4, "incomplete"))
        with patch("formal.check.check", return_value=(record, 0)), patch(
                "formal.Path.glob", return_value=[]):
            code, text = self.invoke("prove", "--replay", "--json")
            self.assertEqual((code, json.loads(text)["status"]), (4, "incomplete"))

    def test_no_empty_success_or_stale_promotion(self):
        for count, state in ((0, "passed"), (1, "stale")):
            record = dict(status=state, metrics=dict(registered=1, proven=count))
            with patch("formal.check.check", return_value=(record, int(state == "stale"))):
                code, text = self.invoke("coverage", "--json")
                self.assertEqual(code, 4)
                self.assertNotEqual(json.loads(text)["status"], "passed")

    def test_unknown_base_runs_all(self):
        with tempfile.TemporaryDirectory() as tmp, patch(
                "formal.catalog.scalar.run", side_effect=subprocess.TimeoutExpired(["cargo"], 1)
        ) as runner:
            path = Path(tmp) / "new"
            code, text = self.invoke("check", "--base", "missing:ref", "--output", str(path), "--json")
            self.assertEqual(code, 3)
            runner.assert_called_once()
            plan = json.loads(text)["impact"]
            self.assertTrue(plan["full"])
            self.assertIn("fallback", plan["reason"])
            self.assertEqual(set(plan["selected"]), set(formal.catalog.load()))
            self.assertEqual(json.loads((path / "report.json").read_text())["status"], "timeout")

    def test_closure_and_shared_change(self):
        targets = {k: dict(theorems=["proof"], dependencies=d)
                   for k, d in (("a", []), ("b", ["a"]), ("c", ["b"]), ("d", []))}
        before = {"targets": dict.fromkeys(targets, "v1")}
        after = {"targets": dict(before["targets"], a="v2")}
        selected, _ = formal.select(targets, {"formal/registry/rules.tsv"}, before, after)
        self.assertEqual(selected, {"a", "b", "c"})
        for files, expected in (({"Cargo.lock"}, set(targets)), (set(), set())):
            self.assertEqual(formal.select(targets, files, before, after)[0], expected)

    def test_existing_directory_is_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            marker = Path(tmp) / "report.json"
            marker.write_text("old failure")
            code, _ = self.invoke("conformance", "--output", tmp)
            self.assertEqual(code, 2)
            self.assertEqual(marker.read_text(), "old failure")

    def emulator(self, suite, outcome, files, *argv):
        def run(output, seed, timeout, report):
            report.update(outcome)

        with tempfile.TemporaryDirectory() as tmp, \
                patch(f"formal.{suite}_run.SUITE", Mock(run=Mock(side_effect=run))) as compared, \
                patch("formal.changed_files", side_effect=files), \
                patch("formal.check.check") as registry:
            code, text = self.invoke("conformance", "--suite", suite, "--output",
                                     str(Path(tmp) / "new"), "--json", *argv)
            registry.assert_not_called()
            return code, json.loads(text), compared.run.call_count

    def test_a_suite_of_the_emulator_reports_its_own_claims(self):
        passed = dict(status="pass", mismatches=0, count=9, levels={"copy": "F3"})
        for suite in ("pcode", "replay"):
            code, record, runs = self.emulator(suite, passed, AssertionError)
            self.assertEqual((code, record["status"], runs), (0, "passed", 1))
            self.assertEqual((record["suite"], record[suite]["levels"]), (suite, passed["levels"]))
            self.assertEqual(record["reason"], "0 mismatches in 9 cases, 1 claims at F3")
            self.assertNotIn("metrics", record)
        for status, expected in (("fail", (1, "failed")), ("error", (2, "tool_error")),
                                 ("timeout", (3, "timeout")), ("stale", (4, "stale"))):
            code, record, _ = self.emulator("pcode", dict(passed, status=status), AssertionError)
            self.assertEqual((code, record["status"]), expected)

    def test_a_suite_of_the_emulator_is_skipped_only_for_a_known_unrelated_diff(self):
        passed = dict(status="pass", mismatches=0, count=9)
        for files, expected in ((lambda *_: ("base", set()), ("not_required", 0)),
                                (lambda *_: ("base", {"formal/x"}), ("passed", 1)),
                                (ValueError("no merge base"), ("passed", 1))):
            code, record, runs = self.emulator("replay", passed, files, "--base", "main")
            self.assertEqual((code, record["status"], runs), (0, *expected))

    def test_each_suite_asks_for_changes_to_what_it_runs(self):
        for suite, crate, asked in (("pcode", "fission-ttd", False), ("replay", "fission-ttd", True),
                                    ("pcode", "fission-emulator", True),
                                    ("replay", "fission-emulator", True)):
            paths = []
            self.emulator(suite, {}, lambda *args: paths.extend(args[3]) or ("base", set()),
                          "--base", "main")
            self.assertEqual("crates/" + crate in paths, asked, (suite, crate))

    def test_report_remains_a_valid_registry_base(self):
        report = dict(status="passed", metrics=dict(registered=1, proven=1),
                      report_sha256="original", conformance=dict(status="not_run"),
                      targets={}, failures={})
        with patch("formal.check.check", return_value=(report, 0)):
            code, text = self.invoke("report", "--json")
            self.assertEqual(code, 0)
            previous = json.loads(text)
            self.assertTrue(previous["trusted_computing_base"])
            formal.check.compare_base(previous, {}, previous["conformance"])


if __name__ == "__main__":
    unittest.main()
