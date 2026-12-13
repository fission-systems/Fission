"""Positive controls for scripts/audit/unrun_tests_scan.py.

The scan has three rules, and each one was written after a real miss:

* a function inside a test scope that nothing calls and that has no
  `#[test]` (the duplicated attribute in `fission-dir`),
* `#[test]` written twice on one function (#1913 shape),
* an `#[ignore]` whose reason describes a defect but names no issue, so the
  check can neither be triaged nor un-ignored when the defect is fixed
  (#1971: two ignores outlived their fix, two live bugs had no tracker).

A rule that never fires is indistinguishable from a rule that works, so every
case below plants the offending source in a temporary tree and requires the
scan to fail on it, and each clean control requires it to pass. The real tree
is scanned too: the ignore-reason rule is worthless if the repository itself
is exempt.
"""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts/audit/unrun_tests_scan.py"


class UnrunTestsScan(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmp)

    def scan(self, relative, source):
        path = self.tmp / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)
        return subprocess.run(
            [sys.executable, str(SCRIPT), str(self.tmp)],
            capture_output=True,
            text=True,
        )

    def test_ignore_reason_that_names_a_defect_needs_an_issue(self):
        reasons = [
            "fails: CircleRange::meet drops common members",
            "pre-existing: an AH read-modify-write stores only the high byte",
            "known defect: a jump-table entry targets a join block",
            "wrong-code: the setcc is dropped",
        ]
        for reason in reasons:
            with self.subTest(reason=reason):
                r = self.scan(
                    "crates/a/src/lib.rs",
                    "#[cfg(test)]\n"
                    "mod tests {\n"
                    "    #[test]\n"
                    f'    #[ignore = "{reason}"]\n'
                    "    fn reaches_the_bug() {}\n"
                    "}\n",
                )
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertIn("without an issue number", r.stdout)

    def test_defect_reasons_in_other_shapes_still_need_an_issue(self):
        # A reason holding `]`, the attribute inside cfg_attr, and defect
        # wordings beyond the four above all used to pass silently.
        for attr in [
            '#[ignore = "fails: a[0] is wrong"]',
            '#[ignore = "fails: drops [2,1) members"]',
            '#[cfg_attr(windows, ignore = "fails: on windows")]',
            '#[ignore = "unsound: the fold drops a carry"]',
            '#[ignore = "wrong code for the setcc"]',
            '#[ignore = "regression: the loop is no longer recovered"]',
            '#[ignore = "fails: C#2 shape"]',
        ]:
            with self.subTest(attr=attr):
                r = self.scan(
                    "crates/a/src/lib.rs",
                    "#[cfg(test)]\n"
                    "mod tests {\n"
                    "    #[test]\n"
                    f"    {attr}\n"
                    "    fn reaches_the_bug() {}\n"
                    "}\n",
                )
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertIn("without an issue number", r.stdout)

    def test_issue_number_or_precondition_reason_is_accepted(self):
        for reason in [
            "#2124: reaching definitions cross a call without clobbering rax",
            "needs a z3 binary; run with --ignored",
            "needs Lean 4.36 (formal/README.md); runs for minutes",
            "sweeps the local dev corpus (~/fission-benchmark/corpus/dev); run with --ignored",
            "manual developer smoke: regenerates aarch64 generated artifacts",
            "#2124: fails: a[0] is wrong",
        ]:
            with self.subTest(reason=reason):
                r = self.scan(
                    "crates/a/src/lib.rs",
                    "#[cfg(test)]\n"
                    "mod tests {\n"
                    "    #[test]\n"
                    f'    #[ignore = "{reason}"]\n'
                    "    fn gated() {}\n"
                    "}\n",
                )
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a_comment_that_mentions_ignore_is_not_an_attribute(self):
        r = self.scan(
            "crates/a/src/lib.rs",
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    /// Ignored elsewhere: #[ignore = \"fails: prose only\"]\n"
            "    #[test]\n"
            "    fn documented() {}\n"
            "}\n",
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_bare_ignore_and_unreached_helper_still_reported(self):
        r = self.scan(
            "crates/a/src/lib.rs",
            "#[cfg(test)]\n"
            "mod tests {\n"
            "    #[test]\n"
            "    #[ignore]\n"
            "    fn gated() {}\n"
            "\n"
            "    fn never_called() {}\n"
            "}\n",
        )
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("nothing calls it", r.stdout)
        # A bare `#[ignore]` carries no prose to check, and is not this rule.
        self.assertNotIn("without an issue number", r.stdout)

    def test_the_repository_itself_is_clean(self):
        r = subprocess.run(
            [sys.executable, str(SCRIPT)],
            cwd=REPO,
            capture_output=True,
            text=True,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
