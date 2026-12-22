"""Regression tests for the manual test-profile comparison."""

import tempfile
import unittest
from pathlib import Path

from profile_experiment import compare, seconds, test_ids


def report(test="case", child="", count=1):
    return (
        f'<testsuites tests="{count}"><testsuite name="pkg::integration">'
        f'<testcase name="{test}">{child}</testcase></testsuite></testsuites>'
    )


class ProfileExperimentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        for level in (1, 2):
            directory = self.root / f"test-profile-{level}"
            directory.mkdir()
            (directory / "identity.txt").write_text("same commit and toolchain\n")
            (directory / "build.seconds").write_text("100")
            for rep in (1, 2):
                (directory / f"run-{rep}.seconds").write_text(str(10 * level + rep))
                (directory / f"run-{rep}.xml").write_text(report())

    def candidate(self, file):
        return self.root / "test-profile-2" / file

    def test_equal_population_reports_separate_build_and_run_costs(self):
        summary = compare(self.root)
        self.assertIn("Identical passing test identities: 1", summary)
        self.assertIn("| 1 | 100.00 | 11.00 | 12.00 | 11.50 |", summary)
        self.assertIn("| 2 | 100.00 | 21.00 | 22.00 | 21.50 |", summary)

    def test_changed_population_is_not_comparable(self):
        self.candidate("run-2.xml").write_text(report(test="other"))
        with self.assertRaisesRegex(ValueError, "test population differs"):
            compare(self.root)

    def test_flaky_failure_skipped_and_errors_are_rejected(self):
        for tag in ("failure", "error", "skipped", "flakyFailure", "rerunFailure"):
            with self.subTest(tag=tag):
                path = self.candidate("run-1.xml")
                path.write_text(report(child=f"<{tag}/>"))
                with self.assertRaisesRegex(ValueError, "non-passing test"):
                    test_ids(path)

    def test_empty_incomplete_and_duplicate_reports_are_rejected(self):
        path = self.candidate("run-1.xml")
        for xml in (
            "<testsuites/>",
            report(count=2),
            '<testsuite name="pkg"><testcase name="case"/><testcase name="case"/></testsuite>',
        ):
            with self.subTest(xml=xml):
                path.write_text(xml)
                with self.assertRaises(ValueError):
                    test_ids(path)

    def test_runner_identity_mismatch_is_not_comparable(self):
        self.candidate("identity.txt").write_text("different CPU\n")
        with self.assertRaisesRegex(ValueError, "identity differs"):
            compare(self.root)

    def test_missing_evidence_and_invalid_timing_are_rejected(self):
        path = self.candidate("run-1.seconds")
        for invalid in ("NaN", "inf", "-1", "invalid"):
            with self.subTest(invalid=invalid):
                path.write_text(invalid)
                with self.assertRaises(ValueError):
                    seconds(path)
        path.unlink()
        with self.assertRaises(OSError):
            compare(self.root)


if __name__ == "__main__":
    unittest.main()
