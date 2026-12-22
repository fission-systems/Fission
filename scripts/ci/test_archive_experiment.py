"""Regression coverage for archive experiment evidence and timing."""

import json
import tempfile
import unittest
from pathlib import Path

from archive_experiment import compare, test_ids


def junit(name, child="", count=1):
    return (f'<testsuites tests="{count}"><testsuite name="pkg::integration" tests="1">'
            f'<testcase name="{name}">{child}</testcase></testsuite></testsuites>')


def entry(name, start, end, **fields):
    return {
        "name": name, "status": "completed", "conclusion": "success",
        "started_at": f"2026-12-19T00:{start:02d}:00Z",
        "completed_at": f"2026-12-19T00:{end:02d}:00Z",
        **fields,
    }


class ArchiveExperimentTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.identity = "run=123/1\nexact revision and environment\n"
        meta = self.root / "archive-build-meta-1"
        meta.mkdir()
        (meta / "identity.txt").write_text(self.identity)
        (meta / "archive.bytes").write_text("1024")
        for arm in ("baseline", "candidate"):
            for part in (1, 2):
                directory = self.shard(arm, part)
                directory.mkdir()
                (directory / "identity.txt").write_text(self.identity)
                (directory / "junit.xml").write_text(junit(f"test_{part}"))
        self.jobs = [
            entry("Baseline shard 1", 0, 10, steps=[
                entry("Compile and run baseline shard", 1, 9)]),
            entry("Baseline shard 2", 1, 12, steps=[
                entry("Compile and run baseline shard", 2, 11)]),
            entry("Archive build", 0, 6, steps=[
                entry("Build and package archive", 1, 4),
                entry("Upload nextest archive", 4, 5)]),
            entry("Archive shard 1", 7, 10, steps=[
                entry("Download nextest archive", 7, 8),
                entry("Verify archive and execution identity", 8, 8),
                entry("Extract and run archived shard", 8, 9)]),
            entry("Archive shard 2", 8, 11, steps=[
                entry("Download nextest archive", 8, 9),
                entry("Verify archive and execution identity", 9, 9),
                entry("Extract and run archived shard", 9, 10)]),
        ]
        self.write_jobs()

    def shard(self, arm, part):
        return self.root / f"archive-{arm}-{part}-1"

    def write_jobs(self):
        (self.root / "jobs.json").write_text(json.dumps({"jobs": self.jobs}))

    def test_comparable_cost_includes_transfer_and_internal_queue(self):
        summary = compare(self.root, 1)
        self.assertIn("Identical passing tests: 2", summary)
        self.assertIn("Archive size: 1,024 bytes", summary)
        self.assertIn("| Compile separately | 720.0 | 1260.0 |", summary)
        self.assertIn("| Build once, distribute | 660.0 | 720.0 |", summary)
        self.assertIn("| Archive upload | 60.0 |", summary)

    def test_mismatched_identity_is_rejected(self):
        (self.shard("candidate", 1) / "identity.txt").write_text("other attempt")
        with self.assertRaisesRegex(ValueError, "identity differs"):
            compare(self.root, 1)

    def test_mismatched_population_is_rejected(self):
        (self.shard("candidate", 1) / "junit.xml").write_text(junit("other"))
        with self.assertRaisesRegex(ValueError, "population differs"):
            compare(self.root, 1)

    def test_duplicate_across_shards_is_rejected(self):
        for arm in ("baseline", "candidate"):
            (self.shard(arm, 2) / "junit.xml").write_text(junit("test_1"))
        with self.assertRaisesRegex(ValueError, "duplicate test across shards"):
            compare(self.root, 1)

    def test_nonpassing_and_incomplete_junit_is_rejected(self):
        path = self.shard("candidate", 1) / "junit.xml"
        for tag in ("failure", "error", "skipped", "flakyFailure", "rerunFailure"):
            with self.subTest(tag=tag):
                path.write_text(junit("test_1", f"<{tag}/>"))
                with self.assertRaises(ValueError):
                    test_ids(path)
        for xml in (junit("test_1", count=2), '<testsuites tests="0"/>',
                    '<testsuites tests="2"><testsuite name="pkg">'
                    '<testcase name="a"/><testcase name="a"/></testsuite></testsuites>'):
            with self.subTest(xml=xml):
                path.write_text(xml)
                with self.assertRaises(ValueError):
                    test_ids(path)

    def test_failed_or_missing_job_cannot_produce_speed_claim(self):
        self.jobs[0]["conclusion"] = "failure"
        self.write_jobs()
        with self.assertRaisesRegex(ValueError, "unsuccessful"):
            compare(self.root, 1)
        self.jobs.pop(0)
        self.write_jobs()
        with self.assertRaisesRegex(ValueError, "exactly one"):
            compare(self.root, 1)

    def test_invalid_dependency_order_is_rejected(self):
        self.jobs[3]["started_at"] = "2026-12-19T00:05:00Z"
        self.write_jobs()
        with self.assertRaisesRegex(ValueError, "before the producer"):
            compare(self.root, 1)

    def test_invalid_step_timing_is_rejected(self):
        self.jobs[2]["steps"][1]["completed_at"] = "2026-12-19T00:07:00Z"
        self.write_jobs()
        with self.assertRaisesRegex(ValueError, "outside job bounds"):
            compare(self.root, 1)


if __name__ == "__main__":
    unittest.main()
