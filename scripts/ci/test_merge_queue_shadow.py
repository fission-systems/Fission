"""Synthetic shadow-report regressions: these are not live CI evidence."""

import sys
import unittest
from copy import deepcopy
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "report"))
from merge_queue_shadow import analyze, collect, render

REPO = "example/repo"


def timestamp(minute):
    return f"2026-12-19T00:{minute:02d}:00Z"


def job(name, start, end, outcome="success", job_id=1):
    return {
        "id": job_id, "name": name, "status": "completed", "conclusion": outcome,
        "started_at": timestamp(start), "completed_at": timestamp(end),
        "labels": ["ubuntu-latest"], "steps": [{"name": "Checkout"}, {"name": "Run"}],
    }


def run(event, ident, start, end):
    prior = event == "pull_request"
    return {
        "id": ident, "event": event, "workflow_id": 17,
        "path": ".github/workflows/ci.yml", "repository": REPO, "head_repository": REPO,
        "run_attempt": 1, "status": "completed", "conclusion": "success",
        "head_sha": ("a" if prior else "b") * 40, "head_tree": "c" * 40,
        "head_branch": "feature" if prior else "gh-readonly-queue/main/pr-42-" + "b" * 40,
        "pull_requests": [42] if prior else [],
        "created_at": timestamp(start), "updated_at": timestamp(end),
        "jobs": [job("Detect changes", start, start + 1, job_id=10),
                 job("Linux tests / core", start + 1, end - 1, job_id=11),
                 job("CI Summary", end - 1, end, job_id=12)],
    }


class MergeQueueShadowTests(unittest.TestCase):
    def setUp(self):
        self.pr = run("pull_request", 1, 0, 10)
        self.group = run("merge_group", 2, 20, 30)
        self.raw = {"schema_version": 1, "repo": REPO, "runs": [self.pr, self.group]}

    def report(self):
        result = analyze(self.raw)
        self.assertEqual(result["safe_reuse_authorized"], 0)
        self.assertTrue(all(not row["reuse_authorized"] for row in result["rows"]))
        return result

    def decision(self, expected):
        report = self.report()
        self.assertEqual(report["decisions"].get(expected), 1)
        return report

    def test_matching_tree_is_proxy_only_even_for_different_commit_sha(self):
        result = self.decision("proxy_match_pass")
        self.assertEqual(result["observed_jobs"], 1)
        self.assertEqual(result["proxy_matched_job_seconds"], 480)
        self.assertNotEqual(result["rows"][0]["merge_reported_sha"],
                            result["rows"][0]["prior_reported_sha"])
        self.assertIn("Authorized reuse: 0", render(result))

    def test_different_tree_or_workflow_or_pr_cannot_match(self):
        for key, value in (("head_tree", "d" * 40), ("workflow_id", 18),
                           ("pull_requests", [43])):
            with self.subTest(key=key):
                original = self.pr[key]
                self.pr[key] = value
                self.decision("no_prior_tree_match")
                self.pr[key] = original

    def test_future_source_not_used(self):
        self.pr["updated_at"] = timestamp(25)
        self.decision("no_prior_tree_match")

    def test_newer_failed_source_prevents_cherry_picking(self):
        later = run("pull_request", 3, 11, 19)
        later["conclusion"] = "failure"
        self.raw["runs"].append(later)
        self.decision("prior_run_not_successful")

    def test_newer_source_without_jobs_does_not_yield_to_an_older_pass(self):
        for conclusion in ("failure", "success"):
            with self.subTest(conclusion=conclusion):
                later = run("pull_request", 3, 11, 19)
                later.update(conclusion=conclusion, jobs=None)
                self.raw["runs"] = [self.pr, self.group, later]
                result = self.decision("prior_jobs_unavailable")
                self.assertEqual(result["rows"][0]["prior_run_id"], 3)
                self.assertEqual(result["proxy_matched_job_seconds"], 0)

    def test_prior_required_summary_must_pass(self):
        self.pr["jobs"][-1]["conclusion"] = "failure"
        self.decision("prior_run_not_successful")

    def test_actual_failure_is_counterexample_not_a_savings_claim(self):
        self.group["jobs"][1]["conclusion"] = "failure"
        self.group["conclusion"] = "failure"
        result = self.decision("proxy_match_counterexample")
        self.assertEqual(result["rows"][0]["actual_conclusion"], "failure")

    def test_job_shape_mismatch(self):
        self.group["jobs"][1]["labels"] = ["windows-latest"]
        self.decision("job_shape_mismatch")
        self.group["jobs"][1]["labels"] = ["ubuntu-latest"]
        self.group["jobs"][1]["steps"].append({"name": "Extra"})
        self.decision("job_shape_mismatch")

    def test_duplicate_names_not_matched(self):
        self.group["jobs"].append(deepcopy(self.group["jobs"][1]))
        result = self.report()
        self.assertEqual(result["decisions"], {"ambiguous_job_name": 2})
        self.assertEqual(result["proxy_matched_job_seconds"], 0)

    def test_skipped_and_invalid_timing_not_observed(self):
        self.group["jobs"][1]["conclusion"] = "skipped"
        self.assertEqual(self.report()["decisions"], {"not_observed_execution": 1})
        self.group["jobs"][1]["conclusion"] = "success"
        self.group["jobs"][1]["completed_at"] = timestamp(40)
        self.assertEqual(self.report()["decisions"], {"invalid_job_timing": 1})

    def test_incomplete_or_rerun_or_untrusted_repository_excluded(self):
        for key, value, reason in (
            ("run_attempt", 2, "rerun_or_unknown_attempt"),
            ("status", "in_progress", "run_incomplete"),
            ("head_repository", "fork/repo", "repository_unverified"),
            ("head_tree", None, "head_tree_unavailable"),
            ("jobs", None, "jobs_unavailable"),
        ):
            with self.subTest(key=key):
                original = self.group[key]
                self.group[key] = value
                self.assertEqual(self.report()["excluded_merge_runs"], {reason: 1})
                self.group[key] = original

    def test_repository_name_case_does_not_exclude_runs(self):
        self.raw["repo"] = REPO.upper()
        self.decision("proxy_match_pass")

    def test_prior_job_failure_or_missing_job_is_not_a_match(self):
        self.pr["jobs"][1]["conclusion"] = "failure"
        self.decision("prior_job_not_successful")
        self.pr["jobs"].pop(1)
        self.decision("prior_job_not_successful")

    def test_duplicate_runs_rejected(self):
        self.raw["runs"].append(deepcopy(self.group))
        with self.assertRaisesRegex(ValueError, "duplicate run IDs"):
            analyze(self.raw)

    def test_collection_reports_truncation_and_uses_attempt_endpoint(self):
        class FakeGitHub:
            repo = REPO
            calls = 0
            paths = []

            def rest(self, path):
                self.calls += 1
                self.paths.append(path)
                if "/workflows/ci.yml/runs?" in path:
                    item = deepcopy(run("pull_request", 1, 0, 10)
                                    if "event=pull_request" in path
                                    else run("merge_group", 2, 20, 30))
                    item["repository"] = item["head_repository"] = {"full_name": REPO}
                    item["pull_requests"] = [{"number": n} for n in item["pull_requests"]]
                    return {"total_count": 51, "workflow_runs": [item]}
                if "/git/commits/" in path:
                    return {"sha": path.rsplit("/", 1)[1], "tree": {"sha": "c" * 40}}
                if "/attempts/1/jobs?" in path:
                    item = run("pull_request", 1, 0, 10) if "/runs/1/" in path else run("merge_group", 2, 20, 30)
                    return {"total_count": len(item["jobs"]), "jobs": item["jobs"]}
                raise AssertionError(path)

        gh = FakeGitHub()
        raw = collect(gh, 7)
        self.assertTrue(raw["collection"]["events"]["pull_request"]["truncated"])
        self.assertEqual(raw["collection"]["api_calls"], 6)
        self.assertEqual(analyze(raw)["decisions"], {"proxy_match_pass": 1})
        self.assertTrue(all("filter=latest" not in path for path in gh.paths))


if __name__ == "__main__":
    unittest.main()
