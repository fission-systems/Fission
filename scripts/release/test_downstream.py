"""Tests for downstream.py: who runs for which release, and the identity check.

The GitHub calls are not exercised here; release-downstream.yml runs them
(and its dry run is how they are checked end to end).
"""

import json
import re
import tempfile
import unittest
from pathlib import Path

import downstream as ds

HERE = Path(__file__).resolve().parent
WORKFLOWS = HERE.parents[1] / ".github" / "workflows"
WORKFLOW = (WORKFLOWS / "release-downstream.yml").read_text(encoding="utf-8")
RELEASE_TAG = (WORKFLOWS / "release-tag.yml").read_text(encoding="utf-8")
SHA = "b5ee43e544c521bac0f32748af8b692d2bc3b7a1"


class SemverTest(unittest.TestCase):
    def test_orders_versions_and_prereleases(self):
        tags = ["v1.10.0", "v1.2.0", "v1.2.0-rc.2", "v1.2.0-rc.10", "v0.9.9", "v1.2.0-beta"]
        self.assertEqual(
            sorted(tags, key=ds.semver_key),
            ["v0.9.9", "v1.2.0-beta", "v1.2.0-rc.2", "v1.2.0-rc.10", "v1.2.0", "v1.10.0"],
        )

    def test_rejects_non_semver(self):
        for bad in ["latest", "v1.2", "v01.2.3", "main", ""]:
            with self.assertRaises(ds.ReleaseError):
                ds.semver_key(bad)


class SelectTest(unittest.TestCase):
    def test_all_and_subsets_keep_registry_order(self):
        self.assertEqual(ds.select_targets("all"), list(ds.TARGETS))
        self.assertEqual(ds.select_targets(" homebrew , studio "), ["studio", "homebrew"])

    def test_unknown_target_fails(self):
        with self.assertRaises(ds.ReleaseError):
            ds.select_targets("studio,pypi")


class IdentityTest(unittest.TestCase):
    record = {"tag": "v1.2.0", "sha": SHA}
    release = {"draft": False, "prerelease": False}

    def test_agreeing_release_returns_its_sha(self):
        self.assertEqual(ds.check_identity("v1.2.0", self.record, SHA, self.release, dict(self.record)), SHA)
        self.assertEqual(ds.check_identity("v1.2.0", self.record, SHA, self.release, None), SHA)

    def test_each_disagreement_fails(self):
        cases = [
            ("v1.2.0", {"tag": "v1.1.0", "sha": SHA}, SHA, self.release, None),
            ("v1.2.0", {"tag": "v1.2.0", "sha": SHA[:12]}, SHA, self.release, None),
            ("v1.2.0", self.record, "0" * 40, self.release, None),
            ("v1.2.0", self.record, SHA, {"draft": True, "prerelease": False}, None),
            ("v1.2.0", self.record, SHA, {"draft": False, "prerelease": True}, None),
            ("v1.2.0", self.record, SHA, self.release, {"tag": "v1.2.0", "sha": "1" * 40}),
        ]
        for tag, record, commit, release, given in cases:
            with self.subTest(record=record, commit=commit, release=release, given=given):
                with self.assertRaises(ds.ReleaseError):
                    ds.check_identity(tag, record, commit, release, given)


class DecideTest(unittest.TestCase):
    def run_case(self, name, **kw):
        base = dict(prerelease=False, latest_tag="v1.2.0", tag="v1.2.0", done=False, force=False)
        base.update(kw)
        return ds.decide(ds.TARGETS[name], **base)

    def test_latest_final_release_runs_everything(self):
        for name in ds.TARGETS:
            self.assertIsNone(self.run_case(name), name)

    def test_prerelease_runs_only_verification_targets(self):
        ran = [n for n in ds.TARGETS if self.run_case(n, tag="v1.3.0-rc.1", prerelease=True) is None]
        self.assertEqual(ran, ["vscode", "setup-action", "asdf"])

    def test_old_release_never_moves_a_latest_tracking_target(self):
        for name in ["studio", "homebrew", "homepage", "profile", "integrations", "orca", "scoop", "mcp-registry", "npm"]:
            reason = self.run_case(name, tag="v1.1.0", force=True)
            self.assertIn("stale", reason)
        self.assertIsNone(self.run_case("setup-action", tag="v1.1.0"))

    def test_done_skips_unless_forced(self):
        self.assertIn("already done", self.run_case("homebrew", done=True))
        self.assertIsNone(self.run_case("homebrew", done=True, force=True))


class ProbeTest(unittest.TestCase):
    def test_registry_lists(self):
        url = "https://github.com/fission-systems/Fission/releases/download/v1.2.0/fission-mcp.mcpb"
        entry = {"server": {"version": "1.2.0", "packages": [{"registryType": "mcpb", "identifier": url}]}}
        self.assertTrue(ds.registry_lists(entry, "v1.2.0"))
        self.assertFalse(ds.registry_lists(entry, "v1.3.0"))
        other = {"server": {"version": "1.2.0", "packages": [{"identifier": url.replace("v1.2.0", "v1.1.0")}]}}
        self.assertFalse(ds.registry_lists(other, "v1.2.0"))
        self.assertFalse(ds.registry_lists(None, "v1.2.0"))
        self.assertFalse(ds.registry_lists({"server": {"version": "1.2.0"}}, "v1.2.0"))

    def test_npm_lists(self):
        entry = {"name": "@fission-systems/cli", "version": "1.2.0"}
        self.assertTrue(ds.npm_lists(entry, "v1.2.0"))
        self.assertFalse(ds.npm_lists(entry, "v1.3.0"))
        self.assertFalse(ds.npm_lists(None, "v1.2.0"))
        self.assertFalse(ds.npm_lists({"error": "Not found"}, "v1.2.0"))

    def test_json_version(self):
        self.assertEqual(ds.json_version('{"version": "1.2.0", "bin": "x"}'), "1.2.0")
        self.assertIsNone(ds.json_version(None))
        self.assertIsNone(ds.json_version("not json"))
        self.assertIsNone(ds.json_version("[1]"))

    def test_formula_version(self):
        text = 'class FissionCli < Formula\n  desc "x"\n  version "1.2.0"\n'
        self.assertEqual(ds.formula_version(text), "1.2.0")
        self.assertIsNone(ds.formula_version("no version"))

    def test_dry_runs_and_other_tags_are_not_done(self):
        self.assertTrue(ds.is_done_run(ds.run_title("v1.2.0", "9-1-vscode", False), "v1.2.0"))
        self.assertFalse(ds.is_done_run(ds.run_title("v1.2.0", "9-1-vscode", True), "v1.2.0"))
        self.assertFalse(ds.is_done_run(ds.run_title("v1.2.0-rc.1", "9-1-vscode", False), "v1.2.0"))
        self.assertFalse(ds.is_done_run(ds.run_title("v1.2.01", "9-1-vscode", False), "v1.2.0"))


class ReportTest(unittest.TestCase):
    def test_failed_and_missing_targets_fail_the_report_and_name_the_retry(self):
        plan = {
            "tag": "v1.2.0",
            "sha": SHA,
            "dry_run": False,
            "rows": [
                {"target": "studio", "action": "run", "reason": ""},
                {"target": "homebrew", "action": "run", "reason": ""},
                {"target": "homepage", "action": "run", "reason": ""},
                {"target": "profile", "action": "skip", "reason": "already done"},
            ],
        }
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "plan.json").write_text(json.dumps(plan))
            res = tmp / "results"
            (res / "a").mkdir(parents=True)
            (res / "a" / "studio.json").write_text(json.dumps({"target": "studio", "conclusion": "success", "url": "u"}))
            (res / "a" / "homebrew.json").write_text(json.dumps({"target": "homebrew", "conclusion": "failure", "url": "u"}))
            summary = tmp / "summary.md"
            import os

            os.environ["GITHUB_STEP_SUMMARY"] = str(summary)
            try:
                code = ds.main(["report", "--plan", str(tmp / "plan.json"), "--results", str(res)])
            finally:
                del os.environ["GITHUB_STEP_SUMMARY"]
            text = summary.read_text()
        self.assertEqual(code, 1)
        self.assertIn("targets `homebrew,homepage`", text)
        self.assertIn("| profile | skipped: already done |", text)

    def test_all_success_passes(self):
        plan = {"tag": "v1.2.0", "sha": SHA, "dry_run": True, "rows": [{"target": "studio", "action": "run", "reason": ""}]}
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            (tmp / "plan.json").write_text(json.dumps(plan))
            (tmp / "r").mkdir()
            (tmp / "r" / "studio.json").write_text(json.dumps({"target": "studio", "conclusion": "success"}))
            self.assertEqual(ds.main(["report", "--plan", str(tmp / "plan.json"), "--results", str(tmp / "r")]), 0)


class WorkflowContractTest(unittest.TestCase):
    """The workflow and this script name the same targets and inputs."""

    def test_dispatch_inputs_and_targets_match_the_workflow(self):
        options = re.search(r"targets:.*?description: \"([^\"]+)\"", WORKFLOW, re.S).group(1)
        for name in ds.TARGETS:
            self.assertIn(name, options)
        self.assertIn('workflows: ["Release Tag (CI green)"]', WORKFLOW)
        # release-tag.yml publishes the identity this workflow downloads.
        self.assertIn("--name release-identity", WORKFLOW)
        self.assertIn("name: release-identity", RELEASE_TAG)

    def test_shared_identity_workflow_exposes_what_targets_read(self):
        identity = (WORKFLOWS / "release-identity.yml").read_text(encoding="utf-8")
        self.assertIn("workflow_call:", identity)
        for name in ["proceed", "tag", "sha", "date", "latest", "prerelease"]:
            self.assertRegex(identity, rf"\n      {name}:\n        description:", name)
        for name in ["tag", "sha", "follow_latest", "allow_rollback"]:
            self.assertRegex(identity, rf"\n      {name}:\n        description:", name)


if __name__ == "__main__":
    unittest.main()
