#!/usr/bin/env python3
"""Tests for scripts/check/ci_hygiene.py: one planted defect per case, and the real tree."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts" / "check"))

import ci_hygiene as ch  # noqa: E402

PUSH = "on:\n  push:\n    branches: [main]\n  workflow_dispatch:\n"
JOBS = "jobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n  b:\n    runs-on: x\n"
CONC = "concurrency:\n  group: g\n  cancel-in-progress: false\n"
JOB_CONC = "    concurrency:\n      group: g\n"


def workflow(on=PUSH, top="", jobs=JOBS):
    return f"name: t\n{on}\n{top}permissions: {{}}\n\n{jobs}"


class WorkflowConcurrencyTests(unittest.TestCase):
    def test_a_push_workflow_without_concurrency_is_reported(self):
        self.assertIn("push", ch.workflow_problem(workflow()))

    def test_top_level_concurrency_passes(self):
        self.assertIsNone(ch.workflow_problem(workflow(top=CONC)))

    def test_every_job_declaring_it_passes(self):
        jobs = JOBS.replace("    runs-on: x\n", "    runs-on: x\n" + JOB_CONC)
        self.assertIsNone(ch.workflow_problem(workflow(jobs=jobs)))

    def test_one_job_without_it_is_reported(self):
        jobs = JOBS.replace("  a:\n    runs-on: x\n", "  a:\n    runs-on: x\n" + JOB_CONC, 1)
        self.assertIsNotNone(ch.workflow_problem(workflow(jobs=jobs)))

    def test_a_reusable_workflow_is_exempt(self):
        on = "on:\n  workflow_call:\n    inputs:\n      x:\n        type: string\n"
        self.assertIsNone(ch.workflow_problem(workflow(on=on)))

    def test_a_workflow_that_is_also_dispatchable_is_not_exempt(self):
        on = "on:\n  workflow_call:\n  workflow_dispatch:\n"
        self.assertIsNotNone(ch.workflow_problem(workflow(on=on)))

    def test_trigger_spellings(self):
        for on, expected in (
            ("on: push\n", {"push"}),
            ("on: [push, pull_request]\n", {"push", "pull_request"}),
            ("on:\n  - push\n  - schedule\n", {"push", "schedule"}),
            ("on:\n  # comment\n  schedule:\n    - cron: '0 0 * * 1'\n", {"schedule"}),
        ):
            self.assertEqual(ch.triggers(ch.top_level_blocks(workflow(on=on))), expected, on)

    def test_a_concurrency_key_inside_a_step_does_not_count(self):
        jobs = "jobs:\n  a:\n    runs-on: x\n    steps:\n      - run: echo\n        env:\n          concurrency: 1\n"
        self.assertIsNotNone(ch.workflow_problem(workflow(jobs=jobs)))


class DependabotTests(unittest.TestCase):
    CONFIG = """version: 2
updates:
  - package-ecosystem: cargo
    directory: "/"
    schedule:
      interval: "weekly"
  # a comment
  - package-ecosystem: github-actions
    directories:
      - "/"
      - "/.github/actions/*"   # trailing comment
    schedule:
      interval: "monthly"
  - package-ecosystem: docker
    directory: "/packaging/container"
"""

    def test_parses_directory_and_directories(self):
        self.assertEqual(
            ch.dependabot_entries(self.CONFIG),
            [("cargo", ["/"]), ("github-actions", ["/", "/.github/actions/*"]), ("docker", ["/packaging/container"])],
        )

    def test_globs_cover_composite_actions_but_not_other_ecosystems(self):
        entries = ch.dependabot_entries(self.CONFIG)
        self.assertTrue(ch.covered(entries, "github-actions", "/.github/actions/setup-z3"))
        self.assertFalse(ch.covered(entries, "cargo", "/.github/actions/setup-z3"))
        self.assertFalse(ch.covered(entries, "docker", "/other"))

    def test_manifests_map_to_ecosystems_and_directories(self):
        need = ch.required_coverage(
            [
                "Cargo.lock", ".github/workflows/ci.yml", ".github/actions/x/action.yml",
                "web/package.json", "a/b/Dockerfile.dev", "scripts/requirements-ci.txt",
                "vendor/ghidra/package.json", "README.md",
            ]
        )
        self.assertEqual(
            set(need),
            {
                ("cargo", "/"), ("github-actions", "/"), ("github-actions", "/.github/actions/x"),
                ("npm", "/web"), ("docker", "/a/b"), ("pip", "/scripts"),
            },
        )


class RepositoryTests(unittest.TestCase):
    def repo(self, files):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        for rel, text in files.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        subprocess.run(["git", "init", "-q"], cwd=root, check=True)
        subprocess.run(["git", "add", "-A"], cwd=root, check=True)
        return root

    def run_checks(self, root):
        tracked = ch.tracked_files(root)
        return {name: check(root, tracked) for name, check in ch.CHECKS.items()}

    def test_an_uncovered_manifest_and_a_missing_group_are_both_named(self):
        root = self.repo(
            {
                ".github/dependabot.yml": "version: 2\nupdates:\n  - package-ecosystem: cargo\n    directory: /\n",
                "Cargo.lock": "",
                "tools/package.json": "{}",
                ".github/workflows/a.yml": workflow(),
            }
        )
        found = self.run_checks(root)
        self.assertEqual(len(found["dependabot"]), 2, found)  # npm /tools, github-actions /
        self.assertTrue(any("tools/package.json" in p for p in found["dependabot"]))
        self.assertEqual(len(found["workflow-concurrency"]), 1)

    def test_a_missing_dependabot_file_is_reported(self):
        root = self.repo({"Cargo.lock": ""})
        self.assertEqual(self.run_checks(root)["dependabot"], [".github/dependabot.yml: missing"])

    def test_a_clean_repository_passes(self):
        root = self.repo(
            {
                ".github/dependabot.yml": self_config(),
                "Cargo.lock": "",
                ".github/workflows/a.yml": workflow(top=CONC),
            }
        )
        self.assertEqual(self.run_checks(root), {"dependabot": [], "workflow-concurrency": [], "no-scratch": []})


def self_config():
    return (
        "version: 2\nupdates:\n"
        "  - package-ecosystem: cargo\n    directory: /\n"
        "  - package-ecosystem: github-actions\n    directory: /\n"
    )


class NoScratchTests(unittest.TestCase):
    def test_a_tracked_scratch_directory_is_named_once(self):
        found = ch.check_no_scratch(None, ["scripts/scratch/a.py", "scripts/scratch/b.sh", "src/lib.rs"])
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0].startswith("scripts/scratch/"))

    def test_nested_and_root_scratch_directories_are_found(self):
        found = ch.check_no_scratch(None, ["scratch/x", "a/scratch/b/c.py"])
        self.assertEqual([f.split("/:")[0] for f in found], ["a/scratch", "scratch"])

    def test_files_and_longer_names_are_not_scratch_directories(self):
        tracked = ["crates/x/src/cleanup/scratch_liveness.rs", "scratchpad/a.md", "docs/scratch", "a/scratchy/b"]
        self.assertEqual(ch.check_no_scratch(None, tracked), [])


class RealTreeTests(unittest.TestCase):
    def test_this_repository_passes(self):
        tracked = ch.tracked_files(ROOT)
        for name, check in ch.CHECKS.items():
            self.assertEqual(check(ROOT, tracked), [], name)


if __name__ == "__main__":
    unittest.main()
