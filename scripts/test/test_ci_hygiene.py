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
        self.assertEqual(
            self.run_checks(root),
            {"dependabot": [], "workflow-concurrency": [], "no-scratch": [], "manifest-dir": []},
        )


def self_config():
    return (
        "version: 2\nupdates:\n"
        "  - package-ecosystem: cargo\n    directory: /\n"
        "  - package-ecosystem: github-actions\n    directory: /\n"
    )


class ManifestDirTests(unittest.TestCase):
    BAKED = 'fn dir() -> &str {\n    env!("CARGO_MANIFEST_DIR")\n}\n'

    def problems(self, files):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for rel, text in files.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text)
            return ch.check_manifest_dir(root, sorted(files))

    def test_library_code_is_reported_with_its_line(self):
        found = self.problems({"crates/a/src/x.rs": self.BAKED})
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0].startswith("crates/a/src/x.rs:2:"), found[0])

    def test_every_spelling_of_the_compile_time_read_is_reported(self):
        for read in ('env!("CARGO_MANIFEST_PATH")', 'option_env!("CARGO_MANIFEST_DIR")',
                     'env!(\n"CARGO_MANIFEST_DIR")'):
            self.assertEqual(len(self.problems({"crates/a/src/x.rs": f"fn f() {{ {read}; }}\n"})), 1, read)

    def test_code_in_a_test_module_is_accepted(self):
        for gate in ("#[cfg(test)]\nmod tests {", "#[cfg(all(\n    test,\n    unix\n))]\nmod tests {",
                     "#[cfg(test)]\n#[allow(dead_code)]\npub(crate) mod tests {", "#![cfg(test)]\n"):
            self.assertEqual(self.problems({"crates/a/src/x.rs": gate + self.BAKED}), [], gate)

    def test_a_gate_on_one_item_or_in_a_comment_does_not_excuse_later_code(self):
        for above in ("#[cfg(test)]\nmod test_support;\n", "#[cfg(test)]\nuse std::path::Path;\n",
                      "//! Tests sit under #[cfg(test)] below.\n",
                      "impl S {\n    #[cfg(test)]\n    mod helpers {}\n}\n",
                      "#[cfg(test)]\nfn helper() {}\n"):
            self.assertEqual(len(self.problems({"crates/a/src/x.rs": above + self.BAKED})), 1, above)

    def test_a_gate_that_also_builds_without_test_does_not_excuse_it(self):
        for gate in ("#[cfg(not(test))]\n", '#[cfg(any(test, feature = "x"))]\n'):
            self.assertEqual(len(self.problems({"crates/a/src/x.rs": gate + self.BAKED})), 1, gate)

    def test_a_comment_only_mentions_it(self):
        text = '//! Never `env!("CARGO_MANIFEST_DIR")` here.\nfn f() {}\n'
        self.assertEqual(self.problems({"crates/a/src/x.rs": text}), [])

    def test_targets_the_cache_does_not_keep_are_accepted(self):
        for rel in ("crates/a/src/main.rs", "crates/a/src/bin/tool.rs", "crates/a/src/bin/tool/x.rs",
                    "crates/a/src/x/tests.rs", "crates/a/src/x_tests.rs", "crates/a/tests/it.rs",
                    "crates/a/build.rs", "crates/a/benches/b.rs"):
            self.assertEqual(self.problems({rel: self.BAKED}), [], rel)

    def test_only_what_xtask_lib_declares_is_its_library(self):
        files = {"xtask/src/lib.rs": "pub mod shared;\n", "xtask/src/shared.rs": self.BAKED,
                 "xtask/src/command.rs": self.BAKED}
        found = self.problems(files)
        self.assertEqual([line.split(":")[0] for line in found], ["xtask/src/shared.rs"])

    def test_the_named_fallback_is_accepted_only_beside_a_run_time_read(self):
        fallback = (f'fn dir() -> PathBuf {{\n    std::env::{ch.RUN_TIME_READ}\n'
                    '        .map_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")), PathBuf::from)\n}\n')
        for rel in ch.BAKED_PATH_ALLOWED:
            self.assertTrue((Path(__file__).resolve().parents[2] / rel).is_file(), rel)
            self.assertEqual(self.problems({rel: fallback}), [])
            self.assertEqual(len(self.problems({rel: self.BAKED})), 1, rel)
            later = self.problems({rel: fallback + "\n" * 4 + self.BAKED})
            self.assertEqual(len(later), 1, later)
        self.assertEqual(len(self.problems({"crates/a/src/x.rs": fallback})), 1)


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
