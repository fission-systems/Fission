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
    """`env!("CARGO_MANIFEST_DIR")` in library code a shared compile cache can hand to another checkout."""

    BAKE = 'fn d() -> &\'static str {\n    env!("CARGO_MANIFEST_DIR")\n}\n'

    def found(self, files):
        """The `file:line` of every report for a one-crate tree (`crates/a`)."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        files = {"Cargo.toml": '[package]\nname = "a"\n', **files}
        for rel, text in files.items():
            path = root / "crates" / "a" / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        tracked = [p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file()]
        problems = ch.check_manifest_dir(root, sorted(tracked))
        return [p.split(": ")[0].removeprefix("crates/a/") for p in problems]

    def test_library_code_is_reported_with_its_line(self):
        self.assertEqual(self.found({"src/lib.rs": self.BAKE}), ["src/lib.rs:2"])

    def test_every_spelling_of_the_compile_time_read_is_reported(self):
        text = (
            'const A: Option<&str> = option_env!("CARGO_MANIFEST_DIR");\n'
            'const B: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/x");\n'
            'const C: &str = std::env!(\n    "CARGO_MANIFEST_DIR"\n);\n'
            'const D: &str = env!("CARGO_MANIFEST_PATH");\n'
        )
        self.assertEqual(
            self.found({"src/lib.rs": text}),
            ["src/lib.rs:1", "src/lib.rs:2", "src/lib.rs:3", "src/lib.rs:6"],
        )

    def test_modules_reached_from_the_library_root_are_library_code(self):
        files = {
            "src/lib.rs": "pub mod one;\nmod two {\n    mod three;\n}\n#[path = \"other/four.rs\"]\nmod four;\n",
            "src/one/mod.rs": "mod five;\n",
            "src/one/five.rs": self.BAKE,
            "src/two/three.rs": self.BAKE,
            "src/other/four.rs": self.BAKE,
        }
        self.assertEqual(
            self.found(files),
            ["src/one/five.rs:2", "src/other/four.rs:2", "src/two/three.rs:2"],
        )

    def test_a_library_outside_src_lib_rs_is_found(self):
        manifest = '[package]\nname = "a"\n[lib]\npath = "code/root.rs"\n'
        files = {"Cargo.toml": manifest, "code/root.rs": "mod x;\n", "code/x.rs": self.BAKE}
        self.assertEqual(self.found(files), ["code/x.rs:2"])

    def test_test_items_are_accepted(self):
        for gate in ("#[cfg(test)]", "#[cfg(all(test, unix))]", "#[cfg(all(unix, test))]", "#[test]"):
            text = f"{gate}\n#[allow(dead_code)]\nfn t<A, B>() {{\n    let _ = env!(\"CARGO_MANIFEST_DIR\");\n}}\n"
            self.assertEqual(self.found({"src/lib.rs": text}), [], gate)

    def test_test_modules_in_files_of_their_own_are_accepted(self):
        files = {
            "src/lib.rs": (
                "#[cfg(test)]\nmod tests;\n"
                "#[cfg(test)]\n#[path = \"lib_tests.rs\"]\nmod more;\n"
                "#[cfg(test)]\nmod inline {\n    mod nested;\n}\n"
            ),
            "src/tests.rs": "mod helpers;\n" + self.BAKE,
            "src/tests/helpers.rs": self.BAKE,
            "src/lib_tests.rs": self.BAKE,
            "src/inline/nested.rs": self.BAKE,
        }
        self.assertEqual(self.found(files), [])

    def test_an_inner_cfg_test_gates_its_file_or_module(self):
        files = {
            "src/lib.rs": "mod a;\nmod b {\n    #![cfg(test)]\n    " + self.BAKE + "}\n",
            "src/a.rs": "#![cfg(test)]\n" + self.BAKE,
        }
        self.assertEqual(self.found(files), [])

    def test_a_gate_that_also_builds_without_test_is_reported(self):
        for gate in ('#[cfg(any(test, feature = "x"))]', "#[cfg(not(test))]", "#[cfg_attr(test, allow(x))]"):
            text = f"{gate}\n{self.BAKE}"
            self.assertEqual(self.found({"src/lib.rs": text}), ["src/lib.rs:3"], gate)

    def test_a_test_gate_ends_with_its_item(self):
        for gated in (
            "#[cfg(test)]\nuse std::path::Path;\n",
            "#[cfg(test)]\nconst X: [u8; 2] = [0; 2];\n",
            "struct S {\n    #[cfg(test)]\n    a: u8,\n    b: u8,\n}\n",
            "struct S {\n    #[cfg(test)]\n    a: u8\n}\n",
            "#[cfg(test)]\nmod t {\n    const OPEN: char = '{';\n    const RAW: &str = r#\"{\"#;\n    // {\n}\n",
        ):
            text = gated + "fn d<'a>() -> &'a str {\n    env!(\"CARGO_MANIFEST_DIR\")\n}\n"
            line = gated.count("\n") + 2
            self.assertEqual(self.found({"src/lib.rs": text}), [f"src/lib.rs:{line}"], gated)

    def test_a_gated_arm_does_not_gate_the_arms_after_it(self):
        text = (
            "fn d(x: u8) -> &'static str {\n"
            "    match x {\n"
            "        #[cfg(test)]\n"
            '        0 => "",\n'
            '        _ => env!("CARGO_MANIFEST_DIR"),\n'
            "    }\n"
            "}\n"
        )
        self.assertEqual(self.found({"src/lib.rs": text}), ["src/lib.rs:5"])

    def test_a_brace_in_a_literal_does_not_end_a_test_module(self):
        text = '#[cfg(test)]\nmod t {\n    const CLOSE: &str = "}";\n    ' + self.BAKE + "}\n"
        self.assertEqual(self.found({"src/lib.rs": text}), [])

    def test_comments_and_strings_only_mention_it(self):
        text = (
            '//! env!("CARGO_MANIFEST_DIR")\n'
            '/* env!("CARGO_MANIFEST_DIR") /* nested */ env!("CARGO_MANIFEST_DIR") */\n'
            'const A: &str = "env!(\\"CARGO_MANIFEST_DIR\\")";\n'
            'const B: &str = r#"env!("CARGO_MANIFEST_DIR")"#;\n'
            'const C: &str = env!("CARGO_PKG_VERSION");\n'
        )
        self.assertEqual(self.found({"src/lib.rs": text}), [])

    def test_the_fallback_of_a_run_time_read_is_accepted(self):
        for chain in (
            '.map_or_else(|| env!("CARGO_MANIFEST_DIR").into(), Into::into)',
            '.map(PathBuf::from)\n        .unwrap_or_else(|| {\n            env!("CARGO_MANIFEST_DIR").into()\n        })',
        ):
            text = f'fn d() -> PathBuf {{\n    std::env::var_os("CARGO_MANIFEST_DIR")\n        {chain}\n}}\n'
            self.assertEqual(self.found({"src/lib.rs": text}), [], chain)

    def test_a_fallback_that_does_not_hold_the_baked_path_does_not_excuse_it(self):
        read = 'var_os("CARGO_MANIFEST_DIR")'
        bake = 'env!("CARGO_MANIFEST_DIR")'
        for body in (
            f"    join({read}.unwrap_or(OsString::new()), {bake});\n",
            f"    let _ = {read}.map(PathBuf::from).unwrap_or_else(PathBuf::new).join({bake});\n",
            f"    let _ = {read}.map_or_else(OsString::new, |_| {bake}.into());\n",
        ):
            with self.subTest(body=body):
                self.assertEqual(self.found({"src/lib.rs": f"fn d() {{\n{body}}}\n"}), ["src/lib.rs:2"])

    def test_a_run_time_read_elsewhere_does_not_excuse_a_baked_path(self):
        read = 'let _ = std::env::var_os("CARGO_MANIFEST_DIR");'
        for text in (
            f'fn d() {{\n    {read}\n    let _ = env!("CARGO_MANIFEST_DIR");\n}}\n',
            f'fn a() {{\n    {read}\n}}\nfn d() {{\n    let _ = env!("CARGO_MANIFEST_DIR");\n}}\n',
            'fn d() {\n    let _ = var("OTHER").unwrap_or(env!("CARGO_MANIFEST_DIR").into());\n}\n',
            'fn d() {\n    join(var_os("CARGO_MANIFEST_DIR"), env!("CARGO_MANIFEST_DIR"));\n}\n',
        ):
            self.assertEqual(len(self.found({"src/lib.rs": text})), 1, text)

    def test_targets_the_cache_does_not_keep_are_accepted(self):
        files = {
            "Cargo.toml": '[package]\nname = "a"\n[[bin]]\nname = "tool"\npath = "src/tool.rs"\n',
            "src/lib.rs": "pub fn f() {}\n",
            "src/main.rs": "mod cli;\n" + self.BAKE,
            "src/cli.rs": self.BAKE,
            "src/tool.rs": self.BAKE,
            "src/bin/b.rs": "mod shared;\n" + self.BAKE,
            "src/bin/shared.rs": self.BAKE,
            "src/bin/c/main.rs": self.BAKE,
            "tests/t.rs": self.BAKE,
            "benches/b.rs": self.BAKE,
            "examples/e.rs": self.BAKE,
            "build.rs": self.BAKE,
        }
        self.assertEqual(self.found(files), [])

    def test_a_crate_without_a_library_is_accepted(self):
        self.assertEqual(self.found({"src/main.rs": "mod cli;\n", "src/cli.rs": self.BAKE}), [])

    def test_a_module_the_library_shares_with_a_binary_is_library_code(self):
        files = {"src/lib.rs": "mod shared;\n", "src/main.rs": "mod shared;\n", "src/shared.rs": self.BAKE}
        self.assertEqual(self.found(files), ["src/shared.rs:2"])

    def test_a_file_no_module_declaration_places_is_reported(self):
        files = {"src/lib.rs": "pub fn f() {}\n", "src/orphan.rs": self.BAKE}
        self.assertEqual(self.found(files), ["src/orphan.rs:2"])

    def test_an_included_file_takes_the_gate_of_its_include(self):
        files = {
            "src/lib.rs": 'include!("plain.rs");\n#[cfg(test)]\nmod t {\n    include!("vectors.rs");\n}\n',
            "src/plain.rs": self.BAKE,
            "src/vectors.rs": self.BAKE,
        }
        self.assertEqual(self.found(files), ["src/plain.rs:2"])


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
