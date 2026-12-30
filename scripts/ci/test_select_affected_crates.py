import contextlib
import io
import json
import re
import subprocess
import unittest
from pathlib import Path
from unittest import mock

import select_affected_crates
from change_plan import plan
from gate_registry import GATES, package_flags, skipped_flags
from select_affected_crates import (
    CORE_FALLBACK,
    THREE_WAY_MIN_PACKAGES,
    affected_packages,
    test_partitions,
)

ROOT = Path("/repo")
REPO = Path(__file__).resolve().parents[2]


def workflow(name):
    return (REPO / ".github/workflows" / name).read_text(encoding="utf-8")


def matrix(**inputs):
    """The test jobs reusable-run-tests.yml starts for these inputs.

    Its `include` expression, evaluated: `&&`, `||` and `!` give operands the
    way Python's `and`, `or` and `not` do.
    """
    expression = re.search(r"include: >-\n\s+\$\{\{ fromJSON\((.*?)\) \}\}\n",
                           workflow("reusable-run-tests.yml"), re.S)[1]
    expression = " ".join(expression.split())
    for old, new in (("&&", " and "), ("||", " or "), ("format(", "text_format("), ("inputs.", "")):
        expression = expression.replace(old, new)
    values = {"parallel_lanes": True, "partitions": 1, "partition_by_package": False,
              "crates": "fission-pcode",
              "run_interactive_runtime_tests": False, "run_script_emulator_tests": False,
              "run_emulator_jit_tests": False,
              "run_emulator_softfloat_check": False, "run_cli_alt_feature_checks": False,
              "run_sentry_tests": False, **inputs,
              "text_format": lambda template, *args: template.format(*args)}
    return json.loads(eval(re.sub(r"!(?!=)", "not ", expression), {"__builtins__": {}}, values))


def package(name, directory, deps=()):
    return {
        "name": name,
        "manifest_path": str(ROOT / directory / "Cargo.toml"),
        "dependencies": [{"name": dep} for dep in deps],
    }


# leaf <- mid <- top, plus an unrelated crate and the core fallback set.
METADATA = {
    "packages": [
        package("leaf", "crates/leaf"),
        package("mid", "crates/mid", ["leaf"]),
        package("top", "crates/top", ["mid"]),
        package("alone", "crates/alone"),
        package("xtask", "xtask"),
        package("fission-sleigh-specs", "crates/fission-sleigh/specs"),
        package("fission-sleigh", "crates/fission-sleigh", ["fission-sleigh-specs"]),
        package("fission-slacomp", "crates/fission-slacomp"),
        *(package(name, f"crates/{name}") for name in sorted(CORE_FALLBACK)),
    ]
}


def select(*paths):
    return affected_packages(list(paths), METADATA, ROOT)


# The crates that own an optional-feature suite or that the Linux debugger job
# tests, wired as in the workspace.
FEATURE_METADATA = {
    "packages": [
        package("fission-core", "crates/fission-core"),
        package("fission-dynamic", "crates/fission-dynamic", ["fission-core"]),
        package("fission-debug-native", "crates/fission-debug-native", ["fission-core", "fission-dynamic"]),
        package("fission-script", "crates/fission-script", ["fission-core"]),
        package("fission-cli", "crates/fission-cli",
                ["fission-debug-native", "fission-dynamic", "fission-script"]),
    ]
}


def feature_select(*paths):
    return affected_packages(list(paths), FEATURE_METADATA, ROOT)


class FeatureSuiteSelectionTests(unittest.TestCase):
    def test_feature_suites_skip_when_cli_selected(self):
        # fission-cli's default features turn both suites' features on, and
        # Cargo unifies them over the core jobs' one build, which therefore
        # already runs those tests.
        selected = feature_select("crates/fission-dynamic/src/lib.rs", "crates/fission-script/src/lib.rs")
        self.assertIn("fission-cli", selected)
        flags = package_flags(selected)
        self.assertFalse(flags["run_interactive_runtime_tests"])
        self.assertFalse(flags["run_script_emulator_tests"])
        # Positive control: without fission-cli the suite is the only run.
        flags = package_flags({"fission-dynamic", "fission-script"})
        self.assertTrue(flags["run_interactive_runtime_tests"])
        self.assertTrue(flags["run_script_emulator_tests"])

    def test_feature_suite_runs_for_test_only_dynamic_change(self):
        path = "crates/fission-dynamic/tests/integration/main.rs"
        selected = feature_select(path)
        self.assertEqual(selected, {"fission-dynamic"})
        self.assertTrue(package_flags(selected)["run_interactive_runtime_tests"])

    def test_debugger_job_skipped_only_when_all_its_crates_are_selected(self):
        for path in (
            # A test-only change selects its own crate and no dependent.
            "crates/fission-dynamic/tests/integration/main.rs",
            "crates/fission-debug-native/tests/integration/main.rs",
            # The CLI's debugger commands select fission-cli alone.
            "crates/fission-cli/src/cli/oneshot/debug.rs",
        ):
            with self.subTest(path=path):
                self.assertTrue(plan([path], "pull_request")[1]["run_debugger_tests"])
                selected = feature_select(path)
                self.assertEqual(len(selected), 1, selected)
                self.assertFalse(skipped_flags(selected)["run_debugger_tests"])
        selected = feature_select("crates/fission-dynamic/src/lib.rs")
        self.assertLessEqual({"fission-cli", "fission-debug-native", "fission-dynamic"}, selected)
        self.assertTrue(skipped_flags(selected)["run_debugger_tests"])

    def test_debugger_job_runs_when_the_core_jobs_do_not_build_the_native_debuggers(self):
        # A fission-dynamic test with a fission-cli source change selects both,
        # but not fission-debug-native, whose tests then run in no core job.
        paths = ["crates/fission-dynamic/tests/integration/main.rs",
                 "crates/fission-cli/src/cli/oneshot/debug.rs"]
        selected = feature_select(*paths)
        self.assertEqual(selected, {"fission-cli", "fission-dynamic"})
        self.assertTrue(plan(paths, "pull_request")[1]["run_debugger_tests"])
        self.assertFalse(skipped_flags(selected)["run_debugger_tests"])

    def test_the_selector_reports_the_jobs_the_selection_switches_off(self):
        out = io.StringIO()
        with mock.patch.object(select_affected_crates, "affected_packages",
                               return_value={"fission-cli", "fission-debug-native", "fission-dynamic"}), \
                mock.patch("sys.stdin", io.StringIO("crates/fission-dynamic/src/lib.rs\n")), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(select_affected_crates.main(), 0)
        self.assertIn("run_debugger_tests_skipped=true\n", out.getvalue())
        self.assertIn("run_interactive_runtime_tests=false\n", out.getvalue())


ROOT_METADATA = {
    "packages": [
        package("fission-core", "crates/fission-core"),
        package("fission-cli", "crates/fission-cli", ["fission-core"]),
        package("fission-wasm", "crates/fission-wasm", ["fission-cli"]),
        package("leaf", "crates/leaf"),
    ]
}


def root_select(*paths):
    return affected_packages(list(paths), ROOT_METADATA, ROOT)


class RootFileSelectionTests(unittest.TestCase):
    def test_root_files_no_build_or_test_reads_select_no_crate(self):
        for path in (".git-blame-ignore-revs", ".gitignore", "CITATION.cff", "deny.toml", "flake.lock",
                     "flake.nix", "glama.json", "install.sh", "mkdocs.yml", "orca.yaml",
                     "packaging/container/Dockerfile", "packaging/nix/package.nix"):
            with self.subTest(path=path):
                self.assertEqual(root_select(path, "crates/leaf/src/lib.rs"), {"leaf"})
                self.assertFalse(plan([path], "pull_request")[1]["run_tests"])
        # install.sh is read by a release script test.
        self.assertTrue(plan(["install.sh"], "pull_request")[1]["run_script_checks"])

    def test_files_a_crate_reads_select_it(self):
        for path, expected, built in (
            # Compiled in, so the crate's dependents rebuild too.
            ("NOTICE", {"fission-cli", "fission-wasm"}, True),
            ("LICENSE", {"fission-cli", "fission-wasm"}, True),
            ("docs/schemas/cli-info-data.v1.schema.json", {"fission-cli", "fission-wasm"}, True),
            ("fission.toml", {"fission-core", "fission-cli", "fission-wasm"}, True),
            # Read only by fission-cli's tests.
            (".claude-plugin/marketplace.json", {"fission-cli"}, False),
            ("packaging/claude-plugin/skills/fission-cli/SKILL.md", {"fission-cli"}, False),
        ):
            with self.subTest(path=path):
                self.assertEqual(root_select(path), expected)
                jobs = plan([path], "pull_request")[1]
                self.assertTrue(jobs["run_tests"])
                self.assertEqual(jobs["run_wasm"], built)

    def test_an_unknown_root_file_selects_everything(self):
        everything = {p["name"] for p in ROOT_METADATA["packages"]}
        for path in ("brand-new.toml", ".gitattributes", ".config/nextest.toml", "NOTICE.d/x", "fission.toml.in"):
            with self.subTest(path=path):
                self.assertEqual(root_select(path), everything)
                self.assertTrue(plan([path], "pull_request")[1]["run_tests"])
        # A mapped crate that is gone must not turn into an empty selection.
        self.assertEqual(affected_packages(["NOTICE"], METADATA, ROOT), {p["name"] for p in METADATA["packages"]})

    def test_macos_tests_run_on_push_only_for_their_packages(self):
        workflow_text = workflow("ci.yml")
        tested = re.search(r'\n  test-macos:\n.*?crates: "([^"]+)"', workflow_text, re.S)[1].split(",")
        self.assertEqual(len(tested), 5)
        self.assertFalse(skipped_flags({tested[0]})["run_macos_test"])
        self.assertTrue(skipped_flags({"fission-dynamic", "fission-cli"})["run_macos_test"])
        gate = next(g for g in GATES if g.flag == "run_macos_test")
        self.assertEqual(sorted(gate.needs_any), sorted(tested))


class AffectedPackagesTests(unittest.TestCase):
    def test_a_crate_change_selects_its_reverse_dependents(self):
        self.assertEqual(select("crates/leaf/src/lib.rs"), {"leaf", "mid", "top"})
        # Positive control for the closure: the top crate has no dependents.
        self.assertEqual(select("crates/top/src/lib.rs"), {"top"})

    def test_a_top_level_member_is_its_own_owner(self):
        self.assertEqual(select("xtask/src/main.rs"), {"xtask"})

    def test_workspace_files_select_every_package(self):
        everything = {p["name"] for p in METADATA["packages"]}
        self.assertEqual(select("Cargo.lock"), everything)
        self.assertEqual(select(".cargo/config.toml"), everything)
        self.assertEqual(select("crates/new-crate/src/lib.rs"), everything)

    def test_ci_steps_preflight_mirrors_select_xtask(self):
        for path in (".github/workflows/reusable-run-tests.yml", ".github/workflows/ci.yml",
                     "scripts/ci/test_crates.sh"):
            self.assertEqual(select(path), CORE_FALLBACK | {"xtask"}, path)
        self.assertEqual(select("crates/leaf/src/lib.rs", "scripts/ci/x.py"), {"leaf", "mid", "top", "xtask"})
        # Not part of the test lane: only the tests that read it.
        self.assertEqual(select("scripts/ci/freshbench_sweep.py", "docs/x.md"), {"xtask"})
        self.assertEqual(select(".github/workflows/reusable-lint-format.yml"), {"xtask"})
        # base-vs-head and the pre-merge lanes wait for real tests.
        self.assertEqual(select("scripts/ci/verify_gate.py"), CORE_FALLBACK | {"xtask"})
        self.assertEqual(select(".github/workflows/reusable-base-head.yml"), CORE_FALLBACK)

    def test_lean_proofs_select_xtask_and_whatever_else_changed(self):
        self.assertEqual(select("formal/FissionFormal/PCode.lean", "formal/README.md"), {"xtask"})
        self.assertEqual(select("formal/lakefile.toml", "crates/leaf/src/lib.rs"), {"leaf", "mid", "top", "xtask"})
        self.assertEqual(select("formal/lakefile.toml", ".github/workflows/ci.yml"), CORE_FALLBACK | {"xtask"})
        # Positive control: a directory nobody has mapped is still fail-safe.
        self.assertEqual(select("unmapped/x.lean"), {p["name"] for p in METADATA["packages"]})

    def test_only_the_lean_tests_read_the_proofs(self):
        # What the rule above rests on: those tests are `#[ignore]`d ("needs
        # Lean") and formal.yml runs them. A new reader must be selected too.
        repo = Path(__file__).resolve().parents[2]
        reach = re.compile(r'"(?:[^"\n]*/)?formal(?:/[^"\n]*)?"\s*\)')
        found = {f.relative_to(repo).as_posix() for f in repo.glob("crates/**/*.rs")
                 if any("../formal" in m[0] or m[0].startswith('"formal/') for m in reach.finditer(f.read_text(errors="replace")))}
        self.assertEqual(found, {"crates/fission-dir/src/formal/tests.rs"})

    def test_test_sources_select_only_their_own_crate(self):
        for path in ("crates/leaf/tests/integration/main.rs", "crates/leaf/benches/throughput.rs"):
            self.assertEqual(select(path), {"leaf"}, path)
        self.assertEqual(select("crates/leaf/tests/x.rs", "crates/mid/src/lib.rs"), {"leaf", "mid", "top"})
        self.assertEqual(select("crates/leaf/tests/x.rs", "crates/leaf/src/lib.rs"), {"leaf", "mid", "top"})
        # Other crates read fixtures and examples.
        for path in ("crates/leaf/tests/fixtures/x.rs", "crates/leaf/tests/data.json", "crates/leaf/examples/x.rs"):
            self.assertEqual(select(path), {"leaf", "mid", "top"}, path)

    def test_no_crate_compiles_another_crates_test_sources(self):
        # What the rule above rests on. Cargo never builds a dependency's
        # tests, so only an explicit path could reach them.
        repo = Path(__file__).resolve().parents[2]
        reach = re.compile(r'(?:#\[path|include(?:_str|_bytes)?!|^\s*path\s*=|join\()[^\n]*?'
                           r'(?:\.\./|crates/)(fission-[a-z-]+)/(?:tests|benches)/(?!fixtures/)[^"\n]*\.rs"', re.M)
        self.assertTrue(reach.search('#[path = "../../fission-x/tests/a.rs"]'))
        files = [*repo.glob("crates/**/*.rs"), *repo.glob("crates/**/Cargo.toml"), *repo.glob("xtask/**/*.rs")]
        self.assertGreater(len(files), 500)
        found = [(str(f.relative_to(repo)), m[1]) for f in files for m in reach.finditer(f.read_text(errors="replace"))
                 if m[1] not in f.relative_to(repo).parts]
        self.assertEqual(found, [])

    def test_a_spec_change_selects_its_dependents_and_the_compiler_parity_test(self):
        self.assertEqual(
            select("crates/fission-sleigh/specs/languages/x86/ia.sinc"),
            {"fission-sleigh-specs", "fission-sleigh", "fission-slacomp"},
        )
        # The specs crate's own code is owned by it, not by fission-sleigh.
        self.assertEqual(
            select("crates/fission-sleigh/specs/src/lib.rs"),
            {"fission-sleigh-specs", "fission-sleigh", "fission-slacomp"},
        )
        self.assertEqual(select("crates/fission-sleigh/src/lib.rs"), {"fission-sleigh"})

    def test_non_rust_paths_fall_back_to_the_core_floor(self):
        self.assertEqual(select("docs/x.md", "wiki/y.md"), CORE_FALLBACK)

    def test_every_cli_set_splits_its_tests(self):
        self.assertEqual(test_partitions({"fission-cli"}), 2)
        self.assertEqual(test_partitions({"fission-cli", "fission-dir", "fission-quotient", "fission-wasm"}), 2)
        self.assertEqual(test_partitions({f"crate-{n}" for n in range(8)}), 1)

    def test_only_large_cli_sets_split_three_ways(self):
        others = {f"crate-{n}" for n in range(THREE_WAY_MIN_PACKAGES - 1)}
        self.assertEqual(test_partitions(others | {"fission-cli"}), 3)
        self.assertEqual(test_partitions(others - {"crate-0"} | {"fission-cli"}), 2)
        self.assertEqual(test_partitions(others | {"fission-pcode"}), 1)

    def test_tomllib_workspace_metadata_matches_cargo_metadata(self):
        cargo = json.loads(
            subprocess.check_output(
                ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"],
                cwd=REPO,
                text=True,
            )
        )
        fast = select_affected_crates.load_workspace_metadata(REPO)
        names = {pkg["name"] for pkg in cargo["packages"]}
        def graph(meta):
            return {
                pkg["name"]: (
                    Path(pkg["manifest_path"]).parent.relative_to(REPO).as_posix(),
                    sorted({d["name"] for d in pkg["dependencies"] if d["name"] in names}),
                )
                for pkg in meta["packages"]
            }
        self.assertEqual(graph(fast), graph(cargo))

    def test_the_workflow_runs_every_part_of_every_split(self):
        # A split the matrix does not know would run one job, and a part
        # missing from the matrix would drop its tests from CI.
        for partitions, parts, by in ((1, [None], None), (2, [1, 2], None), (3, [1, 2, 3], "packages:")):
            core = [job for job in matrix(partitions=partitions) if job["lane"] == "core"]
            self.assertEqual([job.get("part") for job in core], parts)
            # Only large sets are split by package (split_packages.py).
            self.assertEqual({job.get("by") for job in core}, {by})
        core_pkg = [job for job in matrix(partitions=2, partition_by_package=True) if job["lane"] == "core"]
        self.assertEqual([job.get("part") for job in core_pkg], [1, 2])
        self.assertEqual({job.get("by") for job in core_pkg}, {"packages:"})
        self.assertEqual(matrix(parallel_lanes=False), [{"lane": "all"}])
        text = workflow("reusable-run-tests.yml")
        # nextest and the doctests that follow it in the same job run the same part.
        partition = "PARTITION: ${{ matrix.part && format('{0}{1}/{2}', matrix.by, matrix.part, inputs.partitions) || '' }}"
        self.assertEqual(text.count(partition), 2)
        self.assertIn("if: ${{ !cancelled() && inputs.crates != '' && matrix.lane != 'extras' }}", text)
        # The parts build different dependencies. Only part 1, which has
        # fission-cli, may save the cache the others restore.
        self.assertIn("save-if: ${{ github.ref == 'refs/heads/main' && (matrix.part || 1) == 1 }}", text)
        self.assertIn("partitions: ${{ fromJSON(needs.changes.outputs.test_partitions || '1') }}",
                      workflow("ci.yml"))

    def test_the_extras_lane_runs_exactly_when_it_has_a_step(self):
        conditions = re.findall(r"if: \$\{\{ (inputs\.[^}]+?) && matrix\.lane != 'core' \}\}",
                                workflow("reusable-run-tests.yml"))
        self.assertEqual(len(conditions), 7, conditions)
        for partitions in (1, 2, 3):
            self.assertNotIn({"lane": "extras"}, matrix(partitions=partitions))
            for condition in conditions:
                on = ({"crates": ""} if condition == "inputs.crates == ''"
                      else {condition.removeprefix("inputs."): True})
                self.assertIn({"lane": "extras"}, matrix(partitions=partitions, **on), condition)

    def test_each_feature_suite_that_runs_nextest_installs_it_and_runs_nightly(self):
        text = workflow("reusable-run-tests.yml")
        suites = dict(re.findall(r"if: \$\{\{ inputs\.(run_\w+) && matrix\.lane != 'core' \}\}\n"
                                 r"        shell: bash\n"
                                 r"        run: bash scripts/ci/feature_suite\.sh (\w+)", text))
        self.assertEqual(len(suites), 6, suites)
        script = (REPO / "scripts/ci/feature_suite.sh").read_text(encoding="utf-8")
        cases = dict(re.findall(r"^  (\w+)\)\n(.*?);;", script, re.M | re.S))
        install = re.search(r"- name: Install cargo-nextest\n(?:        #.*\n)*        if: (.*)\n", text)[1]
        heavy = workflow("ci-heavy.yml").split("\n  test-linux-full:\n", 1)[1].split("\n\n  ", 1)[0]
        nextest = {flag for flag, suite in suites.items() if "cargo nextest" in cases[suite]}
        self.assertEqual(nextest, {"run_interactive_runtime_tests", "run_script_emulator_tests",
                                   "run_emulator_jit_tests", "run_sentry_tests"})
        for flag in nextest:
            self.assertIn(f"inputs.{flag} ", install, flag)
            self.assertIn(f"{flag}: true", heavy, flag)


if __name__ == "__main__":
    unittest.main()
