"""Registry coverage, selector parity and workflow contract regression tests."""

import re
import unittest
from pathlib import Path

from change_plan import classify_facts, explain, plan
from gate_registry import FACTS, GATES, PACKAGE_FLAGS, PATH_FLAGS, package_flags, path_flags, resolve

ROOT = Path("/repo")
REPO = Path(__file__).resolve().parents[2]


def package(name, deps=()):
    return {
        "name": name,
        "manifest_path": str(ROOT / "crates" / name / "Cargo.toml"),
        "dependencies": [{"name": dep} for dep in deps],
    }


METADATA = {"packages": [
    package("leaf"),
    package("fission-cli", ["leaf"]),
    package("fission-dynamic", ["leaf"]),
    package("unrelated"),
]}


class GateRegistryTests(unittest.TestCase):
    def test_unique_flags_jobs_and_valid_parents(self):
        flags = [gate.flag for gate in GATES]
        jobs = [job for gate in GATES for job in gate.jobs]
        self.assertEqual(len(flags), len(set(flags)))
        self.assertEqual(len(jobs), len(set(jobs)))
        for gate in GATES:
            self.assertTrue(gate.clauses or gate.package, gate.flag)
            self.assertTrue(gate.jobs or gate.parent, gate.flag)
            if gate.parent:
                self.assertIn(gate.parent, flags)
                self.assertNotEqual(gate.parent, gate.flag)

    def test_path_only_contract_for_docs_workflow_and_unknown_changes(self):
        cases = [
            (["docs/index.md"], "pull_request", "docs", {"run_doc_checks"}),
            (["README.md"], "push", "docs", {"run_doc_checks", "run_lint"}),
            (["scripts/ci/gate_registry.py"], "pull_request", "ci",
             {"run_pass_gate", "run_script_checks", "run_actionlint", "run_tests"}),
            # The one workflow every Rust lane is defined in.
            ([".github/workflows/ci.yml"], "pull_request", "ci",
             {"run_pass_gate", "run_script_checks", "run_actionlint", "run_tests",
              "run_cli_smoke", "run_wasm", "run_doc_checks", "run_replay_checks",
              "run_sleigh_series", "run_sccache_fallback", "run_template_proof"}),
            (["unknown.bin"], "merge_group", "rust",
             {"run_security", "run_lint", "run_pass_gate", "run_tests", "run_wasm"}),
        ]
        for paths, event, expected_lane, expected in cases:
            with self.subTest(paths=paths, event=event):
                lane, flags = plan(paths, event)
                self.assertEqual(lane, expected_lane)
                self.assertEqual(set(flags), PATH_FLAGS)
                self.assertEqual({flag for flag, enabled in flags.items() if enabled}, expected)

    def test_full_shared_manifest_before_merge_preserves_runtime_gates(self):
        _, flags = plan(["Cargo.lock"], "merge_group")
        for flag in ("run_security", "run_advisories", "run_lint", "run_tests",
                     "run_debugger_tests", "run_platform_debugger", "run_solver_diff",
                     "run_native_diff", "run_decode_diff", "run_qemu_diff", "run_loader_fixtures",
                     "run_decomp_corpus", "run_verify_gate", "run_single_binary",
                     "run_release_cli", "run_wasm", "run_template_proof"):
            self.assertTrue(flags[flag], flag)
        self.assertFalse(flags["run_macos_test"])

    def test_package_flags_match_existing_feature_selection(self):
        flags = package_flags({"fission-cli", "fission-dynamic"})
        self.assertEqual(set(flags), PACKAGE_FLAGS)
        self.assertEqual({flag for flag, enabled in flags.items() if enabled},
                         {"run_cli_smoke", "run_cli_alt_feature_checks"})

    def test_a_job_the_core_jobs_cover_is_not_required(self):
        _, facts = classify_facts(["Cargo.lock"], "merge_group")
        self.assertIn("test-linux-debugger", resolve(facts, {"fission-cli"})["required_jobs"])
        self.assertIn("test-linux-debugger",
                      resolve(facts, {"fission-cli", "fission-dynamic"})["required_jobs"])
        every = resolve(facts, {"fission-cli", "fission-debug-native", "fission-dynamic"})
        self.assertNotIn("test-linux-debugger", every["required_jobs"])
        self.assertIn("test-linux", every["required_jobs"])
        record = next(r for r in every["gates"] if r["flag"] == "run_debugger_tests")
        self.assertTrue(record["skipped"] and not record["selected"])

    def test_ci_switches_off_a_covered_job_with_the_selectors_answer(self):
        workflow = (REPO / ".github/workflows/ci.yml").read_text()
        switched = [gate.flag for gate in GATES if gate.covered_by or gate.needs_any]
        self.assertEqual(switched, ["run_debugger_tests", "run_macos_test"])
        for flag in switched:
            # The job and CI Summary both read this output.
            self.assertIn(
                f"      {flag}: ${{{{ steps.filter.outputs.{flag} == 'true' "
                f"&& steps.impact.outputs.{flag}_skipped != 'true' }}}}\n",
                workflow,
            )

    def test_explanation_combines_path_and_reverse_dependency_impact(self):
        result = explain(["crates/leaf/src/lib.rs"], "merge_group", METADATA, ROOT)
        self.assertEqual(result["kind"], "selection_only")
        self.assertEqual(result["affected_packages"], ["fission-cli", "fission-dynamic", "leaf"])
        records = {r["flag"]: r for r in result["gates"]}
        self.assertTrue(records["run_cli_smoke"]["selected"])
        self.assertEqual(records["run_cli_smoke"]["package_reason"], "fission-cli")
        self.assertEqual(records["run_cli_smoke"]["path_reasons"], [])
        self.assertIn("cli-smoke-linux", result["required_jobs"])
        self.assertEqual(records["run_interactive_runtime_tests"]["parent_flag"], "run_tests")
        # The set includes fission-cli, whose suites run as two jobs.
        self.assertEqual(result["test_partitions"], 2)

    def test_docs_only_explanation_does_not_resolve_cargo(self):
        result = explain(["docs/index.md"], "pull_request", {}, ROOT)
        self.assertEqual(result["affected_packages"], [])
        self.assertEqual(result["required_jobs"], ["doc-checks"])
        self.assertIsNone(result["test_partitions"])

    def test_missing_extra_and_invalid_facts_are_rejected(self):
        facts = {fact: False for fact in FACTS}
        for invalid in ({k: v for k, v in facts.items() if k != "rust"},
                        {**facts, "unexpected": True}, {**facts, "rust": 1}):
            with self.assertRaises(ValueError):
                path_flags(invalid)

    def test_resolve_rejects_packages_without_test_selection(self):
        _, docs = classify_facts(["docs/index.md"], "pull_request")
        with self.assertRaisesRegex(ValueError, "test selection is disabled"):
            resolve(docs, {"fission-cli"})

    def test_subchecks_select_their_required_parent_jobs(self):
        _, facts = classify_facts(["Cargo.lock", "scripts/ci/gate_registry.py"], "pull_request")
        result = resolve(facts, {"fission-cli"})
        records = {r["flag"]: r for r in result["gates"]}
        for flag in ("run_advisories", "run_actionlint", "run_cli_alt_feature_checks"):
            record = records[flag]
            self.assertTrue(record["selected"])
            self.assertTrue(records[record["parent_flag"]]["selected"])
        self.assertIn("security-check", result["required_jobs"])
        self.assertIn("script-checks", result["required_jobs"])
        self.assertIn("test-linux", result["required_jobs"])

    def test_shared_cli_producer_required_for_each_existing_consumer(self):
        for path in ("crates/fission-loader/src/lib.rs",
                     "crates/fission-sleigh/src/lib.rs",
                     "crates/fission-dir/src/lib.rs",
                     "scripts/release/smoke_single_binary.sh"):
            with self.subTest(path=path):
                _, facts = classify_facts([path], "pull_request")
                jobs = resolve(facts, set())["required_jobs"]
                self.assertIn("release-cli", jobs)

    def test_every_change_checks_the_gate_lists_against_the_crates(self):
        # A Rust-only change does not run Script Checks, so the guards in
        # test_gate_inputs.py run in the job every change runs, unconditionally.
        workflow = (REPO / ".github/workflows/ci.yml").read_text()
        job = workflow.split("\n  changes:\n", 1)[1].split("\n  debug-cli:\n", 1)[0]
        steps = [step for step in job.split("\n      - ")
                 if "run: python3 scripts/ci/test_gate_inputs.py\n" in step]
        self.assertEqual(len(steps), 1, job)
        self.assertNotRegex(steps[0], r"(?m)^        if:")

    def test_ci_passes_every_subcheck_of_the_test_job_to_it(self):
        # An input that is not passed defaults to false: the suite never runs
        # and the job stays green.
        workflow = (REPO / ".github/workflows/ci.yml").read_text()
        outputs = workflow.split("\n  changes:\n", 1)[1].split("    steps:\n", 1)[0]
        job = workflow.split("\n  test-linux:\n", 1)[1].split("\n  test-linux-debugger:\n", 1)[0]
        subchecks = [gate for gate in GATES if gate.parent == "run_tests"]
        self.assertGreaterEqual(len(subchecks), 5)
        for gate in subchecks:
            step = "impact" if gate.package else "filter"
            self.assertIn(f"      {gate.flag}: ${{{{ steps.{step}.outputs.{gate.flag} }}}}\n", outputs)
            self.assertIn(
                f"      {gate.flag}: ${{{{ needs.changes.outputs.{gate.flag} == 'true' }}}}\n", job)

    def test_simple_summary_contract_matches_registry(self):
        workflow = (Path(__file__).resolve().parents[2] / ".github/workflows/ci.yml").read_text()
        # Match direct flag-to-job checks; conditional multi-flag producer jobs
        # have separate workflow expressions and are not registry rules yet.
        direct = re.findall(
            r'require_if "\$\{\{ needs\.changes\.outputs\.(run_\w+) \}\}" '
            r'"[^"]+" "\$\{\{ needs\.([\w-]+)\.result \}\}"',
            workflow,
        )
        expected = {(g.flag, job) for g in GATES for job in g.jobs}
        self.assertEqual(set(direct), expected)
        self.assertEqual(len(direct), len(expected))
        for flag in PATH_FLAGS | PACKAGE_FLAGS:
            self.assertRegex(workflow, rf"(?m)^      {flag}: ")


if __name__ == "__main__":
    unittest.main()
