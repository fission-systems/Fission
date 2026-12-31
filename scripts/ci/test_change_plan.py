import contextlib
import io
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from change_plan import CLI_SMOKE, TEST_LANE, WASM, event_paths, plan

ROOT = Path(__file__).resolve().parents[2]


def fast_gate_job(name):
    """The text of one ci.yml job, comments left out."""
    text = (ROOT / ".github/workflows/ci.yml").read_text()
    body = re.split(r"^  (?=[a-z][a-z0-9-]*:$)", text.split("\njobs:\n", 1)[1], flags=re.M)
    return next(job for job in body if job.startswith(name + ":"))


def ci_files_named(text):
    """CI files a workflow's text names: local actions, workflows and scripts."""
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    refs = re.findall(r"\.github/(?:workflows|actions|scripts)/[\w./-]+|scripts/ci/[\w./-]+", code)
    paths = [ROOT / ref / "action.yml" if (ROOT / ref).is_dir() else ROOT / ref for ref in refs]
    return {path.relative_to(ROOT).as_posix() for path in paths if path.is_file()}


def ci_files_used(text):
    """`ci_files_named`, followed through the workflows and actions it names."""
    used = set()
    found = ci_files_named(text)
    while found - used:
        used |= found
        texts = [(ROOT / name).read_text() for name in used if name.endswith(".yml")]
        found = set().union(*map(ci_files_named, texts))
    return used


class ChangePlanTests(unittest.TestCase):
    def test_workflow_changes_run_lint_and_a_real_test_job(self):
        lane, jobs = plan([".github/workflows/ci.yml"], "pull_request")
        self.assertEqual(lane, "ci")
        self.assertTrue(jobs["run_actionlint"])
        self.assertTrue(jobs["run_tests"])
        self.assertTrue(jobs["run_cli_smoke"])
        self.assertTrue(jobs["run_wasm"])

    def test_a_ci_file_runs_only_the_rust_lanes_that_use_it(self):
        rust_lanes = ("run_tests", "run_cli_smoke", "run_wasm")
        for path, expected in {
            ".github/workflows/codeql.yml": (False, False, False),
            ".github/workflows/cd.yml": (False, False, False),
            ".github/actions/freshbench-scorer/action.yml": (False, False, False),
            ".github/workflows/reusable-run-tests.yml": (True, False, False),
            ".github/workflows/reusable-cli-smoke.yml": (False, True, False),
            ".github/scripts/check_decomp_output.py": (False, True, False),
            ".github/actions/setup-utils/action.yml": (True, True, False),
            ".github/actions/setup-sccache/probe.sh": (True, True, True),
            "scripts/ci/shared_debug_cli.py": (True, True, False),
            # xtask's tests compare preflight with every script here.
            "scripts/ci/freshbench_sweep.py": (True, False, False),
        }.items():
            for event in ("pull_request", "merge_group"):
                lane, jobs = plan([path], event)
                self.assertEqual(tuple(jobs[job] for job in rust_lanes), expected, (path, event))
                self.assertEqual(lane, "ci")
                self.assertTrue(jobs["run_actionlint"] and jobs["run_script_checks"], path)
        # A crate in the same change still decides for itself.
        jobs = plan([".github/workflows/codeql.yml", "crates/fission-loader/src/lib.rs"], "pull_request")[1]
        self.assertTrue(jobs["run_tests"] and jobs["run_wasm"])

    def test_lean_proofs_run_the_tools_that_read_them_not_the_workspace(self):
        # Lean itself runs in formal.yml. Script Checks' release tests and
        # xtask's tests load the Python under formal/.
        for path in ("formal/FissionFormal/PCode.lean", "formal/registry/check.py", "formal/registry/review.json"):
            for event in ("pull_request", "merge_group"):
                lane, jobs = plan([path], event)
                self.assertEqual(lane, "scripts", path)
                self.assertEqual({job for job, on in jobs.items() if on},
                                 {"run_script_checks", "run_pass_gate", "run_tests"}, path)
        self.assertFalse(any(plan(["formal/README.md"], "pull_request")[1].values()))
        # A crate in the same change still decides for itself.
        jobs = plan(["formal/FissionFormal/PCode.lean", "crates/fission-solver/src/lib.rs"], "pull_request")[1]
        self.assertTrue(jobs["run_lint"] and jobs["run_solver_diff"] and jobs["run_verify_gate"])

    def test_premerge_definitions_keep_the_tests_base_vs_head_waits_for(self):
        # ci.yml's base-vs-head needs test-linux to succeed; without
        # run_tests an edit to its own workflow would never run it.
        for path in (".github/workflows/reusable-base-head.yml", ".github/actions/setup-z3/action.yml"):
            self.assertTrue(plan([path], "pull_request")[1]["run_tests"], path)

    def test_the_lane_lists_name_every_ci_file_the_lanes_use(self):
        # A lane that starts using another action or script must list it, or a
        # change to that file would not run the lane.
        for job, listed in (("test-linux", TEST_LANE), ("cli-smoke-linux", CLI_SMOKE), ("wasm", WASM)):
            used = ci_files_used(fast_gate_job(job))
            self.assertTrue(used, job)
            self.assertEqual({path for path in used if not path.startswith(listed)}, set(), job)
        for path in {*TEST_LANE, *CLI_SMOKE, *WASM}:
            self.assertTrue((ROOT / path).exists(), path)

    def test_test_sources_run_no_lane_that_only_runs_a_built_binary(self):
        binary_lanes = ("run_wasm", "run_replay_checks", "run_loader_fixtures", "run_decomp_corpus",
                        "run_verify_gate", "run_single_binary", "run_release_cli")
        for path in ("crates/fission-pcode/tests/integration/main.rs", "crates/fission-loader/benches/throughput.rs",
                     "crates/fission-sleigh/tests/integration/x.rs", "crates/fission-cli/tests/integration/x.rs"):
            jobs = plan([path], "pull_request")[1]
            self.assertEqual([job for job in binary_lanes if jobs[job]], [], path)
            for job in ("run_tests", "run_lint", "run_pass_gate"):
                self.assertTrue(jobs[job], (path, job))
        # Data under tests/, examples and sources can reach other crates.
        for path in ("crates/fission-sleigh/tests/fixtures/x.rs", "crates/fission-sleigh/tests/x.bin",
                     "crates/fission-sleigh/examples/x.rs", "crates/fission-sleigh/src/tests/x.rs"):
            self.assertTrue(plan([path], "pull_request")[1]["run_verify_gate"], path)

    def test_test_sources_still_run_the_lanes_that_run_them(self):
        for path, job in (
            ("crates/fission-debug-native/tests/compatibility/macos_live.rs", "run_platform_debugger"),
            ("crates/fission-debug-native/src/linux/debugger.rs", "run_platform_debugger"),
            # The live suite debugs through this runner on Windows (ADR 0041).
            ("crates/fission-provider/src/session.rs", "run_platform_debugger"),
            ("crates/fission-solver/tests/differential.rs", "run_solver_diff"),
            ("crates/fission-emulator/tests/native_differential/main.rs", "run_native_diff"),
            ("crates/fission-sleigh/tests/integration/decode_differential/mod.rs", "run_decode_diff"),
        ):
            self.assertTrue(plan([path], "pull_request")[1][job], path)

    def test_wasm_module_builds_for_rust_changes_not_docs(self):
        self.assertTrue(plan(["crates/fission-loader/src/lib.rs"], "pull_request")[1]["run_wasm"])
        self.assertFalse(plan(["docs/CLI.md"], "pull_request")[1]["run_wasm"])

    def test_merge_candidate_selects_runtime_jobs(self):
        lane, jobs = plan(
            ["crates/fission-dynamic/src/lib.rs", "crates/fission-solver/src/solver.rs",
             "crates/fission-loader/src/loader/elf/mod.rs", "crates/fission-sleigh/src/lib.rs"],
            "merge_group",
        )
        self.assertEqual(lane, "rust")
        for job in ("run_platform_debugger", "run_solver_diff", "run_loader_fixtures", "run_decomp_corpus"):
            self.assertTrue(jobs[job], job)

    def test_release_packaging_changes_rehearse_the_package_build(self):
        # The container Dockerfile is built and smoked only by cd.yml's
        # rehearsal; a change to it alone must still run that rehearsal.
        for path in ("packaging/container/Dockerfile", "scripts/release/package.sh",
                     ".github/workflows/cd.yml", "install.sh"):
            _, jobs = plan([path], "pull_request")
            self.assertTrue(jobs["run_package_check"], path)
        for path in ("docs/DISTRIBUTION.md", "packaging/claude-plugin/skills/fission-cli/SKILL.md",
                     "packaging/nix/package.nix", ".github/workflows/release-downstream.yml",
                     ".github/workflows/release-tag.yml", "scripts/release/downstream.py",
                     "scripts/release/test_install_sh.py"):
            _, jobs = plan([path], "pull_request")
            self.assertFalse(jobs["run_package_check"], path)

    def test_the_rehearsal_runs_for_every_file_cd_yml_reads(self):
        # Follow cd.yml through the scripts it calls. A directory in it is a
        # sparse checkout, not a use.
        used, pending = set(), [ROOT / ".github/workflows/cd.yml"]
        while pending:
            path = pending.pop()
            if path in used:
                continue
            used.add(path)
            code = "\n".join(line for line in path.read_text().splitlines()
                             if not line.lstrip().startswith("#"))
            refs = [ROOT / ref for ref in
                    re.findall(r"(?:\.github|scripts|packaging)/[\w./-]+|\binstall\.sh\b", code)]
            refs += [path.parent / ref for ref in
                     re.findall(r'\$\(dirname "\$(?:0|\{BASH_SOURCE\[0\]\})"\)/([\w./-]+)', code)]
            if path.suffix == ".py":
                refs += [path.with_name(f"{name}.py") for name in
                         re.findall(r"^\s*(?:import|from) (\w+)", code, re.M)]
            refs = [ref / "action.yml" if (ref / "action.yml").is_file() else ref for ref in refs]
            pending += [ref.resolve() for ref in refs if ref.is_file()]
        names = sorted(path.relative_to(ROOT).as_posix() for path in used)
        self.assertGreater(len(names), 15, names)
        for expected in ("scripts/release/smoke_installed.sh", "scripts/release/check_identity.py",
                         ".github/scripts/check_decomp_output.py", ".github/fixtures/test_functions.c"):
            self.assertIn(expected, names)
        missed = [name for name in names if not plan([name], "pull_request")[1]["run_package_check"]]
        self.assertEqual(missed, [])

    def test_resource_changes_run_the_single_binary_gate(self):
        for path in ("crates/fission-resources/data/ghidra-data/MANIFEST.sha256.json",
                     "crates/fission-core/src/core/resource_roots.rs",
                     "crates/fission-core/src/core/resources/mod.rs",
                     "crates/fission-core/src/architecture.rs",
                     "crates/fission-core/src/core/ghidra_no_return.rs",
                     "crates/fission-loader/src/loader/mod.rs",
                     "crates/fission-sleigh/specs/compiled.sha256",
                     "scripts/release/smoke_single_binary.sh"):
            _, jobs = plan([path], "pull_request")
            self.assertTrue(jobs["run_single_binary"], path)
            self.assertTrue(jobs["run_release_cli"], path)
        self.assertFalse(plan(["crates/fission-dynamic/src/lib.rs"], "pull_request")[1]["run_single_binary"])
        self.assertFalse(plan(["crates/fission-resources/build.rs"], "push")[1]["run_single_binary"])

    def test_premerge_definition_changes_run_every_premerge_lane(self):
        lanes = ("run_platform_debugger", "run_solver_diff", "run_loader_fixtures", "run_decomp_corpus",
                 "run_verify_gate", "run_single_binary", "run_release_cli")
        for path in (".github/workflows/reusable-premerge.yml", "scripts/ci/decompiler_smoke.py",
                     "scripts/macos/sign-debugger.sh"):
            _, jobs = plan([path], "pull_request")
            for job in lanes:
                self.assertTrue(jobs[job], (path, job))
        # After merge there is nothing left to gate.
        _, jobs = plan([".github/workflows/reusable-premerge.yml"], "push")
        for job in lanes:
            self.assertFalse(jobs[job], job)

    def test_lift_and_interpreter_changes_run_the_native_differential(self):
        for path in ("crates/fission-sleigh/src/runtime/lift.rs",
                     "crates/fission-sleigh/specs/languages/AARCH64/AARCH64instructions.sinc",
                     "crates/fission-emulator/src/pcode/eval.rs",
                     "crates/fission-emulator/src/interp.rs",
                     "crates/fission-emulator/src/arch/vector.rs",
                     "crates/fission-emulator/src/arch/vector/x86.rs",
                     "crates/fission-emulator/src/float_ops.rs",
                     "crates/fission-emulator/src/softfloat.rs",
                     "crates/fission-emulator/src/block.rs",
                     "crates/fission-emulator/tests/native_differential/baseline.txt",
                     ".github/workflows/native-differential.yml",
                     ".github/workflows/reusable-premerge.yml"):
            self.assertTrue(plan([path], "pull_request")[1]["run_native_diff"], path)
            self.assertTrue(plan([path], "merge_group")[1]["run_native_diff"], path)
            self.assertFalse(plan([path], "push")[1]["run_native_diff"], path)
        for path in ("crates/fission-emulator/src/os/linux/mod.rs", "crates/fission-pcode/src/lib.rs"):
            self.assertFalse(plan([path], "pull_request")[1]["run_native_diff"], path)

    def test_decoder_changes_run_the_decode_differential(self):
        for path in ("crates/fission-sleigh/src/runtime/decode.rs",
                     "crates/fission-sleigh/specs/languages/x86/ia.sinc",
                     "crates/fission-sleigh/tests/integration/decode_differential/baseline.txt",
                     ".github/actions/setup-decode-oracles/action.yml",
                     ".github/workflows/decode-differential.yml",
                     ".github/workflows/reusable-premerge.yml"):
            self.assertTrue(plan([path], "pull_request")[1]["run_decode_diff"], path)
            self.assertTrue(plan([path], "merge_group")[1]["run_decode_diff"], path)
            self.assertFalse(plan([path], "push")[1]["run_decode_diff"], path)
        for path in ("crates/fission-emulator/src/interp.rs", "crates/fission-pcode/src/lib.rs"):
            self.assertFalse(plan([path], "pull_request")[1]["run_decode_diff"], path)

    def test_table_and_decoder_changes_run_the_template_proof(self):
        for path in ("crates/fission-compiler/src/backend/native/tables/riscv64.rs",
                     "crates/fission-sleigh/specs/languages/RISCV/riscv.rv64i.sinc",
                     "crates/fission-slacomp/src/lib.rs",
                     ".github/actions/setup-decode-oracles/action.yml",
                     ".config/nextest.toml",
                     ".github/workflows/ci.yml"):
            self.assertTrue(plan([path], "pull_request")[1]["run_template_proof"], path)
            self.assertTrue(plan([path], "merge_group")[1]["run_template_proof"], path)
            self.assertFalse(plan([path], "push")[1]["run_template_proof"], path)
        for path in ("docs/README.md", "crates/fission-compiler/src/lib.rs", "crates/fission-pcode/src/lib.rs"):
            self.assertFalse(plan([path], "pull_request")[1]["run_template_proof"], path)

    def test_lift_and_interpreter_changes_run_the_qemu_differential(self):
        for path in ("crates/fission-sleigh/specs/languages/RISCV/riscv.rv64gc.sinc",
                     "crates/fission-emulator/src/interp.rs",
                     "crates/fission-emulator/tests/integration/qemu_differential/baseline.txt",
                     ".github/actions/setup-qemu-user/action.yml",
                     ".github/workflows/reusable-premerge.yml"):
            self.assertTrue(plan([path], "pull_request")[1]["run_qemu_diff"], path)
            self.assertTrue(plan([path], "merge_group")[1]["run_qemu_diff"], path)
            self.assertFalse(plan([path], "push")[1]["run_qemu_diff"], path)
        for path in ("crates/fission-emulator/src/os/linux/mod.rs", "crates/fission-pcode/src/lib.rs"):
            self.assertFalse(plan([path], "pull_request")[1]["run_qemu_diff"], path)

    def test_verify_gate_runs_before_merge_for_what_verify_exercises(self):
        for path in ("crates/fission-pcode/src/lib.rs", "crates/fission-dir/src/lib.rs",
                     "crates/fission-emulator/src/os/linux/mod.rs", "crates/fission-solver/src/lib.rs",
                     "crates/fission-cli/src/main.rs", ".github/verify-gate/baseline.txt",
                     ".github/verify-gate/manifest.txt", "scripts/ci/verify_gate.py",
                     ".github/actions/setup-z3/action.yml", "Cargo.lock"):
            for event in ("pull_request", "merge_group"):
                jobs = plan([path], event)[1]
                self.assertTrue(jobs["run_verify_gate"], (path, event))
                self.assertTrue(jobs["run_release_cli"], (path, event))
            self.assertFalse(plan([path], "push")[1]["run_verify_gate"], path)
        for path in ("crates/fission-dynamic/src/lib.rs", "docs/index.md", "scripts/quality/x.py"):
            self.assertFalse(plan([path], "pull_request")[1]["run_verify_gate"], path)

    def test_the_shared_cli_is_built_for_every_consumer_and_on_main_rust_pushes(self):
        for path in ("crates/fission-loader/src/lib.rs", "crates/fission-sleigh/src/lib.rs",
                     "crates/fission-dir/src/lib.rs"):
            jobs = plan([path], "pull_request")[1]
            consumers = jobs["run_loader_fixtures"] or jobs["run_decomp_corpus"] or jobs["run_verify_gate"]
            self.assertTrue(consumers, path)
            self.assertTrue(jobs["run_release_cli"], path)
        # Main: only to save the Rust cache pull requests restore.
        self.assertTrue(plan(["crates/fission-pcode/src/lib.rs"], "push")[1]["run_release_cli"])
        self.assertFalse(plan(["docs/index.md"], "push")[1]["run_release_cli"])
        self.assertFalse(plan(["crates/fission-dynamic/src/lib.rs"], "pull_request")[1]["run_release_cli"])

    def test_sweep_changes_run_the_sweep_smoke_before_merge(self):
        for path in (".github/workflows/freshbench-sweep.yml", "scripts/ci/freshbench_sweep.py",
                     "scripts/ci/freshbench_sweep_costs.json", "scripts/ci/freshbench_tracks.py",
                     "scripts/ci/freshbench_corpus.py"):
            self.assertTrue(plan([path], "pull_request")[1]["run_sweep_smoke"], path)
            self.assertTrue(plan([path], "merge_group")[1]["run_sweep_smoke"], path)
            self.assertFalse(plan([path], "push")[1]["run_sweep_smoke"], path)
        self.assertFalse(plan(["crates/fission-pcode/src/lib.rs"], "pull_request")[1]["run_sweep_smoke"])

    def test_sccache_setup_changes_run_the_outage_fallback_self_test(self):
        for path in (".github/actions/setup-sccache/action.yml", ".github/actions/setup-sccache/probe.sh",
                     ".github/workflows/ci.yml"):
            for event in ("pull_request", "merge_group", "push"):
                self.assertTrue(plan([path], event)[1]["run_sccache_fallback"], (path, event))
        self.assertTrue(plan([], "workflow_dispatch")[1]["run_sccache_fallback"])
        self.assertFalse(plan(["crates/fission-pcode/src/lib.rs"], "pull_request")[1]["run_sccache_fallback"])
        self.assertFalse(plan([".github/workflows/fuzz.yml"], "pull_request")[1]["run_sccache_fallback"])

    def test_advisories_gate_a_pr_only_when_it_changes_dependencies(self):
        for path in ("Cargo.lock", "Cargo.toml", "crates/fission-cli/Cargo.toml",
                     "deny.toml", ".cargo/audit.toml", ".cargo/config.toml"):
            for event in ("pull_request", "merge_group"):
                _, jobs = plan([path], event)
                self.assertTrue(jobs["run_security"], (path, event))
                self.assertTrue(jobs["run_advisories"], (path, event))
        # Ordinary code changes still run bans/licenses/sources, not advisories:
        # 113 of 137 failed PR runs in 30 days were one advisory published the
        # day 105 PRs were open.
        _, jobs = plan(["crates/fission-loader/src/lib.rs"], "pull_request")
        self.assertTrue(jobs["run_security"])
        self.assertFalse(jobs["run_advisories"])

    def test_every_push_to_main_compiles_the_workspace(self):
        # Two green PRs broke main's build; the next push changed only docs.
        self.assertTrue(plan(["docs/CLI.md"], "push")[1]["run_lint"])
        self.assertFalse(plan(["docs/CLI.md"], "pull_request")[1]["run_lint"])

    def test_the_feature_check_runs_when_only_its_script_changes(self):
        lint = ".github/workflows/reusable-lint-format.yml"
        script = "scripts/check/feature_unification.py"
        self.assertIn(f"run: python3 {script}\n", (ROOT / lint).read_text())
        for event in ("pull_request", "merge_group"):
            self.assertTrue(plan([script], event)[1]["run_lint"])
            self.assertFalse(plan(["scripts/check/doc_drift.py"], event)[1]["run_lint"])

    def test_docs_do_not_select_runtime_jobs(self):
        for path in ("docs/CLI.md", "mkdocs.yml"):
            lane, jobs = plan([path], "pull_request")
            self.assertEqual(lane, "docs")
            self.assertEqual({name for name, enabled in jobs.items() if enabled}, {"run_doc_checks"})

    def test_cli_contract_and_replay_gates_are_selected_for_their_owners(self):
        self.assertTrue(plan(["crates/fission-cli/src/cli/contract/schema.rs"], "merge_group")[1]["run_doc_checks"])
        self.assertTrue(plan(["crates/fission-dir/src/eval.rs"], "pull_request")[1]["run_replay_checks"])
        self.assertFalse(plan(["docs/CLI.md"], "merge_group")[1]["run_replay_checks"])

    def test_sleigh_patch_series_is_replayed_for_spec_and_script_edits(self):
        for path in ("crates/fission-sleigh/specs/languages/x86/ia.sinc", "scripts/sleigh/patches.toml"):
            self.assertTrue(plan([path], "pull_request")[1]["run_sleigh_series"], path)
        self.assertFalse(plan(["crates/fission-cli/src/main.rs"], "pull_request")[1]["run_sleigh_series"])
        self.assertFalse(plan(["docs/CLI.md"], "merge_group")[1]["run_sleigh_series"])

    def test_sentry_selected_for_telemetry_not_for_other_cli_source(self):
        for path in ("crates/fission-cli/src/telemetry.rs", "crates/fission-core/src/core/logging.rs",
                     "crates/fission-cli/Cargo.toml", "Cargo.lock", ".cargo/config.toml",
                     "scripts/ci/feature_suite.sh"):
            for event in ("pull_request", "merge_group", "push"):
                jobs = plan([path], event)[1]
                self.assertTrue(jobs["run_sentry_tests"] and jobs["run_tests"], (path, event))
        for path in ("crates/fission-cli/src/cli/oneshot/decomp.rs", "crates/fission-pcode/src/lib.rs",
                     "crates/fission-core/src/lib.rs", "docs/CLI.md"):
            self.assertFalse(plan([path], "pull_request")[1]["run_sentry_tests"], path)
        # A manual run asks for every suite, and so for the job it runs in.
        jobs = plan(["docs/CLI.md"], "workflow_dispatch")[1]
        self.assertTrue(jobs["run_sentry_tests"] and jobs["run_tests"])

    def test_stacked_pr_merge_group_and_rename_use_event_shas(self):
        with tempfile.TemporaryDirectory() as temp:
            prior = Path.cwd()
            try:
                os.chdir(temp)
                self.git("init", "-q")
                self.git("config", "user.name", "Test")
                self.git("config", "user.email", "test@example.invalid")
                Path("old.txt").touch()
                self.git("add", "old.txt")
                self.git("commit", "-qm", "stack parent")
                base = self.git("rev-parse", "HEAD")
                self.git("mv", "old.txt", "new.txt")
                self.git("commit", "-qm", "stack child")
                head = self.git("rev-parse", "HEAD")
                expected = {"old.txt", "new.txt"}
                self.assertEqual(
                    set(event_paths("pull_request", {"pull_request": {
                        "base": {"sha": base}, "head": {"sha": head},
                    }}, head)), expected,
                )
                self.assertEqual(
                    set(event_paths("merge_group", {"merge_group": {
                        "base_sha": base, "head_sha": head,
                    }}, head)), expected,
                )
                with self.assertRaises(ValueError):
                    event_paths("merge_group", {"merge_group": {
                        "base_sha": base, "head_sha": base,
                    }}, head)
            finally:
                os.chdir(prior)

    def test_a_retargeted_pr_with_a_stale_merge_ref_is_still_classified(self):
        # GitHub fires `edited` for a base change before it recomputes the
        # merge ref, so the checkout is the merge with the *old* base and the
        # new base is not among its ancestors.
        with tempfile.TemporaryDirectory() as temp:
            prior = Path.cwd()
            try:
                os.chdir(temp)
                self.git("init", "-q")
                self.git("config", "user.name", "Test")
                self.git("config", "user.email", "test@example.invalid")
                Path("root.txt").touch()
                self.git("add", "root.txt")
                self.git("commit", "-qm", "root")
                root = self.git("rev-parse", "HEAD")
                self.git("checkout", "-qb", "old-base")
                Path("old.txt").touch()
                self.git("add", "old.txt")
                self.git("commit", "-qm", "old base")
                self.git("checkout", "-qb", "feature")
                Path("feature.txt").touch()
                self.git("add", "feature.txt")
                self.git("commit", "-qm", "feature")
                head = self.git("rev-parse", "HEAD")
                stale_merge = head  # the merge ref still built on old-base
                self.git("checkout", "-q", root)
                Path("new.txt").touch()
                self.git("add", "new.txt")
                self.git("commit", "-qm", "new base (main moved)")
                new_base = self.git("rev-parse", "HEAD")
                self.git("checkout", "-q", stale_merge)
                payload = {"pull_request": {"base": {"sha": new_base}, "head": {"sha": head}}}
                with contextlib.redirect_stderr(io.StringIO()) as err:
                    paths = event_paths("pull_request", payload, stale_merge)
                self.assertIn("feature.txt", paths)
                self.assertIn("Stale merge ref", err.getvalue())
            finally:
                os.chdir(prior)

    @staticmethod
    def git(*args):
        return subprocess.check_output(["git", *args], text=True).strip()


if __name__ == "__main__":
    unittest.main()
