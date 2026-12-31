"""Resolve an Actions event into the required CI jobs for its checked-out commit."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

from gate_registry import path_flags, resolve

SHA = re.compile(r"[0-9a-f]{40}")
TEST_SOURCE = re.compile(r"crates/[^/]+/(?:tests|benches)/.+\.rs")
SHARED = {"Cargo.toml", "Cargo.lock", "rust-toolchain", "rust-toolchain.toml"}
DECOMPILER = (
    "crates/fission-pcode", "crates/fission-midend-", "crates/fission-sleigh/",
    "crates/fission-decompiler/", "crates/fission-cspec/",
    "scripts/quality/",
)
DEBUGGER = (
    "crates/fission-dynamic/", "crates/fission-debug-native/", "crates/fission-provider/",
    "crates/fission-loader/src/loader/elf/",
    "crates/fission-cli/src/cli/args/debug", "crates/fission-cli/src/cli/oneshot/debug",
    "crates/fission-cli/tests/debug_", "crates/fission-cli/tests/integration/debug_",
    "scripts/macos/",
)
# What the package rehearsal (cd.yml) reads: the workflow, the action, fixture
# and scripts its jobs use, install.sh and the container image.
# test_change_plan.py follows cd.yml and fails on a file this list misses.
RELEASE = (
    ".github/workflows/cd.yml", ".github/actions/setup-utils/", ".github/fixtures/test_functions.c",
    ".github/scripts/check_debug_session.py", ".github/scripts/check_decomp_output.py",
    ".github/scripts/pick_pe_smoke_decomp_addr.py", "install.sh", "packaging/container/",
    "scripts/release/build_linux_packages.sh", "scripts/release/build_mcpb.py",
    "scripts/release/check_identity.py", "scripts/release/container_context.sh",
    "scripts/release/package.sh", "scripts/release/render_aur_pkgbuild.py",
    "scripts/release/render_homebrew_formula.py", "scripts/release/render_windows_manifests.py",
    "scripts/release/smoke_aur_in_container.sh", "scripts/release/smoke_installed.sh",
    "scripts/release/smoke_package.sh", "scripts/release/smoke_single_binary.sh",
)
# What decides whether fission_cli runs alone (ADR 0022): the compiled-in
# resources, how they resolve, and the gate itself.
SINGLE_BINARY = (
    # fission-sleigh/ covers the embedded spec source, crates/fission-sleigh/specs.
    "crates/fission-resources/", "crates/fission-sleigh/", "crates/fission-loader/",
    "crates/fission-core/src/core/resource", "crates/fission-core/src/core/path_config",
    "crates/fission-core/src/core/ghidra_no_return.rs", "crates/fission-core/src/architecture.rs",
    "crates/fission-cli/", "utils/", "scripts/release/smoke_single_binary.sh",
)
METADATA = {"deny.toml", "licenserc.yaml", ".github/dependabot.yml", ".github/licenserc.yaml"}
# Files outside crates/ that a crate reads; an entry ending in "/" names a
# directory. Compiled in (`include_str!`), so its dependents rebuild too:
COMPILED_IN = {
    "NOTICE": "fission-cli", "LICENSE": "fission-cli", "docs/schemas/": "fission-cli",
    "fission.toml": "fission-core",
}
# Read only by the crate's tests:
TEST_INPUTS = {".claude-plugin/": "fission-cli", "packaging/claude-plugin/": "fission-cli"}
# Root files and packaging that no crate's build or tests read. An unlisted
# file outside the known directories still selects the whole workspace
# (.gitattributes and .config/ stay unlisted: they change what a build sees).
NOT_BUILD = (
    ".git-blame-ignore-revs", ".gitignore", "CITATION.cff", "deny.toml", "flake.lock", "flake.nix",
    "glama.json", "install.sh", "mkdocs.yml", "orca.yaml", "packaging/container/", "packaging/nix/",
)
# Files that change which advisories apply. Anything else leaves the advisory
# answer to the advisory database, which Heavy checks nightly.
DEPENDENCY_SET = {
    "Cargo.lock", "deny.toml", ".cargo/audit.toml", ".cargo/config", ".cargo/config.toml",
}
# The pre-merge lanes' own definitions. A change here is tested by running every
# lane it defines, not only by linting it: a lane nobody has seen run is unproven.
PREMERGE = (
    ".github/workflows/reusable-premerge.yml", "scripts/ci/decompiler_smoke.py",
    "scripts/macos/", ".github/fixtures/",
    ".github/workflows/reusable-base-head.yml", "scripts/ci/output_diff.py",
    "scripts/ci/speed_compare.py", "scripts/ci/base_sha.py",
    ".github/verify-gate/", "scripts/ci/verify_gate.py", ".github/actions/setup-z3/",
)
# What the native single-instruction differential checks: the SLEIGH lift
# (runtime and specs) and the p-code interpreter that executes it, with what
# the interpreter calls into -- the userop answers under `arch/` (vector ones
# included, a file or a directory), the float helpers, and the block
# flattening (relative-branch remapping) it runs over.
NATIVE_DIFF = (
    "crates/fission-sleigh/", "crates/fission-emulator/src/pcode",
    "crates/fission-emulator/src/interp.rs", "crates/fission-emulator/src/arch/",
    "crates/fission-emulator/src/float_ops.rs", "crates/fission-emulator/src/softfloat.rs",
    "crates/fission-emulator/src/block.rs",
    "crates/fission-emulator/tests/native_differential/",
    ".github/workflows/native-differential.yml",
)
# What the decode differential checks: the SLEIGH decoder (runtime and specs;
# the test lives under crates/fission-sleigh/tests/), the oracles' install and
# the nightly run's definition.
DECODE_DIFF = (
    "crates/fission-sleigh/", ".github/actions/setup-decode-oracles/",
    ".github/workflows/decode-differential.yml",
)
# What the instruction-template proof reads: the SLEIGH decoder, the encoder's
# search and the specs, the compiler that builds the specs, the native
# backend's forms and tables, the pinned assembler they are compared with and
# the proof's own definition.
TEMPLATE_PROOF = (
    "crates/fission-sleigh/", "crates/fission-slacomp/",
    "crates/fission-compiler/src/backend/native/", ".github/actions/setup-decode-oracles/",
    ".config/nextest.toml", ".github/workflows/ci.yml",
)
# What the QEMU differential checks: the SLEIGH lift and the p-code interpreter,
# like the native differential, on ISAs no runner executes.
QEMU_DIFF = NATIVE_DIFF[:-2] + (
    "crates/fission-emulator/tests/integration/qemu_differential/",
    ".github/actions/setup-decode-oracles/", ".github/actions/setup-qemu-user/",
)
# What `fission_cli verify` exercises on the gate's fixtures: the decompiler
# that produced the code, the loader and static facts it starts from, the
# PreHIR/HIR evaluators and harness (fission-dir), the emulator that runs the
# machine code, the solver of the symbolic tier and the CLI around them.
# (DECOMPILER's benchmark scripts and configs do not change its results.)
VERIFY = tuple(path for path in DECOMPILER if path.startswith(("crates/", "utils/"))) + (
    "crates/fission-dir/", "crates/fission-emulator/", "crates/fission-solver/",
    "crates/fission-static/", "crates/fission-loader/", "crates/fission-core/",
    "crates/fission-cli/",
)

# The nightly full-corpus sweep cannot run on a PR; one binary through the same
# jobs proves the download, decompile and scoring path still works.
SWEEP = (
    ".github/workflows/freshbench-sweep.yml", ".github/workflows/reusable-freshbench-sweep.yml",
    "scripts/ci/freshbench_sweep.py", "scripts/ci/freshbench_sweep_costs.json",
    "scripts/ci/freshbench_tracks.py", "scripts/ci/freshbench_corpus.py",
)

# The sccache fallback self-test: an unreachable cache service must leave the
# build uncached and green (ADR 0016, rule 1). It runs when the setup it tests,
# or the job that tests it, changes.
SCCACHE_FALLBACK = (".github/actions/setup-sccache/", ".github/workflows/ci.yml")

# What xtask/src/preflight.rs mirrors: the Fast Gate workflows it reads and
# the scripts its checks invoke. xtask's tests fail when one drifts.
PREFLIGHT_MIRRORS = (
    ".github/workflows/ci.yml", ".github/workflows/reusable-lint-format.yml",
    ".github/workflows/reusable-run-tests.yml", "scripts/ci/",
)
# The CI files each Rust lane is made of: a change to one runs that lane, a
# change to any other CI file does not. test_change_plan.py follows ci.yml and
# fails when a lane uses a file its list does not name.
TEST_LANE = (
    ".github/workflows/ci.yml", ".github/workflows/reusable-run-tests.yml",
    ".github/actions/setup-utils/", ".github/actions/setup-sccache/",
    "scripts/ci/test_crates.sh", "scripts/ci/feature_suite.sh",
    "scripts/ci/change_plan.py", "scripts/ci/select_affected_crates.py",
    "scripts/ci/gate_registry.py", "scripts/ci/split_packages.py",
)
CLI_SMOKE = (
    ".github/workflows/ci.yml", ".github/workflows/reusable-cli-smoke.yml",
    ".github/actions/setup-utils/", ".github/actions/setup-sccache/",
    ".github/actions/install-mingw/", ".github/scripts/",
    ".github/actions/download-shared-debug-cli/", "scripts/ci/shared_debug_cli.py",
)
WASM = (".github/workflows/ci.yml", ".github/actions/setup-sccache/")
# What the Sentry telemetry tests depend on: the telemetry module, every file
# with `cfg(feature = "sentry")` (test_gate_inputs.py finds them), the manifests
# and lock that pick the Sentry SDK, the fission-core logging hook the module
# installs, the compiler flags in .cargo/ (the tests assert source locations),
# and the suite's own command. CI Heavy runs them nightly.
SENTRY = tuple(sorted(SHARED)) + (
    ".cargo/",
    "crates/fission-cli/Cargo.toml", "crates/fission-cli/src/telemetry",
    "crates/fission-cli/src/lib.rs", "crates/fission-cli/src/bin/fission_cli.rs",
    "crates/fission-cli/src/cli/contract/capabilities.rs",
    "crates/fission-core/src/core/logging.rs", "scripts/ci/feature_suite.sh",
)


# Checks only the lint job runs, outside the paths that select it.
LINT_CHECKS = ("scripts/check/feature_unification.py",)
DOC_CHECKS = (
    "docs/", "scripts/ci/check_docs.py", "scripts/ci/check_contract_schemas.py",
    "scripts/ci/doc-check-requirements.txt", "crates/fission-cli/", ".github/workflows/ci.yml",
)
# The SLEIGH spec patch series (scripts/sleigh/patch_series.py replay) must still rebuild the
# checked-in specs from the pristine snapshot.
SLEIGH_SERIES = ("crates/fission-sleigh/specs/", "scripts/sleigh/", ".github/workflows/ci.yml")
DOC_ROOT = {"README.md", "CONTRIBUTING.md", "mkdocs.yml"}
REPLAY_CHECKS = (
    "crates/fission-dir/", "crates/fission-emulator/", "scripts/test/replay_fixture.py",
    ".github/workflows/ci.yml",
    "crates/fission-pcode", "crates/fission-midend-", "crates/fission-sleigh/",
    "crates/fission-decompiler/", "crates/fission-cspec/",
)


def is_test_source(path: str) -> bool:
    """Rust source only its own crate's test or bench targets compile.

    Not fixtures or examples: other crates' tests read those.
    """
    return bool(TEST_SOURCE.fullmatch(path)) and "/fixtures/" not in path


def is_xtask_input(path: str) -> bool:
    """Read by xtask's tests: what preflight mirrors, and the Lean proofs'
    tools, which `cargo xtask formal` loads. No other crate's tests read
    `formal/`, except fission-dir's ignored ones that formal.yml runs.
    """
    return path.startswith(PREFLIGHT_MIRRORS + ("formal/",)) and not path.endswith(".md")


def listed(path: str, entries) -> str | None:
    """The entry that names `path`: the file itself, or a directory over it."""
    return next((e for e in entries if path == e or e.endswith("/") and path.startswith(e)), None)


def git(*args: str) -> bytes:
    return subprocess.check_output(["git", *args])


def revision(value: str) -> str:
    if not SHA.fullmatch(value) or value == "0" * 40:
        raise ValueError(f"Expected a commit SHA, got {value!r}")
    return git("rev-parse", "--verify", f"{value}^{{commit}}").decode().strip()


def is_ancestor(commit: str, descendant: str) -> bool:
    return subprocess.run(["git", "merge-base", "--is-ancestor", commit, descendant]).returncode == 0


def event_paths(event: str, payload: dict, checkout: str) -> list[str]:
    checkout = revision(checkout)
    if git("rev-parse", "HEAD").decode().strip() != checkout:
        raise ValueError("checkout does not match GITHUB_SHA")
    if event == "workflow_dispatch":
        return ["Cargo.toml"]
    if event == "pull_request":
        pr = payload["pull_request"]
        base = revision(pr["base"]["sha"])
        head = revision(pr["head"]["sha"])
        # Actions runs the PR merge result. Classify branch changes against
        # the event's base, including when that base is another PR.
        git("merge-base", "--is-ancestor", head, checkout)
        if not is_ancestor(base, checkout):
            # (Fast Gate no longer listens to `edited`; this still holds for a
            # push that lands right after a retarget.) Retargeting fires `edited` before GitHub recomputes the
            # merge ref, so the checkout can still be the merge with the old
            # base. The changed paths below come from base and head alone, so
            # the plan is still right; the merge queue tests the new base.
            print(
                f"::warning title=Stale merge ref::checkout {checkout[:12]} does not contain "
                f"base {base[:12]} yet; classifying {base[:12]}...{head[:12]}",
                file=sys.stderr,  # stdout is the step's $GITHUB_OUTPUT
            )
        base = git("merge-base", base, head).decode().strip()
    elif event == "merge_group":
        group = payload["merge_group"]
        base = revision(group["base_sha"])
        head = revision(group["head_sha"])
        if head != checkout:
            raise ValueError("merge-group head does not match checkout")
        git("merge-base", "--is-ancestor", base, head)
    elif event == "push":
        if payload["before"] == "0" * 40:
            return ["Cargo.toml"]
        base = revision(payload["before"])
        head = revision(payload["after"])
        if head != checkout:
            raise ValueError("push head does not match checkout")
    else:
        raise ValueError(f"Unexpected event {event!r}")
    # Treat renames as a removal and an addition, so both owners are tested.
    paths = git("diff", "--name-only", "--no-renames", "-z", base, head)
    names = [os.fsdecode(path) for path in paths.split(b"\0") if path]
    if any(not name.isprintable() or name != name.strip() for name in names):
        return ["Cargo.toml"]
    return names or ["Cargo.toml"]


def classify_facts(paths: list[str], event: str) -> tuple[str, dict[str, bool]]:
    # Cargo.lock can already contain a dependency newly enabled by a manifest.
    dependency_change = any(
        path in DEPENDENCY_SET or path.rsplit("/", 1)[-1] == "Cargo.toml" for path in paths
    )
    rust = False
    built_rust = False  # Rust-lane paths other than test sources
    scripts = False
    workflows = False
    security = False
    for path in paths:
        if path in DOC_ROOT:
            continue
        if path in METADATA:
            security = True
        elif listed(path, COMPILED_IN):
            rust = built_rust = True
        elif listed(path, TEST_INPUTS):
            rust = True
        elif path == "install.sh":
            scripts = True  # scripts/release/test_install_sh.py runs it
        elif listed(path, NOT_BUILD):
            continue
        elif path.startswith((".github/workflows/", ".github/actions/", ".github/scripts/", ".github/actionlint.", "scripts/ci/")):
            workflows = True
        elif path.startswith("scripts/") or path.startswith("formal/") and not path.endswith(".md"):
            scripts = True
        elif path.startswith(("crates/", "utils/", ".cargo/")) or path in SHARED:
            rust = True
            built_rust |= not is_test_source(path)
        elif not path.startswith(("docs/", "wiki/", ".github/ISSUE_TEMPLATE/")) and not path.endswith(".md"):
            rust = built_rust = True
    lane = "rust" if rust else "ci" if workflows or security else "scripts" if scripts else "docs"
    full = any(path in SHARED or path.startswith(".cargo/") for path in paths)
    before_merge = event in {"pull_request", "merge_group"}
    lanes = before_merge and any(path.startswith(PREMERGE) for path in paths)
    # What can change a built program. The lanes below that only run one skip
    # a change to test sources; those that run a crate's tests look at `paths`.
    built = [path for path in paths if not is_test_source(path)]
    native = full or lanes or any(path.startswith(DEBUGGER) for path in paths)
    decomp_corpus = lanes or before_merge and (full or any(path.startswith(DECOMPILER) for path in built))
    loader_fixtures = lanes or before_merge and (full or any(path.startswith("crates/fission-loader/") for path in built))
    verify_gate = lanes or before_merge and (full or any(path.startswith(VERIFY) for path in built))
    single_binary = lanes or before_merge and (full or any(path.startswith(SINGLE_BINARY) for path in built))
    return lane, {
        "dispatch": event == "workflow_dispatch",
        "push": event == "push",
        "docs_match": any(path in DOC_ROOT or path.startswith(DOC_CHECKS) for path in paths),
        "replay_match": any(path.startswith(REPLAY_CHECKS) for path in built),
        "sleigh_series_match": any(path.startswith(SLEIGH_SERIES) for path in paths),
        "lint_match": any(path in LINT_CHECKS for path in paths),
        "rust": rust,
        "built_rust": built_rust,
        "test_lane_match": any(path.startswith(TEST_LANE) or is_xtask_input(path) for path in paths),
        "cli_smoke_match": any(path.startswith(CLI_SMOKE) for path in paths),
        "wasm_match": any(path.startswith(WASM) for path in paths),
        "sentry_match": any(path.startswith(SENTRY) for path in paths),
        "security": security,
        "dependency_change": dependency_change,
        "non_docs": lane != "docs",
        "workflows": workflows,
        "scripts": scripts,
        "native": native,
        "before_merge": before_merge,
        "after_merge_or_dispatch": not before_merge,
        "premerge_definition": lanes,
        "full": full,
        "solver_match": any(path.startswith("crates/fission-solver/") for path in paths),
        "native_diff_match": any(path.startswith(NATIVE_DIFF) for path in paths),
        "decode_diff_match": any(path.startswith(DECODE_DIFF) for path in paths),
        "qemu_diff_match": any(path.startswith(QEMU_DIFF) for path in paths),
        "template_proof_match": any(path.startswith(TEMPLATE_PROOF) for path in paths),
        "loader_fixtures": loader_fixtures,
        "decomp_corpus": decomp_corpus,
        "verify_gate": verify_gate,
        "single_binary": single_binary,
        "release_match": any(path.startswith(RELEASE) for path in paths),
        "sweep_match": any(path.startswith(SWEEP) for path in paths),
        "sccache_match": any(path.startswith(SCCACHE_FALLBACK) for path in paths),
    }


def plan(paths: list[str], event: str) -> tuple[str, dict[str, bool]]:
    """Retain the existing path-only output contract for CI and preflight."""
    lane, facts = classify_facts(paths, event)
    return lane, path_flags(facts)


def explain(paths: list[str], event: str, metadata: dict | None = None,
            root: Path | None = None) -> dict:
    from select_affected_crates import ROOT, affected_packages, test_partitions

    paths = paths or ["Cargo.toml"]
    lane, facts = classify_facts(paths, event)
    selected = path_flags(facts)
    packages = affected_packages(paths, metadata, root or ROOT) if selected["run_tests"] else set()
    return {
        "event": event,
        "lane": lane,
        "changed_paths": sorted(set(paths)),
        "test_partitions": test_partitions(packages) if selected["run_tests"] else None,
        **resolve(facts, packages),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--paths", type=Path, help="CI: write the event's changed paths here")
    group.add_argument(
        "--classify", type=Path,
        help="Local (cargo xtask preflight): plan for the changed paths listed in this file",
    )
    parser.add_argument("--event", default="pull_request", help="event to plan for with --classify")
    parser.add_argument("--explain", action="store_true", help="JSON gate and package selection with --classify")
    args = parser.parse_args()
    if args.explain and args.classify is None:
        parser.error("--explain requires --classify")
    if args.classify is not None:
        paths = [line for line in args.classify.read_text().splitlines() if line]
        if args.explain:
            print(json.dumps(explain(paths, args.event), indent=2, sort_keys=True))
            return
        lane, jobs = plan(paths or ["Cargo.toml"], args.event)
        print(f"lane={lane}")
        for name, enabled in jobs.items():
            print(f"{name}={str(enabled).lower()}")
        return
    event = os.environ["GITHUB_EVENT_NAME"]
    payload = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text())
    paths = event_paths(event, payload, os.environ["GITHUB_SHA"])
    args.paths.write_text("\n".join(paths) + "\n")
    lane, jobs = plan(paths, event)
    print(f"lane={lane}")
    for name, enabled in jobs.items():
        print(f"{name}={str(enabled).lower()}")


if __name__ == "__main__":
    main()
