"""Single registry for Fast Gate selectors and their required job contracts.

A selection is a plan, never a successful check or reusable evidence. The
workflow retains scheduling and CI Summary enforcement. Do not infer that
unselected jobs are safe to reuse from this registry.
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Gate:
    flag: str
    # Disjunction of conjunctions of path/event facts.
    clauses: tuple[tuple[str, ...], ...] = ()
    jobs: tuple[str, ...] = ()
    package: str | None = None
    # Subchecks execute inside these parent jobs, not independently.
    parent: str | None = None
    # A package subcheck is off when this package is also selected: the parent
    # job's build of it already runs the subcheck's tests.
    unless_package: str | None = None
    # A job selected by path is off when the test jobs run all of these
    # packages: their tests include the job's.
    covered_by: tuple[str, ...] = ()
    # A job selected by path is off when none of these packages is selected:
    # they are all it tests.
    needs_any: tuple[str, ...] = ()


GATES = (
    Gate("run_doc_checks", (("dispatch",), ("docs_match",)), ("doc-checks",)),
    Gate("run_replay_checks", (("dispatch",), ("replay_match",)), ("replay-checks",)),
    Gate("run_sleigh_series", (("dispatch",), ("sleigh_series_match",)), ("sleigh-series",)),
    Gate("run_security", (("rust",), ("security",), ("dependency_change",), ("dispatch",)), ("security-check",)),
    Gate("run_lint", (("rust",), ("push",), ("lint_match",)), ("lint-format", "lint-windows")),
    Gate("run_advisories", (("dispatch",), ("dependency_change",)), parent="run_security"),
    Gate("run_pass_gate", (("non_docs",),), ("pass-gate-lint",)),
    Gate("run_script_checks", (("workflows",), ("scripts",), ("security",), ("dispatch",)), ("script-checks",)),
    Gate("run_actionlint", (("workflows",), ("dispatch",)), parent="run_script_checks"),
    # premerge_definition: base-vs-head waits for these tests to succeed.
    Gate("run_tests", (("rust",), ("premerge_definition",), ("test_lane_match",), ("dispatch",)), ("test-linux",)),
    Gate("run_debugger_tests", (("native",),), ("test-linux-debugger",),
         covered_by=("fission-cli", "fission-debug-native", "fission-dynamic")),
    # Opt-in Sentry telemetry: its tests exist only with the feature.
    Gate("run_sentry_tests", (("sentry_match",), ("dispatch",)), parent="run_tests"),
    Gate("run_cli_smoke", (("cli_smoke_match",),), ("cli-smoke-linux",), "fission-cli"),
    # Any crate in the module's graph can reach for a process, a thread or a
    # file path the wasm target does not have.
    Gate("run_wasm", (("built_rust",), ("wasm_match",)), ("wasm",)),
    Gate("run_macos_test", (("rust", "after_merge_or_dispatch"),), ("test-macos",),
         needs_any=("fission-midend-structuring", "fission-midend-ssa", "fission-pcode", "fission-loader")),
    Gate("run_platform_debugger", (("native", "before_merge"),), ("platform-debugger",)),
    Gate("run_solver_diff", (("premerge_definition",), ("before_merge", "full"), ("before_merge", "solver_match")), ("solver-diff",)),
    Gate("run_native_diff", (("premerge_definition",), ("before_merge", "full"), ("before_merge", "native_diff_match")), ("native-diff",)),
    Gate("run_decode_diff", (("premerge_definition",), ("before_merge", "full"), ("before_merge", "decode_diff_match")), ("decode-diff",)),
    Gate("run_qemu_diff", (("premerge_definition",), ("before_merge", "full"), ("before_merge", "qemu_diff_match")), ("qemu-diff",)),
    Gate("run_template_proof", (("premerge_definition",), ("before_merge", "full"), ("before_merge", "template_proof_match")), ("template-proof",)),
    Gate("run_loader_fixtures", (("loader_fixtures",),), ("loader-fixtures", "loader-fixtures-macos")),
    Gate("run_decomp_corpus", (("decomp_corpus",),), ("decomp-corpus",)),
    Gate("run_verify_gate", (("verify_gate",),), ("verify-gate",)),
    Gate("run_single_binary", (("single_binary",),), ("single-binary",)),
    Gate("run_release_cli", (("decomp_corpus",), ("loader_fixtures",), ("verify_gate",), ("single_binary",), ("push", "rust")), ("release-cli",)),
    Gate("run_package_check", (("before_merge", "release_match"),), ("package-check",)),
    Gate("run_sweep_smoke", (("before_merge", "sweep_match"),), ("sweep-smoke",)),
    Gate("run_sccache_fallback", (("dispatch",), ("sccache_match",)), ("sccache-fallback",)),
    # fission-cli's default features turn these two suites' features on, and
    # Cargo unifies them over a job's build, so the core test jobs run both
    # suites whenever fission-cli is selected.
    Gate("run_interactive_runtime_tests", package="fission-dynamic", parent="run_tests",
         unless_package="fission-cli"),
    Gate("run_script_emulator_tests", package="fission-script", parent="run_tests",
         unless_package="fission-cli"),
    Gate("run_emulator_softfloat_check", package="fission-emulator", parent="run_tests"),
    Gate("run_cli_alt_feature_checks", package="fission-cli", parent="run_tests"),
)

PATH_FLAGS = frozenset(g.flag for g in GATES if g.clauses)
PACKAGE_FLAGS = frozenset(g.flag for g in GATES if g.package)
FACTS = frozenset(fact for g in GATES for clause in g.clauses for fact in clause)


def matching_clauses(gate: Gate, facts: dict[str, bool]) -> list[list[str]]:
    return [list(clause) for clause in gate.clauses if all(facts[f] for f in clause)]


def path_flags(facts: dict[str, bool]) -> dict[str, bool]:
    if set(facts) != FACTS or any(type(value) is not bool for value in facts.values()):
        raise ValueError("missing, extra or non-boolean gate facts")
    return {g.flag: bool(matching_clauses(g, facts)) for g in GATES if g.clauses}


def package_flags(packages: set[str]) -> dict[str, bool]:
    return {g.flag: g.package in packages and g.unless_package not in packages
            for g in GATES if g.package}


def skipped_flags(packages: set[str]) -> dict[str, bool]:
    """Path-selected jobs that the selected packages switch off."""
    return {g.flag: set(g.covered_by) <= packages if g.covered_by else not packages & set(g.needs_any)
            for g in GATES if g.covered_by or g.needs_any}


def gate_record(gate: Gate, facts: dict[str, bool], impact: dict[str, bool],
                skipped: dict[str, bool]) -> dict:
    reasons = matching_clauses(gate, facts)
    owner = gate.package if impact.get(gate.flag, False) else None
    off = skipped.get(gate.flag, False)
    return {
        "flag": gate.flag,
        "selected": bool(reasons or owner) and not off,
        "path_reasons": reasons,
        "package_reason": owner,
        "skipped": off,
        "required_jobs": list(gate.jobs),
        "parent_flag": gate.parent,
    }


def require_parents(selected: list[dict]) -> None:
    flags = {record["flag"] for record in selected}
    for record in selected:
        parent = record["parent_flag"]
        if parent and parent not in flags:
            raise ValueError(f"selected subcheck without parent: {record['flag']}")


def resolve(facts: dict[str, bool], packages: set[str]) -> dict:
    """Explain the final path/impact union without making a reuse decision."""
    paths = path_flags(facts)
    if packages and not paths["run_tests"]:
        raise ValueError("package impact supplied when test selection is disabled")
    impact = package_flags(packages)
    # Without test selection no job knows the package set, and nothing is off.
    skipped = skipped_flags(packages) if paths["run_tests"] else {}
    records = [gate_record(gate, facts, impact, skipped) for gate in GATES]
    selected = [record for record in records if record["selected"]]
    require_parents(selected)
    return {
        "schema_version": 1,
        "kind": "selection_only",
        "affected_packages": sorted(packages),
        "gates": records,
        "required_jobs": sorted({job for r in selected for job in r["required_jobs"]}),
    }
