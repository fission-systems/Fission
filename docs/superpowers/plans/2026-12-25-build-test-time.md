# Build and Test Time Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Shorten CI and local build/test loops without removing a check that can fail.

**Architecture:** Three independent lanes run in parallel, each in its own worktree: cache settings, CI selection and test lanes, local-loop changes. A fourth lane only measures compiler settings on a GitHub runner.

**Tech Stack:** GitHub Actions, Python 3 (`scripts/ci`, `scripts/check`), Bash, Rust `xtask`, Cargo, `sccache`.

**Spec:** `docs/superpowers/specs/2026-12-25-build-test-time-design.md`

## Global Constraints

- English for everything in the repository.
- No check is dropped. Each gate change states which tests still run where.
- A profile change lands only with a paired A B A B measurement on one runner.
- Do not build on the shared Mac when load is above 30; use `cargo xtask remote`.
- Each test must fail without its change: break, watch it fail, restore.
- `xtask/src/preflight.rs` mirrors CI step names and commands; change them together.
- `CI Summary` `require_if` conditions equal the job `if:` conditions.
- Commit only intended hunks. No push except temporary `remote/*` branches.

## Review Focus

1. A test-only change under `crates/fission-dynamic/tests/` selects `fission-dynamic` but not `fission-cli`: the `interactive_runtime` suite and the Linux debugger job must still run. (Task 2)
2. A change to `crates/fission-cli/src/cli/oneshot/debug*.rs` selects `fission-cli` but not `fission-dynamic`: the debugger job must still run. (Task 2)
3. A package-split run: the two crates that have runnable doctests are in any part; their doctests run exactly once. (Task 2)
4. A change to `NOTICE`, `LICENSE`, `fission.toml`, `.claude-plugin/`, `packaging/claude-plugin/` or `docs/schemas/`: the crate that compiles the file in or reads it in a test is tested. (Task 3)
5. An unknown new root file: the whole workspace is still selected. (Task 3)

---

### Task 1: Cache hygiene

**Files:**
- Modify: `.github/workflows/remote.yml` (rust-cache step)
- Modify: `.github/workflows/formal.yml` (Lean `actions/cache` key)
- Modify: `.github/workflows/cd.yml` (rust-cache step)

- [ ] **Step 1:** In `remote.yml` add `save-if: false` to the rust-cache step, with a comment: a `remote/*` branch is new on every run, so its cache is never read and evicts `main`'s entries.
- [ ] **Step 2:** In `formal.yml` set the key to `formal-strict-${{ runner.os }}-${{ runner.arch }}-${{ env.LEAN_ARCHIVE_SHA }}`. The digest is rechecked on every hit.
- [ ] **Step 3:** In `cd.yml` add `save-if: ${{ !startsWith(github.ref, 'refs/heads/gh-readonly-queue/') }}`.
- [ ] **Step 4:** Run `actionlint .github/workflows/{remote,formal,cd}.yml` (expect no output) and `python3 -m unittest discover -s scripts/ci -p test_formal_ci.py` (expect OK). If the formal review lock covers `formal.yml`, relock it the way commit `330e4edac` did.
- [ ] **Step 5:** Commit `ci: stop writing caches no run can read`.

### Task 2: Test lanes

**Files:**
- Modify: `scripts/ci/gate_registry.py`, `scripts/ci/change_plan.py`, `scripts/ci/select_affected_crates.py`, `scripts/ci/test_crates.sh`, `scripts/ci/feature_suite.sh`
- Modify: `.github/workflows/reusable-run-tests.yml`, `.github/workflows/ci.yml`, `.github/workflows/ci-heavy.yml`
- Modify: `xtask/src/preflight.rs`, `docs/CI_RELEASE_GATES.md`
- Test: `scripts/ci/test_change_plan.py`, `scripts/ci/test_select_affected_crates.py`, and a test for `test_crates.sh doc` beside the existing `scripts/ci` tests

**Interfaces:**
- Produces: `Gate.unless_package: str | None` — a package subcheck is off when this package is also selected. `interactive_runtime` and `script_emulator` use `unless_package="fission-cli"`.
- Produces: path flag `run_sentry_tests` (facts `sentry_match` or `dispatch`), parent `run_tests`; `feature_suite.sh sentry` runs the telemetry nextest command; `cli_alt` keeps the two `cargo check` commands.
- Produces: the Linux debugger job runs when `run_debugger_tests` is true and the selected set lacks `fission-cli` or `fission-dynamic`.
- Produces: `test_crates.sh doc` honors `PARTITION`: `packages:K/N` uses the same `split_packages.py` part as nextest; `K/N` runs doctests in part 1 only.

- [ ] **Step 1:** Write the failing selection tests: `test_feature_suites_skip_when_cli_selected`, `test_feature_suite_runs_for_test_only_dynamic_change`, `test_debugger_job_skipped_only_when_both_crates_selected` (cases of Review Focus 1 and 2), `test_sentry_selected_for_telemetry_not_for_other_cli_source`, and `test_every_sentry_cfg_file_is_a_sentry_input` (scan `crates/**/*.rs` and `Cargo.toml` for `feature = "sentry"`; each file must match the sentry input list).
- [ ] **Step 2:** Run `python3 -m unittest discover -s scripts/ci -p 'test_*.py'`; expect the new tests to fail.
- [ ] **Step 3:** Implement the flags. Sentry inputs: the telemetry module, every file with `cfg(feature = "sentry")`, `crates/fission-cli/Cargo.toml`, the `fission-core` logging hook, `Cargo.toml`, `Cargo.lock`.
- [ ] **Step 4:** Write the failing doctest-partition test with a stub `cargo` on `PATH` that records its arguments; assert Review Focus 3 and that part 2 of `2/2` runs none.
- [ ] **Step 5:** Implement `PARTITION` in `test_crates.sh doc`. In `reusable-run-tests.yml` run the specific-crates doctest step in the core and single lanes (not extras), with `PARTITION`, and `if: !cancelled() && ...`. Full-workspace mode stays as it is. Omit the extras lane when it would have no step to run.
- [ ] **Step 6:** Add the `sentry` suite to CI Heavy, mirror everything in `preflight.rs`, update the gate table in `docs/CI_RELEASE_GATES.md`.
- [ ] **Step 7:** Run the `scripts/ci` tests (expect OK), `actionlint` (no output), and the xtask tests (`cargo xtask remote nextest run -p xtask`, or locally when load is below 30; expect pass).
- [ ] **Step 8:** Commit `ci: run each test suite once per change`.

### Task 3: Selection (same worktree as Task 2, after it)

**Files:**
- Modify: `scripts/ci/change_plan.py`, `scripts/ci/select_affected_crates.py`, `scripts/ci/gate_registry.py`, `.github/workflows/ci.yml`, `xtask/src/preflight.rs`, `docs/CI_RELEASE_GATES.md`
- Test: `scripts/ci/test_change_plan.py`, `scripts/ci/test_select_affected_crates.py`

- [ ] **Step 1:** Failing tests: root files that no build or test reads select no crate; `NOTICE`, `LICENSE`, `.claude-plugin/`, `packaging/claude-plugin/`, `docs/schemas/`→`fission-cli`, `fission.toml`→`fission-core` (`docs/schemas/` selects nothing today: an existing gap); an unknown root file selects everything; the package rehearsal is off for `packaging/claude-plugin/`, `packaging/nix/`, `release-downstream.yml`, `release-tag.yml` and on for `cd.yml`, `packaging/container/`, `install.sh`, every script `cd.yml` calls; push-time macOS tests are off when none of their four packages is affected.
- [ ] **Step 2:** Run them; expect failure.
- [ ] **Step 3:** Implement. Before listing a root file as unread, search `crates/` and `xtask/` for `include_str!`, `include_bytes!` and `CARGO_MANIFEST_DIR` joins that reach it.
- [ ] **Step 4:** Add `filter: blob:none` to the `Detect changes` checkout in `ci.yml`, after confirming its steps need no historical blobs.
- [ ] **Step 5:** Tests and `actionlint` pass. Commit `ci: select only what a change can affect`.

### Task 4: Local loop

**Files:**
- Modify: `crates/fission-causal/src/eval.rs` (runtime `CARGO_MANIFEST_DIR`), `scripts/check/ci_hygiene.py` and its test
- Modify: `.cargo/config.toml`, `.config/nextest.toml`, `AGENTS.md`, `.claude/skills/measure-honestly/SKILL.md`, `.claude/skills/shared-machine/SKILL.md`, `docs/BUILD_PERFORMANCE.md`
- Modify: `crates/fission-cli/Cargo.toml`, `Cargo.lock`

- [ ] **Step 1:** Failing test: the hygiene check reports `env!("CARGO_MANIFEST_DIR")` in non-test library code and accepts it under `#[cfg(test)]`, in `tests/`, `benches/`, `build.rs` and binaries.
- [ ] **Step 2:** Implement the check; run it on the repository and watch it report `crates/fission-causal/src/eval.rs`.
- [ ] **Step 3:** Fix `eval.rs` to read the variable at run time with the current behaviour as fallback; the check passes.
- [ ] **Step 4:** Read the `sccache` 0.23.0 source. If `SCCACHE_BASEDIRS_GIT_ROOT` is honoured from the client environment, add it to `[env]` in `.cargo/config.toml` (ignored by 0.12.0); otherwise only document it.
- [ ] **Step 5:** Add `[profile.quick]` to `.config/nextest.toml` with a `default-filter` that skips the SLEIGH corpus shards and the slacomp golden test. `default` and `ci` do not change.
- [ ] **Step 6:** Guidance: `--target-dir` instead of `CARGO_TARGET_DIR`; keep the `sccache` directory in disk cleanup; the machine upgrade steps and the scratch measurement in `docs/BUILD_PERFORMANCE.md`.
- [ ] **Step 7:** `miette`: `default-features = false, features = ["fancy-no-backtrace"]`; `cargo tree` shows `backtrace` gone from the default graph; CLI error text unchanged.
- [ ] **Step 8:** Build and test the touched crates off-machine or when load is below 30. Commit `build: let worktrees share compiled crates`.

### Task 5: Measure compiler settings (no change to `main`)

- [ ] **Step 1:** On a temporary `remote/build-timing-*` branch add a `push`-triggered workflow that, on one runner per variant and alternating A B A B from an empty target directory, measures wall and CPU seconds for:
  - V1: `opt-level = 0` overrides for the proc-macro and build-dependency packages: `cargo nextest run --workspace --locked --no-run`, then `cargo clippy --workspace --all-targets --locked`.
  - V2: test `opt-level = 3` for `fission-sleigh`, `fission-pcode-ir`, `fission-util`, `fission-emulator`: build as above, then run the tests.
- [ ] **Step 2:** Wait for the run, download the numbers, delete the branch.
- [ ] **Step 3:** Recommend adopt or reject per variant, with the spread of the repeats.
