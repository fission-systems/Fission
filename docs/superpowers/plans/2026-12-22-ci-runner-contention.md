# CI Runner Contention Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Pull requests wait less for their required checks.

**Architecture:** Three independent configuration changes; no required check is removed.

**Tech Stack:** GitHub Actions, Python 3 (`unittest`).

**Spec:** `docs/superpowers/specs/2026-12-22-ci-runner-contention-design.md`

## Global Constraints

- `Detect changes` and `CI Summary` keep their names and requirements.
- The nightly sweep and main-push runs keep their current behaviour.
- `docs/CI_RELEASE_GATES.md` changes with the behaviour it describes.

## Review Focus

- A scheduled sweep has no dispatch inputs: it must still start every shard.
- The one-binary sweep smoke called from `ci.yml` passes no cap: it must run.
- A CodeQL dispatch or weekly run must still analyse Rust.
- A selection without `fission-cli` must stay in one core job.

### Task 1: Split the tests of every selection with `fission-cli`

**Files:** Modify `scripts/ci/select_affected_crates.py`,
`.github/workflows/reusable-run-tests.yml` (comments), test
`scripts/ci/test_select_affected_crates.py`.

**Interfaces:** `test_partitions(selected: set[str]) -> int` keeps its signature;
`PARTITION_MIN_PACKAGES` goes away.

- [x] Replace `test_only_large_cli_sets_split_their_tests` with
  `test_every_cli_set_splits_its_tests`: 2 for `{"fission-cli"}` and for
  the four packages a `fission-dir` change selects; 1 for eight packages without it.
- [x] Run it; expect `1 != 2`.
- [x] Return 2 exactly when `fission-cli` is selected; run the module; commit.

### Task 2: Rust CodeQL after the merge, not on pull requests

**Files:** Modify `.github/workflows/codeql.yml`, `docs/CI_RELEASE_GATES.md`.

- [x] Choose `matrix.language` by event: `["actions"]` for `pull_request`,
  `["rust","actions"]` otherwise. Document it. Run actionlint and zizmor; commit.
- [ ] On the pull request, see `Analyze (actions)` and no `Analyze (rust)`.

### Task 3: Cap a dispatched sweep at 24 shards at a time

**Files:** Modify `.github/workflows/reusable-freshbench-sweep.yml` (input
`max_parallel`, number, default 256, the matrix limit; `strategy.max-parallel`),
`.github/workflows/freshbench-sweep.yml` (256 on `schedule`, else 24),
`docs/CI_RELEASE_GATES.md`.

- [x] Make the change; run actionlint and zizmor; commit.
- [ ] On the pull request, see `FreshBench sweep smoke` run and pass.
