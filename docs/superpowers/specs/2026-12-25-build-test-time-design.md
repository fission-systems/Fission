# Design: shorter build and test loops

Date: 2026-12-25. Base: `main` at `e3b5641da`.

## Intent

Cut the time a developer or agent waits for a build or a test result: CI on
pull requests and in the merge queue, and the local edit-build-test loop on
the shared 14-core / 24 GB Mac.

The owner asked for this "by any means". The approach below was chosen by the
implementer without further questions and is recorded here for review; what
was measured and adopted is in `docs/BUILD_PERFORMANCE.md`.

## Measured starting point

From six investigations of CI runs on 2026-12-23/24, the dependency graph and
local session logs, each checked by a second pass that tried to refute it.
The sample window had unusually heavy merge traffic and a Rust toolchain
change, so re-measure over several days before quoting a saving.

| Fact | Value |
|---|---|
| `ci.yml` wall time, p50 | pull request 21 min, merge queue 17 min, push 14 min |
| Actions cache | 12.3 GB of a 10 GB limit; 7.7 GB held by `remote/*` branches, which no later run can read |
| `Tests (Linux)` extras lane | often the last job in the merge queue; rebuilds the workspace to run 6 doctests (~5 min) and 14 Sentry tests (~5 min) |
| Suites run twice | `interactive_runtime`, `script_emulator` and the Linux debugger job repeat tests the core lanes already run when `fission-cli` is selected |
| Local `sccache` 0.12.0 | workspace crates never hit across worktrees; `CARGO_TARGET_DIR` enters the key and gives 0 hits |
| `sccache` 0.23.0 with `SCCACHE_BASEDIRS_GIT_ROOT` | 8/8 cacheable crates hit across linked worktrees on a scratch crate; not measured on Fission |

## Goals

1. Shorten CI critical paths and free runners without removing a check that
   can fail.
2. Stop wasting cache: nothing writes a cache entry that no run can read.
3. Make a new worktree reuse compiled crates.

## Non-goals

- Splitting crates, linker or LTO changes (measured and rejected in
  `docs/BUILD_PERFORMANCE.md`).
- Changing what `release-tag.yml` requires.

## Anti-goals

- Dropping a test, a case count or a runner-architecture smoke to save time.
- Adopting a compiler setting on an estimate. A profile change lands only with
  a paired A B A B measurement on one runner.
- Changing other sessions' environment while they build.

## Approaches

| Approach | What it is | Trade-off |
|---|---|---|
| A. Remove repeated work in CI | cache hygiene, the extras lane, duplicate jobs, over-wide selection | safe and verifiable from the change plan and job logs; helps CI only |
| B. Make local builds reuse each other | `sccache` upgrade and shared keys, target-dir habits | largest local gain; the upgrade is machine-wide and cannot be rolled out from a branch alone |
| C. Faster compiler settings | proc-macro `opt-level = 0`, higher test `opt-level` for slow crates | cheap to write, gain unproven, may cost more than it saves |

Chosen: **A, plus the repository half of B, with C measured before adoption.**
A has the most confirmed evidence. The machine half of B is written down as
steps to run when no build is active. C is adopted only if the measurement
says so.

## Design

### 1. Cache hygiene

- `remote.yml`: `save-if: false` on `rust-cache`.
- `formal.yml`: key the Lean archive on `LEAN_ARCHIVE_SHA` alone.
- `cd.yml`: do not save from merge-queue refs.

### 2. Extras lane

- Doctests run in the core lanes, after nextest, with the same package split.
- `interactive_runtime` and `script_emulator` suites run only when
  `fission-cli` is not selected.
- The Sentry telemetry tests run only when their inputs change, and every night
  in CI Heavy (they do not run there today).

### 3. Selection

- The Linux debugger job is skipped when the core lanes already select both
  `fission-cli` and `fission-dynamic`.
- Root files that no build or test reads stop selecting the whole workspace.
  Files a crate compiles in or its tests read map to that crate (`NOTICE`,
  `LICENSE`, `fission.toml`, `.claude-plugin/`, `packaging/claude-plugin`,
  and `docs/schemas/`, which is compiled into `fission-cli` and selects no
  test today). Unknown paths still select everything.
- The package rehearsal runs only for files `cd.yml` uses.
- Push-time macOS tests run only when one of their packages is affected.
- `Detect changes` checks out without blobs.

### 4. Local loop

- No non-test library code bakes `CARGO_MANIFEST_DIR` in with `env!`, so a
  shared cache cannot hand one worktree another's paths; CI checks it.
- Set `SCCACHE_BASEDIRS_GIT_ROOT` in `.cargo/config.toml` if `sccache` reads it
  from the client environment.
- Guidance: `--target-dir` instead of `CARGO_TARGET_DIR`; disk cleanup keeps
  the `sccache` directory.
- Workspace crates are incremental in dev and test builds, which `sccache`
  skips unless `SCCACHE_ALLOW_INCREMENTAL` is set. The machine steps say to
  measure a new-worktree build and an edit-rebuild before adopting it.
- A reused crate's debug info names the worktree that first compiled it. The
  machine steps say so; a debugger may open that worktree's sources.
- An opt-in nextest profile that skips whole-corpus sweeps. Default and CI
  profiles do not change.
- `miette` without backtrace support.

### 5. Measurement before adoption

On one runner, A B A B from an empty target directory: proc-macro and
build-dependency `opt-level = 0`, and test `opt-level` 2 and 3 for the crates
that dominate per-test start-up. Build time, run time and total.

## Verification

- `scripts/ci/test_change_plan.py`, `test_select_affected_crates.py` and the
  xtask preflight drift tests cover every selection change.
- Every gate change states which tests still run where.
- CI timing is read from job durations before and after.

## Follow-ups not taken here

Re-executing on push what the merge queue passed (release-gate semantics);
one Windows debugger invocation; Intel macOS rehearsal under Rosetta (loses
real-hardware smoke); base-vs-head reuse (report-only job); Dependabot groups;
merging the three SLEIGH corpus walks; shard rebalance; seeding the macOS
loader-fixture cache; `sccache` upgrade in CI; the double clippy pass.
