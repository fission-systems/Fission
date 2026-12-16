# ADR 0029: Every workspace crate follows one standard layout

**Status:** Accepted, 2026-12-16 (owner accepted in #2485)  
**Last verified:** 2026-12-16, against `origin/main` at `3b513ca1c`  
**Related:** [ADR 0012](0012-midend-rename-and-crate-extraction.md) (crate
extraction), [ADR 0028](0028-presentation-crate-extraction.md) (the same
move-only discipline)

## Context

The workspace has 35 crates under `crates/`, and each grew its own layout:

- Only 5 have a `README.md`.
- Test data lives in `testdata/` in 8 crates, in `tests/fixtures/` in one,
  and in ad-hoc paths elsewhere.
- Integration tests are named after what they touched, not what they check
  (`fission-emulator/tests/` holds 91 files), so a reader cannot tell which
  tests are regressions, which are invariants and which are differential.
- `fission-pcode` has no `tests/` at all and 74 test files under `src/`.
- Benchmarks are one file per crate, or absent.

The repository's `AGENTS.md` set a standard for new crates only and said
existing crates are not retrofitted for layout alone. The owner decided on
2026-12-16 to retrofit them, so that a reader, a reviewer and a CI check can
find every kind of test, benchmark, example and fixture in the same place in
every crate.

## Decision

1. **One layout.** A crate uses these paths, and only these, for the content
   they name. A path exists only when it has content: no empty directories,
   no `.gitkeep`, no placeholder files, no test that asserts nothing.

   ```text
   crates/<crate>/
   ├── Cargo.toml   README.md   build.rs (only when needed)
   ├── src/         lib.rs or main.rs, error.rs, config.rs, types.rs, traits.rs, ...
   ├── tests/       integration.rs  regression.rs  invariants.rs  property.rs
   │                differential.rs  boundary.rs  determinism.rs  compatibility.rs
   │                concurrency.rs  roundtrip.rs  golden.rs  snapshots/  common/mod.rs
   ├── benches/     throughput.rs  latency.rs  scaling.rs  allocation.rs  memory.rs
   │                cold_start.rs  parallelism.rs  common/mod.rs
   ├── examples/    basic.rs  advanced.rs  configuration.rs ...
   ├── fixtures/    test and benchmark input data (replaces testdata/)
   ├── schemas/     JSON schemas the crate owns
   ├── docs/        crate-local design notes
   └── fuzz/        cargo-fuzz targets (not a Cargo test target)
   ```

2. **Tests are grouped by purpose.** Each top-level file in `tests/` is one
   test binary named after the kind of check it holds. Shared helpers live in
   `tests/common/mod.rs` (never `tests/common.rs`, which Cargo builds as its
   own binary).

3. **Heavy crates use one test binary with purpose modules.** Every
   top-level file links the whole crate again. For a crate whose link is
   slow (`fission-pcode`, `fission-cli`, `fission-emulator`, `fission-loader`,
   `fission-sleigh`, and any crate that links one of them), the tests live in
   one binary, `tests/integration/main.rs`, with the same purpose names as
   modules: `tests/integration/regression/`, `.../invariants/`, and so on.
   This is the shape several of these crates already use.

4. **Unit tests that need private items stay in `src/`.** They remain
   `#[cfg(test)]` modules beside the code. Moving one to `tests/` is allowed
   only when it uses the public API alone; nothing is made public to move a
   test.

5. **Benchmarks are grouped by what they measure.** `[[bench]]` targets use
   `harness = false` and the in-house harness (no new dependency). The
   counting allocator and timing loop live in `benches/common/mod.rs`.

6. **Fixtures move from `testdata/` to `fixtures/`.** Every reference moves
   in the same change: `include_bytes!` and `env!("CARGO_MANIFEST_DIR")`
   paths, `.github/verify-gate/manifest.txt` and baseline, and docs.

7. **Migration is move-only and crate by crate.** One crate per pull
   request, with `git mv` so that open branches merge across the rename.
   Small crates go first; `fission-pcode` and `fission-midend-normalize` go
   last. A move changes no test body and no assertion, and the test count
   before and after is stated in the pull request. CI scripts that match
   paths (`scripts/ci/targeted_test_gate.sh`, `scripts/check/owner_boundaries.sh`,
   `scripts/check/pass_gate_patterns.sh`,
   `scripts/test/no_benchmark_fixture_refs_in_crates.py`) are updated in the
   pull request that moves the paths they match.

8. **A checker reports drift.** `scripts/check/crate_layout.py` lists every
   crate's departures from this layout. It is report-only while the
   migration runs and becomes a required CI check (`--enforce`) when the
   last crate has moved.

We will not:

- split or merge crates as part of this work (a crate boundary is a separate
  decision with its own ADR);
- rewrite tests while moving them;
- create files for kinds of tests or benchmarks a crate does not have.

## Consequences

- Every crate reads the same way; a reviewer can ask "where is the
  regression test" and find it by path.
- The rename churn is large and touches nearly every open pull request's
  neighbourhood. Moving one crate at a time, with `git mv`, keeps each
  conflict small; crates with many open pull requests move when they are
  quiet.
- `AGENTS.md` replaces "existing crates are not retrofitted" with a pointer
  to this ADR.
- Follow-up: one tracking issue lists the crates and their migration state;
  the checker's report is its source.
