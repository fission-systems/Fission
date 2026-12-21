# Verify coverage on the FreshBench sample (ADR 0021, roadmap item 5)

**Date:** 2026-12-21
**Status:** direction approved by the owner (2026-12-21); this document records it
**Related:** [ADR 0021](../../adr/0021-dir-is-a-verification-tool.md) §2 and
roadmap item 5 ("Corpus baseline"); [ADR 0019](../../adr/0019-freshbench-is-the-benchmark.md);
`scripts/ci/verify_gate.py`, `scripts/ci/output_diff.py`, `scripts/ci/freshbench_corpus.py`

## Intent

Fission's quality has several axes: semantic correctness, structure, types,
abstraction, intent, verifiability and honest uncertainty. The owner's
principle is that correctness is the constraint and understandability is
what is maximized. FreshBench already measures structure (GED), type
classes and part of abstraction recovery. `verify` decides correctness one
function at a time. No one measures **how much of what Fission prints
`verify` can decide at all.**

Today that number exists only for the ~300 functions of the checked-in
verify-gate fixtures, which are small programs written to test `verify`.
On the real programs FreshBench decompiles, nobody knows how many
functions get a verdict, how many are refused, or why. ADR 0021 already
named this as roadmap item 5: run `verify` over the FreshBench sample, track
it as a baseline, and report it next to the FreshBench numbers.

This is the first of three steps the owner approved:

1. verify coverage (this document);
2. provenance on recovered names and types in the JSON output, plus a
   measurement of how often each provenance is right against DWARF;
3. new FreshBench metrics (struct layout, enums, internal callee names)
   through FreshBench's RFC process.

## Goals

- One command that runs `fission_cli verify` over the functions of the
  per-PR FreshBench sample (the 11 units, 3,252 functions that
  `output_diff.units()` picks from the pinned M1 corpus) and writes one
  result directory.
- One command that turns a result directory into a coverage report (text and
  JSON) using the definitions below.
- A recorded baseline for `main`, with every number next to its denominator,
  in `docs/validation/`.
- Two result directories (base and head) compare with the existing
  `verify_gate.py delta`, unchanged.

## Non-goals

- No change to `verify` itself. PR #2754 is reworking the batch path
  (`--jobs`, named refusals); this work only reads `verify`'s JSONL.
- No CI gate. Wiring the report into the base-vs-head workflow is a
  follow-up, decided once the cost of one run is measured.
- No triage of the divergences the run finds. They are inputs for later
  issues.
- Not the whole M1 corpus, and no change to FreshBench.

## Anti-goals

- **Coverage must never rise because the oracle got weaker.** A higher
  decided share bought by looser comparison, fewer runs or treating a refusal
  as a pass is a regression. A claim that coverage improved cites the
  verify-gate mutation kill rate (`verify --mutate`) next to it.
- No composite score. Each tier and category is reported on its own.
- A corpus `diverged` is not called a decompiler defect until it is
  triaged: the oracle has produced false verdicts before (#2041, #2091,
  #2107).

## Definitions

For each sample function (row) and each tier (`concrete`, `ground_truth`,
`symbolic`), `verify` gives one category: `equivalent`, `diverged`,
`suspect`, `inconclusive`, `unsupported`, `harness`, or `error` (decompile
failed).

- **Decided** = `equivalent` + `diverged`. **Tier coverage** = decided / rows.
- **Strongest verdict per function**, first match wins:
  1. `diverged`: any tier diverged;
  2. `sampled`: ground-truth `equivalent` with checked runs = planned runs;
  3. `sampled_thin`: ground-truth `equivalent` with fewer checked runs than planned;
  4. `prehir_hir_proved`: symbolic `equivalent` in the `proven` assurance
     band. It holds for every input, but it compares PreHIR with HIR and never
     consults the oracle (ADR 0021), so it ranks below a sampled ground truth.
     (Corrected in review: the first draft ranked it first, as `proved`.);
  5. `prehir_hir_conditional`: symbolic `equivalent` in any other band
     (`conditionally_proven`, `path_validated`, `trace_validated`,
     `unverified`, or none given). It rests on assumptions, bounded paths or
     traces. (Added in review: the first version called every symbolic
     `equivalent` proved.);
  6. `concrete_only`: only the concrete tier said `equivalent`. That tier is
     also blind to a bug PreHIR and HIR share, and samples few inputs, so this
     is the weakest verdict;
  7. `refused`: no tier decided.
- **Ground-truth denominators**: across ground-truth `equivalent` rows, the
  count at full runs, the count below, the planned runs per function and the
  fewest runs checked.
- **Symbolic assurance bands**: across symbolic `equivalent` rows, the count
  per band (`symbolic.assurance.band`).
- **What counts**: the binaries and addresses `run` lists in `run.json`
  before it starts. A listed binary with no result is `absent`; a result the
  run did not list is left out.
- **Splits**: all rows, then by architecture, compiler and optimization
  level, all read from the corpus manifest's entry for the binary.
- **Reasons**: the 15 most common non-equivalent reason keys per tier, the
  keys `verify` already prints.

Every count is printed with its denominator.

## Approaches

| | Approach | Trade-off |
|---|---|---|
| **A (chosen)** | New `scripts/ci/verify_coverage.py` that reuses `output_diff.units()` and `freshbench_corpus` for the sample, and writes `verify_gate.py`'s result layout | Same functions as the per-PR sample, a pinned corpus and a hash check for free. Base-vs-head delta works as it is. Python, like the scripts it sits beside |
| B | A corpus mode inside `verify_gate.py` | That gate's manifest policy allows only binaries checked into the repository. Mixing an external corpus into a merge gate blurs what the gate means |
| C | A Rust `cargo xtask` command | Would re-implement the pinned corpus fetch and hash check that `freshbench_corpus.py` already does and tests |

## Design (approach A)

- `verify_coverage.py run --cli <fission_cli> --root <dir> --out <dir>`
  selects the units with `output_diff.units()`, fetches the stripped
  binaries and `targets.json` with `freshbench_corpus`, and writes one
  addresses file per stripped binary from its targets. It then runs
  `fission_cli verify <stripped> --addresses-file <file>` per binary, a few
  binaries at a time, with telemetry off (`freshbench_corpus.telemetry_free_env()`)
  and a SLEIGH frontend cache of the run's own (`FISSION_SLEIGH_CACHE_DIR`): that
  cache is keyed by spec, not by code version, so a shared one could let a CLI
  decode with frontends another build compiled, as `output_diff.py` notes.
  For each binary it writes `<slug>.verify.jsonl`, `<slug>.meta.json` and
  `<slug>.stderr` in the layout `verify_gate.py` reads. The run's own
  `run.json` records the CLI sha256, commit, corpus revision, seed, runs and
  tier. It is not named `*.meta.json`: `verify_gate.load_results` reads every
  file with that suffix as a binary's result.
- `verify_coverage.py report --out <dir> [--json]` prints the definitions
  above.
- The base-vs-head comparison is `verify_gate.py delta --base A --head B`,
  report-only.
- The baseline is
  `docs/validation/<date>-verify-sample-coverage.{md,json}`. The run that
  produced it is on a GitHub runner or the Azure VM, not the shared Mac
  (`shared-machine` skill). Before the full run, one unit is run locally to
  measure cost.
- Documentation: a "Verify coverage" section in `docs/QUALITY_METRICS.md`.
  `freshbench_corpus.py`'s docstring says "none is executed". It becomes
  "none is executed natively; `verify_coverage.py` runs sample functions in
  Fission's emulator (ADR 0021, roadmap item 5)". The emulator is the
  sandbox ADR 0021 allows; native execution of corpus binaries stays
  forbidden.

## Constraints

- No new dependencies. Standard-library Python, as `verify_gate.py` and
  `output_diff.py` are.
- Tests sit beside the existing script tests (`scripts/ci/test_*.py` or
  `scripts/test/`). They use synthetic JSONL rows. No corpus file is read in
  a test.
- Deterministic report: sorted keys, and no timestamps in the JSON body
  beyond the run metadata.

## Left to the builder

- Whether `verify_gate.load_results` reads a result directory that has no
  manifest fixture. If it needs fixture fields, extract a shared loader
  rather than duplicate it.
- How Thumb targets' addresses (`address | 1` in FreshBench's convention)
  reach `--addresses-file`. Check what `verify` expects on ARMv7.
- The per-binary timeout and the binary-level parallelism, from the one-unit
  cost measurement.
