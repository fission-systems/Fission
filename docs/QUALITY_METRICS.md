# Quality metrics and trend artifacts

## FreshBench sweep reports

`freshbench sweep report` gives scores, failures and timing for a run, split
by source size band: GED distance and perfect count, types, recompilation and
call sites. `sweep diff` compares output hashes before scores. Link the run
directory (`runs/<label>/`) when reporting a regression. Cite before/after
full M1 runs with the same corpus id and scorer for quality claims. The
[benchmark guide](BENCHMARK_FRESHBENCH.md) explains how to compare results and
when a `--builds` / `--only` slice is useful. CI's scheduled sweeps are
described in [CI and release gates](CI_RELEASE_GATES.md).

## Verify coverage

How much of what Fission prints `fission_cli verify` can decide at all, on the
functions of the per-PR FreshBench sample (the units
`scripts/ci/output_diff.py` chooses; ADR 0021, roadmap item 5):

```bash
python3 scripts/ci/verify_coverage.py run --cli <fission_cli> --root <corpus cache> --out <dir>
python3 scripts/ci/verify_coverage.py report --out <dir> [--json]
python3 scripts/ci/verify_gate.py delta --base <dir> --head <dir>   # two runs, per function
```

- **Per tier:** each `verify` category, and the decided share
  (`equivalent` + `diverged`) over every requested function. A function whose
  binary crashed or timed out is `absent`, never dropped from the denominator.
- **Strongest verdict per function:** `diverged` (any tier), `sampled`
  (ground truth, every planned run checked), `sampled_thin` (fewer runs
  checked), `prehir_hir_proved` (symbolic, assurance band `proven`),
  `prehir_hir_conditional` (symbolic, any other band: assumptions, bounded
  paths or traces), `concrete_only`, `refused`. Only the ground-truth tier
  checks against the oracle (ADR 0021); the symbolic and concrete tiers
  compare PreHIR with HIR and are blind to a bug both share, so a symbolic
  proof ranks below a sampled ground truth. The report also gives the planned
  runs per function and the fewest runs checked, because `sampled` is
  relative to the planned count, and the symbolic `equivalent` count per
  assurance band.
- What counts is the list of binaries and addresses `run` writes to
  `run.json` before it starts: a binary that never finished is `absent`.
  Each run uses a SLEIGH frontend cache of its own, so two CLI builds on one
  machine never share frontends.
- Splits by architecture, compiler and optimization level, and the most
  common reasons a tier did not say `equivalent`.

A `diverged` there is untriaged until someone classifies it: the oracle has
produced false verdicts before. A claim that coverage improved cites the
verify-gate mutation kill rate (`verify --mutate`) next to it, because a
weaker oracle also decides more. The ground-truth tier emulates the corpus
functions; none runs natively. Run the whole sample on the Azure VM or a
GitHub runner, not on the shared Mac.

## Decompiler telemetry

[`NirBuildStats`](https://github.com/fission-systems/Fission/blob/main/crates/fission-midend-core/src/ir/build_stats.rs)
owns decompiler counters for validation, normalization, structuring, and timing.
Use [`nir-stats`](CLI.md#command-model) for a single function and
[`inventory function-facts`](CLI.md#inventory-function-facts) for a batch.
Extend the canonical type when adding counters.

## Loader identity

The optional identity report from `fission_cli info <binary> --identity --json`
includes resource provenance and detector compatibility. When available,
`die_compat.unsupported_primitives` counts skipped rule types by stable
snake-case key. See the [binary metadata reference](CLI.md#info-command).
