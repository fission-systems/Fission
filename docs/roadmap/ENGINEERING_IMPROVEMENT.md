# Engineering improvement roadmap

**Status:** active, started 2026-12-15
**Scope:** maintainability, observability, performance and an embeddable API.
It adds no decompiler features and leaves the current architecture in place.
The 1.0 product criteria are in [1.0-criteria.md](1.0-criteria.md), and
decompiler quality work follows [RUST_DECOMPILER_ROADMAP.md](RUST_DECOMPILER_ROADMAP.md).

## Principles

- Reuse what exists. Each track starts from an inventory of what the repository
  already has, and fills only the gaps.
- Keep the CLI and its JSON contract compatible (ADR 0001). Changes add keys;
  they do not rename or remove them.
- Do not copy another decompiler's multi-stage structure for its own sake. The
  phase model below is a vocabulary for the code as it is.
- Correctness and measurement first (AGENTS.md): no performance or quality
  claim without a before/after measurement, and `verify` decides correctness.
- Small PRs, each with a test that fails without it.

## Tracks

| Track | Priority | Goal | Already in the repository | Gap this roadmap fills |
|---|---|---|---|---|
| Phase specification | P0 | Every algorithm has a named owner, inputs, outputs and checked invariants | ARCHITECTURE.md owners; `IrStage`/`IrInvariant`/`PassContract`/`ValidationMode`; `MAX_STRUCTURING_PASSES`, pass-gate and owner-boundary lints | One document that maps the code to phases, says where execution order differs, and lists loops, timing coverage and duplicated analyses; CI that fails when that document goes stale |
| Pipeline observability | P1 | See why output came out as it did: which passes ran, how long they took, why loops stopped | `NirBuildStats` (canonical telemetry), `pass_metrics` per normalize pass, `pcode-stages`/`debug_decomp` bundle, the `nir-stats` subcommand, `[PERF]`/`[DIAG]` stderr traces, `FISSION_VERIFY_IR` | Loop stop reasons and gate skips; disjoint phase time (the stage durations nest); a per-pass table in the stage bundle |
| Performance engineering | P1 | Faster and leaner with the same output, proven by numbers | `decomp --benchmark` (per-function `decomp_sec`, run wall/CPU), [BUILD_PERFORMANCE.md](../BUILD_PERFORMANCE.md), work budgets | A report that turns a benchmark run into percentiles, phase and pass time and peak RSS, and compares runs fairly; a written protocol |
| Library API | P2 | Rust projects can use Fission without spawning the CLI | `fission_cli::cli::oneshot::embed` (in-process CLI contract, used by `fission-wasm`), `fission-analysis-protocol` result shapes | A decision on how that seam becomes a crate (made: ADR 0027), then the crate |

## Pull requests

Each item is a separate PR. As of 2026-12-16, #2425, #2427, #2430 and #2431 are merged; #2428 (ADR 0027, accepted by the owner) and #2432 are in review.

| Track | PR | What it adds |
|---|---|---|
| Observability | #2425 | `NirBuildStats::fixpoint_metrics`: runs, gate skips, rounds and why each loop stopped (converged, cycle, round cap, work budget) for every normalize action group, the type-signature fixed point and the merge/type loop |
| Observability | #2430 | `pass_report` in the `pcode-stages` bundle: four disjoint phases that sum to the total, and every normalize pass with runs, changes and time; the four stage durations documented as nested |
| Performance | #2427 | `scripts/report/decomp_latency.py` (P50/P95/P99, disjoint phases, top passes, peak RSS, fair before/after comparison) and `docs/PERFORMANCE_BASELINE.md` |
| Library API | #2428 | ADR 0027 (Accepted 2026-12-15, design only): `fission-sdk` as an experimental 0.x facade over `embed`, depending on `fission-cli`, distributed as a git dependency on release tags; ADR 0001 updated |
| Phase specification | #2431 | `docs/architecture/PHASES.md`: the phase map P0–P9, execution order, invariants, loops, timing coverage, consolidation candidates, and a machine-checked anchor list |
| Phase specification | #2432 (stacked on #2431) | `scripts/check/phase_spec_anchors.py` in CI: fails when a file, symbol or enum variant the spec names no longer matches the code |

## What the inventory found

Recorded in PHASES.md (#2431), summarized here because they shape the next steps:

- Structuring runs inside the NIR build, before normalization; the
  post-normalize "structuring pipeline" is a no-op extension point.
- All nine normalize action groups are `Repeat::Once`; iteration lives in the
  type-signature loop (6 rounds), the merge/type loop (4) and the cleanup
  round limits.
- `FISSION_VERIFY_IR=each` does not check normalize passes one by one, because
  the normalize driver runs its groups with validation off; only the two stage
  boundaries are checked.
- `build_duration_ms` contains `structuring_duration_ms` and
  `normalize_duration_ms`; per-pass times nest as well (a stage pass includes
  the passes it runs).
- Duplicated analysis: follow-block computation twice, `CfgAnalysis` built twice
  from the same edges, three dominator computations, CFG facts recomputed on the
  same graph.

## Next steps

Ordered; each needs its own PR with evidence.

1. **Per-pass validation in normalize.** Let `run_normalize_pipeline` honor
   `ValidationMode::VerifyEach` (it already exists for `Pipeline::run_validated`),
   so an invariant violation is pinned to the pass that caused it.
2. **Consolidate the duplicated CFG analyses** listed in PHASES.md, one at a
   time, with output-hash identity on the FreshBench sample set as the go/stop
   check.
3. **Record the remaining loops** (cleanup rounds, decode rounds, render
   feedback, HIR presentation) in `fixpoint_metrics`, where they run inside the
   stats window.
4. **Take the first performance baseline** on the Azure VM with
   PERFORMANCE_BASELINE.md, over the FreshBench sample set, and pick targets from
   its pass and phase tables.
5. **Regression signal from deterministic counters.** Wall time is too noisy for
   CI; work-budget units and `fixpoint_metrics` rounds are not. A report-only CI
   job first, a gate only after it proves stable.
6. **Library API**, in the order ADR 0027 sets: the `fission-sdk` 0.x crate over
   `embed` (`load`, `functions`, `decompile`, the error enum), then the public-API
   listing, `cargo-semver-checks` and the out-of-tree consumer in CI, then the
   remaining calls. No crates.io publication and no `embed` extraction yet.

## Done when

- Every major pass and loop appears in PHASES.md, and CI fails when the document
  and the code disagree.
- A function's decompilation can be explained from its stage bundle: phase
  times, pass table, loop stop reasons, invariant findings.
- Performance changes ship with a baseline, a profile-chosen target and
  unchanged output hashes, measured off the shared machine.
- `fission-sdk` 0.x exists as ADR 0027 describes, and a downstream crate builds
  against its public API in CI.
