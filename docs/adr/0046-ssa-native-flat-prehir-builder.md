# ADR 0046: SSA-native Flat-PreHIR builder and FCS-only convergence

**Status:** Accepted, 2027-01-01 (owner approved PR-split migration toward an SSA-native Flat-PreHIR builder, FCS as the sole structurer, and removal of all remaining legacy structuring drivers)  
**Last verified:** 2027-01-01  
**Related:** [ADR 0006](0006-decompiler-quality-change-gate.md),
[ADR 0008](0008-nir-substrate-and-owner-boundaries.md),
[ADR 0009](0009-isa-agnostic-semantic-rules.md),
[ADR 0011](0011-hir-presentation-contract.md),
[ADR 0012](0012-midend-rename-and-crate-extraction.md),
[ADR 0015](0015-single-output-surface.md),
[ADR 0021](0021-dir-is-a-verification-tool.md),
[ADR 0028](0028-presentation-crate-extraction.md),
[ADR 0029](0029-standard-crate-layout.md),
[ADR 0035](0035-ssa-analyses-crate-extraction.md),
[ADR 0038](0038-one-structurer-architecture.md);
`docs/proposals/2026-12-27-midend-builder-architecture-review.md`,
`docs/proposals/2026-12-25-fcs-linear-planner.md`.

## Context

`PreviewBuilder` (`crates/fission-pcode/src/midend/builder/`, 113 non-test files, ~3.33 MB) and its `StructuringHost` adapter (`crates/fission-pcode/src/midend/structuring/host_impl.rs`, 1,228 lines) suffer from two structural root causes that incremental splitting alone cannot eliminate (which is why PR #3181, BA-01, was closed without merging):

1. **Opt-in scalar SSA forces order-dependent lowering and rebuild loops.**
   `fission-midend-ssa` already computes `NirScalarSsa` over the unpruned CFG with disjoint piece refinement, phis, dynamic guards, memory SSA, high variables, and out-of-SSA copies. However, `ssa_emission.rs` declines on irreducible edges, calls, and partial-register conditions, falling back to a mutable, visit-order-dependent register map. Compensating for that fallback grew `materialize/` to 52 non-test files, four whole-function rebuild loops (`join_web`, `split_joins`, `stale_reads`, `supervisor_calls`), and three per-thread side channels (`REGISTER_ORIGINS`, `operand_metatypes`, `wave_stats`).
2. **Inversion of control between building and structuring.**
   Because block lowering depends on mutable builder state and visit order, structuring runs inside `PreviewBuilder::build_hir()` through the ~100-method `StructuringHost` trait using `lower_observed` and `lower_isolated` builder clones. FCS (`crates/fission-midend-structuring/src/fcs/`) only reads ~16 CFG and per-block facts. Under `FISSION_FCS=only` (PR #3196), omitted fork side-state caused 1,842 missing string-literal `globals` entries, stale-read mismatches when probes re-lowered blocks differently, and a +12% CPU regression versus default output.

## Decision

1. **Build a new SSA-native builder behind `FISSION_BUILDER=v2` (default OFF until NB-09).**
   It lives in `crates/fission-pcode/src/midend/builder_v2/`, consumes immutable `fission-midend-ssa` and `fission-cspec` analyses, and emits a complete, deterministic block-level `FlatPreHirFunction` in a single pass with zero structuring, zero builder cloning, and zero per-thread side channels.
2. **Own `FlatPreHirFunction`, its block/storage IDs, and its structural verifier in `fission-midend-prehir` (reusing `fission_midend_core::ir::BindingId`).**
   No new workspace crate and no new Cargo dependency edges are introduced (respecting ADR 0012 and ADR 0029). Reusing `BindingId` from `fission-midend-core` alongside `BlockId` and `StorageId` keeps binding identity unified and independent of display names, while `register_origin`, instruction addresses, string-literal metadata, refined operand metatypes, callee summaries, and `NirBuildStats` travel explicitly on `FlatPreHirFunction`.
3. **Feed `&FlatPreHirFunction` directly into FCS without `StructuringHost` or `PreviewBuilder`.**
   FCS reads immutable blocks, terminators, bit widths, landing pads, and purity flags directly from `FlatPreHirFunction`, runs `View -> Plan -> Emit -> Check`, and returns a structured `PreHirFunction`.
4. **Converge on FCS as the sole structurer and delete all legacy drivers.**
   Across staged PRs (`NB-00` through `NB-10+`), replace `PreviewBuilder` and delete SAILR, RegionIdentifier, DREAM, match-fold, SESE, `StructuringHost`/`host_impl.rs`, and the per-thread side channels.
5. **Enforce isolation in CI starting at `NB-04`.**
   Once `crates/fission-pcode/src/midend/builder_v2/` exists (satisfying `scripts/check/owner_boundaries.sh`'s fail-closed directory check), add boundary checks forbidding `builder_v2` from importing `PreviewBuilder`, `crate::midend::structuring`, or `REGISTER_ORIGINS`.
6. **Keep default output unchanged until promotion.**
   Every PR before `NB-09` preserves default output byte-identically. `fission_cli verify --tier ground-truth` (with checked runs reported across x86-64 and non-x86 ISAs) is the primary correctness gate (`equivalent -> diverged` = 0). Quality/similarity claims from FreshBench wait for frozen M2 corpora.

## Explicitly Rejected / Not Doing

- Do not introduce a parallel midend crate for `FlatPreHir` or `builder_v2` while `fission-midend-prehir` and `fission-pcode` already own those boundaries.
- Do not keep patching `PreviewBuilder`'s `lower_isolated` fork-commit path to paper over `FISSION_FCS=only` side-state loss.
- Do not add `PreviewBuilder` callbacks or per-thread channels to `FlatPreHir` or its FCS adapter.
- Do not allow structured statements (`If`, `While`, `DoWhile`, `For`, `Switch`, `Label`, `Goto`, `Return`, `Break`, `Continue`) inside `FlatBlock.stmts`.

## Phased PR Roadmap

| PR | Scope | Exit Gate |
|---|---|---|
| **NB-00** | This ADR (`0046`) and `docs/adr/README.md` index entry | `doc_drift.py`, `ci_hygiene.py`, `repo_layout.py` pass; owner approved |
| **NB-01** | `FlatPreHir` IR contract (`BlockId`, `BindingId`, `StorageId`, `FlatPreHirFunction`) and structural verifier in `fission-midend-prehir` | Positive and negative-control invariant tests; zero existing call sites changed |
| **NB-02** | Direct `&FlatPreHirFunction` adapter for FCS in `fission-midend-structuring` (no `StructuringHost`) | End-to-end `FlatPreHir -> FCS View -> Plan -> Emit -> Check -> PreHirFunction` tests (loops, irreducible cycles, switch, landing pads, `Leave`) |
| **NB-03** | Extend `fission-midend-ssa` with explicit call/ABI/memory effects (`CallSiteEffects`) and irreducible CFG support | `SCALAR_SSA_STAGE` validation passes without declining calls or irreducible cycles; existing `PreviewBuilder` callers unaffected |
| **NB-04** | `builder_v2` MVP behind `FISSION_BUILDER=v2` (ints, pointers, stack, branches, loops) + `owner_boundaries.sh` guards + `PHASES.md` update | `fission_cli verify --tier ground-truth` passes for supported shapes; default output byte-identical |
| **NB-05** | Out-of-SSA coalescing, `ParallelCopy` serialization, critical-edge splitting, and effect-barrier expression folding | `stale_reads`, `split_joins`, `join_web`, and `#3027` shapes pass with zero rebuild loops |
| **NB-06** | Calls, returns, pure switch-table recovery, indirect transfers, LSDA landing pads, floats/vectors, globals and string literals | 12 x86-64 gate binaries + multi-ISA `verify` coverage; crashes/panics/declines = 0 |
| **NB-07** | FCS Step 8 (inline empty shared `return` / `Leave`) and Step 9 (`&&` / `||` folding) on `FlatPreHir` | Checker accepts every emitted body; `verify` `equivalent -> diverged` = 0 |
| **NB-08** | Separate execution stages cleanly in `orchestrate.rs`; full correctness and performance comparison | Stop gate: `equivalent -> diverged` = 0 with checked runs; build + structuring CPU beats default |
| **NB-09** | Switch default pipeline to `builder_v2` + FCS (keeping `FISSION_BUILDER=legacy` as a temporary one-release fallback) | Full CI (`verify-gate`, `template-proof`, `base-vs-head`, multi-OS) green + owner approval |
| **NB-10+** | Delete legacy structuring drivers (SAILR, RegionIdentifier, DREAM, match-fold, SESE), `StructuringHost`/`host_impl.rs`, `PreviewBuilder`, and thread-local side channels, one slice per PR | Byte-identical output while removing ~3.3 MB of legacy code |

## Consequences

- **Positive:** Single deterministic IR boundary between building and structuring; eliminates builder cloning and per-thread rollback state; allows FCS to become the sole structurer without `StructuringHost`; makes `FlatPreHir` independently verifiable.
- **Drawbacks / Migration cost:** Both `PreviewBuilder` and `builder_v2` coexist behind `FISSION_BUILDER=v2` during `NB-04`–`NB-09`.
- **Superseded WIP branches:** Unmerged `PreviewBuilder` `lower_isolated` workaround branches (`fix/fcs-only-globals`, `fix/fcs-only-values`, `perf/fcs-only-second-build`) are superseded by this design. `feat/fcs-irreducible`'s shared `fission-midend-structuring/src/loop_analysis.rs` fix remains reusable.
