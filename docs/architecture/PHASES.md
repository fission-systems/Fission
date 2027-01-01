# Decompiler phase specification

**Status:** describes the implementation on `main` (2026-12-15).
**Scope:** the decompile path from bytes to printed code, as `fission_cli decomp`
runs it. The verification tool (`fission-dir`, ADR 0021) and the emulator are
out of scope.

The ten phases below are a **reading aid**: a fixed vocabulary for saying which
phase owns an algorithm, what it takes and gives, which invariants are checked
where, and which loops iterate. They are not a plan to reorganize crates into
ten pieces. Where the code's execution order differs from the phase order, this
document says so instead of hiding it (see [Execution order](#execution-order-is-not-phase-order)).

Ownership rules stay where they are: [ARCHITECTURE.md](ARCHITECTURE.md) for
owners and the quality firewall, ADR 0008/0012 for the NIR owner boundaries,
ADR 0011/0015/0028 for HIR presentation. When this file and those disagree, they win
and this file is wrong.

The paths and symbols this file names are checked against the code: see
[Anchors](#anchors).

## Phase map

| Phase | Responsibility | Owner (crate / module) | Entry | Input → output |
|---|---|---|---|---|
| P0 | Analysis configuration and knowledge | `fission-core` (`PathConfig`), `fission-cspec`, `fission-decompiler` (request/config), `fission-static` (`FactStore`) | `seed_nir_render_options` (`crates/fission-cspec/src/lib.rs`) | `LoadedBinary` → `NirRenderOptions` (alias `MlilPreviewOptions`), `NirTypeContext`, `FactStore` |
| P1 | Binary loading and metadata | `fission-loader` (`loader/`), `fission-analysis-db` | `LoaderPipeline::load` (`crates/fission-loader/src/loader/pipeline.rs`) | bytes → `LoadedBinary`; `ProgramSnapshot` |
| P2 | Instruction decoding and lifting | `fission-sleigh` (`runtime/`), orchestrated by `fission-decompiler` (`pipeline/rust_sleigh/`) | `decode_rust_sleigh_pcode` (`crates/fission-decompiler/src/pipeline/rust_sleigh/decode.rs`) | `LoadedBinary` + address → `PcodeFunction` (`fission-pcode-ir`) |
| P3 | CFG and data-flow facts | `fission-midend-structuring` (`cfg_analysis/`), cached by `AnalysisStore` (`crates/fission-pcode/src/midend/pass/store.rs`) | `CfgFactCache::analyze` | successor/predecessor lists → dominators, postdominators, frontiers, SCCs, loops |
| P4 | SSA and def-use | `fission-midend-ssa` (`scalar_ssa.rs`; ADR 0035), emitted by `fission-pcode` (`midend/builder/ssa_emission.rs`) | `build_scalar_ssa_with_dominators` | `PcodeFunction` + CFG → `NirScalarSsa` |
| P5 | Type and variable recovery | `fission-midend-normalize` (`types/`, `recovery/variable_merge/`) | `apply_type_signature_fixed_point`, `run_stage_merge` | `PreHirFunction` → `PreHirFunction` (in place) |
| P6 | IR normalization and simplification | `fission-midend-normalize` (`pipeline/`) on the `fission-midend-prehir` action-pipeline framework | `run_normalize_pipeline` (`crates/fission-midend-normalize/src/pipeline/groups.rs`) | `PreHirFunction` → `PreHirFunction` (in place) |
| P7 | Control-flow structuring | `fission-midend-structuring` + the `fission-pcode` host (`midend/structuring/`, `midend/pass/`) | `CollapseDriver::run` (`crates/fission-pcode/src/midend/structuring/collapse_driver.rs`) | `PreviewBuilder` (CFG + lowered blocks) → `Vec<PreHirStmt>` |
| P8 | HIR construction and presentation | `fission-midend-prehir` (conversion), `fission-presentation` (ADR 0011, ADR 0028) | `printed_hir_tree` (`crates/fission-pcode/src/render/layered/mod.rs`) | `PreHirFunction` → `HirFunction` → presented `HirFunction` (a clone) |
| P9 | Final code output | `fission-pcode` (`render/lang/`), `fission-cli` (`cli/oneshot/`) | `render_final_surface` (`crates/fission-pcode/src/render/lang/mod.rs`); `record_to_json` (CLI) | presented `HirFunction` → code text + line mappings → CLI JSON record |

## Execution order is not phase order

The call chain for `decomp --addr` is
`run_oneshot` → `run_decompilation_rust_sleigh` → `render_with_rust_sleigh` →
`decompile_with_rust_sleigh_with_facts` (P2) → `finish_rust_sleigh_render` →
`render_nir_from_pcode_with_decomp_context_and_isolation` →
`render_nir_with_binary_and_context_output` →
`render_mlil_preview_with_binary_and_context_output`
(`crates/fission-pcode/src/midend/orchestrate.rs`), which runs P3–P9 for one
function. Inside it, three things run in a different order than the phase
numbers suggest:

1. **P3, P4 and P7 run inside one call, `PreviewBuilder::build_hir`, before
   P6.** `PreviewBuilder::new_with_binary` (`midend/builder/init.rs`) computes
   CFG facts and scalar SSA; `build_hir` lowers blocks and runs
   `CollapseDriver::run`, so structuring happens *before* normalization.
2. **The post-normalize "structuring pipeline" does nothing.** Its only pass,
   `PostStructuringCleanupPass` (`midend/structuring/passes/pipeline.rs`), is a
   shim that returns `Unchanged`; it exists as an extension point.
3. **P5 runs inside P6.** Type recovery and variable merging are stages of the
   normalize pipeline (the `type_early` and `merge` groups), not a separate
   phase after it. A few late type steps also run in `orchestrate.rs` after
   normalization (`apply_callsite_type_prop_pass`, the type-hint application).

The decompiler also loops across P2–P9: `render_nir_from_pcode_with_decomp_context_and_isolation`
re-renders up to 3 times when learned hints change, and a failed render is
re-decoded once in strict mode (`pipeline/rust_sleigh/pipeline.rs`).

Under the opt-in `FISSION_BUILDER=v2` switch (ADR 0046, NB-04/NB-08),
`orchestrate.rs` runs cleanly separated stages instead of `PreviewBuilder`:
`prepare_pcode_for_midend` → `run_builder_v2_and_fcs_stage`
(`builder_v2::build_flat_prehir` P3–P4 → `validate_flat_prehir` →
`structure_flat_prehir_by_fcs_detailed` P7 reading `&FlatPreHirFunction`
directly with no `StructuringHost`) → `normalize_and_finalize_prehir` (P6/P5) →
`overlay_and_render_hir` (P8/P9). Default mode (unset or `!= v2`) runs
`run_legacy_builder_stage` (`PreviewBuilder`) followed by the exact same
normalize and render stages, preserving default output byte-identically.

## Phases

### P0 — configuration and knowledge

- **Owns:** resource roots (`PathConfig::detect`; ADR 0022), calling-convention
  specs (`fission-cspec` loader), the per-binary render options
  (`seed_nir_render_options`), per-request configuration
  (`RustSleighDecompileConfig`, `DecompileRequest`), and static facts
  (`FactStore` in `fission-static/src/analysis/decomp/`).
- **Does not own:** any decision about a function body.
- **Invariants:** none checked here. **Loops:** none.

### P1 — loading and metadata

- **Owns:** format detection, load-spec selection, memory mapping, symbols and
  provenance (the five-step loader pipeline in ARCHITECTURE.md §`fission-loader`);
  the canonical program metadata snapshot (ADR 0010).
- **Entry:** `LoaderPipeline::load` → `LoadedBinary`. Unsupported families fail
  closed (ADR 0003).

### P2 — decoding and lifting

- **Owns:** SLEIGH decoding and p-code construction from compiled `.sla`
  ConstructTpl (`fission-sleigh`), the decode loop that follows resolved
  indirect branches (`run_indirect_branch_fixpoint`).
- **Output:** `DecodedPcodeFunction { function: PcodeFunction, .. }`.
- **Invariant check:** `PcodeFunction::validate` at the start of P3
  (`orchestrate.rs`); an invalid shape rejects the function.
- **Loop:** `MAX_DECODE_ROUNDS` = 8; stops on cancellation, a failed lift, or no
  new branch targets. It does not consult the work budget.

### P3 — CFG and data-flow facts

- **Owns:** edge classification, dominator and postdominator trees, dominance
  frontiers, SCCs, loop bodies, follow blocks (`fission-midend-structuring`
  `cfg_analysis/`). `fission-midend-core` holds no CFG facts; its `DecompFacts`
  is a sink trait for learned facts.
- **Where computed:** in `PreviewBuilder::new_with_binary` on the unpruned CFG
  (for SSA) and again on the CFG with irreducible edges removed; `AnalysisStore`
  recomputes them per `cfg_version` during structuring.
- **Loops:** dominator/postdominator fixed points without an explicit cap; they
  terminate because the sets only shrink.

### P4 — SSA and def-use

- **Owns:** scalar SSA construction (`build_scalar_ssa_with_dominators`) and SSA
  emission planning (`prepare_ssa_emission`).
- **Invariant check:** `SCALAR_SSA_STAGE` is used as a **gate**, not as a
  reported boundary: when it fails, or when irreducible edges exist, SSA emission
  is declined and the builder takes its non-SSA path. `ParallelCopySchedule` is
  checked only under `debug_assertions` or `VerifyEach`.
- Under `FISSION_BUILDER=v2` (ADR 0046), `builder_v2::build_flat_prehir` consumes
  `build_scalar_ssa_with_config` directly (with explicit `CallSiteSpec` effects
  from `derive_call_site_specs` and multi-entry landing-pad roots) and emits
  a `FlatPreHirFunction` checked by `validate_flat_prehir`.
- PreHIR def-use (`DefUseMap` in `fission-midend-normalize/src/analysis/defuse.rs`)
  belongs to P6, not here.

### P5 — type and variable recovery

- **Owns:** type inference, call-site type propagation, use-driven inference,
  type-constraint propagation, entry-parameter promotion
  (`fission-midend-normalize/src/types/`), variable merging
  (`recovery/variable_merge/`).
- **Loops:** `apply_type_signature_fixed_point` (cap
  `TYPE_SIGNATURE_FIXED_POINT_MAX_ROUNDS` = 6; stops on a round with no change or
  when a round returns to its starting fingerprint) inside `run_stage_merge`
  (cap 4, `MERGE_TYPE_MAX_ROUNDS`; stops when variable merging changes nothing).

### P6 — normalization and simplification

- **Owns:** everything `run_normalize_pipeline` runs on PreHIR. The pipeline is
  built by `build_normalize_pipeline` as nine action groups, in this order:
  `proto_recovery`, `deadcode_dynamic`, `type_early`, `stackstall`,
  `heritage_value_recovery`, `memory_recovery`, `merge`, `block_structure_1`,
  `cleanup` (pinned by `normalize_pipeline_has_ghidra_ordered_groups`).
- **Repeat mode:** every group is `Repeat::Once`. Iteration lives inside
  stages: the P5 loops above and the cleanup round limits (`PassBudget.round_limit`
  12 or 16, 6 for bodies over 500 statements).
- **Between groups:** the pipeline stops on cancellation or an exhausted work
  budget (`fission_core::work_budget`, stage `Normalize`).
- **Invariant checks:** `PREHIR_BUILD_STAGE` before (after the build) and
  `PREHIR_STAGE` after normalization, both in `orchestrate.rs`. Under
  `FISSION_VERIFY_IR=each`, `run_normalize_pipeline` drives the pipeline
  through `Pipeline::run_with_mode`, so each pass's `PassContract` is checked
  before and after it; the first violation is recorded without changing the
  output, and cancellation or an exhausted budget stops between groups.

### P7 — control-flow structuring

- **Owns:** region legality and collapse (`StructureGraph`, `RegionProof`,
  `CollapseDriver`; ARCHITECTURE.md §Structuring Model).
- **Passes**, registered on a `PassManager` with `RepeatMode::Once` and one
  round: `EarlyReturnPass`, `IrreducibleReductionPass`, `SeseStructuringPass`,
  `OrphanGotoRepairPass` (`crates/fission-pcode/src/midend/pass/structuring.rs`).
  Under the research switch `FISSION_FCS=only` the round is `EarlyReturnPass`
  and `FcsOnlyPass`: FCS is the only structurer, and a body it declines prints
  its gotos (`add_structuring_passes`). Under `FISSION_BUILDER=v2` (ADR 0046),
  `orchestrate.rs` bypasses `PassManager` and `StructuringHost` entirely by
  calling `structure_flat_prehir_by_fcs_detailed` on `&FlatPreHirFunction`.
  `MAX_STRUCTURING_PASSES` = 6 caps the count (CI: `scripts/check/max_structuring_passes.sh`).
- **Invariant checks:** `STRUCTURING_CFG` on entry; `STRUCTURING_OUTPUT` (or
  `STRUCTURING_CFG` when no structured body exists) on exit; under `VerifyEach`
  each pass's `PassContract` before and after it.
- **Budget:** structuring degrades to linear output when the work budget or
  cancellation stops region proofs.

### P8 — HIR construction and presentation

- **Owns:** PreHIR → HIR conversion (`prehir_stmts_to_hir_stmts`,
  `PreHirFunction::into_hir_function`) and readability-only presentation
  (`apply_hir_presentation_with_globals`) under ADR 0011: same effect count and
  order, clone-only, structural firewall.
- **Invariant checks:** `HIR_STAGE` after conversion; presentation restores the
  pre-presentation tree if its own check fails.
- **Loop:** presentation repeats up to 16 times until a round changes nothing.

### P9 — final output

- **Owns:** printing the presented HIR (`render_final_surface`) and the CLI
  record (`record_to_json`, ADR 0001: the CLI JSON contract is the product
  surface). P9 makes no semantic decision (ARCHITECTURE.md §Non-Goals).

## Invariants and validation

Defined in `crates/fission-midend-core/src/ir/validation.rs`.

- `IrStage`: `Pcode`, `ScalarSsa`, `SsaEmission`, `CfgStructuring`, `PreHir`, `Hir`.
- `IrInvariant`: `CfgEdgeSymmetry`, `SsaShapeAndDominance`, `PhiEdgeCoverage`,
  `StorageAccessPieces`, `ParallelCopySchedule`, `BindingScope`,
  `LabelGotoResolution`, `StructuredControlExits`, `EffectRepresentation`,
  `ParamLocalDisjointness`.

| Invariant set | Checked at | Members |
|---|---|---|
| `SCALAR_SSA_STAGE` | P4 (as a gate) | CfgEdgeSymmetry, SsaShapeAndDominance, PhiEdgeCoverage, StorageAccessPieces, EffectRepresentation |
| `STRUCTURING_CFG` | P7 entry, and exit without a structured body | CfgEdgeSymmetry |
| `STRUCTURING_OUTPUT` | P7 exit | CfgEdgeSymmetry, LabelGotoResolution, StructuredControlExits, EffectRepresentation |
| `PREHIR_BUILD_STAGE` | after the build, before P6 | BindingScope, LabelGotoResolution, StructuredControlExits, EffectRepresentation |
| `PREHIR_STAGE` | after P6 | `PREHIR_BUILD_STAGE` + ParamLocalDisjointness |
| `HIR_STAGE` | P8, after conversion | same as `PREHIR_STAGE` |

`ValidationMode` comes from `FISSION_VERIFY_IR`: unset or unrecognized →
`StageBoundary`; `off|0|false|none` → `Off`; `each|all|1|true|verify-each|verify_each`
→ `VerifyEach`. Outside `VerifyEach` a boundary violation is counted, not fatal:
it lands in `NirBuildStats::ir_invariant_violation_count`, so a finding never
costs the function its output.

Known gaps, as of this revision:
- `IrStage::Pcode` is never constructed; P2's output is checked by
  `PcodeFunction::validate`, which reports outside this framework.
- These checks are **structural**. They are not semantic evidence; semantic
  equivalence is `fission_cli verify`'s call (ADR 0018, ADR 0021).

## Iterative loops

| Loop | Phase | Cap | Stops on | Recorded in `NirBuildStats` (pending #2425) |
|---|---|---|---|---|
| decode / indirect-branch follow (`run_indirect_branch_fixpoint`) | P2 | `MAX_DECODE_ROUNDS` = 8 | cancellation, failed lift, no new targets | no |
| dominator / postdominator sets | P3 | none (monotone) | no change | no |
| normalize action groups | P6 | `Repeat::Once` | one pass over the group; pipeline stops on cancellation or budget | `fixpoint_metrics["group:<name>"]` (#2425) |
| type-signature fixed point (`apply_type_signature_fixed_point`) | P5 | 6 | no change, or fingerprint cycle | `fixpoint_metrics["type_signature"]` (#2425) |
| merge/type loop (`run_stage_merge`) | P5 | 4 | variable merge changes nothing | `fixpoint_metrics["merge_type"]` (#2425) |
| cleanup rounds (`PassBudget.round_limit`) | P6 | 12 / 16, 6 for > 500 statements | no change | no |
| structuring `PassManager` | P7 | `RepeatMode::Once`, 1 round | one round | no |
| HIR presentation | P8 | 16 | no change | no |
| render feedback (`render_nir_from_pcode_with_decomp_context_and_isolation`) | P2–P9 | 3 | learned hints unchanged | no |

## Timing coverage

`NirBuildStats` carries four wall-clock durations. They **nest**; adding them
up counts time twice:

| Field | Covers |
|---|---|
| `build_duration_ms` | build start to the end of normalization: P3, P4, P7 **and** P6 |
| `structuring_duration_ms` | P7 inside the build (part of `build_duration_ms`); under `FISSION_BUILDER=v2`, times `structure_flat_prehir_by_fcs_detailed` directly |
| `normalize_duration_ms` | P6 plus post-structuring cleanup and the HIR conversion (part of `build_duration_ms`) |
| `render_duration_ms` | P8 presentation and P9 printing, after the build |

Per-pass time and change counts are in `NirBuildStats::pass_metrics` (normalize
passes only). Pass times nest too: a stage pass such as `merge` includes the
passes it runs. The `pcode-stages` bundle's `pass_report` (pending #2430)
splits the durations into disjoint phases. P0–P2 are not covered by these fields; the
decoder keeps its own evidence in `RustSleighPipelineEvidence`.

## Consolidation candidates

Duplicated analysis found while writing this file. Each is a candidate, not a
decision; merging one needs its own PR with the usual evidence.

1. **Follow-block computation, twice.** `AnalysisStore::ensure_up_to_date`
   (`crates/fission-pcode/src/midend/pass/store.rs`) re-implements
   `compute_follow_blocks` (`crates/fission-midend-structuring/src/cfg_analysis/mod.rs`):
   same trace-DAG rule (≤ 500 blocks), same postdominator fallback, same
   frontier-witness test.
2. **`CfgAnalysis` built twice from the same edges.** `AnalysisStore` calls
   `CfgFactCache::analyze`, which already builds a `CfgAnalysis`, and then
   `CfgAnalysis::analyze` again.
3. **Three dominator computations.** `DomTree::analyze` (dominator sets),
   `ImmDomTree::compute` (Cooper idoms with a super-root) and the private
   `Dominance::analyze` in `fission-midend-ssa/src/scalar_ssa.rs`, which carries its own
   `compute_rpo` and `cooper_intersect`. The SSA one differs on purpose (single
   root, unreachable blocks left without an idom), so only the helpers are
   shared candidates.
4. **CFG facts recomputed on the same pruned graph** by the builder and then by
   `AnalysisStore`.

The two def-use trackers (`DefUseMap` on PreHIR, `DefUseTracker` on p-code in
`fission-pcode-ir`) work on different IRs and record different things; they
are not duplicates.

## Adding an algorithm

1. Name its phase and owner from the table above. If no phase fits, the
   proposal says why (ADR 0006 template, "owner proof").
2. Put it in an existing pass or loop by default (AGENTS.md core rule 5). A new
   structuring pass counts against `MAX_STRUCTURING_PASSES`.
3. Declare its contract: the `PassContract` (required/guaranteed invariant sets)
   or, for a loop, its cap and stop conditions, and record the loop's outcome in
   `NirBuildStats::fixpoint_metrics` (pending #2425).
4. Add a test at the phase boundary it changes, and update this file's tables
   and [Anchors](#anchors) in the same PR.

## Anchors

Each line names a file and an identifier that must appear in it. A rename or a
move that leaves this file stale fails the check.

<!-- phase-spec-anchors:begin -->
```text
crates/fission-cspec/src/lib.rs seed_nir_render_options
crates/fission-core/src/core/path_config.rs PathConfig
crates/fission-decompiler/src/pipeline/rust_sleigh/config.rs RustSleighDecompileConfig
crates/fission-decompiler/src/orchestration/request.rs DecompileRequest
crates/fission-static/src/analysis/decomp/facts.rs FactStore
crates/fission-loader/src/loader/pipeline.rs LoaderPipeline
crates/fission-analysis-db/src/snapshot.rs ProgramSnapshot
crates/fission-decompiler/src/pipeline/rust_sleigh/pipeline.rs decompile_with_rust_sleigh_with_facts
crates/fission-decompiler/src/pipeline/rust_sleigh/decode.rs decode_rust_sleigh_pcode
crates/fission-decompiler/src/pipeline/rust_sleigh/decode.rs run_indirect_branch_fixpoint
crates/fission-decompiler/src/pipeline/rust_sleigh/decode.rs MAX_DECODE_ROUNDS
crates/fission-sleigh/src/runtime/lift.rs lift_raw_pcode_function_with_context_and_memory_context
crates/fission-decompiler/src/pipeline/rust_sleigh/render_finish.rs finish_rust_sleigh_render
crates/fission-decompiler/src/rendering/render.rs render_nir_from_pcode_with_decomp_context_and_isolation
crates/fission-pcode/src/midend/orchestrate.rs render_nir_with_binary_and_context_output
crates/fission-pcode/src/midend/orchestrate.rs render_mlil_preview_with_binary_and_context_output
crates/fission-midend-structuring/src/cfg_analysis/mod.rs CfgFactCache
crates/fission-midend-structuring/src/cfg_analysis/mod.rs compute_follow_blocks
crates/fission-pcode/src/midend/pass/store.rs AnalysisStore
crates/fission-pcode/src/midend/builder/init.rs new_with_binary
crates/fission-midend-ssa/src/scalar_ssa.rs build_scalar_ssa_with_dominators
crates/fission-midend-ssa/src/scalar_ssa.rs cooper_intersect
crates/fission-pcode/src/midend/builder/ssa_emission.rs prepare_ssa_emission
crates/fission-midend-normalize/src/pipeline/run.rs apply_type_signature_fixed_point
crates/fission-midend-normalize/src/pipeline/stages.rs run_stage_merge
crates/fission-midend-prehir/src/action_pipeline/budget.rs TYPE_SIGNATURE_FIXED_POINT_MAX_ROUNDS
crates/fission-midend-prehir/src/action_pipeline/gates.rs MERGE_TYPE_MAX_ROUNDS
crates/fission-midend-normalize/src/pipeline/groups.rs run_normalize_pipeline
crates/fission-midend-normalize/src/pipeline/groups.rs build_normalize_pipeline
crates/fission-midend-normalize/src/pipeline/groups.rs normalize_pipeline_has_ghidra_ordered_groups
crates/fission-midend-prehir/src/action_pipeline/group.rs ActionGroup
crates/fission-pcode/src/midend/structuring/collapse_driver.rs CollapseDriver
crates/fission-pcode/src/midend/structuring/passes/pipeline.rs PostStructuringCleanupPass
crates/fission-pcode/src/midend/pass/manager.rs MAX_STRUCTURING_PASSES
crates/fission-pcode/src/midend/pass/manager.rs PassManager
crates/fission-pcode/src/midend/pass/structuring.rs EarlyReturnPass
crates/fission-pcode/src/midend/pass/structuring.rs IrreducibleReductionPass
crates/fission-pcode/src/midend/pass/structuring.rs SeseStructuringPass
crates/fission-pcode/src/midend/pass/structuring.rs OrphanGotoRepairPass
crates/fission-pcode/src/midend/pass/structuring.rs add_structuring_passes
crates/fission-pcode/src/midend/pass/structuring.rs FcsOnlyPass
crates/fission-midend-prehir/src/ir/convert.rs prehir_stmts_to_hir_stmts
crates/fission-midend-prehir/src/ir/function.rs into_hir_function
crates/fission-pcode/src/render/layered/mod.rs printed_hir_tree
crates/fission-presentation/src/lib.rs apply_hir_presentation_with_globals
crates/fission-pcode/src/render/lang/mod.rs render_final_surface
crates/fission-cli/src/cli/oneshot/rust_decomp/serialize.rs record_to_json
crates/fission-midend-core/src/ir/validation.rs IrInvariantSet
crates/fission-midend-core/src/ir/validation.rs FISSION_VERIFY_IR
crates/fission-midend-core/src/ir/build_stats.rs build_duration_ms
crates/fission-midend-core/src/ir/build_stats.rs pass_metrics
crates/fission-midend-normalize/src/analysis/defuse.rs DefUseMap
crates/fission-pcode-ir/src/pcode/optimizer/passes/def_use.rs DefUseTracker
crates/fission-midend-prehir/src/ir/flat.rs FlatPreHirFunction
crates/fission-midend-prehir/src/ir/flat_verify.rs validate_flat_prehir
crates/fission-midend-structuring/src/fcs/flat_adapter.rs structure_flat_prehir_by_fcs_detailed
crates/fission-midend-ssa/src/call_effects.rs derive_call_site_specs
crates/fission-midend-ssa/src/scalar_ssa.rs build_scalar_ssa_with_config
crates/fission-pcode/src/midend/builder_v2/mod.rs build_flat_prehir
```
<!-- phase-spec-anchors:end -->
