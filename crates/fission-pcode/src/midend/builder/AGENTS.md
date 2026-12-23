# Builder Area Guide

Scope: `crates/fission-pcode/src/midend/builder/`

## Role

Lift P-code blocks into HIR under `PreviewBuilder`: control flow, calls, memory, and unsupported surfaces. Telemetry for this stage flows into `NirBuildStats` (`crates/fission-midend-core/src/ir/build_stats.rs`); do not invent parallel counters.

Scalar SSA construction (`scalar_ssa`), its dynamic guards and the analyses over the SSA form (value numbering, value facts, recurrences, live ranges, pointee layout) live in `crates/fission-midend-ssa/` (ADR 0035), which cannot see `PreviewBuilder`; `mod.rs` brings `scalar_ssa` and `ssa_live_ranges` in under their old names. An analysis that needs builder state stays here; one that reads only p-code and the SSA form goes there.

## Indirect control surfaces

- `emit_unsupported_control_surface` materializes indirect call/branch/dispatcher surfaces when a target expression exists (or opaque `CallInd`), incrementing `indirect_surface_preserved_count` when the surface is preserved rather than collapsed to a single unsupported stub.
- Refinement of **which** targets are legal belongs with CFG facts (dominance, successor sets) and typed evidence — not ad hoc binary-specific naming.

## Materialization

- Prefer single-definition, dominance-respecting lowering in `materialize.rs` / terminators; large exploratory search must stay bounded and reflected in stats.
- Repeated binding, cursor, accumulator, or call-argument fixes should become reusable materialization contracts or shared def-use/type facts. Do not add row-shaped recovery branches in `materialize` or expression lowering.
- Builder may consume substrate CFG/calling-convention/type facts, but must not call normalize, structuring promotion, or render policy as a shortcut. If builder needs such a fact, move the fact into substrate first.

## Validation

```bash
cargo nextest run -p fission-pcode
cargo check -p fission-pcode
```
