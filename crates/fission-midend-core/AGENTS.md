# fission-midend-core Agent Guide

Generated: 2026-12-15
Scope: `crates/fission-midend-core`

## Overview

The midend shared substrate (ADR 0012, Phase D): the structured `Hir*` IR types, the shared declaration/type metadata (`NirType`, `NirBinding`, ...), `NirBuildStats`, pure HIR helpers, and shared label sentinels. The pre-structuring counterpart (`PreHir*`, the action pipeline, VSA) lives in `fission-midend-prehir`, which depends on this crate, not the reverse.

## Module Map

| Module | Path | Purpose |
|---|---|---|
| `ir` | `src/ir/` | Structured IR substrate: `Hir*` surface types and canonical telemetry |
| `util` | `src/util/` | Pure HIR helpers shared by normalize / structuring / builder hosts |
| `wave_stats` | `src/wave_stats.rs` | Counters for midend quality-wave passes (merged into `NirBuildStats`) |
| `labels` | `src/labels.rs` | Shared label / sentinel strings used across structuring and print surfaces |
| `abi_param` | `src/abi_param.rs` | Parameter-slot naming helpers used by normalize entry-param promotion |
| `operand_metatypes` | `src/operand_metatypes.rs` | Per-thread operand-metatype binding names shared between builder and type flow |
| `vector` | `src/vector.rs` | Shared, explicitly shaped vector metadata for HIR/PreHIR |

## Key Invariants

1. **`NirBuildStats` is the canonical telemetry contract** (`src/ir/build_stats.rs`) — no parallel counters (root `AGENTS.md`, "Where to look").
2. **Dependency direction** — this crate depends on `fission-core` and `fission-loader` only among workspace crates; `fission-midend-prehir` depends on it. Do not add an edge to prehir, normalize or structuring.
3. **Render needs only this crate** — the printer consumes `HirFunction`, never `PreHirStmt`, so keep AST types that only normalize/structuring need out of here (`src/lib.rs` doc).
4. **No benchmark identity in midend production rules** (ADR 0006 / 0007, ADR 0012 §4).
5. **Deterministic output** wherever it feeds snapshots or metrics (root rule 4).
6. A PR that touches `.rs` here must add a test (`scripts/ci/targeted_test_gate.sh`).

## Build / Test Commands

```bash
cargo check -p fission-midend-core
cargo nextest run -p fission-midend-core
cargo check -p fission-pcode && cargo check -p fission-decompiler   # dependents
```

## References

- ADR 0012 (midend rename and crate extraction), ADR 0014 (PreHIR substrate vs DIR product), ADR 0015 (single output surface)
- `crates/fission-midend-prehir/`, `crates/fission-midend-normalize/`, `crates/fission-midend-structuring/`
- Root `AGENTS.md` — repository rules that override anything here
