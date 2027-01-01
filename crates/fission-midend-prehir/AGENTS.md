# fission-midend-prehir Agent Guide

Generated: 2026-12-15
Scope: `crates/fission-midend-prehir`

## Overview

The mutable flat PreHIR AST used by static normalize and structuring (ADR 0014). It owns the `PreHir*` structured-IR types (independently defined from `Hir*`, not the same type under two names), the PreHIR-typed action-pipeline framework, PreHIR-typed VSA, and PreHIR-typed pure helpers, plus `prehir_stmts_to_hir_stmts`. It is **not** the DIR product (ADR 0014, ADR 0021).

## Module Map

| Module | Path | Purpose |
|---|---|---|
| `ir` | `src/ir/` | `PreHir*` types, `FlatPreHirFunction` contract (`flat.rs`, `flat_verify.rs`; ADR 0046), and the `PreHirFunction -> HirFunction` conversion |
| `action_pipeline` | `src/action_pipeline/` | Ghidra-style action pipeline framework for the NIR decompiler |
| `vsa` | `src/vsa/` | PreHIR-typed value-set analysis |
| `util` | `src/util/` | Pure PreHIR helpers shared by builder / normalize / structuring hosts |
| `stmt_dag` | `src/stmt_dag.rs` | Memo for walks over the PreHIR statement graph |

## Key Invariants

1. **Dependency direction** — depends on `fission-core` and `fission-midend-core`; used by `fission-pcode` (`builder`/`structuring`), `fission-midend-normalize`, `fission-midend-structuring`, and `fission-dir` (checked side).
2. **Never reached from render/printer or anything downstream of a finished decompile** — those need only `fission-midend-core`'s `HirFunction` (`src/lib.rs` doc). Do not make render depend on this crate.
3. **No assurance or emulator coupling** — ADR 0014 §6 puts prehir/normalize helpers outside the verification stack.
4. `scripts/ci/targeted_test_gate.sh` requires a test for changes under `fission-midend-{core,normalize,structuring}`, not this crate; a test must still fail without its fix (root `AGENTS.md`).
5. Fix behavior at the canonical owner, no function-name/address/binary-path branches (root rules 1–2).

## Build / Test Commands

```bash
cargo check -p fission-midend-prehir
cargo nextest run -p fission-midend-prehir
cargo nextest run -p fission-pcode   # then the other fission-midend-* crates
```

## References

- ADR 0012, ADR 0014, ADR 0021
- `crates/fission-midend-core/` (HIR substrate), `crates/fission-midend-normalize/`, `crates/fission-midend-structuring/`
- Root `AGENTS.md` — repository rules that override anything here
