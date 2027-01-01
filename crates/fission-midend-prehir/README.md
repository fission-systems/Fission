# fission-midend-prehir

The midend's pre-structuring substrate (ADR 0012, ADR 0014): the mutable
flat PreHIR AST that the builder produces and normalize and structuring
rewrite, the action-pipeline framework those passes run in, value-set
analysis over PreHIR, and the conversion from PreHIR to the HIR that
`fission-midend-core` owns. It is not the DIR product (ADR 0014, ADR 0021).

`PreHir*` types are defined independently of `Hir*`, not as one type under
two names. The conversion lives here because this crate depends on
`fission-midend-core` and so sees both; the reverse edge would be a cycle.
Render and anything downstream of a finished decompile never depend on this
crate; they need only `HirFunction`.

## What it owns

- **`ir`** (re-exported at the crate root): `PreHirFunction`,
  `PreHirBinding`, `PreHirStmt`, `PreHirExpr`, `PreHirLValue`,
  `PreHirSwitchCase` and the operator enums; the block-level SSA-native
  `FlatPreHirFunction` contract (`BlockId`, `BindingId`, `StorageId`,
  `FlatStorage`, `FlatBinding`, `FlatBlock`, `FlatTerm`, `FlatAbiContract`,
  `FlatSideMetadata`) and its verifier `validate_flat_prehir` (ADR 0046); the
  conversions both ways (`prehir_stmts_to_hir_stmts`, `hir_stmts_to_prehir_stmts`,
  and the per-statement, per-expression and per-lvalue forms); and
  `validate_prehir_function` / `validate_prehir_stmts`, which report into
  `fission-midend-core`'s `StructuralValidationReport`.
- **`action_pipeline`**: the Ghidra-style pass framework. `Pass`, `PassCtx`,
  `fn_pass`; `ActionGroup` with `Repeat` (fixpoint) and `Gate`; `Pipeline`;
  `ActionPool` and `Rule` for a fixpoint rule sweep; size budgets
  (`PassBudget`, `hir_shape`, `is_large_hir_function`, ...) and the
  admission-gate limits in one place (`gates`); the reusable cleanup and
  gated-follow-up passes; and `GhidraActionConcept`, the clean-room map from
  Ghidra action concepts to Fission stages.
- **`vsa`**: value-set analysis. The `CircleRange` (wrapping interval) and
  `KnownBits` domains, `ValueFacts` (their reduced product, a research
  prototype), transfer functions over `PreHirExpr`, a worklist solver with
  widening, and `apply_jump_resolver_pass`, which refines `Switch`
  statements from the solved ranges (case counts, a singleton discriminant
  replaced by its case body).
- **`util`**: pure PreHIR helpers shared by the builder, normalize and
  structuring: expression typing and side-effect queries, logical folds,
  label cleanup, deterministic expression keys, temporary names, variable
  renaming, stack-view rewrites and expression-size budgets.
- **`stmt_dag`**: a memo for walks over the PreHIR statement graph.

Among workspace crates it depends on `fission-core` and
`fission-midend-core` only.

## Who uses it

`fission-pcode` (the builder and structuring hosts),
`fission-midend-normalize`, `fission-midend-structuring`, and `fission-dir`
(which evaluates `PreHirFunction` for `verify`).

## Testing

```bash
cargo nextest run -p fission-midend-prehir
cargo bench --profile quick-release -p fission-midend-prehir
```

Unit tests sit beside the code in `src/` (the pipeline, budget and gate
tests, the VSA domains and solver, the conversions, validation and the helpers);
the VSA reduced product keeps its tests in `src/vsa/value_facts/tests.rs`.
Public-API invariant and negative-control tests for `FlatPreHirFunction` live
in `tests/invariants.rs`.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-midend-prehir`, `cargo check` |
| L1 | unit tests in `src/`; the dependents' tests (`fission-pcode`, `fission-midend-normalize`, `fission-midend-structuring`) |
| L2 | `benches/` (shape and size gates, expression keys, logical folds, label cleanup, one action-pipeline pass on synthetic PreHIR; counting allocator) |
| L3 | `#![forbid(unsafe_code)]`; no fuzz target (no untrusted input is parsed here) |
| L4 | through `fission_cli decomp` and `fission_cli verify` (`fission-dir` evaluates PreHIR) |
