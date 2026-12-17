# fission-midend-core

The midend's shared substrate (ADR 0012): the structured `Hir*` IR that the
printer consumes, the declaration and type metadata both halves of the
midend share (`NirType`, `NirBinding`, ...), the `NirBuildStats` telemetry
contract, and pure HIR helpers. The pre-structuring half (`PreHir*`, the
action pipeline, VSA) lives in `fission-midend-prehir`, which depends on this
crate, not the reverse; anything downstream of a finished decompile compiles
this crate without the PreHIR types.

## What it owns

- **`ir`** (re-exported at the crate root):
  - the HIR tree: `HirFunction`, `HirStmt`, `HirExpr`, `HirLValue`,
    `HirSwitchCase`, `HirUnaryOp`, `HirBinaryOp`, and the origin tags
    `StmtOrigin` / `CallOrigin`;
  - shared metadata: `NirType`, `NirBinding`, procedure summaries and typed
    object/surface facts (`ProcedureSummary`, `TypedFactStore`, ...);
  - typed scalar-SSA facts (`SsaValue`, `SsaPhiOperand`, `SsaHighVariable`,
    ...) and `inference` (`SsaVarId`, `TypeEquivalenceClass`);
  - render and build options: `NirRenderOptions`, `ResourceLimits`,
    `NirFunctionHints`, the type-context and preview option structs;
  - `NirBuildStats`, the one canonical telemetry contract (no parallel
    counters), with `ResourceUsage` for the work limits actually used;
  - structural validation: `IrInvariant`, `PassContract`,
    `validate_hir_function`, `validate_cfg_edges`, ... with typed
    `StructuralViolation` reports;
  - string-literal spelling (`narrow_string_literal`,
    `utf16_string_literal`, ...);
  - `DecompFacts`, the trait through which normalize and structuring record
    discovered hints without depending on `fission-decompiler`.
- **`util`**: pure HIR helpers shared by normalize, structuring and the
  builder hosts: expression typing and side-effect queries, logical folds
  (`fold_logical_chain`, `simplify_logical_expr`, `negate_expr`,
  `strip_casts`), label cleanup, deterministic expression keys
  (`format_expr_key`, `format_lvalue_key`), temporary names and variable
  renaming.
- **`labels`**: label and sentinel strings shared by structuring and print
  (`SWITCH_FALLTHROUGH_SENTINEL`, the unrecovered-argument and
  indirect-jump markers).
- **`wave_stats`**: per-thread counters for midend quality-wave passes,
  merged into `NirBuildStats`.
- **`abi_param`** (`AbiState`, `float_param_bits_for_name`),
  **`operand_metatypes`** (per-thread metatype binding names), **`vector`**
  (`VectorType`, `LaneType`) and **`fast_hash`** (`FastMap`).

Among workspace crates it depends on `fission-core` and `fission-loader`
only.

## Who uses it

`fission-midend-prehir`, `fission-midend-normalize`,
`fission-midend-structuring`, `fission-presentation`, `fission-pcode` (the
printer and the builder host), `fission-decompiler`, `fission-static`,
`fission-dir` and `fission-cspec`.

## Testing

```bash
cargo nextest run -p fission-midend-core
cargo bench --profile quick-release -p fission-midend-core
```

Unit tests sit beside the code in `src/` (they reach private helpers).
`tests/boundary.rs` reads the workspace manifests and checks that the
lower-layer substrate crates (`fission-midend-core`, `fission-cspec`) reach
no higher-layer crate (`fission-pcode`, `fission-decompiler`,
`fission-cli`, ...) through normal or build dependencies; a second test
checks its own manifest parser.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-midend-core`, `cargo check` |
| L1 | unit tests in `src/`; `tests/boundary.rs`; the dependents' tests (`fission-pcode`, the other `fission-midend-*` crates) |
| L2 | `benches/` (expression keys and typing, logical folds, label cleanup, renaming on synthetic HIR; counting allocator) |
| L3 | `#![forbid(unsafe_code)]`; no fuzz target (no untrusted input is parsed here) |
| L4 | through `fission_cli decomp` and `fission_cli verify`, whose output is this crate's HIR |
