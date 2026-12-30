# fission-midend-normalize

The normalize owner (ADR 0012): the passes that rewrite a function's PreHIR
between the builder and the printer, folding arithmetic idioms, recovering
PHI joins, induction variables, flags, memory objects and types, and
removing what the lifted p-code left behind. It operates on PreHIR only
(`fission-midend-prehir`), never on HIR, and runs its passes in that crate's
action-pipeline framework.

Passes act on def-use, CFG, alias and type facts, not on lexical shortcuts
or binary identity (root `AGENTS.md`, rules 1 and 2). New behavior enters
through the pass registry in an existing owner directory
(`src/AGENTS.md`).

## What it owns

- **Entry points** (crate root): `normalize_hir_function`,
  `normalize_hir_function_with_context` (with a `NormalizeContext`: global
  symbols and protected landing-pad labels, installed only for the call by
  `NormalizeContextGuard`), and
  `normalize_hir_function_with_context_and_facts`, which also lends the
  pipeline a `DecompFacts` sink. `take_normalize_wave_stats` drains this
  thread's pass counters into a `NirBuildStats`.
- **Pass families** (one directory each; `src/AGENTS.md` has the ownership
  table):
  - `arith`: casts, flags, division and modulo by magic numbers,
    concatenation and subpieces, conditional moves, floating-point sign and
    NaN idioms, algebraic simplification;
  - `cleanup`: labels, temporaries, casts, copy runs, switch normalization,
    scratch liveness;
  - `analysis`: def-use, liveness, entry values and pure-expression keys
    shared by the other passes;
  - `global_opt`: SCCP, LICM, CSE, GVN at joins, memory SSA, redundant-load
    and dead-store elimination;
  - `types`: type inference and constraints, call-site and interprocedural
    signature propagation (API signatures from `fission-signatures`),
    entry-parameter promotion, variadic stack regions, procedure summaries;
  - `recovery`: PHI, flag and induction-variable recovery, `for`-loop
    folding, variable merge and split;
  - `memory`: stack slots, aggregate fields, pointer-arithmetic recovery,
    unions, and the canonical alias analysis;
  - `idioms`: branch hoisting, callee-save prologue cleanup, split flows;
  - `pipeline`: orchestration (`build_normalize_pipeline`,
    `run_normalize_pipeline`, the stage groups).
- **Alias query surface** (crate root): `AliasAnalysisContext`,
  `AliasResult`, `MemoryObjectId`, `ByteInterval`, `EscapeStatus`,
  `ProvenanceEvidence` and related types: memory-object identity and
  provenance-aware aliasing that replace variable-spelling heuristics.
- Individually callable passes used by the hosts:
  `apply_rule_normalization`, `apply_redundant_load_elimination`,
  `propagate_copies_in_runs`, `apply_callsite_type_prop_pass`,
  `split_register_named_variable_webs`, and others re-exported from
  `src/lib.rs`.

Among workspace crates it depends on `fission-core`, `fission-midend-core`,
`fission-midend-prehir` and `fission-signatures`. It must not reach into
builder internals, structuring policy or render output (`src/AGENTS.md`),
nor call HIR presentation (`scripts/check/owner_boundaries.sh`);
`scripts/check/pass_gate_patterns.sh` rejects function-name and address
branches here.

## Who uses it

`fission-pcode` (the midend orchestration runs the pipeline per function)
and `fission-decompiler` (normalizes callee bodies when it derives facts
from them).

## Testing

```bash
cargo nextest run -p fission-midend-normalize
cargo bench --profile quick-release -p fission-midend-normalize
```

Most tests sit beside the code in `src/`, because they exercise private
pass internals. `tests/integration/` is one test binary (`main.rs`) with a
module per concern:

- `canonical_alias_analysis`: the public alias-query surface and
  redundant-load elimination on hand-built PreHIR (identity under
  renaming, frame-slot overlap, escapes, width wraparound, SSA memory facts,
  a concrete-execution oracle for redundant-load elimination, and a
  precision and timing report).

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-midend-normalize`, `cargo check`; `scripts/check/owner_boundaries.sh`, `scripts/check/pass_gate_patterns.sh` |
| L1 | unit tests in `src/`; `tests/integration/`; `fission-pcode`'s midend tests |
| L2 | `benches/` (expression, statement and body normalization, copy runs, rule normalization, join coalescing on synthetic PreHIR; counting allocator) |
| L3 | `unsafe` is forbidden outside tests (`#![cfg_attr(not(test), forbid(unsafe_code))]`; tests use it only to set environment variables); no fuzz target |
| L4 | `fission_cli verify` (the verify gate) and FreshBench through `fission_cli decomp` |
