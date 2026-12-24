# Presentation guide

Scope: `crates/fission-presentation/` (ADR 0028; moved from
`fission-pcode/src/render/presentation/`).

Canonical policy:
- [`docs/adr/0011-hir-presentation-contract.md`](../../docs/adr/0011-hir-presentation-contract.md): what a pass may and may not do
- [`docs/adr/0028-presentation-crate-extraction.md`](../../docs/adr/0028-presentation-crate-extraction.md): why this is a crate and what it may depend on
- [`crates/fission-pcode/src/render/AGENTS.md`](../fission-pcode/src/render/AGENTS.md): the printer that consumes the polished tree

## What lives here

Readability-only polish of a **clone** of the structured `HirFunction`, run by
`fission-pcode::render::layered` just before HIR print, plus the structural
firewall (`invariants.rs`) that rolls a broken polish back. Public surface:
`apply_hir_presentation`, `apply_hir_presentation_with_globals`, and the
positional relabelling (`apply_positional_names`, `rename_variables`). Keep
pass helpers private.

| Path | Role |
|------|------|
| `lib.rs` | bounded fixed-point pass list (`apply_hir_presentation_passes`) + firewall call |
| `invariants.rs` | post-pass structural firewall (ADR 0011 §7) |
| `goto_recovery.rs`, `loop_folds.rs`, `switch_recovery.rs` | goto → if/while/for/switch shapes |
| `alias_propagation.rs`, `seed_folding.rs`, `inline.rs`, `stmt_folds.rs`, `var_rewrite.rs` | single-def / single-use folds |
| `condition_normalization.rs`, `cleanup.rs` | condition canonicalization, casts, dead pure assigns, unused locals |
| `counts.rs`, `purity.rs` | use counts and purity queries the passes share |
| `naming/` | deterministic semantic naming, run once after the fixed point |
| `positional_names.rs` | `a1`/`v1` names for what nothing else named (ADR 0011 §8), run by the renderer after everything that reads a name |
| `names.rs` | the one walker over every name a tree spells; extend it when the IR gains a place for a name |
| `tests.rs`, `naming/tests.rs` | tree-only tests |

Tests that assert on **printed C** live with the printer in
`crates/fission-pcode/src/render/presentation_tests.rs`: this crate cannot
depend on `fission-pcode`.

## Dependencies

`fission-midend-core` (IR types) and `rustc-hash` only. Never add
`fission-pcode`, `fission-midend-normalize`, `fission-midend-structuring` or
`fission-midend-prehir` (`scripts/check/owner_boundaries.sh` fails on it).
Semantic owners must not call into this crate either.

## Rules (do)

1. Clone before polish; never polish the caller's tree (the printer clones).
2. Keep semantic recovery in normalize/structuring.
3. Structural conditions only (def counts, purity, goto/label shape, truthiness).
4. Preserve single evaluation of calls/loads; reads of file-scope globals are loads.
5. A focused test for every new transform: tree-only here, printed-C in `fission-pcode`'s `presentation_tests.rs`.
6. **Measurement-only quality claims**: a new fold that claims readability needs a measured real-binary/row baseline and a remeasure, not synthetic IR alone. Fixture tests land mechanical coverage only.
7. Real-binary verification with `fission_cli decomp` and/or a full FreshBench M1 run ([`docs/BENCHMARK_FRESHBENCH.md`](../../docs/BENCHMARK_FRESHBENCH.md)) for a quality claim; report total or mean distance next to the perfect count.
8. Dead pure-assign elimination uses **whole-function** use counts (never subtree-local).
9. Rely on the `invariants.rs` firewall; on violation the polish is rolled back. A new pass that trips it is fixed or rejected, not exempted.
10. Prefer extending an existing pass over a new end-of-list special case.

## Rules (don't)

1. No function/address/binary/corpus special cases (`scripts/check/pass_gate_patterns.sh` scans this crate).
2. No multi-def alias fold; no multi-use call/load inline.
3. No required widening-cast peel.
4. No semantic oracle / benchmark retarget onto presentation-only output.
5. No nested dead-elim that drops branch defs still live after the if/loop.
6. No transforms invented from "common O0 shapes" without measured evidence, then labeled a quality win.
7. No second polish layer after the printer: new readability passes go in this crate's pass list (ADR 0028 §5).

## Validation

```bash
scripts/check/owner_boundaries.sh
cargo nextest run -p fission-presentation
cargo nextest run -p fission-pcode -- presentation layered globals
cargo nextest run -p fission-pcode
```

Structural firewall codes: `use_without_def`, `call_count_increased`,
`load_count_increased`, `empty_if_shell` (ADR 0011 §7).
