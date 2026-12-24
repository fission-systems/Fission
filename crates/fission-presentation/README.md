# fission-presentation

The HIR presentation owner (ADR 0011, ADR 0028): readability-only polish of
a clone of the structured `HirFunction`, run just before HIR print, and the
structural firewall that rolls a broken polish back. Semantic recovery stays
in normalize and structuring; this crate only changes how an
already-recovered function reads.

## API

- `apply_hir_presentation(func)`: polish `func` in place.
- `apply_hir_presentation_with_globals(func, globals)`: the same, told which
  names are file-scope globals, so a store to a global is never treated as a
  dead assignment.

- `apply_positional_names(func, kept, is_file_scope)` and
  `rename_variables(func, renames)`: print every parameter and local that
  `kept` does not name, and no function or global shares, as `a1`, `a2`, ...
  by position and `v1`, `v2`, ... in declaration order (ADR 0011 §8). It is a
  relabelling, run after the polish.

Everything else is private. The polish runs a bounded fixed point (at most
16 rounds) of structural passes:

- goto shapes to `if`/`else`, `while`, `for` and `switch` (`goto_recovery`,
  `loop_folds`, `switch_recovery`, which recovers a switch lowered to an
  `if` chain);
- single-definition and single-use folds (`alias_propagation`,
  `seed_folding`, `inline`, `stmt_folds`, `var_rewrite`);
- condition canonicalization, cast simplification, dead pure assignments
  (by whole-function use counts) and unused locals
  (`condition_normalization`, `cleanup`);

then semantic naming once (`naming`: placeholder names replaced by names
inferred from pointer, libc-argument and loop-counter use).

`invariants` compares the polished tree with the clone taken before it and
restores the clone on any violation: `use_without_def`,
`call_count_increased`, `load_count_increased`, `empty_if_shell` or
`dangling_goto`. Calls and loads keep their evaluation count and order.

Among workspace crates it depends on `fission-midend-core` only; it must
not depend on `fission-pcode` or the normalize, structuring or PreHIR
crates, and those must not call it (`scripts/check/owner_boundaries.sh`).

## Who uses it

`fission-pcode`'s layered renderer (`src/render/layered/`) calls
`apply_hir_presentation_with_globals` on a clone of the tree it prints.

## Testing

```bash
cargo nextest run -p fission-presentation
cargo bench --profile quick-release -p fission-presentation
```

The crate has no `tests/` directory: its tests are tree-only unit tests in
`src/` (`src/tests.rs`, `src/naming/tests.rs`, and beside the firewall and
the alias and condition passes), since every pass is private. Tests that
assert on printed C need the printer, which this crate cannot depend on;
they live in `fission-pcode`'s `src/render/presentation_tests.rs`.

## Verification obligations

| Level | Applies as |
|---|---|
| L0 | `cargo fmt --check`, `cargo clippy -p fission-presentation`, `cargo check`; `scripts/check/owner_boundaries.sh`, `scripts/check/pass_gate_patterns.sh` |
| L1 | unit tests in `src/`; `fission-pcode`'s `presentation_tests.rs` (printed C) |
| L2 | `benches/` (`apply_hir_presentation` with and without globals on synthetic HIR at two sizes, against a plain clone; counting allocator) |
| L3 | `#![forbid(unsafe_code)]`; the firewall rolls back any polish that breaks its invariants; no fuzz target |
| L4 | `fission_cli decomp` on real binaries and FreshBench; a readability claim needs a measured before/after (`AGENTS.md`) |
