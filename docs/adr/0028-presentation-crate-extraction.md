# ADR 0028: HIR presentation is its own crate, `fission-presentation`

**Status:** Accepted, 2026-12-15 (owner accepted in #2441)  
**Last verified:** 2026-12-15, against `origin/main` at `d6a823a45`  
**Amends:** [ADR 0011](0011-hir-presentation-contract.md) (where presentation
lives; the contract itself is unchanged)  
**Related:** [ADR 0008](0008-nir-substrate-and-owner-boundaries.md),
[ADR 0012](0012-midend-rename-and-crate-extraction.md) (the same extraction
pattern for normalize and structuring), [ADR 0015](0015-single-output-surface.md)

## Context

ADR 0011 placed HIR presentation (the readability-only polish applied to a
clone of the structured tree before HIR print) in
`crates/fission-pcode/src/render/presentation/`. It has grown to about 7,100
lines of passes plus a 4,400-line test file, and further readability work is
planned there.

Inside `fission-pcode` the module boundary was enforced only by convention and
by `scripts/check/owner_boundaries.sh`. The production code already needed
nothing from `fission-pcode`: every type it reads (`HirFunction`, `HirStmt`,
`HirExpr`, `NirType`, `NirBinding`, ...) is defined in `fission-midend-core`
and reached through `render`'s re-export bridge. Its only caller is
`render::layered`.

## Decision

1. Presentation moves, unchanged, to the crate `crates/fission-presentation`.
   Its only workspace dependency is `fission-midend-core`. It cannot see the
   printer, PreHIR, normalize or structuring, and the compiler enforces that.
2. The public surface is `apply_hir_presentation` and
   `apply_hir_presentation_with_globals`. Pass helpers stay private to the
   crate. The structural firewall (`invariants.rs`) moves with the passes and
   still runs inside `apply_hir_presentation_with_globals`. The rollback
   behavior is unchanged.
3. `fission-pcode::render` keeps the printer and calls the crate on a clone,
   as before. Tests that assert on printed C stay in `fission-pcode`
   (`render/presentation_tests.rs`), because the presentation crate cannot
   depend on the printer. Tree-only tests move into the crate.
4. The extraction is a pure move: the emitted C must be byte-identical before
   and after.
5. New presentation passes go in this crate under ADR 0011's contract. A
   second post-print or post-presentation layer is not added: two firewalls
   and an ordering contract between them would cost more than they buy.
6. Gates follow the crate: `owner_boundaries.sh` forbids
   normalize/structuring/PreHIR/pcode imports in it and forbids semantic owners
   from importing it; `pass_gate_patterns.sh` scans it; the targeted-test gate
   counts it.

## Consequences

- The ADR 0011 boundary ("no normalize/structuring imports from presentation")
  becomes a dependency-graph fact instead of a grep.
- `fission-presentation` builds and tests without the printer and builder, so a
  presentation change has a shorter edit-test loop.
- Presentation tests are split across two crates by whether they need the
  printer. A pass usually needs both kinds of test.
- ADR 0011 §1 and §4 text that names `render/presentation` or
  `render/hir_presentation` now means this crate.
