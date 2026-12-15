# Definition-scoped return type inference (#1503, phase 1 follow-up)

Status: approved by the owner on 2026-12-15 (short design).

## Intent

`return_type.rs` derives the function's return type from `return x` by reading
x's *first* assignment in tree order (`scan_def_types` / `DefEntry`). A reused
carrier (for example `rax` holding a pointer, then an index) gives the return
the type of whichever definition the walk met first, and swapping two
equivalent `if` arms can change it. Phase 1 (#1581, `def_scoped.rs`) already
computes, order-independently, the definitions that reach each copy and joins
them over a finite lattice with an explicit conflict top. This change makes
the return-type consumer read that evidence at each return site.

## Goals

- The return type candidates come from the definitions that reach each
  `return` site, joined over `TypeLattice`; equivalent arm permutations give
  the same result.
- A conflict (or an exhausted budget) does not publish a guessed type: the
  consumer keeps today's conservative behaviour for that function.

## Non-goals

- The binding pass (Unknown bindings), `pointer_roles.rs`, `constraint.rs`:
  later slices, each with its own measurement.
- Lifetime splitting of reused carriers, void-function detection, return
  width narrowing rules (`narrow_zero_extended_return_width` etc. keep their
  logic; only their definition lookup may move).

## Anti-goals

- No pointer invented through scalar arithmetic (#1492), no load/store width
  or ABI change, no change for functions whose returns have one definition.
- No quality claim without the measurement below.

## Approaches considered

- **A (chosen): return-type consumer first.** Treat each returned expression
  as a use; reuse the phase 1 reaching walk and lattice. Semantic-facing,
  small surface.
- B: switch the binding pass for non-conflicting cases. About 1% of bindings
  reach it; an earlier trial was mixed. Deferred.
- C: measure only, then pick. Folded into A as its first step.

## Order of work

1. Measure on main (Azure VM, not the shared Mac): over the FreshBench sample
   set, count functions where the first-definition return candidate differs
   from the reaching-definition join, by program and opt level. If the shape
   does not repeat in >=3 functions across 2 programs, stop and report.
2. ADR 0006 proposal (`docs/templates/DECOMPILER_CHANGE_PROPOSAL.md`) with
   the measured row anchor.
3. Expose per-return-site reaching-definition types from `def_scoped.rs`
   (one API, no second walk); switch `return_type.rs` candidate collection to
   it, falling back to the old path on conflict/exhaustion.
4. Tests: arm permutation, copy before source redefinition, loop-carried
   return, null/pointer join, pointer/integer conflict stays conservative,
   #1492 negative control. Each test fails without the fix.
5. Remeasure: same rows, sample set `sweep diff`, `verify --tier
   ground-truth` on changed functions; report checked runs.

## Left to the builder

Exact API shape in `def_scoped.rs`; how much of `return_type.rs`'s helper
family moves in this PR versus a follow-up, as long as each moved helper is
covered by a test.
