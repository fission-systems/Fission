# ADR 0035: SSA analyses are their own crate, fission-midend-ssa

**Status:** Proposed, 2026-12-21  
**Last verified:** 2026-12-21, against `origin/main` at `85de0ef8`  
**Related:** [ADR 0008](0008-nir-substrate-and-owner-boundaries.md),
[ADR 0012](0012-midend-rename-and-crate-extraction.md) (the extraction pattern),
[ADR 0028](0028-presentation-crate-extraction.md) (the same pattern for presentation),
[ADR 0029](0029-standard-crate-layout.md)

## Context

`crates/fission-pcode/src/midend/builder/` was about 115,000 lines, of which
about 80,000 are production code. Most of it is one strongly connected
cluster: about 62,000 lines in twelve units (`materialize`, `expr`, `control`,
`calls`, `memory`, `entry_analysis`, `init`, `join_web`, `ssa_emission`,
`ssa_lane_webs`, `state`, `debug`) that are inherent `impl PreviewBuilder`
blocks calling each other. An inherent impl must live in the crate that
defines its type, so that cluster cannot leave `fission-pcode` without first
taking `PreviewBuilder` apart.

Seven files outside the cluster never name `PreviewBuilder`: `scalar_ssa`,
`dynamic_guards`, `pointee_layout`, `ssa_value_numbering`, `ssa_value_facts`,
`ssa_recurrences` and `ssa_live_ranges`, with their test support. They read a
`PcodeFunction`, the CFG and the SSA form (`NirScalarSsa`, defined in
`fission-midend-core`), and the builder calls them; they never call back. A
copy of them compiled against `fission-midend-{core,prehir,structuring}`,
`fission-pcode-ir` and `fission-cspec` alone, once two small helpers came
along (`VarnodeKey`, 15 lines, and `resolve_call_target_address`, 24 lines,
both in `midend/support/`).

Inside `fission-pcode` that independence held only by convention, and the
crate-wide `#![allow(dead_code)]` in `fission-pcode/src/lib.rs` hid that four
of the seven (`ssa_value_numbering`, `ssa_value_facts`, `ssa_recurrences`,
`pointee_layout`) and most of `ssa_live_ranges` have no production caller:
only their own tests call them.

## Decision

1. The seven files, `ssa_test_support.rs` and the four `tests.rs` beside them
   move to the crate `crates/fission-midend-ssa` (14,851 lines, 140 unit
   tests). `support/call_target.rs` moves with them; `VarnodeKey` and its
   `From<&Varnode>` move to `varnode_key.rs`. `fission-pcode` re-exports both
   from their old paths and brings `scalar_ssa` and `ssa_live_ranges` into
   `builder` under their old module names, so no builder call site changes.
2. The crate's workspace dependencies are `fission-midend-core`,
   `fission-midend-prehir`, `fission-midend-structuring`, `fission-pcode-ir`
   and `fission-cspec`. It cannot see `fission-pcode` (the builder, normalize,
   the printer) and the compiler enforces that; `owner_boundaries.sh` also
   rejects a `fission_pcode`, normalize or presentation import in it.
3. The public surface is what `fission-pcode` calls:
   `build_scalar_ssa_with_dominators`, `validate_scalar_ssa_with_context`
   (and its error type), `values_crossing_barriers`,
   `resolve_lifted_direct_call_target`, `resolve_call_target_address` and
   `VarnodeKey`. Everything else stays `pub(crate)`.
4. The move is behavior-preserving: the decompiler output must be
   byte-identical before and after. Glob imports (`use super::*`) in the moved
   files become explicit imports of the same items, and `crate::midend::*`
   paths become the owner crates' paths to the same items
   (`crate::midend::HashMap` is `rustc_hash::FxHashMap`, the same type).
5. The dead code stays visible. The modules with test-only items carry
   `#[cfg_attr(not(test), allow(dead_code))]` in `lib.rs`, so the test build
   still reports truly dead code; the one item dead even there
   (`SsaValueNumbering::members`) carries its own `allow` with a note. Wiring
   these analyses in or deleting them is a separate decision.
6. Gates follow the crate: `pass_gate_patterns.sh` scans it, the
   targeted-test gate counts it, `select_affected_crates.py` treats it as
   core, and the Windows and macOS test jobs that ran these tests as part of
   `fission-pcode` now name it.

What this does not do: it does not move `ssa_emission`, `ssa_lane_webs`,
`ssa_dead_pieces` or `join_web` (they are `impl PreviewBuilder`), and it does
not change any analysis.

## Consequences

- "SSA analyses do not depend on the builder" becomes a dependency-graph fact
  instead of a convention, and new SSA analyses that need only p-code and the
  SSA form have a home where the builder's state cannot leak in.
- The analyses build and test without compiling `fission-pcode`, so an edit to
  them has a shorter edit-test loop. Whether this shortens the workspace build
  is not measured here; the builder cluster, the bulk of `fission-pcode`, is
  unchanged.
- The test-only analyses are now named as such in `lib.rs` instead of being
  hidden by a crate-wide allow.
- The rest of `builder/` (about 62,000 production lines) can be split only by
  decomposing `PreviewBuilder` first; that is future work and needs its own
  design.
