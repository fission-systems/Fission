//! Guarded-tail free-function owner (ADR 0012).
//!
//! Types, pure HIR helpers, promote entry, canonicalize/execution bodies,
//! and suffix-window with-diag owners.

pub mod bodies;
pub mod body_index;
pub mod promote;
pub mod pure_hir;
pub mod suffix_window;
pub mod types;

pub use bodies::{
    StructuringCounter, build_guarded_tail_execution_plan, canonicalize_guarded_tail_segment,
    canonicalize_interleaved_local_aliases, classify_must_emit_label_rejection,
    collect_guarded_tail_exported_bindings, discover_guarded_tail_candidates_in_body,
    execute_guarded_tail_plan, map_guarded_tail_canonicalization_rejection,
    try_build_guarded_tail_trial, try_build_guarded_tail_witness, verify_guarded_tail_trial,
};
pub use body_index::GuardedTailBodyIndex;
pub use promote::{
    discover_guarded_tail_candidates, promote_guarded_tail_regions_until_stable,
    promote_single_entry_guarded_tail_regions,
};
pub use pure_hir::*;
pub use suffix_window::{
    OwnedSafeMemo, SuffixCallProvenanceFacts, candidate_window_can_shrink_to_label_with_diag,
    classify_suffix_stmt_with_diag, emit_suffix_unknown_call_provenance_trace,
    find_earliest_owned_join_label_with_diag, preview_unsafe_callee_target,
    suffix_is_nonowned_terminal_tail_with_diag,
};
pub use types::*;
