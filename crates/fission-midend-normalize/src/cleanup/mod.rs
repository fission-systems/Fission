//! Statement and function-level cleanup passes (labels, temps, casts).

mod byte_sum_index;
mod casts;
mod condexe;
mod control_flow;
mod deindirect;
mod expand_load;
mod loops_conds;
mod overwritten_assign;
mod run_copy_prop;
mod scratch_liveness;
mod select_cast_hoist;
mod subvar_trim;
mod switch_norm;
mod temp_var;
pub mod utils;

// Re-export all public passes from submodules so the cleanup module's
// public API surface remains unchanged.
pub use casts::{
    canonicalize_extension_binding_casts, canonicalize_extension_binding_casts_over_variables,
    canonicalize_unsigned_compare_binding_casts, cast_elision_pass,
    collapse_trivial_pointer_alias_bindings, normalize_pointer_and_struct_casts,
    strip_redundant_assign_casts,
};
pub use control_flow::{
    cleanup_redundant_boundary_labels, collapse_common_exit_guard_chain,
    fuse_single_predecessor_boundaries, promote_guarded_jump_target_tail,
    prune_unreachable_after_terminal, remove_unreferenced_leading_labels,
    simplify_empty_and_constant_ifs, simplify_empty_and_constant_ifs_recursive,
    simplify_fallthrough_edges, single_pred_label_inline,
};
pub use loops_conds::{
    canonicalize_minmax_conditional_returns, collapse_loop_exit_alias_returns,
    collapse_redundant_conditional_returns, conditional_select_pass,
    inline_loop_condition_trailing_temps, normalize_dowhile_decrement_condition,
    recover_guarded_loop_tail_accumulator_returns, rewrite_found_path_break_to_return,
    rewrite_orphan_loop_gotos_to_continue,
};
pub use temp_var::{
    canonicalize_orphaned_stack_slot_names, coerce_ptr_typed_bitop_vars,
    collapse_adjacent_pure_copy_into_if, collapse_temp_self_square_assigns,
    collapse_trivial_assign_returns, elide_unused_popcount_assigns,
    eliminate_dead_local_clobber_assigns, eliminate_dead_temp_assigns,
    eliminate_redundant_var_assigns, hoist_param_alias_copies_before_first_use,
    inline_single_use_temps, inline_single_use_temps_with_bindings,
    prune_unused_dead_local_bindings, prune_unused_temp_bindings, rescue_undeclared_bindings,
};

// Re-export utility functions used by other modules outside cleanup.
pub use byte_sum_index::apply_byte_sum_index_trunc;
pub use condexe::{
    apply_condexe_folding_pass, apply_iblock_phi_elimination,
    apply_iblock_phi_elimination_with_types,
};
pub(crate) use condexe::{expr_reads_memory, stmt_may_write_memory};
pub use deindirect::apply_deindirect_pass;
pub use expand_load::apply_expand_load_pass;
pub use overwritten_assign::eliminate_overwritten_assigns;
pub use run_copy_prop::propagate_copies_in_runs;
pub use scratch_liveness::prune_unobservable_scratch;
pub use select_cast_hoist::hoist_shared_select_casts;
pub use subvar_trim::apply_subvar_trim_pass;
pub use switch_norm::apply_switch_norm_pass;
pub use utils::expr_has_side_effects;

#[cfg(test)]
mod tests;
