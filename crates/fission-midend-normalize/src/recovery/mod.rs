//! PHI / flags / induction-variable and loop-structure recovery passes.

mod flag_recovery;
mod for_loops;
mod iv_recovery;
#[cfg(test)]
mod join_coalescing_tests;
mod join_index;
mod phi_recovery;
mod variable_merge;
mod variable_split;

pub(crate) use flag_recovery::assigned_flag_vars;
pub use flag_recovery::{apply_dead_flag_cleanup_pass, apply_flag_recovery_pass};
pub use for_loops::apply_for_loop_folding;
pub use iv_recovery::{apply_break_continue_pass, apply_iv_recovery_pass};
pub(crate) use phi_recovery::collect_all_vars_in_stmts;
pub use phi_recovery::{copy_propagation_pass, join_coalescing_pass};
pub use variable_merge::{apply_variable_merge_pass, rewrite_stack_view_as_array_element};
pub use variable_split::{VariableSplitStats, split_register_named_variable_webs};
