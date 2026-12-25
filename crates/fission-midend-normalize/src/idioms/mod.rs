//! Small standalone pattern passes (branch hoists, prologue cleanup, subflow).

mod branch_hoist;
mod entry_saves;
mod prologue;
mod split_flow;
mod subflow;

pub use branch_hoist::apply_branch_prefix_hoist_pass;
pub use entry_saves::remove_unread_entry_saves;
pub(crate) use prologue::count_var_definitions;
pub use prologue::{
    remove_callee_save_prologue_epilogue, remove_dead_callee_saved_param_loads,
    remove_entry_register_spills, remove_entry_stack_scaffold_stores,
};
pub use split_flow::apply_split_flow_pass;
pub use subflow::apply_subflow_pruning;
