//! Pass pipeline orchestration (`normalize_hir_function` and helpers).

mod context;
mod groups;
mod heritage_contracts;
mod run;
mod stages;

pub(crate) use context::global_extents;
pub use context::{GLOBAL_SYMBOL_CONTEXT, PROTECTED_LSDA_LABELS};
pub use context::{
    GlobalSymbolContext, NormalizeContext, NormalizeContextGuard, global_storage_names,
    string_literal_alternates,
};
pub(crate) use context::{
    global_stored_by, global_write_may_change, is_file_scope_storage, storage_named_in,
    with_operand_metatype_names,
};
#[cfg(test)]
pub(crate) use context::{with_globals, with_storage_context};
pub use groups::{build_normalize_pipeline, run_normalize_pipeline};
#[cfg(test)]
pub(crate) use run::cleanup_func_stmt_list;
pub use run::{
    is_large_hir_function, normalize_expr, normalize_function_body, normalize_hir_function,
    normalize_hir_function_with_facts, normalize_stmt,
};
pub use stages::{
    run_stage_cleanup, run_stage_heritage_value_recovery, run_stage_memory_recovery,
    run_stage_merge, run_stage_proto_recovery_head, run_stage_type_early,
};
