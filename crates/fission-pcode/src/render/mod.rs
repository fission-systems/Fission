//! Dual-layer C presentation for structured IR (NIR / HIR print surfaces).
//!
//! Owner layer per ADR 0008 / 0011: consumes structured trees only; does not
//! perform semantic recovery. Implementation guide: `render/AGENTS.md`.
//!
//! ```text
//! nir (types / builder / normalize / structuring)
//!         │ consume structured tree only
//!         ▼
//!      render
//!        ├── layer        dual-surface contracts
//!        ├── printer      C print (Nir / Hir profiles)
//!        ├── (fission-presentation crate) HIR-only tree polish
//!        ├── lang         output language: C printer or a neutral walk + emitter
//!        └── pipeline     single-surface render orchestration
//! ```

// Structured-IR and option types used by printer / presentation submodules.
// Keep this bridge explicit so render does not depend on normalize/structuring.
pub(crate) use crate::midend::{
    HirBinaryOp, HirExpr, HirFunction, HirLValue, HirStmt, HirUnaryOp, MlilPreviewOptions,
    NirBinding, NirBindingOrigin, NirFunctionType, NirType, SWITCH_FALLTHROUGH_SENTINEL,
};

/// HIR-side counterpart to `crate::midend::support::expr_util::expr_type`
/// (which is PreHIR-typed, used by builder) -- `render` consumes the final
/// structured `HirFunction`, never `PreHirExpr`, so it needs its own
/// `&HirExpr`-typed twin rather than depending on builder's PreHIR-side copy.
pub(crate) fn expr_type(expr: &HirExpr) -> NirType {
    match expr {
        HirExpr::AddressOfGlobal(_) | HirExpr::AddressOfLocal(_) => {
            NirType::Ptr(Box::new(NirType::Unknown))
        }
        HirExpr::Var(_) => NirType::Unknown,
        HirExpr::Const(_, ty)
        | HirExpr::Unary { ty, .. }
        | HirExpr::Binary { ty, .. }
        | HirExpr::Select { ty, .. }
        | HirExpr::Call { ty, .. }
        | HirExpr::Load { ty, .. }
        | HirExpr::FieldAccess { ty, .. }
        | HirExpr::Index { elem_ty: ty, .. } => ty.clone(),
        HirExpr::Cast { ty, .. } => ty.clone(),
        HirExpr::PtrOffset { .. } => NirType::Ptr(Box::new(NirType::Unknown)),
        HirExpr::AggregateCopy { size, .. } => NirType::Aggregate {
            size: *size,
            fields: vec![],
        },
    }
}

mod c_text;
mod globals;
mod lang;
mod layer;
mod layered;
/// Facade re-exports for layered print + global recovery (see `pipeline.rs`).
mod pipeline;
#[cfg(test)]
mod presentation_tests;
mod printer;
mod variables;

pub(crate) use lang::render_final_surface;
pub use lang::{
    OutputLanguage, PYTHON_RUNTIME_API, RenderSurfaceError, UnsupportedOutputLanguage,
    output_language_available, python_runtime_module,
};
pub use layer::{PrintProfile, RecoveredLineMapping};

pub use c_text::visit_c_identifiers;
use layered::referenced_global_decls;
#[cfg(test)]
pub(crate) use pipeline::render_layered_pseudocode;
pub(crate) use pipeline::{recover_global_symbol_accesses, render_hir_function_with_global_decls};
use printer::has_unknown_arity_declaration;
pub use printer::{
    INFERRED_PROTOTYPE_MARKER, OUTPUT_TYPE_DECLARATIONS, OutputTypeDeclaration,
    aggregate_type_name, is_aggregate_type_name, output_type_declaration_line,
    print_inferred_extern, print_unknown_arity_extern, render_contracted_wrapper_summary,
};
pub(crate) use printer::{
    print_expr, print_hir_function, print_hir_function_with_global_names,
    print_hir_function_with_profile, print_stmt, print_type, type_byte_size,
};
pub use variables::{
    RecoveredTypeEvidence, RecoveredTypeField, RecoveredTypeShape, RecoveredVariable,
    recovered_variables,
};
pub(crate) use variables::{recovered_return_type, recovered_variables_with_instruction_addresses};

pub(crate) use lang::for_each_expr_in_function;
pub use layered::PrintedGlobal;
pub(crate) use layered::file_scope_storage_names;
#[cfg(test)]
pub(crate) use layered::printed_hir_tree_with_renames;
#[cfg(test)]
pub(crate) use layered::render_layered_pseudocode_with_provenance;
pub(crate) use layered::{
    PreparedPrint, prepare_print, printed_declared_callees, printed_string_literals,
    render_prepared_print,
};
pub(crate) use layered::{PrintedFunction, compare_printed_accesses};
pub(crate) use layered::{
    SurfaceInput, positional_surface, printed_hir_tree, printed_hir_tree_with_report,
    render_hir_function_with_provenance, render_pseudocode_with_provenance,
};
