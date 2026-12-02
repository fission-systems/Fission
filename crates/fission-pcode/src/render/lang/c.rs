//! The C backend: the existing printer and its print-time declarations.
//!
//! Deliberately a delegation and nothing more. C output must stay byte for
//! byte what it was before output languages existed (see the module docs).

use super::super::{
    HirFunction, MlilPreviewOptions, PrintProfile, RecoveredLineMapping,
    render_hir_function_with_provenance,
};
use fission_midend_core::ir::NirTypeContext;
use std::collections::HashMap;

pub(super) fn render(
    hir_tree: &HirFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
    definitions: &HashMap<String, u64>,
) -> (String, Vec<RecoveredLineMapping>) {
    render_hir_function_with_provenance(
        hir_tree,
        options,
        type_context,
        PrintProfile::Hir,
        definitions,
    )
}
