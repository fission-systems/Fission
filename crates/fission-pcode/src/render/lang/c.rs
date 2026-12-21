//! The C backend: the existing printer and its print-time declarations.
//!
//! Deliberately a delegation and nothing more. C output must stay byte for
//! byte what it was before output languages existed (see the module docs).

use super::super::{
    MlilPreviewOptions, PreparedPrint, PrintProfile, RecoveredLineMapping, render_prepared_print,
};
use fission_midend_core::ir::NirTypeContext;
use std::collections::HashMap;

pub(super) fn render(
    prepared: PreparedPrint,
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
    definitions: &HashMap<String, u64>,
) -> (String, Vec<RecoveredLineMapping>) {
    render_prepared_print(
        prepared,
        options,
        type_context,
        PrintProfile::Hir,
        definitions,
    )
}
