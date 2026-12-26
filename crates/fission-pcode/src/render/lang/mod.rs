//! Output languages: one structured tree, printed in one of several syntaxes.
//!
//! ADR 0015 fixes a single output surface: the accuracy-selected structured
//! tree after HIR presentation. This module only chooses the *syntax* that
//! tree is printed in. Every language prints the same `HirFunction`, so the
//! statements, calls, loads and stores -- and the order they run in -- are
//! the same in each; what differs is how a construct one language lacks is
//! spelled in another (a `goto` in Rust, a `?:` in Go).
//!
//! ```text
//! printed_hir_tree (presentation done, ADR 0011)
//!         │
//!         ├── C    ── printer/ + layered.rs (unchanged; the scored surface)
//!         └── walk ── language-neutral lowering: explicit break/continue
//!                     targets, switch fall-through, goto shape
//!                       └── per-language syntax emitters
//! ```
//!
//! The C backend is the existing printer, not a re-implementation on top of
//! the neutral walk: C is the scored surface and its printer carries
//! compiler-facing decisions (declared-type casts, `-Wpointer-arith` shapes,
//! prototype inference) that have no counterpart in the other languages.
//! Keeping it byte-for-byte as it was is part of this module's contract.
//!
//! Like the rest of `render`, nothing here imports normalize or structuring
//! (`scripts/check/owner_boundaries.sh`), and nothing here changes the tree.

mod c;
mod common;
mod flatten;
#[cfg(test)]
mod float_tests;
mod go;
#[cfg(test)]
mod go_tests;
mod llvm;
#[cfg(test)]
mod llvm_tests;
mod python;
#[cfg(test)]
mod python_check;
#[cfg(test)]
mod python_rt_tests;
#[cfg(test)]
mod python_tests;
mod rust;
#[cfg(test)]
mod rust_tests;
#[cfg(test)]
mod tests;
mod types;
mod walk;

pub(super) use common::for_each_expr;

use super::{HirFunction, MlilPreviewOptions, PreparedPrint, RecoveredLineMapping};
pub(super) use common::decode_string_literal;
pub(crate) use common::for_each_expr_in_function;
use fission_midend_core::ir::NirTypeContext;
pub use fission_midend_core::ir::OutputLanguage;
use std::collections::HashMap;

/// The API number of the `fission_rt` runtime that Python output imports.
///
/// Bumped when a runtime name or its semantics change; the runtime's first
/// line and the printed header both carry it, so a mismatch is visible.
pub const PYTHON_RUNTIME_API: u32 = 1;

/// The `fission_rt` module Python output imports (standard library only).
pub fn python_runtime_module() -> &'static str {
    include_str!("python_rt.py")
}

/// A language this build cannot print yet.
///
/// Returned instead of falling back to another language: a caller that asked
/// for Rust must not receive C under a Rust label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnsupportedOutputLanguage(pub OutputLanguage);

impl std::fmt::Display for UnsupportedOutputLanguage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "output language `{}` is not available in this build",
            self.0.as_str()
        )
    }
}

impl std::error::Error for UnsupportedOutputLanguage {}

/// Why the final surface could not be printed in the requested language.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderSurfaceError {
    /// This build cannot print the language at all (or this function uses a
    /// type the language's emitter cannot represent).
    Unsupported(UnsupportedOutputLanguage),
    /// This one function nests deeper than CPython accepts.
    PythonLimit(&'static str),
    /// This one function has a construct the LLVM IR emitter cannot write
    /// without changing what it does.
    LlvmIr(&'static str),
}

impl std::fmt::Display for RenderSurfaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported(inner) => inner.fmt(f),
            Self::PythonLimit(reason) | Self::LlvmIr(reason) => f.write_str(reason),
        }
    }
}

impl std::error::Error for RenderSurfaceError {}

impl RenderSurfaceError {
    /// The pipeline error a function whose surface cannot be printed fails
    /// with.
    pub fn into_preview_error(self) -> crate::MlilPreviewError {
        match self {
            Self::Unsupported(_) => {
                crate::MlilPreviewError::OutputLanguageRefused("output language not available")
            }
            Self::PythonLimit(reason) | Self::LlvmIr(reason) => {
                crate::MlilPreviewError::OutputLanguageRefused(reason)
            }
        }
    }
}

/// Whether this build can print `language`.
pub fn output_language_available(language: OutputLanguage) -> bool {
    matches!(
        language,
        OutputLanguage::C
            | OutputLanguage::Go
            | OutputLanguage::Rust
            | OutputLanguage::Python
            | OutputLanguage::LlvmIr
    )
}

/// Print the final surface tree in `options.output_language`.
///
/// `hir_tree` is the tree after HIR presentation (`printed_hir_tree`), and
/// `prepared` its print preparation (`prepare_print`) under the same
/// options: the C printer starts from it, and the caller shares it with the
/// other readers of that print instead of each preparing it again. Line
/// mappings are produced for C only; other languages return none rather than
/// line numbers that point into a different text.
pub(crate) fn render_final_surface(
    prepared: PreparedPrint,
    hir_tree: &HirFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
    definitions: &HashMap<String, u64>,
) -> Result<(String, Vec<RecoveredLineMapping>), RenderSurfaceError> {
    if options.output_language != OutputLanguage::C && common::function_has_vector_types(hir_tree) {
        // The scalar emitters do not implement lane semantics. Do not silently
        // print an opaque byte array, scalar or a different language.
        return Err(RenderSurfaceError::Unsupported(UnsupportedOutputLanguage(
            options.output_language,
        )));
    }
    match options.output_language {
        OutputLanguage::C => Ok(c::render(prepared, options, type_context, definitions)),
        OutputLanguage::Go => Ok((go::render(hir_tree, options), Vec::new())),
        OutputLanguage::LlvmIr => llvm::render(hir_tree, options)
            .map(|code| (code, Vec::new()))
            .map_err(|llvm::Unsupported(reason)| RenderSurfaceError::LlvmIr(reason)),
        OutputLanguage::Rust => Ok((rust::render(hir_tree, options), Vec::new())),
        // Not available until the emitter is complete.
        OutputLanguage::Python => python::render(hir_tree, options)
            .map(|code| (code, Vec::new()))
            .map_err(|python::PythonLimitExceeded(reason)| RenderSurfaceError::PythonLimit(reason)),
    }
}

/// [`render_final_surface`] for a tree that has no other reader: the print
/// is prepared here.
#[cfg(test)]
fn render_final_surface_of_tree(
    hir_tree: &HirFunction,
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
    definitions: &HashMap<String, u64>,
) -> Result<(String, Vec<RecoveredLineMapping>), RenderSurfaceError> {
    render_final_surface(
        super::prepare_print(hir_tree, options),
        hir_tree,
        options,
        type_context,
        definitions,
    )
}
