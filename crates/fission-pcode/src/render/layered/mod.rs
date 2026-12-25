//! Dual-layer print orchestration and global declaration stubs.
//!
//! Owns `render_layered_pseudocode` and print-time global/aggregate decls.
//! Global pointer recovery lives in [`super::globals`].

use super::globals::is_c_identifier;
#[cfg(test)]
use super::layer::LayeredPseudocode;
use super::layer::{PrintProfile, RecoveredLineMapping};
use super::printer::has_unknown_arity_declaration;
use super::printer::{
    AggregateShapeKey, AggregateVariantScope, AggregateVariantTable, C_TYPE_KEYWORDS,
    aggregate_shape_key, aggregate_type_name, aggregate_variant_of, aggregate_variant_type_name,
    c_surface_type_name, call_argument_type, is_aggregate_type_name, is_implementation_type_name,
    is_output_declared_type, print_inferred_extern, print_unknown_arity_extern,
    surface_type_alias_name, surface_type_definition_source, type_byte_size,
};
use super::{
    HirExpr, HirFunction, HirLValue, HirStmt, MlilPreviewOptions, NirBinding, NirBindingOrigin,
    NirFunctionType, NirType, expr_type, print_hir_function, print_hir_function_with_global_names,
    print_hir_function_with_profile, print_type,
};
use fission_midend_core::ir::{
    NirCallPrototypeSummary, NirTypeContext, StructField, sanitize_c_identifier,
};
use fission_presentation::apply_hir_presentation_with_globals;
use fission_signatures::{
    ApiSignature, SIGNATURE_RESOURCES, canonical_variadic_runtime_symbol,
    is_known_variadic_runtime_symbol, runtime_api_parameter_surface_type,
};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

mod aggregate_layouts;
mod aggregate_typedefs;
mod c_layout;
mod declaration_gate;
mod externs;
mod global_decls;
mod globals_printed;
mod positional;
mod print;
mod surface_types;
mod type_prelude;
mod variant_casts;

pub(crate) use self::aggregate_layouts::*;
pub(crate) use self::aggregate_typedefs::*;
pub(crate) use self::c_layout::*;
pub(crate) use self::declaration_gate::{PrintedFunction, compare_printed_accesses};
pub(crate) use self::externs::*;
pub(crate) use self::global_decls::*;
pub use self::globals_printed::PrintedGlobal;
pub(crate) use self::globals_printed::*;
pub(crate) use self::positional::{SurfaceInput, positional_surface};
pub(crate) use self::print::*;
pub(crate) use self::surface_types::*;
use self::type_prelude::{TypePrelude, ordinary_names};
pub(crate) use self::variant_casts::*;

pub(crate) fn render_hir_function_with_global_decls(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
) -> String {
    render_hir_function_with_profile(hir, options, PrintProfile::Nir)
}

/// The final pseudocode surface: the structured tree after HIR presentation.
///
/// There is one surface. Presentation runs on a clone, so the caller's tree is
/// not touched (ADR 0011), and the structuring that produced the tree was
/// selected on the accuracy axis (ADR 0015).
pub(crate) fn render_pseudocode_with_provenance(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
    definitions: &HashMap<String, u64>,
) -> (String, Vec<RecoveredLineMapping>) {
    let hir_tree = printed_hir_tree(hir, options);
    render_hir_function_with_provenance(&hir_tree, options, None, PrintProfile::Hir, definitions)
}

/// The tree [`render_pseudocode_with_provenance`] prints: `hir` after HIR
/// presentation.
///
/// Anything that checks the output against the program has to check this
/// tree, not `hir`: presentation folds, inlines and deletes assignments, so a
/// fault it introduces is in the text and not in `hir`.
pub(crate) fn printed_hir_tree(hir: &HirFunction, options: &MlilPreviewOptions) -> HirFunction {
    printed_hir_tree_with_renames(hir, options).0
}

/// [`printed_hir_tree`], and the semantic renames it carries as `(old, new)`.
pub(crate) fn printed_hir_tree_with_renames(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
) -> (HirFunction, Vec<(String, String)>) {
    let mut hir_tree = hir.clone();
    // Presentation must know which names are file-scope, or its
    // dead-assignment pass deletes stores to globals -- the write is the
    // observable effect even when this function never reads it back.
    // Scan the function AST first so we touch `options.global_names` in at
    // most a single filtered pass instead of cloning every symbol in the binary.
    let candidates = collect_candidate_global_var_names(hir, false);
    let mut global_names = HashSet::new();
    if !candidates.is_empty() && !options.global_names.is_empty() {
        let symbols = fission_midend_core::ir::GlobalNameIndex::of(&options.global_names);
        global_names.extend(
            candidates
                .iter()
                .filter(|name| symbols.contains(name))
                .map(|name| name.to_string()),
        );
    }
    // A thread-local symbol has no address in the symbol table, only a
    // relocation names it. It is file-scope storage all the same.
    if !candidates.is_empty() {
        let thread_locals = globals_printed::thread_local_names(options);
        global_names.extend(
            candidates
                .iter()
                .filter(|&&name| thread_locals.contains(name))
                .map(|name| name.to_string()),
        );
    }
    // A global the binary carries no symbol for still prints under its address
    // (`tmp_1a004`, `DAT_1a004`), and it is no less a global for being
    // unnamed. Added after the shadowing filter, not before: the builder
    // declares these among the locals, and dropping them for that would put
    // the write back in reach of the dead-assignment pass -- which is the
    // whole reason the set exists.
    collect_address_named_globals(hir, options, &mut global_names);
    let renames = apply_hir_presentation_with_globals(&mut hir_tree, &global_names);
    (hir_tree, renames)
}

/// Test helper: the mechanical print next to the final surface, so the
/// printer's two profiles can still be compared in one place.
#[cfg(test)]
pub(crate) fn render_layered_pseudocode(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
) -> LayeredPseudocode {
    render_layered_pseudocode_with_provenance(hir, options, &HashMap::new())
}

#[cfg(test)]
pub(crate) fn render_layered_pseudocode_with_provenance(
    hir: &HirFunction,
    options: &MlilPreviewOptions,
    definitions: &HashMap<String, u64>,
) -> LayeredPseudocode {
    let (nir, nir_line_mappings) =
        render_hir_function_with_provenance(hir, options, None, PrintProfile::Nir, definitions);
    let (hir_code, hir_line_mappings) =
        render_pseudocode_with_provenance(hir, options, definitions);
    LayeredPseudocode {
        nir,
        hir: hir_code,
        nir_line_mappings,
        hir_line_mappings,
    }
}

#[cfg(test)]
mod global_decl_tests;
#[cfg(test)]
mod layered_tests;
