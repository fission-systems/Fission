//! Type hints that follow typedef names, applied only where they change no
//! access.
//!
//! What a surface name itself spells is applied first. Following typedef and
//! pointer aliases, and the type database's definitions, changes how the
//! printed C declares values, so that result replaces the first one only when
//! [`compare_printed_accesses`] finds every read and write unchanged. A name it
//! faults is withdrawn for every binding that shares it.

use super::type_hints::{
    apply_declared_type_hints, apply_preview_type_hints_with_stack_bias_and_pointer_size,
};
use super::{
    HashMap, MlilPreviewOptions, PreviewHintStats, PreviewTypeContext,
    recover_global_symbol_accesses,
};
use crate::midend::ir::{HirFunction, OutputLanguage};
use crate::render::{PrintedFunction, compare_printed_accesses, printed_hir_tree};
use std::collections::BTreeSet;

/// Rounds of withdrawing names before the plain result is kept.
const MAX_WITHDRAWAL_ROUNDS: usize = 4;

/// The context and options the function has to be printed with when the typedef
/// hints were accepted.
pub(super) struct TypeOverlay {
    pub(super) context: PreviewTypeContext,
    pub(super) options: MlilPreviewOptions,
}

pub(super) fn apply_type_hints(
    hir: &mut HirFunction,
    context: &PreviewTypeContext,
    options: &MlilPreviewOptions,
    register_origins: &HashMap<String, (u64, u32)>,
    debug_cfa_stack_offset_bias: Option<i64>,
    pointer_size: u32,
) -> (PreviewHintStats, Option<TypeOverlay>) {
    let untouched = hir.clone();
    let declared_stats = apply_declared_type_hints(
        hir,
        context,
        register_origins,
        debug_cfa_stack_offset_bias,
        pointer_size,
    );
    // The comparison reads C declarations, so other output languages keep the
    // plain result. It also reads one function: where several are merged into a
    // unit that declares each name once, one function's followed name would
    // redeclare another's values. Without any of these facts, following names
    // finds nothing more.
    if options.output_language != OutputLanguage::C
        || options.shared_translation_unit
        || (context.struct_types.is_empty()
            && context.pointer_type_aliases.is_empty()
            && context.database_typedefs.is_empty())
    {
        return (declared_stats, None);
    }

    let mut withdrawn = BTreeSet::new();
    for _ in 0..MAX_WITHDRAWAL_ROUNDS {
        let overlay = context.with_database_typedefs(&withdrawn);
        let mut overlay_options = options.clone();
        overlay_options
            .function_type_aliases
            .extend(overlay.function_type_aliases.clone());
        let mut extended = untouched.clone();
        let stats = apply_preview_type_hints_with_stack_bias_and_pointer_size(
            &mut extended,
            &overlay,
            register_origins,
            debug_cfa_stack_offset_bias,
            pointer_size,
        );
        let declares_alike = overlay.typedef_aliases == context.typedef_aliases
            && overlay.function_type_aliases == context.function_type_aliases;
        if declares_alike && extended == *hir {
            break;
        }

        let printed = |tree: &HirFunction, options: &MlilPreviewOptions| {
            let mut tree = tree.clone();
            recover_global_symbol_accesses(&mut tree, options);
            printed_hir_tree(&tree, options)
        };
        let baseline_tree = printed(hir, options);
        let candidate_tree = printed(&extended, &overlay_options);
        let verdict = compare_printed_accesses(
            PrintedFunction {
                tree: &baseline_tree,
                options,
                type_context: context,
            },
            PrintedFunction {
                tree: &candidate_tree,
                options: &overlay_options,
                type_context: &overlay,
            },
        );
        match verdict {
            Ok(()) => {
                *hir = extended;
                let accepted = TypeOverlay {
                    context: overlay,
                    options: overlay_options,
                };
                return (stats, Some(accepted));
            }
            Err(names) if !names.is_subset(&withdrawn) => withdrawn.extend(names),
            Err(_) => break,
        }
    }
    (declared_stats, None)
}
