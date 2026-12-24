//! The variable names the output spells: a name from a symbol, debug
//! information or the user stays, and every other parameter and local is
//! named by position (`a1`, `v1`; ADR 0011 §8).
//!
//! It runs on the printed tree, after every pass that reads a name. The tree
//! verification reads keeps the builder's names; [`Surface::names`] carries
//! them over to the output.

use super::globals_printed::collect_address_named_globals;
use super::*;
use fission_presentation::{KeptNames, apply_positional_names, is_positional_name};

/// The tree to print, and the printed spelling of the names it replaced.
pub(crate) struct Surface {
    pub(crate) tree: HirFunction,
    /// Name in the unprinted trees to name in the output, for every name that
    /// differs: variables of `hir` and of the printed tree, and stack slots.
    pub(crate) names: BTreeMap<String, String>,
}

/// Names the variables of `printed`, which presentation derived from `hir`
/// with the semantic renames `semantic`. `slots` are the builder's stack slots
/// by name and builder offset.
pub(crate) fn positional_surface(
    hir: &HirFunction,
    printed: &HirFunction,
    semantic: &[(String, String)],
    slots: &[(String, i64)],
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
) -> Surface {
    let kept = kept_names(printed, semantic, options, type_context);
    let mut tree = printed.clone();
    let mut positional = apply_positional_names(&mut tree, &kept);
    let mut names = positional.renames().clone();
    // A semantic name on a parameter gives way to its position.
    for (old, new) in semantic {
        let spelled = positional.renames().get(new).unwrap_or(new).clone();
        names.insert(old.clone(), spelled);
    }

    // What the printed tree no longer declares is still reported as a
    // recovered variable or a stack slot, so it is named too.
    let printed_names: HashSet<&str> = printed
        .params
        .iter()
        .chain(&printed.locals)
        .map(|binding| binding.name.as_str())
        .collect();
    let bindings = || hir.params.iter().chain(&hir.locals);
    for binding in bindings() {
        let name = binding.name.as_str();
        if !names.contains_key(name) && !printed_names.contains(name) && !kept.locals.contains(name)
        {
            names.insert(
                binding.name.clone(),
                positional.name_local(name).to_string(),
            );
        }
    }
    for (slot, offset) in slots {
        if names.contains_key(slot) || bindings().any(|binding| binding.name == *slot) {
            continue;
        }
        // Debug information renames a slot's binding and not the slot.
        let holder = bindings().find(|binding| {
            matches!(
                binding.origin,
                Some(
                    NirBindingOrigin::StackOffset(at)
                        | NirBindingOrigin::HomeSlot(at)
                        | NirBindingOrigin::OutgoingArgSlot(at)
                ) if at == *offset
            )
        });
        let spelled = match holder {
            Some(binding) => names.get(&binding.name).unwrap_or(&binding.name).clone(),
            None if kept.locals.contains(slot) => continue,
            None => positional.name_local(slot).to_string(),
        };
        names.insert(slot.clone(), spelled);
    }
    Surface { tree, names }
}

fn kept_names(
    printed: &HirFunction,
    semantic: &[(String, String)],
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
) -> KeptNames {
    let given = given_names(type_context);
    let mut locals = given.clone();
    locals.extend(semantic.iter().map(|(_, new)| new.clone()));
    // A file-scope object the builder declares among the locals is not a
    // variable of this function.
    let (decls, _) = printed_global_decls(printed, options);
    locals.extend(decls.into_keys());
    let mut address_named = HashSet::new();
    collect_address_named_globals(printed, options, &mut address_named);
    locals.extend(address_named);
    let reserved = options
        .global_names
        .values()
        .chain(options.relocation_names.values())
        .filter(|name| is_positional_name(name))
        .cloned()
        .collect();
    KeptNames {
        params: given,
        locals,
        reserved,
    }
}

/// The variable names the function's hints carry: from debug information, a
/// signature or the user. A hint that only fixes the arity names its
/// parameters `param_<position>`, which is no name.
fn given_names(type_context: Option<&NirTypeContext>) -> HashSet<String> {
    let Some(hints) = type_context.and_then(|context| context.function_hints.as_ref()) else {
        return HashSet::new();
    };
    let params = hints
        .param_names
        .iter()
        .enumerate()
        .filter(|(index, name)| name.trim() != format!("param_{}", index + 1))
        .map(|(_, name)| name);
    params
        .chain(hints.stack_local_names.values())
        .chain(hints.debug_stack_local_names.values())
        .chain(hints.register_local_names.values())
        .map(|name| name.trim().to_string())
        .filter(|name| !name.is_empty())
        .collect()
}
