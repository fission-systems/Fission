//! The variable names the output spells: a name from a symbol, debug
//! information or the user stays, and every other parameter and local is
//! named by position (`a1`, `v1`; ADR 0011 §8).
//!
//! It runs on the printed tree, after every pass that reads a name. The tree
//! verification reads keeps the builder's names; [`Surface::names`] carries
//! them over to the output.

use super::*;
use fission_midend_core::ir::GlobalNameIndex;
use fission_presentation::{KeptNames, apply_positional_names, rename_variables};

/// The tree to print, and the printed spelling of the names it replaced.
pub(crate) struct Surface {
    pub(crate) tree: HirFunction,
    /// Name in the unprinted trees to name in the output, for every name that
    /// differs: variables of `hir` and of the printed tree, and stack slots.
    pub(crate) names: BTreeMap<String, String>,
}

/// Names the variables of `printed`, which presentation derived from `hir`
/// with the semantic renames `semantic`, and renames `prepared`, the print of
/// `printed`, to match. `slots` are the builder's stack slots by name and
/// builder offset.
pub(crate) fn positional_surface(
    hir: &HirFunction,
    printed: &HirFunction,
    prepared: &mut PreparedPrint,
    semantic: &[(String, String)],
    slots: &[(String, i64)],
    options: &MlilPreviewOptions,
    type_context: Option<&NirTypeContext>,
) -> Surface {
    let given = given_names(type_context);
    let mut locals = given.clone();
    locals.extend(semantic.iter().map(|(_, new)| new.clone()));
    // A file-scope object the builder declares among the locals is not a
    // variable of this function.
    locals.extend(prepared.decls.keys().cloned());
    let kept = KeptNames {
        params: given,
        locals,
    };
    let symbols = GlobalNameIndex::of(&options.global_names);
    let is_file_scope = |name: &str| symbols.contains(name);
    let mut tree = printed.clone();
    let mut positional = apply_positional_names(&mut tree, &kept, &is_file_scope);
    rename_variables(&mut prepared.printable, positional.renames());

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
            let spelled = positional.name_local(name).to_string();
            names.insert(binding.name.clone(), spelled);
        }
    }
    let slot_names: HashSet<&str> = slots.iter().map(|(slot, _)| slot.as_str()).collect();
    for (slot, offset) in slots {
        if names.contains_key(slot) || bindings().any(|binding| binding.name == *slot) {
            continue;
        }
        // Debug information renames a slot's binding and not the slot. A
        // binding spelled like another slot belongs to that one, whatever
        // offset it records: two slots must never share a printed name.
        let holder = bindings().find(|binding| {
            !slot_names.contains(binding.name.as_str())
                && matches!(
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
