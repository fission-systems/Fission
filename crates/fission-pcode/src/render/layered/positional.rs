//! The variable names the output spells: a name from a symbol, debug
//! information or the user stays, and every other parameter and local is
//! named by position (`a1`, `v1`; ADR 0011 §8).
//!
//! It runs on the printed tree, after every pass that reads a name. The tree
//! verification reads keeps the builder's names; [`Surface::names`] carries
//! them over to the output.

use super::*;
use fission_midend_core::ir::GlobalNameIndex;
use fission_presentation::{KeptNames, PositionalNames, apply_positional_names, rename_variables};

/// The tree to print, and the printed spelling of the names it replaced.
pub(crate) struct Surface {
    pub(crate) tree: HirFunction,
    /// Name in the unprinted trees to name in the output, for every name that
    /// differs: variables of `hir` and of the printed tree, and stack slots.
    pub(crate) names: BTreeMap<String, String>,
}

/// What one function's printed names are decided from.
pub(crate) struct SurfaceInput<'a> {
    /// The tree before presentation.
    pub(crate) hir: &'a HirFunction,
    /// The tree presentation derived from `hir`.
    pub(crate) printed: &'a HirFunction,
    /// The renames presentation made, as `(old, new)`.
    pub(crate) semantic: &'a [(String, String)],
    /// The builder's stack slots by name and builder offset.
    pub(crate) slots: &'a [(String, i64)],
    pub(crate) type_context: Option<&'a NirTypeContext>,
}

/// Names the variables of `input.printed`, and renames `prepared`, its print,
/// to match.
pub(crate) fn positional_surface(
    input: &SurfaceInput<'_>,
    prepared: &mut PreparedPrint,
    options: &MlilPreviewOptions,
) -> Surface {
    let kept = kept_names(input, prepared);
    let symbols = GlobalNameIndex::of(&options.global_names);
    let is_file_scope = |name: &str| symbols.contains(name);
    let mut tree = input.printed.clone();
    let mut positional = apply_positional_names(&mut tree, &kept, &is_file_scope);
    rename_variables(&mut prepared.printable, positional.renames());

    let mut names = positional.renames().clone();
    // A semantic name on a parameter gives way to its position.
    for (old, new) in input.semantic {
        let spelled = positional.renames().get(new).unwrap_or(new).clone();
        names.insert(old.clone(), spelled);
    }
    // What the printed tree no longer declares is still reported as a
    // recovered variable or a stack slot, so it is named too.
    name_unprinted(input, &kept, &mut positional, &mut names);
    name_slots(input, &kept, &mut positional, &mut names);
    Surface { tree, names }
}

fn kept_names(input: &SurfaceInput<'_>, prepared: &PreparedPrint) -> KeptNames {
    kept_names_with_decls(input, &prepared.decls)
}

fn kept_names_with_decls(input: &SurfaceInput<'_>, decls: &BTreeMap<String, NirType>) -> KeptNames {
    let given = given_names(input.type_context);
    let mut locals = given.clone();
    locals.extend(input.semantic.iter().map(|(_, new)| new.clone()));
    // A file-scope object the builder declares among the locals is not a
    // variable of this function.
    locals.extend(decls.keys().cloned());
    // Thread-pointer pseudo-registers carry architectural meaning that
    // positional naming (`v1`) hides, matching the canonical names used by
    // normalize and ground-truth verification.
    locals.extend(["fs_offset", "gs_offset"].into_iter().map(str::to_owned));
    KeptNames {
        params: given,
        locals,
    }
}

fn bindings(func: &HirFunction) -> impl Iterator<Item = &NirBinding> {
    func.params.iter().chain(&func.locals)
}

/// Name the bindings of the unprinted tree that the printed one lacks.
fn name_unprinted(
    input: &SurfaceInput<'_>,
    kept: &KeptNames,
    positional: &mut PositionalNames<'_>,
    names: &mut BTreeMap<String, String>,
) {
    let printed: HashSet<&str> = bindings(input.printed)
        .map(|binding| binding.name.as_str())
        .collect();
    for binding in bindings(input.hir) {
        let name = binding.name.as_str();
        let settled = names.contains_key(name) || printed.contains(name);
        if !settled && !kept.locals.contains(name) {
            let spelled = positional.name_local(name);
            names.insert(binding.name.clone(), spelled);
        }
    }
}

/// Name the stack slots that are not spelled like a binding.
fn name_slots(
    input: &SurfaceInput<'_>,
    kept: &KeptNames,
    positional: &mut PositionalNames<'_>,
    names: &mut BTreeMap<String, String>,
) {
    let slot_names: HashSet<&str> = input.slots.iter().map(|(slot, _)| slot.as_str()).collect();
    for (slot, offset) in input.slots {
        let is_binding = bindings(input.hir).any(|binding| binding.name == *slot);
        if names.contains_key(slot) || is_binding {
            continue;
        }
        // Debug information renames a slot's binding and not the slot. A
        // binding spelled like another slot belongs to that one, whatever
        // offset it records: two slots must never share a printed name.
        let holder = bindings(input.hir).find(|binding| {
            !slot_names.contains(binding.name.as_str())
                && slot_offset(binding.origin) == Some(*offset)
        });
        let spelled = match holder {
            Some(binding) => names.get(&binding.name).unwrap_or(&binding.name).clone(),
            None if kept.locals.contains(slot) => continue,
            None => positional.name_local(slot),
        };
        names.insert(slot.clone(), spelled);
    }
}

/// The builder offset of the stack slot a binding of this origin stands for.
fn slot_offset(origin: Option<NirBindingOrigin>) -> Option<i64> {
    match origin? {
        NirBindingOrigin::StackOffset(offset)
        | NirBindingOrigin::HomeSlot(offset)
        | NirBindingOrigin::OutgoingArgSlot(offset) => Some(offset),
        _ => None,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thread_pointer_pseudo_registers_stay_out_of_positional_renaming() {
        let hir = HirFunction::default();
        let decls = BTreeMap::new();
        let input = SurfaceInput {
            hir: &hir,
            printed: &hir,
            semantic: &[],
            slots: &[],
            type_context: None,
        };
        let kept = kept_names_with_decls(&input, &decls);
        assert!(kept.locals.contains("fs_offset"));
        assert!(kept.locals.contains("gs_offset"));
        assert!(!kept.locals.contains("uVar1"));
    }
}
