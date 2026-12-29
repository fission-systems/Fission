//! Recover shared variable identities from stack views, copies, and live ranges.

#[cfg(any(test, debug_assertions))]
mod by_name;
mod copy_aliases;
mod copy_barriers;
mod copy_conflicts;
mod interference;
mod join_copies;
mod live_ranges;
mod merge_eligibility;
mod merge_types;
pub(crate) use merge_types::type_byte_size;
mod pair_scans;
mod stack_views;
mod variable_reads;
mod widening;

#[cfg(test)]
mod tests;

use crate::prelude::*;
use crate::{HashMap, HashSet};
use copy_aliases::{collect_direct_copies, transitive_copy_aliases};
use copy_barriers::collect_copy_merge_barrier_vars;
use copy_conflicts::collect_copy_merge_conflicts;
use fission_midend_prehir::util::rename_vars_in_function_refs;
use join_copies::collect_dominant_copy_join_merges;
use live_ranges::LiveRangeCollector;
use pair_scans::{
    DisjointRangeFacts, first_types_by_name, plan_disjoint_range_merges, plan_stack_view_merges,
};
pub use stack_views::rewrite_stack_view_as_array_element;
use variable_reads::{collect_cooccurring_var_pairs, collect_read_vars};
use widening::{WidenedName, WideningFacts, apply_widening_plan};

/// Recover shared variable identities: fold stack views of one slot, rename
/// unconditional copies onto one name, and let names with disjoint live
/// ranges share a binding.
pub fn apply_variable_merge_pass(func: &mut PreHirFunction) -> bool {
    #[cfg(debug_assertions)]
    let by_name = {
        let mut merged = func.clone();
        let changed = by_name::apply_variable_merge_pass_by_name(&mut merged);
        (merged, changed)
    };
    let changed = merge_variables(func);
    #[cfg(debug_assertions)]
    assert!(
        changed == by_name.1 && *func == by_name.0,
        "the pair scans of the variable-merge pass and the pass by name disagree on {}",
        func.name
    );
    changed
}

fn merge_variables(func: &mut PreHirFunction) -> bool {
    let mut changed = false;

    // Keep track of parameters to avoid merging them
    let param_names: crate::HashSet<String> = func.params.iter().map(|p| p.name.clone()).collect();

    // Step 1: Merge overlapping stack variables (coalescing multiple stack-slot views)
    let read_vars = collect_read_vars(&func.body);
    let stack_views = plan_stack_view_merges(&func.locals, &param_names, &read_vars);
    if !stack_views.renames.is_empty() {
        rename_vars_in_function_refs(func, &stack_views.renames);
        let renamed_from: crate::HashSet<String> = stack_views
            .renames
            .iter()
            .map(|(from, _)| from.clone())
            .collect();
        func.locals
            .retain(|local| !renamed_from.contains(&local.name));
        let unified_types = first_types_by_name(&stack_views.locals);
        for local in &mut func.locals {
            if let Some(&ty) = unified_types.get(local.name.as_str()) {
                local.ty = ty.clone();
            }
        }
        changed = true;
    }

    let direct_copies = collect_direct_copies(&func.body);
    let var_types: HashMap<String, NirType> = func
        .locals
        .iter()
        .chain(func.params.iter())
        .map(|b| (b.name.clone(), b.ty.clone()))
        .collect();
    let join_copy_merges = collect_dominant_copy_join_merges(&func.body, &var_types);
    let mut direct_copies = direct_copies;
    for (a, b) in join_copy_merges {
        direct_copies.insert((a.clone(), b.clone()));
        direct_copies.insert((b, a));
    }
    let local_names: HashSet<String> = func.locals.iter().map(|b| b.name.clone()).collect();
    let stack_state_vars: HashSet<String> = func
        .locals
        .iter()
        .filter(|binding| {
            matches!(
                binding.origin,
                Some(
                    NirBindingOrigin::StackOffset(_)
                        | NirBindingOrigin::HomeSlot(_)
                        | NirBindingOrigin::DerivedFromStackOffset(_)
                )
            )
        })
        .map(|binding| binding.name.clone())
        .collect();
    let mut copy_merge_barriers = collect_copy_merge_barrier_vars(&func.body, stack_state_vars);
    // A global is storage outside the function: renaming a copy of it onto
    // the global turns every later write to the copy into a store the
    // program never made (`u = g; u &= 0x51;` became `g &= 0x51;`), and
    // renaming the global onto a local drops stores that are its effect.
    // Every use of the barriers below asks about a local of this function,
    // so those are the storage names worth holding: there is one per symbol
    // of the binary otherwise.
    let storage_names = crate::pipeline::global_storage_names();
    copy_merge_barriers.extend(
        local_names
            .iter()
            .filter(|name| storage_names.contains(name))
            .cloned(),
    );
    // A write through a local's address, by a store or by a callee, assigns it
    // without naming it, so no scan of the assignments sees two values.
    copy_merge_barriers.extend(crate::analysis::exposure::exposed_names(func));
    // Pairs that appear together in one expression (e.g. `eax = ecx + edx`) must
    // never be unified — applies to both copy-alias and disjoint live-range merge.
    let mut copy_merge_blocked_pairs = collect_cooccurring_var_pairs(&func.body);
    // A direct copy proves equality only at the copy point. If either side is
    // then changed and the other side is read, the names carry distinct live
    // values and must not be globally renamed into one storage identity.
    copy_merge_blocked_pairs.extend(collect_copy_merge_conflicts(&func.body, &direct_copies));
    // The same question for the whole body, and for every pair that joining two
    // groups of copies would put together, not only from a copy onwards.
    copy_merge_blocked_pairs.extend(interference::collect_interfering_pairs(
        &func.body,
        &direct_copies,
        &func.locals,
        func.is_64bit,
    ));
    let copy_aliases = transitive_copy_aliases(
        &direct_copies,
        &func.locals,
        &copy_merge_barriers,
        &copy_merge_blocked_pairs,
        func.is_64bit,
    );

    if !copy_aliases.is_empty() {
        let copy_renames: Vec<(String, String)> = copy_aliases.into_iter().collect();
        rename_vars_in_function_refs(func, &copy_renames);
        let renamed_from: crate::HashSet<String> =
            copy_renames.iter().map(|(from, _)| from.clone()).collect();
        func.locals
            .retain(|local| !renamed_from.contains(&local.name));
        changed = true;
    }

    // Step 2: Speculatively merge variables with disjoint live ranges and compatible types
    let mut live_ranges = LiveRangeCollector {
        stmt_counter: 0,
        ranges: HashMap::default(),
        reads: HashMap::default(),
        writes: HashMap::default(),
        labels: HashMap::default(),
        backedges: Vec::new(),
        control_intervals: Vec::new(),
    };
    live_ranges.visit_stmts(&func.body);

    // Apply unstructured loop backedges collected during visit
    let backedges = live_ranges.backedges.clone();
    for (loop_start, loop_end) in backedges {
        live_ranges.extend_loop_ranges(loop_start, loop_end);
    }

    let widening = WideningFacts::collect(func);
    let disjoint = plan_disjoint_range_merges(
        &func.locals,
        &DisjointRangeFacts {
            param_names: &param_names,
            barriers: &copy_merge_barriers,
            blocked_pairs: &copy_merge_blocked_pairs,
            ranges: &live_ranges.ranges,
            control_intervals: &live_ranges.control_intervals,
            widening: &widening,
        },
    );

    if !disjoint.extension_plan.is_empty() && apply_widening_plan(func, &disjoint.extension_plan) {
        changed = true;
    }

    if !disjoint.renames.is_empty() {
        changed = true;
        // A merge can pick a survivor that a later merge itself removes.
        // Resolve the plan in reverse before applying the simultaneous rename.
        let mut survivors = HashMap::<&str, &str>::default();
        for (from, to) in disjoint.renames.iter().rev() {
            let survivor = survivors.get(to.as_str()).copied().unwrap_or(to);
            survivors.insert(from, survivor);
        }
        let resolved_renames: Vec<_> = disjoint
            .renames
            .iter()
            .map(|(from, _)| (from.clone(), survivors[from.as_str()].to_owned()))
            .collect();
        rename_vars_in_function_refs(func, &resolved_renames);
        func.locals
            .retain(|local| !survivors.contains_key(local.name.as_str()));
        let unified_types = first_types_by_name(&disjoint.locals);
        for local in &mut func.locals {
            if let Some(&ty) = unified_types.get(local.name.as_str()) {
                local.ty = ty.clone();
            }
        }
    }

    changed
}

/// The assignment extensions a merge to `unified_ty` needs, or `None` when
/// some name it widens has a read that a wider variable cannot preserve.
fn widening_plan<'a>(
    facts: &WideningFacts,
    unified_ty: &NirType,
    names: impl Iterator<Item = &'a String>,
) -> Option<Vec<(String, WidenedName)>> {
    let NirType::Int {
        bits: merged_bits, ..
    } = unified_ty
    else {
        return Some(Vec::new());
    };
    let mut plan = Vec::new();
    for name in names {
        let Some(bits) = facts.original_bits(name) else {
            // A name without a known integer width takes the merged type. It
            // can only be accepted if no read of it looks above the bits it
            // is already assumed to have, since there is no width to extend
            // its assignments from.
            let widened = facts.widening_requirement(name, *merged_bits)?;
            if !widened.is_noop() {
                return None;
            }
            continue;
        };
        if bits >= *merged_bits {
            continue;
        }
        let widened = facts.widening_requirement(name, bits)?;
        if !widened.is_noop() {
            plan.push((name.clone(), widened));
        }
    }
    Some(plan)
}

#[derive(Clone, Debug)]
struct VarMeta {
    name: String,
    start: usize,
    end: usize,
}
