//! The two pair scans of the variable-merge pass: which stack views fold
//! into one binding, and which names with disjoint live ranges share one.
//!
//! Each scan visits the pairs of locals in declaration order and merges
//! greedily, so a function with a few thousand locals asks millions of pair
//! questions. A question is a conjunction of conditions that have no effect
//! of their own, so they may be asked in any order, and what a condition
//! reads of a local changes only when that local survives a merge. The scans
//! keep those readings in arrays, by local or by name where the pass keys a
//! fact by name, and refresh the survivor's after each merge: a pair then
//! costs a few array reads instead of string hashes, string copies and a walk
//! over every control interval.
//!
//! [`super::by_name`] is the pass these scans were taken from. Debug builds
//! and the tests hold the two to the same result.

use super::merge_eligibility::{is_eligible_for_speculative_merge, name_priority};
use super::merge_types::{force_unify_types_for_merge, unify_types_for_merge};
use super::stack_views::{get_stack_span_from_parts, spans_overlap};
use super::widening::{WidenedName, WideningFacts};
use super::widening_plan;
use crate::prelude::*;
use crate::{HashMap, HashSet};

/// The stack views that fold into one binding.
pub(super) struct StackViewMerges {
    /// `(merged name, surviving name)`, in merge order.
    pub(super) renames: Vec<(String, String)>,
    /// The locals, each survivor with the type its views unify to.
    pub(super) locals: Vec<PreHirBinding>,
}

/// Fold stack bindings that view the same slot.
///
/// A pair is asked with the first local as it was when its turn began (its
/// span and type are not read again after a merge widens it) and the second
/// as it is now, which is what the scan by name does.
pub(super) fn plan_stack_view_merges(
    locals: &[PreHirBinding],
    param_names: &HashSet<String>,
    read_vars: &HashSet<String>,
) -> StackViewMerges {
    let mut stack_locals = locals.to_vec();
    let count = stack_locals.len();
    let is_param: Vec<bool> = locals
        .iter()
        .map(|local| param_names.contains(&local.name))
        .collect();
    let is_read: Vec<bool> = locals
        .iter()
        .map(|local| read_vars.contains(&local.name))
        .collect();
    let is_slot: Vec<bool> = locals
        .iter()
        .map(|local| local.name.starts_with("slot_"))
        .collect();
    let mut spans: Vec<Option<(i64, u32, bool)>> = locals
        .iter()
        .map(|local| get_stack_span_from_parts(local.origin, &local.ty))
        .collect();
    let mut merged = vec![false; count];
    let mut renames = Vec::new();

    for i in 0..count {
        if merged[i] || is_param[i] {
            continue;
        }
        let Some((offset1, size1, is_derived1)) = spans[i] else {
            continue;
        };
        let first_ty = stack_locals[i].ty.clone();

        for j in (i + 1)..count {
            if merged[j] || is_param[j] {
                continue;
            }
            let Some((offset2, size2, is_derived2)) = spans[j] else {
                continue;
            };
            // Different starting offsets cannot share one variable name by
            // renaming when either view is read: renaming drops the byte
            // offset and access width (e.g. a dword read at +8 becomes the
            // enclosing 32-byte struct at +0).
            let distinct_read_stack_states = offset1 != offset2 && (is_read[i] || is_read[j]);
            let can_merge = (!is_slot[i] && !is_slot[j])
                && !distinct_read_stack_states
                && ((is_derived1 == is_derived2
                    && spans_overlap((offset1, size1), (offset2, size2)))
                    || (offset1 == offset2));
            if !can_merge {
                continue;
            }

            let keeps_first =
                name_priority(&stack_locals[i].name) >= name_priority(&stack_locals[j].name);
            let (keep_idx, merge_idx) = if keeps_first { (i, j) } else { (j, i) };
            let unified_ty = if keeps_first {
                force_unify_types_for_merge(&first_ty, &stack_locals[j].ty)
            } else {
                force_unify_types_for_merge(&stack_locals[j].ty, &first_ty)
            };
            renames.push((
                stack_locals[merge_idx].name.clone(),
                stack_locals[keep_idx].name.clone(),
            ));
            stack_locals[keep_idx].ty = unified_ty;
            spans[keep_idx] = get_stack_span_from_parts(
                stack_locals[keep_idx].origin,
                &stack_locals[keep_idx].ty,
            );
            merged[merge_idx] = true;
        }
    }

    StackViewMerges {
        renames,
        locals: stack_locals,
    }
}

/// What the disjoint-range scan reads besides the locals themselves.
pub(super) struct DisjointRangeFacts<'a> {
    pub(super) param_names: &'a HashSet<String>,
    /// Names no merge may touch.
    pub(super) barriers: &'a HashSet<String>,
    /// Pairs, in string order, that must stay two names.
    pub(super) blocked_pairs: &'a HashSet<(String, String)>,
    /// First and last statement of each name's live range.
    pub(super) ranges: &'a HashMap<String, (usize, usize)>,
    /// Statement intervals of the loops and switches a merge must not cross.
    pub(super) control_intervals: &'a [(usize, usize)],
    pub(super) widening: &'a WideningFacts,
}

/// The names with disjoint live ranges that share one binding.
pub(super) struct DisjointRangeMerges {
    /// `(merged name, surviving name)`, in merge order.
    pub(super) renames: Vec<(String, String)>,
    /// Per merged-in name: the width its assignments must extend to and how.
    pub(super) extension_plan: HashMap<String, WidenedName>,
    /// The locals, each survivor with its unified type.
    pub(super) locals: Vec<PreHirBinding>,
}

/// Names the set of control intervals that contain a live range, so that two
/// ranges sit inside the same intervals exactly when their classes are equal.
struct BoundaryClasses<'a> {
    intervals: &'a [(usize, usize)],
    classes: HashMap<Vec<u32>, u32>,
}

impl BoundaryClasses<'_> {
    fn class_of(&mut self, (start, end): (usize, usize)) -> u32 {
        let containing: Vec<u32> = self
            .intervals
            .iter()
            .enumerate()
            .filter(|&(_, &(c_start, c_end))| start >= c_start && end <= c_end)
            .map(|(index, _)| index as u32)
            .collect();
        let next = self.classes.len() as u32;
        *self.classes.entry(containing).or_insert(next)
    }
}

/// Speculatively merge variables with disjoint live ranges and compatible
/// types.
pub(super) fn plan_disjoint_range_merges(
    locals: &[PreHirBinding],
    facts: &DisjointRangeFacts<'_>,
) -> DisjointRangeMerges {
    let mut current_locals = locals.to_vec();
    let count = current_locals.len();
    let mut renames = Vec::new();
    let mut extension_plan: HashMap<String, WidenedName> = HashMap::default();

    // One id per distinct name, numbered in string order: the smaller id of
    // a pair is then the name that sorts first, which is how a blocked pair
    // is stored. The pass keys live ranges by name, so a range and what is
    // derived from it are kept per id.
    let mut names: Vec<&String> = locals.iter().map(|local| &local.name).collect();
    names.sort_unstable();
    names.dedup();
    let id_of_name: HashMap<&str, u32> = names
        .iter()
        .enumerate()
        .map(|(id, name)| (name.as_str(), id as u32))
        .collect();
    let ids: Vec<usize> = locals
        .iter()
        .map(|local| id_of_name[local.name.as_str()] as usize)
        .collect();
    let blocked: HashSet<(u32, u32)> = facts
        .blocked_pairs
        .iter()
        .filter_map(|(first, second)| {
            Some((
                *id_of_name.get(first.as_str())?,
                *id_of_name.get(second.as_str())?,
            ))
        })
        .collect();
    let is_blocked = |left: u32, right: u32| blocked.contains(&(left.min(right), left.max(right)));

    let mut ranges: Vec<Option<(usize, usize)>> = names
        .iter()
        .map(|name| facts.ranges.get(name.as_str()).copied())
        .collect();
    let mut boundaries = BoundaryClasses {
        intervals: facts.control_intervals,
        classes: HashMap::default(),
    };
    // A name without a range is never compared: any class will do for it.
    // A range is inside an interval exactly when both of its ends are, so the
    // hull of two ranges of one class has that class too: a survivor keeps
    // the class it had.
    let classes: Vec<u32> = ranges
        .iter()
        .map(|range| range.map_or(u32::MAX, |range| boundaries.class_of(range)))
        .collect();

    // Binding names and initializers never change inside the pair loop (only
    // `ty` and `origin` do), so what is read off them is read once per local.
    let priorities: Vec<usize> = locals
        .iter()
        .map(|local| name_priority(&local.name))
        .collect();
    // A candidate's name is no hardware register and has priority 0 or 1
    // (`is_eligible_for_speculative_merge`). The pass by name also asks every
    // pair for one synthetic temporary, which a priority of at most 1 is, and
    // rejects two architectural registers; between two candidates the first
    // always holds and the second never does, so neither is asked here.
    let candidate: Vec<bool> = locals
        .iter()
        .map(|local| {
            is_eligible_for_speculative_merge(local)
                && !facts.param_names.contains(&local.name)
                && local.initializer.is_none()
                && !facts.barriers.contains(&local.name)
        })
        .collect();
    let span_offset = |local: &PreHirBinding| {
        get_stack_span_from_parts(local.origin, &local.ty).map(|(offset, _, _)| offset)
    };
    let mut span_offsets: Vec<Option<i64>> = locals.iter().map(span_offset).collect();
    let mut members: Vec<Vec<u32>> = ids.iter().map(|&id| vec![id as u32]).collect();
    let mut merged = vec![false; count];

    for i in 0..count {
        if merged[i] || !candidate[i] || ranges[ids[i]].is_none() {
            continue;
        }

        for j in (i + 1)..count {
            if merged[j] || !candidate[j] {
                continue;
            }
            let Some((start2, end2)) = ranges[ids[j]] else {
                continue;
            };
            let Some((start1, end1)) = ranges[ids[i]] else {
                break;
            };

            let disjoint = end1 < start2 || end2 < start1;
            if !disjoint {
                continue;
            }
            // Control-Flow Boundaries: reject merges across major loop scopes
            // or switch boundaries. If one variable is loop-local and the
            // other is not, the two are not inside the same intervals.
            if classes[ids[i]] != classes[ids[j]] {
                continue;
            }
            // A preceding merge in this same outer iteration may have
            // widened the survivor or supplied its storage origin.
            if let (Some(offset1), Some(offset2)) = (span_offsets[i], span_offsets[j])
                && offset1 != offset2
            {
                continue;
            }
            // Same barrier as copy-alias merge: co-occurring names are not the
            // same value (saturating_add: a, b, and sum must stay distinct).
            if members[i]
                .iter()
                .any(|&left| members[j].iter().any(|&right| is_blocked(left, right)))
            {
                continue;
            }
            let Some(unified_ty) =
                unify_types_for_merge(&current_locals[i].ty, &current_locals[j].ty)
            else {
                continue;
            };
            // A merge that widens a name must keep what its readers see.
            let Some(widened) = widening_plan(
                facts.widening,
                &unified_ty,
                members[i]
                    .iter()
                    .chain(members[j].iter())
                    .map(|&id| names[id as usize]),
            ) else {
                continue;
            };

            let is_stack = |local: &PreHirBinding| {
                local
                    .origin
                    .is_some_and(|origin| !matches!(origin, NirBindingOrigin::Temp))
            };
            let is_stack1 = is_stack(&current_locals[i]);
            let is_stack2 = is_stack(&current_locals[j]);
            let keeps_first = if is_stack1 != is_stack2 {
                is_stack1
            } else if priorities[i] != priorities[j] {
                priorities[i] > priorities[j]
            } else {
                start1 <= start2
            };
            let (keep_idx, merge_idx) = if keeps_first { (i, j) } else { (j, i) };

            renames.push((
                current_locals[merge_idx].name.clone(),
                current_locals[keep_idx].name.clone(),
            ));
            extension_plan.extend(widened);

            current_locals[keep_idx].ty = unified_ty;
            let keep_origin = current_locals[keep_idx].origin;
            let merge_origin = current_locals[merge_idx].origin;
            if (keep_origin.is_none() || matches!(keep_origin, Some(NirBindingOrigin::Temp)))
                && merge_origin.is_some()
                && !matches!(merge_origin, Some(NirBindingOrigin::Temp))
            {
                current_locals[keep_idx].origin = merge_origin;
            }
            span_offsets[keep_idx] = span_offset(&current_locals[keep_idx]);

            let (k_start, k_end) = ranges[ids[keep_idx]].unwrap_or((0, 0));
            let (m_start, m_end) = ranges[ids[merge_idx]].unwrap_or((0, 0));
            ranges[ids[keep_idx]] = Some((k_start.min(m_start), k_end.max(m_end)));

            let merged_members = std::mem::take(&mut members[merge_idx]);
            members[keep_idx].extend(merged_members);

            merged[merge_idx] = true;
            if merge_idx == i {
                break;
            }
        }
    }

    DisjointRangeMerges {
        renames,
        extension_plan,
        locals: current_locals,
    }
}

/// The type of the first binding of each name.
pub(super) fn first_types_by_name(locals: &[PreHirBinding]) -> HashMap<&str, &NirType> {
    let mut types: HashMap<&str, &NirType> = HashMap::default();
    for local in locals {
        types.entry(local.name.as_str()).or_insert(&local.ty);
    }
    types
}
