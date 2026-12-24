//! What the walks of one image learn from each other: which functions never
//! return. A walk that meets an indirect jump is made again with the function's
//! dispatches resolved.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use fission_cspec::RegisterNamer;
use fission_loader::LoadedBinary;
use rayon::prelude::*;

use crate::analysis::jump_tables::{FunctionDispatches, resolve_function_dispatches};

use super::super::ranges::is_in_executable_ranges;
use super::super::targets::is_target_no_return;
use super::{Walk, WalkContext, first_after, walk_extent};

/// Walk the functions at `entries`. One whose walk finds no way back does not
/// return, so whoever calls it is walked again, until nothing more is learnt.
///
/// A verdict stands: a later walk reads no more than the one that gave it, so a
/// return that one did not find is not there. The later extent may still be
/// open, when what it no longer reads was what explained a path.
pub(in super::super) fn compute_extents(
    cx: &WalkContext<'_>,
    entries: &[u64],
) -> BTreeMap<u64, Walk> {
    let mut walks = BTreeMap::new();
    let mut no_return = BTreeSet::new();
    // Who calls each target. A new key is a target not yet asked about.
    let mut callers: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    // The names the cspec and calling convention give the stack and frame
    // registers, read only when a walk meets an indirect jump.
    let registers = OnceLock::new();
    // Resolved once, for the entries whose walk met an indirect jump.
    let mut dispatches: BTreeMap<u64, Option<FunctionDispatches>> = BTreeMap::new();
    let mut pending = entries.to_vec();
    pending.sort_unstable();
    pending.dedup();
    while !pending.is_empty() {
        let walked: Vec<_> = pending
            .par_iter()
            .map(|&entry| {
                if let Some(known) = dispatches.get(&entry) {
                    let walk = walk_extent(cx, entry, &no_return, known.as_ref());
                    return (entry, walk, None);
                }
                let walk = walk_extent(cx, entry, &no_return, None);
                if !walk.indirect {
                    return (entry, walk, None);
                }
                let registers = registers.get_or_init(|| {
                    RegisterNamer::from_options(&fission_cspec::seed_nir_render_options(cx.binary))
                });
                let known = dispatches_of(cx, registers, entry);
                let walk = walk_extent(cx, entry, &no_return, known.as_ref());
                (entry, walk, Some(known))
            })
            .collect();
        let mut round = Vec::with_capacity(walked.len());
        for (entry, walk, resolved) in walked {
            dispatches.extend(resolved.map(|known| (entry, known)));
            round.push((entry, walk));
        }
        let mut unasked = Vec::new();
        for (entry, walk) in &round {
            for &target in &walk.calls {
                callers
                    .entry(target)
                    .or_insert_with(|| {
                        unasked.push(target);
                        BTreeSet::new()
                    })
                    .insert(*entry);
            }
        }
        let mut learnt: Vec<u64> = unasked
            .into_par_iter()
            .filter(|&target| named_no_return(cx, target))
            .collect();
        learnt.extend(
            round
                .iter()
                .filter(|(_, walk)| !walk.may_return)
                .map(|&(entry, _)| entry),
        );
        learnt.retain(|&target| no_return.insert(target));
        walks.extend(round);
        let affected: BTreeSet<u64> = learnt
            .iter()
            .filter_map(|target| callers.get(target))
            .flatten()
            .copied()
            .collect();
        pending = affected.into_iter().collect();
    }
    walks
}

/// The dispatches of the function at `entry`, lifted up to the next firm
/// start.
fn dispatches_of(
    cx: &WalkContext<'_>,
    registers: &RegisterNamer,
    entry: u64,
) -> Option<FunctionDispatches> {
    let max_bytes = first_after(cx.walls.firm, entry).map_or(usize::MAX, |next| {
        usize::try_from(next - entry).unwrap_or(usize::MAX)
    });
    resolve_function_dispatches(cx.binary, cx.frontend, registers, entry, max_bytes)
}

/// Whether what is known before any walk says `target` does not return: a
/// function or import slot so named, or a thunk into such an import.
fn named_no_return(cx: &WalkContext<'_>, target: u64) -> bool {
    if is_in_executable_ranges(target, cx.executable_ranges) {
        cx.decodes
            .is_no_return_target(cx.binary, cx.frontend, target)
    } else {
        // Outside executable code only what the loader declares an import is
        // named: naming another address reads what a data slot holds now, and
        // the program may write another pointer there.
        declares_import(cx.binary, target) && is_target_no_return(cx.binary, target)
    }
}

/// Whether the loader declares `address` an import: a slot it fills with an
/// imported address, or the stand-in it gives an external symbol of a
/// relocatable object.
fn declares_import(binary: &LoadedBinary, address: u64) -> bool {
    binary.iat_symbols.contains_key(&address)
        || binary
            .function_at_exact(address)
            .is_some_and(|function| function.is_import)
}
