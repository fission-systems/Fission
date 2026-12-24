//! What the walks of one image learn from each other: which functions never
//! return.

use std::collections::{BTreeMap, BTreeSet};

use fission_loader::LoadedBinary;
use rayon::prelude::*;

use super::super::ranges::is_in_executable_ranges;
use super::super::targets::is_target_no_return;
use super::{Walk, WalkContext, walk_extent};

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
    let mut pending = entries.to_vec();
    while !pending.is_empty() {
        let round: Vec<(u64, Walk)> = pending
            .par_iter()
            .map(|&entry| (entry, walk_extent(cx, entry, &no_return)))
            .collect();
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
