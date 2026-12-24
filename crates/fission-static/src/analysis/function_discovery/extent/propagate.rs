//! The extents of an image's functions, each walk knowing which of the
//! functions it calls return. A walk that waits for its dispatches is made again
//! with them resolved.

use std::collections::{BTreeMap, BTreeSet};

use fission_cspec::RegisterNamer;
use rayon::prelude::*;

use crate::analysis::jump_tables::{FunctionDispatches, resolve_function_dispatches};

use super::super::discovery_diag_enabled;
use super::nearby::nearby_dispatches;
use super::unreadable::has_unreadable_dispatch;
use super::verdicts::Verdicts;
use super::{Walk, WalkContext, first_after, walk_extent};

/// Walk the functions at `starts`. Of the others, `functions` lists the starts
/// that can be walked, sorted; one is read only when a walk calls it, and only
/// as far as it takes to say whether it returns.
pub(in super::super) fn compute_extents(
    cx: &WalkContext<'_>,
    starts: &[u64],
    functions: &[u64],
) -> BTreeMap<u64, Walk> {
    let mut verdicts = Verdicts::new(cx, functions);
    let nothing = BTreeSet::new();
    let mut walks: BTreeMap<u64, Walk> = starts
        .par_iter()
        .map(|&start| (start, walk_extent(cx, start, &nothing, None)))
        .collect();
    cut_at_calls(&mut walks, &mut verdicts, |start, no_return| {
        walk_extent(cx, start, no_return, None)
    });

    let awaiting: Vec<u64> = walks
        .par_iter()
        .filter(|(start, walk)| {
            !walk.awaited_jumps.is_empty() && !has_unreadable_dispatch(cx, **start, walk)
        })
        .map(|(&start, _)| start)
        .collect();
    let max_bytes = |start: u64| {
        first_after(cx.walls.firm, start).map_or(usize::MAX, |next| {
            usize::try_from(next - start).unwrap_or(usize::MAX)
        })
    };
    let no_return = verdicts.no_return();
    let mut dispatches: BTreeMap<u64, FunctionDispatches> = awaiting
        .par_iter()
        .filter_map(|&start| {
            let walk = &walks[&start];
            let known = nearby_dispatches(cx, start, walk, no_return, max_bytes(start))?;
            Some((start, known))
        })
        .collect();
    // The rest take the whole function, lifted up to the next firm start.
    let unread: Vec<u64> = awaiting
        .iter()
        .copied()
        .filter(|start| !dispatches.contains_key(start))
        .collect();
    if discovery_diag_enabled() {
        eprintln!(
            "DISCOVERY_DIAG: extent_starts={} callees_asked={} dispatches_resolved={} lifted={}",
            walks.len(),
            verdicts.len(),
            awaiting.len(),
            unread.len()
        );
    }
    if awaiting.is_empty() {
        return walks;
    }
    if !unread.is_empty() {
        // The names the cspec and calling convention give the stack and frame
        // registers.
        let registers =
            RegisterNamer::from_options(&fission_cspec::seed_nir_render_options(cx.binary));
        dispatches.par_extend(unread.into_par_iter().filter_map(|start| {
            let bytes = max_bytes(start);
            let known =
                resolve_function_dispatches(cx.binary, cx.frontend, &registers, start, bytes)?;
            Some((start, known))
        }));
    }
    let mut followed: BTreeMap<u64, Walk> = dispatches
        .par_iter()
        .map(|(&start, known)| {
            let walk = walk_extent(cx, start, verdicts.no_return(), Some(known));
            (start, walk)
        })
        .collect();
    cut_at_calls(&mut followed, &mut verdicts, |start, no_return| {
        walk_extent(cx, start, no_return, dispatches.get(&start))
    });
    walks.extend(followed);
    walks
}

/// Ask whether what `walks` call returns, and make those again that call
/// something just learnt not to. A walk that stops at more calls reads no
/// others, so once is enough.
fn cut_at_calls(
    walks: &mut BTreeMap<u64, Walk>,
    verdicts: &mut Verdicts<'_>,
    walk: impl Fn(u64, &BTreeSet<u64>) -> Walk + Sync,
) {
    let known = verdicts.no_return().clone();
    let calls: BTreeSet<u64> = walks
        .values()
        .flat_map(|walk| walk.calls.iter().copied())
        .collect();
    verdicts.ask(calls);
    let no_return = verdicts.no_return();
    walks.par_iter_mut().for_each(|(&start, made)| {
        if made
            .calls
            .iter()
            .any(|call| no_return.contains(call) && !known.contains(call))
        {
            *made = walk(start, no_return);
        }
    });
}
