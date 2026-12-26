//! The extents of an image's functions, each walk knowing which of the
//! functions it calls return. A walk that waits for its dispatches is made again
//! with them resolved.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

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

    // A function is lifted up to the next firm start.
    let max_bytes = |start: u64| {
        first_after(cx.walls.firm, start).map_or(usize::MAX, |next| {
            usize::try_from(next - start).unwrap_or(usize::MAX)
        })
    };
    let awaiting: Vec<u64> = walks
        .par_iter()
        .filter(|(start, walk)| {
            !walk.awaited_jumps.is_empty()
                && !has_unreadable_dispatch(cx, **start, walk, max_bytes(**start))
        })
        .map(|(&start, _)| start)
        .collect();
    if discovery_diag_enabled() {
        eprintln!(
            "DISCOVERY_DIAG: extent_starts={} callees_asked={} dispatches_resolved={}",
            walks.len(),
            verdicts.len(),
            awaiting.len()
        );
    }
    if awaiting.is_empty() {
        return walks;
    }
    // Names the stack and frame registers.
    let registers = OnceLock::new();
    let no_return = verdicts.no_return();
    let (dispatches, mut followed): (BTreeMap<u64, FunctionDispatches>, BTreeMap<u64, Walk>) =
        awaiting
            .into_par_iter()
            .filter_map(|start| {
                let max_bytes = max_bytes(start);
                let (known, walk) =
                    nearby_dispatches(cx, start, no_return, max_bytes).or_else(|| {
                        let registers = registers
                            .get_or_init(|| fission_cspec::register_namer_for_binary(cx.binary));
                        let known = resolve_function_dispatches(
                            cx.binary,
                            cx.frontend,
                            registers,
                            start,
                            max_bytes,
                        )?;
                        let walk = walk_extent(cx, start, no_return, Some(&known));
                        Some((known, walk))
                    })?;
                Some(((start, known), (start, walk)))
            })
            .unzip();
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
