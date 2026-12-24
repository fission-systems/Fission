//! Table dispatches read from the code just before them.
//!
//! Most dispatches name their table in their own block, and bound a narrow one
//! in the block before. Reading those two is far cheaper than lifting the whole
//! function, and gives what the resolver would: it reads a dispatch's own block
//! apart from the rest too.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use crate::analysis::jump_tables::{FunctionDispatches, read_dispatch_alone};

use super::code::Code;
use super::{Callees, Extent, Walk, WalkContext, Walker, walk_extent};

/// How many times a table may lead to the next one. As many as the resolver
/// goes on for.
const MAX_ROUNDS: usize = 8;

/// Where a dispatch was read from.
#[derive(PartialEq, Eq)]
struct Source {
    block: u64,
    /// The block before, when the table rests on it.
    guard: Option<Range<u64>>,
}

/// The dispatches of the function at `entry`, whose `walk` waits for them, when
/// the code just before each says enough: either all of them, or as many as lead
/// to code that leaves the extent open anyway. `max_bytes` bounds the function.
/// The answer covers the jumps a walk with it meets, and comes with that walk.
pub(in super::super) fn nearby_dispatches(
    cx: &WalkContext<'_>,
    entry: u64,
    walk: &Walk,
    no_return: &BTreeSet<u64>,
    max_bytes: usize,
) -> Option<(FunctionDispatches, Walk)> {
    let walker = Walker::new(cx, entry, Callees::Known(no_return), None);
    if walker.isa.predication || walker.isa.conditional_flow {
        return None;
    }
    let mut known = FunctionDispatches::default();
    let mut sources: BTreeMap<u64, Source> = BTreeMap::new();
    let mut followed: Option<Walk> = None;
    for _ in 0..MAX_ROUNDS {
        let walk = followed.as_ref().unwrap_or(walk);
        let code = Code::of(&walker, walk, &known.targets)?;
        let mut read_any = false;
        for &jump in &walk.awaited_jumps {
            let block = code.block_start(jump);
            let guard = code.only_way_in(block);
            let Some((targets, rests_on_guard)) = read_dispatch_alone(
                cx.binary,
                cx.frontend,
                entry,
                max_bytes,
                guard.clone(),
                block..code.end(jump)?,
                jump,
            ) else {
                continue;
            };
            read_any = true;
            known.targets.insert(jump, targets);
            let guard = guard.filter(|_| rests_on_guard);
            sources.insert(jump, Source { block, guard });
        }
        if !read_any {
            return None;
        }
        let next = followed.insert(walk_extent(cx, entry, no_return, Some(&known)));
        if next.awaited_jumps.is_empty() {
            break;
        }
    }
    let walk = followed?;
    match walk.extent {
        // Code the tables lead to does, whatever the resolver makes of them.
        Extent::Open(_) if walk.awaited_jumps.is_empty() => return Some((known, walk)),
        Extent::Open(_) => return None,
        Extent::Closed { .. } => {}
    }
    // The cases may lead back to a dispatch, by a way not seen before.
    let code = Code::of(&walker, &walk, &known.targets)?;
    let holds = !code.overlaps()
        && sources.iter().all(|(&jump, source)| {
            let block = code.block_start(jump);
            block == source.block
                && (source.guard.is_none() || code.only_way_in(block) == source.guard)
        });
    holds.then_some((known, walk))
}
