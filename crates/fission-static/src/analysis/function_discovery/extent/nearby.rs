//! Table dispatches read from the code just before them.
//!
//! Most dispatches name their table in their own block, and bound a narrow one
//! in the block before. Reading those two is far cheaper than lifting the whole
//! function. It says what the resolver, which has the whole function, would:
//! where anything the resolver sees besides might tell it more or less, the
//! function is left to it. The one exception is a function so large that the
//! resolver's limit on block visits stops it. A table may be read here all the
//! same.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use crate::analysis::jump_tables::{FunctionDispatches, read_dispatch_alone};

use super::code::Code;
use super::running::{Lifted, leaves_unknown, runs};
use super::{Callees, Walk, WalkContext, Walker, walk_extent};

/// How many times a table may lead to the next one. As many as the resolver
/// goes on for.
const MAX_ROUNDS: usize = 8;

/// Where a dispatch was read from.
struct Source {
    block: u64,
    /// The one block before.
    guard: Option<Range<u64>>,
    /// Whether the table rests on more than the dispatch's own block.
    beyond_its_block: bool,
}

/// The dispatches of the function at `entry` when the code just before each
/// says all that the resolver would find. `max_bytes` bounds the function. The
/// answer comes with the walk made with it, which leaves a jump unexplained only
/// in code the resolver's lift does not get to either.
///
/// The rounds are the resolver's: each reads the dispatches of the code known
/// from the tables before.
pub(in super::super) fn nearby_dispatches(
    cx: &WalkContext<'_>,
    entry: u64,
    no_return: &BTreeSet<u64>,
    max_bytes: usize,
) -> Option<(FunctionDispatches, Walk)> {
    let walker = Walker::new(cx, entry, Callees::Known(no_return), None);
    if walker.isa.predication || walker.isa.conditional_flow {
        return None;
    }
    let mut known = FunctionDispatches::default();
    let mut sources: BTreeMap<u64, Source> = BTreeMap::new();
    let mut code = Code::of(&walker, max_bytes, &known.targets);
    if !code.complete {
        return None;
    }
    let mut lifted = Lifted::new(&walker);
    for _ in 0..MAX_ROUNDS {
        let mut unread = code.dispatches.clone();
        unread.retain(|jump| !known.targets.contains_key(jump));
        if unread.is_empty() {
            break;
        }
        let holds = facts_hold(&code);
        for jump in unread {
            let (targets, source) = read(&mut lifted, &walker, &code, holds, jump, max_bytes)?;
            known.targets.insert(jump, targets);
            sources.insert(jump, source);
        }
        let next = Code::of(&walker, max_bytes, &known.targets);
        if next.undecodable && sources.values().all(|source| !source.beyond_its_block) {
            // A table read past its end does this. The resolver's lift fails,
            // and it stays with the tables it has.
            break;
        }
        if !next.complete {
            return None;
        }
        code = next;
    }
    // The cases may lead back to a dispatch, by a way not seen before.
    let facts = facts_hold(&code);
    let same = code
        .dispatches
        .iter()
        .all(|jump| known.targets.contains_key(jump))
        && sources.iter().all(|(&jump, source)| {
            let block = code.block_start(jump);
            block == source.block
                && (!source.beyond_its_block || (facts && code.only_way_in(block) == source.guard))
        });
    if !same {
        return None;
    }
    let walk = walk_extent(cx, entry, no_return, Some(&known));
    Some((known, walk))
}

/// The targets of the dispatch at `jump`, and where they were read. `facts` is
/// what [`facts_hold`] says of `code`.
fn read(
    lifted: &mut Lifted<'_>,
    walker: &Walker<'_>,
    code: &Code,
    facts: bool,
    jump: u64,
    max_bytes: usize,
) -> Option<(Vec<u64>, Source)> {
    let block = code.block_start(jump);
    let guard = code.only_way_in(block);
    let alone = read_dispatch_alone(
        walker.cx.binary,
        walker.cx.frontend,
        walker.entry,
        max_bytes,
        guard.clone(),
        block..code.end(jump)?,
        jump,
    )?;
    if alone.beyond_its_block {
        // The resolver reads the two blocks knowing what holds on every way
        // there. It reads the same when that is nothing they use.
        let first = guard.as_ref().map_or(block, |guard| guard.start);
        let way = code.way_to(jump, &mut lifted.budget, |_, _| false)?;
        let before = way.iter().position(|&at| at == first)? + 1;
        let same = facts
            && runs(lifted, code, &way)
            && leaves_unknown(lifted, code, &way[before..], &alone.ops);
        if !same {
            return None;
        }
    }
    let source = Source {
        block,
        guard,
        beyond_its_block: alone.beyond_its_block,
    };
    Some((alone.targets, source))
}

/// Whether what the resolver knows from outside a dispatch's block can be told
/// from the ways there. It keeps none of it when an indirect jump goes it does
/// not know where, or when blocks share a start address. Instructions that
/// share bytes (a table read past its end leads to some) are in blocks not
/// followed here.
fn facts_hold(code: &Code) -> bool {
    !code.traps_indirectly && !code.splits_an_instruction && !code.overlaps()
}
