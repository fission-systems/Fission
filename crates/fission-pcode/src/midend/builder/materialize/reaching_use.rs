//! Where a definition's value is first read after it leaves its block.
//!
//! Lowering asks this of most definitions it meets. Answered by a walk from
//! the definition, each question visits every block the value could flow
//! through, and a value nothing reads flows through the whole function. The
//! blocks that matter are the same for every definition of one storage key,
//! so they are found once per key:
//!
//! * [`KeyBlockEvents`] holds what each block does with the key first (reads
//!   it, or overwrites it) and where it overwrites it last. Only the p-code
//!   is read.
//! * [`ReachingUseIndex`] holds the key's live blocks: those from whose start
//!   some path reads the key before overwriting it. They follow from the
//!   events and the builder's current successor lists.
//!
//! No read is reached unless a successor of the definition's block is live,
//! and the first read is found by a walk that enters live blocks only.

use super::scans::BlockVisited;
use super::*;
use std::cell::{OnceCell, RefCell};
use std::collections::VecDeque;
use std::rc::Rc;

/// What a block entered from its start meets first of one storage key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FirstEvent {
    /// The op at this index reads the key before any op overwrites it.
    Read(usize),
    /// An op overwrites the key before any op reads it.
    Overwrite,
}

#[derive(Debug, Clone, Copy)]
struct BlockEvents {
    block: usize,
    first: FirstEvent,
    /// The last op of the block that overwrites the key.
    last_overwrite: Option<usize>,
}

/// What the blocks of a function do with one storage key: one entry per block
/// that reads or overwrites it, ascending.
///
/// It is read off the p-code alone, so it never goes stale and every fork of
/// a builder shares it.
#[derive(Debug)]
pub(in crate::midend::builder) struct KeyBlockEvents {
    blocks: Vec<BlockEvents>,
}

impl KeyBlockEvents {
    /// `candidates` are the ops that may hold a varnode matching `key`, in
    /// `(block, op)` order (`SpaceOpIndex::candidate_ops`).
    fn build(
        blocks: &[crate::pcode::PcodeBasicBlock],
        candidates: &[(usize, usize)],
        key: &VarnodeKey,
    ) -> Self {
        let mut events: Vec<BlockEvents> = Vec::new();
        for &(block, op_idx) in candidates {
            let op = &blocks[block].ops[op_idx];
            let reads = op
                .inputs
                .iter()
                .any(|input| PreviewBuilder::varnode_matches_key(input, key));
            let overwrites = PreviewBuilder::op_kills_varnode_definition(op, key);
            if !reads && !overwrites {
                continue;
            }
            if events.last().is_none_or(|last| last.block != block) {
                events.push(BlockEvents {
                    block,
                    // An op that reads the key and writes it reads it first.
                    first: if reads {
                        FirstEvent::Read(op_idx)
                    } else {
                        FirstEvent::Overwrite
                    },
                    last_overwrite: None,
                });
            }
            if overwrites && let Some(last) = events.last_mut() {
                last.last_overwrite = Some(op_idx);
            }
        }
        Self { blocks: events }
    }

    fn of(&self, block: usize) -> Option<&BlockEvents> {
        let at = self
            .blocks
            .binary_search_by_key(&block, |entry| entry.block)
            .ok()?;
        Some(&self.blocks[at])
    }
}

/// The blocks a value of one storage key is live into.
#[derive(Debug, Clone)]
enum LiveBlocks {
    /// No block reads the key before overwriting it.
    None,
    /// One bit per block of a function of at most 64.
    Word(u64),
    Words(Rc<[u64]>),
}

impl LiveBlocks {
    fn contains(&self, block: usize) -> bool {
        match self {
            Self::None => false,
            Self::Word(word) => block < 64 && word >> block & 1 == 1,
            Self::Words(words) => words
                .get(block >> 6)
                .is_some_and(|word| word >> (block & 63) & 1 == 1),
        }
    }
}

#[derive(Debug, Clone)]
struct KeyReach {
    events: Rc<KeyBlockEvents>,
    live: LiveBlocks,
}

/// The reverse of a builder's successor lists.
#[derive(Debug)]
pub(super) struct Predecessors {
    /// `sources[starts[b]..starts[b + 1]]` are the blocks with an edge to `b`.
    starts: Vec<usize>,
    sources: Vec<usize>,
}

impl Predecessors {
    /// `None` when a list belongs to, or names, a block that is not one of
    /// the `block_count` p-code blocks: a copy made by node splitting.
    fn of_successors(successors: &[Vec<usize>], block_count: usize) -> Option<Self> {
        let within = successors.len() <= block_count
            && successors
                .iter()
                .flatten()
                .all(|&target| target < block_count);
        within.then(|| Self::within(successors, block_count))
    }

    /// The edges into each of the first `block_count` blocks, sources
    /// ascending. An edge into a block beyond them is left out.
    pub(super) fn within(successors: &[Vec<usize>], block_count: usize) -> Self {
        let mut starts = vec![0usize; block_count + 1];
        for &target in successors.iter().flatten() {
            if target < block_count {
                starts[target + 1] += 1;
            }
        }
        for block in 0..block_count {
            starts[block + 1] += starts[block];
        }
        let mut next = starts.clone();
        let mut sources = vec![0usize; starts[block_count]];
        for (source, targets) in successors.iter().enumerate() {
            for &target in targets {
                if target < block_count {
                    sources[next[target]] = source;
                    next[target] += 1;
                }
            }
        }
        Self { starts, sources }
    }

    pub(super) fn of(&self, block: usize) -> &[usize] {
        &self.sources[self.starts[block]..self.starts[block + 1]]
    }
}

/// Per storage key, the blocks a value of the key is live into, over one
/// version of a builder's successor lists.
///
/// Forks of a builder share the index for as long as they share those lists:
/// [`PreviewBuilder::successors_changed`] gives a builder that edits them an
/// empty one, and leaves the others theirs.
#[derive(Debug, Default)]
pub(in crate::midend::builder) struct ReachingUseIndex {
    /// `None` inside: the successor lists reach beyond the p-code blocks, and
    /// the index decides nothing.
    predecessors: OnceCell<Option<Predecessors>>,
    keys: RefCell<rustc_hash::FxHashMap<VarnodeKey, KeyReach>>,
    /// Blocks entered while finding live blocks and walking them.
    #[cfg(test)]
    pub(super) steps: std::cell::Cell<usize>,
}

impl ReachingUseIndex {
    #[inline]
    fn step(&self) {
        #[cfg(test)]
        self.steps.set(self.steps.get() + 1);
    }

    /// The blocks from whose start some path reads the key before it
    /// overwrites it: those that read it first, and those that neither read
    /// nor overwrite it and lead to one that is live.
    fn live_blocks(
        &self,
        events: &KeyBlockEvents,
        predecessors: &Predecessors,
        block_count: usize,
    ) -> LiveBlocks {
        let mut pending: Vec<usize> = events
            .blocks
            .iter()
            .filter(|entry| matches!(entry.first, FirstEvent::Read(_)))
            .map(|entry| entry.block)
            .collect();
        if pending.is_empty() {
            return LiveBlocks::None;
        }
        let mut words = vec![0u64; block_count.div_ceil(64)];
        for &block in &pending {
            words[block >> 6] |= 1 << (block & 63);
        }
        while let Some(block) = pending.pop() {
            self.step();
            for &source in predecessors.of(block) {
                let bit = 1u64 << (source & 63);
                // A block with an entry either reads the key first, and is
                // live already, or overwrites it first, and no value of the
                // key crosses it.
                if words[source >> 6] & bit != 0 || events.of(source).is_some() {
                    continue;
                }
                words[source >> 6] |= bit;
                pending.push(source);
            }
        }
        match words.as_slice() {
            [word] => LiveBlocks::Word(*word),
            _ => LiveBlocks::Words(words.into()),
        }
    }
}

impl<'a> PreviewBuilder<'a> {
    /// Drop what was derived from the successor lists. Whatever hands out
    /// mutable access to them, or replaces them, calls this.
    pub(crate) fn successors_changed(&mut self) {
        self.reaching_use_index = Default::default();
        self.forward_distances = Default::default();
    }

    fn key_block_events(&self, key: &VarnodeKey) -> Rc<KeyBlockEvents> {
        if let Some(found) = self.key_block_events.borrow().get(key) {
            return Rc::clone(found);
        }
        let built = Rc::new(KeyBlockEvents::build(
            &self.pcode.blocks,
            &self.analysis.space_op_index.candidate_ops(key),
            key,
        ));
        self.key_block_events
            .borrow_mut()
            .insert(key.clone(), Rc::clone(&built));
        built
    }

    /// What the index holds for a definition of `output` at the given site
    /// and the successors of its block, or `None` where the index does not
    /// decide the question:
    ///
    /// * for a return register, which a call overwrites without naming it,
    ///   so that whether a block overwrites it is not a fact of the p-code;
    /// * once node splitting has added blocks that are not p-code blocks.
    ///
    /// `Some(None)` is a definition no read reaches, known without a walk:
    /// its block has no successor, or overwrites the key after it.
    fn reaching_use_facts(
        &self,
        definition_block_idx: usize,
        definition_op_idx: usize,
        output: &Varnode,
    ) -> Option<Option<(KeyReach, &[usize])>> {
        if self.register_namer().is_primary_return_register(output) {
            return None;
        }
        let index = &*self.reaching_use_index;
        let block_count = self.pcode.blocks.len();
        let predecessors = index
            .predecessors
            .get_or_init(|| Predecessors::of_successors(&self.successors, block_count))
            .as_ref()?;
        let Some(successors) = self
            .successors
            .get(definition_block_idx)
            .filter(|successors| !successors.is_empty())
        else {
            return Some(None);
        };
        let key = VarnodeKey::from(output);
        let known = index.keys.borrow().get(&key).cloned();
        let reach = match known {
            Some(reach) => reach,
            None => {
                let events = self.key_block_events(&key);
                let live = index.live_blocks(&events, predecessors, block_count);
                let reach = KeyReach { events, live };
                index.keys.borrow_mut().insert(key, reach.clone());
                reach
            }
        };
        if reach
            .events
            .of(definition_block_idx)
            .and_then(|entry| entry.last_overwrite)
            .is_some_and(|at| at > definition_op_idx)
        {
            return Some(None);
        }
        Some(Some((reach, successors.as_slice())))
    }

    /// Find the first use reached after leaving the definition's block.
    ///
    /// The search follows CFG edges from the exact definition site and stops a
    /// path at the first overlapping write. Same-block uses after the
    /// definition are intentionally ignored here; callers analyze those with
    /// `collect_output_use_sites_in_block`. Re-entering the block over a
    /// backedge is a non-local use and is therefore included.
    pub(in crate::midend::builder) fn first_reaching_output_use_after_block_exit(
        &self,
        definition_block_idx: usize,
        definition_op_idx: usize,
        output: &Varnode,
    ) -> Option<(usize, u64, usize, u32)> {
        let Some(facts) = self.reaching_use_facts(definition_block_idx, definition_op_idx, output)
        else {
            return self.first_reaching_output_use_by_walk(
                definition_block_idx,
                definition_op_idx,
                output,
            );
        };
        let found = facts.and_then(|(reach, successors)| self.first_live_read(&reach, successors));
        #[cfg(any(test, debug_assertions))]
        debug_assert_eq!(
            found,
            self.first_reaching_output_use_by_walk(definition_block_idx, definition_op_idx, output),
            "the live blocks must lead to the read the walk over every block finds"
        );
        found
    }

    /// Whether [`Self::first_reaching_output_use_after_block_exit`] finds a
    /// use. A read is reached exactly when a successor of the definition's
    /// block is live for the key, so no walk is needed to know.
    pub(in crate::midend::builder) fn output_use_reaches_after_block_exit(
        &self,
        definition_block_idx: usize,
        definition_op_idx: usize,
        output: &Varnode,
    ) -> bool {
        let Some(facts) = self.reaching_use_facts(definition_block_idx, definition_op_idx, output)
        else {
            return self
                .first_reaching_output_use_by_walk(definition_block_idx, definition_op_idx, output)
                .is_some();
        };
        let reached = facts.is_some_and(|(reach, successors)| {
            successors.iter().any(|&block| reach.live.contains(block))
        });
        #[cfg(any(test, debug_assertions))]
        debug_assert_eq!(
            reached,
            self.first_reaching_output_use_by_walk(definition_block_idx, definition_op_idx, output)
                .is_some(),
            "a live successor must be what the walk over every block reads from"
        );
        reached
    }

    /// The read the walk over every block from `successors` meets first.
    ///
    /// That walk returns from the first block it takes off its queue that
    /// reads the key first. A block that is not live is one it leaves without
    /// returning, and one whose successors are not live either, so dropping
    /// such blocks from the queue leaves the live ones in their order.
    fn first_live_read(
        &self,
        reach: &KeyReach,
        successors: &[usize],
    ) -> Option<(usize, u64, usize, u32)> {
        let live = &reach.live;
        let mut queue: VecDeque<usize> = VecDeque::new();
        queue.extend(
            successors
                .iter()
                .copied()
                .filter(|&block| live.contains(block)),
        );
        if queue.is_empty() {
            return None;
        }
        let mut visited = BlockVisited::new(self.pcode.blocks.len());
        while let Some(block_idx) = queue.pop_front() {
            if !visited.insert(block_idx) {
                continue;
            }
            self.reaching_use_index.step();
            match reach.events.of(block_idx).map(|entry| entry.first) {
                Some(FirstEvent::Read(op_idx)) => {
                    let block = &self.pcode.blocks[block_idx];
                    return Some((
                        block_idx,
                        block.start_address,
                        op_idx,
                        block.ops[op_idx].seq_num,
                    ));
                }
                // Not live, so never queued.
                Some(FirstEvent::Overwrite) => {}
                None => queue.extend(
                    self.successors
                        .get(block_idx)
                        .into_iter()
                        .flatten()
                        .copied()
                        .filter(|&next| live.contains(next)),
                ),
            }
        }
        None
    }
}

#[cfg(test)]
#[path = "reaching_use_tests.rs"]
mod tests;
