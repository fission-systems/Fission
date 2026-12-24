//! The control flow between the instructions one walk read.

use std::collections::BTreeMap;
use std::ops::Range;

use fission_sleigh::runtime::DecodedFlowKind;
use rustc_hash::FxHashMap;

use super::super::targets::normalize_target;
use super::{Walk, Walker};

pub(super) struct Code {
    entry: u64,
    /// By start, where each instruction ends and how it leaves.
    instructions: BTreeMap<u64, (u64, DecodedFlowKind)>,
    /// By address, where control arrives there from.
    arrivals: FxHashMap<u64, Vec<u64>>,
}

impl Code {
    /// The code of `walk`, which `walker` can decode again. `tables` holds the
    /// targets of the dispatches it followed.
    pub(super) fn of(
        walker: &Walker<'_>,
        walk: &Walk,
        tables: &BTreeMap<u64, Vec<u64>>,
    ) -> Option<Self> {
        let mut code = Self {
            entry: walker.entry,
            instructions: BTreeMap::new(),
            arrivals: FxHashMap::default(),
        };
        for &(start, end) in &walk.blocks {
            let mut at = start;
            while at < end {
                let instruction = walker.decode(at)?;
                let next = at + u64::from(instruction.length);
                let flow = instruction.flow_kind;
                code.instructions.insert(at, (next, flow));
                if is_jump(flow)
                    && let Some(target) = instruction.direct_target
                {
                    let target = normalize_target(walker.cx.binary, target);
                    code.arrivals.entry(target).or_default().push(at);
                }
                // The resolver's lift goes on past every call too.
                if !instruction.trap
                    && !matches!(flow, DecodedFlowKind::Jump | DecodedFlowKind::Return)
                {
                    code.arrivals.entry(next).or_default().push(at);
                }
                at = next;
            }
        }
        for (&jump, targets) in tables {
            for &target in targets {
                let target = normalize_target(walker.cx.binary, target);
                code.arrivals.entry(target).or_default().push(jump);
            }
        }
        Some(code)
    }

    /// Whether some code is entered in the middle of an instruction. That is
    /// two readings of the same bytes (a table read past its end does this),
    /// not blocks.
    pub(super) fn overlaps(&self) -> bool {
        self.arrivals.keys().any(|target| {
            !self.instructions.contains_key(target)
                && self
                    .instructions
                    .range(..target)
                    .next_back()
                    .is_some_and(|(_, &(end, _))| end > *target)
        })
    }

    pub(super) fn flow(&self, address: u64) -> Option<DecodedFlowKind> {
        self.instructions.get(&address).map(|&(_, flow)| flow)
    }

    /// Whether the instruction at `address` is a jump, which ends its block.
    pub(super) fn jumps(&self, address: u64) -> bool {
        self.flow(address).is_some_and(is_jump)
    }

    pub(super) fn end(&self, address: u64) -> Option<u64> {
        self.instructions.get(&address).map(|&(end, _)| end)
    }

    /// The instructions control reaches the one at `address` from.
    pub(super) fn arrivals(&self, address: u64) -> &[u64] {
        self.arrivals.get(&address).map_or(&[], Vec::as_slice)
    }

    /// The start of the block that holds the instruction at `address`.
    pub(super) fn block_start(&self, address: u64) -> u64 {
        let mut at = address;
        while at != self.entry
            && let &[before] = self.arrivals(at)
            && !self.jumps(before)
        {
            at = before;
        }
        at
    }

    /// The block that alone leads to the block at `start`, by falling into it
    /// or by the conditional jump that ends it.
    pub(super) fn only_way_in(&self, start: u64) -> Option<Range<u64>> {
        let &[last] = self.arrivals(start) else {
            return None;
        };
        (start != self.entry && self.flow(last) != Some(DecodedFlowKind::Jump))
            .then(|| Some(self.block_start(last)..self.end(last)?))
            .flatten()
    }
}

fn is_jump(flow: DecodedFlowKind) -> bool {
    matches!(
        flow,
        DecodedFlowKind::Jump | DecodedFlowKind::ConditionalJump
    )
}
