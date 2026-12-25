//! The code of one function as the dispatch resolver's lift reads it.
//!
//! The lift does not stop where a walk does: it goes on past every call, whether
//! or not it returns, and past any trap whose p-code does not leave. A way into
//! a block that only such code takes counts for the resolver, so it has to count
//! for whoever answers in its place.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ops::Range;

use fission_pcode_ir::{PcodeOp, PcodeOpcode};
use fission_sleigh::runtime::DecodedFlowKind;
use rustc_hash::FxHashMap;

use super::super::coverage_decode::SweptInstruction;
use super::super::targets::normalize_target;
use super::{INSTRUCTION_LIMIT, Walker};

/// Most instructions looked at on the paths to one function's dispatches, all of
/// them together.
const PATH_BUDGET: usize = 16 * INSTRUCTION_LIMIT;

/// What is left of [`PATH_BUDGET`]. Once it is spent nothing more can be told,
/// and the function is left to the resolver, which has a limit of its own.
pub(super) struct Budget(usize);

impl Budget {
    pub(super) fn new() -> Self {
        Self(PATH_BUDGET)
    }

    /// Look at one more instruction, if that is allowed.
    pub(super) fn take(&mut self) -> Option<()> {
        self.0 = self.0.checked_sub(1)?;
        Some(())
    }
}

pub(super) struct Code {
    entry: u64,
    instructions: BTreeMap<u64, Instruction>,
    /// By address, where control arrives there from.
    arrivals: FxHashMap<u64, Vec<u64>>,
    /// Where the function calls into itself. A block starts there, though the
    /// resolver takes no call for a way in.
    called: BTreeSet<u64>,
    /// The indirect jumps, but those a trap makes.
    pub(super) dispatches: Vec<u64>,
    /// Whether this is all the lift reads. It is not when something does not
    /// decode, leaves in a way not told here, or there is too much.
    pub(super) complete: bool,
    /// Whether the lift fails, on bytes that are no instruction.
    pub(super) undecodable: bool,
    /// Whether a trap leaves by an indirect jump (x86's `ud2`), whose target the
    /// resolver never knows.
    pub(super) traps_indirectly: bool,
    /// Whether an instruction may be left from its middle, so that the lift
    /// makes more than one block of it.
    pub(super) splits_an_instruction: bool,
    /// Whether one of those repeats itself (x86's `rep`). Its blocks then share
    /// their start address, and the resolver has no facts from outside a
    /// dispatch's own block.
    pub(super) repeats_an_instruction: bool,
}

struct Instruction {
    end: u64,
    flow: DecodedFlowKind,
    /// Whether it ends its block though the next one follows.
    ends_block: bool,
}

/// How control leaves an instruction.
#[derive(Default)]
struct Exits {
    targets: Vec<u64>,
    /// To the next one.
    goes_on: bool,
    ends_block: bool,
}

impl Code {
    /// The code of the function `walker` was made for, in the `size` bytes from
    /// its entry. `tables` holds the targets of the dispatches known.
    pub(super) fn of(walker: &Walker<'_>, size: usize, tables: &BTreeMap<u64, Vec<u64>>) -> Self {
        let entry = walker.entry;
        let mut code = Self {
            entry,
            instructions: BTreeMap::new(),
            arrivals: FxHashMap::default(),
            called: BTreeSet::new(),
            dispatches: Vec::new(),
            complete: true,
            undecodable: false,
            traps_indirectly: false,
            splits_an_instruction: false,
            repeats_an_instruction: false,
        };
        let bytes = walker.cx.binary.view_bytes(entry, size);
        let limit = entry.saturating_add(bytes.map_or(0, <[u8]>::len) as u64);
        let within = |address: &u64| (entry..limit).contains(address);
        let mut calls = Vec::new();
        let mut pending = vec![entry];
        while let Some(at) = pending.pop() {
            if code.instructions.contains_key(&at) {
                continue;
            }
            if code.instructions.len() == INSTRUCTION_LIMIT {
                (code.complete, code.undecodable) = (false, false);
                return code;
            }
            let Some(instruction) = walker.decode(at) else {
                code.complete = false;
                code.undecodable |= walker.window(at).is_some_and(|bytes| {
                    // The lift is shown no more than is within the function.
                    bytes.len() as u64 <= limit - at
                        && walker
                            .cx
                            .decodes
                            .decode_single(walker.cx.frontend, bytes, at, walker.context)
                            .is_err()
                });
                continue;
            };
            let end = at.saturating_add(u64::from(instruction.length));
            code.complete &= end <= limit;
            let mut exits = code.exits(walker, &instruction, at, end);
            if let Some(targets) = tables.get(&at) {
                exits.targets.extend(targets);
            }
            for target in &mut exits.targets {
                *target = normalize_target(walker.cx.binary, *target);
            }
            if exits.goes_on {
                exits.targets.push(end);
            }
            for target in exits.targets.into_iter().filter(within) {
                code.arrivals.entry(target).or_default().push(at);
                pending.push(target);
            }
            if instruction.flow_kind == DecodedFlowKind::Call
                && let Some(target) = instruction.call_target()
            {
                calls.push((at, normalize_target(walker.cx.binary, target)));
            }
            code.instructions.insert(
                at,
                Instruction {
                    end,
                    flow: instruction.flow_kind,
                    ends_block: exits.ends_block,
                },
            );
        }
        // A call to code of this function ends its block.
        for (at, target) in calls {
            let calls_it = |ops: Vec<PcodeOp>| {
                ops.iter().any(|op| {
                    op.opcode == PcodeOpcode::Call && walker.destination(op) == Some(target)
                })
            };
            if code.instructions.contains_key(&target) && walker.lift(at).is_none_or(calls_it) {
                code.called.insert(target);
                if let Some(call) = code.instructions.get_mut(&at) {
                    call.ends_block = true;
                }
            }
        }
        code
    }

    /// Where the lift goes on from `instruction`, which is at `at` and ends at
    /// `end`: past anything but a jump, a return and some traps, and there its
    /// last op says.
    fn exits(
        &mut self,
        walker: &Walker<'_>,
        instruction: &SweptInstruction,
        at: u64,
        end: u64,
    ) -> Exits {
        let flow = instruction.flow_kind;
        if !instruction.trap {
            match (flow, instruction.direct_target) {
                (DecodedFlowKind::None | DecodedFlowKind::Call, _) => {
                    return Exits {
                        goes_on: true,
                        ..Exits::default()
                    };
                }
                // One to itself or the next may be a part of what it does.
                (DecodedFlowKind::ConditionalJump, Some(target))
                    if target != at && target != end =>
                {
                    return Exits {
                        targets: vec![target],
                        goes_on: true,
                        ends_block: true,
                    };
                }
                (DecodedFlowKind::Jump, Some(target))
                    if target != end
                        && walker
                            .window(at)
                            .and_then(<[u8]>::first)
                            .is_some_and(|&byte| walker.isa.direct_jumps.includes(byte)) =>
                {
                    return Exits {
                        targets: vec![target],
                        goes_on: false,
                        ends_block: true,
                    };
                }
                _ => {}
            }
        }
        let Some(ops) = walker.lift(at) else {
            self.complete = false;
            return Exits::default();
        };
        let Some((last, before)) = ops.split_last() else {
            return Exits {
                goes_on: true,
                ..Exits::default()
            };
        };
        let mut exits = Exits::default();
        match last.opcode {
            // A branch to the next instruction ends no block.
            PcodeOpcode::Branch | PcodeOpcode::CBranch if walker.destination(last) == Some(end) => {
                exits.goes_on = true;
            }
            PcodeOpcode::Branch | PcodeOpcode::CBranch => {
                exits.goes_on = last.opcode == PcodeOpcode::CBranch;
                exits.ends_block = true;
                match walker.destination(last) {
                    Some(target) => exits.targets.push(target),
                    None => self.complete = false,
                }
            }
            PcodeOpcode::BranchInd => {
                exits.ends_block = true;
                if instruction.trap {
                    self.traps_indirectly = true;
                } else {
                    self.dispatches.push(at);
                }
            }
            PcodeOpcode::Return => exits.ends_block = true,
            _ => exits.goes_on = true,
        }
        for op in before {
            match op.opcode {
                PcodeOpcode::CBranch => {
                    let target = walker.destination(op);
                    if exits.ends_block && target == Some(end) {
                        self.splits_an_instruction = true;
                        self.repeats_an_instruction |= exits.targets.contains(&at);
                        exits.goes_on = true;
                    } else if exits.ends_block || target.is_some_and(|target| target != end) {
                        self.complete = false;
                    }
                }
                PcodeOpcode::Branch if walker.destination(op).is_some() => self.complete = false,
                PcodeOpcode::BranchInd | PcodeOpcode::Return => self.complete = false,
                _ => {}
            }
        }
        exits
    }

    /// Whether two instructions share bytes. That is two readings of the same
    /// code (a table read past its end gives one), not blocks.
    pub(super) fn overlaps(&self) -> bool {
        let next = self.instructions.keys().skip(1);
        self.instructions
            .values()
            .zip(next)
            .any(|(instruction, &next)| instruction.end > next)
    }

    pub(super) fn flow(&self, address: u64) -> Option<DecodedFlowKind> {
        self.instructions
            .get(&address)
            .map(|instruction| instruction.flow)
    }

    /// Whether the instruction at `address` ends its block.
    pub(super) fn ends_block(&self, address: u64) -> bool {
        self.instructions
            .get(&address)
            .is_some_and(|instruction| instruction.ends_block)
    }

    pub(super) fn end(&self, address: u64) -> Option<u64> {
        self.instructions
            .get(&address)
            .map(|instruction| instruction.end)
    }

    /// The instructions control reaches the one at `address` from.
    pub(super) fn arrivals(&self, address: u64) -> &[u64] {
        self.arrivals.get(&address).map_or(&[], Vec::as_slice)
    }

    /// The start of the block that holds the instruction at `address`.
    pub(super) fn block_start(&self, address: u64) -> u64 {
        let mut at = address;
        while at != self.entry
            && !self.called.contains(&at)
            && let &[before] = self.arrivals(at)
            && !self.ends_block(before)
        {
            at = before;
        }
        at
    }

    /// The block that alone leads to the block at `start`, by the conditional
    /// jump that ends it.
    pub(super) fn only_way_in(&self, start: u64) -> Option<Range<u64>> {
        let &[last] = self.arrivals(start) else {
            return None;
        };
        (start != self.entry && self.flow(last) == Some(DecodedFlowKind::ConditionalJump))
            .then(|| Some(self.block_start(last)..self.end(last)?))
            .flatten()
    }

    /// The shortest way to `address`, read backwards: from `address` itself to
    /// the first instruction found that `starts` it. When the search ends
    /// without one, to where it ended. `None` when there is more to look at than
    /// `budget` allows.
    pub(super) fn way_to(
        &self,
        address: u64,
        budget: &mut Budget,
        starts: impl Fn(u64, usize) -> bool,
    ) -> Option<Vec<u64>> {
        let mut onward: FxHashMap<u64, u64> = FxHashMap::default();
        let mut queue = VecDeque::from([(address, 1)]);
        let mut first = address;
        while let Some((at, length)) = queue.pop_front() {
            first = at;
            if at == self.entry || starts(at, length) {
                break;
            }
            for &before in self.arrivals(at) {
                budget.take()?;
                if before != address && !onward.contains_key(&before) {
                    onward.insert(before, at);
                    queue.push_back((before, length + 1));
                }
            }
        }
        let mut way = vec![first];
        while let Some(&next) = way.last().and_then(|at| onward.get(at)) {
            way.push(next);
        }
        way.reverse();
        Some(way)
    }
}
