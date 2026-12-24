//! Table dispatches that no reader can resolve, told from one path to the jump.
//!
//! The dispatch resolver reads a table of displacements only when the base added
//! to each entry is one constant on every path to the dispatch. Position
//! independent i386 code takes that base from the return address of a call and
//! often keeps it in a stack slot, so it never is. One path on which the base is
//! unknown settles that, and lifting that path is far cheaper than lifting the
//! whole function to find no table.

use std::collections::VecDeque;

use fission_pcode_ir::{PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::runtime::DecodedFlowKind;
use rustc_hash::FxHashMap;

use super::super::targets::is_memory_varnode;
use super::{Callees, Walk, WalkContext, Walker};

/// Most instructions of a path to a dispatch that are looked at.
const PATH_LIMIT: usize = 64;

/// Whether one of the jumps `walk` waits for is a table dispatch whose table
/// cannot be read. The walk is then as open with the function's dispatches
/// resolved as it is without.
///
/// `false` says nothing. A path is taken to be one that runs: a branch on a
/// constant, which the resolver sees through, is not looked for.
pub(in super::super) fn has_unreadable_dispatch(
    cx: &WalkContext<'_>,
    entry: u64,
    walk: &Walk,
) -> bool {
    let nothing = Default::default();
    let walker = Walker::new(cx, entry, Callees::Known(&nothing), None);
    // Whether an instruction there runs is one more thing to know.
    if walker.isa.predication || walker.isa.conditional_flow {
        return false;
    }
    let Some(code) = Code::of(&walker, walk) else {
        return false;
    };
    walk.awaited_jumps
        .iter()
        .any(|&jump| Path::to(&walker, &code, jump).adds_unknown_base())
}

/// The instructions a walk read.
struct Code {
    flow: FxHashMap<u64, DecodedFlowKind>,
    /// By address, where control arrives there from.
    arrivals: FxHashMap<u64, Vec<u64>>,
}

impl Code {
    fn of(walker: &Walker<'_>, walk: &Walk) -> Option<Self> {
        let mut code = Self {
            flow: FxHashMap::default(),
            arrivals: FxHashMap::default(),
        };
        for &(start, end) in &walk.blocks {
            let mut at = start;
            while at < end {
                let instruction = walker.decode(at)?;
                let next = at + u64::from(instruction.length);
                let flow = instruction.flow_kind;
                code.flow.insert(at, flow);
                if matches!(
                    flow,
                    DecodedFlowKind::Jump | DecodedFlowKind::ConditionalJump
                ) && let Some(target) = instruction.direct_target
                {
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
        Some(code)
    }
}

/// What a value rests on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// Something loaded.
    Load,
    /// What a register held at the function's entry or after a call.
    Unknown,
}

/// One path to a jump, read backwards.
struct Path<'a> {
    walker: &'a Walker<'a>,
    code: &'a Code,
    /// The jump first.
    addresses: Vec<u64>,
    lifted: Vec<Vec<PcodeOp>>,
}

impl<'a> Path<'a> {
    /// The shortest path to `jump` from the entry or a call, or as much of one
    /// as is looked at.
    fn to(walker: &'a Walker<'a>, code: &'a Code, jump: u64) -> Self {
        let mut onward: FxHashMap<u64, u64> = FxHashMap::default();
        let mut queue = VecDeque::from([(jump, 1)]);
        let mut first = jump;
        while let Some((at, length)) = queue.pop_front() {
            first = at;
            if at == walker.entry
                || length == PATH_LIMIT
                || code.flow.get(&at) == Some(&DecodedFlowKind::Call)
            {
                break;
            }
            for &before in code.arrivals.get(&at).into_iter().flatten() {
                if before != jump && !onward.contains_key(&before) {
                    onward.insert(before, at);
                    queue.push_back((before, length + 1));
                }
            }
        }
        let mut addresses = vec![first];
        while let Some(&next) = addresses.last().and_then(|at| onward.get(at)) {
            addresses.push(next);
        }
        addresses.reverse();
        Self {
            walker,
            code,
            addresses,
            lifted: Vec::new(),
        }
    }

    /// The ops of the path's `index`th instruction from the jump back.
    fn ops(&mut self, index: usize) -> Option<&[PcodeOp]> {
        while self.lifted.len() <= index {
            let ops = self.walker.lift(*self.addresses.get(self.lifted.len())?)?;
            self.lifted.push(ops);
        }
        Some(&self.lifted[index])
    }

    /// Whether the jump goes to the sum of a loaded value and another whose
    /// value the resolver cannot know: whichever of the two it takes for the
    /// table's entry, the base is no constant. The load makes the jump a table
    /// dispatch, not a tail call.
    fn adds_unknown_base(&mut self) -> bool {
        self.sum_jumped_to().is_some_and(|((index, end), sum)| {
            let mut origin = |vn: &Varnode| self.origin(vn.clone(), index, end);
            match (origin(&sum[0]), origin(&sum[1])) {
                (Some(a), Some(b)) => a == Origin::Load || b == Origin::Load,
                _ => false,
            }
        })
    }

    /// The addition that gives the jump's target: where it is, and its inputs.
    fn sum_jumped_to(&mut self) -> Option<((usize, usize), [Varnode; 2])> {
        let ops = self.ops(0)?;
        let end = ops
            .iter()
            .rposition(|op| op.opcode == PcodeOpcode::BranchInd)?;
        let mut target = ops[end].inputs.first()?.clone();
        let mut from = (0, end);
        loop {
            let (at, op) = self.definition(&target, from)?;
            match (op.opcode, op.inputs.as_slice()) {
                (PcodeOpcode::Copy, [source]) => target = source.clone(),
                (PcodeOpcode::IntAdd, [a, b]) if !a.is_constant && !b.is_constant => {
                    return Some((at, [a.clone(), b.clone()]));
                }
                _ => return None,
            }
            from = at;
        }
    }

    /// The op that gives `vn` the value it has before op `end` of instruction
    /// `index`. `None` when there is none before a call or the path's start,
    /// or it writes only a part.
    fn definition(
        &mut self,
        vn: &Varnode,
        (mut index, mut end): (usize, usize),
    ) -> Option<((usize, usize), PcodeOp)> {
        if vn.is_constant || is_memory_varnode(vn) {
            return None;
        }
        loop {
            let ops = self.ops(index)?;
            for (at, op) in ops[..end.min(ops.len())].iter().enumerate().rev() {
                if clobbers(op) {
                    return None;
                }
                if let Some(output) = op.output.as_ref().filter(|output| overlaps(output, vn)) {
                    return (output == vn).then(|| ((index, at), op.clone()));
                }
            }
            (index, end) = (index + 1, usize::MAX);
        }
    }

    /// What `vn`, read before op `end` of instruction `index`, rests on, when
    /// that is nothing the resolver can know.
    fn origin(&mut self, mut vn: Varnode, index: usize, end: usize) -> Option<Origin> {
        let mut from = (index, end);
        let mut offset = false;
        loop {
            let Some((at, op)) = self.definition(&vn, from) else {
                return self.is_unknown_before(&vn, from).then_some(Origin::Unknown);
            };
            match (op.opcode, op.inputs.as_slice()) {
                // The resolver reads the dispatch's own block apart from the
                // rest, and there a loaded value plus a constant may pass for a
                // constant.
                (PcodeOpcode::Load, _) => {
                    return (!offset || self.branches_before(at.0)).then_some(Origin::Load);
                }
                (PcodeOpcode::Copy | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt, [source]) => {
                    vn = source.clone();
                }
                (PcodeOpcode::IntAdd, [source, constant] | [constant, source])
                | (PcodeOpcode::IntSub, [source, constant])
                    if constant.is_constant && !source.is_constant =>
                {
                    vn = source.clone();
                    offset = true;
                }
                _ => return None,
            }
            from = at;
        }
    }

    /// Whether nothing on the path writes `vn` between where its value is lost
    /// and op `end` of instruction `index`: at the function's entry, or at a
    /// call. A call in the dispatch's own block is not one: the resolver reads
    /// past it.
    fn is_unknown_before(&mut self, vn: &Varnode, (mut index, mut end): (usize, usize)) -> bool {
        if vn.is_constant || is_memory_varnode(vn) {
            return false;
        }
        while index < self.addresses.len() {
            let Some(ops) = self.ops(index) else {
                return false;
            };
            for op in ops[..end.min(ops.len())].iter().rev() {
                if clobbers(op) {
                    return self.branches_before(index);
                }
                if op
                    .output
                    .as_ref()
                    .is_some_and(|output| overlaps(output, vn))
                {
                    return false;
                }
            }
            (index, end) = (index + 1, usize::MAX);
        }
        self.addresses.last() == Some(&self.walker.entry)
    }

    /// Whether a branch lies between the path's `index`th instruction and the
    /// jump, so that the two are in different blocks.
    fn branches_before(&self, index: usize) -> bool {
        self.addresses[1..index.max(1)].iter().any(|at| {
            matches!(
                self.code.flow.get(at),
                Some(DecodedFlowKind::Jump | DecodedFlowKind::ConditionalJump)
            )
        })
    }
}

/// Whether the resolver knows no register after `op`.
fn clobbers(op: &PcodeOp) -> bool {
    matches!(
        op.opcode,
        PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
    )
}

fn overlaps(a: &Varnode, b: &Varnode) -> bool {
    a.space_id == b.space_id
        && a.is_constant == b.is_constant
        && a.offset < b.offset.saturating_add(u64::from(b.size))
        && b.offset < a.offset.saturating_add(u64::from(a.size))
}
