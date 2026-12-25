//! Whether a path runs as far as the dispatch resolver can tell, and what it
//! fixes on the way.
//!
//! The resolver follows constants through the whole function and does not take a
//! branch whose condition they decide. All it knows somewhere holds on each path
//! there that it does not rule out, so along one such path nothing it knows is
//! missed: what that path leaves unknown, the resolver does not know either.

use std::collections::BTreeSet;

use fission_pcode_ir::pcode::optimizer::passes::{
    ByteOrder, ConditionalConstConfig, ConditionalConstantAnalysis,
};
use fission_pcode_ir::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::runtime::DecodedFlowKind;
use rustc_hash::FxHashMap;

use super::super::targets::is_memory_varnode;
use super::Walker;
use super::code::{Budget, Code};

/// The instructions of one function looked at, each lifted once. One is made for
/// all the function's dispatches, since they share the budget.
pub(super) struct Lifted<'a> {
    walker: &'a Walker<'a>,
    ops: FxHashMap<u64, Option<Vec<PcodeOp>>>,
    pub(super) budget: Budget,
}

impl<'a> Lifted<'a> {
    pub(super) fn new(walker: &'a Walker<'a>) -> Self {
        Self {
            walker,
            ops: FxHashMap::default(),
            budget: Budget::new(),
        }
    }

    /// The ops of the instruction at `address`. `None` when it does not lift, or
    /// the budget is spent.
    pub(super) fn at(&mut self, address: u64) -> Option<&[PcodeOp]> {
        self.budget.take()?;
        self.ops
            .entry(address)
            .or_insert_with(|| self.walker.lift(address))
            .as_deref()
    }

    /// The value `vn` has after the instructions at `path`, in the order they
    /// run, where nothing is known before the first. `Err` when one of them cannot
    /// be read.
    ///
    /// They are read from the last back, and only as far as something `vn` rests
    /// on is not explained: what one unknown goes into is unknown. A write that
    /// only a condition makes is taken for one that is made. The resolver knows
    /// nothing after it, so that can only make more look fixed than is.
    fn value(&mut self, path: &[u64], vn: &Varnode) -> Result<Option<u64>, Unread> {
        let mut needed = BTreeSet::new();
        if !need(&mut needed, vn) {
            return Ok(None);
        }
        let mut from = path.len();
        while !needed.is_empty() {
            let Some(before) = from.checked_sub(1) else {
                return Ok(None);
            };
            from = before;
            for op in self.at(path[from]).ok_or(Unread)?.iter().rev() {
                if matches!(
                    op.opcode,
                    PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
                ) && !needed.is_empty()
                {
                    return Ok(None);
                }
                let Some(output) = &op.output else { continue };
                let mut written = false;
                for byte in bytes(output) {
                    written |= needed.remove(&byte);
                }
                if written
                    && (op.opcode == PcodeOpcode::Load
                        || !op.inputs.iter().all(|input| need(&mut needed, input)))
                {
                    return Ok(None);
                }
            }
        }
        let mut ops = Vec::new();
        for &at in &path[from..] {
            let lifted = self.at(at).ok_or(Unread)?;
            ops.extend(lifted.iter().filter(|op| !is_control(op.opcode)).cloned());
        }
        let function = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0,
                successors: Vec::new(),
                ops,
            }],
        };
        let byte_order = if self.walker.cx.binary.is_little_endian() {
            ByteOrder::Little
        } else {
            ByteOrder::Big
        };
        Ok(ConditionalConstantAnalysis::new(ConditionalConstConfig {
            byte_order,
            ..ConditionalConstConfig::default()
        })
        .value_after_ops(&function, &function.blocks[0].ops, &[], vn))
    }
}

/// An instruction does not lift alone, or the budget is spent.
struct Unread;

/// Add the storage of `vn` to `needed`. `false` when it is in memory, of which
/// the resolver knows nothing.
fn need(needed: &mut BTreeSet<(u64, u64)>, vn: &Varnode) -> bool {
    if vn.is_constant {
        return true;
    }
    needed.extend(bytes(vn));
    !is_memory_varnode(vn)
}

fn bytes(vn: &Varnode) -> impl Iterator<Item = (u64, u64)> + use<> {
    let (space, offset) = (vn.space_id, vn.offset);
    (0..u64::from(vn.size)).map(move |at| (space, offset.wrapping_add(at)))
}

fn is_control(opcode: PcodeOpcode) -> bool {
    matches!(
        opcode,
        PcodeOpcode::Branch | PcodeOpcode::CBranch | PcodeOpcode::BranchInd | PcodeOpcode::Return
    )
}

/// The instructions of the path `backwards` in the order they run, in the
/// stretches that calls leave: past a call nothing before it is known.
fn stretches(code: &Code, backwards: &[u64]) -> Vec<Vec<u64>> {
    let mut stretches = vec![Vec::new()];
    for &at in backwards.iter().rev() {
        if let Some(stretch) = stretches.last_mut() {
            stretch.push(at);
        }
        if code.flow(at) == Some(DecodedFlowKind::Call) {
            stretches.push(Vec::new());
        }
    }
    stretches
}

/// Whether the path `backwards`, which has to come from the function's entry,
/// runs: no branch on it is known to go elsewhere. `false` when that cannot be
/// told.
pub(super) fn runs(lifted: &mut Lifted<'_>, code: &Code, backwards: &[u64]) -> bool {
    backwards.last() == Some(&lifted.walker.entry)
        && stretches(code, backwards).iter().all(|stretch| {
            // A call, which ends a stretch, goes on whatever holds.
            (1..stretch.len()).all(|next| {
                let (path, onward) = (&stretch[..next], stretch[next]);
                !code.ends_block(path[next - 1]) || goes_to(lifted, code, path, onward)
            })
        })
}

/// Whether the jump that ends `path` may go on to `onward`.
fn goes_to(lifted: &mut Lifted<'_>, code: &Code, path: &[u64], onward: u64) -> bool {
    let at = path[path.len() - 1];
    if code.flow(at) == Some(DecodedFlowKind::Jump) && !code.splits_an_instruction {
        return true;
    }
    let walker = lifted.walker;
    let Some(ops) = lifted.at(at) else {
        return false;
    };
    let mut branches = ops.iter().filter(|op| op.opcode == PcodeOpcode::CBranch);
    let (branch, last) = match (branches.next(), branches.next()) {
        (None, _) => return true,
        (Some(branch), None) => (branch, ops.last()),
        _ => return false,
    };
    let (Some(condition), true) = (branch.inputs.get(1).cloned(), last == Some(branch)) else {
        return false;
    };
    let (target, next) = (walker.destination(branch), code.end(at));
    match lifted.value(path, &condition) {
        Ok(None) => true,
        Ok(Some(value)) => Some(onward) == if value == 0 { next } else { target },
        Err(Unread) => false,
    }
}

/// Whether the path `backwards` leaves unknown everything that `block`, the
/// lifted code after it, takes from before itself. `false` when that cannot be
/// told.
pub(super) fn leaves_unknown(
    lifted: &mut Lifted<'_>,
    code: &Code,
    backwards: &[u64],
    block: &[PcodeOp],
) -> bool {
    let stretches = stretches(code, backwards);
    let before = stretches.last().map_or(&[][..], Vec::as_slice);
    let mut written: Vec<&Varnode> = Vec::new();
    let mut asked: Vec<&Varnode> = Vec::new();
    block.iter().all(|op| {
        let unknown = op.inputs.iter().filter(|vn| !vn.is_constant).all(|vn| {
            if asked.contains(&vn) || written.iter().any(|output| covers(output, vn)) {
                return true;
            }
            asked.push(vn);
            matches!(lifted.value(before, vn), Ok(None))
        });
        written.extend(&op.output);
        unknown
    })
}

fn covers(whole: &Varnode, part: &Varnode) -> bool {
    whole.space_id == part.space_id
        && whole.offset <= part.offset
        && part.offset + u64::from(part.size) <= whole.offset + u64::from(whole.size)
}
