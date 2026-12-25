//! Whether a path runs as far as the dispatch resolver can tell, and what it
//! fixes on the way.
//!
//! The resolver follows constants through the whole function and does not take a
//! branch whose condition they decide. All it knows somewhere holds on each path
//! there that it does not rule out, so along one such path nothing it knows is
//! missed: what that path leaves unknown, the resolver does not know either.

use fission_pcode_ir::pcode::optimizer::passes::{
    ByteOrder, ConditionalConstConfig, ConditionalConstantAnalysis,
};
use fission_pcode_ir::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use fission_sleigh::runtime::DecodedFlowKind;
use rustc_hash::FxHashMap;

use super::Walker;
use super::code::Code;

/// The ops of the instructions looked at.
pub(super) struct Lifted<'a> {
    walker: &'a Walker<'a>,
    ops: FxHashMap<u64, Option<Vec<PcodeOp>>>,
}

impl<'a> Lifted<'a> {
    pub(super) fn new(walker: &'a Walker<'a>) -> Self {
        Self {
            walker,
            ops: FxHashMap::default(),
        }
    }

    fn at(&mut self, address: u64) -> Option<&[PcodeOp]> {
        self.ops
            .entry(address)
            .or_insert_with(|| self.walker.lift(address))
            .as_deref()
    }
}

/// The ops of a stretch of a path.
struct Ops(PcodeFunction);

impl Ops {
    fn new() -> Self {
        Self(PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0,
                successors: Vec::new(),
                ops: Vec::new(),
            }],
        })
    }

    /// Take the ops of one instruction. A write that only a condition makes is
    /// taken for one that is made: the resolver knows nothing after it, so that
    /// can only make more look fixed than is.
    fn push(&mut self, ops: &[PcodeOp]) {
        self.0.blocks[0]
            .ops
            .extend(ops.iter().filter(|op| !is_control(op.opcode)).cloned());
    }

    /// The value `vn` has after them on every run of the path.
    fn value(&self, walker: &Walker<'_>, vn: &Varnode) -> Option<u64> {
        let byte_order = if walker.cx.binary.is_little_endian() {
            ByteOrder::Little
        } else {
            ByteOrder::Big
        };
        ConditionalConstantAnalysis::new(ConditionalConstConfig {
            byte_order,
            ..ConditionalConstConfig::default()
        })
        .value_after_ops(&self.0, &self.0.blocks[0].ops, &[], vn)
    }
}

fn is_control(opcode: PcodeOpcode) -> bool {
    matches!(
        opcode,
        PcodeOpcode::Branch | PcodeOpcode::CBranch | PcodeOpcode::BranchInd | PcodeOpcode::Return
    )
}

/// The instructions of the path `backwards`, each with the one after it, in the
/// stretches that calls leave: past a call nothing before it is known.
fn stretches(code: &Code, backwards: &[u64]) -> Vec<Vec<(u64, Option<u64>)>> {
    let mut stretches = vec![Vec::new()];
    for (index, &at) in backwards.iter().enumerate().rev() {
        let onward = index.checked_sub(1).map(|index| backwards[index]);
        stretches
            .last_mut()
            .expect("there is one from the start")
            .push((at, onward));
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
    let walker = lifted.walker;
    if backwards.last() != Some(&walker.entry) {
        return false;
    }
    stretches(code, backwards).iter().all(|stretch| {
        // Nothing after the last branch matters to one.
        let branches = stretch
            .iter()
            .rposition(|&(at, onward)| onward.is_some() && code.ends_block(at))
            .map_or(0, |last| last + 1);
        let mut before = Ops::new();
        stretch[..branches].iter().all(|&(at, onward)| {
            let Some(ops) = lifted.at(at) else {
                return false;
            };
            if !code.ends_block(at) {
                before.push(ops);
                return true;
            }
            let last = ops.last().filter(|op| op.opcode == PcodeOpcode::CBranch);
            let conditions = ops.iter().filter(|op| op.opcode == PcodeOpcode::CBranch);
            let branch = match (conditions.count(), last) {
                (0, _) => None,
                (1, Some(last)) => Some(last.clone()),
                _ => return false,
            };
            before.push(ops);
            branch.is_none_or(|branch| {
                let (target, next) = (walker.destination(&branch), code.end(at));
                branch.inputs.get(1).is_some_and(|condition| {
                    before
                        .value(walker, condition)
                        .is_none_or(|value| onward == if value == 0 { next } else { target })
                })
            })
        })
    })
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
    let mut before = Ops::new();
    for &(at, _) in stretches(code, backwards).last().into_iter().flatten() {
        let Some(ops) = lifted.at(at) else {
            return false;
        };
        before.push(ops);
    }
    let walker = lifted.walker;
    let mut written: Vec<&Varnode> = Vec::new();
    let mut asked: Vec<&Varnode> = Vec::new();
    block.iter().all(|op| {
        let unknown = op.inputs.iter().filter(|vn| !vn.is_constant).all(|vn| {
            if asked.contains(&vn) || written.iter().any(|output| covers(output, vn)) {
                return true;
            }
            asked.push(vn);
            before.value(walker, vn).is_none()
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
