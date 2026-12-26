//! What taking one same-block skip says about another.
//!
//! A pair of predicated instructions on opposite conditions (`ite le`:
//! `movle r3,#0; movgt r3,#1`) lifts to two guarded writes in one block. One of
//! them always happens, so the value the register held before the pair is
//! never what the block leaves. That is a fact of the two branch conditions
//! alone: each is a boolean function of comparisons, and the comparisons they
//! share are the same operations of the block.
use crate::pcode::{PcodeBasicBlock, PcodeOpcode, Varnode};

const MAX_DEPTH: usize = 32;
const MAX_COMPARISONS: usize = 8;

enum Condition {
    Constant(bool),
    /// The result of the `n`th distinct comparison met.
    Comparison(usize),
    Not(Box<Condition>),
    And(Box<Condition>, Box<Condition>),
    Or(Box<Condition>, Box<Condition>),
    Xor(Box<Condition>, Box<Condition>),
}

impl Condition {
    fn holds(&self, comparisons: usize) -> bool {
        match self {
            Self::Constant(value) => *value,
            Self::Comparison(index) => comparisons >> index & 1 == 1,
            Self::Not(inner) => !inner.holds(comparisons),
            Self::And(lhs, rhs) => lhs.holds(comparisons) && rhs.holds(comparisons),
            Self::Or(lhs, rhs) => lhs.holds(comparisons) || rhs.holds(comparisons),
            Self::Xor(lhs, rhs) => lhs.holds(comparisons) != rhs.holds(comparisons),
        }
    }
}

struct Conditions<'a> {
    block: &'a PcodeBasicBlock,
    /// The block's `(branch, target)` skips. A write inside one does not
    /// reach every later read.
    skips: &'a [(usize, usize)],
    /// Op indices of the comparisons met, numbered by position.
    comparisons: Vec<usize>,
}

impl Conditions<'_> {
    fn branch(&mut self, branch_idx: usize) -> Option<Condition> {
        let op = self.block.ops.get(branch_idx)?;
        if op.opcode != PcodeOpcode::CBranch {
            return None;
        }
        self.value(op.inputs.last()?, branch_idx, MAX_DEPTH)
    }

    /// `vn` as read by the operation at `use_idx`. `None` unless it is known
    /// to be 0 or 1 and is written in this block on every path to the read.
    fn value(&mut self, vn: &Varnode, use_idx: usize, depth: usize) -> Option<Condition> {
        if vn.is_constant {
            return match vn.constant_val {
                0 => Some(Condition::Constant(false)),
                1 => Some(Condition::Constant(true)),
                _ => None,
            };
        }
        let depth = depth.checked_sub(1)?;
        let block = self.block;
        let (def_idx, op, output) =
            block.ops[..use_idx]
                .iter()
                .enumerate()
                .rev()
                .find_map(|(idx, op)| {
                    let output = op.output.as_ref()?;
                    (output.space_id == vn.space_id
                        && output.offset < vn.offset.saturating_add(u64::from(vn.size))
                        && vn.offset < output.offset.saturating_add(u64::from(output.size)))
                    .then_some((idx, op, output))
                })?;
        if output.offset != vn.offset
            || output.size != vn.size
            || self
                .skips
                .iter()
                .any(|&(branch, target)| branch < def_idx && def_idx < target)
        {
            return None;
        }
        match op.opcode {
            PcodeOpcode::Copy => self.value(op.inputs.first()?, def_idx, depth),
            PcodeOpcode::BoolNegate => {
                let inner = self.value(op.inputs.first()?, def_idx, depth)?;
                Some(Condition::Not(Box::new(inner)))
            }
            PcodeOpcode::BoolAnd | PcodeOpcode::BoolOr | PcodeOpcode::BoolXor => {
                let (lhs, rhs) = self.operands(def_idx, depth)?;
                Some(match op.opcode {
                    PcodeOpcode::BoolAnd => Condition::And(lhs, rhs),
                    PcodeOpcode::BoolOr => Condition::Or(lhs, rhs),
                    _ => Condition::Xor(lhs, rhs),
                })
            }
            // Of two booleans, a function of them; of anything else, a
            // comparison like the rest.
            PcodeOpcode::IntEqual | PcodeOpcode::IntNotEqual => {
                let Some((lhs, rhs)) = self.operands(def_idx, depth) else {
                    return self.comparison(def_idx);
                };
                let differ = Condition::Xor(lhs, rhs);
                Some(if op.opcode == PcodeOpcode::IntEqual {
                    Condition::Not(Box::new(differ))
                } else {
                    differ
                })
            }
            PcodeOpcode::IntSLess
            | PcodeOpcode::IntSLessEqual
            | PcodeOpcode::IntLess
            | PcodeOpcode::IntLessEqual
            | PcodeOpcode::IntCarry
            | PcodeOpcode::IntSCarry
            | PcodeOpcode::IntSBorrow
            | PcodeOpcode::FloatEqual
            | PcodeOpcode::FloatNotEqual
            | PcodeOpcode::FloatLess
            | PcodeOpcode::FloatLessEqual
            | PcodeOpcode::FloatNan => self.comparison(def_idx),
            _ => None,
        }
    }

    fn operands(
        &mut self,
        op_idx: usize,
        depth: usize,
    ) -> Option<(Box<Condition>, Box<Condition>)> {
        let block = self.block;
        let [lhs, rhs] = block.ops[op_idx].inputs.as_slice() else {
            return None;
        };
        let lhs = self.value(lhs, op_idx, depth)?;
        let rhs = self.value(rhs, op_idx, depth)?;
        Some((Box::new(lhs), Box::new(rhs)))
    }

    fn comparison(&mut self, op_idx: usize) -> Option<Condition> {
        let known = self.comparisons.iter().position(|&idx| idx == op_idx);
        let index = known.unwrap_or(self.comparisons.len());
        if known.is_none() {
            if index == MAX_COMPARISONS {
                return None;
            }
            self.comparisons.push(op_idx);
        }
        Some(Condition::Comparison(index))
    }
}

/// Whether the branch at `asked` is taken whenever the one at `taken` is:
/// `Some(true)` always, `Some(false)` never, `None` when the conditions do not
/// decide it.
pub(super) fn branch_implied_by_taken(
    block: &PcodeBasicBlock,
    skips: &[(usize, usize)],
    taken: usize,
    asked: usize,
) -> Option<bool> {
    let mut conditions = Conditions {
        block,
        skips,
        comparisons: Vec::new(),
    };
    let premise = conditions.branch(taken)?;
    let conclusion = conditions.branch(asked)?;
    let mut answer = None;
    for assignment in 0..1usize << conditions.comparisons.len() {
        if !premise.holds(assignment) {
            continue;
        }
        let holds = conclusion.holds(assignment);
        if answer.is_some_and(|known| known != holds) {
            return None;
        }
        answer = Some(holds);
    }
    answer
}
