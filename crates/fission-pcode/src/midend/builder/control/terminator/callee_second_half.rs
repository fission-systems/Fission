//! Whether half of a result is what a callee left in the second return
//! register.
//!
//! Behind a call only the first return register has a value of its own, the
//! call's result. The second one reads as whatever it held before the call,
//! which is not what the callee put there. So `return g(x);` of a `g` that
//! returns two registers, copied to the stack and back as `-O0` does, came out
//! as `return (unsigned __int128)<an older rdx> << 64 | g(x);`.
use super::*;
use fission_midend_core::ir::{SsaGuardRangePrecision, SsaMemoryRegion, SsaOpSite};
use fission_pcode_ir::block_cfg::signed_const_displacement;
use std::collections::BTreeSet;

/// Where bytes that callees left in the second return register can be.
#[derive(Clone, Default, PartialEq, Eq)]
struct CalleeHalf {
    /// Bytes of registers, temporaries and fixed addresses.
    storage: BTreeSet<(u64, u64)>,
    /// Bytes of the stack, by distance from the stack pointer on entry.
    stack: BTreeSet<i128>,
    /// Whether some may be in memory at an address that is not followed.
    elsewhere: bool,
}

impl CalleeHalf {
    fn is_in(&self, varnode: &Varnode) -> bool {
        storage_bytes(varnode).any(|byte| self.storage.contains(&byte))
    }

    fn write(&mut self, varnode: &Varnode, holds: bool) {
        for byte in storage_bytes(varnode) {
            match holds {
                true => self.storage.insert(byte),
                false => self.storage.remove(&byte),
            };
        }
    }

    fn join(&mut self, other: &Self) {
        self.storage.extend(&other.storage);
        self.stack.extend(&other.stack);
        self.elsewhere |= other.elsewhere;
    }
}

fn storage_bytes(varnode: &Varnode) -> impl Iterator<Item = (u64, u64)> {
    let space = match is_register_space_id(varnode.space_id) {
        true => REGISTER_SPACE_ID,
        false => varnode.space_id,
    };
    let size = match varnode.is_constant {
        true => 0,
        false => u64::from(varnode.size),
    };
    let start = varnode.offset;
    (0..size).map(move |byte| (space, start.wrapping_add(byte)))
}

/// Whether `op` makes the same value whatever its registers hold:
/// `xor edx, edx`, `or rdx, -1`.
fn makes_a_constant(op: &PcodeOp) -> bool {
    match (op.opcode, op.inputs.as_slice()) {
        (PcodeOpcode::IntXor | PcodeOpcode::IntSub, [lhs, rhs]) => lhs == rhs,
        (PcodeOpcode::IntOr, [_, mask]) => signed_const_displacement(mask) == Some(-1),
        _ => false,
    }
}

impl<'a> PreviewBuilder<'a> {
    /// Whether what `first` or `second`, the two return registers, hold at
    /// some `return` goes back to what a callee left in `second`.
    pub(super) fn returns_a_callee_half(&self, first: &Varnode, second: &Varnode) -> bool {
        let blocks = &self.pcode.blocks;
        let mut at_entry = vec![None; blocks.len()];
        let mut pending = Vec::new();
        if let Some(entry) = at_entry.first_mut() {
            *entry = Some(CalleeHalf::default());
            pending.push(0);
        }
        while let Some(block_idx) = pending.pop() {
            let Some(mut held) = at_entry[block_idx].clone() else {
                continue;
            };
            let block = &blocks[block_idx];
            for op_idx in 0..block.ops.len() {
                self.follow_callee_half(block_idx, op_idx, (first, second), &mut held);
            }
            for &successor in &self.heritage_successors[block_idx] {
                let mut joined = held.clone();
                if let Some(known) = &at_entry[successor] {
                    joined.join(known);
                    if joined == *known {
                        continue;
                    }
                }
                at_entry[successor] = Some(joined);
                pending.push(successor);
            }
        }
        at_entry.into_iter().enumerate().any(|(block_idx, held)| {
            let block = &blocks[block_idx];
            let (Some(mut held), Some(term_idx)) = (held, self.block_terminator_index(block))
            else {
                return false;
            };
            for op_idx in 0..term_idx {
                self.follow_callee_half(block_idx, op_idx, (first, second), &mut held);
            }
            block.ops[term_idx].opcode == PcodeOpcode::Return
                && (held.is_in(first) || held.is_in(second))
        })
    }

    /// Carry `held` across one operation.
    fn follow_callee_half(
        &self,
        block_idx: usize,
        op_idx: usize,
        (first, second): (&Varnode, &Varnode),
        held: &mut CalleeHalf,
    ) {
        let block = &self.pcode.blocks[block_idx];
        let op = &block.ops[op_idx];
        // A conditional move leaves what was there on the path that skips it.
        let is_skippable = self.op_is_inside_same_block_forward_cmov_body(block, op_idx);
        match op.opcode {
            PcodeOpcode::Call | PcodeOpcode::CallInd => {
                if !self.call_is_return_target_artifact(block, op_idx) {
                    held.write(first, false);
                    if self.call_clobbers_register_varnode(second, op) {
                        held.write(second, true);
                    }
                }
            }
            PcodeOpcode::Store => {
                let Some(value) = op.inputs.last() else {
                    return;
                };
                let holds = held.is_in(value);
                match self.exact_stack_offset(block_idx, op_idx) {
                    Some(start) => {
                        let bytes = start..start + i128::from(value.size);
                        if holds {
                            held.stack.extend(bytes);
                        } else if !is_skippable {
                            held.stack.retain(|byte| !bytes.contains(byte));
                        }
                    }
                    None => held.elsewhere |= holds,
                }
            }
            _ => {
                let Some(output) = &op.output else {
                    return;
                };
                let mut holds =
                    !makes_a_constant(op) && op.inputs.iter().any(|input| held.is_in(input));
                if op.opcode == PcodeOpcode::Load {
                    holds |= match self.exact_stack_offset(block_idx, op_idx) {
                        Some(start) => {
                            let end = start + i128::from(output.size);
                            held.stack.range(start..end).next().is_some()
                        }
                        None => held.elsewhere,
                    };
                }
                if holds || !is_skippable || !is_register_varnode(output) {
                    held.write(output, holds);
                }
            }
        }
    }

    /// The distance from the stack pointer on entry at which this load or
    /// store accesses the stack, where that is one known distance.
    fn exact_stack_offset(&self, block_idx: usize, op_idx: usize) -> Option<i128> {
        let site = SsaOpSite {
            block: u32::try_from(block_idx).ok()?,
            op: u32::try_from(op_idx).ok()?,
        };
        let guard = self.scalar_ssa.dynamic_guards.get(&site)?;
        (guard.region == Some(SsaMemoryRegion::Stack)
            && guard.precision == SsaGuardRangePrecision::Exact)
            .then_some(guard.minimum_offset)
    }
}
