//! Which of a convention's result registers a function computes its result in.
//!
//! A prototype can name several result registers for different result sizes
//! (STM8: `A` for a byte, `X` for a word), and nothing at a return says which
//! one the caller reads. The body does: a compiler keeps no write whose value
//! nothing reads, so a result register whose last value is read nowhere in the
//! function was written for the caller.

use fission_pcode_ir::block_cfg;
use fission_pcode_ir::pcode::optimizer::passes::function_unique_space_id;
use fission_pcode_ir::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use std::collections::HashSet as StdHashSet;

type HashSet<K> = StdHashSet<K, rustc_hash::FxBuildHasher>;

/// One byte of a register or a temporary: its space and offset.
type Byte = (u64, u64);

struct Liveness<'a> {
    pcode: &'a PcodeFunction,
    successors: Vec<Vec<usize>>,
    unique_space_id: u64,
    /// For each block, the ops whose write may be skipped or repeated: they
    /// follow a branch inside their own instruction.
    conditional: Vec<Vec<bool>>,
}

impl Liveness<'_> {
    /// The bytes of `vn` when it is a register or a temporary. Memory is
    /// always read by somebody, and is not followed.
    fn bytes(&self, vn: &Varnode) -> impl Iterator<Item = Byte> + use<> {
        let tracked = !vn.is_constant
            && (vn.space_id == self.unique_space_id
                || fission_pcode_ir::space::is_register_space_id(vn.space_id));
        let (space, start) = (vn.space_id, vn.offset);
        (0..if tracked { u64::from(vn.size) } else { 0 })
            .map(move |byte| (space, start.wrapping_add(byte)))
    }

    fn writes_only_followed_storage(&self, op: &PcodeOp) -> bool {
        op.output
            .as_ref()
            .is_some_and(|output| self.bytes(output).next().is_some())
            && !matches!(
                op.opcode,
                PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
            )
    }

    /// Step backwards over a block from the bytes live at its end, reporting
    /// to `visit` whether each op's result is live.
    fn step_block(
        &self,
        block_idx: usize,
        block: &PcodeBasicBlock,
        live: &mut HashSet<Byte>,
        mut visit: impl FnMut(usize, bool),
    ) {
        for (op_idx, op) in block.ops.iter().enumerate().rev() {
            let output: Vec<Byte> = op.output.iter().flat_map(|vn| self.bytes(vn)).collect();
            let needed = !self.writes_only_followed_storage(op)
                || output.iter().any(|byte| live.contains(byte));
            visit(op_idx, needed);
            if !needed {
                continue;
            }
            if !self.conditional[block_idx][op_idx] {
                for byte in &output {
                    live.remove(byte);
                }
            }
            for input in &op.inputs {
                live.extend(self.bytes(input));
            }
        }
    }

    /// Whether the result of each op of each block is read, when the bytes of
    /// `read_by_caller` are read after the function.
    fn needed_ops(&self, read_by_caller: &HashSet<Byte>) -> Vec<Vec<bool>> {
        let count = self.pcode.blocks.len();
        let mut live_in: Vec<HashSet<Byte>> = vec![HashSet::default(); count];
        let live_out = |live_in: &[HashSet<Byte>], idx: usize| {
            let mut live = HashSet::default();
            if self.successors[idx].is_empty() {
                live.extend(read_by_caller.iter().copied());
            }
            for &succ in &self.successors[idx] {
                live.extend(live_in[succ].iter().copied());
            }
            live
        };
        loop {
            let mut changed = false;
            for idx in (0..count).rev() {
                let mut live = live_out(&live_in, idx);
                self.step_block(idx, &self.pcode.blocks[idx], &mut live, |_, _| {});
                // Live sets only grow, so this ends.
                if live.len() != live_in[idx].len() {
                    live_in[idx] = live;
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
        (0..count)
            .map(|idx| {
                let block = &self.pcode.blocks[idx];
                let mut needed = vec![true; block.ops.len()];
                let mut live = live_out(&live_in, idx);
                self.step_block(idx, block, &mut live, |op, is_needed| {
                    needed[op] = is_needed;
                });
                needed
            })
            .collect()
    }
}

/// The ops of `block` that a branch inside their own instruction may skip, or
/// `None` when an instruction loops internally, which one pass over its ops
/// does not describe.
fn conditional_ops(block: &PcodeBasicBlock) -> Option<Vec<bool>> {
    let mut conditional = vec![false; block.ops.len()];
    let mut skipping = None;
    for (op_idx, op) in block.ops.iter().enumerate() {
        conditional[op_idx] = skipping == Some(op.address);
        if !matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch) {
            continue;
        }
        let target = op.inputs.first()?;
        if block_cfg::same_block_backward_branch_target_op_idx(block, op_idx, op, target).is_some()
        {
            return None;
        }
        if block_cfg::is_instruction_local_forward_branch(block, op_idx, op) {
            skipping = Some(op.address);
        }
    }
    Some(conditional)
}

/// The registers of `candidates`, as `(offset, size)`, that `pcode` writes a
/// value into for its caller only: nothing in the function reads it.
///
/// `None` when the function's own reads cannot be followed.
pub fn registers_written_for_the_caller(
    pcode: &PcodeFunction,
    candidates: &[(u64, u32)],
) -> Option<Vec<(u64, u32)>> {
    let address_to_index = block_cfg::build_address_to_index_map(pcode);
    let layout_fallthrough = block_cfg::build_layout_fallthrough_map(pcode);
    let liveness = Liveness {
        pcode,
        successors: block_cfg::build_successor_index_map(
            pcode,
            &address_to_index,
            &layout_fallthrough,
        ),
        unique_space_id: function_unique_space_id(pcode)?,
        conditional: pcode
            .blocks
            .iter()
            .map(conditional_ops)
            .collect::<Option<_>>()?,
    };
    let register_spaces: HashSet<u64> = pcode
        .blocks
        .iter()
        .flat_map(|block| &block.ops)
        .flat_map(|op| op.output.iter().chain(&op.inputs))
        .filter(|vn| !vn.is_constant && fission_pcode_ir::space::is_register_space_id(vn.space_id))
        .map(|vn| vn.space_id)
        .collect();
    let alone = liveness.needed_ops(&HashSet::default());
    Some(
        candidates
            .iter()
            .copied()
            .filter(|&(offset, size)| {
                let register: HashSet<Byte> = register_spaces
                    .iter()
                    .flat_map(|&space| (0..u64::from(size)).map(move |b| (space, offset + b)))
                    .collect();
                let returned = liveness.needed_ops(&register);
                alone != returned
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_pcode_ir::space::{RUST_SLEIGH_REGISTER_SPACE_ID, RUST_SLEIGH_UNIQUE_SPACE_ID};

    /// A byte register and a word register, STM8's `A` and `X`.
    const A: (u64, u32) = (0x0, 1);
    const X: (u64, u32) = (0x2, 2);

    fn at(space_id: u64, offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn reg((offset, size): (u64, u32)) -> Varnode {
        at(RUST_SLEIGH_REGISTER_SPACE_ID, offset, size)
    }

    fn tmp(offset: u64, size: u32) -> Varnode {
        at(RUST_SLEIGH_UNIQUE_SPACE_ID, offset, size)
    }

    /// One block of `ops`, one instruction each, then a jump to a temporary.
    fn function(ops: Vec<(PcodeOpcode, Option<Varnode>, Vec<Varnode>)>) -> PcodeFunction {
        let leave = (PcodeOpcode::BranchInd, None, vec![tmp(0x100, 2)]);
        let ops: Vec<PcodeOp> = ops
            .into_iter()
            .chain([leave])
            .enumerate()
            .map(|(seq, (opcode, output, inputs))| PcodeOp {
                seq_num: seq as u32,
                opcode,
                address: 0x1000 + seq as u64,
                output,
                inputs,
                asm_mnemonic: None,
            })
            .collect();
        PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops,
            }],
        }
    }

    fn load(output: Varnode) -> (PcodeOpcode, Option<Varnode>, Vec<Varnode>) {
        let address = tmp(0x200, 2);
        (
            PcodeOpcode::Load,
            Some(output),
            vec![Varnode::constant(3, 2), address],
        )
    }

    fn store(value: Varnode) -> (PcodeOpcode, Option<Varnode>, Vec<Varnode>) {
        let address = tmp(0x200, 2);
        (
            PcodeOpcode::Store,
            None,
            vec![Varnode::constant(3, 2), address, value],
        )
    }

    #[test]
    fn the_register_whose_value_nothing_reads_is_the_result() {
        // `ld a, (n); ld (m), a; ldw x, (k)`: `A` only carried a byte over.
        let func = function(vec![load(reg(A)), store(reg(A)), load(reg(X))]);
        assert_eq!(
            registers_written_for_the_caller(&func, &[A, X]),
            Some(vec![X])
        );
    }

    #[test]
    fn a_function_that_reads_all_it_wrote_leaves_no_result() {
        let func = function(vec![load(reg(X)), store(reg(X))]);
        assert_eq!(
            registers_written_for_the_caller(&func, &[A, X]),
            Some(vec![])
        );
    }

    #[test]
    fn two_registers_nothing_reads_are_both_reported() {
        let func = function(vec![load(reg(A)), load(reg(X))]);
        assert_eq!(
            registers_written_for_the_caller(&func, &[A, X]),
            Some(vec![A, X])
        );
    }
}
