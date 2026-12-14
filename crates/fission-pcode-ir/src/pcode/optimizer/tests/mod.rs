/// Tests for Pcode optimizer
use super::*;
use crate::pcode::{PcodeOp, PcodeOpcode, Varnode};

pub(super) fn cse_vn(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: 2,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

pub(super) fn cse_op(
    seq: u32,
    opcode: PcodeOpcode,
    output: Varnode,
    inputs: Vec<Varnode>,
) -> PcodeOp {
    PcodeOp {
        seq_num: seq,
        opcode,
        address: 0x1000 + u64::from(seq),
        output: Some(output),
        inputs,
        asm_mnemonic: None,
    }
}

pub(super) fn optimize_ops(ops: Vec<PcodeOp>) -> Vec<PcodeOp> {
    let mut func = PcodeFunction {
        blocks: vec![crate::pcode::PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops,
        }],
    };
    PcodeOptimizer::new(PcodeOptimizerConfig::default()).optimize(&mut func);
    func.blocks.remove(0).ops
}

pub(super) fn ret(seq: u32, value: Varnode) -> PcodeOp {
    PcodeOp {
        seq_num: seq,
        opcode: PcodeOpcode::Return,
        address: 0x1000 + u64::from(seq),
        output: None,
        inputs: vec![value],
        asm_mnemonic: None,
    }
}

pub(super) fn add_op(seq: u32, out: &Varnode, a: &Varnode, b: &Varnode) -> PcodeOp {
    PcodeOp {
        seq_num: seq,
        opcode: PcodeOpcode::IntAdd,
        address: 0x1000 + u64::from(seq) * 4,
        output: Some(out.clone()),
        inputs: vec![a.clone(), b.clone()],
        asm_mnemonic: None,
    }
}

mod const_fold;
mod cse;
mod mask_and_dce;
mod pipeline;
mod ram_space;
mod rules_advanced;
mod rules_basic;
mod semantic_equivalence;
