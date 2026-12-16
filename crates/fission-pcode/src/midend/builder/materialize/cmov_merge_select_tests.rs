//! A cmov whose skip branch sits inside its block: the register that reaches
//! the join is the guarded write on one edge and the earlier value on the other.
//!
//! Fixture (x86-64, `rax` selected, `rdi` the input):
//! `b0: rax = 18; jz rdi == 0 -> b2`, `b1: rax = rdi + 28; jnz rdi == 1 -> b2;
//! rax = 9` (the cmov: the branch and the write share the block), `b2: ret`.
use super::*;
use crate::PcodeBasicBlock;
use crate::midend::builder::materialize::test_support::test_options;
use crate::midend::support::{RUST_SLEIGH_REGISTER_SPACE_ID, RUST_SLEIGH_UNIQUE_SPACE_ID};

fn reg(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn uniq(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn mk(
    seq: u32,
    address: u64,
    opcode: PcodeOpcode,
    out: Option<Varnode>,
    ins: Vec<Varnode>,
) -> PcodeOp {
    PcodeOp {
        seq_num: seq,
        opcode,
        address,
        output: out,
        inputs: ins,
        asm_mnemonic: None,
    }
}

fn cbranch(seq: u32, address: u64, target: u64, cond: Varnode) -> PcodeOp {
    mk(
        seq,
        address,
        PcodeOpcode::CBranch,
        None,
        vec![Varnode::constant(target as i64, 8), cond],
    )
}

fn cmov_with_inner_branch() -> PcodeFunction {
    let rax = reg(0, 8);
    let rdi = reg(0x38, 8);
    let b0 = vec![
        mk(
            0,
            0x1000,
            PcodeOpcode::Copy,
            Some(rax.clone()),
            vec![Varnode::constant(18, 8)],
        ),
        mk(
            1,
            0x1004,
            PcodeOpcode::IntEqual,
            Some(uniq(0x10, 1)),
            vec![rdi.clone(), Varnode::constant(0, 8)],
        ),
        cbranch(2, 0x1008, 0x1030, uniq(0x10, 1)),
    ];
    let b1 = vec![
        mk(
            3,
            0x1010,
            PcodeOpcode::IntAdd,
            Some(rax.clone()),
            vec![rdi.clone(), Varnode::constant(28, 8)],
        ),
        mk(
            4,
            0x1014,
            PcodeOpcode::IntNotEqual,
            Some(uniq(0x20, 1)),
            vec![rdi, Varnode::constant(1, 8)],
        ),
        cbranch(5, 0x1018, 0x1030, uniq(0x20, 1)),
        mk(
            6,
            0x1018,
            PcodeOpcode::Copy,
            Some(rax),
            vec![Varnode::constant(9, 8)],
        ),
    ];
    let b2 = vec![
        mk(
            7,
            0x1030,
            PcodeOpcode::IntAdd,
            Some(reg(0, 4)),
            vec![reg(0, 4), reg(0x30, 4)],
        ),
        mk(
            8,
            0x1034,
            PcodeOpcode::IntZExt,
            Some(reg(0, 8)),
            vec![reg(0, 4)],
        ),
        mk(
            9,
            0x1038,
            PcodeOpcode::Return,
            None,
            vec![Varnode::constant(0, 8)],
        ),
    ];
    let blk = |index, start, successors, ops| PcodeBasicBlock {
        index,
        start_address: start,
        successors,
        ops,
    };
    PcodeFunction {
        blocks: vec![
            blk(0, 0x1000, vec![1, 2], b0),
            blk(1, 0x1010, vec![2], b1),
            blk(2, 0x1030, Vec::new(), b2),
        ],
    }
}

#[test]
fn a_cmov_default_survives_the_join_select() {
    let pcode = cmov_with_inner_branch();
    let options = test_options();
    let mut builder = PreviewBuilder::new_with_binary(&pcode, &options, None, None);
    let function = builder.build_hir_pass("cmov_merge", 0x1000).expect("build");
    let body = format!("{:?}", function.body);
    // The join reads `rax` from the guarded `rdi + 28` write as well as the
    // two constants; a select of just the two constants is wrong for every
    // `rdi` other than 0 and 1.
    assert!(
        !body.contains("Select"),
        "the join was folded to a select that drops the `rdi + 28` default: {body}"
    );
}
