//! Throughput of `fission-midend-ssa`'s primary operations (zero extra dependencies):
//! scalar SSA construction (`build_scalar_ssa_with_dominators`) and its validator, on
//! synthetic p-code functions that chain `n` diamonds (a register written on both arms
//! and read at the join, so every join needs a phi). Three sizes show how each scales.
//!
//! Run with: `cargo bench --profile quick-release -p fission-midend-ssa --bench throughput`

mod common;

use std::hint::black_box;

use fission_midend_core::ir::MlilPreviewOptions;
use fission_midend_ssa::scalar_ssa::{
    build_scalar_ssa_with_dominators, validate_scalar_ssa_with_context,
};
use fission_pcode_ir::block_cfg::{
    build_address_to_index_map, build_layout_fallthrough_map, build_predecessor_index_map,
    build_successor_index_map,
};
use fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID;
use fission_pcode_ir::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

fn reg(offset: u64) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    }
}

fn block_addr(block: usize) -> u64 {
    0x1000 + 0x100 * block as u64
}

fn target(block: usize) -> Varnode {
    Varnode {
        space_id: 3,
        offset: block_addr(block),
        size: 8,
        is_constant: false,
        constant_val: 0,
    }
}

fn op(opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num: 0,
        opcode,
        address: 0,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

/// `n` diamonds in sequence; the join of each falls through to the next head.
fn diamond_chain(n: usize) -> PcodeFunction {
    let copy = |v| {
        op(
            PcodeOpcode::Copy,
            Some(reg(0)),
            vec![Varnode::constant(v, 4)],
        )
    };
    let mut blocks = Vec::with_capacity(4 * n);
    for d in 0..n {
        let base = 4 * d;
        blocks.push(vec![
            copy(1),
            op(PcodeOpcode::CBranch, None, vec![target(base + 2), reg(4)]),
        ]);
        blocks.push(vec![
            copy(2),
            op(PcodeOpcode::Branch, None, vec![target(base + 3)]),
        ]);
        blocks.push(vec![copy(3)]);
        let mut join = vec![op(PcodeOpcode::IntAdd, Some(reg(8)), vec![reg(0), reg(8)])];
        if d + 1 == n {
            join.push(op(PcodeOpcode::Return, None, vec![]));
        }
        blocks.push(join);
    }
    let blocks = blocks
        .into_iter()
        .enumerate()
        .map(|(i, mut ops)| {
            for (k, o) in ops.iter_mut().enumerate() {
                o.seq_num = k as u32;
                o.address = block_addr(i);
            }
            PcodeBasicBlock {
                index: i as u32,
                start_address: block_addr(i),
                successors: vec![],
                ops,
            }
        })
        .collect();
    let f = PcodeFunction { blocks };
    f.validate().expect("synthetic p-code is valid");
    f
}

fn main() {
    common::header();
    let options = MlilPreviewOptions::default();
    for (n, iters) in [(1usize, 20_000usize), (16, 2_000), (256, 100)] {
        let f = diamond_chain(n);
        let address_to_index = build_address_to_index_map(&f);
        let layout = build_layout_fallthrough_map(&f);
        let successors = build_successor_index_map(&f, &address_to_index, &layout);
        let predecessors = build_predecessor_index_map(&successors);

        common::measure(&format!("build_ssa/{n}_diamonds"), iters, || {
            black_box(build_scalar_ssa_with_dominators(
                black_box(&f),
                &successors,
                &predecessors,
                &options,
                None,
            ));
        });

        let (ssa, _) =
            build_scalar_ssa_with_dominators(&f, &successors, &predecessors, &options, None);
        common::measure(&format!("validate_ssa/{n}_diamonds"), iters, || {
            validate_scalar_ssa_with_context(
                black_box(&f),
                &successors,
                &predecessors,
                black_box(&ssa),
                &options,
                None,
            )
            .expect("built SSA validates");
        });
    }
}
