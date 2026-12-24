//! Builds scalar SSA for a small synthetic function, validates it, and prints
//! what the builder in `fission-pcode` reads from it: immediate dominators,
//! the phis at each join, and the values that stay live across a call.
//!
//! ```text
//! b0: r0 = 1; if r4 goto b2      b1: r0 = 2; goto b3
//! b2: r0 = 3                     b3: call; r8 = r0 + r0; return
//! ```
//!
//! Run with: `cargo run -p fission-midend-ssa --example diamond_ssa`

use std::collections::BTreeSet;

use fission_midend_core::ir::{MlilPreviewOptions, SsaValueId};
use fission_midend_ssa::scalar_ssa::{
    build_scalar_ssa_with_dominators, validate_scalar_ssa_with_context,
};
use fission_midend_ssa::ssa_live_ranges::values_crossing_barriers;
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

fn code(offset: u64) -> Varnode {
    Varnode {
        space_id: 3,
        offset,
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

fn diamond_with_call() -> PcodeFunction {
    let copy = |v| {
        op(
            PcodeOpcode::Copy,
            Some(reg(0)),
            vec![Varnode::constant(v, 4)],
        )
    };
    let blocks = vec![
        vec![
            copy(1),
            op(
                PcodeOpcode::CBranch,
                None,
                vec![code(block_addr(2)), reg(4)],
            ),
        ],
        vec![
            copy(2),
            op(PcodeOpcode::Branch, None, vec![code(block_addr(3))]),
        ],
        vec![copy(3)],
        vec![
            op(PcodeOpcode::Call, None, vec![code(0x9000)]),
            op(PcodeOpcode::IntAdd, Some(reg(8)), vec![reg(0), reg(0)]),
            op(PcodeOpcode::Return, None, vec![]),
        ],
    ];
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
    PcodeFunction { blocks }
}

fn main() {
    let f = diamond_with_call();
    f.validate().expect("valid p-code");

    let address_to_index = build_address_to_index_map(&f);
    let layout = build_layout_fallthrough_map(&f);
    let successors = build_successor_index_map(&f, &address_to_index, &layout);
    let predecessors = build_predecessor_index_map(&successors);
    let options = MlilPreviewOptions::default();

    let (ssa, idom) =
        build_scalar_ssa_with_dominators(&f, &successors, &predecessors, &options, None);
    validate_scalar_ssa_with_context(&f, &successors, &predecessors, &ssa, &options, None)
        .expect("SSA built from this function validates against it");

    println!("successors: {successors:?}");
    println!("immediate dominators: {idom:?}");
    println!("SSA values: {}", ssa.values.len());
    for (block, phis) in &ssa.phis {
        println!("block {block}: {} phi(s)", phis.len());
    }

    let all: BTreeSet<SsaValueId> = ssa.values.iter().map(|v| v.id).collect();
    let crossing = values_crossing_barriers(
        &f,
        &ssa,
        &successors,
        &predecessors,
        &all,
        &|_| true,
        &Default::default(),
    );
    println!("values live across the call: {crossing:?}");
}
