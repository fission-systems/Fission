//! Public-API tests for `fission-midend-ssa`: what the NIR builder in
//! `fission-pcode` calls, exercised on synthetic p-code built in code.
//!
//! The analyses' unit tests (with the reference interpreter in
//! `src/ssa_test_support.rs`) stay beside the code; these check the surface
//! the builder relies on.

use std::collections::BTreeSet;

use fission_midend_core::ir::{
    CallEdgeKind, CallTargetProvenance, CallTargetRef, MlilPreviewOptions, PreviewTypeContext,
    SsaValueId,
};
use fission_midend_ssa::call_target::resolve_call_target_address;
use fission_midend_ssa::scalar_ssa::{
    build_scalar_ssa_with_dominators, validate_scalar_ssa_with_context,
};
use fission_midend_ssa::ssa_live_ranges::values_crossing_barriers;
use fission_midend_ssa::varnode_key::VarnodeKey;
use fission_pcode_ir::block_cfg::{
    build_address_to_index_map, build_layout_fallthrough_map, build_predecessor_index_map,
    build_successor_index_map,
};
use fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID;
use fission_pcode_ir::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

const RAM: u64 = 3;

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
        space_id: RAM,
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

fn func(blocks: Vec<Vec<PcodeOp>>) -> PcodeFunction {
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
    f.validate().expect("fixture is valid p-code");
    f
}

fn cfg(f: &PcodeFunction) -> (Vec<Vec<usize>>, Vec<Vec<usize>>) {
    let address_to_index = build_address_to_index_map(f);
    let layout = build_layout_fallthrough_map(f);
    let successors = build_successor_index_map(f, &address_to_index, &layout);
    let predecessors = build_predecessor_index_map(&successors);
    (successors, predecessors)
}

/// `r0` is written on both arms of a diamond and read at the join:
///
/// ```text
/// b0: r0 = 1; if r1 goto b2      b1: r0 = 2; goto b3
/// b2: r0 = 3                     b3: r2 = r0 + r0; return
/// ```
fn diamond() -> PcodeFunction {
    let copy = |out, v| op(PcodeOpcode::Copy, Some(out), vec![Varnode::constant(v, 4)]);
    func(vec![
        vec![
            copy(reg(0), 1),
            op(PcodeOpcode::CBranch, None, vec![target(2), reg(4)]),
        ],
        vec![
            copy(reg(0), 2),
            op(PcodeOpcode::Branch, None, vec![target(3)]),
        ],
        vec![copy(reg(0), 3)],
        vec![
            op(PcodeOpcode::IntAdd, Some(reg(8)), vec![reg(0), reg(0)]),
            op(PcodeOpcode::Return, None, vec![]),
        ],
    ])
}

#[test]
fn diamond_join_gets_a_phi_and_the_ssa_validates() {
    let f = diamond();
    let (successors, predecessors) = cfg(&f);
    assert_eq!(successors, vec![vec![1, 2], vec![3], vec![3], vec![]]);

    let options = MlilPreviewOptions::default();
    let (ssa, idom) =
        build_scalar_ssa_with_dominators(&f, &successors, &predecessors, &options, None);

    // Both arms and the join are dominated by the entry only.
    assert_eq!(idom, vec![None, Some(0), Some(0), Some(0)]);
    // The two definitions of r0 that reach b3 meet in a phi there, and only there.
    let join_phis = ssa.phis.get(&3).map(Vec::len).unwrap_or(0);
    assert!(join_phis >= 1, "no phi at the join: {:?}", ssa.phis);
    assert!(
        ssa.phis.keys().all(|&block| block == 3),
        "phi outside the join: {:?}",
        ssa.phis.keys().collect::<Vec<_>>()
    );

    validate_scalar_ssa_with_context(&f, &successors, &predecessors, &ssa, &options, None)
        .expect("the builder's own SSA validates");
}

#[test]
fn validation_rejects_ssa_built_for_another_function() {
    let f = diamond();
    let (successors, predecessors) = cfg(&f);
    let options = MlilPreviewOptions::default();
    let (ssa, _) = build_scalar_ssa_with_dominators(&f, &successors, &predecessors, &options, None);

    // A straight-line function with a different shape: the diamond's SSA does
    // not describe it, so validation must fail rather than pass vacuously.
    let other = func(vec![vec![
        op(
            PcodeOpcode::Copy,
            Some(reg(0)),
            vec![Varnode::constant(7, 4)],
        ),
        op(PcodeOpcode::Return, None, vec![]),
    ]]);
    let (other_succ, other_pred) = cfg(&other);
    assert!(
        validate_scalar_ssa_with_context(&other, &other_succ, &other_pred, &ssa, &options, None)
            .is_err()
    );
}

#[test]
fn no_value_crosses_a_barrier_in_a_function_without_calls() {
    let f = diamond();
    let (successors, predecessors) = cfg(&f);
    let (ssa, _) = build_scalar_ssa_with_dominators(
        &f,
        &successors,
        &predecessors,
        &MlilPreviewOptions::default(),
        None,
    );
    let all: BTreeSet<SsaValueId> = ssa.values.iter().map(|v| v.id).collect();
    assert!(!all.is_empty());
    let crossing = values_crossing_barriers(
        &f,
        &ssa,
        &successors,
        &predecessors,
        &all,
        &|_| true,
        &Default::default(),
    );
    assert!(crossing.is_empty(), "{crossing:?}");
}

#[test]
fn call_target_names_come_from_the_type_context_unless_ambiguous() {
    assert_eq!(resolve_call_target_address(0x4000, None), None);

    let mut context = PreviewTypeContext::default();
    context
        .call_targets
        .insert(0x4000, "plain_name".to_string());
    assert_eq!(
        resolve_call_target_address(0x4000, Some(&context)).as_deref(),
        Some("plain_name")
    );

    // A relocation/loader reference wins over the plain call-target map.
    context.call_target_refs.insert(
        0x4000,
        CallTargetRef {
            address: Some(0x4000),
            symbol: "ref_name".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );
    assert_eq!(
        resolve_call_target_address(0x4000, Some(&context)).as_deref(),
        Some("ref_name")
    );

    // An address that names two different functions names none.
    context.ambiguous_call_targets.insert(0x4000);
    assert_eq!(resolve_call_target_address(0x4000, Some(&context)), None);
}

#[test]
fn varnode_key_is_the_varnode_identity() {
    let a = VarnodeKey::from(&reg(0));
    assert_eq!(a, VarnodeKey::from(&reg(0)));
    assert_ne!(a, VarnodeKey::from(&reg(4)));
    assert_ne!(
        VarnodeKey::from(&Varnode::constant(1, 4)),
        VarnodeKey::from(&Varnode::constant(2, 4))
    );
}
