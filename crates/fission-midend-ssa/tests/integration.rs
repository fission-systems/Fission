//! Public-API tests for `fission-midend-ssa`: what the NIR builder in
//! `fission-pcode` calls, exercised on synthetic p-code built in code.
//!
//! The analyses' unit tests (with the reference interpreter in
//! `src/ssa_test_support.rs`) stay beside the code; these check the surface
//! the builder relies on.

use std::collections::BTreeSet;

use fission_cspec::apply::apply_cspec_for_options;
use fission_cspec::register_model::apply_register_model_for_options;
use fission_cspec::register_model_for_abi;
use fission_midend_core::CallingConvention;
use fission_midend_core::ir::{
    CallEdgeKind, CallEffectSummarySource, CallTargetProvenance, CallTargetRef, MlilPreviewOptions,
    NirCallEffectSummary, NirCallPrototypeSummary, PreviewTypeContext, SSA_ENTRY_PREDECESSOR,
    SsaCallKind, SsaDynamicGuardKind, SsaMemoryEffect, SsaOpSite, SsaUseSite, SsaValueDefinition,
    SsaValueId,
};
use fission_midend_ssa::call_target::resolve_call_target_address;
use fission_midend_ssa::scalar_ssa::{
    ScalarSsaValidationError, SsaBuildConfig, build_scalar_ssa_with_call_effects,
    build_scalar_ssa_with_config, build_scalar_ssa_with_dominators,
    validate_scalar_ssa_report_with_config, validate_scalar_ssa_with_call_effects,
    validate_scalar_ssa_with_context,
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
    let crossing = values_crossing_barriers(&f, &ssa, &successors, &predecessors, &all, &|_| true);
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

fn abi_options(abi: CallingConvention, format: &str) -> MlilPreviewOptions {
    let mut options = MlilPreviewOptions {
        calling_convention: abi,
        is_64bit: true,
        pointer_size: 8,
        format: format.to_string(),
        ..MlilPreviewOptions::default()
    };
    assert!(
        apply_register_model_for_options(&mut options),
        "register model must load for {abi:?}"
    );
    let model = register_model_for_abi(abi).expect("register model for abi");
    assert!(
        apply_cspec_for_options(&mut options, &model.to_sla_register_map()),
        "cspec must load for {abi:?}"
    );
    options
}

fn reg_by_name(options: &MlilPreviewOptions, name: &str, size: u32) -> Varnode {
    let (&(offset, _), _) = options
        .sla_register_map
        .as_ref()
        .expect("sla register map populated")
        .iter()
        .find(|((_, sz), candidate)| *sz == size && candidate.eq_ignore_ascii_case(name))
        .unwrap_or_else(|| panic!("register {name} ({size}B) not found in sla map"));
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn call_target_const(addr: u64) -> Varnode {
    Varnode {
        space_id: RAM,
        offset: addr,
        size: 8,
        is_constant: true,
        constant_val: addr as i64,
    }
}

fn unique_vn(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: fission_pcode_ir::space::UNIQUE_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

#[test]
fn direct_call_models_args_return_and_clobbers_while_preserving_callee_saved() {
    let options = abi_options(CallingConvention::SystemVAmd64, "ELF");
    let rax = reg_by_name(&options, "rax", 8);
    let rdi = reg_by_name(&options, "rdi", 8);
    let rcx = reg_by_name(&options, "rcx", 8);
    let rbx = reg_by_name(&options, "rbx", 8);
    let out_rax = unique_vn(0x10, 8);
    let out_rcx = unique_vn(0x20, 8);
    let out_rbx = unique_vn(0x30, 8);

    let f = func(vec![vec![
        op(
            PcodeOpcode::Copy,
            Some(rax.clone()),
            vec![Varnode::constant(11, 8)],
        ),
        op(
            PcodeOpcode::Copy,
            Some(rdi.clone()),
            vec![Varnode::constant(22, 8)],
        ),
        op(
            PcodeOpcode::Copy,
            Some(rcx.clone()),
            vec![Varnode::constant(33, 8)],
        ),
        op(
            PcodeOpcode::Copy,
            Some(rbx.clone()),
            vec![Varnode::constant(44, 8)],
        ),
        op(PcodeOpcode::Call, None, vec![call_target_const(0x4000)]),
        op(PcodeOpcode::Copy, Some(out_rax), vec![rax.clone()]),
        op(PcodeOpcode::Copy, Some(out_rcx), vec![rcx.clone()]),
        op(PcodeOpcode::Copy, Some(out_rbx), vec![rbx.clone()]),
        op(PcodeOpcode::Return, None, vec![]),
    ]]);
    let (successors, predecessors) = cfg(&f);
    let mut type_ctx = PreviewTypeContext::default();
    type_ctx.call_targets.insert(0x4000, "callee".to_string());

    // Legacy path must stay unchanged with empty `call_effects`.
    let (legacy_ssa, _) =
        build_scalar_ssa_with_dominators(&f, &successors, &predecessors, &options, Some(&type_ctx));
    assert!(legacy_ssa.call_effects.is_empty());
    validate_scalar_ssa_with_context(
        &f,
        &successors,
        &predecessors,
        &legacy_ssa,
        &options,
        Some(&type_ctx),
    )
    .expect("legacy SSA validates");

    // Explicit call-effects path.
    let (ssa, _) = build_scalar_ssa_with_call_effects(
        &f,
        &successors,
        &predecessors,
        &options,
        Some(&type_ctx),
    );
    validate_scalar_ssa_report_with_config(
        &f,
        &successors,
        &predecessors,
        &ssa,
        &options,
        Some(&type_ctx),
        &SsaBuildConfig::with_call_effects(),
        "nb03_direct_call",
        1,
    )
    .expect("call-effects SSA passes SCALAR_SSA_STAGE");

    let call_site = SsaOpSite { block: 0, op: 4 };
    let effect = ssa
        .call_effects
        .get(&call_site)
        .expect("call effect present");
    assert_eq!(effect.kind, SsaCallKind::Direct);
    assert_eq!(effect.target.as_deref(), Some("callee"));

    let pre_rax = ssa.operation_outputs[&SsaOpSite { block: 0, op: 0 }][0].value;
    let pre_rdi = ssa.operation_outputs[&SsaOpSite { block: 0, op: 1 }][0].value;
    let pre_rcx = ssa.operation_outputs[&SsaOpSite { block: 0, op: 2 }][0].value;
    let pre_rbx = ssa.operation_outputs[&SsaOpSite { block: 0, op: 3 }][0].value;

    // `rdi` read as call argument.
    assert!(
        effect
            .argument_inputs
            .iter()
            .any(|pieces| pieces.len() == 1 && pieces[0].value == pre_rdi),
        "rdi must be read in argument_inputs: {effect:?}"
    );
    // `rax` defined as return output (distinct from pre-call `rax`).
    let call_rax = effect.return_outputs[0][0].value;
    assert_ne!(call_rax, pre_rax);
    assert_eq!(
        ssa.values[call_rax.0 as usize].definition,
        SsaValueDefinition::Operation(call_site)
    );
    // `rcx` and `rdi` clobbered; `rbx` preserved.
    let clobber_offsets: BTreeSet<u64> = effect
        .clobber_outputs
        .iter()
        .map(|id| ssa.values[id.0 as usize].storage.offset)
        .collect();
    assert!(
        clobber_offsets.contains(&rcx.offset),
        "rcx must be clobbered"
    );
    assert!(
        clobber_offsets.contains(&rdi.offset),
        "rdi must be clobbered"
    );
    assert!(
        !clobber_offsets.contains(&rbx.offset),
        "rbx must be preserved"
    );

    // Post-call reads see call return/clobber for rax/rcx, and pre-call value for rbx.
    let post_rax_use = ssa.operation_inputs[&SsaUseSite {
        block: 0,
        op: 5,
        input: 0,
    }][0]
        .value;
    let post_rcx_use = ssa.operation_inputs[&SsaUseSite {
        block: 0,
        op: 6,
        input: 0,
    }][0]
        .value;
    let post_rbx_use = ssa.operation_inputs[&SsaUseSite {
        block: 0,
        op: 7,
        input: 0,
    }][0]
        .value;
    assert_eq!(post_rax_use, call_rax);
    assert_ne!(post_rcx_use, pre_rcx);
    assert_eq!(
        ssa.values[post_rcx_use.0 as usize].definition,
        SsaValueDefinition::Operation(call_site)
    );
    assert_eq!(post_rbx_use, pre_rbx);
}

#[test]
fn aarch64_call_preserves_low_d8_and_clobbers_upper_q8_bytes() {
    let options = abi_options(CallingConvention::AArch64, "ELF");
    let x0 = reg_by_name(&options, "x0", 8);
    let x9 = reg_by_name(&options, "x9", 8);
    let x19 = reg_by_name(&options, "x19", 8);
    let d8 = reg_by_name(&options, "d8", 8);
    let q8 = reg_by_name(&options, "q8", 16);

    let f = func(vec![vec![
        op(
            PcodeOpcode::Copy,
            Some(x0.clone()),
            vec![Varnode::constant(1, 8)],
        ),
        op(
            PcodeOpcode::Copy,
            Some(x9.clone()),
            vec![Varnode::constant(2, 8)],
        ),
        op(
            PcodeOpcode::Copy,
            Some(x19.clone()),
            vec![Varnode::constant(3, 8)],
        ),
        op(
            PcodeOpcode::Copy,
            Some(d8.clone()),
            vec![Varnode::constant(4, 8)],
        ),
        op(PcodeOpcode::Call, None, vec![call_target_const(0x5000)]),
        op(
            PcodeOpcode::Copy,
            Some(unique_vn(0x10, 8)),
            vec![x0.clone()],
        ),
        op(
            PcodeOpcode::Copy,
            Some(unique_vn(0x20, 8)),
            vec![x9.clone()],
        ),
        op(
            PcodeOpcode::Copy,
            Some(unique_vn(0x30, 8)),
            vec![x19.clone()],
        ),
        op(
            PcodeOpcode::Copy,
            Some(unique_vn(0x40, 16)),
            vec![q8.clone()],
        ),
        op(PcodeOpcode::Return, None, vec![]),
    ]]);
    let (successors, predecessors) = cfg(&f);
    let (ssa, _) =
        build_scalar_ssa_with_call_effects(&f, &successors, &predecessors, &options, None);
    validate_scalar_ssa_with_call_effects(&f, &successors, &predecessors, &ssa, &options, None)
        .expect("aarch64 call-effects SSA validates");

    let call_site = SsaOpSite { block: 0, op: 4 };
    let effect = &ssa.call_effects[&call_site];
    let clobbered: BTreeSet<(u64, u32)> = effect
        .clobber_outputs
        .iter()
        .map(|id| {
            let s = ssa.values[id.0 as usize].storage;
            (s.offset, s.size)
        })
        .collect();
    assert!(clobbered.contains(&(x9.offset, 8)), "x9 must be clobbered");
    assert!(
        !clobbered.contains(&(x19.offset, 8)),
        "x19 must be preserved"
    );
    assert!(
        !clobbered.contains(&(d8.offset, 8)),
        "d8 (low 8 bytes of q8) must be preserved"
    );
    assert!(
        clobbered.contains(&(q8.offset + 8, 8)),
        "upper 8 bytes of q8 must be clobbered"
    );
    let q8_read = &ssa.operation_inputs[&SsaUseSite {
        block: 0,
        op: 8,
        input: 0,
    }];
    assert_eq!(q8_read.len(), 2);
    let d8_def = ssa.operation_outputs[&SsaOpSite { block: 0, op: 3 }][0].value;
    assert_eq!(q8_read[0].value, d8_def, "low 8B of q8 preserves d8");
    assert_eq!(
        ssa.values[q8_read[1].value.0 as usize].definition,
        SsaValueDefinition::Operation(call_site),
        "upper 8B of q8 comes from call clobber"
    );
}

#[test]
fn indirect_call_reads_target_and_args_and_redefines_return_register() {
    let options = abi_options(CallingConvention::SystemVAmd64, "ELF");
    let rax = reg_by_name(&options, "rax", 8);
    let rdi = reg_by_name(&options, "rdi", 8);

    let f = func(vec![vec![
        op(
            PcodeOpcode::Copy,
            Some(rax.clone()),
            vec![Varnode::constant(0x9000, 8)],
        ),
        op(
            PcodeOpcode::Copy,
            Some(rdi.clone()),
            vec![Varnode::constant(42, 8)],
        ),
        op(PcodeOpcode::CallInd, None, vec![rax.clone()]),
        op(
            PcodeOpcode::Copy,
            Some(unique_vn(0x10, 8)),
            vec![rax.clone()],
        ),
        op(PcodeOpcode::Return, None, vec![]),
    ]]);
    let (successors, predecessors) = cfg(&f);
    let (ssa, _) =
        build_scalar_ssa_with_call_effects(&f, &successors, &predecessors, &options, None);
    validate_scalar_ssa_with_call_effects(&f, &successors, &predecessors, &ssa, &options, None)
        .expect("indirect call SSA validates");

    let call_site = SsaOpSite { block: 0, op: 2 };
    let fn_ptr = ssa.operation_outputs[&SsaOpSite { block: 0, op: 0 }][0].value;
    let arg_val = ssa.operation_outputs[&SsaOpSite { block: 0, op: 1 }][0].value;
    assert_eq!(
        ssa.operation_inputs[&SsaUseSite {
            block: 0,
            op: 2,
            input: 0
        }][0]
            .value,
        fn_ptr
    );
    let effect = &ssa.call_effects[&call_site];
    assert_eq!(effect.kind, SsaCallKind::Indirect);
    assert!(
        effect
            .argument_inputs
            .iter()
            .any(|p| p.len() == 1 && p[0].value == arg_val)
    );
    let ret_val = effect.return_outputs[0][0].value;
    assert_ne!(ret_val, fn_ptr);
    assert_eq!(
        ssa.operation_inputs[&SsaUseSite {
            block: 0,
            op: 3,
            input: 0
        }][0]
            .value,
        ret_val
    );
}

#[test]
fn supervisor_call_and_non_call_userops_model_exact_effects() {
    let mut options = abi_options(CallingConvention::SystemVAmd64, "ELF");
    options.userops.insert(1, "syscall".to_string());
    options.userops.insert(2, "vec_helper".to_string());
    options.userops.insert(3, "fence".to_string());
    options.userops.insert(4, "noop_op".to_string());
    options
        .userop_classes
        .insert(2, fission_pcode_ir::UseropClass::Value);
    options
        .userop_classes
        .insert(3, fission_pcode_ir::UseropClass::Ordered);
    options.cspec_callother_noops.insert("noop_op".to_string());

    let rax = reg_by_name(&options, "rax", 8);
    let rdi = reg_by_name(&options, "rdi", 8);
    let rsi = reg_by_name(&options, "rsi", 8);
    let rdx = reg_by_name(&options, "rdx", 8);
    let rcx = reg_by_name(&options, "rcx", 8);
    let r11 = reg_by_name(&options, "r11", 8);
    let rbx = reg_by_name(&options, "rbx", 8);

    let f = func(vec![vec![
        op(
            PcodeOpcode::Copy,
            Some(rax.clone()),
            vec![Varnode::constant(1, 8)],
        ),
        op(
            PcodeOpcode::Copy,
            Some(rdi.clone()),
            vec![Varnode::constant(2, 8)],
        ),
        op(
            PcodeOpcode::Copy,
            Some(rsi.clone()),
            vec![Varnode::constant(3, 8)],
        ),
        op(
            PcodeOpcode::Copy,
            Some(rdx.clone()),
            vec![Varnode::constant(4, 8)],
        ),
        op(
            PcodeOpcode::Copy,
            Some(rcx.clone()),
            vec![Varnode::constant(5, 8)],
        ),
        op(
            PcodeOpcode::Copy,
            Some(r11.clone()),
            vec![Varnode::constant(6, 8)],
        ),
        op(
            PcodeOpcode::Copy,
            Some(rbx.clone()),
            vec![Varnode::constant(7, 8)],
        ),
        op(PcodeOpcode::CallOther, None, vec![Varnode::constant(1, 4)]),
        op(PcodeOpcode::CallOther, None, vec![Varnode::constant(2, 4)]),
        op(PcodeOpcode::CallOther, None, vec![Varnode::constant(3, 4)]),
        op(PcodeOpcode::CallOther, None, vec![Varnode::constant(4, 4)]),
        op(
            PcodeOpcode::Copy,
            Some(unique_vn(0x10, 8)),
            vec![rax.clone()],
        ),
        op(
            PcodeOpcode::Copy,
            Some(unique_vn(0x20, 8)),
            vec![rdi.clone()],
        ),
        op(
            PcodeOpcode::Copy,
            Some(unique_vn(0x30, 8)),
            vec![rcx.clone()],
        ),
        op(
            PcodeOpcode::Copy,
            Some(unique_vn(0x40, 8)),
            vec![r11.clone()],
        ),
        op(PcodeOpcode::Return, None, vec![]),
    ]]);
    let (successors, predecessors) = cfg(&f);
    let (ssa, _) =
        build_scalar_ssa_with_call_effects(&f, &successors, &predecessors, &options, None);
    validate_scalar_ssa_with_call_effects(&f, &successors, &predecessors, &ssa, &options, None)
        .expect("supervisor call SSA validates");

    let syscall_site = SsaOpSite { block: 0, op: 7 };
    assert_eq!(
        ssa.call_effects.len(),
        1,
        "only syscall produces call_effect"
    );
    let effect = &ssa.call_effects[&syscall_site];
    assert_eq!(
        effect.kind,
        SsaCallKind::Supervisor {
            userop: "syscall".to_string()
        }
    );
    let clobber_offsets: BTreeSet<u64> = effect
        .clobber_outputs
        .iter()
        .map(|id| ssa.values[id.0 as usize].storage.offset)
        .collect();
    assert_eq!(
        clobber_offsets,
        BTreeSet::from([rcx.offset, r11.offset]),
        "syscall clobbers only rcx and r11 besides return rax"
    );
    let guard = ssa
        .dynamic_guards
        .get(&syscall_site)
        .expect("syscall must emit dynamic call guard");
    assert_eq!(guard.kind, SsaDynamicGuardKind::Call);
    assert_eq!(guard.call_target.as_deref(), Some("syscall"));
    assert!(
        !ssa.dynamic_guards
            .contains_key(&SsaOpSite { block: 0, op: 8 })
    );
    assert!(
        !ssa.dynamic_guards
            .contains_key(&SsaOpSite { block: 0, op: 9 })
    );
    assert!(
        !ssa.dynamic_guards
            .contains_key(&SsaOpSite { block: 0, op: 10 })
    );

    let pre_rdi = ssa.operation_outputs[&SsaOpSite { block: 0, op: 1 }][0].value;
    let post_rdi = ssa.operation_inputs[&SsaUseSite {
        block: 0,
        op: 12,
        input: 0,
    }][0]
        .value;
    assert_eq!(post_rdi, pre_rdi, "syscall preserves rdi");
    assert_eq!(
        ssa.operation_inputs[&SsaUseSite {
            block: 0,
            op: 11,
            input: 0
        }][0]
            .value,
        effect.return_outputs[0][0].value
    );
}

#[test]
fn void_locked_arity_noreturn_and_ipra_summaries_shape_call_effects() {
    let options = abi_options(CallingConvention::SystemVAmd64, "ELF");
    let rax = reg_by_name(&options, "rax", 8);
    let rdi = reg_by_name(&options, "rdi", 8);
    let rsi = reg_by_name(&options, "rsi", 8);
    let rdx = reg_by_name(&options, "rdx", 8);

    let f = func(vec![vec![
        op(
            PcodeOpcode::Copy,
            Some(rdi.clone()),
            vec![Varnode::constant(1, 8)],
        ),
        op(
            PcodeOpcode::Copy,
            Some(rdx.clone()),
            vec![Varnode::constant(3, 8)],
        ),
        op(PcodeOpcode::Call, None, vec![call_target_const(0x6000)]),
        op(
            PcodeOpcode::Copy,
            Some(unique_vn(0x10, 8)),
            vec![rax.clone()],
        ),
        op(
            PcodeOpcode::Copy,
            Some(unique_vn(0x20, 8)),
            vec![rsi.clone()],
        ),
        op(PcodeOpcode::Return, None, vec![]),
    ]]);
    let (successors, predecessors) = cfg(&f);
    let mut type_ctx = PreviewTypeContext::default();
    type_ctx
        .call_targets
        .insert(0x6000, "special_callee".to_string());
    type_ctx.call_prototype_summaries.insert(
        "special_callee".to_string(),
        NirCallPrototypeSummary {
            locked_exact_arity: Some(2),
            returns_void: true,
            ..NirCallPrototypeSummary::default()
        },
    );
    type_ctx.call_effect_summaries.insert(
        "special_callee".to_string(),
        NirCallEffectSummary {
            reads_memory: Some(false),
            writes_memory: Some(false),
            may_call_unknown: Some(false),
            may_exit: Some(true),
            modified_argument_register_slots: Some(vec![0]),
            source: Some(CallEffectSummarySource::GhidraNoReturnData),
            ..NirCallEffectSummary::default()
        },
    );

    let (ssa, _) = build_scalar_ssa_with_call_effects(
        &f,
        &successors,
        &predecessors,
        &options,
        Some(&type_ctx),
    );
    validate_scalar_ssa_with_call_effects(
        &f,
        &successors,
        &predecessors,
        &ssa,
        &options,
        Some(&type_ctx),
    )
    .expect("summary-guided call SSA validates");

    let call_site = SsaOpSite { block: 0, op: 2 };
    let effect = &ssa.call_effects[&call_site];
    assert!(
        effect.return_outputs.is_empty(),
        "void callee has no return_outputs"
    );
    assert!(effect.noreturn);
    assert_eq!(effect.memory_effect, SsaMemoryEffect::None);
    // Locked arity 2 forces rdi and rsi, and excludes observed rdx.
    let arg_offsets: Vec<u64> = effect
        .argument_inputs
        .iter()
        .map(|pieces| ssa.values[pieces[0].value.0 as usize].storage.offset)
        .collect();
    assert_eq!(arg_offsets, vec![rdi.offset, rsi.offset]);
    // Void callee still clobbers rax.
    let clobber_offsets: BTreeSet<u64> = effect
        .clobber_outputs
        .iter()
        .map(|id| ssa.values[id.0 as usize].storage.offset)
        .collect();
    assert!(clobber_offsets.contains(&rax.offset), "rax still clobbered");
    // IPRA modified slot [0] leaves slot 1 (`rsi`) preserved across the call.
    assert!(
        !clobber_offsets.contains(&rsi.offset),
        "rsi preserved by IPRA"
    );
    assert!(
        clobber_offsets.contains(&rdi.offset),
        "rdi modified by IPRA"
    );
}

#[test]
fn irreducible_two_entry_cycle_with_call_places_phis_on_both_entries() {
    let options = abi_options(CallingConvention::SystemVAmd64, "ELF");
    let rax = reg_by_name(&options, "rax", 8);
    let rcx = reg_by_name(&options, "rcx", 8);
    let rbx = reg_by_name(&options, "rbx", 8);
    let cond = reg(0x400);

    // 0 -> {1, 2}, 1 <-> 2, 1 -> 3, 2 -> 3
    let f = func(vec![
        vec![
            op(
                PcodeOpcode::Copy,
                Some(rax.clone()),
                vec![Varnode::constant(1, 8)],
            ),
            op(
                PcodeOpcode::Copy,
                Some(rcx.clone()),
                vec![Varnode::constant(2, 8)],
            ),
            op(
                PcodeOpcode::Copy,
                Some(rbx.clone()),
                vec![Varnode::constant(3, 8)],
            ),
            op(PcodeOpcode::CBranch, None, vec![target(2), cond.clone()]),
        ],
        vec![
            op(PcodeOpcode::Call, None, vec![call_target_const(0x7000)]),
            op(PcodeOpcode::CBranch, None, vec![target(3), cond.clone()]),
        ],
        vec![
            op(
                PcodeOpcode::IntAdd,
                Some(rax.clone()),
                vec![rax.clone(), rbx.clone()],
            ),
            op(PcodeOpcode::CBranch, None, vec![target(1), cond]),
        ],
        vec![
            op(
                PcodeOpcode::Copy,
                Some(unique_vn(0x10, 8)),
                vec![rax.clone()],
            ),
            op(
                PcodeOpcode::Copy,
                Some(unique_vn(0x20, 8)),
                vec![rcx.clone()],
            ),
            op(
                PcodeOpcode::Copy,
                Some(unique_vn(0x30, 8)),
                vec![rbx.clone()],
            ),
            op(PcodeOpcode::Return, None, vec![]),
        ],
    ]);
    let (successors, predecessors) = cfg(&f);
    assert_eq!(successors, vec![vec![1, 2], vec![2, 3], vec![1, 3], vec![]]);
    let (ssa, _) =
        build_scalar_ssa_with_call_effects(&f, &successors, &predecessors, &options, None);
    validate_scalar_ssa_report_with_config(
        &f,
        &successors,
        &predecessors,
        &ssa,
        &options,
        None,
        &SsaBuildConfig::with_call_effects(),
        "nb03_irreducible_call",
        1,
    )
    .expect("irreducible cycle with call passes SCALAR_SSA_STAGE");

    for entry in [1u32, 2u32] {
        let phis = ssa.phis.get(&entry).expect("both cycle entries need phis");
        assert!(phis.iter().any(|phi| phi.storage.offset == rax.offset));
        assert!(phis.iter().any(|phi| phi.storage.offset == rcx.offset));
        assert!(
            !phis.iter().any(|phi| phi.storage.offset == rbx.offset),
            "callee-saved rbx must not acquire cycle phis"
        );
    }
    let pre_rbx = ssa.operation_outputs[&SsaOpSite { block: 0, op: 2 }][0].value;
    let exit_rbx = ssa.operation_inputs[&SsaUseSite {
        block: 3,
        op: 2,
        input: 0,
    }][0]
        .value;
    assert_eq!(exit_rbx, pre_rbx);
    for (pred, succ) in [(0u32, 1u32), (2, 1), (0, 2), (1, 2)] {
        assert!(
            ssa.out_of_ssa_copies.iter().any(|c| c.predecessor == pred
                && c.successor == succ
                && c.storage.offset == rcx.offset),
            "missing out-of-SSA copy on edge {pred}->{succ} for rcx"
        );
    }
}

#[test]
fn multi_entry_roots_cover_disconnected_landing_pad_and_root_self_loop() {
    let options = abi_options(CallingConvention::SystemVAmd64, "ELF");
    let rax = reg_by_name(&options, "rax", 8);
    let cond = reg(0x400);

    // 0 -> 1 -> 3, disconnected root 2 -> 3 (with self-loop 2 -> 2).
    let f = func(vec![
        vec![op(PcodeOpcode::Branch, None, vec![target(1)])],
        vec![
            op(
                PcodeOpcode::Copy,
                Some(rax.clone()),
                vec![Varnode::constant(10, 8)],
            ),
            op(PcodeOpcode::Branch, None, vec![target(3)]),
        ],
        vec![
            op(
                PcodeOpcode::Copy,
                Some(rax.clone()),
                vec![Varnode::constant(20, 8)],
            ),
            op(PcodeOpcode::CBranch, None, vec![target(2), cond]),
        ],
        vec![
            op(
                PcodeOpcode::Copy,
                Some(unique_vn(0x10, 8)),
                vec![rax.clone()],
            ),
            op(PcodeOpcode::Return, None, vec![]),
        ],
    ]);
    let (successors, predecessors) = cfg(&f);
    assert_eq!(successors, vec![vec![1], vec![3], vec![2, 3], vec![]]);
    let config = SsaBuildConfig::with_call_effects().with_extra_roots([2]);
    let (ssa, idom) =
        build_scalar_ssa_with_config(&f, &successors, &predecessors, &options, None, &config);
    assert_eq!(idom, vec![None, Some(0), None, None]);
    validate_scalar_ssa_report_with_config(
        &f,
        &successors,
        &predecessors,
        &ssa,
        &options,
        None,
        &config,
        "nb03_multi_entry",
        1,
    )
    .expect("multi-entry SSA passes SCALAR_SSA_STAGE");

    let pad_phi = ssa.phis[&2]
        .iter()
        .find(|phi| phi.storage.offset == rax.offset)
        .expect("self-looping extra root needs phi");
    assert_eq!(
        pad_phi
            .operands
            .iter()
            .map(|o| o.predecessor)
            .collect::<Vec<_>>(),
        vec![2, SSA_ENTRY_PREDECESSOR]
    );
    let join_phi = ssa.phis[&3]
        .iter()
        .find(|phi| phi.storage.offset == rax.offset)
        .expect("join block 3 merges normal path and landing pad");
    assert_eq!(
        join_phi
            .operands
            .iter()
            .map(|o| o.predecessor)
            .collect::<Vec<_>>(),
        vec![1, 2]
    );
}

#[test]
fn call_effects_validator_rejects_corrupted_args_clobbers_legacy_and_reads() {
    let options = abi_options(CallingConvention::SystemVAmd64, "ELF");
    let rax = reg_by_name(&options, "rax", 8);
    let rdi = reg_by_name(&options, "rdi", 8);
    let rcx = reg_by_name(&options, "rcx", 8);
    let cond = reg(0x400);

    // 0 -> {1, 2}, 1 -> 3, 2 -> 3 with call in block 1 and sibling def of rdi in block 2.
    let f = func(vec![
        vec![
            op(
                PcodeOpcode::Copy,
                Some(rax.clone()),
                vec![Varnode::constant(1, 8)],
            ),
            op(
                PcodeOpcode::Copy,
                Some(rdi.clone()),
                vec![Varnode::constant(2, 8)],
            ),
            op(
                PcodeOpcode::Copy,
                Some(rcx.clone()),
                vec![Varnode::constant(3, 8)],
            ),
            op(PcodeOpcode::CBranch, None, vec![target(2), cond]),
        ],
        vec![
            op(PcodeOpcode::Call, None, vec![call_target_const(0x8000)]),
            op(
                PcodeOpcode::Copy,
                Some(unique_vn(0x10, 8)),
                vec![rax.clone()],
            ),
            op(PcodeOpcode::Branch, None, vec![target(3)]),
        ],
        vec![op(
            PcodeOpcode::Copy,
            Some(rdi.clone()),
            vec![Varnode::constant(99, 8)],
        )],
        vec![op(PcodeOpcode::Return, None, vec![])],
    ]);
    let (successors, predecessors) = cfg(&f);
    let (ssa, _) =
        build_scalar_ssa_with_call_effects(&f, &successors, &predecessors, &options, None);
    let call_site = SsaOpSite { block: 1, op: 0 };

    // 1. Non-dominating call argument (rdi defined in sibling block 2).
    let mut bad_arg = ssa.clone();
    let sibling_rdi = bad_arg.operation_outputs[&SsaOpSite { block: 2, op: 0 }][0].value;
    bad_arg
        .call_effects
        .get_mut(&call_site)
        .unwrap()
        .argument_inputs[0][0]
        .value = sibling_rdi;
    assert!(matches!(
        validate_scalar_ssa_with_call_effects(
            &f,
            &successors,
            &predecessors,
            &bad_arg,
            &options,
            None,
        ),
        Err(ScalarSsaValidationError::NonDominatingCallArgument { site, argument: 0, value })
            if site == call_site && value == sibling_rdi
    ));

    // 2. Dropped clobber output.
    let mut dropped_clobber = ssa.clone();
    dropped_clobber
        .call_effects
        .get_mut(&call_site)
        .unwrap()
        .clobber_outputs
        .pop();
    assert!(matches!(
        validate_scalar_ssa_with_call_effects(
            &f,
            &successors,
            &predecessors,
            &dropped_clobber,
            &options,
            None,
        ),
        Err(ScalarSsaValidationError::CallClobberMismatch { site }) if site == call_site
    ));

    // 3. Call-effects SSA passed to legacy validator.
    assert!(matches!(
        validate_scalar_ssa_with_context(&f, &successors, &predecessors, &ssa, &options, None),
        Err(ScalarSsaValidationError::CallEffectsMismatch)
    ));

    // 4. Post-call read corrupted to reference pre-call value.
    let mut stale_read = ssa;
    let pre_rax = stale_read.operation_outputs[&SsaOpSite { block: 0, op: 0 }][0].value;
    stale_read
        .operation_inputs
        .get_mut(&SsaUseSite {
            block: 1,
            op: 1,
            input: 0,
        })
        .unwrap()[0]
        .value = pre_rax;
    let err = validate_scalar_ssa_with_call_effects(
        &f,
        &successors,
        &predecessors,
        &stale_read,
        &options,
        None,
    );
    assert!(
        err.is_err(),
        "corrupting post-call read to pre-call value must fail validation"
    );
}

#[test]
fn variadic_fixed_arity_forces_unobserved_leading_argument_in_call_effects() {
    use fission_midend_core::ir::NirCallPrototypeSummary;
    let options = abi_options(CallingConvention::SystemVAmd64, "ELF");
    let call_site = SsaOpSite { block: 0, op: 0 };
    let f = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Call,
                    address: 0x1000,
                    output: None,
                    inputs: vec![Varnode {
                        space_id: 3,
                        offset: 0x2000,
                        size: 8,
                        is_constant: false,
                        constant_val: 0,
                    }],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x1005,
                    output: None,
                    inputs: vec![],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let mut ctx = PreviewTypeContext::default();
    ctx.call_target_refs.insert(
        0x2000,
        CallTargetRef {
            address: Some(0x2000),
            symbol: "variadic_fn".to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 100,
        },
    );
    ctx.call_prototype_summaries.insert(
        "variadic_fn".to_string(),
        NirCallPrototypeSummary {
            variadic_fixed_arity: Some(3),
            min_arity: 3,
            max_arity: 3,
            ..NirCallPrototypeSummary::default()
        },
    );
    let successors = vec![vec![]];
    let predecessors = vec![vec![]];
    let config = SsaBuildConfig::with_call_effects();
    let (ssa, _) = build_scalar_ssa_with_config(
        &f,
        &successors,
        &predecessors,
        &options,
        Some(&ctx),
        &config,
    );
    let effect = ssa
        .call_effects
        .get(&call_site)
        .expect("call effect must exist");
    assert_eq!(
        effect.argument_inputs.len(),
        3,
        "variadic_fixed_arity=3 must force 3 unobserved leading args: {effect:?}"
    );
}

#[test]
fn unknown_userop_preserves_abi_registers_with_readwrite_memory_barrier() {
    let mut options = abi_options(CallingConvention::SystemVAmd64, "ELF");
    options.userops.insert(42, "custom_hw_op".to_string());
    let rdi = reg_by_name(&options, "rdi", 8);
    let rax = reg_by_name(&options, "rax", 8);
    let r10 = reg_by_name(&options, "r10", 8);
    let dst = unique_vn(0x40, 8);

    let f = func(vec![vec![
        op(
            PcodeOpcode::Copy,
            Some(rdi.clone()),
            vec![Varnode::constant(11, 8)],
        ),
        op(
            PcodeOpcode::Copy,
            Some(rax.clone()),
            vec![Varnode::constant(22, 8)],
        ),
        op(
            PcodeOpcode::Copy,
            Some(r10.clone()),
            vec![Varnode::constant(33, 8)],
        ),
        op(PcodeOpcode::CallOther, None, vec![Varnode::constant(42, 4)]),
        op(
            PcodeOpcode::CallOther,
            Some(dst),
            vec![Varnode::constant(42, 4)],
        ),
        op(
            PcodeOpcode::Copy,
            Some(unique_vn(0x50, 8)),
            vec![rdi.clone()],
        ),
        op(
            PcodeOpcode::Copy,
            Some(unique_vn(0x60, 8)),
            vec![rax.clone()],
        ),
        op(
            PcodeOpcode::Copy,
            Some(unique_vn(0x70, 8)),
            vec![r10.clone()],
        ),
        op(PcodeOpcode::Return, None, vec![]),
    ]]);
    let (successors, predecessors) = cfg(&f);
    let (ssa, _) = build_scalar_ssa_with_config(
        &f,
        &successors,
        &predecessors,
        &options,
        None,
        &SsaBuildConfig::with_call_effects(),
    );

    let rdi_def = ssa.operation_outputs[&SsaOpSite { block: 0, op: 0 }][0].value;
    let rax_def = ssa.operation_outputs[&SsaOpSite { block: 0, op: 1 }][0].value;
    let r10_def = ssa.operation_outputs[&SsaOpSite { block: 0, op: 2 }][0].value;

    for op_idx in [3u32, 4u32] {
        let effect = ssa
            .call_effects
            .get(&SsaOpSite {
                block: 0,
                op: op_idx,
            })
            .expect("UnknownUserop call effect must exist");
        assert_eq!(
            effect.kind,
            SsaCallKind::UnknownUserop {
                userop: Some("custom_hw_op".to_string())
            }
        );
        assert!(effect.argument_inputs.is_empty(), "{effect:?}");
        assert!(effect.return_outputs.is_empty(), "{effect:?}");
        assert!(effect.clobber_outputs.is_empty(), "{effect:?}");
        assert_eq!(effect.memory_effect, SsaMemoryEffect::ReadWrite);
    }

    assert_eq!(
        ssa.operation_inputs[&SsaUseSite {
            block: 0,
            op: 5,
            input: 0
        }][0]
            .value,
        rdi_def
    );
    assert_eq!(
        ssa.operation_inputs[&SsaUseSite {
            block: 0,
            op: 6,
            input: 0
        }][0]
            .value,
        rax_def
    );
    assert_eq!(
        ssa.operation_inputs[&SsaUseSite {
            block: 0,
            op: 7,
            input: 0
        }][0]
            .value,
        r10_def
    );
}

#[test]
fn unnamed_direct_call_honors_sub_hex_void_result_fact() {
    let options = abi_options(CallingConvention::SystemVAmd64, "ELF");
    let rax = reg_by_name(&options, "rax", 8);
    let f = func(vec![vec![
        op(PcodeOpcode::Call, None, vec![call_target_const(0x2000)]),
        op(PcodeOpcode::Copy, Some(unique_vn(0x10, 8)), vec![rax]),
        op(PcodeOpcode::Return, None, vec![]),
    ]]);
    let (successors, predecessors) = cfg(&f);
    let call_site = SsaOpSite { block: 0, op: 0 };

    // Positive: `call_result_is_source_value["sub_2000"] = false` drops return_outputs
    // while keeping `effect.target == None` and still clobbering the return register.
    let mut void_ctx = PreviewTypeContext::default();
    void_ctx
        .call_result_is_source_value
        .insert("sub_2000".to_string(), false);
    let (void_ssa, _) = build_scalar_ssa_with_config(
        &f,
        &successors,
        &predecessors,
        &options,
        Some(&void_ctx),
        &SsaBuildConfig::with_call_effects(),
    );
    let void_effect = &void_ssa.call_effects[&call_site];
    assert_eq!(void_effect.target, None);
    assert!(
        void_effect.return_outputs.is_empty(),
        "void sub_2000 must have no return_outputs: {void_effect:?}"
    );
    assert!(
        void_effect
            .clobber_outputs
            .iter()
            .any(|&vid| void_ssa.value(vid).is_some_and(|v| v.storage.offset == 0)),
        "void sub_2000 must still clobber rax: {void_effect:?}"
    );

    // Negative control: without the void fact, return_outputs stays populated.
    let (default_ssa, _) = build_scalar_ssa_with_config(
        &f,
        &successors,
        &predecessors,
        &options,
        None,
        &SsaBuildConfig::with_call_effects(),
    );
    let default_effect = &default_ssa.call_effects[&call_site];
    assert_eq!(default_effect.target, None);
    assert!(
        !default_effect.return_outputs.is_empty(),
        "non-void unnamed direct call must retain return_outputs: {default_effect:?}"
    );
}
