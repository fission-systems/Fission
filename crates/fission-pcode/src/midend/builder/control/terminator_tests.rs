use crate::midend::ir::{MlilPreviewOptions, NirType, StructuringEngineKind};
use crate::midend::support::{CallingConvention, RUST_SLEIGH_REGISTER_SPACE_ID};
use crate::midend::{PreviewBuilder, render_mlil_preview};
use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr};
use fission_pcode_ir::space::UNIQUE_SPACE_ID;

use super::{
    InferredJumpTableTargets, branchind_decode_modes, extract_selector_upper_bound_from_cond,
    merge_inferred_branchind_targets,
};

fn preview_options_with_cspec(mut options: MlilPreviewOptions) -> MlilPreviewOptions {
    crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
    options
}

fn test_binary(op: PreHirBinaryOp, lhs: PreHirExpr, rhs: PreHirExpr, ty: NirType) -> PreHirExpr {
    PreHirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty,
    }
}

#[test]
fn branchind_decode_modes_include_image_base_relative_for_absolute_tables() {
    let modes = branchind_decode_modes(
        false,
        0x1400_5000,
        None,
        0x1400_0000,
        &[(0x1400_0000, 0x1401_0000)],
    );
    assert!(modes.contains(&("absolute", false, None)));
    assert!(modes.contains(&("relative_table_base", true, Some(0x1400_5000))));
    assert!(modes.contains(&("section_base_relative", true, Some(0x1400_0000))));
    assert!(modes.contains(&("image_base_relative", true, Some(0x1400_0000))));
}

#[test]
fn branchind_decode_modes_keep_relative_tables_target_based() {
    let modes = branchind_decode_modes(
        true,
        0x1400_5000,
        Some(0x1400_7000),
        0x1400_0000,
        &[(0x1400_0000, 0x1401_0000)],
    );
    assert_eq!(
        modes,
        vec![("relative_target_base", true, Some(0x1400_7000))]
    );
}

#[test]
fn merge_inferred_branchind_targets_preserves_case_map_with_successors() {
    let mut targets = vec![0x2000];
    let mut recovered_case_map = None;
    let mut recovered_selector_cardinality = None;
    merge_inferred_branchind_targets(
        &mut targets,
        InferredJumpTableTargets {
            unique_targets: vec![0x2000, 0x3000, 0x4000],
            recovered_cases: vec![(0, 0x2000), (1, 0x3000), (2, 0x4000), (3, 0x3000)],
            selector_cardinality: 4,
            decode_mode: "absolute",
        },
        &mut recovered_case_map,
        &mut recovered_selector_cardinality,
    );

    assert_eq!(targets, vec![0x2000, 0x3000, 0x4000]);
    assert_eq!(recovered_selector_cardinality, Some(4));
    assert_eq!(
        recovered_case_map,
        Some(vec![(0, 0x2000), (1, 0x3000), (2, 0x4000), (3, 0x3000)])
    );
}

#[test]
fn selector_upper_bound_keeps_false_arm_hi_equality_case() {
    let selector = PreHirExpr::Var("sel".to_string());
    let three = PreHirExpr::Const(3, NirType::Unknown);
    let zero = PreHirExpr::Const(0, NirType::Unknown);
    let cond = test_binary(
        PreHirBinaryOp::LogicalAnd,
        test_binary(
            PreHirBinaryOp::Le,
            three.clone(),
            selector.clone(),
            NirType::Bool,
        ),
        test_binary(
            PreHirBinaryOp::Ne,
            test_binary(
                PreHirBinaryOp::Sub,
                selector.clone(),
                three,
                NirType::Unknown,
            ),
            zero,
            NirType::Bool,
        ),
        NirType::Bool,
    );

    assert_eq!(
        extract_selector_upper_bound_from_cond(
            &cond,
            &|expr| super::strip_casts(expr) == selector,
            false
        ),
        Some(3)
    );
}

#[test]
fn x64_cbranch_condition_recovers_cmp_jnz_from_fresh_zero_flag() {
    let esi = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 48,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let ecx = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 8,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let cmp_lhs = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x100,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let cmp_diff = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x108,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let zf = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 518,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let branch_cond = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x110,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let pcode = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1, 2],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1000,
                        output: Some(cmp_lhs.clone()),
                        inputs: vec![esi.clone()],
                        asm_mnemonic: Some("cmp".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::IntSub,
                        address: 0x1000,
                        output: Some(cmp_diff.clone()),
                        inputs: vec![cmp_lhs, ecx.clone()],
                        asm_mnemonic: Some("cmp".to_string()),
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::IntEqual,
                        address: 0x1000,
                        output: Some(zf.clone()),
                        inputs: vec![cmp_diff, Varnode::constant(0, 4)],
                        asm_mnemonic: Some("cmp".to_string()),
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::BoolNegate,
                        address: 0x1002,
                        output: Some(branch_cond.clone()),
                        inputs: vec![zf],
                        asm_mnemonic: Some("jnz".to_string()),
                    },
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x1002,
                        output: None,
                        inputs: vec![Varnode::constant(0x2000, 8), branch_cond],
                        asm_mnemonic: Some("jnz".to_string()),
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1004,
                successors: Vec::new(),
                ops: Vec::new(),
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x2000,
                successors: Vec::new(),
                ops: Vec::new(),
            },
        ],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "PE".to_string(),
        image_base: 0x1000,
        sections: vec![(0x1000, 0x3000)],
        region_linearize_structuring: false,
        force_linear_structuring: false,
        conservative_irreducible_fallback: false,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        global_names: Default::default(),
        global_sizes: Default::default(),
        relocation_names: Default::default(),
        calling_convention: CallingConvention::WindowsX64,
        ..Default::default()
    });
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let (_, cond) = builder
        .lower_cbranch_condition_for_block(0)
        .expect("lower x64 cbranch condition");

    assert_eq!(
        cond,
        test_binary(
            PreHirBinaryOp::Ne,
            PreHirExpr::Cast {
                ty: NirType::Int {
                    bits: 32,
                    signed: false
                },
                expr: Box::new(PreHirExpr::Var("rsi".to_string())),
            },
            PreHirExpr::Var("param_1".to_string()),
            NirType::Bool
        )
    );
}

#[test]
fn x64_test_branch_preserves_register_copy_snapshot() {
    let rax = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let rbx = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 24,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let test_value = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0xe0500,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let zf = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 518,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let pcode = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1, 2],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1000,
                        output: Some(rbx.clone()),
                        inputs: vec![rax.clone()],
                        asm_mnemonic: Some("mov".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::IntAnd,
                        address: 0x1002,
                        output: Some(test_value.clone()),
                        inputs: vec![rbx.clone(), rbx.clone()],
                        asm_mnemonic: Some("test".to_string()),
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::IntEqual,
                        address: 0x1002,
                        output: Some(zf.clone()),
                        inputs: vec![test_value, Varnode::constant(0, 8)],
                        asm_mnemonic: Some("test".to_string()),
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x1002,
                        output: None,
                        inputs: vec![Varnode::constant(0x2000, 8), zf],
                        asm_mnemonic: Some("je".to_string()),
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1004,
                successors: Vec::new(),
                ops: Vec::new(),
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x2000,
                successors: Vec::new(),
                ops: Vec::new(),
            },
        ],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "PE".to_string(),
        image_base: 0x1000,
        sections: vec![(0x1000, 0x3000)],
        region_linearize_structuring: false,
        force_linear_structuring: false,
        conservative_irreducible_fallback: false,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        global_names: Default::default(),
        global_sizes: Default::default(),
        relocation_names: Default::default(),
        calling_convention: CallingConvention::WindowsX64,
        ..Default::default()
    });
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let (_, cond) = builder
        .lower_cbranch_condition_for_block(0)
        .expect("lower test cbranch condition");

    assert_eq!(
        cond,
        test_binary(
            PreHirBinaryOp::Eq,
            PreHirExpr::Var("rbx".to_string()),
            PreHirExpr::Const(0, NirType::Unknown),
            NirType::Bool,
        )
    );
}

#[test]
fn destructive_cmp_branch_tests_result_against_zero() {
    let rsi = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 48,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let rcx = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 8,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let rax = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let zf = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 518,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let branch_cond = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x110,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let pcode = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1, 2],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1000,
                        output: Some(rax.clone()),
                        inputs: vec![rsi],
                        asm_mnemonic: Some("mov".to_string()),
                    },
                    // x86-style two-address SUB: the comparison's first input
                    // and arithmetic result occupy the same register.
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::IntSub,
                        address: 0x1002,
                        output: Some(rax.clone()),
                        inputs: vec![rax.clone(), rcx.clone()],
                        asm_mnemonic: Some("sub".to_string()),
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::IntEqual,
                        address: 0x1002,
                        output: Some(zf.clone()),
                        inputs: vec![rax, Varnode::constant(0, 8)],
                        asm_mnemonic: Some("sub".to_string()),
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::BoolNegate,
                        address: 0x1004,
                        output: Some(branch_cond.clone()),
                        inputs: vec![zf],
                        asm_mnemonic: Some("jnz".to_string()),
                    },
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x1004,
                        output: None,
                        inputs: vec![Varnode::constant(0x2000, 8), branch_cond],
                        asm_mnemonic: Some("jnz".to_string()),
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1006,
                successors: Vec::new(),
                ops: Vec::new(),
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x2000,
                successors: Vec::new(),
                ops: Vec::new(),
            },
        ],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "PE".to_string(),
        image_base: 0x1000,
        sections: vec![(0x1000, 0x3000)],
        region_linearize_structuring: false,
        force_linear_structuring: false,
        conservative_irreducible_fallback: false,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        global_names: Default::default(),
        global_sizes: Default::default(),
        relocation_names: Default::default(),
        calling_convention: CallingConvention::WindowsX64,
        ..Default::default()
    });
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let (_, cond) = builder
        .lower_cbranch_condition_for_block(0)
        .expect("lower destructive compare branch condition");

    assert_eq!(
        cond,
        test_binary(
            PreHirBinaryOp::Ne,
            test_binary(
                PreHirBinaryOp::Sub,
                PreHirExpr::Var("rsi".to_string()),
                PreHirExpr::Var("param_1".to_string()),
                NirType::Int {
                    bits: 64,
                    signed: true,
                },
            ),
            PreHirExpr::Const(
                0,
                NirType::Int {
                    bits: 64,
                    signed: true,
                },
            ),
            NirType::Bool,
        )
    );
}

#[test]
fn return_recovery_keeps_return_register_before_side_effect_store() {
    let w0 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x4000,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let x8 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x4040,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let lr = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x40f0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let constant = |value, size| Varnode::constant(value, size);
    let pcode = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1000,
                    output: Some(w0.clone()),
                    inputs: vec![constant(7, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Store,
                    address: 0x1004,
                    output: None,
                    inputs: vec![constant(0, 4), x8, w0],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x1008,
                    output: None,
                    inputs: vec![lr],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "ELF64".to_string(),
        image_base: 0,
        sections: vec![(0x1000, 0x2000)],
        region_linearize_structuring: false,
        force_linear_structuring: false,
        conservative_irreducible_fallback: false,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        global_names: Default::default(),
        global_sizes: Default::default(),
        relocation_names: Default::default(),
        calling_convention: CallingConvention::AArch64,
        ..Default::default()
    });
    let code =
        render_mlil_preview(&pcode, "store_then_return", 0x1000, &options).expect("preview render");

    assert!(
        code.lines()
            .any(|line| line.contains(" = 7;") && !line.contains("return")),
        "{code}"
    );
    assert!(code.contains("return 7;"), "{code}");
}

#[test]
fn x64_return_recovery_uses_eax_source_for_zero_extended_rax() {
    let eax = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x00,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let rax = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x00,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let pcode = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1400_1000,
            successors: Vec::new(),
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1400_1000,
                    output: Some(eax.clone()),
                    inputs: vec![Varnode::constant(7, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntZExt,
                    address: 0x1400_1001,
                    output: Some(rax),
                    inputs: vec![eax],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x1400_1002,
                    output: None,
                    inputs: vec![Varnode::constant(0, 8)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "PE".to_string(),
        image_base: 0x1400_0000,
        sections: vec![(0x1400_1000, 0x1400_2000)],
        region_linearize_structuring: false,
        force_linear_structuring: false,
        conservative_irreducible_fallback: false,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        global_names: Default::default(),
        global_sizes: Default::default(),
        relocation_names: Default::default(),
        calling_convention: CallingConvention::WindowsX64,
        ..Default::default()
    });
    let code = render_mlil_preview(&pcode, "narrow_return", 0x1400_1000, &options)
        .expect("preview render");

    assert!(code.contains("return 7;"), "{code}");
    assert!(!code.contains("unsigned long long narrow_return"), "{code}");
}

#[test]
fn x86_32_return_recovery_uses_stack_local_loaded_into_eax() {
    let ebp = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 20,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let eax = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let init_addr = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x200,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let return_addr = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x204,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let loaded = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x208,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let pcode = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x1000,
                        output: Some(init_addr.clone()),
                        inputs: vec![ebp.clone(), Varnode::constant(-4, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x1001,
                        output: None,
                        inputs: vec![Varnode::constant(3, 4), init_addr, Varnode::constant(7, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Branch,
                        address: 0x1002,
                        output: None,
                        inputs: vec![Varnode::constant(0x1010, 4)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1010,
                successors: Vec::new(),
                ops: vec![
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x1010,
                        output: Some(return_addr.clone()),
                        inputs: vec![ebp, Varnode::constant(-4, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::Load,
                        address: 0x1011,
                        output: Some(loaded.clone()),
                        inputs: vec![Varnode::constant(3, 4), return_addr],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 5,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1012,
                        output: Some(eax),
                        inputs: vec![loaded],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 6,
                        opcode: PcodeOpcode::Return,
                        address: 0x1013,
                        output: None,
                        inputs: vec![Varnode::constant(0, 4)],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: false,
        is_big_endian: false,
        pointer_size: 4,
        format: "PE32".to_string(),
        image_base: 0x1000,
        sections: vec![(0x1000, 0x2000)],
        region_linearize_structuring: false,
        force_linear_structuring: false,
        conservative_irreducible_fallback: false,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        global_names: Default::default(),
        global_sizes: Default::default(),
        relocation_names: Default::default(),
        calling_convention: CallingConvention::X86_32,
        ..Default::default()
    });

    let code = render_mlil_preview(&pcode, "stack_local_return", 0x1000, &options)
        .expect("preview render");

    assert!(
        code.contains("return local_4;") || code.contains("return 7;"),
        "{code}"
    );
    assert!(!code.contains("return local_0;"), "{code}");
}

/// x86-32 diamond like `signum`: arms set EAX to constants, shared RET block has
/// epilogue noise (not a pure return join). Must still recover arm values.
#[test]
fn x86_32_diamond_return_join_recovers_eax_despite_epilogue() {
    let eax = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let ebp = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 20,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let cond = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x300,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let junk = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x284,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let pcode = PcodeFunction {
        blocks: vec![
            // entry: if cond -> arm1 else arm0
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1, 2],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x1000,
                    output: None,
                    inputs: vec![Varnode::constant(0x1010, 4), cond],
                    asm_mnemonic: None,
                }],
            },
            // arm1: EAX = 1; goto join
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1010,
                successors: vec![3],
                ops: vec![
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1010,
                        output: Some(eax.clone()),
                        inputs: vec![Varnode::constant(1, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Branch,
                        address: 0x1011,
                        output: None,
                        inputs: vec![Varnode::constant(0x1030, 4)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // arm0: EAX = 0; goto join
            PcodeBasicBlock {
                index: 2,
                start_address: 0x1020,
                successors: vec![3],
                ops: vec![
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1020,
                        output: Some(eax.clone()),
                        inputs: vec![Varnode::constant(0, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::Branch,
                        address: 0x1021,
                        output: None,
                        inputs: vec![Varnode::constant(0x1030, 4)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // join: epilogue noise + RET with wrong return target (like pop/ret SLEIGH)
            PcodeBasicBlock {
                index: 3,
                start_address: 0x1030,
                successors: Vec::new(),
                ops: vec![
                    PcodeOp {
                        seq_num: 5,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1030,
                        output: Some(ebp),
                        inputs: vec![Varnode::constant(0, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 6,
                        opcode: PcodeOpcode::Return,
                        address: 0x1031,
                        output: None,
                        inputs: vec![junk],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: false,
        is_big_endian: false,
        pointer_size: 4,
        format: "PE32".to_string(),
        image_base: 0x1000,
        sections: vec![(0x1000, 0x2000)],
        region_linearize_structuring: false,
        force_linear_structuring: false,
        conservative_irreducible_fallback: false,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        global_names: Default::default(),
        global_sizes: Default::default(),
        relocation_names: Default::default(),
        calling_convention: CallingConvention::X86_32,
        ..Default::default()
    });

    let code = crate::midend::render_mechanical_preview(&pcode, "diamond_ret", 0x1000, &options)
        .expect("render");
    assert!(
        code.contains("return 1") || code.contains("return 0"),
        "expected diamond arms to recover EAX constants, got:\n{code}"
    );
    // Must not collapse to empty body with bare register return only.
    let body_lines: Vec<_> = code
        .lines()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with("int ") && t != "{" && t != "}"
        })
        .collect();
    assert!(
        body_lines.len() > 1 || code.contains("?"),
        "expected non-trivial body (if/select), got:\n{code}"
    );
}

/// saturating_add-like: EAX holds the sum on the fallthrough arm and may be
/// overwritten on the overflow arm; shared epilogue RET must still emit a
/// non-empty `return` of the live primary return register.
#[test]
fn x86_32_epilogue_join_live_eax_when_pred_values_differ() {
    let eax = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let ebp = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 20,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let cond = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x300,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let junk = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x284,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let pcode = PcodeFunction {
        blocks: vec![
            // entry: EAX = 42; if cond -> overflow arm else fallthrough join
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1, 2],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1000,
                        output: Some(eax.clone()),
                        inputs: vec![Varnode::constant(42, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x1001,
                        output: None,
                        inputs: vec![Varnode::constant(0x1010, 4), cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            // overflow arm: EAX = INT_MIN; goto join
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1010,
                successors: vec![2],
                ops: vec![
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1010,
                        output: Some(eax.clone()),
                        inputs: vec![Varnode::constant(i64::from(i32::MIN), 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::Branch,
                        address: 0x1011,
                        output: None,
                        inputs: vec![Varnode::constant(0x1020, 4)],
                        asm_mnemonic: None,
                    },
                ],
            },
            // join: epilogue + RET (stack return address junk, not EAX)
            PcodeBasicBlock {
                index: 2,
                start_address: 0x1020,
                successors: Vec::new(),
                ops: vec![
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1020,
                        output: Some(ebp),
                        inputs: vec![Varnode::constant(0, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 5,
                        opcode: PcodeOpcode::Return,
                        address: 0x1021,
                        output: None,
                        inputs: vec![junk],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: false,
        is_big_endian: false,
        pointer_size: 4,
        format: "PE32".to_string(),
        image_base: 0x1000,
        sections: vec![(0x1000, 0x2000)],
        region_linearize_structuring: false,
        force_linear_structuring: false,
        conservative_irreducible_fallback: false,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        global_names: Default::default(),
        global_sizes: Default::default(),
        relocation_names: Default::default(),
        calling_convention: CallingConvention::X86_32,
        ..Default::default()
    });

    let code = crate::midend::render_mechanical_preview(&pcode, "sat_add_ret", 0x1000, &options)
        .expect("render");
    // Must not emit bare `return;` — live primary return must appear.
    assert!(
        !code.contains("return;")
            || code.contains("return ") && !code.lines().any(|l| l.trim() == "return;"),
        "empty return without value:\n{code}"
    );
    assert!(
        code.contains("return 42")
            || code.contains("return -2147483648")
            || code.contains("return 0x80000000")
            || code.contains("return eax")
            || code.contains("return uVar")
            || code.contains("return iVar"),
        "expected live EAX return, got:\n{code}"
    );
}

/// x64 saturating_add cmovl class (materialize owner): SLEIGH freezes the sum
/// with `IntZExt rax ← eax` *before* a same-block CBranch/cmov body rewrites
/// EAX to INT_MIN. The cmov body must assign the ABI surface `rax`, not a dead
/// temp, so epilogue `return rax` sees the underflow arm.
#[test]
fn x64_eax_int_min_arm_shares_rax_return_surface() {
    use crate::midend::PreviewBuilder;
    use crate::midend::cspec::test_maps::apply_preview_cspec;
    use fission_midend_prehir::PreHirStmt;

    let eax4 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let rax8 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let of = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x20b,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let sf = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x207,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let ne = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x25a00,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let neg = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x7b700,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let int_min_tmp = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x7b600,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    // Same-block shape from control_flow gcc -O2 saturating_add block_3:
    //   zext rax←eax; mov imm; of!=sf; cbranch skip; eax = INT_MIN
    let pcode = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1400015ef,
            successors: vec![1],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1400015ef,
                    output: Some(eax4.clone()),
                    inputs: vec![Varnode::constant(42, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntZExt,
                    address: 0x1400015f6,
                    output: Some(rax8.clone()),
                    inputs: vec![eax4.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1400015f6,
                    output: Some(int_min_tmp.clone()),
                    inputs: vec![Varnode::constant(i64::from(i32::MIN), 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::IntNotEqual,
                    address: 0x1400015f6,
                    output: Some(ne.clone()),
                    inputs: vec![of, sf],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::BoolNegate,
                    address: 0x1400015f6,
                    output: Some(neg.clone()),
                    inputs: vec![ne],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 5,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x1400015f6,
                    output: None,
                    inputs: vec![
                        Varnode {
                            space_id: 3,
                            offset: 0x1400015f9,
                            size: 8,
                            is_constant: false,
                            constant_val: 0,
                        },
                        neg,
                    ],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 6,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1400015f6,
                    output: Some(eax4),
                    inputs: vec![int_min_tmp],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let mut options = MlilPreviewOptions {
        pe_x64_only: true,
        is_64bit: true,
        pointer_size: 8,
        format: "PE".to_string(),
        image_base: 0x1400_0000,
        sections: vec![(0x1400_1000, 0x1400_2000)],
        calling_convention: CallingConvention::WindowsX64,
        ..Default::default()
    };
    apply_preview_cspec(&mut options);

    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let stmts = builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("lower cmov block");
    let dump = format!("{stmts:?}");
    eprintln!("x64_eax_intmin_materialize:\n{dump}");
    assert!(
        stmts.iter().any(|s| matches!(s, PreHirStmt::If { .. })),
        "cmov body must be guarded by if, got {dump}"
    );
    let has_int_min =
        dump.contains("2147483648") || dump.contains("-2147483648") || dump.contains("80000000");
    assert!(
        has_int_min,
        "INT_MIN constant must appear in cmov body: {dump}"
    );
    // Must bind to the ABI surface, not an anonymous temp (xVar/uVar).
    assert!(
        dump.contains("Var(\"rax\")")
            && (dump.contains("2147483648") || dump.contains("-2147483648")),
        "INT_MIN must assign to rax (not a dead temp): {dump}"
    );
}

#[test]
fn arm32_return_target_register_uses_r0_value_not_lr_target() {
    let lr = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x58,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let masked_lr = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x100,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let pcode = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Branch,
                    address: 0x1000,
                    output: None,
                    inputs: vec![Varnode::constant(0x1004, 8)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1004,
                successors: Vec::new(),
                ops: vec![
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::IntAnd,
                        address: 0x1004,
                        output: Some(masked_lr.clone()),
                        inputs: vec![lr, Varnode::constant(0xffff_fffe, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Return,
                        address: 0x1008,
                        output: None,
                        inputs: vec![masked_lr],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: false,
        is_big_endian: false,
        pointer_size: 4,
        format: "ELF32".to_string(),
        image_base: 0,
        sections: vec![(0x1000, 0x2000)],
        region_linearize_structuring: false,
        force_linear_structuring: false,
        conservative_irreducible_fallback: false,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        global_names: Default::default(),
        global_sizes: Default::default(),
        relocation_names: Default::default(),
        calling_convention: CallingConvention::Arm32,
        ..Default::default()
    });
    let code = render_mlil_preview(&pcode, "return_r0", 0x1000, &options).expect("preview render");

    assert!(code.contains("return param_1;"), "{code}");
    assert!(!code.contains("return lr"), "{code}");
}

fn arm32_pair_return_fixture(r0_value: i64, r1_value: i64) -> PcodeFunction {
    let r0 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x20,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let r1 = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x24,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let lr = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x58,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x2000,
            successors: Vec::new(),
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x2000,
                    output: Some(r0),
                    inputs: vec![Varnode::constant(r0_value, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x2004,
                    output: Some(r1),
                    inputs: vec![Varnode::constant(r1_value, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x2008,
                    output: None,
                    inputs: vec![lr],
                    asm_mnemonic: None,
                },
            ],
        }],
    }
}

fn arm32_pair_return_options(is_big_endian: bool) -> MlilPreviewOptions {
    preview_options_with_cspec(MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: false,
        is_big_endian,
        pointer_size: 4,
        format: "ELF32".to_string(),
        image_base: 0,
        sections: vec![(0x2000, 0x3000)],
        region_linearize_structuring: false,
        force_linear_structuring: false,
        conservative_irreducible_fallback: false,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        global_names: Default::default(),
        global_sizes: Default::default(),
        relocation_names: Default::default(),
        calling_convention: CallingConvention::Arm32,
        ..Default::default()
    })
}

#[test]
fn arm32_little_endian_pair_return_composes_r1_high_r0_low() {
    let pcode = arm32_pair_return_fixture(0x5566_7788, 0x1122_3344);
    let options = arm32_pair_return_options(false);

    let code = render_mlil_preview(&pcode, "u64_le", 0x2000, &options).expect("preview render");

    assert!(code.contains("return 1234605616436508552;"), "{code}");
}

#[test]
fn arm32_big_endian_pair_return_composes_r0_high_r1_low() {
    let pcode = arm32_pair_return_fixture(0x1122_3344, 0x5566_7788);
    let options = arm32_pair_return_options(true);

    let code = render_mlil_preview(&pcode, "u64_be", 0x2000, &options).expect("preview render");

    assert!(code.contains("return 1234605616436508552;"), "{code}");
}

/// A shared x64 return block can copy a non-primary register into RAX. The
/// edge-specific return recovery must inspect that copy itself; skipping the
/// current primary-return definition makes the recovery fall back to a
/// dominance lookup and lose the predecessor's value.
#[test]
fn x64_return_join_copy_uses_edge_source_register() {
    let rdx = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x10,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let rax = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x00,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let constant = |value, size| Varnode::constant(value, size);
    let pcode = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![2],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1000,
                        output: Some(rdx.clone()),
                        inputs: vec![constant(1, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0x1004,
                        output: None,
                        inputs: vec![constant(0x3000, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x2000,
                successors: vec![2],
                ops: vec![
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Copy,
                        address: 0x2000,
                        output: Some(rdx.clone()),
                        inputs: vec![constant(2, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::Branch,
                        address: 0x2004,
                        output: None,
                        inputs: vec![constant(0x3000, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x3000,
                successors: Vec::new(),
                ops: vec![
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::Copy,
                        address: 0x3000,
                        output: Some(rax),
                        inputs: vec![rdx],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 5,
                        opcode: PcodeOpcode::Return,
                        address: 0x3004,
                        output: None,
                        inputs: vec![constant(0, 8), constant(0, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        pe_x64_only: true,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "PE64".to_string(),
        image_base: 0x1000,
        sections: vec![(0x1000, 0x4000)],
        calling_convention: CallingConvention::WindowsX64,
        ..Default::default()
    });
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let expr = builder
        .lower_return_join_expr_for_predecessor(1, 2)
        .expect("return join recovery");
    assert_eq!(
        expr,
        Some(PreHirExpr::Const(
            2,
            NirType::Int {
                bits: 64,
                signed: false
            }
        ))
    );

    let exit_effects = [
        ("call", PcodeOpcode::Call, None, vec![constant(0x3800, 8)]),
        (
            "store",
            PcodeOpcode::Store,
            None,
            vec![constant(3, 8), constant(0x3810, 8), constant(9, 8)],
        ),
        (
            "direct global write",
            PcodeOpcode::Copy,
            Some(Varnode {
                space_id: UNIQUE_SPACE_ID,
                offset: 0x3810,
                size: 8,
                is_constant: false,
                constant_val: 0,
            }),
            vec![constant(9, 8)],
        ),
    ];
    for (name, opcode, output, inputs) in exit_effects {
        let mut effectful_pcode = pcode.clone();
        effectful_pcode.blocks[2].ops.insert(
            0,
            PcodeOp {
                seq_num: 0,
                opcode,
                address: 0x3000,
                output,
                inputs,
                asm_mnemonic: None,
            },
        );
        let mut builder = PreviewBuilder::new(&effectful_pcode, &options, None);
        assert_eq!(
            builder
                .lower_return_join_expr_for_predecessor(1, 2)
                .expect("return join recovery"),
            None,
            "must execute the {name} in the return block"
        );
    }
}

/// Match-path early RET after a loop-carried primary return register update:
/// RET p-code input is the return *address* (stack), not EAX. The index lives
/// in EAX from a predecessor block. Must not emit bare `return;`.
#[test]
fn x64_stack_target_ret_recovers_live_primary_return_from_pred_def() {
    let rax = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x00,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let eax = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x00,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let rsp = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x20,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let ret_addr = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x900,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let constant = |value, size| Varnode::constant(value, size);
    // Block 0: EAX = 7; fallthrough to block 1
    // Block 1: load ret addr from [RSP]; RETURN ret_addr  (stack-target RET)
    let pcode = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1400_1000,
                successors: vec![0x1400_1010],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1400_1000,
                        output: Some(eax.clone()),
                        inputs: vec![constant(7, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0x1400_1004,
                        output: None,
                        inputs: vec![constant(0x1400_1010, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1400_1010,
                successors: Vec::new(),
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Load,
                        address: 0x1400_1010,
                        output: Some(ret_addr.clone()),
                        inputs: vec![constant(0, 8), rsp],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Return,
                        address: 0x1400_1014,
                        output: None,
                        inputs: vec![ret_addr],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        pe_x64_only: true,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "PE64".to_string(),
        image_base: 0x1400_0000,
        sections: vec![(0x1400_1000, 0x1400_2000)],
        region_linearize_structuring: false,
        force_linear_structuring: false,
        conservative_irreducible_fallback: false,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        global_names: Default::default(),
        global_sizes: Default::default(),
        relocation_names: Default::default(),
        calling_convention: CallingConvention::WindowsX64,
        ..Default::default()
    });
    let code = render_mlil_preview(&pcode, "found_index_ret", 0x1400_1000, &options)
        .expect("preview render");
    assert!(
        code.contains("return 7;") || code.contains("return eax;") || code.contains("return rax;"),
        "expected value-bearing return, got:\n{code}"
    );
    assert!(
        !code.lines().any(|line| line.trim() == "return;"),
        "bare return must not appear when primary return reg is live:\n{code}"
    );
    let _ = rax; // silence if unused under some recovery paths
}

/// A natural loop can have both a direct value-bearing edge to a shared RET
/// and a sibling exit that assigns a sentinel first. The direct edge must not
/// be collapsed to `break` and then inherit the sentinel return.
#[test]
fn x64_loop_direct_epilogue_return_exit_keeps_predecessor_value() {
    let eax = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let rsp = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x20,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let ret_addr = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x990,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let match_cond = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x400,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let continue_cond = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x401,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let constant = |value, size| Varnode::constant(value, size);
    let pcode = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1400_1000,
                successors: vec![1, 3],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1400_1000,
                        output: Some(eax.clone()),
                        inputs: vec![constant(7, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x1400_1004,
                        output: None,
                        inputs: vec![constant(0x1400_1030, 8), match_cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1400_1010,
                successors: vec![0, 2],
                ops: vec![PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x1400_1010,
                    output: None,
                    inputs: vec![constant(0x1400_1000, 8), continue_cond],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x1400_1020,
                successors: vec![3],
                ops: vec![
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::Copy,
                        address: 0x1400_1020,
                        output: Some(eax),
                        inputs: vec![constant(-1, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::Branch,
                        address: 0x1400_1024,
                        output: None,
                        inputs: vec![constant(0x1400_1030, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x1400_1030,
                successors: Vec::new(),
                ops: vec![
                    PcodeOp {
                        seq_num: 5,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x1400_1030,
                        output: Some(rsp.clone()),
                        inputs: vec![rsp.clone(), constant(8, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 6,
                        opcode: PcodeOpcode::Load,
                        address: 0x1400_1034,
                        output: Some(ret_addr.clone()),
                        inputs: vec![constant(0, 8), rsp],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 7,
                        opcode: PcodeOpcode::Return,
                        address: 0x1400_1038,
                        output: None,
                        inputs: vec![ret_addr],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "ELF64".to_string(),
        image_base: 0x1400_0000,
        sections: vec![(0x1400_1000, 0x1400_2000)],
        region_linearize_structuring: false,
        force_linear_structuring: false,
        conservative_irreducible_fallback: false,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        global_names: Default::default(),
        global_sizes: Default::default(),
        relocation_names: Default::default(),
        calling_convention: CallingConvention::SystemVAmd64,
        ..Default::default()
    });

    let code =
        render_mlil_preview(&pcode, "loop_search", 0x1400_1000, &options).expect("preview render");
    assert!(
        code.contains("return 7;"),
        "direct return value lost:\n{code}"
    );
    assert!(
        code.contains("return 4294967295;")
            || code.contains("return -1;")
            || code.contains("return 0xffffffff;"),
        "sentinel exit lost:\n{code}"
    );
}

fn bound_probe_options() -> MlilPreviewOptions {
    preview_options_with_cspec(MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "PE".to_string(),
        image_base: 0x1000,
        sections: vec![(0x1000, 0x3000)],
        region_linearize_structuring: false,
        force_linear_structuring: false,
        conservative_irreducible_fallback: false,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        global_names: Default::default(),
        global_sizes: Default::default(),
        relocation_names: Default::default(),
        calling_convention: CallingConvention::WindowsX64,
        ..Default::default()
    })
}

fn bound_probe_function() -> PcodeFunction {
    let reg = |offset: u64| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let unique = Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset: 0x100,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let konst = |value: u64| Varnode {
        space_id: 0,
        offset: value,
        size: 4,
        is_constant: true,
        constant_val: value as i64,
    };
    PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![2, 1],
                ops: vec![
                    // `if (5 < sel) goto default`
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntLess,
                        address: 0x1000,
                        output: Some(unique.clone()),
                        inputs: vec![konst(5), reg(0x38)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x1002,
                        output: None,
                        inputs: vec![konst(0x1020), unique],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1010,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::BranchInd,
                    address: 0x1010,
                    output: None,
                    inputs: vec![reg(0x38)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x1020,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x1020,
                    output: None,
                    inputs: vec![konst(0)],
                    asm_mnemonic: None,
                }],
            },
        ],
    }
}

/// The guard in front of a dispatch bounds its selector.
#[test]
fn a_dispatch_is_bounded_by_the_guard_in_front_of_it() {
    let pcode = bound_probe_function();
    let options = bound_probe_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let selector_vn = pcode.blocks[1].ops[0].inputs[0].clone();
    let mut visiting = Default::default();
    let selector = builder
        .lower_wrapped_varnode(&selector_vn, &mut visiting)
        .expect("selector");
    let bound = builder.infer_branchind_selector_upper_bound(1, &selector, Some(&selector_vn), 0);
    assert_eq!(bound, Some(5));
}

/// Bounding a dispatch lowers its predecessors' terminators, which can lead
/// back to the dispatch (a state machine whose cases jump to it); the
/// re-entry has no bound of its own instead of recursing without end.
#[test]
fn a_dispatch_already_being_bounded_gets_no_bound_on_re_entry() {
    let pcode = bound_probe_function();
    let options = bound_probe_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let selector_vn = pcode.blocks[1].ops[0].inputs[0].clone();
    let mut visiting = Default::default();
    let selector = builder
        .lower_wrapped_varnode(&selector_vn, &mut visiting)
        .expect("selector");
    builder.branchind_bound_probes.insert(1);
    let bound = builder.infer_branchind_selector_upper_bound(1, &selector, Some(&selector_vn), 0);
    assert_eq!(bound, None);
    // The probe that was already running is not ours to clear.
    assert!(builder.branchind_bound_probes.contains(&1));
}

#[test]
fn selector_upper_bound_requires_both_sides_on_disjunction_edges() {
    let sel = PreHirExpr::Var("sel".to_string());
    let other = PreHirExpr::Var("other".to_string());
    let five = PreHirExpr::Const(5, NirType::Unknown);
    let eight = PreHirExpr::Const(8, NirType::Unknown);
    let one = PreHirExpr::Const(1, NirType::Unknown);
    let sel_le_5 = test_binary(PreHirBinaryOp::Le, sel.clone(), five, NirType::Bool);
    let sel_le_8 = test_binary(PreHirBinaryOp::Le, sel.clone(), eight, NirType::Bool);
    let unbounded = test_binary(PreHirBinaryOp::Eq, other, one, NirType::Bool);
    let is_sel = |expr: &PreHirExpr| super::strip_casts(expr) == sel;

    // `!(sel <= 5 && other == 1)` is `!sel_le_5 || other != 1`: false arm of `&&`
    // with one unbounded arm yields no upper bound.
    let and_cond = test_binary(
        PreHirBinaryOp::LogicalAnd,
        sel_le_5.clone(),
        unbounded.clone(),
        NirType::Bool,
    );
    assert_eq!(
        extract_selector_upper_bound_from_cond(&and_cond, &is_sel, false),
        None
    );

    // `(sel <= 5 || other == 1)` true arm has no bound when `other == 1` can hold.
    let or_unbounded = test_binary(
        PreHirBinaryOp::LogicalOr,
        sel_le_5.clone(),
        unbounded,
        NirType::Bool,
    );
    assert_eq!(
        extract_selector_upper_bound_from_cond(&or_unbounded, &is_sel, true),
        None
    );

    // `(sel <= 5 || sel <= 8)` true arm is bounded by max(5, 8) = 8.
    let or_both = test_binary(PreHirBinaryOp::LogicalOr, sel_le_5, sel_le_8, NirType::Bool);
    assert_eq!(
        extract_selector_upper_bound_from_cond(&or_both, &is_sel, true),
        Some(8)
    );
}

#[test]
fn branchind_upper_bound_combines_all_predecessors_with_max_and_rejects_unbounded() {
    let reg = |offset| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let uniq = |offset| Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let konst = |value: u64| Varnode {
        space_id: 0,
        offset: value,
        size: 4,
        is_constant: true,
        constant_val: value as i64,
    };

    // Pred 0: if (3 < sel) goto default (0x1040) else goto dispatch (0x1030) -> sel <= 3
    // Pred 1: if (7 < sel) goto default (0x1040) else goto dispatch (0x1030) -> sel <= 7
    let two_bounded = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![3, 2],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntLess,
                        address: 0x1000,
                        output: Some(uniq(0x10)),
                        inputs: vec![konst(3), reg(0x38)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x1002,
                        output: None,
                        inputs: vec![konst(0x1040), uniq(0x10)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1010,
                successors: vec![3, 2],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntLess,
                        address: 0x1010,
                        output: Some(uniq(0x20)),
                        inputs: vec![konst(7), reg(0x38)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x1012,
                        output: None,
                        inputs: vec![konst(0x1040), uniq(0x20)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x1030,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::BranchInd,
                    address: 0x1030,
                    output: None,
                    inputs: vec![reg(0x38)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x1040,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x1040,
                    output: None,
                    inputs: vec![konst(0)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };
    let options = bound_probe_options();
    let mut builder = PreviewBuilder::new(&two_bounded, &options, None);
    let selector_vn = two_bounded.blocks[2].ops[0].inputs[0].clone();
    let mut visiting = Default::default();
    let selector = builder
        .lower_wrapped_varnode(&selector_vn, &mut visiting)
        .expect("selector");
    assert_eq!(
        builder.infer_branchind_selector_upper_bound(2, &selector, Some(&selector_vn), 0),
        Some(7)
    );

    // Replace pred 1 with an unbounded goto to dispatch -> combined bound must be None.
    let mut one_unbounded = two_bounded;
    one_unbounded.blocks[1].successors = vec![2];
    one_unbounded.blocks[1].ops = vec![PcodeOp {
        seq_num: 0,
        opcode: PcodeOpcode::Branch,
        address: 0x1010,
        output: None,
        inputs: vec![konst(0x1030)],
        asm_mnemonic: None,
    }];
    let mut builder = PreviewBuilder::new(&one_unbounded, &options, None);
    let selector_vn = one_unbounded.blocks[2].ops[0].inputs[0].clone();
    let mut visiting = Default::default();
    let selector = builder
        .lower_wrapped_varnode(&selector_vn, &mut visiting)
        .expect("selector");
    assert_eq!(
        builder.infer_branchind_selector_upper_bound(2, &selector, Some(&selector_vn), 0),
        None
    );
}

#[test]
fn predicate_family_respects_bool_negate_and_distinguishes_lower_bound() {
    let reg = |offset| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let uniq = |offset| Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let konst = |value: u64| Varnode {
        space_id: 0,
        offset: value,
        size: 4,
        is_constant: true,
        constant_val: value as i64,
    };
    let family = (RUST_SLEIGH_REGISTER_SPACE_ID, 0x38);
    let options = bound_probe_options();

    // `5 < sel`: true arm is lower-bounded (no upper bound), false arm is `sel <= 5`.
    let lower_cmp = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntLess,
                    address: 0x1000,
                    output: Some(uniq(0x10)),
                    inputs: vec![konst(5), reg(0x38)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x1002,
                    output: None,
                    inputs: vec![konst(0x1010), uniq(0x10)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let builder = PreviewBuilder::new(&lower_cmp, &options, None);
    assert_eq!(
        builder.extract_selector_upper_bound_from_predicate_family(0, family, true),
        None
    );
    assert_eq!(
        builder.extract_selector_upper_bound_from_predicate_family(0, family, false),
        Some(5)
    );

    // `BoolNegate(IntLess(sel, 5))` (`sel >= 5`): true arm has no upper bound, false has `sel < 5` -> 4.
    let negated_cmp = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntLess,
                    address: 0x1000,
                    output: Some(uniq(0x10)),
                    inputs: vec![reg(0x38), konst(5)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::BoolNegate,
                    address: 0x1001,
                    output: Some(uniq(0x11)),
                    inputs: vec![uniq(0x10)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x1002,
                    output: None,
                    inputs: vec![konst(0x1010), uniq(0x11)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let builder = PreviewBuilder::new(&negated_cmp, &options, None);
    assert_eq!(
        builder.extract_selector_upper_bound_from_predicate_family(0, family, true),
        None
    );
    assert_eq!(
        builder.extract_selector_upper_bound_from_predicate_family(0, family, false),
        Some(4)
    );
}

/// Flag registers written by SLEIGH's x86 `sub`.
struct SubFlags {
    cf: Varnode,
    zf: Varnode,
    sf: Varnode,
    of: Varnode,
}

/// `mov rax, rdi; mov [g], rax; sub rax, 3; j<cc> 0x2000` (x86 two-address
/// SUB), where `branch_ops` computes the jump condition from the flags.
///
/// The jump tests the flags of `rax - 3`, which describe the value *before*
/// the subtraction. The pre-value is stored and the difference is returned,
/// so both are live and the builder gives the register one variable that the
/// subtraction updates in place. The branch is printed after that update.
fn destructive_sub_flag_branch_pcode(
    branch_ops: impl FnOnce(&SubFlags) -> Vec<(PcodeOpcode, Option<Varnode>, Vec<Varnode>)>,
) -> PcodeFunction {
    let reg = |offset, size| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let rax = reg(0x0, 8);
    let rdi = reg(0x38, 8);
    let flags = SubFlags {
        cf: reg(0x200, 1),
        zf: reg(0x206, 1),
        sf: reg(0x207, 1),
        of: reg(0x20b, 1),
    };
    let three = Varnode::constant(3, 8);
    let zero = Varnode::constant(0, 8);
    let op = |seq_num, opcode, address, output: Option<Varnode>, inputs: Vec<Varnode>| PcodeOp {
        seq_num,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let g = vec![
        Varnode::constant(3, 4),
        Varnode::constant(0x5000, 8),
        rax.clone(),
    ];
    let mut entry = vec![
        op(0, PcodeOpcode::Copy, 0x1000, Some(rax.clone()), vec![rdi]),
        op(1, PcodeOpcode::Store, 0x1003, None, g),
        // SLEIGH `sub rax, 3`: borrow and overflow from the inputs, then the
        // subtraction over its first input, then sign and zero of the result.
        op(
            2,
            PcodeOpcode::IntLess,
            0x100b,
            Some(flags.cf.clone()),
            vec![rax.clone(), three.clone()],
        ),
        op(
            3,
            PcodeOpcode::IntSBorrow,
            0x100b,
            Some(flags.of.clone()),
            vec![rax.clone(), three.clone()],
        ),
        op(
            4,
            PcodeOpcode::IntSub,
            0x100b,
            Some(rax.clone()),
            vec![rax.clone(), three],
        ),
        op(
            5,
            PcodeOpcode::IntSLess,
            0x100b,
            Some(flags.sf.clone()),
            vec![rax.clone(), zero.clone()],
        ),
        op(
            6,
            PcodeOpcode::IntEqual,
            0x100b,
            Some(flags.zf.clone()),
            vec![rax.clone(), zero],
        ),
    ];
    for (opcode, output, inputs) in branch_ops(&flags) {
        let seq_num = entry.len() as u32;
        entry.push(op(seq_num, opcode, 0x100f, output, inputs));
    }
    PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![1, 2],
                ops: entry,
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1011,
                successors: Vec::new(),
                ops: vec![op(
                    0,
                    PcodeOpcode::Return,
                    0x1011,
                    None,
                    vec![Varnode::constant(0, 8)],
                )],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x2000,
                successors: Vec::new(),
                ops: vec![
                    op(
                        0,
                        PcodeOpcode::Copy,
                        0x2000,
                        Some(rax),
                        vec![Varnode::constant(-1, 8)],
                    ),
                    op(
                        1,
                        PcodeOpcode::Return,
                        0x2007,
                        None,
                        vec![Varnode::constant(0, 8)],
                    ),
                ],
            },
        ],
    }
}

fn branch_temp(offset: u64) -> Varnode {
    Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset,
        size: 1,
        is_constant: false,
        constant_val: 0,
    }
}

fn render_destructive_sub_flag_branch(pcode: &PcodeFunction) -> String {
    let options = preview_options_with_cspec(MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "ELF".to_string(),
        image_base: 0,
        sections: vec![(0x1000, 0x6000)],
        region_linearize_structuring: false,
        force_linear_structuring: false,
        conservative_irreducible_fallback: false,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        global_names: Default::default(),
        global_sizes: Default::default(),
        relocation_names: Default::default(),
        calling_convention: CallingConvention::SystemVAmd64,
        ..Default::default()
    });
    render_mlil_preview(pcode, "destructive_sub_branch", 0x1000, &options).expect("preview render")
}

#[test]
fn unsigned_above_branch_after_destructive_sub_reads_the_input() {
    // `ja`: !(CF || ZF)
    let pcode = destructive_sub_flag_branch_pcode(|flags| {
        let (or, not) = (branch_temp(0x100), branch_temp(0x110));
        vec![
            (
                PcodeOpcode::BoolOr,
                Some(or.clone()),
                vec![flags.cf.clone(), flags.zf.clone()],
            ),
            (PcodeOpcode::BoolNegate, Some(not.clone()), vec![or]),
            (
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(0x2000, 8), not],
            ),
        ]
    });
    let code = render_destructive_sub_flag_branch(&pcode);
    // Taken (to `-1`) when the input is above 3: the fall-through compares
    // the input, recovered as `difference + 3`, not the difference.
    assert!(
        code.contains("if ((unsigned long long)(xVar0 + 3) <= 3)"),
        "{code}"
    );
}

#[test]
fn unsigned_below_branch_after_destructive_sub_reads_the_input() {
    // `jb`: CF
    let pcode = destructive_sub_flag_branch_pcode(|flags| {
        vec![(
            PcodeOpcode::CBranch,
            None,
            vec![Varnode::constant(0x2000, 8), flags.cf.clone()],
        )]
    });
    let code = render_destructive_sub_flag_branch(&pcode);
    assert!(
        code.contains("if ((unsigned long long)(xVar0 + 3) >= 3)"),
        "{code}"
    );
}

#[test]
fn signed_greater_branch_after_destructive_sub_reads_the_input() {
    // `jg`: !ZF && SF == OF
    let pcode = destructive_sub_flag_branch_pcode(|flags| {
        let (nz, same, and) = (branch_temp(0x100), branch_temp(0x110), branch_temp(0x120));
        vec![
            (
                PcodeOpcode::BoolNegate,
                Some(nz.clone()),
                vec![flags.zf.clone()],
            ),
            (
                PcodeOpcode::IntEqual,
                Some(same.clone()),
                vec![flags.of.clone(), flags.sf.clone()],
            ),
            (PcodeOpcode::BoolAnd, Some(and.clone()), vec![nz, same]),
            (
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(0x2000, 8), and],
            ),
        ]
    });
    let code = render_destructive_sub_flag_branch(&pcode);
    assert!(code.contains("if (xVar0 + 3 <= 3)"), "{code}");
}

/// `while (n-- > 0)` at -O0: the loop header copies the stack slot `n` into
/// EAX, stores `eax - 1` back to the slot, and tests EAX (`test eax, eax; jg`).
/// Structuring asks for a block's terminator before it lowers the block's
/// statements, so the condition used to be rebuilt from the definition's
/// source -- the slot -- after the store had already overwritten it, and the
/// loop tested the decremented value.
fn post_decrement_loop() -> (PcodeFunction, MlilPreviewOptions) {
    post_decrement_loop_storing(-0x14, false)
}

/// The same loop, but the decrement is written back as `store_size_wide`
/// (a qword when true) at `rbp + store_disp`, which may only overlap the
/// 4-byte slot the header reads at `rbp - 0x14`.
fn post_decrement_loop_storing(
    store_disp: i64,
    store_wide: bool,
) -> (PcodeFunction, MlilPreviewOptions) {
    let reg = |offset: u64, size: u32| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let unique = |offset: u64, size: u32| Varnode {
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let (rax, eax, edx, rbp, rsp) = (
        reg(0, 8),
        reg(0, 4),
        reg(0x10, 4),
        reg(0x28, 8),
        reg(0x20, 8),
    );
    let (zf, sf, of) = (reg(518, 1), reg(519, 1), reg(523, 1));
    let slot_addr = |offset| unique(offset, 8);
    let ram = Varnode::constant(3, 8);
    let mut seq = 0;
    let mut next = |opcode, address: u64, output: Option<Varnode>, inputs: Vec<Varnode>| {
        seq += 1;
        PcodeOp {
            seq_num: seq,
            opcode,
            address,
            output,
            inputs,
            asm_mnemonic: None,
        }
    };
    let entry = PcodeBasicBlock {
        index: 0,
        start_address: 0x1000,
        successors: vec![2],
        ops: vec![
            next(
                PcodeOpcode::Copy,
                0x1000,
                Some(rbp.clone()),
                vec![rsp.clone()],
            ),
            next(
                PcodeOpcode::IntAdd,
                0x1001,
                Some(slot_addr(0x100)),
                vec![rbp.clone(), Varnode::constant(-0x14, 8)],
            ),
            next(
                PcodeOpcode::Store,
                0x1002,
                None,
                vec![ram.clone(), slot_addr(0x100), reg(0x38, 4)],
            ),
            next(
                PcodeOpcode::Branch,
                0x1003,
                None,
                vec![Varnode::constant(0x1020, 8)],
            ),
        ],
    };
    let header = PcodeBasicBlock {
        index: 2,
        start_address: 0x1020,
        successors: vec![1, 3],
        ops: vec![
            next(
                PcodeOpcode::IntAdd,
                0x1020,
                Some(slot_addr(0x200)),
                vec![rbp.clone(), Varnode::constant(-0x14, 8)],
            ),
            next(
                PcodeOpcode::Load,
                0x1020,
                Some(eax.clone()),
                vec![ram.clone(), slot_addr(0x200)],
            ),
            next(PcodeOpcode::IntZExt, 0x1020, Some(rax), vec![eax.clone()]),
            next(
                PcodeOpcode::IntAdd,
                0x1023,
                Some(edx.clone()),
                vec![eax.clone(), Varnode::constant(-1, 4)],
            ),
            next(
                PcodeOpcode::IntAdd,
                0x1026,
                Some(slot_addr(0x210)),
                vec![rbp.clone(), Varnode::constant(store_disp, 8)],
            ),
            next(
                PcodeOpcode::Store,
                0x1026,
                None,
                vec![
                    ram.clone(),
                    slot_addr(0x210),
                    if store_wide { reg(0x10, 8) } else { edx },
                ],
            ),
            next(
                PcodeOpcode::IntAnd,
                0x1029,
                Some(unique(0x220, 4)),
                vec![eax.clone(), eax],
            ),
            next(
                PcodeOpcode::IntSLess,
                0x1029,
                Some(sf.clone()),
                vec![unique(0x220, 4), Varnode::constant(0, 4)],
            ),
            next(
                PcodeOpcode::IntEqual,
                0x1029,
                Some(zf.clone()),
                vec![unique(0x220, 4), Varnode::constant(0, 4)],
            ),
            next(
                PcodeOpcode::Copy,
                0x1029,
                Some(of.clone()),
                vec![Varnode::constant(0, 1)],
            ),
            next(
                PcodeOpcode::BoolNegate,
                0x102b,
                Some(unique(0x230, 1)),
                vec![zf],
            ),
            next(
                PcodeOpcode::IntEqual,
                0x102b,
                Some(unique(0x240, 1)),
                vec![of, sf],
            ),
            next(
                PcodeOpcode::BoolAnd,
                0x102b,
                Some(unique(0x250, 1)),
                vec![unique(0x230, 1), unique(0x240, 1)],
            ),
            next(
                PcodeOpcode::CBranch,
                0x102b,
                None,
                vec![Varnode::constant(0x1010, 8), unique(0x250, 1)],
            ),
        ],
    };
    let body = PcodeBasicBlock {
        index: 1,
        start_address: 0x1010,
        successors: vec![2],
        ops: vec![
            next(
                PcodeOpcode::IntAdd,
                0x1010,
                Some(slot_addr(0x300)),
                vec![rbp.clone(), Varnode::constant(-0x8, 8)],
            ),
            next(
                PcodeOpcode::Store,
                0x1010,
                None,
                vec![ram.clone(), slot_addr(0x300), Varnode::constant(1, 4)],
            ),
        ],
    };
    let exit = PcodeBasicBlock {
        index: 3,
        start_address: 0x1030,
        successors: Vec::new(),
        ops: vec![next(
            PcodeOpcode::Return,
            0x1030,
            None,
            vec![Varnode::constant(0, 8)],
        )],
    };
    let pcode = PcodeFunction {
        blocks: vec![entry, body, header, exit],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "ELF".to_string(),
        image_base: 0,
        sections: vec![(0x1000, 0x6000)],
        region_linearize_structuring: false,
        force_linear_structuring: false,
        conservative_irreducible_fallback: false,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        global_names: Default::default(),
        global_sizes: Default::default(),
        relocation_names: Default::default(),
        calling_convention: CallingConvention::SystemVAmd64,
        ..Default::default()
    });
    (pcode, options)
}

#[test]
fn a_terminator_lowered_before_its_block_tests_the_value_the_machine_tested() {
    let (pcode, options) = post_decrement_loop();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    let terminator = builder.lower_block_terminator(2).expect("lower terminator");
    let header_stmts = builder
        .lower_block_stmts(&pcode.blocks[2])
        .expect("lower header statements");
    let fission_midend_structuring::LoweredTerminator::Cond { cond, .. } = terminator else {
        panic!("expected a conditional terminator, got {terminator:?}");
    };
    // The slot is the variable the store writes; the test must not read it.
    let slot = header_stmts
        .iter()
        .find_map(|stmt| match stmt {
            fission_midend_prehir::PreHirStmt::Assign {
                lhs: fission_midend_prehir::PreHirLValue::Var(name),
                ..
            } if name.starts_with("local_") => Some(name.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no store to the stack slot in {header_stmts:?}"));
    assert!(
        !format!("{cond:?}").contains(&format!("Var({slot:?})")),
        "the loop test reads `{slot}` after the block overwrote it: {cond:?}\n{header_stmts:?}"
    );
}

/// The same loop end to end: the condition of the printed loop reads the copy
/// of `n` taken before the decrement.
#[test]
fn a_post_decrement_loop_prints_the_test_of_the_value_before_the_decrement() {
    let (pcode, options) = post_decrement_loop();
    let code = render_mlil_preview(&pcode, "post_decrement", 0x1000, &options).expect("render");
    let copy = code
        .lines()
        .position(|line| line.contains("= local_"))
        .unwrap_or_else(|| panic!("no copy of the slot before the decrement:\n{code}"));
    let lines: Vec<&str> = code.lines().collect();
    let snapshot = lines[copy].split('=').next().unwrap().trim().to_string();
    assert!(
        code.contains(&format!("{snapshot} <= 0")) || code.contains(&format!("0 < {snapshot}")),
        "the loop must test `{snapshot}`, the value read before the store:\n{code}"
    );
}

/// When the statements cannot be lowered first (here: the block is already
/// being retried by an enclosing call), a condition that reads storage its
/// block rewrote is not returned as it was lowered, and it does not fail the
/// function either: the branch keeps its targets and tests a value printed as
/// unrecovered. Nothing stale is cached while the retry is in progress.
#[test]
fn a_terminator_that_cannot_be_retried_keeps_its_branch_and_loses_its_value() {
    let (pcode, options) = post_decrement_loop();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder.terminator_retry_blocks.insert(2);

    let terminator = builder
        .lower_block_terminator(2)
        .expect("a stale terminator still produces a branch");
    let fission_midend_structuring::LoweredTerminator::Cond {
        cond, true_target, ..
    } = terminator
    else {
        panic!("expected a conditional terminator, got {terminator:?}");
    };
    assert_eq!(true_target, 0x1010);
    assert!(
        matches!(
            &cond,
            PreHirExpr::Call { target, .. }
                if target == fission_midend_core::labels::UNRECOVERED_ARGUMENT
        ),
        "the stale condition must be printed as unrecovered: {cond:?}"
    );
    assert!(builder.terminator_cache.get(&2).is_none());
    assert!(builder.lower_cbranch_condition_for_block(2).is_none());
}

/// The same block with its statements already lowered: the terminator is read
/// after them and tests the copy taken before the decrement, not the
/// placeholder.
#[test]
fn a_terminator_after_its_cached_statements_still_produces_the_real_condition() {
    let (pcode, options) = post_decrement_loop();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder
        .lower_block_stmts(&pcode.blocks[2])
        .expect("lower statements");
    let terminator = builder.lower_block_terminator(2).expect("lower terminator");
    let fission_midend_structuring::LoweredTerminator::Cond { cond, .. } = terminator else {
        panic!("expected a conditional terminator, got {terminator:?}");
    };
    assert!(
        !matches!(&cond, PreHirExpr::Call { .. }),
        "a terminator lowered after its statements is not stale: {cond:?}"
    );
    assert!(!format!("{cond:?}").contains("local_14"), "{cond:?}");
}

/// A qword store at `rbp - 0x18` covers bytes `rbp - 0x14 .. rbp - 0x10`, so it
/// rewrites the 4-byte slot at `rbp - 0x14` without starting at it. The
/// terminator must still be re-read after the block's statements: matching
/// stores by start offset only would miss it.
#[test]
fn a_wider_store_that_starts_before_the_slot_still_makes_the_terminator_stale() {
    let (pcode, options) = post_decrement_loop_storing(-0x18, true);
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let terminator = builder.lower_block_terminator(2).expect("lower terminator");
    let fission_midend_structuring::LoweredTerminator::Cond { cond, .. } = terminator else {
        panic!("expected a conditional terminator, got {terminator:?}");
    };
    // The slot held the incoming argument when the header read it into EAX;
    // reading it again at the branch would forward `param_1` past the store.
    // The test is of EAX, the register the machine tested.
    let text = format!("{cond:?}");
    assert!(
        text.contains("Var(\"rax\")") && !text.contains("param_1"),
        "the loop test must read the register copy, not the slot the qword store overwrote: {text}"
    );
}

/// The retry costs what lowering the block's statements and then its
/// terminator once costs: it spends no extra unit of the branch-recovery
/// budget.
#[test]
fn a_retried_terminator_costs_what_a_straight_lowering_costs() {
    let (pcode, options) = post_decrement_loop();
    let mut retried = PreviewBuilder::new(&pcode, &options, None);
    retried.lower_block_terminator(2).expect("lower terminator");

    let mut straight = PreviewBuilder::new(&pcode, &options, None);
    straight
        .lower_block_stmts(&pcode.blocks[2])
        .expect("lower statements");
    straight
        .lower_block_terminator(2)
        .expect("lower terminator");

    assert_eq!(straight.x86_branch_recovery_attempts, 1);
    assert_eq!(
        retried.x86_branch_recovery_attempts,
        straight.x86_branch_recovery_attempts
    );
}

/// `subs x9, x9, 1` writes x9 in the instruction that computes its flags from
/// x9: that write is the instruction's own result, not a rewrite after the
/// flag was defined. A write to the same register by a later instruction is.
#[test]
fn the_defining_instruction_s_own_destination_is_not_a_later_rewrite() {
    let rax = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let zf = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 518,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let op = |seq, address, opcode, output, inputs| PcodeOp {
        seq_num: seq,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let flags_then_write = |write_address| PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops: vec![
                op(
                    1,
                    0x1000,
                    PcodeOpcode::IntEqual,
                    Some(zf.clone()),
                    vec![rax.clone(), Varnode::constant(1, 8)],
                ),
                op(
                    2,
                    write_address,
                    PcodeOpcode::IntSub,
                    Some(rax.clone()),
                    vec![rax.clone(), Varnode::constant(1, 8)],
                ),
                op(3, 0x1008, PcodeOpcode::Return, None, vec![]),
            ],
        }],
    };
    let (_, options) = post_decrement_loop();
    let expr = fission_midend_prehir::PreHirExpr::Var("rax".to_string());
    let site = |op_idx| super::LoweringSite {
        block_idx: 0,
        op_idx,
    };

    let same_instruction = flags_then_write(0x1000);
    let mut builder = PreviewBuilder::new(&same_instruction, &options, None);
    assert!(!builder.expr_reads_storage_rewritten_between(&expr, None, site(0), site(2)));

    let later_instruction = flags_then_write(0x1004);
    let mut builder = PreviewBuilder::new(&later_instruction, &options, None);
    assert!(builder.expr_reads_storage_rewritten_between(&expr, None, site(0), site(2)));
}

/// `mov eax, [..]; xor ah, 0x20; test eax, 0x12000; jne` (a musl `fmt_fp`
/// block): the test reads EAX after the `ah` write, so a value built on the
/// register `rax` is the value the machine tested; lane reassembly folds the
/// write in. Declining it failed the whole function. A read through another
/// register (EDX) of the same `rax` expression is stale after that write.
#[test]
fn a_write_to_a_lane_of_the_register_the_use_reads_is_not_a_rewrite_of_it() {
    let reg = |offset: u64, size: u32| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let op = |seq, address, opcode, output, inputs| PcodeOp {
        seq_num: seq,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let pcode = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops: vec![
                op(
                    1,
                    0x1000,
                    PcodeOpcode::IntZExt,
                    Some(reg(0, 8)),
                    vec![reg(0, 4)],
                ),
                op(
                    2,
                    0x1004,
                    PcodeOpcode::IntXor,
                    Some(reg(1, 1)),
                    vec![reg(1, 1), Varnode::constant(0x20, 1)],
                ),
                op(3, 0x1007, PcodeOpcode::Return, None, vec![]),
            ],
        }],
    };
    let (_, options) = post_decrement_loop();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let expr = fission_midend_prehir::PreHirExpr::Var("rax".to_string());
    let site = |op_idx| super::LoweringSite {
        block_idx: 0,
        op_idx,
    };
    let eax = reg(0, 4);
    let edx = reg(0x10, 4);
    assert!(!builder.expr_reads_storage_rewritten_between(&expr, Some(&eax), site(0), site(2)));
    assert!(builder.expr_reads_storage_rewritten_between(&expr, Some(&edx), site(0), site(2)));
    assert!(builder.expr_reads_storage_rewritten_between(&expr, None, site(0), site(2)));
}
