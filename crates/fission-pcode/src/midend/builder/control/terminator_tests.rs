use crate::midend::PreviewBuilder;
use crate::midend::ir::{MlilPreviewOptions, NirType, StructuringEngineKind};
use crate::midend::orchestrate::builder_names::render_mlil_preview;
use crate::midend::support::{CallingConvention, RUST_SLEIGH_REGISTER_SPACE_ID};
use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr, PreHirLValue, PreHirStmt};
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

#[test]
fn arm32_mixed_return_widths_does_not_compose_a_64bit_pair() {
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
    let cond = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x100,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let pcode = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x2000,
                successors: vec![1, 2],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntSLess,
                        address: 0x2000,
                        output: Some(cond.clone()),
                        inputs: vec![r0.clone(), Varnode::constant(0, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x2000,
                        output: None,
                        inputs: vec![Varnode::constant(0x2020, 4), cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x2010,
                successors: Vec::new(),
                ops: vec![PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x2010,
                    output: None,
                    inputs: vec![lr.clone()],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x2020,
                successors: Vec::new(),
                ops: vec![
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::Copy,
                        address: 0x2020,
                        output: Some(r1.clone()),
                        inputs: vec![Varnode::constant(3, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x2024,
                        output: Some(r0.clone()),
                        inputs: vec![r0, r1],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 5,
                        opcode: PcodeOpcode::Return,
                        address: 0x2028,
                        output: None,
                        inputs: vec![lr],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };
    for is_big_endian in [false, true] {
        let options = arm32_pair_return_options(is_big_endian);
        let code =
            render_mlil_preview(&pcode, "mixed_width", 0x2000, &options).expect("preview render");
        assert!(
            !code.contains("<< 32"),
            "a function with a 32-bit return path must not compose a 64-bit pair: {code}"
        );
        assert!(code.contains("return param_1 + 3;"), "{code}");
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

#[test]
fn arm32_declared_32bit_return_does_not_compose_pair() {
    let pcode = arm32_pair_return_fixture(0x1122_3344, 0x5566_7788);
    let mut ctx = crate::midend::PreviewTypeContext::default();
    ctx.function_hints = Some(crate::midend::NirFunctionHints {
        return_type_name: Some("unsigned int".to_string()),
        ..Default::default()
    });
    for is_big_endian in [false, true] {
        let options = arm32_pair_return_options(is_big_endian);
        let code = crate::midend::render_mlil_preview_with_context(
            &pcode,
            "u32_ret",
            0x2000,
            &options,
            Some(&ctx),
        )
        .expect("preview render");
        assert!(
            !code.contains("<< 32") && !code.contains("1234605616436508552"),
            "declared 32-bit return must not compose r0:r1 pair (be={is_big_endian}):\n{code}"
        );
        assert!(
            code.contains("return 287454020;") || code.contains("return 0x11223344;"),
            "expected r0 return value (be={is_big_endian}):\n{code}"
        );
    }
}

#[test]
fn widens_lane_expanded_16_byte_vector_return_but_keeps_scalar_lane0() {
    let reg = |offset, size| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let sysv_options = preview_options_with_cspec(MlilPreviewOptions {
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "ELF64".to_string(),
        image_base: 0x1000,
        sections: vec![(0x1000, 0x2000)],
        calling_convention: CallingConvention::SystemVAmd64,
        ..Default::default()
    });
    let xmm0_lanes: Vec<PcodeOp> = (0..4u64)
        .map(|lane| PcodeOp {
            seq_num: lane as u32,
            opcode: PcodeOpcode::FloatAdd,
            address: 0x1000,
            output: Some(reg(0x1200 + lane * 4, 4)),
            inputs: vec![reg(0x1200 + lane * 4, 4), reg(0x1240 + lane * 4, 4)],
            asm_mnemonic: None,
        })
        .collect();
    let pcode_vec = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: xmm0_lanes,
        }],
    };
    let b = PreviewBuilder::new(&pcode_vec, &sysv_options, None);
    let widened = b.widen_lane0_of_vector_return_def(&pcode_vec.blocks[0], 0, 4, &reg(0x1200, 4));
    assert_eq!(
        widened.as_ref().map(|vn| (vn.offset, vn.size)),
        Some((0x1200, 16)),
        "expected 4-lane addps to widen to 16 bytes"
    );

    // Negative control: scalar `addss` writes only lane 0 (4 bytes).
    let pcode_scalar = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::FloatAdd,
                address: 0x1000,
                output: Some(reg(0x1200, 4)),
                inputs: vec![reg(0x1200, 4), reg(0x1240, 4)],
                asm_mnemonic: None,
            }],
        }],
    };
    let b = PreviewBuilder::new(&pcode_scalar, &sysv_options, None);
    assert!(
        b.widen_lane0_of_vector_return_def(&pcode_scalar.blocks[0], 0, 1, &reg(0x1200, 4))
            .is_none(),
        "scalar addss must not widen to 16 bytes"
    );

    // Negative control: all-lane self-clearing `xorps xmm0, xmm0` must not widen.
    let zero_lanes: Vec<PcodeOp> = (0..4u64)
        .map(|lane| PcodeOp {
            seq_num: lane as u32,
            opcode: PcodeOpcode::IntXor,
            address: 0x1000,
            output: Some(reg(0x1200 + lane * 4, 4)),
            inputs: vec![reg(0x1200 + lane * 4, 4), reg(0x1200 + lane * 4, 4)],
            asm_mnemonic: None,
        })
        .collect();
    let pcode_zero = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: zero_lanes,
        }],
    };
    let b = PreviewBuilder::new(&pcode_zero, &sysv_options, None);
    assert!(
        b.widen_lane0_of_vector_return_def(&pcode_zero.blocks[0], 0, 4, &reg(0x1200, 4))
            .is_none(),
        "all-lane self-clearing xorps must not widen"
    );

    // Negative control: scalar AArch64 `fadd d0, d0, d1` plus upper-64 zero
    // clear has only one non-zeroing write and must stay scalar `double`.
    let pcode_scalar_zext = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::FloatAdd,
                    address: 0x1000,
                    output: Some(reg(0x1200, 8)),
                    inputs: vec![reg(0x1200, 8), reg(0x1240, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1000,
                    output: Some(reg(0x1208, 8)),
                    inputs: vec![Varnode::constant(0, 8)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let b = PreviewBuilder::new(&pcode_scalar_zext, &sysv_options, None);
    assert!(
        b.widen_lane0_of_vector_return_def(&pcode_scalar_zext.blocks[0], 0, 2, &reg(0x1200, 8))
            .is_none(),
        "scalar float op with upper-half zero clear must not widen"
    );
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
        // It keeps every register, so only the effect guard sees it.
        (
            "ordered user operation",
            PcodeOpcode::CallOther,
            None,
            vec![constant(7, 4)],
        ),
    ];
    let mut options = options;
    options.userop_classes =
        std::collections::HashMap::from([(7, fission_pcode_ir::UseropClass::Ordered)]).into();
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
    builder.dispatch.bound_probes.insert(1);
    let bound = builder.infer_branchind_selector_upper_bound(1, &selector, Some(&selector_vn), 0);
    assert_eq!(bound, None);
    // The probe that was already running is not ours to clear.
    assert!(builder.dispatch.bound_probes.contains(&1));
}

/// A dispatch in front of a dispatch is no conditional guard. A probe lowers it
/// once, as the main pass will, and not again: lowering it probes its own
/// predecessors in turn and its result is not always cached, so a chain of
/// dispatches was lowered a number of times exponential in its length.
#[test]
fn a_guard_probe_lowers_a_dispatch_in_front_of_the_dispatch_only_once() {
    let dispatch = |index: u32, address: u64, successors: Vec<u32>| PcodeBasicBlock {
        index,
        start_address: address,
        successors,
        ops: vec![PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::BranchInd,
            address,
            output: None,
            inputs: vec![reg(0x38, 4)],
            asm_mnemonic: None,
        }],
    };
    let pcode = PcodeFunction {
        blocks: vec![
            dispatch(0, 0x1000, vec![1]),
            dispatch(1, 0x1010, Vec::new()),
        ],
    };
    let options = bound_probe_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);

    assert_eq!(builder.infer_switch_default_target(1, &[0x1020]), None);
    assert!(builder.terminator_cache.contains_key(&0), "the first probe");

    // What a lowering that must not be cached leaves behind.
    builder.terminator_cache.remove(&0);
    assert_eq!(builder.infer_switch_default_target(1, &[0x1020]), None);
    assert!(
        !builder.terminator_cache.contains_key(&0),
        "the dispatch in front was lowered again"
    );

    // Dropping the cache starts over, for the probes as for the main pass.
    builder.invalidate_scoped_materialization_caches();
    assert_eq!(builder.infer_switch_default_target(1, &[0x1020]), None);
    assert!(
        builder.terminator_cache.contains_key(&0),
        "after invalidation"
    );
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

/// `mov eax, edi; mov [g], rax; sub rax, 3; ja 0x2000`: the 64-bit
/// subtraction reads a register written as a zero-extended 32-bit value.
///
/// The builder may keep that register in the 32-bit carrier and read it
/// through a widening view (`(unsigned long long)xVar0`). The jump still tests
/// the input of the subtraction, so the comparison must still be restated as
/// `difference + 3`, not read the difference.
#[test]
fn unsigned_above_branch_after_destructive_sub_of_a_zero_extended_input_reads_the_input() {
    let mut pcode = destructive_sub_flag_branch_pcode(|flags| {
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
    // Replace `rax = rdi` with SLEIGH `mov eax, edi`: `eax = edi; rax = zext(eax)`.
    let entry = &mut pcode.blocks[0].ops;
    let rax = entry[0].output.clone().expect("rax");
    let narrow = |vn: &Varnode| Varnode {
        size: 4,
        ..vn.clone()
    };
    let (eax, edi) = (narrow(&rax), narrow(&entry[0].inputs[0]));
    entry[0] = PcodeOp {
        seq_num: 0,
        opcode: PcodeOpcode::Copy,
        address: 0x1000,
        output: Some(eax.clone()),
        inputs: vec![edi],
        asm_mnemonic: None,
    };
    entry.insert(
        1,
        PcodeOp {
            seq_num: 1,
            opcode: PcodeOpcode::IntZExt,
            address: 0x1000,
            output: Some(rax),
            inputs: vec![eax],
            asm_mnemonic: None,
        },
    );
    for (seq_num, op) in entry.iter_mut().enumerate() {
        op.seq_num = seq_num as u32;
    }
    let code = render_destructive_sub_flag_branch(&pcode);
    assert!(code.contains(" + 3) <= 3)"), "{code}");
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

/// Issue #2112: `lower_varnode` returns `Err(UnsupportedPattern("join web rebuild discarded"))`
/// immediately when `join_web.aborted` is set. On an implicit widening alias chain such as
/// `RAX = IntZExt(EAX)`, `lower_wrapped_varnode(EAX)` previously resolved `lookup_def_site(EAX)`
/// back to `RAX = IntZExt(EAX)` and tail-recursed infinitely on `EAX`.
#[test]
fn lower_wrapped_varnode_terminates_on_aborted_join_web_with_zext_self_alias() {
    use crate::midend::builder::join_web::JoinWebRepairFailure;
    use crate::midend::ir::MlilPreviewError;

    let eax = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x0,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let rax = Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: 0x0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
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
                    output: Some(eax.clone()),
                    inputs: vec![Varnode::constant(1, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntZExt,
                    address: 0x1000,
                    output: Some(rax),
                    inputs: vec![eax.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x1003,
                    output: None,
                    inputs: vec![Varnode::constant(0, 8), eax.clone()],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let options = preview_options_with_cspec(MlilPreviewOptions {
            is_64bit: true,
            pointer_size: 8,
            calling_convention: CallingConvention::SystemVAmd64,
            ..Default::default()
        });
        let mut builder = PreviewBuilder::new(&pcode, &options, None);
        builder
            .join_web
            .aborted
            .set(Some(JoinWebRepairFailure::Validation));
        let mut visiting = Default::default();
        let res = builder.lower_wrapped_varnode(&eax, &mut visiting);
        let _ = tx.send(res);
    });
    let res = rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("lower_wrapped_varnode hung instead of terminating on aborted join web");
    assert_eq!(
        res,
        Err(MlilPreviewError::UnsupportedPattern(
            "join web rebuild discarded"
        ))
    );
}

/// Even without an aborted join web, `lower_wrapped_varnode` must stop after
/// `MAX_WRAPPER_PEEL_DEPTH` (32) peels on a long failing `Copy` chain rather
/// than peeling arbitrarily deep.
#[test]
fn lower_wrapped_varnode_caps_peel_depth_on_failing_chain() {
    use crate::midend::ir::MlilPreviewError;

    let tmp = |idx: u64| Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x200 + idx * 8,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let chain_len = 40u64;
    let mut ops = Vec::with_capacity((chain_len + 1) as usize);
    // Malformed 1-input Load always fails lowering with UnsupportedExprMemoryBackedVarnode.
    ops.push(PcodeOp {
        seq_num: 0,
        opcode: PcodeOpcode::Load,
        address: 0x1000,
        output: Some(tmp(chain_len)),
        inputs: vec![Varnode::constant(0, 8)],
        asm_mnemonic: None,
    });
    for i in (0..chain_len).rev() {
        ops.push(PcodeOp {
            seq_num: (chain_len - i) as u32,
            opcode: PcodeOpcode::Copy,
            address: 0x1000 + (chain_len - i) * 4,
            output: Some(tmp(i)),
            inputs: vec![tmp(i + 1)],
            asm_mnemonic: None,
        });
    }
    let pcode = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops,
        }],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        is_64bit: true,
        pointer_size: 8,
        calling_convention: CallingConvention::SystemVAmd64,
        ..Default::default()
    });
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let mut visiting = Default::default();
    let res = builder.lower_wrapped_varnode(&tmp(0), &mut visiting);
    assert_eq!(
        res,
        Err(MlilPreviewError::UnsupportedExprMemoryBackedVarnode)
    );
    // Uncapped peeling through all 40 copies + Load takes 41+40+...+1 = 861
    // varnode lowerings; stopping at depth 32 takes 41+40+...+9 = 825.
    assert!(
        builder.lowering.varnode_lowering_work <= 825,
        "expected peel depth cap to bound varnode work (got {})",
        builder.lowering.varnode_lowering_work
    );
}

/// Issue #2112: once a join-web rebuild is aborted, `lower_block_terminator`
/// (even on a cache hit) and `lower_block_stmts` must abort immediately instead
/// of letting SESE structuring keep driving further lowering passes.
#[test]
fn lower_block_terminator_and_stmts_short_circuit_when_join_web_aborted() {
    use super::LoweredTerminator;
    use crate::midend::builder::join_web::JoinWebRepairFailure;
    use crate::midend::ir::MlilPreviewError;

    let pcode = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Return,
                address: 0x1000,
                output: None,
                inputs: vec![Varnode::constant(0, 8)],
                asm_mnemonic: None,
            }],
        }],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        is_64bit: true,
        pointer_size: 8,
        calling_convention: CallingConvention::SystemVAmd64,
        ..Default::default()
    });
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder
        .terminator_cache
        .insert(0, LoweredTerminator::Return(None, Default::default()));
    builder
        .lowered_block_stmts_cache
        .insert(0, std::rc::Rc::new(Vec::new()));
    builder
        .join_web
        .aborted
        .set(Some(JoinWebRepairFailure::Validation));

    assert_eq!(
        builder.lower_block_terminator(0),
        Err(MlilPreviewError::UnsupportedPattern(
            "join web rebuild discarded"
        ))
    );
    assert_eq!(
        builder.lower_block_stmts(&pcode.blocks[0]),
        Err(MlilPreviewError::UnsupportedPattern(
            "join web rebuild discarded"
        ))
    );
}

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
        space_id: crate::midend::UNIQUE_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

fn pop(
    seq: u32,
    address: u64,
    opcode: PcodeOpcode,
    output: Option<Varnode>,
    inputs: Vec<Varnode>,
) -> PcodeOp {
    PcodeOp {
        seq_num: seq,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

fn expr_reads_memory(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Load { .. } => true,
        PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => expr_reads_memory(expr),
        PreHirExpr::Binary { lhs, rhs, .. } => expr_reads_memory(lhs) || expr_reads_memory(rhs),
        _ => false,
    }
}

/// `mov eax, [p]; lea edx, [rax-1]; mov [p], edx; <test|cmp> eax, 0; j<cc>`
/// (`while (n-- > 0)` at -O0, #1976). `eax` is a snapshot of `[p]` taken
/// before the store, so the branch must test that snapshot. The terminator is
/// lowered before the block's statements name it, which used to re-read `[p]`
/// after the store: the loop tested the decremented value.
fn post_decrement_branch_cond(use_cmp: bool, with_view: bool) -> PreHirExpr {
    let (eax, rax, edx, rdi) = (reg(0, 4), reg(0, 8), reg(0x10, 4), reg(56, 8));
    let (loaded, stored, minus_one) = (uniq(0x100, 4), uniq(0x108, 4), uniq(0x110, 8));
    let (sf, zf, of) = (reg(0x207, 1), reg(0x206, 1), reg(0x20b, 1));
    let tested = uniq(0x118, 4);
    let mut ops = vec![
        pop(
            0,
            0x1000,
            PcodeOpcode::Load,
            Some(loaded.clone()),
            vec![Varnode::constant(3, 4), rdi.clone()],
        ),
        pop(
            1,
            0x1000,
            PcodeOpcode::Copy,
            Some(eax.clone()),
            vec![loaded],
        ),
        pop(
            2,
            0x1000,
            PcodeOpcode::IntZExt,
            Some(rax.clone()),
            vec![eax.clone()],
        ),
        pop(
            3,
            0x1003,
            PcodeOpcode::IntAdd,
            Some(minus_one.clone()),
            vec![rax, Varnode::constant(-1, 8)],
        ),
        pop(
            4,
            0x1003,
            PcodeOpcode::SubPiece,
            Some(edx.clone()),
            vec![minus_one, Varnode::constant(0, 4)],
        ),
        pop(
            5,
            0x1006,
            PcodeOpcode::Copy,
            Some(stored.clone()),
            vec![edx],
        ),
        pop(
            6,
            0x1006,
            PcodeOpcode::Store,
            None,
            vec![Varnode::constant(3, 4), rdi, stored],
        ),
        pop(
            7,
            0x1009,
            PcodeOpcode::Copy,
            Some(of.clone()),
            vec![Varnode::constant(0, 1)],
        ),
    ];
    if !with_view {
        // x86-32: no `rax = zext(eax)`; `lea edx, [eax - 1]` reads eax itself.
        ops.remove(2);
        ops[2] = pop(
            3,
            0x1003,
            PcodeOpcode::IntAdd,
            Some(reg(0x10, 4)),
            vec![reg(0, 4), Varnode::constant(-1, 4)],
        );
        ops.remove(3);
    }
    let (lhs, rhs) = if use_cmp {
        (eax.clone(), Varnode::constant(0, 4))
    } else {
        ops.push(pop(
            8,
            0x1009,
            PcodeOpcode::IntAnd,
            Some(tested.clone()),
            vec![eax.clone(), eax],
        ));
        (tested, Varnode::constant(0, 4))
    };
    ops.extend([
        pop(
            9,
            0x1009,
            PcodeOpcode::IntSLess,
            Some(sf.clone()),
            vec![lhs.clone(), rhs.clone()],
        ),
        pop(
            10,
            0x1009,
            PcodeOpcode::IntEqual,
            Some(zf.clone()),
            vec![lhs, rhs],
        ),
        pop(
            11,
            0x100b,
            PcodeOpcode::BoolNegate,
            Some(uniq(0x120, 1)),
            vec![zf],
        ),
        pop(
            12,
            0x100b,
            PcodeOpcode::IntEqual,
            Some(uniq(0x128, 1)),
            vec![of, sf],
        ),
        pop(
            13,
            0x100b,
            PcodeOpcode::BoolAnd,
            Some(uniq(0x130, 1)),
            vec![uniq(0x120, 1), uniq(0x128, 1)],
        ),
        pop(
            14,
            0x100b,
            PcodeOpcode::CBranch,
            None,
            vec![Varnode::constant(0x2000, 8), uniq(0x130, 1)],
        ),
    ]);
    let block = |index, start_address, successors, ops| PcodeBasicBlock {
        index,
        start_address,
        successors,
        ops,
    };
    let pcode = PcodeFunction {
        blocks: vec![
            block(0, 0x1000, vec![1, 2], ops),
            block(1, 0x100d, Vec::new(), Vec::new()),
            block(2, 0x2000, Vec::new(), Vec::new()),
        ],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        is_64bit: true,
        pointer_size: 8,
        image_base: 0x1000,
        sections: vec![(0x1000, 0x3000)],
        calling_convention: CallingConvention::SystemVAmd64,
        ..Default::default()
    });
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let (_, cond) = builder
        .lower_cbranch_condition_for_block(0)
        .expect("lower post-decrement branch condition");
    cond
}

#[test]
fn post_decrement_test_branch_reads_the_snapshot_not_the_rewritten_slot() {
    let cond = post_decrement_branch_cond(false, true);
    assert!(
        !expr_reads_memory(&cond),
        "the branch re-reads [p] after `mov [p], edx`: {cond:?}"
    );
}

#[test]
fn post_decrement_cmp_branch_reads_the_snapshot_not_the_rewritten_slot() {
    let cond = post_decrement_branch_cond(true, true);
    assert!(
        !expr_reads_memory(&cond),
        "the branch re-reads [p] after `mov [p], edx`: {cond:?}"
    );
}

/// `cmp rdx, rcx; mov rcx, rsi; jl` (clang -O1 schedules the update of a
/// loop-carried `j` after its test, #1976). The flags describe the old `rcx`;
/// the recovered predicate `rdx < rcx` would name it after the `mov`.
fn compare_then_overwrite_cond(overwrite_rcx: bool) -> PreHirExpr {
    let (rdx, rcx, rsi) = (reg(0x10, 8), reg(8, 8), reg(0x30, 8));
    let (lhs, diff) = (uniq(0x81c00, 8), uniq(0x81e00, 8));
    let (sf, of) = (reg(0x207, 1), reg(0x20b, 1));
    let mut ops = vec![
        pop(0, 0x1000, PcodeOpcode::Copy, Some(lhs.clone()), vec![rdx]),
        pop(
            1,
            0x1000,
            PcodeOpcode::IntSBorrow,
            Some(of.clone()),
            vec![lhs.clone(), rcx.clone()],
        ),
        pop(
            2,
            0x1000,
            PcodeOpcode::IntSub,
            Some(diff.clone()),
            vec![lhs, rcx.clone()],
        ),
        pop(
            3,
            0x1000,
            PcodeOpcode::IntSLess,
            Some(sf.clone()),
            vec![diff, Varnode::constant(0, 8)],
        ),
    ];
    if overwrite_rcx {
        ops.push(pop(4, 0x1003, PcodeOpcode::Copy, Some(rcx), vec![rsi]));
    }
    ops.extend([
        pop(
            5,
            0x1006,
            PcodeOpcode::IntNotEqual,
            Some(uniq(0x25a00, 1)),
            vec![of, sf],
        ),
        pop(
            6,
            0x1006,
            PcodeOpcode::CBranch,
            None,
            vec![Varnode::constant(0x2000, 8), uniq(0x25a00, 1)],
        ),
    ]);
    let block = |index, start_address, successors, ops| PcodeBasicBlock {
        index,
        start_address,
        successors,
        ops,
    };
    let pcode = PcodeFunction {
        blocks: vec![
            block(0, 0x1000, vec![1, 2], ops),
            block(1, 0x1008, Vec::new(), Vec::new()),
            block(2, 0x2000, Vec::new(), Vec::new()),
        ],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        is_64bit: true,
        pointer_size: 8,
        image_base: 0x1000,
        sections: vec![(0x1000, 0x3000)],
        calling_convention: CallingConvention::SystemVAmd64,
        ..Default::default()
    });
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder
        .lower_cbranch_condition_for_block(0)
        .expect("lower compare-then-overwrite branch condition")
        .1
}

#[test]
fn compare_operand_overwritten_before_the_branch_is_read_from_the_flags() {
    // The compare's operands are not rewritten: the predicate names them.
    assert!(
        matches!(
            compare_then_overwrite_cond(false),
            PreHirExpr::Binary {
                op: PreHirBinaryOp::SLt,
                ..
            }
        ),
        "an intact compare must still recover `lhs < rhs`"
    );
    // `rcx` is rewritten before the jump: the name would hold the new value.
    assert!(
        !matches!(
            compare_then_overwrite_cond(true),
            PreHirExpr::Binary {
                op: PreHirBinaryOp::SLt,
                ..
            }
        ),
        "the branch names `rcx` after `mov rcx, rsi`"
    );
}

/// `test ecx, ecx; mov ecx, edx; jz`: rebuilt from the tested value, the
/// branch would name `ecx` after `edx` replaced it.
#[test]
fn a_tested_register_rewritten_before_the_branch_is_read_before_the_write() {
    for (branch_first, in_loop) in [(false, true), (true, true), (false, false), (true, false)] {
        let (stmts, cond) = test_then_overwrite(branch_first, in_loop);
        let assigned = |matches: &dyn Fn(&PreHirLValue, &PreHirExpr) -> bool| {
            stmts.iter().position(
                |stmt| matches!(stmt, PreHirStmt::Assign { lhs, rhs, .. } if matches(lhs, rhs)),
            )
        };
        let overwrite = assigned(&|_, rhs| format!("{rhs:?}").contains("\"edx\""))
            .unwrap_or_else(|| panic!("`mov ecx, edx` keeps a statement: {stmts:?}"));
        let PreHirStmt::Assign {
            lhs: PreHirLValue::Var(overwritten),
            ..
        } = &stmts[overwrite]
        else {
            panic!("`mov ecx, edx` assigns a variable: {stmts:?}");
        };
        let printed = format!("{cond:?}");
        let reads = |name: &str| printed.contains(&format!("\"{name}\""));
        assert!(
            !reads(overwritten) && !reads("edx"),
            "branch_first={branch_first}, in_loop={in_loop}: the branch reads the value written \
             after the `test`: {cond:?} after {stmts:?}"
        );
        // Outside the loop the condition may also be computed again from the
        // load that gave `ecx` its value.
        let read = !in_loop
            || stmts[..overwrite].iter().any(|stmt| {
                matches!(stmt, PreHirStmt::Assign { lhs: PreHirLValue::Var(name), .. }
                    if reads(name))
            });
        assert!(
            read && !(in_loop && reads("ecx")),
            "branch_first={branch_first}, in_loop={in_loop}: the branch reads what `test` read: \
             {cond:?} after {stmts:?}"
        );
    }
}

/// A loop whose header tests `ecx` and then gives it its next value before the
/// jump: `test ecx, ecx; mov ecx, edx; jz`. The header's statements and branch
/// condition, lowered in the given order. Without the loop, the write gives no
/// loop variable its next value.
fn test_then_overwrite(branch_first: bool, in_loop: bool) -> (Vec<PreHirStmt>, PreHirExpr) {
    let (ecx, edx, zf) = (reg(0x4, 4), reg(0x8, 4), reg(0x206, 1));
    // The lifter's own temporary space, as the registers are its own too.
    let tested = Varnode {
        space_id: fission_pcode_ir::space::RUST_SLEIGH_UNIQUE_SPACE_ID,
        ..uniq(0x100, 4)
    };
    let address = Varnode::constant(0x3000, 4);
    let space = Varnode::constant(3, 4);
    let entry = vec![pop(
        0,
        0x1000,
        PcodeOpcode::Load,
        Some(ecx.clone()),
        vec![space.clone(), address.clone()],
    )];
    let header = vec![
        pop(
            1,
            0x1010,
            PcodeOpcode::IntAnd,
            Some(tested.clone()),
            vec![ecx.clone(), ecx.clone()],
        ),
        pop(
            2,
            0x1010,
            PcodeOpcode::IntEqual,
            Some(zf.clone()),
            vec![tested, Varnode::constant(0, 4)],
        ),
        pop(3, 0x1012, PcodeOpcode::Copy, Some(ecx.clone()), vec![edx]),
        pop(
            4,
            0x1014,
            PcodeOpcode::CBranch,
            None,
            vec![Varnode::constant(0x1030, 8), zf],
        ),
    ];
    let (after_latch, after_latch_address) = if in_loop { (1, 0x1010) } else { (3, 0x1030) };
    let latch = vec![pop(
        5,
        0x1020,
        PcodeOpcode::Branch,
        None,
        vec![Varnode::constant(after_latch_address, 8)],
    )];
    let exit = vec![pop(
        6,
        0x1030,
        PcodeOpcode::Store,
        None,
        vec![space, address, ecx],
    )];
    let block = |index, start_address, successors, ops| PcodeBasicBlock {
        index,
        start_address,
        successors,
        ops,
    };
    let pcode = PcodeFunction {
        blocks: vec![
            block(0, 0x1000, vec![1], entry),
            block(1, 0x1010, vec![3, 2], header),
            block(2, 0x1020, vec![after_latch], latch),
            block(3, 0x1030, Vec::new(), exit),
        ],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        is_64bit: false,
        pointer_size: 4,
        image_base: 0x1000,
        sections: vec![(0x1000, 0x3000)],
        calling_convention: CallingConvention::X86_32,
        ..Default::default()
    });
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let early = branch_first.then(|| builder.lower_cbranch_condition_for_block(1));
    builder
        .lower_block_stmts(&pcode.blocks[0])
        .expect("lower the entry");
    let stmts = builder
        .lower_block_stmts(&pcode.blocks[1])
        .expect("lower the header");
    let cond = early
        .unwrap_or_else(|| builder.lower_cbranch_condition_for_block(1))
        .expect("lower branch condition")
        .1;
    (stmts, cond)
}

/// `test dl, 1; mov dl, 1; jne`: the flag describes the old `dl`.
fn test_bit_then_overwrite_cond(overwrite_dl: bool) -> PreHirExpr {
    let (dl, masked) = (reg(0x10, 1), uniq(0x81c00, 1));
    let (zf, taken) = (reg(0x206, 1), uniq(0x25a00, 1));
    let one = || Varnode::constant(1, 1);
    let zero = Varnode::constant(0, 1);
    let mask = vec![dl.clone(), one()];
    let mut ops = vec![
        pop(0, 0x1000, PcodeOpcode::IntAnd, Some(masked.clone()), mask),
        pop(
            1,
            0x1000,
            PcodeOpcode::IntEqual,
            Some(zf.clone()),
            vec![masked, zero],
        ),
    ];
    if overwrite_dl {
        ops.push(pop(2, 0x1003, PcodeOpcode::Copy, Some(dl), vec![one()]));
    }
    let target = Varnode::constant(0x2000, 8);
    ops.extend([
        pop(
            3,
            0x1006,
            PcodeOpcode::BoolNegate,
            Some(taken.clone()),
            vec![zf],
        ),
        pop(4, 0x1006, PcodeOpcode::CBranch, None, vec![target, taken]),
    ]);
    let block = |index, start_address, successors, ops| PcodeBasicBlock {
        index,
        start_address,
        successors,
        ops,
    };
    let pcode = PcodeFunction {
        blocks: vec![
            block(0, 0x1000, vec![1, 2], ops),
            block(1, 0x1008, Vec::new(), Vec::new()),
            block(2, 0x2000, Vec::new(), Vec::new()),
        ],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        is_64bit: true,
        pointer_size: 8,
        image_base: 0x1000,
        sections: vec![(0x1000, 0x3000)],
        calling_convention: CallingConvention::SystemVAmd64,
        ..Default::default()
    });
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    builder
        .lower_cbranch_condition_for_block(0)
        .expect("lower test-then-overwrite branch condition")
        .1
}

#[test]
fn tested_value_overwritten_before_the_branch_is_read_from_the_flags() {
    let names_the_operand = |cond: &PreHirExpr| {
        matches!(
            cond,
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Ne,
                ..
            }
        )
    };
    assert!(
        names_the_operand(&test_bit_then_overwrite_cond(false)),
        "an intact test must still recover `(dl & 1) != 0`"
    );
    // `dl` is rewritten before the jump: the name would hold the new value.
    let cond = test_bit_then_overwrite_cond(true);
    assert!(
        !names_the_operand(&cond),
        "the branch names `dl` after `mov dl, 1`: {cond:?}"
    );
    assert!(
        format!("{cond:?}").contains("Var("),
        "the branch depends on the value `dl` came in with: {cond:?}"
    );
}

/// A call gives the registers it clobbers their values, so what was done to
/// them before it is no part of the condition. A preserved register's is.
#[test]
fn the_values_a_branch_tests_are_not_traced_past_a_call_that_replaces_them() {
    let (eax, ebx, ecx, edx) = (reg(0x0, 4), reg(0xc, 4), reg(0x4, 4), reg(0x8, 4));
    for (tested, traced) in [(eax, false), (ebx, true)] {
        let call = |seq, address| {
            pop(
                seq,
                address,
                PcodeOpcode::Call,
                None,
                vec![Varnode::constant(0x2000, 4)],
            )
        };
        let zf = reg(0x206, 1);
        let ops = vec![
            // Makes `tested` out of `ecx`, then rewrites `ecx`.
            pop(
                0,
                0x1000,
                PcodeOpcode::Copy,
                Some(tested.clone()),
                vec![ecx.clone()],
            ),
            pop(
                1,
                0x1002,
                PcodeOpcode::Copy,
                Some(ecx.clone()),
                vec![edx.clone()],
            ),
            call(2, 0x1004),
            pop(
                3,
                0x1009,
                PcodeOpcode::IntEqual,
                Some(zf.clone()),
                vec![tested, Varnode::constant(0, 4)],
            ),
            pop(
                4,
                0x100b,
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(0x2000, 8), zf],
            ),
        ];
        let block = PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops,
        };
        let pcode = PcodeFunction {
            blocks: vec![block],
        };
        let options = preview_options_with_cspec(MlilPreviewOptions {
            is_64bit: false,
            pointer_size: 4,
            image_base: 0x1000,
            sections: vec![(0x1000, 0x3000)],
            calling_convention: CallingConvention::X86_32,
            ..Default::default()
        });
        let builder = PreviewBuilder::new(&pcode, &options, None);
        let operations = builder.branch_condition_operations(&pcode.blocks[0], 4);
        assert_eq!(operations.contains(&0), traced, "{operations:?}");
    }
}

/// The x86-32 shape of the same loop (#1976): the copy of the load is the
/// register's latest write, with no widening view after it.
#[test]
fn post_decrement_branch_without_a_view_reads_the_snapshot() {
    for use_cmp in [false, true] {
        let cond = post_decrement_branch_cond(use_cmp, false);
        assert!(
            !expr_reads_memory(&cond),
            "the branch re-reads [p] after the store (cmp={use_cmp}): {cond:?}"
        );
    }
}

/// A RISC-V32 function that sets a1..a5 from a0 and jumps through `t1`,
/// `jr ((t1_base + (0 << 12)) + lo) & ~1`, where `lo` would make the target
/// `callee6`'s entry if `t1_base` were the jump's own address.
fn render_riscv32_jump_through_t1(t1_base: impl FnOnce(&[u64]) -> Varnode) -> String {
    let options = preview_options_with_cspec(MlilPreviewOptions {
        pe_x64_only: false,
        is_64bit: false,
        is_big_endian: false,
        pointer_size: 4,
        format: "ELF".to_string(),
        image_base: 0,
        sections: vec![(0x0f00, 0x2000)],
        region_linearize_structuring: false,
        force_linear_structuring: false,
        conservative_irreducible_fallback: false,
        structuring_engine: StructuringEngineKind::GraphCollapseV1,
        calling_convention: CallingConvention::RiscV32,
        ..Default::default()
    });
    let register = |offset: u64| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let temp = |offset: u64| Varnode {
        space_id: fission_pcode_ir::space::RUST_SLEIGH_UNIQUE_SPACE_ID,
        offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let op = |seq_num: u32,
              address: u64,
              opcode: PcodeOpcode,
              output: Option<Varnode>,
              inputs: Vec<Varnode>| PcodeOp {
        seq_num,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let params = options
        .cspec_param_offsets
        .clone()
        .expect("the RISC-V cspec lists its argument registers");
    let a0 = register(params[0]);
    let t1 = register(0x2018);
    let callee = 0x0f00_u64;
    let auipc = 0x1014_u64;
    // a1..a5 = a0 + 1..5, as `call6(x)` sets up `callee6(x, x + 1, ..., x + 5)`.
    let mut ops: Vec<PcodeOp> = (1..6)
        .map(|k| {
            op(
                k as u32 - 1,
                0x1000 + 4 * (k as u64 - 1),
                PcodeOpcode::IntAdd,
                Some(register(params[k])),
                vec![a0.clone(), Varnode::constant(k as i64, 4)],
            )
        })
        .collect();
    ops.extend([
        op(
            5,
            auipc,
            PcodeOpcode::IntLeft,
            Some(temp(0xc00)),
            vec![Varnode::constant(0, 4), Varnode::constant(0xc, 4)],
        ),
        op(
            6,
            auipc,
            PcodeOpcode::IntAdd,
            Some(t1.clone()),
            vec![temp(0xc00), t1_base(&params)],
        ),
        op(
            7,
            auipc + 4,
            PcodeOpcode::Copy,
            Some(temp(0x800)),
            vec![Varnode::constant(callee as i64 - auipc as i64, 4)],
        ),
        op(
            8,
            auipc + 4,
            PcodeOpcode::IntAdd,
            Some(temp(0x4400)),
            vec![t1, temp(0x800)],
        ),
        op(
            9,
            auipc + 4,
            PcodeOpcode::IntNegate,
            Some(temp(0x4500)),
            vec![Varnode::constant(1, 4)],
        ),
        op(
            10,
            auipc + 4,
            PcodeOpcode::IntAnd,
            Some(temp(0x4700)),
            vec![temp(0x4400), temp(0x4500)],
        ),
        op(
            11,
            auipc + 4,
            PcodeOpcode::BranchInd,
            None,
            vec![temp(0x4700)],
        ),
    ]);
    let pcode = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops,
        }],
    };
    let mut context = crate::midend::PreviewTypeContext::default();
    context.call_target_refs.insert(
        callee,
        crate::midend::CallTargetRef {
            address: Some(callee),
            symbol: "callee6".to_string(),
            provenance: crate::midend::CallTargetProvenance::Direct,
            edge_kind: crate::midend::CallEdgeKind::Direct,
            confidence: 100,
        },
    );
    // The facts layer proves from `callee6`'s body that it reads a0..a5; the
    // caller passes its own a0 through unchanged.
    context.call_prototype_summaries.insert(
        "callee6".to_string(),
        fission_midend_core::ir::NirCallPrototypeSummary {
            min_arity: 6,
            max_arity: 6,
            locked_exact_arity: Some(6),
            ..Default::default()
        },
    );

    crate::midend::render_mechanical_preview_with_context(
        &pcode,
        "call6",
        0x1000,
        &options,
        Some(&context),
    )
    .expect("preview render")
}

/// RISC-V's `tail callee` is `auipc t1, hi; jr lo(t1)`: an indirect jump
/// whose target the jump's own instruction computes from constants,
/// `((hi << 12) + pc + lo) & ~1`. It leaves the function for a known entry,
/// so it is a tail call with the arguments set before it, as a direct
/// `jmp callee` is, not an opaque `__fission_branchind`.
#[test]
fn pc_relative_indirect_jump_to_a_known_entry_is_a_tail_call_with_its_args() {
    let code = render_riscv32_jump_through_t1(|_| Varnode::constant(0x1014, 4));

    assert!(!code.contains("__fission_branchind"), "{code}");
    let call = code
        .lines()
        .find(|line| line.contains("callee6(") && !line.starts_with("extern "))
        .unwrap_or_else(|| panic!("no call to callee6:\n{code}"));
    assert!(call.trim_start().starts_with("return callee6("), "{code}");
    assert_eq!(call.matches(',').count(), 5, "six arguments:\n{code}");
}

/// The same jump through a base the function received (`a6`, never written
/// here) has no constant target: it is not read as a call to whatever entry a
/// guessed base would reach.
#[test]
fn indirect_jump_through_an_incoming_register_is_not_folded_into_a_call() {
    let code = render_riscv32_jump_through_t1(|params| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset: params[6],
        size: 4,
        is_constant: false,
        constant_val: 0,
    });

    assert!(!code.contains("return callee6("), "{code}");
}

/// Whether the copy of a load into `destination` has to be assigned where it
/// is, for a block that loads through RSI, copies the value into
/// `destination` and then runs `rest`.
fn keeps_loaded_register(
    destination: Varnode,
    rest: Vec<(PcodeOpcode, Option<Varnode>, Vec<Varnode>)>,
) -> bool {
    let loaded = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x1000,
        size: destination.size,
        is_constant: false,
        constant_val: 0,
    };
    let head = vec![
        (
            PcodeOpcode::Load,
            Some(loaded.clone()),
            vec![Varnode::constant(0, 8), x86_register(48, 8)],
        ),
        (PcodeOpcode::Copy, Some(destination), vec![loaded]),
    ];
    let ops = head
        .into_iter()
        .chain(rest)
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
    let pcode = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops,
        }],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        is_64bit: true,
        pointer_size: 8,
        format: "ELF".to_string(),
        calling_convention: CallingConvention::SystemVAmd64,
        ..Default::default()
    });
    let builder = PreviewBuilder::new(&pcode, &options, None);
    builder.loaded_register_is_read_after_memory_write(&pcode.blocks[0], 1)
}

fn x86_register(offset: u64, size: u32) -> Varnode {
    Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

#[test]
fn a_loaded_register_is_kept_only_when_its_loaded_bytes_are_read_after_a_write() {
    let (rax, eax, al) = (x86_register(0, 8), x86_register(0, 4), x86_register(0, 1));
    let (rcx, ecx) = (x86_register(8, 8), x86_register(8, 4));
    let (rbx, ebx) = (x86_register(24, 8), x86_register(24, 4));
    let store = |value: &Varnode| {
        (
            PcodeOpcode::Store,
            None,
            vec![Varnode::constant(0, 8), x86_register(48, 8), value.clone()],
        )
    };
    let copy = |to: &Varnode, from: Varnode| (PcodeOpcode::Copy, Some(to.clone()), vec![from]);
    let widen =
        |to: &Varnode, from: &Varnode| (PcodeOpcode::IntZExt, Some(to.clone()), vec![from.clone()]);

    assert!(keeps_loaded_register(
        rax.clone(),
        vec![store(&Varnode::constant(0, 8)), copy(&rcx, rax.clone())],
    ));
    // A 32-bit load is widened at once; the widening keeps the loaded bytes.
    assert!(keeps_loaded_register(
        ebx.clone(),
        vec![
            widen(&rbx, &ebx),
            store(&Varnode::constant(0, 4)),
            copy(&ecx, ebx.clone()),
        ],
    ));
    // A partial write leaves the other loaded bytes to be read.
    assert!(keeps_loaded_register(
        rax.clone(),
        vec![
            store(&Varnode::constant(0, 8)),
            copy(&al, Varnode::constant(1, 1)),
            copy(&rcx, rax.clone()),
        ],
    ));
    // A condition is printed at its branch, after every write of the block,
    // even when the machine read the register before them.
    let branch = || {
        (
            PcodeOpcode::CBranch,
            None,
            vec![Varnode::constant(0x2000, 8), x86_register(0x206, 1)],
        )
    };
    let test = || {
        (
            PcodeOpcode::IntAnd,
            Some(rcx.clone()),
            vec![rax.clone(), rax.clone()],
        )
    };
    assert!(keeps_loaded_register(
        rax.clone(),
        vec![test(), store(&Varnode::constant(0, 8)), branch()],
    ));
    assert!(!keeps_loaded_register(
        rax.clone(),
        vec![test(), store(&Varnode::constant(0, 8))],
    ));
    assert!(!keeps_loaded_register(rax.clone(), vec![test(), branch()]));
    assert!(!keeps_loaded_register(
        rax.clone(),
        vec![copy(&rcx, rax.clone())],
    ));
    // `xor eax, eax` names the register without reading it.
    assert!(!keeps_loaded_register(
        rax.clone(),
        vec![
            store(&rax),
            (
                PcodeOpcode::IntXor,
                Some(eax.clone()),
                vec![eax.clone(), eax.clone()],
            ),
            widen(&rax, &eax),
            copy(&rcx, rax.clone()),
        ],
    ));
    // Reads of a rewritten register read the new value.
    assert!(!keeps_loaded_register(
        rax.clone(),
        vec![
            store(&rax),
            copy(&eax, Varnode::constant(1, 4)),
            widen(&rax, &eax),
            copy(&rcx, rax.clone()),
        ],
    ));
}

#[test]
fn drop_return_values_keeps_return_when_caller_observes_return() {
    let rax = reg(0x0, 8);
    let rdi = reg(0x38, 8);
    let rsp = reg(0x20, 8);
    let rip = reg(0x288, 8);
    let cond = uniq(0x100, 1);
    let pcode = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                ops: vec![
                    pop(
                        0,
                        0x1000,
                        PcodeOpcode::IntEqual,
                        Some(cond.clone()),
                        vec![rdi, Varnode::constant(0, 8)],
                    ),
                    pop(
                        1,
                        0x1004,
                        PcodeOpcode::CBranch,
                        None,
                        vec![Varnode::constant(0x1010, 8), cond],
                    ),
                ],
                successors: vec![1, 2],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x1008,
                ops: vec![pop(
                    2,
                    0x1008,
                    PcodeOpcode::Copy,
                    Some(rax),
                    vec![Varnode::constant(42, 8)],
                )],
                successors: vec![2],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x1010,
                ops: vec![
                    pop(
                        3,
                        0x1010,
                        PcodeOpcode::Load,
                        Some(rip.clone()),
                        vec![Varnode::constant(0, 4), rsp],
                    ),
                    pop(4, 0x1010, PcodeOpcode::Return, None, vec![rip]),
                ],
                successors: vec![],
            },
        ],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        is_64bit: true,
        pointer_size: 8,
        format: "ELF64".to_string(),
        sections: vec![(0x1000, 0x2000)],
        calling_convention: CallingConvention::SystemVAmd64,
        ..Default::default()
    });
    let sample_body = || {
        vec![PreHirStmt::Return(
            Some(PreHirExpr::Var("v1".to_string())),
            fission_midend_core::ir::StmtOrigin::default(),
        )]
    };

    let without_observer = PreviewBuilder::new(&pcode, &options, None);
    assert!(without_observer.return_register_unwritten_on_a_return_path());
    let mut dropped = sample_body();
    without_observer.drop_return_values(&mut dropped);
    assert!(matches!(dropped.as_slice(), [PreHirStmt::Return(None, _)]));

    let observer_ctx = crate::midend::PreviewTypeContext {
        caller_observes_return: true,
        ..Default::default()
    };
    let with_observer = PreviewBuilder::new(&pcode, &options, Some(&observer_ctx));
    let mut kept = sample_body();
    with_observer.drop_return_values(&mut kept);
    assert!(matches!(
        kept.as_slice(),
        [PreHirStmt::Return(Some(PreHirExpr::Var(name)), _)] if name == "v1"
    ));
}

#[test]
fn narrow_primary_return_write_splices_into_covering_wide_def() {
    let reg = |offset, size| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let constant = |value, size| Varnode::constant(value, size);
    let eax = reg(0x0, 4);
    let rax = reg(0x0, 8);
    let ax = reg(0x0, 2);
    let edi = reg(0x38, 4);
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
                    output: Some(eax.clone()),
                    inputs: vec![edi],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntZExt,
                    address: 0x1000,
                    output: Some(rax),
                    inputs: vec![eax],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::IntSRight,
                    address: 0x1002,
                    output: Some(ax.clone()),
                    inputs: vec![ax, constant(15, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Return,
                    address: 0x1006,
                    output: None,
                    inputs: vec![constant(0, 8), constant(0, 8)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "ELF64".to_string(),
        image_base: 0x1000,
        sections: vec![(0x1000, 0x2000)],
        calling_convention: CallingConvention::SystemVAmd64,
        ..Default::default()
    });
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let expr = builder
        .lower_primary_return_expr_from_block(0, &pcode.blocks[0], 3)
        .expect("return lowering")
        .expect("return expr");
    let rendered = format!("{expr:?}");
    assert!(
        rendered.contains("Or") && rendered.contains("And") && rendered.contains("Sar"),
        "expected spliced wide return preserving upper 16 bits, got: {rendered}"
    );
    assert!(
        rendered.contains("-65536") || rendered.contains("4294901760"),
        "expected upper-half keep mask (~0xffff), got: {rendered}"
    );
}

#[test]
fn single_block_narrow_return_write_preserves_upper_shift_bits() {
    let options = preview_options_with_cspec(MlilPreviewOptions {
        is_64bit: true,
        pointer_size: 8,
        format: "ELF".to_string(),
        calling_convention: CallingConvention::SystemVAmd64,
        ..Default::default()
    });
    let (rax, eax, al) = (x86_register(0, 8), x86_register(0, 4), x86_register(0, 1));
    let cl = x86_register(8, 1);
    let rdi = x86_register(0x38, 4);
    let sil = x86_register(0x30, 1);
    let rdx = x86_register(0x10, 8);
    let loaded = Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: 0x2000,
        size: 1,
        is_constant: false,
        constant_val: 0,
    };
    let shifted_ops = vec![
        PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::IntZExt,
            address: 0x1000,
            output: Some(eax.clone()),
            inputs: vec![sil.clone()],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 1,
            opcode: PcodeOpcode::IntZExt,
            address: 0x1000,
            output: Some(rax.clone()),
            inputs: vec![eax.clone()],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 2,
            opcode: PcodeOpcode::SubPiece,
            address: 0x1004,
            output: Some(cl.clone()),
            inputs: vec![rdi.clone(), Varnode::constant(0, 4)],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 3,
            opcode: PcodeOpcode::IntLeft,
            address: 0x1006,
            output: Some(eax.clone()),
            inputs: vec![eax.clone(), cl.clone()],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 4,
            opcode: PcodeOpcode::IntZExt,
            address: 0x1006,
            output: Some(rax.clone()),
            inputs: vec![eax.clone()],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 5,
            opcode: PcodeOpcode::Load,
            address: 0x1008,
            output: Some(loaded.clone()),
            inputs: vec![Varnode::constant(0, 8), rdx.clone()],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 6,
            opcode: PcodeOpcode::IntOr,
            address: 0x1008,
            output: Some(al.clone()),
            inputs: vec![al.clone(), loaded.clone()],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 7,
            opcode: PcodeOpcode::Return,
            address: 0x100a,
            output: None,
            inputs: vec![Varnode::constant(0, 8)],
            asm_mnemonic: None,
        },
    ];
    let pcode = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops: shifted_ops,
        }],
    };
    let code = crate::midend::render_mechanical_preview(&pcode, "shl_or_al", 0x1000, &options)
        .expect("render shl_or_al");
    // The low 32 bits of -256 are 0xffffff00.
    let has_upper_mask = |text: &str| {
        ["& 4294967040", "& 0xffffff00", "& -256"]
            .iter()
            .any(|mask| text.contains(mask))
    };
    assert!(
        has_upper_mask(&code),
        "expected upper bytes of shifted eax to be preserved:\n{code}"
    );
    assert!(
        code.contains("<<"),
        "expected shift expression in upper part:\n{code}"
    );

    // Negative control: movzx eax, sil; or al, [rdx]; ret proves bits 8..31 are
    // zero, so the narrow byte return needs no upper-byte mask.
    let zero_upper_ops = vec![
        PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::IntZExt,
            address: 0x1000,
            output: Some(eax.clone()),
            inputs: vec![sil],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 1,
            opcode: PcodeOpcode::IntZExt,
            address: 0x1000,
            output: Some(rax),
            inputs: vec![eax],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 2,
            opcode: PcodeOpcode::Load,
            address: 0x1004,
            output: Some(loaded.clone()),
            inputs: vec![Varnode::constant(0, 8), rdx],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 3,
            opcode: PcodeOpcode::IntOr,
            address: 0x1004,
            output: Some(al.clone()),
            inputs: vec![al, loaded],
            asm_mnemonic: None,
        },
        PcodeOp {
            seq_num: 4,
            opcode: PcodeOpcode::Return,
            address: 0x1006,
            output: None,
            inputs: vec![Varnode::constant(0, 8)],
            asm_mnemonic: None,
        },
    ];
    let zero_pcode = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: Vec::new(),
            ops: zero_upper_ops,
        }],
    };
    let zero_code =
        crate::midend::render_mechanical_preview(&zero_pcode, "zext_or_al", 0x1000, &options)
            .expect("render zext_or_al");
    assert!(
        !has_upper_mask(&zero_code),
        "zero-extended upper bytes should not be masked:\n{zero_code}"
    );
}

#[test]
fn x64_partial_return_write_splices_into_covering_return_register() {
    let rax = reg(0x0, 8);
    let eax = reg(0x0, 4);
    let ax = reg(0x0, 2);
    let ah = reg(0x1, 1);
    let edi = reg(0x38, 4);
    let dl = reg(0x10, 1);
    let rsp = reg(0x20, 8);
    let rip = reg(0x288, 8);

    let make_fn = |partial_op: PcodeOp| PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            ops: vec![
                pop(
                    0,
                    0x1000,
                    PcodeOpcode::Copy,
                    Some(eax.clone()),
                    vec![edi.clone()],
                ),
                pop(
                    1,
                    0x1000,
                    PcodeOpcode::IntZExt,
                    Some(rax.clone()),
                    vec![eax.clone()],
                ),
                partial_op,
                pop(
                    3,
                    0x1008,
                    PcodeOpcode::Load,
                    Some(rip.clone()),
                    vec![Varnode::constant(0, 4), rsp.clone()],
                ),
                pop(4, 0x1008, PcodeOpcode::Return, None, vec![rip.clone()]),
            ],
            successors: vec![],
        }],
    };
    let options = preview_options_with_cspec(MlilPreviewOptions {
        is_64bit: true,
        pointer_size: 8,
        format: "ELF64".to_string(),
        sections: vec![(0x1000, 0x2000)],
        calling_convention: CallingConvention::SystemVAmd64,
        ..Default::default()
    });

    // `mov eax, edi; mov ah, dl; ret` must preserve both the untouched bytes of
    // `eax` and the updated byte in `ah`.
    let ah_pcode = make_fn(pop(2, 0x1004, PcodeOpcode::Copy, Some(ah), vec![dl]));
    let ah_code =
        render_mlil_preview(&ah_pcode, "splice_ah", 0x1000, &options).expect("render splice_ah");
    assert!(
        ah_code.contains("-65281") || ah_code.contains("ff00ff"),
        "expected ah splice mask in:\n{ah_code}"
    );
    assert!(
        ah_code.contains("<< 8"),
        "expected ah shifted by 8 in:\n{ah_code}"
    );

    // `mov eax, edi; mov ax, 0x1234; ret` must keep the upper half of `eax`.
    let ax_pcode = make_fn(pop(
        2,
        0x1004,
        PcodeOpcode::Copy,
        Some(ax),
        vec![Varnode::constant(0x1234, 2)],
    ));
    let ax_code =
        render_mlil_preview(&ax_pcode, "splice_ax", 0x1000, &options).expect("render splice_ax");
    assert!(
        ax_code.contains("-65536") || ax_code.contains("ffff0000"),
        "expected ax splice mask in:\n{ax_code}"
    );
}

#[test]
fn recovers_whole_vector_return_and_rejects_zeroing_store_or_scalar() {
    let reg = |offset, size| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let constant = |value, size| Varnode::constant(value, size);
    let sysv_options = preview_options_with_cspec(MlilPreviewOptions {
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "ELF64".to_string(),
        image_base: 0x1000,
        sections: vec![(0x1000, 0x2000)],
        calling_convention: CallingConvention::SystemVAmd64,
        ..Default::default()
    });
    let xmm0 = reg(0x1200, 16);
    let xmm1 = reg(0x1240, 16);
    let rsi = reg(0x30, 8);
    let rdi = reg(0x38, 8);
    let rax = reg(0x0, 8);
    let rsp = reg(0x20, 8);
    let rip = reg(0x288, 8);
    let load_ret_addr = PcodeOp {
        seq_num: 8,
        opcode: PcodeOpcode::Load,
        address: 0x1008,
        output: Some(rip.clone()),
        inputs: vec![constant(3, 8), rsp],
        asm_mnemonic: None,
    };
    let ret_op = PcodeOp {
        seq_num: 9,
        opcode: PcodeOpcode::Return,
        address: 0x1008,
        output: None,
        inputs: vec![rip],
        asm_mnemonic: None,
    };

    // 1. x86-64 `pxor xmm1, xmm0; ret` recovers the vector return expression.
    let pcode_xor = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntXor,
                    address: 0x1000,
                    output: Some(xmm0.clone()),
                    inputs: vec![xmm0.clone(), xmm1.clone()],
                    asm_mnemonic: None,
                },
                load_ret_addr.clone(),
                ret_op.clone(),
            ],
        }],
    };
    let mut b = PreviewBuilder::new(&pcode_xor, &sysv_options, None);
    let got = b
        .lower_return_terminator(0, &pcode_xor.blocks[0], 2)
        .expect("vector xor return");
    assert!(got.is_some(), "expected vector return for pxor xmm1, xmm0");
    let rendered = format!("{got:?}");
    assert!(
        rendered.contains("xmm") || rendered.contains("Xor"),
        "expected vector xor expression, got: {rendered}"
    );

    // 2. Negative control: self-clearing `pxor xmm0, xmm0; ret` stays void.
    let pcode_zero = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntXor,
                    address: 0x1000,
                    output: Some(xmm0.clone()),
                    inputs: vec![xmm0.clone(), xmm0.clone()],
                    asm_mnemonic: None,
                },
                load_ret_addr.clone(),
                ret_op.clone(),
            ],
        }],
    };
    let mut b = PreviewBuilder::new(&pcode_zero, &sysv_options, None);
    let got = b
        .lower_return_terminator(0, &pcode_zero.blocks[0], 2)
        .expect("zeroing return");
    assert!(
        got.is_none(),
        "self-clearing pxor must stay void, got: {got:?}"
    );

    // 3. Negative control: `Load xmm0 <- [rsi]; Store [rdi] <- xmm0; ret` stays void.
    let pcode_copy = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Load,
                    address: 0x1000,
                    output: Some(xmm0.clone()),
                    inputs: vec![constant(3, 8), rsi],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Store,
                    address: 0x1004,
                    output: None,
                    inputs: vec![constant(3, 8), rdi, xmm0.clone()],
                    asm_mnemonic: None,
                },
                load_ret_addr.clone(),
                ret_op.clone(),
            ],
        }],
    };
    let mut b = PreviewBuilder::new(&pcode_copy, &sysv_options, None);
    let got = b
        .lower_return_terminator(0, &pcode_copy.blocks[0], 3)
        .expect("store-consumed vector return");
    assert!(
        got.is_none(),
        "vector flowing to later store must stay void, got: {got:?}"
    );

    // 4. Negative control: scalar primary return (`rax`) takes precedence.
    let pcode_scalar = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntXor,
                    address: 0x1000,
                    output: Some(xmm0.clone()),
                    inputs: vec![xmm0.clone(), xmm1],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1004,
                    output: Some(rax),
                    inputs: vec![constant(7, 8)],
                    asm_mnemonic: None,
                },
                load_ret_addr,
                ret_op,
            ],
        }],
    };
    let mut b = PreviewBuilder::new(&pcode_scalar, &sysv_options, None);
    let got = b
        .lower_return_terminator(0, &pcode_scalar.blocks[0], 3)
        .expect("scalar return precedence")
        .expect("expected scalar return");
    assert_eq!(
        format!("{got:?}"),
        "Const(7, Int { bits: 64, signed: false })"
    );

    // 5. AArch64 `CallOther` writing `v0:16` (e.g. `NEON_fpmuladd`) recovers return.
    let a64_options = preview_options_with_cspec(MlilPreviewOptions {
        is_64bit: true,
        is_big_endian: false,
        pointer_size: 8,
        format: "ELF64".to_string(),
        image_base: 0x1000,
        sections: vec![(0x1000, 0x2000)],
        calling_convention: CallingConvention::AArch64,
        ..Default::default()
    });
    let v0 = reg(0x5000, 16);
    let v1 = reg(0x5020, 16);
    let v2 = reg(0x5040, 16);
    let pcode_fma = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::CallOther,
                    address: 0x1000,
                    output: Some(v0.clone()),
                    inputs: vec![constant(0xb3, 4), v0, v2, v1, constant(4, 1)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1000,
                    output: Some(reg(0x5010, 8)),
                    inputs: vec![constant(0, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x1004,
                    output: None,
                    inputs: vec![reg(0x40f0, 8)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let mut b = PreviewBuilder::new(&pcode_fma, &a64_options, None);
    let got = b
        .lower_return_terminator(0, &pcode_fma.blocks[0], 2)
        .expect("aarch64 vector CallOther return");
    assert!(
        got.is_some(),
        "expected vector return for AArch64 CallOther writing v0:16"
    );
    let rendered = format!("{got:?}");
    assert!(
        !rendered.contains("x30") && !rendered.contains("Const(0"),
        "expected real vector CallOther return, got: {rendered}"
    );
}

/// The sign of a half widened by it, `cdqe; ret`, filled the high half with
/// ones: `(unsigned __int128)G << 64 | (unsigned __int128)(long long)(int)v`.
#[test]
fn halves_of_a_return_pair_do_not_reach_into_each_other() {
    let int = |bits, signed| NirType::Int { bits, signed };
    let cast = |ty, expr| PreHirExpr::Cast {
        ty,
        expr: Box::new(expr),
    };
    let half = |name: &str, signed| {
        let narrow = cast(int(32, signed), PreHirExpr::Var(name.to_string()));
        cast(int(64, signed), narrow)
    };
    let pcode = PcodeFunction { blocks: vec![] };
    let options = preview_options_with_cspec(MlilPreviewOptions::default());
    let builder = PreviewBuilder::new(&pcode, &options, None);
    let pair = builder.compose_return_pair(half("low", true), half("high", false), 8, 128);

    let wide = |expr| cast(int(128, false), expr);
    let high = test_binary(
        PreHirBinaryOp::Shl,
        wide(half("high", false)),
        PreHirExpr::Const(64, int(128, false)),
        int(128, false),
    );
    let low = wide(cast(int(64, false), half("low", true)));
    assert_eq!(
        pair,
        test_binary(PreHirBinaryOp::Or, high, low, int(128, false))
    );
}
