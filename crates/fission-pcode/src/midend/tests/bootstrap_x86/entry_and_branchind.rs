//! Bootstrap x86 preview tests: entry-register parameter handling and branchind lowering.

use super::*;

#[test]
fn preview_suppresses_entrypoint_register_alias_params() {
    let code = render_returning_entry(false);
    assert!(code.contains("entrypoint(void)"), "{code}");
    assert!(!code.contains("param_1"), "{code}");
}

#[test]
fn returning_export_keeps_entry_register_alias_params() {
    let code = render_returning_entry(true);
    assert!(code.contains("param_1"), "{code}");
    assert!(!code.contains("entrypoint(void)"), "{code}");
}

fn render_returning_entry(export: bool) -> String {
    let mut options = preview_options_win64();
    options.calling_convention = CallingConvention::WindowsX64;
    let runtime_reg = |offset, size| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140001000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140001000,
                    output: Some(runtime_reg(0x38, 4)),
                    inputs: vec![runtime_reg(0x08, 4)],
                    asm_mnemonic: Some("MOV EDI,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x140001002,
                    output: None,
                    inputs: vec![cst(0, 8), runtime_reg(0x38, 4)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let binary = LoadedBinaryBuilder::new("entry.exe".to_string(), DataBuffer::Heap(vec![0; 64]))
        .format("PE64")
        .add_function(fission_loader::loader::FunctionInfo {
            address: 0x140001000,
            name: "entrypoint".into(),
            kind: Some("code".into()),
            is_export: export,
            size: 4,
            ..Default::default()
        })
        .entry_point(0x140001000)
        .image_base(0x140000000)
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x140001000,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: 64,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("test binary builds");

    render_mlil_preview_with_binary_and_context(
        &func,
        "entrypoint",
        0x140001000,
        &options,
        Some(&binary),
        None,
        None,
    )
    .expect("preview render")
}

#[test]
fn preview_keeps_params_for_zero_entry_relocatable_function() {
    let options = preview_options_for(CallingConvention::AArch64);

    let runtime_reg = |offset, size| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let tmp = uniq(0x500, 8);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0,
                    output: Some(tmp.clone()),
                    inputs: vec![runtime_reg(0x4000, 8)],
                    asm_mnemonic: Some("MOV X8,X0".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 4,
                    output: None,
                    inputs: vec![runtime_reg(0x40f0, 8), tmp],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let binary =
        LoadedBinaryBuilder::new("llvm_smoke.o".to_string(), DataBuffer::Heap(vec![0; 64]))
            .format("Mach-O 64")
            .entry_point(0)
            .image_base(0)
            .is_64bit(true)
            .add_section(SectionInfo {
                name: "__text".to_string(),
                virtual_address: 0,
                virtual_size: 0x40,
                file_offset: 0,
                file_size: 0x40,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .build()
            .expect("test binary builds");

    let code = render_mlil_preview_with_binary_and_context(
        &func,
        "llvm_smoke",
        0,
        &options,
        Some(&binary),
        None,
        None,
    )
    .expect("preview render");

    assert!(
        code.contains("llvm_smoke(unsigned long long param_1)"),
        "{code}"
    );
    assert!(code.contains("return param_1;"), "{code}");
    assert!(!code.contains("w0"), "{code}");
}

#[test]
fn preview_tolerates_branchind_without_targets() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x405000,
            successors: vec![],
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::BranchInd,
                address: 0x405000,
                output: None,
                inputs: vec![reg(0x00, 4)],
                asm_mnemonic: Some("JMP EAX".to_string()),
            }],
        }],
    };

    let code = render_mechanical_preview(
        &func,
        "x86_branchind_unsupported",
        0x405000,
        &preview_options_x86(),
    )
    .expect("preview render");
    assert!(code.contains("__fission_branchind("), "{code}");
}

#[test]
fn preview_branchind_with_successors_sets_default_target() {
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x405010,
                successors: vec![1, 2],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::BranchInd,
                    address: 0x405010,
                    output: None,
                    inputs: vec![reg(0x00, 4)],
                    asm_mnemonic: Some("JMP EAX".to_string()),
                }],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x405020,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x405020,
                    output: None,
                    inputs: vec![cst(0, 4), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x405030,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x405030,
                    output: None,
                    inputs: vec![cst(0, 4), cst(1, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let options = preview_options_x86();
    let mut builder = PreviewBuilder::new(&func, &options, None);
    match builder
        .lower_block_terminator(0)
        .expect("terminator lowering")
    {
        LoweredTerminator::Switch {
            targets,
            default_target,
            ..
        } => {
            assert_eq!(targets, vec![0x405020, 0x405030]);
            assert_eq!(default_target, Some(0x405020));
        }
        other => panic!("expected switch terminator, got {other:?}"),
    }
}

#[test]
fn preview_branchind_with_duplicate_successors_preserves_case_ordinals() {
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x405110,
                successors: vec![1, 1, 2, 1],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::BranchInd,
                    address: 0x405110,
                    output: None,
                    inputs: vec![reg(0x00, 4)],
                    asm_mnemonic: Some("JMP EAX".to_string()),
                }],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x405120,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x405120,
                    output: None,
                    inputs: vec![cst(0, 4), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x405130,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x405130,
                    output: None,
                    inputs: vec![cst(0, 4), cst(1, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let options = preview_options_x86();
    let mut builder = PreviewBuilder::new(&func, &options, None);
    match builder
        .lower_block_terminator(0)
        .expect("terminator lowering")
    {
        LoweredTerminator::Switch {
            targets,
            default_target,
            ..
        } => {
            assert_eq!(targets, vec![0x405120, 0x405120, 0x405130, 0x405120]);
            assert_eq!(default_target, Some(0x405120));
        }
        other => panic!("expected switch terminator, got {other:?}"),
    }
}

#[test]
fn preview_branchind_without_successors_recovers_constant_target() {
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x405100,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::BranchInd,
                    address: 0x405100,
                    output: None,
                    inputs: vec![cst(0x405120, 8)],
                    asm_mnemonic: Some("JMP [CONST]".to_string()),
                }],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x405120,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x405120,
                    output: None,
                    inputs: vec![cst(0, 4), cst(2, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let options = preview_options_x86();
    let mut builder = PreviewBuilder::new(&func, &options, None);
    match builder
        .lower_block_terminator(0)
        .expect("terminator lowering")
    {
        LoweredTerminator::Unsupported {
            evidence,
            target_expr,
        } => {
            assert_eq!(evidence.surface, IndirectControlSurface::DispatcherLike);
            assert_eq!(
                evidence.failure_family,
                UnsupportedControlFamily::NonStructuralDispatcher
            );
            assert_eq!(evidence.successor_targets, vec![0x405120]);
            assert!(target_expr.is_some());
        }
        other => panic!("expected dispatcher surface, got {other:?}"),
    }
}

#[test]
fn preview_tolerates_unresolved_direct_branch_target() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x406000,
            successors: vec![],
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Branch,
                address: 0x406000,
                output: None,
                inputs: vec![cst(0x405000, 8)],
                asm_mnemonic: Some("JMP 0x405000".to_string()),
            }],
        }],
    };

    let code = render_mechanical_preview(
        &func,
        "x86_unresolved_direct_branch",
        0x406000,
        &preview_options_x86(),
    )
    .expect("preview render");
    assert!(code.contains("__fission_branchind("), "{code}");
}
