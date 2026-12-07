use super::*;
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};

#[test]
fn preview_supports_pe_x86_single_block() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x401000,
            successors: vec![],
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Return,
                address: 0x401000,
                output: None,
                inputs: vec![cst(0, 4), cst(7, 4)],
                asm_mnemonic: None,
            }],
        }],
    };

    let code = render_mlil_preview(&func, "x86_ret", 0x401000, &preview_options_x86())
        .expect("preview render");
    assert!(code.contains("return 7;"), "{code}");
}

#[test]
fn preview_supports_pe_x86_multiblock_direct_target_branch() {
    let cond = uniq(0x360, 1);
    let direct_target = Varnode {
        space_id: 1,
        offset: 0x4020,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x4000,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x4000,
                        output: Some(cond.clone()),
                        inputs: vec![reg(0x08, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x4001,
                        output: None,
                        inputs: vec![direct_target, cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x4010,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x4010,
                    output: None,
                    inputs: vec![cst(0, 4), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x4020,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x4020,
                    output: None,
                    inputs: vec![cst(0, 4), cst(1, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code = crate::midend::render_mechanical_preview(
        &func,
        "x86_branchy",
        0x4000,
        &preview_options_x86(),
    )
    .expect("preview render");
    assert!(code.contains("return 0;"), "{code}");
    assert!(code.contains("return 1;"), "{code}");
}

#[test]
fn preview_lowers_x64_return_join_through_non_return_register_source() {
    let edi = reg(0x38, 4);
    let eax = reg(0x00, 4);
    let rax = reg(0x00, 8);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x140001000,
                successors: vec![1],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x140001000,
                        output: Some(edi.clone()),
                        inputs: vec![cst(5, 4)],
                        asm_mnemonic: Some("LEA EDI,[RBP + 1]".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0x140001004,
                        output: None,
                        inputs: vec![Varnode {
                            space_id: REGISTER_SPACE_ID,
                            offset: 0x140001010,
                            size: 8,
                            is_constant: false,
                            constant_val: 0,
                        }],
                        asm_mnemonic: Some("JMP 0x140001010".to_string()),
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x140001010,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x140001010,
                        output: Some(eax.clone()),
                        inputs: vec![edi],
                        asm_mnemonic: Some("MOV EAX,EDI".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::IntZExt,
                        address: 0x140001010,
                        output: Some(rax),
                        inputs: vec![eax],
                        asm_mnemonic: Some("MOV EAX,EDI".to_string()),
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Return,
                        address: 0x140001012,
                        output: None,
                        inputs: vec![cst(0, 8)],
                        asm_mnemonic: Some("RET".to_string()),
                    },
                ],
            },
        ],
    };

    let code = render_mlil_preview(&func, "x64_return_join", 0x140001000, &preview_options())
        .expect("preview render");
    assert!(code.contains("return 5;"), "{code}");
}

#[test]
fn preview_names_x86_general_purpose_registers() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x402000,
            successors: vec![],
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Return,
                address: 0x402000,
                output: None,
                inputs: vec![cst(0, 4), reg(0x00, 4)],
                asm_mnemonic: None,
            }],
        }],
    };

    let code = render_mlil_preview(&func, "x86_reg", 0x402000, &preview_options_x86())
        .expect("preview render");
    assert!(code.contains("return eax;"), "{code}");
}

#[test]
fn preview_x64_ret_stack_target_is_not_return_value() {
    let ret_target = uniq(0x500, 8);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140002000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Load,
                    address: 0x140002000,
                    output: Some(ret_target.clone()),
                    inputs: vec![cst(0, 8), reg(0x20, 8)],
                    asm_mnemonic: Some("MOV RAX,qword ptr [RSP]".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x140002001,
                    output: None,
                    inputs: vec![cst(0, 8), ret_target],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "x64_void_ret", 0x140002000, &preview_options())
        .expect("preview render");
    assert!(code.contains("void x64_void_ret(void)"), "{code}");
    assert!(code.contains("return;"), "{code}");
    assert!(!code.contains("return *"), "{code}");
    assert!(!code.contains("var_"), "{code}");
}

#[test]
fn preview_x64_ret_prefers_abi_return_register_over_stack_target() {
    let ret_target = uniq(0x508, 8);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140002100,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140002100,
                    output: Some(reg(0x00, 8)),
                    inputs: vec![cst(42, 8)],
                    asm_mnemonic: Some("MOV RAX,0x2a".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Load,
                    address: 0x140002101,
                    output: Some(ret_target.clone()),
                    inputs: vec![cst(0, 8), reg(0x20, 8)],
                    asm_mnemonic: Some("MOV RCX,qword ptr [RSP]".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x140002102,
                    output: None,
                    inputs: vec![cst(0, 8), ret_target],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "x64_value_ret", 0x140002100, &preview_options())
        .expect("preview render");
    assert!(
        code.contains("return 42;") || (code.contains("= 42;") && code.contains("return ")),
        "{code}"
    );
    assert!(!code.contains("return *"), "{code}");
}

#[test]
fn preview_proven_void_call_clobber_is_not_a_source_return() {
    let ret_target = uniq(0x50c, 8);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140002180,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140002180,
                    output: Some(reg(0x00, 8)),
                    inputs: vec![cst(42, 8)],
                    asm_mnemonic: Some("MOV RAX,0x2a".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Call,
                    address: 0x140002187,
                    output: None,
                    inputs: vec![cst(0x140007000, 8)],
                    asm_mnemonic: Some("CALL release".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Load,
                    address: 0x14000218c,
                    output: Some(ret_target.clone()),
                    inputs: vec![cst(0, 8), reg(0x20, 8)],
                    asm_mnemonic: Some("MOV RCX,qword ptr [RSP]".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Return,
                    address: 0x14000218d,
                    output: None,
                    inputs: vec![cst(0, 8), ret_target],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x140007000,
        CallTargetRef {
            address: Some(0x140007000),
            symbol: "release".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );
    context
        .call_result_is_source_value
        .insert("release".to_string(), false);

    let code = render_mlil_preview_with_context(
        &func,
        "x64_proven_void_call",
        0x140002180,
        &preview_options(),
        Some(&context),
    )
    .expect("preview render");
    assert!(code.contains("void x64_proven_void_call(void)"), "{code}");
    assert!(code.contains("release();"), "{code}");
    assert!(code.contains("return;"), "{code}");
    assert!(!code.contains("return 42;"), "{code}");
}

#[test]
fn preview_proven_void_call_does_not_hide_post_call_return_def() {
    let ret_target = uniq(0x50e, 8);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1400021c0,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Call,
                    address: 0x1400021c0,
                    output: None,
                    inputs: vec![cst(0x140007000, 8)],
                    asm_mnemonic: Some("CALL release".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1400021c5,
                    output: Some(reg(0x00, 8)),
                    inputs: vec![cst(7, 8)],
                    asm_mnemonic: Some("MOV RAX,7".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Load,
                    address: 0x1400021cc,
                    output: Some(ret_target.clone()),
                    inputs: vec![cst(0, 8), reg(0x20, 8)],
                    asm_mnemonic: Some("MOV RCX,qword ptr [RSP]".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Return,
                    address: 0x1400021cd,
                    output: None,
                    inputs: vec![cst(0, 8), ret_target],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x140007000,
        CallTargetRef {
            address: Some(0x140007000),
            symbol: "release".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );
    context
        .call_result_is_source_value
        .insert("release".to_string(), false);

    let code = crate::midend::render_mechanical_preview_with_context(
        &func,
        "x64_proven_void_call_then_value",
        0x1400021c0,
        &preview_options(),
        Some(&context),
    )
    .expect("preview render");
    assert!(code.contains("return 7;"), "{code}");
    assert!(
        code.contains("unsigned long long x64_proven_void_call_then_value(void)"),
        "{code}"
    );
}

#[test]
fn preview_x64_ret_recovers_single_predecessor_return_register() {
    let ret_target = uniq(0x510, 8);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x140002200,
                successors: vec![1],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x140002200,
                        output: Some(reg(0x00, 8)),
                        inputs: vec![cst(7, 8)],
                        asm_mnemonic: Some("MOV RAX,7".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0x140002207,
                        output: None,
                        inputs: vec![cst(0x140002210, 8)],
                        asm_mnemonic: Some("JMP 0x140002210".to_string()),
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x140002210,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Load,
                        address: 0x140002210,
                        output: Some(ret_target.clone()),
                        inputs: vec![cst(0, 8), reg(0x20, 8)],
                        asm_mnemonic: Some("MOV RCX,qword ptr [RSP]".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Return,
                        address: 0x140002211,
                        output: None,
                        inputs: vec![cst(0, 8), ret_target],
                        asm_mnemonic: Some("RET".to_string()),
                    },
                ],
            },
        ],
    };

    let code = render_mlil_preview(
        &func,
        "x64_predecessor_value_ret",
        0x140002200,
        &preview_options_win64(),
    )
    .expect("preview render");
    assert!(
        code.contains("return 7;") || (code.contains("= 7;") && code.contains("return ")),
        "{code}"
    );
    assert!(!code.contains("return;"), "{code}");
    assert!(!code.contains("return *"), "{code}");
}

#[test]
fn preview_x64_ret_recovers_predecessor_computed_return_register() {
    let ret_target = uniq(0x518, 8);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x140002300,
                successors: vec![1],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x140002300,
                        output: Some(reg(0x00, 4)),
                        inputs: vec![reg(0x08, 4), cst(5, 4)],
                        asm_mnemonic: Some("LEA EAX,[RCX+5]".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0x140002303,
                        output: None,
                        inputs: vec![cst(0x140002310, 8)],
                        asm_mnemonic: Some("JMP 0x140002310".to_string()),
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x140002310,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Load,
                        address: 0x140002310,
                        output: Some(ret_target.clone()),
                        inputs: vec![cst(0, 8), reg(0x20, 8)],
                        asm_mnemonic: Some("MOV RCX,qword ptr [RSP]".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Return,
                        address: 0x140002311,
                        output: None,
                        inputs: vec![cst(0, 8), ret_target],
                        asm_mnemonic: Some("RET".to_string()),
                    },
                ],
            },
        ],
    };

    let output = render_nir_with_context_output(
        &func,
        "x64_predecessor_computed_value_ret",
        0x140002300,
        &preview_options_win64(),
        None,
        None,
    )
    .expect("preview render");
    let code = output.code;
    assert!(code.contains("return param_1 + 5;"), "{code}");
    assert!(!code.contains("return;"), "{code}");
    assert!(!code.contains("return *"), "{code}");
}

#[test]
fn preview_uses_entry_register_alias_for_non_abi_register() {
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
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x140001000,
                successors: vec![1],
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
                        opcode: PcodeOpcode::Branch,
                        address: 0x140001002,
                        output: None,
                        inputs: vec![cst(0x140001010, 8)],
                        asm_mnemonic: Some("JMP 0x140001010".to_string()),
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x140001010,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x140001010,
                    output: None,
                    inputs: vec![cst(0, 8), runtime_reg(0x38, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code = render_mlil_preview(&func, "win64_entry_alias", 0x140001000, &options)
        .expect("preview render");
    assert!(
        code.contains("uint win64_entry_alias(uint param_1)"),
        "{code}"
    );
    assert!(code.contains("return param_1;"), "{code}");
    assert!(
        !code.contains("return rdi;") && !code.contains("return edi;"),
        "{code}"
    );
}

#[test]
fn preview_inlines_lea_register_return() {
    let mut options = preview_options_win64();
    options.calling_convention = CallingConvention::WindowsX64;
    let runtime_reg = |offset, size| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let tmp = |offset, size| Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140001450,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntMult,
                    address: 0x140001450,
                    output: Some(tmp(0x1000, 8)),
                    inputs: vec![runtime_reg(0x10, 8), cst(1, 8)],
                    asm_mnemonic: Some("LEA".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x140001450,
                    output: Some(tmp(0x1008, 8)),
                    inputs: vec![runtime_reg(0x08, 8), tmp(0x1000, 8)],
                    asm_mnemonic: Some("LEA".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::SubPiece,
                    address: 0x140001450,
                    output: Some(runtime_reg(0x00, 4)),
                    inputs: vec![tmp(0x1008, 8), cst(0, 4)],
                    asm_mnemonic: Some("LEA".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::IntZExt,
                    address: 0x140001450,
                    output: Some(runtime_reg(0x00, 8)),
                    inputs: vec![runtime_reg(0x00, 4)],
                    asm_mnemonic: Some("LEA".to_string()),
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Load,
                    address: 0x140001453,
                    output: Some(runtime_reg(0x288, 8)),
                    inputs: vec![cst(3, 8), runtime_reg(0x20, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
                PcodeOp {
                    seq_num: 5,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x140001453,
                    output: Some(runtime_reg(0x20, 8)),
                    inputs: vec![runtime_reg(0x20, 8), cst(8, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
                PcodeOp {
                    seq_num: 6,
                    opcode: PcodeOpcode::Return,
                    address: 0x140001453,
                    output: None,
                    inputs: vec![cst(3, 8), runtime_reg(0x288, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let output =
        render_nir_with_context_output(&func, "lea_add", 0x140001450, &options, None, None)
            .expect("preview render");
    let code = output.code;
    // Win64 register args surface as pointer-width integers on the HIR profile.
    assert!(
        code.contains("lea_add(int param_1, int param_2)")
            || code.contains("lea_add(long long param_1, long long param_2)"),
        "{code}"
    );
    assert!(code.contains("param_1 + param_2"), "{code}");
    assert!(!code.contains("*var_"), "{code}");
}

#[test]
fn preview_inlines_read_modify_write_register_return() {
    let mut options = preview_options_win64();
    options.calling_convention = CallingConvention::WindowsX64;
    let runtime_reg = |offset, size| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let tmp = |offset, size| Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140001850,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntMult,
                    address: 0x140001853,
                    output: Some(tmp(0x9300, 8)),
                    inputs: vec![runtime_reg(0x08, 8), cst(4, 8)],
                    asm_mnemonic: Some("LEA".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x140001853,
                    output: Some(tmp(0x9500, 8)),
                    inputs: vec![runtime_reg(0x08, 8), tmp(0x9300, 8)],
                    asm_mnemonic: Some("LEA".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::SubPiece,
                    address: 0x140001853,
                    output: Some(runtime_reg(0x00, 4)),
                    inputs: vec![tmp(0x9500, 8), cst(0, 4)],
                    asm_mnemonic: Some("LEA".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::IntZExt,
                    address: 0x140001853,
                    output: Some(runtime_reg(0x00, 8)),
                    inputs: vec![runtime_reg(0x00, 4)],
                    asm_mnemonic: Some("LEA".to_string()),
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x140001856,
                    output: Some(runtime_reg(0x00, 4)),
                    inputs: vec![runtime_reg(0x00, 4), runtime_reg(0x00, 4)],
                    asm_mnemonic: Some("ADD EAX,EAX".to_string()),
                },
                PcodeOp {
                    seq_num: 5,
                    opcode: PcodeOpcode::IntZExt,
                    address: 0x140001856,
                    output: Some(runtime_reg(0x00, 8)),
                    inputs: vec![runtime_reg(0x00, 4)],
                    asm_mnemonic: Some("ADD EAX,EAX".to_string()),
                },
                PcodeOp {
                    seq_num: 6,
                    opcode: PcodeOpcode::Load,
                    address: 0x140001863,
                    output: Some(runtime_reg(0x288, 8)),
                    inputs: vec![cst(3, 8), runtime_reg(0x20, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
                PcodeOp {
                    seq_num: 7,
                    opcode: PcodeOpcode::Return,
                    address: 0x140001863,
                    output: None,
                    inputs: vec![cst(3, 8), runtime_reg(0x288, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let code =
        render_mlil_preview(&func, "lea_double", 0x140001850, &options).expect("preview render");
    assert!(code.contains("param_1"), "{code}");
    assert!(!code.contains("tmp_0"), "{code}");
    assert!(!code.contains("*var_"), "{code}");
}

#[test]
fn preview_refines_win64_param_width_from_later_subregister_use() {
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
            start_address: 0x140001880,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140001880,
                    output: Some(uniq(0x4f900, 8)),
                    inputs: vec![runtime_reg(0x80, 8)],
                    asm_mnemonic: Some("PUSH R8".to_string()),
                },
                PcodeOp {
                    // The stack-pointer half of the same `push`. This fixture
                    // carried only the Copy, which the old asm-text prologue
                    // scan accepted because it read the label instead of the
                    // p-code; a real push also decrements the stack pointer.
                    seq_num: 0,
                    opcode: PcodeOpcode::IntSub,
                    address: 0x140001880,
                    output: Some(reg(0x20, 8)),
                    inputs: vec![reg(0x20, 8), cst(8, 8)],
                    asm_mnemonic: Some("PUSH R8".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntSExt,
                    address: 0x140001881,
                    output: Some(runtime_reg(0x00, 8)),
                    inputs: vec![runtime_reg(0x80, 4)],
                    asm_mnemonic: Some("MOVSXD RAX,R8D".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Load,
                    address: 0x140001882,
                    output: Some(runtime_reg(0x288, 8)),
                    inputs: vec![cst(3, 8), runtime_reg(0x20, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Return,
                    address: 0x140001882,
                    output: None,
                    inputs: vec![cst(3, 8), runtime_reg(0x288, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let code =
        render_mlil_preview(&func, "narrow_param", 0x140001880, &options).expect("preview render");
    assert!(code.contains("int param_3"), "{code}");
    assert!(!code.contains("long long param_3"), "{code}");
}

#[test]
fn preview_projects_narrow_read_from_wide_register_write() {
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
            start_address: 0x140001900,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140001900,
                    output: Some(runtime_reg(0x10, 8)),
                    inputs: vec![cst(0, 8)],
                    asm_mnemonic: Some("MOV EDX,0".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140001905,
                    output: Some(runtime_reg(0x00, 4)),
                    inputs: vec![runtime_reg(0x10, 4)],
                    asm_mnemonic: Some("MOV EAX,EDX".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::IntZExt,
                    address: 0x140001905,
                    output: Some(runtime_reg(0x00, 8)),
                    inputs: vec![runtime_reg(0x00, 4)],
                    asm_mnemonic: Some("MOV EAX,EDX".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Load,
                    address: 0x140001906,
                    output: Some(runtime_reg(0x288, 8)),
                    inputs: vec![cst(3, 8), runtime_reg(0x20, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Return,
                    address: 0x140001906,
                    output: None,
                    inputs: vec![cst(3, 8), runtime_reg(0x288, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "wide_to_narrow", 0x140001900, &options)
        .expect("preview render");
    assert!(
        code.contains("return 0;") || (code.contains("= 0;") && code.contains("return ")),
        "{code}"
    );
    assert!(!code.contains("param_2"), "{code}");
}

#[test]
fn preview_projects_wide_read_from_zero_extending_narrow_register_write() {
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
            start_address: 0x140001920,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140001920,
                    output: Some(runtime_reg(0x10, 4)),
                    inputs: vec![cst(7, 4)],
                    asm_mnemonic: Some("MOV EDX,7".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140001925,
                    output: Some(runtime_reg(0x00, 8)),
                    inputs: vec![runtime_reg(0x10, 8)],
                    asm_mnemonic: Some("MOV RAX,RDX".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x140001926,
                    output: None,
                    inputs: vec![cst(0, 8), runtime_reg(0x00, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "narrow_to_wide", 0x140001920, &options)
        .expect("preview render");
    assert!(
        code.contains("return 7;") || code.contains("return (unsigned long long)7;"),
        "{code}"
    );
    assert!(!code.contains("param_2"), "{code}");
    assert!(!code.contains("return rdx;"), "{code}");
}

#[test]
fn preview_recovers_stack_slot_from_rust_sleigh_rsp_space() {
    let mut options = preview_options_win64();
    options.calling_convention = CallingConvention::WindowsX64;
    let runtime_reg = |offset, size| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let rsp = runtime_reg(0x20, 8);
    let rax = runtime_reg(0x00, 8);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140001940,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntSub,
                    address: 0x140001940,
                    output: Some(rsp.clone()),
                    inputs: vec![rsp.clone(), cst(8, 8)],
                    asm_mnemonic: Some("PUSH RBX".to_string()),
                },
                PcodeOp {
                    // The stack-pointer half of the same `push`. This fixture
                    // carried only the Copy, which the old asm-text prologue
                    // scan accepted because it read the label instead of the
                    // p-code; a real push also decrements the stack pointer.
                    seq_num: 0,
                    opcode: PcodeOpcode::IntSub,
                    address: 0x140001940,
                    output: Some(reg(0x20, 8)),
                    inputs: vec![reg(0x20, 8), cst(8, 8)],
                    asm_mnemonic: Some("PUSH RBX".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Store,
                    address: 0x140001940,
                    output: None,
                    inputs: vec![cst(3, 8), rsp.clone(), cst(42, 8)],
                    asm_mnemonic: Some("PUSH RBX".to_string()),
                },
                PcodeOp {
                    // The stack-pointer half of the same `push`. This fixture
                    // carried only the Copy, which the old asm-text prologue
                    // scan accepted because it read the label instead of the
                    // p-code; a real push also decrements the stack pointer.
                    seq_num: 1,
                    opcode: PcodeOpcode::IntSub,
                    address: 0x140001940,
                    output: Some(reg(0x20, 8)),
                    inputs: vec![reg(0x20, 8), cst(8, 8)],
                    asm_mnemonic: Some("PUSH RBX".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Load,
                    address: 0x140001941,
                    output: Some(rax.clone()),
                    inputs: vec![cst(3, 8), rsp.clone()],
                    asm_mnemonic: Some("MOV RAX,qword ptr [RSP]".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Return,
                    address: 0x140001942,
                    output: None,
                    inputs: vec![cst(3, 8), rax],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "rust_sleigh_rsp_slot", 0x140001940, &options)
        .expect("preview render");
    assert!(!code.contains("rsp ="), "{code}");
    assert!(!code.contains("var_20"), "{code}");
    assert!(!code.contains("undefined *"), "{code}");
    assert!(
        code.contains("local_") || code.contains("return 42;"),
        "{code}"
    );
}

#[test]
fn preview_lowers_register_xor_self_to_zero() {
    let mut options = preview_options_win64();
    options.calling_convention = CallingConvention::WindowsX64;
    let runtime_reg = |offset, size| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let r12 = runtime_reg(0xa0, 8);
    let rax = runtime_reg(0x00, 8);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140001960,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntXor,
                    address: 0x140001960,
                    output: Some(r12.clone()),
                    inputs: vec![r12.clone(), r12],
                    asm_mnemonic: Some("XOR R12D,R12D".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140001962,
                    output: Some(rax.clone()),
                    inputs: vec![runtime_reg(0xa0, 8)],
                    asm_mnemonic: Some("MOV RAX,R12".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x140001963,
                    output: None,
                    inputs: vec![cst(3, 8), rax],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let code =
        render_mlil_preview(&func, "xor_self_zero", 0x140001960, &options).expect("preview render");
    assert!(
        code.contains("return 0;") || (code.contains("= 0;") && code.contains("return ")),
        "{code}"
    );
    assert!(!code.contains("r12"), "{code}");
}

#[test]
fn preview_projects_cross_space_gpr32_write_to_rust_sleigh_gpr64_read() {
    let mut options = preview_options_win64();
    options.calling_convention = CallingConvention::WindowsX64;
    let runtime_reg = |offset, size| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let unique_reg = |index: u64, size| Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset: crate::arch::x86::X86_REG_BASE + index * 8,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let ebp = unique_reg(5, 4);
    let rbp = runtime_reg(0x28, 8);
    let rax = runtime_reg(0x00, 8);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140001970,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140001970,
                    output: Some(ebp),
                    inputs: vec![cst(9, 4)],
                    asm_mnemonic: Some("MOV EBP,9".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140001974,
                    output: Some(rax.clone()),
                    inputs: vec![rbp.clone()],
                    asm_mnemonic: Some("MOV RAX,RBP".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x140001975,
                    output: None,
                    inputs: vec![cst(3, 8), rax],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "cross_space_gpr_alias", 0x140001970, &options)
        .expect("preview render");
    assert!(
        code.contains("return 9;") || code.contains("return (unsigned long long)9;"),
        "{code}"
    );
    assert!(!code.contains("rbp"), "{code}");
}

#[test]
fn preview_structures_intra_instruction_conditional_return_copy() {
    let mut options = preview_options_win64();
    options.calling_convention = CallingConvention::WindowsX64;
    let runtime_reg = |offset, size| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let tmp = |offset, size| Varnode {
        space_id: UNIQUE_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x140001460,
                successors: vec![2, 1],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntLess,
                        address: 0x140001460,
                        output: Some(tmp(0x2000, 1)),
                        inputs: vec![runtime_reg(0x08, 4), runtime_reg(0x10, 4)],
                        asm_mnemonic: Some("CMP".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Copy,
                        address: 0x140001462,
                        output: Some(runtime_reg(0x00, 4)),
                        inputs: vec![runtime_reg(0x10, 4)],
                        asm_mnemonic: Some("CMOV".to_string()),
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x140001464,
                        output: None,
                        inputs: vec![tmp(0x140001467, 8), tmp(0x2000, 1)],
                        asm_mnemonic: Some("CBRANCH".to_string()),
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x140001464,
                successors: vec![2],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140001464,
                    output: Some(runtime_reg(0x00, 4)),
                    inputs: vec![runtime_reg(0x08, 4)],
                    asm_mnemonic: Some("CMOV".to_string()),
                }],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x140001467,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Load,
                        address: 0x140001467,
                        output: Some(runtime_reg(0x288, 8)),
                        inputs: vec![cst(3, 8), runtime_reg(0x20, 8)],
                        asm_mnemonic: Some("RET".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Return,
                        address: 0x140001467,
                        output: None,
                        inputs: vec![cst(3, 8), runtime_reg(0x288, 8)],
                        asm_mnemonic: Some("RET".to_string()),
                    },
                ],
            },
        ],
    };

    let code =
        crate::midend::render_mechanical_preview(&func, "conditional_max", 0x140001460, &options)
            .expect("preview render");
    // The guard may come out either way round: the branch says "if a < b keep
    // b", and inverting it to "if a > b keep a" is the same function. What has
    // to hold is that the guard compares the two parameters and its arm
    // returns the one that comparison selected -- a swapped arm is the bug
    // this catches, and that survives the inversion.
    let flat = code.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(
        flat.contains("if (param_1 < param_2) { return param_2; }")
            || flat.contains("if (param_1 > param_2) { return param_1; }"),
        "{code}"
    );
    assert!(code.contains("return param_1;"), "{code}");
    assert!(code.contains("return param_2;"), "{code}");
    // The conditional copy is the whole point: it must not land in a
    // temporary, and the stack slot it reads must not become a dereference.
    assert!(!code.contains("uVar"), "{code}");
    assert!(!code.contains("*var_"), "{code}");
}

#[test]
fn preview_suppresses_entrypoint_register_alias_params() {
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

    let code = render_mlil_preview_with_binary_and_context(
        &func,
        "entrypoint",
        0x140001000,
        &options,
        Some(&binary),
        None,
        None,
    )
    .expect("preview render");
    assert!(code.contains("entrypoint(void)"), "{code}");
    assert!(!code.contains("param_1"), "{code}");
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

#[test]
fn preview_known_forward_external_direct_branch_becomes_tail_call() {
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
                inputs: vec![cst(0x407000, 8)],
                asm_mnemonic: Some("JMP 0x407000".to_string()),
            }],
        }],
    };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x407000,
        CallTargetRef {
            address: Some(0x407000),
            symbol: "external_tail".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );

    let code = render_mechanical_preview_with_context(
        &func,
        "x86_forward_external_direct_branch",
        0x406000,
        &preview_options_x86(),
        Some(&context),
    )
    .expect("preview render");
    assert!(
        code.contains("return external_tail();"),
        "direct-address tail call must render with `return` -- control leaves the \
         function permanently, it doesn't fall through:\n{code}"
    );
    assert!(!code.contains("__fission_branchind("), "{code}");
    assert!(!code.contains("goto block_406000;"), "{code}");
}

/// A direct `jmp` out of the function to an address whose name the type context holds
/// only in `call_targets` (how an ELF PLT stub is named) is a tail call, exactly as when
/// the name is in `call_target_refs`.
fn render_direct_external_branch(configure: impl FnOnce(&mut PreviewTypeContext)) -> String {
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
                inputs: vec![cst(0x407000, 8)],
                asm_mnemonic: Some("JMP 0x407000".to_string()),
            }],
        }],
    };
    let mut context = PreviewTypeContext::default();
    configure(&mut context);
    render_mechanical_preview_with_context(
        &func,
        "x86_plt_tail",
        0x406000,
        &preview_options_x86(),
        Some(&context),
    )
    .expect("preview render")
}

#[test]
fn preview_branch_to_a_stub_named_only_in_call_targets_is_a_tail_call() {
    let code = render_direct_external_branch(|context| {
        context.call_targets.insert(0x407000, "puts".to_string());
    });
    assert!(code.contains("return puts();"), "{code}");
    assert!(!code.contains("__fission_branchind("), "{code}");
}

#[test]
fn preview_branch_to_an_ambiguously_named_stub_is_not_guessed() {
    let code = render_direct_external_branch(|context| {
        context.call_targets.insert(0x407000, "puts".to_string());
        context.ambiguous_call_targets.insert(0x407000);
    });
    assert!(!code.contains("return puts();"), "{code}");
}

/// A stripped binary's `jmp helper`: the target is the entry of a function
/// the loader found but no symbol names, so it has no `call_target_refs`
/// identity and is printed through `global_names` as `sub_<address>`, the
/// way `NirRenderOptions::from_loaded_binary` names unnamed function entries.
/// `entry_is_function` decides whether the binary lists a function there.
fn render_branch_to_unnamed_entry(
    options: MlilPreviewOptions,
    arg_reg: Option<Varnode>,
    entry_is_function: bool,
    context: PreviewTypeContext,
) -> String {
    let (base, target) = (0x406000_u64, 0x407000_u64);
    let mut ops = Vec::new();
    if let Some(arg_reg) = arg_reg {
        ops.push(PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::Copy,
            address: base,
            output: Some(arg_reg.clone()),
            inputs: vec![cst(7, arg_reg.size)],
            asm_mnemonic: Some("MOV arg,0x7".to_string()),
        });
    }
    ops.push(PcodeOp {
        seq_num: ops.len() as u32,
        opcode: PcodeOpcode::Branch,
        address: base + 5,
        output: None,
        inputs: vec![cst(target as i64, options.pointer_size)],
        asm_mnemonic: Some("JMP 0x407000".to_string()),
    });
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: base,
            successors: vec![],
            ops,
        }],
    };
    let mut options = options;
    options
        .global_names
        .insert(target, format!("sub_{target:x}"));
    let functions = [base]
        .into_iter()
        .chain(entry_is_function.then_some(target))
        .map(|address| fission_loader::loader::FunctionInfo {
            address,
            size: 0x10,
            ..Default::default()
        });
    let binary = LoadedBinaryBuilder::new("stripped".to_string(), DataBuffer::Heap(vec![0; 64]))
        .format("ELF")
        .image_base(0x400000)
        .is_64bit(options.is_64bit)
        .add_functions(functions)
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: base,
            virtual_size: 0x2000,
            file_offset: 0,
            file_size: 0x40,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("test binary builds");
    render_mlil_preview_with_binary_and_context(
        &func,
        "stripped_tail",
        base,
        &options,
        Some(&binary),
        Some(&context),
        None,
    )
    .expect("preview render")
}

#[test]
fn preview_direct_branch_to_unnamed_function_entry_is_a_tail_call() {
    // i686 gcc -O2: `jmp helper` to a static function of a stripped binary.
    let code = render_branch_to_unnamed_entry(
        preview_options_x86(),
        None,
        true,
        PreviewTypeContext::default(),
    );
    assert!(code.contains("return sub_407000();"), "{code}");
    assert!(!code.contains("(*)())("), "{code}");
    // The callee is no data object either.
    assert!(!code.contains(" sub_407000;"), "{code}");
}

#[test]
fn preview_direct_branch_to_unnamed_function_entry_recovers_its_args() {
    // The same identity lets the tail call's staged arguments be recovered,
    // as for a named callee.
    let rcx = reg(0x08, 8);
    let code = render_branch_to_unnamed_entry(
        preview_options_win64(),
        Some(rcx),
        true,
        PreviewTypeContext::default(),
    );
    assert!(code.contains("return sub_407000(7);"), "{code}");
}

#[test]
fn preview_direct_branch_to_an_ambiguous_unnamed_entry_is_not_guessed() {
    // The entry is listed, but the address has several identities: naming
    // it `sub_407000` would pick one of them, so the jump keeps its surface.
    let mut context = PreviewTypeContext::default();
    context.ambiguous_call_targets.insert(0x407000);
    let code = render_branch_to_unnamed_entry(preview_options_x86(), None, true, context);
    assert!(!code.contains("return sub_407000();"), "{code}");
}

#[test]
fn preview_direct_branch_to_a_non_entry_is_not_named_a_call() {
    // Negative control: the address names no function entry, so the jump is
    // not proven to be a call and keeps its indirect-transfer surface.
    let code = render_branch_to_unnamed_entry(
        preview_options_x86(),
        None,
        false,
        PreviewTypeContext::default(),
    );
    assert!(!code.contains("return sub_407000();"), "{code}");
}

#[test]
fn preview_proven_void_external_tail_call_is_expr_then_bare_return() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x406100,
            successors: vec![],
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Branch,
                address: 0x406100,
                output: None,
                inputs: vec![cst(0x407000, 8)],
                asm_mnemonic: Some("JMP release".to_string()),
            }],
        }],
    };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x407000,
        CallTargetRef {
            address: Some(0x407000),
            symbol: "release".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );
    context
        .call_result_is_source_value
        .insert("release".to_string(), false);

    let code = render_mlil_preview_with_context(
        &func,
        "x86_proven_void_tail_call",
        0x406100,
        &preview_options_x86(),
        Some(&context),
    )
    .expect("preview render");
    assert!(
        code.contains("void x86_proven_void_tail_call(void)"),
        "{code}"
    );
    assert!(code.contains("release();"), "{code}");
    assert!(code.contains("return;"), "{code}");
    assert!(!code.contains("return release();"), "{code}");
}

#[test]
fn preview_known_external_tail_call_recovers_same_block_register_arg() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140006000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140006000,
                    output: Some(reg(0x08, 8)),
                    inputs: vec![cst(0x140005000, 8)],
                    asm_mnemonic: Some("LEA RCX,[callback]".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Branch,
                    address: 0x140006007,
                    output: None,
                    inputs: vec![cst(0x140007000, 8)],
                    asm_mnemonic: Some("JMP external_tail".to_string()),
                },
            ],
        }],
    };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x140005000,
        CallTargetRef {
            address: Some(0x140005000),
            symbol: "callback".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );
    context.call_target_refs.insert(
        0x140007000,
        CallTargetRef {
            address: Some(0x140007000),
            symbol: "external_tail".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );

    let code = render_mechanical_preview_with_context(
        &func,
        "x64_known_external_tail_arg",
        0x140006000,
        &preview_options_win64(),
        Some(&context),
    )
    .expect("preview render");
    assert!(
        code.contains("return external_tail(callback);"),
        "direct-address tail call with a recovered argument must still render \
         with `return`:\n{code}"
    );
    assert!(!code.contains("__fission_branchind("), "{code}");
}

#[test]
fn preview_recovers_cross_block_rust_sleigh_register_call_arg() {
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
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x140006100,
                successors: vec![1],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x140006100,
                        output: Some(runtime_reg(0x08, 4)),
                        inputs: vec![cst(7, 4)],
                        asm_mnemonic: Some("MOV ECX,7".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0x140006105,
                        output: None,
                        inputs: vec![cst(0x140006110, 8)],
                        asm_mnemonic: Some("JMP 0x140006110".to_string()),
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x140006110,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Call,
                        address: 0x140006110,
                        output: None,
                        inputs: vec![cst(0x140007000, 8)],
                        asm_mnemonic: Some("CALL external_call".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Return,
                        address: 0x140006115,
                        output: None,
                        inputs: vec![cst(0, 8)],
                        asm_mnemonic: Some("RET".to_string()),
                    },
                ],
            },
        ],
    };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x140007000,
        CallTargetRef {
            address: Some(0x140007000),
            symbol: "external_call".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );

    let code = render_mlil_preview_with_context(
        &func,
        "x64_cross_block_call_arg",
        0x140006100,
        &options,
        Some(&context),
    )
    .expect("preview render");
    assert!(code.contains("external_call(7);"), "{code}");
    // The argument has to survive at the call site. The `extern` declaration
    // the unit now emits for an undefined callee also spells empty parens --
    // deliberately, since the signature is unknown -- so the statement, not
    // the whole render, is what must not lose the argument.
    assert!(
        !code.lines().any(|line| line.trim() == "external_call();"),
        "{code}"
    );
}

#[test]
fn preview_recovers_win64_stack_args_when_unique_address_scratch_is_reused() {
    let addr_tmp = uniq(0x9d00, 8);
    let value_tmp = uniq(0xd400, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140006200,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140006200,
                    output: Some(reg(0x08, 8)),
                    inputs: vec![cst(0x140004000, 8)],
                    asm_mnemonic: Some("LEA RCX,[fmt]".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140006207,
                    output: Some(reg(0x10, 8)),
                    inputs: vec![cst(15, 8)],
                    asm_mnemonic: Some("MOV EDX,0xf".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Copy,
                    address: 0x14000620c,
                    output: Some(reg(0x80, 8)),
                    inputs: vec![cst(10, 8)],
                    asm_mnemonic: Some("MOV R8D,0xa".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140006212,
                    output: Some(reg(0x88, 8)),
                    inputs: vec![cst(55, 8)],
                    asm_mnemonic: Some("MOV R9D,0x37".to_string()),
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x140006218,
                    output: Some(addr_tmp.clone()),
                    inputs: vec![cst(0x28, 8), reg(0x20, 8)],
                    asm_mnemonic: Some("MOV dword ptr [RSP + 0x28],0x14".to_string()),
                },
                PcodeOp {
                    seq_num: 5,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140006218,
                    output: Some(value_tmp.clone()),
                    inputs: vec![cst(20, 4)],
                    asm_mnemonic: Some("MOV dword ptr [RSP + 0x28],0x14".to_string()),
                },
                PcodeOp {
                    seq_num: 6,
                    opcode: PcodeOpcode::Store,
                    address: 0x140006218,
                    output: None,
                    inputs: vec![cst(3, 4), addr_tmp.clone(), value_tmp.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 7,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x140006220,
                    output: Some(addr_tmp.clone()),
                    inputs: vec![cst(0x20, 8), reg(0x20, 8)],
                    asm_mnemonic: Some("MOV dword ptr [RSP + 0x20],0xf".to_string()),
                },
                PcodeOp {
                    seq_num: 8,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140006220,
                    output: Some(value_tmp.clone()),
                    inputs: vec![cst(15, 4)],
                    asm_mnemonic: Some("MOV dword ptr [RSP + 0x20],0xf".to_string()),
                },
                PcodeOp {
                    seq_num: 9,
                    opcode: PcodeOpcode::Store,
                    address: 0x140006220,
                    output: None,
                    inputs: vec![cst(3, 4), addr_tmp, value_tmp],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 10,
                    opcode: PcodeOpcode::Call,
                    address: 0x140006228,
                    output: None,
                    inputs: vec![cst(0x140007000, 8)],
                    asm_mnemonic: Some("CALL printf".to_string()),
                },
                PcodeOp {
                    seq_num: 11,
                    opcode: PcodeOpcode::Return,
                    address: 0x14000622d,
                    output: None,
                    inputs: vec![cst(0, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x140004000,
        CallTargetRef {
            address: Some(0x140004000),
            symbol: "fmt".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Reference,
            confidence: 100,
        },
    );
    context.call_target_refs.insert(
        0x140007000,
        CallTargetRef {
            address: Some(0x140007000),
            symbol: "printf".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );

    let code = render_mlil_preview_with_context(
        &func,
        "x64_reused_unique_stack_args",
        0x140006200,
        &preview_options_win64(),
        Some(&context),
    )
    .expect("preview render");
    assert!(
        code.contains("printf(5368725504, 15, 10, 55, 15, 20);"),
        "{code}"
    );
}

#[test]
fn preview_recovers_win64_register_arg_from_live_call_result() {
    let addr_tmp = uniq(0x9e00, 8);
    let value_tmp = uniq(0xd500, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140006300,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140006300,
                    output: Some(reg(0x08, 8)),
                    inputs: vec![cst(10, 8)],
                    asm_mnemonic: Some("MOV RCX,0xa".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Call,
                    address: 0x140006305,
                    output: None,
                    inputs: vec![cst(0x140007100, 8)],
                    asm_mnemonic: Some("CALL fibonacci".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Copy,
                    address: 0x14000630a,
                    output: Some(reg(0x08, 8)),
                    inputs: vec![cst(0x140004000, 8)],
                    asm_mnemonic: Some("LEA RCX,[fmt]".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140006311,
                    output: Some(reg(0x10, 8)),
                    inputs: vec![cst(15, 8)],
                    asm_mnemonic: Some("MOV RDX,0xf".to_string()),
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140006316,
                    output: Some(reg(0x80, 8)),
                    inputs: vec![cst(10, 8)],
                    asm_mnemonic: Some("MOV R8,0xa".to_string()),
                },
                PcodeOp {
                    seq_num: 5,
                    opcode: PcodeOpcode::Copy,
                    address: 0x14000631c,
                    output: Some(reg(0x88, 4)),
                    inputs: vec![reg(0x00, 4)],
                    asm_mnemonic: Some("MOV R9D,EAX".to_string()),
                },
                PcodeOp {
                    seq_num: 6,
                    opcode: PcodeOpcode::IntZExt,
                    address: 0x14000631c,
                    output: Some(reg(0x88, 8)),
                    inputs: vec![reg(0x88, 4)],
                    asm_mnemonic: Some("MOV R9D,EAX".to_string()),
                },
                PcodeOp {
                    seq_num: 7,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x14000631d,
                    output: Some(addr_tmp.clone()),
                    inputs: vec![cst(0x28, 8), reg(0x20, 8)],
                    asm_mnemonic: Some("MOV dword ptr [RSP + 0x28],0x14".to_string()),
                },
                PcodeOp {
                    seq_num: 8,
                    opcode: PcodeOpcode::Copy,
                    address: 0x14000631d,
                    output: Some(value_tmp.clone()),
                    inputs: vec![cst(20, 4)],
                    asm_mnemonic: Some("MOV dword ptr [RSP + 0x28],0x14".to_string()),
                },
                PcodeOp {
                    seq_num: 9,
                    opcode: PcodeOpcode::Store,
                    address: 0x14000631d,
                    output: None,
                    inputs: vec![cst(3, 4), addr_tmp.clone(), value_tmp.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 10,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x14000631e,
                    output: Some(addr_tmp.clone()),
                    inputs: vec![cst(0x20, 8), reg(0x20, 8)],
                    asm_mnemonic: Some("MOV dword ptr [RSP + 0x20],0xf".to_string()),
                },
                PcodeOp {
                    seq_num: 11,
                    opcode: PcodeOpcode::Copy,
                    address: 0x14000631e,
                    output: Some(value_tmp.clone()),
                    inputs: vec![cst(15, 4)],
                    asm_mnemonic: Some("MOV dword ptr [RSP + 0x20],0xf".to_string()),
                },
                PcodeOp {
                    seq_num: 12,
                    opcode: PcodeOpcode::Store,
                    address: 0x14000631e,
                    output: None,
                    inputs: vec![cst(3, 4), addr_tmp, value_tmp],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 13,
                    opcode: PcodeOpcode::Call,
                    address: 0x14000631f,
                    output: None,
                    inputs: vec![cst(0x140007000, 8)],
                    asm_mnemonic: Some("CALL printf".to_string()),
                },
                PcodeOp {
                    seq_num: 14,
                    opcode: PcodeOpcode::Return,
                    address: 0x140006324,
                    output: None,
                    inputs: vec![cst(0, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x140004000,
        CallTargetRef {
            address: Some(0x140004000),
            symbol: "fmt".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Reference,
            confidence: 100,
        },
    );
    context.call_target_refs.insert(
        0x140007000,
        CallTargetRef {
            address: Some(0x140007000),
            symbol: "printf".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );
    context.call_target_refs.insert(
        0x140007100,
        CallTargetRef {
            address: Some(0x140007100),
            symbol: "fibonacci".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );

    let output = render_nir_with_context_output(
        &func,
        "x64_live_call_result_arg",
        0x140006300,
        &preview_options_win64(),
        Some(&context),
        None,
    )
    .expect("preview render");
    let code = output.code;
    // Call targets recovered (fibonacci / printf). Full CSE of the live call
    // result into the printf argument list is HIR-quality polish; accept either
    // fully inlined or temp-mediated forms that keep the recovered names.
    assert!(code.contains("fibonacci("), "{code}");
    assert!(code.contains("printf("), "{code}");
    let through_a_variable = code
        .lines()
        .find_map(|line| line.trim().strip_suffix(" = fibonacci(10);"))
        .is_some_and(|result| {
            code.lines()
                .any(|line| line.contains("printf(") && line.contains(result))
        });
    assert!(
        code.contains("printf(5368725504, 15, 10, (unsigned long long)fibonacci(10), 15, 20);")
            || through_a_variable,
        "{code}"
    );
    assert!(!code.contains("FUN_"), "{code}");
}

#[test]
fn preview_recovers_win64_printf_stack_args_with_reused_addr_temp() {
    let addr_tmp = uniq(0x9d00, 8);
    let value_tmp = uniq(0xd400, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140002d00,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x140002d0e,
                    output: Some(addr_tmp.clone()),
                    inputs: vec![cst(0x28, 8), reg(0x20, 8)],
                    asm_mnemonic: Some("MOV dword ptr [RSP + 0X28],0X14".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140002d0e,
                    output: Some(value_tmp.clone()),
                    inputs: vec![cst(20, 4)],
                    asm_mnemonic: Some("MOV dword ptr [RSP + 0X28],0X14".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Store,
                    address: 0x140002d0e,
                    output: None,
                    inputs: vec![cst(3, 4), addr_tmp.clone(), value_tmp.clone()],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x140002d16,
                    output: Some(addr_tmp.clone()),
                    inputs: vec![cst(0x20, 8), reg(0x20, 8)],
                    asm_mnemonic: Some("MOV dword ptr [RSP + 0X20],0XF".to_string()),
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140002d16,
                    output: Some(value_tmp.clone()),
                    inputs: vec![cst(15, 4)],
                    asm_mnemonic: Some("MOV dword ptr [RSP + 0X20],0XF".to_string()),
                },
                PcodeOp {
                    seq_num: 5,
                    opcode: PcodeOpcode::Store,
                    address: 0x140002d16,
                    output: None,
                    inputs: vec![cst(3, 4), addr_tmp, value_tmp],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 6,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140002d09,
                    output: Some(reg(0x10, 8)),
                    inputs: vec![cst(15, 8)],
                    asm_mnemonic: Some("MOV RDX,0xf".to_string()),
                },
                PcodeOp {
                    seq_num: 7,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140002d03,
                    output: Some(reg(0x80, 8)),
                    inputs: vec![cst(10, 8)],
                    asm_mnemonic: Some("MOV R8,0xa".to_string()),
                },
                PcodeOp {
                    seq_num: 8,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140002d21,
                    output: Some(reg(0x8, 8)),
                    inputs: vec![cst(0x140004000, 8)],
                    asm_mnemonic: Some("LEA RCX,[fmt]".to_string()),
                },
                PcodeOp {
                    seq_num: 9,
                    opcode: PcodeOpcode::Call,
                    address: 0x140002d28,
                    output: None,
                    inputs: vec![cst(0x140002a40, 8)],
                    asm_mnemonic: Some("CALL printf".to_string()),
                },
                PcodeOp {
                    seq_num: 10,
                    opcode: PcodeOpcode::Return,
                    address: 0x140002d33,
                    output: None,
                    inputs: vec![cst(0, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x140004000,
        CallTargetRef {
            address: Some(0x140004000),
            symbol: "fmt".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Reference,
            confidence: 100,
        },
    );
    context.call_target_refs.insert(
        0x140002a40,
        CallTargetRef {
            address: Some(0x140002a40),
            symbol: "printf".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );

    let code = render_mlil_preview_with_context(
        &func,
        "x64_reused_addr_temp_printf_stack",
        0x140002d00,
        &preview_options_win64(),
        Some(&context),
    )
    .expect("preview render");
    assert!(
        code.contains("printf(5368725504, 15, 10, 15, 20);")
            || code.contains("printf(5368725504, 15, 10, 15, 20,"),
        "{code}"
    );
}

#[test]
fn preview_unresolved_direct_branch_with_single_successor_uses_successor_target() {
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x406100,
                successors: vec![1],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Branch,
                    address: 0x406100,
                    output: None,
                    inputs: vec![cst(0x499999, 8)],
                    asm_mnemonic: Some("JMP unresolved".to_string()),
                }],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x406110,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x406110,
                    output: None,
                    inputs: vec![cst(0, 4), cst(3, 4)],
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
        LoweredTerminator::Goto(target) => assert_eq!(target, 0x406110),
        other => panic!("expected goto terminator, got {other:?}"),
    }
}

#[test]
fn preview_branch_target_copy_wrapper_recovers_direct_target() {
    let wrapped_target = reg(0x00, 8);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x406200,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x406200,
                        output: Some(wrapped_target.clone()),
                        inputs: vec![cst(0x406220, 8)],
                        asm_mnemonic: Some("MOV target, 0x406220".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0x406201,
                        output: None,
                        inputs: vec![wrapped_target],
                        asm_mnemonic: Some("JMP wrapped_target".to_string()),
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x406220,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x406220,
                    output: None,
                    inputs: vec![cst(0, 4), cst(4, 4)],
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
        LoweredTerminator::Goto(target) => assert_eq!(target, 0x406220),
        other => panic!("expected goto terminator, got {other:?}"),
    }
}

#[test]
fn preview_cbranch_target_copy_wrapper_recovers_direct_target() {
    let wrapped_target = reg(0x00, 8);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x407100,
                successors: vec![1, 2],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x407100,
                        output: Some(wrapped_target.clone()),
                        inputs: vec![cst(0x407120, 8)],
                        asm_mnemonic: Some("MOV target, 0x407120".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x407101,
                        output: None,
                        inputs: vec![wrapped_target, reg(0x206, 1)],
                        asm_mnemonic: Some("JNZ wrapped_target".to_string()),
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x407110,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x407110,
                    output: None,
                    inputs: vec![cst(0, 4), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x407120,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x407120,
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
        LoweredTerminator::Cond {
            true_target,
            false_target,
            ..
        } => {
            assert_eq!(true_target, 0x407120);
            assert_eq!(false_target, Some(0x407110));
        }
        other => panic!("expected conditional terminator, got {other:?}"),
    }
}

#[test]
fn preview_branch_target_intadd_wrapper_recovers_direct_target() {
    let wrapped_target = Varnode {
        space_id: 3,
        offset: 0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let base_target = Varnode {
        space_id: 1,
        offset: 0x406300,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };

    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x4062e0,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x4062e0,
                        output: Some(wrapped_target.clone()),
                        inputs: vec![base_target, cst(0x20, 8)],
                        asm_mnemonic: Some("LEA target, base+0x20".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0x4062e1,
                        output: None,
                        inputs: vec![wrapped_target],
                        asm_mnemonic: Some("JMP target".to_string()),
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x406320,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x406320,
                    output: None,
                    inputs: vec![cst(0, 4), cst(5, 4)],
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
        LoweredTerminator::Goto(target) => assert_eq!(target, 0x406320),
        other => panic!("expected goto terminator, got {other:?}"),
    }
}

#[test]
fn preview_cbranch_target_intadd_wrapper_recovers_direct_target() {
    let wrapped_target = Varnode {
        space_id: 3,
        offset: 0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let base_target = Varnode {
        space_id: 1,
        offset: 0x407300,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };

    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x4072e0,
                successors: vec![1, 2],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x4072e0,
                        output: Some(wrapped_target.clone()),
                        inputs: vec![base_target, cst(0x20, 8)],
                        asm_mnemonic: Some("LEA target, base+0x20".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x4072e1,
                        output: None,
                        inputs: vec![wrapped_target, reg(0x206, 1)],
                        asm_mnemonic: Some("JNZ target".to_string()),
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x4072f0,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x4072f0,
                    output: None,
                    inputs: vec![cst(0, 4), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x407320,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x407320,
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
        LoweredTerminator::Cond {
            true_target,
            false_target,
            ..
        } => {
            assert_eq!(true_target, 0x407320);
            assert_eq!(false_target, Some(0x4072f0));
        }
        other => panic!("expected conditional terminator, got {other:?}"),
    }
}

#[test]
fn preview_branchind_single_target_degrades_to_dispatcher_surface() {
    let switch_var = Varnode {
        space_id: 3,
        offset: 0,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let target_addr = Varnode {
        space_id: 1,
        offset: 0x405220,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };

    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x405200,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Load,
                        address: 0x405200,
                        output: Some(switch_var.clone()),
                        inputs: vec![cst(0, 8), target_addr],
                        asm_mnemonic: Some("LOAD target from table".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::BranchInd,
                        address: 0x405201,
                        output: None,
                        inputs: vec![switch_var],
                        asm_mnemonic: Some("JMP_IND".to_string()),
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x405220,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x405220,
                    output: None,
                    inputs: vec![cst(0, 4), cst(6, 4)],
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
            assert_eq!(evidence.successor_targets, vec![0x405220]);
            assert!(target_expr.is_some());
        }
        other => panic!("expected dispatcher surface, got {other:?}"),
    }

    let code = render_mechanical_preview(
        &func,
        "dispatcher_single_target",
        0x405200,
        &preview_options_x86(),
    )
    .expect("preview render");
    assert!(code.contains("__fission_dispatcher_indirect("), "{code}");
}

#[test]
fn preview_branchind_self_loop_global_load_prefers_dispatcher_surface() {
    let switch_var = uniq(0x900, 8);

    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x405300,
            successors: vec![0],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Load,
                    address: 0x405300,
                    output: Some(switch_var.clone()),
                    inputs: vec![cst(0, 8), cst(0x401380, 8)],
                    asm_mnemonic: Some("LOAD dispatcher slot".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::BranchInd,
                    address: 0x405301,
                    output: None,
                    inputs: vec![switch_var],
                    asm_mnemonic: Some("JMP_IND".to_string()),
                },
            ],
        }],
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
            assert_eq!(evidence.successor_targets.len(), 1);
            assert!(target_expr.is_some());
        }
        other => panic!("expected dispatcher surface, got {other:?}"),
    }
    let stats = builder.preview_build_stats();
    assert_eq!(stats.dispatcher_shape_recovered_count, 1);
    assert_eq!(stats.indirect_target_set_refined_count, 1);

    let code = render_mechanical_preview(
        &func,
        "dispatcher_self_loop_global_load",
        0x405300,
        &preview_options_x86(),
    )
    .expect("preview render");
    assert!(code.contains("__fission_dispatcher_indirect("), "{code}");
    assert!(!code.contains("switch ("), "{code}");
}

#[test]
fn preview_unresolved_cbranch_uses_unique_non_fallthrough_successor() {
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x407000,
                successors: vec![1, 2],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x407000,
                    output: None,
                    inputs: vec![cst(0x4AAAAA, 8), reg(0x206, 1)],
                    asm_mnemonic: Some("JNZ unresolved".to_string()),
                }],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x407010,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x407010,
                    output: None,
                    inputs: vec![cst(0, 4), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x407020,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x407020,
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
        LoweredTerminator::Cond {
            true_target,
            false_target,
            ..
        } => {
            assert_eq!(true_target, 0x407020);
            assert_eq!(false_target, Some(0x407010));
        }
        other => panic!("expected conditional terminator, got {other:?}"),
    }
}

#[test]
fn preview_build_stats_records_structuring_duration() {
    let cond = uniq(0x361, 1);
    let direct_target = Varnode {
        space_id: 1,
        offset: 0x5020,
        size: 4,
        is_constant: false,
        constant_val: 0,
    };
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x5000,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x5000,
                        output: Some(cond.clone()),
                        inputs: vec![reg(0x08, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x5001,
                        output: None,
                        inputs: vec![direct_target, cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x5010,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x5010,
                    output: None,
                    inputs: vec![cst(0, 4), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x5020,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x5020,
                    output: None,
                    inputs: vec![cst(0, 4), cst(1, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let output = render_nir_with_context_output(
        &func,
        "x86_structuring_stats",
        0x5000,
        &preview_options_x86(),
        None,
        None,
    )
    .expect("preview render");
    let stats = output.build_stats.expect("preview build stats");
    assert_eq!(stats.max_structuring_scc_component_size, 1);
    assert!(stats.structuring_scc_component_count >= 1);
    assert!(stats.structuring_duration_ms <= stats.build_duration_ms);
}

#[test]
fn preview_build_stats_records_render_duration() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x503000,
            successors: vec![],
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Return,
                address: 0x503000,
                output: None,
                inputs: vec![cst(0, 4), cst(7, 4)],
                asm_mnemonic: None,
            }],
        }],
    };

    let start = std::time::Instant::now();
    let output = render_nir_with_context_output(
        &func,
        "x86_render_duration",
        0x503000,
        &preview_options_x86(),
        None,
        None,
    )
    .expect("preview render");
    let elapsed_ms = start.elapsed().as_millis() as usize;
    let stats = output.build_stats.expect("preview build stats");
    assert!(stats.render_duration_ms <= elapsed_ms);
}

#[test]
fn preview_build_stats_records_rendered_code_len() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x504000,
            successors: vec![],
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Return,
                address: 0x504000,
                output: None,
                inputs: vec![cst(0, 4), cst(9, 4)],
                asm_mnemonic: None,
            }],
        }],
    };

    let output = render_nir_with_context_output(
        &func,
        "x86_render_len",
        0x504000,
        &preview_options_x86(),
        None,
        None,
    )
    .expect("preview render");
    let stats = output.build_stats.expect("preview build stats");
    assert_eq!(stats.rendered_code_len, output.code.len());
}

#[test]
fn preview_build_stats_records_max_structuring_scc_component_size() {
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x505000,
                successors: vec![1, 2],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x505000,
                    output: None,
                    inputs: vec![cst(0x505020, 4), reg(0x206, 1)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x505010,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x505010,
                    output: None,
                    inputs: vec![cst(0, 4), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x505020,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x505020,
                    output: None,
                    inputs: vec![cst(0, 4), cst(1, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let output = render_nir_with_context_output(
        &func,
        "x86_scc_size",
        0x505000,
        &preview_options_x86(),
        None,
        None,
    )
    .expect("preview render");
    let stats = output.build_stats.expect("preview build stats");
    assert_eq!(stats.max_structuring_scc_component_size, 1);
}

/// Lower the condition of a single-block `cmp`/`jcc` fixture.
///
/// The fixtures carry only the compare block, so the `CBranch` target has no
/// block of its own. A branch target that lands outside the function no longer
/// collapses onto the nearest block below it, so give the fixture the landing
/// block a real function would have -- otherwise the terminator is `Unsupported`
/// and there is no condition to inspect.
fn lower_x86_cond_expr(func: &PcodeFunction) -> PreHirExpr {
    let mut func = func.clone();
    if let Some(target) = func.blocks[0]
        .ops
        .iter()
        .find(|op| op.opcode == PcodeOpcode::CBranch)
        .and_then(|op| op.inputs.first())
        .map(|vn| {
            if vn.is_constant {
                vn.constant_val as u64
            } else {
                vn.offset
            }
        })
        && !func.blocks.iter().any(|b| b.start_address == target)
    {
        func.blocks.push(PcodeBasicBlock {
            index: func.blocks.len() as u32,
            start_address: target,
            successors: vec![],
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Return,
                address: target,
                output: None,
                inputs: vec![cst(0, 4)],
                asm_mnemonic: None,
            }],
        });
    }
    let func = &func;
    let options = preview_options_for(CallingConvention::X86_32);
    let mut builder = PreviewBuilder::new(func, &options, None);
    match builder
        .lower_block_terminator(0)
        .expect("terminator lowering")
    {
        LoweredTerminator::Cond { cond, .. } => cond,
        other => panic!("expected conditional terminator, got {other:?}"),
    }
}

#[test]
fn preview_recovers_test_reg_reg_jz_as_eq_zero() {
    let tmp = uniq(0x300, 4);
    let zf = reg(0x206, 1);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x403000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntAnd,
                    address: 0x403000,
                    output: Some(tmp.clone()),
                    inputs: vec![reg(0x00, 4), reg(0x00, 4)],
                    asm_mnemonic: Some("TEST EAX,EAX".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntEqual,
                    address: 0x403000,
                    output: Some(zf.clone()),
                    inputs: vec![tmp, cst(0, 4)],
                    asm_mnemonic: Some("TEST EAX,EAX".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x403001,
                    output: None,
                    inputs: vec![cst(0x403100, 4), zf],
                    asm_mnemonic: Some("JZ 0x403100".to_string()),
                },
            ],
        }],
    };

    let cond = lower_x86_cond_expr(&func);
    assert_eq!(print_prehir_expr(&cond), "eax == 0");
}

#[test]
fn preview_recovers_test_reg_reg_jg_as_gt_zero() {
    let tmp = uniq(0x310, 4);
    let of = reg(0x20b, 1);
    let sf = reg(0x207, 1);
    let zf = reg(0x206, 1);
    let not_zf = uniq(0x311, 1);
    let of_eq_sf = uniq(0x312, 1);
    let cond_vn = uniq(0x313, 1);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x404000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x404000,
                    output: Some(of.clone()),
                    inputs: vec![cst(0, 1)],
                    asm_mnemonic: Some("TEST ECX,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntAnd,
                    address: 0x404000,
                    output: Some(tmp.clone()),
                    inputs: vec![reg(0x04, 4), reg(0x04, 4)],
                    asm_mnemonic: Some("TEST ECX,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::IntSLess,
                    address: 0x404000,
                    output: Some(sf.clone()),
                    inputs: vec![tmp.clone(), cst(0, 4)],
                    asm_mnemonic: Some("TEST ECX,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::IntEqual,
                    address: 0x404000,
                    output: Some(zf.clone()),
                    inputs: vec![tmp, cst(0, 4)],
                    asm_mnemonic: Some("TEST ECX,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::BoolNegate,
                    address: 0x404001,
                    output: Some(not_zf.clone()),
                    inputs: vec![zf],
                    asm_mnemonic: Some("JG 0x404100".to_string()),
                },
                PcodeOp {
                    seq_num: 5,
                    opcode: PcodeOpcode::IntEqual,
                    address: 0x404001,
                    output: Some(of_eq_sf.clone()),
                    inputs: vec![of, sf],
                    asm_mnemonic: Some("JG 0x404100".to_string()),
                },
                PcodeOp {
                    seq_num: 6,
                    opcode: PcodeOpcode::BoolAnd,
                    address: 0x404001,
                    output: Some(cond_vn.clone()),
                    inputs: vec![not_zf, of_eq_sf],
                    asm_mnemonic: Some("JG 0x404100".to_string()),
                },
                PcodeOp {
                    seq_num: 7,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x404001,
                    output: None,
                    inputs: vec![cst(0x404100, 4), cond_vn],
                    asm_mnemonic: Some("JG 0x404100".to_string()),
                },
            ],
        }],
    };

    let cond = lower_x86_cond_expr(&func);
    assert_eq!(print_prehir_expr(&cond), "0 < (int)ecx");
}

#[test]
fn preview_recovers_cmp_je_as_eq() {
    let diff = uniq(0x320, 4);
    let zf = reg(0x206, 1);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x405000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntSub,
                    address: 0x405000,
                    output: Some(diff.clone()),
                    inputs: vec![reg(0x00, 4), reg(0x04, 4)],
                    asm_mnemonic: Some("CMP EAX,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntEqual,
                    address: 0x405000,
                    output: Some(zf.clone()),
                    inputs: vec![diff, cst(0, 4)],
                    asm_mnemonic: Some("CMP EAX,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x405001,
                    output: None,
                    inputs: vec![cst(0x405100, 4), zf],
                    asm_mnemonic: Some("JE 0x405100".to_string()),
                },
            ],
        }],
    };

    let cond = lower_x86_cond_expr(&func);
    assert_eq!(print_prehir_expr(&cond), "eax == ecx");
}

#[test]
fn preview_recovers_cmp_jb_as_unsigned_lt() {
    let cf = reg(0x200, 1);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x406000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntLess,
                    address: 0x406000,
                    output: Some(cf.clone()),
                    inputs: vec![reg(0x00, 4), reg(0x04, 4)],
                    asm_mnemonic: Some("CMP EAX,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x406001,
                    output: None,
                    inputs: vec![cst(0x406100, 4), cf],
                    asm_mnemonic: Some("JB 0x406100".to_string()),
                },
            ],
        }],
    };

    let cond = lower_x86_cond_expr(&func);
    assert_eq!(print_prehir_expr(&cond), "eax < ecx");
}

#[test]
fn preview_recovers_cmp_jb_with_unsigned_compound_difference() {
    let diff = uniq(0x340, 4);
    let cf = reg(0x210, 1);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x406100,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntSub,
                    address: 0x406100,
                    output: Some(diff.clone()),
                    inputs: vec![reg(0x00, 4), cst(400, 4)],
                    asm_mnemonic: Some("SUB EAX,0x190".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntLess,
                    address: 0x406100,
                    output: Some(cf.clone()),
                    inputs: vec![diff, cst(100, 4)],
                    asm_mnemonic: Some("CMP EAX,0x64".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x406101,
                    output: None,
                    inputs: vec![cst(0x406200, 4), cf],
                    asm_mnemonic: Some("JB 0x406200".to_string()),
                },
            ],
        }],
    };

    let cond = lower_x86_cond_expr(&func);
    assert_eq!(print_prehir_expr(&cond), "(uint)(eax - 400) < 100");
}

#[test]
fn preview_recovers_cmp_jl_as_signed_lt() {
    let diff = uniq(0x330, 4);
    let sf = reg(0x207, 1);
    let of = reg(0x20b, 1);
    let cond_vn = uniq(0x331, 1);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x407000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntSub,
                    address: 0x407000,
                    output: Some(diff.clone()),
                    inputs: vec![reg(0x00, 4), reg(0x04, 4)],
                    asm_mnemonic: Some("CMP EAX,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntSLess,
                    address: 0x407000,
                    output: Some(sf.clone()),
                    inputs: vec![diff, cst(0, 4)],
                    asm_mnemonic: Some("CMP EAX,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::IntSBorrow,
                    address: 0x407000,
                    output: Some(of.clone()),
                    inputs: vec![reg(0x00, 4), reg(0x04, 4)],
                    asm_mnemonic: Some("CMP EAX,ECX".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::IntNotEqual,
                    address: 0x407001,
                    output: Some(cond_vn.clone()),
                    inputs: vec![sf, of],
                    asm_mnemonic: Some("JL 0x407100".to_string()),
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x407001,
                    output: None,
                    inputs: vec![cst(0x407100, 4), cond_vn],
                    asm_mnemonic: Some("JL 0x407100".to_string()),
                },
            ],
        }],
    };

    let cond = lower_x86_cond_expr(&func);
    assert_eq!(print_prehir_expr(&cond), "(int)eax < (int)ecx");
}

#[test]
fn preview_leaves_non_exact_branch_shape_as_generic_value() {
    let weird = uniq(0x340, 1);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x408000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::BoolXor,
                    address: 0x408000,
                    output: Some(weird.clone()),
                    inputs: vec![reg(0x206, 1), reg(0x207, 1)],
                    asm_mnemonic: Some("JCC".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x408001,
                    output: None,
                    inputs: vec![cst(0x408100, 4), weird],
                    asm_mnemonic: Some("JCC 0x408100".to_string()),
                },
            ],
        }],
    };

    let cond = lower_x86_cond_expr(&func);
    // Non-exact Jcc shape (BoolXor of flag bits) stays generic — but the
    // register-space flag bits must still keep distinct SLA names.
    assert_eq!(print_prehir_expr(&cond), "zf ^ sf");
}

/// A small integer is a small integer, even when an unmapped section's bytes
/// spell a word at that offset.
///
/// An ELF's `.shstrtab`, `.strtab` and `.comment` are never mapped, and every
/// one of them reports a virtual address of zero -- so any small constant
/// "lands" in whichever the loader lists first. Constant folding read it back
/// as a C string and rendered `raise(11)` as `raise(".interp")`: offset 11 of
/// the section-name table is where the name `.interp` happens to sit.
///
/// Rejecting only writable and executable sections was not enough. A section
/// with no permissions at all is neither, and that is exactly what these are.
#[test]
fn a_constant_is_not_read_out_of_an_unmapped_section() {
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
                    output: Some(runtime_reg(0x00, 8)),
                    inputs: vec![cst(11, 8)],
                    asm_mnemonic: Some("MOV RAX,11".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x140001008,
                    output: None,
                    inputs: vec![cst(0, 8), runtime_reg(0x00, 8)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    // Byte 11 onward spells `.interp`, preceded by a NUL so the run looks
    // like the start of a literal rather than a suffix pointer.
    let mut image = vec![0u8; 64];
    image[11..19].copy_from_slice(b".interp\0");
    let binary = LoadedBinaryBuilder::new("names.elf".to_string(), DataBuffer::Heap(image))
        .format("ELF64")
        .entry_point(0x140001000)
        .image_base(0x140000000)
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".shstrtab".to_string(),
            virtual_address: 0,
            virtual_size: 64,
            file_offset: 0,
            file_size: 64,
            is_executable: false,
            is_readable: false,
            is_writable: false,
        })
        .add_section(SectionInfo {
            name: ".text".to_string(),
            virtual_address: 0x140001000,
            virtual_size: 0x1000,
            file_offset: 0,
            file_size: 0,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("test binary builds");

    let code = render_mlil_preview_with_binary_and_context(
        &func,
        "signal_it",
        0x140001000,
        &options,
        Some(&binary),
        None,
        None,
    )
    .expect("preview render");
    assert!(!code.contains(".interp"), "{code}");
    assert!(code.contains("11"), "{code}");
}

/// The function `return <address>;`, rendered against an image whose
/// read-only `.rdata` holds `rdata`, with `address` at `offset` into it.
fn render_pointer_into_rdata(rdata: &[u8], offset: u64, format: &str) -> String {
    const RDATA: u64 = 0x140002000;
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
                    output: Some(runtime_reg(0x00, 8)),
                    inputs: vec![cst((RDATA + offset) as i64, 8)],
                    asm_mnemonic: Some("LEA RAX,[rdata]".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x140001008,
                    output: None,
                    inputs: vec![cst(0, 8), runtime_reg(0x00, 8)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let binary =
        LoadedBinaryBuilder::new("strings.bin".to_string(), DataBuffer::Heap(rdata.to_vec()))
            .format(format)
            .entry_point(0x140001000)
            .image_base(0x140000000)
            .is_64bit(true)
            .add_section(SectionInfo {
                name: ".rdata".to_string(),
                virtual_address: RDATA,
                virtual_size: rdata.len() as u64,
                file_offset: 0,
                file_size: rdata.len() as u64,
                is_executable: false,
                is_readable: true,
                is_writable: false,
            })
            .add_section(SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x140001000,
                virtual_size: 0x1000,
                file_offset: 0,
                file_size: 0,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .build()
            .expect("test binary builds");
    render_mlil_preview_with_binary_and_context(
        &func,
        "string_ref",
        0x140001000,
        &options,
        Some(&binary),
        None,
        None,
    )
    .expect("preview render")
}

/// `text` as UTF-16LE code units, preceded and followed by a zero unit.
fn utf16le_cell(text: &str) -> Vec<u8> {
    let mut bytes = vec![0, 0];
    bytes.extend(text.encode_utf16().flat_map(u16::to_le_bytes));
    bytes.extend([0, 0]);
    bytes
}

/// A pointer to UTF-16LE text is that text. Read a byte at a time, `L"path"`
/// (`70 00 61 00 ...`) stops at the first high byte: the call printed as
/// `GetEnvironmentVariableW("p")`, a different string from the program's.
#[test]
fn a_pointer_to_utf16_text_is_a_wide_literal_not_its_first_character() {
    let code = render_pointer_into_rdata(&utf16le_cell("path"), 2, "PE64");
    assert!(code.contains("L\"path\""), "{code}");
    assert!(!code.contains("\"p\""), "{code}");

    // Control characters the `strings` extractor accepts stay in the text.
    let code = render_pointer_into_rdata(&utf16le_cell("=\t "), 2, "PE64");
    assert!(code.contains("L\"=\\t \""), "{code}");

    // Where `wchar_t` is not 16 bits the bytes alone are not evidence for
    // UTF-16: a run of one-character byte strings is the likelier reading.
    let code = render_pointer_into_rdata(&utf16le_cell("path"), 2, "ELF64");
    assert!(code.contains("\"p\""), "{code}");
    assert!(!code.contains("u\""), "{code}");
    assert!(!code.contains("L\""), "{code}");
}

/// A UTF-16 string laid right after a byte string, with no padding, follows
/// that string's NUL rather than a zero code unit: `"...ExW"` then
/// `L"USER32.DLL"` is `45 78 57 00 | 55 00 53 00 ...`. It is still a whole
/// string -- the units before it pair printable ASCII bytes, never text.
/// Requiring a zero unit before it printed `LoadLibraryW("U")`.
#[test]
fn a_utf16_string_right_after_a_byte_string_is_whole() {
    // 18 bytes: the byte string ends on an even boundary, so the UTF-16 array
    // after it is 2-aligned with no padding, as in the binary this came from.
    let mut rdata = b"\0\0RegDeleteKeyExW\0".to_vec();
    let start = rdata.len() as u64;
    assert_eq!(start % 2, 0);
    rdata.extend("USER32.DLL".encode_utf16().flat_map(u16::to_le_bytes));
    rdata.extend([0, 0, 0, 0]);
    let code = render_pointer_into_rdata(&rdata, start, "PE64");
    assert!(code.contains("L\"USER32.DLL\""), "{code}");

    // Control: a pointer into the middle of `L"xpath"` reaches the zero unit
    // before `x` through text units only, so it is a tail, not `L"path"`.
    let rdata = utf16le_cell("xpath");
    let code = render_pointer_into_rdata(&rdata, 4, "PE64");
    assert!(!code.contains("L\"path\""), "{code}");
}

/// Negative controls: a real one-character byte string stays one./// Negative controls: a real one-character byte string stays one. Read as
/// UTF-16, `"p"` followed by the string `"abc"` would be `L"p\u{6261}..."`,
/// and a lone `70 00 00 00` is `"p"` and `L"p"` alike -- the bytes do not say
/// which, so the narrow reading the code already had stands.
#[test]
fn a_one_character_byte_string_is_not_read_as_utf16() {
    let code = render_pointer_into_rdata(b"\0\0p\0abc\0", 2, "PE64");
    assert!(code.contains("\"p\""), "{code}");
    assert!(!code.contains("L\""), "{code}");

    let code = render_pointer_into_rdata(b"\0\0p\0\0\0", 2, "PE64");
    assert!(code.contains("\"p\""), "{code}");
    assert!(!code.contains("L\""), "{code}");

    // Two adjacent one-character byte strings, `"A"` then `"B"`, at an odd
    // address: a UTF-16 array is 2-aligned, so this cannot be `L"AB"`.
    let code = render_pointer_into_rdata(b"\0A\0B\0\0\0", 1, "PE64");
    assert!(code.contains("\"A\""), "{code}");
    assert!(!code.contains("L\""), "{code}");

    // Byte data reads as Latin Extended-A: `01 01` is `U+0101`. With no ASCII
    // unit anywhere it is not text, and the constant stays a number.
    let code = render_pointer_into_rdata(b"\0\0\x01\x01\x01\x01\x01\x01\0\0", 2, "PE64");
    assert!(!code.contains("L\""), "{code}");

    // A longer byte string is never consulted as UTF-16 at all.
    let code = render_pointer_into_rdata(b"\0\0ol\0\0\0\0", 2, "PE64");
    assert!(code.contains("\"ol\""), "{code}");
    assert!(!code.contains("L\""), "{code}");
}

#[test]
fn preview_branchind_default_is_the_range_guard_exit_not_the_next_block() {
    // `cmp eax, 3; ja exit; jmp [table]` with table = {case0, exit, case2,
    // exit}: the compiler fills unused entries with the default label, which
    // is the guard's out-of-range edge. The block laid out after the
    // dispatch (case0) is a real case, not the default.
    let ret = |index: u32, address: u64, value: i64| PcodeBasicBlock {
        index,
        start_address: address,
        successors: vec![],
        ops: vec![PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::Return,
            address,
            output: None,
            inputs: vec![cst(0, 4), cst(value, 4)],
            asm_mnemonic: None,
        }],
    };
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x405000,
                successors: vec![1, 4],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntLess,
                        address: 0x405000,
                        output: Some(uniq(0x100, 1)),
                        inputs: vec![cst(3, 4), reg(0x00, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x405003,
                        output: None,
                        inputs: vec![cst(0x405040, 4), uniq(0x100, 1)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x405010,
                successors: vec![2, 4, 3, 4],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::BranchInd,
                    address: 0x405010,
                    output: None,
                    inputs: vec![reg(0x00, 4)],
                    asm_mnemonic: Some("JMP EAX".to_string()),
                }],
            },
            ret(2, 0x405020, 10),
            ret(3, 0x405030, 30),
            ret(4, 0x405040, 99),
        ],
    };

    let options = preview_options_x86();
    let mut builder = PreviewBuilder::new(&func, &options, None);
    match builder
        .lower_block_terminator(1)
        .expect("terminator lowering")
    {
        LoweredTerminator::Switch {
            targets,
            default_target,
            ..
        } => {
            assert_eq!(targets, vec![0x405020, 0x405040, 0x405030, 0x405040]);
            assert_eq!(
                default_target,
                Some(0x405040),
                "the guard's out-of-range target is the default"
            );
        }
        other => panic!("expected switch terminator, got {other:?}"),
    }
}

fn single_return_function() -> PcodeFunction {
    PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x401000,
            successors: vec![],
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Return,
                address: 0x401000,
                output: None,
                inputs: vec![cst(0, 4), cst(7, 4)],
                asm_mnemonic: None,
            }],
        }],
    }
}

/// A cancelled cooperative scope must make the NIR build fail closed instead of
/// publishing a rendering; the same function under a live scope renders
/// exactly as it does with no scope at all (cancellation never changes output
/// unless it fires).
#[test]
fn cancelled_scope_fails_closed_and_live_scope_matches_unscoped_output() {
    let func = single_return_function();
    let options = preview_options_x86();

    let unscoped = render_mlil_preview(&func, "x86_ret", 0x401000, &options).expect("unscoped");

    let live = fission_core::CancellationToken::new();
    let scoped = fission_core::cancellation::with_cancellation_scope(live, || {
        render_mlil_preview(&func, "x86_ret", 0x401000, &options)
    })
    .expect("live scope");
    assert_eq!(scoped, unscoped);

    let cancelled = fission_core::CancellationToken::new();
    cancelled.cancel();
    let result = fission_core::cancellation::with_cancellation_scope(cancelled, || {
        render_mlil_preview(&func, "x86_ret", 0x401000, &options)
    });
    assert!(
        matches!(
            result,
            Err(MlilPreviewError::UnsupportedPattern("cancelled"))
        ),
        "{result:?}"
    );
}

/// A void function whose every path ends in a call nothing reads the result
/// of, with an earlier write of the return register on each path.
/// Scalar SSA merges those two writes at the join -- in the runtime lifter's
/// register space, while the return register is asked for in the ABI's -- but
/// each is overwritten by the call, so no path defines the register at the
/// `ret`. The merge is not a value to return.
#[test]
fn preview_unobserved_calls_on_every_path_make_a_void_join() {
    let mut options = preview_options_win64();
    options.calling_convention = CallingConvention::WindowsX64;
    let runtime_reg = |offset, size| Varnode {
        space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    };
    let release = || PcodeOp {
        seq_num: 0,
        opcode: PcodeOpcode::Call,
        address: 0x140003008,
        output: None,
        inputs: vec![cst(0x140007000, 8)],
        asm_mnemonic: Some("CALL release".to_string()),
    };
    let load_rax = |address| PcodeOp {
        seq_num: 0,
        opcode: PcodeOpcode::Copy,
        address,
        output: Some(runtime_reg(0x00, 8)),
        inputs: vec![runtime_reg(0x38, 8)],
        asm_mnemonic: Some("MOV RAX,RDI".to_string()),
    };
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x140003000,
                successors: vec![2, 1],
                ops: vec![
                    load_rax(0x140003000),
                    release(),
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntEqual,
                        address: 0x14000300d,
                        output: Some(uniq(0x2000, 1)),
                        inputs: vec![runtime_reg(0x30, 8), cst(255, 8)],
                        asm_mnemonic: Some("CMP SIL,0xff".to_string()),
                    },
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x140003010,
                        output: None,
                        inputs: vec![cst(0x140003030, 8), uniq(0x2000, 1)],
                        asm_mnemonic: Some("JNZ".to_string()),
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x140003018,
                successors: vec![2],
                ops: vec![load_rax(0x140003018), release()],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x140003030,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Load,
                        address: 0x140003030,
                        output: Some(runtime_reg(0x288, 8)),
                        inputs: vec![cst(3, 8), runtime_reg(0x20, 8)],
                        asm_mnemonic: Some("RET".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Return,
                        address: 0x140003030,
                        output: None,
                        inputs: vec![cst(3, 8), runtime_reg(0x288, 8)],
                        asm_mnemonic: Some("RET".to_string()),
                    },
                ],
            },
        ],
    };
    let code = render_mlil_preview(&func, "void_join_after_calls", 0x140003000, &options)
        .expect("preview render");
    assert!(code.contains("void void_join_after_calls("), "{code}");
    assert!(!code.contains("return rax"), "{code}");
    assert!(!code.contains("rax;"), "{code}");
}

/// `slot = canary; r = first(); eax = 0; if (r == 0) eax = second();
/// <guard>; return eax`.
///
/// The `xor eax, eax` dominates the return and a call writes `eax` on one
/// path to it; the canary copied through `rax` earlier in the block offers
/// the `xor` that copy's name; the join is a guard block, not the return, so the return
/// cannot be duplicated into each predecessor. With `reset_after_second`
/// the call's result is overwritten before the join and only plain writes
/// reach it.
fn call_result_join_with_dominating_write(reset_after_second: bool) -> String {
    let base = 0x1400_1000_u64;
    let eax = reg(0x00, 4);
    let rax = reg(0x00, 8);
    let edx = reg(0x10, 4);
    let rsp = reg(0x20, 8);
    let zf = reg(0x206, 1);
    let taken = uniq(0x100, 1);
    let guard_value = uniq(0x200, 8);
    let guard_cond = uniq(0x210, 1);
    let ret_target = uniq(0x300, 8);
    let ram = |address: u64| Varnode {
        space_id: 1,
        offset: address,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let op = |seq_num: u32,
              opcode: PcodeOpcode,
              address: u64,
              output: Option<Varnode>,
              inputs: Vec<Varnode>| PcodeOp {
        seq_num,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let call = |seq_num: u32, address: u64, target: u64| {
        op(
            seq_num,
            PcodeOpcode::Call,
            address,
            None,
            vec![cst(target as i64, 8)],
        )
    };
    let mut second_path = vec![call(7, base + 0x10, 0x1400_7100)];
    if reset_after_second {
        second_path.push(op(
            8,
            PcodeOpcode::Copy,
            base + 0x15,
            Some(eax.clone()),
            vec![cst(5, 4)],
        ));
        second_path.push(op(
            9,
            PcodeOpcode::IntZExt,
            base + 0x15,
            Some(rax.clone()),
            vec![eax.clone()],
        ));
    }
    let block =
        |index: u32, offset: u64, successors: Vec<u32>, ops: Vec<PcodeOp>| PcodeBasicBlock {
            index,
            start_address: base + offset,
            successors,
            ops,
        };
    let func = PcodeFunction {
        blocks: vec![
            block(
                0,
                0,
                vec![1, 2],
                vec![
                    // `mov rax, [canary]; mov [slot], rax`: an earlier value
                    // of the same register, written in the same block.
                    op(
                        18,
                        PcodeOpcode::Load,
                        base,
                        Some(rax.clone()),
                        vec![cst(0, 8), cst(0x1400_1808, 8)],
                    ),
                    op(
                        19,
                        PcodeOpcode::Store,
                        base,
                        None,
                        vec![cst(0, 8), cst(0x1400_1810, 8), rax.clone()],
                    ),
                    call(0, base, 0x1400_7000),
                    op(
                        1,
                        PcodeOpcode::Copy,
                        base + 5,
                        Some(edx.clone()),
                        vec![eax.clone()],
                    ),
                    op(
                        2,
                        PcodeOpcode::IntXor,
                        base + 7,
                        Some(eax.clone()),
                        vec![eax.clone(), eax.clone()],
                    ),
                    op(
                        3,
                        PcodeOpcode::IntZExt,
                        base + 7,
                        Some(rax.clone()),
                        vec![eax.clone()],
                    ),
                    op(
                        4,
                        PcodeOpcode::IntEqual,
                        base + 9,
                        Some(zf.clone()),
                        vec![edx.clone(), cst(0, 4)],
                    ),
                    op(
                        5,
                        PcodeOpcode::BoolNegate,
                        base + 0xb,
                        Some(taken.clone()),
                        vec![zf],
                    ),
                    op(
                        6,
                        PcodeOpcode::CBranch,
                        base + 0xb,
                        None,
                        vec![ram(base + 0x20), taken],
                    ),
                ],
            ),
            block(1, 0x10, vec![2], second_path),
            block(
                2,
                0x20,
                vec![3, 4],
                vec![
                    op(
                        10,
                        PcodeOpcode::Load,
                        base + 0x20,
                        Some(guard_value.clone()),
                        vec![cst(0, 8), cst(0x1400_1800, 8)],
                    ),
                    op(
                        11,
                        PcodeOpcode::IntNotEqual,
                        base + 0x24,
                        Some(guard_cond.clone()),
                        vec![guard_value, cst(0, 8)],
                    ),
                    op(
                        12,
                        PcodeOpcode::CBranch,
                        base + 0x24,
                        None,
                        vec![ram(base + 0x40), guard_cond],
                    ),
                ],
            ),
            block(
                3,
                0x30,
                vec![],
                vec![
                    op(
                        13,
                        PcodeOpcode::Load,
                        base + 0x30,
                        Some(ret_target.clone()),
                        vec![cst(0, 8), rsp.clone()],
                    ),
                    op(
                        14,
                        PcodeOpcode::Return,
                        base + 0x30,
                        None,
                        vec![cst(0, 8), ret_target.clone()],
                    ),
                ],
            ),
            block(
                4,
                0x40,
                vec![],
                vec![
                    call(15, base + 0x40, 0x1400_7200),
                    op(
                        16,
                        PcodeOpcode::Load,
                        base + 0x45,
                        Some(ret_target.clone()),
                        vec![cst(0, 8), rsp],
                    ),
                    op(
                        17,
                        PcodeOpcode::Return,
                        base + 0x45,
                        None,
                        vec![cst(0, 8), ret_target],
                    ),
                ],
            ),
        ],
    };
    let mut context = PreviewTypeContext::default();
    for (address, symbol) in [
        (0x1400_7000, "first"),
        (0x1400_7100, "second"),
        (0x1400_7200, "fail"),
    ] {
        context.call_target_refs.insert(
            address,
            CallTargetRef {
                address: Some(address),
                symbol: symbol.to_string(),
                provenance: CallTargetProvenance::Direct,
                edge_kind: CallEdgeKind::Direct,
                confidence: 100,
            },
        );
    }
    render_mlil_preview_with_context(
        &func,
        "call_result_join",
        base,
        &preview_options(),
        Some(&context),
    )
    .expect("preview render")
}

/// The statements that assign `name`, one per line of `code`.
fn assignments_to<'c>(code: &'c str, name: &str) -> Vec<&'c str> {
    let prefix = format!("{name} = ");
    code.lines()
        .map(str::trim)
        .filter(|line| line.starts_with(&prefix))
        .collect()
}

#[test]
fn a_call_result_joining_a_dominating_write_reaches_the_return() {
    let code = call_result_join_with_dominating_write(false);
    // On the path through `second`, its result is what the function returns.
    let returned = code
        .lines()
        .map(str::trim)
        .filter_map(|line| line.strip_prefix("return ")?.strip_suffix(';'))
        .find(|value| !value.is_empty())
        .unwrap_or_else(|| panic!("no value is returned:\n{code}"));
    assert!(
        assignments_to(&code, returned)
            .iter()
            .any(|line| line.contains("second(")),
        "`{returned}` is returned but never takes `second`'s result:\n{code}"
    );
}

#[test]
fn a_call_result_overwritten_before_the_join_does_not_reach_the_return() {
    let code = call_result_join_with_dominating_write(true);
    let returned = code
        .lines()
        .map(str::trim)
        .filter_map(|line| line.strip_prefix("return ")?.strip_suffix(';'))
        .find(|value| !value.is_empty())
        .unwrap_or_else(|| panic!("no value is returned:\n{code}"));
    assert!(
        !assignments_to(&code, returned)
            .iter()
            .any(|line| line.contains("second(")),
        "`second`'s result is overwritten before the join:\n{code}"
    );
}

/// `rdx = &table; if (p == rdx) return 0; for (;;) { rdx = zext(*p);
/// if (dl < 0x41) dl += 0x20; acc += rdx; p++; if (dl == 0x20) return acc; }`.
///
/// The register is read as a whole, as its low byte, and as a mix of the
/// two, so the scalar SSA splits it into a low byte and the bytes above, and
/// a full write defines both pieces. The first write is read only by the
/// compare, which reads its whole value; every path from it reaches the
/// loop's full redefinition, or a return, before any read of either piece.
/// The return block computes a parity flag, which lowers to an intrinsic
/// call. With `call_before_loop` a real call sits on the way to the loop.
fn dead_register_pieces_before_a_full_redefinition(call_before_loop: bool) -> String {
    let base = 0x1400_1000_u64;
    let rax = reg(0x00, 8);
    let rdx = reg(0x10, 8);
    let dl = reg(0x10, 1);
    let rsp = reg(0x20, 8);
    let rdi = reg(0x38, 8);
    let zf = reg(0x206, 1);
    let byte = uniq(0x100, 1);
    let lower = uniq(0x108, 1);
    let done = uniq(0x110, 1);
    let low_byte = uniq(0x118, 8);
    let bits = uniq(0x120, 1);
    let odd = uniq(0x128, 1);
    let pf = reg(0x202, 1);
    let ret_target = uniq(0x300, 8);
    let ram = |address: u64| Varnode {
        space_id: 1,
        offset: address,
        size: 8,
        is_constant: false,
        constant_val: 0,
    };
    let op = |seq_num: u32,
              opcode: PcodeOpcode,
              address: u64,
              output: Option<Varnode>,
              inputs: Vec<Varnode>| PcodeOp {
        seq_num,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let block =
        |index: u32, offset: u64, successors: Vec<u32>, ops: Vec<PcodeOp>| PcodeBasicBlock {
            index,
            start_address: base + offset,
            successors,
            ops,
        };
    let branch = |seq_num: u32, address: u64, target: u64| {
        op(
            seq_num,
            PcodeOpcode::Branch,
            address,
            None,
            vec![ram(base + target)],
        )
    };
    let func = PcodeFunction {
        blocks: vec![
            // `xor eax, eax; lea rdx, [table]; cmp rdi, rdx; je done`
            block(
                0,
                0,
                vec![1, 5],
                vec![
                    op(
                        0,
                        PcodeOpcode::Copy,
                        base,
                        Some(rax.clone()),
                        vec![cst(0, 8)],
                    ),
                    op(
                        1,
                        PcodeOpcode::Copy,
                        base + 2,
                        Some(rdx.clone()),
                        vec![cst(0x1400_1800, 8)],
                    ),
                    op(
                        2,
                        PcodeOpcode::IntEqual,
                        base + 9,
                        Some(zf.clone()),
                        vec![rdi.clone(), rdx.clone()],
                    ),
                    op(
                        3,
                        PcodeOpcode::CBranch,
                        base + 0xc,
                        None,
                        vec![ram(base + 0x50), zf.clone()],
                    ),
                ],
            ),
            block(1, 0x10, vec![2], {
                let mut ops = Vec::new();
                if call_before_loop {
                    ops.push(op(
                        17,
                        PcodeOpcode::Call,
                        base + 0x10,
                        None,
                        vec![cst(0x1400_7000, 8)],
                    ));
                }
                ops.push(branch(4, base + 0x15, 0x20));
                ops
            }),
            // loop: `movzx edx, byte [rdi]; cmp dl, 0x41; jae join`
            block(
                2,
                0x20,
                vec![3, 4],
                vec![
                    op(
                        5,
                        PcodeOpcode::Load,
                        base + 0x20,
                        Some(byte.clone()),
                        vec![cst(0, 8), rdi.clone()],
                    ),
                    op(
                        6,
                        PcodeOpcode::IntZExt,
                        base + 0x20,
                        Some(rdx.clone()),
                        vec![byte],
                    ),
                    op(
                        7,
                        PcodeOpcode::IntLess,
                        base + 0x23,
                        Some(lower.clone()),
                        vec![dl.clone(), cst(0x41, 1)],
                    ),
                    op(
                        8,
                        PcodeOpcode::BoolNegate,
                        base + 0x26,
                        Some(zf.clone()),
                        vec![lower],
                    ),
                    op(
                        9,
                        PcodeOpcode::CBranch,
                        base + 0x26,
                        None,
                        vec![ram(base + 0x30), zf.clone()],
                    ),
                ],
            ),
            // `add dl, 0x20`
            block(
                3,
                0x28,
                vec![4],
                vec![op(
                    10,
                    PcodeOpcode::IntAdd,
                    base + 0x28,
                    Some(dl.clone()),
                    vec![dl.clone(), cst(0x20, 1)],
                )],
            ),
            // join: `add rax, rdx; inc rdi; cmp dl, 0x20; jne loop`
            block(
                4,
                0x30,
                vec![2, 5],
                vec![
                    op(
                        11,
                        PcodeOpcode::IntAdd,
                        base + 0x30,
                        Some(rax.clone()),
                        vec![rax.clone(), rdx.clone()],
                    ),
                    op(
                        12,
                        PcodeOpcode::IntAdd,
                        base + 0x33,
                        Some(rdi.clone()),
                        vec![rdi.clone(), cst(1, 8)],
                    ),
                    op(
                        13,
                        PcodeOpcode::IntNotEqual,
                        base + 0x37,
                        Some(done.clone()),
                        vec![dl, cst(0x20, 1)],
                    ),
                    op(
                        14,
                        PcodeOpcode::CBranch,
                        base + 0x3a,
                        None,
                        vec![ram(base + 0x20), done],
                    ),
                ],
            ),
            // `ret`, after an instruction that also sets the parity flag
            block(
                5,
                0x50,
                vec![],
                vec![
                    op(
                        18,
                        PcodeOpcode::IntAnd,
                        base + 0x4c,
                        Some(low_byte.clone()),
                        vec![rax.clone(), cst(0xff, 8)],
                    ),
                    op(
                        19,
                        PcodeOpcode::PopCount,
                        base + 0x4c,
                        Some(bits.clone()),
                        vec![low_byte],
                    ),
                    op(
                        20,
                        PcodeOpcode::IntAnd,
                        base + 0x4c,
                        Some(odd.clone()),
                        vec![bits, cst(1, 1)],
                    ),
                    op(
                        21,
                        PcodeOpcode::IntEqual,
                        base + 0x4c,
                        Some(pf),
                        vec![odd, cst(0, 1)],
                    ),
                    op(
                        15,
                        PcodeOpcode::Load,
                        base + 0x50,
                        Some(ret_target.clone()),
                        vec![cst(0, 8), rsp],
                    ),
                    op(
                        16,
                        PcodeOpcode::Return,
                        base + 0x50,
                        None,
                        vec![cst(0, 8), ret_target],
                    ),
                ],
            ),
        ],
    };
    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x1400_7000,
        CallTargetRef {
            address: Some(0x1400_7000),
            symbol: "reset".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 100,
        },
    );
    render_mlil_preview_with_context(
        &func,
        "dead_register_pieces",
        base,
        &preview_options_for(CallingConvention::SystemVAmd64),
        Some(&context),
    )
    .expect("preview render")
}

/// `0x1400_1800`'s bytes above the lowest, as the upper piece holds them.
const TABLE_UPPER_PIECE: &str = "1310744";

#[test]
fn a_register_piece_overwritten_before_any_read_is_not_emitted() {
    let code = dead_register_pieces_before_a_full_redefinition(false);
    let (before_loop, loop_body) = code.split_once("do {").expect("the loop");
    // The table address is compared and then dead: none of its pieces --
    // its low byte as `rdx`, the bytes above as a temporary -- is stored.
    assert!(!code.contains(TABLE_UPPER_PIECE), "{code}");
    // Every value stored before the loop is read later.
    for line in before_loop.lines() {
        let Some((name, _)) = line.trim().split_once(" = ") else {
            continue;
        };
        if !name.chars().all(|c| c.is_alphanumeric() || c == '_') {
            continue;
        }
        let read_later = code[code.find(line).expect("line") + line.len()..]
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .any(|word| word == name);
        assert!(read_later, "`{name}` is stored and never read:\n{code}");
    }
    // The loop's own pieces are read by the sum, which mixes the low byte
    // the `if` may rewrite with the bytes above it, and stay.
    assert!(
        loop_body.lines().any(|line| line
            .trim()
            .split_once(" = (uchar)")
            .is_some_and(|(name, _)| { name.chars().all(|c| c.is_alphanumeric() || c == '_') })),
        "{code}"
    );
    assert!(loop_body.contains("<< 8"), "{code}");
}

#[test]
fn a_register_piece_live_at_a_call_is_kept() {
    // A call may still take the register as an argument once its arity is
    // recovered, so a piece reaching one is not dropped.
    let code = dead_register_pieces_before_a_full_redefinition(true);
    assert!(code.contains("reset("), "{code}");
    assert!(code.contains(TABLE_UPPER_PIECE), "{code}");
}
