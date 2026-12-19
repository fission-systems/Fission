//! Bootstrap x86 preview tests: x86 register naming, return recovery and register-width projection.

use super::*;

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
        space_id: 0,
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
fn preview_does_not_collapse_conditional_return_with_side_effects() {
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
                        opcode: PcodeOpcode::Call,
                        address: 0x140001460,
                        output: None,
                        inputs: vec![cst(0x140001500, 8)],
                        asm_mnemonic: Some("CALL".to_string()),
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::IntLess,
                        address: 0x140001462,
                        output: Some(tmp(0x2000, 1)),
                        inputs: vec![runtime_reg(0x08, 4), runtime_reg(0x10, 4)],
                        asm_mnemonic: Some("CMP".to_string()),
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
                successors: Vec::new(),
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
        crate::midend::render_mechanical_preview(&func, "side_effect", 0x140001460, &options)
            .expect("preview render");
    assert!(
        code.contains("sub_140001500"),
        "call before the conditional return must be preserved: {code}"
    );
}
