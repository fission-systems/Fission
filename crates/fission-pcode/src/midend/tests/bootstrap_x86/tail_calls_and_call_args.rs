//! Bootstrap x86 preview tests: direct-branch tail calls and recovered call arguments.

use super::*;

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
                // The fourth argument: `[rsp+0x20]` and `[rsp+0x28]` are the
                // fifth and sixth, never the fourth and fifth.
                PcodeOp {
                    seq_num: 8,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140002d1a,
                    output: Some(reg(0x88, 8)),
                    inputs: vec![cst(55, 8)],
                    asm_mnemonic: Some("MOV R9,0x37".to_string()),
                },
                PcodeOp {
                    seq_num: 9,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140002d21,
                    output: Some(reg(0x8, 8)),
                    inputs: vec![cst(0x140004000, 8)],
                    asm_mnemonic: Some("LEA RCX,[fmt]".to_string()),
                },
                PcodeOp {
                    seq_num: 10,
                    opcode: PcodeOpcode::Call,
                    address: 0x140002d28,
                    output: None,
                    inputs: vec![cst(0x140002a40, 8)],
                    asm_mnemonic: Some("CALL printf".to_string()),
                },
                PcodeOp {
                    seq_num: 11,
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
        code.contains("printf(5368725504, 15, 10, 55, 15, 20);"),
        "{code}"
    );
}
