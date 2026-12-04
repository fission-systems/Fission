use super::*;

fn render_with_stats(
    func: &PcodeFunction,
    name: &str,
    address: u64,
    options: &NirRenderOptions,
    type_context: Option<&NirTypeContext>,
) -> (String, NirBuildStats) {
    let output = render_nir_with_context_output(func, name, address, options, type_context, None)
        .expect("preview render should succeed");
    (
        output.code,
        output.build_stats.expect("typed render build stats"),
    )
}

fn exact_import_context(target: u64, symbol: &str, arity: usize) -> PreviewTypeContext {
    let mut context = PreviewTypeContext::default();
    context.call_targets.insert(target, symbol.to_string());
    context.call_target_refs.insert(
        target,
        CallTargetRef {
            address: Some(target),
            symbol: symbol.to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 255,
        },
    );
    context.call_prototype_summaries.insert(
        symbol.to_string(),
        NirCallPrototypeSummary {
            variadic_fixed_arity: None,
            min_arity: arity,
            max_arity: arity,
            locked_exact_arity: Some(arity),
            returns_void: false,
            param_pointer_pointees: vec![None; arity],
            param_surface_type_names: vec![None; arity],
        },
    );
    context
}

#[test]
fn exact_call_arity_recovers_dominating_predecessor_register_slot() {
    let target = 0x401100;
    let rdi = reg(0x38, 8);
    let rsi = reg(0x30, 8);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x401000,
                successors: vec![1],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x401000,
                    output: Some(rdi),
                    inputs: vec![cst(11, 8)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x401010,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Copy,
                        address: 0x401010,
                        output: Some(rsi),
                        inputs: vec![cst(22, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Call,
                        address: 0x401014,
                        output: None,
                        inputs: vec![cst(target as i64, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::Return,
                        address: 0x401019,
                        output: None,
                        inputs: vec![cst(0, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };
    let context = exact_import_context(target, "two_args", 2);
    let rendered = render_mlil_preview_with_context(
        &func,
        "caller",
        0x401000,
        &preview_options_for(CallingConvention::SystemVAmd64),
        Some(&context),
    )
    .expect("preview render should succeed");

    assert!(rendered.contains("two_args(11, 22)"), "{rendered}");
}

/// `open(path, flags, ...)`: the named parameters of a variadic declaration
/// are read at every call just as an exact arity's are. A path that sets
/// `rdi` in one block and `esi` next to the call printed `open()`, because
/// only `locked_exact_arity` was taken as proof and a variadic callee has none.
#[test]
fn variadic_named_parameters_recover_a_dominating_predecessor_register_slot() {
    let target = 0x401100;
    let rdi = reg(0x38, 8);
    let rsi = reg(0x30, 8);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x401000,
                successors: vec![1],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x401000,
                    output: Some(rdi),
                    inputs: vec![cst(11, 8)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x401010,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Copy,
                        address: 0x401010,
                        output: Some(rsi),
                        inputs: vec![cst(22, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Call,
                        address: 0x401014,
                        output: None,
                        inputs: vec![cst(target as i64, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::Return,
                        address: 0x401019,
                        output: None,
                        inputs: vec![cst(0, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };
    let render = |summary: NirCallPrototypeSummary| {
        let mut context = exact_import_context(target, "two_named", 2);
        context
            .call_prototype_summaries
            .insert("two_named".to_string(), summary);
        render_mlil_preview_with_context(
            &func,
            "caller",
            0x401000,
            &preview_options_for(CallingConvention::SystemVAmd64),
            Some(&context),
        )
        .expect("preview render should succeed")
    };
    let declaration = |variadic_fixed_arity| NirCallPrototypeSummary {
        variadic_fixed_arity,
        min_arity: 2,
        max_arity: 2,
        locked_exact_arity: None,
        returns_void: false,
        param_pointer_pointees: vec![None; 2],
        param_surface_type_names: vec![None; 2],
    };

    let rendered = render(declaration(Some(2)));
    assert!(rendered.contains("two_named(11, 22"), "{rendered}");
    // Control: without the variadic prefix nothing proves `rdi` is read here.
    let rendered = render(declaration(None));
    assert!(!rendered.contains("two_named(11"), "{rendered}");
}

/// `jmp two_args` after the epilogue, with `rdi` set in the block before the
/// one that stages `rsi`. A declaration proved the leading slots of a `call`
/// but was not looked up for a tail call, so the jump printed `two_args()`
/// (no contiguous prefix in its own block).
#[test]
fn exact_call_arity_recovers_a_tail_call_slot_from_the_preceding_block() {
    let target = 0x401100;
    let rdi = reg(0x38, 8);
    let rsi = reg(0x30, 8);
    let cond = uniq(0x100, 1);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x401000,
                successors: vec![1, 2],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x401000,
                        output: Some(rdi),
                        inputs: vec![cst(11, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x401004,
                        output: None,
                        inputs: vec![cst(0x401020, 8), cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x401010,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Copy,
                        address: 0x401010,
                        output: Some(rsi),
                        inputs: vec![cst(22, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::Branch,
                        address: 0x401014,
                        output: None,
                        inputs: vec![cst(target as i64, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x401020,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Return,
                    address: 0x401020,
                    output: None,
                    inputs: vec![cst(0, 8)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };
    let context = exact_import_context(target, "two_args", 2);
    let rendered = render_mlil_preview_with_context(
        &func,
        "caller",
        0x401000,
        &preview_options_for(CallingConvention::SystemVAmd64),
        Some(&context),
    )
    .expect("preview render should succeed");
    assert!(rendered.contains("two_args(11, 22)"), "{rendered}");
}

/// At a join where each arm loads a different value into `rdx`, no single
/// definition reaches the call -- but `rdx` was written. Taking "no reaching
/// definition" for "the entry value" printed the caller's third parameter
/// where the machine passes one arm's string.
#[test]
fn exact_call_arity_does_not_read_the_entry_value_of_a_register_written_on_every_path() {
    let target = 0x401100;
    let rdi = reg(0x38, 8);
    let rsi = reg(0x30, 8);
    let rdx = reg(0x10, 8);
    let cond = uniq(0x100, 1);
    let copy = |seq: u32, address: u64, output: &Varnode, value: i64| PcodeOp {
        seq_num: seq,
        opcode: PcodeOpcode::Copy,
        address,
        output: Some(output.clone()),
        inputs: vec![cst(value, 8)],
        asm_mnemonic: None,
    };
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x401000,
                successors: vec![1, 2],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x401000,
                    output: None,
                    inputs: vec![cst(0x401020, 8), cond],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x401010,
                successors: vec![3],
                ops: vec![
                    copy(1, 0x401010, &rdx, 33),
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Branch,
                        address: 0x401018,
                        output: None,
                        inputs: vec![cst(0x401030, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x401020,
                successors: vec![3],
                ops: vec![copy(3, 0x401020, &rdx, 44)],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x401030,
                successors: vec![],
                ops: vec![
                    copy(4, 0x401030, &rdi, 11),
                    copy(5, 0x401034, &rsi, 22),
                    PcodeOp {
                        seq_num: 6,
                        opcode: PcodeOpcode::Call,
                        address: 0x401038,
                        output: None,
                        inputs: vec![cst(target as i64, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 7,
                        opcode: PcodeOpcode::Return,
                        address: 0x40103d,
                        output: None,
                        inputs: vec![cst(0, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };
    let render = |func: &PcodeFunction| {
        let context = exact_import_context(target, "three_args", 3);
        render_mlil_preview_with_context(
            func,
            "caller",
            0x401000,
            &preview_options_for(CallingConvention::SystemVAmd64),
            Some(&context),
        )
        .expect("preview render should succeed")
    };
    let rendered = render(&func);
    assert!(!rendered.contains("param_3"), "{rendered}");

    // Control: with neither arm writing `rdx`, the call reads the entry value.
    let mut untouched = func.clone();
    untouched.blocks[1].ops.remove(0);
    untouched.blocks[2].ops.clear();
    let rendered = render(&untouched);
    assert!(
        rendered.contains("three_args(11, 22, param_3)"),
        "{rendered}"
    );
}

#[test]
fn exact_call_arity_does_not_invent_non_dominating_register_slot() {
    let target = 0x401100;
    let rdi = reg(0x38, 8);
    let rsi = reg(0x30, 8);
    let cond = uniq(0x100, 1);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x401000,
                successors: vec![1, 2],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::CBranch,
                    address: 0x401000,
                    output: None,
                    inputs: vec![cst(0x401020, 8), cond],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x401010,
                successors: vec![2],
                ops: vec![PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x401010,
                    output: Some(rdi),
                    inputs: vec![cst(11, 8)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x401020,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Copy,
                        address: 0x401020,
                        output: Some(rsi),
                        inputs: vec![cst(22, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 3,
                        opcode: PcodeOpcode::Call,
                        address: 0x401024,
                        output: None,
                        inputs: vec![cst(target as i64, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 4,
                        opcode: PcodeOpcode::Return,
                        address: 0x401029,
                        output: None,
                        inputs: vec![cst(0, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };
    let context = exact_import_context(target, "two_args", 2);
    let rendered = render_mlil_preview_with_context(
        &func,
        "caller",
        0x401000,
        &preview_options_for(CallingConvention::SystemVAmd64),
        Some(&context),
    )
    .expect("preview render should succeed");

    assert!(!rendered.contains("two_args(11, 22)"), "{rendered}");
}
#[test]
fn preview_type_hints_resolve_indirect_import_call_through_entry_param_alias() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140006260,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140006260,
                    output: Some(reg(0x30, 8)),
                    inputs: vec![reg(0x10, 8)],
                    asm_mnemonic: Some("MOV RSI,RDX".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140006268,
                    output: Some(uniq(0x100, 8)),
                    inputs: vec![cst(0x14012c378, 8)],
                    asm_mnemonic: Some("COPY".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::CallInd,
                    address: 0x140006270,
                    output: None,
                    inputs: vec![uniq(0x100, 8), reg(0x08, 8), reg(0x30, 8)],
                    asm_mnemonic: Some("CALL qword ptr [0x14012c378]".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Return,
                    address: 0x140006280,
                    output: None,
                    inputs: vec![cst(1, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let mut context = PreviewTypeContext::default();
    context
        .call_targets
        .insert(0x14012c378, "GetClientRect".to_string());
    context.call_target_refs.insert(
        0x14012c378,
        CallTargetRef {
            address: Some(0x14012c378),
            symbol: "GetClientRect".to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 255,
        },
    );
    context.call_param_rules.push(PreviewCallParamRule {
        callee_address: None,
        callee_name: "GetClientRect".to_string(),
        arg_index: 1,
        pointer_alias: "LPRECT".to_string(),
        pointee_alias: "RECT".to_string(),
        pointer_size: 8,
        pointee_sizes: vec![16],
    });

    let rendered = render_mlil_preview_with_context(
        &func,
        "FUN_0x140006260",
        0x140006260,
        &preview_options(),
        Some(&context),
    )
    .expect("preview render should succeed");

    assert!(rendered.contains("RECT* param_2"));
    assert!(rendered.contains("GetClientRect(param_1, param_2)"));
}

#[test]
fn preview_type_hints_recover_indirect_import_args_from_block_register_setup() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140006260,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140006260,
                    output: Some(reg(0x30, 8)),
                    inputs: vec![reg(0x10, 8)],
                    asm_mnemonic: Some("MOV RSI,RDX".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140006264,
                    output: Some(reg(0x08, 8)),
                    inputs: vec![reg(0x08, 8)],
                    asm_mnemonic: Some("MOV RCX,RCX".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140006268,
                    output: Some(reg(0x10, 8)),
                    inputs: vec![reg(0x30, 8)],
                    asm_mnemonic: Some("MOV RDX,RSI".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Copy,
                    address: 0x14000626c,
                    output: Some(uniq(0x100, 8)),
                    inputs: vec![cst(0x14012c378, 8)],
                    asm_mnemonic: Some("COPY".to_string()),
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::CallInd,
                    address: 0x140006270,
                    output: None,
                    inputs: vec![uniq(0x100, 8)],
                    asm_mnemonic: Some("CALL qword ptr [0x14012c378]".to_string()),
                },
                PcodeOp {
                    seq_num: 5,
                    opcode: PcodeOpcode::Return,
                    address: 0x140006280,
                    output: None,
                    inputs: vec![cst(1, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let mut context = PreviewTypeContext::default();
    context
        .call_targets
        .insert(0x14012c378, "GetClientRect".to_string());
    context.call_target_refs.insert(
        0x14012c378,
        CallTargetRef {
            address: Some(0x14012c378),
            symbol: "GetClientRect".to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 255,
        },
    );
    context.call_param_rules.push(PreviewCallParamRule {
        callee_address: None,
        callee_name: "GetClientRect".to_string(),
        arg_index: 1,
        pointer_alias: "LPRECT".to_string(),
        pointee_alias: "RECT".to_string(),
        pointer_size: 8,
        pointee_sizes: vec![16],
    });

    let rendered = render_mlil_preview_with_context(
        &func,
        "FUN_0x140006260",
        0x140006260,
        &preview_options(),
        Some(&context),
    )
    .expect("preview render should succeed");

    assert!(rendered.contains("RECT* param_2"));
    assert!(rendered.contains("GetClientRect(param_1, param_2)"));
}

#[test]
fn preview_type_hints_call_arg_recovery_falls_back_to_param_surface_on_unsupported_setup() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140006260,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140006260,
                    output: Some(reg(0x08, 8)),
                    inputs: vec![reg(0x08, 8)],
                    asm_mnemonic: Some("NOP".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140006268,
                    output: Some(uniq(0x100, 8)),
                    inputs: vec![cst(0x14012c378, 8)],
                    asm_mnemonic: Some("COPY".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::CallInd,
                    address: 0x140006270,
                    output: None,
                    inputs: vec![uniq(0x100, 8)],
                    asm_mnemonic: Some("CALL qword ptr [0x14012c378]".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Return,
                    address: 0x140006280,
                    output: None,
                    inputs: vec![cst(1, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let mut context = PreviewTypeContext::default();
    context
        .call_targets
        .insert(0x14012c378, "GetClientRect".to_string());
    context.call_target_refs.insert(
        0x14012c378,
        CallTargetRef {
            address: Some(0x14012c378),
            symbol: "GetClientRect".to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 255,
        },
    );

    let rendered = render_mlil_preview_with_context(
        &func,
        "FUN_0x140006260",
        0x140006260,
        &preview_options(),
        Some(&context),
    )
    .expect("preview render should succeed with register-surface fallback");

    assert!(rendered.contains("GetClientRect(param_1)"), "{rendered}");
}

#[test]
fn preview_call_target_refs_resolve_direct_import_call_target() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140006260,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Call,
                    address: 0x140006260,
                    output: None,
                    inputs: vec![cst(0x14012c378, 8)],
                    asm_mnemonic: Some("CALL 0x14012c378".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x140006268,
                    output: None,
                    inputs: vec![cst(1, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x14012c378,
        CallTargetRef {
            address: Some(0x14012c378),
            symbol: "CloseHandle".to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 255,
        },
    );

    let (rendered, stats) = render_with_stats(
        &func,
        "FUN_0x140006260",
        0x140006260,
        &preview_options(),
        Some(&context),
    );

    assert!(rendered.contains("CloseHandle()"), "{rendered}");
    assert_eq!(stats.call_target_exact_index_hit_count, 1);
    assert_eq!(stats.call_target_import_resolved_count, 1);
    assert_eq!(stats.call_target_direct_symbol_resolved_count, 0);
    assert_eq!(stats.call_target_unresolved_sub_fallback_count, 0);
    assert_eq!(stats.call_target_context_missing_count, 0);
    assert_eq!(stats.call_target_unresolved_no_exact_identity_count, 0);
}

#[test]
fn preview_call_target_uses_relocation_symbol_for_direct_placeholder_call() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x100000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Call,
                    address: 0x10002c,
                    output: None,
                    inputs: vec![Varnode {
                        space_id: 3,
                        offset: 0x10002c,
                        size: 4,
                        is_constant: false,
                        constant_val: 0,
                    }],
                    asm_mnemonic: Some("bl 0x10002c".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x100030,
                    output: None,
                    inputs: vec![cst(1, 4)],
                    asm_mnemonic: Some("bx lr".to_string()),
                },
            ],
        }],
    };

    let mut options = preview_options();
    options.pe_x64_only = false;
    options.is_64bit = false;
    options.pointer_size = 4;
    options.format = "ELF32".to_string();
    options.calling_convention = CallingConvention::Arm32;
    options
        .relocation_names
        .insert(0x10002c, "__aeabi_uidiv".to_string());

    let rendered = render_mlil_preview_with_context(
        &func,
        "run_mathematics",
        0x100000,
        &options,
        Some(&PreviewTypeContext::default()),
    )
    .expect("preview render should succeed");

    assert!(rendered.contains("__aeabi_uidiv()"), "{rendered}");
    assert!(!rendered.contains("sub_10002c"), "{rendered}");
}

#[test]
fn preview_store_resolves_split_constant_global_address() {
    let ptr_hi = uniq(0x2000, 4);
    let ptr = uniq(0x2004, 4);
    let value = reg(0x20, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x100044,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntLeft,
                    address: 0x100048,
                    output: Some(ptr_hi.clone()),
                    inputs: vec![cst(0x10, 4), cst(16, 4)],
                    asm_mnemonic: Some("movt r1,#0x10".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntOr,
                    address: 0x100048,
                    output: Some(ptr.clone()),
                    inputs: vec![ptr_hi, cst(0x58, 4)],
                    asm_mnemonic: Some("movw r1,#0x58".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Store,
                    address: 0x10004c,
                    output: None,
                    inputs: vec![cst(0, 4), ptr, value],
                    asm_mnemonic: Some("str r0,[r1]".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Return,
                    address: 0x10004e,
                    output: None,
                    inputs: vec![cst(1, 4)],
                    asm_mnemonic: Some("bx lr".to_string()),
                },
            ],
        }],
    };

    let mut options = preview_options_for(CallingConvention::Arm32);
    options
        .global_names
        .insert(0x100058, "math_sink".to_string());
    options.global_sizes.insert(0x100058, 4);

    let rendered = render_mlil_preview_with_context(
        &func,
        "run_mathematics",
        0x100044,
        &options,
        Some(&PreviewTypeContext::default()),
    )
    .expect("preview render should succeed");

    assert!(rendered.contains("uint math_sink;"), "{rendered}");
    assert!(rendered.contains("math_sink = param_1;"), "{rendered}");
    assert!(!rendered.contains("*(uint *)(1048664)"), "{rendered}");
}

#[test]
fn preview_store_resolves_inline_relocation_inside_pcode_op_instruction() {
    let ptr_hi = uniq(0x2000, 4);
    let ptr = uniq(0x2004, 4);
    let value = reg(0x0c, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x10004c,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntLeft,
                    address: 0x10004c,
                    output: Some(ptr_hi.clone()),
                    inputs: vec![cst(0, 4), cst(16, 4)],
                    asm_mnemonic: Some("lis r0,0".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x100050,
                    output: Some(ptr.clone()),
                    inputs: vec![ptr_hi, cst(0, 4)],
                    asm_mnemonic: Some("addi r0,r0,0".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Store,
                    address: 0x100050,
                    output: None,
                    inputs: vec![cst(3, 8), ptr, value],
                    asm_mnemonic: Some("stw r6,0(r0)".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Return,
                    address: 0x100054,
                    output: None,
                    inputs: vec![reg(0x1020, 4)],
                    asm_mnemonic: Some("blr".to_string()),
                },
            ],
        }],
    };

    let mut options = preview_options();
    options.pe_x64_only = false;
    options.is_64bit = false;
    options.pointer_size = 4;
    options.format = "ELF32".to_string();
    options.calling_convention = CallingConvention::PowerPc32;
    options
        .relocation_names
        .insert(0x100052, "math_sink".to_string());
    options
        .global_names
        .insert(0x100058, "math_sink".to_string());
    options.global_sizes.insert(0x100058, 4);

    let rendered = render_mlil_preview_with_context(
        &func,
        "run_mathematics",
        0x10004c,
        &options,
        Some(&PreviewTypeContext::default()),
    )
    .expect("preview render should succeed");

    assert!(rendered.contains("uint math_sink;"), "{rendered}");
    assert!(rendered.contains("math_sink = "), "{rendered}");
    assert!(!rendered.contains("*(uint *)(0)"), "{rendered}");
}

#[test]
fn preview_call_target_refs_resolve_direct_symbol_call_target() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140006260,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Call,
                    address: 0x140006260,
                    output: None,
                    inputs: vec![cst(0x140010000, 8)],
                    asm_mnemonic: Some("CALL 0x140010000".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x140006268,
                    output: None,
                    inputs: vec![cst(1, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x140010000,
        CallTargetRef {
            address: Some(0x140010000),
            symbol: "sqlite3Malloc".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 224,
        },
    );

    let (rendered, stats) = render_with_stats(
        &func,
        "FUN_0x140006260",
        0x140006260,
        &preview_options(),
        Some(&context),
    );

    assert!(rendered.contains("sqlite3Malloc()"), "{rendered}");
    assert_eq!(stats.call_target_exact_index_hit_count, 1);
    assert_eq!(stats.call_target_import_resolved_count, 0);
    assert_eq!(stats.call_target_direct_symbol_resolved_count, 1);
    assert_eq!(stats.call_target_unresolved_sub_fallback_count, 0);
    assert_eq!(stats.call_target_context_missing_count, 0);
    assert_eq!(stats.call_target_unresolved_no_exact_identity_count, 0);
}

#[test]
fn preview_call_target_refs_resolve_zero_address_direct_symbol_call_target() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Call,
                    address: 0x20,
                    output: None,
                    inputs: vec![cst(0, 8)],
                    asm_mnemonic: Some("BL 0x0".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x24,
                    output: None,
                    inputs: vec![cst(1, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0,
        CallTargetRef {
            address: Some(0),
            symbol: "recursive_fib".to_string(),
            provenance: CallTargetProvenance::Direct,
            edge_kind: CallEdgeKind::Direct,
            confidence: 224,
        },
    );

    let (rendered, stats) = render_with_stats(
        &func,
        "recursive_fib",
        0,
        &preview_options(),
        Some(&context),
    );

    assert!(rendered.contains("recursive_fib()"), "{rendered}");
    assert!(!rendered.contains("sub_0()"), "{rendered}");
    assert_eq!(stats.call_target_exact_index_hit_count, 1);
    assert_eq!(stats.call_target_direct_symbol_resolved_count, 1);
    assert_eq!(stats.call_target_unresolved_sub_fallback_count, 0);
}

#[test]
fn preview_call_target_missing_context_keeps_sub_fallback() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140006260,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Call,
                    address: 0x140006260,
                    output: None,
                    inputs: vec![cst(0x140010000, 8)],
                    asm_mnemonic: Some("CALL 0x140010000".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x140006268,
                    output: None,
                    inputs: vec![cst(1, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let (rendered, stats) = render_with_stats(
        &func,
        "FUN_0x140006260",
        0x140006260,
        &preview_options(),
        None,
    );

    assert!(rendered.contains("sub_140010000()"), "{rendered}");
    assert_eq!(stats.call_target_import_resolved_count, 0);
    assert_eq!(stats.call_target_direct_symbol_resolved_count, 0);
    assert_eq!(stats.call_target_unresolved_sub_fallback_count, 1);
    assert_eq!(stats.call_target_context_missing_count, 1);
}

#[test]
fn preview_call_target_legacy_map_does_not_promote_exact_identity() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140006260,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Call,
                    address: 0x140006260,
                    output: None,
                    inputs: vec![cst(0x140010000, 8)],
                    asm_mnemonic: Some("CALL 0x140010000".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x140006268,
                    output: None,
                    inputs: vec![cst(1, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let mut context = PreviewTypeContext::default();
    context
        .call_targets
        .insert(0x140010000, "LegacyOnly".to_string());

    let (rendered, stats) = render_with_stats(
        &func,
        "FUN_0x140006260",
        0x140006260,
        &preview_options(),
        Some(&context),
    );

    assert!(rendered.contains("sub_140010000()"), "{rendered}");
    assert!(!rendered.contains("LegacyOnly("), "{rendered}");
    assert_eq!(stats.call_target_exact_index_hit_count, 0);
    assert_eq!(stats.call_target_direct_symbol_resolved_count, 0);
    assert_eq!(stats.call_target_unresolved_sub_fallback_count, 1);
    assert_eq!(stats.call_target_unresolved_no_exact_identity_count, 1);
}

#[test]
fn preview_callind_copy_only_constant_chain_resolves_exact_target() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140006260,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140006260,
                    output: Some(uniq(0x100, 8)),
                    inputs: vec![cst(0x14012c378, 8)],
                    asm_mnemonic: Some("COPY".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::CallInd,
                    address: 0x140006268,
                    output: None,
                    inputs: vec![uniq(0x100, 8)],
                    asm_mnemonic: Some("CALL RAX".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x140006270,
                    output: None,
                    inputs: vec![cst(1, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let mut context = PreviewTypeContext::default();
    context.call_target_refs.insert(
        0x14012c378,
        CallTargetRef {
            address: Some(0x14012c378),
            symbol: "CloseHandle".to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 255,
        },
    );

    let (rendered, stats) = render_with_stats(
        &func,
        "FUN_0x140006260",
        0x140006260,
        &preview_options(),
        Some(&context),
    );

    assert!(rendered.contains("CloseHandle()"), "{rendered}");
    assert_eq!(stats.call_target_exact_index_hit_count, 1);
    assert_eq!(stats.call_target_import_resolved_count, 1);
    assert_eq!(stats.call_target_indirect_const_resolved_count, 1);
    assert_eq!(stats.call_target_unresolved_sub_fallback_count, 0);
}

#[test]
fn preview_callind_load_from_iat_slot_resolves_exact_import_target() {
    let iat_slot = 0x14012c378_u64;
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140006260,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Load,
                    address: 0x140006260,
                    output: Some(uniq(0x100, 8)),
                    inputs: vec![cst(0, 8), cst(iat_slot as i64, 8)],
                    asm_mnemonic: Some("LOAD IAT".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::CallInd,
                    address: 0x140006268,
                    output: None,
                    inputs: vec![uniq(0x100, 8)],
                    asm_mnemonic: Some("CALL qword ptr [0x14012c378]".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x140006270,
                    output: None,
                    inputs: vec![cst(1, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let mut context = PreviewTypeContext::default();
    context.iat_target_refs.insert(
        iat_slot,
        CallTargetRef {
            address: Some(iat_slot),
            symbol: "CloseHandle".to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 255,
        },
    );

    let (rendered, stats) = render_with_stats(
        &func,
        "FUN_0x140006260",
        0x140006260,
        &preview_options(),
        Some(&context),
    );

    assert!(rendered.contains("CloseHandle()"), "{rendered}");
    assert_eq!(stats.call_target_iat_slot_resolved_count, 1);
    assert_eq!(stats.call_target_indirect_load_resolved_count, 1);
    assert_eq!(stats.call_target_import_resolved_count, 1);
    assert_eq!(stats.call_target_unresolved_sub_fallback_count, 0);
}

#[test]
fn preview_callind_load_from_copy_folded_iat_slot_resolves_exact_import_target() {
    let iat_slot = 0x14012c378_u64;
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140006260,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x140006260,
                    output: Some(uniq(0x200, 8)),
                    inputs: vec![cst(iat_slot as i64, 8)],
                    asm_mnemonic: Some("COPY IAT SLOT".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Load,
                    address: 0x140006264,
                    output: Some(uniq(0x100, 8)),
                    inputs: vec![cst(0, 8), uniq(0x200, 8)],
                    asm_mnemonic: Some("LOAD IAT".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::CallInd,
                    address: 0x140006268,
                    output: None,
                    inputs: vec![uniq(0x100, 8)],
                    asm_mnemonic: Some("CALL qword ptr [copy-folded]".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Return,
                    address: 0x140006270,
                    output: None,
                    inputs: vec![cst(1, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let mut context = PreviewTypeContext::default();
    context.iat_target_refs.insert(
        iat_slot,
        CallTargetRef {
            address: Some(iat_slot),
            symbol: "CloseHandle".to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 255,
        },
    );

    let (rendered, stats) = render_with_stats(
        &func,
        "FUN_0x140006260",
        0x140006260,
        &preview_options(),
        Some(&context),
    );

    assert!(rendered.contains("CloseHandle()"), "{rendered}");
    assert_eq!(stats.call_target_iat_slot_resolved_count, 1);
    assert_eq!(stats.call_target_indirect_load_resolved_count, 1);
    assert_eq!(stats.call_target_indirect_ptr_const_folded_count, 1);
    assert_eq!(stats.call_target_import_resolved_count, 1);
    assert_eq!(stats.call_target_unresolved_sub_fallback_count, 0);
}

#[test]
fn preview_callind_load_from_add_folded_iat_slot_resolves_exact_import_target() {
    let iat_slot = 0x14012c378_u64;
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140006260,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x140006260,
                    output: Some(uniq(0x200, 8)),
                    inputs: vec![cst(0x14012c000, 8), cst(0x378, 8)],
                    asm_mnemonic: Some("INT_ADD IAT SLOT".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Load,
                    address: 0x140006264,
                    output: Some(uniq(0x100, 8)),
                    inputs: vec![cst(0, 8), uniq(0x200, 8)],
                    asm_mnemonic: Some("LOAD IAT".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::CallInd,
                    address: 0x140006268,
                    output: None,
                    inputs: vec![uniq(0x100, 8)],
                    asm_mnemonic: Some("CALL qword ptr [add-folded]".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Return,
                    address: 0x140006270,
                    output: None,
                    inputs: vec![cst(1, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let mut context = PreviewTypeContext::default();
    context.iat_target_refs.insert(
        iat_slot,
        CallTargetRef {
            address: Some(iat_slot),
            symbol: "CloseHandle".to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 255,
        },
    );

    let (rendered, stats) = render_with_stats(
        &func,
        "FUN_0x140006260",
        0x140006260,
        &preview_options(),
        Some(&context),
    );

    assert!(rendered.contains("CloseHandle()"), "{rendered}");
    assert_eq!(stats.call_target_iat_slot_resolved_count, 1);
    assert_eq!(stats.call_target_indirect_load_resolved_count, 1);
    assert_eq!(stats.call_target_indirect_ptr_const_folded_count, 1);
    assert_eq!(stats.call_target_import_resolved_count, 1);
    assert_eq!(stats.call_target_unresolved_sub_fallback_count, 0);
}

#[test]
fn preview_callind_shift_add_constant_chain_resolves_exact_target() {
    let target_addr = 0x100034_u64;
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x100030,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x100034,
                    output: Some(reg(0x108, 8)),
                    inputs: vec![cst(target_addr as i64, 8)],
                    asm_mnemonic: Some("pcaddu18i ra, 0x100034".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::IntLeft,
                    address: 0x100038,
                    output: Some(uniq(0x300, 8)),
                    inputs: vec![cst(0, 8), cst(2, 4)],
                    asm_mnemonic: Some("jirl target shift".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::IntAdd,
                    address: 0x100038,
                    output: Some(uniq(0x340, 8)),
                    inputs: vec![reg(0x108, 8), uniq(0x300, 8)],
                    asm_mnemonic: Some("jirl target add".to_string()),
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Copy,
                    address: 0x100038,
                    output: Some(reg(0x108, 8)),
                    inputs: vec![cst(0x10003c, 8)],
                    asm_mnemonic: Some("jirl link".to_string()),
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::CallInd,
                    address: 0x100038,
                    output: None,
                    inputs: vec![uniq(0x340, 8)],
                    asm_mnemonic: Some("jirl ra, ra, 0".to_string()),
                },
            ],
        }],
    };

    let (rendered, stats) =
        render_with_stats(&func, "recursive_fib", 0x100000, &preview_options(), None);

    assert!(rendered.contains("recursive_fib()"), "{rendered}");
    assert_eq!(stats.call_target_indirect_const_resolved_count, 1);
    assert_eq!(
        stats.call_target_indirect_rejected_unsupported_ptr_opcode_count,
        0
    );
}

#[test]
fn preview_callind_load_from_unsupported_fold_opcode_keeps_existing_surface() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140006260,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntAnd,
                    address: 0x140006260,
                    output: Some(uniq(0x200, 8)),
                    inputs: vec![cst(0x14012c378, 8), cst(-1, 8)],
                    asm_mnemonic: Some("INT_AND UNSUPPORTED PTR FOLD".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Load,
                    address: 0x140006264,
                    output: Some(uniq(0x100, 8)),
                    inputs: vec![cst(0, 8), uniq(0x200, 8)],
                    asm_mnemonic: Some("LOAD NON-FOLDED IAT".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::CallInd,
                    address: 0x140006268,
                    output: None,
                    inputs: vec![uniq(0x100, 8)],
                    asm_mnemonic: Some("CALL qword ptr [unsupported-fold]".to_string()),
                },
            ],
        }],
    };

    let mut context = PreviewTypeContext::default();
    context.iat_target_refs.insert(
        0x14012c378,
        CallTargetRef {
            address: Some(0x14012c378),
            symbol: "CloseHandle".to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 255,
        },
    );

    let (rendered, stats) = render_with_stats(
        &func,
        "FUN_0x140006260",
        0x140006260,
        &preview_options(),
        Some(&context),
    );

    assert!(!rendered.contains("CloseHandle"), "{rendered}");
    assert_eq!(stats.call_target_indirect_ptr_const_folded_count, 0);
    assert_eq!(stats.call_target_indirect_rejected_non_const_ptr_count, 1);
    assert_eq!(
        stats.call_target_indirect_rejected_unsupported_ptr_opcode_count,
        1
    );
    assert_eq!(stats.call_target_import_resolved_count, 0);
}

#[test]
fn preview_callind_load_from_non_iat_slot_keeps_existing_surface() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140006260,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Load,
                    address: 0x140006260,
                    output: Some(uniq(0x100, 8)),
                    inputs: vec![cst(0, 8), cst(0x14012c378, 8)],
                    asm_mnemonic: Some("LOAD NON-IAT".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::CallInd,
                    address: 0x140006268,
                    output: None,
                    inputs: vec![uniq(0x100, 8)],
                    asm_mnemonic: Some("CALL qword ptr [0x14012c378]".to_string()),
                },
            ],
        }],
    };

    let (rendered, stats) = render_with_stats(
        &func,
        "FUN_0x140006260",
        0x140006260,
        &preview_options(),
        Some(&PreviewTypeContext::default()),
    );

    assert!(!rendered.contains("CloseHandle"), "{rendered}");
    assert_eq!(stats.call_target_iat_slot_resolved_count, 0);
    assert_eq!(stats.call_target_indirect_load_resolved_count, 0);
    assert_eq!(stats.call_target_indirect_rejected_non_iat_load_count, 1);
}

#[test]
fn preview_builder_resolves_callind_through_copy_from_ram_space_iat_slot() {
    // Regression test: Rust-Sleigh emits `CALL qword ptr [IAT_addr]` as
    //   Copy unique <- v(space=UNIQUE_SPACE_ID, off=IAT_addr)   ← RAM-space varnode
    //   CallInd unique
    // NOT as Copy(const) + CallInd. resolve_iat_load_call_target must handle
    // PcodeOpcode::Copy with a memory-space (non-register, non-constant) source.
    const IAT_ADDR: u64 = 0x1400082c8;

    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140001450,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x14000145f,
                    output: Some(uniq(0x79600, 8)),
                    inputs: vec![uniq(IAT_ADDR, 8)],
                    asm_mnemonic: Some("COPY".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::CallInd,
                    address: 0x14000145f,
                    output: None,
                    inputs: vec![uniq(0x79600, 8), reg(0x08, 8)],
                    asm_mnemonic: Some("CALL qword ptr [0x1400082c8]".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x140001465,
                    output: None,
                    inputs: vec![cst(1, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let mut context = PreviewTypeContext::default();
    context.iat_target_refs.insert(
        IAT_ADDR,
        CallTargetRef {
            address: Some(IAT_ADDR),
            symbol: "InitializeCriticalSection".to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 255,
        },
    );

    let (rendered, stats) = render_with_stats(
        &func,
        "setup_sync",
        0x140001450,
        &preview_options(),
        Some(&context),
    );

    assert!(
        rendered.contains("InitializeCriticalSection"),
        "IAT symbol must be resolved from RAM-space Copy source; got:\n{rendered}"
    );
    assert_eq!(
        stats.call_target_iat_slot_resolved_count, 1,
        "iat_slot_resolved_count must be 1"
    );
}

#[test]
fn exact_iat_call_arity_recovers_entry_owned_windows_registers() {
    const IAT_ADDR: u64 = 0x140008328;
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x1400015f0,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1400015f8,
                    output: Some(uniq(0x79600, 8)),
                    inputs: vec![uniq(IAT_ADDR, 8)],
                    asm_mnemonic: Some("CALL qword ptr [IAT]".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::CallInd,
                    address: 0x1400015f8,
                    output: None,
                    inputs: vec![uniq(0x79600, 8)],
                    asm_mnemonic: Some("CALL qword ptr [IAT]".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x1400015ff,
                    output: None,
                    inputs: vec![cst(1, 8)],
                    asm_mnemonic: Some("RET".to_string()),
                },
            ],
        }],
    };

    let mut context = PreviewTypeContext::default();
    context.iat_target_refs.insert(
        IAT_ADDR,
        CallTargetRef {
            address: Some(IAT_ADDR),
            symbol: "WaitForSingleObject".to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 255,
        },
    );
    context.call_prototype_summaries.insert(
        "WaitForSingleObject".to_string(),
        NirCallPrototypeSummary {
            variadic_fixed_arity: None,
            min_arity: 2,
            max_arity: 2,
            locked_exact_arity: Some(2),
            returns_void: false,
            param_pointer_pointees: vec![None; 2],
            param_surface_type_names: vec![None; 2],
        },
    );

    let rendered = render_mlil_preview_with_context(
        &func,
        "wait_for_one",
        0x1400015f0,
        &preview_options(),
        Some(&context),
    )
    .expect("preview render should succeed");

    assert!(
        rendered.contains("WaitForSingleObject(param_1, param_2)"),
        "an exact IAT prototype must recover entry-owned RCX/RDX values:\n{rendered}"
    );
}

/// `dir_name(file) { r = mdir_name(file); ... }` in a stripped binary: the
/// callee has no symbol, so the call target resolves to no name, but its body
/// was summarised under `sub_<address>` with a proven arity. The caller hands
/// its own `rdi` straight on without touching it; that register is the
/// call's argument and the caller's parameter.
#[test]
fn exact_arity_of_an_unnamed_internal_callee_recovers_a_passed_through_register() {
    let target = 0x401100;
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x401000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Call,
                    address: 0x401004,
                    output: None,
                    inputs: vec![cst(target as i64, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x401009,
                    output: None,
                    inputs: vec![cst(0, 8)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let mut context = PreviewTypeContext::default();
    context.call_prototype_summaries.insert(
        format!("sub_{target:x}"),
        NirCallPrototypeSummary {
            variadic_fixed_arity: None,
            min_arity: 1,
            max_arity: 1,
            locked_exact_arity: Some(1),
            returns_void: false,
            param_pointer_pointees: vec![None],
            param_surface_type_names: vec![None],
        },
    );
    let rendered = render_mlil_preview_with_context(
        &func,
        "caller",
        0x401000,
        &preview_options_for(CallingConvention::SystemVAmd64),
        Some(&context),
    )
    .expect("preview render should succeed");

    assert!(rendered.contains("sub_401100(param_1)"), "{rendered}");
}

/// `callee(rdata + offset, 0, 0)` on Win64, against an image whose read-only
/// `.rdata` holds `rdata`, with `callee` an import of arity 3.
fn render_import_call_with_rdata_pointer(callee: &str, rdata: &[u8], offset: u64) -> String {
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};
    const RDATA: u64 = 0x140002000;
    let target = 0x140001100_u64;
    let rcx = reg(0x08, 8);
    let rdx = reg(0x10, 8);
    let r8 = reg(0x80, 8);
    let copy = |seq_num, output: &Varnode, value: i64| PcodeOp {
        seq_num,
        opcode: PcodeOpcode::Copy,
        address: 0x140001000 + u64::from(seq_num) * 4,
        output: Some(output.clone()),
        inputs: vec![cst(value, 8)],
        asm_mnemonic: None,
    };
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x140001000,
            successors: vec![],
            ops: vec![
                copy(0, &rcx, (RDATA + offset) as i64),
                copy(1, &rdx, 0),
                copy(2, &r8, 0),
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Call,
                    address: 0x140001010,
                    output: None,
                    inputs: vec![cst(target as i64, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 4,
                    opcode: PcodeOpcode::Return,
                    address: 0x140001018,
                    output: None,
                    inputs: vec![cst(0, 8)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let binary =
        LoadedBinaryBuilder::new("strings.dll".to_string(), DataBuffer::Heap(rdata.to_vec()))
            .format("PE64")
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
            .build()
            .expect("test binary builds");
    let context = exact_import_context(target, callee, 3);
    render_mlil_preview_with_binary_and_context(
        &func,
        "caller",
        0x140001000,
        &preview_options_for(CallingConvention::WindowsX64),
        Some(&binary),
        Some(&context),
        None,
    )
    .expect("preview render should succeed")
}

/// `3b 00 00 00` is `";"` and `L";"` alike; the bytes cannot choose. The
/// prototype can: `GetEnvironmentVariableW` reads its first argument as a
/// `LPCWSTR`, so what it receives is `L";"`.
#[test]
fn a_one_character_literal_a_prototype_reads_as_utf16_is_wide() {
    let lone = b"\0\0;\0\0\0\0\0";
    let code = render_import_call_with_rdata_pointer("GetEnvironmentVariableW", lone, 2);
    assert!(code.contains("GetEnvironmentVariableW(L\";\""), "{code}");
}

/// Negative controls: the prototype is evidence for the width, never for
/// bytes that are not there.
#[test]
fn a_prototype_does_not_widen_a_literal_its_bytes_or_its_type_rule_out() {
    let lone = b"\0\0;\0\0\0\0\0";
    // A narrow parameter (`LPCSTR`) reads the same bytes as `";"`.
    let code = render_import_call_with_rdata_pointer("GetEnvironmentVariableA", lone, 2);
    assert!(code.contains("GetEnvironmentVariableA(\";\""), "{code}");
    assert!(!code.contains("L\""), "{code}");
    // No prototype, no evidence: the narrow reading stands.
    let code = render_import_call_with_rdata_pointer("three_args", lone, 2);
    assert!(code.contains("three_args(\";\""), "{code}");
    assert!(!code.contains("L\""), "{code}");
    // `"p"` followed by `"abc"`: no zero code unit after `p`, so there is no
    // UTF-16 string at that address for the prototype to name.
    let code =
        render_import_call_with_rdata_pointer("GetEnvironmentVariableW", b"\0\0p\0abc\0\0\0", 2);
    assert!(code.contains("GetEnvironmentVariableW(\"p\""), "{code}");
    assert!(!code.contains("L\""), "{code}");
}

/// `41 00 42 00 00 00` at an even address is `L"AB"` and also the byte
/// strings `"A"` then `"B"`; the bytes cannot choose, and on Windows the
/// UTF-16 reading is taken. The callee can choose: `GetEnvironmentVariableA`
/// reads a `LPCSTR`, so what it receives is `"A"`.
#[test]
fn a_prototype_that_reads_bytes_gets_the_byte_string() {
    let packed = b"\0\0A\0B\0\0\0";
    let code = render_import_call_with_rdata_pointer("GetEnvironmentVariableA", packed, 2);
    assert!(code.contains("GetEnvironmentVariableA(\"A\""), "{code}");
    assert!(!code.contains("L\""), "{code}");
    let code = render_import_call_with_rdata_pointer("GetEnvironmentVariableW", packed, 2);
    assert!(code.contains("GetEnvironmentVariableW(L\"AB\""), "{code}");
}
