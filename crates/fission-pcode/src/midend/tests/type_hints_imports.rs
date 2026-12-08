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
            param_exceeds_stack_slot: Vec::new(),
            variadic_fixed_arity: None,
            min_arity: arity,
            max_arity: arity,
            locked_exact_arity: Some(arity),
            proven_min_arity: None,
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
        param_exceeds_stack_slot: Vec::new(),
        variadic_fixed_arity,
        min_arity: 2,
        max_arity: 2,
        locked_exact_arity: None,
        proven_min_arity: None,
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
            param_exceeds_stack_slot: Vec::new(),
            variadic_fixed_arity: None,
            min_arity: 2,
            max_arity: 2,
            locked_exact_arity: Some(2),
            proven_min_arity: None,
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
            param_exceeds_stack_slot: Vec::new(),
            variadic_fixed_arity: None,
            min_arity: 1,
            max_arity: 1,
            locked_exact_arity: Some(1),
            proven_min_arity: None,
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

/// One x86-32 instruction's p-code, as Rust-Sleigh lifts it, tagged with its
/// address.
fn x86_32_ops(
    address: u64,
    ops: Vec<(PcodeOpcode, Option<Varnode>, Vec<Varnode>)>,
) -> Vec<PcodeOp> {
    ops.into_iter()
        .map(|(opcode, output, inputs)| PcodeOp {
            seq_num: 0,
            opcode,
            address,
            output,
            inputs,
            asm_mnemonic: None,
        })
        .collect()
}

/// `push value`: `tmp = value; esp -= 4; *esp = tmp`.
fn x86_32_push(address: u64, value: Varnode, tmp: u64) -> Vec<PcodeOp> {
    let esp = reg(0x10, 4);
    x86_32_ops(
        address,
        vec![
            (PcodeOpcode::Copy, Some(uniq(tmp, 4)), vec![value]),
            (
                PcodeOpcode::IntSub,
                Some(esp.clone()),
                vec![esp.clone(), cst(4, 4)],
            ),
            (PcodeOpcode::Store, None, vec![cst(3, 8), esp, uniq(tmp, 4)]),
        ],
    )
}

/// `mov reg, [ebp + disp]`.
fn x86_32_load_frame(address: u64, dest: Varnode, disp: i64) -> Vec<PcodeOp> {
    x86_32_ops(
        address,
        vec![
            (
                PcodeOpcode::IntAdd,
                Some(uniq(0x6600, 4)),
                vec![reg(0x14, 4), cst(disp, 4)],
            ),
            (
                PcodeOpcode::Load,
                Some(uniq(0x17300, 4)),
                vec![cst(3, 4), uniq(0x6600, 4)],
            ),
            (PcodeOpcode::Copy, Some(dest), vec![uniq(0x17300, 4)]),
        ],
    )
}

/// `call target` (direct) or `call dword ptr [iat]`, with the return-address
/// push the instruction itself lowers to.
fn x86_32_call(address: u64, length: u64, direct: Option<u64>, iat: Option<u64>) -> Vec<PcodeOp> {
    let esp = reg(0x10, 4);
    let mut ops = Vec::new();
    if let Some(slot) = iat {
        ops.push((
            PcodeOpcode::Load,
            Some(uniq(0x61500, 4)),
            vec![cst(3, 4), cst(slot as i64, 4)],
        ));
    }
    ops.push((
        PcodeOpcode::IntSub,
        Some(esp.clone()),
        vec![esp.clone(), cst(4, 4)],
    ));
    ops.push((
        PcodeOpcode::Store,
        None,
        vec![cst(3, 8), esp, cst((address + length) as i64, 4)],
    ));
    match (direct, iat) {
        (Some(target), _) => ops.push((PcodeOpcode::Call, None, vec![cst(target as i64, 4)])),
        (None, Some(_)) => ops.push((PcodeOpcode::CallInd, None, vec![uniq(0x61500, 4)])),
        (None, None) => unreachable!("a call has a target"),
    }
    x86_32_ops(address, ops)
}

/// `add esp, k`.
fn x86_32_release_stack(address: u64, bytes: i64) -> Vec<PcodeOp> {
    let esp = reg(0x10, 4);
    x86_32_ops(
        address,
        vec![(
            PcodeOpcode::IntAdd,
            Some(esp.clone()),
            vec![esp, cst(bytes, 4)],
        )],
    )
}

/// A function whose entry block is the usual `push ebp; mov ebp, esp; sub
/// esp, 0x80` frame setup and whose second block -- `ops`, from 0x401000,
/// then `ret` -- holds the calls. Calls past the entry block are where the
/// stack pointer is known only relative to itself, as in most of a real
/// function.
fn x86_32_import_caller(ops: Vec<Vec<PcodeOp>>) -> PcodeFunction {
    let esp = reg(0x10, 4);
    let ebp = reg(0x14, 4);
    let mut prologue = x86_32_push(0x400ff7, ebp.clone(), 0x41600);
    prologue.extend(x86_32_ops(
        0x400ff8,
        vec![(PcodeOpcode::Copy, Some(ebp), vec![esp.clone()])],
    ));
    prologue.extend(x86_32_ops(
        0x400ffa,
        vec![(
            PcodeOpcode::IntSub,
            Some(esp.clone()),
            vec![esp, cst(0x80, 4)],
        )],
    ));
    let mut body = ops.into_iter().flatten().collect::<Vec<_>>();
    let ret = body.last().map_or(0x401000, |op| op.address + 6);
    body.extend(x86_32_ops(
        ret,
        vec![(PcodeOpcode::Return, None, vec![cst(0, 4)])],
    ));
    for (seq, op) in prologue.iter_mut().chain(body.iter_mut()).enumerate() {
        op.seq_num = seq as u32;
    }
    PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x400ff7,
                successors: vec![1],
                ops: prologue,
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x401000,
                successors: vec![],
                ops: body,
            },
        ],
    }
}

fn x86_32_import_context(iat: u64, symbol: &str, arity: usize) -> PreviewTypeContext {
    let mut context = exact_import_context(iat, symbol, arity);
    context.iat_target_refs.insert(
        iat,
        CallTargetRef {
            address: Some(iat),
            symbol: symbol.to_string(),
            provenance: CallTargetProvenance::Import,
            edge_kind: CallEdgeKind::Import,
            confidence: 255,
        },
    );
    context
}

fn render_x86_32_import_caller(func: &PcodeFunction, context: &PreviewTypeContext) -> String {
    let mut options = preview_options_for(CallingConvention::X86_32);
    options.format = "PE".to_string();
    render_mlil_preview_with_context(func, "caller", 0x400ff7, &options, Some(context))
        .expect("preview render should succeed")
}

/// `push name; mov ecx, [ebp-0x7c]; push ecx; call [GetProcAddress]`: every
/// push writes `[esp]` after moving `esp`, so read by its displacement at the
/// store both pushes are argument 0. The call kept `ecx` and dropped the name
/// the machine passes, printing `GetProcAddress(h)` for a two-parameter API.
#[test]
fn x86_32_import_call_keeps_every_pushed_argument_across_an_interleaved_load() {
    let iat = 0x403024;
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, cst(0x402000, 4), 0x88900),
        x86_32_load_frame(0x401005, reg(0x4, 4), -0x7c),
        x86_32_push(0x401008, reg(0x4, 4), 0x41600),
        x86_32_call(0x401009, 6, None, Some(iat)),
    ]);
    let context = x86_32_import_context(iat, "two_params", 2);

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = rendered
        .lines()
        .find(|line| line.contains("two_params(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    // 0x402000, the pushed name, is the second argument and `ecx` the first.
    assert!(call.contains("two_params(local_7c, 4202496)"), "{rendered}");
}

/// `push 7; push [ebp+8]; call f; add esp, 4; push eax; push 0; call
/// [three]`. Whether `7` is still `three`'s third argument depends on how much
/// stack `f` consumed, and `add esp, 4` does not say: it proves `f` read at
/// most what the caller released only if `f` popped nothing itself, and
/// nothing typed says so for a 32-bit call. The walk stops at `f`, and
/// `three` keeps the two arguments pushed after it rather than a guess.
#[test]
fn x86_32_import_call_does_not_read_arguments_pushed_before_an_earlier_call() {
    let iat = 0x403028;
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, cst(7, 4), 0x88900),
        x86_32_load_frame(0x401002, reg(0x0, 4), 8),
        x86_32_push(0x401005, reg(0x0, 4), 0x41600),
        x86_32_call(0x401006, 5, Some(0x401100), None),
        x86_32_release_stack(0x40100b, 4),
        x86_32_push(0x40100e, reg(0x0, 4), 0x41600),
        x86_32_push(0x40100f, cst(0, 4), 0x88500),
        x86_32_call(0x401011, 6, None, Some(iat)),
    ]);
    let context = x86_32_import_context(iat, "three_params", 3);

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = rendered
        .lines()
        .find(|line| line.contains("three_params(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    let f = call_result(&rendered, "sub_401100");
    assert!(
        call.contains(&format!("three_params(0, {f})")),
        "{rendered}"
    );
}

/// `push 5; push 4; push 3; push 2; push 1; call f; add esp, 0xc; push 0;
/// call [three]`: the cleanup releases three of `f`'s five slots. The two
/// left hold `f`'s own arguments 3 and 4 -- `f` may have overwritten them --
/// and crossing `f` on the strength of its `add esp` read them as
/// `three_params(0, 4, 5)`.
#[test]
fn x86_32_partial_cleanup_does_not_hand_an_earlier_calls_arguments_to_the_next() {
    let iat = 0x403028;
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, cst(5, 4), 0x88900),
        x86_32_push(0x401002, cst(4, 4), 0x88900),
        x86_32_push(0x401004, cst(3, 4), 0x88900),
        x86_32_push(0x401006, cst(2, 4), 0x88900),
        x86_32_push(0x401008, cst(1, 4), 0x88900),
        x86_32_call(0x40100a, 5, Some(0x401100), None),
        x86_32_release_stack(0x40100f, 0xc),
        x86_32_push(0x401012, cst(0, 4), 0x88500),
        x86_32_call(0x401014, 6, None, Some(iat)),
    ]);
    let context = x86_32_import_context(iat, "three_params", 3);

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = rendered
        .lines()
        .find(|line| line.contains("three_params(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    assert!(call.contains("three_params(0)"), "{rendered}");
}

/// `push 0x33; push 0x22; call s; add esp, 4; push 0x11; call [three]` where
/// `s` pops its own argument (`ret 4`) and the `add esp, 4` releases the
/// earlier `0x33`. At `three`, `esp` is back above `0x33`, so its second
/// slot is not `0x33`; treating `s` as caller-cleaned shifted that push into
/// it: `three_params(17, 51)`.
#[test]
fn x86_32_deferred_cleanup_after_a_callee_popped_call_does_not_place_earlier_pushes() {
    let iat = 0x403028;
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, cst(0x33, 4), 0x88900),
        x86_32_push(0x401002, cst(0x22, 4), 0x88900),
        x86_32_call(0x401004, 5, Some(0x401100), None),
        x86_32_release_stack(0x401009, 4),
        x86_32_push(0x40100c, cst(0x11, 4), 0x88500),
        x86_32_call(0x40100e, 6, None, Some(iat)),
    ]);
    let context = x86_32_import_context(iat, "three_params", 3);

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = rendered
        .lines()
        .find(|line| line.contains("three_params(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    assert!(call.contains("three_params(17)"), "{rendered}");
}

/// `push 3; push 2; mov eax, [ebp-4]; push eax; call [wide]` for `wide(__int64
/// a, int b)`: `a` is the two slots `eax` and `2`, and `b` is `3`. Read one
/// slot per parameter, the call printed `wide(local_4, 2)` -- the high half
/// of `a` as `b`, and `b` gone.
#[test]
fn x86_32_declared_call_with_a_wide_parameter_is_not_read_slot_per_parameter() {
    let iat = 0x403028;
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, cst(3, 4), 0x88900),
        x86_32_push(0x401002, cst(2, 4), 0x88900),
        x86_32_load_frame(0x401004, reg(0x0, 4), -4),
        x86_32_push(0x401007, reg(0x0, 4), 0x41600),
        x86_32_call(0x401008, 6, None, Some(iat)),
    ]);
    let mut context = x86_32_import_context(iat, "wide", 2);
    context
        .call_prototype_summaries
        .get_mut("wide")
        .expect("declared")
        .param_exceeds_stack_slot = vec![true, false];

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = rendered
        .lines()
        .find(|line| line.contains("wide(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    assert!(call.contains("wide(local_4);"), "{rendered}");
}

/// `push eax; mov eax, [ebp-8]; push eax; call [two]`: the first push saved
/// the `eax` from before the load. Its value lowers to the bare name `eax`,
/// which at the call means the reloaded value, so `two_params(local_8, eax)`
/// would pass `local_8` twice to a reader. The argument list stops before a
/// value named by a register rewritten ahead of the call.
#[test]
fn x86_32_pushed_register_rewritten_before_the_call_is_not_printed_by_its_name() {
    let iat = 0x403024;
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, reg(0x0, 4), 0x88900),
        x86_32_load_frame(0x401001, reg(0x0, 4), -8),
        x86_32_push(0x401004, reg(0x0, 4), 0x41600),
        x86_32_call(0x401005, 6, None, Some(iat)),
    ]);
    let context = x86_32_import_context(iat, "two_params", 2);

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = rendered
        .lines()
        .find(|line| line.contains("two_params(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    assert!(call.contains("two_params(local_8);"), "{rendered}");
}

/// Control: without the `add esp, 4` the earlier callee pops its own argument
/// by an amount the caller does not show, so nothing before it can be placed
/// relative to this call. Reading through it anyway would make `f`'s argument
/// `[ebp+8]` the third argument of `three_params`.
#[test]
fn x86_32_import_call_does_not_read_past_a_callee_cleaned_call() {
    let iat = 0x403028;
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, cst(7, 4), 0x88900),
        x86_32_load_frame(0x401002, reg(0x0, 4), 8),
        x86_32_push(0x401005, reg(0x0, 4), 0x41600),
        x86_32_call(0x401006, 5, Some(0x401100), None),
        x86_32_push(0x40100b, reg(0x0, 4), 0x41600),
        x86_32_push(0x40100c, cst(0, 4), 0x88500),
        x86_32_call(0x40100e, 6, None, Some(iat)),
    ]);
    let context = x86_32_import_context(iat, "three_params", 3);

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = rendered
        .lines()
        .find(|line| line.contains("three_params(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    // Read through, `f`'s argument became the third: `three_params(0, eax,
    // param_8_0)`.
    let f = call_result(&rendered, "sub_401100");
    assert!(
        call.contains(&format!("three_params(0, {f})")),
        "{rendered}"
    );
}

/// `push 2; push 1; call f` with no declaration for `f`: the staged-store
/// scan read each push's `[esp]` as argument 0, kept the push nearest the
/// call and printed `f(1)`.
#[test]
fn x86_32_consecutive_pushes_to_an_undeclared_callee_are_all_arguments() {
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, cst(2, 4), 0x88900),
        x86_32_push(0x401002, cst(1, 4), 0x88900),
        x86_32_call(0x401004, 5, Some(0x401100), None),
        x86_32_release_stack(0x401009, 8),
    ]);

    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    assert!(rendered.contains("sub_401100(1, 2)"), "{rendered}");
}

/// `push 2; mov eax, [ebp-4]; push eax; call f; add esp, 8` with no
/// declaration for `f`: the push scan stopped at the load between the pushes
/// and printed `f(local_4)`. The caller's `add esp, 8` releases the two slots
/// pushes wrote, so `f` read both.
#[test]
fn x86_32_caller_cleanup_sizes_an_undeclared_call_with_interleaved_pushes() {
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, cst(2, 4), 0x88900),
        x86_32_load_frame(0x401002, reg(0x0, 4), -4),
        x86_32_push(0x401005, reg(0x0, 4), 0x41600),
        x86_32_call(0x401006, 5, Some(0x401100), None),
        x86_32_release_stack(0x40100b, 8),
    ]);

    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let call = rendered
        .lines()
        .find(|line| line.contains("sub_401100(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    assert!(call.contains(", 2)"), "{rendered}");
}

/// `push 2; mov eax, [ebp-4]; push eax; call f; add esp, 8` where `f`'s
/// summary is not locked and says one argument. An unlocked summary is a
/// lower bound (a truncated callee decode) or a hint, never a ceiling: both
/// pushed values reach the call.
#[test]
fn x86_32_unlocked_callee_summary_does_not_trim_cleanup_sized_arguments() {
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, cst(2, 4), 0x88900),
        x86_32_load_frame(0x401002, reg(0x0, 4), -4),
        x86_32_push(0x401005, reg(0x0, 4), 0x41600),
        x86_32_call(0x401006, 5, Some(0x401100), None),
        x86_32_release_stack(0x40100b, 8),
    ]);
    let mut context = PreviewTypeContext::default();
    context.call_prototype_summaries.insert(
        "sub_401100".to_string(),
        NirCallPrototypeSummary {
            min_arity: 1,
            max_arity: 1,
            ..NirCallPrototypeSummary::default()
        },
    );

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = rendered
        .lines()
        .find(|line| line.contains("sub_401100(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    assert!(call.contains("sub_401100(local_4, 2);"), "{rendered}");
}

/// `push esi; mov eax, [ebp-4]; push eax; call f; add esp, 8` with `esi`
/// never written in the function: GCC pads the outgoing area to 16 bytes
/// with a push of any register, here the caller's own `esi`, which no C
/// argument can name. The cleanup counts the pad; the call does not read it.
#[test]
fn x86_32_trailing_push_of_a_callee_saved_entry_value_is_padding() {
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, reg(0x18, 4), 0x88900),
        x86_32_load_frame(0x401001, reg(0x0, 4), -4),
        x86_32_push(0x401004, reg(0x0, 4), 0x41600),
        x86_32_call(0x401005, 5, Some(0x401100), None),
        x86_32_release_stack(0x40100a, 8),
    ]);

    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let call = rendered
        .lines()
        .find(|line| line.contains("sub_401100(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    assert!(call.contains("sub_401100(local_4);"), "{rendered}");
}

/// `push ebx; and esp, -16; sub esp, 0x20; call f`: the realignment and the
/// outgoing-area reservation move `esp` after the push, so the saved `ebx`
/// is not what `f` reads at `[esp]`. The push scan walked past both and
/// printed `f(ebx)` for a call that passes nothing.
#[test]
fn x86_32_push_before_a_stack_reservation_is_not_an_argument() {
    let esp = reg(0x10, 4);
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, reg(0xc, 4), 0x41600),
        x86_32_ops(
            0x401001,
            vec![(
                PcodeOpcode::IntAnd,
                Some(esp.clone()),
                vec![esp.clone(), cst(-16, 4)],
            )],
        ),
        x86_32_ops(
            0x401004,
            vec![(
                PcodeOpcode::IntSub,
                Some(esp.clone()),
                vec![esp, cst(0x20, 4)],
            )],
        ),
        x86_32_call(0x401007, 5, Some(0x401100), None),
    ]);

    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    assert!(rendered.contains("sub_401100()"), "{rendered}");
}

/// In a loop: `lea eax, [ebp-8]; push eax; mov eax, [ebp+8]; push eax;
/// call [two_params]`, with `eax` compared at the loop head and rewritten
/// between the two pushes. Each pushed value is the one the register held at
/// its push, not `eax` at the call, and both reach the call.
///
/// (Where a pushed register lowers to its bare name -- seen on a real
/// MSVC binary as `f(eax, eax, 1)` -- recovery stops before that value; this
/// fixture lowers both to their definitions, so it guards the values.)
#[test]
fn x86_32_pushes_in_a_loop_keep_the_value_each_register_had_at_its_push() {
    let iat = 0x403024;
    let esp = reg(0x10, 4);
    let ebp = reg(0x14, 4);
    let eax = reg(0x0, 4);
    let flag = reg(0x206, 1);
    let mut prologue = x86_32_push(0x400ff7, ebp.clone(), 0x41600);
    prologue.extend(x86_32_ops(
        0x400ff8,
        vec![(PcodeOpcode::Copy, Some(ebp.clone()), vec![esp.clone()])],
    ));
    prologue.extend(x86_32_ops(
        0x400ffa,
        vec![(PcodeOpcode::Copy, Some(eax.clone()), vec![cst(0, 4)])],
    ));
    let head = x86_32_ops(
        0x401000,
        vec![
            (
                PcodeOpcode::IntEqual,
                Some(flag.clone()),
                vec![eax.clone(), cst(0x7fff, 4)],
            ),
            (PcodeOpcode::CBranch, None, vec![cst(0x401100, 4), flag]),
        ],
    );
    let mut body = x86_32_ops(
        0x401010,
        vec![
            (
                PcodeOpcode::IntAdd,
                Some(uniq(0x6600, 4)),
                vec![ebp.clone(), cst(-8, 4)],
            ),
            (PcodeOpcode::Copy, Some(eax.clone()), vec![uniq(0x6600, 4)]),
        ],
    );
    body.extend(x86_32_push(0x401013, eax.clone(), 0x41600));
    body.extend(x86_32_load_frame(0x401014, eax.clone(), 8));
    body.extend(x86_32_push(0x401017, eax, 0x41600));
    body.extend(x86_32_call(0x401018, 6, None, Some(iat)));
    body.extend(x86_32_ops(
        0x40101e,
        vec![(PcodeOpcode::Branch, None, vec![cst(0x401000, 4)])],
    ));
    let exit = x86_32_ops(0x401100, vec![(PcodeOpcode::Return, None, vec![cst(0, 4)])]);
    let mut blocks = vec![
        (0x400ff7, prologue, vec![1]),
        (0x401000, head, vec![3, 2]),
        (0x401010, body, vec![1]),
        (0x401100, exit, vec![]),
    ];
    let mut seq = 0;
    for (_, ops, _) in &mut blocks {
        for op in ops.iter_mut() {
            op.seq_num = seq;
            seq += 1;
        }
    }
    let func = PcodeFunction {
        blocks: blocks
            .into_iter()
            .enumerate()
            .map(
                |(index, (start_address, ops, successors))| PcodeBasicBlock {
                    index: index as u32,
                    start_address,
                    successors,
                    ops,
                },
            )
            .collect(),
    };
    let context = x86_32_import_context(iat, "two_params", 2);

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = rendered
        .lines()
        .find(|line| line.contains("two_params(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    assert!(
        call.contains("two_params(param_1, iVar0 - 8)"),
        "{rendered}"
    );
}

/// `lea eax, [esp+0x1c]; push eax; lea eax, [esp+0x1c]; push eax; call
/// [two_params]`: the second `lea` runs after a push moved `esp`, so the two
/// addresses are four bytes apart. The output does not model that move and
/// printed one address twice. An address computed from `esp` before a later
/// move is not printed as an argument.
#[test]
fn x86_32_esp_relative_address_pushed_before_esp_moves_is_not_an_argument() {
    let iat = 0x403024;
    let esp = reg(0x10, 4);
    let eax = reg(0x0, 4);
    let lea = |address: u64| {
        x86_32_ops(
            address,
            vec![
                (
                    PcodeOpcode::IntAdd,
                    Some(uniq(0x6600, 4)),
                    vec![esp.clone(), cst(0x1c, 4)],
                ),
                (PcodeOpcode::Copy, Some(eax.clone()), vec![uniq(0x6600, 4)]),
            ],
        )
    };
    let func = x86_32_import_caller(vec![
        lea(0x401000),
        x86_32_push(0x401004, eax.clone(), 0x41600),
        lea(0x401005),
        x86_32_push(0x401009, eax.clone(), 0x41600),
        x86_32_call(0x40100a, 6, None, Some(iat)),
    ]);
    let context = x86_32_import_context(iat, "two_params", 2);

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = rendered
        .lines()
        .find(|line| line.contains("two_params(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    let args = call[call.find("two_params(").unwrap() + "two_params(".len()..]
        .trim_end_matches(';')
        .trim_end_matches(')');
    assert!(!args.contains(','), "{rendered}");
}

/// `mov eax, [esp+0x8c]; push eax; mov eax, [esp+0x8c]; push eax; call
/// [two_params]` in a block past the entry: the second load runs after a push
/// moved `esp`, so it reads the slot four bytes below the first -- the
/// first parameter where the first load read the second. Stack accesses were
/// named as if `esp` stood still within the block, which printed one slot
/// for both, so the call kept only one of them; with the push tracked it
/// passes both.
#[test]
fn x86_32_esp_relative_loads_across_a_push_pass_two_slots() {
    let iat = 0x403024;
    let eax = reg(0x0, 4);
    let func = x86_32_import_caller(vec![
        x86_32_load_esp(0x401000, eax.clone(), 0x8c),
        x86_32_push(0x401007, eax.clone(), 0x41600),
        x86_32_load_esp(0x401008, eax.clone(), 0x8c),
        x86_32_push(0x40100f, eax.clone(), 0x41600),
        x86_32_call(0x401010, 6, None, Some(iat)),
    ]);
    let context = x86_32_import_context(iat, "two_params", 2);

    let rendered = render_x86_32_import_caller(&func, &context);
    assert!(
        rendered.contains("two_params(param_1, param_2)"),
        "{rendered}"
    );
}

/// `push ebx; push esi; add eax, edi; push eax; call [three_params]; add
/// esp, 0xc` on a join past the entry: the carry `add` sets between the
/// second and third push is no call setup, so the push check stopped there
/// and only `push eax` counted as an argument. The declared arity still
/// reads all three pushes into the call, and the pushes before the `add`
/// also printed as stores to locals nothing reads (`local_8c = esi;`).
#[test]
fn x86_32_pushes_read_as_arguments_across_a_flag_setting_op_are_not_also_stores() {
    let iat = 0x403028;
    let eax = reg(0x0, 4);
    let mut func = x86_32_chain_of_blocks(vec![
        vec![x86_32_load_frame(0x400ffd, reg(0x4, 4), 12)],
        vec![x86_32_load_frame(0x401008, reg(0x4, 4), 16)],
        vec![
            x86_32_load_frame(0x401010, reg(0xc, 4), 8),
            x86_32_push(0x401013, reg(0xc, 4), 0x41600),
            x86_32_push(0x401014, reg(0x18, 4), 0x41700),
            x86_32_ops(
                0x401015,
                vec![
                    (
                        PcodeOpcode::IntCarry,
                        Some(reg(0x200, 1)),
                        vec![eax.clone(), reg(0x1c, 4)],
                    ),
                    (
                        PcodeOpcode::IntAdd,
                        Some(eax.clone()),
                        vec![eax.clone(), reg(0x1c, 4)],
                    ),
                ],
            ),
            x86_32_push(0x401017, eax, 0x41800),
            x86_32_call(0x401018, 6, None, Some(iat)),
            x86_32_release_stack(0x40101e, 0xc),
        ],
    ]);
    // `if (ecx) skip the middle block`: the call sits on a join.
    let branch = func.blocks[1].ops.last_mut().expect("a terminator");
    branch.opcode = PcodeOpcode::CBranch;
    branch.inputs = vec![cst(0x401010, 4), reg(0x4, 4)];
    func.blocks[1].successors = vec![3, 2];
    let context = x86_32_import_context(iat, "three_params", 3);

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = rendered
        .lines()
        .find(|line| line.contains("three_params(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    assert!(
        call.contains("three_params(eax + edi, esi, param_1)"),
        "{rendered}"
    );
    assert!(
        !rendered
            .lines()
            .any(|line| line.trim_start().starts_with("local_")),
        "{rendered}"
    );
}

/// `mov reg, [esp + disp]`.
fn x86_32_load_esp(address: u64, dest: Varnode, disp: i64) -> Vec<PcodeOp> {
    x86_32_ops(
        address,
        vec![
            (
                PcodeOpcode::IntAdd,
                Some(uniq(0x6600, 4)),
                vec![reg(0x10, 4), cst(disp, 4)],
            ),
            (
                PcodeOpcode::Load,
                Some(uniq(0x17300, 4)),
                vec![cst(3, 4), uniq(0x6600, 4)],
            ),
            (PcodeOpcode::Copy, Some(dest), vec![uniq(0x17300, 4)]),
        ],
    )
}

/// `lea reg, [esp + disp]`.
fn x86_32_lea_esp_via_temp(address: u64, dest: Varnode, disp: i64) -> Vec<PcodeOp> {
    x86_32_ops(
        address,
        vec![
            (
                PcodeOpcode::IntAdd,
                Some(uniq(0x6600, 4)),
                vec![reg(0x10, 4), cst(disp, 4)],
            ),
            (PcodeOpcode::Copy, Some(dest), vec![uniq(0x6600, 4)]),
        ],
    )
}

/// `mov dword [esp + disp], value`.
fn x86_32_store_esp_via_temp(address: u64, disp: i64, value: Varnode) -> Vec<PcodeOp> {
    x86_32_ops(
        address,
        vec![
            (
                PcodeOpcode::IntAdd,
                Some(uniq(0x6600, 4)),
                vec![reg(0x10, 4), cst(disp, 4)],
            ),
            (
                PcodeOpcode::Store,
                None,
                vec![cst(3, 4), uniq(0x6600, 4), value],
            ),
        ],
    )
}

/// `mov [global], src`.
fn x86_32_store_global(address: u64, global: u64, src: Varnode) -> Vec<PcodeOp> {
    x86_32_ops(
        address,
        vec![(
            PcodeOpcode::Store,
            None,
            vec![cst(3, 4), cst(global as i64, 4), src],
        )],
    )
}

/// `pop reg`: `reg = *esp; esp += 4`.
fn x86_32_pop(address: u64, dest: Varnode) -> Vec<PcodeOp> {
    let esp = reg(0x10, 4);
    x86_32_ops(
        address,
        vec![
            (PcodeOpcode::Load, Some(dest), vec![cst(3, 4), esp.clone()]),
            (PcodeOpcode::IntAdd, Some(esp.clone()), vec![esp, cst(4, 4)]),
        ],
    )
}

/// The right-hand side of the store to `global` in `rendered`.
fn stored_to_global(rendered: &str, global: u64) -> String {
    let marker = format!("({global})");
    let line = rendered
        .lines()
        .find(|line| line.contains(&marker) && line.contains(" = "))
        .unwrap_or_else(|| panic!("no store to {marker} in:\n{rendered}"));
    line[line.find(" = ").unwrap() + 3..]
        .trim()
        .trim_end_matches(';')
        .to_string()
}

/// [`x86_32_import_caller`] with a third block after `ops`: `push eax; call
/// 0x401200; add esp, 4; ret`. Only a call makes the frame-wide
/// stack-pointer map give up on x86-32 -- the callee may pop its arguments
/// -- and a call in the same block as `ops` would take its stores for
/// staged arguments.
fn x86_32_caller_with_a_later_call(ops: Vec<Vec<PcodeOp>>) -> PcodeFunction {
    let mut func = x86_32_import_caller(ops);
    let body = &mut func.blocks[1];
    body.ops.pop(); // its `ret`
    let next = body.ops.last().map_or(0x401000, |op| op.address) + 6;
    body.ops.extend(x86_32_ops(
        next,
        vec![(PcodeOpcode::Branch, None, vec![cst(next as i64 + 2, 4)])],
    ));
    body.successors = vec![2];
    let start = next + 2;
    let mut tail = x86_32_push(start, reg(0x0, 4), 0x41600);
    tail.extend(x86_32_call(start + 1, 5, Some(0x401200), None));
    tail.extend(x86_32_release_stack(start + 6, 4));
    tail.extend(x86_32_ops(
        start + 9,
        vec![(PcodeOpcode::Return, None, vec![cst(0, 4)])],
    ));
    func.blocks.push(PcodeBasicBlock {
        index: 2,
        start_address: start,
        successors: vec![],
        ops: tail,
    });
    for (seq, op) in func
        .blocks
        .iter_mut()
        .flat_map(|block| block.ops.iter_mut())
        .enumerate()
    {
        op.seq_num = seq as u32;
    }
    func
}

/// `mov [esp+0x10], 1; push ebx; mov [esp+0x14], 2; pop ebx; mov edx,
/// [esp+0x10]` past the entry block: both stores write one local, because
/// the push moved `esp` four bytes down in between, so the load reads 2.
/// Named as if `esp` stood still, the second store went to the local above
/// and the load read 1.
#[test]
fn x86_32_esp_store_after_a_push_past_the_entry_block_writes_the_same_local() {
    let edx = reg(0x8, 4);
    let ebx = reg(0xc, 4);
    let func = x86_32_caller_with_a_later_call(vec![
        x86_32_store_esp_via_temp(0x401000, 0x10, cst(1, 4)),
        x86_32_push(0x401008, ebx.clone(), 0x41600),
        x86_32_store_esp_via_temp(0x401009, 0x14, cst(2, 4)),
        x86_32_pop(0x401011, ebx),
        x86_32_load_esp(0x401012, edx.clone(), 0x10),
        x86_32_store_global(0x401016, 0x404000, edx),
    ]);

    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let read = stored_to_global(&rendered, 0x404000);
    assert!(
        read == "2" || rendered.contains(&format!("{read} = 2;")),
        "{rendered}"
    );
}

/// `mov [esp+0x10], 7; lea eax, [esp+0x10]; push ebx; lea edx, [esp+0x14]`
/// past the entry block: one local's address taken twice, four bytes apart
/// in `esp` terms because of the push in between.
#[test]
fn x86_32_esp_address_after_a_push_past_the_entry_block_names_the_same_local() {
    let eax = reg(0x0, 4);
    let edx = reg(0x8, 4);
    let ebx = reg(0xc, 4);
    let func = x86_32_caller_with_a_later_call(vec![
        x86_32_store_esp_via_temp(0x400ff0, 0x10, cst(7, 4)),
        x86_32_lea_esp_via_temp(0x401000, eax.clone(), 0x10),
        x86_32_push(0x401004, ebx.clone(), 0x41600),
        x86_32_lea_esp_via_temp(0x401005, edx.clone(), 0x14),
        x86_32_store_global(0x401009, 0x404000, eax),
        x86_32_store_global(0x40100f, 0x404004, edx),
        x86_32_pop(0x401015, ebx),
    ]);

    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let before_push = stored_to_global(&rendered, 0x404000);
    let after_push = stored_to_global(&rendered, 0x404004);
    assert_eq!(before_push, after_push, "{rendered}");
    assert!(before_push.starts_with('&'), "{rendered}");
}

/// [`x86_32_import_caller`] as a function that is one block: the frame
/// setup, `ops`, then `add esp, 0x80; pop ebp; ret`.
fn x86_32_single_block_caller(ops: Vec<Vec<PcodeOp>>) -> PcodeFunction {
    let mut func = x86_32_import_caller(ops);
    let mut body = func.blocks.pop().expect("body block").ops;
    let ret = body.pop().expect("its ret");
    body.extend(x86_32_release_stack(ret.address, 0x80));
    body.extend(x86_32_pop(ret.address + 3, reg(0x14, 4)));
    body.extend(x86_32_ops(
        ret.address + 4,
        vec![(PcodeOpcode::Return, None, vec![cst(0, 4)])],
    ));
    func.blocks[0].ops.extend(body);
    func.blocks[0].successors = vec![];
    for (seq, op) in func.blocks[0].ops.iter_mut().enumerate() {
        op.seq_num = seq as u32;
    }
    func
}

/// `push eax; call f; add esp, 4; mov [esp+0x10], 1; push ebx; mov
/// [esp+0x14], 2; pop ebx; mov edx, [esp+0x10]` in a function that is one
/// block: all three accesses are one local, and the load reads 2. The entry
/// block's own table counted the call's return-address push as a lasting
/// move and never saw the `add esp` or the `pop`, so the stores named
/// locals eight bytes too low and the load one twelve bytes too low,
/// reading a local nothing had written.
#[test]
fn x86_32_esp_slots_after_a_call_in_the_entry_block_are_the_same_local() {
    let eax = reg(0x0, 4);
    let edx = reg(0x8, 4);
    let ebx = reg(0xc, 4);
    let func = x86_32_single_block_caller(vec![
        x86_32_push(0x401000, eax, 0x41600),
        x86_32_call(0x401001, 5, Some(0x401200), None),
        x86_32_release_stack(0x401006, 4),
        x86_32_store_esp_via_temp(0x401009, 0x10, cst(1, 4)),
        x86_32_push(0x401011, ebx.clone(), 0x41600),
        x86_32_store_esp_via_temp(0x401012, 0x14, cst(2, 4)),
        x86_32_pop(0x40101a, ebx),
        x86_32_load_esp(0x40101b, edx.clone(), 0x10),
        x86_32_store_global(0x40101f, 0x404000, edx),
    ]);

    let context = with_callee_stack_frame(PreviewTypeContext::default(), 0x401200, 4, 8);
    let rendered = render_x86_32_import_caller(&func, &context);
    // The frame is the pushed `ebp` and `sub esp, 0x80`: `esp` stands 0x84
    // below entry-rsp, and the `push eax; call f; add esp, 4` leaves it
    // there, so `[esp+0x10]` is the local 0x74 bytes below entry-rsp. A
    // return-address push that is never given back names `local_78`.
    let read = stored_to_global(&rendered, 0x404000);
    assert!(
        rendered.contains("local_74 = 1;")
            && rendered.contains("local_74 = 2;")
            && (read == "2" || read == "local_74"),
        "{rendered}"
    );
}

/// `push ebp; mov ebp, esp; sub esp, 0x80`, then `bodies` as blocks that
/// each branch to the next, the last then `ret`.
fn x86_32_chain_of_blocks(bodies: Vec<Vec<Vec<PcodeOp>>>) -> PcodeFunction {
    let mut func = x86_32_import_caller(vec![]);
    func.blocks.truncate(1);
    let count = bodies.len();
    let mut starts: Vec<u64> = Vec::new();
    let mut blocks: Vec<Vec<PcodeOp>> = Vec::new();
    for body in bodies {
        let ops: Vec<PcodeOp> = body.into_iter().flatten().collect();
        starts.push(ops.first().expect("a block has ops").address);
        blocks.push(ops);
    }
    for (index, mut ops) in blocks.into_iter().enumerate() {
        let next = ops.last().map_or(0, |op| op.address) + 6;
        let terminator = match starts.get(index + 1) {
            Some(&target) => (PcodeOpcode::Branch, None, vec![cst(target as i64, 4)]),
            None => (PcodeOpcode::Return, None, vec![cst(0, 4)]),
        };
        ops.extend(x86_32_ops(next, vec![terminator]));
        func.blocks.push(PcodeBasicBlock {
            index: index as u32 + 1,
            start_address: starts[index],
            successors: if index + 1 < count {
                vec![index as u32 + 2]
            } else {
                vec![]
            },
            ops,
        });
    }
    func.blocks[0].successors = vec![1];
    for (seq, op) in func
        .blocks
        .iter_mut()
        .flat_map(|block| block.ops.iter_mut())
        .enumerate()
    {
        op.seq_num = seq as u32;
    }
    func
}

/// `push 0; push 0; call f; mov eax, [esp+0x18]; add esp, 0x14` reads the
/// local `mov [esp+0x10], ecx` wrote a block earlier: the call is
/// caller-clean, so `esp` is eight bytes down at the load. GCC sizes the
/// release to keep the next call aligned, so it takes more than the call
/// pushed and the block ends off its starting depth, which leaves the
/// block's balance unable to say what the call released. The cspec does:
/// under `x86gcc.cspec` no prototype's callee pops (`extrapop="4"`).
#[test]
fn x86_32_esp_load_after_a_call_reads_the_same_local_when_no_callee_pops() {
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let func = x86_32_chain_of_blocks(vec![
        vec![x86_32_store_esp_via_temp(0x401000, 0x10, ecx)],
        vec![
            x86_32_push(0x401100, cst(0, 4), 0x41600),
            x86_32_push(0x401102, cst(0, 4), 0x41600),
            x86_32_call(0x401104, 5, Some(0x401200), None),
            x86_32_load_esp(0x401109, eax.clone(), 0x18),
            x86_32_release_stack(0x40110d, 0x14),
            x86_32_store_global(0x401110, 0x404000, eax),
        ],
    ]);
    let mut options = preview_options_for(CallingConvention::X86_32);
    options.cspec_extrapop = Some(4);
    let rendered = render_mlil_preview_with_context(
        &func,
        "caller",
        0x400ff7,
        &options,
        Some(&PreviewTypeContext::default()),
    )
    .expect("preview render should succeed");

    let read = stored_to_global(&rendered, 0x404000);
    assert!(
        read == "ecx" || rendered.contains(&format!("{read} = ecx;")),
        "{rendered}"
    );
}

/// `push 7; <ecx>; add eax, edi; call f` past the entry block, where `f`'s
/// body reads nothing above its return address. The `add`'s flags end the
/// push check, so the argument-area rule decides whether the store of 7 is
/// printed.
fn x86_32_push_then_flags_then_call(ecx: Vec<PcodeOp>) -> String {
    let eax = reg(0x0, 4);
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, cst(7, 4), 0x41600),
        ecx,
        x86_32_ops(
            0x401007,
            vec![(
                PcodeOpcode::IntCarry,
                Some(reg(0x200, 1)),
                vec![eax, reg(0x1c, 4)],
            )],
        ),
        x86_32_call(0x401009, 5, Some(0x401100), None),
    ]);
    let context = with_callee_stack_frame(PreviewTypeContext::default(), 0x401100, 4, 4);
    render_x86_32_import_caller(&func, &context)
}

/// The callee is handed the address of the slot a push wrote, in `ecx`
/// (`mov ecx, esp`) or from `lea ecx, [esp]`: it can read or rewrite the
/// memory, which no argument carries, so the store is the slot's
/// initialization and is printed. The argument-area rule dropped it on the
/// strength of the call being the next one in the block.
#[test]
fn x86_32_push_whose_address_the_call_is_handed_is_still_stored() {
    let esp = reg(0x10, 4);
    for (shape, ecx) in [
        (
            "mov ecx, esp",
            x86_32_set_register(0x401005, reg(0x4, 4), esp),
        ),
        (
            "lea ecx, [esp]",
            x86_32_lea_esp_via_temp(0x401005, reg(0x4, 4), 0),
        ),
    ] {
        let rendered = x86_32_push_then_flags_then_call(ecx);
        assert!(
            rendered.contains("local_88 = 7;"),
            "{shape} hands the callee the slot:\n{rendered}"
        );
    }
}

/// The same call handed no address into the slot -- an unrelated register,
/// or an address above it that cannot reach it -- reads the pushed word only
/// as its argument, and the store stays dropped.
#[test]
fn x86_32_push_whose_address_the_call_is_not_handed_is_not_also_a_store() {
    for (shape, ecx) in [
        (
            "mov ecx, ebx",
            x86_32_set_register(0x401005, reg(0x4, 4), reg(0xc, 4)),
        ),
        (
            "lea ecx, [esp+0x40]",
            x86_32_lea_esp_via_temp(0x401005, reg(0x4, 4), 0x40),
        ),
    ] {
        let rendered = x86_32_push_then_flags_then_call(ecx);
        assert!(
            !rendered.contains("local_88"),
            "{shape} hands the callee no address into the slot:\n{rendered}"
        );
        assert!(rendered.contains("sub_401100(7)"), "{rendered}");
    }
}

/// `mov [esp+0x10], ecx` in one block and a `push 0` in the next, which
/// leaves the stack pointer four lower where the block after it begins:
/// `[esp+0x14]` there is the slot the first block named `[esp+0x10]`. GCC
/// lets arguments accumulate across a branch, so a block does not begin at
/// the post-prologue depth. Named as if it did, the load read the local
/// four bytes above the store.
#[test]
fn x86_32_block_after_a_push_in_its_predecessor_reads_the_same_local() {
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let func = x86_32_chain_of_blocks(vec![
        vec![x86_32_store_esp_via_temp(0x401000, 0x10, ecx)],
        vec![x86_32_push(0x401100, cst(0, 4), 0x41600)],
        vec![
            x86_32_load_esp(0x401200, eax.clone(), 0x14),
            x86_32_store_global(0x401204, 0x404000, eax),
        ],
    ]);
    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let read = stored_to_global(&rendered, 0x404000);
    assert!(
        read == "ecx" || rendered.contains(&format!("{read} = ecx;")),
        "{rendered}"
    );
}

/// Blocks `(start, ops, successors)` with the usual `push ebp; mov ebp, esp`
/// prologue ops supplied by the caller; numbers every op in order.
fn x86_32_blocks(blocks: Vec<(u64, Vec<PcodeOp>, Vec<u32>)>) -> PcodeFunction {
    let mut seq = 0;
    PcodeFunction {
        blocks: blocks
            .into_iter()
            .enumerate()
            .map(|(index, (start_address, mut ops, successors))| {
                for op in ops.iter_mut() {
                    op.seq_num = seq;
                    seq += 1;
                }
                PcodeBasicBlock {
                    index: index as u32,
                    start_address,
                    successors,
                    ops,
                }
            })
            .collect(),
    }
}

fn x86_32_frame_prologue() -> Vec<PcodeOp> {
    let esp = reg(0x10, 4);
    let ebp = reg(0x14, 4);
    let mut prologue = x86_32_push(0x400ff7, ebp.clone(), 0x41600);
    prologue.extend(x86_32_ops(
        0x400ff8,
        vec![(PcodeOpcode::Copy, Some(ebp), vec![esp])],
    ));
    prologue
}

/// `push esi; push local_4; call f; add esp, 8` with `esi` written on both
/// arms of an `if/else` before it. No single definition reaches the push,
/// but `esi` is not the caller's value: the push is an argument, not
/// padding, and the call keeps it.
#[test]
fn x86_32_push_of_a_register_written_on_both_arms_is_an_argument() {
    let esi = reg(0x18, 4);
    let eax = reg(0x0, 4);
    let flag = reg(0x206, 1);
    let mut entry = x86_32_frame_prologue();
    entry.extend(x86_32_load_frame(0x400ffa, eax.clone(), 8));
    entry.extend(x86_32_ops(
        0x400ffd,
        vec![
            (
                PcodeOpcode::IntEqual,
                Some(flag.clone()),
                vec![eax.clone(), cst(0, 4)],
            ),
            (PcodeOpcode::CBranch, None, vec![cst(0x401010, 4), flag]),
        ],
    ));
    let mut then_arm = x86_32_ops(
        0x401000,
        vec![(PcodeOpcode::Copy, Some(esi.clone()), vec![cst(1, 4)])],
    );
    then_arm.extend(x86_32_ops(
        0x401005,
        vec![(PcodeOpcode::Branch, None, vec![cst(0x401020, 4)])],
    ));
    let else_arm = x86_32_ops(
        0x401010,
        vec![(PcodeOpcode::Copy, Some(esi.clone()), vec![cst(2, 4)])],
    );
    let mut join = x86_32_push(0x401020, esi, 0x88900);
    join.extend(x86_32_load_frame(0x401021, eax.clone(), -4));
    join.extend(x86_32_push(0x401024, eax, 0x41600));
    join.extend(x86_32_call(0x401025, 5, Some(0x401100), None));
    join.extend(x86_32_release_stack(0x40102a, 8));
    join.extend(x86_32_ops(
        0x40102d,
        vec![(PcodeOpcode::Return, None, vec![cst(0, 4)])],
    ));
    let func = x86_32_blocks(vec![
        (0x400ff7, entry, vec![2, 1]),
        (0x401000, then_arm, vec![3]),
        (0x401010, else_arm, vec![3]),
        (0x401020, join, vec![]),
    ]);

    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let call = rendered
        .lines()
        .find(|line| line.contains("sub_401100(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    assert!(
        call.contains("sub_401100(local_4, param_1 ? 1 : 2);"),
        "{rendered}"
    );
}

/// A loop counter in `esi` pushed as an argument: `esi = 0; loop: push esi;
/// push local_4; call f; add esp, 8; esi += 1`. The push reads the counter,
/// which the loop defines, so the call keeps it.
#[test]
fn x86_32_push_of_a_loop_carried_register_is_an_argument() {
    let esi = reg(0x18, 4);
    let eax = reg(0x0, 4);
    let flag = reg(0x206, 1);
    let mut entry = x86_32_frame_prologue();
    entry.extend(x86_32_ops(
        0x400ffa,
        vec![(PcodeOpcode::Copy, Some(esi.clone()), vec![cst(0, 4)])],
    ));
    let head = x86_32_ops(
        0x401000,
        vec![
            (
                PcodeOpcode::IntEqual,
                Some(flag.clone()),
                vec![esi.clone(), cst(10, 4)],
            ),
            (PcodeOpcode::CBranch, None, vec![cst(0x401100, 4), flag]),
        ],
    );
    let mut body = x86_32_push(0x401010, esi.clone(), 0x88900);
    body.extend(x86_32_load_frame(0x401011, eax.clone(), -4));
    body.extend(x86_32_push(0x401014, eax, 0x41600));
    body.extend(x86_32_call(0x401015, 5, Some(0x401200), None));
    body.extend(x86_32_release_stack(0x40101a, 8));
    body.extend(x86_32_ops(
        0x40101d,
        vec![
            (PcodeOpcode::IntAdd, Some(esi.clone()), vec![esi, cst(1, 4)]),
            (PcodeOpcode::Branch, None, vec![cst(0x401000, 4)]),
        ],
    ));
    let exit = x86_32_ops(0x401100, vec![(PcodeOpcode::Return, None, vec![cst(0, 4)])]);
    let func = x86_32_blocks(vec![
        (0x400ff7, entry, vec![1]),
        (0x401000, head, vec![3, 2]),
        (0x401010, body, vec![1]),
        (0x401100, exit, vec![]),
    ]);

    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let call = rendered
        .lines()
        .find(|line| line.contains("sub_401200(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call in:\n{rendered}"));
    // The pushed register is the loop's counter.
    let header = &rendered[rendered.find("for (").expect("for loop") + "for (".len()..];
    let counter = header.split_once(" = ").expect("for-loop initialiser").0;
    assert!(
        call.contains(&format!("sub_401200(local_4, {counter});")),
        "{rendered}"
    );
}

/// What the body of the direct callee at `target` proves: it returns with the
/// stack pointer `return_delta` above its entry value (4 for a plain `ret`,
/// `4 + n` for `ret n`) and touches nothing at or above its entry past
/// `extent` bytes (4 for the return address, plus 4 per argument slot).
fn with_callee_stack_frame(
    mut context: PreviewTypeContext,
    target: u64,
    return_delta: i64,
    extent: u64,
) -> PreviewTypeContext {
    context.callee_stack_frames.insert(
        target,
        NirCalleeStackFrame {
            return_stack_delta: Some(return_delta),
            incoming_stack_extent: Some(extent),
        },
    );
    context
}

/// The variable a printed `name = callee(...);` assigns the call's result to.
fn call_result<'a>(rendered: &'a str, callee: &str) -> &'a str {
    rendered
        .lines()
        .find_map(|line| {
            let (name, rhs) = line.trim().split_once(" = ")?;
            rhs.starts_with(&format!("{callee}(")).then_some(name)
        })
        .unwrap_or_else(|| panic!("no result of {callee} in:\n{rendered}"))
}

fn printed_call<'a>(rendered: &'a str, callee: &str) -> &'a str {
    rendered
        .lines()
        .find(|line| line.contains(&format!("{callee}(")) && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call to {callee} in:\n{rendered}"))
}

/// The walk of
/// `x86_32_import_call_does_not_read_arguments_pushed_before_an_earlier_call`
/// stopped at `f` because nothing said what `f` consumed. Here `f`'s body
/// proves it: a plain `ret` (it pops only the return address) and one
/// argument slot read. The `add esp, 4` after it then releases everything `f`
/// could have touched, and the `7` pushed before it is `three`'s third
/// argument -- the MSVC `WideCharToMultiByte` shape, where four of eight
/// arguments sat before a nested `call sub_X; add esp, 4`.
#[test]
fn x86_32_call_reads_arguments_pushed_before_a_call_its_callee_proves_caller_cleaned() {
    let iat = 0x403028;
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, cst(7, 4), 0x88900),
        x86_32_load_frame(0x401002, reg(0x0, 4), 8),
        x86_32_push(0x401005, reg(0x0, 4), 0x41600),
        x86_32_call(0x401006, 5, Some(0x401100), None),
        x86_32_release_stack(0x40100b, 4),
        x86_32_push(0x40100e, reg(0x0, 4), 0x41600),
        x86_32_push(0x40100f, cst(0, 4), 0x88500),
        x86_32_call(0x401011, 6, None, Some(iat)),
    ]);
    let context = with_callee_stack_frame(
        x86_32_import_context(iat, "three_params", 3),
        0x401100,
        4,
        8,
    );

    let rendered = render_x86_32_import_caller(&func, &context);
    let f = call_result(&rendered, "sub_401100");
    assert!(
        printed_call(&rendered, "three_params").contains(&format!("three_params(0, {f}, 7)")),
        "{rendered}"
    );
}

/// `push 5; push 4; push 3; push 2; push 1; call f; add esp, 0xc; push 0;
/// call [three]` where `f`'s body proves a plain `ret` and five slots read.
/// Crossing `f` is proven, but the cleanup releases three of its five slots:
/// `f` could have rewritten the two left, which are `three`'s second and
/// third slots. The arguments stop there instead of printing the pushed `4`
/// and `5`.
#[test]
fn x86_32_crossed_call_reaching_past_its_cleanup_leaves_those_slots_unread() {
    let iat = 0x403028;
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, cst(5, 4), 0x88900),
        x86_32_push(0x401002, cst(4, 4), 0x88900),
        x86_32_push(0x401004, cst(3, 4), 0x88900),
        x86_32_push(0x401006, cst(2, 4), 0x88900),
        x86_32_push(0x401008, cst(1, 4), 0x88900),
        x86_32_call(0x40100a, 5, Some(0x401100), None),
        x86_32_release_stack(0x40100f, 0xc),
        x86_32_push(0x401012, cst(0, 4), 0x88500),
        x86_32_call(0x401014, 6, None, Some(iat)),
    ]);
    let context = with_callee_stack_frame(
        x86_32_import_context(iat, "three_params", 3),
        0x401100,
        4,
        4 + 5 * 4,
    );

    let rendered = render_x86_32_import_caller(&func, &context);
    assert!(
        printed_call(&rendered, "three_params").contains("three_params(0)"),
        "{rendered}"
    );
}

/// `push 0x33; push 0x22; push 0x21; call s; push 0x11; call [three]` where
/// `s` ends in `ret 8`: it pops `0x21` and `0x22` itself, so at `three` the
/// stack pointer is back below `0x33`, and `0x11` overwrote the slot `0x22`
/// had. `three` reads `0x11`, then `0x33`. Read as caller-cleaned, the
/// pushes of `0x21` and `0x22` land in `three`'s second and third slots.
#[test]
fn x86_32_call_shifts_earlier_pushes_by_the_purge_of_a_crossed_callee() {
    let iat = 0x403028;
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, cst(0x33, 4), 0x88900),
        x86_32_push(0x401002, cst(0x22, 4), 0x88900),
        x86_32_push(0x401004, cst(0x21, 4), 0x88900),
        x86_32_call(0x401006, 5, Some(0x401100), None),
        x86_32_push(0x40100b, cst(0x11, 4), 0x88500),
        x86_32_call(0x40100d, 6, None, Some(iat)),
    ]);
    // `ret 8`: the return address and two slots popped, two slots read.
    let context = with_callee_stack_frame(
        x86_32_import_context(iat, "three_params", 3),
        0x401100,
        12,
        12,
    );

    let rendered = render_x86_32_import_caller(&func, &context);
    assert!(
        printed_call(&rendered, "three_params").contains("three_params(17, 51)"),
        "{rendered}"
    );
}

/// `push ecx; push 5; call g; add esp, 4; push 0; call [two]` with `g`
/// proven caller-cleaned: `ecx` is `two`'s second argument, but `g` does not
/// preserve `ecx`, so the bare name `ecx` at the call would read what `g`
/// left there. The arguments stop before it.
#[test]
fn x86_32_register_pushed_before_a_crossed_call_that_clobbers_it_is_not_printed_by_name() {
    let iat = 0x403024;
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, reg(0x4, 4), 0x41600),
        x86_32_push(0x401001, cst(5, 4), 0x88900),
        x86_32_call(0x401003, 5, Some(0x401100), None),
        x86_32_release_stack(0x401008, 4),
        x86_32_push(0x40100b, cst(0, 4), 0x88500),
        x86_32_call(0x40100d, 6, None, Some(iat)),
    ]);
    let context =
        with_callee_stack_frame(x86_32_import_context(iat, "two_params", 2), 0x401100, 4, 8);

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = printed_call(&rendered, "two_params");
    assert!(!call.contains("ecx"), "{rendered}");
}

/// Control: the same shape with `ebx`, which every callee preserves, keeps
/// the register as the second argument.
#[test]
fn x86_32_preserved_register_pushed_before_a_crossed_call_stays_an_argument() {
    let iat = 0x403024;
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, reg(0xc, 4), 0x41600),
        x86_32_push(0x401001, cst(5, 4), 0x88900),
        x86_32_call(0x401003, 5, Some(0x401100), None),
        x86_32_release_stack(0x401008, 4),
        x86_32_push(0x40100b, cst(0, 4), 0x88500),
        x86_32_call(0x40100d, 6, None, Some(iat)),
    ]);
    let context =
        with_callee_stack_frame(x86_32_import_context(iat, "two_params", 2), 0x401100, 4, 8);

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = printed_call(&rendered, "two_params");
    assert!(call.contains("two_params(0, "), "{rendered}");
}

/// `mov ecx, <register>` as one x86-32 instruction.
fn x86_32_set_register(address: u64, dest: Varnode, value: Varnode) -> Vec<PcodeOp> {
    x86_32_ops(address, vec![(PcodeOpcode::Copy, Some(dest), vec![value])])
}

/// `lea dest, [esp + disp]`.
fn x86_32_lea_esp(address: u64, dest: Varnode, disp: i64) -> Vec<PcodeOp> {
    x86_32_ops(
        address,
        vec![(
            PcodeOpcode::IntAdd,
            Some(dest),
            vec![reg(0x10, 4), cst(disp, 4)],
        )],
    )
}

/// A C++ argument passed by value and built in place: `push 7; mov ecx,
/// esp; call ctor; push 0; call [three]`. `ctor` pops only its return address
/// and reads nothing above it, so its stack pointer cannot reach the `7`.
/// It is handed that slot's address in `ecx`, though, and rewrites the
/// object there: what `three` reads in its second slot is not the `7`. The
/// arguments stop at `ctor`.
#[test]
fn x86_32_slot_whose_address_a_crossed_call_is_handed_in_a_register_is_not_read() {
    let iat = 0x403028;
    let ecx = reg(0x4, 4);
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, cst(7, 4), 0x88900),
        x86_32_set_register(0x401002, ecx, reg(0x10, 4)),
        x86_32_call(0x401004, 5, Some(0x401100), None),
        x86_32_push(0x401009, cst(0, 4), 0x88500),
        x86_32_call(0x40100b, 6, None, Some(iat)),
    ]);
    let context = with_callee_stack_frame(
        x86_32_import_context(iat, "three_params", 3),
        0x401100,
        4,
        4,
    );

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = printed_call(&rendered, "three_params");
    assert!(call.contains("three_params(0"), "{rendered}");
    assert!(!call.contains('7'), "{rendered}");
}

/// The in-place shape with the address in a register every x86-32
/// convention preserves: `push 7; mov ebx, esp; call ctor; push 0; call
/// [three]`, and the same with `esi`. MSVC's custom conventions under `/GL`
/// and Watcom's pass arguments in `ebx`, `esi` and `edi`, so `ctor` may
/// still rewrite the slot through it. The arguments stop at `ctor`.
#[test]
fn x86_32_slot_whose_address_a_crossed_call_is_handed_in_a_preserved_register_is_not_read() {
    let iat = 0x403028;
    for register in [reg(0xc, 4), reg(0x18, 4)] {
        let func = x86_32_import_caller(vec![
            x86_32_push(0x401000, cst(7, 4), 0x88900),
            x86_32_set_register(0x401002, register.clone(), reg(0x10, 4)),
            x86_32_call(0x401004, 5, Some(0x401100), None),
            x86_32_push(0x401009, cst(0, 4), 0x88500),
            x86_32_call(0x40100b, 6, None, Some(iat)),
        ]);
        let context = with_callee_stack_frame(
            x86_32_import_context(iat, "three_params", 3),
            0x401100,
            4,
            4,
        );

        let rendered = render_x86_32_import_caller(&func, &context);
        let call = printed_call(&rendered, "three_params");
        assert!(call.contains("three_params(0"), "{register:?}\n{rendered}");
        assert!(!call.contains('7'), "{register:?}\n{rendered}");
    }
}

/// `push 7; mov eax, esp; push eax; mov eax, 1; call g; add esp, 4; push 0;
/// call [three]`: `g` reads its one argument, the address of the `7`, and
/// may write through it. No register holds the address at the call; the
/// argument does. The arguments stop at `g`.
#[test]
fn x86_32_slot_whose_address_is_an_argument_of_a_crossed_call_is_not_read() {
    let iat = 0x403028;
    let eax = reg(0x0, 4);
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, cst(7, 4), 0x88900),
        x86_32_set_register(0x401002, eax.clone(), reg(0x10, 4)),
        x86_32_push(0x401004, eax.clone(), 0x41600),
        x86_32_set_register(0x401005, eax, cst(1, 4)),
        x86_32_call(0x40100a, 5, Some(0x401100), None),
        x86_32_release_stack(0x40100f, 4),
        x86_32_push(0x401012, cst(0, 4), 0x88500),
        x86_32_call(0x401014, 6, None, Some(iat)),
    ]);
    let context = with_callee_stack_frame(
        x86_32_import_context(iat, "three_params", 3),
        0x401100,
        4,
        8,
    );

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = printed_call(&rendered, "three_params");
    assert!(call.contains("three_params(0"), "{rendered}");
    assert!(!call.contains('7'), "{rendered}");
}

/// The register case with the address taken in the block before:
/// `mov ecx, esp; sub ecx, 4` ends the entry block, then `push 7; call ctor;
/// push 0; call [three]`. `ecx` names the slot the `7` is pushed to.
#[test]
fn x86_32_slot_address_taken_in_an_earlier_block_stops_the_walk() {
    let iat = 0x403028;
    let esp = reg(0x10, 4);
    let ecx = reg(0x4, 4);
    let mut entry = x86_32_frame_prologue();
    entry.extend(x86_32_set_register(0x400ffa, ecx.clone(), esp));
    entry.extend(x86_32_ops(
        0x400ffc,
        vec![(PcodeOpcode::IntSub, Some(ecx.clone()), vec![ecx, cst(4, 4)])],
    ));
    let mut body: Vec<PcodeOp> = [
        x86_32_push(0x401000, cst(7, 4), 0x88900),
        x86_32_call(0x401002, 5, Some(0x401100), None),
        x86_32_push(0x401007, cst(0, 4), 0x88500),
        x86_32_call(0x401009, 6, None, Some(iat)),
        x86_32_ops(0x40100f, vec![(PcodeOpcode::Return, None, vec![cst(0, 4)])]),
    ]
    .into_iter()
    .flatten()
    .collect();
    body.iter_mut().for_each(|op| op.seq_num = 0);
    let func = x86_32_blocks(vec![(0x400ff7, entry, vec![1]), (0x401000, body, vec![])]);
    let context = with_callee_stack_frame(
        x86_32_import_context(iat, "three_params", 3),
        0x401100,
        4,
        4,
    );

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = printed_call(&rendered, "three_params");
    assert!(call.contains("three_params(0"), "{rendered}");
    assert!(!call.contains('7'), "{rendered}");
}

/// Control: handed the address of a local above every slot `three` reads
/// (`lea ecx, [esp+0x40]`), `ctor` cannot rewrite those slots by writing
/// the object it was given. The walk crosses it and the `7` is read.
#[test]
fn x86_32_crossed_call_handed_a_local_above_the_slots_is_still_crossed() {
    let iat = 0x403028;
    let ecx = reg(0x4, 4);
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, cst(7, 4), 0x88900),
        x86_32_lea_esp(0x401002, ecx, 0x40),
        x86_32_call(0x401006, 5, Some(0x401100), None),
        x86_32_push(0x40100b, cst(0, 4), 0x88500),
        x86_32_call(0x40100d, 6, None, Some(iat)),
    ]);
    let context = with_callee_stack_frame(
        x86_32_import_context(iat, "three_params", 3),
        0x401100,
        4,
        4,
    );

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = printed_call(&rendered, "three_params");
    assert!(call.contains("three_params(0, 7"), "{rendered}");
}

/// Control: `lea eax, [esp+0x40]; push eax; call [h]; add esp, 4; push 7;
/// call ctor; push 0; call [three]`. `h`'s purge is unknown, so past it the
/// stack pointer has no known offset from before, and `h` may have returned
/// the local's address in any register `ctor` reads. That address was taken
/// before `h`: memory it can legitimately name was live then, above the
/// stack pointer, and the slots `three` reads are pushed after `h`. The walk
/// crosses `ctor` and the `7` is read.
#[test]
fn x86_32_stack_address_taken_before_an_unknown_purge_does_not_stop_the_walk() {
    let iat = 0x403028;
    let other_iat = 0x40302c;
    let eax = reg(0x0, 4);
    let func = x86_32_import_caller(vec![
        x86_32_lea_esp(0x401000, eax.clone(), 0x40),
        x86_32_push(0x401004, eax, 0x41600),
        x86_32_call(0x401005, 6, None, Some(other_iat)),
        x86_32_release_stack(0x40100b, 4),
        x86_32_push(0x40100e, cst(7, 4), 0x88900),
        x86_32_call(0x401010, 5, Some(0x401100), None),
        x86_32_push(0x401015, cst(0, 4), 0x88500),
        x86_32_call(0x401017, 6, None, Some(iat)),
    ]);
    let context = with_callee_stack_frame(
        x86_32_import_context(iat, "three_params", 3),
        0x401100,
        4,
        4,
    );

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = printed_call(&rendered, "three_params");
    assert!(call.contains("three_params(0, 7"), "{rendered}");
}

/// GCC keeps `esp` 16-byte aligned at calls and may pad with a push of a dead
/// register: `push esi; push 3; push 2; push 1; call f; add esp, 0x10` for a
/// three-parameter `f`. Every push and the cleanup say four arguments; `f`'s
/// body, which reads three slots, says the fourth is a pad.
#[test]
fn x86_32_alignment_pad_pushed_after_the_arguments_is_not_an_argument() {
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, reg(0x18, 4), 0x41600),
        x86_32_push(0x401001, cst(3, 4), 0x88900),
        x86_32_push(0x401003, cst(2, 4), 0x88900),
        x86_32_push(0x401005, cst(1, 4), 0x88900),
        x86_32_call(0x401007, 5, Some(0x401100), None),
        x86_32_release_stack(0x40100c, 0x10),
    ]);
    let context = with_callee_stack_frame(PreviewTypeContext::default(), 0x401100, 4, 4 + 3 * 4);

    let rendered = render_x86_32_import_caller(&func, &context);
    assert!(
        printed_call(&rendered, "sub_401100").contains("sub_401100(1, 2, 3)"),
        "{rendered}"
    );
}

/// `sub esp, 4; push 3; mov eax, [ebp-4]; push eax; push 1; call f; add esp,
/// 0x10`: the pad is a `sub`, so the cleanup-sized area of four slots has one
/// no push wrote, and the push scan stops at the load -- `f(1, local_4)`
/// lost its third argument. Sized by the three slots `f` reads, every slot is
/// a push.
#[test]
fn x86_32_cleanup_sized_area_is_capped_at_the_slots_the_callee_reads() {
    let func = x86_32_import_caller(vec![
        x86_32_release_stack(0x401000, -4),
        x86_32_push(0x401003, cst(3, 4), 0x88900),
        x86_32_load_frame(0x401005, reg(0x0, 4), -4),
        x86_32_push(0x401008, reg(0x0, 4), 0x41600),
        x86_32_push(0x401009, cst(1, 4), 0x88900),
        x86_32_call(0x40100b, 5, Some(0x401100), None),
        x86_32_release_stack(0x401010, 0x10),
    ]);
    let context = with_callee_stack_frame(PreviewTypeContext::default(), 0x401100, 4, 4 + 3 * 4);

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = printed_call(&rendered, "sub_401100");
    assert!(call.contains(", 3)"), "{rendered}");
}

/// `sub esp, 8; push 1; push ebx; call f; add esp, 0x10` where `f` reads one
/// slot: the `1` is a declared flag `f` ignores, not a pad -- no compiler
/// pads with a constant. The call keeps it.
#[test]
fn x86_32_constant_argument_the_callee_never_reads_is_kept() {
    let func = x86_32_import_caller(vec![
        x86_32_release_stack(0x401000, -8),
        x86_32_push(0x401003, cst(1, 4), 0x88900),
        x86_32_push(0x401005, reg(0xc, 4), 0x41600),
        x86_32_call(0x401006, 5, Some(0x401100), None),
        x86_32_release_stack(0x40100b, 0x10),
    ]);
    let context = with_callee_stack_frame(PreviewTypeContext::default(), 0x401100, 4, 4 + 4);

    let rendered = render_x86_32_import_caller(&func, &context);
    assert!(
        printed_call(&rendered, "sub_401100").contains(", 1)"),
        "{rendered}"
    );
}

/// `push edx; push edx; push 1; push eax; call f; pop ecx; pop ...` where `f`
/// reads one slot: the two `edx` pushes are the alignment pad, the `1` is a
/// declared flag `f` ignores. The pad goes from the end; the flag stays.
#[test]
fn x86_32_trailing_pad_is_dropped_up_to_an_unread_constant_argument() {
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, reg(0x8, 4), 0x41600),
        x86_32_push(0x401001, reg(0x8, 4), 0x41600),
        x86_32_push(0x401002, cst(1, 4), 0x88900),
        x86_32_push(0x401004, reg(0x0, 4), 0x41600),
        x86_32_call(0x401005, 5, Some(0x401100), None),
    ]);
    let context = with_callee_stack_frame(PreviewTypeContext::default(), 0x401100, 4, 4 + 4);

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = printed_call(&rendered, "sub_401100");
    assert!(call.contains("sub_401100(eax, 1)"), "{rendered}");
}

/// `mov [esp + disp], value`, a staged argument store.
fn x86_32_store_esp(address: u64, disp: i64, value: Varnode) -> Vec<PcodeOp> {
    x86_32_ops(
        address,
        vec![
            (
                PcodeOpcode::IntAdd,
                Some(uniq(0x3400, 4)),
                vec![reg(0x10, 4), cst(disp, 4)],
            ),
            (
                PcodeOpcode::Store,
                None,
                vec![cst(3, 8), uniq(0x3400, 4), value],
            ),
        ],
    )
}

/// `mov eax, [ebp+8]; push eax; call f; add esp, 4` where `f` is `xor eax,
/// eax; ret`: a stub that ignores what it is given. Its body reads no
/// argument, so it says nothing about where its parameter list ends, and the
/// pushed register stays an argument.
#[test]
fn x86_32_argument_of_a_callee_that_reads_no_argument_is_kept() {
    let func = x86_32_import_caller(vec![
        x86_32_load_frame(0x401000, reg(0x0, 4), 8),
        x86_32_push(0x401003, reg(0x0, 4), 0x41600),
        x86_32_call(0x401004, 5, Some(0x401100), None),
        x86_32_release_stack(0x401009, 4),
    ]);
    let context = with_callee_stack_frame(PreviewTypeContext::default(), 0x401100, 4, 4);

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = printed_call(&rendered, "sub_401100");
    assert!(!call.contains("sub_401100()"), "{rendered}");
}

/// `sub esp, 8; mov eax, [ebp+8]; push eax; push 5; call f; add esp, 0x10`
/// where `f` reads one slot: the two unwritten slots at the top are the pad,
/// and `eax` below them is the argument they align -- a pad is one run of
/// one kind. The call keeps `eax`.
#[test]
fn x86_32_register_pushed_below_an_unwritten_pad_is_an_argument() {
    let func = x86_32_import_caller(vec![
        x86_32_release_stack(0x401000, -8),
        x86_32_load_frame(0x401003, reg(0x0, 4), 8),
        x86_32_push(0x401006, reg(0x0, 4), 0x41600),
        x86_32_push(0x401007, cst(5, 4), 0x88900),
        x86_32_call(0x401009, 5, Some(0x401100), None),
        x86_32_release_stack(0x40100e, 0x10),
    ]);
    let context = with_callee_stack_frame(PreviewTypeContext::default(), 0x401100, 4, 4 + 4);

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = printed_call(&rendered, "sub_401100");
    assert!(
        call.contains("sub_401100(5, ") && !call.contains("sub_401100(5)"),
        "{rendered}"
    );
}

/// `mov eax, [ebp+8]; mov [esp+4], eax; mov [esp], 5; call f` where `f`
/// reads one slot: a staged store fills an area the compiler sized itself,
/// so a register there is an argument `f` ignores, not a pad.
#[test]
fn x86_32_staged_register_argument_the_callee_never_reads_is_kept() {
    let func = x86_32_import_caller(vec![
        x86_32_load_frame(0x401000, reg(0x0, 4), 8),
        x86_32_store_esp(0x401003, 4, reg(0x0, 4)),
        x86_32_store_esp(0x401007, 0, cst(5, 4)),
        x86_32_call(0x40100e, 5, Some(0x401100), None),
    ]);
    let context = with_callee_stack_frame(PreviewTypeContext::default(), 0x401100, 4, 4 + 4);

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = printed_call(&rendered, "sub_401100");
    assert!(
        call.contains("sub_401100(5, ") && !call.contains("sub_401100(5)"),
        "{rendered}"
    );
}

/// `push esi` four times, then `push 5; call f; add esp, 0x14` where `f`
/// reads one slot: a pad rounds the area up to the 16-byte boundary, so it
/// is at most three slots. Four register pushes past what `f` reads are not
/// all padding; the lowest one stays an argument.
#[test]
fn x86_32_alignment_pad_is_shorter_than_the_stack_boundary() {
    let func = x86_32_import_caller(vec![
        x86_32_push(0x401000, reg(0x18, 4), 0x41600),
        x86_32_push(0x401001, reg(0x18, 4), 0x41600),
        x86_32_push(0x401002, reg(0x18, 4), 0x41600),
        x86_32_push(0x401003, reg(0x18, 4), 0x41600),
        x86_32_push(0x401004, cst(5, 4), 0x88900),
        x86_32_call(0x401006, 5, Some(0x401100), None),
        x86_32_release_stack(0x40100b, 0x14),
    ]);
    let context = with_callee_stack_frame(PreviewTypeContext::default(), 0x401100, 4, 4 + 4);

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = printed_call(&rendered, "sub_401100");
    assert!(
        call.contains("sub_401100(5, ") && !call.contains("sub_401100(5)"),
        "{rendered}"
    );
}

/// `mov ebp, ecx; mov edi, [ebp]; mov [global], edi` in a function with no
/// frame pointer: `ebp` is an ordinary register holding a pointer, so the
/// load reads through it. Taken as the frame base whatever wrote it, the
/// load was named as the frame slot at `ebp` (`local_0`), a stack variable
/// the function never has.
#[test]
fn x86_32_load_through_ebp_used_as_an_ordinary_register_is_no_frame_slot() {
    let ebp = reg(0x14, 4);
    let edi = reg(0x1c, 4);
    let mut ops = x86_32_set_register(0x401000, ebp.clone(), reg(0x4, 4));
    ops.extend(x86_32_ops(
        0x401002,
        vec![
            (
                PcodeOpcode::Load,
                Some(uniq(0x17300, 4)),
                vec![cst(3, 4), ebp],
            ),
            (PcodeOpcode::Copy, Some(edi.clone()), vec![uniq(0x17300, 4)]),
        ],
    ));
    ops.extend(x86_32_store_global(0x401005, 0x404000, edi));
    ops.extend(x86_32_ops(
        0x40100b,
        vec![(PcodeOpcode::Return, None, vec![cst(0, 4)])],
    ));
    for (seq, op) in ops.iter_mut().enumerate() {
        op.seq_num = seq as u32;
    }
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x401000,
            successors: vec![],
            ops,
        }],
    };
    let options = preview_options_for(CallingConvention::X86_32);
    let rendered = render_mlil_preview_with_context(
        &func,
        "reader",
        0x401000,
        &options,
        Some(&PreviewTypeContext::default()),
    )
    .expect("preview render should succeed");

    let read = stored_to_global(&rendered, 0x404000);
    assert!(!rendered.contains("local_"), "{read}:\n{rendered}");
    // The load reads through what `ebp` holds: `ecx`, directly or through
    // an `ebp` the function sets from it.
    let through_ecx = read.contains("ecx");
    let through_ebp = read.contains("ebp")
        && rendered
            .lines()
            .any(|line| line.trim_start().starts_with("ebp = ") && line.contains("ecx"));
    assert!(through_ecx || through_ebp, "{read}:\n{rendered}");
}

/// The line of `rendered` that calls `callee`.
fn call_line<'r>(rendered: &'r str, callee: &str) -> &'r str {
    rendered
        .lines()
        .find(|line| line.contains(&format!("{callee}(")) && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no call to {callee} in:\n{rendered}"))
}

/// `sub esp, 8; push 0x55434b4d; push esi; mov [esp+0x10], ecx; call f;
/// add esp, 0x10; mov edx, [esp]` past the entry block: `f` takes the two
/// pushes, and the `mov` spills `ecx` to the local the load reads back
/// after the call. That local is at the offset the call's first slot would
/// have if the block still stood at its starting depth; read by that
/// offset, the spill was a staged argument, the call printed `f(ecx)`, and
/// the push scan never ran.
///
/// The load reads the spill back only because `f` pops nothing but its
/// return address (a plain `ret`, as the `add esp, 0x10` after it says):
/// the fixture states that, since a stack pointer past a call whose pops
/// nothing proves is not given a slot.
#[test]
fn x86_32_spill_above_pushed_arguments_is_no_staged_argument() {
    let esp = reg(0x10, 4);
    let ecx = reg(0x4, 4);
    let edx = reg(0x8, 4);
    let esi = reg(0x18, 4);
    let func = x86_32_import_caller(vec![
        x86_32_ops(
            0x401000,
            vec![(PcodeOpcode::IntSub, Some(esp.clone()), vec![esp, cst(8, 4)])],
        ),
        x86_32_push(0x401003, cst(0x5543_4b4d, 4), 0x88900),
        x86_32_push(0x401008, esi, 0x41600),
        x86_32_store_esp_via_temp(0x401009, 0x10, ecx),
        x86_32_call(0x40100d, 5, Some(0x401100), None),
        x86_32_release_stack(0x401012, 0x10),
        x86_32_load_esp(0x401015, edx.clone(), 0),
        x86_32_store_global(0x401019, 0x404000, edx),
    ]);
    let context = with_callee_stack_frame(PreviewTypeContext::default(), 0x401100, 4, 4 + 8);

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = call_line(&rendered, "sub_401100");
    assert!(call.contains(", 1430473549)"), "{rendered}");
    assert!(!call.contains("ecx"), "{rendered}");
    let read = stored_to_global(&rendered, 0x404000);
    assert!(
        read == "ecx" || rendered.contains(&format!("{read} = ecx;")),
        "{rendered}"
    );
}

/// `sub esp, 4; lea eax, [esp+0x10]; push eax; push 0x2c; mov edi,
/// [esp+0xc]; push edi; call f; add esp, 0x10` in a function with no frame
/// pointer: GCC loads the last argument between its pushes. The push scan
/// ends at the load and passes `f(edi)`; the pushes of 44 and of the
/// address before it are not arguments the output shows, so their stores
/// are printed. Before, every push that only call setup separated from a
/// call went unprinted as one of its arguments, whether or not the call
/// took it, and 44 was in the output nowhere.
#[test]
fn x86_32_push_the_call_does_not_take_keeps_its_store() {
    let esp = reg(0x10, 4);
    let eax = reg(0x0, 4);
    let edi = reg(0x1c, 4);
    let ops = [
        x86_32_ops(
            0x401000,
            vec![(PcodeOpcode::IntSub, Some(esp.clone()), vec![esp, cst(4, 4)])],
        ),
        x86_32_lea_esp_via_temp(0x401003, eax.clone(), 0x10),
        x86_32_push(0x401007, eax, 0x41600),
        x86_32_push(0x401008, cst(0x2c, 4), 0x88900),
        x86_32_load_esp(0x40100a, edi.clone(), 0xc),
        x86_32_push(0x40100e, edi, 0x41700),
        x86_32_call(0x40100f, 5, Some(0x401100), None),
        x86_32_release_stack(0x401014, 0x10),
        x86_32_ops(0x401017, vec![(PcodeOpcode::Return, None, vec![cst(0, 4)])]),
    ]
    .into_iter()
    .flatten()
    .collect();
    // No prologue sets `ebp`: GCC's `-O1` and up use it as a register.
    let func = x86_32_blocks(vec![(0x401000, ops, vec![])]);

    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let call = call_line(&rendered, "sub_401100");
    let stores = rendered
        .lines()
        .map(str::trim_start)
        .filter(|line| line.starts_with("local_") && line.contains(" = "))
        .collect::<Vec<_>>();
    let passed_44 = call.contains(", 44)");
    let stored_44 = stores.iter().any(|line| line.ends_with(" = 44;"));
    assert!(passed_44 || stored_44, "44 is lost:\n{rendered}");
    // The address push: an argument the call shows, or a store.
    let call_args = call.matches(", ").count() + 1;
    assert!(
        call_args >= 3 || stores.len() >= 3 - call_args,
        "a push is lost:\n{rendered}"
    );
}

/// `mov edx, [ebp]` (read twice), then `mov ebp, [ecx+4]` before a loop
/// that advances `ebp`, and a load through `ebp` after it. `ebp` is used as
/// a load address and the value written to it is loaded, so the rule that
/// keeps a loaded value off a name used as an address would give the write
/// a fresh name. The write reaches the merge after the loop with no binding
/// of its own, and the merged read prints the register's name, so the write
/// keeps it. This pins that choice (the write is printed as `ebp`); in this
/// shape the renamed output reads consistently too (`ptr = *(ecx + 4)`, the
/// loop advancing `ptr`), while in the i686 `-O2` functions that motivated
/// the guard the loop went on reading the caller's `ebp`.
#[test]
fn x86_32_write_that_reaches_a_merge_keeps_its_name_past_the_load_address_rule() {
    let ebp = reg(0x14, 4);
    let ecx = reg(0x4, 4);
    let edx = reg(0x8, 4);
    let eax = reg(0x0, 4);
    let al = reg(0x0, 1);
    let flag = reg(0x206, 1);
    let mut entry = x86_32_ops(
        0x401000,
        vec![
            (
                PcodeOpcode::Load,
                Some(uniq(0x17300, 4)),
                vec![cst(3, 4), ebp.clone()],
            ),
            (PcodeOpcode::Copy, Some(edx.clone()), vec![uniq(0x17300, 4)]),
        ],
    );
    entry.extend(x86_32_store_global(0x401002, 0x404004, edx.clone()));
    entry.extend(x86_32_store_global(0x401008, 0x404008, edx));
    entry.extend(x86_32_ops(
        0x40100e,
        vec![
            (
                PcodeOpcode::IntAdd,
                Some(uniq(0x6600, 4)),
                vec![ecx, cst(4, 4)],
            ),
            (
                PcodeOpcode::Load,
                Some(uniq(0x17400, 4)),
                vec![cst(3, 4), uniq(0x6600, 4)],
            ),
            (PcodeOpcode::Copy, Some(ebp.clone()), vec![uniq(0x17400, 4)]),
        ],
    ));
    entry.extend(x86_32_ops(
        0x401011,
        vec![
            (
                PcodeOpcode::IntEqual,
                Some(flag.clone()),
                vec![ebp.clone(), cst(0, 4)],
            ),
            (
                PcodeOpcode::CBranch,
                None,
                vec![cst(0x401030, 4), flag.clone()],
            ),
        ],
    ));
    let mut body = x86_32_ops(
        0x401020,
        vec![(
            PcodeOpcode::Load,
            Some(al.clone()),
            vec![cst(3, 4), ebp.clone()],
        )],
    );
    body.extend(x86_32_ops(
        0x401022,
        vec![(
            PcodeOpcode::IntAdd,
            Some(ebp.clone()),
            vec![ebp.clone(), cst(8, 4)],
        )],
    ));
    body.extend(x86_32_ops(
        0x401025,
        vec![
            (
                PcodeOpcode::IntNotEqual,
                Some(flag.clone()),
                vec![al, cst(0, 1)],
            ),
            (PcodeOpcode::CBranch, None, vec![cst(0x401020, 4), flag]),
        ],
    ));
    let mut exit = x86_32_ops(
        0x401030,
        vec![
            (
                PcodeOpcode::Load,
                Some(uniq(0x17500, 4)),
                vec![cst(3, 4), ebp],
            ),
            (PcodeOpcode::Copy, Some(eax.clone()), vec![uniq(0x17500, 4)]),
        ],
    );
    exit.extend(x86_32_store_global(0x401033, 0x404000, eax));
    exit.extend(x86_32_ops(
        0x401039,
        vec![(PcodeOpcode::Return, None, vec![cst(0, 4)])],
    ));
    let func = x86_32_blocks(vec![
        (0x401000, entry, vec![2, 1]),
        (0x401020, body, vec![1, 2]),
        (0x401030, exit, vec![]),
    ]);
    let options = preview_options_for(CallingConvention::X86_32);
    let rendered = render_mlil_preview_with_context(
        &func,
        "walker",
        0x401000,
        &options,
        Some(&PreviewTypeContext::default()),
    )
    .expect("preview render should succeed");

    assert!(
        rendered
            .lines()
            .any(|line| line.trim_start().starts_with("ebp = ") && line.contains("ecx + 4")),
        "{rendered}"
    );
}

/// `[esp + disp]` the way SLEIGH lifts x86's effective address: the
/// displacement first, `tmp = disp + ESP`.
fn x86_32_esp_address_as_lifted(
    dest: Varnode,
    disp: i64,
) -> (PcodeOpcode, Option<Varnode>, Vec<Varnode>) {
    (
        PcodeOpcode::IntAdd,
        Some(dest),
        vec![cst(disp, 4), reg(0x10, 4)],
    )
}

/// `lea dest, [esp + disp]`, as lifted.
fn x86_32_lea_esp_as_lifted(address: u64, dest: Varnode, disp: i64) -> Vec<PcodeOp> {
    x86_32_ops(
        address,
        vec![
            x86_32_esp_address_as_lifted(uniq(0x7600, 4), disp),
            (PcodeOpcode::Copy, Some(dest), vec![uniq(0x7600, 4)]),
        ],
    )
}

/// `mov dest, [esp + disp]`, as lifted.
fn x86_32_load_esp_as_lifted(address: u64, dest: Varnode, disp: i64) -> Vec<PcodeOp> {
    x86_32_ops(
        address,
        vec![
            x86_32_esp_address_as_lifted(uniq(0x7600, 4), disp),
            (
                PcodeOpcode::Load,
                Some(uniq(0x17300, 4)),
                vec![cst(3, 4), uniq(0x7600, 4)],
            ),
            (PcodeOpcode::Copy, Some(dest), vec![uniq(0x17300, 4)]),
        ],
    )
}

/// `mov dword [esp + disp], value`, as lifted.
fn x86_32_store_esp_as_lifted(address: u64, disp: i64, value: Varnode) -> Vec<PcodeOp> {
    x86_32_ops(
        address,
        vec![
            x86_32_esp_address_as_lifted(uniq(0x7600, 4), disp),
            (
                PcodeOpcode::Store,
                None,
                vec![cst(3, 4), uniq(0x7600, 4), value],
            ),
        ],
    )
}

fn x86_32_ret(address: u64) -> Vec<PcodeOp> {
    x86_32_ops(address, vec![(PcodeOpcode::Return, None, vec![cst(0, 4)])])
}

/// The `local_N = value;` lines, as `(name, value)`.
fn local_assignments(rendered: &str) -> Vec<(String, String)> {
    rendered
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("local_"))
        .filter_map(|line| {
            let (name, value) = line.split_once(" = ")?;
            Some((name.to_string(), value.trim_end_matches(';').to_string()))
        })
        .collect()
}

/// `sub esp, 4; push 0x2c; push 0; lea edx, [esp+0x20]; push edx; call f`
/// with nothing saying how many slots `f` reads (GCC `-O1`'s `memset(buf,
/// 0, 44)`, its release folded into a later `add esp`). The `lea` computes
/// the last argument between the pushes; it writes no memory and no `esp`,
/// so the run goes on past it, and `f` takes all three. The run stopped at
/// it: `f(buf)`, and the 0 and the 44 were stores.
#[test]
fn x86_32_push_run_goes_past_an_op_that_computes_the_next_argument() {
    let esp = reg(0x10, 4);
    let edx = reg(0x8, 4);
    let ops = [
        x86_32_ops(
            0x401000,
            vec![(PcodeOpcode::IntSub, Some(esp.clone()), vec![esp, cst(4, 4)])],
        ),
        x86_32_push(0x401003, cst(0x2c, 4), 0x88900),
        x86_32_push(0x401005, cst(0, 4), 0x88900),
        x86_32_lea_esp_as_lifted(0x401007, edx.clone(), 0x20),
        x86_32_push(0x40100b, edx, 0x41700),
        x86_32_call(0x40100c, 5, Some(0x401100), None),
        x86_32_ret(0x401011),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![(0x401000, ops, vec![])]);

    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let call = call_line(&rendered, "sub_401100");
    assert!(call.contains(", 0, 44)"), "{rendered}");
    assert!(local_assignments(&rendered).is_empty(), "{rendered}");
}

/// `push 1; push 2; mov eax, ecx; push eax; call g; add esp, 4; push eax;
/// call f; add esp, 0xc`: `f(1, 2, g(ecx))` with its arguments pushed
/// around the inner call (MSVC). `g`'s caller releases one slot right after
/// it, so `g` reads one: the run does not go past the `mov` into `f`'s
/// pushes.
#[test]
fn x86_32_push_run_stops_at_the_slots_released_right_after_the_call() {
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let ops = [
        x86_32_push(0x401000, cst(1, 4), 0x88900),
        x86_32_push(0x401002, cst(2, 4), 0x88900),
        x86_32_set_register(0x401004, eax.clone(), ecx),
        x86_32_push(0x401006, eax.clone(), 0x41600),
        x86_32_call(0x401007, 5, Some(0x401100), None),
        x86_32_release_stack(0x40100c, 4),
        x86_32_push(0x40100f, eax, 0x41600),
        x86_32_call(0x401010, 5, Some(0x401200), None),
        x86_32_release_stack(0x401015, 0xc),
        x86_32_ret(0x401018),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![(0x401000, ops, vec![])]);

    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let call = call_line(&rendered, "sub_401100");
    assert!(!call.contains(", "), "g read f's pushes:\n{rendered}");
}

/// `push ebx; mov eax, [esp+8]; push eax; call f` where `ebx` is never
/// written: the push of the caller's `ebx` saves it, and no C argument
/// names the caller's register. The run does not take it past the load.
#[test]
fn x86_32_push_run_past_a_setup_op_does_not_take_a_register_save() {
    let eax = reg(0x0, 4);
    let ebx = reg(0xc, 4);
    let ops = [
        x86_32_push(0x401000, ebx, 0x41600),
        x86_32_load_esp_as_lifted(0x401001, eax.clone(), 8),
        x86_32_push(0x401005, eax, 0x41600),
        x86_32_call(0x401006, 5, Some(0x401100), None),
        x86_32_ret(0x40100b),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![(0x401000, ops, vec![])]);

    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let call = call_line(&rendered, "sub_401100");
    assert!(!call.contains(", "), "the save is an argument:\n{rendered}");
}

/// The two pushes the call does not take, in a block past `lea esp,
/// [esp-0x5c]` (GCC's frame allocation, lifted `tmp = 0xffffffa4 + ESP;
/// ESP = tmp`): two slots, so two names. The walk did not read that `lea`,
/// every later site took the block's start as its coordinate, and both
/// pushes printed as the same `local_0`.
#[test]
fn x86_32_pushes_the_call_does_not_take_past_a_lea_frame_get_two_names() {
    let esp = reg(0x10, 4);
    let ebx = reg(0xc, 4);
    let ecx = reg(0x4, 4);
    let entry = x86_32_ops(
        0x401000,
        vec![
            x86_32_esp_address_as_lifted(uniq(0x7600, 4), -0x5c),
            (PcodeOpcode::Copy, Some(esp), vec![uniq(0x7600, 4)]),
        ],
    );
    let body = [
        x86_32_set_register(0x401010, ebx.clone(), ecx),
        x86_32_push(0x401012, cst(7, 4), 0x88900),
        x86_32_push(0x401014, ebx.clone(), 0x41600),
        x86_32_load_esp_as_lifted(0x401015, ebx.clone(), 0x30),
        x86_32_push(0x401019, ebx, 0x41600),
        x86_32_call(0x40101a, 5, Some(0x401100), None),
        x86_32_release_stack(0x40101f, 0xc),
        x86_32_ret(0x401022),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![(0x401000, entry, vec![1]), (0x401010, body, vec![])]);

    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let stores = local_assignments(&rendered);
    let seven = stores
        .iter()
        .find(|(_, value)| value == "7")
        .unwrap_or_else(|| panic!("the 7 is no named store:\n{rendered}"));
    let other = stores
        .iter()
        .find(|(_, value)| value != "7")
        .unwrap_or_else(|| panic!("the saved ebx is no named store:\n{rendered}"));
    assert_ne!(seven.0, other.0, "two slots, one name:\n{rendered}");
}

/// The same pushes in a block whose stack pointer is not proven: its two
/// predecessors reach it at different depths. Nothing says where `esp`
/// stands there, so neither push slot gets a name from a guessed
/// coordinate; taking the block's start for both gave them one.
#[test]
fn x86_32_pushes_at_an_unproven_stack_pointer_do_not_share_a_name() {
    let ebx = reg(0xc, 4);
    let ecx = reg(0x4, 4);
    let flag = reg(0x206, 1);
    let entry = x86_32_ops(
        0x401000,
        vec![(PcodeOpcode::CBranch, None, vec![cst(0x401010, 4), flag])],
    );
    let side = x86_32_push(0x401004, cst(9, 4), 0x88900);
    let body = [
        x86_32_set_register(0x401010, ebx.clone(), ecx),
        x86_32_push(0x401012, cst(7, 4), 0x88900),
        x86_32_push(0x401014, ebx.clone(), 0x41600),
        x86_32_load_esp_as_lifted(0x401015, ebx.clone(), 0x30),
        x86_32_push(0x401019, ebx, 0x41600),
        x86_32_call(0x40101a, 5, Some(0x401100), None),
        x86_32_release_stack(0x40101f, 0xc),
        x86_32_ret(0x401022),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![
        (0x401000, entry, vec![2, 1]),
        (0x401004, side, vec![2]),
        (0x401010, body, vec![]),
    ]);

    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    // Both pushes the call does not take are still printed, named or not.
    let stored = stored_values(&rendered);
    assert!(
        stored.iter().any(|value| value == "7"),
        "the 7 is lost:\n{rendered}"
    );
    assert!(
        stored.iter().any(|value| value == "ecx" || value == "ebx"),
        "the saved ebx is lost:\n{rendered}"
    );
    let stores = local_assignments(&rendered);
    let mut names = stores.iter().map(|(name, _)| name).collect::<Vec<_>>();
    names.sort();
    let before = names.len();
    names.dedup();
    assert_eq!(names.len(), before, "one name for two slots:\n{rendered}");
}

/// gcc `-O0` stages arguments with `mov [esp+4], 7; mov [esp], 5; call f`,
/// and SLEIGH lifts `[esp+4]` displacement-first (`tmp = 4 + ESP`). Here the
/// block's stack pointer is not proven (its two predecessors reach it at
/// different depths), and the callee is declared to take two arguments. No
/// slot there has a frame coordinate, so only the declared-arity walk back
/// from the call places the stores, counting from the stack pointer at the
/// call. Reading `esp + k` with `esp` first only, it skipped the
/// displacement-first `[esp+4]` and the call printed `f(5)`.
#[test]
fn x86_32_declared_arity_reads_a_displacement_first_slot_at_an_unproven_stack_pointer() {
    let esp = reg(0x10, 4);
    let flag = reg(0x206, 1);
    let entry = x86_32_ops(
        0x401000,
        vec![(PcodeOpcode::CBranch, None, vec![cst(0x401010, 4), flag])],
    );
    let side = x86_32_push(0x401004, cst(9, 4), 0x88900);
    let body = [
        x86_32_store_esp_as_lifted(0x401010, 4, cst(7, 4)),
        x86_32_ops(
            0x401018,
            vec![(PcodeOpcode::Store, None, vec![cst(3, 4), esp, cst(5, 4)])],
        ),
        x86_32_call(0x40101f, 5, Some(0x401100), None),
        x86_32_ret(0x401024),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![
        (0x401000, entry, vec![2, 1]),
        (0x401004, side, vec![2]),
        (0x401010, body, vec![]),
    ]);

    let context = exact_import_context(0x401100, "two_args", 2);
    let rendered = render_x86_32_import_caller(&func, &context);
    let call = call_line(&rendered, "two_args");
    assert!(call.contains("two_args(5, 7)"), "{rendered}");
}

/// `call g; mov [esp+4], 7; mov [esp], 5; call f; mov [esp+0x20], ecx`, where
/// nothing proves what `g` pops (no callee frame, no cspec default): every
/// site after `g` is unproven, though no two paths disagree there. Each
/// slot keeps the block's start, as before the walk: one coordinate for the
/// stores and the call, so `f` takes both staged arguments, and the spill
/// past it is a named slot. Refusing those sites a coordinate turned the
/// staging into raw `*(uint *)(4 + esp) = 7;` stores and printed `f(5)`.
#[test]
fn x86_32_slots_after_a_call_whose_pop_is_unknown_keep_their_names() {
    let esp = reg(0x10, 4);
    let ecx = reg(0x4, 4);
    let func = x86_32_import_caller(vec![
        x86_32_call(0x401000, 5, Some(0x401200), None),
        x86_32_store_esp_as_lifted(0x401005, 4, cst(7, 4)),
        x86_32_ops(
            0x40100d,
            vec![(PcodeOpcode::Store, None, vec![cst(3, 4), esp, cst(5, 4)])],
        ),
        x86_32_call(0x401014, 5, Some(0x401100), None),
        x86_32_store_esp_as_lifted(0x401019, 0x20, ecx),
    ]);

    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let call = call_line(&rendered, "sub_401100");
    assert!(call.contains("sub_401100(5, 7)"), "{rendered}");
    assert!(
        !rendered.contains("esp"),
        "a slot after the call is a raw stack address:\n{rendered}"
    );
}

/// `call [base + disp]` through a pointer nothing names, as lifted.
fn x86_32_call_through(address: u64, length: u64, base: Varnode, disp: i64) -> Vec<PcodeOp> {
    let esp = reg(0x10, 4);
    x86_32_ops(
        address,
        vec![
            (
                PcodeOpcode::IntAdd,
                Some(uniq(0x6700, 4)),
                vec![cst(disp, 4), base],
            ),
            (
                PcodeOpcode::Load,
                Some(uniq(0x61500, 4)),
                vec![cst(3, 4), uniq(0x6700, 4)],
            ),
            (
                PcodeOpcode::IntSub,
                Some(esp.clone()),
                vec![esp.clone(), cst(4, 4)],
            ),
            (
                PcodeOpcode::Store,
                None,
                vec![cst(3, 8), esp, cst((address + length) as i64, 4)],
            ),
            (PcodeOpcode::CallInd, None, vec![uniq(0x61500, 4)]),
        ],
    )
}

/// A global the instruction names directly (`[0x404000]`), which SLEIGH
/// lifts to a varnode in RAM rather than to a `LOAD`/`STORE`.
fn x86_32_global(offset: u64) -> Varnode {
    Varnode {
        space_id: 0,
        offset,
        size: 4,
        is_constant: false,
        constant_val: 0,
    }
}

/// The stack stores in `rendered` (`local_N = v;` or `*(...) = v;`), as
/// their right-hand sides.
fn stored_values(rendered: &str) -> Vec<String> {
    rendered
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with("local_") || line.starts_with("*("))
        .filter_map(|line| {
            let (_, value) = line.split_once(" = ")?;
            Some(value.trim_end_matches(';').to_string())
        })
        .collect()
}

/// What the store to `global` reads, through one register copy (`ecx =
/// local_8; DAT = ecx;`).
fn value_stored_to_global(rendered: &str, global: u64) -> String {
    let read = stored_to_global(rendered, global);
    rendered
        .lines()
        .map(str::trim)
        .find_map(|line| {
            let (name, value) = line.split_once(" = ")?;
            (name == read).then(|| value.trim_end_matches(';').to_string())
        })
        .unwrap_or(read)
}

/// `push esi; mov eax, [esp+8]; push eax; call [ecx+4]; pop esi; ret`: the
/// function saves `esi` on entry and its epilogue restores it. The call
/// has no prototype, no body and no release after it, so nothing bounds
/// its area. That `pop esi` writes `esi` does not make the push an
/// argument: nothing wrote `esi` on any path before the push, so it pushes
/// the caller's own value, which no C argument names.
#[test]
fn x86_32_push_run_does_not_take_a_save_the_epilogue_restores() {
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let esi = reg(0x18, 4);
    let ops = [
        x86_32_push(0x401000, esi.clone(), 0x41600),
        x86_32_load_esp_as_lifted(0x401001, eax.clone(), 8),
        x86_32_push(0x401005, eax, 0x41700),
        x86_32_call_through(0x401006, 3, ecx, 4),
        x86_32_pop(0x401009, esi),
        x86_32_ret(0x40100a),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![(0x401000, ops, vec![])]);

    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let call = rendered
        .lines()
        .find(|line| line.contains("(4 + ecx)") && line.contains(")("))
        .unwrap_or_else(|| panic!("no call through [ecx+4] in:\n{rendered}"));
    assert!(
        !call.contains("esi"),
        "the save is an argument:\n{rendered}"
    );
}

/// `push dword [g]; mov dword [g], ecx; push eax; call f`: the `mov` to a
/// directly named global lifts to a copy into RAM, which is no setup op --
/// it writes memory. Taken past it, the push printed as `g` after `g =
/// ecx`, the new value, while the machine passes the old one.
#[test]
fn x86_32_push_run_does_not_pass_a_global_rewritten_before_the_call() {
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let g = x86_32_global(0x404000);
    let ops = [
        x86_32_push(0x401000, g.clone(), 0x41600),
        x86_32_ops(0x401006, vec![(PcodeOpcode::Copy, Some(g), vec![ecx])]),
        x86_32_push(0x40100c, eax, 0x41700),
        x86_32_call(0x40100d, 5, Some(0x401100), None),
        x86_32_ret(0x401012),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![(0x401000, ops, vec![])]);

    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let call = call_line(&rendered, "sub_401100");
    assert!(
        !call.contains("404000"),
        "the call reads the rewritten global:\n{rendered}"
    );
}

/// `push ebx; mov ecx, [esp+0x10]; push dword [ecx]; mov [esp+0x14], ecx;
/// push eax; call f`, `f` declared to take three arguments (the O2 shape
/// of a `memcpy` call), after `lea edx, [esp+0x30]; mov [g], edx` where
/// `escape`: the line `f` is called on, then the function.
fn x86_32_call_past_a_spill_to_the_frame(escape: bool) -> String {
    let edx = reg(0x8, 4);
    let escape = if escape {
        vec![
            x86_32_lea_esp_as_lifted(0x400ff0, edx.clone(), 0x30),
            x86_32_store_global(0x400ff4, 0x404000, edx),
        ]
    } else {
        Vec::new()
    };
    x86_32_call_past_a_spill_to_the_frame_after(escape)
}

/// [`x86_32_call_past_a_spill_to_the_frame`] after the ops `escape`, laid
/// out from 0x400ff0.
fn x86_32_call_past_a_spill_to_the_frame_after(escape: Vec<Vec<PcodeOp>>) -> String {
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let ebx = reg(0xc, 4);
    let esp = reg(0x10, 4);
    let mut ops = escape;
    ops.extend([
        x86_32_push(0x401000, ebx, 0x41500),
        x86_32_load_esp_as_lifted(0x401001, ecx.clone(), 0x10),
        x86_32_ops(
            0x401005,
            vec![
                (
                    PcodeOpcode::Load,
                    Some(uniq(0x41600, 4)),
                    vec![cst(3, 4), ecx.clone()],
                ),
                (
                    PcodeOpcode::IntSub,
                    Some(esp.clone()),
                    vec![esp.clone(), cst(4, 4)],
                ),
                (
                    PcodeOpcode::Store,
                    None,
                    vec![cst(3, 8), esp, uniq(0x41600, 4)],
                ),
            ],
        ),
        x86_32_store_esp_as_lifted(0x401007, 0x14, ecx),
        x86_32_push(0x40100b, eax, 0x41700),
        x86_32_call(0x40100c, 5, Some(0x401100), None),
        x86_32_ret(0x401011),
    ]);
    let func = x86_32_blocks(vec![(
        0x400ff0,
        ops.into_iter().flatten().collect(),
        vec![],
    )]);
    let context = exact_import_context(0x401100, "three_args", 3);
    let rendered = render_x86_32_import_caller(&func, &context);
    format!("{}\n{rendered}", call_line(&rendered, "three_args"))
}

/// `[esp + ecx*4 + k]`, as lifted (`tmp = simm8 + Base + Index*ss`):
/// the displacement added to `esp`, the scaled index, and their sum, an
/// add of two values neither of which is a constant. Leaves the address in
/// `uniq(0x7620, 4)`.
fn x86_32_scaled_esp_address_as_lifted(
    index: Varnode,
    disp: i64,
) -> Vec<(PcodeOpcode, Option<Varnode>, Vec<Varnode>)> {
    vec![
        x86_32_esp_address_as_lifted(uniq(0x7600, 4), disp),
        (
            PcodeOpcode::IntMult,
            Some(uniq(0x7610, 4)),
            vec![index, cst(4, 4)],
        ),
        (
            PcodeOpcode::IntAdd,
            Some(uniq(0x7620, 4)),
            vec![uniq(0x7600, 4), uniq(0x7610, 4)],
        ),
    ]
}

/// [`x86_32_call_past_a_spill_to_the_frame`] after `lea edx, [esp +
/// ecx*4 + 0x30]; mov [g], edx`: the address handed out is scaled by an
/// index, which SLEIGH adds to the frame address as a second non-constant
/// input. It lets the frame out as much as `lea edx, [esp+0x30]` does, so
/// `ecx` may point at the spilled slot and the arguments stop before the
/// push that read through it.
#[test]
fn x86_32_push_run_stops_at_a_spill_a_scaled_frame_address_may_reach() {
    let ecx = reg(0x4, 4);
    let edx = reg(0x8, 4);
    let mut lea = x86_32_scaled_esp_address_as_lifted(ecx, 0x30);
    lea.push((PcodeOpcode::Copy, Some(edx.clone()), vec![uniq(0x7620, 4)]));
    let rendered = x86_32_call_past_a_spill_to_the_frame_after(vec![
        x86_32_ops(0x400ff0, lea),
        x86_32_store_global(0x400ff4, 0x404000, edx),
    ]);
    let call = rendered.lines().next().unwrap_or_default();
    assert_eq!(
        call.matches(", ").count(),
        0,
        "a read the spill may rewrite is an argument:\n{rendered}"
    );
}

/// `push dword [esp+ecx*4+0x10]; push 0x10; mov [esp+0x18], edx; push edi;
/// call f`, `f` declared to take three arguments. The store writes the slot
/// the first push read when `ecx` is 0: that read is a frame read, though
/// its address adds a scaled index, and the arguments stop before it.
#[test]
fn x86_32_arguments_stop_at_a_frame_store_a_scaled_read_may_reach() {
    let ecx = reg(0x4, 4);
    let edx = reg(0x8, 4);
    let esp = reg(0x10, 4);
    let edi = reg(0x1c, 4);
    let mut read = x86_32_scaled_esp_address_as_lifted(ecx, 0x10);
    read.extend([
        (
            PcodeOpcode::Load,
            Some(uniq(0x41600, 4)),
            vec![cst(3, 4), uniq(0x7620, 4)],
        ),
        (
            PcodeOpcode::IntSub,
            Some(esp.clone()),
            vec![esp.clone(), cst(4, 4)],
        ),
        (
            PcodeOpcode::Store,
            None,
            vec![cst(3, 8), esp, uniq(0x41600, 4)],
        ),
    ]);
    let ops = [
        x86_32_ops(0x401000, read),
        x86_32_push(0x401004, cst(0x10, 4), 0x41700),
        x86_32_store_esp_as_lifted(0x401006, 0x18, edx),
        x86_32_push(0x40100a, edi, 0x41800),
        x86_32_call(0x40100b, 5, Some(0x401100), None),
        x86_32_ret(0x401010),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![(0x401000, ops, vec![])]);
    let context = exact_import_context(0x401100, "three_args", 3);
    let rendered = render_x86_32_import_caller(&func, &context);
    let call = call_line(&rendered, "three_args");
    assert!(
        call.matches(", ").count() < 2,
        "a read the store may rewrite is an argument:\n{rendered}"
    );
}

/// The text between the parentheses of the call to `callee` printed on
/// `line`.
fn call_arguments<'l>(line: &'l str, callee: &str) -> &'l str {
    let named = format!("{callee}(");
    let start = line.find(&named).map_or(0, |at| at + named.len());
    let mut depth = 0_usize;
    let end = line[start..]
        .char_indices()
        .find(|&(_, c)| match c {
            '(' => {
                depth += 1;
                false
            }
            ')' if depth == 0 => true,
            ')' => {
                depth -= 1;
                false
            }
            _ => false,
        })
        .map_or(line.len(), |(at, _)| start + at);
    &line[start..end]
}

/// Whether the global `g` is stored the value `value`, directly or through
/// a local assigned it.
fn global_reads_back(rendered: &str, global: u64, value: &str) -> bool {
    let read = value_stored_to_global(rendered, global);
    read == value
        || local_assignments(rendered)
            .iter()
            .any(|(name, assigned)| *name == read && assigned == value)
}

/// `sub esp, 0x10`, then in the next block `mov [esp+8], edx; push 1; call
/// [printf]; push 2; call [printf]; add esp, 8; mov eax, [esp+8]`: MSVC
/// releases both calls' arguments with one `add esp, 8`. Nothing releases
/// anything right after the first call, and reading it as one that pops
/// its own argument put the read after the release four bytes off the slot
/// written before it.
#[test]
fn x86_32_merged_cleanup_keeps_one_name_across_both_calls() {
    let eax = reg(0x0, 4);
    let edx = reg(0x8, 4);
    let esp = reg(0x10, 4);
    let prologue = x86_32_ops(
        0x401000,
        vec![(
            PcodeOpcode::IntSub,
            Some(esp.clone()),
            vec![esp, cst(0x10, 4)],
        )],
    );
    let body = [
        x86_32_store_esp_as_lifted(0x401003, 8, edx),
        x86_32_push(0x401007, cst(1, 4), 0x41500),
        x86_32_call(0x401009, 6, None, Some(0x404100)),
        x86_32_push(0x40100f, cst(2, 4), 0x41600),
        x86_32_call(0x401011, 6, None, Some(0x404100)),
        x86_32_release_stack(0x401017, 8),
        x86_32_load_esp_as_lifted(0x40101a, eax.clone(), 8),
        x86_32_store_global(0x40101e, 0x404000, eax),
        x86_32_release_stack(0x401024, 0x10),
        x86_32_ret(0x401027),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![
        (0x401000, prologue, vec![1]),
        (0x401003, body, vec![]),
    ]);
    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    assert!(
        global_reads_back(&rendered, 0x404000, "edx"),
        "one slot, two names:\n{rendered}"
    );
}

/// `sub esp, 0x10` as the prologue, then `mov [esp+8], edx; ...ops`, a
/// block of its own whose stack pointer starts at the post-prologue depth,
/// read back into the global `g` by the ops. With `entry`, every op sits
/// in the entry block, after the prologue, and a second block releases the
/// frame and returns.
fn x86_32_deferred_cleanup_caller(entry: bool, ops: Vec<Vec<PcodeOp>>) -> String {
    let edx = reg(0x8, 4);
    let esp = reg(0x10, 4);
    let prologue = x86_32_ops(
        0x401000,
        vec![(
            PcodeOpcode::IntSub,
            Some(esp.clone()),
            vec![esp, cst(0x10, 4)],
        )],
    );
    let mut body = x86_32_store_esp_as_lifted(0x401003, 8, edx);
    body.extend(ops.into_iter().flatten());
    let epilogue: Vec<PcodeOp> = [x86_32_release_stack(0x401080, 0x10), x86_32_ret(0x401083)]
        .into_iter()
        .flatten()
        .collect();
    let func = if entry {
        let mut first = prologue;
        first.extend(body);
        x86_32_blocks(vec![
            (0x401000, first, vec![1]),
            (0x401080, epilogue, vec![]),
        ])
    } else {
        body.extend(epilogue);
        x86_32_blocks(vec![
            (0x401000, prologue, vec![1]),
            (0x401003, body, vec![]),
        ])
    };
    render_x86_32_import_caller(&func, &PreviewTypeContext::default())
}

/// In the entry block: `sub esp, 0x10; mov [esp+8], edx; push 1; call
/// [printf]; mov eax, [esp+0xc]; mov [g], eax; push eax; call [printf]; add
/// esp, 8`. MSVC releases both calls' arguments with the one `add esp, 8`,
/// which is exactly what was pushed since the first call's arguments began:
/// both calls are caller-clean, and `[esp+0xc]` between them is the slot
/// `[esp+8]` named before the push. Held at the reading before the push, it
/// named a slot nothing wrote.
#[test]
fn x86_32_deferred_cleanup_names_a_slot_read_between_the_calls_in_the_entry_block() {
    let eax = reg(0x0, 4);
    let rendered = x86_32_deferred_cleanup_caller(
        true,
        vec![
            x86_32_push(0x401007, cst(1, 4), 0x41500),
            x86_32_call(0x401009, 6, None, Some(0x404100)),
            x86_32_load_esp_as_lifted(0x40100f, eax.clone(), 0xc),
            x86_32_store_global(0x401013, 0x404000, eax.clone()),
            x86_32_push(0x401019, eax, 0x41600),
            x86_32_call(0x40101a, 6, None, Some(0x404104)),
            x86_32_release_stack(0x401020, 8),
        ],
    );
    assert!(
        global_reads_back(&rendered, 0x404000, "edx"),
        "the slot read between the calls is another:\n{rendered}"
    );
    assert!(
        locals_read_but_never_assigned(&rendered).is_empty(),
        "a local is read that nothing wrote:\n{rendered}"
    );
}

/// [`x86_32_merged_cleanup_keeps_one_name_across_both_calls`] read inside
/// the window: `push 1; call [printf]; mov eax, [esp+0xc]; mov [g], eax;
/// push 2; call [printf]; mov ecx, [esp+0x10]; mov [g+4], ecx; add esp, 8`.
/// Both reads are the slot `[esp+8]` named before the first push.
#[test]
fn x86_32_merged_cleanup_names_slots_read_inside_its_window() {
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let rendered = x86_32_deferred_cleanup_caller(
        false,
        vec![
            x86_32_push(0x401007, cst(1, 4), 0x41500),
            x86_32_call(0x401009, 6, None, Some(0x404100)),
            x86_32_load_esp_as_lifted(0x40100f, eax.clone(), 0xc),
            x86_32_store_global(0x401013, 0x404000, eax),
            x86_32_push(0x401019, cst(2, 4), 0x41600),
            x86_32_call(0x40101b, 6, None, Some(0x404104)),
            x86_32_load_esp_as_lifted(0x401021, ecx.clone(), 0x10),
            x86_32_store_global(0x401025, 0x404004, ecx),
            x86_32_release_stack(0x40102b, 8),
        ],
    );
    assert!(
        global_reads_back(&rendered, 0x404000, "edx"),
        "the slot read after the first call is another:\n{rendered}"
    );
    assert!(
        global_reads_back(&rendered, 0x404004, "edx"),
        "the slot read after the second call is another:\n{rendered}"
    );
}

/// Three calls under one release: `push 1; call [printf]; push 2; call
/// [printf]; mov eax, [esp+0x10]; mov [g], eax; push 3; call [printf]; add
/// esp, 0xc`. The release matches what was pushed from the first call's
/// argument on, so the second call is caller-clean as well, though what
/// was pushed from its own argument on falls short of it.
#[test]
fn x86_32_deferred_cleanup_covers_every_call_before_it() {
    let eax = reg(0x0, 4);
    let rendered = x86_32_deferred_cleanup_caller(
        false,
        vec![
            x86_32_push(0x401007, cst(1, 4), 0x41500),
            x86_32_call(0x401009, 6, None, Some(0x404100)),
            x86_32_push(0x40100f, cst(2, 4), 0x41600),
            x86_32_call(0x401011, 6, None, Some(0x404100)),
            x86_32_load_esp_as_lifted(0x401017, eax.clone(), 0x10),
            x86_32_store_global(0x40101b, 0x404000, eax),
            x86_32_push(0x401021, cst(3, 4), 0x41700),
            x86_32_call(0x401023, 6, None, Some(0x404100)),
            x86_32_release_stack(0x401029, 0xc),
        ],
    );
    assert!(
        global_reads_back(&rendered, 0x404000, "edx"),
        "the slot read after the second call is another:\n{rendered}"
    );
}

/// `push ecx; call [api1]; mov eax, [esp+8]; mov [g], eax; push eax; call
/// [api2]; add esp, 4`: the release right after `api2` is its own cleanup,
/// and it is four bytes short of what was pushed since `api1`'s argument.
/// Nothing says `api1` is caller-clean (a `stdcall` API pops its argument),
/// so the block holds the reading before its push, and `[esp+8]` past it
/// is still the slot named before it. A guard against reading any later
/// release as deferred cleanup.
#[test]
fn x86_32_release_short_of_the_pushes_leaves_the_hold() {
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let rendered = x86_32_deferred_cleanup_caller(
        false,
        vec![
            x86_32_push(0x401007, ecx, 0x41500),
            x86_32_call(0x401008, 6, None, Some(0x404100)),
            x86_32_load_esp_as_lifted(0x40100e, eax.clone(), 8),
            x86_32_store_global(0x401012, 0x404000, eax.clone()),
            x86_32_push(0x401018, eax, 0x41600),
            x86_32_call(0x401019, 6, None, Some(0x404104)),
            x86_32_release_stack(0x40101f, 4),
        ],
    );
    assert!(
        global_reads_back(&rendered, 0x404000, "edx"),
        "the slot read past the stdcall API is another:\n{rendered}"
    );
}

/// `mov [esp+8], edx; push 1; call f; push 2; call [printf]; push eax; call
/// [puts]; add esp, 0xc; mov eax, [esp+8]; mov [g], eax`, `f`'s body
/// proving it pops only its return address. Its argument is still pending
/// when `printf`'s pop, unknown, starts the hold, so the hold sat four bytes
/// below the post-prologue depth, and the release could lift the stack
/// pointer no higher: `[esp+8]` named slot 4. Every callee pops at least
/// nothing, so the stack pointer is never below the reading that has each
/// unknown callee pop nothing, which the release brings back to the
/// post-prologue depth.
#[test]
fn x86_32_release_past_a_hold_lifts_the_stack_pointer_to_its_lowest_reading() {
    let eax = reg(0x0, 4);
    let edx = reg(0x8, 4);
    let esp = reg(0x10, 4);
    let prologue = x86_32_ops(
        0x401000,
        vec![(
            PcodeOpcode::IntSub,
            Some(esp.clone()),
            vec![esp, cst(0x10, 4)],
        )],
    );
    let body = [
        x86_32_store_esp_as_lifted(0x401003, 8, edx),
        x86_32_push(0x401007, cst(1, 4), 0x41500),
        x86_32_call(0x401009, 5, Some(0x401300), None),
        x86_32_push(0x40100e, cst(2, 4), 0x41600),
        x86_32_call(0x401010, 6, None, Some(0x404100)),
        x86_32_push(0x401016, eax.clone(), 0x41700),
        x86_32_call(0x401017, 6, None, Some(0x404104)),
        x86_32_release_stack(0x40101d, 0xc),
        x86_32_load_esp_as_lifted(0x401020, eax.clone(), 8),
        x86_32_store_global(0x401024, 0x404000, eax),
        x86_32_release_stack(0x40102a, 0x10),
        x86_32_ret(0x40102d),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![
        (0x401000, prologue, vec![1]),
        (0x401003, body, vec![]),
    ]);
    let context = with_callee_stack_frame(PreviewTypeContext::default(), 0x401300, 4, 8);
    let rendered = render_x86_32_import_caller(&func, &context);
    assert!(
        global_reads_back(&rendered, 0x404000, "edx"),
        "the slot read after the release is another:\n{rendered}"
    );
}

/// `sub esp, 0x10; mov [esp+8], edx; push 5; jcc`, each arm pushing one
/// more argument (`push 1` / `push 2`), then at the join `call [printf];
/// push eax; call [puts]; add esp, 0xc; mov eax, [esp+8]; mov [g], eax`.
/// The join starts eight bytes below the post-prologue depth, pushed in its
/// predecessors. The hold there started at that low start, so the release
/// lifted the stack pointer no higher than it and `[esp+8]` named slot 0
/// for the slot written as 8.
#[test]
fn x86_32_release_at_a_join_below_the_frame_lifts_past_the_blocks_start() {
    let eax = reg(0x0, 4);
    let edx = reg(0x8, 4);
    let esp = reg(0x10, 4);
    let flag = reg(0x206, 1);
    let mut entry = x86_32_ops(
        0x401000,
        vec![(
            PcodeOpcode::IntSub,
            Some(esp.clone()),
            vec![esp, cst(0x10, 4)],
        )],
    );
    entry.extend(x86_32_store_esp_as_lifted(0x401003, 8, edx));
    entry.extend(x86_32_push(0x401007, cst(5, 4), 0x41500));
    entry.extend(x86_32_ops(
        0x401009,
        vec![(PcodeOpcode::CBranch, None, vec![cst(0x401010, 4), flag])],
    ));
    let mut left = x86_32_push(0x40100b, cst(1, 4), 0x41600);
    left.extend(x86_32_ops(
        0x40100d,
        vec![(PcodeOpcode::Branch, None, vec![cst(0x401020, 4)])],
    ));
    let right = x86_32_push(0x401010, cst(2, 4), 0x41600);
    let join = [
        x86_32_call(0x401020, 6, None, Some(0x404100)),
        x86_32_push(0x401026, eax.clone(), 0x41700),
        x86_32_call(0x401027, 6, None, Some(0x404104)),
        x86_32_release_stack(0x40102d, 0xc),
        x86_32_load_esp_as_lifted(0x401030, eax.clone(), 8),
        x86_32_store_global(0x401034, 0x404000, eax),
        x86_32_release_stack(0x40103a, 0x10),
        x86_32_ret(0x40103d),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![
        (0x401000, entry, vec![2, 1]),
        (0x40100b, left, vec![3]),
        (0x401010, right, vec![3]),
        (0x401020, join, vec![]),
    ]);
    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    assert!(
        global_reads_back(&rendered, 0x404000, "edx"),
        "the slot read after the release is another:\n{rendered}"
    );
}

/// Renders `func` as an i386 ELF function under `x86gcc.cspec`, whose
/// default prototype's `extrapop` is the return address alone.
fn render_x86_32_elf_caller(func: &PcodeFunction, context: &PreviewTypeContext) -> String {
    let mut options = preview_options_for(CallingConvention::X86_32);
    options.cspec_extrapop = Some(4);
    render_mlil_preview_with_context(func, "caller", 0x401000, &options, Some(context))
        .expect("preview render should succeed")
}

/// `sub esp, k`.
fn x86_32_reserve_stack(address: u64, bytes: i64) -> Vec<PcodeOp> {
    let esp = reg(0x10, 4);
    x86_32_ops(
        address,
        vec![(
            PcodeOpcode::IntSub,
            Some(esp.clone()),
            vec![esp, cst(bytes, 4)],
        )],
    )
}

/// `mov dword [esp], value`, as lifted: the stack pointer is the address.
fn x86_32_store_esp_top(address: u64, value: Varnode) -> Vec<PcodeOp> {
    x86_32_ops(
        address,
        vec![(
            PcodeOpcode::Store,
            None,
            vec![cst(3, 4), reg(0x10, 4), value],
        )],
    )
}

/// GCC `-O0` on i386 ELF, `if (c) r = div(x, y); return g(9, 7);`: one arm
/// stages `div`'s arguments with `mov [esp+k]`, then `call div; sub esp,
/// 4`. `div` returns its struct in memory and pops the hidden pointer
/// (`ret 4`), and the `sub` puts the stack pointer back. The join stages
/// `g`'s arguments the same way. Read as proof that `div` pops only its
/// return address (the `x86gcc.cspec` default), the arm left four bytes
/// below the edge that skips it, the join had no one coordinate, and `g`
/// (a body not decoded, so nothing declares its arguments) lost them.
#[test]
fn x86_32_default_pop_on_one_arm_does_not_split_the_join() {
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let edx = reg(0x8, 4);
    let flag = reg(0x206, 1);
    let mut entry = x86_32_reserve_stack(0x401000, 0x18);
    entry.extend(x86_32_ops(
        0x401003,
        vec![(PcodeOpcode::CBranch, None, vec![cst(0x401030, 4), flag])],
    ));
    let arm = [
        x86_32_store_esp_as_lifted(0x401005, 8, ecx),
        x86_32_store_esp_as_lifted(0x401009, 4, edx),
        x86_32_store_esp_top(0x40100d, eax),
        x86_32_call(0x401010, 5, Some(0x401300), None),
        x86_32_reserve_stack(0x401015, 4),
    ]
    .into_iter()
    .flatten()
    .collect();
    let join = [
        x86_32_store_esp_as_lifted(0x401030, 4, cst(7, 4)),
        x86_32_store_esp_top(0x401038, cst(9, 4)),
        x86_32_call(0x40103f, 5, Some(0x401400), None),
        x86_32_release_stack(0x401044, 0x18),
        x86_32_ret(0x401047),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![
        (0x401000, entry, vec![2, 1]),
        (0x401005, arm, vec![2]),
        (0x401030, join, vec![]),
    ]);
    let rendered = render_x86_32_elf_caller(&func, &PreviewTypeContext::default());
    assert!(
        printed_call(&rendered, "sub_401400").contains("sub_401400(9, 7)"),
        "the join lost g's arguments:\n{rendered}"
    );
}

/// GCC `-O2` push style on i386 ELF: `sub esp, 0x10` as the prologue, then
/// `mov [esp+8], edx; sub esp, 4; push 2; push 1; push eax; call div; add
/// esp, 0xc; ...ops; mov eax, [esp+8]; mov [g], eax; add esp, 0x10; ret`.
/// `div` pops the hidden pointer, so the `add` brings the stack pointer
/// back to the post-prologue depth and `[esp+8]` is the slot `edx` was
/// written to.
fn x86_32_elf_call_popping_its_hidden_pointer(ops: Vec<Vec<PcodeOp>>) -> String {
    let eax = reg(0x0, 4);
    let edx = reg(0x8, 4);
    let prologue = x86_32_reserve_stack(0x401000, 0x10);
    let mut body: Vec<PcodeOp> = [
        x86_32_store_esp_as_lifted(0x401003, 8, edx),
        x86_32_reserve_stack(0x401007, 4),
        x86_32_push(0x40100a, cst(2, 4), 0x41500),
        x86_32_push(0x40100c, cst(1, 4), 0x41600),
        x86_32_push(0x40100e, eax.clone(), 0x41700),
        x86_32_call(0x40100f, 5, Some(0x401300), None),
        x86_32_release_stack(0x401014, 0xc),
    ]
    .into_iter()
    .flatten()
    .collect();
    body.extend(ops.into_iter().flatten());
    body.extend(
        [
            x86_32_load_esp_as_lifted(0x401040, eax.clone(), 8),
            x86_32_store_global(0x401044, 0x404000, eax),
            x86_32_release_stack(0x40104a, 0x10),
            x86_32_ret(0x40104d),
        ]
        .into_iter()
        .flatten(),
    );
    let func = x86_32_blocks(vec![
        (0x401000, prologue, vec![1]),
        (0x401003, body, vec![]),
    ]);
    render_x86_32_elf_caller(&func, &PreviewTypeContext::default())
}

/// [`x86_32_elf_call_popping_its_hidden_pointer`] with nothing between the
/// release and the read. Read as proof that `div` pops only its return
/// address, the stack pointer stood four bytes low past the call and
/// `[esp+8]` named slot 4. Assumed instead, the `ret` settles the pop.
#[test]
fn x86_32_default_pop_is_settled_by_the_ret() {
    let rendered = x86_32_elf_call_popping_its_hidden_pointer(vec![]);
    assert!(
        global_reads_back(&rendered, 0x404000, "edx"),
        "the slot read after the call is another:\n{rendered}"
    );
}

/// GCC `-O1` on i386 ELF folds the release after one call and the pad
/// before the next into one `add` (psd `0x806da2f`'s `memcpy` pair):
/// `sub esp, 4; push edx; push edi; mov eax, [esp+0x28]; push eax; call f;
/// add esp, 0xc; mov ecx, [esp+0x18]; push ecx; mov edx, [esp+0x20]; push
/// edx; mov eax, [esp+0x28]; push eax; call g; add esp, 0x10; jmp
/// epilogue`, `f` and `g` imports (no body says what they pop). The `add
/// esp, 0xc` releases less than the call reserved, but the pushes right
/// after it reuse the four bytes it keeps: the caller's code agrees with
/// the default that `f` pops only its return address. Read as a
/// contradiction, `f`'s pop was unresolved and the calls lost arguments.
#[test]
fn x86_32_release_folded_into_the_next_pad_keeps_the_default_pop() {
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let edx = reg(0x8, 4);
    let edi = reg(0x1c, 4);
    let prologue = x86_32_reserve_stack(0x401000, 0x10);
    let body = [
        x86_32_load_esp_as_lifted(0x401003, edx.clone(), 0x14),
        x86_32_load_esp_as_lifted(0x401007, edi.clone(), 0x18),
        x86_32_reserve_stack(0x40100b, 4),
        x86_32_push(0x40100e, edx.clone(), 0x41500),
        x86_32_push(0x40100f, edi, 0x41510),
        x86_32_load_esp_as_lifted(0x401010, eax.clone(), 0x28),
        x86_32_push(0x401014, eax.clone(), 0x41520),
        x86_32_call(0x401015, 5, Some(0x401300), None),
        x86_32_release_stack(0x40101a, 0xc),
        x86_32_load_esp_as_lifted(0x40101d, ecx.clone(), 0x18),
        x86_32_push(0x401021, ecx, 0x41530),
        x86_32_load_esp_as_lifted(0x401022, edx.clone(), 0x20),
        x86_32_push(0x401026, edx, 0x41540),
        x86_32_load_esp_as_lifted(0x401027, eax.clone(), 0x28),
        x86_32_push(0x40102b, eax, 0x41550),
        x86_32_call(0x40102c, 5, Some(0x401400), None),
        x86_32_release_stack(0x401031, 0x10),
        x86_32_ops(
            0x401034,
            vec![(PcodeOpcode::Branch, None, vec![cst(0x401040, 4)])],
        ),
    ]
    .into_iter()
    .flatten()
    .collect();
    let epilogue = [x86_32_release_stack(0x401040, 0x10), x86_32_ret(0x401043)]
        .into_iter()
        .flatten()
        .collect();
    let func = x86_32_blocks(vec![
        (0x401000, prologue, vec![1]),
        (0x401003, body, vec![2]),
        (0x401040, epilogue, vec![]),
    ]);
    let rendered = render_x86_32_elf_caller(&func, &PreviewTypeContext::default());
    for callee in ["sub_401300", "sub_401400"] {
        assert!(
            printed_call(&rendered, callee)
                .contains(&format!("{callee}(param_3, param_2, param_1)")),
            "{callee} lost the parameters its pushes read:\n{rendered}"
        );
    }
}

/// GCC `-O2` on i386 ELF (mkv `0x8068e60`): `sub esp, 0x2c` as the
/// prologue, then `mov [esp+8], edx; call f; sub esp, 4; push edi; mov eax,
/// [esp+0x10]; mov [g], eax; push eax; push ebx; call h; add esp, 0x10; jmp
/// epilogue`, `f` an import that takes its arguments in registers. The
/// `sub esp, 4` is `h`'s pad, the push run right after it says so, and
/// `[esp+0x10]` is the slot `edx` was written to. Read as a contradiction
/// of the default pop for `f`, the pad was lost in the hold and the read
/// named the slot four bytes above it.
#[test]
fn x86_32_pad_before_the_next_push_run_keeps_the_default_pop() {
    let eax = reg(0x0, 4);
    let edx = reg(0x8, 4);
    let ebx = reg(0xc, 4);
    let edi = reg(0x1c, 4);
    let prologue = x86_32_reserve_stack(0x401000, 0x2c);
    let body = [
        x86_32_store_esp_as_lifted(0x401003, 8, edx),
        x86_32_call(0x401007, 5, Some(0x401300), None),
        x86_32_reserve_stack(0x40100c, 4),
        x86_32_push(0x40100f, edi, 0x41500),
        x86_32_load_esp_as_lifted(0x401010, eax.clone(), 0x10),
        x86_32_store_global(0x401014, 0x404000, eax.clone()),
        x86_32_push(0x40101a, eax, 0x41510),
        x86_32_push(0x40101b, ebx, 0x41520),
        x86_32_call(0x40101c, 5, Some(0x401400), None),
        x86_32_release_stack(0x401021, 0x10),
        x86_32_ops(
            0x401024,
            vec![(PcodeOpcode::Branch, None, vec![cst(0x401030, 4)])],
        ),
    ]
    .into_iter()
    .flatten()
    .collect();
    let epilogue = [x86_32_release_stack(0x401030, 0x2c), x86_32_ret(0x401033)]
        .into_iter()
        .flatten()
        .collect();
    let func = x86_32_blocks(vec![
        (0x401000, prologue, vec![1]),
        (0x401003, body, vec![2]),
        (0x401030, epilogue, vec![]),
    ]);
    let rendered = render_x86_32_elf_caller(&func, &PreviewTypeContext::default());
    assert!(
        global_reads_back(&rendered, 0x404000, "edx"),
        "the slot read past the pad is another:\n{rendered}"
    );
}

/// `mov [esp+8], edx; push 1; call f; push 2; call [api]; mov eax,
/// [esp+0xc]; mov [g], eax; push eax; call [puts]; add esp, 8`, `f`'s body
/// proving it pops only its return address. `f`'s argument is still on the
/// stack when `api` is called, so the `add esp, 8` matching `api`'s push
/// and `puts`'s says nothing about `api`: a `stdcall` API pops its own, and
/// the `add` releases `f`'s and `puts`'s. Read as `api`'s deferred cleanup,
/// `[esp+0xc]` past `api` named slot 4.
#[test]
fn x86_32_deferred_cleanup_is_not_read_past_bytes_pushed_before_it() {
    let eax = reg(0x0, 4);
    let edx = reg(0x8, 4);
    let prologue = x86_32_reserve_stack(0x401000, 0x10);
    let body = [
        x86_32_store_esp_as_lifted(0x401003, 8, edx),
        x86_32_push(0x401007, cst(1, 4), 0x41500),
        x86_32_call(0x401009, 5, Some(0x401300), None),
        x86_32_push(0x40100e, cst(2, 4), 0x41600),
        x86_32_call(0x401010, 6, None, Some(0x404100)),
        x86_32_load_esp_as_lifted(0x401016, eax.clone(), 0xc),
        x86_32_store_global(0x40101a, 0x404000, eax.clone()),
        x86_32_push(0x401020, eax, 0x41700),
        x86_32_call(0x401021, 6, None, Some(0x404104)),
        x86_32_release_stack(0x401027, 8),
        x86_32_release_stack(0x40102a, 0x10),
        x86_32_ret(0x40102d),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![
        (0x401000, prologue, vec![1]),
        (0x401003, body, vec![]),
    ]);
    let context = with_callee_stack_frame(PreviewTypeContext::default(), 0x401300, 4, 8);
    let rendered = render_x86_32_import_caller(&func, &context);
    assert!(
        global_reads_back(&rendered, 0x404000, "edx"),
        "the slot read past api is another:\n{rendered}"
    );
}

/// `g(api(3), c ? 1 : 2)`: each arm pushes the conditional argument, then
/// the join `push 3; call [api]; mov ecx, [esp+0xc]; mov [g], ecx; push
/// eax; call [g]; add esp, 8`. The join begins four bytes below the
/// post-prologue depth, pushed in its predecessors, so the `add esp, 8`
/// matching `api`'s push and `g`'s does not make `api` caller-clean: it
/// releases `g`'s two arguments when `api` pops its own.
#[test]
fn x86_32_deferred_cleanup_is_not_read_past_bytes_pushed_in_a_predecessor() {
    let ecx = reg(0x4, 4);
    let edx = reg(0x8, 4);
    let eax = reg(0x0, 4);
    let flag = reg(0x206, 1);
    let mut entry = x86_32_reserve_stack(0x401000, 0x10);
    entry.extend(x86_32_store_esp_as_lifted(0x401003, 8, edx));
    entry.extend(x86_32_ops(
        0x401007,
        vec![(PcodeOpcode::CBranch, None, vec![cst(0x401010, 4), flag])],
    ));
    let mut left = x86_32_push(0x401009, cst(1, 4), 0x41500);
    left.extend(x86_32_ops(
        0x40100b,
        vec![(PcodeOpcode::Branch, None, vec![cst(0x401020, 4)])],
    ));
    let right = x86_32_push(0x401010, cst(2, 4), 0x41500);
    let join = [
        x86_32_push(0x401020, cst(3, 4), 0x41600),
        x86_32_call(0x401022, 6, None, Some(0x404100)),
        x86_32_load_esp_as_lifted(0x401028, ecx.clone(), 0xc),
        x86_32_store_global(0x40102c, 0x404000, ecx),
        x86_32_push(0x401032, eax, 0x41700),
        x86_32_call(0x401033, 6, None, Some(0x404104)),
        x86_32_release_stack(0x401039, 8),
        x86_32_release_stack(0x40103c, 0x10),
        x86_32_ret(0x40103f),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![
        (0x401000, entry, vec![2, 1]),
        (0x401009, left, vec![3]),
        (0x401010, right, vec![3]),
        (0x401020, join, vec![]),
    ]);
    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    assert!(
        global_reads_back(&rendered, 0x404000, "edx"),
        "the slot read past api is another:\n{rendered}"
    );
}

/// `mov [esp+8], edx; push 1; call [api]; mov eax, [esp+8]; mov [g], eax;
/// rdtsc; push eax; call [puts]; add esp, 8`. A user-defined p-code op
/// (`CallOther`) is no call whose return address comes back: what it does
/// to the stack is unknown, so the deferred reading ends at it and the
/// block holds past `api`, as for any other op it cannot read through.
#[test]
fn x86_32_deferred_cleanup_ends_at_a_user_defined_op() {
    let eax = reg(0x0, 4);
    let rendered = x86_32_deferred_cleanup_caller(
        false,
        vec![
            x86_32_push(0x401007, cst(1, 4), 0x41500),
            x86_32_call(0x401009, 6, None, Some(0x404100)),
            x86_32_load_esp_as_lifted(0x40100f, eax.clone(), 8),
            x86_32_store_global(0x401013, 0x404000, eax.clone()),
            x86_32_ops(
                0x401019,
                vec![(
                    PcodeOpcode::CallOther,
                    Some(uniq(0x9000, 8)),
                    vec![cst(0x2c, 4)],
                )],
            ),
            x86_32_push(0x40101b, eax, 0x41600),
            x86_32_call(0x40101c, 6, None, Some(0x404104)),
            x86_32_release_stack(0x401022, 8),
        ],
    );
    assert!(
        global_reads_back(&rendered, 0x404000, "edx"),
        "the deferred reading went past the user-defined op:\n{rendered}"
    );
}

/// `push 1; push dword [g]; mov dword [g], ecx; call f`: the write of `g`
/// lies after the last push, between the run and the call. The push read
/// the old `g`; the call printed reading `g` would pass the new one.
///
/// A guard: nothing in the push scan checks the ops between the last push
/// and the call; the value read stays the old one because the load is
/// materialized where the push reads it. This keeps a later change there
/// from passing the new value silently.
#[test]
fn x86_32_push_does_not_pass_a_global_rewritten_after_the_last_push() {
    let ecx = reg(0x4, 4);
    let esp = reg(0x10, 4);
    let ops = [
        x86_32_push(0x401000, cst(1, 4), 0x41500),
        x86_32_ops(
            0x401002,
            vec![
                (
                    PcodeOpcode::Load,
                    Some(uniq(0x41600, 4)),
                    vec![cst(3, 4), cst(0x404000, 4)],
                ),
                (
                    PcodeOpcode::IntSub,
                    Some(esp.clone()),
                    vec![esp.clone(), cst(4, 4)],
                ),
                (
                    PcodeOpcode::Store,
                    None,
                    vec![cst(3, 8), esp, uniq(0x41600, 4)],
                ),
            ],
        ),
        x86_32_store_global(0x401008, 0x404000, ecx),
        x86_32_call(0x40100e, 5, Some(0x401100), None),
        x86_32_ret(0x401013),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![(0x401000, ops, vec![])]);
    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let call = call_line(&rendered, "sub_401100");
    assert!(
        !call_arguments(call, "sub_401100").contains("4210688"),
        "the call reads the rewritten global:\n{rendered}"
    );
}

/// `push dword [ebx]; mov [ebx], ecx; call f`: the store through `ebx`
/// after the last push rewrites what the push read.
///
/// A guard: nothing in the push scan checks the ops between the last push
/// and the call; the value read stays the old one because the load is
/// materialized where the push reads it. This keeps a later change there
/// from passing the new value silently.
#[test]
fn x86_32_push_does_not_pass_memory_rewritten_after_the_last_push() {
    let ecx = reg(0x4, 4);
    let ebx = reg(0xc, 4);
    let esp = reg(0x10, 4);
    let ops = [
        x86_32_ops(
            0x401000,
            vec![
                (
                    PcodeOpcode::Load,
                    Some(uniq(0x41600, 4)),
                    vec![cst(3, 4), ebx.clone()],
                ),
                (
                    PcodeOpcode::IntSub,
                    Some(esp.clone()),
                    vec![esp.clone(), cst(4, 4)],
                ),
                (
                    PcodeOpcode::Store,
                    None,
                    vec![cst(3, 8), esp, uniq(0x41600, 4)],
                ),
            ],
        ),
        x86_32_ops(
            0x401002,
            vec![(PcodeOpcode::Store, None, vec![cst(3, 4), ebx, ecx])],
        ),
        x86_32_call(0x401004, 5, Some(0x401100), None),
        x86_32_ret(0x401009),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![(0x401000, ops, vec![])]);
    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let call = call_line(&rendered, "sub_401100");
    assert!(
        !call_arguments(call, "sub_401100").contains("*ebx"),
        "the call reads the rewritten memory:\n{rendered}"
    );
}

/// `push eax; mov eax, [esi]; call [eax+8]`: the register the push stored
/// is rewritten between the push and the call, which reads its new value
/// for the callee. Passing the new `eax` would pass the table pointer.
///
/// A guard: nothing in the push scan checks the ops between the last push
/// and the call; the value read stays the old one because the load is
/// materialized where the push reads it. This keeps a later change there
/// from passing the new value silently.
#[test]
fn x86_32_push_does_not_pass_a_register_rewritten_after_the_last_push() {
    let eax = reg(0x0, 4);
    let esp = reg(0x10, 4);
    let esi = reg(0x18, 4);
    let ops = [
        x86_32_push(0x401000, eax.clone(), 0x41500),
        x86_32_ops(
            0x401001,
            vec![(PcodeOpcode::Load, Some(eax.clone()), vec![cst(3, 4), esi])],
        ),
        x86_32_ops(
            0x401003,
            vec![
                (
                    PcodeOpcode::IntAdd,
                    Some(uniq(0x7600, 4)),
                    vec![eax, cst(8, 4)],
                ),
                (
                    PcodeOpcode::Load,
                    Some(uniq(0x61500, 4)),
                    vec![cst(3, 4), uniq(0x7600, 4)],
                ),
                (
                    PcodeOpcode::IntSub,
                    Some(esp.clone()),
                    vec![esp.clone(), cst(4, 4)],
                ),
                (
                    PcodeOpcode::Store,
                    None,
                    vec![cst(3, 8), esp, cst(0x401006, 4)],
                ),
                (PcodeOpcode::CallInd, None, vec![uniq(0x61500, 4)]),
            ],
        ),
        x86_32_ret(0x401006),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![(0x401000, ops, vec![])]);
    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let call = rendered
        .lines()
        .find(|line| line.contains(")(") && !line.contains("extern"))
        .unwrap_or_else(|| panic!("no indirect call in:\n{rendered}"));
    assert!(
        !call
            .rsplit_once(")(")
            .map_or("", |(_, args)| args)
            .contains("esi"),
        "the call passes the rewritten register:\n{rendered}"
    );
}

/// `push esi`, then in the next block `push edx; call [api1]; push ecx;
/// call [api2]; mov eax, [esp+8]; mov [g], eax; pop esi; ret`, both APIs
/// popping their argument (`stdcall`). The first stack-pointer move after
/// the second call is the epilogue's `pop esi`, which restores a register:
/// it says nothing about who released the argument. Read as the caller's
/// release, it left the stack pointer four bytes low, and `[esp+8]` named
/// the return address for the first parameter. With two such calls the
/// `ret` settles neither.
#[test]
fn x86_32_epilogue_pop_after_a_callee_popped_call_keeps_the_parameter() {
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let edx = reg(0x8, 4);
    let esi = reg(0x18, 4);
    let prologue = x86_32_push(0x401000, esi.clone(), 0x41400);
    let body = [
        x86_32_push(0x401001, edx, 0x41500),
        x86_32_call(0x401002, 6, None, Some(0x404100)),
        x86_32_push(0x401008, ecx, 0x41600),
        x86_32_call(0x401009, 6, None, Some(0x404104)),
        x86_32_load_esp_as_lifted(0x40100f, eax.clone(), 8),
        x86_32_store_global(0x401013, 0x404000, eax),
        x86_32_pop(0x401019, esi),
        x86_32_ret(0x40101a),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![
        (0x401000, prologue, vec![1]),
        (0x401001, body, vec![]),
    ]);
    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    assert!(
        global_reads_back(&rendered, 0x404000, "param_1"),
        "the parameter is read from another slot:\n{rendered}"
    );
}

/// `sub esp, 0x10`, then in the next block `call g; push 7; push 8; mov
/// ecx, [esp+4]; mov edx, [esp]; call h; add esp, 8`, `g`'s pop unknown and
/// nothing after it pinning that pop. Past `g` the block holds one
/// coordinate, but the two pushes for `h` are two slots, each read back
/// before the call, so each is also kept as a store. Held at one
/// coordinate, they printed as one local written twice.
#[test]
fn x86_32_pushes_past_a_call_whose_pop_is_unknown_are_two_slots() {
    let ecx = reg(0x4, 4);
    let edx = reg(0x8, 4);
    let esp = reg(0x10, 4);
    let prologue = x86_32_ops(
        0x401000,
        vec![(
            PcodeOpcode::IntSub,
            Some(esp.clone()),
            vec![esp, cst(0x10, 4)],
        )],
    );
    let body = [
        x86_32_call(0x401003, 5, Some(0x401200), None),
        x86_32_push(0x401008, cst(7, 4), 0x41500),
        x86_32_push(0x40100a, cst(8, 4), 0x41600),
        x86_32_load_esp_as_lifted(0x40100c, ecx, 4),
        x86_32_load_esp_as_lifted(0x401010, edx, 0),
        x86_32_call(0x401013, 5, Some(0x401100), None),
        x86_32_release_stack(0x401018, 8),
        x86_32_release_stack(0x40101b, 0x10),
        x86_32_ret(0x40101e),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![
        (0x401000, prologue, vec![1]),
        (0x401003, body, vec![]),
    ]);
    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let assignments = local_assignments(&rendered);
    let seven: Vec<&String> = assignments
        .iter()
        .filter(|(_, value)| value == "7")
        .map(|(name, _)| name)
        .collect();
    assert!(!seven.is_empty(), "the 7 is no kept store:\n{rendered}");
    assert!(
        !assignments
            .iter()
            .any(|(name, value)| value != "7" && seven.contains(&name)),
        "two pushes, one name:\n{rendered}"
    );
}

/// In a function whose prologue sets `ebp`: `mov [ebp-8], ecx; call g;
/// lea eax, [esp+edx*4+8]; push eax; push 7; call h; add esp, 8; mov ebx,
/// [ebp-8]; mov [g], ebx`, `g`'s pop unknown. `h` is handed an address of
/// no known place, so its sight answers "may" for the slot of the 7. Kept
/// as a store on that answer at the coordinate assumed past `g`, the push
/// took the key `[ebp-8]` shares, and the frame local read after the call
/// printed as written with 7.
#[test]
fn x86_32_push_past_an_unknown_pop_does_not_take_a_frame_local_name() {
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let edx = reg(0x8, 4);
    let ebx = reg(0xc, 4);
    let ebp = reg(0x14, 4);
    let mut lea = x86_32_scaled_esp_address_as_lifted(edx, 8);
    lea.push((PcodeOpcode::Copy, Some(eax.clone()), vec![uniq(0x7620, 4)]));
    let func = x86_32_import_caller(vec![
        x86_32_ops(
            0x401000,
            vec![
                (
                    PcodeOpcode::IntAdd,
                    Some(uniq(0x6700, 4)),
                    vec![ebp.clone(), cst(-8, 4)],
                ),
                (
                    PcodeOpcode::Store,
                    None,
                    vec![cst(3, 8), uniq(0x6700, 4), ecx],
                ),
            ],
        ),
        x86_32_call(0x401003, 5, Some(0x401200), None),
        x86_32_ops(0x401008, lea),
        x86_32_push(0x40100c, eax, 0x41500),
        x86_32_push(0x40100d, cst(7, 4), 0x41600),
        x86_32_call(0x40100f, 5, Some(0x401100), None),
        x86_32_release_stack(0x401014, 8),
        x86_32_load_frame(0x401017, ebx.clone(), -8),
        x86_32_store_global(0x40101a, 0x404000, ebx),
        x86_32_set_register(0x401020, reg(0x10, 4), ebp.clone()),
        x86_32_pop(0x401022, ebp),
    ]);
    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let assignments = local_assignments(&rendered);
    let named = |value: &str| -> Vec<String> {
        assignments
            .iter()
            .filter(|(_, assigned)| assigned == value)
            .map(|(name, _)| name.clone())
            .collect()
    };
    let spilled = named("ecx");
    assert!(
        !named("7").iter().any(|name| spilled.contains(name)),
        "the push of 7 writes the frame local:\n{rendered}"
    );
    assert!(
        global_reads_back(&rendered, 0x404000, "ecx"),
        "the frame local is not read back:\n{rendered}"
    );
}

/// `push esi; push esi; mov dword [g], ecx; push eax; call f; add esp, 8;
/// pop esi; ret`: the second `push esi` is the pad the caller releases
/// with the argument, the caller's own `esi`, which nothing writes on the
/// way to it. The epilogue's `pop esi` writes `esi` later and says nothing
/// about the value pushed; counted, it made the pad `f`'s second argument.
#[test]
fn x86_32_released_area_trims_a_pad_the_epilogue_restores() {
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let esi = reg(0x18, 4);
    let g = x86_32_global(0x404000);
    let ops = [
        x86_32_push(0x401000, esi.clone(), 0x41400),
        x86_32_push(0x401001, esi.clone(), 0x41500),
        x86_32_ops(0x401002, vec![(PcodeOpcode::Copy, Some(g), vec![ecx])]),
        x86_32_push(0x401008, eax, 0x41600),
        x86_32_call(0x401009, 5, Some(0x401100), None),
        x86_32_release_stack(0x40100e, 8),
        x86_32_pop(0x401011, esi),
        x86_32_ret(0x401012),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![(0x401000, ops, vec![])]);
    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let call = call_line(&rendered, "sub_401100");
    assert!(
        !call_arguments(call, "sub_401100").contains(','),
        "the pad is an argument:\n{rendered}"
    );
    assert!(
        !local_assignments(&rendered)
            .iter()
            .any(|(_, value)| value == "esi"),
        "the pad is kept as a store:\n{rendered}"
    );
}

/// The `local_N` names `rendered` reads in a statement, and whether each is
/// ever assigned.
fn locals_read_but_never_assigned(rendered: &str) -> Vec<String> {
    let assigned: Vec<String> = local_assignments(rendered)
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    let mut unassigned = Vec::new();
    for line in rendered.lines().map(str::trim) {
        let read = match line.split_once(" = ") {
            Some((_, value)) => value,
            None if line.contains('(') => line,
            None => continue,
        };
        for (at, _) in read.match_indices("local_") {
            let name: String = read[at..]
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                .collect();
            if !assigned.contains(&name) && !unassigned.contains(&name) {
                unassigned.push(name);
            }
        }
    }
    unassigned
}

/// Past `call g`, whose pop nothing proves: `mov [esp+4], eax; mov ecx,
/// [esp+4]; mov [esp], ecx; call f`. The slot `[esp+4]` is an argument of
/// `f` and is also read back before the call, so its store is kept. The
/// check that finds the read looked only at proven coordinates, found
/// none past `g`, and dropped the store: the load named a slot nothing
/// wrote.
#[test]
fn x86_32_store_read_back_past_an_unknown_pop_stays_a_store() {
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let ops = vec![
        x86_32_call(0x401000, 5, Some(0x401200), None),
        x86_32_store_esp_as_lifted(0x401005, 4, eax),
        x86_32_load_esp_as_lifted(0x401009, ecx.clone(), 4),
        x86_32_store_esp_as_lifted(0x40100d, 0, ecx),
        x86_32_call(0x401010, 5, Some(0x401100), None),
    ];
    let func = x86_32_import_caller(ops);
    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let unassigned = locals_read_but_never_assigned(&rendered);
    assert!(
        unassigned.is_empty(),
        "{unassigned:?} read but never written:\n{rendered}"
    );
}

/// [`x86_32_call_past_a_spill_to_the_frame`] in a function that never lets
/// an address into its frame out: the `mov` spills `ecx` to the frame,
/// where no pointer the function holds points, so the value `push dword
/// [ecx]` read is still `*ecx` at the call and all three declared slots
/// are arguments. Counted as a write of what the push read, the spill cut the
/// call to `f(eax)` (an O2 `memcpy(dst, *src, n)` printed as
/// `memcpy(dst)`).
#[test]
fn x86_32_push_run_reads_past_a_spill_to_a_frame_nothing_points_into() {
    let rendered = x86_32_call_past_a_spill_to_the_frame(false);
    let call = rendered.lines().next().unwrap_or_default();
    assert_eq!(
        call.matches(", ").count(),
        2,
        "the spill cut the arguments:\n{rendered}"
    );
}

/// The same where the function hands an address into its frame out first
/// (`lea edx, [esp+0x30]; mov [g], edx`): `ecx` may point into the frame,
/// the spill may rewrite what `push dword [ecx]` read, and the arguments
/// stop before that push.
#[test]
fn x86_32_push_run_stops_at_a_spill_to_a_frame_a_pointer_may_reach() {
    let rendered = x86_32_call_past_a_spill_to_the_frame(true);
    let call = rendered.lines().next().unwrap_or_default();
    assert_eq!(
        call.matches(", ").count(),
        0,
        "a read the spill may rewrite is an argument:\n{rendered}"
    );
}

/// `push ebx; push dword [esp+0x10]; mov [esp+spill], ecx; push eax; call
/// f`, `f` declared to take three arguments: the line `f` is called on, then
/// the function. The second push reads the slot four bytes above the first
/// push's, and after it `esp` stands eight bytes lower, so the spill writes
/// that slot exactly when `spill` is 0x14.
fn x86_32_call_past_a_frame_read_and_a_spill(spill: i64) -> String {
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let ebx = reg(0xc, 4);
    let esp = reg(0x10, 4);
    let ops = [
        x86_32_push(0x401000, ebx, 0x41500),
        x86_32_ops(
            0x401001,
            vec![
                x86_32_esp_address_as_lifted(uniq(0x7600, 4), 0x10),
                (
                    PcodeOpcode::Load,
                    Some(uniq(0x41600, 4)),
                    vec![cst(3, 4), uniq(0x7600, 4)],
                ),
                (
                    PcodeOpcode::IntSub,
                    Some(esp.clone()),
                    vec![esp.clone(), cst(4, 4)],
                ),
                (
                    PcodeOpcode::Store,
                    None,
                    vec![cst(3, 8), esp, uniq(0x41600, 4)],
                ),
            ],
        ),
        x86_32_store_esp_as_lifted(0x401005, spill, ecx),
        x86_32_push(0x401009, eax, 0x41700),
        x86_32_call(0x40100a, 5, Some(0x401100), None),
        x86_32_ret(0x40100f),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![(0x401000, ops, vec![])]);
    let context = exact_import_context(0x401100, "three_args", 3);
    let rendered = render_x86_32_import_caller(&func, &context);
    format!("{}\n{rendered}", call_line(&rendered, "three_args"))
}

/// [`x86_32_call_past_a_frame_read_and_a_spill`] with the spill four bytes
/// below the slot the push read: the block's own pushes say the two touch
/// different bytes, the value read is still there at the call, and all three
/// declared slots are arguments. Counted as a write of the frame the push
/// read from, the spill cut an O2 call to its first two arguments.
#[test]
fn x86_32_push_run_reads_past_a_spill_to_other_bytes_of_the_frame() {
    let rendered = x86_32_call_past_a_frame_read_and_a_spill(0x10);
    let call = rendered.lines().next().unwrap_or_default();
    assert_eq!(
        call.matches(", ").count(),
        2,
        "a spill below the slot read cut the arguments:\n{rendered}"
    );
}

/// The same with the spill onto the slot the push read: the value at the
/// call is the spilled `ecx`, not the one pushed, and the arguments stop
/// before that push.
#[test]
fn x86_32_push_run_stops_at_a_spill_onto_the_slot_it_read() {
    let rendered = x86_32_call_past_a_frame_read_and_a_spill(0x14);
    let call = rendered.lines().next().unwrap_or_default();
    assert_eq!(
        call.matches(", ").count(),
        0,
        "a read the spill rewrote is an argument:\n{rendered}"
    );
}

/// The same with the callee declared to take two arguments: the declared
/// area reads both slots whatever lies between, and a value read from a
/// global the caller rewrites before the call is not the value the call
/// sees, so the arguments stop before it.
#[test]
fn x86_32_declared_arguments_stop_at_a_global_rewritten_before_the_call() {
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let g = x86_32_global(0x404000);
    let ops = [
        x86_32_push(0x401000, g.clone(), 0x41600),
        x86_32_ops(0x401006, vec![(PcodeOpcode::Copy, Some(g), vec![ecx])]),
        x86_32_push(0x40100c, eax, 0x41700),
        x86_32_call(0x40100d, 5, Some(0x401100), None),
        x86_32_ret(0x401012),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![(0x401000, ops, vec![])]);

    let context = exact_import_context(0x401100, "two_args", 2);
    let rendered = render_x86_32_import_caller(&func, &context);
    let call = call_line(&rendered, "two_args");
    assert!(
        !call.contains("404000"),
        "the call reads the rewritten global:\n{rendered}"
    );
}

/// A function whose second block reserves 16 bytes (`sub esp, 0x10`), spills
/// `ecx` to `[esp+0x20]`, runs `call_ops`, and reads `[esp + reread]` back
/// into a global: a call nothing says the pop of, between a write and a
/// read of one slot. With `epilogue`, the block then returns the way a
/// frame-pointer function does, `mov esp, ebp; pop ebp; ret`; without it,
/// straight to the `ret`.
fn x86_32_spill_across_an_unknown_call(
    call_ops: Vec<Vec<PcodeOp>>,
    reread: i64,
    epilogue: bool,
) -> String {
    let ecx = reg(0x4, 4);
    let edx = reg(0x8, 4);
    let esp = reg(0x10, 4);
    let mut ops = vec![
        x86_32_ops(
            0x401000,
            vec![(
                PcodeOpcode::IntSub,
                Some(esp.clone()),
                vec![esp, cst(0x10, 4)],
            )],
        ),
        x86_32_store_esp_as_lifted(0x40100a, 0x20, ecx),
    ];
    ops.extend(call_ops);
    ops.extend([
        x86_32_load_esp_as_lifted(0x401030, edx.clone(), reread),
        x86_32_store_global(0x401034, 0x404000, edx),
    ]);
    if epilogue {
        let ebp = reg(0x14, 4);
        ops.push(x86_32_set_register(0x40103a, reg(0x10, 4), ebp.clone()));
        ops.push(x86_32_pop(0x40103c, ebp));
    }
    let func = x86_32_import_caller(ops);
    render_x86_32_import_caller(&func, &PreviewTypeContext::default())
}

/// Whether the global the spill is read back into holds `ecx`: the slot
/// read is the slot written, under one name.
fn spill_reads_back_ecx(rendered: &str) -> bool {
    let read = value_stored_to_global(rendered, 0x404000);
    read == "ecx"
        || local_assignments(rendered)
            .iter()
            .any(|(name, value)| *name == read && value == "ecx")
}

/// `push eax; call g; add esp, 4; sub esp, 8; mov edx, [esp+0x28]`: the
/// release right after `g` says `g` popped only its return address, so the
/// walk goes on past it, and after the reservation `[esp+0x28]` is the slot
/// `[esp+0x20]` named before the push. Held at one reading past `g`, as
/// where nothing pins its pop, the block named it eight bytes off. A guard
/// against holding where the caller's own release pins the pop.
#[test]
fn x86_32_slot_keeps_its_name_past_a_release_and_a_push() {
    let eax = reg(0x0, 4);
    let esp = reg(0x10, 4);
    let rendered = x86_32_spill_across_an_unknown_call(
        vec![
            x86_32_push(0x401010, eax, 0x41700),
            x86_32_call(0x401011, 5, Some(0x401200), None),
            x86_32_release_stack(0x401016, 4),
            x86_32_ops(
                0x401019,
                vec![(PcodeOpcode::IntSub, Some(esp.clone()), vec![esp, cst(8, 4)])],
            ),
        ],
        0x28,
        true,
    );
    assert!(
        spill_reads_back_ecx(&rendered),
        "one slot, two names:\n{rendered}"
    );
}

/// `sub esp, 0x10` leaves the stack pointer 16 bytes below the block's
/// start, and the walk names `[esp+0x20]` from there. Past `call g`, whose pop
/// nothing proves, the stack pointer was read as the block's start
/// instead, so the read of the same `[esp+0x20]` named another slot, one
/// nothing wrote. `g` is handed nothing on the stack: whatever its
/// convention, it pops only its return address.
#[test]
fn x86_32_slot_keeps_its_name_across_a_call_whose_pop_is_unknown() {
    let rendered = x86_32_spill_across_an_unknown_call(
        vec![x86_32_call(0x401010, 5, Some(0x401200), None)],
        0x20,
        true,
    );
    assert!(
        spill_reads_back_ecx(&rendered),
        "one slot, two names:\n{rendered}"
    );
}

/// `sub esp, 0x10; mov [esp], 2; call g; mov [esp+4], ecx; mov [esp], eax;
/// call f` with `g`'s pop unknown: `f`'s arguments are staged at the stack
/// pointer the walk assumes past `g`, and the slots they are named from are
/// counted from the same coordinate. Counted from the post-prologue depth
/// instead, every staged slot lay off the call's area and `f` lost them.
#[test]
fn x86_32_arguments_staged_past_a_call_whose_pop_is_unknown_stay_arguments() {
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let esp = reg(0x10, 4);
    let ops = vec![
        x86_32_ops(
            0x401000,
            vec![(
                PcodeOpcode::IntSub,
                Some(esp.clone()),
                vec![esp, cst(0x10, 4)],
            )],
        ),
        x86_32_store_esp_as_lifted(0x401003, 0, cst(2, 4)),
        x86_32_call(0x40100a, 5, Some(0x401200), None),
        x86_32_store_esp_as_lifted(0x40100f, 4, ecx),
        x86_32_store_esp_as_lifted(0x401013, 0, eax),
        x86_32_call(0x401016, 5, Some(0x401100), None),
    ];
    let func = x86_32_import_caller(ops);
    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    // `eax` is `g`'s result.
    let call = call_line(&rendered, "sub_401100");
    assert!(
        call.contains("sub_401100(uVar0, ecx)"),
        "the staged arguments are lost:\n{rendered}"
    );
}

/// The same without the epilogue: the `ret` finds the stack pointer short
/// of the entry, and only `g`'s pop is not proven. Read off the `ret`, `g`
/// popped the whole frame, the saved `ebp` too, and the read past the call
/// named an incoming parameter. No callee pops the stack pointer above the
/// frame pointer: the frame's own slots lie below it.
#[test]
fn x86_32_a_ret_the_frame_pointer_does_not_reach_settles_no_pop() {
    let rendered = x86_32_spill_across_an_unknown_call(
        vec![x86_32_call(0x401010, 5, Some(0x401200), None)],
        0x20,
        false,
    );
    assert!(
        spill_reads_back_ecx(&rendered),
        "one slot, two names:\n{rendered}"
    );
}

/// `push eax; call g; add esp, 4` with `g`'s pop unknown: the caller
/// releases the slot it pushed right after the call, so `g` popped only
/// its return address (a caller-clean call), and `[esp+0x20]` after the
/// release is the slot written before the push.
#[test]
fn x86_32_call_the_caller_releases_after_pops_only_its_return_address() {
    let eax = reg(0x0, 4);
    let rendered = x86_32_spill_across_an_unknown_call(
        vec![
            x86_32_push(0x401010, eax, 0x41700),
            x86_32_call(0x401011, 5, Some(0x401200), None),
            x86_32_release_stack(0x401016, 4),
        ],
        0x20,
        true,
    );
    assert!(
        spill_reads_back_ecx(&rendered),
        "one slot, two names:\n{rendered}"
    );
}

/// `push eax; call g` with `g`'s pop unknown, no release after it, and a
/// frame-pointer epilogue whose `ret` returns at the entry whatever `g`
/// popped: nothing pins the pop. The block holds the stack pointer where it
/// stood before the push, as it was read before the walk, and
/// `[esp+0x20]` on both sides of the call is one slot.
#[test]
fn x86_32_call_the_caller_does_not_release_after_pops_what_was_pushed_for_it() {
    let eax = reg(0x0, 4);
    let rendered = x86_32_spill_across_an_unknown_call(
        vec![
            x86_32_push(0x401010, eax, 0x41700),
            x86_32_call(0x401011, 5, Some(0x401200), None),
        ],
        0x20,
        true,
    );
    assert!(
        spill_reads_back_ecx(&rendered),
        "one slot, two names:\n{rendered}"
    );
}

/// `mov [esp], eax; call g; sub esp, 4` with `g`'s pop unknown: GCC stages
/// the argument in an area it reserved, and after a callee that pops its
/// argument it reserves the slot again. A `sub esp` is no release of the
/// caller's and the frame-pointer epilogue's `ret` pins nothing, so the
/// block holds one reading, and `[esp+0x20]` on both sides of the call is
/// one slot.
#[test]
fn x86_32_reservation_right_after_a_call_is_what_the_callee_popped() {
    let eax = reg(0x0, 4);
    let esp = reg(0x10, 4);
    let rendered = x86_32_spill_across_an_unknown_call(
        vec![
            x86_32_ops(
                0x401010,
                vec![(PcodeOpcode::Store, None, vec![cst(3, 4), esp.clone(), eax])],
            ),
            x86_32_call(0x401013, 5, Some(0x401200), None),
            x86_32_ops(
                0x401018,
                vec![(PcodeOpcode::IntSub, Some(esp.clone()), vec![esp, cst(4, 4)])],
            ),
        ],
        0x20,
        true,
    );
    assert!(
        spill_reads_back_ecx(&rendered),
        "one slot, two names:\n{rendered}"
    );
}

/// The pushes of
/// [`x86_32_pushes_at_an_unproven_stack_pointer_do_not_share_a_name`] one
/// block further on: the block after the disagreeing join has one
/// predecessor, unproven only because that join is. Its pushes have no
/// coordinate either, and do not share a name.
#[test]
fn x86_32_pushes_past_a_disagreeing_join_do_not_share_a_name() {
    let ebx = reg(0xc, 4);
    let ecx = reg(0x4, 4);
    let flag = reg(0x206, 1);
    let entry = x86_32_ops(
        0x401000,
        vec![(PcodeOpcode::CBranch, None, vec![cst(0x401010, 4), flag])],
    );
    let side = x86_32_push(0x401004, cst(9, 4), 0x88900);
    let join = x86_32_set_register(0x401010, ebx.clone(), ecx);
    let body = [
        x86_32_push(0x401020, cst(7, 4), 0x88900),
        x86_32_push(0x401022, ebx.clone(), 0x41600),
        x86_32_load_esp_as_lifted(0x401023, ebx.clone(), 0x30),
        x86_32_push(0x401027, ebx, 0x41600),
        x86_32_call(0x401028, 5, Some(0x401100), None),
        x86_32_release_stack(0x40102d, 0xc),
        x86_32_ret(0x401030),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![
        (0x401000, entry, vec![2, 1]),
        (0x401004, side, vec![2]),
        (0x401010, join, vec![3]),
        (0x401020, body, vec![]),
    ]);

    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let stored = stored_values(&rendered);
    assert!(
        stored.iter().any(|value| value == "7"),
        "the 7 is lost:\n{rendered}"
    );
    assert!(
        stored.iter().any(|value| value == "ecx" || value == "ebx"),
        "the saved ebx is lost:\n{rendered}"
    );
    let mut names = local_assignments(&rendered)
        .into_iter()
        .map(|(name, _)| name)
        .collect::<Vec<_>>();
    names.sort();
    let before = names.len();
    names.dedup();
    assert_eq!(names.len(), before, "one name for two slots:\n{rendered}");
}

/// `push edx; push eax; call f; mov ecx, [esp+4]; add esp, 8` where `f`'s
/// body reads one slot, in a function with no frame pointer: the push of
/// `edx` is the alignment pad the arguments drop. It is then no argument,
/// so its store is not dropped as one: the load after the call reads that
/// slot back.
#[test]
fn x86_32_trailing_pad_the_call_drops_keeps_its_store() {
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let edx = reg(0x8, 4);
    let ops = [
        x86_32_push(0x401000, edx, 0x41600),
        x86_32_push(0x401001, eax, 0x41700),
        x86_32_call(0x401002, 5, Some(0x401100), None),
        x86_32_load_esp_as_lifted(0x401007, ecx.clone(), 4),
        x86_32_release_stack(0x40100b, 8),
        x86_32_store_global(0x40100e, 0x404000, ecx),
        x86_32_ret(0x401014),
    ]
    .into_iter()
    .flatten()
    .collect();
    let func = x86_32_blocks(vec![(0x401000, ops, vec![])]);
    let context = with_callee_stack_frame(PreviewTypeContext::default(), 0x401100, 4, 8);

    let rendered = render_x86_32_import_caller(&func, &context);
    let call = call_line(&rendered, "sub_401100");
    assert!(!call.contains(", "), "the pad is an argument:\n{rendered}");
    let read = value_stored_to_global(&rendered, 0x404000);
    assert!(
        read == "edx"
            || local_assignments(&rendered)
                .iter()
                .any(|(name, value)| *name == read && value == "edx"),
        "the slot read after the call was never written:\n{rendered}"
    );
}

/// `push eax; mov ecx, edx; push ecx; call f` after `eax` is set by `first`
/// and stepped by seventeen `add eax, 1`: the chain the held-at-call walk
/// has to follow from the first push to where `eax` began.
fn x86_32_call_past_a_long_chain(first: Vec<PcodeOp>) -> String {
    let eax = reg(0x0, 4);
    let ecx = reg(0x4, 4);
    let edx = reg(0x8, 4);
    let mut ops = vec![first];
    for step in 0..17u64 {
        ops.push(x86_32_ops(
            0x401004 + 3 * step,
            vec![(
                PcodeOpcode::IntAdd,
                Some(eax.clone()),
                vec![eax.clone(), cst(1, 4)],
            )],
        ));
    }
    ops.extend([
        x86_32_push(0x401040, eax, 0x41600),
        x86_32_set_register(0x401041, ecx.clone(), edx),
        x86_32_push(0x401043, ecx, 0x41700),
        x86_32_call(0x401044, 5, Some(0x401100), None),
        x86_32_ret(0x401049),
    ]);
    let func = x86_32_blocks(vec![(
        0x401000,
        ops.into_iter().flatten().collect(),
        vec![],
    )]);

    render_x86_32_import_caller(&func, &PreviewTypeContext::default())
}

/// [`x86_32_call_past_a_long_chain`] from `lea eax, [esp+0x1c]`: the pushed
/// address is computed from an `esp` that moves before the call, however
/// long the chain that carries it, and is no argument. A walk that gave up
/// part way answered that it read no `esp`.
#[test]
fn x86_32_long_chain_from_a_moved_stack_pointer_is_no_held_argument() {
    let rendered =
        x86_32_call_past_a_long_chain(x86_32_lea_esp_as_lifted(0x401000, reg(0x0, 4), 0x1c));
    let call = call_line(&rendered, "sub_401100");
    assert!(
        !call.contains(", "),
        "an address from a moved esp is an argument:\n{rendered}"
    );
}

/// [`x86_32_call_past_a_long_chain`] from `mov eax, ebx`: no `esp` anywhere
/// in the chain, so both pushes are arguments. A walk that gave up part way
/// and answered that it might read one cut `memcpy(dst, src, n)` to
/// `memcpy(dst)` past a long `imul`/`add` size computation.
#[test]
fn x86_32_long_chain_without_the_stack_pointer_is_a_held_argument() {
    let rendered =
        x86_32_call_past_a_long_chain(x86_32_set_register(0x401000, reg(0x0, 4), reg(0xc, 4)));
    let call = call_line(&rendered, "sub_401100");
    assert!(
        call.contains(", "),
        "a value read from no esp is no argument:\n{rendered}"
    );
}
