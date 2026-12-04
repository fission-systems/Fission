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
    assert!(call.contains("three_params(0, eax)"), "{rendered}");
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
    assert!(call.contains("three_params(0, eax)"), "{rendered}");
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
/// summary says it takes at most one argument: the cleanup also released a
/// slot of alignment padding, so the call reads one, not `f(local_4, 2)`.
#[test]
fn x86_32_cleanup_sized_arity_is_capped_by_the_callee_summary() {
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
    assert!(call.contains("sub_401100(local_4);"), "{rendered}");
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
fn x86_32_lea_esp(address: u64, dest: Varnode, disp: i64) -> Vec<PcodeOp> {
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
fn x86_32_store_esp(address: u64, disp: i64, value: Varnode) -> Vec<PcodeOp> {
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
        x86_32_store_esp(0x401000, 0x10, cst(1, 4)),
        x86_32_push(0x401008, ebx.clone(), 0x41600),
        x86_32_store_esp(0x401009, 0x14, cst(2, 4)),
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
        x86_32_store_esp(0x400ff0, 0x10, cst(7, 4)),
        x86_32_lea_esp(0x401000, eax.clone(), 0x10),
        x86_32_push(0x401004, ebx.clone(), 0x41600),
        x86_32_lea_esp(0x401005, edx.clone(), 0x14),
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
        x86_32_store_esp(0x401009, 0x10, cst(1, 4)),
        x86_32_push(0x401011, ebx.clone(), 0x41600),
        x86_32_store_esp(0x401012, 0x14, cst(2, 4)),
        x86_32_pop(0x40101a, ebx),
        x86_32_load_esp(0x40101b, edx.clone(), 0x10),
        x86_32_store_global(0x40101f, 0x404000, edx),
    ]);

    let rendered = render_x86_32_import_caller(&func, &PreviewTypeContext::default());
    let read = stored_to_global(&rendered, 0x404000);
    assert!(
        read == "2"
            || (rendered.contains(&format!("{read} = 1;"))
                && rendered.contains(&format!("{read} = 2;"))),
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
        vec![x86_32_store_esp(0x401000, 0x10, ecx)],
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
