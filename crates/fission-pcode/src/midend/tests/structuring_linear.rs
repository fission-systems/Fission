use super::*;
use fission_midend_structuring::{
    canonicalize_region_target_for_exit_for_test, find_shared_tail_entries_for_region_for_test,
    has_linear_body_cache, lower_linear_body, lower_linear_body_for_region_recovery_detailed,
};

#[test]
fn lower_linear_body_breaks_recursive_conditional_cycle() {
    let cond_a = uniq(0x480, 1);
    let cond_b = uniq(0x481, 1);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x4800,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Branch,
                    address: 0x4800,
                    output: None,
                    inputs: vec![cst(0x4810, 8)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x4810,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x4810,
                        output: Some(cond_a.clone()),
                        inputs: vec![reg(0x08, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x4811,
                        output: None,
                        inputs: vec![cst(0x4820, 8), cond_a],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x4820,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x4820,
                        output: Some(cond_b.clone()),
                        inputs: vec![reg(0x09, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x4821,
                        output: None,
                        inputs: vec![cst(0x4840, 8), cond_b],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x4830,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Branch,
                    address: 0x4830,
                    output: None,
                    inputs: vec![cst(0x4840, 8)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 4,
                start_address: 0x4840,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Branch,
                    address: 0x4840,
                    output: None,
                    inputs: vec![cst(0x4810, 8)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 5,
                start_address: 0x4850,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x4850,
                    output: None,
                    inputs: vec![cst(0, 8)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let options = preview_options_x86();
    let mut builder = PreviewBuilder::new(&func, &options, None);
    let lowered = lower_linear_body(&mut builder, 1, LinearExit::Join(5))
        .expect("recursive cycle should not error");
    assert!(lowered.is_none());
}

#[test]
fn lower_linear_body_caches_repeated_requests() {
    let ptr = uniq(0x470, 4);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x4700,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Branch,
                    address: 0x4700,
                    output: None,
                    inputs: vec![cst(0x4720, 4)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x4710,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x4710,
                        output: Some(ptr.clone()),
                        inputs: vec![cst(1, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0x4711,
                        output: None,
                        inputs: vec![cst(0x4720, 4)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x4720,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x4720,
                    output: None,
                    inputs: vec![cst(0, 4), ptr],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let options = preview_options_x86();
    let mut builder = PreviewBuilder::new(&func, &options, None);
    let first = lower_linear_body(&mut builder, 1, LinearExit::Join(2)).expect("first lowering");
    assert!(has_linear_body_cache(&builder, 1, LinearExit::Join(2)));
    let cache_len = builder.structuring.linear_body_cache.len();
    let second = lower_linear_body(&mut builder, 1, LinearExit::Join(2)).expect("second lowering");
    assert_eq!(first, second);
    assert_eq!(builder.structuring.linear_body_cache.len(), cache_len);
}

#[test]
fn lower_linear_body_region_cache_preserves_reject_reason_across_retries() {
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x4f80,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Branch,
                    address: 0x4f80,
                    output: None,
                    inputs: vec![cst(0x4f80, 8)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x4f90,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x4f90,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let mut options = preview_options_x86();
    options.region_linearize_structuring = true;
    let mut builder = PreviewBuilder::new(&func, &options, None);

    let first =
        lower_linear_body_for_region_recovery_detailed(&mut builder, 0, LinearExit::Join(1), None)
            .expect("first detailed lowering should not error");
    let cache_len = builder.structuring.linear_body_cache.len();
    let second =
        lower_linear_body_for_region_recovery_detailed(&mut builder, 0, LinearExit::Join(1), None)
            .expect("second detailed lowering should not error");

    assert!(matches!(
        first,
        LinearBodyLoweringOutcome::Rejected(LinearBodyRejectReason::SuccessorInlineRejected)
    ));
    assert!(matches!(
        second,
        LinearBodyLoweringOutcome::Rejected(LinearBodyRejectReason::SuccessorInlineRejected)
    ));
    assert_eq!(builder.structuring.linear_body_cache.len(), cache_len);
}

#[test]

fn multi_block_preview_absorbs_shared_trivial_forwarding_return_tail() {
    let cond = uniq(0x3a0, 1);
    let ptr = uniq(0x3a1, 8);
    let phi = uniq(0x3a2, 4);
    let retv = uniq(0x3a3, 4);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x3650,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x3650,
                        output: Some(cond.clone()),
                        inputs: vec![reg(0x08, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x3651,
                        output: None,
                        inputs: vec![cst(0x3670, 8), cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x3660,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x3660,
                        output: Some(ptr.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x10, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x3661,
                        output: None,
                        inputs: vec![cst(0, 4), ptr.clone(), cst(1, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Branch,
                        address: 0x3662,
                        output: None,
                        inputs: vec![cst(0x3680, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x3670,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x3670,
                        output: Some(ptr.clone()),
                        inputs: vec![reg(0x28, 8), cst(-0x10, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Store,
                        address: 0x3671,
                        output: None,
                        inputs: vec![cst(0, 4), ptr, cst(2, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Branch,
                        address: 0x3672,
                        output: None,
                        inputs: vec![cst(0x3680, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x3680,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::MultiEqual,
                        address: 0x3680,
                        output: Some(phi.clone()),
                        inputs: vec![cst(0, 4), cst(0, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Copy,
                        address: 0x3681,
                        output: Some(retv.clone()),
                        inputs: vec![phi],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::Branch,
                        address: 0x3682,
                        output: None,
                        inputs: vec![cst(0x3690, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 4,
                start_address: 0x3690,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x3690,
                    output: None,
                    inputs: vec![cst(0, 8), retv],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code = render_mlil_preview(&func, "if_else_tail_fn", 0x3650, &preview_options())
        .expect("preview render");
    println!("CODE IS:\n{}", code);
    let is_ternary = code.contains("local_10 = !param_1 ? 1 : 2;")
        || code.contains("local_10 = param_1 ? 2 : 1;");
    let is_ifelse = (code.contains("if (!param_1) {") && code.contains("local_10 = 1;"))
        || (code.contains("if (param_1) {") && code.contains("local_10 = 2;"));
    assert!(
        is_ternary || is_ifelse,
        "Expected ternary select or canonical if-else. Code:\n{}",
        code
    );
    assert!(!code.contains("goto block_3680;"));
    assert!(!code.contains("goto block_3690;"));
}

#[test]
fn lower_linear_body_lowers_one_arm_forwarding_join_shape() {
    let cond = uniq(0x4a0, 1);
    let side = uniq(0x4a1, 4);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x4a00,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x4a00,
                        output: Some(cond.clone()),
                        inputs: vec![reg(0x08, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x4a01,
                        output: None,
                        inputs: vec![cst(0x4a20, 8), cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x4a10,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x4a10,
                        output: Some(side.clone()),
                        inputs: vec![cst(7, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0x4a11,
                        output: None,
                        inputs: vec![cst(0x4a40, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x4a20,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Branch,
                    address: 0x4a20,
                    output: None,
                    inputs: vec![cst(0x4a30, 8)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x4a30,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Branch,
                    address: 0x4a30,
                    output: None,
                    inputs: vec![cst(0x4a40, 8)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 4,
                start_address: 0x4a40,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x4a40,
                    output: None,
                    inputs: vec![cst(0, 8), side.clone()],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 5,
                start_address: 0x4a50,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntAdd,
                        address: 0x4a50,
                        output: Some(side),
                        inputs: vec![cst(1, 4), cst(2, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0x4a51,
                        output: None,
                        inputs: vec![cst(0x4a30, 8)],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };

    let options = preview_options_x86();
    let mut builder = PreviewBuilder::new(&func, &options, None);
    let lowered = lower_linear_body(&mut builder, 0, LinearExit::Join(4))
        .expect("detailed lowering should not error");
    assert!(lowered.is_some());
}

#[test]
fn lower_linear_body_lowers_trampoline_tail_shape() {
    let cond = uniq(0x4b0, 1);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x4b00,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x4b00,
                        output: Some(cond.clone()),
                        inputs: vec![reg(0x08, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x4b01,
                        output: None,
                        inputs: vec![cst(0x4b20, 8), cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x4b10,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Branch,
                    address: 0x4b10,
                    output: None,
                    inputs: vec![cst(0x4b30, 8)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x4b20,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Branch,
                    address: 0x4b20,
                    output: None,
                    inputs: vec![cst(0x4b30, 8)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 3,
                start_address: 0x4b30,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Branch,
                    address: 0x4b30,
                    output: None,
                    inputs: vec![cst(0x4b40, 8)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 4,
                start_address: 0x4b40,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x4b40,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let options = preview_options_x86();
    let mut builder = PreviewBuilder::new(&func, &options, None);
    let lowered = lower_linear_body(&mut builder, 0, LinearExit::Join(4))
        .expect("detailed lowering should not error");
    assert!(lowered.is_some());
}

/// A block whose unconditional jump leaves the function (a tail jump to an
/// address no block of this function starts at) has no CFG successor. The
/// surface printed for that jump must end the path: the next block in address
/// order is not a successor, so its statements must not run after it.
///
/// Shape: `if (c) goto L2; *g1 = 11; jmp <outside>; L2: *g2 = 22; ret`.
#[test]
fn unresolved_tail_jump_does_not_fall_into_next_block() {
    let cond = uniq(0x480, 1);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x6000,
                successors: vec![2, 1],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x6000,
                        output: Some(cond.clone()),
                        inputs: vec![reg(0x00, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x6002,
                        output: None,
                        inputs: vec![cst(0x6020, 4), cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x6010,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Store,
                        address: 0x6010,
                        output: None,
                        inputs: vec![cst(0, 4), cst(0x402100, 4), cst(11, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Branch,
                        address: 0x6016,
                        output: None,
                        inputs: vec![cst(0x7000, 4)],
                        asm_mnemonic: Some("JMP 0x7000".to_string()),
                    },
                ],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x6020,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Store,
                        address: 0x6020,
                        output: None,
                        inputs: vec![cst(0, 4), cst(0x402104, 4), cst(22, 4)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::Return,
                        address: 0x6026,
                        output: None,
                        inputs: vec![cst(0, 4)],
                        asm_mnemonic: None,
                    },
                ],
            },
        ],
    };

    // The layout walk prints blocks in address order and lets one run into
    // the next unless its last statement ends the path, so it is the walk
    // that shows the defect.
    let mut options = preview_options_x86();
    options.force_linear_structuring = true;
    let code = render_mechanical_preview(&func, "tail_jump_exit", 0x6000, &options)
        .expect("preview render");
    let lines: Vec<&str> = code.lines().map(str::trim).collect();
    let jump_line = lines
        .iter()
        .position(|line| {
            line.starts_with("__fission_branchind(")
                || line.starts_with("return __fission_branchind(")
        })
        .unwrap_or_else(|| panic!("the tail jump surface must be printed:\n{code}"));
    let ends_path = lines[jump_line].starts_with("return ")
        || lines[jump_line + 1..]
            .iter()
            .find(|line| !line.is_empty())
            .is_some_and(|line| line.starts_with("return"));
    assert!(
        ends_path,
        "the tail jump has no successor, so nothing may run after it:\n{code}"
    );
    assert_eq!(
        code.matches("= 22;").count(),
        1,
        "the jump target's neighbour must keep its single owner:\n{code}"
    );
}
