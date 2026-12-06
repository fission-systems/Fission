use super::*;
use crate::midend::structuring::cleanup_redundant_labels;
#[test]
fn multi_block_preview_lowers_wrapped_branch_condition_without_failing() {
    let cond_raw = uniq(0x390, 1);
    let cond_wrap = uniq(0x391, 4);
    let func = PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x3900,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::Copy,
                        address: 0x3900,
                        output: Some(cond_raw.clone()),
                        inputs: vec![reg(0x08, 1)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::IntZExt,
                        address: 0x3901,
                        output: Some(cond_wrap.clone()),
                        inputs: vec![cond_raw],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 2,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x3902,
                        output: None,
                        inputs: vec![cst(0x3920, 8), cond_wrap],
                        asm_mnemonic: None,
                    },
                ],
            },
            PcodeBasicBlock {
                index: 1,
                start_address: 0x3910,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x3910,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                }],
            },
            PcodeBasicBlock {
                index: 2,
                start_address: 0x3920,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x3920,
                    output: None,
                    inputs: vec![cst(0, 8), cst(1, 4)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let code = crate::midend::render_mechanical_preview(
        &func,
        "wrapped_branch",
        0x3900,
        &preview_options(),
    )
    .expect("preview render");
    assert!(code.contains("return 0;"));
    assert!(code.contains("return 1;"));
}

#[test]
fn malformed_store_is_skipped_without_preview_failure() {
    let ptr = uniq(0x3a0, 8);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x3a00,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x3a00,
                    output: Some(ptr),
                    inputs: vec![reg(0x28, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Store,
                    address: 0x3a01,
                    output: None,
                    inputs: vec![cst(0, 4), cst(0, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x3a02,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "malformed_store", 0x3a00, &preview_options())
        .expect("preview render");
    assert!(code.contains("return 0;"));
}

#[test]

fn multiequal_with_identical_inputs_does_not_fail_preview() {
    let phi = uniq(0x500, 8);
    let copy = uniq(0x508, 8);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x5000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::MultiEqual,
                    address: 0x5000,
                    output: Some(phi.clone()),
                    inputs: vec![reg(0x08, 8), reg(0x08, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x5001,
                    output: Some(copy.clone()),
                    inputs: vec![phi],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x5002,
                    output: None,
                    inputs: vec![cst(0, 8), copy],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code =
        render_mlil_preview(&func, "phi_fn", 0x5000, &preview_options()).expect("preview render");
    assert!(code.contains("return param_1;"));
}

#[test]
fn piece_and_subpiece_lower_without_preview_failure() {
    let piece = uniq(0x600, 8);
    let sub = uniq(0x608, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x6000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Piece,
                    address: 0x6000,
                    output: Some(piece.clone()),
                    inputs: vec![reg(0x08, 4), reg(0x10, 4)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::SubPiece,
                    address: 0x6001,
                    output: Some(sub.clone()),
                    inputs: vec![piece, cst(4, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x6002,
                    output: None,
                    inputs: vec![cst(0, 8), sub],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code =
        render_mlil_preview(&func, "piece_fn", 0x6000, &preview_options()).expect("preview render");
    assert!(code.contains("return"));
    assert!(!code.contains("goto"));
}

#[test]
fn piece_recombines_matching_subpieces_back_to_source_value() {
    let whole = reg(0x08, 8);
    let hi = uniq(0x610, 4);
    let lo = uniq(0x614, 4);
    let recombined = uniq(0x618, 8);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x6100,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::SubPiece,
                    address: 0x6100,
                    output: Some(hi.clone()),
                    inputs: vec![whole.clone(), cst(4, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::SubPiece,
                    address: 0x6101,
                    output: Some(lo.clone()),
                    inputs: vec![whole.clone(), cst(0, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Piece,
                    address: 0x6102,
                    output: Some(recombined.clone()),
                    inputs: vec![hi, lo],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Return,
                    address: 0x6103,
                    output: None,
                    inputs: vec![cst(0, 8), recombined],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "piece_recombine_fn", 0x6100, &preview_options())
        .expect("preview render");
    assert!(code.contains("return param_1;"));
}

#[test]
fn redundant_adjacent_labels_are_folded_to_canonical_target() {
    let body = vec![
        PreHirStmt::Label("block_1000".to_string()),
        PreHirStmt::Label("block_1004".to_string()),
        PreHirStmt::Goto("block_1000".to_string()),
    ];

    let cleaned = cleanup_redundant_labels(body, None);
    assert_eq!(
        cleaned,
        vec![
            PreHirStmt::Label("block_1004".to_string()),
            PreHirStmt::Goto("block_1004".to_string()),
        ]
    );
}

#[test]
fn normalize_removes_constant_false_and_empty_if_residue() {
    let mut body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr: Box::new(PreHirExpr::Var("reg".to_string())),
                ty: NirType::Bool,
            },
            then_body: Vec::new().into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Const(0, NirType::Bool),
            then_body: vec![PreHirStmt::Goto("block_aa0".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Label("block_keep".to_string()),
    ];

    normalize_function_body(&mut body);

    assert_eq!(body, vec![PreHirStmt::Label("block_keep".to_string())]);
}

#[test]
fn normalize_removes_if_goto_immediate_next_label() {
    let mut body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_join".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Label("block_join".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("reg".to_string())), Default::default()),
    ];

    normalize_function_body(&mut body);

    assert_eq!(
        body,
        vec![
            PreHirStmt::Label("block_join".to_string()),
            PreHirStmt::Return(Some(PreHirExpr::Var("reg".to_string())), Default::default()),
        ]
    );
}

#[test]
fn normalize_rewrites_two_way_branch_with_fallthrough_target_to_one_way_branch() {
    let mut body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_exit".to_string())].into(),
            else_body: vec![PreHirStmt::Goto("block_fallthrough".to_string())].into(),
        },
        PreHirStmt::Label("block_fallthrough".to_string()),
        PreHirStmt::Return(
            Some(PreHirExpr::Const(
                0,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            )),
            Default::default(),
        ),
        PreHirStmt::Label("block_exit".to_string()),
        PreHirStmt::Return(
            Some(PreHirExpr::Const(
                1,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            )),
            Default::default(),
        ),
    ];

    normalize_function_body(&mut body);

    assert_eq!(
        body,
        vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Unary {
                    op: PreHirUnaryOp::Not,
                    expr: Box::new(PreHirExpr::Var("reg".to_string())),
                    ty: NirType::Bool,
                },
                then_body: vec![PreHirStmt::Return(
                    Some(PreHirExpr::Const(
                        0,
                        NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    )),
                    Default::default()
                )]
                .into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Return(
                Some(PreHirExpr::Const(
                    1,
                    NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                )),
                Default::default()
            ),
        ]
    );
}

#[test]
fn normalize_removes_unreferenced_leading_entry_label() {
    let mut body = vec![
        PreHirStmt::Label("block_entry".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("reg".to_string()), Default::default()),
        PreHirStmt::Return(
            Some(PreHirExpr::Const(
                0,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            )),
            Default::default(),
        ),
    ];

    normalize_function_body(&mut body);

    assert_eq!(
        body,
        vec![
            PreHirStmt::Expr(PreHirExpr::Var("reg".to_string()), Default::default()),
            PreHirStmt::Return(
                Some(PreHirExpr::Const(
                    0,
                    NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                )),
                Default::default()
            ),
        ]
    );
}

#[test]
fn normalize_fuses_single_predecessor_boundary_segment_under_negated_if() {
    let mut body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_join".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp_1".to_string()),
            rhs: PreHirExpr::Const(
                1,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            ),
        },
        PreHirStmt::Expr(PreHirExpr::Var("tmp_1".to_string()), Default::default()),
        PreHirStmt::Label("block_join".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("reg".to_string())), Default::default()),
    ];

    normalize_function_body(&mut body);

    assert_eq!(
        body,
        vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Unary {
                    op: PreHirUnaryOp::Not,
                    expr: Box::new(PreHirExpr::Var("reg".to_string())),
                    ty: NirType::Bool,
                },
                then_body: vec![
                    PreHirStmt::Assign {
                        origin: Default::default(),
                        lhs: PreHirLValue::Var("tmp_1".to_string()),
                        rhs: PreHirExpr::Const(
                            1,
                            NirType::Int {
                                bits: 32,
                                signed: false,
                            },
                        ),
                    },
                    PreHirStmt::Expr(PreHirExpr::Var("tmp_1".to_string()), Default::default()),
                ]
                .into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Return(Some(PreHirExpr::Var("reg".to_string())), Default::default()),
        ]
    );
}

#[test]
fn normalize_fuses_boundary_segment_with_nested_if() {
    let mut body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_join".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("pre".to_string()), Default::default()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("flag".to_string()),
            then_body: vec![PreHirStmt::Expr(
                PreHirExpr::Var("body".to_string()),
                Default::default(),
            )]
            .into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Label("block_join".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("reg".to_string())), Default::default()),
    ];

    normalize_function_body(&mut body);

    assert_eq!(
        body,
        vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Unary {
                    op: PreHirUnaryOp::Not,
                    expr: Box::new(PreHirExpr::Var("reg".to_string())),
                    ty: NirType::Bool,
                },
                then_body: vec![
                    PreHirStmt::Expr(PreHirExpr::Var("pre".to_string()), Default::default()),
                    PreHirStmt::If {
                        origin: Default::default(),
                        cond: PreHirExpr::Var("flag".to_string()),
                        then_body: vec![PreHirStmt::Expr(
                            PreHirExpr::Var("body".to_string()),
                            Default::default()
                        )]
                        .into(),
                        else_body: Vec::new().into(),
                    },
                ]
                .into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Return(Some(PreHirExpr::Var("reg".to_string())), Default::default()),
        ]
    );
}

#[test]
fn normalize_promotes_guarded_jump_target_tail() {
    let mut body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("cond_a".to_string()),
            then_body: vec![PreHirStmt::Goto("block_body".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("cond_b".to_string()),
            then_body: vec![PreHirStmt::Goto("block_join".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Label("block_body".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("body".to_string()), Default::default()),
        PreHirStmt::Label("block_join".to_string()),
        PreHirStmt::Return(
            Some(PreHirExpr::Const(
                0,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            )),
            Default::default(),
        ),
    ];

    normalize_function_body(&mut body);

    assert_eq!(
        body,
        vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::LogicalOr,
                    lhs: Box::new(PreHirExpr::Var("cond_a".to_string())),
                    rhs: Box::new(PreHirExpr::Unary {
                        op: PreHirUnaryOp::Not,
                        expr: Box::new(PreHirExpr::Var("cond_b".to_string())),
                        ty: NirType::Bool,
                    }),
                    ty: NirType::Bool,
                },
                then_body: vec![PreHirStmt::Expr(
                    PreHirExpr::Var("body".to_string()),
                    Default::default()
                )]
                .into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Return(
                Some(PreHirExpr::Const(
                    0,
                    NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                )),
                Default::default()
            ),
        ]
    );
}

#[test]
fn subpieces_inline_directly_into_call_arguments() {
    let whole = reg(0x08, 8);
    let hi = uniq(0x620, 4);
    let lo = uniq(0x624, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x6200,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::SubPiece,
                    address: 0x6200,
                    output: Some(hi.clone()),
                    inputs: vec![whole.clone(), cst(4, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::SubPiece,
                    address: 0x6201,
                    output: Some(lo.clone()),
                    inputs: vec![whole, cst(0, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Call,
                    address: 0x6202,
                    output: None,
                    inputs: vec![cst(0x140001000, 8), lo, hi],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 3,
                    opcode: PcodeOpcode::Return,
                    address: 0x6203,
                    output: None,
                    inputs: vec![cst(0, 8), cst(0, 4)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "subpiece_call_fn", 0x6200, &preview_options())
        .expect("preview render");
    assert!(code.contains("sub_140001000"));
    assert!(code.contains("(uint)param_1"));
    assert!(code.contains("(uint)(param_1 >> 32)"));
    assert!(!code.contains("tmp_"));
}

#[test]
fn trap_like_unknown_producer_is_rejected_before_nir_build() {
    let trap_target = uniq(0x6a0, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x6a00,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Unknown,
                    address: 0x6a00,
                    output: Some(trap_target.clone()),
                    inputs: vec![cst(16, 4), cst(3, 4)],
                    asm_mnemonic: Some("INT3".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::CallInd,
                    address: 0x6a01,
                    output: None,
                    inputs: vec![trap_target],
                    asm_mnemonic: Some("INT3".to_string()),
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x6a02,
                    output: None,
                    inputs: vec![cst(0, 4), cst(0, 4)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let err = render_mlil_preview(&func, "trap_callind", 0x6a00, &preview_options_x86())
        .expect_err("unknown pcode must not cross the validation boundary");
    assert!(matches!(
        err,
        MlilPreviewError::UnsupportedPattern("invalid pcode shape")
    ));
}

#[test]
fn non_trap_unknown_producer_is_rejected_before_nir_build() {
    let trap_target = uniq(0x6b0, 4);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x6b00,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Unknown,
                    address: 0x6b00,
                    output: Some(trap_target.clone()),
                    inputs: vec![cst(16, 4), cst(3, 4)],
                    asm_mnemonic: Some("NOP".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::CallInd,
                    address: 0x6b01,
                    output: None,
                    inputs: vec![trap_target],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Return,
                    address: 0x6b02,
                    output: None,
                    inputs: vec![cst(0, 4), cst(0, 4)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let err = render_mlil_preview(&func, "non_trap_callind", 0x6b00, &preview_options_x86())
        .expect_err("unknown pcode must not cross the validation boundary");
    assert!(matches!(
        err,
        MlilPreviewError::UnsupportedPattern("invalid pcode shape")
    ));
}

/// The match-fold driver folds an if/then whose join returns, and the
/// `return` survives the fold.
///
/// Regression: `node_statements` originally emitted only `lower_block_stmts`,
/// so a terminal block's `return` was silently dropped. On the corpus that
/// read as an *improvement* -- the function's goto count went to zero -- while
/// the body had lost its `return r0` and the signature had degraded to
/// `undefined`. A jump-free body is not by itself a correct one.
#[test]
fn match_fold_keeps_the_return_of_a_terminal_block() {
    let cond = uniq(0x700, 1);
    let func = PcodeFunction {
        blocks: vec![
            // 0: if (rcx == 1) goto 2; else fall through to 1
            PcodeBasicBlock {
                index: 0,
                start_address: 0x7000,
                successors: vec![],
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::IntEqual,
                        address: 0x7000,
                        output: Some(cond.clone()),
                        inputs: vec![reg(0x08, 8), cst(1, 8)],
                        asm_mnemonic: None,
                    },
                    PcodeOp {
                        seq_num: 1,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x7001,
                        output: None,
                        inputs: vec![cst(0x7020, 8), cond],
                        asm_mnemonic: None,
                    },
                ],
            },
            // 1: the clause -- rax = 7, then falls into the join
            PcodeBasicBlock {
                index: 1,
                start_address: 0x7010,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x7010,
                    output: Some(reg(0x00, 8)),
                    inputs: vec![cst(7, 8)],
                    asm_mnemonic: None,
                }],
            },
            // 2: the join -- returns.
            PcodeBasicBlock {
                index: 2,
                start_address: 0x7020,
                successors: vec![],
                ops: vec![PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Return,
                    address: 0x7020,
                    output: None,
                    inputs: vec![cst(0, 8)],
                    asm_mnemonic: None,
                }],
            },
        ],
    };

    let options = preview_options();
    let mut builder = PreviewBuilder::new(&func, &options, None);
    let body = fission_midend_structuring::collapse_driver::structure_by_match_fold(&mut builder)
        .expect("match fold")
        .expect("the graph folds to a single node");

    assert!(
        matches!(body.last(), Some(PreHirStmt::Return(_, _))),
        "the terminal block's return must survive the fold, got: {body:#?}"
    );
    assert!(
        !body.iter().any(|s| matches!(s, PreHirStmt::Goto(_))),
        "a committed fold concedes no jumps"
    );
}

/// Trial forks share the builder's scalar SSA and lowered block statements
/// instead of copying them, so the sharing must stay invisible: an edit made
/// through a fork reaches neither the builder it was forked from nor another
/// fork.
#[test]
fn a_fork_edits_its_own_copy_of_shared_lowered_blocks() {
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x6000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::Copy,
                    address: 0x6000,
                    output: Some(reg(0x0, 8)),
                    inputs: vec![cst(7, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x6004,
                    output: None,
                    inputs: vec![cst(0, 8), reg(0x0, 8)],
                    asm_mnemonic: None,
                },
            ],
        }],
    };
    let options = preview_options();
    let mut builder = PreviewBuilder::new(&func, &options, None);
    let block = &func.blocks[0];
    let lowered = builder.lower_block_stmts(block).expect("block lowers");

    let mut fork = builder.clone();
    let mut sibling = builder.clone();
    assert!(
        std::rc::Rc::ptr_eq(&builder.scalar_ssa, &fork.scalar_ssa),
        "a fork shares the scalar SSA"
    );
    assert!(
        std::rc::Rc::ptr_eq(
            &builder.lowered_block_stmts_cache[&0],
            &fork.lowered_block_stmts_cache[&0]
        ),
        "a fork shares a lowered block until it edits it"
    );

    crate::midend::pass::NirFunc::new(&mut fork)
        .lowered_block_stmts_mut(0)
        .push(PreHirStmt::Label("fork_only".to_string()));

    assert_eq!(
        builder.lower_block_stmts(block).expect("cached"),
        lowered,
        "the fork's edit must not reach the builder it came from"
    );
    assert_eq!(
        sibling.lower_block_stmts(block).expect("cached"),
        lowered,
        "nor a sibling fork"
    );
    let edited = fork.lower_block_stmts(block).expect("cached");
    assert_eq!(edited.len(), lowered.len() + 1);
    assert_eq!(
        edited.last(),
        Some(&PreHirStmt::Label("fork_only".to_string()))
    );
}
