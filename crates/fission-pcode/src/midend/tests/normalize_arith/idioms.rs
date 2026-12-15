//! Mod/div idioms, wide recombine, cast and condition canonicalizers, printer parentheses.

use super::super::*;

#[test]
fn preview_prints_direct_srem_as_mod() {
    let result = uniq(0x200, 8);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x2000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::IntSRem,
                    address: 0x2000,
                    output: Some(result.clone()),
                    inputs: vec![reg(0x08, 8), cst(2, 8)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x2001,
                    output: None,
                    inputs: vec![cst(0, 8), result],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code =
        render_mlil_preview(&func, "mod_ll", 0x2000, &preview_options()).expect("preview render");
    assert!(code.contains("return param_1 % 2;"));
}

#[test]
fn signed_mod_idiom_recognition_collapses_to_percent() {
    let base = PreHirExpr::Var("param_1".to_string());
    let expr = PreHirExpr::Binary {
        op: PreHirBinaryOp::Sub,
        lhs: Box::new(base.clone()),
        rhs: Box::new(PreHirExpr::Binary {
            op: PreHirBinaryOp::Shl,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Sar,
                lhs: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(base.clone()),
                    rhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::And,
                        lhs: Box::new(PreHirExpr::Binary {
                            op: PreHirBinaryOp::Shr,
                            lhs: Box::new(base.clone()),
                            rhs: Box::new(PreHirExpr::Const(
                                63,
                                NirType::Int {
                                    bits: 64,
                                    signed: false,
                                },
                            )),
                            ty: NirType::Int {
                                bits: 64,
                                signed: false,
                            },
                        }),
                        rhs: Box::new(PreHirExpr::Const(
                            1,
                            NirType::Int {
                                bits: 64,
                                signed: false,
                            },
                        )),
                        ty: NirType::Int {
                            bits: 64,
                            signed: true,
                        },
                    }),
                    ty: NirType::Int {
                        bits: 64,
                        signed: true,
                    },
                }),
                rhs: Box::new(PreHirExpr::Const(
                    1,
                    NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                )),
                ty: NirType::Int {
                    bits: 64,
                    signed: true,
                },
            }),
            rhs: Box::new(PreHirExpr::Const(
                1,
                NirType::Int {
                    bits: 64,
                    signed: false,
                },
            )),
            ty: NirType::Int {
                bits: 64,
                signed: true,
            },
        }),
        ty: NirType::Int {
            bits: 64,
            signed: true,
        },
    };
    let mut stmt = PreHirStmt::Return(Some(expr), Default::default());
    normalize_stmt(&mut stmt);
    let rendered = print_dir_stmt(&stmt);
    assert_eq!(rendered, "return param_1 % 2;");
}

#[test]
fn signed_mod_idiom_with_invalid_shift_does_not_panic() {
    let base = PreHirExpr::Var("param_1".to_string());
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Sub,
            lhs: Box::new(base.clone()),
            rhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                lhs: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Sar,
                    lhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(base.clone()),
                        rhs: Box::new(PreHirExpr::Binary {
                            op: PreHirBinaryOp::And,
                            lhs: Box::new(PreHirExpr::Binary {
                                op: PreHirBinaryOp::Shr,
                                lhs: Box::new(base.clone()),
                                rhs: Box::new(PreHirExpr::Const(
                                    63,
                                    NirType::Int {
                                        bits: 64,
                                        signed: false,
                                    },
                                )),
                                ty: NirType::Int {
                                    bits: 64,
                                    signed: false,
                                },
                            }),
                            rhs: Box::new(PreHirExpr::Const(
                                0,
                                NirType::Int {
                                    bits: 64,
                                    signed: true,
                                },
                            )),
                            ty: NirType::Int {
                                bits: 64,
                                signed: true,
                            },
                        }),
                        ty: NirType::Int {
                            bits: 64,
                            signed: true,
                        },
                    }),
                    rhs: Box::new(PreHirExpr::Const(
                        -1,
                        NirType::Int {
                            bits: 64,
                            signed: true,
                        },
                    )),
                    ty: NirType::Int {
                        bits: 64,
                        signed: true,
                    },
                }),
                rhs: Box::new(PreHirExpr::Const(
                    -1,
                    NirType::Int {
                        bits: 64,
                        signed: true,
                    },
                )),
                ty: NirType::Int {
                    bits: 64,
                    signed: true,
                },
            }),
            ty: NirType::Int {
                bits: 64,
                signed: true,
            },
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert!(print_dir_stmt(&stmt).contains("<< -1"));
}

#[test]
fn unsigned_mod_mask_recognition_collapses_to_percent() {
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs: Box::new(PreHirExpr::Var("uVar1".to_string())),
            rhs: Box::new(PreHirExpr::Const(
                3,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            )),
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    // `uVar1` carries no type at this level; `%` reads its operand's
    // signedness, so the rewrite states the unsigned view the mask had.
    assert_eq!(print_dir_stmt(&stmt), "return (uint)uVar1 % 4;");
}

#[test]
fn unsigned_div_shift_recognition_collapses_to_div() {
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Shr,
            lhs: Box::new(PreHirExpr::Var("uVar1".to_string())),
            rhs: Box::new(PreHirExpr::Const(
                2,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            )),
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(print_dir_stmt(&stmt), "return (uint)uVar1 / 4;");
}

#[test]
fn arithmetic_identity_removes_div_by_one() {
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Div,
            lhs: Box::new(PreHirExpr::Var("uVar1".to_string())),
            rhs: Box::new(PreHirExpr::Const(
                1,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            )),
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(print_dir_stmt(&stmt), "return uVar1;");
}

#[test]
fn arithmetic_identity_collapses_mod_by_one_to_zero() {
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Mod,
            lhs: Box::new(PreHirExpr::Var("uVar1".to_string())),
            rhs: Box::new(PreHirExpr::Const(
                1,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            )),
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(print_dir_stmt(&stmt), "return 0;");
}

#[test]
fn signed_div_idiom_recognition_collapses_to_slash() {
    let base = PreHirExpr::Var("param_1".to_string());
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Sar,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(base.clone()),
                rhs: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::And,
                    lhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Shr,
                        lhs: Box::new(base.clone()),
                        rhs: Box::new(PreHirExpr::Const(
                            63,
                            NirType::Int {
                                bits: 64,
                                signed: false,
                            },
                        )),
                        ty: NirType::Int {
                            bits: 64,
                            signed: false,
                        },
                    }),
                    rhs: Box::new(PreHirExpr::Const(
                        1,
                        NirType::Int {
                            bits: 64,
                            signed: false,
                        },
                    )),
                    ty: NirType::Int {
                        bits: 64,
                        signed: true,
                    },
                }),
                ty: NirType::Int {
                    bits: 64,
                    signed: true,
                },
            }),
            rhs: Box::new(PreHirExpr::Const(
                1,
                NirType::Int {
                    bits: 64,
                    signed: false,
                },
            )),
            ty: NirType::Int {
                bits: 64,
                signed: true,
            },
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(print_dir_stmt(&stmt), "return param_1 / 2;");
}

#[test]
fn high_part_extract_canonicalizes_to_shift_and_cast() {
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Cast {
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
            expr: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Shr,
                lhs: Box::new(PreHirExpr::Var("wide".to_string())),
                rhs: Box::new(PreHirExpr::Const(
                    32,
                    NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                )),
                ty: NirType::Int {
                    bits: 64,
                    signed: false,
                },
            }),
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(print_dir_stmt(&stmt), "return (uint)(wide >> 32);");
}

#[test]
fn wide_recombine_from_shifted_hi_and_cast_lo_collapses_to_source() {
    let source = PreHirExpr::Var("wide".to_string());
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                lhs: Box::new(PreHirExpr::Cast {
                    ty: NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                    expr: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Shr,
                        lhs: Box::new(source.clone()),
                        rhs: Box::new(PreHirExpr::Const(
                            32,
                            NirType::Int {
                                bits: 64,
                                signed: false,
                            },
                        )),
                        ty: NirType::Int {
                            bits: 64,
                            signed: false,
                        },
                    }),
                }),
                rhs: Box::new(PreHirExpr::Const(
                    32,
                    NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                )),
                ty: NirType::Int {
                    bits: 64,
                    signed: false,
                },
            }),
            rhs: Box::new(PreHirExpr::Cast {
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
                expr: Box::new(source.clone()),
            }),
            ty: NirType::Int {
                bits: 64,
                signed: false,
            },
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(print_dir_stmt(&stmt), "return (unsigned long long)wide;");
}

#[test]
fn wide_recombine_from_shifted_hi_and_masked_lo_collapses_to_source() {
    let source = PreHirExpr::Var("wide".to_string());
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Or,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Shl,
                lhs: Box::new(PreHirExpr::Cast {
                    ty: NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                    expr: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Shr,
                        lhs: Box::new(source.clone()),
                        rhs: Box::new(PreHirExpr::Const(
                            32,
                            NirType::Int {
                                bits: 64,
                                signed: false,
                            },
                        )),
                        ty: NirType::Int {
                            bits: 64,
                            signed: false,
                        },
                    }),
                }),
                rhs: Box::new(PreHirExpr::Const(
                    32,
                    NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                )),
                ty: NirType::Int {
                    bits: 64,
                    signed: false,
                },
            }),
            rhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::And,
                lhs: Box::new(source.clone()),
                rhs: Box::new(PreHirExpr::Const(
                    0xffff_ffff,
                    NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                )),
                ty: NirType::Int {
                    bits: 64,
                    signed: false,
                },
            }),
            ty: NirType::Int {
                bits: 64,
                signed: false,
            },
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(print_dir_stmt(&stmt), "return (unsigned long long)wide;");
}

#[test]
fn cast_canonicalizer_removes_duplicate_same_type_cast() {
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Cast {
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
            expr: Box::new(PreHirExpr::Cast {
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
                expr: Box::new(PreHirExpr::Var("uVar1".to_string())),
            }),
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(print_dir_stmt(&stmt), "return (uint)uVar1;");
}

#[test]
fn cast_canonicalizer_drops_redundant_widen_before_narrow() {
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Cast {
            ty: NirType::Int {
                bits: 64,
                signed: true,
            },
            expr: Box::new(PreHirExpr::Cast {
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
                expr: Box::new(PreHirExpr::Cast {
                    ty: NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                    expr: Box::new(PreHirExpr::Var("var1".to_string())),
                }),
            }),
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(print_dir_stmt(&stmt), "return (long long)(uint)var1;");
}

#[test]
fn cast_canonicalizer_preserves_sign_extension_chain() {
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Cast {
            ty: NirType::Int {
                bits: 64,
                signed: true,
            },
            expr: Box::new(PreHirExpr::Cast {
                ty: NirType::Int {
                    bits: 32,
                    signed: true,
                },
                expr: Box::new(PreHirExpr::Var("iVar1".to_string())),
            }),
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(print_dir_stmt(&stmt), "return (long long)(int)iVar1;");
}

#[test]
fn condition_canonicalizer_turns_nonzero_compare_into_truthy_value() {
    let mut stmt = PreHirStmt::If {
        origin: Default::default(),
        cond: PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs: Box::new(PreHirExpr::Var("flag".to_string())),
            rhs: Box::new(PreHirExpr::Const(
                0,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            )),
            ty: NirType::Bool,
        },
        then_body: vec![PreHirStmt::Return(
            Some(PreHirExpr::Const(
                1,
                NirType::Int {
                    bits: 32,
                    signed: true,
                },
            )),
            Default::default(),
        )]
        .into(),
        else_body: vec![].into(),
    };
    normalize_stmt(&mut stmt);
    match stmt {
        PreHirStmt::If { cond, .. } => assert_eq!(print_prehir_expr(&cond), "flag"),
        _ => panic!("expected if statement"),
    }
}

#[test]
fn printer_uses_precedence_aware_parentheses() {
    let expr = PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalOr,
        lhs: Box::new(PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs: Box::new(PreHirExpr::Var("a".to_string())),
            rhs: Box::new(PreHirExpr::Var("b".to_string())),
            ty: NirType::Bool,
        }),
        rhs: Box::new(PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: Box::new(PreHirExpr::Var("c".to_string())),
            ty: NirType::Bool,
        }),
        ty: NirType::Bool,
    };
    assert_eq!(print_prehir_expr(&expr), "a && b || !c");
}

#[test]
fn printer_preserves_needed_parentheses_for_mul_over_add() {
    let expr = PreHirExpr::Binary {
        op: PreHirBinaryOp::Mul,
        lhs: Box::new(PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::Var("x".to_string())),
            rhs: Box::new(PreHirExpr::Const(
                1,
                NirType::Int {
                    bits: 32,
                    signed: true,
                },
            )),
            ty: NirType::Int {
                bits: 32,
                signed: true,
            },
        }),
        rhs: Box::new(PreHirExpr::Var("y".to_string())),
        ty: NirType::Int {
            bits: 32,
            signed: true,
        },
    };
    assert_eq!(print_prehir_expr(&expr), "(x + 1) * y");
}

#[test]
fn normalize_bool_compare_to_zero() {
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::LogicalAnd,
                lhs: Box::new(PreHirExpr::Var("flag_a".to_string())),
                rhs: Box::new(PreHirExpr::Var("flag_b".to_string())),
                ty: NirType::Bool,
            }),
            rhs: Box::new(PreHirExpr::Const(
                0,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            )),
            ty: NirType::Bool,
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(print_dir_stmt(&stmt), "return flag_a && flag_b;");
}

#[test]
fn normalize_trivial_integer_identities() {
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::Var("param_1".to_string())),
            rhs: Box::new(PreHirExpr::Const(
                0,
                NirType::Int {
                    bits: 32,
                    signed: true,
                },
            )),
            ty: NirType::Int {
                bits: 32,
                signed: true,
            },
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(print_dir_stmt(&stmt), "return param_1;");
}

#[test]
fn normalize_full_mask_and_wrapper() {
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::And,
            lhs: Box::new(PreHirExpr::Cast {
                ty: NirType::Int {
                    bits: 16,
                    signed: false,
                },
                expr: Box::new(PreHirExpr::Var("uVar1".to_string())),
            }),
            rhs: Box::new(PreHirExpr::Const(
                0xffff,
                NirType::Int {
                    bits: 32,
                    signed: false,
                },
            )),
            ty: NirType::Int {
                bits: 16,
                signed: false,
            },
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(print_dir_stmt(&stmt), "return (ushort)uVar1;");
}
