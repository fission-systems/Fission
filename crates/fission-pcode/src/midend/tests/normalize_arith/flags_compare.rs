//! Trivial identities, flag/carry/borrow intrinsics and self-compare folding.

use super::super::*;

#[test]
fn flag_intrinsics_zero_fold_to_false() {
    for target in ["__carry", "__scarry", "__sborrow"] {
        let mut stmt = PreHirStmt::Return(
            Some(PreHirExpr::Call {
                origin: None,
                target: target.to_string(),
                args: vec![
                    PreHirExpr::Var("x".to_string()),
                    PreHirExpr::Const(
                        0,
                        NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    ),
                ],
                ty: NirType::Bool,
            }),
            Default::default(),
        );
        normalize_stmt(&mut stmt);
        assert_eq!(print_dir_stmt(&stmt), "return 0;");
    }
}

#[test]
fn carry_intrinsic_constant_canonicalizes_to_unsigned_compare() {
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Call {
            origin: None,
            target: "__carry".to_string(),
            args: vec![
                PreHirExpr::Var("uVar1".to_string()),
                PreHirExpr::Const(
                    4,
                    NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                ),
            ],
            ty: NirType::Bool,
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(print_dir_stmt(&stmt), "return 4294967292 <= uVar1;");
}

#[test]
fn sborrow_compare_canonicalizes_to_signed_less_than() {
    let a = PreHirExpr::Var("a".to_string());
    let b = PreHirExpr::Var("b".to_string());
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs: Box::new(PreHirExpr::Call {
                origin: None,
                target: "__sborrow".to_string(),
                args: vec![a.clone(), b.clone()],
                ty: NirType::Bool,
            }),
            rhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::SLt,
                lhs: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Sub,
                    lhs: Box::new(a.clone()),
                    rhs: Box::new(b.clone()),
                    ty: NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                }),
                rhs: Box::new(PreHirExpr::Const(
                    0,
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                )),
                ty: NirType::Bool,
            }),
            ty: NirType::Bool,
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(print_dir_stmt(&stmt), "return a < b;");
}

#[test]
fn sborrow_compare_canonicalizes_to_signed_less_equal() {
    let a = PreHirExpr::Var("a".to_string());
    let b = PreHirExpr::Var("b".to_string());
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs: Box::new(PreHirExpr::Call {
                origin: None,
                target: "__sborrow".to_string(),
                args: vec![a.clone(), b.clone()],
                ty: NirType::Bool,
            }),
            rhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::SLt,
                lhs: Box::new(PreHirExpr::Const(
                    0,
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                )),
                rhs: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Sub,
                    lhs: Box::new(a.clone()),
                    rhs: Box::new(b.clone()),
                    ty: NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                }),
                ty: NirType::Bool,
            }),
            ty: NirType::Bool,
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(print_dir_stmt(&stmt), "return a <= b;");
}

#[test]
fn carry_intrinsic_with_non_constant_rhs_is_preserved() {
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Call {
            origin: None,
            target: "__carry".to_string(),
            args: vec![
                PreHirExpr::Var("x".to_string()),
                PreHirExpr::Var("y".to_string()),
            ],
            ty: NirType::Bool,
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(print_dir_stmt(&stmt), "return __carry(x, y);");
}

#[test]
fn sborrow_compare_non_matching_shape_is_preserved() {
    let a = PreHirExpr::Var("a".to_string());
    let b = PreHirExpr::Var("b".to_string());
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs: Box::new(PreHirExpr::Call {
                origin: None,
                target: "__sborrow".to_string(),
                args: vec![a.clone(), b.clone()],
                ty: NirType::Bool,
            }),
            rhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::SLt,
                lhs: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(a.clone()),
                    rhs: Box::new(b.clone()),
                    ty: NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                }),
                rhs: Box::new(PreHirExpr::Const(
                    0,
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                )),
                ty: NirType::Bool,
            }),
            ty: NirType::Bool,
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(
        print_dir_stmt(&stmt),
        "return __sborrow(a, b) != (a + b < 0);"
    );
}

#[test]
fn normalize_hir_function_removes_dead_flag_intrinsic_temp() {
    let mut func = PreHirFunction {
        name: "flag_temp_cleanup".to_string(),
        int_param_offsets: Vec::new(),
        params: vec![],
        locals: vec![PreHirBinding {
            name: "xVar1".to_string(),
            ty: NirType::Bool,
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        return_type: NirType::Unknown,
        surface_return_type_name: None,
        body: vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("xVar1".to_string()),
                rhs: PreHirExpr::Call {
                    origin: None,
                    target: "__scarry".to_string(),
                    args: vec![
                        PreHirExpr::Var("eax".to_string()),
                        PreHirExpr::Const(
                            4,
                            NirType::Int {
                                bits: 32,
                                signed: false,
                            },
                        ),
                    ],
                    ty: NirType::Bool,
                },
            },
            PreHirStmt::Return(None, Default::default()),
        ],
        ..Default::default()
    };

    normalize_hir_function(&mut func);

    assert!(func.locals.is_empty());
    assert_eq!(
        func.body,
        vec![PreHirStmt::Return(None, Default::default())]
    );
}

#[test]
fn self_equality_on_integer_like_value_collapses_to_true() {
    let reg = PreHirExpr::Var("reg".to_string());
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs: Box::new(reg.clone()),
            rhs: Box::new(reg),
            ty: NirType::Bool,
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(print_dir_stmt(&stmt), "return 1;");
}

#[test]
fn self_inequality_on_integer_like_value_collapses_to_false() {
    let reg = PreHirExpr::Var("reg".to_string());
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs: Box::new(reg.clone()),
            rhs: Box::new(reg),
            ty: NirType::Bool,
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(print_dir_stmt(&stmt), "return 0;");
}

#[test]
fn logical_and_with_self_equality_tautology_collapses() {
    let reg = PreHirExpr::Var("reg".to_string());
    let mut stmt = PreHirStmt::If {
        origin: Default::default(),
        cond: PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs: Box::new(PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr: Box::new(reg.clone()),
                ty: NirType::Bool,
            }),
            rhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::Eq,
                lhs: Box::new(reg.clone()),
                rhs: Box::new(reg),
                ty: NirType::Bool,
            }),
            ty: NirType::Bool,
        },
        then_body: vec![PreHirStmt::Return(None, Default::default())].into(),
        else_body: vec![].into(),
    };
    normalize_stmt(&mut stmt);
    match stmt {
        PreHirStmt::If { cond, .. } => assert_eq!(
            cond,
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr: Box::new(PreHirExpr::Var("reg".to_string())),
                ty: NirType::Bool,
            }
        ),
        _ => panic!("expected if stmt"),
    }
}

#[test]
fn float_self_equality_is_not_folded() {
    let x = PreHirExpr::Var("fVar1".to_string());
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs: Box::new(PreHirExpr::Cast {
                ty: NirType::Float { bits: 32 },
                expr: Box::new(x.clone()),
            }),
            rhs: Box::new(PreHirExpr::Cast {
                ty: NirType::Float { bits: 32 },
                expr: Box::new(x),
            }),
            ty: NirType::Bool,
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(
        print_dir_stmt(&stmt),
        "return (float)fVar1 == (float)fVar1;"
    );
}

#[test]
fn repeated_integer_bitwise_identity_simplifies() {
    let x = PreHirExpr::Var("eax".to_string());
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs: Box::new(PreHirExpr::Binary {
                op: PreHirBinaryOp::And,
                lhs: Box::new(x.clone()),
                rhs: Box::new(x),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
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
    assert_eq!(print_dir_stmt(&stmt), "return eax == 0;");
}

#[test]
fn normalize_hir_function_inlines_multi_use_temp_within_single_if_condition() {
    let mut func = PreHirFunction {
        name: "inline_condition_temp".to_string(),
        int_param_offsets: Vec::new(),
        params: vec![PreHirBinding {
            name: "eax".to_string(),
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        locals: vec![PreHirBinding {
            name: "uVar1".to_string(),
            ty: NirType::Int {
                bits: 32,
                signed: false,
            },
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        return_type: NirType::Unknown,
        surface_return_type_name: None,
        body: vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("uVar1".to_string()),
                rhs: PreHirExpr::Var("eax".to_string()),
            },
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::LogicalAnd,
                    lhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Ne,
                        lhs: Box::new(PreHirExpr::Var("uVar1".to_string())),
                        rhs: Box::new(PreHirExpr::Const(
                            0,
                            NirType::Int {
                                bits: 32,
                                signed: false,
                            },
                        )),
                        ty: NirType::Bool,
                    }),
                    rhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Eq,
                        lhs: Box::new(PreHirExpr::Var("uVar1".to_string())),
                        rhs: Box::new(PreHirExpr::Var("uVar1".to_string())),
                        ty: NirType::Bool,
                    }),
                    ty: NirType::Bool,
                },
                then_body: vec![PreHirStmt::Return(None, Default::default())].into(),
                else_body: vec![].into(),
            },
        ],
        ..Default::default()
    };

    normalize_hir_function(&mut func);

    assert!(func.locals.is_empty());
    let rendered = print_prehir_function(&func);
    assert!(rendered.contains("if (eax)"), "rendered:\n{}", rendered);
}

#[test]
fn compound_arm_flag_canonicalizes_to_signed_greater_than() {
    let a = PreHirExpr::Var("a".to_string());
    let b = PreHirExpr::Var("b".to_string());
    let sub = PreHirExpr::Binary {
        op: PreHirBinaryOp::Sub,
        lhs: Box::new(a.clone()),
        rhs: Box::new(b.clone()),
        ty: NirType::Int {
            bits: 32,
            signed: true,
        },
    };
    let ne = PreHirExpr::Binary {
        op: PreHirBinaryOp::Ne,
        lhs: Box::new(sub.clone()),
        rhs: Box::new(PreHirExpr::Const(
            0,
            NirType::Int {
                bits: 32,
                signed: true,
            },
        )),
        ty: NirType::Bool,
    };
    let eq = PreHirExpr::Binary {
        op: PreHirBinaryOp::Eq,
        lhs: Box::new(PreHirExpr::Binary {
            op: PreHirBinaryOp::SLt,
            lhs: Box::new(sub.clone()),
            rhs: Box::new(PreHirExpr::Const(
                0,
                NirType::Int {
                    bits: 32,
                    signed: true,
                },
            )),
            ty: NirType::Bool,
        }),
        rhs: Box::new(PreHirExpr::Call {
            origin: None,
            target: "__sborrow".to_string(),
            args: vec![a.clone(), b.clone()],
            ty: NirType::Bool,
        }),
        ty: NirType::Bool,
    };
    let mut stmt = PreHirStmt::Return(
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs: Box::new(ne),
            rhs: Box::new(eq),
            ty: NirType::Bool,
        }),
        Default::default(),
    );
    normalize_stmt(&mut stmt);
    assert_eq!(print_dir_stmt(&stmt), "return b < a;");
}
