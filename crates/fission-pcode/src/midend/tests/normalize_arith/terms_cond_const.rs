//! Term collection, float sign/NaN simplification and conditional-const folding.

use super::super::*;

#[test]
fn normalize_nested_adds_subs_simplifies_constants() {
    use crate::midend::normalize::arith::simplify_nested_adds_subs;

    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };

    // Case 1: (a + 10) + 20 => a + 30
    let expr1 = PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(PreHirExpr::Var("a".to_string())),
            rhs: Box::new(PreHirExpr::Const(10, u32_ty.clone())),
            ty: u32_ty.clone(),
        }),
        rhs: Box::new(PreHirExpr::Const(20, u32_ty.clone())),
        ty: u32_ty.clone(),
    };
    let res1 = simplify_nested_adds_subs(&expr1).unwrap();
    if let PreHirExpr::Binary { op, lhs, rhs, .. } = res1 {
        assert_eq!(op, PreHirBinaryOp::Add);
        assert_eq!(lhs.as_ref(), &PreHirExpr::Var("a".to_string()));
        assert!(matches!(rhs.as_ref(), PreHirExpr::Const(30, _)));
    } else {
        panic!("expected add, got {:?}", res1);
    }

    // Case 2: (a - 10) + 30 => a + 20
    let expr2 = PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(PreHirExpr::Binary {
            op: PreHirBinaryOp::Sub,
            lhs: Box::new(PreHirExpr::Var("a".to_string())),
            rhs: Box::new(PreHirExpr::Const(10, u32_ty.clone())),
            ty: u32_ty.clone(),
        }),
        rhs: Box::new(PreHirExpr::Const(30, u32_ty.clone())),
        ty: u32_ty.clone(),
    };
    let res2 = simplify_nested_adds_subs(&expr2).unwrap();
    if let PreHirExpr::Binary { op, lhs, rhs, .. } = res2 {
        assert_eq!(op, PreHirBinaryOp::Add);
        assert_eq!(lhs.as_ref(), &PreHirExpr::Var("a".to_string()));
        assert!(matches!(rhs.as_ref(), PreHirExpr::Const(20, _)));
    } else {
        panic!("expected add, got {:?}", res2);
    }
}

#[test]
fn normalize_collect_mul_terms_simplifies_constants() {
    use crate::midend::normalize::arith::simplify_collect_mul_terms;

    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };

    // Case 1: (a * 5) + (a * 2) => a * 7
    let expr1 = PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(PreHirExpr::Binary {
            op: PreHirBinaryOp::Mul,
            lhs: Box::new(PreHirExpr::Var("a".to_string())),
            rhs: Box::new(PreHirExpr::Const(5, u32_ty.clone())),
            ty: u32_ty.clone(),
        }),
        rhs: Box::new(PreHirExpr::Binary {
            op: PreHirBinaryOp::Mul,
            lhs: Box::new(PreHirExpr::Var("a".to_string())),
            rhs: Box::new(PreHirExpr::Const(2, u32_ty.clone())),
            ty: u32_ty.clone(),
        }),
        ty: u32_ty.clone(),
    };
    let res1 = simplify_collect_mul_terms(&expr1).unwrap();
    if let PreHirExpr::Binary { op, lhs, rhs, .. } = res1 {
        assert_eq!(op, PreHirBinaryOp::Mul);
        assert_eq!(lhs.as_ref(), &PreHirExpr::Var("a".to_string()));
        assert!(matches!(rhs.as_ref(), PreHirExpr::Const(7, _)));
    } else {
        panic!("expected mul, got {:?}", res1);
    }

    // Case 2: (a * 5) - a => a * 4
    let expr2 = PreHirExpr::Binary {
        op: PreHirBinaryOp::Sub,
        lhs: Box::new(PreHirExpr::Binary {
            op: PreHirBinaryOp::Mul,
            lhs: Box::new(PreHirExpr::Var("a".to_string())),
            rhs: Box::new(PreHirExpr::Const(5, u32_ty.clone())),
            ty: u32_ty.clone(),
        }),
        rhs: Box::new(PreHirExpr::Var("a".to_string())),
        ty: u32_ty.clone(),
    };
    let res2 = simplify_collect_mul_terms(&expr2).unwrap();
    if let PreHirExpr::Binary { op, lhs, rhs, .. } = res2 {
        assert_eq!(op, PreHirBinaryOp::Mul);
        assert_eq!(lhs.as_ref(), &PreHirExpr::Var("a".to_string()));
        assert!(matches!(rhs.as_ref(), PreHirExpr::Const(4, _)));
    } else {
        panic!("expected mul, got {:?}", res2);
    }
}

#[test]
fn normalize_float_sign_simplifies_manipulations() {
    use crate::midend::normalize::arith::apply_float_sign_pass;

    let f32_ty = NirType::Float { bits: 32 };
    let f64_ty = NirType::Float { bits: 64 };
    let i32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let i64_ty = NirType::Int {
        bits: 64,
        signed: false,
    };

    let mut func = PreHirFunction {
        name: "test_float_sign".to_string(),
        int_param_offsets: Vec::new(),
        params: vec![],
        locals: vec![
            PreHirBinding {
                name: "f32_var".to_string(),
                ty: f32_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "f64_var".to_string(),
                ty: f64_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "res1".to_string(),
                ty: f32_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "res2".to_string(),
                ty: f32_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "res3".to_string(),
                ty: f64_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "res4".to_string(),
                ty: f64_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
        ],
        body: vec![
            // res1 = (f32_var & 0x7fffffff)
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("res1".to_string()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::And,
                    lhs: Box::new(PreHirExpr::Var("f32_var".to_string())),
                    rhs: Box::new(PreHirExpr::Const(0x7fffffff, i32_ty.clone())),
                    ty: i32_ty.clone(),
                },
            },
            // res2 = (f32_var ^ 0x80000000)
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("res2".to_string()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Xor,
                    lhs: Box::new(PreHirExpr::Var("f32_var".to_string())),
                    rhs: Box::new(PreHirExpr::Const(0x80000000, i32_ty.clone())),
                    ty: i32_ty.clone(),
                },
            },
            // res3 = (f64_var & 0x7fffffffffffffff)
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("res3".to_string()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::And,
                    lhs: Box::new(PreHirExpr::Var("f64_var".to_string())),
                    rhs: Box::new(PreHirExpr::Const(0x7fffffffffffffff, i64_ty.clone())),
                    ty: i64_ty.clone(),
                },
            },
            // res4 = (f64_var ^ 0x8000000000000000)
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("res4".to_string()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Xor,
                    lhs: Box::new(PreHirExpr::Var("f64_var".to_string())),
                    rhs: Box::new(PreHirExpr::Const(i64::MIN, i64_ty.clone())),
                    ty: i64_ty.clone(),
                },
            },
        ],
        ..Default::default()
    };

    assert!(apply_float_sign_pass(&mut func));

    // Verify first simplification: res1 = fabsf(f32_var)
    let PreHirStmt::Assign { rhs: rhs1, .. } = &func.body[0] else {
        panic!();
    };
    if let PreHirExpr::Call {
        target, args, ty, ..
    } = rhs1
    {
        assert_eq!(target, "fabsf");
        assert_eq!(args.len(), 1);
        assert_eq!(args[0], PreHirExpr::Var("f32_var".to_string()));
        assert_eq!(ty, &f32_ty);
    } else {
        panic!("expected call, got {:?}", rhs1);
    }

    // Verify second simplification: res2 = -f32_var
    let PreHirStmt::Assign { rhs: rhs2, .. } = &func.body[1] else {
        panic!();
    };
    if let PreHirExpr::Unary { op, expr, ty } = rhs2 {
        assert_eq!(*op, PreHirUnaryOp::Neg);
        assert_eq!(expr.as_ref(), &PreHirExpr::Var("f32_var".to_string()));
        assert_eq!(ty, &f32_ty);
    } else {
        panic!("expected unary, got {:?}", rhs2);
    }

    // Verify third simplification: res3 = fabs(f64_var)
    let PreHirStmt::Assign { rhs: rhs3, .. } = &func.body[2] else {
        panic!();
    };
    if let PreHirExpr::Call {
        target, args, ty, ..
    } = rhs3
    {
        assert_eq!(target, "fabs");
        assert_eq!(args.len(), 1);
        assert_eq!(args[0], PreHirExpr::Var("f64_var".to_string()));
        assert_eq!(ty, &f64_ty);
    } else {
        panic!("expected call, got {:?}", rhs3);
    }

    // Verify fourth simplification: res4 = -f64_var
    let PreHirStmt::Assign { rhs: rhs4, .. } = &func.body[3] else {
        panic!();
    };
    if let PreHirExpr::Unary { op, expr, ty } = rhs4 {
        assert_eq!(*op, PreHirUnaryOp::Neg);
        assert_eq!(expr.as_ref(), &PreHirExpr::Var("f64_var".to_string()));
        assert_eq!(ty, &f64_ty);
    } else {
        panic!("expected unary, got {:?}", rhs4);
    }
}

#[test]
fn normalize_ignore_nan_simplifies_comparisons() {
    use crate::midend::normalize::arith::apply_ignore_nan_pass;

    let f32_ty = NirType::Float { bits: 32 };
    let f64_ty = NirType::Float { bits: 64 };
    let bool_ty = NirType::Bool;

    let mut func = PreHirFunction {
        name: "test_ignore_nan".to_string(),
        int_param_offsets: Vec::new(),
        params: vec![],
        locals: vec![
            PreHirBinding {
                name: "f32_var".to_string(),
                ty: f32_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "f64_var".to_string(),
                ty: f64_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "res1".to_string(),
                ty: bool_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "res2".to_string(),
                ty: bool_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "res3".to_string(),
                ty: bool_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
        ],
        body: vec![
            // res1 = !__isnan(f32_var) && (f32_var < 5.0f)
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("res1".to_string()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::LogicalAnd,
                    lhs: Box::new(PreHirExpr::Unary {
                        op: PreHirUnaryOp::Not,
                        expr: Box::new(PreHirExpr::Call {
                            origin: None,
                            target: "__isnan".to_string(),
                            args: vec![PreHirExpr::Var("f32_var".to_string())],
                            ty: bool_ty.clone(),
                        }),
                        ty: bool_ty.clone(),
                    }),
                    rhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Lt,
                        lhs: Box::new(PreHirExpr::Var("f32_var".to_string())),
                        rhs: Box::new(PreHirExpr::Const(5, f32_ty.clone())),
                        ty: bool_ty.clone(),
                    }),
                    ty: bool_ty.clone(),
                },
            },
            // res2 = __isnan(f32_var) || (f32_var != 5.0f)
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("res2".to_string()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::LogicalOr,
                    lhs: Box::new(PreHirExpr::Call {
                        origin: None,
                        target: "__isnan".to_string(),
                        args: vec![PreHirExpr::Var("f32_var".to_string())],
                        ty: bool_ty.clone(),
                    }),
                    rhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Ne,
                        lhs: Box::new(PreHirExpr::Var("f32_var".to_string())),
                        rhs: Box::new(PreHirExpr::Const(5, f32_ty.clone())),
                        ty: bool_ty.clone(),
                    }),
                    ty: bool_ty.clone(),
                },
            },
            // res3 = !__isnan(f32_var) && !__isnan(f64_var) && (f32_var < f64_var)
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("res3".to_string()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::LogicalAnd,
                    lhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::LogicalAnd,
                        lhs: Box::new(PreHirExpr::Unary {
                            op: PreHirUnaryOp::Not,
                            expr: Box::new(PreHirExpr::Call {
                                origin: None,
                                target: "__isnan".to_string(),
                                args: vec![PreHirExpr::Var("f32_var".to_string())],
                                ty: bool_ty.clone(),
                            }),
                            ty: bool_ty.clone(),
                        }),
                        rhs: Box::new(PreHirExpr::Unary {
                            op: PreHirUnaryOp::Not,
                            expr: Box::new(PreHirExpr::Call {
                                origin: None,
                                target: "__isnan".to_string(),
                                args: vec![PreHirExpr::Var("f64_var".to_string())],
                                ty: bool_ty.clone(),
                            }),
                            ty: bool_ty.clone(),
                        }),
                        ty: bool_ty.clone(),
                    }),
                    rhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Lt,
                        lhs: Box::new(PreHirExpr::Var("f32_var".to_string())),
                        rhs: Box::new(PreHirExpr::Var("f64_var".to_string())),
                        ty: bool_ty.clone(),
                    }),
                    ty: bool_ty.clone(),
                },
            },
        ],
        ..Default::default()
    };

    assert!(apply_ignore_nan_pass(&mut func));

    // Verify first simplification: res1 = (f32_var < 5.0f)
    let PreHirStmt::Assign { rhs: rhs1, .. } = &func.body[0] else {
        panic!();
    };
    if let PreHirExpr::Binary { op, lhs, rhs, ty } = rhs1 {
        assert_eq!(*op, PreHirBinaryOp::Lt);
        assert_eq!(lhs.as_ref(), &PreHirExpr::Var("f32_var".to_string()));
        assert_eq!(rhs.as_ref(), &PreHirExpr::Const(5, f32_ty.clone()));
        assert_eq!(ty, &bool_ty);
    } else {
        panic!("expected binary op, got {:?}", rhs1);
    }

    // Verify second simplification: res2 = (f32_var != 5.0f)
    let PreHirStmt::Assign { rhs: rhs2, .. } = &func.body[1] else {
        panic!();
    };
    if let PreHirExpr::Binary { op, lhs, rhs, ty } = rhs2 {
        assert_eq!(*op, PreHirBinaryOp::Ne);
        assert_eq!(lhs.as_ref(), &PreHirExpr::Var("f32_var".to_string()));
        assert_eq!(rhs.as_ref(), &PreHirExpr::Const(5, f32_ty.clone()));
        assert_eq!(ty, &bool_ty);
    } else {
        panic!("expected binary op, got {:?}", rhs2);
    }

    // Verify third simplification: res3 = (f32_var < f64_var)
    let PreHirStmt::Assign { rhs: rhs3, .. } = &func.body[2] else {
        panic!();
    };
    if let PreHirExpr::Binary { op, lhs, rhs, ty } = rhs3 {
        assert_eq!(*op, PreHirBinaryOp::Lt);
        assert_eq!(lhs.as_ref(), &PreHirExpr::Var("f32_var".to_string()));
        assert_eq!(rhs.as_ref(), &PreHirExpr::Var("f64_var".to_string()));
        assert_eq!(ty, &bool_ty);
    } else {
        panic!("expected binary op, got {:?}", rhs3);
    }
}

// ── Relational branch implication (conditional_const range tracking) ─────────

fn cond_const_test_func(body: Vec<PreHirStmt>) -> PreHirFunction {
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    PreHirFunction {
        name: "test_range_cond".to_string(),
        int_param_offsets: Vec::new(),
        params: vec![],
        locals: vec![
            PreHirBinding {
                name: "x".to_string(),
                ty: i32_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "y".to_string(),
                ty: i32_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
        ],
        body,
        is_64bit: false,
        ..Default::default()
    }
}

fn cmp_x(op: PreHirBinaryOp, val: i64) -> PreHirExpr {
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    PreHirExpr::Binary {
        op,
        lhs: Box::new(PreHirExpr::Var("x".to_string())),
        rhs: Box::new(PreHirExpr::Const(val, i32_ty)),
        ty: NirType::Bool,
    }
}

fn assign_y(val: i64) -> PreHirStmt {
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var("y".to_string()),
        rhs: PreHirExpr::Const(val, i32_ty),
    }
}

#[test]
fn normalize_conditional_const_folds_implied_true_nested_cond() {
    use crate::midend::normalize::global_opt::apply_conditional_const_pass;

    // if (x > 0) { if (x >= 0) y=1 else y=2 }  →  inner cond decided true
    let mut func = cond_const_test_func(vec![PreHirStmt::If {
        origin: Default::default(),
        cond: cmp_x(PreHirBinaryOp::SGt, 0),
        then_body: vec![PreHirStmt::If {
            origin: Default::default(),
            cond: cmp_x(PreHirBinaryOp::SGe, 0),
            then_body: vec![assign_y(1)].into(),
            else_body: vec![assign_y(2)].into(),
        }]
        .into(),
        else_body: vec![].into(),
    }]);

    assert!(apply_conditional_const_pass(&mut func));
    let PreHirStmt::If { then_body, .. } = &func.body[0] else {
        panic!("expected outer if");
    };
    let PreHirStmt::If { cond, .. } = &then_body[0] else {
        panic!("expected inner if");
    };
    assert!(
        matches!(cond, PreHirExpr::Const(1, _)),
        "inner cond should fold to true, got {cond:?}"
    );
}

#[test]
fn normalize_conditional_const_folds_implied_false_nested_cond() {
    use crate::midend::normalize::global_opt::apply_conditional_const_pass;

    // if (x > 0) { if (x < 0) y=1 else y=2 }  →  inner cond decided false
    let mut func = cond_const_test_func(vec![PreHirStmt::If {
        origin: Default::default(),
        cond: cmp_x(PreHirBinaryOp::SGt, 0),
        then_body: vec![PreHirStmt::If {
            origin: Default::default(),
            cond: cmp_x(PreHirBinaryOp::SLt, 0),
            then_body: vec![assign_y(1)].into(),
            else_body: vec![assign_y(2)].into(),
        }]
        .into(),
        else_body: vec![].into(),
    }]);

    assert!(apply_conditional_const_pass(&mut func));
    let PreHirStmt::If { then_body, .. } = &func.body[0] else {
        panic!("expected outer if");
    };
    let PreHirStmt::If { cond, .. } = &then_body[0] else {
        panic!("expected inner if");
    };
    assert!(
        matches!(cond, PreHirExpr::Const(0, _)),
        "inner cond should fold to false, got {cond:?}"
    );
}

#[test]
fn normalize_conditional_const_keeps_undecidable_else_branch_cond() {
    use crate::midend::normalize::global_opt::apply_conditional_const_pass;

    // else of (x > 0) implies x <= 0; (x >= 0) still undecidable (x may be 0)
    let mut func = cond_const_test_func(vec![PreHirStmt::If {
        origin: Default::default(),
        cond: cmp_x(PreHirBinaryOp::SGt, 0),
        then_body: vec![].into(),
        else_body: vec![PreHirStmt::If {
            origin: Default::default(),
            cond: cmp_x(PreHirBinaryOp::SGe, 0),
            then_body: vec![assign_y(1)].into(),
            else_body: vec![assign_y(2)].into(),
        }]
        .into(),
    }]);

    apply_conditional_const_pass(&mut func);
    let PreHirStmt::If { else_body, .. } = &func.body[0] else {
        panic!("expected outer if");
    };
    let PreHirStmt::If { cond, .. } = &else_body[0] else {
        panic!("expected inner if");
    };
    assert!(
        matches!(cond, PreHirExpr::Binary { .. }),
        "undecidable cond must stay, got {cond:?}"
    );
}

#[test]
fn normalize_conditional_const_write_invalidates_range() {
    use crate::midend::normalize::global_opt::apply_conditional_const_pass;

    // if (x > 0) { x = call(); if (x >= 0) … }  →  no fold after the write
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let mut func = cond_const_test_func(vec![PreHirStmt::If {
        origin: Default::default(),
        cond: cmp_x(PreHirBinaryOp::SGt, 0),
        then_body: vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("x".to_string()),
                rhs: PreHirExpr::Call {
                    origin: None,
                    target: "ext".to_string(),
                    args: vec![],
                    ty: i32_ty,
                },
            },
            PreHirStmt::If {
                origin: Default::default(),
                cond: cmp_x(PreHirBinaryOp::SGe, 0),
                then_body: vec![assign_y(1)].into(),
                else_body: vec![assign_y(2)].into(),
            },
        ]
        .into(),
        else_body: vec![].into(),
    }]);

    apply_conditional_const_pass(&mut func);
    let PreHirStmt::If { then_body, .. } = &func.body[0] else {
        panic!("expected outer if");
    };
    let PreHirStmt::If { cond, .. } = &then_body[1] else {
        panic!("expected inner if");
    };
    assert!(
        matches!(cond, PreHirExpr::Binary { .. }),
        "cond after clobbering write must stay, got {cond:?}"
    );
}

#[test]
fn normalize_conditional_const_label_in_dead_arm_blocks_fold() {
    use crate::midend::normalize::global_opt::apply_conditional_const_pass;

    // Dead else arm holds a jump target label → fold must be skipped.
    let mut func = cond_const_test_func(vec![PreHirStmt::If {
        origin: Default::default(),
        cond: cmp_x(PreHirBinaryOp::SGt, 0),
        then_body: vec![PreHirStmt::If {
            origin: Default::default(),
            cond: cmp_x(PreHirBinaryOp::SGe, 0),
            then_body: vec![assign_y(1)].into(),
            else_body: vec![PreHirStmt::Label("join_1".to_string()), assign_y(2)].into(),
        }]
        .into(),
        else_body: vec![].into(),
    }]);

    apply_conditional_const_pass(&mut func);
    let PreHirStmt::If { then_body, .. } = &func.body[0] else {
        panic!("expected outer if");
    };
    let PreHirStmt::If { cond, .. } = &then_body[0] else {
        panic!("expected inner if");
    };
    assert!(
        matches!(cond, PreHirExpr::Binary { .. }),
        "label-bearing dead arm must block the fold, got {cond:?}"
    );
}

#[test]
fn normalize_conditional_const_branch_write_invalidates_eq_env_after_join() {
    use crate::midend::normalize::global_opt::apply_conditional_const_pass;

    // if (x == 5) { if (y != 0) { x = 1; }  y = x; }  →  y must NOT become 5
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let mut func = cond_const_test_func(vec![PreHirStmt::If {
        origin: Default::default(),
        cond: cmp_x(PreHirBinaryOp::Eq, 5),
        then_body: vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Ne,
                    lhs: Box::new(PreHirExpr::Var("y".to_string())),
                    rhs: Box::new(PreHirExpr::Const(0, i32_ty.clone())),
                    ty: NirType::Bool,
                },
                then_body: vec![PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("x".to_string()),
                    rhs: PreHirExpr::Const(1, i32_ty),
                }]
                .into(),
                else_body: vec![].into(),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("y".to_string()),
                rhs: PreHirExpr::Var("x".to_string()),
            },
        ]
        .into(),
        else_body: vec![].into(),
    }]);

    apply_conditional_const_pass(&mut func);
    let PreHirStmt::If { then_body, .. } = &func.body[0] else {
        panic!("expected outer if");
    };
    let PreHirStmt::Assign { rhs, .. } = &then_body[1] else {
        panic!("expected join assign");
    };
    assert!(
        matches!(rhs, PreHirExpr::Var(name) if name == "x"),
        "stale eq binding must not survive a branch write, got {rhs:?}"
    );
}

/// `addsd xmm0, xmm0` doubles a `double`. Expression normalization rewrote
/// every `x + x` into `x << 1`, which on a floating-point value is not C and,
/// read as a bit shift, not a doubling.
#[test]
fn a_floating_point_value_added_to_itself_is_not_printed_as_a_shift() {
    let xmm0 = reg(0x1200, 8);
    let doubled = uniq(0x300, 8);
    let func = PcodeFunction {
        blocks: vec![PcodeBasicBlock {
            index: 0,
            start_address: 0x2000,
            successors: vec![],
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::FloatAdd,
                    address: 0x2000,
                    output: Some(doubled.clone()),
                    inputs: vec![xmm0.clone(), xmm0],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Return,
                    address: 0x2004,
                    output: None,
                    inputs: vec![cst(0, 8), doubled],
                    asm_mnemonic: None,
                },
            ],
        }],
    };

    let code = render_mlil_preview(&func, "double_it", 0x2000, &preview_options())
        .expect("preview render");
    assert!(!code.contains("<<"), "{code}");
}
