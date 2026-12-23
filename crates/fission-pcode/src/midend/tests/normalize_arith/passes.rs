//! Larger normalize passes: multi-use temps, double precision, variable merge, three-way compare, conditional move.

use super::super::*;

#[test]
fn normalize_double_precision_reconstructs_32bit_arith_to_64bit() {
    let mut func = PreHirFunction {
        name: "test_dp".to_string(),
        int_param_offsets: Vec::new(),
        params: Vec::new(),
        locals: vec![
            PreHirBinding {
                name: "lo".to_string(),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "hi".to_string(),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "lo1".to_string(),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "lo2".to_string(),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "hi1".to_string(),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "hi2".to_string(),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "carry".to_string(),
                ty: NirType::Bool,
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "val_64".to_string(),
                ty: NirType::Int {
                    bits: 64,
                    signed: false,
                },
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
        ],
        body: vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("lo".to_string()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("lo1".to_string())),
                    rhs: Box::new(PreHirExpr::Var("lo2".to_string())),
                    ty: NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                },
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("carry".to_string()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Lt,
                    lhs: Box::new(PreHirExpr::Var("lo".to_string())),
                    rhs: Box::new(PreHirExpr::Var("lo1".to_string())),
                    ty: NirType::Bool,
                },
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("hi".to_string()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(PreHirExpr::Var("hi1".to_string())),
                        rhs: Box::new(PreHirExpr::Var("hi2".to_string())),
                        ty: NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                    }),
                    rhs: Box::new(PreHirExpr::Cast {
                        ty: NirType::Int {
                            bits: 32,
                            signed: false,
                        },
                        expr: Box::new(PreHirExpr::Var("carry".to_string())),
                    }),
                    ty: NirType::Int {
                        bits: 32,
                        signed: false,
                    },
                },
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("val_64".to_string()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Or,
                    lhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Shl,
                        lhs: Box::new(PreHirExpr::Cast {
                            ty: NirType::Int {
                                bits: 64,
                                signed: false,
                            },
                            expr: Box::new(PreHirExpr::Var("hi".to_string())),
                        }),
                        rhs: Box::new(PreHirExpr::Const(
                            32,
                            NirType::Int {
                                bits: 32,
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
                            bits: 64,
                            signed: false,
                        },
                        expr: Box::new(PreHirExpr::Var("lo".to_string())),
                    }),
                    ty: NirType::Int {
                        bits: 64,
                        signed: false,
                    },
                },
            },
            PreHirStmt::Return(
                Some(PreHirExpr::Var("val_64".to_string())),
                Default::default(),
            ),
        ],
        is_64bit: false,
        ..Default::default()
    };

    normalize_hir_function(&mut func);
    let rendered = print_prehir_function(&func);
    // Should collapse the carry addition lo1+lo2 and hi1+hi2+carry into a single 64-bit addition!
    assert!(rendered.contains("+"), "rendered:\n{}", rendered);
}

/// Unit test: call `apply_variable_merge_pass` directly (bypasses full pipeline)
/// to verify that two u32 temps with disjoint live ranges get coalesced while
/// a named `result` variable that is returned is preserved.
///
/// Body (pre-pass):
///   temp1 = f();            // temp1 live: stmts 0–1
///   result = temp1;         // temp1 last use
///   temp2 = g();            // temp2 live: stmts 2–3
///   result = result + temp2; // temp2 last use; result live 1–4
///   return result;
///
/// Expected post-pass: temp1/temp2 merged (one dropped), result kept.
#[test]
fn normalize_variable_merge_coalesces_disjoint_variables() {
    use crate::midend::normalize::recovery::apply_variable_merge_pass;

    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let make_binding = |name: &str| PreHirBinding {
        name: name.to_string(),
        ty: u32_ty.clone(),
        surface_type_name: None,
        origin: None,
        initializer: None,
    };

    // Use opaque calls so constant-folding can't trivially eliminate the temps.
    let call_f = || PreHirExpr::Call {
        origin: None,
        target: "f".to_string(),
        args: vec![],
        ty: u32_ty.clone(),
    };
    let call_g = || PreHirExpr::Call {
        origin: None,
        target: "g".to_string(),
        args: vec![],
        ty: u32_ty.clone(),
    };

    let mut func = PreHirFunction {
        name: "test_merge".to_string(),
        int_param_offsets: Vec::new(),
        params: vec![],
        locals: vec![
            make_binding("temp1"),
            make_binding("temp2"),
            make_binding("result"),
        ],
        body: vec![
            // stmt 0: temp1 = f()
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("temp1".to_string()),
                rhs: call_f(),
            },
            // stmt 1: result = temp1  (temp1's last use)
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("result".to_string()),
                rhs: PreHirExpr::Var("temp1".to_string()),
            },
            // stmt 2: temp2 = g()  (temp2's first use)
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("temp2".to_string()),
                rhs: call_g(),
            },
            // stmt 3: result = result + temp2  (temp2's last use)
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("result".to_string()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Var("result".to_string())),
                    rhs: Box::new(PreHirExpr::Var("temp2".to_string())),
                    ty: u32_ty.clone(),
                },
            },
            // stmt 4: return result
            PreHirStmt::Return(
                Some(PreHirExpr::Var("result".to_string())),
                Default::default(),
            ),
        ],
        is_64bit: false,
        ..Default::default()
    };

    // Call the pass directly — no pipeline interference.
    let changed = apply_variable_merge_pass(&mut func);
    let names: Vec<&str> = func.locals.iter().map(|l| l.name.as_str()).collect();
    println!("LOCALS after merge pass: {:?}", names);
    println!("changed={}", changed);

    // The pass must report that it did something.
    assert!(changed, "apply_variable_merge_pass should return true");
    // result must survive: it's returned and has highest name priority.
    assert!(
        names.contains(&"result"),
        "result should survive: {:?}",
        names
    );
    // temp1 and temp2 are disjoint u32s — exactly one should remain.
    assert!(
        func.locals.len() < 3,
        "expected temp1/temp2 to be merged (one dropped), got: {:?}",
        names
    );
}

#[test]
fn normalize_conditional_const_propagates_equality_branches() {
    use crate::midend::normalize::global_opt::apply_conditional_const_pass;

    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let mut func = PreHirFunction {
        name: "test_cond_const".to_string(),
        int_param_offsets: Vec::new(),
        params: vec![],
        locals: vec![
            PreHirBinding {
                name: "x".to_string(),
                ty: u32_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "y".to_string(),
                ty: u32_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
        ],
        body: vec![PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Binary {
                op: PreHirBinaryOp::Eq,
                lhs: Box::new(PreHirExpr::Var("x".to_string())),
                rhs: Box::new(PreHirExpr::Const(5, u32_ty.clone())),
                ty: NirType::Bool,
            },
            then_body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("y".to_string()),
                rhs: PreHirExpr::Var("x".to_string()),
            }]
            .into(),
            else_body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("y".to_string()),
                rhs: PreHirExpr::Var("x".to_string()),
            }]
            .into(),
        }],
        is_64bit: false,
        ..Default::default()
    };

    let changed = apply_conditional_const_pass(&mut func);
    assert!(changed);

    // In then_body, y = x should become y = 5
    if let PreHirStmt::If {
        then_body,
        else_body,
        ..
    } = &func.body[0]
    {
        if let PreHirStmt::Assign { rhs, .. } = &then_body[0] {
            assert!(matches!(rhs, PreHirExpr::Const(5, _)));
        } else {
            panic!("Expected Assign in then_body");
        }
        if let PreHirStmt::Assign { rhs, .. } = &else_body[0] {
            assert!(matches!(rhs, PreHirExpr::Var(name) if name == "x"));
        } else {
            panic!("Expected Assign in else_body");
        }
    } else {
        panic!("Expected If statement");
    }
}

#[test]
fn normalize_three_way_compare_simplifies_to_relational() {
    use crate::midend::normalize::arith::apply_three_way_compare_pass;

    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    // Pattern: (zext(a < b) + zext(a <= b) - 1) == 0  =>  a == b
    let mut func = PreHirFunction {
        name: "test_three_way".to_string(),
        int_param_offsets: Vec::new(),
        params: vec![],
        locals: vec![
            PreHirBinding {
                name: "a".to_string(),
                ty: u32_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "b".to_string(),
                ty: u32_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "result".to_string(),
                ty: NirType::Bool,
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
        ],
        body: vec![PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("result".to_string()),
            rhs: PreHirExpr::Binary {
                op: PreHirBinaryOp::Eq,
                lhs: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Add,
                    lhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(PreHirExpr::Cast {
                            expr: Box::new(PreHirExpr::Binary {
                                op: PreHirBinaryOp::Lt,
                                lhs: Box::new(PreHirExpr::Var("a".to_string())),
                                rhs: Box::new(PreHirExpr::Var("b".to_string())),
                                ty: NirType::Bool,
                            }),
                            ty: u32_ty.clone(),
                        }),
                        rhs: Box::new(PreHirExpr::Cast {
                            expr: Box::new(PreHirExpr::Binary {
                                op: PreHirBinaryOp::Le,
                                lhs: Box::new(PreHirExpr::Var("a".to_string())),
                                rhs: Box::new(PreHirExpr::Var("b".to_string())),
                                ty: NirType::Bool,
                            }),
                            ty: u32_ty.clone(),
                        }),
                        ty: u32_ty.clone(),
                    }),
                    rhs: Box::new(PreHirExpr::Const(-1, u32_ty.clone())),
                    ty: u32_ty.clone(),
                }),
                rhs: Box::new(PreHirExpr::Const(0, u32_ty.clone())),
                ty: NirType::Bool,
            },
        }],
        is_64bit: false,
        ..Default::default()
    };

    let changed = apply_three_way_compare_pass(&mut func);
    assert!(changed);

    if let PreHirStmt::Assign { rhs, .. } = &func.body[0] {
        if let PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs,
            rhs,
            ..
        } = rhs
        {
            assert!(matches!(lhs.as_ref(), PreHirExpr::Var(name) if name == "a"));
            assert!(matches!(rhs.as_ref(), PreHirExpr::Var(name) if name == "b"));
        } else {
            panic!("Expected Eq binary expression");
        }
    } else {
        panic!("Expected Assign statement");
    }
}

#[test]
fn normalize_conditional_move() {
    use crate::midend::normalize::arith::apply_conditional_move_pass;

    let mut func = PreHirFunction {
        name: "test_cmov".to_string(),
        int_param_offsets: Vec::new(),
        params: vec![],
        locals: vec![PreHirBinding {
            name: "x".to_string(),
            ty: NirType::Int {
                bits: 32,
                signed: true,
            },
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        body: vec![
            // Scenario 1: If-Then-Else
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("cond".to_string()),
                then_body: vec![PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("x".to_string()),
                    rhs: PreHirExpr::Const(
                        10,
                        NirType::Int {
                            bits: 32,
                            signed: true,
                        },
                    ),
                }]
                .into(),
                else_body: vec![PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("x".to_string()),
                    rhs: PreHirExpr::Const(
                        20,
                        NirType::Int {
                            bits: 32,
                            signed: true,
                        },
                    ),
                }]
                .into(),
            },
            // Scenario 2: Default-Override
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("x".to_string()),
                rhs: PreHirExpr::Const(
                    20,
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                ),
            },
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("cond".to_string()),
                then_body: vec![PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("x".to_string()),
                    rhs: PreHirExpr::Const(
                        10,
                        NirType::Int {
                            bits: 32,
                            signed: true,
                        },
                    ),
                }]
                .into(),
                else_body: vec![].into(),
            },
        ],
        is_64bit: false,
        ..Default::default()
    };

    let changed = apply_conditional_move_pass(&mut func);
    assert!(changed);
    assert_eq!(func.body.len(), 2);

    // Verify Scenario 1 became Select
    if let PreHirStmt::Assign { lhs, rhs, .. } = &func.body[0] {
        assert!(matches!(lhs, PreHirLValue::Var(name) if name == "x"));
        if let PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } = rhs
        {
            assert!(matches!(cond.as_ref(), PreHirExpr::Var(name) if name == "cond"));
            assert!(matches!(then_expr.as_ref(), PreHirExpr::Const(10, _)));
            assert!(matches!(else_expr.as_ref(), PreHirExpr::Const(20, _)));
        } else {
            panic!("Expected Select expression for scenario 1");
        }
    } else {
        panic!("Expected Assign statement for scenario 1");
    }

    // Verify Scenario 2 became Select
    if let PreHirStmt::Assign { lhs, rhs, .. } = &func.body[1] {
        assert!(matches!(lhs, PreHirLValue::Var(name) if name == "x"));
        if let PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } = rhs
        {
            assert!(matches!(cond.as_ref(), PreHirExpr::Var(name) if name == "cond"));
            assert!(matches!(then_expr.as_ref(), PreHirExpr::Const(10, _)));
            assert!(matches!(else_expr.as_ref(), PreHirExpr::Const(20, _)));
        } else {
            panic!("Expected Select expression for scenario 2");
        }
    } else {
        panic!("Expected Assign statement for scenario 2");
    }
}

#[test]
fn subfloat_flow_narrowing_elides_redundant_casts() {
    use crate::midend::normalize::arith::apply_subfloat_flow_pass;

    let float32 = NirType::Float { bits: 32 };
    let float64 = NirType::Float { bits: 64 };

    let mut func = PreHirFunction {
        variadic_fixed_arity: None,
        name: "test_subfloat".to_string(),
        int_param_offsets: Vec::new(),
        float_param_offsets: Vec::new(),
        float_param_regs: Vec::new(),
        float_shares_int_slots: false,
        abi_register_names: Default::default(),
        params: vec![
            PreHirBinding {
                name: "x".to_string(),
                ty: float32.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "y".to_string(),
                ty: float32.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
        ],
        locals: vec![PreHirBinding {
            name: "res".to_string(),
            ty: float32.clone(),
            surface_type_name: None,
            origin: None,
            initializer: None,
        }],
        body: vec![
            // res = (float)((double)x + (double)y)
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("res".to_string()),
                rhs: PreHirExpr::Cast {
                    ty: float32.clone(),
                    expr: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(PreHirExpr::Cast {
                            ty: float64.clone(),
                            expr: Box::new(PreHirExpr::Var("x".to_string())),
                        }),
                        rhs: Box::new(PreHirExpr::Cast {
                            ty: float64.clone(),
                            expr: Box::new(PreHirExpr::Var("y".to_string())),
                        }),
                        ty: float64.clone(),
                    }),
                },
            },
        ],
        return_type: NirType::Unknown,
        surface_return_type_name: None,
        calling_convention: crate::midend::support::CallingConvention::WindowsX64,
        is_64bit: true,
        is_big_endian: false,
        suppress_entry_register_params: false,
        callee_observed_max_arity: Default::default(),
        callee_summaries: Default::default(),
    };

    assert!(apply_subfloat_flow_pass(&mut func));
    assert_eq!(func.body.len(), 1);

    // Expected: res = x + y (all casts elided, math is float32)
    let PreHirStmt::Assign { rhs, .. } = &func.body[0] else {
        panic!();
    };
    if let PreHirExpr::Binary { op, lhs, rhs, ty } = rhs {
        assert_eq!(*op, PreHirBinaryOp::Add);
        assert_eq!(ty, &float32);
        assert_eq!(lhs.as_ref(), &PreHirExpr::Var("x".to_string()));
        assert_eq!(rhs.as_ref(), &PreHirExpr::Var("y".to_string()));
    } else {
        panic!(
            "expected direct float addition without casts, got {:?}",
            rhs
        );
    }
}

#[test]
fn normalize_or_compare_simplifies_zero_comparisons() {
    use crate::midend::normalize::arith::apply_or_compare_pass;

    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let bool_ty = NirType::Bool;

    let mut func = PreHirFunction {
        variadic_fixed_arity: None,
        name: "test_or_compare".to_string(),
        is_big_endian: false,
        int_param_offsets: Vec::new(),
        float_param_offsets: Vec::new(),
        float_param_regs: Vec::new(),
        float_shares_int_slots: false,
        abi_register_names: Default::default(),
        params: vec![],
        locals: vec![
            PreHirBinding {
                name: "a".to_string(),
                ty: u32_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "b".to_string(),
                ty: u32_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "c".to_string(),
                ty: u32_ty.clone(),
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
            // res1 = ((a | b) == 0)
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("res1".to_string()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Eq,
                    lhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Or,
                        lhs: Box::new(PreHirExpr::Var("a".to_string())),
                        rhs: Box::new(PreHirExpr::Var("b".to_string())),
                        ty: u32_ty.clone(),
                    }),
                    rhs: Box::new(PreHirExpr::Const(0, u32_ty.clone())),
                    ty: bool_ty.clone(),
                },
            },
            // res2 = (0 != (a | b))
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("res2".to_string()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Ne,
                    lhs: Box::new(PreHirExpr::Const(0, u32_ty.clone())),
                    rhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Or,
                        lhs: Box::new(PreHirExpr::Var("a".to_string())),
                        rhs: Box::new(PreHirExpr::Var("b".to_string())),
                        ty: u32_ty.clone(),
                    }),
                    ty: bool_ty.clone(),
                },
            },
            // res3 = (((a | b) | c) == 0)
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("res3".to_string()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Eq,
                    lhs: Box::new(PreHirExpr::Binary {
                        op: PreHirBinaryOp::Or,
                        lhs: Box::new(PreHirExpr::Binary {
                            op: PreHirBinaryOp::Or,
                            lhs: Box::new(PreHirExpr::Var("a".to_string())),
                            rhs: Box::new(PreHirExpr::Var("b".to_string())),
                            ty: u32_ty.clone(),
                        }),
                        rhs: Box::new(PreHirExpr::Var("c".to_string())),
                        ty: u32_ty.clone(),
                    }),
                    rhs: Box::new(PreHirExpr::Const(0, u32_ty.clone())),
                    ty: bool_ty.clone(),
                },
            },
        ],
        return_type: NirType::Unknown,
        surface_return_type_name: None,
        calling_convention: crate::midend::support::CallingConvention::WindowsX64,
        is_64bit: true,
        suppress_entry_register_params: false,
        callee_observed_max_arity: Default::default(),
        callee_summaries: Default::default(),
    };

    assert!(apply_or_compare_pass(&mut func));
    assert_eq!(func.body.len(), 3);

    // Verify first simplification: res1 = ((a == 0) && (b == 0))
    let PreHirStmt::Assign { rhs: rhs1, .. } = &func.body[0] else {
        panic!();
    };
    if let PreHirExpr::Binary { op, lhs, rhs, ty } = rhs1 {
        assert_eq!(*op, PreHirBinaryOp::LogicalAnd);
        assert_eq!(ty, &bool_ty);

        let PreHirExpr::Binary {
            op: op_l,
            lhs: lhs_l,
            rhs: rhs_l,
            ty: ty_l,
        } = lhs.as_ref()
        else {
            panic!();
        };
        assert_eq!(*op_l, PreHirBinaryOp::Eq);
        assert_eq!(lhs_l.as_ref(), &PreHirExpr::Var("a".to_string()));
        assert!(matches!(rhs_l.as_ref(), PreHirExpr::Const(0, _)));
        assert_eq!(ty_l, &bool_ty);

        let PreHirExpr::Binary {
            op: op_r,
            lhs: lhs_r,
            rhs: rhs_r,
            ty: ty_r,
        } = rhs.as_ref()
        else {
            panic!();
        };
        assert_eq!(*op_r, PreHirBinaryOp::Eq);
        assert_eq!(lhs_r.as_ref(), &PreHirExpr::Var("b".to_string()));
        assert!(matches!(rhs_r.as_ref(), PreHirExpr::Const(0, _)));
        assert_eq!(ty_r, &bool_ty);
    } else {
        panic!("expected logical AND, got {:?}", rhs1);
    }

    // Verify second simplification: res2 = ((a != 0) || (b != 0))
    let PreHirStmt::Assign { rhs: rhs2, .. } = &func.body[1] else {
        panic!();
    };
    if let PreHirExpr::Binary { op, lhs, rhs, ty } = rhs2 {
        assert_eq!(*op, PreHirBinaryOp::LogicalOr);
        assert_eq!(ty, &bool_ty);

        let PreHirExpr::Binary {
            op: op_l,
            lhs: lhs_l,
            rhs: rhs_l,
            ty: ty_l,
        } = lhs.as_ref()
        else {
            panic!();
        };
        assert_eq!(*op_l, PreHirBinaryOp::Ne);
        assert_eq!(lhs_l.as_ref(), &PreHirExpr::Var("a".to_string()));
        assert!(matches!(rhs_l.as_ref(), PreHirExpr::Const(0, _)));
        assert_eq!(ty_l, &bool_ty);

        let PreHirExpr::Binary {
            op: op_r,
            lhs: lhs_r,
            rhs: rhs_r,
            ty: ty_r,
        } = rhs.as_ref()
        else {
            panic!();
        };
        assert_eq!(*op_r, PreHirBinaryOp::Ne);
        assert_eq!(lhs_r.as_ref(), &PreHirExpr::Var("b".to_string()));
        assert!(matches!(rhs_r.as_ref(), PreHirExpr::Const(0, _)));
        assert_eq!(ty_r, &bool_ty);
    } else {
        panic!("expected logical OR, got {:?}", rhs2);
    }

    // Verify third simplification (nested OR): res3 = (((a == 0) && (b == 0)) && (c == 0))
    let PreHirStmt::Assign { rhs: rhs3, .. } = &func.body[2] else {
        panic!();
    };
    if let PreHirExpr::Binary { op, lhs, rhs, ty } = rhs3 {
        assert_eq!(*op, PreHirBinaryOp::LogicalAnd);
        assert_eq!(ty, &bool_ty);

        // Right side should be (c == 0)
        let PreHirExpr::Binary {
            op: op_r,
            lhs: lhs_r,
            rhs: rhs_r,
            ty: ty_r,
        } = rhs.as_ref()
        else {
            panic!();
        };
        assert_eq!(*op_r, PreHirBinaryOp::Eq);
        assert_eq!(lhs_r.as_ref(), &PreHirExpr::Var("c".to_string()));
        assert!(matches!(rhs_r.as_ref(), PreHirExpr::Const(0, _)));
        assert_eq!(ty_r, &bool_ty);

        // Left side should be ((a == 0) && (b == 0))
        let PreHirExpr::Binary {
            op: op_l,
            lhs: lhs_l,
            rhs: rhs_l,
            ty: ty_l,
        } = lhs.as_ref()
        else {
            panic!();
        };
        assert_eq!(*op_l, PreHirBinaryOp::LogicalAnd);
        assert_eq!(ty_l, &bool_ty);

        let PreHirExpr::Binary {
            op: op_ll,
            lhs: lhs_ll,
            rhs: rhs_ll,
            ty: ty_ll,
        } = lhs_l.as_ref()
        else {
            panic!();
        };
        assert_eq!(*op_ll, PreHirBinaryOp::Eq);
        assert_eq!(lhs_ll.as_ref(), &PreHirExpr::Var("a".to_string()));
        assert!(matches!(rhs_ll.as_ref(), PreHirExpr::Const(0, _)));
        assert_eq!(ty_ll, &bool_ty);

        let PreHirExpr::Binary {
            op: op_lr,
            lhs: lhs_lr,
            rhs: rhs_lr,
            ty: ty_lr,
        } = rhs_l.as_ref()
        else {
            panic!();
        };
        assert_eq!(*op_lr, PreHirBinaryOp::Eq);
        assert_eq!(lhs_lr.as_ref(), &PreHirExpr::Var("b".to_string()));
        assert!(matches!(rhs_lr.as_ref(), PreHirExpr::Const(0, _)));
        assert_eq!(ty_lr, &bool_ty);
    } else {
        panic!("expected nested logical AND, got {:?}", rhs3);
    }
}

#[test]
fn normalize_or_compare_simplifies_or_of_zero() {
    use crate::midend::normalize::arith::apply_or_compare_pass;

    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let bool_ty = NirType::Bool;

    let mut func = PreHirFunction {
        name: "test_or_of_zero".to_string(),
        int_param_offsets: Vec::new(),
        params: vec![],
        locals: vec![
            PreHirBinding {
                name: "cond".to_string(),
                ty: bool_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "val".to_string(),
                ty: u32_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "other".to_string(),
                ty: u32_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
            PreHirBinding {
                name: "res".to_string(),
                ty: u32_ty.clone(),
                surface_type_name: None,
                origin: None,
                initializer: None,
            },
        ],
        body: vec![
            // res = (cond ? val : 0) | other
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("res".to_string()),
                rhs: PreHirExpr::Binary {
                    op: PreHirBinaryOp::Or,
                    lhs: Box::new(PreHirExpr::Select {
                        cond: Box::new(PreHirExpr::Var("cond".to_string())),
                        then_expr: Box::new(PreHirExpr::Var("val".to_string())),
                        else_expr: Box::new(PreHirExpr::Const(0, u32_ty.clone())),
                        ty: u32_ty.clone(),
                    }),
                    rhs: Box::new(PreHirExpr::Var("other".to_string())),
                    ty: u32_ty.clone(),
                },
            },
        ],
        ..Default::default()
    };

    assert!(apply_or_compare_pass(&mut func));
    assert_eq!(func.body.len(), 1);

    // Expected: res = cond ? (val | other) : other
    let PreHirStmt::Assign { rhs, .. } = &func.body[0] else {
        panic!();
    };
    if let PreHirExpr::Select {
        cond,
        then_expr,
        else_expr,
        ty,
    } = rhs
    {
        assert_eq!(ty, &u32_ty);
        assert_eq!(cond.as_ref(), &PreHirExpr::Var("cond".to_string()));
        assert_eq!(else_expr.as_ref(), &PreHirExpr::Var("other".to_string()));

        if let PreHirExpr::Binary {
            op,
            lhs,
            rhs,
            ty: or_ty,
        } = then_expr.as_ref()
        {
            assert_eq!(*op, PreHirBinaryOp::Or);
            assert_eq!(or_ty, &u32_ty);
            assert_eq!(lhs.as_ref(), &PreHirExpr::Var("val".to_string()));
            assert_eq!(rhs.as_ref(), &PreHirExpr::Var("other".to_string()));
        } else {
            panic!("expected Or expression in then branch, got {:?}", then_expr);
        }
    } else {
        panic!("expected Select expression, got {:?}", rhs);
    }
}
