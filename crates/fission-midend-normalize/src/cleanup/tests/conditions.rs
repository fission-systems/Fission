use super::*;

#[test]
fn recursive_empty_if_cleanup_prunes_nested_pure_empty_guard() {
    let mut stmts = vec![PreHirStmt::Block(
        vec![PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("xVar12".to_string()),
            then_body: Vec::new().into(),
            else_body: Vec::new().into(),
        }]
        .into(),
    )];

    assert!(simplify_empty_and_constant_ifs_recursive(&mut stmts, None));
    assert!(stmts.is_empty());
}

#[test]
fn recursive_empty_if_cleanup_preserves_side_effectful_empty_guard() {
    let mut stmts = vec![PreHirStmt::If {
        origin: Default::default(),
        cond: PreHirExpr::Call {
            origin: None,
            target: "unknown_predicate".to_string(),
            args: Vec::new(),
            ty: NirType::Bool,
        },
        then_body: Vec::new().into(),
        else_body: Vec::new().into(),
    }];

    assert!(simplify_empty_and_constant_ifs_recursive(&mut stmts, None));
    assert!(matches!(
        &stmts[..],
        [PreHirStmt::Expr(PreHirExpr::Call { target, .. }, _)] if target == "unknown_predicate"
    ));
}

#[test]
fn iblock_phi_elimination_rejects_side_effecting_condition() {
    use crate::cleanup::apply_iblock_phi_elimination;

    let mut stmts = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Call {
                origin: None,
                target: "has_flag".to_string(),
                args: Vec::new(),
                ty: NirType::Bool,
            },
            then_body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("x".to_string()),
                rhs: PreHirExpr::Const(1, int(32)),
            }]
            .into(),
            else_body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("x".to_string()),
                rhs: PreHirExpr::Const(2, int(32)),
            }]
            .into(),
        },
        PreHirStmt::Return(Some(PreHirExpr::Var("x".to_string())), Default::default()),
    ];

    // Side-effecting condition must not be duplicated into select phi
    assert!(!apply_iblock_phi_elimination(&mut stmts));
    assert_eq!(stmts.len(), 2);
    assert!(matches!(&stmts[0], PreHirStmt::If { .. }));
}

#[test]
fn iblock_phi_elimination_stops_substitution_at_reassignment() {
    use crate::cleanup::apply_iblock_phi_elimination;

    let mut stmts = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("cond".to_string()),
            then_body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("x".to_string()),
                rhs: PreHirExpr::Const(1, int(32)),
            }]
            .into(),
            else_body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("x".to_string()),
                rhs: PreHirExpr::Const(2, int(32)),
            }]
            .into(),
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("y".to_string()),
            rhs: PreHirExpr::Var("x".to_string()),
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("x".to_string()),
            rhs: PreHirExpr::Const(100, int(32)),
        },
        PreHirStmt::Return(Some(PreHirExpr::Var("x".to_string())), Default::default()),
    ];

    assert!(apply_iblock_phi_elimination(&mut stmts));
    // Diamond if is eliminated; stmts.len() becomes 3: y = select, x = 100, return x
    assert_eq!(stmts.len(), 3);
    // y should receive the select expression
    assert!(matches!(
        &stmts[0],
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(y),
            rhs: PreHirExpr::Select { .. }, .. } if y == "y"
    ));
    // x = 100 remains
    assert!(matches!(
        &stmts[1],
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(x),
            rhs: PreHirExpr::Const(100, _), .. } if x == "x"
    ));
    // return x must NOT be corrupted with the select expression!
    assert!(matches!(
        &stmts[2],
        PreHirStmt::Return(Some(PreHirExpr::Var(x)), _) if x == "x"
    ));
}

#[test]
fn fold_signed_eq_zero_or_slt_zero_to_sle() {
    use crate::arith::normalize_boolean_logic;
    let signed = NirType::Int {
        bits: 32,
        signed: true,
    };
    let x = PreHirExpr::Var("param_18".into());
    let expr = PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalOr,
        lhs: Box::new(PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs: Box::new(x.clone()),
            rhs: Box::new(PreHirExpr::Const(0, signed.clone())),
            ty: NirType::Bool,
        }),
        rhs: Box::new(PreHirExpr::Binary {
            op: PreHirBinaryOp::SLt,
            lhs: Box::new(x.clone()),
            rhs: Box::new(PreHirExpr::Const(0, signed.clone())),
            ty: NirType::Bool,
        }),
        ty: NirType::Bool,
    };
    let out = normalize_boolean_logic(&expr).expect("fold");
    match out {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::SLe,
            lhs,
            rhs,
            ..
        } => {
            assert!(matches!(lhs.as_ref(), PreHirExpr::Var(n) if n == "param_18"));
            assert!(matches!(rhs.as_ref(), PreHirExpr::Const(0, _)));
        }
        other => panic!("expected SLe, got {other:?}"),
    }
}

#[test]
fn fold_signed_not_or_slt_zero_to_sle() {
    use crate::arith::normalize_boolean_logic;
    let signed = NirType::Int {
        bits: 32,
        signed: true,
    };
    let x = PreHirExpr::Var("x".into());
    let expr = PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalOr,
        lhs: Box::new(PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: Box::new(x.clone()),
            ty: NirType::Bool,
        }),
        rhs: Box::new(PreHirExpr::Binary {
            op: PreHirBinaryOp::SLt,
            lhs: Box::new(x),
            rhs: Box::new(PreHirExpr::Const(0, signed)),
            ty: NirType::Bool,
        }),
        ty: NirType::Bool,
    };
    assert!(matches!(
        normalize_boolean_logic(&expr),
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::SLe,
            ..
        })
    ));
}

#[test]
fn fold_signed_nonzero_and_bounds_to_strict_compare() {
    use crate::arith::normalize_boolean_logic;
    let signed = NirType::Int {
        bits: 32,
        signed: true,
    };
    let x = PreHirExpr::Var("x".into());
    let bound = |op| PreHirExpr::Binary {
        op,
        lhs: Box::new(x.clone()),
        rhs: Box::new(PreHirExpr::Const(0, signed.clone())),
        ty: NirType::Bool,
    };
    let ne = PreHirExpr::Binary {
        op: PreHirBinaryOp::Ne,
        lhs: Box::new(x.clone()),
        rhs: Box::new(PreHirExpr::Const(0, signed.clone())),
        ty: NirType::Bool,
    };
    let and_ge = PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalAnd,
        lhs: Box::new(ne),
        rhs: Box::new(bound(PreHirBinaryOp::SGe)),
        ty: NirType::Bool,
    };
    assert!(matches!(
        normalize_boolean_logic(&and_ge),
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::SGt,
            ..
        })
    ));
    let and_le = PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalAnd,
        lhs: Box::new(x.clone()),
        rhs: Box::new(bound(PreHirBinaryOp::SLe)),
        ty: NirType::Bool,
    };
    assert!(matches!(
        normalize_boolean_logic(&and_le),
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::SLt,
            ..
        })
    ));
    // Bitwise `x & (x >= 0)` keeps only the low bit of x, not truthiness.
    let bitwise_and = PreHirExpr::Binary {
        op: PreHirBinaryOp::And,
        lhs: Box::new(x.clone()),
        rhs: Box::new(bound(PreHirBinaryOp::SGe)),
        ty: int(32),
    };
    assert!(normalize_boolean_logic(&bitwise_and).is_none());
}

#[test]
fn zero_bound_fold_keeps_ordered_type_domain() {
    use crate::arith::normalize_boolean_logic;
    let float_ty = NirType::Float { bits: 64 };
    let x = PreHirExpr::Var("x".into());
    let expr = PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalOr,
        lhs: Box::new(PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: Box::new(x.clone()),
            ty: NirType::Bool,
        }),
        rhs: Box::new(PreHirExpr::Binary {
            op: PreHirBinaryOp::Lt,
            lhs: Box::new(x.clone()),
            rhs: Box::new(PreHirExpr::Const(0, float_ty.clone())),
            ty: NirType::Bool,
        }),
        ty: NirType::Bool,
    };
    // The folded zero keeps the original constant's width: `expr_type` of a bare
    // `Var` is `Unknown`, which must not replace it.
    assert!(matches!(
        normalize_boolean_logic(&expr),
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Le,
            rhs,
            ..
        }) if *rhs == PreHirExpr::Const(0, float_ty.clone())
    ));
    let unsigned = PreHirExpr::Var("u".into());
    let expr = PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalAnd,
        lhs: Box::new(unsigned.clone()),
        rhs: Box::new(PreHirExpr::Binary {
            op: PreHirBinaryOp::Ge,
            lhs: Box::new(unsigned),
            rhs: Box::new(PreHirExpr::Const(0, int(32))),
            ty: NirType::Bool,
        }),
        ty: NirType::Bool,
    };
    assert!(matches!(
        normalize_boolean_logic(&expr),
        Some(PreHirExpr::Binary {
            op: PreHirBinaryOp::Gt,
            rhs,
            ..
        }) if *rhs == PreHirExpr::Const(0, int(32))
    ));
}

#[test]
fn zero_bound_fold_keeps_memory_reading_operands() {
    use crate::arith::normalize_boolean_logic;
    let signed = NirType::Int {
        bits: 32,
        signed: true,
    };
    let load = PreHirExpr::Load {
        ptr: Box::new(PreHirExpr::Var("p".into())),
        ty: signed.clone(),
    };
    let expr = PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalOr,
        lhs: Box::new(PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs: Box::new(load.clone()),
            rhs: Box::new(PreHirExpr::Const(0, signed.clone())),
            ty: NirType::Bool,
        }),
        rhs: Box::new(PreHirExpr::Binary {
            op: PreHirBinaryOp::SLt,
            lhs: Box::new(load),
            rhs: Box::new(PreHirExpr::Const(0, signed)),
            ty: NirType::Bool,
        }),
        ty: NirType::Bool,
    };
    assert!(normalize_boolean_logic(&expr).is_none());
}

#[test]
fn condexe_folding_merges_sequential_siblings() {
    let mut func = PreHirFunction {
        variadic_fixed_arity: None,
        name: "test_condexe_siblings".to_string(),
        int_param_offsets: Vec::new(),
        float_param_offsets: Vec::new(),
        float_param_regs: Vec::new(),
        float_shares_int_slots: false,
        abi_register_names: Default::default(),
        body: vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("a".to_string()),
                then_body: vec![PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("x".to_string()),
                    rhs: PreHirExpr::Const(1, int(32)),
                }]
                .into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("a".to_string()),
                then_body: vec![PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("y".to_string()),
                    rhs: PreHirExpr::Const(2, int(32)),
                }]
                .into(),
                else_body: Vec::new().into(),
            },
        ],
        params: Vec::new(),
        locals: Vec::new(),
        return_type: NirType::Unknown,
        surface_return_type_name: None,
        calling_convention: Default::default(),
        is_64bit: true,
        is_big_endian: false,
        suppress_entry_register_params: false,
        callee_observed_max_arity: Default::default(),
        callee_summaries: Default::default(),
    };

    assert!(run_condexe(&mut func.body));
    assert_eq!(func.body.len(), 1);
    let PreHirStmt::If {
        cond,
        then_body,
        else_body,
        ..
    } = &func.body[0]
    else {
        panic!();
    };
    assert_eq!(cond, &PreHirExpr::Var("a".to_string()));
    assert_eq!(then_body.len(), 2);
    assert!(else_body.is_empty());
}

#[test]
fn condexe_folding_merges_nested_ifs() {
    let mut func = PreHirFunction {
        variadic_fixed_arity: None,
        name: "test_condexe_nested".to_string(),
        int_param_offsets: Vec::new(),
        float_param_offsets: Vec::new(),
        float_param_regs: Vec::new(),
        float_shares_int_slots: false,
        abi_register_names: Default::default(),
        body: vec![PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("a".to_string()),
            then_body: vec![PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("a".to_string()),
                then_body: vec![PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("x".to_string()),
                    rhs: PreHirExpr::Const(1, int(32)),
                }]
                .into(),
                else_body: Vec::new().into(),
            }]
            .into(),
            else_body: Vec::new().into(),
        }],
        params: Vec::new(),
        locals: Vec::new(),
        return_type: NirType::Unknown,
        surface_return_type_name: None,
        calling_convention: Default::default(),
        is_64bit: true,
        is_big_endian: false,
        suppress_entry_register_params: false,
        callee_observed_max_arity: Default::default(),
        callee_summaries: Default::default(),
    };

    assert!(run_condexe(&mut func.body));
    assert_eq!(func.body.len(), 1);
    let PreHirStmt::If {
        cond,
        then_body,
        else_body,
        ..
    } = &func.body[0]
    else {
        panic!();
    };
    assert_eq!(cond, &PreHirExpr::Var("a".to_string()));
    assert_eq!(then_body.len(), 1);
    assert!(else_body.is_empty());

    let PreHirStmt::Assign { lhs, .. } = &then_body[0] else {
        panic!();
    };
    assert_eq!(lhs, &PreHirLValue::Var("x".to_string()));
}

#[test]
fn condexe_folding_preserves_safety_on_assignment() {
    let mut func = PreHirFunction {
        variadic_fixed_arity: None,
        name: "test_condexe_safety".to_string(),
        int_param_offsets: Vec::new(),
        float_param_offsets: Vec::new(),
        float_param_regs: Vec::new(),
        float_shares_int_slots: false,
        abi_register_names: Default::default(),
        body: vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("a".to_string()),
                then_body: vec![PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("a".to_string()),
                    rhs: PreHirExpr::Const(0, int(32)),
                }]
                .into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("a".to_string()),
                then_body: vec![PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("x".to_string()),
                    rhs: PreHirExpr::Const(1, int(32)),
                }]
                .into(),
                else_body: Vec::new().into(),
            },
        ],
        params: Vec::new(),
        locals: Vec::new(),
        return_type: NirType::Unknown,
        surface_return_type_name: None,
        calling_convention: Default::default(),
        is_64bit: true,
        is_big_endian: false,
        suppress_entry_register_params: false,
        callee_observed_max_arity: Default::default(),
        callee_summaries: Default::default(),
    };

    // Should not fold/merge because "a" is modified in the first then_body
    assert!(!run_condexe(&mut func.body));
    assert_eq!(func.body.len(), 2);
}

fn if_then(cond: PreHirExpr, then_body: Vec<PreHirStmt>) -> PreHirStmt {
    PreHirStmt::If {
        origin: Default::default(),
        cond,
        then_body: then_body.into(),
        else_body: Vec::new().into(),
    }
}

fn assign_var(name: &str, value: i64) -> PreHirStmt {
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var(name.to_string()),
        rhs: PreHirExpr::Const(value, int(32)),
    }
}

#[test]
fn condexe_folding_keeps_two_evaluations_of_a_condition_that_calls() {
    // `if (f()) x = 1; if (f()) y = 2;` calls `f` twice, and may take a
    // different branch the second time. Merged, it calls `f` once.
    let call = || PreHirExpr::Call {
        origin: None,
        target: "f".to_string(),
        args: Vec::new(),
        ty: int(32),
    };
    let mut body = vec![
        if_then(call(), vec![assign_var("x", 1)]),
        if_then(call(), vec![assign_var("y", 2)]),
    ];

    assert!(!run_condexe(&mut body));
    assert_eq!(body.len(), 2);
}

#[test]
fn condexe_folding_keeps_a_condition_that_reads_memory_the_first_body_writes() {
    // `if (*p) *p = 0; if (*p) y = 2;` -- the second test sees the store.
    let load = || PreHirExpr::Load {
        ptr: Box::new(PreHirExpr::Var("p".to_string())),
        ty: int(32),
    };
    let store = PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Deref {
            ptr: Box::new(PreHirExpr::Var("p".to_string())),
            ty: int(32),
        },
        rhs: PreHirExpr::Const(0, int(32)),
    };
    let mut body = vec![
        if_then(load(), vec![store]),
        if_then(load(), vec![assign_var("y", 2)]),
    ];

    assert!(!run_condexe(&mut body));
    assert_eq!(body.len(), 2);
}

#[test]
fn condexe_folding_still_merges_a_pure_condition_with_an_unrelated_assignment() {
    // Positive control for the two tests above: a side-effect-free condition
    // whose variable the first body never touches is still merged, so the
    // guard is not just "never fold".
    let unrelated_store = PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var("x".to_string()),
        rhs: PreHirExpr::Const(1, int(32)),
    };
    let mut body = vec![
        if_then(PreHirExpr::Var("a".to_string()), vec![unrelated_store]),
        if_then(PreHirExpr::Var("a".to_string()), vec![assign_var("y", 2)]),
    ];

    assert!(run_condexe(&mut body));
    assert_eq!(body.len(), 1);
}

fn if_else(cond: PreHirExpr, then_body: Vec<PreHirStmt>, else_body: Vec<PreHirStmt>) -> PreHirStmt {
    PreHirStmt::If {
        origin: Default::default(),
        cond,
        then_body: then_body.into(),
        else_body: else_body.into(),
    }
}

fn load_through(pointer: &str) -> PreHirExpr {
    PreHirExpr::Load {
        ptr: Box::new(PreHirExpr::Var(pointer.to_string())),
        ty: int(32),
    }
}

fn store_through(pointer: &str, value: i64) -> PreHirStmt {
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Deref {
            ptr: Box::new(PreHirExpr::Var(pointer.to_string())),
            ty: int(32),
        },
        rhs: PreHirExpr::Const(value, int(32)),
    }
}

fn call_to(target: &str) -> PreHirExpr {
    PreHirExpr::Call {
        origin: None,
        target: target.to_string(),
        args: Vec::new(),
        ty: int(32),
    }
}

/// `if (cond) { stop(); return; } else { <between>; if (cond) y = 2; }`, and
/// whether the pass left the inner test where it was.
fn inner_test_survives(cond: impl Fn() -> PreHirExpr, between: Vec<PreHirStmt>) -> bool {
    let mut else_body = between;
    let inner_at = else_body.len();
    else_body.push(if_then(cond(), vec![assign_var("y", 2)]));
    let mut body = vec![if_else(
        cond(),
        vec![
            PreHirStmt::Expr(call_to("stop"), Default::default()),
            PreHirStmt::Return(None, Default::default()),
        ],
        else_body,
    )];
    run_condexe(&mut body);
    let PreHirStmt::If { else_body, .. } = &body[0] else {
        panic!("the outer test is gone");
    };
    matches!(else_body.get(inner_at), Some(PreHirStmt::If { .. }))
}

#[test]
fn condexe_folding_drops_a_test_already_decided_on_the_way_in() {
    // Positive control for the tests below: with nothing in between that
    // could change `a`, the inner `if (a)` sits where `a` is known false.
    assert!(!inner_test_survives(
        || PreHirExpr::Var("a".to_string()),
        vec![assign_var("x", 1)]
    ));
    // The same for a condition that reads memory nothing has written since.
    assert!(!inner_test_survives(
        || load_through("p"),
        vec![assign_var("x", 1)]
    ));
}

#[test]
fn condexe_folding_keeps_a_test_of_memory_written_since_the_first() {
    // `if (*p) { stop(); return; } *p = 0; if (*p) y = 2;` -- one expression,
    // two values. The shape is `argc--; if (argc == 0) usage();` behind an
    // earlier `if (argc == 0) usage();` on a frame slot.
    assert!(inner_test_survives(
        || load_through("p"),
        vec![store_through("p", 0)]
    ));
}

#[test]
fn condexe_folding_keeps_a_test_of_memory_behind_a_call() {
    // The callee may have written what the condition reads.
    assert!(inner_test_survives(
        || load_through("p"),
        vec![PreHirStmt::Expr(call_to("g"), Default::default())]
    ));
}

#[test]
fn condexe_folding_keeps_a_test_behind_a_label() {
    // A `goto` from outside the arm reaches the label without having taken
    // the branch, so nothing is known about `a` there.
    assert!(inner_test_survives(
        || PreHirExpr::Var("a".to_string()),
        vec![PreHirStmt::Label("L".to_string())]
    ));
    // A label nested in a statement is one too: control leaves that
    // statement having come in at the label.
    assert!(inner_test_survives(
        || PreHirExpr::Var("a".to_string()),
        vec![if_then(
            PreHirExpr::Var("b".to_string()),
            vec![PreHirStmt::Label("L".to_string())]
        )]
    ));
}

#[test]
fn condexe_folding_keeps_a_second_call_in_a_nested_condition() {
    // `if (f()) { if (f()) x = 1; }` calls `f` twice.
    let mut body = vec![if_then(
        call_to("f"),
        vec![if_then(call_to("f"), vec![assign_var("x", 1)])],
    )];

    assert!(!run_condexe(&mut body));
}

#[test]
fn condexe_folding_keeps_a_test_of_memory_the_loop_around_it_writes() {
    let looped = |after_the_test: PreHirStmt| {
        vec![if_then(
            load_through("p"),
            vec![PreHirStmt::While {
                origin: Default::default(),
                cond: PreHirExpr::Var("c".to_string()),
                body: vec![
                    if_then(load_through("p"), vec![assign_var("y", 2)]),
                    after_the_test,
                ]
                .into(),
            }],
        )]
    };

    // `if (*p) while (c) { if (*p) y = 2; *p = 0; }` -- the second time
    // round, the store has run.
    let mut body = looped(store_through("p", 0));
    assert!(!run_condexe(&mut body));

    // Positive control: a body that writes no memory leaves `*p` as it was.
    let mut body = looped(assign_var("x", 1));
    assert!(run_condexe(&mut body));
}

#[test]
fn condexe_sibling_merge_rejects_labels_inside_either_branch() {
    let mut label_in_first = vec![
        if_then(
            PreHirExpr::Var("a".to_string()),
            vec![PreHirStmt::Label("L".to_string()), assign_var("x", 1)],
        ),
        if_then(PreHirExpr::Var("a".to_string()), vec![assign_var("y", 2)]),
    ];
    assert!(!run_condexe(&mut label_in_first));
    assert_eq!(label_in_first.len(), 2);

    let mut label_in_second = vec![
        if_then(PreHirExpr::Var("a".to_string()), vec![assign_var("x", 1)]),
        if_then(
            PreHirExpr::Var("a".to_string()),
            vec![PreHirStmt::Label("L2".to_string()), assign_var("y", 2)],
        ),
    ];
    assert!(!run_condexe(&mut label_in_second));
    assert_eq!(label_in_second.len(), 2);
}

#[test]
fn condexe_sibling_merge_respects_field_access_and_base_overwrite() {
    let field_cond = || PreHirExpr::FieldAccess {
        base: Box::new(PreHirExpr::Var("s".to_string())),
        field_name: "f".to_string(),
        offset: 0,
        ty: int(32),
    };

    // Overwriting base struct `s = other` must block merging sequential `if (s.f)`.
    let mut overwrite_base = vec![
        if_then(
            field_cond(),
            vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("s".to_string()),
                rhs: PreHirExpr::Var("other".to_string()),
            }],
        ),
        if_then(field_cond(), vec![assign_var("y", 2)]),
    ];
    assert!(!run_condexe(&mut overwrite_base));
    assert_eq!(overwrite_base.len(), 2);

    // Mutating `s.f = 0` must also block merging sequential `if (s.f)`.
    let mut overwrite_field = vec![
        if_then(
            field_cond(),
            vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::FieldAccess {
                    base: Box::new(PreHirExpr::Var("s".to_string())),
                    field_name: "f".to_string(),
                    offset: 0,
                    ty: int(32),
                },
                rhs: PreHirExpr::Const(0, int(32)),
            }],
        ),
        if_then(field_cond(), vec![assign_var("y", 2)]),
    ];
    assert!(!run_condexe(&mut overwrite_field));
    assert_eq!(overwrite_field.len(), 2);

    // Positive control: unrelated plain local write still merges `if (s.f)`.
    let mut unrelated = vec![
        if_then(field_cond(), vec![assign_var("x", 1)]),
        if_then(field_cond(), vec![assign_var("y", 2)]),
    ];
    assert!(run_condexe(&mut unrelated));
    assert_eq!(unrelated.len(), 1);
}

#[test]
fn condexe_folding_invalidates_address_taken_locals_for_headers_and_side_effecting_conds() {
    // 1. Address-taken local `a` written through `*p = 0`: inner `if (a)` must stay.
    let mut body_addr_taken = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("p".to_string()),
            rhs: PreHirExpr::AddressOfLocal("a".to_string()),
        },
        if_else(
            PreHirExpr::Var("a".to_string()),
            vec![
                PreHirStmt::Expr(call_to("stop"), Default::default()),
                PreHirStmt::Return(None, Default::default()),
            ],
            vec![
                store_through("p", 0),
                if_then(PreHirExpr::Var("a".to_string()), vec![assign_var("y", 2)]),
            ],
        ),
    ];
    assert!(!run_condexe(&mut body_addr_taken));

    // 2. `For` init mutating `a` must invalidate outer `if (a)`.
    let mut body_for_init = vec![if_then(
        PreHirExpr::Var("a".to_string()),
        vec![PreHirStmt::For {
            origin: Default::default(),
            init: Some(Box::new(assign_var("a", 0))),
            cond: Some(PreHirExpr::Var("c".to_string())),
            update: None,
            body: vec![if_then(
                PreHirExpr::Var("a".to_string()),
                vec![assign_var("y", 2)],
            )]
            .into(),
        }],
    )];
    assert!(!run_condexe(&mut body_for_init));

    // 3. Side-effecting inner `if (call())` condition must invalidate outer memory `*p`.
    let mut body_side_eff_if = vec![if_then(
        load_through("p"),
        vec![if_then(
            call_to("mutate_memory"),
            vec![if_then(load_through("p"), vec![assign_var("y", 2)])],
        )],
    )];
    assert!(!run_condexe(&mut body_side_eff_if));
}

#[test]
fn iblock_phi_elimination_blocks_clobber_memory_write_and_multi_use() {
    use crate::cleanup::apply_iblock_phi_elimination;

    // 1. Intervening write to condition variable `cond` must block hoisting.
    let mut stmts_clobber_cond = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("cond".to_string()),
            then_body: vec![assign_var("x", 1)].into(),
            else_body: vec![assign_var("x", 2)].into(),
        },
        assign_var("cond", 0),
        PreHirStmt::Return(Some(PreHirExpr::Var("x".to_string())), Default::default()),
    ];
    assert!(!apply_iblock_phi_elimination(&mut stmts_clobber_cond));

    // 2. Intervening store when branch RHS reads memory must block hoisting.
    let mut stmts_clobber_mem = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("cond".to_string()),
            then_body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("x".to_string()),
                rhs: load_through("p"),
            }]
            .into(),
            else_body: vec![assign_var("x", 0)].into(),
        },
        store_through("p", 99),
        PreHirStmt::Return(Some(PreHirExpr::Var("x".to_string())), Default::default()),
    ];
    assert!(!apply_iblock_phi_elimination(&mut stmts_clobber_mem));

    // 3. Multiple uses (`x + x` in one statement and across two statements) must block hoisting.
    let mut stmts_same_stmt_multi_use = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("cond".to_string()),
            then_body: vec![assign_var("x", 1)].into(),
            else_body: vec![assign_var("x", 2)].into(),
        },
        PreHirStmt::Return(
            Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::Var("x".to_string())),
                rhs: Box::new(PreHirExpr::Var("x".to_string())),
                ty: int(32),
            }),
            Default::default(),
        ),
    ];
    assert!(!apply_iblock_phi_elimination(
        &mut stmts_same_stmt_multi_use
    ));

    let mut stmts_two_stmt_multi_use = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("cond".to_string()),
            then_body: vec![assign_var("x", 1)].into(),
            else_body: vec![assign_var("x", 2)].into(),
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("y".to_string()),
            rhs: PreHirExpr::Var("x".to_string()),
        },
        PreHirStmt::Return(Some(PreHirExpr::Var("x".to_string())), Default::default()),
    ];
    assert!(!apply_iblock_phi_elimination(&mut stmts_two_stmt_multi_use));
}

#[test]
fn iblock_phi_elimination_tracks_lvalue_base_uses() {
    use crate::cleanup::apply_iblock_phi_elimination;

    // Single use inside `Assign.lhs` (*x = 7) followed by return: must substitute into Deref ptr.
    let mut stmts = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("cond".to_string()),
            then_body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("x".to_string()),
                rhs: PreHirExpr::Var("p1".to_string()),
            }]
            .into(),
            else_body: vec![PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("x".to_string()),
                rhs: PreHirExpr::Var("p2".to_string()),
            }]
            .into(),
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Deref {
                ptr: Box::new(PreHirExpr::Var("x".to_string())),
                ty: int(32),
            },
            rhs: PreHirExpr::Const(7, int(32)),
        },
        PreHirStmt::Return(None, Default::default()),
    ];

    assert!(apply_iblock_phi_elimination(&mut stmts));
    assert_eq!(stmts.len(), 2);
    assert!(matches!(
        &stmts[0],
        PreHirStmt::Assign {
            lhs: PreHirLValue::Deref { ptr, .. },
            ..
        } if matches!(ptr.as_ref(), PreHirExpr::Select { .. })
    ));
}

/// The cleanup loop runs every pass on every nested list. On a nested list
/// iblock cannot see a read after the list ends: `if (p) { if (c) x = a;
/// else x = b; *q = x; } return x;` must keep the definition of `x` that
/// `return x` reads on the `p` path.
#[test]
fn iblock_phi_elimination_keeps_a_diamond_read_after_its_nested_list() {
    let nested = |inner_tail: Vec<PreHirStmt>| {
        let mut then_body = vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("c".to_string()),
                then_body: vec![PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("x".to_string()),
                    rhs: PreHirExpr::Var("a".to_string()),
                }]
                .into(),
                else_body: vec![PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("x".to_string()),
                    rhs: PreHirExpr::Var("b".to_string()),
                }]
                .into(),
            },
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::Var("q".to_string())),
                    ty: int(32),
                },
                rhs: PreHirExpr::Var("x".to_string()),
            },
        ];
        then_body.extend(inner_tail);
        vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("p".to_string()),
                then_body: then_body.into(),
                else_body: vec![assign_var("x", 0)].into(),
            },
            PreHirStmt::Return(Some(PreHirExpr::Var("x".to_string())), Default::default()),
        ]
    };
    fn defines_x(stmts: &[PreHirStmt]) -> bool {
        stmts.iter().any(|s| match s {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(n),
                ..
            } => n == "x",
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => defines_x(then_body) && defines_x(else_body),
            PreHirStmt::Block(body) => defines_x(body),
            _ => false,
        })
    }
    fn then_arm(body: &[PreHirStmt]) -> Vec<PreHirStmt> {
        body.iter()
            .find_map(|s| match s {
                PreHirStmt::If { then_body, .. } => Some(then_body.to_vec()),
                _ => None,
            })
            .unwrap_or_default()
    }

    let mut body = nested(Vec::new());
    crate::normalize_function_body(&mut body);
    assert!(defines_x(&then_arm(&body)), "{body:#?}");

    // Control: when the nested list overwrites `x` after its single use, the
    // diamond is dead past the use and is folded into it.
    let mut body = nested(vec![assign_var("x", 5)]);
    crate::normalize_function_body(&mut body);
    let arm = then_arm(&body);
    assert!(
        !arm.iter()
            .any(|s| matches!(s, PreHirStmt::If { then_body, .. } if then_body.len() == 1)),
        "{body:#?}"
    );
}

/// A local can be a stack slot whose address reaches a call without any
/// `&local` in the tree: `frame = sp; ... mktime(frame)` (#1328's certtool
/// shape). The call may rewrite the slot, so the read after it is not the
/// diamond's value, and folding the diamond into it is unsound.
#[test]
fn iblock_phi_elimination_does_not_fold_across_a_call_that_may_write_the_slot() {
    use crate::cleanup::apply_iblock_phi_elimination;

    let call = |arg: &str| {
        PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: "mktime".to_string(),
                args: vec![PreHirExpr::Var(arg.to_string())],
                ty: int(64),
            },
            Default::default(),
        )
    };
    let diamond = || PreHirStmt::If {
        origin: Default::default(),
        cond: PreHirExpr::Var("cond".to_string()),
        then_body: vec![assign_var("slot", 1)].into(),
        else_body: vec![assign_var("slot", 2)].into(),
    };

    // Call between the diamond and the read.
    let mut between = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("frame".to_string()),
            rhs: PreHirExpr::Var("sp".to_string()),
        },
        diamond(),
        call("frame"),
        PreHirStmt::Return(
            Some(PreHirExpr::Var("slot".to_string())),
            Default::default(),
        ),
    ];
    assert!(!apply_iblock_phi_elimination(&mut between), "{between:#?}");

    // Call in the statement that reads it: `y = mktime(frame) + slot`.
    let mut same_stmt = vec![
        diamond(),
        PreHirStmt::Return(
            Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::Call {
                    origin: None,
                    target: "mktime".to_string(),
                    args: vec![PreHirExpr::Var("frame".to_string())],
                    ty: int(32),
                }),
                rhs: Box::new(PreHirExpr::Var("slot".to_string())),
                ty: int(32),
            }),
            Default::default(),
        ),
    ];
    assert!(
        !apply_iblock_phi_elimination(&mut same_stmt),
        "{same_stmt:#?}"
    );

    // Control: no call, the diamond still folds.
    let mut plain = vec![
        diamond(),
        PreHirStmt::Return(
            Some(PreHirExpr::Var("slot".to_string())),
            Default::default(),
        ),
    ];
    assert!(apply_iblock_phi_elimination(&mut plain));
}

/// Runs the condexe pass the way a test of the pass alone can: the address-taken
/// set comes from the list under test. The driver computes it once per function
/// instead; see `condexe_address_taken_set_reaches_nested_loop_bodies`.
fn run_condexe(stmts: &mut Vec<PreHirStmt>) -> bool {
    let mut address_taken = crate::HashSet::default();
    crate::global_opt::collect_address_taken_in_stmts(stmts, &mut address_taken);
    crate::cleanup::apply_condexe_folding_pass(stmts, &address_taken)
}

fn call_stmt(target: &str) -> PreHirStmt {
    PreHirStmt::Expr(call_to(target), Default::default())
}

fn stmt_calls(stmt: &PreHirStmt, target: &str) -> bool {
    let any = |body: &[PreHirStmt]| body.iter().any(|s| stmt_calls(s, target));
    match stmt {
        PreHirStmt::Expr(PreHirExpr::Call { target: t, .. }, _) => t == target,
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => any(body),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => any(then_body) || any(else_body),
        _ => false,
    }
}

fn stmt_stores_through_pointer(stmt: &PreHirStmt) -> bool {
    let any = |body: &[PreHirStmt]| body.iter().any(stmt_stores_through_pointer);
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Deref { .. },
            ..
        } => true,
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => any(body),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => any(then_body) || any(else_body),
        _ => false,
    }
}

/// Whether some single `if` arm holds both a store through a pointer and `g()`.
fn store_and_call_share_an_arm(stmts: &[PreHirStmt]) -> bool {
    stmts.iter().any(|stmt| match stmt {
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => {
            let shares = |arm: &[PreHirStmt]| {
                arm.iter().any(stmt_stores_through_pointer)
                    && arm.iter().any(|s| stmt_calls(s, "g"))
            };
            shares(then_body)
                || shares(else_body)
                || store_and_call_share_an_arm(then_body)
                || store_and_call_share_an_arm(else_body)
        }
        PreHirStmt::Block(body)
        | PreHirStmt::While { body, .. }
        | PreHirStmt::DoWhile { body, .. }
        | PreHirStmt::For { body, .. } => store_and_call_share_an_arm(body),
        _ => false,
    })
}

/// `p = &a; while (c) { if (a) { *p = 0; h(); } if (a) { g(); } }`
///
/// The driver folds every nested list before the top one, so the address-taken
/// set has to be the function's: the loop body alone never mentions `&a`. The
/// merge `if (a) { *p = 0; h(); g(); }` would skip `g()` after `*p` cleared `a`.
fn address_taken_outside_loop_body() -> Vec<PreHirStmt> {
    vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("p".to_string()),
            rhs: PreHirExpr::AddressOfLocal("a".to_string()),
        },
        PreHirStmt::While {
            origin: Default::default(),
            cond: PreHirExpr::Var("c".to_string()),
            body: vec![
                if_then(
                    PreHirExpr::Var("a".to_string()),
                    vec![store_through("p", 0), call_stmt("h")],
                ),
                if_then(PreHirExpr::Var("a".to_string()), vec![call_stmt("g")]),
            ]
            .into(),
        },
    ]
}

#[test]
fn condexe_address_taken_set_reaches_nested_loop_bodies() {
    let mut body = address_taken_outside_loop_body();
    crate::normalize_function_body(&mut body);
    assert!(
        !store_and_call_share_an_arm(&body),
        "g() was merged under the guard that *p = 0 can falsify: {body:#?}"
    );
    assert!(body.iter().any(|s| stmt_calls(s, "g")), "{body:#?}");
}

#[test]
fn condexe_sibling_merge_sees_aggregate_base_and_for_header_writes() {
    // The condition is a plain local, so the memory check does not apply: only
    // the assigned-variable walk can tell the first body rewrites it.
    let s = || PreHirExpr::Var("s".to_string());
    let field_store = PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::FieldAccess {
            base: Box::new(s()),
            field_name: "f".to_string(),
            offset: 0,
            ty: int(32),
        },
        rhs: PreHirExpr::Const(0, int(32)),
    };
    let index_store = PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Index {
            base: Box::new(s()),
            index: Box::new(PreHirExpr::Const(0, int(32))),
            elem_ty: int(32),
        },
        rhs: PreHirExpr::Const(0, int(32)),
    };
    for first in [field_store, index_store] {
        let mut body = vec![
            if_then(s(), vec![first]),
            if_then(s(), vec![call_stmt("h")]),
        ];
        assert!(!run_condexe(&mut body));
        assert_eq!(body.len(), 2);
    }

    let a = || PreHirExpr::Var("a".to_string());
    let for_with =
        |init: Option<Box<PreHirStmt>>, update: Option<Box<PreHirStmt>>| PreHirStmt::For {
            origin: Default::default(),
            init,
            cond: Some(PreHirExpr::Var("c".to_string())),
            update,
            body: Vec::new().into(),
        };
    for first in [
        for_with(Some(Box::new(assign_var("a", 0))), None),
        for_with(None, Some(Box::new(assign_var("a", 0)))),
    ] {
        let mut body = vec![
            if_then(a(), vec![first]),
            if_then(a(), vec![call_stmt("h")]),
        ];
        assert!(!run_condexe(&mut body));
        assert_eq!(body.len(), 2);
    }

    // Control: nothing writes the condition, so the merge still happens.
    let mut body = vec![
        if_then(a(), vec![call_stmt("g")]),
        if_then(a(), vec![call_stmt("h")]),
    ];
    assert!(run_condexe(&mut body));
    assert_eq!(body.len(), 1);
}

#[test]
fn condexe_header_side_effects_forget_proven_memory_conditions() {
    // `if (*p) { <loop/switch whose header calls mutate()> { if (*p) y = 2; } }`:
    // evaluating the header may rewrite *p, so the inner test is a new question.
    let inner = || vec![if_then(load_through("p"), vec![assign_var("y", 2)])];
    let mutate = || call_to("mutate_memory");
    let c = || PreHirExpr::Var("c".to_string());
    let shapes = vec![
        PreHirStmt::While {
            origin: Default::default(),
            cond: mutate(),
            body: inner().into(),
        },
        PreHirStmt::DoWhile {
            origin: Default::default(),
            cond: mutate(),
            body: inner().into(),
        },
        PreHirStmt::For {
            origin: Default::default(),
            init: None,
            cond: Some(mutate()),
            update: None,
            body: inner().into(),
        },
        PreHirStmt::Switch {
            origin: Default::default(),
            expr: mutate(),
            cases: vec![PreHirSwitchCase {
                values: vec![0],
                body: inner().into(),
            }],
            default: Vec::new().into(),
        },
    ];
    for shape in shapes {
        let mut body = vec![if_then(load_through("p"), vec![shape.clone()])];
        assert!(!run_condexe(&mut body), "{shape:#?}");
    }

    // Control: a header with no side effect keeps the proof, so the inner test folds.
    let mut body = vec![if_then(
        load_through("p"),
        vec![PreHirStmt::Switch {
            origin: Default::default(),
            expr: c(),
            cases: vec![PreHirSwitchCase {
                values: vec![0],
                body: inner().into(),
            }],
            default: Vec::new().into(),
        }],
    )];
    assert!(run_condexe(&mut body));
}

/// Runs `run` as for a body FCS nested, with `g` known as file-scope storage
/// or as nothing in particular.
fn in_decided_body<T>(g_is_global: bool, run: impl FnOnce() -> T) -> T {
    crate::pipeline::with_storage_context(g_is_global, true, run)
}

fn guard_on_g(body: Vec<PreHirStmt>) -> PreHirStmt {
    PreHirStmt::If {
        origin: Default::default(),
        cond: PreHirExpr::Var("g".to_string()),
        then_body: body.into(),
        else_body: Vec::new().into(),
    }
}

/// `if (g) { f(); if (g) h(); }` tests `g` again after `f()`, which can change
/// a global but not a local of this function whose address is never taken.
#[test]
fn a_guard_on_a_global_is_tested_again_after_a_call() {
    for (g_is_global, nested, siblings) in [(true, true, 2), (false, false, 1)] {
        in_decided_body(g_is_global, || {
            let mut func = PreHirFunction {
                name: "caller".to_string(),
                body: vec![guard_on_g(vec![
                    call_stmt("f"),
                    guard_on_g(vec![call_stmt("h")]),
                ])],
                ..Default::default()
            };
            crate::pipeline::cleanup_func_stmt_list(&mut func);
            let PreHirStmt::If { then_body, .. } = &func.body[0] else {
                panic!("guard lost: {:#?}", func.body);
            };
            assert_eq!(
                matches!(then_body.last(), Some(PreHirStmt::If { .. })),
                nested,
                "g is a global: {g_is_global}; {:#?}",
                func.body
            );

            func.body = vec![
                guard_on_g(vec![call_stmt("f")]),
                guard_on_g(vec![call_stmt("h")]),
            ];
            crate::pipeline::cleanup_func_stmt_list(&mut func);
            assert_eq!(func.body.len(), siblings, "g is a global: {g_is_global}");
        });
    }
}

/// `if (c) g = 1; else g = 2; return g;` writes `g` for the callers too, so
/// the diamond may not turn into `return c ? 1 : 2;`. A local's may.
#[test]
fn a_diamond_that_writes_a_global_is_kept() {
    let int = || NirType::Int {
        bits: 32,
        signed: true,
    };
    let set = |value| PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var("g".to_string()),
        rhs: PreHirExpr::Const(value, int()),
    };
    for (g_is_global, folded) in [(true, false), (false, true)] {
        let mut stmts = vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("c".to_string()),
                then_body: vec![set(1)].into(),
                else_body: vec![set(2)].into(),
            },
            PreHirStmt::Return(Some(PreHirExpr::Var("g".to_string())), Default::default()),
        ];
        let changed = in_decided_body(g_is_global, || apply_iblock_phi_elimination(&mut stmts));
        assert_eq!(changed, folded, "g is a global: {g_is_global}; {stmts:#?}");
    }
}

/// `if (c) x = v; else x = (uchar)w;` with a 64-bit `v`: the ternary takes the
/// wider arm's type, or the cast's `u8` would cut `v`.
#[test]
fn a_ternary_fold_takes_the_width_of_its_wider_arm() {
    let assign = |rhs: PreHirExpr| {
        vec![PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("x".to_string()),
            rhs,
        }]
    };
    let narrow = PreHirExpr::Cast {
        ty: int(8),
        expr: Box::new(PreHirExpr::Var("w".to_string())),
    };
    let mut stmts = vec![PreHirStmt::If {
        origin: Default::default(),
        cond: PreHirExpr::Var("c".to_string()),
        then_body: assign(PreHirExpr::Var("v".to_string())).into(),
        else_body: assign(narrow).into(),
    }];

    let types = ["v", "w", "x"]
        .into_iter()
        .map(|name| (name.to_string(), int(64)))
        .collect();
    assert!(conditional_select_pass(&mut stmts, Some(&types)));
    assert!(
        matches!(
            &stmts[..],
            [PreHirStmt::Assign { rhs: PreHirExpr::Select { ty, .. }, .. }] if *ty == int(64)
        ),
        "{stmts:?}"
    );
}

#[test]
fn a_rounding_user_operation_is_only_a_value() {
    let call = |origin, target: &str, args| PreHirExpr::Call {
        origin,
        target: target.to_string(),
        args,
        ty: NirType::Float { bits: 64 },
    };
    let x = || PreHirExpr::Var("x".to_string());
    let real = Some(fission_midend_core::ir::CallOrigin {
        instruction_address: 0x1000,
        pcode_sequence: 0,
    });
    for name in ["roundeven", "round_to_integral"] {
        assert!(!expr_has_side_effects(&call(None, name, vec![x()])));
        // A program's function of that name.
        assert!(expr_has_side_effects(&call(real, name, vec![x()])));
        // The operand is still evaluated.
        let operand = call(real, "f", vec![]);
        assert!(expr_has_side_effects(&call(None, name, vec![operand])));
    }
    assert!(expr_has_side_effects(&call(None, "f", vec![x()])));
}

#[test]
fn iblock_phi_elimination_with_types_preserves_select_type_for_var_arms() {
    use crate::cleanup::apply_iblock_phi_elimination_with_types;
    let assign = |rhs: PreHirExpr| {
        vec![PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("r".to_string()),
            rhs,
        }]
    };
    let mut stmts = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("c".to_string()),
            then_body: assign(PreHirExpr::Var("a".to_string())).into(),
            else_body: assign(PreHirExpr::Var("b".to_string())).into(),
        },
        PreHirStmt::Return(Some(PreHirExpr::Var("r".to_string())), Default::default()),
    ];
    let types = [("r", int(32)), ("a", int(32)), ("b", int(32))]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect();
    assert!(apply_iblock_phi_elimination_with_types(
        &mut stmts,
        Some(&types)
    ));
    assert!(
        matches!(
            &stmts[..],
            [PreHirStmt::Return(
                Some(PreHirExpr::Select { ty, .. }),
                _
            )] if *ty == int(32)
        ),
        "iblock phi elimination must preserve Select.ty from binding_types: {stmts:#?}"
    );
}
