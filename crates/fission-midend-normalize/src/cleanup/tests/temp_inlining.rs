use super::*;

#[test]
fn inline_single_use_temps_does_not_cross_label_boundary() {
    let mut stmts = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("xVar0".to_string()),
            rhs: PreHirExpr::Const(0, int(32)),
        },
        PreHirStmt::Label("loop_head".to_string()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("xVar0".to_string()),
            then_body: vec![PreHirStmt::Goto("loop_head".to_string())].into(),
            else_body: Vec::new().into(),
        },
    ];

    assert!(!inline_single_use_temps(&mut stmts, &HashSet::default()));
    assert!(matches!(
        &stmts[2],
        PreHirStmt::If {
            cond: PreHirExpr::Var(name),
            ..
        } if name == "xVar0"
    ));
}

#[test]
fn inline_single_use_temps_keeps_same_linear_segment_inline() {
    let mut stmts = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("xVar0".to_string()),
            rhs: PreHirExpr::Const(1, int(32)),
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("xVar1".to_string()),
            rhs: PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::Var("xVar0".to_string())),
                rhs: Box::new(PreHirExpr::Const(2, int(32))),
                ty: int(32),
            },
        },
    ];

    assert!(inline_single_use_temps(&mut stmts, &HashSet::default()));
    assert_eq!(stmts.len(), 1);
    let PreHirStmt::Assign { rhs, .. } = &stmts[0] else {
        panic!("expected assignment");
    };
    assert!(!expr_contains_var(rhs, "xVar0"));
}

/// power-class: pure copy into predicate with two uses of the temp.
#[test]
fn inline_pure_copy_into_multi_use_predicate() {
    let signed = NirType::Int {
        bits: 32,
        signed: true,
    };
    let mut stmts = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("iVar36".to_string()),
            rhs: PreHirExpr::Var("param_18".to_string()),
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Binary {
                op: PreHirBinaryOp::LogicalOr,
                lhs: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Eq,
                    lhs: Box::new(PreHirExpr::Var("iVar36".to_string())),
                    rhs: Box::new(PreHirExpr::Const(0, signed.clone())),
                    ty: NirType::Bool,
                }),
                rhs: Box::new(PreHirExpr::Binary {
                    op: PreHirBinaryOp::SLt,
                    lhs: Box::new(PreHirExpr::Var("iVar36".to_string())),
                    rhs: Box::new(PreHirExpr::Const(0, signed.clone())),
                    ty: NirType::Bool,
                }),
                ty: NirType::Bool,
            },
            then_body: vec![PreHirStmt::Break].into(),
            else_body: vec![].into(),
        },
    ];
    assert!(
        inline_single_use_temps(&mut stmts, &HashSet::default()),
        "pure copy into multi-use predicate should inline: {stmts:?}"
    );
    assert_eq!(stmts.len(), 1, "temp assign removed: {stmts:?}");
    match &stmts[0] {
        PreHirStmt::If { cond, .. } => {
            assert!(
                !expr_contains_var(cond, "iVar36"),
                "iVar36 should be substituted: {cond:?}"
            );
            assert!(
                expr_contains_var(cond, "param_18"),
                "param_18 should appear: {cond:?}"
            );
        }
        other => panic!("expected If, got {other:?}"),
    }
}

/// power-class: t = a; t = t * t; a = t  →  a = a * a
#[test]
fn collapse_temp_self_square_into_inplace() {
    let ty = NirType::Int {
        bits: 64,
        signed: true,
    };
    let mut stmts = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("xVar23".to_string()),
            rhs: PreHirExpr::Var("param_10".to_string()),
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("xVar23".to_string()),
            rhs: PreHirExpr::Binary {
                op: PreHirBinaryOp::Mul,
                lhs: Box::new(PreHirExpr::Var("xVar23".to_string())),
                rhs: Box::new(PreHirExpr::Var("xVar23".to_string())),
                ty: ty.clone(),
            },
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("param_10".to_string()),
            rhs: PreHirExpr::Var("xVar23".to_string()),
        },
    ];
    assert!(
        collapse_temp_self_square_assigns(&mut stmts),
        "expected square collapse: {stmts:?}"
    );
    assert_eq!(stmts.len(), 1, "{stmts:?}");
    match &stmts[0] {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(dst),
            rhs:
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Mul,
                    lhs,
                    rhs,
                    ..
                },
            ..
        } => {
            assert_eq!(dst, "param_10");
            assert!(matches!(lhs.as_ref(), PreHirExpr::Var(n) if n == "param_10"));
            assert!(matches!(rhs.as_ref(), PreHirExpr::Var(n) if n == "param_10"));
        }
        other => panic!("expected param_10 = param_10 * param_10, got {other:?}"),
    }
}

#[test]
fn inline_single_use_temps_preserves_rhs_across_dependency_redefinition() {
    let mut stmts = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("xVar0".to_string()),
            rhs: PreHirExpr::Binary {
                op: PreHirBinaryOp::Mul,
                lhs: Box::new(PreHirExpr::Var("address_reg".to_string())),
                rhs: Box::new(PreHirExpr::Const(4, int(64))),
                ty: int(64),
            },
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("address_reg".to_string()),
            rhs: PreHirExpr::Var("base".to_string()),
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("address_reg".to_string()),
            rhs: PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::Var("address_reg".to_string())),
                rhs: Box::new(PreHirExpr::Var("xVar0".to_string())),
                ty: int(64),
            },
        },
    ];

    assert!(!inline_single_use_temps(&mut stmts, &HashSet::default()));
    assert_eq!(stmts.len(), 3);
    let PreHirStmt::Assign { rhs, .. } = &stmts[2] else {
        panic!("expected address assignment");
    };
    assert!(expr_contains_var(rhs, "xVar0"));
}

/// `t = <value>; if (rax) { <arm_prefix>; rax = f(t); }` -- the shape a
/// path-joining `if` takes around a call whose argument was read before it.
fn copy_used_in_an_if_arm(value: PreHirExpr, arm_prefix: Vec<PreHirStmt>) -> Vec<PreHirStmt> {
    let mut arm = arm_prefix;
    arm.push(PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var("rax".to_string()),
        rhs: PreHirExpr::Call {
            origin: None,
            target: "f".to_string(),
            args: vec![PreHirExpr::Var("xVar0".to_string())],
            ty: int(64),
        },
    });
    vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("xVar0".to_string()),
            rhs: value,
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("rax".to_string()),
            then_body: arm.into(),
            else_body: Vec::new().into(),
        },
    ]
}

/// The argument `f` receives, after cleanup.
fn argument_of_f(stmts: &[PreHirStmt]) -> PreHirExpr {
    let PreHirStmt::If { then_body, .. } = stmts.last().expect("an if") else {
        panic!("expected the if last: {stmts:?}");
    };
    let Some(PreHirStmt::Assign {
        rhs: PreHirExpr::Call { args, .. },
        ..
    }) = then_body.last()
    else {
        panic!("expected the call last in the arm: {then_body:?}");
    };
    args[0].clone()
}

/// A copy used in an `if`'s arm reads its source where the copy is, not
/// where the arm uses it. `t = rax; if (rax) { rax = 0; f(t); }` passes the
/// old `rax`; inlining it passed 0 (`open(ttyname(..))` printed `open(0, ..)`).
#[test]
fn a_copy_is_not_inlined_into_an_if_arm_past_a_write_to_its_source() {
    let zero_rax = || PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var("rax".to_string()),
        rhs: PreHirExpr::Const(0, int(64)),
    };
    for pass in [
        |stmts: &mut Vec<PreHirStmt>| inline_single_use_temps(stmts, &HashSet::default()),
        collapse_adjacent_pure_copy_into_if,
    ] {
        let mut stmts =
            copy_used_in_an_if_arm(PreHirExpr::Var("rax".to_string()), vec![zero_rax()]);
        pass(&mut stmts);
        assert_eq!(
            argument_of_f(&stmts),
            PreHirExpr::Var("xVar0".to_string()),
            "{stmts:?}"
        );

        // Control: with nothing in between, the copy folds.
        let mut stmts = copy_used_in_an_if_arm(PreHirExpr::Var("rax".to_string()), Vec::new());
        assert!(pass(&mut stmts));
        assert_eq!(argument_of_f(&stmts), PreHirExpr::Var("rax".to_string()));
    }
}

/// The same for a load: a store in the arm ahead of the use may change it.
#[test]
fn a_load_is_not_inlined_into_an_if_arm_past_a_store() {
    let load = || PreHirExpr::Load {
        ptr: Box::new(PreHirExpr::Var("p".to_string())),
        ty: int(64),
    };
    let store = PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Deref {
            ptr: Box::new(PreHirExpr::Var("q".to_string())),
            ty: int(64),
        },
        rhs: PreHirExpr::Const(1, int(64)),
    };
    let mut stmts = copy_used_in_an_if_arm(load(), vec![store]);
    inline_single_use_temps(&mut stmts, &HashSet::default());
    assert_eq!(
        argument_of_f(&stmts),
        PreHirExpr::Var("xVar0".to_string()),
        "{stmts:?}"
    );

    // Control: no store, and the load moves to its use.
    let mut stmts = copy_used_in_an_if_arm(load(), Vec::new());
    assert!(inline_single_use_temps(&mut stmts, &HashSet::default()));
    assert_eq!(argument_of_f(&stmts), load());
}

/// A global is read as `Var(g)` but written through its address,
/// `*(&g) = ..`, so a store there is a write to the copy's source too.
/// `t = a; if (rax) { *(&a) = 0; rax = f(t); }` passes the old `a`; inlining
/// it read the new one (a Csmith program then divided by the 0 it had just
/// stored).
#[test]
fn a_copy_of_a_global_is_not_inlined_into_an_if_arm_past_a_store_to_it() {
    let global = || PreHirExpr::Var("a".to_string());
    let store_to = |ptr: PreHirExpr| PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Deref {
            ptr: Box::new(ptr),
            ty: int(32),
        },
        rhs: PreHirExpr::Const(0, int(32)),
    };
    let whole = || PreHirExpr::AddressOfGlobal("a".to_string());
    // A store to one byte of it, through an offset from its address.
    let part = || PreHirExpr::Cast {
        ty: NirType::Ptr(Box::new(int(8))),
        expr: Box::new(PreHirExpr::PtrOffset {
            base: Box::new(whole()),
            offset: 1,
        }),
    };
    // A call handed its address may write it as well.
    let call_with_address = PreHirStmt::Expr(
        PreHirExpr::Call {
            origin: None,
            target: "g".to_string(),
            args: vec![whole()],
            ty: int(32),
        },
        Default::default(),
    );
    for pass in [
        |stmts: &mut Vec<PreHirStmt>| inline_single_use_temps(stmts, &HashSet::default()),
        collapse_adjacent_pure_copy_into_if,
    ] {
        for write in [
            store_to(whole()),
            store_to(part()),
            call_with_address.clone(),
        ] {
            let mut stmts = copy_used_in_an_if_arm(global(), vec![write]);
            pass(&mut stmts);
            assert_eq!(
                argument_of_f(&stmts),
                PreHirExpr::Var("xVar0".to_string()),
                "{stmts:?}"
            );
        }

        // Controls: a store to another global, or none, and the copy folds.
        let elsewhere = store_to(PreHirExpr::AddressOfGlobal("b".to_string()));
        for prefix in [vec![elsewhere], Vec::new()] {
            let mut stmts = copy_used_in_an_if_arm(global(), prefix);
            assert!(pass(&mut stmts), "{stmts:?}");
            assert_eq!(argument_of_f(&stmts), global());
        }
    }
}

#[test]
fn inline_single_use_temps_inlines_flag_intrinsic_into_predicate() {
    let mut stmts = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("xVar0".to_string()),
            rhs: PreHirExpr::Call {
                origin: None,
                target: "__sborrow".to_string(),
                args: vec![
                    PreHirExpr::Var("param_1".to_string()),
                    PreHirExpr::Const(1, int(32)),
                ],
                ty: NirType::Bool,
            },
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("xVar0".to_string()),
            then_body: Vec::new().into(),
            else_body: Vec::new().into(),
        },
    ];

    assert!(inline_single_use_temps(&mut stmts, &HashSet::default()));
    assert_eq!(stmts.len(), 1);
    let PreHirStmt::If { cond, .. } = &stmts[0] else {
        panic!("expected if");
    };
    assert!(matches!(cond, PreHirExpr::Call { target, .. } if target == "__sborrow"));
}

#[test]
fn inline_loop_condition_trailing_temps_substitutes_condition_chain() {
    let mut func = PreHirFunction {
        name: "test_loop_cond_inline".to_string(),
        int_param_offsets: Vec::new(),
        params: vec![],
        locals: vec![],
        return_type: NirType::Unknown,
        surface_return_type_name: None,
        body: vec![PreHirStmt::DoWhile {
            origin: Default::default(),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("sum".to_string()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(PreHirExpr::Var("sum".to_string())),
                        rhs: Box::new(PreHirExpr::Const(1, int(32))),
                        ty: int(32),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("xVar38".to_string()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Sub,
                        lhs: Box::new(PreHirExpr::Var("ptr".to_string())),
                        rhs: Box::new(PreHirExpr::Var("end".to_string())),
                        ty: int(64),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("xVar39".to_string()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Eq,
                        lhs: Box::new(PreHirExpr::Var("xVar38".to_string())),
                        rhs: Box::new(PreHirExpr::Const(0, int(64))),
                        ty: NirType::Bool,
                    },
                },
            ]
            .into(),
            cond: PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr: Box::new(PreHirExpr::Var("xVar39".to_string())),
                ty: NirType::Bool,
            },
        }],
        ..Default::default()
    };

    assert!(inline_loop_condition_trailing_temps(&mut func,));
    let PreHirStmt::DoWhile { body, cond, .. } = &func.body[0] else {
        panic!("expected do-while");
    };
    assert_eq!(body.len(), 1);
    assert!(matches!(
        cond,
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr,
            ..
        } if matches!(
            expr.as_ref(),
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Eq,
                lhs,
                ..
            } if matches!(
                lhs.as_ref(),
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Sub,
                    ..
                }
            )
        )
    ));
}

#[test]
fn inline_loop_header_temp_promotes_single_use_load_into_condition() {
    let load = PreHirExpr::Load {
        ptr: Box::new(PreHirExpr::Var("table_entry".to_string())),
        ty: int(16),
    };
    let mut func = PreHirFunction {
        name: "test_loop_header_temp".to_string(),
        body: vec![PreHirStmt::While {
            origin: Default::default(),
            cond: PreHirExpr::Const(1, int(32)),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("xVar90".to_string()),
                    rhs: load.clone(),
                },
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Eq,
                        lhs: Box::new(PreHirExpr::Var("xVar90".to_string())),
                        rhs: Box::new(PreHirExpr::Const(-1, int(16))),
                        ty: NirType::Bool,
                    },
                    then_body: vec![PreHirStmt::Break].into(),
                    else_body: Vec::new().into(),
                },
                PreHirStmt::Expr(
                    PreHirExpr::Var("body_value".to_string()),
                    Default::default(),
                ),
            ]
            .into(),
        }],
        ..Default::default()
    };

    assert!(inline_loop_condition_trailing_temps(&mut func));
    let PreHirStmt::While { cond, body, .. } = &func.body[0] else {
        panic!("expected while");
    };
    assert_eq!(body.len(), 1);
    assert!(matches!(
        cond,
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr,
            ..
        } if matches!(
            expr.as_ref(),
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Eq,
                lhs,
                ..
            } if lhs.as_ref() == &load
        )
    ));
}

#[test]
fn inline_loop_header_temp_resolves_pcode_assignment_chain() {
    let mut func = PreHirFunction {
        name: "test_loop_header_chain".to_string(),
        body: vec![PreHirStmt::While {
            origin: Default::default(),
            cond: PreHirExpr::Const(1, int(32)),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("iVar55".to_string()),
                    rhs: PreHirExpr::Var("index".to_string()),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("iVar55".to_string()),
                    rhs: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Shl,
                        lhs: Box::new(PreHirExpr::Var("iVar55".to_string())),
                        rhs: Box::new(PreHirExpr::Const(4, int(32))),
                        ty: int(64),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("xVar86".to_string()),
                    rhs: PreHirExpr::Const(300192, int(64)),
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("xVar86".to_string()),
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Binary {
                            op: PreHirBinaryOp::Add,
                            lhs: Box::new(PreHirExpr::Var("iVar55".to_string())),
                            rhs: Box::new(PreHirExpr::Const(300192, int(64))),
                            ty: int(64),
                        }),
                        ty: int(16),
                    },
                },
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("xVar90".to_string()),
                    rhs: PreHirExpr::Var("xVar86".to_string()),
                },
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Binary {
                        op: PreHirBinaryOp::Eq,
                        lhs: Box::new(PreHirExpr::Var("xVar90".to_string())),
                        rhs: Box::new(PreHirExpr::Const(-1, int(16))),
                        ty: NirType::Bool,
                    },
                    then_body: vec![PreHirStmt::Break].into(),
                    else_body: Vec::new().into(),
                },
                PreHirStmt::Expr(
                    PreHirExpr::Var("body_value".to_string()),
                    Default::default(),
                ),
            ]
            .into(),
        }],
        ..Default::default()
    };

    assert!(inline_loop_condition_trailing_temps(&mut func));
    let PreHirStmt::While { cond, body, .. } = &func.body[0] else {
        panic!("expected while");
    };
    assert_eq!(body.len(), 1);
    assert!(matches!(
        cond,
        PreHirExpr::Unary { expr, .. } if matches!(
            expr.as_ref(),
            PreHirExpr::Binary { lhs, .. }
                if matches!(lhs.as_ref(), PreHirExpr::Load { .. })
        )
    ));
    assert!(!expr_mentions_var(cond, "iVar55"));
    assert!(!expr_mentions_var(cond, "xVar86"));
    assert!(!expr_mentions_var(cond, "xVar90"));
}

#[test]
fn inline_loop_header_temp_keeps_value_read_after_guard() {
    let mut func = PreHirFunction {
        name: "test_loop_header_live_temp".to_string(),
        body: vec![PreHirStmt::While {
            origin: Default::default(),
            cond: PreHirExpr::Const(1, int(32)),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("xVar90".to_string()),
                    rhs: PreHirExpr::Load {
                        ptr: Box::new(PreHirExpr::Var("table_entry".to_string())),
                        ty: int(16),
                    },
                },
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("xVar90".to_string()),
                    then_body: vec![PreHirStmt::Break].into(),
                    else_body: Vec::new().into(),
                },
                PreHirStmt::Expr(PreHirExpr::Var("xVar90".to_string()), Default::default()),
            ]
            .into(),
        }],
        ..Default::default()
    };

    assert!(!inline_loop_condition_trailing_temps(&mut func));
    let PreHirStmt::While { cond, body, .. } = &func.body[0] else {
        panic!("expected while");
    };
    assert!(matches!(cond, PreHirExpr::Const(1, _)));
    assert_eq!(body.len(), 3);
}

#[test]
fn inline_loop_header_temp_keeps_side_effecting_call() {
    let mut func = PreHirFunction {
        name: "test_loop_header_call".to_string(),
        body: vec![PreHirStmt::While {
            origin: Default::default(),
            cond: PreHirExpr::Const(1, int(32)),
            body: vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("xVar90".to_string()),
                    rhs: PreHirExpr::Call {
                        origin: None,
                        target: "next_item".to_string(),
                        args: Vec::new(),
                        ty: int(64),
                    },
                },
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("xVar90".to_string()),
                    then_body: vec![PreHirStmt::Break].into(),
                    else_body: Vec::new().into(),
                },
            ]
            .into(),
        }],
        ..Default::default()
    };

    assert!(!inline_loop_condition_trailing_temps(&mut func));
    let PreHirStmt::While { cond, body, .. } = &func.body[0] else {
        panic!("expected while");
    };
    assert!(matches!(cond, PreHirExpr::Const(1, _)));
    assert_eq!(body.len(), 2);
}

#[test]
fn inline_single_use_temps_keeps_unknown_call_out_of_predicate() {
    let mut stmts = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("xVar0".to_string()),
            rhs: PreHirExpr::Call {
                origin: None,
                target: "unknown_helper".to_string(),
                args: vec![PreHirExpr::Var("param_1".to_string())],
                ty: int(32),
            },
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("xVar0".to_string()),
            then_body: Vec::new().into(),
            else_body: Vec::new().into(),
        },
    ];

    assert!(!inline_single_use_temps(&mut stmts, &HashSet::default()));
    assert_eq!(stmts.len(), 2);
}

/// `xVar0 = C; if (c) { t = *(xVar0 + 1); while (t) { f(xVar0);
/// xVar0 = xVar0 + 2; t = *(xVar0 + 1); } }` -- every use sits inside the
/// `if`, so it looked like one inline target, but the loop inside redefines
/// `xVar0` and every later iteration reads the new value. Substituting `C`
/// froze the pointer (and then dropped the update as dead): a SAILR-structured
/// table scan (`movsx edx,[rcx+2]; add rcx,2` in a loop) became an infinite
/// loop over its first entry.
#[test]
fn inline_single_use_temps_does_not_inline_into_a_statement_that_redefines_the_temp() {
    let var = |n: &str| PreHirExpr::Var(n.to_string());
    let assign = |n: &str, rhs: PreHirExpr| PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var(n.to_string()),
        rhs,
    };
    let plus = |n: &str, k: i64| PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(var(n)),
        rhs: Box::new(PreHirExpr::Const(k, int(64))),
        ty: int(64),
    };
    let load = |e: PreHirExpr| PreHirExpr::Load {
        ptr: Box::new(e),
        ty: int(8),
    };
    let mut stmts = vec![
        assign("xVar0", PreHirExpr::Const(531_584, int(64))),
        PreHirStmt::If {
            origin: Default::default(),
            cond: var("c"),
            then_body: vec![
                assign("t", load(plus("xVar0", 1))),
                PreHirStmt::While {
                    origin: Default::default(),
                    cond: var("t"),
                    body: vec![
                        PreHirStmt::Expr(
                            PreHirExpr::Call {
                                origin: None,
                                target: "f".to_string(),
                                args: vec![var("xVar0")],
                                ty: int(32),
                            },
                            Default::default(),
                        ),
                        assign("xVar0", plus("xVar0", 2)),
                        assign("t", load(plus("xVar0", 1))),
                    ]
                    .into(),
                },
            ]
            .into(),
            else_body: Vec::new().into(),
        },
    ];

    inline_single_use_temps(&mut stmts, &HashSet::default());

    assert!(
        matches!(
            &stmts[0],
            PreHirStmt::Assign { lhs: PreHirLValue::Var(name), rhs: PreHirExpr::Const(531_584, _), .. }
                if name == "xVar0"
        ),
        "the definition must stay: the loop reads and redefines xVar0\n{stmts:#?}"
    );
    let text = format!("{stmts:?}");
    assert!(
        text.contains("Assign { lhs: Var(\"xVar0\"), rhs: Binary { op: Add, lhs: Var(\"xVar0\")"),
        "the loop-carried update must still read xVar0\n{stmts:#?}"
    );
}

/// The adjacent-copy form of the same hole: `xVar0 = C;` directly before an
/// `if` whose loop redefines `xVar0` must not be folded into the `if`.
#[test]
fn collapse_adjacent_pure_copy_into_if_keeps_a_copy_the_if_redefines() {
    let var = |n: &str| PreHirExpr::Var(n.to_string());
    let next = PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var("xVar0".to_string()),
        rhs: PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(var("xVar0")),
            rhs: Box::new(PreHirExpr::Const(2, int(64))),
            ty: int(64),
        },
    };
    let mut stmts = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("xVar0".to_string()),
            rhs: PreHirExpr::Const(7, int(64)),
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: var("c"),
            then_body: vec![PreHirStmt::While {
                origin: Default::default(),
                cond: var("k"),
                body: vec![
                    PreHirStmt::Expr(
                        PreHirExpr::Call {
                            origin: None,
                            target: "f".to_string(),
                            args: vec![var("xVar0")],
                            ty: int(32),
                        },
                        Default::default(),
                    ),
                    next,
                ]
                .into(),
            }]
            .into(),
            else_body: Vec::new().into(),
        },
    ];

    assert!(
        !collapse_adjacent_pure_copy_into_if(&mut stmts),
        "{stmts:#?}"
    );
    assert_eq!(stmts.len(), 2);
}

/// #1985: `iVar1 = (ushort)x` with `iVar1: int` holds a zero extension.
/// Inlining it under the signed widening `(int)iVar1` must keep that
/// extension, because a widening cast in this IR extends by its destination's
/// signedness: a bare `(int)(ushort)x` is a sign extension.
#[test]
fn inlining_keeps_the_extension_a_wider_binding_held() {
    let signed_int = NirType::Int {
        bits: 32,
        signed: true,
    };
    let narrow = PreHirExpr::Cast {
        ty: int(16),
        expr: Box::new(PreHirExpr::Var("x".to_string())),
    };
    let body = |use_cast: NirType| {
        vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("iVar1".to_string()),
                rhs: narrow.clone(),
            },
            PreHirStmt::Return(
                Some(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Sar,
                    lhs: Box::new(PreHirExpr::Cast {
                        ty: use_cast,
                        expr: Box::new(PreHirExpr::Var("iVar1".to_string())),
                    }),
                    rhs: Box::new(PreHirExpr::Const(8, int(32))),
                    ty: signed_int.clone(),
                }),
                Default::default(),
            ),
        ]
    };
    let shifted = |stmts: &[PreHirStmt]| -> PreHirExpr {
        let [
            PreHirStmt::Return(
                Some(PreHirExpr::Binary {
                    op: PreHirBinaryOp::Sar,
                    lhs,
                    ..
                }),
                _,
            ),
        ] = stmts
        else {
            panic!("expected one return of a shift, got {stmts:?}");
        };
        (**lhs).clone()
    };
    let bindings: crate::HashMap<String, NirType> = [("iVar1".to_string(), signed_int.clone())]
        .into_iter()
        .collect();

    let mut stmts = body(signed_int.clone());
    assert!(inline_single_use_temps_with_bindings(
        &mut stmts,
        &HashSet::default(),
        Some(&bindings)
    ));
    assert_eq!(
        shifted(&stmts),
        PreHirExpr::Cast {
            ty: signed_int.clone(),
            expr: Box::new(PreHirExpr::Cast {
                ty: int(32),
                expr: Box::new(narrow.clone()),
            }),
        }
    );

    // Negative control: an unsigned widening reads the zero extension either
    // way, so the use is inlined as before.
    let mut stmts = body(int(32));
    assert!(inline_single_use_temps_with_bindings(
        &mut stmts,
        &HashSet::default(),
        Some(&bindings)
    ));
    assert_eq!(
        shifted(&stmts),
        PreHirExpr::Cast {
            ty: int(32),
            expr: Box::new(narrow.clone()),
        }
    );
}

/// `xVar0: long long = a | b` of `unsigned long long` inlined into a signed
/// 128-bit operand or a remainder must still be read as the `long long` it was
/// assigned to.
#[test]
fn inlining_keeps_how_c_reads_a_computed_binding() {
    let sized = |bits, signed| NirType::Int { bits, signed };
    let (u64_ty, i64_ty, i128_ty) = (sized(64, false), sized(64, true), sized(128, true));
    let value = PreHirExpr::Binary {
        op: PreHirBinaryOp::Or,
        lhs: Box::new(PreHirExpr::Var("a".to_string())),
        rhs: Box::new(PreHirExpr::Var("b".to_string())),
        ty: u64_ty.clone(),
    };
    let var = || PreHirExpr::Var("xVar0".to_string());
    let cast = |ty: &NirType, expr: PreHirExpr| PreHirExpr::Cast {
        ty: ty.clone(),
        expr: Box::new(expr),
    };
    let bindings: crate::HashMap<String, NirType> = [
        ("xVar0".to_string(), i64_ty.clone()),
        ("a".to_string(), u64_ty.clone()),
        ("b".to_string(), u64_ty.clone()),
    ]
    .into_iter()
    .collect();
    let inlined = |read: PreHirExpr| {
        let mut stmts = vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var("xVar0".to_string()),
                rhs: value.clone(),
            },
            PreHirStmt::Return(Some(read), Default::default()),
        ];
        assert!(inline_single_use_temps_with_bindings(
            &mut stmts,
            &HashSet::default(),
            Some(&bindings)
        ));
        let [PreHirStmt::Return(Some(read), _)] = stmts.as_slice() else {
            panic!("expected one return, got {stmts:?}");
        };
        read.clone()
    };

    assert_eq!(
        inlined(cast(&i128_ty, var())),
        cast(&i128_ty, cast(&i64_ty, value.clone()))
    );
    let remainder = |lhs| PreHirExpr::Binary {
        op: PreHirBinaryOp::Mod,
        lhs: Box::new(lhs),
        rhs: Box::new(PreHirExpr::Const(16, i64_ty.clone())),
        ty: i64_ty.clone(),
    };
    assert_eq!(
        inlined(remainder(var())),
        remainder(cast(&i64_ty, value.clone()))
    );
    // Negative control: an unsigned widening reads the value as C does.
    let u128_ty = sized(128, false);
    assert_eq!(
        inlined(cast(&u128_ty, var())),
        cast(&u128_ty, value.clone())
    );
}

/// `uVar0: uint = (int)(char)b` (`movsbl`) zero-extends into 64 bits
/// (`(ulong)uVar0`): inlined, the 32 bits are `uint`, or C extends by the
/// sign of the `char` again.
#[test]
fn inlining_a_sign_extension_into_an_unsigned_binding_keeps_its_width() {
    let sized = |bits, signed| NirType::Int { bits, signed };
    let (u32_ty, u64_ty) = (sized(32, false), sized(64, false));
    let cast = |ty: &NirType, expr: PreHirExpr| PreHirExpr::Cast {
        ty: ty.clone(),
        expr: Box::new(expr),
    };
    let value = cast(
        &sized(32, true),
        cast(&sized(8, true), PreHirExpr::Var("b".to_string())),
    );
    let mut stmts = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("uVar0".to_string()),
            rhs: value.clone(),
        },
        PreHirStmt::Return(
            Some(cast(&u64_ty, PreHirExpr::Var("uVar0".to_string()))),
            Default::default(),
        ),
    ];
    let bindings: crate::HashMap<String, NirType> = [("uVar0".to_string(), u32_ty.clone())]
        .into_iter()
        .collect();
    assert!(inline_single_use_temps_with_bindings(
        &mut stmts,
        &HashSet::default(),
        Some(&bindings)
    ));
    let [PreHirStmt::Return(Some(read), _)] = stmts.as_slice() else {
        panic!("expected one return, got {stmts:?}");
    };
    assert_eq!(*read, cast(&u64_ty, cast(&u32_ty, value)));
}

/// A list of 32 statements or more has its sequential use counts read from a
/// mention index. It must inline exactly what the same statements inline in
/// lists short enough to be walked.
#[test]
fn inline_single_use_temps_treats_a_long_list_as_it_treats_short_ones() {
    let var = |n: String| PreHirExpr::Var(n);
    let assign = |n: String, rhs: PreHirExpr| PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var(n),
        rhs,
    };
    let add = |lhs: PreHirExpr, rhs: PreHirExpr| PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: int(32),
    };
    // Four shapes over names of their own, so one group's counts say nothing
    // about another's.
    let group = |i: usize| -> Vec<PreHirStmt> {
        let (t, a, b, c) = (
            format!("xVar{i}"),
            format!("a{i}"),
            format!("b{i}"),
            format!("c{i}"),
        );
        match i % 4 {
            // One reader: inlined.
            0 => vec![
                assign(t.clone(), var(a)),
                assign(b, add(var(t), PreHirExpr::Const(1, int(32)))),
            ],
            // One reader reading twice: inlined, both reads.
            1 => vec![
                assign(t.clone(), var(a)),
                assign(b, add(var(t.clone()), var(t))),
            ],
            // Two readers: kept.
            2 => vec![
                assign(t.clone(), var(a)),
                assign(b, add(var(t.clone()), PreHirExpr::Const(1, int(32)))),
                assign(c, add(var(t), PreHirExpr::Const(2, int(32)))),
            ],
            // Assigned again after its reader: the first copy has one
            // reader before the redefinition and another after it.
            _ => vec![
                assign(t.clone(), var(a.clone())),
                assign(b, add(var(t.clone()), PreHirExpr::Const(1, int(32)))),
                assign(t.clone(), add(var(a), PreHirExpr::Const(3, int(32)))),
                assign(c, add(var(t), PreHirExpr::Const(2, int(32)))),
            ],
        }
    };
    let groups: Vec<Vec<PreHirStmt>> = (0..24).map(group).collect();

    let mut long: Vec<PreHirStmt> = groups.iter().flatten().cloned().collect();
    assert!(long.len() >= 32, "{} statements", long.len());
    assert!(inline_single_use_temps(&mut long, &HashSet::default()));

    let mut inlined_groups = 0;
    let short: Vec<PreHirStmt> = groups
        .into_iter()
        .flat_map(|mut group| {
            assert!(group.len() < 32);
            inlined_groups += usize::from(inline_single_use_temps(&mut group, &HashSet::default()));
            group
        })
        .collect();
    assert!(
        (12..24).contains(&inlined_groups),
        "some groups inline and some do not: {inlined_groups}"
    );
    assert_eq!(long, short, "{long:#?}");
}
