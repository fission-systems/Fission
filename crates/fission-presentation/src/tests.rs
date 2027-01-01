//! Tree-only tests of the presentation passes: they inspect the polished
//! `HirFunction` (or a pass helper's result) directly. Tests that assert on the
//! printed C live with the printer in `fission-pcode/src/render/presentation_tests.rs`.

use super::*;
use crate::condition_normalization::canonicalize_conditions_in_expr;
use fission_midend_core::ir::NirBinding;

fn int_ty(bits: u32, signed: bool) -> NirType {
    NirType::Int { bits, signed }
}

#[test]
fn batched_use_counts_match_per_variable_counts_in_nested_statements() {
    let ty = int_ty(32, true);
    let stmts = [HirStmt::For {
        origin: Default::default(),
        init: Some(Box::new(HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("index".into()),
            rhs: HirExpr::Const(0, ty.clone()),
        })),
        cond: Some(HirExpr::Var("more".into())),
        update: Some(Box::new(HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("index".into()),
            rhs: HirExpr::Var("index".into()),
        })),
        body: vec![HirStmt::If {
            origin: Default::default(),
            cond: HirExpr::Var("more".into()),
            then_body: vec![HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Deref {
                    ptr: Box::new(HirExpr::Var("destination".into())),
                    ty,
                },
                rhs: HirExpr::AddressOfLocal("local".into()),
            }],
            else_body: vec![HirStmt::Return(
                Some(HirExpr::Var("index".into())),
                Default::default(),
            )],
        }],
    }];
    let mut uses = HashMap::new();
    count_all_uses_in_stmts(&stmts, &mut uses);
    assert_eq!(uses.len(), 4);
    for name in ["index", "more", "destination", "local", "unused"] {
        assert_eq!(
            uses.get(name).copied().unwrap_or(0),
            count_uses_in_stmts(&stmts, name),
            "{name}"
        );
    }
}

fn local(name: &str) -> NirBinding {
    NirBinding {
        name: name.into(),
        ty: int_ty(32, true),
        surface_type_name: None,
        origin: Some(NirBindingOrigin::Temp),
        initializer: None,
    }
}

fn param(name: &str) -> NirBinding {
    NirBinding {
        name: name.into(),
        ty: int_ty(32, true),
        surface_type_name: None,
        origin: Some(NirBindingOrigin::ParamIndex(0)),
        initializer: None,
    }
}

/// `g = g - 1; return g;` with `g` a global: folding the pair into
/// `return g - 1;` deletes the store the program makes. Two passes did
/// that; the invariant check then restored the whole pre-polish tree, so
/// the store survived only by giving up every other presentation fold.
#[test]
fn return_folds_keep_a_store_to_a_global() {
    let ty = int_ty(32, true);
    let body = vec![
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("g".into()),
            rhs: HirExpr::Binary {
                op: HirBinaryOp::Sub,
                lhs: Box::new(HirExpr::Var("g".into())),
                rhs: Box::new(HirExpr::Const(1, ty.clone())),
                ty: ty.clone(),
            },
        },
        HirStmt::Return(Some(HirExpr::Var("g".into())), Default::default()),
    ];
    let globals: HashSet<String> = ["g".to_string()].into_iter().collect();
    let mut collapsed = body.clone();
    collapse_trivial_assign_returns(&mut collapsed, &globals, &HashMap::new(), None);
    assert_eq!(collapsed, body, "collapse_trivial_assign_returns");
    let mut joined = body.clone();
    fold_redundant_select_return_join(&mut joined, &globals);
    assert_eq!(joined, body, "fold_redundant_select_return_join");
    // Control: for a local the same pair folds.
    let none = HashSet::new();
    let mut local_fold = body.clone();
    assert!(collapse_trivial_assign_returns(
        &mut local_fold,
        &none,
        &HashMap::new(),
        None,
    ));
    let mut local_join = body;
    assert!(fold_redundant_select_return_join(&mut local_join, &none));
}

#[test]
fn hir_presentation_keeps_a_write_to_a_stack_slot_nothing_reads_by_name() {
    // A stack slot's store is observable through a pointer into the
    // frame, so an unread *name* is not evidence the write is dead --
    // `main` builds a six-byte string across two slots and passes the
    // address of the first.
    //
    // The binding arrives with a `Temp` origin on purpose: that is what a
    // slot looks like here once a name-based liveness pass has pruned it
    // and `rescue_undeclared_bindings` has put it back, which is exactly
    // how the second half of that string was lost. The name is all that is
    // left to recognise it by.
    let mut func = HirFunction {
        name: "f".into(),
        params: vec![],
        locals: vec![local("local_2"), local("x")],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("local_2".into()),
                rhs: HirExpr::Const(111, int_ty(32, true)),
            },
            HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
        ],
        ..Default::default()
    };
    apply_hir_presentation_with_globals(&mut func, &HashSet::new());
    assert!(
        func.body.iter().any(|stmt| matches!(
            stmt,
            HirStmt::Assign {
                lhs: HirLValue::Var(name),
                ..
            } if name == "local_2"
        )),
        "the write to a stack slot must survive:\n{:?}",
        func.body
    );
}

#[test]
fn hir_presentation_keeps_a_write_to_a_global_nothing_reads() {
    // A store to a global is the observable effect, whether or not this
    // function reads it back -- the dead-assignment pass reasons about
    // values and would otherwise delete it from the emitted C.
    let mut func = HirFunction {
        name: "f".into(),
        params: vec![param("x")],
        locals: vec![],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("max_flush_loops".into()),
                rhs: HirExpr::Var("x".into()),
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("dead_local".into()),
                rhs: HirExpr::Var("x".into()),
            },
            HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
        ],
        ..Default::default()
    };
    let globals: HashSet<String> = ["max_flush_loops".to_string()].into_iter().collect();
    apply_hir_presentation_with_globals(&mut func, &globals);
    let assigns: Vec<&str> = func
        .body
        .iter()
        .filter_map(|stmt| match stmt {
            HirStmt::Assign {
                lhs: HirLValue::Var(name),
                ..
            } => Some(name.as_str()),
            _ => None,
        })
        .collect();
    assert!(assigns.contains(&"max_flush_loops"), "{assigns:?}");
    assert!(!assigns.contains(&"dead_local"), "{assigns:?}");
}

#[test]
fn hir_presentation_drops_unused_home_local() {
    let mut func = HirFunction {
        name: "f".into(),
        params: vec![],
        locals: vec![
            NirBinding {
                name: "home_0".into(),
                ty: int_ty(64, false),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            },
            local("x"),
        ],
        return_type: int_ty(32, true),
        body: vec![HirStmt::Return(
            Some(HirExpr::Var("x".into())),
            Default::default(),
        )],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    assert!(func.locals.iter().all(|b| b.name != "home_0"));
    assert!(func.locals.iter().any(|b| b.name == "x"));
}

/// Regression test for the bin_000.elf finding: a variable referenced
/// only inside a do-while loop's condition (`while (r15 != rax)`, never
/// elsewhere in the body) must keep its declaration. `collect_used_names_stmt`
/// used to match `While`/`DoWhile` as `{ body, .. }`, silently discarding
/// the `cond` field, so `drop_unused_presentation_locals` pruned the
/// declaration while the renderer still printed the condition
/// referencing it -- producing HIR that referenced an undeclared
/// variable.
#[test]
fn hir_presentation_keeps_local_referenced_only_in_dowhile_condition() {
    let mut func = HirFunction {
        name: "f".into(),
        params: vec![],
        locals: vec![local("guard"), local("cursor")],
        return_type: int_ty(32, true),
        body: vec![HirStmt::DoWhile {
            origin: Default::default(),
            body: vec![HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("cursor".into()),
                rhs: HirExpr::Binary {
                    op: fission_midend_core::ir::HirBinaryOp::Add,
                    lhs: Box::new(HirExpr::Var("cursor".into())),
                    rhs: Box::new(HirExpr::Const(1, int_ty(32, true))),
                    ty: int_ty(32, true),
                },
            }],
            cond: HirExpr::Binary {
                op: fission_midend_core::ir::HirBinaryOp::Ne,
                lhs: Box::new(HirExpr::Var("guard".into())),
                rhs: Box::new(HirExpr::Var("cursor".into())),
                ty: int_ty(32, true),
            },
        }],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    assert!(
        func.locals.iter().any(|b| b.name == "guard"),
        "local used only in a do-while condition must keep its declaration"
    );
}

/// A local read only by another local's initializer (subvariable flow's
/// `int x_sub32 = (uint)x;`) is referenced: the initializer is printed with the
/// declaration. Dropping `x` left the emitted C reading an undeclared variable.
/// A local read only by the initializer of a *dropped* local is not referenced.
#[test]
fn hir_presentation_keeps_local_read_only_by_a_kept_initializer() {
    let mut narrow = local("x_sub32");
    narrow.initializer = Some(HirExpr::Cast {
        ty: int_ty(32, false),
        expr: Box::new(HirExpr::Var("x".into())),
    });
    let mut dead = local("dead");
    dead.initializer = Some(HirExpr::Var("only_for_dead".into()));
    let mut func = HirFunction {
        name: "f".into(),
        params: vec![],
        locals: vec![local("x"), narrow, dead, local("only_for_dead")],
        return_type: int_ty(32, true),
        body: vec![HirStmt::Return(
            Some(HirExpr::Var("x_sub32".into())),
            Default::default(),
        )],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let names: Vec<&str> = func.locals.iter().map(|b| b.name.as_str()).collect();
    assert_eq!(names, vec!["x", "x_sub32"]);
}

#[test]
fn hir_presentation_keeps_snapshot_used_after_loop_cursor_update() {
    // `end = data + length` is evaluated once before the loop.  The
    // cursor changes in the loop body, so replacing the condition's
    // `end` use with its RHS would turn an entry-owned bound into a
    // per-iteration `data + length` expression.
    let mut func = HirFunction {
        name: "bounded_scan".into(),
        params: vec![param("data"), param("length")],
        locals: vec![local("end")],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("end".into()),
                rhs: HirExpr::Binary {
                    op: HirBinaryOp::Add,
                    lhs: Box::new(HirExpr::Var("data".into())),
                    rhs: Box::new(HirExpr::Var("length".into())),
                    ty: int_ty(32, false),
                },
            },
            HirStmt::DoWhile {
                origin: Default::default(),
                body: vec![HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("data".into()),
                    rhs: HirExpr::Binary {
                        op: HirBinaryOp::Add,
                        lhs: Box::new(HirExpr::Var("data".into())),
                        rhs: Box::new(HirExpr::Const(1, int_ty(32, false))),
                        ty: int_ty(32, false),
                    },
                }],
                cond: HirExpr::Binary {
                    op: HirBinaryOp::Ne,
                    lhs: Box::new(HirExpr::Var("data".into())),
                    rhs: Box::new(HirExpr::Var("end".into())),
                    ty: NirType::Bool,
                },
            },
            HirStmt::Return(Some(HirExpr::Var("data".into())), Default::default()),
        ],
        ..Default::default()
    };

    apply_hir_presentation(&mut func);

    assert!(
        matches!(
            func.body.first(),
            Some(HirStmt::Assign {
                lhs: HirLValue::Var(name),
                ..
            }) if name == "end"
        ),
        "the loop-invariant snapshot assignment must remain: {:?}",
        func.body
    );
    let condition = match func.body.get(1) {
        Some(HirStmt::DoWhile { cond, .. }) => cond,
        other => panic!("expected do-while after presentation, got {other:?}"),
    };
    assert!(
        matches!(
            condition,
            HirExpr::Binary { rhs, .. }
                if matches!(rhs.as_ref(), HirExpr::Var(name) if name == "end")
        ),
        "the condition must keep the entry-owned snapshot, got {condition:?}"
    );
}

#[test]
fn hir_presentation_peels_identity_casts() {
    let mut func = HirFunction {
        name: "casts".into(),
        params: vec![param("param_1")],
        locals: vec![],
        return_type: int_ty(32, true),
        body: vec![HirStmt::Return(
            Some(HirExpr::Cast {
                ty: int_ty(32, true),
                expr: Box::new(HirExpr::Cast {
                    ty: int_ty(32, true),
                    expr: Box::new(HirExpr::Var("param_1".into())),
                }),
            }),
            Default::default(),
        )],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    match &func.body[0] {
        HirStmt::Return(Some(HirExpr::Var(n)), _) if n == "param_1" => {}
        other => panic!("expected return param_1 after cast peel, got {other:?}"),
    }
}

#[test]
fn condition_rewrite_pushes_demorgan_negation_into_conjunction() {
    // !(a == 0 && b == 0) -> !(a == 0) || !(b == 0) -> a != 0 || b != 0,
    // exercising De Morgan's push together with the existing !(x==0)
    // peel in the same fixed-point pass.
    let mut expr = HirExpr::Unary {
        op: HirUnaryOp::Not,
        expr: Box::new(HirExpr::Binary {
            op: HirBinaryOp::LogicalAnd,
            lhs: Box::new(HirExpr::Binary {
                op: HirBinaryOp::Eq,
                lhs: Box::new(HirExpr::Var("a".into())),
                rhs: Box::new(HirExpr::Const(0, int_ty(32, true))),
                ty: NirType::Bool,
            }),
            rhs: Box::new(HirExpr::Binary {
                op: HirBinaryOp::Eq,
                lhs: Box::new(HirExpr::Var("b".into())),
                rhs: Box::new(HirExpr::Const(0, int_ty(32, true))),
                ty: NirType::Bool,
            }),
            ty: NirType::Bool,
        }),
        ty: NirType::Bool,
    };
    while canonicalize_conditions_in_expr(&mut expr, &HashSet::new()) {}
    assert_eq!(
        expr,
        HirExpr::Binary {
            op: HirBinaryOp::LogicalOr,
            lhs: Box::new(HirExpr::Binary {
                op: HirBinaryOp::Ne,
                lhs: Box::new(HirExpr::Var("a".into())),
                rhs: Box::new(HirExpr::Const(0, int_ty(32, true))),
                ty: NirType::Bool,
            }),
            rhs: Box::new(HirExpr::Binary {
                op: HirBinaryOp::Ne,
                lhs: Box::new(HirExpr::Var("b".into())),
                rhs: Box::new(HirExpr::Const(0, int_ty(32, true))),
                ty: NirType::Bool,
            }),
            ty: NirType::Bool,
        }
    );
}

#[test]
fn condition_rewrite_turns_bitwise_or_zero_check_into_logical_form() {
    // (a | b) == 0 -> (a == 0) && (b == 0); a flags-mask check reads as
    // boolean logic instead of a bitwise compare.
    let mut expr = HirExpr::Binary {
        op: HirBinaryOp::Eq,
        lhs: Box::new(HirExpr::Binary {
            op: HirBinaryOp::Or,
            lhs: Box::new(HirExpr::Var("a".into())),
            rhs: Box::new(HirExpr::Var("b".into())),
            ty: int_ty(32, false),
        }),
        rhs: Box::new(HirExpr::Const(0, int_ty(32, false))),
        ty: NirType::Bool,
    };
    assert!(canonicalize_conditions_in_expr(&mut expr, &HashSet::new()));
    assert_eq!(
        expr,
        HirExpr::Binary {
            op: HirBinaryOp::LogicalAnd,
            lhs: Box::new(HirExpr::Binary {
                op: HirBinaryOp::Eq,
                lhs: Box::new(HirExpr::Var("a".into())),
                rhs: Box::new(HirExpr::Const(0, int_ty(32, false))),
                ty: NirType::Bool,
            }),
            rhs: Box::new(HirExpr::Binary {
                op: HirBinaryOp::Eq,
                lhs: Box::new(HirExpr::Var("b".into())),
                rhs: Box::new(HirExpr::Const(0, int_ty(32, false))),
                ty: NirType::Bool,
            }),
            ty: NirType::Bool,
        }
    );
}

#[test]
fn condition_rewrite_removes_redundant_ite_comparison() {
    // (cond ? 1 : 0) == 1 -> cond; (cond ? 1 : 0) == 0 -> !cond.
    let select = |cond: &str| HirExpr::Select {
        cond: Box::new(HirExpr::Var(cond.into())),
        then_expr: Box::new(HirExpr::Const(1, int_ty(32, true))),
        else_expr: Box::new(HirExpr::Const(0, int_ty(32, true))),
        ty: int_ty(32, true),
    };

    let mut eq_true = HirExpr::Binary {
        op: HirBinaryOp::Eq,
        lhs: Box::new(select("cond")),
        rhs: Box::new(HirExpr::Const(1, int_ty(32, true))),
        ty: NirType::Bool,
    };
    assert!(canonicalize_conditions_in_expr(
        &mut eq_true,
        &HashSet::new()
    ));
    assert_eq!(eq_true, HirExpr::Var("cond".into()));

    let mut eq_false = HirExpr::Binary {
        op: HirBinaryOp::Eq,
        lhs: Box::new(select("cond")),
        rhs: Box::new(HirExpr::Const(0, int_ty(32, true))),
        ty: NirType::Bool,
    };
    assert!(canonicalize_conditions_in_expr(
        &mut eq_false,
        &HashSet::new()
    ));
    assert_eq!(
        eq_false,
        HirExpr::Unary {
            op: HirUnaryOp::Not,
            expr: Box::new(HirExpr::Var("cond".into())),
            ty: NirType::Bool,
        }
    );

    // Tautology / contradiction when both select arms equal the compared constant:
    // (cond ? 5 : 5) == 5 -> 1 (true), (cond ? 5 : 5) != 5 -> 0 (false).
    let same_select = || HirExpr::Select {
        cond: Box::new(HirExpr::Const(0, NirType::Bool)),
        then_expr: Box::new(HirExpr::Const(5, int_ty(32, true))),
        else_expr: Box::new(HirExpr::Const(5, int_ty(32, true))),
        ty: int_ty(32, true),
    };
    let mut tautology = HirExpr::Binary {
        op: HirBinaryOp::Eq,
        lhs: Box::new(same_select()),
        rhs: Box::new(HirExpr::Const(5, int_ty(32, true))),
        ty: NirType::Bool,
    };
    assert!(canonicalize_conditions_in_expr(
        &mut tautology,
        &HashSet::new()
    ));
    assert_eq!(tautology, HirExpr::Const(1, NirType::Bool));

    let mut contradiction = HirExpr::Binary {
        op: HirBinaryOp::Ne,
        lhs: Box::new(same_select()),
        rhs: Box::new(HirExpr::Const(5, int_ty(32, true))),
        ty: NirType::Bool,
    };
    assert!(canonicalize_conditions_in_expr(
        &mut contradiction,
        &HashSet::new()
    ));
    assert_eq!(contradiction, HirExpr::Const(0, NirType::Bool));
}

#[test]
fn condition_rewrite_preserves_bitwise_or_with_side_effects() {
    let call_b = HirExpr::Call {
        origin: None,
        target: "query_state".into(),
        args: Vec::new(),
        ty: int_ty(32, false),
    };
    let mut expr = HirExpr::Binary {
        op: HirBinaryOp::Ne,
        lhs: Box::new(HirExpr::Binary {
            op: HirBinaryOp::Or,
            lhs: Box::new(HirExpr::Var("status".into())),
            rhs: Box::new(call_b),
            ty: int_ty(32, false),
        }),
        rhs: Box::new(HirExpr::Const(0, int_ty(32, false))),
        ty: NirType::Bool,
    };
    let original = expr.clone();
    assert!(!canonicalize_conditions_in_expr(&mut expr, &HashSet::new()));
    assert_eq!(expr, original);
}

fn select_cmp(op: HirBinaryOp, then_expr: HirExpr, else_expr: HirExpr, k: i64) -> HirExpr {
    HirExpr::Binary {
        op,
        lhs: Box::new(HirExpr::Select {
            cond: Box::new(HirExpr::Var("c".into())),
            then_expr: Box::new(then_expr),
            else_expr: Box::new(else_expr),
            ty: int_ty(32, true),
        }),
        rhs: Box::new(HirExpr::Const(k, int_ty(32, true))),
        ty: NirType::Bool,
    }
}

#[test]
fn condition_rewrite_keeps_select_compare_when_other_arm_is_not_a_constant() {
    // `(c ? 5 : x) == 5` is true when c is false and x == 5, so it is not `c`.
    let konst = || HirExpr::Const(5, int_ty(32, true));
    let var = || HirExpr::Var("x".into());
    for (op, then_expr, else_expr) in [
        (HirBinaryOp::Eq, konst(), var()),
        (HirBinaryOp::Eq, var(), konst()),
        (HirBinaryOp::Ne, konst(), var()),
        (HirBinaryOp::Ne, var(), konst()),
    ] {
        let mut expr = select_cmp(op, then_expr, else_expr, 5);
        let original = expr.clone();
        assert!(!canonicalize_conditions_in_expr(&mut expr, &HashSet::new()));
        assert_eq!(expr, original);
    }
}

#[test]
fn condition_rewrite_folds_select_compare_against_distinct_constants() {
    let c = |v: i64| HirExpr::Const(v, int_ty(32, true));
    let mut eq = select_cmp(HirBinaryOp::Eq, c(5), c(7), 5);
    assert!(canonicalize_conditions_in_expr(&mut eq, &HashSet::new()));
    assert_eq!(eq, HirExpr::Var("c".into()));

    let mut ne = select_cmp(HirBinaryOp::Ne, c(5), c(7), 5);
    assert!(canonicalize_conditions_in_expr(&mut ne, &HashSet::new()));
    assert!(matches!(
        ne,
        HirExpr::Unary {
            op: HirUnaryOp::Not,
            ..
        }
    ));
}

fn select(cond: HirExpr, then_expr: HirExpr, else_expr: HirExpr) -> HirExpr {
    HirExpr::Select {
        cond: Box::new(cond),
        then_expr: Box::new(then_expr),
        else_expr: Box::new(else_expr),
        ty: int_ty(32, true),
    }
}

fn const_i(v: i64) -> HirExpr {
    HirExpr::Const(v, int_ty(32, true))
}

/// Mid-body redefinition of the induction blocks for-fold (presentation-safe).
/// Use a non-pure mid assign so self-update fold cannot merge it into the tail.
#[test]
fn hir_presentation_does_not_for_fold_when_induction_reassigned_in_body() {
    let i32 = int_ty(32, true);
    let mut func = HirFunction {
        name: "messy".into(),
        params: vec![param("n")],
        locals: vec![local("i")],
        return_type: i32.clone(),
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("i".into()),
                rhs: HirExpr::Const(0, i32.clone()),
            },
            HirStmt::While {
                origin: Default::default(),
                cond: HirExpr::Binary {
                    op: HirBinaryOp::SLt,
                    lhs: Box::new(HirExpr::Var("i".into())),
                    rhs: Box::new(HirExpr::Var("n".into())),
                    ty: NirType::Bool,
                },
                body: vec![
                    HirStmt::Assign {
                        origin: Default::default(),
                        lhs: HirLValue::Var("i".into()),
                        rhs: HirExpr::Call {
                            origin: None,
                            target: "other".into(),
                            args: vec![],
                            ty: i32.clone(),
                        },
                    },
                    HirStmt::Assign {
                        origin: Default::default(),
                        lhs: HirLValue::Var("i".into()),
                        rhs: HirExpr::Binary {
                            op: HirBinaryOp::Add,
                            lhs: Box::new(HirExpr::Var("i".into())),
                            rhs: Box::new(HirExpr::Const(1, i32.clone())),
                            ty: i32.clone(),
                        },
                    },
                ],
            },
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    assert!(
        func.body.iter().any(|s| matches!(s, HirStmt::While { .. })),
        "must keep While when induction is reassigned mid-body: {:?}",
        func.body
    );
    assert!(
        !func.body.iter().any(|s| matches!(s, HirStmt::For { .. })),
        "must not emit For for messy induction: {:?}",
        func.body
    );
}

/// Seed unrelated to while condition must not fold.
#[test]
fn hir_presentation_does_not_for_fold_unrelated_seed() {
    let i32 = int_ty(32, true);
    let mut func = HirFunction {
        name: "unrelated".into(),
        params: vec![param("n")],
        locals: vec![local("x"), local("i")],
        return_type: i32.clone(),
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("x".into()),
                rhs: HirExpr::Const(0, i32.clone()),
            },
            HirStmt::While {
                origin: Default::default(),
                cond: HirExpr::Binary {
                    op: HirBinaryOp::SLt,
                    lhs: Box::new(HirExpr::Var("i".into())),
                    rhs: Box::new(HirExpr::Var("n".into())),
                    ty: NirType::Bool,
                },
                body: vec![HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("i".into()),
                    rhs: HirExpr::Binary {
                        op: HirBinaryOp::Add,
                        lhs: Box::new(HirExpr::Var("i".into())),
                        rhs: Box::new(HirExpr::Const(1, i32.clone())),
                        ty: i32.clone(),
                    },
                }],
            },
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    assert!(
        func.body.iter().any(|s| matches!(s, HirStmt::While { .. })),
        "unrelated seed must not become for-init: {:?}",
        func.body
    );
}

#[test]
fn goto_recovery_empty_fallthrough_does_not_conditionalize_following_code() {
    let i32 = int_ty(32, true);
    let mut func = HirFunction {
        name: "empty_fallthrough".into(),
        params: vec![param("c")],
        locals: vec![local("x")],
        return_type: i32.clone(),
        body: vec![
            HirStmt::If {
                origin: Default::default(),
                cond: HirExpr::Var("c".into()),
                then_body: vec![HirStmt::Goto("Ljoin".into())],
                else_body: vec![],
            },
            HirStmt::Label("Ljoin".into()),
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("x".into()),
                rhs: HirExpr::Const(42, i32.clone()),
            },
            HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    assert!(
        !func.body.iter().any(|s| matches!(s, HirStmt::If { .. })),
        "unconditional join after empty fallthrough must not be wrapped in If: {:?}",
        func.body
    );
    assert!(
        func.body
            .iter()
            .any(|s| matches!(s, HirStmt::Return(Some(_), _))),
        "unconditional return must remain at top level: {:?}",
        func.body
    );
}

#[test]
fn goto_recovery_while_preserves_lcond_when_externally_referenced() {
    let i32 = int_ty(32, true);
    let mut func = HirFunction {
        name: "external_lcond_ref".into(),
        params: vec![param("skip"), param("cond")],
        locals: vec![local("x")],
        return_type: i32.clone(),
        body: vec![
            HirStmt::If {
                origin: Default::default(),
                cond: HirExpr::Var("skip".into()),
                then_body: vec![HirStmt::Goto("Lcond".into())],
                else_body: vec![],
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("x".into()),
                rhs: HirExpr::Const(1, i32.clone()),
            },
            HirStmt::Goto("Lcond".into()),
            HirStmt::Label("Lbody".into()),
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("x".into()),
                rhs: HirExpr::Binary {
                    op: HirBinaryOp::Add,
                    lhs: Box::new(HirExpr::Var("x".into())),
                    rhs: Box::new(HirExpr::Const(1, i32.clone())),
                    ty: i32.clone(),
                },
            },
            HirStmt::Label("Lcond".into()),
            HirStmt::If {
                origin: Default::default(),
                cond: HirExpr::Var("cond".into()),
                then_body: vec![HirStmt::Goto("Lbody".into())],
                else_body: vec![],
            },
            HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    assert!(
        func.body
            .iter()
            .any(|s| matches!(s, HirStmt::Label(l) if l == "Lcond")),
        "Label(Lcond) must not be consumed while an external goto Lcond remains: {:?}",
        func.body
    );
}

#[test]
fn goto_recovery_does_not_rewrite_outer_lcond_inside_inner_loop_to_continue() {
    let i32 = int_ty(32, true);
    let mut func = HirFunction {
        name: "nested_outer_lcond".into(),
        params: vec![param("c1"), param("c2")],
        locals: vec![local("x")],
        return_type: i32.clone(),
        body: vec![
            HirStmt::Goto("Lcond".into()),
            HirStmt::Label("Lbody".into()),
            HirStmt::While {
                origin: Default::default(),
                cond: HirExpr::Var("c2".into()),
                body: vec![HirStmt::If {
                    origin: Default::default(),
                    cond: HirExpr::Var("c1".into()),
                    then_body: vec![HirStmt::Goto("Lcond".into())],
                    else_body: vec![],
                }],
            },
            HirStmt::Label("Lcond".into()),
            HirStmt::If {
                origin: Default::default(),
                cond: HirExpr::Var("c1".into()),
                then_body: vec![HirStmt::Goto("Lbody".into())],
                else_body: vec![],
            },
            HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    assert!(
        func.body
            .iter()
            .any(|s| matches!(s, HirStmt::Label(l) if l == "Lcond")),
        "outer Lcond jumped to from an inner loop must be preserved: {:?}",
        func.body
    );
    let inner_while = func
        .body
        .iter()
        .find_map(|s| match s {
            HirStmt::While { body, .. } => Some(body),
            _ => None,
        })
        .expect("inner while loop remains");
    assert!(
        !has_uncaptured_continue(inner_while),
        "outer goto Lcond inside inner while must not become inner Continue: {inner_while:?}"
    );
}

#[test]
fn fold_seed_while_to_for_rejects_uncaptured_continue_and_allows_inner_continue() {
    let i32 = int_ty(32, true);
    let cond = HirExpr::Binary {
        op: HirBinaryOp::SLt,
        lhs: Box::new(HirExpr::Var("i".into())),
        rhs: Box::new(HirExpr::Const(10, i32.clone())),
        ty: NirType::Bool,
    };
    let init = HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var("i".into()),
        rhs: HirExpr::Const(0, i32.clone()),
    };
    let step = HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var("i".into()),
        rhs: HirExpr::Binary {
            op: HirBinaryOp::Add,
            lhs: Box::new(HirExpr::Var("i".into())),
            rhs: Box::new(HirExpr::Const(1, i32)),
            ty: int_ty(32, true),
        },
    };

    let mut with_continue = HirFunction {
        name: "while_continue".into(),
        params: vec![param("flag")],
        locals: vec![local("i")],
        return_type: int_ty(32, true),
        body: vec![
            init.clone(),
            HirStmt::While {
                origin: Default::default(),
                cond: cond.clone(),
                body: vec![
                    HirStmt::If {
                        origin: Default::default(),
                        cond: HirExpr::Var("flag".into()),
                        then_body: vec![HirStmt::Continue],
                        else_body: vec![],
                    },
                    step.clone(),
                ],
            },
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut with_continue);
    assert!(
        with_continue
            .body
            .iter()
            .any(|s| matches!(s, HirStmt::While { .. })),
        "uncaptured Continue must keep While: {:?}",
        with_continue.body
    );

    let mut nested_continue = HirFunction {
        name: "inner_continue".into(),
        params: vec![param("flag")],
        locals: vec![local("i")],
        return_type: int_ty(32, true),
        body: vec![
            init,
            HirStmt::While {
                origin: Default::default(),
                cond,
                body: vec![
                    HirStmt::While {
                        origin: Default::default(),
                        cond: HirExpr::Var("flag".into()),
                        body: vec![HirStmt::Continue],
                    },
                    step,
                ],
            },
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut nested_continue);
    assert!(
        nested_continue
            .body
            .iter()
            .any(|s| matches!(s, HirStmt::For { .. })),
        "inner-loop Continue must still fold outer While into For: {:?}",
        nested_continue.body
    );
}

#[test]
fn trivial_assign_return_and_seed_if_do_not_fold_across_labels() {
    let i32 = int_ty(32, true);
    let mut ret_stmts = vec![
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("x".into()),
            rhs: HirExpr::Const(1, i32.clone()),
        },
        HirStmt::Label("L_ret".into()),
        HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
    ];
    assert!(
        !collapse_trivial_assign_returns(&mut ret_stmts, &HashSet::new(), &HashMap::new(), None),
        "return x must not fold across Label(L_ret): {ret_stmts:?}"
    );
    assert!(
        ret_stmts
            .iter()
            .any(|s| matches!(s, HirStmt::Return(Some(HirExpr::Var(v)), _) if v == "x")),
        "{ret_stmts:?}"
    );

    let mut seed_stmts = vec![
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("x".into()),
            rhs: HirExpr::Const(1, i32.clone()),
        },
        HirStmt::Label("L_mid".into()),
        HirStmt::If {
            origin: Default::default(),
            cond: HirExpr::Var("cond".into()),
            then_body: vec![HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("x".into()),
                rhs: HirExpr::Const(2, i32),
            }],
            else_body: vec![],
        },
    ];
    assert!(
        !fold_seed_if_overwrite_assign(&mut seed_stmts, &HashSet::new(), &HashMap::new()),
        "seed-if must not fold across Label(L_mid): {seed_stmts:?}"
    );
    assert!(
        seed_stmts
            .iter()
            .any(|s| matches!(s, HirStmt::Label(l) if l == "L_mid")),
        "{seed_stmts:?}"
    );
}

#[test]
fn hir_presentation_keeps_a_global_read_before_a_call_that_may_write_it() {
    // `t = g; y = f(); t = t + 1; return t + y;` -- `f` may store to `g`, so
    // folding the seed forward into `t = g + 1` after the call would read the
    // value `f` left, not the one `t` was given. Evaluating `g` has no
    // effect, but it is still a read of memory.
    let call = HirExpr::Call {
        origin: None,
        target: "f".into(),
        args: vec![],
        ty: int_ty(32, true),
    };
    let assign = |name: &str, rhs: HirExpr| HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var(name.into()),
        rhs,
    };
    let plus = |lhs: HirExpr, rhs: HirExpr| HirExpr::Binary {
        op: HirBinaryOp::Add,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: int_ty(32, true),
    };
    let mut func = HirFunction {
        name: "h".into(),
        params: vec![],
        locals: vec![local("t"), local("y"), local("g")],
        return_type: int_ty(32, true),
        body: vec![
            assign("t", HirExpr::Var("g".into())),
            assign("y", call),
            assign(
                "t",
                plus(
                    HirExpr::Var("t".into()),
                    HirExpr::Const(1, int_ty(32, true)),
                ),
            ),
            HirStmt::Return(
                Some(plus(HirExpr::Var("t".into()), HirExpr::Var("y".into()))),
                Default::default(),
            ),
        ],
        ..Default::default()
    };
    let globals: HashSet<String> = ["g".to_string()].into_iter().collect();
    apply_hir_presentation_with_globals(&mut func, &globals);
    let position = |found: &dyn Fn(&HirStmt) -> bool| func.body.iter().position(|s| found(s));
    let reads_g = position(&|stmt| match stmt {
        HirStmt::Assign { rhs, .. } => expr_mentions_var(rhs, "g"),
        HirStmt::Return(Some(expr), _) => expr_mentions_var(expr, "g"),
        _ => false,
    });
    let calls_f = position(&|stmt| {
        matches!(
            stmt,
            HirStmt::Assign {
                rhs: HirExpr::Call { .. },
                ..
            }
        )
    });
    assert!(
        reads_g.zip(calls_f).is_some_and(|(read, call)| read < call),
        "the read of `g` moved past the call: {:#?}",
        func.body
    );
}

// A read of a global is a memory read even though evaluating it has no
// effect: presentation may not drop it, merge it, make it conditional or move
// it past a store, any more than a `Load` (ADR 0011: same effects, same order).

/// `t = roundeven(x);` with `t` unread is dead when it is the user operation.
/// A call instruction to a program's function of that name stays.
#[test]
fn hir_presentation_drops_an_unread_rounding_operation_but_not_a_call() {
    let real = fission_midend_core::ir::CallOrigin {
        instruction_address: 0x1000,
        pcode_sequence: 0,
    };
    for name in ["roundeven", "round_to_integral"] {
        for (origin, calls) in [(None, 0), (Some(real), 1)] {
            let rounded = HirExpr::Call {
                origin,
                target: name.into(),
                args: vec![HirExpr::Var("x".into())],
                ty: NirType::Float { bits: 64 },
            };
            let mut func = HirFunction {
                name: "f".into(),
                params: vec![param("x")],
                locals: vec![local("t")],
                return_type: int_ty(32, true),
                body: vec![assign("t", rounded), ret(const_i(0))],
                ..Default::default()
            };
            let report = apply_hir_presentation_with_globals_reported(&mut func, &HashSet::new());
            assert!(!report.rolled_back, "{name}: {:?}", report.violation_codes);
            assert_eq!(
                format!("{:?}", func.body).matches("Call {").count(),
                calls,
                "{name} {origin:?}: {:#?}",
                func.body
            );
        }
    }
}

fn global_g() -> HashSet<String> {
    ["g".to_string()].into_iter().collect()
}

fn reads_of_g(func: &HirFunction) -> usize {
    count_uses_in_stmts(&func.body, "g")
}

fn assign(name: &str, rhs: HirExpr) -> HirStmt {
    HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var(name.into()),
        rhs,
    }
}

fn loop_clobber_ne_zero(var: &str) -> HirExpr {
    HirExpr::Binary {
        op: HirBinaryOp::Ne,
        lhs: Box::new(HirExpr::Var(var.into())),
        rhs: Box::new(HirExpr::Const(0, int_ty(32, true))),
        ty: NirType::Bool,
    }
}

fn loop_clobber_call(target: &str) -> HirExpr {
    HirExpr::Call {
        origin: None,
        target: target.into(),
        args: vec![],
        ty: int_ty(32, true),
    }
}

fn loop_clobber_assign(name: &str, rhs: HirExpr) -> HirStmt {
    HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var(name.into()),
        rhs,
    }
}

fn ret(expr: HirExpr) -> HirStmt {
    HirStmt::Return(Some(expr), Default::default())
}

fn g() -> HirExpr {
    HirExpr::Var("g".into())
}

#[test]
fn hir_presentation_keeps_an_unused_read_of_a_global() {
    // `t = g; return 0;`: the assignment is dead, the read is not.
    let mut func = HirFunction {
        name: "f".into(),
        locals: vec![local("t")],
        return_type: int_ty(32, true),
        body: vec![assign("t", g()), ret(const_i(0))],
        ..Default::default()
    };
    apply_hir_presentation_with_globals(&mut func, &global_g());
    assert_eq!(reads_of_g(&func), 1, "{:#?}", func.body);
}

#[test]
fn seed_folds_keep_stores_to_global_and_protected_memory_targets() {
    let ty = int_ty(32, true);
    let add_one = |name: &str| HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var(name.into()),
        rhs: HirExpr::Binary {
            op: HirBinaryOp::Add,
            lhs: Box::new(HirExpr::Var(name.into())),
            rhs: Box::new(HirExpr::Const(1, ty.clone())),
            ty: ty.clone(),
        },
    };
    let globals = HashSet::from(["g".to_string()]);

    let mut self_update = vec![assign("g", const_i(5)), add_one("g")];
    let self_before = self_update.clone();
    assert!(
        !fold_self_update_after_seed(&mut self_update, &globals, &globals),
        "a global seed update must keep both stores"
    );
    assert_eq!(self_update, self_before);

    let mut transform = vec![
        assign("g", HirExpr::Var("p".into())),
        assign(
            "g",
            HirExpr::Load {
                ptr: Box::new(HirExpr::Var("g".into())),
                ty: ty.clone(),
            },
        ),
    ];
    let transform_before = transform.clone();
    assert!(
        !fold_seed_transform(&mut transform, &globals, &globals),
        "a global transform seed must keep the seed store"
    );
    assert_eq!(transform, transform_before);

    // The real driver computes the protected set from the function too:
    // address-taken locals and stack slots are observable stores even when no
    // global name is involved. Moving the seed past `f()` would let `f` see
    // the old slot value through the pointer.
    for (target, take_address, stack_slot) in [
        ("x", true, false),
        ("slot", false, false),
        ("local_2", false, true),
    ] {
        let mut body = Vec::new();
        if take_address {
            body.push(assign("p", HirExpr::AddressOfLocal("x".into())));
        }
        body.push(assign(target, const_i(5)));
        body.push(assign(
            "y",
            HirExpr::Call {
                origin: None,
                target: "f".into(),
                args: vec![],
                ty: ty.clone(),
            },
        ));
        body.push(add_one(target));
        body.push(ret(HirExpr::Binary {
            op: HirBinaryOp::Add,
            lhs: Box::new(HirExpr::Var(target.into())),
            rhs: Box::new(HirExpr::Var("y".into())),
            ty: ty.clone(),
        }));
        let mut slot_binding = local(if stack_slot { "local_2" } else { "slot" });
        slot_binding.origin = Some(NirBindingOrigin::StackOffset(0));
        let mut func = HirFunction {
            name: "seed_target".into(),
            locals: vec![local(target), local("p"), local("y"), slot_binding],
            return_type: ty.clone(),
            body,
            ..Default::default()
        };
        apply_hir_presentation_with_globals(&mut func, &HashSet::new());
        let seed_pos = func.body.iter().position(|stmt| {
            matches!(
                stmt,
                HirStmt::Assign {
                    lhs: HirLValue::Var(name),
                    rhs: HirExpr::Const(5, _),
                    ..
                } if name == target
            )
        });
        let call_pos = func.body.iter().position(|stmt| {
            matches!(
                stmt,
                HirStmt::Assign {
                    rhs: HirExpr::Call { target, .. },
                    ..
                } if target == "f"
            )
        });
        assert!(
            seed_pos
                .zip(call_pos)
                .is_some_and(|(seed, call)| seed < call),
            "{target}: seed store moved past call: {:#?}",
            func.body
        );
    }
}

/// A stack slot's seed store goes when nothing can read it before the update
/// overwrites it (`local_4 = rdi; local_4 -= 43;`), and stays when a load or a
/// call in between could reach the slot through a pointer.
#[test]
fn seed_folds_drop_a_stack_slot_store_only_when_nothing_can_read_it() {
    let ty = int_ty(32, true);
    let globals = HashSet::new();
    let protected = HashSet::from(["local_4".to_string()]);
    let sub = |rhs: HirExpr| HirExpr::Binary {
        op: HirBinaryOp::Sub,
        lhs: Box::new(HirExpr::Var("local_4".into())),
        rhs: Box::new(rhs),
        ty: ty.clone(),
    };
    let load = || HirExpr::Load {
        ptr: Box::new(HirExpr::Var("p".into())),
        ty: ty.clone(),
    };
    let call = || HirExpr::Call {
        origin: None,
        target: "f".into(),
        args: vec![],
        ty: ty.clone(),
    };
    let seed = || assign("local_4", HirExpr::Var("rdi".into()));
    let folded = vec![assign(
        "local_4",
        HirExpr::Binary {
            op: HirBinaryOp::Sub,
            lhs: Box::new(HirExpr::Var("rdi".into())),
            rhs: Box::new(const_i(43)),
            ty: ty.clone(),
        },
    )];

    let mut adjacent = vec![seed(), assign("local_4", sub(const_i(43)))];
    assert!(fold_self_update_after_seed(
        &mut adjacent,
        &globals,
        &protected
    ));
    assert_eq!(adjacent, folded);

    let mut across_pure = vec![
        seed(),
        assign("y", const_i(1)),
        assign("local_4", sub(const_i(43))),
    ];
    assert!(fold_seed_transform(&mut across_pure, &globals, &protected));
    assert_eq!(across_pure.last(), folded.last());

    let mut update_loads = vec![seed(), assign("local_4", sub(load()))];
    let before = update_loads.clone();
    assert!(!fold_self_update_after_seed(
        &mut update_loads,
        &globals,
        &protected
    ));
    assert!(!fold_seed_transform(
        &mut update_loads,
        &globals,
        &protected
    ));
    assert_eq!(update_loads, before);

    for observer in [load(), call()] {
        let mut across = vec![
            seed(),
            assign("y", observer),
            assign("local_4", sub(const_i(43))),
        ];
        let before = across.clone();
        assert!(!fold_seed_transform(&mut across, &globals, &protected));
        assert_eq!(across, before);
    }
}

#[test]
fn hir_presentation_keeps_a_global_seed_unconditional() {
    // `x = g; if (c) { x = 1; } return x;` read `g` once, always. As
    // `x = c ? 1 : g` it is read only when `c` is false.
    let mut func = HirFunction {
        name: "f".into(),
        params: vec![param("c")],
        locals: vec![local("x")],
        return_type: int_ty(32, true),
        body: vec![
            assign("x", g()),
            HirStmt::If {
                origin: Default::default(),
                cond: HirExpr::Var("c".into()),
                then_body: vec![assign("x", const_i(1))],
                else_body: vec![],
            },
            ret(HirExpr::Var("x".into())),
        ],
        ..Default::default()
    };
    apply_hir_presentation_with_globals(&mut func, &global_g());
    assert!(
        matches!(&func.body[0], HirStmt::Assign { rhs: HirExpr::Var(name), .. } if name == "g"),
        "{:#?}",
        func.body
    );
}

#[test]
fn condition_normalization_keeps_every_read_of_a_global() {
    let or_zero = |a: HirExpr, b: HirExpr| HirExpr::Binary {
        op: HirBinaryOp::Eq,
        lhs: Box::new(HirExpr::Binary {
            op: HirBinaryOp::Or,
            lhs: Box::new(a),
            rhs: Box::new(b),
            ty: int_ty(32, true),
        }),
        rhs: Box::new(const_i(0)),
        ty: NirType::Bool,
    };
    // `(a | g) == 0` as `a == 0 && g == 0` reads `g` only when `a` is 0.
    let mut expr = or_zero(HirExpr::Var("a".into()), g());
    let before = expr.clone();
    canonicalize_conditions_in_expr(&mut expr, &global_g());
    assert!(expr == before, "{expr:?}");
    let mut control = before.clone();
    assert!(canonicalize_conditions_in_expr(
        &mut control,
        &HashSet::new()
    ));

    // `(g ? 5 : 5) == 5` as `1` reads `g` not at all.
    let same_arms = HirExpr::Binary {
        op: HirBinaryOp::Eq,
        lhs: Box::new(select(g(), const_i(5), const_i(5))),
        rhs: Box::new(const_i(5)),
        ty: NirType::Bool,
    };
    let mut expr = same_arms.clone();
    canonicalize_conditions_in_expr(&mut expr, &global_g());
    assert!(expr == same_arms, "{expr:?}");
    let mut control = same_arms;
    assert!(canonicalize_conditions_in_expr(
        &mut control,
        &HashSet::new()
    ));
}

#[test]
fn goto_recovery_keeps_a_read_of_a_global_it_no_longer_branches_on() {
    // `if (g) goto L; L: h(); return 0;`: the branch goes, the read of `g`
    // stays.
    let mut func = HirFunction {
        name: "f".into(),
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::If {
                origin: Default::default(),
                cond: g(),
                then_body: vec![HirStmt::Goto("L".into())],
                else_body: vec![],
            },
            HirStmt::Label("L".into()),
            HirStmt::Expr(
                HirExpr::Call {
                    origin: None,
                    target: "h".into(),
                    args: vec![],
                    ty: NirType::Unknown,
                },
                Default::default(),
            ),
            ret(const_i(0)),
        ],
        ..Default::default()
    };
    apply_hir_presentation_with_globals(&mut func, &global_g());
    assert_eq!(reads_of_g(&func), 1, "{:#?}", func.body);
}

#[test]
fn hir_presentation_keeps_a_load_before_a_store_to_a_global() {
    // `t = *p; g = 5; return t;`: `p` may point at `g`.
    let mut func = HirFunction {
        name: "f".into(),
        params: vec![param("p")],
        locals: vec![local("t")],
        return_type: int_ty(32, true),
        body: vec![
            assign(
                "t",
                HirExpr::Load {
                    ptr: Box::new(HirExpr::Var("p".into())),
                    ty: int_ty(32, true),
                },
            ),
            assign("g", const_i(5)),
            ret(HirExpr::Var("t".into())),
        ],
        ..Default::default()
    };
    apply_hir_presentation_with_globals(&mut func, &global_g());
    assert!(
        matches!(
            &func.body[0],
            HirStmt::Assign {
                rhs: HirExpr::Load { .. },
                ..
            }
        ),
        "the load moved past the store: {:#?}",
        func.body
    );
}

#[test]
fn presentation_firewall_counts_reads_of_globals_as_loads() {
    let before = HirFunction {
        name: "f".into(),
        locals: vec![local("x")],
        return_type: int_ty(32, true),
        body: vec![assign("x", g()), ret(HirExpr::Var("x".into()))],
        ..Default::default()
    };
    let mut after = before.clone();
    after.body[1] = ret(HirExpr::Binary {
        op: HirBinaryOp::Add,
        lhs: Box::new(HirExpr::Var("x".into())),
        rhs: Box::new(g()),
        ty: int_ty(32, true),
    });
    let violations =
        super::invariants::check_hir_presentation_invariants(&before, &after, &global_g())
            .unwrap_err();
    assert!(
        violations.iter().any(|v| v.code == "load_count_increased"),
        "{violations:?}"
    );
    assert!(
        super::invariants::check_hir_presentation_invariants(&before, &after, &HashSet::new())
            .is_ok()
    );
}

/// Every statement kind the loop walk descends into, checked directly: each
/// writing shape must block the fold and the same shape without the write
/// must not. Some of these (a bare `Block`, a `for` init or update that
/// calls) do not survive the presentation pipeline, so the pipeline tests
/// above cannot reach them.
#[test]
fn loop_retest_walk_sees_a_write_in_every_nested_statement_kind() {
    let ty = int_ty(32, true);
    let call = || HirStmt::Expr(loop_clobber_call("g"), Default::default());
    let local = || loop_clobber_assign("x", HirExpr::Const(1, ty.clone()));
    let calls = || HirExpr::Binary {
        op: HirBinaryOp::Ne,
        lhs: Box::new(loop_clobber_call("g")),
        rhs: Box::new(HirExpr::Const(0, ty.clone())),
        ty: NirType::Bool,
    };
    let pure = || loop_clobber_ne_zero("param_2");
    let switch = |expr: HirExpr, case: Vec<HirStmt>, default: Vec<HirStmt>| HirStmt::Switch {
        origin: Default::default(),
        expr,
        cases: vec![HirSwitchCase {
            values: vec![1],
            body: case,
        }],
        default,
    };
    let for_loop =
        |init: HirStmt, cond: HirExpr, update: HirStmt, body: Vec<HirStmt>| HirStmt::For {
            origin: Default::default(),
            init: Some(Box::new(init)),
            cond: Some(cond),
            update: Some(Box::new(update)),
            body,
        };
    let while_loop = |cond: HirExpr, body: Vec<HirStmt>| HirStmt::While {
        origin: Default::default(),
        cond,
        body,
    };
    let do_while = |cond: HirExpr, body: Vec<HirStmt>| HirStmt::DoWhile {
        origin: Default::default(),
        body,
        cond,
    };
    let if_stmt = |cond: HirExpr, then_body: Vec<HirStmt>, else_body: Vec<HirStmt>| HirStmt::If {
        origin: Default::default(),
        cond,
        then_body,
        else_body,
    };
    let global_write = || loop_clobber_assign("counter", HirExpr::Const(0, ty.clone()));
    let store = || HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Deref {
            ptr: Box::new(HirExpr::Var("param_2".into())),
            ty: ty.clone(),
        },
        rhs: HirExpr::Const(0, ty.clone()),
    };
    // (what, body statement that writes, same shape that does not)
    let cases: Vec<(&str, HirStmt, Option<HirStmt>)> = vec![
        ("call", call(), Some(local())),
        ("store", store(), Some(local())),
        ("global write", global_write(), Some(local())),
        (
            "block",
            HirStmt::Block(vec![call()]),
            Some(HirStmt::Block(vec![local()])),
        ),
        (
            "if test",
            if_stmt(calls(), vec![], vec![]),
            Some(if_stmt(pure(), vec![], vec![])),
        ),
        ("if then", if_stmt(pure(), vec![call()], vec![]), None),
        ("if else", if_stmt(pure(), vec![], vec![call()]), None),
        (
            "switch scrutinee",
            switch(calls(), vec![], vec![]),
            Some(switch(pure(), vec![], vec![])),
        ),
        (
            "switch case",
            switch(pure(), vec![call()], vec![]),
            Some(switch(pure(), vec![local()], vec![local()])),
        ),
        ("switch default", switch(pure(), vec![], vec![call()]), None),
        (
            "while test",
            while_loop(calls(), vec![]),
            Some(while_loop(pure(), vec![local()])),
        ),
        ("while body", while_loop(pure(), vec![call()]), None),
        (
            "do/while test",
            do_while(calls(), vec![]),
            Some(do_while(pure(), vec![local()])),
        ),
        ("do/while body", do_while(pure(), vec![call()]), None),
        (
            "for init",
            for_loop(call(), pure(), local(), vec![]),
            Some(for_loop(local(), pure(), local(), vec![local()])),
        ),
        (
            "for test",
            for_loop(local(), calls(), local(), vec![]),
            None,
        ),
        (
            "for update",
            for_loop(local(), pure(), call(), vec![]),
            None,
        ),
        (
            "for body",
            for_loop(local(), pure(), local(), vec![call()]),
            None,
        ),
        ("label", HirStmt::Label("L1".into()), None),
        ("goto", HirStmt::Goto("L1".into()), None),
    ];
    let globals: HashSet<String> = ["counter".to_string()].into_iter().collect();
    for (what, writes, clean) in cases {
        let target = while_loop(loop_clobber_ne_zero("t"), vec![writes]);
        assert!(
            loop_retest_may_write_memory(&target, &globals),
            "{what}: write missed"
        );
        if let Some(clean) = clean {
            let target = while_loop(loop_clobber_ne_zero("t"), vec![clean]);
            assert!(
                !loop_retest_may_write_memory(&target, &globals),
                "{what}: clean shape blocked"
            );
        }
    }
    // The target loop's own test and `for` parts count too.
    assert!(loop_retest_may_write_memory(
        &while_loop(calls(), vec![]),
        &globals
    ));
    assert!(loop_retest_may_write_memory(
        &do_while(calls(), vec![]),
        &globals
    ));
    assert!(loop_retest_may_write_memory(
        &for_loop(call(), pure(), local(), vec![]),
        &globals
    ));
    assert!(!loop_retest_may_write_memory(
        &for_loop(local(), pure(), local(), vec![local()]),
        &globals
    ));
    // Anything that is not a loop is evaluated once.
    assert!(!loop_retest_may_write_memory(
        &if_stmt(calls(), vec![call()], vec![]),
        &globals
    ));
}

#[test]
fn inline_keeps_loop_definition_read_after_the_loop() {
    let ty = int_ty(32, true);
    let mut func = HirFunction {
        name: "loop_value".into(),
        params: vec![param("more")],
        locals: vec![local("x"), local("sink")],
        return_type: ty.clone(),
        body: vec![
            HirStmt::DoWhile {
                body: vec![
                    assign("x", HirExpr::Const(7, ty.clone())),
                    assign("sink", HirExpr::Var("x".into())),
                ],
                cond: HirExpr::Var("more".into()),
                origin: Default::default(),
            },
            HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
        ],
        ..Default::default()
    };
    let before = func.clone();
    assert!(!inline_single_use_pure_assigns(&mut func, &HashSet::new()));
    assert_eq!(func.body, before.body);
    // Control: a genuinely single use inside the same body still inlines.
    func.body.pop();
    assert!(inline_single_use_pure_assigns(&mut func, &HashSet::new()));
    let HirStmt::DoWhile { body, .. } = &func.body[0] else {
        panic!("loop")
    };
    assert_eq!(body, &vec![assign("sink", HirExpr::Const(7, ty))]);
}

#[test]
fn inline_keeps_definition_read_by_enclosing_loop_condition() {
    let ty = int_ty(32, true);
    let mut func = HirFunction {
        locals: vec![local("x"), local("sink")],
        body: vec![HirStmt::DoWhile {
            body: vec![
                assign("x", HirExpr::Const(7, ty)),
                assign("sink", HirExpr::Var("x".into())),
            ],
            cond: HirExpr::Var("x".into()),
            origin: Default::default(),
        }],
        ..Default::default()
    };
    let before = func.body.clone();
    assert!(!inline_single_use_pure_assigns(&mut func, &HashSet::new()));
    assert_eq!(func.body, before);
}

/// `inline_single_use_in_stmts` as it was when it counted the uses in the
/// whole rest of the list before it looked for the statement that holds
/// them. `refused_by_the_count` counts the candidates with a target whose
/// count was not one.
fn inline_single_use_counting_the_rest(
    stmts: &mut Vec<HirStmt>,
    formal: &HashSet<&str>,
    def_counts: &HashMap<String, usize>,
    use_counts: &HashMap<String, usize>,
    globals: &HashSet<String>,
    refused_by_the_count: &mut usize,
) -> bool {
    let mut changed = false;
    let mut i = 0;
    while i < stmts.len() {
        let candidate = match &stmts[i] {
            HirStmt::Assign {
                lhs: HirLValue::Var(name),
                rhs,
                ..
            } if !formal.contains(name.as_str())
                && !globals.contains(name.as_str())
                && def_counts.get(name.as_str()).copied().unwrap_or(0) == 1
                && use_counts.get(name.as_str()).copied().unwrap_or(0) == 1
                && (expr_is_presentation_pure(rhs) || expr_is_movable_read(rhs))
                && !expr_mentions_var(rhs, name) =>
            {
                Some((name.clone(), rhs.clone()))
            }
            _ => None,
        };
        if let Some((name, rhs)) = candidate {
            let uses_after: usize = stmts[i + 1..]
                .iter()
                .map(|s| count_uses_in_stmt(s, &name))
                .sum();
            if uses_after == 1 {
                if let Some(target) = find_single_use_target(stmts, i + 1, &name) {
                    let reads_memory =
                        !expr_is_presentation_pure(&rhs) || expr_reads_global(&rhs, globals);
                    if reads_memory && memory_clobbered_between(stmts, i + 1, target, globals) {
                        i += 1;
                        continue;
                    }
                    if pure_expr_free_var_redefined_before(stmts, i + 1, target, &rhs) {
                        i += 1;
                        continue;
                    }
                    if reads_memory && loop_retest_may_write_memory(&stmts[target], globals) {
                        i += 1;
                        continue;
                    }
                    replace_var_in_stmt(&mut stmts[target], &name, &rhs);
                    stmts.remove(i);
                    changed = true;
                    continue;
                }
            } else if find_single_use_target(stmts, i + 1, &name).is_some() {
                *refused_by_the_count += 1;
            }
        }
        i += 1;
    }
    let mut nested = |body: &mut Vec<HirStmt>| {
        inline_single_use_counting_the_rest(
            body,
            formal,
            def_counts,
            use_counts,
            globals,
            refused_by_the_count,
        )
    };
    for stmt in stmts.iter_mut() {
        match stmt {
            HirStmt::Block(body) | HirStmt::While { body, .. } | HirStmt::DoWhile { body, .. } => {
                changed |= nested(body);
            }
            HirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                changed |= nested(then_body);
                changed |= nested(else_body);
            }
            HirStmt::For {
                init, update, body, ..
            } => {
                if let Some(init_stmt) = init {
                    if let HirStmt::Block(b) = init_stmt.as_mut() {
                        changed |= nested(b);
                    }
                }
                if let Some(upd) = update {
                    if let HirStmt::Block(b) = upd.as_mut() {
                        changed |= nested(b);
                    }
                }
                changed |= nested(body);
            }
            HirStmt::Switch { cases, default, .. } => {
                for case in cases {
                    changed |= nested(&mut case.body);
                }
                changed |= nested(default);
            }
            _ => {}
        }
    }
    changed
}

/// Statement lists for the inliner: assignments of pure values, loads and
/// calls to a pool of names, stores, calls, returns, labels and gotos, and
/// branches, loops, blocks and switches nested two deep.
struct InlineShapes(u64);

impl InlineShapes {
    fn below(&mut self, bound: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % bound as u64) as usize
    }

    fn name(&mut self) -> String {
        match self.below(12) {
            0 => "g".into(),
            1 => "p".into(),
            _ => format!("t{}", self.below(40)),
        }
    }

    fn expr(&mut self, depth: usize) -> HirExpr {
        let ty = int_ty(32, true);
        match self.below(if depth < 2 { 9 } else { 4 }) {
            0..=2 => HirExpr::Var(self.name()),
            3 => HirExpr::Const(self.below(9) as i64, ty),
            4 | 5 => HirExpr::Binary {
                op: HirBinaryOp::Add,
                lhs: Box::new(self.expr(depth + 1)),
                rhs: Box::new(self.expr(depth + 1)),
                ty,
            },
            6 => HirExpr::Load {
                ptr: Box::new(self.expr(depth + 1)),
                ty,
            },
            7 => HirExpr::Call {
                origin: None,
                target: "callee".into(),
                args: vec![self.expr(depth + 1)],
                ty,
            },
            _ => HirExpr::Binary {
                op: HirBinaryOp::Ne,
                lhs: Box::new(HirExpr::Var(self.name())),
                rhs: Box::new(HirExpr::Var(self.name())),
                ty: NirType::Bool,
            },
        }
    }

    fn stmts(&mut self, depth: usize, len: usize) -> Vec<HirStmt> {
        let mut out = Vec::new();
        for _ in 0..len {
            let nested = 1 + self.below(4);
            out.push(match self.below(if depth < 2 { 20 } else { 14 }) {
                0..=8 => assign(&self.name(), self.expr(0)),
                9 => HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Deref {
                        ptr: Box::new(HirExpr::Var(self.name())),
                        ty: int_ty(32, true),
                    },
                    rhs: self.expr(0),
                },
                10 => HirStmt::Expr(self.expr(0), Default::default()),
                11 => ret(self.expr(0)),
                12 => HirStmt::Label(format!("l{}", self.below(3))),
                13 => HirStmt::Goto(format!("l{}", self.below(3))),
                14 | 15 => HirStmt::If {
                    cond: self.expr(1),
                    then_body: self.stmts(depth + 1, nested),
                    else_body: self.stmts(depth + 1, nested / 2),
                    origin: Default::default(),
                },
                16 => HirStmt::While {
                    cond: self.expr(1),
                    body: self.stmts(depth + 1, nested),
                    origin: Default::default(),
                },
                17 => HirStmt::DoWhile {
                    body: self.stmts(depth + 1, nested),
                    cond: self.expr(1),
                    origin: Default::default(),
                },
                18 => HirStmt::Block(self.stmts(depth + 1, nested)),
                _ => HirStmt::Switch {
                    expr: self.expr(1),
                    cases: vec![HirSwitchCase {
                        values: vec![1],
                        body: self.stmts(depth + 1, nested),
                    }],
                    default: self.stmts(depth + 1, nested / 2),
                    origin: Default::default(),
                },
            });
        }
        out
    }

    /// An assignment and, to end a list with, a test that reads the assigned
    /// name twice: the one statement a search for a target finds whose count
    /// is not one.
    fn read_twice_by_a_test(&mut self) -> Vec<HirStmt> {
        let name = format!("t{}", self.below(40));
        let twice = HirExpr::Binary {
            op: HirBinaryOp::Ne,
            lhs: Box::new(HirExpr::Var(name.clone())),
            rhs: Box::new(HirExpr::Var(name.clone())),
            ty: NirType::Bool,
        };
        let body = self.stmts(2, 1);
        let test = match self.below(3) {
            0 => HirStmt::If {
                cond: twice,
                then_body: body,
                else_body: Vec::new(),
                origin: Default::default(),
            },
            1 => HirStmt::While {
                cond: twice,
                body,
                origin: Default::default(),
            },
            _ => HirStmt::DoWhile {
                body,
                cond: twice,
                origin: Default::default(),
            },
        };
        vec![assign(&name, self.expr(1)), test]
    }
}

/// Looking for the one statement that uses a name, and then asking it alone
/// how often, inlines what counting the rest of the list first inlined. The
/// counts given are the function's own, and then one for every name, which
/// puts names used twice in one statement and in two statements to it.
#[test]
fn inlining_from_the_target_alone_is_inlining_after_counting_the_rest() {
    let mut shapes = InlineShapes(0x9e37_79b9_7f4a_7c15);
    let globals: HashSet<String> = HashSet::from_iter(["g".to_string()]);
    let formal: HashSet<&str> = HashSet::from_iter(["p"]);
    let (mut inlined, mut unchanged, mut refused_by_the_count) = (0, 0, 0);
    let mut inlined_by_its_own_counts = 0;
    for case in 0..600 {
        let mut body = shapes.stmts(0, 4 + case % 28);
        if case % 3 == 0 {
            body.extend(shapes.read_twice_by_a_test());
        }
        let mut def_counts = HashMap::new();
        count_defs_in_stmts(&body, &mut def_counts);
        let mut use_counts = HashMap::new();
        count_all_uses_in_stmts(&body, &mut use_counts);
        let one_of_each = |counts: &HashMap<String, usize>| -> HashMap<String, usize> {
            counts.keys().map(|name| (name.clone(), 1)).collect()
        };
        for (its_own, defs, uses) in [
            (true, def_counts.clone(), use_counts.clone()),
            (false, one_of_each(&def_counts), one_of_each(&use_counts)),
        ] {
            let (mut expected, mut found) = (body.clone(), body.clone());
            let mut refused = 0;
            let expected_change = inline_single_use_counting_the_rest(
                &mut expected,
                &formal,
                &defs,
                &uses,
                &globals,
                &mut refused,
            );
            let change = inline_single_use_in_stmts(
                &mut found,
                &formal,
                &defs,
                &uses,
                &globals,
                &HashMap::new(),
            );
            assert_eq!(found, expected, "case {case}");
            assert_eq!(change, expected_change, "case {case}");
            assert_eq!(change, found != body, "case {case}");
            inlined += usize::from(change);
            inlined_by_its_own_counts += usize::from(change && its_own);
            unchanged += usize::from(!change);
            refused_by_the_count += refused;
        }
    }
    assert!(
        inlined > 60
            && inlined_by_its_own_counts > 12
            && unchanged > 500
            && refused_by_the_count > 90,
        "the generated lists must hold every case: {inlined} with an inline \
         ({inlined_by_its_own_counts} by the function's own counts), {unchanged} without, \
         {refused_by_the_count} targets that use the name more than once"
    );
}

#[test]
fn collapse_nested_if_goto_recovers_short_circuit_if() {
    let mut body = vec![
        HirStmt::If {
            origin: Default::default(),
            cond: HirExpr::Var("a".to_string()),
            then_body: vec![HirStmt::If {
                origin: Default::default(),
                cond: HirExpr::Var("b".to_string()),
                then_body: vec![HirStmt::Goto("join".to_string())],
                else_body: vec![],
            }],
            else_body: vec![],
        },
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("x".to_string()),
            rhs: HirExpr::Const(
                1,
                NirType::Int {
                    bits: 32,
                    signed: true,
                },
            ),
        },
        HirStmt::Label("join".to_string()),
    ];
    let globals = HashSet::new();
    assert!(goto_recovery::collapse_nested_if_goto(&mut body));
    let mut refs = HashMap::new();
    goto_recovery::collect_goto_ref_counts(&body, &mut refs);
    assert!(goto_recovery::recover_if_else_from_gotos(
        &mut body, &refs, &globals
    ));
    assert_eq!(body.len(), 1);
    assert!(matches!(
        &body[0],
        HirStmt::If {
            cond: HirExpr::Unary {
                op: HirUnaryOp::Not,
                expr,
                ..
            },
            then_body,
            else_body,
            ..
        } if matches!(
            expr.as_ref(),
            HirExpr::Binary {
                op: HirBinaryOp::LogicalAnd,
                ..
            }
        ) && then_body.len() == 1 && else_body.is_empty()
    ));
}

#[test]
fn fold_complementary_if_pairs_merges_and_guards_mutation() {
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let mk_if = |cond, then_body| HirStmt::If {
        origin: Default::default(),
        cond,
        then_body,
        else_body: vec![],
    };
    let assign = |name: &str, val: i64| HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var(name.to_string()),
        rhs: HirExpr::Const(val, i32_ty.clone()),
    };
    let globals = HashSet::new();

    // if (!c) { x = 1; } if (c) { x = 0; } -> if (!c) { x = 1; } else { x = 0; }
    let mut pair = vec![
        mk_if(
            HirExpr::Unary {
                op: HirUnaryOp::Not,
                expr: Box::new(HirExpr::Var("c".to_string())),
                ty: NirType::Bool,
            },
            vec![assign("x", 1)],
        ),
        mk_if(HirExpr::Var("c".to_string()), vec![assign("x", 0)]),
    ];
    assert!(stmt_folds::fold_complementary_if_pairs(&mut pair, &globals));
    assert_eq!(pair.len(), 1);
    assert!(matches!(
        &pair[0],
        HirStmt::If {
            then_body,
            else_body,
            ..
        } if then_body.len() == 1 && else_body.len() == 1
    ));

    // Must not merge when the first arm reassigns the condition variable.
    let mut mutated = vec![
        mk_if(
            HirExpr::Var("c".to_string()),
            vec![assign("c", 0), assign("x", 1)],
        ),
        mk_if(
            HirExpr::Unary {
                op: HirUnaryOp::Not,
                expr: Box::new(HirExpr::Var("c".to_string())),
                ty: NirType::Bool,
            },
            vec![assign("x", 0)],
        ),
    ];
    assert!(!stmt_folds::fold_complementary_if_pairs(
        &mut mutated,
        &globals
    ));
    assert_eq!(mutated.len(), 2);
}

#[test]
fn expands_loop_exit_goto_to_known_nonzero_branch() {
    let not_v2 = HirExpr::Unary {
        op: HirUnaryOp::Not,
        expr: Box::new(HirExpr::Var("v2".to_string())),
        ty: NirType::Bool,
    };
    let mut stmts = vec![
        HirStmt::While {
            cond: HirExpr::Const(1, NirType::Bool),
            body: vec![
                HirStmt::If {
                    cond: not_v2.clone(),
                    then_body: vec![HirStmt::Break],
                    else_body: vec![],
                    origin: Default::default(),
                },
                HirStmt::If {
                    cond: HirExpr::Unary {
                        op: HirUnaryOp::Not,
                        expr: Box::new(HirExpr::Var("v9".to_string())),
                        ty: NirType::Bool,
                    },
                    then_body: vec![HirStmt::Goto("L_exit".to_string())],
                    else_body: vec![],
                    origin: Default::default(),
                },
            ],
            origin: Default::default(),
        },
        HirStmt::Label("L_exit".to_string()),
        HirStmt::If {
            cond: not_v2,
            then_body: vec![HirStmt::Return(
                Some(HirExpr::Const(
                    2,
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                )),
                Default::default(),
            )],
            else_body: vec![HirStmt::Return(
                Some(HirExpr::Const(
                    0,
                    NirType::Int {
                        bits: 32,
                        signed: true,
                    },
                )),
                Default::default(),
            )],
            origin: Default::default(),
        },
    ];

    assert!(goto_recovery::expand_loop_exit_goto_to_known_branch(
        &mut stmts,
        &HashSet::new(),
    ));
    let HirStmt::While { body, .. } = &stmts[0] else {
        panic!("expected while");
    };
    let HirStmt::If { then_body, .. } = &body[1] else {
        panic!("expected inner if");
    };
    assert!(matches!(
        then_body.as_slice(),
        [HirStmt::Return(Some(HirExpr::Const(0, _)), _)]
    ));
    // Exact move collapses `L_exit: if (!v2) { return 2; } else { return 0; }`
    // to just `return 2;`.
    assert!(matches!(
        stmts.as_slice(),
        [
            HirStmt::While { .. },
            HirStmt::Return(Some(HirExpr::Const(2, _)), _),
        ]
    ));
}

#[test]
fn moves_loop_exit_goto_branch_with_call_without_increasing_call_count() {
    let not_v2 = HirExpr::Unary {
        op: HirUnaryOp::Not,
        expr: Box::new(HirExpr::Var("v2".to_string())),
        ty: NirType::Bool,
    };
    let fclose_call = HirStmt::Expr(
        HirExpr::Call {
            origin: None,
            target: "fclose".to_string(),
            args: vec![HirExpr::Var("v1".to_string())],
            ty: NirType::Int {
                bits: 32,
                signed: true,
            },
        },
        Default::default(),
    );
    let mut func = HirFunction {
        name: "loop_exit_fn".to_string(),
        params: vec![],
        locals: vec![],
        return_type: NirType::Int {
            bits: 32,
            signed: true,
        },
        body: vec![
            HirStmt::While {
                cond: HirExpr::Const(1, NirType::Bool),
                body: vec![
                    HirStmt::If {
                        cond: not_v2.clone(),
                        then_body: vec![HirStmt::Break],
                        else_body: vec![],
                        origin: Default::default(),
                    },
                    HirStmt::If {
                        cond: HirExpr::Unary {
                            op: HirUnaryOp::Not,
                            expr: Box::new(HirExpr::Var("v9".to_string())),
                            ty: NirType::Bool,
                        },
                        then_body: vec![HirStmt::Goto("L_exit".to_string())],
                        else_body: vec![],
                        origin: Default::default(),
                    },
                ],
                origin: Default::default(),
            },
            HirStmt::Label("L_exit".to_string()),
            HirStmt::Block(vec![HirStmt::If {
                cond: not_v2,
                then_body: vec![HirStmt::Return(
                    Some(HirExpr::Const(
                        2,
                        NirType::Int {
                            bits: 32,
                            signed: true,
                        },
                    )),
                    Default::default(),
                )],
                else_body: vec![
                    fclose_call,
                    HirStmt::Return(
                        Some(HirExpr::Const(
                            0,
                            NirType::Int {
                                bits: 32,
                                signed: true,
                            },
                        )),
                        Default::default(),
                    ),
                ],
                origin: Default::default(),
            }]),
        ],
        ..Default::default()
    };
    let before = func.clone();
    let globals = HashSet::new();
    assert!(goto_recovery::expand_loop_exit_goto_to_known_branch(
        &mut func.body,
        &globals,
    ));
    assert_eq!(
        invariants::check_hir_presentation_invariants(&before, &func, &globals),
        Ok(())
    );
    assert!(matches!(
        func.body.as_slice(),
        [
            HirStmt::While { .. },
            HirStmt::Return(Some(HirExpr::Const(2, _)), _),
        ]
    ));
}

fn var(name: &str) -> HirExpr {
    HirExpr::Var(name.to_string())
}

fn not(expr: HirExpr) -> HirExpr {
    HirExpr::Unary {
        op: HirUnaryOp::Not,
        expr: Box::new(expr),
        ty: NirType::Bool,
    }
}

fn guard(cond: HirExpr, then_body: Vec<HirStmt>, else_body: Vec<HirStmt>) -> HirStmt {
    HirStmt::If {
        origin: Default::default(),
        cond,
        then_body,
        else_body,
    }
}

fn call_stmt(target: &str) -> HirStmt {
    HirStmt::Expr(loop_clobber_call(target), Default::default())
}

/// `if (c) { first(); IN: second(); } if (!c) { third(); }` entered at `IN`
/// with `c == 0` runs `third()`; under an `else` it would not. The same for a
/// label deeper in either arm.
#[test]
fn complementary_ifs_a_jump_can_enter_are_not_merged() {
    let label = || HirStmt::Label("IN".to_string());
    let pair = |first: Vec<HirStmt>, second: Vec<HirStmt>| {
        vec![
            guard(var("c"), first, vec![]),
            guard(not(var("c")), second, vec![]),
        ]
    };
    let plain = || vec![call_stmt("third")];
    let entered = || vec![call_stmt("first"), label(), call_stmt("second")];
    let entered_deeper = || vec![guard(var("d"), entered(), vec![])];
    for (first, second, merges) in [
        (plain(), plain(), true),
        (entered(), plain(), false),
        (entered_deeper(), plain(), false),
        (plain(), entered(), false),
        (plain(), entered_deeper(), false),
    ] {
        let mut stmts = pair(first, second);
        assert_eq!(
            stmt_folds::fold_complementary_if_pairs(&mut stmts, &HashSet::new()),
            merges,
            "{stmts:#?}"
        );
    }
}

/// `while (1) { if (!g) break; <between>; if (c) goto L; } L: if (!g) return 2;
/// else return 7;`: the jump means `g != 0` only when nothing between the two
/// tests can change `g`.
#[test]
fn loop_exit_goto_keeps_its_test_when_the_guard_may_have_changed() {
    let returns = |value| vec![ret(const_i(value))];
    let exit_loop = |between: Vec<HirStmt>| {
        let mut body = vec![guard(not(var("g")), vec![HirStmt::Break], vec![])];
        body.extend(between);
        body.push(guard(
            var("c"),
            vec![HirStmt::Goto("L".to_string())],
            vec![],
        ));
        vec![
            HirStmt::While {
                cond: HirExpr::Const(1, NirType::Bool),
                body,
                origin: Default::default(),
            },
            HirStmt::Label("L".to_string()),
            guard(not(var("g")), returns(2), returns(7)),
        ]
    };
    let store = HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Deref {
            ptr: Box::new(var("p")),
            ty: int_ty(32, true),
        },
        rhs: const_i(0),
    };
    let nested_entry = guard(var("d"), vec![HirStmt::Label("IN".to_string())], vec![]);
    let private = HashSet::new();
    for (between, memory, expands) in [
        // A register-like local survives a call and a store.
        (vec![call_stmt("mutate"), store.clone()], &private, true),
        (vec![call_stmt("mutate")], &global_g(), false),
        (vec![store], &global_g(), false),
        (vec![assign("g", const_i(0))], &private, false),
        // A jump to `IN` reaches the goto without passing the guard.
        (vec![nested_entry], &private, false),
    ] {
        let mut stmts = exit_loop(between);
        assert_eq!(
            goto_recovery::expand_loop_exit_goto_to_known_branch(&mut stmts, memory),
            expands,
            "{stmts:#?}"
        );
    }
}

#[test]
fn semantic_rename_of_preexisting_undef_local_does_not_trigger_rollback() {
    let ptr_ty = NirType::Ptr(Box::new(NirType::Int {
        bits: 32,
        signed: false,
    }));
    let mut func = HirFunction {
        name: "undef_rename_fn".to_string(),
        params: vec![],
        locals: vec![NirBinding {
            name: "xVar1".to_string(),
            ty: ptr_ty.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }],
        return_type: NirType::Int {
            bits: 32,
            signed: true,
        },
        body: vec![HirStmt::Block(vec![HirStmt::Return(
            Some(HirExpr::Load {
                ptr: Box::new(HirExpr::Var("xVar1".to_string())),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
            }),
            Default::default(),
        )])],
        ..Default::default()
    };
    let globals = HashSet::new();
    let renames = apply_hir_presentation_with_globals(&mut func, &globals);
    assert!(!renames.is_empty(), "expected semantic rename of xVar1");
    // Must not roll back `Block([Return])` due to renamed pre-existing undef local.
    assert!(matches!(func.body.as_slice(), [HirStmt::Return(_, _)]));
}

#[test]
fn expand_goto_shared_returns_skips_return_with_load() {
    let mut stmts = vec![
        HirStmt::If {
            cond: HirExpr::Var("c".to_string()),
            then_body: vec![HirStmt::Goto("L_ret".to_string())],
            else_body: vec![],
            origin: Default::default(),
        },
        HirStmt::Label("L_ret".to_string()),
        HirStmt::Return(
            Some(HirExpr::Load {
                ptr: Box::new(HirExpr::Var("p".to_string())),
                ty: NirType::Int {
                    bits: 64,
                    signed: false,
                },
            }),
            Default::default(),
        ),
    ];
    assert!(!goto_recovery::expand_goto_shared_returns(&mut stmts));
}

#[test]
fn presentation_preserves_protected_landing_pad_after_return() {
    let mut func = HirFunction {
        name: "catcher".into(),
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::Expr(
                HirExpr::Call {
                    origin: None,
                    target: "thrower".into(),
                    args: vec![],
                    ty: NirType::Unknown,
                },
                Default::default(),
            ),
            HirStmt::Return(
                Some(HirExpr::Const(1, int_ty(32, true))),
                Default::default(),
            ),
            HirStmt::Label("block_landing_pad".into()),
            HirStmt::Expr(
                HirExpr::Call {
                    origin: None,
                    target: "__cxa_begin_catch".into(),
                    args: vec![],
                    ty: NirType::Unknown,
                },
                Default::default(),
            ),
            HirStmt::Return(
                Some(HirExpr::Const(100, int_ty(32, true))),
                Default::default(),
            ),
        ],
        protected_labels: vec!["block_landing_pad".into()],
        ..Default::default()
    };

    apply_hir_presentation_with_globals(&mut func, &HashSet::new());

    assert!(
        func.body
            .iter()
            .any(|s| matches!(s, HirStmt::Label(l) if l == "block_landing_pad")),
        "protected landing-pad label must survive presentation: {:?}",
        func.body
    );
    assert!(
        func.body.iter().any(|s| matches!(
            s,
            HirStmt::Expr(HirExpr::Call { target, .. }, _) if target == "__cxa_begin_catch"
        )),
        "landing-pad handler body must survive presentation: {:?}",
        func.body
    );
}

#[test]
fn presentation_report_records_convergence_and_metrics() {
    let mut func = HirFunction {
        name: "identity".into(),
        params: vec![param("param_1")],
        locals: vec![],
        body: vec![HirStmt::Return(
            Some(HirExpr::Cast {
                ty: int_ty(32, true),
                expr: Box::new(HirExpr::Var("param_1".into())),
            }),
            Default::default(),
        )],
        return_type: int_ty(32, true),
        ..Default::default()
    };

    let report = apply_hir_presentation_with_globals_reported(&mut func, &HashSet::new());

    assert!(!report.rolled_back);
    assert!(report.violation_codes.is_empty());
    assert_eq!(
        report.termination,
        fission_midend_core::ir::FixpointTermination::Converged
    );
    assert_eq!(report.rounds, 1);
    assert_eq!(report.metrics.before.stmts, 1);
    assert_eq!(report.metrics.after.stmts, 1);
    assert_eq!(report.metrics.before.casts, 1);
    assert_eq!(report.metrics.after.casts, 0);
    assert_eq!(report.metrics.candidate, None);
    assert_eq!(report.metrics.effect_candidate, None);
}

#[test]
fn presentation_report_records_firewall_rollback_and_sorted_violation_codes() {
    let mut func = HirFunction {
        name: "dangling".into(),
        params: vec![],
        locals: vec![],
        body: vec![HirStmt::Goto("L_missing".into())],
        return_type: int_ty(32, true),
        ..Default::default()
    };
    let original = func.clone();

    let report = apply_hir_presentation_with_globals_reported(&mut func, &HashSet::new());

    assert!(report.rolled_back);
    assert_eq!(report.renames, Vec::new());
    assert_eq!(report.violation_codes, vec!["dangling_goto"]);
    assert_eq!(report.metrics.before.gotos, 1);
    assert_eq!(report.metrics.after, report.metrics.before);
    assert!(report.metrics.candidate.is_some());
    assert!(report.metrics.effect_candidate.is_some());
    assert_eq!(func, original);
}

#[test]
fn inline_single_use_preserves_narrow_local_cast_and_skips_redundant_cast() {
    let u32_ty = int_ty(32, false);
    let u64_ty = int_ty(64, false);
    let sub_u64 = HirExpr::Binary {
        op: HirBinaryOp::Sub,
        lhs: Box::new(HirExpr::Var("n".into())),
        rhs: Box::new(HirExpr::Const(1, u64_ty.clone())),
        ty: u64_ty.clone(),
    };
    let mut narrow_func = HirFunction {
        name: "narrow_inline".into(),
        params: vec![NirBinding {
            name: "n".into(),
            ty: u64_ty.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        locals: vec![NirBinding {
            name: "x".into(),
            ty: u32_ty.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }],
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("x".into()),
                rhs: sub_u64.clone(),
            },
            HirStmt::Return(
                Some(HirExpr::Cast {
                    ty: u64_ty.clone(),
                    expr: Box::new(HirExpr::Var("x".into())),
                }),
                Default::default(),
            ),
        ],
        return_type: u64_ty.clone(),
        ..Default::default()
    };

    assert!(inline_single_use_pure_assigns(
        &mut narrow_func,
        &HashSet::new()
    ));
    assert_eq!(
        narrow_func.body,
        vec![HirStmt::Return(
            Some(HirExpr::Cast {
                ty: u64_ty.clone(),
                expr: Box::new(HirExpr::Cast {
                    ty: u32_ty.clone(),
                    expr: Box::new(sub_u64),
                }),
            }),
            Default::default(),
        )]
    );

    // Same scalar type on RHS must not insert a redundant cast.
    let sub_u32 = HirExpr::Binary {
        op: HirBinaryOp::Sub,
        lhs: Box::new(HirExpr::Var("n".into())),
        rhs: Box::new(HirExpr::Const(1, u32_ty.clone())),
        ty: u32_ty.clone(),
    };
    let mut same_ty_func = HirFunction {
        name: "same_ty_inline".into(),
        params: vec![NirBinding {
            name: "n".into(),
            ty: u32_ty.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        locals: vec![NirBinding {
            name: "x".into(),
            ty: u32_ty.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }],
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("x".into()),
                rhs: sub_u32.clone(),
            },
            HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
        ],
        return_type: u32_ty,
        ..Default::default()
    };

    assert!(inline_single_use_pure_assigns(
        &mut same_ty_func,
        &HashSet::new()
    ));
    assert_eq!(
        same_ty_func.body,
        vec![HirStmt::Return(Some(sub_u32), Default::default())]
    );
}

#[test]
fn collapse_trivial_assign_return_preserves_narrow_local_type() {
    let u32_ty = int_ty(32, false);
    let u64_ty = int_ty(64, false);
    let sub_u64 = HirExpr::Binary {
        op: HirBinaryOp::Sub,
        lhs: Box::new(HirExpr::Var("n".into())),
        rhs: Box::new(HirExpr::Const(1, u64_ty.clone())),
        ty: u64_ty.clone(),
    };
    let mut func = HirFunction {
        name: "narrow_collapse".into(),
        params: vec![NirBinding {
            name: "n".into(),
            ty: u64_ty.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        locals: vec![NirBinding {
            name: "x".into(),
            ty: u32_ty.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }],
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("x".into()),
                rhs: sub_u64.clone(),
            },
            HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
        ],
        return_type: u64_ty,
        ..Default::default()
    };
    let binding_types = build_binding_types(&func.params, &func.locals);
    assert!(collapse_trivial_assign_returns(
        &mut func.body,
        &HashSet::new(),
        &binding_types,
        Some(&func.return_type),
    ));
    assert_eq!(
        func.body,
        vec![HirStmt::Return(
            Some(HirExpr::Cast {
                ty: u32_ty,
                expr: Box::new(sub_u64),
            }),
            Default::default(),
        )]
    );
}

#[test]
fn propagate_pure_var_aliases_keeps_narrowing_copy() {
    let u32_ty = int_ty(32, false);
    let u64_ty = int_ty(64, false);
    let mut func = HirFunction {
        name: "narrow_alias".into(),
        params: vec![NirBinding {
            name: "param_1".into(),
            ty: u64_ty.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        locals: vec![NirBinding {
            name: "x".into(),
            ty: u32_ty,
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }],
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("x".into()),
                rhs: HirExpr::Var("param_1".into()),
            },
            HirStmt::Return(
                Some(HirExpr::Cast {
                    ty: u64_ty.clone(),
                    expr: Box::new(HirExpr::Var("x".into())),
                }),
                Default::default(),
            ),
        ],
        return_type: u64_ty,
        ..Default::default()
    };
    assert!(!propagate_pure_var_aliases(&mut func, &HashSet::new()));
    assert!(matches!(
        &func.body[0],
        HirStmt::Assign {
            lhs: HirLValue::Var(lhs),
            rhs: HirExpr::Var(rhs),
            ..
        } if lhs == "x" && rhs == "param_1"
    ));
}

#[test]
fn select_folds_do_not_truncate_wider_else_arm() {
    let u8_ty = int_ty(8, false);
    let u32_ty = int_ty(32, false);
    let cond = HirExpr::Var("cond".into());
    let narrow_then = HirExpr::Const(1, u8_ty.clone());
    let wide_else = HirExpr::Const(u32::MAX as i64, u32_ty.clone());

    let make_func = |body: Vec<HirStmt>, locals: Vec<NirBinding>| HirFunction {
        name: "select_width".into(),
        params: vec![
            NirBinding {
                name: "cond".into(),
                ty: NirType::Bool,
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            },
            NirBinding {
                name: "wide_param".into(),
                ty: u32_ty.clone(),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(1)),
                initializer: None,
            },
        ],
        locals,
        body,
        return_type: u32_ty.clone(),
        ..Default::default()
    };

    // 1. if/else same-variable assign fold
    let mut if_else = make_func(
        vec![
            HirStmt::If {
                origin: Default::default(),
                cond: cond.clone(),
                then_body: vec![HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("x".into()),
                    rhs: narrow_then.clone(),
                }],
                else_body: vec![HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("x".into()),
                    rhs: wide_else.clone(),
                }],
            },
            HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
        ],
        vec![NirBinding {
            name: "x".into(),
            ty: u32_ty.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }],
    );
    apply_hir_presentation(&mut if_else);
    assert!(
        matches!(
            if_else.body.as_slice(),
            [HirStmt::Return(Some(HirExpr::Select { ty, .. }), _)] if *ty == u32_ty
        ),
        "if/else select fold should keep wider else-arm type: {:#?}",
        if_else.body
    );

    // 2. if-return / fallthrough-return fold (including Var else-arm typed by params)
    let mut if_ret_stmts = vec![
        HirStmt::If {
            origin: Default::default(),
            cond: cond.clone(),
            then_body: vec![HirStmt::Return(
                Some(narrow_then.clone()),
                Default::default(),
            )],
            else_body: vec![],
        },
        HirStmt::Return(Some(HirExpr::Var("wide_param".into())), Default::default()),
    ];
    let binding_types = HashMap::from([("wide_param", &u32_ty)]);
    assert!(fold_if_return_fallthrough_return(
        &mut if_ret_stmts,
        &HashSet::new(),
        &binding_types,
    ));
    assert!(
        matches!(
            if_ret_stmts.as_slice(),
            [HirStmt::Return(Some(HirExpr::Select { ty, .. }), _)] if *ty == u32_ty
        ),
        "if-return select fold should keep wider else-arm type: {:#?}",
        if_ret_stmts
    );

    // 3. seed-then-overwrite fold
    let mut seed_overwrite = make_func(
        vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("x".into()),
                rhs: wide_else,
            },
            HirStmt::If {
                origin: Default::default(),
                cond,
                then_body: vec![HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("x".into()),
                    rhs: narrow_then,
                }],
                else_body: vec![],
            },
            HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
        ],
        vec![NirBinding {
            name: "x".into(),
            ty: u32_ty.clone(),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }],
    );
    apply_hir_presentation(&mut seed_overwrite);
    assert!(
        matches!(
            seed_overwrite.body.as_slice(),
            [HirStmt::Return(Some(HirExpr::Select { ty, .. }), _)] if *ty == u32_ty
        ),
        "seed-overwrite select fold should keep wider else-arm type: {:#?}",
        seed_overwrite.body
    );
}

#[test]
fn select_arm_type_join_preserves_signedness_and_unknown_width() {
    let u8_ty = int_ty(8, false);
    let i8_ty = int_ty(8, true);
    let i32_ty = int_ty(32, true);
    let u32_ty = int_ty(32, false);
    let i64_ty = int_ty(64, true);

    assert_eq!(join_select_arm_types(u8_ty.clone(), u32_ty.clone()), u32_ty);
    assert_eq!(join_select_arm_types(u32_ty.clone(), u8_ty.clone()), u32_ty);
    assert_eq!(join_select_arm_types(u8_ty.clone(), i32_ty.clone()), i32_ty);
    assert_eq!(join_select_arm_types(i8_ty, u32_ty.clone()), i64_ty);
    assert_eq!(join_select_arm_types(i32_ty, u32_ty), i64_ty);
    assert_eq!(
        join_select_arm_types(u8_ty, NirType::Unknown),
        NirType::Unknown
    );
}
