use super::*;
use crate::midend::MlilPreviewOptions;
use crate::render::render_layered_pseudocode;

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
    collapse_trivial_assign_returns(&mut collapsed, &globals);
    assert_eq!(collapsed, body, "collapse_trivial_assign_returns");
    let mut joined = body.clone();
    fold_redundant_select_return_join(&mut joined, &globals);
    assert_eq!(joined, body, "fold_redundant_select_return_join");
    // Control: for a local the same pair folds.
    let none = HashSet::new();
    let mut local_fold = body.clone();
    assert!(collapse_trivial_assign_returns(&mut local_fold, &none));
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
fn hir_presentation_folds_add_ints_param_home_and_temp() {
    // Mirrors gcc -O0 add_ints HIR/NIR shape:
    //   param_10 = param_1;
    //   param_18 = param_2;
    //   uVar6 = param_18;
    //   uVar6 = uVar6 + param_10;
    //   return uVar6;
    let mut func = HirFunction {
        name: "add_ints".into(),
        params: vec![param("param_1"), param("param_2")],
        locals: vec![local("param_10"), local("param_18"), local("uVar6")],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("param_10".into()),
                rhs: HirExpr::Var("param_1".into()),
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("param_18".into()),
                rhs: HirExpr::Var("param_2".into()),
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("uVar6".into()),
                rhs: HirExpr::Var("param_18".into()),
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("uVar6".into()),
                rhs: HirExpr::Binary {
                    op: HirBinaryOp::Add,
                    lhs: Box::new(HirExpr::Var("uVar6".into())),
                    rhs: Box::new(HirExpr::Var("param_10".into())),
                    ty: int_ty(32, true),
                },
            },
            HirStmt::Return(Some(HirExpr::Var("uVar6".into())), Default::default()),
        ],
        ..Default::default()
    };

    let options = MlilPreviewOptions::default();
    let layered = render_layered_pseudocode(&func, &options);

    assert!(
        layered.nir.contains("param_10") || layered.nir.contains("uVar6"),
        "NIR should keep mechanical aliases:\n{}",
        layered.nir
    );
    assert!(
        !layered.hir.contains("param_10"),
        "HIR should fold param home aliases:\n{}",
        layered.hir
    );
    assert!(
        !layered.hir.contains("param_18"),
        "HIR should fold param home aliases:\n{}",
        layered.hir
    );
    assert!(
        !layered.hir.contains("uVar6"),
        "HIR should fold return temp:\n{}",
        layered.hir
    );
    assert!(
        layered.hir.contains("param_1")
            && layered.hir.contains("param_2")
            && layered.hir.contains('+'),
        "HIR should return param_1 + param_2 style:\n{}",
        layered.hir
    );

    apply_hir_presentation(&mut func);
    assert!(
        func.locals.is_empty(),
        "no leftover locals: {:?}",
        func.locals
    );
    assert_eq!(func.body.len(), 1);
    match &func.body[0] {
        HirStmt::Return(
            Some(HirExpr::Binary {
                op: HirBinaryOp::Add,
                lhs,
                rhs,
                ..
            }),
            _,
        ) => {
            let names = match (lhs.as_ref(), rhs.as_ref()) {
                (HirExpr::Var(a), HirExpr::Var(b)) => (a.as_str(), b.as_str()),
                other => panic!("expected var+var, got {other:?}"),
            };
            assert!(
                (names.0 == "param_1" && names.1 == "param_2")
                    || (names.0 == "param_2" && names.1 == "param_1"),
                "unexpected add operands: {names:?}"
            );
        }
        other => panic!("expected return add, got {other:?}"),
    }
}

#[test]
fn hir_presentation_keeps_mutated_param_home() {
    // param_10 = param_1; param_10 >>= 1;  — multi-def, do not alias-fold.
    let mut func = HirFunction {
        name: "count_bits_like".into(),
        params: vec![param("param_1")],
        locals: vec![local("param_10")],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("param_10".into()),
                rhs: HirExpr::Var("param_1".into()),
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("param_10".into()),
                rhs: HirExpr::Binary {
                    op: HirBinaryOp::Shr,
                    lhs: Box::new(HirExpr::Var("param_10".into())),
                    rhs: Box::new(HirExpr::Const(1, int_ty(32, false))),
                    ty: int_ty(32, true),
                },
            },
            HirStmt::Return(Some(HirExpr::Var("param_10".into())), Default::default()),
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    // Seed copy may fold into self-update: param_10 = param_1 >> 1; return param_10
    // or further collapse to return param_1 >> 1. Multi-def path must not
    // rewrite the mutated home as a pure alias of param_1 across the shift.
    let code = crate::midend::print_hir_function(&func);
    assert!(
        code.contains(">>") || code.contains("param_10"),
        "shift should remain: {code}"
    );
    // Must not claim `return param_1` alone.
    assert!(
        !matches!(
            func.body.as_slice(),
            [HirStmt::Return(Some(HirExpr::Var(n)), _)] if n == "param_1"
        ),
        "must not drop the shift: {code}"
    );
}

#[test]
fn hir_presentation_keeps_saved_call_result_across_redef() {
    // rax = f(); rbx = rax; rax = g(); rax += rbx  must not become rax += rax.
    let mut func = HirFunction {
        name: "dual_call".into(),
        params: vec![param("param_1")],
        locals: vec![local("rax"), local("rbx")],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("rax".into()),
                rhs: HirExpr::Call {
                    origin: None,
                    target: "f".into(),
                    args: vec![HirExpr::Var("param_1".into())],
                    ty: int_ty(32, true),
                },
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("rbx".into()),
                rhs: HirExpr::Var("rax".into()),
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("rax".into()),
                rhs: HirExpr::Call {
                    origin: None,
                    target: "g".into(),
                    args: vec![HirExpr::Var("param_1".into())],
                    ty: int_ty(32, true),
                },
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("rax".into()),
                rhs: HirExpr::Binary {
                    op: HirBinaryOp::Add,
                    lhs: Box::new(HirExpr::Var("rax".into())),
                    rhs: Box::new(HirExpr::Var("rbx".into())),
                    ty: int_ty(32, true),
                },
            },
            HirStmt::Return(Some(HirExpr::Var("rax".into())), Default::default()),
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    assert!(
        !code.contains("rax += rax") && !code.contains("rax = rax + rax"),
        "must not fold saved call result into reassigned surface:\n{code}"
    );
    assert!(
        code.contains("rbx") || code.contains("f("),
        "first call result must remain distinguishable:\n{code}"
    );
}

fn le(lhs: &str, rhs: &str) -> HirExpr {
    HirExpr::Binary {
        op: HirBinaryOp::Le,
        lhs: Box::new(HirExpr::Var(lhs.into())),
        rhs: Box::new(HirExpr::Var(rhs.into())),
        ty: NirType::Bool,
    }
}

#[test]
fn hir_presentation_recovers_clamp_goto_diamond() {
    // O0 clamp shape: param homes + if-goto join return.
    let func = HirFunction {
        name: "clamp".into(),
        params: vec![param("param_1"), param("param_2"), param("param_3")],
        locals: vec![
            local("param_10"),
            local("param_18"),
            local("param_20"),
            local("rax"),
        ],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("param_10".into()),
                rhs: HirExpr::Var("param_1".into()),
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("param_18".into()),
                rhs: HirExpr::Var("param_2".into()),
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("param_20".into()),
                rhs: HirExpr::Var("param_3".into()),
            },
            HirStmt::If {
                origin: Default::default(),
                cond: le("param_18", "param_10"),
                then_body: vec![HirStmt::Goto("L1".into())],
                else_body: vec![],
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("rax".into()),
                rhs: HirExpr::Var("param_18".into()),
            },
            HirStmt::Goto("Lret".into()),
            HirStmt::Label("L1".into()),
            HirStmt::If {
                origin: Default::default(),
                cond: le("param_10", "param_20"),
                then_body: vec![HirStmt::Goto("L2".into())],
                else_body: vec![],
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("rax".into()),
                rhs: HirExpr::Var("param_20".into()),
            },
            HirStmt::Goto("Lret".into()),
            HirStmt::Label("L2".into()),
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("rax".into()),
                rhs: HirExpr::Var("param_10".into()),
            },
            HirStmt::Label("Lret".into()),
            HirStmt::Return(Some(HirExpr::Var("rax".into())), Default::default()),
        ],
        ..Default::default()
    };

    let options = MlilPreviewOptions::default();
    let layered = render_layered_pseudocode(&func, &options);
    assert!(
        layered.nir.contains("goto") || layered.nir.contains("param_10"),
        "NIR keeps mechanical control:\n{}",
        layered.nir
    );
    assert!(
        !layered.hir.contains("goto"),
        "HIR should eliminate gotos:\n{}",
        layered.hir
    );
    assert!(
        !layered.hir.contains("param_10")
            && !layered.hir.contains("param_18")
            && !layered.hir.contains("param_20"),
        "HIR should fold param homes:\n{}",
        layered.hir
    );
    assert!(
        layered.hir.contains("param_1")
            && layered.hir.contains("param_2")
            && layered.hir.contains("param_3"),
        "HIR should mention formals:\n{}",
        layered.hir
    );
    // Pure diamond may stay as if/else or fold further into nested select/ternary.
    assert!(
        layered.hir.contains("if") || layered.hir.contains('?'),
        "HIR should be structured if/else or pure select:\n{}",
        layered.hir
    );
    assert!(
        layered.hir.contains("return"),
        "HIR should return a value:\n{}",
        layered.hir
    );
}

#[test]
fn hir_presentation_keeps_goto_target_after_unconditional_return() {
    // A forward `goto` jumps past an unconditional `return` into code
    // laid out later in the body (e.g. a rarely-taken branch a compiler
    // placed after the common-path return) -- `prune_unreachable_after_
    // total_return` must not treat that trailing labeled block as dead
    // just because it textually follows a `return`, or the goto is left
    // dangling and the labeled code silently disappears from HIR.
    let func = HirFunction {
        name: "f".into(),
        params: vec![param("param_1")],
        locals: vec![local("x"), local("y")],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::If {
                origin: Default::default(),
                cond: le("param_1", "param_1"),
                then_body: vec![HirStmt::Goto("L1".into())],
                else_body: vec![],
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("x".into()),
                rhs: HirExpr::Const(1, int_ty(32, true)),
            },
            HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
            HirStmt::Label("L1".into()),
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("y".into()),
                rhs: HirExpr::Const(2, int_ty(32, true)),
            },
            HirStmt::Return(Some(HirExpr::Var("y".into())), Default::default()),
        ],
        ..Default::default()
    };

    let options = MlilPreviewOptions::default();
    let layered = render_layered_pseudocode(&func, &options);
    if layered.hir.contains("goto") {
        assert!(
            layered.hir.contains("L1:"),
            "HIR keeps a `goto L1` only if `L1:` is still defined somewhere:\n{}",
            layered.hir
        );
    }
    assert!(
        layered.hir.contains('2'),
        "HIR must not drop the labeled tail (y = 2) reachable only via goto:\n{}",
        layered.hir
    );
}

#[test]
fn hir_presentation_keeps_nested_goto_target_after_unconditional_return() {
    let func = HirFunction {
        name: "f".into(),
        params: vec![param("param_1")],
        locals: vec![local("x")],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::If {
                origin: Default::default(),
                cond: le("param_1", "param_1"),
                then_body: vec![HirStmt::Goto("L1".into())],
                else_body: vec![],
            },
            HirStmt::Return(
                Some(HirExpr::Const(1, int_ty(32, true))),
                Default::default(),
            ),
            HirStmt::Block(vec![
                HirStmt::Label("L1".into()),
                HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("x".into()),
                    rhs: HirExpr::Const(2, int_ty(32, true)),
                },
                HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
            ]),
        ],
        ..Default::default()
    };

    let options = MlilPreviewOptions::default();
    let layered = render_layered_pseudocode(&func, &options);
    if layered.hir.contains("goto") {
        assert!(layered.hir.contains("L1:"), "{0}", layered.hir);
    }
    assert!(layered.hir.contains('2'), "{0}", layered.hir);
}

#[test]
fn hir_presentation_keeps_cross_scope_target_during_local_if_recovery() {
    let cond = || HirStmt::If {
        origin: Default::default(),
        cond: le("param_1", "param_1"),
        then_body: vec![HirStmt::Goto("L1".into())],
        else_body: vec![],
    };
    let func = HirFunction {
        name: "f".into(),
        params: vec![param("param_1")],
        locals: vec![local("x")],
        return_type: int_ty(32, true),
        body: vec![
            cond(),
            HirStmt::Block(vec![
                cond(),
                HirStmt::Return(
                    Some(HirExpr::Const(1, int_ty(32, true))),
                    Default::default(),
                ),
                HirStmt::Label("L1".into()),
                HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("x".into()),
                    rhs: HirExpr::Const(2, int_ty(32, true)),
                },
                HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
            ]),
        ],
        ..Default::default()
    };

    let options = MlilPreviewOptions::default();
    let layered = render_layered_pseudocode(&func, &options);
    if layered.hir.contains("goto") {
        assert!(layered.hir.contains("L1:"), "{0}", layered.hir);
    }
    assert!(layered.hir.contains('2'), "{0}", layered.hir);
}

#[test]
fn hir_presentation_recovers_count_bits_while_loop() {
    // goto Lcond; Lbody: …; Lcond: if (x) goto Lbody;
    let func = HirFunction {
        name: "count_bits".into(),
        params: vec![NirBinding {
            name: "param_1".into(),
            ty: int_ty(32, false),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        locals: vec![
            NirBinding {
                name: "param_10".into(),
                ty: int_ty(32, false),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            },
            local("local_4"),
            local("uVar7"),
        ],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("param_10".into()),
                rhs: HirExpr::Var("param_1".into()),
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("local_4".into()),
                rhs: HirExpr::Const(0, int_ty(32, true)),
            },
            HirStmt::Goto("Lcond".into()),
            HirStmt::Label("Lbody".into()),
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("uVar7".into()),
                rhs: HirExpr::Var("param_10".into()),
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("uVar7".into()),
                rhs: HirExpr::Binary {
                    op: HirBinaryOp::And,
                    lhs: Box::new(HirExpr::Var("uVar7".into())),
                    rhs: Box::new(HirExpr::Const(1, int_ty(32, true))),
                    ty: int_ty(32, true),
                },
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("local_4".into()),
                rhs: HirExpr::Binary {
                    op: HirBinaryOp::Add,
                    lhs: Box::new(HirExpr::Var("local_4".into())),
                    rhs: Box::new(HirExpr::Var("uVar7".into())),
                    ty: int_ty(32, true),
                },
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("param_10".into()),
                rhs: HirExpr::Binary {
                    op: HirBinaryOp::Shr,
                    lhs: Box::new(HirExpr::Var("param_10".into())),
                    rhs: Box::new(HirExpr::Const(1, int_ty(32, false))),
                    ty: int_ty(32, false),
                },
            },
            HirStmt::Label("Lcond".into()),
            HirStmt::If {
                origin: Default::default(),
                cond: HirExpr::Var("param_10".into()),
                then_body: vec![HirStmt::Goto("Lbody".into())],
                else_body: vec![],
            },
            HirStmt::Return(Some(HirExpr::Var("local_4".into())), Default::default()),
        ],
        ..Default::default()
    };

    let layered = render_layered_pseudocode(&func, &MlilPreviewOptions::default());
    assert!(
        layered.nir.contains("goto") || layered.nir.contains("Lcond"),
        "NIR keeps goto loop:\n{}",
        layered.nir
    );
    assert!(
        !layered.hir.contains("goto"),
        "HIR should drop gotos:\n{}",
        layered.hir
    );
    assert!(
        layered.hir.contains("while"),
        "HIR should recover while:\n{}",
        layered.hir
    );
    assert!(
        !layered.hir.contains("uVar7"),
        "HIR should fold bit temp:\n{}",
        layered.hir
    );
    assert!(
        !layered.hir.contains("while (1)") && !layered.hir.contains("while(1)"),
        "HIR should not leave while(1):\n{}",
        layered.hir
    );
}

#[test]
fn hir_presentation_folds_while_true_break_guard() {
    // Real count_bits shape after structuring: while(1){ if(!x) break; body }
    let mut func = HirFunction {
        name: "count_bits".into(),
        params: vec![NirBinding {
            name: "param_1".into(),
            ty: int_ty(32, false),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::ParamIndex(0)),
            initializer: None,
        }],
        locals: vec![
            NirBinding {
                name: "param_10".into(),
                ty: int_ty(32, false),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::Temp),
                initializer: None,
            },
            local("local_4"),
        ],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("param_10".into()),
                rhs: HirExpr::Var("param_1".into()),
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("local_4".into()),
                rhs: HirExpr::Const(0, int_ty(32, true)),
            },
            HirStmt::While {
                origin: Default::default(),
                cond: HirExpr::Const(1, int_ty(32, false)),
                body: vec![
                    HirStmt::If {
                        origin: Default::default(),
                        cond: HirExpr::Unary {
                            op: HirUnaryOp::Not,
                            expr: Box::new(HirExpr::Var("param_10".into())),
                            ty: NirType::Bool,
                        },
                        then_body: vec![HirStmt::Break],
                        else_body: vec![],
                    },
                    HirStmt::Assign {
                        origin: Default::default(),
                        lhs: HirLValue::Var("local_4".into()),
                        rhs: HirExpr::Binary {
                            op: HirBinaryOp::Add,
                            lhs: Box::new(HirExpr::Var("local_4".into())),
                            rhs: Box::new(HirExpr::Binary {
                                op: HirBinaryOp::And,
                                lhs: Box::new(HirExpr::Var("param_10".into())),
                                rhs: Box::new(HirExpr::Const(1, int_ty(32, true))),
                                ty: int_ty(32, true),
                            }),
                            ty: int_ty(32, true),
                        },
                    },
                    HirStmt::Assign {
                        origin: Default::default(),
                        lhs: HirLValue::Var("param_10".into()),
                        rhs: HirExpr::Binary {
                            op: HirBinaryOp::Shr,
                            lhs: Box::new(HirExpr::Var("param_10".into())),
                            rhs: Box::new(HirExpr::Const(1, int_ty(32, false))),
                            ty: int_ty(32, false),
                        },
                    },
                ],
            },
            HirStmt::Return(Some(HirExpr::Var("local_4".into())), Default::default()),
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    assert!(
        !code.contains("while (1)") && !code.contains("break"),
        "should fold while(1)/break:\n{code}"
    );
    assert!(
        code.contains("while") && code.contains("param_10"),
        "should keep while(param_10)-style loop:\n{code}"
    );
}

#[test]
fn hir_presentation_folds_nullcheck_select_return_join() {
    // apply_binop: rax = !p ? 0 : call(p); return !(p==0) ? rax : 0;
    let mut func = HirFunction {
        name: "apply_binop".into(),
        params: vec![
            NirBinding {
                name: "param_1".into(),
                ty: int_ty(64, false),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(0)),
                initializer: None,
            },
            NirBinding {
                name: "param_2".into(),
                ty: int_ty(32, false),
                surface_type_name: None,
                origin: Some(NirBindingOrigin::ParamIndex(1)),
                initializer: None,
            },
        ],
        locals: vec![NirBinding {
            name: "rax".into(),
            ty: int_ty(64, false),
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        }],
        return_type: int_ty(64, false),
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("rax".into()),
                rhs: HirExpr::Select {
                    cond: Box::new(HirExpr::Unary {
                        op: HirUnaryOp::Not,
                        expr: Box::new(HirExpr::Var("param_1".into())),
                        ty: NirType::Bool,
                    }),
                    then_expr: Box::new(HirExpr::Const(0, int_ty(64, false))),
                    else_expr: Box::new(HirExpr::Call {
                        origin: None,
                        target: "fn".into(),
                        args: vec![HirExpr::Var("param_2".into())],
                        ty: int_ty(64, false),
                    }),
                    ty: int_ty(64, false),
                },
            },
            HirStmt::Return(
                Some(HirExpr::Select {
                    cond: Box::new(HirExpr::Unary {
                        op: HirUnaryOp::Not,
                        expr: Box::new(HirExpr::Binary {
                            op: HirBinaryOp::Eq,
                            lhs: Box::new(HirExpr::Var("param_1".into())),
                            rhs: Box::new(HirExpr::Const(0, int_ty(64, false))),
                            ty: NirType::Bool,
                        }),
                        ty: NirType::Bool,
                    }),
                    then_expr: Box::new(HirExpr::Var("rax".into())),
                    else_expr: Box::new(HirExpr::Const(0, int_ty(64, false))),
                    ty: int_ty(64, false),
                }),
                Default::default(),
            ),
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    assert!(!code.contains("rax"), "rax join temp should fold:\n{code}");
    assert!(
        code.matches("param_1").count() <= 2,
        "should not double null-check param_1 excessively:\n{code}"
    );
    assert!(
        code.contains("return") && code.contains("fn"),
        "should keep call in return:\n{code}"
    );
}

#[test]
fn hir_presentation_drops_dead_flag_and_popcount_noise() {
    let mut func = HirFunction {
        name: "flag_noise".into(),
        params: vec![param("param_1")],
        locals: vec![local("zf"), local("xVar2"), local("uVar1"), local("result")],
        return_type: int_ty(32, true),
        body: vec![
            // Dead parity chain (never read).
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("uVar1".into()),
                rhs: HirExpr::Binary {
                    op: HirBinaryOp::And,
                    lhs: Box::new(HirExpr::Var("param_1".into())),
                    rhs: Box::new(HirExpr::Const(255, int_ty(32, false))),
                    ty: int_ty(32, false),
                },
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("xVar2".into()),
                rhs: HirExpr::Call {
                    origin: None,
                    target: "__popcount".into(),
                    args: vec![HirExpr::Var("uVar1".into())],
                    ty: int_ty(8, false),
                },
            },
            // Live flag used once in return — should inline.
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("zf".into()),
                rhs: HirExpr::Binary {
                    op: HirBinaryOp::Eq,
                    lhs: Box::new(HirExpr::Var("param_1".into())),
                    rhs: Box::new(HirExpr::Const(0, int_ty(32, true))),
                    ty: NirType::Bool,
                },
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("result".into()),
                rhs: HirExpr::Select {
                    cond: Box::new(HirExpr::Unary {
                        op: HirUnaryOp::Not,
                        expr: Box::new(HirExpr::Var("zf".into())),
                        ty: NirType::Bool,
                    }),
                    then_expr: Box::new(HirExpr::Const(1, int_ty(32, true))),
                    else_expr: Box::new(HirExpr::Const(0, int_ty(32, true))),
                    ty: int_ty(32, true),
                },
            },
            HirStmt::Return(Some(HirExpr::Var("result".into())), Default::default()),
        ],
        ..Default::default()
    };

    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    assert!(
        !code.contains("__popcount") && !code.contains("uVar1") && !code.contains("xVar2"),
        "dead popcount chain should drop:\n{code}"
    );
    assert!(
        !code.contains("zf"),
        "single-use flag should inline away:\n{code}"
    );
    assert!(
        code.contains("param_1") && code.contains("return"),
        "result should remain meaningful:\n{code}"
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
fn hir_presentation_keeps_signed_lane_zero_extension() {
    let signed_lane = HirExpr::Binary {
        op: HirBinaryOp::Add,
        lhs: Box::new(HirExpr::Var("lane".into())),
        rhs: Box::new(HirExpr::Const(1, int_ty(32, true))),
        ty: int_ty(32, true),
    };
    let mut func = HirFunction {
        name: "packed_lane".into(),
        params: vec![param("lane")],
        return_type: int_ty(64, false),
        body: vec![HirStmt::Return(
            Some(HirExpr::Cast {
                ty: int_ty(64, false),
                expr: Box::new(HirExpr::Cast {
                    ty: int_ty(32, false),
                    expr: Box::new(signed_lane),
                }),
            }),
            Default::default(),
        )],
        ..Default::default()
    };

    apply_hir_presentation(&mut func);
    let code = render_layered_pseudocode(&func, &MlilPreviewOptions::default());

    assert!(
        code.hir.contains("(unsigned long long)(uint)(lane + 1)"),
        "HIR must retain the signed-to-unsigned lane boundary:\n{}",
        code.hir
    );
}

#[test]
fn hir_presentation_keeps_a_truncation_under_a_widening_cast() {
    // `(uint)(uchar)wide` for a 32-bit unsigned `wide` reads its low
    // byte. Both casts are unsigned and the outer is the wider one, but
    // the inner is not width sugar.
    let mut wide = param("wide");
    wide.ty = int_ty(32, false);
    let mut func = HirFunction {
        name: "low_byte".into(),
        params: vec![wide],
        return_type: int_ty(32, false),
        body: vec![HirStmt::Return(
            Some(HirExpr::Cast {
                ty: int_ty(32, false),
                expr: Box::new(HirExpr::Cast {
                    ty: int_ty(8, false),
                    expr: Box::new(HirExpr::Var("wide".into())),
                }),
            }),
            Default::default(),
        )],
        ..Default::default()
    };

    apply_hir_presentation(&mut func);
    let code = render_layered_pseudocode(&func, &MlilPreviewOptions::default());

    assert!(
        code.hir.contains("(uchar)wide"),
        "the truncation must survive:\n{}",
        code.hir
    );
}

#[test]
fn hir_presentation_peels_a_widening_cast_over_a_narrower_unsigned_value() {
    // The rule the test above bounds still fires where it is sound:
    // `(unsigned long long)(uint)(narrow + 1)` for a 32-bit unsigned sum.
    // (A bare variable would be peeled by the declared-type rule instead.)
    let mut narrow = param("narrow");
    narrow.ty = int_ty(32, false);
    let sum = HirExpr::Binary {
        op: HirBinaryOp::Add,
        lhs: Box::new(HirExpr::Var("narrow".into())),
        rhs: Box::new(HirExpr::Const(1, int_ty(32, false))),
        ty: int_ty(32, false),
    };
    let mut func = HirFunction {
        name: "widen".into(),
        params: vec![narrow],
        return_type: int_ty(64, false),
        body: vec![HirStmt::Return(
            Some(HirExpr::Cast {
                ty: int_ty(64, false),
                expr: Box::new(HirExpr::Cast {
                    ty: int_ty(32, false),
                    expr: Box::new(sum),
                }),
            }),
            Default::default(),
        )],
        ..Default::default()
    };

    apply_hir_presentation(&mut func);
    let code = render_layered_pseudocode(&func, &MlilPreviewOptions::default());

    assert!(
        code.hir.contains("narrow + 1") && !code.hir.contains("(uint)"),
        "the inner cast is width sugar:\n{}",
        code.hir
    );
}

#[test]
fn hir_presentation_recovers_signum_goto_diamond() {
    let func = HirFunction {
        name: "signum".into(),
        params: vec![param("param_1")],
        locals: vec![local("param_10"), local("iVar4"), local("xVar9")],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("param_10".into()),
                rhs: HirExpr::Var("param_1".into()),
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("iVar4".into()),
                rhs: HirExpr::Var("param_10".into()),
            },
            HirStmt::If {
                origin: Default::default(),
                cond: HirExpr::Binary {
                    op: HirBinaryOp::LogicalOr,
                    lhs: Box::new(HirExpr::Binary {
                        op: HirBinaryOp::Eq,
                        lhs: Box::new(HirExpr::Var("iVar4".into())),
                        rhs: Box::new(HirExpr::Const(0, int_ty(32, true))),
                        ty: NirType::Bool,
                    }),
                    rhs: Box::new(HirExpr::Binary {
                        op: HirBinaryOp::SLt,
                        lhs: Box::new(HirExpr::Var("iVar4".into())),
                        rhs: Box::new(HirExpr::Const(0, int_ty(32, true))),
                        ty: NirType::Bool,
                    }),
                    ty: NirType::Bool,
                },
                then_body: vec![HirStmt::Goto("La".into())],
                else_body: vec![],
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("xVar9".into()),
                rhs: HirExpr::Const(1, int_ty(32, true)),
            },
            HirStmt::Goto("Lret".into()),
            HirStmt::Label("La".into()),
            HirStmt::If {
                origin: Default::default(),
                cond: HirExpr::Binary {
                    op: HirBinaryOp::SLe,
                    lhs: Box::new(HirExpr::Const(0, int_ty(32, true))),
                    rhs: Box::new(HirExpr::Var("param_10".into())),
                    ty: NirType::Bool,
                },
                then_body: vec![HirStmt::Goto("Lb".into())],
                else_body: vec![],
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("xVar9".into()),
                rhs: HirExpr::Const(-1, int_ty(32, true)),
            },
            HirStmt::Goto("Lret".into()),
            HirStmt::Label("Lb".into()),
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("xVar9".into()),
                rhs: HirExpr::Const(0, int_ty(32, true)),
            },
            HirStmt::Label("Lret".into()),
            HirStmt::Return(Some(HirExpr::Var("xVar9".into())), Default::default()),
        ],
        ..Default::default()
    };

    let layered = render_layered_pseudocode(&func, &MlilPreviewOptions::default());
    assert!(
        !layered.hir.contains("goto"),
        "HIR should eliminate gotos:\n{}",
        layered.hir
    );
    assert!(
        !layered.hir.contains("param_10") && !layered.hir.contains("iVar4"),
        "HIR should fold aliases/temps:\n{}",
        layered.hir
    );
    // Pure diamond may stay as if/else or fold further into nested select/ternary.
    assert!(
        layered.hir.contains("param_1")
            && (layered.hir.contains("if") || layered.hir.contains('?')),
        "HIR should be structured if/else or pure select on param_1:\n{}",
        layered.hir
    );
    assert!(
        layered.hir.contains("return"),
        "HIR should return a value:\n{}",
        layered.hir
    );
}

fn count_calls_in_stmts(stmts: &[HirStmt]) -> usize {
    stmts.iter().map(count_calls_in_stmt).sum()
}

fn count_calls_in_stmt(stmt: &HirStmt) -> usize {
    match stmt {
        HirStmt::Assign { rhs, .. } => count_calls_in_expr(rhs),
        HirStmt::Expr(e, _) | HirStmt::Return(Some(e), _) => count_calls_in_expr(e),
        HirStmt::Block(b) | HirStmt::While { body: b, .. } | HirStmt::DoWhile { body: b, .. } => {
            count_calls_in_stmts(b)
        }
        HirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            count_calls_in_expr(cond)
                + count_calls_in_stmts(then_body)
                + count_calls_in_stmts(else_body)
        }
        HirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            init.as_ref().map_or(0, |s| count_calls_in_stmt(s))
                + cond.as_ref().map_or(0, |e| count_calls_in_expr(e))
                + update.as_ref().map_or(0, |s| count_calls_in_stmt(s))
                + count_calls_in_stmts(body)
        }
        HirStmt::Switch {
            expr,
            cases,
            default,
            ..
        } => {
            count_calls_in_expr(expr)
                + cases
                    .iter()
                    .map(|c| count_calls_in_stmts(&c.body))
                    .sum::<usize>()
                + count_calls_in_stmts(default)
        }
        _ => 0,
    }
}

fn count_calls_in_expr(expr: &HirExpr) -> usize {
    match expr {
        HirExpr::Call { args, .. } => 1 + args.iter().map(count_calls_in_expr).sum::<usize>(),
        HirExpr::Unary { expr, .. } | HirExpr::Cast { expr, .. } => count_calls_in_expr(expr),
        HirExpr::Binary { lhs, rhs, .. } => count_calls_in_expr(lhs) + count_calls_in_expr(rhs),
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            count_calls_in_expr(cond)
                + count_calls_in_expr(then_expr)
                + count_calls_in_expr(else_expr)
        }
        HirExpr::Load { ptr, .. }
        | HirExpr::PtrOffset { base: ptr, .. }
        | HirExpr::FieldAccess { base: ptr, .. }
        | HirExpr::AggregateCopy { src: ptr, .. } => count_calls_in_expr(ptr),
        HirExpr::Index { base, index, .. } => {
            count_calls_in_expr(base) + count_calls_in_expr(index)
        }
        _ => 0,
    }
}

/// ADR 0011: multi-use call result must not be inlined into multiple call sites.
#[test]
fn hir_presentation_does_not_duplicate_multi_use_call() {
    let mut func = HirFunction {
        name: "multi_use_call".into(),
        params: vec![param("param_1")],
        locals: vec![local("x"), local("y")],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("x".into()),
                rhs: HirExpr::Call {
                    origin: None,
                    target: "side_effect".into(),
                    args: vec![HirExpr::Var("param_1".into())],
                    ty: int_ty(32, true),
                },
            },
            // Second use of x — must keep materialization (one call only).
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("y".into()),
                rhs: HirExpr::Binary {
                    op: HirBinaryOp::Add,
                    lhs: Box::new(HirExpr::Var("x".into())),
                    rhs: Box::new(HirExpr::Const(1, int_ty(32, true))),
                    ty: int_ty(32, true),
                },
            },
            HirStmt::Return(
                Some(HirExpr::Binary {
                    op: HirBinaryOp::Add,
                    lhs: Box::new(HirExpr::Var("x".into())),
                    rhs: Box::new(HirExpr::Var("y".into())),
                    ty: int_ty(32, true),
                }),
                Default::default(),
            ),
        ],
        ..Default::default()
    };
    let before = count_calls_in_stmts(&func.body);
    assert_eq!(before, 1, "fixture must start with one call");
    apply_hir_presentation(&mut func);
    let after = count_calls_in_stmts(&func.body);
    assert_eq!(
        after, 1,
        "presentation must not re-execute call; body={:?}",
        func.body
    );
    let code = crate::midend::print_hir_function(&func);
    assert_eq!(
        code.matches("side_effect").count(),
        1,
        "printed HIR must mention call once:\n{code}"
    );
}

/// ADR 0011: single-eval collapse of call into return is OK (still one call).
#[test]
fn hir_presentation_collapses_single_use_call_return_without_duplicating() {
    let mut func = HirFunction {
        name: "once_call".into(),
        params: vec![param("param_1")],
        locals: vec![local("x")],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("x".into()),
                rhs: HirExpr::Call {
                    origin: None,
                    target: "once".into(),
                    args: vec![HirExpr::Var("param_1".into())],
                    ty: int_ty(32, true),
                },
            },
            HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    assert_eq!(count_calls_in_stmts(&func.body), 1);
    let code = crate::midend::print_hir_function(&func);
    assert!(
        code.contains("return") && code.matches("once(").count() == 1,
        "single-use call may fold into return once:\n{code}"
    );
}

#[test]
fn hir_presentation_folds_if_else_pure_assign_to_select() {
    let mut func = HirFunction {
        name: "clamp_like".into(),
        params: vec![param("param_1")],
        locals: vec![local("x")],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::If {
                origin: Default::default(),
                cond: le("param_1", "0"),
                then_body: vec![HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("x".into()),
                    rhs: HirExpr::Const(0, int_ty(32, true)),
                }],
                else_body: vec![HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("x".into()),
                    rhs: HirExpr::Var("param_1".into()),
                }],
            },
            HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    // Prefer select form (and optional return collapse): no residual if/else.
    assert!(
        !code.contains("if (") && (code.contains('?') || code.contains("return")),
        "expected pure if/else assign fold into select:\n{code}"
    );
    assert!(
        code.contains("return") && (code.contains("param_1") || code.contains('0')),
        "must keep both branch values:\n{code}"
    );
}

#[test]
fn hir_presentation_keeps_if_else_pure_returns_as_statements() {
    let mut func = HirFunction {
        name: "minmax_ret".into(),
        params: vec![param("param_1")],
        locals: vec![],
        return_type: int_ty(32, true),
        body: vec![HirStmt::If {
            origin: Default::default(),
            cond: le("param_1", "0"),
            then_body: vec![HirStmt::Return(
                Some(HirExpr::Const(0, int_ty(32, true))),
                Default::default(),
            )],
            else_body: vec![HirStmt::Return(
                Some(HirExpr::Var("param_1".into())),
                Default::default(),
            )],
        }],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    assert!(
        code.contains("if (") && !code.contains('?'),
        "if/else returns must stay statements, not become a ternary:\n{code}"
    );
}

#[test]
fn hir_presentation_does_not_fold_effectful_if_else_assign() {
    let mut func = HirFunction {
        name: "side_effect_branch".into(),
        params: vec![param("param_1")],
        locals: vec![local("x")],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::If {
                origin: Default::default(),
                cond: le("param_1", "0"),
                then_body: vec![HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("x".into()),
                    rhs: HirExpr::Call {
                        origin: None,
                        target: "side".into(),
                        args: vec![],
                        ty: int_ty(32, true),
                    },
                }],
                else_body: vec![HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("x".into()),
                    rhs: HirExpr::Var("param_1".into()),
                }],
            },
            HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    // Must keep a single evaluation of `side()` — do not select-fold call arms.
    assert_eq!(count_calls_in_stmts(&func.body), 1);
    let code = crate::midend::print_hir_function(&func);
    assert!(
        code.contains("if (") || code.contains("side("),
        "effectful branch must not become multi-eval select:\n{code}"
    );
}

#[test]
fn hir_presentation_strips_empty_else() {
    // No prior seed for `y` so seed+overwrite does not fold this into select.
    let mut func = HirFunction {
        name: "maybe_set".into(),
        params: vec![param("param_1")],
        locals: vec![local("y")],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::If {
                origin: Default::default(),
                cond: le("param_1", "0"),
                then_body: vec![HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("y".into()),
                    rhs: HirExpr::Const(0, int_ty(32, true)),
                }],
                else_body: vec![HirStmt::Block(vec![])],
            },
            HirStmt::Return(Some(HirExpr::Var("y".into())), Default::default()),
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    assert!(
        !code.contains("else"),
        "empty else arm should be stripped:\n{code}"
    );
    assert!(
        code.contains("if ("),
        "residual if should remain after empty-else strip:\n{code}"
    );
}

#[test]
fn hir_presentation_keeps_if_return_fallthrough_return_as_statements() {
    let mut func = HirFunction {
        name: "early_ret".into(),
        params: vec![param("param_1")],
        locals: vec![],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::If {
                origin: Default::default(),
                cond: le("param_1", "0"),
                then_body: vec![HirStmt::Return(
                    Some(HirExpr::Const(0, int_ty(32, true))),
                    Default::default(),
                )],
                else_body: vec![],
            },
            HirStmt::Return(Some(HirExpr::Var("param_1".into())), Default::default()),
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    assert!(
        code.contains("if (") && !code.contains('?') && code.matches("return").count() == 2,
        "if-return + fallthrough return must stay statements, not become a ternary:\n{code}"
    );
}

/// Regression: pure assigns inside if/else used after the if must not be
/// deleted by nested dead-elim (whole-function use counts required).
#[test]
fn hir_presentation_keeps_branch_defs_used_after_if() {
    let mut func = HirFunction {
        name: "branch_join".into(),
        params: vec![param("param_1")],
        locals: vec![local("x")],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::If {
                origin: Default::default(),
                cond: HirExpr::Binary {
                    op: HirBinaryOp::SGt,
                    lhs: Box::new(HirExpr::Var("param_1".into())),
                    rhs: Box::new(HirExpr::Const(0, int_ty(32, true))),
                    ty: NirType::Bool,
                },
                then_body: vec![HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("x".into()),
                    rhs: HirExpr::Const(1, int_ty(32, true)),
                }],
                else_body: vec![HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("x".into()),
                    rhs: HirExpr::Const(-1, int_ty(32, true)),
                }],
            },
            HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    // Must return a concrete value, not an undefined local.
    assert!(
        code.contains("return") && (code.contains('1') || code.contains('-') || code.contains('?')),
        "branch join value must survive presentation:\n{code}"
    );
    assert!(
        !code.contains("return x") && !code.contains("return xVar"),
        "must not return an undefined join temp:\n{code}"
    );
}

/// signum-like: positive branch + else select must keep a defined return.
#[test]
fn hir_presentation_signum_like_keeps_defined_return() {
    let mut func = HirFunction {
        name: "signum_like".into(),
        params: vec![param("param_1")],
        locals: vec![local("xVar9"), local("sf")],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::If {
                origin: Default::default(),
                // NIR-ish: `0 < param_1` (const-left; canonicalize may commute).
                cond: HirExpr::Binary {
                    op: HirBinaryOp::SLt,
                    lhs: Box::new(HirExpr::Const(0, int_ty(32, true))),
                    rhs: Box::new(HirExpr::Var("param_1".into())),
                    ty: NirType::Bool,
                },
                then_body: vec![HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("xVar9".into()),
                    rhs: HirExpr::Const(1, int_ty(32, true)),
                }],
                else_body: vec![
                    HirStmt::Assign {
                        origin: Default::default(),
                        lhs: HirLValue::Var("sf".into()),
                        rhs: HirExpr::Binary {
                            op: HirBinaryOp::SLt,
                            lhs: Box::new(HirExpr::Var("param_1".into())),
                            rhs: Box::new(HirExpr::Const(0, int_ty(32, true))),
                            ty: NirType::Bool,
                        },
                    },
                    HirStmt::Assign {
                        origin: Default::default(),
                        lhs: HirLValue::Var("xVar9".into()),
                        rhs: HirExpr::Select {
                            cond: Box::new(HirExpr::Unary {
                                op: HirUnaryOp::Not,
                                expr: Box::new(HirExpr::Var("sf".into())),
                                ty: NirType::Bool,
                            }),
                            then_expr: Box::new(HirExpr::Const(0, int_ty(32, true))),
                            else_expr: Box::new(HirExpr::Const(-1, int_ty(32, true))),
                            ty: int_ty(32, true),
                        },
                    },
                ],
            },
            HirStmt::Return(Some(HirExpr::Var("xVar9".into())), Default::default()),
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    assert!(
        code.contains("return") && (code.contains('1') || code.contains('0') || code.contains('-')),
        "signum-like must keep defined return values:\n{code}"
    );
    assert!(
        !code.contains("return xVar9") && !code.contains("return xVar"),
        "must not return undefined xVar after presentation:\n{code}"
    );
}

#[test]
fn hir_presentation_inverts_empty_then_else() {
    let mut func = HirFunction {
        name: "empty_then".into(),
        params: vec![param("param_1")],
        locals: vec![local("x")],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("x".into()),
                rhs: HirExpr::Const(1, int_ty(32, true)),
            },
            HirStmt::If {
                origin: Default::default(),
                cond: le("param_1", "0"),
                then_body: vec![],
                else_body: vec![HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("x".into()),
                    rhs: HirExpr::Const(0, int_ty(32, true)),
                }],
            },
            HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    let else_count = code.matches("else").count();
    assert_eq!(
        else_count, 0,
        "empty then should invert to single if:\n{code}"
    );
    assert!(
        code.contains("if (") || code.contains('?'),
        "must retain a branch form:\n{code}"
    );
}

#[test]
fn hir_presentation_canonicalizes_const_left_comparison() {
    let mut func = HirFunction {
        name: "cmp_left".into(),
        params: vec![param("param_1")],
        locals: vec![],
        return_type: int_ty(32, true),
        body: vec![HirStmt::If {
            origin: Default::default(),
            cond: HirExpr::Binary {
                op: HirBinaryOp::SLe,
                lhs: Box::new(HirExpr::Const(0, int_ty(32, true))),
                rhs: Box::new(HirExpr::Var("param_1".into())),
                ty: NirType::Bool,
            },
            then_body: vec![HirStmt::Return(
                Some(HirExpr::Const(1, int_ty(32, true))),
                Default::default(),
            )],
            else_body: vec![HirStmt::Return(
                Some(HirExpr::Const(0, int_ty(32, true))),
                Default::default(),
            )],
        }],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    // After const-left commute: `param_1 >= 0` (not `0 <= param_1`).
    let const_left = code.contains("0 <=") || code.contains("0 < ") || code.contains("(0 <=");
    assert!(
        !const_left,
        "const-left comparison should commute to var-left:\n{code}"
    );
    assert!(
        code.contains("param_1") && (code.contains(">=") || code.contains('?')),
        "expected var-left comparison or folded select:\n{code}"
    );
}

#[test]
fn hir_presentation_peels_not_eq_zero() {
    let mut func = HirFunction {
        name: "not_eq0".into(),
        params: vec![param("param_1")],
        locals: vec![],
        return_type: int_ty(32, true),
        body: vec![HirStmt::If {
            origin: Default::default(),
            cond: HirExpr::Unary {
                op: HirUnaryOp::Not,
                expr: Box::new(HirExpr::Binary {
                    op: HirBinaryOp::Eq,
                    lhs: Box::new(HirExpr::Var("param_1".into())),
                    rhs: Box::new(HirExpr::Const(0, int_ty(32, true))),
                    ty: NirType::Bool,
                }),
                ty: NirType::Bool,
            },
            then_body: vec![HirStmt::Return(
                Some(HirExpr::Const(1, int_ty(32, true))),
                Default::default(),
            )],
            else_body: vec![HirStmt::Return(
                Some(HirExpr::Const(0, int_ty(32, true))),
                Default::default(),
            )],
        }],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    assert!(
        !code.contains("!(") && !code.contains("== 0"),
        "!(x == 0) should peel toward != form:\n{code}"
    );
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

#[test]
fn hir_presentation_folds_seed_if_overwrite_assign() {
    let mut func = HirFunction {
        name: "clamp0".into(),
        params: vec![param("param_1")],
        locals: vec![local("x")],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("x".into()),
                rhs: HirExpr::Var("param_1".into()),
            },
            HirStmt::If {
                origin: Default::default(),
                cond: le("x", "0"),
                then_body: vec![HirStmt::Assign {
                    origin: Default::default(),
                    lhs: HirLValue::Var("x".into()),
                    rhs: HirExpr::Const(0, int_ty(32, true)),
                }],
                else_body: vec![],
            },
            HirStmt::Return(Some(HirExpr::Var("x".into())), Default::default()),
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    assert!(
        !code.contains("if (") && (code.contains('?') || code.contains("return")),
        "expected seed + if overwrite → select:\n{code}"
    );
    assert!(
        !code.contains("goto") && code.contains("param_1"),
        "must keep formal and drop control noise:\n{code}"
    );
}

fn eq_const(var: &str, value: i64) -> HirExpr {
    HirExpr::Binary {
        op: HirBinaryOp::Eq,
        lhs: Box::new(HirExpr::Var(var.into())),
        rhs: Box::new(HirExpr::Const(value, int_ty(32, true))),
        ty: NirType::Bool,
    }
}

#[test]
fn hir_presentation_recovers_switch_from_lowered_if_chain() {
    let mut func = HirFunction {
        name: "lowered_switch".into(),
        params: vec![param("param_1")],
        locals: vec![],
        return_type: int_ty(32, true),
        body: vec![HirStmt::If {
            origin: Default::default(),
            cond: eq_const("param_1", 1),
            then_body: vec![HirStmt::Return(
                Some(HirExpr::Const(10, int_ty(32, true))),
                Default::default(),
            )],
            else_body: vec![HirStmt::If {
                origin: Default::default(),
                cond: eq_const("param_1", 2),
                then_body: vec![HirStmt::Return(
                    Some(HirExpr::Const(20, int_ty(32, true))),
                    Default::default(),
                )],
                else_body: vec![HirStmt::If {
                    origin: Default::default(),
                    cond: eq_const("param_1", 3),
                    then_body: vec![HirStmt::Return(
                        Some(HirExpr::Const(30, int_ty(32, true))),
                        Default::default(),
                    )],
                    else_body: vec![HirStmt::Return(
                        Some(HirExpr::Const(-1, int_ty(32, true))),
                        Default::default(),
                    )],
                }],
            }],
        }],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    assert!(
        code.contains("switch (param_1)")
            && code.contains("case 1:")
            && code.contains("case 2:")
            && code.contains("case 3:")
            && code.contains("default:"),
        "three-arm lowered if-chain should recover to a switch:\n{code}"
    );
    assert!(
        !code.contains("if ("),
        "if-chain should be fully consumed by the switch:\n{code}"
    );
}

fn break_if_chain_func(break_arm: usize) -> HirFunction {
    // while (1) { if (p==1) A else if (p==2) B else if (p==3) C else D }
    // with `break;` placed in the chosen arm (0..=2 = case arms, 3 = else tail).
    let ret = |v: i64| {
        HirStmt::Return(
            Some(HirExpr::Const(v, int_ty(32, true))),
            Default::default(),
        )
    };
    let arm = |idx: usize, v: i64| {
        if idx == break_arm {
            vec![HirStmt::Break]
        } else {
            vec![ret(v)]
        }
    };
    HirFunction {
        name: "loop_with_break".into(),
        params: vec![param("param_1")],
        locals: vec![],
        return_type: int_ty(32, true),
        body: vec![HirStmt::While {
            origin: Default::default(),
            cond: HirExpr::Const(1, int_ty(32, true)),
            body: vec![HirStmt::If {
                origin: Default::default(),
                cond: eq_const("param_1", 1),
                then_body: arm(0, 10),
                else_body: vec![HirStmt::If {
                    origin: Default::default(),
                    cond: eq_const("param_1", 2),
                    then_body: arm(1, 20),
                    else_body: vec![HirStmt::If {
                        origin: Default::default(),
                        cond: eq_const("param_1", 3),
                        then_body: arm(2, 30),
                        else_body: arm(3, -1),
                    }],
                }],
            }],
        }],
        ..Default::default()
    }
}

#[test]
fn hir_presentation_keeps_if_chain_when_arm_breaks_out_of_loop() {
    // A `break` inside a `switch` leaves the switch, not the loop, so the
    // loop-exiting `break` must stay in an `if` chain.
    for break_arm in 0..4 {
        let mut func = break_if_chain_func(break_arm);
        apply_hir_presentation(&mut func);
        let code = crate::midend::print_hir_function(&func);
        assert!(
            !code.contains("switch ("),
            "break in arm {break_arm} must not be captured by a switch:\n{code}"
        );
        assert!(code.contains("break;"), "break must survive:\n{code}");
    }
}

#[test]
fn hir_presentation_recovers_switch_when_break_is_inside_a_nested_loop() {
    // The nested loop captures its own `break`, so nothing leaves the chain.
    let ret = |v: i64| {
        HirStmt::Return(
            Some(HirExpr::Const(v, int_ty(32, true))),
            Default::default(),
        )
    };
    let inner = vec![HirStmt::While {
        origin: Default::default(),
        cond: HirExpr::Const(1, int_ty(32, true)),
        body: vec![HirStmt::Break],
    }];
    let mut func = HirFunction {
        name: "nested_loop_break".into(),
        params: vec![param("param_1")],
        locals: vec![],
        return_type: int_ty(32, true),
        body: vec![HirStmt::If {
            origin: Default::default(),
            cond: eq_const("param_1", 1),
            then_body: inner,
            else_body: vec![HirStmt::If {
                origin: Default::default(),
                cond: eq_const("param_1", 2),
                then_body: vec![ret(20)],
                else_body: vec![HirStmt::If {
                    origin: Default::default(),
                    cond: eq_const("param_1", 3),
                    then_body: vec![ret(30)],
                    else_body: vec![ret(-1)],
                }],
            }],
        }],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    assert!(
        code.contains("switch (param_1)"),
        "a break captured by a nested loop must not block recovery:\n{code}"
    );
}

#[test]
fn hir_presentation_keeps_a_label_that_a_goto_outside_its_block_still_targets() {
    // `L` sits in the `then` arm next to its `return`; the second `goto L`
    // is outside that arm. Rewriting the in-arm `goto` must not delete `L`,
    // or the outer `goto` has nowhere to go. The pass-end invariant check
    // would then catch the dangling `goto` and throw the whole function's
    // polish away (restoring the pre-polish tree), so the observable
    // difference is whether the in-arm `goto` was rewritten at all.
    let mut func = HirFunction {
        name: "outer_goto".into(),
        params: vec![param("param_1"), param("param_2")],
        locals: vec![],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::If {
                origin: Default::default(),
                cond: eq_const("param_1", 1),
                then_body: vec![
                    HirStmt::If {
                        origin: Default::default(),
                        cond: eq_const("param_2", 2),
                        then_body: vec![HirStmt::Goto("L".into())],
                        else_body: vec![],
                    },
                    HirStmt::Label("L".into()),
                    HirStmt::Return(Some(HirExpr::Var("param_2".into())), Default::default()),
                ],
                else_body: vec![],
            },
            HirStmt::If {
                origin: Default::default(),
                cond: eq_const("param_1", 3),
                then_body: vec![HirStmt::Goto("L".into())],
                else_body: vec![],
            },
            HirStmt::Return(
                Some(HirExpr::Const(0, int_ty(32, true))),
                Default::default(),
            ),
        ],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    assert!(
        !code.contains("goto L") || code.contains("L:"),
        "a goto to L survives but the label was deleted:\n{code}"
    );
    assert!(
        !code.contains("if (param_2 == 2) goto L"),
        "the in-arm goto should have become a return; the polish was discarded:\n{code}"
    );
}

#[test]
fn hir_presentation_keeps_two_arm_if_chain_as_if_else() {
    // Below MIN_LOWERED_SWITCH_CASES: two arms read fine as if/else,
    // not worth the switch(){} ceremony.
    let mut func = HirFunction {
        name: "two_arm".into(),
        params: vec![param("param_1")],
        locals: vec![],
        return_type: int_ty(32, true),
        body: vec![HirStmt::If {
            origin: Default::default(),
            cond: eq_const("param_1", 1),
            then_body: vec![HirStmt::Return(
                Some(HirExpr::Const(10, int_ty(32, true))),
                Default::default(),
            )],
            else_body: vec![HirStmt::If {
                origin: Default::default(),
                cond: eq_const("param_1", 2),
                then_body: vec![HirStmt::Return(
                    Some(HirExpr::Const(20, int_ty(32, true))),
                    Default::default(),
                )],
                else_body: vec![HirStmt::Return(
                    Some(HirExpr::Const(-1, int_ty(32, true))),
                    Default::default(),
                )],
            }],
        }],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    assert!(
        !code.contains("switch ("),
        "two-arm if-chain must not become a switch:\n{code}"
    );
}

#[test]
fn hir_presentation_declines_switch_recovery_for_impure_load_expr() {
    // `*param_1 == c` repeated per arm would need to re-read memory up
    // to N times; a switch would collapse that to exactly one read.
    // Not safe to assume equivalent -- must stay an if-chain.
    let load = |ptr: &str| HirExpr::Load {
        ptr: Box::new(HirExpr::Var(ptr.into())),
        ty: int_ty(32, true),
    };
    let cond = |ptr: &str, value: i64| HirExpr::Binary {
        op: HirBinaryOp::Eq,
        lhs: Box::new(load(ptr)),
        rhs: Box::new(HirExpr::Const(value, int_ty(32, true))),
        ty: NirType::Bool,
    };
    let mut func = HirFunction {
        name: "impure_switch".into(),
        params: vec![param("param_1")],
        locals: vec![],
        return_type: int_ty(32, true),
        body: vec![HirStmt::If {
            origin: Default::default(),
            cond: cond("param_1", 1),
            then_body: vec![HirStmt::Return(
                Some(HirExpr::Const(10, int_ty(32, true))),
                Default::default(),
            )],
            else_body: vec![HirStmt::If {
                origin: Default::default(),
                cond: cond("param_1", 2),
                then_body: vec![HirStmt::Return(
                    Some(HirExpr::Const(20, int_ty(32, true))),
                    Default::default(),
                )],
                else_body: vec![HirStmt::If {
                    origin: Default::default(),
                    cond: cond("param_1", 3),
                    then_body: vec![HirStmt::Return(
                        Some(HirExpr::Const(30, int_ty(32, true))),
                        Default::default(),
                    )],
                    else_body: vec![HirStmt::Return(
                        Some(HirExpr::Const(-1, int_ty(32, true))),
                        Default::default(),
                    )],
                }],
            }],
        }],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    assert!(
        !code.contains("switch ("),
        "impure (Load) switch expression must not collapse to a single-evaluation switch:\n{code}"
    );
}

fn gt_const(var: &str, value: i64) -> HirExpr {
    HirExpr::Binary {
        op: HirBinaryOp::Gt,
        lhs: Box::new(HirExpr::Var(var.into())),
        rhs: Box::new(HirExpr::Const(value, int_ty(32, true))),
        ty: NirType::Bool,
    }
}

fn lt_const(var: &str, value: i64) -> HirExpr {
    HirExpr::Binary {
        op: HirBinaryOp::SLt,
        lhs: Box::new(HirExpr::Var(var.into())),
        rhs: Box::new(HirExpr::Const(value, int_ty(32, true))),
        ty: NirType::Bool,
    }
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

#[test]
fn hir_presentation_recovers_switch_from_binary_search_decision_tree() {
    // return x==5 ? 100 : x>5 ? (x==10 ? 200 : -1) : (x==1 ? 300 : -1)
    // A GCC-style binary-search-lowered switch: three cases (5, 10, 1)
    // reached via a mix of equality (case boundaries) and range
    // (`x > 5`) splits, with the *same* default (-1) appearing at two
    // different, differently-shaped leaves.
    let tree = select(
        eq_const("param_1", 5),
        const_i(100),
        select(
            gt_const("param_1", 5),
            select(eq_const("param_1", 10), const_i(200), const_i(-1)),
            select(eq_const("param_1", 1), const_i(300), const_i(-1)),
        ),
    );
    let mut func = HirFunction {
        name: "binary_search_switch".into(),
        params: vec![param("param_1")],
        locals: vec![],
        return_type: int_ty(32, true),
        body: vec![HirStmt::Return(Some(tree), Default::default())],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    assert!(
        code.contains("switch (param_1)")
            && code.contains("case 5:")
            && code.contains("case 10:")
            && code.contains("case 1:")
            && code.contains("default:"),
        "binary-search decision tree with 3 cases should recover to a switch:\n{code}"
    );
}

#[test]
fn hir_presentation_declines_decision_tree_with_inconsistent_default() {
    // Same shape, but the two "default" leaves disagree (-1 vs -2) --
    // the tree's true fallthrough value is ambiguous, must not guess.
    let tree = select(
        eq_const("param_1", 5),
        const_i(100),
        select(
            gt_const("param_1", 5),
            select(eq_const("param_1", 10), const_i(200), const_i(-1)),
            select(eq_const("param_1", 1), const_i(300), const_i(-2)),
        ),
    );
    let mut func = HirFunction {
        name: "inconsistent_default".into(),
        params: vec![param("param_1")],
        locals: vec![],
        return_type: int_ty(32, true),
        body: vec![HirStmt::Return(Some(tree), Default::default())],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    assert!(
        !code.contains("switch ("),
        "inconsistent default leaves must not collapse to a switch:\n{code}"
    );
}

#[test]
fn hir_presentation_decision_tree_leaves_unrelated_leaf_ternary_intact() {
    // return x==5 ? (y>0 ? 7 : 9) : x>5 ? -1 : (x==1 ? 300 : (x==2 ? 400 : -1))
    // `y>0 ? 7 : 9` is an unrelated ternary that happens to be case 5's
    // *own result value* -- since its condition isn't a direct
    // comparison on `x` (param_1), it must never be walked into or
    // decomposed, just carried through as case 5's body verbatim.
    let unrelated_leaf = select(gt_const("param_2", 0), const_i(7), const_i(9));
    let tree = select(
        eq_const("param_1", 5),
        unrelated_leaf,
        select(
            gt_const("param_1", 5),
            const_i(-1),
            select(
                eq_const("param_1", 1),
                const_i(300),
                select(eq_const("param_1", 2), const_i(400), const_i(-1)),
            ),
        ),
    );
    let mut func = HirFunction {
        name: "unrelated_leaf".into(),
        params: vec![param("param_1"), param("param_2")],
        locals: vec![],
        return_type: int_ty(32, true),
        body: vec![HirStmt::Return(Some(tree), Default::default())],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    assert!(
        code.contains("switch (param_1)")
            && code.contains("case 5:")
            && code.contains("case 1:")
            && code.contains("case 2:")
            && code.contains("param_2"),
        "case 5's own unrelated ternary must survive verbatim as its body:\n{code}"
    );
}

#[test]
fn hir_presentation_recovers_switch_with_biased_range_group_and_conditional_default() {
    // Direct reproduction of the dev corpus's `classify_range` (`gcc
    // -O0`), source: `switch (value) { case 0: return 0; case 1: case
    // 2: case 3: return 1; case 10: return 2; default: return value <
    // 0 ? -1 : 3; }`. The compiler's actual decision tree:
    //   x==10 ? 2
    //   : x>10 ? DFLT
    //   : !x ? 0
    //   : x<0 ? DFLT
    //   : (uint)(x-1)>2 ? DFLT : 1
    // where DFLT = `x<0 ? -1 : 3` appears at four *differently shaped*
    // leaves. The case-1/2/3 grouping is only reachable through the
    // biased-subtraction unsigned range check (`Gt` on `x-1`, not a
    // signed comparison) -- this is the exact case that motivated
    // adding `DirectSplitOnVar::Range` and, separately, the
    // `subtree_has_real_case_boundary` fix (an earlier version of this
    // pass shattered the `x<0 ? -1 : 3` default into two inconsistent
    // leaves, `-1` and `3`, and declined the whole tree).
    let default_expr = || select(lt_const("param_1", 0), const_i(-1), const_i(3));
    let range_split = select(
        HirExpr::Binary {
            op: HirBinaryOp::Gt,
            lhs: Box::new(HirExpr::Binary {
                op: HirBinaryOp::Sub,
                lhs: Box::new(HirExpr::Var("param_1".into())),
                rhs: Box::new(const_i(1)),
                ty: int_ty(32, true),
            }),
            rhs: Box::new(const_i(2)),
            ty: NirType::Bool,
        },
        default_expr(),
        const_i(1),
    );
    let tree = select(
        eq_const("param_1", 10),
        const_i(2),
        select(
            gt_const("param_1", 10),
            default_expr(),
            select(
                HirExpr::Unary {
                    op: HirUnaryOp::Not,
                    expr: Box::new(HirExpr::Var("param_1".into())),
                    ty: NirType::Bool,
                },
                const_i(0),
                select(lt_const("param_1", 0), default_expr(), range_split),
            ),
        ),
    );
    let mut func = HirFunction {
        name: "classify_range".into(),
        params: vec![param("param_1")],
        locals: vec![],
        return_type: int_ty(32, true),
        body: vec![HirStmt::Return(Some(tree), Default::default())],
        ..Default::default()
    };
    apply_hir_presentation(&mut func);
    let code = crate::midend::print_hir_function(&func);
    assert!(
        code.contains("switch (param_1)")
            && code.contains("case 10:")
            && code.contains("case 0:")
            && code.contains("case 1:")
            && code.contains("case 2:")
            && code.contains("case 3:")
            && code.contains("default:")
            && code.contains("param_1 < 0"),
        "should fully recover the grouped-range case and preserve the \
         conditional default expression intact:\n{code}"
    );
}

/// ADR 0011: layered render must not mutate the input tree; NIR keeps homes.
#[test]
fn layered_render_does_not_mutate_input_and_keeps_nir_mechanical() {
    let func = HirFunction {
        name: "add_like".into(),
        params: vec![param("param_1"), param("param_2")],
        locals: vec![local("param_10"), local("param_18"), local("uVar6")],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("param_10".into()),
                rhs: HirExpr::Var("param_1".into()),
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("param_18".into()),
                rhs: HirExpr::Var("param_2".into()),
            },
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("uVar6".into()),
                rhs: HirExpr::Binary {
                    op: HirBinaryOp::Add,
                    lhs: Box::new(HirExpr::Var("param_10".into())),
                    rhs: Box::new(HirExpr::Var("param_18".into())),
                    ty: int_ty(32, true),
                },
            },
            HirStmt::Return(Some(HirExpr::Var("uVar6".into())), Default::default()),
        ],
        ..Default::default()
    };
    let before = func.clone();
    let layered = render_layered_pseudocode(&func, &MlilPreviewOptions::default());
    assert_eq!(
        func, before,
        "render_layered_pseudocode must not mutate the input HirFunction"
    );
    assert!(
        layered.nir.contains("param_10") && layered.nir.contains("uVar6"),
        "NIR must stay mechanical:\n{}",
        layered.nir
    );
    assert!(
        !layered.hir.contains("param_10") && layered.hir.contains('+'),
        "HIR may fold aliases:\n{}",
        layered.hir
    );
}

/// `i = 0; while (i < n) { …; i = i + 1; }` → `for (i = 0; i < n; i = i + 1)`.
#[test]
fn hir_presentation_folds_seed_while_to_for() {
    let i32 = int_ty(32, true);
    let func = HirFunction {
        name: "sum_range".into(),
        params: vec![param("n")],
        locals: vec![local("i"), local("acc")],
        return_type: i32.clone(),
        body: vec![
            HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("acc".into()),
                rhs: HirExpr::Const(0, i32.clone()),
            },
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
                        lhs: HirLValue::Var("acc".into()),
                        rhs: HirExpr::Binary {
                            op: HirBinaryOp::Add,
                            lhs: Box::new(HirExpr::Var("acc".into())),
                            rhs: Box::new(HirExpr::Var("i".into())),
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
            HirStmt::Return(Some(HirExpr::Var("acc".into())), Default::default()),
        ],
        ..Default::default()
    };
    // Dual-layer: NIR keeps while; HIR presentation folds to for.
    let layered = render_layered_pseudocode(&func, &MlilPreviewOptions::default());
    assert!(
        layered.nir.contains("while (") && !layered.nir.contains("for ("),
        "NIR oracle must keep while:\n{}",
        layered.nir
    );
    assert!(
        layered.hir.contains("for (") && !layered.hir.contains("while ("),
        "HIR should fold seed+while → for:\n{}",
        layered.hir
    );
    assert!(
        layered.hir.contains("acc") && layered.hir.contains("return"),
        "loop body and return must remain:\n{}",
        layered.hir
    );

    let mut polished = func;
    apply_hir_presentation(&mut polished);
    assert!(
        matches!(
            polished
                .body
                .iter()
                .find(|s| matches!(s, HirStmt::For { .. } | HirStmt::While { .. })),
            Some(HirStmt::For { .. })
        ),
        "expected For after presentation, body={:?}",
        polished.body
    );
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
        !collapse_trivial_assign_returns(&mut ret_stmts, &HashSet::new()),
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
        !fold_seed_if_overwrite_assign(&mut seed_stmts, &HashSet::new()),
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

// --- A value read before a loop must not move into a condition the loop
// re-evaluates when the loop body can write memory. -------------------------
//
// `t = *p; while (t != 0) { g(); }` reads `*p` once. `while (*p != 0) { g(); }`
// reads it before every test, after `g()` may have written it: a different
// program. The same holds for a store or a global write in the body, for a
// `do`/`while` (whose body runs before the first test), and for a `for` built
// from such a `while`.

fn loop_clobber_load(ptr: &str) -> HirExpr {
    HirExpr::Load {
        ptr: Box::new(HirExpr::Var(ptr.into())),
        ty: int_ty(32, true),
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

fn loop_clobber_lt(lhs: &str, rhs: &str) -> HirExpr {
    HirExpr::Binary {
        op: HirBinaryOp::SLt,
        lhs: Box::new(HirExpr::Var(lhs.into())),
        rhs: Box::new(HirExpr::Var(rhs.into())),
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
fn hir_presentation_does_not_merge_global_reads_into_one_switch() {
    // `if (g == 1) .. else if (g == 2) .. else if (g == 3) ..` reads `g` once
    // per untaken arm; `switch (g)` reads it once.
    let arm = |value: i64, result: i64, rest: Vec<HirStmt>| HirStmt::If {
        origin: Default::default(),
        cond: eq_const("g", value),
        then_body: vec![ret(const_i(result))],
        else_body: rest,
    };
    let mut chain = HirFunction {
        name: "f".into(),
        return_type: int_ty(32, true),
        body: vec![arm(
            1,
            10,
            vec![arm(2, 20, vec![arm(3, 30, vec![ret(const_i(-1))])])],
        )],
        ..Default::default()
    };
    let mut control = chain.clone();
    apply_hir_presentation_with_globals(&mut chain, &global_g());
    assert!(!crate::midend::print_hir_function(&chain).contains("switch ("));
    // The same chain on a variable that is not a global is a switch.
    apply_hir_presentation_with_globals(&mut control, &HashSet::new());
    assert!(crate::midend::print_hir_function(&control).contains("switch (g)"));

    // `return g==5 ? 100 : g>5 ? (g==10 ? 200 : -1) : (g==1 ? 300 : -1)`.
    let tree = select(
        eq_const("g", 5),
        const_i(100),
        select(
            gt_const("g", 5),
            select(eq_const("g", 10), const_i(200), const_i(-1)),
            select(eq_const("g", 1), const_i(300), const_i(-1)),
        ),
    );
    let mut tree_func = HirFunction {
        name: "f".into(),
        return_type: int_ty(32, true),
        body: vec![ret(tree)],
        ..Default::default()
    };
    let mut control = tree_func.clone();
    apply_hir_presentation_with_globals(&mut tree_func, &global_g());
    assert!(!crate::midend::print_hir_function(&tree_func).contains("switch ("));
    apply_hir_presentation_with_globals(&mut control, &HashSet::new());
    assert!(crate::midend::print_hir_function(&control).contains("switch (g)"));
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

/// `t = <seed>; <loop>; return 0;`, polished with `globals`.
fn loop_clobber_polish(seed: HirExpr, loop_stmt: HirStmt, globals: &[&str]) -> HirFunction {
    let mut func = HirFunction {
        name: "f".into(),
        params: vec![param("param_1"), param("param_2")],
        locals: vec![local("t"), local("i"), local("x")],
        return_type: int_ty(32, true),
        body: vec![
            loop_clobber_assign("t", seed),
            loop_stmt,
            HirStmt::Return(
                Some(HirExpr::Const(0, int_ty(32, true))),
                Default::default(),
            ),
        ],
        ..Default::default()
    };
    let globals: HashSet<String> = globals.iter().map(|g| g.to_string()).collect();
    apply_hir_presentation_with_globals(&mut func, &globals);
    func
}

/// Whether `expr` reads memory: any load-like node (`*p`, `p[i]`, `p->f`, an
/// aggregate copy) anywhere in it, or a global named in `globals`. A call is
/// not itself a read here; its arguments are walked.
fn loop_clobber_expr_reads(expr: &HirExpr, globals: &[&str]) -> bool {
    let reads = |e: &HirExpr| loop_clobber_expr_reads(e, globals);
    match expr {
        HirExpr::Load { .. }
        | HirExpr::Index { .. }
        | HirExpr::FieldAccess { .. }
        | HirExpr::AggregateCopy { .. } => true,
        HirExpr::Var(name) => globals.contains(&name.as_str()),
        HirExpr::AddressOfGlobal(_) | HirExpr::AddressOfLocal(_) | HirExpr::Const(_, _) => false,
        HirExpr::Unary { expr, .. } | HirExpr::Cast { expr, .. } => reads(expr),
        HirExpr::PtrOffset { base, .. } => reads(base),
        HirExpr::Binary { lhs, rhs, .. } => reads(lhs) || reads(rhs),
        HirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => reads(cond) || reads(then_expr) || reads(else_expr),
        HirExpr::Call { args, .. } => args.iter().any(reads),
    }
}

/// Whether any loop test (`while`, `do`/`while`, `for` condition) anywhere in
/// `stmts` reads memory: a load, or a global named in `globals`.
fn loop_test_reads_memory(stmts: &[HirStmt], globals: &[&str]) -> bool {
    let walk = |body: &[HirStmt]| loop_test_reads_memory(body, globals);
    let walk_one = |stmt: &Option<Box<HirStmt>>| {
        stmt.as_deref()
            .is_some_and(|s| loop_test_reads_memory(std::slice::from_ref(s), globals))
    };
    stmts.iter().any(|stmt| match stmt {
        HirStmt::While { cond, body, .. } | HirStmt::DoWhile { cond, body, .. } => {
            loop_clobber_expr_reads(cond, globals) || walk(body)
        }
        HirStmt::For {
            init,
            cond,
            update,
            body,
            ..
        } => {
            cond.as_ref()
                .is_some_and(|c| loop_clobber_expr_reads(c, globals))
                || walk_one(init)
                || walk_one(update)
                || walk(body)
        }
        HirStmt::Block(body) => walk(body),
        HirStmt::If {
            then_body,
            else_body,
            ..
        } => walk(then_body) || walk(else_body),
        HirStmt::Switch { cases, default, .. } => {
            cases.iter().any(|case| walk(&case.body)) || walk(default)
        }
        _ => false,
    })
}

#[test]
fn inline_keeps_a_load_out_of_a_while_test_when_the_body_calls() {
    let func = loop_clobber_polish(
        loop_clobber_load("param_1"),
        HirStmt::While {
            origin: Default::default(),
            cond: loop_clobber_ne_zero("t"),
            body: vec![HirStmt::Expr(loop_clobber_call("g"), Default::default())],
        },
        &[],
    );
    let code = crate::midend::print_hir_function(&func);
    assert!(!loop_test_reads_memory(&func.body, &[]), "{code}");
}

#[test]
fn inline_keeps_a_load_out_of_a_while_test_when_the_body_stores() {
    let func = loop_clobber_polish(
        loop_clobber_load("param_1"),
        HirStmt::While {
            origin: Default::default(),
            cond: loop_clobber_ne_zero("t"),
            body: vec![HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Deref {
                    ptr: Box::new(HirExpr::Var("param_2".into())),
                    ty: int_ty(32, true),
                },
                rhs: HirExpr::Const(0, int_ty(32, true)),
            }],
        },
        &[],
    );
    let code = crate::midend::print_hir_function(&func);
    assert!(!loop_test_reads_memory(&func.body, &[]), "{code}");
}

#[test]
fn inline_keeps_a_load_out_of_a_while_test_when_the_body_writes_a_global() {
    // `param_1` may point at `counter`.
    let func = loop_clobber_polish(
        loop_clobber_load("param_1"),
        HirStmt::While {
            origin: Default::default(),
            cond: loop_clobber_ne_zero("t"),
            body: vec![loop_clobber_assign(
                "counter",
                HirExpr::Const(0, int_ty(32, true)),
            )],
        },
        &["counter"],
    );
    let code = crate::midend::print_hir_function(&func);
    assert!(!loop_test_reads_memory(&func.body, &["counter"]), "{code}");
}

#[test]
fn inline_keeps_a_global_read_out_of_a_while_test_when_the_body_calls() {
    let func = loop_clobber_polish(
        HirExpr::Var("counter".into()),
        HirStmt::While {
            origin: Default::default(),
            cond: loop_clobber_ne_zero("t"),
            body: vec![HirStmt::Expr(loop_clobber_call("g"), Default::default())],
        },
        &["counter"],
    );
    let code = crate::midend::print_hir_function(&func);
    assert!(!loop_test_reads_memory(&func.body, &["counter"]), "{code}");
}

#[test]
fn inline_keeps_a_load_out_of_a_while_test_when_a_nested_if_calls() {
    // The clobber sits one level down, in an `if` inside the body.
    let func = loop_clobber_polish(
        loop_clobber_load("param_1"),
        HirStmt::While {
            origin: Default::default(),
            cond: loop_clobber_ne_zero("t"),
            body: vec![HirStmt::If {
                origin: Default::default(),
                cond: loop_clobber_ne_zero("param_2"),
                then_body: vec![HirStmt::Expr(loop_clobber_call("g"), Default::default())],
                else_body: vec![],
            }],
        },
        &[],
    );
    let code = crate::midend::print_hir_function(&func);
    assert!(!loop_test_reads_memory(&func.body, &[]), "{code}");
}

#[test]
fn inline_keeps_a_load_out_of_a_while_test_that_itself_calls() {
    // `while (t != 0 && g())`: `g()` of one iteration runs before the next
    // test, so the test itself is part of the span the load would cross.
    let func = loop_clobber_polish(
        loop_clobber_load("param_1"),
        HirStmt::While {
            origin: Default::default(),
            cond: HirExpr::Binary {
                op: HirBinaryOp::LogicalAnd,
                lhs: Box::new(loop_clobber_ne_zero("t")),
                rhs: Box::new(loop_clobber_call("g")),
                ty: NirType::Bool,
            },
            body: vec![loop_clobber_assign(
                "x",
                HirExpr::Const(1, int_ty(32, true)),
            )],
        },
        &[],
    );
    let code = crate::midend::print_hir_function(&func);
    assert!(!loop_test_reads_memory(&func.body, &[]), "{code}");
}

#[test]
fn inline_keeps_a_load_out_of_a_do_while_test_when_the_body_calls() {
    // The body runs before the first test, so even one iteration differs.
    let func = loop_clobber_polish(
        loop_clobber_load("param_1"),
        HirStmt::DoWhile {
            origin: Default::default(),
            body: vec![HirStmt::Expr(loop_clobber_call("g"), Default::default())],
            cond: loop_clobber_ne_zero("t"),
        },
        &[],
    );
    let code = crate::midend::print_hir_function(&func);
    assert!(!loop_test_reads_memory(&func.body, &[]), "{code}");
}

#[test]
fn inline_keeps_a_load_out_of_a_for_test_when_the_body_calls() {
    // `i = 0; t = *p; while (i < t) { g(); i = i + 1; }`: once `t` is inlined
    // the seed fold turns the `while` into `for (i = 0; i < *p; i++)`, whose
    // test re-reads `*p` (what main printed before this fix).
    let ty = int_ty(32, true);
    let mut func = HirFunction {
        name: "f".into(),
        params: vec![param("param_1")],
        locals: vec![local("t"), local("i")],
        return_type: ty.clone(),
        body: vec![
            loop_clobber_assign("i", HirExpr::Const(0, ty.clone())),
            loop_clobber_assign("t", loop_clobber_load("param_1")),
            HirStmt::While {
                origin: Default::default(),
                cond: loop_clobber_lt("i", "t"),
                body: vec![
                    HirStmt::Expr(loop_clobber_call("g"), Default::default()),
                    loop_clobber_assign(
                        "i",
                        HirExpr::Binary {
                            op: HirBinaryOp::Add,
                            lhs: Box::new(HirExpr::Var("i".into())),
                            rhs: Box::new(HirExpr::Const(1, ty.clone())),
                            ty: ty.clone(),
                        },
                    ),
                ],
            },
            HirStmt::Return(Some(HirExpr::Var("i".into())), Default::default()),
        ],
        ..Default::default()
    };
    apply_hir_presentation_with_globals(&mut func, &HashSet::new());
    let code = crate::midend::print_hir_function(&func);
    assert!(!loop_test_reads_memory(&func.body, &[]), "{code}");
}

/// Negative control: with nothing in the body that writes memory, the load
/// is the same value on every test and still folds into the condition.
#[test]
fn inline_still_folds_a_load_into_a_while_test_when_the_body_writes_no_memory() {
    let func = loop_clobber_polish(
        loop_clobber_load("param_1"),
        HirStmt::While {
            origin: Default::default(),
            cond: loop_clobber_ne_zero("t"),
            body: vec![HirStmt::If {
                origin: Default::default(),
                cond: loop_clobber_ne_zero("param_2"),
                then_body: vec![loop_clobber_assign(
                    "x",
                    HirExpr::Load {
                        ptr: Box::new(HirExpr::Var("param_2".into())),
                        ty: int_ty(32, true),
                    },
                )],
                else_body: vec![],
            }],
        },
        &[],
    );
    let code = crate::midend::print_hir_function(&func);
    assert!(loop_test_reads_memory(&func.body, &[]), "{code}");
}

/// Negative control for the `for` form.
#[test]
fn inline_still_folds_a_load_into_a_for_test_when_the_body_writes_no_memory() {
    let ty = int_ty(32, true);
    let mut func = HirFunction {
        name: "f".into(),
        params: vec![param("param_1")],
        locals: vec![local("t"), local("i")],
        return_type: ty.clone(),
        body: vec![
            loop_clobber_assign("i", HirExpr::Const(0, ty.clone())),
            loop_clobber_assign("t", loop_clobber_load("param_1")),
            HirStmt::While {
                origin: Default::default(),
                cond: loop_clobber_lt("i", "t"),
                body: vec![loop_clobber_assign(
                    "i",
                    HirExpr::Binary {
                        op: HirBinaryOp::Add,
                        lhs: Box::new(HirExpr::Var("i".into())),
                        rhs: Box::new(HirExpr::Const(1, ty.clone())),
                        ty: ty.clone(),
                    },
                )],
            },
            HirStmt::Return(Some(HirExpr::Var("i".into())), Default::default()),
        ],
        ..Default::default()
    };
    apply_hir_presentation_with_globals(&mut func, &HashSet::new());
    let code = crate::midend::print_hir_function(&func);
    assert!(loop_test_reads_memory(&func.body, &[]), "{code}");
}

#[test]
fn inline_keeps_a_load_out_of_a_while_test_a_goto_can_reenter() {
    // `if (p2) { t = *p1; while (t != 0) { L1: x = 1; } } g(); goto L1;`
    // The goto reaches the test after `g()` without passing `t = *p1`.
    let func = HirFunction {
        name: "f".into(),
        params: vec![param("param_1"), param("param_2")],
        locals: vec![local("t"), local("x")],
        return_type: int_ty(32, true),
        body: vec![
            HirStmt::If {
                origin: Default::default(),
                cond: loop_clobber_ne_zero("param_2"),
                then_body: vec![
                    loop_clobber_assign("t", loop_clobber_load("param_1")),
                    HirStmt::While {
                        origin: Default::default(),
                        cond: loop_clobber_ne_zero("t"),
                        body: vec![
                            HirStmt::Label("L1".into()),
                            loop_clobber_assign("x", HirExpr::Const(1, int_ty(32, true))),
                        ],
                    },
                ],
                else_body: vec![],
            },
            HirStmt::Expr(loop_clobber_call("g"), Default::default()),
            HirStmt::Goto("L1".into()),
        ],
        ..Default::default()
    };
    let mut func = func;
    apply_hir_presentation_with_globals(&mut func, &HashSet::new());
    let code = crate::midend::print_hir_function(&func);
    assert!(!loop_test_reads_memory(&func.body, &[]), "{code}");
}

#[test]
fn inline_keeps_a_load_out_of_a_while_test_when_a_switch_case_calls() {
    let func = loop_clobber_polish(
        loop_clobber_load("param_1"),
        HirStmt::While {
            origin: Default::default(),
            cond: loop_clobber_ne_zero("t"),
            body: vec![HirStmt::Switch {
                origin: Default::default(),
                expr: HirExpr::Var("param_2".into()),
                cases: vec![HirSwitchCase {
                    values: vec![1],
                    body: vec![HirStmt::Expr(loop_clobber_call("g"), Default::default())],
                }],
                default: vec![],
            }],
        },
        &[],
    );
    let code = crate::midend::print_hir_function(&func);
    assert!(!loop_test_reads_memory(&func.body, &[]), "{code}");
}

#[test]
fn inline_keeps_a_load_out_of_a_while_test_when_a_nested_while_calls() {
    let func = loop_clobber_polish(
        loop_clobber_load("param_1"),
        HirStmt::While {
            origin: Default::default(),
            cond: loop_clobber_ne_zero("t"),
            body: vec![HirStmt::While {
                origin: Default::default(),
                cond: loop_clobber_ne_zero("param_2"),
                body: vec![HirStmt::Expr(loop_clobber_call("g"), Default::default())],
            }],
        },
        &[],
    );
    let code = crate::midend::print_hir_function(&func);
    assert!(!loop_test_reads_memory(&func.body, &[]), "{code}");
}

#[test]
fn inline_keeps_a_load_out_of_a_while_test_when_a_nested_for_calls() {
    // The inner `i = 0; while (i < p2) { g(); i = i + 1; }` becomes a `for`.
    // (The seed fold builds no `for` whose test calls; that shape is covered
    // by `loop_retest_walk_sees_a_write_in_every_nested_statement_kind`.)
    let ty = int_ty(32, true);
    let func = loop_clobber_polish(
        loop_clobber_load("param_1"),
        HirStmt::While {
            origin: Default::default(),
            cond: loop_clobber_ne_zero("t"),
            body: vec![
                loop_clobber_assign("i", HirExpr::Const(0, ty.clone())),
                HirStmt::While {
                    origin: Default::default(),
                    cond: loop_clobber_lt("i", "param_2"),
                    body: vec![
                        HirStmt::Expr(loop_clobber_call("g"), Default::default()),
                        loop_clobber_assign(
                            "i",
                            HirExpr::Binary {
                                op: HirBinaryOp::Add,
                                lhs: Box::new(HirExpr::Var("i".into())),
                                rhs: Box::new(HirExpr::Const(1, ty.clone())),
                                ty: ty.clone(),
                            },
                        ),
                    ],
                },
            ],
        },
        &[],
    );
    let code = crate::midend::print_hir_function(&func);
    assert!(
        code.contains("for ("),
        "inner loop should be a `for`:\n{code}"
    );
    assert!(!loop_test_reads_memory(&func.body, &[]), "{code}");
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
