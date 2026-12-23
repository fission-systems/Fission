use super::super::types::*;
use super::*;
use crate::HashMap;
use crate::HashSet;
use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr, PreHirLValue, PreHirStmt, PreHirUnaryOp};

#[cfg(test)]
mod read_kind_index_tests {
    use super::*;
    use fission_midend_core::ir::NirType;

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_string())
    }

    fn assign(lhs: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(lhs.to_string()),
            rhs,
        }
    }

    /// The index must answer exactly what the per-name walk answers, for every
    /// name in the statement -- including the ones it does *not* read.
    fn agrees(stmt: &PreHirStmt, names: &[&str]) {
        let mut indexed = HashMap::default();
        collect_stmt_read_kinds(stmt, &mut indexed);
        for name in names {
            assert_eq!(
                classify_stmt_read_kind(stmt, name),
                indexed.get(*name).copied(),
                "disagreement on {name} in {stmt:?}"
            );
        }
    }

    #[test]
    fn assign_rhs_beats_lhs_deref_the_way_find_map_does() {
        // `a` is in both the rhs and the lhs pointer: `find_map` checks rhs
        // first, so AssignRhs must win over NestedExpr.
        let stmt = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Deref {
                ptr: Box::new(var("a")),
                ty: NirType::Unknown,
            },
            rhs: var("a"),
        };
        agrees(&stmt, &["a", "b"]);
        assert_eq!(
            classify_stmt_read_kind(&stmt, "a"),
            Some(GuardedTailReadKind::AssignRhs)
        );
    }

    #[test]
    fn if_condition_beats_a_read_in_the_body() {
        let stmt = PreHirStmt::If {
            origin: Default::default(),
            cond: var("a"),
            then_body: std::rc::Rc::new(vec![assign("t", var("a"))]),
            else_body: std::rc::Rc::new(Vec::new()),
        };
        agrees(&stmt, &["a", "t", "z"]);
        assert_eq!(
            classify_stmt_read_kind(&stmt, "a"),
            Some(GuardedTailReadKind::ConditionExpr)
        );
    }

    #[test]
    fn do_while_body_beats_its_condition() {
        let stmt = PreHirStmt::DoWhile {
            origin: Default::default(),
            body: std::rc::Rc::new(vec![assign("t", var("a"))]),
            cond: var("a"),
        };
        agrees(&stmt, &["a", "t"]);
        assert_eq!(
            classify_stmt_read_kind(&stmt, "a"),
            Some(GuardedTailReadKind::AssignRhs)
        );
    }

    #[test]
    fn call_args_and_plain_expr_keep_their_distinct_kinds() {
        let call = PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: "f".to_string(),
                args: vec![var("a")],
                ty: NirType::Unknown,
            },
            Default::default(),
        );
        agrees(&call, &["a", "f"]);
        assert_eq!(
            classify_stmt_read_kind(&call, "a"),
            Some(GuardedTailReadKind::CallArg)
        );
        let plain = PreHirStmt::Expr(var("a"), Default::default());
        agrees(&plain, &["a"]);
        assert_eq!(
            classify_stmt_read_kind(&plain, "a"),
            Some(GuardedTailReadKind::NestedExpr)
        );
    }

    #[test]
    fn nothing_read_reports_nothing() {
        let stmt = PreHirStmt::Goto("L".to_string());
        agrees(&stmt, &["a", "L"]);
    }
}

#[cfg(test)]
mod rewrite_sequence_tests {
    use super::*;
    use fission_midend_core::ir::NirType;

    fn call(name: &str) -> PreHirStmt {
        PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: name.to_string(),
                args: Vec::new(),
                ty: NirType::Unknown,
            },
            Default::default(),
        )
    }

    fn if_goto(cond: &str, label: &str) -> PreHirStmt {
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var(cond.to_string()),
            then_body: std::rc::Rc::new(vec![PreHirStmt::Goto(label.to_string())]),
            else_body: std::rc::Rc::new(Vec::new()),
        }
    }

    fn label(name: &str) -> PreHirStmt {
        PreHirStmt::Label(name.to_string())
    }

    fn goto(name: &str) -> PreHirStmt {
        PreHirStmt::Goto(name.to_string())
    }

    const JOIN: &str = "join";

    /// Calls made by a flat goto program run from its first statement until it
    /// reaches `JOIN` (or its end), with every condition variable in `truthy`
    /// true and every other one false.
    fn run_flat(stmts: &[PreHirStmt], truthy: &HashSet<String>) -> Vec<String> {
        let mut calls = Vec::new();
        let mut pc = 0usize;
        let mut steps = 0usize;
        while pc < stmts.len() {
            steps += 1;
            assert!(steps < 10_000, "flat program does not terminate");
            let jump = match &stmts[pc] {
                PreHirStmt::Expr(PreHirExpr::Call { target, .. }, _) => {
                    calls.push(target.clone());
                    None
                }
                PreHirStmt::If {
                    cond: PreHirExpr::Var(c),
                    then_body,
                    ..
                } if truthy.contains(c) => match then_body.as_slice() {
                    [PreHirStmt::Goto(target)] => Some(target.clone()),
                    _ => unreachable!("flat programs here only branch by goto"),
                },
                PreHirStmt::Goto(target) => Some(target.clone()),
                _ => None,
            };
            match jump {
                Some(target) if target == JOIN => break,
                Some(target) => {
                    pc = stmts
                        .iter()
                        .position(|s| matches!(s, PreHirStmt::Label(l) if *l == target))
                        .expect("jump target exists");
                }
                None => pc += 1,
            }
        }
        calls
    }

    /// Same, for a rewritten sequence: falling off its end is reaching the
    /// join, and it must not jump anywhere else.
    fn run_structured(stmts: &[PreHirStmt], truthy: &HashSet<String>, calls: &mut Vec<String>) {
        for stmt in stmts {
            match stmt {
                PreHirStmt::Expr(PreHirExpr::Call { target, .. }, _) => calls.push(target.clone()),
                PreHirStmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    let value = match cond {
                        PreHirExpr::Var(c) => truthy.contains(c),
                        PreHirExpr::Unary {
                            op: PreHirUnaryOp::Not,
                            expr,
                            ..
                        } => match expr.as_ref() {
                            PreHirExpr::Var(c) => !truthy.contains(c),
                            other => panic!("unexpected condition {other:?}"),
                        },
                        other => panic!("unexpected condition {other:?}"),
                    };
                    let arm = if value { then_body } else { else_body };
                    run_structured(arm, truthy, calls);
                }
                PreHirStmt::Label(_) => {}
                PreHirStmt::Block(inner) => run_structured(inner, truthy, calls),
                other => panic!("rewritten sequence still jumps: {other:?}"),
            }
        }
    }

    fn assert_same_program(stmts: &[PreHirStmt], conds: &[&str]) -> GuardedTailRewriteResult {
        let rewritten = rewrite_guarded_tail_sequence(stmts, JOIN, &[]);
        for mask in 0u32..(1 << conds.len()) {
            let truthy: HashSet<String> = conds
                .iter()
                .enumerate()
                .filter(|(bit, _)| mask & (1 << bit) != 0)
                .map(|(_, c)| c.to_string())
                .collect();
            let mut got = Vec::new();
            run_structured(&rewritten.stmts, &truthy, &mut got);
            assert_eq!(
                got,
                run_flat(stmts, &truthy),
                "different calls with {truthy:?} true"
            );
        }
        rewritten
    }

    /// Calls a nested program makes, run in source order until it jumps to
    /// `JOIN` (`true`) or runs off its end (`false`).
    fn run_nested(stmts: &[PreHirStmt], truthy: &HashSet<String>, calls: &mut Vec<String>) -> bool {
        for stmt in stmts {
            match stmt {
                PreHirStmt::Expr(PreHirExpr::Call { target, .. }, _) => calls.push(target.clone()),
                PreHirStmt::Goto(target) if target == JOIN => return true,
                PreHirStmt::If {
                    cond: PreHirExpr::Var(c),
                    then_body,
                    else_body,
                    ..
                } => {
                    let arm = if truthy.contains(c) {
                        then_body
                    } else {
                        else_body
                    };
                    if run_nested(arm, truthy, calls) {
                        return true;
                    }
                }
                PreHirStmt::Block(inner) => {
                    if run_nested(inner, truthy, calls) {
                        return true;
                    }
                }
                other => panic!("unexpected statement in a nested program: {other:?}"),
            }
        }
        false
    }

    /// The rewrite of a nested program makes the calls the program makes, on
    /// every combination of its conditions.
    fn assert_same_nested_program(
        stmts: &[PreHirStmt],
        conds: &[&str],
    ) -> GuardedTailRewriteResult {
        let rewritten = rewrite_guarded_tail_sequence(stmts, JOIN, &[]);
        if rewritten.unresolved_join_refs > 0 {
            // Declined: the sequence comes back as it was, jumps and all.
            assert_eq!(
                rewritten.stmts, stmts,
                "a declined rewrite changed the input"
            );
            return rewritten;
        }
        for mask in 0u32..(1 << conds.len()) {
            let truthy: HashSet<String> = conds
                .iter()
                .enumerate()
                .filter(|(bit, _)| mask & (1 << bit) != 0)
                .map(|(_, c)| c.to_string())
                .collect();
            let mut expected = Vec::new();
            run_nested(stmts, &truthy, &mut expected);
            let mut got = Vec::new();
            run_structured(&rewritten.stmts, &truthy, &mut got);
            assert_eq!(
                got, expected,
                "different calls with {truthy:?} true; rewritten to {:?}",
                rewritten.stmts
            );
        }
        rewritten
    }

    fn if_then(cond: &str, then_body: Vec<PreHirStmt>) -> PreHirStmt {
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var(cond.to_string()),
            then_body: std::rc::Rc::new(then_body),
            else_body: std::rc::Rc::new(Vec::new()),
        }
    }

    /// A jump to the join from inside an arm skips what follows the arm. The
    /// rewrite ends the arm where the jump was, so what follows the arm has
    /// to move into the paths that did not jump: left in place it ran after a
    /// jump as well.
    #[test]
    fn a_join_jump_inside_an_arm_still_skips_what_follows_the_arm() {
        let stmts = vec![if_then("c2", vec![if_goto("c3", JOIN)]), call("after")];
        let rewritten = assert_same_nested_program(&stmts, &["c2", "c3"]);
        assert!(
            rewritten.unresolved_join_refs > 0,
            "the jump stays rather than the statement after the arm running on it"
        );
    }

    #[test]
    fn a_join_jump_inside_a_block_still_skips_what_follows_the_block() {
        let stmts = vec![
            PreHirStmt::Block(std::rc::Rc::new(vec![if_goto("c1", JOIN)])),
            call("after"),
        ];
        let rewritten = assert_same_nested_program(&stmts, &["c1"]);
        assert!(rewritten.unresolved_join_refs > 0);
    }

    /// The same jump with nothing after the arm is the end of the sequence,
    /// which is the join, and needs no goto.
    #[test]
    fn a_join_jump_inside_an_arm_at_the_end_of_the_sequence_is_resolved() {
        let stmts = vec![
            call("before"),
            if_then("c2", vec![if_goto("c3", JOIN), call("inner")]),
        ];
        let rewritten = assert_same_nested_program(&stmts, &["c2", "c3"]);
        assert_eq!(rewritten.unresolved_join_refs, 0);
    }

    /// `if (cK) goto LK; aK(); LK:` repeated: each rung's skipped call runs
    /// only when its own test fails, and every later rung runs either way.
    fn skip_ladder(rungs: usize) -> (Vec<PreHirStmt>, Vec<String>) {
        let mut stmts = Vec::new();
        let mut conds = Vec::new();
        for k in 0..rungs {
            conds.push(format!("c{k}"));
            stmts.push(if_goto(&format!("c{k}"), &format!("L{k}")));
            stmts.push(call(&format!("a{k}")));
            stmts.push(label(&format!("L{k}")));
        }
        stmts.push(call("tail"));
        stmts.push(goto(JOIN));
        (stmts, conds)
    }

    /// `if (cK) goto LK; if (dK) goto join; aK(); LK:` repeated: every rung's
    /// skipped span can leave for the join.
    fn exiting_skip_ladder(rungs: usize) -> (Vec<PreHirStmt>, Vec<String>) {
        let mut stmts = Vec::new();
        let mut conds = Vec::new();
        for k in 0..rungs {
            conds.push(format!("c{k}"));
            conds.push(format!("d{k}"));
            stmts.push(if_goto(&format!("c{k}"), &format!("L{k}")));
            stmts.push(if_goto(&format!("d{k}"), JOIN));
            stmts.push(call(&format!("a{k}")));
            stmts.push(label(&format!("L{k}")));
        }
        stmts.push(call("tail"));
        stmts.push(goto(JOIN));
        (stmts, conds)
    }

    #[test]
    fn a_short_exiting_ladder_still_keeps_every_path() {
        let (stmts, conds) = exiting_skip_ladder(3);
        let conds: Vec<&str> = conds.iter().map(String::as_str).collect();
        let rewritten = assert_same_program(&stmts, &conds);
        assert_eq!(rewritten.unresolved_join_refs, 0);
    }

    #[test]
    fn a_long_exiting_ladder_is_abandoned_not_copied_2_to_the_n_times() {
        // Each rung's skipped span can leave for the join, so the rungs after
        // it are rewritten once per outcome: 5,116 statements from 42 at ten
        // rungs, doubling every rung after. forty rungs would not fit in memory.
        let (stmts, _) = exiting_skip_ladder(16);
        let rewritten = rewrite_guarded_tail_sequence(&stmts, JOIN, &[]);
        let before = crate::stmt_dag::expanded_stmt_count(&stmts);
        let after = crate::stmt_dag::expanded_stmt_count(&rewritten.stmts);
        assert!(
            after <= before,
            "{before} input statements printed as {after}"
        );
        // Abandoned means the jumps are still there and the caller can tell.
        assert!(rewritten.unresolved_join_refs > 0);
        assert!(!rewritten.exits_to_join);
        assert_eq!(rewritten.stmts, stmts);
    }

    #[test]
    fn skip_ladder_keeps_every_path() {
        let (stmts, conds) = skip_ladder(5);
        let conds: Vec<&str> = conds.iter().map(String::as_str).collect();
        let rewritten = assert_same_program(&stmts, &conds);
        assert!(rewritten.exits_to_join);
    }

    #[test]
    fn skip_ladder_prints_each_rung_once() {
        // A rung used to be rewritten as `if (c) { REST } else { a(); REST }`,
        // which doubles REST at every rung: 2^16 copies of `tail()` here.
        let (stmts, _) = skip_ladder(16);
        let rewritten = rewrite_guarded_tail_sequence(&stmts, JOIN, &[]);
        let expanded = crate::stmt_dag::expanded_stmt_count(&rewritten.stmts);
        assert!(
            expanded <= stmts.len(),
            "{} input statements printed as {expanded}",
            stmts.len()
        );
    }

    #[test]
    fn rest_does_not_run_on_a_skipped_path_that_left_for_the_join() {
        // if (c) goto L; if (d) goto join; x(); L: y(); goto join;
        // With c false and d true the program leaves before `y()`.
        let stmts = vec![
            if_goto("c", "L"),
            if_goto("d", JOIN),
            call("x"),
            label("L"),
            call("y"),
            goto(JOIN),
        ];
        assert_same_program(&stmts, &["c", "d"]);
    }

    #[test]
    fn a_jump_to_the_label_from_inside_the_skipped_span_keeps_its_label() {
        // if (c) goto L; if (d) goto L; x(); L: y(); goto join;
        let stmts = vec![
            if_goto("c", "L"),
            if_goto("d", "L"),
            call("x"),
            label("L"),
            call("y"),
            goto(JOIN),
        ];
        let rewritten = rewrite_guarded_tail_sequence(&stmts, JOIN, &[]);
        let gotos_to_l: usize = rewritten
            .stmts
            .iter()
            .map(|s| stmt_contains_goto_label(s, "L"))
            .sum();
        // `if (d) goto L` is not this rewrite's to resolve: it stays a jump.
        assert_eq!(gotos_to_l, 1, "{:?}", rewritten.stmts);
        assert!(
            rewritten
                .stmts
                .iter()
                .any(|s| matches!(s, PreHirStmt::Label(l) if l == "L")),
            "a surviving `goto L` needs its label: {:?}",
            rewritten.stmts
        );
    }

    #[test]
    fn label_ref_sites_matches_individual_classification_on_shared_dag() {
        let shared_branch = std::rc::Rc::new(vec![goto("L_end")]);
        let stmts = vec![
            PreHirStmt::If {
                origin: Default::default(),
                cond: PreHirExpr::Var("c".to_string()),
                then_body: std::rc::Rc::clone(&shared_branch),
                else_body: shared_branch,
            },
            label("L_end"),
            goto("L_end"),
        ];
        let sites = label_ref_sites(&stmts);
        assert_eq!(
            classify_alias_ref_sites_indexed(&sites, 1, "L_end"),
            classify_alias_ref_sites(&stmts, 1, "L_end")
        );
    }
}

#[cfg(test)]
mod terminal_tail_exit_tests {
    use super::*;
    use fission_midend_core::ir::NirType;

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_string())
    }

    fn constant(value: i64) -> PreHirExpr {
        PreHirExpr::Const(
            value,
            NirType::Int {
                bits: 64,
                signed: false,
            },
        )
    }

    fn assign(lhs: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(lhs.to_string()),
            rhs,
        }
    }

    fn ret(expr: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Return(Some(expr), Default::default())
    }

    /// `goto L; ... L: x = -1; return x;` -- the jump reaches `return -1`, not
    /// `return x` with whatever `x` held where it jumped from.
    #[test]
    fn a_tail_that_assigns_what_it_returns_is_not_resolved_to_the_bare_return() {
        let body = vec![
            PreHirStmt::Goto("L".to_string()),
            PreHirStmt::Label("L".to_string()),
            assign("x", constant(-1)),
            ret(var("x")),
        ];
        assert_eq!(resolve_terminal_tail_exit_stmt(&body, "L"), None);
    }

    /// The same, one hop further: the assignment sits in a hop the walk
    /// passes through on the way to the `return`.
    #[test]
    fn an_assignment_in_an_earlier_hop_is_still_not_skipped() {
        let body = vec![
            PreHirStmt::Goto("L".to_string()),
            PreHirStmt::Label("L".to_string()),
            assign("x", constant(-1)),
            PreHirStmt::Goto("M".to_string()),
            PreHirStmt::Label("M".to_string()),
            ret(var("x")),
        ];
        assert_eq!(resolve_terminal_tail_exit_stmt(&body, "L"), None);
    }

    /// An assignment the `return` does not read changes nothing it returns.
    #[test]
    fn an_assignment_the_return_does_not_read_is_still_skipped() {
        let body = vec![
            PreHirStmt::Goto("L".to_string()),
            PreHirStmt::Label("L".to_string()),
            assign("scratch", constant(0)),
            ret(var("x")),
        ];
        assert_eq!(
            resolve_terminal_tail_exit_stmt(&body, "L"),
            Some(ret(var("x")))
        );
    }
}

#[cfg(test)]
mod stale_assumption_tests {
    use super::*;
    use fission_midend_core::ir::NirType;

    fn ty() -> NirType {
        NirType::Int {
            bits: 64,
            signed: false,
        }
    }

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_string())
    }

    fn is_zero(name: &str) -> PreHirExpr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs: Box::new(var(name)),
            rhs: Box::new(PreHirExpr::Const(0, ty())),
            ty: ty(),
        }
    }

    fn call(target: &str) -> PreHirExpr {
        PreHirExpr::Call {
            origin: None,
            target: target.to_string(),
            args: Vec::new(),
            ty: ty(),
        }
    }

    fn assign_var(name: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.to_string()),
            rhs,
        }
    }

    fn ret(expr: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Return(Some(expr), Default::default())
    }

    fn goto_if(cond: PreHirExpr, label: &str) -> PreHirStmt {
        PreHirStmt::If {
            cond,
            then_body: std::rc::Rc::new(vec![PreHirStmt::Goto(label.to_string())]),
            else_body: std::rc::Rc::new(Vec::new()),
            origin: Default::default(),
        }
    }

    fn guard(cond: PreHirExpr, body: Vec<PreHirStmt>) -> PreHirStmt {
        PreHirStmt::If {
            cond,
            then_body: std::rc::Rc::new(body),
            else_body: std::rc::Rc::new(Vec::new()),
            origin: Default::default(),
        }
    }

    fn count_ifs(stmts: &[PreHirStmt]) -> usize {
        stmts
            .iter()
            .map(|stmt| match stmt {
                PreHirStmt::If {
                    then_body,
                    else_body,
                    ..
                } => 1 + count_ifs(then_body) + count_ifs(else_body),
                PreHirStmt::Block(body) => count_ifs(body),
                _ => 0,
            })
            .sum()
    }

    /// `if (v == 0) goto L; v = f(); if (!(v == 0)) return v; L: ...`
    ///
    /// The second test reads the `v` that `f()` returned, not the one the
    /// first test saw, so what the first test fell through on says nothing
    /// about it. Folding it away runs `return v` even when `f()` returned 0.
    #[test]
    fn a_test_after_its_variable_is_reassigned_is_not_folded_by_an_earlier_test() {
        let stmts = vec![
            goto_if(is_zero("v"), "L"),
            assign_var("v", call("f")),
            guard(
                PreHirExpr::Unary {
                    op: PreHirUnaryOp::Not,
                    expr: Box::new(is_zero("v")),
                    ty: ty(),
                },
                vec![ret(var("v"))],
            ),
            PreHirStmt::Label("L".to_string()),
            ret(PreHirExpr::Const(0, ty())),
        ];
        let rewritten = rewrite_guarded_tail_sequence(&stmts, "J", &[]);
        assert_eq!(
            count_ifs(&rewritten.stmts),
            2,
            "the second test must survive: {:?}",
            rewritten.stmts
        );
    }

    /// The same shape with no write between the two tests: the second test
    /// restates the first and is decided by it.
    #[test]
    fn a_test_that_restates_an_earlier_one_with_nothing_written_between_is_folded() {
        let stmts = vec![
            goto_if(is_zero("v"), "L"),
            assign_var("w", call("f")),
            guard(
                PreHirExpr::Unary {
                    op: PreHirUnaryOp::Not,
                    expr: Box::new(is_zero("v")),
                    ty: ty(),
                },
                vec![ret(var("w"))],
            ),
            PreHirStmt::Label("L".to_string()),
            ret(PreHirExpr::Const(0, ty())),
        ];
        let rewritten = rewrite_guarded_tail_sequence(&stmts, "J", &[]);
        assert_eq!(
            count_ifs(&rewritten.stmts),
            1,
            "only the first test remains: {:?}",
            rewritten.stmts
        );
    }
}
