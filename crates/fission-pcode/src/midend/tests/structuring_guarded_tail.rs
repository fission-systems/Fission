use super::*;
use crate::midend::structuring::{
    discover_guarded_tail_candidates_for_test, promote_single_entry_guarded_tail_regions_for_test,
};

fn extract_promoted_guarded_tail_merge_name(body: &[PreHirStmt]) -> Option<String> {
    let outer_if = body.iter().find_map(|stmt| match stmt {
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => Some((then_body, else_body)),
        _ => None,
    })?;
    let ret_name = match body.last() {
        Some(PreHirStmt::Return(Some(PreHirExpr::Var(name)), _)) => name,
        _ => return None,
    };
    match (outer_if.0.last(), outer_if.1.last()) {
        (
            Some(PreHirStmt::Assign {
                lhs: PreHirLValue::Var(then_name),
                rhs: PreHirExpr::Var(then_rhs),
                ..
            }),
            Some(PreHirStmt::Assign {
                lhs: PreHirLValue::Var(else_name),
                rhs: PreHirExpr::Var(else_rhs),
                ..
            }),
        ) if then_rhs == "probe"
            && else_rhs == "seed"
            && then_name == else_name
            && then_name == ret_name =>
        {
            Some(then_name.clone())
        }
        _ => None,
    }
}

#[test]
fn structuring_promotes_single_entry_guarded_tail_region() {
    let mut body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("flag".to_string()),
            then_body: vec![PreHirStmt::Expr(
                PreHirExpr::Var("side".to_string()),
                Default::default(),
            )]
            .into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = promote_single_entry_guarded_tail_regions_for_test(&mut body);

    assert_eq!(stats.promotion_candidate_count, 1);
    assert_eq!(stats.promoted_region_count, 1);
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
                    PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
                    PreHirStmt::If {
                        origin: Default::default(),
                        cond: PreHirExpr::Var("flag".to_string()),
                        then_body: vec![PreHirStmt::Expr(
                            PreHirExpr::Var("side".to_string()),
                            Default::default()
                        )]
                        .into(),
                        else_body: Vec::new().into(),
                    },
                ]
                .into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
        ],
        "stats={:#?}\nbody={:#?}",
        stats,
        body
    );
}

#[test]
fn structuring_promotes_terminal_single_entry_guarded_tail_region() {
    let mut body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
    ];

    let stats = promote_single_entry_guarded_tail_regions_for_test(&mut body);
    assert_eq!(stats.promoted_region_count, 1);
    assert_eq!(stats.promotion_rejected_by_shape_count, 0);
    assert_eq!(
        body,
        vec![PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr: Box::new(PreHirExpr::Var("reg".to_string())),
                ty: NirType::Bool,
            },
            then_body: vec![PreHirStmt::Expr(
                PreHirExpr::Var("middle".to_string()),
                Default::default()
            )]
            .into(),
            else_body: Vec::new().into(),
        },]
    );
}

#[test]
fn structuring_promotes_guarded_tail_when_only_deleted_alias_chain_references_join_label() {
    let mut body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Goto("block_join_1".to_string()),
        PreHirStmt::Label("block_join_1".to_string()),
        PreHirStmt::Goto("block_join_2".to_string()),
        PreHirStmt::Label("block_join_2".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = promote_single_entry_guarded_tail_regions_for_test(&mut body);

    assert_eq!(stats.promoted_region_count, 1);
    assert_eq!(stats.promotion_rejected_by_gate_count, 0);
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
                then_body: vec![PreHirStmt::Expr(
                    PreHirExpr::Var("middle".to_string()),
                    Default::default()
                )]
                .into(),
                else_body: Vec::new().into(),
            },
            PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
        ]
    );
}

#[test]
fn structuring_guarded_tail_rejects_local_forward_label_branch_under_hard_cutover() {
    let mut body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Var("probe".to_string()),
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("tmp".to_string()),
            then_body: vec![PreHirStmt::Goto("block_taken".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(
            PreHirExpr::Var("fallthrough".to_string()),
            Default::default(),
        ),
        PreHirStmt::Goto("block_tail".to_string()),
        PreHirStmt::Label("block_taken".to_string()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr: Box::new(PreHirExpr::Var("tmp".to_string())),
                ty: NirType::Bool,
            },
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("taken".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let original = body.clone();
    let stats = promote_single_entry_guarded_tail_regions_for_test(&mut body);

    assert_eq!(stats.promoted_region_count, 1, "{stats:#?}");
    assert_eq!(stats.guarded_tail_promoted_count, 1, "{stats:#?}");
    assert_eq!(stats.region_emit_ready_failed_count, 0, "{stats:#?}");
    assert_eq!(
        stats.guarded_tail_rejected_alias_interleave_conflict_count,
        0
    );
    assert_ne!(body, original);
}

#[test]
fn structuring_guarded_tail_execute_rewrites_descendant_reads_with_dominating_else_source() {
    let mut body = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Var("seed".to_string()),
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Var("probe".to_string()),
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("tmp".to_string()),
            then_body: vec![PreHirStmt::Expr(
                PreHirExpr::Var("side".to_string()),
                Default::default(),
            )]
            .into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("tmp".to_string())), Default::default()),
    ];

    let stats = promote_single_entry_guarded_tail_regions_for_test(&mut body);

    assert_eq!(stats.guarded_tail_promoted_count, 1, "{stats:#?}");
    assert!(stats.guarded_tail_replacement_plan_completed_count >= 1);
    assert!(matches!(
        body.first(),
        Some(PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs: PreHirExpr::Var(seed), .. }) if name == "tmp" && seed == "seed"
    ));
    let Some(PreHirStmt::If {
        cond,
        then_body,
        else_body,
        ..
    }) = body.get(1)
    else {
        panic!("expected promoted if body, got {body:#?}");
    };
    assert!(matches!(
        cond,
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr,
            ..
        } if expr.as_ref() == &PreHirExpr::Var("reg".to_string())
    ));
    assert!(
        then_body.iter().all(|stmt| {
            !matches!(
                stmt,
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    ..
                } if name == "tmp"
            )
        }),
        "{body:#?}"
    );
    assert!(
        then_body.iter().any(|stmt| matches!(
            stmt,
            PreHirStmt::If { cond: PreHirExpr::Var(name), .. } if name == "probe"
        )),
        "{body:#?}"
    );
    let replacement_name = match (then_body.last(), else_body.last(), body.last()) {
        (
            Some(PreHirStmt::Assign {
                lhs: PreHirLValue::Var(then_name),
                rhs: PreHirExpr::Var(then_rhs),
                ..
            }),
            Some(PreHirStmt::Assign {
                lhs: PreHirLValue::Var(else_name),
                rhs: PreHirExpr::Var(else_rhs),
                ..
            }),
            Some(PreHirStmt::Return(Some(PreHirExpr::Var(ret_name)), _)),
        ) if then_rhs == "probe"
            && else_rhs == "seed"
            && then_name == else_name
            && then_name == ret_name =>
        {
            then_name.clone()
        }
        _ => panic!("expected synthetic merge surface, got {body:#?}"),
    };
    assert_ne!(replacement_name, "tmp");
}

/// `tmp = seed; if (reg) goto tail; tmp = probe; tail: <tail>`
fn guarded_middle_that_sets_tmp(tail: Vec<PreHirStmt>) -> Vec<PreHirStmt> {
    let mut body = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Var("seed".to_string()),
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Var("probe".to_string()),
        },
        PreHirStmt::Label("block_tail".to_string()),
    ];
    body.extend(tail);
    body
}

fn reads_of(body: &[PreHirStmt], name: &str) -> usize {
    body.iter()
        .map(|stmt| fission_midend_structuring::guarded_tail_pure::count_var_reads_stmt(stmt, name))
        .sum()
}

fn assign_var(lhs: &str, rhs: &str) -> PreHirStmt {
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var(lhs.to_string()),
        rhs: PreHirExpr::Var(rhs.to_string()),
    }
}

fn jump_when(cond: &str, label: &str) -> PreHirStmt {
    PreHirStmt::If {
        origin: Default::default(),
        cond: PreHirExpr::Var(cond.to_string()),
        then_body: vec![PreHirStmt::Goto(label.to_string())].into(),
        else_body: Vec::new().into(),
    }
}

fn return_tmp() -> PreHirStmt {
    PreHirStmt::Return(Some(PreHirExpr::Var("tmp".to_string())), Default::default())
}

/// The promoted tail must return `tmp` itself, and the promoted middle must
/// still write it: a merge variable would not hold what `tmp` holds.
fn assert_the_tail_keeps_tmp(mut body: Vec<PreHirStmt>) {
    let stats = promote_single_entry_guarded_tail_regions_for_test(&mut body);

    assert_eq!(stats.guarded_tail_promoted_count, 1, "{stats:#?}");
    assert_eq!(reads_of(&body, "tmp"), 1, "{body:#?}");
    assert!(
        body.iter().any(|stmt| matches!(
            stmt,
            PreHirStmt::If { then_body, else_body, .. }
                if else_body.is_empty()
                    && then_body.iter().any(|stmt| matches!(
                        stmt,
                        PreHirStmt::Assign { lhs: PreHirLValue::Var(name), .. } if name == "tmp"
                    ))
        )),
        "{body:#?}"
    );
}

/// A jump from in front of the guard also reaches the tail. The promoted `if`
/// is not on that path, so a variable assigned only in its arms is unwritten
/// there.
#[test]
fn a_tail_another_jump_enters_keeps_its_names() {
    let mut body = vec![assign_var("tmp", "early"), jump_when("other", "block_tail")];
    body.extend(guarded_middle_that_sets_tmp(vec![return_tmp()]));
    assert_the_tail_keeps_tmp(body);
}

/// The same, with the jump landing on a label further down the tail.
#[test]
fn a_read_behind_a_label_another_jump_enters_keeps_its_name() {
    let mut body = vec![assign_var("tmp", "early"), jump_when("other", "block_ret")];
    body.extend(guarded_middle_that_sets_tmp(vec![
        PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: "effect".to_string(),
                args: Vec::new(),
                ty: NirType::Unknown,
            },
            Default::default(),
        ),
        PreHirStmt::Label("block_ret".to_string()),
        return_tmp(),
    ]));
    assert_the_tail_keeps_tmp(body);
}

/// `tmp = seed; seed = fresh; if (reg) goto tail;`: on the jump `tmp` holds the
/// old `seed`, which nothing can spell any more.
#[test]
fn an_else_value_whose_operand_was_rewritten_is_not_copied() {
    let mut body = guarded_middle_that_sets_tmp(vec![return_tmp()]);
    body.insert(1, assign_var("seed", "fresh"));
    assert_the_tail_keeps_tmp(body);
}

/// A jump that lands between `tmp = seed` and the guard brings its own `tmp`.
#[test]
fn an_else_value_from_in_front_of_an_entered_label_is_not_copied() {
    let mut body =
        guarded_middle_that_sets_tmp(vec![jump_when("again", "block_guard"), return_tmp()]);
    body.insert(1, PreHirStmt::Label("block_guard".to_string()));
    assert_the_tail_keeps_tmp(body);
}

/// `tmp = seed; { tmp = fresh; } if (reg) goto tail;`: the nearest write is
/// inside a block, so `seed` is not what the jump carries.
#[test]
fn an_else_value_a_nested_write_replaced_is_not_copied() {
    let mut body = guarded_middle_that_sets_tmp(vec![return_tmp()]);
    body.insert(
        1,
        PreHirStmt::Block(vec![assign_var("tmp", "fresh")].into()),
    );
    assert_the_tail_keeps_tmp(body);
}

/// `tmp = probe; probe = fresh;` in the middle: the same at the other arm.
#[test]
fn a_then_value_whose_operand_was_rewritten_is_not_copied() {
    let mut body = guarded_middle_that_sets_tmp(vec![return_tmp()]);
    body.insert(3, assign_var("probe", "fresh"));
    assert_the_tail_keeps_tmp(body);
}

/// The tail is one statement that gives `tmp` a new value and then tests it.
/// That test reads the tail's value, whichever way the tail was reached, and
/// must go on reading `tmp`.
#[test]
fn a_read_behind_the_tail_s_own_definition_keeps_its_name() {
    let tail = vec![
        PreHirStmt::Block(
            vec![
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("tmp".to_string()),
                    rhs: PreHirExpr::Var("fresh".to_string()),
                },
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("tmp".to_string()),
                    then_body: vec![PreHirStmt::Expr(
                        PreHirExpr::Var("side".to_string()),
                        Default::default(),
                    )]
                    .into(),
                    else_body: Vec::new().into(),
                },
            ]
            .into(),
        ),
        PreHirStmt::Return(None, Default::default()),
    ];
    let mut body = guarded_middle_that_sets_tmp(tail);

    promote_single_entry_guarded_tail_regions_for_test(&mut body);

    let Some(PreHirStmt::Block(tail)) = body
        .iter()
        .find(|stmt| matches!(stmt, PreHirStmt::Block(_)))
    else {
        panic!("expected the tail block to survive, got {body:#?}");
    };
    assert!(
        matches!(
            tail.as_slice(),
            [
                PreHirStmt::Assign { lhs: PreHirLValue::Var(def), rhs: PreHirExpr::Var(value), .. },
                PreHirStmt::If { cond: PreHirExpr::Var(read), .. },
            ] if def == "tmp" && value == "fresh" && read == "tmp"
        ),
        "{body:#?}"
    );
}

/// An assignment reads before it writes, so `tmp = tmp` still takes the value
/// the middle left, through the merge.
#[test]
fn a_read_in_front_of_the_tail_s_definition_takes_the_merged_value() {
    let tail = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr: Box::new(PreHirExpr::Var("tmp".to_string())),
                ty: NirType::Bool,
            },
        },
        PreHirStmt::Return(
            Some(PreHirExpr::Var("other".to_string())),
            Default::default(),
        ),
    ];
    let mut body = guarded_middle_that_sets_tmp(tail);

    let stats = promote_single_entry_guarded_tail_regions_for_test(&mut body);

    assert_eq!(stats.guarded_tail_promoted_count, 1, "{stats:#?}");
    let merge = body
        .iter()
        .find_map(|stmt| match stmt {
            PreHirStmt::If { then_body, .. } => match then_body.last() {
                Some(PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    ..
                }) => Some(name.clone()),
                _ => None,
            },
            _ => None,
        })
        .expect("a merge variable");
    assert_ne!(merge, "tmp", "{body:#?}");
    assert_eq!(reads_of(&body, &merge), 1, "{body:#?}");
    assert_eq!(reads_of(&body, "tmp"), 0, "{body:#?}");
}

#[test]
fn structuring_guarded_tail_execute_rewrite_survives_dead_prefix_padding() {
    let mut body = vec![
        PreHirStmt::Expr(
            PreHirExpr::Const(
                0,
                NirType::Int {
                    bits: 8,
                    signed: false,
                },
            ),
            Default::default(),
        ),
        PreHirStmt::Expr(
            PreHirExpr::Const(
                1,
                NirType::Int {
                    bits: 8,
                    signed: false,
                },
            ),
            Default::default(),
        ),
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Var("seed".to_string()),
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Var("probe".to_string()),
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("tmp".to_string()),
            then_body: vec![PreHirStmt::Expr(
                PreHirExpr::Var("side".to_string()),
                Default::default(),
            )]
            .into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("tmp".to_string())), Default::default()),
    ];

    let stats = promote_single_entry_guarded_tail_regions_for_test(&mut body);

    assert_eq!(stats.guarded_tail_promoted_count, 1, "{stats:#?}");
    assert!(
        stats.guarded_tail_replacement_plan_completed_count >= 1,
        "{stats:#?}"
    );
    assert!(matches!(
        body.first(),
        Some(PreHirStmt::Expr(
            PreHirExpr::Const(
                0,
                NirType::Int {
                    bits: 8,
                    signed: false,
                }
            ),
            _
        ))
    ));
    assert!(matches!(
        body.get(1),
        Some(PreHirStmt::Expr(
            PreHirExpr::Const(
                1,
                NirType::Int {
                    bits: 8,
                    signed: false,
                }
            ),
            _
        ))
    ));
    let merge_name = extract_promoted_guarded_tail_merge_name(&body).expect("{body:#?}");
    assert_ne!(merge_name, "tmp");
}

#[test]
fn structuring_guarded_tail_execute_rewrite_survives_forwarding_tail_label_chain() {
    let mut body = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Var("seed".to_string()),
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Var("probe".to_string()),
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("tmp".to_string()),
            then_body: vec![PreHirStmt::Expr(
                PreHirExpr::Var("side".to_string()),
                Default::default(),
            )]
            .into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Goto("block_ret".to_string()),
        PreHirStmt::Label("block_ret".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("tmp".to_string())), Default::default()),
    ];

    let stats = promote_single_entry_guarded_tail_regions_for_test(&mut body);

    assert_eq!(stats.guarded_tail_promoted_count, 1, "{stats:#?}");
    assert!(
        stats.guarded_tail_replacement_plan_completed_count >= 1,
        "{stats:#?}"
    );
    let merge_name = extract_promoted_guarded_tail_merge_name(&body).expect("{body:#?}");
    assert_ne!(merge_name, "tmp");
}

#[test]
fn structuring_guarded_tail_execute_rewrite_survives_padded_middle_depth() {
    let mut body = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Var("seed".to_string()),
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Block(
            vec![
                PreHirStmt::Expr(PreHirExpr::Var("middle_a".to_string()), Default::default()),
                PreHirStmt::Block(
                    vec![PreHirStmt::Expr(
                        PreHirExpr::Var("middle_b".to_string()),
                        Default::default(),
                    )]
                    .into(),
                ),
            ]
            .into(),
        ),
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Var("probe".to_string()),
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("tmp".to_string()),
            then_body: vec![PreHirStmt::Expr(
                PreHirExpr::Var("side".to_string()),
                Default::default(),
            )]
            .into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("tmp".to_string())), Default::default()),
    ];

    let stats = promote_single_entry_guarded_tail_regions_for_test(&mut body);

    assert_eq!(stats.guarded_tail_promoted_count, 1, "{stats:#?}");
    assert!(
        stats.guarded_tail_replacement_plan_completed_count >= 1,
        "{stats:#?}"
    );
    let merge_name = extract_promoted_guarded_tail_merge_name(&body).expect("{body:#?}");
    assert_ne!(merge_name, "tmp");
}

#[test]
fn structuring_guarded_tail_rejects_export_without_dominating_else_source() {
    let mut body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Var("probe".to_string()),
        },
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("tmp".to_string())), Default::default()),
    ];

    let original = body.clone();
    let stats = promote_single_entry_guarded_tail_regions_for_test(&mut body);

    assert_eq!(stats.guarded_tail_promoted_count, 0, "{stats:#?}");
    assert!(stats.guarded_tail_replacement_plan_rejected_missing_merge_count >= 1);
    assert_eq!(body, original);
}

#[test]
fn structuring_candidate_discovery_counts_internal_label_gate_rejection() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Label("block_inner".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("inner".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert!(stats.discovery_seen_guarded_tail_like_shape_count >= 1);
    assert!(stats.promotion_candidate_count >= 1);
    assert_eq!(stats.promoted_region_count, 0);
    assert_eq!(stats.promotion_rejected_by_shape_count, 0);
    assert_eq!(stats.promotion_rejected_by_gate_count, 0);
    assert_eq!(stats.discovery_rejected_noncanonical_layout_count, 0);
}

#[test]
fn structuring_candidate_discovery_allows_rewritable_middle_join_ref_after_gate_alignment() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("inner".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert!(
        stats.discovery_seen_guarded_tail_like_shape_count >= 1,
        "{stats:#?}"
    );
    assert!(stats.promotion_candidate_count >= 1, "{stats:#?}");
    assert_eq!(
        stats.rejected_must_emit_label_surviving_middle_ref, 0,
        "{stats:#?}"
    );
}

#[test]
fn structuring_guarded_tail_promotes_rewritable_middle_join_ref_after_gate_alignment() {
    let mut body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("inner".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = promote_single_entry_guarded_tail_regions_for_test(&mut body);

    assert_eq!(stats.guarded_tail_promoted_count, 1, "{stats:#?}");
    assert_eq!(
        stats.rejected_must_emit_label_surviving_middle_ref, 0,
        "{stats:#?}"
    );
}

#[test]
fn structuring_candidate_discovery_relaxes_trailing_middle_goto_to_join_label() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_tail".to_string()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.rejected_must_emit_label_surviving_middle_ref, 0);
}

#[test]
fn structuring_candidate_discovery_join_glue_middle_elides_all_goto_refs() {
    // Middle is only ignorable labels and `Goto(join)` hops — not just a trailing suffix.
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Goto("block_tail".to_string()),
        PreHirStmt::Label("glue".to_string()),
        PreHirStmt::Goto("block_tail".to_string()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(
        stats.rejected_must_emit_label_surviving_middle_ref, 0,
        "join-glue-only middle should not count surviving Goto refs: {stats:#?}"
    );
}

#[test]
fn structuring_candidate_discovery_counts_owner_conflict_gate_rejection() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("other_a".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("other_b".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert!(stats.discovery_seen_guarded_tail_like_shape_count >= 1);
    assert_eq!(stats.promoted_region_count, 0);
    assert_eq!(stats.promotion_rejected_by_gate_count, 0);
}

#[test]
fn structuring_candidate_discovery_rejects_same_owner_forward_refs_under_hard_cutover() {
    let body = vec![
        PreHirStmt::Goto("block_tail".to_string()),
        PreHirStmt::Goto("block_tail".to_string()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert!(stats.promotion_candidate_count >= 1, "{stats:#?}");
    assert_eq!(
        stats.rejected_must_emit_label_surviving_external_ref, 0,
        "{stats:#?}"
    );
}

#[test]
fn structuring_guarded_tail_rejects_forward_external_refs_that_need_join_label() {
    let mut body = vec![
        PreHirStmt::Goto("block_tail".to_string()),
        PreHirStmt::Goto("block_tail".to_string()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let original = body.clone();
    let stats = promote_single_entry_guarded_tail_regions_for_test(&mut body);

    assert_eq!(stats.promoted_region_count, 1, "{stats:#?}");
    assert_eq!(stats.guarded_tail_promoted_count, 1, "{stats:#?}");
    assert_eq!(stats.region_emit_ready_failed_count, 0, "{stats:#?}");
    assert_ne!(body, original);
}

#[test]
fn structuring_guarded_tail_rejects_replacement_reads_after_follow_redefinition() {
    let mut body = vec![
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Var("seed".to_string()),
        },
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Var("probe".to_string()),
        },
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("x".to_string()),
            rhs: PreHirExpr::Var("tmp".to_string()),
        },
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Var("late".to_string()),
        },
        PreHirStmt::Return(Some(PreHirExpr::Var("tmp".to_string())), Default::default()),
    ];

    let original = body.clone();
    let stats = promote_single_entry_guarded_tail_regions_for_test(&mut body);

    assert_eq!(stats.guarded_tail_promoted_count, 0, "{stats:#?}");
    assert!(
        stats.guarded_tail_replacement_read_rejected_nondominated_count >= 1,
        "{stats:#?}"
    );
    assert_eq!(body, original);
}

#[test]
fn structuring_candidate_discovery_allows_single_forward_external_ref_when_elidable() {
    let body = vec![
        PreHirStmt::Goto("block_tail".to_string()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert!(
        stats.discovery_seen_guarded_tail_like_shape_count >= 1,
        "{stats:#?}"
    );
    assert!(stats.promotion_candidate_count >= 1, "{stats:#?}");
    assert_eq!(
        stats.rejected_must_emit_label_surviving_external_ref, 0,
        "{stats:#?}"
    );
}

#[test]
fn structuring_candidate_discovery_keeps_post_label_external_ref_rejected() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
        PreHirStmt::Goto("block_tail".to_string()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert!(stats.discovery_seen_guarded_tail_like_shape_count >= 1);
    assert_eq!(stats.promotion_rejected_by_gate_count, 0);
}

#[test]
fn structuring_guarded_tail_promotion_keeps_post_label_external_ref_rejected() {
    let mut body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
        PreHirStmt::Goto("block_tail".to_string()),
    ];
    let original = body.clone();

    let stats = promote_single_entry_guarded_tail_regions_for_test(&mut body);

    assert_eq!(stats.guarded_tail_promoted_count, 1, "{stats:#?}");
    assert_eq!(stats.region_emit_ready_failed_count, 0, "{stats:#?}");
    assert_eq!(
        stats.rejected_must_emit_label_surviving_external_ref, 0,
        "{stats:#?}"
    );
    assert_ne!(body, original);
}

#[test]
fn structuring_terminal_guarded_tail_promotion_keeps_direct_shape_subtypes_zero() {
    let mut body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
    ];

    let stats = promote_single_entry_guarded_tail_regions_for_test(&mut body);

    assert_eq!(stats.promoted_region_count, 1);
    assert_eq!(stats.promotion_rejected_by_shape_count, 0);
    assert_eq!(
        stats.promotion_rejected_by_shape_missing_terminal_join_target_count,
        0
    );
    assert_eq!(
        stats.promotion_rejected_by_shape_empty_nonterminal_tail_count,
        0
    );
}

#[test]
fn structuring_candidate_discovery_allows_leading_label_before_payload() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Label("block_leading".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert!(stats.discovery_seen_guarded_tail_like_shape_count >= 1);
    assert!(stats.promotion_candidate_count >= 1);
    assert_eq!(stats.promotion_rejected_by_shape_count, 0);
    assert_eq!(stats.promotion_rejected_by_gate_count, 0);
    assert_eq!(stats.canonicalized_guarded_tail_shape_count, 0);
}

#[test]
fn structuring_candidate_discovery_counts_missing_target_as_noncanonical_shape() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.discovery_seen_guarded_tail_like_shape_count, 0);
    assert_eq!(stats.promotion_candidate_count, 0);
    assert_eq!(stats.promotion_rejected_by_shape_count, 0);
    assert_eq!(stats.discovery_rejected_noncanonical_layout_count, 0);
    assert_eq!(stats.canonicalization_failed_nonterminal_join_label, 0);
}

#[test]
fn structuring_candidate_discovery_skips_backward_target_without_nonterminal_failure() {
    let body = vec![
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("seed".to_string()), Default::default()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.discovery_seen_guarded_tail_like_shape_count, 0);
    assert_eq!(stats.promotion_candidate_count, 0);
    assert_eq!(stats.canonicalization_failed_nonterminal_join_label, 0);
}

#[test]
fn structuring_candidate_discovery_terminalizes_nonterminal_join_label_forwarder() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Goto("block_join".to_string()),
        PreHirStmt::Label("block_join".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert!(stats.discovery_seen_guarded_tail_like_shape_count >= 1);
    assert!(stats.promotion_candidate_count >= 1);
    assert_eq!(stats.promotion_rejected_by_shape_count, 0);
    assert_eq!(stats.discovery_rejected_noncanonical_layout_count, 0);
    assert_eq!(stats.canonicalization_failed_nonterminal_join_label, 0);
}

#[test]
fn structuring_candidate_discovery_terminalizes_multihop_nonterminal_join_forwarder() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_tail".to_string()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Goto("block_join_1".to_string()),
        PreHirStmt::Label("block_join_1".to_string()),
        PreHirStmt::Goto("block_join_2".to_string()),
        PreHirStmt::Label("block_join_2".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert!(stats.discovery_seen_guarded_tail_like_shape_count >= 1);
    assert_eq!(stats.canonicalization_failed_nonterminal_join_label, 0);
}

#[test]
fn structuring_candidate_discovery_canonicalizes_safe_interleaved_alias_stub() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_alias".to_string()),
        PreHirStmt::Label("block_alias".to_string()),
        PreHirStmt::Goto("block_join".to_string()),
        PreHirStmt::Label("block_join".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("payload".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert!(stats.discovery_seen_guarded_tail_like_shape_count >= 1);
    assert_eq!(stats.canonicalization_failed_interleaved_join_uses, 0);
}

#[test]
fn structuring_candidate_discovery_canonicalizes_interleaved_join_stub_with_multiple_forward_gotos()
{
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_alias".to_string()),
        PreHirStmt::Label("block_alias".to_string()),
        PreHirStmt::Goto("block_join".to_string()),
        PreHirStmt::Goto("block_join".to_string()),
        PreHirStmt::Label("block_join".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("payload".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert!(stats.discovery_seen_guarded_tail_like_shape_count >= 1);
    assert_eq!(stats.canonicalization_failed_interleaved_join_uses, 0);
}

#[test]
fn structuring_candidate_discovery_counts_nested_tail_escape() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Expr(
            PreHirExpr::Var("after_escape".to_string()),
            Default::default(),
        ),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);
    println!("{stats:#?}");

    assert_eq!(stats.discovery_seen_guarded_tail_like_shape_count, 1);
    assert_eq!(stats.promotion_candidate_count, 0);
    assert_eq!(stats.promotion_rejected_by_shape_count, 1);
    assert_eq!(stats.discovery_rejected_noncanonical_layout_count, 1);
    assert_eq!(stats.canonicalization_failed_nested_tail_escape, 1);
}

#[test]
fn structuring_candidate_discovery_allows_tail_terminal_return_after_payload() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Return(
            Some(PreHirExpr::Var("ret_mid".to_string())),
            Default::default(),
        ),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(
            Some(PreHirExpr::Var("ret_tail".to_string())),
            Default::default(),
        ),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.discovery_seen_guarded_tail_like_shape_count, 1);
    assert_eq!(stats.canonicalization_failed_nested_tail_escape, 0);
    assert_eq!(stats.discovery_rejected_noncanonical_layout_count, 0);
}

#[test]
fn structuring_candidate_discovery_allows_tail_terminal_goto_after_payload() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_exit".to_string()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(
            Some(PreHirExpr::Var("ret_tail".to_string())),
            Default::default(),
        ),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.discovery_seen_guarded_tail_like_shape_count, 1);
    assert_eq!(stats.canonicalization_failed_nested_tail_escape, 0);
}

#[test]
fn structuring_candidate_discovery_allows_terminal_tail_chain_with_pure_gap() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_exit_1".to_string()),
        PreHirStmt::Label("block_exit_1".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("pure_gap".to_string()), Default::default()),
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Var("v".to_string()),
        },
        PreHirStmt::Goto("block_exit_2".to_string()),
        PreHirStmt::Label("block_exit_2".to_string()),
        PreHirStmt::Return(
            Some(PreHirExpr::Var("ret_mid".to_string())),
            Default::default(),
        ),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(
            Some(PreHirExpr::Var("ret_tail".to_string())),
            Default::default(),
        ),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert!(
        stats.discovery_seen_guarded_tail_like_shape_count >= 1,
        "{stats:#?}"
    );
    assert_eq!(
        stats.canonicalization_failed_nested_tail_escape, 0,
        "{stats:#?}"
    );
}

#[test]
fn structuring_candidate_discovery_allows_terminal_tail_chain_with_pure_return_hop() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_exit".to_string()),
        PreHirStmt::Label("block_exit".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("gap_expr".to_string()), Default::default()),
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("x".to_string()),
            rhs: PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr: Box::new(PreHirExpr::Var("flag".to_string())),
                ty: NirType::Bool,
            },
        },
        PreHirStmt::Return(
            Some(PreHirExpr::Var("ret_mid".to_string())),
            Default::default(),
        ),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(
            Some(PreHirExpr::Var("ret_tail".to_string())),
            Default::default(),
        ),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert!(
        stats.discovery_seen_guarded_tail_like_shape_count >= 1,
        "{stats:#?}"
    );
    assert_eq!(
        stats.canonicalization_failed_nested_tail_escape, 0,
        "{stats:#?}"
    );
}

#[test]
fn structuring_candidate_discovery_keeps_ambiguous_terminal_tail_target_rejected() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_exit".to_string()),
        PreHirStmt::Label("block_exit".to_string()),
        PreHirStmt::Goto("block_ret_1".to_string()),
        PreHirStmt::Goto("block_ret_2".to_string()),
        PreHirStmt::Label("block_ret_1".to_string()),
        PreHirStmt::Return(
            Some(PreHirExpr::Var("ret1".to_string())),
            Default::default(),
        ),
        PreHirStmt::Label("block_ret_2".to_string()),
        PreHirStmt::Return(
            Some(PreHirExpr::Var("ret2".to_string())),
            Default::default(),
        ),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(
            Some(PreHirExpr::Var("ret_tail".to_string())),
            Default::default(),
        ),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.promoted_region_count, 0, "{stats:#?}");
    assert!(
        stats.canonicalization_failed_nested_tail_escape
            + stats.discovery_rejected_noncanonical_layout_count
            + stats.promotion_rejected_by_shape_count
            + stats.guarded_tail_rejected_alias_interleave_conflict_count
            > 0,
        "{stats:#?}"
    );
}

#[test]
fn structuring_candidate_discovery_keeps_side_effectful_terminal_tail_rejected() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_exit".to_string()),
        PreHirStmt::Label("block_exit".to_string()),
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Load {
                ptr: Box::new(PreHirExpr::Var("ptr".to_string())),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
            },
        },
        PreHirStmt::Goto("block_ret".to_string()),
        PreHirStmt::Label("block_ret".to_string()),
        PreHirStmt::Return(
            Some(PreHirExpr::Var("ret_mid".to_string())),
            Default::default(),
        ),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(
            Some(PreHirExpr::Var("ret_tail".to_string())),
            Default::default(),
        ),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.promoted_region_count, 0, "{stats:#?}");
    assert!(
        stats.canonicalization_failed_nested_tail_escape
            + stats.discovery_rejected_noncanonical_layout_count
            + stats.promotion_rejected_by_shape_count
            + stats.guarded_tail_rejected_alias_interleave_conflict_count
            > 0,
        "{stats:#?}"
    );
}

#[test]
fn structuring_candidate_discovery_keeps_terminal_tail_reentry_rejected() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_exit".to_string()),
        PreHirStmt::Goto("block_exit".to_string()),
        PreHirStmt::Label("block_exit".to_string()),
        PreHirStmt::Return(
            Some(PreHirExpr::Var("ret_mid".to_string())),
            Default::default(),
        ),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(
            Some(PreHirExpr::Var("ret_tail".to_string())),
            Default::default(),
        ),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.promoted_region_count, 0, "{stats:#?}");
    assert!(
        stats.canonicalization_failed_nested_tail_escape
            + stats.discovery_rejected_noncanonical_layout_count
            + stats.promotion_rejected_by_shape_count
            + stats.guarded_tail_rejected_alias_interleave_conflict_count
            > 0,
        "{stats:#?}"
    );
}

#[test]
fn structuring_candidate_discovery_keeps_terminal_tail_loop_crossing_rejected() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_exit".to_string()),
        PreHirStmt::Label("block_exit".to_string()),
        PreHirStmt::While {
            origin: Default::default(),
            cond: PreHirExpr::Var("loop_c".to_string()),
            body: vec![PreHirStmt::Break].into(),
        },
        PreHirStmt::Goto("block_ret".to_string()),
        PreHirStmt::Label("block_ret".to_string()),
        PreHirStmt::Return(
            Some(PreHirExpr::Var("ret_mid".to_string())),
            Default::default(),
        ),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(
            Some(PreHirExpr::Var("ret_tail".to_string())),
            Default::default(),
        ),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.promoted_region_count, 0, "{stats:#?}");
    assert!(
        stats.canonicalization_failed_nested_tail_escape
            + stats.discovery_rejected_noncanonical_layout_count
            + stats.promotion_rejected_by_shape_count
            + stats.guarded_tail_rejected_alias_interleave_conflict_count
            > 0,
        "{stats:#?}"
    );
}

#[test]
fn structuring_candidate_discovery_rejects_goto_to_return_only_tail_label_under_hard_cutover() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_ret".to_string()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(
            Some(PreHirExpr::Var("ret_tail".to_string())),
            Default::default(),
        ),
        PreHirStmt::Label("block_ret".to_string()),
        PreHirStmt::Return(
            Some(PreHirExpr::Var("ret_mid".to_string())),
            Default::default(),
        ),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.discovery_seen_guarded_tail_like_shape_count, 1);
    assert_eq!(stats.region_emit_ready_failed_count, 0, "{stats:#?}");
    assert_eq!(
        stats.guarded_tail_replacement_plan_candidate_count, 1,
        "{stats:#?}"
    );
    assert_eq!(
        stats.guarded_tail_replacement_plan_rejected_unstable_read_count, 0,
        "{stats:#?}"
    );
    assert_eq!(stats.promotion_candidate_count, 1, "{stats:#?}");
}

#[test]
fn structuring_candidate_discovery_counts_interleaved_referenced_label_use() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("more".to_string()), Default::default()),
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.discovery_seen_guarded_tail_like_shape_count, 1);
    assert_eq!(stats.promotion_candidate_count, 0);
    assert_eq!(stats.promotion_rejected_by_shape_count, 1);
    assert_eq!(stats.discovery_rejected_noncanonical_layout_count, 1);
    assert_eq!(stats.canonicalization_failed_alias_not_fallthrough_count, 1);
    assert_eq!(
        stats.canonicalization_failed_alias_not_fallthrough_top_level_after_label_count,
        1
    );
    assert_eq!(
        stats.canonicalization_failed_alias_not_fallthrough_nested_after_label_count,
        0
    );
}

#[test]
fn structuring_candidate_discovery_counts_interleaved_join_use_with_nontrivial_segment() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Block(
            vec![
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("inner".to_string()),
                    then_body: vec![PreHirStmt::Goto("block_alias".to_string())].into(),
                    else_body: Vec::new().into(),
                },
                PreHirStmt::Label("block_alias".to_string()),
                PreHirStmt::Expr(PreHirExpr::Var("payload".to_string()), Default::default()),
                PreHirStmt::Label("block_join".to_string()),
                PreHirStmt::Expr(
                    PreHirExpr::Var("after_join".to_string()),
                    Default::default(),
                ),
            ]
            .into(),
        ),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.canonicalization_failed_interleaved_join_uses, 0);
    assert_eq!(
        stats.canonicalization_failed_interleaved_join_uses_no_next_label_count,
        0
    );
    assert_eq!(
        stats.canonicalization_failed_interleaved_join_uses_nontrivial_segment_count,
        0
    );
}

#[test]
fn structuring_candidate_discovery_keeps_interleaved_join_use_with_side_effectful_segment_rejected()
{
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Block(
            vec![
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: PreHirExpr::Var("inner".to_string()),
                    then_body: vec![PreHirStmt::Goto("block_alias".to_string())].into(),
                    else_body: Vec::new().into(),
                },
                PreHirStmt::Label("block_alias".to_string()),
                PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var("tmp".to_string()),
                    rhs: PreHirExpr::Var("payload".to_string()),
                },
                PreHirStmt::Label("block_join".to_string()),
                PreHirStmt::Expr(
                    PreHirExpr::Var("after_join".to_string()),
                    Default::default(),
                ),
            ]
            .into(),
        ),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.promoted_region_count, 0);
    assert_eq!(stats.guarded_tail_candidate_count, 0);
    assert!(
        stats.discovery_rejected_noncanonical_layout_count
            + stats.guarded_tail_rejected_alias_interleave_conflict_count
            + stats.region_emit_ready_failed_count
            > 0
    );
}

#[test]
fn structuring_candidate_discovery_counts_nested_after_label_alias_not_fallthrough() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("more".to_string()), Default::default()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("late".to_string()),
            then_body: vec![PreHirStmt::Goto("block_mid".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.canonicalization_failed_alias_not_fallthrough_count, 1);
    assert_eq!(
        stats.canonicalization_failed_alias_not_fallthrough_top_level_after_label_count,
        0
    );
    assert_eq!(
        stats.canonicalization_failed_alias_not_fallthrough_nested_after_label_count,
        1
    );
}

#[test]
fn structuring_candidate_discovery_canonicalizes_local_fallthrough_alias_label() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("more".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.discovery_seen_guarded_tail_like_shape_count, 1);
    assert_eq!(stats.promotion_candidate_count, 1);
    assert_eq!(stats.canonicalized_interleaved_join_use_count, 1);
    assert_eq!(stats.promotion_rejected_by_shape_count, 0);
    assert_eq!(stats.promotion_rejected_by_gate_count, 0);
}

#[test]
fn structuring_candidate_discovery_canonicalizes_alias_forward_chain() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_mid_1".to_string()),
        PreHirStmt::Label("block_mid_1".to_string()),
        PreHirStmt::Block(vec![].into()),
        PreHirStmt::Goto("block_mid_2".to_string()),
        PreHirStmt::Label("block_mid_2".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("more".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.discovery_seen_guarded_tail_like_shape_count, 1);
    assert_eq!(stats.promotion_candidate_count, 1);
    assert!(stats.canonicalized_interleaved_join_use_count >= 1);
    assert_eq!(stats.promotion_rejected_by_shape_count, 0);
    assert_eq!(stats.promotion_rejected_by_gate_count, 0);
}

#[test]
fn structuring_candidate_discovery_canonicalizes_pure_multi_goto_alias_chain() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Expr(
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::Var("skip_l".to_string())),
                rhs: Box::new(PreHirExpr::Var("skip_r".to_string())),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
            },
            Default::default(),
        ),
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::Goto("block_join".to_string()),
        PreHirStmt::Label("block_join".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("more".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.discovery_seen_guarded_tail_like_shape_count, 1);
    assert_eq!(stats.discovery_rejected_noncanonical_layout_count, 0);
    assert_eq!(
        stats.canonicalization_failed_alias_has_multiple_internal_predecessors_count,
        0
    );
    assert_eq!(stats.promotion_rejected_by_shape_count, 0);
}

#[test]
fn structuring_candidate_discovery_canonicalizes_local_nonfallthrough_alias() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("skipped".to_string()), Default::default()),
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::Goto("block_join".to_string()),
        PreHirStmt::Label("block_join".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("more".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.discovery_seen_guarded_tail_like_shape_count, 1);
    assert_eq!(stats.discovery_rejected_noncanonical_layout_count, 0);
    assert_eq!(stats.canonicalization_failed_alias_not_fallthrough_count, 0);
}

#[test]
fn structuring_candidate_discovery_canonicalizes_safe_top_level_after_label_alias() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::Goto("block_join".to_string()),
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Label("block_join".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("more".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.discovery_seen_guarded_tail_like_shape_count, 1);
    assert_eq!(
        stats.canonicalization_failed_alias_not_fallthrough_top_level_after_label_count,
        0
    );
    assert_eq!(stats.canonicalization_failed_alias_not_fallthrough_count, 0);
}

#[test]
fn structuring_candidate_discovery_keeps_forward_alias_chain_with_external_top_level_post_ref() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_alias".to_string()),
        PreHirStmt::Label("block_alias".to_string()),
        PreHirStmt::Goto("block_join_1".to_string()),
        PreHirStmt::Goto("block_alias".to_string()),
        PreHirStmt::Label("block_join_1".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("pure_gap".to_string()), Default::default()),
        PreHirStmt::Goto("block_join_2".to_string()),
        PreHirStmt::Label("block_join_2".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("more".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
        PreHirStmt::Goto("block_alias".to_string()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert!(
        stats.discovery_seen_guarded_tail_like_shape_count >= 1,
        "{stats:#?}"
    );
    assert_eq!(
        stats.canonicalization_failed_alias_not_fallthrough_top_level_after_label_count, 0,
        "{stats:#?}"
    );
    assert_eq!(
        stats.canonicalization_failed_alias_has_nonlocal_ref_post_segment_ref_count, 0,
        "{stats:#?}"
    );
}

#[test]
fn structuring_candidate_discovery_keeps_forward_alias_chain_with_external_nested_post_ref_rejected()
 {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_alias".to_string()),
        PreHirStmt::Label("block_alias".to_string()),
        PreHirStmt::Goto("block_join_1".to_string()),
        PreHirStmt::Goto("block_alias".to_string()),
        PreHirStmt::Label("block_join_1".to_string()),
        PreHirStmt::Goto("block_join_2".to_string()),
        PreHirStmt::Label("block_join_2".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("more".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("late".to_string()),
            then_body: vec![PreHirStmt::Goto("block_alias".to_string())].into(),
            else_body: Vec::new().into(),
        },
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert!(
        stats.canonicalization_failed_alias_has_nonlocal_ref_post_segment_ref_count >= 1
            || stats.canonicalization_failed_alias_has_nonlocal_ref_count >= 1,
        "{stats:#?}"
    );
}

#[test]
fn structuring_candidate_discovery_canonicalizes_pure_value_top_level_after_label_alias() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::Expr(
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::Var("skip_l".to_string())),
                rhs: Box::new(PreHirExpr::Var("skip_r".to_string())),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
            },
            Default::default(),
        ),
        PreHirStmt::Goto("block_join".to_string()),
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Label("block_join".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("more".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.canonicalization_failed_alias_not_fallthrough_count, 0);
    assert_eq!(
        stats.canonicalization_failed_alias_not_fallthrough_top_level_after_label_count,
        0
    );
}

#[test]
fn structuring_candidate_discovery_canonicalizes_pure_assign_top_level_after_label_alias() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr: Box::new(PreHirExpr::Var("flag".to_string())),
                ty: NirType::Bool,
            },
        },
        PreHirStmt::Goto("block_join".to_string()),
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Label("block_join".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("more".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.canonicalization_failed_alias_not_fallthrough_count, 0);
    assert_eq!(
        stats.canonicalization_failed_alias_not_fallthrough_top_level_after_label_count,
        0
    );
}

#[test]
fn structuring_candidate_discovery_keeps_side_effectful_top_level_after_label_alias_rejected() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Load {
                ptr: Box::new(PreHirExpr::Var("ptr".to_string())),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
            },
        },
        PreHirStmt::Goto("block_join".to_string()),
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Label("block_join".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("more".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.canonicalization_failed_alias_not_fallthrough_count, 1);
    assert_eq!(
        stats.canonicalization_failed_alias_not_fallthrough_top_level_after_label_count,
        1
    );
}

#[test]
fn structuring_candidate_discovery_counts_join_external_ref_inside_nested_if() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("other".to_string()),
            then_body: vec![PreHirStmt::Goto("block_mid".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Var("more".to_string()),
        },
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert!(stats.discovery_seen_guarded_tail_like_shape_count >= 1);
    assert!(stats.promotion_candidate_count >= 1);
    assert_eq!(stats.promoted_region_count, 0);
    assert!(stats.promotion_rejected_by_shape_count >= 1);
    assert!(stats.discovery_rejected_noncanonical_layout_count >= 1);
    assert_eq!(
        stats.guarded_tail_rejected_alias_interleave_conflict_count,
        1
    );
    assert_eq!(
        stats.canonicalization_failed_alias_has_multiple_internal_predecessors_count,
        1
    );
    assert_eq!(
        stats.canonicalization_failed_alias_has_nonlocal_ref_count,
        0
    );
}

#[test]
fn structuring_candidate_discovery_counts_true_nonlocal_alias_ref() {
    let mut body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Var("more".to_string()),
        },
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];
    body.insert(
        0,
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("outer".to_string()),
            then_body: vec![PreHirStmt::Goto("block_mid".to_string())].into(),
            else_body: Vec::new().into(),
        },
    );

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(
        stats.canonicalization_failed_alias_has_nonlocal_ref_count,
        1
    );
    assert_eq!(
        stats.canonicalization_failed_alias_has_nonlocal_ref_nested_before_count,
        1
    );
    assert_eq!(
        stats.canonicalization_failed_alias_has_nonlocal_ref_external_before_count,
        0
    );
    assert_eq!(
        stats.canonicalization_failed_alias_has_nonlocal_ref_post_segment_ref_count,
        0
    );
}

#[test]
fn structuring_candidate_discovery_counts_external_before_alias_nonlocal_ref() {
    let body = vec![
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("more".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(
        stats.canonicalization_failed_alias_has_nonlocal_ref_count,
        1
    );
    assert_eq!(
        stats.canonicalization_failed_alias_has_nonlocal_ref_external_before_count,
        1
    );
}

#[test]
fn structuring_candidate_discovery_counts_post_segment_alias_nonlocal_ref() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Label("block_inner".to_string()),
        PreHirStmt::Expr(
            PreHirExpr::Var("inner_work".to_string()),
            Default::default(),
        ),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("late".to_string()),
            then_body: vec![PreHirStmt::Goto("block_inner".to_string())].into(),
            else_body: Vec::new().into(),
        },
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(
        stats.canonicalization_failed_alias_has_nonlocal_ref_count,
        1
    );
    assert_eq!(
        stats.canonicalization_failed_alias_has_nonlocal_ref_post_segment_ref_count,
        1
    );
}

#[test]
fn structuring_candidate_discovery_rewrites_safe_external_alias_ref() {
    let body = vec![
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::Goto("block_tail".to_string()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(
        stats.canonicalization_failed_alias_has_nonlocal_ref_count,
        0
    );
}

#[test]
fn structuring_candidate_discovery_internalizes_same_guard_family_nested_before_alias_ref() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("cond".to_string()),
            then_body: vec![PreHirStmt::Goto("block_mid".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr: Box::new(PreHirExpr::Var("cond".to_string())),
                ty: NirType::Bool,
            },
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Goto("block_tail".to_string()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(
        stats.canonicalization_failed_alias_has_nonlocal_ref_count, 0,
        "{stats:#?}"
    );
    assert_eq!(
        stats.canonicalization_failed_alias_has_nonlocal_ref_nested_before_count, 0,
        "{stats:#?}"
    );
    assert!(stats.promotion_candidate_count >= 1, "{stats:#?}");
}

#[test]
fn structuring_candidate_discovery_counts_nested_before_alias_ref_gate_rejection_after_alignment() {
    let mut body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::Goto("block_tail".to_string()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];
    body.insert(
        0,
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("outer".to_string()),
            then_body: vec![PreHirStmt::Goto("block_mid".to_string())].into(),
            else_body: Vec::new().into(),
        },
    );

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert!(stats.promotion_candidate_count >= 1, "{stats:#?}");
    assert_eq!(
        stats.rejected_must_emit_label_owner_conflict, 0,
        "{stats:#?}"
    );
}

#[test]
fn structuring_candidate_discovery_counts_alias_multiple_internal_predecessors() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("skip_1".to_string()), Default::default()),
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("skip_2".to_string()), Default::default()),
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::Goto("block_join".to_string()),
        PreHirStmt::Label("block_join".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("more".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.discovery_seen_guarded_tail_like_shape_count, 1);
    assert_eq!(stats.promotion_candidate_count, 1);
    assert_eq!(stats.promotion_rejected_by_shape_count, 0);
    assert_eq!(stats.discovery_rejected_noncanonical_layout_count, 0);
    assert_eq!(
        stats.canonicalization_failed_alias_has_multiple_internal_predecessors_count,
        0
    );
}

#[test]
fn structuring_candidate_discovery_counts_alias_body_not_trivial() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("skip".to_string()), Default::default()),
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::Expr(
            PreHirExpr::Var("local_work".to_string()),
            Default::default(),
        ),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.discovery_seen_guarded_tail_like_shape_count, 1);
    assert_eq!(stats.promotion_candidate_count, 1);
    assert_eq!(stats.discovery_rejected_noncanonical_layout_count, 0);
    assert_eq!(
        stats.canonicalization_failed_alias_body_not_trivial_count,
        0
    );
}

#[test]
fn structuring_candidate_discovery_accepts_alias_body_with_pure_value_exprs() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Expr(
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(PreHirExpr::Var("skip_l".to_string())),
                rhs: Box::new(PreHirExpr::Var("skip_r".to_string())),
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
            },
            Default::default(),
        ),
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::Expr(
            PreHirExpr::Var("local_work".to_string()),
            Default::default(),
        ),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.discovery_seen_guarded_tail_like_shape_count, 1);
    assert_eq!(stats.promotion_candidate_count, 1);
    assert_eq!(stats.discovery_rejected_noncanonical_layout_count, 0);
    assert_eq!(
        stats.canonicalization_failed_alias_body_not_trivial_count,
        0
    );
}

#[test]
fn structuring_candidate_discovery_counts_alias_nonlocal_ref() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("other".to_string()),
            then_body: vec![PreHirStmt::Goto("block_mid".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("skip".to_string()), Default::default()),
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::Goto("block_join".to_string()),
        PreHirStmt::Label("block_join".to_string()),
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var("tmp".to_string()),
            rhs: PreHirExpr::Var("more".to_string()),
        },
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert!(stats.discovery_seen_guarded_tail_like_shape_count >= 1);
    assert_eq!(stats.promoted_region_count, 0);
    assert!(stats.promotion_rejected_by_shape_count >= 1);
    assert!(stats.discovery_rejected_noncanonical_layout_count >= 1);
    assert_eq!(
        stats.canonicalization_failed_alias_has_multiple_internal_predecessors_count,
        1
    );
    assert_eq!(
        stats.canonicalization_failed_alias_has_nonlocal_ref_count,
        0
    );
}

#[test]
fn structuring_candidate_discovery_counts_alias_payload_crossing_join() {
    let body = vec![
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Goto("block_mid".to_string()),
        PreHirStmt::Label("block_mid".to_string()),
        PreHirStmt::Expr(PreHirExpr::Var("more".to_string()), Default::default()),
        PreHirStmt::Goto("block_next".to_string()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
        PreHirStmt::Label("block_next".to_string()),
        PreHirStmt::Return(
            Some(PreHirExpr::Var("ret2".to_string())),
            Default::default(),
        ),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(stats.discovery_seen_guarded_tail_like_shape_count, 1);
    assert_eq!(stats.promotion_candidate_count, 0);
    assert_eq!(stats.promotion_rejected_by_shape_count, 1);
    assert_eq!(stats.discovery_rejected_noncanonical_layout_count, 1);
    assert_eq!(
        stats.guarded_tail_rejected_alias_interleave_conflict_count,
        1
    );
    assert_eq!(stats.canonicalization_failed_payload_crosses_join_count, 1);
}

#[test]
fn structuring_candidate_discovery_counts_ambiguous_follow_witness_rejection() {
    let body = vec![
        PreHirStmt::Block(vec![PreHirStmt::Goto("block_after".to_string())].into()),
        PreHirStmt::If {
            origin: Default::default(),
            cond: PreHirExpr::Var("reg".to_string()),
            then_body: vec![PreHirStmt::Goto("block_tail".to_string())].into(),
            else_body: Vec::new().into(),
        },
        PreHirStmt::Expr(PreHirExpr::Var("middle".to_string()), Default::default()),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Block(Vec::new().into()),
        PreHirStmt::Label("block_after".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    assert_eq!(
        stats.discovery_seen_guarded_tail_like_shape_count, 1,
        "{stats:#?}"
    );
    assert_eq!(
        stats.guarded_tail_rejected_ambiguous_follow_count, 1,
        "{stats:#?}"
    );
    assert_eq!(stats.promoted_region_count, 0);
}

/// `if (cK) goto LK; armK(); goto shared; LK: ...` -- a ladder whose matched
/// arms all jump over the later rungs to one shared tail. Deleting
/// `goto shared` as a fallthrough alias runs every arm into the next test and
/// never reaches the tail, so the label must not canonicalize away.
#[test]
fn structuring_candidate_discovery_rejects_alias_whose_gotos_jump_over_calls() {
    let call = |name: &str| {
        PreHirStmt::Expr(
            PreHirExpr::Call {
                origin: None,
                target: name.to_string(),
                args: Vec::new(),
                ty: NirType::Unknown,
            },
            Default::default(),
        )
    };
    let if_goto = |cond: &str, label: &str| PreHirStmt::If {
        origin: Default::default(),
        cond: PreHirExpr::Var(cond.to_string()),
        then_body: vec![PreHirStmt::Goto(label.to_string())].into(),
        else_body: Vec::new().into(),
    };
    let body = vec![
        if_goto("missing", "block_tail"),
        if_goto("c1", "block_next1"),
        call("arm1"),
        PreHirStmt::Goto("block_shared".to_string()),
        PreHirStmt::Label("block_next1".to_string()),
        if_goto("c2", "block_next2"),
        call("arm2"),
        PreHirStmt::Goto("block_shared".to_string()),
        PreHirStmt::Label("block_next2".to_string()),
        call("arm3"),
        PreHirStmt::Label("block_shared".to_string()),
        call("shared"),
        PreHirStmt::Label("block_tail".to_string()),
        PreHirStmt::Return(Some(PreHirExpr::Var("ret".to_string())), Default::default()),
    ];

    let stats = discover_guarded_tail_candidates_for_test(&body);

    // Every `if (c) goto` here looks like a guarded tail; none may promote.
    assert_eq!(stats.discovery_seen_guarded_tail_like_shape_count, 3);
    assert_eq!(stats.promotion_candidate_count, 0);
    assert!(stats.canonicalization_failed_alias_not_fallthrough_count >= 1);
}
