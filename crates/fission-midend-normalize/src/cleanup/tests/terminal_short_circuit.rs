use super::*;

fn terminal_return(value: i64) -> PreHirStmt {
    PreHirStmt::Return(Some(PreHirExpr::Const(value, int(32))), Default::default())
}

fn terminal_if(
    cond: PreHirExpr,
    then_body: Vec<PreHirStmt>,
    else_body: Vec<PreHirStmt>,
) -> PreHirStmt {
    PreHirStmt::If {
        origin: Default::default(),
        cond,
        then_body: then_body.into(),
        else_body: else_body.into(),
    }
}

fn var(name: &str) -> PreHirExpr {
    PreHirExpr::Var(name.to_string())
}

fn not(expr: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Unary {
        op: PreHirUnaryOp::Not,
        expr: Box::new(expr),
        ty: NirType::Bool,
    }
}

fn logical(op: PreHirBinaryOp, lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: NirType::Bool,
    }
}

#[test]
fn terminal_short_circuit_nested_polarities() {
    let a = var("a");
    let b = var("b");
    let common = terminal_return(7);
    let other = terminal_return(11);
    for nested_on_true in [false, true] {
        for shared_on_inner_true in [false, true] {
            let (inner_then, inner_else) = if shared_on_inner_true {
                (common.clone(), other.clone())
            } else {
                (other.clone(), common.clone())
            };
            let nested = terminal_if(b.clone(), vec![inner_then], vec![inner_else]);
            let (outer_then, outer_else) = if nested_on_true {
                (vec![nested], vec![common.clone()])
            } else {
                (vec![common.clone()], vec![nested])
            };
            let mut body = vec![terminal_if(a.clone(), outer_then, outer_else)];
            let (op, rhs, then_ret, else_ret) = if nested_on_true {
                (
                    PreHirBinaryOp::LogicalAnd,
                    if shared_on_inner_true {
                        not(b.clone())
                    } else {
                        b.clone()
                    },
                    other.clone(),
                    common.clone(),
                )
            } else {
                (
                    PreHirBinaryOp::LogicalOr,
                    if shared_on_inner_true {
                        b.clone()
                    } else {
                        not(b.clone())
                    },
                    common.clone(),
                    other.clone(),
                )
            };
            let expected = vec![terminal_if(
                logical(op, a.clone(), rhs),
                vec![then_ret],
                vec![else_ret],
            )];
            assert!(collapse_redundant_conditional_returns(&mut body));
            assert_eq!(body, expected);
            assert!(!collapse_redundant_conditional_returns(&mut body));
        }
    }
}

#[test]
fn terminal_short_circuit_adjacent_guards_preserve_fallthrough() {
    let a = var("a");
    let b = var("b");
    let common = PreHirStmt::Return(Some(var("result")), Default::default());
    let other = terminal_return(0);
    let mut body = vec![
        terminal_if(a.clone(), vec![common.clone()], vec![]),
        terminal_if(b.clone(), vec![common.clone()], vec![]),
        other.clone(),
    ];
    assert!(collapse_redundant_conditional_returns(&mut body));
    assert_eq!(
        body,
        vec![
            terminal_if(
                logical(PreHirBinaryOp::LogicalOr, a, b),
                vec![common],
                vec![],
            ),
            other,
        ]
    );
}

#[test]
fn terminal_short_circuit_keeps_guarded_load_lazy() {
    let null = not(var("ptr"));
    let load = PreHirExpr::Load {
        ptr: Box::new(var("ptr")),
        ty: int(32),
    };
    let invalid = terminal_return(-1);
    let valid = terminal_return(1);
    let mut body = vec![terminal_if(
        null.clone(),
        vec![invalid.clone()],
        vec![terminal_if(
            load.clone(),
            vec![invalid.clone()],
            vec![valid.clone()],
        )],
    )];
    assert!(collapse_redundant_conditional_returns(&mut body));
    assert_eq!(
        body,
        vec![terminal_if(
            logical(PreHirBinaryOp::LogicalOr, null, load),
            vec![invalid],
            vec![valid],
        )]
    );
}

#[test]
fn terminal_short_circuit_merges_void_guards() {
    let ret = PreHirStmt::Return(None, Default::default());
    let mut body = vec![
        terminal_if(var("a"), vec![ret.clone()], vec![]),
        terminal_if(var("b"), vec![ret.clone()], vec![]),
    ];
    assert!(collapse_redundant_conditional_returns(&mut body));
    assert_eq!(
        body,
        vec![terminal_if(
            logical(PreHirBinaryOp::LogicalOr, var("a"), var("b")),
            vec![ret],
            vec![],
        )]
    );
}

#[test]
fn terminal_short_circuit_rejects_non_identical_or_effectful_paths() {
    let common = terminal_return(7);
    let other = terminal_return(11);
    let assign = PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var("result".to_string()),
        rhs: PreHirExpr::Const(0, int(32)),
    };
    let call = PreHirExpr::Call {
        origin: None,
        target: "predicate".to_string(),
        args: vec![],
        ty: NirType::Bool,
    };
    let call_ret = PreHirStmt::Return(Some(call.clone()), Default::default());
    let load_ret = PreHirStmt::Return(
        Some(PreHirExpr::Load {
            ptr: Box::new(var("ptr")),
            ty: int(32),
        }),
        Default::default(),
    );
    let cases = [
        vec![terminal_if(
            var("a"),
            vec![common.clone()],
            vec![terminal_if(
                var("b"),
                vec![assign.clone(), common.clone()],
                vec![other.clone()],
            )],
        )],
        vec![terminal_if(
            var("a"),
            vec![common.clone()],
            vec![terminal_if(
                var("b"),
                vec![PreHirStmt::Label("entry".to_string()), common.clone()],
                vec![other.clone()],
            )],
        )],
        vec![terminal_if(
            var("a"),
            vec![common.clone()],
            vec![terminal_if(call, vec![common.clone()], vec![other.clone()])],
        )],
        vec![
            terminal_if(var("a"), vec![call_ret.clone()], vec![]),
            terminal_if(var("b"), vec![call_ret], vec![]),
        ],
        vec![
            terminal_if(var("a"), vec![load_ret.clone()], vec![]),
            terminal_if(var("b"), vec![load_ret], vec![]),
        ],
        vec![
            terminal_if(var("a"), vec![common.clone()], vec![]),
            assign,
            terminal_if(var("b"), vec![common.clone()], vec![]),
        ],
        vec![
            terminal_if(var("a"), vec![common], vec![]),
            terminal_if(var("b"), vec![other], vec![]),
        ],
    ];
    for mut body in cases {
        let before = body.clone();
        assert!(!collapse_redundant_conditional_returns(&mut body));
        assert_eq!(body, before);
    }
}
