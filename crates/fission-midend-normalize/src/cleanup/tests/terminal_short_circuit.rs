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

/// `if (a) { nested } else { return 7 }` or its mirror, where the nested `if (b)`
/// also returns 7 on one arm, and the single `if` it must collapse to.
fn nested_polarity_case(
    nested_on_true: bool,
    shared_on_inner_true: bool,
) -> (PreHirStmt, PreHirStmt) {
    let (a, b) = (var("a"), var("b"));
    let common = terminal_return(7);
    let other = terminal_return(11);
    let (inner_then, inner_else) = if shared_on_inner_true {
        (common.clone(), other.clone())
    } else {
        (other.clone(), common.clone())
    };
    let nested = terminal_if(b.clone(), vec![inner_then], vec![inner_else]);
    // `&&` needs `b` to lead away from the shared return, `||` needs it to lead
    // there; otherwise the merged condition negates it.
    let rhs = if nested_on_true == shared_on_inner_true {
        not(b)
    } else {
        b
    };
    if nested_on_true {
        (
            terminal_if(a.clone(), vec![nested], vec![common.clone()]),
            terminal_if(
                logical(PreHirBinaryOp::LogicalAnd, a, rhs),
                vec![other],
                vec![common],
            ),
        )
    } else {
        (
            terminal_if(a.clone(), vec![common.clone()], vec![nested]),
            terminal_if(
                logical(PreHirBinaryOp::LogicalOr, a, rhs),
                vec![common],
                vec![other],
            ),
        )
    }
}

#[test]
fn terminal_short_circuit_nested_polarities() {
    for (nested_on_true, shared_on_inner_true) in
        [(false, false), (false, true), (true, false), (true, true)]
    {
        let (input, expected) = nested_polarity_case(nested_on_true, shared_on_inner_true);
        let mut body = vec![input];
        assert!(collapse_redundant_conditional_returns(&mut body));
        assert_eq!(body, vec![expected]);
        assert!(!collapse_redundant_conditional_returns(&mut body));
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

fn assert_not_collapsed(mut body: Vec<PreHirStmt>) {
    let before = body.clone();
    assert!(!collapse_redundant_conditional_returns(&mut body));
    assert_eq!(body, before);
}

fn assign_result() -> PreHirStmt {
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var("result".to_string()),
        rhs: PreHirExpr::Const(0, int(32)),
    }
}

fn predicate_call() -> PreHirExpr {
    PreHirExpr::Call {
        origin: None,
        target: "predicate".to_string(),
        args: vec![],
        ty: NirType::Bool,
    }
}

/// `if (a) return 7; else if (cond) { then_body } else return 11;`
fn nested_guard(cond: PreHirExpr, then_body: Vec<PreHirStmt>) -> Vec<PreHirStmt> {
    vec![terminal_if(
        var("a"),
        vec![terminal_return(7)],
        vec![terminal_if(cond, then_body, vec![terminal_return(11)])],
    )]
}

/// `if (a) first; if (b) second;`
fn adjacent_guards(first: PreHirStmt, second: PreHirStmt) -> Vec<PreHirStmt> {
    vec![
        terminal_if(var("a"), vec![first], vec![]),
        terminal_if(var("b"), vec![second], vec![]),
    ]
}

#[test]
fn terminal_short_circuit_rejects_effectful_nested_paths() {
    let common = terminal_return(7);
    let label = PreHirStmt::Label("entry".to_string());
    assert_not_collapsed(nested_guard(
        var("b"),
        vec![assign_result(), common.clone()],
    ));
    assert_not_collapsed(nested_guard(var("b"), vec![label, common.clone()]));
    assert_not_collapsed(nested_guard(predicate_call(), vec![common]));
}

#[test]
fn terminal_short_circuit_rejects_effectful_or_different_adjacent_returns() {
    let call_ret = PreHirStmt::Return(Some(predicate_call()), Default::default());
    let load = PreHirExpr::Load {
        ptr: Box::new(var("ptr")),
        ty: int(32),
    };
    let load_ret = PreHirStmt::Return(Some(load), Default::default());
    assert_not_collapsed(adjacent_guards(call_ret.clone(), call_ret));
    assert_not_collapsed(adjacent_guards(load_ret.clone(), load_ret));
    assert_not_collapsed(adjacent_guards(terminal_return(7), terminal_return(11)));
}

#[test]
fn terminal_short_circuit_rejects_guards_with_a_statement_between() {
    let mut body = adjacent_guards(terminal_return(7), terminal_return(7));
    body.insert(1, assign_result());
    assert_not_collapsed(body);
}
