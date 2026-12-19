use super::*;

fn u64_ty() -> NirType {
    NirType::Int {
        bits: 64,
        signed: false,
    }
}

fn i32_ty() -> NirType {
    NirType::Int {
        bits: 32,
        signed: true,
    }
}

fn var(name: &str) -> PreHirExpr {
    PreHirExpr::Var(name.to_string())
}

fn konst(value: i64) -> PreHirExpr {
    PreHirExpr::Const(value, u64_ty())
}

fn bin(op: PreHirBinaryOp, lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: if matches!(op, PreHirBinaryOp::Eq | PreHirBinaryOp::Ne) {
            NirType::Bool
        } else {
            u64_ty()
        },
    }
}

fn assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var(name.to_string()),
        rhs,
    }
}

fn call_stmt(target: &str) -> PreHirStmt {
    PreHirStmt::Expr(
        PreHirExpr::Call {
            origin: None,
            target: target.to_string(),
            args: Vec::new(),
            ty: i32_ty(),
        },
        Default::default(),
    )
}

fn if_stmt(cond: PreHirExpr, then_body: Vec<PreHirStmt>, else_body: Vec<PreHirStmt>) -> PreHirStmt {
    PreHirStmt::If {
        origin: Default::default(),
        cond,
        then_body: then_body.into(),
        else_body: else_body.into(),
    }
}

fn function(body: Vec<PreHirStmt>) -> PreHirFunction {
    PreHirFunction {
        name: "test".to_string(),
        int_param_offsets: Vec::new(),
        return_type: i32_ty(),
        body,
        ..Default::default()
    }
}

/// `t = x | 1; t = t * t; t = t % 8;` -- an odd square mod 8, for any `x`.
fn odd_square_mod_8(x: PreHirExpr) -> Vec<PreHirStmt> {
    vec![
        assign("t", bin(PreHirBinaryOp::Or, x, konst(1))),
        assign("t", bin(PreHirBinaryOp::Mul, var("t"), var("t"))),
        assign("t", bin(PreHirBinaryOp::Mod, var("t"), konst(8))),
    ]
}

fn names_of_calls(stmts: &[PreHirStmt]) -> Vec<String> {
    stmts
        .iter()
        .filter_map(|stmt| match stmt {
            PreHirStmt::Expr(PreHirExpr::Call { target, .. }, _) => Some(target.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn guard_that_an_odd_square_is_not_one_mod_8_is_dropped_with_its_junk() {
    let mut body = odd_square_mod_8(var("unknown"));
    body.push(if_stmt(
        bin(PreHirBinaryOp::Ne, var("t"), konst(1)),
        vec![call_stmt("junk")],
        Vec::new(),
    ));
    body.push(call_stmt("real"));
    let mut func = function(body);

    assert!(apply_opaque_predicate_pass(&mut func));

    assert_eq!(names_of_calls(&func.body), vec!["real"]);
    assert!(
        !func
            .body
            .iter()
            .any(|stmt| matches!(stmt, PreHirStmt::If { .. }))
    );
}

#[test]
fn a_predicate_that_is_always_true_keeps_the_then_branch() {
    let mut body = odd_square_mod_8(var("unknown"));
    body.push(if_stmt(
        bin(PreHirBinaryOp::Eq, var("t"), konst(1)),
        vec![call_stmt("kept")],
        vec![call_stmt("dead")],
    ));
    let mut func = function(body);

    assert!(apply_opaque_predicate_pass(&mut func));
    assert_eq!(names_of_calls(&func.body), vec!["kept"]);
}

#[test]
fn an_even_square_is_not_decided() {
    // x * x for an unknown x is 0 or 1 mod 4, and says nothing mod 8.
    let mut func = function(vec![
        assign("t", bin(PreHirBinaryOp::Mul, var("x"), var("x"))),
        assign("t", bin(PreHirBinaryOp::Mod, var("t"), konst(8))),
        if_stmt(
            bin(PreHirBinaryOp::Ne, var("t"), konst(1)),
            vec![call_stmt("maybe")],
            Vec::new(),
        ),
    ]);

    assert!(!apply_opaque_predicate_pass(&mut func));
    assert!(matches!(func.body[2], PreHirStmt::If { .. }));
}

#[test]
fn two_different_odd_numbers_multiplied_are_not_one_mod_8() {
    // 3 * 5 = 15 = 7 mod 8: only an odd number times itself is 1 mod 8.
    let mut func = function(vec![
        assign("a", bin(PreHirBinaryOp::Or, var("x"), konst(1))),
        assign("b", bin(PreHirBinaryOp::Or, var("y"), konst(1))),
        assign("t", bin(PreHirBinaryOp::Mul, var("a"), var("b"))),
        assign("t", bin(PreHirBinaryOp::Mod, var("t"), konst(8))),
        if_stmt(
            bin(PreHirBinaryOp::Ne, var("t"), konst(1)),
            vec![call_stmt("maybe")],
            Vec::new(),
        ),
    ]);

    assert!(!apply_opaque_predicate_pass(&mut func));
}

#[test]
fn a_call_between_the_assignments_forgets_the_facts() {
    let mut body = odd_square_mod_8(var("unknown"));
    body.insert(1, call_stmt("clobbers_everything"));
    body.push(if_stmt(
        bin(PreHirBinaryOp::Ne, var("t"), konst(1)),
        vec![call_stmt("maybe")],
        Vec::new(),
    ));
    let mut func = function(body);

    assert!(!apply_opaque_predicate_pass(&mut func));
}

#[test]
fn a_dead_branch_that_defines_a_goto_target_is_kept() {
    let mut body = odd_square_mod_8(var("unknown"));
    body.push(if_stmt(
        bin(PreHirBinaryOp::Ne, var("t"), konst(1)),
        vec![PreHirStmt::Label("entered_by_goto".to_string())],
        Vec::new(),
    ));
    body.push(PreHirStmt::Goto("entered_by_goto".to_string()));
    let mut func = function(body);

    assert!(!apply_opaque_predicate_pass(&mut func));
}

#[test]
fn the_square_reads_the_value_from_before_the_reassignment() {
    // `t = t * t` reads `t` as it was. After `t = (x | 1) + 1` it is even, so
    // its square is 0 or 4 mod 8 and `!= 1` is true for every `x`: the guard
    // holds and its body stays, which the odd-square rule must not have
    // turned into "never".
    let mut func = function(vec![
        assign("t", bin(PreHirBinaryOp::Or, var("x"), konst(1))),
        assign("t", bin(PreHirBinaryOp::Add, var("t"), konst(1))),
        assign("t", bin(PreHirBinaryOp::Mul, var("t"), var("t"))),
        assign("t", bin(PreHirBinaryOp::Mod, var("t"), konst(8))),
        if_stmt(
            bin(PreHirBinaryOp::Ne, var("t"), konst(1)),
            vec![call_stmt("kept")],
            vec![call_stmt("dead")],
        ),
    ]);

    assert!(apply_opaque_predicate_pass(&mut func));
    assert_eq!(names_of_calls(&func.body), vec!["kept"]);
}
