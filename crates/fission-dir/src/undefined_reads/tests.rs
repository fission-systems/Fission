//! Which reads the undefined-read check reports, and which it must not.

use super::*;
use fission_midend_core::ir::{HirBinaryOp, HirSwitchCase, NirBinding, StmtOrigin};

const INT: NirType = NirType::Int {
    bits: 32,
    signed: true,
};

fn binding(name: &str, initializer: Option<HirExpr>) -> NirBinding {
    NirBinding {
        name: name.into(),
        ty: INT,
        surface_type_name: None,
        origin: None,
        initializer,
    }
}

fn var(name: &str) -> HirExpr {
    HirExpr::Var(name.into())
}

fn num(value: i64) -> HirExpr {
    HirExpr::Const(value, INT)
}

fn set(name: &str, rhs: HirExpr) -> HirStmt {
    HirStmt::Assign {
        lhs: HirLValue::Var(name.into()),
        rhs,
        origin: StmtOrigin::NONE,
    }
}

fn ret(expr: HirExpr) -> HirStmt {
    HirStmt::Return(Some(expr), StmtOrigin::at(0x40))
}

fn when(then_body: Vec<HirStmt>, else_body: Vec<HirStmt>) -> HirStmt {
    HirStmt::If {
        cond: var("p"),
        then_body,
        else_body,
        origin: StmtOrigin::NONE,
    }
}

fn plus_one(name: &str) -> HirExpr {
    HirExpr::Binary {
        op: HirBinaryOp::Add,
        lhs: Box::new(var(name)),
        rhs: Box::new(num(1)),
        ty: INT,
    }
}

/// A function of one parameter `p` with locals `x` and `y`.
fn func(body: Vec<HirStmt>) -> HirFunction {
    HirFunction {
        params: vec![binding("p", None)],
        locals: vec![binding("x", None), binding("y", None)],
        body,
        ..Default::default()
    }
}

fn found(func: &HirFunction) -> Vec<(String, UndefinedReach)> {
    undefined_reads(func)
        .expect("settles")
        .into_iter()
        .map(|read| (read.name, read.reach))
        .collect()
}

fn x(reach: UndefinedReach) -> Vec<(String, UndefinedReach)> {
    vec![("x".into(), reach)]
}

#[test]
fn a_read_nothing_defines_is_undefined_on_every_path_even_if_a_later_write_exists() {
    let f = func(vec![set("y", var("x")), set("x", num(1)), ret(var("y"))]);
    assert_eq!(found(&f), x(UndefinedReach::EveryPath));
}

#[test]
fn a_write_in_one_arm_leaves_the_read_after_the_join_undefined_on_some_paths() {
    let one_arm = func(vec![when(vec![set("x", num(1))], vec![]), ret(var("x"))]);
    assert_eq!(found(&one_arm), x(UndefinedReach::SomePaths));
    assert_eq!(undefined_reads(&one_arm).unwrap()[0].address, Some(0x40));

    let both = func(vec![
        when(vec![set("x", num(1))], vec![set("x", num(2))]),
        ret(var("x")),
    ]);
    assert_eq!(found(&both), []);

    let other_returns = func(vec![
        when(vec![set("x", num(1))], vec![ret(num(0))]),
        ret(var("x")),
    ]);
    assert_eq!(found(&other_returns), []);
}

#[test]
fn parameters_initializers_and_addressed_locals_are_not_undefined() {
    let mut f = func(vec![
        HirStmt::Expr(
            HirExpr::Call {
                origin: None,
                target: "init".into(),
                args: vec![HirExpr::AddressOfLocal("x".into())],
                ty: INT,
            },
            StmtOrigin::NONE,
        ),
        set("p", plus_one("p")),
        ret(var("x")),
    ]);
    assert_eq!(found(&f), []);
    f.body = vec![ret(var("x"))];
    f.locals[0].initializer = Some(var("p"));
    assert_eq!(found(&f), []);
    // An initializer reads too, before the locals after it have a value.
    f.locals[0].initializer = Some(var("y"));
    assert_eq!(found(&f), vec![("y".into(), UndefinedReach::EveryPath)]);
}

#[test]
fn a_loop_carried_read_misses_its_definition_only_on_the_first_iteration() {
    let body = vec![set("y", var("x")), set("x", num(1))];
    let looping = |cond: HirExpr, tail: HirStmt| {
        func(vec![
            HirStmt::While {
                cond,
                body: body.clone(),
                origin: StmtOrigin::NONE,
            },
            tail,
        ])
    };
    assert_eq!(
        found(&looping(var("p"), ret(num(0)))),
        x(UndefinedReach::SomePaths)
    );
    // The loop may run zero times, so `y` is not defined after it ...
    assert_eq!(found(&looping(var("p"), ret(var("y")))).len(), 2);
    // ... but nothing follows `while (1)` without a `break`.
    assert_eq!(found(&looping(num(1), ret(var("y")))).len(), 1);
}

#[test]
fn a_do_while_defines_what_its_first_iteration_defines() {
    let f = func(vec![
        HirStmt::DoWhile {
            body: vec![
                when(vec![HirStmt::Continue], vec![]),
                set("y", num(1)),
                set("x", num(2)),
            ],
            cond: var("x"),
            origin: StmtOrigin::NONE,
        },
        ret(var("y")),
    ]);
    // `continue` reaches the condition past both writes.
    assert_eq!(found(&f).len(), 2);
    let straight = func(vec![
        HirStmt::DoWhile {
            body: vec![set("x", num(2))],
            cond: var("x"),
            origin: StmtOrigin::NONE,
        },
        ret(var("x")),
    ]);
    assert_eq!(found(&straight), []);
}

#[test]
fn a_backward_goto_carries_its_definitions_to_the_label() {
    let f = func(vec![
        HirStmt::Goto("test".into()),
        HirStmt::Label("use".into()),
        ret(var("x")),
        HirStmt::Label("test".into()),
        set("x", num(1)),
        HirStmt::Goto("use".into()),
    ]);
    assert_eq!(found(&f), []);
}

#[test]
fn a_switch_arm_ends_at_the_switch_and_an_empty_default_is_a_path() {
    let case = |value, body| HirSwitchCase {
        values: vec![value],
        body,
    };
    let switch = |default| {
        func(vec![
            HirStmt::Switch {
                expr: var("p"),
                cases: vec![
                    case(0, vec![set("x", num(1))]),
                    case(1, vec![set("x", num(2))]),
                ],
                default,
                origin: StmtOrigin::NONE,
            },
            ret(var("x")),
        ])
    };
    assert_eq!(found(&switch(vec![])), x(UndefinedReach::SomePaths));
    assert_eq!(found(&switch(vec![ret(num(0))])), []);
}

#[test]
fn unreachable_code_reads_nothing() {
    let f = func(vec![ret(num(0)), ret(var("x"))]);
    assert_eq!(found(&f), []);
}
