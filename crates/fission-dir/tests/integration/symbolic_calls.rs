//! Calls to functions the symbolic tier does not model
//! (`lower_sym::SymbolicCall`): a call's value is shared between the sides
//! only once both are proved to make the same calls, in the same order, with
//! the same arguments, and memory read after a call is memory as the call
//! left it.
//!
//! Each property is shown with the near miss that must not pass: another
//! argument, another callee, the calls reordered or dropped, a read moved
//! across a call, a call made only under a condition.

use fission_dir::lower_sym;
use fission_dir::product::{AssumptionKind, UnresolvedEffectKind};
use fission_dir::symbolic::{
    SymbolicEquivalenceReport, SymbolicOutcome, SymbolicVerificationOptions,
    check_symbolic_equivalence_with_options,
};
use fission_midend_core::ir::{
    HirBinaryOp, HirExpr, HirFunction, HirLValue, HirStmt, NirBinding, NirBindingOrigin, NirType,
};
use fission_midend_prehir::{
    PreHirBinaryOp, PreHirBinding, PreHirExpr, PreHirFunction, PreHirLValue, PreHirStmt,
};
use fission_solver::ast::SymExpr;
use std::rc::Rc;

fn i32_ty() -> NirType {
    NirType::Int {
        bits: 32,
        signed: true,
    }
}

fn i64_ty() -> NirType {
    NirType::Int {
        bits: 64,
        signed: true,
    }
}

fn ptr_ty() -> NirType {
    NirType::Ptr(Box::new(i64_ty()))
}

fn pre_bind(name: &str, ty: NirType, slot: Option<usize>) -> PreHirBinding {
    PreHirBinding {
        name: name.to_string(),
        ty,
        surface_type_name: None,
        origin: slot.map(NirBindingOrigin::ParamIndex),
        initializer: None,
    }
}

fn hir_bind(name: &str, ty: NirType, slot: Option<usize>) -> NirBinding {
    NirBinding {
        name: name.to_string(),
        ty,
        surface_type_name: None,
        origin: slot.map(NirBindingOrigin::ParamIndex),
        initializer: None,
    }
}

fn pv(name: &str) -> PreHirExpr {
    PreHirExpr::Var(name.to_string())
}

fn hv(name: &str) -> HirExpr {
    HirExpr::Var(name.to_string())
}

fn pconst(v: i64) -> PreHirExpr {
    PreHirExpr::Const(v, i64_ty())
}

fn hconst(v: i64) -> HirExpr {
    HirExpr::Const(v, i64_ty())
}

fn padd(lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: i64_ty(),
    }
}

fn hbin(op: HirBinaryOp, lhs: HirExpr, rhs: HirExpr, ty: NirType) -> HirExpr {
    HirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty,
    }
}

fn hadd(lhs: HirExpr, rhs: HirExpr) -> HirExpr {
    hbin(HirBinaryOp::Add, lhs, rhs, i64_ty())
}

fn pcall(target: &str, args: Vec<PreHirExpr>, ty: NirType) -> PreHirExpr {
    PreHirExpr::Call {
        origin: None,
        target: target.to_string(),
        args,
        ty,
    }
}

fn hcall(target: &str, args: Vec<HirExpr>, ty: NirType) -> HirExpr {
    HirExpr::Call {
        origin: None,
        target: target.to_string(),
        args,
        ty,
    }
}

fn pload(ptr: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Load {
        ptr: Box::new(ptr),
        ty: i64_ty(),
    }
}

fn hload(ptr: HirExpr) -> HirExpr {
    HirExpr::Load {
        ptr: Box::new(ptr),
        ty: i64_ty(),
    }
}

fn pset(name: &str, rhs: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        lhs: PreHirLValue::Var(name.to_string()),
        rhs,
        origin: Default::default(),
    }
}

fn hset(name: &str, rhs: HirExpr) -> HirStmt {
    HirStmt::Assign {
        lhs: HirLValue::Var(name.to_string()),
        rhs,
        origin: Default::default(),
    }
}

fn pret(e: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Return(Some(e), Default::default())
}

fn hret(e: HirExpr) -> HirStmt {
    HirStmt::Return(Some(e), Default::default())
}

/// `f(a, b, p)`: two `i64`s and an `i64*`, returning `i64`; `locals` are
/// `i64`s.
fn pre_fn(locals: &[&str], body: Vec<PreHirStmt>) -> PreHirFunction {
    PreHirFunction {
        return_type: i64_ty(),
        params: vec![
            pre_bind("a", i64_ty(), Some(0)),
            pre_bind("b", i64_ty(), Some(1)),
            pre_bind("p", ptr_ty(), Some(2)),
        ],
        locals: locals.iter().map(|l| pre_bind(l, i64_ty(), None)).collect(),
        body,
        ..Default::default()
    }
}

fn hir_fn(locals: &[&str], body: Vec<HirStmt>) -> HirFunction {
    HirFunction {
        return_type: i64_ty(),
        params: vec![
            hir_bind("a", i64_ty(), Some(0)),
            hir_bind("b", i64_ty(), Some(1)),
            hir_bind("p", ptr_ty(), Some(2)),
        ],
        locals: locals.iter().map(|l| hir_bind(l, i64_ty(), None)).collect(),
        body,
        ..Default::default()
    }
}

fn check(pre: &PreHirFunction, hir: &HirFunction) -> SymbolicEquivalenceReport {
    check_symbolic_equivalence_with_options(
        pre,
        hir,
        SymbolicVerificationOptions {
            pointer_bits: Some(64),
            ..SymbolicVerificationOptions::default()
        },
    )
}

fn assert_proved(report: &SymbolicEquivalenceReport) {
    assert_eq!(report.outcome, SymbolicOutcome::Equivalent, "{report:#?}");
    assert!(
        report
            .evidence
            .assumptions
            .iter()
            .any(|a| a.kind == AssumptionKind::ExternalCall),
        "a proof over calls names its call assumption"
    );
}

/// Inconclusive because the two sides' calls may differ.
fn assert_calls_differ(report: &SymbolicEquivalenceReport) {
    assert!(
        matches!(report.outcome, SymbolicOutcome::Inconclusive { .. }),
        "{:?}",
        report.outcome
    );
    assert!(
        report
            .evidence
            .unresolved_effects
            .iter()
            .any(|e| e.kind == UnresolvedEffectKind::ExternalCall),
        "{:?}",
        report.evidence.unresolved_effects
    );
}

fn assert_refused(report: &SymbolicEquivalenceReport, what: &str) {
    assert!(
        matches!(report.outcome, SymbolicOutcome::Unsupported(_)),
        "{what}: {:?}",
        report.outcome
    );
}

/// `t = f(a); return t + 1;` -- PreHIR's shape for a call used once.
fn pre_call_then_add(arg: &str) -> PreHirFunction {
    pre_fn(
        &["t"],
        vec![
            pset("t", pcall("f", vec![pv(arg)], i64_ty())),
            pret(padd(pv("t"), pconst(1))),
        ],
    )
}

#[test]
fn a_call_inlined_into_its_use_is_proved() {
    let hir = hir_fn(
        &[],
        vec![hret(hadd(hcall("f", vec![hv("a")], i64_ty()), hconst(1)))],
    );
    assert_proved(&check(&pre_call_then_add("a"), &hir));
}

#[test]
fn another_argument_or_another_callee_is_not_the_same_call() {
    for hir_call in [
        hcall("f", vec![hv("b")], i64_ty()),
        hcall("g", vec![hv("a")], i64_ty()),
        hcall("f", vec![hv("a"), hv("b")], i64_ty()),
    ] {
        let hir = hir_fn(&[], vec![hret(hadd(hir_call, hconst(1)))]);
        assert_calls_differ(&check(&pre_call_then_add("a"), &hir));
    }
}

/// The argument is compared on the inputs where both paths run: `f(a)` and
/// `f(b)` are the same call when `a == b` is the only way there.
#[test]
fn arguments_equal_on_every_input_that_reaches_the_call_are_the_same() {
    let eq = |lhs: PreHirExpr, rhs: PreHirExpr| PreHirExpr::Binary {
        op: PreHirBinaryOp::Eq,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: NirType::Bool,
    };
    let guarded = |call: Vec<PreHirStmt>| {
        vec![
            PreHirStmt::If {
                cond: eq(pv("a"), pv("b")),
                then_body: Rc::new(call),
                else_body: Rc::new(Vec::new()),
                origin: Default::default(),
            },
            pret(pconst(0)),
        ]
    };
    let pre = pre_fn(
        &["t"],
        guarded(vec![
            pset("t", pcall("f", vec![pv("a")], i64_ty())),
            pret(pv("t")),
        ]),
    );
    let hir_guarded = |arg: &str| {
        hir_fn(
            &[],
            vec![
                HirStmt::If {
                    cond: hbin(HirBinaryOp::Eq, hv("a"), hv("b"), NirType::Bool),
                    then_body: vec![hret(hcall("f", vec![hv(arg)], i64_ty()))],
                    else_body: Vec::new(),
                    origin: Default::default(),
                },
                hret(hconst(0)),
            ],
        )
    };
    assert_proved(&check(&pre, &hir_guarded("b")));
    // Negative control: under `a != b`, `f(b)` is not `f(a)`.
    let pre_ne = pre_fn(
        &["t"],
        vec![
            PreHirStmt::If {
                cond: eq(pv("a"), pv("b")),
                then_body: Rc::new(vec![pret(pconst(0))]),
                else_body: Rc::new(Vec::new()),
                origin: Default::default(),
            },
            pset("t", pcall("f", vec![pv("a")], i64_ty())),
            pret(pv("t")),
        ],
    );
    let hir_ne = |arg: &str| {
        hir_fn(
            &[],
            vec![
                HirStmt::If {
                    cond: hbin(HirBinaryOp::Eq, hv("a"), hv("b"), NirType::Bool),
                    then_body: vec![hret(hconst(0))],
                    else_body: Vec::new(),
                    origin: Default::default(),
                },
                hret(hcall("f", vec![hv(arg)], i64_ty())),
            ],
        )
    };
    assert_proved(&check(&pre_ne, &hir_ne("a")));
    assert_calls_differ(&check(&pre_ne, &hir_ne("b")));
}

#[test]
fn calls_reordered_or_dropped_are_not_the_same_calls() {
    let pre = pre_fn(
        &["x", "y"],
        vec![
            pset("x", pcall("f", vec![pv("a")], i64_ty())),
            pset("y", pcall("g", vec![pv("b")], i64_ty())),
            pret(padd(pv("x"), pv("y"))),
        ],
    );
    let in_order = hir_fn(
        &["x", "y"],
        vec![
            hset("x", hcall("f", vec![hv("a")], i64_ty())),
            hset("y", hcall("g", vec![hv("b")], i64_ty())),
            hret(hadd(hv("x"), hv("y"))),
        ],
    );
    assert_proved(&check(&pre, &in_order));
    let swapped = hir_fn(
        &["x", "y"],
        vec![
            hset("y", hcall("g", vec![hv("b")], i64_ty())),
            hset("x", hcall("f", vec![hv("a")], i64_ty())),
            hret(hadd(hv("x"), hv("y"))),
        ],
    );
    assert_calls_differ(&check(&pre, &swapped));

    // A call made for its effect alone still has to be made.
    let pre = pre_fn(
        &[],
        vec![
            PreHirStmt::Expr(
                pcall("free", vec![pv("p")], NirType::Unknown),
                Default::default(),
            ),
            pret(pv("a")),
        ],
    );
    let kept = hir_fn(
        &[],
        vec![
            HirStmt::Expr(
                hcall("free", vec![hv("p")], NirType::Unknown),
                Default::default(),
            ),
            hret(hv("a")),
        ],
    );
    assert_proved(&check(&pre, &kept));
    let dropped = hir_fn(&[], vec![hret(hv("a"))]);
    assert_calls_differ(&check(&pre, &dropped));
}

/// `f(a)` and `f(a) + 1` differ for every value `f` returns, but nothing says
/// `f` returns anything at all on that input: not a confirmed divergence.
#[test]
fn a_difference_over_a_call_value_is_inconclusive_not_diverged() {
    let pre = pre_fn(
        &["t"],
        vec![
            pset("t", pcall("f", vec![pv("a")], i64_ty())),
            pret(pv("t")),
        ],
    );
    let hir = hir_fn(
        &[],
        vec![hret(hadd(hcall("f", vec![hv("a")], i64_ty()), hconst(1)))],
    );
    let report = check(&pre, &hir);
    match &report.outcome {
        SymbolicOutcome::Inconclusive { reason } => {
            assert!(reason.contains("callees"), "{reason}")
        }
        other => panic!("expected inconclusive, got {other:?}"),
    }
}

/// A read after a call reads memory the call may have written.
#[test]
fn a_read_moved_across_a_call_is_not_the_same_read() {
    let free_p = || {
        PreHirStmt::Expr(
            pcall("reset", vec![pv("p")], NirType::Unknown),
            Default::default(),
        )
    };
    let hfree_p = || {
        HirStmt::Expr(
            hcall("reset", vec![hv("p")], NirType::Unknown),
            Default::default(),
        )
    };
    let pre_after = pre_fn(&[], vec![free_p(), pret(pload(pv("p")))]);
    let hir_after = hir_fn(&[], vec![hfree_p(), hret(hload(hv("p")))]);
    let report = check(&pre_after, &hir_after);
    assert_proved(&report);
    assert!(
        report
            .evidence
            .assumptions
            .iter()
            .any(|a| a.kind == AssumptionKind::Memory)
    );

    // PreHIR reads before the call; HIR, after it.
    let pre_before = pre_fn(
        &["x"],
        vec![pset("x", pload(pv("p"))), free_p(), pret(pv("x"))],
    );
    let report = check(&pre_before, &hir_after);
    assert!(
        matches!(report.outcome, SymbolicOutcome::Inconclusive { .. }),
        "{:?}",
        report.outcome
    );
    assert!(
        report
            .evidence
            .unresolved_effects
            .iter()
            .any(|e| e.kind == UnresolvedEffectKind::MemoryAlias),
        "{:?}",
        report.evidence.unresolved_effects
    );
}

/// The same pair of calls on paths whose conditions are written the other
/// way round.
#[test]
fn calls_are_compared_path_by_path() {
    let neg = PreHirExpr::Binary {
        op: PreHirBinaryOp::SLt,
        lhs: Box::new(pv("a")),
        rhs: Box::new(pconst(0)),
        ty: NirType::Bool,
    };
    let pre = pre_fn(
        &[],
        vec![
            PreHirStmt::If {
                cond: neg,
                then_body: Rc::new(vec![pret(pcall("f", vec![pv("a")], i64_ty()))]),
                else_body: Rc::new(Vec::new()),
                origin: Default::default(),
            },
            pret(pcall("g", vec![pv("a")], i64_ty())),
        ],
    );
    let hir_with = |then_target: &str, else_target: &str| {
        hir_fn(
            &[],
            vec![
                HirStmt::If {
                    cond: hbin(HirBinaryOp::SGe, hv("a"), hconst(0), NirType::Bool),
                    then_body: vec![hret(hcall(then_target, vec![hv("a")], i64_ty()))],
                    else_body: Vec::new(),
                    origin: Default::default(),
                },
                hret(hcall(else_target, vec![hv("a")], i64_ty())),
            ],
        )
    };
    assert_proved(&check(&pre, &hir_with("g", "f")));
    assert_calls_differ(&check(&pre, &hir_with("f", "g")));
}

/// Each side takes the bits of its own declared type from one return value.
#[test]
fn each_side_takes_its_declared_width_of_the_return_value() {
    let pre = PreHirFunction {
        return_type: i32_ty(),
        params: vec![pre_bind("a", i64_ty(), Some(0))],
        body: vec![pret(PreHirExpr::Cast {
            ty: i32_ty(),
            expr: Box::new(pcall("f", vec![pv("a")], i64_ty())),
        })],
        ..Default::default()
    };
    let hir_with = |ret: NirType| HirFunction {
        return_type: ret.clone(),
        params: vec![hir_bind("a", i64_ty(), Some(0))],
        body: vec![hret(hcall("f", vec![hv("a")], ret))],
        ..Default::default()
    };
    assert_proved(&check(&pre, &hir_with(i32_ty())));
    // A 16-bit return is a different value, not a proof.
    let report = check(
        &pre,
        &hir_with(NirType::Int {
            bits: 16,
            signed: true,
        }),
    );
    assert_ne!(report.outcome, SymbolicOutcome::Equivalent);
}

/// An argument passed at another width is another call.
#[test]
fn an_argument_at_another_width_is_another_call() {
    let pre = pre_fn(&[], vec![pret(pcall("f", vec![pv("a")], i64_ty()))]);
    let narrowed = HirExpr::Cast {
        ty: i32_ty(),
        expr: Box::new(hv("a")),
    };
    let hir = hir_fn(&[], vec![hret(hcall("f", vec![narrowed], i64_ty()))]);
    assert_calls_differ(&check(&pre, &hir));
}

#[test]
fn a_call_whose_order_c_leaves_open_is_refused() {
    let pre = pre_fn(&[], vec![pret(pconst(0))]);
    let f = |arg: HirExpr| hcall("f", vec![arg], i64_ty());
    let cases = [
        (
            "under a ?: arm",
            HirExpr::Select {
                cond: Box::new(hbin(HirBinaryOp::Eq, hv("a"), hconst(0), NirType::Bool)),
                then_expr: Box::new(f(hv("a"))),
                else_expr: Box::new(hconst(0)),
                ty: i64_ty(),
            },
        ),
        (
            "right of &&",
            hbin(HirBinaryOp::LogicalAnd, hv("a"), f(hv("a")), NirType::Bool),
        ),
        (
            "two calls in one expression",
            hadd(f(hv("a")), hcall("g", vec![hv("b")], i64_ty())),
        ),
        ("a read before a call", hadd(hload(hv("p")), f(hv("a")))),
        ("a read after a call", hadd(f(hv("a")), hload(hv("p")))),
        (
            "a pseudo-call",
            hcall("__fission_branchind", vec![hv("a")], i64_ty()),
        ),
    ];
    for (what, expr) in cases {
        let ret = if matches!(
            expr,
            HirExpr::Binary {
                op: HirBinaryOp::LogicalAnd,
                ..
            }
        ) {
            HirExpr::Cast {
                ty: i64_ty(),
                expr: Box::new(expr),
            }
        } else {
            expr
        };
        assert_refused(&check(&pre, &hir_fn(&[], vec![hret(ret)])), what);
    }
}

/// Orders C does fix are kept: a read in a call's arguments runs before the
/// call, and an inner call before the outer one.
#[test]
fn reads_and_calls_inside_the_arguments_are_ordered() {
    let pre = pre_fn(
        &["x", "y"],
        vec![
            pset("x", pload(pv("p"))),
            pset("y", pcall("g", vec![pv("x")], i64_ty())),
            pret(pcall("f", vec![pv("y")], i64_ty())),
        ],
    );
    let hir = hir_fn(
        &[],
        vec![hret(hcall(
            "f",
            vec![hcall("g", vec![hload(hv("p"))], i64_ty())],
            i64_ty(),
        ))],
    );
    assert_proved(&check(&pre, &hir));
}

/// The closed-form entry point has no call sequence to check, so it keeps
/// refusing calls.
#[test]
fn the_closed_form_lowering_still_refuses_calls() {
    let pre = PreHirFunction {
        return_type: i64_ty(),
        params: vec![pre_bind("a", i64_ty(), Some(0))],
        body: vec![pret(pcall("f", vec![pv("a")], i64_ty()))],
        ..Default::default()
    };
    let vars = vec![SymExpr::new_var("a", 64)];
    let err = lower_sym::prehir::lower(&pre.body, &pre.params, &pre.locals, &vars)
        .expect_err("a call has no closed form");
    assert!(err.to_string().contains("closed-form"), "{err}");
}

/// A read after a call is not the same value as the read before it, even at
/// the same address and when both are made by PreHIR.
#[test]
fn memory_after_a_call_is_not_memory_before_it() {
    let reset = || {
        PreHirStmt::Expr(
            pcall("reset", vec![pv("p")], NirType::Unknown),
            Default::default(),
        )
    };
    let hreset = || {
        HirStmt::Expr(
            hcall("reset", vec![hv("p")], NirType::Unknown),
            Default::default(),
        )
    };
    let pre = pre_fn(
        &["x", "y"],
        vec![
            pset("x", pload(pv("p"))),
            reset(),
            pset("y", pload(pv("p"))),
            pret(padd(pv("x"), pv("y"))),
        ],
    );
    let hir_with = |ret: HirExpr| {
        hir_fn(
            &["x", "y"],
            vec![
                hset("x", hload(hv("p"))),
                hreset(),
                hset("y", hload(hv("p"))),
                hret(ret),
            ],
        )
    };
    assert_proved(&check(&pre, &hir_with(hadd(hv("y"), hv("x")))));
    // `x + x` assumes the call left `*p` alone.
    let report = check(&pre, &hir_with(hadd(hv("x"), hv("x"))));
    assert!(
        matches!(report.outcome, SymbolicOutcome::Inconclusive { .. }),
        "{:?}",
        report.outcome
    );
}

/// A call through a function pointer held in a local: the target string is
/// the same on both sides, but the pointer is not. `fp = a; return fp(b);`
/// and `fp = b; return fp(b);` call different functions whenever `a != b`.
#[test]
fn a_call_through_a_pointer_variable_is_refused_not_proved() {
    let pre = pre_fn(
        &["pcVar1"],
        vec![
            pset("pcVar1", pv("a")),
            pret(pcall("pcVar1", vec![pv("b")], i64_ty())),
        ],
    );
    let hir = hir_fn(
        &["pcVar1"],
        vec![
            hset("pcVar1", hv("b")),
            hret(hcall("pcVar1", vec![hv("b")], i64_ty())),
        ],
    );
    assert_refused(&check(&pre, &hir), "a pointer held in a local");

    // A parameter, and a rendered pointer expression, are pointers too.
    for (what, target) in [
        ("a parameter", "a"),
        ("a rendered expression", "((code *)a)"),
        ("a dereference", "(*p)"),
    ] {
        let pre = pre_fn(&[], vec![pret(pcall(target, vec![pv("b")], i64_ty()))]);
        let hir = hir_fn(&[], vec![hret(hcall(target, vec![hv("b")], i64_ty()))]);
        assert_refused(&check(&pre, &hir), what);
    }
}

/// Two calls with the same target and arguments are two calls, each with a
/// value of its own: a callee is not assumed pure. `x = f(a); y = f(a);
/// return x - y;` is not `f(a); f(a); return 0;`, as `f` may return a
/// different value each time (a counter, `rand`, a read of what the first
/// call wrote).
#[test]
fn the_same_call_twice_is_not_the_same_value_twice() {
    let psub = |lhs: PreHirExpr, rhs: PreHirExpr| PreHirExpr::Binary {
        op: PreHirBinaryOp::Sub,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: i64_ty(),
    };
    let pre = pre_fn(
        &["x", "y"],
        vec![
            pset("x", pcall("f", vec![pv("a")], i64_ty())),
            pset("y", pcall("f", vec![pv("a")], i64_ty())),
            pret(psub(pv("x"), pv("y"))),
        ],
    );
    let call = || HirStmt::Expr(hcall("f", vec![hv("a")], i64_ty()), Default::default());
    let hir = hir_fn(&[], vec![call(), call(), hret(hconst(0))]);
    let report = check(&pre, &hir);
    match &report.outcome {
        SymbolicOutcome::Inconclusive { reason } => {
            assert!(reason.contains("callees"), "{reason}")
        }
        other => panic!("expected inconclusive, got {other:?}"),
    }
}
