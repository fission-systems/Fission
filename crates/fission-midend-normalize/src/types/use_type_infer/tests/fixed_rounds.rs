//! A round that ends on the types it started from is not run again.

use super::super::use_driven_type_infer_rounds;
use super::{make_func, make_typed_binding};
use crate::prelude::*;
use std::rc::Rc;

fn uint(bits: u32) -> NirType {
    NirType::Int {
        bits,
        signed: false,
    }
}

fn sint(bits: u32) -> NirType {
    NirType::Int { bits, signed: true }
}

fn ptr(pointee: NirType) -> NirType {
    NirType::Ptr(Box::new(pointee))
}

fn var(name: &str) -> PreHirExpr {
    PreHirExpr::Var(name.to_owned())
}

fn assign(lhs: &str, rhs: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        lhs: PreHirLValue::Var(lhs.to_owned()),
        rhs,
        origin: Default::default(),
    }
}

fn store(pointer: &str, ty: NirType, rhs: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        lhs: PreHirLValue::Deref {
            ptr: Box::new(var(pointer)),
            ty,
        },
        rhs,
        origin: Default::default(),
    }
}

fn cast(ty: NirType, expr: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Cast {
        ty,
        expr: Box::new(expr),
    }
}

/// An allocation result that is saved, walked as a pointer and stored to an
/// out parameter while the register that returned it becomes the loop's
/// counter:
///
/// ```c
/// out = param_2;
/// acc = alloc(1, 328);
/// if (acc) {
///     saved = acc;
///     cursor = saved;
///     acc = 100;
///     do {
///         *(uint32_t *)cursor = (uint32_t)acc;
///         acc = acc + 100;
///         cursor = cursor + 4;
///     } while ((uint32_t)acc != 8300);
///     *(uint64_t *)out = saved;
///     return 82;
/// }
/// return -12;
/// ```
fn reused_allocation_register(cursor_ty: NirType) -> PreHirFunction {
    let fill = vec![
        store("cursor", uint(32), cast(uint(32), var("acc"))),
        assign(
            "acc",
            PreHirExpr::Binary {
                op: PreHirBinaryOp::Add,
                lhs: Box::new(var("acc")),
                rhs: Box::new(PreHirExpr::Const(100, sint(32))),
                ty: sint(32),
            },
        ),
        assign(
            "cursor",
            PreHirExpr::PtrOffset {
                base: Box::new(var("cursor")),
                offset: 4,
            },
        ),
    ];
    let allocated = vec![
        assign("saved", var("acc")),
        assign("cursor", var("saved")),
        assign("acc", PreHirExpr::Const(100, sint(32))),
        PreHirStmt::DoWhile {
            body: Rc::new(fill),
            cond: PreHirExpr::Binary {
                op: PreHirBinaryOp::Ne,
                lhs: Box::new(cast(uint(32), var("acc"))),
                rhs: Box::new(PreHirExpr::Const(8300, uint(32))),
                ty: NirType::Bool,
            },
            origin: Default::default(),
        },
        store("out", uint(64), var("saved")),
        PreHirStmt::Return(Some(PreHirExpr::Const(82, sint(32))), Default::default()),
    ];
    let body = vec![
        assign("out", var("param_2")),
        assign(
            "acc",
            PreHirExpr::Call {
                origin: None,
                target: "alloc".to_owned(),
                args: vec![
                    PreHirExpr::Const(1, uint(64)),
                    PreHirExpr::Const(328, uint(64)),
                ],
                ty: ptr(NirType::Unknown),
            },
        ),
        PreHirStmt::If {
            cond: var("acc"),
            then_body: Rc::new(allocated),
            else_body: Rc::new(vec![PreHirStmt::Return(
                Some(PreHirExpr::Const(-12, sint(32))),
                Default::default(),
            )]),
            origin: Default::default(),
        },
    ];
    let mut func = make_func(
        vec![
            make_typed_binding("acc", uint(64), NirBindingOrigin::TempPreserved),
            make_typed_binding("out", ptr(uint(64)), NirBindingOrigin::Temp),
            make_typed_binding("cursor", cursor_ty, NirBindingOrigin::Temp),
            make_typed_binding("saved", uint(64), NirBindingOrigin::Temp),
        ],
        vec![PreHirStmt::Block(Rc::new(body))],
        sint(32),
    );
    func.is_64bit = true;
    func.params.push(make_typed_binding(
        "param_2",
        ptr(uint(64)),
        NirBindingOrigin::ParamIndex(1),
    ));
    func
}

fn binding_type<'a>(func: &'a PreHirFunction, name: &str) -> &'a NirType {
    &func
        .params
        .iter()
        .chain(func.locals.iter())
        .find(|binding| binding.name == name)
        .expect("binding exists")
        .ty
}

#[test]
fn a_round_that_undoes_its_own_change_runs_once() {
    let mut func = reused_allocation_register(ptr(NirType::Unknown));
    let before = func.clone();

    let (changed, rounds) = use_driven_type_infer_rounds(&mut func);

    // The flow step types `acc` as the allocation's pointer and reports it;
    // `acc` is also the integer counter, so the scalar-only restore gives it
    // its integer type back before the round ends.
    assert!(changed);
    assert_eq!(func, before);
    assert_eq!(rounds, 1);
}

#[test]
fn a_fixed_round_after_a_changing_one_ends_the_loop() {
    let mut func = reused_allocation_register(NirType::Unknown);

    let (changed, rounds) = use_driven_type_infer_rounds(&mut func);

    // The first round makes `cursor` a pointer; the second only repeats the
    // `acc` round trip.
    assert!(changed);
    assert_eq!(binding_type(&func, "cursor"), &ptr(NirType::Unknown));
    assert_eq!(binding_type(&func, "acc"), &uint(64));
    assert_eq!(rounds, 2);
}

#[test]
fn rounds_that_keep_changing_types_all_run() {
    // `p s< 0` makes `p` signed in the first round, its copies `b` and `c`
    // take that type in the second, and the third finds nothing left.
    let body = vec![
        assign("b", var("p")),
        assign("c", var("b")),
        PreHirStmt::If {
            cond: PreHirExpr::Binary {
                op: PreHirBinaryOp::SLt,
                lhs: Box::new(var("p")),
                rhs: Box::new(PreHirExpr::Const(0, sint(32))),
                ty: NirType::Bool,
            },
            then_body: Rc::new(vec![PreHirStmt::Return(Some(var("c")), Default::default())]),
            else_body: Rc::new(Vec::new()),
            origin: Default::default(),
        },
    ];
    let mut func = make_func(
        vec![
            make_typed_binding("b", uint(32), NirBindingOrigin::Temp),
            make_typed_binding("c", uint(32), NirBindingOrigin::Temp),
        ],
        body,
        NirType::Unknown,
    );
    func.params.push(make_typed_binding(
        "p",
        uint(32),
        NirBindingOrigin::ParamIndex(0),
    ));

    let (changed, rounds) = use_driven_type_infer_rounds(&mut func);

    assert!(changed);
    for name in ["p", "b", "c"] {
        assert_eq!(binding_type(&func, name), &sint(32), "{name}");
    }
    assert_eq!(rounds, 3);
}

#[test]
fn the_readers_of_a_round_share_one_walk_for_address_contributors() {
    use crate::types::type_infer::CONTRIBUTOR_WALKS;

    // `param_2` is the only pointer parameter from the first round to the
    // last. Each round asks for its address contributors twice, to merge the
    // constraints and to restore `acc`, and the body is walked for them once.
    for (cursor_ty, expected_rounds) in [(ptr(NirType::Unknown), 1), (NirType::Unknown, 2)] {
        let mut func = reused_allocation_register(cursor_ty);
        let before = CONTRIBUTOR_WALKS.get();

        let (_, rounds) = use_driven_type_infer_rounds(&mut func);

        assert_eq!(rounds, expected_rounds);
        assert_eq!(CONTRIBUTOR_WALKS.get() - before, 1);
    }
}
