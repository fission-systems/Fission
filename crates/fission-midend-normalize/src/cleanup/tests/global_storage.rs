//! A global is memory: a call or a store through a pointer can change it, and
//! assigning it changes what a load reads.
//!
//! Each body below has `g` known as file-scope storage.

use super::*;
use crate::pipeline::{with_globals, with_storage_context};

fn var(name: &str) -> PreHirExpr {
    PreHirExpr::Var(name.to_string())
}

fn constant(value: i64) -> PreHirExpr {
    PreHirExpr::Const(value, int(32))
}

fn load(pointer: &str) -> PreHirExpr {
    PreHirExpr::Load {
        ptr: Box::new(var(pointer)),
        ty: int(32),
    }
}

fn set(name: &str, rhs: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var(name.to_string()),
        rhs,
    }
}

/// `*p = 0`.
fn store() -> PreHirStmt {
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Deref {
            ptr: Box::new(var("p")),
            ty: int(32),
        },
        rhs: constant(0),
    }
}

fn call(target: &str, args: Vec<PreHirExpr>) -> PreHirStmt {
    let call = PreHirExpr::Call {
        origin: None,
        target: target.to_string(),
        args,
        ty: int(32),
    };
    PreHirStmt::Expr(call, Default::default())
}

fn ret(expr: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Return(Some(expr), Default::default())
}

fn guard(cond: PreHirExpr, body: Vec<PreHirStmt>) -> PreHirStmt {
    PreHirStmt::If {
        origin: Default::default(),
        cond,
        then_body: body.into(),
        else_body: Vec::new().into(),
    }
}

/// A function with the temporary `xVar0` and the body `body`.
fn function(body: Vec<PreHirStmt>) -> PreHirFunction {
    PreHirFunction {
        name: "f".to_string(),
        locals: vec![temp_binding("xVar0", 32)],
        body,
        ..Default::default()
    }
}

#[test]
fn a_copy_of_a_global_is_not_carried_past_a_store() {
    let mut func = function(vec![set("xVar0", var("g")), store(), ret(var("xVar0"))]);
    with_storage_context(true, || {
        crate::cleanup::propagate_copies_in_runs(&mut func);
    });
    assert_eq!(
        func.body.last(),
        Some(&ret(var("xVar0"))),
        "{:#?}",
        func.body
    );
}

#[test]
fn a_constant_stored_to_a_global_does_not_survive_a_store() {
    for write in [store(), call("h", Vec::new())] {
        let mut func = function(vec![set("g", constant(7)), write, ret(var("g"))]);
        with_storage_context(true, || {
            crate::global_opt::apply_sccp_pass(&mut func);
        });
        assert_eq!(func.body.last(), Some(&ret(var("g"))), "{:#?}", func.body);
    }
}

#[test]
fn a_tested_value_of_a_global_does_not_survive_a_store() {
    let cond = PreHirExpr::Binary {
        op: PreHirBinaryOp::Eq,
        lhs: Box::new(var("g")),
        rhs: Box::new(constant(7)),
        ty: NirType::Bool,
    };
    let mut func = function(vec![guard(cond, vec![store(), ret(var("g"))])]);
    with_storage_context(true, || {
        crate::global_opt::apply_conditional_const_pass(&mut func);
    });
    let PreHirStmt::If { then_body, .. } = &func.body[0] else {
        panic!("guard lost: {:#?}", func.body);
    };
    assert_eq!(then_body.last(), Some(&ret(var("g"))), "{:#?}", func.body);
}

/// `g = 1; h(); g = 2;`: `h` reads the 1.
#[test]
fn a_global_assignment_overwritten_after_a_call_is_kept() {
    let body = vec![
        set("g", constant(1)),
        call("h", Vec::new()),
        set("g", constant(2)),
    ];
    let mut func = function(body.clone());
    with_storage_context(true, || {
        crate::cleanup::eliminate_overwritten_assigns(&mut func);
    });
    assert_eq!(func.body, body);
}

/// `xVar0 = *p; g = 1; f(xVar0);`: `p` may be `&g`.
#[test]
fn a_load_is_not_inlined_past_an_assignment_to_a_global() {
    let mut stmts = vec![
        set("xVar0", load("p")),
        set("g", constant(1)),
        call("f", vec![var("xVar0")]),
    ];
    let kept = stmts.clone();
    with_storage_context(true, || {
        inline_single_use_temps(&mut stmts, &HashSet::default());
    });
    assert_eq!(stmts, kept);
}

/// `if (*p) { g = 0; if (*p) h(); }`: the second test reads `*p` again.
#[test]
fn a_load_is_tested_again_after_an_assignment_to_a_global() {
    let mut func = function(vec![guard(
        load("p"),
        vec![
            set("g", constant(0)),
            guard(load("p"), vec![call("h", Vec::new())]),
        ],
    )]);
    with_storage_context(true, || {
        crate::pipeline::cleanup_func_stmt_list(&mut func);
    });
    let PreHirStmt::If { then_body, .. } = &func.body[0] else {
        panic!("guard lost: {:#?}", func.body);
    };
    assert!(
        matches!(then_body.last(), Some(PreHirStmt::If { .. })),
        "{:#?}",
        func.body
    );
}

/// `xVar0 = *p; if (c) { g = 9; f(xVar0); }`: the arm's store runs first.
#[test]
fn a_load_is_not_inlined_into_an_arm_past_an_assignment_to_a_global() {
    let nested = PreHirStmt::Block(vec![set("g", constant(9))].into());
    for store in [set("g", constant(9)), nested] {
        let mut stmts = vec![
            set("xVar0", load("p")),
            guard(var("c"), vec![store, call("f", vec![var("xVar0")])]),
        ];
        let kept = stmts.clone();
        with_storage_context(true, || {
            inline_single_use_temps(&mut stmts, &HashSet::default());
        });
        assert_eq!(stmts, kept);
    }
}

/// `*(&buf) = 0`, a store into the frame.
fn frame_store() -> PreHirStmt {
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Deref {
            ptr: Box::new(PreHirExpr::AddressOfLocal("buf".to_string())),
            ty: int(32),
        },
        rhs: constant(0),
    }
}

/// The builder's spelling of a store to the global `name`.
fn store_to(name: &str, bits: u32) -> PreHirStmt {
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Deref {
            ptr: Box::new(PreHirExpr::AddressOfGlobal(name.to_string())),
            ty: int(bits),
        },
        rhs: constant(0),
    }
}

/// Neither a store into the frame nor one to another object writes `g`.
#[test]
fn a_copy_of_a_global_is_carried_past_a_store_that_cannot_write_it() {
    for write in [frame_store(), set("h", constant(1)), store_to("h", 32)] {
        let mut func = function(vec![set("xVar0", var("g")), write, ret(var("xVar0"))]);
        with_globals(&[(0x1000, "g", 4), (0x2000, "h", 4)], || {
            crate::cleanup::propagate_copies_in_runs(&mut func);
        });
        assert_eq!(func.body.last(), Some(&ret(var("g"))), "{:#?}", func.body);
    }
}

/// `*(buf[0]) = 0` and `*(buf.p) = 0`: the pointer was loaded from the frame,
/// and what it points at need not be in it.
#[test]
fn a_store_through_a_pointer_loaded_from_the_frame_is_not_a_frame_store() {
    let buf = || Box::new(PreHirExpr::AddressOfLocal("buf".to_string()));
    let pointer = NirType::Ptr(Box::new(int(32)));
    for loaded in [
        PreHirExpr::Index {
            base: buf(),
            index: Box::new(constant(0)),
            elem_ty: pointer.clone(),
        },
        PreHirExpr::FieldAccess {
            base: buf(),
            field_name: "p".to_string(),
            offset: 0,
            ty: pointer.clone(),
        },
    ] {
        let through = PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Deref {
                ptr: Box::new(loaded),
                ty: int(32),
            },
            rhs: constant(0),
        };
        let mut func = function(vec![set("xVar0", var("g")), through, ret(var("xVar0"))]);
        with_globals(&[(0x1000, "g", 4)], || {
            crate::cleanup::propagate_copies_in_runs(&mut func);
        });
        assert_eq!(
            func.body.last(),
            Some(&ret(var("xVar0"))),
            "{:#?}",
            func.body
        );
    }
}

/// The same for what was stored to a global.
#[test]
fn a_value_stored_to_a_global_is_read_back_past_a_frame_store_only() {
    let body = |write| vec![set("g", var("iVar1")), write, ret(var("g"))];
    for (write, read) in [(frame_store(), "iVar1"), (set("h", constant(1)), "g")] {
        let mut func = function(body(write));
        with_globals(&[(0x1000, "g", 8), (0x1004, "h", 4)], || {
            crate::cleanup::propagate_copies_in_runs(&mut func);
        });
        assert_eq!(func.body.last(), Some(&ret(var(read))), "{:#?}", func.body);
    }
}

/// `h` starts inside `g`.
#[test]
fn a_copy_of_a_global_is_not_carried_past_a_store_that_overlaps_it() {
    for write in [set("h", constant(1)), store_to("h", 32)] {
        let mut func = function(vec![set("xVar0", var("g")), write, ret(var("xVar0"))]);
        with_globals(&[(0x1000, "g", 8), (0x1004, "h", 4)], || {
            crate::cleanup::propagate_copies_in_runs(&mut func);
        });
        assert_eq!(
            func.body.last(),
            Some(&ret(var("xVar0"))),
            "{:#?}",
            func.body
        );
    }
}

/// A store wider than its object runs into the next one.
#[test]
fn a_copy_of_a_global_is_not_carried_past_a_store_that_leaves_its_object() {
    let mut func = function(vec![
        set("xVar0", var("g")),
        store_to("h", 64),
        ret(var("xVar0")),
    ]);
    with_globals(&[(0x2004, "g", 4), (0x2000, "h", 4)], || {
        crate::cleanup::propagate_copies_in_runs(&mut func);
    });
    assert_eq!(
        func.body.last(),
        Some(&ret(var("xVar0"))),
        "{:#?}",
        func.body
    );
}
