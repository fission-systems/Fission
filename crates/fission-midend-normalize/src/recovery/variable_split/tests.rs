use super::*;
use std::rc::Rc;

fn u64_ty() -> NirType {
    NirType::Int {
        bits: 64,
        signed: false,
    }
}

fn binding(name: &str, origin: NirBindingOrigin) -> PreHirBinding {
    PreHirBinding {
        name: name.to_string(),
        ty: u64_ty(),
        surface_type_name: None,
        origin: Some(origin),
        initializer: None,
    }
}

fn var(name: &str) -> PreHirExpr {
    PreHirExpr::Var(name.to_string())
}

fn konst(value: i64) -> PreHirExpr {
    PreHirExpr::Const(value, u64_ty())
}

fn call(target: &str, args: Vec<PreHirExpr>) -> PreHirExpr {
    PreHirExpr::Call {
        origin: None,
        target: target.to_string(),
        args,
        ty: u64_ty(),
    }
}

fn add(lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Binary {
        op: PreHirBinaryOp::Add,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: u64_ty(),
    }
}

fn set(name: &str, rhs: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        lhs: PreHirLValue::Var(name.to_string()),
        rhs,
        origin: Default::default(),
    }
}

fn eval(expr: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Expr(expr, Default::default())
}

fn ret(expr: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Return(Some(expr), Default::default())
}

fn function(locals: Vec<PreHirBinding>, body: Vec<PreHirStmt>) -> PreHirFunction {
    PreHirFunction {
        name: "f".to_string(),
        params: vec![binding("param_1", NirBindingOrigin::ParamIndex(0))],
        locals,
        body,
        ..Default::default()
    }
}

/// The register model's names, as the orchestrator passes them.
fn is_register(name: &str) -> bool {
    matches!(name, "rax" | "rcx" | "x0" | "eax" | "rbx" | "x19")
}

/// The calling convention's callee-saved registers, as the orchestrator
/// passes them.
fn is_callee_saved(name: &str) -> bool {
    matches!(name, "rbx" | "x19")
}

/// The unwind table's landing pads, as the orchestrator passes them.
fn is_landing_pad(label: &str) -> bool {
    label == "lsda_pad"
}

fn split(func: &mut PreHirFunction) -> VariableSplitStats {
    split_register_named_variable_webs(func, &is_register, &is_callee_saved, &is_landing_pad)
}

fn label(name: &str) -> PreHirStmt {
    PreHirStmt::Label(name.to_string())
}

fn local_names(func: &PreHirFunction) -> Vec<&str> {
    func.locals.iter().map(|b| b.name.as_str()).collect()
}

/// `rax = f(); g(rax); rax = h(); return rax;` -- two call results that no
/// read sees together become two variables, and `rax` itself is gone.
#[test]
fn two_call_results_no_read_shares_become_two_variables() {
    let mut func = function(
        vec![binding("rax", NirBindingOrigin::TempPreserved)],
        vec![
            set("rax", call("f", vec![])),
            eval(call("g", vec![var("rax")])),
            set("rax", call("h", vec![])),
            ret(var("rax")),
        ],
    );
    let stats = split(&mut func);
    assert_eq!(stats.split_names, 1);
    assert_eq!(stats.new_variables, 2);
    assert_eq!(local_names(&func), vec!["xVar0", "xVar1"]);
    assert_eq!(
        func.body,
        vec![
            set("xVar0", call("f", vec![])),
            eval(call("g", vec![var("xVar0")])),
            set("xVar1", call("h", vec![])),
            ret(var("xVar1")),
        ]
    );
}

/// Two calls on the two arms of an `if` meet at one read: one variable.
#[test]
fn values_meeting_at_a_join_stay_one_variable() {
    let body = vec![
        PreHirStmt::If {
            cond: var("param_1"),
            then_body: Rc::new(vec![set("rax", call("f", vec![]))]),
            else_body: Rc::new(vec![set("rax", call("g", vec![]))]),
            origin: Default::default(),
        },
        ret(var("rax")),
    ];
    let mut func = function(vec![binding("rax", NirBindingOrigin::TempPreserved)], body);
    split(&mut func);
    // One web, no entry value: renamed as a whole, never split.
    assert_eq!(local_names(&func), vec!["xVar0"]);
    let PreHirStmt::If {
        then_body,
        else_body,
        ..
    } = &func.body[0]
    else {
        panic!("if kept");
    };
    assert_eq!(then_body[0], set("xVar0", call("f", vec![])));
    assert_eq!(else_body[0], set("xVar0", call("g", vec![])));
    assert_eq!(func.body[1], ret(var("xVar0")));
}

/// A read the entry value reaches keeps the register name, together with
/// every write that reaches the same read; a later unrelated value splits off.
#[test]
fn the_entry_value_keeps_the_register_name() {
    let body = vec![
        PreHirStmt::If {
            cond: var("param_1"),
            then_body: Rc::new(vec![set("rax", konst(1))]),
            else_body: Rc::new(vec![]),
            origin: Default::default(),
        },
        eval(call("g", vec![var("rax")])),
        set("rax", call("h", vec![])),
        ret(var("rax")),
    ];
    let mut func = function(vec![binding("rax", NirBindingOrigin::TempPreserved)], body);
    split(&mut func);
    assert_eq!(local_names(&func), vec!["xVar0", "rax"]);
    let PreHirStmt::If { then_body, .. } = &func.body[0] else {
        panic!("if kept");
    };
    assert_eq!(then_body[0], set("rax", konst(1)));
    assert_eq!(func.body[1], eval(call("g", vec![var("rax")])));
    assert_eq!(func.body[2], set("xVar0", call("h", vec![])));
    assert_eq!(func.body[3], ret(var("xVar0")));
}

/// A loop-carried value is one web: the update reads what the header and the
/// previous iteration wrote.
#[test]
fn a_loop_carried_value_is_not_split() {
    let body = vec![
        set("rcx", konst(0)),
        PreHirStmt::While {
            cond: var("param_1"),
            body: Rc::new(vec![set("rcx", add(var("rcx"), konst(1)))]),
            origin: Default::default(),
        },
        ret(var("rcx")),
    ];
    let mut func = function(vec![binding("rcx", NirBindingOrigin::Temp)], body);
    let before = func.body.clone();
    split(&mut func);
    assert_eq!(local_names(&func), vec!["xVar0"]);
    let mut expected = before;
    rename_all(&mut expected, "rcx", "xVar0");
    assert_eq!(func.body, expected);
}

/// `goto` back into a region carries the later value to an earlier read.
#[test]
fn a_backward_goto_joins_the_values_it_carries() {
    let body = vec![
        set("rax", konst(1)),
        PreHirStmt::Label("again".to_string()),
        eval(call("g", vec![var("rax")])),
        set("rax", call("h", vec![])),
        PreHirStmt::If {
            cond: var("param_1"),
            then_body: Rc::new(vec![PreHirStmt::Goto("again".to_string())]),
            else_body: Rc::new(vec![]),
            origin: Default::default(),
        },
        PreHirStmt::Return(None, Default::default()),
    ];
    let mut func = function(vec![binding("rax", NirBindingOrigin::TempPreserved)], body);
    let stats = split(&mut func);
    assert_eq!(
        stats.new_variables, 1,
        "both writes reach the read after the label"
    );
    assert_eq!(func.body[0], set("xVar0", konst(1)));
    assert_eq!(func.body[2], eval(call("g", vec![var("xVar0")])));
    assert_eq!(func.body[3], set("xVar0", call("h", vec![])));
}

/// A case that may fall into the next one carries its value there.
#[test]
fn a_switch_case_falling_through_joins_with_the_next_case() {
    let body = vec![
        set("rax", konst(7)),
        PreHirStmt::Switch {
            expr: var("param_1"),
            cases: vec![
                PreHirSwitchCase {
                    values: vec![1],
                    body: Rc::new(vec![set("rax", call("f", vec![]))]),
                },
                PreHirSwitchCase {
                    values: vec![2],
                    body: Rc::new(vec![eval(call("g", vec![var("rax")])), PreHirStmt::Break]),
                },
            ],
            default: Rc::new(vec![]),
            origin: Default::default(),
        },
        set("rax", call("h", vec![])),
        ret(var("rax")),
    ];
    let mut func = function(vec![binding("rax", NirBindingOrigin::TempPreserved)], body);
    split(&mut func);
    let PreHirStmt::Switch { cases, .. } = &func.body[1] else {
        panic!("switch kept");
    };
    // `rax = 7` and `rax = f()` both reach `g(rax)`.
    assert_eq!(func.body[0], set("xVar0", konst(7)));
    assert_eq!(cases[0].body[0], set("xVar0", call("f", vec![])));
    assert_eq!(cases[1].body[0], eval(call("g", vec![var("xVar0")])));
    // The value after the switch is its own variable.
    assert_eq!(func.body[2], set("xVar1", call("h", vec![])));
    assert_eq!(func.body[3], ret(var("xVar1")));
}

/// A name whose address is taken can change without an assignment naming it.
#[test]
fn an_address_taken_register_name_is_left_alone() {
    let body = vec![
        set("rax", call("f", vec![])),
        eval(call(
            "g",
            vec![var("rax"), PreHirExpr::AddressOfLocal("rax".to_string())],
        )),
        set("rax", call("h", vec![])),
        ret(var("rax")),
    ];
    let mut func = function(vec![binding("rax", NirBindingOrigin::TempPreserved)], body);
    let before = func.clone();
    let stats = split(&mut func);
    assert_eq!(stats.candidates, 0);
    assert_eq!(func, before);
}

/// Only register-named builder temporaries are considered: a stack slot or a
/// name the register model does not know keeps every write.
#[test]
fn non_register_and_stack_names_are_left_alone() {
    let body = vec![
        set("local_10", call("f", vec![])),
        set("uVar3", call("f", vec![])),
        eval(call("g", vec![var("local_10"), var("uVar3")])),
        set("local_10", call("h", vec![])),
        set("uVar3", call("h", vec![])),
        ret(add(var("local_10"), var("uVar3"))),
    ];
    let mut func = function(
        vec![
            binding("local_10", NirBindingOrigin::StackOffset(-16)),
            binding("uVar3", NirBindingOrigin::Temp),
        ],
        body,
    );
    let before = func.clone();
    assert_eq!(split(&mut func).candidates, 0);
    assert_eq!(func, before);
}

/// A body shared between two places is copied on write: renaming one
/// occurrence never rewrites the other through the shared `Rc`.
#[test]
fn a_shared_body_is_renamed_per_occurrence() {
    let shared = Rc::new(vec![eval(call("g", vec![var("x0")]))]);
    let body = vec![
        set("x0", call("f", vec![])),
        PreHirStmt::Block(shared.clone()),
        set("x0", call("h", vec![])),
        PreHirStmt::Block(shared.clone()),
        PreHirStmt::Return(None, Default::default()),
    ];
    let mut func = function(vec![binding("x0", NirBindingOrigin::TempPreserved)], body);
    split(&mut func);
    assert_eq!(
        shared[0],
        eval(call("g", vec![var("x0")])),
        "original Rc untouched"
    );
    assert_eq!(
        func.body[1],
        PreHirStmt::Block(Rc::new(vec![eval(call("g", vec![var("xVar0")]))]))
    );
    assert_eq!(
        func.body[3],
        PreHirStmt::Block(Rc::new(vec![eval(call("g", vec![var("xVar1")]))]))
    );
}

/// `do { ... } while` and `for` carry the body's value to their condition and
/// back to the top; a `continue` reaches the update.
#[test]
fn loop_conditions_and_updates_see_the_body_value() {
    let body = vec![
        PreHirStmt::DoWhile {
            body: Rc::new(vec![set("eax", call("f", vec![]))]),
            cond: var("eax"),
            origin: Default::default(),
        },
        PreHirStmt::For {
            init: Some(Box::new(set("rcx", konst(0)))),
            cond: Some(var("rcx")),
            update: Some(Box::new(set("rcx", add(var("rcx"), konst(1))))),
            body: Rc::new(vec![PreHirStmt::Continue]),
            origin: Default::default(),
        },
        set("eax", call("h", vec![])),
        ret(var("eax")),
    ];
    let mut func = function(
        vec![
            binding("eax", NirBindingOrigin::TempPreserved),
            binding("rcx", NirBindingOrigin::Temp),
        ],
        body,
    );
    split(&mut func);
    let PreHirStmt::DoWhile { body, cond, .. } = &func.body[0] else {
        panic!("do-while kept");
    };
    assert_eq!(body[0], set("xVar0", call("f", vec![])));
    assert_eq!(*cond, var("xVar0"));
    let PreHirStmt::For {
        init, cond, update, ..
    } = &func.body[1]
    else {
        panic!("for kept");
    };
    assert_eq!(**init.as_ref().unwrap(), set("xVar2", konst(0)));
    assert_eq!(*cond, Some(var("xVar2")));
    assert_eq!(
        **update.as_ref().unwrap(),
        set("xVar2", add(var("xVar2"), konst(1)))
    );
    assert_eq!(func.body[2], set("xVar1", call("h", vec![])));
    assert_eq!(func.body[3], ret(var("xVar1")));
}

/// A `goto` to a label the body does not define is not modelled.
#[test]
fn an_unknown_jump_target_declines_the_function() {
    let body = vec![
        set("rax", call("f", vec![])),
        PreHirStmt::Goto("nowhere".to_string()),
        set("rax", call("h", vec![])),
        ret(var("rax")),
    ];
    let mut func = function(vec![binding("rax", NirBindingOrigin::TempPreserved)], body);
    let before = func.clone();
    assert!(split(&mut func).declined);
    assert_eq!(func, before);
}

fn rename_all(stmts: &mut [PreHirStmt], old: &str, new: &str) {
    for stmt in stmts {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                if let PreHirLValue::Var(name) = lhs
                    && name == old
                {
                    *name = new.to_string();
                }
                rename_expr(rhs, old, new);
            }
            PreHirStmt::Expr(e, _) | PreHirStmt::Return(Some(e), _) => rename_expr(e, old, new),
            PreHirStmt::While { cond, body, .. } => {
                rename_expr(cond, old, new);
                rename_all(Rc::make_mut(body).as_mut_slice(), old, new);
            }
            _ => {}
        }
    }
}

/// `local_8 = rbx; rbx = f(); g(rbx); rbx = local_8; return;` -- the
/// callee-saved register is saved, reused for a call result and restored.
/// The call result is a value of its own; the restore is what the caller
/// sees after the return and keeps the register's name with the save.
#[test]
fn a_restore_of_a_callee_saved_register_keeps_its_name() {
    let body = vec![
        set("local_8", var("rbx")),
        set("rbx", call("f", vec![])),
        eval(call("g", vec![var("rbx")])),
        set("rbx", var("local_8")),
        PreHirStmt::Return(None, Default::default()),
    ];
    let mut func = function(
        vec![
            binding("rbx", NirBindingOrigin::TempPreserved),
            binding("local_8", NirBindingOrigin::Temp),
        ],
        body,
    );
    split(&mut func);
    assert_eq!(local_names(&func), vec!["xVar0", "rbx", "local_8"]);
    assert_eq!(func.body[1], set("xVar0", call("f", vec![])));
    assert_eq!(func.body[2], eval(call("g", vec![var("xVar0")])));
    assert_eq!(func.body[3], set("rbx", var("local_8")));
}

/// A write reaching the exit on one path only still joins the entry value,
/// which reaches it on the other: `if (p) { rbx = 1; } return;`.
#[test]
fn a_callee_saved_write_reaching_the_exit_on_one_path_keeps_the_name() {
    let body = vec![PreHirStmt::If {
        cond: var("param_1"),
        then_body: Rc::new(vec![set("rbx", konst(1))]),
        else_body: Rc::new(vec![]),
        origin: Default::default(),
    }];
    let mut func = function(vec![binding("rbx", NirBindingOrigin::TempPreserved)], body);
    let before = func.body.clone();
    split(&mut func);
    assert_eq!(local_names(&func), vec!["rbx"]);
    assert_eq!(func.body, before);
}

/// `local_8 = rbx; rbx = operator_new(16); ctor(rbx); rbx = local_8; return;
/// lsda_pad: operator_delete(rbx);` -- the pad is entered only by unwinding
/// out of a call. A throw from `operator_new` leaves the entry value in
/// `rbx`, a throw from `ctor` the allocation: both reach the pad's read, so
/// they stay one variable and the body is unchanged.
#[test]
fn a_landing_pad_sees_the_values_that_reach_each_call() {
    let body = vec![
        set("local_8", var("rbx")),
        set("rbx", call("operator_new", vec![konst(16)])),
        eval(call("ctor", vec![var("rbx")])),
        set("rbx", var("local_8")),
        PreHirStmt::Return(None, Default::default()),
        label("lsda_pad"),
        eval(call("operator_delete", vec![var("rbx")])),
    ];
    let mut func = function(
        vec![
            binding("rbx", NirBindingOrigin::TempPreserved),
            binding("local_8", NirBindingOrigin::Temp),
        ],
        body,
    );
    let before = func.clone();
    let stats = split(&mut func);
    assert_eq!(stats.split_names, 0);
    assert_eq!(func, before);
}

/// `rax = 0; rax = f(); g(rax); return; lsda_pad: h(rax);` -- a throw from
/// `f` comes before its assignment, so the pad sees the `0` as well as the
/// call result: one variable.
#[test]
fn a_landing_pad_sees_the_value_before_a_throwing_assignment() {
    let body = vec![
        set("rax", konst(0)),
        set("rax", call("f", vec![])),
        eval(call("g", vec![var("rax")])),
        PreHirStmt::Return(None, Default::default()),
        label("lsda_pad"),
        eval(call("h", vec![var("rax")])),
    ];
    let mut func = function(vec![binding("rax", NirBindingOrigin::TempPreserved)], body);
    let before = func.body.clone();
    split(&mut func);
    assert_eq!(local_names(&func), vec!["xVar0"]);
    let mut expected = before;
    rename_all(&mut expected, "rax", "xVar0");
    assert_eq!(func.body, expected);
}

/// `rax = 0; while (g()) { rax = 1; } return; lsda_pad: h(rax);` -- a
/// throw from the loop test sees the value the back edge carries, which
/// reaches the test after the test's own predecessors were recorded. (No
/// call precedes `rax = 0`, so the entry value never reaches the pad.)
#[test]
fn a_landing_pad_sees_the_value_a_back_edge_carries_to_a_call() {
    let body = vec![
        set("rax", konst(0)),
        PreHirStmt::While {
            cond: call("g", vec![]),
            body: Rc::new(vec![set("rax", konst(1))]),
            origin: Default::default(),
        },
        PreHirStmt::Return(None, Default::default()),
        label("lsda_pad"),
        eval(call("h", vec![var("rax")])),
    ];
    let mut func = function(vec![binding("rax", NirBindingOrigin::TempPreserved)], body);
    let before = func.body.clone();
    split(&mut func);
    // One web with no entry value: renamed as a whole.
    assert_eq!(local_names(&func), vec!["xVar0"]);
    let mut expected = before;
    rename_all(&mut expected, "rax", "xVar0");
    assert_eq!(func.body, expected);
}

/// `slot_8 = rcx + 8` as a declaration initializer reads `rcx` at the entry.
/// The body's own `rcx` value is split off, but `rcx` stays declared for
/// the initializer.
#[test]
fn an_initializer_read_keeps_the_register_declared() {
    let mut slot = binding("slot_8", NirBindingOrigin::Temp);
    slot.initializer = Some(add(var("rcx"), konst(8)));
    let mut func = function(
        vec![binding("rcx", NirBindingOrigin::Temp), slot],
        vec![
            set("rcx", call("f", vec![])),
            eval(call("g", vec![var("rcx")])),
            ret(var("slot_8")),
        ],
    );
    split(&mut func);
    assert_eq!(local_names(&func), vec!["xVar0", "rcx", "slot_8"]);
    assert_eq!(func.body[0], set("xVar0", call("f", vec![])));
    assert_eq!(func.body[1], eval(call("g", vec![var("xVar0")])));
}

/// `do { g(rax); rax = f(); } while (p); return;` -- the read at the top of
/// the body sees the entry value on the first pass and the call result on
/// every later one, through the back edge: one variable, the register's.
#[test]
fn a_do_while_back_edge_carries_the_body_value_to_its_top() {
    let body = vec![
        PreHirStmt::DoWhile {
            body: Rc::new(vec![
                eval(call("g", vec![var("rax")])),
                set("rax", call("f", vec![])),
            ]),
            cond: var("param_1"),
            origin: Default::default(),
        },
        PreHirStmt::Return(None, Default::default()),
    ];
    let mut func = function(vec![binding("rax", NirBindingOrigin::TempPreserved)], body);
    let before = func.clone();
    assert_eq!(split(&mut func).split_names, 0);
    assert_eq!(func, before);
}

/// `rax = f(); while (p) { rax = g(); break; } return rax;` -- the value
/// written before the `break` leaves the loop only through the break, and
/// meets the earlier value at the return: one variable.
#[test]
fn a_while_break_carries_its_value_out_of_the_loop() {
    let body = vec![
        set("rax", call("f", vec![])),
        PreHirStmt::While {
            cond: var("param_1"),
            body: Rc::new(vec![set("rax", call("g", vec![])), PreHirStmt::Break]),
            origin: Default::default(),
        },
        ret(var("rax")),
    ];
    let mut func = function(vec![binding("rax", NirBindingOrigin::TempPreserved)], body);
    let before = func.body.clone();
    split(&mut func);
    assert_eq!(local_names(&func), vec!["xVar0"]);
    let mut expected = before;
    rename_all(&mut expected, "rax", "xVar0");
    assert_eq!(func.body, expected);
}
