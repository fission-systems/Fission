use super::*;
use fission_midend_core::ir::{
    CallOrigin, HirExpr, HirFunction, HirLValue, HirStmt, NirBinding, NirType,
};

fn u32_ty() -> NirType {
    NirType::Int {
        bits: 32,
        signed: false,
    }
}

fn u32_const(v: i64) -> HirExpr {
    HirExpr::Const(
        v,
        NirType::Int {
            bits: 32,
            signed: false,
        },
    )
}

fn local(name: &str) -> NirBinding {
    NirBinding {
        name: name.to_string(),
        ty: u32_ty(),
        surface_type_name: None,
        origin: None,
        initializer: None,
    }
}

#[test]
fn effective_addresses_and_pointer_values_use_the_guest_width() {
    let mut p = local("p");
    p.ty = NirType::Ptr(Box::new(u32_ty()));
    let at = HirExpr::Index {
        base: Box::new(HirExpr::Var("p".to_owned())),
        index: Box::new(u32_const(1)),
        elem_ty: u32_ty(),
    };
    let body = vec![
        HirStmt::Assign {
            lhs: HirLValue::Deref {
                ptr: Box::new(HirExpr::PtrOffset {
                    base: Box::new(HirExpr::Var("p".to_owned())),
                    offset: 4,
                }),
                ty: u32_ty(),
            },
            rhs: u32_const(42),
            origin: Default::default(),
        },
        HirStmt::Return(Some(at), Default::default()),
    ];
    for (bits, expected_address) in [(32, 3), (64, 0x1_0000_0003)] {
        let world = World {
            address_bits: Some(bits),
            ..World::default()
        };
        let run = run_hir(&body, &[p.clone()], &[], &[0xffff_ffff], &world).unwrap();
        assert_eq!(run.ret, Some(42));
        assert_eq!(run.writes.get(&expected_address), Some(&42));
        assert_eq!(run.writes.len(), 4);
    }

    // A signed i32 used as an address still denotes the low 32 bits.
    p.ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    let world = World {
        address_bits: Some(32),
        ..World::default()
    };
    for (input, address) in [(-1, 3), (-0x1000_0000, 0xf000_0004)] {
        let run = run_hir(&body, &[p.clone()], &[], &[input], &world).unwrap();
        assert_eq!(run.ret, Some(42));
        assert_eq!(run.writes.get(&address), Some(&42));
    }
}

#[test]
fn a_32_bit_pointer_load_reads_four_bytes() {
    let ty = NirType::Ptr(Box::new(u32_ty()));
    let body = [HirStmt::Return(
        Some(HirExpr::Load {
            ptr: Box::new(u32_const(0x1000)),
            ty,
        }),
        Default::default(),
    )];
    let world = World {
        address_bits: Some(32),
        image: &[
            (0x1000, 0x78),
            (0x1001, 0x56),
            (0x1002, 0x34),
            (0x1003, 0x12),
        ],
        ..World::default()
    };
    assert_eq!(
        run_hir(&body, &[], &[], &[], &world).unwrap().ret,
        Some(0x12345678)
    );
}

/// `g += 1; return g;` where `g` is the global at 0x5000 holding 41 in
/// the program image: the read is a load from the image, the assignment
/// a store this run reports.
#[test]
fn a_global_is_memory_read_from_the_image_and_stored_back() {
    let body = vec![
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("g".to_string()),
            rhs: HirExpr::Binary {
                op: fission_midend_core::ir::HirBinaryOp::Add,
                lhs: Box::new(HirExpr::Var("g".to_string())),
                rhs: Box::new(HirExpr::Const(1, u32_ty())),
                ty: u32_ty(),
            },
        },
        HirStmt::Return(Some(HirExpr::Var("g".to_string())), Default::default()),
    ];
    let image_byte = |addr: u64| (addr == 0x5000).then_some(41u8).or(Some(0));
    let globals: HashMap<String, u64> = [("g".to_string(), 0x5000)].into_iter().collect();
    let world = World {
        backing: Some(&image_byte),
        globals: Some(&globals),
        ..World::default()
    };
    let run = run_hir(&body, &[], &[local("g")], &[], &world).expect("run");
    assert_eq!(run.ret, Some(42));
    assert_eq!(run.writes.get(&0x5000), Some(&42));
    // Control: the same body without the globals map reads an
    // unassigned variable and is refused rather than guessed.
    assert!(run_hir(&body, &[], &[local("g")], &[], &World::default()).is_err());
}

fn assign(name: &str, rhs: HirExpr) -> HirStmt {
    HirStmt::Assign {
        origin: Default::default(),
        lhs: HirLValue::Var(name.to_string()),
        rhs,
    }
}

fn var(name: &str) -> HirExpr {
    HirExpr::Var(name.to_string())
}

fn add(lhs: HirExpr, rhs: HirExpr, ty: NirType) -> HirExpr {
    HirExpr::Binary {
        op: fission_midend_core::ir::HirBinaryOp::Add,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty,
    }
}

/// A variable assigned again keeps its declared width: `u8 x = 0x1ff`
/// holds 0xff on the first assignment and on every later one, and a
/// name the declarations never listed keeps the type its first
/// assignment inferred, not the next right-hand side's.
#[test]
fn reassigning_a_typed_variable_keeps_its_declared_width() {
    let u8_ty = NirType::Int {
        bits: 8,
        signed: false,
    };
    let u64_ty = NirType::Int {
        bits: 64,
        signed: false,
    };
    let x = NirBinding {
        ty: u8_ty.clone(),
        ..local("x")
    };
    let body = vec![
        assign("x", HirExpr::Const(0x1ff, u32_ty())),
        assign(
            "x",
            add(var("x"), HirExpr::Const(0x1ff, u32_ty()), u32_ty()),
        ),
        // `t` is undeclared: its first assignment types it u8 ...
        assign("t", HirExpr::Const(0x80, u8_ty.clone())),
        // ... and a 64-bit right-hand side later is still stored as u8.
        assign("t", HirExpr::Const(0x1_0000_0001, u64_ty.clone())),
        HirStmt::Return(
            Some(add(
                HirExpr::Cast {
                    ty: u64_ty.clone(),
                    expr: Box::new(var("x")),
                },
                HirExpr::Cast {
                    ty: u64_ty.clone(),
                    expr: Box::new(var("t")),
                },
                u64_ty,
            )),
            Default::default(),
        ),
    ];
    let run = run_hir(&body, &[], &[x], &[], &World::default()).expect("run");
    // x: 0x1ff -> 0xff, then (0xff + 0x1ff) & 0xff = 0xfe; t: 0x01.
    assert_eq!(run.ret, Some(0xfe + 0x01));
}

/// A store and a load that straddle a page boundary see the same bytes
/// as ones inside a page, and a load whose first bytes the body stored
/// takes the rest from the image.
#[test]
fn memory_accesses_that_span_a_page_boundary() {
    let ptr_ty = NirType::Int {
        bits: 64,
        signed: false,
    };
    let deref = |addr: i64| HirLValue::Deref {
        ptr: Box::new(HirExpr::Const(addr, ptr_ty.clone())),
        ty: u32_ty(),
    };
    let load = |addr: i64| HirExpr::Load {
        ptr: Box::new(HirExpr::Const(addr, ptr_ty.clone())),
        ty: u32_ty(),
    };
    let body = vec![
        // Bytes 0x1ffe..0x2002: two in each page.
        HirStmt::Assign {
            origin: Default::default(),
            lhs: deref(0x1ffe),
            rhs: HirExpr::Const(0x4433_2211, u32_ty()),
        },
        // One byte inside a page, at 0x3fff.
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Deref {
                ptr: Box::new(HirExpr::Const(0x3fff, ptr_ty.clone())),
                ty: NirType::Int {
                    bits: 8,
                    signed: false,
                },
            },
            rhs: HirExpr::Const(0xaa, u32_ty()),
        },
        assign("a", load(0x1ffe)),
        // 0x3fff stored, 0x4000..0x4002 from the image (0xbb each).
        assign("b", load(0x3fff)),
        HirStmt::Return(
            Some(HirExpr::Binary {
                op: fission_midend_core::ir::HirBinaryOp::Xor,
                lhs: Box::new(var("a")),
                rhs: Box::new(var("b")),
                ty: u32_ty(),
            }),
            Default::default(),
        ),
    ];
    let image_byte = |addr: u64| (0x4000..0x4003).contains(&addr).then_some(0xbbu8);
    let world = World {
        backing: Some(&image_byte),
        ..World::default()
    };
    let run = run_hir(&body, &[], &[local("a"), local("b")], &[], &world).expect("run");
    assert_eq!(run.ret, Some(0x4433_2211 ^ 0xbbbb_bbaa));
    let stored: Vec<(u64, u8)> = run.writes.into_iter().collect();
    assert_eq!(
        stored,
        vec![
            (0x1ffe, 0x11),
            (0x1fff, 0x22),
            (0x2000, 0x33),
            (0x2001, 0x44),
            (0x3fff, 0xaa)
        ]
    );
    // The image ends at 0x4002, so a load reaching 0x4003 is refused.
    let past_end = vec![HirStmt::Return(Some(load(0x4000)), Default::default())];
    assert!(run_hir(&past_end, &[], &[], &[], &world).is_err());
}

/// `i = 0; top: i += 1; if (i != 5) goto top; return i;` -- a loop
/// made of a backward goto -- and a forward goto out of a nested block.
#[test]
fn gotos_resolve_backward_forward_and_out_of_nested_blocks() {
    let ne5 = HirExpr::Binary {
        op: fission_midend_core::ir::HirBinaryOp::Ne,
        lhs: Box::new(var("i")),
        rhs: Box::new(HirExpr::Const(5, u32_ty())),
        ty: NirType::Bool,
    };
    let body = vec![
        assign("i", HirExpr::Const(0, u32_ty())),
        HirStmt::Label("top".to_string()),
        assign("i", add(var("i"), HirExpr::Const(1, u32_ty()), u32_ty())),
        HirStmt::If {
            cond: ne5,
            then_body: vec![HirStmt::Block(vec![HirStmt::Goto("top".to_string())])],
            else_body: vec![HirStmt::Goto("out".to_string())],
            origin: Default::default(),
        },
        assign("i", HirExpr::Const(99, u32_ty())),
        HirStmt::Label("out".to_string()),
        HirStmt::Return(Some(var("i")), Default::default()),
    ];
    let run = run_hir(&body, &[], &[local("i")], &[], &World::default()).expect("run");
    assert_eq!(run.ret, Some(5));
    // A goto to a label nowhere in the body is not silently dropped.
    let dangling = vec![HirStmt::Goto("nowhere".to_string())];
    assert!(run_hir(&dangling, &[], &[], &[], &World::default()).is_err());
}

/// `while (1) {}`, `do {} while (1);` and `for (;;) {}` execute no
/// statement per iteration; each must still run out of fuel and be
/// refused instead of spinning. Run on a thread so a regression fails
/// the test instead of hanging the suite.
#[test]
fn a_loop_with_an_empty_body_runs_out_of_fuel() {
    let one = || HirExpr::Const(1, u32_ty());
    let loops = vec![
        HirStmt::While {
            origin: Default::default(),
            cond: one(),
            body: vec![],
        },
        HirStmt::DoWhile {
            origin: Default::default(),
            body: vec![HirStmt::Continue],
            cond: one(),
        },
        HirStmt::For {
            origin: Default::default(),
            init: None,
            cond: None,
            update: None,
            body: vec![],
        },
    ];
    for stmt in loops {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let body = vec![
                stmt,
                HirStmt::Return(Some(HirExpr::Const(0, u32_ty())), Default::default()),
            ];
            let _ = tx.send(run_hir(&body, &[], &[], &[], &World::default()).is_err());
        });
        let refused = rx
            .recv_timeout(std::time::Duration::from_secs(20))
            .expect("an empty-bodied infinite loop must not spin forever");
        assert!(refused, "an infinite loop has no result to report");
    }
}

/// A terminating loop that spends several hundred thousand statements
/// must finish: lowering the fuel below what real scans of lazily
/// materialized buffers need turns agreeing runs into skipped ones.
#[test]
fn a_long_terminating_loop_is_not_refused_for_fuel() {
    use fission_midend_core::ir::HirBinaryOp;
    let i = || HirExpr::Var("i".to_string());
    let body = vec![
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("i".to_string()),
            rhs: HirExpr::Const(0, u32_ty()),
        },
        HirStmt::While {
            origin: Default::default(),
            cond: HirExpr::Binary {
                op: HirBinaryOp::Lt,
                lhs: Box::new(i()),
                rhs: Box::new(HirExpr::Const(300_000, u32_ty())),
                ty: NirType::Bool,
            },
            body: vec![HirStmt::Assign {
                origin: Default::default(),
                lhs: HirLValue::Var("i".to_string()),
                rhs: HirExpr::Binary {
                    op: HirBinaryOp::Add,
                    lhs: Box::new(i()),
                    rhs: Box::new(HirExpr::Const(1, u32_ty())),
                    ty: u32_ty(),
                },
            }],
        },
        HirStmt::Return(Some(i()), Default::default()),
    ];
    let run = run_hir(&body, &[], &[local("i")], &[], &World::default())
        .expect("a 300k-iteration loop terminates within the step fuel");
    assert_eq!(run.ret, Some(300_000));
}

/// `x = f(7); return x + g(x);`: both calls are recorded with their
/// sites and arguments, and each returns what the world says the nth
/// call returns.
#[test]
fn calls_are_recorded_in_order_and_return_the_stubbed_values() {
    let call = |site: u64, target: &str, arg: HirExpr| HirExpr::Call {
        origin: Some(CallOrigin {
            instruction_address: site,
            pcode_sequence: 0,
        }),
        target: target.to_string(),
        args: vec![arg],
        ty: u32_ty(),
    };
    let body = vec![
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Var("x".to_string()),
            rhs: call(0x100, "f", HirExpr::Const(7, u32_ty())),
        },
        HirStmt::Return(
            Some(HirExpr::Binary {
                op: fission_midend_core::ir::HirBinaryOp::Add,
                lhs: Box::new(HirExpr::Var("x".to_string())),
                rhs: Box::new(call(0x108, "g", HirExpr::Var("x".to_string()))),
                ty: u32_ty(),
            }),
            Default::default(),
        ),
    ];
    let returns = |n: usize| [10u64, 20][n];
    let world = World {
        call_return: Some(&returns),
        ..World::default()
    };
    let run = run_hir(&body, &[], &[local("x")], &[], &world).expect("run");
    assert_eq!(run.ret, Some(30));
    assert_eq!(
        run.calls,
        vec![
            CallEvent {
                site: Some(0x100),
                target: "f".to_string(),
                args: vec![7],
                arg_bits: vec![32],
            },
            CallEvent {
                site: Some(0x108),
                target: "g".to_string(),
                args: vec![10],
                arg_bits: vec![32],
            },
        ]
    );
    // Control: without a call model the same body is refused.
    assert!(run_hir(&body, &[], &[local("x")], &[], &World::default()).is_err());
}

fn call_at(site: u64, target: &str) -> HirExpr {
    HirExpr::Call {
        origin: Some(CallOrigin {
            instruction_address: site,
            pcode_sequence: 0,
        }),
        target: target.to_string(),
        args: vec![],
        ty: u32_ty(),
    }
}

fn binary(op: fission_midend_core::ir::HirBinaryOp, lhs: HirExpr, rhs: HirExpr) -> HirExpr {
    HirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: u32_ty(),
    }
}

/// `return 0 && f();` and `return 1 || f();`: the right operand never
/// runs in C, so the call is not made and does not take a stub result.
#[test]
fn logical_operators_short_circuit_before_a_call() {
    use fission_midend_core::ir::HirBinaryOp::{LogicalAnd, LogicalOr};
    let returns = |n: usize| 7 + n as u64;
    let world = World {
        call_return: Some(&returns),
        ..World::default()
    };
    for (op, left, value) in [(LogicalAnd, 0, 0), (LogicalOr, 1, 1)] {
        let body = vec![HirStmt::Return(
            Some(binary(
                op,
                HirExpr::Const(left, u32_ty()),
                call_at(0x100, "f"),
            )),
            Default::default(),
        )];
        let run = run_hir(&body, &[], &[], &[], &world).expect("run");
        assert_eq!(run.ret, Some(value));
        assert!(run.calls.is_empty(), "{op:?}: {:?}", run.calls);
    }
    // Control: when the left operand does not decide, the call runs.
    let body = vec![HirStmt::Return(
        Some(binary(
            LogicalAnd,
            HirExpr::Const(1, u32_ty()),
            call_at(0x100, "f"),
        )),
        Default::default(),
    )];
    assert_eq!(
        run_hir(&body, &[], &[], &[], &world)
            .expect("run")
            .calls
            .len(),
        1
    );
}

/// `x % d` where `d` is not zero but is zero at the width the two
/// operands meet (`0x1_0000_0000` held in a 32-bit `unsigned`): refused,
/// where it panicked.
#[test]
fn a_divisor_that_is_zero_at_the_operand_width_is_refused() {
    for op in [
        fission_midend_core::ir::HirBinaryOp::Mod,
        fission_midend_core::ir::HirBinaryOp::Div,
    ] {
        let body = vec![HirStmt::Return(
            Some(binary(
                op,
                HirExpr::Const(5, u32_ty()),
                HirExpr::Const(0x1_0000_0000, u32_ty()),
            )),
            Default::default(),
        )];
        let outcome =
            std::panic::catch_unwind(|| run_hir(&body, &[], &[], &[], &World::default()).is_err());
        assert_eq!(outcome.ok(), Some(true), "{op:?}");
    }
}

/// A wider divisor is not narrowed to the dividend: C converts both to
/// the wider type, so `5u % 0x100000000ull` is 5 and `5u / ...` is 0.
/// Narrowing made it a division by zero; a wider divisor that is not a
/// multiple of 2^32 would have divided by the wrong number.
#[test]
fn a_wider_divisor_divides_at_its_own_width() {
    let wide = NirType::Int {
        bits: 64,
        signed: false,
    };
    for (op, want) in [
        (fission_midend_core::ir::HirBinaryOp::Mod, 5),
        (fission_midend_core::ir::HirBinaryOp::Div, 0),
    ] {
        let body = vec![HirStmt::Return(
            Some(binary(
                op,
                HirExpr::Const(5, u32_ty()),
                HirExpr::Const(0x1_0000_0003, wide.clone()),
            )),
            Default::default(),
        )];
        let got = run_hir(&body, &[], &[], &[], &World::default())
            .expect("run")
            .ret;
        assert_eq!(got, Some(want), "{op:?}");
    }
}

/// `return f() == 7;` needs the call's type to compare at; it used to be
/// refused as an expression whose type cannot be inferred.
#[test]
fn a_call_result_has_the_type_the_call_declares() {
    let returns = |_| 7;
    let world = World {
        call_return: Some(&returns),
        ..World::default()
    };
    let body = vec![HirStmt::Return(
        Some(binary(
            fission_midend_core::ir::HirBinaryOp::Eq,
            call_at(0x100, "f"),
            HirExpr::Const(7, u32_ty()),
        )),
        Default::default(),
    )];
    assert_eq!(
        run_hir(&body, &[], &[], &[], &world).expect("run").ret,
        Some(1)
    );
}

/// A call with no machine call instruction behind it (a user p-code op)
/// is refused: the machine never stops there, so stubbing it would shift
/// every later call's stub result.
#[test]
fn a_call_without_a_machine_call_instruction_is_refused() {
    let returns = |_| 0;
    let world = World {
        call_return: Some(&returns),
        ..World::default()
    };
    let pseudo = HirExpr::Call {
        origin: None,
        target: "user_op".to_string(),
        args: vec![],
        ty: u32_ty(),
    };
    assert!(
        run_hir(
            &[HirStmt::Expr(pseudo, Default::default())],
            &[],
            &[],
            &[],
            &world
        )
        .is_err()
    );
    // Control: the same call with an instruction behind it is stubbed.
    assert!(
        run_hir(
            &[HirStmt::Expr(call_at(0x100, "f"), Default::default())],
            &[],
            &[],
            &[],
            &world
        )
        .is_ok()
    );
}

/// `if (g) return 1; return 0;` with `g` a 32-bit global holding 0 next to
/// one holding 1: the read is four bytes, as declared. Reading a global
/// with no declared type as eight bytes made this branch taken.
#[test]
fn a_global_is_read_at_its_declared_width() {
    let image_byte = |addr: u64| Some(if addr == 0x5004 { 1 } else { 0 });
    let globals: HashMap<String, u64> = [("g".to_string(), 0x5000)].into_iter().collect();
    let types: HashMap<String, NirType> = [("g".to_string(), u32_ty())].into_iter().collect();
    let body = vec![
        HirStmt::If {
            origin: Default::default(),
            cond: HirExpr::Var("g".to_string()),
            then_body: vec![HirStmt::Return(
                Some(HirExpr::Const(1, u32_ty())),
                Default::default(),
            )],
            else_body: vec![],
        },
        HirStmt::Return(Some(HirExpr::Const(0, u32_ty())), Default::default()),
    ];
    let world = World {
        backing: Some(&image_byte),
        globals: Some(&globals),
        global_types: Some(&types),
        ..World::default()
    };
    assert_eq!(
        run_hir(&body, &[], &[], &[], &world).expect("run").ret,
        Some(0)
    );
    // Control: with no declared type the read is refused, not guessed.
    let untyped = World {
        global_types: None,
        ..world
    };
    assert!(run_hir(&body, &[], &[], &[], &untyped).is_err());
}

/// `*p = 1; exit(0); return 5;`: the run stops at the call that does not
/// return, as the machine's does, and keeps the store made before it.
#[test]
fn a_call_that_does_not_return_ends_the_run_and_keeps_earlier_stores() {
    let returns = |_| 0;
    let flow = crate::call_sites::MachineFlow {
        calls: [(0x200, None)].into_iter().collect(),
        ..Default::default()
    };
    let body = vec![
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Deref {
                ptr: Box::new(HirExpr::Const(0x6000, u32_ty())),
                ty: u32_ty(),
            },
            rhs: HirExpr::Const(1, u32_ty()),
        },
        HirStmt::Expr(call_at(0x200, "exit"), Default::default()),
        HirStmt::Return(Some(HirExpr::Const(5, u32_ty())), Default::default()),
    ];
    let world = World {
        call_return: Some(&returns),
        flow: Some(&flow),
        ..World::default()
    };
    let run = run_hir(&body, &[], &[], &[], &world).expect("run");
    assert!(run.ended_in_no_return);
    assert_eq!(run.ret, None);
    assert_eq!(run.writes.get(&0x6000), Some(&1));
    // Control: a call that returns lets the body go on to its return.
    let returning = World {
        flow: None,
        ..world
    };
    let run = run_hir(&body, &[], &[], &[], &returning).expect("run");
    assert!(!run.ended_in_no_return);
    assert_eq!(run.ret, Some(5));
}

/// glibc's `error(status, ...)` exits unless `status`, an `int`, is zero: the
/// argument of this call decides, not the callee.
#[test]
fn a_call_that_exits_on_a_nonzero_status_ends_the_run_only_with_one() {
    let returns = |_| 0;
    let flow = crate::call_sites::MachineFlow {
        calls: [(0x200, Some(0x205))].into_iter().collect(),
        status_exits: [0x200].into_iter().collect(),
        ..Default::default()
    };
    let world = World {
        call_return: Some(&returns),
        flow: Some(&flow),
        ..World::default()
    };
    let run_with = |status: i64| {
        let mut call = call_at(0x200, "error");
        if let HirExpr::Call { args, .. } = &mut call {
            args.push(HirExpr::Const(status, u32_ty()));
        }
        let body = vec![
            HirStmt::Expr(call, Default::default()),
            HirStmt::Return(Some(HirExpr::Const(5, u32_ty())), Default::default()),
        ];
        run_hir(&body, &[], &[], &[], &world).expect("run")
    };
    let exits = run_with(2);
    assert!(exits.ended_in_no_return);
    assert_eq!(exits.ret, None);
    let returns = run_with(0);
    assert!(!returns.ended_in_no_return);
    assert_eq!(returns.ret, Some(5));
}

/// `uint % 256` is unsigned in C whatever IR type the constant carries: it
/// prints as a bare `256`, an `int`. Refusing it drops a checkable body.
#[test]
fn divmod_types_a_constant_as_the_literal_it_prints_as() {
    use fission_midend_core::ir::HirBinaryOp::Mod;
    let i64_ty = NirType::Int {
        bits: 64,
        signed: true,
    };
    let divisors = [
        HirExpr::Const(256, i64_ty),
        HirExpr::Cast {
            ty: u32_ty(),
            expr: Box::new(HirExpr::Const(256, u32_ty())),
        },
    ];
    let mut x = local("x");
    x.ty = u32_ty();
    for rhs in divisors {
        let body = vec![HirStmt::Return(
            Some(HirExpr::Binary {
                op: Mod,
                lhs: Box::new(HirExpr::Var("x".to_owned())),
                rhs: Box::new(rhs),
                ty: u32_ty(),
            }),
            Default::default(),
        )];
        let run = run_hir(&body, &[x.clone()], &[], &[0xffff_ff07], &World::default()).unwrap();
        assert_eq!(run.ret, Some(7));
    }
}

#[test]
fn divmod_rejects_node_signedness_that_disagrees_with_operands() {
    use fission_midend_core::ir::HirBinaryOp::{Div, Mod};
    let i32_ty = NirType::Int {
        bits: 32,
        signed: true,
    };
    for op in [Div, Mod] {
        for rhs_ty in [i32_ty.clone(), u32_ty()] {
            let body = vec![HirStmt::Return(
                Some(HirExpr::Binary {
                    op,
                    lhs: Box::new(HirExpr::Cast {
                        ty: i32_ty.clone(),
                        expr: Box::new(HirExpr::Const(-5, i32_ty.clone())),
                    }),
                    rhs: Box::new(HirExpr::Const(1048576, rhs_ty)),
                    ty: u32_ty(),
                }),
                Default::default(),
            )];
            let err = run_hir(&body, &[], &[], &[], &World::default())
                .expect_err("must not certify unsigned operation over signed C operands");
            assert!(err.to_string().contains("signedness disagrees"), "{err}");
        }
        let body = vec![HirStmt::Return(
            Some(HirExpr::Binary {
                op,
                lhs: Box::new(HirExpr::Const(-7, i32_ty.clone())),
                rhs: Box::new(HirExpr::Const(4, i32_ty.clone())),
                ty: i32_ty.clone(),
            }),
            Default::default(),
        )];
        let expected = if op == Div { -1 } else { -3 };
        assert_eq!(
            run_hir(&body, &[], &[], &[], &World::default())
                .unwrap()
                .ret,
            Some(expected)
        );
    }
}

#[test]
fn divmod_common_type_matches_integer_promotions() {
    let int = |bits, signed| NirType::Int { bits, signed };
    assert_eq!(
        divmod_operand_type(&int(8, false), &int(16, false)),
        Some((32, true))
    );
    assert_eq!(
        divmod_operand_type(&int(32, true), &int(32, false)),
        Some((32, false))
    );
    assert_eq!(
        divmod_operand_type(&int(64, true), &int(32, false)),
        Some((64, true))
    );
    assert_eq!(
        divmod_operand_type(&int(32, true), &int(64, false)),
        Some((64, false))
    );
    assert_eq!(
        divmod_operand_type(&NirType::Unknown, &int(32, false)),
        None
    );
}

#[test]
fn signed_sub_64_div_mod_and_mixed_sign_eq_ne_use_operand_width() {
    let i32_ty = || NirType::Int {
        bits: 32,
        signed: true,
    };
    let i64_ty = || NirType::Int {
        bits: 64,
        signed: true,
    };
    let eval_one =
        |op: fission_midend_core::ir::HirBinaryOp, l: HirExpr, r: HirExpr, ty: NirType| {
            let body = vec![HirStmt::Return(
                Some(HirExpr::Binary {
                    op,
                    lhs: Box::new(l),
                    rhs: Box::new(r),
                    ty,
                }),
                Default::default(),
            )];
            run_hir(&body, &[], &[], &[], &World::default())
                .expect("run")
                .ret
        };

    // Signed 32-bit div/mod when operands come from unsigned-stored u32 bit patterns
    // (`0xFFFF_FFFF` -> `-1` as i32) or trigger 32-bit `i32::MIN / -1` without panicking.
    assert_eq!(
        eval_one(
            fission_midend_core::ir::HirBinaryOp::Div,
            HirExpr::Cast {
                ty: i32_ty(),
                expr: Box::new(HirExpr::Const(-6, u32_ty()))
            },
            HirExpr::Const(2, i32_ty()),
            i32_ty(),
        ),
        Some(-3)
    );
    assert_eq!(
        eval_one(
            fission_midend_core::ir::HirBinaryOp::Mod,
            HirExpr::Cast {
                ty: i32_ty(),
                expr: Box::new(HirExpr::Const(-7, u32_ty()))
            },
            HirExpr::Const(4, i32_ty()),
            i32_ty(),
        ),
        Some(-3)
    );
    assert_eq!(
        eval_one(
            fission_midend_core::ir::HirBinaryOp::Div,
            HirExpr::Const(i64::MIN, i64_ty()),
            HirExpr::Const(-1, i64_ty()),
            i64_ty(),
        ),
        Some(i64::MIN)
    );

    // A wider right operand: C converts both to it, so `(int)-1` is
    // `-1LL`, not `0xFFFFFFFFLL`, and the comparison is false. Masking
    // to the left operand's width called it true.
    assert_eq!(
        eval_one(
            fission_midend_core::ir::HirBinaryOp::Eq,
            HirExpr::Const(-1, i32_ty()),
            HirExpr::Const(0xFFFF_FFFF, i64_ty()),
            NirType::Bool,
        ),
        Some(0)
    );
    assert_eq!(
        eval_one(
            fission_midend_core::ir::HirBinaryOp::Lt,
            HirExpr::Const(0xFFFF_FFFFu32 as i64, u32_ty()),
            HirExpr::Const(
                0x1_0000_0000,
                NirType::Int {
                    bits: 64,
                    signed: false
                }
            ),
            NirType::Bool,
        ),
        Some(1),
        "0xFFFFFFFFu < 0x100000000ull"
    );
    assert_eq!(
        eval_one(
            fission_midend_core::ir::HirBinaryOp::SLt,
            HirExpr::Const(5, i32_ty()),
            HirExpr::Const(0x1_0000_0000, i64_ty()),
            NirType::Bool,
        ),
        Some(1),
        "5 < 0x100000000LL"
    );

    // Mixed signed/unsigned 32-bit equality compares masked 32-bit values (`-1_i32 == 0xFFFF_FFFF_u32`).
    assert_eq!(
        eval_one(
            fission_midend_core::ir::HirBinaryOp::Eq,
            HirExpr::Const(-1, i32_ty()),
            HirExpr::Const(0xFFFF_FFFFu32 as i64, u32_ty()),
            NirType::Bool,
        ),
        Some(1)
    );
    assert_eq!(
        eval_one(
            fission_midend_core::ir::HirBinaryOp::Ne,
            HirExpr::Const(-1, i32_ty()),
            HirExpr::Const(0xFFFF_FFFFu32 as i64, u32_ty()),
            NirType::Bool,
        ),
        Some(0)
    );
}

/// `bump(&x)` hands a callee the whole object; `*(&x + i)` can name any
/// byte beside it. Only the second makes the locals around `x` part of
/// the frame the tree reads.
#[test]
fn an_address_that_is_not_a_whole_call_argument_reaches_the_frame() {
    let addr = || HirExpr::AddressOfLocal("x".to_string());
    let call = HirStmt::Expr(
        HirExpr::Call {
            origin: None,
            target: "bump".to_string(),
            args: vec![addr()],
            ty: u32_ty(),
        },
        Default::default(),
    );
    assert!(!hir_local_addresses_reach_frame(&[call], &[local("x")]));

    let indexed = HirStmt::Return(
        Some(HirExpr::Load {
            ptr: Box::new(add(addr(), var("i"), u32_ty())),
            ty: u32_ty(),
        }),
        Default::default(),
    );
    assert!(hir_local_addresses_reach_frame(&[indexed], &[local("x")]));

    let stored = assign("p", addr());
    assert!(hir_local_addresses_reach_frame(&[stored], &[local("x")]));
}

/// A declared local the body reads and never assigns holds a value from
/// outside the tree; one it assigns first, or declares with a value, does
/// not.
#[test]
fn a_local_only_read_is_read_unassigned() {
    let func = HirFunction {
        name: "f".to_string(),
        params: vec![],
        locals: vec![local("never"), local("first")],
        body: vec![
            assign("first", HirExpr::Const(1, u32_ty())),
            HirStmt::Return(
                Some(add(var("never"), var("first"), u32_ty())),
                Default::default(),
            ),
        ],
        ..HirFunction::default()
    };
    assert_eq!(hir_read_unassigned_locals(&func), vec!["never".to_string()]);
}

/// `return rax;` in a function nobody reads a result from: the register
/// is not evaluated, so one nothing bound is no error; a call in the
/// returned expression still happens.
#[test]
fn a_returned_value_nobody_observes_is_not_evaluated() {
    let read = [HirStmt::Return(Some(var("rax")), Default::default())];
    assert!(interpret_hir(&read, &[], &[], &[]).is_err());
    assert_eq!(
        interpret_hir_discarding_return(&read, &[], &[], &[]).expect("value is discarded"),
        None
    );

    let call = [HirStmt::Return(
        Some(HirExpr::Call {
            origin: None,
            target: "user_op".to_string(),
            args: vec![],
            ty: u32_ty(),
        }),
        Default::default(),
    )];
    assert!(
        interpret_hir_discarding_return(&call, &[], &[], &[]).is_err(),
        "the call is still made, and a stub-less call is refused"
    );
}

#[test]
fn big_endian_world_reads_and_writes_bytes_in_msb_first_order() {
    let ptr_u32 = NirType::Ptr(Box::new(u32_ty()));
    let body = vec![
        HirStmt::Assign {
            origin: Default::default(),
            lhs: HirLValue::Deref {
                ptr: Box::new(HirExpr::Const(0x2000, ptr_u32.clone())),
                ty: u32_ty(),
            },
            rhs: HirExpr::Const(0x1234_5678, u32_ty()),
        },
        HirStmt::Return(
            Some(HirExpr::Load {
                ptr: Box::new(HirExpr::Const(0x1000, ptr_u32)),
                ty: u32_ty(),
            }),
            Default::default(),
        ),
    ];
    let world = World {
        address_bits: Some(64),
        big_endian: true,
        image: &[
            (0x1000, 0x00),
            (0x1001, 0x00),
            (0x1002, 0x00),
            (0x1003, 0x0b),
        ],
        ..World::default()
    };
    let run = run_hir(&body, &[], &[], &[], &world).expect("big-endian run");
    assert_eq!(run.ret, Some(11));
    assert_eq!(run.writes.get(&0x2000), Some(&0x12));
    assert_eq!(run.writes.get(&0x2001), Some(&0x34));
    assert_eq!(run.writes.get(&0x2002), Some(&0x56));
    assert_eq!(run.writes.get(&0x2003), Some(&0x78));
}
