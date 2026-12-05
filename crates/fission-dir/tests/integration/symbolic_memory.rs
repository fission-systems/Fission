//! The symbolic tier's pointer values and read-only memory
//! (`SymbolicVerificationOptions::pointer_bits`, `lower_sym::SharedMemory`).
//!
//! Each property is shown together with the near miss that must not pass:
//! a read at another address, a stride of the wrong size, a read hoisted
//! above the check that guards it, pointer arithmetic at the wrong width.

use std::rc::Rc;

use fission_dir::product::{AssumptionKind, UnresolvedEffectKind};
use fission_dir::report::UnsupportedReason;
use fission_dir::symbolic::{
    SymbolicEquivalenceReport, SymbolicOutcome, SymbolicVerificationOptions,
    check_symbolic_equivalence_with_options,
};
use fission_midend_core::ir::{
    HirBinaryOp, HirExpr, HirFunction, HirLValue, HirStmt, NirBinding, NirBindingOrigin, NirType,
};
use fission_midend_prehir::{
    PreHirBinaryOp, PreHirBinding, PreHirExpr, PreHirFunction, PreHirStmt,
};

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
    NirType::Ptr(Box::new(i32_ty()))
}

/// `uint8_t *`: the one pointer type whose `p + n` adds `n` bytes.
fn byte_ptr_ty() -> NirType {
    NirType::Ptr(Box::new(NirType::Int {
        bits: 8,
        signed: false,
    }))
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

fn pbin(op: PreHirBinaryOp, lhs: PreHirExpr, rhs: PreHirExpr, ty: NirType) -> PreHirExpr {
    PreHirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty,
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

fn pload(ptr: PreHirExpr, ty: NirType) -> PreHirExpr {
    PreHirExpr::Load {
        ptr: Box::new(ptr),
        ty,
    }
}

fn hload(ptr: HirExpr, ty: NirType) -> HirExpr {
    HirExpr::Load {
        ptr: Box::new(ptr),
        ty,
    }
}

fn hoffset(base: HirExpr, offset: i64) -> HirExpr {
    HirExpr::PtrOffset {
        base: Box::new(base),
        offset,
    }
}

fn pret(e: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Return(Some(e), Default::default())
}

fn hret(e: HirExpr) -> HirStmt {
    HirStmt::Return(Some(e), Default::default())
}

fn pre_fn(
    ret: NirType,
    params: Vec<PreHirBinding>,
    locals: Vec<PreHirBinding>,
    body: Vec<PreHirStmt>,
) -> PreHirFunction {
    PreHirFunction {
        return_type: ret,
        params,
        locals,
        body,
        ..Default::default()
    }
}

fn hir_fn(
    ret: NirType,
    params: Vec<NirBinding>,
    locals: Vec<NirBinding>,
    body: Vec<HirStmt>,
) -> HirFunction {
    HirFunction {
        return_type: ret,
        params,
        locals,
        body,
        ..Default::default()
    }
}

fn check(
    pre: &PreHirFunction,
    hir: &HirFunction,
    pointer_bits: Option<u32>,
) -> SymbolicEquivalenceReport {
    check_symbolic_equivalence_with_options(
        pre,
        hir,
        SymbolicVerificationOptions {
            pointer_bits,
            ..SymbolicVerificationOptions::default()
        },
    )
}

fn assert_equivalent(report: &SymbolicEquivalenceReport, what: &str) {
    assert_eq!(
        report.outcome,
        SymbolicOutcome::Equivalent,
        "{what}: {:?}",
        report.evidence.detail
    );
}

/// Not proved, and -- because the memory model is looser than the machine --
/// not called a divergence either.
fn assert_inconclusive(report: &SymbolicEquivalenceReport, what: &str) {
    assert!(
        matches!(report.outcome, SymbolicOutcome::Inconclusive { .. }),
        "{what}: expected Inconclusive, got {:?}",
        report.outcome
    );
}

/// `int f(int *p) { return *p; }` on PreHIR's side.
fn pre_read_p() -> PreHirFunction {
    pre_fn(
        i32_ty(),
        vec![pre_bind("p", ptr_ty(), Some(0))],
        vec![],
        vec![pret(pload(pv("p"), i32_ty()))],
    )
}

fn hir_returning(e: HirExpr) -> HirFunction {
    hir_fn(
        i32_ty(),
        vec![hir_bind("p", ptr_ty(), Some(0))],
        vec![],
        vec![hret(e)],
    )
}

#[test]
fn pointers_and_reads_are_refused_without_a_pointer_width() {
    let report = check(
        &pre_read_p(),
        &hir_returning(hload(hv("p"), i32_ty())),
        None,
    );
    assert_eq!(
        report.outcome,
        SymbolicOutcome::Unsupported(UnsupportedReason::UnsupportedType(
            "symbolic tier does not model pointer types"
        ))
    );
    // Control: the same pair with the width given is proved.
    assert_equivalent(
        &check(
            &pre_read_p(),
            &hir_returning(hload(hv("p"), i32_ty())),
            Some(64),
        ),
        "*p vs *p",
    );
}

#[test]
fn the_same_read_written_three_ways_is_proved() {
    let field = HirExpr::FieldAccess {
        base: Box::new(hv("p")),
        field_name: "f0".to_string(),
        offset: 0,
        ty: i32_ty(),
    };
    let index = HirExpr::Index {
        base: Box::new(hv("p")),
        index: Box::new(HirExpr::Const(0, i64_ty())),
        elem_ty: i32_ty(),
    };
    for (what, hir_read) in [("p->f0", field), ("p[0]", index)] {
        let report = check(&pre_read_p(), &hir_returning(hir_read), Some(64));
        assert_equivalent(&report, what);
        // Memory is an assumption the proof rests on, and says so.
        assert!(
            report
                .evidence
                .assumptions
                .iter()
                .any(|a| a.kind == AssumptionKind::Memory),
            "{what}: no memory assumption recorded: {:?}",
            report.evidence.assumptions
        );
    }
}

/// The read's address is part of what is compared: a read HIR makes
/// somewhere PreHIR does not is never proved, and is named as such.
fn assert_extra_read(report: &SymbolicEquivalenceReport, what: &str) {
    assert_inconclusive(report, what);
    assert!(
        report
            .evidence
            .unresolved_effects
            .iter()
            .any(|e| e.kind == UnresolvedEffectKind::MemoryAlias),
        "{what}: the extra read is not named: {:?}",
        report.evidence.unresolved_effects
    );
}

#[test]
fn a_read_at_another_address_or_width_is_not_proved() {
    // `*(p + 4)` is another int.
    assert_extra_read(
        &check(
            &pre_read_p(),
            &hir_returning(hload(hoffset(hv("p"), 4), i32_ty())),
            Some(64),
        ),
        "*p vs *(p+4)",
    );
    // So is a field at offset 4.
    let field4 = HirExpr::FieldAccess {
        base: Box::new(hv("p")),
        field_name: "f4".to_string(),
        offset: 4,
        ty: i32_ty(),
    };
    assert_extra_read(
        &check(&pre_read_p(), &hir_returning(field4), Some(64)),
        "p->f4",
    );
    // And a read of another width at the same address.
    assert_extra_read(
        &check(
            &pre_read_p(),
            &hir_returning(hload(hv("p"), i64_ty())),
            Some(64),
        ),
        "*(int*)p vs *(long*)p",
    );
}

/// The same read, then a different value: the solver finds memory contents
/// on which the two differ, but over a model looser than the machine that is
/// not a counterexample, so it is not reported as a divergence.
#[test]
fn a_model_over_free_memory_is_not_called_a_divergence() {
    let plus_one = hbin(
        HirBinaryOp::Add,
        hload(hv("p"), i32_ty()),
        HirExpr::Const(1, i32_ty()),
        i32_ty(),
    );
    let report = check(&pre_read_p(), &hir_returning(plus_one), Some(64));
    assert_inconclusive(&report, "*p vs *p + 1");
    let SymbolicOutcome::Inconclusive { reason } = &report.outcome else {
        unreachable!()
    };
    assert!(
        reason.contains("memory model is looser than the machine"),
        "{reason}"
    );
}

/// `p[i]` is the int at `p + 4*i`, `i` extended by its own signedness.
#[test]
fn index_scales_by_the_element_size_and_extends_the_index_by_its_sign() {
    // PreHIR's `p + 4*i` adds bytes: `p` is a byte pointer there.
    let params_pre = || {
        vec![
            pre_bind("p", byte_ptr_ty(), Some(0)),
            pre_bind("i", i32_ty(), Some(1)),
        ]
    };
    let pre_with_stride = |stride: i64| {
        let scaled = pbin(
            PreHirBinaryOp::Mul,
            PreHirExpr::Cast {
                ty: i64_ty(),
                expr: Box::new(pv("i")),
            },
            PreHirExpr::Const(stride, i64_ty()),
            i64_ty(),
        );
        pre_fn(
            i32_ty(),
            params_pre(),
            vec![],
            vec![pret(pload(
                pbin(PreHirBinaryOp::Add, pv("p"), scaled, byte_ptr_ty()),
                i32_ty(),
            ))],
        )
    };
    let hir = hir_fn(
        i32_ty(),
        vec![
            hir_bind("p", ptr_ty(), Some(0)),
            hir_bind("i", i32_ty(), Some(1)),
        ],
        vec![],
        vec![hret(HirExpr::Index {
            base: Box::new(hv("p")),
            index: Box::new(hv("i")),
            elem_ty: i32_ty(),
        })],
    );
    assert_equivalent(
        &check(&pre_with_stride(4), &hir, Some(64)),
        "p + 4*i vs p[i]",
    );
    assert_extra_read(
        &check(&pre_with_stride(8), &hir, Some(64)),
        "p + 8*i vs p[i]",
    );

    // An index zero-extended where the IR says signed is another address
    // for every negative `i`.
    let pre_zext = {
        let mut f = pre_with_stride(4);
        let PreHirStmt::Return(Some(PreHirExpr::Load { ptr, .. }), _) = &mut f.body[0] else {
            unreachable!()
        };
        let PreHirExpr::Binary { rhs, .. } = ptr.as_mut() else {
            unreachable!()
        };
        let PreHirExpr::Binary { lhs, .. } = rhs.as_mut() else {
            unreachable!()
        };
        **lhs = PreHirExpr::Cast {
            ty: i64_ty(),
            expr: Box::new(PreHirExpr::Cast {
                ty: NirType::Int {
                    bits: 32,
                    signed: false,
                },
                expr: Box::new(pv("i")),
            }),
        };
        f
    };
    assert_extra_read(&check(&pre_zext, &hir, Some(64)), "p + 4*zext(i) vs p[i]");
}

/// `if (p == 0) return 0; return *p;` against HIR that reads `*p` first.
#[test]
fn a_read_hoisted_above_its_null_check_is_not_proved() {
    let null_check_pre = || {
        pbin(
            PreHirBinaryOp::Eq,
            pv("p"),
            PreHirExpr::Const(0, ptr_ty()),
            NirType::Bool,
        )
    };
    let null_check_hir = || {
        hbin(
            HirBinaryOp::Eq,
            hv("p"),
            HirExpr::Const(0, ptr_ty()),
            NirType::Bool,
        )
    };
    let pre = pre_fn(
        i32_ty(),
        vec![pre_bind("p", ptr_ty(), Some(0))],
        vec![],
        vec![
            PreHirStmt::If {
                cond: null_check_pre(),
                then_body: Rc::new(vec![pret(PreHirExpr::Const(0, i32_ty()))]),
                else_body: Rc::new(vec![]),
                origin: Default::default(),
            },
            pret(pload(pv("p"), i32_ty())),
        ],
    );
    let hoisted = hir_fn(
        i32_ty(),
        vec![hir_bind("p", ptr_ty(), Some(0))],
        vec![hir_bind("t", i32_ty(), None)],
        vec![
            HirStmt::Assign {
                lhs: HirLValue::Var("t".to_string()),
                rhs: hload(hv("p"), i32_ty()),
                origin: Default::default(),
            },
            HirStmt::If {
                cond: null_check_hir(),
                then_body: vec![hret(HirExpr::Const(0, i32_ty()))],
                else_body: vec![],
                origin: Default::default(),
            },
            hret(hv("t")),
        ],
    );
    assert_extra_read(&check(&pre, &hoisted, Some(64)), "hoisted read");

    // Control: the read kept below the check, written as `p ? *p : 0`
    // rather than an `if`, is the same read on the same inputs.
    let select = hir_returning(HirExpr::Select {
        cond: Box::new(hbin(
            HirBinaryOp::Ne,
            hv("p"),
            HirExpr::Const(0, ptr_ty()),
            NirType::Bool,
        )),
        then_expr: Box::new(hload(hv("p"), i32_ty())),
        else_expr: Box::new(HirExpr::Const(0, i32_ty())),
        ty: i32_ty(),
    });
    assert_equivalent(&check(&pre, &select, Some(64)), "guarded read as ?:");
}

/// `p != 0 && *p != 0`: the read happens only when `p != 0`.
#[test]
fn the_right_operand_of_a_short_circuit_reads_only_when_it_runs() {
    let pre_nonnull = pbin(
        PreHirBinaryOp::Ne,
        pv("p"),
        PreHirExpr::Const(0, ptr_ty()),
        NirType::Bool,
    );
    let pre_deref_nonzero = pbin(
        PreHirBinaryOp::Ne,
        pload(pv("p"), i32_ty()),
        PreHirExpr::Const(0, i32_ty()),
        NirType::Bool,
    );
    let pre = pre_fn(
        NirType::Bool,
        vec![pre_bind("p", ptr_ty(), Some(0))],
        vec![],
        vec![pret(pbin(
            PreHirBinaryOp::LogicalAnd,
            pre_nonnull,
            pre_deref_nonzero,
            NirType::Bool,
        ))],
    );
    let nonnull = || {
        hbin(
            HirBinaryOp::Ne,
            hv("p"),
            HirExpr::Const(0, ptr_ty()),
            NirType::Bool,
        )
    };
    let deref_nonzero = || {
        hbin(
            HirBinaryOp::Ne,
            hload(hv("p"), i32_ty()),
            HirExpr::Const(0, i32_ty()),
            NirType::Bool,
        )
    };
    let hir_with = |lhs: HirExpr, rhs: HirExpr| {
        hir_fn(
            NirType::Bool,
            vec![hir_bind("p", ptr_ty(), Some(0))],
            vec![],
            vec![hret(hbin(HirBinaryOp::LogicalAnd, lhs, rhs, NirType::Bool))],
        )
    };
    assert_equivalent(
        &check(&pre, &hir_with(nonnull(), deref_nonzero()), Some(64)),
        "p && *p",
    );
    // `*p && p` has the same value everywhere but reads through null.
    assert_extra_read(
        &check(&pre, &hir_with(deref_nonzero(), nonnull()), Some(64)),
        "*p && p",
    );
}

/// `(p + 0xffffffff) == (p - 1)` holds only where addresses wrap at 32 bits.
#[test]
fn pointer_arithmetic_wraps_at_the_target_width() {
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let pre = pre_fn(
        NirType::Bool,
        vec![pre_bind("p", byte_ptr_ty(), Some(0))],
        vec![],
        vec![pret(pbin(
            PreHirBinaryOp::Eq,
            pbin(
                PreHirBinaryOp::Add,
                pv("p"),
                PreHirExpr::Const(0xffff_ffff, u32_ty.clone()),
                byte_ptr_ty(),
            ),
            pbin(
                PreHirBinaryOp::Sub,
                pv("p"),
                PreHirExpr::Const(1, u32_ty),
                byte_ptr_ty(),
            ),
            NirType::Bool,
        ))],
    );
    let always = hir_fn(
        NirType::Bool,
        vec![hir_bind("p", ptr_ty(), Some(0))],
        vec![],
        vec![hret(HirExpr::Const(1, NirType::Bool))],
    );
    assert_equivalent(&check(&pre, &always, Some(32)), "32-bit addresses");
    let at_64 = check(&pre, &always, Some(64));
    assert!(
        !matches!(at_64.outcome, SymbolicOutcome::Equivalent),
        "64-bit addresses do not wrap at 2^32: {:?}",
        at_64.outcome
    );
}

#[test]
fn stores_and_struct_values_stay_refused() {
    let store = hir_fn(
        i32_ty(),
        vec![hir_bind("p", ptr_ty(), Some(0))],
        vec![],
        vec![
            HirStmt::Assign {
                lhs: HirLValue::Deref {
                    ptr: Box::new(hv("p")),
                    ty: i32_ty(),
                },
                rhs: HirExpr::Const(1, i32_ty()),
                origin: Default::default(),
            },
            hret(hload(hv("p"), i32_ty())),
        ],
    );
    assert!(
        matches!(
            check(&pre_read_p(), &store, Some(64)).outcome,
            SymbolicOutcome::Unsupported(_)
        ),
        "a store is refused"
    );

    // A member of a struct value has no address to read.
    let pre_value = pre_fn(
        i32_ty(),
        vec![pre_bind("s", i64_ty(), Some(0))],
        vec![],
        vec![pret(PreHirExpr::FieldAccess {
            base: Box::new(pv("s")),
            field_name: "f0".to_string(),
            offset: 0,
            ty: i32_ty(),
        })],
    );
    let hir_value = hir_fn(
        i32_ty(),
        vec![hir_bind("s", i64_ty(), Some(0))],
        vec![],
        vec![hret(hload(hv("s"), i32_ty()))],
    );
    assert!(
        matches!(
            check(&pre_value, &hir_value, Some(64)).outcome,
            SymbolicOutcome::Unsupported(_)
        ),
        "member access on a value is refused"
    );
}

/// `p + 4` on an `int *` is 16 bytes on in the printed C; this tier adds
/// bytes, so it refuses the addition rather than read it as `+4` bytes. A
/// byte-pointer `+4` against it must not be proved: the two read different
/// ints. The same addition on a `uint8_t *` is four bytes, and is proved.
#[test]
fn pointer_arithmetic_on_a_wide_element_is_not_read_as_bytes() {
    let pre = pre_fn(
        i32_ty(),
        vec![pre_bind("p", byte_ptr_ty(), Some(0))],
        vec![],
        vec![pret(pload(
            pbin(
                PreHirBinaryOp::Add,
                pv("p"),
                PreHirExpr::Const(4, i64_ty()),
                byte_ptr_ty(),
            ),
            i32_ty(),
        ))],
    );
    let hir_with = |p_ty: NirType| {
        hir_fn(
            i32_ty(),
            vec![hir_bind("p", p_ty.clone(), Some(0))],
            vec![],
            vec![hret(hload(
                hbin(HirBinaryOp::Add, hv("p"), HirExpr::Const(4, i64_ty()), p_ty),
                i32_ty(),
            ))],
        )
    };

    let int_step = check(&pre, &hir_with(ptr_ty()), Some(64));
    assert!(
        !matches!(int_step.outcome, SymbolicOutcome::Equivalent),
        "*(p + 4) on int * is p + 16 bytes, not p + 4: {:?}",
        int_step.outcome
    );
    assert!(
        matches!(int_step.outcome, SymbolicOutcome::Unsupported(_)),
        "refused, not guessed: {:?}",
        int_step.outcome
    );
    assert_equivalent(
        &check(&pre, &hir_with(byte_ptr_ty()), Some(64)),
        "*(p + 4) on uint8_t * is p + 4 bytes",
    );

    // A select whose annotation is an integer is still a pointer in the
    // printed C when an arm is one: the step on it scales too.
    let select_step = hir_fn(
        i32_ty(),
        vec![hir_bind("p", ptr_ty(), Some(0))],
        vec![],
        vec![hret(hload(
            hbin(
                HirBinaryOp::Add,
                HirExpr::Select {
                    cond: Box::new(HirExpr::Const(1, NirType::Bool)),
                    then_expr: Box::new(hv("p")),
                    else_expr: Box::new(hv("p")),
                    ty: i64_ty(),
                },
                HirExpr::Const(4, i64_ty()),
                i64_ty(),
            ),
            i32_ty(),
        ))],
    );
    assert!(
        !matches!(
            check(&pre, &select_step, Some(64)).outcome,
            SymbolicOutcome::Equivalent
        ),
        "a step on an int-typed select over int * scales in the printed C"
    );
}
