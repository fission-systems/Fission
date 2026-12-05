//! The flag intrinsics (`__carry`, `__scarry`, `__sborrow`, `__popcount`)
//! at the symbolic tier, through the solver: the identities a compiler's
//! flag tests rest on are proved, and their near misses are not.

use fission_dir::symbolic::{SymbolicOutcome, check_symbolic_equivalence_report};
use fission_midend_core::ir::{
    HirBinaryOp, HirExpr, HirFunction, HirStmt, NirBinding, NirBindingOrigin, NirType,
};
use fission_midend_prehir::{
    PreHirBinaryOp, PreHirBinding, PreHirExpr, PreHirFunction, PreHirStmt,
};

fn int(bits: u32, signed: bool) -> NirType {
    NirType::Int { bits, signed }
}

fn pre_param(name: &str, ty: NirType, slot: usize) -> PreHirBinding {
    PreHirBinding {
        name: name.to_string(),
        ty,
        surface_type_name: None,
        origin: Some(NirBindingOrigin::ParamIndex(slot)),
        initializer: None,
    }
}

fn hir_param(name: &str, ty: NirType, slot: usize) -> NirBinding {
    NirBinding {
        name: name.to_string(),
        ty,
        surface_type_name: None,
        origin: Some(NirBindingOrigin::ParamIndex(slot)),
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

fn pcall(target: &str, args: Vec<PreHirExpr>, ty: NirType) -> PreHirExpr {
    PreHirExpr::Call {
        origin: None,
        target: target.to_string(),
        args,
        ty,
    }
}

/// `f(a, b)` over two parameters of `ty`, returning `Bool`.
fn pair(ty: NirType, pre_body: PreHirExpr, hir_body: HirExpr) -> (PreHirFunction, HirFunction) {
    let pre = PreHirFunction {
        return_type: NirType::Bool,
        params: vec![pre_param("a", ty.clone(), 0), pre_param("b", ty.clone(), 1)],
        body: vec![PreHirStmt::Return(Some(pre_body), Default::default())],
        ..Default::default()
    };
    let hir = HirFunction {
        return_type: NirType::Bool,
        params: vec![hir_param("a", ty.clone(), 0), hir_param("b", ty, 1)],
        body: vec![HirStmt::Return(Some(hir_body), Default::default())],
        ..Default::default()
    };
    (pre, hir)
}

/// `OF != SF` after `cmp a, b`: `__sborrow(a, b) != ((a - b) < 0)`.
fn signed_less_from_flags(flag: &str, ty: &NirType) -> PreHirExpr {
    let diff = pbin(PreHirBinaryOp::Sub, pv("a"), pv("b"), ty.clone());
    let sign = pbin(
        PreHirBinaryOp::SLt,
        diff,
        PreHirExpr::Const(0, ty.clone()),
        NirType::Bool,
    );
    pbin(
        PreHirBinaryOp::Ne,
        pcall(flag, vec![pv("a"), pv("b")], NirType::Bool),
        sign,
        NirType::Bool,
    )
}

#[test]
fn signed_less_than_from_the_overflow_and_sign_flags_is_proved() {
    let i32_ty = int(32, true);
    let a_lt_b = hbin(HirBinaryOp::SLt, hv("a"), hv("b"), NirType::Bool);
    let (pre, hir) = pair(
        i32_ty.clone(),
        signed_less_from_flags("__sborrow", &i32_ty),
        a_lt_b.clone(),
    );
    assert_eq!(
        check_symbolic_equivalence_report(&pre, &hir).outcome,
        SymbolicOutcome::Equivalent
    );

    // The add-overflow flag in its place is a different test: a genuine
    // counterexample, confirmed by concrete replay (which models the
    // intrinsics by the same contract).
    let (pre, hir) = pair(
        i32_ty.clone(),
        signed_less_from_flags("__scarry", &i32_ty),
        a_lt_b,
    );
    assert!(
        matches!(
            check_symbolic_equivalence_report(&pre, &hir).outcome,
            SymbolicOutcome::Diverged(_)
        ),
        "__scarry is not the borrow flag"
    );
}

#[test]
fn unsigned_carry_is_the_wrapped_sum_below_an_operand() {
    let u64_ty = int(64, false);
    let carry = pcall("__carry", vec![pv("a"), pv("b")], NirType::Bool);
    let wrapped = |rhs: HirExpr| {
        hbin(
            HirBinaryOp::Lt,
            hbin(HirBinaryOp::Add, hv("a"), hv("b"), u64_ty.clone()),
            rhs,
            NirType::Bool,
        )
    };
    let (pre, hir) = pair(u64_ty.clone(), carry.clone(), wrapped(hv("a")));
    assert_eq!(
        check_symbolic_equivalence_report(&pre, &hir).outcome,
        SymbolicOutcome::Equivalent,
        "a + b < a"
    );
    let (pre, hir) = pair(
        u64_ty,
        carry,
        hbin(HirBinaryOp::Lt, hv("b"), hv("a"), NirType::Bool),
    );
    assert!(
        matches!(
            check_symbolic_equivalence_report(&pre, &hir).outcome,
            SymbolicOutcome::Diverged(_)
        ),
        "b < a is not the carry"
    );
}

/// `adc`'s shape: a flag added to a value. The call is an integer operand of
/// the `+` (its type is its return type, as the printer reads it), so the
/// addition is not taken for pointer arithmetic and refused.
#[test]
fn a_flag_added_to_a_value_is_proved() {
    let u64_ty = int(64, false);
    // `a + carry(a, b) == a`: the carry is clear, so `a + b` did not wrap.
    let pre = pbin(
        PreHirBinaryOp::Eq,
        pbin(
            PreHirBinaryOp::Add,
            pv("a"),
            pcall("__carry", vec![pv("a"), pv("b")], u64_ty.clone()),
            u64_ty.clone(),
        ),
        pv("a"),
        NirType::Bool,
    );
    let sum = || hbin(HirBinaryOp::Add, hv("a"), hv("b"), u64_ty.clone());
    let (p, h) = pair(
        u64_ty.clone(),
        pre.clone(),
        hbin(HirBinaryOp::Le, hv("a"), sum(), NirType::Bool),
    );
    assert_eq!(
        check_symbolic_equivalence_report(&p, &h).outcome,
        SymbolicOutcome::Equivalent,
        "a <= a + b"
    );
    // Negative control: the carry itself is the opposite.
    let (p, h) = pair(
        u64_ty.clone(),
        pre,
        hbin(HirBinaryOp::Lt, sum(), hv("a"), NirType::Bool),
    );
    assert!(
        matches!(
            check_symbolic_equivalence_report(&p, &h).outcome,
            SymbolicOutcome::Diverged(_)
        ),
        "a + b < a is the carry, not its absence"
    );
}

/// The second operand is taken at the first one's width: `__carry(a8, b32)`
/// adds `b`'s low byte.
#[test]
fn the_second_operand_is_taken_at_the_first_operands_width() {
    let u8_ty = int(8, false);
    let u32_ty = int(32, false);
    let pre = PreHirFunction {
        return_type: NirType::Bool,
        params: vec![
            pre_param("a", u8_ty.clone(), 0),
            pre_param("b", u32_ty.clone(), 1),
        ],
        body: vec![PreHirStmt::Return(
            Some(pcall("__carry", vec![pv("a"), pv("b")], NirType::Bool)),
            Default::default(),
        )],
        ..Default::default()
    };
    let hir_with = |b: HirExpr| HirFunction {
        return_type: NirType::Bool,
        params: vec![
            hir_param("a", u8_ty.clone(), 0),
            hir_param("b", u32_ty.clone(), 1),
        ],
        body: vec![HirStmt::Return(
            Some(hbin(
                HirBinaryOp::Lt,
                hbin(HirBinaryOp::Add, hv("a"), b, u8_ty.clone()),
                hv("a"),
                NirType::Bool,
            )),
            Default::default(),
        )],
        ..Default::default()
    };
    let low_byte = HirExpr::Cast {
        ty: u8_ty.clone(),
        expr: Box::new(hv("b")),
    };
    assert_eq!(
        check_symbolic_equivalence_report(&pre, &hir_with(low_byte)).outcome,
        SymbolicOutcome::Equivalent
    );
}

#[test]
fn popcount_counts_set_bits_and_wraps_to_its_type() {
    let u8_ty = int(8, false);
    let one_param = |body: PreHirExpr, ret: NirType| PreHirFunction {
        return_type: ret,
        params: vec![pre_param("a", u8_ty.clone(), 0)],
        body: vec![PreHirStmt::Return(Some(body), Default::default())],
        ..Default::default()
    };
    let hir_one = |body: HirExpr, ret: NirType| HirFunction {
        return_type: ret,
        params: vec![hir_param("a", u8_ty.clone(), 0)],
        body: vec![HirStmt::Return(Some(body), Default::default())],
        ..Default::default()
    };
    // `popcount(a) & 1` is the parity of `a`: the xor of its eight bits.
    let u4 = int(4, false);
    let pre = one_param(
        pbin(
            PreHirBinaryOp::And,
            pcall("__popcount", vec![pv("a")], u4.clone()),
            PreHirExpr::Const(1, u4.clone()),
            u4.clone(),
        ),
        u4.clone(),
    );
    let bit = |i: i64| {
        hbin(
            HirBinaryOp::And,
            hbin(
                HirBinaryOp::Shr,
                hv("a"),
                HirExpr::Const(i, u8_ty.clone()),
                u8_ty.clone(),
            ),
            HirExpr::Const(1, u8_ty.clone()),
            u8_ty.clone(),
        )
    };
    let parity = (1..8).fold(bit(0), |acc, i| {
        hbin(HirBinaryOp::Xor, acc, bit(i), u8_ty.clone())
    });
    let parity_u4 = |e: HirExpr| HirExpr::Cast {
        ty: u4.clone(),
        expr: Box::new(e),
    };
    assert_eq!(
        check_symbolic_equivalence_report(&pre, &hir_one(parity_u4(parity), u4.clone())).outcome,
        SymbolicOutcome::Equivalent
    );
    // `popcount(a) & 7 == 0` is not `a == 0`: eight set bits count to 8,
    // whose low three bits are clear.
    let pre = one_param(
        pbin(
            PreHirBinaryOp::Eq,
            pbin(
                PreHirBinaryOp::And,
                pcall("__popcount", vec![pv("a")], u4.clone()),
                PreHirExpr::Const(7, u4.clone()),
                u4.clone(),
            ),
            PreHirExpr::Const(0, u4),
            NirType::Bool,
        ),
        NirType::Bool,
    );
    let a_is_zero = hbin(
        HirBinaryOp::Eq,
        hv("a"),
        HirExpr::Const(0, u8_ty.clone()),
        NirType::Bool,
    );
    assert!(
        matches!(
            check_symbolic_equivalence_report(&pre, &hir_one(a_is_zero, NirType::Bool)).outcome,
            SymbolicOutcome::Diverged(_)
        ),
        "popcount(0xff) & 7 == 0 although 0xff != 0"
    );
}

#[test]
fn a_flag_with_the_wrong_operand_count_or_a_real_call_is_refused() {
    let i32_ty = int(32, true);
    for (target, args) in [
        ("__sborrow", vec![pv("a")]),
        ("strlen", vec![pv("a"), pv("b")]),
    ] {
        let (pre, hir) = pair(
            i32_ty.clone(),
            pcall(target, args, NirType::Bool),
            hbin(HirBinaryOp::SLt, hv("a"), hv("b"), NirType::Bool),
        );
        assert!(
            matches!(
                check_symbolic_equivalence_report(&pre, &hir).outcome,
                SymbolicOutcome::Unsupported(_)
            ),
            "{target}"
        );
    }
}
