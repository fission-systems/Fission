use super::affine::{ExtractedAffine, MAX_AFFINE_OPS, MAX_AFFINE_TERMS};
use super::*;
use crate::ast::{SymExpr, SymNodeId};
use crate::cnf::CnfBuilder;
use crate::sat::SatSolver;
use crate::solver::{SatResult, Solver};
use std::collections::HashMap;

/// Lower a boolean SymExpr (must yield 1 bit) into SAT and check satisfiability.
fn check_sat(expr: SymExpr) -> bool {
    let mut aig = AigManager::new();
    let bits = aig.lower_expr(&expr);
    assert_eq!(bits.len(), 1, "Expected a 1-bit boolean expression");
    let out_lit = bits[0];

    let mut cnf = CnfBuilder::new();
    aig.to_cnf(&mut cnf);

    // Assert the output literal is TRUE
    cnf.assert_lit(out_lit);

    let mut sat = SatSolver::new();
    for clause in &cnf.clauses {
        // add_clause returns false when adding an empty (trivially UNSAT) clause
        if !sat.add_clause(clause.0.clone()) {
            return false;
        }
    }
    sat.solve()
}

#[test]
fn test_const_eq_sat() {
    // 5 == 5  => should fold to Const{val:1} => trivially SAT
    let five_a = SymExpr::new_const(5, 8);
    let five_b = SymExpr::new_const(5, 8);
    let eq = SymExpr::new_eq(five_a, five_b);
    // Constant fold should yield Const { val: 1, size: 1 }
    assert_eq!(eq, SymExpr::Const { val: 1, size: 1 });
    assert!(check_sat(eq));
}

#[test]
fn test_const_eq_unsat() {
    // 5 == 6  => should fold to Const{val:0} => trivially UNSAT
    let five = SymExpr::new_const(5, 8);
    let six = SymExpr::new_const(6, 8);
    let eq = SymExpr::new_eq(five, six);
    assert_eq!(eq, SymExpr::Const { val: 0, size: 1 });
    assert!(!check_sat(eq));
}

#[test]
fn test_var_eq_sat() {
    // x == y  =>  SAT (assign x = y = 0)
    let x = SymExpr::new_var("x", 8);
    let y = SymExpr::new_var("y", 8);
    assert!(check_sat(SymExpr::new_eq(x, y)));
}

#[test]
fn test_add_eq_sat() {
    // x + 5 == 10  =>  SAT (x = 5)
    let x = SymExpr::new_var("x", 8);
    let five = SymExpr::new_const(5, 8);
    let ten = SymExpr::new_const(10, 8);
    let eq = SymExpr::new_eq(SymExpr::new_add(x, five), ten);
    assert!(check_sat(eq));
}

#[test]
fn test_sub_eq_sat() {
    // x - 3 == 7  =>  SAT (x = 10)
    let x = SymExpr::new_var("x", 8);
    let three = SymExpr::new_const(3, 8);
    let seven = SymExpr::new_const(7, 8);
    let eq = SymExpr::new_eq(SymExpr::new_sub(x, three), seven);
    assert!(check_sat(eq));
}

#[test]
fn test_add_const_unsat() {
    // 5 + 5 == 6  =>  constant-folds to 10 == 6 => Const{val:0} => UNSAT
    let five_a = SymExpr::new_const(5, 8);
    let five_b = SymExpr::new_const(5, 8);
    let six = SymExpr::new_const(6, 8);
    let sum = SymExpr::new_add(five_a, five_b);
    let eq = SymExpr::new_eq(sum, six);
    assert!(!check_sat(eq));
}

#[test]
fn test_neq_sat() {
    // x != y  =>  SAT (assign x=0, y=1)
    let x = SymExpr::new_var("x", 8);
    let y = SymExpr::new_var("y", 8);
    assert!(check_sat(SymExpr::new_neq(x, y)));
}

#[test]
fn test_ult_sat() {
    // x < 10 (unsigned)  => SAT (x = 0..9)
    let x = SymExpr::new_var("x", 8);
    let ten = SymExpr::new_const(10, 8);
    assert!(check_sat(SymExpr::Ult(Box::new(x), Box::new(ten))));
}

#[test]
fn test_ult_unsat() {
    // 10 < 10 => UNSAT (constant fold: false)
    let ten_a = SymExpr::new_const(10, 8);
    let ten_b = SymExpr::new_const(10, 8);
    let ult = SymExpr::new_ult(ten_a, ten_b);
    assert_eq!(ult, SymExpr::Const { val: 0, size: 1 });
    assert!(!check_sat(ult));
}

#[test]
fn test_float_fneg_bitblast_width() {
    // FNeg of f32-sorted var → 32 IEEE bits (sign flip is structural).
    let x = SymExpr::new_float_var("fx", 32);
    let neg = SymExpr::FNeg(Box::new(x));
    let mut aig = AigManager::new();
    let bits = aig.lower_expr(&neg);
    assert_eq!(bits.len(), 32, "f32 FNeg must bit-blast to 32 bits");
}

#[test]
fn test_float_fisnan_concrete_unsat() {
    // 1.0 is not NaN → FIsNan folds or bit-blasts to false → UNSAT when asserted.
    let one = SymExpr::Const {
        val: 1.0f32.to_bits() as u64,
        size: 32,
    };
    // Avoid constant-folder path by going through Var + free FIsNan on concrete via fold:
    let folded = SymExpr::new_fisnan(one.clone());
    // new_fisnan on concrete folds: 1.0 is not nan → Const 0
    assert_eq!(folded, SymExpr::Const { val: 0, size: 1 });
    assert!(!check_sat(folded));
}

#[test]
fn symbolic_float_equality_is_satisfiable() {
    let x = SymExpr::new_float_var("a", 32);
    let y = SymExpr::new_float_var("b", 32);
    let eq = SymExpr::FEq(Box::new(x), Box::new(y));
    let mut solver = Solver::new();
    solver.assert(eq);
    assert_eq!(solver.check_sat().expect("check_sat"), SatResult::Sat);
}

#[test]
fn test_float_flt_bitblast_is_bool() {
    // Symbolic float comparisons have a one-bit result.
    let x = SymExpr::new_float_var("p", 32);
    let y = SymExpr::new_float_var("q", 32);
    let lt = SymExpr::FLt(Box::new(x), Box::new(y));
    let mut aig = AigManager::new();
    let bits = aig.lower_expr(&lt);
    assert_eq!(bits.len(), 1);
    // Concrete fold path: 1.0 < 2.0
    let one = SymExpr::Const {
        val: 1.0f32.to_bits() as u64,
        size: 32,
    };
    let two = SymExpr::Const {
        val: 2.0f32.to_bits() as u64,
        size: 32,
    };
    let folded = SymExpr::new_flt(one, two);
    assert_eq!(folded, SymExpr::Const { val: 1, size: 1 });
    assert!(check_sat(folded));
}

#[test]
fn unsupported_float_arithmetic_width_is_unknown() {
    let a = SymExpr::new_float_var("fa", 24);
    let b = SymExpr::new_float_var("fb", 24);
    let sum = SymExpr::FAdd(Box::new(a), Box::new(b));
    let differs_from_zero = SymExpr::Neq(Box::new(sum), Box::new(SymExpr::new_const(0, 24)));
    let mut solver = Solver::new();
    solver.assert(differs_from_zero);
    assert_eq!(solver.check_sat().expect("check_sat"), SatResult::Unknown);
}

#[test]
fn test_eq_var_const_sat() {
    let x = SymExpr::new_var("cx", 8);
    let five = SymExpr::new_const(5, 8);
    assert!(check_sat(SymExpr::new_eq(x, five)), "x==5 must be SAT");
}

#[test]
fn test_eq_and_neq_same_const_unsat() {
    // Structural: And(eq, eq.not()) collapses to FALSE in AIG.
    let x = SymExpr::new_var("cx2", 8);
    let five = SymExpr::new_const(5, 8);
    let eq = SymExpr::new_eq(x.clone(), five.clone());
    let ne = SymExpr::new_neq(x, five);
    let both = SymExpr::And(Box::new(eq), Box::new(ne));
    assert!(!check_sat(both), "Eq ∧ Neq same const must be UNSAT");
}

#[test]
fn test_eq_var_two_consts_contradiction() {
    // Watch-list BCP (MiniSat polarity) must force bit conflicts across eqs.
    let x = SymExpr::new_var("cx3", 8);
    let five = SymExpr::new_const(5, 8);
    let six = SymExpr::new_const(6, 8);
    let both = SymExpr::And(
        Box::new(SymExpr::new_eq(x.clone(), five)),
        Box::new(SymExpr::new_eq(x, six)),
    );
    assert!(!check_sat(both), "x==5 ∧ x==6 must be UNSAT");
}

#[test]
fn test_slt_signed_wrap() {
    // -1 <_s 0: i8(-1) = 0xFF, i8(0) = 0x00 => -1 < 0 signed => SAT
    let neg_one = SymExpr::new_const(0xFF, 8);
    let zero = SymExpr::new_const(0, 8);
    assert!(check_sat(SymExpr::new_slt(neg_one, zero)));
}

#[test]
fn test_extract_sat() {
    // Extract bits [7:4] of x, assert they equal 0xA
    let x = SymExpr::new_var("x", 8);
    let hi_nibble = SymExpr::Extract {
        expr: Box::new(x),
        lsb: 4,
        size: 4,
    };
    let target = SymExpr::new_const(0xA, 4);
    assert!(check_sat(SymExpr::new_eq(hi_nibble, target)));
}

#[test]
fn test_lshr_sat() {
    // (x >> 1) == 5  => x must be 10 or 11 => SAT
    let x = SymExpr::new_var("x", 8);
    let shift = SymExpr::new_const(1, 8);
    let five = SymExpr::new_const(5, 8);
    let shifted = SymExpr::Lshr(Box::new(x), Box::new(shift));
    assert!(check_sat(SymExpr::new_eq(shifted, five)));
}

fn bx(e: SymExpr) -> Box<SymExpr> {
    Box::new(e)
}

fn var_id(e: &SymExpr) -> SymNodeId {
    match e {
        SymExpr::Var { id, .. } => *id,
        other => panic!("not a variable: {other:?}"),
    }
}

/// What the affine pilot extracts at the root of `expr`, read before any
/// lowering: the raw constructors, not `SymExpr::new_*`, which would fold.
fn extract(expr: &SymExpr) -> Option<ExtractedAffine> {
    let mut aig = AigManager::new();
    let root = aig
        .intern_expr_iterative_mode(expr, &mut HashMap::new(), false)
        .expect("within the default budget");
    aig.try_extract_modular_affine(root)
}

/// `(x_1 + x_2 + ... + x_n)` over `n` variables, or over one if `same`.
fn chain(width: u32, n: usize, same: bool) -> SymExpr {
    let x = SymExpr::new_var("x", width);
    let mut sum = x.clone();
    for _ in 1..n {
        let next = if same {
            x.clone()
        } else {
            SymExpr::new_var("x", width)
        };
        sum = SymExpr::Add(bx(sum), bx(next));
    }
    sum
}

/// The cap is the largest node count whose literals all fit: the last
/// node's index (one past the count, index 0 is the constant) shifted
/// left with its sign bit set stays below `u32::MAX`, and a cap two nodes
/// higher would not. Lowering never gets near it in a test, so the
/// arithmetic is checked here.
#[test]
fn the_aig_node_cap_is_the_largest_addressable_count() {
    let literal = |count: usize| ((count as u64 + 1) << 1) | 1;
    assert!(literal(MAX_ADDRESSABLE_AIG_NODES) < u64::from(u32::MAX));
    assert!(literal(MAX_ADDRESSABLE_AIG_NODES + 2) > u64::from(u32::MAX));
}

#[test]
fn the_affine_pilot_keeps_at_most_max_affine_terms_terms() {
    for (n, fits) in [(MAX_AFFINE_TERMS, true), (MAX_AFFINE_TERMS + 1, false)] {
        // `+ 0` makes the sum simplified, so only the cap can decline it.
        let expr = SymExpr::Add(bx(chain(8, n, false)), bx(SymExpr::new_const(0, 8)));
        match extract(&expr) {
            Some(ExtractedAffine::Term { form, .. }) if fits => assert_eq!(form.terms.len(), n),
            None if !fits => {}
            other => panic!("{n} terms: {other:?}"),
        }
    }
}

#[test]
fn the_affine_pilot_inspects_at_most_max_affine_ops_nodes() {
    // `chain * 1` pops the product and the chain's `2n - 1` nodes: `2n`.
    for (n, fits) in [(MAX_AFFINE_OPS / 2, true), (MAX_AFFINE_OPS / 2 + 1, false)] {
        let expr = SymExpr::Mul(bx(chain(8, n, true)), bx(SymExpr::new_const(1, 8)));
        match extract(&expr) {
            Some(ExtractedAffine::Term { form, .. }) if fits => {
                assert_eq!(form.terms.values().copied().collect::<Vec<_>>(), [n as u64]);
            }
            None if !fits => {}
            other => panic!("{} operations: {other:?}", 2 * n),
        }
    }
}

#[test]
fn the_affine_pilot_walks_at_most_max_affine_ops_cancelled_nodes() {
    // `chain * 0 + y` cancels the whole chain, whose distinct nodes the
    // pilot walks for variables: `2n - 1` of them, or `2n - 2` when the
    // last summand repeats the first.
    let y = SymExpr::new_var("y", 8);
    let cancelled = |sum: SymExpr| {
        SymExpr::Add(
            bx(SymExpr::Mul(bx(sum), bx(SymExpr::new_const(0, 8)))),
            bx(y.clone()),
        )
    };
    let n = MAX_AFFINE_OPS / 2 + 1;
    let x = SymExpr::new_var("x", 8);
    let mut at_cap = x.clone();
    for _ in 1..n - 1 {
        at_cap = SymExpr::Add(bx(at_cap), bx(SymExpr::new_var("x", 8)));
    }
    at_cap = SymExpr::Add(bx(at_cap), bx(x));
    match extract(&cancelled(at_cap)) {
        Some(ExtractedAffine::Term { cancelled_vars, .. }) => {
            assert_eq!(cancelled_vars.len(), n - 1, "each distinct summand once");
        }
        other => panic!("{} cancelled nodes: {other:?}", MAX_AFFINE_OPS),
    }
    assert!(
        extract(&cancelled(chain(8, n, false))).is_none(),
        "{} cancelled nodes",
        MAX_AFFINE_OPS + 1
    );
}

#[test]
fn the_affine_pilot_keeps_the_sorts_of_the_variables_it_cancels() {
    let (x, y, z) = (
        SymExpr::new_var("x", 8),
        SymExpr::new_var("y", 8),
        SymExpr::new_var("z", 8),
    );
    let ids = |vars: Vec<(SymNodeId, Sort)>| {
        let mut ids: Vec<_> = vars
            .into_iter()
            .map(|(id, sort)| {
                assert_eq!(sort, Sort::BitVector(8));
                id
            })
            .collect();
        ids.sort_unstable();
        ids
    };
    let cases = [
        // `x - x + y`: a term whose coefficients sum to zero.
        (
            SymExpr::Add(
                bx(SymExpr::Sub(bx(x.clone()), bx(x.clone()))),
                bx(y.clone()),
            ),
            vec![var_id(&x)],
        ),
        // `(x - y) * 0 + z`: a subtree scaled by zero, walked through.
        (
            SymExpr::Add(
                bx(SymExpr::Mul(
                    bx(SymExpr::Sub(bx(x.clone()), bx(y.clone()))),
                    bx(SymExpr::new_const(0, 8)),
                )),
                bx(z.clone()),
            ),
            vec![var_id(&x), var_id(&y)],
        ),
        // `(x * 3 + 5) * 0 + z`: products and constants hold no variable.
        (
            SymExpr::Add(
                bx(SymExpr::Mul(
                    bx(SymExpr::Add(
                        bx(SymExpr::Mul(bx(x.clone()), bx(SymExpr::new_const(3, 8)))),
                        bx(SymExpr::new_const(5, 8)),
                    )),
                    bx(SymExpr::new_const(0, 8)),
                )),
                bx(z.clone()),
            ),
            vec![var_id(&x)],
        ),
    ];
    for (expr, mut want) in cases {
        want.sort_unstable();
        match extract(&expr) {
            Some(ExtractedAffine::Term { cancelled_vars, .. }) => {
                assert_eq!(ids(cancelled_vars), want, "{expr:?}");
            }
            other => panic!("{expr:?}: {other:?}"),
        }
    }
}

#[test]
fn known_bit_substitution_forces_cached_constant_bits() {
    let x = SymExpr::new_var("kb_sub_x", 8);
    let expr = SymExpr::And(Box::new(x), Box::new(SymExpr::new_const(0x0f, 8)));
    let mut aig = AigManager::new();
    let root = aig.intern_simplified_root(&expr).unwrap();
    let known = aig.expr_dag.known_bits(root).unwrap();
    assert!(known.known_zero().bit(4) && known.known_zero().bit(7));
    let unknown = aig.allocate_raw_var().unwrap();
    let mut bits = vec![unknown; 8];
    let before = aig.node_count();
    aig.apply_adaptive_known_bits(root, &mut bits);
    for (index, &bit) in bits.iter().enumerate().take(4) {
        assert_eq!(bit, unknown, "unknown low bit {index} changed");
    }
    for &bit in &bits[4..] {
        assert_eq!(bit, AigLit::FALSE);
    }
    assert_eq!(aig.lowering_stats().known_bit_substitutions, 4);
    assert_eq!(aig.node_count(), before);

    aig.adaptive_lowering_enabled = false;
    let mut untouched = vec![unknown; 8];
    aig.apply_adaptive_known_bits(root, &mut untouched);
    assert!(untouched.iter().all(|&bit| bit == unknown));
}

#[test]
fn missing_demanded_bit_records_unsupported_instead_of_failing_open() {
    let mut aig = AigManager::new();
    let bit = aig.demanded_bit(&[None], 0);
    assert_eq!(bit, AigLit::FALSE);
    assert!(
        aig.unsupported()
            .iter()
            .any(|message| message.contains("unmaterialized bit")),
        "missing demanded bit must become an unsupported note: {:?}",
        aig.unsupported()
    );
}

#[test]
fn partial_cache_is_distinct_from_full_and_completes_on_later_demand() {
    let x = SymExpr::new_var("dpc_x", 8);
    let y = SymExpr::new_var("dpc_y", 8);
    let sum = SymExpr::Add(bx(x.clone()), bx(y.clone()));
    let low = SymExpr::Extract {
        expr: bx(sum.clone()),
        lsb: 0,
        size: 4,
    };
    let high = SymExpr::Extract {
        expr: bx(sum.clone()),
        lsb: 4,
        size: 4,
    };
    let mut aig = AigManager::new();
    let sum_id = aig.intern_simplified_root(&sum).unwrap();
    assert_eq!(aig.lower_expr(&low).len(), 4);
    let partial = aig.dag_partial.get(&sum_id).expect("partial Add entry");
    assert_eq!(partial.bits.len(), 8);
    assert!(partial.bits[..4].iter().all(Option::is_some));
    assert!(partial.bits[4..].iter().all(Option::is_none));
    assert!(!aig.dag_lowered.contains_key(&sum_id));
    assert!(aig.lowering_stats().partial_lowerings > 0);
    assert!(aig.lowering_stats().omitted_output_bits > 0);

    assert_eq!(aig.lower_expr(&high).len(), 4);
    assert!(!aig.dag_partial.contains_key(&sum_id));
    let full = aig.dag_lowered.get(&sum_id).expect("completed Add entry");
    assert_eq!(full.bits.len(), 8);
}

/// The pilot replaces a circuit only when the form is smaller than the
/// expression: something cancelled, folded or was scaled by a constant.
#[test]
fn the_affine_pilot_marks_exactly_the_forms_it_simplified() {
    let (x, y) = (SymExpr::new_var("x", 8), SymExpr::new_var("y", 8));
    let c = |v: u64| SymExpr::new_const(v, 8);
    let add = |a: SymExpr, b: SymExpr| SymExpr::Add(bx(a), bx(b));
    let cases = [
        ("x + y", add(x.clone(), y.clone()), false),
        ("x + 1", add(x.clone(), c(1)), false),
        ("x - y", SymExpr::Sub(bx(x.clone()), bx(y.clone())), false),
        ("(x + 1) + y", add(add(x.clone(), c(1)), y.clone()), false),
        ("x + 0", add(x.clone(), c(0)), true),
        ("(x + 1) + 2", add(add(x.clone(), c(1)), c(2)), true),
        ("x * 3", SymExpr::Mul(bx(x.clone()), bx(c(3))), true),
        ("3 * x", SymExpr::Mul(bx(c(3)), bx(x.clone())), true),
        ("x + x", add(x.clone(), x.clone()), true),
        (
            "(x + y) - y",
            SymExpr::Sub(bx(add(x.clone(), y.clone())), bx(y.clone())),
            true,
        ),
        ("x - x", SymExpr::Sub(bx(x.clone()), bx(x.clone())), true),
    ];
    for (what, expr, want) in cases {
        match extract(&expr) {
            Some(ExtractedAffine::Term { simplified, .. }) => {
                assert_eq!(simplified, want, "{what}")
            }
            other => panic!("{what}: {other:?}"),
        }
    }
    // No term and no variable: a constant, whatever the flags say.
    assert!(matches!(
        extract(&add(c(1), c(2))),
        Some(ExtractedAffine::Constant(3))
    ));
    // A product of two terms is not affine.
    assert!(extract(&SymExpr::Mul(bx(x.clone()), bx(y))).is_none());
}
