//! IEEE value comparisons, independent of the bit-blasting implementation.
use fission_solver::{SatResult, Solver, SymExpr};

type Predicate = fn(Box<SymExpr>, Box<SymExpr>) -> SymExpr;
const PREDICATES: [Predicate; 4] = [SymExpr::FEq, SymExpr::FNeq, SymExpr::FLt, SymExpr::FLe];

fn patterns(width: u32) -> Vec<u64> {
    let fraction = if width == 32 { 23 } else { 52 };
    let exp = ((1u64 << (width - 1 - fraction)) - 1) << fraction;
    let sign = 1u64 << (width - 1);
    let one = ((exp >> fraction) / 2) << fraction;
    let positive = [
        0,
        1,
        (1 << fraction) - 1,
        1 << fraction,
        one,
        one + 1,
        exp - 1,
        exp,
        exp | 1,
        exp | (1 << (fraction - 1)),
    ];
    positive
        .into_iter()
        .chain(positive.map(|p| p | sign))
        .collect()
}

fn expected(a: u64, b: u64, width: u32) -> [bool; 4] {
    if width == 32 {
        let (a, b) = (f32::from_bits(a as u32), f32::from_bits(b as u32));
        [a == b, a != b, a < b, a <= b]
    } else {
        let (a, b) = (f64::from_bits(a), f64::from_bits(b));
        [a == b, a != b, a < b, a <= b]
    }
}

#[test]
fn ieee_predicates_match_pinned_boundary_pairs() {
    for width in [32, 64] {
        for a in patterns(width) {
            for b in patterns(width) {
                let x = SymExpr::new_float_var("x", width);
                let y = SymExpr::new_float_var("y", width);
                let mut solver = Solver::new();
                solver.assert(SymExpr::new_eq(x.clone(), SymExpr::new_const(a, width)));
                solver.assert(SymExpr::new_eq(y.clone(), SymExpr::new_const(b, width)));
                for (i, op) in PREDICATES.iter().enumerate() {
                    let pred = op(Box::new(x.clone()), Box::new(y.clone()));
                    let want = expected(a, b, width)[i];
                    assert_eq!(
                        solver.eval(&pred, 2),
                        [u64::from(want)],
                        "op={i} width={width} a={a:#x} b={b:#x}"
                    );
                }
            }
        }
    }
}

#[test]
fn ieee_predicates_prove_unconstrained_identities_and_propagate_unknown() {
    for width in [32, 64] {
        let x = SymExpr::new_float_var("x", width);
        let y = SymExpr::new_float_var("y", width);
        let eq = SymExpr::new_feq(x.clone(), x.clone());
        let nan = SymExpr::new_fisnan(x.clone());
        let mut solver = Solver::new();
        solver.assert(SymExpr::new_eq(eq, nan));
        assert_eq!(solver.check_sat().unwrap(), SatResult::Unsat);
        let mut solver = Solver::new();
        solver.assert(SymExpr::new_flt(x.clone(), x.clone()));
        assert_eq!(solver.check_sat().unwrap(), SatResult::Unsat);
        let mut solver = Solver::new();
        solver.assert(SymExpr::new_fle(SymExpr::new_fadd(x.clone(), y), x));
        assert_eq!(solver.check_sat().unwrap(), SatResult::Unknown);
    }
    for width in [16, 80, 128] {
        let x = SymExpr::new_float_var("x", width);
        let mut solver = Solver::new();
        solver.assert(SymExpr::new_flt(x.clone(), x));
        assert_eq!(solver.check_sat().unwrap(), SatResult::Unknown);
    }
}

#[test]
fn packed_fp_lane_predicates_compose_into_a_mask_and_replay() {
    let a = SymExpr::new_float_var("lane0", 32);
    let b = SymExpr::new_float_var("lane1", 32);
    let zero = SymExpr::new_const(0, 32);
    let constraints = [
        SymExpr::new_eq(a.clone(), SymExpr::new_const(0x80000001, 32)),
        SymExpr::new_eq(b.clone(), SymExpr::new_const(0x7fc00123, 32)),
    ];
    let m = SymExpr::Concat(
        Box::new(SymExpr::new_flt(b, zero.clone())),
        Box::new(SymExpr::new_flt(a, zero)),
    );
    let mut solver = Solver::new();
    for c in &constraints {
        solver.assert(c.clone());
    }
    assert_eq!(solver.eval(&m, 2), [1]);
    let mut assertions = constraints.to_vec();
    assertions.push(SymExpr::new_neq(m, SymExpr::new_const(1, 2)));
    let export = fission_solver::smtlib::script(&assertions).unwrap();
    let parsed = fission_solver::smtlib::parse_script(&export).unwrap();
    let mut replay = Solver::new();
    for c in parsed.assertions {
        replay.assert(c);
    }
    assert_eq!(replay.check_sat().unwrap(), SatResult::Unsat);
}
