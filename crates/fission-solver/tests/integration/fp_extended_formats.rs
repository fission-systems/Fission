use fission_solver::{SatResult, Solver, SymExpr};

#[test]
fn extended_format_self_order_is_irreflexive() {
    for width in [16, 80, 128] {
        let x = SymExpr::new_float_var("x", width);
        let mut solver = Solver::new();
        solver.assert(SymExpr::new_flt(x.clone(), x));
        assert_eq!(solver.check_sat().unwrap(), SatResult::Unsat, "{width}");
    }
}

use fission_solver::{FloatClass, FloatLayout};

fn literal(raw: u128, width: u32) -> SymExpr {
    SymExpr::new_bv_from_le_bytes(&raw.to_le_bytes()[..(width / 8) as usize], width).unwrap()
}

// Positive patterns in numeric rank order. Rank ties represent the same value
// (x87 pseudo-denormals); None denotes unordered values, including invalid x87.
fn positive_patterns(width: u32) -> Vec<(u128, FloatClass, Option<i32>)> {
    use FloatClass::*;
    let (frac, exp_shift, exp_bits, integer) = match width {
        16 => (10, 10, 5, 0),
        80 => (63, 64, 15, 1u128 << 63),
        128 => (112, 112, 15, 0),
        _ => unreachable!(),
    };
    let exp = ((1u128 << exp_bits) - 1) << exp_shift;
    let unit_exp = ((1u128 << (exp_bits - 1)) - 1) << exp_shift;
    let frac_mask = (1u128 << frac) - 1;
    let mut patterns = vec![
        (0, Zero, Some(0)),
        (1, Subnormal, Some(1)),
        (frac_mask, Subnormal, Some(2)),
        ((1u128 << exp_shift) | integer, Normal, Some(3)),
        ((1u128 << exp_shift) | integer | 1, Normal, Some(4)),
        (unit_exp | integer, Normal, Some(5)),
        (unit_exp | integer | 1, Normal, Some(6)),
        (
            (exp - (1u128 << exp_shift)) | integer | frac_mask,
            Normal,
            Some(7),
        ),
        (exp | integer, Infinity, Some(8)),
        (exp | integer | 1, SignalingNaN, None),
        (exp | integer | (1u128 << (frac - 1)), QuietNaN, None),
    ];
    if width == 80 {
        patterns.extend([
            (integer, PseudoDenormal, Some(3)),
            (integer | 1, PseudoDenormal, Some(4)),
            (1u128 << exp_shift, Unsupported, None), // unnormal
            (exp, Unsupported, None),                // pseudo-infinity
            (exp | 1, Unsupported, None),            // pseudo-NaN
            (exp | (1u128 << (frac - 1)), Unsupported, None),
        ]);
    }
    patterns
}

#[test]
fn boundary_values_and_x87_aliases_match_independent_numeric_ranks() {
    for width in [16, 80, 128] {
        let layout = FloatLayout::from_width(width).unwrap();
        let sign = 1u128 << (width - 1);
        let positives = positive_patterns(width);
        let patterns: Vec<_> = positives
            .iter()
            .copied()
            .chain(
                positives
                    .iter()
                    .map(|&(raw, class, rank)| (raw | sign, class, rank.map(|r| -r))),
            )
            .collect();
        for &(raw, class, rank) in &patterns {
            assert_eq!(
                layout.classify_le_bytes(&raw.to_le_bytes()[..(width / 8) as usize]),
                Some(class)
            );
            let x = SymExpr::new_float_var("x", width);
            let mut solver = Solver::new();
            let id = solver.register_node(x.clone());
            solver.assert(SymExpr::new_eq(x.clone(), literal(raw, width)));
            assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
            if width > 64 {
                let witness = solver.get_wide_model_value(id).unwrap();
                assert!(witness.exact);
                assert_eq!(witness.le_bytes, &raw.to_le_bytes()[..(width / 8) as usize]);
                assert_eq!(solver.get_value(id), None);
            }
            let nan = matches!(class, FloatClass::QuietNaN | FloatClass::SignalingNaN);
            assert_eq!(
                solver.eval(&SymExpr::new_fisnan(x.clone()), 2),
                [u64::from(nan)]
            );
            for (pred, expected) in [
                (
                    SymExpr::new_fiszero(x.clone()).unwrap(),
                    class == FloatClass::Zero,
                ),
                (
                    SymExpr::new_fisinf(x.clone()).unwrap(),
                    class == FloatClass::Infinity,
                ),
                (
                    SymExpr::new_fissubnormal(x.clone()).unwrap(),
                    class == FloatClass::Subnormal,
                ),
                (
                    SymExpr::new_fisnormal(x.clone()).unwrap(),
                    matches!(class, FloatClass::Normal | FloatClass::PseudoDenormal),
                ),
                (
                    SymExpr::new_fisunsupported(x.clone()).unwrap(),
                    class == FloatClass::Unsupported,
                ),
            ] {
                assert_eq!(
                    solver.eval(&pred, 2),
                    [u64::from(expected)],
                    "width={width}, class={class:?}"
                );
            }
            for (expr, expected) in [
                (SymExpr::new_fneg(x.clone()), raw ^ sign),
                (SymExpr::new_fabs(x.clone()), raw & !sign),
            ] {
                let neq = SymExpr::new_neq(expr, literal(expected, width));
                assert_eq!(
                    solver.check_sat_with_oracle(None, &[neq]).unwrap(),
                    SatResult::Unsat
                );
            }
            for &(other, _, other_rank) in &patterns {
                let y = literal(other, width);
                let (eq, lt, le) = match (rank, other_rank) {
                    (Some(a), Some(b)) => (a == b, a < b, a <= b),
                    _ => (false, false, false),
                };
                for (pred, expected) in [
                    (SymExpr::new_feq(x.clone(), y.clone()), eq),
                    (SymExpr::new_fneq(x.clone(), y.clone()), !eq),
                    (SymExpr::new_flt(x.clone(), y.clone()), lt),
                    (SymExpr::new_fle(x.clone(), y), le),
                ] {
                    assert_eq!(
                        solver.eval(&pred, 2),
                        [u64::from(expected)],
                        "width={width} raw={raw:#x} other={other:#x} pred={pred:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn fp_extended_arithmetic_and_invalid_sorts_still_fail_closed() {
    for width in [16, 80, 128] {
        let x = SymExpr::new_float_var("x", width);
        let sum = SymExpr::new_fadd(x.clone(), literal(0, width));
        let mut solver = Solver::new();
        solver.assert(SymExpr::new_feq(sum, x));
        assert_eq!(solver.check_sat().unwrap(), SatResult::Unknown);
        // A symbolic BV concat is not a raw FP literal.
        let bv = SymExpr::Concat(
            Box::new(SymExpr::new_var("bits", width / 2)),
            Box::new(SymExpr::new_const(0, width / 2)),
        );
        let mut solver = Solver::new();
        solver.assert(SymExpr::new_fisnan(bv));
        assert_eq!(solver.check_sat().unwrap(), SatResult::Unknown);
    }
    let mut solver = Solver::new();
    solver.assert(SymExpr::new_flt(
        SymExpr::new_float_var("a", 80),
        SymExpr::new_float_var("b", 128),
    ));
    assert_eq!(solver.check_sat().unwrap(), SatResult::Unknown);
}
