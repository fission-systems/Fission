use fission_solver::{FloatLayout, FpConversion, SatResult, Solver, SymExpr};

fn raw(payload: u128, width: u32) -> SymExpr {
    SymExpr::new_bv_from_le_bytes(&payload.to_le_bytes()[..width.div_ceil(8) as usize], width)
        .unwrap()
}

fn normal(l: FloatLayout, exp: u32, half: bool) -> u128 {
    let bias = (1u128 << (l.exponent_bits - 1)) - 1;
    ((bias + exp as u128) << l.exponent_lsb())
        | if l.explicit_integer_bit {
            1u128 << l.fraction_bits
        } else {
            0
        }
        | if half {
            1u128 << (l.fraction_bits - 1)
        } else {
            0
        }
}

fn prove(solver: &mut Solver, expr: SymExpr, expected: SymExpr) {
    assert_eq!(
        solver
            .check_sat_with_oracle(None, &[SymExpr::new_neq(expr.clone(), expected.clone())])
            .unwrap(),
        SatResult::Unsat,
        "{expr:?}"
    );
    assert_eq!(
        solver
            .check_sat_with_oracle(None, &[SymExpr::new_eq(expr, expected)])
            .unwrap(),
        SatResult::Sat
    );
}

#[test]
fn symbolic_arithmetic_reaches_actual_sat_and_unsat_verdicts() {
    // Widening arithmetic is checked at every layout; the more expensive
    // multiply/divide/sqrt circuits also run through SAT on binary16.
    for width in [16, 32, 64, 80, 128] {
        let l = FloatLayout::from_width(width).unwrap();
        let x = SymExpr::new_float_var("x", width);
        let y = SymExpr::new_float_var("y", width);
        let mut s = Solver::new();
        s.assert(SymExpr::new_eq(x.clone(), raw(normal(l, 0, false), width)));
        s.assert(SymExpr::new_eq(y.clone(), raw(normal(l, 1, false), width)));
        prove(
            &mut s,
            SymExpr::FAdd(Box::new(x.clone()), Box::new(y.clone())),
            raw(normal(l, 1, true), width),
        );
        prove(
            &mut s,
            SymExpr::FSub(Box::new(y.clone()), Box::new(x.clone())),
            raw(normal(l, 0, false), width),
        );
        if width == 16 {
            prove(
                &mut s,
                SymExpr::FMul(Box::new(x.clone()), Box::new(y.clone())),
                raw(normal(l, 1, false), width),
            );
            prove(
                &mut s,
                SymExpr::FDiv(Box::new(y.clone()), Box::new(x.clone())),
                raw(normal(l, 1, false), width),
            );
            let z = SymExpr::new_float_var("z", width);
            s.assert(SymExpr::new_eq(z.clone(), raw(normal(l, 2, false), width)));
            prove(
                &mut s,
                SymExpr::FSqrt(Box::new(z)),
                raw(normal(l, 1, false), width),
            );
        }
    }
}

#[test]
fn conversion_width_sign_and_rounding_contract() {
    let x = SymExpr::new_var("x", 16);
    let mut s = Solver::new();
    s.assert(SymExpr::new_eq(x.clone(), raw(2049, 16)));
    // FP16 RNE: 2049 is halfway between 2048 and 2050, ties to even.
    let half = SymExpr::new_fconvert(
        x,
        FpConversion::IntToFloat {
            width: 16,
            signed: false,
        },
    );
    prove(&mut s, half.clone(), raw(0x6800, 16));
    let quad = SymExpr::new_fconvert(half.clone(), FpConversion::FloatToFloat { width: 128 });
    let l = FloatLayout::from_width(128).unwrap();
    prove(&mut s, quad.clone(), raw(normal(l, 11, false), 128));
    let integer = SymExpr::new_fconvert(
        quad,
        FpConversion::FloatToInt {
            width: 32,
            signed: true,
        },
    );
    prove(&mut s, integer, raw(2048, 32));
    // RTZ, not RNE, for FP-to-integer: -1.5 -> -1.
    let neg = SymExpr::new_float_var("neg", 16);
    s.assert(SymExpr::new_eq(neg.clone(), raw(0xbe00, 16)));
    let trunc = SymExpr::new_fconvert(
        neg,
        FpConversion::FloatToInt {
            width: 8,
            signed: true,
        },
    );
    prove(&mut s, trunc, raw(255, 8));
}

#[test]
fn undefined_conversion_and_nan_payload_are_not_silently_fixed() {
    let x = SymExpr::new_float_var("x", 16);
    let mut s = Solver::new();
    s.assert(SymExpr::new_eq(x.clone(), raw(0x7e01, 16)));
    let int = SymExpr::new_fconvert(
        x.clone(),
        FpConversion::FloatToInt {
            width: 8,
            signed: true,
        },
    );
    for n in [0, 1, 128, 255] {
        assert_eq!(
            s.check_sat_with_oracle(None, &[SymExpr::new_eq(int.clone(), raw(n, 8))])
                .unwrap(),
            SatResult::Sat
        );
    }
    let nan = SymExpr::FSqrt(Box::new(x));
    for n in [0x7e00, 0x7fff, 0xfe42] {
        assert_eq!(
            s.check_sat_with_oracle(None, &[SymExpr::new_eq(nan.clone(), raw(n, 16))])
                .unwrap(),
            SatResult::Sat
        );
    }
    assert_eq!(
        s.check_sat_with_oracle(None, &[SymExpr::new_eq(nan, raw(0x7c00, 16))])
            .unwrap(),
        SatResult::Unsat
    );
}

#[test]
fn malformed_conversions_and_export_remain_fail_closed() {
    for (x, c) in [
        (
            SymExpr::new_var("bv", 32),
            FpConversion::FloatToFloat { width: 64 },
        ),
        (
            SymExpr::new_float_var("fp", 32),
            FpConversion::IntToFloat {
                width: 64,
                signed: false,
            },
        ),
        (
            SymExpr::new_float_var("bad", 24),
            FpConversion::FloatToInt {
                width: 32,
                signed: true,
            },
        ),
        (
            SymExpr::new_float_var("fp", 32),
            FpConversion::FloatToInt {
                width: 129,
                signed: false,
            },
        ),
    ] {
        let converted = SymExpr::new_fconvert(x, c);
        assert!(converted.checked_sort().is_err());
    }
    let v = SymExpr::new_float_var("v", 16);
    let result = SymExpr::FAdd(Box::new(v.clone()), Box::new(v));
    // No claim that the current BV-only exporter serializes FP arithmetic.
    assert!(fission_solver::smtlib::script(&[SymExpr::new_fisnan(result)]).is_err());
}
