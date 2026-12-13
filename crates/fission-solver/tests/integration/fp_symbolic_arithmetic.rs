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

#[test]
fn rounding_modes_and_sticky_exceptions_are_symbolic() {
    use fission_solver::{FpException as E, FpOperation as O, FpRounding as R};
    let x = SymExpr::new_float_var("x", 16);
    let y = SymExpr::new_float_var("y", 16);
    let mode = SymExpr::new_var("rounding", 3);
    let result = SymExpr::new_fp_eval(O::Add, mode.clone(), x.clone(), Some(y.clone()), false);
    let flags = SymExpr::new_fp_eval(O::Add, mode.clone(), x.clone(), Some(y.clone()), true);
    for (rm, want) in [
        (R::Rne, 0x3c00),
        (R::Rna, 0x3c01),
        (R::Rtp, 0x3c01),
        (R::Rtn, 0x3c00),
        (R::Rtz, 0x3c00),
    ] {
        let mut s = Solver::new();
        s.assert(SymExpr::new_eq(x.clone(), raw(0x3c00, 16)));
        s.assert(SymExpr::new_eq(y.clone(), raw(0x1000, 16))); // 2^-11, halfway
        s.assert(SymExpr::new_eq(mode.clone(), rm.expr()));
        prove(&mut s, result.clone(), raw(want, 16));
        let update = fission_solver::FpExceptionUpdate::new(
            raw(E::Invalid.mask() as u128, 5),
            flags.clone(),
            raw(E::Inexact.mask() as u128, 5),
        )
        .unwrap();
        prove(&mut s, update.pending, raw(0, 1));
        let unmasked =
            fission_solver::FpExceptionUpdate::new(raw(0, 5), flags.clone(), raw(0, 5)).unwrap();
        prove(&mut s, unmasked.pending, raw(1, 1));
        let sticky = update.sticky;
        prove(
            &mut s,
            sticky,
            raw((E::Invalid.mask() | E::Inexact.mask()) as u128, 5),
        );
    }
}

#[test]
fn fp_exception_boundary_contract() {
    use fission_solver::{FpException as E, FpOperation as O, FpRounding as R};
    let invalid = E::Invalid.mask();
    let div0 = E::DivideByZero.mask();
    let overflow = E::Overflow.mask() | E::Inexact.mask();
    let underflow = E::Underflow.mask() | E::Inexact.mask();
    let inexact = E::Inexact.mask();
    let cases = [
        (O::Add, R::Rne, 0x7c00, 0xfc00, invalid, None),
        (O::Add, R::Rne, 0x7c01, 0x3c00, invalid, None),
        (O::Add, R::Rne, 0x7e01, 0x3c00, 0, None),
        (O::Mul, R::Rne, 0x0000, 0x7c00, invalid, None),
        (O::Div, R::Rne, 0x3c00, 0x0000, div0, Some(0x7c00)),
        (O::Div, R::Rne, 0x7c00, 0x0000, 0, Some(0x7c00)),
        (O::Div, R::Rne, 0x0000, 0x0000, invalid, None),
        (O::Mul, R::Rne, 0x7bff, 0x4000, overflow, Some(0x7c00)),
        (O::Mul, R::Rtz, 0x7bff, 0x4000, overflow, Some(0x7bff)),
        (O::Mul, R::Rtp, 0xfbff, 0x4000, overflow, Some(0xfbff)),
        (O::Mul, R::Rtn, 0xfbff, 0x4000, overflow, Some(0xfc00)),
        (O::Div, R::Rne, 0x0001, 0x4000, underflow, Some(0)),
        (O::Div, R::Rtp, 0x0001, 0x4000, underflow, Some(1)),
        (O::Div, R::Rne, 0x0400, 0x4000, 0, Some(0x0200)),
        (O::Div, R::Rne, 0x3c00, 0x4200, inexact, Some(0x3555)),
        (O::Sub, R::Rtn, 0x3c00, 0x3c00, 0, Some(0x8000)),
        (O::Sub, R::Rne, 0x3c00, 0x3c00, 0, Some(0)),
        (O::Sqrt, R::Rne, 0xbc00, 0, invalid, None),
        (O::Sqrt, R::Rne, 0xfe00, 0, 0, None),
        (O::Sqrt, R::Rne, 0x4000, 0, inexact, Some(0x3da8)),
        (O::Sqrt, R::Rne, 0x4400, 0, 0, Some(0x4000)),
    ];
    for (op, rm, a, b, flag, value) in cases {
        let x = SymExpr::new_float_var("a", 16);
        let y = SymExpr::new_float_var("b", 16);
        let mut s = Solver::new();
        s.assert(SymExpr::new_eq(x.clone(), raw(a, 16)));
        s.assert(SymExpr::new_eq(y.clone(), raw(b, 16)));
        let rhs = op.binary().then_some(y);
        let flags = SymExpr::new_fp_eval(op, rm.expr(), x.clone(), rhs.clone(), true);
        prove(&mut s, flags, raw(flag as u128, 5));
        let v = SymExpr::new_fp_eval(op, rm.expr(), x, rhs, false);
        if let Some(want) = value {
            prove(&mut s, v, raw(want, 16));
        } else {
            prove(&mut s, SymExpr::new_fisnan(v), raw(1, 1));
        }
    }
}

#[test]
fn fp_rounding_conversion_invalid_and_inexact() {
    use fission_solver::{FpException as E, FpOperation as O, FpRounding as R};
    let op = O::Convert(FpConversion::FloatToInt {
        width: 8,
        signed: true,
    });
    let cases = [
        (R::Rne, 0x3e00, 2, E::Inexact.mask()),
        (R::Rna, 0xbe00, 254, E::Inexact.mask()),
        (R::Rtn, 0xbe00, 254, E::Inexact.mask()),
        (R::Rtp, 0xbe00, 255, E::Inexact.mask()),
        (R::Rtz, 0xbe00, 255, E::Inexact.mask()),
        (R::Rne, 0x57f8, 0, E::Invalid.mask()), // 127.5 -> 128, invalid
        (R::Rtz, 0x57f8, 127, E::Inexact.mask()),
        (R::Rne, 0x5800, 0, E::Invalid.mask()),
        (R::Rne, 0x7e00, 0, E::Invalid.mask()),
    ];
    for (rm, a, want, flag) in cases {
        let x = SymExpr::new_float_var("x", 16);
        let mut s = Solver::new();
        s.assert(SymExpr::new_eq(x.clone(), raw(a, 16)));
        prove(
            &mut s,
            SymExpr::new_fp_eval(op, rm.expr(), x.clone(), None, true),
            raw(flag as u128, 5),
        );
        if flag != E::Invalid.mask() {
            prove(
                &mut s,
                SymExpr::new_fp_eval(op, rm.expr(), x, None, false),
                raw(want, 8),
            );
        }
    }
    let x = SymExpr::new_float_var("x", 16);
    assert!(
        SymExpr::new_fp_eval(O::Add, R::Rne.expr(), x.clone(), None, false)
            .checked_sort()
            .is_err()
    );
    assert!(
        SymExpr::new_fp_eval(O::Sqrt, raw(0, 2), x.clone(), None, false)
            .checked_sort()
            .is_err()
    );
    assert!(
        SymExpr::new_fp_eval(O::Sqrt, R::Rne.expr(), x.clone(), Some(x), false)
            .checked_sort()
            .is_err()
    );
}
