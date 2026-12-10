use fission_solver::{
    simd::*, FpException, FpOperation, FpRounding, SatResult, Solver, Sort, SymExpr,
};
fn c(v: u64, w: u32) -> SymExpr {
    SymExpr::new_const(v, w)
}
fn vector(shape: PackedShape, values: &[u64]) -> PackedVector {
    PackedVector::from_lanes(
        shape,
        values.iter().map(|&v| c(v, shape.lane_width())).collect(),
    )
    .unwrap()
}
fn variable(shape: PackedShape, name: &str) -> PackedVector {
    PackedVector::new(shape, SymExpr::new_var(name, shape.width())).unwrap()
}
fn prove(s: &mut Solver, a: SymExpr, b: SymExpr) {
    assert_eq!(
        s.check_sat_with_oracle(None, &[SymExpr::new_neq(a.clone(), b.clone())])
            .unwrap(),
        SatResult::Unsat
    );
    assert_eq!(
        s.check_sat_with_oracle(None, &[SymExpr::new_eq(a, b)])
            .unwrap(),
        SatResult::Sat
    );
}
fn pin(s: &mut Solver, v: &PackedVector, values: &[u64]) {
    s.assert(SymExpr::new_eq(
        v.expr().clone(),
        vector(v.shape(), values).into_expr(),
    ));
}

#[test]
fn wrapping_and_saturating_integer_lanes_no_cross_carry() {
    for width in [128, 256, 512] {
        let shape = PackedShape::new(width, 8).unwrap();
        let a = variable(shape, "a");
        let b = variable(shape, "b");
        let n = shape.lanes() as usize;
        let av = [255, 127, 128, 0, 10, 250, 1, 128].repeat(n / 8);
        let bv = [1, 1, 255, 1, 20, 10, 255, 1].repeat(n / 8);
        let mut s = Solver::new();
        pin(&mut s, &a, &av);
        pin(&mut s, &b, &bv);
        for (op, expected) in [
            (IntOp::Add, [0, 128, 127, 1, 30, 4, 0, 129]),
            (IntOp::Sub, [254, 126, 129, 255, 246, 240, 2, 127]),
            (IntOp::UnsignedSatAdd, [255, 128, 255, 1, 30, 255, 255, 129]),
            (IntOp::UnsignedSatSub, [254, 126, 0, 0, 0, 240, 0, 127]),
            (IntOp::SignedSatAdd, [0, 127, 128, 1, 30, 4, 0, 129]),
            (IntOp::SignedSatSub, [254, 126, 129, 255, 246, 240, 2, 128]),
        ] {
            prove(
                &mut s,
                a.int_binary(&b, op).unwrap().into_expr(),
                vector(shape, &expected.repeat(n / 8)).into_expr(),
            );
        }
        let cmp = a.int_compare(&b, IntPredicate::Ult).unwrap();
        let expected = av
            .iter()
            .zip(&bv)
            .enumerate()
            .fold(0u64, |m, (i, (&x, &y))| m | ((x < y) as u64) << i);
        prove(&mut s, cmp.into_expr(), c(expected, 64));
    }
}

#[test]
fn opmask_zero_merge_and_high_bits() {
    let shape = PackedShape::new(128, 32).unwrap();
    let a = variable(shape, "value");
    let old = variable(shape, "old");
    let m = Opmask::new(SymExpr::new_var("k", 64)).unwrap();
    let mut s = Solver::new();
    pin(&mut s, &a, &[11, 22, 33, 44]);
    pin(&mut s, &old, &[90, 91, 92, 93]);
    s.assert(SymExpr::new_eq(
        m.expr().clone(),
        c(0xffff_ffff_ffff_fff5, 64),
    ));
    prove(
        &mut s,
        a.masked(WriteMask::Zero(&m)).unwrap().into_expr(),
        vector(shape, &[11, 0, 33, 0]).into_expr(),
    );
    prove(
        &mut s,
        a.masked(WriteMask::Merge {
            mask: &m,
            old: &old,
        })
        .unwrap()
        .into_expr(),
        vector(shape, &[11, 91, 33, 93]).into_expr(),
    );
    prove(
        &mut s,
        a.masked(WriteMask::Unmasked).unwrap().into_expr(),
        a.expr().clone(),
    );
    prove(
        &mut s,
        PackedVector::expand_mask(shape, &m).into_expr(),
        vector(shape, &[u32::MAX as u64, 0, u32::MAX as u64, 0]).into_expr(),
    );
    let all = a.int_compare(&a, IntPredicate::Eq).unwrap();
    prove(&mut s, all.expr().clone(), c(15, 64));
    prove(&mut s, a.masked_compare(&all, &m).into_expr(), c(5, 64));
}

#[test]
fn shuffle_and_symbolic_permutation_group_boundaries() {
    let shape = PackedShape::new(256, 32).unwrap();
    let a = variable(shape, "a");
    let b = variable(shape, "b");
    let ctl = variable(shape, "ctl");
    let mut s = Solver::new();
    pin(&mut s, &a, &[10, 11, 12, 13, 14, 15, 16, 17]);
    pin(&mut s, &b, &[20, 21, 22, 23, 24, 25, 26, 27]);
    pin(&mut s, &ctl, &[7, 6, 5, 4, 3, 2, 1, 0]);
    prove(
        &mut s,
        a.shuffle(&b, &[0, 9, 2, 11, 4, 13, 6, 15])
            .unwrap()
            .into_expr(),
        vector(shape, &[10, 21, 12, 23, 14, 25, 16, 27]).into_expr(),
    );
    prove(
        &mut s,
        a.permute(&ctl, 8).unwrap().into_expr(),
        vector(shape, &[17, 16, 15, 14, 13, 12, 11, 10]).into_expr(),
    );
    prove(
        &mut s,
        a.permute(&ctl, 4).unwrap().into_expr(),
        vector(shape, &[13, 12, 11, 10, 17, 16, 15, 14]).into_expr(),
    );
}

#[test]
fn floating_lanes_and_masked_exception_aggregation() {
    // [finite/zero, zero/zero, exact, inexact]. With mask 0b0101 only
    // divide-by-zero remains; masking all lanes suppresses every exception.
    let shape = PackedShape::new(128, 32).unwrap();
    let a = variable(shape, "a");
    let b = variable(shape, "b");
    let old = variable(shape, "old");
    let m = Opmask::new(SymExpr::new_var("k", 64)).unwrap();
    let mut s = Solver::new();
    pin(&mut s, &a, &[0x3f800000, 0, 0x40000000, 0x3f800000]);
    pin(&mut s, &b, &[0, 0, 0x3f800000, 0x40400000]);
    pin(
        &mut s,
        &old,
        &[0xdeadbeef, 0x7f800001, 0x12345678, 0xff800001],
    );
    let all = a
        .fp_arithmetic(
            Some(&b),
            FpOperation::Div,
            FpRounding::Rne.expr(),
            WriteMask::Unmasked,
        )
        .unwrap();
    prove(
        &mut s,
        all.raised,
        c(
            FpException::Invalid.mask()
                | FpException::DivideByZero.mask()
                | FpException::Inexact.mask(),
            5,
        ),
    );
    s.assert(SymExpr::new_eq(m.expr().clone(), c(5, 64)));
    let masked = a
        .fp_arithmetic(
            Some(&b),
            FpOperation::Div,
            FpRounding::Rne.expr(),
            WriteMask::Merge {
                mask: &m,
                old: &old,
            },
        )
        .unwrap();
    prove(
        &mut s,
        masked.value.into_expr(),
        vector(shape, &[0x7f800000, 0x7f800001, 0x40000000, 0xff800001]).into_expr(),
    );
    prove(
        &mut s,
        masked.raised,
        c(FpException::DivideByZero.mask(), 5),
    );
    let off = Opmask::new(c(0, 64)).unwrap();
    let masked = a
        .fp_arithmetic(
            Some(&b),
            FpOperation::Div,
            FpRounding::Rne.expr(),
            WriteMask::Zero(&off),
        )
        .unwrap();
    prove(
        &mut s,
        masked.value.into_expr(),
        vector(shape, &[0; 4]).into_expr(),
    );
    prove(&mut s, masked.raised, c(0, 5));
}

#[test]
fn packed_float_compare_and_bitcast_raw_payloads() {
    let shape = PackedShape::new(128, 32).unwrap();
    let a = variable(shape, "a");
    let b = variable(shape, "b");
    let mut s = Solver::new();
    pin(
        &mut s,
        &a,
        &[0x80000000, 0x7fc00001, 0x3f800000, 0x7f800000],
    );
    pin(&mut s, &b, &[0, 0x7fc00001, 0x40000000, 0x7f800000]);
    for (pred, v) in [
        (FpPredicate::Eq, 9),
        (FpPredicate::Ne, 6),
        (FpPredicate::OrderedNe, 4),
        (FpPredicate::Lt, 4),
        (FpPredicate::Le, 13),
        (FpPredicate::Ordered, 13),
        (FpPredicate::Unordered, 2),
    ] {
        let mask = a.fp_compare(&b, pred).unwrap();
        prove(&mut s, mask.into_expr(), c(v, 64));
    }
    let x = SymExpr::new_var("raw", 32);
    let bitcast = SymExpr::FpBitcast {
        expr: Box::new(x.clone()),
        to_float: true,
    };
    assert_eq!(bitcast.checked_sort().unwrap(), Sort::Float(32));
    let back = SymExpr::FpBitcast {
        expr: Box::new(bitcast),
        to_float: false,
    };
    prove(&mut Solver::new(), back, x);
}

#[test]
fn malformed_shapes_and_casts_refuse() {
    assert!(PackedShape::new(129, 8).is_err());
    assert!(PackedShape::new(128, 80).is_err());
    let shape = PackedShape::new(128, 32).unwrap();
    assert!(PackedVector::new(shape, SymExpr::new_var("bad", 64)).is_err());
    assert!(PackedVector::new(shape, SymExpr::new_float_var("bad", 128)).is_err());
    assert!(Opmask::new(c(1, 8)).is_err());
    let a = variable(shape, "a");
    assert!(a.lane(4).is_err());
    assert!(a.shuffle(&a, &[0, 1, 2, 8]).is_err());
    assert!(a.permute(&a, 3).is_err());
    let invalid = SymExpr::FpBitcast {
        expr: Box::new(SymExpr::new_var("bad", 8)),
        to_float: true,
    };
    assert!(invalid.checked_sort().is_err());
    let mut solver = Solver::new();
    solver.assert(SymExpr::Eq(Box::new(invalid.clone()), Box::new(invalid)));
    assert_eq!(solver.check_sat().unwrap(), SatResult::Unknown);
}

#[test]
fn width_specific_mask_logic_clears_high_bits() {
    let a = Opmask::new(c(0xffff_ffff_ffff_fff0, 64)).unwrap();
    let b = Opmask::new(c(0xffff_ffff_ffff_ff0f, 64)).unwrap();
    let mut s = Solver::new();
    for (op, v) in [
        (MaskOp::And, 0),
        (MaskOp::Or, 255),
        (MaskOp::Xor, 255),
        (MaskOp::AndNot, 15),
        (MaskOp::Xnor, 0),
    ] {
        prove(&mut s, a.logical(&b, op, 8).unwrap().into_expr(), c(v, 64));
    }
    prove(&mut s, a.inverted(8).unwrap().into_expr(), c(15, 64));
    assert!(a.logical(&b, MaskOp::And, 4).is_err());
}

// Compare the export and SAT model with an independent expression built
// from native SMT-LIB widened arithmetic (not the implementation's overflow test).
#[test]
#[ignore = "requires external Z3 process"]
fn packed_integer_z3_counterexample_queries() {
    use fission_solver::smtlib;
    use std::io::Write;
    use std::process::{Command, Stdio};
    let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
    let mut count = 0;
    for width in [128, 256, 512] {
        for lane in [8, 16, 32, 64, 128] {
            let shape = PackedShape::new(width, lane).unwrap();
            let a = variable(shape, "a");
            let b = variable(shape, "b");
            let aa = smtlib::symbol_for(a.expr()).unwrap();
            let bb = smtlib::symbol_for(b.expr()).unwrap();
            let out = SymExpr::new_var("out", width);
            let oo = smtlib::symbol_for(&out).unwrap();
            for op in [
                IntOp::Add,
                IntOp::Sub,
                IntOp::UnsignedSatAdd,
                IntOp::UnsignedSatSub,
                IntOp::SignedSatAdd,
                IntOp::SignedSatSub,
            ] {
                let actual = a.int_binary(&b, op).unwrap().into_expr();
                let mut formula = smtlib::script(&[SymExpr::new_eq(out.clone(), actual)])
                    .unwrap()
                    .replace("(check-sat)", "");
                let mut terms = Vec::new();
                for i in 0..shape.lanes() {
                    let lo = i * lane;
                    let hi = lo + lane - 1;
                    let x = format!("((_ extract {hi} {lo}) {aa})");
                    let y = format!("((_ extract {hi} {lo}) {bb})");
                    let term = match op {
                        IntOp::Add => format!("(bvadd {x} {y})"),
                        IntOp::Sub => format!("(bvsub {x} {y})"),
                        IntOp::UnsignedSatAdd | IntOp::UnsignedSatSub => {
                            let add = matches!(op, IntOp::UnsignedSatAdd);
                            let name = if add { "bvadd" } else { "bvsub" };
                            let sum =
                                format!("({name} ((_ zero_extend 1) {x}) ((_ zero_extend 1) {y}))");
                            let bound = if add {
                                format!("(_ bv{} {lane})", u128::MAX >> (128 - lane))
                            } else {
                                format!("(_ bv0 {lane})")
                            };
                            format!("(ite (= ((_ extract {lane} {lane}) {sum}) #b1) {bound} ((_ extract {} 0) {sum}))",lane-1)
                        }
                        _ => {
                            let name = if matches!(op, IntOp::SignedSatAdd) {
                                "bvadd"
                            } else {
                                "bvsub"
                            };
                            let sum =
                                format!("({name} ((_ sign_extend 1) {x}) ((_ sign_extend 1) {y}))");
                            let min = 1u128 << (lane - 1);
                            let max = min - 1;
                            let min = format!("(_ bv{min} {lane})");
                            let max = format!("(_ bv{max} {lane})");
                            format!("(ite (bvslt {sum} ((_ sign_extend 1) {min})) {min} (ite (bvsgt {sum} ((_ sign_extend 1) {max})) {max} ((_ extract {} 0) {sum})))",lane-1)
                        }
                    };
                    terms.push(term);
                }
                let expect = terms
                    .into_iter()
                    .reduce(|lo, hi| format!("(concat {hi} {lo})"))
                    .unwrap();
                formula.push_str(&format!("(assert (not (= {oo} {expect})))\n(check-sat)\n"));
                let mut child = Command::new(&z3)
                    .args(["-smt2", "-in", "-T:20"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap();
                child
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(formula.as_bytes())
                    .unwrap();
                let result = child.wait_with_output().unwrap();
                let answer = String::from_utf8(result.stdout).unwrap();
                assert!(
                    result.status.success() && answer.trim() == "unsat",
                    "{width}/{lane} {op:?}: {answer}"
                );
                count += 1;
            }
        }
    }
    println!("{count} native Z3 packed integer counterexample queries");
}

#[test]
#[ignore = "requires external Z3 process"]
fn packed_fp_native_z3_values_and_rounding() {
    use fission_solver::FloatLayout;
    use std::io::Write;
    use std::process::{Command, Stdio};
    let z3 = std::env::var("FISSION_Z3").unwrap_or_else(|_| "z3".into());
    let mut count = 0;
    let mut lane_count = 0;
    for width in [128, 256, 512] {
        for lane in [16, 32, 64, 128] {
            let shape = PackedShape::new(width, lane).unwrap();
            let layout = FloatLayout::from_width(lane).unwrap();
            let f = layout.fraction_bits;
            let e = layout.exponent_bits;
            let bias = (1u128 << (e - 1)) - 1;
            let one = bias << f;
            let half_ulp = (bias - f as u128 - 1) << f;
            let sign = 1u128 << (lane - 1);
            let two = (bias + 1) << f;
            // Ties, signed cancellation, exact subnormal addition, plus
            // signed zeros. No NaNs: payload selection is intentionally free.
            let pairs = [
                (one, half_ulp),
                (one | sign, half_ulp | sign),
                (one, one | sign),
                (1, 1),
                (0, sign),
                (two, one),
            ];
            let values: Vec<_> = (0..shape.lanes() as usize)
                .map(|i| pairs[i % pairs.len()])
                .collect();
            let raw = |v: u128| {
                SymExpr::new_bv_from_le_bytes(&v.to_le_bytes()[..lane.div_ceil(8) as usize], lane)
                    .unwrap()
            };
            let pack = |v: Vec<u128>| {
                PackedVector::from_lanes(shape, v.into_iter().map(raw).collect())
                    .unwrap()
                    .into_expr()
            };
            let a = variable(shape, "a");
            let b = variable(shape, "b");
            let m = SymExpr::new_var("rounding", 3);
            let mut s = Solver::new();
            s.assert(SymExpr::new_eq(
                a.expr().clone(),
                pack(values.iter().map(|x| x.0).collect()),
            ));
            s.assert(SymExpr::new_eq(
                b.expr().clone(),
                pack(values.iter().map(|x| x.1).collect()),
            ));
            let result = a
                .fp_arithmetic(Some(&b), FpOperation::Add, m.clone(), WriteMask::Unmasked)
                .unwrap();
            for (mode, name) in [
                (FpRounding::Rne, "RNE"),
                (FpRounding::Rna, "RNA"),
                (FpRounding::Rtp, "RTP"),
                (FpRounding::Rtn, "RTN"),
                (FpRounding::Rtz, "RTZ"),
            ] {
                let mut script = String::new();
                for &(x, y) in &values {
                    script.push_str(&format!("(simplify (fp.to_ieee_bv (fp.add {name} ((_ to_fp {e} {}) (_ bv{x} {lane})) ((_ to_fp {e} {}) (_ bv{y} {lane})))))\n",f+1,f+1));
                }
                let mut child = Command::new(&z3)
                    .args(["-smt2", "-in", "-T:20"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .spawn()
                    .unwrap();
                child
                    .stdin
                    .take()
                    .unwrap()
                    .write_all(script.as_bytes())
                    .unwrap();
                let result_z3 = child.wait_with_output().unwrap();
                assert!(result_z3.status.success());
                let rows = String::from_utf8(result_z3.stdout).unwrap();
                let expect: Vec<_> = rows
                    .lines()
                    .map(|line| {
                        if let Some(v) = line.strip_prefix("#x") {
                            u128::from_str_radix(v, 16).unwrap()
                        } else {
                            u128::from_str_radix(line.strip_prefix("#b").unwrap(), 2).unwrap()
                        }
                    })
                    .collect();
                assert_eq!(expect.len(), values.len());
                let actual = result.value.expr().clone();
                let expected = pack(expect);
                let assume = SymExpr::new_eq(m.clone(), mode.expr());
                assert_eq!(
                    s.check_sat_with_oracle(
                        None,
                        &[
                            assume.clone(),
                            SymExpr::new_neq(actual.clone(), expected.clone())
                        ]
                    )
                    .unwrap(),
                    SatResult::Unsat,
                    "{width}/{lane}/{name}"
                );
                assert_eq!(
                    s.check_sat_with_oracle(
                        None,
                        &[assume.clone(), SymExpr::new_eq(actual, expected)]
                    )
                    .unwrap(),
                    SatResult::Sat
                );
                assert_eq!(
                    s.check_sat_with_oracle(
                        None,
                        &[
                            assume,
                            SymExpr::new_neq(
                                result.raised.clone(),
                                c(FpException::Inexact.mask(), 5)
                            )
                        ]
                    )
                    .unwrap(),
                    SatResult::Unsat
                );
                count += 1;
                lane_count += values.len();
            }
        }
    }
    println!("{count} packed FP native Z3 cases, {lane_count} lane values");
}
