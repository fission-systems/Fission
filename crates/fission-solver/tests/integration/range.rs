//! Modular range propagation on the persistent expression DAG.
use std::collections::HashMap;

use fission_solver::aig::AigManager;
use fission_solver::range::{analyze_range, ModularRange, RangeValue};
use fission_solver::simplify::simplify_expr;
use fission_solver::{SatResult, Solver, Sort, SymExpr};

fn c(val: u64, size: u32) -> SymExpr {
    SymExpr::new_const(val, size)
}

fn mask(width: u32) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

fn signed(value: u64, width: u32) -> i128 {
    let value = i128::from(value & mask(width));
    let sign = 1i128 << (width - 1);
    if value & sign != 0 {
        value - (1i128 << width)
    } else {
        value
    }
}

fn expr_width(expr: &SymExpr) -> u32 {
    match expr.get_sort() {
        Sort::BitVector(width) => width,
        other => panic!("expected bitvector, got {other:?}"),
    }
}

fn eval(expr: &SymExpr, env: &HashMap<u32, u64>) -> u64 {
    match expr {
        SymExpr::Const { val, size } => val & mask(*size),
        SymExpr::Var { id, .. } => env[id],
        SymExpr::Add(a, b) => {
            let w = expr_width(expr);
            eval(a, env).wrapping_add(eval(b, env)) & mask(w)
        }
        SymExpr::Sub(a, b) => {
            let w = expr_width(expr);
            eval(a, env).wrapping_sub(eval(b, env)) & mask(w)
        }
        SymExpr::Mul(a, b) => {
            let w = expr_width(expr);
            eval(a, env).wrapping_mul(eval(b, env)) & mask(w)
        }
        SymExpr::And(a, b) => eval(a, env) & eval(b, env),
        SymExpr::Or(a, b) => eval(a, env) | eval(b, env),
        SymExpr::Xor(a, b) => eval(a, env) ^ eval(b, env),
        SymExpr::Shl(a, b) => {
            let w = expr_width(a);
            let amount = eval(b, env);
            if amount >= u64::from(w) {
                0
            } else {
                (eval(a, env) << amount as u32) & mask(w)
            }
        }
        SymExpr::Lshr(a, b) => {
            let w = expr_width(a);
            let amount = eval(b, env);
            if amount >= u64::from(w) {
                0
            } else {
                eval(a, env) >> amount as u32
            }
        }
        SymExpr::Ashr(a, b) => {
            let w = expr_width(a);
            let amount = eval(b, env);
            let value = signed(eval(a, env), w);
            if amount >= u64::from(w) {
                if value < 0 {
                    mask(w)
                } else {
                    0
                }
            } else {
                (value >> amount as u32) as u64 & mask(w)
            }
        }
        SymExpr::Eq(a, b) => u64::from(eval(a, env) == eval(b, env)),
        SymExpr::Neq(a, b) => u64::from(eval(a, env) != eval(b, env)),
        SymExpr::Ult(a, b) => u64::from(eval(a, env) < eval(b, env)),
        SymExpr::Ule(a, b) => u64::from(eval(a, env) <= eval(b, env)),
        SymExpr::Slt(a, b) => {
            let w = expr_width(a);
            u64::from(signed(eval(a, env), w) < signed(eval(b, env), w))
        }
        SymExpr::Sle(a, b) => {
            let w = expr_width(a);
            u64::from(signed(eval(a, env), w) <= signed(eval(b, env), w))
        }
        SymExpr::Sgt(a, b) => {
            let w = expr_width(a);
            u64::from(signed(eval(a, env), w) > signed(eval(b, env), w))
        }
        SymExpr::Ite { cond, t, f } => {
            if eval(cond, env) & 1 == 1 {
                eval(t, env)
            } else {
                eval(f, env)
            }
        }
        SymExpr::Concat(a, b) => {
            let low_width = expr_width(b);
            (eval(a, env) << low_width) | eval(b, env)
        }
        SymExpr::Extract { expr, lsb, size } => (eval(expr, env) >> lsb) & mask(*size),
        other => panic!("unexpected node in concrete evaluator: {other:?}"),
    }
}

fn assert_sound(range: &RangeValue, concrete: u64, label: &str) {
    assert!(
        range.contains(concrete),
        "{label}: concrete {concrete} not in {:?}",
        range.range()
    );
    assert!(!range.is_empty(), "{label}: unexpected Empty");
}

#[test]
fn range_transfer_is_sound_on_every_small_assignment() {
    for width in 1..=4u32 {
        let x = SymExpr::new_var(&format!("rx{width}"), width);
        let y = SymExpr::new_var(&format!("ry{width}"), width);
        let b = |e| Box::new(e);
        let expressions = vec![
            x.clone(),
            y.clone(),
            SymExpr::And(b(x.clone()), b(y.clone())),
            SymExpr::Or(b(x.clone()), b(y.clone())),
            SymExpr::Xor(b(x.clone()), b(y.clone())),
            SymExpr::Add(b(x.clone()), b(y.clone())),
            SymExpr::Sub(b(x.clone()), b(y.clone())),
            SymExpr::Mul(b(x.clone()), b(y.clone())),
            SymExpr::Shl(b(x.clone()), b(y.clone())),
            SymExpr::Lshr(b(x.clone()), b(y.clone())),
            SymExpr::Ashr(b(x.clone()), b(y.clone())),
            SymExpr::Extract {
                expr: b(SymExpr::Concat(b(x.clone()), b(y.clone()))),
                lsb: 0,
                size: width,
            },
            SymExpr::Extract {
                expr: b(SymExpr::Concat(b(x.clone()), b(y.clone()))),
                lsb: width,
                size: width,
            },
            SymExpr::Concat(b(x.clone()), b(y.clone())),
            SymExpr::Ite {
                cond: b(SymExpr::Ult(b(x.clone()), b(y.clone()))),
                t: b(x.clone()),
                f: b(y.clone()),
            },
            SymExpr::Eq(b(x.clone()), b(y.clone())),
            SymExpr::Neq(b(x.clone()), b(y.clone())),
            SymExpr::Ult(b(x.clone()), b(y.clone())),
            SymExpr::Ule(b(x.clone()), b(y.clone())),
            SymExpr::Slt(b(x.clone()), b(y.clone())),
            SymExpr::Sle(b(x.clone()), b(y.clone())),
            SymExpr::Sgt(b(x.clone()), b(y.clone())),
        ];
        let limit = 1u64 << width;
        for expr in expressions {
            let range = analyze_range(&expr).unwrap_or_else(|| panic!("no range for {expr:?}"));
            assert_eq!(range.width(), expr_width(&expr));
            for xv in 0..limit {
                for yv in 0..limit {
                    let mut env = HashMap::new();
                    let SymExpr::Var { id: xid, .. } = &x else {
                        unreachable!()
                    };
                    let SymExpr::Var { id: yid, .. } = &y else {
                        unreachable!()
                    };
                    env.insert(*xid, xv);
                    env.insert(*yid, yv);
                    let concrete = eval(&expr, &env);
                    assert_sound(
                        &range,
                        concrete,
                        &format!("{xv},{yv} width {width} expr {expr:?}"),
                    );
                }
            }
        }
    }
}

#[test]
fn range_transfer_matches_modular_examples_and_precision() {
    let x = SymExpr::new_var("x", 8);
    let y = SymExpr::new_var("y", 8);
    let p = SymExpr::new_var("p", 1);
    let b = |e| Box::new(e);

    let ranged = SymExpr::Or(b(x.clone()), b(c(250, 8)));
    let range = analyze_range(&ranged).unwrap();
    assert_eq!(
        range.range(),
        ModularRange::Interval {
            lower: 250,
            upper: 255
        }
    );
    let sum = SymExpr::Add(b(ranged.clone()), b(c(5, 8)));
    let range = analyze_range(&sum).unwrap();
    assert_eq!(
        range.range(),
        ModularRange::Wrapped {
            lower: 255,
            upper: 4
        }
    );
    for value in [255, 0, 1, 2, 3, 4] {
        assert!(range.contains(value));
    }
    assert!(!range.contains(5));

    let sub = analyze_range(&SymExpr::Sub(b(ranged.clone()), b(c(10, 8)))).unwrap();
    assert_eq!(
        sub.range(),
        ModularRange::Interval {
            lower: 240,
            upper: 245
        }
    );
    let mul = analyze_range(&SymExpr::Mul(b(ranged.clone()), b(c(2, 8)))).unwrap();
    assert_eq!(
        mul.range(),
        ModularRange::Interval {
            lower: 244,
            upper: 254
        }
    );
    let shl = analyze_range(&SymExpr::Shl(b(ranged.clone()), b(c(5, 8)))).unwrap();
    assert_eq!(
        shl.range(),
        ModularRange::Interval {
            lower: 64,
            upper: 224
        }
    );
    assert_eq!(
        analyze_range(&SymExpr::Lshr(b(ranged.clone()), b(c(4, 8))))
            .unwrap()
            .singleton_value(),
        Some(15)
    );
    assert_eq!(
        analyze_range(&SymExpr::Ashr(b(ranged.clone()), b(c(4, 8))))
            .unwrap()
            .singleton_value(),
        Some(255)
    );

    let ite = SymExpr::Ite {
        cond: b(p),
        t: b(SymExpr::And(b(x.clone()), b(c(7, 8)))),
        f: b(SymExpr::Or(
            b(SymExpr::And(b(y.clone()), b(c(7, 8)))),
            b(c(8, 8)),
        )),
    };
    assert_eq!(
        analyze_range(&ite).unwrap().range(),
        ModularRange::Interval {
            lower: 0,
            upper: 15
        }
    );

    let disjoint = analyze_range(&SymExpr::Neq(b(sum.clone()), b(c(5, 8)))).unwrap();
    assert_eq!(disjoint.singleton_value(), Some(1));
    assert_eq!(
        analyze_range(&SymExpr::Eq(b(sum), b(c(5, 8))))
            .unwrap()
            .singleton_value(),
        Some(0)
    );
    assert_eq!(
        analyze_range(&SymExpr::Ult(b(ranged.clone()), b(c(5, 8))))
            .unwrap()
            .singleton_value(),
        Some(0)
    );
    assert_eq!(
        analyze_range(&SymExpr::Ule(b(ranged.clone()), b(c(255, 8))))
            .unwrap()
            .singleton_value(),
        Some(1)
    );
    assert_eq!(
        analyze_range(&SymExpr::Slt(
            b(SymExpr::And(b(x.clone()), b(c(0x7f, 8)))),
            b(c(0x80, 8))
        ))
        .unwrap()
        .singleton_value(),
        Some(0)
    );

    assert_eq!(
        analyze_range(&SymExpr::Extract {
            expr: b(ranged),
            lsb: 4,
            size: 4,
        })
        .unwrap()
        .singleton_value(),
        Some(15)
    );
    let concat = analyze_range(&SymExpr::Concat(
        b(SymExpr::And(b(x), b(c(15, 8)))),
        b(SymExpr::And(b(y), b(c(15, 8)))),
    ))
    .unwrap();
    assert_eq!(concat.width(), 16);
    assert_eq!(
        concat.range(),
        ModularRange::Interval {
            lower: 0,
            upper: 0x0f0f
        }
    );
}

#[test]
fn range_rewrites_fold_conditions_and_preserve_solver_verdicts() {
    let x = SymExpr::new_var("x", 8);
    let y = SymExpr::new_var("y", 8);
    let b = |e| Box::new(e);
    let sum = SymExpr::Add(b(SymExpr::Or(b(x.clone()), b(c(250, 8)))), b(c(5, 8)));
    let impossible = SymExpr::Eq(b(sum.clone()), b(c(5, 8)));
    let always = SymExpr::Neq(b(sum.clone()), b(c(5, 8)));
    assert_eq!(simplify_expr(&impossible), c(0, 1));
    assert_eq!(simplify_expr(&always), c(1, 1));
    let ite = SymExpr::Ite {
        cond: b(always.clone()),
        t: b(x.clone()),
        f: b(y),
    };
    assert_eq!(simplify_expr(&ite), x);

    for (known, range) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut solver = Solver::with_abstract_analysis(known, range);
        solver.assert(always.clone());
        assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
        solver.assert(impossible.clone());
        assert_eq!(solver.check_sat().unwrap(), SatResult::Unsat);
    }
}

#[test]
fn range_mode_and_lookup_are_lifecycle_and_cache_independent() {
    let mem = SymExpr::new_array_var("mem", 8, 8);
    let x = SymExpr::new_var("x", 8);
    let y = SymExpr::new_var("y", 8);
    let b = |e| Box::new(e);
    let condition = SymExpr::Neq(
        b(SymExpr::Add(
            b(SymExpr::Or(b(x.clone()), b(c(250, 8)))),
            b(c(5, 8)),
        )),
        b(c(5, 8)),
    );
    let index = SymExpr::Ite {
        cond: b(condition),
        t: b(x),
        f: b(y),
    };
    let select = SymExpr::ArraySelect {
        array: b(mem),
        index: b(index),
    };

    let mut aig = AigManager::new();
    aig.set_dag_alias_limit(0);
    let bits = aig.lower_expr(&select);
    assert!(aig.range_enabled());
    assert!(aig.lowering_stats().range_rewrite_hits > 0);
    assert!(!aig.set_range_enabled(false));
    assert!(aig.range_enabled());
    let before = (
        aig.dag_node_count(),
        aig.dag_alias_count(),
        aig.node_count(),
    );
    assert_eq!(aig.get_array_select_bits(&select), Some(&bits));
    assert_eq!(
        (
            aig.dag_node_count(),
            aig.dag_alias_count(),
            aig.node_count()
        ),
        before
    );

    let mut disabled = AigManager::new();
    assert!(disabled.set_range_enabled(false));
    let _ = disabled.lower_expr(&select);
    assert!(!disabled.set_range_enabled(true));
    assert!(!disabled.range_enabled());

    let mut solver = Solver::new();
    let read = SymExpr::ArraySelect {
        array: b(SymExpr::new_array_var("other", 8, 8)),
        index: b(SymExpr::new_var("idx", 8)),
    };
    let assumption = SymExpr::Eq(b(read), b(c(42, 8)));
    assert_eq!(
        solver
            .check_sat_with_oracle(None, std::slice::from_ref(&assumption))
            .unwrap(),
        SatResult::Sat
    );
    assert!(solver.bv_theory().aig.dag_node_count() > 0);
    solver.set_range_enabled(false);
    assert!(!solver.range_enabled());
    assert!(!solver.bv_theory().aig.range_enabled());
    assert_eq!(solver.bv_theory().aig.dag_node_count(), 0);
    assert_eq!(
        solver
            .check_sat_with_oracle(None, std::slice::from_ref(&assumption))
            .unwrap(),
        SatResult::Sat
    );
}

#[test]
fn range_rewrites_reduce_aig_and_cnf_work_and_leave_wide_fallback() {
    let x = SymExpr::new_var("x", 8);
    let y = SymExpr::new_var("y", 8);
    let b = |e| Box::new(e);
    let condition = SymExpr::Neq(
        b(SymExpr::Add(
            b(SymExpr::Or(b(x.clone()), b(c(250, 8)))),
            b(c(5, 8)),
        )),
        b(c(5, 8)),
    );
    let query = SymExpr::Eq(
        b(SymExpr::Ite {
            cond: b(condition),
            t: b(SymExpr::Mul(b(x.clone()), b(y.clone()))),
            f: b(SymExpr::Add(b(x), b(y))),
        }),
        b(c(42, 8)),
    );
    let mut metrics = Vec::new();
    for (known, range) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut aig = AigManager::new();
        aig.set_known_bits_enabled(known);
        aig.set_range_enabled(range);
        let bits = aig.lower_expr(&query);
        assert_eq!(bits.len(), 1);
        let mut cnf = fission_solver::cnf::CnfBuilder::new();
        aig.to_cnf(&mut cnf);
        metrics.push((
            known,
            range,
            aig.node_count(),
            cnf.num_vars(),
            cnf.clauses.len(),
        ));
    }
    let baseline = metrics[0];
    let known_only = metrics[1];
    let range_only = metrics[2];
    let combined = metrics[3];
    for metric in [baseline, known_only, range_only, combined] {
        assert!(combined.2 <= metric.2, "{metric:?} vs {combined:?}");
        assert!(combined.3 <= metric.3, "{metric:?} vs {combined:?}");
        assert!(combined.4 <= metric.4, "{metric:?} vs {combined:?}");
    }
    assert!(combined.2 < known_only.2);
    assert!(combined.2 < range_only.2);
    assert!(combined.2 < baseline.2);
    assert!(combined.3 < known_only.3);
    assert!(combined.3 < range_only.3);
    assert!(combined.4 < baseline.4);

    let wide = SymExpr::new_var("wide", 128);
    let wide_expr = SymExpr::Add(b(wide.clone()), b(wide));
    assert!(analyze_range(&wide_expr).is_none());
    assert_eq!(simplify_expr(&wide_expr), wide_expr);
}

#[test]
fn range_transfer_is_sound_at_width_boundaries() {
    let mut seed = 0x1234_5678_9abc_def1u64;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    for width in [8u32, 16, 32, 64] {
        let x = SymExpr::new_var(&format!("bx{width}"), width);
        let y = SymExpr::new_var(&format!("by{width}"), width);
        let b = |e| Box::new(e);
        let all = mask(width);
        let pattern = 0x0f0f_0f0f_0f0f_0f0f & all;
        let exprs = vec![
            SymExpr::Add(b(x.clone()), b(c(all, width))),
            SymExpr::Sub(b(x.clone()), b(c(all, width))),
            SymExpr::Mul(b(x.clone()), b(c(all, width))),
            SymExpr::Add(
                b(SymExpr::Or(b(x.clone()), b(c(pattern, width)))),
                b(c(5 & all, width)),
            ),
            SymExpr::Shl(
                b(SymExpr::Or(b(x.clone()), b(c(pattern, width)))),
                b(c(4 & all, width)),
            ),
            SymExpr::Lshr(
                b(SymExpr::Or(b(x.clone()), b(c(pattern, width)))),
                b(c(4 & all, width)),
            ),
            SymExpr::Ashr(b(x.clone()), b(c(3, width))),
            SymExpr::Ult(
                b(SymExpr::Or(b(x.clone()), b(c(0x80 & all, width)))),
                b(c(0x20 & all, width)),
            ),
        ];
        for expr in exprs {
            let range = analyze_range(&expr).expect("range available");
            assert_eq!(range.width(), expr_width(&expr));
            for _ in 0..128 {
                let xv = next() & all;
                let yv = next() & all;
                let mut env = HashMap::new();
                let SymExpr::Var { id: xid, .. } = &x else {
                    unreachable!()
                };
                let SymExpr::Var { id: yid, .. } = &y else {
                    unreachable!()
                };
                env.insert(*xid, xv);
                env.insert(*yid, yv);
                let concrete = eval(&expr, &env);
                assert_sound(&range, concrete, &format!("width {width} {expr:?}"));
            }
        }
    }
}

#[test]
fn reduced_product_combines_range_bits_into_known_bits() {
    let x = SymExpr::new_var("x", 8);
    let expr = SymExpr::Mul(
        Box::new(SymExpr::Or(Box::new(x), Box::new(c(250, 8)))),
        Box::new(c(2, 8)),
    );
    let mut aig = AigManager::new();
    let known = aig.known_bits_of(&expr).expect("known bits");
    // Direct known-bits Mul keeps only the guaranteed trailing zero; the
    // range [244, 254] supplies the fixed high nibble.
    assert!(known.known_zero().bit(0));
    assert_eq!(known.known_one().low_u64(), 0xf0);
    let range = aig.range_of(&expr).expect("range");
    assert_eq!(
        range.range(),
        ModularRange::Interval {
            lower: 244,
            upper: 254
        }
    );
}

#[test]
fn mixed_width_range_arithmetic_zero_extends_narrow_operand() {
    let x4 = SymExpr::new_var("x4", 4);
    let y8 = SymExpr::new_var("y8", 8);
    let low = SymExpr::Or(Box::new(x4.clone()), Box::new(c(8, 4)));
    let high = SymExpr::Or(Box::new(y8), Box::new(c(240, 8)));
    let add = analyze_range(&SymExpr::Add(Box::new(low.clone()), Box::new(high.clone()))).unwrap();
    assert_eq!(add.width(), 8);
    assert_eq!(
        add.range(),
        ModularRange::Wrapped {
            lower: 248,
            upper: 14
        }
    );
    let sub = analyze_range(&SymExpr::Sub(Box::new(high), Box::new(low.clone()))).unwrap();
    assert_eq!(
        sub.range(),
        ModularRange::Interval {
            lower: 225,
            upper: 247
        }
    );
    let mul = analyze_range(&SymExpr::Mul(Box::new(low), Box::new(c(2, 8)))).unwrap();
    assert_eq!(
        mul.range(),
        ModularRange::Interval {
            lower: 16,
            upper: 30
        }
    );
}
