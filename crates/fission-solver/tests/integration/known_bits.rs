//! Known-bits abstract interpretation and its word-level rewrites.
use std::collections::HashMap;

use fission_solver::aig::{AigLit, AigManager};
use fission_solver::known_bits::{analyze_known_bits, KnownBits};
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

fn assert_sound(kb: &KnownBits, concrete: u64, label: &str) {
    for bit in 0..kb.width() {
        let value = (concrete >> bit) & 1 == 1;
        if kb.known_zero().bit(bit) {
            assert!(!value, "{label}: bit {bit} claimed zero but was one");
        }
        if kb.known_one().bit(bit) {
            assert!(value, "{label}: bit {bit} claimed one but was zero");
        }
        assert!(
            !(kb.known_zero().bit(bit) && kb.known_one().bit(bit)),
            "{label}: bit {bit} both zero and one"
        );
    }
}

#[test]
fn known_bits_transfer_is_sound_on_every_small_assignment() {
    for width in 1..=4u32 {
        let x = SymExpr::new_var(&format!("x{width}"), width);
        let y = SymExpr::new_var(&format!("y{width}"), width);
        let bx = |e| Box::new(e);
        let expressions = vec![
            x.clone(),
            y.clone(),
            SymExpr::And(bx(x.clone()), bx(y.clone())),
            SymExpr::Or(bx(x.clone()), bx(y.clone())),
            SymExpr::Xor(bx(x.clone()), bx(y.clone())),
            SymExpr::Add(bx(x.clone()), bx(y.clone())),
            SymExpr::Sub(bx(x.clone()), bx(y.clone())),
            SymExpr::Mul(bx(x.clone()), bx(y.clone())),
            SymExpr::Shl(bx(x.clone()), bx(y.clone())),
            SymExpr::Lshr(bx(x.clone()), bx(y.clone())),
            SymExpr::Ashr(bx(x.clone()), bx(y.clone())),
            SymExpr::Extract {
                expr: bx(SymExpr::Concat(bx(x.clone()), bx(y.clone()))),
                lsb: 0,
                size: width,
            },
            SymExpr::Extract {
                expr: bx(SymExpr::Concat(bx(x.clone()), bx(y.clone()))),
                lsb: width,
                size: width,
            },
            SymExpr::Concat(bx(x.clone()), bx(y.clone())),
            SymExpr::Ite {
                cond: bx(SymExpr::Ult(bx(x.clone()), bx(y.clone()))),
                t: bx(x.clone()),
                f: bx(y.clone()),
            },
            SymExpr::Eq(bx(x.clone()), bx(y.clone())),
            SymExpr::Neq(bx(x.clone()), bx(y.clone())),
            SymExpr::Ult(bx(x.clone()), bx(y.clone())),
            SymExpr::Ule(bx(x.clone()), bx(y.clone())),
            SymExpr::Slt(bx(x.clone()), bx(y.clone())),
            SymExpr::Sle(bx(x.clone()), bx(y.clone())),
            SymExpr::Sgt(bx(x.clone()), bx(y.clone())),
        ];
        let limit = 1u64 << width;
        for expr in expressions {
            let kb =
                analyze_known_bits(&expr).unwrap_or_else(|| panic!("no known bits for {expr:?}"));
            assert_eq!(kb.width(), expr_width(&expr));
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
                        &kb,
                        concrete,
                        &format!("{xv},{yv} width {width} expr {expr:?}"),
                    );
                }
            }
        }
    }
}

#[test]
fn known_bits_transfer_is_sound_at_width_boundaries() {
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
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
            SymExpr::And(b(x.clone()), b(c(all, width))),
            SymExpr::Or(b(x.clone()), b(c(pattern, width))),
            SymExpr::Add(
                b(SymExpr::And(b(x.clone()), b(c(pattern, width)))),
                b(y.clone()),
            ),
            SymExpr::Sub(b(x.clone()), b(SymExpr::And(b(y.clone()), b(c(1, width))))),
            SymExpr::Mul(
                b(SymExpr::And(b(x.clone()), b(c(0xfc & all, width)))),
                b(c(4, width)),
            ),
            SymExpr::Shl(
                b(SymExpr::And(b(x.clone()), b(c(0x0f & all, width)))),
                b(c(4, width)),
            ),
            SymExpr::Lshr(
                b(SymExpr::And(b(x.clone()), b(c(pattern, width)))),
                b(c(4, width)),
            ),
            SymExpr::Ashr(b(x.clone()), b(c(3, width))),
        ];
        for expr in exprs {
            let kb = analyze_known_bits(&expr).expect("known bits");
            assert_eq!(kb.width(), width);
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
                assert_sound(&kb, concrete, &format!("width {width} {expr:?}"));
            }
        }
    }
}

#[test]
fn known_bits_propagates_expected_masks_and_carries() {
    let x = SymExpr::new_var("x", 8);
    let y = SymExpr::new_var("y", 8);
    let b = |e| Box::new(e);

    let masked = analyze_known_bits(&SymExpr::And(b(x.clone()), b(c(0x0f, 8)))).unwrap();
    assert_eq!(
        masked.known_zero(),
        fission_solver::known_bits::BitMask::from_u64(0xf0)
    );
    assert!(!masked.known_one().any());

    let ranged = analyze_known_bits(&SymExpr::Or(
        b(SymExpr::And(b(x.clone()), b(c(0x0f, 8)))),
        b(c(0x80, 8)),
    ))
    .unwrap();
    assert_eq!(
        ranged.known_one(),
        fission_solver::known_bits::BitMask::from_u64(0x80)
    );
    assert_eq!(
        ranged.known_zero(),
        fission_solver::known_bits::BitMask::from_u64(0x70)
    );

    let shl = analyze_known_bits(&SymExpr::Shl(
        b(SymExpr::And(b(x.clone()), b(c(0x0f, 8)))),
        b(c(4, 8)),
    ))
    .unwrap();
    assert_eq!(
        shl.known_zero(),
        fission_solver::known_bits::BitMask::from_u64(0x0f)
    );

    let lshr = analyze_known_bits(&SymExpr::Lshr(
        b(SymExpr::And(b(x.clone()), b(c(0xf0, 8)))),
        b(c(4, 8)),
    ))
    .unwrap();
    assert_eq!(
        lshr.known_zero(),
        fission_solver::known_bits::BitMask::from_u64(0xf0)
    );

    let ashr = analyze_known_bits(&SymExpr::Ashr(
        b(SymExpr::Or(
            b(SymExpr::And(b(x.clone()), b(c(0x07, 8)))),
            b(c(0x70, 8)),
        )),
        b(c(1, 8)),
    ))
    .unwrap();
    assert_eq!(
        ashr.known_zero(),
        fission_solver::known_bits::BitMask::from_u64(0xc4)
    );
    assert_eq!(
        ashr.known_one(),
        fission_solver::known_bits::BitMask::from_u64(0x38)
    );

    let extracted = analyze_known_bits(&SymExpr::Extract {
        expr: b(SymExpr::Concat(
            b(SymExpr::And(b(x.clone()), b(c(0x0f, 8)))),
            b(y.clone()),
        )),
        lsb: 8,
        size: 8,
    })
    .unwrap();
    assert_eq!(
        extracted.known_zero(),
        fission_solver::known_bits::BitMask::from_u64(0xf0)
    );

    let add = analyze_known_bits(&SymExpr::Add(
        b(SymExpr::And(b(x.clone()), b(c(1, 4)))),
        b(c(2, 4)),
    ))
    .unwrap();
    assert_eq!(add.width(), 8);
    assert_eq!(
        add.known_zero(),
        fission_solver::known_bits::BitMask::from_u64(0xfc)
    );
    assert_eq!(
        add.known_one(),
        fission_solver::known_bits::BitMask::from_u64(0x02)
    );

    let sub = analyze_known_bits(&SymExpr::Sub(
        b(SymExpr::And(b(x.clone()), b(c(1, 4)))),
        b(c(2, 4)),
    ))
    .unwrap();
    assert_eq!(
        sub.known_one(),
        fission_solver::known_bits::BitMask::from_u64(0xfe)
    );

    let mul = analyze_known_bits(&SymExpr::Mul(
        b(SymExpr::And(b(x.clone()), b(c(0xfc, 8)))),
        b(c(4, 8)),
    ))
    .unwrap();
    assert_eq!(
        mul.known_zero(),
        fission_solver::known_bits::BitMask::from_u64(0x0f)
    );

    let p = SymExpr::new_var("p", 1);
    let ite = analyze_known_bits(&SymExpr::Ite {
        cond: b(p),
        t: b(SymExpr::And(b(x), b(c(0x0f, 8)))),
        f: b(SymExpr::And(b(y), b(c(0x0f, 8)))),
    })
    .unwrap();
    assert_eq!(
        ite.known_zero(),
        fission_solver::known_bits::BitMask::from_u64(0xf0)
    );
}

#[test]
fn known_bits_rewrites_fold_impossible_conditions_and_extracts() {
    let x = SymExpr::new_var("x", 8);
    let b = |e| Box::new(e);
    let ranged = SymExpr::Or(b(SymExpr::And(b(x.clone()), b(c(0x0f, 8)))), b(c(0x80, 8)));
    assert_eq!(
        fission_solver::simplify::simplify_expr(&SymExpr::Ult(b(ranged.clone()), b(c(0x80, 8)))),
        c(0, 1)
    );
    assert_eq!(
        fission_solver::simplify::simplify_expr(&SymExpr::Ule(b(ranged), b(c(0x8f, 8)))),
        c(1, 1)
    );
    assert_eq!(
        fission_solver::simplify::simplify_expr(&SymExpr::Slt(
            b(SymExpr::And(b(x.clone()), b(c(0x7f, 8)))),
            b(c(0x80, 8)),
        )),
        c(0, 1)
    );
    assert_eq!(
        fission_solver::simplify::simplify_expr(&SymExpr::Eq(
            b(SymExpr::And(b(x.clone()), b(c(1, 8)))),
            b(c(2, 8)),
        )),
        c(0, 1)
    );
    assert_eq!(
        fission_solver::simplify::simplify_expr(&SymExpr::Neq(
            b(SymExpr::And(b(x.clone()), b(c(1, 8)))),
            b(c(2, 8)),
        )),
        c(1, 1)
    );
    assert_eq!(
        fission_solver::simplify::simplify_expr(&SymExpr::Extract {
            expr: b(SymExpr::And(b(x.clone()), b(c(0x0f, 8)))),
            lsb: 4,
            size: 4,
        }),
        c(0, 4)
    );
    assert_eq!(
        fission_solver::simplify::simplify_expr(&SymExpr::Extract {
            expr: b(SymExpr::Shl(
                b(SymExpr::And(b(x.clone()), b(c(0x0f, 8)))),
                b(c(4, 8)),
            )),
            lsb: 0,
            size: 4,
        }),
        c(0, 4)
    );
    let p = SymExpr::new_var("p", 1);
    let y = SymExpr::new_var("y", 8);
    let ite = SymExpr::Ite {
        cond: b(p),
        t: b(SymExpr::And(b(x), b(c(0x0f, 8)))),
        f: b(SymExpr::And(b(y), b(c(0x0f, 8)))),
    };
    assert_eq!(
        fission_solver::simplify::simplify_expr(&SymExpr::Eq(b(ite), b(c(0x80, 8)))),
        c(0, 1)
    );
}

#[test]
fn known_bits_rewrites_preserve_solver_verdicts_and_models() {
    let x = SymExpr::new_var("x", 8);
    let b = |e| Box::new(e);
    let impossible = SymExpr::Ult(
        b(SymExpr::Or(
            b(SymExpr::And(b(x.clone()), b(c(0x0f, 8)))),
            b(c(0x80, 8)),
        )),
        b(c(0x80, 8)),
    );
    for enabled in [true, false] {
        let mut solver = Solver::new();
        solver.set_known_bits_enabled(enabled);
        solver.assert(impossible.clone());
        assert_eq!(solver.check_sat().unwrap(), SatResult::Unsat);
    }

    // The toggle survives backend rebuilds.
    let mut solver = Solver::new();
    solver.set_known_bits_enabled(false);
    assert!(!solver.known_bits_enabled());
    solver.assert(c(1, 1));
    solver.clear_assertions();
    assert!(!solver.known_bits_enabled());
    assert!(!solver.bv_theory().aig.known_bits_enabled());
    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);

    let mem = SymExpr::new_array_var("mem", 8, 8);
    let select = SymExpr::ArraySelect {
        array: b(mem),
        index: b(x.clone()),
    };
    assert_eq!(
        fission_solver::simplify::simplify_expr(&select),
        select,
        "known bits must not rewrite array terms"
    );
}

#[test]
fn known_bits_model_lookup_and_alias_cache_are_independent() {
    let x = SymExpr::new_var("x", 8);
    let b = |e| Box::new(e);
    let ranged = SymExpr::Or(b(SymExpr::And(b(x), b(c(0x0f, 8)))), b(c(0x80, 8)));
    let condition = SymExpr::Ult(b(ranged.clone()), b(c(0x80, 8)));
    let results: Vec<_> = [0usize, 1, 250_000]
        .into_iter()
        .map(|limit| {
            let mut aig = AigManager::new();
            aig.set_dag_alias_limit(limit);
            let kb = aig.known_bits_of(&ranged).expect("known bits available");
            assert_eq!(
                kb.known_one(),
                fission_solver::known_bits::BitMask::from_u64(0x80)
            );
            let bits = aig.lower_expr(&condition);
            assert_eq!(bits, vec![AigLit::FALSE]);
            assert_eq!(aig.node_count(), 0);
            aig.dag_node_count()
        })
        .collect();
    assert_eq!(results[0], results[1]);
    assert_eq!(results[1], results[2]);
}

#[test]
fn known_bits_reduces_aig_and_cnf_work() {
    let x = SymExpr::new_var("x", 8);
    let y = SymExpr::new_var("y", 8);
    let b = |e| Box::new(e);
    let query = SymExpr::Eq(
        b(SymExpr::Ite {
            cond: b(SymExpr::Eq(
                b(SymExpr::And(b(x.clone()), b(c(0x0f, 8)))),
                b(c(0x80, 8)),
            )),
            t: b(SymExpr::Add(b(x.clone()), b(y.clone()))),
            f: b(SymExpr::Mul(b(x), b(y))),
        }),
        b(c(42, 8)),
    );

    let mut enabled = AigManager::new();
    let on_bits = enabled.lower_expr(&query);
    let mut off = AigManager::new();
    off.set_known_bits_enabled(false);
    let off_bits = off.lower_expr(&query);
    assert_eq!(on_bits.len(), 1);
    assert_eq!(off_bits.len(), 1);
    let mut cnf_on = fission_solver::cnf::CnfBuilder::new();
    enabled.to_cnf(&mut cnf_on);
    let mut cnf_off = fission_solver::cnf::CnfBuilder::new();
    off.to_cnf(&mut cnf_off);
    assert!(enabled.node_count() < off.node_count());
    assert!(cnf_on.num_vars() < cnf_off.num_vars());
    assert!(cnf_on.clauses.len() < cnf_off.clauses.len());

    for enabled_flag in [true, false] {
        let mut solver = Solver::new();
        solver.set_known_bits_enabled(enabled_flag);
        solver.assert(query.clone());
        assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
        assert!(solver.bv_theory().aig.unsupported().is_empty());
    }
}

#[test]
fn known_bits_wide_512_analysis_keeps_masks() {
    let mut bytes = vec![0xffu8; 64];
    bytes[0] = 0x0f;
    let mask_value = SymExpr::new_bv_from_le_bytes(&bytes, 512).expect("512-bit literal");
    let wide = SymExpr::new_var("wide", 512);
    let and = SymExpr::And(Box::new(wide), Box::new(mask_value));
    let kb = analyze_known_bits(&and).expect("512-bit known bits");
    assert_eq!(kb.width(), 512);
    for bit in 0..512 {
        assert_eq!(kb.known_zero().bit(bit), (4..8).contains(&bit), "bit {bit}");
        assert!(!kb.known_one().bit(bit), "bit {bit}");
    }
}

#[test]
fn known_bits_preserves_incremental_and_push_pop_semantics() {
    let x = SymExpr::new_var("x", 8);
    let b = |e| Box::new(e);
    let impossible = SymExpr::Ult(
        b(SymExpr::Or(
            b(SymExpr::And(b(x.clone()), b(c(0x0f, 8)))),
            b(c(0x80, 8)),
        )),
        b(c(0x80, 8)),
    );

    let mut solver = Solver::new();
    solver.assert(impossible.clone());
    assert_eq!(solver.check_sat().unwrap(), SatResult::Unsat);
    solver.set_known_bits_enabled(false);
    assert_eq!(solver.check_sat().unwrap(), SatResult::Unsat);
    solver.set_known_bits_enabled(true);
    assert_eq!(solver.check_sat().unwrap(), SatResult::Unsat);
    solver.clear_assertions();
    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);

    assert_eq!(
        solver
            .check_sat_with_oracle(None, std::slice::from_ref(&impossible))
            .unwrap(),
        SatResult::Unsat
    );
    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);

    let script = "(declare-const x (_ BitVec 8))(push 1)(assert (bvult (bvor (bvand x #x0f) #x80) #x80))(check-sat)(pop 1)(check-sat)";
    let out = fission_solver::smtlib::run_script(script).expect("incremental script runs");
    assert_eq!(out, ["unsat", "sat"]);
}

#[test]
fn known_bits_mode_change_requires_a_pristine_manager() {
    let mem = SymExpr::new_array_var("mem", 8, 8);
    let x = SymExpr::new_var("x", 8);
    let b = |e| Box::new(e);
    // The outer AND is folded to zero only by known-bits analysis.
    let index = SymExpr::And(b(SymExpr::And(b(x), b(c(0x0f, 8)))), b(c(0xf0, 8)));
    let select = SymExpr::ArraySelect {
        array: b(mem),
        index: b(index),
    };

    let mut aig = AigManager::new();
    assert!(aig.set_known_bits_enabled(true));
    aig.set_dag_alias_limit(0);
    let bits = aig.lower_expr(&select);
    assert!(aig.known_bits_enabled());
    assert!(
        !aig.set_known_bits_enabled(false),
        "a populated manager must refuse a mode change"
    );
    assert!(aig.known_bits_enabled());
    let before = (
        aig.dag_node_count(),
        aig.dag_alias_count(),
        aig.node_count(),
    );
    assert_eq!(
        aig.get_array_select_bits(&select),
        Some(&bits),
        "canonical lookup must remain cache/mode independent"
    );
    assert_eq!(
        (
            aig.dag_node_count(),
            aig.dag_alias_count(),
            aig.node_count()
        ),
        before
    );

    let mut disabled = AigManager::new();
    assert!(disabled.set_known_bits_enabled(false));
    assert!(!disabled.known_bits_enabled());
    let _ = disabled.lower_expr(&select);
    assert!(!disabled.set_known_bits_enabled(true));
    assert!(!disabled.known_bits_enabled());
}

#[test]
fn known_bits_toggle_rebuilds_an_assumption_only_backend() {
    let mem = SymExpr::new_array_var("mem", 8, 8);
    let index = SymExpr::new_var("index", 8);
    let read = SymExpr::ArraySelect {
        array: Box::new(mem),
        index: Box::new(index),
    };
    let assumption = SymExpr::Eq(Box::new(read), Box::new(c(42, 8)));

    let mut solver = Solver::new();
    assert_eq!(
        solver
            .check_sat_with_oracle(None, std::slice::from_ref(&assumption))
            .unwrap(),
        SatResult::Sat
    );
    assert!(solver.bv_theory().aig.dag_node_count() > 0);
    solver.set_known_bits_enabled(false);
    assert!(!solver.known_bits_enabled());
    assert!(!solver.bv_theory().aig.known_bits_enabled());
    assert_eq!(
        solver.bv_theory().aig.dag_node_count(),
        0,
        "assumption-only DAG/AIG/CNF/array state must be rebuilt"
    );
    assert_eq!(
        solver
            .check_sat_with_oracle(None, std::slice::from_ref(&assumption))
            .unwrap(),
        SatResult::Sat
    );
}
