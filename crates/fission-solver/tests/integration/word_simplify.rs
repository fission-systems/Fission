//! Word-level bitvector simplification before AIG lowering.
use std::collections::HashMap;

use fission_solver::aig::AigManager;
use fission_solver::simplify::simplify_expr;
use fission_solver::{ModelValue, SatResult, Solver, Sort, SymExpr};

fn c(val: u64, size: u32) -> SymExpr {
    SymExpr::Const { val, size }
}

fn var() -> SymExpr {
    SymExpr::new_var("x", 4)
}

#[test]
fn simplify_known_identities() {
    let x = var();
    let y = SymExpr::new_var("y", 4);
    let bit = SymExpr::new_const(1, 1);
    let zero = c(0, 4);

    assert_eq!(
        simplify_expr(&SymExpr::Add(Box::new(x.clone()), Box::new(zero.clone()))),
        x
    );
    assert_eq!(
        simplify_expr(&SymExpr::Sub(Box::new(x.clone()), Box::new(x.clone()))),
        zero
    );
    assert_eq!(
        simplify_expr(&SymExpr::Mul(Box::new(x.clone()), Box::new(zero.clone()))),
        zero
    );
    assert_eq!(
        simplify_expr(&SymExpr::And(Box::new(x.clone()), Box::new(zero.clone()))),
        zero
    );
    assert_eq!(
        simplify_expr(&SymExpr::Or(Box::new(x.clone()), Box::new(zero.clone()))),
        x
    );
    assert_eq!(
        simplify_expr(&SymExpr::And(Box::new(x.clone()), Box::new(c(0xf, 4)))),
        x
    );
    let twice_not = SymExpr::Xor(
        Box::new(SymExpr::Xor(Box::new(x.clone()), Box::new(c(0xf, 4)))),
        Box::new(c(0xf, 4)),
    );
    assert_eq!(simplify_expr(&twice_not), x);
    assert_eq!(
        simplify_expr(&SymExpr::Xor(
            Box::new(SymExpr::Xor(Box::new(x.clone()), Box::new(y.clone()),)),
            Box::new(y.clone()),
        )),
        x
    );
    assert_eq!(
        simplify_expr(&SymExpr::Add(
            Box::new(SymExpr::Sub(Box::new(x.clone()), Box::new(y.clone()),)),
            Box::new(y.clone()),
        )),
        x
    );
    assert_eq!(
        simplify_expr(&SymExpr::Add(
            Box::new(SymExpr::Add(Box::new(x.clone()), Box::new(c(5, 4)),)),
            Box::new(c(3, 4)),
        )),
        SymExpr::Add(Box::new(x.clone()), Box::new(c(8, 4)))
    );
    assert_eq!(
        simplify_expr(&SymExpr::Shl(Box::new(x.clone()), Box::new(zero.clone()),)),
        x
    );
    assert_eq!(
        simplify_expr(&SymExpr::Lshr(Box::new(c(8, 4)), Box::new(c(1, 4)),)),
        c(4, 4)
    );
    assert_eq!(
        simplify_expr(&SymExpr::Ashr(Box::new(c(0x8, 4)), Box::new(c(1, 4)),)),
        c(0xc, 4)
    );
    assert_eq!(
        simplify_expr(&SymExpr::Eq(Box::new(x.clone()), Box::new(x.clone()))),
        bit
    );
    assert_eq!(
        simplify_expr(&SymExpr::Ult(Box::new(x.clone()), Box::new(x.clone()))),
        c(0, 1)
    );
    assert_eq!(
        simplify_expr(&SymExpr::Ite {
            cond: Box::new(bit),
            t: Box::new(x.clone()),
            f: Box::new(y.clone()),
        }),
        x
    );
    assert_eq!(
        simplify_expr(&SymExpr::Ite {
            cond: Box::new(c(0, 1)),
            t: Box::new(x.clone()),
            f: Box::new(y.clone()),
        }),
        y
    );
    let concat = SymExpr::Concat(Box::new(c(5, 4)), Box::new(c(2, 4)));
    assert_eq!(
        simplify_expr(&SymExpr::Extract {
            expr: Box::new(concat.clone()),
            lsb: 4,
            size: 4,
        }),
        c(5, 4)
    );
    assert_eq!(
        simplify_expr(&SymExpr::Extract {
            expr: Box::new(concat),
            lsb: 0,
            size: 4,
        }),
        c(2, 4)
    );
    assert_eq!(
        simplify_expr(&SymExpr::Extract {
            expr: Box::new(SymExpr::Extract {
                expr: Box::new(x.clone()),
                lsb: 0,
                size: 4,
            }),
            lsb: 1,
            size: 2,
        }),
        SymExpr::Extract {
            expr: Box::new(x),
            lsb: 1,
            size: 2,
        }
    );
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn bv(rng: &mut Rng, vars: &[SymExpr], width: u32, depth: u32) -> SymExpr {
    if depth == 0 || rng.below(4) == 0 {
        return if rng.below(3) == 0 {
            c(rng.next(), width)
        } else {
            vars[rng.below(vars.len() as u64) as usize].clone()
        };
    }
    let operand = |rng: &mut Rng| Box::new(bv(rng, vars, width, depth - 1));
    match rng.below(12) {
        0 => SymExpr::Add(operand(rng), operand(rng)),
        1 => SymExpr::Sub(operand(rng), operand(rng)),
        2 => SymExpr::Mul(operand(rng), operand(rng)),
        3 => SymExpr::And(operand(rng), operand(rng)),
        4 => SymExpr::Or(operand(rng), operand(rng)),
        5 => SymExpr::Xor(operand(rng), operand(rng)),
        6 => SymExpr::Shl(operand(rng), Box::new(c(rng.below(6), width))),
        7 => SymExpr::Lshr(operand(rng), Box::new(c(rng.below(6), width))),
        8 => SymExpr::Ashr(operand(rng), Box::new(c(rng.below(6), width))),
        9 | 10 => SymExpr::Extract {
            expr: Box::new(SymExpr::Concat(operand(rng), operand(rng))),
            lsb: rng.below(u64::from(width) + 1) as u32,
            size: width,
        },
        _ => SymExpr::Ite {
            cond: Box::new(bool_expr(rng, vars, width, depth - 1)),
            t: operand(rng),
            f: operand(rng),
        },
    }
}

fn bool_expr(rng: &mut Rng, vars: &[SymExpr], width: u32, depth: u32) -> SymExpr {
    let kind = rng.below(7);
    let lhs = bv(rng, vars, width, depth);
    let rhs = bv(rng, vars, width, depth);
    match kind {
        0 => SymExpr::Eq(Box::new(lhs), Box::new(rhs)),
        1 => SymExpr::Neq(Box::new(lhs), Box::new(rhs)),
        2 => SymExpr::Ult(Box::new(lhs), Box::new(rhs)),
        3 => SymExpr::Ule(Box::new(lhs), Box::new(rhs)),
        4 => SymExpr::Slt(Box::new(lhs), Box::new(rhs)),
        5 => SymExpr::Sle(Box::new(lhs), Box::new(rhs)),
        _ => SymExpr::Sgt(Box::new(lhs), Box::new(rhs)),
    }
}

fn mask(width: u32) -> u64 {
    if width == 64 {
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

fn width(expr: &SymExpr) -> u32 {
    match expr.get_sort() {
        fission_solver::ast::Sort::BitVector(w) => w,
        other => panic!("non-bitvector sort {other:?}"),
    }
}

fn eval(expr: &SymExpr, env: &HashMap<u32, u64>) -> u64 {
    match expr {
        SymExpr::Const { val, size } => val & mask(*size),
        SymExpr::Var { id, .. } => env[id],
        SymExpr::Add(a, b) => {
            let w = width(expr);
            eval(a, env).wrapping_add(eval(b, env)) & mask(w)
        }
        SymExpr::Sub(a, b) => {
            let w = width(expr);
            eval(a, env).wrapping_sub(eval(b, env)) & mask(w)
        }
        SymExpr::Mul(a, b) => {
            let w = width(expr);
            eval(a, env).wrapping_mul(eval(b, env)) & mask(w)
        }
        SymExpr::And(a, b) => eval(a, env) & eval(b, env),
        SymExpr::Or(a, b) => eval(a, env) | eval(b, env),
        SymExpr::Xor(a, b) => eval(a, env) ^ eval(b, env),
        SymExpr::Shl(a, b) => {
            let w = width(a);
            let amount = eval(b, env);
            if amount >= u64::from(w) {
                0
            } else {
                (eval(a, env) << amount as u32) & mask(w)
            }
        }
        SymExpr::Lshr(a, b) => {
            let w = width(a);
            let amount = eval(b, env);
            if amount >= u64::from(w) {
                0
            } else {
                eval(a, env) >> amount as u32
            }
        }
        SymExpr::Ashr(a, b) => {
            let w = width(a);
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
            let w = width(a);
            u64::from(signed(eval(a, env), w) < signed(eval(b, env), w))
        }
        SymExpr::Sle(a, b) => {
            let w = width(a);
            u64::from(signed(eval(a, env), w) <= signed(eval(b, env), w))
        }
        SymExpr::Sgt(a, b) => {
            let w = width(a);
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
            let low_width = width(b);
            (eval(a, env) << low_width) | eval(b, env)
        }
        SymExpr::Extract { expr, lsb, size } => (eval(expr, env) >> lsb) & mask(*size),
        other => panic!("unexpected generated node {other:?}"),
    }
}

#[test]
fn simplification_preserves_every_assignment() {
    for (width, cases, depth) in [(1u32, 120u32, 3u32), (4, 300, 3)] {
        let vars = vec![SymExpr::new_var("x", width), SymExpr::new_var("y", width)];
        let mut rng = Rng(0x1234_5678_9abc_def1 ^ u64::from(width));
        let limit = 1u64 << width;
        for case in 0..cases {
            let expr = bool_expr(&mut rng, &vars, width, depth);
            let simplified = simplify_expr(&expr);
            let twice = simplify_expr(&simplified);
            assert_eq!(twice, simplified, "idempotence case {case} width {width}");
            for x in 0..limit {
                for y in 0..limit {
                    let mut env = HashMap::new();
                    for (index, var) in vars.iter().enumerate() {
                        let SymExpr::Var { id, .. } = var else {
                            unreachable!()
                        };
                        env.insert(*id, if index == 0 { x } else { y });
                    }
                    assert_eq!(
                        eval(&expr, &env),
                        eval(&simplified, &env),
                        "case {case} width {width} at x={x}, y={y}\noriginal={expr:?}\nsimplified={simplified:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn constant_folding_covers_widths_and_extremes() {
    let mut rng = Rng(0xfeed_beef_1234_5678);
    for width in [1u32, 8, 16, 32, 64] {
        let all = mask(width);
        let sign = 1u64 << (width - 1);
        let values = [0, 1, all, sign, sign - 1, sign.wrapping_add(1) & all];
        for _ in 0..120 {
            let va = values[rng.below(values.len() as u64) as usize] ^ (rng.next() & all);
            let amount = values[rng.below(values.len() as u64) as usize] & all;
            let operands = [c(va & all, width), c(amount, width)];
            let a = operands[rng.below(2) as usize].clone();
            let b = operands[rng.below(2) as usize].clone();
            let candidate = match rng.below(16) {
                0 => SymExpr::Add(Box::new(a), Box::new(b)),
                1 => SymExpr::Sub(Box::new(a), Box::new(b)),
                2 => SymExpr::Mul(Box::new(a), Box::new(b)),
                3 => SymExpr::And(Box::new(a), Box::new(b)),
                4 => SymExpr::Or(Box::new(a), Box::new(b)),
                5 => SymExpr::Xor(Box::new(a), Box::new(b)),
                6 => SymExpr::Shl(Box::new(a), Box::new(c(amount, width))),
                7 => SymExpr::Lshr(Box::new(a), Box::new(c(amount, width))),
                8 => SymExpr::Ashr(Box::new(a), Box::new(c(amount, width))),
                9 => SymExpr::Eq(Box::new(a), Box::new(b)),
                10 => SymExpr::Neq(Box::new(a), Box::new(b)),
                11 => SymExpr::Ult(Box::new(a), Box::new(b)),
                12 => SymExpr::Ule(Box::new(a), Box::new(b)),
                13 => SymExpr::Slt(Box::new(a), Box::new(b)),
                14 => SymExpr::Sle(Box::new(a), Box::new(b)),
                _ => SymExpr::Sgt(Box::new(a), Box::new(b)),
            };
            let simplified = simplify_expr(&candidate);
            let env = HashMap::new();
            assert_eq!(
                eval(&candidate, &env),
                eval(&simplified, &env),
                "width {width} original={candidate:?} simplified={simplified:?}"
            );
            assert!(
                matches!(simplified, SymExpr::Const { .. }),
                "constant expression did not fold at width {width}: {candidate:?}"
            );
        }
    }
    // Signed minimum/maximum boundaries at 64 bits.
    let min = c(1u64 << 63, 64);
    let max = c((1u64 << 63) - 1, 64);
    assert_eq!(
        simplify_expr(&SymExpr::Slt(Box::new(min.clone()), Box::new(max.clone()))),
        c(1, 1)
    );
    assert_eq!(
        simplify_expr(&SymExpr::Sgt(Box::new(min), Box::new(max))),
        c(0, 1)
    );
}

#[test]
fn extract_and_concat_complex_forms_match_their_definitions() {
    let x = SymExpr::new_var("x", 8);
    let y = SymExpr::new_var("y", 8);
    let z = SymExpr::new_var("z", 4);
    let concat = SymExpr::Concat(Box::new(x.clone()), Box::new(y.clone()));
    let nested = SymExpr::Extract {
        expr: Box::new(SymExpr::Concat(
            Box::new(SymExpr::Extract {
                expr: Box::new(concat.clone()),
                lsb: 4,
                size: 4,
            }),
            Box::new(SymExpr::Concat(
                Box::new(z.clone()),
                Box::new(SymExpr::new_const(5, 4)),
            )),
        )),
        lsb: 2,
        size: 6,
    };
    let expressions = [
        concat,
        SymExpr::Extract {
            expr: Box::new(SymExpr::Concat(Box::new(x.clone()), Box::new(y.clone()))),
            lsb: rng_lsb(),
            size: 4,
        },
        nested,
    ];
    for expr in expressions {
        let simplified = simplify_expr(&expr);
        for xv in 0..16u64 {
            for yv in 0..8u64 {
                let mut env = HashMap::new();
                for (var, value) in [(&x, xv), (&y, yv), (&z, (xv ^ yv) & 0xf)] {
                    let SymExpr::Var { id, .. } = var else {
                        unreachable!()
                    };
                    env.insert(*id, value);
                }
                assert_eq!(
                    eval(&expr, &env),
                    eval(&simplified, &env),
                    "original={expr:?} simplified={simplified:?}"
                );
            }
        }
    }
}

fn rng_lsb() -> u32 {
    4
}

#[test]
fn wide_and_foreign_expressions_are_left_untouched() {
    for width in [65u32, 128, 300, 512] {
        let x = SymExpr::new_var("wide", width);
        let zero = SymExpr::new_const(0, width);
        let one = SymExpr::new_const(1, width);
        for expr in [
            SymExpr::Add(Box::new(x.clone()), Box::new(zero.clone())),
            SymExpr::And(Box::new(x.clone()), Box::new(x.clone())),
            SymExpr::Xor(Box::new(x.clone()), Box::new(x.clone())),
            SymExpr::Extract {
                expr: Box::new(x.clone()),
                lsb: 0,
                size: width,
            },
            SymExpr::Ite {
                cond: Box::new(SymExpr::Const { val: 1, size: 1 }),
                t: Box::new(x.clone()),
                f: Box::new(zero.clone()),
            },
            SymExpr::Eq(Box::new(x.clone()), Box::new(one)),
        ] {
            assert_eq!(simplify_expr(&expr), expr, "width {width}");
        }
    }
    let array = SymExpr::new_array_var("a", 2, 2);
    let index = SymExpr::new_const(0, 2);
    let select = SymExpr::ArraySelect {
        array: Box::new(array.clone()),
        index: Box::new(index),
    };
    assert_eq!(simplify_expr(&select), select);
    let float = SymExpr::new_float_var("f", 32);
    let other = SymExpr::new_float_var("g", 32);
    let fadd = SymExpr::FAdd(Box::new(float.clone()), Box::new(other.clone()));
    assert_eq!(simplify_expr(&fadd), fadd);
    let array_ite = SymExpr::Ite {
        cond: Box::new(SymExpr::Const { val: 1, size: 1 }),
        t: Box::new(array.clone()),
        f: Box::new(array),
    };
    assert_eq!(simplify_expr(&array_ite), array_ite);
}

#[test]
fn deep_expression_shapes_stay_within_the_small_stack_budget() {
    std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(|| {
            // Deep Extract chain.
            let v = SymExpr::new_var("v", 8);
            let mut deep_extract = v.clone();
            for _ in 0..1800 {
                deep_extract = SymExpr::Extract {
                    expr: Box::new(deep_extract),
                    lsb: 0,
                    size: 8,
                };
            }
            assert_eq!(simplify_expr(&deep_extract), v);
            let mut solver = Solver::new();
            solver.assert(SymExpr::Eq(Box::new(deep_extract), Box::new(v)));
            assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);

            // Deep Concat chain up to a 501-bit vector.
            let mut deep_concat = SymExpr::Const { val: 0, size: 1 };
            for _ in 0..500 {
                deep_concat = SymExpr::Concat(
                    Box::new(SymExpr::Const { val: 0, size: 1 }),
                    Box::new(deep_concat),
                );
            }
            let mut solver = Solver::new();
            solver.assert(SymExpr::Eq(
                Box::new(deep_concat),
                Box::new(SymExpr::new_const(0, 501)),
            ));
            assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);

            // Deep Ite chain.
            let p = SymExpr::new_var("p", 1);
            let mut deep_ite = SymExpr::Const { val: 1, size: 1 };
            for _ in 0..1800 {
                deep_ite = SymExpr::Ite {
                    cond: Box::new(p.clone()),
                    t: Box::new(deep_ite),
                    f: Box::new(SymExpr::Const { val: 0, size: 1 }),
                };
            }
            assert_eq!(simplify_expr(&deep_ite).get_bit_width(), 1);
            let mut solver = Solver::new();
            solver.assert(deep_ite);
            assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);

            // A deep chain under a top-level rewrite candidate: the depth stop
            // must abort the whole rewrite without cloning or comparing it.
            let w = SymExpr::new_var("w", 8);
            let mut deep_add = w.clone();
            for _ in 0..1800 {
                deep_add = SymExpr::Add(Box::new(deep_add), Box::new(SymExpr::new_const(1, 8)));
            }
            assert_eq!(
                simplify_expr(&deep_add),
                SymExpr::Add(Box::new(w), Box::new(SymExpr::new_const(1800 & 0xff, 8)))
            );
            let wrapped = SymExpr::And(
                Box::new(SymExpr::Eq(
                    Box::new(deep_add),
                    Box::new(SymExpr::new_const(0, 8)),
                )),
                Box::new(SymExpr::Const { val: 1, size: 1 }),
            );
            let mut solver = Solver::new();
            solver.assert(wrapped);
            assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
        })
        .expect("spawn small-stack thread")
        .join()
        .expect("deep simplification must stay within the rewrite budget");
}

#[test]
fn persistent_dag_reuses_canonical_rewrites_across_lowerings() {
    let x = SymExpr::new_var("x", 4);
    let expr = SymExpr::Add(
        Box::new(SymExpr::Add(Box::new(x.clone()), Box::new(c(5, 4)))),
        Box::new(c(3, 4)),
    );
    let canonical = SymExpr::Add(Box::new(x), Box::new(c(8, 4)));

    let mut aig = AigManager::new();
    let first = aig.lower_expr(&expr);
    assert_eq!(first.len(), 4);
    let stats = aig.lowering_stats();
    assert!(stats.word_rewrite_hits > 0);
    let nodes = aig.dag_node_count();
    let aliases = aig.dag_alias_count();
    assert!(aliases > 0);
    let unique = stats.unique_subexpressions;
    let rewrites = stats.word_rewrite_hits;
    let hits = stats.dag_cache_hits;
    let rewrite_hits = stats.rewrite_cache_hits;

    let second = aig.lower_expr(&expr);
    assert_eq!(second, first);
    let stats = aig.lowering_stats();
    assert_eq!(aig.dag_node_count(), nodes);
    assert_eq!(aig.dag_alias_count(), aliases);
    assert_eq!(stats.unique_subexpressions, unique);
    assert_eq!(
        stats.word_rewrite_hits, rewrites,
        "the cached raw alias must skip the rule on a second lowering"
    );
    assert!(stats.dag_cache_hits > hits);
    assert!(
        stats.rewrite_cache_hits > rewrite_hits,
        "the second lowering must report the raw rewrite alias hit"
    );

    // The canonical result is already in the same DAG; lowering it directly
    // adds no node and runs no rule.
    let before = aig.lowering_stats();
    let canonical_bits = aig.lower_expr(&canonical);
    assert_eq!(canonical_bits, first);
    let after = aig.lowering_stats();
    assert_eq!(aig.dag_node_count(), nodes);
    assert_eq!(after.unique_subexpressions, before.unique_subexpressions);
    assert_eq!(after.word_rewrite_hits, before.word_rewrite_hits);
}

#[test]
fn a_literal_constant_ite_skips_dead_branch_interning() {
    let x = SymExpr::new_var("x", 8);
    let y = SymExpr::new_var("y", 8);
    let live = SymExpr::Eq(
        Box::new(SymExpr::Add(Box::new(x.clone()), Box::new(c(1, 8)))),
        Box::new(c(3, 8)),
    );
    let mut dead = y;
    for i in 0..64 {
        dead = SymExpr::Xor(
            Box::new(SymExpr::Add(Box::new(dead), Box::new(c(i, 8)))),
            Box::new(x.clone()),
        );
    }
    let dead = SymExpr::Eq(Box::new(dead), Box::new(c(7, 8)));
    let ite = SymExpr::Ite {
        cond: Box::new(SymExpr::Const { val: 1, size: 1 }),
        t: Box::new(live.clone()),
        f: Box::new(dead.clone()),
    };

    let mut with_ite = AigManager::new();
    let ite_bits = with_ite.lower_expr(&ite);
    let mut plain = AigManager::new();
    let live_bits = plain.lower_expr(&live);
    assert_eq!(ite_bits, live_bits);
    assert_eq!(
        with_ite.dag_node_count(),
        plain.dag_node_count() + 1,
        "only the constant condition node is extra; the dead branch must not be interned"
    );
    let first_stats = with_ite.lowering_stats();
    assert!(first_stats.ite_branch_elisions > 0);
    let _ = with_ite.lower_expr(&ite);
    let second_stats = with_ite.lowering_stats();
    assert_eq!(
        second_stats.word_rewrite_hits, first_stats.word_rewrite_hits,
        "early branch elision is not a cached rewrite-rule hit"
    );
    assert!(
        second_stats.ite_branch_elisions > first_stats.ite_branch_elisions,
        "a repeated early-selected Ite counts another branch elision"
    );
    assert_eq!(
        second_stats.rewrite_cache_hits, first_stats.rewrite_cache_hits,
        "the early-selected Ite does not create a raw rewrite alias"
    );

    // A condition that simplifies to a constant also selects the live branch
    // without interning the dead branch.
    let p = SymExpr::new_var("p", 1);
    let simplified_cond_ite = SymExpr::Ite {
        cond: Box::new(SymExpr::Xor(Box::new(p.clone()), Box::new(p.clone()))),
        t: Box::new(dead),
        f: Box::new(live),
    };
    let mut with_simplified_cond = AigManager::new();
    let simplified_cond_bits = with_simplified_cond.lower_expr(&simplified_cond_ite);
    assert_eq!(simplified_cond_bits, live_bits);
    assert_eq!(
        with_simplified_cond.dag_node_count(),
        plain.dag_node_count() + 2,
        "the condition variable and folded false constant are extra; the dead branch is not interned"
    );
}

#[test]
fn simplified_expressions_reach_aig_lowering() {
    let x = SymExpr::new_var("x", 8);
    let y = SymExpr::new_var("y", 8);
    let live = SymExpr::Eq(
        Box::new(SymExpr::Add(Box::new(x.clone()), Box::new(c(1, 8)))),
        Box::new(c(3, 8)),
    );
    let mut dead = y;
    for i in 0..32 {
        dead = SymExpr::Xor(
            Box::new(SymExpr::Add(Box::new(dead), Box::new(c(i, 8)))),
            Box::new(x.clone()),
        );
    }
    let dead = SymExpr::Eq(Box::new(dead), Box::new(c(7, 8)));
    let dead_branch = SymExpr::Ite {
        cond: Box::new(SymExpr::Const { val: 1, size: 1 }),
        t: Box::new(live.clone()),
        f: Box::new(dead),
    };
    let original = dead_branch.clone();
    let mut simplified = Solver::new();
    simplified.assert(dead_branch);
    assert_eq!(simplified.check_sat().unwrap(), SatResult::Sat);
    assert_eq!(
        simplified.eval_in_model(&original),
        Some(ModelValue::Assigned(1)),
        "the published model must satisfy the original assertion too"
    );
    let mut plain = Solver::with_equation_solving_enabled(false);
    plain.assert(live);
    assert_eq!(plain.check_sat().unwrap(), SatResult::Sat);
    assert_eq!(
        simplified.bv_theory().aig.node_count(),
        plain.bv_theory().aig.node_count(),
        "a constant-condition ite must lower only its live branch"
    );
    assert_eq!(
        simplified.bv_theory().aig.dag_node_count(),
        plain.bv_theory().aig.dag_node_count() + 1,
        "only the condition constant node is extra; the dead branch is not interned"
    );
    assert!(
        simplified
            .bv_theory()
            .aig
            .lowering_stats()
            .ite_branch_elisions
            > 0
    );
}

#[test]
fn mixed_width_ite_rewrites_preserve_the_original_result_width() {
    // Native Ite branches may differ in width: the result is the wider
    // branch's width, zero-extending the narrower branch.
    let false_selects_narrow = SymExpr::Ite {
        cond: Box::new(c(0, 1)),
        t: Box::new(c(0, 8)),
        f: Box::new(c(1, 4)),
    };
    assert_eq!(
        simplify_expr(&false_selects_narrow).get_sort(),
        Sort::BitVector(8)
    );
    let mut aig = AigManager::new();
    assert_eq!(aig.lower_expr(&false_selects_narrow).len(), 8);

    // concat(0xA, ite(false, 0:8, 1:4)) is 0xA01 (12 bits), not 0xA1 (8 bits).
    let concat = SymExpr::Concat(Box::new(c(0xa, 4)), Box::new(false_selects_narrow.clone()));
    let mut solver = Solver::new();
    solver.assert(SymExpr::Eq(
        Box::new(concat.clone()),
        Box::new(c(0xa01, 12)),
    ));
    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
    let mut solver = Solver::new();
    solver.assert(SymExpr::Eq(Box::new(concat.clone()), Box::new(c(0xa1, 12))));
    assert_eq!(solver.check_sat().unwrap(), SatResult::Unsat);

    // Selecting the wider branch is width-preserving and may still fold.
    let true_selects_wide = SymExpr::Ite {
        cond: Box::new(c(1, 1)),
        t: Box::new(c(1, 8)),
        f: Box::new(c(0, 4)),
    };
    assert_eq!(simplify_expr(&true_selects_wide), c(1, 8));

    // The branch that becomes constant through simplification follows the
    // same width-preserving rule.
    let p = SymExpr::new_var("p", 1);
    let simplified_cond = SymExpr::Ite {
        cond: Box::new(SymExpr::Xor(Box::new(p.clone()), Box::new(p.clone()))),
        t: Box::new(c(0, 8)),
        f: Box::new(c(1, 4)),
    };
    let simplified = simplify_expr(&simplified_cond);
    assert_eq!(simplified.get_sort(), Sort::BitVector(8));
    let mixed_concat = SymExpr::Concat(Box::new(c(0xa, 4)), Box::new(simplified_cond));
    let mut solver = Solver::new();
    solver.assert(SymExpr::Eq(Box::new(mixed_concat), Box::new(c(0xa01, 12))));
    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);

    let simplified_cond_wide_live = SymExpr::Ite {
        cond: Box::new(SymExpr::Xor(Box::new(p.clone()), Box::new(p.clone()))),
        t: Box::new(c(0, 4)),
        f: Box::new(c(1, 8)),
    };
    assert_eq!(simplify_expr(&simplified_cond_wide_live), c(1, 8));

    // A nonconstant condition with mixed-width branches keeps the full Ite
    // and its maximal branch width.
    let symbolic = SymExpr::Ite {
        cond: Box::new(p),
        t: Box::new(c(0, 8)),
        f: Box::new(c(1, 4)),
    };
    assert_eq!(simplify_expr(&symbolic).get_sort(), Sort::BitVector(8));
}

#[test]
fn canonical_array_select_bits_are_shared_by_equivalent_raw_expressions() {
    let mem = SymExpr::new_array_var("mem", 8, 8);
    let x = SymExpr::new_var("x", 8);
    let raw_select = SymExpr::ArraySelect {
        array: Box::new(mem.clone()),
        index: Box::new(SymExpr::Add(Box::new(x.clone()), Box::new(c(0, 8)))),
    };
    let simple_select = SymExpr::ArraySelect {
        array: Box::new(mem),
        index: Box::new(x),
    };

    for (first, second) in [(&raw_select, &simple_select), (&simple_select, &raw_select)] {
        let mut aig = AigManager::new();
        let first_bits = aig.lower_expr(first);
        let second_bits = aig.lower_expr(second);
        assert_eq!(first_bits, second_bits);
        assert_eq!(aig.get_array_select_bits(first), Some(&first_bits));
        assert_eq!(aig.get_array_select_bits(second), Some(&second_bits));
    }

    // Model extraction resolves both raw registered selects to the shared
    // canonical AIG bits.
    let mut solver = Solver::new();
    let raw_id = solver.register_node(raw_select.clone());
    let simple_id = solver.register_node(simple_select.clone());
    solver.assert(SymExpr::Eq(Box::new(simple_select), Box::new(c(42, 8))));
    solver.assert(SymExpr::Eq(Box::new(raw_select), Box::new(c(42, 8))));
    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
    assert_eq!(solver.get_value(simple_id), Some(42));
    assert_eq!(solver.get_value(raw_id), Some(42));
}

#[test]
fn simplify_expr_fallback_clones_deep_trees_iteratively() {
    std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(|| {
            let mut deep = SymExpr::new_var("v", 8);
            for _ in 0..2050 {
                deep = SymExpr::Extract {
                    expr: Box::new(deep),
                    lsb: 0,
                    size: 8,
                };
            }
            let result = simplify_expr(&deep);
            assert_eq!(result.get_bit_width(), 8);
            drop(result);
            drop(deep);
        })
        .expect("spawn small-stack thread")
        .join()
        .expect("iterative fallback clone must stay within a small stack");
}

#[test]
fn array_select_with_elided_ite_index() {
    let mem = SymExpr::new_array_var("mem", 8, 8);
    let x = SymExpr::new_var("x", 8);
    let y = SymExpr::new_var("y", 8);
    let elided = SymExpr::Ite {
        cond: Box::new(c(1, 1)),
        t: Box::new(x),
        f: Box::new(y),
    };
    let select = SymExpr::ArraySelect {
        array: Box::new(mem),
        index: Box::new(elided),
    };

    let mut aig = AigManager::new();
    let bits = aig.lower_expr(&select);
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
        before,
        "canonical lookup must not intern the dead branch"
    );

    let mut solver = Solver::new();
    let id = solver.register_node(select.clone());
    solver.assert(SymExpr::Eq(Box::new(select), Box::new(c(42, 8))));
    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
    assert_eq!(solver.get_value(id), Some(42));
}

#[test]
fn array_select_with_uncached_rewrite() {
    let mem = SymExpr::new_array_var("mem", 8, 8);
    let x = SymExpr::new_var("x", 8);
    let select = SymExpr::ArraySelect {
        array: Box::new(mem.clone()),
        index: Box::new(SymExpr::Add(Box::new(x.clone()), Box::new(c(0, 8)))),
    };
    let simple = SymExpr::ArraySelect {
        array: Box::new(mem),
        index: Box::new(x),
    };

    let mut aig = AigManager::new();
    aig.set_dag_alias_limit(0);
    let bits = aig.lower_expr(&select);
    assert_eq!(aig.dag_alias_count(), 0);
    let before = (
        aig.dag_node_count(),
        aig.dag_alias_count(),
        aig.node_count(),
    );
    assert_eq!(aig.get_array_select_bits(&select), Some(&bits));
    assert_eq!(aig.get_array_select_bits(&simple), Some(&bits));
    assert_eq!(
        (
            aig.dag_node_count(),
            aig.dag_alias_count(),
            aig.node_count()
        ),
        before
    );
}

#[test]
fn canonical_lookup_matches_interning() {
    let mem = SymExpr::new_array_var("mem", 8, 8);
    let x = SymExpr::new_var("x", 8);
    let y = SymExpr::new_var("y", 8);
    let p = SymExpr::new_var("p", 1);
    let indices = [
        x.clone(),
        SymExpr::Add(Box::new(x.clone()), Box::new(c(0, 8))),
        SymExpr::Add(
            Box::new(SymExpr::Add(Box::new(x.clone()), Box::new(c(0, 8)))),
            Box::new(c(0, 8)),
        ),
        SymExpr::Ite {
            cond: Box::new(c(1, 1)),
            t: Box::new(x.clone()),
            f: Box::new(y),
        },
        SymExpr::Ite {
            cond: Box::new(SymExpr::Xor(Box::new(p.clone()), Box::new(p))),
            t: Box::new(c(0, 8)),
            f: Box::new(x),
        },
    ];

    let mut aig = AigManager::new();
    let mut expected: Option<Vec<fission_solver::aig::AigLit>> = None;
    for index in indices {
        let select = SymExpr::ArraySelect {
            array: Box::new(mem.clone()),
            index: Box::new(index),
        };
        let bits = aig.lower_expr(&select);
        let looked_up = aig
            .get_array_select_bits(&select)
            .cloned()
            .expect("canonical lookup must match interning");
        assert_eq!(looked_up, bits);
        if let Some(previous) = &expected {
            assert_eq!(&looked_up, previous);
        } else {
            expected = Some(looked_up);
        }
    }
}

#[test]
fn model_lookup_is_cache_independent() {
    for alias_limit in [0usize, 1, 250_000] {
        let mut aig = AigManager::new();
        aig.set_dag_alias_limit(alias_limit);
        let mem = SymExpr::new_array_var("mem", 8, 8);
        let x = SymExpr::new_var("x", 8);
        let p = SymExpr::new_var("p", 1);
        let select = SymExpr::ArraySelect {
            array: Box::new(mem),
            index: Box::new(SymExpr::Ite {
                cond: Box::new(SymExpr::Xor(Box::new(p.clone()), Box::new(p))),
                t: Box::new(c(0, 8)),
                f: Box::new(x),
            }),
        };
        let bits = aig.lower_expr(&select);
        let before = (
            aig.dag_node_count(),
            aig.dag_alias_count(),
            aig.node_count(),
        );
        assert_eq!(
            aig.get_array_select_bits(&select),
            Some(&bits),
            "lookup must not depend on alias caching (limit {alias_limit})"
        );
        assert_eq!(
            (
                aig.dag_node_count(),
                aig.dag_alias_count(),
                aig.node_count()
            ),
            before
        );
    }
}

#[test]
fn canonical_lookup_does_not_allocate() {
    let mem = SymExpr::new_array_var("mem", 8, 8);
    let x = SymExpr::new_var("x", 8);
    let select = SymExpr::ArraySelect {
        array: Box::new(mem),
        index: Box::new(SymExpr::Add(Box::new(x), Box::new(c(0, 8)))),
    };
    let mut aig = AigManager::new();
    aig.set_dag_alias_limit(0);
    let bits = aig.lower_expr(&select);
    let before = (
        aig.dag_node_count(),
        aig.dag_alias_count(),
        aig.node_count(),
        aig.lowering_stats(),
    );
    assert_eq!(aig.get_array_select_bits(&select), Some(&bits));
    let after = (
        aig.dag_node_count(),
        aig.dag_alias_count(),
        aig.node_count(),
        aig.lowering_stats(),
    );
    assert_eq!(before, after);
}
