//! Word-level bitvector simplification before AIG lowering.
use std::collections::HashMap;

use fission_solver::simplify::simplify_expr;
use fission_solver::{SatResult, Solver, SymExpr};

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
    match rng.below(10) {
        0 => SymExpr::Add(operand(rng), operand(rng)),
        1 => SymExpr::Sub(operand(rng), operand(rng)),
        2 => SymExpr::Mul(operand(rng), operand(rng)),
        3 => SymExpr::And(operand(rng), operand(rng)),
        4 => SymExpr::Or(operand(rng), operand(rng)),
        5 => SymExpr::Xor(operand(rng), operand(rng)),
        6 => SymExpr::Shl(operand(rng), Box::new(c(rng.below(6), width))),
        7 => SymExpr::Lshr(operand(rng), Box::new(c(rng.below(6), width))),
        8 => SymExpr::Ashr(operand(rng), Box::new(c(rng.below(6), width))),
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
        other => panic!("unexpected generated node {other:?}"),
    }
}

#[test]
fn simplification_preserves_every_assignment() {
    let vars = vec![SymExpr::new_var("x", 4), SymExpr::new_var("y", 4)];
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for case in 0..300 {
        let expr = bool_expr(&mut rng, &vars, 4, 3);
        let simplified = simplify_expr(&expr);
        for x in 0..16u64 {
            for y in 0..16u64 {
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
                    "case {case} at x={x}, y={y}\noriginal={expr:?}\nsimplified={simplified:?}"
                );
            }
        }
    }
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
    let mut simplified = Solver::new();
    simplified.assert(dead_branch);
    assert_eq!(simplified.check_sat().unwrap(), SatResult::Sat);
    let mut plain = Solver::new();
    plain.assert(live);
    assert_eq!(plain.check_sat().unwrap(), SatResult::Sat);
    assert_eq!(
        simplified.bv_theory().aig.node_count(),
        plain.bv_theory().aig.node_count(),
        "a constant-condition ite must lower only its live branch"
    );
}
