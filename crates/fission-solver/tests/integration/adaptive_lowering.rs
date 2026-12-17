//! Abstract-analysis-guided adaptive lowering against the plain circuits.
//!
//! Every optimization is an alternative circuit for the same expression. The
//! oracle here is the plain lowering it replaces: a miter between the two
//! circuits must be UNSAT, and SAT/UNSAT/model checks must agree through the
//! public solver API.

use fission_solver::aig::{AigLit, AigManager};
use fission_solver::cnf::CnfBuilder;
use fission_solver::sat::SatSolver;
use fission_solver::{SatResult, Solver, SymExpr};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn b(expr: SymExpr) -> Box<SymExpr> {
    Box::new(expr)
}

fn c(value: u64, width: u32) -> SymExpr {
    SymExpr::new_const(value, width)
}

fn mask(width: u32) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

fn term(rng: &mut Rng, vars: &dyn Fn(u32, usize) -> SymExpr, width: u32, depth: u32) -> SymExpr {
    let leaf = |rng: &mut Rng| {
        if rng.below(4) == 0 {
            c(rng.next() & mask(width), width)
        } else {
            vars(width, rng.below(3) as usize)
        }
    };
    if depth == 0 {
        return leaf(rng);
    }
    let operand = |rng: &mut Rng| {
        let w = if width > 2 && rng.below(4) == 0 {
            1 + rng.below(u64::from(width) - 1) as u32
        } else {
            width
        };
        term(rng, vars, w, depth - 1)
    };
    let sub = |rng: &mut Rng| term(rng, vars, width, depth - 1);
    match rng.below(15) {
        0..=2 => leaf(rng),
        3 => SymExpr::Add(b(sub(rng)), b(operand(rng))),
        4 => SymExpr::Sub(b(sub(rng)), b(operand(rng))),
        5 => SymExpr::Mul(b(sub(rng)), b(operand(rng))),
        6 => {
            let value = match rng.below(8) {
                0 => 0,
                1 => 1,
                2 => 2,
                3 => 3,
                4 => 4,
                5 => 15,
                6 => mask(width),
                _ => rng.next() & mask(width),
            };
            let factor_width = if width > 2 && rng.below(5) == 0 {
                1 + rng.below(u64::from(width)) as u32
            } else {
                width
            };
            let factor = c(value & mask(factor_width), factor_width);
            if rng.below(2) == 0 {
                SymExpr::Mul(b(sub(rng)), b(factor))
            } else {
                SymExpr::Mul(b(factor), b(sub(rng)))
            }
        }
        7 => {
            let value = rng.next() & mask(width);
            let left = sub(rng);
            match rng.below(3) {
                0 => SymExpr::And(b(left), b(c(value, width))),
                1 => SymExpr::Or(b(left), b(c(value, width))),
                _ => SymExpr::Xor(b(left), b(c(value, width))),
            }
        }
        8 => SymExpr::And(b(sub(rng)), b(sub(rng))),
        9 => SymExpr::Or(b(sub(rng)), b(sub(rng))),
        10 => SymExpr::Xor(b(sub(rng)), b(sub(rng))),
        11 => {
            let cond = match rng.below(4) {
                0 => SymExpr::Ult(b(sub(rng)), b(sub(rng))),
                1 => SymExpr::Ule(b(sub(rng)), b(sub(rng))),
                2 => SymExpr::Slt(b(sub(rng)), b(sub(rng))),
                _ => SymExpr::Sgt(b(sub(rng)), b(sub(rng))),
            };
            SymExpr::Ite {
                cond: b(cond),
                t: b(sub(rng)),
                f: b(sub(rng)),
            }
        }
        12 => {
            let amount = c(rng.below(u64::from(width) + 2), width);
            let left = sub(rng);
            match rng.below(3) {
                0 => SymExpr::Shl(b(left), b(amount)),
                1 => SymExpr::Lshr(b(left), b(amount)),
                _ => SymExpr::Ashr(b(left), b(amount)),
            }
        }
        13 | 14 => {
            let cond = match rng.below(7) {
                0 => SymExpr::Eq(b(sub(rng)), b(sub(rng))),
                1 => SymExpr::Neq(b(sub(rng)), b(sub(rng))),
                2 => SymExpr::Ult(b(sub(rng)), b(sub(rng))),
                3 => SymExpr::Ule(b(sub(rng)), b(sub(rng))),
                4 => SymExpr::Slt(b(sub(rng)), b(sub(rng))),
                5 => SymExpr::Sle(b(sub(rng)), b(sub(rng))),
                _ => SymExpr::Sgt(b(sub(rng)), b(sub(rng))),
            };
            SymExpr::Ite {
                cond: b(cond),
                t: b(c(1, width)),
                f: b(c(0, width)),
            }
        }
        _ => leaf(rng),
    }
}

/// Whether some bit of `a` can differ from the same bit of `b`.
fn can_differ(aig: &mut AigManager, a: &[AigLit], b: &[AigLit]) -> bool {
    assert_eq!(a.len(), b.len());
    let mut differ = AigLit::FALSE;
    for (&x, &y) in a.iter().zip(b) {
        let bit = aig.add_xor(x, y);
        differ = aig.add_or(differ, bit);
    }
    let mut cnf = CnfBuilder::new();
    aig.to_cnf(&mut cnf);
    cnf.assert_lit(differ);
    let mut sat = SatSolver::new();
    for clause in &cnf.clauses {
        if !sat.add_clause(clause.0.clone()) {
            return false;
        }
    }
    sat.solve()
}

#[test]
fn adaptive_lowering_agrees_with_plain_lowering_on_random_terms() {
    let mut rng = Rng(0xADA9_710E_0000_0001);
    let vars: Vec<Vec<SymExpr>> = (0..=16u32)
        .map(|w| {
            let width = w.max(1);
            ["x", "y", "z"]
                .iter()
                .map(|n| SymExpr::new_var(&format!("{n}{width}"), width))
                .collect()
        })
        .collect();
    let mut totals = fission_solver::aig::LoweringStats::default();
    let mut cases = 0;
    for _ in 0..160 {
        let width = [2u32, 3, 4, 8][rng.below(4) as usize];
        let depth = if width <= 4 {
            1 + rng.below(2) as u32
        } else {
            1
        };
        let expr = term(&mut rng, &|w, i| vars[w as usize][i].clone(), width, depth);
        for affine in [true, false] {
            let mut aig = AigManager::new();
            aig.set_modular_affine_enabled(affine);
            let adaptive = aig.lower_expr(&expr);
            let stats = aig.lowering_stats();
            totals.known_bit_substitutions += stats.known_bit_substitutions;
            totals.effective_width_operations += stats.effective_width_operations;
            totals.carry_chain_prunings += stats.carry_chain_prunings;
            totals.comparator_narrowings += stats.comparator_narrowings;
            totals.constant_multiplications += stats.constant_multiplications;
            totals.adaptive_lowering_hits += stats.adaptive_lowering_hits;
            aig.set_adaptive_lowering_enabled(false);
            let plain = aig.lower_expr(&expr);
            assert!(aig.unsupported().is_empty(), "case {cases}: {expr:?}");
            assert!(
                !can_differ(&mut aig, &adaptive, &plain),
                "case {cases} (affine={affine}): adaptive lowering changed {expr:?}"
            );
            cases += 1;
        }
    }
    assert!(totals.adaptive_lowering_hits > 0, "{totals:?}");
    assert!(totals.constant_multiplications > 0, "{totals:?}");
}

fn metrics(
    expr: &SymExpr,
    adaptive: bool,
    affine: bool,
) -> (usize, u32, usize, fission_solver::aig::LoweringStats) {
    let mut aig = AigManager::new();
    aig.set_adaptive_lowering_enabled(adaptive);
    aig.set_modular_affine_enabled(affine);
    let bits = aig.lower_expr(expr);
    assert!(!bits.is_empty());
    assert!(aig.unsupported().is_empty(), "{expr:?}");
    let mut cnf = CnfBuilder::new();
    aig.to_cnf(&mut cnf);
    (
        aig.node_count(),
        cnf.num_vars(),
        cnf.clauses.len(),
        aig.lowering_stats(),
    )
}

#[test]
fn adaptive_lowering_reduces_targeted_circuits() {
    let x16 = SymExpr::new_var("tx16", 16);
    let y16 = SymExpr::new_var("ty16", 16);
    let x8 = SymExpr::new_var("tx8", 8);
    let y8 = SymExpr::new_var("ty8", 8);

    // Constant multiplication with the affine pilot disabled exercises the
    // adaptive constant-multiplier path directly.
    let constant_mul = SymExpr::Eq(
        b(SymExpr::Mul(b(x16.clone()), b(c(255, 16)))),
        b(y16.clone()),
    );
    let (on_nodes, on_vars, on_clauses, on_stats) = metrics(&constant_mul, true, false);
    let (off_nodes, off_vars, off_clauses, _) = metrics(&constant_mul, false, false);
    assert!(on_stats.constant_multiplications > 0, "{on_stats:?}");
    assert!(on_nodes < off_nodes, "{on_nodes} vs {off_nodes}");
    assert!(on_vars < off_vars, "{on_vars} vs {off_vars}");
    assert!(on_clauses < off_clauses, "{on_clauses} vs {off_clauses}");

    let strength_reduced = SymExpr::Eq(
        b(SymExpr::Mul(b(x16.clone()), b(c(15, 16)))),
        b(y16.clone()),
    );
    let (on_nodes, _, _, on_stats) = metrics(&strength_reduced, true, false);
    let (off_nodes, _, _, _) = metrics(&strength_reduced, false, false);
    assert!(on_stats.constant_multiplications > 0, "{on_stats:?}");
    assert!(on_nodes < off_nodes, "{on_nodes} vs {off_nodes}");

    // Masked operands have four effective bits and constant zero high bits;
    // both unsigned comparison and narrowing are exercised.
    let comparator = SymExpr::Ult(
        b(SymExpr::And(b(x8.clone()), b(c(15, 8)))),
        b(SymExpr::And(b(y8.clone()), b(c(15, 8)))),
    );
    let (on_nodes, _, _, on_stats) = metrics(&comparator, true, true);
    let (off_nodes, _, _, _) = metrics(&comparator, false, true);
    assert!(on_stats.comparator_narrowings > 0, "{on_stats:?}");
    assert!(on_nodes < off_nodes, "{on_nodes} vs {off_nodes}");

    let add_effective = SymExpr::Add(
        b(SymExpr::And(b(x16.clone()), b(c(0x00ff, 16)))),
        b(SymExpr::And(b(y16), b(c(0x000f, 16)))),
    );
    let (on_nodes, _, _, on_stats) = metrics(&add_effective, true, false);
    let (off_nodes, _, _, _) = metrics(&add_effective, false, false);
    assert!(on_stats.effective_width_operations > 0, "{on_stats:?}");
    assert!(on_stats.carry_chain_prunings > 0, "{on_stats:?}");
    assert!(on_nodes <= off_nodes, "{on_nodes} vs {off_nodes}");

    let sub_effective = SymExpr::Sub(
        b(SymExpr::And(b(x16.clone()), b(c(0x00ff, 16)))),
        b(SymExpr::And(b(x16), b(c(0x000f, 16)))),
    );
    let (_, _, _, on_stats) = metrics(&sub_effective, true, false);
    assert!(on_stats.effective_width_operations > 0, "{on_stats:?}");
    assert!(on_stats.carry_chain_prunings > 0, "{on_stats:?}");
}

#[test]
fn adaptive_solver_matches_plain_solver_verdicts_and_models() {
    let x = SymExpr::new_var("mx", 8);
    let y = SymExpr::new_var("my", 8);
    let b = |e| Box::new(e);

    let queries = vec![
        (
            SymExpr::Eq(b(SymExpr::Mul(b(x.clone()), b(c(255, 8)))), b(c(42, 8))),
            SatResult::Sat,
        ),
        (
            SymExpr::Eq(b(SymExpr::Mul(b(x.clone()), b(c(2, 8)))), b(c(3, 8))),
            SatResult::Unsat,
        ),
        (
            SymExpr::Eq(
                b(SymExpr::Ult(
                    b(SymExpr::And(b(x.clone()), b(c(15, 8)))),
                    b(SymExpr::And(b(y.clone()), b(c(15, 8)))),
                )),
                b(c(1, 1)),
            ),
            SatResult::Sat,
        ),
        (
            SymExpr::Eq(
                b(SymExpr::Sub(
                    b(SymExpr::And(b(x.clone()), b(c(15, 8)))),
                    b(SymExpr::And(b(y.clone()), b(c(3, 8)))),
                )),
                b(c(200, 8)),
            ),
            SatResult::Unsat,
        ),
    ];

    for (query, expected) in queries {
        let mut on = Solver::new();
        on.assert(query.clone());
        let on_verdict = on.check_sat().expect("adaptive query solves");
        assert_eq!(on_verdict, expected, "{query:?}");
        if on_verdict == SatResult::Sat {
            assert_eq!(
                on.eval_in_model(&query)
                    .expect("model evaluates")
                    .raw_value(),
                1,
                "{query:?}"
            );
        }

        let mut off = Solver::new();
        off.set_adaptive_lowering_enabled(false);
        off.assert(query.clone());
        let off_verdict = off.check_sat().expect("plain query solves");
        assert_eq!(off_verdict, expected, "{query:?}");
        if off_verdict == SatResult::Sat {
            assert_eq!(
                off.eval_in_model(&query)
                    .expect("model evaluates")
                    .raw_value(),
                1,
                "{query:?}"
            );
        }
    }

    let mut solver = Solver::new();
    let multiply = SymExpr::Mul(b(x), b(c(255, 8)));
    solver.assert(SymExpr::Eq(b(multiply.clone()), b(c(42, 8))));
    assert_eq!(solver.check_sat().unwrap(), SatResult::Sat);
    assert_eq!(solver.eval_in_model(&multiply).unwrap().raw_value(), 42);
}

#[test]
fn adaptive_lowering_is_cache_and_scope_independent_and_wide_fallback_stays_put() {
    let x8 = SymExpr::new_var("ax", 8);
    let y8 = SymExpr::new_var("ay", 8);
    let b = |e| Box::new(e);
    let expr = SymExpr::Eq(
        b(SymExpr::Ult(
            b(SymExpr::And(b(x8.clone()), b(c(15, 8)))),
            b(SymExpr::And(b(y8.clone()), b(c(15, 8)))),
        )),
        b(c(1, 1)),
    );

    let mut aig = AigManager::new();
    aig.set_dag_alias_limit(0);
    let adaptive = aig.lower_expr(&expr);
    let before = aig.dag_node_count();
    aig.set_adaptive_lowering_enabled(false);
    let plain = aig.lower_expr(&expr);
    assert_eq!(aig.dag_node_count(), before);
    assert!(!can_differ(&mut aig, &adaptive, &plain));

    // Wide bitvectors are outside the pure 1..=64 adaptive contract: adaptive
    // counters stay untouched and the fallback lowering is unchanged.
    let wide_x = SymExpr::new_var("wide_x", 128);
    let wide_y = SymExpr::new_var("wide_y", 128);
    let wide = SymExpr::Add(b(wide_x), b(wide_y));
    let mut wide_on = AigManager::new();
    let wide_bits = wide_on.lower_expr(&wide);
    let stats = wide_on.lowering_stats();
    assert_eq!(stats.adaptive_lowering_hits, 0, "{stats:?}");
    assert_eq!(stats.known_bit_substitutions, 0, "{stats:?}");
    let wide_count = wide_on.node_count();
    wide_on.set_adaptive_lowering_enabled(false);
    let wide_plain = wide_on.lower_expr(&wide);
    assert_eq!(wide_on.node_count(), wide_count);
    assert!(!can_differ(&mut wide_on, &wide_bits, &wide_plain));

    // Assumption-only solver state still rebuilds on the adaptive mode switch.
    let mut solver = Solver::new();
    let assumption = SymExpr::Eq(b(SymExpr::Mul(b(x8.clone()), b(c(255, 8)))), b(c(42, 8)));
    assert_eq!(
        solver
            .check_sat_with_oracle(None, std::slice::from_ref(&assumption))
            .unwrap(),
        SatResult::Sat
    );
    assert!(solver.adaptive_lowering_enabled());
    assert!(solver.bv_theory().aig.dag_node_count() > 0);
    solver.set_adaptive_lowering_enabled(false);
    assert!(!solver.adaptive_lowering_enabled());
    assert!(!solver.bv_theory().aig.adaptive_lowering_enabled());
    assert_eq!(solver.bv_theory().aig.dag_node_count(), 0);
    assert_eq!(
        solver
            .check_sat_with_oracle(None, std::slice::from_ref(&assumption))
            .unwrap(),
        SatResult::Sat
    );
    solver.set_adaptive_lowering_enabled(true);
    assert!(solver.adaptive_lowering_enabled());
    assert_eq!(
        solver
            .check_sat_with_oracle(None, std::slice::from_ref(&assumption))
            .unwrap(),
        SatResult::Sat
    );
}

#[test]
fn adaptive_lowering_matches_plain_on_small_and_boundary_widths() {
    let check = |expr: &SymExpr| {
        for affine in [true, false] {
            let mut aig = AigManager::new();
            aig.set_modular_affine_enabled(affine);
            let adaptive = aig.lower_expr(expr);
            assert!(aig.unsupported().is_empty(), "{expr:?}");
            aig.set_adaptive_lowering_enabled(false);
            let plain = aig.lower_expr(expr);
            assert!(
                !can_differ(&mut aig, &adaptive, &plain),
                "adaptive lowering changed {expr:?} (affine={affine})"
            );
        }
    };

    for width in 1..=4u32 {
        let x = SymExpr::new_var(&format!("sx{width}"), width);
        let y = SymExpr::new_var(&format!("sy{width}"), width);
        let low_mask = mask(width / 2 + 1);
        let expressions = vec![
            SymExpr::Add(b(x.clone()), b(y.clone())),
            SymExpr::Sub(b(x.clone()), b(y.clone())),
            SymExpr::Mul(b(x.clone()), b(y.clone())),
            SymExpr::Mul(b(x.clone()), b(c(15, width))),
            SymExpr::Add(
                b(SymExpr::And(b(x.clone()), b(c(low_mask, width)))),
                b(SymExpr::And(b(y.clone()), b(c(low_mask, width)))),
            ),
            SymExpr::Sub(
                b(SymExpr::And(b(x.clone()), b(c(low_mask, width)))),
                b(SymExpr::And(b(y.clone()), b(c(low_mask, width)))),
            ),
            SymExpr::Ult(b(x.clone()), b(y.clone())),
            SymExpr::Ule(b(x.clone()), b(y.clone())),
            SymExpr::Slt(b(x.clone()), b(y.clone())),
            SymExpr::Sle(b(x.clone()), b(y.clone())),
            SymExpr::Sgt(b(x.clone()), b(y.clone())),
            SymExpr::Ite {
                cond: b(SymExpr::Ult(b(x.clone()), b(y.clone()))),
                t: b(SymExpr::Mul(b(x.clone()), b(c(15, width)))),
                f: b(SymExpr::Sub(b(y), b(x))),
            },
        ];
        for expr in expressions {
            check(&expr);
        }
    }

    for width in [8u32, 16, 32, 64] {
        let x = SymExpr::new_var(&format!("bx{width}"), width);
        let y = SymExpr::new_var(&format!("by{width}"), width);
        let low_mask = if width == 64 {
            0xffff
        } else {
            (1u64 << (width / 2)) - 1
        };
        let expressions = vec![
            SymExpr::Add(b(x.clone()), b(y.clone())),
            SymExpr::Sub(b(x.clone()), b(y.clone())),
            SymExpr::Mul(b(x.clone()), b(c(2, width))),
            SymExpr::Ult(b(x.clone()), b(y.clone())),
            SymExpr::Slt(b(x.clone()), b(y.clone())),
            SymExpr::Add(
                b(SymExpr::And(b(x.clone()), b(c(low_mask, width)))),
                b(SymExpr::And(b(y.clone()), b(c(low_mask, width)))),
            ),
        ];
        for expr in expressions {
            check(&expr);
        }
        if width <= 16 {
            check(&SymExpr::Mul(b(x), b(c(15, width))));
        }
    }
}
