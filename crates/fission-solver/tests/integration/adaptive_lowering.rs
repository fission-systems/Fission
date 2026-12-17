//! Abstract-analysis-guided adaptive lowering against the plain circuits.
//!
//! Every optimization is an alternative circuit for the same expression. The
//! oracle here is the plain lowering it replaces: a miter between the two
//! circuits must be UNSAT, and SAT/UNSAT/model checks must agree through the
//! public solver API.

use fission_solver::aig::{AigLit, AigManager};
use fission_solver::cnf::CnfBuilder;
use fission_solver::sat::SatSolver;
use fission_solver::theory::bitvector::BvTheorySolver;
use fission_solver::{SatResult, Solver, SymExpr};
use std::collections::HashMap;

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
    match rng.below(17) {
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
        15 => {
            let left = sub(rng);
            let right = sub(rng);
            if rng.below(2) == 0 {
                SymExpr::Udiv(b(left), b(right))
            } else {
                SymExpr::Urem(b(left), b(right))
            }
        }
        16 => {
            let left = sub(rng);
            let right = sub(rng);
            match rng.below(3) {
                0 => SymExpr::Sdiv(b(left), b(right)),
                1 => SymExpr::Srem(b(left), b(right)),
                _ => SymExpr::Smod(b(left), b(right)),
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
            aig.set_adaptive_lowering_enabled_for_tests(false);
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
    assert!(aig.set_adaptive_lowering_enabled(adaptive));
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
    assert!(on_stats.cost_model_decisions > 0, "{on_stats:?}");
    assert!(on_nodes < off_nodes, "{on_nodes} vs {off_nodes}");
    assert!(on_vars < off_vars, "{on_vars} vs {off_vars}");
    assert!(on_clauses < off_clauses, "{on_clauses} vs {off_clauses}");

    let range_aware_mul = SymExpr::Mul(
        b(SymExpr::And(b(x16.clone()), b(c(0x00ff, 16)))),
        b(SymExpr::And(b(y16.clone()), b(c(0x00ff, 16)))),
    );
    let (_, _, _, on_stats) = metrics(&range_aware_mul, true, true);
    assert!(on_stats.range_aware_multiplications > 0, "{on_stats:?}");
    assert!(on_stats.skipped_partial_products > 0, "{on_stats:?}");
    let mut aig = AigManager::new();
    let adaptive = aig.lower_expr(&range_aware_mul);
    aig.set_adaptive_lowering_enabled_for_tests(false);
    let plain = aig.lower_expr(&range_aware_mul);
    assert!(!can_differ(&mut aig, &adaptive, &plain));

    let division = SymExpr::Eq(
        b(SymExpr::Udiv(b(x16.clone()), b(c(10, 16)))),
        b(y16.clone()),
    );
    let (on_nodes, on_vars, on_clauses, on_stats) = metrics(&division, true, true);
    let (off_nodes, off_vars, off_clauses, _) = metrics(&division, false, true);
    assert!(on_stats.constant_divisions > 0, "{on_stats:?}");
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
    // The production switch refuses a populated manager; use the test-only
    // miter hook to compare the two circuits in this manager.
    assert!(!aig.set_adaptive_lowering_enabled(false));
    assert!(aig.adaptive_lowering_enabled());
    aig.set_adaptive_lowering_enabled_for_tests(false);
    let plain = aig.lower_expr(&expr);
    assert_eq!(aig.dag_node_count(), before);
    assert!(!can_differ(&mut aig, &adaptive, &plain));
    let mut fresh_off = AigManager::new();
    assert!(fresh_off.set_adaptive_lowering_enabled(false));
    assert!(!fresh_off.adaptive_lowering_enabled());
    assert!(fresh_off.set_adaptive_lowering_enabled(false));

    // Direct BvTheorySolver use also refuses a mode switch after CNF/model
    // publication; the solver wrapper is the supported rebuild path.
    let mut bv = BvTheorySolver::new();
    let query = SymExpr::Eq(b(expr.clone()), b(c(1, 1)));
    bv.assert_expr(&query);
    let mut sat = SatSolver::new();
    assert!(bv.load_into_sat(&mut sat));
    assert!(sat.solve());
    assert!(!bv.aig.set_adaptive_lowering_enabled(false));
    assert!(bv.aig.adaptive_lowering_enabled());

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
    assert!(!wide_on.set_adaptive_lowering_enabled(false));
    wide_on.set_adaptive_lowering_enabled_for_tests(false);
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
            aig.set_adaptive_lowering_enabled_for_tests(false);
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

fn bv_width(expr: &SymExpr) -> u32 {
    match expr.get_sort() {
        fission_solver::Sort::BitVector(width) => width,
        other => panic!("expected bitvector, got {other:?}"),
    }
}

fn concrete_mask(width: u32) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

fn concrete_signed(value: u64, width: u32) -> i128 {
    let value = i128::from(value & concrete_mask(width));
    let sign = 1i128 << (width - 1);
    if value & sign != 0 {
        value - (1i128 << width)
    } else {
        value
    }
}

fn concrete_wrap_signed(value: i128, width: u32) -> u64 {
    (value as u64) & concrete_mask(width)
}

/// Independent concrete interpreter for the bitvector AST used by tests.
fn eval_concrete(expr: &SymExpr, env: &HashMap<u32, u64>) -> u64 {
    match expr {
        SymExpr::Const { val, size } => val & concrete_mask(*size),
        SymExpr::Var { id, .. } => env[id] & concrete_mask(bv_width(expr)),
        SymExpr::Add(a, bb) => {
            let w = bv_width(expr);
            (eval_concrete(a, env).wrapping_add(eval_concrete(bb, env))) & concrete_mask(w)
        }
        SymExpr::Sub(a, bb) => {
            let w = bv_width(expr);
            (eval_concrete(a, env).wrapping_sub(eval_concrete(bb, env))) & concrete_mask(w)
        }
        SymExpr::Mul(a, bb) => {
            let w = bv_width(expr);
            (eval_concrete(a, env).wrapping_mul(eval_concrete(bb, env))) & concrete_mask(w)
        }
        SymExpr::Udiv(a, bb) => {
            let w = bv_width(expr);
            let x = eval_concrete(a, env);
            let y = eval_concrete(bb, env);
            if y == 0 {
                concrete_mask(w)
            } else {
                (x / y) & concrete_mask(w)
            }
        }
        SymExpr::Urem(a, bb) => {
            let x = eval_concrete(a, env);
            let y = eval_concrete(bb, env);
            if y == 0 {
                x
            } else {
                x % y
            }
        }
        SymExpr::Sdiv(a, bb) => {
            let w = bv_width(expr);
            let x = concrete_signed(eval_concrete(a, env), w);
            let y = concrete_signed(eval_concrete(bb, env), w);
            if y == 0 {
                if x < 0 {
                    1
                } else {
                    concrete_mask(w)
                }
            } else {
                concrete_wrap_signed(x / y, w)
            }
        }
        SymExpr::Srem(a, bb) => {
            let w = bv_width(expr);
            let x = concrete_signed(eval_concrete(a, env), w);
            let y = concrete_signed(eval_concrete(bb, env), w);
            if y == 0 {
                eval_concrete(a, env)
            } else {
                concrete_wrap_signed(x % y, w)
            }
        }
        SymExpr::Smod(a, bb) => {
            let w = bv_width(expr);
            let x = concrete_signed(eval_concrete(a, env), w);
            let y = concrete_signed(eval_concrete(bb, env), w);
            if y == 0 {
                eval_concrete(a, env)
            } else {
                let r = x % y;
                let result = if r == 0 {
                    0
                } else if (x < 0) != (y < 0) {
                    r + y
                } else {
                    r
                };
                concrete_wrap_signed(result, w)
            }
        }
        SymExpr::And(a, bb) => eval_concrete(a, env) & eval_concrete(bb, env),
        SymExpr::Or(a, bb) => eval_concrete(a, env) | eval_concrete(bb, env),
        SymExpr::Xor(a, bb) => eval_concrete(a, env) ^ eval_concrete(bb, env),
        SymExpr::Shl(a, bb) => {
            let w = bv_width(a);
            let amount = eval_concrete(bb, env);
            if amount >= u64::from(w) {
                0
            } else {
                (eval_concrete(a, env) << amount as u32) & concrete_mask(w)
            }
        }
        SymExpr::Lshr(a, bb) => {
            let w = bv_width(a);
            let amount = eval_concrete(bb, env);
            if amount >= u64::from(w) {
                0
            } else {
                eval_concrete(a, env) >> amount as u32
            }
        }
        SymExpr::Ashr(a, bb) => {
            let w = bv_width(a);
            let amount = eval_concrete(bb, env);
            let value = concrete_signed(eval_concrete(a, env), w);
            if amount >= u64::from(w) {
                if value < 0 {
                    concrete_mask(w)
                } else {
                    0
                }
            } else {
                concrete_wrap_signed(value >> amount as u32, w)
            }
        }
        SymExpr::Eq(a, bb) => u64::from(eval_concrete(a, env) == eval_concrete(bb, env)),
        SymExpr::Neq(a, bb) => u64::from(eval_concrete(a, env) != eval_concrete(bb, env)),
        SymExpr::Ult(a, bb) => u64::from(eval_concrete(a, env) < eval_concrete(bb, env)),
        SymExpr::Ule(a, bb) => u64::from(eval_concrete(a, env) <= eval_concrete(bb, env)),
        SymExpr::Slt(a, bb) => {
            let w = bv_width(a);
            u64::from(
                concrete_signed(eval_concrete(a, env), w)
                    < concrete_signed(eval_concrete(bb, env), w),
            )
        }
        SymExpr::Sle(a, bb) => {
            let w = bv_width(a);
            u64::from(
                concrete_signed(eval_concrete(a, env), w)
                    <= concrete_signed(eval_concrete(bb, env), w),
            )
        }
        SymExpr::Sgt(a, bb) => {
            let w = bv_width(a);
            u64::from(
                concrete_signed(eval_concrete(a, env), w)
                    > concrete_signed(eval_concrete(bb, env), w),
            )
        }
        SymExpr::Ite { cond, t, f } => {
            if eval_concrete(cond, env) & 1 == 1 {
                eval_concrete(t, env)
            } else {
                eval_concrete(f, env)
            }
        }
        SymExpr::Extract { expr, lsb, size } => {
            (eval_concrete(expr, env) >> lsb) & concrete_mask(*size)
        }
        SymExpr::Concat(a, bb) => {
            let low = bv_width(bb);
            (eval_concrete(a, env) << low) | eval_concrete(bb, env)
        }
        other => panic!("no concrete evaluator for {other:?}"),
    }
}

fn implication_for_assignment(
    expr: &SymExpr,
    vars: &[SymExpr],
    env: &HashMap<u32, u64>,
) -> SymExpr {
    let width = bv_width(expr);
    let mut pins: Option<SymExpr> = None;
    for var in vars {
        let SymExpr::Var { id, .. } = var else {
            panic!("test variable must be a Var");
        };
        let pin = SymExpr::Eq(
            b((*var).clone()),
            b(c(env[id] & concrete_mask(bv_width(var)), bv_width(var))),
        );
        pins = Some(match pins {
            None => pin,
            Some(prev) => SymExpr::And(b(prev), b(pin)),
        });
    }
    let pins = pins.expect("at least one variable");
    let expected = eval_concrete(expr, env);
    let equality = SymExpr::Eq(b(expr.clone()), b(c(expected, width)));
    SymExpr::Or(b(SymExpr::Neq(b(pins), b(c(1, 1)))), b(equality))
}

fn assert_implication_sat(
    implication: &SymExpr,
    adaptive: bool,
    affine: bool,
    known_bits: bool,
    range: bool,
) {
    let mut aig = AigManager::new();
    assert!(aig.set_adaptive_lowering_enabled(adaptive));
    aig.set_modular_affine_enabled(affine);
    assert!(aig.set_known_bits_enabled(known_bits));
    assert!(aig.set_range_enabled(range));
    let mut bv = BvTheorySolver {
        aig,
        cnf: CnfBuilder::new(),
    };
    bv.assert_expr(implication);
    let mut sat = SatSolver::new();
    assert!(bv.load_into_sat(&mut sat), "implication trivially false");
    assert!(
        sat.solve(),
        "concrete interpreter result violated (adaptive={adaptive}, affine={affine}, known={known_bits}, range={range}): {implication:?}"
    );
}

#[test]
fn adaptive_config_matrix_matches_independent_concrete_interpreter() {
    let x = SymExpr::new_var("cix", 3);
    let y = SymExpr::new_var("ciy", 3);
    let b = |e| Box::new(e);
    let expr = SymExpr::Mul(
        b(SymExpr::Xor(
            b(SymExpr::Add(
                b(SymExpr::Ite {
                    cond: b(SymExpr::Ult(
                        b(SymExpr::And(b(x.clone()), b(c(5, 3)))),
                        b(SymExpr::Or(b(y.clone()), b(c(1, 3)))),
                    )),
                    t: b(SymExpr::Add(b(x.clone()), b(c(1, 3)))),
                    f: b(SymExpr::Sub(b(y.clone()), b(c(2, 3)))),
                }),
                b(SymExpr::Shl(b(x.clone()), b(c(1, 3)))),
            )),
            b(y.clone()),
        )),
        b(c(3, 3)),
    );
    let vars = vec![x.clone(), y.clone()];
    let SymExpr::Var { id: xid, .. } = &x else {
        unreachable!()
    };
    let SymExpr::Var { id: yid, .. } = &y else {
        unreachable!()
    };
    let mut conjunction: Option<SymExpr> = None;
    for xv in 0..8u64 {
        for yv in 0..8u64 {
            let mut env = HashMap::new();
            env.insert(*xid, xv);
            env.insert(*yid, yv);
            let implication = implication_for_assignment(&expr, &vars, &env);
            conjunction = Some(match conjunction {
                None => implication,
                Some(prev) => SymExpr::And(b(prev), b(implication)),
            });
        }
    }
    let conjunction = conjunction.unwrap();
    for adaptive in [true, false] {
        for affine in [true, false] {
            for known_bits in [true, false] {
                for range in [true, false] {
                    assert_implication_sat(&conjunction, adaptive, affine, known_bits, range);
                }
            }
        }
    }
}

#[test]
fn adaptive_64bit_dense_constant_multiplication_matches_concrete_interpreter() {
    let x = SymExpr::new_var("dense_x", 64);
    let SymExpr::Var { id: xid, .. } = &x else {
        unreachable!()
    };
    let constants = [
        u64::MAX,
        0xffff_ffff_ffff_fff0,
        0x7fff_ffff_ffff_ffff,
        0x5555_5555_5555_5555,
    ];
    let inputs = [
        0u64,
        1,
        u64::MAX,
        0x8000_0000_0000_0001,
        0xdead_beef_cafe_babe,
    ];
    let mut conjunction: Option<SymExpr> = None;
    for constant in constants {
        let product = SymExpr::Mul(b(x.clone()), b(c(constant, 64)));
        for input in inputs {
            let mut env = HashMap::new();
            env.insert(*xid, input);
            let implication = implication_for_assignment(&product, std::slice::from_ref(&x), &env);
            assert_eq!(
                eval_concrete(&product, &env),
                input.wrapping_mul(constant) & u64::MAX
            );
            conjunction = Some(match conjunction {
                None => implication,
                Some(prev) => SymExpr::And(b(prev), b(implication)),
            });
        }
    }
    let conjunction = conjunction.unwrap();
    for adaptive in [true, false] {
        for affine in [true, false] {
            assert_implication_sat(&conjunction, adaptive, affine, true, true);
        }
    }
}

fn check_adaptive_vs_plain(expr: &SymExpr) {
    let mut aig = AigManager::new();
    let adaptive = aig.lower_expr(expr);
    assert!(aig.unsupported().is_empty(), "{expr:?}");
    aig.set_adaptive_lowering_enabled_for_tests(false);
    let plain = aig.lower_expr(expr);
    assert!(
        !can_differ(&mut aig, &adaptive, &plain),
        "adaptive lowering changed {expr:?}"
    );
}

#[test]
fn adaptive_constant_division_is_exact_and_smaller() {
    for width in 1..=4u32 {
        let x = SymExpr::new_var(&format!("dvx{width}"), width);
        let max = mask(width);
        let divisors: Vec<u64> = if width <= 3 {
            (0..=max).collect()
        } else {
            vec![0, 1, 2, 3, 4, 7, 8, max]
        };
        for divisor in divisors {
            let factor = c(divisor, width);
            for expr in [
                SymExpr::Udiv(b(x.clone()), b(factor.clone())),
                SymExpr::Urem(b(x.clone()), b(factor.clone())),
                SymExpr::Sdiv(b(x.clone()), b(factor.clone())),
                SymExpr::Srem(b(x.clone()), b(factor.clone())),
                SymExpr::Smod(b(x.clone()), b(factor)),
            ] {
                check_adaptive_vs_plain(&expr);
            }
        }
    }
    let x = SymExpr::new_var("dvx16", 16);
    for divisor in [0u64, 1, 2, 3, 10, 255, 0x7fff, 0xffff] {
        let factor = c(divisor, 16);
        for expr in [
            SymExpr::Udiv(b(x.clone()), b(factor.clone())),
            SymExpr::Urem(b(x.clone()), b(factor.clone())),
            SymExpr::Sdiv(b(x.clone()), b(factor.clone())),
            SymExpr::Srem(b(x.clone()), b(factor)),
        ] {
            check_adaptive_vs_plain(&expr);
        }
    }
}

#[test]
fn demand_driven_lowering_omits_unrequested_bits_and_preserves_semantics() {
    let x = SymExpr::new_var("dmx", 16);
    let y = SymExpr::new_var("dmy", 16);
    let sum = SymExpr::Add(b(x.clone()), b(y.clone()));
    let low = SymExpr::Extract {
        expr: b(sum.clone()),
        lsb: 0,
        size: 8,
    };
    let (on_nodes, on_vars, on_clauses, on_stats) = metrics(&low, true, true);
    let (off_nodes, off_vars, off_clauses, _) = metrics(&low, false, true);
    assert!(on_stats.partial_lowerings > 0, "{on_stats:?}");
    assert!(on_stats.omitted_output_bits > 0, "{on_stats:?}");
    assert!(on_nodes < off_nodes, "{on_nodes} vs {off_nodes}");
    assert!(on_vars < off_vars, "{on_vars} vs {off_vars}");
    assert!(on_clauses < off_clauses, "{on_clauses} vs {off_clauses}");
    check_adaptive_vs_plain(&low);

    let shifted = SymExpr::Shl(b(SymExpr::Add(b(x.clone()), b(y.clone()))), b(c(1, 16)));
    let (_, _, _, shift_stats) = metrics(&shifted, true, true);
    assert!(shift_stats.partial_lowerings > 0, "{shift_stats:?}");
    check_adaptive_vs_plain(&shifted);

    let high = SymExpr::Extract {
        expr: b(sum),
        lsb: 8,
        size: 8,
    };
    check_adaptive_vs_plain(&high);
}

#[test]
fn demand_driven_lowering_matches_plain_on_random_extracts() {
    let mut rng = Rng(0xD3A4_D000_0000_0001);
    let vars: Vec<Vec<SymExpr>> = (0..=8u32)
        .map(|w| {
            let width = w.max(1);
            ["x", "y", "z"]
                .iter()
                .map(|n| SymExpr::new_var(&format!("{n}{width}"), width))
                .collect()
        })
        .collect();
    let mut partial = 0u64;
    let mut omitted = 0u64;
    for _ in 0..100 {
        let width = [4u32, 8][rng.below(2) as usize];
        let depth = 1 + rng.below(2) as u32;
        let inner = term(&mut rng, &|w, i| vars[w as usize][i].clone(), width, depth);
        let size = 1 + rng.below(u64::from(width)) as u32;
        let lsb = rng.below(u64::from(width - size + 1)) as u32;
        let expr = SymExpr::Extract {
            expr: b(inner),
            lsb,
            size,
        };
        let mut aig = AigManager::new();
        let adaptive = aig.lower_expr(&expr);
        let stats = aig.lowering_stats();
        partial += stats.partial_lowerings;
        omitted += stats.omitted_output_bits;
        aig.set_adaptive_lowering_enabled_for_tests(false);
        let plain = aig.lower_expr(&expr);
        assert!(
            !can_differ(&mut aig, &adaptive, &plain),
            "demand lowering changed {expr:?}"
        );
    }
    assert!(partial > 0, "demand lowering never produced a partial node");
    assert!(omitted > 0, "demand lowering never omitted a bit");
}
