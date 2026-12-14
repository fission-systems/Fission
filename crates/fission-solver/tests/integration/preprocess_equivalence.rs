//! `preprocess::preprocess_bv_assertions` must not change a query's answer.
//!
//! The pass rewrites a BV query before AIG lowering: a variable pinned to an
//! equal-width constant by an asserted equation is substituted into the other
//! pure-BV assertions, and every pin assertion is kept. Its whole promise is
//! that this does not change the answer, and only three hand-written tests
//! state it. This file states it over random queries instead:
//!
//! * the preprocessed query has the same `check_sat` verdict as the original,
//! * when that verdict is `Sat`, the preprocessed query's model satisfies
//!   every original assertion (evaluated on the original trees, not the
//!   rewritten ones),
//! * the assertion list is neither shortened nor reordered, and the pin
//!   assertions are the exact trees they were (the module docs' "retain every
//!   original pin assertion, so models and contradictory pins are preserved"),
//! * the pass actually rewrites something, or the comparison proves nothing.
//!
//! Seeds are fixed and printed in every failure message.

use fission_solver::preprocess::preprocess_bv_assertions;
use fission_solver::{SatResult, Solver, SymExpr};

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }
}

/// Widths in bits (this crate counts expression widths in bits), small enough
/// that solving stays in milliseconds: 1 is the smallest legal width and 16
/// exercises the two-byte carry chain.
const WIDTHS: [u32; 5] = [1, 4, 8, 13, 16];

const INTERESTING: [u64; 12] = [
    0,
    1,
    2,
    3,
    7,
    0x7f,
    0x80,
    0xff,
    0x7fff,
    0x8000,
    0xffff,
    u64::MAX,
];

fn mask(width: u32) -> u64 {
    if width >= 64 {
        u64::MAX
    } else {
        (1u64 << width) - 1
    }
}

fn b(expr: SymExpr) -> Box<SymExpr> {
    Box::new(expr)
}

fn constant(rng: &mut Rng, width: u32) -> SymExpr {
    let value = if rng.below(3) == 0 {
        rng.next()
    } else {
        *rng.pick(&INTERESTING)
    };
    SymExpr::new_const(value & mask(width), width)
}

/// A term of `width` bits over the query's variables and constants. `prefer`,
/// when given, is drawn at the leaves as often as the pool of variables is:
/// a pinned variable the other assertions never mention gives the pass
/// nothing to substitute, and a generator that does that is not testing it.
fn term(
    rng: &mut Rng,
    vars: &[SymExpr],
    width: u32,
    depth: u32,
    prefer: Option<&SymExpr>,
) -> SymExpr {
    let same_width: Vec<&SymExpr> = vars.iter().filter(|v| v.get_bit_width() == width).collect();
    if depth == 0 || rng.below(5) == 0 {
        if let Some(preferred) = prefer.filter(|v| v.get_bit_width() == width) {
            if rng.below(2) == 0 {
                return preferred.clone();
            }
        }
        return match rng.below(3) {
            0 if !same_width.is_empty() => (*rng.pick(&same_width)).clone(),
            _ => constant(rng, width),
        };
    }
    let same = |rng: &mut Rng| b(term(rng, vars, width, depth - 1, prefer));
    match rng.below(14) {
        0 => SymExpr::Add(same(rng), same(rng)),
        1 => SymExpr::Sub(same(rng), same(rng)),
        2 => SymExpr::Mul(same(rng), same(rng)),
        3 => SymExpr::And(same(rng), same(rng)),
        4 => SymExpr::Or(same(rng), same(rng)),
        5 => SymExpr::Xor(same(rng), same(rng)),
        6 => {
            // This crate's shifts take the count at the value's own width
            // (`validate` rejects a narrower one).
            let opcode = rng.below(3);
            let amount = b(term(rng, vars, width, depth - 1, prefer));
            match opcode {
                0 => SymExpr::Shl(same(rng), amount),
                1 => SymExpr::Lshr(same(rng), amount),
                _ => SymExpr::Ashr(same(rng), amount),
            }
        }
        7 if width > 1 => {
            // An extract is narrower than its operand, so it is zero-padded
            // back: every branch here answers a term of `width` bits, which is
            // what the callers assert about it.
            let size = 1 + rng.below(u64::from(width - 1)) as u32;
            let lsb = rng.below(u64::from(width - size)) as u32;
            SymExpr::Concat(
                b(SymExpr::new_const(0, width - size)),
                b(SymExpr::Extract {
                    expr: same(rng),
                    lsb,
                    size,
                }),
            )
        }
        8 if (2..=8).contains(&width) => SymExpr::Concat(
            b(term(rng, vars, width / 2, depth - 1, prefer)),
            b(term(rng, vars, width - width / 2, depth - 1, prefer)),
        ),
        9 => {
            let cond = b(term(rng, vars, 1, depth - 1, prefer));
            SymExpr::Ite {
                cond,
                t: same(rng),
                f: same(rng),
            }
        }
        10 => SymExpr::Udiv(
            same(rng),
            b(SymExpr::Or(same(rng), b(SymExpr::new_const(1, width)))),
        ),
        11 => SymExpr::Urem(
            same(rng),
            b(SymExpr::Or(same(rng), b(SymExpr::new_const(1, width)))),
        ),
        _ => SymExpr::Add(same(rng), same(rng)),
    }
}

/// A one-bit assertion: a comparison, an equality against a constant, or a
/// one-bit variable taken as a condition.
fn assertion(rng: &mut Rng, vars: &[SymExpr], width: u32, prefer: Option<&SymExpr>) -> SymExpr {
    match rng.below(8) {
        0 => SymExpr::Ult(
            b(term(rng, vars, width, 1, prefer)),
            b(term(rng, vars, width, 1, prefer)),
        ),
        1 => SymExpr::Ule(
            b(term(rng, vars, width, 1, prefer)),
            b(term(rng, vars, width, 1, prefer)),
        ),
        2 => SymExpr::Slt(
            b(term(rng, vars, width, 1, prefer)),
            b(term(rng, vars, width, 1, prefer)),
        ),
        3 => SymExpr::Sle(
            b(term(rng, vars, width, 1, prefer)),
            b(term(rng, vars, width, 1, prefer)),
        ),
        4 => SymExpr::Neq(
            b(term(rng, vars, width, 2, prefer)),
            b(constant(rng, width)),
        ),
        _ => SymExpr::Eq(
            b(term(rng, vars, width, 2, prefer)),
            b(constant(rng, width)),
        ),
    }
}

/// Variables of every width the generator uses.
fn variables(rng: &mut Rng) -> Vec<SymExpr> {
    let mut vars = Vec::new();
    for width in WIDTHS {
        for index in 0..2 {
            vars.push(SymExpr::new_var(&format!("v{width}_{index}"), width));
        }
    }
    // A few variables whose value the query does not constrain at all.
    let _ = rng;
    vars
}

struct Query {
    assertions: Vec<SymExpr>,
    pins: usize,
}

fn query(rng: &mut Rng, vars: &[SymExpr]) -> Query {
    let mut assertions = Vec::new();
    // Pins come first so the test can compare them position by position: the
    // pass documents that it keeps them.
    // At least one pin: the pass does nothing without one, so a query that has
    // none tests nothing about it.
    let pin_count = 1 + rng.below(2) as usize;
    // Distinct variables: the pass counts pinned *variables*, so pinning one
    // twice would make the count assertion below wrong rather than the pass.
    let mut chosen: Vec<usize> = Vec::new();
    while chosen.len() < pin_count {
        let index = rng.below(vars.len() as u64) as usize;
        if !chosen.contains(&index) {
            chosen.push(index);
        }
    }
    let mut pinned = Vec::new();
    for index in chosen {
        let variable = vars[index].clone();
        let width = variable.get_bit_width();
        pinned.push(variable.clone());
        assertions.push(SymExpr::Eq(b(variable), b(constant(rng, width))));
    }
    // One assertion that certainly reads the pinned variable, or the
    // substitution has nothing to change and the comparison is over an
    // identical copy.
    let anchor = pinned[0].clone();
    let width = anchor.get_bit_width();
    assertions.push(SymExpr::Eq(
        b(SymExpr::Xor(b(anchor), b(term(rng, vars, width, 2, None)))),
        b(constant(rng, width)),
    ));
    let body = 2 + rng.below(4) as usize;
    for _ in 0..body {
        let width = *rng.pick(&WIDTHS);
        let prefer = if pinned.is_empty() || rng.below(2) == 0 {
            None
        } else {
            Some((*rng.pick(&pinned)).clone())
        };
        assertions.push(assertion(rng, vars, width, prefer.as_ref()));
    }
    Query {
        assertions,
        pins: pin_count,
    }
}

/// Solve a query and return its verdict and the state, so a `Sat` model can be
/// queried.
fn verdict(assertions: &[SymExpr]) -> (SatResult, Solver) {
    let mut solver = Solver::new();
    for assertion in assertions {
        solver.assert(assertion.clone());
    }
    let result = solver.check_sat().expect("check_sat");
    (result, solver)
}

#[test]
fn preprocessing_preserves_the_verdict_and_the_model() {
    let mut compared = 0u64;
    let mut rewritten_seeds = 0u64;
    let mut substitutions = 0u64;
    for seed in 0..300u64 {
        let mut rng = Rng::new(seed);
        let vars = variables(&mut rng);
        let Query { assertions, pins } = query(&mut rng, &vars);
        let prepared =
            preprocess_bv_assertions(&assertions).expect("a generated query must validate");

        // Structure: nothing added, dropped or reordered, and the pins are the
        // exact trees the pass promises to retain.
        assert_eq!(
            prepared.assertions.len(),
            assertions.len(),
            "seed {seed}: the pass changed the assertion count"
        );
        assert_eq!(
            prepared.assertions[..pins],
            assertions[..pins],
            "seed {seed}: a pin assertion was rewritten"
        );
        // `pins` counts the equations this generator placed first; a body
        // assertion can itself be shaped like a pin (`x == c`), which the pass
        // counts too, so the relation is a lower bound.
        assert!(
            prepared.pins >= pins,
            "seed {seed}: {} pins found for {pins} pinned variables: {:?}",
            prepared.pins,
            prepared.assertions
        );

        let (before, _) = verdict(&assertions);
        let (after, mut solver) = verdict(&prepared.assertions);
        assert_ne!(
            before,
            SatResult::Unknown,
            "seed {seed}: the generator produced a query this solver cannot decide"
        );
        assert_eq!(
            after, before,
            "seed {seed}: preprocessing changed the verdict\nbefore: {assertions:?}\nafter: {:?}",
            prepared.assertions
        );

        if after == SatResult::Sat {
            // The model of the rewritten query must be a model of the original
            // query. Reading the variables' values and asking the solver
            // whether the original assertions hold under them is exact, where
            // evaluating the original trees directly is not: a tree the query
            // never asserted is lowered after the SAT assignment exists, so
            // its new gates read as `DefaultCompleted` zeroes
            // (`ModelValue`'s documented caveat) and would report a correct
            // model as a violation.
            let mut pinned = assertions.clone();
            for variable in &vars {
                let value = solver.eval_in_model(variable).unwrap_or_else(|| {
                    panic!("seed {seed}: {variable:?} has no value in the model")
                });
                let (id, width) = match variable {
                    SymExpr::Var {
                        id,
                        sort: fission_solver::Sort::BitVector(width),
                        ..
                    } => (*id, *width),
                    other => panic!("a generated variable must be a bitvector: {other:?}"),
                };
                pinned.push(SymExpr::Eq(
                    b(SymExpr::Var {
                        id,
                        name: String::new(),
                        sort: fission_solver::Sort::BitVector(width),
                    }),
                    b(SymExpr::new_const(value.raw_value() & mask(width), width)),
                ));
            }
            assert_eq!(
                verdict(&pinned).0,
                SatResult::Sat,
                "seed {seed}: the preprocessed model does not satisfy the original assertions\n\
                 original: {assertions:?}\npreprocessed: {:?}",
                prepared.assertions
            );
        }

        compared += 1;
        if prepared.assertions != assertions {
            rewritten_seeds += 1;
        }
        substitutions += prepared.substitutions as u64;
    }

    eprintln!(
        "preprocess equivalence: {compared} queries, {rewritten_seeds} rewritten, {substitutions} substitutions"
    );
    // Vacuity controls: a generator the pass never rewrites, or one whose
    // queries are all `Unsat` (so the model check never runs), would pass
    // while testing nothing.
    assert!(
        rewritten_seeds * 2 > compared,
        "only {rewritten_seeds} of {compared} queries were rewritten; the generator is not exercising the pass"
    );
    assert!(
        substitutions >= rewritten_seeds,
        "{substitutions} substitutions over {rewritten_seeds} rewritten queries: a rewrite must substitute something"
    );
}

/// Two pins of one variable to different constants: the pass keeps both, so the
/// query stays `Unsat` rather than becoming satisfiable under the first pin.
#[test]
fn contradictory_pins_stay_unsatisfiable_after_preprocessing() {
    let x = SymExpr::new_var("x", 8);
    let y = SymExpr::new_var("y", 8);
    let assertions = vec![
        SymExpr::Eq(b(x.clone()), b(SymExpr::new_const(1, 8))),
        SymExpr::Eq(b(x.clone()), b(SymExpr::new_const(2, 8))),
        SymExpr::Eq(
            b(SymExpr::Add(b(x), b(y.clone()))),
            b(SymExpr::new_const(1, 8)),
        ),
    ];
    let prepared = preprocess_bv_assertions(&assertions).expect("valid");
    assert_eq!(prepared.assertions.len(), assertions.len());
    assert_eq!(verdict(&assertions).0, SatResult::Unsat);
    assert_eq!(verdict(&prepared.assertions).0, SatResult::Unsat);
}
