//! FCS P0-B draft: the counterexamples of the RFC that do not need a host
//! (T-01..T-06, T-08..T-10, T-13), plus a seeded campaign that checks the
//! rules, the Exact chart, the Oracle and the independent checker against one
//! another. Derived structures in comments are the RFC's hand analysis; the
//! tests are what confirms or corrects them.

use std::collections::HashSet;
use std::rc::Rc;

use fission_midend_structuring::fcs::cert::{Arm, Cost, Edge, Exit, Region, pareto};
use fission_midend_structuring::fcs::cfg::{Cfg, Decline, Term};
use fission_midend_structuring::fcs::chart::{Config, Family, Label, Mode, Outcome, plan};
use fission_midend_structuring::fcs::check::{Clause, check};
use fission_midend_structuring::fcs::emit::{Stmt, Tables, materialize};
use fission_midend_structuring::fcs::oracle::{oracle, walk};
use fission_midend_structuring::fcs::rules::{ArmIn, Ctx, Scope, cond, cond_sets_ok, seed};
use fission_midend_structuring::fcs::{Run, run};

type St = Stmt<u32, u32>;

fn cfg_of(terms: &[Term]) -> Cfg {
    Cfg::new(terms.to_vec()).expect("admitted")
}

/// Distinct opaque bodies and terminators: block `b` has body `b`, terminator `100 + b`.
fn tables(n: usize) -> Tables<u32, u32> {
    tables_with(n, |b| b as u32)
}

fn tables_with(n: usize, body: impl Fn(usize) -> u32) -> Tables<u32, u32> {
    Tables {
        bodies: (0..n).map(&body).collect(),
        terms: (0..n).map(|b| Some(100 + b as u32)).collect(),
    }
}

fn exact(cfg: &Cfg, s3: bool, h_max: Option<u32>) -> Outcome {
    plan(
        cfg,
        &Config {
            mode: Mode::Exact,
            h_max,
            s3,
            max_n: 12,
            exact_budget: None,
        },
    )
}

fn closed(o: Outcome) -> fission_midend_structuring::fcs::Plan {
    match o {
        Outcome::Closed(p) => p,
        other => panic!("expected a closed plan, got {other:?}"),
    }
}

/// Exact (S3 off) agrees with the Oracle on the whole frontier, and (S3 on)
/// on the optimal cost vector (RFC §9.3).
fn assert_exact_equals_oracle(cfg: &Cfg, h_max: Option<u32>) {
    let cap = h_max.unwrap_or(cfg.n() as u32);
    let or = oracle(cfg, cap, Scope::E).expect("oracle");
    let full = closed(exact(cfg, false, h_max));
    assert_eq!(full.frontier, or.frontier, "frontier, S3 off, {:?}", cfg);
    let (best_cost, _) = or.best.expect("closed derivation exists");
    assert_eq!(full.cost, best_cost, "optimum, S3 off");
    let pruned = closed(exact(cfg, true, h_max));
    assert_eq!(pruned.cost, best_cost, "optimum, S3 on");
}

// ---- named counterexamples ------------------------------------------------

/// Counterexample 1: `s: Cond→(a,b)`, `a: Cond→(c,d)`, `b→d`, `c→g`, `d→g`, `g: Ret`.
fn t01() -> Cfg {
    cfg_of(&[
        Term::Cond(1, 2), // 0 s
        Term::Cond(3, 4), // 1 a
        Term::Br(4),      // 2 b
        Term::Br(5),      // 3 c
        Term::Br(5),      // 4 d
        Term::Ret,        // 5 g
    ])
}

/// Counterexample 2: SP diamond whose arms interleave in topological order.
fn t02() -> Cfg {
    cfg_of(&[
        Term::Cond(1, 2), // 0 s
        Term::Br(3),      // 1 x1
        Term::Br(4),      // 2 y1
        Term::Br(5),      // 3 x2
        Term::Br(5),      // 4 y2
        Term::Ret,        // 5 j
    ])
}

/// Counterexample 3: a goto and a fallthrough enter one block.
fn t03() -> Cfg {
    cfg_of(&[
        Term::Cond(1, 3), // 0 a
        Term::Cond(2, 3), // 1 b
        Term::Br(4),      // 2 X
        Term::Br(4),      // 3 Y
        Term::Ret,        // 4 Z
    ])
}

#[test]
fn t01_non_series_parallel_dag() {
    let cfg = t01();
    let or = oracle(&cfg, 6, Scope::E).unwrap();
    let (best, text) = or.best.clone().unwrap();
    eprintln!("T-01 oracle: closed={} best={:?} {text}", or.closed, best);
    // The RFC's hand structure has one goto; its hand argument says zero is impossible.
    assert_eq!(best.g, 1, "RFC counterexample 1 claims G = 1 is optimal");
    assert_exact_equals_oracle(&cfg, None);
    // Fixed-order interval charts over the two topological orders.
    for (name, order) in [
        ("pi1", vec![0, 1, 3, 2, 4, 5]),
        ("pi2", vec![0, 2, 1, 4, 3, 5]),
    ] {
        let p = closed(plan(
            &cfg,
            &Config {
                mode: Mode::Restricted(Family::Intervals(order)),
                ..Config::default()
            },
        ));
        eprintln!("T-01 restricted {name}: {:?} seed={}", p.cost, p.chose_seed);
        assert_eq!(p.label, Label::Restricted);
        assert!(
            p.cost.lex() >= best.lex(),
            "a family cannot beat the optimum"
        );
    }
}

#[test]
fn t02_interleaved_diamond_is_goto_free() {
    let cfg = t02();
    let p = closed(exact(&cfg, true, None));
    assert_eq!(p.cost.g, 0, "{}", p.cert.canon());
    assert_exact_equals_oracle(&cfg, None);
    let order = vec![0, 1, 2, 3, 4, 5];
    let r = closed(plan(
        &cfg,
        &Config {
            mode: Mode::Restricted(Family::Intervals(order)),
            ..Config::default()
        },
    ));
    eprintln!(
        "T-02 restricted interleaved order: {:?} seed={}",
        r.cost, r.chose_seed
    );
    assert!(r.cost.lex() >= p.cost.lex());
}

#[test]
fn t03_goto_and_fallthrough_enter_one_block() {
    let cfg = t03();
    let p = closed(exact(&cfg, true, None));
    assert_eq!(p.cost.g, 1, "{}", p.cert.canon());
    assert_exact_equals_oracle(&cfg, None);
    // The intended text of the RFC checks out, fully through the checker.
    assert!(matches!(
        run(&cfg, &tables(5), &Config::default()),
        Run::Emitted { .. }
    ));
}

#[test]
fn interface_invariants_hold_for_every_candidate_of_every_owned_set() {
    // I2 (closed-world entry), I3 (`cont` outside `own`), entry offered, no
    // pending goto into the candidate's own blocks, and the key's `top` inside
    // `own`: the facts that make Q2 refuse a goto into a non-offered block
    // (counterexample 3, negative control) and S4 safe.
    let mut rng = Rng(0x5851_F42D_4C95_7F2D);
    let mut seen = 0u64;
    for n in 3..=5 {
        for _ in 0..30 {
            let cfg = random_cfg(&mut rng, n);
            let ctx = Ctx {
                cfg: &cfg,
                h_max: n as u32,
                scope: Scope::E,
            };
            for r in 1..=cfg.all() {
                walk(&ctx, r, &mut |c| {
                    seen += 1;
                    assert_eq!(c.own, r);
                    assert!(c.top & !c.own == 0 && c.top & (1 << c.entry) != 0);
                    if let Some(k) = c.cont {
                        assert_eq!(c.own & (1 << k), 0, "I3");
                    }
                    for v in 0..n {
                        if c.own & (1 << v) != 0 && c.top & (1 << v) == 0 {
                            assert_eq!(cfg.pred(v) & !c.own, 0, "I2 for block {v}");
                        }
                    }
                    for e in fission_midend_structuring::fcs::cfg::edges(c.ext) {
                        let t = cfg.edge_target(e).unwrap();
                        assert_eq!(
                            c.own & (1 << t),
                            0,
                            "pending goto {e:?} lands inside own: {} on {cfg:?}",
                            c.expr.canon()
                        );
                        assert_ne!(c.own & (1 << e.src), 0);
                    }
                });
            }
        }
    }
    assert!(seen > 0);
}

#[test]
fn t05_owned_set_strictly_shrinks_along_every_rule() {
    fn check_region(r: &Region) {
        match r {
            Region::Basic { .. } | Region::Return(_) => assert_eq!(r.own().count_ones(), 1),
            Region::Conditional { block, t, f } => {
                for a in [t, f] {
                    if let Arm::Nested(n) = a {
                        assert!(n.own().count_ones() < r.own().count_ones());
                        assert_eq!(n.own() & (1 << block), 0);
                        check_region(n);
                    }
                }
            }
            Region::Sequence(a, b) => {
                assert!(a.own().count_ones() >= 1 && b.own().count_ones() >= 1);
                assert_eq!(a.own() & b.own(), 0);
                check_region(a);
                check_region(b);
            }
        }
    }
    for cfg in [t01(), t02(), t03()] {
        let ctx = Ctx {
            cfg: &cfg,
            h_max: cfg.n() as u32,
            scope: Scope::E,
        };
        walk(&ctx, cfg.all(), &mut |c| {
            assert_eq!(c.expr.own(), c.own);
            check_region(&c.expr);
        });
    }
}

#[test]
fn t06_polarity_mutations_are_rejected() {
    let cfg = t03();
    let t = tables(5);
    let p = closed(exact(&cfg, true, None));
    let good = materialize(&cfg, &p.cert, &t).unwrap();
    check(&cfg, &t, &p.cert, &good).expect("the plan itself is accepted");

    // Mutation 1: swap the arms of every Conditional in the certificate.
    fn swap_arms(r: &Region) -> Region {
        match r {
            Region::Conditional { block, t, f } => Region::Conditional {
                block: *block,
                t: swap_arm(f),
                f: swap_arm(t),
            },
            Region::Sequence(a, b) => {
                Region::Sequence(Rc::new(swap_arms(a)), Rc::new(swap_arms(b)))
            }
            other => other.clone(),
        }
    }
    fn swap_arm(a: &Arm) -> Arm {
        match a {
            Arm::Nested(n) => Arm::Nested(Rc::new(swap_arms(n))),
            other => other.clone(),
        }
    }
    let swapped = swap_arms(&p.cert);
    let e = check(&cfg, &t, &swapped, &good).expect_err("swapped arms");
    assert_eq!(e.clause, Clause::Pol, "{e:?}");

    // Mutation 2: flip the polarity flag of the emitted `if` only.
    fn flip(stmts: &mut [St]) {
        for s in stmts {
            if let Stmt::If {
                negated,
                then_,
                else_,
                ..
            } = s
            {
                *negated = !*negated;
                flip(then_);
                flip(else_);
            }
        }
    }
    let mut flipped = good.clone();
    flip(&mut flipped);
    let e = check(&cfg, &t, &p.cert, &flipped).expect_err("flipped polarity");
    assert_eq!(e.clause, Clause::Pol, "{e:?}");

    // Mutation 3: a re-lowered condition (a token the host never produced).
    let mut relowered = good.clone();
    fn relower(stmts: &mut [St]) {
        for s in stmts {
            if let Stmt::If {
                cond, then_, else_, ..
            } = s
            {
                *cond = 9999;
                relower(then_);
                relower(else_);
            }
        }
    }
    relower(&mut relowered);
    let e = check(&cfg, &t, &p.cert, &relowered).expect_err("re-lowered condition");
    assert_eq!(e.clause, Clause::Pol, "{e:?}");
}

#[test]
fn t08_the_seed_is_priced_and_never_free() {
    for cfg in [t01(), t02(), t03()] {
        let ctx = Ctx {
            cfg: &cfg,
            h_max: cfg.n() as u32,
            scope: Scope::E,
        };
        let s = seed(&ctx).expect("seed");
        let br = (0..cfg.n())
            .filter(|&b| matches!(cfg.term(b), Term::Br(_)))
            .count() as u32;
        let cd = (0..cfg.n())
            .filter(|&b| matches!(cfg.term(b), Term::Cond(..)))
            .count() as u32;
        assert_eq!(s.cost.g, br + 2 * cd);
        assert!(s.is_closed(&cfg));
        let p = closed(exact(&cfg, true, None));
        assert!(p.cost.g < s.cost.g, "{:?} vs seed {:?}", p.cost, s.cost);
    }
    // h_max = 0 declines exactly when a Cond exists (A8); h_max = 1 always closes.
    assert!(matches!(
        exact(&t02(), true, Some(0)),
        Outcome::Declined(Decline::HeightCapZero)
    ));
    let straight = cfg_of(&[Term::Br(1), Term::Ret]);
    assert!(matches!(
        exact(&straight, true, Some(0)),
        Outcome::Closed(_)
    ));
    assert!(matches!(exact(&t01(), true, Some(1)), Outcome::Closed(_)));
}

#[test]
fn t13_jump_into_a_sibling_list_is_not_derivable_and_is_rejected_by_c_scope() {
    // `if (s) { a; L: x; } else { b; goto L; }`
    let cfg = cfg_of(&[
        Term::Cond(1, 2), // 0 s
        Term::Br(3),      // 1 a
        Term::Br(3),      // 2 b
        Term::Ret,        // 3 x
    ]);
    let ctx = Ctx {
        cfg: &cfg,
        h_max: 4,
        scope: Scope::E,
    };
    // Arms {a, x} and {b} have an edge between them: C3 refuses the split.
    assert!(!cond_sets_ok(&ctx, 0, 0b1010, 0b0100));
    // A hand-written certificate for it, materialized without any rule check.
    let a = Rc::new(Region::Basic {
        block: 1,
        exit: Exit::Fallthrough(Edge { src: 1, slot: 0 }),
    });
    let x = Rc::new(Region::Return(3));
    let b = Rc::new(Region::Basic {
        block: 2,
        exit: Exit::Goto(Edge { src: 2, slot: 0 }),
    });
    let cert = Region::Conditional {
        block: 0,
        t: Arm::Nested(Rc::new(Region::Sequence(a, x))),
        f: Arm::Nested(b),
    };
    let t = tables(4);
    let stmts = materialize(&cfg, &cert, &t).unwrap();
    let e = check(&cfg, &t, &cert, &stmts).expect_err("jump into a sibling list");
    assert_eq!(e.clause, Clause::Scope, "{e:?}");
    // The planner finds the goto-free diamond instead.
    assert_eq!(closed(exact(&cfg, true, None)).cost.g, 0);
}

#[test]
fn identical_bodies_do_not_alias() {
    // All bodies equal: the checker must still tie every statement to a block.
    let cfg = t02();
    let t = tables_with(6, |_| 7);
    let p = closed(exact(&cfg, true, None));
    let stmts = materialize(&cfg, &p.cert, &t).unwrap();
    check(&cfg, &t, &p.cert, &stmts).expect("accepted");
    // Dropping one of the six bodies is still caught.
    let mut short = stmts.clone();
    let i = short
        .iter()
        .position(|s| matches!(s, Stmt::Body(_)))
        .unwrap();
    short.remove(i);
    let e = check(&cfg, &t, &p.cert, &short).expect_err("a body is missing");
    assert_eq!(e.clause, Clause::Own);
}

#[test]
fn materialization_is_deterministic() {
    for cfg in [t01(), t02(), t03()] {
        let t = tables(cfg.n());
        let a = run(&cfg, &t, &Config::default());
        let b = run(&cfg, &t, &Config::default());
        match (a, b) {
            (Run::Emitted { stmts: x, plan: p }, Run::Emitted { stmts: y, plan: q }) => {
                assert_eq!(x, y);
                assert_eq!(p.cert.canon(), q.cert.canon());
            }
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn exact_budget_exhaustion_is_inconclusive_never_best_so_far() {
    let cfg = t01();
    let o = plan(
        &cfg,
        &Config {
            exact_budget: Some(3),
            ..Config::default()
        },
    );
    assert!(matches!(o, Outcome::Inconclusive { .. }), "{o:?}");
    let o = plan(
        &cfg,
        &Config {
            mode: Mode::Bounded(Family::All, 3),
            ..Config::default()
        },
    );
    let p = closed(o);
    assert_eq!(p.label, Label::Bounded);
    assert!(
        p.chose_seed,
        "an exhausted bounded run falls back to the seed"
    );
}

// ---- seeded campaign ------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// A random admitted acyclic CFG with `n` blocks (rejection sampling on
/// reachability), relabeled by a random permutation that keeps block 0.
fn random_cfg(rng: &mut Rng, n: usize) -> Cfg {
    loop {
        let mut terms = Vec::with_capacity(n);
        for i in 0..n {
            let later = n - 1 - i;
            let k = rng.below(100);
            terms.push(if later == 0 || k < 15 {
                Term::Ret
            } else if later == 1 || k < 50 {
                Term::Br(i + 1 + rng.below(later))
            } else {
                let a = i + 1 + rng.below(later);
                let mut b = i + 1 + rng.below(later);
                while b == a {
                    b = i + 1 + rng.below(later);
                }
                Term::Cond(a, b)
            });
        }
        // Permute labels 1..n.
        let mut perm: Vec<usize> = (0..n).collect();
        for i in (2..n).rev() {
            let j = 1 + rng.below(i);
            perm.swap(i, j);
        }
        let mut out = vec![Term::Ret; n];
        for (i, t) in terms.iter().enumerate() {
            out[perm[i]] = match *t {
                Term::Br(x) => Term::Br(perm[x]),
                Term::Cond(x, y) => Term::Cond(perm[x], perm[y]),
                Term::Ret => Term::Ret,
            };
        }
        if let Ok(cfg) = Cfg::new(out) {
            return cfg;
        }
    }
}

#[test]
fn campaign_exact_equals_oracle_and_every_derivation_passes_the_checker() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut graphs = 0;
    let mut derivations = 0u64;
    for n in 2..=5 {
        for _ in 0..40 {
            let cfg = random_cfg(&mut rng, n);
            let t = tables(n);
            for h_max in [None, Some(1), Some(2)] {
                if h_max == Some(0) {
                    continue;
                }
                assert_exact_equals_oracle(&cfg, h_max);
            }
            // Every closed derivation the rules allow is accepted by the checker.
            let ctx = Ctx {
                cfg: &cfg,
                h_max: n as u32,
                scope: Scope::E,
            };
            let mut bad = None;
            walk(&ctx, cfg.all(), &mut |c| {
                if !c.is_closed(&cfg) || bad.is_some() {
                    return;
                }
                derivations += 1;
                let stmts = materialize(&cfg, &c.expr, &t).expect("materialize");
                if let Err(e) = check(&cfg, &t, &c.expr, &stmts) {
                    bad = Some((c.expr.canon(), e));
                }
            });
            assert!(bad.is_none(), "{cfg:?}: {bad:?}");
            graphs += 1;
        }
    }
    eprintln!("campaign: {graphs} graphs, {derivations} closed derivations checked");
}

#[test]
fn campaign_checker_accepts_exactly_the_derivable_programs() {
    // Mutate certificates and compare the checker's verdict with membership in
    // the Oracle's closed set. A mismatch is either a rule that is stricter
    // than policy E or a checker hole; the first one is reported as a count.
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let (mut accepted_underivable, mut rejected_derivable, mut tested) = (0, 0, 0);
    for n in 3..=5 {
        for _ in 0..25 {
            let cfg = random_cfg(&mut rng, n);
            let t = tables(n);
            let ctx = Ctx {
                cfg: &cfg,
                h_max: n as u32,
                scope: Scope::E,
            };
            let mut set: HashSet<String> = HashSet::new();
            let mut certs: Vec<Rc<Region>> = Vec::new();
            walk(&ctx, cfg.all(), &mut |c| {
                if c.is_closed(&cfg) {
                    set.insert(c.expr.canon());
                    if certs.len() < 12 {
                        certs.push(Rc::clone(&c.expr));
                    }
                }
            });
            for cert in certs {
                for _ in 0..6 {
                    let mutant = mutate(&cert, &mut rng);
                    let Ok(stmts) = materialize(&cfg, &mutant, &t) else {
                        continue;
                    };
                    tested += 1;
                    let ok = check(&cfg, &t, &mutant, &stmts).is_ok();
                    let derivable = set.contains(&mutant.canon());
                    if ok && !derivable {
                        accepted_underivable += 1;
                        eprintln!(
                            "accepted but not derivable: {} on {:?}",
                            mutant.canon(),
                            cfg
                        );
                    }
                    if !ok && derivable {
                        rejected_derivable += 1;
                        eprintln!("derivable but rejected: {}", mutant.canon());
                    }
                }
            }
        }
    }
    eprintln!(
        "mutants: {tested}, accepted-underivable {accepted_underivable}, rejected-derivable {rejected_derivable}"
    );
    assert_eq!(
        rejected_derivable, 0,
        "the checker must accept every derivation"
    );
}

/// One random edit: toggle a fallthrough/goto exit, swap arms, or swap operands.
fn mutate(r: &Region, rng: &mut Rng) -> Region {
    let pick = rng.below(8);
    match r {
        Region::Basic { block, exit } => {
            let e = Edge {
                src: *block,
                slot: 0,
            };
            Region::Basic {
                block: *block,
                exit: if pick < 3 {
                    match exit {
                        Exit::Fallthrough(_) => Exit::Goto(e),
                        Exit::Goto(_) => Exit::Fallthrough(e),
                    }
                } else {
                    *exit
                },
            }
        }
        Region::Return(b) => Region::Return(*b),
        Region::Conditional { block, t, f } => {
            let arm = |a: &Arm, rng: &mut Rng, slot: u8| -> Arm {
                let e = Edge { src: *block, slot };
                match a {
                    Arm::Nested(n) => Arm::Nested(Rc::new(mutate(n, rng))),
                    Arm::Transfer(Exit::Fallthrough(_)) if rng.below(8) < 2 => {
                        Arm::Transfer(Exit::Goto(e))
                    }
                    Arm::Transfer(Exit::Goto(_)) if rng.below(8) < 2 => {
                        Arm::Transfer(Exit::Fallthrough(e))
                    }
                    other => other.clone(),
                }
            };
            let (t2, f2) = (arm(t, rng, 0), arm(f, rng, 1));
            if pick < 1 {
                Region::Conditional {
                    block: *block,
                    t: f2,
                    f: t2,
                }
            } else {
                Region::Conditional {
                    block: *block,
                    t: t2,
                    f: f2,
                }
            }
        }
        Region::Sequence(a, b) => {
            let (a2, b2) = (Rc::new(mutate(a, rng)), Rc::new(mutate(b, rng)));
            if pick < 1 {
                Region::Sequence(b2, a2)
            } else {
                Region::Sequence(a2, b2)
            }
        }
    }
}

#[test]
fn t09_nesting_preserves_the_depth_order_of_same_key_candidates() {
    let mut rng = Rng(0xA076_1D64_78BD_642F);
    let mut pairs = 0;
    for n in 3..=5 {
        for _ in 0..30 {
            let cfg = random_cfg(&mut rng, n);
            let ctx = Ctx {
                cfg: &cfg,
                h_max: n as u32,
                scope: Scope::E,
            };
            for b in 0..n {
                let Term::Cond(st, _) = cfg.term(b) else {
                    continue;
                };
                let rest = cfg.all() & !(1 << b);
                // Any owned set that could be the true arm.
                let mut r = rest;
                while r != 0 {
                    if r & (1 << st) != 0 && cond_sets_ok(&ctx, b, r, 0) {
                        let mut list = Vec::new();
                        walk(&ctx, r, &mut |c| {
                            if c.entry == st {
                                list.push(c.clone());
                            }
                        });
                        for x in &list {
                            for y in &list {
                                if x.key() != y.key() {
                                    continue;
                                }
                                let (px, py) = (
                                    cond(&ctx, b, ArmIn::Nested(x), ArmIn::Goto),
                                    cond(&ctx, b, ArmIn::Nested(y), ArmIn::Goto),
                                );
                                if let (Some(px), Some(py)) = (px, py) {
                                    pairs += 1;
                                    assert_eq!(x.cost.d.cmp(&y.cost.d), px.cost.d.cmp(&py.cost.d));
                                    assert_eq!(x.cost.g.cmp(&y.cost.g), px.cost.g.cmp(&py.cost.g));
                                    assert_eq!(x.cost.a.cmp(&y.cost.a), px.cost.a.cmp(&py.cost.a));
                                }
                            }
                        }
                    }
                    r = (r - 1) & rest;
                }
            }
        }
    }
    assert!(pairs > 0, "no same-key pair was compared");
}

#[test]
fn t04_a_memo_keyed_on_the_owned_set_alone_is_wrong() {
    // Negative control: keep only the lexicographically cheapest candidate
    // per owned set, ignoring the key. It must disagree with the Oracle on at
    // least one graph, which is why the interface is part of the key.
    let mut rng = Rng(0x2545_F491_4F6C_DD1D);
    let mut disagreements = 0;
    let mut graphs = 0;
    for n in 3..=6 {
        for _ in 0..60 {
            let cfg = random_cfg(&mut rng, n);
            let ctx = Ctx {
                cfg: &cfg,
                h_max: n as u32,
                scope: Scope::E,
            };
            let or = oracle(&cfg, n as u32, Scope::E).unwrap();
            let want = or.best.map(|(c, _)| c.lex());
            let got = keyless_best(&cfg, &ctx);
            graphs += 1;
            if got != want {
                disagreements += 1;
                assert!(
                    got.is_none() || got > want,
                    "a keyless memo cannot beat the optimum"
                );
            }
        }
    }
    eprintln!("keyless memo disagrees with the Oracle on {disagreements}/{graphs} graphs");
    assert!(
        disagreements > 0,
        "the control found no graph where the key matters"
    );
}

/// The mutant: one candidate per owned set, the lexicographic minimum.
fn keyless_best(cfg: &Cfg, ctx: &Ctx) -> Option<(u32, u32, u32)> {
    use fission_midend_structuring::fcs::rules::{Cand, leaves, seq};
    let n = cfg.n();
    let all = cfg.all();
    let mut table: Vec<Option<Cand>> = vec![None; 1 << n];
    let keep = |slot: &mut Option<Cand>, c: Cand| {
        if slot.as_ref().map_or(true, |o| c.cost.lex() < o.cost.lex()) {
            *slot = Some(c);
        }
    };
    for r in 1..=all {
        let mut slot: Option<Cand> = None;
        if r.count_ones() == 1 {
            for c in leaves(ctx, r.trailing_zeros() as usize) {
                keep(&mut slot, c);
            }
        }
        for b in 0..n {
            if r & (1 << b) == 0 {
                continue;
            }
            let Term::Cond(st, sf) = cfg.term(b) else {
                continue;
            };
            let rest = r & !(1 << b);
            let mut rt = rest;
            loop {
                let rf = rest ^ rt;
                if cond_sets_ok(ctx, b, rt, rf) {
                    let tc = if rt == 0 {
                        None
                    } else {
                        table[rt as usize].clone()
                    };
                    let fc = if rf == 0 {
                        None
                    } else {
                        table[rf as usize].clone()
                    };
                    let ta: Vec<ArmIn> = match (&tc, rt) {
                        (_, 0) => vec![ArmIn::Fall, ArmIn::Goto],
                        (Some(c), _) if c.entry == st => vec![ArmIn::Nested(c)],
                        _ => vec![],
                    };
                    let fa: Vec<ArmIn> = match (&fc, rf) {
                        (_, 0) => vec![ArmIn::Fall, ArmIn::Goto],
                        (Some(c), _) if c.entry == sf => vec![ArmIn::Nested(c)],
                        _ => vec![],
                    };
                    for a in &ta {
                        for f in &fa {
                            if let Some(c) = cond(ctx, b, *a, *f) {
                                keep(&mut slot, c);
                            }
                        }
                    }
                }
                if rt == 0 {
                    break;
                }
                rt = (rt - 1) & rest;
            }
        }
        if r.count_ones() >= 2 {
            let mut r1 = (r - 1) & r;
            while r1 != 0 {
                let r2 = r ^ r1;
                if let (Some(a), Some(b)) = (&table[r1 as usize], &table[r2 as usize]) {
                    if let Some(c) = seq(ctx, a, b) {
                        keep(&mut slot, c);
                    }
                }
                r1 = (r1 - 1) & r;
            }
        }
        table[r as usize] = slot;
    }
    table[all as usize]
        .as_ref()
        .filter(|c| c.is_closed(cfg))
        .map(|c| c.cost.lex())
}

#[test]
fn scope_f_never_costs_more_than_scope_e() {
    // F admits every derivation E does (RFC §9.2 item 4: Oracle only). The
    // distribution of the gap on these synthetic graphs is reported, not claimed.
    let mut rng = Rng(0xE703_7ED1_A0B4_28DB);
    let (mut better, mut graphs) = (0, 0);
    for n in 3..=5 {
        for _ in 0..40 {
            let cfg = random_cfg(&mut rng, n);
            let e = oracle(&cfg, n as u32, Scope::E).unwrap().best.unwrap().0;
            let f = oracle(&cfg, n as u32, Scope::F).unwrap().best.unwrap().0;
            assert!(f.lex() <= e.lex(), "{cfg:?}: F {f:?} vs E {e:?}");
            graphs += 1;
            if f.lex() < e.lex() {
                better += 1;
            }
        }
    }
    eprintln!("F strictly better than E on {better}/{graphs} synthetic graphs");
    let _ = pareto([Cost::default()]);
}

#[test]
fn checker_rejects_a_program_that_starts_in_the_wrong_block() {
    // Found by the mutation campaign: every edge can be realized while the
    // text starts at a block other than the entry. `0 -> 1 -> 2(Ret)`, text `2; 0; 1`.
    let cfg = cfg_of(&[Term::Br(1), Term::Br(2), Term::Ret]);
    let t = tables(3);
    let leaf = |b: usize, goto: bool| {
        Rc::new(match cfg.term(b) {
            Term::Ret => Region::Return(b),
            _ => Region::Basic {
                block: b,
                exit: if goto {
                    Exit::Goto(Edge { src: b, slot: 0 })
                } else {
                    Exit::Fallthrough(Edge { src: b, slot: 0 })
                },
            },
        })
    };
    let cert = Region::Sequence(
        Rc::new(Region::Sequence(leaf(2, false), leaf(0, true))),
        leaf(1, true),
    );
    let stmts = materialize(&cfg, &cert, &t).unwrap();
    let e = check(&cfg, &t, &cert, &stmts).expect_err("wrong entry");
    assert_eq!(e.clause, Clause::Edge, "{e:?}");
}

/// Run time of the Oracle and the Exact chart at the limits Q5 proposes.
/// `cargo test -p fission-midend-structuring --test integration -- --ignored --nocapture q5`
#[test]
#[ignore]
fn q5_measure_oracle_and_exact_limits() {
    use std::time::Instant;
    let mut rng = Rng(0xC2B2_AE3D_27D4_EB4F);
    for n in [6usize, 7, 8, 10, 12] {
        if let Ok(only) = std::env::var("Q5_N") {
            if only != n.to_string() {
                continue;
            }
        }
        let cfg = random_cfg(&mut rng, n);
        if n <= 8 {
            let t0 = Instant::now();
            let or = oracle(&cfg, n as u32, Scope::E).unwrap();
            eprintln!(
                "n={n}: oracle {:?}, {} derivations, {} closed",
                t0.elapsed(),
                or.total,
                or.closed
            );
        }
        let t0 = Instant::now();
        let p = closed(exact(&cfg, false, None));
        eprintln!(
            "n={n}: exact {:?}, work {}, frontier {}",
            t0.elapsed(),
            p.work,
            p.frontier.len()
        );
    }
}
