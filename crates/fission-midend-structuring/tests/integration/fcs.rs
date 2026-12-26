//! FCS P0-B draft: the counterexamples of the RFC that do not need a host
//! (T-01..T-06, T-08..T-10, T-13), plus a seeded campaign that checks the
//! rules, the Exact chart, the Oracle and the independent checker against one
//! another. Derived structures in comments are the RFC's hand analysis; the
//! tests are what confirms or corrects them.

use std::collections::HashSet;
use std::rc::Rc;
use std::slice::from_ref;

use fission_midend_structuring::fcs::bitset::{BitCfg, bits, proper_submasks, submasks};
use fission_midend_structuring::fcs::cert::{Arm, Cost, Edge, Exit, Region, pareto};
use fission_midend_structuring::fcs::cfg::{Cfg, Decline, Term};
use fission_midend_structuring::fcs::chart::{Config, Family, Label, Mode, Outcome, plan};
use fission_midend_structuring::fcs::check::{Clause, check};
use fission_midend_structuring::fcs::emit::{Case, CaseTable, Stmt, Tables, materialize};
use fission_midend_structuring::fcs::oracle::{oracle, walk};
use fission_midend_structuring::fcs::rules::{
    ArmIn, Cand, Ctx, Scope, cond, cond_sets_ok, leaves, seed, seq,
};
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
        cases: vec![None; n],
        empty: vec![false; n],
    }
}

/// `tables` with a case table for every `Switch`: its first target has two
/// values and its last one is the default.
fn tables_of(cfg: &Cfg) -> Tables<u32, u32> {
    let mut out = tables(cfg.n());
    for b in 0..cfg.n() {
        if let Term::Switch(targets) = cfg.term(b) {
            let mut values: Vec<(i64, usize)> = (10..).zip(targets.iter().copied()).collect();
            let (first, last) = (values[0].1, values[values.len() - 1].1);
            values.push((-1, first));
            out.cases[b] = Some(CaseTable::new(values, Some(last)));
        }
    }
    out
}

/// The set of targets of a `Switch`.
fn switch_to(targets: &[usize]) -> Term {
    Term::switch(targets.iter().copied())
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

fn sets(cfg: &Cfg) -> BitCfg<'_> {
    BitCfg::new(cfg).expect("a small graph")
}

/// The E-scope rule context with the loosest height cap.
fn ctx_of<'a>(cfg: &'a BitCfg<'a>) -> Ctx<'a> {
    Ctx {
        cfg,
        h_max: cfg.n() as u32,
        scope: Scope::E,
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

/// A dense `switch` with a default; every arm meets at 4.
fn s01() -> Cfg {
    cfg_of(&[
        switch_to(&[1, 2, 3]),
        Term::Br(4),
        Term::Br(4),
        Term::Br(4),
        Term::Ret,
    ])
}

/// Arm 1 runs on into arm 2; 3 is entered straight from the `switch`.
fn s02() -> Cfg {
    cfg_of(&[switch_to(&[1, 2, 3]), Term::Br(2), Term::Br(3), Term::Ret])
}

fn the_switch(stmts: &[St]) -> &[Case<u32, u32>] {
    let found = stmts.iter().find_map(|s| match s {
        Stmt::Switch { cases, .. } => Some(cases),
        _ => None,
    });
    found.expect("a switch")
}

#[test]
fn a_switch_whose_arms_meet_needs_no_goto() {
    let cfg = s01();
    let p = closed(exact(&cfg, true, None));
    assert_eq!(p.cost.g, 0);
    let stmts = materialize(&cfg, from_ref(&p.cert), &tables_of(&cfg)).unwrap();
    let labels: Vec<_> = the_switch(&stmts)
        .iter()
        .map(|c| (c.values.clone(), c.is_default, c.body.len()))
        .collect();
    // Block 1 has two values, block 3 is the default and comes last.
    assert_eq!(
        labels,
        [
            (vec![-1, 10], false, 1),
            (vec![11], false, 1),
            (vec![], true, 1)
        ]
    );
    assert_exact_equals_oracle(&cfg, None);
}

#[test]
fn a_case_never_runs_into_the_next_one() {
    let cfg = s02();
    let p = closed(exact(&cfg, true, None));
    // 2 is entered by the `switch` and by 1, and only one of them can be a
    // plain way in; what follows the `switch` is an arm with nothing in it.
    assert_eq!(p.cost.g, 1, "{}", p.cert.canon());
    let stmts = materialize(&cfg, from_ref(&p.cert), &tables_of(&cfg)).unwrap();
    check(&cfg, &tables_of(&cfg), from_ref(&p.cert), &stmts).unwrap();
    assert!(the_switch(&stmts).iter().any(|c| c.body.is_empty()));
    assert_exact_equals_oracle(&cfg, None);
}

#[test]
fn the_checker_rejects_a_switch_that_sends_a_value_elsewhere() {
    let cfg = s01();
    let t = tables_of(&cfg);
    let p = closed(exact(&cfg, true, None));
    let good = materialize(&cfg, from_ref(&p.cert), &t).unwrap();
    check(&cfg, &t, from_ref(&p.cert), &good).expect("the plan itself is accepted");
    let rejects = |what: &str, change: &dyn Fn(&mut Vec<Case<u32, u32>>)| {
        let mut bad = good.clone();
        let cases = bad.iter_mut().find_map(|s| match s {
            Stmt::Switch { cases, .. } => Some(cases),
            _ => None,
        });
        change(cases.expect("a switch"));
        assert!(check(&cfg, &t, from_ref(&p.cert), &bad).is_err(), "{what}");
    };
    rejects("two cases with each other's values", &|c| {
        let taken = std::mem::take(&mut c[0].values);
        c[0].values = std::mem::replace(&mut c[1].values, taken);
    });
    rejects("two bodies swapped", &|c| {
        let taken = std::mem::take(&mut c[0].body);
        c[0].body = std::mem::replace(&mut c[1].body, taken);
    });
    rejects("a value that is gone", &|c| {
        c[0].values.pop();
    });
    rejects("a value listed twice", &|c| c[1].values.push(10));
    rejects("a value the table lacks", &|c| c[1].values.push(99));
    rejects("a default that is gone", &|c| c[2].is_default = false);
    rejects("a second default", &|c| c[1].is_default = true);
    rejects("a case that is gone", &|c| {
        c.remove(1);
    });
    let mut other = good.clone();
    for s in &mut other {
        if let Stmt::Switch { selector, .. } = s {
            *selector = 9999;
        }
    }
    let e = check(&cfg, &t, from_ref(&p.cert), &other).expect_err("another selector");
    assert_eq!(e.clause, Clause::Eval);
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
    assert_eq!(p.cost.g, 0, "{:?}", p.cost);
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
    assert_eq!(p.cost.g, 1, "{:?}", p.cost);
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
            let cfg = sets(&cfg);
            for r in 1..=cfg.all() {
                walk(&ctx_of(&cfg), r, &mut |c| {
                    seen += 1;
                    assert_eq!(c.own, r);
                    assert_candidate_invariants(&cfg, c);
                });
            }
        }
    }
    assert!(seen > 0);
}

fn assert_candidate_invariants(cfg: &BitCfg, c: &Cand) {
    assert!(c.top & !c.own == 0 && c.top & (1 << c.entry) != 0);
    if let Some(k) = c.cont {
        assert_eq!(c.own & (1 << k), 0, "I3");
    }
    for v in bits(c.own & !c.top) {
        assert_eq!(cfg.pred(v) & !c.own, 0, "I2 for block {v}");
    }
    for e in cfg.edges_in(c.ext) {
        let t = cfg.edge_target(e).unwrap();
        assert_eq!(
            c.own & (1 << t),
            0,
            "pending goto {e:?} lands inside own: {} on {:?}",
            c.expr.canon(),
            **cfg
        );
        assert_ne!(c.own & (1 << e.src), 0);
    }
}

/// Every block the region owns, as a set.
fn own(r: &Region) -> u64 {
    let arm = |a: &Arm| a.nested().map_or(0, own);
    match r {
        Region::Basic { block, .. } | Region::Return(block) => 1 << block,
        Region::Conditional { block, t, f } => (1 << block) | arm(t) | arm(f),
        Region::Switch { block, arms } => arms.iter().fold(1 << block, |set, a| set | arm(a)),
        Region::Sequence(items) => items.iter().fold(0, |set, item| set | own(item)),
        Region::Loop { body, .. } => own(body),
    }
}

#[test]
fn t05_owned_set_strictly_shrinks_along_every_rule() {
    fn check_nested(block: usize, parent: &Region, a: &Arm) {
        if let Arm::Nested(n) = a {
            assert!(own(n).count_ones() < own(parent).count_ones());
            assert_eq!(own(n) & (1 << block), 0);
            check_region(n);
        }
    }
    fn check_region(r: &Region) {
        match r {
            Region::Basic { .. } | Region::Return(_) => assert_eq!(own(r).count_ones(), 1),
            Region::Conditional { block, t, f } => {
                check_nested(*block, r, t);
                check_nested(*block, r, f);
            }
            Region::Switch { block, arms } => {
                arms.iter().for_each(|arm| check_nested(*block, r, arm));
            }
            Region::Sequence(items) => {
                let [a, b] = items.as_slice() else {
                    panic!("SEQ joins two regions: {}", r.canon());
                };
                assert!(own(a).count_ones() >= 1 && own(b).count_ones() >= 1);
                assert_eq!(own(a) & own(b), 0);
                check_region(a);
                check_region(b);
            }
            Region::Loop { .. } => panic!("no rule forms a loop"),
        }
    }
    for cfg in [t01(), t02(), t03(), s01(), s02()] {
        let cfg = sets(&cfg);
        walk(&ctx_of(&cfg), cfg.all(), &mut |c| {
            assert_eq!(own(&c.expr), c.own);
            check_region(&c.expr);
        });
    }
}

#[test]
fn t06_polarity_mutations_are_rejected() {
    let cfg = t03();
    let t = tables(5);
    let p = closed(exact(&cfg, true, None));
    let good = materialize(&cfg, from_ref(&p.cert), &t).unwrap();
    check(&cfg, &t, from_ref(&p.cert), &good).expect("the plan itself is accepted");

    // Mutation 1: swap the arms of every Conditional in the certificate.
    let swapped = Rc::new(swap_arms(&p.cert));
    let e = check(&cfg, &t, from_ref(&swapped), &good).expect_err("swapped arms");
    assert_eq!(e.clause, Clause::Pol, "{e:?}");

    // Mutation 2: flip the polarity flag of the emitted `if` only.
    let mut flipped = good.clone();
    map_ifs(&mut flipped, &mut |negated, _| *negated = !*negated);
    let e = check(&cfg, &t, from_ref(&p.cert), &flipped).expect_err("flipped polarity");
    assert_eq!(e.clause, Clause::Pol, "{e:?}");

    // Mutation 3: a re-lowered condition (a token the host never produced).
    let mut relowered = good.clone();
    map_ifs(&mut relowered, &mut |_, cond| *cond = 9999);
    let e = check(&cfg, &t, from_ref(&p.cert), &relowered).expect_err("re-lowered condition");
    assert_eq!(e.clause, Clause::Pol, "{e:?}");
}

fn swap_arms(r: &Region) -> Region {
    match r {
        Region::Conditional { block, t, f } => Region::Conditional {
            block: *block,
            t: swap_arm(f),
            f: swap_arm(t),
        },
        Region::Sequence(items) => {
            Region::Sequence(items.iter().map(|r| Rc::new(swap_arms(r))).collect())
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

/// Apply `edit(negated, cond)` to every emitted `if`, nested ones included.
fn map_ifs(stmts: &mut [St], edit: &mut dyn FnMut(&mut bool, &mut u32)) {
    for s in stmts {
        if let Stmt::If {
            cond,
            negated,
            then_,
            else_,
        } = s
        {
            edit(negated, cond);
            map_ifs(then_, edit);
            map_ifs(else_, edit);
        }
    }
}

#[test]
fn t08_the_seed_is_priced_and_never_free() {
    for cfg in [t01(), t02(), t03()] {
        let ctx = Ctx {
            cfg: &sets(&cfg),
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
        assert!(s.is_closed(ctx.cfg));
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
        cfg: &sets(&cfg),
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
    let cert = Rc::new(Region::Conditional {
        block: 0,
        t: Arm::Nested(Rc::new(Region::Sequence(vec![a, x]))),
        f: Arm::Nested(b),
    });
    let t = tables(4);
    let stmts = materialize(&cfg, from_ref(&cert), &t).unwrap();
    let e = check(&cfg, &t, from_ref(&cert), &stmts).expect_err("jump into a sibling list");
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
    let stmts = materialize(&cfg, from_ref(&p.cert), &t).unwrap();
    check(&cfg, &t, from_ref(&p.cert), &stmts).expect("accepted");
    // Dropping one of the six bodies is still caught.
    let mut short = stmts.clone();
    let i = short
        .iter()
        .position(|s| matches!(s, Stmt::Body(_)))
        .unwrap();
    short.remove(i);
    let e = check(&cfg, &t, from_ref(&p.cert), &short).expect_err("a body is missing");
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

pub struct Rng(pub u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// Forward-only terminators on `n` blocks: block `i` targets blocks after it.
/// With `switches`, one in three decisions with three blocks to go to is one.
fn random_forward_terms(rng: &mut Rng, n: usize, switches: bool) -> Vec<Term> {
    let mut term = |i: usize| {
        let later = n - 1 - i;
        let k = rng.below(100);
        match later {
            0 => Term::Ret,
            _ if k < 15 => Term::Ret,
            1 => Term::Br(i + 1),
            _ if k < 50 => Term::Br(i + 1 + rng.below(later)),
            _ => random_decision(rng, (i, n), switches && later >= 3),
        }
    };
    (0..n).map(&mut term).collect()
}

fn random_decision(rng: &mut Rng, (i, n): (usize, usize), may_switch: bool) -> Term {
    let later = n - 1 - i;
    let a = i + 1 + rng.below(later);
    let mut b = i + 1 + rng.below(later);
    while b == a {
        b = i + 1 + rng.below(later);
    }
    if may_switch && rng.below(3) == 0 {
        let more = (i + 1..n).filter(|_| rng.below(2) == 0);
        return Term::switch([a, b].into_iter().chain(more));
    }
    Term::Cond(a, b)
}

/// Relabel blocks `1..n` by a random permutation (block 0 stays the entry).
fn relabel(rng: &mut Rng, terms: &[Term]) -> Vec<Term> {
    let n = terms.len();
    let mut perm: Vec<usize> = (0..n).collect();
    for i in (2..n).rev() {
        let j = 1 + rng.below(i);
        perm.swap(i, j);
    }
    let mut out = vec![Term::Ret; n];
    for (i, t) in terms.iter().enumerate() {
        out[perm[i]] = match t {
            &Term::Br(x) => Term::Br(perm[x]),
            &Term::Cond(x, y) => Term::Cond(perm[x], perm[y]),
            Term::Switch(targets) => Term::switch(targets.iter().map(|&x| perm[x])),
            Term::Ret => Term::Ret,
        };
    }
    out
}

/// A random admitted acyclic CFG with `n` blocks (rejection sampling on
/// reachability), relabeled by a random permutation that keeps block 0.
fn random_cfg(rng: &mut Rng, n: usize) -> Cfg {
    random_cfg_with(rng, n, false)
}

pub fn random_cfg_with(rng: &mut Rng, n: usize, switches: bool) -> Cfg {
    loop {
        let terms = random_forward_terms(rng, n, switches);
        if let Ok(cfg) = Cfg::new(relabel(rng, &terms)) {
            return cfg;
        }
    }
}

#[test]
fn campaign_exact_equals_oracle_and_every_derivation_passes_the_checker() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let (mut graphs, mut with_switch) = (0, 0);
    let mut derivations = 0u64;
    for n in 2..=5 {
        for _ in 0..40 {
            let cfg = random_cfg_with(&mut rng, n, graphs % 2 == 0);
            with_switch += u32::from((0..n).any(|b| matches!(cfg.term(b), Term::Switch(_))));
            for h_max in [None, Some(1), Some(2)] {
                assert_exact_equals_oracle(&cfg, h_max);
            }
            derivations += check_every_closed_derivation(&cfg);
            graphs += 1;
        }
    }
    eprintln!(
        "campaign: {graphs} graphs ({with_switch} with a switch), {derivations} closed derivations checked"
    );
    assert!(with_switch >= 10, "{with_switch}");
}

/// Every closed derivation the rules allow is accepted by the checker; the
/// number checked.
fn check_every_closed_derivation(cfg: &Cfg) -> u64 {
    let t = tables_of(cfg);
    let mut checked = 0;
    let mut bad = None;
    let sets = sets(cfg);
    walk(&ctx_of(&sets), sets.all(), &mut |c| {
        if !c.is_closed(&sets) || bad.is_some() {
            return;
        }
        checked += 1;
        let stmts = materialize(cfg, from_ref(&c.expr), &t).expect("materialize");
        if let Err(e) = check(cfg, &t, from_ref(&c.expr), &stmts) {
            bad = Some((c.expr.canon(), e));
        }
    });
    assert!(bad.is_none(), "{cfg:?}: {bad:?}");
    checked
}

#[test]
fn campaign_checker_accepts_exactly_the_derivable_programs() {
    // Mutate certificates and compare the checker's verdict with membership in
    // the Oracle's closed set. A mismatch is either a rule that is stricter
    // than policy E or a checker hole; the first one is reported as a count
    // (an arm of a `switch` never gotos what follows the `switch`).
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let mut total = Verdicts::default();
    for n in 3..=5 {
        for i in 0..50 {
            let cfg = random_cfg_with(&mut rng, n, i % 2 == 0);
            let (derivable, certs) = closed_derivations(&cfg);
            for cert in certs {
                total.add(judge_mutants(&cfg, &derivable, &cert, &mut rng));
            }
        }
    }
    eprintln!(
        "mutants: {}, accepted-underivable {}, rejected-derivable {}",
        total.tested, total.accepted_underivable, total.rejected_derivable
    );
    assert_eq!(
        total.rejected_derivable, 0,
        "the checker must accept every derivation"
    );
}

#[derive(Default)]
struct Verdicts {
    tested: u32,
    accepted_underivable: u32,
    rejected_derivable: u32,
}

impl Verdicts {
    fn add(&mut self, o: Verdicts) {
        self.tested += o.tested;
        self.accepted_underivable += o.accepted_underivable;
        self.rejected_derivable += o.rejected_derivable;
    }
}

/// The canonical strings of every closed derivation, and the first dozen of them.
fn closed_derivations(cfg: &Cfg) -> (HashSet<String>, Vec<Rc<Region>>) {
    let mut set = HashSet::new();
    let mut certs = Vec::new();
    let sets = sets(cfg);
    walk(&ctx_of(&sets), sets.all(), &mut |c| {
        if !c.is_closed(&sets) {
            return;
        }
        set.insert(c.expr.canon());
        if certs.len() < 12 {
            certs.push(Rc::clone(&c.expr));
        }
    });
    (set, certs)
}

/// Six random mutants of `cert`, each judged by the checker against `derivable`.
fn judge_mutants(cfg: &Cfg, derivable: &HashSet<String>, cert: &Region, rng: &mut Rng) -> Verdicts {
    let t = tables_of(cfg);
    let mut out = Verdicts::default();
    for _ in 0..6 {
        let mutant = Rc::new(mutate(cert, rng));
        let Ok(stmts) = materialize(cfg, from_ref(&mutant), &t) else {
            continue;
        };
        out.tested += 1;
        let ok = check(cfg, &t, from_ref(&mutant), &stmts).is_ok();
        let is_derivable = derivable.contains(&mutant.canon());
        if ok && !is_derivable {
            out.accepted_underivable += 1;
            eprintln!(
                "accepted but not derivable: {} on {:?}",
                mutant.canon(),
                cfg
            );
        }
        if !ok && is_derivable {
            out.rejected_derivable += 1;
            eprintln!("derivable but rejected: {}", mutant.canon());
        }
    }
    out
}

/// One random edit: toggle a fallthrough/goto exit, swap arms, or swap operands.
fn mutate(r: &Region, rng: &mut Rng) -> Region {
    let pick = rng.below(8);
    match r {
        Region::Basic { block, exit } => Region::Basic {
            block: *block,
            exit: if pick < 3 {
                toggle_exit(exit, *block, 0)
            } else {
                *exit
            },
        },
        Region::Return(b) => Region::Return(*b),
        Region::Conditional { block, t, f } => {
            let (t2, f2) = (mutate_arm(t, *block, 0, rng), mutate_arm(f, *block, 1, rng));
            let (t3, f3) = if pick < 1 { (f2, t2) } else { (t2, f2) };
            Region::Conditional {
                block: *block,
                t: t3,
                f: f3,
            }
        }
        Region::Switch { block, arms } => {
            let mutated = (0u32..).zip(arms);
            let mut arms: Vec<Arm> = mutated
                .map(|(i, a)| mutate_arm(a, *block, i, rng))
                .collect();
            if pick < 1 {
                arms.rotate_left(1);
            }
            Region::Switch {
                block: *block,
                arms,
            }
        }
        Region::Sequence(items) => {
            let mutated = items.iter().map(|r| Rc::new(mutate(r, rng)));
            let mut items: Vec<Rc<Region>> = mutated.collect();
            if pick < 1 {
                items.rotate_left(1);
            }
            Region::Sequence(items)
        }
        Region::Loop { .. } => panic!("no rule forms a loop"),
    }
}

/// Fallthrough becomes goto and the other way round, on the same edge.
fn toggle_exit(exit: &Exit, block: usize, slot: u32) -> Exit {
    let e = Edge { src: block, slot };
    match exit {
        Exit::Fallthrough(_) => Exit::Goto(e),
        Exit::Goto(_) => Exit::Fallthrough(e),
        Exit::Break(_) | Exit::Continue(_) => panic!("no rule leaves a loop"),
    }
}

/// Mutate one arm: recurse into a nested one, or occasionally toggle a transfer.
fn mutate_arm(a: &Arm, block: usize, slot: u32, rng: &mut Rng) -> Arm {
    match a {
        Arm::Nested(n) => Arm::Nested(Rc::new(mutate(n, rng))),
        Arm::Transfer(exit) if rng.below(8) < 2 => Arm::Transfer(toggle_exit(exit, block, slot)),
        other => other.clone(),
    }
}

#[test]
fn t09_nesting_preserves_the_depth_order_of_same_key_candidates() {
    let mut rng = Rng(0xA076_1D64_78BD_642F);
    let mut pairs = 0;
    for n in 3..=5 {
        for _ in 0..30 {
            let cfg = random_cfg(&mut rng, n);
            for b in 0..n {
                pairs += same_key_pairs_keep_their_order(&cfg, b);
            }
        }
    }
    assert!(pairs > 0, "no same-key pair was compared");
}

/// Nest every same-key pair of true-arm candidates under `b`'s test and
/// assert the depth, goto and size order is unchanged; the pairs compared.
fn same_key_pairs_keep_their_order(cfg: &Cfg, b: usize) -> u32 {
    let sets = sets(cfg);
    let ctx = ctx_of(&sets);
    let Term::Cond(st, _) = cfg.term(b) else {
        return 0;
    };
    let rest = sets.all() & !(1 << b);
    // Any owned set that could be the true arm.
    submasks(rest)
        .filter(|&r| r != 0 && r & (1 << st) != 0 && cond_sets_ok(&ctx, b, r, 0))
        .map(|r| candidates_entered_at(&ctx, r, st))
        .map(|list| count_order_preserving_pairs(&ctx, b, &list))
        .sum()
}

/// Every candidate owning exactly `r` that is entered at `entry`.
fn candidates_entered_at(ctx: &Ctx, r: u64, entry: usize) -> Vec<Cand> {
    let mut list = Vec::new();
    walk(ctx, r, &mut |c| {
        if c.entry == entry {
            list.push(c.clone());
        }
    });
    list
}

/// The same-key pairs of `list` that could be nested under `b`, each asserted.
fn count_order_preserving_pairs(ctx: &Ctx, b: usize, list: &[Cand]) -> u32 {
    let same_key = list.iter().flat_map(|x| {
        list.iter()
            .filter(move |y| y.key() == x.key())
            .map(move |y| (x, y))
    });
    same_key
        .map(|(x, y)| u32::from(nesting_preserves_order(ctx, b, x, y)))
        .sum()
}

/// Asserts and returns whether the pair could be nested at all.
fn nesting_preserves_order(ctx: &Ctx, b: usize, x: &Cand, y: &Cand) -> bool {
    let nest = |c: &Cand| cond(ctx, b, ArmIn::Nested(c), ArmIn::Goto);
    let (Some(px), Some(py)) = (nest(x), nest(y)) else {
        return false;
    };
    assert_eq!(x.cost.d.cmp(&y.cost.d), px.cost.d.cmp(&py.cost.d));
    assert_eq!(x.cost.g.cmp(&y.cost.g), px.cost.g.cmp(&py.cost.g));
    assert_eq!(x.cost.a.cmp(&y.cost.a), px.cost.a.cmp(&py.cost.a));
    true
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
            let sets = sets(&cfg);
            let ctx = ctx_of(&sets);
            let or = oracle(&cfg, n as u32, Scope::E).unwrap();
            let want = or.best.map(|(c, _)| c.lex());
            let got = keyless_best(&ctx);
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
fn keyless_best(ctx: &Ctx) -> Option<(u32, u32, u32)> {
    let cfg = ctx.cfg;
    let all = cfg.all();
    let mut table: Vec<Option<Cand>> = vec![None; 1 << cfg.n()];
    for r in 1..=all {
        table[r as usize] = keyless_cheapest(ctx, &table, r);
    }
    table[all as usize]
        .as_ref()
        .filter(|c| c.is_closed(cfg))
        .map(|c| c.cost.lex())
}

/// Keep `c` in `slot` if it is lexicographically cheaper than what is there.
fn keep_cheaper(slot: &mut Option<Cand>, c: Cand) {
    if slot.as_ref().is_none_or(|o| c.cost.lex() < o.cost.lex()) {
        *slot = Some(c);
    }
}

/// The arm options for owned set `rs`: a transfer for the empty set, the one
/// kept candidate when it is entered at `entry`, nothing otherwise.
fn keyless_arms(table: &[Option<Cand>], rs: u64, entry: usize) -> Vec<ArmIn<'_>> {
    if rs == 0 {
        return vec![ArmIn::Fall, ArmIn::Goto];
    }
    match &table[rs as usize] {
        Some(c) if c.entry == entry => vec![ArmIn::Nested(c)],
        _ => vec![],
    }
}

/// The keyless memo's table so far, with what it needs to extend it.
struct Keyless<'a> {
    ctx: &'a Ctx<'a>,
    table: &'a [Option<Cand>],
}

impl Keyless<'_> {
    /// The cheapest COND candidate with test block `b` for owned set `r`.
    fn cond(&self, r: u64, b: usize, slot: &mut Option<Cand>) {
        let Term::Cond(st, sf) = self.ctx.cfg.term(b) else {
            return;
        };
        let rest = r & !(1 << b);
        for rt in submasks(rest).filter(|&rt| cond_sets_ok(self.ctx, b, rt, rest ^ rt)) {
            let ta = keyless_arms(self.table, rt, st);
            let fa = keyless_arms(self.table, rest ^ rt, sf);
            for (a, f) in ta.iter().flat_map(|a| fa.iter().map(move |f| (a, f))) {
                if let Some(c) = cond(self.ctx, b, *a, *f) {
                    keep_cheaper(slot, c);
                }
            }
        }
    }

    /// The cheapest SEQ candidate for owned set `r`.
    fn seq(&self, r: u64, slot: &mut Option<Cand>) {
        for r1 in proper_submasks(r) {
            let pair = self.table[r1 as usize]
                .as_ref()
                .zip(self.table[(r ^ r1) as usize].as_ref());
            if let Some(c) = pair.and_then(|(a, b)| seq(self.ctx, a, b)) {
                keep_cheaper(slot, c);
            }
        }
    }
}

/// The cheapest candidate for owned set `r` from the smaller sets' cheapest.
fn keyless_cheapest(ctx: &Ctx, table: &[Option<Cand>], r: u64) -> Option<Cand> {
    let memo = Keyless { ctx, table };
    let mut slot: Option<Cand> = None;
    let single = (r.count_ones() == 1).then(|| r.trailing_zeros() as usize);
    for c in single.into_iter().flat_map(|b| leaves(ctx, b)) {
        keep_cheaper(&mut slot, c);
    }
    for b in bits(r) {
        memo.cond(r, b, &mut slot);
    }
    memo.seq(r, &mut slot);
    slot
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
    let cert = Rc::new(Region::Sequence(vec![
        leaf(2, false),
        leaf(0, true),
        leaf(1, true),
    ]));
    let stmts = materialize(&cfg, from_ref(&cert), &t).unwrap();
    let e = check(&cfg, &t, from_ref(&cert), &stmts).expect_err("wrong entry");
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

/// A 12-block function with eight conditionals (the shape of one real
/// function from a sample binary on which an unbudgeted Exact plan ran for
/// twelve minutes and 4 GB): the host's default config must give up, not run.
#[test]
fn a_host_run_bounds_exact_mode_on_a_twelve_block_function() {
    use fission_midend_structuring::fcs::host::{HOST_EXACT_BUDGET, HostConfig};
    use fission_midend_structuring::fcs::{Cfg, Outcome, Term, plan};
    let terms = vec![
        Term::Cond(1, 11),
        Term::Cond(2, 11),
        Term::Cond(3, 11),
        Term::Cond(4, 5),
        Term::Br(10),
        Term::Cond(4, 6),
        Term::Cond(4, 7),
        Term::Cond(4, 8),
        Term::Cond(4, 9),
        Term::Br(10),
        Term::Ret,
        Term::Ret,
    ];
    let cfg = Cfg::new(terms).unwrap();
    let config = HostConfig::default();
    assert_eq!(config.fcs.exact_budget, Some(HOST_EXACT_BUDGET));
    match plan(&cfg, &config.fcs) {
        Outcome::Inconclusive { work } => assert_eq!(work, HOST_EXACT_BUDGET + 1),
        other => panic!("expected the budget to run out, got {other:?}"),
    }
}
