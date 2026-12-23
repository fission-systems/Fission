//! FCS on graphs with cycles: the region tree, `break`, `continue` and `goto`,
//! and the checker's rule for each (ADR 0036, P3).
//!
//! The judge here is a run, not the checker: an interpreter of the emitted
//! statements that knows C's `while`, `switch`, `break`, `continue` and `goto`
//! takes the same decisions as a walk over the original graph, and both must
//! visit the same blocks in the same order.

use std::rc::Rc;

use fission_midend_structuring::fcs::assemble::structure;
use fission_midend_structuring::fcs::cert::{After, Arm, Edge, Exit, Region};
use fission_midend_structuring::fcs::cfg::{Cfg, Term, Way, bits};
use fission_midend_structuring::fcs::chart::{Config, Family, Mode, Outcome, Plan, plan};
use fission_midend_structuring::fcs::check::{Clause, check};
use fission_midend_structuring::fcs::emit::{CaseTable, Stmt, Tables, materialize};
use fission_midend_structuring::fcs::oracle::oracle;
use fission_midend_structuring::fcs::partition::{Node, Part, partition};
use fission_midend_structuring::fcs::rules::Scope;

type St = Stmt<usize, usize>;

fn whole(terms: &[Term]) -> Cfg {
    Cfg::whole(terms.to_vec()).expect("admitted")
}

fn switch_to(targets: &[usize]) -> Term {
    Term::Switch(targets.iter().fold(0, |set, b| set | 1 << b))
}

/// Block `b` has body `b` and terminator `b`. A `switch` goes to its `i`-th
/// target for the value `i`, to the last one by default.
fn tables(cfg: &Cfg) -> Tables<usize, usize> {
    let cases = |b| match cfg.term(b) {
        Term::Switch(set) => {
            let values: Vec<(i64, usize)> = (0..).zip(bits(set)).collect();
            let default = values.last().map(|&(_, to)| to);
            Some(CaseTable::new(values, default))
        }
        _ => None,
    };
    Tables {
        bodies: (0..cfg.n()).collect(),
        terms: (0..cfg.n()).map(Some).collect(),
        cases: (0..cfg.n()).map(cases).collect(),
    }
}

fn config() -> Config {
    Config {
        exact_budget: Some(20_000),
        ..Config::default()
    }
}

fn planned(cfg: &Cfg) -> Plan {
    match structure(cfg, &config()) {
        Outcome::Closed(plan) => plan,
        other => panic!("expected a plan, got {other:?} for {cfg:?}"),
    }
}

fn emitted(cfg: &Cfg) -> Vec<St> {
    accepted(cfg, &planned(cfg))
}

/// The statements for a plan, which the checker accepts.
fn accepted(cfg: &Cfg, plan: &Plan) -> Vec<St> {
    let tables = tables(cfg);
    let stmts = materialize(cfg, &plan.cert, &tables).expect("materialized");
    if let Err(e) = check(cfg, &tables, &plan.cert, &stmts) {
        panic!("{e:?}\n{}\n{cfg:?}", plan.cert.canon());
    }
    stmts
}

// ---- running both sides ---------------------------------------------------

/// Which way a decision goes: any function of the block and of how often it
/// was asked before, the same one on both sides.
#[derive(Clone)]
struct Choices {
    seed: u64,
    asked: Vec<u64>,
}

impl Choices {
    fn new(seed: u64, n: usize) -> Choices {
        Choices {
            seed,
            asked: vec![0; n],
        }
    }

    fn choose(&mut self, b: usize, ways: usize) -> usize {
        self.asked[b] += 1;
        let mut x = self.seed ^ (b as u64 * 0x9E37_79B9) ^ (self.asked[b] << 40);
        x = (x ^ (x >> 31)).wrapping_mul(0x94D0_49BB_1331_11EB);
        x = (x ^ (x >> 29)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        ((x ^ (x >> 32)) % ways as u64) as usize
    }
}

const STEPS: usize = 60;

fn walked(cfg: &Cfg, mut choices: Choices) -> Vec<usize> {
    let mut trace = vec![0];
    let mut b = 0;
    while trace.len() < STEPS {
        let ways = cfg.term(b).targets();
        b = match ways.len() {
            0 => break,
            1 => ways[0],
            n => ways[choices.choose(b, n)],
        };
        trace.push(b);
    }
    trace
}

/// How a statement list was left.
#[derive(Debug, PartialEq)]
enum Left {
    End,
    Break,
    Continue,
    Goto(usize),
    /// By `return`, or the run is long enough.
    Over,
}

struct Machine<'a> {
    cfg: &'a Cfg,
    choices: Choices,
    trace: Vec<usize>,
}

impl Machine<'_> {
    /// Run a list from its start, following a `goto` to a label in it.
    fn list(&mut self, list: &[St]) -> Left {
        let mut at = 0;
        while let Some(stmt) = list.get(at) {
            at += 1;
            match self.stmt(stmt) {
                Left::End => {}
                Left::Goto(l) => match list.iter().position(|s| *s == Stmt::Label(l)) {
                    Some(label) => at = label,
                    None => return Left::Goto(l),
                },
                left => return left,
            }
        }
        Left::End
    }

    fn stmt(&mut self, stmt: &St) -> Left {
        match stmt {
            Stmt::Label(_) => Left::End,
            Stmt::Body(b) => {
                if self.trace.len() == STEPS {
                    return Left::Over;
                }
                self.trace.push(*b);
                Left::End
            }
            Stmt::Goto(l) => Left::Goto(*l),
            Stmt::Break => Left::Break,
            Stmt::Continue => Left::Continue,
            Stmt::Return(_) => Left::Over,
            Stmt::If {
                cond,
                negated,
                then_,
                else_,
            } => match (self.choices.choose(*cond, 2) == 0) != *negated {
                true => self.list(then_),
                false => self.list(else_),
            },
            Stmt::Switch { selector, cases } => {
                let ways = self.cfg.term(*selector).targets().len();
                let value = self.choices.choose(*selector, ways) as i64;
                let listed = cases.iter().find(|c| c.values.contains(&value));
                let case = listed.or_else(|| cases.iter().find(|c| c.is_default));
                // As C has it: a `break` in here ends the `switch`.
                match case.map_or(Left::End, |case| self.list(&case.body)) {
                    Left::Break => Left::End,
                    left => left,
                }
            }
            Stmt::Loop(body) => loop {
                match self.list(body) {
                    Left::End | Left::Continue if self.trace.len() < STEPS => {}
                    Left::End | Left::Continue => return Left::Over,
                    Left::Break => return Left::End,
                    left => return left,
                }
            },
        }
    }
}

fn ran(cfg: &Cfg, stmts: &[St], choices: Choices) -> Vec<usize> {
    let mut machine = Machine {
        cfg,
        choices,
        trace: Vec::new(),
    };
    let left = machine.list(stmts);
    assert_eq!(left, Left::Over, "a run ends in a return: {stmts:?}");
    machine.trace
}

/// Whether every tried run of `stmts` is the graph's.
fn follows(cfg: &Cfg, stmts: &[St], runs: u64) -> bool {
    (0..runs).all(|seed| {
        let choices = Choices::new(seed * 0x1234_5677, cfg.n());
        ran(cfg, stmts, choices.clone()) == walked(cfg, choices)
    })
}

// ---- reading the output ---------------------------------------------------

/// The statements as one line, for a test to state a shape.
fn shape(stmts: &[St]) -> String {
    let one = |s: &St| match s {
        Stmt::Label(b) => format!("L{b}:"),
        Stmt::Body(b) => format!("{b}"),
        Stmt::Goto(b) => format!("goto {b}"),
        Stmt::Break => "break".into(),
        Stmt::Continue => "continue".into(),
        Stmt::Return(_) => "return".into(),
        Stmt::If {
            negated,
            then_,
            else_,
            ..
        } => {
            let not = if *negated { "!" } else { "" };
            match else_.is_empty() {
                true => format!("if{not}({})", shape(then_)),
                false => format!("if{not}({} | {})", shape(then_), shape(else_)),
            }
        }
        Stmt::Switch { cases, .. } => {
            let arms: Vec<String> = cases.iter().map(|c| shape(&c.body)).collect();
            format!("switch({})", arms.join(" | "))
        }
        Stmt::Loop(body) => format!("loop({})", shape(body)),
    };
    stmts.iter().map(one).collect::<Vec<_>>().join(" ")
}

fn assert_shape(terms: &[Term], want: &str) {
    let cfg = whole(terms);
    let stmts = emitted(&cfg);
    assert_eq!(shape(&stmts), want);
    assert!(follows(&cfg, &stmts, 64), "{want}");
}

#[test]
fn a_loop_tested_at_the_top() {
    assert_shape(
        &[
            Term::Br(1),
            Term::Cond(2, 3), // top
            Term::Br(1),
            Term::Ret,
        ],
        "0 loop(1 if!(break) 2) 3 return",
    );
}

#[test]
fn a_loop_tested_at_the_bottom() {
    assert_shape(
        &[Term::Br(1), Term::Br(2), Term::Cond(1, 3), Term::Ret],
        "0 loop(1 2 if!(break)) 3 return",
    );
}

#[test]
fn a_block_that_repeats_itself_and_starts_the_function() {
    assert_shape(
        &[Term::Cond(0, 1), Term::Ret],
        "loop(0 if!(break)) 1 return",
    );
}

#[test]
fn a_loop_without_a_way_out() {
    assert_shape(&[Term::Br(1), Term::Br(2), Term::Br(1)], "0 loop(1 2)");
}

/// Two tests lead to the same block behind the loop: two `break`s.
#[test]
fn a_loop_left_from_two_places() {
    assert_shape(
        &[
            Term::Br(1),
            Term::Cond(2, 4),
            Term::Cond(4, 3),
            Term::Br(1),
            Term::Ret,
        ],
        "0 loop(1 if!(break) 2 if(break) 3) 4 return",
    );
}

/// `if (bad) return -1;` stays where it happens, and what follows the loop
/// stays behind it.
#[test]
fn a_return_inside_a_loop_stays_there() {
    assert_shape(
        &[
            Term::Br(1),
            Term::Cond(2, 5),
            Term::Cond(3, 4),
            Term::Ret, // bad
            Term::Br(1),
            Term::Br(6),
            Term::Ret,
        ],
        "0 loop(1 if!(break) 2 if(3 return) 4) 5 6 return",
    );
}

/// Work done on the way out of a loop belongs to the `break`.
#[test]
fn work_on_the_way_out_stands_before_the_break() {
    assert_shape(
        &[
            Term::Br(1),
            Term::Cond(2, 5),
            Term::Cond(3, 4),
            Term::Br(5), // found
            Term::Br(1),
            Term::Ret,
        ],
        "0 loop(1 if!(break) 2 if(3 break) 4) 5 return",
    );
}

/// The inner loop's `break` goes on with the outer round.
#[test]
fn a_break_leaves_the_inner_loop_only() {
    assert_shape(
        &[
            Term::Br(1),
            Term::Cond(2, 5), // outer
            Term::Cond(3, 4), // inner
            Term::Br(2),
            Term::Br(1),
            Term::Ret,
        ],
        "0 loop(1 if!(break) loop(2 if!(break) 3) 4) 5 return",
    );
}

/// The inner loop's `break` can lead to one place only.
#[test]
fn leaving_the_inner_loop_for_two_places_takes_a_goto() {
    assert_shape(
        &[
            Term::Br(1),
            Term::Cond(2, 5),
            Term::Cond(3, 1),
            Term::Cond(2, 4), // back to 2, or out of both
            Term::Br(5),
            Term::Ret,
        ],
        "0 L1: loop(1 if!(break) loop(2 if!(goto 1) 3 if!(break)) 4 break) 5 return",
    );
}

/// In a `switch` a `break` would leave the `switch`.
#[test]
fn a_loop_is_left_by_goto_from_inside_a_switch() {
    let cfg = whole(&[
        Term::Br(1),
        switch_to(&[2, 3, 4]),
        Term::Br(1),
        Term::Br(5), // out
        Term::Br(1),
        Term::Ret,
    ]);
    let stmts = emitted(&cfg);
    assert_eq!(
        shape(&stmts),
        "0 loop(1 switch(2 | goto 3 | 4)) L3: 3 5 return"
    );
    assert!(follows(&cfg, &stmts, 64));
}

/// A cycle entered at two blocks has no top. It stays a jump back, and no block
/// is copied.
#[test]
fn a_cycle_entered_twice_is_jumped_around() {
    assert_shape(
        &[Term::Cond(1, 2), Term::Br(2), Term::Cond(1, 3), Term::Ret],
        "0 if!(goto 2) L1: 1 L2: 2 if(goto 1) 3 return",
    );
}

// ---- random graphs --------------------------------------------------------

struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

/// Any graph with every block reachable: jumps go anywhere, mostly forward.
fn random_graph(rng: &mut Rng, n: usize) -> Cfg {
    let target = |rng: &mut Rng, b: usize| match rng.below(3) {
        0 => rng.below(n),
        _ => (b + 1 + rng.below(3)).min(n - 1),
    };
    loop {
        let terms = (0..n).map(|b| {
            let (x, y) = (target(rng, b), target(rng, b));
            match rng.below(12) {
                _ if b == n - 1 => Term::Ret,
                0 => Term::Ret,
                1..=4 => Term::Br(x),
                5 => switch_to(&[x, y, target(rng, b)]),
                _ => Term::Cond(x, y),
            }
        });
        if let Ok(cfg) = Cfg::whole(terms.collect()) {
            return cfg;
        }
    }
}

/// How many loops the tree has, and how many edges are cut.
fn count(part: &Part) -> (usize, usize) {
    let edges = part.cfg.all_edges().iter();
    let cut = edges.filter(|e| {
        let is_node = matches!(part.nodes[e.src], Node::Block(_));
        is_node && part.cfg.way(**e) == Way::Jump
    });
    let inner = part.nodes.iter().filter_map(|node| match node {
        Node::Loop { body, .. } => Some(count(body)),
        Node::Block(_) => None,
    });
    inner.fold((0, cut.count()), |(l, c), (loops, cuts)| {
        (l + 1 + loops, c + cuts)
    })
}

#[test]
fn every_run_of_a_random_graph_is_the_graphs() {
    let mut rng = Rng(0x5DEE_CE66_D1CE_4E5B);
    let (mut loops, mut cuts, mut done) = (0, 0, 0);
    let config = Config {
        exact_budget: Some(5_000),
        ..Config::default()
    };
    for round in 0..1_500 {
        let cfg = random_graph(&mut rng, 2 + round % 8);
        let tree = partition(&cfg, 12).expect("a region tree");
        let (l, c) = count(&tree);
        loops += usize::from(l > 0);
        cuts += usize::from(c > 0);
        let Outcome::Closed(plan) = structure(&cfg, &config) else {
            continue;
        };
        done += 1;
        let stmts = accepted(&cfg, &plan);
        assert!(follows(&cfg, &stmts, 24), "{} for {cfg:?}", shape(&stmts));
    }
    assert!(done > 1_000, "planned {done}");
    assert!(loops > 600 && cuts > 100, "loops {loops}, cut {cuts}");
}

/// Every block is in one region, and entered regions have one way in.
#[test]
fn a_loop_is_entered_at_its_first_block_only() {
    fn blocks(part: &Part) -> u64 {
        let of = |node: &Node| match node {
            Node::Block(b) => 1 << b,
            Node::Loop { body, .. } => blocks(body),
        };
        let mut all = 0;
        for node in &part.nodes {
            assert_eq!(all & of(node), 0, "a block in two nodes");
            all |= of(node);
        }
        all
    }
    fn check(cfg: &Cfg, part: &Part) {
        for node in &part.nodes {
            let Node::Loop { body, .. } = node else {
                continue;
            };
            let held = blocks(body);
            for b in bits(held).filter(|&b| b != node.entry()) {
                assert_eq!(cfg.pred(b) & !held, 0, "block {b} of {cfg:?}");
            }
            check(cfg, body);
        }
    }
    let mut rng = Rng(0x0123_4567_89AB_CDEF);
    for round in 0..3_000 {
        let cfg = random_graph(&mut rng, 2 + round % 24);
        let tree = partition(&cfg, 12).expect("a region tree");
        assert_eq!(blocks(&tree), cfg.all());
        check(&cfg, &tree);
    }
}

/// The chart finds what enumerating every derivation finds, in each region.
#[test]
fn the_chart_is_exact_in_every_region() {
    fn compare(part: &Part, seen: &mut usize) {
        for node in &part.nodes {
            if let Node::Loop { body, .. } = node {
                compare(body, seen);
            }
        }
        if part.nodes.len() > 5 {
            return;
        }
        let cfg = &part.cfg;
        let all = oracle(cfg, cfg.n() as u32, Scope::E).expect("oracle");
        for s3 in [false, true] {
            let config = Config {
                s3,
                ..Config::default()
            };
            let Outcome::Closed(found) = plan(cfg, &config) else {
                panic!("no plan for {cfg:?}");
            };
            let (best, _) = all.best.as_ref().expect("a derivation");
            assert_eq!(found.cost, *best, "s3 {s3}: {cfg:?}");
        }
        *seen += 1;
    }
    let mut rng = Rng(0xFEED_F00D_0BAD_CAFE);
    let mut seen = 0;
    for round in 0..500 {
        let cfg = random_graph(&mut rng, 2 + round % 6);
        compare(&partition(&cfg, 12).expect("a region tree"), &mut seen);
    }
    assert!(seen > 500, "{seen}");
}

/// The other modes go through the same assembly and the same checker.
#[test]
fn a_restricted_plan_is_also_the_graphs() {
    let mut rng = Rng(0xC0FF_EE00_1234_5678);
    for round in 0..500 {
        let cfg = random_graph(&mut rng, 2 + round % 9);
        let config = Config {
            mode: Mode::Restricted(Family::Intervals(cfg.rpo())),
            ..Config::default()
        };
        let Outcome::Closed(plan) = structure(&cfg, &config) else {
            panic!("the seed is always there");
        };
        assert!(follows(&cfg, &accepted(&cfg, &plan), 16));
    }
}

#[test]
fn all_regions_draw_on_one_budget() {
    // Two loops, one after the other.
    let cfg = whole(&[Term::Cond(0, 1), Term::Cond(1, 2), Term::Ret]);
    let work = planned(&cfg).work;
    let with = |budget| {
        let config = Config {
            exact_budget: Some(budget),
            ..Config::default()
        };
        structure(&cfg, &config)
    };
    assert!(matches!(with(work), Outcome::Closed(_)));
    assert!(matches!(with(work - 1), Outcome::Inconclusive { .. }));
}

// ---- the checker says no --------------------------------------------------

/// `0 loop(1 if!(break) loop(2 if!(break) 3) 4) 5 return`
fn nested_loops() -> Cfg {
    whole(&[
        Term::Br(1),
        Term::Cond(2, 5),
        Term::Cond(3, 4),
        Term::Br(2),
        Term::Br(1),
        Term::Ret,
    ])
}

fn rejected(cfg: &Cfg, cert: &Region) -> Clause {
    let tables = tables(cfg);
    let stmts = materialize(cfg, cert, &tables).expect("materialized");
    check(cfg, &tables, cert, &stmts)
        .expect_err("a wrong program")
        .clause
}

/// Every loop of a certificate rewritten by `edit`.
fn with_loops(r: &Region, edit: &dyn Fn(&Rc<Region>, After) -> Region) -> Region {
    let nested = |r: &Rc<Region>| Rc::new(with_loops(r, edit));
    match r {
        Region::Loop { body, after } => edit(&nested(body), *after),
        Region::Sequence(a, b) => Region::Sequence(nested(a), nested(b)),
        other => other.clone(),
    }
}

/// Every jump of a certificate rewritten by `edit`.
fn with_exits(r: &Region, edit: &dyn Fn(Exit) -> Exit) -> Region {
    let nested = |r: &Rc<Region>| Rc::new(with_exits(r, edit));
    let arm = |a: &Arm| match a {
        Arm::Nested(r) => Arm::Nested(nested(r)),
        Arm::Transfer(exit) => Arm::Transfer(edit(*exit)),
    };
    match r {
        Region::Basic { block, exit } => Region::Basic {
            block: *block,
            exit: edit(*exit),
        },
        Region::Return(b) => Region::Return(*b),
        Region::Conditional { block, t, f } => Region::Conditional {
            block: *block,
            t: arm(t),
            f: arm(f),
        },
        Region::Switch { block, arms } => Region::Switch {
            block: *block,
            arms: arms.iter().map(arm).collect(),
        },
        Region::Sequence(a, b) => Region::Sequence(nested(a), nested(b)),
        Region::Loop { body, after } => Region::Loop {
            body: nested(body),
            after: *after,
        },
    }
}

#[test]
fn a_loop_that_is_not_repeated_is_rejected() {
    let cfg = nested_loops();
    let once = with_loops(&planned(&cfg).cert, &|body, _| body.as_ref().clone());
    assert_ne!(rejected(&cfg, &once), Clause::Own);
}

#[test]
fn a_break_for_a_continue_is_rejected() {
    let cfg = nested_loops();
    let swapped = with_exits(&planned(&cfg).cert, &|exit| match exit {
        Exit::Break(e) => Exit::Continue(e),
        Exit::Continue(e) => Exit::Break(e),
        other => other,
    });
    assert_eq!(rejected(&cfg, &swapped), Clause::Edge);
}

#[test]
fn a_wrong_way_on_behind_a_loop_is_rejected() {
    let cfg = nested_loops();
    let wrong = with_loops(&planned(&cfg).cert, &|body, _| Region::Loop {
        body: Rc::clone(body),
        after: After::Goto(5),
    });
    assert!(matches!(rejected(&cfg, &wrong), Clause::Edge | Clause::Pol));
}

/// The certificate says `break`, but in a `switch` that would not leave the
/// loop.
#[test]
fn a_break_inside_a_switch_is_rejected() {
    let cfg = whole(&[
        Term::Br(1),
        switch_to(&[2, 3]),
        Term::Br(1),
        Term::Br(4),
        Term::Ret,
    ]);
    let out = Edge { src: 1, slot: 1 };
    let cert = with_exits(&planned(&cfg).cert, &|exit| match exit {
        Exit::Goto(e) if e == out => Exit::Break(e),
        other => other,
    });
    assert_ne!(cert, *planned(&cfg).cert, "the plan has that goto");
    assert_eq!(rejected(&cfg, &cert), Clause::Edge);
}

/// Statements that are not the certificate's: a `break` lost, and a loop that
/// lost its last block.
#[test]
fn an_emitter_that_drops_a_statement_is_rejected() {
    fn drop_break(list: &mut Vec<St>) -> bool {
        list.iter_mut().any(|s| match s {
            Stmt::Loop(body) => drop_break(body),
            Stmt::If { then_, .. } if then_.as_slice() == [Stmt::Break] => {
                then_.clear();
                true
            }
            _ => false,
        })
    }
    let cfg = nested_loops();
    let (plan, tables) = (planned(&cfg), tables(&cfg));
    let good = materialize(&cfg, &plan.cert, &tables).unwrap();

    let mut without_break = good.clone();
    assert!(drop_break(&mut without_break));
    assert!(check(&cfg, &tables, &plan.cert, &without_break).is_err());

    let mut shorter = good.clone();
    let last = shorter.iter_mut().find_map(|s| match s {
        Stmt::Loop(body) => body.pop(),
        _ => None,
    });
    assert_eq!(last, Some(Stmt::Body(4)));
    let e = check(&cfg, &tables, &plan.cert, &shorter).expect_err("a block is gone");
    assert_eq!(e.clause, Clause::Own);
}

/// Certificates with random jumps changed: whatever the checker accepts runs
/// like the graph, and it refuses most of them.
#[test]
fn what_the_checker_accepts_runs_like_the_graph() {
    let mut rng = Rng(0xDEAD_10CC_ABCD_EF01);
    let (mut accepted, mut refused) = (0, 0);
    for round in 0..2_000 {
        let cfg = random_graph(&mut rng, 3 + round % 6);
        let Outcome::Closed(plan) = structure(&cfg, &config()) else {
            continue;
        };
        let (at, kind) = (rng.below(cfg.n()), rng.below(4));
        let changed = with_exits(&plan.cert, &|exit| {
            let (Exit::Fallthrough(e) | Exit::Goto(e) | Exit::Break(e) | Exit::Continue(e)) = exit;
            match (e.src == at, kind) {
                (false, _) => exit,
                (_, 0) => Exit::Fallthrough(e),
                (_, 1) => Exit::Goto(e),
                (_, 2) => Exit::Break(e),
                _ => Exit::Continue(e),
            }
        });
        if changed == *plan.cert {
            continue;
        }
        let tables = tables(&cfg);
        let Ok(stmts) = materialize(&cfg, &changed, &tables) else {
            continue;
        };
        match check(&cfg, &tables, &changed, &stmts) {
            Ok(()) => {
                accepted += 1;
                assert!(follows(&cfg, &stmts, 32), "{} {cfg:?}", shape(&stmts));
            }
            Err(_) => refused += 1,
        }
    }
    assert!(accepted > 100 && refused > 250, "{accepted} / {refused}");
}
