//! The one-pass planner. Every plan here is materialized, accepted by the
//! checker and run against the graph; the shapes are stated as text.

use std::rc::Rc;
use std::slice::from_ref;

use fission_midend_structuring::fcs::cert::{Arm, Edge, Exit, Region};
use fission_midend_structuring::fcs::cfg::{Cfg, Decline, Term};
use fission_midend_structuring::fcs::chart::{self, Config, Outcome};
use fission_midend_structuring::fcs::check::check;
use fission_midend_structuring::fcs::emit::materialize;
use fission_midend_structuring::fcs::oracle::oracle;
use fission_midend_structuring::fcs::planner::{MAX_DEPTH, plan};
use fission_midend_structuring::fcs::rules::Scope;

use crate::fcs::{Rng, random_cfg_with};
use crate::fcs_large::on_a_small_stack;
use crate::fcs_run::{St, follows, shape, tables};

/// The plan and its statements, which are the graph's by the checker and by
/// `runs` runs.
fn planned(cfg: &Cfg, named: usize, runs: u64) -> (Rc<Region>, Vec<St>) {
    let region = plan(cfg, named).expect("planned");
    let tables = tables(cfg);
    let stmts = materialize(cfg, from_ref(&region), &tables).expect("materialized");
    let verdict = check(cfg, &tables, from_ref(&region), &stmts);
    // Not `assert_eq!`: a graph of 60,000 blocks is no message.
    if let Err(e) = verdict {
        panic!("{} blocks: {e:?}", cfg.n());
    }
    assert!(follows(cfg, &stmts, runs), "{} blocks", cfg.n());
    (region, stmts)
}

fn planned_shape(terms: Vec<Term>) -> String {
    let cfg = Cfg::new(terms).expect("admitted");
    shape(&planned(&cfg, cfg.n(), 64).1)
}

fn arms(r: &Region) -> Vec<&Arm> {
    match r {
        Region::Conditional { t, f, .. } => vec![t, f],
        Region::Switch { arms, .. } => arms.iter().collect(),
        Region::Loop { .. } => panic!("a loop in a graph without one"),
        Region::Basic { .. } | Region::Return(_) | Region::Sequence(_) => Vec::new(),
    }
}

/// How many lists stand around the innermost one.
fn deepest_list(r: &Region) -> usize {
    if let Region::Sequence(items) = r {
        return items.iter().map(|item| deepest_list(item)).max().unwrap();
    }
    let nested = arms(r).into_iter().filter_map(Arm::nested);
    nested.map(|r| 1 + deepest_list(r)).max().unwrap_or(0)
}

/// The edge of every `goto`.
fn gotos(r: &Region) -> Vec<Edge> {
    match r {
        Region::Sequence(items) => items.iter().flat_map(|item| gotos(item)).collect(),
        Region::Basic {
            exit: Exit::Goto(e),
            ..
        } => vec![*e],
        _ => {
            let of_arm = |arm: &Arm| match arm.nested() {
                Some(r) => gotos(r),
                None => arm.goto_edge().into_iter().collect(),
            };
            arms(r).into_iter().flat_map(of_arm).collect()
        }
    }
}

// ---- shapes ----------------------------------------------------------------

use Term::{Br, Cond, Ret};

#[test]
fn two_joins_need_one_jump() {
    let terms = vec![Cond(1, 2), Cond(3, 4), Br(4), Br(5), Br(5), Ret];
    let want = "0 if(1 if(3 goto 5) | 2) 4 L5: 5 return";
    assert_eq!(planned_shape(terms), want);
}

#[test]
fn an_early_return_is_a_guard() {
    let terms = vec![Cond(1, 2), Ret, Br(3), Ret];
    assert_eq!(planned_shape(terms), "0 if(1 return) 2 3 return");
}

#[test]
fn the_larger_of_two_ends_is_not_nested() {
    let terms = vec![Cond(1, 3), Br(2), Ret, Ret];
    assert_eq!(planned_shape(terms), "0 if!(3 return) 1 2 return");
    let mirrored = vec![Cond(3, 1), Br(2), Ret, Ret];
    assert_eq!(planned_shape(mirrored), "0 if(3 return) 1 2 return");
    let equal = vec![Cond(1, 2), Ret, Ret];
    assert_eq!(planned_shape(equal), "0 if!(2 return) 1 return");
}

#[test]
fn the_join_fallen_into_comes_first() {
    let terms = vec![Cond(1, 2), Cond(4, 3), Br(3), Ret, Ret];
    assert_eq!(planned_shape(terms).matches("goto").count(), 0);

    // Two joins that do not wait for each other. Three edges fall into 4 and two
    // into 5, which is first in reverse postorder.
    let terms = vec![
        Term::switch([1, 2, 3]),
        Cond(4, 5),
        Cond(4, 5),
        Br(4),
        Ret,
        Ret,
    ];
    let want = "0 switch(1 if!(goto 5) | 2 if!(goto 5) | 3) 4 return L5: 5 return";
    assert_eq!(planned_shape(terms), want);
}

/// Three edges fall into 5 and two into 4, but 4 leads to 5.
#[test]
fn a_join_waits_for_one_that_leads_to_it() {
    let terms = vec![
        Term::switch([1, 2, 3]),
        Cond(4, 5),
        Cond(4, 5),
        Br(5),
        Br(5),
        Ret,
    ];
    let want = "0 switch(1 if!(goto 5) | 2 if!(goto 5) | 3 goto 5) 4 L5: 5 return";
    assert_eq!(planned_shape(terms), want);
}

/// Behind 7, which returns, neither 5 nor 6 is fallen into. 6 is first in reverse
/// postorder, but goes on to 8, so it stands last.
#[test]
fn a_join_that_goes_on_stands_behind_one_that_returns() {
    let terms = vec![
        Cond(1, 8),
        Term::switch([2, 3, 4]),
        Term::switch([5, 6, 7]),
        Term::switch([5, 6, 7]),
        Br(7),
        Ret,
        Br(8),
        Ret,
        Ret,
    ];
    let inner = "switch(goto 5 | goto 6 | )";
    let want =
        format!("0 if(1 switch(2 {inner} | 3 {inner} | 4) 7 return L5: 5 return L6: 6) 8 return");
    assert_eq!(planned_shape(terms), want);
}

#[test]
fn arms_of_a_switch_that_meet() {
    let terms = vec![Term::switch([1, 2, 3]), Br(4), Br(4), Ret, Ret];
    let want = "0 switch(1 | 2 | 3 return) 4 return";
    assert_eq!(planned_shape(terms), want);
}

// ---- properties ------------------------------------------------------------

/// A loop-free graph of `n` blocks, one in three decisions a `switch`, and how
/// many of its blocks can have a label: the `return`s with one way in come last
/// and cannot. The other blocks after the first are numbered at random.
fn random_graph(rng: &mut Rng, n: usize) -> (Cfg, usize) {
    // How many ways out each block should have.
    let mut ways: Vec<usize> = Vec::new();
    let mut is_switch = Vec::new();
    for _ in 0..n {
        let kind = rng.below(20);
        is_switch.push(kind >= 16);
        ways.push(match kind {
            0..=2 => 0,
            3..=7 => 1,
            8..=15 => 2,
            _ => 2 + rng.below(4),
        });
    }
    // Every block is entered from one before it, half of them from near by.
    let mut to: Vec<Vec<usize>> = vec![Vec::new(); n];
    for b in 1..n {
        let from = if rng.below(2) == 0 { 0 } else { b.max(6) - 6 };
        let free: Vec<usize> = (from..b).filter(|&p| to[p].len() < ways[p]).collect();
        let p = match free.len() {
            0 => b - 1,
            k => free[rng.below(k)],
        };
        to[p].push(b);
    }
    for b in 0..n - 1 {
        for _ in to[b].len()..ways[b] {
            let later = n - 1 - b;
            let near = later.min(6);
            let reach = if rng.below(2) == 0 { later } else { near };
            let x = b + 1 + rng.below(reach);
            if !to[b].contains(&x) {
                to[b].push(x);
            }
        }
    }

    let mut into = vec![0; n];
    to.iter().flatten().for_each(|&x| into[x] += 1);
    let mut order: Vec<usize> = (1..n).collect();
    for i in (1..order.len()).rev() {
        order.swap(i, rng.below(i + 1));
    }
    let is_leaf = |b: &usize| to[*b].is_empty() && into[*b] == 1;
    let (leaves, blocks): (Vec<usize>, Vec<usize>) = order.into_iter().partition(is_leaf);
    let named = 1 + blocks.len();
    let mut number = vec![0; n];
    for (i, &b) in blocks.iter().chain(&leaves).enumerate() {
        number[b] = 1 + i;
    }
    let mut terms = vec![Ret; n];
    for b in 0..n {
        let mut targets: Vec<usize> = to[b].iter().map(|&x| number[x]).collect();
        if rng.below(2) == 0 {
            targets.reverse();
        }
        terms[number[b]] = match targets[..] {
            [] => Ret,
            [x] => Br(x),
            [x, y] if !is_switch[b] => Cond(x, y),
            _ => Term::switch(targets),
        };
    }
    (Cfg::new(terms).expect("admitted"), named)
}

#[test]
fn every_random_plan_is_accepted_and_runs_like_the_graph() {
    let mut rng = Rng(0x6A09_E667_F3BC_C908);
    let (mut conds, mut switches, mut jumps, mut unnamed) = (0, 0, 0, 0);
    for round in 0..2_000 {
        let (cfg, named) = random_graph(&mut rng, 2 + round % 199);
        let (region, _) = planned(&cfg, named, 16);
        let edges = gotos(&region);
        let to_unnamed = |e: &Edge| cfg.edge_target(*e).unwrap() >= named;
        assert!(!edges.iter().any(to_unnamed), "{cfg:?}");
        for b in 0..cfg.n() {
            conds += usize::from(matches!(cfg.term(b), Cond(..)));
            switches += usize::from(matches!(cfg.term(b), Term::Switch(_)));
        }
        jumps += edges.len();
        unnamed += cfg.n() - named;
    }
    eprintln!("{conds} ifs, {switches} switches, {jumps} gotos, {unnamed} without a label");
    assert!(switches * 4 > conds && conds > switches && unnamed > 0);
    // What the rules gave when this was written. A change of the rules moves it,
    // and has to say why.
    assert_eq!(jumps, 156_622);
}

/// `if`/`else` inside `if`/`else`, `LEVELS` times: block `i` chooses between the
/// next level and `x_i`, and both lead to `j_i`. With `leaf`, it is a `switch`
/// that has one more arm, a `return` numbered after all of these.
fn nested_diamonds(leaf: bool) -> (Cfg, usize) {
    const LEVELS: usize = 100;
    let (x, core, j) = (LEVELS, 2 * LEVELS, 2 * LEVELS + 1);
    let named = j + LEVELS;
    let deeper = |i: usize| if i + 1 == LEVELS { core } else { i + 1 };
    let decision = |i: usize| match leaf {
        true => Term::switch([deeper(i), x + i, named + i]),
        false => Cond(deeper(i), x + i),
    };
    let mut terms: Vec<Term> = (0..LEVELS).map(decision).collect();
    terms.extend((0..LEVELS).map(|i| Br(j + i)));
    terms.push(Br(j + LEVELS - 1));
    terms.push(Ret);
    terms.extend((1..LEVELS).map(|i| Br(j + i - 1)));
    if leaf {
        terms.extend((0..LEVELS).map(|_| Ret));
    }
    (Cfg::new(terms).expect("admitted"), named)
}

#[test]
fn deep_nesting_stops_at_the_limit() {
    let (cfg, named) = nested_diamonds(false);
    let (region, _) = planned(&cfg, named, 64);
    assert_eq!(deepest_list(&region), MAX_DEPTH);
    // Each level past the limit jumps to `x_i`, and over it to `j_i`.
    assert_eq!(gotos(&region).len(), 2 * (100 - MAX_DEPTH));
}

#[test]
fn a_node_without_a_label_is_never_jumped_to() {
    let (cfg, named) = nested_diamonds(true);
    let (region, _) = planned(&cfg, named, 64);
    let targets = gotos(&region).into_iter().map(|e| cfg.edge_target(e));
    let targets: Vec<usize> = targets.map(Option::unwrap).collect();
    assert!(!targets.is_empty());
    assert!(targets.iter().all(|&to| to < named), "{targets:?}");
    assert_eq!(deepest_list(&region), MAX_DEPTH + 1);
}

#[test]
fn a_long_function_does_not_exhaust_the_stack() {
    const LONG: usize = 30_000;
    on_a_small_stack(|| {
        // `if (bad) return;` in a row.
        let guard = |i: usize| [Cond(2 * i + 1, 2 * i + 2), Ret];
        let terms = (0..LONG).flat_map(guard).chain([Ret]);
        let cfg = Cfg::new(terms.collect()).expect("admitted");
        let (region, _) = planned(&cfg, cfg.n(), 4);
        assert_eq!((deepest_list(&region), gotos(&region).len()), (1, 0));
    });
    on_a_small_stack(|| {
        let terms = (1..LONG).map(Br).chain([Ret]);
        let cfg = Cfg::new(terms.collect()).expect("admitted");
        let (region, _) = planned(&cfg, cfg.n(), 4);
        assert_eq!((deepest_list(&region), gotos(&region).len()), (0, 0));
    });
}

#[test]
fn a_loop_is_declined() {
    let declined = |terms, entries| {
        let cfg = Cfg::whole(terms, entries).expect("admitted");
        assert_eq!(plan(&cfg, cfg.n()), Err(Decline::Cyclic));
        let searched = oracle(&cfg, cfg.n() as u32, Scope::E);
        assert_eq!(searched.err(), Some(Decline::Cyclic));
    };
    declined(vec![Br(1), Cond(1, 2), Ret], vec![0]);
    declined(vec![Cond(1, 2), Br(0), Ret], vec![0]);
    // No loop, but more than one entry.
    declined(vec![Ret, Ret], vec![0, 1]);
}

#[test]
#[cfg(debug_assertions)]
#[should_panic(expected = "a node without a label is a leaf with one way in")]
fn a_join_without_a_label_is_refused() {
    let cfg = Cfg::new(vec![Cond(1, 2), Br(3), Br(3), Ret]).expect("admitted");
    let _ = plan(&cfg, 3);
}

// ---- against the exhaustive search -----------------------------------------

/// The `goto`s of the best certificate and of the plan, which the checker accepts
/// and which runs like the graph.
fn exact_and_planned(cfg: &Cfg) -> (usize, usize) {
    let config = Config {
        exact_budget: None,
        ..Config::default()
    };
    let Outcome::Closed(best) = chart::plan(cfg, &config) else {
        panic!("the search did not finish: {cfg:?}");
    };
    let exact = best.cost.g as usize;
    assert_eq!(gotos(&best.cert).len(), exact, "{cfg:?}");
    let planned = gotos(&planned(cfg, cfg.n(), 16).0).len();
    assert!(exact <= planned, "{cfg:?}: the search is exhaustive");
    (exact, planned)
}

/// Every terminator of block `b` among `n` that leads to later blocks only.
fn forward_terms(b: usize, n: usize) -> Vec<Term> {
    let later = b + 1..n;
    let mut terms = vec![Ret];
    terms.extend(later.clone().map(Br));
    let pairs = later
        .clone()
        .flat_map(|x| later.clone().map(move |y| (x, y)));
    terms.extend(pairs.filter(|(x, y)| x != y).map(|(x, y)| Cond(x, y)));
    let sets = (0..1usize << later.len()).filter(|set| set.count_ones() >= 2);
    terms.extend(
        sets.map(|set| Term::switch(later.clone().filter(|x| set >> (x - b - 1) & 1 == 1))),
    );
    terms
}

/// Every graph of `n` blocks whose edges lead to later blocks.
fn forward_graphs(n: usize) -> Vec<Cfg> {
    let mut rows = vec![Vec::new()];
    for b in 0..n {
        let terms = forward_terms(b, n);
        let longer = |row: Vec<Term>| terms.iter().map(move |t| [&row[..], from_ref(t)].concat());
        rows = rows.into_iter().flat_map(longer).collect();
    }
    rows.into_iter()
        .filter_map(|row| Cfg::new(row).ok())
        .collect()
}

#[test]
fn no_goto_is_lost_on_any_graph_of_up_to_five_blocks() {
    let (mut graphs_by_size, mut gotos_by_size) = ([0; 5], [0; 5]);
    for n in 1..=5 {
        for cfg in forward_graphs(n) {
            let (exact, planned) = exact_and_planned(&cfg);
            assert_eq!(planned, exact, "{cfg:?}");
            graphs_by_size[n - 1] += 1;
            gotos_by_size[n - 1] += planned;
        }
    }
    assert_eq!(graphs_by_size, [1, 1, 7, 73, 1543]);
    assert_eq!(gotos_by_size, [0, 0, 0, 22, 1804]);
}

#[test]
fn random_graphs_of_six_and_seven_blocks_stay_close() {
    let mut rng = Rng(0xBB67_AE85_84CA_A73B);
    let (mut exact_total, mut planned_total) = (0, 0);
    for round in 0..800 {
        let cfg = random_cfg_with(&mut rng, 6 + round % 2, round % 4 < 2);
        let (exact, planned) = exact_and_planned(&cfg);
        exact_total += exact;
        planned_total += planned;
    }
    eprintln!("random graphs: {planned_total} gotos planned, {exact_total} at best");
    assert!(exact_total > 0);
    assert!(
        planned_total * 100 <= exact_total * 105,
        "{planned_total} / {exact_total}"
    );
}

/// One terminator as the fixture writes it: `S1,2,3`, `C1,2`, `B2` or `R`.
fn read_term(text: &str) -> Term {
    let (kind, targets) = text.split_at(1);
    let targets = targets.split(',').filter(|t| !t.is_empty());
    let targets: Vec<usize> = targets.map(|t| t.parse().expect("a block")).collect();
    match (kind, &targets[..]) {
        ("R", []) => Ret,
        ("B", [x]) => Br(*x),
        ("C", [t, f]) => Cond(*t, *f),
        ("S", _) => Term::switch(targets),
        _ => panic!("no terminator: {text}"),
    }
}

#[test]
fn real_graphs_of_up_to_seven_blocks_need_one_goto_more() {
    let graphs = include_str!("../../fixtures/fcs_real_graphs.txt");
    let (mut count, mut exact_total, mut planned_total) = (0, 0, 0);
    for line in graphs.lines().filter(|line| !line.starts_with('#')) {
        let cfg = Cfg::new(line.split(' ').map(read_term).collect()).expect("admitted");
        let (exact, planned) = exact_and_planned(&cfg);
        count += 1;
        exact_total += exact;
        planned_total += planned;
    }
    eprintln!("real graphs: {planned_total} gotos planned, {exact_total} at best");
    assert_eq!((count, exact_total, planned_total), (473, 135, 136));
}
