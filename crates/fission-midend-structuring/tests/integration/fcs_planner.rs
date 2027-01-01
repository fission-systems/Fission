//! The one-pass planner, on graphs with and without cycles. Every plan here is
//! materialized, accepted by the checker and run against the graph; the shapes
//! are stated as text.

use std::rc::Rc;
use std::slice::from_ref;

use fission_midend_structuring::fcs::cert::{After, Arm, Edge, Exit, LoopForm, Region};
use fission_midend_structuring::fcs::cfg::{Cfg, Decline, Term};
use fission_midend_structuring::fcs::chart::{self, Config, Outcome};
use fission_midend_structuring::fcs::check::{Clause, check};
use fission_midend_structuring::fcs::emit::{Stmt, materialize};
use fission_midend_structuring::fcs::oracle::oracle;
use fission_midend_structuring::fcs::planner::{MAX_DEPTH, Nodes, plan, plan_entries, plan_within};
use fission_midend_structuring::fcs::rules::Scope;

use crate::fcs::{Rng, random_cfg_with};
use crate::fcs_large::on_a_small_stack;
use crate::fcs_loops::random_graph as random_graph_with_cycles;
use crate::fcs_run::{St, follows, shape, tables_with_empty, tables_with_leave};

/// The plan and its statements, which are the graph's by the checker and by
/// `runs` runs.
fn planned(cfg: &Cfg, named: usize, runs: u64) -> (Rc<Region>, Vec<St>) {
    planned_with(cfg, named, &[], runs)
}

/// The same where the blocks in `empty` print nothing.
fn planned_with(cfg: &Cfg, named: usize, empty: &[usize], runs: u64) -> (Rc<Region>, Vec<St>) {
    accepted(cfg, named, empty, runs, plan)
}

/// What `plan` makes of the graph, accepted by the checker and run.
fn accepted(
    cfg: &Cfg,
    named: usize,
    empty: &[usize],
    runs: u64,
    plan: impl Fn(&Cfg, Nodes<'_>) -> Result<Rc<Region>, Decline>,
) -> (Rc<Region>, Vec<St>) {
    let tables = tables_with_empty(cfg, empty);
    let nodes = Nodes {
        named,
        empty: &tables.empty,
        can_leave: &tables.can_leave,
    };
    let region = plan(cfg, nodes).expect("planned");
    let stmts = materialize(cfg, from_ref(&region), &tables).expect("materialized");
    let verdict = check(cfg, &tables, from_ref(&region), &stmts);
    // Not `assert_eq!`: a graph of 60,000 blocks is no message.
    if let Err(e) = verdict {
        match cfg.n() {
            0..=20 => panic!("{e:?} in {} for {cfg:?}", shape(&stmts)),
            n => panic!("{n} blocks: {e:?}"),
        }
    }
    assert!(follows(cfg, &stmts, runs), "{} blocks", cfg.n());
    (region, stmts)
}

fn planned_shape(terms: Vec<Term>) -> String {
    let cfg = Cfg::new(terms).expect("admitted");
    shape(&planned(&cfg, cfg.n(), 64).1)
}

/// The regions that stand in `r` itself.
fn parts(r: &Region) -> Vec<&Region> {
    match r {
        Region::Conditional { t, f, .. } => [t, f].into_iter().filter_map(Arm::nested).collect(),
        Region::Switch { arms, .. } => arms.iter().filter_map(Arm::nested).collect(),
        Region::Sequence(items) => items.iter().map(Rc::as_ref).collect(),
        Region::Loop { body, .. } => vec![body],
        Region::Basic { .. } | Region::Return(_) => Vec::new(),
    }
}

/// How many lists stand around the innermost one.
fn deepest_list(r: &Region) -> usize {
    let deeper = usize::from(!matches!(r, Region::Sequence(_)));
    let parts = parts(r).into_iter();
    parts.map(|r| deeper + deepest_list(r)).max().unwrap_or(0)
}

/// The block that every `goto` leads to.
fn gotos(cfg: &Cfg, r: &Region) -> Vec<usize> {
    let exits: Vec<&Exit> = match r {
        Region::Loop {
            after: After::Goto(to),
            ..
        } => {
            let inside = parts(r).into_iter().flat_map(|r| gotos(cfg, r));
            return inside.chain([*to]).collect();
        }
        Region::Basic { exit, .. } => vec![exit],
        Region::Conditional { t, f, .. } => [t, f].into_iter().filter_map(transfer).collect(),
        Region::Switch { arms, .. } => arms.iter().filter_map(transfer).collect(),
        Region::Loop { .. } | Region::Return(_) | Region::Sequence(_) => Vec::new(),
    };
    let own = exits.into_iter().filter_map(|exit| match exit {
        Exit::Goto(e) => cfg.edge_target(*e),
        _ => None,
    });
    let inside = parts(r).into_iter().flat_map(|r| gotos(cfg, r));
    own.chain(inside).collect()
}

fn transfer(arm: &Arm) -> Option<&Exit> {
    match arm {
        Arm::Transfer(exit) => Some(exit),
        Arm::Nested(_) => None,
    }
}

/// The form of every loop.
fn forms(r: &Region) -> Vec<LoopForm> {
    let own = match r {
        Region::Loop { form, .. } => Some(*form),
        _ => None,
    };
    let inside = parts(r).into_iter().flat_map(forms);
    own.into_iter().chain(inside).collect()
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

/// The graph of `terms`, in which the blocks in `empty` print nothing, is planned
/// as `want`.
fn assert_looped(terms: impl Into<Vec<Term>>, empty: &[usize], want: &str) {
    let cfg = Cfg::whole(terms.into(), vec![0]).expect("admitted");
    let (_, stmts) = planned_with(&cfg, cfg.n(), empty, 64);
    assert_eq!(shape(&stmts), want);
}

#[test]
fn a_test_at_the_top() {
    let terms = [Br(1), Cond(2, 3), Br(1), Ret];
    let want = "0 loop(1 if!(break) 2) 3 return";
    assert_looped(terms, &[], want);
}

#[test]
fn a_test_at_the_top_alone() {
    let terms = [Br(1), Cond(2, 3), Br(1), Ret];
    let want = "0 while 1(2) 3 return";
    assert_looped(terms, &[1], want);
}

#[test]
fn a_test_at_the_bottom() {
    let terms = [Br(1), Br(2), Cond(1, 3), Ret];
    let want = "0 do(1 2) while 2 3 return";
    assert_looped(terms, &[], want);
}

#[test]
fn a_loop_without_a_way_out() {
    let terms = [Br(1), Br(2), Br(1)];
    let want = "0 loop(1 2)";
    assert_looped(terms, &[], want);
}

#[test]
fn two_breaks() {
    let terms = [Br(1), Cond(2, 4), Cond(4, 3), Br(1), Ret];
    let want = "0 loop(1 if!(break) 2 if(break) 3) 4 return";
    assert_looped(terms, &[], want);
}

#[test]
fn an_error_exit_stays_inside() {
    let terms = [Br(1), Cond(2, 5), Cond(3, 4), Ret, Br(1), Br(6), Ret];
    let want = "0 loop(1 if!(break) 2 if(3 return) 4) 5 6 return";
    assert_looped(terms, &[], want);
}

#[test]
fn an_error_exit_at_the_end() {
    let terms = [Br(1), Cond(2, 4), Cond(1, 3), Ret, Ret];
    let want = "0 loop(1 if!(break) 2 if!(3 return)) 4 return";
    assert_looped(terms, &[], want);
}

#[test]
fn work_before_a_break() {
    let terms = [Br(1), Cond(2, 5), Cond(3, 4), Br(5), Br(1), Ret];
    let want = "0 loop(1 if!(break) 2 if(3 break) 4) 5 return";
    assert_looped(terms, &[], want);
}

/// As a `do`, the `continue` would ask the test, which the graph does not.
#[test]
fn a_continue_keeps_the_last_test_inside() {
    let terms = [Br(1), Cond(2, 3), Cond(1, 3), Cond(1, 4), Ret];
    let want = "0 loop(1 if(2 if(continue)) 3 if!(break)) 4 return";
    assert_looped(terms, &[], want);
}

#[test]
fn a_loop_in_a_loop() {
    let terms = [Br(1), Cond(2, 5), Cond(3, 4), Br(2), Br(1), Ret];
    let want = "0 loop(1 if!(break) loop(2 if!(break) 3) 4) 5 return";
    assert_looped(terms, &[], want);
}

#[test]
fn an_inner_loop_left_two_ways() {
    let terms = [Br(1), Cond(2, 5), Cond(3, 1), Cond(2, 4), Br(5), Ret];
    let want = "0 L1: loop(1 if!(break) do(2 if!(goto 1) 3) while 3 4 break) 5 return";
    assert_looped(terms, &[], want);
}

#[test]
fn an_arm_may_hold_a_loop() {
    let terms = [Cond(1, 3), Cond(2, 3), Br(1), Ret];
    let want = "0 if(loop(1 if!(break) 2)) 3 return";
    assert_looped(terms, &[], want);
}

#[test]
fn a_loop_in_an_arm_that_leads_elsewhere() {
    let terms = [Term::switch([1, 2]), Cond(3, 2), Br(4), Cond(3, 4), Ret];
    let want = "0 switch(1 if(do(3) while 3 goto 4) | ) 2 L4: 4 return";
    assert_looped(terms, &[], want);
}

/// A `break` in there would leave the `switch`, so nothing moves out.
#[test]
fn a_case_that_leaves_the_loop() {
    let terms = [Br(1), Term::switch([2, 3, 4]), Br(1), Br(5), Br(1), Ret];
    let want = "0 loop(1 switch(2 | 3 5 return | 4))";
    assert_looped(terms, &[], want);
}

/// A `break` at the end of an arm goes on to what follows the `if`, so the other
/// arm is nested as well.
#[test]
fn an_arm_that_is_left_by_a_break() {
    let terms = [Cond(1, 3), Cond(2, 4), Br(1), Br(4), Ret];
    let want = "0 if(loop(1 if!(break) 2) | 3) 4 return";
    assert_looped(terms, &[], want);
}

/// As in `a_join_that_goes_on_stands_behind_one_that_returns`, but it is a loop
/// that goes on, by its `break`.
#[test]
fn a_loop_that_goes_on_stands_behind_a_join_that_returns() {
    let terms = [
        Cond(1, 8),
        Term::switch([2, 3, 4]),
        Term::switch([5, 6, 7]),
        Term::switch([5, 6, 7]),
        Br(7),
        Ret,
        Cond(9, 8),
        Ret,
        Ret,
        Br(6),
    ];
    let inner = "switch(goto 5 | goto 6 | )";
    let want = format!(
        "0 if(1 switch(2 {inner} | 3 {inner} | 4) 7 return L5: 5 return \
         L6: loop(6 if!(break) 9)) 8 return"
    );
    assert_looped(terms, &[], &want);
}

/// Block 4 follows the loop and leads to 5 and 6, so all three stand behind it.
/// 5 is first in reverse postorder, but goes on to 8, so it stands last.
#[test]
fn the_joins_of_a_loop_have_the_order_of_any_joins() {
    let terms = [
        Term::switch([1, 8, 9]),
        Cond(2, 4),
        Cond(3, 5),
        Cond(1, 6),
        Term::switch([5, 6, 7, 8, 9, 10]),
        Br(8),
        Ret,
        Cond(8, 9),
        Ret,
        Ret,
        Cond(8, 9),
    ];
    let either = "if(goto 8 | goto 9)";
    let follow = format!("4 switch(goto 5 |  | 7 {either} | goto 8 | goto 9 | 10 {either})");
    let looped = "loop(1 if!(break) 2 if!(goto 5) 3 if!(goto 6))";
    let want = format!(
        "0 switch({looped} {follow} L6: 6 return L5: 5 |  | goto 9) \
         L8: 8 return L9: 9 return"
    );
    assert_looped(terms, &[], &want);
}

#[test]
fn a_cycle_entered_twice() {
    let terms = [Cond(1, 2), Br(2), Cond(1, 3), Ret];
    let want = "0 if!(goto 2) L1: 1 L2: 2 if(goto 1) 3 return";
    assert_looped(terms, &[], want);
}

/// Two loops that may both be left for 7 stand in a row, though the second inside
/// the first would save its `goto`.
#[test]
fn loops_in_a_row_that_share_an_exit() {
    let terms = [
        Br(1),
        Cond(2, 4),
        Cond(3, 7),
        Br(1),
        Cond(5, 8),
        Cond(6, 7),
        Br(4),
        Br(9),
        Br(9),
        Ret,
    ];
    let first = "loop(1 if!(break) 2 if!(goto 7) 3)";
    let second = "loop(4 if!(break) 5 if!(goto 7) 6)";
    let want = format!("0 {first} {second} 8 goto 9 L7: 7 L9: 9 return");
    assert_looped(terms, &[], &want);
}

/// A `do` with eight early `return`s, each reached from `ways` tests, and then
/// another loop. Not all of these can be tried as the follow, but the loop is.
#[test]
fn many_early_returns_do_not_hide_the_next_loop() {
    for ways in [1, 2] {
        let last = 8 * ways + 1;
        let (next, end) = (last + 1, last + 2);
        let test = |b: usize| Cond(b + 1, end + 1 + (b - 1) / ways);
        let mut terms = vec![Br(1)];
        terms.extend((1..last).map(test));
        terms.extend([Cond(1, next), Cond(next, end), Ret]);
        terms.extend((0..8).map(|_| Ret));
        let cfg = Cfg::whole(terms, vec![0]).expect("admitted");
        let (region, stmts) = planned(&cfg, cfg.n(), 64);
        assert_eq!(strangers(&cfg, &region, &[]), 0, "{}", shape(&stmts));
        // Two tests that share a `return` fall out of their `if`s to it.
        assert!(gotos(&cfg, &region).is_empty());
        let after = format!(" do({next}) while {next} {end} return");
        assert!(shape(&stmts).ends_with(&after), "{}", shape(&stmts));
    }
}

/// Block 1 begins a loop that holds the loops of 2 and 4 and ends with the test 6,
/// behind which 7 returns. `last` is where the loop of 4 is left for.
fn loops_before_a_last_test(last: usize, named: usize) -> String {
    let terms = vec![
        Br(1),
        Br(2),
        Cond(3, 4),
        Cond(2, 6),
        Cond(4, 5),
        Br(last),
        Cond(1, 7),
        Ret,
    ];
    let cfg = Cfg::whole(terms, vec![0]).expect("admitted");
    shape(&planned(&cfg, named, 64).1)
}

/// The test moves behind the loop of 2 with the loop of 4, so a `break` leads from
/// it to 7, which has no label.
#[test]
fn loops_in_a_row_before_a_return_without_a_label() {
    let want = "0 do(1 loop(2 if!(break) 3 if!(goto 6)) do(4) while 4 5 L6: 6) while 6 7 return";
    assert_eq!(loops_before_a_last_test(6, 7), want);
}

/// Here only one of the test and the loop of 4 can stand behind the loop of 2. If
/// 7 has no label, it is the test, or no `break` would lead to 7.
#[test]
fn a_return_without_a_label_comes_before_the_loops_in_a_row() {
    let nested = "loop(2 if(3 if(continue | break)) do(4) while 4 5 goto 1)";
    let want = format!("0 L1: do(1 {nested} 6) while 6 7 return");
    assert_eq!(loops_before_a_last_test(1, 7), want);
    let first = "loop(2 if!(break) 3 if!(6 if(goto 1 | goto 7)))";
    let row = format!("0 L1: loop(1 {first} do(4) while 4 5) L7: 7 return");
    assert_eq!(loops_before_a_last_test(1, 8), row);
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
        let targets = gotos(&cfg, &region);
        assert!(targets.iter().all(|&to| to < named), "{cfg:?}");
        for b in 0..cfg.n() {
            conds += usize::from(matches!(cfg.term(b), Cond(..)));
            switches += usize::from(matches!(cfg.term(b), Term::Switch(_)));
        }
        jumps += targets.len();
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
    assert_eq!(gotos(&cfg, &region).len(), 2 * (100 - MAX_DEPTH));
}

#[test]
fn a_node_without_a_label_is_never_jumped_to() {
    let (cfg, named) = nested_diamonds(true);
    let (region, _) = planned(&cfg, named, 64);
    let targets = gotos(&cfg, &region);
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
        assert_eq!((deepest_list(&region), gotos(&cfg, &region).len()), (1, 0));
    });
    on_a_small_stack(|| {
        let terms = (1..LONG).map(Br).chain([Ret]);
        let cfg = Cfg::new(terms.collect()).expect("admitted");
        let (region, _) = planned(&cfg, cfg.n(), 4);
        assert_eq!((deepest_list(&region), gotos(&cfg, &region).len()), (0, 0));
    });
}

/// Whether `d` dominates `b`, by the definition: without `d`, block 0 does not
/// reach `b`.
fn dominates(cfg: &Cfg, d: usize, b: usize) -> bool {
    let mut seen = vec![false; cfg.n()];
    seen[d] = true;
    let mut work = vec![0];
    while let Some(x) = work.pop() {
        if !std::mem::replace(&mut seen[x], true) {
            work.extend(cfg.succ(x));
        }
    }
    d == b || !seen[b]
}

/// The blocks of the loop of `h`: those that reach an edge back to `h` from a
/// block it dominates, without passing `h`.
fn cycle_of(cfg: &Cfg, h: usize) -> Vec<bool> {
    let mut is_in = vec![false; cfg.n()];
    is_in[h] = true;
    let back = cfg.pred(h).iter().filter(|&&p| dominates(cfg, h, p));
    let mut work: Vec<usize> = back.copied().collect();
    while let Some(x) = work.pop() {
        if !std::mem::replace(&mut is_in[x], true) {
            work.extend(cfg.pred(x));
        }
    }
    is_in
}

/// How many loops stand in some loop that they are no part of.
fn strangers(cfg: &Cfg, r: &Region, around: &[Vec<bool>]) -> usize {
    let Region::Loop { body, .. } = r else {
        let inside = parts(r).into_iter().map(|r| strangers(cfg, r, around));
        return inside.sum();
    };
    let h = r.entry();
    let own = around.iter().any(|cycle| !cycle[h]);
    let around = [around, &[cycle_of(cfg, h)]].concat();
    usize::from(own) + strangers(cfg, body, &around)
}

/// Whether some cycle is entered at two blocks: without the edges whose target
/// dominates their source, a cycle is left.
fn has_a_cycle_entered_twice(cfg: &Cfg) -> bool {
    let mut rest: Vec<usize> = (0..cfg.n()).collect();
    loop {
        let is_entered = |&b: &usize| {
            let mut into = cfg.pred(b).iter();
            into.any(|&p| rest.contains(&p) && !dominates(cfg, b, p))
        };
        let (entered, free): (Vec<usize>, Vec<usize>) = rest.iter().partition(|b| is_entered(b));
        if free.is_empty() {
            return !entered.is_empty();
        }
        rest = entered;
    }
}

#[test]
fn every_random_plan_with_cycles_is_accepted_and_runs_like_the_graph() {
    let mut rng = Rng(0x3C6E_F372_FE94_F82B);
    let (mut cyclic, mut irreducible, mut jumps, mut foreign) = (0, 0, 0, 0);
    let (mut forever, mut whiles, mut do_whiles) = (0, 0, 0);
    for round in 0..2_000 {
        let cfg = random_graph_with_cycles(&mut rng, 2 + round % 13);
        let empty: Vec<usize> = (0..cfg.n()).filter(|_| rng.below(3) == 0).collect();
        let (region, _) = planned_with(&cfg, cfg.n(), &empty, 24);
        cyclic += usize::from(!cfg.is_loop_free());
        irreducible += usize::from(has_a_cycle_entered_twice(&cfg));
        jumps += gotos(&cfg, &region).len();
        foreign += strangers(&cfg, &region, &[]);
        for form in forms(&region) {
            match form {
                LoopForm::Forever => forever += 1,
                LoopForm::While => whiles += 1,
                LoopForm::DoWhile => do_whiles += 1,
            }
        }
    }
    eprintln!("{cyclic} with a cycle, {irreducible} with one entered twice, {jumps} gotos");
    eprintln!("{forever} while (1), {whiles} while, {do_whiles} do");
    eprintln!("{foreign} in a loop they are no part of");
    assert!(cyclic > 1_000 && irreducible > 300);
    assert!(forever > 100 && whiles > 100 && do_whiles > 100);
    // As above: what the rules gave when this was written.
    assert_eq!((jumps, foreign), (5_661, 5));
}

/// What block 0 reaches of `terms`, numbered as before without the others.
fn reachable_part(terms: &[Term]) -> Cfg {
    let mut number: Vec<Option<usize>> = vec![None; terms.len()];
    let mut work = vec![0];
    while let Some(b) = work.pop() {
        if number[b].replace(0).is_none() {
            work.extend(terms[b].targets());
        }
    }
    let reached = number.iter_mut().flatten();
    reached.enumerate().for_each(|(i, number)| *number = i);
    let of = |b: usize| number[b].expect("a reached block leads to reached ones");
    let kept = terms
        .iter()
        .zip(&number)
        .filter(|(_, number)| number.is_some());
    Cfg::whole(
        kept.map(|(term, _)| renumbered(term, of)).collect(),
        vec![0],
    )
    .expect("admitted")
}

fn renumbered(term: &Term, of: impl Fn(usize) -> usize) -> Term {
    match term {
        Br(x) => Br(of(*x)),
        Cond(t, f) => Cond(of(*t), of(*f)),
        Term::Switch(targets) => Term::switch(targets.iter().map(|&x| of(x))),
        Ret => Ret,
    }
}

/// A graph of up to `n` blocks whose edges lead at most 20 back.
fn large_graph_with_cycles(rng: &mut Rng, n: usize) -> Cfg {
    // The second target leads on, or most graphs would end after a few blocks.
    let target = |rng: &mut Rng, b: usize, i: usize| match rng.below(3) {
        0 if i != 1 => b.max(20) - 20 + rng.below(20),
        _ => b + 1 + rng.below(5),
    };
    let terms: Vec<Term> = (0..n)
        .map(|b| {
            let to: Vec<usize> = (0..3).map(|i| target(rng, b, i).min(n - 1)).collect();
            match rng.below(40) {
                _ if b == n - 1 => Ret,
                0 => Ret,
                1..=8 if to[0] != to[1] => Term::switch(to),
                9..=30 if to[0] != to[1] => Cond(to[0], to[1]),
                _ => Br(b + 1),
            }
        })
        .collect();
    reachable_part(&terms)
}

#[test]
fn large_random_graphs_with_cycles_are_accepted() {
    let mut rng = Rng(0xA54F_F53A_5F1D_36F1);
    let (mut large, mut loops) = (0, 0);
    for _ in 0..200 {
        let cfg = large_graph_with_cycles(&mut rng, 200);
        let (region, _) = planned(&cfg, cfg.n(), 8);
        large += usize::from(cfg.n() > 100);
        loops += forms(&region).len();
    }
    eprintln!("{large} of more than 100 blocks, {loops} loops");
    assert!(large > 100 && loops > 1_000);
}

/// `cfg` with the `return`s that have one way in numbered last, and how many
/// blocks come before them.
fn with_leaves_last(cfg: &Cfg) -> (Cfg, usize) {
    let is_leaf = |&b: &usize| b != 0 && cfg.succ(b).is_empty() && cfg.pred(b).len() == 1;
    let (leaves, blocks): (Vec<usize>, Vec<usize>) = (0..cfg.n()).partition(is_leaf);
    let order: Vec<usize> = blocks.iter().chain(&leaves).copied().collect();
    let mut number = vec![0; cfg.n()];
    order.iter().enumerate().for_each(|(i, &b)| number[b] = i);
    let terms = order
        .iter()
        .map(|&b| renumbered(&cfg.term(b), |x| number[x]));
    let cfg = Cfg::whole(terms.collect(), vec![0]).expect("admitted");
    (cfg, blocks.len())
}

/// The follow of a loop may be a `return` without a label, if a `break` takes
/// every edge to it.
#[test]
fn in_a_graph_with_cycles_a_node_without_a_label_is_never_jumped_to() {
    let mut rng = Rng(0x510E_527F_ADE6_82D1);
    let (mut unnamed, mut left_to_one) = (0, 0);
    for round in 0..3_000 {
        let cfg = match round % 10 {
            0 => large_graph_with_cycles(&mut rng, 100),
            _ => random_graph_with_cycles(&mut rng, 2 + round % 13),
        };
        let (cfg, named) = with_leaves_last(&cfg);
        let (region, _) = planned(&cfg, named, 8);
        let targets = gotos(&cfg, &region);
        assert!(targets.iter().all(|&to| to < named), "{named} of {cfg:?}");
        unnamed += cfg.n() - named;
        left_to_one += follows_without_a_label(&region, named);
    }
    eprintln!("{unnamed} without a label, {left_to_one} behind a loop");
    assert!(unnamed > 1_000 && left_to_one > 100);
}

/// How many loops stand right in front of a `return` without a label.
fn follows_without_a_label(r: &Region, named: usize) -> usize {
    let parts = parts(r);
    let is_one = |pair: &&[&Region]| {
        let is_loop = matches!(pair[0], Region::Loop { .. });
        is_loop && matches!(pair[1], Region::Return(b) if *b >= named)
    };
    let own = match r {
        Region::Sequence(_) => parts.windows(2).filter(is_one).count(),
        _ => 0,
    };
    let inside = parts.iter().map(|r| follows_without_a_label(r, named));
    own + inside.sum::<usize>()
}

#[test]
fn loops_nested_too_deep_become_jumps() {
    let term = |i: usize| match i {
        0 => Cond(1, 101),
        100 => Br(99),
        101 => Ret,
        _ => Cond(i + 1, i - 1),
    };
    let cfg = Cfg::whole((0..=101).map(term).collect(), vec![0]).expect("admitted");
    let (region, _) = planned(&cfg, cfg.n(), 64);
    let (loops, jumps) = (forms(&region).len(), gotos(&cfg, &region).len());
    assert_eq!((loops, jumps), (MAX_DEPTH, 100 - MAX_DEPTH));
    assert!(deepest_list(&region) <= MAX_DEPTH);
}

/// A loop at the limit is left to a node without a label. It is not written as a
/// loop, so no `break` leads there.
#[test]
fn what_follows_a_loop_too_deep_may_have_no_label() {
    let (diamonds, named) = nested_diamonds(false);
    let core = (0..named).find(|&b| b >= 200 && diamonds.pred(b) == [99]);
    let core = core.expect("the innermost arm");
    let mut terms: Vec<Term> = (0..named).map(|b| diamonds.term(b)).collect();
    terms[core] = Cond(core, named);
    terms.push(Ret);
    let cfg = Cfg::whole(terms, vec![0]).expect("admitted");
    let (region, _) = planned(&cfg, named, 64);
    let targets = gotos(&cfg, &region);
    assert!(targets.contains(&core) && !targets.contains(&named));
    assert_eq!(forms(&region), []);
}

#[test]
fn a_long_function_of_loops_does_not_exhaust_the_stack() {
    const LONG: usize = 10_000;
    on_a_small_stack(|| {
        // `while (c) { .. }` in a row.
        let one = |i: usize| {
            let b = 3 * i;
            [Cond(b + 1, b + 3), Br(b + 2), Br(b)]
        };
        let terms = (0..LONG).flat_map(one).chain([Ret]);
        let cfg = Cfg::whole(terms.collect(), vec![0]).expect("admitted");
        let (region, _) = planned(&cfg, cfg.n(), 4);
        assert_eq!(forms(&region).len(), LONG);
        assert_eq!((deepest_list(&region), gotos(&cfg, &region).len()), (1, 0));
    });
}

/// Loops of three blocks in a row, each of which may also be left for one exit
/// that all share, in a graph of at most `n` blocks.
fn loops_with_one_exit(n: usize) -> (Cfg, usize) {
    let loops = (n - 2) / 3;
    let (end, exit) = (3 * loops, 3 * loops + 1);
    let one = |b: usize| [Cond(b + 1, b + 3), Cond(b + 2, exit), Br(b)];
    let terms = (0..end).step_by(3).flat_map(one).chain([Ret, Ret]);
    let cfg = Cfg::whole(terms.collect(), vec![0]).expect("admitted");
    (cfg, loops)
}

/// The last loop is left for the exit by a `break`, the others by a `goto`.
#[test]
fn a_long_row_of_loops_with_one_exit_stays_flat() {
    for n in [100, 4_096] {
        let (cfg, loops) = loops_with_one_exit(n);
        let (region, _) = planned(&cfg, cfg.n(), 64);
        let (depth, jumps) = (deepest_list(&region), gotos(&cfg, &region).len());
        eprintln!("{n} blocks, {loops} loops: depth {depth}, {jumps} gotos");
        assert_eq!(forms(&region).len(), loops);
        assert_eq!((depth, jumps), (2, loops - 1));
        assert_eq!(strangers(&cfg, &region, &[]), 0);
    }
}

/// With a limit of a few lists, small graphs reach it everywhere: in a loop, in a
/// `switch`, and next to a node without a label.
#[test]
fn random_plans_keep_to_any_limit() {
    let mut rng = Rng(0x9B05_688C_2B3E_6C1F);
    let (mut cut, mut unnamed) = (0, 0);
    for round in 0..3_000 {
        let cfg = match round % 10 {
            0 => large_graph_with_cycles(&mut rng, 60),
            _ => random_graph_with_cycles(&mut rng, 2 + round % 13),
        };
        let (cfg, named) = with_leaves_last(&cfg);
        let free = deepest_list(&planned(&cfg, named, 0).0);
        for limit in 1..=4 {
            let within = |cfg: &Cfg, nodes: Nodes<'_>| plan_within(cfg, nodes, limit);
            let (region, _) = accepted(&cfg, named, &[], 8, within);
            let targets = gotos(&cfg, &region);
            assert!(targets.iter().all(|&to| to < named), "{limit}: {cfg:?}");
            // A node without a label stands in its arm however deep that is.
            let leaf = usize::from(named < cfg.n());
            assert!(deepest_list(&region) <= limit + leaf, "{limit}: {cfg:?}");
            cut += usize::from(free > limit + leaf);
        }
        unnamed += cfg.n() - named;
    }
    eprintln!("{cut} plans cut, {unnamed} without a label");
    assert!(cut > 1_000 && unnamed > 1_000);
}

#[test]
fn several_entries_are_declined() {
    let cfg = Cfg::whole(vec![Ret, Ret], vec![0, 1]).expect("admitted");
    let nodes = Nodes {
        named: 2,
        empty: &[false; 2],
        can_leave: &[false; 2],
    };
    assert_eq!(plan(&cfg, nodes), Err(Decline::BadEntry));
}

/// The planner takes any graph with one entry, the search it is compared with
/// only what `Cfg::new` admits.
#[test]
fn the_exhaustive_search_declines_a_loop() {
    let declined = |terms, entries| {
        let cfg = Cfg::whole(terms, entries).expect("admitted");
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
    let _ = planned(&cfg, 3, 1);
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
    assert_eq!(gotos(cfg, &best.cert).len(), exact, "{cfg:?}");
    let planned = gotos(cfg, &planned(cfg, cfg.n(), 16).0).len();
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

// ---- against PR #2842 ------------------------------------------------------

/// How many `goto`s `stmts` writes, at any depth: what the loop fixture counted
/// in the statements of PR #2842.
fn written_gotos(stmts: &[St]) -> usize {
    let one = |s: &St| match s {
        Stmt::Goto(_) => 1,
        Stmt::If { then_, else_, .. } => written_gotos(then_) + written_gotos(else_),
        Stmt::Switch { cases, .. } => cases.iter().map(|c| written_gotos(&c.body)).sum(),
        Stmt::Loop { body, .. } => written_gotos(body),
        Stmt::Label(_) | Stmt::Body(_) | Stmt::Break | Stmt::Continue | Stmt::Return(_) => 0,
    };
    stmts.iter().map(one).sum()
}

/// One part of the loop fixture: how many graphs it has, and the `goto`s of
/// #2842 and of the plans over all of them.
#[derive(Default)]
struct Part {
    graphs: usize,
    reference: usize,
    planned: usize,
    /// The graphs whose plan has more than #2842 had.
    more: Vec<&'static str>,
}

#[test]
fn loops_need_no_more_gotos_than_in_2842() {
    let text: &'static str = include_str!("../../fixtures/fcs_loop_graphs.txt");
    let [mut random, mut real] = <[Part; 2]>::default();
    let mut part = None;
    for line in text.lines() {
        match line {
            "# random" => part = Some(&mut random),
            "# real" => part = Some(&mut real),
            _ if line.starts_with('#') => {}
            _ => {
                let part = part.as_deref_mut().expect("a part before its graphs");
                let (reference, graph) = line.split_once(' ').expect("a count and a graph");
                let reference: usize = reference.parse().expect("a count");
                let terms = graph.split(' ').map(read_term).collect();
                let cfg = Cfg::whole(terms, vec![0]).expect("admitted");
                let gotos = written_gotos(&planned(&cfg, cfg.n(), 16).1);
                part.graphs += 1;
                part.reference += reference;
                part.planned += gotos;
                if gotos > reference {
                    part.more.push(graph);
                }
            }
        }
    }
    assert_eq!((random.graphs, random.reference), (1_347, 2_526));
    assert_eq!((real.graphs, real.reference), (336, 80));
    for (name, mut part) in [("random", random), ("real", real)] {
        let (planned, reference, more) = (part.planned, part.reference, part.more.len());
        eprintln!("{name}: {planned} gotos planned, {reference} in #2842, more on {more} graphs");
        if planned * 100 > reference * 105 {
            // By size, so that a shape that repeats stands together.
            part.more
                .sort_unstable_by_key(|graph| (graph.split(' ').count(), *graph));
            panic!("{name}: {planned} / {reference}\n{}", part.more.join("\n"));
        }
    }
}

// ---- several entries -------------------------------------------------------

/// The plan of a graph with several entries, accepted by the checker and run
/// `runs` times from each of them.
fn planned_from_every_entry(cfg: &Cfg, runs: u64) -> Vec<St> {
    let tables = tables_with_empty(cfg, &[]);
    let nodes = Nodes {
        named: cfg.n(),
        empty: &tables.empty,
        can_leave: &tables.can_leave,
    };
    let regions = plan_entries(cfg, nodes);
    assert_eq!(regions.len(), cfg.entries().len());
    let stmts = materialize(cfg, &regions, &tables).expect("materialized");
    let verdict = check(cfg, &tables, &regions, &stmts);
    assert_eq!(verdict, Ok(()), "{} for {cfg:?}", shape(&stmts));
    assert!(follows(cfg, &stmts, runs), "{} for {cfg:?}", shape(&stmts));
    stmts
}

/// Block 4 is where the code from block 0 and from the landing pad at block 3
/// meet: it stands behind block 0's text, not in either.
#[test]
fn what_two_entries_lead_to_stands_behind_the_first() {
    let terms = vec![Cond(1, 2), Br(4), Ret, Br(4), Ret];
    let cfg = Cfg::whole(terms, vec![0, 3]).expect("admitted");
    let stmts = planned_from_every_entry(&cfg, 16);
    assert_eq!(shape(&stmts), "0 if!(2 return) 1 L4: 4 return L3: 3 goto 4");
}

#[test]
fn a_graph_with_several_entries_is_planned_and_is_the_graph() {
    let mut rng = Rng(0x2b99_2ddf_a232_49d6);
    let (mut graphs, mut met, mut cyclic) = (0, 0, 0);
    while graphs < 3_000 {
        let n = 3 + graphs % 9;
        let target = |rng: &mut Rng, b: usize| match rng.below(3) {
            0 => rng.below(n),
            _ => (b + 1 + rng.below(3)).min(n - 1),
        };
        let terms = (0..n)
            .map(|b| {
                let (x, y) = (target(&mut rng, b), target(&mut rng, b));
                match rng.below(10) {
                    _ if b == n - 1 => Ret,
                    0 | 1 => Ret,
                    2..=4 => Br(x),
                    5 => Term::switch([x, y, target(&mut rng, b)]),
                    _ => Cond(x, y),
                }
            })
            .collect();
        let mut entries = vec![0];
        entries.extend((1..n).filter(|_| rng.below(3) == 0));
        let Ok(cfg) = Cfg::whole(terms, entries) else {
            continue;
        };
        if cfg.entries().len() == 1 {
            continue;
        }
        graphs += 1;
        let order = cfg.rpo();
        let rank = |b: usize| order.iter().position(|&x| x == b);
        let goes_back = |b: usize| cfg.succ(b).iter().any(|&s| rank(s) <= rank(b));
        cyclic += usize::from((0..cfg.n()).any(goes_back));
        let stmts = planned_from_every_entry(&cfg, 16);
        met += usize::from(shape(&stmts).contains("goto"));
    }
    assert!(met > 1_000 && cyclic > 1_000, "{met} {cyclic}");
}

// ---- NB-07: Leave (empty pure shared returns) ------------------------------

fn planned_with_leave(
    cfg: &Cfg,
    empty: &[usize],
    can_leave: &[usize],
    runs: u64,
) -> (Rc<Region>, Vec<St>) {
    let tables = tables_with_leave(cfg, empty, can_leave);
    let nodes = Nodes {
        named: cfg.n(),
        empty: &tables.empty,
        can_leave: &tables.can_leave,
    };
    let region = plan_entries(cfg, nodes);
    assert_eq!(region.len(), cfg.entries().len());
    let stmts = materialize(cfg, &region, &tables).expect("materialized");
    check(cfg, &tables, &region, &stmts).unwrap_or_else(|e| {
        panic!("{e:?} in {} for {cfg:?}", shape(&stmts));
    });
    assert!(follows(cfg, &stmts, runs), "{} for {cfg:?}", shape(&stmts));
    (Rc::clone(&region[0]), stmts)
}

#[test]
fn leave_eliminates_goto_in_two_joins_and_omits_unentered_return() {
    // Design §6 Example 1 with F empty and pure: D->F uses Leave, E falls into F.
    let terms = vec![Cond(1, 2), Cond(3, 4), Br(4), Br(5), Br(5), Ret];
    let cfg = Cfg::new(terms).unwrap();
    let (_, without) = planned_with(&cfg, cfg.n(), &[5], 64);
    assert!(shape(&without).contains("goto 5"));
    let (_, with_leave) = planned_with_leave(&cfg, &[5], &[5], 64);
    let text = shape(&with_leave);
    assert!(!text.contains("goto"), "{text}");
    assert_eq!(text.matches("return").count(), 2, "{text}");

    // 3-branch shared return where no branch falls into block 4: block 4 is omitted completely.
    let terms = vec![Cond(1, 2), Br(4), Cond(3, 4), Br(4), Ret];
    let cfg = Cfg::new(terms).unwrap();
    let (_, stmts) = planned_with_leave(&cfg, &[4], &[4], 64);
    let text = shape(&stmts);
    assert!(!text.contains("goto"), "{text}");
    assert!(!text.contains("L4:"), "{text}");
    assert!(text.matches("return").count() >= 1, "{text}");
}

#[test]
fn leave_works_after_loop_and_checker_rejects_bad_leaves() {
    // Loop whose follow is an empty pure return block behind another join.
    let terms = vec![Br(1), Cond(2, 4), Cond(3, 1), Ret, Ret];
    let cfg = Cfg::whole(terms, vec![0]).unwrap();
    let (_, stmts) = planned_with_leave(&cfg, &[1, 3, 4], &[3, 4], 64);
    let text = shape(&stmts);
    assert!(!text.contains("goto"), "{text}");

    // Negative checker tests for Exit::Leave.
    let cfg = Cfg::new(vec![Cond(1, 2), Br(3), Br(3), Ret]).unwrap();
    let edge_1_3 = Edge { src: 1, slot: 0 };
    let cert = Rc::new(Region::Sequence(vec![
        Rc::new(Region::Conditional {
            block: 0,
            t: Arm::Nested(Rc::new(Region::Basic {
                block: 1,
                exit: Exit::Leave(edge_1_3),
            })),
            f: Arm::Transfer(Exit::Fallthrough(Edge { src: 0, slot: 1 })),
        }),
        Rc::new(Region::Basic {
            block: 2,
            exit: Exit::Fallthrough(Edge { src: 2, slot: 0 }),
        }),
        Rc::new(Region::Return(3)),
    ]));
    let good_tables = tables_with_leave(&cfg, &[3], &[3]);
    let stmts = materialize(&cfg, from_ref(&cert), &good_tables).expect("materialized");
    assert_eq!(check(&cfg, &good_tables, from_ref(&cert), &stmts), Ok(()));

    // Wrong return value in emitted Leave statement.
    let mut wrong_val = stmts.clone();
    if let Stmt::If { then_, .. } = &mut wrong_val[1] {
        then_[1] = Stmt::Return(999);
    } else {
        panic!("expected If");
    }
    assert_eq!(
        check(&cfg, &good_tables, from_ref(&cert), &wrong_val)
            .unwrap_err()
            .clause,
        Clause::Own
    );

    // Non-empty target rejected.
    let non_empty = tables_with_leave(&cfg, &[], &[]);
    assert_eq!(
        check(&cfg, &non_empty, from_ref(&cert), &stmts)
            .unwrap_err()
            .clause,
        Clause::Own
    );

    // can_leave == false target rejected even when empty.
    let no_leave = tables_with_leave(&cfg, &[3], &[]);
    assert_eq!(
        check(&cfg, &no_leave, from_ref(&cert), &stmts)
            .unwrap_err()
            .clause,
        Clause::Own
    );

    // Omitting a non-leaveable Ret block is rejected.
    let omit_cert = Rc::new(Region::Conditional {
        block: 0,
        t: Arm::Nested(Rc::new(Region::Basic {
            block: 1,
            exit: Exit::Leave(edge_1_3),
        })),
        f: Arm::Nested(Rc::new(Region::Basic {
            block: 2,
            exit: Exit::Leave(Edge { src: 2, slot: 0 }),
        })),
    });
    let omit_stmts = materialize(&cfg, from_ref(&omit_cert), &good_tables).expect("materialized");
    assert_eq!(
        check(&cfg, &good_tables, from_ref(&omit_cert), &omit_stmts),
        Ok(())
    );
    assert_eq!(
        check(&cfg, &no_leave, from_ref(&omit_cert), &omit_stmts)
            .unwrap_err()
            .clause,
        Clause::Own
    );
}

#[test]
fn random_cyclic_graphs_with_leave_match_the_cfg() {
    let mut rng = Rng(0x7711_5533_99aa_bbcc);
    let mut leave_used = 0usize;
    for round in 0..1_500 {
        let cfg = random_graph_with_cycles(&mut rng, 4 + round % 10);
        let empty: Vec<usize> = (0..cfg.n()).filter(|_| rng.below(2) == 0).collect();
        let can_leave: Vec<usize> = empty
            .iter()
            .copied()
            .filter(|&b| cfg.term(b) == Ret)
            .collect();
        let (_, stmts) = planned_with_leave(&cfg, &empty, &can_leave, 24);
        let text = shape(&stmts);
        if text.matches("return").count() > can_leave.len() {
            leave_used += 1;
        }
    }
    assert!(leave_used > 100, "{leave_used}");
}
