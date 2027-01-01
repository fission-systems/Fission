//! FCS on graphs with cycles and with several entries (ADR 0038): what the
//! graph admits, the certificate as one region per entry, loops with `break`
//! and `continue`, and the checker's rules for them. Accepted programs are also
//! run (`fcs_run`).

use std::cell::Cell;
use std::rc::Rc;
use std::slice::from_ref;

use fission_midend_structuring::fcs::cert::{After, Arm, Edge, Exit, LoopForm, Region};
use fission_midend_structuring::fcs::cfg::{Cfg, Decline, Term};
use fission_midend_structuring::fcs::chart::{Config, Outcome, plan};
use fission_midend_structuring::fcs::check::{Clause, check};
use fission_midend_structuring::fcs::emit::{EmitError, LoopTest, Stmt, Tables, materialize};
use fission_midend_structuring::fcs::seed::all_gotos;

use crate::fcs::Rng;
use crate::fcs_run::{
    St, follows, in_a_row, random_program, shape, tables, tables_with_empty, with_exits, with_loops,
};

fn emitted(cfg: &Cfg, cert: &[Rc<Region>]) -> Vec<St> {
    materialize(cfg, cert, &tables(cfg)).expect("materialized")
}

/// The clause that refuses `cert` with its own statements.
fn rejected(cfg: &Cfg, cert: &[Rc<Region>]) -> Clause {
    check(cfg, &tables(cfg), cert, &emitted(cfg, cert))
        .expect_err("a wrong program")
        .clause
}

fn falls(block: usize) -> Rc<Region> {
    let exit = Exit::Fallthrough(Edge {
        src: block,
        slot: 0,
    });
    Rc::new(Region::Basic { block, exit })
}

fn jumps(block: usize) -> Rc<Region> {
    let exit = Exit::Goto(Edge {
        src: block,
        slot: 0,
    });
    Rc::new(Region::Basic { block, exit })
}

/// Any graph with every block reachable: jumps go anywhere, mostly forward.
pub fn random_graph(rng: &mut Rng, n: usize) -> Cfg {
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
                5 => Term::switch([x, y, target(rng, b)]),
                _ => Term::Cond(x, y),
            }
        });
        if let Ok(cfg) = Cfg::whole(terms.collect(), vec![0]) {
            return cfg;
        }
    }
}

#[test]
fn any_graph_run_as_jumps_is_the_graph() {
    let mut rng = Rng(0x5DEE_CE66_D1CE_4E5B);
    let mut cyclic = 0;
    for round in 0..1_500 {
        let cfg = random_graph(&mut rng, 2 + round % 8);
        cyclic += usize::from(!cfg.is_loop_free());
        let cert = all_gotos(&cfg, cfg.n());
        let stmts = emitted(&cfg, &cert);
        assert_eq!(check(&cfg, &tables(&cfg), &cert, &stmts), Ok(()), "{cfg:?}");
        assert!(follows(&cfg, &stmts, 24), "{} for {cfg:?}", shape(&stmts));
    }
    assert!(cyclic > 600, "{cyclic}");
}

/// The judge of these tests says no to statements that are not the graph's.
#[test]
fn a_run_tells_wrong_statements_from_the_graphs() {
    let terms = vec![Term::Cond(1, 2), Term::Br(3), Term::Br(3), Term::Ret];
    let cfg = Cfg::whole(terms, vec![0]).expect("admitted");
    let good = emitted(&cfg, &all_gotos(&cfg, cfg.n()));
    assert_eq!(
        shape(&good),
        "0 if(goto 1 | goto 2) L1: 1 goto 3 L2: 2 goto 3 L3: 3 return"
    );
    assert!(follows(&cfg, &good, 24));

    let mut redirected = good.clone();
    let jump = redirected.iter_mut().find(|s| **s == Stmt::Goto(3));
    *jump.expect("the jump of block 1") = Stmt::Goto(2);
    assert!(!follows(&cfg, &redirected, 24), "{}", shape(&redirected));

    let mut swapped = good;
    let test = swapped.iter_mut().find_map(|s| match s {
        Stmt::If { then_, else_, .. } => Some((then_, else_)),
        _ => None,
    });
    let (then_, else_) = test.expect("the test of block 0");
    std::mem::swap(then_, else_);
    assert!(!follows(&cfg, &swapped, 24), "{}", shape(&swapped));

    // Wrong only for a run that starts at the second entry.
    let (cfg, cert) = two_entries();
    let mut later = emitted(&cfg, &cert);
    assert!(follows(&cfg, &later, 1));
    *later.last_mut().expect("the jump of block 1") = Stmt::Goto(1);
    assert!(!follows(&cfg, &later, 1), "{}", shape(&later));
}

/// Two entries that meet: `0 -> 2`, `1 -> 2`, 2 returns.
fn two_entries() -> (Cfg, [Rc<Region>; 2]) {
    let terms = vec![Term::Br(2), Term::Br(2), Term::Ret];
    let cfg = Cfg::whole(terms, vec![0, 1]).expect("admitted");
    let first = Region::Sequence(vec![falls(0), Rc::new(Region::Return(2))]);
    (cfg, [Rc::new(first), jumps(1)])
}

#[test]
fn two_entries_may_share_a_block() {
    let (cfg, cert) = two_entries();
    let stmts = emitted(&cfg, &cert);
    assert_eq!(shape(&stmts), "0 L2: 2 return L1: 1 goto 2");
    assert_eq!(check(&cfg, &tables(&cfg), &cert, &stmts), Ok(()));
    assert!(follows(&cfg, &stmts, 1));
}

/// Nothing jumps to block 1, but the function is entered there.
#[test]
fn a_later_entry_without_its_label_is_rejected() {
    let (cfg, cert) = two_entries();
    let mut stmts = emitted(&cfg, &cert);
    stmts.retain(|s| *s != Stmt::Label(1));
    let e = check(&cfg, &tables(&cfg), &cert, &stmts).expect_err("no label");
    assert_eq!(e.clause, Clause::Scope);
}

#[test]
fn a_certificate_has_the_region_of_each_entry_in_order() {
    let (cfg, [first, second]) = two_entries();
    // Every block and every edge is there, in one region too few.
    let joined = Rc::new(Region::Sequence(vec![first.clone(), second.clone()]));
    assert_eq!(rejected(&cfg, &[joined]), Clause::Malformed);
    assert_eq!(rejected(&cfg, &[second, first]), Clause::Edge);
}

/// A sequence of one region would be a second way to write it, and one of none
/// starts nowhere.
#[test]
fn a_sequence_has_two_regions_or_more() {
    let cfg = whole(&[Term::Ret]);
    let stmts = emitted(&cfg, &[returns(0)]);
    for items in [vec![returns(0)], vec![]] {
        let cert = [Rc::new(Region::Sequence(items))];
        let e = check(&cfg, &tables(&cfg), &cert, &stmts).expect_err("a short sequence");
        assert_eq!(e.clause, Clause::Malformed, "{}", cert[0].canon());
    }
}

#[test]
fn as_jumps_a_region_is_one_flat_list() {
    let cfg = whole(&[Term::Br(1), Term::Br(2), Term::Ret]);
    let cert = all_gotos(&cfg, cfg.n());
    assert_eq!(cert[0].canon(), "S(G0>0,G1>2,R2)");
    // One block is no sequence.
    assert_eq!(all_gotos(&whole(&[Term::Ret]), 1)[0].canon(), "R0");
}

#[test]
fn a_region_may_not_run_into_the_next_entry() {
    let cfg = Cfg::whole(vec![Term::Br(1), Term::Ret], vec![0, 1]).expect("admitted");
    let cert = [falls(0), Rc::new(Region::Return(1))];
    assert_eq!(rejected(&cfg, &cert), Clause::Cont);
}

#[test]
fn as_jumps_a_later_entry_is_a_region_of_its_own() {
    let terms = vec![Term::Cond(1, 2), Term::Br(3), Term::Br(0), Term::Ret];
    let cfg = Cfg::whole(terms, vec![0, 2, 1]).expect("admitted");
    let cert = all_gotos(&cfg, cfg.n());
    let stmts = emitted(&cfg, &cert);
    assert_eq!(
        shape(&stmts),
        "L0: 0 if(goto 1 | goto 2) L3: 3 return L2: 2 goto 0 L1: 1 goto 3"
    );
    assert_eq!(check(&cfg, &tables(&cfg), &cert, &stmts), Ok(()));
    assert!(follows(&cfg, &stmts, 24));
}

#[test]
fn entries_are_admitted_or_named() {
    let ret = || vec![Term::Ret, Term::Ret];
    assert_eq!(
        Cfg::whole(ret(), vec![0]).unwrap_err(),
        Decline::Unreachable
    );
    for bad in [vec![], vec![1, 0], vec![0, 0], vec![0, 2]] {
        assert_eq!(Cfg::whole(ret(), bad).unwrap_err(), Decline::BadEntry);
    }
}

#[test]
fn the_chart_declines_what_only_whole_admits() {
    let looped = vec![Term::Br(1), Term::Cond(1, 2), Term::Ret];
    let entered_twice = vec![Term::Br(1), Term::Ret];
    for (terms, entries) in [(looped, vec![0]), (entered_twice, vec![0, 1])] {
        let cfg = Cfg::whole(terms, entries).expect("admitted");
        let outcome = plan(&cfg, &Config::default());
        assert!(
            matches!(outcome, Outcome::Declined(Decline::Cyclic)),
            "{outcome:?}"
        );
    }
}

// ---- loops ------------------------------------------------------------------

fn edge(src: usize, slot: u32) -> Edge {
    Edge { src, slot }
}

/// The arm that is left out, a `goto`, and a `break`.
fn past(src: usize, slot: u32) -> Arm {
    Arm::Transfer(Exit::Fallthrough(edge(src, slot)))
}

fn goto(src: usize, slot: u32) -> Arm {
    Arm::Transfer(Exit::Goto(edge(src, slot)))
}

fn leaves(src: usize, slot: u32) -> Arm {
    Arm::Transfer(Exit::Break(edge(src, slot)))
}

fn asks(block: usize, t: Arm, f: Arm) -> Rc<Region> {
    Rc::new(Region::Conditional { block, t, f })
}

fn returns(block: usize) -> Rc<Region> {
    Rc::new(Region::Return(block))
}

fn all_of(list: impl IntoIterator<Item = Rc<Region>>) -> Rc<Region> {
    in_a_row(list.into_iter().collect())
}

/// `while (1) { .. }`, left to `after`.
fn repeats(after: After, body: impl IntoIterator<Item = Rc<Region>>) -> Rc<Region> {
    Rc::new(Region::Loop {
        form: LoopForm::Forever,
        body: all_of(body),
        after,
    })
}

fn whole(terms: &[Term]) -> Cfg {
    Cfg::whole(terms.to_vec(), vec![0]).expect("admitted")
}

fn switch_to(targets: &[usize]) -> Term {
    Term::switch(targets.iter().copied())
}

/// `cert` prints as `want`, is accepted, and runs like the graph.
fn assert_shape(cfg: &Cfg, cert: &Rc<Region>, want: &str) {
    assert_shape_with(cfg, &[], cert, want);
}

/// The same where the blocks in `empty` print nothing.
fn assert_shape_with(cfg: &Cfg, empty: &[usize], cert: &Rc<Region>, want: &str) {
    let tables = tables_with_empty(cfg, empty);
    let stmts = materialize(cfg, from_ref(cert), &tables).expect("materialized");
    assert_eq!(shape(&stmts), want);
    assert_eq!(check(cfg, &tables, from_ref(cert), &stmts), Ok(()));
    assert!(follows(cfg, &stmts, 64), "{want}");
}

#[test]
fn a_loop_tested_at_the_top() {
    let (cfg, cert) = tested_at_the_top(false);
    assert_shape(&cfg, &cert, "0 loop(1 if!(break) 2) 3 return");
}

#[test]
fn a_loop_tested_at_the_bottom() {
    let (cfg, cert) = tested_at_the_bottom();
    assert_shape(&cfg, &cert, "0 loop(1 2 if!(break)) 3 return");
}

fn repeating_itself() -> (Cfg, Rc<Region>) {
    let cfg = whole(&[Term::Cond(0, 1), Term::Ret]);
    let body = [asks(0, past(0, 0), leaves(0, 1))];
    let cert = all_of([repeats(After::Flow, body), returns(1)]);
    (cfg, cert)
}

#[test]
fn a_block_that_repeats_itself() {
    let (cfg, cert) = repeating_itself();
    assert_shape(&cfg, &cert, "loop(0 if!(break)) 1 return");
}

/// `0 loop(1 2)`, the loop left to `after`, which nothing does.
fn endless(after: After) -> (Cfg, Rc<Region>) {
    let cfg = whole(&[Term::Br(1), Term::Br(2), Term::Br(1)]);
    let cert = all_of([falls(0), repeats(after, [falls(1), falls(2)])]);
    (cfg, cert)
}

#[test]
fn a_loop_without_a_way_out() {
    let (cfg, cert) = endless(After::Flow);
    assert_shape(&cfg, &cert, "0 loop(1 2)");
}

#[test]
fn a_loop_left_from_two_places() {
    let cfg = whole(&[
        Term::Br(1),
        Term::Cond(2, 4),
        Term::Cond(4, 3),
        Term::Br(1),
        Term::Ret,
    ]);
    let body = [
        asks(1, past(1, 0), leaves(1, 1)),
        asks(2, leaves(2, 0), past(2, 1)),
        falls(3),
    ];
    let cert = all_of([falls(0), repeats(After::Flow, body), returns(4)]);
    assert_shape(&cfg, &cert, "0 loop(1 if!(break) 2 if(break) 3) 4 return");
}

fn nested_loops() -> (Cfg, Rc<Region>) {
    let cfg = whole(&[
        Term::Br(1),
        Term::Cond(2, 5),
        Term::Cond(3, 4),
        Term::Br(2),
        Term::Br(1),
        Term::Ret,
    ]);
    let inner = [asks(2, past(2, 0), leaves(2, 1)), falls(3)];
    let outer = [
        asks(1, past(1, 0), leaves(1, 1)),
        repeats(After::Flow, inner),
        falls(4),
    ];
    let cert = all_of([falls(0), repeats(After::Flow, outer), returns(5)]);
    (cfg, cert)
}

#[test]
fn a_loop_in_a_loop() {
    let (cfg, cert) = nested_loops();
    let want = "0 loop(1 if!(break) loop(2 if!(break) 3) 4) 5 return";
    assert_shape(&cfg, &cert, want);
}

fn switch_in_a_loop() -> (Cfg, Rc<Region>) {
    let cfg = whole(&[
        Term::Br(1),
        switch_to(&[2, 3, 4]),
        Term::Br(1),
        Term::Br(5),
        Term::Br(1),
        Term::Ret,
    ]);
    let arms = vec![Arm::Nested(falls(2)), goto(1, 1), Arm::Nested(falls(4))];
    let body = [Rc::new(Region::Switch { block: 1, arms })];
    let looped = repeats(After::Flow, body);
    let cert = all_of([falls(0), looped, falls(3), returns(5)]);
    (cfg, cert)
}

/// In a `switch` a `break` would leave the `switch`.
#[test]
fn a_loop_left_from_inside_a_switch() {
    let (cfg, cert) = switch_in_a_loop();
    let want = "0 loop(1 switch(2 | goto 3 | 4)) L3: 3 5 return";
    assert_shape(&cfg, &cert, want);
}

/// Both loops start at block 1. One label stands for both, in front of the
/// outer one, and what follows a loop may itself be a jump.
#[test]
fn a_label_stands_in_front_of_the_outermost_loop() {
    let cfg = whole(&[Term::Br(1), Term::Cond(2, 3), Term::Cond(1, 3), Term::Ret]);
    let inner = [
        asks(1, past(1, 0), leaves(1, 1)),
        asks(2, goto(2, 0), leaves(2, 1)),
    ];
    let outer = repeats(After::Goto(3), [repeats(After::Break, inner)]);
    let cert = all_of([falls(0), outer, returns(3)]);
    let want = "0 L1: loop(loop(1 if!(break) 2 if(goto 1 | break)) break) goto 3 L3: 3 return";
    assert_shape(&cfg, &cert, want);
}

// ---- loops the checker refuses -----------------------------------------------

#[test]
fn a_loop_that_is_not_repeated_is_rejected() {
    let (cfg, cert) = nested_loops();
    let once = Rc::new(with_loops(&cert, &|_, body, _| body.as_ref().clone()));
    assert_ne!(rejected(&cfg, &[once]), Clause::Own);
}

#[test]
fn a_break_for_a_continue_is_rejected() {
    let (cfg, cert) = nested_loops();
    let swapped = with_exits(&cert, &|exit| match exit {
        Exit::Break(e) => Exit::Continue(e),
        Exit::Continue(e) => Exit::Break(e),
        other => other,
    });
    assert_eq!(rejected(&cfg, &[Rc::new(swapped)]), Clause::Edge);
}

#[test]
fn a_wrong_way_on_behind_a_loop_is_rejected() {
    let (cfg, cert) = nested_loops();
    let wrong = with_loops(&cert, &|form, body, _| Region::Loop {
        form,
        body: Rc::clone(body),
        after: After::Goto(5),
    });
    let clause = rejected(&cfg, &[Rc::new(wrong)]);
    assert!(matches!(clause, Clause::Edge | Clause::Pol), "{clause:?}");
}

/// The certificate says `break`, but in a `switch` that would not leave the
/// loop.
#[test]
fn a_break_inside_a_switch_is_rejected() {
    let (cfg, cert) = switch_in_a_loop();
    let out = edge(1, 1);
    let cert = with_exits(&cert, &|exit| match exit {
        Exit::Goto(e) if e == out => Exit::Break(e),
        other => other,
    });
    assert_eq!(rejected(&cfg, &[Rc::new(cert)]), Clause::Edge);
}

/// Statements that are not the certificate's: a `break` lost, and a loop that
/// lost its last block.
#[test]
fn an_emitter_that_drops_a_statement_is_rejected() {
    let (cfg, cert) = nested_loops();
    let good = emitted(&cfg, from_ref(&cert));
    let refused = |stmts: &[St]| {
        let error = check(&cfg, &tables(&cfg), from_ref(&cert), stmts);
        error.expect_err("a statement is gone").clause
    };
    let changed = |edit: &dyn Fn(&mut Vec<St>)| {
        let mut stmts = good.clone();
        let body = stmts.iter_mut().find_map(|s| match s {
            Stmt::Loop { body, .. } => Some(body),
            _ => None,
        });
        edit(body.expect("the outer loop"));
        stmts
    };

    let shorter = changed(&|body| assert_eq!(body.pop(), Some(Stmt::Body(4))));
    assert_eq!(refused(&shorter), Clause::Own);

    let without_break = changed(&|body| match &mut body[1] {
        Stmt::If { then_, .. } => assert_eq!(then_.pop(), Some(Stmt::Break)),
        other => panic!("{other:?}"),
    });
    assert_eq!(refused(&without_break), Clause::Own);
}

/// Control never gets there, but C has no such statement outside a loop, and in
/// a `switch` it would not be the loop's.
#[test]
fn an_unreached_jump_out_of_no_loop_is_rejected() {
    for after in [After::Break, After::Continue] {
        let (cfg, cert) = endless(after);
        assert_eq!(rejected(&cfg, &[cert]), Clause::Scope, "{after:?}");
    }
    let cfg = whole(&[Term::Br(1), switch_to(&[2, 3]), Term::Br(2), Term::Br(1)]);
    let in_a_switch = |after| {
        let arms = vec![
            Arm::Nested(repeats(after, [falls(2)])),
            Arm::Nested(falls(3)),
        ];
        let body = [Rc::new(Region::Switch { block: 1, arms })];
        all_of([falls(0), repeats(After::Flow, body)])
    };
    let want = "0 loop(1 switch(loop(2) continue | 3))";
    assert_shape(&cfg, &in_a_switch(After::Continue), want);
    assert_eq!(rejected(&cfg, &[in_a_switch(After::Break)]), Clause::Scope);
}

#[test]
fn a_form_without_its_test_is_refused() {
    let (cfg, cert) = endless(After::Flow);
    let stmts = emitted(&cfg, from_ref(&cert));
    for form in [LoopForm::While, LoopForm::DoWhile] {
        let tested = [formed(&cert, form)];
        let refused = materialize(&cfg, &tested, &tables(&cfg));
        assert_eq!(refused, Err(EmitError::BadForm(1)));
        let error = check(&cfg, &tables(&cfg), &tested, &stmts).expect_err("no test");
        assert_eq!(error.clause, Clause::Malformed);
    }
}

/// Also where it is the start of a loop, whose first block is asked for.
#[test]
fn a_sequence_of_nothing_is_refused() {
    let (cfg, _) = endless(After::Flow);
    let nothing = || Rc::new(Region::Sequence(vec![]));
    let around = Rc::new(Region::Sequence(vec![nothing(), falls(1)]));
    for body in [nothing(), around] {
        let cert = [Rc::new(Region::Loop {
            form: LoopForm::Forever,
            body,
            after: After::Flow,
        })];
        let refused = materialize(&cfg, &cert, &tables(&cfg));
        assert_eq!(refused, Err(EmitError::EmptySequence));
        let error = check(&cfg, &tables(&cfg), &cert, &[]).expect_err("nothing");
        assert_eq!(error.clause, Clause::Malformed, "{error:?}");
    }
}

#[test]
fn a_short_sequence_is_not_printed() {
    let cfg = whole(&[Term::Ret]);
    let refused = |items| {
        let cert = [Rc::new(Region::Sequence(items))];
        materialize(&cfg, &cert, &tables(&cfg)).expect_err("a short sequence")
    };
    assert_eq!(refused(vec![returns(0)]), EmitError::SequenceOfOne);
    assert_eq!(refused(vec![]), EmitError::EmptySequence);
}

#[test]
fn a_loop_that_goes_on_nowhere_is_not_printed() {
    let (cfg, cert) = endless(After::Goto(9));
    let refused = materialize(&cfg, from_ref(&cert), &tables(&cfg));
    assert_eq!(refused, Err(EmitError::MissingBlock(9)));
    let e = check(&cfg, &tables(&cfg), from_ref(&cert), &[]).expect_err("nowhere");
    assert_eq!(e.clause, Clause::Malformed, "{e:?}");
}

/// A certificate without a test, and a loop that asks one.
#[test]
fn a_test_the_certificate_does_not_have_is_rejected() {
    let (cfg, cert) = endless(After::Flow);
    let mut stmts = emitted(&cfg, from_ref(&cert));
    let Some(Stmt::Loop { test, .. }) = stmts.last_mut() else {
        panic!("{stmts:?}");
    };
    *test = LoopTest::While {
        cond: 1,
        negated: false,
    };
    let error = check(&cfg, &tables(&cfg), from_ref(&cert), &stmts).expect_err("a test");
    assert_eq!(error.clause, Clause::Eval);
}

// ---- loops with a test --------------------------------------------------------

/// `cert` with every loop in the form `form`.
fn formed(cert: &Region, form: LoopForm) -> Rc<Region> {
    Rc::new(with_loops(cert, &|_, body, after| Region::Loop {
        form,
        body: Rc::clone(body),
        after,
    }))
}

/// `0 loop(1 if(break) 2) 3 return`; `swapped` has the arms of block 1 the
/// other way round.
fn tested_at_the_top(swapped: bool) -> (Cfg, Rc<Region>) {
    let (test, asked) = match swapped {
        false => (Term::Cond(2, 3), asks(1, past(1, 0), leaves(1, 1))),
        true => (Term::Cond(3, 2), asks(1, leaves(1, 0), past(1, 1))),
    };
    let cfg = whole(&[Term::Br(1), test, Term::Br(1), Term::Ret]);
    let body = [asked, falls(2)];
    let cert = all_of([falls(0), repeats(After::Flow, body), returns(3)]);
    (cfg, cert)
}

fn tested_at_the_bottom() -> (Cfg, Rc<Region>) {
    let cfg = whole(&[Term::Br(1), Term::Br(2), Term::Cond(1, 3), Term::Ret]);
    let body = [falls(1), asks(2, past(2, 0), leaves(2, 1))];
    let cert = all_of([falls(0), repeats(After::Flow, body), returns(3)]);
    (cfg, cert)
}

#[test]
fn a_test_at_the_top_is_a_while() {
    for (swapped, want) in [
        (false, "0 while 1(2) 3 return"),
        (true, "0 while !1(2) 3 return"),
    ] {
        let (cfg, cert) = tested_at_the_top(swapped);
        let cert = formed(&cert, LoopForm::While);
        assert_shape_with(&cfg, &[1], &cert, want);
    }
}

#[test]
fn a_test_at_the_bottom_is_a_do() {
    let (cfg, cert) = tested_at_the_bottom();
    let cert = formed(&cert, LoopForm::DoWhile);
    assert_shape(&cfg, &cert, "0 do(1 2) while 2 3 return");
}

/// The one block of such a loop is its first and its last.
#[test]
fn a_block_that_repeats_itself_is_either_form() {
    let (cfg, cert) = repeating_itself();
    let first = formed(&cert, LoopForm::While);
    assert_shape_with(&cfg, &[0], &first, "while 0() 1 return");
    let last = formed(&cert, LoopForm::DoWhile);
    assert_shape(&cfg, &last, "do(0) while 0 1 return");
}

/// A `continue` of a `while` asks its test, and so does a jump to the label in
/// front of it.
#[test]
fn a_continue_in_a_while_starts_a_round() {
    let cfg = whole(&[
        Term::Br(1),
        Term::Cond(2, 4),
        Term::Cond(1, 3),
        Term::Br(1),
        Term::Ret,
    ]);
    let looped = |again: Exit| {
        let body = [
            asks(1, past(1, 0), leaves(1, 1)),
            asks(2, Arm::Transfer(again), past(2, 1)),
            falls(3),
        ];
        let cert = all_of([falls(0), repeats(After::Flow, body), returns(4)]);
        formed(&cert, LoopForm::While)
    };
    let continued = looped(Exit::Continue(edge(2, 0)));
    let want = "0 while 1(2 if(continue) 3) 4 return";
    assert_shape_with(&cfg, &[1], &continued, want);
    let jumped = looped(Exit::Goto(edge(2, 0)));
    let want = "0 L1: while 1(2 if(goto 1) 3) 4 return";
    assert_shape_with(&cfg, &[1], &jumped, want);
}

/// `while (c)` would lose the statements of the block that computes `c`.
#[test]
fn a_while_over_a_block_with_statements_is_rejected() {
    let (cfg, cert) = tested_at_the_top(false);
    let cert = [formed(&cert, LoopForm::While)];
    let lossy = materialize(&cfg, &cert, &tables_with_empty(&cfg, &[1])).expect("materialized");
    assert_eq!(shape(&lossy), "0 while 1(2) 3 return");
    let error = check(&cfg, &tables(&cfg), &cert, &lossy).expect_err("block 1 is lost");
    assert_eq!(error.clause, Clause::Own);
    let refused = materialize(&cfg, &cert, &tables(&cfg));
    assert_eq!(refused, Err(EmitError::BadForm(1)));
}

/// It would go to the test at the end and skip the block in front of it.
#[test]
fn a_continue_in_a_do_loop_is_rejected() {
    let cfg = whole(&[Term::Br(1), Term::Cond(1, 2), Term::Cond(1, 3), Term::Ret]);
    let looped = |again: Exit| {
        let body = [
            asks(1, Arm::Transfer(again), past(1, 1)),
            asks(2, past(2, 0), leaves(2, 1)),
        ];
        let cert = all_of([falls(0), repeats(After::Flow, body), returns(3)]);
        formed(&cert, LoopForm::DoWhile)
    };
    let continued = looped(Exit::Continue(edge(1, 0)));
    let stmts = emitted(&cfg, from_ref(&continued));
    assert_eq!(shape(&stmts), "0 do(1 if(continue) 2) while 2 3 return");
    assert_eq!(rejected(&cfg, &[continued]), Clause::Edge);
    assert!(!follows(&cfg, &stmts, 64));

    let jumped = looped(Exit::Goto(edge(1, 0)));
    let want = "0 L1: do(1 if(goto 1) 2) while 2 3 return";
    assert_shape(&cfg, &jumped, want);
}

/// Both loops of these tests with their statements, to be changed.
fn both_tested() -> [(Cfg, Rc<Region>, Tables<usize, usize>); 2] {
    let (top, while_) = tested_at_the_top(false);
    let (bottom, do_) = tested_at_the_bottom();
    let (at_top, at_bottom) = (tables_with_empty(&top, &[1]), tables(&bottom));
    [
        (top, formed(&while_, LoopForm::While), at_top),
        (bottom, formed(&do_, LoopForm::DoWhile), at_bottom),
    ]
}

/// The clause that refuses the statements of `cert` after `edit` of its loop.
fn refused_after(
    (cfg, cert, tables): &(Cfg, Rc<Region>, Tables<usize, usize>),
    edit: &dyn Fn(&mut LoopTest<usize>, &mut Vec<St>),
) -> Clause {
    let mut stmts = materialize(cfg, from_ref(cert), tables).expect("materialized");
    assert_eq!(check(cfg, tables, from_ref(cert), &stmts), Ok(()));
    let looped = stmts.iter_mut().find_map(|s| match s {
        Stmt::Loop { test, body } => Some((test, body)),
        _ => None,
    });
    let (test, body) = looped.expect("a loop");
    edit(test, body);
    let error = check(cfg, tables, from_ref(cert), &stmts);
    error.expect_err("the loop is another one").clause
}

fn asked(test: &mut LoopTest<usize>) -> (&mut usize, &mut bool) {
    match test {
        LoopTest::While { cond, negated } | LoopTest::DoWhile { cond, negated } => (cond, negated),
        LoopTest::Forever => panic!("no test"),
    }
}

#[test]
fn a_test_with_the_wrong_polarity_is_rejected() {
    for program in &both_tested() {
        let flipped = refused_after(program, &|test, _| {
            let negated = asked(test).1;
            *negated = !*negated;
        });
        assert_eq!(flipped, Clause::Pol, "{:?}", program.1);
    }
}

#[test]
fn a_loop_that_asks_another_test_is_rejected() {
    for program in &both_tested() {
        let of_another_block = refused_after(program, &|test, _| *asked(test).0 = 0);
        assert_eq!(of_another_block, Clause::Pol, "{:?}", program.1);
        let elsewhere = refused_after(program, &|test, _| {
            *test = match *test {
                LoopTest::While { cond, negated } => LoopTest::DoWhile { cond, negated },
                LoopTest::DoWhile { cond, negated } => LoopTest::While { cond, negated },
                LoopTest::Forever => panic!("no test"),
            }
        });
        assert_eq!(elsewhere, Clause::Eval, "{:?}", program.1);
        let nowhere = refused_after(program, &|test, _| *test = LoopTest::Forever);
        assert_eq!(nowhere, Clause::Eval, "{:?}", program.1);
    }
}

/// The last block of a `while` that is lost, that of a `do` in front of its
/// test, and a statement too many in each.
#[test]
fn a_tested_loop_with_another_body_is_rejected() {
    for program in &both_tested() {
        let shorter = refused_after(program, &|_, body| {
            assert_eq!(body.pop(), Some(Stmt::Body(2)));
        });
        assert_eq!(shorter, Clause::Own, "{:?}", program.1);
        let longer = refused_after(program, &|_, body| body.push(Stmt::Body(2)));
        assert_eq!(longer, Clause::Own, "{:?}", program.1);
    }
}

/// Each has block 1 in a loop, but it does more than decide between going on and
/// leaving, or does not stand where the form asks it.
#[test]
fn a_test_that_does_not_fit_the_form_is_refused() {
    let looped = |terms: &[Term], body: Vec<Rc<Region>>| {
        let last = returns(terms.len() - 1);
        let cert = all_of([falls(0), repeats(After::Flow, body), last]);
        (whole(terms), cert)
    };
    // `if (c) { 2; break; }`.
    let exit = Exit::Break(edge(2, 0));
    let leaves_through_2 = Arm::Nested(Rc::new(Region::Basic { block: 2, exit }));
    let through_a_block = looped(
        &[Term::Br(1), Term::Cond(2, 1), Term::Br(3), Term::Ret],
        vec![asks(1, leaves_through_2, past(1, 1))],
    );
    // `if (c) break; else goto 1;`.
    let by_a_jump = looped(
        &[Term::Br(1), Term::Cond(2, 1), Term::Ret],
        vec![asks(1, leaves(1, 0), goto(1, 1))],
    );
    let both = [LoopForm::While, LoopForm::DoWhile];
    let (at_the_top, at_the_bottom) = (tested_at_the_top(false), tested_at_the_bottom());
    let cases = [
        (through_a_block, &both[..]),
        (by_a_jump, &both[..]),
        (at_the_top, &both[1..]),
        (at_the_bottom, &both[..1]),
    ];
    for ((cfg, cert), forms) in &cases {
        let tables = tables_with_empty(cfg, &[1, 2]);
        let as_forever = materialize(cfg, from_ref(cert), &tables).expect("materialized");
        let good = check(cfg, &tables, from_ref(cert), &as_forever);
        assert_eq!(good, Ok(()), "{cert:?}");
        for &form in *forms {
            let cert = [formed(cert, form)];
            let refused = materialize(cfg, &cert, &tables);
            assert_eq!(refused, Err(EmitError::BadForm(1)), "{cert:?}");
            let error = check(cfg, &tables, &cert, &as_forever).expect_err("no such form");
            assert_eq!(error.clause, Clause::Malformed, "{cert:?}");
        }
    }
}

#[test]
fn a_table_that_does_not_say_which_bodies_are_empty_is_rejected() {
    let (cfg, cert) = tested_at_the_top(false);
    let stmts = emitted(&cfg, from_ref(&cert));
    let mut short = tables(&cfg);
    short.empty.pop();
    let error = check(&cfg, &short, from_ref(&cert), &stmts).expect_err("one is missing");
    assert_eq!(error.clause, Clause::Prov);
}

// ---- random programs with loops ----------------------------------------------

/// What a program has in it.
#[derive(Default)]
struct Seen {
    loops: bool,
    nested_loops: bool,
    switch_in_loop: bool,
    breaks: bool,
    continues: bool,
    whiles: bool,
    do_whiles: bool,
}

impl Seen {
    fn look(&mut self, list: &[St], in_loop: bool) {
        for stmt in list {
            match stmt {
                Stmt::Loop { test, body } => {
                    self.loops = true;
                    self.whiles |= matches!(test, LoopTest::While { .. });
                    self.do_whiles |= matches!(test, LoopTest::DoWhile { .. });
                    self.nested_loops |= in_loop;
                    self.look(body, true);
                }
                Stmt::If { then_, else_, .. } => {
                    self.look(then_, in_loop);
                    self.look(else_, in_loop);
                }
                Stmt::Switch { cases, .. } => {
                    self.switch_in_loop |= in_loop;
                    cases.iter().for_each(|case| self.look(&case.body, in_loop));
                }
                Stmt::Break => self.breaks = true,
                Stmt::Continue => self.continues = true,
                _ => {}
            }
        }
    }
}

#[test]
fn every_random_program_is_accepted_and_runs_like_its_graph() {
    let mut rng = Rng(0x0123_4567_89AB_CDEF);
    let (mut with_loop, mut with_break_and_continue) = (0, 0);
    let (mut nested_loops, mut with_switch_in_loop) = (0, 0);
    let (mut whiles, mut do_whiles) = (0, 0);
    for round in 0..2_000 {
        let (cfg, cert, empty) = random_program(&mut rng, 3 + round % 12);
        let tables = tables_with_empty(&cfg, &empty);
        let stmts = materialize(&cfg, from_ref(&cert), &tables).expect("materialized");
        let verdict = check(&cfg, &tables, from_ref(&cert), &stmts);
        assert_eq!(verdict, Ok(()), "{} for {cfg:?}", shape(&stmts));
        assert!(follows(&cfg, &stmts, 24), "{} for {cfg:?}", shape(&stmts));
        let mut seen = Seen::default();
        seen.look(&stmts, false);
        with_loop += usize::from(seen.loops);
        with_break_and_continue += usize::from(seen.breaks && seen.continues);
        nested_loops += usize::from(seen.nested_loops);
        with_switch_in_loop += usize::from(seen.switch_in_loop);
        whiles += usize::from(seen.whiles);
        do_whiles += usize::from(seen.do_whiles);
    }
    let counts = format!(
        "{with_loop} loop, {with_break_and_continue} break and continue, \
         {nested_loops} nested, {with_switch_in_loop} switch in loop, \
         {whiles} while, {do_whiles} do"
    );
    println!("{counts}");
    assert!(
        with_loop > 800
            && with_break_and_continue > 200
            && nested_loops > 100
            && with_switch_in_loop > 100,
        "{counts}"
    );
    assert!(whiles > 100 && do_whiles > 100, "{counts}");
}

/// `cert` with one way out of a block, the form of one loop, or the way on behind
/// it changed.
fn one_changed(rng: &mut Rng, cfg: &Cfg, cert: &Region) -> Region {
    let loops = Cell::new(0);
    with_loops(cert, &|_, body, _| {
        loops.set(loops.get() + 1);
        body.as_ref().clone()
    });
    let kind = rng.below(4);
    if loops.get() > 0 && rng.below(4) == 0 {
        let (chosen, to) = (rng.below(loops.get()), rng.below(cfg.n()));
        let other = [After::Flow, After::Goto(to), After::Break, After::Continue][kind];
        let another = [LoopForm::Forever, LoopForm::While, LoopForm::DoWhile][rng.below(3)];
        let changes_the_form = rng.below(2) == 0;
        let at = Cell::new(0);
        return with_loops(cert, &|form, body, after| {
            let (form, after) = match at.replace(at.get() + 1) == chosen {
                true if changes_the_form => (another, after),
                true => (form, other),
                false => (form, after),
            };
            Region::Loop {
                form,
                body: Rc::clone(body),
                after,
            }
        });
    }
    let chosen = cfg.all_edges()[rng.below(cfg.all_edges().len())];
    with_exits(cert, &|exit| {
        let (Exit::Fallthrough(e)
        | Exit::Goto(e)
        | Exit::Break(e)
        | Exit::Continue(e)
        | Exit::Leave(e)) = exit;
        match (e == chosen, kind) {
            (false, _) => exit,
            (_, 0) => Exit::Fallthrough(e),
            (_, 1) => Exit::Goto(e),
            (_, 2) => Exit::Break(e),
            _ => Exit::Continue(e),
        }
    })
}

#[test]
fn what_the_checker_accepts_runs_like_the_graph() {
    let mut rng = Rng(0xDEAD_10CC_ABCD_EF01);
    let (mut accepted, mut refused) = (0, 0);
    for round in 0..4_000 {
        let (cfg, cert, empty) = random_program(&mut rng, 3 + round % 12);
        let changed = Rc::new(one_changed(&mut rng, &cfg, &cert));
        if changed == cert {
            continue;
        }
        // Two arms left out are no statement at all, and a loop may not fit its
        // new form.
        let tables = tables_with_empty(&cfg, &empty);
        let Ok(stmts) = materialize(&cfg, from_ref(&changed), &tables) else {
            continue;
        };
        match check(&cfg, &tables, from_ref(&changed), &stmts) {
            Ok(()) => {
                accepted += 1;
                assert!(follows(&cfg, &stmts, 32), "{} for {cfg:?}", shape(&stmts));
            }
            Err(_) => refused += 1,
        }
    }
    println!("{accepted} accepted, {refused} refused");
    assert!(accepted > 50 && refused > 1_000, "{accepted} / {refused}");
}
