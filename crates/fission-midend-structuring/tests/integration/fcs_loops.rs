//! FCS on graphs with cycles and with several entries (ADR 0038): what the
//! graph admits, the certificate as one region per entry, and the checker's
//! rules for it. Accepted programs are also run (`fcs_run`).

use std::rc::Rc;

use fission_midend_structuring::fcs::cert::{Edge, Exit, Region};
use fission_midend_structuring::fcs::cfg::{Cfg, Decline, Term};
use fission_midend_structuring::fcs::chart::{Config, Outcome, plan};
use fission_midend_structuring::fcs::check::{Clause, check};
use fission_midend_structuring::fcs::emit::{Stmt, materialize};
use fission_midend_structuring::fcs::seed::all_gotos;

use crate::fcs::Rng;
use crate::fcs_run::{St, follows, shape, tables};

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
                5 => Term::Switch(1 << x | 1 << y | 1 << target(rng, b)),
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
        let cert = all_gotos(&cfg);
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
    let good = emitted(&cfg, &all_gotos(&cfg));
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
    let first = Region::Sequence(falls(0), Rc::new(Region::Return(2)));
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
    let joined = Rc::new(Region::Sequence(first.clone(), second.clone()));
    assert_eq!(rejected(&cfg, &[joined]), Clause::Malformed);
    assert_eq!(rejected(&cfg, &[second, first]), Clause::Edge);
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
    let cert = all_gotos(&cfg);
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
