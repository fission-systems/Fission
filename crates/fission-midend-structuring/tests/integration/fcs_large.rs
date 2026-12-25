//! FCS on graphs larger than a machine word has bits: the graph, the emitter
//! and the checker have no limit of their own.

use std::rc::Rc;
use std::slice::from_ref;

use fission_midend_core::ir::{NirType, StmtOrigin};
use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr};
use fission_midend_structuring::fcs::cert::{Arm, Edge, Exit, Region};
use fission_midend_structuring::fcs::cfg::{Cfg, Decline, Term};
use fission_midend_structuring::fcs::check::{Clause, check};
use fission_midend_structuring::fcs::check_view::check_view;
use fission_midend_structuring::fcs::dispatch::{Original, Widths};
use fission_midend_structuring::fcs::emit::{Stmt, materialize};
use fission_midend_structuring::fcs::seed::all_gotos;
use fission_midend_structuring::fcs::view::{EdgeReturns, HostTables, HostTerm, View, rewrite};

use crate::fcs::Rng;
use crate::fcs_run::{follows, tables};
use crate::virtual_goto_soundness::assign_const;

/// Run `f` where a recursion per block would not fit.
fn on_a_small_stack(f: impl FnOnce() + Send + 'static) {
    let thread = std::thread::Builder::new().stack_size(2 << 20).spawn(f);
    thread.expect("a thread").join().expect("no panic");
}

#[test]
fn a_switch_may_have_more_than_256_arms() {
    let returns = (1..=300).map(|_| Term::Ret);
    let terms = std::iter::once(Term::switch(1..=300)).chain(returns);
    let cfg = Cfg::new(terms.collect()).expect("admitted");
    let tables = tables(&cfg);
    let arm = |b| Arm::Nested(Rc::new(Region::Return(b)));
    let cert = Rc::new(Region::Switch {
        block: 0,
        arms: (1..=300).map(arm).collect(),
    });
    let stmts = materialize(&cfg, from_ref(&cert), &tables).expect("materialized");
    assert_eq!(check(&cfg, &tables, from_ref(&cert), &stmts), Ok(()));
    assert!(follows(&cfg, &stmts, 600));
    assert_eq!(cfg.edge_target(Edge { src: 0, slot: 299 }), Some(300));
    assert_eq!(cfg.edge_target(Edge { src: 0, slot: 300 }), None);

    // Two arms whose slots are equal modulo 256.
    let mut swapped = stmts;
    let Some(Stmt::Switch { cases, .. }) = swapped.last_mut() else {
        panic!("the switch is last");
    };
    let (low, high) = cases.split_at_mut(261);
    std::mem::swap(&mut low[5].body, &mut high[0].body);
    let e = check(&cfg, &tables, from_ref(&cert), &swapped).expect_err("two arms exchanged");
    assert_eq!(e.clause, Clause::Own, "{e:?}");
}

/// `if`/`else` after `if`/`else`, three blocks each, and a `return`.
fn diamonds(count: usize) -> Cfg {
    let one = |i: usize| {
        let b = 3 * i;
        [Term::Cond(b + 1, b + 2), Term::Br(b + 3), Term::Br(b + 3)]
    };
    let terms = (0..count).flat_map(one).chain([Term::Ret]);
    Cfg::new(terms.collect()).expect("admitted")
}

#[test]
fn four_thousand_blocks_are_checked_as_jumps() {
    on_a_small_stack(|| {
        let cfg = diamonds(1_365);
        assert_eq!(cfg.n(), 4_096);
        let (tables, cert) = (tables(&cfg), all_gotos(&cfg));
        let stmts = materialize(&cfg, &cert, &tables).expect("materialized");
        assert_eq!(check(&cfg, &tables, &cert, &stmts), Ok(()));
        assert!(follows(&cfg, &stmts, 4));

        // Without the label of a block past the 64th.
        let mut unlabeled = stmts;
        unlabeled.retain(|s| *s != Stmt::Label(4_000));
        let e = check(&cfg, &tables, &cert, &unlabeled).expect_err("no label");
        assert_eq!(e.clause, Clause::Scope, "{e:?}");
    });
}

/// `count` blocks in a row, each running into the next, and a `return`.
fn straight(count: usize) -> (Cfg, Rc<Region>) {
    let next = (1..=count).map(Term::Br);
    let cfg = Cfg::new(next.chain([Term::Ret]).collect()).expect("admitted");
    let falls = |block| {
        let exit = Exit::Fallthrough(Edge {
            src: block,
            slot: 0,
        });
        Rc::new(Region::Basic { block, exit })
    };
    let items = (0..count).map(falls);
    let items = items.chain([Rc::new(Region::Return(count))]).collect();
    (cfg, Rc::new(Region::Sequence(items)))
}

/// `if (..) { if (..) { .. } }`, `depth` of them, and a `return`.
fn nested_ifs(depth: usize) -> (Cfg, Rc<Region>) {
    let last = depth + 1;
    let tests = (1..=depth).map(|inner| Term::Cond(inner, last));
    let terms = tests.chain([Term::Br(last), Term::Ret]);
    let cfg = Cfg::new(terms.collect()).expect("admitted");
    let falls = |src, slot| Exit::Fallthrough(Edge { src, slot });
    let innermost = Region::Basic {
        block: depth,
        exit: falls(depth, 0),
    };
    let around = |inner, block| Region::Conditional {
        block,
        t: Arm::Nested(Rc::new(inner)),
        f: Arm::Transfer(falls(block, 1)),
    };
    let ifs = (0..depth).rev().fold(innermost, around);
    let items = vec![Rc::new(ifs), Rc::new(Region::Return(last))];
    (cfg, Rc::new(Region::Sequence(items)))
}

#[test]
fn a_deep_or_long_program_does_not_exhaust_the_stack() {
    for program in [|| straight(100_000), || nested_ifs(64)] {
        on_a_small_stack(move || {
            let (cfg, cert) = program();
            let tables = tables(&cfg);
            let stmts = materialize(&cfg, from_ref(&cert), &tables).expect("materialized");
            assert_eq!(check(&cfg, &tables, from_ref(&cert), &stmts), Ok(()));
            drop(stmts);
            drop(cert);
        });
    }
}

/// The order a recursive walk gives, true edge first.
fn recursive_rpo(cfg: &Cfg) -> Vec<usize> {
    fn walk(cfg: &Cfg, b: usize, seen: &mut Vec<usize>, post: &mut Vec<usize>) {
        seen.push(b);
        for x in cfg.term(b).targets() {
            if !seen.contains(&x) {
                walk(cfg, x, seen, post);
            }
        }
        post.push(b);
    }
    let (mut seen, mut post) = (Vec::new(), Vec::new());
    walk(cfg, 0, &mut seen, &mut post);
    post.reverse();
    post
}

#[test]
fn reverse_postorder_is_that_of_the_recursive_walk() {
    let mut rng = Rng(0x3C6E_F372_FE94_F82B);
    for round in 0..400 {
        let n = 2 + round % 90;
        // Every block leads to the next one, and some anywhere else.
        let terms = (0..n).map(|b| {
            let (x, y) = (rng.below(n), rng.below(n));
            match rng.below(4) {
                _ if b + 1 == n => Term::Ret,
                0 if x != b + 1 => Term::Cond(x, b + 1),
                1 if x != b + 1 => Term::Cond(b + 1, x),
                2 if x != b + 1 => Term::switch([x, y, b + 1]),
                _ => Term::Br(b + 1),
            }
        });
        let cfg = Cfg::whole(terms.collect(), vec![0]).expect("admitted");
        assert_eq!(cfg.rpo(), recursive_rpo(&cfg), "{cfg:?}");
    }
    on_a_small_stack(|| {
        let next = |b: usize| {
            if b == 200_000 {
                Term::Ret
            } else {
                Term::Br(b + 1)
            }
        };
        let cfg = Cfg::new((0..=200_000).map(next).collect()).expect("admitted");
        assert!(cfg.rpo().into_iter().eq(0..=200_000));
    });
}

/// The slots of a `switch` are the places in its list, so the list has one
/// order.
#[test]
fn a_switch_lists_its_targets_once_and_ascending() {
    assert_eq!(Term::switch([3, 1, 2, 1]), Term::Switch([1, 2, 3].into()));
    for listed in [[2, 1], [1, 1]] {
        let terms = vec![Term::Switch(listed.into()), Term::Ret, Term::Ret];
        assert_eq!(Cfg::new(terms).unwrap_err(), Decline::BadTarget);
    }
}

/// `x == 0`, `x == 1` and so on, `count` of them, each asked when the one before
/// it said no. The answers lead to two `return`s in turn, no answer to a third.
/// Each comparison also assigns a variable that nothing reads.
fn comparisons(count: usize) -> (Cfg, HostTables) {
    let asked = |b: usize| Term::Cond(count + b % 2, if b + 1 < count { b + 1 } else { count + 2 });
    let terms = (0..count).map(asked);
    let cfg = Cfg::new(terms.chain([Term::Ret, Term::Ret, Term::Ret]).collect());
    let is = |b: usize| PreHirExpr::Binary {
        op: PreHirBinaryOp::Eq,
        lhs: Box::new(PreHirExpr::Var("x".into())),
        rhs: Box::new(PreHirExpr::Const(
            b as i64,
            NirType::Int {
                bits: 32,
                signed: false,
            },
        )),
        ty: NirType::Bool,
    };
    let term = |b: usize| match b < count {
        true => HostTerm::Cond(is(b), StmtOrigin::NONE),
        false => HostTerm::Ret(None, StmtOrigin::NONE),
    };
    let body = |b: usize| match b < count {
        true => vec![assign_const(&format!("t{b}"), 1)],
        false => vec![],
    };
    let n = count + 3;
    let tables = HostTables {
        bodies: (0..n).map(body).collect(),
        terms: (0..n).map(|b| Some(term(b))).collect(),
        cases: vec![None; n],
        empty: (0..n).map(|b| b >= count).collect(),
    };
    (cfg.expect("admitted"), tables)
}

/// The view of [`comparisons`], which is one `switch`.
fn viewed(count: usize, then: impl FnOnce(Original, &View)) {
    let (cfg, tables) = comparisons(count);
    let from = Original {
        cfg: &cfg,
        tables: &tables,
        own: &EdgeReturns::new(),
        computes_only: &vec![true; cfg.n()],
        widths: &Widths::new(),
    };
    let view = rewrite(from).expect("a view");
    assert_eq!(view.blocks, [0, count, count + 1, count + 2]);
    let listed = view.tables.cases[0].as_ref().map(|t| t.values.len());
    assert_eq!(listed, Some(count));
    then(from, &view);
}

#[test]
fn four_thousand_comparisons_in_a_row() {
    on_a_small_stack(|| {
        viewed(4_096, |from, view| {
            assert_eq!(check_view(from, view), Ok(()));
        });
        // So many that even a small frame for each would not fit.
        viewed(50_000, |_, _| {});
    });
}
