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
use fission_midend_structuring::fcs::emit::{CaseTable, Stmt, materialize};
use fission_midend_structuring::fcs::seed::all_gotos;
use fission_midend_structuring::fcs::view::{EdgeReturns, HostTables, HostTerm, rewrite};

use crate::fcs::Rng;
use crate::fcs_run::{follows, tables};
use crate::virtual_goto_soundness::assign_const;

/// Run `f` where a recursion per block would not fit.
pub fn on_a_small_stack(f: impl FnOnce() + Send + 'static) {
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
        let (tables, cert) = (tables(&cfg), all_gotos(&cfg, cfg.n()));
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

fn compares(op: PreHirBinaryOp, value: usize) -> HostTerm {
    let u32_ty = NirType::Int {
        bits: 32,
        signed: false,
    };
    let test = PreHirExpr::Binary {
        op,
        lhs: Box::new(PreHirExpr::Var("x".into())),
        rhs: Box::new(PreHirExpr::Const(value as i64, u32_ty)),
        ty: NirType::Bool,
    };
    HostTerm::Cond(test, StmtOrigin::NONE)
}

/// `tests` and then `returns` blocks that return; each test also assigns a
/// variable that nothing reads.
fn deciding(tests: Vec<(HostTerm, Term)>, returns: usize) -> (Cfg, HostTables) {
    let (count, n) = (tests.len(), tests.len() + returns);
    let (mut terms, mut ways): (Vec<_>, Vec<_>) = tests
        .into_iter()
        .map(|(test, way)| (Some(test), way))
        .unzip();
    terms.resize(n, Some(HostTerm::Ret(None, StmtOrigin::NONE)));
    ways.resize(n, Term::Ret);
    let body = |b: usize| match b < count {
        true => vec![assign_const(&format!("t{b}"), 1)],
        false => vec![],
    };
    let tables = HostTables {
        bodies: (0..n).map(body).collect(),
        terms,
        cases: vec![None; n],
        empty: (0..n).map(|b| b >= count).collect(),
        can_leave: (0..n).map(|b| b >= count).collect(),
    };
    (Cfg::new(ways).expect("admitted"), tables)
}

/// `x == 0`, `x == 1` and so on, `count` of them, each asked when the one before
/// it said no. The answers lead to two `return`s in turn, no answer to a third.
fn in_a_row(count: usize) -> (Cfg, HostTables) {
    let next = |b: usize| if b + 1 < count { b + 1 } else { count + 2 };
    let asked = |b: usize| {
        let way = Term::Cond(count + b % 2, next(b));
        (compares(PreHirBinaryOp::Eq, b), way)
    };
    deciding((0..count).map(asked).collect(), 3)
}

/// A balanced tree of `x < k` that tells `1 << depth` values apart. They lead to
/// two `return`s in turn.
fn balanced(depth: u32) -> (Cfg, HostTables) {
    let count = (1 << depth) - 1;
    let to = |b: usize| {
        if b < count {
            b
        } else {
            count + (b - count) % 2
        }
    };
    let asked = |b: usize| {
        let level = (b + 1).ilog2();
        let place = b + 1 - (1 << level);
        let middle = (2 * place + 1) << (depth - level - 1);
        let way = Term::Cond(to(2 * b + 1), to(2 * b + 2));
        (compares(PreHirBinaryOp::Lt, middle), way)
    };
    deciding((0..count).map(asked).collect(), 2)
}

/// The blocks of the view, which is right, and how many values its first block
/// lists if that is a `switch`.
fn viewed((cfg, tables): &(Cfg, HostTables)) -> (Vec<usize>, Option<usize>) {
    let from = Original {
        cfg,
        tables,
        own: &EdgeReturns::new(),
        computes_only: &vec![true; cfg.n()],
        widths: &Widths::from([("x".to_string(), 32)]),
    };
    let view = rewrite(from).expect("a view");
    assert_eq!(check_view(from, &view), Ok(()));
    let listed = view.tables.cases[0].as_ref().map(|t| t.values.len());
    (view.blocks, listed)
}

/// Far too many for a `switch`, and for a stack frame each.
#[test]
fn four_thousand_comparisons_in_a_row() {
    on_a_small_stack(|| {
        for count in [4_096, 50_000] {
            let (blocks, listed) = viewed(&in_a_row(count));
            assert!(blocks.into_iter().eq(0..count + 3));
            assert_eq!(listed, None);
        }
    });
}

/// 361 in a row are 65,341 deep in all and 362 are 65,703. None of the shorter
/// rows inside a row that is too long becomes a `switch` either.
#[test]
fn a_row_of_comparisons_is_a_switch_up_to_a_bound() {
    let (blocks, listed) = viewed(&in_a_row(361));
    assert_eq!((blocks, listed), (vec![0, 361, 362, 363], Some(361)));
    let (blocks, listed) = viewed(&in_a_row(362));
    assert!(blocks.into_iter().eq(0..365));
    assert_eq!(listed, None);
}

#[test]
fn a_balanced_tree_of_many_comparisons_is_a_switch() {
    for depth in [9, 12] {
        let count = (1 << depth) - 1;
        let (blocks, listed) = viewed(&balanced(depth));
        assert_eq!(blocks, [0, count, count + 1]);
        assert_eq!(listed, Some(1 << (depth - 1)));
    }
    let (blocks, _) = viewed(&balanced(13));
    assert_eq!(blocks.len(), (1 << 13) + 1);
}

/// The table at the end of a row that is too long is still a `switch`: it is
/// one by itself.
#[test]
fn a_table_behind_a_long_row_is_still_a_switch() {
    let (cfg, mut tables) = in_a_row(500);
    let mut ways: Vec<Term> = (0..cfg.n()).map(|b| cfg.term(b)).collect();
    ways[499] = Term::switch([501, 502]);
    let selector = PreHirExpr::Var("x".into());
    tables.terms[499] = Some(HostTerm::Switch(selector, StmtOrigin::NONE));
    tables.cases[499] = Some(CaseTable::new(vec![(499, 501)], Some(502)));
    let cfg = Cfg::new(ways).expect("admitted");
    let (blocks, listed) = viewed(&(cfg, tables));
    assert_eq!((blocks.len(), listed), (503, None));
}
