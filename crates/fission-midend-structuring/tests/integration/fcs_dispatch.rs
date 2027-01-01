//! `switch`es of the FCS view (ADR 0038, P2) over a mock `StructuringHost`:
//! blocks that compare one value with constants, and jump tables.
//!
//! The CFG is run on a value of `x`, and so is the emitted body, by an
//! interpreter that shares no code with either the recognizer or the checker.

use std::collections::{BTreeMap, BTreeSet};

use fission_midend_core::ir::{
    DispatcherCaseMapSource, DispatcherLegality, DispatcherProofScope, DispatcherProofUnit,
    NirType, StmtOrigin,
};
use fission_midend_prehir::{
    PreHirBinaryOp as Op, PreHirExpr, PreHirLValue, PreHirStmt, PreHirUnaryOp,
};
use fission_midend_structuring::block_label;
use fission_midend_structuring::fcs::cfg::{Cfg, Term};
use fission_midend_structuring::fcs::check::Clause;
use fission_midend_structuring::fcs::check_view::check_view;
use fission_midend_structuring::fcs::dispatch::{Original, Widths};
use fission_midend_structuring::fcs::emit::{CaseTable, Tables};
use fission_midend_structuring::fcs::host::{
    HostConfig, HostDecline, HostOutcome, structure_by_fcs_detailed,
};
use fission_midend_structuring::fcs::view::{EdgeReturns, HostTables, HostTerm, View, rewrite};
use fission_midend_structuring::host::StructuringHost;
use fission_midend_structuring::linear_types::LoweredTerminator;

use super::virtual_goto_soundness::{MockVirtualGotoHost, assign_const};

const U32: NirType = NirType::Int {
    bits: 32,
    signed: false,
};

/// One block. All but `Do`, `Ret` and `Busy` have no effect.
#[derive(Clone, Debug)]
enum B {
    /// `b<i> = i`, then on.
    Do(usize),
    /// `b<i> = i`, then `return`.
    Ret,
    /// `if ((x + add) op k)`.
    Test(Op, i64, i64, usize, usize),
    /// The same, as `t<i> = (x + add) op k; if (t<i>)`.
    Named(Op, i64, i64, usize, usize),
    /// `b<i> = i`, then a test.
    Busy(Op, i64, usize, usize),
    /// A jump table: block of each value from `min` on, and the default.
    Table(i64, Vec<usize>, Option<usize>),
}

fn var(name: &str) -> PreHirExpr {
    PreHirExpr::Var(name.into())
}

fn binary(op: Op, lhs: PreHirExpr, k: i64, ty: NirType) -> PreHirExpr {
    PreHirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(PreHirExpr::Const(k, U32)),
        ty,
    }
}

fn test(op: Op, add: i64, k: i64) -> PreHirExpr {
    test_name("x", (op, add, k))
}

/// `name + add op k`. The host states no type for a zero a value is tested
/// against.
fn test_name(name: &str, (op, add, k): (Op, i64, i64)) -> PreHirExpr {
    let lhs = match add {
        0 => var(name),
        _ => binary(Op::Add, var(name), add, U32),
    };
    let mut test = binary(op, lhs, k, NirType::Bool);
    if let (0, 0, PreHirExpr::Binary { rhs, .. }) = (add, k, &mut test) {
        **rhs = PreHirExpr::Const(0, NirType::Unknown);
    }
    test
}

fn declared(names: &[(&str, u32)]) -> Widths {
    let of = names.iter().map(|&(name, bits)| (name.to_string(), bits));
    of.collect()
}

fn assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        origin: StmtOrigin::NONE,
        lhs: PreHirLValue::Var(name.into()),
        rhs,
    }
}

fn addr(b: usize) -> u64 {
    0x1000 + 0x10 * b as u64
}

fn table_terminator(min: i64, to: &[usize], default: Option<usize>) -> LoweredTerminator {
    let cases = (min..).zip(to).map(|(value, &b)| (value, addr(b)));
    let proof = DispatcherProofUnit {
        selector_expr: "x".into(),
        rendered_selector_expr: None,
        candidate_targets: to.iter().map(|&b| addr(b)).collect(),
        recovered_cases: cases.collect(),
        selector_cardinality: to.len(),
        target_cardinality: to.len(),
        case_map_source: DispatcherCaseMapSource::JumpTableRecovered,
        default_target: default.map(addr),
        guard_set: vec![],
        follow_block: None,
        normalization: None,
        legality_witness: Some(DispatcherLegality {
            follow_block: None,
            postdom_ok: true,
            side_effect_free_selector: true,
            ordinal_domain_complete: true,
            shared_tail_conflict: false,
            valid: true,
        }),
        proof_scope: DispatcherProofScope::TerminatorLocal,
        proof_complete: true,
        failure_family: None,
    };
    LoweredTerminator::Switch {
        expr: var("x"),
        targets: to.iter().map(|&b| addr(b)).collect(),
        default_target: default.map(addr),
        min_val: min,
        proof: Some(proof),
        origin: StmtOrigin::NONE,
    }
}

fn host_of(blocks: &[B]) -> MockVirtualGotoHost {
    let mark = |b: usize| assign_const(&format!("b{b}"), b as i64);
    let (mut succ, mut stmts, mut terms) = (vec![], vec![], vec![]);
    for (b, block) in blocks.iter().enumerate() {
        let (body, term, to) = match block {
            B::Do(x) => (vec![mark(b)], LoweredTerminator::Goto(addr(*x)), vec![*x]),
            B::Ret => (
                vec![mark(b)],
                LoweredTerminator::Return(None, StmtOrigin::NONE),
                vec![],
            ),
            B::Test(op, add, k, t, f) => {
                (vec![], branch(test(*op, *add, *k), *t, *f), vec![*t, *f])
            }
            B::Named(op, add, k, t, f) => {
                let (copy, flag) = (format!("c{b}"), format!("t{b}"));
                let test = test_name(&copy, (*op, *add, *k));
                (
                    vec![assign(&copy, var("x")), assign(&flag, test)],
                    branch(var(&flag), *t, *f),
                    vec![*t, *f],
                )
            }
            B::Busy(op, k, t, f) => (
                vec![mark(b)],
                branch(test(*op, 0, *k), *t, *f),
                vec![*t, *f],
            ),
            B::Table(min, to, default) => {
                let all: BTreeSet<usize> = to.iter().chain(default).copied().collect();
                (
                    vec![],
                    table_terminator(*min, to, *default),
                    all.into_iter().collect(),
                )
            }
        };
        succ.push(to);
        stmts.push(body);
        terms.push(term);
    }
    let addrs = (0..blocks.len()).map(addr).collect();
    let mut host = MockVirtualGotoHost::new(succ, addrs, stmts, terms);
    host.computing_blocks = (0..blocks.len())
        .filter(|&b| matches!(blocks[b], B::Named(..) | B::Table(..) | B::Test(..)))
        .collect();
    host.variable_bits = Some(32);
    host
}

fn branch(cond: PreHirExpr, t: usize, f: usize) -> LoweredTerminator {
    LoweredTerminator::Cond {
        origin: StmtOrigin::NONE,
        cond,
        true_target: addr(t),
        false_target: Some(addr(f)),
    }
}

// ---- running both ----------------------------------------------------------

fn compare(op: Op, a: u32, b: u32) -> bool {
    match op {
        Op::Eq => a == b,
        Op::Ne => a != b,
        Op::Lt => a < b,
        Op::Le => a <= b,
        Op::Gt => a > b,
        Op::Ge => a >= b,
        Op::SLt => (a as i32) < b as i32,
        Op::SLe => a as i32 <= b as i32,
        Op::SGt => a as i32 > b as i32,
        Op::SGe => a as i32 >= b as i32,
        other => panic!("not a comparison: {other:?}"),
    }
}

/// The marked blocks the CFG visits for `x`; `None` when a table does not list
/// the value.
fn cfg_trace(blocks: &[B], x: u32) -> Option<Vec<usize>> {
    let (mut out, mut b) = (vec![], 0);
    let holds = |op: Op, add: i64, k: i64| compare(op, x.wrapping_add(add as u32), k as u32);
    loop {
        match &blocks[b] {
            B::Do(to) => {
                out.push(b);
                b = *to;
            }
            B::Ret => {
                out.push(b);
                return Some(out);
            }
            B::Test(op, add, k, t, f) | B::Named(op, add, k, t, f) => {
                b = if holds(*op, *add, *k) { *t } else { *f };
            }
            B::Busy(op, k, t, f) => {
                out.push(b);
                b = if holds(*op, 0, *k) { *t } else { *f };
            }
            B::Table(min, to, default) => {
                let index = i64::from(x as i32) - min;
                let listed = usize::try_from(index).ok().and_then(|i| to.get(i));
                b = *listed.or(default.as_ref())?;
            }
        }
    }
}

struct Run {
    vars: BTreeMap<String, u32>,
    trace: Vec<usize>,
}

enum Flow {
    Done,
    Ret,
    Goto(String),
}

impl Run {
    fn eval(&self, e: &PreHirExpr) -> u32 {
        match e {
            PreHirExpr::Var(name) => self.vars[name],
            PreHirExpr::Const(value, _) => *value as u32,
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr,
                ..
            } => u32::from(self.eval(expr) == 0),
            PreHirExpr::Binary {
                op: Op::Add,
                lhs,
                rhs,
                ..
            } => self.eval(lhs).wrapping_add(self.eval(rhs)),
            PreHirExpr::Binary {
                op: Op::LogicalAnd,
                lhs,
                rhs,
                ..
            } => u32::from(self.eval(lhs) != 0 && self.eval(rhs) != 0),
            PreHirExpr::Binary {
                op: Op::LogicalOr,
                lhs,
                rhs,
                ..
            } => u32::from(self.eval(lhs) != 0 || self.eval(rhs) != 0),
            PreHirExpr::Binary { op, lhs, rhs, .. } => {
                u32::from(compare(*op, self.eval(lhs), self.eval(rhs)))
            }
            other => panic!("unexpected expression {other:?}"),
        }
    }

    fn step(&mut self, stmt: &PreHirStmt) -> Flow {
        match stmt {
            PreHirStmt::Label(_) => Flow::Done,
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                rhs,
                ..
            } => {
                let value = self.eval(rhs);
                if let Some(b) = name.strip_prefix('b') {
                    self.trace.push(b.parse().unwrap());
                }
                self.vars.insert(name.clone(), value);
                Flow::Done
            }
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => match self.eval(cond) {
                0 => self.exec(else_body),
                _ => self.exec(then_body),
            },
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                let value = i64::from(self.eval(expr) as i32);
                let taken: Vec<_> = cases.iter().filter(|c| c.values.contains(&value)).collect();
                assert!(taken.len() <= 1, "two cases for {value}");
                self.exec(taken.first().map_or(default, |case| &case.body))
            }
            PreHirStmt::Goto(l) => Flow::Goto(l.clone()),
            PreHirStmt::Return(..) => Flow::Ret,
            other => panic!("unexpected statement {other:?}"),
        }
    }

    fn exec(&mut self, list: &[PreHirStmt]) -> Flow {
        let mut pc = 0;
        while let Some(stmt) = list.get(pc) {
            match self.step(stmt) {
                Flow::Done => pc += 1,
                Flow::Ret => return Flow::Ret,
                Flow::Goto(l) => {
                    let is_it = |s: &PreHirStmt| matches!(s, PreHirStmt::Label(x) if *x == l);
                    match list.iter().position(is_it) {
                        Some(at) => pc = at,
                        None => return Flow::Goto(l),
                    }
                }
            }
        }
        Flow::Done
    }
}

fn body_trace(body: &[PreHirStmt], x: u32) -> Vec<usize> {
    let mut run = Run {
        vars: BTreeMap::from([("x".into(), x)]),
        trace: vec![],
    };
    assert!(matches!(run.exec(body), Flow::Ret), "ran off the end");
    run.trace
}

/// Values on both sides of everything the tests below compare with.
fn inputs() -> impl Iterator<Item = u32> {
    let around = |v: u32| (v.wrapping_sub(20)..=v).chain(v..v.saturating_add(20));
    (0..60)
        .chain(around(1 << 31))
        .chain((0..60).map(|v| u32::MAX - v))
}

fn structured(blocks: &[B]) -> Vec<PreHirStmt> {
    let outcome = structure_by_fcs_detailed(&mut host_of(blocks), &HostConfig::default()).unwrap();
    let HostOutcome::Emitted { body, .. } = outcome else {
        panic!("{blocks:?}: {outcome:?}");
    };
    assert_follows(blocks, &body);
    body
}

fn assert_follows(blocks: &[B], body: &[PreHirStmt]) {
    for x in inputs() {
        if let Some(want) = cfg_trace(blocks, x) {
            assert_eq!(body_trace(body, x), want, "x = {x}, {blocks:?}: {body:#?}");
        }
    }
}

/// Every `switch` in `list`: the labels of each case, then whether there is a
/// default with something in it.
fn switches(list: &[PreHirStmt]) -> Vec<(Vec<Vec<i64>>, bool)> {
    let mut out = vec![];
    for stmt in list {
        match stmt {
            PreHirStmt::Switch { cases, default, .. } => {
                let labels = cases.iter().map(|c| c.values.clone()).collect();
                out.push((labels, !default.is_empty()));
                cases.iter().for_each(|c| out.extend(switches(&c.body)));
                out.extend(switches(default));
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                out.extend(switches(then_body));
                out.extend(switches(else_body));
            }
            _ => {}
        }
    }
    out
}

// ---- what becomes a `switch` -----------------------------------------------

#[test]
fn a_chain_of_equalities_is_a_switch() {
    let body = structured(&[
        B::Test(Op::Eq, 0, 3, 3, 1),
        B::Named(Op::Eq, 0, 7, 4, 2),
        B::Test(Op::Ne, 0, 9, 5, 3),
        B::Do(5),
        B::Do(5),
        B::Ret,
    ]);
    assert_eq!(switches(&body), [(vec![vec![3, 9], vec![7]], false)]);
}

#[test]
fn a_search_tree_of_comparisons_is_the_same_switch() {
    // x > 7 ? (x == 9 ? A : -) : (x == 7 ? B : x == 3 ? A : -)
    let body = structured(&[
        B::Test(Op::Gt, 0, 7, 1, 2),
        B::Test(Op::Eq, 0, 9, 4, 6),
        B::Test(Op::Eq, 0, 7, 5, 3),
        B::Test(Op::Eq, 0, 3, 4, 6),
        B::Do(6),
        B::Do(6),
        B::Ret,
    ]);
    assert_eq!(switches(&body), [(vec![vec![3, 9], vec![7]], false)]);
}

#[test]
fn a_range_of_a_few_values_is_listed_and_a_wide_one_is_not() {
    let blocks = |last: i64| {
        [
            B::Test(Op::Eq, 0, 40, 2, 1),
            // 5 <= x <= last
            B::Test(Op::Le, -5, last - 5, 3, 4),
            B::Do(4),
            B::Do(4),
            B::Ret,
        ]
    };
    let few = structured(&blocks(7));
    assert_eq!(switches(&few), [(vec![vec![5, 6, 7], vec![40]], false)]);
    assert!(switches(&structured(&blocks(30))).is_empty());
}

#[test]
fn a_range_check_in_front_of_a_table_is_the_default() {
    let body = structured(&[
        B::Test(Op::Gt, 0, 3, 5, 1),
        B::Table(0, vec![2, 3, 5, 4], None),
        B::Do(6),
        B::Do(6),
        B::Do(6),
        B::Do(6),
        B::Ret,
    ]);
    assert_eq!(
        switches(&body),
        [(vec![vec![0], vec![1], vec![3]], true)],
        "{body:#?}"
    );
}

#[test]
fn a_table_that_does_not_list_every_value_let_through_stays_apart() {
    // Nothing says where 4 goes, so the check is not the table's default.
    let blocks = [
        B::Test(Op::Gt, 0, 4, 4, 1),
        B::Table(0, vec![2, 3, 4, 3], None),
        B::Do(5),
        B::Do(5),
        B::Do(5),
        B::Ret,
    ];
    let body = structured(&blocks);
    assert!(matches!(body[0], PreHirStmt::If { .. }), "{body:#?}");
    assert_eq!(switches(&body).len(), 1);
}

#[test]
fn a_block_that_does_something_starts_its_own_dispatch() {
    let body = structured(&[
        B::Test(Op::Eq, 0, 1, 4, 1),
        B::Test(Op::Eq, 0, 2, 5, 2),
        B::Busy(Op::Eq, 3, 4, 3),
        B::Test(Op::Eq, 0, 4, 5, 6),
        B::Do(6),
        B::Do(6),
        B::Ret,
    ]);
    let labels = |values: [i64; 2]| (vec![vec![values[0]], vec![values[1]]], true);
    let found = switches(&body);
    assert_eq!(found.len(), 2, "{body:#?}");
    assert_eq!(found[0].0, labels([1, 2]).0);
    assert_eq!(found[1].0, labels([3, 4]).0);
}

/// What a comparison block computes may be read later; then the block stays.
#[test]
fn a_comparison_whose_result_is_read_later_is_not_folded() {
    let blocks = [
        B::Test(Op::Eq, 0, 1, 3, 1),
        B::Named(Op::Eq, 0, 2, 4, 2),
        B::Do(5),
        B::Do(5),
        B::Do(5),
        B::Ret,
    ];
    assert_eq!(switches(&structured(&blocks)).len(), 1);
    let mut host = host_of(&blocks);
    host.stmts[2].push(assign("y", var("t1")));
    let outcome = structure_by_fcs_detailed(&mut host, &HostConfig::default()).unwrap();
    let HostOutcome::Emitted { body, .. } = outcome else {
        panic!("{outcome:?}");
    };
    assert!(switches(&body).is_empty(), "{body:#?}");
    assert!(format!("{body:?}").contains("Var(\"t1\")"));
}

/// A way in with a `return` of its own is an arm like any other: the values
/// that take it return its value, and the shared `return` is gone.
#[test]
fn an_arm_with_a_return_of_its_own_returns_its_value() {
    let blocks = [
        B::Test(Op::Eq, 0, 1, 3, 1),
        B::Test(Op::Eq, 0, 2, 3, 2),
        B::Do(3),
        B::Ret,
    ];
    let mut host = host_of(&blocks);
    host.stmts[3].clear();
    for (pred, value) in [(0, "one"), (1, "two"), (2, "other")] {
        host.return_values.insert((pred, 3), var(value));
    }
    let outcome = structure_by_fcs_detailed(&mut host, &HostConfig::default()).unwrap();
    let HostOutcome::Emitted { body, .. } = outcome else {
        panic!("{outcome:?}");
    };
    assert!(!format!("{body:?}").contains("Goto("), "{body:#?}");
    let PreHirStmt::Switch { cases, default, .. } = &body[0] else {
        panic!("{body:#?}");
    };
    // An arm with nothing in it goes on after the `switch`.
    let returned = |arm: &[PreHirStmt]| {
        let last = arm.last().or(body.last());
        match last {
            Some(PreHirStmt::Return(Some(PreHirExpr::Var(name)), _)) => name.clone(),
            _ => panic!("{body:#?}"),
        }
    };
    assert_eq!(cases[0].values, [1]);
    assert_eq!(cases[1].values, [2]);
    let arms = [&cases[0].body, &cases[1].body, default];
    assert_eq!(arms.map(|arm| returned(arm)), ["one", "two", "other"]);
}

#[test]
fn a_table_with_one_way_out_is_declined() {
    let blocks = [B::Table(0, vec![1, 1], None), B::Ret];
    let outcome = structure_by_fcs_detailed(&mut host_of(&blocks), &HostConfig::default()).unwrap();
    assert!(
        matches!(
            outcome,
            HostOutcome::Declined(HostDecline::UnsupportedTerminator(0))
        ),
        "{outcome:?}"
    );
}

// ---- campaign --------------------------------------------------------------

fn next(rng: &mut u64) -> u64 {
    *rng = rng
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *rng >> 33
}

const OPS: [Op; 10] = [
    Op::Eq,
    Op::Eq,
    Op::Ne,
    Op::Eq,
    Op::Lt,
    Op::Le,
    Op::Gt,
    Op::SLt,
    Op::SGt,
    Op::SGe,
];

fn pick<T: Copy>(rng: &mut u64, from: &[T]) -> T {
    from[next(rng) as usize % from.len()]
}

/// A random comparison: operator, addend and constant.
fn random_test(rng: &mut u64) -> (Op, i64, i64) {
    let k = pick(rng, &[0, 1, 2, 3, 5, 8, -1, -2]);
    (pick(rng, &OPS), pick(rng, &[0, 0, 0, -2, 3]), k)
}

/// Random forward-only blocks, most of them comparisons of `x`.
fn random_blocks(rng: &mut u64, n: usize) -> Vec<B> {
    let mut one = |b: usize| {
        let later: Vec<usize> = (b + 1..n).collect();
        if later.is_empty() {
            return B::Ret;
        }
        let (t, f) = (pick(rng, &later), pick(rng, &later));
        let (op, add, k) = random_test(rng);
        match next(rng) % 10 {
            0 | 1 => B::Do(t),
            _ if t == f => B::Do(t),
            2 => B::Busy(op, k, t, f),
            3 if later.len() > 2 => B::Table(k, vec![t, f, pick(rng, &later)], Some(f)),
            4 | 5 => B::Named(op, add, k, t, f),
            _ => B::Test(op, add, k, t, f),
        }
    };
    (0..n).map(&mut one).collect()
}

/// A random chain, most of whose tests are of single values. Two arms and the
/// exit close it.
fn random_chain(rng: &mut u64, n: usize) -> Vec<B> {
    let arms = [n - 3, n - 2];
    let mut one = |b: usize| match n - b {
        1 => B::Ret,
        2 | 3 => B::Do(n - 1),
        left => {
            let (op, _, k) = random_test(rng);
            let op = pick(rng, &[Op::Eq, Op::Eq, Op::Eq, Op::Eq, op]);
            // The last test goes on to the first arm.
            let arm = if left == 4 { n - 2 } else { pick(rng, &arms) };
            B::Test(op, 0, k + b as i64, arm, b + 1)
        }
    };
    (0..n).map(&mut one).collect()
}

fn is_admitted(blocks: &[B]) -> bool {
    let host = host_of(blocks);
    let succ = fission_midend_structuring::host::StructuringHost::successors(&host).to_vec();
    let mut seen = vec![false; blocks.len()];
    seen[0] = true;
    for b in 0..blocks.len() {
        if seen[b] {
            succ[b].iter().for_each(|&to| seen[to] = true);
        }
    }
    seen.iter().all(|&s| s)
}

/// Mechanical evidence: every body does on every input what the CFG does.
#[test]
fn random_dispatches_go_where_the_blocks_do() {
    let mut rng = 0x7b1d_33c0_5e2f_9a41u64;
    let (mut graphs, mut with_switch, mut labels, mut declined) = (0, 0, 0, 0);
    while graphs < 600 {
        let blocks = match graphs % 6 {
            0 => random_chain(&mut rng, 7),
            _ => random_blocks(&mut rng, 7),
        };
        if !is_admitted(&blocks) {
            continue;
        }
        graphs += 1;
        let mut host = host_of(&blocks);
        let outcome = structure_by_fcs_detailed(&mut host, &HostConfig::default()).unwrap();
        let body = match outcome {
            HostOutcome::Emitted { body, .. } => body,
            HostOutcome::Rejected { .. } | HostOutcome::Declined(HostDecline::ViewMismatch(_)) => {
                panic!("{blocks:?}: {outcome:?}")
            }
            _ => {
                declined += 1;
                continue;
            }
        };
        assert_follows(&blocks, &body);
        let found = switches(&body);
        with_switch += usize::from(!found.is_empty());
        labels += usize::from(found.iter().any(|(cases, _)| cases.concat().len() >= 3));
    }
    eprintln!(
        "{graphs} graphs, {with_switch} with a switch, {labels} of three labels or more, {declined} declined"
    );
    assert!(with_switch >= 280 && labels >= 50 && declined <= 6);
}

// ---- the check of the view -------------------------------------------------

struct Fixture {
    cfg: Cfg,
    tables: HostTables,
    own: EdgeReturns,
    widths: Widths,
}

impl Fixture {
    fn original(&self) -> Original<'_> {
        Original {
            cfg: &self.cfg,
            tables: &self.tables,
            own: &self.own,
            computes_only: &[true, true, true, false, false, false],
            widths: &self.widths,
        }
    }
}

/// `x == 1 ? 3 : x == 2 ? 4 : x == 5 ? 3 : 5`, block 1 naming its result.
fn fixture() -> Fixture {
    let cond = |e| Some(HostTerm::Cond(e, StmtOrigin::NONE));
    let mark = |b: usize| vec![assign_const(&format!("b{b}"), b as i64)];
    let end = || Some(HostTerm::Ret(None, StmtOrigin::NONE));
    Fixture {
        cfg: Cfg::new(vec![
            Term::Cond(3, 1),
            Term::Cond(4, 2),
            Term::Cond(3, 5),
            Term::Ret,
            Term::Ret,
            Term::Ret,
        ])
        .unwrap(),
        tables: Tables {
            bodies: vec![
                vec![],
                vec![assign("t1", test(Op::Eq, 0, 2))],
                vec![],
                mark(3),
                mark(4),
                mark(5),
            ],
            terms: vec![
                cond(test(Op::Eq, 0, 1)),
                cond(var("t1")),
                cond(test(Op::Eq, 0, 5)),
                end(),
                end(),
                end(),
            ],
            cases: vec![None; 6],
            empty: vec![true, false, true, false, false, false],
            can_leave: vec![false; 6],
        },
        own: EdgeReturns::new(),
        widths: declared(&[("x", 32)]),
    }
}

#[test]
fn the_checker_rejects_a_view_whose_switch_sends_a_value_elsewhere() {
    let fixture = fixture();
    let good = rewrite(fixture.original()).unwrap();
    assert_eq!(good.blocks, [0, 3, 4, 5]);
    assert_eq!(check_view(fixture.original(), &good), Ok(()));
    let rejects = |what: &str, change: &dyn Fn(&mut View)| {
        let mut view = good.clone();
        change(&mut view);
        let e = check_view(fixture.original(), &view).expect_err(what);
        assert_eq!(e.clause, Clause::Case, "{what}: {e:?}");
    };
    let table = |v: &mut View, values: &[(i64, usize)], default| {
        v.tables.cases[0] = Some(CaseTable::new(values.to_vec(), default));
    };
    rejects("two values swapped", &|v| {
        table(v, &[(1, 2), (2, 1), (5, 1)], Some(3))
    });
    rejects("a value that is gone", &|v| {
        table(v, &[(1, 1), (2, 2)], Some(3))
    });
    rejects("a value too many", &|v| {
        table(v, &[(1, 1), (2, 2), (5, 1), (6, 1)], Some(3))
    });
    rejects("no default", &|v| {
        table(v, &[(1, 1), (2, 2), (5, 1), (9, 3)], None)
    });
    rejects("another selector", &|v| {
        v.tables.terms[0] = Some(HostTerm::Switch(var("y"), StmtOrigin::NONE))
    });
}

/// 174 edges between 61 blocks, most of them into shared `return`s.
#[test]
fn a_function_with_many_edges_is_planned() {
    let table = |from: usize| B::Table(0, (from..60).collect(), Some(60));
    let mut blocks = vec![table(1), table(2), table(3)];
    blocks.resize(61, B::Ret);
    assert!(!switches(&structured(&blocks)).is_empty());
}

/// A `while` leaves out the body of its test's block if the table calls it
/// empty, so the view's table says so of each node, and rightly.
#[test]
fn a_view_says_which_of_its_bodies_are_empty() {
    let mut fixture = fixture();
    // The arm of block 3 gets a node that is only its `return`.
    let value = HostTerm::Ret(Some(var("x")), StmtOrigin::NONE);
    fixture.own = EdgeReturns::from([((0, 3), value.clone()), ((2, 3), value)]);
    let good = rewrite(fixture.original()).unwrap();
    assert_eq!(good.blocks, [0, 4, 5]);
    assert_eq!(good.tables.empty, [true, false, false, true]);
    assert_eq!(check_view(fixture.original(), &good), Ok(()));
    for node in 0..4 {
        let mut view = good.clone();
        view.tables.empty[node] ^= true;
        let e = check_view(fixture.original(), &view).expect_err("a wrong entry");
        assert_eq!(e.clause, Clause::Prov, "{node}: {e:?}");
    }
}

/// The same `switch` over blocks that may not go: one that is read later, one
/// with another way in, one that acts.
#[test]
fn the_checker_rejects_a_folded_block_that_is_still_needed() {
    let good = rewrite(fixture().original()).unwrap();
    let mut read_later = fixture();
    read_later.tables.bodies[5].push(assign("y", var("t1")));
    let mut view = good.clone();
    view.tables.bodies[3].push(assign("y", var("t1")));
    let e = check_view(read_later.original(), &view).expect_err("read later");
    assert_eq!(e.clause, Clause::Case, "{e:?}");

    let mut acts = fixture();
    let call = PreHirExpr::Call {
        origin: None,
        target: "f".into(),
        args: vec![],
        ty: NirType::Unknown,
    };
    acts.tables.bodies[2].push(assign("z", call));
    acts.tables.empty[2] = false;
    let e = check_view(acts.original(), &good).expect_err("acts");
    assert_eq!(e.clause, Clause::Case, "{e:?}");
}

/// The original compares after the selector has changed: not the same value.
#[test]
fn a_selector_written_on_the_way_is_not_the_same_selector() {
    let mut fixture = fixture();
    let bumped = binary(Op::Add, var("x"), 1, U32);
    fixture.tables.bodies[1].insert(0, assign("x", bumped));
    let good = rewrite(self::fixture().original()).unwrap();
    assert!(check_view(fixture.original(), &good).is_err());
    let view = rewrite(fixture.original()).unwrap();
    assert_eq!(check_view(fixture.original(), &view), Ok(()));
}

fn cast(bits: u32, expr: PreHirExpr) -> PreHirExpr {
    let signed = false;
    PreHirExpr::Cast {
        ty: NirType::Int { bits, signed },
        expr: Box::new(expr),
    }
}

/// `x == 1`, `x == 2`, `x == 5`, each block comparing a copy of its own as the
/// builder makes them: `w = (ulong)x; t = (uint)(uint)w;`.
fn copying_fixture() -> Fixture {
    let mut fixture = fixture();
    let copy = |name: &str| assign(name, cast(32, cast(32, var("w"))));
    let compared = |name: &str, k| {
        Some(HostTerm::Cond(
            test_name(name, (Op::Eq, 0, k)),
            StmtOrigin::NONE,
        ))
    };
    fixture.tables.bodies[0] = vec![assign("w", cast(64, var("x"))), copy("t0")];
    fixture.tables.bodies[1] = vec![copy("t1")];
    fixture.tables.bodies[2] = vec![copy("t2")];
    fixture.tables.empty = vec![false; 6];
    for (b, k) in [1, 2, 5].into_iter().enumerate() {
        fixture.tables.terms[b] = compared(&format!("t{b}"), k);
    }
    let copies = [("t0", 32), ("t1", 32), ("t2", 32), ("w", 64), ("x", 32)];
    fixture.widths = declared(&copies);
    fixture
}

#[test]
fn copies_of_one_value_at_the_width_compared_are_one_selector() {
    let fixture = copying_fixture();
    let view = rewrite(fixture.original()).unwrap();
    assert_eq!(view.blocks, [0, 3, 4, 5]);
    assert_eq!(check_view(fixture.original(), &view), Ok(()));
}

/// The third block compares all 64 bits of `w`, which the first two do not
/// look at.
#[test]
fn a_comparison_of_more_bits_is_not_of_the_same_value() {
    let mut good = rewrite(copying_fixture().original()).unwrap();
    let mut fixture = copying_fixture();
    fixture.tables.bodies[0][0] = assign("w", var("x"));
    fixture.widths.insert("x".into(), 64);
    good.tables.bodies[0].clone_from(&fixture.tables.bodies[0]);
    let five = PreHirExpr::Const(
        5,
        NirType::Int {
            bits: 64,
            signed: false,
        },
    );
    let wide = PreHirExpr::Binary {
        op: Op::Eq,
        lhs: Box::new(var("w")),
        rhs: Box::new(five),
        ty: NirType::Bool,
    };
    fixture.tables.terms[2] = Some(HostTerm::Cond(wide, StmtOrigin::NONE));
    let e = check_view(fixture.original(), &good).expect_err("64 bits");
    assert_eq!(e.clause, Clause::Case, "{e:?}");
    let view = rewrite(fixture.original()).unwrap();
    assert!(view.blocks.contains(&2));
    assert_eq!(check_view(fixture.original(), &view), Ok(()));
}

/// Blocks that print their number, but for the tests, each of which compares
/// `x` with its own.
fn numbered(terms: Vec<Term>) -> Fixture {
    let is_test = |b: usize| matches!(terms[b], Term::Cond(..));
    let body = |b: usize| match is_test(b) {
        true => vec![],
        false => vec![assign_const(&format!("b{b}"), b as i64)],
    };
    let term = |b: usize| match terms[b] {
        Term::Cond(..) => Some(HostTerm::Cond(test(Op::Eq, 0, b as i64), StmtOrigin::NONE)),
        Term::Ret => Some(HostTerm::Ret(None, StmtOrigin::NONE)),
        _ => None,
    };
    let n = terms.len();
    Fixture {
        tables: Tables {
            bodies: (0..n).map(body).collect(),
            terms: (0..n).map(term).collect(),
            cases: vec![None; n],
            empty: (0..n).map(is_test).collect(),
            can_leave: vec![false; n],
        },
        cfg: Cfg::whole(terms, vec![0]).unwrap(),
        own: EdgeReturns::new(),
        widths: declared(&[("x", 32)]),
    }
}

/// `blocks` of `from` as they were, joined by `terms`.
fn view_of(from: &Fixture, blocks: &[usize], terms: Vec<Term>) -> View {
    let of = &from.tables;
    View {
        blocks: blocks.to_vec(),
        cfg: Cfg::whole(terms, vec![0]).unwrap(),
        tables: Tables {
            bodies: blocks.iter().map(|&b| of.bodies[b].clone()).collect(),
            terms: blocks.iter().map(|&b| of.terms[b].clone()).collect(),
            cases: vec![None; blocks.len()],
            empty: blocks.iter().map(|&b| of.empty[b]).collect(),
            can_leave: blocks.iter().map(|&b| of.can_leave[b]).collect(),
        },
    }
}

/// Both nodes are the block, and each edge enters one of them: nothing else is
/// wrong with the view.
#[test]
fn a_block_at_two_nodes_is_rejected() {
    let terms = vec![Term::Cond(1, 2), Term::Br(3), Term::Br(3), Term::Ret];
    let fixture = numbered(terms.clone());
    let once = view_of(&fixture, &[0, 1, 2, 3], terms);
    assert_eq!(check_view(fixture.original(), &once), Ok(()));
    let split = vec![
        Term::Cond(1, 2),
        Term::Br(3),
        Term::Br(4),
        Term::Ret,
        Term::Ret,
    ];
    let twice = view_of(&fixture, &[0, 1, 2, 3, 3], split);
    let e = check_view(fixture.original(), &twice).expect_err("two nodes");
    assert_eq!(e.clause, Clause::Own, "{e:?}");
}

/// Tests that lead to each other and are missing from the view.
#[test]
fn a_cycle_of_missing_blocks_is_rejected() {
    // Nothing that dispatches leads to them.
    let fixture = numbered(vec![
        Term::Br(3),
        Term::Cond(2, 4),
        Term::Cond(1, 4),
        Term::Br(1),
        Term::Ret,
    ]);
    let without = vec![Term::Br(1), Term::Br(2), Term::Ret];
    let view = view_of(&fixture, &[0, 3, 4], without);
    let e = check_view(fixture.original(), &view).expect_err("missing");
    assert_eq!(e.clause, Clause::Own, "{e:?}");

    // A `switch` does.
    let fixture = numbered(vec![
        Term::Cond(1, 3),
        Term::Cond(2, 3),
        Term::Cond(1, 4),
        Term::Ret,
        Term::Ret,
    ]);
    let folded = vec![Term::switch([1, 2]), Term::Ret, Term::Ret];
    let mut view = view_of(&fixture, &[0, 3, 4], folded);
    view.tables.terms[0] = Some(HostTerm::Switch(var("x"), StmtOrigin::NONE));
    view.tables.cases[0] = Some(CaseTable::new(vec![(2, 2)], Some(1)));
    let e = check_view(fixture.original(), &view).expect_err("folded");
    assert_eq!(e.clause, Clause::Case, "{e:?}");
}

/// A view is entered where the function is: no further block, and every one.
#[test]
fn a_view_with_other_entries_than_the_function_is_rejected() {
    let terms = vec![Term::Cond(1, 2), Term::Br(3), Term::Br(3), Term::Ret];
    let two_ways_in = Cfg::whole(terms.clone(), vec![0, 1]).unwrap();
    let mut fixture = numbered(terms);
    let good = rewrite(fixture.original()).unwrap();
    assert_eq!(check_view(fixture.original(), &good), Ok(()));

    let mut view = good.clone();
    view.cfg = two_ways_in.clone();
    let e = check_view(fixture.original(), &view).expect_err("the view");
    assert_eq!(e.clause, Clause::Edge, "{e:?}");

    fixture.cfg = two_ways_in;
    let e = check_view(fixture.original(), &good).expect_err("the function");
    assert_eq!(e.clause, Clause::Edge, "{e:?}");
    assert_eq!(check_view(fixture.original(), &view), Ok(()));
}

// ---- loops -----------------------------------------------------------------

/// The `default` of the `switch` starts the next round.
#[test]
fn comparisons_that_jump_back_are_one_switch() {
    let fixture = numbered(vec![
        Term::Br(1),
        Term::Cond(3, 2),
        Term::Cond(4, 1),
        Term::Ret,
        Term::Ret,
    ]);
    let view = rewrite(fixture.original()).unwrap();
    assert_eq!(view.blocks, [0, 1, 3, 4]);
    let table = CaseTable::new(vec![(1, 2), (2, 3)], Some(1));
    assert_eq!(view.tables.cases[1], Some(table));
    assert_eq!(check_view(fixture.original(), &view), Ok(()));

    // Its cases exchanged.
    let mut wrong = view;
    wrong.tables.cases[1] = Some(CaseTable::new(vec![(1, 3), (2, 2)], Some(1)));
    let e = check_view(fixture.original(), &wrong).expect_err("exchanged");
    assert_eq!(e.clause, Clause::Case, "{e:?}");
}

#[test]
fn the_first_block_never_folds_into_a_later_one() {
    let widths = || Widths::from([("x".to_string(), 32)]);
    // Into its own `switch`.
    let mut own = numbered(vec![
        Term::Cond(2, 1),
        Term::Cond(3, 0),
        Term::Ret,
        Term::Ret,
    ]);
    own.widths = widths();
    let view = rewrite(own.original()).unwrap();
    assert_eq!(view.blocks, [0, 2, 3]);
    assert_eq!(check_view(own.original(), &view), Ok(()));

    // Into that of block 2, which nothing but the start of the function stops.
    let mut later = numbered(vec![
        Term::Cond(3, 1),
        Term::Br(2),
        Term::Cond(4, 0),
        Term::Ret,
        Term::Ret,
    ]);
    later.widths = widths();
    let view = rewrite(later.original()).unwrap();
    assert_eq!(view.blocks, [0, 1, 2, 3, 4]);
    assert_eq!(check_view(later.original(), &view), Ok(()));
}

/// What a comparison computes is read in the next round.
#[test]
fn a_comparison_read_in_the_next_round_is_not_folded() {
    let mut fixture = numbered(vec![
        Term::Br(1),
        Term::Cond(3, 2),
        Term::Cond(4, 1),
        Term::Ret,
        Term::Ret,
    ]);
    fixture.tables.bodies[2] = vec![assign("t", test(Op::Eq, 0, 7))];
    fixture.tables.empty[2] = false;
    let folded = rewrite(fixture.original()).unwrap();
    assert_eq!(folded.blocks, [0, 1, 3, 4]);

    let read = assign("y", var("t"));
    fixture.tables.bodies[1] = vec![read.clone()];
    fixture.tables.empty[1] = false;
    let view = rewrite(fixture.original()).unwrap();
    assert_eq!(view.blocks, [0, 1, 2, 3, 4]);
    assert_eq!(check_view(fixture.original(), &view), Ok(()));
    let mut wrong = folded;
    wrong.tables.bodies[1] = vec![read];
    wrong.tables.empty[1] = false;
    let e = check_view(fixture.original(), &wrong).expect_err("read later");
    assert_eq!(e.clause, Clause::Case, "{e:?}");
}

// ---- which values the check tries ------------------------------------------

/// Block 2 sends 57 where it sends 5, and says so by two constants: one of its
/// own and one of its own or of the dispatching block. A table without 57 is
/// wrong for that value and its neighbours only.
#[test]
fn a_value_that_two_constants_make_is_tried() {
    let three_more = || binary(Op::Add, var("x"), 3, U32);
    let equal = |lhs, k| binary(Op::Eq, lhs, k, NirType::Bool);
    let either = |other: PreHirExpr| PreHirExpr::Binary {
        op: Op::LogicalOr,
        lhs: Box::new(test(Op::Eq, 0, 5)),
        rhs: Box::new(other),
        ty: NirType::Bool,
    };
    let across = (vec![assign("y", three_more())], equal(var("y"), 60));
    let within = (vec![], equal(three_more(), 60));
    for (root, other) in [across, within] {
        let mut fixture = fixture();
        fixture.widths.insert("y".into(), 32);
        fixture.tables.empty[0] = root.is_empty();
        fixture.tables.bodies[0] = root;
        fixture.tables.terms[2] = Some(HostTerm::Cond(either(other), StmtOrigin::NONE));
        let mut view = rewrite(self::fixture().original()).unwrap();
        view.tables.empty[0] = fixture.tables.empty[0];
        view.tables.bodies[0].clone_from(&fixture.tables.bodies[0]);
        let mut checked = |values: &[(i64, usize)]| {
            view.tables.cases[0] = Some(CaseTable::new(values.to_vec(), Some(3)));
            check_view(fixture.original(), &view)
        };
        assert_eq!(checked(&[(1, 1), (2, 2), (5, 1), (57, 1)]), Ok(()));
        let e = checked(&[(1, 1), (2, 2), (5, 1)]).expect_err("57");
        assert_eq!(e.clause, Clause::Case, "{e:?}");
    }
}

/// The same where a folded table is asked for `x + 3`: it lists 8 and 60.
#[test]
fn a_value_that_a_table_lists_moved_is_tried() {
    let mut fixture = numbered(vec![
        Term::Cond(2, 1),
        Term::switch([2, 3]),
        Term::Ret,
        Term::Ret,
    ]);
    fixture.widths = Widths::from([("x".to_string(), 32)]);
    let three_more = binary(Op::Add, var("x"), 3, U32);
    fixture.tables.terms[1] = Some(HostTerm::Switch(three_more, StmtOrigin::NONE));
    fixture.tables.cases[1] = Some(CaseTable::new(vec![(8, 2), (60, 2)], Some(3)));
    fixture.tables.bodies[1].clear();
    fixture.tables.empty[1] = true;
    let good = rewrite(fixture.original()).unwrap();
    assert_eq!(good.blocks, [0, 2, 3]);
    let table = |values: &[(i64, usize)]| Some(CaseTable::new(values.to_vec(), Some(2)));
    assert_eq!(good.tables.cases[0], table(&[(0, 1), (5, 1), (57, 1)]));
    assert_eq!(check_view(fixture.original(), &good), Ok(()));
    let mut wrong = good;
    wrong.tables.cases[0] = table(&[(0, 1), (5, 1)]);
    let e = check_view(fixture.original(), &wrong).expect_err("57");
    assert_eq!(e.clause, Clause::Case, "{e:?}");
}

/// The check finds a value in a table by halves.
#[test]
fn a_table_out_of_order_is_rejected() {
    let fixture = fixture();
    let good = rewrite(fixture.original()).unwrap();
    for values in [[(2, 2), (1, 1), (5, 1)], [(1, 1), (2, 2), (2, 1)]] {
        let mut view = good.clone();
        let default = Some(3);
        let values = values.to_vec();
        view.tables.cases[0] = Some(CaseTable { values, default });
        let e = check_view(fixture.original(), &view).expect_err("out of order");
        assert_eq!(e.clause, Clause::Case, "{e:?}");
    }
}

/// Tests of `x` in a row: the last block is the `default`, and the ones before
/// it are where each test goes when it holds.
fn row_of(tests: Vec<PreHirExpr>) -> Fixture {
    let count = tests.len();
    let next = |b: usize| if b + 1 < count { b + 1 } else { 2 * count };
    let mut ways: Vec<Term> = (0..count).map(|b| Term::Cond(count + b, next(b))).collect();
    ways.resize(2 * count + 1, Term::Ret);
    let mut fixture = numbered(ways);
    for (b, test) in tests.into_iter().enumerate() {
        fixture.tables.terms[b] = Some(HostTerm::Cond(test, StmtOrigin::NONE));
        fixture.tables.bodies[b].clear();
        fixture.tables.empty[b] = true;
    }
    fixture
}

/// What the check says of `switch (selector)` in place of the whole row, with
/// these values for each test.
fn checked_row(fixture: &Fixture, selector: PreHirExpr, values: &[&[i64]]) -> Result<(), Clause> {
    let count = values.len();
    let blocks: Vec<usize> = [0].into_iter().chain(count..=2 * count).collect();
    let mut terms = vec![Term::switch(1..=count + 1)];
    terms.resize(count + 2, Term::Ret);
    let mut view = view_of(fixture, &blocks, terms);
    let listed = values.iter().enumerate();
    let mut listed: Vec<(i64, usize)> = listed
        .flat_map(|(nth, values)| values.iter().map(move |&v| (v, nth + 1)))
        .collect();
    listed.sort_unstable();
    view.tables.terms[0] = Some(HostTerm::Switch(selector, StmtOrigin::NONE));
    view.tables.cases[0] = Some(CaseTable::new(listed, Some(count + 1)));
    check_view(fixture.original(), &view).map_err(|e| e.clause)
}

fn either(a: PreHirExpr, b: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Binary {
        op: Op::LogicalOr,
        lhs: Box::new(a),
        rhs: Box::new(b),
        ty: NirType::Bool,
    }
}

/// 261 ends in the byte 5, and so do too many others to list or to try.
#[test]
fn a_test_of_a_part_of_the_selector_is_not_folded() {
    let equal = |k| test(Op::Eq, 0, k);
    let mut byte = binary(Op::Eq, cast(8, var("x")), 5, NirType::Bool);
    if let PreHirExpr::Binary { rhs, .. } = &mut byte {
        let ty = NirType::Int {
            bits: 8,
            signed: false,
        };
        **rhs = PreHirExpr::Const(5, ty);
    }
    let masked = binary(Op::And, var("x"), 0xff, U32);
    let masked = binary(Op::Eq, masked, 5, NirType::Bool);
    for part in [byte, masked] {
        let fixture = row_of(vec![equal(7), equal(0x100), part]);
        for selector in [var("x"), cast(32, var("x"))] {
            let checked = checked_row(&fixture, selector, &[&[7], &[256], &[5]]);
            assert_eq!(checked, Err(Clause::Case));
        }
        let view = rewrite(fixture.original()).unwrap();
        assert_eq!(check_view(fixture.original(), &view), Ok(()));
        assert!(view.blocks.contains(&2), "it stays a comparison");
    }
}

/// `((x - 100) - 20) - 30 == 0` is `x == 150`, which no two of its constants say.
#[test]
fn a_value_that_three_constants_make_is_tried() {
    let equal = |k| test(Op::Eq, 0, k);
    let less = |value, k| binary(Op::Sub, value, k, U32);
    let moved = less(less(less(var("x"), 100), 20), 30);
    let moved = either(equal(5), binary(Op::Eq, moved, 0, NirType::Bool));
    let fixture = row_of(vec![equal(7), equal(130), moved]);
    let checked = |last: &[i64]| checked_row(&fixture, var("x"), &[&[7], &[130], last]);
    assert_eq!(checked(&[5, 150]), Ok(()));
    assert_eq!(checked(&[5]), Err(Clause::Case));
    let view = rewrite(fixture.original()).unwrap();
    assert_eq!(view.blocks, [0, 3, 4, 5, 6]);
    assert_eq!(check_view(fixture.original(), &view), Ok(()));
}

/// Shapes whose turns are not known are refused, right or wrong.
#[test]
fn a_test_the_check_has_no_turns_for_is_refused() {
    let from = |k: i64, value| PreHirExpr::Binary {
        op: Op::Sub,
        lhs: Box::new(PreHirExpr::Const(k, U32)),
        rhs: Box::new(value),
        ty: U32,
    };
    let twice = PreHirExpr::Binary {
        op: Op::Add,
        lhs: Box::new(var("x")),
        rhs: Box::new(var("x")),
        ty: U32,
    };
    for (value, k, is) in [(from(9, var("x")), 4, 5), (twice, 10, 5)] {
        let equal = |k| test(Op::Eq, 0, k);
        let asked = binary(Op::Eq, value, k, NirType::Bool);
        let fixture = row_of(vec![equal(7), equal(8), asked]);
        let checked = checked_row(&fixture, var("x"), &[&[7], &[8], &[is]]);
        assert_eq!(checked, Err(Clause::Case));
    }
}

/// A table asked for `(u64)x + 3` lists 2. Whether that is `x == -1` depends on
/// how `x` is made wider, which only its type says.
#[test]
fn a_selector_made_wider_has_to_say_how() {
    let u64_ty = NirType::Int {
        bits: 64,
        signed: false,
    };
    let int = NirType::Int {
        bits: 32,
        signed: true,
    };
    let signed = PreHirExpr::Cast {
        ty: int,
        expr: Box::new(var("x")),
    };
    let cases = [
        (var("x"), -1, Err(Clause::Case)),
        (cast(32, var("x")), -1, Err(Clause::Case)),
        (signed, -1, Ok(())),
        (var("x"), 6, Ok(())),
    ];
    for (selector, is, expected) in cases {
        let mut fixture = numbered(vec![
            Term::Cond(2, 1),
            Term::switch([3, 4]),
            Term::Ret,
            Term::Ret,
            Term::Ret,
        ]);
        let first = binary(Op::Eq, selector.clone(), 7, NirType::Bool);
        fixture.tables.terms[0] = Some(HostTerm::Cond(first, StmtOrigin::NONE));
        let index = binary(Op::Add, cast(64, selector.clone()), 3, u64_ty.clone());
        fixture.tables.terms[1] = Some(HostTerm::Switch(index, StmtOrigin::NONE));
        fixture.tables.cases[1] = Some(CaseTable::new(vec![(is + 3, 3)], Some(4)));
        fixture.tables.bodies[1].clear();
        fixture.tables.empty[1] = true;
        let terms = vec![Term::switch([1, 2, 3]), Term::Ret, Term::Ret, Term::Ret];
        let mut view = view_of(&fixture, &[0, 2, 3, 4], terms);
        let mut listed = vec![(7, 1), (is, 2)];
        listed.sort_unstable();
        view.tables.terms[0] = Some(HostTerm::Switch(selector.clone(), StmtOrigin::NONE));
        view.tables.cases[0] = Some(CaseTable::new(listed, Some(3)));
        let checked = check_view(fixture.original(), &view).map_err(|e| e.clause);
        assert_eq!(checked, expected, "{selector:?} is {is}");
    }
}

/// `x == 7`, compared at `bits`, and then a table asked for `x + add`, computed
/// at `wide` bits, that lists `listed`.
fn table_behind(bits: u32, wide: u32, (add, listed): (i64, i64)) -> Fixture {
    let int = |bits| NirType::Int {
        bits,
        signed: false,
    };
    let typed = |op, k, of: u32, ty| PreHirExpr::Binary {
        op,
        lhs: Box::new(var("x")),
        rhs: Box::new(PreHirExpr::Const(k, int(of))),
        ty,
    };
    let mut fixture = numbered(vec![
        Term::Cond(2, 1),
        Term::switch([3, 4]),
        Term::Ret,
        Term::Ret,
        Term::Ret,
    ]);
    fixture.widths = declared(&[("x", bits)]);
    let first = typed(Op::Eq, 7, bits, NirType::Bool);
    fixture.tables.terms[0] = Some(HostTerm::Cond(first, StmtOrigin::NONE));
    let index = typed(Op::Add, add, wide, int(wide));
    fixture.tables.terms[1] = Some(HostTerm::Switch(index, StmtOrigin::NONE));
    fixture.tables.cases[1] = Some(CaseTable::new(vec![(listed, 3)], Some(4)));
    fixture.tables.bodies[1].clear();
    fixture.tables.empty[1] = true;
    fixture
}

/// `x` is made wider before 200 is added: 60 gives 260, which is not listed.
#[test]
fn a_sum_wider_than_the_selector_does_not_go_round_with_it() {
    let cases = [
        (8, 32, (200, 4), 60, false),
        (32, 64, (3, 2), -1, false),
        (8, 32, (200, 260), 60, true),
        (32, 64, (3, 9), 6, true),
        (32, 32, (3, 2), -1, true),
    ];
    for (bits, wide, table, label, is_right) in cases {
        let fixture = table_behind(bits, wide, table);
        let terms = vec![Term::switch([1, 2, 3]), Term::Ret, Term::Ret, Term::Ret];
        let mut view = view_of(&fixture, &[0, 2, 3, 4], terms);
        let mut listed = vec![(7, 1), (label, 2)];
        listed.sort_unstable();
        view.tables.terms[0] = Some(HostTerm::Switch(var("x"), StmtOrigin::NONE));
        view.tables.cases[0] = Some(CaseTable::new(listed, Some(3)));
        let checked = check_view(fixture.original(), &view);
        assert_eq!(
            checked.is_ok(),
            is_right,
            "{bits} {wide} {table:?}: {checked:?}"
        );
        let own = rewrite(fixture.original()).unwrap();
        assert_eq!(check_view(fixture.original(), &own), Ok(()));
        assert_eq!(
            !own.blocks.contains(&1),
            is_right,
            "{bits} {wide} {table:?}"
        );
    }
}

/// `lhs == 7` and `lhs == 9`, or two of them, at `bits`.
fn seven_and_nine(bits: u32, sides: [PreHirExpr; 2], names: &[(&str, u32)]) -> Fixture {
    let ty = NirType::Int {
        bits,
        signed: false,
    };
    let equal = |(lhs, k)| PreHirExpr::Binary {
        op: Op::Eq,
        lhs: Box::new(lhs),
        rhs: Box::new(PreHirExpr::Const(k, ty.clone())),
        ty: NirType::Bool,
    };
    let mut fixture = row_of(sides.into_iter().zip([7, 9]).map(equal).collect());
    fixture.widths = declared(names);
    fixture
}

/// The view the rewriter builds of `fixture` is right, and this is its selector
/// if that is one `switch`.
fn selector_of(fixture: &Fixture) -> Option<PreHirExpr> {
    let view = rewrite(fixture.original()).unwrap();
    assert_eq!(check_view(fixture.original(), &view), Ok(()));
    match &view.tables.terms[0] {
        Some(HostTerm::Switch(selector, _)) => Some(selector.clone()),
        _ => None,
    }
}

const NARROW: [(u32, u32); 2] = [(8, 32), (32, 64)];

/// 263 ends in the byte 7. That all tests are of a byte does not make `x` one.
#[test]
fn a_cast_does_not_say_how_wide_the_selector_is() {
    for (bits, wide) in NARROW {
        let part = || cast(bits, var("x"));
        for names in [&[][..], &[("x", wide)], &[("x", bits)]] {
            let fixture = seven_and_nine(bits, [part(), part()], names);
            let checked = |selector| checked_row(&fixture, selector, &[&[7], &[9]]);
            assert_eq!(checked(part()), Ok(()));
            let is_whole = names == [("x", bits)];
            assert_eq!(checked(var("x")).is_ok(), is_whole, "{bits} {names:?}");
            assert_eq!(selector_of(&fixture), Some(part()));
        }
    }
}

/// `(x + 1):u8 == 7` holds for 262 too when `x` is wider: the sum cuts it.
#[test]
fn a_sum_does_not_say_how_wide_the_selector_is() {
    for (bits, wide) in NARROW {
        let ty = NirType::Int {
            bits,
            signed: false,
        };
        let sum = || PreHirExpr::Binary {
            op: Op::Add,
            lhs: Box::new(var("x")),
            rhs: Box::new(PreHirExpr::Const(1, ty.clone())),
            ty: ty.clone(),
        };
        let part = cast(bits, var("x"));
        let cases = [
            (&[][..], [false, false], None),
            (&[("x", wide)], [false, true], Some(part.clone())),
            (&[("x", bits)], [true, true], Some(var("x"))),
        ];
        for (names, [whole, cut], built) in cases {
            let fixture = seven_and_nine(bits, [sum(), sum()], names);
            let checked = |selector| checked_row(&fixture, selector, &[&[6], &[8]]).is_ok();
            assert_eq!(checked(var("x")), whole, "{bits} {names:?}");
            assert_eq!(checked(part.clone()), cut, "{bits} {names:?}");
            assert_eq!(selector_of(&fixture), built, "{bits} {names:?}");
        }
    }
}

/// `x == 7`, compared at fewer bits than `x` is declared with, or `x` not
/// declared: neither says what the other bits do.
#[test]
fn a_comparison_does_not_say_how_wide_the_selector_is() {
    for (bits, wide) in NARROW {
        let part = || cast(bits, var("x"));
        for sides in [[var("x"), part()], [var("x"), var("x")]] {
            for names in [&[][..], &[("x", wide)], &[("x", bits)]] {
                let fixture = seven_and_nine(bits, sides.clone(), names);
                let is_known = names == [("x", bits)];
                for selector in [var("x"), part()] {
                    let checked = checked_row(&fixture, selector, &[&[7], &[9]]);
                    assert_eq!(checked.is_ok(), is_known, "{bits} {names:?}");
                }
                assert_eq!(
                    selector_of(&fixture).is_some(),
                    is_known,
                    "{bits} {names:?}"
                );
            }
        }
    }
}

/// `c = x`, where `c` is declared narrower: it holds a part of `x`.
#[test]
fn a_copy_holds_as_many_bits_as_it_is_declared_with() {
    for (own, is_whole) in [(Some(8), false), (None, false), (Some(32), true)] {
        let equal = |k| binary(Op::Eq, var("c"), k, NirType::Bool);
        let mut fixture = row_of(vec![test(Op::Eq, 0, 7), equal(9)]);
        fixture.tables.bodies[1] = vec![assign("c", var("x"))];
        fixture.tables.empty[1] = false;
        fixture
            .widths
            .extend(own.map(|bits| ("c".to_string(), bits)));
        let checked = checked_row(&fixture, var("x"), &[&[7], &[9]]);
        assert_eq!(checked.is_ok(), is_whole, "{own:?}");
        assert_eq!(selector_of(&fixture).is_some(), is_whole, "{own:?}");
    }
}

/// A table stays the table it was, whatever is known of what it is asked for.
#[test]
fn a_table_by_itself_needs_no_width() {
    let mut fixture = numbered(vec![Term::switch([1, 2]), Term::Ret, Term::Ret]);
    fixture.widths.clear();
    fixture.tables.terms[0] = Some(HostTerm::Switch(var("x"), StmtOrigin::NONE));
    fixture.tables.cases[0] = Some(CaseTable::new(vec![(4, 1), (6, 1)], Some(2)));
    let good = rewrite(fixture.original()).unwrap();
    assert_eq!(check_view(fixture.original(), &good), Ok(()));
    for wrong in [
        CaseTable::new(vec![(4, 1)], Some(2)),
        CaseTable::new(vec![(4, 1), (5, 1), (6, 1)], Some(2)),
        CaseTable::new(vec![(4, 2), (6, 2)], Some(1)),
        // Right for every value either of them lists.
        CaseTable::new(vec![(4, 1), (6, 1), (9, 2)], Some(1)),
    ] {
        let mut view = rewrite(fixture.original()).unwrap();
        view.tables.cases[0] = Some(wrong);
        let e = check_view(fixture.original(), &view).expect_err("another table");
        assert_eq!(e.clause, Clause::Case, "{e:?}");
    }
}

/// A landing pad is entered from calls, which no edge says: nothing is folded
/// into a `switch`, so what a comparison computed is still there for the pad.
#[test]
fn with_a_landing_pad_no_comparison_is_folded() {
    let blocks = [
        B::Named(Op::Eq, 0, 1, 3, 1),
        B::Named(Op::Eq, 0, 2, 4, 2),
        B::Named(Op::Eq, 0, 3, 5, 6),
        B::Ret,
        B::Ret,
        B::Ret,
        B::Ret,
        // The pad, which reads the copy that block 1 made.
        B::Ret,
    ];
    let pad_reads = assign("seen", var("c1"));
    let emitted = |with_pad: bool| {
        let mut host = host_of(&blocks[..if with_pad { 8 } else { 7 }]);
        if with_pad {
            host.stmts[7] = vec![pad_reads.clone()];
            host.successors_mut()[4].push(7);
            host.landing_pads.insert(block_label(addr(7)));
        }
        let outcome = structure_by_fcs_detailed(&mut host, &HostConfig::default()).unwrap();
        let HostOutcome::Emitted { body, .. } = outcome else {
            panic!("{outcome:?}");
        };
        format!("{body:?}")
    };
    let (without, with) = (emitted(false), emitted(true));
    assert!(without.contains("Switch {"), "{without}");
    assert!(!with.contains("Switch {"), "{with}");
    let written = format!("{:?}", PreHirLValue::Var("c1".into()));
    assert!(with.contains(&written), "{with}");
    assert!(!without.contains(&written), "{without}");
}

/// The view's `switch` for a table the host does not have whole states every
/// case under its address, and the host's jump as `default`.
#[test]
fn a_view_that_misstates_an_open_table_is_rejected() {
    let cfg = Cfg::whole(vec![Term::switch([1, 2]), Term::Ret, Term::Ret], vec![0]).unwrap();
    let end = |value: Option<PreHirExpr>| Box::new(PreHirStmt::Return(value, StmtOrigin::NONE));
    let open = HostTerm::Open {
        target: var("x"),
        origin: StmtOrigin::NONE,
        cases: vec![(0x1010, 1), (0x1020, 2)],
        otherwise: end(None),
    };
    let ret = HostTerm::Ret(None, StmtOrigin::NONE);
    let tables: HostTables = Tables {
        bodies: vec![vec![]; 3],
        terms: vec![Some(open), Some(ret.clone()), Some(ret)],
        cases: vec![None; 3],
        empty: vec![true; 3],
        can_leave: vec![false, true, true],
    };
    let (own, widths) = (EdgeReturns::new(), Widths::default());
    let from = Original {
        cfg: &cfg,
        tables: &tables,
        own: &own,
        computes_only: &[false; 3],
        widths: &widths,
    };
    let good = rewrite(from).unwrap();
    assert_eq!(check_view(from, &good), Ok(()));
    let table = good.tables.cases[0].clone().unwrap();
    let default = table.default.unwrap();

    let mut swapped = good.clone();
    let crossed = vec![(0x1010, 2), (0x1020, 1)];
    swapped.tables.cases[0] = Some(CaseTable::new(crossed, Some(default)));
    let e = check_view(from, &swapped).expect_err("swapped cases");
    assert_eq!(e.clause, Clause::Case, "{e:?}");

    let mut other = good.clone();
    other.tables.terms[default] = Some(HostTerm::Leave(*end(Some(var("x")))));
    let e = check_view(from, &other).expect_err("another default");
    assert_eq!(e.clause, Clause::Case, "{e:?}");
}
