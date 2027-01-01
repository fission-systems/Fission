//! FCS over a `StructuringHost` (RFC §1, §2, §7; T-07, T-11b, T-12 on a mock).
//!
//! The mock host does not fork on `lower_isolated`, so "a decline leaves the
//! host unchanged" is tested on the real `PreviewBuilder` in `fission-pcode`
//! (RFC T-12); what is checked here is admission, the shape of the emitted
//! statements, determinism of the table capture, and that the emitted
//! statements, run by a small independent interpreter, visit the blocks the
//! CFG does on every condition valuation.

use std::collections::HashMap;

use fission_midend_core::ir::{
    DispatcherCaseMapSource, DispatcherProofScope, DispatcherProofUnit, IndirectControlSurface,
    ProofFailureFamily, SelectorNormalization, StmtOrigin, UnsupportedControlEvidence,
    UnsupportedControlFamily,
};
use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr, PreHirLValue, PreHirStmt, PreHirUnaryOp};
use fission_midend_structuring::fcs::census::decline_reasons;
use fission_midend_structuring::fcs::cfg::Decline;
use fission_midend_structuring::fcs::check_view::check_view;
use fission_midend_structuring::fcs::dispatch::Original;
use fission_midend_structuring::fcs::host::{
    CaptureOrder, HostConfig, HostDecline, HostOutcome, HostPlan, commit_by_fcs, preview_by_fcs,
    structure_by_fcs, structure_by_fcs_detailed,
};
use fission_midend_structuring::fcs::view::{EdgeReturns, HostTables, HostTerm, View, rewrite};
use fission_midend_structuring::fcs::{Cfg, Clause, Tables, Term};
use fission_midend_structuring::host::StructuringHost;
use fission_midend_structuring::linear_types::LoweredTerminator;
use fission_midend_structuring::{apply_virtual_goto_edge, block_label};

use super::virtual_goto_soundness::{MockVirtualGotoHost, assign_const};

/// A CFG as `(terminator kind, targets)`, block `i` at address `0x1000 + 0x10 i`.
#[derive(Clone, Copy, Debug)]
enum T {
    Br(usize),
    Cond(usize, usize),
    Ret,
}

fn addr(b: usize) -> u64 {
    0x1000 + 0x10 * b as u64
}

fn cond_var(b: usize) -> PreHirExpr {
    PreHirExpr::Var(format!("c{b}"))
}

fn host_of(terms: &[T]) -> MockVirtualGotoHost {
    let succ: Vec<Vec<usize>> = terms
        .iter()
        .map(|t| match *t {
            T::Br(x) => vec![x],
            T::Cond(a, b) => vec![a, b],
            T::Ret => vec![],
        })
        .collect();
    let lowered = terms
        .iter()
        .enumerate()
        .map(|(b, t)| match *t {
            T::Br(x) => LoweredTerminator::Goto(addr(x)),
            T::Cond(a, f) => LoweredTerminator::Cond {
                origin: StmtOrigin::NONE,
                cond: cond_var(b),
                true_target: addr(a),
                false_target: Some(addr(f)),
            },
            T::Ret => LoweredTerminator::Return(None, StmtOrigin::NONE),
        })
        .collect();
    MockVirtualGotoHost::new(
        succ,
        (0..terms.len()).map(addr).collect(),
        (0..terms.len())
            .map(|b| vec![assign_const(&format!("b{b}"), b as i64)])
            .collect(),
        lowered,
    )
}

fn config() -> HostConfig {
    HostConfig::default()
}

// ---- the independent interpreter -----------------------------------------

#[derive(Debug, PartialEq)]
enum Flow {
    Done,
    Break,
    Continue,
    Ret,
    Goto(String),
}

/// Where a run that goes on for ever is cut off. A graph without loops visits
/// no block twice and none here has this many, so none of its runs is cut off.
const LONGEST: usize = 200;

fn visit(name: &str, trace: &mut Vec<String>) -> Flow {
    if trace.len() == LONGEST {
        return Flow::Ret;
    }
    trace.push(name.into());
    Flow::Done
}

/// What the condition of a block is now. It is the other way round the next
/// time, so that a loop is not either left at once or never.
fn ask(name: &str, vals: &mut HashMap<String, bool>) -> bool {
    let value = vals.get_mut(name).expect("a condition of the graph");
    *value = !*value;
    !*value
}

fn eval(e: &PreHirExpr, vals: &mut HashMap<String, bool>) -> bool {
    match e {
        PreHirExpr::Var(v) => ask(v, vals),
        PreHirExpr::Const(value, _) => *value != 0,
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr,
            ..
        } => !eval(expr, vals),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs,
            rhs,
            ..
        } => eval(lhs, vals) && eval(rhs, vals),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalOr,
            lhs,
            rhs,
            ..
        } => eval(lhs, vals) || eval(rhs, vals),
        other => panic!("unexpected condition {other:?}"),
    }
}

/// Run one statement; a nested list is run to its own end first.
fn step(
    stmt: &PreHirStmt,
    vals: &mut HashMap<String, bool>,
    trace: &mut Vec<String>,
    fuel: &mut u32,
) -> Flow {
    match stmt {
        PreHirStmt::Label(_) => Flow::Done,
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            ..
        } => visit(name, trace),
        PreHirStmt::While { cond, body, .. } => match eval(cond, vals) {
            true => repeat(cond, body, (vals, trace, fuel)),
            false => Flow::Done,
        },
        PreHirStmt::DoWhile { cond, body, .. } => repeat(cond, body, (vals, trace, fuel)),
        PreHirStmt::Break => Flow::Break,
        PreHirStmt::Continue => Flow::Continue,
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            let body = if eval(cond, vals) {
                then_body
            } else {
                else_body
            };
            exec(body, vals, trace, fuel)
        }
        PreHirStmt::Goto(l) => Flow::Goto(l.clone()),
        PreHirStmt::Return(value, _) => {
            if let Some(value) = value {
                trace.push(returns(value));
            }
            Flow::Ret
        }
        other => panic!("unexpected statement {other:?}"),
    }
}

/// `do body while (cond);`.
fn repeat(
    cond: &PreHirExpr,
    body: &[PreHirStmt],
    (vals, trace, fuel): (&mut HashMap<String, bool>, &mut Vec<String>, &mut u32),
) -> Flow {
    loop {
        match exec(body, vals, trace, fuel) {
            Flow::Done | Flow::Continue if eval(cond, vals) => {}
            Flow::Done | Flow::Continue | Flow::Break => return Flow::Done,
            leaves => return leaves,
        }
    }
}

/// How a trace states the value a `return` gives.
fn returns(value: &PreHirExpr) -> String {
    format!("return {value:?}")
}

/// Where a `goto l` lands in `list`: the label's position, if it is there.
fn label_position(list: &[PreHirStmt], l: &str) -> Option<usize> {
    list.iter()
        .position(|s| matches!(s, PreHirStmt::Label(x) if x == l))
}

fn exec(
    list: &[PreHirStmt],
    vals: &mut HashMap<String, bool>,
    trace: &mut Vec<String>,
    fuel: &mut u32,
) -> Flow {
    let mut pc = 0;
    while pc < list.len() {
        *fuel = fuel
            .checked_sub(1)
            .expect("emitted program does not terminate");
        match step(&list[pc], vals, trace, fuel) {
            Flow::Done => pc += 1,
            Flow::Goto(l) => match label_position(list, &l) {
                Some(at) => pc = at,
                None => return Flow::Goto(l),
            },
            leaves => return leaves,
        }
    }
    Flow::Done
}

fn run(body: &[PreHirStmt], vals: &HashMap<String, bool>) -> Vec<String> {
    let mut trace = Vec::new();
    let mut fuel = 10_000;
    let vals = &mut vals.clone();
    assert_eq!(exec(body, vals, &mut trace, &mut fuel), Flow::Ret);
    trace
}

fn cfg_trace(terms: &[T], vals: &HashMap<String, bool>) -> Vec<String> {
    trace_without(terms, vals, None)
}

/// The blocks a run visits, but for one that leaves no trace.
fn trace_without(terms: &[T], vals: &HashMap<String, bool>, silent: Option<usize>) -> Vec<String> {
    let mut out = Vec::new();
    let mut b = 0;
    let vals = &mut vals.clone();
    while Some(b) == silent || visit(&format!("b{b}"), &mut out) != Flow::Ret {
        b = match terms[b] {
            T::Br(x) => x,
            T::Cond(t, f) => [f, t][usize::from(ask(&format!("c{b}"), vals))],
            T::Ret => break,
        };
    }
    out
}

fn every_valuation(n: usize) -> impl Iterator<Item = HashMap<String, bool>> {
    (0u32..1 << n).map(move |mask| {
        (0..n)
            .map(|b| (format!("c{b}"), mask >> b & 1 == 1))
            .collect()
    })
}

fn has_goto(list: &[PreHirStmt]) -> bool {
    list.iter().any(|s| match s {
        PreHirStmt::Goto(_) => true,
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => has_goto(then_body) || has_goto(else_body),
        _ => false,
    })
}

// ---- tests ---------------------------------------------------------------

/// The return-join diamond has a goto-free structured form.
#[test]
fn diamond_emits_a_goto_free_body_that_follows_the_cfg() {
    let terms = [T::Cond(1, 2), T::Br(3), T::Br(3), T::Ret];
    let mut host = host_of(&terms);
    let HostOutcome::Emitted { body, .. } =
        structure_by_fcs_detailed(&mut host, &config()).unwrap()
    else {
        panic!("diamond must be emitted");
    };
    assert!(!has_goto(&body), "the diamond needs no goto");
    for vals in every_valuation(terms.len()) {
        assert_eq!(run(&body, &vals), cfg_trace(&terms, &vals));
    }
}

/// T-07: a switch is not admitted (A5); the host is not asked to lower
/// bodies for it.
#[test]
fn a_switch_terminator_is_declined() {
    let mut with_switch = host_of(&[T::Cond(1, 2), T::Br(3), T::Br(3), T::Ret]);
    with_switch.replace_terminator(
        1,
        LoweredTerminator::Switch {
            expr: cond_var(1),
            targets: vec![addr(3)],
            default_target: Some(addr(3)),
            min_val: 0,
            proof: None,
            origin: StmtOrigin::NONE,
        },
    );
    match structure_by_fcs_detailed(&mut with_switch, &config()).unwrap() {
        HostOutcome::Declined(HostDecline::UnsupportedTerminator(1)) => {}
        other => panic!("expected an unsupported-terminator decline, got {other:?}"),
    }
    assert!(
        structure_by_fcs(&mut with_switch, &config())
            .unwrap()
            .is_none()
    );
}

fn body_for(terms: &[T], bodies: &[(usize, Vec<PreHirStmt>)]) -> Vec<PreHirStmt> {
    let mut host = host_of(terms);
    for (block, body) in bodies {
        host.stmts[*block] = body.clone();
    }
    let body = structure_by_fcs(&mut host, &config()).unwrap();
    body.unwrap_or_else(|| panic!("{terms:?} is planned"))
}

/// A test in front of the round, at its end, and behind other work.
#[test]
fn a_loop_is_written_after_where_its_test_stands() {
    let top = [T::Cond(1, 2), T::Br(0), T::Ret];
    let nothing_first = body_for(&top, &[(0, Vec::new())]);
    assert!(
        matches!(&nothing_first[0], PreHirStmt::While { cond, .. } if *cond == cond_var(0)),
        "{nothing_first:?}"
    );
    let work_first = body_for(&top, &[]);
    assert!(
        matches!(&work_first[0], PreHirStmt::While { cond, .. } if matches!(cond, PreHirExpr::Const(1, _))),
        "{work_first:?}"
    );
    let bottom = body_for(&[T::Br(1), T::Cond(0, 2), T::Ret], &[]);
    assert!(
        matches!(&bottom[0], PreHirStmt::DoWhile { cond, .. } if *cond == cond_var(1)),
        "{bottom:?}"
    );
}

/// The answers that the bits of `seed`, repeated, give to `n` tests.
fn answers(n: usize, seed: u64) -> HashMap<String, bool> {
    (0..n)
        .map(|b| (format!("c{b}"), seed >> (b % 64) & 1 == 1))
        .collect()
}

/// Nothing stops at 64 blocks: 65 in a row, and 40 diamonds in a row.
#[test]
fn a_function_of_any_size_is_planned() {
    let next = |b: usize| if b == 64 { T::Ret } else { T::Br(b + 1) };
    let row: Vec<T> = (0..65).map(next).collect();
    let diamond = |i: usize| {
        let b = 3 * i;
        [T::Cond(b + 1, b + 2), T::Br(b + 3), T::Br(b + 3)]
    };
    let diamonds: Vec<T> = (0..40).flat_map(diamond).chain([T::Ret]).collect();
    for terms in [row, diamonds] {
        let outcome = structure_by_fcs_detailed(&mut host_of(&terms), &config()).unwrap();
        let HostOutcome::Emitted { body, .. } = outcome else {
            panic!("{} blocks: {outcome:?}", terms.len());
        };
        assert!(!has_goto(&body));
        for seed in [0, u64::MAX, 0x9249_2492_4924_9249, 0x5DEE_CE66_D1CE_4E5B] {
            let vals = answers(terms.len(), seed);
            assert_eq!(run(&body, &vals), cfg_trace(&terms, &vals));
        }
    }
}

#[test]
fn virtualized_edges_are_declined() {
    let mut host = host_of(&[T::Cond(1, 2), T::Cond(2, 3), T::Ret, T::Ret]);
    assert!(apply_virtual_goto_edge(&mut host, 1, 2));
    match structure_by_fcs_detailed(&mut host, &config()).unwrap() {
        HostOutcome::Declined(HostDecline::VirtualOrIrreducible) => {}
        other => panic!("expected a virtual-edge decline, got {other:?}"),
    }
}

/// T-11b: the body table is captured in a different order, the output is the
/// same, byte for byte.
#[test]
fn table_capture_order_does_not_change_the_output() {
    let mut rng = 0x9e37_79b9_7f4a_7c15u64;
    let mut checked = 0;
    for _ in 0..60 {
        let terms = random_terms(&mut rng, 6);
        let a = structure_by_fcs(&mut host_of(&terms), &config()).unwrap();
        let d = HostConfig {
            order: CaptureOrder::TopologicalLargestFirst,
            ..HostConfig::default()
        };
        let b = structure_by_fcs(&mut host_of(&terms), &d).unwrap();
        assert_eq!(a, b, "capture order changed the output for {terms:?}");
        checked += a.is_some() as usize;
    }
    assert!(
        checked == 60,
        "too few emitted CFGs to mean anything: {checked}"
    );
}

fn next(rng: &mut u64) -> u64 {
    *rng = rng
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1442695040888963407);
    *rng >> 33
}

/// A random acyclic CFG on `n` blocks (all edges go forward), every block
/// reachable from block 0.
fn random_terms(rng: &mut u64, n: usize) -> Vec<T> {
    loop {
        let terms = random_forward_terms(rng, n);
        let mut seen = vec![false; n];
        seen[0] = true;
        for b in 0..n {
            if !seen[b] {
                continue;
            }
            match terms[b] {
                T::Br(x) => seen[x] = true,
                T::Cond(a, f) => {
                    seen[a] = true;
                    seen[f] = true;
                }
                T::Ret => {}
            }
        }
        if seen.iter().all(|&s| s) {
            return terms;
        }
    }
}

fn random_forward_terms(rng: &mut u64, n: usize) -> Vec<T> {
    (0..n)
        .map(|b| {
            if b + 1 == n {
                return T::Ret;
            }
            let span = (n - b - 1) as u64;
            let pick = |r: &mut u64| b + 1 + (next(r) % span) as usize;
            match next(rng) % 4 {
                0 => T::Ret,
                1 => T::Br(pick(rng)),
                _ => {
                    let a = pick(rng);
                    let mut f = pick(rng);
                    if f == a {
                        f = if a + 1 < n { a + 1 } else { a - 1 };
                    }
                    if f <= b || f == a {
                        T::Br(a)
                    } else {
                        T::Cond(a, f)
                    }
                }
            }
        })
        .collect()
}

/// Mechanical evidence: every emitted body, run by an interpreter that shares
/// no code with the checker, visits the same blocks as the CFG on every
/// valuation of the block conditions.
#[test]
fn emitted_bodies_follow_the_cfg_on_every_valuation() {
    let mut rng = 0x1234_5678_9abc_def0u64;
    let (mut emitted, mut runs, mut with_goto) = (0, 0, 0);
    for _ in 0..400 {
        let terms = random_terms(&mut rng, 6);
        let mut host = host_of(&terms);
        match structure_by_fcs_detailed(&mut host, &config()).unwrap() {
            HostOutcome::Emitted { body, .. } => {
                emitted += 1;
                with_goto += has_goto(&body) as usize;
                for vals in every_valuation(terms.len()) {
                    assert_eq!(
                        run(&body, &vals),
                        cfg_trace(&terms, &vals),
                        "trace differs for {terms:?}: {body:#?}"
                    );
                    runs += 1;
                }
            }
            other => panic!("unexpected outcome for {terms:?}: {other:?}"),
        }
    }
    eprintln!("emitted {emitted} ({with_goto} with goto), {runs} runs");
    assert!(emitted == 400 && with_goto >= 1);
}

/// Give some blocks an edge to themselves or to a block before them.
fn turn_some_back(terms: &mut [T], rng: &mut u64) {
    for (b, term) in terms.iter_mut().enumerate() {
        let back = (next(rng) % (b as u64 + 1)) as usize;
        match *term {
            T::Br(to) if next(rng) % 2 == 0 => *term = T::Cond(to, back),
            T::Cond(_, to) if next(rng) % 4 == 0 => *term = T::Cond(back, to),
            _ => {}
        }
    }
}

/// Count the `while (1)`, tested `while` and `do` loops of `list`.
fn count_loops(list: &[PreHirStmt], seen: &mut [usize; 3]) {
    for s in list {
        match s {
            PreHirStmt::While { cond, body, .. } => {
                let is_tested = !matches!(cond, PreHirExpr::Const(..));
                seen[usize::from(is_tested)] += 1;
                count_loops(body, seen);
            }
            PreHirStmt::DoWhile { body, .. } => {
                seen[2] += 1;
                count_loops(body, seen);
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                count_loops(then_body, seen);
                count_loops(else_body, seen);
            }
            _ => {}
        }
    }
}

/// Random CFGs with edges in both directions, from the same generator as the
/// loop-free ones. A graph the turned edge cut a block off is skipped.
fn random_loopy_graphs(seed: u64, graphs: usize) -> Vec<Vec<T>> {
    let mut rng = seed;
    let mut out = Vec::new();
    for _ in 0..graphs {
        let mut terms = random_terms(&mut rng, 6);
        turn_some_back(&mut terms, &mut rng);
        let outcome = structure_by_fcs_detailed(&mut host_of(&terms), &config()).unwrap();
        match outcome {
            HostOutcome::Emitted { .. } => out.push(terms),
            HostOutcome::Declined(HostDecline::Admission(Decline::Unreachable)) => {}
            other => panic!("{terms:?}: {other:?}"),
        }
    }
    out
}

/// The same with edges in both directions. One block has no statements, which
/// makes a loop whose first statement is its test.
#[test]
fn loops_follow_the_cfg_on_every_valuation() {
    let mut rng = 0x9a8b_7c6d_5e4f_3021u64;
    let mut seen = [0usize; 3];
    for terms in random_loopy_graphs(0x0fed_cba9_8765_4321, 400) {
        let silent = (next(&mut rng) % 6) as usize;
        let body = body_for(&terms, &[(silent, Vec::new())]);
        count_loops(&body, &mut seen);
        for vals in every_valuation(terms.len()) {
            assert_eq!(
                run(&body, &vals),
                trace_without(&terms, &vals, Some(silent)),
                "trace differs for {terms:?}: {body:#?}"
            );
        }
    }
    assert!(seen.iter().all(|&n| n > 15), "{seen:?}");
}

/// The control of the stop rule on loops: every edge a jump, no loop statement.
#[test]
fn a_loop_as_jumps_follows_the_cfg() {
    let seed = HostConfig {
        plan: HostPlan::AllGotos,
        ..config()
    };
    let mut fixed = vec![
        // A test at the top, at the bottom, and a block that leads to itself.
        vec![T::Cond(1, 2), T::Br(0), T::Ret],
        vec![T::Br(1), T::Cond(0, 2), T::Ret],
        vec![T::Cond(0, 1), T::Ret],
        // A cycle entered at two blocks.
        vec![T::Cond(1, 2), T::Br(2), T::Cond(1, 3), T::Ret],
    ];
    fixed.extend(random_loopy_graphs(0x1f2e_3d4c_5b6a_7988, 100));
    let mut backward = 0;
    for terms in fixed {
        let mut host = host_of(&terms);
        let outcome = structure_by_fcs_detailed(&mut host, &seed).unwrap();
        let HostOutcome::Emitted { body, .. } = outcome else {
            panic!("{terms:?}: {outcome:?}");
        };
        let mut loops = [0usize; 3];
        count_loops(&body, &mut loops);
        assert_eq!(loops, [0; 3], "{body:#?}");
        let goes_back = |(b, t): (usize, &T)| match *t {
            T::Br(x) => x <= b,
            T::Cond(x, y) => x <= b || y <= b,
            T::Ret => false,
        };
        backward += usize::from(terms.iter().enumerate().any(goes_back));
        for vals in every_valuation(terms.len()) {
            assert_eq!(
                run(&body, &vals),
                cfg_trace(&terms, &vals),
                "trace differs for {terms:?}: {body:#?}"
            );
        }
    }
    assert!(backward > 50, "too few loops to mean anything: {backward}");
}

/// The outcome names the first failed check; the census names every one.
#[test]
fn the_census_reports_every_reason_not_only_the_first() {
    // 0 -> {1, 2}; 1 -> 1 (a loop, which is no reason); 2: a switch without a
    // table; 3: unreachable return.
    let mut host = host_of(&[T::Cond(1, 2), T::Br(1), T::Ret, T::Ret]);
    host.replace_terminator(
        2,
        LoweredTerminator::Switch {
            origin: StmtOrigin::NONE,
            expr: PreHirExpr::Var("s".into()),
            targets: vec![],
            default_target: None,
            min_val: 0,
            proof: None,
        },
    );
    let outcome = structure_by_fcs_detailed(&mut host, &config()).unwrap();
    assert_eq!(outcome.reason(), "unsupported-terminator");
    let reasons: Vec<_> = decline_reasons(&mut host).into_iter().collect();
    assert_eq!(reasons, ["switch", "unreachable"]);
}

/// Admission declines all of these as an unsupported terminator.
#[test]
fn the_census_names_each_kind_of_unsupported_terminator() {
    // A `Fallthrough(None)` is a reason only on a block that keeps a successor.
    // On a successor-less leaf block it is admitted as a bare `return;`.
    let mut host = host_of(&[T::Cond(1, 2), T::Ret, T::Ret]);
    assert!(decline_reasons(&mut host).is_empty());
    host.replace_terminator(1, LoweredTerminator::Fallthrough(None));
    assert!(decline_reasons(&mut host).is_empty());
    assert!(structure_by_fcs(&mut host, &config()).unwrap().is_some());

    let mut host = host_of(&[T::Br(1), T::Ret]);
    host.replace_terminator(0, LoweredTerminator::Fallthrough(None));
    let outcome = structure_by_fcs_detailed(&mut host, &config()).unwrap();
    assert_eq!(outcome.reason(), "unsupported-terminator");
    let reasons: Vec<_> = decline_reasons(&mut host).into_iter().collect();
    assert_eq!(reasons, ["no-successor"]);

    // An external target is a reason only on a block that keeps a successor.
    let mut host = host_of(&[T::Br(1), T::Cond(2, 3), T::Ret, T::Ret]);
    host.replace_terminator(
        0,
        unsupported(UnsupportedControlFamily::ExternalTarget, None),
    );
    host.replace_terminator(
        2,
        unsupported(UnsupportedControlFamily::MissingTargets, None),
    );
    host.replace_terminator(
        3,
        unsupported(UnsupportedControlFamily::ExternalTarget, None),
    );
    let reasons: Vec<_> = decline_reasons(&mut host).into_iter().collect();
    assert_eq!(reasons, ["external-target", "missing-targets"]);
}

fn unsupported(
    failure_family: UnsupportedControlFamily,
    target_expr: Option<PreHirExpr>,
) -> LoweredTerminator {
    LoweredTerminator::Unsupported {
        evidence: UnsupportedControlEvidence {
            opcode: "Branch".into(),
            source_block: None,
            target_expr: None,
            successor_targets: vec![],
            failure_family,
            surface: IndirectControlSurface::BranchInd,
            confidence: 0,
        },
        target_expr,
    }
}

/// A branch out of the function is a leaf like `Return`: the host's statement
/// for it is placed once, and nothing after it runs.
#[test]
fn a_branch_out_of_the_function_is_placed_like_a_return() {
    let terms = [T::Cond(1, 2), T::Ret, T::Cond(3, 4), T::Ret, T::Ret];
    let mut host = host_of(&terms);
    let callee = PreHirExpr::Var("callee".into());
    host.replace_terminator(
        1,
        unsupported(
            UnsupportedControlFamily::ExternalTarget,
            Some(callee.clone()),
        ),
    );
    let outcome = structure_by_fcs_detailed(&mut host, &config()).unwrap();
    let HostOutcome::Emitted { body, .. } = outcome else {
        panic!("expected a body, got {outcome:?}");
    };
    for vals in every_valuation(terms.len()) {
        let mut want = cfg_trace(&terms, &vals);
        if want.last().is_some_and(|b| b == "b1") {
            want.push(returns(&callee));
        }
        assert_eq!(run(&body, &vals), want);
    }
    let text = format!("{body:?}");
    assert_eq!(text.matches(&format!("{callee:?}")).count(), 1, "{text}");
}

/// Three transfers that must not become leaves: one that keeps a successor,
/// one whose targets are unknown, and one the host's statement does not end.
#[test]
fn a_transfer_that_may_stay_in_the_function_is_declined() {
    let callee = || Some(PreHirExpr::Var("callee".into()));
    let external = UnsupportedControlFamily::ExternalTarget;
    for (block, t) in [
        (0, unsupported(external, callee())),
        (
            2,
            unsupported(UnsupportedControlFamily::MissingTargets, callee()),
        ),
        (2, unsupported(external, None)),
    ] {
        let mut host = host_of(&[T::Br(1), T::Cond(2, 3), T::Ret, T::Ret]);
        host.replace_terminator(block, t);
        match structure_by_fcs_detailed(&mut host, &config()).unwrap() {
            HostOutcome::Declined(HostDecline::UnsupportedTerminator(b)) => assert_eq!(b, block),
            other => panic!("block {block}: expected a decline, got {other:?}"),
        }
    }
}

// ---- a shared `return` whose edges carry values (ADR 0038, P1) -------------

/// The value the edge `pred -> join` carries.
fn edge_value(pred: usize, join: usize) -> PreHirExpr {
    PreHirExpr::Var(format!("v{pred}_{join}"))
}

/// What the function does when the edges in `own` return where they are: the
/// blocks up to the edge, then its value.
fn trace_with_values(
    terms: &[T],
    own: &[(usize, usize)],
    vals: &HashMap<String, bool>,
) -> Vec<String> {
    let blocks = cfg_trace(terms, vals);
    let index = |name: &String| name[1..].parse::<usize>().unwrap();
    let mut out = Vec::new();
    for pair in blocks.windows(2) {
        out.push(pair[0].clone());
        let edge = (index(&pair[0]), index(&pair[1]));
        if own.contains(&edge) {
            out.push(returns(&edge_value(edge.0, edge.1)));
            return out;
        }
    }
    out.extend(blocks.last().cloned());
    out
}

fn host_with_values(terms: &[T], own: &[(usize, usize)]) -> MockVirtualGotoHost {
    let mut host = host_of(terms);
    for &(pred, join) in own {
        host.return_values
            .insert((pred, join), edge_value(pred, join));
    }
    host
}

fn assert_follows_with_values(terms: &[T], own: &[(usize, usize)]) -> Vec<PreHirStmt> {
    assert_plan_follows(terms, own, &config())
}

fn assert_plan_follows(
    terms: &[T],
    own: &[(usize, usize)],
    config: &HostConfig,
) -> Vec<PreHirStmt> {
    let mut host = host_with_values(terms, own);
    let outcome = structure_by_fcs_detailed(&mut host, config).unwrap();
    let HostOutcome::Emitted { body, .. } = outcome else {
        panic!("{terms:?} with {own:?}: {outcome:?}");
    };
    for vals in every_valuation(terms.len()) {
        assert_eq!(
            run(&body, &vals),
            trace_with_values(terms, own, &vals),
            "{terms:?} with {own:?}: {body:#?}"
        );
    }
    body
}

/// Both arms jump to one `return`, each with its own value; both survive.
#[test]
fn each_edge_into_a_shared_return_returns_its_own_value() {
    let terms = [T::Cond(1, 2), T::Br(3), T::Br(3), T::Ret];
    let body = assert_follows_with_values(&terms, &[(1, 3), (2, 3)]);
    assert!(!has_goto(&body));
}

/// Three ways in: a conditional's arm and a jump with values of their own, and
/// one the host has no answer for, which still enters the join.
#[test]
fn an_edge_without_a_value_still_enters_the_join() {
    let terms = [T::Cond(1, 2), T::Cond(4, 3), T::Br(4), T::Br(4), T::Ret];
    let body = assert_follows_with_values(&terms, &[(1, 4), (2, 4)]);
    assert_eq!(
        format!("{body:?}").matches("\"b4\"").count(),
        1,
        "the join is placed once"
    );
}

/// The join states the same value and does nothing else: one `return` is
/// enough, and the reader sees one.
#[test]
fn edges_that_carry_the_joins_own_value_share_its_return() {
    let mut host = host_of(&[T::Cond(1, 2), T::Br(3), T::Br(3), T::Ret]);
    let shared = PreHirExpr::Var("x".into());
    host.stmts[3] = vec![];
    host.replace_terminator(
        3,
        LoweredTerminator::Return(Some(shared.clone()), StmtOrigin::NONE),
    );
    host.return_values.insert((1, 3), shared.clone());
    host.return_values.insert((2, 3), shared);
    let body = structure_by_fcs(&mut host, &config()).unwrap().unwrap();
    assert_eq!(format!("{body:?}").matches("Return(").count(), 1);
}

/// Skipping the join would lose an effect, or the value would run a call the
/// block already made: neither `return` is right, so there is no body.
#[test]
fn a_value_that_cannot_replace_the_join_is_declined() {
    let call = || PreHirExpr::Call {
        origin: None,
        target: "f".into(),
        args: vec![],
        ty: fission_midend_core::ir::NirType::Unknown,
    };
    let terms = [T::Cond(1, 2), T::Br(3), T::Br(3), T::Ret];
    let effect = PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var("r".into()),
        rhs: call(),
    };
    let mut join_acts = host_with_values(&terms, &[(1, 3)]);
    join_acts.stmts[3] = vec![effect];
    let mut value_acts = host_of(&terms);
    value_acts.return_values.insert((1, 3), call());
    for mut host in [join_acts, value_acts] {
        let outcome = structure_by_fcs_detailed(&mut host, &config()).unwrap();
        assert!(
            matches!(
                outcome,
                HostOutcome::Declined(HostDecline::ReturnJoinCarriesValue(3))
            ),
            "{outcome:?}"
        );
        let reasons: Vec<_> = decline_reasons(&mut host).into_iter().collect();
        assert_eq!(reasons, ["return-join-carries-value"]);
    }
}

/// A random subset of the edges into the returns of `terms` with several ways
/// in.
fn some_edges_into_shared_returns(terms: &[T], rng: &mut u64) -> Vec<(usize, usize)> {
    let edges = terms.iter().enumerate().flat_map(|(b, t)| match *t {
        T::Br(x) => vec![(b, x)],
        T::Cond(x, y) => vec![(b, x), (b, y)],
        T::Ret => vec![],
    });
    let edges: Vec<(usize, usize)> = edges.collect();
    let shared =
        |j: usize| matches!(terms[j], T::Ret) && edges.iter().filter(|(_, x)| *x == j).count() >= 2;
    let mut own = edges.clone();
    own.retain(|&(_, j)| shared(j) && next(rng) % 3 != 0);
    own
}

/// Random CFGs, random subsets of the edges into shared returns.
#[test]
fn values_on_random_edges_reach_the_reader_on_those_edges_only() {
    let mut rng = 0x51ed_270b_9f0a_11c3u64;
    let (mut split, mut with_goto) = (0, 0);
    for _ in 0..300 {
        let terms = random_terms(&mut rng, 6);
        let own = some_edges_into_shared_returns(&terms, &mut rng);
        let body = assert_follows_with_values(&terms, &own);
        split += !own.is_empty() as usize;
        with_goto += has_goto(&body) as usize;
    }
    eprintln!("300 CFGs, {split} with values on edges, {with_goto} with goto");
    assert!(split >= 100 && with_goto >= 1);
}

/// Whether some way from `b` comes back to it.
fn is_on_a_cycle(terms: &[T], b: usize) -> bool {
    let targets = |b: usize| match terms[b] {
        T::Br(x) => vec![x],
        T::Cond(x, y) => vec![x, y],
        T::Ret => vec![],
    };
    let mut seen = vec![false; terms.len()];
    let mut work = targets(b);
    while let Some(x) = work.pop() {
        if !std::mem::replace(&mut seen[x], true) {
            work.extend(targets(x));
        }
    }
    seen[b]
}

/// The same with loops, under both plans. A value on an edge out of a loop, or
/// into a return behind it, makes a `return` that the view gives no label.
#[test]
fn values_on_edges_of_loops_reach_the_reader_on_those_edges_only() {
    // `for (..) { if (c2) return v2_5; } return v4_5;`
    let early_return = vec![
        T::Br(1),
        T::Cond(2, 4),
        T::Cond(5, 3),
        T::Br(1),
        T::Br(5),
        T::Ret,
    ];
    let mut graphs = vec![(early_return, vec![(2, 5), (4, 5)])];
    let mut rng = 0x6c62_272e_07bb_0142u64;
    for terms in random_loopy_graphs(0x2b99_2ddf_a232_49d6, 600) {
        let own = some_edges_into_shared_returns(&terms, &mut rng);
        graphs.push((terms, own));
    }
    let seed = HostConfig {
        plan: HostPlan::AllGotos,
        ..config()
    };
    let mut from_loops = 0;
    for (terms, own) in &graphs {
        from_loops += usize::from(own.iter().any(|&(b, _)| is_on_a_cycle(terms, b)));
        for config in [config(), seed] {
            assert_plan_follows(terms, own, &config);
        }
    }
    eprintln!(
        "{} CFGs, {from_loops} with values on edges from a loop",
        graphs.len()
    );
    assert!(
        from_loops > 50,
        "too few values on the edges of loops: {from_loops}"
    );
}

fn returning(v: &str) -> HostTerm {
    HostTerm::Ret(Some(PreHirExpr::Var(v.into())), StmtOrigin::NONE)
}

/// 0 -> {1, 2}; 1 -> {4, 3}; 2 -> 4; 3 -> 4; 4 returns.
fn joined_return() -> (Cfg, HostTables) {
    let terms = vec![
        Term::Cond(1, 2),
        Term::Cond(4, 3),
        Term::Br(4),
        Term::Br(4),
        Term::Ret,
    ];
    let test = |b| Some(HostTerm::Cond(cond_var(b), StmtOrigin::NONE));
    let tables = Tables {
        bodies: (0..5).map(|b| vec![assign_const("b", b)]).collect(),
        terms: vec![test(0), test(1), None, None, Some(returning("r"))],
        cases: vec![None; 5],
        empty: vec![false; 5],
        can_leave: vec![false; 5],
    };
    (Cfg::new(terms).unwrap(), tables)
}

/// The graph of `view` with another terminator for `node`.
fn rewire(view: &mut View, node: usize, term: Term) {
    let mut terms: Vec<Term> = (0..view.cfg.n()).map(|b| view.cfg.term(b)).collect();
    terms[node] = term;
    view.cfg = Cfg::new(terms).unwrap();
}

/// What each says of [`joined_return`] that the host did not. Nodes 0 to 4 are
/// the blocks; node 5 is the `return` of block 1's true arm.
const WRONG_VIEWS: [(&str, Clause, fn(&mut View)); 13] = [
    ("another edge's value on an arm", Clause::Edge, |v| {
        v.tables.terms[5] = Some(returning("v2"))
    }),
    ("the join's value on an arm", Clause::Edge, |v| {
        v.tables.terms[5] = Some(returning("r"))
    }),
    ("the wrong arm leaves", Clause::Edge, |v| {
        rewire(v, 1, Term::Cond(3, 5))
    }),
    ("a second edge to an arm's return", Clause::Own, |v| {
        rewire(v, 3, Term::Cond(4, 5))
    }),
    ("an arm's return with a body", Clause::Own, |v| {
        v.tables.bodies[5].push(assign_const("b", 5));
        v.tables.empty[5] = false;
    }),
    ("an arm's return that goes on", Clause::Own, |v| {
        rewire(v, 5, Term::Br(4))
    }),
    ("another block's test", Clause::Edge, |v| {
        v.tables.terms[1] = v.tables.terms[0].clone()
    }),
    ("the join's value on an edge", Clause::Edge, |v| {
        v.tables.terms[2] = Some(returning("r"))
    }),
    ("a changed body", Clause::Edge, |v| {
        v.tables.bodies[3].clear();
        v.tables.empty[3] = true;
    }),
    ("statements called nothing", Clause::Prov, |v| {
        v.tables.empty[3] = true
    }),
    ("an entry of the table gone", Clause::Prov, |v| {
        v.tables.empty.pop();
    }),
    ("swapped arms", Clause::Edge, |v| {
        rewire(v, 0, Term::Cond(2, 1))
    }),
    ("a block that stands twice", Clause::Own, |v| {
        v.blocks[3] = 0
    }),
];

/// The checker compares the graph to plan with the original edge by edge.
#[test]
fn the_checker_rejects_a_view_that_changes_the_function() {
    let (cfg, tables) = joined_return();
    let widths = Default::default();
    let original = |own| Original {
        cfg: &cfg,
        tables: &tables,
        own,
        computes_only: &[false; 5],
        widths: &widths,
    };
    let own = EdgeReturns::from([((1, 4), returning("v1")), ((2, 4), returning("v2"))]);
    let clause_of = |view: &View| check_view(original(&own), view).map_err(|e| e.clause);
    let good = rewrite(original(&own)).unwrap();
    assert_eq!(clause_of(&good), Ok(()));
    for (what, clause, change) in WRONG_VIEWS {
        let mut view = good.clone();
        change(&mut view);
        assert_eq!(clause_of(&view), Err(clause), "{what}");
    }
    // An edge that returns on its own although the host gave it no value.
    let mut more = own.clone();
    more.insert((3, 4), returning("r"));
    let view = rewrite(original(&more)).unwrap();
    assert_eq!(clause_of(&view), Err(Clause::Edge));
}

/// The view of blocks without a table, with these edge returns, and what the
/// check says of it after `change`.
fn view_of(terms: &[Term], own: &EdgeReturns, change: fn(&mut View)) -> (View, Result<(), Clause>) {
    let n = terms.len();
    let leaf = |b: usize| match terms[b] {
        Term::Cond(..) => Some(HostTerm::Cond(cond_var(b), StmtOrigin::NONE)),
        Term::Ret => Some(returning("r")),
        _ => None,
    };
    let tables = Tables {
        bodies: (0..n).map(|b| vec![assign_const("b", b as i64)]).collect(),
        terms: (0..n).map(leaf).collect(),
        cases: vec![None; n],
        empty: vec![false; n],
        can_leave: vec![false; n],
    };
    let from = Original {
        cfg: &Cfg::new(terms.to_vec()).unwrap(),
        tables: &tables,
        own,
        computes_only: &vec![false; n],
        widths: &Default::default(),
    };
    let mut view = rewrite(from).unwrap();
    change(&mut view);
    let said = check_view(from, &view).map_err(|e| e.clause);
    (view, said)
}

/// `if (c0) { b1 } else return v;`: the `return` is a node, and the block that
/// tests stays as it was.
#[test]
fn an_arms_own_return_is_a_node() {
    let terms = [Term::Cond(1, 2), Term::Br(2), Term::Ret];
    let own = EdgeReturns::from([((0, 2), returning("v"))]);
    let (view, said) = view_of(&terms, &own, |_| {});
    assert_eq!(said, Ok(()));
    assert_eq!(view.blocks, [0, 1, 2]);
    assert_eq!(view.cfg.n(), view.blocks.len() + 1);
    assert_eq!(view.cfg.term(0), Term::Cond(1, 3));
    assert_eq!(view.tables.terms[3], Some(returning("v")));
    assert!(view.tables.bodies[3].is_empty());
    let is_if = |s: &PreHirStmt| matches!(s, PreHirStmt::If { .. });
    assert!(!view.tables.bodies.iter().flatten().any(is_if));
}

/// Two arms with a `return` each: exchanged, each is some edge's, but not its
/// own.
#[test]
fn two_arms_own_returns_are_not_exchanged() {
    let terms = [Term::Cond(1, 3), Term::Cond(2, 3), Term::Br(3), Term::Ret];
    let own = EdgeReturns::from([((0, 3), returning("v0")), ((1, 3), returning("v1"))]);
    let (view, said) = view_of(&terms, &own, |_| {});
    assert_eq!((view.blocks.len(), view.cfg.n(), said), (4, 6, Ok(())));
    let (_, said) = view_of(&terms, &own, |v| v.tables.terms.swap(4, 5));
    assert_eq!(said, Err(Clause::Edge));
}

/// Every label that a list has or jumps to, nested ones included.
fn labels(list: &[PreHirStmt], placed: &mut Vec<String>, wanted: &mut Vec<String>) {
    for s in list {
        match s {
            PreHirStmt::Label(l) => placed.push(l.clone()),
            PreHirStmt::Goto(l) => wanted.push(l.clone()),
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                labels(then_body, placed, wanted);
                labels(else_body, placed, wanted);
            }
            _ => {}
        }
    }
}

/// The control of the stop rule. An arm's own `return` has no block and no
/// label, so it stands in the arm.
#[test]
fn the_seed_jumps_along_every_edge_it_can() {
    type Function<'a> = (&'a [T], &'a [(usize, usize)], usize);
    let functions: [Function; 3] = [
        (&[T::Cond(1, 2), T::Br(3), T::Br(3), T::Ret], &[], 4),
        (&[T::Cond(1, 2), T::Br(2), T::Ret], &[(0, 2)], 2),
        // Both ways out of block 1 return.
        (
            &[T::Cond(1, 2), T::Cond(2, 3), T::Ret, T::Ret],
            &[(0, 2), (1, 2)],
            2,
        ),
    ];
    let seed = HostConfig {
        plan: HostPlan::AllGotos,
        ..config()
    };
    for (terms, own, jumps) in functions {
        let body = assert_plan_follows(terms, own, &seed);
        let (mut placed, mut wanted) = (Vec::new(), Vec::new());
        labels(&body, &mut placed, &mut wanted);
        assert_eq!(wanted.len(), jumps, "{body:#?}");
        assert!(wanted.iter().all(|l| placed.contains(l)), "{body:#?}");
    }
}

/// A preview shows what the commit after it on the same host gives.
#[test]
fn a_commit_gives_what_its_preview_showed() {
    let mut rng = 0x0f1e_2d3c_4b5a_6978u64;
    for i in 0..60 {
        let terms = random_terms(&mut rng, 3 + i % 4);
        let fresh = structure_by_fcs(&mut host_of(&terms), &config()).unwrap();
        assert!(fresh.is_some(), "{terms:?}");
        let mut host = host_of(&terms);
        let preview = preview_by_fcs(&mut host, &config()).unwrap();
        let body = commit_by_fcs(&mut host, &config()).unwrap();
        assert_eq!(preview, fresh, "{terms:?}");
        assert_eq!(body, fresh, "{terms:?}");
    }
}

/// The unwinder enters block 4 from a call of block 1. No terminator says it;
/// the host's successor list does. Block 3 is reached from both entries.
#[test]
fn a_landing_pad_is_a_further_entry() {
    let terms = [T::Cond(1, 2), T::Br(3), T::Ret, T::Ret, T::Br(3)];
    let mut host = host_of(&terms);
    host.successors_mut()[1].push(4);
    host.landing_pads.insert(block_label(addr(4)));
    // The pad is reached, so the census does not call it unreachable.
    assert!(!decline_reasons(&mut host).contains("unreachable"));
    let outcome = structure_by_fcs_detailed(&mut host, &config()).unwrap();
    let HostOutcome::Emitted { body, .. } = outcome else {
        panic!("{outcome:?}");
    };
    let pad = label_position(&body, &block_label(addr(4))).expect("the pad has a label");
    for vals in every_valuation(terms.len()) {
        assert_eq!(run(&body, &vals), cfg_trace(&terms, &vals), "{body:#?}");
        // What is run from the pad is block 4 and then block 3.
        let mut trace = Vec::new();
        let (mut vals, mut fuel) = (vals.clone(), 100);
        let mut left = exec(&body[pad..], &mut vals, &mut trace, &mut fuel);
        if let Flow::Goto(label) = &left {
            let at = label_position(&body, label).expect("a label of the body");
            left = exec(&body[at..], &mut vals, &mut trace, &mut fuel);
        }
        assert_eq!(
            (left, trace.as_slice()),
            (Flow::Ret, &["b4".to_string(), "b3".to_string()][..])
        );
    }
}

/// A call that does not return, in a `try`: the block has no successor but the
/// pad, so it falls off the end.
#[test]
fn an_edge_to_a_landing_pad_alone_is_no_successor() {
    let terms = [T::Br(1), T::Ret, T::Ret];
    let mut host = host_of(&terms);
    host.replace_terminator(1, LoweredTerminator::Fallthrough(None));
    host.successors_mut()[1].push(2);
    host.landing_pads.insert(block_label(addr(2)));
    let outcome = structure_by_fcs_detailed(&mut host, &config()).unwrap();
    assert_eq!(outcome.reason(), "emitted", "{outcome:?}");
}

/// An indirect jump with no successor (`jmp [rax]`, a virtual tail call): the
/// host's statement alone, as a leaf, provided it ends the path.
#[test]
fn an_indirect_jump_with_no_successor_is_a_leaf() {
    let jump = |target: Option<PreHirExpr>| {
        let mut t = unsupported(UnsupportedControlFamily::MissingTargets, target);
        if let LoweredTerminator::Unsupported { evidence, .. } = &mut t {
            evidence.opcode = "BranchInd".into();
        }
        t
    };
    let callee = PreHirExpr::Var("callee".into());
    let terms = [T::Cond(1, 2), T::Ret, T::Ret];
    let mut host = host_of(&terms);
    host.replace_terminator(1, jump(Some(callee.clone())));
    let outcome = structure_by_fcs_detailed(&mut host, &config()).unwrap();
    let HostOutcome::Emitted { body, .. } = outcome else {
        panic!("expected a body, got {outcome:?}");
    };
    for vals in every_valuation(terms.len()) {
        let mut want = cfg_trace(&terms, &vals);
        if want.last().is_some_and(|b| b == "b1") {
            want.push(returns(&callee));
        }
        assert_eq!(run(&body, &vals), want);
    }

    // A statement that does not end the path, and a jump with a successor.
    let mut unended = host_of(&terms);
    unended.replace_terminator(1, jump(None));
    let mut goes_on = host_of(&[T::Cond(1, 2), T::Br(2), T::Ret]);
    goes_on.replace_terminator(1, jump(Some(callee)));
    for mut host in [unended, goes_on] {
        match structure_by_fcs_detailed(&mut host, &config()).unwrap() {
            HostOutcome::Declined(HostDecline::UnsupportedTerminator(1)) => {}
            other => panic!("expected a decline, got {other:?}"),
        }
    }
}

/// A conditional jump to the block it would fall into is a plain jump. A call
/// in its condition still happens.
#[test]
fn a_test_with_one_target_is_a_jump() {
    let terms = [T::Cond(1, 1), T::Ret];
    let call = PreHirExpr::Call {
        origin: None,
        target: "probe".into(),
        args: Vec::new(),
        ty: fission_midend_core::ir::NirType::Unknown,
    };
    for (cond, stays) in [(cond_var(0), false), (call.clone(), true)] {
        let mut host = host_of(&terms);
        host.replace_terminator(
            0,
            LoweredTerminator::Cond {
                origin: StmtOrigin::NONE,
                cond,
                true_target: addr(1),
                false_target: Some(addr(1)),
            },
        );
        let outcome = structure_by_fcs_detailed(&mut host, &config()).unwrap();
        let HostOutcome::Emitted { body, .. } = outcome else {
            panic!("expected a body, got {outcome:?}");
        };
        assert!(
            !body.iter().any(|s| matches!(s, PreHirStmt::If { .. })),
            "{body:?}"
        );
        let calls = body
            .iter()
            .filter(|s| matches!(s, PreHirStmt::Expr(e, _) if *e == call))
            .count();
        assert_eq!(calls, usize::from(stays), "{body:?}");
    }
}

/// The jump of a table the host did not decode whole: it dispatches on the
/// jump's target (no index recovered) and its proof is incomplete.
fn open_table(target: PreHirExpr, to: &[usize]) -> LoweredTerminator {
    let targets: Vec<u64> = to.iter().map(|&b| addr(b)).collect();
    let proof = DispatcherProofUnit {
        selector_expr: "t".into(),
        rendered_selector_expr: None,
        candidate_targets: targets.clone(),
        recovered_cases: vec![(0, targets[0])],
        selector_cardinality: 1,
        target_cardinality: 1,
        case_map_source: DispatcherCaseMapSource::SuccessorOnly,
        default_target: None,
        guard_set: vec![],
        follow_block: None,
        normalization: None,
        legality_witness: None,
        proof_scope: DispatcherProofScope::TerminatorLocal,
        proof_complete: false,
        failure_family: Some(ProofFailureFamily::MissingOrdinalCoverage),
    };
    LoweredTerminator::Switch {
        expr: target,
        targets,
        default_target: None,
        min_val: 0,
        proof: Some(proof),
        origin: StmtOrigin::NONE,
    }
}

/// A `switch` on the jump's target: each successor under its address, and the
/// host's jump, ended by a `return`, for any other value.
#[test]
fn an_incomplete_jump_table_dispatches_on_the_jump_target() {
    let target = PreHirExpr::Var("t".into());
    let single = [T::Br(1), T::Ret];
    let double = [T::Cond(1, 2), T::Ret, T::Ret];
    for (terms, to) in [(&single[..], &[1][..]), (&double[..], &[1, 2][..])] {
        for bare_surface in [false, true] {
            let mut host = host_of(terms);
            host.bare_surface = bare_surface;
            host.replace_terminator(0, open_table(target.clone(), to));
            let outcome = structure_by_fcs_detailed(&mut host, &config()).unwrap();
            let HostOutcome::Emitted { body, .. } = outcome else {
                panic!("expected a body, got {outcome:?}");
            };
            let switch = body.iter().find_map(|s| match s {
                PreHirStmt::Switch {
                    expr,
                    cases,
                    default,
                    ..
                } => Some((expr, cases, default)),
                _ => None,
            });
            let Some((expr, cases, default)) = switch else {
                panic!("no switch in {body:?}");
            };
            assert_eq!(expr, &target);
            let labels: Vec<_> = cases.iter().map(|case| case.values.clone()).collect();
            let addresses: Vec<_> = to.iter().map(|&b| vec![addr(b) as i64]).collect();
            assert_eq!(labels, addresses);
            for (case, &b) in cases.iter().zip(to) {
                let mark = assign_const(&format!("b{b}"), b as i64);
                assert_eq!(case.body.first(), Some(&mark), "{body:?}");
            }
            let returned = match &default[..] {
                [PreHirStmt::Return(Some(value), _)] => value,
                other => panic!("the default does not end the function: {other:?}"),
            };
            match returned {
                PreHirExpr::Call { args, .. } if bare_surface => {
                    assert_eq!(args[..], std::slice::from_ref(&target)[..]);
                }
                value => assert_eq!(value, &target),
            }
        }
    }
}

/// What the representation cannot state: an index rather than the target, a
/// selector that calls, a successor the table does not name, and a landing pad
/// among the targets.
#[test]
fn an_incomplete_table_that_cannot_be_stated_is_declined() {
    let target = PreHirExpr::Var("t".into());
    let call = PreHirExpr::Call {
        origin: None,
        target: "next".into(),
        args: Vec::new(),
        ty: fission_midend_core::ir::NirType::Unknown,
    };
    let mut indexed = open_table(target.clone(), &[1, 2]);
    if let LoweredTerminator::Switch {
        proof: Some(proof), ..
    } = &mut indexed
    {
        proof.normalization = Some(SelectorNormalization {
            base_subtract: None,
            mask: None,
            stride: None,
            width: None,
            address_space: None,
            guard_bounds: Vec::new(),
        });
    }
    let terms = [T::Cond(1, 2), T::Ret, T::Ret];
    for (table, pad) in [
        (indexed, None),
        (open_table(call, &[1, 2]), None),
        (open_table(target.clone(), &[1]), None),
        (open_table(target, &[1, 2]), Some(2)),
    ] {
        let mut host = host_of(&terms);
        host.replace_terminator(0, table);
        host.landing_pads.extend(pad.map(|b| block_label(addr(b))));
        match structure_by_fcs_detailed(&mut host, &config()).unwrap() {
            HostOutcome::Declined(HostDecline::UnsupportedTerminator(0)) => {}
            other => panic!("expected a decline, got {other:?}"),
        }
    }
}

// ---- NB-07: short-circuit folding and check_view ---------------------------

fn logical(op: PreHirBinaryOp, lhs: PreHirExpr, rhs: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Binary {
        op,
        lhs: Box::new(lhs),
        rhs: Box::new(rhs),
        ty: fission_midend_core::ir::NirType::Bool,
    }
}

fn not(expr: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Unary {
        op: PreHirUnaryOp::Not,
        expr: Box::new(expr),
        ty: fission_midend_core::ir::NirType::Bool,
    }
}

fn cond_tables(
    terms: &[Term],
    conds: &[(usize, PreHirExpr)],
    empty_blocks: &[usize],
) -> HostTables {
    let n = terms.len();
    let mut bodies: Vec<Vec<PreHirStmt>> =
        (0..n).map(|b| vec![assign_const("b", b as i64)]).collect();
    for &b in empty_blocks {
        bodies[b].clear();
    }
    let mut host_terms = vec![None; n];
    for (b, t) in terms.iter().enumerate() {
        if *t == Term::Ret {
            host_terms[b] = Some(returning("r"));
        }
    }
    for &(b, ref expr) in conds {
        host_terms[b] = Some(HostTerm::Cond(expr.clone(), StmtOrigin::NONE));
    }
    let empty: Vec<bool> = bodies.iter().map(Vec::is_empty).collect();
    let can_leave: Vec<bool> = (0..n).map(|b| terms[b] == Term::Ret && empty[b]).collect();
    Tables {
        bodies,
        terms: host_terms,
        cases: vec![None; n],
        empty,
        can_leave,
    }
}

#[test]
fn short_circuit_folds_all_four_polarities_and_double_negation() {
    let cases = [
        (
            "a && b",
            vec![Term::Cond(1, 3), Term::Cond(2, 3), Term::Ret, Term::Ret],
            cond_var(1),
            logical(PreHirBinaryOp::LogicalAnd, cond_var(0), cond_var(1)),
            (2usize, 3usize),
        ),
        (
            "a && !b",
            vec![Term::Cond(1, 3), Term::Cond(3, 2), Term::Ret, Term::Ret],
            cond_var(1),
            logical(PreHirBinaryOp::LogicalAnd, cond_var(0), not(cond_var(1))),
            (2, 3),
        ),
        (
            "a && !(!b)",
            vec![Term::Cond(1, 3), Term::Cond(3, 2), Term::Ret, Term::Ret],
            not(cond_var(1)),
            logical(PreHirBinaryOp::LogicalAnd, cond_var(0), cond_var(1)),
            (2, 3),
        ),
        (
            "a || b",
            vec![Term::Cond(2, 1), Term::Cond(2, 3), Term::Ret, Term::Ret],
            cond_var(1),
            logical(PreHirBinaryOp::LogicalOr, cond_var(0), cond_var(1)),
            (2, 3),
        ),
        (
            "a || !b",
            vec![Term::Cond(2, 1), Term::Cond(3, 2), Term::Ret, Term::Ret],
            cond_var(1),
            logical(PreHirBinaryOp::LogicalOr, cond_var(0), not(cond_var(1))),
            (2, 3),
        ),
    ];
    let own = EdgeReturns::new();
    let widths = Default::default();
    for (name, terms, b_cond, want_expr, (want_t, want_f)) in cases {
        let cfg = Cfg::new(terms.clone()).unwrap();
        let tables = cond_tables(&terms, &[(0, cond_var(0)), (1, b_cond)], &[1, 2, 3]);
        let computes_only = vec![false; terms.len()];
        let from = Original {
            cfg: &cfg,
            tables: &tables,
            own: &own,
            computes_only: &computes_only,
            widths: &widths,
        };
        let view = rewrite(from).expect("rewrite");
        assert_eq!(check_view(from, &view), Ok(()), "{name}");
        assert_eq!(view.blocks, [0, 2, 3], "{name}");
        assert_eq!(
            view.tables.terms[0],
            Some(HostTerm::Cond(want_expr, StmtOrigin::NONE)),
            "{name}"
        );
        let Term::Cond(vt, vf) = view.cfg.term(0) else {
            panic!("{name}: expected Cond");
        };
        assert_eq!(
            (view.blocks[vt], view.blocks[vf]),
            (want_t, want_f),
            "{name}"
        );
    }
}

#[test]
fn short_circuit_chains_and_shared_own_returns() {
    // (a || b) && c with empty b and c.
    let terms = vec![
        Term::Cond(2, 1),
        Term::Cond(2, 4),
        Term::Cond(3, 4),
        Term::Ret,
        Term::Ret,
    ];
    let cfg = Cfg::new(terms.clone()).unwrap();
    let tables = cond_tables(
        &terms,
        &[(0, cond_var(0)), (1, cond_var(1)), (2, cond_var(2))],
        &[1, 2, 3, 4],
    );
    let own = EdgeReturns::new();
    let widths = Default::default();
    let from = Original {
        cfg: &cfg,
        tables: &tables,
        own: &own,
        computes_only: &[false; 5],
        widths: &widths,
    };
    let view = rewrite(from).expect("rewrite");
    assert_eq!(check_view(from, &view), Ok(()));
    assert_eq!(view.blocks, [0, 3, 4]);
    let want = logical(
        PreHirBinaryOp::LogicalAnd,
        logical(PreHirBinaryOp::LogicalOr, cond_var(0), cond_var(1)),
        cond_var(2),
    );
    assert_eq!(
        view.tables.terms[0],
        Some(HostTerm::Cond(want, StmtOrigin::NONE))
    );

    // if (a || b) return v; with shared pure own return on (0, 2) and (1, 2).
    let own_terms = vec![Term::Cond(2, 1), Term::Cond(2, 3), Term::Ret, Term::Ret];
    let own_cfg = Cfg::new(own_terms.clone()).unwrap();
    let own_tables = cond_tables(&own_terms, &[(0, cond_var(0)), (1, cond_var(1))], &[1, 3]);
    let shared_own = EdgeReturns::from([((0, 2), returning("v")), ((1, 2), returning("v"))]);
    let own_from = Original {
        cfg: &own_cfg,
        tables: &own_tables,
        own: &shared_own,
        computes_only: &[false; 4],
        widths: &widths,
    };
    let own_view = rewrite(own_from).expect("rewrite own");
    assert_eq!(check_view(own_from, &own_view), Ok(()));
    assert_eq!(own_view.blocks, [0, 3]);
    assert_eq!(
        own_view.tables.terms[0],
        Some(HostTerm::Cond(
            logical(PreHirBinaryOp::LogicalOr, cond_var(0), cond_var(1)),
            StmtOrigin::NONE,
        ))
    );
    let Term::Cond(vt, vf) = own_view.cfg.term(0) else {
        panic!("expected Cond");
    };
    assert_eq!(own_view.tables.terms[vt], Some(returning("v")));
    assert_eq!(own_view.blocks[vf], 3);
}

#[test]
fn short_circuit_respects_non_empty_and_multi_pred_and_call_guards() {
    let terms = vec![Term::Cond(1, 3), Term::Cond(2, 3), Term::Ret, Term::Ret];
    let cfg = Cfg::new(terms.clone()).unwrap();
    let non_empty = cond_tables(&terms, &[(0, cond_var(0)), (1, cond_var(1))], &[2, 3]);
    let own = EdgeReturns::new();
    let widths = Default::default();
    let from = Original {
        cfg: &cfg,
        tables: &non_empty,
        own: &own,
        computes_only: &[false; 4],
        widths: &widths,
    };
    let view = rewrite(from).unwrap();
    assert_eq!(check_view(from, &view), Ok(()));
    assert_eq!(view.blocks, [0, 1, 2, 3]);

    // Multi-pred block 2 cannot be absorbed when block 1 is non-empty so preds[2] stays {0, 1}.
    let mp_terms = vec![
        Term::Cond(1, 2),
        Term::Cond(2, 4),
        Term::Cond(3, 4),
        Term::Ret,
        Term::Ret,
    ];
    let mp_cfg = Cfg::new(mp_terms.clone()).unwrap();
    let mp_tables = cond_tables(
        &mp_terms,
        &[(0, cond_var(0)), (1, cond_var(1)), (2, cond_var(2))],
        &[2, 3, 4],
    );
    let mp_from = Original {
        cfg: &mp_cfg,
        tables: &mp_tables,
        own: &own,
        computes_only: &[false; 5],
        widths: &widths,
    };
    let mp_view = rewrite(mp_from).unwrap();
    assert_eq!(check_view(mp_from, &mp_view), Ok(()));
    assert!(mp_view.blocks.contains(&2));

    // When block 1 IS empty, 0 folds 1 first (c0 && !c1) leaving preds[2] = {0}, then folds 2.
    let cascade_tables = cond_tables(
        &mp_terms,
        &[(0, cond_var(0)), (1, cond_var(1)), (2, cond_var(2))],
        &[1, 2, 3, 4],
    );
    let cascade_from = Original {
        cfg: &mp_cfg,
        tables: &cascade_tables,
        own: &own,
        computes_only: &[false; 5],
        widths: &widths,
    };
    let cascade_view = rewrite(cascade_from).unwrap();
    assert_eq!(check_view(cascade_from, &cascade_view), Ok(()));
    assert_eq!(cascade_view.blocks, [0, 3, 4]);
    assert_eq!(
        cascade_view.tables.terms[0],
        Some(HostTerm::Cond(
            logical(
                PreHirBinaryOp::LogicalOr,
                logical(PreHirBinaryOp::LogicalAnd, cond_var(0), not(cond_var(1))),
                not(cond_var(2)),
            ),
            StmtOrigin::NONE,
        ))
    );

    // Shared own returns with a side-effecting call must NOT be merged.
    let call_ret = HostTerm::Ret(
        Some(PreHirExpr::Call {
            origin: None,
            target: "f".into(),
            args: vec![],
            ty: fission_midend_core::ir::NirType::Unknown,
        }),
        StmtOrigin::NONE,
    );
    let call_terms = vec![Term::Cond(2, 1), Term::Cond(2, 3), Term::Ret, Term::Ret];
    let call_cfg = Cfg::new(call_terms.clone()).unwrap();
    let call_tables = cond_tables(&call_terms, &[(0, cond_var(0)), (1, cond_var(1))], &[1, 3]);
    let call_own = EdgeReturns::from([((0, 2), call_ret.clone()), ((1, 2), call_ret)]);
    let call_from = Original {
        cfg: &call_cfg,
        tables: &call_tables,
        own: &call_own,
        computes_only: &[false; 4],
        widths: &widths,
    };
    let call_view = rewrite(call_from).unwrap();
    assert_eq!(check_view(call_from, &call_view), Ok(()));
    assert_eq!(call_view.blocks, [0, 1, 3]);
}

#[test]
fn check_view_rejects_bad_short_circuits_and_bad_can_leave() {
    let terms = vec![Term::Cond(1, 3), Term::Cond(2, 3), Term::Ret, Term::Ret];
    let cfg = Cfg::new(terms.clone()).unwrap();
    let tables = cond_tables(&terms, &[(0, cond_var(0)), (1, cond_var(1))], &[1, 2, 3]);
    let own = EdgeReturns::new();
    let widths = Default::default();
    let from = Original {
        cfg: &cfg,
        tables: &tables,
        own: &own,
        computes_only: &[false; 4],
        widths: &widths,
    };
    let good = rewrite(from).unwrap();
    assert_eq!(check_view(from, &good), Ok(()));

    // Swapped test order: c1 && c0.
    let mut swapped = good.clone();
    swapped.tables.terms[0] = Some(HostTerm::Cond(
        logical(PreHirBinaryOp::LogicalAnd, cond_var(1), cond_var(0)),
        StmtOrigin::NONE,
    ));
    assert_eq!(check_view(from, &swapped).unwrap_err().clause, Clause::Eval);

    // Wrong operator: c0 || c1.
    let mut wrong_op = good.clone();
    wrong_op.tables.terms[0] = Some(HostTerm::Cond(
        logical(PreHirBinaryOp::LogicalOr, cond_var(0), cond_var(1)),
        StmtOrigin::NONE,
    ));
    assert_eq!(
        check_view(from, &wrong_op).unwrap_err().clause,
        Clause::Eval
    );

    // Wrong polarity: c0 && !c1.
    let mut wrong_pol = good.clone();
    wrong_pol.tables.terms[0] = Some(HostTerm::Cond(
        logical(PreHirBinaryOp::LogicalAnd, cond_var(0), not(cond_var(1))),
        StmtOrigin::NONE,
    ));
    assert_eq!(
        check_view(from, &wrong_pol).unwrap_err().clause,
        Clause::Edge
    );

    // Duplicate block: c0 && c0.
    let mut dup = good.clone();
    dup.tables.terms[0] = Some(HostTerm::Cond(
        logical(PreHirBinaryOp::LogicalAnd, cond_var(0), cond_var(0)),
        StmtOrigin::NONE,
    ));
    assert_eq!(check_view(from, &dup).unwrap_err().clause, Clause::Eval);

    // Wrong can_leave flag.
    let mut bad_leave = good.clone();
    bad_leave.tables.can_leave[1] = false;
    assert_eq!(
        check_view(from, &bad_leave).unwrap_err().clause,
        Clause::Prov
    );

    // Absorbing a non-empty block is rejected.
    let non_empty_tables = cond_tables(&terms, &[(0, cond_var(0)), (1, cond_var(1))], &[2, 3]);
    let non_empty_from = Original {
        cfg: &cfg,
        tables: &non_empty_tables,
        own: &own,
        computes_only: &[false; 4],
        widths: &widths,
    };
    assert_eq!(
        check_view(non_empty_from, &good).unwrap_err().clause,
        Clause::Own
    );
}

#[test]
fn leave_never_copies_call_bearing_return_or_tail_call() {
    let call = PreHirExpr::Call {
        origin: None,
        target: "side_fx".into(),
        args: vec![],
        ty: fission_midend_core::ir::NirType::Unknown,
    };
    let terms = [T::Cond(1, 2), T::Br(3), T::Br(3), T::Ret];
    let mut host = host_of(&terms);
    host.stmts[3] = vec![];
    host.replace_terminator(3, LoweredTerminator::Return(Some(call), StmtOrigin::NONE));
    let body = structure_by_fcs(&mut host, &config()).unwrap().unwrap();
    assert_eq!(format!("{body:?}").matches("\"side_fx\"").count(), 1);
}
