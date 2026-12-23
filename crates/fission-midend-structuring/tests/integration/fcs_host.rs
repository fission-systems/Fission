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
    IndirectControlSurface, StmtOrigin, UnsupportedControlEvidence, UnsupportedControlFamily,
};
use fission_midend_prehir::{PreHirExpr, PreHirLValue, PreHirStmt, PreHirUnaryOp, negate_expr};
use fission_midend_structuring::apply_virtual_goto_edge;
use fission_midend_structuring::fcs::census::decline_reasons;
use fission_midend_structuring::fcs::cfg::Decline;
use fission_midend_structuring::fcs::chart::{Config, Mode};
use fission_midend_structuring::fcs::check::check_view;
use fission_midend_structuring::fcs::dispatch::Original;
use fission_midend_structuring::fcs::host::{
    CaptureOrder, HostConfig, HostDecline, HostOutcome, structure_by_fcs, structure_by_fcs_detailed,
};
use fission_midend_structuring::fcs::view::{EdgeReturns, HostTables, HostTerm, View, rewrite};
use fission_midend_structuring::fcs::{Cfg, Clause, Tables, Term};
use fission_midend_structuring::linear_types::LoweredTerminator;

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

/// Where a run that goes on for ever is cut off.
const LONGEST: usize = 40;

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
    let HostOutcome::Emitted { plan, body } =
        structure_by_fcs_detailed(&mut host, &config()).unwrap()
    else {
        panic!("diamond must be emitted");
    };
    assert_eq!(plan.cost.g, 0, "the diamond needs no goto");
    assert!(!has_goto(&body));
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

/// The planner's limit is on a region, and a loop is one node of the region
/// around it.
#[test]
fn a_function_larger_than_the_limit_is_planned_when_its_regions_fit() {
    let loops = (0..21).step_by(3);
    let loops = loops.flat_map(|b| [T::Cond(b + 1, b + 3), T::Cond(b + 2, b), T::Br(b)]);
    let terms: Vec<T> = loops.chain([T::Ret]).collect();
    assert!(terms.len() > config().fcs.max_n);
    let body = structure_by_fcs(&mut host_of(&terms), &config()).unwrap();
    let body = body.expect("every region fits");
    let is_loop =
        |s: &&PreHirStmt| matches!(s, PreHirStmt::While { .. } | PreHirStmt::DoWhile { .. });
    assert_eq!(body.iter().filter(is_loop).count(), 7);

    let straight: Vec<T> = (1..14).map(T::Br).chain([T::Ret]).collect();
    match structure_by_fcs_detailed(&mut host_of(&straight), &config()).unwrap() {
        HostOutcome::Declined(HostDecline::Admission(Decline::TooLargeForMode { .. })) => {}
        other => panic!("fourteen blocks in one region: {other:?}"),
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

/// An Exact run that exhausts its own budget gives no output (RFC §5.3), and
/// is reported as inconclusive rather than as best-so-far.
#[test]
fn an_exhausted_exact_budget_is_inconclusive() {
    let terms = [T::Cond(1, 2), T::Br(3), T::Br(3), T::Ret];
    let mut host = host_of(&terms);
    let cfg = HostConfig {
        fcs: Config {
            mode: Mode::Exact,
            exact_budget: Some(1),
            ..Config::default()
        },
        ..HostConfig::default()
    };
    match structure_by_fcs_detailed(&mut host, &cfg).unwrap() {
        HostOutcome::Inconclusive { .. } => {}
        other => panic!("expected inconclusive, got {other:?}"),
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

/// The same with edges in both directions. One block has no statements, which
/// makes a loop whose first statement is its test.
#[test]
fn loops_follow_the_cfg_on_every_valuation() {
    let mut rng = 0x0fed_cba9_8765_4321u64;
    let mut seen = [0usize; 3];
    for _ in 0..400 {
        let mut terms = random_terms(&mut rng, 6);
        turn_some_back(&mut terms, &mut rng);
        let Ok(HostOutcome::Emitted { .. }) =
            structure_by_fcs_detailed(&mut host_of(&terms), &config())
        else {
            continue; // the turned edge was the only one to some block
        };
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
    let mut host = host_of(&[T::Cond(1, 2), T::Ret, T::Ret]);
    assert!(decline_reasons(&mut host).is_empty());
    host.replace_terminator(1, LoweredTerminator::Fallthrough(None));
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
    let mut host = host_with_values(terms, own);
    let outcome = structure_by_fcs_detailed(&mut host, &config()).unwrap();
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

/// Random CFGs, random subsets of the edges into shared returns.
#[test]
fn values_on_random_edges_reach_the_reader_on_those_edges_only() {
    let mut rng = 0x51ed_270b_9f0a_11c3u64;
    let (mut split, mut with_goto) = (0, 0);
    for _ in 0..300 {
        let terms = random_terms(&mut rng, 6);
        let edges = terms.iter().enumerate().flat_map(|(b, t)| match *t {
            T::Br(x) => vec![(b, x)],
            T::Cond(x, y) => vec![(b, x), (b, y)],
            T::Ret => vec![],
        });
        let edges: Vec<(usize, usize)> = edges.collect();
        let shared = |j: usize| {
            matches!(terms[j], T::Ret) && edges.iter().filter(|(_, x)| *x == j).count() >= 2
        };
        let mut own = edges.clone();
        own.retain(|&(_, j)| shared(j) && next(&mut rng) % 3 != 0);
        let body = assert_follows_with_values(&terms, &own);
        split += !own.is_empty() as usize;
        with_goto += has_goto(&body) as usize;
    }
    eprintln!("300 CFGs, {split} with values on edges, {with_goto} with goto");
    assert!(split >= 100 && with_goto >= 1);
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
    };
    (Cfg::new(terms).unwrap(), tables)
}

/// `if (cond) return value;` in place of the one the view's block 1 ends with.
fn guard(view: &mut View, cond: PreHirExpr, value: &str) {
    let leaf = PreHirStmt::Return(Some(PreHirExpr::Var(value.into())), StmtOrigin::NONE);
    *view.tables.bodies[1].last_mut().unwrap() = PreHirStmt::If {
        cond,
        then_body: vec![leaf].into(),
        else_body: vec![].into(),
        origin: StmtOrigin::NONE,
    };
}

/// What each says of [`joined_return`] that the host did not.
const WRONG_VIEWS: [(&str, Clause, fn(&mut View)); 8] = [
    ("one edge's value on another", Clause::Edge, |v| {
        guard(v, cond_var(1), "v2")
    }),
    ("the wrong arm leaves", Clause::Edge, |v| {
        guard(v, negate_expr(cond_var(1)), "v1")
    }),
    ("another block's test", Clause::Edge, |v| {
        guard(v, cond_var(0), "v1")
    }),
    ("a guard that is gone", Clause::Edge, |v| {
        v.tables.bodies[1].pop();
    }),
    ("the join's value on an edge", Clause::Edge, |v| {
        v.tables.terms[2] = Some(returning("r"))
    }),
    ("a changed body", Clause::Edge, |v| {
        v.tables.bodies[3].clear()
    }),
    ("swapped arms", Clause::Edge, |v| {
        let mut terms: Vec<Term> = (0..v.cfg.n()).map(|b| v.cfg.term(b)).collect();
        terms[0] = Term::Cond(2, 1);
        v.cfg = Cfg::new(terms).unwrap();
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
