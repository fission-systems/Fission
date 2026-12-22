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
use fission_midend_prehir::{PreHirExpr, PreHirLValue, PreHirStmt, PreHirUnaryOp};
use fission_midend_structuring::apply_virtual_goto_edge;
use fission_midend_structuring::fcs::census::decline_reasons;
use fission_midend_structuring::fcs::cfg::Decline;
use fission_midend_structuring::fcs::chart::{Config, Mode};
use fission_midend_structuring::fcs::host::{
    CaptureOrder, HostConfig, HostDecline, HostOutcome, structure_by_fcs, structure_by_fcs_detailed,
};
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
    Ret,
    Goto(String),
}

fn eval(e: &PreHirExpr, vals: &HashMap<String, bool>) -> bool {
    match e {
        PreHirExpr::Var(v) => vals[v],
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
    vals: &HashMap<String, bool>,
    trace: &mut Vec<String>,
    fuel: &mut u32,
) -> Flow {
    match stmt {
        PreHirStmt::Label(_) => Flow::Done,
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            ..
        } => {
            trace.push(name.clone());
            Flow::Done
        }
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
        PreHirStmt::Return(..) => Flow::Ret,
        other => panic!("unexpected statement {other:?}"),
    }
}

/// Where a `goto l` lands in `list`: the label's position, if it is there.
fn label_position(list: &[PreHirStmt], l: &str) -> Option<usize> {
    list.iter()
        .position(|s| matches!(s, PreHirStmt::Label(x) if x == l))
}

fn exec(
    list: &[PreHirStmt],
    vals: &HashMap<String, bool>,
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
            Flow::Ret => return Flow::Ret,
        }
    }
    Flow::Done
}

fn run(body: &[PreHirStmt], vals: &HashMap<String, bool>) -> Vec<String> {
    let mut trace = Vec::new();
    let mut fuel = 10_000;
    assert_eq!(exec(body, vals, &mut trace, &mut fuel), Flow::Ret);
    trace
}

fn cfg_trace(terms: &[T], vals: &HashMap<String, bool>) -> Vec<String> {
    let mut out = Vec::new();
    let mut b = 0;
    loop {
        out.push(format!("b{b}"));
        match terms[b] {
            T::Br(x) => b = x,
            T::Cond(t, f) => b = if vals[&format!("c{b}")] { t } else { f },
            T::Ret => return out,
        }
    }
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

#[test]
fn a_cyclic_cfg_is_declined_by_admission() {
    let mut host = host_of(&[T::Cond(1, 2), T::Br(0), T::Ret]);
    match structure_by_fcs_detailed(&mut host, &config()).unwrap() {
        HostOutcome::Declined(HostDecline::Admission(Decline::Cyclic)) => {}
        other => panic!("expected a cyclic decline, got {other:?}"),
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

/// The outcome names the first failed check; the census names every one.
#[test]
fn the_census_reports_every_reason_not_only_the_first() {
    // 0 -> {1, 2}; 1 -> 1 (loop); 2: switch; 3: unreachable return.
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
    assert_eq!(reasons, ["cyclic", "switch", "unreachable"]);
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
        assert_eq!(run(&body, &vals), cfg_trace(&terms, &vals));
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
