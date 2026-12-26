//! The body index against the walks it stands in for.

use super::*;
use crate::cleanup::collect_referenced_label_counts;
use crate::guarded_tail::pure_hir::{
    collect_nested_boundary_ref_traces, collect_nested_boundary_ref_traces_among,
    compute_suffix_external_entry_budget, compute_suffix_external_entry_budget_among,
    stmt_contains_goto_label, stmt_reads_binding_only_in_owned_safe_context,
    suffix_known_pure_helper_call_is_owned_safe, suffix_known_pure_helper_call_is_owned_safe_among,
    suffix_memory_read_only_assign_is_owned_safe,
    suffix_memory_read_only_assign_is_owned_safe_among,
};
use crate::guarded_tail::suffix_window::find_earliest_owned_join_label_with_diag;
use crate::guarded_tail_pure::{stmt_defines_var, stmt_reads_var};
use crate::loops::tests::MockRotatedLoopHost;
use fission_midend_core::ir::NirType;
use fission_midend_prehir::{PreHirBinaryOp, PreHirSwitchCase, PreHirUnaryOp};

const LABELS: [&str; 6] = ["L0", "L1", "L2", "L3", "L4", "T"];
const NAMES: [&str; 10] = ["a", "b", "c", "p", "q", "t0", "t1", "t2", "t3", "t4"];
const CONDS: [&str; 3] = ["c", "a", "b"];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn pick<'p>(&mut self, pool: &[&'p str]) -> &'p str {
        pool[self.below(pool.len())]
    }
}

fn int() -> NirType {
    NirType::Int {
        bits: 32,
        signed: false,
    }
}

fn var(name: &str) -> PreHirExpr {
    PreHirExpr::Var(name.to_string())
}

fn assign(lhs: &str, rhs: PreHirExpr) -> PreHirStmt {
    PreHirStmt::Assign {
        origin: Default::default(),
        lhs: PreHirLValue::Var(lhs.to_string()),
        rhs,
    }
}

fn goto(label: &str) -> PreHirStmt {
    PreHirStmt::Goto(label.to_string())
}

fn label(name: &str) -> PreHirStmt {
    PreHirStmt::Label(name.to_string())
}

fn call(target: &str, args: Vec<PreHirExpr>) -> PreHirExpr {
    PreHirExpr::Call {
        origin: None,
        target: target.to_string(),
        args,
        ty: int(),
    }
}

fn load(ptr: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Load {
        ptr: Box::new(ptr),
        ty: int(),
    }
}

fn if_stmt(cond: PreHirExpr, then_body: Vec<PreHirStmt>, else_body: Vec<PreHirStmt>) -> PreHirStmt {
    PreHirStmt::If {
        origin: Default::default(),
        cond,
        then_body: Rc::new(then_body),
        else_body: Rc::new(else_body),
    }
}

/// A guard over one of a few conditions, plain or negated, so that two guards
/// are of one family often enough for the paired-boundary rule to apply.
fn guard(rng: &mut Rng) -> PreHirExpr {
    let cond = var(rng.pick(&CONDS));
    if rng.below(4) == 0 {
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr: Box::new(cond),
            ty: NirType::Bool,
        }
    } else {
        cond
    }
}

fn pure_expr(rng: &mut Rng, depth: usize) -> PreHirExpr {
    let leaf = depth == 0 || rng.below(3) == 0;
    match rng.below(if leaf { 4 } else { 12 }) {
        0 | 1 => var(rng.pick(&NAMES)),
        2 => PreHirExpr::Const(rng.below(9) as i64, int()),
        3 => {
            if rng.below(2) == 0 {
                PreHirExpr::AddressOfLocal(rng.pick(&NAMES).to_string())
            } else {
                PreHirExpr::AddressOfGlobal(rng.pick(&NAMES).to_string())
            }
        }
        4 | 5 => PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs: Box::new(pure_expr(rng, depth - 1)),
            rhs: Box::new(pure_expr(rng, depth - 1)),
            ty: int(),
        },
        6 => PreHirExpr::Cast {
            ty: int(),
            expr: Box::new(pure_expr(rng, depth - 1)),
        },
        7 => PreHirExpr::Select {
            cond: Box::new(pure_expr(rng, depth - 1)),
            then_expr: Box::new(pure_expr(rng, depth - 1)),
            else_expr: Box::new(pure_expr(rng, depth - 1)),
            ty: int(),
        },
        8 => PreHirExpr::Index {
            base: Box::new(pure_expr(rng, depth - 1)),
            index: Box::new(pure_expr(rng, depth - 1)),
            elem_ty: int(),
        },
        9 => PreHirExpr::PtrOffset {
            base: Box::new(pure_expr(rng, depth - 1)),
            offset: 8,
        },
        10 => PreHirExpr::FieldAccess {
            base: Box::new(pure_expr(rng, depth - 1)),
            field_name: "f".to_string(),
            offset: 4,
            ty: int(),
        },
        _ => PreHirExpr::AggregateCopy {
            src: Box::new(pure_expr(rng, depth - 1)),
            size: 8,
        },
    }
}

fn any_expr(rng: &mut Rng) -> PreHirExpr {
    match rng.below(6) {
        0 => load(pure_expr(rng, 1)),
        1 => call("__carry", vec![pure_expr(rng, 1), pure_expr(rng, 1)]),
        2 => call("f", vec![pure_expr(rng, 1)]),
        _ => pure_expr(rng, 2),
    }
}

fn lvalue(rng: &mut Rng) -> PreHirLValue {
    match rng.below(8) {
        0 => PreHirLValue::Deref {
            ptr: Box::new(pure_expr(rng, 1)),
            ty: int(),
        },
        1 => PreHirLValue::Index {
            base: Box::new(pure_expr(rng, 1)),
            index: Box::new(pure_expr(rng, 1)),
            elem_ty: int(),
        },
        2 => PreHirLValue::FieldAccess {
            base: Box::new(pure_expr(rng, 1)),
            field_name: "f".to_string(),
            offset: 4,
            ty: int(),
        },
        _ => PreHirLValue::Var(rng.pick(&NAMES).to_string()),
    }
}

/// A nested body: a new one, or one made earlier and named again, which is
/// how structuring shares a tail between two parents.
fn nested(
    rng: &mut Rng,
    depth: usize,
    shared: &mut Vec<Rc<Vec<PreHirStmt>>>,
) -> Rc<Vec<PreHirStmt>> {
    if !shared.is_empty() && rng.below(4) == 0 {
        return Rc::clone(&shared[rng.below(shared.len())]);
    }
    let len = rng.below(3);
    let body = Rc::new(
        (0..len)
            .map(|_| stmt(rng, depth, shared))
            .collect::<Vec<_>>(),
    );
    if rng.below(2) == 0 {
        shared.push(Rc::clone(&body));
    }
    body
}

fn stmt(rng: &mut Rng, depth: usize, shared: &mut Vec<Rc<Vec<PreHirStmt>>>) -> PreHirStmt {
    let simple = depth == 0;
    match rng.below(if simple { 12 } else { 20 }) {
        0 | 1 => PreHirStmt::Assign {
            origin: Default::default(),
            lhs: lvalue(rng),
            rhs: any_expr(rng),
        },
        2 => assign(rng.pick(&NAMES), pure_expr(rng, 2)),
        3 => assign(rng.pick(&NAMES), load(pure_expr(rng, 1))),
        4 => assign(
            rng.pick(&NAMES),
            call("__carry", vec![pure_expr(rng, 1), pure_expr(rng, 1)]),
        ),
        5 => PreHirStmt::Expr(any_expr(rng), Default::default()),
        6 | 7 => goto(rng.pick(&LABELS)),
        8 => if_stmt(guard(rng), vec![goto(rng.pick(&LABELS))], Vec::new()),
        9 => if_stmt(guard(rng), Vec::new(), vec![goto(rng.pick(&LABELS))]),
        10 => PreHirStmt::Return(
            (rng.below(2) == 0).then(|| pure_expr(rng, 1)),
            Default::default(),
        ),
        11 => PreHirStmt::VaStart {
            va_list: pure_expr(rng, 1),
            last_named_param: rng.pick(&NAMES).to_string(),
        },
        12 | 13 => PreHirStmt::If {
            origin: Default::default(),
            cond: any_expr(rng),
            then_body: nested(rng, depth - 1, shared),
            else_body: nested(rng, depth - 1, shared),
        },
        14 => PreHirStmt::Block(nested(rng, depth - 1, shared)),
        15 => PreHirStmt::While {
            origin: Default::default(),
            cond: any_expr(rng),
            body: nested(rng, depth - 1, shared),
        },
        16 => PreHirStmt::DoWhile {
            origin: Default::default(),
            body: nested(rng, depth - 1, shared),
            cond: any_expr(rng),
        },
        17 => PreHirStmt::For {
            origin: Default::default(),
            init: (rng.below(2) == 0).then(|| Box::new(stmt(rng, 0, shared))),
            cond: (rng.below(2) == 0).then(|| any_expr(rng)),
            update: (rng.below(2) == 0).then(|| Box::new(stmt(rng, 0, shared))),
            body: nested(rng, depth - 1, shared),
        },
        18 => PreHirStmt::Switch {
            origin: Default::default(),
            expr: any_expr(rng),
            cases: (0..rng.below(3))
                .map(|value| PreHirSwitchCase {
                    values: vec![value as i64],
                    body: nested(rng, depth - 1, shared),
                })
                .collect(),
            default: nested(rng, depth - 1, shared),
        },
        _ => {
            if rng.below(2) == 0 {
                PreHirStmt::Break
            } else {
                PreHirStmt::Continue
            }
        }
    }
}

/// A body of anything, with labels dropped in: every statement kind, every
/// expression kind, and bodies shared within and across top-level statements.
pub(in crate::guarded_tail) fn any_body(seed: u64) -> Vec<PreHirStmt> {
    let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
    let mut shared = Vec::new();
    let len = 12 + rng.below(28);
    (0..len)
        .map(|_| {
            if rng.below(5) == 0 {
                label(rng.pick(&LABELS))
            } else {
                stmt(&mut rng, 2, &mut shared)
            }
        })
        .collect()
}

/// A statement a suffix window usually accepts, with one in seven that it
/// refuses.
fn suffix_stmt(rng: &mut Rng, next_label: &str, fresh: &mut usize) -> PreHirStmt {
    let mut binding = |rng: &mut Rng| {
        if rng.below(3) == 0 {
            rng.pick(&NAMES).to_string()
        } else {
            *fresh += 1;
            format!("x{fresh}")
        }
    };
    match rng.below(14) {
        0 | 1 => assign(&binding(rng), pure_expr(rng, 1)),
        2 | 3 | 4 => assign(&binding(rng), load(pure_expr(rng, 1))),
        5 | 6 => assign(
            &binding(rng),
            call("__carry", vec![pure_expr(rng, 1), pure_expr(rng, 1)]),
        ),
        7 => goto("T"),
        8 => goto(next_label),
        9 => if_stmt(guard(rng), vec![goto("T")], Vec::new()),
        10 => if_stmt(guard(rng), vec![goto(rng.pick(&LABELS))], Vec::new()),
        11 => PreHirStmt::Block(Rc::new(Vec::new())),
        12 => PreHirStmt::Expr(pure_expr(rng, 1), Default::default()),
        _ => PreHirStmt::Expr(call("f", vec![pure_expr(rng, 1)]), Default::default()),
    }
}

/// A body in the shape a guarded-tail trial looks at: a guard that jumps to
/// `T`, a payload, label windows, `T`, and a tail; with jumps into the windows
/// from before the guard and after `T`. Returns the body, the guard's
/// position and `T`'s.
///
/// Two shapes the budget of a window has rules for are planted in some
/// bodies, since they rarely come up by chance: a window entered by two
/// conditional jumps under one condition from outside the windows, and a
/// window entered from the payload under the condition that also leaves it
/// for `T`.
fn guarded_tail_body(seed: u64) -> (Vec<PreHirStmt>, usize, usize) {
    let mut rng = Rng(seed.wrapping_mul(0xD1B5_4A32_D192_ED03) | 1);
    let mut shared = Vec::new();
    let mut fresh = 0usize;
    let mut body = Vec::new();
    let windows = 1 + rng.below(4);
    let pair = (rng.below(3) == 0).then(|| (guard(&mut rng), LABELS[rng.below(windows)]));
    let entry = (rng.below(3) == 0).then(|| (guard(&mut rng), rng.below(windows)));
    for _ in 0..rng.below(3) {
        body.push(match rng.below(3) {
            0 => if_stmt(guard(&mut rng), vec![goto(rng.pick(&LABELS))], Vec::new()),
            1 => goto(rng.pick(&LABELS)),
            _ => stmt(&mut rng, 1, &mut shared),
        });
    }
    if let Some((cond, target)) = &pair {
        body.push(if_stmt(cond.clone(), vec![goto(target)], Vec::new()));
    }
    let anchor = body.len();
    body.push(if_stmt(guard(&mut rng), vec![goto("T")], Vec::new()));
    for _ in 0..1 + rng.below(2) {
        body.push(assign(rng.pick(&NAMES), pure_expr(&mut rng, 1)));
    }
    if let Some((cond, window)) = &entry {
        body.push(if_stmt(
            cond.clone(),
            vec![goto(LABELS[*window])],
            Vec::new(),
        ));
    }
    for window in 0..windows {
        body.push(label(LABELS[window]));
        let next_label = if window + 1 < windows {
            LABELS[window + 1]
        } else {
            "T"
        };
        if let Some((cond, entered)) = &entry
            && *entered == window
        {
            body.push(if_stmt(cond.clone(), vec![goto("T")], Vec::new()));
        }
        for _ in 0..rng.below(4) {
            body.push(suffix_stmt(&mut rng, next_label, &mut fresh));
        }
    }
    let terminal = body.len();
    body.push(label("T"));
    if let Some((cond, target)) = &pair {
        body.push(if_stmt(cond.clone(), vec![goto(target)], Vec::new()));
    }
    for _ in 0..rng.below(4) {
        body.push(match rng.below(4) {
            0 => goto(rng.pick(&LABELS)),
            1 => if_stmt(guard(&mut rng), vec![goto(rng.pick(&LABELS))], Vec::new()),
            2 => {
                let read = if fresh > 0 && rng.below(2) == 0 {
                    format!("x{}", 1 + rng.below(fresh))
                } else {
                    rng.pick(&NAMES).to_string()
                };
                PreHirStmt::Return(Some(var(&read)), Default::default())
            }
            _ => stmt(&mut rng, 1, &mut shared),
        });
    }
    (body, anchor, terminal)
}

fn is_ascending(sites: &[usize]) -> bool {
    sites.windows(2).all(|pair| pair[0] < pair[1])
}

#[test]
fn the_index_lists_every_statement_the_walks_would_find() {
    let (mut listed, mut left_out, mut needed) = (0usize, 0usize, 0usize);
    for seed in 0..400u64 {
        let body = if seed % 2 == 0 {
            any_body(seed)
        } else {
            guarded_tail_body(seed).0
        };
        let index = GuardedTailBodyIndex::new(&body);
        for target in LABELS {
            let sites = index.jump_sites(&body, target).expect("of this body");
            assert!(is_ascending(sites), "seed {seed}: {target} at {sites:?}");
            for (site, stmt) in body.iter().enumerate() {
                let jumps = stmt_contains_goto_label(stmt, target) != 0;
                assert!(
                    !jumps || sites.contains(&site),
                    "seed {seed}: statement {site} jumps to {target} and is not listed: {stmt:?}"
                );
                needed += usize::from(jumps);
            }
            listed += sites.len();
            left_out += body.len() - sites.len();
        }
        for name in NAMES {
            let sites = index.mention_sites(&body, name).expect("of this body");
            assert!(is_ascending(sites), "seed {seed}: {name} at {sites:?}");
            for (site, stmt) in body.iter().enumerate() {
                let named = stmt_defines_var(stmt, name)
                    || stmt_reads_var(stmt, name)
                    || !stmt_reads_binding_only_in_owned_safe_context(stmt, name);
                assert!(
                    !named || sites.contains(&site),
                    "seed {seed}: statement {site} names {name} and is not listed: {stmt:?}"
                );
                needed += usize::from(named);
            }
            listed += sites.len();
            left_out += body.len() - sites.len();
        }
    }
    // Both halves matter: the lists hold what the walks find, and they are
    // not simply every statement.
    assert!(
        needed > 5_000 && listed >= needed && left_out > 5 * listed,
        "{needed} needed, {listed} listed, {left_out} left out"
    );
}

#[test]
fn a_shared_body_is_listed_under_each_statement_that_names_it() {
    let tail = Rc::new(vec![goto("L1"), assign("t0", var("p"))]);
    let twice = PreHirStmt::If {
        origin: Default::default(),
        cond: var("c"),
        then_body: Rc::clone(&tail),
        else_body: Rc::clone(&tail),
    };
    let body = vec![
        twice,
        assign("a", var("b")),
        PreHirStmt::Block(Rc::clone(&tail)),
        PreHirStmt::While {
            origin: Default::default(),
            cond: var("q"),
            body: tail,
        },
    ];
    let index = GuardedTailBodyIndex::new(&body);
    assert_eq!(index.jump_sites(&body, "L1"), Some(&[0, 2, 3][..]));
    assert_eq!(index.mention_sites(&body, "t0"), Some(&[0, 2, 3][..]));
    assert_eq!(index.mention_sites(&body, "p"), Some(&[0, 2, 3][..]));
    assert_eq!(index.mention_sites(&body, "b"), Some(&[1][..]));
    assert_eq!(index.mention_sites(&body, "q"), Some(&[3][..]));
    assert_eq!(index.jump_sites(&body, "L2"), Some(&[][..]));
}

#[test]
fn a_body_shared_on_every_path_is_read_once() {
    // Forty levels of an `if` whose arms are one body: 2^41 - 1 statements on
    // paper and 41 in memory. Reading it once per path does not finish.
    let mut nest = vec![goto("L3"), assign("t1", var("a"))];
    for _ in 0..40 {
        let shared = Rc::new(nest);
        nest = vec![PreHirStmt::If {
            origin: Default::default(),
            cond: var("c"),
            then_body: Rc::clone(&shared),
            else_body: shared,
        }];
    }
    let body = vec![assign("b", var("b")), nest.remove(0)];
    let index = GuardedTailBodyIndex::new(&body);
    assert_eq!(index.jump_sites(&body, "L3"), Some(&[1][..]));
    assert_eq!(index.mention_sites(&body, "t1"), Some(&[1][..]));
    assert_eq!(index.mention_sites(&body, "c"), Some(&[1][..]));
}

#[test]
fn an_index_answers_only_for_the_slice_it_was_made_for() {
    let body = any_body(7);
    let copy = body.clone();
    let index = GuardedTailBodyIndex::new(&body);
    assert!(index.jump_sites(&body, "L0").is_some());
    assert!(index.mention_sites(&body, "a").is_some());
    // Equal statements somewhere else, the same statements from the second
    // on, and the same statements but the last: none is the indexed slice.
    assert!(index.jump_sites(&copy, "L0").is_none());
    assert!(index.mention_sites(&copy, "a").is_none());
    assert!(index.jump_sites(&body[1..], "L0").is_none());
    assert!(index.mention_sites(&body[..body.len() - 1], "a").is_none());
}

#[test]
fn listed_sites_inside_a_range_are_the_range_cut_to_the_list() {
    let sites = [1usize, 4, 5, 9, 12];
    for start in 0..15 {
        for end in 0..15 {
            let expected: Vec<usize> = (start..end).filter(|site| sites.contains(site)).collect();
            let got: Vec<usize> = sites_within(Some(&sites), start..end).collect();
            assert_eq!(got, expected, "{start}..{end}");
            let every: Vec<usize> = sites_within(None, start..end).collect();
            assert_eq!(every, (start..end).collect::<Vec<_>>(), "{start}..{end}");
        }
    }
}

#[test]
fn budgets_and_traces_read_from_listed_sites_are_those_of_the_whole_body() {
    let (mut budgets, mut paired, mut internal, mut guard_family, mut traced) =
        (0usize, 0usize, 0usize, 0usize, 0usize);
    for seed in 0..600u64 {
        let (body, shaped) = if seed % 3 == 0 {
            (any_body(seed), None)
        } else {
            let (body, anchor, terminal) = guarded_tail_body(seed);
            (body, Some((anchor, terminal)))
        };
        let index = GuardedTailBodyIndex::new(&body);
        let referenced = collect_referenced_label_counts(&body);
        let label_positions: Vec<usize> = (0..body.len())
            .filter(|&pos| matches!(body[pos], PreHirStmt::Label(_)))
            .collect();
        let mut rng = Rng(seed + 1);
        for round in 0..24 {
            // What a trial asks, about the label of one of its windows; and
            // any label from any three positions.
            let (target, anchor, current, terminal) = match shaped {
                Some((anchor, terminal)) if round % 2 == 0 => {
                    let inside: Vec<usize> = label_positions
                        .iter()
                        .copied()
                        .filter(|&pos| pos > anchor && pos < terminal)
                        .collect();
                    let current = inside[rng.below(inside.len())];
                    let PreHirStmt::Label(target) = &body[current] else {
                        unreachable!();
                    };
                    (target.as_str(), anchor, current, terminal)
                }
                _ => {
                    let anchor = rng.below(body.len());
                    let current = anchor + rng.below(body.len() - anchor);
                    let terminal = current + rng.below(body.len() - current);
                    (rng.pick(&LABELS), anchor, current, terminal)
                }
            };
            let raw_refs = match rng.below(4) {
                0 => 2,
                1 => rng.below(4),
                _ => referenced.get(target).copied().unwrap_or(0),
            };
            let rewrites = rng.below(2);
            let sites = index.jump_sites(&body, target);
            assert!(sites.is_some());
            let whole = compute_suffix_external_entry_budget(
                &body, target, anchor, current, terminal, raw_refs, rewrites,
            );
            let listed = compute_suffix_external_entry_budget_among(
                &body, sites, target, anchor, current, terminal, raw_refs, rewrites,
            );
            assert_eq!(
                listed, whole,
                "seed {seed}: {target} anchor {anchor} current {current} terminal {terminal} refs {raw_refs}"
            );
            let whole_traces = collect_nested_boundary_ref_traces(&body, target, anchor, terminal);
            let listed_traces =
                collect_nested_boundary_ref_traces_among(&body, sites, target, anchor, terminal);
            assert_eq!(
                listed_traces, whole_traces,
                "seed {seed}: traces of {target}"
            );
            budgets += 1;
            paired += usize::from(whole.paired_nested_boundary_refs > 0);
            internal += usize::from(whole.internal_top_level_refs + whole.suffix_safe_refs > 0);
            guard_family += usize::from(whole.guard_family_internalized_refs > 0);
            traced += whole_traces.len();
        }
    }
    // Every count of the budget is non-zero often enough to be compared.
    assert!(
        budgets > 10_000 && paired > 100 && internal > 300 && guard_family > 100 && traced > 5_000,
        "{budgets} budgets: {paired} paired, {internal} internal, {guard_family} guard family, {traced} traced"
    );
}

#[test]
fn owned_safe_proofs_read_from_listed_sites_are_those_of_the_whole_body() {
    let (mut memory, mut memory_safe, mut helper, mut helper_safe) =
        (0usize, 0usize, 0usize, 0usize);
    for seed in 0..600u64 {
        let body = if seed % 3 == 0 {
            any_body(seed)
        } else {
            guarded_tail_body(seed).0
        };
        let index = GuardedTailBodyIndex::new(&body);
        for stmt_idx in 0..body.len() {
            for terminal in stmt_idx + 1..=body.len() {
                let whole = suffix_memory_read_only_assign_is_owned_safe(&body, stmt_idx, terminal);
                let listed = suffix_memory_read_only_assign_is_owned_safe_among(
                    &body,
                    Some(&index),
                    stmt_idx,
                    terminal,
                );
                assert_eq!(
                    listed, whole,
                    "seed {seed}: read at {stmt_idx} up to {terminal}"
                );
                let is_read = matches!(
                    &body[stmt_idx],
                    PreHirStmt::Assign {
                        lhs: PreHirLValue::Var(_),
                        rhs: PreHirExpr::Load { .. },
                        ..
                    }
                );
                memory += usize::from(is_read);
                memory_safe += usize::from(whole);

                let whole = suffix_known_pure_helper_call_is_owned_safe(&body, stmt_idx, terminal);
                let listed = suffix_known_pure_helper_call_is_owned_safe_among(
                    &body,
                    Some(&index),
                    stmt_idx,
                    terminal,
                );
                assert_eq!(
                    listed, whole,
                    "seed {seed}: call at {stmt_idx} up to {terminal}"
                );
                let is_call = matches!(
                    &body[stmt_idx],
                    PreHirStmt::Assign {
                        lhs: PreHirLValue::Var(_),
                        rhs: PreHirExpr::Call { .. },
                        ..
                    }
                );
                helper += usize::from(is_call);
                helper_safe += usize::from(whole);
            }
        }
    }
    // Each proof is asked of statements it can accept, and both accepts and
    // refuses them often.
    assert!(
        memory_safe > 1_000
            && memory - memory_safe > 1_000
            && helper_safe > 1_000
            && helper - helper_safe > 1_000,
        "reads: {memory_safe} of {memory} safe; calls: {helper_safe} of {helper} safe"
    );
}

fn host() -> MockRotatedLoopHost {
    MockRotatedLoopHost::new(
        vec![Vec::new()],
        vec![0x1000],
        vec![Vec::new()],
        vec![crate::linear_types::LoweredTerminator::Return(
            None,
            Default::default(),
        )],
    )
}

#[test]
fn the_join_label_search_finds_with_the_index_what_it_finds_by_walking() {
    let mut host = host();
    let elsewhere: Vec<PreHirStmt> = Vec::new();
    let (mut searches, mut found, mut narrowed_past_first) = (0usize, 0usize, 0usize);
    for seed in 0..3_000u64 {
        let (body, anchor, terminal) = guarded_tail_body(seed);
        let referenced = collect_referenced_label_counts(&body);
        // The search a trial makes, and the same search from every other
        // statement before `T`.
        for anchor in (0..terminal).filter(|&pos| pos == anchor || seed % 4 == 0) {
            let index = GuardedTailBodyIndex::new(&body);
            let with_index = find_earliest_owned_join_label_with_diag(
                &mut host,
                &body,
                anchor,
                terminal,
                &referenced,
                &index,
                false,
            );
            // An index of another body answers nothing, which leaves the
            // search the walks it always made.
            let by_walking = find_earliest_owned_join_label_with_diag(
                &mut host,
                &body,
                anchor,
                terminal,
                &referenced,
                &GuardedTailBodyIndex::new(&elsewhere),
                false,
            );
            assert_eq!(
                with_index, by_walking,
                "seed {seed}: from {anchor} to {terminal}"
            );
            searches += 1;
            if let Some((_, label_idx)) = &with_index {
                found += 1;
                let first_label =
                    (anchor + 1..terminal).find(|&pos| matches!(body[pos], PreHirStmt::Label(_)));
                narrowed_past_first += usize::from(first_label != Some(*label_idx));
            }
        }
    }
    assert!(
        searches > 3_000 && found > 300 && searches > 3 * found && narrowed_past_first > 30,
        "{searches} searches: {found} found, {narrowed_past_first} past the first label"
    );
}

#[test]
fn the_join_label_search_asks_the_index_it_is_given() {
    let (body, anchor, terminal) = guarded_tail_body(3);
    let referenced = collect_referenced_label_counts(&body);
    let index = GuardedTailBodyIndex::new(&body);
    assert!(!index.is_built());
    find_earliest_owned_join_label_with_diag(
        &mut host(),
        &body,
        anchor,
        terminal,
        &referenced,
        &index,
        false,
    );
    assert!(index.is_built());
}
