//! Evaluation of the frontier search.
//!
//! Candidates here are real `PreHirStmt` bodies measured by the real
//! [`measure`], produced by a small structurer written in this file. It is
//! not one of Fission's drivers; it exists to make alternatives with honest
//! trade-offs (jumps against guards against duplicated text against depth)
//! for the same control flow. Each alternative is executed under every
//! assignment of its guards and must visit the same blocks in the same order
//! as walking the graph, so the comparison is between correct structurings.
//!
//! The reference for the search is exhaustive enumeration of every
//! combination of per-region choices.

use super::*;
use crate::reaching_conditions::{compute_reaching_conditions, is_always};
use crate::structuring_quality::measure;
use fission_midend_prehir::util::negate_expr;
use fission_midend_prehir::{PreHirBinaryOp, PreHirExpr, PreHirStmt, PreHirUnaryOp};
use std::collections::BTreeSet;
use std::rc::Rc;

type Q = StructuringQuality;

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

// ------------------------------------------------------- a tiny structurer

/// How demanding the generated regions are.
///
/// `Light` regions are small with short blocks: every alternative fits the
/// budgets with room to spare. `Heavy` ones are larger and now and then hold
/// a long block, so copying text and re-testing guards run into the budgets
/// and what one region spends, another has to earn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Profile {
    Light,
    Heavy,
}

/// A single-entry acyclic region. Node `v` runs `text[v]` statements, then
/// ends, goes on to one node, or picks between two by its own guard.
#[derive(Clone, Debug)]
struct Region {
    id: usize,
    successors: Vec<Vec<usize>>,
    text: Vec<usize>,
}

impl Region {
    fn random(rng: &mut Rng, id: usize, profile: Profile) -> Self {
        let nodes = match profile {
            Profile::Light => 3 + rng.below(5) as usize,
            Profile::Heavy => 4 + rng.below(6) as usize,
        };
        let successors = (0..nodes)
            .map(|node| {
                let later = (nodes - node - 1) as u64;
                match (later, rng.below(6)) {
                    (0, _) | (_, 0) => vec![],
                    (1, _) | (_, 1) => vec![node + 1 + rng.below(later) as usize],
                    _ => {
                        let taken = node + 1 + rng.below(later) as usize;
                        let fall = node + 1 + rng.below(later) as usize;
                        if fall == taken {
                            vec![taken]
                        } else {
                            vec![taken, fall]
                        }
                    }
                }
            })
            .collect();
        let text = (0..nodes)
            .map(|_| match profile {
                Profile::Light => 1 + rng.below(3) as usize,
                // Mostly short blocks, now and then one long enough that
                // copying it is not free.
                Profile::Heavy if rng.below(3) == 0 => 8 + rng.below(40) as usize,
                Profile::Heavy => 1 + rng.below(3) as usize,
            })
            .collect();
        Self {
            id,
            successors,
            text,
        }
    }

    fn reachable(&self) -> BTreeSet<usize> {
        let mut seen = BTreeSet::from([0]);
        let mut work = vec![0];
        while let Some(node) = work.pop() {
            for &next in &self.successors[node] {
                if seen.insert(next) {
                    work.push(next);
                }
            }
        }
        seen
    }

    fn guard(&self, node: usize) -> PreHirExpr {
        PreHirExpr::Var(format!("r{}_g{node}", self.id))
    }

    fn label(&self, node: usize) -> String {
        format!("r{}_L{node}", self.id)
    }

    fn exit_label(&self) -> String {
        format!("r{}_exit", self.id)
    }

    /// The statements of node `v`: markers the interpreter records.
    fn text_of(&self, node: usize) -> Vec<PreHirStmt> {
        (0..self.text[node])
            .map(|_| {
                PreHirStmt::Expr(
                    PreHirExpr::Var(format!("r{}_b{node}", self.id)),
                    Default::default(),
                )
            })
            .collect()
    }

    fn edge(&self, from: usize, to: usize) -> Option<PreHirExpr> {
        match self.successors[from][..] {
            [taken, _] if taken == to => Some(self.guard(from)),
            [_, fall] if fall == to => Some(negate_expr(self.guard(from))),
            _ => None,
        }
    }

    /// The blocks control visits when guard `g<v>` is `guards(v)`.
    fn walk(&self, guards: impl Fn(usize) -> bool) -> Vec<usize> {
        let mut visited = vec![0];
        let mut node = 0;
        loop {
            node = match self.successors[node][..] {
                [] => return visited,
                [only] => only,
                [taken, fall] => {
                    if guards(node) {
                        taken
                    } else {
                        fall
                    }
                }
                _ => unreachable!(),
            };
            visited.push(node);
        }
    }

    /// Every block labelled, every transfer a jump: what a structurer that
    /// recognised nothing would leave.
    fn as_jumps(&self) -> Vec<PreHirStmt> {
        let reachable: Vec<usize> = self.reachable().into_iter().collect();
        let mut out = Vec::new();
        for (position, &node) in reachable.iter().enumerate() {
            let next = reachable.get(position + 1).copied();
            out.push(PreHirStmt::Label(self.label(node)));
            out.extend(self.text_of(node));
            let jump = |target: Option<usize>| match target {
                Some(target) if Some(target) == next => None,
                Some(target) => Some(PreHirStmt::Goto(self.label(target))),
                None if next.is_none() => None,
                None => Some(PreHirStmt::Goto(self.exit_label())),
            };
            match self.successors[node][..] {
                [] => out.extend(jump(None)),
                [only] => out.extend(jump(Some(only))),
                [taken, fall] => {
                    out.push(PreHirStmt::If {
                        origin: Default::default(),
                        cond: self.guard(node),
                        then_body: Rc::new(vec![PreHirStmt::Goto(self.label(taken))]),
                        else_body: Rc::new(vec![]),
                    });
                    out.extend(jump(Some(fall)));
                }
                _ => unreachable!(),
            }
        }
        out.push(PreHirStmt::Label(self.exit_label()));
        out
    }

    /// Every block under its reaching condition, in topological order: no
    /// jumps, and the conditions pay for it.
    fn as_guards(&self) -> Option<Vec<PreHirStmt>> {
        let reaching =
            compute_reaching_conditions(&self.successors, 0, |p, s| self.edge(p, s)).ok()?;
        let mut out = Vec::new();
        for node in self.reachable() {
            let condition = reaching.get(&node)?;
            if is_always(condition) {
                out.extend(self.text_of(node));
            } else {
                out.push(PreHirStmt::If {
                    origin: Default::default(),
                    cond: condition.clone(),
                    then_body: Rc::new(self.text_of(node)),
                    else_body: Rc::new(vec![]),
                });
            }
        }
        Some(out)
    }

    /// Nested `if`/`else`, copying a block wherever two paths share it, but
    /// only blocks of at most `copy_limit` statements; a larger shared block
    /// is emitted once, labelled, and jumped to. `usize::MAX` copies
    /// everything and needs no jump at all.
    fn as_tree(&self, copy_limit: usize) -> Option<Vec<PreHirStmt>> {
        let reachable = self.reachable();
        let mut in_degree = vec![0usize; self.successors.len()];
        for &node in &reachable {
            for &next in &self.successors[node] {
                in_degree[next] += 1;
            }
        }
        let is_shared_out = |node: usize| in_degree[node] >= 2 && self.text[node] > copy_limit;
        let any_shared_out = reachable.iter().any(|&node| is_shared_out(node));

        let mut budget = 400usize;
        let mut sections = Vec::new();
        let emit = |start: usize, budget: &mut usize| -> Option<Vec<PreHirStmt>> {
            fn go(
                region: &Region,
                node: usize,
                top: bool,
                shared: &dyn Fn(usize) -> bool,
                leaf_jumps: bool,
                budget: &mut usize,
            ) -> Option<Vec<PreHirStmt>> {
                if !top && shared(node) {
                    return Some(vec![PreHirStmt::Goto(region.label(node))]);
                }
                *budget = budget.checked_sub(region.text[node] + 1)?;
                let mut out = region.text_of(node);
                match region.successors[node][..] {
                    [] => {
                        if leaf_jumps {
                            out.push(PreHirStmt::Goto(region.exit_label()));
                        }
                    }
                    [only] => out.extend(go(region, only, false, shared, leaf_jumps, budget)?),
                    [taken, fall] => out.push(PreHirStmt::If {
                        origin: Default::default(),
                        cond: region.guard(node),
                        then_body: Rc::new(go(region, taken, false, shared, leaf_jumps, budget)?),
                        else_body: Rc::new(go(region, fall, false, shared, leaf_jumps, budget)?),
                    }),
                    _ => unreachable!(),
                }
                Some(out)
            }
            go(self, start, true, &is_shared_out, any_shared_out, budget)
        };

        let mut out = emit(0, &mut budget)?;
        for &node in &reachable {
            if node != 0 && is_shared_out(node) {
                sections.push(PreHirStmt::Label(self.label(node)));
                sections.extend(emit(node, &mut budget)?);
            }
        }
        out.extend(sections);
        if any_shared_out {
            out.push(PreHirStmt::Label(self.exit_label()));
        }
        Some(out)
    }

    /// The distinct alternatives for this region, and which of them each
    /// "driver" offers: the jump form, the guarded form, and the tree form at
    /// four copy limits. A driver that cannot structure the region offers
    /// nothing; two drivers arriving at the same text offer one candidate.
    fn alternatives(&self) -> (Vec<Vec<PreHirStmt>>, [Option<usize>; DRIVERS]) {
        let offered = [
            Some(self.as_jumps()),
            self.as_guards(),
            self.as_tree(0),
            self.as_tree(1),
            self.as_tree(2),
            self.as_tree(usize::MAX),
        ];
        let mut distinct: Vec<Vec<PreHirStmt>> = Vec::new();
        let by_driver = offered.map(|body| {
            let body = body?;
            Some(
                distinct
                    .iter()
                    .position(|seen| *seen == body)
                    .unwrap_or_else(|| {
                        distinct.push(body);
                        distinct.len() - 1
                    }),
            )
        });
        (distinct, by_driver)
    }
}

const DRIVERS: usize = 6;
const JUMP_DRIVER: usize = 0;
const COPY_DRIVER: usize = 5;

// ------------------------------------------------------ a tiny interpreter

fn truth(e: &PreHirExpr, guards: &dyn Fn(&str) -> bool) -> bool {
    match e {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs,
            rhs,
            ..
        } => truth(lhs, guards) && truth(rhs, guards),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalOr,
            lhs,
            rhs,
            ..
        } => truth(lhs, guards) || truth(rhs, guards),
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr,
            ..
        } => !truth(expr, guards),
        PreHirExpr::Const(value, _) => *value != 0,
        PreHirExpr::Var(name) => guards(name),
        other => panic!("unexpected guard {other:?}"),
    }
}

/// Run `body` and return the markers it executes. Labels live at the top
/// level only, which is all the structurer above produces.
fn run(body: &[PreHirStmt], guards: &dyn Fn(&str) -> bool) -> Vec<String> {
    fn nested(
        body: &[PreHirStmt],
        guards: &dyn Fn(&str) -> bool,
        trace: &mut Vec<String>,
    ) -> Option<String> {
        for stmt in body {
            match stmt {
                PreHirStmt::Expr(PreHirExpr::Var(marker), _) => trace.push(marker.clone()),
                PreHirStmt::Goto(label) => return Some(label.clone()),
                PreHirStmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    let arm = if truth(cond, guards) {
                        then_body
                    } else {
                        else_body
                    };
                    if let Some(label) = nested(arm, guards, trace) {
                        return Some(label);
                    }
                }
                PreHirStmt::Label(_) => {}
                other => panic!("unexpected statement {other:?}"),
            }
        }
        None
    }
    let mut trace = Vec::new();
    let mut pc = 0;
    let mut steps = 0;
    while pc < body.len() {
        steps += 1;
        assert!(steps < 10_000, "runaway body");
        match nested(&body[pc..=pc], guards, &mut trace) {
            None => pc += 1,
            Some(label) => {
                pc = body
                    .iter()
                    .position(|stmt| matches!(stmt, PreHirStmt::Label(l) if *l == label))
                    .unwrap_or_else(|| panic!("jump to a missing or nested label {label}"));
            }
        }
    }
    trace
}

/// What the function looks like before selection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Incumbent {
    /// Nothing structured: every region in its jump form.
    Jumps,
    /// Everything copied until no jump is left, where that is possible.
    Copies,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Setting {
    profile: Profile,
    incumbent: Incumbent,
}

const SETTINGS: [Setting; 4] = [
    Setting {
        profile: Profile::Light,
        incumbent: Incumbent::Jumps,
    },
    Setting {
        profile: Profile::Heavy,
        incumbent: Incumbent::Jumps,
    },
    Setting {
        profile: Profile::Light,
        incumbent: Incumbent::Copies,
    },
    Setting {
        profile: Profile::Heavy,
        incumbent: Incumbent::Copies,
    },
];

/// A function: regions one after another.
struct Function {
    regions: Vec<Region>,
    /// Per region, the alternative bodies and what each measures as.
    bodies: Vec<Vec<Vec<PreHirStmt>>>,
    qualities: Vec<Vec<Q>>,
    /// Per region, the alternative each driver offers.
    by_driver: Vec<[Option<usize>; DRIVERS]>,
    /// Per region, the alternative in place before selection.
    incumbent: Vec<usize>,
}

impl Function {
    /// One to four regions: few enough to enumerate every combination.
    fn random(setting: Setting, seed: u64) -> Self {
        Self::with_regions(setting, seed, None)
    }

    fn with_regions(setting: Setting, seed: u64, count: Option<usize>) -> Self {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let drawn = 1 + rng.below(4) as usize;
        let count = count.unwrap_or(drawn);
        let regions: Vec<Region> = (0..count)
            .map(|id| Region::random(&mut rng, id, setting.profile))
            .collect();
        let (bodies, by_driver): (Vec<_>, Vec<_>) =
            regions.iter().map(Region::alternatives).unzip();
        let qualities = bodies
            .iter()
            .map(|alternatives: &Vec<Vec<PreHirStmt>>| {
                alternatives.iter().map(|body| measure(body)).collect()
            })
            .collect();
        let incumbent = by_driver
            .iter()
            .map(|offered: &[Option<usize>; DRIVERS]| {
                let jumps = offered[JUMP_DRIVER].expect("the jump form always exists");
                match setting.incumbent {
                    Incumbent::Jumps => jumps,
                    Incumbent::Copies => offered[COPY_DRIVER].unwrap_or(jumps),
                }
            })
            .collect();
        Self {
            regions,
            bodies,
            qualities,
            by_driver,
            incumbent,
        }
    }

    fn baselines(&self) -> Vec<Q> {
        self.qualities
            .iter()
            .zip(&self.incumbent)
            .map(|(region, &index)| region[index])
            .collect()
    }

    /// The whole-function candidate one driver offers: its alternative in
    /// every region it can structure, the incumbent elsewhere.
    fn uniform(&self, driver: usize) -> Q {
        let choice: Vec<usize> = self
            .by_driver
            .iter()
            .zip(&self.incumbent)
            .map(|(offered, &incumbent)| offered[driver].unwrap_or(incumbent))
            .collect();
        self.total(&choice)
    }

    fn baseline(&self) -> Q {
        self.baselines()
            .iter()
            .fold(Q::default(), |acc, q| combine_sequential(&acc, q))
    }

    fn total(&self, choice: &[usize]) -> Q {
        choice
            .iter()
            .enumerate()
            .fold(Q::default(), |acc, (region, &index)| {
                combine_sequential(&acc, &self.qualities[region][index])
            })
    }

    /// Every combination of per-region choices.
    fn combinations(&self) -> Vec<Vec<usize>> {
        let mut all = vec![vec![]];
        for region in &self.qualities {
            all = all
                .into_iter()
                .flat_map(|prefix: Vec<usize>| {
                    (0..region.len()).map(move |index| {
                        let mut next = prefix.clone();
                        next.push(index);
                        next
                    })
                })
                .collect();
        }
        all
    }

    /// The best objective any admitted combination reaches, by brute force.
    fn exhaustive(&self, axis: SelectionAxis) -> Option<i64> {
        let baseline = self.baseline();
        self.combinations()
            .iter()
            .map(|choice| self.total(choice))
            .filter(|total| admits(total, &baseline, axis))
            .map(|total| objective(&total, axis))
            .min()
    }
}

const AXES: [SelectionAxis; 2] = [SelectionAxis::NodeEstimate, SelectionAxis::Jumps];
const FUNCTIONS: u64 = 1500;
const EXACT: FrontierConfig = FrontierConfig {
    cap: usize::MAX,
    prune_infeasible: true,
};
/// Dominance pruning only, as a check on the infeasibility bounds.
const EXACT_UNPRUNED: FrontierConfig = FrontierConfig {
    cap: usize::MAX,
    prune_infeasible: false,
};

// ------------------------------------------------------------- the checks

#[test]
fn every_alternative_executes_like_walking_its_graph() {
    // The incumbent does not change which bodies exist.
    for setting in SETTINGS.into_iter().take(2) {
        let (mut regions, mut bodies, mut runs) = (0u64, 0u64, 0u64);
        for seed in 0..400 {
            let function = Function::random(setting, seed);
            for (region, alternatives) in function.regions.iter().zip(&function.bodies) {
                regions += 1;
                let nodes = region.successors.len();
                let prefix = format!("r{}_g", region.id);
                for body in alternatives {
                    bodies += 1;
                    for row in 0..1u64 << nodes {
                        let guards = |name: &str| {
                            let node: usize = name.strip_prefix(&prefix).unwrap().parse().unwrap();
                            row >> node & 1 == 1
                        };
                        let expected: Vec<String> = region
                            .walk(|node| row >> node & 1 == 1)
                            .into_iter()
                            .flat_map(|node| {
                                std::iter::repeat_n(
                                    format!("r{}_b{node}", region.id),
                                    region.text[node],
                                )
                            })
                            .collect();
                        assert_eq!(
                            run(body, &guards),
                            expected,
                            "{setting:?} seed {seed} region {region:?}\n{body:#?}"
                        );
                        runs += 1;
                    }
                }
            }
        }
        eprintln!(
            "alternatives ({setting:?}): {regions} regions, {bodies} bodies, {runs} executions equal to the graph walk"
        );
    }
}

#[test]
fn combining_measures_equals_measuring_the_combination() {
    // The incumbent does not change which bodies exist.
    for setting in SETTINGS.into_iter().take(2) {
        for seed in 0..400 {
            let function = Function::random(setting, seed);
            for choice in function.combinations().into_iter().take(40) {
                let whole: Vec<PreHirStmt> = choice
                    .iter()
                    .enumerate()
                    .flat_map(|(region, &index)| function.bodies[region][index].clone())
                    .collect();
                assert_eq!(
                    function.total(&choice),
                    measure(&whole),
                    "{setting:?} seed {seed} choice {choice:?}"
                );
            }
        }
    }
}

#[test]
fn dominance_is_a_strict_partial_order_that_admission_and_objective_respect() {
    for setting in SETTINGS {
        // Qualities the generator produces for whole functions, with the
        // baseline each is judged against.
        let mut qualities: Vec<(Q, Q)> = Vec::new();
        for seed in 0..120 {
            let function = Function::random(setting, seed);
            let baseline = function.baseline();
            for choice in function.combinations().into_iter().take(30) {
                qualities.push((function.total(&choice), baseline));
            }
        }
        let mut dominated_pairs = 0u64;
        for (a, baseline) in &qualities {
            assert!(!dominates(a, a));
            for (b, _) in &qualities {
                if !dominates(a, b) {
                    continue;
                }
                dominated_pairs += 1;
                assert!(!dominates(b, a), "antisymmetric");
                for axis in AXES {
                    assert!(objective(a, axis) <= objective(b, axis));
                    // Whatever baseline the dominated one is admitted
                    // against, the dominating one is admitted too.
                    assert!(
                        !admits(b, baseline, axis) || admits(a, baseline, axis),
                        "{a:?} dominates {b:?} but only the latter is admitted against {baseline:?}"
                    );
                }
            }
        }
        assert!(dominated_pairs > 1000);
    }
}

#[test]
fn the_uncapped_frontier_finds_what_exhaustive_search_finds() {
    for setting in SETTINGS {
        let (mut admitted, mut combinations) = (0u64, 0u64);
        // Per configuration: partial combinations formed, the largest
        // frontier, and how many were dropped as infeasible.
        let mut work = [(0u64, 0usize, 0u64); 2];
        for seed in 0..FUNCTIONS {
            let function = Function::random(setting, seed);
            combinations += function.combinations().len() as u64;
            for axis in AXES {
                let expected = function.exhaustive(axis);
                for (slot, config) in [EXACT, EXACT_UNPRUNED].into_iter().enumerate() {
                    let found = select_by_frontier(
                        &function.baselines(),
                        &function.qualities,
                        axis,
                        config,
                    );
                    assert_eq!(
                        found
                            .choice
                            .as_ref()
                            .map(|_| objective(&found.quality, axis)),
                        expected,
                        "{setting:?} seed {seed} {axis:?} {config:?}"
                    );
                    if let Some(choice) = &found.choice {
                        assert_eq!(found.quality, function.total(choice));
                        assert!(admits(&found.quality, &function.baseline(), axis));
                        admitted += u64::from(slot == 0);
                    } else {
                        assert_eq!(found.quality, function.baseline());
                    }
                    work[slot].0 += found.stats.combinations_formed as u64;
                    work[slot].1 = work[slot].1.max(found.stats.largest_frontier);
                    work[slot].2 += found.stats.infeasible as u64;
                }
            }
        }
        eprintln!(
            "exactness ({:?} over {:?}): {FUNCTIONS} functions x 2 axes, {admitted} with an admitted combination, every result equal to exhaustive search; exhaustive forms {} combinations; dominance alone forms {} partial ones (largest frontier {}); with infeasibility bounds {} (largest frontier {}, {} dropped as infeasible)",
            setting.profile,
            setting.incumbent,
            2 * combinations,
            work[1].0,
            work[1].1,
            work[0].0,
            work[0].1,
            work[0].2
        );
    }
}

#[test]
fn the_search_does_not_depend_on_the_order_of_candidates() {
    for setting in SETTINGS {
        for seed in 0..300 {
            let function = Function::random(setting, seed);
            for axis in AXES {
                for cap in [2, usize::MAX] {
                    let config = FrontierConfig {
                        cap,
                        ..FrontierConfig::default()
                    };
                    let forward = select_by_frontier(
                        &function.baselines(),
                        &function.qualities,
                        axis,
                        config,
                    );
                    let reversed: Vec<Vec<Q>> = function
                        .qualities
                        .iter()
                        .map(|region| region.iter().rev().copied().collect())
                        .collect();
                    let backward =
                        select_by_frontier(&function.baselines(), &reversed, axis, config);
                    assert_eq!(
                        forward.quality, backward.quality,
                        "{setting:?} seed {seed} {axis:?} cap {cap}"
                    );
                }
            }
        }
    }
}

/// The same search with dominance on the objective and the two hard gates
/// only: what one would write if the budgets were forgotten.
fn objective_only_search(function: &Function, axis: SelectionAxis) -> Option<i64> {
    let baseline = function.baseline();
    let weaker = |a: &Q, b: &Q| {
        let lower = [
            (objective(a, axis), objective(b, axis)),
            (a.empty_if_shells as i64, b.empty_if_shells as i64),
            (b.switches as i64, a.switches as i64),
        ];
        lower.iter().all(|(x, y)| x <= y) && lower.iter().any(|(x, y)| x < y)
    };
    let mut frontier = vec![(Q::default(), Vec::<usize>::new())];
    for candidates in &function.qualities {
        let mut next = Vec::new();
        for (partial, choice) in &frontier {
            for (index, candidate) in candidates.iter().enumerate() {
                let mut extended = choice.clone();
                extended.push(index);
                next.push((combine_sequential(partial, candidate), extended));
            }
        }
        frontier = next
            .iter()
            .filter(|(quality, _)| !next.iter().any(|(other, _)| weaker(other, quality)))
            .cloned()
            .collect();
    }
    frontier
        .iter()
        .filter(|(quality, _)| admits(quality, &baseline, axis))
        .map(|(quality, _)| objective(quality, axis))
        .min()
}

/// What a set of selections adds up to, for reporting what was emitted.
#[derive(Default)]
struct Emitted {
    jumps: usize,
    statements: usize,
    branch_terms: usize,
    conditionals: usize,
    deepest: usize,
}

impl Emitted {
    fn add(&mut self, quality: &Q) {
        self.jumps += quality.gotos;
        self.statements += quality.statements;
        self.branch_terms += quality.guard_branch_terms;
        self.conditionals += quality.conditionals;
        self.deepest = self.deepest.max(quality.nesting_depth);
    }

    fn show(&self) -> String {
        format!(
            "{} jumps, {} statements, {} ifs, {} short-circuit terms, deepest nesting {}",
            self.jumps, self.statements, self.conditionals, self.branch_terms, self.deepest
        )
    }
}

#[test]
fn what_each_shortcut_costs_against_exhaustive_search() {
    for setting in SETTINGS {
        for axis in AXES {
            let caps = [1usize, 2, 4, 8, 16];
            let mut searchable = 0u64;
            // The unconstrained best combination is not admitted: a budget
            // or the jump gate decides the outcome.
            let mut binding = 0u64;
            // Per cap: with the infeasibility bounds, then without.
            let mut cap_worse = [[0u64; 2]; 5];
            let mut cap_empty = [[0u64; 2]; 5];
            let mut exact_largest = 0usize;
            let (mut shortcut_worse, mut shortcut_empty) = (0u64, 0u64);
            // The existing funnel: one whole-function candidate per driver
            // (its alternative in every region it can structure), folded in
            // order.
            let (mut fold_worse, mut fold_empty, mut fold_order) = (0u64, 0u64, 0u64);
            // Each region choosing for itself by the existing relation.
            let (mut local_worse, mut local_empty) = (0u64, 0u64);
            let mut emitted: [Emitted; 4] = Default::default();
            for seed in 0..FUNCTIONS {
                let function = Function::random(setting, seed);
                let baseline = function.baseline();
                let Some(best) = function.exhaustive(axis) else {
                    continue;
                };
                searchable += 1;
                let unconstrained = function
                    .combinations()
                    .iter()
                    .map(|choice| objective(&function.total(choice), axis))
                    .min()
                    .unwrap();
                binding += u64::from(unconstrained < best);

                let exact =
                    select_by_frontier(&function.baselines(), &function.qualities, axis, EXACT);
                exact_largest = exact_largest.max(exact.stats.largest_frontier);
                emitted[0].add(&baseline);
                emitted[1].add(&exact.quality);
                for (slot, &cap) in caps.iter().enumerate() {
                    for (variant, prune_infeasible) in [true, false].into_iter().enumerate() {
                        let found = select_by_frontier(
                            &function.baselines(),
                            &function.qualities,
                            axis,
                            FrontierConfig {
                                cap,
                                prune_infeasible,
                            },
                        );
                        assert!(found.stats.largest_frontier <= cap);
                        match &found.choice {
                            Some(_) => {
                                let value = objective(&found.quality, axis);
                                assert!(value >= best, "a capped search cannot beat exhaustive");
                                cap_worse[slot][variant] += u64::from(value > best);
                            }
                            None => cap_empty[slot][variant] += 1,
                        }
                    }
                }

                match objective_only_search(&function, axis) {
                    Some(value) => {
                        assert!(value >= best);
                        shortcut_worse += u64::from(value > best);
                    }
                    None => shortcut_empty += 1,
                }

                let uniform: Vec<Q> = (0..DRIVERS)
                    .map(|driver| function.uniform(driver))
                    .collect();
                let forward = select_greedy(&baseline, &uniform, axis).map(|i| uniform[i]);
                let reversed: Vec<Q> = uniform.iter().rev().copied().collect();
                let backward = select_greedy(&baseline, &reversed, axis).map(|i| reversed[i]);
                fold_order += u64::from(
                    forward.map(|q| objective(&q, axis)) != backward.map(|q| objective(&q, axis)),
                );
                emitted[2].add(&forward.unwrap_or(baseline));
                match forward {
                    Some(quality) => {
                        let value = objective(&quality, axis);
                        assert!(
                            value >= best,
                            "a uniform candidate is one of the combinations"
                        );
                        fold_worse += u64::from(value > best);
                    }
                    None => fold_empty += 1,
                }

                let local: Vec<usize> = function
                    .qualities
                    .iter()
                    .zip(&function.incumbent)
                    .map(|(region, &incumbent)| {
                        select_greedy(&region[incumbent], region, axis).unwrap_or(incumbent)
                    })
                    .collect();
                let total = function.total(&local);
                if admits(&total, &baseline, axis) {
                    assert!(objective(&total, axis) >= best);
                    local_worse += u64::from(objective(&total, axis) > best);
                    emitted[3].add(&total);
                } else {
                    local_empty += 1;
                    emitted[3].add(&baseline);
                }
            }
            let cell = format!(
                "{:?} over {:?}, {axis:?}",
                setting.profile, setting.incumbent
            );
            if searchable == 0 {
                eprintln!("{cell}: no function has an admitted combination");
                continue;
            }
            eprintln!(
                "{cell}: {searchable} of {FUNCTIONS} functions have an admitted combination; a budget or gate decides the outcome in {binding}; largest exact frontier {exact_largest}"
            );
            for (slot, cap) in caps.iter().enumerate() {
                eprintln!(
                    "  frontier cap {cap:>2}: worse than exhaustive in {}, nothing admitted in {} (without infeasibility bounds: {} and {})",
                    cap_worse[slot][0], cap_empty[slot][0], cap_worse[slot][1], cap_empty[slot][1]
                );
            }
            eprintln!(
                "  dominance on the objective alone: worse in {shortcut_worse}, nothing admitted in {shortcut_empty}"
            );
            eprintln!(
                "  existing fold over one-driver-everywhere candidates: worse in {fold_worse}, nothing admitted in {fold_empty}, objective changes with candidate order in {fold_order}"
            );
            eprintln!(
                "  each region choosing alone: worse in {local_worse}, combination not admitted in {local_empty}"
            );
            for (name, total) in [
                "before selection",
                "exhaustive / frontier",
                "existing fold",
                "regions alone",
            ]
            .iter()
            .zip(&emitted)
            {
                eprintln!("  emitted, {name}: {}", total.show());
            }

            // The default configuration loses nothing on functions this
            // small; a cap without the bounds does.
            assert_eq!(cap_worse[4][0] + cap_empty[4][0], 0, "{cell}");
            match (setting.incumbent, axis) {
                (Incumbent::Jumps, SelectionAxis::Jumps) if setting.profile == Profile::Heavy => {
                    assert!(
                        fold_worse + fold_empty > 0,
                        "one driver everywhere is not enough"
                    );
                    assert!(local_worse > 0, "a region's budget is not the function's");
                    assert!(cap_empty[0][1] > cap_empty[0][0]);
                }
                (Incumbent::Copies, SelectionAxis::NodeEstimate) => {
                    // The estimate prefers jumps, so pruning on it alone
                    // keeps exactly the combinations the jump gate refuses.
                    assert_eq!(shortcut_empty, searchable);
                    assert!(cap_empty[4][1] > 0);
                    assert!(fold_empty > 0);
                }
                _ => {}
            }
        }
    }
}

#[test]
fn how_the_work_grows_with_the_number_of_regions() {
    let setting = SETTINGS[1];
    let axis = SelectionAxis::Jumps;
    for count in [2usize, 4, 8, 16, 32] {
        let functions: Vec<Function> = (0..40)
            .map(|seed| Function::with_regions(setting, seed, Some(count)))
            .collect();
        let product: f64 = functions
            .iter()
            .map(|f| f.qualities.iter().map(|r| r.len() as f64).product::<f64>())
            .sum::<f64>()
            / functions.len() as f64;
        let mut line = format!("{count:>2} regions: {product:.3e} combinations on average;");
        let search = |config: FrontierConfig| {
            let started = std::time::Instant::now();
            let found: Vec<FrontierSelection> = functions
                .iter()
                .map(|f| select_by_frontier(&f.baselines(), &f.qualities, axis, config))
                .collect();
            let per_function = started.elapsed() / functions.len() as u32;
            let formed: usize = found.iter().map(|f| f.stats.combinations_formed).sum();
            let largest = found
                .iter()
                .map(|f| f.stats.largest_frontier)
                .max()
                .unwrap();
            let objectives: Vec<Option<i64>> = found
                .iter()
                .map(|f| f.choice.as_ref().map(|_| objective(&f.quality, axis)))
                .collect();
            let summary = format!(
                "{} partial combinations formed per function, largest frontier {largest}, {per_function:.1?} per function",
                formed / functions.len()
            );
            (objectives, summary)
        };
        let (capped, summary) = search(FrontierConfig::default());
        line.push_str(&format!(" cap 16: {summary};"));
        // Past sixteen regions the uncapped search is too slow to be the
        // reference: measured once at 32 regions, 168,200 partial
        // combinations and six seconds per function.
        if count <= 16 {
            let (exact, summary) = search(EXACT);
            let differing = capped.iter().zip(&exact).filter(|(a, b)| a != b).count();
            line.push_str(&format!(
                " uncapped: {summary}; the cap changes the result in {differing}"
            ));
            assert_eq!(differing, 0, "{count} regions");
        }
        eprintln!("{line}");
    }
}

#[test]
fn the_algebra_of_the_existing_relation() {
    // Every quality on a small grid of the axes the relation reads. Guard
    // sizes straddle the fixed envelope the guard budget starts from.
    let mut grid = Vec::new();
    for gotos in 0..4 {
        for conditionals in 0..3 {
            for guard_branch_terms in 0..3 {
                for nesting_depth in 0..2 {
                    for guard_formula_size in [0, 6_000, 9_000, 30_000] {
                        grid.push(Q {
                            gotos,
                            conditionals,
                            guard_branch_terms,
                            nesting_depth,
                            guard_formula_size,
                            statements: 10,
                            ..Q::default()
                        });
                    }
                }
            }
        }
    }
    let show = |q: &Q| {
        format!(
            "{} jumps, {} ifs, {} terms, depth {}, guard size {}",
            q.gotos, q.conditionals, q.guard_branch_terms, q.nesting_depth, q.guard_formula_size
        )
    };
    for axis in AXES {
        let (mut chains, mut broken) = (0u64, 0u64);
        let (mut pairs, mut winner_differs, mut objective_differs) = (0u64, 0u64, 0u64);
        let mut example = None;
        for c in &grid {
            let better: Vec<&Q> = grid.iter().filter(|b| admits(b, c, axis)).collect();
            for b in &better {
                assert!(!admits(c, b, axis), "the relation is asymmetric");
                for a in grid.iter().filter(|a| admits(a, b, axis)) {
                    chains += 1;
                    if !admits(a, c, axis) {
                        broken += 1;
                        example.get_or_insert((*a, **b, *c));
                    }
                }
            }
            // Two candidates that both beat the baseline: does it matter
            // which one the fold sees first?
            for (i, x) in better.iter().enumerate() {
                for y in &better[i + 1..] {
                    pairs += 1;
                    let first = select_greedy(c, &[**x, **y], axis).map(|k| [**x, **y][k]);
                    let second = select_greedy(c, &[**y, **x], axis).map(|k| [**y, **x][k]);
                    winner_differs += u64::from(first != second);
                    objective_differs += u64::from(
                        first.map(|q| objective(&q, axis)) != second.map(|q| objective(&q, axis)),
                    );
                }
            }
        }
        eprintln!(
            "{axis:?} on a {}-point grid: {chains} chains a > b > c, {broken} where a is not admitted against c; of {pairs} pairs of candidates both admitted against a baseline, the fold's winner depends on their order in {winner_differs} and its objective in {objective_differs}",
            grid.len()
        );
        // With the jump gate the node-estimate relation is transitive here;
        // the jump axis is not, through its multiplicative guard budget.
        match axis {
            SelectionAxis::NodeEstimate => assert_eq!(broken, 0),
            SelectionAxis::Jumps => assert!(broken > 0),
        }
        assert!(
            objective_differs > 0,
            "the fold keeps the first of two it cannot order"
        );
        if let Some((a, b, c)) = example {
            eprintln!(
                "  e.g. a = {}; b = {}; c = {}",
                show(&a),
                show(&b),
                show(&c)
            );
        }
    }
}

#[test]
fn a_region_without_candidates_or_a_missing_baseline_keeps_the_baseline() {
    let function = Function::random(SETTINGS[0], 7);
    assert!(function.exhaustive(SelectionAxis::Jumps).is_some());
    let mut regions = function.qualities.clone();
    regions[0].clear();
    let found = select_by_frontier(
        &function.baselines(),
        &regions,
        SelectionAxis::Jumps,
        FrontierConfig::default(),
    );
    assert_eq!(found.choice, None);
    assert_eq!(found.quality, function.baseline());
    let short = select_by_frontier(
        &function.baselines()[1..],
        &function.qualities,
        SelectionAxis::Jumps,
        FrontierConfig::default(),
    );
    assert_eq!(short.choice, None);
    assert_eq!(short.stats, FrontierStats::default());
}

#[test]
fn a_cap_of_zero_keeps_one() {
    let function = Function::random(SETTINGS[0], 7);
    let with = |cap| {
        select_by_frontier(
            &function.baselines(),
            &function.qualities,
            SelectionAxis::Jumps,
            FrontierConfig {
                cap,
                prune_infeasible: true,
            },
        )
    };
    assert!(with(0).choice.is_some());
    assert_eq!(with(0), with(1));
}

#[test]
fn the_fold_compares_against_its_current_best() {
    let jumps = |gotos| Q {
        gotos,
        statements: 10,
        ..Q::default()
    };
    let axis = SelectionAxis::Jumps;
    // The second candidate beats the baseline but not the first.
    assert_eq!(
        select_greedy(&jumps(2), &[jumps(1), jumps(1)], axis),
        Some(0)
    );
    assert_eq!(
        select_greedy(&jumps(2), &[jumps(1), jumps(0)], axis),
        Some(1)
    );
    assert_eq!(select_greedy(&jumps(2), &[jumps(2), jumps(3)], axis), None);
}

#[test]
fn rank_puts_a_quality_before_everything_it_dominates() {
    for setting in SETTINGS {
        let mut qualities: Vec<Q> = Vec::new();
        for seed in 0..120 {
            let function = Function::random(setting, seed);
            for choice in function.combinations().into_iter().take(30) {
                qualities.push(function.total(&choice));
            }
        }
        for a in &qualities {
            for b in &qualities {
                if dominates(a, b) {
                    for axis in AXES {
                        assert!(rank(a, &[1], axis) < rank(b, &[0], axis));
                    }
                }
            }
        }
    }
}

/// Regions made of arbitrary small measurements rather than of bodies: the
/// axes the generator above never moves (switches, empty shells, `?:` terms,
/// loops) and differences in the estimate smaller than its constant term.
fn arbitrary_regions(seed: u64) -> (Vec<Q>, Vec<Vec<Q>>) {
    let mut rng = Rng(seed.wrapping_mul(0xD6E8_FEB8_6659_FD93) | 1);
    let count = 2 + rng.below(6) as usize;
    let regions: Vec<Vec<Q>> = (0..count)
        .map(|_| {
            (0..2 + rng.below(3))
                .map(|_| Q {
                    gotos: rng.below(3) as usize,
                    switches: rng.below(8).saturating_sub(6) as usize,
                    empty_if_shells: rng.below(8).saturating_sub(6) as usize,
                    nesting_depth: rng.below(3) as usize,
                    guard_formula_size: rng.below(4) as usize,
                    max_guard_formula_size: rng.below(4) as usize,
                    guard_branch_terms: rng.below(3) as usize,
                    conditionals: rng.below(3) as usize,
                    loops: rng.below(2) as usize,
                    select_terms: rng.below(3) as usize,
                    statements: 4 + rng.below(40) as usize,
                })
                .collect()
        })
        .collect();
    let baselines = regions.iter().map(|region| region[0]).collect();
    (baselines, regions)
}

#[test]
fn the_search_is_exact_on_arbitrary_measurements() {
    let (mut searches, mut admitted, mut infeasible) = (0u64, 0u64, 0u64);
    for seed in 0..4000 {
        let (baselines, regions) = arbitrary_regions(seed);
        let baseline = baselines
            .iter()
            .fold(Q::default(), |acc, q| combine_sequential(&acc, q));
        for axis in AXES {
            // Brute force over every combination.
            let mut totals = vec![Q::default()];
            for region in &regions {
                totals = totals
                    .iter()
                    .flat_map(|partial| region.iter().map(|q| combine_sequential(partial, q)))
                    .collect();
            }
            let expected = totals
                .iter()
                .filter(|total| admits(total, &baseline, axis))
                .map(|total| objective(total, axis))
                .min();
            for config in [EXACT, EXACT_UNPRUNED] {
                let found = select_by_frontier(&baselines, &regions, axis, config);
                assert_eq!(
                    found
                        .choice
                        .as_ref()
                        .map(|_| objective(&found.quality, axis)),
                    expected,
                    "seed {seed} {axis:?} {config:?}"
                );
                infeasible += found.stats.infeasible as u64;
            }
            searches += 1;
            admitted += u64::from(expected.is_some());
        }
    }
    eprintln!(
        "arbitrary measurements: {searches} searches, {admitted} with an admitted combination, all equal to brute force with and without the infeasibility bounds ({infeasible} partial combinations dropped by them)"
    );
    assert!(admitted > 500 && infeasible > 1000);
}

#[test]
fn a_small_gain_per_region_survives_the_objective_bound() {
    // Replacing an `if` by a `?:` lowers the estimate by less than the
    // estimate's constant term, which each join subtracts once.
    let with_if = Q {
        conditionals: 1,
        statements: 5,
        ..Q::default()
    };
    let with_select = Q {
        select_terms: 1,
        statements: 5,
        ..Q::default()
    };
    let regions = vec![vec![with_if, with_select]; 8];
    let found = select_by_frontier(
        &[with_if; 8],
        &regions,
        SelectionAxis::NodeEstimate,
        FrontierConfig::default(),
    );
    assert_eq!(found.choice, Some(vec![1; 8]));
}

#[test]
fn equal_measurements_take_one_slot_and_hopeless_ones_none() {
    let jumps = |gotos| Q {
        gotos,
        statements: 10,
        ..Q::default()
    };
    // Three ways to the same measurement in each of three regions.
    let same = vec![vec![jumps(0); 3]; 3];
    let found = select_by_frontier(
        &[jumps(1); 3],
        &same,
        SelectionAxis::Jumps,
        FrontierConfig::default(),
    );
    assert_eq!(found.choice, Some(vec![0, 0, 0]));
    assert_eq!(found.stats.largest_frontier, 1);
    assert_eq!(found.stats.dominated, 2 + 2 + 2);

    // Nothing removes a jump, so nothing can be admitted and the search
    // stops at the first region.
    let stuck = vec![vec![jumps(1), jumps(2)]; 3];
    let found = select_by_frontier(
        &[jumps(1); 3],
        &stuck,
        SelectionAxis::Jumps,
        FrontierConfig::default(),
    );
    assert_eq!(found.choice, None);
    assert_eq!(found.stats.combinations_formed, 2);
    assert_eq!(found.stats.infeasible, 2);
    assert_eq!(found.stats.largest_frontier, 0);

    // The same on the node estimate, where only the objective bound can
    // tell: no candidate lowers the estimate.
    let ifs = |conditionals| Q {
        conditionals,
        statements: 10,
        ..Q::default()
    };
    let found = select_by_frontier(
        &[ifs(1); 3],
        &vec![vec![ifs(1), ifs(2)]; 3],
        SelectionAxis::NodeEstimate,
        FrontierConfig::default(),
    );
    assert_eq!(found.choice, None);
    assert_eq!(found.stats.combinations_formed, 2);
    assert_eq!(found.stats.infeasible, 2);
}
