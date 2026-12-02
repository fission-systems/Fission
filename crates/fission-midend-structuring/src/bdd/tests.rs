//! Checks for the BDD prototype.
//!
//! Three oracles, none of which is the code under test:
//!
//! * the existing truth tables of [`crate::boolean`], exact up to twelve
//!   atoms, for every query both sides can answer;
//! * brute-force evaluation of the formula itself over every assignment, for
//!   formulas with more atoms than the truth tables accept;
//! * for reaching conditions, walking the graph under a concrete assignment
//!   of the guards: a node's condition must be true exactly when the walk
//!   visits it. The existing expression-tree computation is a second check
//!   wherever it succeeds.

use super::*;
use crate::boolean;
use crate::reaching_conditions::compute_reaching_conditions;
use fission_midend_core::ir::NirType;
use fission_midend_prehir::util::negate_expr;

const LIMIT: usize = 1 << 20;

fn var(index: u64) -> PreHirExpr {
    PreHirExpr::Var(format!("a{index}"))
}

fn and(a: PreHirExpr, b: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalAnd,
        lhs: Box::new(a),
        rhs: Box::new(b),
        ty: NirType::Bool,
    }
}

fn or(a: PreHirExpr, b: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Binary {
        op: PreHirBinaryOp::LogicalOr,
        lhs: Box::new(a),
        rhs: Box::new(b),
        ty: NirType::Bool,
    }
}

fn not(a: PreHirExpr) -> PreHirExpr {
    PreHirExpr::Unary {
        op: PreHirUnaryOp::Not,
        expr: Box::new(a),
        ty: NirType::Bool,
    }
}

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

fn formula(rng: &mut Rng, depth: u32, atoms: u64) -> PreHirExpr {
    match rng.below(if depth == 0 { 2 } else { 6 }) {
        0 => var(rng.below(atoms)),
        1 if rng.below(9) == 0 => PreHirExpr::Const(rng.below(2) as i64, NirType::Bool),
        1 => var(rng.below(atoms)),
        2 => not(formula(rng, depth - 1, atoms)),
        3 | 4 => and(
            formula(rng, depth - 1, atoms),
            formula(rng, depth - 1, atoms),
        ),
        _ => or(
            formula(rng, depth - 1, atoms),
            formula(rng, depth - 1, atoms),
        ),
    }
}

/// A second formula related to `a` often enough that every query has both
/// answers represented.
fn related(rng: &mut Rng, a: &PreHirExpr, depth: u32, atoms: u64) -> PreHirExpr {
    match rng.below(7) {
        0 => negate_expr(a.clone()),
        1 => not(a.clone()),
        2 => or(a.clone(), formula(rng, depth, atoms)),
        3 => and(a.clone(), formula(rng, depth, atoms)),
        4 => and(formula(rng, depth, atoms), a.clone()),
        5 => a.clone(),
        _ => formula(rng, depth, atoms),
    }
}

/// The formula's value when atom `aN` is bit `N` of `row`.
fn eval(e: &PreHirExpr, row: u64) -> bool {
    match e {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalAnd,
            lhs,
            rhs,
            ..
        } => eval(lhs, row) && eval(rhs, row),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::LogicalOr,
            lhs,
            rhs,
            ..
        } => eval(lhs, row) || eval(rhs, row),
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr,
            ..
        } => !eval(expr, row),
        PreHirExpr::Const(value, _) => *value != 0,
        PreHirExpr::Var(name) => {
            let index: u64 = name[1..].parse().expect("test atoms are a<N>");
            row >> index & 1 == 1
        }
        other => panic!("unexpected atom {other:?}"),
    }
}

/// The value of a BDD when atom `aN` is bit `N` of `row`.
fn eval_bdd(guards: &GuardBdds, f: BddRef, row: u64) -> bool {
    guards.bdd().eval(f, |variable| {
        let PreHirExpr::Var(name) = &guards.atoms()[variable as usize] else {
            panic!("test atoms are variables");
        };
        let index: u64 = name[1..].parse().unwrap();
        row >> index & 1 == 1
    })
}

// ------------------------------------------------------------- queries

#[test]
fn queries_agree_with_the_truth_tables_up_to_twelve_atoms() {
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    // How often each query answered "yes", to show both answers were tested.
    let mut yes = [0u32; 6];
    let cases = 6000;
    for case in 0..cases {
        let atoms = 1 + (case % boolean::MAX_ATOMS as u64);
        let depth = 2 + (case % 5) as u32;
        let a = formula(&mut rng, depth, atoms);
        let b = related(&mut rng, &a, depth, atoms);
        let care = related(&mut rng, &b, depth, atoms);
        let mut guards = GuardBdds::new(LIMIT);
        let answers = [
            (guards.is_tautology(&a), boolean::is_tautology(&a)),
            (guards.is_contradiction(&a), boolean::is_contradiction(&a)),
            (
                guards.are_equivalent(&a, &b),
                boolean::are_equivalent(&a, &b),
            ),
            (
                guards.are_complementary(&a, &b),
                boolean::are_complementary(&a, &b),
            ),
            (guards.implies(&a, &b), boolean::implies(&a, &b)),
            (
                guards.agree_where(&a, &b, &care),
                boolean::agree_where(&a, &b, &care),
            ),
        ];
        for (query, (mine, existing)) in answers.into_iter().enumerate() {
            assert_eq!(
                mine,
                Ok(existing),
                "query {query} on\n a = {a:?}\n b = {b:?}\n care = {care:?}"
            );
            yes[query] += u32::from(existing);
        }
    }
    eprintln!(
        "vs truth tables over {cases} cases, answers that were `true`: tautology {}, contradiction {}, equivalent {}, complementary {}, implies {}, agree_where {}",
        yes[0], yes[1], yes[2], yes[3], yes[4], yes[5]
    );
    assert!(
        yes.iter().all(|&count| count > 100),
        "every query needs both answers: {yes:?}"
    );
}

#[test]
fn diagrams_and_queries_match_brute_force_beyond_twelve_atoms() {
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let (mut decided, mut past_ceiling) = (0u32, 0u32);
    for case in 0..60u64 {
        let atoms = 13 + case % 4; // 13..=16: past the truth-table ceiling
        // Mention every atom, so the formula really is past the ceiling.
        let mut a = formula(&mut rng, 7, atoms);
        for index in 0..atoms {
            let literal = if rng.below(2) == 0 {
                var(index)
            } else {
                not(var(index))
            };
            a = if rng.below(2) == 0 {
                or(a, literal)
            } else {
                and(a, literal)
            };
            if rng.below(3) == 0 {
                a = or(a, formula(&mut rng, 3, atoms));
            }
        }
        let b = related(&mut rng, &a, 6, atoms);
        let care = related(&mut rng, &b, 6, atoms);
        let mut guards = GuardBdds::new(LIMIT);
        let (fa, fb) = (guards.build(&a).unwrap(), guards.build(&b).unwrap());

        let rows = 1u64 << atoms;
        let (mut all_a, mut none_a, mut same, mut opposite, mut a_implies_b, mut agree) =
            (true, true, true, true, true, true);
        for row in 0..rows {
            let (va, vb, vc) = (eval(&a, row), eval(&b, row), eval(&care, row));
            assert_eq!(eval_bdd(&guards, fa, row), va, "row {row} of {a:?}");
            assert_eq!(eval_bdd(&guards, fb, row), vb, "row {row} of {b:?}");
            all_a &= va;
            none_a &= !va;
            same &= va == vb;
            opposite &= va != vb;
            a_implies_b &= !va || vb;
            agree &= !vc || va == vb;
        }
        assert_eq!(guards.is_tautology(&a), Ok(all_a));
        assert_eq!(guards.is_contradiction(&a), Ok(none_a));
        assert_eq!(guards.are_equivalent(&a, &b), Ok(same));
        assert_eq!(guards.are_complementary(&a, &b), Ok(opposite));
        assert_eq!(guards.implies(&a, &b), Ok(a_implies_b));
        assert_eq!(guards.agree_where(&a, &b, &care), Ok(agree));
        // Where the two formulas together have more than twelve atoms the
        // existing queries decline, which reads as `false` whatever is true.
        if boolean::tabulate(&and(a.clone(), b.clone())).is_none() {
            past_ceiling += 1;
            assert!(!boolean::are_equivalent(&a, &b) && !boolean::implies(&a, &b));
            decided += u32::from(same || opposite || a_implies_b);
        }
    }
    eprintln!(
        "beyond twelve atoms: 60 cases checked row by row; {past_ceiling} are past the truth-table ceiling, and in {decided} of those an answer is `true` that the truth tables report as `false`"
    );
    assert!(past_ceiling > 20 && decided > 5);
}

#[test]
fn equal_functions_are_one_node_however_they_are_written() {
    let mut guards = GuardBdds::new(LIMIT);
    let (a, b, c) = (var(0), var(1), var(2));
    let same = |guards: &mut GuardBdds, x: &PreHirExpr, y: &PreHirExpr| {
        assert_eq!(
            guards.build(x).unwrap(),
            guards.build(y).unwrap(),
            "{x:?} vs {y:?}"
        );
    };
    // The join of a diamond, bare and behind a guard.
    assert!(
        guards
            .build(&or(c.clone(), not(c.clone())))
            .unwrap()
            .is_true()
    );
    same(
        &mut guards,
        &or(and(a.clone(), c.clone()), and(a.clone(), not(c.clone()))),
        &a,
    );
    // De Morgan, commutation, absorption, distribution.
    same(
        &mut guards,
        &not(and(a.clone(), b.clone())),
        &or(not(a.clone()), not(b.clone())),
    );
    same(
        &mut guards,
        &and(a.clone(), b.clone()),
        &and(b.clone(), a.clone()),
    );
    same(&mut guards, &or(a.clone(), and(a.clone(), b.clone())), &a);
    same(
        &mut guards,
        &and(a.clone(), or(b.clone(), c.clone())),
        &or(and(a.clone(), b.clone()), and(a.clone(), c.clone())),
    );
    assert!(
        guards
            .build(&and(a.clone(), not(a.clone())))
            .unwrap()
            .is_false()
    );
    assert_ne!(guards.build(&a).unwrap(), guards.build(&b).unwrap());
    // Constants follow the "non-zero is true" rule of the truth tables.
    assert!(
        guards
            .build(&PreHirExpr::Const(10, NirType::Bool))
            .unwrap()
            .is_true()
    );
    assert!(
        guards
            .build(&PreHirExpr::Const(0, NirType::Bool))
            .unwrap()
            .is_false()
    );
}

#[test]
fn the_node_limit_fails_closed() {
    // Eight distinct atoms cannot fit in six nodes.
    let mut wide = var(0);
    for index in 1..8 {
        wide = and(wide, var(index));
    }
    let mut guards = GuardBdds::new(6);
    assert_eq!(guards.build(&wide), Err(BddError::NodeLimit));
    assert_eq!(guards.is_tautology(&wide), Err(BddError::NodeLimit));
    assert!(guards.bdd().len() <= 6);
    // The same formula with room to spare.
    assert_eq!(GuardBdds::new(LIMIT).is_tautology(&wide), Ok(false));
}

// --------------------------------------------------- reaching conditions

/// A decision graph: node `i` has no successor, one unconditional successor,
/// or two successors chosen by its own guard `a<i>` (true first).
#[derive(Clone)]
struct Graph {
    successors: Vec<Vec<NodeId>>,
}

impl Graph {
    fn edge(&self, from: NodeId, to: NodeId) -> Option<PreHirExpr> {
        match self.successors[from][..] {
            [taken, _] if taken == to => Some(var(from as u64)),
            [_, fall] if fall == to => Some(negate_expr(var(from as u64))),
            _ => None,
        }
    }

    /// The nodes control visits from node 0 when guard `a<i>` is `guard(i)`.
    fn walk(&self, guard: impl Fn(usize) -> bool) -> Vec<bool> {
        let mut visited = vec![false; self.successors.len()];
        let mut node = 0;
        loop {
            visited[node] = true;
            node = match self.successors[node][..] {
                [] => return visited,
                [only] => only,
                [taken, fall] => {
                    if guard(node) {
                        taken
                    } else {
                        fall
                    }
                }
                _ => unreachable!(),
            };
        }
    }

    fn random(rng: &mut Rng) -> Self {
        let nodes = 3 + rng.below(8) as usize;
        let successors = (0..nodes)
            .map(|node| {
                let later = (nodes - node - 1) as u64;
                match (later, rng.below(5)) {
                    (0, _) | (_, 0) => vec![],
                    (1, _) | (_, 1) => vec![node + 1 + rng.below(later) as usize],
                    _ => {
                        let taken = node + 1 + rng.below(later) as usize;
                        let mut fall = node + 1 + rng.below(later) as usize;
                        if fall == taken {
                            fall = if taken + 1 < nodes {
                                taken + 1
                            } else {
                                taken - 1
                            };
                        }
                        if fall <= node {
                            vec![taken]
                        } else {
                            vec![taken, fall]
                        }
                    }
                }
            })
            .collect();
        Self { successors }
    }
}

/// The value of a reaching BDD when guard `a<i>` is `guard(i)`.
fn reaching_value(guards: &GuardBdds, f: BddRef, guard: impl Fn(usize) -> bool) -> bool {
    guards.bdd().eval(f, |variable| {
        let PreHirExpr::Var(name) = &guards.atoms()[variable as usize] else {
            panic!("test guards are variables");
        };
        guard(name[1..].parse().unwrap())
    })
}

#[test]
fn reaching_conditions_are_true_exactly_when_the_walk_visits_the_node() {
    let mut rng = Rng(0xA076_1D64_78BD_642F);
    let (mut graphs, mut nodes, mut agreed_with_existing) = (0u32, 0u32, 0u32);
    for _ in 0..2000 {
        let graph = Graph::random(&mut rng);
        let n = graph.successors.len();
        let mut guards = GuardBdds::new(LIMIT);
        let reaching =
            compute_reaching_bdds(&graph.successors, 0, |p, s| graph.edge(p, s), &mut guards)
                .unwrap();

        // Oracle 1: every assignment of the guards, walked concretely.
        for row in 0..1u64 << n {
            let visited = graph.walk(|node| row >> node & 1 == 1);
            for node in 0..n {
                let claimed = reaching
                    .get(&node)
                    .is_some_and(|&f| reaching_value(&guards, f, |g| row >> g & 1 == 1));
                assert_eq!(
                    claimed, visited[node],
                    "node {node}, guards {row:#b}, graph {:?}",
                    graph.successors
                );
            }
        }

        // Oracle 2: the existing expression-tree computation, as functions.
        let existing =
            compute_reaching_conditions(&graph.successors, 0, |p, s| graph.edge(p, s)).unwrap();
        assert_eq!(
            existing.keys().collect::<std::collections::BTreeSet<_>>(),
            reaching.keys().collect::<std::collections::BTreeSet<_>>(),
            "same nodes reached in {:?}",
            graph.successors
        );
        for (node, expr) in &existing {
            assert_eq!(
                guards.build(expr).unwrap(),
                reaching[node],
                "node {node} of {:?}",
                graph.successors
            );
            agreed_with_existing += 1;
        }
        graphs += 1;
        nodes += n as u32;
    }
    eprintln!(
        "reaching: {graphs} random graphs, {nodes} nodes, every guard assignment walked; {agreed_with_existing} conditions identical to the existing computation"
    );
}

#[test]
fn a_cycle_or_a_bad_head_is_rejected_like_the_existing_computation() {
    let cyclic = vec![vec![1], vec![0]];
    let mut guards = GuardBdds::new(LIMIT);
    assert_eq!(
        compute_reaching_bdds(&cyclic, 0, |_, _| None, &mut guards),
        Err(ReachingBddError::Reaching(ReachingError::Cyclic))
    );
    assert_eq!(
        compute_reaching_bdds(&[vec![]], 3, |_, _| None, &mut guards),
        Err(ReachingBddError::Reaching(ReachingError::UnknownHead(3)))
    );
}

/// Two rails, `k` stages. Node `2i+1` is "an even number of guards were true
/// so far", node `2i+2` "an odd number"; each has its own guard and crosses
/// to the other rail when it is true. Every join merges two different
/// conditions over different guards, so nothing folds syntactically.
fn rails(stages: usize) -> Graph {
    let mut successors = vec![vec![1, 2]];
    for stage in 0..stages {
        let (even, odd) = (2 * stage + 1, 2 * stage + 2);
        if stage + 1 == stages {
            successors.push(vec![]);
            successors.push(vec![]);
        } else {
            successors.push(vec![odd + 2, even + 2]);
            successors.push(vec![even + 2, odd + 2]);
        }
    }
    Graph { successors }
}

#[test]
fn conditions_that_double_as_trees_stay_linear_as_diagrams() {
    let mut first_failure = None;
    let mut report = Vec::new();
    for stages in [4usize, 8, 10, 12, 16, 24, 32, 48] {
        let graph = rails(stages);
        let existing = compute_reaching_conditions(&graph.successors, 0, |p, s| graph.edge(p, s));
        if existing.is_err() && first_failure.is_none() {
            first_failure = Some(stages);
        }

        let mut guards = GuardBdds::new(LIMIT);
        let reaching =
            compute_reaching_bdds(&graph.successors, 0, |p, s| graph.edge(p, s), &mut guards)
                .unwrap();
        let last = graph.successors.len() - 1;
        let size = guards.bdd().size_of(reaching[&last]);
        report.push(format!(
            "{stages} stages: tree {}, diagram of the last node {size} nodes, store {}",
            match &existing {
                Ok(conditions) => format!("ok ({} conditions)", conditions.len()),
                Err(ReachingError::ConditionTooLarge { terms, .. }) =>
                    format!("too large ({terms} terms)"),
                Err(other) => format!("{other:?}"),
            },
            guards.bdd().len()
        ));
        // Linear in the number of stages: two guards per stage, a few nodes each.
        assert!(size <= 4 * stages + 4, "{stages} stages gave {size} nodes");

        // Checked against the walk on sampled assignments (too many guards to
        // enumerate), and against the existing computation while it lasts.
        let mut rng = Rng(0x2545_F491_4F6C_DD1D ^ stages as u64);
        for _ in 0..400 {
            let bits: Vec<bool> = (0..graph.successors.len())
                .map(|_| rng.below(2) == 1)
                .collect();
            let visited = graph.walk(|node| bits[node]);
            for (node, &was_visited) in visited.iter().enumerate() {
                assert_eq!(
                    reaching_value(&guards, reaching[&node], |g| bits[g]),
                    was_visited
                );
            }
        }
        if let Ok(conditions) = &existing {
            for (node, expr) in conditions {
                assert_eq!(guards.build(expr).unwrap(), reaching[node]);
            }
        }
    }
    for line in &report {
        eprintln!("rails, {line}");
    }
    let first_failure = first_failure.expect("the tree form must give up somewhere in this range");
    eprintln!("rails: the expression-tree computation first declines at {first_failure} stages");
    assert!(first_failure <= 16);
}

#[test]
fn fourteen_early_returns_are_past_the_truth_table_ceiling_but_not_this_one() {
    // if (c0) return; if (c1) return; ... if (c13) return; tail
    // Node 2i tests c_i: true goes to the return 2i+1, false to the next test.
    let checks = 14usize;
    let mut successors = Vec::new();
    for check in 0..checks {
        successors.push(vec![2 * check + 1, 2 * check + 2]);
        successors.push(vec![]);
    }
    successors.push(vec![]);
    let graph = Graph { successors };
    let tail = 2 * checks;

    let existing =
        compute_reaching_conditions(&graph.successors, 0, |p, s| graph.edge(p, s)).unwrap();
    let first_passed = negate_expr(var(0));
    // The tail runs only if the first check passed. True, and the truth
    // tables cannot say so: fourteen atoms.
    assert!(!boolean::implies(&existing[&tail], &first_passed));

    let mut guards = GuardBdds::new(LIMIT);
    let reaching =
        compute_reaching_bdds(&graph.successors, 0, |p, s| graph.edge(p, s), &mut guards).unwrap();
    assert_eq!(guards.implies(&existing[&tail], &first_passed), Ok(true));
    assert_eq!(guards.build(&existing[&tail]).unwrap(), reaching[&tail]);
    assert_eq!(
        guards.bdd().size_of(reaching[&tail]),
        checks,
        "one node per check"
    );
    // And it is not vacuous: the tail does not run when the last check fails.
    assert_eq!(
        guards.implies(&existing[&tail], &var(2 * (checks as u64 - 1))),
        Ok(false)
    );
}

#[test]
fn reaching_conditions_respect_the_node_limit() {
    let graph = rails(24);
    let mut guards = GuardBdds::new(64);
    assert_eq!(
        compute_reaching_bdds(&graph.successors, 0, |p, s| graph.edge(p, s), &mut guards),
        Err(ReachingBddError::NodeLimit)
    );
}
