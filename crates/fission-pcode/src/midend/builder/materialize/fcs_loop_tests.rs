//! FCS loops on the production builder. What a round carries into the next one
//! is copied at the end of the block that ends the round, and what leaves the
//! loop at the end of the block that leaves it: on the wrong edge, or in the
//! wrong order, the emitted body returns something else than the p-code.

use super::fcs_host_tests::{PARAM_REG, assert_body_matches_pcode, prepared_any, register};
use super::split_join_tests::{Block, function, goto, rax};
use super::*;
use crate::midend::builder::materialize::test_support::{constant, op, test_options, varnode};
use crate::midend::builder::state::WholeGraph;
use fission_midend_structuring::fcs::host::{
    CaptureOrder, HostConfig, HostDecline, HostOutcome, structure_by_fcs_detailed,
};

fn rdx() -> Varnode {
    register(0x10)
}

fn count() -> Varnode {
    register(0x30)
}

fn number(value: i64) -> Varnode {
    Varnode::constant(value, 8)
}

fn set(to: Varnode, from: Varnode) -> Vec<PcodeOp> {
    vec![op(0, PcodeOpcode::Copy, Some(to), vec![from])]
}

fn add(to: Varnode, more: Varnode) -> Vec<PcodeOp> {
    let terms = vec![to.clone(), more];
    vec![op(0, PcodeOpcode::IntAdd, Some(to), terms)]
}

/// `if (left == right) goto target`.
fn jump_on(left: Varnode, right: i64, target: i64) -> Vec<PcodeOp> {
    let flag = varnode(0x900);
    let sides = vec![left, number(right)];
    vec![
        op(0, PcodeOpcode::IntEqual, Some(flag.clone()), sides),
        op(0, PcodeOpcode::CBranch, None, vec![constant(target), flag]),
    ]
}

/// `rax = 1; rdx = 2; count = param & 7`.
fn start() -> Vec<PcodeOp> {
    let low = vec![register(PARAM_REG), number(7)];
    [
        set(rax(), number(1)),
        set(rdx(), number(2)),
        vec![op(0, PcodeOpcode::IntAnd, Some(count()), low)],
    ]
    .concat()
}

/// `rax` and `rdx` for one another.
fn exchange() -> Vec<PcodeOp> {
    let kept = varnode(0x980);
    [
        set(kept.clone(), rax()),
        set(rax(), rdx()),
        set(rdx(), kept),
    ]
    .concat()
}

/// `return rax + rdx + rdx`, which tells the two apart.
fn end() -> Vec<PcodeOp> {
    [
        add(rax(), rdx()),
        add(rax(), rdx()),
        vec![op(0, PcodeOpcode::Return, None, vec![rax()])],
    ]
    .concat()
}

/// `while (count != 0) { exchange; count -= 1; }`
fn tested_first() -> Vec<Block> {
    vec![
        (0x1000, vec![1], vec![start()]),
        (0x2000, vec![2, 3], vec![jump_on(count(), 0, 0x4000)]),
        (
            0x3000,
            vec![1],
            vec![exchange(), add(count(), number(-1)), goto(0x2000)],
        ),
        (0x4000, vec![], vec![end()]),
    ]
}

/// `do { exchange; count -= 1; } while (count != 0)`, one block; a count of 0
/// starts at 8.
fn tested_last() -> Vec<Block> {
    vec![
        (
            0x1000,
            vec![1, 2],
            vec![start(), jump_on(count(), 0, 0x3000)],
        ),
        (0x2000, vec![3], vec![goto(0x4000)]),
        (0x3000, vec![3], vec![set(count(), number(8))]),
        (
            0x4000,
            vec![4, 5],
            vec![
                exchange(),
                add(count(), number(-1)),
                jump_on(count(), 0, 0x6000),
            ],
        ),
        (0x5000, vec![3], vec![goto(0x4000)]),
        (0x6000, vec![], vec![end()]),
    ]
}

/// The loop is also left in the middle of a round, after the exchange, with
/// another value for `rdx` on that way out.
fn left_in_the_middle() -> Vec<Block> {
    vec![
        (0x1000, vec![1], vec![start()]),
        (0x2000, vec![2, 5], vec![jump_on(count(), 0, 0x6000)]),
        (
            0x3000,
            vec![3, 4],
            vec![exchange(), jump_on(count(), 3, 0x5000)],
        ),
        (
            0x4000,
            vec![1],
            vec![add(count(), number(-1)), goto(0x2000)],
        ),
        (0x5000, vec![5], vec![set(rdx(), number(100)), goto(0x6000)]),
        (0x6000, vec![], vec![end()]),
    ]
}

/// The body of one round counts to four by itself and exchanges once more.
fn one_in_another() -> Vec<Block> {
    let inner = varnode(0xa00);
    let inner = Varnode {
        space_id: rax().space_id,
        offset: 0x38,
        ..inner
    };
    vec![
        (0x1000, vec![1], vec![start()]),
        (0x2000, vec![2, 6], vec![jump_on(count(), 0, 0x7000)]),
        (0x3000, vec![3], vec![set(inner.clone(), number(4))]),
        (0x4000, vec![4, 5], vec![jump_on(inner.clone(), 0, 0x6000)]),
        (
            0x5000,
            vec![3],
            vec![
                exchange(),
                add(rdx(), number(3)),
                add(inner, number(-1)),
                goto(0x4000),
            ],
        ),
        (
            0x6000,
            vec![1],
            vec![exchange(), add(count(), number(-1)), goto(0x2000)],
        ),
        (0x7000, vec![], vec![end()]),
    ]
}

/// A cycle entered at two blocks: at its exchange, or behind it when the count
/// starts at 3.
fn entered_twice() -> Vec<Block> {
    vec![
        (
            0x1000,
            vec![1, 2],
            vec![
                start(),
                add(count(), number(1)),
                jump_on(count(), 3, 0x3000),
            ],
        ),
        (0x2000, vec![2], vec![exchange()]),
        (
            0x3000,
            vec![3, 4],
            vec![
                add(rdx(), number(3)),
                add(count(), number(-1)),
                jump_on(count(), 0, 0x5000),
            ],
        ),
        (0x4000, vec![1], vec![goto(0x2000)]),
        (0x5000, vec![], vec![end()]),
    ]
}

fn emitted(pcode: &PcodeFunction, order: CaptureOrder) -> Vec<PreHirStmt> {
    let options = test_options();
    let mut builder = prepared_any(pcode, &options);
    let config = HostConfig {
        order,
        ..HostConfig::default()
    };
    match structure_by_fcs_detailed(&mut builder, &config).unwrap() {
        HostOutcome::Emitted { body, .. } => body,
        other => panic!("expected an emitted body, got {other:?}"),
    }
}

/// How many loops there are, and whether anything is a `goto`.
fn count_in(list: &[PreHirStmt], loops: &mut usize, gotos: &mut usize) {
    for stmt in list {
        match stmt {
            PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
                *loops += 1;
                count_in(body, loops, gotos);
            }
            PreHirStmt::If {
                then_body,
                else_body,
                ..
            } => {
                count_in(then_body, loops, gotos);
                count_in(else_body, loops, gotos);
            }
            PreHirStmt::Goto(_) => *gotos += 1,
            _ => {}
        }
    }
}

/// The text of a body with its variables numbered as they appear: temporaries
/// are numbered in the order of capture.
fn unnamed(body: &[PreHirStmt]) -> String {
    let text = format!("{body:?}");
    let mut seen: Vec<&str> = Vec::new();
    let mut out = String::new();
    for (i, part) in text.split("Var(\"").enumerate() {
        let Some((name, rest)) = part.split_once('"').filter(|_| i > 0) else {
            out.push_str(part);
            continue;
        };
        let at = seen.iter().position(|x| *x == name).unwrap_or(seen.len());
        if at == seen.len() {
            seen.push(name);
        }
        out.push_str(&format!("Var({at}){rest}"));
    }
    out
}

/// Proposal section 4: what a loop carries lands on the right edges, in both
/// orders of capture.
#[test]
fn a_loop_that_exchanges_two_values_returns_what_the_pcode_does() {
    let fixtures = [
        ("tested first", tested_first(), 1),
        ("tested last", tested_last(), 1),
        ("left in the middle", left_in_the_middle(), 1),
        ("one in another", one_in_another(), 2),
    ];
    for (name, blocks, want) in fixtures {
        let pcode = function(blocks);
        let orders = [
            CaptureOrder::Topological,
            CaptureOrder::TopologicalLargestFirst,
        ];
        let bodies = orders.map(|order| emitted(&pcode, order));
        for body in &bodies {
            assert_body_matches_pcode(&pcode, body);
            let (mut loops, mut gotos) = (0, 0);
            count_in(body, &mut loops, &mut gotos);
            assert_eq!((loops, gotos), (want, 0), "{name}: {body:#?}");
        }
        let [first, second] = bodies.map(|body| unnamed(&body));
        assert_eq!(first, second, "{name}: the orders disagree");
    }
}

/// The copies are what the test above rests on: without those a round ends
/// with, the body returns something else.
#[test]
fn the_values_a_round_ends_with_matter() {
    fn drop_last_assignment(list: &mut Vec<PreHirStmt>) -> bool {
        list.iter_mut().any(|stmt| match stmt {
            PreHirStmt::While { body, .. } => {
                let body = std::rc::Rc::make_mut(body);
                let is_assignment = |s: &PreHirStmt| matches!(s, PreHirStmt::Assign { .. });
                let last = body.iter().rposition(is_assignment);
                last.map(|at| body.remove(at)).is_some()
            }
            _ => false,
        })
    }
    let pcode = function(tested_first());
    let mut body = emitted(&pcode, CaptureOrder::Topological);
    assert!(drop_last_assignment(&mut body));
    let run = std::panic::AssertUnwindSafe(|| assert_body_matches_pcode(&pcode, &body));
    assert!(std::panic::catch_unwind(run).is_err(), "{body:#?}");
}

/// Such a cycle is planned as it is, with one jump and no copied block, by a
/// host that lowered it on every edge it has.
#[test]
fn a_cycle_entered_twice_is_structured_without_splitting_blocks() {
    let pcode = function(entered_twice());
    let options = test_options();
    let mut builder =
        PreviewBuilder::new_with_binary(&pcode, &options, None, None, WholeGraph::Wanted);
    let body = builder.build_hir("f", 0x1000).expect("a body").body;
    assert_eq!(builder.whole_graph, WholeGraph::Structured);
    assert!(builder.virtual_block_map.is_empty());
    assert_body_matches_pcode(&pcode, &body);
    let (mut loops, mut gotos) = (0, 0);
    count_in(&body, &mut loops, &mut gotos);
    assert!(gotos >= 1, "{body:#?}");
    let exchanges = format!("{body:?}").matches("Const(3,").count();
    assert_eq!(exchanges, 2, "a test and an addition: {body:#?}");
}

/// The usual host leaves an edge of such a cycle out and computes values
/// without it. FCS must not write a body from those.
#[test]
fn a_host_that_left_an_edge_out_is_declined() {
    let pcode = function(entered_twice());
    let options = test_options();
    let mut builder = prepared_any(&pcode, &options);
    assert!(!builder.irreducible_edges.is_empty());
    let outcome = structure_by_fcs_detailed(&mut builder, &HostConfig::default()).unwrap();
    assert!(
        matches!(
            outcome,
            HostOutcome::Declined(HostDecline::SuccessorMismatch)
        ),
        "{outcome:?}"
    );
}
