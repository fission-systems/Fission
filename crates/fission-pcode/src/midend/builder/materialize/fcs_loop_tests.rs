//! FCS loops on the production builder. What a round carries into the next one
//! is copied at the end of the block that ends the round, and what leaves the
//! loop at the end of the block that leaves it: on the wrong edge, or in the
//! wrong order, the emitted body returns something else than the p-code.

use super::fcs_host_tests::{PARAM_REG, assert_body_matches_pcode, prepared_any, register};
use super::split_join_tests::{Block, function, goto, rax};
use super::*;
use crate::midend::builder::materialize::test_support::{constant, op, test_options, varnode};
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

/// `if (left <test> right) goto target`.
fn jump_if(test: PcodeOpcode, left: Varnode, right: Varnode, target: i64) -> Vec<PcodeOp> {
    let flag = varnode(0x900);
    vec![
        op(0, test, Some(flag.clone()), vec![left, right]),
        op(0, PcodeOpcode::CBranch, None, vec![constant(target), flag]),
    ]
}

/// `if (left == right) goto target`.
fn jump_on(left: Varnode, right: i64, target: i64) -> Vec<PcodeOp> {
    jump_if(PcodeOpcode::IntEqual, left, number(right), target)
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

/// `do { exchange; count -= 1; } while (count != 0)`: the block that does the
/// round tests at its end and jumps back to itself. A count of 0 starts at 8.
fn tested_last() -> Vec<Block> {
    let again = jump_if(PcodeOpcode::IntNotEqual, count(), number(0), 0x4000);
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
            vec![3, 4],
            vec![exchange(), add(count(), number(-1)), again],
        ),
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

/// Each round chooses by `count & 3`: one case exchanges, one leaves the loop
/// with another value for `rdx`, and the rest add.
fn chooses_in_a_round() -> Vec<Block> {
    let low_half = |of: Varnode| Varnode { size: 4, ..of };
    let (kind, low) = (low_half(register(0x38)), low_half(count()));
    let three = Varnode::constant(3, 4);
    let pick = vec![op(
        0,
        PcodeOpcode::IntAnd,
        Some(kind.clone()),
        vec![low, three],
    )];
    let is = |value, target| {
        let value = Varnode::constant(value, 4);
        jump_if(PcodeOpcode::IntEqual, kind.clone(), value, target)
    };
    vec![
        (0x1000, vec![1], vec![start()]),
        (0x2000, vec![2, 8], vec![jump_on(count(), 0, 0x9000)]),
        (0x3000, vec![3, 5], vec![pick, is(1, 0x6000)]),
        (0x4000, vec![4, 6], vec![is(2, 0x7000)]),
        (0x5000, vec![7], vec![add(rax(), rdx()), goto(0x8000)]),
        (0x6000, vec![7], vec![exchange(), goto(0x8000)]),
        (0x7000, vec![8], vec![set(rdx(), number(100)), goto(0x9000)]),
        (
            0x8000,
            vec![1],
            vec![add(count(), number(-1)), goto(0x2000)],
        ),
        (0x9000, vec![], vec![end()]),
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

/// The form of a loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    /// `while (1)`.
    Forever,
    While,
    DoWhile,
}

/// What a body is made of.
#[derive(Debug, Default)]
struct Shape {
    /// The form of every loop, an outer one before what it holds.
    loops: Vec<Form>,
    /// How many `switch`es stand in a loop.
    switches_in_loops: usize,
    gotos: usize,
}

impl Shape {
    fn of(list: &[PreHirStmt]) -> Shape {
        let mut shape = Shape::default();
        shape.add(list, false);
        shape
    }

    fn add(&mut self, list: &[PreHirStmt], in_loop: bool) {
        for stmt in list {
            match stmt {
                PreHirStmt::While { cond, body, .. } => {
                    let tested = !matches!(cond, PreHirExpr::Const(..));
                    self.loops
                        .push(if tested { Form::While } else { Form::Forever });
                    self.add(body, true);
                }
                PreHirStmt::DoWhile { body, .. } => {
                    self.loops.push(Form::DoWhile);
                    self.add(body, true);
                }
                PreHirStmt::If {
                    then_body,
                    else_body,
                    ..
                } => {
                    self.add(then_body, in_loop);
                    self.add(else_body, in_loop);
                }
                PreHirStmt::Switch { cases, default, .. } => {
                    self.switches_in_loops += usize::from(in_loop);
                    cases.iter().for_each(|case| self.add(&case.body, in_loop));
                    self.add(default, in_loop);
                }
                PreHirStmt::Goto(_) => self.gotos += 1,
                _ => {}
            }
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

/// What a loop carries lands on the right edges, in both orders of capture.
#[test]
fn a_loop_that_exchanges_two_values_returns_what_the_pcode_does() {
    let fixtures = [
        ("tested first", tested_first(), vec![Form::While]),
        ("tested last", tested_last(), vec![Form::DoWhile]),
        (
            "left in the middle",
            left_in_the_middle(),
            vec![Form::While],
        ),
        (
            "one in another",
            one_in_another(),
            vec![Form::While, Form::While],
        ),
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
            let shape = Shape::of(body);
            assert_eq!((&shape.loops, shape.gotos), (&want, 0), "{name}: {body:#?}");
        }
        let [first, second] = bodies.map(|body| unnamed(&body));
        assert_eq!(first, second, "{name}: the orders disagree");
    }
}

/// A `break` in a `switch` leaves the `switch` only, so the case that leaves
/// the loop cannot be one.
#[test]
fn a_switch_inside_a_loop_returns_what_the_pcode_does() {
    let pcode = function(chooses_in_a_round());
    for order in [
        CaptureOrder::Topological,
        CaptureOrder::TopologicalLargestFirst,
    ] {
        let body = emitted(&pcode, order);
        assert_body_matches_pcode(&pcode, &body);
        let shape = Shape::of(&body);
        assert_eq!(
            (shape.loops.len(), shape.switches_in_loops),
            (1, 1),
            "{body:#?}"
        );
    }
}

/// The copies are what the exchange test rests on: without those a round ends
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

/// The usual host leaves an edge of such a cycle out and computes values
/// without it, so FCS does not write a body from those.
#[test]
fn a_cycle_entered_twice_is_still_declined() {
    let pcode = function(entered_twice());
    let options = test_options();
    let mut builder = prepared_any(&pcode, &options);
    assert!(!builder.irreducible_edges.is_empty());
    let outcome = structure_by_fcs_detailed(&mut builder, &HostConfig::default()).unwrap();
    assert!(
        matches!(
            outcome,
            HostOutcome::Declined(HostDecline::VirtualOrIrreducible)
        ),
        "{outcome:?}"
    );
}
