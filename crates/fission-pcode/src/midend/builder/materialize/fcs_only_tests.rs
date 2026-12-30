//! `FISSION_FCS=only`: FCS is the only structurer. A body it declines prints
//! the blocks with their gotos, never what another driver would make of them.
//! Each test runs in a process of its own with the variable set.

use super::fcs_host_tests::{PARAM_REG, assert_body_matches_pcode, register};
use super::split_join_tests::{Block, function, goto, rax, ret};
use super::*;
use crate::midend::builder::materialize::test_support::{
    constant, in_fcs_only_run, op, test_options, varnode,
};

fn rbp() -> Varnode {
    register(0x28)
}

fn apply(opcode: PcodeOpcode, to: Varnode, left: Varnode, right: i64) -> Vec<PcodeOp> {
    vec![op(0, opcode, Some(to), vec![left, constant(right)])]
}

/// `if (left <test> 0) goto target`.
fn jump_if(test: PcodeOpcode, left: Varnode, target: i64) -> Vec<PcodeOp> {
    let flag = varnode(0x900);
    vec![
        op(0, test, Some(flag.clone()), vec![left, constant(0)]),
        op(0, PcodeOpcode::CBranch, None, vec![constant(target), flag]),
    ]
}

/// `rbp = (param & 3) + 1; rax = 0`.
fn start() -> Vec<PcodeOp> {
    [
        apply(PcodeOpcode::IntAnd, rbp(), register(PARAM_REG), 3),
        apply(PcodeOpcode::IntAdd, rbp(), rbp(), 1),
        vec![op(0, PcodeOpcode::Copy, Some(rax()), vec![constant(0)])],
    ]
    .concat()
}

/// One round: `rax += 1; rbp -= 1; if (rbp != 0) goto target`.
fn round(target: i64) -> Vec<PcodeOp> {
    [
        apply(PcodeOpcode::IntAdd, rax(), rax(), 1),
        apply(PcodeOpcode::IntAdd, rbp(), rbp(), -1),
        jump_if(PcodeOpcode::IntNotEqual, rbp(), target),
    ]
    .concat()
}

/// `do { rax += 1; } while (--rbp != 0);`.
fn counted_loop() -> Vec<Block> {
    vec![
        (0x1000, vec![1], vec![start()]),
        (0x2000, vec![2, 1], vec![round(0x2000)]),
        (0x3000, vec![], vec![ret()]),
    ]
}

/// The same loop entered at its top or in its middle.
fn entered_twice() -> Vec<Block> {
    let bit = varnode(0x910);
    let pick = [
        apply(PcodeOpcode::IntAnd, bit.clone(), register(PARAM_REG), 4),
        jump_if(PcodeOpcode::IntEqual, bit, 0x3000),
    ]
    .concat();
    vec![
        (0x1000, vec![1, 2], vec![start(), pick]),
        (
            0x2000,
            vec![2],
            vec![apply(PcodeOpcode::IntAdd, rax(), rax(), 10)],
        ),
        (0x3000, vec![3, 1], vec![round(0x2000)]),
        (0x4000, vec![], vec![ret()]),
    ]
}

/// `if (param == 1) 5; else if (param == 2) 6; else if (param == 4) 7; else 8`:
/// a chain a linear body with switch recovery would write as a `switch`.
fn compared_in_a_chain() -> Vec<Block> {
    let low_half = |of: Varnode| Varnode { size: 4, ..of };
    let is = |value: i64, target: i64| {
        let flag = varnode(0x900);
        let test = vec![register(PARAM_REG), constant(value)];
        vec![
            op(0, PcodeOpcode::IntEqual, Some(flag.clone()), test),
            op(0, PcodeOpcode::CBranch, None, vec![constant(target), flag]),
        ]
    };
    let result = |value: i64| {
        let from = vec![Varnode::constant(value, 4)];
        vec![
            op(0, PcodeOpcode::Copy, Some(low_half(rax())), from),
            op(0, PcodeOpcode::IntZExt, Some(rax()), vec![low_half(rax())]),
        ]
    };
    vec![
        (0x1000, vec![1, 4], vec![is(1, 0x5000)]),
        (0x2000, vec![2, 5], vec![is(2, 0x6000)]),
        (0x3000, vec![3, 6], vec![is(4, 0x7000)]),
        (0x4000, vec![7], vec![result(8), goto(0x8000)]),
        (0x5000, vec![7], vec![result(5), goto(0x8000)]),
        (0x6000, vec![7], vec![result(6), goto(0x8000)]),
        (0x7000, vec![7], vec![result(7)]),
        (0x8000, vec![], vec![ret()]),
    ]
}

/// What became of each body. The builder must write the loops, jumps and
/// `switch`es `shape` says, and return what the p-code does.
fn only_run(
    blocks: Vec<Block>,
    force_linear: bool,
    shape: [bool; 3],
) -> Vec<(&'static str, usize)> {
    let pcode = function(blocks);
    let mut options = test_options();
    options.force_linear_structuring = force_linear;
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let hir = builder.build_hir("fixture", 0x1000).expect("body");
    let body = format!("{:?}", hir.body);
    let written = ["While {", "Goto(", "Switch {"].map(|word| body.contains(word));
    assert_eq!(written, shape, "{body}");
    assert_body_matches_pcode(&pcode, &hir.body);
    (builder.telemetry.structuring.fcs_only_outcome_counts)
        .iter()
        .map(|(outcome, count)| (*outcome, *count))
        .collect()
}

#[test]
fn a_loop_gets_the_body_of_fcs() {
    if !in_fcs_only_run(concat!(module_path!(), "::a_loop_gets_the_body_of_fcs")) {
        return;
    }
    let outcomes = only_run(counted_loop(), false, [true, false, false]);
    assert_eq!(outcomes, [("emitted", 1)]);
}

#[test]
fn a_cycle_entered_twice_prints_gotos_and_is_counted() {
    if !in_fcs_only_run(concat!(
        module_path!(),
        "::a_cycle_entered_twice_prints_gotos_and_is_counted"
    )) {
        return;
    }
    let outcomes = only_run(entered_twice(), false, [false, true, false]);
    assert_eq!(outcomes, [("virtual-or-irreducible", 1)]);
}

#[test]
fn a_forced_linear_body_is_gotos_without_recovery() {
    if !in_fcs_only_run(concat!(
        module_path!(),
        "::a_forced_linear_body_is_gotos_without_recovery"
    )) {
        return;
    }
    let outcomes = only_run(compared_in_a_chain(), true, [false, true, false]);
    assert_eq!(outcomes, [("forced-linear", 1)]);
}
