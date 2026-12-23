//! A merge gets the value of the edge it was entered by, also when an arm
//! overwrites what the branch tested or what a value was computed from
//! (`merge_selects.rs`).
//!
//! As in `split_join_tests.rs`, the merged register is the return register in
//! a function with a call, which the scalar-SSA emission plan declines.
use super::fcs_host_tests::{assert_body_matches_pcode, register};
use super::split_join_tests::{
    Block, beside_a_call_result, call, function, goto, goto_if_zero, low_half,
    plan_leaves_the_result, rax, ret, save_param, saved,
};
use super::*;
use crate::midend::builder::materialize::test_support::{op, test_options, varnode};

fn merged() -> Varnode {
    low_half(rax())
}

/// A register both the branch and an arm use.
fn tested() -> Varnode {
    low_half(register(0x30))
}

fn param() -> Varnode {
    low_half(saved())
}

/// `to = from + addend`.
fn add(to: Varnode, from: Varnode, addend: i64) -> Vec<PcodeOp> {
    let terms = vec![from, Varnode::constant(addend, 4)];
    vec![op(0, PcodeOpcode::IntAdd, Some(to), terms)]
}

/// `call(); merged = param + 5; if (tested != 0) arm;
/// return merged + tested`, where `tested = param + 1`.
fn conditional_overwrite(arm: Vec<Vec<PcodeOp>>) -> Vec<Block> {
    let entry = vec![
        save_param(),
        call(),
        add(tested(), param(), 1),
        add(merged(), param(), 5),
        goto_if_zero(tested(), 0x3000),
    ];
    let terms = vec![merged(), tested()];
    let sum = vec![op(0, PcodeOpcode::IntAdd, Some(merged()), terms)];
    let extend = vec![op(0, PcodeOpcode::IntZExt, Some(rax()), vec![merged()])];
    vec![
        (0x1000, vec![1, 2], entry),
        (0x2000, vec![2], [arm, vec![goto(0x3000)]].concat()),
        (0x3000, vec![], vec![sum, extend, ret()]),
    ]
}

/// Lower `pcode` and check the body against it; whether the merge still
/// chooses by the branch's condition.
fn checked_body_selects(blocks: Vec<Block>) -> bool {
    let pcode = &beside_a_call_result(blocks);
    let options = test_options();
    let mut builder = PreviewBuilder::new(pcode, &options, None);
    let hir = builder.build_hir("fixture", 0x800).expect("lowers");
    assert!(plan_leaves_the_result(&builder));
    assert_body_matches_pcode(pcode, &hir.body);
    format!("{:?}", hir.body).contains("Select")
}

#[test]
fn a_select_whose_operands_the_arm_keeps_stays() {
    let blocks = conditional_overwrite(vec![add(merged(), param(), 40)]);
    assert!(checked_body_selects(blocks));
}

#[test]
fn an_arm_that_overwrites_the_tested_register_does_not_choose_the_value() {
    let blocks = conditional_overwrite(vec![
        add(merged(), param(), 40),
        add(tested(), tested(), -1),
    ]);
    assert!(!checked_body_selects(blocks));
}

/// The arm computes its value from a register it then overwrites.
#[test]
fn an_arm_that_overwrites_what_its_value_came_from_keeps_the_value() {
    let entry = vec![
        save_param(),
        call(),
        add(tested(), param(), 1),
        add(merged(), param(), 5),
        goto_if_zero(param(), 0x3000),
    ];
    let arm = vec![
        add(merged(), tested(), 40),
        add(tested(), param(), 9),
        goto(0x3000),
    ];
    let terms = vec![merged(), tested()];
    let sum = vec![op(0, PcodeOpcode::IntAdd, Some(merged()), terms)];
    let extend = vec![op(0, PcodeOpcode::IntZExt, Some(rax()), vec![merged()])];
    let blocks = vec![
        (0x1000, vec![1, 2], entry),
        (0x2000, vec![2], arm),
        (0x3000, vec![], vec![sum, extend, ret()]),
    ];
    checked_body_selects(blocks);
}

/// `if (param != 0 && tested != 0) merged = param + 5; else merged = param +
/// 40`: the second branch does not decide for the path that skips it.
#[test]
fn an_arm_entered_from_elsewhere_is_not_chosen_by_the_last_branch() {
    let entry = vec![
        save_param(),
        call(),
        add(tested(), param(), -1),
        goto_if_zero(param(), 0x4000),
    ];
    let second = vec![add(merged(), param(), 5), goto_if_zero(tested(), 0x4000)];
    let extend = vec![op(0, PcodeOpcode::IntZExt, Some(rax()), vec![merged()])];
    let blocks = vec![
        (0x1000, vec![1, 3], entry),
        (0x2000, vec![2, 3], second),
        (
            0x3000,
            vec![],
            vec![add(merged(), merged(), 1), extend, ret()],
        ),
        (
            0x4000,
            vec![2],
            vec![add(merged(), param(), 40), goto(0x3000)],
        ),
    ];
    assert!(!checked_body_selects(blocks));
}

/// `if (a) kept = one of two; else if (b) kept = another; else return;
/// push(kept);` and then [`conditional_overwrite`]. `kept` is built in two
/// steps, so the reader after the two ways gets another name than the writes.
fn conditional_overwrite_after_a_join_web(arm: Vec<Vec<PcodeOp>>) -> PcodeFunction {
    let kept = || low_half(register(0xa0));
    let push = || {
        let stored = vec![Varnode::constant(3, 8), varnode(0x930), kept()];
        vec![op(0, PcodeOpcode::Store, None, stored)]
    };
    let scratch = |offset| Varnode {
        size: 4,
        ..varnode(offset)
    };
    let two_steps = |at: u64, low: i64| {
        let low = vec![Varnode::constant(low, 2)];
        let high = vec![Varnode::constant(7, 2)];
        let shift = vec![scratch(at), Varnode::constant(16, 4)];
        let mask = vec![kept(), Varnode::constant(0xffff, 4)];
        let parts = vec![scratch(at + 8), scratch(at + 16)];
        vec![
            op(0, PcodeOpcode::IntZExt, Some(kept()), low),
            op(0, PcodeOpcode::IntZExt, Some(scratch(at)), high),
            op(0, PcodeOpcode::IntLeft, Some(scratch(at + 8)), shift),
            op(0, PcodeOpcode::IntAnd, Some(scratch(at + 16)), mask),
            op(0, PcodeOpcode::IntOr, Some(kept()), parts),
        ]
    };
    let test = |offset, target| goto_if_zero(scratch(offset), target);
    let mut tail = conditional_overwrite(arm);
    let mut code = |index: usize| std::mem::take(&mut tail[index].2).concat();
    function(vec![
        (0x800, vec![1, 3], vec![push(), test(0x920, 0xb00)]),
        (0x900, vec![2, 4], vec![test(0x928, 0xc00)]),
        (0xa00, vec![], vec![ret()]),
        (0xb00, vec![5], vec![two_steps(0x100, 5), goto(0x1000)]),
        (0xc00, vec![5], vec![two_steps(0x200, 6), goto(0x1000)]),
        (0x1000, vec![6, 7], vec![push(), code(0)]),
        (0x2000, vec![7], vec![code(1)]),
        (0x3000, vec![], vec![code(2)]),
    ])
}

/// A function that is lowered a second time for a join web gets the repair of
/// its selects as well.
#[test]
fn a_function_with_a_join_web_is_repaired_too() {
    let pcode = conditional_overwrite_after_a_join_web(vec![
        add(merged(), param(), 40),
        add(tested(), tested(), -1),
    ]);
    let options = test_options();
    let mut builder = PreviewBuilder::new(&pcode, &options, None);
    let hir = builder.build_hir("fixture", 0x800).expect("lowers");
    assert_eq!(builder.join_web.applied.len(), 1);
    assert!(!format!("{:?}", hir.body).contains("Select"));
}
