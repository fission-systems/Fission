//! A merge gets the value of the edge it was entered by, also when an arm
//! overwrites what the branch tested or what a value was computed from
//! (`merge_selects.rs`).
//!
//! As in `split_join_tests.rs`, the merged register is the return register in
//! a function with a call, which the scalar-SSA emission plan declines.
use super::fcs_host_tests::{assert_body_matches_pcode, register};
use super::split_join_tests::{
    call, function, goto, goto_if_zero, low_half, rax, ret, save_param, saved,
};
use super::*;
use crate::midend::builder::materialize::test_support::{op, test_options};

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
fn conditional_overwrite(arm: Vec<Vec<PcodeOp>>) -> PcodeFunction {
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
    function(vec![
        (0x1000, vec![1, 2], entry),
        (0x2000, vec![2], [arm, vec![goto(0x3000)]].concat()),
        (0x3000, vec![], vec![sum, extend, ret()]),
    ])
}

/// Lower `pcode` and check the body against it; whether the merge still
/// chooses by the branch's condition.
fn checked_body_selects(pcode: &PcodeFunction) -> bool {
    let options = test_options();
    let mut builder = PreviewBuilder::new(pcode, &options, None);
    let hir = builder.build_hir("fixture", 0x1000).expect("lowers");
    assert_body_matches_pcode(pcode, &hir.body);
    format!("{:?}", hir.body).contains("Select")
}

#[test]
fn a_select_whose_operands_the_arm_keeps_stays() {
    let pcode = conditional_overwrite(vec![add(merged(), param(), 40)]);
    assert!(checked_body_selects(&pcode));
}

#[test]
fn an_arm_that_overwrites_the_tested_register_does_not_choose_the_value() {
    let pcode = conditional_overwrite(vec![
        add(merged(), param(), 40),
        add(tested(), tested(), -1),
    ]);
    assert!(!checked_body_selects(&pcode));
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
    let pcode = function(vec![
        (0x1000, vec![1, 2], entry),
        (0x2000, vec![2], arm),
        (0x3000, vec![], vec![sum, extend, ret()]),
    ]);
    checked_body_selects(&pcode);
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
    let pcode = function(vec![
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
    ]);
    assert!(!checked_body_selects(&pcode));
}
