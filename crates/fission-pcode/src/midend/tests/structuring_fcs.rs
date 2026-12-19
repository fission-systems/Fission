//! FCS on the real `PreviewBuilder` host (RFC T-11b, T-12; the mock-host
//! counterparts live in `fission-midend-structuring/tests/integration/fcs_host.rs`).
//!
//! FCS is standalone and unregistered, so these tests call it directly and
//! compare against the baseline driver (`structure_by_match_fold`) on the same
//! function. Mechanical evidence only; `verify` has not been run on FCS output.

use super::*;
use fission_midend_structuring::collapse_driver::structure_by_match_fold;
use fission_midend_structuring::fcs::chart::Config;
use fission_midend_structuring::fcs::host::{
    CaptureOrder, HostConfig, HostDecline, HostOutcome, structure_by_fcs_detailed,
};

fn op(
    seq_num: u32,
    opcode: PcodeOpcode,
    address: u64,
    output: Option<Varnode>,
    inputs: Vec<Varnode>,
) -> PcodeOp {
    PcodeOp {
        seq_num,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

fn block(index: u32, start: u64, ops: Vec<PcodeOp>) -> PcodeBasicBlock {
    PcodeBasicBlock {
        index,
        start_address: start,
        successors: vec![],
        ops,
    }
}

/// `if (rcx == 1) rax = 9 else rax = 7; return rax` as four blocks. The `then`
/// block is at 0x8020 and falls into the join; the `else` block branches to it.
fn diamond() -> PcodeFunction {
    let cond = uniq(0x800, 1);
    PcodeFunction {
        blocks: vec![
            block(
                0,
                0x8000,
                vec![
                    op(
                        0,
                        PcodeOpcode::IntEqual,
                        0x8000,
                        Some(cond.clone()),
                        vec![reg(0x08, 8), cst(1, 8)],
                    ),
                    op(
                        1,
                        PcodeOpcode::CBranch,
                        0x8001,
                        None,
                        vec![cst(0x8020, 8), cond],
                    ),
                ],
            ),
            block(
                1,
                0x8010,
                vec![
                    op(
                        0,
                        PcodeOpcode::Copy,
                        0x8010,
                        Some(reg(0x00, 8)),
                        vec![cst(7, 8)],
                    ),
                    op(1, PcodeOpcode::Branch, 0x8011, None, vec![cst(0x8030, 8)]),
                ],
            ),
            block(
                2,
                0x8020,
                vec![op(
                    0,
                    PcodeOpcode::Copy,
                    0x8020,
                    Some(reg(0x00, 8)),
                    vec![cst(9, 8)],
                )],
            ),
            block(
                3,
                0x8030,
                vec![op(0, PcodeOpcode::Return, 0x8030, None, vec![cst(0, 8)])],
            ),
        ],
    }
}

/// A loop: FCS declines every cyclic function.
fn self_loop() -> PcodeFunction {
    let cond = uniq(0x810, 1);
    PcodeFunction {
        blocks: vec![
            block(
                0,
                0x8100,
                vec![
                    op(
                        0,
                        PcodeOpcode::IntEqual,
                        0x8100,
                        Some(cond.clone()),
                        vec![reg(0x08, 8), cst(1, 8)],
                    ),
                    op(
                        1,
                        PcodeOpcode::CBranch,
                        0x8101,
                        None,
                        vec![cst(0x8100, 8), cond],
                    ),
                ],
            ),
            block(
                1,
                0x8110,
                vec![op(0, PcodeOpcode::Return, 0x8110, None, vec![cst(0, 8)])],
            ),
        ],
    }
}

fn baseline(func: &PcodeFunction) -> Option<Vec<PreHirStmt>> {
    let options = preview_options_x86();
    let mut builder = PreviewBuilder::new(func, &options, None);
    structure_by_match_fold(&mut builder).expect("baseline driver")
}

fn contains_goto(list: &[PreHirStmt]) -> bool {
    list.iter().any(|s| match s {
        PreHirStmt::Goto(_) => true,
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => contains_goto(then_body) || contains_goto(else_body),
        _ => false,
    })
}

#[test]
fn fcs_emits_the_diamond_without_a_goto_on_the_real_host() {
    let func = diamond();
    let options = preview_options_x86();
    let mut builder = PreviewBuilder::new(&func, &options, None);
    let HostOutcome::Emitted { plan, body } =
        structure_by_fcs_detailed(&mut builder, &HostConfig::default()).expect("fcs")
    else {
        panic!("the diamond must be emitted by FCS");
    };
    assert_eq!(plan.cost.g, 0);
    assert!(!contains_goto(&body), "{body:#?}");
    assert!(
        matches!(body.last(), Some(PreHirStmt::Return(..))),
        "the join's return must survive: {body:#?}"
    );
}

fn emitted_under(order: CaptureOrder) -> String {
    let func = diamond();
    let options = preview_options_x86();
    let mut builder = PreviewBuilder::new(&func, &options, None);
    let cfg = HostConfig {
        order,
        ..HostConfig::default()
    };
    match structure_by_fcs_detailed(&mut builder, &cfg).expect("fcs") {
        HostOutcome::Emitted { body, .. } => format!("{body:?}"),
        other => panic!("expected an emitted body, got {other:?}"),
    }
}

/// T-11b on the real host: two different topological capture orders (blocks
/// 0,1,2,3 and 0,2,1,3) give the same statements, byte for byte.
#[test]
fn fcs_output_does_not_depend_on_which_topological_order_the_table_is_captured_in() {
    assert_eq!(
        emitted_under(CaptureOrder::Topological),
        emitted_under(CaptureOrder::TopologicalLargestFirst)
    );
}

/// T-11b, the finding behind the capture order: lowering the join *before*
/// its predecessors changes its `return` from `rax` to a `Select` over the
/// arms' constants (with a 32-bit cast). The host's lowering is order
/// dependent, so the adapter must capture in a topological order; this is the
/// negative control that shows the order matters.
#[test]
fn lowering_the_join_first_changes_its_return_value() {
    let good = emitted_under(CaptureOrder::Topological);
    let bad = emitted_under(CaptureOrder::AntiTopological);
    assert_ne!(good, bad);
    assert!(good.contains("Return(Some(Var(\"rax\"))"), "{good}");
    assert!(bad.contains("Select"), "{bad}");
}

/// T-12: an FCS attempt that declines leaves the baseline driver's output on
/// the same function byte-identical to a run with no attempt.
#[test]
fn a_declined_fcs_attempt_does_not_change_the_baseline_output() {
    let func = self_loop();
    let want = format!("{:?}", baseline(&func));

    let options = preview_options_x86();
    let mut builder = PreviewBuilder::new(&func, &options, None);
    match structure_by_fcs_detailed(&mut builder, &HostConfig::default()).expect("fcs") {
        HostOutcome::Declined(HostDecline::Admission(_)) => {}
        other => panic!("a loop must be declined, got {other:?}"),
    }
    let got = format!(
        "{:?}",
        structure_by_match_fold(&mut builder).expect("baseline driver")
    );
    assert_eq!(got, want);
}

/// T-12, second half: an Exact run that exhausts its own budget is inconclusive
/// and also leaves the baseline output unchanged.
#[test]
fn an_exhausted_fcs_attempt_does_not_change_the_baseline_output() {
    let func = diamond();
    let want = format!("{:?}", baseline(&func));

    let options = preview_options_x86();
    let mut builder = PreviewBuilder::new(&func, &options, None);
    let cfg = HostConfig {
        fcs: Config {
            exact_budget: Some(1),
            ..Config::default()
        },
        ..HostConfig::default()
    };
    match structure_by_fcs_detailed(&mut builder, &cfg).expect("fcs") {
        HostOutcome::Inconclusive { .. } => {}
        other => panic!("expected an inconclusive run, got {other:?}"),
    }
    let got = format!(
        "{:?}",
        structure_by_match_fold(&mut builder).expect("baseline driver")
    );
    assert_eq!(got, want);
}

/// Not required by the RFC, but the question it raises is the same as T-12's:
/// does an *emitted* FCS attempt leave the baseline output unchanged? The
/// emitted attempt commits its lowering on the host.
#[test]
fn an_emitted_fcs_attempt_leaves_the_baseline_output_unchanged() {
    let func = diamond();
    let want = format!("{:?}", baseline(&func));

    let options = preview_options_x86();
    let mut builder = PreviewBuilder::new(&func, &options, None);
    assert!(matches!(
        structure_by_fcs_detailed(&mut builder, &HostConfig::default()).expect("fcs"),
        HostOutcome::Emitted { .. }
    ));
    let got = format!(
        "{:?}",
        structure_by_match_fold(&mut builder).expect("baseline driver")
    );
    assert_eq!(got, want);
}
