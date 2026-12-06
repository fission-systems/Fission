//! Stage work budgets (`fission_core::work_budget`): each stage charges its
//! own unit, a budget that runs out fails the render closed with the stage
//! and the limit, and where it runs out depends on the input alone.

use super::*;
use fission_core::work_budget::{
    BudgetExhausted, StageWorkLimits, WorkMeter, WorkStage, with_work_scope,
};

/// `if (c) *(sp - 0x10) = 1; else *(sp - 0x10) = 2; return eax;`
fn diamond() -> PcodeFunction {
    let cond = uniq(0x3a0, 1);
    let ptr = uniq(0x3a1, 8);
    let op = |seq_num, opcode, address, output: Option<Varnode>, inputs| PcodeOp {
        seq_num,
        opcode,
        address,
        output,
        inputs,
        asm_mnemonic: None,
    };
    let arm = |index, start: u64, value| PcodeBasicBlock {
        index,
        start_address: start,
        successors: vec![],
        ops: vec![
            op(
                0,
                PcodeOpcode::IntAdd,
                start,
                Some(ptr.clone()),
                vec![reg(0x28, 8), cst(-0x10, 8)],
            ),
            op(
                1,
                PcodeOpcode::Store,
                start + 1,
                None,
                vec![cst(0, 4), ptr.clone(), cst(value, 4)],
            ),
            op(
                2,
                PcodeOpcode::Branch,
                start + 2,
                None,
                vec![cst(0x3680, 8)],
            ),
        ],
    };
    PcodeFunction {
        blocks: vec![
            PcodeBasicBlock {
                index: 0,
                start_address: 0x3650,
                successors: vec![],
                ops: vec![
                    op(
                        0,
                        PcodeOpcode::Copy,
                        0x3650,
                        Some(cond.clone()),
                        vec![reg(0x08, 1)],
                    ),
                    op(
                        1,
                        PcodeOpcode::CBranch,
                        0x3651,
                        None,
                        vec![cst(0x3670, 8), cond],
                    ),
                ],
            },
            arm(1, 0x3660, 1),
            arm(2, 0x3670, 2),
            PcodeBasicBlock {
                index: 3,
                start_address: 0x3680,
                successors: vec![],
                ops: vec![op(
                    0,
                    PcodeOpcode::Return,
                    0x3680,
                    None,
                    vec![cst(0, 8), reg(0x00, 4)],
                )],
            },
        ],
    }
}

fn render_with(limits: StageWorkLimits) -> (Result<String, MlilPreviewError>, WorkMeter) {
    let meter = WorkMeter::new(limits);
    let result = with_work_scope(meter.clone(), || {
        render_mlil_preview(&diamond(), "diamond", 0x3650, &preview_options())
    });
    (result, meter)
}

/// Every stage charges work, so the unlimited run measures each one.
#[test]
fn an_unlimited_render_charges_every_stage_and_prints_the_same_code() {
    let unmetered = render_mlil_preview(&diamond(), "diamond", 0x3650, &preview_options())
        .expect("renders without a meter");
    let (metered, meter) = render_with(StageWorkLimits::UNLIMITED);
    assert_eq!(metered.expect("renders with a meter"), unmetered);
    let usage = meter.usage();
    assert!(usage.nir_build > 0, "{usage:?}");
    assert!(usage.normalize > 0, "{usage:?}");
    assert!(usage.render > 0, "{usage:?}");
    assert_eq!(meter.exhausted(), None);
}

/// A limit just below what a stage needs fails the render closed, naming the
/// stage and the limit; the limit at exactly what it needs does not.
#[test]
fn each_stage_budget_fails_closed_just_below_its_need() {
    let (_, unlimited) = render_with(StageWorkLimits::UNLIMITED);
    let need = unlimited.usage();
    let cases = [
        (
            WorkStage::NirBuild,
            StageWorkLimits {
                nir_build: need.nir_build - 1,
                ..StageWorkLimits::UNLIMITED
            },
        ),
        (
            WorkStage::Normalize,
            StageWorkLimits {
                normalize: need.normalize - 1,
                ..StageWorkLimits::UNLIMITED
            },
        ),
        (
            WorkStage::Render,
            StageWorkLimits {
                render: need.render - 1,
                ..StageWorkLimits::UNLIMITED
            },
        ),
    ];
    for (stage, limits) in cases {
        let (result, meter) = render_with(limits);
        let expected = BudgetExhausted {
            stage,
            limit: match stage {
                WorkStage::NirBuild => limits.nir_build,
                WorkStage::Normalize => limits.normalize,
                WorkStage::Render => limits.render,
            },
        };
        assert_eq!(meter.exhausted(), Some(expected), "{stage}");
        assert_eq!(
            result,
            Err(MlilPreviewError::BudgetExhausted(expected)),
            "{stage}: an exhausted budget must not print"
        );
    }
    let exact = StageWorkLimits {
        nir_build: need.nir_build,
        normalize: need.normalize,
        render: need.render,
    };
    let (result, meter) = render_with(exact);
    assert!(result.is_ok(), "{result:?}");
    assert_eq!(meter.exhausted(), None);
}

/// Where a budget runs out depends on the input alone: the same limits give
/// the same usage, the same stage and the same error every time.
#[test]
fn the_same_input_exhausts_the_same_budget_at_the_same_unit() {
    let (_, unlimited) = render_with(StageWorkLimits::UNLIMITED);
    let limits = StageWorkLimits {
        normalize: unlimited.usage().normalize / 2,
        ..StageWorkLimits::UNLIMITED
    };
    let (first, first_meter) = render_with(limits);
    for _ in 0..8 {
        let (again, meter) = render_with(limits);
        assert_eq!(again, first);
        assert_eq!(meter.usage(), first_meter.usage());
        assert_eq!(meter.exhausted(), first_meter.exhausted());
    }
}
