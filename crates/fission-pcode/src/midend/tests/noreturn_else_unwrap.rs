//! The post-layout cleanup lifts an `else` out from behind an arm that ends
//! in a call that never returns. That is only sound when the call is proven
//! not to return: an arm that does return falls into the lifted code, which
//! then runs on both paths.
//!
//! `may_exit` is not such a proof from every source. A callee preview sets it
//! for any callee with an operation it cannot see through (a `CallOther`),
//! which means "might not return" -- and ARM's interworking `blx` and
//! `pop {pc}` lift to one, so almost every Thumb function that calls or
//! returns carries it.

use super::*;

const BASE: u64 = 0x7000;
const GUARD: u64 = 0x7100;
const WORK: u64 = 0x7200;
const TAIL: u64 = 0x7300;

/// An op not yet placed: [`block`] gives it its address and sequence number.
fn op(opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
    PcodeOp {
        seq_num: 0,
        opcode,
        address: 0,
        output,
        inputs,
        asm_mnemonic: None,
    }
}

fn call(target: u64) -> PcodeOp {
    op(PcodeOpcode::Call, None, vec![cst(target as i64, 8)])
}

/// Block `index` at `start`, its ops at that address and numbered after
/// every op of the blocks before it.
fn block(index: u32, start: u64, ops: Vec<PcodeOp>) -> PcodeBasicBlock {
    let ops = ops
        .into_iter()
        .zip(index * 8..)
        .map(|(op, seq_num)| PcodeOp {
            seq_num,
            address: start,
            ..op
        })
        .collect();
    PcodeBasicBlock {
        index,
        start_address: start,
        successors: vec![],
        ops,
    }
}

/// `if (flag) guard_fn(); else work_fn(); tail_fn(); return;` -- the two
/// arms join at a block that calls `tail_fn` before the `ret`.
fn guard_or_work_then_tail() -> PcodeFunction {
    let guard_arm = BASE + 0x8;
    let work_arm = BASE + 0x10;
    let join = BASE + 0x18;
    let exit = BASE + 0x20;
    let ret_address = uniq(0x100, 8);
    PcodeFunction {
        blocks: vec![
            block(
                0,
                BASE,
                vec![op(
                    PcodeOpcode::CBranch,
                    None,
                    vec![cst(work_arm as i64, 8), reg(0x206, 1)],
                )],
            ),
            block(
                1,
                guard_arm,
                vec![
                    call(GUARD),
                    op(PcodeOpcode::Branch, None, vec![cst(join as i64, 8)]),
                ],
            ),
            block(2, work_arm, vec![call(WORK)]),
            block(3, join, vec![call(TAIL)]),
            block(
                4,
                exit,
                vec![
                    op(
                        PcodeOpcode::Load,
                        Some(ret_address.clone()),
                        vec![cst(3, 8), reg(0x20, 8)],
                    ),
                    op(PcodeOpcode::Return, None, vec![ret_address]),
                ],
            ),
        ],
    }
}

/// The function above, rendered with `guard_fn` summarized as `may_exit`
/// by `source`. Nothing else about the renders differs.
fn render_with_guard_exit_from(source: CallEffectSummarySource) -> String {
    let mut context = PreviewTypeContext::default();
    for (address, symbol) in [(GUARD, "guard_fn"), (WORK, "work_fn"), (TAIL, "tail_fn")] {
        context.call_target_refs.insert(
            address,
            CallTargetRef {
                address: Some(address),
                symbol: symbol.to_string(),
                provenance: CallTargetProvenance::Direct,
                edge_kind: CallEdgeKind::Direct,
                confidence: 100,
            },
        );
        context.call_prototype_summaries.insert(
            symbol.to_string(),
            NirCallPrototypeSummary {
                min_arity: 0,
                max_arity: 0,
                locked_exact_arity: Some(0),
                ..Default::default()
            },
        );
    }
    context.call_effect_summaries.insert(
        "guard_fn".to_string(),
        NirCallEffectSummary {
            may_exit: Some(true),
            source: Some(source),
            ..Default::default()
        },
    );
    crate::midend::render_mechanical_preview_with_context(
        &guard_or_work_then_tail(),
        "f",
        BASE,
        &preview_options_for(CallingConvention::SystemVAmd64),
        Some(&context),
    )
    .expect("preview render")
}

/// Leading spaces of the first line containing `needle`.
fn indent_of(code: &str, needle: &str) -> usize {
    let line = code
        .lines()
        .find(|line| line.contains(needle))
        .unwrap_or_else(|| panic!("no line contains {needle:?}:\n{code}"));
    line.len() - line.trim_start().len()
}

#[test]
fn a_callee_preview_that_might_not_return_keeps_the_else() {
    let code = render_with_guard_exit_from(CallEffectSummarySource::PreviewCalleeAnalysis);
    assert!(
        indent_of(&code, "work_fn();") > indent_of(&code, "if ("),
        "lifting `work_fn()` out of the `else` runs it after `guard_fn()` returns:\n{code}"
    );
    assert_eq!(
        indent_of(&code, "tail_fn();"),
        indent_of(&code, "if ("),
        "the join stays after the `if`:\n{code}"
    );
}

#[test]
fn a_proven_no_return_callee_still_unwraps_the_else() {
    let code = render_with_guard_exit_from(CallEffectSummarySource::TransitiveNoReturnAnalysis);
    assert!(
        !code.contains("else"),
        "control: the fixture reaches the unwrap when the callee is proven not to return:\n{code}"
    );
    assert_eq!(
        indent_of(&code, "work_fn();"),
        indent_of(&code, "if ("),
        "control: `work_fn()` follows the guard:\n{code}"
    );
}
