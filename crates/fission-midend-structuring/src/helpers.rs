//! Shared pure helpers for residual structuring free functions.

use crate::guarded_tail::{
    guarded_tail_call_target_is_known_pure_helper, suffix_expr_contains_call,
};
use crate::regions::EmitReadyDecision;
use fission_midend_core::SWITCH_FALLTHROUGH_SENTINEL;
use fission_midend_core::ir::DispatcherProofUnit;
use fission_midend_prehir::util::strip_casts;
use fission_midend_prehir::{
    PreHirBinaryOp, PreHirExpr, PreHirStmt, PreHirSwitchCase, PreHirUnaryOp,
};

/// Label name for a block target key / address (matches pcode midend cfg helper).
const DUPLICATE_BLOCK_KEY_TAG: u64 = 0x8000_0000_0000_0000;

pub fn block_label(address: u64) -> String {
    if address & DUPLICATE_BLOCK_KEY_TAG != 0 {
        let ordinal = (address >> 48) & 0x7fff;
        let raw = address & 0x0000_ffff_ffff_ffff;
        format!("block_{raw:x}_dup{ordinal}")
    } else {
        format!("block_{:x}", address)
    }
}

pub fn recovered_switch_case_values(
    targets: &[u64],
    default_target: Option<u64>,
    min_val: i64,
    proof: Option<&DispatcherProofUnit>,
) -> (Vec<(i64, u64)>, bool) {
    if let Some(proof) = proof
        && proof_supports_direct_emit(proof)
    {
        let recovered = proof
            .recovered_cases
            .iter()
            .copied()
            .filter(|(_, target)| Some(*target) != default_target)
            .collect::<Vec<_>>();
        if !recovered.is_empty() {
            return (recovered, true);
        }
    }

    (
        targets
            .iter()
            .copied()
            .enumerate()
            .filter_map(|(ordinal, target)| {
                (Some(target) != default_target).then_some((min_val + ordinal as i64, target))
            })
            .collect(),
        false,
    )
}

/// The `case N: goto target;` arms of a table-driven switch that could not be
/// structured and has no dispatcher proof. A table slot's label is its position
/// in the table plus `min_val`; the default's slots are dropped *after*
/// numbering, because a default entry in the middle of the table still
/// occupies an ordinal.
pub fn ordinal_goto_cases(
    targets: &[u64],
    default_target: Option<u64>,
    min_val: i64,
) -> Vec<PreHirSwitchCase> {
    recovered_switch_case_values(targets, default_target, min_val, None)
        .0
        .into_iter()
        .map(|(value, target)| PreHirSwitchCase {
            values: vec![value],
            body: std::rc::Rc::new(vec![PreHirStmt::Goto(block_label(target))]),
        })
        .collect()
}

pub fn proof_supports_direct_emit(proof: &DispatcherProofUnit) -> bool {
    EmitReadyDecision::from_dispatcher_proof(Some(proof)).emit_ready
        && proof.recovered_cases.len() >= proof.selector_cardinality
}

pub fn merge_equivalent_switch_cases(cases: &mut Vec<PreHirSwitchCase>) {
    let mut merged: Vec<PreHirSwitchCase> = Vec::with_capacity(cases.len());
    for case in cases.drain(..) {
        if let Some(existing) = merged
            .iter_mut()
            .find(|existing| existing.body == case.body)
        {
            existing.values.extend(case.values);
            continue;
        }
        merged.push(case);
    }
    *cases = merged;
}

pub fn detect_and_patch_case_fallthrough(
    cases: &mut Vec<PreHirSwitchCase>,
    default: Option<&[PreHirStmt]>,
) -> usize {
    let mut patched = 0usize;
    let n = cases.len();
    if n == 0 {
        return 0;
    }
    let next_labels: Vec<Option<String>> = (0..n)
        .map(|i| match cases[i].body.first() {
            Some(PreHirStmt::Label(l)) => Some(l.clone()),
            _ => None,
        })
        .collect();
    for i in 0..(n - 1) {
        let Some(ref next_label) = next_labels[i + 1] else {
            continue;
        };
        let last_stmt = std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut cases[i].body)
            .iter_mut()
            .rev()
            .find(|s| !matches!(s, PreHirStmt::Label(_)));
        if let Some(PreHirStmt::Goto(label)) = last_stmt {
            if label == next_label {
                *label = SWITCH_FALLTHROUGH_SENTINEL.to_string();
                patched += 1;
            }
        }
    }
    if let Some(default_body) = default {
        if let Some(PreHirStmt::Label(default_label)) = default_body.first() {
            if let Some(last_case) = cases.last_mut() {
                let last_stmt = std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut last_case.body)
                    .iter_mut()
                    .rev()
                    .find(|s| !matches!(s, PreHirStmt::Label(_)));
                if let Some(PreHirStmt::Goto(label)) = last_stmt {
                    if label == default_label {
                        *label = SWITCH_FALLTHROUGH_SENTINEL.to_string();
                        patched += 1;
                    }
                }
            }
        }
    }
    patched
}

pub fn extract_eq_const_for_case(
    expr: &PreHirExpr,
    case_on_true: bool,
) -> Option<(PreHirExpr, i64)> {
    let expr = strip_casts(expr);
    match expr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Eq,
            lhs,
            rhs,
            ..
        } if case_on_true => extract_eq_const_operands(lhs.as_ref(), rhs.as_ref()),
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Ne,
            lhs,
            rhs,
            ..
        } if !case_on_true => extract_eq_const_operands(lhs.as_ref(), rhs.as_ref()),
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr,
            ..
        } => extract_eq_const_for_case(expr.as_ref(), !case_on_true),
        _ => None,
    }
}

pub fn extract_eq_const_operands(lhs: &PreHirExpr, rhs: &PreHirExpr) -> Option<(PreHirExpr, i64)> {
    match (strip_casts(lhs), strip_casts(rhs)) {
        (PreHirExpr::Const(value, _), other) => normalize_affine_case_expr(&other, value),
        (other, PreHirExpr::Const(value, _)) => normalize_affine_case_expr(&other, value),
        _ => None,
    }
}

pub fn extract_range_guard_for_chain(expr: &PreHirExpr, chain_on_true: bool) -> Option<PreHirExpr> {
    let expr = strip_casts(expr);
    match expr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Lt | PreHirBinaryOp::Le | PreHirBinaryOp::SLt | PreHirBinaryOp::SLe,
            lhs,
            rhs,
            ..
        } => match (strip_casts(lhs.as_ref()), strip_casts(rhs.as_ref())) {
            (other, PreHirExpr::Const(_, _)) if chain_on_true => {
                normalize_affine_bound_expr(&other)
            }
            (PreHirExpr::Const(_, _), other) if !chain_on_true => {
                normalize_affine_bound_expr(&other)
            }
            _ => None,
        },
        PreHirExpr::Unary {
            op: PreHirUnaryOp::Not,
            expr,
            ..
        } => extract_range_guard_for_chain(expr.as_ref(), !chain_on_true),
        _ => None,
    }
}

fn normalize_affine_bound_expr(expr: &PreHirExpr) -> Option<PreHirExpr> {
    let expr = strip_casts(expr);
    match expr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Sub,
            lhs,
            rhs,
            ..
        }
        | PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            lhs,
            rhs,
            ..
        } if matches!(strip_casts(rhs.as_ref()), PreHirExpr::Const(_, _)) => Some(*lhs.clone()),
        _ => Some(expr.clone()),
    }
}

fn normalize_affine_case_expr(expr: &PreHirExpr, value: i64) -> Option<(PreHirExpr, i64)> {
    let expr = strip_casts(expr);
    match expr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Sub,
            ref lhs,
            ref rhs,
            ..
        } => {
            let PreHirExpr::Const(offset, _) = strip_casts(rhs.as_ref()) else {
                return Some((expr.clone(), value));
            };
            value
                .checked_add(offset)
                .map(|normalized| ((*lhs.clone()), normalized))
        }
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Add,
            ref lhs,
            ref rhs,
            ..
        } => {
            let PreHirExpr::Const(offset, _) = strip_casts(rhs.as_ref()) else {
                return Some((expr.clone(), value));
            };
            value
                .checked_sub(offset)
                .map(|normalized| ((*lhs.clone()), normalized))
        }
        _ => Some((expr.clone(), value)),
    }
}

/// Whether evaluating `expr` only computes a value: it calls nothing, or
/// calls one of the flag helpers on operands that call nothing.
pub(crate) fn only_computes(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Call { target, args, .. } => {
            guarded_tail_call_target_is_known_pure_helper(target)
                && !args.iter().any(suffix_expr_contains_call)
        }
        other => !suffix_expr_contains_call(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn case_values(cases: &[PreHirSwitchCase]) -> Vec<(i64, PreHirStmt)> {
        cases
            .iter()
            .map(|case| (case.values[0], case.body[0].clone()))
            .collect()
    }

    /// A table `[A, DEFAULT, B]` has slot 0 -> A and slot 2 -> B. Numbering the
    /// slots after dropping the default would call B slot 1.
    #[test]
    fn a_default_entry_in_the_middle_of_a_table_keeps_its_ordinal() {
        let cases = ordinal_goto_cases(&[0x10, 0x99, 0x20], Some(0x99), 0);
        assert_eq!(
            case_values(&cases),
            vec![
                (0, PreHirStmt::Goto(block_label(0x10))),
                (2, PreHirStmt::Goto(block_label(0x20))),
            ]
        );
    }

    /// Labels start at the recovered minimum, not at zero.
    #[test]
    fn ordinals_are_offset_by_the_minimum_selector_value() {
        let cases = ordinal_goto_cases(&[0x10, 0x99, 0x20], Some(0x99), 5);
        assert_eq!(
            cases.iter().map(|case| case.values[0]).collect::<Vec<_>>(),
            vec![5, 7]
        );
    }

    #[test]
    fn only_computes_allows_pure_flag_helpers_and_rejects_calls() {
        use fission_midend_core::ir::NirType;
        let pure_helper = PreHirExpr::Call {
            origin: None,
            target: "__carry".to_string(),
            args: vec![
                PreHirExpr::Var("a".into()),
                PreHirExpr::Const(1, NirType::Unknown),
            ],
            ty: NirType::Bool,
        };
        assert!(only_computes(&pure_helper));

        let unknown_call = PreHirExpr::Call {
            origin: None,
            target: "side_effect".to_string(),
            args: vec![],
            ty: NirType::Unknown,
        };
        assert!(!only_computes(&unknown_call));

        let nested_call = PreHirExpr::Call {
            origin: None,
            target: "__carry".to_string(),
            args: vec![unknown_call],
            ty: NirType::Bool,
        };
        assert!(!only_computes(&nested_call));
    }
}
