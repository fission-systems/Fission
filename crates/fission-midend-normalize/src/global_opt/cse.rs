/// Local Common Subexpression Elimination (CSE) for HIR.
///
/// Within each **linear statement list** (before any control-flow branch),
/// identifies identical pure sub-expressions that are computed more than once
/// and replaces later occurrences with the variable that holds the first result.
///
/// ## Algorithm (Local GVN, single basic-block scope)
///
/// ```text
/// apply_cse_pass(func):
///   1. For each linear prefix of the function body (up to the first branch):
///      - Maintain expr_map: canonical ExprKey → binding name already holding
///        that expression.
///      - For each Assign { lhs: Var(y), rhs: E }:
///          a. If E is pure and ExprKey(E) is in expr_map → replace rhs with
///             Var(existing).  This makes y = existing which copy_propagation
///             will later inline.
///          b. If not in map → insert (ExprKey(E), y).
///      - When a Var(z) is defined (assigned), invalidate all map entries whose
///        expression contains z.
///   2. Recurse into if/while/for/switch arms with a fresh map each time (do
///      not hoist across branches — that requires global GVN with SSA).
///   3. After the pass, run copy_propagation to clean up y = existing chains.
/// ```
///
/// ## Soundness
///
/// - Only `Load`-free, `Call`-free expressions are eligible (pure).
/// - Map entries are invalidated when any of their operands is re-defined.
/// - Branches start with a fresh map (conservative: no value propagation
///   across join points).
///
/// ## References
///
/// - Ghidra `ActionMultiCse` (coreaction.cc): local CSE concept
/// - LLVM `GVN.cpp`: global value numbering (superset of this)
/// - Cooper & Torczon "Engineering a Compiler" §8.4
use super::super::analysis::expr_key::{ExprInterner, PureExprTable};
use crate::HashSet;
use crate::prelude::*;

/// Apply CSE to the function body.  Returns `true` if any substitution was made.
pub fn apply_cse_pass(func: &mut PreHirFunction) -> bool {
    let mut interner = ExprInterner::default();
    let mut map = PureExprTable::default();
    let non_value_representatives = collect_non_value_representatives(func);
    cse_stmts(
        &mut func.body,
        &mut interner,
        &mut map,
        &non_value_representatives,
    )
}

fn collect_non_value_representatives(func: &PreHirFunction) -> HashSet<String> {
    func.locals
        .iter()
        .filter(|binding| {
            matches!(
                binding.origin,
                Some(
                    NirBindingOrigin::StackOffset(_)
                        | NirBindingOrigin::HomeSlot(_)
                        | NirBindingOrigin::OutgoingArgSlot(_)
                        | NirBindingOrigin::ReturnScaffold
                        | NirBindingOrigin::DerivedFromStackOffset(_)
                )
            )
        })
        .map(|binding| binding.name.clone())
        .collect()
}

fn is_cse_representative_name(name: &str, non_value_representatives: &HashSet<String>) -> bool {
    if non_value_representatives.contains(name) {
        return false;
    }
    !(name.starts_with("home_")
        || name.starts_with("local_")
        || name.starts_with("arg_out_")
        || name.starts_with("ret_scaffold_"))
}

/// Process a statement list with CSE.  `map` accumulates known expressions.
/// Returns `true` if any substitution was made.
fn cse_stmts(
    stmts: &mut Vec<PreHirStmt>,
    interner: &mut ExprInterner,
    map: &mut PureExprTable,
    non_value_representatives: &HashSet<String>,
) -> bool {
    let mut changed = false;
    for stmt in stmts.iter_mut() {
        if cse_stmt(stmt, interner, map, non_value_representatives) {
            changed = true;
        }
    }
    changed
}

fn cse_stmt(
    stmt: &mut PreHirStmt,
    interner: &mut ExprInterner,
    map: &mut PureExprTable,
    non_value_representatives: &HashSet<String>,
) -> bool {
    match stmt {
        PreHirStmt::Assign { lhs, rhs } => {
            // Try to substitute rhs with a known equivalent variable.
            let mut changed = false;
            if let PreHirLValue::Var(target) = lhs {
                map.invalidate_representative(interner, target);
                if let Some(key) = interner.intern_expr(rhs) {
                    if let Some(existing_sym) = map.get(key) {
                        // Replace rhs with Var(existing).
                        let existing_name = interner.sym_name(existing_sym);
                        if existing_name != *target {
                            *rhs = PreHirExpr::Var(existing_name.to_owned());
                            changed = true;
                        }
                    } else if is_cse_representative_name(target, non_value_representatives) {
                        // Record this expression → variable mapping.
                        let target_sym = interner.intern_sym(target);
                        map.insert(interner, key, target_sym);
                    }
                }
                // Invalidate any cached expression that uses this variable.
                map.invalidate_operand_var(interner, target.as_str());
                if expr_contains_call(rhs) {
                    map.clear();
                }
            } else {
                // Memory write — invalidate everything conservatively
                // (we can't know what a store through a pointer might alias).
                map.clear();
            }
            changed
        }
        // For branches: recurse with a fresh map clone (no propagation across arms).
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
        } => {
            if expr_contains_call(cond) {
                map.clear();
            }
            let mut then_map = map.clone();
            let mut else_map = map.clone();
            let mut changed = cse_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(then_body),
                interner,
                &mut then_map,
                non_value_representatives,
            );
            if cse_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(else_body),
                interner,
                &mut else_map,
                non_value_representatives,
            ) {
                changed = true;
            }
            // After the if, the map is cleared (join point — values may differ).
            map.clear();
            changed
        }
        PreHirStmt::While { body, .. } | PreHirStmt::DoWhile { body, .. } => {
            // Loop body: fresh map (loop may execute 0 or many times).
            let mut loop_map = PureExprTable::default();
            let changed = cse_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                interner,
                &mut loop_map,
                non_value_representatives,
            );
            // Any representative known before the loop may be clobbered by
            // a loop-carried assignment. Clearing is conservative, but it
            // prevents substituting a pre-loop representative after the loop
            // when that representative was mutated in the body.
            map.clear();
            changed
        }
        PreHirStmt::For {
            init, body, update, ..
        } => {
            let mut changed = false;
            if let Some(s) = init {
                if cse_stmt(s, interner, map, non_value_representatives) {
                    changed = true;
                }
            }
            let mut loop_map = PureExprTable::default();
            if cse_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
                interner,
                &mut loop_map,
                non_value_representatives,
            ) {
                changed = true;
            }
            if let Some(s) = update {
                let mut u_map = PureExprTable::default();
                if cse_stmt(s, interner, &mut u_map, non_value_representatives) {
                    changed = true;
                }
            }
            map.clear();
            changed
        }
        PreHirStmt::Switch {
            expr,
            cases,
            default,
        } => {
            if expr_contains_call(expr) {
                map.clear();
            }
            let mut changed = false;
            for case in cases.iter_mut() {
                let mut arm_map = map.clone();
                if cse_stmts(
                    std::rc::Rc::<Vec<PreHirStmt>>::make_mut(&mut case.body),
                    interner,
                    &mut arm_map,
                    non_value_representatives,
                ) {
                    changed = true;
                }
            }
            let mut def_map = map.clone();
            if cse_stmts(
                std::rc::Rc::<Vec<PreHirStmt>>::make_mut(default),
                interner,
                &mut def_map,
                non_value_representatives,
            ) {
                changed = true;
            }
            map.clear();
            changed
        }
        PreHirStmt::Block(body) => cse_stmts(
            std::rc::Rc::<Vec<PreHirStmt>>::make_mut(body),
            interner,
            map,
            non_value_representatives,
        ),
        PreHirStmt::Return(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Expr(_)
        | PreHirStmt::VaStart { .. } => {
            map.clear();
            false
        }
    }
}

fn expr_contains_call(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Call { .. } => true,
        PreHirExpr::Cast { expr: inner, .. }
        | PreHirExpr::Unary { expr: inner, .. }
        | PreHirExpr::Load { ptr: inner, .. }
        | PreHirExpr::PtrOffset { base: inner, .. }
        | PreHirExpr::FieldAccess { base: inner, .. }
        | PreHirExpr::AggregateCopy { src: inner, .. } => expr_contains_call(inner),
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => expr_contains_call(lhs) || expr_contains_call(rhs),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_contains_call(cond)
                || expr_contains_call(then_expr)
                || expr_contains_call(else_expr)
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // prelude via parent

    fn u32_ty() -> NirType {
        NirType::Int {
            bits: 32,
            signed: false,
        }
    }

    fn assign(lhs: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(lhs.to_owned()),
            rhs,
        }
    }

    fn local(name: &str, origin: NirBindingOrigin) -> PreHirBinding {
        PreHirBinding {
            name: name.to_owned(),
            ty: u32_ty(),
            surface_type_name: None,
            origin: Some(origin),
            initializer: None,
        }
    }

    #[test]
    fn stack_slots_do_not_become_cse_value_representatives() {
        let mut func = PreHirFunction {
            name: "cse_stack_slot_rep".to_owned(),
            int_param_offsets: Vec::new(),
            locals: vec![local("saved_param", NirBindingOrigin::HomeSlot(0))],
            body: vec![
                assign("saved_param", PreHirExpr::Var("param_1".to_owned())),
                assign("uVar19", PreHirExpr::Var("param_1".to_owned())),
            ],
            ..Default::default()
        };

        assert!(!apply_cse_pass(&mut func));
        let PreHirStmt::Assign { rhs, .. } = &func.body[1] else {
            panic!("expected second assignment");
        };
        assert!(matches!(rhs, PreHirExpr::Var(name) if name == "param_1"));
    }

    #[test]
    fn temp_representatives_still_drive_local_cse() {
        let mut func = PreHirFunction {
            name: "cse_temp_rep".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                assign(
                    "uVar1",
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(PreHirExpr::Var("param_1".to_owned())),
                        rhs: Box::new(PreHirExpr::Const(1, u32_ty())),
                        ty: u32_ty(),
                    },
                ),
                assign(
                    "uVar2",
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(PreHirExpr::Var("param_1".to_owned())),
                        rhs: Box::new(PreHirExpr::Const(1, u32_ty())),
                        ty: u32_ty(),
                    },
                ),
            ],
            ..Default::default()
        };

        assert!(apply_cse_pass(&mut func));
        let PreHirStmt::Assign { rhs, .. } = &func.body[1] else {
            panic!("expected second assignment");
        };
        assert!(matches!(rhs, PreHirExpr::Var(name) if name == "uVar1"));
    }

    #[test]
    fn loop_body_clobber_clears_outer_cse_representatives() {
        let mut func = PreHirFunction {
            name: "cse_loop_clobber".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                assign("uVar1", PreHirExpr::Var("param_1".to_owned())),
                PreHirStmt::DoWhile {
                    body: vec![assign(
                        "uVar1",
                        PreHirExpr::Binary {
                            op: PreHirBinaryOp::Add,
                            lhs: Box::new(PreHirExpr::Var("uVar1".to_owned())),
                            rhs: Box::new(PreHirExpr::Const(1, u32_ty())),
                            ty: u32_ty(),
                        },
                    )]
                    .into(),
                    cond: PreHirExpr::Var("cond".to_owned()),
                },
                assign("uVar2", PreHirExpr::Var("param_1".to_owned())),
            ],
            ..Default::default()
        };

        assert!(!apply_cse_pass(&mut func));
        let PreHirStmt::Assign { rhs, .. } = &func.body[2] else {
            panic!("expected post-loop assignment");
        };
        assert!(matches!(rhs, PreHirExpr::Var(name) if name == "param_1"));
    }

    #[test]
    fn redefining_representative_invalidates_cse_map_entry() {
        let mut func = PreHirFunction {
            name: "cse_representative_redef".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                assign("uVar1", PreHirExpr::Var("param_1".to_owned())),
                assign(
                    "uVar1",
                    PreHirExpr::Binary {
                        op: PreHirBinaryOp::Add,
                        lhs: Box::new(PreHirExpr::Var("uVar1".to_owned())),
                        rhs: Box::new(PreHirExpr::Const(1, u32_ty())),
                        ty: u32_ty(),
                    },
                ),
                assign("uVar2", PreHirExpr::Var("param_1".to_owned())),
            ],
            ..Default::default()
        };

        assert!(!apply_cse_pass(&mut func));
        let PreHirStmt::Assign { rhs, .. } = &func.body[2] else {
            panic!("expected final assignment");
        };
        assert!(matches!(rhs, PreHirExpr::Var(name) if name == "param_1"));
    }

    #[test]
    fn label_goto_and_call_expr_clear_cse_map() {
        let mut func = PreHirFunction {
            name: "cse_barriers".to_owned(),
            int_param_offsets: Vec::new(),
            body: vec![
                assign("uVar1", PreHirExpr::Var("param_1".to_owned())),
                PreHirStmt::Label("L1".to_owned()),
                assign("uVar2", PreHirExpr::Var("param_1".to_owned())),
                PreHirStmt::Goto("L2".to_owned()),
                assign("uVar3", PreHirExpr::Var("param_1".to_owned())),
                PreHirStmt::Expr(PreHirExpr::Call {
                    origin: None,
                    target: "mutate".to_owned(),
                    args: vec![PreHirExpr::AddressOfLocal("uVar3".to_owned())],
                    ty: NirType::Unknown,
                }),
                assign("uVar4", PreHirExpr::Var("param_1".to_owned())),
            ],
            ..Default::default()
        };

        assert!(!apply_cse_pass(&mut func));
        for idx in [2, 4, 6] {
            let PreHirStmt::Assign { rhs, .. } = &func.body[idx] else {
                panic!("expected assignment at idx {idx}");
            };
            assert!(
                matches!(rhs, PreHirExpr::Var(name) if name == "param_1"),
                "stmt {idx} should retain param_1, got {rhs:?}"
            );
        }
    }
}
