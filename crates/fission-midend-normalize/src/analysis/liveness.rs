//! Composable backward-liveness summaries for structured HIR statements.

use crate::HashSet;
use crate::analysis::defuse::collect_expr_vars;
use fission_midend_prehir::{PreHirExpr, PreHirLValue, PreHirStmt};

/// Transfer summary for structured backward liveness.
///
/// The fields remain private so callers cannot manufacture a proof by combining
/// unrelated name sets. Summaries are built from HIR structure and composed in
/// execution order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LivenessTransfer {
    uses_before_definition: HashSet<String>,
    must_definitions: HashSet<String>,
    may_diverge: bool,
    may_fall_through: bool,
}

impl Default for LivenessTransfer {
    fn default() -> Self {
        Self {
            uses_before_definition: HashSet::default(),
            must_definitions: HashSet::default(),
            may_diverge: false,
            may_fall_through: true,
        }
    }
}

impl LivenessTransfer {
    pub fn for_stmt(stmt: &PreHirStmt) -> Self {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                let mut uses = HashSet::default();
                collect_lvalue_reads(lhs, &mut uses);
                collect_expr_vars(rhs, &mut uses);
                let must_definitions = match lhs {
                    PreHirLValue::Var(name) => [name.clone()].into_iter().collect::<HashSet<_>>(),
                    _ => HashSet::default(),
                };
                Self {
                    uses_before_definition: uses,
                    must_definitions,
                    ..Self::default()
                }
            }
            PreHirStmt::Expr(expr, _) => {
                let mut uses = HashSet::default();
                collect_expr_vars(expr, &mut uses);
                Self {
                    uses_before_definition: uses,
                    ..Self::default()
                }
            }
            PreHirStmt::Return(Some(expr), _) => {
                let mut uses = HashSet::default();
                collect_expr_vars(expr, &mut uses);
                Self {
                    uses_before_definition: uses,
                    may_diverge: true,
                    may_fall_through: false,
                    ..Self::default()
                }
            }
            PreHirStmt::VaStart { va_list, .. } => {
                let mut uses = HashSet::default();
                collect_expr_vars(va_list, &mut uses);
                Self {
                    uses_before_definition: uses,
                    ..Self::default()
                }
            }
            PreHirStmt::Return(None, _) => Self {
                may_diverge: true,
                may_fall_through: false,
                ..Self::default()
            },
            PreHirStmt::Goto(_) | PreHirStmt::Break | PreHirStmt::Continue => Self {
                may_diverge: true,
                ..Self::default()
            },
            PreHirStmt::Label(_) => Self::default(),
            PreHirStmt::Block(body) => Self::for_stmts(body),
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let then_transfer = Self::for_stmts(then_body);
                let else_transfer = Self::for_stmts(else_body);
                Self::for_if_parts(cond, then_transfer, else_transfer)
            }
            PreHirStmt::While { cond, body, .. } => {
                let mut uses = HashSet::default();
                collect_expr_vars(cond, &mut uses);
                let body_transfer = Self::for_stmts(body);
                uses.extend(body_transfer.uses_before_definition);
                Self {
                    uses_before_definition: uses,
                    must_definitions: HashSet::default(),
                    may_diverge: body_transfer.may_diverge,
                    may_fall_through: true,
                }
            }
            PreHirStmt::DoWhile { body, cond, .. } => {
                let body_transfer = Self::for_stmts(body);
                let mut cond_uses = HashSet::default();
                collect_expr_vars(cond, &mut cond_uses);
                body_transfer.then(Self {
                    uses_before_definition: cond_uses,
                    must_definitions: HashSet::default(),
                    may_diverge: false,
                    may_fall_through: true,
                })
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                let init_transfer = init.as_deref().map(Self::for_stmt).unwrap_or_default();
                let mut loop_uses = HashSet::default();
                if let Some(cond) = cond {
                    collect_expr_vars(cond, &mut loop_uses);
                }
                let body_transfer = Self::for_stmts(body);
                loop_uses.extend(body_transfer.uses_before_definition);
                if let Some(update) = update {
                    loop_uses.extend(Self::for_stmt(update).uses_before_definition);
                }
                init_transfer.then(Self {
                    uses_before_definition: loop_uses,
                    must_definitions: HashSet::default(),
                    may_diverge: body_transfer.may_diverge,
                    may_fall_through: true,
                })
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                let mut arms: Vec<Self> = Vec::with_capacity(cases.len() + 1);
                for case in cases {
                    arms.push(Self::for_stmts(&case.body));
                }
                arms.push(Self::for_stmts(default));
                Self::for_switch_parts(expr, arms)
            }
        }
    }

    pub(crate) fn for_if_parts(
        cond: &PreHirExpr,
        then_transfer: Self,
        else_transfer: Self,
    ) -> Self {
        let mut uses = HashSet::default();
        collect_expr_vars(cond, &mut uses);
        uses.extend(then_transfer.uses_before_definition);
        uses.extend(else_transfer.uses_before_definition);
        let must_definitions = match (
            then_transfer.may_fall_through,
            else_transfer.may_fall_through,
        ) {
            (true, true) => then_transfer
                .must_definitions
                .intersection(&else_transfer.must_definitions)
                .cloned()
                .collect(),
            (true, false) => then_transfer.must_definitions,
            (false, true) => else_transfer.must_definitions,
            (false, false) => HashSet::default(),
        };
        Self {
            uses_before_definition: uses,
            must_definitions,
            may_diverge: then_transfer.may_diverge || else_transfer.may_diverge,
            may_fall_through: then_transfer.may_fall_through || else_transfer.may_fall_through,
        }
    }

    pub(crate) fn for_switch_parts(expr: &PreHirExpr, arms: Vec<Self>) -> Self {
        let mut uses = HashSet::default();
        collect_expr_vars(expr, &mut uses);
        let mut may_diverge = false;
        let mut may_fall_through = false;
        let mut must_definitions: Option<HashSet<String>> = None;
        for arm in arms {
            uses.extend(arm.uses_before_definition);
            may_diverge |= arm.may_diverge;
            if arm.may_fall_through {
                may_fall_through = true;
                must_definitions = Some(match must_definitions {
                    None => arm.must_definitions,
                    Some(left) => left.intersection(&arm.must_definitions).cloned().collect(),
                });
            }
        }
        Self {
            uses_before_definition: uses,
            must_definitions: must_definitions.unwrap_or_default(),
            may_diverge,
            may_fall_through,
        }
    }

    pub(crate) fn compose_all(transfers: impl IntoIterator<Item = Self>) -> Self {
        transfers.into_iter().fold(Self::default(), Self::then)
    }

    pub fn for_stmts(stmts: &[PreHirStmt]) -> Self {
        Self::compose_all(stmts.iter().map(Self::for_stmt))
    }

    pub fn uses_before_definition(&self) -> impl Iterator<Item = &str> {
        self.uses_before_definition.iter().map(String::as_str)
    }

    pub(crate) fn may_fall_through(&self) -> bool {
        self.may_fall_through
    }

    /// Update `live` in-place from live-out to live-in across this transfer.
    pub(crate) fn apply_live_in(&self, live: &mut HashSet<String>) {
        if !self.may_fall_through {
            live.clear();
        } else if !self.may_diverge && !self.must_definitions.is_empty() {
            live.retain(|var| !self.must_definitions.contains(var));
        }
        live.extend(self.uses_before_definition.iter().cloned());
    }

    /// Apply this transfer to a known live-out set.
    pub(crate) fn live_in_from(&self, live_out: &HashSet<String>) -> HashSet<String> {
        let mut live_in = self.uses_before_definition.clone();
        if !self.may_fall_through {
            return live_in;
        }
        if self.may_diverge {
            live_in.extend(live_out.iter().cloned());
        } else {
            live_in.extend(live_out.difference(&self.must_definitions).cloned());
        }
        live_in
    }

    fn then(self, next: Self) -> Self {
        if !self.may_fall_through {
            return self;
        }
        let mut uses = self.uses_before_definition;
        if self.may_diverge {
            uses.extend(next.uses_before_definition);
        } else {
            uses.extend(
                next.uses_before_definition
                    .difference(&self.must_definitions)
                    .cloned(),
            );
        }
        let must_definitions = if self.may_diverge || next.may_diverge {
            HashSet::default()
        } else {
            let mut merged = self.must_definitions;
            merged.extend(next.must_definitions);
            merged
        };
        Self {
            uses_before_definition: uses,
            must_definitions,
            may_diverge: self.may_diverge || next.may_diverge,
            may_fall_through: self.may_fall_through && next.may_fall_through,
        }
    }
}

pub(crate) fn stmts_may_fall_through(stmts: &[PreHirStmt]) -> bool {
    stmts.iter().all(stmt_may_fall_through)
}

fn stmt_may_fall_through(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Return(_, _) => false,
        PreHirStmt::Block(body) => stmts_may_fall_through(body),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => stmts_may_fall_through(then_body) || stmts_may_fall_through(else_body),
        PreHirStmt::Switch { cases, default, .. } => {
            cases.iter().any(|c| stmts_may_fall_through(&c.body)) || stmts_may_fall_through(default)
        }
        PreHirStmt::Assign { .. }
        | PreHirStmt::Expr(_, _)
        | PreHirStmt::VaStart { .. }
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue
        | PreHirStmt::Label(_)
        | PreHirStmt::While { .. }
        | PreHirStmt::DoWhile { .. }
        | PreHirStmt::For { .. } => true,
    }
}

fn collect_lvalue_reads(lhs: &PreHirLValue, out: &mut HashSet<String>) {
    match lhs {
        PreHirLValue::Var(_) => {}
        PreHirLValue::Deref { ptr, .. } => collect_expr_vars(ptr, out),
        PreHirLValue::Index { base, index, .. } => {
            collect_expr_vars(base, out);
            collect_expr_vars(index, out);
        }
        PreHirLValue::FieldAccess { base, .. } => collect_expr_vars(base, out),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // prelude via parent
    use fission_midend_core::NirType;
    use fission_midend_prehir::{PreHirBinaryOp, PreHirSwitchCase};

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.to_string())
    }

    fn assign(name: &str, rhs: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.to_string()),
            rhs,
        }
    }

    fn lt(lhs: &str, rhs: &str) -> PreHirExpr {
        PreHirExpr::Binary {
            op: PreHirBinaryOp::Lt,
            lhs: Box::new(var(lhs)),
            rhs: Box::new(var(rhs)),
            ty: NirType::Bool,
        }
    }

    #[test]
    fn inner_definition_hides_structured_use_from_entry() {
        let stmt = PreHirStmt::While {
            origin: Default::default(),
            cond: PreHirExpr::Const(1, NirType::Bool),
            body: vec![
                assign("cf", lt("value", "limit")),
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: var("cf"),
                    then_body: Vec::new().into(),
                    else_body: Vec::new().into(),
                },
            ]
            .into(),
        };

        let transfer = LivenessTransfer::for_stmt(&stmt);
        assert!(!transfer.uses_before_definition().any(|name| name == "cf"));
    }

    #[test]
    fn structured_use_before_definition_remains_live_in() {
        let stmt = PreHirStmt::While {
            origin: Default::default(),
            cond: PreHirExpr::Const(1, NirType::Bool),
            body: vec![
                PreHirStmt::If {
                    origin: Default::default(),
                    cond: var("cf"),
                    then_body: Vec::new().into(),
                    else_body: Vec::new().into(),
                },
                assign("cf", lt("value", "limit")),
            ]
            .into(),
        };

        let transfer = LivenessTransfer::for_stmt(&stmt);
        assert!(transfer.uses_before_definition().any(|name| name == "cf"));
    }

    #[test]
    fn returning_if_arms_stop_liveness_before_unreachable_tail() {
        let stmt = PreHirStmt::If {
            origin: Default::default(),
            cond: var("condition"),
            then_body: vec![PreHirStmt::Return(
                Some(var("then_value")),
                Default::default(),
            )]
            .into(),
            else_body: vec![PreHirStmt::Return(
                Some(var("else_value")),
                Default::default(),
            )]
            .into(),
        };
        let transfer = LivenessTransfer::for_stmts(&[
            stmt,
            PreHirStmt::Return(Some(var("unreachable_value")), Default::default()),
        ]);
        let live_out = ["after".to_string()].into_iter().collect();
        let live_in = transfer.live_in_from(&live_out);

        assert!(!transfer.may_fall_through());
        assert!(
            transfer
                .uses_before_definition()
                .any(|name| name == "then_value")
        );
        assert!(
            transfer
                .uses_before_definition()
                .any(|name| name == "else_value")
        );
        assert!(
            !transfer
                .uses_before_definition()
                .any(|name| name == "unreachable_value")
        );
        assert!(!live_in.contains("after"));
    }

    #[test]
    fn returning_branch_keeps_live_out_for_fallthrough_sibling() {
        let stmt = PreHirStmt::If {
            origin: Default::default(),
            cond: var("condition"),
            then_body: vec![PreHirStmt::Return(
                Some(var("return_value")),
                Default::default(),
            )]
            .into(),
            else_body: Vec::new().into(),
        };
        let transfer = LivenessTransfer::for_stmt(&stmt);
        let live_out = ["after".to_string()].into_iter().collect();
        let live_in = transfer.live_in_from(&live_out);

        assert!(transfer.may_fall_through());
        assert!(live_in.contains("after"));
        assert!(live_in.contains("return_value"));
    }

    #[test]
    fn apply_live_in_tracks_switch_fallthrough_and_terminal_arms() {
        let switch_stmt = PreHirStmt::Switch {
            origin: Default::default(),
            expr: var("tag"),
            cases: vec![
                PreHirSwitchCase {
                    values: vec![0],
                    body: vec![PreHirStmt::Return(
                        Some(var("ret_arm_read")),
                        Default::default(),
                    )]
                    .into(),
                },
                PreHirSwitchCase {
                    values: vec![1],
                    body: vec![PreHirStmt::Block(
                        vec![assign("x", var("case1_read"))].into(),
                    )]
                    .into(),
                },
            ],
            default: vec![assign("x", var("default_read"))].into(),
        };

        let transfer = LivenessTransfer::for_stmts(&[switch_stmt]);
        let mut live = ["x".to_string(), "after".to_string()].into_iter().collect();
        transfer.apply_live_in(&mut live);

        assert!(transfer.may_fall_through());
        assert!(live.contains("tag"));
        assert!(live.contains("ret_arm_read"));
        assert!(live.contains("case1_read"));
        assert!(live.contains("default_read"));
        assert!(live.contains("after"));
        // Conservative on returning arms (`may_diverge`): must_definitions are not killed.
        assert!(live.contains("x"));

        let pure_if = PreHirStmt::If {
            origin: Default::default(),
            cond: var("flag"),
            then_body: vec![assign("x", var("then_read"))].into(),
            else_body: vec![PreHirStmt::Block(
                vec![assign("x", var("else_read"))].into(),
            )]
            .into(),
        };
        let if_transfer = LivenessTransfer::for_stmts(&[pure_if]);
        let mut live_if = ["x".to_string(), "after".to_string()].into_iter().collect();
        if_transfer.apply_live_in(&mut live_if);
        assert!(if_transfer.may_fall_through());
        assert!(live_if.contains("flag"));
        assert!(live_if.contains("then_read"));
        assert!(live_if.contains("else_read"));
        assert!(live_if.contains("after"));
        assert!(!live_if.contains("x"));
    }
}
