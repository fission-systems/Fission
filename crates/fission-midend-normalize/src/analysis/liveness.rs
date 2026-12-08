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
    fn record_use(&mut self, name: &str) {
        if (self.may_diverge || !self.must_definitions.contains(name))
            && !self.uses_before_definition.contains(name)
        {
            self.uses_before_definition.insert(name.to_owned());
        }
    }

    fn apply_stmt_into(&mut self, stmt: &PreHirStmt) {
        if !self.may_fall_through {
            return;
        }
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                visit_lvalue_reads(lhs, &mut |name| self.record_use(name));
                visit_expr_vars(rhs, &mut |name| self.record_use(name));
                if let PreHirLValue::Var(name) = lhs
                    && !self.may_diverge
                    && !self.must_definitions.contains(name)
                {
                    self.must_definitions.insert(name.clone());
                }
            }
            PreHirStmt::Expr(expr, _) => {
                visit_expr_vars(expr, &mut |name| self.record_use(name));
            }
            PreHirStmt::Return(Some(expr), _) => {
                visit_expr_vars(expr, &mut |name| self.record_use(name));
                self.may_diverge = true;
                self.may_fall_through = false;
                self.must_definitions.clear();
            }
            PreHirStmt::VaStart { va_list, .. } => {
                visit_expr_vars(va_list, &mut |name| self.record_use(name));
            }
            PreHirStmt::Return(None, _) => {
                self.may_diverge = true;
                self.may_fall_through = false;
                self.must_definitions.clear();
            }
            PreHirStmt::Goto(_) | PreHirStmt::Break | PreHirStmt::Continue => {
                self.may_diverge = true;
                self.must_definitions.clear();
            }
            PreHirStmt::Label(_) => {}
            PreHirStmt::Block(body) => self.apply_stmts_into(body),
            _ => {
                let next = Self::for_stmt(stmt);
                let combined = std::mem::take(self).then(next);
                *self = combined;
            }
        }
    }

    fn apply_stmts_into(&mut self, stmts: &[PreHirStmt]) {
        for stmt in stmts {
            if !self.may_fall_through {
                break;
            }
            self.apply_stmt_into(stmt);
        }
    }

    pub fn for_stmt(stmt: &PreHirStmt) -> Self {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                let mut uses = HashSet::default();
                visit_lvalue_reads(lhs, &mut |name| {
                    if !uses.contains(name) {
                        uses.insert(name.to_owned());
                    }
                });
                visit_expr_vars(rhs, &mut |name| {
                    if !uses.contains(name) {
                        uses.insert(name.to_owned());
                    }
                });
                let must_definitions = match lhs {
                    PreHirLValue::Var(name) => {
                        let mut defs = HashSet::default();
                        defs.insert(name.clone());
                        defs
                    }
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
                let mut transfer = Self::for_stmts(body);
                visit_expr_vars(cond, &mut |name| {
                    if !transfer.uses_before_definition.contains(name) {
                        transfer.uses_before_definition.insert(name.to_owned());
                    }
                });
                transfer.must_definitions.clear();
                transfer.may_fall_through = true;
                transfer
            }
            PreHirStmt::DoWhile { body, cond, .. } => {
                let mut body_transfer = Self::for_stmts(body);
                if body_transfer.may_fall_through {
                    visit_expr_vars(cond, &mut |name| body_transfer.record_use(name));
                }
                body_transfer
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                let transfer = init.as_deref().map(Self::for_stmt).unwrap_or_default();
                let body_transfer = Self::for_stmts(body);
                let mut loop_uses = body_transfer.uses_before_definition;
                if let Some(cond) = cond {
                    visit_expr_vars(cond, &mut |name| {
                        if !loop_uses.contains(name) {
                            loop_uses.insert(name.to_owned());
                        }
                    });
                }
                if let Some(update) = update {
                    for name in Self::for_stmt(update).uses_before_definition {
                        loop_uses.insert(name);
                    }
                }
                transfer.then(Self {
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
        let (mut uses, other_uses) = if then_transfer.uses_before_definition.len()
            >= else_transfer.uses_before_definition.len()
        {
            (
                then_transfer.uses_before_definition,
                else_transfer.uses_before_definition,
            )
        } else {
            (
                else_transfer.uses_before_definition,
                then_transfer.uses_before_definition,
            )
        };
        visit_expr_vars(cond, &mut |name| {
            if !uses.contains(name) {
                uses.insert(name.to_owned());
            }
        });
        uses.extend(other_uses);
        let must_definitions = match (
            then_transfer.may_fall_through,
            else_transfer.may_fall_through,
        ) {
            (true, true) => {
                let (mut smaller, larger) = if then_transfer.must_definitions.len()
                    <= else_transfer.must_definitions.len()
                {
                    (
                        then_transfer.must_definitions,
                        else_transfer.must_definitions,
                    )
                } else {
                    (
                        else_transfer.must_definitions,
                        then_transfer.must_definitions,
                    )
                };
                smaller.retain(|name| larger.contains(name));
                smaller
            }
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
        visit_expr_vars(expr, &mut |name| {
            if !uses.contains(name) {
                uses.insert(name.to_owned());
            }
        });
        let mut may_diverge = false;
        let mut may_fall_through = false;
        let mut must_definitions: Option<HashSet<String>> = None;
        for arm in arms {
            if arm.uses_before_definition.len() > uses.len() {
                let mut merged = arm.uses_before_definition;
                merged.extend(uses);
                uses = merged;
            } else {
                uses.extend(arm.uses_before_definition);
            }
            may_diverge |= arm.may_diverge;
            if arm.may_fall_through {
                may_fall_through = true;
                must_definitions = Some(match must_definitions {
                    None => arm.must_definitions,
                    Some(mut left) => {
                        left.retain(|name| arm.must_definitions.contains(name));
                        left
                    }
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
        let mut out = Self::default();
        out.apply_stmts_into(stmts);
        out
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

    fn then(mut self, next: Self) -> Self {
        if !self.may_fall_through {
            return self;
        }
        if self.may_diverge {
            self.uses_before_definition
                .extend(next.uses_before_definition);
        } else {
            for name in next.uses_before_definition {
                if !self.must_definitions.contains(&name) {
                    self.uses_before_definition.insert(name);
                }
            }
        }
        if self.may_diverge || next.may_diverge {
            self.must_definitions.clear();
        } else {
            self.must_definitions.extend(next.must_definitions);
        }
        self.may_diverge |= next.may_diverge;
        self.may_fall_through &= next.may_fall_through;
        self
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

fn visit_expr_vars<'a>(expr: &'a PreHirExpr, visit: &mut impl FnMut(&'a str)) {
    match expr {
        PreHirExpr::Var(name) => visit(name),
        PreHirExpr::Const(_, _)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_) => {}
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. } => visit_expr_vars(expr, visit),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            visit_expr_vars(lhs, visit);
            visit_expr_vars(rhs, visit);
        }
        PreHirExpr::Index { base, index, .. } => {
            visit_expr_vars(base, visit);
            visit_expr_vars(index, visit);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            visit_expr_vars(cond, visit);
            visit_expr_vars(then_expr, visit);
            visit_expr_vars(else_expr, visit);
        }
        PreHirExpr::Call { args, .. } => {
            for arg in args {
                visit_expr_vars(arg, visit);
            }
        }
    }
}

fn visit_lvalue_reads<'a>(lhs: &'a PreHirLValue, visit: &mut impl FnMut(&'a str)) {
    match lhs {
        PreHirLValue::Var(_) => {}
        PreHirLValue::Deref { ptr, .. } => visit_expr_vars(ptr, visit),
        PreHirLValue::Index { base, index, .. } => {
            visit_expr_vars(base, visit);
            visit_expr_vars(index, visit);
        }
        PreHirLValue::FieldAccess { base, .. } => visit_expr_vars(base, visit),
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

    #[test]
    fn in_place_stmts_fold_matches_do_while_for_and_killed_uses() {
        let do_while = PreHirStmt::DoWhile {
            origin: Default::default(),
            body: vec![
                assign("acc", var("seed")),
                PreHirStmt::Expr(var("acc"), Default::default()),
            ]
            .into(),
            cond: lt("acc", "limit"),
        };
        let t_do = LivenessTransfer::for_stmts(&[do_while]);
        assert!(t_do.uses_before_definition().any(|v| v == "seed"));
        assert!(!t_do.uses_before_definition().any(|v| v == "acc"));
        assert!(t_do.uses_before_definition().any(|v| v == "limit"));

        let for_stmt = PreHirStmt::For {
            origin: Default::default(),
            init: Some(Box::new(assign("i", var("start")))),
            cond: Some(lt("i", "n")),
            update: Some(Box::new(assign("i", var("next_i")))),
            body: vec![PreHirStmt::Expr(var("i"), Default::default())].into(),
        };
        let t_for = LivenessTransfer::for_stmts(&[for_stmt]);
        assert!(t_for.uses_before_definition().any(|v| v == "start"));
        assert!(t_for.uses_before_definition().any(|v| v == "next_i"));
        assert!(t_for.uses_before_definition().any(|v| v == "n"));
        assert!(!t_for.uses_before_definition().any(|v| v == "i"));
    }
}
