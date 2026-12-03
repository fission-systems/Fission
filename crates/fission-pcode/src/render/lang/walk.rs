//! Language-neutral lowering of the structured tree for the non-C emitters.
//!
//! The C printer leans on C's own scoping: an unlabeled `break` leaves the
//! innermost loop *or switch*, `continue` the innermost loop, a case that does
//! not end in `break` falls into the next one. Other languages draw those
//! lines differently (Rust's `match` has no `break` at all; Go's `switch`
//! never falls through by default), so this lowering makes every one of them
//! explicit once, and each emitter only has to spell it:
//!
//! - every loop and switch gets a [`ScopeId`], and every `break` / `continue`
//!   names the scope it leaves;
//! - a switch case records whether it falls into the next case, instead of
//!   ending in a `goto` to that case's label (or the fall-through sentinel);
//! - labels no `goto` names any more are dropped, so a language that rejects
//!   unused labels (Go) never sees one.
//!
//! The lowering moves no statement and duplicates none: each HIR statement and
//! expression appears exactly once in the result, in the same order.

use super::super::{HirExpr, HirLValue, HirStmt, SWITCH_FALLTHROUGH_SENTINEL};
use std::collections::HashSet;

/// Identity of a loop or switch that `break` / `continue` can name.
pub(crate) type ScopeId = usize;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum LoopKind {
    /// `while (cond) body`
    While(HirExpr),
    /// `do body while (cond)`; `continue` goes to the condition.
    DoWhile(HirExpr),
    /// `for (init; cond; update) body`; `continue` goes to `update`.
    For {
        init: Vec<Stmt>,
        cond: Option<HirExpr>,
        update: Vec<Stmt>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Case {
    pub values: Vec<i64>,
    pub body: Vec<Stmt>,
    /// Control continues into the next clause's body when this one ends.
    pub falls_through: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Stmt {
    Assign {
        lhs: HirLValue,
        rhs: HirExpr,
    },
    Expr(HirExpr),
    VaStart {
        va_list: HirExpr,
        last_named_param: String,
    },
    Return(Option<HirExpr>),
    If {
        cond: HirExpr,
        then_body: Vec<Stmt>,
        else_body: Vec<Stmt>,
    },
    Loop {
        id: ScopeId,
        kind: LoopKind,
        body: Vec<Stmt>,
    },
    /// Cases in source order, then the default clause (if any) last.
    Switch {
        id: ScopeId,
        expr: HirExpr,
        cases: Vec<Case>,
        default: Option<Vec<Stmt>>,
    },
    Block(Vec<Stmt>),
    /// Leave the loop or switch `id`.
    Break(ScopeId),
    /// Start the next iteration of loop `id` (through its condition or update).
    Continue(ScopeId),
    Label(String),
    Goto(String),
    /// A `break` or `continue` with no enclosing loop or switch. Invalid in C
    /// as well; kept so the emitter can say so instead of dropping it.
    StrayJump(&'static str),
}

/// The lowered body of one function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Lowered {
    pub body: Vec<Stmt>,
    /// One past the largest [`ScopeId`] handed out.
    pub scope_count: usize,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScopeKind {
    Loop,
    Switch,
}

/// Lower a function body. See the module docs for what changes.
pub(crate) fn lower(body: &[HirStmt]) -> Lowered {
    let mut lowering = Lowering {
        next_id: 0,
        scopes: Vec::new(),
    };
    let mut lowered = lowering.body(body);
    let mut targets = HashSet::new();
    collect_goto_targets(&lowered, &mut targets);
    drop_untargeted_labels(&mut lowered, &targets);
    Lowered {
        body: lowered,
        scope_count: lowering.next_id,
    }
}

struct Lowering {
    next_id: ScopeId,
    scopes: Vec<(ScopeId, ScopeKind)>,
}

impl Lowering {
    fn body(&mut self, stmts: &[HirStmt]) -> Vec<Stmt> {
        let mut out = Vec::with_capacity(stmts.len());
        for stmt in stmts {
            self.stmt(stmt, &mut out);
        }
        out
    }

    fn fresh(&mut self) -> ScopeId {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    fn scoped<T>(&mut self, kind: ScopeKind, f: impl FnOnce(&mut Self, ScopeId) -> T) -> T {
        let id = self.fresh();
        self.scopes.push((id, kind));
        let result = f(self, id);
        self.scopes.pop();
        result
    }

    fn stmt(&mut self, stmt: &HirStmt, out: &mut Vec<Stmt>) {
        match stmt {
            HirStmt::Assign { lhs, rhs, .. } => out.push(Stmt::Assign {
                lhs: lhs.clone(),
                rhs: rhs.clone(),
            }),
            HirStmt::Expr(expr, _) => out.push(Stmt::Expr(expr.clone())),
            HirStmt::VaStart {
                va_list,
                last_named_param,
            } => out.push(Stmt::VaStart {
                va_list: va_list.clone(),
                last_named_param: last_named_param.clone(),
            }),
            HirStmt::Return(value, _) => out.push(Stmt::Return(value.clone())),
            HirStmt::Block(body) => out.push(Stmt::Block(self.body(body))),
            HirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => out.push(Stmt::If {
                cond: cond.clone(),
                then_body: self.body(then_body),
                else_body: self.body(else_body),
            }),
            HirStmt::While { cond, body, .. } => {
                let (id, body) = self.scoped(ScopeKind::Loop, |this, id| (id, this.body(body)));
                out.push(Stmt::Loop {
                    id,
                    kind: LoopKind::While(cond.clone()),
                    body,
                });
            }
            HirStmt::DoWhile { body, cond, .. } => {
                let (id, body) = self.scoped(ScopeKind::Loop, |this, id| (id, this.body(body)));
                out.push(Stmt::Loop {
                    id,
                    kind: LoopKind::DoWhile(cond.clone()),
                    body,
                });
            }
            HirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                // `init` runs once, before the loop exists; `update` runs as
                // part of each iteration.
                let init = init
                    .as_deref()
                    .map(|init| self.body(std::slice::from_ref(init)))
                    .unwrap_or_default();
                let (id, body, update) = self.scoped(ScopeKind::Loop, |this, id| {
                    let body = this.body(body);
                    let update = update
                        .as_deref()
                        .map(|update| this.body(std::slice::from_ref(update)))
                        .unwrap_or_default();
                    (id, body, update)
                });
                out.push(Stmt::Loop {
                    id,
                    kind: LoopKind::For {
                        init,
                        cond: cond.clone(),
                        update,
                    },
                    body,
                });
            }
            HirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                let lowered = self.scoped(ScopeKind::Switch, |this, id| {
                    let mut lowered_cases = Vec::with_capacity(cases.len());
                    for (index, case) in cases.iter().enumerate() {
                        let next = match cases.get(index + 1) {
                            Some(next) => Some(leading_label(&next.body)),
                            None => (!default.is_empty()).then(|| leading_label(default)),
                        };
                        let (body, falls_through) = this.case_body(&case.body, next);
                        lowered_cases.push(Case {
                            values: case.values.clone(),
                            body,
                            falls_through,
                        });
                    }
                    let default = (!default.is_empty()).then(|| {
                        // The default clause is printed last, so nothing
                        // follows it to fall into: a trailing fall-through
                        // jump leaves the switch, as in the C print.
                        this.case_body(default, None).0
                    });
                    Stmt::Switch {
                        id,
                        expr: expr.clone(),
                        cases: lowered_cases,
                        default,
                    }
                });
                out.push(lowered);
            }
            HirStmt::Label(label) => out.push(Stmt::Label(label.clone())),
            HirStmt::Goto(label) if label == SWITCH_FALLTHROUGH_SENTINEL => {
                // Outside a case's last position the sentinel is only a
                // comment in the C print; it transfers nothing.
            }
            HirStmt::Goto(label) => out.push(Stmt::Goto(label.clone())),
            HirStmt::Break => out.push(match self.scopes.last() {
                Some((id, _)) => Stmt::Break(*id),
                None => Stmt::StrayJump("break"),
            }),
            HirStmt::Continue => out.push(
                match self
                    .scopes
                    .iter()
                    .rev()
                    .find(|(_, kind)| *kind == ScopeKind::Loop)
                {
                    Some((id, _)) => Stmt::Continue(*id),
                    None => Stmt::StrayJump("continue"),
                },
            ),
        }
    }

    /// A case body, and whether it falls into the next clause.
    ///
    /// The C print treats a case whose last statement is a `goto` to the next
    /// clause's leading label (or the fall-through sentinel) as falling
    /// through; every other case leaves the switch at its end.
    ///
    /// `next` is `None` when no clause follows, and otherwise the following
    /// clause's leading label, if it has one. A trailing sentinel with no
    /// clause after it has nowhere to fall: control leaves the switch.
    fn case_body(&mut self, body: &[HirStmt], next: Option<Option<&str>>) -> (Vec<Stmt>, bool) {
        let trailing_jump = match body.last() {
            Some(HirStmt::Goto(label)) => {
                label == SWITCH_FALLTHROUGH_SENTINEL
                    || next.flatten().is_some_and(|next| next == label)
            }
            _ => false,
        };
        let kept = if trailing_jump {
            &body[..body.len() - 1]
        } else {
            body
        };
        (self.body(kept), trailing_jump && next.is_some())
    }
}

fn leading_label(body: &[HirStmt]) -> Option<&str> {
    match body.first() {
        Some(HirStmt::Label(label)) => Some(label.as_str()),
        _ => None,
    }
}

/// Every label a `goto` in `body` names.
pub(crate) fn collect_goto_targets(body: &[Stmt], out: &mut HashSet<String>) {
    for_each_stmt(body, &mut |stmt| {
        if let Stmt::Goto(label) = stmt {
            out.insert(label.clone());
        }
    });
}

/// Visit every statement in `body`, nested bodies included, in source order.
pub(crate) fn for_each_stmt(body: &[Stmt], visit: &mut impl FnMut(&Stmt)) {
    for stmt in body {
        visit(stmt);
        match stmt {
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                for_each_stmt(then_body, visit);
                for_each_stmt(else_body, visit);
            }
            Stmt::Loop { kind, body, .. } => {
                if let LoopKind::For { init, update, .. } = kind {
                    for_each_stmt(init, visit);
                    for_each_stmt(update, visit);
                }
                for_each_stmt(body, visit);
            }
            Stmt::Switch { cases, default, .. } => {
                for case in cases {
                    for_each_stmt(&case.body, visit);
                }
                if let Some(default) = default {
                    for_each_stmt(default, visit);
                }
            }
            Stmt::Block(body) => for_each_stmt(body, visit),
            _ => {}
        }
    }
}

fn drop_untargeted_labels(body: &mut Vec<Stmt>, targets: &HashSet<String>) {
    body.retain(|stmt| !matches!(stmt, Stmt::Label(label) if !targets.contains(label)));
    for stmt in body {
        match stmt {
            Stmt::If {
                then_body,
                else_body,
                ..
            } => {
                drop_untargeted_labels(then_body, targets);
                drop_untargeted_labels(else_body, targets);
            }
            Stmt::Loop { kind, body, .. } => {
                if let LoopKind::For { init, update, .. } = kind {
                    drop_untargeted_labels(init, targets);
                    drop_untargeted_labels(update, targets);
                }
                drop_untargeted_labels(body, targets);
            }
            Stmt::Switch { cases, default, .. } => {
                for case in cases {
                    drop_untargeted_labels(&mut case.body, targets);
                }
                if let Some(default) = default {
                    drop_untargeted_labels(default, targets);
                }
            }
            Stmt::Block(body) => drop_untargeted_labels(body, targets),
            _ => {}
        }
    }
}

/// Indented text for an emitter: one statement or header per line.
#[derive(Default)]
pub(crate) struct Out {
    text: String,
    depth: usize,
}

impl Out {
    pub(crate) fn line(&mut self, line: &str) {
        for _ in 0..self.depth {
            self.text.push_str("    ");
        }
        self.text.push_str(line);
        self.text.push('\n');
    }

    /// A line at column zero, whatever the depth (a label in Go and C).
    pub(crate) fn flush_left(&mut self, line: &str) {
        self.text.push_str(line);
        self.text.push('\n');
    }

    pub(crate) fn indent(&mut self) {
        self.depth += 1;
    }

    pub(crate) fn dedent(&mut self) {
        self.depth = self.depth.saturating_sub(1);
    }

    pub(crate) fn finish(self) -> String {
        self.text
    }
}
