//! Occurrence index for [`super::phi_recovery::join_coalescing_pass`].
//!
//! The join test asks, for every `if`, how often a temp is read or written
//! inside one arm or in the statements after the `if`. Answering each question
//! by walking those statements is quadratic on a deeply nested body, so one
//! walk numbers every read and write of a temp in textual order and records
//! which interval of numbers each arm covers. A question is then two binary
//! searches.

use crate::prelude::*;
use crate::{HashMap, HashSet};

/// A half-open interval of occurrence numbers.
#[derive(Clone, Copy, Default)]
pub(super) struct Span {
    start: u32,
    end: u32,
}

/// An `if` with two non-empty arms, reached without passing through a `Block`
/// or a `for` header.
pub(super) struct JoinSite<'a> {
    pub(super) then_body: &'a [PreHirStmt],
    pub(super) else_body: &'a [PreHirStmt],
    pub(super) then_span: Span,
    pub(super) else_span: Span,
    /// The statements after this `if` in its own statement list.
    pub(super) after: Span,
}

pub(super) struct JoinIndex<'a> {
    temps: &'a HashSet<String>,
    next: u32,
    uses: HashMap<&'a str, Vec<u32>>,
    defs: HashMap<&'a str, Vec<u32>>,
    /// The join sites, outer before inner and then-arm before else-arm.
    pub(super) sites: Vec<JoinSite<'a>>,
}

impl<'a> JoinIndex<'a> {
    pub(super) fn build(body: &'a [PreHirStmt], temps: &'a HashSet<String>) -> Self {
        let mut index = Self {
            temps,
            next: 0,
            uses: HashMap::default(),
            defs: HashMap::default(),
            sites: Vec::new(),
        };
        index.list(body, true);
        index
    }

    /// Reads of the temp `name` inside `span`.
    pub(super) fn uses_in(&self, name: &str, span: Span) -> usize {
        count_in(self.uses.get(name), span)
    }

    /// Direct assignments to the temp `name` inside `span`.
    pub(super) fn defs_in(&self, name: &str, span: Span) -> usize {
        count_in(self.defs.get(name), span)
    }

    fn list(&mut self, stmts: &'a [PreHirStmt], collect_sites: bool) {
        // Sites whose trailing statements end where this list ends.
        let mut open = Vec::new();
        for stmt in stmts {
            match stmt {
                PreHirStmt::If {
                    cond,
                    then_body,
                    else_body,
                    ..
                } => {
                    self.expr(cond);
                    let site = (collect_sites && !then_body.is_empty() && !else_body.is_empty())
                        .then(|| {
                            self.sites.push(JoinSite {
                                then_body: then_body.as_slice(),
                                else_body: else_body.as_slice(),
                                then_span: Span::default(),
                                else_span: Span::default(),
                                after: Span::default(),
                            });
                            self.sites.len() - 1
                        });
                    let then_start = self.next;
                    self.list(then_body, collect_sites);
                    let else_start = self.next;
                    self.list(else_body, collect_sites);
                    let end = self.next;
                    if let Some(site) = site {
                        let entry = &mut self.sites[site];
                        entry.then_span = Span {
                            start: then_start,
                            end: else_start,
                        };
                        entry.else_span = Span {
                            start: else_start,
                            end,
                        };
                        entry.after.start = end;
                        open.push(site);
                    }
                }
                _ => self.stmt(stmt, collect_sites),
            }
        }
        for site in open {
            self.sites[site].after.end = self.next;
        }
    }

    fn stmt(&mut self, stmt: &'a PreHirStmt, collect_sites: bool) {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                match lhs {
                    PreHirLValue::Var(name) => {
                        if self.temps.contains(name) {
                            self.defs.entry(name).or_default().push(self.next);
                            self.next += 1;
                        }
                    }
                    PreHirLValue::Deref { ptr, .. } => self.expr(ptr),
                    PreHirLValue::Index { base, index, .. } => {
                        self.expr(base);
                        self.expr(index);
                    }
                    PreHirLValue::FieldAccess { base, .. } => self.expr(base),
                }
                self.expr(rhs);
            }
            PreHirStmt::Expr(expr, _)
            | PreHirStmt::Return(Some(expr), _)
            | PreHirStmt::VaStart { va_list: expr, .. } => self.expr(expr),
            PreHirStmt::Block(body) => self.list(body, false),
            PreHirStmt::If { .. } => self.list(std::slice::from_ref(stmt), collect_sites),
            PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
                self.expr(cond);
                self.list(body, collect_sites);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    self.stmt(init, false);
                }
                if let Some(cond) = cond {
                    self.expr(cond);
                }
                if let Some(update) = update {
                    self.stmt(update, false);
                }
                self.list(body, collect_sites);
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                self.expr(expr);
                for case in cases {
                    self.list(&case.body, collect_sites);
                }
                self.list(default, collect_sites);
            }
            PreHirStmt::Return(None, _)
            | PreHirStmt::Break
            | PreHirStmt::Continue
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_) => {}
        }
    }

    fn expr(&mut self, expr: &'a PreHirExpr) {
        match expr {
            PreHirExpr::Var(name)
            | PreHirExpr::AddressOfGlobal(name)
            | PreHirExpr::AddressOfLocal(name) => {
                if self.temps.contains(name) {
                    self.uses.entry(name).or_default().push(self.next);
                    self.next += 1;
                }
            }
            PreHirExpr::Const(_, _) => {}
            PreHirExpr::Cast { expr: inner, .. }
            | PreHirExpr::Unary { expr: inner, .. }
            | PreHirExpr::Load { ptr: inner, .. }
            | PreHirExpr::PtrOffset { base: inner, .. }
            | PreHirExpr::AggregateCopy { src: inner, .. }
            | PreHirExpr::FieldAccess { base: inner, .. } => self.expr(inner),
            PreHirExpr::Binary { lhs, rhs, .. } => {
                self.expr(lhs);
                self.expr(rhs);
            }
            PreHirExpr::Call { args, .. } => {
                for arg in args {
                    self.expr(arg);
                }
            }
            PreHirExpr::Index { base, index, .. } => {
                self.expr(base);
                self.expr(index);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                self.expr(cond);
                self.expr(then_expr);
                self.expr(else_expr);
            }
        }
    }
}

fn count_in(positions: Option<&Vec<u32>>, span: Span) -> usize {
    positions.map_or(0, |positions| {
        positions.partition_point(|&at| at < span.end)
            - positions.partition_point(|&at| at < span.start)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_counts_uses_in_lvalues_blocks_and_va_start() {
        let ty = NirType::Int {
            bits: 32,
            signed: false,
        };
        let body = vec![
            PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Deref {
                    ptr: Box::new(PreHirExpr::Var("x".to_string())),
                    ty: ty.clone(),
                },
                rhs: PreHirExpr::Const(1, ty),
            },
            PreHirStmt::Block(
                vec![PreHirStmt::VaStart {
                    va_list: PreHirExpr::Var("x".to_string()),
                    last_named_param: "p".to_string(),
                }]
                .into(),
            ),
        ];
        let temps = HashSet::from_iter(["x".to_string()]);
        let index = JoinIndex::build(&body, &temps);
        let all = Span {
            start: 0,
            end: index.next,
        };
        assert_eq!(index.uses_in("x", all), 2);
        assert_eq!(index.defs_in("x", all), 0);
    }
}
