//! Statement-level control-flow graph over a structured PreHIR body.
//!
//! Every simple statement, every condition, every label, jump, `break` and
//! `continue` is one node; node 0 is the function entry. Edges follow C's
//! evaluation order for the structured statements. Wherever the shape leaves
//! the exact successor open (a switch case that may or may not fall through,
//! a label that occurs twice because a shared body is reached from two
//! places) the graph keeps every candidate edge: an extra edge can only add
//! reaching definitions, so it can only keep values together, never split
//! two values a path connects.
//!
//! Node ids are handed out in one fixed pre-order walk (see
//! [`stmt_node_count`]); the renaming walk in `mod.rs` repeats it to find each
//! node's statement again. One more node follows the body's: the function
//! exit, reached from every `return` and from the end of the body. It reads
//! the names whose value the caller sees after the return.
//!
//! An exception landing pad is entered from a call in its try range by an
//! edge no `goto` spells. Every statement that calls gets an edge to every
//! landing-pad label, and so does each predecessor it has when it is built.
//! The call throws before its own assignment, so a calling assignment's
//! pad-visible values are those of its predecessors (an assignment gains no
//! predecessor later). A calling test can gain one later -- a loop's back
//! edge -- and since a test writes nothing, its own edge carries exactly the
//! values that reach it. Any extra value either edge adds only joins webs.

use crate::prelude::*;
use crate::{HashMap, HashSet};

pub(super) type NodeId = u32;

pub(super) const ENTRY: NodeId = 0;

/// What one node reads and writes, restricted to the tracked names.
#[derive(Debug, Default, Clone)]
pub(super) struct NodeAccess {
    pub uses: Vec<u32>,
    pub def: Option<u32>,
    /// The statement calls a function, so it may unwind to a landing pad.
    pub calls: bool,
}

pub(super) struct StmtCfg {
    pub succ: Vec<Vec<NodeId>>,
    pub access: Vec<NodeAccess>,
    /// The function exit node; it follows every body node.
    pub exit: NodeId,
}

/// Why no graph was built. Each is a shape this pass declines rather than a
/// malformed input it reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum CfgDecline {
    /// The expanded statement tree is larger than the node budget.
    TooLarge,
    /// A `goto` names a label the body never defines.
    UnknownLabel,
    /// `break`/`continue`/fallthrough with no construct to leave.
    StrayJump,
}

/// Number of nodes a statement allocates, in the order `Builder` allocates
/// them. Kept beside the builder so the two cannot drift apart silently: the
/// builder asserts the count for every body it walks.
pub(super) fn stmt_node_count(stmt: &PreHirStmt) -> usize {
    match stmt {
        PreHirStmt::Assign { .. }
        | PreHirStmt::Expr(..)
        | PreHirStmt::VaStart { .. }
        | PreHirStmt::Return(..)
        | PreHirStmt::Label(_)
        | PreHirStmt::Goto(_)
        | PreHirStmt::Break
        | PreHirStmt::Continue => 1,
        PreHirStmt::Block(body) => body_node_count(body),
        PreHirStmt::If {
            then_body,
            else_body,
            ..
        } => 1 + body_node_count(then_body) + body_node_count(else_body),
        PreHirStmt::While { body, .. } => 1 + body_node_count(body),
        PreHirStmt::DoWhile { body, .. } => 2 + body_node_count(body),
        PreHirStmt::For {
            init, update, body, ..
        } => {
            1 + init.as_deref().map_or(0, stmt_node_count)
                + update.as_deref().map_or(0, stmt_node_count)
                + body_node_count(body)
        }
        PreHirStmt::Switch { cases, default, .. } => {
            1 + cases
                .iter()
                .map(|case| body_node_count(&case.body))
                .sum::<usize>()
                + body_node_count(default)
        }
    }
}

pub(super) fn body_node_count(stmts: &[PreHirStmt]) -> usize {
    stmts.iter().map(stmt_node_count).sum()
}

struct Frame {
    /// `break` leaves this construct (a loop or a switch).
    breaks: Vec<NodeId>,
    /// `continue` targets this frame; `None` for a switch.
    continues: Option<Vec<NodeId>>,
    /// Fallthrough-sentinel jumps out of the current case (switch only).
    fallthroughs: Option<Vec<NodeId>>,
}

struct Builder<'a> {
    tracked: &'a HashMap<String, u32>,
    succ: Vec<Vec<NodeId>>,
    access: Vec<NodeAccess>,
    frames: Vec<Frame>,
    labels: HashMap<String, Vec<NodeId>>,
    gotos: Vec<(NodeId, String)>,
    returns: Vec<NodeId>,
    /// Nodes an exception may leave from: every calling node and its
    /// predecessors.
    throw_sources: Vec<NodeId>,
    budget: usize,
    declined: Option<CfgDecline>,
}

impl Builder<'_> {
    fn node(&mut self, preds: &[NodeId], access: NodeAccess) -> NodeId {
        let id = self.succ.len() as NodeId;
        if access.calls {
            self.throw_sources.extend_from_slice(preds);
            self.throw_sources.push(id);
        }
        self.succ.push(Vec::new());
        self.access.push(access);
        for &pred in preds {
            self.succ[pred as usize].push(id);
        }
        if self.succ.len() > self.budget {
            self.declined.get_or_insert(CfgDecline::TooLarge);
        }
        id
    }

    fn edges(&mut self, preds: &[NodeId], to: NodeId) {
        for &pred in preds {
            self.succ[pred as usize].push(to);
        }
    }

    fn reads(&self, expr: &PreHirExpr, out: &mut NodeAccess) {
        out.calls |= expr_calls(expr);
        let mut names = Vec::new();
        expr_reads(expr, &mut names);
        for name in names {
            if let Some(&id) = self.tracked.get(name) {
                out.uses.push(id);
            }
        }
    }

    fn lvalue(&self, lhs: &PreHirLValue, out: &mut NodeAccess) {
        match lhs {
            PreHirLValue::Var(name) => out.def = self.tracked.get(name).copied(),
            // Writing through a pointer, or into part of an object, reads the
            // object's name and leaves the rest of its value in place: that is
            // a use, never a kill.
            PreHirLValue::Deref { ptr, .. } => self.reads(ptr, out),
            PreHirLValue::Index { base, index, .. } => {
                self.reads(base, out);
                self.reads(index, out);
            }
            PreHirLValue::FieldAccess { base, .. } => self.reads(base, out),
        }
    }

    fn body(&mut self, stmts: &[PreHirStmt], mut preds: Vec<NodeId>) -> Vec<NodeId> {
        for stmt in stmts {
            if self.declined.is_some() {
                return Vec::new();
            }
            preds = self.stmt(stmt, preds);
        }
        preds
    }

    fn checked_body(&mut self, stmts: &[PreHirStmt], preds: Vec<NodeId>) -> Vec<NodeId> {
        let before = self.succ.len();
        let out = self.body(stmts, preds);
        debug_assert!(
            self.declined.is_some() || self.succ.len() - before == body_node_count(stmts),
            "statement CFG allocation drifted from stmt_node_count"
        );
        out
    }

    fn stmt(&mut self, stmt: &PreHirStmt, preds: Vec<NodeId>) -> Vec<NodeId> {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                let mut access = NodeAccess::default();
                self.lvalue(lhs, &mut access);
                self.reads(rhs, &mut access);
                vec![self.node(&preds, access)]
            }
            PreHirStmt::Expr(expr, _) => {
                let mut access = NodeAccess::default();
                self.reads(expr, &mut access);
                vec![self.node(&preds, access)]
            }
            PreHirStmt::VaStart { va_list, .. } => {
                let mut access = NodeAccess::default();
                self.reads(va_list, &mut access);
                vec![self.node(&preds, access)]
            }
            PreHirStmt::Return(expr, _) => {
                let mut access = NodeAccess::default();
                if let Some(expr) = expr {
                    self.reads(expr, &mut access);
                }
                let node = self.node(&preds, access);
                self.returns.push(node);
                Vec::new()
            }
            PreHirStmt::Label(name) => {
                let id = self.node(&preds, NodeAccess::default());
                self.labels.entry(name.clone()).or_default().push(id);
                vec![id]
            }
            PreHirStmt::Goto(name) => {
                let id = self.node(&preds, NodeAccess::default());
                if name == SWITCH_FALLTHROUGH_SENTINEL {
                    match self
                        .frames
                        .iter_mut()
                        .rev()
                        .find_map(|frame| frame.fallthroughs.as_mut())
                    {
                        Some(list) => list.push(id),
                        None => {
                            self.declined.get_or_insert(CfgDecline::StrayJump);
                        }
                    }
                } else {
                    self.gotos.push((id, name.clone()));
                }
                Vec::new()
            }
            PreHirStmt::Break => {
                let id = self.node(&preds, NodeAccess::default());
                match self.frames.last_mut() {
                    Some(frame) => frame.breaks.push(id),
                    None => {
                        self.declined.get_or_insert(CfgDecline::StrayJump);
                    }
                }
                Vec::new()
            }
            PreHirStmt::Continue => {
                let id = self.node(&preds, NodeAccess::default());
                match self
                    .frames
                    .iter_mut()
                    .rev()
                    .find_map(|frame| frame.continues.as_mut())
                {
                    Some(list) => list.push(id),
                    None => {
                        self.declined.get_or_insert(CfgDecline::StrayJump);
                    }
                }
                Vec::new()
            }
            PreHirStmt::Block(body) => self.checked_body(body, preds),
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                let mut access = NodeAccess::default();
                self.reads(cond, &mut access);
                let test = self.node(&preds, access);
                let mut out = self.checked_body(then_body, vec![test]);
                out.extend(self.checked_body(else_body, vec![test]));
                out
            }
            PreHirStmt::While { cond, body, .. } => {
                let mut access = NodeAccess::default();
                self.reads(cond, &mut access);
                let test = self.node(&preds, access);
                self.frames.push(Frame {
                    breaks: Vec::new(),
                    continues: Some(Vec::new()),
                    fallthroughs: None,
                });
                let body_out = self.checked_body(body, vec![test]);
                let frame = self.frames.pop().expect("pushed loop frame");
                self.edges(&body_out, test);
                self.edges(&frame.continues.unwrap_or_default(), test);
                let mut out = vec![test];
                out.extend(frame.breaks);
                out
            }
            PreHirStmt::DoWhile { body, cond, .. } => {
                let head = self.node(&preds, NodeAccess::default());
                self.frames.push(Frame {
                    breaks: Vec::new(),
                    continues: Some(Vec::new()),
                    fallthroughs: None,
                });
                let body_out = self.checked_body(body, vec![head]);
                let frame = self.frames.pop().expect("pushed loop frame");
                let mut tail = body_out;
                tail.extend(frame.continues.unwrap_or_default());
                let mut access = NodeAccess::default();
                self.reads(cond, &mut access);
                let test = self.node(&tail, access);
                self.edges(&[test], head);
                let mut out = vec![test];
                out.extend(frame.breaks);
                out
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                let preds = match init {
                    Some(init) => self.stmt(init, preds),
                    None => preds,
                };
                let mut access = NodeAccess::default();
                if let Some(cond) = cond {
                    self.reads(cond, &mut access);
                }
                let test = self.node(&preds, access);
                self.frames.push(Frame {
                    breaks: Vec::new(),
                    continues: Some(Vec::new()),
                    fallthroughs: None,
                });
                let body_out = self.checked_body(body, vec![test]);
                let frame = self.frames.pop().expect("pushed loop frame");
                let mut tail = body_out;
                tail.extend(frame.continues.unwrap_or_default());
                let back = match update {
                    Some(update) => self.stmt(update, tail),
                    None => tail,
                };
                self.edges(&back, test);
                let mut out = if cond.is_some() {
                    vec![test]
                } else {
                    Vec::new()
                };
                out.extend(frame.breaks);
                out
            }
            PreHirStmt::Switch {
                expr,
                cases,
                default,
                ..
            } => {
                let mut access = NodeAccess::default();
                self.reads(expr, &mut access);
                let test = self.node(&preds, access);
                self.frames.push(Frame {
                    breaks: Vec::new(),
                    continues: None,
                    fallthroughs: Some(Vec::new()),
                });
                // Every arm is entered from the test and, conservatively, from
                // the end of the arm before it; every arm's end may also leave
                // the switch.
                let mut out = vec![test];
                let mut carried: Vec<NodeId> = Vec::new();
                let arms = cases
                    .iter()
                    .map(|case| case.body.as_slice())
                    .chain(std::iter::once(default.as_slice()));
                for arm in arms {
                    let mut entry = vec![test];
                    entry.extend(carried.iter().copied());
                    let arm_out = self.checked_body(arm, entry);
                    let frame = self.frames.last_mut().expect("pushed switch frame");
                    let mut leaving = arm_out;
                    leaving.extend(frame.fallthroughs.as_mut().expect("switch").drain(..));
                    out.extend(leaving.iter().copied());
                    carried = leaving;
                }
                let frame = self.frames.pop().expect("pushed switch frame");
                out.extend(frame.breaks);
                out
            }
        }
    }
}

/// Names read by an expression, in evaluation-independent order. An indirect
/// call whose target string names a variable reads it too.
pub(super) fn expr_reads<'e>(expr: &'e PreHirExpr, out: &mut Vec<&'e str>) {
    match expr {
        PreHirExpr::Var(name) => out.push(name),
        PreHirExpr::AddressOfGlobal(_) | PreHirExpr::AddressOfLocal(_) | PreHirExpr::Const(..) => {}
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => expr_reads(expr, out),
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => {
            expr_reads(lhs, out);
            expr_reads(rhs, out);
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            expr_reads(cond, out);
            expr_reads(then_expr, out);
            expr_reads(else_expr, out);
        }
        PreHirExpr::Call { target, args, .. } => {
            out.push(target);
            for arg in args {
                expr_reads(arg, out);
            }
        }
    }
}

/// Whether evaluating `expr` calls a function.
fn expr_calls(expr: &PreHirExpr) -> bool {
    match expr {
        PreHirExpr::Call { .. } => true,
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(..) => false,
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => expr_calls(expr),
        PreHirExpr::Binary { lhs, rhs, .. }
        | PreHirExpr::Index {
            base: lhs,
            index: rhs,
            ..
        } => expr_calls(lhs) || expr_calls(rhs),
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => expr_calls(cond) || expr_calls(then_expr) || expr_calls(else_expr),
    }
}

/// Build the graph, or say why this body is left alone. `tracked` maps each
/// name whose accesses matter to a dense id; the exit node reads the ids in
/// `live_at_exit`; `is_landing_pad` says which labels an exception may
/// enter.
pub(super) fn build_stmt_cfg(
    body: &[PreHirStmt],
    tracked: &HashMap<String, u32>,
    live_at_exit: &[u32],
    is_landing_pad: &dyn Fn(&str) -> bool,
    node_budget: usize,
) -> Result<StmtCfg, CfgDecline> {
    if body_node_count(body) + 2 > node_budget {
        return Err(CfgDecline::TooLarge);
    }
    let mut builder = Builder {
        tracked,
        succ: Vec::new(),
        access: Vec::new(),
        frames: Vec::new(),
        labels: HashMap::default(),
        gotos: Vec::new(),
        returns: Vec::new(),
        throw_sources: Vec::new(),
        budget: node_budget,
        declined: None,
    };
    let entry = builder.node(&[], NodeAccess::default());
    debug_assert_eq!(entry, ENTRY);
    let mut falls_off = builder.checked_body(body, vec![ENTRY]);
    falls_off.extend(std::mem::take(&mut builder.returns));
    let exit = builder.node(
        &falls_off,
        NodeAccess {
            uses: live_at_exit.to_vec(),
            def: None,
            calls: false,
        },
    );
    if let Some(declined) = builder.declined {
        return Err(declined);
    }
    let gotos = std::mem::take(&mut builder.gotos);
    for (from, label) in gotos {
        let Some(targets) = builder.labels.get(&label).cloned() else {
            return Err(CfgDecline::UnknownLabel);
        };
        for target in targets {
            builder.succ[from as usize].push(target);
        }
    }
    let pads: Vec<NodeId> = builder
        .labels
        .iter()
        .filter(|(label, _)| is_landing_pad(label))
        .flat_map(|(_, nodes)| nodes.iter().copied())
        .collect();
    if !pads.is_empty() {
        for &from in &builder.throw_sources {
            builder.succ[from as usize].extend_from_slice(&pads);
        }
    }
    for list in &mut builder.succ {
        list.sort_unstable();
        list.dedup();
    }
    Ok(StmtCfg {
        succ: builder.succ,
        access: builder.access,
        exit,
    })
}

/// Names whose address is taken anywhere, or that `va_start` writes: their
/// storage can change without an assignment naming them.
pub(super) fn escaping_names(body: &[PreHirStmt], out: &mut HashSet<String>) {
    fn expr(e: &PreHirExpr, out: &mut HashSet<String>) {
        match e {
            PreHirExpr::AddressOfLocal(name) => {
                out.insert(name.clone());
            }
            PreHirExpr::Var(_) | PreHirExpr::AddressOfGlobal(_) | PreHirExpr::Const(..) => {}
            PreHirExpr::Cast { expr: e, .. }
            | PreHirExpr::Unary { expr: e, .. }
            | PreHirExpr::Load { ptr: e, .. }
            | PreHirExpr::PtrOffset { base: e, .. }
            | PreHirExpr::FieldAccess { base: e, .. }
            | PreHirExpr::AggregateCopy { src: e, .. } => expr(e, out),
            PreHirExpr::Binary { lhs, rhs, .. }
            | PreHirExpr::Index {
                base: lhs,
                index: rhs,
                ..
            } => {
                expr(lhs, out);
                expr(rhs, out);
            }
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => {
                expr(cond, out);
                expr(then_expr, out);
                expr(else_expr, out);
            }
            PreHirExpr::Call { args, .. } => args.iter().for_each(|a| expr(a, out)),
        }
    }
    fn lvalue(lhs: &PreHirLValue, out: &mut HashSet<String>) {
        match lhs {
            PreHirLValue::Var(_) => {}
            PreHirLValue::Deref { ptr, .. } => expr(ptr, out),
            PreHirLValue::Index { base, index, .. } => {
                expr(base, out);
                expr(index, out);
            }
            PreHirLValue::FieldAccess { base, .. } => expr(base, out),
        }
    }
    for stmt in body {
        match stmt {
            PreHirStmt::Assign { lhs, rhs, .. } => {
                lvalue(lhs, out);
                expr(rhs, out);
            }
            PreHirStmt::Expr(e, _) | PreHirStmt::Return(Some(e), _) => expr(e, out),
            PreHirStmt::VaStart { va_list, .. } => {
                let mut names = Vec::new();
                expr_reads(va_list, &mut names);
                out.extend(names.into_iter().map(str::to_string));
                expr(va_list, out);
            }
            PreHirStmt::Return(None, _)
            | PreHirStmt::Label(_)
            | PreHirStmt::Goto(_)
            | PreHirStmt::Break
            | PreHirStmt::Continue => {}
            PreHirStmt::Block(body) => escaping_names(body, out),
            PreHirStmt::If {
                cond,
                then_body,
                else_body,
                ..
            } => {
                expr(cond, out);
                escaping_names(then_body, out);
                escaping_names(else_body, out);
            }
            PreHirStmt::While { cond, body, .. } | PreHirStmt::DoWhile { body, cond, .. } => {
                expr(cond, out);
                escaping_names(body, out);
            }
            PreHirStmt::For {
                init,
                cond,
                update,
                body,
                ..
            } => {
                if let Some(init) = init {
                    escaping_names(std::slice::from_ref(init.as_ref()), out);
                }
                if let Some(cond) = cond {
                    expr(cond, out);
                }
                if let Some(update) = update {
                    escaping_names(std::slice::from_ref(update.as_ref()), out);
                }
                escaping_names(body, out);
            }
            PreHirStmt::Switch {
                expr: e,
                cases,
                default,
                ..
            } => {
                expr(e, out);
                for case in cases {
                    escaping_names(&case.body, out);
                }
                escaping_names(default, out);
            }
        }
    }
}
