//! The check of a dispatch (ADR 0036, the Case row): a `switch` in the view
//! sends every value of its selector where the original blocks send it.
//!
//! [`dispatch`](super::dispatch) finds the `switch` by dividing sets of values.
//! This runs single values: from the dispatching block, through the original
//! comparisons and tables, until control leaves the blocks the view folded away.
//! Between two constants the comparisons cannot tell values apart, so trying
//! the constants and their neighbours tries every kind of value there is.

use std::collections::{BTreeSet, HashMap};

use fission_midend_core::ir::NirType;
use fission_midend_prehir::util::expr_type;
use fission_midend_prehir::{
    PreHirBinaryOp as Op, PreHirExpr, PreHirLValue, PreHirStmt, PreHirUnaryOp,
};

use super::cfg::Term;
use super::dispatch::{Original, Widths};
use super::emit::CaseTable;
use super::view::{HostTerm, View};
use crate::guarded_tail_pure::count_var_reads_expr;

fn width(ty: &NirType) -> Option<(u32, bool)> {
    match ty {
        NirType::Int { bits, signed } if (1..=64).contains(bits) => Some((*bits, *signed)),
        NirType::Bool => Some((1, false)),
        _ => None,
    }
}

/// The low `bits` of `value`, extended to 64.
fn extended(value: u64, (bits, signed): (u32, bool)) -> u64 {
    let unused = 64 - bits;
    match signed {
        true => (((value << unused) as i64) >> unused) as u64,
        false => (value << unused) >> unused,
    }
}

fn type_bits(expr: &PreHirExpr) -> Option<u32> {
    width(&expr_type(expr)).map(|(bits, _)| bits)
}

/// Whether `a op b`, on values `bits` wide.
fn compared(op: Op, (a, b): (u64, u64), bits: u32) -> Option<bool> {
    use std::cmp::Ordering::{Equal, Greater, Less};
    let [low_a, low_b] = [a, b].map(|v| extended(v, (bits, false)));
    let [signed_a, signed_b] = [a, b].map(|v| extended(v, (bits, true)) as i64);
    let (unsigned, signed) = (low_a.cmp(&low_b), signed_a.cmp(&signed_b));
    Some(match op {
        Op::Eq => unsigned == Equal,
        Op::Ne => unsigned != Equal,
        Op::Lt => unsigned == Less,
        Op::Le => unsigned != Greater,
        Op::Gt => unsigned == Greater,
        Op::Ge => unsigned != Less,
        Op::SLt => signed == Less,
        Op::SLe => signed != Greater,
        Op::SGt => signed == Greater,
        Op::SGe => signed != Less,
        _ => return None,
    })
}

/// An evaluation with the selector fixed.
struct Machine<'a> {
    widths: &'a Widths,
    selector: &'a PreHirExpr,
    value: u64,
    /// The selector was assigned on the way: reading it gives what it holds now.
    is_past: bool,
    /// What each variable assigned on the way holds, if that is known.
    known: HashMap<&'a str, Option<u64>>,
}

impl<'a> Machine<'a> {
    /// `expr` is the selector, up to the sign of the cast around it.
    fn is_selector(&self, expr: &PreHirExpr) -> bool {
        if expr == self.selector {
            return true;
        }
        let PreHirExpr::Cast { ty, expr: inner } = expr else {
            return false;
        };
        let bits = width(ty).map(|(bits, _)| bits);
        match self.selector {
            PreHirExpr::Cast { ty, expr: same } => {
                width(ty).map(|(bits, _)| bits) == bits && inner == same
            }
            other => inner.as_ref() == other && width(&expr_type(other)).map(|(b, _)| b) == bits,
        }
    }

    /// `expr` as an operand `bits` wide. A name has no width of its own here:
    /// next to something as wide as the selector `(uint)x`, `x` is that value.
    fn operand(&self, expr: &PreHirExpr, bits: Option<u32>) -> Option<u64> {
        if let (PreHirExpr::Var(_), PreHirExpr::Cast { ty, expr: same }) = (expr, self.selector)
            && let Some((selected, _)) = width(ty)
            && **same == *expr
            && bits == Some(selected)
            && !self.is_past
        {
            return Some(extended(self.value, (selected, false)));
        }
        self.eval(expr)
    }

    fn eval(&self, expr: &PreHirExpr) -> Option<u64> {
        if !self.is_past && self.is_selector(expr) {
            return Some(match width(&expr_type(expr)) {
                Some(as_type) => extended(self.value, as_type),
                None => self.value,
            });
        }
        match expr {
            PreHirExpr::Const(value, _) => Some(*value as u64),
            PreHirExpr::Var(name) => *self.known.get(name.as_str())?,
            PreHirExpr::Cast { ty, expr } => Some(extended(self.eval(expr)?, width(ty)?)),
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr,
                ..
            } => Some(u64::from(self.eval(expr)? == 0)),
            PreHirExpr::Binary { op, lhs, rhs, ty } => self.binary(*op, lhs, rhs, ty),
            _ => None,
        }
    }

    /// The bits of what a comparison compares, when it says them.
    fn bits_compared(&self, lhs: &PreHirExpr, rhs: &PreHirExpr) -> Option<u32> {
        match (type_bits(lhs), type_bits(rhs)) {
            (Some(x), Some(y)) if x != y => None,
            (None, None) => [lhs, rhs].iter().find_map(|side| match side {
                PreHirExpr::Var(name) => self.widths.get(name).copied(),
                _ => None,
            }),
            (x, y) => x.or(y),
        }
    }

    fn binary(&self, op: Op, lhs: &PreHirExpr, rhs: &PreHirExpr, ty: &NirType) -> Option<u64> {
        let as_type = width(ty);
        if let Op::Add | Op::Sub | Op::And | Op::Or = op {
            let bits = as_type.map(|(bits, _)| bits);
            let (a, b) = (self.operand(lhs, bits)?, self.operand(rhs, bits)?);
            let value = match op {
                Op::Add => a.wrapping_add(b),
                Op::Sub => a.wrapping_sub(b),
                Op::And => a & b,
                _ => a | b,
            };
            return Some(as_type.map_or(value, |as_type| extended(value, as_type)));
        }
        if let Op::LogicalAnd | Op::LogicalOr = op {
            let (a, b) = (self.eval(lhs)? != 0, self.eval(rhs)? != 0);
            return Some(u64::from(if op == Op::LogicalAnd {
                a && b
            } else {
                a || b
            }));
        }
        let bits = self.bits_compared(lhs, rhs)?;
        let (a, b) = (
            self.operand(lhs, Some(bits))?,
            self.operand(rhs, Some(bits))?,
        );
        compared(op, (a, b), bits).map(u64::from)
    }

    /// Run one statement. `None` when it is not an assignment to a variable.
    fn step(&mut self, stmt: &'a PreHirStmt) -> Option<()> {
        let PreHirStmt::Assign {
            lhs: PreHirLValue::Var(name),
            rhs,
            ..
        } = stmt
        else {
            return None;
        };
        let value = self.eval(rhs);
        self.is_past |= count_var_reads_expr(self.selector, name) > 0;
        self.known.insert(name, value);
        Some(())
    }
}

/// Where a value leaves the dispatch.
#[derive(Debug, PartialEq, Eq)]
enum Exit {
    By(usize, usize),
    /// A table without a `default` does not list it: the host proved that the
    /// selector never has it.
    Never,
}

/// The dispatch at node `at`, which is block `root`.
pub(super) struct DispatchCheck<'a> {
    pub from: Original<'a>,
    pub view: &'a View,
    pub root: usize,
    pub at: usize,
}

impl<'a> DispatchCheck<'a> {
    fn is_folded(&self, (from, to): (usize, usize)) -> bool {
        !self.from.own.contains_key(&(from, to)) && !self.view.blocks.contains(&to)
    }

    /// The folded blocks, each entered from one block of the dispatch only.
    fn folded(&self) -> Result<Vec<usize>, String> {
        let cfg = self.from.cfg;
        let mut region = vec![self.root];
        let mut next = 0;
        while let Some(&b) = region.get(next) {
            next += 1;
            for to in cfg.term(b).targets() {
                if !self.is_folded((b, to)) {
                    continue;
                }
                if cfg.pred(to) != 1 << b {
                    return Err(format!("folded block {to} has another way in"));
                }
                region.push(to);
            }
        }
        Ok(region.split_off(1))
    }

    /// Follow `value` until it leaves.
    fn exit_of(&self, selector: &'a PreHirExpr, value: u64) -> Option<Exit> {
        let tables = self.from.tables;
        let mut machine = Machine {
            widths: self.from.widths,
            selector,
            value,
            is_past: false,
            known: HashMap::new(),
        };
        let mut b = self.root;
        for stmt in &tables.bodies[b] {
            // The value is what the selector holds at the end of this block.
            if machine.step(stmt).is_none() || machine.is_past {
                machine.is_past = false;
                machine.known.clear();
            }
        }
        loop {
            let to = match (self.from.cfg.term(b), tables.terms[b].as_ref()?) {
                (Term::Cond(t, f), HostTerm::Cond(cond, _)) => match machine.eval(cond)? {
                    0 => f,
                    _ => t,
                },
                (Term::Switch(_), HostTerm::Switch(expr, _)) => {
                    let index = machine.eval(expr)?;
                    match looked_up(tables.cases[b].as_ref()?, index as i64) {
                        Some(to) => to,
                        None => return Some(Exit::Never),
                    }
                }
                _ => return None,
            };
            if !self.is_folded((b, to)) {
                return Some(Exit::By(b, to));
            }
            b = to;
            for stmt in &tables.bodies[b] {
                machine.step(stmt)?;
            }
        }
    }

    /// Whether node `node` is where the edge `(b, to)` goes.
    fn is_where(&self, node: usize, (b, to): (usize, usize)) -> bool {
        match self.from.own.get(&(b, to)) {
            Some(leaf) => {
                self.view.cfg.term(node) == Term::Ret
                    && node >= self.view.blocks.len()
                    && self.view.tables.bodies[node].is_empty()
                    && self.view.tables.terms[node].as_ref() == Some(leaf)
            }
            None => self.view.blocks.get(node) == Some(&to),
        }
    }

    /// Every constant the dispatch compares with or lists.
    fn constants(&self, folded: &[usize]) -> BTreeSet<i64> {
        let mut out = BTreeSet::from([0]);
        for &b in [self.root].iter().chain(folded) {
            for stmt in &self.from.tables.bodies[b] {
                if let PreHirStmt::Assign { rhs, .. } = stmt {
                    constants_in(rhs, &mut out);
                }
            }
            if let Some(HostTerm::Cond(e, _) | HostTerm::Switch(e, _)) = &self.from.tables.terms[b]
            {
                constants_in(e, &mut out);
            }
            let listed = self.from.tables.cases[b].iter();
            out.extend(listed.flat_map(|t| t.values.iter().map(|(value, _)| value)));
        }
        out
    }

    /// One value of every kind: a comparison of `x + a` with `b` turns at
    /// `b - a`.
    fn probes(&self, table: &CaseTable, folded: &[usize]) -> BTreeSet<i64> {
        let constants = self.constants(folded);
        let sums = (constants.iter()).flat_map(|a| constants.iter().map(move |b| (a, b)));
        let turns = sums.flat_map(|(a, b)| [b.wrapping_sub(*a), b.wrapping_add(*a)]);
        let listed = table.values.iter().map(|(value, _)| *value);
        let edges = [i64::MIN, i64::MAX, i64::from(i32::MIN), i64::from(i32::MAX)];
        let around = |v: i64| [v.wrapping_sub(1), v, v.wrapping_add(1)];
        turns
            .chain(listed)
            .chain(edges)
            .flat_map(around)
            .chain([-1])
            .collect()
    }

    /// The type of the selector. A variable has none of its own here; it is as
    /// wide as what it is compared with.
    fn selector_type(&self, selector: &PreHirExpr, folded: &[usize]) -> Option<(u32, bool)> {
        width(&expr_type(selector)).or_else(|| {
            let blocks = [self.root].into_iter().chain(folded.iter().copied());
            let mut compared = blocks.filter_map(|b| match &self.from.tables.terms[b] {
                Some(HostTerm::Cond(cond, _)) => {
                    let body = self.from.tables.bodies[b].iter().rev();
                    let mut assigned = body.filter_map(|s| match s {
                        PreHirStmt::Assign { rhs, .. } => compared_width(rhs),
                        _ => None,
                    });
                    compared_width(cond).or_else(|| assigned.next())
                }
                _ => None,
            });
            let own = || match selector {
                PreHirExpr::Var(name) => self.from.widths.get(name).copied(),
                _ => None,
            };
            compared.next().or_else(own).map(|bits| (bits, false))
        })
    }

    pub(super) fn run(&self) -> Result<(), String> {
        let (view, at) = (self.view, self.at);
        let (Some(HostTerm::Switch(selector, _)), Some(table)) =
            (&view.tables.terms[at], &view.tables.cases[at])
        else {
            return Err("a switch without a selector or a table".into());
        };
        if view.cfg.term(at) != Term::Switch(table.targets()) {
            return Err("the table and the graph name different blocks".into());
        }
        let folded = self.folded()?;
        if let Some(b) = folded.iter().find(|&&b| !self.from.is_droppable(b)) {
            return Err(format!("folded block {b} does more than compare"));
        }
        let mut left_by = BTreeSet::new();
        let selector_type = self.selector_type(selector, &folded);
        for value in self.probes(table, &folded) {
            let value = selector_type.map_or(value, |ty| as_printed(value, ty));
            let Some(exit) = self.exit_of(selector, value as u64) else {
                return Err(format!("cannot follow value {value}"));
            };
            let Exit::By(b, to) = exit else {
                continue;
            };
            let node = looked_up(table, value);
            if !node.is_some_and(|node| self.is_where(node, (b, to))) {
                return Err(format!("value {value} goes to {node:?}, not {b} -> {to}"));
            }
            left_by.insert((b, to));
        }
        self.every_way_out_is_taken(&folded, &left_by)
    }

    /// An edge no value takes would vanish from the program.
    fn every_way_out_is_taken(
        &self,
        folded: &[usize],
        left_by: &BTreeSet<(usize, usize)>,
    ) -> Result<(), String> {
        let blocks = [self.root].into_iter().chain(folded.iter().copied());
        let edges = blocks.flat_map(|b| {
            let targets = self.from.cfg.term(b).targets().into_iter();
            targets.map(move |to| (b, to))
        });
        let mut outside = edges.filter(|&edge| !self.is_folded(edge));
        match outside.find(|edge| !left_by.contains(edge)) {
            Some((b, to)) => Err(format!("no value takes {b} -> {to}")),
            None => Ok(()),
        }
    }
}

/// The constant a `case` has for `value`: values repeat beyond the width of the
/// selector.
fn as_printed(value: i64, (bits, signed): (u32, bool)) -> i64 {
    extended(value as u64, (bits, bits >= 32 || signed)) as i64
}

/// The width of the first comparison with a constant in `expr`.
fn compared_width(expr: &PreHirExpr) -> Option<u32> {
    match expr {
        PreHirExpr::Unary { expr, .. } | PreHirExpr::Cast { expr, .. } => compared_width(expr),
        PreHirExpr::Binary { op, lhs, rhs, .. } => {
            let nested = compared_width(lhs).or_else(|| compared_width(rhs));
            let own = || {
                let ((PreHirExpr::Const(_, ty), _) | (_, PreHirExpr::Const(_, ty))) =
                    (lhs.as_ref(), rhs.as_ref())
                else {
                    return None;
                };
                width(ty).map(|(bits, _)| bits)
            };
            let arithmetic = matches!(op, Op::Add | Op::Sub | Op::And | Op::Or);
            nested.or_else(|| (!arithmetic).then(own).flatten())
        }
        _ => None,
    }
}

fn looked_up(table: &CaseTable, value: i64) -> Option<usize> {
    let mut listed = table.values.iter().filter(|(v, _)| *v == value);
    listed.next().map(|&(_, to)| to).or(table.default)
}

fn constants_in(expr: &PreHirExpr, out: &mut BTreeSet<i64>) {
    match expr {
        PreHirExpr::Const(value, _) => {
            out.insert(*value);
        }
        PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => constants_in(expr, out),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            constants_in(lhs, out);
            constants_in(rhs, out);
        }
        _ => {}
    }
}
