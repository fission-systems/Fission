//! The check of a dispatch (ADR 0038, the Case row): a `switch` in the view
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
use super::check_view::Places;
use super::dispatch::{Original, Readers, Widths};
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

/// A value of which only the low `known` bits are.
#[derive(Clone, Copy)]
struct Part {
    value: u64,
    known: u32,
}

impl Part {
    fn whole(value: u64) -> Part {
        Part { value, known: 64 }
    }

    /// The value, when its low `bits` say it all.
    fn low(self, bits: u32) -> Option<u64> {
        (self.known >= bits).then_some(self.value)
    }

    fn cast(self, (bits, signed): (u32, bool)) -> Part {
        match self.low(bits) {
            Some(value) => Part::whole(extended(value, (bits, signed))),
            None => self,
        }
    }
}

/// An evaluation with the selector fixed.
struct Machine<'a> {
    widths: &'a Widths,
    selector: &'a PreHirExpr,
    value: u64,
    /// The selector was assigned on the way: reading it gives what it holds now.
    is_past: bool,
    /// What each variable the dispatching block assigned holds, if that is
    /// known.
    known: HashMap<&'a str, Option<Part>>,
    /// The same for the folded block that is run now, in order. What it assigns
    /// no other block reads ([`Readers::is_droppable`]), so it ends with it.
    own: Vec<(&'a str, Option<Part>)>,
}

impl<'a> Machine<'a> {
    /// What reading `expr` gives because the selector is fixed: `expr` is the
    /// selector up to the sign of the cast around it, or the `x` of `(uint)x`,
    /// of which that cast says the low bits only.
    fn fixed(&self, expr: &PreHirExpr) -> Option<Part> {
        if self.is_past {
            return None;
        }
        let same_width = |a: &NirType, b: &NirType| {
            width(a).map(|(bits, _)| bits) == width(b).map(|(bits, _)| bits)
        };
        let is_selector = match (expr, self.selector) {
            _ if expr == self.selector => true,
            (PreHirExpr::Var(_), PreHirExpr::Cast { ty, expr: same }) if **same == *expr => {
                let (known, _) = width(ty)?;
                return Some(Part {
                    value: self.value,
                    known,
                });
            }
            (
                PreHirExpr::Cast { ty, expr },
                PreHirExpr::Cast {
                    ty: own,
                    expr: same,
                },
            ) => same_width(ty, own) && expr == same,
            (PreHirExpr::Cast { ty, expr }, other) => {
                **expr == *other && same_width(ty, &expr_type(other))
            }
            _ => false,
        };
        let value = || match width(&expr_type(expr)) {
            Some(as_type) => extended(self.value, as_type),
            None => self.value,
        };
        is_selector.then(|| Part::whole(value()))
    }

    fn eval(&self, expr: &PreHirExpr) -> Option<Part> {
        if let Some(fixed) = self.fixed(expr) {
            return Some(fixed);
        }
        match expr {
            PreHirExpr::Const(value, _) => Some(Part::whole(*value as u64)),
            PreHirExpr::Var(name) => {
                let own = self.own.iter().rev().find(|(own, _)| own == name);
                match own {
                    Some(&(_, value)) => value,
                    None => *self.known.get(name.as_str())?,
                }
            }
            PreHirExpr::Cast { ty, expr } => Some(self.eval(expr)?.cast(width(ty)?)),
            PreHirExpr::Unary {
                op: PreHirUnaryOp::Not,
                expr,
                ..
            } => Some(Part::whole(u64::from(!self.holds(expr)?))),
            PreHirExpr::Binary { op, lhs, rhs, ty } => match op {
                Op::Add | Op::Sub | Op::And | Op::Or => {
                    let value = self.arithmetic(*op, lhs, rhs)?;
                    Some(width(ty).map_or(value, |as_type| value.cast(as_type)))
                }
                _ => Some(Part::whole(u64::from(self.test(*op, lhs, rhs)?))),
            },
            _ => None,
        }
    }

    /// Whether `cond` is not zero.
    fn holds(&self, cond: &PreHirExpr) -> Option<bool> {
        Some(self.eval(cond)?.low(64)? != 0)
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

    /// The low bits of a result need no more than those of the operands.
    fn arithmetic(&self, op: Op, lhs: &PreHirExpr, rhs: &PreHirExpr) -> Option<Part> {
        let (a, b) = (self.eval(lhs)?, self.eval(rhs)?);
        let value = match op {
            Op::Add => a.value.wrapping_add(b.value),
            Op::Sub => a.value.wrapping_sub(b.value),
            Op::And => a.value & b.value,
            _ => a.value | b.value,
        };
        Some(Part {
            value,
            known: a.known.min(b.known),
        })
    }

    fn test(&self, op: Op, lhs: &PreHirExpr, rhs: &PreHirExpr) -> Option<bool> {
        if let Op::LogicalAnd | Op::LogicalOr = op {
            let (a, b) = (self.holds(lhs)?, self.holds(rhs)?);
            return Some(if op == Op::LogicalAnd { a && b } else { a || b });
        }
        let bits = self.bits_compared(lhs, rhs)?;
        let sides = (self.eval(lhs)?.low(bits)?, self.eval(rhs)?.low(bits)?);
        compared(op, sides, bits)
    }

    /// Run one statement: the variable it assigns and the value. `None` when it
    /// is not an assignment to a variable.
    fn step(&mut self, stmt: &'a PreHirStmt) -> Option<(&'a str, Option<Part>)> {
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
        Some((name, value))
    }
}

/// Where a value leaves a block, and in the end the dispatch.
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
    pub places: &'a Places,
    pub readers: &'a Readers<'a>,
    pub root: usize,
    pub at: usize,
}

impl<'a> DispatchCheck<'a> {
    fn is_folded(&self, (from, to): (usize, usize)) -> bool {
        !self.from.own.contains_key(&(from, to)) && self.places.is_absent(to)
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
                if *cfg.pred(to) != [b] {
                    return Err(format!("folded block {to} has another way in"));
                }
                region.push(to);
            }
        }
        Ok(region.split_off(1))
    }

    /// The machine at the end of the dispatching block: `value` is what the
    /// selector holds there.
    fn dispatching(&self, selector: &'a PreHirExpr, value: u64) -> Machine<'a> {
        let mut machine = Machine {
            widths: self.from.widths,
            selector,
            value,
            is_past: false,
            known: HashMap::new(),
            own: Vec::new(),
        };
        for stmt in &self.from.tables.bodies[self.root] {
            match machine.step(stmt) {
                Some((name, value)) if !machine.is_past => {
                    machine.known.insert(name, value);
                }
                _ => {
                    machine.is_past = false;
                    machine.known.clear();
                }
            }
        }
        machine
    }

    /// Where control leaves block `b`, or `None` when that cannot be told.
    fn exit_of_block(&self, b: usize, machine: &Machine) -> Option<Exit> {
        let tables = self.from.tables;
        match (self.from.cfg.term(b), tables.terms[b].as_ref()?) {
            (Term::Cond(t, f), HostTerm::Cond(cond, _)) => {
                Some(Exit::By(b, if machine.holds(cond)? { t } else { f }))
            }
            (Term::Switch(_), HostTerm::Switch(expr, _)) => {
                let index = machine.eval(expr)?.low(64)?;
                let to = looked_up(tables.cases[b].as_ref()?, index as i64);
                Some(to.map_or(Exit::Never, |to| Exit::By(b, to)))
            }
            _ => None,
        }
    }

    /// Follow `value` until it leaves.
    fn exit_of(&self, selector: &'a PreHirExpr, value: u64) -> Option<Exit> {
        let mut machine = self.dispatching(selector, value);
        let mut b = self.root;
        loop {
            let exit = self.exit_of_block(b, &machine)?;
            match exit {
                Exit::By(_, to) if self.is_folded((b, to)) => b = to,
                _ => return Some(exit),
            }
            machine.own.clear();
            for stmt in &self.from.tables.bodies[b] {
                let assigned = machine.step(stmt)?;
                machine.own.push(assigned);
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

    /// Every constant block `b` computes or compares with.
    fn constants(&self, b: usize) -> BTreeSet<i64> {
        let mut out = BTreeSet::new();
        for stmt in &self.from.tables.bodies[b] {
            if let PreHirStmt::Assign { rhs, .. } = stmt {
                constants_in(rhs, &mut out);
            }
        }
        if let Some(HostTerm::Cond(e, _) | HostTerm::Switch(e, _)) = &self.from.tables.terms[b] {
            constants_in(e, &mut out);
        }
        out
    }

    /// One value of every kind: a comparison of `x + a` with `b`, or a table
    /// asked for `x + a` that lists `b`, turns at `b - a`.
    ///
    /// Both constants are the block's own or the dispatching block's: what one
    /// folded block computes, no other reads ([`Readers::is_droppable`]).
    fn probes(&self, table: &CaseTable, folded: &[usize]) -> BTreeSet<i64> {
        let at_the_root = self.constants(self.root);
        let mut turns = BTreeSet::new();
        for &b in [self.root].iter().chain(folded) {
            let own = self.constants(b);
            let listed = self.from.tables.cases[b].iter();
            let listed = listed.flat_map(|t| t.values.iter().map(|(value, _)| value));
            let compared: BTreeSet<i64> = own.iter().chain(listed).chain([&0]).copied().collect();
            for &a in at_the_root.iter().chain(&own).chain([&0]) {
                turns.extend(
                    compared
                        .iter()
                        .flat_map(|&b| [b.wrapping_sub(a), b.wrapping_add(a), a.wrapping_sub(b)]),
                );
            }
        }
        let listed = table.values.iter().map(|(value, _)| *value);
        let edges = [i64::MIN, i64::MAX, i64::from(i32::MIN), i64::from(i32::MAX)];
        let around = |v: i64| [v.wrapping_sub(1), v, v.wrapping_add(1)];
        let kinds = turns.into_iter().chain(listed).chain(edges);
        kinds.flat_map(around).collect()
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
        if view.cfg.term(at) != Term::switch(table.targets()) {
            return Err("the table and the graph name different blocks".into());
        }
        let folded = self.folded()?;
        if let Some(b) = folded.iter().find(|&&b| !self.readers.is_droppable(b)) {
            return Err(format!("folded block {b} does more than compare"));
        }
        let root = [self.root];
        let blocks = root.iter().chain(&folded);
        let mut tables = blocks.filter_map(|&b| self.from.tables.cases[b].as_ref());
        if !is_in_order(table) || !tables.all(is_in_order) {
            return Err("a table lists a value twice, or not in order".into());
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

/// Whether the table lists its values ascending and once each.
fn is_in_order(table: &CaseTable) -> bool {
    table.values.is_sorted_by(|(x, _), (y, _)| x < y)
}

/// Where a table that [`is_in_order`] sends `value`.
fn looked_up(table: &CaseTable, value: i64) -> Option<usize> {
    let listed = table.values.binary_search_by_key(&value, |&(v, _)| v);
    listed.map_or(table.default, |at| Some(table.values[at].1))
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
