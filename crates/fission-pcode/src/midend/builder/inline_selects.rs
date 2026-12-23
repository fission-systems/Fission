//! Selects lowered into the expression that reads a merged register.
//!
//! `try_lower_diamond_select_for_varnode` and `triangle_select_arg` answer a
//! read of a merged register with `cond ? a : b`, as the merge's own statement
//! would (`merge_selects.rs`), and with the same defect: the three are read
//! wherever the expression ends up. Each one is recorded; after the first
//! lowering, one that is not proven to mean there what it meant on its edges
//! is replaced in the rebuild by a variable assigned on the edges
//! (`select_carriers.rs`).
use super::merge_selects::{MergeKey, MergeSelect};
use super::select_carriers::{Carrier, CarrierNames};
use super::split_joins::{CopyPlace, LoweredBodies};
use super::*;
use std::collections::{BTreeMap, BTreeSet};

/// The variable each replaced select is read from.
pub(super) type InlineRepairs = BTreeMap<MergeKey, Carrier>;

/// A place that reads a select: `prefix` statements of `block` run before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Place {
    pub(super) block: usize,
    pub(super) prefix: usize,
}

/// The selects of the first lowering, each with what to put in its place.
pub(super) type Replacements<'r> = Vec<(&'r PreHirExpr, PreHirExpr)>;

impl<'a> PreviewBuilder<'a> {
    /// The value of a register merged at `block`: `select.select`, or the
    /// variable a rebuild puts in its place.
    pub(super) fn inline_select_value(
        &mut self,
        block: usize,
        mut select: MergeSelect,
    ) -> PreHirExpr {
        let vn = &select.storage;
        let key = (self.pcode_block_idx(block), vn.space_id, vn.offset, vn.size);
        if let Some(carrier) = self.join_web.select_repairs.inline.get(&key) {
            return carrier.read();
        }
        select.branch = self.pcode_block_idx(select.branch);
        for (pred, _) in &mut select.incoming {
            *pred = self.pcode_block_idx(*pred);
        }
        let value = select.select.clone();
        let recorded = self.join_web.inline_selects.entry(key).or_default();
        if recorded.iter().all(|other| other.select != value) {
            recorded.push(select);
        }
        value
    }

    /// A carrier for every register whose selects are read where one of them
    /// may not hold.
    pub(super) fn plan_inline_repairs(
        &self,
        names: &mut CarrierNames,
        bodies: &LoweredBodies,
        leaving: &[Option<PreHirExpr>],
    ) -> InlineRepairs {
        let places = self.inline_select_places(bodies, leaving);
        let mut repairs = InlineRepairs::new();
        for (key, selects) in &self.join_web.inline_selects {
            let read: Vec<(&MergeSelect, &Vec<Place>)> = (selects.iter().enumerate())
                .filter_map(|(index, select)| Some((select, places.get(&(*key, index))?)))
                .collect();
            let all_hold = (read.iter()).all(|(select, places)| {
                let runs = (places.iter())
                    .flat_map(|place| self.statements_between(key.0, *place, bodies));
                self.holds_after(select, runs.collect(), bodies)
            });
            if all_hold {
                continue;
            }
            let selects: Vec<&MergeSelect> = read.iter().map(|(select, _)| *select).collect();
            let Some(carrier) = self.carrier_of(&selects, names, bodies) else {
                continue;
            };
            let is_kept = (read.iter().flat_map(|(_, places)| places.iter()))
                .all(|place| self.carrier_reaches(&carrier, key.0, *place));
            if is_kept {
                repairs.insert(*key, carrier);
            }
        }
        repairs
    }

    /// Whether `select` means after `runs` of statements what it meant on the
    /// edges into its merge.
    fn holds_after(
        &self,
        select: &MergeSelect,
        runs: Vec<&[PreHirStmt]>,
        bodies: &LoweredBodies,
    ) -> bool {
        let is_changed = |run: &&[PreHirStmt]| self.may_change(&select.select, run);
        self.select_holds_on_edges(select, bodies) && !runs.iter().any(is_changed)
    }

    /// Every place that reads a recorded select, by its register and its
    /// number there.
    fn inline_select_places(
        &self,
        bodies: &LoweredBodies,
        leaving: &[Option<PreHirExpr>],
    ) -> BTreeMap<(MergeKey, usize), Vec<Place>> {
        let mut places: BTreeMap<_, Vec<Place>> = BTreeMap::new();
        if self.join_web.inline_selects.is_empty() {
            return places;
        }
        let mut note = |expr: &mut PreHirExpr, place: Place| {
            for id in self.recorded_as(expr) {
                places.entry(id).or_default().push(place);
            }
            false
        };
        let stmts = (bodies.iter().enumerate()).flat_map(|(block, body)| {
            let numbered = body.iter().enumerate();
            numbered.map(move |(prefix, stmt)| (Place { block, prefix }, stmt))
        });
        for (place, stmt) in stmts {
            for_each_select_in_stmt(&mut stmt.clone(), &mut |expr| note(expr, place));
        }
        let reads = (leaving.iter().zip(bodies).enumerate())
            .filter_map(|(block, (read, body))| Some((block, body.len(), read.clone()?)));
        for (block, prefix, mut read) in reads {
            for_each_select(&mut read, &mut |expr| note(expr, Place { block, prefix }));
        }
        places
    }

    /// The registers `expr` was recorded for, with its number there.
    fn recorded_as<'s>(
        &'s self,
        expr: &'s PreHirExpr,
    ) -> impl Iterator<Item = (MergeKey, usize)> + 's {
        (self.join_web.inline_selects.iter()).filter_map(move |(key, selects)| {
            let index = selects.iter().position(|select| select.select == *expr)?;
            Some((*key, index))
        })
    }

    /// The blocks that can run between entering `merge` and entering `block`.
    pub(super) fn blocks_between(&self, merge: usize, block: usize) -> BTreeSet<usize> {
        if block == merge {
            return BTreeSet::new();
        }
        let preds = self.heritage_predecessors.get(block).into_iter().flatten();
        let mut between: BTreeSet<usize> = preds
            .flat_map(|&pred| self.blocks_reaching(pred, Some(merge)))
            .collect();
        between.insert(merge);
        between
    }

    /// Every statement that can run between entering `merge` and `place`.
    pub(super) fn statements_between<'r>(
        &self,
        merge: usize,
        place: Place,
        bodies: &'r LoweredBodies,
    ) -> Vec<&'r [PreHirStmt]> {
        let between = self.blocks_between(merge, place.block);
        let mut runs: Vec<&[PreHirStmt]> = between
            .iter()
            .map(|&block| bodies[block].as_slice())
            .collect();
        runs.push(&bodies[place.block][..place.prefix]);
        runs
    }

    /// Whether `carrier` still has at `place` what it had entering `merge`.
    fn carrier_reaches(&self, carrier: &Carrier, merge: usize, place: Place) -> bool {
        let between = self.blocks_between(merge, place.block);
        carrier.copies.iter().all(|copy| {
            !between.contains(&copy.block)
                && (copy.block != place.block || copy.place == CopyPlace::End)
        })
    }

    /// What `repairs` puts in the place of which select.
    pub(super) fn inline_replacements(&self, repairs: &InlineRepairs) -> Replacements<'_> {
        repairs
            .iter()
            .flat_map(|(key, carrier)| {
                let selects = self.join_web.inline_selects.get(key).into_iter().flatten();
                selects.map(|select| (&select.select, carrier.read()))
            })
            .collect()
    }
}

/// Put `replacements` into `expr`, outermost first.
pub(super) fn replace_selects(expr: &mut PreHirExpr, replacements: &Replacements<'_>) {
    for_each_select(expr, &mut |expr| replace_select(expr, replacements));
}

pub(super) fn replace_selects_in_body(body: &mut [PreHirStmt], replacements: &Replacements<'_>) {
    if replacements.is_empty() {
        return;
    }
    for stmt in body {
        for_each_select_in_stmt(stmt, &mut |expr| replace_select(expr, replacements));
    }
}

fn replace_select(expr: &mut PreHirExpr, replacements: &Replacements<'_>) -> bool {
    let found = replacements.iter().find(|(select, _)| **select == *expr);
    if let Some((_, value)) = found {
        *expr = value.clone();
    }
    found.is_some()
}

/// Call `visit` on every select of `expr`, outer ones first. One it returns
/// true for is not searched further.
fn for_each_select(expr: &mut PreHirExpr, visit: &mut dyn FnMut(&mut PreHirExpr) -> bool) {
    if matches!(expr, PreHirExpr::Select { .. }) && visit(expr) {
        return;
    }
    match expr {
        PreHirExpr::Var(_)
        | PreHirExpr::AddressOfGlobal(_)
        | PreHirExpr::AddressOfLocal(_)
        | PreHirExpr::Const(..) => {}
        PreHirExpr::Cast { expr, .. }
        | PreHirExpr::Unary { expr, .. }
        | PreHirExpr::Load { ptr: expr, .. }
        | PreHirExpr::PtrOffset { base: expr, .. }
        | PreHirExpr::FieldAccess { base: expr, .. }
        | PreHirExpr::AggregateCopy { src: expr, .. } => for_each_select(expr, visit),
        PreHirExpr::Binary { lhs, rhs, .. } => {
            for_each_select(lhs, visit);
            for_each_select(rhs, visit);
        }
        PreHirExpr::Index { base, index, .. } => {
            for_each_select(base, visit);
            for_each_select(index, visit);
        }
        PreHirExpr::Call { args, .. } => {
            args.iter_mut().for_each(|arg| for_each_select(arg, visit));
        }
        PreHirExpr::Select {
            cond,
            then_expr,
            else_expr,
            ..
        } => {
            for_each_select(cond, visit);
            for_each_select(then_expr, visit);
            for_each_select(else_expr, visit);
        }
    }
}

/// [`for_each_select`] on every expression of a lowered statement, which has
/// no loop or `switch` in it yet.
fn for_each_select_in_stmt(stmt: &mut PreHirStmt, visit: &mut dyn FnMut(&mut PreHirExpr) -> bool) {
    match stmt {
        PreHirStmt::Assign { lhs, rhs, .. } => {
            match lhs {
                PreHirLValue::Var(_) => {}
                PreHirLValue::Deref { ptr: expr, .. }
                | PreHirLValue::FieldAccess { base: expr, .. } => for_each_select(expr, visit),
                PreHirLValue::Index { base, index, .. } => {
                    for_each_select(base, visit);
                    for_each_select(index, visit);
                }
            }
            for_each_select(rhs, visit);
        }
        PreHirStmt::Expr(expr, _)
        | PreHirStmt::VaStart { va_list: expr, .. }
        | PreHirStmt::Return(Some(expr), _) => for_each_select(expr, visit),
        PreHirStmt::Block(body) => (std::rc::Rc::make_mut(body).iter_mut())
            .for_each(|stmt| for_each_select_in_stmt(stmt, visit)),
        PreHirStmt::If {
            cond,
            then_body,
            else_body,
            ..
        } => {
            for_each_select(cond, visit);
            for body in [then_body, else_body] {
                (std::rc::Rc::make_mut(body).iter_mut())
                    .for_each(|stmt| for_each_select_in_stmt(stmt, visit));
            }
        }
        _ => {}
    }
}
