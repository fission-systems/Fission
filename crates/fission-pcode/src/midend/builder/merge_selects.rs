//! Selects at a merge whose condition or values changed on the way there.
//!
//! `synthesize_explicit_merge_bindings_for_block` gives a merged register its
//! value at the head of the merge as `cond ? a : b`, rebuilt from the branch
//! that chose the path and from the write on each incoming edge. The three
//! expressions are read at the merge, not where they were computed, so an arm
//! that overwrites one of their operands makes the select pick, or compute,
//! something else:
//!
//! ```c
//! zf = mapper == 0;
//! if (zf) { x = reg + 1; zf = x == 0; value = x % 32; }
//! merged = zf ? x % 32 : 0;     // the arm's zf, not the branch's
//! ```
//!
//! Whether an arm does so is known only once every block is lowered. The
//! selects are recorded while they are emitted; after the first lowering each
//! one that is not proven to mean at the merge what it meant on its edges is
//! planned away, and the rebuild of `split_joins.rs` leaves it out:
//!
//! - both writes were emitted under one variable that still holds the value
//!   at the end of both predecessors, or compute one and the same value: the
//!   merge reads that;
//! - otherwise the merge's variable is assigned at the end of each
//!   predecessor, where no read but the merge's can see it.
//!
//! A select neither rule covers stays as it was.
use super::split_joins::{LoweredBodies, ReachingWrite, SplitJoinCopy};
use super::*;
use fission_midend_structuring::guarded_tail_pure::{
    expr_contains_var, expr_var_names, slice_defines_var, slice_reads_var, stmt_defines_var,
    stmt_reads_var,
};
use std::collections::{BTreeMap, BTreeSet};

/// A merged register at its merge: block, register space, offset and size.
pub(super) type MergeKey = (usize, u64, u64, u32);

/// A select emitted at the head of a merge.
#[derive(Debug, Clone)]
pub(super) struct MergeSelect {
    /// The variable the select is assigned to.
    pub(super) name: String,
    pub(super) storage: Varnode,
    /// The block whose conditional branch the select repeats.
    pub(super) branch: usize,
    /// Each predecessor, with the value its edge brings.
    pub(super) incoming: Vec<(usize, PreHirExpr)>,
    pub(super) select: PreHirExpr,
}

/// What replaces the selects of the first lowering.
#[derive(Debug, Clone, Default)]
pub(super) struct SelectRepairs {
    /// The value to assign at the merge in place of the select; `None` where
    /// the merge's variable already has it.
    pub(super) at_merge: BTreeMap<MergeKey, Option<PreHirExpr>>,
    /// The copies that bring it there.
    pub(super) copies: Vec<SplitJoinCopy>,
}

/// How one select is replaced.
struct Repair {
    at_merge: Option<PreHirExpr>,
    copies: Vec<SplitJoinCopy>,
}

type Repairs = BTreeMap<MergeKey, Repair>;

/// A select that may not hold, with the merge's statements before it.
type FailingSelect<'r> = (&'r MergeKey, &'r MergeSelect, &'r [PreHirStmt]);

impl<'a> PreviewBuilder<'a> {
    /// The value to assign to a merge's variable: `select.select`, or what a
    /// rebuild puts in its place. `None` when nothing is left to assign.
    pub(super) fn merge_select_value(
        &mut self,
        block: usize,
        select: MergeSelect,
    ) -> Option<PreHirExpr> {
        let vn = &select.storage;
        let key = (block, vn.space_id, vn.offset, vn.size);
        if let Some(repaired) = self.join_web.select_repairs.at_merge.get(&key) {
            return repaired.clone();
        }
        let value = select.select.clone();
        self.join_web.merge_selects.insert(key, select);
        Some(value)
    }

    /// The replacement of every select of this lowering that may not hold at
    /// its merge. `edge_copies` are the copies planned for other joins.
    pub(super) fn plan_select_repairs(&self, edge_copies: &[SplitJoinCopy]) -> SelectRepairs {
        if self.join_web.merge_selects.is_empty() {
            return SelectRepairs::default();
        }
        self.repairs_of_failing_selects(edge_copies)
            .unwrap_or_default()
            .into_iter()
            .fold(SelectRepairs::default(), |mut planned, (key, repair)| {
                planned.at_merge.insert(key, repair.at_merge);
                planned.copies.extend(repair.copies);
                planned
            })
    }

    /// `None` when none fails, or when the lowering cannot be read back.
    fn repairs_of_failing_selects(&self, edge_copies: &[SplitJoinCopy]) -> Option<Repairs> {
        let bodies = self.lowered_bodies()?;
        let failing = self.failing_selects(&bodies);
        if failing.is_empty() {
            return None;
        }
        let leaving = self.reads_leaving_blocks()?;
        let first = PlannedReads {
            bodies: &bodies,
            leaving: &leaving,
            copies: Vec::new(),
            at_merge: Vec::new(),
        };
        let mut repairs: Repairs = failing
            .into_iter()
            .filter(|(_, select, _)| first.is_read_by_first_lowering(&select.name))
            .filter_map(|(key, select, head)| {
                let repair = self
                    .read_common_value(select, head, &bodies)
                    .or_else(|| self.assign_on_the_edges(select, head, &bodies))?;
                Some((*key, repair))
            })
            .collect();
        self.drop_repairs_seen_elsewhere(&mut repairs, &first, edge_copies);
        Some(repairs)
    }

    fn failing_selects<'r>(&'r self, bodies: &'r LoweredBodies) -> Vec<FailingSelect<'r>> {
        self.join_web
            .merge_selects
            .iter()
            .filter_map(|(key, select)| {
                let merge = &bodies[key.0];
                let head = &merge[..select.position(merge)?];
                (!self.select_holds_at_merge(select, head, bodies)).then_some((key, select, head))
            })
            .collect()
    }

    /// Keep the repairs whose copies only their merge reads. The planned
    /// assignments read variables too; dropping one that would overwrite such
    /// a read can only leave others fewer reads to respect.
    fn drop_repairs_seen_elsewhere(
        &self,
        repairs: &mut Repairs,
        first: &PlannedReads<'_>,
        edge_copies: &[SplitJoinCopy],
    ) {
        loop {
            let reads = first.with_planned(repairs, edge_copies);
            let is_seen = |(key, repair): &(&MergeKey, &Repair)| {
                !(repair.copies.iter()).all(|copy| self.is_read_only_after(key.0, copy, &reads))
            };
            let seen: Vec<MergeKey> = repairs
                .iter()
                .filter(is_seen)
                .map(|(key, _)| *key)
                .collect();
            if seen.is_empty() {
                return;
            }
            repairs.retain(|key, _| !seen.contains(key));
        }
    }

    /// Put the planned replacements into `body`, the statements the first
    /// lowering gave `block`. Whether every select was where it was recorded.
    pub(super) fn replace_repaired_selects(
        &self,
        block: usize,
        repairs: &SelectRepairs,
        body: &mut Vec<PreHirStmt>,
    ) -> bool {
        repairs
            .at_merge
            .iter()
            .filter(|(key, _)| key.0 == block)
            .all(|(key, value)| {
                let select = &self.join_web.merge_selects[key];
                let Some(at) = select.position(body) else {
                    return false;
                };
                match value {
                    Some(value) => {
                        if let PreHirStmt::Assign { rhs, .. } = &mut body[at] {
                            *rhs = value.clone();
                        }
                    }
                    None => drop(body.remove(at)),
                }
                true
            })
    }

    /// What each block's terminator reads, after the block's statements.
    /// `None` when one does not lower. One structuring never asked for is
    /// lowered on a copy of the builder.
    fn reads_leaving_blocks(&self) -> Option<Vec<Option<PreHirExpr>>> {
        let mut probe = None;
        let mut read_by = |block: usize| {
            let terminator = match self.terminator_cache.get(&block) {
                Some(cached) => cached.clone(),
                None => probe
                    .get_or_insert_with(|| self.clone())
                    .lower_block_terminator(block)?,
            };
            Ok(match terminator {
                LoweredTerminator::Fallthrough(_) | LoweredTerminator::Goto(_) => None,
                LoweredTerminator::Cond { cond: read, .. }
                | LoweredTerminator::Switch { expr: read, .. } => Some(read),
                LoweredTerminator::Return(read, _) => read,
                LoweredTerminator::Unsupported { target_expr, .. } => target_expr,
            })
        };
        with_discarded_register_origins(|| {
            (0..self.pcode.blocks.len())
                .map(&mut read_by)
                .collect::<Result<_, MlilPreviewError>>()
        })
        .ok()
    }

    /// Whether the condition and both values still mean after `head`, the
    /// merge's statements before the select, what they meant on the edges.
    fn select_holds_at_merge(
        &self,
        select: &MergeSelect,
        head: &[PreHirStmt],
        bodies: &LoweredBodies,
    ) -> bool {
        let PreHirExpr::Select { cond, .. } = &select.select else {
            return false;
        };
        let mut arms = select
            .incoming
            .iter()
            .map(|(pred, _)| *pred)
            .filter(|&pred| pred != select.branch);
        // An arm entered from elsewhere too is not chosen by the branch.
        let is_chosen_by_branch =
            |arm: usize| self.heritage_predecessors.get(arm) == Some(&vec![select.branch]);
        !may_change(&select.select, head)
            && arms.all(|arm| is_chosen_by_branch(arm) && !may_change(cond, &bodies[arm]))
            && select
                .incoming
                .iter()
                .all(|edge| self.holds_at_end(edge, &select.storage, bodies))
    }

    /// Whether the value an edge brings, lowered at the write of `storage` that
    /// reaches the end of the predecessor, still means the same there.
    fn holds_at_end(
        &self,
        (pred, value): &(usize, PreHirExpr),
        storage: &Varnode,
        bodies: &LoweredBodies,
    ) -> bool {
        let Some(site) = self.only_write_reaching_end(*pred, storage) else {
            return false;
        };
        let between = match *pred == site.block_idx {
            true => BTreeSet::new(),
            false => self.blocks_reaching(*pred, Some(site.block_idx)),
        };
        let body = &bodies[site.block_idx];
        let after = (body.iter())
            .rposition(|stmt| self.runs_before(stmt, site))
            .map_or(0, |at| at + 1);
        !may_change(value, &body[after..])
            && between
                .iter()
                .all(|&block| !may_change(value, &bodies[block]))
    }

    /// Whether `stmt` of the block of `write` runs before it. Statements know
    /// their instruction, not their operation. One of the write's own
    /// instruction runs before the write if it was emitted for an earlier
    /// operation, as the load of `eax = [rcx]` is.
    fn runs_before(&self, stmt: &PreHirStmt, write: LoweringSite) -> bool {
        let address = self.pcode.blocks[write.block_idx].ops[write.op_idx].address;
        let Some(at) = stmt_address(stmt) else {
            return false;
        };
        match stmt {
            PreHirStmt::Assign {
                lhs: PreHirLValue::Var(name),
                ..
            } if at == address => self.is_emitted_only_before(name, write),
            _ => at < address,
        }
    }

    /// Whether, of the operations of the instruction of `write`, one before it
    /// was emitted under `name` and neither it nor one after it was.
    fn is_emitted_only_before(&self, name: &String, write: LoweringSite) -> bool {
        let ops = &self.pcode.blocks[write.block_idx].ops;
        let address = ops[write.op_idx].address;
        let emits = |op: &PcodeOp| {
            op.address == address
                && op.output.as_ref().is_some_and(|output| {
                    let key = MaterializedVarnodeKey::new(output, op);
                    self.materialized_vns.get(&key) == Some(name)
                })
        };
        let (before, after) = ops.split_at(write.op_idx);
        before.iter().any(emits) && !after.iter().any(emits)
    }

    /// The value `write` left in its variable, as wide as the select it
    /// replaces. A merge of the low half of a register may be given whole
    /// values and be read as the whole register; a repair changes which value
    /// is chosen, not how much of it arrives.
    fn carried_value(&self, select: &MergeSelect, write: &ReachingWrite) -> PreHirExpr {
        let is_whole = select.incoming.iter().any(|(_, value)| {
            self.nir_type_byte_size(&self.lookup_expr_source_type(value))
                .is_none_or(|width| width > u64::from(select.storage.size))
        });
        match is_whole {
            true => PreHirExpr::Var(write.name.clone()),
            false => write.value(select.storage.size),
        }
    }

    /// The merge reads what both edges bring: the variable both writes were
    /// emitted under, or one value computed alike on both.
    fn read_common_value(
        &self,
        select: &MergeSelect,
        head: &[PreHirStmt],
        bodies: &LoweredBodies,
    ) -> Option<Repair> {
        let storage = &select.storage;
        let carried = |(pred, _): &(usize, PreHirExpr)| {
            let write = self.carrier_at_end(*pred, storage, bodies)?;
            Some(self.carried_value(select, &write))
        };
        let computed = |edge: &(usize, PreHirExpr)| {
            self.holds_at_end(edge, storage, bodies)
                .then(|| edge.1.clone())
        };
        let value = common(select.incoming.iter().map(carried))
            .or_else(|| common(select.incoming.iter().map(computed)))
            .filter(|value| !may_change(value, head))?;
        let has_it = matches!(&value, PreHirExpr::Var(name) if *name == select.name);
        Some(Repair {
            at_merge: (!has_it).then_some(value),
            copies: Vec::new(),
        })
    }

    /// The merge's variable is assigned at the end of each predecessor, if
    /// `head` does not use what it held before.
    fn assign_on_the_edges(
        &self,
        select: &MergeSelect,
        head: &[PreHirStmt],
        bodies: &LoweredBodies,
    ) -> Option<Repair> {
        if slice_reads_var(head, &select.name) || slice_defines_var(head, &select.name) {
            return None;
        }
        let mut copies = Vec::new();
        for edge in &select.incoming {
            let (pred, value) = edge;
            let value = match self.carrier_at_end(*pred, &select.storage, bodies) {
                Some(write) if write.name == select.name => continue,
                Some(write) => self.carried_value(select, &write),
                None if self.holds_at_end(edge, &select.storage, bodies) => value.clone(),
                None => return None,
            };
            copies.push(SplitJoinCopy {
                block: *pred,
                join: select.name.clone(),
                value,
            });
        }
        Some(Repair {
            at_merge: None,
            copies,
        })
    }

    /// Whether nothing but `merge` and what follows it reads `copy`: neither
    /// the branch that leaves its block nor any path that does not enter the
    /// merge.
    fn is_read_only_after(
        &self,
        merge: usize,
        copy: &SplitJoinCopy,
        reads: &PlannedReads<'_>,
    ) -> bool {
        let name = &copy.join;
        if reads.clash_beside(copy) || reads.enter_with(merge, name) {
            return false;
        }
        let mut seen = BTreeSet::from([merge]);
        let mut pending = vec![copy.block];
        while let Some(from) = pending.pop() {
            for &next in self.successors.get(from).into_iter().flatten() {
                let next = self.pcode_block_idx(next);
                if !seen.insert(next) {
                    continue;
                }
                match reads.fate_in(next, name) {
                    Fate::Read => return false,
                    Fate::Replaced => {}
                    Fate::Kept => pending.push(next),
                }
            }
        }
        true
    }
}

/// Every read of the function: those of the first lowering, and those the
/// planned assignments add.
struct PlannedReads<'r> {
    bodies: &'r LoweredBodies,
    /// What each block's terminator reads.
    leaving: &'r [Option<PreHirExpr>],
    /// Read at the end of a block.
    copies: Vec<&'r SplitJoinCopy>,
    /// Read at the head of a merge.
    at_merge: Vec<(usize, &'r PreHirExpr)>,
}

impl<'r> PlannedReads<'r> {
    /// These, and what the assignments of `repairs` and `edge_copies` read.
    fn with_planned<'p>(
        &self,
        repairs: &'p Repairs,
        edge_copies: &'p [SplitJoinCopy],
    ) -> PlannedReads<'p>
    where
        'r: 'p,
    {
        PlannedReads {
            bodies: self.bodies,
            leaving: self.leaving,
            copies: (repairs.values().flat_map(|repair| &repair.copies))
                .chain(edge_copies)
                .collect(),
            at_merge: repairs
                .iter()
                .filter_map(|(key, repair)| Some((key.0, repair.at_merge.as_ref()?)))
                .collect(),
        }
    }

    fn is_read_by_first_lowering(&self, name: &str) -> bool {
        self.bodies.iter().any(|body| slice_reads_var(body, name))
            || (self.leaving.iter().flatten()).any(|read| expr_contains_var(read, name))
    }

    /// Whether the variable `copy` assigns is used where it stands: by another
    /// copy at the end of the block, or by the branch that leaves it.
    fn clash_beside(&self, copy: &SplitJoinCopy) -> bool {
        let is_used_by = |other: &&SplitJoinCopy| {
            other.join == copy.join || expr_contains_var(&other.value, &copy.join)
        };
        self.leave_with(copy.block, &copy.join)
            || self
                .copies
                .iter()
                .filter(|other| other.block == copy.block && !std::ptr::eq(**other, copy))
                .any(is_used_by)
    }

    /// What `block`, with its terminator, does to the value `name` has on
    /// entry.
    fn fate_in(&self, block: usize, name: &str) -> Fate {
        if self.enter_with(block, name) {
            return Fate::Read;
        }
        match fate_of(name, &self.bodies[block]) {
            Fate::Kept if self.end_with(block, name) => Fate::Read,
            fate => fate,
        }
    }

    fn enter_with(&self, block: usize, name: &str) -> bool {
        self.at_merge
            .iter()
            .any(|(merge, value)| *merge == block && expr_contains_var(value, name))
    }

    fn leave_with(&self, block: usize, name: &str) -> bool {
        self.leaving[block]
            .as_ref()
            .is_some_and(|read| expr_contains_var(read, name))
    }

    /// Read after the statements of `block`, by a copy or by the terminator.
    fn end_with(&self, block: usize, name: &str) -> bool {
        self.leave_with(block, name)
            || self
                .copies
                .iter()
                .any(|copy| copy.block == block && expr_contains_var(&copy.value, name))
    }
}

impl MergeSelect {
    /// The statement of `body` that assigns the select.
    fn position(&self, body: &[PreHirStmt]) -> Option<usize> {
        body.iter().position(|stmt| {
            matches!(stmt, PreHirStmt::Assign { lhs: PreHirLValue::Var(name), rhs, .. }
                if *name == self.name && *rhs == self.select)
        })
    }
}

/// The value every item is, if each is known.
fn common(mut values: impl Iterator<Item = Option<PreHirExpr>>) -> Option<PreHirExpr> {
    let first = values.next()??;
    values
        .all(|value| value.as_ref() == Some(&first))
        .then_some(first)
}

/// What a run of statements does to the value `name` has before it.
enum Fate {
    Read,
    Replaced,
    Kept,
}

fn fate_of(name: &str, stmts: &[PreHirStmt]) -> Fate {
    for stmt in stmts {
        if stmt_reads_var(stmt, name) {
            return Fate::Read;
        }
        if matches!(stmt, PreHirStmt::Assign { lhs: PreHirLValue::Var(to), .. } if to == name) {
            return Fate::Replaced;
        }
    }
    Fate::Kept
}

/// Whether `stmts` may give `expr` another value: they assign a variable it
/// reads, or it reads memory and they may write some.
fn may_change(expr: &PreHirExpr, stmts: &[PreHirStmt]) -> bool {
    let reassigned = expr_var_names(expr)
        .into_iter()
        .any(|name| stmts.iter().any(|stmt| stmt_defines_var(stmt, name)));
    reassigned || (reads_memory(expr) && stmts.iter().any(may_write_memory))
}

fn may_write_memory(stmt: &PreHirStmt) -> bool {
    match stmt {
        PreHirStmt::Assign {
            lhs: PreHirLValue::Var(_),
            rhs,
            ..
        } => has_call(rhs),
        PreHirStmt::Label(_) => false,
        _ => true,
    }
}

fn has_call(expr: &PreHirExpr) -> bool {
    any_subexpr(expr, &|expr| matches!(expr, PreHirExpr::Call { .. }))
}

fn reads_memory(expr: &PreHirExpr) -> bool {
    any_subexpr(expr, &|expr| {
        matches!(
            expr,
            PreHirExpr::Load { .. }
                | PreHirExpr::Index { .. }
                | PreHirExpr::FieldAccess { .. }
                | PreHirExpr::AggregateCopy { .. }
                | PreHirExpr::Call { .. }
        )
    })
}

fn any_subexpr(expr: &PreHirExpr, is_match: &dyn Fn(&PreHirExpr) -> bool) -> bool {
    let within = |expr: &PreHirExpr| any_subexpr(expr, is_match);
    is_match(expr)
        || match expr {
            PreHirExpr::Var(_)
            | PreHirExpr::AddressOfGlobal(_)
            | PreHirExpr::AddressOfLocal(_)
            | PreHirExpr::Const(..) => false,
            PreHirExpr::Cast { expr, .. }
            | PreHirExpr::Unary { expr, .. }
            | PreHirExpr::Load { ptr: expr, .. }
            | PreHirExpr::PtrOffset { base: expr, .. }
            | PreHirExpr::FieldAccess { base: expr, .. }
            | PreHirExpr::AggregateCopy { src: expr, .. } => within(expr),
            PreHirExpr::Binary { lhs, rhs, .. } => within(lhs) || within(rhs),
            PreHirExpr::Index { base, index, .. } => within(base) || within(index),
            PreHirExpr::Call { args, .. } => args.iter().any(within),
            PreHirExpr::Select {
                cond,
                then_expr,
                else_expr,
                ..
            } => within(cond) || within(then_expr) || within(else_expr),
        }
}

fn stmt_address(stmt: &PreHirStmt) -> Option<u64> {
    match stmt {
        PreHirStmt::Assign { origin, .. } | PreHirStmt::Expr(_, origin) => origin.address(),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::midend::builder::materialize::test_support::{
        block_at, pcode_function, test_options,
    };

    fn var(name: &str) -> PreHirExpr {
        PreHirExpr::Var(name.into())
    }

    fn assign(name: &str, value: PreHirExpr) -> PreHirStmt {
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.into()),
            rhs: value,
        }
    }

    /// Whether `m`, assigned at the end of block 0, is seen only by its merge,
    /// block 3. Block 0 also reaches it through 1, and leaves through 2.
    fn is_seen_by_the_merge_alone(
        elsewhere: Vec<PreHirStmt>,
        leaving: Option<PreHirExpr>,
        beside: Option<SplitJoinCopy>,
    ) -> bool {
        let blocks = [vec![1, 3], vec![2, 3], vec![], vec![]];
        let blocks = (0..).zip(blocks).map(|(index, successors)| {
            let mut block = block_at(0x1000 * (u64::from(index) + 1), index, Vec::new());
            block.successors = successors;
            block
        });
        let pcode = pcode_function(blocks.collect());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);
        let mut bodies: LoweredBodies = vec![Default::default(); 4];
        bodies[2] = elsewhere.into();
        bodies[3] = vec![assign("x", var("m"))].into();
        let copy = SplitJoinCopy {
            block: 0,
            join: "m".into(),
            value: var("a"),
        };
        let reads = PlannedReads {
            bodies: &bodies,
            leaving: &[leaving, None, None, None],
            copies: std::iter::once(&copy).chain(&beside).collect(),
            at_merge: Vec::new(),
        };
        builder.is_read_only_after(3, &copy, &reads)
    }

    #[test]
    fn a_copy_may_stand_where_only_its_merge_reads_it() {
        assert!(is_seen_by_the_merge_alone(Vec::new(), None, None));
        let replaced_first = vec![assign("m", var("b")), assign("x", var("m"))];
        assert!(is_seen_by_the_merge_alone(replaced_first, None, None));
    }

    #[test]
    fn a_copy_may_not_overwrite_what_another_path_reads() {
        let read = vec![assign("x", var("m"))];
        assert!(!is_seen_by_the_merge_alone(read, None, None));
        assert!(!is_seen_by_the_merge_alone(
            Vec::new(),
            Some(var("m")),
            None
        ));
    }

    #[test]
    fn a_copy_may_not_overwrite_what_another_planned_copy_reads() {
        for block in [0, 1] {
            let reader = SplitJoinCopy {
                block,
                join: "n".into(),
                value: var("m"),
            };
            assert!(!is_seen_by_the_merge_alone(Vec::new(), None, Some(reader)));
        }
    }

    /// The merge of the low half of a register gets `incoming` on both edges
    /// from the eight-byte variable `whole`; what a repair assigns instead.
    fn carried(incoming: PreHirExpr) -> PreHirExpr {
        let pcode = pcode_function(Vec::new());
        let options = test_options();
        let builder = PreviewBuilder::new(&pcode, &options, None);
        let select = MergeSelect {
            name: "low".into(),
            storage: Varnode {
                space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
                offset: 0x18,
                size: 4,
                is_constant: false,
                constant_val: 0,
            },
            branch: 0,
            incoming: vec![(0, incoming.clone()), (1, incoming)],
            select: var("unused"),
        };
        let write = ReachingWrite {
            site: LoweringSite {
                block_idx: 0,
                op_idx: 0,
            },
            name: "whole".into(),
            width: 8,
        };
        builder.carried_value(&select, &write)
    }

    #[test]
    fn a_repair_brings_as_much_of_the_value_as_the_select_did() {
        let low = type_from_size(4, false);
        let whole = PreHirExpr::Cast {
            ty: type_from_size(8, false),
            expr: Box::new(var("a")),
        };
        assert_eq!(carried(whole), var("whole"));
        let cut = PreHirExpr::Cast {
            ty: low.clone(),
            expr: Box::new(var("whole")),
        };
        assert_eq!(carried(PreHirExpr::Const(0, low)), cut);
    }
}
