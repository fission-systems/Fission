//! Register reads that come out as a name without the value they read.
//!
//! A register that scalar SSA emission declines is named write by write, and a
//! read is given the name some write left behind. That name can miss the value
//! in two ways. Behind a merge, another write may reach the read under another
//! name; and an expression may be read further down than it was computed, past
//! the next write:
//!
//! ```c
//! changed = 0;
//! do {
//!     flag = changed & 1;             // the first write's name, not the loop's
//!     ptr = 1;                        // the loop's writes of the register
//!     if (volume[i] == 65536) ptr = 0;
//! } while (++i != n);
//! ```
//!
//! Reads are recorded while they are lowered. After the first lowering a name
//! is followed along every path (`track.rs`): it has the register's value after
//! a write that was emitted under it, and loses it at any other write of the
//! register and at any other assignment of the name. A read whose name may not
//! have the value, or may be assigned before the expression is read, is given a
//! variable of its own (`Origin`):
//!
//! - behind a merge, one that is assigned after every write reaching the merge.
//!   It changes only right after the register does, so it has the register's
//!   value wherever one of those writes was the last, loops included;
//! - where such a write runs before the expression is read, one that takes the
//!   value at the head of the merge, unless control can be back there by then;
//! - behind a single write, one assigned after that write, or at the entry.
//!
//! The function is then lowered again with those variables. The result is kept
//! only if it is the first lowering but for the new names and assignments.
//!
//! Only FCS runs do this ([`is_enabled`]); in others nothing is recorded.
use super::join_web::{
    AnyValueAfter, JoinReadKey, join_web_diag_enabled, reads_before_assignment_past,
};
use super::split_joins::LoweredBodies;
use super::*;
use fission_midend_prehir::util::var_rename::{rename_vars_in_expr, rename_vars_in_stmts};
use fission_midend_structuring::guarded_tail_pure::{expr_contains_var, stmt_reads_var};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

mod track;
pub(super) use track::{FirstLowering, NameTrack};

/// A point of a block. What a block does before its first operation is at
/// [`HEAD`], an operation at [`at_op`].
pub(super) type Point = (usize, usize);

pub(super) const HEAD: usize = 1;

pub(super) fn at_op(op_idx: usize) -> usize {
    op_idx + HEAD + 1
}

/// Space, offset and size of a register.
pub(super) type Storage = (u64, u64, u32);

/// Where an expression is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ReadAt {
    pub(super) point: Point,
    /// The block control comes straight from whenever the value read counts:
    /// a `return` that several blocks share states what one of them left in
    /// the register.
    pub(super) along: Option<usize>,
}

/// The names one read came out as, each with every place its expression was
/// put at.
type ReadNames = Vec<(String, Vec<ReadAt>)>;

/// The recorded reads of one lowering. Trial forks share them until one adds
/// its own.
pub(super) type NamedReads = Rc<HashMap<JoinReadKey, ReadNames>>;

/// A read, and the name it came out as.
pub(super) type NamedRead = (JoinReadKey, String);

/// Reads, each with the places its expression is read at.
type StaleReads = BTreeMap<NamedRead, Vec<ReadAt>>;

/// Where the value of a register comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Origin {
    Entry,
    /// The write at this block and operation.
    Write(usize, usize),
    /// The merge at the head of this block, followed from write to write.
    Merge(usize),
    /// The same, as it was when the block was entered.
    Latch(usize),
}

/// The variable for one origin of a register, by the name its reads had.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct StaleName {
    origin: Origin,
    storage: Storage,
    name: String,
}

/// Where in its block a copy stands.
#[derive(Debug, Clone, PartialEq)]
enum CopyPlace {
    Start,
    /// After the last statement of the instruction at this address that
    /// assigns this variable.
    AfterWrite(u64, String),
}

/// An assignment of a new variable.
#[derive(Debug, Clone)]
pub(super) struct CarrierCopy {
    pub(super) block: usize,
    place: CopyPlace,
    pub(super) value: PreHirExpr,
}

/// A new variable, and the register whose value it carries. Only the reads it
/// was made for read it.
#[derive(Debug, Clone)]
pub(super) struct Carrier {
    pub(super) binding: PreHirBinding,
    pub(super) copies: Vec<CarrierCopy>,
    /// The writes that state nothing, by instruction address and the name the
    /// statement assigns.
    unstated: Vec<(u64, String)>,
}

/// What stale reads are given in a rebuild.
#[derive(Debug, Default)]
pub(super) struct StaleReadRepairs {
    carriers: BTreeMap<StaleName, Carrier>,
    reads: BTreeMap<NamedRead, StaleName>,
    /// The stale reads no variable was found for, and those that cannot be
    /// judged.
    unrepaired: StaleReads,
}

/// The builder as the first lowering's prelude left it: the repair resumes
/// there instead of running a prelude again. Preludes are a third of what a
/// second lowering costs; a copy of the builder costs under 1% of one.
pub(super) struct PreludeResume<'a> {
    builder: PreviewBuilder<'a>,
    /// The `nir_build` work the prelude charged.
    charged: u64,
}

impl<'a> PreludeResume<'a> {
    pub(super) fn new(builder: &PreviewBuilder<'a>, charged: u64) -> Self {
        let mut builder = builder.resume_point();
        builder.join_web.aborted = Default::default();
        Self { builder, charged }
    }

    /// The same state for one more rebuild.
    pub(super) fn copy(&self) -> Self {
        Self::new(&self.builder, self.charged)
    }

    /// The builder, with the prelude's work charged to the meter bound now as
    /// if it had run again.
    pub(super) fn resume(self) -> PreviewBuilder<'a> {
        let stage = fission_core::work_budget::WorkStage::NirBuild;
        fission_core::work_budget::charge(stage, self.charged);
        self.builder
    }
}

/// Whether this run repairs stale reads: only one that may take FCS's layout.
/// About one function in ten has such a read and is lowered twice, which is
/// more than a default run can pay.
pub(super) fn is_enabled() -> bool {
    fission_midend_structuring::fcs::host::fcs_driver_enabled()
}

impl Carrier {
    fn read(&self) -> PreHirExpr {
        PreHirExpr::Var(self.binding.name.clone())
    }
}

impl StaleReadRepairs {
    pub(super) fn carriers(&self) -> impl Iterator<Item = &Carrier> {
        self.carriers.values()
    }

    /// The new names, each with the one it replaced.
    fn replaced_names(&self) -> Vec<(String, String)> {
        (self.carriers.iter())
            .map(|(stale, carrier)| (carrier.binding.name.clone(), stale.name.clone()))
            .collect()
    }

    fn carrier_of(&self, read: &NamedRead) -> Option<&Carrier> {
        self.carriers.get(self.reads.get(read)?)
    }

    /// Add the assignments of the new variables to `body`, the statements of
    /// `block`.
    fn insert_copies(&self, block: usize, body: &mut Vec<PreHirStmt>) {
        for carrier in self.carriers() {
            for copy in carrier.copies.iter().filter(|copy| copy.block == block) {
                let at = match &copy.place {
                    CopyPlace::Start => Some(0),
                    CopyPlace::AfterWrite(address, name) => (body.iter())
                        .rposition(|stmt| {
                            stmt_address(stmt) == Some(*address) && stmt_defines_var(stmt, name)
                        })
                        .map(|at| at + 1),
                };
                // Without its place the body is not what was planned, and the
                // comparison with the first lowering drops the rebuild.
                let Some(at) = at else { continue };
                let assign = PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var(carrier.binding.name.clone()),
                    rhs: copy.value.clone(),
                };
                body.insert(at, assign);
            }
        }
    }
}

impl<'a> PreviewBuilder<'a> {
    /// Record a register read that came out as a name, or give it the variable
    /// a rebuild planned for it. What the scalar-SSA emission owns is right
    /// where it was lowered.
    pub(super) fn note_named_read(&mut self, vn: &Varnode, read: &mut PreHirExpr) {
        if !self.join_web.records_reads() || vn.is_constant || !is_register_space_id(vn.space_id) {
            return;
        }
        let (Some(name), Some(site)) = (name_read(read), self.site_of_read()) else {
            return;
        };
        let place = self.point_of_expression(site);
        let key = (site.block_idx, site.op_idx, vn.space_id, vn.offset, vn.size);
        let recorded = self.join_web.named_reads.get(&key);
        let recorded = recorded.and_then(|names| names.iter().find(|(known, _)| known == name));
        if recorded.is_some_and(|(_, places)| places.contains(&place)) {
            return;
        }
        let is_moved = place.point != (site.block_idx, at_op(site.op_idx));
        if !is_moved && self.ssa_emission_owns(vn) {
            return;
        }
        if let Some(repairs) = &self.join_web.stale_reads {
            let named = (key, name.clone());
            if let Some(carrier) = repairs.carrier_of(&named) {
                rename_vars_in_expr(read, &[(named.1, carrier.binding.name.clone())]);
            }
            return;
        }
        let name = name.clone();
        let names = (Rc::make_mut(&mut self.join_web.named_reads))
            .entry(key)
            .or_default();
        add_place(names, name, place);
    }

    /// Whether `read` is of a variable a rebuild planned.
    pub(super) fn names_stale_read_carrier(&self, read: &PreHirExpr) -> bool {
        let Some(repairs) = &self.join_web.stale_reads else {
            return false;
        };
        name_read(read)
            .is_some_and(|name| (repairs.carriers()).any(|carrier| carrier.binding.name == *name))
    }

    /// The reads an adopted fork recorded.
    pub(super) fn absorb_named_reads(&mut self, fork: &NamedReads) {
        let own = &mut self.join_web.named_reads;
        if Rc::ptr_eq(own, fork) {
            return;
        }
        let own = Rc::make_mut(own);
        for (key, names) in fork.iter() {
            let known = own.entry(*key).or_default();
            for (name, places) in names {
                for &place in places {
                    add_place(known, name.clone(), place);
                }
            }
        }
    }

    /// Add the copies a rebuild planned in `block`.
    pub(super) fn insert_stale_read_copies(&self, block: usize, body: &mut Vec<PreHirStmt>) {
        if let Some(repairs) = &self.join_web.stale_reads {
            repairs.insert_copies(block, body);
        }
    }

    /// The operation the read being lowered belongs to, by p-code block.
    fn site_of_read(&self) -> Option<LoweringSite> {
        let site = self.current_lowering_site?;
        let site = match self.join_web.operation_site {
            Some((operation, call_site)) if call_site == Some(site) => operation,
            _ => site,
        };
        Some(LoweringSite {
            block_idx: self.pcode_block_idx(site.block_idx),
            op_idx: site.op_idx,
        })
    }

    /// Where the expression being lowered for `site` will be read.
    fn point_of_expression(&self, site: LoweringSite) -> ReadAt {
        let point = match (self.join_web.pin, self.lowering.placement_site) {
            (Some(pin), _) => (self.pcode_block_idx(pin.block_idx), HEAD),
            (None, Some(placed)) => (self.pcode_block_idx(placed.block_idx), at_op(placed.op_idx)),
            (None, None) => (site.block_idx, at_op(site.op_idx)),
        };
        let along = self.join_web.returned_from.filter(|&pred| pred != point.0);
        ReadAt { point, along }
    }

    /// Lower the function again with a variable for every stale read of
    /// `first`, this builder's lowering, and return the result if it is `first`
    /// but for those. The caller owns the per-thread wave counters.
    pub(super) fn rebuild_with_stale_read_repairs(
        &self,
        address: u64,
        resume: Option<PreludeResume<'a>>,
    ) -> Option<(PreviewBuilder<'a>, PreHirFunction)> {
        let name = self.current_function_name.as_deref()?;
        let bodies = self.lowered_bodies()?;
        let repairs = self.plan_stale_read_repairs(&FirstLowering::new(self, &bodies));
        if repairs.reads.is_empty() {
            return None;
        }
        if join_web_diag_enabled() {
            eprintln!("[JOINWEB] stale-read fn=0x{address:x} plan={repairs:?}");
        }
        // A join web or a split join's copies in this builder were set after
        // the first lowering's prelude, so they are set after it here too. A
        // prelude that had them would try its SSA plan with them, and could
        // refuse the plan this builder was lowered with.
        let mut fresh = resume?.resume();
        fresh.join_web.seed = self.join_web.seed.clone();
        fresh.join_web.edge_copies = Rc::clone(&self.join_web.edge_copies);
        fresh.plan_stale_read_carriers(Rc::new(repairs));
        let second = fresh.build_hir_after_prelude(name, address).ok()?;
        if !self.is_first_lowering_but_for_repairs(&bodies, &fresh, &second) {
            if join_web_diag_enabled() {
                eprintln!("[JOINWEB] stale-read-discarded fn=0x{address:x}");
            }
            return None;
        }
        Some((fresh, second))
    }

    /// Lower with the variables of `repairs`.
    pub(super) fn plan_stale_read_carriers(&mut self, repairs: Rc<StaleReadRepairs>) {
        for (stale, carrier) in &repairs.carriers {
            let binding = carrier.binding.clone();
            self.record_register_origin(&binding.name, stale.storage.1, stale.storage.2);
            self.temps.insert(binding.name.clone(), binding);
        }
        self.join_web.stale_reads = Some(repairs);
    }

    /// A variable for every read whose name may not have its value.
    fn plan_stale_read_repairs(&self, first: &FirstLowering<'_>) -> StaleReadRepairs {
        let mut next_id = self.temp_next_id;
        let (stale, unknown) = self.stale_reads(first);
        let mut repairs = StaleReadRepairs {
            unrepaired: unknown,
            ..StaleReadRepairs::default()
        };
        for (read, places) in stale {
            let stale = self.stale_name_of(&read, &places, first).filter(|stale| {
                (self.add_carrier(stale, (&mut repairs, &mut next_id), first)).is_some()
            });
            match stale {
                Some(stale) => {
                    repairs.reads.insert(read, stale);
                }
                None => {
                    repairs.unrepaired.insert(read, places);
                }
            }
        }
        repairs
    }

    /// The reads of this lowering whose name may not have the register's
    /// value, or cannot be followed: all of `first`'s, or those its rebuild
    /// left.
    pub(super) fn unrepaired_stale_reads(&self, first: &FirstLowering<'_>) -> StaleReads {
        match &self.join_web.stale_reads {
            Some(repairs) => repairs.unrepaired.clone(),
            None => {
                let (mut stale, unknown) = self.stale_reads(first);
                stale.extend(unknown);
                stale
            }
        }
    }

    /// The recorded reads, with the places that still read the name, by the
    /// name and the register they read.
    fn reads_by_name<'s>(
        &'s self,
        first: &FirstLowering<'_>,
    ) -> BTreeMap<(&'s String, Storage), Vec<(JoinReadKey, Vec<ReadAt>)>> {
        let mut by_name: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for (key, names) in self.join_web.named_reads.iter() {
            for (name, places) in names {
                let mut places = places.clone();
                places.retain(|place| self.is_read_at(name, place.point, first));
                if !places.is_empty() {
                    let storage = (key.2, key.3, key.4);
                    let reads = by_name.entry((name, storage)).or_default();
                    reads.push((*key, places));
                }
            }
        }
        by_name
    }

    /// The recorded reads whose name may not have the register's value, or may
    /// lose it before their expression is read, and those whose name cannot be
    /// followed, in a fixed order.
    fn stale_reads(&self, first: &FirstLowering<'_>) -> (StaleReads, StaleReads) {
        let mut stale = BTreeMap::new();
        let mut unknown = BTreeMap::new();
        for ((name, storage), reads) in self.reads_by_name(first) {
            let Some(track) = self.track_of(name, storage, first) else {
                let reads = reads.into_iter();
                unknown.extend(reads.map(|(key, places)| ((key, name.clone()), places)));
                continue;
            };
            let is_owned = self.ssa_emission_owns(&register_varnode(storage));
            for (key, places) in reads {
                if self.is_stale(&key, &places, &track, is_owned) {
                    stale.insert((key, name.clone()), places);
                }
            }
        }
        (stale, unknown)
    }

    fn is_stale(
        &self,
        read: &JoinReadKey,
        places: &[ReadAt],
        track: &NameTrack<'_>,
        is_owned: bool,
    ) -> bool {
        let from = (read.0, at_op(read.1));
        if !is_owned && !track.has_value_at(from) {
            // The value of a single write may be read under the name it was
            // copied from, which never stood for this register.
            let is_behind_merge = || {
                let origin = self.origin_of(read, &track.writes);
                matches!(origin, Some(Origin::Merge(_)) | None)
            };
            if track.ever_has_value() || is_behind_merge() {
                return true;
            }
        }
        (places.iter()).any(|&to| self.runs_between(&track.assigned, from, to))
    }

    /// Whether what the first lowering has at the point reads `name`. An
    /// expression may have been lowered for a statement that was not kept.
    fn is_read_at(&self, name: &str, (block, at): Point, first: &FirstLowering<'_>) -> bool {
        let lifted = &self.pcode.blocks[block];
        let ops = &lifted.ops;
        // A structuring driver may hold a condition lowered before the
        // block's statements were, not the one that is cached now.
        if at >= at_op(ops.len().saturating_sub(1)) && !returns(lifted) {
            return true;
        }
        let op = at.checked_sub(at_op(0)).and_then(|op_idx| ops.get(op_idx));
        let address = op.map(|op| op.address);
        if (first.statements_at(block, address)).any(|stmt| stmt_reads_var(stmt, name)) {
            return true;
        }
        let is_last = op.is_none_or(|op| Some(op.address) == ops.last().map(|op| op.address));
        is_last && at != HEAD && first.leaving_reads(block, name)
    }

    /// Where the value a read finds in its register comes from. `None` when
    /// that is not known to be one write of all of it.
    fn origin_of(&self, read: &JoinReadKey, writes: &track::RegisterWrites) -> Option<Origin> {
        let &(mut block, op, space, offset, size) = read;
        let storage = register_varnode((space, offset, size));
        let mut before = op;
        let mut seen = BTreeSet::new();
        while seen.insert(block) {
            if let Some(op_idx) = writes.last_before(block, before) {
                let site = LoweringSite {
                    block_idx: block,
                    op_idx,
                };
                let is_plain = self.writes_all_of_storage(site, &storage)
                    && !self.op_is_inside_same_block_forward_cmov_body(
                        &self.pcode.blocks[block],
                        op_idx,
                    );
                return is_plain.then_some(Origin::Write(block, op_idx));
            }
            match self.heritage_predecessors.get(block)?.as_slice() {
                [] => return (block == 0).then_some(Origin::Entry),
                [pred] if block != 0 => block = *pred,
                _ => return Some(Origin::Merge(block)),
            }
            before = usize::MAX;
        }
        None
    }

    /// The variable `read` needs to be right at all of `places`.
    fn stale_name_of(
        &self,
        (read, name): &NamedRead,
        places: &[ReadAt],
        first: &FirstLowering<'_>,
    ) -> Option<StaleName> {
        let storage = (read.2, read.3, read.4);
        let mut origin = self.origin_of(read, &first.writes_of(self, storage))?;
        let writes: BTreeSet<Point> = self
            .writes_of(origin, &register_varnode(storage))?
            .into_iter()
            .map(|(block, op_idx)| (block, at_op(op_idx)))
            .collect();
        let from = (read.0, at_op(read.1));
        if (places.iter()).any(|&to| self.runs_between(&writes, from, to)) {
            origin = match origin {
                // Back at the head of the merge, the value it had there is no
                // longer the one that was read.
                Origin::Merge(merge)
                    if !(places.iter()).any(|&to| self.reenters(merge, from, to)) =>
                {
                    Origin::Latch(merge)
                }
                _ => return None,
            };
        }
        Some(StaleName {
            origin,
            storage,
            name: name.clone(),
        })
    }

    /// The writes `origin` chooses from, if every path to it has one.
    fn writes_of(&self, origin: Origin, storage: &Varnode) -> Option<BTreeSet<(usize, usize)>> {
        let block = match origin {
            Origin::Entry => return Some(BTreeSet::new()),
            Origin::Write(block, op_idx) => return Some(BTreeSet::from([(block, op_idx)])),
            Origin::Merge(block) | Origin::Latch(block) => block,
        };
        let mut writes = BTreeSet::new();
        for &pred in self.heritage_predecessors.get(block)? {
            writes.extend(self.writes_reaching_end(pred, storage)?);
        }
        Some(writes)
    }

    /// The blocks that can run between entering `from` and entering `to`.
    fn blocks_between(&self, from: usize, to: usize) -> BTreeSet<usize> {
        if from == to {
            return BTreeSet::new();
        }
        let mut between = BTreeSet::from([from]);
        let mut pending = self.heritage_predecessors[to].clone();
        while let Some(block) = pending.pop() {
            if between.insert(block) {
                pending.extend(&self.heritage_predecessors[block]);
            }
        }
        between
    }

    /// Whether `merge`, which every path to `from` comes through, can be
    /// entered again before what is read at `from` counts at `to`.
    pub(super) fn reenters(&self, merge: usize, from: Point, to: ReadAt) -> bool {
        let (goal, end) = match to.along {
            Some(pred) => (pred, usize::MAX),
            None => to.point,
        };
        if from.0 == goal && from.1 <= end {
            return false;
        }
        // Without passing `from`, where the value is read anew.
        let leads_to_goal = merge == goal
            || from.0 == goal
            || (from.0 != merge && self.blocks_between(from.0, goal).contains(&merge));
        if !leads_to_goal {
            return false;
        }
        // A value chosen at the head of a block for the edge from `from`
        // counts only when control comes straight along that edge.
        let is_edge_value =
            to.along.is_none() && end == HEAD && self.heritage_predecessors[goal].contains(&from.0);
        let mut seen = BTreeSet::from([from.0]);
        if is_edge_value {
            seen.insert(goal);
        }
        let mut pending = self.heritage_successors[from.0].clone();
        while let Some(block) = pending.pop() {
            if block == merge {
                return true;
            }
            if seen.insert(block) {
                pending.extend(&self.heritage_successors[block]);
            }
        }
        false
    }

    /// Whether one of `points` is on a path from `from` to `to` that does not
    /// come back to `from`.
    pub(super) fn runs_between(&self, points: &BTreeSet<Point>, from: Point, to: ReadAt) -> bool {
        match to.along {
            Some(pred) => {
                let (block, end) = to.point;
                self.runs_on_the_way(points, from, (pred, usize::MAX))
                    || points.range((block, 0)..(block, end)).next().is_some()
            }
            None => self.runs_on_the_way(points, from, to.point),
        }
    }

    fn runs_on_the_way(&self, points: &BTreeSet<Point>, from: Point, to: Point) -> bool {
        if from == to || points.is_empty() {
            return false;
        }
        if from.0 == to.0 && from.1 <= to.1 {
            return points.range(from..to).next().is_some();
        }
        let between = self.blocks_between(from.0, to.0);
        let runs = |&(block, at): &Point| {
            let is_before_the_end = block == to.0 && at < to.1;
            match block == from.0 {
                true => at >= from.1,
                false => is_before_the_end || between.contains(&block),
            }
        };
        points.iter().any(runs)
    }

    /// Plan the variable for `stale`, and the one it takes its value from.
    fn add_carrier(
        &self,
        stale: &StaleName,
        (repairs, next_id): (&mut StaleReadRepairs, &mut u32),
        first: &FirstLowering<'_>,
    ) -> Option<PreHirExpr> {
        if let Some(carrier) = repairs.carriers.get(stale) {
            return Some(carrier.read());
        }
        let at_start = |block, value| CarrierCopy {
            block,
            place: CopyPlace::Start,
            value,
        };
        let (copies, unstated) = match stale.origin {
            Origin::Entry => {
                // Only what the register read holds: the rest of a wider
                // parameter is not part of the value.
                let (width, size) = (self.param_width(&stale.name)?, stale.storage.2);
                let value = low_bytes(&stale.name, width, size);
                (
                    vec![(width >= size).then(|| at_start(0, value))?],
                    Vec::new(),
                )
            }
            Origin::Latch(block) => {
                let followed = StaleName {
                    origin: Origin::Merge(block),
                    ..stale.clone()
                };
                let value = self.add_carrier(&followed, (&mut *repairs, &mut *next_id), first)?;
                (vec![at_start(block, value)], Vec::new())
            }
            Origin::Merge(_) | Origin::Write(..) => self.copies_of_writes(stale, first)?,
        };
        let ty = self.type_of_stale(stale);
        let name = loop {
            let name = next_temp_name(&ty, next_id);
            if !self.binding_name_exists(&name) {
                break name;
            }
        };
        let binding = PreHirBinding {
            name,
            ty,
            surface_type_name: None,
            origin: Some(NirBindingOrigin::Temp),
            initializer: None,
        };
        let carrier = Carrier {
            binding,
            copies,
            unstated,
        };
        let read = carrier.read();
        repairs.carriers.insert(stale.clone(), carrier);
        Some(read)
    }

    /// The value of every write `stale` chooses from, right after it, and the
    /// writes that state none. A call that returns nothing leaves the register
    /// undefined: the variable takes nothing from it and may hold anything
    /// past it. Where no write gives a value, nothing would set the variable.
    fn copies_of_writes(
        &self,
        stale: &StaleName,
        first: &FirstLowering<'_>,
    ) -> Option<(Vec<CarrierCopy>, Vec<(u64, String)>)> {
        let storage = register_varnode(stale.storage);
        let mut copies = Vec::new();
        let mut unstated = Vec::new();
        for (block_idx, op_idx) in self.writes_of(stale.origin, &storage)? {
            let site = LoweringSite { block_idx, op_idx };
            let address = self.pcode.blocks[block_idx].ops[op_idx].address;
            if let Some(receiver) = self.void_receiver(site, first) {
                unstated.push((address, receiver.clone()));
                continue;
            }
            let (name, width) = self.stated_write(site, &storage, first)?;
            copies.push(CarrierCopy {
                block: block_idx,
                value: low_bytes(name, width, storage.size),
                place: CopyPlace::AfterWrite(address, name.clone()),
            });
        }
        (!copies.is_empty() || unstated.is_empty()).then_some((copies, unstated))
    }

    /// The name the write at `site` came out under, if it is the receiver of a
    /// call that returns nothing. It only stands for the clobbered register,
    /// and is dropped later (`callsite_type_prop`), so it holds nothing.
    pub(super) fn void_receiver(
        &self,
        site: LoweringSite,
        first: &FirstLowering<'_>,
    ) -> Option<&String> {
        let address = self.pcode.blocks[site.block_idx].ops[site.op_idx].address;
        let name = self.name_of_write(site)?;
        let receiver = (first.statements_at(site.block_idx, Some(address)))
            .rfind(|stmt| stmt_defines_var(stmt, name));
        let Some(PreHirStmt::Assign {
            rhs: PreHirExpr::Call { target, .. },
            ..
        }) = receiver
        else {
            return None;
        };
        let returns_nothing = fission_signatures::callee_leaves_no_result(target)
            || (self.type_context)
                .and_then(|context| context.call_prototype_summaries.get(target))
                .is_some_and(|summary| summary.returns_void);
        returns_nothing.then_some(name)
    }

    /// The variable the write at `site` was emitted under, and its bytes, if a
    /// statement of that instruction assigns it all of `storage` and nothing
    /// else after.
    pub(super) fn stated_write(
        &self,
        site: LoweringSite,
        storage: &Varnode,
        first: &FirstLowering<'_>,
    ) -> Option<(&String, u32)> {
        let ops = &self.pcode.blocks[site.block_idx].ops;
        let address = ops[site.op_idx].address;
        let name = self.name_of_write(site)?;
        let width = (self.lowered_temp_width(name)).or_else(|| self.param_width(name))?;
        let is_stated = (first.statements_at(site.block_idx, Some(address)))
            .any(|stmt| stmt_defines_var(stmt, name));
        let mut later = (ops[site.op_idx + 1..].iter()).take_while(|op| op.address == address);
        let is_last =
            later.all(|op| !self.may_write_storage(op, storage) || widens_itself(op, storage));
        (width >= storage.size && is_stated && is_last).then_some((name, width))
    }

    /// The type the name had, if it has room for the register.
    fn type_of_stale(&self, stale: &StaleName) -> NirType {
        let ty = match self.lowered_temp(&stale.name) {
            Some(temp) => temp.ty.clone(),
            None => self.lookup_expr_source_type(&PreHirExpr::Var(stale.name.clone())),
        };
        let size = stale.storage.2;
        match self.nir_type_byte_size(&ty) >= Some(u64::from(size)) {
            true => ty,
            false => type_from_size(size, false),
        }
    }

    /// The temporary the blocks were lowered with under `name`.
    fn lowered_temp(&self, name: &str) -> Option<&PreHirBinding> {
        let renamed = self.join_web.renamed_temps.get(name);
        self.temps.get(renamed.map_or(name, String::as_str))
    }

    pub(super) fn lowered_temp_width(&self, name: &str) -> Option<u32> {
        u32::try_from(self.nir_type_byte_size(&self.lowered_temp(name)?.ty)?).ok()
    }

    /// The bytes of the parameter `name`, which a write of its register may
    /// have been emitted under.
    pub(super) fn param_width(&self, name: &str) -> Option<u32> {
        let param = self.params.values().find(|param| param.name == name)?;
        u32::try_from(self.nir_type_byte_size(&param.ty)?).ok()
    }

    /// Whether `fresh` lowered every block to this builder's statements with
    /// nothing but the planned names and copies new, and each new variable is
    /// assigned before it is read and has its value there.
    fn is_first_lowering_but_for_repairs(
        &self,
        first: &LoweredBodies,
        fresh: &PreviewBuilder<'_>,
        second: &PreHirFunction,
    ) -> bool {
        let Some(repairs) = &fresh.join_web.stale_reads else {
            return false;
        };
        let renamed = |name: &String| {
            let renamed = fresh.join_web.renamed_temps.get(name);
            renamed.unwrap_or(name).clone()
        };
        let new_names: Vec<String> = (repairs.carriers())
            .map(|carrier| renamed(&carrier.binding.name))
            .collect();
        // Past a write that states nothing, a variable may hold anything: a
        // way through only such writes reads what the register left undefined.
        let any_value: Vec<AnyValueAfter> = (repairs.carriers())
            .flat_map(|carrier| {
                (carrier.unstated.iter()).map(|(address, receiver)| AnyValueAfter {
                    address: *address,
                    receiver: renamed(receiver),
                    holder: renamed(&carrier.binding.name),
                })
            })
            .collect();
        let mut chunks = new_names.chunks(64);
        // Only an FCS run repairs, so the edges the statements take are the ones.
        if chunks.any(|names| reads_before_assignment_past(second, names, &any_value, true)) {
            return false;
        }
        let (Some(bodies), Some(leaving), Some(mut first_leaving)) = (
            fresh.lowered_bodies(),
            fresh.reads_leaving_blocks(),
            self.reads_leaving_blocks(),
        ) else {
            return false;
        };
        let old_names = repairs.replaced_names();
        let leaves_alike = (first_leaving.iter_mut().zip(&leaving)).all(|(first, second)| {
            let mut second = second.clone();
            (second.iter_mut()).for_each(|read| rename_vars_in_expr(read, &old_names));
            *first == second
        });
        let blocks = first.iter().zip(&bodies).enumerate();
        let lowers_alike = |(block, (first, second)): (usize, (&Rc<Vec<_>>, &Rc<Vec<_>>))| {
            let mut expected = first.as_ref().clone();
            repairs.insert_copies(block, &mut expected);
            rename_vars_in_stmts(&mut expected, &old_names);
            let mut second = second.as_ref().clone();
            rename_vars_in_stmts(&mut second, &old_names);
            expected == second
        };
        leaves_alike
            && { blocks }.all(lowers_alike)
            && fresh.merge_carriers_reach_their_reads(repairs, &bodies, &leaving)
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
        (0..self.pcode.blocks.len())
            .map(&mut read_by)
            .collect::<Result<_, MlilPreviewError>>()
            .ok()
    }

    /// Whether every read of a variable that follows a merge from write to
    /// write is at a place none of its assignments can run before, coming from
    /// the merge.
    fn merge_carriers_reach_their_reads(
        &self,
        repairs: &StaleReadRepairs,
        bodies: &LoweredBodies,
        leaving: &[Option<PreHirExpr>],
    ) -> bool {
        repairs.carriers.iter().all(|(stale, carrier)| {
            let Origin::Merge(merge) = stale.origin else {
                return true;
            };
            let name = &carrier.binding.name;
            let first_assigned: Vec<Option<usize>> = (bodies.iter())
                .map(|body| body.iter().position(|stmt| stmt_defines_var(stmt, name)))
                .collect();
            (0..bodies.len()).all(|block| {
                let leaves = (leaving[block].iter()).any(|read| expr_contains_var(read, name));
                let last_read = match leaves {
                    true => Some(bodies[block].len()),
                    false => (bodies[block].iter()).rposition(|stmt| stmt_reads_var(stmt, name)),
                };
                last_read.is_none_or(|read| {
                    first_assigned[block].is_none_or(|at| at >= read)
                        && (self.blocks_between(merge, block).iter())
                            .all(|&between| first_assigned[between].is_none())
                })
            })
        })
    }
}

fn add_place(names: &mut ReadNames, name: String, place: ReadAt) {
    match names.iter_mut().find(|(known, _)| *known == name) {
        Some((_, places)) if places.contains(&place) => {}
        Some((_, places)) => places.push(place),
        None => names.push((name, vec![place])),
    }
}

fn returns(block: &crate::pcode::PcodeBasicBlock) -> bool {
    (block.ops.last()).is_some_and(|op| op.opcode == PcodeOpcode::Return)
}

/// The name `expr` is a read of, cast or not.
pub(super) fn name_read(expr: &PreHirExpr) -> Option<&String> {
    match expr {
        PreHirExpr::Var(name) => Some(name),
        PreHirExpr::Cast { expr, .. } => name_read(expr),
        _ => None,
    }
}

pub(super) fn register_varnode((space_id, offset, size): Storage) -> Varnode {
    Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

/// The low `size` bytes of the variable `name`, which has `width`.
pub(super) fn low_bytes(name: &str, width: u32, size: u32) -> PreHirExpr {
    let read = PreHirExpr::Var(name.to_string());
    if width == size {
        return read;
    }
    PreHirExpr::Cast {
        ty: type_from_size(size, false),
        expr: Box::new(read),
    }
}

/// Whether `op` extends the register `storage` is part of from a part that has
/// all of `storage`, and so leaves it as it was.
pub(super) fn widens_itself(op: &PcodeOp, storage: &Varnode) -> bool {
    matches!(op.opcode, PcodeOpcode::IntZExt | PcodeOpcode::Copy)
        && op.inputs.first().is_some_and(|input| {
            input.space_id == storage.space_id
                && input.offset == storage.offset
                && input.size >= storage.size
        })
}

pub(super) fn stmt_defines_var(stmt: &PreHirStmt, name: &str) -> bool {
    fission_midend_structuring::guarded_tail_pure::stmt_defines_var(stmt, name)
}

/// The instruction a statement was lowered from.
pub(super) fn stmt_address(stmt: &PreHirStmt) -> Option<u64> {
    match stmt {
        PreHirStmt::Assign { origin, .. } | PreHirStmt::Expr(_, origin) => origin.address(),
        _ => None,
    }
}
