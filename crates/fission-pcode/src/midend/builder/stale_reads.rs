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
//!     // test dl, 1; mov dl, 1; jne
//!     flag = changed & 1;             // the first write's name, not the loop's
//!     ptr = 1;                        // the loop's writes of the register
//!     if (ptr & 1) continue;          // the test again, after `mov dl, 1`
//!     if (volume[i] == 65536) ptr = 0;
//! } while (++i != n);
//! ```
//!
//! Reads are recorded while they are lowered. After the first lowering a name
//! is followed along every path: it has the register's value after a write
//! that was emitted under it, and loses it at any other write of the register
//! and at any other assignment of the name. A read whose name may not have the
//! value, or may be assigned before the expression is read, is given a variable
//! of its own (`Origin`):
//!
//! - behind a merge, one that is assigned after every write reaching the merge.
//!   It changes only right after the register does, so it has the register's
//!   value wherever one of those writes was the last, loops included;
//! - where such a write runs before the expression is read, one that takes the
//!   value at the head of the merge;
//! - behind a single write, one assigned after that write, or at the entry.
//!
//! The rebuild of `split_joins.rs` is kept if it is the first lowering but for
//! those names and assignments.
use super::inline_selects::Place;
use super::join_web::{JoinReadKey, reads_before_assignment};
use super::merge_selects::stmt_address;
use super::select_carriers::{Carrier, CarrierNames};
use super::split_joins::{CopyPlace, LoweredBodies, ReachingWrite, SplitJoinCopy, low_bytes};
use super::*;
use fission_midend_prehir::util::var_rename::rename_var_in_expr;
use fission_midend_structuring::guarded_tail_pure::{
    expr_contains_var, slice_defines_var, stmt_defines_var, stmt_reads_var,
};
use std::collections::{BTreeMap, BTreeSet};

/// A point of a block. What a block does before its first operation is at
/// [`HEAD`], an operation at [`at_op`], a copy that ends it behind them all.
type Point = (usize, usize);

const HEAD: usize = 1;

fn at_op(op_idx: usize) -> usize {
    op_idx + HEAD + 1
}

/// Where an expression is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ReadAt {
    point: Point,
    /// The block control comes straight from whenever the value read counts:
    /// a `return` that several blocks share states what one of them left in
    /// the register.
    along: Option<usize>,
}

/// A read, and the name it came out as.
type NamedRead = (JoinReadKey, String);

/// A read and the places its expression ended up at.
type PlacedRead<'r> = (&'r NamedRead, BTreeSet<ReadAt>);

/// The reads of a register's bytes under one name.
type ReadsByName<'r> = BTreeMap<(&'r String, (u64, u64, u32)), Vec<PlacedRead<'r>>>;

/// The recorded reads of one lowering, with every point their expression was
/// placed at.
pub(super) type NamedReads = BTreeMap<NamedRead, BTreeSet<ReadAt>>;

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
    storage: (u64, u64, u32),
    name: String,
}

/// What stale reads are given in a rebuild.
#[derive(Debug, Clone, Default)]
pub(super) struct StaleReadRepairs {
    carriers: BTreeMap<StaleName, Carrier>,
    reads: BTreeMap<NamedRead, StaleName>,
}

/// What a name goes through, block by block.
struct NameTrack {
    /// Where it gets or loses the value of a register, in order.
    effects: Vec<Vec<(usize, bool)>>,
    /// Where it is assigned.
    assigned: BTreeSet<Point>,
    /// The blocks every path enters with the name having the value.
    entering: Vec<bool>,
}

/// The statements of a lowered block that assign `name`.
struct AssignedIn<'b> {
    block: usize,
    name: &'b String,
    assigning: Vec<&'b PreHirStmt>,
}

/// What an operation's statement does to a name.
#[derive(PartialEq)]
enum Assignment {
    None,
    /// It is what the operation writes.
    Write,
    /// It widens the name in place.
    Unchanged,
    /// It gets a value the instruction wrote under another name.
    Copy,
}

impl<'b> AssignedIn<'b> {
    /// The last of them the instruction at `address` was lowered to.
    fn last_at(&self, address: u64) -> Option<&'b PreHirStmt> {
        let mut stmts = self.assigning.iter().rev();
        stmts
            .find(|stmt| stmt_address(stmt) == Some(address))
            .copied()
    }
}

impl StaleReadRepairs {
    pub(super) fn is_empty(&self) -> bool {
        self.reads.is_empty()
    }

    pub(super) fn carriers(&self) -> impl Iterator<Item = &Carrier> {
        self.carriers.values()
    }

    pub(super) fn copies(&self) -> impl Iterator<Item = &SplitJoinCopy> {
        self.carriers().flat_map(|carrier| &carrier.copies)
    }

    /// The new names, each with the one it replaced.
    pub(super) fn replaced_names(&self) -> Vec<(String, String)> {
        (self.carriers.iter())
            .map(|(stale, carrier)| (carrier.binding.name.clone(), stale.name.clone()))
            .collect()
    }

    fn carrier_of(&self, read: &NamedRead) -> Option<&Carrier> {
        self.carriers.get(self.reads.get(read)?)
    }
}

impl NameTrack {
    /// The name is assigned at `point`; does it have the register's value then?
    fn assign(&mut self, point: Point, has_value: bool) {
        self.assigned.insert(point);
        self.effects[point.0].push((point.1, has_value));
    }

    /// Whether an operation gives the name the register's value.
    fn ever_has_value(&self) -> bool {
        self.effects
            .iter()
            .flatten()
            .any(|&(_, has_value)| has_value)
    }

    fn has_value_at(&self, (block, at): Point) -> bool {
        let before = self.effects[block].iter().rev().find(|(by, _)| *by < at);
        before.map_or(self.entering[block], |(_, has_value)| *has_value)
    }

    /// Follow the name along every edge; `on_entry` says whether it has the
    /// value when the function begins.
    fn enter_blocks(&mut self, predecessors: &[Vec<usize>], on_entry: bool) {
        let mut has_changed = true;
        while has_changed {
            has_changed = false;
            for block in 0..self.effects.len() {
                let preds = predecessors.get(block).map_or(&[][..], Vec::as_slice);
                let has_value = (block != 0 || on_entry)
                    && (block == 0 || !preds.is_empty())
                    && (preds.iter()).all(|&pred| self.has_value_at((pred, usize::MAX)));
                has_changed |= has_value != self.entering[block];
                self.entering[block] = has_value;
            }
        }
    }
}

impl<'a> PreviewBuilder<'a> {
    /// Record a register read that came out as a name, or give it the variable
    /// a rebuild planned for it. What the scalar-SSA emission owns is right
    /// where it was lowered.
    pub(super) fn note_named_read(&mut self, vn: &Varnode, read: &mut PreHirExpr) {
        if vn.is_constant || !is_register_space_id(vn.space_id) {
            return;
        }
        let (Some(name), Some(site)) = (name_read(read), self.site_of_read()) else {
            return;
        };
        let place = self.point_of_expression(site);
        let is_moved = place.point != (site.block_idx, at_op(site.op_idx));
        if !is_moved && self.ssa_emission_owns(vn) {
            return;
        }
        let key = (
            (site.block_idx, site.op_idx, vn.space_id, vn.offset, vn.size),
            name.clone(),
        );
        if let Some(carrier) = self.join_web.stale_reads.carrier_of(&key) {
            rename_var_in_expr(read, &[(key.1, carrier.binding.name.clone())]);
            return;
        }
        let places = self.join_web.named_reads.entry(key).or_default();
        places.insert(place);
    }

    /// Whether `read` is of a variable a rebuild planned.
    pub(super) fn names_stale_read_carrier(&self, read: &PreHirExpr) -> bool {
        name_read(read).is_some_and(|name| {
            (self.join_web.stale_reads.carriers()).any(|carrier| carrier.binding.name == *name)
        })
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
        let point = match (self.join_web.pin, self.placement_site) {
            (Some(pin), _) => (self.pcode_block_idx(pin.block_idx), HEAD),
            (None, Some(placed)) => (self.pcode_block_idx(placed.block_idx), at_op(placed.op_idx)),
            (None, None) => (site.block_idx, at_op(site.op_idx)),
        };
        let along = self.join_web.returned_from.filter(|&pred| pred != point.0);
        ReadAt { point, along }
    }

    /// A variable for every read whose name may not have its value. `copies`
    /// are the assignments planned for other merges.
    pub(super) fn plan_stale_read_repairs(
        &self,
        names: &mut CarrierNames,
        copies: &[SplitJoinCopy],
    ) -> StaleReadRepairs {
        let mut repairs = StaleReadRepairs::default();
        if self.join_web.named_reads.is_empty() {
            return repairs;
        }
        let (Some(bodies), Some(mut leaving)) =
            (self.lowered_bodies(), self.reads_leaving_blocks())
        else {
            return repairs;
        };
        if self.returns_nothing() {
            for (block, read) in self.pcode.blocks.iter().zip(&mut leaving) {
                read.take_if(|_| returns(block));
            }
        }
        for (read, places) in self.stale_reads((&bodies, &leaving), copies) {
            let Some(stale) = self.stale_name_of(read, &places) else {
                continue;
            };
            if self
                .add_carrier(&stale, (&mut repairs, &mut *names), &bodies)
                .is_some()
            {
                repairs.reads.insert(read.clone(), stale);
            }
        }
        repairs
    }

    /// Whether the value of every `return` is dropped later on: what the exit
    /// register holds is no result.
    fn returns_nothing(&self) -> bool {
        let hints = (self.type_context).and_then(|context| context.function_hints.as_ref());
        let declared = hints.and_then(|hints| hints.return_type_name.as_deref());
        declared.is_some_and(|name| name.trim() == "void")
            || self.return_register_unwritten_on_a_return_path()
    }

    /// The recorded reads, with the places that still read the name, by the name
    /// and the register they read.
    fn reads_by_name(
        &self,
        (bodies, leaving): (&LoweredBodies, &[Option<PreHirExpr>]),
    ) -> ReadsByName<'_> {
        let mut by_name = ReadsByName::new();
        for (read, places) in &self.join_web.named_reads {
            let ((_, _, space, offset, size), name) = read;
            let mut places = places.clone();
            places.retain(|place| self.is_read_at(name, place.point, (bodies, leaving)));
            if !places.is_empty() {
                let storage = (*space, *offset, *size);
                let reads = by_name.entry((name, storage)).or_default();
                reads.push((read, places));
            }
        }
        by_name
    }

    /// The recorded reads whose name may not have the register's value, or may
    /// lose it before their expression is read.
    fn stale_reads<'r>(
        &'r self,
        lowered: (&LoweredBodies, &[Option<PreHirExpr>]),
        copies: &[SplitJoinCopy],
    ) -> Vec<PlacedRead<'r>> {
        let mut stale = Vec::new();
        for ((name, storage), reads) in self.reads_by_name(lowered) {
            let storage = register_varnode(storage);
            if let Some(track) = self.track_of((name, &storage), lowered.0, copies) {
                let is_stale = |read: &PlacedRead<'_>| self.is_stale(read, &track, &storage);
                stale.extend(reads.into_iter().filter(is_stale));
            }
        }
        stale.sort();
        stale
    }

    fn is_stale(
        &self,
        (read, places): &PlacedRead<'_>,
        track: &NameTrack,
        storage: &Varnode,
    ) -> bool {
        let from = (read.0.0, at_op(read.0.1));
        let is_behind_merge = matches!(self.origin_of(&read.0), Some(Origin::Merge(_)) | None);
        // The value of a single write may be read under the name it was copied
        // from, which never stood for this register.
        let is_checked = is_behind_merge || track.ever_has_value();
        (is_checked && !self.ssa_emission_owns(storage) && !track.has_value_at(from))
            || (places.iter()).any(|&to| self.runs_between(&track.assigned, from, to))
    }

    /// Whether what the first lowering has at `place` reads `name`. An
    /// expression may have been lowered for a statement that was not kept.
    fn is_read_at(
        &self,
        name: &str,
        (block, at): Point,
        (bodies, leaving): (&LoweredBodies, &[Option<PreHirExpr>]),
    ) -> bool {
        let ops = &self.pcode.blocks[block].ops;
        // A structuring driver may hold a condition lowered before the
        // block's statements were, not the one that is cached now.
        if at >= at_op(ops.len().saturating_sub(1)) && !returns(&self.pcode.blocks[block]) {
            return true;
        }
        let op = at.checked_sub(at_op(0)).and_then(|op_idx| ops.get(op_idx));
        let address = op.map(|op| op.address);
        let is_last = op.is_none_or(|op| Some(op.address) == ops.last().map(|op| op.address));
        (bodies[block].iter())
            .any(|stmt| stmt_address(stmt) == address && stmt_reads_var(stmt, name))
            || (is_last && at != HEAD)
                && (leaving[block].iter()).any(|read| expr_contains_var(read, name))
    }

    /// `None` when `name` is assigned by a statement of no known operation.
    fn track_of(
        &self,
        (name, storage): (&String, &Varnode),
        bodies: &LoweredBodies,
        copies: &[SplitJoinCopy],
    ) -> Option<NameTrack> {
        let mut track = NameTrack {
            effects: vec![Vec::new(); bodies.len()],
            assigned: BTreeSet::new(),
            entering: vec![true; bodies.len()],
        };
        for (block, body) in bodies.iter().enumerate() {
            let assigning = (body.iter())
                .filter(|stmt| stmt_defines_var(stmt, name))
                .collect();
            let lowered = AssignedIn {
                block,
                name,
                assigning,
            };
            self.track_block(&lowered, storage, &mut track)?;
            if (copies.iter()).any(|copy| copy.block == block && copy.join == *name) {
                track.assign((block, at_op(self.pcode.blocks[block].ops.len())), true);
            }
        }
        let on_entry = self.is_param_in(name, storage);
        track.enter_blocks(&self.heritage_predecessors, on_entry);
        Some(track)
    }

    /// Whether `name` is the parameter that comes in the register `storage`.
    fn is_param_in(&self, name: &str, storage: &Varnode) -> bool {
        self.abi_state()
            .param_slot_for_varnode(storage)
            .and_then(|index| self.params.get(&index))
            .is_some_and(|param| param.name == name)
    }

    fn track_block(
        &self,
        lowered: &AssignedIn<'_>,
        storage: &Varnode,
        track: &mut NameTrack,
    ) -> Option<()> {
        let block = lowered.block;
        let ops = &self.pcode.blocks[block].ops;
        for stmt in &lowered.assigning {
            let Some(address) = stmt_address(stmt) else {
                let (_, space, offset, size) = self.select_named(lowered.name, block)?;
                let read = (storage.space_id, storage.offset, storage.size);
                track.assign((block, HEAD), (space, offset, size) == read);
                continue;
            };
            if !ops.iter().any(|op| op.address == address) {
                return None;
            }
        }
        for op_idx in 0..ops.len() {
            let at = (block, at_op(op_idx));
            match self.assignment_by(lowered, op_idx, storage) {
                Assignment::Unchanged => {}
                Assignment::Copy => track.assign(at, false),
                assignment => {
                    let is_assigned = assignment == Assignment::Write;
                    let site = LoweringSite {
                        block_idx: block,
                        op_idx,
                    };
                    if is_assigned {
                        track.assigned.insert(at);
                    }
                    let effect = self.effect_of(site, storage, is_assigned);
                    track.effects[block].extend(effect.map(|effect| (at.1, effect)));
                }
            }
        }
        Some(())
    }

    /// How the operation `op_idx` of the block assigns the name.
    fn assignment_by(
        &self,
        lowered: &AssignedIn<'_>,
        op_idx: usize,
        storage: &Varnode,
    ) -> Assignment {
        let ops = &self.pcode.blocks[lowered.block].ops;
        let address = ops[op_idx].address;
        let Some(stmt) = lowered.last_at(address) else {
            return Assignment::None;
        };
        let is_named = |op_idx: usize| {
            let site = LoweringSite {
                block_idx: lowered.block,
                op_idx,
            };
            self.name_of_write(site) == Some(lowered.name)
        };
        if is_named(op_idx) {
            // `x = (u64)x` leaves the name with what it had.
            let is_unchanged = widens_itself(&ops[op_idx], storage)
                && matches!(stmt, PreHirStmt::Assign { rhs, .. } if name_read(rhs) == Some(lowered.name));
            return match is_unchanged {
                true => Assignment::Unchanged,
                false => Assignment::Write,
            };
        }
        // The statement may copy what the instruction wrote under another name.
        let mut same_instruction = (0..ops.len()).filter(|&op| ops[op].address == address);
        let is_last = same_instruction.clone().next_back() == Some(op_idx);
        match is_last && !same_instruction.any(is_named) {
            true => Assignment::Copy,
            false => Assignment::None,
        }
    }

    /// The register whose merge at `block` assigns a select to `name`, if that
    /// is the only one.
    fn select_named(&self, name: &str, block: usize) -> Option<super::merge_selects::MergeKey> {
        let mut selects = (self.join_web.merge_selects.iter())
            .filter(|(key, select)| key.0 == block && select.name == name);
        let (key, _) = selects.next()?;
        selects.next().is_none().then_some(*key)
    }

    /// What the operation at `site` does to whether a name has the value of
    /// `storage`; `is_assigned` if it was emitted under that name.
    fn effect_of(&self, site: LoweringSite, storage: &Varnode, is_assigned: bool) -> Option<bool> {
        let op = &self.pcode.blocks[site.block_idx].ops[site.op_idx];
        if !self.may_write_storage(op, storage) {
            return is_assigned.then_some(false);
        }
        let is_replaced = self.writes_all_of_storage(site, storage);
        let is_unchanged = is_replaced && !is_assigned && widens_itself(op, storage);
        (!is_unchanged).then_some(is_replaced && is_assigned)
    }

    /// Where the value a read finds in its register comes from. `None` when
    /// that is not known to be one write of all of it.
    fn origin_of(&self, read: &JoinReadKey) -> Option<Origin> {
        let &(mut block, op, space, offset, size) = read;
        let storage = register_varnode((space, offset, size));
        let mut before = self.pcode.blocks[block].ops.get(..op)?;
        let mut seen = BTreeSet::new();
        while seen.insert(block) {
            let write = before
                .iter()
                .rposition(|op| self.may_write_storage(op, &storage));
            if let Some(op_idx) = write {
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
            before = &self.pcode.blocks[block].ops;
        }
        None
    }

    /// The variable `read` needs to be right at all of `places`.
    fn stale_name_of(
        &self,
        (read, name): &NamedRead,
        places: &BTreeSet<ReadAt>,
    ) -> Option<StaleName> {
        let storage = (read.2, read.3, read.4);
        let mut origin = self.origin_of(read)?;
        let writes: BTreeSet<Point> = self
            .writes_of(origin, &register_varnode(storage))?
            .into_iter()
            .map(|(block, op_idx)| (block, at_op(op_idx)))
            .collect();
        let from = (read.0, at_op(read.1));
        if (places.iter()).any(|&to| self.runs_between(&writes, from, to)) {
            origin = match origin {
                Origin::Merge(block) => Origin::Latch(block),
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

    /// Whether one of `points` is on a path from `from` to `to` that does not
    /// come back to `from`.
    fn runs_between(&self, points: &BTreeSet<Point>, from: Point, to: ReadAt) -> bool {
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
        (repairs, names): (&mut StaleReadRepairs, &mut CarrierNames),
        bodies: &LoweredBodies,
    ) -> Option<PreHirExpr> {
        if let Some(carrier) = repairs.carriers.get(stale) {
            return Some(carrier.read());
        }
        let mut copies = match stale.origin {
            Origin::Entry => {
                // Only what the register read holds: the rest of a wider
                // parameter is not part of the value.
                let (width, size) = (self.param_width(&stale.name)?, stale.storage.2);
                let value = low_bytes(&stale.name, width, size);
                vec![(width >= size).then_some((0, CopyPlace::Start, value))?]
            }
            Origin::Latch(block) => {
                let followed = StaleName {
                    origin: Origin::Merge(block),
                    ..stale.clone()
                };
                let value = self.add_carrier(&followed, (&mut *repairs, &mut *names), bodies)?;
                vec![(block, CopyPlace::Start, value)]
            }
            Origin::Merge(_) | Origin::Write(..) => self.copies_of_writes(stale, bodies)?,
        };
        let storage = register_varnode(stale.storage);
        let binding = self.carrier_binding(self.type_of_stale(stale), names);
        let copies = copies
            .drain(..)
            .map(|(block, place, value)| SplitJoinCopy {
                block,
                place,
                join: binding.name.clone(),
                value,
            })
            .collect();
        let carrier = Carrier {
            binding,
            storage,
            copies,
        };
        let read = carrier.read();
        repairs.carriers.insert(stale.clone(), carrier);
        Some(read)
    }

    /// The variable the write at `site` was emitted under, if a statement of
    /// that instruction assigns it all of `storage` and nothing else after.
    fn stated_write(
        &self,
        site: LoweringSite,
        storage: &Varnode,
        body: &[PreHirStmt],
    ) -> Option<ReachingWrite> {
        let ops = &self.pcode.blocks[site.block_idx].ops;
        let address = ops[site.op_idx].address;
        let name = self.name_of_write(site)?;
        let width = (self.temp_width(name)).or_else(|| self.param_width(name))?;
        let is_stated = (body.iter())
            .any(|stmt| stmt_address(stmt) == Some(address) && stmt_defines_var(stmt, name));
        let mut later = (ops[site.op_idx + 1..].iter()).take_while(|op| op.address == address);
        let is_last =
            later.all(|op| !self.may_write_storage(op, storage) || widens_itself(op, storage));
        (width >= storage.size && is_stated && is_last).then(|| ReachingWrite {
            site,
            name: name.clone(),
            width,
        })
    }

    /// The value of every write `stale` chooses from, right after it.
    fn copies_of_writes(
        &self,
        stale: &StaleName,
        bodies: &LoweredBodies,
    ) -> Option<Vec<(usize, CopyPlace, PreHirExpr)>> {
        let storage = register_varnode(stale.storage);
        self.writes_of(stale.origin, &storage)?
            .into_iter()
            .map(|(block_idx, op_idx)| {
                let site = LoweringSite { block_idx, op_idx };
                let write = self.stated_write(site, &storage, &bodies[block_idx])?;
                let value = write.value(storage.size);
                let address = self.pcode.blocks[block_idx].ops[op_idx].address;
                Some((block_idx, CopyPlace::AfterWrite(address, write.name), value))
            })
            .collect()
    }

    /// The type the name had, if it has room for the register.
    fn type_of_stale(&self, stale: &StaleName) -> NirType {
        let ty = self.lowered_type(&PreHirExpr::Var(stale.name.clone()));
        let size = stale.storage.2;
        match self.nir_type_byte_size(&ty) >= Some(u64::from(size)) {
            true => ty,
            false => type_from_size(size, false),
        }
    }

    /// Whether every read of a variable that follows a merge from write to
    /// write is at a place of `fresh` none of its assignments can run before,
    /// coming from the merge, and no path of the function `second` reads a new
    /// variable unassigned.
    pub(super) fn stale_read_repairs_hold(
        &self,
        fresh: &PreviewBuilder<'_>,
        second: &PreHirFunction,
    ) -> bool {
        let repairs = &fresh.join_web.stale_reads;
        if repairs.is_empty() {
            return true;
        }
        let new_names: Vec<String> = (repairs.carriers.values())
            .map(|carrier| {
                let name = &carrier.binding.name;
                let renamed = fresh.join_web.renamed_temps.get(name);
                renamed.unwrap_or(name).clone()
            })
            .collect();
        if (new_names.chunks(64)).any(|names| reads_before_assignment(second, names)) {
            return false;
        }
        let (Some(bodies), Some(leaving)) = (fresh.lowered_bodies(), fresh.reads_leaving_blocks())
        else {
            return false;
        };
        repairs.carriers.iter().all(|(stale, carrier)| {
            let Origin::Merge(merge) = stale.origin else {
                return true;
            };
            let name = &carrier.binding.name;
            let mut places = places_reading(name, &bodies, &leaving).into_iter();
            places.all(|place| {
                (self.statements_between(merge, place, &bodies).into_iter())
                    .all(|run| !slice_defines_var(run, name))
            })
        })
    }
}

fn returns(block: &crate::pcode::PcodeBasicBlock) -> bool {
    (block.ops.last()).is_some_and(|op| op.opcode == PcodeOpcode::Return)
}

/// The name `expr` is a read of, cast or not.
fn name_read(expr: &PreHirExpr) -> Option<&String> {
    match expr {
        PreHirExpr::Var(name) => Some(name),
        PreHirExpr::Cast { expr, .. } => name_read(expr),
        _ => None,
    }
}

fn register_varnode((space_id, offset, size): (u64, u64, u32)) -> Varnode {
    Varnode {
        space_id,
        offset,
        size,
        is_constant: false,
        constant_val: 0,
    }
}

/// Whether `op` extends the register `storage` is part of from a part that has
/// all of `storage`, and so leaves it as it was.
fn widens_itself(op: &PcodeOp, storage: &Varnode) -> bool {
    matches!(op.opcode, PcodeOpcode::IntZExt | PcodeOpcode::Copy)
        && op.inputs.first().is_some_and(|input| {
            input.space_id == storage.space_id
                && input.offset == storage.offset
                && input.size >= storage.size
        })
}

/// Every place that reads `name`: a statement, or what leaves a block.
fn places_reading(
    name: &str,
    bodies: &LoweredBodies,
    leaving: &[Option<PreHirExpr>],
) -> Vec<Place> {
    let mut places = Vec::new();
    for (block, body) in bodies.iter().enumerate() {
        let reads = (body.iter().enumerate()).filter(|(_, stmt)| stmt_reads_var(stmt, name));
        places.extend(reads.map(|(prefix, _)| Place { block, prefix }));
        if (leaving[block].iter()).any(|read| expr_contains_var(read, name)) {
            places.push(Place {
                block,
                prefix: body.len(),
            });
        }
    }
    places
}
