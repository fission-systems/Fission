//! Joins whose value never reaches the name their readers use on some edge.
//!
//! A register that merges at a join is read there under the join's name
//! (`explicit_merge_bindings`). The name is chosen while the writes on the
//! incoming paths are lowered, one block at a time: a write lowered before the
//! name exists has already been emitted under another one, and a write that
//! reaches the join through other blocks never asks. The reader then sees an
//! unassigned variable on that path:
//!
//! ```c
//! rax = m->count;           // read at the join under xVar15
//! if (rax == 0) { ...; xVar15 = m->count; }
//! m->count = xVar15 + 1;
//! ```
//!
//! After the first lowering every name is known, so the missing assignment is
//! the phi's edge copy: `xVar15 = rax` at the end of the predecessor. When
//! several writes reach that predecessor, each is copied at the end of its own
//! block instead: the last one a path runs through is the one that reaches the
//! join. The function is lowered again from the same state with those copies,
//! and the result is kept only if it is the first lowering plus the copies.
//!
//! A copy is planned only where the join's name is assigned on *no* path to
//! the end of the copy's block. Every read the copy can reach was a read of an
//! unassigned variable before, whatever block it is in, so a copy cannot
//! change a value the first lowering got right. That is also why it may stand
//! before a conditional branch: the other successor cannot depend on it.
//! What the condition leaves out (a name that still holds an older value on
//! the edge, as in most loops) is not repaired here.
use super::inline_selects::{replace_selects, replace_selects_in_body};
use super::join_web::{JoinWebCheckpoint, join_web_diag_enabled, reads_before_assignment};
use super::merge_selects::{SelectRepairs, stmt_address};
use super::stale_reads::StaleReadRepairs;
use super::state::WholeGraph;
use super::*;
use fission_midend_prehir::util::var_rename::{rename_var_in_expr, rename_vars_in_stmts};
use fission_midend_structuring::guarded_tail_pure::{slice_defines_var, stmt_defines_var};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

/// Where in its block a copy stands.
#[derive(Debug, Clone, PartialEq)]
pub(super) enum CopyPlace {
    Start,
    End,
    /// After the last statement that assigns this variable.
    After(String),
    /// After the last statement of the instruction at this address that
    /// assigns this variable.
    AfterWrite(u64, String),
    /// Where the write at this site belongs.
    At(LoweringSite),
}

/// `join = value` in `block`.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct SplitJoinCopy {
    pub(super) block: usize,
    pub(super) place: CopyPlace,
    pub(super) join: String,
    pub(super) value: PreHirExpr,
}

/// A register read at the head of `block` under `name`.
pub(super) struct JoinRead {
    pub(super) block: usize,
    pub(super) storage: Varnode,
    pub(super) name: String,
}

/// A write that reaches a join, and the variable it was emitted under.
pub(super) struct ReachingWrite {
    pub(super) site: LoweringSite,
    pub(super) name: String,
    /// The bytes of that variable; at least as many as the storage has.
    pub(super) width: u32,
}

/// What a rebuild does differently.
#[derive(Debug, Clone)]
struct RebuildPlan {
    copies: Vec<SplitJoinCopy>,
    selects: SelectRepairs,
    stale_reads: StaleReadRepairs,
}

impl RebuildPlan {
    fn is_empty(&self) -> bool {
        self.copies.is_empty() && self.selects.is_empty() && self.stale_reads.is_empty()
    }
}

/// The statements every block was lowered to, by p-code block index.
pub(super) type LoweredBodies = Vec<Rc<Vec<PreHirStmt>>>;

impl<'a> PreviewBuilder<'a> {
    /// Add the copies planned in `block` (rebuild only).
    pub(super) fn append_split_join_copies(&self, block: usize, body: &mut Vec<PreHirStmt>) {
        let copies = &self.join_web.edge_copies;
        let (at_end, within): (Vec<_>, Vec<_>) = copies
            .iter()
            .filter(|copy| copy.block == block)
            .partition(|copy| copy.place == CopyPlace::End);
        for copy in within.into_iter().chain(at_end) {
            let at = match &copy.place {
                CopyPlace::Start => Some(0),
                CopyPlace::End => Some(body.len()),
                CopyPlace::After(name) => body
                    .iter()
                    .rposition(|stmt| stmt_defines_var(stmt, name))
                    .map(|at| at + 1),
                CopyPlace::AfterWrite(address, name) => body
                    .iter()
                    .rposition(|stmt| {
                        stmt_defines_var(stmt, name) && stmt_address(stmt) == Some(*address)
                    })
                    .map(|at| at + 1),
                CopyPlace::At(site) => self.position_of_write(*site, body),
            };
            let assign = PreHirStmt::Assign {
                origin: Default::default(),
                lhs: PreHirLValue::Var(copy.join.clone()),
                rhs: copy.value.clone(),
            };
            body.insert(at.unwrap_or(body.len()), assign);
        }
    }

    /// Every edge copy `first`, this builder's lowering, is missing.
    ///
    /// The paths are those of the function as lifted. Structuring may have
    /// duplicated a block since; a duplicate has the statements of its
    /// original and is entered by some of its paths.
    pub(super) fn plan_split_join_copies(&self, first: &PreHirFunction) -> Vec<SplitJoinCopy> {
        let joins = self.joins_read_unassigned(first);
        if joins.is_empty() {
            return Vec::new();
        }
        let Some(bodies) = self.lowered_bodies() else {
            return Vec::new();
        };
        let mut planned: BTreeMap<(usize, &str), Vec<PreHirExpr>> = BTreeMap::new();
        for join in &joins {
            let preds = self.heritage_predecessors.get(join.block);
            for (block, value) in preds
                .into_iter()
                .flatten()
                .filter_map(|&pred| self.missing_edge_copies(pred, join, &bodies))
                .flatten()
            {
                planned.entry((block, &join.name)).or_default().push(value);
            }
        }
        // Where two storages read under one name disagree about what a place
        // carries, no copy is known to be right.
        planned.retain(|_, values| values.iter().all(|value| *value == values[0]));
        planned
            .into_iter()
            .map(|((block, join), mut values)| SplitJoinCopy {
                block,
                place: CopyPlace::End,
                join: join.to_owned(),
                value: values.swap_remove(0),
            })
            .collect()
    }

    /// The joins whose name `first` reads on a path that has not assigned it,
    /// ordered by name and place.
    fn joins_read_unassigned(&self, first: &PreHirFunction) -> Vec<JoinRead> {
        let mut joins: BTreeMap<&String, Vec<(usize, &VarnodeKey)>> = BTreeMap::new();
        for ((block, key), name) in &self.explicit_merge_bindings {
            if self.may_be_unassigned(name, key) {
                joins.entry(name).or_default().push((*block, key));
            }
        }
        joins.retain(|name, _| reads_before_assignment(first, std::slice::from_ref(*name)));
        let mut reads: Vec<JoinRead> = joins
            .into_iter()
            .flat_map(|(name, places)| {
                places.into_iter().map(|(block, key)| JoinRead {
                    block,
                    storage: Varnode {
                        space_id: key.space_id,
                        offset: key.offset,
                        size: key.size,
                        is_constant: false,
                        constant_val: 0,
                    },
                    name: name.clone(),
                })
            })
            .collect();
        reads.sort_by(|a, b| {
            let place = |read: &JoinRead| (read.block, read.storage.offset, read.storage.size);
            (&a.name, place(a)).cmp(&(&b.name, place(b)))
        });
        reads
    }

    /// Whether `name` is a variable of the builder as wide as the register
    /// `key`, with no value of its own at the entry: neither a parameter nor
    /// an initialized variable.
    fn may_be_unassigned(&self, name: &str, key: &VarnodeKey) -> bool {
        let has_entry_value = self.used_param_local_names.contains(name)
            || self
                .temps
                .get(name)
                .is_none_or(|binding| binding.initializer.is_some());
        let is_as_wide = self.temp_width(name) == Some(key.size);
        is_register_space_id(key.space_id) && is_as_wide && !has_entry_value
    }

    /// The copies that give `join` its value on the edge leaving `pred`, with
    /// the block each one ends. `None` when some path brings a value no
    /// variable is known to hold.
    pub(super) fn missing_edge_copies(
        &self,
        pred: usize,
        join: &JoinRead,
        bodies: &LoweredBodies,
    ) -> Option<Vec<(usize, PreHirExpr)>> {
        let mut writes = self
            .writes_reaching_end(pred, &join.storage)?
            .into_iter()
            .map(|(block_idx, op_idx)| {
                self.emitted_write(LoweringSite { block_idx, op_idx }, &join.storage, bodies)
            })
            .collect::<Option<Vec<_>>>()?;
        let on_the_edge = match writes.as_slice() {
            [write] => self.still_holds_at_end(write, pred, bodies),
            _ => false,
        };
        writes.retain(|write| write.name != join.name);
        let place = |write: &ReachingWrite| match on_the_edge {
            true if !self.may_be_assigned_at_end(pred, &join.name, bodies) => Some(pred),
            _ => Some(write.site.block_idx)
                .filter(|&block| !self.may_be_assigned_at_end(block, &join.name, bodies)),
        };
        writes
            .iter()
            .map(|write| Some((place(write)?, write.value(join.storage.size))))
            .collect()
    }

    /// The bytes of the builder variable `name`.
    pub(super) fn temp_width(&self, name: &str) -> Option<u32> {
        u32::try_from(self.nir_type_byte_size(&self.lowered_temp(name)?.ty)?).ok()
    }

    /// The bytes of the parameter `name`, which a write of its register may
    /// have been emitted under.
    pub(super) fn param_width(&self, name: &str) -> Option<u32> {
        let param = self.params.values().find(|param| param.name == name)?;
        u32::try_from(self.nir_type_byte_size(&param.ty)?).ok()
    }

    /// How wide the temporary or parameter `name` is.
    pub(crate) fn variable_bits(&self, name: &str) -> Option<u32> {
        let bytes = self.temp_width(name).or_else(|| self.param_width(name));
        bytes.map(|bytes| 8 * bytes)
    }

    /// The temporary the blocks were lowered with under `name`.
    fn lowered_temp(&self, name: &str) -> Option<&PreHirBinding> {
        let renamed = self.join_web.renamed_temps.get(name);
        self.temps.get(renamed.map_or(name, String::as_str))
    }

    /// The type of a value of a lowered block.
    pub(super) fn lowered_type(&self, value: &PreHirExpr) -> NirType {
        match value {
            PreHirExpr::Var(name) if self.join_web.renamed_temps.contains_key(name) => {
                (self.lowered_temp(name)).map_or(NirType::Unknown, |temp| temp.ty.clone())
            }
            _ => self.lookup_expr_source_type(value),
        }
    }

    /// The statements of every block, or `None` when one does not lower. A
    /// block structuring never asked for is lowered on a copy of the builder.
    pub(super) fn lowered_bodies(&self) -> Option<LoweredBodies> {
        let mut probe = None;
        with_discarded_register_origins(|| {
            self.pcode
                .blocks
                .iter()
                .enumerate()
                .map(
                    |(index, block)| match self.lowered_block_stmts_cache.get(&index) {
                        Some(body) => Ok(Rc::clone(body)),
                        None => probe
                            .get_or_insert_with(|| self.clone())
                            .lower_block_stmts(block)
                            .map(Rc::new),
                    },
                )
                .collect::<Result<LoweredBodies, _>>()
        })
        .ok()
    }

    /// Whether some path from the entry to the end of `block` assigns `name`.
    fn may_be_assigned_at_end(&self, block: usize, name: &str, bodies: &LoweredBodies) -> bool {
        self.blocks_reaching(block, None)
            .into_iter()
            .any(|reaching| slice_defines_var(&bodies[reaching], name))
    }

    /// `block` and every block with a path to it that does not enter `stop`.
    pub(super) fn blocks_reaching(&self, block: usize, stop: Option<usize>) -> BTreeSet<usize> {
        let mut seen = BTreeSet::new();
        let mut pending = vec![block];
        while let Some(next) = pending.pop() {
            if Some(next) == stop || !seen.insert(next) {
                continue;
            }
            pending.extend(self.heritage_predecessors.get(next).into_iter().flatten());
        }
        seen
    }

    /// The variable the write at `site` was emitted under, if it holds the
    /// value of `storage` at the end of the write's block.
    pub(super) fn emitted_write(
        &self,
        site: LoweringSite,
        storage: &Varnode,
        bodies: &LoweredBodies,
    ) -> Option<ReachingWrite> {
        let op = &self.pcode.blocks[site.block_idx].ops[site.op_idx];
        let name = self.name_of_write(site)?;
        let width = (self.temp_width(name)).or_else(|| self.param_width(name))?;
        // The write must have shipped as a statement of its own, and be the
        // last one of its block to assign the variable.
        let last = bodies[site.block_idx]
            .iter()
            .rfind(|stmt| stmt_defines_var(stmt, name))?;
        let is_the_write = matches!(last, PreHirStmt::Assign { origin, .. } if origin.address() == Some(op.address));
        (width >= storage.size && is_the_write).then(|| ReachingWrite {
            site,
            name: name.clone(),
            width,
        })
    }

    /// The variable what the operation at `site` writes was named by.
    pub(super) fn name_of_write(&self, site: LoweringSite) -> Option<&String> {
        let op = &self.pcode.blocks[site.block_idx].ops[site.op_idx];
        match op.output.as_ref() {
            Some(output) => self
                .materialized_vns
                .get(&MaterializedVarnodeKey::new(output, op)),
            None => self.call_result_bindings.get(&site),
        }
    }

    /// The write whose variable has the value of `storage` at the end of
    /// `block`.
    pub(super) fn carrier_at_end(
        &self,
        block: usize,
        storage: &Varnode,
        bodies: &LoweredBodies,
    ) -> Option<ReachingWrite> {
        let site = self.only_write_reaching_end(block, storage)?;
        let write = self.emitted_write(site, storage, bodies)?;
        self.still_holds_at_end(&write, block, bodies)
            .then_some(write)
    }

    /// The write of `storage` every path to the end of `block` ran last.
    pub(super) fn only_write_reaching_end(
        &self,
        block: usize,
        storage: &Varnode,
    ) -> Option<LoweringSite> {
        let writes = self.writes_reaching_end(block, storage)?;
        let mut sites = writes.into_iter();
        let (block_idx, op_idx) = sites.next()?;
        sites
            .next()
            .is_none()
            .then_some(LoweringSite { block_idx, op_idx })
    }

    /// Whether no path from `write` to the end of `block` assigns its variable
    /// again. The write's own block is on such a path only as its start.
    fn still_holds_at_end(
        &self,
        write: &ReachingWrite,
        block: usize,
        bodies: &LoweredBodies,
    ) -> bool {
        block == write.site.block_idx
            || !self
                .blocks_reaching(block, Some(write.site.block_idx))
                .into_iter()
                .any(|between| slice_defines_var(&bodies[between], &write.name))
    }

    /// The writes of `storage` that reach the end of `block`, as `(block, op)`.
    /// `None` when a path brings the entry value, a write of only a part of
    /// the storage, a guarded write, or a value a call may have replaced.
    pub(super) fn writes_reaching_end(
        &self,
        block: usize,
        storage: &Varnode,
    ) -> Option<BTreeSet<(usize, usize)>> {
        let mut found = BTreeSet::new();
        let mut seen = BTreeSet::new();
        let mut pending = vec![block];
        while let Some(block_idx) = pending.pop() {
            if !seen.insert(block_idx) {
                continue;
            }
            let block = self.pcode.blocks.get(block_idx)?;
            let last = block
                .ops
                .iter()
                .rposition(|op| self.may_write_storage(op, storage));
            if let Some(op_idx) = last {
                let site = LoweringSite { block_idx, op_idx };
                if !self.writes_all_of_storage(site, storage)
                    || self.op_is_inside_same_block_forward_cmov_body(block, op_idx)
                {
                    return None;
                }
                found.insert((block_idx, op_idx));
                continue;
            }
            let preds = self.heritage_predecessors.get(block_idx)?;
            if block_idx == 0 || preds.is_empty() {
                return None;
            }
            pending.extend(preds);
        }
        Some(found)
    }

    /// Whether the name bound at the head of `block` for the storage `bound`
    /// has all of `read`: it covers it, or it covers the low half and the
    /// other half is zero whichever way the block is entered.
    pub(super) fn merge_binding_answers(
        &self,
        block: usize,
        bound: &VarnodeKey,
        read: &Varnode,
    ) -> bool {
        let key = VarnodeKey::from(read);
        Self::register_key_covers(bound, &key)
            || self.register_key_cross_space_covers(bound, &key)
            || ((self.register_key_zero_extends(bound, &key)
                || self.register_key_cross_space_zero_extends(bound, &key))
                && self.enters_zero_extended(self.pcode_block_idx(block), bound.size, read))
    }

    /// Whether every write of `storage` that reaches the head of `block`
    /// leaves only its low `size` bytes set.
    fn enters_zero_extended(&self, block: usize, size: u32, storage: &Varnode) -> bool {
        let preds = self.heritage_predecessors.get(block).into_iter().flatten();
        let mut pending: Vec<usize> = preds.copied().collect();
        let mut seen = BTreeSet::new();
        while let Some(block_idx) = pending.pop() {
            if !seen.insert(block_idx) {
                continue;
            }
            let ops = &self.pcode.blocks[block_idx].ops;
            let last = ops.iter().rfind(|op| self.may_write_storage(op, storage));
            let is_zero_extended = last.map(|op| sets_only_low_bytes(op, size));
            let preds = self.heritage_predecessors.get(block_idx);
            match (is_zero_extended, preds) {
                (Some(true), _) => {}
                (None, Some(preds)) if block_idx != 0 && !preds.is_empty() => pending.extend(preds),
                _ => return false,
            }
        }
        true
    }

    /// Whether `op` can change any byte of `storage`.
    pub(super) fn may_write_storage(&self, op: &PcodeOp, storage: &Varnode) -> bool {
        let is_call = matches!(
            op.opcode,
            PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
        );
        let survives_calls = self
            .options
            .cspec_unaffected_offsets
            .contains(&storage.offset);
        let shares_a_byte = op.output.as_ref().is_some_and(|out| {
            let ends = |vn: &Varnode| vn.offset.saturating_add(u64::from(vn.size));
            self.varnode_aliases_value(out, storage)
                || (out.space_id == storage.space_id
                    && out.offset < ends(storage)
                    && storage.offset < ends(out))
        });
        shares_a_byte || (is_call && !survives_calls)
    }

    /// Whether the write at `site` replaces all of `storage`, whose bytes are
    /// then the low bytes of what it writes. A call does so for the register
    /// its result is read from; that register may be spelled in another of the
    /// register spaces, which share their offsets.
    pub(super) fn writes_all_of_storage(&self, site: LoweringSite, storage: &Varnode) -> bool {
        let covers = |written: &Varnode| {
            written.offset == storage.offset
                && (written.size == storage.size
                    || (written.size > storage.size && !self.options.is_big_endian))
        };
        match &self.pcode.blocks[site.block_idx].ops[site.op_idx].output {
            Some(written) => written.space_id == storage.space_id && covers(written),
            None => self
                .call_result_carriers
                .get(&site)
                .is_some_and(|carrier| is_register_space_id(carrier.space_id) && covers(carrier)),
        }
    }

    /// Lower the function again with the edge copies `first` is missing,
    /// without the selects that do not hold at their merge and the names that
    /// do not have the value read, and return the result if it is `first` but
    /// for those. `None` keeps `first`; the caller restores the side channels
    /// either way it needs.
    pub(super) fn rebuild_with_split_join_copies(
        &self,
        address: u64,
        first: &PreHirFunction,
        checkpoint: Option<JoinWebCheckpoint<'a>>,
    ) -> Option<(PreviewBuilder<'a>, PreHirFunction)> {
        let mut names = self.carrier_names();
        let mut copies = Vec::new();
        let mut selects = SelectRepairs::default();
        if checkpoint.is_some() {
            copies = self.plan_split_join_copies(first);
            selects = self.plan_select_repairs(&mut names, &copies);
            copies.extend(selects.copies.iter().cloned());
        }
        let stale_reads = self.plan_stale_read_repairs(&mut names, &copies);
        let plan = RebuildPlan {
            copies,
            selects,
            stale_reads,
        };
        let checkpoint = match checkpoint {
            Some(checkpoint) => checkpoint,
            None if plan.stale_reads.is_empty() => return None,
            None => self.checkpoint_from_scratch(address)?,
        };
        if plan.stale_reads.is_empty() {
            return self.rebuild_as_planned(address, plan, checkpoint);
        }
        let without_stale_reads = RebuildPlan {
            stale_reads: StaleReadRepairs::default(),
            ..plan.clone()
        };
        self.rebuild_as_planned(address, plan, checkpoint.clone())
            .or_else(|| self.rebuild_as_planned(address, without_stale_reads, checkpoint))
    }

    /// The checkpoint of a function that kept none: few have a read to
    /// repair, so only those pay for a second prelude.
    fn checkpoint_from_scratch(&self, address: u64) -> Option<JoinWebCheckpoint<'a>> {
        take_register_origins();
        let mut builder = PreviewBuilder::new_with_binary(
            self.pcode,
            self.options,
            self.binary,
            self.type_context,
            WholeGraph::No,
        );
        let name = self.current_function_name.as_deref()?;
        builder.run_prelude(name, address).ok()?;
        Some(JoinWebCheckpoint {
            builder,
            origins: snapshot_register_origins(),
        })
    }

    fn rebuild_as_planned(
        &self,
        address: u64,
        plan: RebuildPlan,
        checkpoint: JoinWebCheckpoint<'a>,
    ) -> Option<(PreviewBuilder<'a>, PreHirFunction)> {
        let name = self.current_function_name.as_deref()?;
        if plan.is_empty() {
            return None;
        }
        if join_web_diag_enabled() {
            eprintln!("[JOINWEB] split-join fn=0x{address:x} plan={plan:?}");
        }
        for (name, origin) in &checkpoint.origins {
            record_register_origin(name, origin.0, origin.1);
        }
        let mut fresh = checkpoint.builder;
        let RebuildPlan {
            mut copies,
            selects,
            stale_reads,
        } = plan;
        for carrier in selects.carriers.iter().chain(stale_reads.carriers()) {
            let binding = carrier.binding.clone();
            record_register_origin(&binding.name, carrier.storage.offset, carrier.storage.size);
            fresh.temps.insert(binding.name.clone(), binding);
        }
        copies.extend(stale_reads.copies().cloned());
        fresh.join_web.edge_copies = Rc::new(copies);
        fresh.join_web.select_repairs = Rc::new(selects);
        fresh.join_web.stale_reads = Rc::new(stale_reads);
        let second = fresh.build_hir_after_prelude(name, address).ok()?;
        if !self.is_first_lowering_plus_copies(&fresh)
            || !self.stale_read_repairs_hold(&fresh, &second)
        {
            if join_web_diag_enabled() {
                eprintln!("[JOINWEB] split-join-discarded fn=0x{address:x}");
            }
            return None;
        }
        Some((fresh, second))
    }

    /// Whether `fresh` lowered every block to this builder's statements, with
    /// the planned selects and names replaced and nothing but the planned
    /// copies after them.
    fn is_first_lowering_plus_copies(&self, fresh: &PreviewBuilder<'_>) -> bool {
        let (Some(first), Some(second)) = (self.lowered_bodies(), fresh.lowered_bodies()) else {
            return false;
        };
        let replacements = self.inline_replacements(&fresh.join_web.select_repairs.inline);
        let new_names = fresh.join_web.stale_reads.replaced_names();
        let leaves_alike = (replacements.is_empty() && new_names.is_empty())
            || self.reads_leaving_blocks().is_some_and(|mut reads| {
                (reads.iter_mut().flatten()).for_each(|read| replace_selects(read, &replacements));
                fresh.reads_leaving_blocks().is_some_and(|mut second| {
                    (second.iter_mut().flatten())
                        .for_each(|read| rename_var_in_expr(read, &new_names));
                    second == reads
                })
            });
        leaves_alike
            && first
                .iter()
                .zip(&second)
                .enumerate()
                .all(|(block, (first, second))| {
                    let mut expected = first.as_ref().clone();
                    let replaced = self.replace_repaired_selects(
                        block,
                        &fresh.join_web.select_repairs,
                        &mut expected,
                    );
                    replace_selects_in_body(&mut expected, &replacements);
                    fresh.append_split_join_copies(block, &mut expected);
                    rename_vars_in_stmts(&mut expected, &new_names);
                    let mut second = second.as_ref().clone();
                    rename_vars_in_stmts(&mut second, &new_names);
                    replaced && expected == second
                })
    }
}

impl ReachingWrite {
    /// The low `size` bytes of the written variable.
    pub(super) fn value(&self, size: u32) -> PreHirExpr {
        low_bytes(&self.name, self.width, size)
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

/// Whether the register `op` writes has nothing above its low `size` bytes.
fn sets_only_low_bytes(op: &PcodeOp, size: u32) -> bool {
    match (op.opcode, &op.output, op.inputs.first()) {
        (_, Some(output), _) if output.size == size => true,
        (PcodeOpcode::IntZExt, Some(_), Some(value)) => value.size <= size,
        (PcodeOpcode::Copy, Some(_), Some(value)) if value.is_constant => {
            u64::try_from(value.constant_val).is_ok_and(|value| value >> (8 * size) == 0)
        }
        _ => false,
    }
}
