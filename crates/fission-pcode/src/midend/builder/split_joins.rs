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
//!
//! The copies of a name are planned for every edge of every join that reads it,
//! or not at all. A name assigned on some edges only looks like a variable that
//! owns the join, and a later merge of names then drops the value the remaining
//! edge brought under another one.
use super::join_web::{JoinWebCheckpoint, join_web_diag_enabled, reads_before_assignment};
use super::*;
use fission_midend_structuring::guarded_tail_pure::{slice_defines_var, stmt_defines_var};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

/// `join = value` at the end of `block`.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct SplitJoinCopy {
    pub(super) block: usize,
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
struct ReachingWrite {
    site: LoweringSite,
    name: String,
    /// The bytes of that variable; at least as many as the storage has.
    width: u32,
}

/// The statements every block was lowered to, by p-code block index.
pub(super) type LoweredBodies = Vec<Rc<Vec<PreHirStmt>>>;

impl<'a> PreviewBuilder<'a> {
    /// The copies planned at the end of `block` (rebuild only).
    pub(super) fn append_split_join_copies(&self, block: usize, body: &mut Vec<PreHirStmt>) {
        body.extend(
            self.join_web
                .edge_copies
                .iter()
                .filter(|copy| copy.block == block)
                .map(|copy| PreHirStmt::Assign {
                    origin: Default::default(),
                    lhs: PreHirLValue::Var(copy.join.clone()),
                    rhs: copy.value.clone(),
                }),
        );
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
        joins
            .chunk_by(|a, b| a.name == b.name)
            .filter_map(|joins| self.copies_of_name(joins, &bodies))
            .flatten()
            .collect()
    }

    /// The copies for `joins`, all the joins read under one name. `None` when
    /// some edge into one of them would still not assign the name, or when the
    /// name stands for two storages: a copy for one could then overwrite a copy
    /// for the other.
    pub(super) fn copies_of_name(
        &self,
        joins: &[JoinRead],
        bodies: &LoweredBodies,
    ) -> Option<Vec<SplitJoinCopy>> {
        // By block: a block is left with one value of one storage.
        let mut planned: BTreeMap<usize, PreHirExpr> = BTreeMap::new();
        let first = joins.first()?;
        for join in joins {
            // The function's entry is an edge into its first block.
            let preds = self.heritage_predecessors.get(join.block)?;
            if join.block == 0 || preds.is_empty() || join.storage.offset != first.storage.offset {
                return None;
            }
            for &pred in preds {
                planned.extend(self.missing_edge_copies(pred, join, bodies)?);
            }
        }
        let copies = planned.into_iter().map(|(block, value)| SplitJoinCopy {
            block,
            join: first.name.clone(),
            value,
        });
        Some(copies.collect())
    }

    /// The joins whose name `first` reads on a path that has not assigned it,
    /// ordered by name and place.
    fn joins_read_unassigned(&self, first: &PreHirFunction) -> Vec<JoinRead> {
        let mut joins: BTreeMap<&String, Vec<(usize, &VarnodeKey)>> = BTreeMap::new();
        for ((block, key), name) in &self.explicit_merge_bindings {
            joins.entry(name).or_default().push((*block, key));
        }
        joins.retain(|name, places| {
            places
                .iter()
                .all(|(_, key)| self.may_be_unassigned(name, key))
                && reads_before_assignment(first, std::slice::from_ref(*name))
        });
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
    fn temp_width(&self, name: &str) -> Option<u32> {
        u32::try_from(self.nir_type_byte_size(&self.temps.get(name)?.ty)?).ok()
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
    fn blocks_reaching(&self, block: usize, stop: Option<usize>) -> BTreeSet<usize> {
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
    fn emitted_write(
        &self,
        site: LoweringSite,
        storage: &Varnode,
        bodies: &LoweredBodies,
    ) -> Option<ReachingWrite> {
        let op = &self.pcode.blocks[site.block_idx].ops[site.op_idx];
        let name = self.name_of_write(site)?;
        let width = self.temp_width(name)?;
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

    /// The variable that what the operation at `site` writes was named by.
    pub(super) fn name_of_write(&self, site: LoweringSite) -> Option<&String> {
        let op = &self.pcode.blocks[site.block_idx].ops[site.op_idx];
        match op.output.as_ref() {
            Some(output) => self
                .materialized_vns
                .get(&MaterializedVarnodeKey::new(output, op)),
            None => self.call_result_bindings.get(&site),
        }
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

    /// Lower the function again with the edge copies `first` is missing, and
    /// return the result if it is `first` plus those copies. `None` keeps
    /// `first`; the caller restores the side channels either way it needs.
    pub(super) fn rebuild_with_split_join_copies(
        &self,
        address: u64,
        first: &PreHirFunction,
        checkpoint: JoinWebCheckpoint<'a>,
    ) -> Option<(PreviewBuilder<'a>, PreHirFunction)> {
        let name = self.current_function_name.as_deref()?;
        let copies = self.plan_split_join_copies(first);
        if copies.is_empty() {
            return None;
        }
        if join_web_diag_enabled() {
            eprintln!("[JOINWEB] split-join fn=0x{address:x} copies={copies:?}");
        }
        for (name, origin) in &checkpoint.origins {
            record_register_origin(name, origin.0, origin.1);
        }
        let mut fresh = checkpoint.builder;
        fresh.join_web.edge_copies = Rc::new(copies);
        let second = fresh.build_hir_after_prelude(name, address).ok()?;
        if !self.is_first_lowering_plus_copies(&fresh) {
            if join_web_diag_enabled() {
                eprintln!("[JOINWEB] split-join-discarded fn=0x{address:x}");
            }
            return None;
        }
        Some((fresh, second))
    }

    /// Whether `fresh` lowered every block to this builder's statements, with
    /// nothing but the planned copies after them.
    pub(super) fn is_first_lowering_plus_copies(&self, fresh: &PreviewBuilder<'_>) -> bool {
        let (Some(first), Some(second)) = (self.lowered_bodies(), fresh.lowered_bodies()) else {
            return false;
        };
        first
            .iter()
            .zip(&second)
            .enumerate()
            .all(|(block, (first, second))| {
                let mut expected = first.as_ref().clone();
                fresh.append_split_join_copies(block, &mut expected);
                expected == **second
            })
    }
}

impl ReachingWrite {
    /// The low `size` bytes of the written variable.
    fn value(&self, size: u32) -> PreHirExpr {
        let read = PreHirExpr::Var(self.name.clone());
        if self.width == size {
            return read;
        }
        PreHirExpr::Cast {
            ty: type_from_size(size, false),
            expr: Box::new(read),
        }
    }
}
