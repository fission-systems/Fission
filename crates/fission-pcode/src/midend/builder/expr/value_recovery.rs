use super::guard_implication::branch_implied_by_taken;
use super::*;
use fission_midend_core::ir::SsaMemoryRegion;

enum LowLaneUse<'a> {
    Transform { value: &'a Varnode, known_size: u32 },
    Terminal,
}

#[derive(Clone)]
enum ScalarSsaPieceSource {
    Entry {
        shift_bytes: u64,
    },
    Operation {
        site: SsaOpSite,
        op: PcodeOp,
        shift_bytes: u64,
        output_size: u32,
    },
}

#[derive(Clone)]
struct ScalarSsaPiecePlan {
    value: SsaValueId,
    byte_offset: u32,
    size: u32,
    source: ScalarSsaPieceSource,
}

/// What a block's own operations leave in a register.
enum BlockValue {
    Known(PreHirExpr),
    /// No operation writes it: it holds what it held on entry to the block.
    Unwritten,
    /// It holds a value nothing at the point of the read can name: a call left
    /// it, or it was computed from a parameter that has since been assigned.
    Clobbered,
}

/// The operations of a block that still run once its skip at `branch_idx` is
/// taken, of those before `end_idx` and in `later`.
fn after_skip(
    spans: &[(usize, usize)],
    branch_idx: usize,
    end_idx: usize,
    later: &[std::ops::Range<usize>],
) -> Vec<std::ops::Range<usize>> {
    spans
        .iter()
        .filter(|&&(branch, _)| branch == branch_idx)
        .map(|&(_, target)| target..end_idx)
        .chain(later.iter().cloned())
        .collect()
}

/// A stretch of memory: offsets from the entry stack pointer, or addresses.
struct MemoryRange {
    /// `None` when nothing says where the access goes.
    region: Option<SsaMemoryRegion>,
    start: i128,
    end: Option<i128>,
}

impl MemoryRange {
    const UNKNOWN: Self = Self {
        region: None,
        start: 0,
        end: None,
    };

    fn of_global(vn: &Varnode) -> Self {
        let start = i128::from(vn.offset);
        Self {
            region: Some(SsaMemoryRegion::Ram),
            start,
            end: Some(start + i128::from(vn.size)),
        }
    }

    fn may_overlap(&self, other: &Self) -> bool {
        self.region.is_none()
            || other.region.is_none()
            || self.region == other.region
                && other.end.is_none_or(|end| self.start < end)
                && self.end.is_none_or(|end| other.start < end)
    }
}

impl<'a> PreviewBuilder<'a> {
    /// Resolve an actual whole-storage operand, rather than a hypothetical
    /// read of every value that has occupied the same register. Synthetic
    /// alias reads and byte partitions remain with their existing owners.
    pub(in crate::midend::builder) fn scalar_ssa_value_at_use(
        &self,
        vn: &Varnode,
        site: LoweringSite,
    ) -> Option<SsaValueId> {
        let block_idx = self.pcode_block_idx(site.block_idx);
        let op = self.pcode.blocks.get(block_idx)?.ops.get(site.op_idx)?;
        let key = VarnodeKey::from(vn);
        let input_idx = op
            .inputs
            .iter()
            .position(|input| VarnodeKey::from(input) == key)?;
        let piece = self.sole_input_piece(block_idx, site.op_idx, input_idx)?;
        let value = self.scalar_ssa.value(piece.value)?;
        (piece.byte_offset == 0
            && value.storage.space_id == vn.space_id
            && value.storage.offset == vn.offset
            && value.storage.size == vn.size)
            .then_some(value.id)
    }

    /// Whether the block lies in a loop body.
    pub(in crate::midend::builder) fn block_is_in_loop(&self, block_idx: usize) -> bool {
        self.loop_bodies
            .iter()
            .any(|loop_body| loop_body.body.contains(&block_idx))
    }

    /// Whether `definition` is the only write of `vn`'s storage that reaches
    /// `use_site`.
    ///
    /// A definition found by walking up the dominator tree reaches the use on
    /// every path, but so may others: `x = 0; if (c) x = 1; use(x)` has two,
    /// and the first one dominates. Scalar SSA already knows where storage
    /// values merge -- it placed a phi there -- so the definition stands
    /// alone exactly when no phi for an overlapping piece sits on the
    /// dominator chain from the use back to it. Phi placement here is not
    /// pruned by liveness, so this holds at any program point, not only at an
    /// operation that reads `vn`.
    ///
    /// Naming a storage by its shared variable needs none of this. Replacing
    /// the read with the definition's *expression* does.
    pub(in crate::midend::builder) fn definition_is_sole_reaching(
        &self,
        vn: &Varnode,
        definition: LoweringSite,
        use_site: LoweringSite,
    ) -> bool {
        let definition_block = self.pcode_block_idx(definition.block_idx);
        let use_block = self.pcode_block_idx(use_site.block_idx);
        if definition_block == use_block {
            // A write the block's own conditional jump can skip (a cmov body)
            // reaches a use past the skipped span on one path only: the
            // other carries whatever the register held before.
            // A block inside a loop keeps the loop-carried naming, which
            // already gives the register one variable across the guard.
            return self.block_is_in_loop(definition_block)
                || !self
                    .pcode
                    .blocks
                    .get(definition_block)
                    .is_some_and(|block| {
                        self.same_block_forward_cmov_spans(block).iter().any(
                            |&(branch_idx, target)| {
                                branch_idx < definition.op_idx
                                    && definition.op_idx < target
                                    && target <= use_site.op_idx
                            },
                        )
                    });
        }
        // A guarded write (`cmov`'s copy behind a forward branch inside its
        // own block) is skipped on the path where the branch is taken, and
        // scalar SSA places no phi for that path: the block's other exit
        // still carries the value from before. It reaches every later block
        // together with that value, never alone.
        if self
            .pcode
            .blocks
            .get(definition.block_idx)
            .is_some_and(|block| {
                self.op_is_inside_same_block_forward_cmov_body(block, definition.op_idx)
            })
        {
            return false;
        }
        let vn_end = vn.offset.saturating_add(u64::from(vn.size));
        let merges_in_space = |phis: &[NirPhiNode], space_id: u64| {
            // Sorted by storage, and the pieces of one space are disjoint.
            let first = phis.partition_point(|phi| {
                phi.storage.space_id < space_id
                    || (phi.storage.space_id == space_id
                        && phi
                            .storage
                            .offset
                            .saturating_add(u64::from(phi.storage.size))
                            <= vn.offset)
            });
            phis.get(first)
                .is_some_and(|phi| phi.storage.space_id == space_id && phi.storage.offset < vn_end)
        };
        let merges_here = |block: usize| {
            let Some(phis) = u32::try_from(block)
                .ok()
                .and_then(|block| self.scalar_ssa.phis.get(&block))
            else {
                return false;
            };
            if is_register_space_id(vn.space_id) {
                merges_in_space(phis, REGISTER_SPACE_ID)
                    || merges_in_space(phis, RUST_SLEIGH_REGISTER_SPACE_ID)
            } else {
                merges_in_space(phis, vn.space_id)
            }
        };
        let mut block = use_block;
        loop {
            if merges_here(block) {
                return false;
            }
            match self.heritage_idom.get(block).copied().flatten() {
                Some(parent) if parent == definition_block => return true,
                Some(parent) => block = parent,
                // The entry block: the definition does not dominate the use
                // in the lifted program. Any other block without a dominator
                // is one the entry cannot reach, where SSA holds no values
                // and there is nothing to be wrong about.
                None => return block != 0,
            }
        }
    }

    /// Whether the value `definition` stored in `vn`, memory at a fixed
    /// address -- a global --, may not be spelled in place of a read of `vn`
    /// at `use_site`: something between the two can write `vn`, or a place
    /// in memory the spelling of the value would read again.
    ///
    /// A call's p-code has no outputs, but the callee can write any global
    /// (Ghidra gives a call an INDIRECT effect on every address-tied
    /// storage). A store before the call is therefore not the value a load
    /// after it reads: `[g] = x; f(); y = [g]` must read `g` again, not `x`.
    /// So must `[g] = x; *p = 1; y = [g]`, unless scalar SSA places `p` in
    /// the frame or at another address. And `[g] = [h]; [h] = 1; y = [g]`
    /// stored what `h` held, which `h` no longer names at the read.
    /// Registers are not memory and are left to their own rules.
    ///
    /// Which varnodes are global memory is the materializer's own answer
    /// (`output_is_mapped_global_memory`): RAM under the runtime's space
    /// numbering, at a mapped address -- the two lifter numberings give id 3
    /// to RAM in one and to unique space in the other. Only calls in a later
    /// instruction than the definition count: no instruction stores a global
    /// and then calls. An ordered user operation counts wherever it is.
    pub(in crate::midend::builder) fn stored_global_is_stale_at(
        &self,
        vn: &Varnode,
        definition: LoweringSite,
        use_site: LoweringSite,
    ) -> bool {
        if !self.output_is_mapped_global_memory(vn) {
            return false;
        }
        let blocks = &self.pcode.blocks;
        let def_block = self.pcode_block_idx(definition.block_idx);
        let use_block = self.pcode_block_idx(use_site.block_idx);
        let (Some(def_ops), Some(use_ops)) = (blocks.get(def_block), blocks.get(use_block)) else {
            return true;
        };
        let Some(def_address) = def_ops.ops.get(definition.op_idx).map(|op| op.address) else {
            return true;
        };
        let global = MemoryRange::of_global(vn);
        let sources = self.memory_read_by_value_of(def_block, definition.op_idx);
        // An ordered user operation is not a call, but it may write memory,
        // within the defining instruction too (`lock xadd`).
        let changes = |block: usize, ops: std::ops::Range<usize>| {
            ops.into_iter().any(|index| {
                let op = &blocks[block].ops[index];
                if matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
                    && op.address != def_address
                    || self.is_ordered_userop(op)
                {
                    return true;
                }
                // A direct write of `vn` is another definition of it, which
                // the caller's reaching-definition rules see.
                self.memory_written_by(block, index).is_some_and(|written| {
                    op.opcode == PcodeOpcode::Store && written.may_overlap(&global)
                        || sources.iter().any(|source| written.may_overlap(source))
                })
            })
        };
        if def_block == use_block && definition.op_idx < use_site.op_idx {
            return changes(
                def_block,
                definition.op_idx + 1..use_site.op_idx.min(def_ops.ops.len()),
            );
        }
        if changes(def_block, definition.op_idx + 1..def_ops.ops.len())
            || changes(use_block, 0..use_site.op_idx.min(use_ops.ops.len()))
        {
            return true;
        }
        // Any block on a path from the definition to the use.
        let mut reaches_use = vec![false; blocks.len()];
        let mut predecessors: Vec<Vec<usize>> = vec![Vec::new(); blocks.len()];
        for (index, block) in blocks.iter().enumerate() {
            for successor in &block.successors {
                if let Some(list) = predecessors.get_mut(*successor as usize) {
                    list.push(index);
                }
            }
        }
        let mut work = vec![use_block];
        while let Some(block) = work.pop() {
            for pred in &predecessors[block] {
                if !reaches_use[*pred] {
                    reaches_use[*pred] = true;
                    work.push(*pred);
                }
            }
        }
        let mut seen = vec![false; blocks.len()];
        let mut work: Vec<usize> = def_ops.successors.iter().map(|s| *s as usize).collect();
        while let Some(block) = work.pop() {
            if block >= blocks.len() || seen[block] {
                continue;
            }
            seen[block] = true;
            if block == use_block {
                continue;
            }
            if !reaches_use[block] {
                continue;
            }
            if changes(block, 0..blocks[block].ops.len()) {
                return true;
            }
            work.extend(blocks[block].successors.iter().map(|s| *s as usize));
        }
        false
    }

    /// The memory one operation writes: a store through a pointer, or an
    /// operation whose output is a global. Scalar SSA has no guard for the
    /// store of a call's return address, which writes no variable.
    fn memory_written_by(&self, block: usize, index: usize) -> Option<MemoryRange> {
        let op = self.pcode.blocks.get(block)?.ops.get(index)?;
        if op.opcode == PcodeOpcode::Store {
            return self.memory_accessed_by(block, index);
        }
        op.output
            .as_ref()
            .filter(|output| self.output_is_mapped_global_memory(output))
            .map(MemoryRange::of_global)
    }

    /// Where the load or store at `index` goes, as far as scalar SSA's
    /// pointer provenance knows.
    fn memory_accessed_by(&self, block: usize, index: usize) -> Option<MemoryRange> {
        let guard = self.scalar_ssa.dynamic_guards.get(&SsaOpSite {
            block: u32::try_from(block).ok()?,
            op: u32::try_from(index).ok()?,
        })?;
        Some(MemoryRange {
            region: guard.region,
            start: guard.minimum_offset,
            end: guard.maximum_offset_exclusive,
        })
    }

    /// Every place in memory the operation at `index` takes its value from,
    /// through the registers and globals the value passed on the way. A value
    /// merged at a join has a variable of its own and is not followed.
    fn memory_read_by_value_of(&self, block: usize, index: usize) -> Vec<MemoryRange> {
        const MAX_OPERATIONS: usize = 64;
        let mut read = Vec::new();
        let mut seen = HashSet::default();
        let mut work = vec![(block, index)];
        while let Some((block, index)) = work.pop() {
            if !seen.insert((block, index)) {
                continue;
            }
            if seen.len() > MAX_OPERATIONS {
                read.push(MemoryRange::UNKNOWN);
                break;
            }
            let Some(op) = self
                .pcode
                .blocks
                .get(block)
                .and_then(|block| block.ops.get(index))
            else {
                continue;
            };
            if op.opcode == PcodeOpcode::Load {
                read.push(
                    self.memory_accessed_by(block, index)
                        .unwrap_or(MemoryRange::UNKNOWN),
                );
            }
            for (input_index, input) in op.inputs.iter().enumerate() {
                if self.output_is_mapped_global_memory(input) {
                    read.push(MemoryRange::of_global(input));
                }
                let pieces = self.scalar_ssa.operation_inputs.get(&SsaUseSite {
                    block: block as u32,
                    op: index as u32,
                    input: input_index as u32,
                });
                for piece in pieces.into_iter().flatten() {
                    if let Some(SsaValueDefinition::Operation(site)) = self
                        .scalar_ssa
                        .value(piece.value)
                        .map(|value| &value.definition)
                    {
                        work.push((site.block as usize, site.op as usize));
                    }
                }
            }
        }
        read
    }

    /// SSA operation identity is stronger than "the nearest dominating
    /// storage write". Instruction-local conditional writes are not scalar
    /// CFG nodes, so they deliberately keep the guarded lowering path.
    pub(in crate::midend::builder) fn scalar_ssa_definition_at_use(
        &self,
        vn: &Varnode,
        site: LoweringSite,
    ) -> Option<LoweringSite> {
        let value = self
            .scalar_ssa
            .value(self.scalar_ssa_value_at_use(vn, site)?)?;
        let SsaValueDefinition::Operation(definition) = value.definition else {
            return None;
        };
        let definition = LoweringSite {
            block_idx: definition.block as usize,
            op_idx: definition.op as usize,
        };
        let block = self.pcode.blocks.get(definition.block_idx)?;
        let op = block.ops.get(definition.op_idx)?;
        if self.op_is_inside_same_block_forward_cmov_body(block, definition.op_idx)
            || self.op_is_inside_same_block_forward_cmov_body(
                self.pcode
                    .blocks
                    .get(self.pcode_block_idx(site.block_idx))?,
                site.op_idx,
            )
            || (op.opcode == PcodeOpcode::Copy
                && op
                    .inputs
                    .first()
                    .zip(op.output.as_ref())
                    .is_some_and(|(input, output)| {
                        VarnodeKey::from(input) == VarnodeKey::from(output)
                    }))
            || !op
                .output
                .as_ref()
                .is_some_and(|output| VarnodeKey::from(output) == VarnodeKey::from(vn))
        {
            return None;
        }
        Some(definition)
    }

    pub(in crate::midend::builder) fn try_lower_scalar_ssa_piece_reassembly(
        &mut self,
        vn: &Varnode,
        key: &VarnodeKey,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        // Scalar reassembly shifts and ORs lanes in a 64-bit value, so it stops
        // at 8 bytes. A 9..=16 byte (XMM) read is only handled when every lane
        // is a clear of its own storage: the lanes need no arithmetic then.
        if !is_register_space_id(vn.space_id) || vn.size < 2 || vn.size > 16 {
            return Ok(None);
        }
        let Some(use_site) = self.current_lowering_site else {
            return Ok(None);
        };
        let Some(op) = self
            .pcode
            .blocks
            .get(use_site.block_idx)
            .and_then(|block| block.ops.get(use_site.op_idx))
        else {
            return Ok(None);
        };
        let Some(input_idx) = op
            .inputs
            .iter()
            .position(|input| VarnodeKey::from(input) == *key)
        else {
            return Ok(None);
        };
        let Ok(block) = u32::try_from(use_site.block_idx) else {
            return Ok(None);
        };
        let Ok(op_idx) = u32::try_from(use_site.op_idx) else {
            return Ok(None);
        };
        let Ok(input) = u32::try_from(input_idx) else {
            return Ok(None);
        };
        let Some(pieces) = self
            .scalar_ssa
            .operation_inputs
            .get(&SsaUseSite {
                block,
                op: op_idx,
                input,
            })
            .filter(|pieces| pieces.len() >= 2)
            .cloned()
        else {
            return Ok(None);
        };

        let mut expected_byte_offset = 0u32;
        let mut plan: Vec<ScalarSsaPiecePlan> = Vec::with_capacity(pieces.len());
        for piece in pieces {
            let Some(value) = self.scalar_ssa.value(piece.value) else {
                return Ok(None);
            };
            if piece.byte_offset != expected_byte_offset
                || value.storage.space_id != vn.space_id
                || value.storage.offset != vn.offset.saturating_add(u64::from(piece.byte_offset))
                || value.storage.size == 0
            {
                return Ok(None);
            }
            let source = match value.definition {
                SsaValueDefinition::Input => {
                    // Entry lanes may still supply the untouched bytes beside
                    // a same-block partial write. Scalar SSA does not model
                    // call clobbers, so only use them before any call in the
                    // entry block.
                    if use_site.block_idx != 0
                        || self.pcode.blocks[use_site.block_idx].ops[..use_site.op_idx]
                            .iter()
                            .any(|between| {
                                matches!(between.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
                            })
                    {
                        return Ok(None);
                    }
                    let shift_bytes = if self.options.is_big_endian {
                        vn.size
                            .saturating_sub(piece.byte_offset.saturating_add(value.storage.size))
                    } else {
                        piece.byte_offset
                    };
                    ScalarSsaPieceSource::Entry {
                        shift_bytes: u64::from(shift_bytes),
                    }
                }
                SsaValueDefinition::Operation(def_site) => {
                    // Lanes are stitched only from definitions in the use's
                    // own block with no call in between. A pre-call
                    // definition can still reach in scalar SSA after a call
                    // clobbers the register.
                    if def_site.block != block
                        || def_site.op >= op_idx
                        || self.pcode.blocks[use_site.block_idx].ops
                            [def_site.op as usize + 1..use_site.op_idx]
                            .iter()
                            .any(|between| {
                                matches!(between.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
                            })
                    {
                        return Ok(None);
                    }
                    let Some(def_op) = self
                        .pcode
                        .blocks
                        .get(def_site.block as usize)
                        .and_then(|block| block.ops.get(def_site.op as usize))
                        .cloned()
                    else {
                        return Ok(None);
                    };
                    // A piece is either a whole definition or a lane of a
                    // wider one: after `RDX = zext(EDX); DL = flag`, a read
                    // of RDX is DL from the narrow write plus bytes 1..8 of
                    // the wider definition.
                    let Some((shift_bytes, output_size)) =
                        def_op.output.as_ref().and_then(|output| {
                            let storage = &value.storage;
                            let contained = !output.is_constant
                                && output.space_id == storage.space_id
                                && storage.offset >= output.offset
                                && storage.offset + u64::from(storage.size)
                                    <= output.offset + u64::from(output.size);
                            contained.then(|| {
                                let bytes = if self.options.is_big_endian {
                                    (output.offset + u64::from(output.size))
                                        - (storage.offset + u64::from(storage.size))
                                } else {
                                    storage.offset - output.offset
                                };
                                (bytes, output.size)
                            })
                        })
                    else {
                        return Ok(None);
                    };
                    ScalarSsaPieceSource::Operation {
                        site: def_site,
                        op: def_op,
                        shift_bytes,
                        output_size,
                    }
                }
                SsaValueDefinition::Phi { .. } => return Ok(None),
            };
            expected_byte_offset = expected_byte_offset.saturating_add(value.storage.size);
            plan.push(ScalarSsaPiecePlan {
                value: piece.value,
                byte_offset: piece.byte_offset,
                size: value.storage.size,
                source,
            });
        }
        if expected_byte_offset != vn.size {
            return Ok(None);
        }
        if vn.size > 8 {
            // `xorps xmm0,xmm0` lifts to one `IntXor lane,lane` per 4-byte
            // lane, so a following 16-byte read has several definitions and
            // none of them covers it. When every lane is a clear of its own
            // storage the whole value is zero.
            let all_lanes_clear = plan.iter().all(|piece| {
                matches!(
                    &piece.source,
                    ScalarSsaPieceSource::Operation { op, shift_bytes: 0, output_size, .. }
                        if *output_size == piece.size
                            && op
                                .output
                                .as_ref()
                                .is_some_and(|output| Self::is_register_clear_def(op, output))
                )
            });
            return Ok(
                all_lanes_clear.then(|| PreHirExpr::Const(0, type_from_size(vn.size, false)))
            );
        }
        if plan
            .iter()
            .any(|piece| matches!(piece.source, ScalarSsaPieceSource::Entry { .. }))
            && plan.iter().any(|piece| {
                let ScalarSsaPieceSource::Operation { op, .. } = &piece.source else {
                    return false;
                };
                let Some(output) = op.output.as_ref() else {
                    return false;
                };
                let output_key = VarnodeKey::from(output);
                let requested_key = VarnodeKey::from(vn);
                self.register_key_zero_extends(&output_key, &requested_key)
                    || self.register_key_cross_space_zero_extends(&output_key, &requested_key)
            })
        {
            // A narrow x86 GPR write can define the requested wider register
            // through architectural zero-extension. Do not stitch stale entry
            // bytes above that write.
            return Ok(None);
        }
        // Adjacent lanes of one definition are one lane. Storage is split at
        // every boundary any access uses, so a read of ECX after `movzx ecx,
        // byte [..]; test cl,cl` arrives as [CL][bytes 1..4] of the same
        // write; reassembling that rebuilds the write from its own pieces.
        let mut merged: Vec<ScalarSsaPiecePlan> = Vec::with_capacity(plan.len());
        for entry in plan {
            if let Some(last) = merged.last_mut()
                && last.byte_offset + last.size == entry.byte_offset
                && let (
                    ScalarSsaPieceSource::Operation {
                        site: last_site,
                        shift_bytes: last_shift,
                        output_size: last_output_size,
                        ..
                    },
                    ScalarSsaPieceSource::Operation {
                        site: entry_site,
                        shift_bytes: entry_shift,
                        output_size: entry_output_size,
                        ..
                    },
                ) = (&mut last.source, &entry.source)
                && *last_site == *entry_site
                && *last_output_size == *entry_output_size
                && (if self.options.is_big_endian {
                    *entry_shift + u64::from(entry.size) == *last_shift
                } else {
                    *last_shift + u64::from(last.size) == *entry_shift
                })
            {
                last.size += entry.size;
                if self.options.is_big_endian
                    && let ScalarSsaPieceSource::Operation { shift_bytes, .. } = &mut last.source
                {
                    *shift_bytes = match entry.source {
                        ScalarSsaPieceSource::Operation { shift_bytes, .. } => shift_bytes,
                        ScalarSsaPieceSource::Entry { .. } => unreachable!(),
                    };
                }
                continue;
            }
            merged.push(entry);
        }
        // One definition covering the whole read is not a reassembly; the
        // ordinary lowering of that definition handles it.
        if merged.len() < 2
            || !merged
                .iter()
                .any(|piece| matches!(piece.source, ScalarSsaPieceSource::Operation { .. }))
        {
            return Ok(None);
        }
        // Each piece is rebuilt from its definition, often as a reference to
        // the variable that definition was materialized into. If two of the
        // definitions share that variable (one register family, one name),
        // the later write has already replaced the earlier value, and a
        // reference to it would read the wrong lane contents: `mov eax,[p];
        // and ah,imm` would rebuild EAX with the `and` result in every byte.
        let mut names = HashSet::default();
        for piece in &merged {
            if let ScalarSsaPieceSource::Operation { op, .. } = &piece.source
                && let Some(output) = op.output.as_ref()
                && let Some(name) = self
                    .materialized_vns
                    .get(&MaterializedVarnodeKey::new(output, op))
                && !names.insert(name.clone())
            {
                return Ok(None);
            }
        }
        if !visiting.insert(key.clone()) {
            return Ok(None);
        }
        let result_ty = type_from_size(vn.size, false);
        let mut combined = None;
        for piece in merged {
            let byte_offset = piece.byte_offset;
            let piece_size = piece.size;
            let (piece_expr, lane_shift_bytes, def_size) = match piece.source {
                ScalarSsaPieceSource::Entry { shift_bytes } => {
                    let name = self
                        .ssa_emission
                        .bindings
                        .get(&piece.value)
                        .cloned()
                        .or_else(|| self.register_param(vn));
                    let Some(name) = name else {
                        visiting.remove(key);
                        return Ok(None);
                    };
                    (PreHirExpr::Var(name), shift_bytes, vn.size)
                }
                ScalarSsaPieceSource::Operation {
                    site: def_site,
                    op: def_op,
                    shift_bytes: lane_shift_bytes,
                    output_size: def_size,
                } => {
                    // A lane wholly above a zero-extended value is zero; leaving it out
                    // keeps `movzx eax,byte; shr al,4` from rebuilding the zeroed
                    // bytes as `(x / 256) << 8`.
                    let site = LoweringSite {
                        block_idx: def_site.block as usize,
                        op_idx: def_site.op as usize,
                    };
                    if self
                        .significant_bytes_of_definition(&def_op, site, 4)
                        .is_some_and(|bytes| bytes <= lane_shift_bytes)
                    {
                        continue;
                    }
                    // A definition already materialized is read through its variable,
                    // which holds the value it wrote. Rebuilding it from its inputs
                    // places them at the wide read, where a flag or register the
                    // definition read may have been written since: `sete dl; ..; shr
                    // edi,cl; not edx` rebuilt DL as the ZF of the `shr`.
                    let materialized = def_op.output.as_ref().and_then(|output| {
                        self.materialized_vns
                            .get(&MaterializedVarnodeKey::new(output, &def_op))
                            .cloned()
                    });
                    let piece_expr = if let Some(name) = materialized {
                        PreHirExpr::Var(name)
                    } else {
                        match self.lower_def_op_at(
                            LoweringSite {
                                block_idx: def_site.block as usize,
                                op_idx: def_site.op as usize,
                            },
                            &def_op,
                            visiting,
                        ) {
                            Ok(expr) => expr,
                            Err(_) => {
                                visiting.remove(key);
                                return Ok(None);
                            }
                        }
                    };
                    (piece_expr, lane_shift_bytes, def_size)
                }
            };
            if matches!(piece_expr, PreHirExpr::Const(0, _)) {
                continue;
            }
            // SubPiece: move the lane to the bottom of the definition's value.
            let piece_expr = if lane_shift_bytes == 0 {
                piece_expr
            } else {
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Shr,
                    lhs: Box::new(piece_expr),
                    rhs: Box::new(PreHirExpr::Const(
                        (lane_shift_bytes * 8) as i64,
                        NirType::Int {
                            bits: 64,
                            signed: false,
                        },
                    )),
                    ty: type_from_size(def_size, false),
                }
            };
            let narrow_ty = type_from_size(piece_size, false);
            let widened = if narrow_ty == NirType::Unknown && piece_size < 8 {
                // A 3-, 5-, 6- or 7-byte lane has no C type; cut it with a
                // mask instead of a cast to an untyped value, which nothing
                // downstream can fold.
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::And,
                    lhs: Box::new(PreHirExpr::Cast {
                        ty: result_ty.clone(),
                        expr: Box::new(piece_expr),
                    }),
                    rhs: Box::new(PreHirExpr::Const(
                        ((1u64 << (piece_size * 8)) - 1) as i64,
                        result_ty.clone(),
                    )),
                    ty: result_ty.clone(),
                }
            } else {
                PreHirExpr::Cast {
                    ty: result_ty.clone(),
                    expr: Box::new(PreHirExpr::Cast {
                        ty: narrow_ty,
                        expr: Box::new(piece_expr),
                    }),
                }
            };
            let shift_bytes = if self.options.is_big_endian {
                vn.size
                    .saturating_sub(byte_offset.saturating_add(piece_size))
            } else {
                byte_offset
            };
            let positioned = if shift_bytes == 0 {
                widened
            } else {
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Shl,
                    lhs: Box::new(widened),
                    rhs: Box::new(PreHirExpr::Const(
                        i64::from(shift_bytes) * 8,
                        NirType::Int {
                            bits: 64,
                            signed: false,
                        },
                    )),
                    ty: result_ty.clone(),
                }
            };
            combined = Some(match combined {
                None => positioned,
                Some(lhs) => PreHirExpr::Binary {
                    op: PreHirBinaryOp::Or,
                    lhs: Box::new(lhs),
                    rhs: Box::new(positioned),
                    ty: result_ty.clone(),
                },
            });
        }
        visiting.remove(key);
        Ok(Some(combined.unwrap_or_else(|| {
            PreHirExpr::Const(0, result_ty.clone())
        })))
    }

    /// How many low bytes of `def_op`'s output can be non-zero, following
    /// zero-extensions and copies back through their inputs' reaching
    /// definitions. `None` when nothing narrower is known.
    pub(in crate::midend::builder) fn significant_bytes_of_definition(
        &self,
        def_op: &PcodeOp,
        site: LoweringSite,
        depth: u32,
    ) -> Option<u64> {
        let output = def_op.output.as_ref()?;
        let own = u64::from(output.size);
        match def_op.opcode {
            // `xor r,r`: the whole value is zero.
            PcodeOpcode::IntXor
                if def_op.inputs.len() == 2
                    && VarnodeKey::from(&def_op.inputs[0])
                        == VarnodeKey::from(&def_op.inputs[1]) =>
            {
                Some(0)
            }
            PcodeOpcode::IntZExt | PcodeOpcode::Copy => {
                let input = def_op.inputs.first()?;
                if input.is_constant {
                    let value = input.constant_val as u64;
                    return Some(u64::from(u64::BITS - value.leading_zeros()).div_ceil(8));
                }
                let narrow = u64::from(input.size).min(own);
                let deeper = (depth > 0)
                    .then(|| self.lookup_def_site_at(input, Some(site)))
                    .flatten()
                    .filter(|(_, inner)| {
                        inner
                            .output
                            .as_ref()
                            .is_some_and(|out| VarnodeKey::from(out) == VarnodeKey::from(input))
                    })
                    .and_then(|(inner_site, inner)| {
                        self.significant_bytes_of_definition(inner, inner_site, depth - 1)
                    });
                Some(deeper.map_or(narrow, |bytes| bytes.min(narrow)))
            }
            _ => None,
        }
    }

    pub(super) fn current_store_value_read_at_join(&self, vn: &Varnode) -> bool {
        let Some(site) = self.current_lowering_site else {
            return false;
        };
        if self
            .predecessors
            .get(site.block_idx)
            .is_none_or(|preds| preds.len() < 2)
        {
            return false;
        }
        let Some(op) = self
            .pcode
            .blocks
            .get(site.block_idx)
            .and_then(|block| block.ops.get(site.op_idx))
        else {
            return false;
        };
        op.opcode == PcodeOpcode::Store
            && op
                .inputs
                .get(2)
                .is_some_and(|input| self.varnode_aliases_value(input, vn))
    }

    pub(super) fn current_join_register_update_reads_live_register(&self, vn: &Varnode) -> bool {
        let Some(site) = self.current_lowering_site else {
            return false;
        };
        if self
            .predecessors
            .get(site.block_idx)
            .is_none_or(|preds| preds.len() < 2)
        {
            return false;
        }
        let Some(block) = self.pcode.blocks.get(site.block_idx) else {
            return false;
        };
        let Some(op) = block.ops.get(site.op_idx) else {
            return false;
        };
        if !op
            .inputs
            .iter()
            .any(|input| self.varnode_aliases_value(input, vn))
        {
            return false;
        }
        block.ops.iter().skip(site.op_idx + 1).any(|candidate| {
            candidate
                .output
                .as_ref()
                .is_some_and(|output| self.varnode_aliases_value(output, vn))
        })
    }

    pub(super) fn live_register_name_for_join_register_read(&self, vn: &Varnode) -> Option<String> {
        if !is_register_space_id(vn.space_id) {
            return None;
        }
        if self.options.calling_convention == CallingConvention::AArch64 && vn.size == 8 {
            return self.sla_hw_name(vn.offset, 4);
        }
        self.sla_hw_name(vn.offset, vn.size)
    }

    pub(super) fn register_alias_written_before_site(&self, vn: &Varnode) -> bool {
        let Some(site) = self.current_lowering_site else {
            return false;
        };
        if !is_register_space_id(vn.space_id) {
            return false;
        }
        let block_idx = self.pcode_block_idx(site.block_idx);
        if let Some(block) = self.pcode.blocks.get(block_idx)
            && block.ops[..site.op_idx.min(block.ops.len())]
                .iter()
                .any(|op| {
                    op.output
                        .as_ref()
                        .is_some_and(|out| self.varnode_aliases_value(out, vn))
                })
        {
            return true;
        }
        self.register_alias_written_in_predecessors(site.block_idx, vn, false)
    }

    fn register_alias_written_in_predecessors(
        &self,
        block_idx: usize,
        vn: &Varnode,
        match_any_overlap: bool,
    ) -> bool {
        let mut visited = HashSet::default();
        let mut queue: std::collections::VecDeque<usize> = self
            .predecessors
            .get(block_idx)
            .into_iter()
            .flatten()
            .copied()
            .collect();
        while let Some(pred_idx) = queue.pop_front() {
            if !visited.insert(pred_idx) {
                continue;
            }
            let pred_pcode_idx = self.pcode_block_idx(pred_idx);
            if let Some(block) = self.pcode.blocks.get(pred_pcode_idx)
                && block.ops.iter().any(|op| {
                    op.output.as_ref().is_some_and(|out| {
                        self.varnode_aliases_value(out, vn)
                            || (match_any_overlap
                                && !out.is_constant
                                && out.space_id == vn.space_id
                                && Self::varnode_ranges_overlap(
                                    out.offset, out.size, vn.offset, vn.size,
                                ))
                    })
                })
            {
                return true;
            }
            if let Some(preds) = self.predecessors.get(pred_idx) {
                queue.extend(preds.iter().copied().filter(|p| !visited.contains(p)));
            }
        }
        false
    }

    pub(super) fn try_lower_diamond_select_for_varnode(
        &mut self,
        vn: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        if !is_register_space_id(vn.space_id) {
            return Ok(None);
        }
        let key = VarnodeKey::from(vn);
        if visiting.contains(&key) {
            return Ok(None);
        }
        let Some(site) = self.current_lowering_site else {
            return Ok(None);
        };
        let Some(preds) = self.predecessors.get(site.block_idx).cloned() else {
            return Ok(None);
        };
        let [pred_a, pred_b] = preds.as_slice() else {
            return Ok(None);
        };
        let Some((branch_idx, branch_term_idx)) =
            self.find_diamond_branch_for_predecessors(*pred_a, *pred_b)
        else {
            return Ok(None);
        };
        let pcode = self.pcode;
        let branch_op = &pcode.blocks[branch_idx].ops[branch_term_idx];
        if branch_op.opcode != PcodeOpcode::CBranch {
            return Ok(None);
        }
        let Some(cond_vn) = branch_op.inputs.last().cloned() else {
            return Ok(None);
        };
        let Some(target_vn) = branch_op.inputs.first() else {
            return Ok(None);
        };
        let Some(true_succ_idx) = resolve_branch_target_index(
            self.pcode,
            &self.address_to_index,
            branch_idx,
            &branch_op,
            target_vn,
        ) else {
            return Ok(None);
        };
        let false_succ_idx = if true_succ_idx == *pred_a {
            *pred_b
        } else if true_succ_idx == *pred_b {
            *pred_a
        } else {
            return Ok(None);
        };

        const DIAMOND_SELECT_DEPTH_CAP: u32 = 64;
        if self.lowering.diamond_select_depth >= DIAMOND_SELECT_DEPTH_CAP {
            return Ok(None);
        }

        visiting.insert(key.clone());
        self.lowering.diamond_select_depth += 1;
        let true_res = self.lower_predecessor_incoming_value(true_succ_idx, vn, visiting);
        let false_res = if true_res.is_ok() {
            self.lower_predecessor_incoming_value(false_succ_idx, vn, visiting)
        } else {
            Err(MlilPreviewError::LoweringFailed)
        };
        self.lowering.diamond_select_depth -= 1;
        visiting.remove(&key);

        let Some(true_expr) = true_res? else {
            return Ok(None);
        };
        let Some(false_expr) = false_res? else {
            return Ok(None);
        };
        if strip_casts(&true_expr) == strip_casts(&false_expr) {
            return Ok(Some(true_expr));
        }
        let cond = self.with_lowering_site(
            LoweringSite {
                block_idx: branch_idx,
                op_idx: branch_term_idx,
            },
            |this| this.lower_varnode(&cond_vn, visiting),
        )?;
        // `cond` was lowered at `branch_idx`, but the `Select` executes at
        // the join block after one of the two arms has already run. If either
        // arm overwrites a variable read by `cond` (for example `test`/`xor`
        // clobbering `of`/`sf` after a `jge` branch), evaluating `cond` at the
        // join reads the arm's flags instead of the branch's.
        if self.expr_reads_var_written_in_block(&cond, true_succ_idx)
            || self.expr_reads_var_written_in_block(&cond, false_succ_idx)
        {
            return Ok(None);
        }
        Ok(Some(PreHirExpr::Select {
            cond: Box::new(cond),
            then_expr: Box::new(true_expr),
            else_expr: Box::new(false_expr),
            ty: type_from_size(vn.size, false),
        }))
    }

    fn expr_reads_var_written_in_block(&mut self, expr: &PreHirExpr, block_idx: usize) -> bool {
        let mut vars = HashSet::default();
        Self::collect_var_names_in_expr(expr, &mut vars);
        if vars.is_empty() {
            return false;
        }
        let pcode = self.pcode;
        let Some(block) = pcode.blocks.get(block_idx) else {
            return false;
        };
        let term_idx = self
            .block_terminator_index(block)
            .unwrap_or(block.ops.len());
        self.assigns_one_of(block_idx, 0..term_idx, &vars)
            || block.ops.iter().take(term_idx).any(|op| {
                op.output.as_ref().is_some_and(|out| {
                    is_register_space_id(out.space_id)
                        && self
                            .sla_hw_name(out.offset, out.size)
                            .is_some_and(|hw_name| vars.contains(hw_name.as_str()))
                })
            })
    }

    pub(in crate::midend::builder) fn find_diamond_branch_for_predecessors(
        &self,
        pred_a: usize,
        pred_b: usize,
    ) -> Option<(usize, usize)> {
        for (block_idx, succs) in self.successors.iter().enumerate() {
            if succs.len() != 2 || !succs.contains(&pred_a) || !succs.contains(&pred_b) {
                continue;
            }
            let block = self.pcode.blocks.get(block_idx)?;
            let term_idx = self.block_terminator_index(block)?;
            if block.ops.get(term_idx)?.opcode == PcodeOpcode::CBranch {
                return Some((block_idx, term_idx));
            }
        }
        None
    }

    fn lower_predecessor_incoming_value(
        &mut self,
        pred_idx: usize,
        vn: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        let pcode = self.pcode;
        let Some(pred_block) = pcode.blocks.get(pred_idx) else {
            return Ok(None);
        };
        let term_idx = self
            .block_terminator_index(pred_block)
            .unwrap_or(pred_block.ops.len());
        match self.lower_block_value_before(pred_idx, term_idx, &[], None, vn, visiting)? {
            BlockValue::Known(value) => Ok(Some(value)),
            BlockValue::Unwritten | BlockValue::Clobbered => Ok(None),
        }
    }

    /// What the block's own operations before `end_idx` leave in `vn`, on
    /// the paths that take the skip at `taken` when one is given. The value is
    /// read after the operations in `later` have run too.
    fn lower_block_value_before(
        &mut self,
        block_idx: usize,
        end_idx: usize,
        later: &[std::ops::Range<usize>],
        taken: Option<usize>,
        vn: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<BlockValue, MlilPreviewError> {
        let pcode = self.pcode;
        let block = &pcode.blocks[block_idx];
        // CallInd/Call leave the ABI return value in the primary return register
        // without a p-code write. Prefer the materialize-time call-result binding
        // over a pre-call EAX/RAX write that only staged arguments
        // (apply_binop: `rax = (*(fp))(a,b)` then join must not re-read `a`).
        // A predicated call (`blgt callee`) still sits behind a same-block
        // forward skip, so select against what the register held before it.
        let call = self
            .register_namer()
            .is_primary_return_register(vn)
            .then(|| self.live_call_result_in_block_for_return_register(vn, block_idx, end_idx))
            .flatten();
        let def_idx = if let Some((site, _)) = &call {
            site.op_idx
        } else {
            let def_idx = self.last_alias_def_in_block(block, end_idx, vn);
            // If a Call/CallInd occurs after the last register write, that call is the
            // true producer of the return value (p-code does not model ABI out regs),
            // and the check above found no name for its result.
            if (def_idx.map_or(0, |idx| idx + 1)..end_idx.min(block.ops.len()))
                .any(|idx| self.op_clobbers_return_register_definition(block, idx, vn))
            {
                return Ok(BlockValue::Clobbered);
            }
            let Some(def_idx) = def_idx else {
                return Ok(BlockValue::Unwritten);
            };
            def_idx
        };
        // A write behind a same-block forward branch (a cmov's, a predicated
        // instruction's) does not happen on every path through the block: it
        // is selected against what the register held at the branch. `skips`
        // are the undecided branches over this write, outermost first.
        let spans = self.same_block_forward_cmov_spans(block);
        let mut skips = Vec::new();
        for &(branch_idx, target) in spans.iter() {
            if !(branch_idx < def_idx && def_idx < target && target <= end_idx) {
                continue;
            }
            match taken.and_then(|taken| branch_implied_by_taken(block, &spans, taken, branch_idx))
            {
                Some(true) => {
                    let later = after_skip(&spans, branch_idx, end_idx, later);
                    return self.lower_value_at_skip(block_idx, branch_idx, &later, vn, visiting);
                }
                Some(false) => {}
                None => skips.push(branch_idx),
            }
        }
        if let Some((_, name)) = call {
            return self.wrap_value_with_cmov_skips(
                block_idx,
                block,
                vn,
                PreHirExpr::Var(name),
                &skips,
                end_idx,
                later,
                visiting,
            );
        }
        let op = &block.ops[def_idx];
        if let Some(value) =
            self.in_place_skip_value(block_idx, op, &skips, end_idx, later, vn, visiting)?
        {
            return Ok(BlockValue::Known(value));
        }
        if skips.is_empty()
            && let Some(name) = self.entry_carrier_shared_at_merge(block_idx, def_idx)
        {
            let value = self.project_alias_def_expr(vn, op, PreHirExpr::Var(name));
            return Ok(BlockValue::Known(value));
        }
        let mut written = self.lower_def_op_at(
            LoweringSite {
                block_idx,
                op_idx: def_idx,
            },
            op,
            visiting,
        )?;
        let read = Self::variables_read_by(&written);
        let since = def_idx..end_idx;
        if self.assigned_after(block_idx, since.clone(), later, &read) {
            if let Some(name) = self.name_kept_for_definition(block_idx, op, skips.is_empty()) {
                written = PreHirExpr::Var(name);
            } else if self.assigned_after(block_idx, since, later, &self.parameters_among(read)) {
                return Ok(BlockValue::Clobbered);
            }
        }
        let value = self.project_alias_def_expr(vn, op, written);
        self.wrap_value_with_cmov_skips(
            block_idx, block, vn, value, &skips, end_idx, later, visiting,
        )
    }

    /// The variable the statement of `op` in `block_idx` assigns, chosen now
    /// when the block has not been lowered yet and `may_choose`.
    pub(in crate::midend::builder) fn name_kept_for_definition(
        &mut self,
        block_idx: usize,
        op: &PcodeOp,
        may_choose: bool,
    ) -> Option<String> {
        let output = op.output.as_ref()?;
        let key = MaterializedVarnodeKey::new(output, op);
        if let Some(name) = self.materialized_vns.get(&key) {
            return Some(name.clone());
        }
        // Statements already lowered have their names, and assign no other.
        if !may_choose
            || self
                .lowered_block_stmts_cache
                .contains_key(&self.pcode_block_idx(block_idx))
        {
            return None;
        }
        let binding = self.ensure_temp_binding_for_output(op, output, true);
        self.early_named_definitions.insert(key);
        Some(binding.name)
    }

    /// When a predicated instruction was already emitted as an in-place
    /// update to the same variable that holds `vn` on every skipped path
    /// (e.g. `if (!v3) { a3 += 5; }`), reading that variable gives the
    /// post-branch value without re-applying the operation a second time.
    fn in_place_skip_value(
        &mut self,
        block_idx: usize,
        op: &PcodeOp,
        skips: &[usize],
        end_idx: usize,
        later: &[std::ops::Range<usize>],
        vn: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        if skips.is_empty() {
            return Ok(None);
        }
        let Some(name) = op
            .output
            .as_ref()
            .and_then(|output| {
                self.materialized_vns
                    .get(&MaterializedVarnodeKey::new(output, op))
            })
            .cloned()
        else {
            return Ok(None);
        };
        let spans = self.same_block_forward_cmov_spans(&self.pcode.blocks[block_idx]);
        for &idx in skips {
            let later = after_skip(&spans, idx, end_idx, later);
            match self.lower_value_at_skip(block_idx, idx, &later, vn, visiting)? {
                BlockValue::Known(PreHirExpr::Var(kept)) if kept == name => {}
                _ => return Ok(None),
            }
        }
        Ok(Some(PreHirExpr::Var(name)))
    }

    fn wrap_value_with_cmov_skips(
        &mut self,
        block_idx: usize,
        block: &crate::pcode::PcodeBasicBlock,
        vn: &Varnode,
        mut value: PreHirExpr,
        skips: &[usize],
        end_idx: usize,
        later: &[std::ops::Range<usize>],
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<BlockValue, MlilPreviewError> {
        let spans = self.same_block_forward_cmov_spans(block);
        for &branch_idx in skips.iter().rev() {
            let past_skip = after_skip(&spans, branch_idx, end_idx, later);
            let BlockValue::Known(kept) =
                self.lower_value_at_skip(block_idx, branch_idx, &past_skip, vn, visiting)?
            else {
                return Ok(BlockValue::Clobbered);
            };
            let Some(cond_vn) = block.ops[branch_idx].inputs.last() else {
                return Err(MlilPreviewError::LoweringFailed);
            };
            let cond = self.with_lowering_site(
                LoweringSite {
                    block_idx,
                    op_idx: branch_idx,
                },
                |this| this.lower_varnode(cond_vn, visiting),
            )?;
            let read = self.parameters_among(Self::variables_read_by(&cond));
            if self.assigned_after(block_idx, branch_idx..end_idx, later, &read) {
                return Ok(BlockValue::Clobbered);
            }
            // The branch is taken when the write is skipped.
            value = PreHirExpr::Select {
                cond: Box::new(cond),
                then_expr: Box::new(kept),
                else_expr: Box::new(value),
                ty: type_from_size(vn.size, false),
            };
        }
        Ok(BlockValue::Known(value))
    }

    /// Whether an operation of `since` but its first, or one in `later`,
    /// assigns one of `variables`.
    fn assigned_after(
        &mut self,
        block_idx: usize,
        since: std::ops::Range<usize>,
        later: &[std::ops::Range<usize>],
        variables: &HashSet<String>,
    ) -> bool {
        !variables.is_empty()
            && std::iter::once(&(since.start + 1..since.end))
                .chain(later)
                .any(|span| self.assigns_one_of(block_idx, span.clone(), variables))
    }

    /// What `vn` holds where the skip at `branch_idx` is taken, read after the
    /// operations in `later`. A register the block has not written by the skip
    /// still holds the value that reached the block, read like any other
    /// operand of the branch.
    fn lower_value_at_skip(
        &mut self,
        block_idx: usize,
        branch_idx: usize,
        later: &[std::ops::Range<usize>],
        vn: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<BlockValue, MlilPreviewError> {
        match self.lower_block_value_before(
            block_idx,
            branch_idx,
            later,
            Some(branch_idx),
            vn,
            visiting,
        )? {
            BlockValue::Unwritten => {
                let kept = self.with_lowering_site(
                    LoweringSite {
                        block_idx,
                        op_idx: branch_idx,
                    },
                    |this| this.lower_varnode(vn, visiting),
                )?;
                let read = self.parameters_among(Self::variables_read_by(&kept));
                if self.assigned_after(block_idx, branch_idx..branch_idx, later, &read) {
                    return Ok(BlockValue::Clobbered);
                }
                Ok(BlockValue::Known(kept))
            }
            value => Ok(value),
        }
    }

    pub(super) fn try_lower_zero_extended_partial_register(
        &mut self,
        vn: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        if vn.is_constant || !is_register_space_id(vn.space_id) || vn.size <= 1 {
            return Ok(None);
        }
        let Some(site) = self.current_lowering_site else {
            return Ok(None);
        };
        let Some(block) = self.pcode.blocks.get(self.pcode_block_idx(site.block_idx)) else {
            return Ok(None);
        };
        let scan_end = site.op_idx.min(block.ops.len());
        let requested_start = vn.offset;
        let requested_end = requested_start.saturating_add(u64::from(vn.size));
        let mut zeroed_ranges = Vec::new();
        // x86 `xor reg,reg; setcc low` zeros *before* the partial write. Reverse
        // scan therefore sees the setcc first; keep it pending until an older
        // clear covers the upper bytes (AArch64-style zero-*after*-partial still
        // resolves immediately when the clear is already in `zeroed_ranges`).
        let mut pending_partial_idx: Option<usize> = None;

        for idx in (0..scan_end).rev() {
            let op = &block.ops[idx];
            let Some(output) = op.output.as_ref() else {
                continue;
            };
            if output.is_constant
                || output.space_id != vn.space_id
                || !is_register_space_id(output.space_id)
                || !Self::varnode_ranges_overlap(output.offset, output.size, vn.offset, vn.size)
            {
                continue;
            }

            if Self::is_register_clear_def(op, output) {
                zeroed_ranges.push((
                    output.offset.max(requested_start),
                    output
                        .offset
                        .saturating_add(u64::from(output.size))
                        .min(requested_end),
                ));
                if let Some(partial_idx) = pending_partial_idx {
                    if let Some(expr) = self.try_finish_zero_extended_partial(
                        block,
                        site.block_idx,
                        partial_idx,
                        vn,
                        requested_start,
                        requested_end,
                        &zeroed_ranges,
                        visiting,
                    )? {
                        return Ok(Some(expr));
                    }
                }
                continue;
            }

            // Same-register low→wide IntZExt. Two roles:
            // 1) After `xor eax,eax`, SLEIGH emits `IntZExt rax ← eax`. That
            //    only zeros above EAX and must not block composing a later
            //    `setnz al` with the xor clear when reading EAX.
            // 2) `movzx eax, al` is value-defining for the requested width
            //    (input narrower than the read). Treat as a real def — do not
            //    skip (checksum byte accumulator: add al; movzx eax,al).
            if Self::is_same_register_low_zext(op, output) {
                let input = &op.inputs[0];
                let low_end = output.offset.saturating_add(u64::from(input.size));
                let out_end = output.offset.saturating_add(u64::from(output.size));
                // Upper bytes introduced by the zext are zero.
                let z_start = low_end.max(requested_start);
                let z_end = out_end.min(requested_end);
                if z_start < z_end {
                    zeroed_ranges.push((z_start, z_end));
                }
                // Transparent only when the zext input already covers the full
                // requested width (extension is strictly above what we read).
                let input_covers_request =
                    input.offset <= requested_start && low_end >= requested_end;
                if input_covers_request {
                    if let Some(partial_idx) = pending_partial_idx {
                        if let Some(expr) = self.try_finish_zero_extended_partial(
                            block,
                            site.block_idx,
                            partial_idx,
                            vn,
                            requested_start,
                            requested_end,
                            &zeroed_ranges,
                            visiting,
                        )? {
                            return Ok(Some(expr));
                        }
                    }
                    continue;
                }
                // Value-defining movzx into/within the requested range: stop.
                return Ok(None);
            }

            if output.offset == requested_start && output.size < vn.size {
                if let Some(expr) = self.try_finish_zero_extended_partial(
                    block,
                    site.block_idx,
                    idx,
                    vn,
                    requested_start,
                    requested_end,
                    &zeroed_ranges,
                    visiting,
                )? {
                    return Ok(Some(expr));
                }
                // Upper not covered yet — wait for an older clear (xor-before-setcc).
                if pending_partial_idx.is_none() {
                    pending_partial_idx = Some(idx);
                }
                continue;
            }

            // Other overlapping def: cannot compose through it.
            return Ok(None);
        }

        Ok(None)
    }

    /// The value a narrow register definition wrote, for a wider read that
    /// takes it as its low lane.
    ///
    /// A definition already materialized is read through its variable, which
    /// holds the value it wrote (unless its inputs are all constants, which
    /// rebuild identically anywhere). Rebuilding it from its inputs places them at
    /// the wide read, after the definition's own statement has run: for a
    /// read-modify-write such as `xor al,[p+2]` the rebuilt `al ^ m` reads the
    /// register it just replaced, so a following `xor eax,0x5a` applied the
    /// first xor twice.
    fn partial_definition_value(
        &mut self,
        output: &Varnode,
        op: &PcodeOp,
        block_idx: usize,
        op_idx: usize,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<PreHirExpr, MlilPreviewError> {
        // A definition fed by constants alone rebuilds to the same value
        // anywhere, so it stays inline rather than going through a variable.
        let position_independent = op.inputs.iter().all(|input| input.is_constant);
        if !position_independent
            && let Some(name) = self
                .materialized_vns
                .get(&MaterializedVarnodeKey::new(output, op))
                .cloned()
        {
            return Ok(PreHirExpr::Var(name));
        }
        self.lower_def_op_at(LoweringSite { block_idx, op_idx }, op, visiting)
    }

    fn try_finish_zero_extended_partial(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        block_idx: usize,
        partial_idx: usize,
        vn: &Varnode,
        requested_start: u64,
        requested_end: u64,
        zeroed_ranges: &[(u64, u64)],
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        let op = &block.ops[partial_idx];
        let Some(output) = op.output.as_ref() else {
            return Ok(None);
        };
        if output.offset != requested_start || output.size >= vn.size {
            return Ok(None);
        }
        let upper_start = requested_start.saturating_add(u64::from(output.size));
        if !Self::ranges_cover(upper_start, requested_end, zeroed_ranges) {
            return Ok(None);
        }
        let expr = self.partial_definition_value(output, op, block_idx, partial_idx, visiting)?;
        Ok(Some(PreHirExpr::Cast {
            ty: type_from_size(vn.size, false),
            expr: Box::new(expr),
        }))
    }

    /// Recover a wider read from a narrow register definition when the
    /// dependency cone proves that no consumer can observe the unknown upper
    /// bytes.
    ///
    /// A partial write such as `setcc r8b` must not be treated as a complete
    /// definition of `r8`: a later comparison or address calculation really
    /// can observe the stale upper bytes.  It is nevertheless sound to use
    /// the low lane when every same-block consumer is a low-lane-preserving
    /// operation and the value is ultimately observed through that lane.  The
    /// proof is deliberately bounded to the current block; a live-out use is
    /// rejected unless the existing reaching-use scan proves that no such use
    /// exists.
    pub(super) fn try_lower_observed_low_lane_partial_register(
        &mut self,
        vn: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        if vn.is_constant || !is_register_space_id(vn.space_id) || vn.size <= 1 {
            return Ok(None);
        }
        let Some(site) = self.current_lowering_site else {
            return Ok(None);
        };
        let block_idx = self.pcode_block_idx(site.block_idx);
        let Some(block) = self.pcode.blocks.get(block_idx) else {
            return Ok(None);
        };
        let scan_end = site.op_idx.min(block.ops.len());

        // Find the latest low-lane definition that can reach this wide read.
        // Any intervening overlapping definition invalidates the proof unless
        // it is itself the candidate we are trying to recover.
        let mut candidate = None;
        for idx in (0..scan_end).rev() {
            let Some(output) = block.ops[idx].output.as_ref() else {
                continue;
            };
            if output.is_constant
                || output.space_id != vn.space_id
                || !Self::varnode_ranges_overlap(output.offset, output.size, vn.offset, vn.size)
            {
                continue;
            }
            if output.offset == vn.offset && output.size < vn.size {
                candidate = Some((idx, output.clone()));
            }
            // An overlapping full-width or higher-lane write is the nearest
            // reaching definition, so the older partial write is not the
            // value read here.
            break;
        }
        let Some((candidate_idx, candidate)) = candidate else {
            return Ok(None);
        };
        if candidate.size == 0 {
            return Ok(None);
        }

        let mut active = HashSet::default();
        if !self.prove_low_lane_observation_paths(
            block_idx,
            candidate_idx,
            &candidate,
            candidate.size,
            &mut active,
        ) {
            return Ok(None);
        }

        let op = &block.ops[candidate_idx];
        let expr =
            self.partial_definition_value(&candidate, op, site.block_idx, candidate_idx, visiting)?;
        Ok(Some(PreHirExpr::Cast {
            ty: type_from_size(vn.size, false),
            expr: Box::new(expr),
        }))
    }

    fn prove_low_lane_observation_paths(
        &self,
        block_idx: usize,
        definition_idx: usize,
        value: &Varnode,
        known_size: u32,
        active: &mut HashSet<(usize, usize, VarnodeKey, u32)>,
    ) -> bool {
        if known_size == 0 {
            return false;
        }
        let state = (
            block_idx,
            definition_idx,
            VarnodeKey::from(value),
            known_size,
        );
        if !active.insert(state.clone()) {
            return false;
        }

        let result = self.pcode.blocks.get(block_idx).is_some_and(|block| {
            let key = &state.2;
            let mut valid = true;
            for (op_idx, op) in block.ops.iter().enumerate().skip(definition_idx + 1) {
                let input_idx = op
                    .inputs
                    .iter()
                    .position(|input| Self::varnode_matches_key(input, key));
                let output_overlaps = op
                    .output
                    .as_ref()
                    .is_some_and(|output| Self::varnode_matches_key(output, key));

                if let Some(input_idx) = input_idx {
                    let Some(use_kind) = Self::classify_low_lane_use(op, input_idx, known_size)
                    else {
                        let Some(output) = op.output.as_ref() else {
                            valid = false;
                            break;
                        };
                        let mut dead_active = HashSet::default();
                        if !Self::is_dead_propagating_opcode(op.opcode)
                            || !self.prove_value_is_dead(
                                block_idx,
                                op_idx,
                                output,
                                &mut dead_active,
                            )
                        {
                            valid = false;
                            break;
                        }
                        if output_overlaps {
                            break;
                        }
                        continue;
                    };
                    if let LowLaneUse::Transform {
                        value: next,
                        known_size: next_known_size,
                    } = use_kind
                    {
                        if !self.prove_low_lane_observation_paths(
                            block_idx,
                            op_idx,
                            next,
                            next_known_size,
                            active,
                        ) {
                            valid = false;
                            break;
                        }
                    }
                    // A register-space output overlapping the current
                    // state replaces it. The transformed output proof (if
                    // any) now covers all later observations.
                    if output_overlaps {
                        break;
                    }
                } else if output_overlaps {
                    // A write that does not read the tracked value kills
                    // this dependency path without observing it.
                    break;
                }
            }

            valid && !self.output_use_reaches_after_block_exit(block_idx, definition_idx, value)
        });
        active.remove(&state);
        result
    }

    /// Whether the operation at `op_idx` only computes a value that nothing
    /// reads, such as a flag of an `add` before it is set again.
    pub(in crate::midend::builder) fn op_only_computes_a_dead_value(
        &self,
        block_idx: usize,
        op_idx: usize,
    ) -> bool {
        let Some(op) = self
            .pcode
            .blocks
            .get(block_idx)
            .and_then(|block| block.ops.get(op_idx))
        else {
            return false;
        };
        Self::is_dead_propagating_opcode(op.opcode)
            && op.output.as_ref().is_some_and(|output| {
                self.prove_value_is_dead(block_idx, op_idx, output, &mut HashSet::default())
            })
    }

    fn prove_value_is_dead(
        &self,
        block_idx: usize,
        definition_idx: usize,
        value: &Varnode,
        active: &mut HashSet<(usize, usize, VarnodeKey)>,
    ) -> bool {
        let state = (block_idx, definition_idx, VarnodeKey::from(value));
        if !active.insert(state.clone()) {
            return false;
        }
        let result = self.pcode.blocks.get(block_idx).is_some_and(|block| {
            let key = &state.2;
            let mut valid = true;
            for (op_idx, op) in block.ops.iter().enumerate().skip(definition_idx + 1) {
                let input_matches = op
                    .inputs
                    .iter()
                    .any(|input| Self::varnode_matches_key(input, key));
                let output_overlaps = op
                    .output
                    .as_ref()
                    .is_some_and(|output| Self::varnode_matches_key(output, key));
                if input_matches {
                    let Some(output) = op.output.as_ref() else {
                        valid = false;
                        break;
                    };
                    if !Self::is_dead_propagating_opcode(op.opcode)
                        || !self.prove_value_is_dead(block_idx, op_idx, output, active)
                    {
                        valid = false;
                        break;
                    }
                    if output_overlaps {
                        break;
                    }
                } else if output_overlaps {
                    break;
                }
            }
            valid && !self.output_use_reaches_after_block_exit(block_idx, definition_idx, value)
        });
        active.remove(&state);
        result
    }

    fn is_dead_propagating_opcode(opcode: PcodeOpcode) -> bool {
        !matches!(
            opcode,
            PcodeOpcode::Store
                | PcodeOpcode::Branch
                | PcodeOpcode::CBranch
                | PcodeOpcode::BranchInd
                | PcodeOpcode::Call
                | PcodeOpcode::CallInd
                | PcodeOpcode::CallOther
                | PcodeOpcode::Return
                | PcodeOpcode::Unknown
        )
    }

    fn classify_low_lane_use(
        op: &PcodeOp,
        input_idx: usize,
        known_size: u32,
    ) -> Option<LowLaneUse<'_>> {
        let input = op.inputs.get(input_idx)?;
        let output = op.output.as_ref();
        match op.opcode {
            PcodeOpcode::Copy
            | PcodeOpcode::Cast
            | PcodeOpcode::IntZExt
            | PcodeOpcode::IntSExt
            | PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntXor
            | PcodeOpcode::IntLeft
            | PcodeOpcode::Int2Comp
            | PcodeOpcode::IntNegate => {
                output.map(|output| Self::low_lane_transform(op, input_idx, output, known_size))
            }
            PcodeOpcode::SubPiece
                if input_idx == 0
                    && op
                        .inputs
                        .get(1)
                        .and_then(const_offset)
                        .is_some_and(|offset| offset == 0) =>
            {
                output.map(|output| Self::low_lane_transform(op, input_idx, output, known_size))
            }
            PcodeOpcode::BoolNegate
            | PcodeOpcode::BoolXor
            | PcodeOpcode::BoolAnd
            | PcodeOpcode::BoolOr
            | PcodeOpcode::IntEqual
            | PcodeOpcode::IntNotEqual
            | PcodeOpcode::IntSLess
            | PcodeOpcode::IntSLessEqual
            | PcodeOpcode::IntLess
            | PcodeOpcode::IntLessEqual
                if input.size <= known_size =>
            {
                output.map(|output| Self::low_lane_transform(op, input_idx, output, known_size))
            }
            PcodeOpcode::Store if input_idx == 2 && input.size <= known_size => {
                Some(LowLaneUse::Terminal)
            }
            PcodeOpcode::CBranch
                if input_idx + 1 == op.inputs.len() && input.size <= known_size =>
            {
                Some(LowLaneUse::Terminal)
            }
            _ => None,
        }
    }

    fn known_low_lane_width(
        op: &PcodeOp,
        input_idx: usize,
        output: &Varnode,
        known_size: u32,
    ) -> u32 {
        let input = &op.inputs[input_idx];
        match op.opcode {
            PcodeOpcode::Copy | PcodeOpcode::Cast if input.size <= known_size => {
                known_size.min(output.size)
            }
            PcodeOpcode::IntZExt | PcodeOpcode::IntSExt if input.size <= known_size => output.size,
            PcodeOpcode::IntAnd
                if op.inputs.iter().enumerate().any(|(idx, candidate)| {
                    idx != input_idx
                        && candidate.is_constant
                        && Self::constant_has_no_bits_above(candidate, known_size)
                }) =>
            {
                output.size
            }
            _ => known_size.min(output.size),
        }
    }

    fn low_lane_transform<'value>(
        op: &PcodeOp,
        input_idx: usize,
        output: &'value Varnode,
        known_size: u32,
    ) -> LowLaneUse<'value> {
        LowLaneUse::Transform {
            value: output,
            known_size: Self::known_low_lane_width(op, input_idx, output, known_size),
        }
    }

    fn constant_has_no_bits_above(value: &Varnode, known_size: u32) -> bool {
        if !value.is_constant {
            return false;
        }
        let bits = known_size.saturating_mul(8);
        bits >= 64 || ((value.constant_val as u64) >> bits) == 0
    }

    fn is_zero_copy(op: &PcodeOp) -> bool {
        op.opcode == PcodeOpcode::Copy
            && op
                .inputs
                .first()
                .is_some_and(|input| input.is_constant && input.constant_val == 0)
    }

    /// True when `op` definitively clears `output`'s storage (upper-byte zeroing
    /// for partial-register composition).
    ///
    /// Covers:
    /// - `mov reg, 0`
    /// - `xor reg, reg` / `sub reg, reg` (x86 zeroing idioms used before setcc)
    /// - `and reg, 0`
    pub(in crate::midend::builder) fn is_register_clear_def(
        op: &PcodeOp,
        output: &Varnode,
    ) -> bool {
        if Self::is_zero_copy(op) {
            return true;
        }
        if !is_register_space_id(output.space_id) {
            return false;
        }
        match op.opcode {
            PcodeOpcode::IntXor | PcodeOpcode::IntSub if op.inputs.len() >= 2 => {
                let a = &op.inputs[0];
                let b = &op.inputs[1];
                !a.is_constant
                    && !b.is_constant
                    && a.space_id == output.space_id
                    && b.space_id == output.space_id
                    && a.offset == output.offset
                    && b.offset == output.offset
                    && a.size == output.size
                    && b.size == output.size
            }
            PcodeOpcode::IntAnd if op.inputs.len() >= 2 => op
                .inputs
                .iter()
                .any(|input| input.is_constant && input.constant_val == 0),
            _ => false,
        }
    }

    /// `IntZExt wide ← low` on the same register family (same space + offset,
    /// low.size < wide.size). Low lane is copied; upper bytes become zero.
    fn is_same_register_low_zext(op: &PcodeOp, output: &Varnode) -> bool {
        if op.opcode != PcodeOpcode::IntZExt || op.inputs.len() != 1 {
            return false;
        }
        if !is_register_space_id(output.space_id) {
            return false;
        }
        let input = &op.inputs[0];
        !input.is_constant
            && input.space_id == output.space_id
            && input.offset == output.offset
            && input.size < output.size
    }

    pub(in crate::midend::builder) fn varnode_ranges_overlap(
        lhs_offset: u64,
        lhs_size: u32,
        rhs_offset: u64,
        rhs_size: u32,
    ) -> bool {
        let Some(lhs_end) = lhs_offset.checked_add(u64::from(lhs_size)) else {
            return false;
        };
        let Some(rhs_end) = rhs_offset.checked_add(u64::from(rhs_size)) else {
            return false;
        };
        lhs_offset < rhs_end && rhs_offset < lhs_end
    }

    fn ranges_cover(start: u64, end: u64, ranges: &[(u64, u64)]) -> bool {
        if start >= end {
            return true;
        }
        let mut covered_until = start;
        let mut sorted = ranges.to_vec();
        sorted.sort_unstable();
        for (range_start, range_end) in sorted {
            if range_end <= covered_until {
                continue;
            }
            if range_start > covered_until {
                return false;
            }
            covered_until = range_end;
            if covered_until >= end {
                return true;
            }
        }
        false
    }

    pub(in crate::midend::builder) fn last_alias_def_in_block(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        term_idx: usize,
        vn: &Varnode,
    ) -> Option<usize> {
        block
            .ops
            .iter()
            .enumerate()
            .take(term_idx)
            .rev()
            .find_map(|(op_idx, op)| {
                op.output
                    .as_ref()
                    .is_some_and(|output| self.varnode_aliases_value(output, vn))
                    .then_some(op_idx)
            })
    }

    /// Compose a wider register read from same-block partial sub-register
    /// definitions while preserving untouched bytes from either an earlier
    /// covering write or the live/parameter entry register.
    pub(in crate::midend::builder) fn try_lower_spliced_partial_register(
        &mut self,
        vn: &Varnode,
        visiting: &mut HashSet<VarnodeKey>,
    ) -> Result<Option<PreHirExpr>, MlilPreviewError> {
        if vn.is_constant || !is_register_space_id(vn.space_id) || !matches!(vn.size, 2 | 4 | 8) {
            return Ok(None);
        }
        let Some(site) = self.current_lowering_site else {
            return Ok(None);
        };
        let block_idx = self.pcode_block_idx(site.block_idx);
        // `pcode` outlives the builder, so the block is borrowed past `&mut
        // self` instead of being copied (ops, inputs and all) per register read.
        let pcode = self.pcode;
        let Some(block) = pcode.blocks.get(block_idx) else {
            return Ok(None);
        };
        let scan_end = site.op_idx.min(block.ops.len());
        let vn_end = vn.offset.saturating_add(u64::from(vn.size));
        let vn_key = VarnodeKey::from(vn);
        let full_mask: u8 = ((1u16 << vn.size) - 1) as u8;
        let mut covered_bytes: u8 = 0;
        let mut partials: Vec<(usize, Varnode)> = Vec::new();
        let mut covering_base_idx: Option<usize> = None;

        for idx in (0..scan_end).rev() {
            let Some(output) = block.ops[idx].output.as_ref() else {
                continue;
            };
            if output.is_constant
                || output.space_id != vn.space_id
                || !Self::varnode_ranges_overlap(output.offset, output.size, vn.offset, vn.size)
            {
                continue;
            }
            let out_end = output.offset.saturating_add(u64::from(output.size));
            let zero_extends_to_vn =
                self.register_key_zero_extends(&VarnodeKey::from(output), &vn_key);
            if (output.offset <= vn.offset && out_end >= vn_end) || zero_extends_to_vn {
                if partials.is_empty() {
                    return Ok(None);
                }
                if (output.offset == vn.offset && output.size == vn.size) || zero_extends_to_vn {
                    covering_base_idx = Some(idx);
                    break;
                }
                return Ok(None);
            }
            if output.offset < vn.offset || out_end > vn_end {
                return Ok(None);
            }
            let rel = (output.offset - vn.offset) as u32;
            let slice_mask: u8 = (((1u16 << output.size) - 1) << rel) as u8;
            if (covered_bytes & slice_mask) == slice_mask {
                continue;
            }
            if (covered_bytes & slice_mask) != 0 {
                return Ok(None);
            }
            covered_bytes |= slice_mask;
            partials.push((idx, output.clone()));
            if covered_bytes == full_mask {
                break;
            }
        }

        if partials.is_empty() {
            return Ok(None);
        }
        let has_unknown_upper_bytes = covered_bytes != full_mask && covering_base_idx.is_none();
        if has_unknown_upper_bytes {
            let consumer_allows_unknown_upper_splice =
                block.ops.get(site.op_idx).is_some_and(|op| {
                    matches!(
                        op.opcode,
                        PcodeOpcode::Copy
                            | PcodeOpcode::Cast
                            | PcodeOpcode::SubPiece
                            | PcodeOpcode::IntZExt
                            | PcodeOpcode::IntSExt
                            | PcodeOpcode::IntAnd
                            | PcodeOpcode::IntOr
                            | PcodeOpcode::IntXor
                            | PcodeOpcode::IntLeft
                            | PcodeOpcode::IntRight
                            | PcodeOpcode::IntSRight
                            | PcodeOpcode::IntAdd
                            | PcodeOpcode::IntSub
                            | PcodeOpcode::IntMult
                    )
                });
            if !consumer_allows_unknown_upper_splice
                || self.register_alias_written_in_predecessors(site.block_idx, vn, true)
            {
                return Ok(None);
            }
        }

        let wide_ty = type_from_size(vn.size, false);
        let full_val_mask: u64 = if vn.size == 8 {
            u64::MAX
        } else {
            (1u64 << (vn.size * 8)) - 1
        };
        let keep_mask = partials.iter().fold(full_val_mask, |mask, (_, sub)| {
            let shift = self.ssa_piece_shift(vn.size, (sub.offset - vn.offset) as u32, sub.size);
            let sub_mask = (((1u128 << (sub.size * 8)) - 1) as u64) << shift;
            mask & !sub_mask
        });

        let mut base_var_name: Option<String> = None;
        let mut acc: Option<PreHirExpr> = if covered_bytes == full_mask {
            None
        } else {
            let raw_base = if let Some(base_idx) = covering_base_idx {
                let base_op = &block.ops[base_idx];
                let base_out = base_op.output.as_ref().expect("covering base has output");
                let expr = self.partial_definition_value(
                    base_out,
                    base_op,
                    site.block_idx,
                    base_idx,
                    visiting,
                )?;
                if base_out.size < vn.size {
                    PreHirExpr::Cast {
                        ty: wide_ty.clone(),
                        expr: Box::new(PreHirExpr::Cast {
                            ty: type_from_size(base_out.size, false),
                            expr: Box::new(expr),
                        }),
                    }
                } else {
                    expr
                }
            } else if let Some(param) = self.register_param(vn) {
                PreHirExpr::Var(param)
            } else {
                let raw_name = self
                    .sla_hw_name(vn.offset, vn.size)
                    .unwrap_or_else(|| "reg".to_string());
                let name = self.ensure_live_register_binding(&raw_name, vn.size);
                PreHirExpr::Var(name)
            };
            if let PreHirExpr::Var(name) = &raw_base {
                base_var_name = Some(name.clone());
            }
            Some(PreHirExpr::Binary {
                op: PreHirBinaryOp::And,
                lhs: Box::new(raw_base),
                rhs: Box::new(PreHirExpr::Const(keep_mask as i64, wide_ty.clone())),
                ty: wide_ty.clone(),
            })
        };

        for (idx, sub_out) in partials.into_iter().rev() {
            let op = &block.ops[idx];
            let sub_expr =
                self.partial_definition_value(&sub_out, op, site.block_idx, idx, visiting)?;
            // If a partial write reused the same variable as `raw_base`, that
            // variable no longer holds the untouched upper bits of the wider
            // register (`eax = ...; al = ...; return (uVar & ~0xff) | (u8)uVar`).
            if let Some(base_name) = base_var_name.as_deref()
                && matches!(strip_casts(&sub_expr), PreHirExpr::Var(name) if name == base_name)
            {
                return Ok(None);
            }
            let unsigned_sub = PreHirExpr::Cast {
                ty: type_from_size(sub_out.size, false),
                expr: Box::new(sub_expr),
            };
            let widened = PreHirExpr::Cast {
                ty: wide_ty.clone(),
                expr: Box::new(unsigned_sub),
            };
            let shift =
                self.ssa_piece_shift(vn.size, (sub_out.offset - vn.offset) as u32, sub_out.size);
            let positioned = if shift == 0 {
                widened
            } else {
                PreHirExpr::Binary {
                    op: PreHirBinaryOp::Shl,
                    lhs: Box::new(widened),
                    rhs: Box::new(PreHirExpr::Const(i64::from(shift), wide_ty.clone())),
                    ty: wide_ty.clone(),
                }
            };
            acc = Some(match acc {
                None => positioned,
                Some(lhs) => PreHirExpr::Binary {
                    op: PreHirBinaryOp::Or,
                    lhs: Box::new(lhs),
                    rhs: Box::new(positioned),
                    ty: wide_ty.clone(),
                },
            });
        }

        Ok(acc)
    }
}
