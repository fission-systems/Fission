use crate::midend::builder::state::StackFrameBacking;
use crate::midend::builder::*;
use crate::midend::ir::*;
use crate::midend::support::*;
use crate::pcode::*;

impl<'a> PreviewBuilder<'a> {
    /// Recover the frame's stack slots. The scalar SSA is checked first, and
    /// the evidence of that check is what a successful run hands back.
    pub(in crate::midend::builder) fn run_incremental_heritage(
        &mut self,
    ) -> Result<super::super::ssa_checked::ScalarSsaChecked, MlilPreviewError> {
        let checked = self
            .checked_scalar_ssa()
            .map_err(|_| MlilPreviewError::UnsupportedPattern("invalid scalar ssa"))?;

        if !self.locals.is_empty() {
            return Ok(checked);
        }

        let mut rsp_accesses = Vec::new();
        let mut rbp_accesses = Vec::new();
        let mut has_unresolved_fixed_frame_memory_access = false;
        let escaped_fixed_frame_addresses = self.escaped_fixed_frame_address_origins();
        let mut fixed_frame_access_ranges = Vec::new();
        let pcode = self.pcode;

        for block_idx in 0..self.pcode.blocks.len() {
            for op_idx in 0..self.pcode.blocks[block_idx].ops.len() {
                let op = self.pcode.blocks[block_idx].ops[op_idx].clone();
                let site = LoweringSite { block_idx, op_idx };
                if matches!(op.opcode, PcodeOpcode::Load | PcodeOpcode::Store)
                    && self.with_lowering_site(site, |this| {
                        this.unresolved_fixed_frame_memory_base(&op).is_some()
                    })
                {
                    has_unresolved_fixed_frame_memory_access = true;
                }
                match op.opcode {
                    PcodeOpcode::Load => {
                        if op.inputs.len() < 2 {
                            continue;
                        }
                        let size = op.output.as_ref().map(|out| out.size).unwrap_or(0);
                        if size > 0
                            && let Some(range) = self.with_lowering_site(site, |this| {
                                this.fixed_frame_memory_access_range(&op, size)
                            })
                        {
                            fixed_frame_access_ranges.push(range);
                        }
                        let ptr = &op.inputs[1];
                        let resolved = self.with_lowering_site(site, |this| {
                            this.resolve_stack_address_from_memory_op(&op)
                                .or_else(|| this.resolve_stack_address(ptr))
                        });
                        if let Some((base, offset)) = resolved {
                            if size > 0 {
                                match base {
                                    StackBase::Rsp => rsp_accesses.push((offset, size)),
                                    StackBase::Rbp => rbp_accesses.push((offset, size)),
                                }
                            }
                        }
                    }
                    PcodeOpcode::Store => {
                        if op.inputs.len() < 3 {
                            continue;
                        }
                        let is_callee_saved_push = self
                            .with_lowering_site(site, |this| this.is_callee_saved_push_store(&op));
                        if is_callee_saved_push
                            || self.is_call_return_scaffold_store(
                                &self.pcode.blocks[block_idx],
                                op_idx,
                                &op,
                            )
                            || self.store_is_recovered_call_arg(&pcode.blocks[block_idx], op_idx)
                        {
                            continue;
                        }
                        let size = op.inputs.get(2).map(|value| value.size).unwrap_or(0);
                        if size > 0
                            && let Some(range) = self.with_lowering_site(site, |this| {
                                this.fixed_frame_memory_access_range(&op, size)
                            })
                        {
                            fixed_frame_access_ranges.push(range);
                        }
                        let ptr = &op.inputs[1];
                        let resolved = self.with_lowering_site(site, |this| {
                            this.resolve_stack_address_from_memory_op(&op)
                                .or_else(|| this.resolve_stack_address(ptr))
                        });
                        if let Some((base, offset)) = resolved {
                            if let Some(val) = op.inputs.get(2) {
                                let size = val.size;
                                if size > 0 {
                                    match base {
                                        StackBase::Rsp => rsp_accesses.push((offset, size)),
                                        StackBase::Rbp => rbp_accesses.push((offset, size)),
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }

        let refined_rsp = refine_partitions(&rsp_accesses);
        let refined_rbp = refine_partitions(&rbp_accesses);
        let has_uncovered_escaped_frame_address =
            escaped_fixed_frame_addresses.iter().any(|coordinate| {
                !fixed_frame_access_ranges
                    .iter()
                    .any(|(start, end)| start <= coordinate && coordinate < end)
            });
        // A wide store at offset A followed by a load/store at a different
        // overlapping offset B (e.g. `vmovups [rsp], ymm1; cmp [rsp+8], 5`)
        // cannot be split into independent scalar locals without dropping the
        // bytes written to B; back the frame with byte-addressable storage.
        let has_overlapping_partial_frame_access = fixed_frame_access_ranges
            .iter()
            .enumerate()
            .any(|(i, &(a_start, a_end))| {
                fixed_frame_access_ranges[i + 1..]
                    .iter()
                    .any(|&(b_start, b_end)| {
                        a_start != b_start && a_start < b_end && b_start < a_end
                    })
            });

        self.back_frame_accesses(
            has_unresolved_fixed_frame_memory_access
                || has_uncovered_escaped_frame_address
                || has_overlapping_partial_frame_access,
            &rsp_accesses,
        );

        for (offset, size) in refined_rsp {
            self.register_refined_slot(StackBase::Rsp, offset, size);
        }

        for (offset, size) in refined_rbp {
            self.register_refined_slot(StackBase::Rbp, offset, size);
        }

        self.invalidate_materialization_dependent_caches();
        Ok(checked)
    }

    fn back_frame_accesses(&mut self, needs_backing: bool, accesses: &[(i64, u32)]) {
        let (has_loop_pointer, min_pointer) = self.find_loop_stack_buffer_pointers();
        if !needs_backing && !has_loop_pointer {
            return;
        }
        if let Ok(size) = u32::try_from(self.stack_frame_size)
            && size > 0
        {
            self.register_stack_frame_backing(0, size);
        } else if has_loop_pointer && self.stack_frame_size == 0 {
            let start = accesses
                .iter()
                .fold(min_pointer, |min, &(offset, _)| min.min(offset));
            if (-256..0).contains(&start) {
                self.register_stack_frame_backing(start, (-start) as u32);
            }
        }
    }

    fn register_refined_slot(&mut self, base: StackBase, offset: i64, size: u32) {
        if self.fixed_frame_access_offset(base, offset, size).is_some()
            && self.stack_frame_backing.is_some()
        {
            return;
        }
        let ty = type_from_size(size, false);
        let origin = self.classify_stack_slot_origin(base, offset);
        if let NirBindingOrigin::ParamIndex(index) = origin {
            self.ensure_incoming_stack_param_binding(index, ty);
            return;
        }
        let kind_name = match origin {
            NirBindingOrigin::HomeSlot(home_offset) => format!("home_{home_offset:x}"),
            NirBindingOrigin::OutgoingArgSlot(arg_offset) => format!("arg_out_{arg_offset:x}"),
            NirBindingOrigin::ReturnScaffold => format!("ret_scaffold_{:x}", offset.unsigned_abs()),
            _ => match base {
                StackBase::Rbp if offset > 0 => format!("param_{:x}", offset),
                StackBase::Rbp => format!("local_{:x}", offset.unsigned_abs()),
                StackBase::Rsp => format!("local_{:x}", self.rsp_local_display_offset(offset)),
            },
        };

        if self.locals.contains_key(&offset) {
            return;
        }

        let id = self.locals_next_id;
        self.locals_next_id += 1;
        let name = self.unique_stack_slot_binding_name(&kind_name, id);
        self.used_param_local_names.insert(name.clone());
        self.locals.insert(
            offset,
            StackSlot {
                id,
                name,
                ty,
                origin,
                base,
            },
        );
    }

    /// Detect loops (such as `rep stos`/`rep movs` or pointer-walking loops)
    /// that advance a register initialized to a stack-frame address and use it
    /// to load or store memory. Splitting such a frame into independent scalar
    /// locals loses writes to adjacent slots (dead-store elimination) and
    /// breaks pointer provenance, so the whole frame needs a backing object.
    ///
    /// Returns `(found, min_negative_rsp_offset)`.
    fn find_loop_stack_buffer_pointers(&mut self) -> (bool, i64) {
        let mut found = false;
        let mut min_neg_rsp = 0i64;
        for loop_idx in 0..self.loop_bodies.len() {
            let loop_body_blocks = self.loop_bodies[loop_idx].body.clone();
            let mut deref_regs: HashSet<u64> = HashSet::default();
            let mut updated_regs: HashSet<u64> = HashSet::default();
            for &block_idx in &loop_body_blocks {
                let Some(block) = self.pcode.blocks.get(block_idx) else {
                    continue;
                };
                let mut local_copy_src: HashMap<VarnodeKey, u64> = HashMap::default();
                for op in &block.ops {
                    if op.opcode == PcodeOpcode::Copy
                        && let Some(out) = op.output.as_ref()
                        && let Some(src) = op.inputs.first()
                    {
                        if is_register_space_id(src.space_id) {
                            local_copy_src.insert(VarnodeKey::from(out), src.offset);
                        } else if let Some(&reg_off) = local_copy_src.get(&VarnodeKey::from(src)) {
                            local_copy_src.insert(VarnodeKey::from(out), reg_off);
                        }
                    }
                    if matches!(op.opcode, PcodeOpcode::Load | PcodeOpcode::Store)
                        && let Some(ptr) = op.inputs.get(1)
                    {
                        if is_register_space_id(ptr.space_id) {
                            deref_regs.insert(ptr.offset);
                        } else if let Some(&reg_off) = local_copy_src.get(&VarnodeKey::from(ptr)) {
                            deref_regs.insert(reg_off);
                        }
                    }
                    if matches!(
                        op.opcode,
                        PcodeOpcode::IntAdd
                            | PcodeOpcode::IntSub
                            | PcodeOpcode::PtrAdd
                            | PcodeOpcode::PtrSub
                    ) && let Some(out) = op.output.as_ref()
                        && is_register_space_id(out.space_id)
                        && out.size == self.options.pointer_size
                        && !self.output_is_stack_pointer_register(out)
                    {
                        updated_regs.insert(out.offset);
                    }
                }
            }
            let cursor_regs: Vec<u64> = deref_regs.intersection(&updated_regs).copied().collect();
            if cursor_regs.is_empty() {
                continue;
            }
            // Check pre-loop blocks for writes initializing any cursor register
            // to a stack-frame address.
            for (block_idx, block) in self.pcode.blocks.iter().enumerate() {
                if loop_body_blocks.contains(&block_idx) {
                    continue;
                }
                for (op_idx, op) in block.ops.iter().enumerate().rev() {
                    let Some(out) = op.output.as_ref() else {
                        continue;
                    };
                    if !is_register_space_id(out.space_id)
                        || out.size != self.options.pointer_size
                        || self.output_is_stack_pointer_register(out)
                        || !cursor_regs.contains(&out.offset)
                    {
                        continue;
                    }
                    let site = LoweringSite { block_idx, op_idx };
                    let resolved = self.with_lowering_site(site, |this| {
                        this.resolve_stack_address_of_operation(op).or_else(|| {
                            op.inputs.first().and_then(|src| {
                                matches!(op.opcode, PcodeOpcode::Copy)
                                    .then(|| this.resolve_stack_address(src))
                                    .flatten()
                            })
                        })
                    });
                    if let Some((base, offset)) = resolved {
                        found = true;
                        if base == StackBase::Rsp && offset < 0 {
                            min_neg_rsp = min_neg_rsp.min(offset);
                        }
                    }
                }
            }
        }
        (found, min_neg_rsp)
    }

    fn register_stack_frame_backing(&mut self, base_offset: i64, size: u32) {
        if self.locals.contains_key(&base_offset) {
            return;
        }
        let id = self.locals_next_id;
        self.locals_next_id += 1;
        let name = self.unique_stack_slot_binding_name("stack_frame", id);
        self.used_param_local_names.insert(name.clone());
        self.locals.insert(
            base_offset,
            StackSlot {
                id,
                name: name.clone(),
                ty: NirType::Aggregate {
                    size,
                    fields: Vec::new(),
                },
                origin: NirBindingOrigin::StackOffset(base_offset),
                // The whole frame, from `base_offset` up (`0` for `sub rsp, N`,
                // negative for red-zone buffers).
                base: StackBase::Rsp,
            },
        );
        self.stack_frame_backing = Some(StackFrameBacking {
            name,
            size,
            base_offset,
        });
    }
}

pub(super) fn refine_partitions(accesses: &[(i64, u32)]) -> Vec<(i64, u32)> {
    if accesses.is_empty() {
        return Vec::new();
    }

    let mut boundaries = HashSet::default();
    for &(offset, size) in accesses {
        boundaries.insert(offset);
        boundaries.insert(offset + size as i64);
    }
    let mut sorted_boundaries: Vec<i64> = boundaries.into_iter().collect();
    sorted_boundaries.sort_unstable();

    let mut valid_boundaries = Vec::new();
    if let Some(&first) = sorted_boundaries.first() {
        valid_boundaries.push(first);
    }
    for &b in &sorted_boundaries[1..sorted_boundaries.len().saturating_sub(1)] {
        let mut spanned = false;
        for &(offset, size) in accesses {
            let access_start = offset;
            let access_end = offset + size as i64;
            if access_start < b && b < access_end {
                spanned = true;
                break;
            }
        }
        if !spanned {
            valid_boundaries.push(b);
        }
    }
    if sorted_boundaries.len() > 1 {
        if let Some(&last) = sorted_boundaries.last() {
            valid_boundaries.push(last);
        }
    }

    let mut intervals = Vec::new();
    for i in 0..valid_boundaries.len() - 1 {
        let start = valid_boundaries[i];
        let end = valid_boundaries[i + 1];
        let mut covered = false;
        for &(offset, size) in accesses {
            let access_start = offset;
            let access_end = offset + size as i64;
            if access_start <= start && end <= access_end {
                covered = true;
                break;
            }
        }
        if covered {
            intervals.push((start, end));
        }
    }

    let mut merged_intervals = Vec::new();
    let mut i = 0;
    while i < intervals.len() {
        if i + 1 < intervals.len() {
            let (start_a, end_a) = intervals[i];
            let (start_b, end_b) = intervals[i + 1];
            let size_a = end_a - start_a;
            let size_b = end_b - start_b;
            if ((size_a == 1 && size_b == 3) || (size_a == 3 && size_b == 1))
                && start_a.rem_euclid(4) == 0
            {
                merged_intervals.push((start_a, end_b));
                i += 2;
                continue;
            }
        }
        merged_intervals.push(intervals[i]);
        i += 1;
    }

    merged_intervals
        .into_iter()
        .map(|(start, end)| (start, (end - start) as u32))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_op(
        seq_num: u32,
        opcode: PcodeOpcode,
        output: Option<Varnode>,
        inputs: Vec<Varnode>,
    ) -> PcodeOp {
        PcodeOp {
            seq_num,
            opcode,
            address: 0x1000 + u64::from(seq_num),
            output,
            inputs,
            asm_mnemonic: Some(format!("{opcode:?}").to_ascii_uppercase()),
        }
    }

    fn test_unique(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: UNIQUE_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn test_rbp() -> Varnode {
        Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: 40,
            size: 8,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn test_rsp() -> Varnode {
        Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset: 32,
            size: 8,
            is_constant: false,
            constant_val: 0,
        }
    }

    #[test]
    fn test_disjoint_partitions() {
        let accesses = vec![(0, 2), (2, 2)];
        let res = refine_partitions(&accesses);
        assert_eq!(res, vec![(0, 2), (2, 2)]);
    }

    #[test]
    fn test_spanned_partitions() {
        let accesses = vec![(0, 4), (0, 2), (2, 2)];
        let res = refine_partitions(&accesses);
        assert_eq!(res, vec![(0, 4)]);
    }

    #[test]
    fn test_1_3_merge_aligned() {
        let accesses = vec![(0, 1), (1, 3)];
        let res = refine_partitions(&accesses);
        assert_eq!(res, vec![(0, 4)]);

        let accesses2 = vec![(0, 3), (3, 1)];
        let res2 = refine_partitions(&accesses2);
        assert_eq!(res2, vec![(0, 4)]);
    }

    #[test]
    fn test_1_3_merge_unaligned() {
        let accesses = vec![(2, 1), (3, 3)];
        let res = refine_partitions(&accesses);
        assert_eq!(res, vec![(2, 1), (3, 3)]);
    }

    #[test]
    fn heritage_resolves_reused_address_temp_at_each_operation_site() {
        // SLEIGH unique-space storage is reused after a value dies.  These two
        // address expressions deliberately share one VarnodeKey, just as the
        // real x64 lift does, but refer to distinct stack slots and widths.
        // A site-free def lookup sees only the later `rbp - 16` definition and
        // falsely records both accesses there, widening away the real 4-byte
        // slot at `rbp - 4` before ordinary lowering starts.
        let address = test_unique(0x8f00, 8);
        let pcode = PcodeFunction {
            blocks: vec![crate::pcode::PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: Vec::new(),
                ops: vec![
                    test_op(
                        0,
                        PcodeOpcode::IntAdd,
                        Some(address.clone()),
                        vec![test_rbp(), Varnode::constant(-4, 8)],
                    ),
                    test_op(
                        1,
                        PcodeOpcode::Store,
                        None,
                        vec![
                            Varnode::constant(3, 8),
                            address.clone(),
                            Varnode::constant(0, 4),
                        ],
                    ),
                    test_op(
                        2,
                        PcodeOpcode::IntAdd,
                        Some(address.clone()),
                        vec![test_rbp(), Varnode::constant(-16, 8)],
                    ),
                    test_op(
                        3,
                        PcodeOpcode::Store,
                        None,
                        vec![Varnode::constant(3, 8), address, Varnode::constant(0, 8)],
                    ),
                ],
            }],
        };
        let mut options = MlilPreviewOptions {
            pe_x64_only: true,
            is_64bit: true,
            pointer_size: 8,
            format: "PE".to_owned(),
            calling_convention: CallingConvention::WindowsX64,
            ..Default::default()
        };
        crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
        let mut builder = PreviewBuilder::new(&pcode, &options, None);

        builder.run_incremental_heritage().unwrap();

        assert_eq!(
            builder.locals.get(&-4).map(|slot| &slot.ty),
            Some(&type_from_size(4, false))
        );
        assert_eq!(
            builder.locals.get(&-16).map(|slot| &slot.ty),
            Some(&type_from_size(8, false))
        );
    }

    #[test]
    fn heritage_ignores_cspec_preserved_register_push_scaffold() {
        let rsp = test_rsp();
        let rbp = test_rbp();
        let saved_temp = test_unique(0x8e00, 8);
        let mut push_store = test_op(
            2,
            PcodeOpcode::Store,
            None,
            vec![Varnode::constant(3, 8), rsp.clone(), saved_temp.clone()],
        );
        push_store.address = 0x1000;
        let pcode = PcodeFunction {
            blocks: vec![crate::pcode::PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: Vec::new(),
                ops: vec![
                    test_op(
                        0,
                        PcodeOpcode::IntSub,
                        Some(rsp.clone()),
                        vec![rsp, Varnode::constant(8, 8)],
                    ),
                    {
                        let mut copy = test_op(1, PcodeOpcode::Copy, Some(saved_temp), vec![rbp]);
                        copy.address = 0x1000;
                        copy
                    },
                    push_store,
                ],
            }],
        };
        let mut options = MlilPreviewOptions {
            pe_x64_only: true,
            is_64bit: true,
            pointer_size: 8,
            format: "PE".to_owned(),
            calling_convention: CallingConvention::WindowsX64,
            ..Default::default()
        };
        crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
        assert!(options.cspec_unaffected_offsets.contains(&40));
        let mut builder = PreviewBuilder::new(&pcode, &options, None);

        builder.run_incremental_heritage().unwrap();

        assert!(builder.locals.is_empty());
    }
}
