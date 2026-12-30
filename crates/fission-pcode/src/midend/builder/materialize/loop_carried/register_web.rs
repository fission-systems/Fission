use super::*;
use fission_midend_core::ir::{
    SsaAccessPiece, SsaOpSite, SsaStorageKey, SsaUseSite, SsaValueDefinition, SsaValueId,
};

/// The values of each register one variable passes through, as sets of scalar
/// SSA values.
///
/// Scalar SSA gives every write of a register its own value and joins them only
/// at the phis. Three more relations keep a value in the variable it was in:
///
/// * a write a branch of its own instruction can skip leaves the value it
///   replaces on the other path (scalar SSA reads that branch as straight-line
///   code);
/// * a widening of the register's own lower lane (`rax = zext(eax)`) changes no
///   byte of the lane;
/// * an update computes from the register it writes (`r0 = r0 + r1`); a load
///   through it (`r0 = *r0`) does not.
///
/// A register that is loaded with something unrelated in between
/// (`lea eax, [rdx + rcx]` inside a loop whose variable is also in `eax`)
/// starts another set, which is what tells the two apart.
#[derive(Debug)]
pub(in crate::midend::builder) struct RegisterWebs {
    /// The smallest value of the set each value is in.
    set: Vec<u32>,
}

impl RegisterWebs {
    fn new(values: usize) -> Self {
        Self {
            set: (0..u32::try_from(values).unwrap_or(u32::MAX)).collect(),
        }
    }

    fn root(&mut self, value: SsaValueId) -> Option<u32> {
        let mut root = *self.set.get(value.0 as usize)?;
        while self.set[root as usize] != root {
            root = self.set[root as usize];
        }
        self.set[value.0 as usize] = root;
        Some(root)
    }

    fn join(&mut self, a: SsaValueId, b: SsaValueId) {
        if let (Some(a), Some(b)) = (self.root(a), self.root(b)) {
            let (low, high) = (a.min(b), a.max(b));
            self.set[high as usize] = low;
        }
    }

    fn settle(mut self) -> Self {
        for value in 0..self.set.len() {
            // A root is never above its members, so one step reaches it.
            self.set[value] = self.set[self.set[value] as usize];
        }
        self
    }

    pub(in crate::midend::builder) fn same_variable(&self, a: SsaValueId, b: SsaValueId) -> bool {
        let set = |value: SsaValueId| self.set.get(value.0 as usize);
        set(a).is_some() && set(a) == set(b)
    }
}

impl<'a> PreviewBuilder<'a> {
    pub(in crate::midend::builder) fn register_webs(&self) -> &RegisterWebs {
        self.ssa_emission
            .register_webs
            .get_or_init(|| self.build_register_webs())
    }

    fn build_register_webs(&self) -> RegisterWebs {
        let ssa = &self.scalar_ssa;
        let mut webs = RegisterWebs::new(ssa.values.len());
        // Phi placement is not pruned by liveness: only a phi some operation
        // reads, directly or through others, merges values of one variable.
        let mut read: rustc_hash::FxHashSet<SsaValueId> = ssa
            .operation_inputs
            .values()
            .flatten()
            .map(|piece| piece.value)
            .collect();
        read.extend(
            self.phi_operand_values
                .get_or_init(|| Self::operands_of_needed_phis(ssa))
                .iter()
                .copied(),
        );
        for phi in ssa.phis.values().flatten() {
            if !is_register_space_id(phi.storage.space_id) || !read.contains(&phi.output) {
                continue;
            }
            for operand in &phi.operands {
                // The value on entry belongs to the caller, and unrelated
                // merges of the register share it.
                let is_entry_value = ssa
                    .value(operand.value)
                    .is_none_or(|value| matches!(value.definition, SsaValueDefinition::Input));
                if !is_entry_value {
                    webs.join(phi.output, operand.value);
                }
            }
        }
        for (block_idx, block) in self.pcode.blocks.iter().enumerate() {
            let skipped = self.same_block_forward_cmov_spans(block);
            for (op_idx, op) in block.ops.iter().enumerate() {
                let Some(output) = op.output.as_ref() else {
                    continue;
                };
                if !is_register_space_id(output.space_id) {
                    continue;
                }
                let guarded = skipped
                    .iter()
                    .any(|&(branch, target)| branch < op_idx && op_idx < target);
                for (storage, value) in self.values_written_at(block_idx, op_idx) {
                    if op.opcode != PcodeOpcode::Load {
                        for kept in self.values_read_at(block_idx, op_idx, storage) {
                            webs.join(value, kept);
                        }
                    }
                    if guarded
                        && let Some(replaced) =
                            self.register_value_before(block_idx, op_idx, output, storage)
                    {
                        webs.join(value, replaced);
                    }
                }
            }
        }
        webs.settle()
    }

    fn values_written_at(
        &self,
        block_idx: usize,
        op_idx: usize,
    ) -> impl Iterator<Item = (SsaStorageKey, SsaValueId)> + '_ {
        let site = SsaOpSite {
            block: block_idx as u32,
            op: op_idx as u32,
        };
        self.stored_pieces(self.scalar_ssa.operation_outputs.get(&site))
    }

    /// The values of `storage` the operation reads as the whole of an input or
    /// as part of a wider one.
    fn values_read_at(
        &self,
        block_idx: usize,
        op_idx: usize,
        storage: SsaStorageKey,
    ) -> Vec<SsaValueId> {
        let inputs = self.pcode.blocks[block_idx].ops[op_idx].inputs.len();
        (0..inputs as u32)
            .flat_map(|input| {
                let site = SsaUseSite {
                    block: block_idx as u32,
                    op: op_idx as u32,
                    input,
                };
                self.stored_pieces(self.scalar_ssa.operation_inputs.get(&site))
            })
            .filter(|(read, _)| *read == storage)
            .map(|(_, value)| value)
            .collect()
    }

    fn stored_pieces<'s>(
        &'s self,
        pieces: Option<&'s Vec<SsaAccessPiece>>,
    ) -> impl Iterator<Item = (SsaStorageKey, SsaValueId)> + 's {
        pieces.into_iter().flatten().filter_map(|piece| {
            let value = self.scalar_ssa.value(piece.value)?;
            Some((value.storage, piece.value))
        })
    }

    /// The value of `storage`, a part of `register`, just before an operation.
    /// `None` when it is the value on entry or a call's result.
    fn register_value_before(
        &self,
        block_idx: usize,
        op_idx: usize,
        register: &Varnode,
        storage: SsaStorageKey,
    ) -> Option<SsaValueId> {
        let (mut block_idx, mut end) = (block_idx, op_idx);
        loop {
            let block = self.pcode.blocks.get(block_idx)?;
            for (idx, op) in block.ops.iter().enumerate().take(end).rev() {
                // Scalar SSA gives a call no output.
                if op.output.is_none() && self.call_clobbers_register_varnode(register, op) {
                    return None;
                }
                if let Some((_, value)) = self
                    .values_written_at(block_idx, idx)
                    .find(|(written, _)| *written == storage)
                {
                    return Some(value);
                }
            }
            if let Some(phi) = self
                .scalar_ssa
                .phis
                .get(&(block_idx as u32))
                .into_iter()
                .flatten()
                .find(|phi| phi.storage == storage)
            {
                return Some(phi.output);
            }
            block_idx = self.heritage_idom.get(block_idx).copied().flatten()?;
            end = usize::MAX;
        }
    }
}
