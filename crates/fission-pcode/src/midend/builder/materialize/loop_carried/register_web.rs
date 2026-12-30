use super::super::cover_diagnostics::{value_at_block_entry, whole_value_at_output};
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
    /// The sets the value the register has on entry reaches through a phi.
    /// That value is no member: unrelated uses of the register share it.
    entered: HashSet<u32>,
}

impl RegisterWebs {
    fn new(values: usize) -> Self {
        Self {
            set: (0..u32::try_from(values).unwrap_or(u32::MAX)).collect(),
            entered: HashSet::default(),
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

    fn settle(mut self, entered: Vec<SsaValueId>) -> Self {
        for value in 0..self.set.len() {
            // A root is never above its members, so one step reaches it.
            self.set[value] = self.set[self.set[value] as usize];
        }
        self.entered = entered.iter().filter_map(|value| self.of(*value)).collect();
        self
    }

    /// The set `value` is in, named by its smallest member.
    fn of(&self, value: SsaValueId) -> Option<u32> {
        self.set.get(value.0 as usize).copied()
    }

    pub(in crate::midend::builder) fn same_variable(&self, a: SsaValueId, b: SsaValueId) -> bool {
        self.of(a).is_some() && self.of(a) == self.of(b)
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
        let mut replaced_values = Vec::new();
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
                        replaced_values.push(replaced);
                    }
                }
            }
        }
        // Phi placement is not pruned by liveness: only a phi some operation
        // reads, directly or through others, merges values of one variable. The
        // path that skips a guarded write reads the value the write replaces.
        let read = Self::values_read_through_phis(ssa, replaced_values);
        let mut entered = Vec::new();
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
                if is_entry_value {
                    entered.push(phi.output);
                } else {
                    webs.join(phi.output, operand.value);
                }
            }
        }
        webs.settle(entered)
    }

    /// The register web of the value an operation defines, when that value is
    /// the whole of `output`.
    fn register_web_of_output(
        &self,
        block_idx: usize,
        op_idx: usize,
        output: &Varnode,
    ) -> Option<u32> {
        let site = LoweringSite { block_idx, op_idx };
        let value = whole_value_at_output(&self.scalar_ssa, site, &VarnodeKey::from(output))?;
        self.register_webs().of(value)
    }

    /// Whether the value defined at the site can take `name` although values
    /// of its own register web hold it and the cover calls them interfering.
    ///
    /// One storage holds one value at a time, so the values of a web never
    /// need two variables; the cover of a group of values, one interval a
    /// block, says otherwise only because it has no holes. That holds for the
    /// web as a whole. With some of its values in another variable, a read
    /// that values under both names reach sees only one of them. So every
    /// value of the web named so far must have this name, the value the
    /// register has on entry included, and the values named later are given it
    /// ([`Self::keep_register_web_in`]).
    pub(in crate::midend::builder) fn register_web_can_be_kept_in(
        &self,
        block_idx: usize,
        op_idx: usize,
        output: &Varnode,
        name: &str,
    ) -> bool {
        let Some(web) = self.register_web_of_output(block_idx, op_idx, output) else {
            return false;
        };
        !self.cover_proves_claim_outside_register_web_interferes(block_idx, op_idx, output, name)
            && !self.register_web_enters_in_another_variable(web, output, name)
            && !self.register_web_is_named_apart_from(web, name)
    }

    /// Whether the value `output` has on entry reaches the web and is a
    /// parameter named differently from `name`.
    fn register_web_enters_in_another_variable(
        &self,
        web: u32,
        output: &Varnode,
        name: &str,
    ) -> bool {
        self.register_webs().entered.contains(&web)
            && self
                .abi_state()
                .param_slot_for_varnode(output)
                .filter(|slot| *slot < self.named_entry_param_arity())
                .is_some_and(|slot| self.abi_state().param_name(slot) != name)
            && self
                .sla_hw_name(output.offset, output.size)
                .is_none_or(|register| register != name)
    }

    /// Whether a value of the web has a variable other than `name`: one it was
    /// written to, or one it was read from before its writes were lowered.
    fn register_web_is_named_apart_from(&self, web: u32, name: &str) -> bool {
        let of_web = |value: SsaValueId| self.register_webs().of(value) == Some(web);
        let sites = self.sites_by_address();
        let writes_web = |key: &MaterializedVarnodeKey| {
            sites
                .get(&(key.def_addr, key.def_seq))
                .and_then(|site| {
                    self.scalar_ssa.operation_outputs.get(&SsaOpSite {
                        block: site.block_idx as u32,
                        op: site.op_idx as u32,
                    })
                })
                .is_some_and(|pieces| pieces.iter().any(|piece| of_web(piece.value)))
        };
        self.materialized_vns
            .iter()
            .chain(&self.merged_read_name_claims)
            .any(|(key, taken)| taken != name && writes_web(key))
            || self.merged_read_is_named_apart_from(name, of_web)
            || self
                .explicit_merge_bindings
                .iter()
                .any(|((block, key), taken)| {
                    taken != name
                        && value_at_block_entry(&self.scalar_ssa, *block as u32, key)
                            .is_some_and(of_web)
                })
    }

    /// Keep the register web of the value defined at the site in `name`:
    /// [`Self::register_web_variable`] gives it to the values named later.
    pub(in crate::midend::builder) fn keep_register_web_in(
        &mut self,
        block_idx: usize,
        op_idx: usize,
        output: &Varnode,
        name: &str,
    ) {
        if let Some(web) = self.register_web_of_output(block_idx, op_idx, output) {
            self.register_web_variables
                .entry(web)
                .or_insert_with(|| name.to_string());
        }
    }

    /// The variable the register web of the value defined at the site is kept
    /// in ([`Self::keep_register_web_in`]), if it is as wide as the value.
    pub(in crate::midend::builder) fn register_web_variable(
        &self,
        block_idx: usize,
        op_idx: usize,
        output: &Varnode,
    ) -> Option<String> {
        if self.register_web_variables.is_empty() {
            return None;
        }
        let web = self.register_web_of_output(block_idx, op_idx, output)?;
        let name = self.register_web_variables.get(&web)?;
        let bits_written = output.size.saturating_mul(8);
        let as_wide = self.temps.get(name).is_none_or(
            |binding| matches!(&binding.ty, NirType::Int { bits, .. } if *bits == bits_written),
        );
        let interferes = self
            .cover_proves_claim_outside_register_web_interferes(block_idx, op_idx, output, name);
        (as_wide && !interferes).then(|| name.clone())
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
