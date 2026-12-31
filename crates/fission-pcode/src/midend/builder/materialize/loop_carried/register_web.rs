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

/// What a register holds just before an operation.
enum ReplacedValue {
    /// A value scalar SSA has a definition of, a phi included.
    Written(SsaValueId),
    OnEntry,
    /// Scalar SSA has no value for what a call leaves in a register.
    CallResult,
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
        let mut entered = Vec::new();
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
                    if !guarded {
                        continue;
                    }
                    match self.register_value_before(block_idx, op_idx, output, storage) {
                        ReplacedValue::Written(replaced) => {
                            webs.join(value, replaced);
                            replaced_values.push(replaced);
                        }
                        // The path that skips the write keeps the value on
                        // entry, as a phi of the two would.
                        ReplacedValue::OnEntry => entered.push(value),
                        ReplacedValue::CallResult => {}
                    }
                }
            }
        }
        // Phi placement is not pruned by liveness: only a phi some operation
        // reads, directly or through others, merges values of one variable. The
        // path that skips a guarded write reads the value the write replaces.
        let read = Self::values_read_through_phis(ssa, replaced_values);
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
    /// value of the web written or read so far must have this name, the value
    /// the register has on entry included, and the writes, merges and reads
    /// lowered later are given it ([`Self::keep_register_web_in`]).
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
            && !self.register_web_is_named_apart_from(web, output, name)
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
                .parameter_of_register(output)
                .is_some_and(|parameter| parameter != name)
            && !self.is_register_name(output, name)
    }

    fn parameter_of_register(&self, register: &Varnode) -> Option<String> {
        self.abi_state()
            .param_slot_for_varnode(register)
            .filter(|slot| *slot < self.named_entry_param_arity())
            .map(|slot| self.abi_state().param_name(slot))
    }

    fn is_register_name(&self, register: &Varnode, name: &str) -> bool {
        self.sla_hw_name(register.offset, register.size)
            .is_some_and(|own| own == name)
    }

    /// Whether a value of the web has a variable other than `name`: one it was
    /// written to, or one it was read from before its writes were lowered.
    fn register_web_is_named_apart_from(&self, web: u32, register: &Varnode, name: &str) -> bool {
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
        // A read under the register's own name is of the parameter it holds.
        let is_parameter = self.parameter_of_register(register).as_deref() == Some(name);
        let reads_apart = |read: &String| {
            read != name && !(is_parameter && self.is_register_name(register, read))
        };
        self.materialized_vns
            .iter()
            .chain(&self.merged_read_name_claims)
            .any(|(key, taken)| taken != name && writes_web(key))
            || self
                .merged_register_reads
                .iter()
                .any(|(value, reads)| reads.iter().any(reads_apart) && of_web(*value))
            || self
                .explicit_merge_bindings
                .iter()
                .any(|((block, key), taken)| {
                    taken != name
                        && value_at_block_entry(&self.scalar_ssa, *block as u32, key)
                            .is_some_and(of_web)
                })
    }

    /// Record the name a read of a merged value of `register` came out as.
    pub(in crate::midend::builder) fn note_merged_register_read(
        &mut self,
        register: &Varnode,
        read: &PreHirExpr,
    ) {
        let Some(name) = crate::midend::builder::stale_reads::name_read(read) else {
            return;
        };
        let Some(value) = self.merged_value_read(register) else {
            return;
        };
        let names = self.merged_register_reads.entry(value).or_default();
        if !names.contains(name) {
            names.push(name.clone());
        }
    }

    /// The name every read so far of the value `register` has at the head of a
    /// block came out as.
    ///
    /// A loop can be lowered before the block ahead of it. The reads of the
    /// loop variable then have a name while no write of it does, and a write
    /// under any other name never reaches them.
    ///
    /// `None` where the name would hold only some of the values the reads
    /// take: the value on entry reaches the block too and the name is not the
    /// parameter it is in, or a write of the web already has another variable
    /// (a block after the loop read it first).
    pub(in crate::midend::builder) fn merged_register_read_name(
        &self,
        block_idx: usize,
        register: &Varnode,
    ) -> Option<String> {
        let key = VarnodeKey::from(register);
        let value = value_at_block_entry(&self.scalar_ssa, block_idx as u32, &key)?;
        let web = self.register_webs().of(value)?;
        let [name] = self.merged_register_reads.get(&value)?.as_slice() else {
            return None;
        };
        let holds_value_on_entry = !self.register_webs().entered.contains(&web)
            || self.parameter_of_register(register).as_ref() == Some(name);
        (holds_value_on_entry && !self.register_web_is_named_apart_from(web, register, name))
            .then(|| name.clone())
    }

    /// The merged value a read of `register` at the current site takes, for a
    /// register whose writes are named one by one.
    fn merged_value_read(&self, register: &Varnode) -> Option<SsaValueId> {
        if register.is_constant
            || !is_register_space_id(register.space_id)
            || self.ssa_emission_owns(register)
        {
            return None;
        }
        let site = self.current_lowering_site?;
        let block_idx = self.pcode_block_idx(site.block_idx);
        let op = self.pcode.blocks.get(block_idx)?.ops.get(site.op_idx)?;
        let is_input =
            (op.inputs.iter()).any(|input| VarnodeKey::from(input) == VarnodeKey::from(register));
        let value = if is_input {
            self.scalar_ssa_value_at_use(register, site)?
        } else if op.opcode == PcodeOpcode::Return {
            // The register a function returns its value in is no input.
            let storage = SsaStorageKey {
                space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
                offset: register.offset,
                size: register.size,
            };
            let before = self.register_value_before(block_idx, site.op_idx, register, storage);
            let ReplacedValue::Written(value) = before else {
                return None;
            };
            value
        } else {
            return None;
        };
        let definition = self.scalar_ssa.value(value)?.definition;
        matches!(definition, SsaValueDefinition::Phi { .. }).then_some(value)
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
        self.variable_of_register_web(web, output).filter(|name| {
            !self
                .cover_proves_claim_outside_register_web_interferes(block_idx, op_idx, output, name)
        })
    }

    /// [`Self::register_web_variable`] of a definition whose site is not known.
    pub(in crate::midend::builder) fn register_web_variable_of_definition(
        &self,
        op: &PcodeOp,
        output: &Varnode,
    ) -> Option<String> {
        if self.register_web_variables.is_empty() {
            return None;
        }
        let site = self.sites_by_address().get(&(op.address, op.seq_num))?;
        self.register_web_variable(site.block_idx, site.op_idx, output)
    }

    /// The variable the merge of `register` at the head of a block is kept in.
    pub(in crate::midend::builder) fn register_web_variable_at_merge(
        &self,
        block_idx: usize,
        register: &Varnode,
    ) -> Option<String> {
        if self.register_web_variables.is_empty() {
            return None;
        }
        let key = VarnodeKey::from(register);
        let value = value_at_block_entry(&self.scalar_ssa, block_idx as u32, &key)?;
        self.variable_of_register_web(self.register_webs().of(value)?, register)
    }

    /// The variable a read of a merged value of `register` at the current site
    /// is kept in.
    pub(in crate::midend::builder) fn register_web_variable_at_read(
        &self,
        register: &Varnode,
    ) -> Option<String> {
        if self.register_web_variables.is_empty() {
            return None;
        }
        let value = self.merged_value_read(register)?;
        self.variable_of_register_web(self.register_webs().of(value)?, register)
    }

    fn variable_of_register_web(&self, web: u32, register: &Varnode) -> Option<String> {
        let name = self.register_web_variables.get(&web)?;
        let bits = register.size.saturating_mul(8);
        self.temps
            .get(name)
            .is_none_or(|binding| {
                matches!(&binding.ty, NirType::Int { bits: declared, .. } if *declared == bits)
            })
            .then(|| name.clone())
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
    fn register_value_before(
        &self,
        block_idx: usize,
        op_idx: usize,
        register: &Varnode,
        storage: SsaStorageKey,
    ) -> ReplacedValue {
        let (mut block_idx, mut end) = (block_idx, op_idx);
        loop {
            let ops = self
                .pcode
                .blocks
                .get(block_idx)
                .map_or(&[][..], |block| &block.ops);
            for (idx, op) in ops.iter().enumerate().take(end).rev() {
                // Scalar SSA gives a call no output.
                if op.output.is_none() && self.call_clobbers_register_varnode(register, op) {
                    return ReplacedValue::CallResult;
                }
                if let Some((_, value)) = self
                    .values_written_at(block_idx, idx)
                    .find(|(written, _)| *written == storage)
                {
                    return ReplacedValue::Written(value);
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
                return ReplacedValue::Written(phi.output);
            }
            let Some(dominator) = self.heritage_idom.get(block_idx).copied().flatten() else {
                return ReplacedValue::OnEntry;
            };
            block_idx = dominator;
            end = usize::MAX;
        }
    }
}
