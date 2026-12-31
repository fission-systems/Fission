use super::*;
use crate::midend::builder::LoweringSite;
use crate::midend::builder::join_web::JoinWebGraph;
use crate::midend::support::{RUST_SLEIGH_UNIQUE_SPACE_ID, UNIQUE_SPACE_ID};
use fission_midend_core::ir::{SsaOpSite, SsaUseSite, SsaValueDefinition, SsaValueId};
use std::collections::BTreeSet;

/// The value flow of one function's scalar SSA through its phis, and out of the
/// blocks that compute it into the statements and branches that use it.
#[derive(Debug)]
pub(in crate::midend::builder) struct PhiFlow {
    /// The phis that take each value as an operand.
    consumers: rustc_hash::FxHashMap<SsaValueId, Vec<SsaValueId>>,
    /// The values some operation reads, each with the size of the widest
    /// varnode it is read as part of.
    read: rustc_hash::FxHashMap<SsaValueId, u32>,
    /// The registers that are read again, after the operation that read them,
    /// to compute its value for another block.
    recomputed: Vec<RecomputedRead>,
}

/// A register behind a value that has no statement of its own, a flag or an
/// instruction's temporary, which a statement or a branch of a later block
/// uses: that block computes the value again and reads the register by name.
/// A flag that is only copied to another flag and never tested is not used.
#[derive(Debug)]
struct RecomputedRead {
    register: Varnode,
    computed: SsaOpSite,
    consumed: SsaOpSite,
}

/// Whether the value in `varnode` may be computed again where it is consumed,
/// not read from a statement: a flag, which is one byte on every processor, or
/// an instruction's own temporary.
fn may_have_no_statement(varnode: &Varnode) -> bool {
    is_unique_space_id(varnode.space_id)
        || (is_register_space_id(varnode.space_id) && varnode.size == 1)
}

fn is_unique_space_id(space_id: u64) -> bool {
    space_id == UNIQUE_SPACE_ID || space_id == RUST_SLEIGH_UNIQUE_SPACE_ID
}

/// The registers behind every value without a statement that an operation with
/// one consumes outside the block that computes it.
fn recomputed_reads(
    pcode: &crate::pcode::PcodeFunction,
    ssa: &fission_midend_core::ir::NirScalarSsa,
) -> Vec<RecomputedRead> {
    let mut walk = BackWalk::new(pcode, ssa);
    for (site, pieces) in &ssa.operation_inputs {
        let consumed = SsaOpSite {
            block: site.block,
            op: site.op,
        };
        if walk.uses_a_value_without_a_statement(consumed, site.input) {
            walk.walk_back(consumed, pieces.iter().map(|piece| piece.value));
        }
    }
    walk.found
}

/// Follows values without a statement back to the registers they are computed
/// from.
struct BackWalk<'a> {
    pcode: &'a crate::pcode::PcodeFunction,
    ssa: &'a fission_midend_core::ir::NirScalarSsa,
    /// The operands of each phi.
    operands: rustc_hash::FxHashMap<SsaValueId, Vec<SsaValueId>>,
    found: Vec<RecomputedRead>,
}

impl<'a> BackWalk<'a> {
    fn new(
        pcode: &'a crate::pcode::PcodeFunction,
        ssa: &'a fission_midend_core::ir::NirScalarSsa,
    ) -> Self {
        let phis = ssa.phis.values().flatten();
        let operands = phis.map(|phi| {
            let operands = phi.operands.iter().map(|operand| operand.value);
            (phi.output, operands.collect())
        });
        Self {
            pcode,
            ssa,
            operands: operands.collect(),
            found: Vec::new(),
        }
    }

    fn op_at(&self, at: SsaOpSite) -> Option<&'a PcodeOp> {
        let block = self.pcode.blocks.get(at.block as usize)?;
        block.ops.get(at.op as usize)
    }

    /// The values the operation at `at` reads through its `input`.
    fn values_read(&self, at: SsaOpSite, input: u32) -> impl Iterator<Item = SsaValueId> + 'a {
        let site = SsaUseSite {
            block: at.block,
            op: at.op,
            input,
        };
        let pieces = self.ssa.operation_inputs.get(&site);
        pieces.into_iter().flatten().map(|piece| piece.value)
    }

    fn uses_a_value_without_a_statement(&self, at: SsaOpSite, input: u32) -> bool {
        self.op_at(at).is_some_and(|op| {
            let input = op.inputs.get(input as usize);
            has_statement(op) && input.is_some_and(may_have_no_statement)
        })
    }

    /// Walk back from the values `consumed` uses, keeping with each whether the
    /// walk has left the block.
    fn walk_back(&mut self, consumed: SsaOpSite, used: impl Iterator<Item = SsaValueId>) {
        let mut pending: Vec<(SsaValueId, bool)> = used.map(|value| (value, false)).collect();
        let mut seen = BTreeSet::new();
        while let Some(next) = pending.pop() {
            if seen.insert(next) {
                pending.extend(self.behind(next, consumed));
            }
        }
    }

    /// What to look at behind a value: the operands of its phi, or what the
    /// operation computing it takes.
    fn behind(
        &mut self,
        (value, left): (SsaValueId, bool),
        consumed: SsaOpSite,
    ) -> Vec<(SsaValueId, bool)> {
        match self.ssa.value(value).map(|value| value.definition) {
            Some(SsaValueDefinition::Operation(computed)) => {
                let left = left || computed.block != consumed.block;
                let values = self.step_back(computed, consumed, left);
                values.into_iter().map(|value| (value, left)).collect()
            }
            Some(SsaValueDefinition::Phi { .. }) => {
                let operands = self.operands.get(&value).into_iter().flatten();
                operands.map(|&operand| (operand, true)).collect()
            }
            _ => Vec::new(),
        }
    }

    /// Record the registers the operation at `computed` reads, when the walk
    /// has left the block of `consumed`, and return the values without a
    /// statement it takes. An operation with a statement ends the walk.
    fn step_back(
        &mut self,
        computed: SsaOpSite,
        consumed: SsaOpSite,
        left: bool,
    ) -> Vec<SsaValueId> {
        let Some(op) = self.op_at(computed).filter(|op| !has_statement(op)) else {
            return Vec::new();
        };
        let inputs = || (0u32..).zip(&op.inputs).filter(|(_, vn)| !vn.is_constant);
        if left {
            let registers = inputs().filter(|(_, vn)| is_register_space_id(vn.space_id));
            self.found.extend(registers.map(|(_, vn)| RecomputedRead {
                register: vn.clone(),
                computed,
                consumed,
            }));
        }
        inputs()
            .filter(|(_, vn)| may_have_no_statement(vn))
            .flat_map(|(index, _)| self.values_read(computed, index))
            .collect()
    }
}

/// Whether `op` is printed where it stands: it has an effect other than a value
/// that may be computed again where it is used.
fn has_statement(op: &PcodeOp) -> bool {
    !op.output.as_ref().is_some_and(may_have_no_statement)
}

impl PhiFlow {
    fn new(
        pcode: &crate::pcode::PcodeFunction,
        ssa: &fission_midend_core::ir::NirScalarSsa,
    ) -> Self {
        let mut consumers: rustc_hash::FxHashMap<SsaValueId, Vec<SsaValueId>> = Default::default();
        for phi in ssa.phis.values().flatten() {
            for operand in &phi.operands {
                consumers.entry(operand.value).or_default().push(phi.output);
            }
        }
        let read = widest_reads(pcode, ssa);
        let recomputed = recomputed_reads(pcode, ssa);
        Self {
            consumers,
            read,
            recomputed,
        }
    }

    /// `value` and the phis it flows into, through any number of phis.
    fn values_fed_by(&self, value: SsaValueId) -> BTreeSet<SsaValueId> {
        let mut reached = BTreeSet::from([value]);
        let mut pending = vec![value];
        while let Some(value) = pending.pop() {
            let consumers = self.consumers.get(&value).into_iter().flatten();
            pending.extend(consumers.filter(|&&phi| reached.insert(phi)));
        }
        reached
    }
}

/// The size of the widest varnode each value is read as part of.
fn widest_reads(
    pcode: &crate::pcode::PcodeFunction,
    ssa: &fission_midend_core::ir::NirScalarSsa,
) -> rustc_hash::FxHashMap<SsaValueId, u32> {
    let mut read: rustc_hash::FxHashMap<SsaValueId, u32> = Default::default();
    for (site, pieces) in &ssa.operation_inputs {
        let size = pcode
            .blocks
            .get(site.block as usize)
            .and_then(|block| block.ops.get(site.op as usize))
            .and_then(|op| op.inputs.get(site.input as usize))
            .map_or(0, |input| input.size);
        for piece in pieces {
            let widest = read.entry(piece.value).or_default();
            *widest = size.max(*widest);
        }
    }
    read
}

impl<'a> PreviewBuilder<'a> {
    /// The variable for a write no other naming rule claimed, and whether it
    /// is the loop variable the write feeds rather than its own temporary.
    pub(in crate::midend::builder::materialize) fn unclaimed_output_binding_name(
        &mut self,
        site: Option<LoweringSite>,
        definition: (&PcodeOp, &Varnode),
        preserve_materialization: bool,
    ) -> (String, bool) {
        let (op, output) = definition;
        let fed = site.and_then(|site| self.loop_head_web_binding_name(site, output));
        let Some(name) = fed else {
            let binding = self.ensure_temp_binding_for_output(op, output, preserve_materialization);
            return (binding.name, false);
        };
        self.bind_materialized_output_to_existing_name(op, output, &name, preserve_materialization);
        (name, true)
    }

    /// The statement that assigns a definition's value to `name`, recorded so
    /// that later reads can rely on the variable holding it.
    pub(in crate::midend::builder::materialize) fn assignment_to(
        &mut self,
        definition: MaterializedVarnodeKey,
        name: &str,
        rhs: PreHirExpr,
    ) -> PreHirStmt {
        self.ssa_emission
            .assigned_names
            .insert(definition, name.to_string());
        PreHirStmt::Assign {
            origin: Default::default(),
            lhs: PreHirLValue::Var(name.to_string()),
            rhs,
        }
    }

    /// The loop variable a register write feeds.
    ///
    /// `prove_loop_carried_register_update` asks for the loop's entry value to
    /// reach the write. A register borrowed inside the body and only then
    /// given the next iteration's value (`mov r3, r8; mov r8, r6`, swapping a
    /// saved register back) fails that test, but the head still reads this
    /// write on the next iteration. A fresh temporary leaves the head with the
    /// value from before it, and the temporary, which nothing reads by its own
    /// name, is then deleted: the update is gone from the output.
    ///
    /// The name is the one reads of the register resolve to in the loop. That
    /// holds even when the value saved aside and the values the register held
    /// meanwhile interfere: they are one register, and this write is what the
    /// readers of that name must see. A claim of the name by other storage
    /// that interferes still refuses it. With no proven loop-carried write
    /// there, it is the one name the other writes of the value were emitted
    /// under, if claiming it is safe.
    ///
    /// The statement assigns the whole variable, so a write whose value is
    /// read as part of a wider register (`al` of `eax`) gets no loop name. Nor
    /// does one after which the previous value is computed again
    /// (`previous_value_computed_again_after`).
    pub(in crate::midend::builder::materialize) fn loop_head_web_binding_name(
        &mut self,
        site: LoweringSite,
        output: &Varnode,
    ) -> Option<String> {
        let LoweringSite { block_idx, op_idx } = site;
        let value = self.phi_fed_register_write(site, output)?;
        if self.value_is_read_wider(value, output.size)
            || self.previous_value_computed_again_after(site, output)
        {
            return None;
        }
        let (head_phi, head) = self.read_loop_head_phi_fed_by(value, block_idx)?;
        let head_entry = LoweringSite {
            block_idx: head,
            op_idx: 0,
        };
        if !self.register_value_survives(site, head_entry, output) {
            return None;
        }
        self.loop_writer_binding_name(output, site)
            .filter(|name| {
                !self.cover_proves_other_storage_claim_interferes(block_idx, op_idx, output, name)
            })
            .or_else(|| {
                self.sole_web_name(head_phi, value).filter(|name| {
                    !self.cover_proves_existing_name_claim_interferes(
                        block_idx, op_idx, output, name,
                    )
                })
            })
    }

    /// Whether, after the write at `site`, something still computes a value
    /// again from what the register held before it.
    ///
    /// A flag has no statement of its own, so a later block that reads it
    /// computes it again from the names of the operands: `cmp ecx, esi; mov
    /// ecx, edx; je`, then `jl` in the next block. With the loop variable's
    /// name on the write, that block would compare the next value.
    pub(in crate::midend::builder::materialize) fn previous_value_computed_again_after(
        &self,
        site: LoweringSite,
        output: &Varnode,
    ) -> bool {
        let write = (site.block_idx, site.op_idx);
        let place = |at: SsaOpSite| (at.block as usize, at.op as usize);
        let recomputed = self.phi_flow().recomputed.iter();
        recomputed
            .filter(|read| read.register.overlaps(output) && place(read.computed) != write)
            .any(|read| {
                let computed = place(read.computed);
                self.can_run_after(computed, write, None)
                    && self.can_run_after(write, place(read.consumed), Some(computed))
            })
    }

    /// Whether the operation at `to` can run after the one at `from`, each a
    /// (block, operation), without the one at `avoid` running in between.
    fn can_run_after(
        &self,
        from: (usize, usize),
        to: (usize, usize),
        avoid: Option<(usize, usize)>,
    ) -> bool {
        // Whether running these operations of `block` passes `avoid`.
        let passes = |block: usize, ops: std::ops::Range<usize>| {
            avoid.is_some_and(|(at, op)| at == block && ops.contains(&op))
        };
        let later_in_the_block = from.0 == to.0 && from.1 < to.1;
        if later_in_the_block && !passes(from.0, from.1 + 1..to.1) {
            return true;
        }
        !passes(from.0, from.1 + 1..usize::MAX) && self.can_reach_from_exit(from.0, to, &passes)
    }

    /// Whether `to` is reached from the end of `block` without `passes`.
    fn can_reach_from_exit(
        &self,
        block: usize,
        to: (usize, usize),
        passes: &dyn Fn(usize, std::ops::Range<usize>) -> bool,
    ) -> bool {
        let mut pending = self.successors.get(block).cloned().unwrap_or_default();
        let mut seen = BTreeSet::new();
        while let Some(block) = pending.pop() {
            if !seen.insert(block) {
                continue;
            }
            if block == to.0 && !passes(block, 0..to.1) {
                return true;
            }
            if !passes(block, 0..usize::MAX) {
                pending.extend(self.successors.get(block).into_iter().flatten());
            }
        }
        false
    }

    /// The value a write gives a whole register, when a phi that some real
    /// operation reads takes it.
    fn phi_fed_register_write(&self, site: LoweringSite, output: &Varnode) -> Option<SsaValueId> {
        let LoweringSite { block_idx, op_idx } = site;
        if !is_register_space_id(output.space_id) {
            return None;
        }
        if !self.virtual_block_map.is_empty() {
            return None;
        }
        if !self.output_is_read_by_phi(Some(block_idx), op_idx) {
            return None;
        }
        let site = SsaOpSite {
            block: block_idx as u32,
            op: op_idx as u32,
        };
        let [piece] = self.scalar_ssa.operation_outputs.get(&site)?.as_slice() else {
            return None;
        };
        let storage = self.scalar_ssa.value(piece.value)?.storage;
        let written = (storage.space_id, storage.offset, storage.size);
        let whole =
            piece.byte_offset == 0 && written == (output.space_id, output.offset, output.size);
        whole.then_some(piece.value)
    }

    /// The one name the other writes merged at `head_phi` were emitted under.
    /// Writes already split over two variables give no answer.
    fn sole_web_name(&self, head_phi: SsaValueId, value: SsaValueId) -> Option<String> {
        let graph = JoinWebGraph::new(&self.scalar_ssa);
        let (_, leaves, _) = self.join_web_class(head_phi, &graph);
        let mut names = leaves
            .into_iter()
            .filter(|&leaf| leaf != value)
            .filter_map(|leaf| self.join_web_value_emitted_name(leaf));
        let name = names.next()?;
        names.all(|other| other == name).then(|| name.clone())
    }

    /// Whether some operation reads `value`, directly or through phis, as
    /// part of a varnode wider than `size` bytes.
    fn value_is_read_wider(&self, value: SsaValueId, size: u32) -> bool {
        let flow = self.phi_flow();
        flow.values_fed_by(value)
            .iter()
            .any(|value| flow.read.get(value).is_some_and(|&widest| widest > size))
    }

    fn phi_flow(&self) -> &PhiFlow {
        self.ssa_emission
            .phi_flow
            .get_or_init(|| PhiFlow::new(self.pcode, &self.scalar_ssa))
    }

    /// The first phi `value` flows into, through any number of phis, that
    /// heads a loop holding `block_idx` and is itself read, with that head.
    fn read_loop_head_phi_fed_by(
        &self,
        value: SsaValueId,
        block_idx: usize,
    ) -> Option<(SsaValueId, usize)> {
        let flow = self.phi_flow();
        let needed = self
            .phi_operand_values
            .get_or_init(|| Self::operands_of_needed_phis(&self.scalar_ssa));
        let is_read = |phi: &SsaValueId| flow.read.contains_key(phi) || needed.contains(phi);
        let mut reached = BTreeSet::new();
        let mut pending = vec![value];
        while let Some(value) = pending.pop() {
            for &phi in flow.consumers.get(&value).into_iter().flatten() {
                if !reached.insert(phi) {
                    continue;
                }
                if let Some(head) = self
                    .loop_head_of_phi(phi, block_idx)
                    .filter(|_| is_read(&phi))
                {
                    return Some((phi, head));
                }
                pending.push(phi);
            }
        }
        None
    }

    /// The block of `phi`, when it heads a loop that holds `block_idx`.
    fn loop_head_of_phi(&self, phi: SsaValueId, block_idx: usize) -> Option<usize> {
        let SsaValueDefinition::Phi { block } = self.scalar_ssa.value(phi)?.definition else {
            return None;
        };
        let head = block as usize;
        self.loop_bodies
            .iter()
            .any(|body| body.head == head && body.body.contains(&block_idx))
            .then_some(head)
    }

    /// Whether the value written at `from` is still in the register just
    /// before the operation at `to`, on some path out of the block of `from`.
    fn register_value_survives(
        &self,
        from: LoweringSite,
        to: LoweringSite,
        output: &Varnode,
    ) -> bool {
        let after_write = from.op_idx + 1..usize::MAX;
        if self.register_value_ends_within(output, from.block_idx, after_write) {
            return false;
        }
        let mut visited = BTreeSet::new();
        let mut pending = vec![from.block_idx];
        while let Some(block_idx) = pending.pop() {
            for &successor in self.successors.get(block_idx).into_iter().flatten() {
                if self.register_value_reaches(output, successor, to) {
                    return true;
                }
                if visited.insert(successor)
                    && !self.register_value_ends_within(output, successor, 0..usize::MAX)
                {
                    pending.push(successor);
                }
            }
        }
        false
    }

    /// Whether `block_idx` is the block of `to` and keeps the value up to it.
    fn register_value_reaches(&self, output: &Varnode, block_idx: usize, to: LoweringSite) -> bool {
        block_idx == to.block_idx
            && !self.register_value_ends_within(output, block_idx, 0..to.op_idx)
    }

    /// Whether an operation in `ops` of `block_idx` replaces the register.
    fn register_value_ends_within(
        &self,
        output: &Varnode,
        block_idx: usize,
        ops: std::ops::Range<usize>,
    ) -> bool {
        let key = VarnodeKey::from(output);
        let Some(block) = self.pcode.blocks.get(block_idx) else {
            return true;
        };
        block.ops.iter().take(ops.end).skip(ops.start).any(|op| {
            Self::op_kills_varnode_definition(op, &key) || self.call_replaces_register(op, output)
        })
    }

    /// Scalar SSA gives a call no output, so it reports a value as reaching
    /// past a call that replaces the register.
    fn call_replaces_register(&self, op: &PcodeOp, output: &Varnode) -> bool {
        if op.output.is_some() {
            return false;
        }
        op.opcode == PcodeOpcode::CallOther || self.call_clobbers_register_varnode(output, op)
    }

    /// A read of a register a loop carries in `carried`: that variable, or,
    /// between the loop's writes, what an earlier write of this iteration
    /// assigned.
    pub(in crate::midend::builder) fn loop_register_read(
        &mut self,
        vn: &Varnode,
        carried: String,
    ) -> PreHirExpr {
        match self.name_of_reaching_write(vn) {
            Some(own) if own != carried => PreHirExpr::Var(own),
            _ => PreHirExpr::Var(self.ensure_live_register_binding(&carried, vn.size)),
        }
    }

    /// The variable the one write that reaches this read of `vn` was emitted
    /// to: the register holds that value here, whatever the loop writes into
    /// it later.
    fn name_of_reaching_write(&self, vn: &Varnode) -> Option<String> {
        let site = self.current_lowering_site?;
        let definition = self.scalar_ssa_definition_at_use(vn, site)?;
        let op = self
            .pcode
            .blocks
            .get(definition.block_idx)?
            .ops
            .get(definition.op_idx)?;
        let output = op.output.as_ref()?;
        if !self.register_value_survives(definition, site, output) {
            return None;
        }
        let key = MaterializedVarnodeKey::new(output, op);
        self.materialized_vns
            .get(&key)
            .filter(|claimed| self.ssa_emission.assigned_names.get(&key) == Some(*claimed))
            .cloned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PcodeBasicBlock;
    use crate::midend::builder::materialize::test_support::test_options;
    use crate::midend::orchestrate::builder_names::render_mlil_preview;
    use crate::midend::support::{RUST_SLEIGH_REGISTER_SPACE_ID, RUST_SLEIGH_UNIQUE_SPACE_ID};
    use crate::pcode::PcodeFunction;

    const R2: u64 = 0x28;
    const R6: u64 = 0x38;
    const R8: u64 = 0x40;

    fn reg(offset: u64) -> Varnode {
        Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset,
            size: 4,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn uniq(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn op(opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
        PcodeOp {
            seq_num: 0,
            opcode,
            address: 0,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    fn copy(output: Varnode, from: Varnode) -> PcodeOp {
        op(PcodeOpcode::Copy, Some(output), vec![from])
    }

    fn add(output: Varnode, base: Varnode, constant: Varnode) -> PcodeOp {
        op(PcodeOpcode::IntAdd, Some(output), vec![base, constant])
    }

    fn store(pointer: Varnode, value: Varnode) -> PcodeOp {
        let space = Varnode::constant(3, 8);
        op(PcodeOpcode::Store, None, vec![space, pointer, value])
    }

    /// The start of block `index`, as a branch target.
    fn to(index: i64) -> Varnode {
        Varnode::constant(0x1000 + 0x10 * index, 8)
    }

    fn jump(target: Varnode) -> PcodeOp {
        op(PcodeOpcode::Branch, None, vec![target])
    }

    fn branch_if(flag: Varnode, target: Varnode) -> PcodeOp {
        op(PcodeOpcode::CBranch, None, vec![target, flag])
    }

    /// `flag = value <= 0`
    fn not_positive(flag: Varnode, value: Varnode) -> PcodeOp {
        let inputs = vec![value, Varnode::constant(0, 4)];
        op(PcodeOpcode::IntSLessEqual, Some(flag), inputs)
    }

    /// Blocks in index order, each with its successors; every operation gets
    /// its own address and sequence number.
    fn function(blocks: Vec<(Vec<u32>, Vec<PcodeOp>)>) -> PcodeFunction {
        let mut seq_num = 0;
        let blocks = blocks
            .into_iter()
            .zip(0u32..)
            .map(|((successors, mut ops), index)| {
                let start_address = 0x1000 + 0x10 * u64::from(index);
                for (op, address) in ops.iter_mut().zip((start_address..).step_by(2)) {
                    op.seq_num = seq_num;
                    op.address = address;
                    seq_num += 1;
                }
                PcodeBasicBlock {
                    index,
                    start_address,
                    successors,
                    ops,
                }
            })
            .collect();
        PcodeFunction { blocks }
    }

    /// A loop counted down in `r8` that, on one path, saves `r6` in `r8`,
    /// uses `r6` for something else, gives it back, and only then writes the
    /// next count: neither of the last two writes is reached by the loop's
    /// entry value, and the saved value is read in another block.
    ///
    /// ```text
    ///        r8 = *p;
    /// head:  if (flag) *q = 1;
    ///        *u = r6;
    ///        if (r8 <= 0) return;          // a join inside the loop reads r8
    ///        r2 = r8 - 1;
    ///        if (r2 > 0) {
    ///            r8 = r6;                  // r6 saved in r8
    ///            *s = r8;                  // the saved value, read
    ///            r6 = 0;                   // r6 counts an inner loop
    ///            do { r6 = r6 + 1; *v = r6; } while (r6 != r2);
    ///            r6 = r8;                  // r6 given back
    ///            r8 = r2;                  // the next count
    ///        } else {
    ///            r6 = r6 + 1;
    ///            r8 = r2;                  // the next count
    ///        }
    ///        *t = 2;  goto head;           // the latch, a block of its own
    /// ```
    fn borrowed_counter_loop() -> PcodeFunction {
        let mut blocks = loop_head_blocks();
        blocks.extend(branch_blocks());
        blocks.extend(borrowing_blocks());
        function(blocks)
    }

    /// Blocks 0 to 3: the initial count, the head and its exit test.
    fn loop_head_blocks() -> Vec<(Vec<u32>, Vec<PcodeOp>)> {
        let space = Varnode::constant(3, 8);
        let load = op(
            PcodeOpcode::Load,
            Some(reg(R8)),
            vec![space, uniq(0x900, 4)],
        );
        let zero = Varnode::constant(0, 4);
        let test = op(
            PcodeOpcode::IntEqual,
            Some(uniq(0x910, 1)),
            vec![uniq(0x920, 4), zero],
        );
        vec![
            (vec![1], vec![load, jump(to(1))]),
            (vec![3, 2], vec![test, branch_if(uniq(0x910, 1), to(3))]),
            (
                vec![3],
                vec![store(uniq(0x930, 4), Varnode::constant(1, 4))],
            ),
            (
                vec![8, 4],
                vec![
                    store(uniq(0x980, 4), reg(R6)),
                    not_positive(uniq(0x940, 1), reg(R8)),
                    branch_if(uniq(0x940, 1), to(8)),
                ],
            ),
        ]
    }

    /// Blocks 4 to 8: the branch, both ways to the next count, the latch and
    /// the return.
    fn branch_blocks() -> Vec<(Vec<u32>, Vec<PcodeOp>)> {
        let minus_one = Varnode::constant(0xffff_ffff, 4);
        let one = || Varnode::constant(1, 4);
        vec![
            (
                vec![6, 5],
                vec![
                    add(reg(R2), reg(R8), minus_one),
                    not_positive(uniq(0x950, 1), reg(R2)),
                    branch_if(uniq(0x950, 1), to(6)),
                ],
            ),
            (vec![9], vec![copy(reg(R8), reg(R6)), jump(to(9))]),
            (
                vec![7],
                vec![
                    add(reg(R6), reg(R6), one()),
                    copy(reg(R8), reg(R2)),
                    jump(to(7)),
                ],
            ),
            (
                vec![1],
                vec![store(uniq(0x960, 4), Varnode::constant(2, 4)), jump(to(1))],
            ),
            (
                Vec::new(),
                vec![op(PcodeOpcode::Return, None, vec![Varnode::constant(0, 4)])],
            ),
        ]
    }

    /// Blocks 9 to 11: the saved value is read, `r6` counts an inner loop, and
    /// is then given back.
    fn borrowing_blocks() -> Vec<(Vec<u32>, Vec<PcodeOp>)> {
        let differs = op(
            PcodeOpcode::IntNotEqual,
            Some(uniq(0x9a0, 1)),
            vec![reg(R6), reg(R2)],
        );
        vec![
            (
                vec![10],
                vec![
                    store(uniq(0x970, 4), reg(R8)),
                    copy(reg(R6), Varnode::constant(0, 4)),
                    jump(to(10)),
                ],
            ),
            (
                vec![11, 10],
                vec![
                    add(reg(R6), reg(R6), Varnode::constant(1, 4)),
                    store(uniq(0x990, 4), reg(R6)),
                    differs,
                    branch_if(uniq(0x9a0, 1), to(10)),
                ],
            ),
            (
                vec![7],
                vec![copy(reg(R6), reg(R8)), copy(reg(R8), reg(R2)), jump(to(7))],
            ),
        ]
    }

    fn arm32_options() -> MlilPreviewOptions {
        let mut options = test_options();
        options.calling_convention = CallingConvention::Arm32;
        options.is_64bit = false;
        options.pointer_size = 4;
        options.format = "ELF".to_string();
        options.pe_x64_only = false;
        crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
        options
    }

    #[test]
    fn a_borrowed_register_writes_the_loop_variable_with_its_next_value() {
        let pcode = borrowed_counter_loop();
        let options = arm32_options();
        let mut builder = PreviewBuilder::new_with_binary(&pcode, &options, None, None);
        builder.build_hir("borrowed", 0x1000).expect("build");

        let written = |register: u64, block: usize, op: usize| {
            builder
                .materialized_vns
                .get(&MaterializedVarnodeKey::new(
                    &reg(register),
                    &pcode.blocks[block].ops[op],
                ))
                .cloned()
        };
        let count = written(R8, 0, 0).expect("the initial count has a name");
        assert_eq!(
            written(R8, 11, 1),
            Some(count.clone()),
            "the loop head reads the next count, so it must be written to the count's variable"
        );
        let carried = written(R6, 6, 0).expect("the updated register has a name");
        assert_eq!(
            written(R6, 11, 0),
            Some(carried),
            "the register given back is the one the loop head reads"
        );

        let text = render_mlil_preview(&pcode, "borrowed", 0x1000, &options).expect("render");
        assert!(
            text.contains("*tmp_970 = ") && !text.contains(&format!("*tmp_970 = {count};")),
            "the store reads the borrowed value, not the count:\n{text}"
        );
    }

    /// A read lowered first can claim a name for a write whose statement is
    /// then emitted under another; a read must not take a name nothing assigns.
    #[test]
    fn a_read_takes_a_writes_name_only_when_its_statement_assigns_it() {
        let pcode = borrowed_counter_loop();
        let options = arm32_options();
        let mut builder = PreviewBuilder::new_with_binary(&pcode, &options, None, None);
        builder.build_hir("borrowed", 0x1000).expect("build");

        // `r8 = r6` in block 5, read by the store that opens block 9.
        let key = MaterializedVarnodeKey::new(&reg(R8), &pcode.blocks[5].ops[0]);
        let saved = builder
            .ssa_emission
            .assigned_names
            .get(&key)
            .cloned()
            .expect("the save is emitted");
        let store = at((9, 0));
        let read = |builder: &mut PreviewBuilder<'_>| {
            builder.with_lowering_site(store, |this| this.name_of_reaching_write(&reg(R8)))
        };
        assert_eq!(read(&mut builder), Some(saved));

        builder.materialized_vns.insert(key, "uVar999".to_string());
        assert_eq!(read(&mut builder), None, "no statement assigns uVar999");
    }

    fn at((block_idx, op_idx): (usize, usize)) -> LoweringSite {
        LoweringSite { block_idx, op_idx }
    }

    const R3: u64 = 0x2c;

    fn written(
        builder: &PreviewBuilder<'_>,
        pcode: &PcodeFunction,
        at: (usize, usize),
    ) -> Option<String> {
        let op = &pcode.blocks[at.0].ops[at.1];
        let output = op.output.as_ref().expect("a definition");
        builder
            .materialized_vns
            .get(&MaterializedVarnodeKey::new(output, op))
            .cloned()
    }

    /// The variable the statement emitted for the definition at `at` assigns. A
    /// name in `materialized_vns` alone may be one no statement writes.
    fn assigned(
        builder: &PreviewBuilder<'_>,
        pcode: &PcodeFunction,
        at: (usize, usize),
    ) -> Option<String> {
        let op = &pcode.blocks[at.0].ops[at.1];
        let output = op.output.as_ref().expect("a definition");
        let key = MaterializedVarnodeKey::new(output, op);
        builder.ssa_emission.assigned_names.get(&key).cloned()
    }

    fn built<'p>(pcode: &'p PcodeFunction, options: &'p MlilPreviewOptions) -> PreviewBuilder<'p> {
        let mut builder = PreviewBuilder::new_with_binary(pcode, options, None, None);
        builder.build_hir("f", 0x1000).expect("build");
        builder
    }

    fn rendered(pcode: &PcodeFunction, options: &MlilPreviewOptions) -> String {
        render_mlil_preview(pcode, "f", 0x1000, options).expect("render")
    }

    /// `flag = value != 0`
    fn non_zero(flag: Varnode, value: Varnode) -> PcodeOp {
        let inputs = vec![value, Varnode::constant(0, 4)];
        op(PcodeOpcode::IntNotEqual, Some(flag), inputs)
    }

    /// The borrowed counter loop, testing the saved value on the way to the
    /// next count: `r6 = r8; flag = r8 != 0; r8 = r2; if (flag)`.
    fn loop_testing_the_saved_value() -> PcodeFunction {
        let mut blocks = loop_head_blocks();
        blocks.extend(branch_blocks());
        let mut borrowing = borrowing_blocks();
        borrowing[2] = (
            vec![7, 12],
            vec![
                copy(reg(R6), reg(R8)),
                non_zero(uniq(0x9b0, 1), reg(R8)),
                copy(reg(R8), reg(R2)),
                branch_if(uniq(0x9b0, 1), to(7)),
            ],
        );
        borrowing.push((
            vec![7],
            vec![store(uniq(0x9c0, 4), Varnode::constant(1, 4)), jump(to(7))],
        ));
        blocks.extend(borrowing);
        function(blocks)
    }

    /// The branch is rebuilt from the compare's operands unless the compare
    /// keeps a statement, and `r8` then already holds the next count.
    #[test]
    fn a_branch_reads_a_register_as_it_was_before_the_block_rewrote_it() {
        let pcode = loop_testing_the_saved_value();
        let options = arm32_options();
        let builder = built(&pcode, &options);
        let count = written(&builder, &pcode, (0, 0)).expect("count");
        assert_eq!(
            written(&builder, &pcode, (11, 2)),
            Some(count),
            "the next count is written to the loop variable"
        );
        assert!(
            assigned(&builder, &pcode, (11, 1)).is_some(),
            "the compare keeps a statement"
        );
        let text = rendered(&pcode, &options);
        assert!(
            !text.contains("if (r8)") && !text.contains("if (!r8)"),
            "no branch tests the next count:\n{text}"
        );
    }

    /// The same without a borrowed register: a loop counted down in `r8` tests
    /// it, overwrites it and branches, as a delay slot does.
    fn count_tested_then_overwritten() -> PcodeFunction {
        let mut blocks = loop_head_blocks();
        blocks.truncate(1);
        blocks.extend([
            (
                vec![6, 2],
                vec![
                    not_positive(uniq(0x910, 1), reg(R8)),
                    branch_if(uniq(0x910, 1), to(6)),
                ],
            ),
            (
                vec![5, 3],
                vec![
                    add(reg(R8), reg(R8), Varnode::constant(0xffff_ffff, 4)),
                    non_zero(uniq(0x920, 1), reg(R6)),
                    branch_if(uniq(0x920, 1), to(5)),
                ],
            ),
            (
                vec![5, 4],
                vec![
                    non_zero(uniq(0x930, 1), reg(R8)),
                    copy(reg(R8), reg(R2)),
                    branch_if(uniq(0x930, 1), to(5)),
                ],
            ),
            (
                vec![5],
                vec![store(uniq(0x940, 4), Varnode::constant(1, 4)), jump(to(5))],
            ),
            (vec![1], vec![store(uniq(0x950, 4), reg(R8)), jump(to(1))]),
            (
                Vec::new(),
                vec![op(PcodeOpcode::Return, None, vec![Varnode::constant(0, 4)])],
            ),
        ]);
        function(blocks)
    }

    #[test]
    fn a_compare_before_the_write_keeps_the_count_it_tested() {
        let pcode = count_tested_then_overwritten();
        let options = arm32_options();
        let builder = built(&pcode, &options);
        let count = written(&builder, &pcode, (0, 0)).expect("count");
        assert!(
            assigned(&builder, &pcode, (3, 0)).is_some(),
            "the compare keeps a statement"
        );
        let text = rendered(&pcode, &options);
        assert!(
            !text.contains(&format!("if ({count})")) && !text.contains(&format!("if (!{count})")),
            "the count is tested before it is overwritten:\n{text}"
        );
    }

    /// The names `expr` reads.
    fn names(expr: &PreHirExpr, out: &mut Vec<String>) {
        match expr {
            PreHirExpr::Var(name) => out.push(name.clone()),
            PreHirExpr::Cast { expr, .. } | PreHirExpr::Unary { expr, .. } => names(expr, out),
            PreHirExpr::Binary { lhs, rhs, .. } => {
                names(lhs, out);
                names(rhs, out);
            }
            _ => {}
        }
    }

    /// The count-down loop with `tested` as the block that tests the count and
    /// overwrites it.
    fn count_tested_by(tested: Vec<PcodeOp>) -> PcodeFunction {
        let mut pcode = count_tested_then_overwritten();
        let block = &mut pcode.blocks[3];
        let (first_address, first_seq) = (block.start_address, block.ops[0].seq_num);
        block.ops = tested;
        for (step, op) in (0u32..).zip(block.ops.iter_mut()) {
            op.address = first_address + 2 * u64::from(step);
            op.seq_num = first_seq + 100 + step;
        }
        pcode
    }

    /// Lowers the blocks before block 3, then its branch and its statements in
    /// the order given, and checks that the branch reads only names the block
    /// assigns before it overwrites the count. The structurer takes either
    /// order.
    fn tested_value_fault(pcode: &PcodeFunction, branch_first: bool) -> Option<String> {
        let options = arm32_options();
        let mut builder = PreviewBuilder::new_with_binary(pcode, &options, None, None);
        builder.run_incremental_heritage().expect("heritage");
        builder.prime_call_result_bindings();
        builder.prepare_ssa_emission();
        assert!(builder.prepare_join_web_emission(), "join web plan");
        builder.plan_exact_call_argument_merges();
        for block in &pcode.blocks[..3] {
            builder.lower_block_stmts(block).expect("an earlier block");
        }
        let count = written(&builder, pcode, (0, 0)).expect("count");
        let early = branch_first.then(|| builder.lower_cbranch_condition_for_block(3));
        let body = builder
            .lower_block_stmts(&pcode.blocks[3])
            .expect("block 3");
        let (_, cond) = early
            .unwrap_or_else(|| builder.lower_cbranch_condition_for_block(3))
            .expect("the branch");
        let assigned: Vec<&String> = body
            .iter()
            .filter_map(|stmt| match stmt {
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Var(name),
                    ..
                } => Some(name),
                _ => None,
            })
            .collect();
        let overwrite = assigned.iter().position(|name| **name == count);
        let mut read = Vec::new();
        names(&cond, &mut read);
        let in_time = |name: &String| {
            let at = assigned.iter().position(|assigned| *assigned == name);
            at.zip(overwrite)
                .is_some_and(|(at, overwrite)| at < overwrite)
        };
        (read.is_empty() || !read.iter().all(in_time)).then(|| {
            format!("branch first: {branch_first}; count {count}; cond {cond:?}; body {body:?}")
        })
    }

    fn tested_value_faults(tested: &[PcodeOp]) -> Vec<String> {
        let pcode = count_tested_by(tested.to_vec());
        let faults = [true, false].map(|branch_first| tested_value_fault(&pcode, branch_first));
        faults.into_iter().flatten().collect()
    }

    /// A one-byte register that is not an x86 status flag.
    fn flag_reg(offset: u64) -> Varnode {
        Varnode {
            size: 1,
            ..reg(offset)
        }
    }

    /// The naming rules reserve names as they answer, and a name reserved by a
    /// question alone can be read by code that never assigns it.
    #[test]
    fn asking_whether_a_write_takes_a_loop_variable_reserves_no_name() {
        let pcode = count_tested_then_overwritten();
        let options = arm32_options();
        let mut builder = PreviewBuilder::new_with_binary(&pcode, &options, None, None);
        builder.run_incremental_heritage().expect("heritage");
        builder.prime_call_result_bindings();
        builder.prepare_ssa_emission();
        assert!(builder.prepare_join_web_emission(), "join web plan");
        builder.plan_exact_call_argument_merges();
        let reserved = |builder: &PreviewBuilder<'_>| {
            (
                builder.materialized_vns.len(),
                builder.temps.len(),
                builder.explicit_merge_bindings.len(),
            )
        };
        let before = reserved(&builder);
        assert!(
            builder.branch_condition_input_rewritten(&pcode.blocks[3], 0, Some(2)),
            "the count is overwritten before the branch"
        );
        assert_eq!(reserved(&builder), before);
    }

    /// MIPS `slt` writes a general register, ARM `cmp` a flag register: the
    /// compare's statement keeps its register's name, and a branch lowered
    /// ahead of it needs a name that statement assigns.
    #[test]
    fn a_register_compare_is_read_where_it_was_computed() {
        for flag in [reg(R3), flag_reg(0x66)] {
            let faults = tested_value_faults(&[
                non_zero(flag.clone(), reg(R8)),
                copy(reg(R8), reg(R2)),
                branch_if(flag, to(5)),
            ]);
            assert_eq!(faults, Vec::<String>::new());
        }
    }

    /// The flag is copied on before the branch reads it, as `CY = tmpCY`.
    #[test]
    fn a_copied_register_compare_is_read_where_it_was_computed() {
        let faults = tested_value_faults(&[
            non_zero(flag_reg(0x66), reg(R8)),
            copy(flag_reg(0x62), flag_reg(0x66)),
            copy(reg(R8), reg(R2)),
            branch_if(flag_reg(0x62), to(5)),
        ]);
        assert_eq!(faults, Vec::<String>::new());
    }

    /// The copy of the count has no reader but the compare the branch reads,
    /// which alone would let its statement be dropped: the compare is rebuilt
    /// at the branch, and reads the copy by name.
    #[test]
    fn a_saved_value_the_branch_reads_keeps_its_statement() {
        let saved = || copy(uniq(0x938, 4), reg(R8));
        let tested = || non_zero(uniq(0x93c, 1), uniq(0x938, 4));
        let next = || copy(reg(R8), reg(R2));
        let branch = || branch_if(uniq(0x93c, 1), to(5));
        for block in [
            [saved(), tested(), next(), branch()],
            [saved(), next(), tested(), branch()],
        ] {
            assert_eq!(tested_value_faults(&block), Vec::<String>::new());
        }
    }

    /// The next count is written to the loop variable here; a claim of that
    /// name by another register that is live across the write refuses it.
    #[test]
    fn another_registers_claim_of_the_loop_name_is_not_overridden() {
        let pcode = borrowed_counter_loop();
        let options = arm32_options();
        let mut builder = built(&pcode, &options);
        let count = written(&builder, &pcode, (0, 0)).expect("count");
        let site = at((11, 1));
        assert_eq!(
            builder.loop_head_web_binding_name(site, &reg(R8)),
            Some(count.clone())
        );
        // `r6`, given back just before, is live where the count is written.
        let given_back = MaterializedVarnodeKey::new(&reg(R6), &pcode.blocks[11].ops[0]);
        builder.materialized_vns.insert(given_back, count);
        builder.invalidate_materialization_dependent_caches();
        assert_eq!(builder.loop_head_web_binding_name(site, &reg(R8)), None);
    }

    /// A count in `r3`, which calls do not preserve. Every write of it in the
    /// loop follows a borrow, so no write is proven loop-carried and the name
    /// comes from the writes that reach the head.
    fn count_in_a_caller_saved_register(call: Option<PcodeOpcode>) -> PcodeFunction {
        let mut blocks = loop_head_blocks();
        blocks.truncate(1);
        let space = Varnode::constant(3, 8);
        blocks[0].1[0] = op(
            PcodeOpcode::Load,
            Some(reg(R3)),
            vec![space, uniq(0x900, 4)],
        );
        let mut body = vec![
            copy(reg(R3), reg(R6)),
            store(uniq(0x920, 4), reg(R3)),
            copy(reg(R3), reg(R2)),
        ];
        if let Some(opcode) = call {
            body.push(op(opcode, None, vec![Varnode::constant(0x2000, 8)]));
        }
        body.push(jump(to(1)));
        blocks.extend([
            (
                vec![3, 2],
                vec![
                    not_positive(uniq(0x910, 1), reg(R3)),
                    branch_if(uniq(0x910, 1), to(3)),
                ],
            ),
            (vec![1], body),
            (
                Vec::new(),
                vec![op(PcodeOpcode::Return, None, vec![Varnode::constant(0, 4)])],
            ),
        ]);
        function(blocks)
    }

    #[test]
    fn a_write_after_a_borrow_takes_the_one_name_its_values_have() {
        let pcode = count_in_a_caller_saved_register(None);
        let options = arm32_options();
        let mut builder = built(&pcode, &options);
        let count = written(&builder, &pcode, (0, 0)).expect("count");
        let site = at((2, 2));
        assert_eq!(
            builder.loop_writer_binding_name(&reg(R3), site),
            None,
            "no write of the loop is proven loop-carried"
        );
        assert_eq!(
            builder.loop_head_web_binding_name(site, &reg(R3)),
            Some(count)
        );
    }

    #[test]
    fn a_value_a_call_replaces_does_not_reach_the_loop_variable() {
        let options = arm32_options();
        for call in [PcodeOpcode::Call, PcodeOpcode::CallOther] {
            let pcode = count_in_a_caller_saved_register(Some(call));
            let mut builder = built(&pcode, &options);
            assert_eq!(
                builder.loop_head_web_binding_name(at((2, 2)), &reg(R3)),
                None,
                "{call:?}"
            );
        }
    }

    /// The next count is written and the loop may be left right after it: the
    /// code after the loop reads the same variable.
    #[test]
    fn a_write_before_a_mid_loop_exit_is_what_the_exit_reads() {
        let mut blocks = loop_head_blocks();
        blocks.truncate(1);
        blocks.extend([
            (
                vec![4, 2],
                vec![
                    not_positive(uniq(0x910, 1), reg(R8)),
                    branch_if(uniq(0x910, 1), to(4)),
                ],
            ),
            (
                vec![4, 3],
                vec![
                    copy(reg(R8), reg(R6)),
                    store(uniq(0x920, 4), reg(R8)),
                    copy(reg(R8), reg(R2)),
                    non_zero(uniq(0x930, 1), reg(R6)),
                    branch_if(uniq(0x930, 1), to(4)),
                ],
            ),
            (
                vec![1],
                vec![store(uniq(0x950, 4), Varnode::constant(2, 4)), jump(to(1))],
            ),
            (
                Vec::new(),
                vec![
                    store(uniq(0x940, 4), reg(R8)),
                    op(PcodeOpcode::Return, None, vec![Varnode::constant(0, 4)]),
                ],
            ),
        ]);
        let pcode = function(blocks);
        let options = arm32_options();
        let builder = built(&pcode, &options);
        let count = written(&builder, &pcode, (0, 0)).expect("count");
        assert_eq!(written(&builder, &pcode, (2, 2)), Some(count.clone()));
        let text = rendered(&pcode, &options);
        assert!(
            text.contains(&format!("*tmp_940 = {count};")),
            "the exit reads the loop variable:\n{text}"
        );
    }

    fn x86_options() -> MlilPreviewOptions {
        let mut options = arm32_options();
        options.calling_convention = CallingConvention::X86_32;
        options.format = "PE32".to_string();
        crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
        options
    }

    /// `pcode` with each register at a `from` offset moved to its `to` offset.
    fn with_registers(mut pcode: PcodeFunction, registers: &[(u64, u64)]) -> PcodeFunction {
        for op in pcode.blocks.iter_mut().flat_map(|block| &mut block.ops) {
            for vn in op.output.iter_mut().chain(op.inputs.iter_mut()) {
                if vn.space_id == RUST_SLEIGH_REGISTER_SPACE_ID
                    && let Some(&(_, to)) = registers.iter().find(|(from, _)| *from == vn.offset)
                {
                    vn.offset = to;
                }
            }
        }
        pcode
    }

    /// The borrowed counter in `ebx`, `esi` and `edi`.
    #[test]
    fn a_borrowed_x86_register_writes_the_loop_variable_too() {
        let (ebx, esi, edi) = (0x0c, 0x18, 0x1c);
        let pcode = with_registers(borrowed_counter_loop(), &[(R8, ebx), (R6, esi), (R2, edi)]);
        let options = x86_options();
        let builder = built(&pcode, &options);
        let count = written(&builder, &pcode, (0, 0)).expect("count");
        assert_eq!(written(&builder, &pcode, (11, 1)), Some(count));
    }

    /// `eax` is counted on one path. On the other it is borrowed, and only its
    /// second byte is written before the head reads all four.
    #[test]
    fn a_write_of_part_of_a_register_does_not_assign_the_whole_variable() {
        let byte = |offset: u64| Varnode {
            size: 1,
            ..reg(offset)
        };
        let (eax, ecx, edx) = (0x00, 0x04, 0x08);
        let mut blocks = loop_head_blocks();
        blocks.truncate(1);
        blocks[0].1[0].output = Some(reg(eax));
        let zero = Varnode::constant(0, 4);
        let is_zero = |flag: u64, value: Varnode| {
            let inputs = vec![value, zero.clone()];
            op(PcodeOpcode::IntEqual, Some(uniq(flag, 1)), inputs)
        };
        blocks.extend([
            (
                vec![6, 2],
                vec![is_zero(0x910, reg(eax)), branch_if(uniq(0x910, 1), to(6))],
            ),
            (
                vec![4, 3],
                vec![is_zero(0x930, reg(ecx)), branch_if(uniq(0x930, 1), to(4))],
            ),
            (
                vec![5],
                vec![
                    add(reg(eax), reg(eax), Varnode::constant(1, 4)),
                    jump(to(5)),
                ],
            ),
            (
                vec![5],
                vec![
                    copy(reg(eax), reg(ecx)),
                    store(uniq(0x920, 4), reg(eax)),
                    copy(byte(eax), byte(edx)),
                    copy(byte(eax + 1), byte(edx)),
                    jump(to(5)),
                ],
            ),
            (
                vec![1],
                vec![store(uniq(0x950, 4), Varnode::constant(1, 4)), jump(to(1))],
            ),
            (
                Vec::new(),
                vec![
                    store(uniq(0x960, 4), reg(eax)),
                    op(PcodeOpcode::Return, None, vec![Varnode::constant(0, 4)]),
                ],
            ),
        ]);
        let pcode = function(blocks);
        let options = x86_options();
        let builder = built(&pcode, &options);
        let count = written(&builder, &pcode, (0, 0)).expect("count");
        assert_ne!(written(&builder, &pcode, (4, 3)), Some(count.clone()));
        let text = rendered(&pcode, &options);
        assert!(
            !text.contains(&format!("{count} = dl;")),
            "one byte does not replace the variable:\n{text}"
        );
    }

    /// The one-byte register at `offset`, as a flag is.
    fn flag(offset: u64) -> Varnode {
        Varnode {
            size: 1,
            ..reg(offset)
        }
    }

    /// The flags of x86 `cmp ecx, esi`.
    fn compare_ecx_with_esi() -> Vec<PcodeOp> {
        let (ecx, esi) = (0x04, 0x18);
        let (cf, zf, sf, of) = (flag(0x200), flag(0x206), flag(0x207), flag(0x20b));
        let zero = Varnode::constant(0, 4);
        let compare = |opcode, output: Varnode| op(opcode, Some(output), vec![reg(ecx), reg(esi)]);
        vec![
            compare(PcodeOpcode::IntLess, cf),
            compare(PcodeOpcode::IntSBorrow, of),
            compare(PcodeOpcode::IntSub, uniq(0x940, 4)),
            op(
                PcodeOpcode::IntSLess,
                Some(sf),
                vec![uniq(0x940, 4), zero.clone()],
            ),
            op(PcodeOpcode::IntEqual, Some(zf), vec![uniq(0x940, 4), zero]),
        ]
    }

    /// The block after the `je`: what it does with the flags, then its branch.
    fn later_block(later: LaterBlock) -> Vec<PcodeOp> {
        let edx = 0x08;
        let (cf, sf, of) = (flag(0x200), flag(0x207), flag(0x20b));
        // A flag no instruction tests, as ARM's shifter carry mostly is.
        let spare = flag(0x208);
        let condition = uniq(0x950, 1);
        let differ = |sign: Varnode| {
            let flags = vec![sign, of.clone()];
            op(PcodeOpcode::IntNotEqual, Some(condition.clone()), flags)
        };
        let mut ops = match later {
            LaterBlock::Tests => vec![differ(sf)],
            LaterBlock::TestsACopy => vec![copy(spare.clone(), sf), differ(spare)],
            LaterBlock::CopiesOnly => {
                vec![copy(spare, cf), not_positive(condition.clone(), reg(edx))]
            }
        };
        ops.push(branch_if(condition, to(6)));
        ops
    }

    /// A count in `ecx`: `dec ecx` in one block, then `cmp ecx, esi; je` and,
    /// in the next, `jl`, which computes the compare again. `ecx` takes `edx`
    /// before the `je` or between the two branches.
    fn compare_read_again_by_a_later_branch(
        write_in_later_block: bool,
        later: LaterBlock,
    ) -> PcodeFunction {
        let (ecx, edx) = (0x04, 0x08);
        let mut tested = compare_ecx_with_esi();
        let mut after = later_block(later);
        let write = copy(reg(ecx), reg(edx));
        if write_in_later_block {
            after.insert(0, write);
        } else {
            tested.push(write);
        }
        tested.push(branch_if(flag(0x206), to(6)));

        let mut blocks = loop_head_blocks();
        blocks.truncate(1);
        blocks[0].1[0].output = Some(reg(ecx));
        blocks.extend([
            (
                vec![6, 2],
                vec![
                    not_positive(uniq(0x910, 1), reg(ecx)),
                    branch_if(uniq(0x910, 1), to(6)),
                ],
            ),
            // One way round goes from the `dec` to the latch, so that the
            // count it writes is the loop's variable.
            (
                vec![5, 3],
                vec![
                    add(reg(ecx), reg(ecx), Varnode::constant(0xffff_ffff, 4)),
                    not_positive(uniq(0x920, 1), reg(edx)),
                    branch_if(uniq(0x920, 1), to(5)),
                ],
            ),
            (vec![6, 4], tested),
            (vec![6, 5], after),
            (
                vec![1],
                vec![store(uniq(0x960, 4), Varnode::constant(1, 4)), jump(to(1))],
            ),
            (
                Vec::new(),
                vec![
                    store(uniq(0x970, 4), reg(ecx)),
                    op(PcodeOpcode::Return, None, vec![Varnode::constant(0, 4)]),
                ],
            ),
        ]);
        let mut pcode = function(blocks);
        // The flags are set by one instruction.
        let address = pcode.blocks[3].ops[0].address;
        for op in &mut pcode.blocks[3].ops[1..5] {
            op.address = address;
        }
        pcode
    }

    /// What the block after the `je` does with the flags of the `cmp`.
    #[derive(Debug, Clone, Copy)]
    enum LaterBlock {
        /// The `jl` tests them.
        Tests,
        /// They are tested through a copy.
        TestsACopy,
        /// One is copied and the copy is never read.
        CopiesOnly,
    }

    /// The write of `ecx` in `compare_read_again_by_a_later_branch`.
    fn ecx_write(write_in_later_block: bool) -> (usize, usize) {
        if write_in_later_block { (4, 0) } else { (3, 5) }
    }

    /// The names the later branch reads, its block lowered in the given order,
    /// with the count's name and the name the write of `ecx` assigns.
    fn later_branch_reads(
        pcode: &PcodeFunction,
        options: &MlilPreviewOptions,
        write: (usize, usize),
        branch_first: bool,
    ) -> (Vec<String>, String, String) {
        let mut builder = PreviewBuilder::new_with_binary(pcode, options, None, None);
        builder.run_incremental_heritage().expect("heritage");
        builder.prime_call_result_bindings();
        builder.prepare_ssa_emission();
        assert!(builder.prepare_join_web_emission(), "join web plan");
        builder.plan_exact_call_argument_merges();
        for block in &pcode.blocks[..4] {
            builder.lower_block_stmts(block).expect("an earlier block");
        }
        let early = branch_first.then(|| builder.lower_cbranch_condition_for_block(4));
        builder
            .lower_block_stmts(&pcode.blocks[4])
            .expect("block 4");
        let (_, cond) = early
            .unwrap_or_else(|| builder.lower_cbranch_condition_for_block(4))
            .expect("the later branch");
        let mut read = Vec::new();
        names(&cond, &mut read);
        let count = written(&builder, pcode, (0, 0)).expect("count");
        let moved = assigned(&builder, pcode, write).expect("the write is emitted");
        (read, count, moved)
    }

    /// The `jl` computes `cmp ecx, esi` again, so `ecx` must still hold what
    /// the `cmp` read: its next value may not take the count's variable.
    #[test]
    fn a_compare_a_later_block_reads_keeps_the_count_it_tested() {
        let (ecx, edx, esi) = (0x04, 0x08, 0x18);
        for (write_in_later_block, later) in [false, true]
            .into_iter()
            .flat_map(|write| [(write, LaterBlock::Tests), (write, LaterBlock::TestsACopy)])
        {
            let pcode = compare_read_again_by_a_later_branch(write_in_later_block, later);
            // The same in ARM's registers, its NG, ZR, CY, OV and shifter carry
            // the flags.
            let (ng, zr, cy, ov, spare) = (0x60, 0x61, 0x62, 0x63, 0x68);
            let flags = [
                (0x207, ng),
                (0x206, zr),
                (0x200, cy),
                (0x20b, ov),
                (0x208, spare),
            ];
            let registers = [(ecx, R8), (edx, R2), (esi, R6)];
            let arm = with_registers(pcode.clone(), &[&registers[..], &flags[..]].concat());
            for (pcode, options) in [(pcode, x86_options()), (arm, arm32_options())] {
                for branch_first in [false, true] {
                    let write = ecx_write(write_in_later_block);
                    let (read, count, moved) =
                        later_branch_reads(&pcode, &options, write, branch_first);
                    let text = rendered(&pcode, &options);
                    assert!(
                        moved != count && !read.contains(&moved),
                        "later block {write_in_later_block} {later:?}, branch first {branch_first}: \
                         reads {read:?}, count {count}, moved {moved}\n{text}"
                    );
                }
            }
        }
    }

    /// A later block that copies a flag nothing tests computes nothing again, so
    /// the write is still the count's next value.
    #[test]
    fn a_write_no_later_block_looks_behind_takes_the_loop_variable() {
        let options = x86_options();
        for write_in_later_block in [false, true] {
            let pcode =
                compare_read_again_by_a_later_branch(write_in_later_block, LaterBlock::CopiesOnly);
            let builder = built(&pcode, &options);
            let count = written(&builder, &pcode, (0, 0)).expect("count");
            let write = ecx_write(write_in_later_block);
            assert_eq!(
                assigned(&builder, &pcode, write),
                Some(count),
                "later block {write_in_later_block}\n{}",
                rendered(&pcode, &options)
            );
        }
    }

    /// An accepted structuring fork's statements keep their names, so reads
    /// lowered later can rely on them.
    #[test]
    fn a_committed_fork_keeps_the_names_its_statements_assign() {
        use fission_midend_structuring::StructuringHost;
        let pcode = borrowed_counter_loop();
        let options = arm32_options();
        let mut builder = PreviewBuilder::new_with_binary(&pcode, &options, None, None);
        builder
            .lower_isolated(|fork| fork.lower_block_stmts(&pcode.blocks[5]).map(Some))
            .expect("lower")
            .expect("accepted");
        let save = MaterializedVarnodeKey::new(&reg(R8), &pcode.blocks[5].ops[0]);
        assert!(builder.ssa_emission.assigned_names.contains_key(&save));
    }
}
