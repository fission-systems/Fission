use super::*;
use crate::midend::builder::LoweringSite;
use crate::midend::builder::join_web::JoinWebGraph;
use fission_midend_core::ir::{SsaOpSite, SsaValueDefinition, SsaValueId};
use std::collections::BTreeSet;

/// The value flow of one function's scalar SSA through its phis.
#[derive(Debug)]
pub(in crate::midend::builder) struct PhiFlow {
    /// The phis that take each value as an operand.
    consumers: rustc_hash::FxHashMap<SsaValueId, Vec<SsaValueId>>,
    /// The values some operation reads.
    read: rustc_hash::FxHashSet<SsaValueId>,
}

impl PhiFlow {
    fn new(ssa: &fission_midend_core::ir::NirScalarSsa) -> Self {
        let mut consumers: rustc_hash::FxHashMap<SsaValueId, Vec<SsaValueId>> = Default::default();
        for phi in ssa.phis.values().flatten() {
            for operand in &phi.operands {
                consumers.entry(operand.value).or_default().push(phi.output);
            }
        }
        let read = ssa
            .operation_inputs
            .values()
            .flatten()
            .map(|piece| piece.value)
            .collect();
        Self { consumers, read }
    }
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
    /// readers of that name must see. With no proven loop-carried write there,
    /// it is the one name the other writes of the value were emitted under,
    /// if claiming it is safe.
    fn loop_head_web_binding_name(
        &mut self,
        site: LoweringSite,
        output: &Varnode,
    ) -> Option<String> {
        let LoweringSite { block_idx, op_idx } = site;
        let value = self.phi_fed_register_write(site, output)?;
        let (head_phi, head) = self.read_loop_head_phi_fed_by(value, block_idx)?;
        let head_entry = LoweringSite {
            block_idx: head,
            op_idx: 0,
        };
        if !self.register_value_survives(site, head_entry, output) {
            return None;
        }
        self.loop_writer_binding_name(output, site).or_else(|| {
            self.sole_web_name(head_phi, value).filter(|name| {
                !self.cover_proves_existing_name_claim_interferes(block_idx, op_idx, output, name)
            })
        })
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

    /// The first phi `value` flows into, through any number of phis, that
    /// heads a loop holding `block_idx` and is itself read, with that head.
    fn read_loop_head_phi_fed_by(
        &self,
        value: SsaValueId,
        block_idx: usize,
    ) -> Option<(SsaValueId, usize)> {
        let flow = self
            .ssa_emission
            .phi_flow
            .get_or_init(|| PhiFlow::new(&self.scalar_ssa));
        let needed = self
            .phi_operand_values
            .get_or_init(|| Self::operands_of_needed_phis(&self.scalar_ssa));
        let is_read = |phi: &SsaValueId| flow.read.contains(phi) || needed.contains(phi);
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

    /// A call replaces a caller-saved register: the value written before it
    /// does not reach the loop head in that register.
    #[test]
    fn a_value_a_call_replaces_does_not_take_the_loop_variables_name() {
        let options = arm32_options();
        let pcode = borrowed_counter_loop();
        let builder = PreviewBuilder::new_with_binary(&pcode, &options, None, None);
        let head = at((1, 0));
        assert!(builder.register_value_survives(at((11, 1)), head, &reg(R8)));
        assert!(
            !builder.register_value_survives(at((5, 0)), head, &reg(R8)),
            "the next count overwrites the borrowed value"
        );

        let mut with_call = borrowed_counter_loop();
        let callee = Varnode::constant(0x2000, 8);
        let call = PcodeOp {
            seq_num: 100,
            address: 0x1071,
            ..op(PcodeOpcode::Call, None, vec![callee])
        };
        with_call.blocks[7].ops.insert(1, call);
        let builder = PreviewBuilder::new_with_binary(&with_call, &options, None, None);
        assert!(!builder.register_value_survives(at((4, 0)), head, &reg(R2)));
        assert!(
            builder.register_value_survives(at((11, 1)), head, &reg(R8)),
            "r8 is callee-saved"
        );
    }
}
