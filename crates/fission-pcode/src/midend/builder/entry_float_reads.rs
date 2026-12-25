//! Reads of the value a floating-point argument register holds on entry.
//!
//! A float argument cannot be named `param_N` here. Where the ABI counts
//! float and integer registers separately, its place in the signature is known
//! only once the integer formals are settled; where the two share their slots,
//! the integer side may already hold the slot. What the p-code does settle
//! here is which reads still see the caller's value and whether they use it as
//! a number or as a bit pattern. Each kind gets one variable that nothing
//! assigns, with [`NirBindingOrigin::EntryFloatRegister`] saying where it
//! came from; the entry-parameter pass turns those into formals.
//!
//! Keeping the hardware name instead would merge the argument with whatever
//! the function later writes to the same register, and no later pass can tell
//! from the name whether the value was the caller's.

use super::*;

/// What lowering needs to know about one scalar view of the float bank.
#[derive(Debug)]
pub(crate) struct EntryFloatRegister {
    name: String,
    bits: u32,
    position: usize,
    /// Per p-code block: whether some path from the entry to its start
    /// writes the register or makes a call.
    replaced_before: Vec<bool>,
}

/// How deep a copy into an instruction-local temporary is followed.
const TEMPORARY_COPY_DEPTH: u32 = 4;

impl<'a> PreviewBuilder<'a> {
    /// The variable for a read of `vn` that no path has replaced since the
    /// entry; `None` for every other read.
    pub(super) fn entry_float_register_read(&mut self, vn: &Varnode) -> Option<PreHirExpr> {
        let site = self.current_lowering_site?;
        let block_idx = self.pcode_block_idx(site.block_idx);
        let register = self.unreplaced_entry_float_register(vn, block_idx, site.op_idx)?;
        let ops = &self.pcode.blocks[block_idx].ops;
        let as_bits = match ops.get(site.op_idx) {
            Some(op) if is_self_cancelling(op) => return None,
            Some(op) => self.reads_as_bits(ops, site.op_idx, op, vn, TEMPORARY_COPY_DEPTH),
            None => false,
        };
        Some(self.entry_float_variable(&register, as_bits))
    }

    /// The float argument a value returned in a float register still is, when
    /// the write at `def_idx` ends a chain of whole copies of it, through
    /// integer registers too (`dmfc1`, `dmtc1`), with no call or branch on the
    /// way. The bits end in a float register, so the number is what returns.
    ///
    /// Only in a function of one block: the return type comes from every value
    /// returned, and naming the number on one path of several would make C
    /// convert it where the others return integers.
    pub(in crate::midend::builder) fn entry_float_value_returned(
        &mut self,
        block: &crate::pcode::PcodeBasicBlock,
        block_idx: usize,
        def_idx: usize,
    ) -> Option<PreHirExpr> {
        if self.pcode.blocks.len() != 1 {
            return None;
        }
        let ops = block.ops.get(..=def_idx)?;
        let returned = ops[def_idx].output.as_ref()?;
        let in_float_register = self
            .sla_hw_name(returned.offset, returned.size)
            .is_some_and(|name| self.float_bank_abi().is_float_register(&name));
        // A branch inside the block guards a conditional move.
        if !in_float_register || ops.iter().any(|op| op.opcode == PcodeOpcode::CBranch) {
            return None;
        }
        let mut source = whole_copy_source(&ops[def_idx])?.clone();
        let mut at = def_idx;
        while let Some(prior) = ops[..at]
            .iter()
            .rposition(|op| replaces_register(op, &source))
        {
            if ops[prior].output.as_ref() != Some(&source) {
                return None;
            }
            source = whole_copy_source(&ops[prior])?.clone();
            at = prior;
        }
        let register = self.unreplaced_entry_float_register(&source, block_idx, at)?;
        Some(self.entry_float_variable(&register, false))
    }

    /// The float argument register `vn` names, if nothing has replaced its
    /// value on any path from the entry to `op_idx` of `block_idx`.
    fn unreplaced_entry_float_register(
        &self,
        vn: &Varnode,
        block_idx: usize,
        op_idx: usize,
    ) -> Option<std::rc::Rc<EntryFloatRegister>> {
        if vn.is_constant
            || !is_register_space_id(vn.space_id)
            || !matches!(vn.size, 2 | 4 | 8)
            || self.suppress_entry_register_params
        {
            return None;
        }
        let register = self.entry_float_register(vn)?;
        if *register.replaced_before.get(block_idx)? {
            return None;
        }
        let ops = &self.pcode.blocks[block_idx].ops;
        if ops[..op_idx.min(ops.len())]
            .iter()
            .any(|op| replaces_register(op, vn))
        {
            return None;
        }
        Some(register)
    }

    /// The variable holding the entry value of `register`, as a number or as
    /// its bit pattern.
    fn entry_float_variable(&mut self, register: &EntryFloatRegister, as_bits: bool) -> PreHirExpr {
        let (name, ty) = if as_bits {
            (
                format!("in_{}_bits", register.name),
                NirType::Int {
                    bits: register.bits,
                    signed: false,
                },
            )
        } else {
            (
                format!("in_{}", register.name),
                NirType::Float {
                    bits: register.bits,
                },
            )
        };
        self.temps
            .entry(name.clone())
            .or_insert_with(|| PreHirBinding {
                name: name.clone(),
                ty,
                surface_type_name: None,
                origin: Some(NirBindingOrigin::EntryFloatRegister {
                    position: register.position,
                    bits: register.bits,
                }),
                initializer: None,
            });
        PreHirExpr::Var(name)
    }

    /// The entry value of the low `width` bytes that a `SubPiece` takes out of
    /// a whole float argument register, as `movd` and `movq` do. It is
    /// returned as it is: the variable already has the lane's width, and a
    /// cast would convert a float-typed value.
    pub(in crate::midend) fn entry_float_lane_read(
        &mut self,
        wide: &Varnode,
        width: u32,
        byte_offset: i64,
    ) -> Option<PreHirExpr> {
        // A narrower register is read whole and then cut.
        if wide.size <= 8 || width > wide.size || byte_offset != 0 {
            return None;
        }
        let low = if self.options.is_big_endian {
            wide.size - width
        } else {
            0
        };
        self.entry_float_register_read(&Varnode {
            space_id: wide.space_id,
            offset: wide.offset + u64::from(low),
            size: width,
            is_constant: false,
            constant_val: 0,
        })
    }

    /// The type of `expr` when it is the variable of a float argument's entry
    /// value, which `expr_type` does not know.
    pub(super) fn entry_float_value_type(&self, expr: &PreHirExpr) -> Option<NirType> {
        let PreHirExpr::Var(name) = expr else {
            return None;
        };
        let binding = self.temps.get(name)?;
        matches!(
            binding.origin,
            Some(NirBindingOrigin::EntryFloatRegister { .. })
        )
        .then(|| binding.ty.clone())
    }

    fn float_bank_abi(&self) -> fission_midend_core::AbiState {
        fission_midend_core::AbiState::new_with_cspec(
            self.options.calling_convention,
            self.options.is_64bit,
            self.options.pointer_size,
            0,
            self.options.cspec_param_offsets.clone(),
            None,
            None,
        )
        .with_float_params(
            self.options.cspec_float_param_offsets.clone(),
            self.options.cspec_float_shares_int_slots,
        )
        .with_float_param_regs(self.options.cspec_float_param_regs.clone())
    }

    fn entry_float_register(&self, vn: &Varnode) -> Option<std::rc::Rc<EntryFloatRegister>> {
        let key = (vn.offset, vn.size);
        if let Some(known) = self.entry_float_registers.borrow().get(&key) {
            return known.clone();
        }
        let found = self
            .float_argument_register(vn)
            .map(|(name, bits, position)| {
                std::rc::Rc::new(EntryFloatRegister {
                    name,
                    bits,
                    position,
                    replaced_before: self.blocks_reached_after_replacing(vn),
                })
            });
        self.entry_float_registers
            .borrow_mut()
            .insert(key, found.clone());
        found
    }

    /// The variable name, width and position of the float argument `vn` reads.
    /// A register of an independent bank is read at its own width. Where float
    /// and integer registers share their slots, the slot is the position, and
    /// a narrower value is the low-order part of the slot's register.
    fn float_argument_register(&self, vn: &Varnode) -> Option<(String, u32, usize)> {
        let abi = self.float_bank_abi();
        let bits = vn.size * 8;
        let name = self
            .sla_hw_name(vn.offset, vn.size)
            .map(|name| name.to_ascii_lowercase());
        if abi.float_shares_int_slots {
            let slot =
                abi.shared_float_param_slot(vn.offset, vn.size, self.options.is_big_endian)?;
            let aliases = abi.cspec_float_param_regs.as_deref()?.get(slot)?;
            // A part with no register of its own is named after the whole one
            // (`f12`), so its width goes into the variable's name.
            let named_at_this_width = name.filter(|name| {
                aliases
                    .iter()
                    .any(|alias| alias.bits == bits && alias.name.eq_ignore_ascii_case(name))
            });
            let name = match named_at_this_width {
                Some(name) => name,
                None => format!("{}_{bits}", aliases.first()?.name.to_ascii_lowercase()),
            };
            return Some((name, bits, slot));
        }
        let name = name?;
        let carrier = abi.independent_float_param_carrier_for_name(&name)?;
        let positions = abi.independent_float_bank_positions(&name)?;
        (carrier.bits == bits).then_some((name, bits, positions.start))
    }

    /// Blocks some path enters with `vn` already written or behind a call.
    fn blocks_reached_after_replacing(&self, vn: &Varnode) -> Vec<bool> {
        let blocks = &self.pcode.blocks;
        let mut reached = vec![false; blocks.len()];
        let mut work: Vec<usize> = (0..blocks.len())
            .filter(|&block| blocks[block].ops.iter().any(|op| replaces_register(op, vn)))
            .collect();
        while let Some(block) = work.pop() {
            for &successor in &self.heritage_successors[block] {
                if !std::mem::replace(&mut reached[successor], true) {
                    work.push(successor);
                }
            }
        }
        reached
    }

    /// Whether `op` uses the bits of `vn` rather than its value: it computes
    /// with them as an integer, or moves them out of the float registers.
    fn reads_as_bits(
        &self,
        ops: &[PcodeOp],
        op_idx: usize,
        op: &PcodeOp,
        vn: &Varnode,
        depth: u32,
    ) -> bool {
        match op.opcode {
            // A lane taken out of the whole register moves as a copy does.
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::SubPiece
                if op.opcode != PcodeOpcode::SubPiece
                    || op
                        .inputs
                        .iter()
                        .all(|input| VarnodeKey::from(input) != VarnodeKey::from(vn)) =>
            {
                let Some(output) = op.output.as_ref() else {
                    return false;
                };
                if is_register_space_id(output.space_id) {
                    return !self
                        .sla_hw_name(output.offset, output.size)
                        .is_some_and(|name| self.float_bank_abi().is_float_register(&name));
                }
                // A temporary lives within its instruction.
                depth > 0
                    && is_unique_space_id(output.space_id)
                    && ops
                        .iter()
                        .enumerate()
                        .skip(op_idx + 1)
                        .take_while(|(_, later)| later.address == op.address)
                        .any(|(later_idx, later)| {
                            later
                                .inputs
                                .iter()
                                .any(|input| VarnodeKey::from(input) == VarnodeKey::from(output))
                                && self.reads_as_bits(ops, later_idx, later, output, depth - 1)
                        })
            }
            PcodeOpcode::Store
            | PcodeOpcode::Call
            | PcodeOpcode::CallInd
            | PcodeOpcode::CallOther
            | PcodeOpcode::Return
            | PcodeOpcode::MultiEqual
            | PcodeOpcode::Indirect => false,
            opcode if is_float_operation(opcode) => false,
            // A lane of a wider register read on its way elsewhere.
            _ => op
                .inputs
                .iter()
                .any(|input| VarnodeKey::from(input) == VarnodeKey::from(vn)),
        }
    }
}

fn is_float_operation(opcode: PcodeOpcode) -> bool {
    matches!(
        opcode,
        PcodeOpcode::FloatEqual
            | PcodeOpcode::FloatNotEqual
            | PcodeOpcode::FloatLess
            | PcodeOpcode::FloatLessEqual
            | PcodeOpcode::FloatNan
            | PcodeOpcode::FloatAdd
            | PcodeOpcode::FloatDiv
            | PcodeOpcode::FloatMult
            | PcodeOpcode::FloatSub
            | PcodeOpcode::FloatNeg
            | PcodeOpcode::FloatAbs
            | PcodeOpcode::FloatSqrt
            | PcodeOpcode::FloatFloat2Float
            | PcodeOpcode::FloatTrunc
            | PcodeOpcode::FloatCeil
            | PcodeOpcode::FloatFloor
            | PcodeOpcode::FloatRound
    )
}

fn replaces_register(op: &PcodeOp, vn: &Varnode) -> bool {
    matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd)
        || op.output.as_ref().is_some_and(|output| {
            is_register_space_id(output.space_id)
                && output.offset < vn.offset + u64::from(vn.size)
                && vn.offset < output.offset + u64::from(output.size)
        })
}

/// What a `Copy` that moves its whole input reads.
fn whole_copy_source(op: &PcodeOp) -> Option<&Varnode> {
    let output = op.output.as_ref()?;
    (op.opcode == PcodeOpcode::Copy)
        .then(|| op.inputs.first())
        .flatten()
        .filter(|input| input.size == output.size)
}

/// `x ^ x`, `x - x` and `x == x` make a constant out of any register; they
/// are no evidence that it held an argument.
fn is_self_cancelling(op: &PcodeOp) -> bool {
    matches!(
        op.opcode,
        PcodeOpcode::IntXor
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntEqual
            | PcodeOpcode::IntNotEqual
    ) && matches!(op.inputs.as_slice(), [lhs, rhs] if VarnodeKey::from(lhs) == VarnodeKey::from(rhs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::midend::cspec::test_maps::sync_preview_cspec;
    use fission_pcode_ir::space::UNIQUE_SPACE_ID;

    fn options(calling_convention: CallingConvention) -> MlilPreviewOptions {
        let mut options = MlilPreviewOptions {
            calling_convention,
            is_64bit: true,
            pointer_size: 8,
            format: if calling_convention == CallingConvention::WindowsX64 {
                "PE".into()
            } else {
                "ELF64".into()
            },
            ..Default::default()
        };
        sync_preview_cspec(&mut options);
        options
    }

    fn varnode(space_id: u64, offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn reg(offset: u64, size: u32) -> Varnode {
        varnode(REGISTER_SPACE_ID, offset, size)
    }

    fn op(opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
        PcodeOp {
            seq_num: 0,
            address: 0x1000,
            opcode,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    fn address_of(block: usize) -> u64 {
        0x1000 + 0x10 * block as u64
    }

    /// Blocks given as their successors and operations. The builder reads the
    /// CFG off the terminators, so each block gets the branch that makes it:
    /// the first of two successors is the taken one, the second must follow.
    fn function(blocks: Vec<(Vec<usize>, Vec<PcodeOp>)>) -> PcodeFunction {
        PcodeFunction {
            blocks: blocks
                .into_iter()
                .enumerate()
                .map(|(index, (successors, mut ops))| {
                    let target = |block: usize| Varnode::constant(address_of(block) as i64, 8);
                    match successors.as_slice() {
                        [taken, next] => {
                            assert_eq!(*next, index + 1);
                            ops.push(op(
                                PcodeOpcode::CBranch,
                                None,
                                vec![target(*taken), reg(0x18, 1)],
                            ));
                        }
                        [only] => ops.push(op(PcodeOpcode::Branch, None, vec![target(*only)])),
                        _ => {}
                    }
                    crate::pcode::PcodeBasicBlock {
                        index: index as u32,
                        start_address: address_of(index),
                        successors: successors.iter().map(|&block| block as u32).collect(),
                        ops,
                    }
                })
                .collect(),
        }
    }

    /// The name and type of the variable a read at `site` gets, if any.
    fn read_at(
        pcode: &PcodeFunction,
        options: &MlilPreviewOptions,
        (block_idx, op_idx): (usize, usize),
    ) -> Option<(String, NirType)> {
        let mut builder = PreviewBuilder::new(pcode, options, None);
        let vn = pcode.blocks[block_idx].ops[op_idx].inputs[0].clone();
        let read = builder.with_lowering_site(LoweringSite { block_idx, op_idx }, |builder| {
            builder.entry_float_register_read(&vn)
        })?;
        let PreHirExpr::Var(name) = read else {
            panic!("not a variable: {read:?}");
        };
        let ty = builder.temps[&name].ty.clone();
        Some((name, ty))
    }

    const FLOAT: NirType = NirType::Float { bits: 32 };
    const UINT: NirType = NirType::Int {
        bits: 32,
        signed: false,
    };

    /// x86-64 `xmm0` / `xmm1` and a general-purpose register.
    fn sysv() -> (MlilPreviewOptions, u64, u64, u64) {
        let options = options(CallingConvention::SystemVAmd64);
        let bank = options.cspec_float_param_offsets.clone().expect("a bank");
        (options, bank[0], bank[1], 0x18)
    }

    #[test]
    fn the_operation_says_whether_the_bits_or_the_number_is_read() {
        let (options, xmm0, xmm1, rbx) = sysv();
        let pcode = function(vec![(
            vec![],
            vec![
                op(
                    PcodeOpcode::FloatNeg,
                    Some(reg(xmm1, 4)),
                    vec![reg(xmm0, 4)],
                ),
                op(PcodeOpcode::Copy, Some(reg(xmm1, 4)), vec![reg(xmm0, 4)]),
                op(PcodeOpcode::Copy, Some(reg(rbx, 4)), vec![reg(xmm0, 4)]),
                op(
                    PcodeOpcode::IntAnd,
                    Some(reg(xmm1, 4)),
                    vec![reg(xmm0, 4), Varnode::constant(0x7fff_ffff, 4)],
                ),
            ],
        )]);
        let value = Some(("in_xmm0_da".to_string(), FLOAT));
        let bits = Some(("in_xmm0_da_bits".to_string(), UINT));
        assert_eq!(read_at(&pcode, &options, (0, 0)), value);
        assert_eq!(read_at(&pcode, &options, (0, 1)), value);
        assert_eq!(read_at(&pcode, &options, (0, 2)), bits);
        assert_eq!(read_at(&pcode, &options, (0, 3)), bits);
    }

    #[test]
    fn a_copy_through_a_temporary_is_read_the_way_the_temporary_is() {
        let (options, xmm0, _, rbx) = sysv();
        let temporary = varnode(UNIQUE_SPACE_ID, 0x100, 4);
        let copied_to = |sink| {
            function(vec![(
                vec![],
                vec![
                    op(
                        PcodeOpcode::Copy,
                        Some(temporary.clone()),
                        vec![reg(xmm0, 4)],
                    ),
                    op(PcodeOpcode::Copy, Some(sink), vec![temporary.clone()]),
                ],
            )])
        };
        let ty = |pcode| read_at(&pcode, &options, (0, 0)).map(|(_, ty)| ty);
        assert_eq!(ty(copied_to(reg(rbx, 4))), Some(UINT));
        assert_eq!(ty(copied_to(reg(xmm0, 4))), Some(FLOAT));
    }

    #[test]
    fn a_register_written_or_clobbered_on_some_path_is_not_the_argument() {
        let (options, xmm0, xmm1, _) = sysv();
        let read = || {
            op(
                PcodeOpcode::FloatNeg,
                Some(reg(xmm1, 4)),
                vec![reg(xmm0, 4)],
            )
        };
        let diamond = |arm: Option<PcodeOp>| {
            function(vec![
                (vec![2, 1], vec![]),
                (vec![3], vec![]),
                (vec![3], arm.into_iter().collect()),
                (vec![], vec![read()]),
            ])
        };
        assert!(read_at(&diamond(None), &options, (3, 0)).is_some());
        // A write to a register the read does not overlap changes nothing.
        let elsewhere = op(
            PcodeOpcode::Copy,
            Some(reg(xmm1, 8)),
            vec![Varnode::constant(0, 8)],
        );
        assert!(read_at(&diamond(Some(elsewhere)), &options, (3, 0)).is_some());
        // The write need not have the width of the read.
        let wider = op(
            PcodeOpcode::Copy,
            Some(reg(xmm0, 8)),
            vec![Varnode::constant(0, 8)],
        );
        assert!(read_at(&diamond(Some(wider)), &options, (3, 0)).is_none());
        let call = op(PcodeOpcode::Call, None, vec![Varnode::constant(0x2000, 8)]);
        assert!(read_at(&diamond(Some(call)), &options, (3, 0)).is_none());
    }

    /// The first iteration reads the argument, the second one what the first
    /// left behind.
    #[test]
    fn a_register_the_loop_updates_is_not_the_argument() {
        let (options, xmm0, _, _) = sysv();
        let update = op(
            PcodeOpcode::FloatNeg,
            Some(reg(xmm0, 4)),
            vec![reg(xmm0, 4)],
        );
        let pcode = function(vec![
            (vec![1], vec![]),
            (vec![1, 2], vec![update]),
            (vec![], vec![]),
        ]);
        assert!(read_at(&pcode, &options, (1, 0)).is_none());
    }

    #[test]
    fn a_zeroing_idiom_is_no_evidence_of_an_argument() {
        let (options, xmm0, _, _) = sysv();
        let pcode = function(vec![(
            vec![],
            vec![op(
                PcodeOpcode::IntXor,
                Some(reg(xmm0, 4)),
                vec![reg(xmm0, 4), reg(xmm0, 4)],
            )],
        )]);
        assert!(read_at(&pcode, &options, (0, 0)).is_none());
    }

    /// A store writes the register's bytes, so its type follows the argument.
    /// Typed by its size alone, a pointer another access made an integer's
    /// converted the value (`((ulonglong *)d)[i] = x`).
    #[test]
    fn a_stored_argument_gives_the_store_its_type() {
        for calling_convention in [
            CallingConvention::WindowsX64,
            CallingConvention::SystemVAmd64,
        ] {
            let options = options(calling_convention);
            let xmm0 = options.cspec_float_param_offsets.clone().expect("a bank")[0];
            let value = varnode(UNIQUE_SPACE_ID, 0x200, 8);
            let pcode = function(vec![(
                vec![],
                vec![
                    op(PcodeOpcode::Copy, Some(value.clone()), vec![reg(xmm0, 8)]),
                    op(
                        PcodeOpcode::Store,
                        None,
                        vec![Varnode::constant(3, 4), reg(0x08, 8), value],
                    ),
                ],
            )]);
            let mut builder = PreviewBuilder::new(&pcode, &options, None);
            let statements = builder
                .lower_block_stmts(&pcode.blocks[0])
                .expect("lowering");
            let stored = statements.iter().find_map(|statement| match statement {
                PreHirStmt::Assign {
                    lhs: PreHirLValue::Deref { ty, .. },
                    ..
                } => Some(ty.clone()),
                _ => None,
            });
            assert_eq!(stored, Some(NirType::Float { bits: 64 }), "{statements:?}");
        }
    }

    fn negation(offset: u64, size: u32) -> PcodeFunction {
        function(vec![(
            vec![],
            vec![op(
                PcodeOpcode::FloatNeg,
                Some(reg(offset, size)),
                vec![reg(offset, size)],
            )],
        )])
    }

    /// Outside the argument registers there is nothing to name.
    #[test]
    fn only_an_argument_register_is_read_this_way() {
        let (sysv, xmm0, xmm1, _) = sysv();
        assert!(read_at(&negation(xmm0, 4), &sysv, (0, 0)).is_some());
        let xmm8 = xmm0 + 8 * (xmm1 - xmm0);
        assert!(read_at(&negation(xmm8, 4), &sysv, (0, 0)).is_none());
    }

    /// The name, bank position and width of the variable the first read of
    /// `pcode` gets, if it is an entry value.
    fn formal_at(
        pcode: &PcodeFunction,
        options: &MlilPreviewOptions,
    ) -> Option<(String, usize, u32)> {
        let mut builder = PreviewBuilder::new(pcode, options, None);
        let vn = pcode.blocks[0].ops[0].inputs[0].clone();
        let site = LoweringSite {
            block_idx: 0,
            op_idx: 0,
        };
        let PreHirExpr::Var(name) =
            builder.with_lowering_site(site, |builder| builder.entry_float_register_read(&vn))?
        else {
            panic!("not a variable");
        };
        let Some(NirBindingOrigin::EntryFloatRegister { position, bits }) =
            builder.temps[&name].origin
        else {
            panic!("{name} is not an entry value");
        };
        Some((name, position, bits))
    }

    fn formal(name: &str, position: usize, bits: u32) -> Option<(String, usize, u32)> {
        Some((name.to_string(), position, bits))
    }

    /// Where the two banks share their slots, the read is the argument of the
    /// slot its register belongs to, at the width read.
    #[test]
    fn a_shared_slot_read_is_the_argument_of_its_slot() {
        let windows = options(CallingConvention::WindowsX64);
        let bank = windows.cspec_float_param_offsets.clone().expect("a bank");
        let stride = bank[1] - bank[0];
        assert_eq!(
            formal_at(&negation(bank[0], 8), &windows),
            formal("in_xmm0_qa", 0, 64)
        );
        assert_eq!(
            formal_at(&negation(bank[1], 4), &windows),
            formal("in_xmm1_da", 1, 32)
        );
        // Upper lanes and the registers past the four slots are not arguments.
        assert_eq!(formal_at(&negation(bank[1] + 4, 4), &windows), None);
        assert_eq!(formal_at(&negation(bank[3] + stride, 8), &windows), None);
    }

    fn mips64(is_big_endian: bool) -> MlilPreviewOptions {
        let mut options = MlilPreviewOptions {
            calling_convention: CallingConvention::Mips64,
            is_64bit: true,
            pointer_size: 8,
            format: "ELF64".into(),
            is_big_endian,
            ..Default::default()
        };
        sync_preview_cspec(&mut options);
        options
    }

    /// A single-precision argument is the low-order word of its 64-bit
    /// register: the first bytes on a little-endian target, the last on a
    /// big-endian one.
    #[test]
    fn a_narrower_shared_slot_read_is_the_low_order_part_of_the_register() {
        for big_endian in [false, true] {
            let options = mips64(big_endian);
            let f13 = options.cspec_float_param_offsets.clone().expect("a bank")[1];
            let (low, high) = if big_endian {
                (f13 + 4, f13)
            } else {
                (f13, f13 + 4)
            };
            assert_eq!(
                formal_at(&negation(low, 4), &options),
                formal("in_f13_32", 1, 32),
                "big endian: {big_endian}"
            );
            assert_eq!(formal_at(&negation(high, 4), &options), None);
            assert_eq!(
                formal_at(&negation(f13, 8), &options),
                formal("in_f13", 1, 64)
            );
        }
    }

    /// `dmfc1 $4, $f12; jr $ra; dmtc1 $4, $f0` hands the argument back. The
    /// bits pass through an integer register but leave in a float one, so the
    /// number is returned, not its bit pattern.
    #[test]
    fn an_argument_returned_through_an_integer_register_is_returned_as_the_number() {
        let options = mips64(true);
        let f12 = options.cspec_float_param_offsets.clone().expect("a bank")[0];
        let f0 = f12 - 12 * 8;
        let (a0, ra, pc) = (reg(0x20, 8), reg(0xf8, 8), reg(0x100, 8));
        let pcode = function(vec![(
            vec![],
            vec![
                op(PcodeOpcode::Copy, Some(a0.clone()), vec![reg(f12, 8)]),
                op(PcodeOpcode::Copy, Some(pc.clone()), vec![ra]),
                op(PcodeOpcode::Copy, Some(reg(f0, 8)), vec![a0]),
                op(PcodeOpcode::Return, None, vec![pc]),
            ],
        )]);
        let code = crate::midend::render_mlil_preview(&pcode, "same", 0x1000, &options)
            .expect("preview render");
        assert!(code.contains("double same(double a1)"), "{code}");
        assert!(code.contains("return a1;"), "{code}");
    }

    /// `mov.s $f24, $f12` keeps a float in the float registers; `mfc1` moves
    /// its bits out.
    #[test]
    fn a_move_between_shared_slot_float_registers_reads_the_value() {
        let options = mips64(true);
        let bank = options.cspec_float_param_offsets.clone().expect("a bank");
        let low_word_of_f12 = bank[0] + 4;
        let low_word_of_f24 = low_word_of_f12 + 12 * 8;
        let v0 = 0x10;
        let pcode = function(vec![(
            vec![],
            vec![
                op(
                    PcodeOpcode::Copy,
                    Some(reg(low_word_of_f24, 4)),
                    vec![reg(low_word_of_f12, 4)],
                ),
                op(
                    PcodeOpcode::IntSExt,
                    Some(reg(v0, 8)),
                    vec![reg(low_word_of_f12, 4)],
                ),
            ],
        )]);
        let value = Some(("in_f12_32".to_string(), FLOAT));
        let bits = Some(("in_f12_32_bits".to_string(), UINT));
        assert_eq!(read_at(&pcode, &options, (0, 0)), value);
        assert_eq!(read_at(&pcode, &options, (0, 1)), bits);
    }
    /// Nothing in the function assigns the argument, so the check that every
    /// read has a definition used to refuse the plan of the whole function,
    /// and unrelated registers lost the assignments their joins need.
    #[test]
    fn reading_a_float_argument_keeps_the_merges_of_other_registers() {
        let options = options(CallingConvention::SystemVAmd64);
        let (_, xmm0, _, _) = sysv();
        let r10 = reg(0x90, 8);
        let store = |address: i64, value: Varnode| {
            op(
                PcodeOpcode::Store,
                None,
                vec![
                    Varnode::constant(0, 8),
                    Varnode::constant(address, 8),
                    value,
                ],
            )
        };
        let set = |value: i64| {
            op(
                PcodeOpcode::Copy,
                Some(r10.clone()),
                vec![Varnode::constant(value, 8)],
            )
        };
        for stored in [Varnode::constant(7, 8), reg(xmm0, 8)] {
            let pcode = function(vec![
                (vec![2, 1], vec![store(0x3000, stored.clone())]),
                (vec![3], vec![set(1)]),
                (vec![3], vec![set(2)]),
                (
                    vec![],
                    vec![
                        store(0x3008, r10.clone()),
                        op(PcodeOpcode::Return, None, vec![Varnode::constant(0, 8)]),
                    ],
                ),
            ]);
            let mut builder = PreviewBuilder::new(&pcode, &options, None);
            builder.prepare_ssa_emission();
            assert!(
                builder
                    .ssa_emission
                    .storages
                    .iter()
                    .any(|storage| storage.offset == r10.offset),
                "storing {stored:?}: {:?}",
                builder.ssa_emission.storages
            );
        }
    }
}
