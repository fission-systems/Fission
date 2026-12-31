//! Reads of the value a floating-point argument register holds on entry.
//!
//! Where the ABI counts float and integer registers separately, a float
//! argument has no slot of its own in the integer-slot model, so the read
//! cannot be named `param_N` here: its place in the signature is known only
//! once the integer formals are settled. What the p-code does settle here is
//! which reads still see the caller's value and whether they use it as a
//! number or as a bit pattern. Each kind gets one variable that nothing
//! assigns, with [`NirBindingOrigin::EntryFloatRegister`] saying where it
//! came from; the entry-parameter pass turns those into formals.
//!
//! Keeping the hardware name instead would merge the argument with whatever
//! the function later writes to the same register.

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

/// What an instruction does with a number it copied out of a floating-point
/// register.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum CopiedFloatUse {
    /// A floating-point operation computes with it.
    Operand,
    /// It goes to another floating-point register or to memory, unchanged.
    Move,
}

/// How deep a copy into an instruction-local temporary is followed.
const TEMPORARY_COPY_DEPTH: u32 = 4;

impl<'a> PreviewBuilder<'a> {
    /// The variable for a read of `vn` that no path has replaced since the
    /// entry; `None` for every other read.
    pub(super) fn entry_float_register_read(&mut self, vn: &Varnode) -> Option<PreHirExpr> {
        if vn.is_constant
            || !is_register_space_id(vn.space_id)
            || !matches!(vn.size, 2 | 4 | 8)
            || self.suppress_entry_register_params
            || self.options.cspec_float_shares_int_slots
        {
            return None;
        }
        let site = self.current_lowering_site?;
        let register = self.entry_float_register(vn)?;
        let block_idx = self.pcode_block_idx(site.block_idx);
        if *register.replaced_before.get(block_idx)? {
            return None;
        }
        let ops = &self.pcode.blocks[block_idx].ops;
        if ops[..site.op_idx.min(ops.len())]
            .iter()
            .any(|op| replaces_register(op, vn))
        {
            return None;
        }
        let as_bits = match ops.get(site.op_idx) {
            Some(op) if is_self_cancelling(op) => return None,
            Some(op) => self.reads_as_bits(ops, site.op_idx, op, vn, TEMPORARY_COPY_DEPTH),
            None => false,
        };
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
        Some(PreHirExpr::Var(name))
    }

    pub(super) fn float_bank_abi(&self) -> fission_midend_core::AbiState {
        fission_midend_core::AbiState::new(
            self.options.calling_convention,
            self.options.is_64bit,
            self.options.pointer_size,
            0,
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
        let found = self.sla_hw_name(vn.offset, vn.size).and_then(|name| {
            let abi = self.float_bank_abi();
            let carrier = abi.independent_float_param_carrier_for_name(&name)?;
            let positions = abi.independent_float_bank_positions(&name)?;
            (carrier.bits == vn.size * 8).then(|| {
                std::rc::Rc::new(EntryFloatRegister {
                    name: name.to_ascii_lowercase(),
                    bits: carrier.bits,
                    position: positions.start,
                    replaced_before: self.blocks_reached_after_replacing(vn),
                })
            })
        });
        self.entry_float_registers
            .borrow_mut()
            .insert(key, found.clone());
        found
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

    /// Whether `expr` is the variable of a floating-point register and not
    /// bound at another width than `bits`. A register nothing binds, as in a
    /// raw image, has the width it is read at.
    pub(super) fn names_float_register_of_width(&self, expr: &PreHirExpr, bits: u32) -> bool {
        let of_width = match self.lookup_expr_source_type(expr) {
            NirType::Int { bits: bound, .. } | NirType::Float { bits: bound } => bound == bits,
            NirType::Unknown => true,
            _ => false,
        };
        of_width
            && matches!(expr, PreHirExpr::Var(name)
                if self.float_bank_abi().is_float_register(name))
    }

    /// What becomes of the number that `copy`, the operation at the current
    /// site, reads from a floating-point register, or `None` when it does not
    /// stay one. RV64 reads the operands of `flt.s` and `fsw` through copies
    /// into temporaries, `fmv.s` is two copies, and `fmin.s` makes several of
    /// one operand.
    pub(super) fn copied_float_use(&self, copy: &PcodeOp) -> Option<CopiedFloatUse> {
        let output = copy.output.as_ref()?;
        if self.is_float_register_storage(output) {
            return Some(CopiedFloatUse::Move);
        }
        if !is_unique_space_id(output.space_id) {
            return None;
        }
        let site = self.current_lowering_site?;
        let block_idx = self.pcode_block_idx(site.block_idx);
        let blocks = &self.pcode.blocks;
        let [at_site, rest @ ..] = blocks[block_idx].ops.get(site.op_idx..)? else {
            return None;
        };
        if at_site.seq_num != copy.seq_num || at_site.output != copy.output {
            return None;
        }
        // The blocks of a split instruction follow each other.
        let instruction = rest
            .iter()
            .chain(blocks[block_idx + 1..].iter().flat_map(|block| &block.ops))
            .take_while(|op| op.address == copy.address);
        let mut copies = vec![VarnodeKey::from(output)];
        let (mut moved, mut read_as_bits) = (false, false);
        for op in instruction {
            let is_copy = |input: &Varnode| copies.contains(&VarnodeKey::from(input));
            let reads_copy = op.inputs.iter().any(is_copy);
            if reads_copy && is_float_operation(op.opcode) {
                return Some(CopiedFloatUse::Operand);
            }
            let copied_to = (op.output.as_ref()).filter(|_| op.opcode == PcodeOpcode::Copy);
            if reads_copy {
                match copied_to {
                    Some(to) if self.is_float_register_storage(to) => moved = true,
                    Some(to) if is_unique_space_id(to.space_id) => {}
                    None if op.opcode == PcodeOpcode::Store
                        && !op.inputs.iter().take(2).any(is_copy) =>
                    {
                        moved = true;
                    }
                    _ => read_as_bits = true,
                }
            }
            if let Some(written) = op.output.as_ref().map(VarnodeKey::from) {
                copies.retain(|copy| *copy != written);
                if reads_copy && copied_to.is_some() {
                    copies.push(written);
                }
            }
        }
        (moved && !read_as_bits).then_some(CopiedFloatUse::Move)
    }

    /// Whether `vn` is a floating-point register or starts one.
    fn is_float_register_storage(&self, vn: &Varnode) -> bool {
        let names_float_register = |size| {
            self.sla_hw_name(vn.offset, size)
                .is_some_and(|name| self.float_bank_abi().is_float_register(&name))
        };
        is_register_space_id(vn.space_id)
            && (names_float_register(vn.size) || names_float_register(self.options.pointer_size))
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
            PcodeOpcode::Copy | PcodeOpcode::Cast => {
                let Some(output) = op.output.as_ref() else {
                    return false;
                };
                let into_register = is_register_space_id(output.space_id);
                if into_register
                    && self
                        .sla_hw_name(output.offset, output.size)
                        .is_some_and(|name| self.float_bank_abi().is_float_register(&name))
                {
                    return false;
                }
                let mut readers = ops
                    .iter()
                    .enumerate()
                    .skip(op_idx + 1)
                    .take_while(|(_, later)| later.address == op.address)
                    .filter(|(_, later)| {
                        later
                            .inputs
                            .iter()
                            .any(|input| VarnodeKey::from(input) == VarnodeKey::from(output))
                    })
                    .peekable();
                if into_register && readers.peek().is_none() {
                    return true;
                }
                // A temporary lives within its instruction, and so do the registers
                // some instructions work on (LoongArch's `fcmp` compares `dcmp1` with
                // `dcmp2`): what reads the copy there says what it is.
                depth > 0
                    && (into_register || is_unique_space_id(output.space_id))
                    && readers.any(|(later_idx, later)| {
                        self.reads_as_bits(ops, later_idx, later, output, depth - 1)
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

pub(super) fn is_float_operation(opcode: PcodeOpcode) -> bool {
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

/// `x ^ x`, `x - x` and `x == x` make a constant out of any register; they
/// are no evidence that it held an argument.
pub(super) fn is_self_cancelling(op: &PcodeOp) -> bool {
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

    /// LoongArch's `fcmp` copies its operands to registers that are neither float nor
    /// general-purpose ones, and compares those.
    #[test]
    fn a_copy_to_a_register_the_instruction_compares_is_a_number() {
        let (options, xmm0, _, rbx) = sysv();
        let read_by = |opcode| {
            let pcode = function(vec![(
                vec![],
                vec![
                    op(PcodeOpcode::Copy, Some(reg(rbx, 4)), vec![reg(xmm0, 4)]),
                    op(opcode, Some(reg(0x200, 1)), vec![reg(rbx, 4), reg(rbx, 4)]),
                ],
            )]);
            read_at(&pcode, &options, (0, 0)).map(|(_, ty)| ty)
        };
        assert_eq!(read_by(PcodeOpcode::FloatLess), Some(FLOAT));
        assert_eq!(read_by(PcodeOpcode::IntLess), Some(UINT));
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

    /// Where the two banks share their slots the slot already names the
    /// parameter; outside the argument registers there is nothing to name.
    #[test]
    fn only_an_independent_argument_bank_is_read_this_way() {
        let read = |offset| {
            function(vec![(
                vec![],
                vec![op(
                    PcodeOpcode::FloatNeg,
                    Some(reg(offset, 4)),
                    vec![reg(offset, 4)],
                )],
            )])
        };
        let windows = options(CallingConvention::WindowsX64);
        let xmm0 = windows.cspec_float_param_offsets.clone().expect("a bank")[0];
        assert!(read_at(&read(xmm0), &windows, (0, 0)).is_none());

        let (sysv, xmm0, xmm1, _) = sysv();
        assert!(read_at(&read(xmm0), &sysv, (0, 0)).is_some());
        let xmm8 = xmm0 + 8 * (xmm1 - xmm0);
        assert!(read_at(&read(xmm8), &sysv, (0, 0)).is_none());
    }

    /// `fmv.s` and `fsw` read the register through a temporary, as `flt.s` does.
    #[test]
    fn a_temporary_keeps_the_number_on_its_way_to_a_float_register_or_memory() {
        let (options, xmm0, xmm1, rbx) = sysv();
        let temporary = varnode(UNIQUE_SPACE_ID, 0x100, 4);
        let used_by = |uses: Vec<PcodeOp>| {
            let mut ops = vec![op(
                PcodeOpcode::Copy,
                Some(temporary.clone()),
                vec![reg(xmm0, 4)],
            )];
            ops.extend(uses);
            let pcode = function(vec![(vec![], ops)]);
            let mut builder = PreviewBuilder::new(&pcode, &options, None);
            let site = LoweringSite {
                block_idx: 0,
                op_idx: 0,
            };
            builder.with_lowering_site(site, |builder| {
                builder.copied_float_use(&pcode.blocks[0].ops[0])
            })
        };
        let copied_to = |sink| op(PcodeOpcode::Copy, Some(sink), vec![temporary.clone()]);
        let store = |address, value| {
            op(
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(0, 8), address, value],
            )
        };
        let to_float_register = copied_to(reg(xmm1, 4));
        let to_integer_register = copied_to(reg(rbx, 4));
        let compared = op(
            PcodeOpcode::FloatLess,
            Some(reg(0x200, 1)),
            vec![temporary.clone(), reg(xmm1, 4)],
        );
        let moved = Some(CopiedFloatUse::Move);
        let last_copy = |sink| {
            let pcode = function(vec![(vec![], vec![copied_to(sink)])]);
            PreviewBuilder::new(&pcode, &options, None).copied_float_use(&pcode.blocks[0].ops[0])
        };
        assert_eq!(last_copy(reg(xmm1, 4)), moved);
        assert_eq!(last_copy(reg(rbx, 4)), None);
        assert_eq!(used_by(vec![to_float_register.clone()]), moved);
        assert_eq!(used_by(vec![store(reg(rbx, 8), temporary.clone())]), moved);
        assert_eq!(used_by(vec![compared]), Some(CopiedFloatUse::Operand));
        assert_eq!(used_by(vec![to_integer_register.clone()]), None);
        assert_eq!(used_by(vec![store(temporary.clone(), reg(rbx, 4))]), None);
        assert_eq!(used_by(vec![to_float_register, to_integer_register]), None);
        assert_eq!(used_by(vec![]), None);
    }

    /// The low half of a `double` is not a number, so that read keeps its view.
    #[test]
    fn a_float_register_is_a_number_at_the_width_it_is_bound_at() {
        let pcode = function(vec![(vec![], vec![])]);
        let options = options(CallingConvention::SystemVAmd64);
        let named = |name: &str, bound: Option<NirType>| {
            let mut builder = PreviewBuilder::new(&pcode, &options, None);
            if let Some(ty) = bound {
                builder.temps.insert(
                    name.to_string(),
                    PreHirBinding {
                        name: name.to_string(),
                        ty,
                        surface_type_name: None,
                        origin: None,
                        initializer: None,
                    },
                );
            }
            builder.names_float_register_of_width(&PreHirExpr::Var(name.to_string()), 32)
        };
        assert!(named("xmm0", None));
        assert!(named("xmm0", Some(FLOAT)));
        assert!(named("xmm0", Some(UINT)));
        assert!(!named("xmm0", Some(NirType::Float { bits: 64 })));
        assert!(!named("rbx", None));
        assert!(!named("rbx", Some(UINT)));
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
