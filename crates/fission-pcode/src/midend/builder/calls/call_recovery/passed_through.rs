//! Arguments a call passes on in the registers they arrived in.

use super::*;

impl<'a> PreviewBuilder<'a> {
    /// Fill the empty slots below one the block loads for this call with the
    /// entry values still in their registers.
    ///
    /// Arguments take registers in order, so `mov edx, 7; mov ecx, 9; call f`
    /// in a function that has not touched `rdi` and `rsi` passes four: the
    /// first two need no instruction. Stopping at the first slot nothing
    /// wrote printed `f()`. Only for a callee whose signature says nothing,
    /// and only under conventions that number integer slots apart from
    /// floating-point ones and skip no register to align an argument: a
    /// 32-bit convention leaves a register unused before a 64-bit argument,
    /// and PowerPC64 and MIPS leave one unused for a floating-point one.
    ///
    /// The topmost loaded slot is all the evidence there is for the empty
    /// ones, so a register the compiler used for something else must not be
    /// it: every register below would become an argument the call does not
    /// have, and a parameter the caller does not have.
    pub(super) fn fill_passed_through_slots(
        &mut self,
        (block, call_idx): (&crate::pcode::PcodeBasicBlock, usize),
        param_slots: &[(u64, u32)],
        recovered: &mut [Option<PreHirExpr>],
    ) {
        if !matches!(
            self.options.calling_convention,
            CallingConvention::SystemVAmd64
                | CallingConvention::AArch64
                | CallingConvention::LoongArch64
                | CallingConvention::RiscV64
        ) {
            return;
        }
        let register = |slot: usize| {
            let (offset, size) = param_slots[slot];
            Varnode {
                space_id: REGISTER_SPACE_ID,
                offset,
                size,
                is_constant: false,
                constant_val: 0,
            }
        };
        // A cleared temporary is no argument wherever it sits: next to the
        // last one it would extend the list by a zero.
        for slot in 0..recovered.len() {
            if recovered[slot].is_some()
                && self.clears_a_stack_copy(block, call_idx, &register(slot))
            {
                recovered[slot] = None;
            }
        }
        let Some(top) = (1..recovered.len()).rev().find(|&slot| {
            recovered[slot].as_ref().is_some_and(|value| {
                loaded_for_the_call(block, call_idx, &register(slot))
                    && !(self.reads_memory_into_temporaries_first()
                        && is_loaded_from_memory(block, call_idx, &register(slot), value))
            })
        }) else {
            return;
        };
        let holes: Vec<usize> = (0..top).filter(|&slot| recovered[slot].is_none()).collect();
        if !holes
            .iter()
            .all(|&slot| self.register_holds_entry_value_at_call(block, call_idx, &register(slot)))
        {
            return;
        }
        // The caller's formals are positional. A register overwritten for
        // this call can still precede a forwarded entry value in the caller.
        if let Some(&last) = holes.last() {
            for slot in 0..last {
                if !self.params.contains_key(&slot) {
                    self.ensure_register_param_binding_with(&register(slot), slot, false);
                }
            }
        }
        for slot in holes {
            let name = self.ensure_register_param_binding(&register(slot), slot);
            recovered[slot] = Some(PreHirExpr::Var(name));
        }
    }

    /// Whether a load says too little about the register it fills. A read
    /// made only for its effect (`(void)*reg` of a volatile register) lands
    /// in the compiler's first free temporary, and here that is an argument
    /// register: GCC takes `a5` first on RISC-V, LLVM `a0` upwards on both.
    /// `lw a5, 0(a0); call f` is then `f()` as well as `f(a, ..., e, *a)`.
    /// x86-64 has `eax` for it. AArch64 has the same doubt and keeps the
    /// reading it has had.
    fn reads_memory_into_temporaries_first(&self) -> bool {
        matches!(
            self.options.calling_convention,
            CallingConvention::LoongArch64 | CallingConvention::RiscV64
        )
    }

    /// Whether `register` holds the zero that clears the temporary of a copy
    /// from memory to the stack: `ld a5, 0(s2); sd a5, 40(sp); li a5, 0`. GCC
    /// ends the stack protector's prologue this way on every architecture,
    /// in one piece, to leave no copy of the canary in a register.
    fn clears_a_stack_copy(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        register: &Varnode,
    ) -> bool {
        let ops = &block.ops[..call_idx.min(block.ops.len())];
        let Some(clear) = last_write(ops, register) else {
            return false;
        };
        let value = defining_op(ops, clear);
        let is_zero = |read: &Varnode| read.is_constant && read.constant_val == 0;
        if value.opcode != PcodeOpcode::Copy || !value.inputs.iter().all(is_zero) {
            return false;
        }
        let (_, before) = instruction_at(ops, clear);
        let Some(previous) = before.len().checked_sub(1) else {
            return false;
        };
        let (store, before) = instruction_at(before, previous);
        let is_frame_register = |read: &Varnode| {
            self.is_stack_pointer_operand(read)
                || (self.frame.frame_pointer_holds_frame && self.is_frame_pointer_operand(read))
        };
        let reads = |wanted: &dyn Fn(&Varnode) -> bool| {
            store
                .iter()
                .flat_map(|op| &op.inputs)
                .any(|read| wanted(read))
        };
        store.iter().any(|op| op.opcode == PcodeOpcode::Store)
            && reads(&|read| overlaps(read, register))
            && reads(&is_frame_register)
            && last_write(before, register)
                .is_some_and(|at| defining_op(before, at).opcode == PcodeOpcode::Load)
    }
}

/// Whether the value of the block's last write of `register` comes from a
/// memory read that `value` does not see through (a global offset table entry
/// reads as the address in it).
fn is_loaded_from_memory(
    block: &crate::pcode::PcodeBasicBlock,
    call_idx: usize,
    register: &Varnode,
    value: &PreHirExpr,
) -> bool {
    fn is_known(value: &PreHirExpr) -> bool {
        match value {
            PreHirExpr::Const(..) | PreHirExpr::AddressOfGlobal(_) => true,
            PreHirExpr::Cast { expr, .. } => is_known(expr),
            _ => false,
        }
    }
    let ops = &block.ops[..call_idx.min(block.ops.len())];
    !is_known(value)
        && last_write(ops, register)
            .is_some_and(|at| defining_op(ops, at).opcode == PcodeOpcode::Load)
}

fn last_write(ops: &[PcodeOp], register: &Varnode) -> Option<usize> {
    ops.iter().rposition(|op| {
        op.output
            .as_ref()
            .is_some_and(|output| overlaps(output, register))
    })
}

/// The operations of the instruction `ops[at]` belongs to, and those before.
fn instruction_at(ops: &[PcodeOp], at: usize) -> (&[PcodeOp], &[PcodeOp]) {
    let same = |op: &&PcodeOp| op.address == ops[at].address;
    let start = at - ops[..at].iter().rev().take_while(same).count();
    let end = at + ops[at..].iter().take_while(same).count();
    (&ops[start..end], &ops[..start])
}

pub(in crate::midend::builder) fn overlaps(a: &Varnode, b: &Varnode) -> bool {
    // `register` is named in the ABI's register space and lifted ops in
    // Sleigh's, so two registers are compared by their offsets alone.
    let same_space = |a: &Varnode, b: &Varnode| {
        a.space_id == b.space_id || (is_register_varnode(a) && is_register_varnode(b))
    };

    !a.is_constant
        && !b.is_constant
        && same_space(a, b)
        && a.offset < b.offset.saturating_add(u64::from(b.size))
        && b.offset < a.offset.saturating_add(u64::from(a.size))
}

/// Whether the block's last write of `register` before the call puts a value
/// there that no later instruction reads.
fn loaded_for_the_call(
    block: &crate::pcode::PcodeBasicBlock,
    call_idx: usize,
    register: &Varnode,
) -> bool {
    let ops = &block.ops[..call_idx.min(block.ops.len())];
    let Some(at) = last_write(ops, register) else {
        return false;
    };
    // A write's own instruction reads it back to set flags.
    let read_later = ops[at + 1..].iter().any(|op| {
        op.address != ops[at].address && op.inputs.iter().any(|read| overlaps(read, register))
    });
    if read_later {
        return false;
    }
    is_argument_definition(ops, at)
}

/// The operation that computed what `ops[at]` writes, past copies and
/// extensions.
fn defining_op(ops: &[PcodeOp], at: usize) -> &PcodeOp {
    let mut def = &ops[at];
    for before in (0..at).rev() {
        if !matches!(
            def.opcode,
            PcodeOpcode::Copy | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
        ) {
            break;
        }
        let Some(source) = def.inputs.first() else {
            break;
        };
        if ops[before]
            .output
            .as_ref()
            .is_some_and(|output| overlaps(output, source))
        {
            def = &ops[before];
        }
    }
    def
}

pub(in crate::midend::builder) fn is_argument_definition(ops: &[PcodeOp], at: usize) -> bool {
    // A copy, a load or address arithmetic puts an argument there. A user
    // operation's result, or what a multiply or divide leaves behind, may sit
    // in the register for no call at all.
    matches!(
        defining_op(ops, at).opcode,
        PcodeOpcode::Copy
            | PcodeOpcode::IntZExt
            | PcodeOpcode::IntSExt
            | PcodeOpcode::Load
            | PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::PtrAdd
            | PcodeOpcode::PtrSub
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntXor
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntRight
            | PcodeOpcode::IntSRight
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::PcodeBasicBlock;
    use crate::midend::orchestrate::builder_names::render_mlil_preview;
    use crate::midend::support::{RUST_SLEIGH_REGISTER_SPACE_ID, RUST_SLEIGH_UNIQUE_SPACE_ID};

    fn register(offset: u64) -> Varnode {
        Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset,
            size: 8,
            is_constant: false,
            constant_val: 0,
        }
    }

    /// `writes`, then a call of an address nothing describes, then `ret`.
    fn render_call(writes: Vec<(PcodeOpcode, Varnode, Vec<Varnode>)>) -> String {
        render_call_under(CallingConvention::SystemVAmd64, writes)
    }

    fn render_call_under(
        calling_convention: CallingConvention,
        writes: Vec<(PcodeOpcode, Varnode, Vec<Varnode>)>,
    ) -> String {
        let instructions = writes
            .into_iter()
            .map(|(opcode, output, inputs)| vec![(opcode, Some(output), inputs)])
            .collect();
        render_call_after(calling_convention, instructions)
    }

    type Instruction = Vec<(PcodeOpcode, Option<Varnode>, Vec<Varnode>)>;

    fn render_call_after(
        calling_convention: CallingConvention,
        mut instructions: Vec<Instruction>,
    ) -> String {
        instructions.push(vec![(
            PcodeOpcode::Call,
            None,
            vec![Varnode::constant(0x9000, 8)],
        )]);
        instructions.push(vec![(
            PcodeOpcode::Return,
            None,
            vec![Varnode::constant(0, 8)],
        )]);
        let ops = (0u64..)
            .zip(instructions)
            .flat_map(|(index, ops)| ops.into_iter().map(move |op| (0x1000 + index * 4, op)))
            .zip(0u32..)
            .map(|((address, (opcode, output, inputs)), seq_num)| PcodeOp {
                seq_num,
                opcode,
                address,
                output,
                inputs,
                asm_mnemonic: None,
            })
            .collect();
        let pcode = PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: Vec::new(),
                ops,
            }],
        };
        let mut options = MlilPreviewOptions {
            is_64bit: true,
            pointer_size: 8,
            format: "ELF64".to_string(),
            calling_convention,
            sections: vec![(0x1000, 0x2000)],
            ..Default::default()
        };
        crate::midend::cspec::test_maps::apply_preview_cspec(&mut options);
        render_mlil_preview(&pcode, "caller", 0x1000, &options).expect("render")
    }

    fn load(register_offset: u64, value: i64) -> (PcodeOpcode, Varnode, Vec<Varnode>) {
        (
            PcodeOpcode::Copy,
            register(register_offset),
            vec![Varnode::constant(value, 8)],
        )
    }

    const RCX: u64 = 0x8;
    const RDX: u64 = 0x10;

    #[test]
    fn untouched_leading_registers_are_arguments_of_the_call() {
        let code = render_call(vec![load(RCX, 9), load(RDX, 7)]);
        assert!(code.contains("(param_1, param_2, 7, 9)"), "{code}");
    }

    #[test]
    fn forwarded_second_register_keeps_its_formal_position() {
        let code = render_call(vec![load(RCX, 9), load(RDX, 7), load(0x38, 3)]);
        assert!(code.contains("(3, param_2, 7, 9)"), "{code}");
        assert!(code.contains("param_1,"), "{code}");
    }

    #[test]
    fn riscv64_passes_an_untouched_first_register_on() {
        // `li a1, 7; call f` with `a0` as it arrived.
        let code = render_call_under(CallingConvention::RiscV64, vec![load(0x2058, 7)]);
        assert!(code.contains("(param_1, 7)"), "{code}");
    }

    const A0: u64 = 0x2050;
    const A1: u64 = 0x2058;
    const A2: u64 = 0x2060;
    const A5: u64 = 0x2078;

    /// `li register, value`
    fn load_immediate(register_offset: u64, value: i64) -> Instruction {
        let (opcode, output, inputs) = load(register_offset, value);
        vec![(opcode, Some(output), inputs)]
    }

    /// `ld register, 0(base)`
    fn load_from(register_offset: u64, base: u64) -> Instruction {
        vec![(
            PcodeOpcode::Load,
            Some(register(register_offset)),
            vec![Varnode::constant(3, 8), register(base)],
        )]
    }

    /// `sd register, 40(base)`
    fn store_at(register_offset: u64, base: u64) -> Instruction {
        let address = Varnode {
            space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
            ..register(0x100)
        };
        vec![
            (
                PcodeOpcode::IntAdd,
                Some(address.clone()),
                vec![register(base), Varnode::constant(40, 8)],
            ),
            (
                PcodeOpcode::Store,
                None,
                vec![Varnode::constant(3, 8), address, register(register_offset)],
            ),
        ]
    }

    /// `ld a5, 0(s2); sd a5, 40(sp); li a5, 0`: the stack protector clears
    /// the register the canary went through, on whichever architecture.
    #[test]
    fn a_cleared_canary_temporary_passes_nothing_on() {
        // A callee-saved register, the stack pointer and an argument register.
        for (convention, saved, stack_pointer, temporary) in [
            (CallingConvention::RiscV64, 0x2090, 0x2010, A5),
            (CallingConvention::AArch64, 0x4098, 0x8, 0x4018),
        ] {
            let canary = |then: Vec<Instruction>| {
                let mut instructions = vec![
                    load_from(temporary, saved),
                    store_at(temporary, stack_pointer),
                    load_immediate(temporary, 0),
                ];
                instructions.extend(then);
                render_call_after(convention, instructions)
            };
            let code = canary(vec![]);
            assert!(!code.contains("param_"), "{convention:?}: {code}");
            assert!(code.contains("9000()"), "{convention:?}: {code}");
        }
    }

    /// The arguments below the cleared temporary are still found, and it does
    /// not join them.
    #[test]
    fn arguments_loaded_after_a_cleared_canary_temporary_are_kept() {
        let code = render_call_after(
            CallingConvention::RiscV64,
            vec![
                load_from(A2 + 8, 0x2090),
                store_at(A2 + 8, 0x2010),
                load_immediate(A2 + 8, 0),
                load_immediate(A2, 9),
                load_immediate(A1, 7),
            ],
        );
        assert!(code.contains("(param_1, 7, 9)"), "{code}");
    }

    /// A zero that is not left behind by a copy to the stack is an argument.
    #[test]
    fn a_zero_loaded_for_the_call_is_an_argument() {
        let code = render_call_after(CallingConvention::RiscV64, vec![load_immediate(A2, 0)]);
        assert!(code.contains("(param_1, param_2, 0)"), "{code}");
    }

    /// `lw a5, 0(a0); call f` is a read for its effect, then `f()`.
    #[test]
    fn riscv64_takes_no_arguments_from_a_loaded_value_alone() {
        let code = render_call_after(CallingConvention::RiscV64, vec![load_from(A5, A0)]);
        assert!(!code.contains("param_2"), "{code}");
        assert!(code.contains("9000()"), "{code}");
        // Next to a slot something else proves, it is the next argument.
        let code = render_call_after(
            CallingConvention::RiscV64,
            vec![load_immediate(A1, 7), load_from(A2, A0)],
        );
        assert!(code.contains("(ptr, 7, *ptr)"), "{code}");
    }

    #[test]
    fn a_register_the_block_reads_again_passes_nothing_on() {
        // `rdx` is a scratch value here, not an argument of the call.
        let read = (
            PcodeOpcode::IntAdd,
            Varnode {
                space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
                ..register(0x100)
            },
            vec![register(RDX), Varnode::constant(1, 8)],
        );
        let code = render_call(vec![load(RDX, 7), read]);
        assert!(!code.contains("param_1"), "{code}");
    }

    #[test]
    fn a_remainder_left_in_a_register_passes_nothing_on() {
        let remainder = (
            PcodeOpcode::IntSRem,
            register(RDX),
            vec![register(0x80), Varnode::constant(10, 8)],
        );
        let code = render_call(vec![remainder]);
        assert!(!code.contains("param_1"), "{code}");
    }
}
