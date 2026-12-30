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
        let Some(top) = (1..recovered.len()).rev().find(|&slot| {
            recovered[slot].is_some() && loaded_for_the_call(block, call_idx, &register(slot))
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
}

fn overlaps(a: &Varnode, b: &Varnode) -> bool {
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
    let Some(at) = ops.iter().rposition(|op| {
        op.output
            .as_ref()
            .is_some_and(|output| overlaps(output, register))
    }) else {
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

fn is_argument_definition(ops: &[PcodeOp], at: usize) -> bool {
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
    // A copy, a load or address arithmetic puts an argument there. A user
    // operation's result, or what a multiply or divide leaves behind, may sit
    // in the register for no call at all.
    matches!(
        def.opcode,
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
        let mut ops: Vec<(PcodeOpcode, Option<Varnode>, Vec<Varnode>)> = writes
            .into_iter()
            .map(|(opcode, output, inputs)| (opcode, Some(output), inputs))
            .collect();
        ops.push((PcodeOpcode::Call, None, vec![Varnode::constant(0x9000, 8)]));
        ops.push((PcodeOpcode::Return, None, vec![Varnode::constant(0, 8)]));
        let ops = (0u32..)
            .zip(ops)
            .map(|(seq, (opcode, output, inputs))| PcodeOp {
                seq_num: seq,
                opcode,
                address: 0x1000 + u64::from(seq) * 4,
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
