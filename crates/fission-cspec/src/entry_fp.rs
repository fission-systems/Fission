//! Conservative entry FP register-use evidence from raw P-code.
//!
//! The cspec determines the carrier bank, not the source-level argument
//! order. In an independent-bank ABI, XMM1 is the second FP carrier, not
//! necessarily the second source argument. Even a lane-zero arithmetic read
//! does not prove the original argument was a scalar rather than a vector.

use crate::{CallingConvention, RegisterNamer};
use fission_pcode_ir::pcode::{PcodeFunction, PcodeOpcode, Varnode};
use fission_pcode_ir::space::is_register_space_id;
use std::collections::BTreeSet;

/// An FP arithmetic input that directly consumes bytes still live at entry.
/// Byte offsets are relative to the ABI carrier's low address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct EntryFpRead {
    pub bank_index: usize,
    pub lane_byte_offset: u32,
    pub bytes: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EntryFpEvidence {
    pub reads: Vec<EntryFpRead>,
    /// Only positional-alternative ABIs permit converting bank_index to a
    /// source position directly; independent banks do not.
    pub positional_slots: bool,
}

fn is_fp_input(op: PcodeOpcode) -> bool {
    matches!(
        op,
        PcodeOpcode::FloatAdd
            | PcodeOpcode::FloatSub
            | PcodeOpcode::FloatMult
            | PcodeOpcode::FloatDiv
            | PcodeOpcode::FloatEqual
            | PcodeOpcode::FloatNotEqual
            | PcodeOpcode::FloatLess
            | PcodeOpcode::FloatLessEqual
            | PcodeOpcode::FloatNan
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

fn register_bytes(vn: &Varnode) -> Option<std::ops::Range<u64>> {
    if vn.is_constant || vn.size == 0 || !is_register_space_id(vn.space_id) {
        return None;
    }
    Some(vn.offset..vn.offset.checked_add(u64::from(vn.size))?)
}

/// Direct FP-lane reads before the first control transfer of the entry
/// block. This deliberately does not chase copy/spill chains, guess unknown
/// instruction effects, infer unused arguments, or claim a full signature.
/// Callers may use positive evidence to supplement prototypes; absence is
/// not negative evidence. The initial profiles use little-endian low-lane
/// offsets: other variants are not admitted by this helper.
pub fn infer_entry_fp_reads(
    pcode: &PcodeFunction,
    namer: &RegisterNamer,
    is_big_endian: bool,
) -> EntryFpEvidence {
    let mut evidence = EntryFpEvidence {
        positional_slots: namer.float_shares_int_slots,
        ..Default::default()
    };
    if is_big_endian
        || !matches!(
            namer.abi,
            CallingConvention::WindowsX64
                | CallingConvention::SystemVAmd64
                | CallingConvention::AArch64
        )
    {
        return evidence;
    }
    let Some(entry) = pcode.blocks.first() else {
        return evidence;
    };
    // Only the first 128 bits of each known FP carrier. Refuse an ambiguous
    // overlapping offset list rather than inventing a register identity.
    let slots = &namer.float_param_offsets;
    if slots.iter().any(|off| off.checked_add(16).is_none())
        || slots
            .iter()
            .enumerate()
            .any(|(i, a)| slots[i + 1..].iter().any(|b| a.abs_diff(*b) < 16))
    {
        return evidence;
    }
    let mut overwritten = vec![0u16; slots.len()];
    let mut reads = BTreeSet::new();
    for op in &entry.ops {
        if matches!(
            op.opcode,
            PcodeOpcode::Call
                | PcodeOpcode::CallInd
                | PcodeOpcode::CallOther
                | PcodeOpcode::Branch
                | PcodeOpcode::CBranch
                | PcodeOpcode::BranchInd
                | PcodeOpcode::Return
        ) {
            break;
        }
        if is_fp_input(op.opcode) {
            for vn in &op.inputs {
                // binary32/64 only; FloatInt2Float consumes integer bits and
                // is intentionally excluded from FP-input classification.
                if !matches!(vn.size, 4 | 8) {
                    continue;
                }
                let Some(range) = register_bytes(vn) else {
                    continue;
                };
                for (idx, &slot) in slots.iter().enumerate() {
                    if range.start >= slot && range.end <= slot + 16 {
                        let offset = (range.start - slot) as u32;
                        if offset % vn.size != 0 {
                            continue;
                        }
                        let mask = (((1u32 << vn.size) - 1) << offset) as u16;
                        if overwritten[idx] & mask == 0 {
                            reads.insert(EntryFpRead {
                                bank_index: idx,
                                lane_byte_offset: offset,
                                bytes: vn.size,
                            });
                        }
                    }
                }
            }
        }
        // P-code is not SSA. Every prior overlapping write, including a
        // wider register alias, invalidates those bytes as entry evidence.
        if let Some(range) = op.output.as_ref().and_then(register_bytes) {
            for (idx, &slot) in slots.iter().enumerate() {
                let start = range.start.max(slot);
                let end = range.end.min(slot + 16);
                if start < end {
                    let mask = (((1u32 << (end - start)) - 1) << (start - slot)) as u16;
                    overwritten[idx] |= mask;
                }
            }
        }
    }
    evidence.reads = reads.into_iter().collect();
    evidence
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NirRenderOptions, test_maps::sync_preview_cspec};
    use fission_pcode_ir::pcode::{PcodeBasicBlock, PcodeOp};
    use fission_pcode_ir::space::REGISTER_SPACE_ID;

    fn namer(abi: CallingConvention) -> RegisterNamer {
        let mut options = NirRenderOptions {
            calling_convention: abi,
            is_64bit: true,
            pointer_size: 8,
            format: if abi == CallingConvention::WindowsX64 {
                "PE".into()
            } else {
                "ELF64".into()
            },
            ..Default::default()
        };
        sync_preview_cspec(&mut options);
        RegisterNamer::from_options(&options)
    }

    fn reg(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: REGISTER_SPACE_ID,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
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
    fn function(ops: Vec<PcodeOp>) -> PcodeFunction {
        PcodeFunction {
            blocks: vec![PcodeBasicBlock {
                index: 0,
                start_address: 0x1000,
                successors: vec![],
                ops,
            }],
        }
    }

    #[test]
    fn real_cspec_banks_preserve_positional_vs_independent_meaning() {
        for (abi, positional) in [
            (CallingConvention::WindowsX64, true),
            (CallingConvention::SystemVAmd64, false),
            (CallingConvention::AArch64, false),
        ] {
            let namer = namer(abi);
            let a = reg(namer.float_param_offsets[0], 8);
            let b = reg(namer.float_param_offsets[1], 8);
            let f = function(vec![op(PcodeOpcode::FloatAdd, Some(a.clone()), vec![a, b])]);
            let evidence = infer_entry_fp_reads(&f, &namer, false);
            assert_eq!(evidence.positional_slots, positional);
            assert_eq!(
                evidence.reads,
                [
                    EntryFpRead {
                        bank_index: 0,
                        lane_byte_offset: 0,
                        bytes: 8
                    },
                    EntryFpRead {
                        bank_index: 1,
                        lane_byte_offset: 0,
                        bytes: 8
                    }
                ]
            );
            assert!(infer_entry_fp_reads(&f, &namer, true).reads.is_empty());
        }
    }
    #[test]
    fn lane_alias_writes_and_unknown_control_prevent_false_evidence() {
        let namer = namer(CallingConvention::SystemVAmd64);
        let a = namer.float_param_offsets[0];
        let b = namer.float_param_offsets[1];
        let f = function(vec![
            op(
                PcodeOpcode::Copy,
                Some(reg(a, 8)),
                vec![Varnode::constant(0, 8)],
            ),
            op(
                PcodeOpcode::FloatAdd,
                Some(reg(a, 4)),
                vec![reg(a, 4), reg(b + 4, 4)],
            ),
            op(
                PcodeOpcode::FloatAdd,
                Some(reg(a + 8, 4)),
                vec![reg(a + 8, 4), reg(b + 8, 4)],
            ),
            op(PcodeOpcode::CallOther, None, vec![Varnode::constant(0, 4)]),
            op(
                PcodeOpcode::FloatAdd,
                Some(reg(b, 4)),
                vec![reg(b, 4), reg(a + 12, 4)],
            ),
        ]);
        assert_eq!(
            infer_entry_fp_reads(&f, &namer, false).reads,
            [
                EntryFpRead {
                    bank_index: 0,
                    lane_byte_offset: 8,
                    bytes: 4
                },
                EntryFpRead {
                    bank_index: 1,
                    lane_byte_offset: 4,
                    bytes: 4
                },
                EntryFpRead {
                    bank_index: 1,
                    lane_byte_offset: 8,
                    bytes: 4
                },
            ]
        );
    }
}
