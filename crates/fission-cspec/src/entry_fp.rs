//! Conservative entry FP register-use evidence from raw P-code.
//!
//! The cspec determines the carrier bank, not the source-level argument
//! order. In an independent-bank ABI, XMM1 is the second FP carrier, not
//! necessarily the second source argument. Even a lane-zero arithmetic read
//! does not prove the original argument was a scalar rather than a vector.

use crate::{CallingConvention, RegisterNamer};
use fission_pcode_ir::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use fission_pcode_ir::space::{is_register_space_id, is_unique_space_id};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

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

/// One byte of provenance (bank index and byte offset within the carrier).
type Origin = (usize, u32);
// Register aliases share a byte-addressed namespace; unique temporaries
// are instruction-local and must not survive an instruction boundary.
type State = BTreeMap<(bool, u64), Origin>;

fn bytes(vn: &Varnode) -> Option<(bool, std::ops::Range<u64>)> {
    if vn.is_constant || vn.size == 0 {
        return None;
    }
    let register = is_register_space_id(vn.space_id);
    if !register && !is_unique_space_id(vn.space_id) {
        return None;
    }
    Some((
        register,
        vn.offset..vn.offset.checked_add(u64::from(vn.size))?,
    ))
}

/// Snapshot byte origins before any destination write, including when a
/// register alias overlaps the source. Unknown bytes are preserved as holes.
fn source_bytes(state: &State, vn: &Varnode) -> Vec<Option<Origin>> {
    if let Some((register, range)) = bytes(vn) {
        range
            .map(|address| state.get(&(register, address)).copied())
            .collect()
    } else {
        vec![None; vn.size as usize]
    }
}

/// Little-endian bit-preserving operations only. Width checks bound both
/// allocation and provenance; an invalid or unfamiliar shape kills the output.
fn preserved_bytes(state: &State, op: &PcodeOp) -> Option<Vec<Option<Origin>>> {
    let output = op.output.as_ref()?;
    if !(1..=64).contains(&output.size)
        || op.inputs.iter().any(|v| !(1..=64).contains(&v.size))
    {
        return None;
    }
    match (op.opcode, op.inputs.as_slice()) {
        (PcodeOpcode::Copy, [source]) if output.size == source.size => {
            Some(source_bytes(state, source))
        }
        (PcodeOpcode::SubPiece, [source, offset]) if offset.is_constant => {
            let start = usize::try_from(offset.constant_val).ok()?;
            let end = start.checked_add(output.size as usize)?;
            let source = source_bytes(state, source);
            Some(source.get(start..end)?.to_vec())
        }
        (PcodeOpcode::Piece, [high, low]) if high.size + low.size == output.size => {
            let mut result = source_bytes(state, low);
            result.extend(source_bytes(state, high));
            Some(result)
        }
        _ => None,
    }
}

fn transfer(block: &PcodeBasicBlock, mut state: State, reads: &mut BTreeSet<EntryFpRead>) -> State {
    let mut last_address = None;
    for (index, op) in block.ops.iter().enumerate() {
        if last_address != Some(op.address) {
            state.retain(|(register, _), _| *register);
            last_address = Some(op.address);
        }
        match op.opcode {
            PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther => {
                // No ABI or userop effect summary is assumed.
                state.clear();
                continue;
            }
            PcodeOpcode::Branch | PcodeOpcode::CBranch | PcodeOpcode::BranchInd => {
                // Intra-instruction relative targets are not CFG edges.
                // Discard provenance rather than linearize a micro-CFG.
                if index + 1 != block.ops.len() || op.inputs.first().is_none_or(|v| v.is_constant) {
                    state.clear();
                }
                break;
            }
            PcodeOpcode::Return => {
                state.clear();
                break;
            }
            _ => {}
        }
        if is_fp_input(op.opcode) {
            for vn in &op.inputs {
                if !matches!(vn.size, 4 | 8) {
                    continue;
                }
                let Some((register, range)) = bytes(vn) else {
                    continue;
                };
                let Some(&(bank_index, lane_byte_offset)) = state.get(&(register, range.start))
                else {
                    continue;
                };
                if lane_byte_offset % vn.size == 0
                    && range.enumerate().all(|(i, address)| {
                        state.get(&(register, address))
                            == Some(&(bank_index, lane_byte_offset + i as u32))
                    })
                {
                    reads.insert(EntryFpRead {
                        bank_index,
                        lane_byte_offset,
                        bytes: vn.size,
                    });
                }
            }
        }
        if let Some((register, range)) = op.output.as_ref().and_then(bytes) {
            let copied = preserved_bytes(&state, op);
            state.retain(|&(r, address), _| r != register || !range.contains(&address));
            if let Some(copied) = copied {
                for (addr, origin) in range.zip(copied) {
                    if let Some(origin) = origin {
                        state.insert((register, addr), origin);
                    }
                }
            }
        }
    }
    state.retain(|(register, _), _| *register);
    state
}

/// Must-provenance FP-lane reads over the explicitly supplied function CFG.
/// At a join, a byte is live only when every reachable incoming edge carries
/// the same entry byte. Equal-width COPY and bounded little-endian
/// PIECE/SUBPIECE are propagated. Unreachable blocks, call clobbers, memory
/// spills, unresolved micro-CFGs and implicit fallthroughs are not guessed. Positive evidence is not a full prototype:
/// scalar vs vector, source argument order and return types remain unknown.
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
    let slots = &namer.float_param_offsets;
    if slots.iter().any(|off| off.checked_add(16).is_none())
        || slots
            .iter()
            .enumerate()
            .any(|(i, a)| slots[i + 1..].iter().any(|b| a.abs_diff(*b) < 16))
    {
        return evidence;
    }
    let blocks: BTreeMap<_, _> = pcode.blocks.iter().map(|b| (b.index, b)).collect();
    if blocks.len() != pcode.blocks.len()
        || blocks
            .values()
            .any(|b| b.successors.iter().any(|s| !blocks.contains_key(s)))
    {
        return evidence;
    }
    let mut initial = State::new();
    for (bank, &slot) in slots.iter().enumerate() {
        for lane in 0..16 {
            initial.insert((true, slot + u64::from(lane)), (bank, lane));
        }
    }
    let mut in_states = BTreeMap::from([(entry.index, initial)]);
    let mut work = VecDeque::from([entry.index]);
    while let Some(index) = work.pop_front() {
        let block = blocks[&index];
        let out = transfer(block, in_states[&index].clone(), &mut BTreeSet::new());
        for &succ in &block.successors {
            match in_states.entry(succ) {
                std::collections::btree_map::Entry::Vacant(v) => {
                    v.insert(out.clone());
                    work.push_back(succ);
                }
                std::collections::btree_map::Entry::Occupied(mut o) => {
                    let old = o.get().len();
                    o.get_mut().retain(|key, value| out.get(key) == Some(value));
                    if o.get().len() != old {
                        work.push_back(succ);
                    }
                }
            }
        }
    }
    // Collect evidence only after convergence: provisional optimistic
    // predecessor states must never leak into the reported result.
    let mut reads = BTreeSet::new();
    for (index, state) in in_states {
        transfer(blocks[&index], state, &mut reads);
    }
    evidence.reads = reads.into_iter().collect();
    evidence
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{NirRenderOptions, test_maps::sync_preview_cspec};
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
    fn cfg_copy_provenance_intersects_at_join_and_ignores_unreachable_blocks() {
        let namer = namer(CallingConvention::SystemVAmd64);
        let a = namer.float_param_offsets[0];
        let b = namer.float_param_offsets[1];
        let tmp = a + 0x10000;
        let copy = |src| op(PcodeOpcode::Copy, Some(reg(tmp, 8)), vec![reg(src, 8)]);
        let read = |src| {
            op(
                PcodeOpcode::FloatNeg,
                Some(reg(tmp + 16, 8)),
                vec![reg(src, 8)],
            )
        };
        let block = |index, successors, ops| PcodeBasicBlock {
            index,
            start_address: 0x1000 + u64::from(index) * 16,
            successors,
            ops,
        };
        let mut f = PcodeFunction {
            blocks: vec![
                block(0, vec![1, 2], vec![]),
                block(1, vec![3], vec![copy(a)]),
                block(2, vec![3], vec![copy(a)]),
                block(3, vec![], vec![read(tmp)]),
                block(4, vec![], vec![read(b)]),
            ],
        };
        assert_eq!(
            infer_entry_fp_reads(&f, &namer, false).reads,
            [EntryFpRead {
                bank_index: 0,
                lane_byte_offset: 0,
                bytes: 8
            }]
        );
        f.blocks[2].ops = vec![copy(b)];
        assert!(infer_entry_fp_reads(&f, &namer, false).reads.is_empty());
        f.blocks[2].ops = vec![
            copy(a),
            op(
                PcodeOpcode::Copy,
                Some(reg(tmp + 4, 4)),
                vec![Varnode::constant(0, 4)],
            ),
        ];
        assert!(infer_entry_fp_reads(&f, &namer, false).reads.is_empty());
    }

    #[test]
    fn split_and_join_preserve_only_the_original_contiguous_bytes() {
        let namer = namer(CallingConvention::SystemVAmd64);
        let a = namer.float_param_offsets[0];
        let b = namer.float_param_offsets[1];
        let tmp = a + 0x10000;
        let mut f = function(vec![
            op(
                PcodeOpcode::SubPiece,
                Some(reg(tmp, 4)),
                vec![reg(a, 16), Varnode::constant(4, 4)],
            ),
            op(
                PcodeOpcode::SubPiece,
                Some(reg(tmp + 4, 4)),
                vec![reg(a, 16), Varnode::constant(0, 4)],
            ),
            // PIECE's first operand is the high half, second the low half.
            op(
                PcodeOpcode::Piece,
                Some(reg(tmp, 8)),
                vec![reg(tmp, 4), reg(tmp + 4, 4)],
            ),
            op(
                PcodeOpcode::FloatNeg,
                Some(reg(tmp + 16, 8)),
                vec![reg(tmp, 8)],
            ),
        ]);
        assert_eq!(
            infer_entry_fp_reads(&f, &namer, false).reads,
            [EntryFpRead {
                bank_index: 0,
                lane_byte_offset: 0,
                bytes: 8
            }]
        );
        // Combining bytes from different carriers must not manufacture an FP lane.
        f.blocks[0].ops[1].inputs[0] = reg(b, 16);
        assert!(infer_entry_fp_reads(&f, &namer, false).reads.is_empty());
        f.blocks[0].ops[1].inputs[0] = reg(a, 16);
        // Out-of-range and nonconstant offsets kill the derived provenance.
        f.blocks[0].ops[0].inputs[1] = Varnode::constant(16, 4);
        assert!(infer_entry_fp_reads(&f, &namer, false).reads.is_empty());
        f.blocks[0].ops[0].inputs[1] = reg(b, 4);
        assert!(infer_entry_fp_reads(&f, &namer, false).reads.is_empty());
    }

    #[test]
    fn loop_backedge_clobber_reaches_fixed_point_before_reporting() {
        let namer = namer(CallingConvention::SystemVAmd64);
        let a = namer.float_param_offsets[0];
        let mut f = function(vec![]);
        f.blocks[0].successors = vec![1];
        f.blocks.push(PcodeBasicBlock {
            index: 1,
            start_address: 0x1010,
            successors: vec![1],
            ops: vec![
                op(
                    PcodeOpcode::FloatNeg,
                    Some(reg(a + 0x10000, 8)),
                    vec![reg(a, 8)],
                ),
                op(
                    PcodeOpcode::Copy,
                    Some(reg(a, 8)),
                    vec![Varnode::constant(0, 8)],
                ),
            ],
        });
        assert!(infer_entry_fp_reads(&f, &namer, false).reads.is_empty());
        f.blocks[1].successors.clear();
        assert_eq!(infer_entry_fp_reads(&f, &namer, false).reads.len(), 1);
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
