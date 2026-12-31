//! Which bytes of one read anything goes on to observe.
//!
//! SLEIGH spells a 32-bit register write on x86-64 as a zero extension of the
//! whole 32-bit register, even when an earlier instruction wrote one byte of
//! it and only that byte is ever read again. The other bytes of such a read
//! have no value to recover and none is needed: asking for one printed an
//! unrecovered value where the narrow read had been right.
//!
//! The walk follows the read forward along the CFG. Copies and extensions
//! carry it byte by byte and any other operation spreads it over its whole
//! output. A byte is observed where it reaches a store, a load's address, a
//! branch, a call, a userop or memory, or sits in a register that a callee or
//! the caller reads. A write inside an instruction that a branch can skip
//! replaces nothing.

use super::*;
use std::collections::BTreeMap;

/// A byte of register or temporary storage that carries the value.
#[derive(Debug, Clone, Copy)]
struct Carried {
    /// The bytes of the read it was computed from.
    from: u64,
    /// The write that put it there, which is what a call or a return reads.
    offset: u64,
    size: u32,
}

/// Keyed by address space and byte offset.
type Carriers = BTreeMap<(u64, u64), Carried>;

fn is_storage(vn: &Varnode) -> bool {
    !vn.is_constant && (is_register_space_id(vn.space_id) || is_unique_space_id(vn.space_id))
}

/// The mask of the bytes of a read of `size` bytes.
pub(super) fn whole_read_mask(size: u32) -> u64 {
    if size >= 64 {
        u64::MAX
    } else {
        (1u64 << size) - 1
    }
}

/// The bytes of `vn`, each carrying itself.
fn carried_bytes_of(vn: &Varnode) -> Carriers {
    (0..vn.size)
        .map(|byte| {
            let carried = Carried {
                from: 1 << byte,
                offset: vn.offset,
                size: vn.size,
            };
            ((vn.space_id, vn.offset + u64::from(byte)), carried)
        })
        .collect()
}

impl<'a> PreviewBuilder<'a> {
    /// The bytes of the read by the op at `site` that are observed, as a mask
    /// with bit `k` for byte `k` of the varnode `read`.
    pub(super) fn observed_read_bytes(&mut self, site: SsaUseSite, read: &Varnode) -> u64 {
        self.bytes_observed(site, read, true)
    }

    /// The same, but not counting what is still in an argument register at a
    /// return: no caller reads it, so the bytes this function was passed there
    /// are not used by leaving them.
    pub(super) fn observed_read_bytes_before_return(
        &mut self,
        site: SsaUseSite,
        read: &Varnode,
    ) -> u64 {
        self.bytes_observed(site, read, false)
    }

    /// Whether anything observes what `register` holds at the head of `block`.
    pub(super) fn is_observed_from_block_head(&mut self, block: usize, register: &Varnode) -> bool {
        let whole = whole_read_mask(register.size);
        if register.size > 64 {
            return true;
        }
        let abi = self.abi_state();
        let work = vec![(block, 0, carried_bytes_of(register))];
        self.bytes_observed_after(&abi, work, 0, whole, true) != 0
    }

    fn bytes_observed(
        &mut self,
        site: SsaUseSite,
        read: &Varnode,
        arguments_at_return: bool,
    ) -> u64 {
        let whole = whole_read_mask(read.size);
        if read.size > 64 {
            return whole;
        }
        let pcode = self.pcode;
        let block = site.block as usize;
        let Some(op) = pcode
            .blocks
            .get(block)
            .and_then(|block| block.ops.get(site.op as usize))
        else {
            return whole;
        };
        let abi = self.abi_state();
        // The op that reads it decides where it goes.
        let mut carriers = carried_bytes_of(read);
        let mut observed = 0;
        self.carry_through(
            &abi,
            op,
            &mut carriers,
            true,
            &mut observed,
            arguments_at_return,
        );
        match op.output.as_ref() {
            Some(output) if is_storage(output) => carriers.retain(|&(space_id, offset), _| {
                space_id == output.space_id
                    && offset >= output.offset
                    && offset < output.offset + u64::from(output.size)
            }),
            _ => return observed,
        }

        let work = vec![(block, site.op as usize + 1, carriers)];
        self.bytes_observed_after(&abi, work, observed, whole, arguments_at_return)
    }

    /// `observed`, and what is observed of the bytes `work` carries from an op
    /// of a block on, up to all of `whole`.
    fn bytes_observed_after(
        &mut self,
        abi: &AbiState,
        mut work: Vec<(usize, usize, Carriers)>,
        mut observed: u64,
        whole: u64,
        arguments_at_return: bool,
    ) -> u64 {
        let pcode = self.pcode;
        let mut entered: BTreeMap<usize, Carriers> = BTreeMap::new();
        while let Some((block, start, mut carriers)) = work.pop() {
            if observed == whole {
                break;
            }
            if carriers.is_empty() {
                continue;
            }
            self.carry_through_block(
                abi,
                block,
                start,
                &mut carriers,
                &mut observed,
                arguments_at_return,
            );
            let successors = self.heritage_successors.get(block).cloned();
            let successors = successors.unwrap_or_default();
            if successors.is_empty() {
                // A block that leaves without returning may be a tail call,
                // whose callee reads the argument registers.
                let returns = pcode.blocks.get(block).is_some_and(|block| {
                    block
                        .ops
                        .last()
                        .is_some_and(|op| op.opcode == PcodeOpcode::Return)
                });
                observed |= self.read_by_the_abi(abi, &carriers, !returns || arguments_at_return);
            }
            for successor in successors {
                let at_entry = entered.entry(successor).or_default();
                let mut grew = false;
                for (&key, &carried) in &carriers {
                    let held = at_entry
                        .entry(key)
                        .or_insert(Carried { from: 0, ..carried });
                    grew |= held.from | carried.from != held.from;
                    held.from |= carried.from;
                }
                if grew {
                    work.push((successor, 0, at_entry.clone()));
                }
            }
        }
        observed
    }

    fn carry_through_block(
        &mut self,
        abi: &AbiState,
        block_idx: usize,
        start: usize,
        carriers: &mut Carriers,
        observed: &mut u64,
        arguments_at_return: bool,
    ) {
        let pcode = self.pcode;
        let Some(block) = pcode.blocks.get(block_idx) else {
            return;
        };
        let skipped = self.same_block_forward_cmov_spans(block);
        let mut looping = false;
        let mut kills: Vec<bool> = Vec::with_capacity(block.ops.len());
        for (index, op) in block.ops.iter().enumerate() {
            let in_loop = self
                .instruction_loop(block_idx, op.address)
                .is_some_and(|found| (found.head..=found.back).contains(&index));
            looping |= in_loop;
            let guarded = skipped
                .iter()
                .any(|&(branch, target)| branch < index && index < target);
            kills.push(!in_loop && !guarded);
        }
        for index in start..block.ops.len() {
            let op = &block.ops[index];
            self.carry_through(
                abi,
                op,
                carriers,
                kills[index],
                observed,
                arguments_at_return,
            );
        }
        // A loop inside one instruction reads what it wrote further down.
        if looping {
            for (index, op) in block.ops.iter().enumerate() {
                self.carry_through(
                    abi,
                    op,
                    carriers,
                    kills[index],
                    observed,
                    arguments_at_return,
                );
            }
        }
    }

    /// The bytes in registers that a callee or the caller reads without any
    /// p-code operand saying so.
    fn read_by_the_abi(&self, abi: &AbiState, carriers: &Carriers, arguments: bool) -> u64 {
        carriers
            .iter()
            .filter(|&(&(space_id, _), carried)| {
                let register = Varnode {
                    space_id,
                    offset: carried.offset,
                    size: carried.size,
                    is_constant: false,
                    constant_val: 0,
                };
                is_register_space_id(space_id)
                    && (self.register_namer().is_primary_return_register(&register)
                        || self.is_in_second_return_half(&register)
                        || (arguments && abi.param_slot_for_varnode(&register).is_some()))
            })
            .fold(0, |mask, (_, carried)| mask | carried.from)
    }

    fn carry_through(
        &self,
        abi: &AbiState,
        op: &PcodeOp,
        carriers: &mut Carriers,
        kills: bool,
        observed: &mut u64,
        arguments_at_return: bool,
    ) {
        // Most ops touch none of the carried bytes.
        let touches = |vn: &Varnode| {
            is_storage(vn)
                && carriers
                    .range((vn.space_id, vn.offset)..(vn.space_id, vn.offset + u64::from(vn.size)))
                    .next()
                    .is_some()
        };
        if !op.opcode.is_call()
            && op.opcode != PcodeOpcode::Return
            && !op.inputs.iter().any(touches)
            && !op.output.as_ref().is_some_and(touches)
        {
            return;
        }
        let inputs: Vec<Vec<u64>> = op
            .inputs
            .iter()
            .map(|input| {
                if !is_storage(input) {
                    return Vec::new();
                }
                (0..input.size)
                    .map(|byte| {
                        carriers
                            .get(&(input.space_id, input.offset + u64::from(byte)))
                            .map_or(0, |carried| carried.from)
                    })
                    .collect()
            })
            .collect();
        let any = inputs.iter().flatten().fold(0, |mask, &from| mask | from);
        if matches!(
            op.opcode,
            PcodeOpcode::Load
                | PcodeOpcode::Store
                | PcodeOpcode::CBranch
                | PcodeOpcode::Branch
                | PcodeOpcode::BranchInd
                | PcodeOpcode::Call
                | PcodeOpcode::CallInd
                | PcodeOpcode::CallOther
                | PcodeOpcode::Return
        ) {
            *observed |= any;
        }
        // A user operation with a result reads its operands and writes that
        // result. A supervisor call, which has none, reads registers as a call
        // does.
        let calls_out = matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd);
        if calls_out
            || op.opcode == PcodeOpcode::Return
            || (op.opcode == PcodeOpcode::CallOther && op.output.is_none())
        {
            let arguments = op.opcode != PcodeOpcode::Return || arguments_at_return;
            *observed |= self.read_by_the_abi(abi, carriers, arguments);
        }
        // Only a callee drops what it was not asked to keep. Bytes dropped here
        // are taken for dead, so a user operation drops none.
        if calls_out {
            carriers.retain(|&(space_id, _), carried| {
                let register = Varnode {
                    space_id,
                    offset: carried.offset,
                    size: carried.size,
                    is_constant: false,
                    constant_val: 0,
                };
                !is_register_space_id(space_id)
                    || !self.call_clobbers_register_varnode(&register, op)
            });
        }
        let Some(output) = op.output.as_ref() else {
            return;
        };
        if !is_storage(output) {
            *observed |= any;
            return;
        }
        let size = output.size as usize;
        let source = inputs.first().filter(|_| !op.inputs.is_empty());
        // Where the source's least significant byte lands in the output.
        let shift = if self.options.is_big_endian {
            size.saturating_sub(op.inputs.first().map_or(0, |input| input.size as usize))
        } else {
            0
        };
        let low_bytes = |byte: usize| {
            byte.checked_sub(shift)
                .and_then(|byte| source.and_then(|source| source.get(byte)))
                .copied()
                .unwrap_or(0)
        };
        let written: Vec<u64> = if Self::is_register_clear_def(op, output) {
            vec![0; size]
        } else {
            match op.opcode {
                PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt => {
                    (0..size).map(low_bytes).collect()
                }
                PcodeOpcode::IntSExt => {
                    let sign = source
                        .and_then(|source| {
                            if self.options.is_big_endian {
                                source.first()
                            } else {
                                source.last()
                            }
                        })
                        .copied()
                        .unwrap_or(0);
                    let width = source.map_or(0, Vec::len);
                    (0..size)
                        .map(|byte| {
                            if byte >= shift && byte < shift + width {
                                low_bytes(byte)
                            } else {
                                sign
                            }
                        })
                        .collect()
                }
                _ => vec![any; size],
            }
        };
        for (byte, from) in written.into_iter().enumerate() {
            let key = (output.space_id, output.offset + byte as u64);
            if kills {
                carriers.remove(&key);
            }
            if from != 0 {
                let held = carriers.entry(key).or_insert(Carried {
                    from: 0,
                    offset: output.offset,
                    size: output.size,
                });
                held.from |= from;
                held.offset = output.offset;
                held.size = output.size;
            }
        }
    }
}
