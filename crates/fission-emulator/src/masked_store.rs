//! The user operations that write memory under a lane mask, as ordinary p-code.
//!
//! A SLEIGH spec states a masked vector store as one user operation, so that
//! decompiled code keeps one statement for it. It runs as one guarded store per
//! lane: a disabled lane is not touched and cannot fault, and every per-access
//! fact (page faults, watchpoints, self-modifying code, taint, the symbolic
//! shadow) is the ordinary STORE's.
//!
//! Lanes are `lane` bytes wide, as many as `value` holds, lane `i` under mask
//! bit `i`:
//! - `masked_store(address, value, mask, lane)` stores each enabled lane at
//!   `address + i * lane`;
//! - `compress_store(address, value, mask, lane)` stores the enabled lanes
//!   contiguously from `address`, in lane order.

use std::collections::BTreeMap;

use anyhow::{Result, ensure};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Placement {
    /// Each lane at its own offset from the address.
    InPlace,
    /// The enabled lanes one after another.
    Contiguous,
}

fn placement(op: &PcodeOp, userops: &BTreeMap<u32, String>) -> Option<Placement> {
    if op.opcode != PcodeOpcode::CallOther || op.output.is_some() {
        return None;
    }
    let index = u32::try_from(op.inputs.first()?.constant_val).ok()?;
    match userops.get(&index)?.as_str() {
        "masked_store" => Some(Placement::InPlace),
        "compress_store" => Some(Placement::Contiguous),
        _ => None,
    }
}

/// The ops of one instruction with each masked store written out. Its
/// temporaries are fresh ones in `unique_space`.
struct Expansion {
    ops: Vec<PcodeOp>,
    unique_space: u64,
    next_unique: u64,
    ram_space: u64,
}

impl Expansion {
    fn temporary(&mut self, size: u32) -> Varnode {
        let offset = self.next_unique;
        self.next_unique += u64::from(size).next_multiple_of(16);
        Varnode {
            space_id: self.unique_space,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn push(
        &mut self,
        like: &PcodeOp,
        opcode: PcodeOpcode,
        output: Option<Varnode>,
        inputs: Vec<Varnode>,
    ) {
        self.ops.push(PcodeOp {
            seq_num: like.seq_num,
            opcode,
            address: like.address,
            output,
            inputs,
            asm_mnemonic: like.asm_mnemonic.clone(),
        });
    }

    /// Append `opcode` computing a new temporary of `size` bytes.
    fn value(
        &mut self,
        like: &PcodeOp,
        opcode: PcodeOpcode,
        size: u32,
        inputs: Vec<Varnode>,
    ) -> Varnode {
        let out = self.temporary(size);
        self.push(like, opcode, Some(out.clone()), inputs);
        out
    }

    fn store(&mut self, op: &PcodeOp, placement: Placement) -> Result<()> {
        let [_, address, value, mask, lane] = op.inputs.as_slice() else {
            anyhow::bail!("masked store at 0x{:X} has {:?}", op.address, op.inputs);
        };
        let lane = u32::try_from(lane.constant_val).unwrap_or(0);
        ensure!(
            lane > 0 && value.size % lane == 0 && value.size / lane <= mask.size * 8,
            "masked store at 0x{:X}: {} bytes in lanes of {lane} under a {}-byte mask",
            op.address,
            value.size,
            mask.size
        );
        let step = |by: u32| Varnode::constant(i64::from(by), address.size);
        let space = Varnode::constant(self.ram_space as i64, 8);
        let running = (placement == Placement::Contiguous)
            .then(|| self.value(op, PcodeOpcode::Copy, address.size, vec![address.clone()]));
        for i in 0..value.size / lane {
            let bit = self.value(
                op,
                PcodeOpcode::IntAnd,
                mask.size,
                vec![
                    mask.clone(),
                    Varnode::constant((1u64 << i) as i64, mask.size),
                ],
            );
            let disabled = self.value(
                op,
                PcodeOpcode::IntEqual,
                1,
                vec![bit, Varnode::constant(0, mask.size)],
            );
            // The guard's distance is known once the lane's ops are in.
            let guard = self.ops.len();
            self.push(
                op,
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(0, 4), disabled],
            );
            let element = self.value(
                op,
                PcodeOpcode::SubPiece,
                lane,
                vec![value.clone(), Varnode::constant(i64::from(i * lane), 4)],
            );
            let pointer = match &running {
                Some(pointer) => pointer.clone(),
                None if i == 0 => address.clone(),
                None => self.value(
                    op,
                    PcodeOpcode::IntAdd,
                    address.size,
                    vec![address.clone(), step(i * lane)],
                ),
            };
            self.push(
                op,
                PcodeOpcode::Store,
                None,
                vec![space.clone(), pointer, element],
            );
            if let Some(pointer) = &running {
                self.push(
                    op,
                    PcodeOpcode::IntAdd,
                    Some(pointer.clone()),
                    vec![pointer.clone(), step(lane)],
                );
            }
            let skip = (self.ops.len() - guard) as i64;
            self.ops[guard].inputs[0] = Varnode::constant(skip, 4);
        }
        Ok(())
    }
}

/// Replace each masked-store user operation in one instruction's p-code.
pub(crate) fn expand(
    ops: &mut Vec<PcodeOp>,
    userops: &BTreeMap<u32, String>,
    unique_space: u64,
    ram_space: u64,
) -> Result<()> {
    if !ops.iter().any(|op| placement(op, userops).is_some()) {
        return Ok(());
    }
    let next_unique = ops
        .iter()
        .flat_map(|op| op.inputs.iter().chain(&op.output))
        .filter(|vn| !vn.is_constant && vn.space_id == unique_space)
        .map(|vn| vn.offset + u64::from(vn.size))
        .max()
        .unwrap_or(0)
        .next_multiple_of(16);
    let mut expansion = Expansion {
        ops: Vec::new(),
        unique_space,
        next_unique,
        ram_space,
    };
    // Where each old op starts in the new list, then the end.
    let mut starts = Vec::with_capacity(ops.len() + 1);
    let mut kept = Vec::new();
    for (index, op) in ops.iter().enumerate() {
        starts.push(expansion.ops.len());
        match placement(op, userops) {
            Some(placement) => expansion.store(op, placement)?,
            None => {
                kept.push((index, expansion.ops.len()));
                expansion.ops.push(op.clone());
            }
        }
    }
    starts.push(expansion.ops.len());
    // A relative branch of the instruction counts ops: keep its target.
    for (old, new) in kept {
        let op = &mut expansion.ops[new];
        if !matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch) {
            continue;
        }
        let Some(dest) = op.inputs.first_mut() else {
            continue;
        };
        if !dest.is_constant && dest.space_id != 0 {
            continue;
        }
        let target = (old as i64).saturating_add(dest.constant_val);
        let target = usize::try_from(target)
            .ok()
            .and_then(|target| starts.get(target));
        let Some(&target) = target else {
            anyhow::bail!("branch at 0x{:X} leaves its instruction", op.address);
        };
        *dest = Varnode::constant(target as i64 - new as i64, dest.size);
    }
    let first = ops.first().map_or(0, |op| op.seq_num);
    for (n, op) in expansion.ops.iter_mut().enumerate() {
        op.seq_num = first + n as u32;
    }
    *ops = expansion.ops;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn op(opcode: PcodeOpcode, inputs: Vec<Varnode>) -> PcodeOp {
        PcodeOp {
            seq_num: 0,
            opcode,
            address: 0x1000,
            output: None,
            inputs,
            asm_mnemonic: None,
        }
    }

    /// A branch over a masked store still lands on the op after it.
    #[test]
    fn a_relative_branch_over_a_masked_store_keeps_its_target() {
        let constant = |value, size| Varnode::constant(value, size);
        let userops = BTreeMap::from([(7, "masked_store".to_string())]);
        let store = op(
            PcodeOpcode::CallOther,
            vec![
                constant(7, 4),
                constant(0x2000, 8),
                constant(0, 8),
                constant(3, 8),
                constant(4, 1),
            ],
        );
        let mut ops = vec![
            op(PcodeOpcode::CBranch, vec![constant(2, 4), constant(1, 1)]),
            store,
            op(PcodeOpcode::Return, vec![constant(0, 8)]),
        ];
        expand(&mut ops, &userops, 2, 3).expect("expand");
        let stores = ops.iter().filter(|op| op.opcode == PcodeOpcode::Store);
        assert_eq!(stores.count(), 2);
        let target = ops[0].inputs[0].constant_val as usize;
        assert_eq!(ops[target].opcode, PcodeOpcode::Return);
        assert_eq!(target, ops.len() - 1);
        assert!(ops.iter().all(|op| op.opcode != PcodeOpcode::CallOther));
    }
}
