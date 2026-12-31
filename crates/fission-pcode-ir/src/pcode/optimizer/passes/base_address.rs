//! Resolving the addresses a position-independent base stands for.
//!
//! Code that cannot address memory relative to the program counter (32-bit x86)
//! keeps one link-time address in a register, the base, and reaches each global
//! by its distance from it. Once the base is a known constant, so is every such
//! address. [`resolve_base_addresses`] writes them out: a load or a store
//! through the base becomes an access to the RAM varnode at the final address,
//! which is what the lifter gives for the same access in code that is not
//! position-independent, and an address that is only computed becomes a
//! constant. Every access to a variable then has the variable's name. Left to
//! the passes that follow, some would be found by their address and the rest
//! stay expressions over the base, and nothing would say that a load and a
//! store touch the same variable.
//!
//! The analysis is a forward dataflow over the block graph: for each register
//! and temporary, the constant every path to a point leaves there. A use of the
//! base it cannot follow -- a copy that went through the stack, a register that
//! is the base on one path only -- stays as it is.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::ops::Range;

use super::cond_const::{const_value, eval_pure};
use crate::block_cfg::{
    build_address_to_index_map, build_layout_fallthrough_map, build_successor_index_map,
    is_instruction_local_branch,
};
use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use crate::space::{
    PcodeSpaceNumbering, RUST_SLEIGH_REGISTER_SPACE_ID, RUST_SLEIGH_UNIQUE_SPACE_ID,
    is_register_space_id,
};

#[cfg(test)]
mod tests;

/// RAM under the runtime numbering, the only one that has an id for it.
const RAM_SPACE_ID: u64 = 3;

/// What the calling convention says a call does to registers.
#[derive(Debug, Clone, Copy)]
pub struct CallRegisters<'a> {
    /// Offsets of the registers a callee leaves as it found them.
    pub preserved: &'a [u64],
    /// Offset and size of the register a result comes back in.
    pub result: Option<(u64, u32)>,
}

/// Write every address `function` derives from a base as a constant.
///
/// `bases` are the addresses of the instructions that assign one: each is a
/// single `COPY` of a constant. `is_mapped` says whether a program address holds
/// anything; an access elsewhere stays a load or a store.
pub fn resolve_base_addresses(
    function: &mut PcodeFunction,
    bases: &BTreeSet<u64>,
    calls: CallRegisters<'_>,
    is_mapped: &dyn Fn(u64) -> bool,
) {
    if PcodeSpaceNumbering::detect(function) != PcodeSpaceNumbering::RustSleigh {
        return;
    }
    let pass = Pass {
        bases,
        calls,
        is_mapped,
    };
    let Some(entries) = pass.block_entries(function) else {
        return;
    };
    for (block, entry) in function.blocks.iter_mut().zip(entries) {
        pass.rewrite(block, entry);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Known {
    value: u64,
    /// Computed from a base. Any other constant is only followed because it can
    /// be part of an address that is.
    from_base: bool,
}

/// Bytes of a register or a temporary: space, offset, size.
type Storage = (u64, u64, u32);

fn storage(vn: &Varnode) -> Option<Storage> {
    let tracked = is_register_space_id(vn.space_id) || vn.space_id == RUST_SLEIGH_UNIQUE_SPACE_ID;
    (!vn.is_constant && tracked).then_some((vn.space_id, vn.offset, vn.size))
}

fn overlap(a: Storage, b: Storage) -> bool {
    a.0 == b.0 && a.1 < b.1 + u64::from(b.2) && b.1 < a.1 + u64::from(a.2)
}

/// The constants registers and temporaries hold.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct State(BTreeMap<Storage, Known>);

impl State {
    fn read(&self, vn: &Varnode) -> Option<Known> {
        self.0.get(&storage(vn)?).copied()
    }

    fn write(&mut self, at: Storage, value: Option<Known>) {
        self.0.retain(|&other, _| !overlap(at, other));
        if let Some(value) = value {
            self.0.insert(at, value);
        }
    }

    /// Keep what holds on both paths. Whether anything changed.
    fn join(&mut self, other: &Self) -> bool {
        let before = self.clone();
        self.0.retain(|at, known| {
            let theirs = other.0.get(at).filter(|theirs| theirs.value == known.value);
            known.from_base |= theirs.is_some_and(|theirs| theirs.from_base);
            theirs.is_some()
        });
        *self != before
    }
}

/// The ops of one instruction.
struct Instruction {
    ops: Range<usize>,
    /// It branches within itself, so that some of its ops may not run, or run
    /// again.
    irregular: bool,
}

struct Pass<'a> {
    bases: &'a BTreeSet<u64>,
    calls: CallRegisters<'a>,
    is_mapped: &'a dyn Fn(u64) -> bool,
}

impl Pass<'_> {
    /// The state at the start of each block, or `None` when the block graph
    /// does not have every way out of a block.
    fn block_entries(&self, function: &PcodeFunction) -> Option<Vec<State>> {
        let blocks = &function.blocks;
        if blocks.iter().any(leaves_in_the_middle) {
            return None;
        }
        let addresses = build_address_to_index_map(function);
        let layout = build_layout_fallthrough_map(function);
        let successors = build_successor_index_map(function, &addresses, &layout);

        // Nothing is known where control may come from outside the graph: at
        // the entry, and where two blocks start at one address, since an edge
        // leads to the first. Below, also in a block no edge leads to, a
        // landing pad for one.
        let mut starts = HashSet::new();
        let mut entries: Vec<Option<State>> = blocks
            .iter()
            .enumerate()
            .map(|(index, block)| {
                (!starts.insert(block.start_address) || index == 0).then(State::default)
            })
            .collect();
        let mut pending: VecDeque<usize> = (0..blocks.len())
            .filter(|&index| entries[index].is_some())
            .collect();
        loop {
            while let Some(index) = pending.pop_front() {
                let Some(mut state) = entries[index].clone() else {
                    continue;
                };
                let block = &blocks[index];
                for instruction in instructions(block) {
                    self.enter(block, &instruction, &mut state);
                    for op in &block.ops[instruction.ops.clone()] {
                        self.step(block, &instruction, op, &mut state);
                    }
                }
                for &successor in &successors[index] {
                    let changed = match &mut entries[successor] {
                        Some(entry) => entry.join(&state),
                        entry => {
                            *entry = Some(state.clone());
                            true
                        }
                    };
                    if changed && !pending.contains(&successor) {
                        pending.push_back(successor);
                    }
                }
            }
            let Some(unreached) = entries.iter().position(Option::is_none) else {
                break;
            };
            entries[unreached] = Some(State::default());
            pending.push_back(unreached);
        }
        entries.into_iter().collect()
    }

    /// What an irregular instruction writes is not known while it runs or
    /// after it, except in a temporary it writes once.
    fn enter(&self, block: &PcodeBasicBlock, instruction: &Instruction, state: &mut State) {
        if instruction.irregular {
            for op in &block.ops[instruction.ops.clone()] {
                if let Some(at) = op.output.as_ref().and_then(storage) {
                    state.write(at, None);
                }
            }
        }
    }

    fn step(
        &self,
        block: &PcodeBasicBlock,
        instruction: &Instruction,
        op: &PcodeOp,
        state: &mut State,
    ) {
        let value = self.value(op, state);
        match op.opcode {
            PcodeOpcode::Call | PcodeOpcode::CallInd => state.0.retain(|&(space, offset, _), _| {
                !is_register_space_id(space) || self.calls.preserved.contains(&offset)
            }),
            // It changes what it is said to, and a system call its result.
            PcodeOpcode::CallOther => {
                if let Some((offset, size)) = self.calls.result {
                    state.write((RUST_SLEIGH_REGISTER_SPACE_ID, offset, size), None);
                }
            }
            _ => {}
        }
        if let Some(at) = op.output.as_ref().and_then(storage) {
            let settled = !instruction.irregular || written_once(block, instruction, at);
            state.write(at, value.filter(|_| settled));
        }
    }

    /// The constant `op` computes.
    fn value(&self, op: &PcodeOp, state: &State) -> Option<Known> {
        let mut from_base = op.opcode == PcodeOpcode::Copy && self.bases.contains(&op.address);
        let mut inputs = Vec::with_capacity(op.inputs.len());
        for input in &op.inputs {
            let value = if input.is_constant {
                const_value(input)?
            } else {
                let known = state.read(input)?;
                from_base |= known.from_base;
                known.value
            };
            inputs.push((value, input.size));
        }
        let value = eval_pure(op.opcode, &inputs, op.output.as_ref()?.size)?;
        Some(Known { value, from_base })
    }

    fn rewrite(&self, block: &mut PcodeBasicBlock, mut state: State) {
        for instruction in instructions(block) {
            self.enter(block, &instruction, &mut state);
            for index in instruction.ops.clone() {
                let resolved = self.resolved(&block.ops[index], &state);
                self.step(block, &instruction, &block.ops[index], &mut state);
                block.ops[index] = resolved;
            }
        }
    }

    /// `op` with what is known from a base written out.
    fn resolved(&self, op: &PcodeOp, state: &State) -> PcodeOp {
        let mut resolved = op.clone();
        if let Some(output) = &op.output
            && let Some(known) = self.value(op, state).filter(|known| known.from_base)
        {
            resolved.opcode = PcodeOpcode::Copy;
            resolved.inputs = vec![Varnode::constant(known.value as i64, output.size)];
            return resolved;
        }
        let known = |vn: &Varnode| state.read(vn).filter(|known| known.from_base);
        if let (PcodeOpcode::Load | PcodeOpcode::Store, [space, pointer, ..]) =
            (op.opcode, op.inputs.as_slice())
            && space.is_constant
            && space.constant_val as u64 == RAM_SPACE_ID
            && let Some(address) = known(pointer).map(|known| known.value)
            && (self.is_mapped)(address)
        {
            let global = |size| Varnode {
                space_id: RAM_SPACE_ID,
                offset: address,
                size,
                is_constant: false,
                constant_val: 0,
            };
            match (&op.output, op.inputs.get(2)) {
                (Some(output), None) => resolved.inputs = vec![global(output.size)],
                (None, Some(value)) => {
                    resolved.output = Some(global(value.size));
                    resolved.inputs = vec![value.clone()];
                }
                _ => return resolved,
            }
            resolved.opcode = PcodeOpcode::Copy;
        }
        let transfers_control = matches!(
            op.opcode,
            PcodeOpcode::Branch
                | PcodeOpcode::CBranch
                | PcodeOpcode::BranchInd
                | PcodeOpcode::Call
                | PcodeOpcode::CallInd
                | PcodeOpcode::CallOther
                | PcodeOpcode::Return
        );
        if !transfers_control {
            for input in &mut resolved.inputs {
                if let Some(known) = known(input) {
                    *input = Varnode::constant(known.value as i64, input.size);
                }
            }
        }
        resolved
    }
}

fn written_once(block: &PcodeBasicBlock, instruction: &Instruction, at: Storage) -> bool {
    let writes = block.ops[instruction.ops.clone()]
        .iter()
        .filter_map(|op| op.output.as_ref().and_then(storage))
        .filter(|&other| overlap(at, other));
    at.0 == RUST_SLEIGH_UNIQUE_SPACE_ID && writes.count() == 1
}

fn instructions(block: &PcodeBasicBlock) -> Vec<Instruction> {
    let mut found: Vec<Instruction> = Vec::new();
    for (index, op) in block.ops.iter().enumerate() {
        match found.last_mut() {
            Some(last) if block.ops[last.ops.start].address == op.address => {
                last.ops.end = index + 1;
            }
            _ => found.push(Instruction {
                ops: index..index + 1,
                irregular: false,
            }),
        }
    }
    for instruction in &mut found {
        // A branch out of the block ends the instruction, unless some of its
        // ops run only when it is not taken.
        instruction.irregular = instruction.ops.clone().any(|index| {
            is_branch(&block.ops[index])
                && (index + 1 != instruction.ops.end
                    || is_instruction_local_branch(block, index, &block.ops[index]))
        });
    }
    found
}

fn is_branch(op: &PcodeOp) -> bool {
    matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch)
}

/// Whether an instruction before the last branches out of `block`.
fn leaves_in_the_middle(block: &PcodeBasicBlock) -> bool {
    let last = block.ops.last().map(|op| op.address);
    block.ops.iter().enumerate().any(|(index, op)| {
        is_branch(op) && Some(op.address) != last && !is_instruction_local_branch(block, index, op)
    })
}
