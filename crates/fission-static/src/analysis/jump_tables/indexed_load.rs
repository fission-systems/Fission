//! Where the targets of a lifted function's indirect jumps come from, for those
//! that cannot be tail calls: an indexed load, so a table dispatch whether or
//! not its table can be read, or a stack or frame slot, where the function may
//! have put one of its own labels.
//!
//! The target is followed back through its definitions, into predecessor blocks
//! where its own block holds none, and a match on any path counts.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use fission_cspec::RegisterNamer;
use fission_pcode_ir::block_cfg::{
    build_address_to_index_map, build_layout_fallthrough_map, build_predecessor_index_map,
    build_successor_index_map,
};
use fission_pcode_ir::space::{RUST_SLEIGH_UNIQUE_SPACE_ID, is_register_space_id};
use fission_pcode_ir::{PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

/// How many predecessor blocks back a definition is looked for.
const MAX_PREDECESSOR_DEPTH: usize = 32;

/// What a value on the way to a branch target is to that target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Role {
    /// The target itself, perhaps copied, widened or masked on the way.
    Target,
    /// Something the target is computed from: a value loaded here is an offset,
    /// not a pointer.
    Offset,
    /// Part of an address something on the way was loaded from.
    Address,
    /// The address the target itself was loaded from, so far a register plus or
    /// minus constants.
    Slot,
}

/// Why a target rules out a tail call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    IndexedLoad,
    FrameSlot,
}

/// The indirect jumps of one lifted function, by their sites.
#[derive(Debug, Default)]
pub(super) struct Sites {
    /// Every one the lift reached.
    pub reached: BTreeSet<u64>,
    /// Those whose target is computed from an indexed load.
    pub table_like: BTreeSet<u64>,
    /// Those whose target is loaded from a stack or frame slot.
    pub frame_slot: BTreeSet<u64>,
}

/// A varnode whose definition is looked for before op `end` of `block`.
#[derive(Clone, Copy)]
struct Wanted<'a> {
    vn: &'a Varnode,
    role: Role,
    block: usize,
    end: usize,
}

impl Wanted<'_> {
    fn key(&self) -> (usize, usize, Role, u64, u64, u32) {
        let vn = self.vn;
        (
            self.block,
            self.end,
            self.role,
            vn.space_id,
            vn.offset,
            vn.size,
        )
    }
}

/// The indirect jumps of `function`. `resolved` holds the targets of the
/// dispatches already read, which are paths too, and `registers` names the
/// stack and frame registers.
pub(super) fn classify(
    function: &PcodeFunction,
    resolved: &BTreeMap<u64, Vec<u64>>,
    registers: &RegisterNamer,
) -> Sites {
    let mut sites = Sites::default();
    let mut predecessors = None;
    for (block, code) in function.blocks.iter().enumerate() {
        let Some(end) = code
            .ops
            .iter()
            .rposition(|op| op.opcode == PcodeOpcode::BranchInd)
        else {
            continue;
        };
        let jump = &code.ops[end];
        sites.reached.insert(jump.address);
        let predecessors = predecessors.get_or_insert_with(|| predecessor_map(function, resolved));
        if let Some(vn) = jump.inputs.first() {
            let target = Wanted {
                vn,
                role: Role::Target,
                block,
                end,
            };
            match source_of(function, predecessors, registers, target) {
                Some(Source::IndexedLoad) => {
                    sites.table_like.insert(jump.address);
                }
                Some(Source::FrameSlot) => {
                    sites.frame_slot.insert(jump.address);
                }
                None => {}
            }
        }
    }
    sites
}

fn predecessor_map(
    function: &PcodeFunction,
    resolved: &BTreeMap<u64, Vec<u64>>,
) -> Vec<Vec<usize>> {
    let starts = build_address_to_index_map(function);
    let layout = build_layout_fallthrough_map(function);
    let mut successors = build_successor_index_map(function, &starts, &layout);
    // The lift wires a dispatch it inferred itself to those targets alone, so
    // the ones read afterwards are added.
    for (block, successors) in function.blocks.iter().zip(&mut successors) {
        let targets = block
            .ops
            .iter()
            .rev()
            .find(|op| op.opcode == PcodeOpcode::BranchInd)
            .and_then(|op| resolved.get(&op.address));
        successors.extend(
            targets
                .into_iter()
                .flatten()
                .filter_map(|target| starts.get(target).copied()),
        );
    }
    build_predecessor_index_map(&successors)
}

/// What the definitions behind `target` show: an indexed load when they scale a
/// non-constant, load from an address that adds two non-constants, or do
/// arithmetic on a loaded value; a frame slot when the target is loaded from
/// the stack or frame register plus or minus constants. A call between a
/// definition and its use is not seen to change the register, which can only
/// find a load that is not there.
fn source_of<'a>(
    function: &'a PcodeFunction,
    predecessors: &[Vec<usize>],
    registers: &RegisterNamer,
    target: Wanted<'a>,
) -> Option<Source> {
    let mut seen = HashSet::new();
    // Level by level, each one block further back.
    let mut level = vec![target];
    for _ in 0..=MAX_PREDECESSOR_DEPTH {
        let mut earlier = Vec::new();
        while let Some(wanted) = level.pop() {
            let Wanted {
                vn,
                role,
                block,
                end,
            } = wanted;
            if role == Role::Offset && is_memory(vn) {
                return Some(Source::IndexedLoad);
            }
            if vn.is_constant {
                continue;
            }
            // What the register holds is not asked: it names the frame.
            if role == Role::Slot
                && (registers.is_stack_pointer_varnode(vn)
                    || registers.is_frame_pointer_varnode(vn))
            {
                return Some(Source::FrameSlot);
            }
            if !seen.insert(wanted.key()) {
                continue;
            }
            let ops = &function.blocks[block].ops;
            let Some(at) = ops[..end].iter().rposition(|op| writes(op, vn)) else {
                earlier.extend(predecessors[block].iter().map(|&block| Wanted {
                    block,
                    end: function.blocks[block].ops.len(),
                    ..wanted
                }));
                continue;
            };
            let op = &ops[at];
            let mut follow = |vn: &'a Varnode, role: Role| {
                level.push(Wanted {
                    vn,
                    role,
                    block,
                    end: at,
                });
            };
            // Bytes this op leaves alone come from further back.
            if !writes_all(op, vn) {
                follow(vn, role);
            }
            // Arithmetic makes what it reads an offset, except in an address,
            // where it leaves a loaded pointer a pointer.
            let computed = match role {
                Role::Address | Role::Slot => Role::Address,
                Role::Target | Role::Offset => Role::Offset,
            };
            match op.opcode {
                PcodeOpcode::Copy
                | PcodeOpcode::Cast
                | PcodeOpcode::IntZExt
                | PcodeOpcode::IntSExt
                | PcodeOpcode::SubPiece => {
                    if let Some(input) = op.inputs.first() {
                        follow(input, role);
                    }
                }
                // A constant mask.
                PcodeOpcode::IntAnd if op.inputs.iter().any(|input| input.is_constant) => {
                    op.inputs.iter().for_each(|input| follow(input, role));
                }
                PcodeOpcode::IntMult | PcodeOpcode::IntLeft
                    if op.inputs.iter().any(|input| !input.is_constant) =>
                {
                    return Some(Source::IndexedLoad);
                }
                // The first input names the address space.
                PcodeOpcode::Load => {
                    if role == Role::Offset {
                        return Some(Source::IndexedLoad);
                    }
                    if let Some(address) = op.inputs.get(1) {
                        let slot = match role {
                            Role::Target => Role::Slot,
                            _ => Role::Address,
                        };
                        follow(address, slot);
                    }
                }
                PcodeOpcode::IntAdd
                    if matches!(role, Role::Address | Role::Slot)
                        && op.inputs.iter().all(|input| !input.is_constant) =>
                {
                    return Some(Source::IndexedLoad);
                }
                // A register plus or minus a constant is still its slot.
                PcodeOpcode::IntAdd
                    if role == Role::Slot && op.inputs.iter().any(|input| input.is_constant) =>
                {
                    op.inputs.iter().for_each(|input| follow(input, role));
                }
                PcodeOpcode::IntSub
                    if role == Role::Slot
                        && op.inputs.get(1).is_some_and(|input| input.is_constant) =>
                {
                    op.inputs.iter().for_each(|input| follow(input, role));
                }
                _ => op.inputs.iter().for_each(|input| follow(input, computed)),
            }
        }
        if earlier.is_empty() {
            return None;
        }
        level = earlier;
    }
    // Further back than the search goes: unclear, unless nothing in the
    // function writes what is still wanted.
    let unclear = level.iter().any(|wanted| {
        !seen.contains(&wanted.key())
            && function
                .blocks
                .iter()
                .flat_map(|block| &block.ops)
                .any(|op| writes(op, wanted.vn))
    });
    unclear.then_some(Source::IndexedLoad)
}

/// Whether `vn` is memory read directly, as `jmp [rip+x]` reads it.
fn is_memory(vn: &Varnode) -> bool {
    !vn.is_constant
        && vn.space_id != 0
        && vn.space_id != RUST_SLEIGH_UNIQUE_SPACE_ID
        && !is_register_space_id(vn.space_id)
}

/// Whether `op` writes any byte of `vn`.
fn writes(op: &PcodeOp, vn: &Varnode) -> bool {
    op.output.as_ref().is_some_and(|output| {
        output.space_id == vn.space_id
            && output.offset < vn.offset.saturating_add(u64::from(vn.size))
            && vn.offset < output.offset.saturating_add(u64::from(output.size))
    })
}

/// Whether `op` writes every byte of `vn`.
fn writes_all(op: &PcodeOp, vn: &Varnode) -> bool {
    op.output.as_ref().is_some_and(|output| {
        output.space_id == vn.space_id
            && output.offset <= vn.offset
            && output.offset.saturating_add(u64::from(output.size))
                >= vn.offset.saturating_add(u64::from(vn.size))
    })
}

#[cfg(test)]
mod tests {
    use fission_pcode_ir::PcodeBasicBlock;
    use fission_pcode_ir::space::RUST_SLEIGH_REGISTER_SPACE_ID;

    use super::*;

    fn register(offset: u64) -> Varnode {
        Varnode {
            space_id: RUST_SLEIGH_REGISTER_SPACE_ID,
            offset,
            size: 8,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn op(
        address: u64,
        opcode: PcodeOpcode,
        output: Option<Varnode>,
        inputs: &[Varnode],
    ) -> PcodeOp {
        PcodeOp {
            seq_num: 0,
            opcode,
            address,
            output,
            inputs: inputs.to_vec(),
            asm_mnemonic: None,
        }
    }

    /// The lift wired the dispatch to nothing that reaches the second jump, and
    /// the targets read afterwards do.
    #[test]
    fn a_target_read_after_the_lift_is_a_path() {
        let (target, index) = (register(0), register(8));
        let load = [
            op(
                0,
                PcodeOpcode::IntMult,
                Some(index.clone()),
                &[index.clone(), Varnode::constant(8, 8)],
            ),
            op(
                1,
                PcodeOpcode::Load,
                Some(target.clone()),
                &[Varnode::constant(3, 8), index],
            ),
            op(2, PcodeOpcode::BranchInd, None, &[register(16)]),
        ];
        let case = [op(16, PcodeOpcode::BranchInd, None, &[target])];
        let function = PcodeFunction {
            blocks: [(0, load.to_vec()), (16, case.to_vec())]
                .into_iter()
                .enumerate()
                .map(|(index, (start_address, ops))| PcodeBasicBlock {
                    index: index as u32,
                    start_address,
                    successors: Vec::new(),
                    ops,
                })
                .collect(),
        };

        let registers = RegisterNamer::from_options(&Default::default());
        let alone = classify(&function, &BTreeMap::new(), &registers);
        assert!(alone.table_like.is_empty(), "{alone:?}");
        let sites = classify(&function, &BTreeMap::from([(2, vec![16])]), &registers);
        assert_eq!(sites.reached, BTreeSet::from([2, 16]));
        assert_eq!(sites.table_like, BTreeSet::from([16]));
    }
}
