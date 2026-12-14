//! Dominance-aware value numbering over the scalar SSA side table
//! (research prototype, #1227).
//!
//! # What this is
//!
//! A hash-based value numbering that groups [`SsaValueId`]s computing the same
//! value into congruence classes, plus an availability analysis that says where
//! a value is still held by its storage. It **publishes facts and rewrites
//! nothing**: no pass calls it and no code is moved, merged or deleted. See
//! "Status" below.
//!
//! # Two separate claims
//!
//! The scalar SSA ([`NirScalarSsa`]) names *storage versions*: it gives a
//! register a new value at each p-code write, but not at a call that clobbers
//! it. So "same SSA value" does not mean "same runtime content", and the facts
//! are split accordingly.
//!
//! * **Congruence** (`class_of`): two values in one class were *computed* equal.
//!   Classes are keyed by opcode, output width, and the classes of the operands
//!   (sorted for the commutative integer and boolean operations); constants by
//!   value and width; a phi by its block and the classes arriving per
//!   predecessor. An operand contributes its class only if it is still held by
//!   its storage at the use, otherwise the result gets a fresh class.
//! * **Availability** (`clean_holders_before`): value `v` is *held* at a site
//!   when, on every path to that site, the last thing that happened to its
//!   storage was the definition of `v`. A held value's definition therefore
//!   dominates the site; dominance is a consequence of the analysis, and is
//!   re-checked from the dominator tree as an independent guard.
//!
//! The consumable statement combines both: **two held values of one class have
//! identical storage contents at that site.** A [`Redundancy`] is the special
//! case "this operation output recomputes what `leader`'s storage already
//! holds", per SSA piece; an [`OperationRedundancy`] says the same of a whole
//! operation against an earlier operation's whole output varnode.
//!
//! # Effect guards
//!
//! * `CALL`, `CALLIND` and `CALLOTHER` end availability of every value: the
//!   callee or user op may write any register or temporary. The barrier acts
//!   as a definition of every storage: afterwards each one holds a
//!   *post-barrier version*, unknown but the same for every read until the
//!   next write or barrier, so numbering resumes after a call.
//! * Where the paths into a block disagree about a storage and the SSA placed
//!   no phi for it (one path crossed a call, or an opaque block), the storage
//!   gets a *block-entry version* with the same meaning: unknown, but stable
//!   for the reads that follow.
//! * A write to a storage ends availability of whatever it held.
//! * Storage in a space that is not provably register or unique under the
//!   function's own numbering ([`function_unique_space_id`]) is never held.
//!   Space 3 is the unique space in one numbering and RAM in the other, and a
//!   RAM cell can change behind a `STORE`.
//! * A block containing an instruction-local branch (a cmov-style skip or a
//!   bit-scan loop) is *opaque*: its definitions are conditional or repeated,
//!   so nothing it writes is held and everything it writes gets a fresh class.
//!   If it also contains a barrier, nothing at all is held inside it.
//!
//! # Not modelled (results get a fresh class)
//!
//! `LOAD` (no load numbering: the issue gates it on validated alias queries),
//! floating point, `MULTIEQUAL`, `INDIRECT`, pointer and bit-field ops, any
//! operand outside the scalar SSA, and accesses the SSA pieces do not tile.
//! Division and remainder are numbered: they are deterministic when they do
//! not trap, and a class is a statement about equality, **not permission to
//! speculate** or hoist a computation above its original guard.
//!
//! # Status
//!
//! Analysis-only with no consumer. Per the repository's measurement rule it
//! makes **no decompiler-quality claim**; nothing here was measured on a corpus
//! row. The backing is the differential test suite in
//! `ssa_value_numbering/tests.rs`: an independent concrete interpreter checks
//! every published equality on generated functions, with negative controls and
//! a comparison against the existing block-local p-code CSE.

use crate::midend::HashMap;
use std::collections::BTreeMap;

use fission_midend_core::ir::{
    NirScalarSsa, SSA_ENTRY_PREDECESSOR, SsaAccessPiece, SsaOpSite, SsaStorageKey, SsaUseSite,
    SsaValueDefinition, SsaValueId,
};
use fission_pcode_ir::block_cfg::is_instruction_local_branch;
use fission_pcode_ir::pcode::optimizer::passes::function_unique_space_id;
use fission_pcode_ir::space::{
    REGISTER_SPACE_ID, RUST_SLEIGH_ALT_REGISTER_SPACE_ID, RUST_SLEIGH_REGISTER_SPACE_ID,
    RUST_SLEIGH_UNIQUE_SPACE_ID,
};
use fission_pcode_ir::{PcodeFunction, PcodeOp, PcodeOpcode};

#[cfg(test)]
mod tests;

/// A congruence class of SSA values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(in crate::midend) struct ValueClassId(pub u32);

/// Why facts may or may not be consumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::midend) enum NumberingOutcome {
    /// Facts satisfy the contract in the module docs.
    Converged,
    /// Availability did not reach a fixed point within budget; no facts.
    BudgetExhausted,
    /// Outside the supported subset; no facts.
    Unsupported(&'static str),
}

/// Knobs for [`number_ssa_values`].
#[derive(Debug, Clone)]
pub(in crate::midend) struct ValueNumberingConfig {
    /// Maximum block evaluations spent on the availability fixed point.
    pub max_block_visits: usize,
    /// Maximum class members scanned when looking for a redundancy leader.
    pub max_leader_scan: usize,
}

impl Default for ValueNumberingConfig {
    fn default() -> Self {
        Self {
            max_block_visits: 50_000,
            max_leader_scan: 64,
        }
    }
}

/// An operation output that recomputes a value some storage already holds.
///
/// Immediately before the operation at `site` executes, `leader`'s storage
/// contains the value the operation is about to write into `value`'s storage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::midend) struct Redundancy {
    pub site: SsaOpSite,
    pub value: SsaValueId,
    pub leader: SsaValueId,
}

/// A whole operation that recomputes what an earlier operation's output
/// varnode still holds.
///
/// Immediately before the operation at `site` executes, the output varnode of
/// the operation at `leader` contains, byte for byte, the value the operation
/// at `site` is about to write. Unlike [`Redundancy`] this does not need the
/// two outputs to be split into the same SSA pieces, and the recomputing
/// operation may write storage that is itself never held (a RAM cell).
/// `COPY` operations are never reported: copying a value is not recomputing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::midend) struct OperationRedundancy {
    pub site: SsaOpSite,
    pub leader: SsaOpSite,
}

/// Work accounting, reported by the differential tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in crate::midend) struct ValueNumberingStats {
    /// Block evaluations spent on the availability fixed point.
    pub block_visits: usize,
    /// Congruence classes allocated (including helper classes for wide accesses).
    pub classes: usize,
    /// Classes with at least two SSA values.
    pub shared_classes: usize,
    /// Leader searches cut short by `max_leader_scan`.
    pub truncated_leader_scans: usize,
}

const NO_HOLDER: u32 = u32::MAX;

/// Structural identity of a computed value.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum ExprKey {
    Const {
        value: u64,
        size: u32,
    },
    Op {
        opcode: PcodeOpcode,
        out_size: u32,
        inputs: Vec<(ValueClassId, u32)>,
    },
    /// A wide value assembled from pieces at physical byte offsets.
    Concat(Vec<(u32, u32, ValueClassId)>),
    /// The bytes at a physical offset of a wider value.
    Slice {
        parent: ValueClassId,
        byte_offset: u32,
        size: u32,
    },
    Phi {
        block: u32,
        operands: Vec<(u32, ValueClassId)>,
    },
}

#[derive(Default)]
struct ClassTable {
    sizes: Vec<u32>,
    keys: Vec<Option<ExprKey>>,
    interned: HashMap<ExprKey, ValueClassId>,
}

impl ClassTable {
    fn fresh(&mut self, size: u32) -> ValueClassId {
        let id = ValueClassId(self.sizes.len() as u32);
        self.sizes.push(size);
        self.keys.push(None);
        id
    }

    fn intern(&mut self, key: ExprKey, size: u32) -> ValueClassId {
        if let Some(&id) = self.interned.get(&key) {
            return id;
        }
        let id = self.fresh(size);
        self.keys[id.0 as usize] = Some(key.clone());
        self.interned.insert(key, id);
        id
    }

    fn size(&self, class: ValueClassId) -> u32 {
        self.sizes[class.0 as usize]
    }

    fn slice(&mut self, parent: ValueClassId, byte_offset: u32, size: u32) -> ValueClassId {
        if byte_offset == 0 && size == self.size(parent) {
            return parent;
        }
        match self.keys[parent.0 as usize].clone() {
            Some(ExprKey::Concat(pieces)) => {
                if let Some(&(_, _, class)) = pieces
                    .iter()
                    .find(|&&(offset, piece_size, _)| offset == byte_offset && piece_size == size)
                {
                    return class;
                }
            }
            Some(ExprKey::Slice {
                parent: grandparent,
                byte_offset: base,
                ..
            }) => return self.slice(grandparent, base + byte_offset, size),
            _ => {}
        }
        self.intern(
            ExprKey::Slice {
                parent,
                byte_offset,
                size,
            },
            size,
        )
    }

    /// Class of a wide value made of `pieces` tiling `[0, total)`.
    fn concat(&mut self, pieces: Vec<(u32, u32, ValueClassId)>, total: u32) -> ValueClassId {
        if let [(0, size, class)] = pieces[..] {
            if size == total {
                return class;
            }
        }
        // Pieces that are consecutive slices of one value are that value (or a
        // slice of it) again: a register read back whole after a whole write.
        let mut common: Option<(ValueClassId, u32)> = None;
        let mut all_slices = true;
        for &(offset, size, class) in &pieces {
            match &self.keys[class.0 as usize] {
                Some(ExprKey::Slice {
                    parent,
                    byte_offset,
                    size: slice_size,
                }) if *slice_size == size && *byte_offset >= offset => {
                    let base = byte_offset - offset;
                    match common {
                        None => common = Some((*parent, base)),
                        Some(expected) if expected == (*parent, base) => {}
                        Some(_) => all_slices = false,
                    }
                }
                _ => all_slices = false,
            }
        }
        if all_slices {
            if let Some((parent, base)) = common {
                if base + total <= self.size(parent) {
                    return self.slice(parent, base, total);
                }
            }
        }
        self.intern(ExprKey::Concat(pieces), total)
    }
}

/// Published result of one numbering run.
#[derive(Debug, Clone)]
pub(in crate::midend) struct SsaValueNumbering {
    pub outcome: NumberingOutcome,
    pub stats: ValueNumberingStats,
    class_of: Vec<Option<ValueClassId>>,
    members: Vec<Vec<SsaValueId>>,
    redundancies: Vec<Redundancy>,
    operation_redundancies: Vec<OperationRedundancy>,
    /// Holder per storage at block entry, before the block's phis. `None` for
    /// blocks the entry cannot reach.
    held_in: Vec<Option<Vec<u32>>>,
    model: Model,
}

/// The parts of the effect model shared by the fixed point, the numbering walk
/// and the availability replay, so the three cannot drift apart.
#[derive(Debug, Clone, Default)]
struct Model {
    storage_index: BTreeMap<SsaStorageKey, u32>,
    /// Dense by `SsaValueId`.
    value_storage: Vec<u32>,
    /// Dense by storage index: may a value in this storage ever be held?
    storage_trackable: Vec<bool>,
    /// Dense by block.
    opaque: Vec<bool>,
    /// Dense by block: an opaque block that also contains a barrier.
    opaque_with_barrier: Vec<bool>,
    /// Number of SSA values; holder ids at or above it are post-barrier versions.
    value_count: u32,
}

impl Model {
    fn is_barrier(op: &PcodeOp) -> bool {
        matches!(
            op.opcode,
            PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
        )
    }

    /// Apply the effects that happen on entry to `block`: the phis define
    /// their outputs, then an opaque block's own effects are applied up front,
    /// because they may happen in any order, repeatedly, or not at all.
    fn enter_block(
        &self,
        held: &mut [u32],
        block: usize,
        pcode: &PcodeFunction,
        ssa: &NirScalarSsa,
    ) {
        for phi in ssa.phis.get(&(block as u32)).into_iter().flatten() {
            self.define(held, phi.output, false);
        }
        if self.opaque_with_barrier[block] {
            held.fill(NO_HOLDER);
        } else if self.opaque[block] {
            for op_index in 0..pcode.blocks[block].ops.len() {
                let site = SsaOpSite {
                    block: block as u32,
                    op: op_index as u32,
                };
                for piece in ssa.operation_outputs.get(&site).into_iter().flatten() {
                    held[self.value_storage[piece.value.0 as usize] as usize] = NO_HOLDER;
                }
            }
        }
    }

    /// Apply the effects of the operation at `site`.
    ///
    /// A barrier behaves like a definition of every storage: afterwards each
    /// trackable storage holds a *post-barrier version*, an unknown value that
    /// is nevertheless the same for every read until the next write or
    /// barrier. That is what lets numbering resume after a call.
    ///
    /// One version id per storage serves every barrier. A barrier ends
    /// *every* holder, so two values that are both held were both defined
    /// after the most recent barrier on every path, and "the version of this
    /// storage" means the same dynamic contents to both. (The block-entry
    /// versions below cannot share ids this way: entering a block ends no
    /// holders.)
    fn step(&self, held: &mut [u32], site: SsaOpSite, op: &PcodeOp, ssa: &NirScalarSsa) {
        if Self::is_barrier(op) {
            for (index, slot) in held.iter_mut().enumerate() {
                *slot = if self.storage_trackable[index] {
                    self.value_count + index as u32
                } else {
                    NO_HOLDER
                };
            }
        }
        let opaque = self.opaque[site.block as usize];
        for piece in ssa.operation_outputs.get(&site).into_iter().flatten() {
            self.define(held, piece.value, opaque);
        }
    }

    fn define(&self, held: &mut [u32], value: SsaValueId, conditional: bool) {
        let storage = self.value_storage[value.0 as usize] as usize;
        held[storage] = if conditional || !self.storage_trackable[storage] {
            NO_HOLDER
        } else {
            value.0
        };
    }

    fn is_held(&self, held: &[u32], value: SsaValueId) -> bool {
        held[self.value_storage[value.0 as usize] as usize] == value.0
    }

    /// The post-barrier version the storage of `value` holds, if any.
    fn version_held(&self, held: &[u32], value: SsaValueId) -> Option<u32> {
        let holder = held[self.value_storage[value.0 as usize] as usize];
        (holder != NO_HOLDER && holder >= self.value_count).then_some(holder)
    }
}

impl SsaValueNumbering {
    fn without_facts(outcome: NumberingOutcome) -> Self {
        Self {
            outcome,
            stats: ValueNumberingStats::default(),
            class_of: Vec::new(),
            members: Vec::new(),
            redundancies: Vec::new(),
            operation_redundancies: Vec::new(),
            held_in: Vec::new(),
            model: Model::default(),
        }
    }

    fn is_converged(&self) -> bool {
        self.outcome == NumberingOutcome::Converged
    }

    /// The congruence class of `value`; `None` when there are no facts or the
    /// value sits in a block the entry cannot reach.
    pub(in crate::midend) fn class_of(&self, value: SsaValueId) -> Option<ValueClassId> {
        if !self.is_converged() {
            return None;
        }
        self.class_of.get(value.0 as usize).copied().flatten()
    }

    /// SSA values in `class`, in ascending id order.
    pub(in crate::midend) fn members(&self, class: ValueClassId) -> &[SsaValueId] {
        if !self.is_converged() {
            return &[];
        }
        self.members
            .get(class.0 as usize)
            .map_or(&[], Vec::as_slice)
    }

    /// Operations that recompute an available value, in program order.
    pub(in crate::midend) fn redundancies(&self) -> &[Redundancy] {
        if !self.is_converged() {
            return &[];
        }
        &self.redundancies
    }

    /// Whole operations that recompute an earlier operation's still-held
    /// output, in program order.
    pub(in crate::midend) fn operation_redundancies(&self) -> &[OperationRedundancy] {
        if !self.is_converged() {
            return &[];
        }
        &self.operation_redundancies
    }

    /// The values whose storage provably holds them immediately before the
    /// operation at `site` executes, in ascending id order. Empty when there
    /// are no facts.
    pub(in crate::midend) fn clean_holders_before(
        &self,
        pcode: &PcodeFunction,
        ssa: &NirScalarSsa,
        site: SsaOpSite,
    ) -> Vec<SsaValueId> {
        let Some(held) = self.held_before(pcode, ssa, site) else {
            return Vec::new();
        };
        let mut holders: Vec<SsaValueId> = held
            .into_iter()
            .filter(|&holder| holder < self.model.value_count)
            .map(SsaValueId)
            .collect();
        holders.sort_unstable();
        holders
    }

    /// Groups of two or more held values of one class before `site`: within a
    /// group, every storage contains the same bytes at that point.
    pub(in crate::midend) fn equal_groups_before(
        &self,
        pcode: &PcodeFunction,
        ssa: &NirScalarSsa,
        site: SsaOpSite,
    ) -> Vec<Vec<SsaValueId>> {
        let mut by_class: BTreeMap<ValueClassId, Vec<SsaValueId>> = BTreeMap::new();
        for value in self.clean_holders_before(pcode, ssa, site) {
            if let Some(class) = self.class_of(value) {
                by_class.entry(class).or_default().push(value);
            }
        }
        by_class
            .into_values()
            .filter(|group| group.len() >= 2)
            .collect()
    }

    fn held_before(
        &self,
        pcode: &PcodeFunction,
        ssa: &NirScalarSsa,
        site: SsaOpSite,
    ) -> Option<Vec<u32>> {
        if !self.is_converged() {
            return None;
        }
        let block = site.block as usize;
        let mut held = self.held_in.get(block)?.clone()?;
        let ops = &pcode.blocks.get(block)?.ops;
        self.model.enter_block(&mut held, block, pcode, ssa);
        for (op_index, op) in ops.iter().enumerate().take(site.op as usize) {
            let at = SsaOpSite {
                block: site.block,
                op: op_index as u32,
            };
            self.model.step(&mut held, at, op, ssa);
        }
        Some(held)
    }
}

/// Dominator-tree intervals for constant-time block dominance queries.
struct DomIntervals {
    pre: Vec<u32>,
    post: Vec<u32>,
    reachable: Vec<bool>,
}

impl DomIntervals {
    fn build(idom: &[Option<usize>]) -> Self {
        let n = idom.len();
        let mut children = vec![Vec::new(); n];
        for (block, parent) in idom.iter().enumerate() {
            if let Some(parent) = *parent {
                if parent < n && parent != block {
                    children[parent].push(block);
                }
            }
        }
        let (mut pre, mut post, mut reachable) = (vec![0; n], vec![0; n], vec![false; n]);
        let mut clock = 0u32;
        let mut stack: Vec<(usize, usize)> = Vec::new();
        if n != 0 {
            stack.push((0, 0));
            reachable[0] = true;
            pre[0] = clock;
            clock += 1;
        }
        while let Some(&mut (node, ref mut next)) = stack.last_mut() {
            if *next < children[node].len() {
                let child = children[node][*next];
                *next += 1;
                if !reachable[child] {
                    reachable[child] = true;
                    pre[child] = clock;
                    clock += 1;
                    stack.push((child, 0));
                }
            } else {
                post[node] = clock;
                clock += 1;
                stack.pop();
            }
        }
        Self {
            pre,
            post,
            reachable,
        }
    }

    fn block_dominates(&self, a: usize, b: usize) -> bool {
        self.reachable[a]
            && self.reachable[b]
            && self.pre[a] <= self.pre[b]
            && self.post[b] <= self.post[a]
    }

    /// Does the definition of a value execute before `site` on every path?
    fn definition_dominates(&self, definition: SsaValueDefinition, site: SsaOpSite) -> bool {
        let block = site.block as usize;
        match definition {
            SsaValueDefinition::Input => self.reachable[block],
            SsaValueDefinition::Phi { block: phi_block } => {
                self.block_dominates(phi_block as usize, block)
            }
            SsaValueDefinition::Operation(def) => {
                if def.block == site.block {
                    def.op < site.op
                } else {
                    self.block_dominates(def.block as usize, block)
                }
            }
        }
    }
}

fn reverse_postorder(successors: &[Vec<usize>]) -> Vec<usize> {
    let n = successors.len();
    let mut visited = vec![false; n];
    let mut postorder = Vec::with_capacity(n);
    let mut stack: Vec<(usize, usize)> = Vec::new();
    if n != 0 {
        visited[0] = true;
        stack.push((0, 0));
    }
    while let Some(&mut (node, ref mut next)) = stack.last_mut() {
        if *next < successors[node].len() {
            let successor = successors[node][*next];
            *next += 1;
            if successor < n && !visited[successor] {
                visited[successor] = true;
                stack.push((successor, 0));
            }
        } else {
            postorder.push(node);
            stack.pop();
        }
    }
    postorder.reverse();
    postorder
}

/// Integer and boolean operations whose result depends only on operand values.
fn is_numbered_opcode(opcode: PcodeOpcode) -> bool {
    use PcodeOpcode::*;
    matches!(
        opcode,
        Copy | IntZExt
            | IntSExt
            | IntAdd
            | IntSub
            | IntMult
            | IntDiv
            | IntSDiv
            | IntRem
            | IntSRem
            | IntAnd
            | IntOr
            | IntXor
            | IntNegate
            | Int2Comp
            | IntLeft
            | IntRight
            | IntSRight
            | IntEqual
            | IntNotEqual
            | IntLess
            | IntLessEqual
            | IntSLess
            | IntSLessEqual
            | IntCarry
            | IntSCarry
            | IntSBorrow
            | BoolNegate
            | BoolAnd
            | BoolOr
            | BoolXor
            | SubPiece
            | Piece
            | PopCount
            | LzCount
    )
}

/// Operations where swapping the two operands cannot change the result.
/// Deliberately a local list: `PcodeOpcode::is_commutative` also admits
/// floating-point operations, which are not numbered here.
fn is_commutative_integer(opcode: PcodeOpcode) -> bool {
    use PcodeOpcode::*;
    matches!(
        opcode,
        IntAdd
            | IntMult
            | IntAnd
            | IntOr
            | IntXor
            | IntEqual
            | IntNotEqual
            | IntCarry
            | IntSCarry
            | BoolAnd
            | BoolOr
            | BoolXor
    )
}

/// Which SSA value each storage holds at each program point.
///
/// The scalar SSA does not define a register at a call that clobbers it, so
/// a use of an SSA value does not by itself say the storage still contains
/// that value. This is the missing half: a forward must-analysis with one
/// holder per storage (see the module docs, "Effect guards"). It is shared by
/// every analysis that reads values through the scalar SSA.
#[derive(Debug, Clone, Default)]
pub(in crate::midend) struct SsaAvailability {
    model: Model,
    /// Holder per storage at block entry, before the block's phis.
    held_in: Vec<Option<Vec<u32>>>,
    /// Holder per storage where control leaves the block.
    held_out: Vec<Option<Vec<u32>>>,
    rpo: Vec<usize>,
    /// Block evaluations the fixed point took.
    pub block_visits: usize,
}

impl SsaAvailability {
    /// Run the availability analysis for `ssa`, the scalar SSA of `pcode`,
    /// over the CFG the SSA was built on.
    pub(in crate::midend) fn compute(
        pcode: &PcodeFunction,
        ssa: &NirScalarSsa,
        successors: &[Vec<usize>],
        predecessors: &[Vec<usize>],
        max_block_visits: usize,
    ) -> Result<Self, NumberingOutcome> {
        let n = pcode.blocks.len();
        if successors.len() != n || predecessors.len() != n {
            return Err(NumberingOutcome::Unsupported(
                "CFG does not match the function",
            ));
        }
        if pcode.validate().is_err() {
            return Err(NumberingOutcome::Unsupported("structurally invalid p-code"));
        }
        if ssa.validate_shape().is_err() {
            return Err(NumberingOutcome::Unsupported("malformed scalar SSA"));
        }
        let Some(unique_space) = function_unique_space_id(pcode) else {
            return Err(NumberingOutcome::Unsupported(
                "no address-space numbering evidence",
            ));
        };
        let scalar_spaces: &[u64] = if unique_space == RUST_SLEIGH_UNIQUE_SPACE_ID {
            &[
                RUST_SLEIGH_UNIQUE_SPACE_ID,
                RUST_SLEIGH_REGISTER_SPACE_ID,
                RUST_SLEIGH_ALT_REGISTER_SPACE_ID,
            ]
        } else {
            &[unique_space, REGISTER_SPACE_ID]
        };

        let mut model = Model::default();
        for value in &ssa.values {
            let next = model.storage_index.len() as u32;
            let index = *model.storage_index.entry(value.storage).or_insert(next);
            if index == next {
                model
                    .storage_trackable
                    .push(scalar_spaces.contains(&value.storage.space_id));
            }
            model.value_storage.push(index);
        }
        model.opaque = pcode
            .blocks
            .iter()
            .map(|block| {
                block.ops.iter().enumerate().any(|(op_index, op)| {
                    matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch)
                        && is_instruction_local_branch(block, op_index, op)
                })
            })
            .collect();

        model.value_count = ssa.values.len() as u32;
        model.opaque_with_barrier = pcode
            .blocks
            .iter()
            .zip(&model.opaque)
            .map(|(block, &opaque)| opaque && block.ops.iter().any(Model::is_barrier))
            .collect();

        let rpo = reverse_postorder(successors);
        let storage_count = model.storage_index.len();
        // Holder ids: SSA values, then one post-barrier version per storage, then
        // one block-entry version per (block, storage).
        let entry_version_base = u64::from(model.value_count) + storage_count as u64;
        let holder_ids = entry_version_base + n as u64 * storage_count as u64;
        if holder_ids >= u64::from(NO_HOLDER) {
            return Err(NumberingOutcome::Unsupported(
                "too many storage versions to index",
            ));
        }
        let entry_version_base = entry_version_base as u32;
        let mut block_visits = 0usize;

        // ---- availability: forward must-analysis, one holder per storage --------
        let mut held_in: Vec<Option<Vec<u32>>> = vec![None; n];
        let mut held_out: Vec<Option<Vec<u32>>> = vec![None; n];
        let mut entry = vec![NO_HOLDER; storage_count];
        for (&storage, &value) in &ssa.inputs {
            let index = model.storage_index[&storage] as usize;
            if model.storage_trackable[index] {
                entry[index] = value.0;
            }
        }
        loop {
            let mut changed = false;
            for &block in &rpo {
                block_visits += 1;
                if block_visits > max_block_visits {
                    return Err(NumberingOutcome::BudgetExhausted);
                }
                let mut held = if block == 0 {
                    Some(entry.clone())
                } else {
                    None
                };
                for &pred in &predecessors[block] {
                    let Some(pred_out) = held_out.get(pred).and_then(Option::as_ref) else {
                        continue; // not yet visited: top
                    };
                    match &mut held {
                        None => held = Some(pred_out.clone()),
                        Some(current) => {
                            for (slot, &other) in current.iter_mut().zip(pred_out) {
                                if *slot != other {
                                    *slot = NO_HOLDER;
                                }
                            }
                        }
                    }
                }
                let Some(mut held) = held else { continue };
                // Where the paths into this block disagree, or none of them knows,
                // the storage still holds *something*, and that something is the
                // same for every read until the next write or barrier. Name it: a
                // block-entry version, the phi the SSA did not need to place.
                let base = entry_version_base + (block * storage_count) as u32;
                for (index, slot) in held.iter_mut().enumerate() {
                    if *slot == NO_HOLDER && model.storage_trackable[index] {
                        *slot = base + index as u32;
                    }
                }
                if held_in[block].as_ref() != Some(&held) {
                    held_in[block] = Some(held.clone());
                    changed = true;
                }
                let mut state = held;
                model.enter_block(&mut state, block, pcode, ssa);
                for (op_index, op) in pcode.blocks[block].ops.iter().enumerate() {
                    let site = SsaOpSite {
                        block: block as u32,
                        op: op_index as u32,
                    };
                    model.step(&mut state, site, op, ssa);
                }
                if held_out[block].as_ref() != Some(&state) {
                    held_out[block] = Some(state);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }

        Ok(Self {
            model,
            held_in,
            held_out,
            rpo,
            block_visits,
        })
    }

    /// Blocks reachable from the entry, in reverse postorder.
    pub(in crate::midend) fn reverse_postorder(&self) -> &[usize] {
        &self.rpo
    }

    /// The holder state on entry to `block`, before its phis; `None` when the
    /// entry cannot reach the block. Advance it with [`Self::enter_block`]
    /// and [`Self::step`].
    pub(in crate::midend) fn block_entry(&self, block: usize) -> Option<Vec<u32>> {
        self.held_in.get(block)?.clone()
    }

    /// Apply the effects of entering `block` (its phis, and an opaque
    /// block's up-front kills) to a holder state.
    pub(in crate::midend) fn enter_block(
        &self,
        held: &mut [u32],
        block: usize,
        pcode: &PcodeFunction,
        ssa: &NirScalarSsa,
    ) {
        self.model.enter_block(held, block, pcode, ssa);
    }

    /// Apply the effects of the operation at `site` to a holder state.
    pub(in crate::midend) fn step(
        &self,
        held: &mut [u32],
        site: SsaOpSite,
        op: &PcodeOp,
        ssa: &NirScalarSsa,
    ) {
        self.model.step(held, site, op, ssa);
    }

    /// Does the storage of `value` hold exactly `value` under `held`?
    pub(in crate::midend) fn is_held(&self, held: &[u32], value: SsaValueId) -> bool {
        self.model.is_held(held, value)
    }

    /// Is `value` still held where control leaves `block`?
    pub(in crate::midend) fn held_at_exit(&self, block: usize, value: SsaValueId) -> bool {
        self.held_out
            .get(block)
            .and_then(Option::as_ref)
            .is_some_and(|out| self.model.is_held(out, value))
    }

    /// The SSA values whose storage provably holds them immediately before
    /// the operation at `site` executes, in ascending id order. Empty for a
    /// site the entry cannot reach.
    pub(in crate::midend) fn holders_before(
        &self,
        pcode: &PcodeFunction,
        ssa: &NirScalarSsa,
        site: SsaOpSite,
    ) -> Vec<SsaValueId> {
        let block = site.block as usize;
        let (Some(mut held), Some(pcode_block)) =
            (self.block_entry(block), pcode.blocks.get(block))
        else {
            return Vec::new();
        };
        self.model.enter_block(&mut held, block, pcode, ssa);
        for (op_index, op) in pcode_block.ops.iter().enumerate().take(site.op as usize) {
            let at = SsaOpSite {
                block: site.block,
                op: op_index as u32,
            };
            self.model.step(&mut held, at, op, ssa);
        }
        let mut holders: Vec<SsaValueId> = held
            .into_iter()
            .filter(|&holder| holder < self.model.value_count)
            .map(SsaValueId)
            .collect();
        holders.sort_unstable();
        holders
    }

    /// Is `op` an operation after which no register or temporary can be
    /// assumed to hold what it held before (a call or a user op)?
    pub(in crate::midend) fn is_barrier(op: &PcodeOp) -> bool {
        Model::is_barrier(op)
    }

    /// May a value in `storage_space` ever be held, under this function's
    /// address-space numbering? `false` for RAM-like spaces.
    pub(in crate::midend) fn tracks_value(&self, value: SsaValueId) -> bool {
        self.model
            .value_storage
            .get(value.0 as usize)
            .is_some_and(|&storage| self.model.storage_trackable[storage as usize])
    }

    /// Does `block` contain an instruction-local branch?
    pub(in crate::midend) fn is_opaque(&self, block: usize) -> bool {
        self.model.opaque.get(block).copied().unwrap_or(true)
    }
}

/// Number the values of `ssa`, the scalar SSA of `pcode`.
///
/// `successors` and `idom` must be the CFG and immediate dominators the SSA
/// was built on (`build_scalar_ssa_with_dominators` returns both).
pub(in crate::midend) fn number_ssa_values(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    successors: &[Vec<usize>],
    predecessors: &[Vec<usize>],
    idom: &[Option<usize>],
    config: &ValueNumberingConfig,
) -> SsaValueNumbering {
    let n = pcode.blocks.len();
    if idom.len() != n {
        return SsaValueNumbering::without_facts(NumberingOutcome::Unsupported(
            "CFG does not match the function",
        ));
    }
    let SsaAvailability {
        model,
        held_in,
        held_out,
        rpo,
        block_visits,
    } = match SsaAvailability::compute(
        pcode,
        ssa,
        successors,
        predecessors,
        config.max_block_visits,
    ) {
        Ok(availability) => availability,
        Err(outcome) => return SsaValueNumbering::without_facts(outcome),
    };
    let dom = DomIntervals::build(idom);
    let mut stats = ValueNumberingStats {
        block_visits,
        ..ValueNumberingStats::default()
    };

    // ---- numbering: one reverse-postorder pass ------------------------------
    let mut table = ClassTable::default();
    let mut class_of: Vec<Option<ValueClassId>> = vec![None; ssa.values.len()];
    let mut members: Vec<Vec<SsaValueId>> = Vec::new();
    let mut redundancies = Vec::new();
    let mut operation_redundancies = Vec::new();
    // Numbered operations by the class of their whole output, in visit order.
    let mut whole_outputs: HashMap<ValueClassId, Vec<SsaOpSite>> = HashMap::default();
    let mut versions: HashMap<u32, ValueClassId> = HashMap::default();

    let assign = |class_of: &mut Vec<Option<ValueClassId>>,
                  members: &mut Vec<Vec<SsaValueId>>,
                  value: SsaValueId,
                  class: ValueClassId| {
        class_of[value.0 as usize] = Some(class);
        if members.len() <= class.0 as usize {
            members.resize(class.0 as usize + 1, Vec::new());
        }
        members[class.0 as usize].push(value);
    };

    for (&storage, &value) in &ssa.inputs {
        let class = table.fresh(storage.size);
        assign(&mut class_of, &mut members, value, class);
    }

    for &block in &rpo {
        let Some(mut held) = held_in[block].clone() else {
            continue;
        };

        for phi in ssa.phis.get(&(block as u32)).into_iter().flatten() {
            let size = phi.storage.size;
            let mut operands = Vec::with_capacity(phi.operands.len());
            let mut known = !phi.operands.is_empty();
            for operand in &phi.operands {
                // What the predecessor's exit actually leaves in the storage.
                let arriving = if operand.predecessor == SSA_ENTRY_PREDECESSOR {
                    None
                } else {
                    held_out
                        .get(operand.predecessor as usize)
                        .and_then(Option::as_ref)
                        .and_then(|out| {
                            held_class(
                                &mut table,
                                &class_of,
                                &mut versions,
                                &model,
                                out,
                                ssa,
                                operand.value,
                            )
                        })
                };
                match arriving {
                    Some(class) => operands.push((operand.predecessor, class)),
                    None => known = false,
                }
            }
            let class = if !known {
                table.fresh(size)
            } else if operands.iter().all(|&(_, class)| class == operands[0].1) {
                operands[0].1
            } else {
                operands.sort_unstable();
                table.intern(
                    ExprKey::Phi {
                        block: block as u32,
                        operands,
                    },
                    size,
                )
            };
            assign(&mut class_of, &mut members, phi.output, class);
        }
        model.enter_block(&mut held, block, pcode, ssa);

        for (op_index, op) in pcode.blocks[block].ops.iter().enumerate() {
            let site = SsaOpSite {
                block: block as u32,
                op: op_index as u32,
            };
            if let (Some(output), Some(pieces)) = (&op.output, ssa.operation_outputs.get(&site)) {
                let computed = if model.opaque[block] || !is_numbered_opcode(op.opcode) {
                    None
                } else {
                    operation_class(
                        &mut table,
                        &class_of,
                        &mut versions,
                        &model,
                        &held,
                        ssa,
                        site,
                        op,
                    )
                };
                let numbered = computed.is_some();
                let whole = computed.unwrap_or_else(|| table.fresh(output.size));
                let tiles = pieces_tile(ssa, pieces, output.size);
                if numbered && tiles {
                    let earlier = whole_outputs.entry(whole).or_default();
                    if op.opcode != PcodeOpcode::Copy {
                        if earlier.len() > config.max_leader_scan {
                            stats.truncated_leader_scans += 1;
                        }
                        let leader = earlier.iter().take(config.max_leader_scan).copied().find(
                            |&candidate| {
                                dom.definition_dominates(
                                    SsaValueDefinition::Operation(candidate),
                                    site,
                                ) && ssa.operation_outputs[&candidate]
                                    .iter()
                                    .all(|piece| model.is_held(&held, piece.value))
                            },
                        );
                        if let Some(leader) = leader {
                            operation_redundancies.push(OperationRedundancy { site, leader });
                        }
                    }
                    earlier.push(site);
                }
                for piece in pieces {
                    let size = ssa.values[piece.value.0 as usize].storage.size;
                    let class = if tiles {
                        table.slice(whole, piece.byte_offset, size)
                    } else {
                        table.fresh(size)
                    };
                    if numbered && tiles {
                        let candidates =
                            members.get(class.0 as usize).map_or(&[][..], Vec::as_slice);
                        if candidates.len() > config.max_leader_scan {
                            stats.truncated_leader_scans += 1;
                        }
                        let leader = candidates
                            .iter()
                            .take(config.max_leader_scan)
                            .copied()
                            .find(|&candidate| {
                                model.is_held(&held, candidate)
                                    && dom.definition_dominates(
                                        ssa.values[candidate.0 as usize].definition,
                                        site,
                                    )
                            });
                        if let Some(leader) = leader {
                            redundancies.push(Redundancy {
                                site,
                                value: piece.value,
                                leader,
                            });
                        }
                    }
                    assign(&mut class_of, &mut members, piece.value, class);
                }
            }
            model.step(&mut held, site, op, ssa);
        }
    }

    members.resize(table.sizes.len(), Vec::new());
    for group in &mut members {
        group.sort_unstable();
    }
    stats.classes = table.sizes.len();
    stats.shared_classes = members.iter().filter(|group| group.len() >= 2).count();

    SsaValueNumbering {
        outcome: NumberingOutcome::Converged,
        stats,
        class_of,
        members,
        redundancies,
        operation_redundancies,
        held_in,
        model,
    }
}

/// Do `pieces` tile `[0, total)` exactly, in order?
fn pieces_tile(ssa: &NirScalarSsa, pieces: &[SsaAccessPiece], total: u32) -> bool {
    let mut next = 0u32;
    for piece in pieces {
        if piece.byte_offset != next {
            return false;
        }
        next += ssa.values[piece.value.0 as usize].storage.size;
    }
    next == total
}

/// The class of what the storage of `value` contains under `held`: the value
/// itself if it is still held, the post-barrier version if a barrier replaced
/// it, `None` if nothing is known (or the value is not numbered yet).
fn held_class(
    table: &mut ClassTable,
    class_of: &[Option<ValueClassId>],
    versions: &mut HashMap<u32, ValueClassId>,
    model: &Model,
    held: &[u32],
    ssa: &NirScalarSsa,
    value: SsaValueId,
) -> Option<ValueClassId> {
    if model.is_held(held, value) {
        return class_of[value.0 as usize];
    }
    let version = model.version_held(held, value)?;
    let size = ssa.values[value.0 as usize].storage.size;
    Some(*versions.entry(version).or_insert_with(|| table.fresh(size)))
}

/// The class of the whole value `op` computes, or `None` when an operand is
/// outside the SSA, not held at the use, or not yet numbered.
fn operation_class(
    table: &mut ClassTable,
    class_of: &[Option<ValueClassId>],
    versions: &mut HashMap<u32, ValueClassId>,
    model: &Model,
    held: &[u32],
    ssa: &NirScalarSsa,
    site: SsaOpSite,
    op: &PcodeOp,
) -> Option<ValueClassId> {
    let output = op.output.as_ref()?;
    let mut inputs = Vec::with_capacity(op.inputs.len());
    for (input_index, input) in op.inputs.iter().enumerate() {
        let class = if input.is_constant {
            let value = if input.size >= 8 {
                input.constant_val as u64
            } else {
                (input.constant_val as u64) & ((1u64 << (8 * input.size)) - 1)
            };
            table.intern(
                ExprKey::Const {
                    value,
                    size: input.size,
                },
                input.size,
            )
        } else {
            let pieces = ssa.operation_inputs.get(&SsaUseSite {
                block: site.block,
                op: site.op,
                input: input_index as u32,
            })?;
            if !pieces_tile(ssa, pieces, input.size) {
                return None;
            }
            let mut parts = Vec::with_capacity(pieces.len());
            for piece in pieces {
                let class = held_class(table, class_of, versions, model, held, ssa, piece.value)?;
                let size = ssa.values[piece.value.0 as usize].storage.size;
                parts.push((piece.byte_offset, size, class));
            }
            table.concat(parts, input.size)
        };
        inputs.push((class, input.size));
    }

    if op.opcode == PcodeOpcode::Copy {
        return (inputs.len() == 1 && inputs[0].1 == output.size).then(|| inputs[0].0);
    }
    if is_commutative_integer(op.opcode) && inputs.len() == 2 {
        inputs.sort_unstable();
    }
    Some(table.intern(
        ExprKey::Op {
            opcode: op.opcode,
            out_size: output.size,
            inputs,
        },
        output.size,
    ))
}
