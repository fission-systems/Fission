//! Evidence that an ABI register parameter is wider than 32 bits.
//!
//! A 64-bit register read is not, by itself, a 64-bit parameter. `lea eax,
//! [rdi + 1]` reads all of `rdi` (the effective address is formed at the
//! address width) and then keeps the low 32 bits: it is the machine code of
//! `return x + 1` for an `int x`. Counting that read as width evidence retyped
//! genuine `int` parameters as `long long`.
//!
//! What does show a parameter is wider than 32 bits is a use that depends on
//! the bits above 32. This module answers that for one register read by
//! following those bits forward through the scalar SSA as a *taint mask*: bit
//! `i` of the mask is set when bit `i` of a value may derive from the read's
//! upper half. The mask moves with the data, as Ghidra's consume masks do:
//!
//! - `SUBPIECE`, `>>`, `<<` and `PIECE` shift it; `ZEXT`/`SEXT` widen it;
//!   `&` with a constant clears the bits the constant clears. A shift amount
//!   or a mask counts as constant when it is folded from constants alone. A mask that
//!   becomes empty is *dropped*: the upper half no longer influences anything.
//!   `sbfiz x13, x1, #2, #32` lowers to a right shift by 62, a left shift by 2
//!   and a constant `AND`; none of its taint survives the `AND`.
//! - `+ - *` and a variable shift spread it (a carry or a shifted-in bit moves
//!   upward, a variable right shift downward); `^ | ~` and copies keep it.
//! - A *terminal consumer* consumes the mask: an address, a branch, a call or
//!   a return. Any other op that reads tainted bits (compare, divide, float,
//!   ...) makes its whole result tainted, and that result counts only if it in
//!   turn reaches a terminal consumer. A flag nobody branches on is not a use:
//!   `sub rdi, 1` computes carry, overflow and sign flags from all 64 bits of
//!   `rdi` on every execution, and `shl` builds its carry through a chain of
//!   compare, multiply and or that the next arithmetic instruction overwrites;
//!   counting either widened `int` parameters.
//! - A value *stored* to memory is dropped, not consumed: the ABI leaves the
//!   upper half of an `int` argument undefined, so a 64-bit spill of it is not
//!   a 64-bit use. The store's address is consumed.
//! - *Moved down*: a bit of the upper half found below bit 32 of a stored
//!   value, or of the return register where a `Return` can see it, was put
//!   there by a shift or a truncation of the upper half (`a >> 32`). A spill
//!   keeps every bit where it was, and code for an `int` does not compute with
//!   undefined bits, so this is a use.
//!
//! A tainted value with no explicit use is neither: an implicit read (an
//! upper half left where it was in the return register, an argument register a
//! call forwards) is not an operand of any p-code op, so it is not evidence.
//! That direction is deliberate. A missed `long` parameter keeps the width its
//! other reads prove (the first read's width if none does), as before this
//! analysis existed; a wrongly proved one retypes a correct `int`.
//!
//! ISA-agnostic ([ADR 0009]): the analysis sees register-space storage
//! partitions and p-code semantics only.
//!
//! [ADR 0009]: ../../../../../../../docs/adr/0009-isa-agnostic-semantic-rules.md

use super::*;
use fission_midend_core::ir::{
    NirScalarSsa, SsaOpSite, SsaUseSite, SsaValueDefinition, SsaValueId,
};
use std::collections::BTreeMap;

/// Bit position at which a 64-bit register's upper half starts.
const UPPER_HALF_START_BIT: u32 = 32;

/// Bound on SSA values and uses visited for one read. Exhausting it answers
/// "not consumed": no proof, no widening.
const VISIT_BUDGET: usize = 8192;

/// Bound on the steps all reads of one function may take together; a function
/// that spends it gets no further proofs.
pub(crate) const FUNCTION_VISIT_BUDGET: usize = 200_000;

/// Bit `i` set: bit `i` of the value may derive from the read's upper half.
type Taint = u64;

/// The bit of the return register at which a value starts, when a `Return`
/// can see it there. A query is given one only when all the bits it follows
/// start in the upper half of their register: finding one of them below bit 32
/// then means it was moved down.
pub(in crate::midend::builder) type ReturnedBit<'a> = dyn Fn(SsaValueId) -> Option<u32> + 'a;

/// What one tainted operand does to the taint.
enum Transfer {
    /// The taint cannot influence the result.
    Dropped,
    /// The op reads the tainted bits (an address, a branch, a call, a return).
    Consumed,
    /// The op reads the tainted bits; its whole result is then tainted and
    /// counts only if it reaches a terminal consumer.
    ObservedIfResultUsed,
    /// The result's bits derive from the tainted bits as given.
    Carried(Taint),
}

/// Take one step from a function's shared budget; `false` when it is spent.
fn spend(budget: &std::cell::Cell<usize>) -> bool {
    let left = budget.get();
    if left == 0 {
        return false;
    }
    budget.set(left - 1);
    true
}

fn size_mask(bits: u32) -> u64 {
    if bits >= 64 {
        u64::MAX
    } else {
        (1u64 << bits) - 1
    }
}

/// Depth bound for folding a constant out of the ops that compute it.
const CONSTANT_FOLD_DEPTH: u32 = 4;

/// The value of input `index` of the op at `site` when it is a constant, or is
/// computed from constants alone (`sbfiz x13, x1, #2, #32` lowers its shift
/// amount as `0x40 - 0x3e` and its mask as `~COPY(0x3ffffffff)`, not as
/// literals).
fn folded_constant(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    site: SsaUseSite,
    depth: u32,
) -> Option<u64> {
    let op = pcode
        .blocks
        .get(site.block as usize)?
        .ops
        .get(site.op as usize)?;
    let vn = op.inputs.get(site.input as usize)?;
    if vn.is_constant {
        return Some((vn.constant_val as u64) & size_mask(vn.size.saturating_mul(8)));
    }
    if depth == 0 || vn.size > 8 {
        return None;
    }
    let [piece] = ssa.operation_inputs.get(&site)?.as_slice() else {
        return None;
    };
    let value = ssa.value(piece.value)?;
    let SsaValueDefinition::Operation(def) = value.definition else {
        return None;
    };
    let defining = pcode
        .blocks
        .get(def.block as usize)?
        .ops
        .get(def.op as usize)?;
    let out = defining.output.as_ref()?;
    if out.size != vn.size || value.storage.size != vn.size {
        return None;
    }
    let operand = |input: u32| {
        folded_constant(
            pcode,
            ssa,
            SsaUseSite {
                block: def.block,
                op: def.op,
                input,
            },
            depth - 1,
        )
    };
    let bits = out.size.saturating_mul(8);
    let folded = match defining.opcode {
        PcodeOpcode::Copy | PcodeOpcode::IntZExt => operand(0)?,
        PcodeOpcode::IntAdd => operand(0)?.wrapping_add(operand(1)?),
        PcodeOpcode::IntSub => operand(0)?.wrapping_sub(operand(1)?),
        PcodeOpcode::IntMult => operand(0)?.wrapping_mul(operand(1)?),
        PcodeOpcode::IntAnd => operand(0)? & operand(1)?,
        PcodeOpcode::IntOr => operand(0)? | operand(1)?,
        PcodeOpcode::IntXor => operand(0)? ^ operand(1)?,
        PcodeOpcode::IntNegate => !operand(0)?,
        PcodeOpcode::Int2Comp => operand(0)?.wrapping_neg(),
        PcodeOpcode::IntLeft => shl(operand(0)?, operand(1)?),
        PcodeOpcode::IntRight => shr(operand(0)?, operand(1)?),
        _ => return None,
    };
    Some(folded & size_mask(bits))
}

fn shl(mask: u64, amount: u64) -> u64 {
    if amount >= 64 { 0 } else { mask << amount }
}

fn shr(mask: u64, amount: u64) -> u64 {
    if amount >= 64 { 0 } else { mask >> amount }
}

/// A carry moves bit `i` of an input into every bit `>= i` of the result.
fn spread_up(mask: u64, out_bits: u32) -> u64 {
    if mask == 0 {
        return 0;
    }
    size_mask(out_bits) & !size_mask(mask.trailing_zeros())
}

/// A variable right shift moves bit `i` of an input into any bit `<= i`.
fn spread_down(mask: u64) -> u64 {
    if mask == 0 {
        return 0;
    }
    size_mask(64 - mask.leading_zeros())
}

fn transfer(
    op: &PcodeOp,
    input_index: usize,
    mask: Taint,
    constant_input: &dyn Fn(usize) -> Option<u64>,
) -> Transfer {
    use PcodeOpcode as Op;
    let in_bits = op
        .inputs
        .get(input_index)
        .map_or(0, |vn| vn.size.saturating_mul(8));
    let out_bits = op
        .output
        .as_ref()
        .map_or(0, |out| out.size.saturating_mul(8));
    let out_mask = size_mask(out_bits);
    let carried = |taint: u64| match taint & out_mask {
        0 => Transfer::Dropped,
        taint => Transfer::Carried(taint),
    };
    match op.opcode {
        Op::Copy | Op::Cast | Op::IntZExt | Op::IntXor | Op::IntOr | Op::IntNegate => carried(mask),
        Op::IntSExt => {
            let sign_bit = 1u64 << in_bits.saturating_sub(1).min(63);
            let fill = if mask & sign_bit != 0 {
                out_mask & !size_mask(in_bits)
            } else {
                0
            };
            carried(mask | fill)
        }
        Op::IntAdd | Op::IntSub | Op::IntMult | Op::Int2Comp => carried(spread_up(mask, out_bits)),
        Op::IntAnd => {
            let other = 1usize.saturating_sub(input_index);
            match constant_input(other) {
                Some(constant) => carried(mask & constant),
                None => carried(mask),
            }
        }
        Op::IntLeft => {
            if input_index != 0 {
                return Transfer::ObservedIfResultUsed;
            }
            match constant_input(1) {
                Some(amount) => carried(shl(mask, amount)),
                None => carried(spread_up(mask, out_bits)),
            }
        }
        Op::IntRight => {
            if input_index != 0 {
                return Transfer::ObservedIfResultUsed;
            }
            match constant_input(1) {
                Some(amount) => carried(shr(mask, amount)),
                None => carried(spread_down(mask)),
            }
        }
        Op::IntSRight => {
            if input_index != 0 {
                return Transfer::ObservedIfResultUsed;
            }
            let sign_bit = 1u64 << in_bits.saturating_sub(1).min(63);
            let sign_tainted = mask & sign_bit != 0;
            match constant_input(1) {
                Some(amount) => {
                    let fill = if sign_tainted {
                        out_mask & !size_mask(in_bits.saturating_sub(amount.min(64) as u32))
                    } else {
                        0
                    };
                    carried(shr(mask, amount) | fill)
                }
                None if sign_tainted => carried(size_mask(in_bits)),
                None => carried(spread_down(mask)),
            }
        }
        Op::SubPiece => {
            if input_index != 0 {
                return Transfer::ObservedIfResultUsed;
            }
            match constant_input(1) {
                Some(bytes) => carried(shr(mask, bytes.saturating_mul(8))),
                None => Transfer::ObservedIfResultUsed,
            }
        }
        Op::Piece => {
            // `PIECE(high, low)`: the low operand occupies the low bytes.
            let low_bits = op.inputs.get(1).map_or(0, |vn| vn.size.saturating_mul(8));
            match input_index {
                0 => carried(shl(mask, u64::from(low_bits))),
                1 => carried(mask),
                _ => Transfer::ObservedIfResultUsed,
            }
        }
        // `LOAD(space, address)`: the address is read in full.
        Op::Load => Transfer::Consumed,
        // `STORE(space, address, value)`. The stored value is not a use of
        // its bits: a full-width spill of an `int` argument (`mov [rsp],
        // rdi`) writes the undefined upper half and the reload reads only the
        // low half back. Following the value through the slot would need the
        // memory SSA; until then a stored value is no evidence. The address
        // is a pointer and is read in full.
        Op::Store if input_index == 2 => Transfer::Dropped,
        Op::Store
        | Op::Branch
        | Op::CBranch
        | Op::BranchInd
        | Op::Call
        | Op::CallInd
        | Op::CallOther
        | Op::Return => Transfer::Consumed,
        _ => Transfer::ObservedIfResultUsed,
    }
}

/// Reverse def-use over the scalar SSA: where each value is read, and which
/// phi outputs it feeds. Built once per function and shared by every query.
#[derive(Debug, Default)]
pub(crate) struct SsaUseIndex {
    uses: BTreeMap<SsaValueId, Vec<(SsaUseSite, u32)>>,
    phi_outputs: BTreeMap<SsaValueId, Vec<SsaValueId>>,
    /// Destinations of the out-of-SSA copies that read each value, in the
    /// order the copies are listed.
    copy_destinations: BTreeMap<SsaValueId, Vec<SsaValueId>>,
    /// Storages some operation defines a value of.
    operation_storages: std::collections::BTreeSet<fission_midend_core::ir::SsaStorageKey>,
    /// Where the values of each storage sit in `values`, ascending.
    storage_values: std::collections::HashMap<fission_midend_core::ir::SsaStorageKey, Vec<u32>>,
    /// Where the out-of-SSA copies that touch each storage sit in
    /// `out_of_ssa_copies`, ascending. Built on first use.
    storage_copies: std::cell::OnceCell<
        rustc_hash::FxHashMap<fission_midend_core::ir::SsaStorageKey, Vec<u32>>,
    >,
    /// Built on first use.
    storage_families: std::cell::OnceCell<SsaStorageFamilies>,
}

/// The storages that accesses hold together.
///
/// An access wider than one storage reads or writes several of them at once
/// (`operation_inputs` and `operation_outputs` list its pieces). Two storages
/// are in one family when a chain of such accesses joins them: the connected
/// components of "some access holds both". A storage no wide access holds is
/// in no family.
#[derive(Debug, Default)]
pub(crate) struct SsaStorageFamilies {
    /// The storages of each family, ascending; every family has two or more.
    members: Vec<Vec<fission_midend_core::ir::SsaStorageKey>>,
    /// The family each of those storages is in.
    family_of: rustc_hash::FxHashMap<fission_midend_core::ir::SsaStorageKey, u32>,
}

impl SsaStorageFamilies {
    pub(in crate::midend::builder) fn build(ssa: &NirScalarSsa) -> Self {
        use fission_midend_core::ir::SsaStorageKey;
        fn root(parent: &mut [u32], mut at: u32) -> u32 {
            while parent[at as usize] != at {
                parent[at as usize] = parent[parent[at as usize] as usize];
                at = parent[at as usize];
            }
            at
        }
        let mut ids = rustc_hash::FxHashMap::<SsaStorageKey, u32>::default();
        let mut storages = Vec::<SsaStorageKey>::new();
        let mut parent = Vec::<u32>::new();
        for pieces in ssa
            .operation_inputs
            .values()
            .chain(ssa.operation_outputs.values())
        {
            if pieces.len() < 2 {
                continue;
            }
            let mut joined = None;
            for piece in pieces {
                let storage = ssa.values[piece.value.0 as usize].storage;
                let id = *ids.entry(storage).or_insert_with(|| {
                    storages.push(storage);
                    parent.push(parent.len() as u32);
                    parent.len() as u32 - 1
                });
                let here = root(&mut parent, id);
                match joined {
                    None => joined = Some(here),
                    Some(first) if first != here => parent[here as usize] = first,
                    Some(_) => {}
                }
            }
        }
        let mut by_root = BTreeMap::<u32, Vec<SsaStorageKey>>::new();
        for id in 0..storages.len() as u32 {
            by_root
                .entry(root(&mut parent, id))
                .or_default()
                .push(storages[id as usize]);
        }
        let mut members: Vec<Vec<SsaStorageKey>> = by_root
            .into_values()
            .filter(|family| family.len() > 1)
            .map(|mut family| {
                family.sort_unstable();
                family
            })
            .collect();
        members.sort_unstable();
        let family_of = members
            .iter()
            .enumerate()
            .flat_map(|(family, storages)| {
                storages
                    .iter()
                    .map(move |&storage| (storage, family as u32))
            })
            .collect();
        Self { members, family_of }
    }

    /// Add to `storages` every storage that shares a family with one of
    /// them: what admitting the pieces of every access that holds an admitted
    /// storage, until nothing is added, arrives at.
    pub(in crate::midend::builder) fn admit_whole(
        &self,
        storages: &mut std::collections::BTreeSet<fission_midend_core::ir::SsaStorageKey>,
    ) {
        if self.members.is_empty() {
            return;
        }
        let mut held = vec![false; self.members.len()];
        for storage in storages.iter() {
            if let Some(&family) = self.family_of.get(storage) {
                held[family as usize] = true;
            }
        }
        for (family, _) in held.iter().enumerate().filter(|(_, held)| **held) {
            storages.extend(self.members[family].iter().copied());
        }
    }

    /// Remove from `storages` every family that is not wholly in it: what
    /// removing the pieces of every access that holds a storage outside
    /// `storages`, until nothing is removed, arrives at.
    pub(in crate::midend::builder) fn drop_incomplete(
        &self,
        storages: &mut std::collections::BTreeSet<fission_midend_core::ir::SsaStorageKey>,
    ) {
        for family in &self.members {
            if family.iter().any(|storage| !storages.contains(storage)) {
                for storage in family {
                    storages.remove(storage);
                }
            }
        }
    }

    /// The families, each ascending.
    #[cfg(test)]
    pub(in crate::midend::builder) fn members(
        &self,
    ) -> &[Vec<fission_midend_core::ir::SsaStorageKey>] {
        &self.members
    }
}

impl SsaUseIndex {
    pub(in crate::midend::builder) fn build(ssa: &NirScalarSsa) -> Self {
        let mut index = Self::default();
        for (use_site, pieces) in &ssa.operation_inputs {
            for piece in pieces {
                index
                    .uses
                    .entry(piece.value)
                    .or_default()
                    .push((*use_site, piece.byte_offset));
            }
        }
        for phi in ssa.phis.values().flatten() {
            for operand in &phi.operands {
                index
                    .phi_outputs
                    .entry(operand.value)
                    .or_default()
                    .push(phi.output);
            }
        }
        for copy in &ssa.out_of_ssa_copies {
            index
                .copy_destinations
                .entry(copy.source)
                .or_default()
                .push(copy.destination);
        }
        for (at, value) in ssa.values.iter().enumerate() {
            if matches!(
                value.definition,
                fission_midend_core::ir::SsaValueDefinition::Operation(_)
            ) {
                index.operation_storages.insert(value.storage);
            }
            index
                .storage_values
                .entry(value.storage)
                .or_default()
                .push(at as u32);
        }
        index
    }

    /// The values of `storage`, in the order `ssa.values` lists them: what
    /// filtering `ssa.values` by storage yields. `ssa` is the scalar SSA the
    /// index was built from.
    pub(in crate::midend::builder) fn values_of<'a>(
        &'a self,
        ssa: &'a NirScalarSsa,
        storage: fission_midend_core::ir::SsaStorageKey,
    ) -> impl Iterator<Item = &'a fission_midend_core::ir::SsaValue> + 'a {
        self.storage_values
            .get(&storage)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .map(|&at| &ssa.values[at as usize])
    }

    /// The out-of-SSA copies that touch `storage`, in the order
    /// `ssa.out_of_ssa_copies` lists them: the copies whose own storage it
    /// is, and the copies that move a value of it in or out. Filtering all
    /// the copies by any one of those three yields a subsequence of this.
    /// `ssa` is the scalar SSA the index was built from.
    pub(in crate::midend::builder) fn copies_at<'a>(
        &'a self,
        ssa: &'a NirScalarSsa,
        storage: fission_midend_core::ir::SsaStorageKey,
    ) -> impl Iterator<Item = &'a fission_midend_core::ir::SsaOutOfSsaCopy> + 'a {
        self.storage_copies
            .get_or_init(|| {
                let mut copies = rustc_hash::FxHashMap::<_, Vec<u32>>::default();
                for (at, copy) in ssa.out_of_ssa_copies.iter().enumerate() {
                    let moved = [copy.source, copy.destination]
                        .map(|value| ssa.value(value).map(|value| value.storage));
                    let mut touched = [Some(copy.storage), moved[0], moved[1]];
                    if touched[1] == touched[0] {
                        touched[1] = None;
                    }
                    if touched[2] == touched[0] || touched[2] == touched[1] {
                        touched[2] = None;
                    }
                    for storage in touched.into_iter().flatten() {
                        copies.entry(storage).or_default().push(at as u32);
                    }
                }
                copies
            })
            .get(&storage)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .map(|&at| &ssa.out_of_ssa_copies[at as usize])
    }

    /// The storages accesses hold together. `ssa` is the scalar SSA the index
    /// was built from.
    pub(in crate::midend::builder) fn storage_families(
        &self,
        ssa: &NirScalarSsa,
    ) -> &SsaStorageFamilies {
        self.storage_families
            .get_or_init(|| SsaStorageFamilies::build(ssa))
    }

    /// The operation inputs that hold `value`, with the byte offset of each
    /// piece, in the order `operation_inputs` lists them. An input that holds
    /// the value in two pieces is listed twice, one after the other.
    pub(in crate::midend::builder) fn readers(&self, value: SsaValueId) -> &[(SsaUseSite, u32)] {
        self.uses.get(&value).map_or(&[], Vec::as_slice)
    }

    /// The values the out-of-SSA copies move `value` into.
    pub(in crate::midend::builder) fn copy_destinations(&self, value: SsaValueId) -> &[SsaValueId] {
        self.copy_destinations
            .get(&value)
            .map_or(&[], Vec::as_slice)
    }

    /// Whether some phi has `value` as an operand.
    pub(in crate::midend::builder) fn is_phi_operand(&self, value: SsaValueId) -> bool {
        self.phi_outputs.contains_key(&value)
    }

    /// Whether some operation defines a value of `storage`.
    pub(in crate::midend::builder) fn has_operation_definition(
        &self,
        storage: fission_midend_core::ir::SsaStorageKey,
    ) -> bool {
        self.operation_storages.contains(&storage)
    }
}

/// Whether bits `>= 32` of the register read `vn`, performed by the op at
/// `site`, are consumed.
///
/// `false` is "not proved": the read cannot be located at `site`, the value
/// only reaches implicit uses or dead results, or the search budget ran out.
pub(in crate::midend::builder) fn upper_half_of_read_is_consumed(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    index: &SsaUseIndex,
    function_budget: &std::cell::Cell<usize>,
    site: LoweringSite,
    vn: &Varnode,
    returned: &ReturnedBit<'_>,
) -> bool {
    let Some(op) = pcode
        .blocks
        .get(site.block_idx)
        .and_then(|block| block.ops.get(site.op_idx))
    else {
        return false;
    };
    let (Ok(block), Ok(op_idx)) = (u32::try_from(site.block_idx), u32::try_from(site.op_idx))
    else {
        return false;
    };
    let read_bits = vn.size.saturating_mul(8);
    if read_bits <= UPPER_HALF_START_BIT || read_bits > 64 {
        return false;
    }
    let seed: Taint = size_mask(read_bits) & !size_mask(UPPER_HALF_START_BIT);
    let reads_vn = |candidate: &Varnode| {
        !candidate.is_constant
            && candidate.space_id == vn.space_id
            && candidate.offset == vn.offset
            && candidate.size == vn.size
    };
    let mut pending: Vec<(SsaUseSite, Taint)> = Vec::new();
    for (input, candidate) in op.inputs.iter().enumerate() {
        if reads_vn(candidate)
            && let Ok(input) = u32::try_from(input)
        {
            pending.push((
                SsaUseSite {
                    block,
                    op: op_idx,
                    input,
                },
                seed,
            ));
        }
    }
    if pending.is_empty() {
        return false;
    }
    taint_reaches_a_consumer(
        pcode,
        ssa,
        index,
        function_budget,
        pending,
        Vec::new(),
        Some(returned),
    )
}

/// Whether the entry value of a register lane (an SSA value whose bytes all
/// lie in the upper half of its register) is consumed: some op reads its
/// bits in a way that is observable, as `upper_half_of_read_is_consumed`
/// decides for a read. `false` is "not proved". `returned` is given for a
/// lane that holds upper-half bits only (see [`ReturnedBit`]).
pub(in crate::midend::builder) fn upper_lane_value_is_consumed(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    index: &SsaUseIndex,
    function_budget: &std::cell::Cell<usize>,
    value: SsaValueId,
    returned: Option<&ReturnedBit<'_>>,
) -> bool {
    let Some(lane) = ssa.value(value) else {
        return false;
    };
    let seed = size_mask(lane.storage.size.saturating_mul(8));
    taint_reaches_a_consumer(
        pcode,
        ssa,
        index,
        function_budget,
        Vec::new(),
        vec![(value, seed)],
        returned,
    )
}

/// The shared walk: `pending` are reads to start from, `seed_values` are
/// values whose bits are tainted from the outset.
fn taint_reaches_a_consumer(
    pcode: &PcodeFunction,
    ssa: &NirScalarSsa,
    index: &SsaUseIndex,
    function_budget: &std::cell::Cell<usize>,
    mut pending: Vec<(SsaUseSite, Taint)>,
    seed_values: Vec<(SsaValueId, Taint)>,
    returned: Option<&ReturnedBit<'_>>,
) -> bool {
    // Taint already explored per value; only new bits are revisited.
    let mut explored: BTreeMap<SsaValueId, Taint> = BTreeMap::new();
    let mut visited = 0usize;
    match expand_tainted_values(
        index,
        function_budget,
        &mut explored,
        &mut visited,
        seed_values,
        &mut pending,
        returned,
    ) {
        Expansion::Followed => {}
        Expansion::Returned => return true,
        Expansion::OutOfBudget => return false,
    }
    while let Some((use_site, mask)) = pending.pop() {
        visited += 1;
        if visited > VISIT_BUDGET || !spend(function_budget) {
            return false;
        }
        let Some(user) = pcode
            .blocks
            .get(use_site.block as usize)
            .and_then(|block| block.ops.get(use_site.op as usize))
        else {
            continue;
        };
        let input_index = use_site.input as usize;
        let Some(input) = user.inputs.get(input_index) else {
            continue;
        };
        if input.size > 8 {
            continue;
        }
        let mask = mask & size_mask(input.size.saturating_mul(8));
        if mask == 0 {
            continue;
        }
        if returned.is_some()
            && user.opcode == PcodeOpcode::Store
            && input_index == 2
            && mask & size_mask(UPPER_HALF_START_BIT) != 0
        {
            return true;
        }
        let op_site = SsaOpSite {
            block: use_site.block,
            op: use_site.op,
        };
        let constant_input = |index: usize| {
            u32::try_from(index).ok().and_then(|input| {
                folded_constant(
                    pcode,
                    ssa,
                    SsaUseSite {
                        block: use_site.block,
                        op: use_site.op,
                        input,
                    },
                    CONSTANT_FOLD_DEPTH,
                )
            })
        };
        let out_mask = match transfer(user, input_index, mask, &constant_input) {
            Transfer::Dropped => continue,
            Transfer::Consumed => return true,
            // The op reads the tainted bits, so every bit of its result may
            // depend on them. That result only matters if it goes on to a
            // terminal consumer: follow it as a fully tainted value. A flag a
            // later instruction overwrites, or one that only feeds other dead
            // flag ops (`shl`'s carry is `slt`, `mul`, `or` into CF), never
            // reaches one.
            Transfer::ObservedIfResultUsed => match &user.output {
                None => return true,
                Some(output) if output.size > 8 => continue,
                Some(output) => size_mask(output.size.saturating_mul(8)),
            },
            Transfer::Carried(out_mask) => out_mask,
        };
        let Some(pieces) = ssa.operation_outputs.get(&op_site) else {
            continue;
        };
        let mut values: Vec<(SsaValueId, Taint)> = Vec::new();
        for piece in pieces {
            let Some(value) = ssa.value(piece.value) else {
                continue;
            };
            let value_mask = shr(out_mask, u64::from(piece.byte_offset.saturating_mul(8)))
                & size_mask(value.storage.size.saturating_mul(8));
            if value_mask != 0 {
                values.push((piece.value, value_mask));
            }
        }
        match expand_tainted_values(
            index,
            function_budget,
            &mut explored,
            &mut visited,
            values,
            &mut pending,
            returned,
        ) {
            Expansion::Followed => {}
            Expansion::Returned => return true,
            Expansion::OutOfBudget => return false,
        }
    }
    false
}

/// How [`expand_tainted_values`] ended.
enum Expansion {
    /// Every value was followed; their reads are queued.
    Followed,
    /// A `Return` sees a bit that was moved down into the return register.
    Returned,
    /// The search budget ran out.
    OutOfBudget,
}

/// Follow tainted SSA values to the reads of them (queued on `pending`) and
/// through phis.
fn expand_tainted_values(
    index: &SsaUseIndex,
    function_budget: &std::cell::Cell<usize>,
    explored: &mut BTreeMap<SsaValueId, Taint>,
    visited: &mut usize,
    mut values: Vec<(SsaValueId, Taint)>,
    pending: &mut Vec<(SsaUseSite, Taint)>,
    returned: Option<&ReturnedBit<'_>>,
) -> Expansion {
    while let Some((value, value_mask)) = values.pop() {
        *visited += 1;
        if *visited > VISIT_BUDGET || !spend(function_budget) {
            return Expansion::OutOfBudget;
        }
        let seen = explored.entry(value).or_insert(0);
        let fresh = value_mask & !*seen;
        if fresh == 0 {
            continue;
        }
        *seen |= fresh;
        if let Some(bit) = returned.and_then(|returned| returned(value))
            && shl(fresh, u64::from(bit)) & size_mask(UPPER_HALF_START_BIT) != 0
        {
            return Expansion::Returned;
        }
        for &(next_site, piece_offset) in index.uses.get(&value).into_iter().flatten() {
            let read_mask = shl(fresh, u64::from(piece_offset.saturating_mul(8)));
            if read_mask != 0 {
                pending.push((next_site, read_mask));
            }
        }
        for &phi_output in index.phi_outputs.get(&value).into_iter().flatten() {
            values.push((phi_output, fresh));
        }
    }
    Expansion::Followed
}

#[cfg(test)]
mod storage_value_index_tests {
    use super::*;
    use fission_midend_core::ir::{SsaOpSite, SsaStorageKey, SsaValue, SsaValueDefinition};

    fn storage(lane: u64) -> SsaStorageKey {
        SsaStorageKey {
            space_id: 1 + lane % 2,
            offset: 8 * lane,
            size: 1 << (lane % 4),
        }
    }

    /// The index lists a storage's values as filtering `values` does: all of
    /// them, in that order, and none for a storage no value has.
    #[test]
    fn a_storage_s_values_are_those_filtering_the_value_list_finds() {
        const LANES: u64 = 7;
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = |bound: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) % bound
        };
        let mut interleaved = 0;
        for size in [0usize, 1, 2, 9, 64, 257] {
            let values: Vec<SsaValue> = (0..size)
                .map(|at| SsaValue {
                    id: SsaValueId(at as u32),
                    storage: storage(next(LANES)),
                    definition: match next(3) {
                        0 => SsaValueDefinition::Input,
                        1 => SsaValueDefinition::Operation(SsaOpSite {
                            block: next(4) as u32,
                            op: at as u32,
                        }),
                        _ => SsaValueDefinition::Phi {
                            block: next(4) as u32,
                        },
                    },
                })
                .collect();
            let ssa = NirScalarSsa {
                values,
                ..Default::default()
            };
            let index = SsaUseIndex::build(&ssa);
            // One lane past the generated ones: a storage without a value.
            for lane in 0..=LANES {
                let listed: Vec<&SsaValue> = index.values_of(&ssa, storage(lane)).collect();
                let filtered: Vec<&SsaValue> = ssa
                    .values
                    .iter()
                    .filter(|value| value.storage == storage(lane))
                    .collect();
                assert_eq!(listed, filtered, "size {size}, lane {lane}");
                interleaved += usize::from(
                    listed.len() >= 2
                        && listed
                            .windows(2)
                            .any(|pair| pair[1].id.0 > pair[0].id.0 + 1),
                );
            }
        }
        assert!(
            interleaved >= 10,
            "only {interleaved} storages had values apart in the list"
        );
    }
}
