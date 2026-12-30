//! Known-bits propagation over lifted p-code from ABI-fixed register state, and
//! the fold of the instruction-local branches it proves constant.
//!
//! # Why
//!
//! Some SLEIGH semantics guard a fault inside one instruction: the x87 push
//! checks that the register it is about to fill is empty, a store checks that
//! the register it reads is not. Whether such a guard can fire depends on
//! register state the calling convention fixes (an empty x87 stack on entry and
//! after a call), not on the program's data. Left in place the guards become
//! control flow in every function that touches the FPU. This analysis carries
//! what is known about those registers from the ABI facts and reports which
//! instruction-local branches go the same way on every execution;
//! [`fold_proven_local_branches`] then removes them.
//!
//! # Domain
//!
//! [`super::cond_const`] tracks exact byte constants, which cannot say "TOP is 0
//! but the condition codes are unknown" or "this tag is 0, 1 or 2". Here a value
//! is described by
//!
//! * **pair sets**: for each aligned pair of bits, which of its four values it
//!   may hold, kept per storage byte so overlapping registers stay consistent.
//!   Known bits follow from them; they also say "this 2-bit tag is 0, 1 or 2"
//!   for every slot of a full stack, where an exact value set would need
//!   `3^8` members. Bitwise operations and shifts by an even amount act on
//!   pairs independently and are computed pair by pair; other operations go
//!   through known bits;
//! * a **value set**: at most [`KnownBitsConfig::max_value_set`] exact values
//!   for one varnode, dropped by any overlapping write;
//! * a bounded **disjunction** of such states, at most
//!   [`KnownBitsConfig::max_disjuncts`], so that "the call returned nothing" and
//!   "the call returned a value in ST0" are not merged into "anything".
//!
//! A state set larger than the bound is collapsed into one state by joining.
//!
//! # Soundness contract
//!
//! The facts hold for every execution that starts at block 0 in a state allowed
//! by [`KnownBitsConfig::entry`] and in which every call returns in a state
//! allowed by one of [`KnownBitsConfig::call_return`]. Those are the caller's
//! assumptions (the ABI), stated rather than hidden. Under them:
//!
//! * an op reported unreachable is not executed;
//! * a branch reported `AlwaysTaken` / `NeverTaken` resolves that way whenever it
//!   is executed.
//!
//! Facts are only usable when the analysis converged and every CFG edge was
//! enumerated ([`KnownBitsFacts::usable`]); otherwise every accessor gives the
//! conservative answer. A computed jump (`BRANCHIND`) makes the edges
//! incomplete: the jump-table targets the decoder records come from a table
//! scan that can stop early. So does a direct jump whose target is not a block,
//! except an unconditional one to an address outside the function's code: that
//! is a tail call, and what it runs returns to the caller, not here.
//!
//! Other modelling choices, all conservative: `STORE` writes memory only
//! (unless its space operand names tracked storage, which forgets everything);
//! `LOAD`, floating point and operations wider than 8 bytes produce unknown
//! values; a user op (`CALLOTHER`) forgets everything; an instruction that
//! loops internally (a backward instruction-local branch, as x86 `BSR` lifts)
//! is not interpreted: every storage one of its ops writes becomes unknown,
//! and none of its ops get facts; a block with other control flow in the
//! middle of the block is opaque (its successors start from nothing known and
//! none of its ops get facts).

use std::collections::{BTreeMap, VecDeque};

use super::cond_const::{
    AnalysisOutcome, BranchFact, ByteOrder, TrackedSpaces, byte_position, const_value, eval_pure,
    mask,
};
use super::function_unique_space_id;
use crate::block_cfg::{
    branch_target_address, build_address_to_index_map, build_layout_fallthrough_map,
    build_successor_index_map, duplicate_block_start_count, instruction_local_branch_target_seq,
    resolve_branch_target_index, same_block_forward_branch_target_op_idx,
};
use crate::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};

#[cfg(test)]
mod tests;

/// Known bits of one storage location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BitFact {
    /// The storage, a non-constant varnode of 1 to 8 bytes.
    pub storage: Varnode,
    /// Bits whose value the fact fixes.
    pub mask: u64,
    /// The values of those bits; bits outside `mask` are ignored.
    pub value: u64,
}

/// One allowed register state: every listed fact holds, nothing else is known.
pub type StateFacts = Vec<BitFact>;

/// Knobs and assumptions for [`KnownBitsAnalysis`].
#[derive(Debug, Clone)]
pub struct KnownBitsConfig {
    /// Byte order of the lifted ISA.
    pub byte_order: ByteOrder,
    /// Maximum number of op evaluations (counted per state) before giving up.
    pub max_op_visits: usize,
    /// Maximum number of alternative states kept at one program point.
    pub max_disjuncts: usize,
    /// Maximum number of exact values kept for one varnode.
    pub max_value_set: usize,
    /// The state at function entry. Empty: nothing is known.
    pub entry: StateFacts,
    /// The states a call may return in, one entry per alternative. Empty:
    /// nothing is known after a call.
    pub call_return: Vec<StateFacts>,
    /// User-op indices declared to have no effect (an empty `.cspec`
    /// `<callotherfixup>`). Any other user op forgets everything.
    pub noop_userops: Vec<u64>,
}

impl Default for KnownBitsConfig {
    fn default() -> Self {
        Self {
            byte_order: ByteOrder::Little,
            max_op_visits: 4_000_000,
            max_disjuncts: 4,
            max_value_set: 128,
            entry: Vec::new(),
            call_return: Vec::new(),
            noop_userops: Vec::new(),
        }
    }
}

/// What the analysis learned about one op.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct OpFact {
    reached: bool,
    /// A `CBranch` was seen to branch.
    taken: bool,
    /// A `CBranch` was seen to fall through.
    fallthrough: bool,
    /// The bits of a `ValueUserOp`'s last operand that are the same on every
    /// execution, and their values.
    last_operand: (u64, u64),
}

/// Published result of one analysis run.
#[derive(Debug, Clone)]
pub struct KnownBitsFacts {
    /// Whether a fixed point was reached.
    pub outcome: AnalysisOutcome,
    /// `false` when the CFG has edges this analysis cannot enumerate.
    pub reachability_complete: bool,
    /// Op evaluations performed.
    pub op_visits: usize,
    /// Per block: facts for each op, `None` for an opaque or unreached block.
    ops: Vec<Option<Vec<OpFact>>>,
    /// Per block: which ops are instruction-local forward branches.
    local: Vec<Vec<Option<usize>>>,
}

impl KnownBitsFacts {
    fn unusable(block_count: usize, outcome: AnalysisOutcome) -> Self {
        Self {
            outcome,
            reachability_complete: false,
            op_visits: 0,
            ops: vec![None; block_count],
            local: vec![Vec::new(); block_count],
        }
    }

    /// Whether the facts satisfy the soundness contract.
    #[must_use]
    pub fn usable(&self) -> bool {
        self.outcome == AnalysisOutcome::Converged && self.reachability_complete
    }

    fn op_fact(&self, block: usize, op: usize) -> Option<OpFact> {
        if !self.usable() {
            return None;
        }
        self.ops.get(block)?.as_ref()?.get(op).copied()
    }

    /// `false` only when the op is proven never to execute.
    #[must_use]
    pub fn op_reachable(&self, block: usize, op: usize) -> bool {
        self.op_fact(block, op).is_none_or(|fact| fact.reached)
    }

    /// How the `CBranch` at `(block, op)` resolves on every execution that
    /// reaches it. `Unknown` unless proven; `NotConditional` for other ops.
    #[must_use]
    pub fn branch_fact(&self, func: &PcodeFunction, block: usize, op: usize) -> BranchFact {
        let is_cbranch = func
            .blocks
            .get(block)
            .and_then(|b| b.ops.get(op))
            .is_some_and(|o| o.opcode == PcodeOpcode::CBranch);
        if !is_cbranch {
            return BranchFact::NotConditional;
        }
        match self.op_fact(block, op) {
            Some(OpFact {
                reached: true,
                taken: true,
                fallthrough: false,
                ..
            }) => BranchFact::AlwaysTaken,
            Some(OpFact {
                reached: true,
                taken: false,
                fallthrough: true,
                ..
            }) => BranchFact::NeverTaken,
            _ => BranchFact::Unknown,
        }
    }

    /// The bits of the last operand of the `ValueUserOp` at `(block, op)` that
    /// are proven the same on every execution, as a mask, and their values. A
    /// user operation takes its control word (a rounding mode) there. The mask
    /// is 0 when nothing is proven and for every other op.
    #[must_use]
    pub fn last_operand_bits(&self, block: usize, op: usize) -> (u64, u64) {
        self.op_fact(block, op)
            .map_or((0, 0), |fact| fact.last_operand)
    }
}

/// The analysis driver.
#[derive(Debug, Clone, Default)]
pub struct KnownBitsAnalysis {
    config: KnownBitsConfig,
    /// The bits that tell the configured states apart; see [`partition_bits`].
    partition: Vec<(Varnode, u64)>,
}

// ------------------------------------------------------------------- values

/// An abstract value of `size` bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AVal {
    size: u32,
    /// Known bits.
    mask: u64,
    /// Values of the known bits (`val & !mask == 0`).
    val: u64,
    /// Exact possible values (sorted, deduplicated, at least two).
    set: Option<Vec<u64>>,
    /// Per aligned bit pair `k` (bits `2k`, `2k + 1`), the values `0..4` the
    /// pair may hold, as the 4-bit set in bits `4k..4k + 4`. Never looser
    /// than the known bits, which are derived from it; zero beyond the width.
    pairs: Pairs,
}

/// Per-bit-pair value sets of one value; see [`AVal::pairs`].
type Pairs = u128;

/// The pair set of a pair whose value is 0.
const PAIR_ZERO: u8 = 0b0001;

fn pair_count(size: u32) -> usize {
    4 * size.min(8) as usize
}

fn pair_width(size: u32) -> Pairs {
    if size >= 8 {
        Pairs::MAX
    } else {
        (1u128 << (16 * size)) - 1
    }
}

fn pair_at(pairs: Pairs, k: usize) -> u8 {
    ((pairs >> (4 * k)) & 0xf) as u8
}

/// Pairs `from..to` holding 0.
fn zero_pairs(from: usize, to: usize) -> Pairs {
    (from..to).fold(0, |acc, k| acc | (Pairs::from(PAIR_ZERO) << (4 * k)))
}

fn pairs_from_bits(size: u32, mask: u64, val: u64) -> Pairs {
    let mut out = 0;
    for k in 0..pair_count(size) {
        let (m, v) = ((mask >> (2 * k)) & 3, (val >> (2 * k)) & 3);
        let set = (0..4u64)
            .filter(|x| (x ^ v) & m == 0)
            .fold(0u8, |acc, x| acc | (1 << x));
        out |= Pairs::from(set) << (4 * k);
    }
    out
}

fn pairs_from_values(size: u32, values: &[u64]) -> Pairs {
    let mut out = 0;
    for &v in values {
        for k in 0..pair_count(size) {
            out |= 1u128 << (4 * k + ((v >> (2 * k)) & 3) as usize);
        }
    }
    out
}

/// The known bits a pair set implies.
fn bits_from_pairs(size: u32, pairs: Pairs) -> (u64, u64) {
    let (mut mask, mut val) = (0u64, 0u64);
    for k in 0..pair_count(size) {
        let set = pair_at(pairs, k);
        let (low_zero, low_one) = (set & 0b0101 != 0, set & 0b1010 != 0);
        let (high_zero, high_one) = (set & 0b0011 != 0, set & 0b1100 != 0);
        if low_zero != low_one {
            mask |= 1 << (2 * k);
            val |= u64::from(low_one) << (2 * k);
        }
        if high_zero != high_one {
            mask |= 2 << (2 * k);
            val |= u64::from(high_one) << (2 * k + 1);
        }
    }
    (mask, val)
}

fn has_empty_pair(size: u32, pairs: Pairs) -> bool {
    (0..pair_count(size)).any(|k| pair_at(pairs, k) == 0)
}

fn fits_pairs(size: u32, pairs: Pairs, value: u64) -> bool {
    (0..pair_count(size)).all(|k| pair_at(pairs, k) & (1 << ((value >> (2 * k)) & 3)) != 0)
}

impl AVal {
    fn width(size: u32) -> u64 {
        mask(size)
    }

    fn unknown(size: u32) -> Self {
        Self::bits(size, 0, 0)
    }

    fn constant(value: u64, size: u32) -> Self {
        let wm = Self::width(size);
        Self::bits(size, wm, value & wm)
    }

    fn bits(size: u32, known: u64, value: u64) -> Self {
        let wm = Self::width(size);
        let known = known & wm;
        Self {
            size,
            mask: known,
            val: value & known,
            set: None,
            pairs: pairs_from_bits(size, known, value),
        }
    }

    /// The value restricted to `pairs` as well. A restriction that leaves no
    /// value (contradictory facts) is ignored.
    fn refine(mut self, pairs: Pairs) -> Self {
        let pairs = self.pairs & pairs & pair_width(self.size);
        if has_empty_pair(self.size, pairs) {
            return self;
        }
        if let Some(set) = &self.set {
            let kept: Vec<u64> = set
                .iter()
                .copied()
                .filter(|&v| fits_pairs(self.size, pairs, v))
                .collect();
            match kept.len() {
                0 => return self,
                1 => return Self::constant(kept[0], self.size),
                _ => self.set = Some(kept),
            }
        }
        let (mask, val) = bits_from_pairs(self.size, pairs);
        self.pairs = pairs;
        self.mask = mask;
        self.val = val;
        self
    }

    /// Everything either value may be.
    fn join(&self, other: &Self) -> Self {
        let pairs = (self.pairs | other.pairs) & pair_width(self.size);
        let (mask, val) = bits_from_pairs(self.size, pairs);
        Self {
            size: self.size,
            mask,
            val,
            set: None,
            pairs,
        }
    }

    /// A boolean output: bits 1..8 are zero, bit 0 unknown.
    fn unknown_bool() -> Self {
        Self::bits(1, 0xfe, 0)
    }

    fn from_values(size: u32, mut values: Vec<u64>, cap: usize) -> Self {
        let wm = Self::width(size);
        for v in &mut values {
            *v &= wm;
        }
        values.sort_unstable();
        values.dedup();
        let Some(&first) = values.first() else {
            return Self::unknown(size);
        };
        if values.len() == 1 {
            return Self::constant(first, size);
        }
        let mut out = Self::unknown(size).refine(pairs_from_values(size, &values));
        if values.len() >= 2 && values.len() <= cap {
            out.set = Some(values);
        }
        out
    }

    fn as_const(&self) -> Option<u64> {
        (self.mask == Self::width(self.size)).then_some(self.val)
    }

    /// Every value this may take, when that list is known and short: the value
    /// set, or every combination the pair sets allow when there are at most
    /// [`ENUMERABLE_VALUES`] (a boolean is `{0, 1}`).
    fn values(&self) -> Option<Vec<u64>> {
        if let Some(c) = self.as_const() {
            return Some(vec![c]);
        }
        if self.set.is_some() {
            return self.set.clone();
        }
        let mut count = 1usize;
        for k in 0..pair_count(self.size) {
            count *= pair_at(self.pairs, k).count_ones() as usize;
            if count > ENUMERABLE_VALUES {
                return None;
            }
        }
        let mut out = vec![0u64];
        for k in 0..pair_count(self.size) {
            let set = pair_at(self.pairs, k);
            out = out
                .iter()
                .flat_map(|&v| {
                    (0..4u64)
                        .filter(move |x| set & (1 << x) != 0)
                        .map(move |x| v | (x << (2 * k)))
                })
                .collect();
        }
        out.sort_unstable();
        Some(out)
    }

    fn known_zero(&self) -> u64 {
        self.mask & !self.val
    }

    fn known_one(&self) -> u64 {
        self.val & self.mask
    }

    fn umin(&self) -> u64 {
        self.known_one()
    }

    fn umax(&self) -> u64 {
        !self.known_zero() & Self::width(self.size)
    }

    /// `Some(true)` when the value is non-zero on every execution, `Some(false)`
    /// when it is zero on every execution.
    fn truth(&self) -> Option<bool> {
        if self.known_one() != 0 {
            return Some(true);
        }
        if self.mask == Self::width(self.size) {
            return Some(false);
        }
        if let Some(set) = &self.set {
            if set.iter().all(|&v| v != 0) {
                return Some(true);
            }
        }
        if (0..pair_count(self.size)).any(|k| pair_at(self.pairs, k) & PAIR_ZERO == 0) {
            return Some(true);
        }
        None
    }
}

/// A value with at most this many possible values (by its pair sets) is
/// evaluated value by value.
const ENUMERABLE_VALUES: usize = 16;

/// Every subset of the bits of `bits`, starting with 0.
fn subsets(bits: u64) -> impl Iterator<Item = u64> {
    let mut next = Some(0u64);
    std::iter::from_fn(move || {
        let current = next?;
        next = (current != bits).then(|| current.wrapping_sub(bits) & bits);
        Some(current)
    })
}

/// Known bits of `a + b + carry` (the carry is 0 or 1 when `carry_zero` /
/// `carry_one` say so). The rule of LLVM's `KnownBits::computeForAddCarry`.
fn add_carry(a: &AVal, b: &AVal, carry_zero: bool, carry_one: bool, size: u32) -> AVal {
    let wm = AVal::width(size);
    let (a_zero, a_one) = (a.known_zero(), a.known_one());
    let (b_zero, b_one) = (b.known_zero(), b.known_one());
    let a_max = !a_zero & wm;
    let b_max = !b_zero & wm;
    let sum_if_unknown_one = a_max
        .wrapping_add(b_max)
        .wrapping_add(u64::from(!carry_zero))
        & wm;
    let sum_if_unknown_zero = a_one.wrapping_add(b_one).wrapping_add(u64::from(carry_one)) & wm;
    let carry_known_zero = !(sum_if_unknown_one ^ a_zero ^ b_zero) & wm;
    let carry_known_one = (sum_if_unknown_zero ^ a_one ^ b_one) & wm;
    let known = a.mask & b.mask & (carry_known_zero | carry_known_one);
    AVal::bits(size, known, sum_if_unknown_zero & known)
}

fn not_bits(a: &AVal) -> AVal {
    AVal::bits(a.size, a.mask, !a.val)
}

/// Known bits of `value` shifted by exactly `count`.
fn shift_bits(opcode: PcodeOpcode, value: &AVal, count: u64, size: u32) -> AVal {
    let wm = AVal::width(size);
    let bits = u64::from(8 * size);
    let sign = 1u64 << (bits - 1);
    let sign_known = value.mask & sign != 0;
    let sign_one = value.val & sign != 0;
    match opcode {
        PcodeOpcode::IntLeft => {
            if count >= bits {
                return AVal::constant(0, size);
            }
            let low = (1u64 << count) - 1;
            AVal::bits(size, (value.mask << count) | low, value.val << count)
        }
        PcodeOpcode::IntRight => {
            if count >= bits {
                return AVal::constant(0, size);
            }
            let high = wm & !(wm >> count);
            AVal::bits(size, (value.mask >> count) | high, value.val >> count)
        }
        _ => {
            let count = count.min(bits - 1);
            let high = wm & !(wm >> count);
            if sign_known {
                let fill = if sign_one { high } else { 0 };
                AVal::bits(
                    size,
                    (value.mask >> count) | high,
                    (value.val >> count) | fill,
                )
            } else {
                AVal::bits(size, (value.mask >> count) & !high, value.val >> count)
            }
        }
    }
}

/// The possible shift counts of `count`, when there are few.
fn shift_counts(count: &AVal) -> Option<Vec<u64>> {
    if let Some(values) = count.values() {
        return Some(values);
    }
    let unknown = !count.mask & AVal::width(count.size);
    (unknown.count_ones() <= 6).then(|| {
        subsets(unknown)
            .map(|sub| count.known_one() | sub)
            .collect()
    })
}

fn meet_all(results: impl IntoIterator<Item = AVal>, size: u32) -> AVal {
    let mut iter = results.into_iter();
    let Some(first) = iter.next() else {
        return AVal::unknown(size);
    };
    iter.fold(first.join(&first), |acc, r| acc.join(&r))
}

/// Pair sets of `opcode` over `ins` for the operations that act on aligned bit
/// pairs independently, `None` for the others.
fn eval_pairs(opcode: PcodeOpcode, ins: &[AVal], out_size: u32) -> Option<Pairs> {
    use PcodeOpcode::*;
    let n = pair_count(out_size);
    let width = pair_width(out_size);
    let binary_same = ins.len() == 2 && ins[0].size == out_size && ins[1].size == out_size;
    let map2 = |f: fn(u64, u64) -> u64| -> Pairs {
        let mut out = 0;
        for k in 0..n {
            let (a, b) = (pair_at(ins[0].pairs, k), pair_at(ins[1].pairs, k));
            let mut set = 0u8;
            for x in (0..4u64).filter(|x| a & (1 << x) != 0) {
                for y in (0..4u64).filter(|y| b & (1 << y) != 0) {
                    set |= 1 << (f(x, y) & 3);
                }
            }
            out |= Pairs::from(set) << (4 * k);
        }
        out
    };
    match opcode {
        Copy if ins.len() == 1 && ins[0].size == out_size => Some(ins[0].pairs),
        IntZExt if ins.len() == 1 && ins[0].size < out_size => {
            Some(ins[0].pairs | zero_pairs(pair_count(ins[0].size), n))
        }
        IntAnd | BoolAnd if binary_same => Some(map2(|x, y| x & y)),
        IntOr | BoolOr if binary_same => Some(map2(|x, y| x | y)),
        IntXor | BoolXor if binary_same => Some(map2(|x, y| x ^ y)),
        IntNegate if ins.len() == 1 && ins[0].size == out_size => {
            let mut out = 0;
            for k in 0..n {
                let a = pair_at(ins[0].pairs, k);
                let set = (0..4u64)
                    .filter(|x| a & (1 << x) != 0)
                    .fold(0u8, |acc, x| acc | (1 << (!x & 3)));
                out |= Pairs::from(set) << (4 * k);
            }
            Some(out)
        }
        IntLeft | IntRight if ins.len() == 2 && ins[0].size == out_size => {
            let counts = shift_counts(&ins[1])?;
            let bits = u64::from(8 * out_size);
            let mut out: Pairs = 0;
            for count in counts {
                let shifted = if count >= bits {
                    zero_pairs(0, n)
                } else if count % 2 != 0 {
                    return None;
                } else {
                    let p = (count / 2) as usize;
                    if opcode == IntLeft {
                        ((ins[0].pairs << (4 * p)) & width) | zero_pairs(0, p)
                    } else {
                        (ins[0].pairs >> (4 * p)) | zero_pairs(n - p, n)
                    }
                };
                out |= shifted;
            }
            Some(out)
        }
        IntEqual | IntNotEqual if ins.len() == 2 && ins[0].size == ins[1].size && out_size == 1 => {
            let differ = (0..pair_count(ins[0].size))
                .any(|k| pair_at(ins[0].pairs, k) & pair_at(ins[1].pairs, k) == 0);
            differ.then(|| pairs_from_bits(1, 0xff, u64::from(opcode == IntNotEqual)))
        }
        SubPiece if ins.len() == 2 => {
            let dropped = ins[1].as_const()?;
            if dropped >= u64::from(ins[0].size) {
                return None;
            }
            let rest = ins[0].size - dropped as u32;
            let shifted = ins[0].pairs >> (16 * dropped);
            Some(
                (shifted & pair_width(rest.min(out_size))) | zero_pairs(pair_count(rest).min(n), n),
            )
        }
        Piece if ins.len() == 2 && ins[0].size + ins[1].size == out_size => {
            Some(((ins[0].pairs << (16 * ins[1].size)) | ins[1].pairs) & width)
        }
        _ => None,
    }
}

fn is_comparison(opcode: PcodeOpcode) -> bool {
    use PcodeOpcode::*;
    matches!(
        opcode,
        IntEqual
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
    )
}

/// Known bits of `opcode` applied to `ins`, without the exact-value path.
fn eval_bits(opcode: PcodeOpcode, ins: &[AVal], out_size: u32) -> AVal {
    use PcodeOpcode::*;
    let unknown = || {
        if out_size == 1 && is_comparison(opcode) {
            AVal::unknown_bool()
        } else {
            AVal::unknown(out_size)
        }
    };
    let binary_same = ins.len() == 2 && ins[0].size == out_size && ins[1].size == out_size;
    match opcode {
        Copy if ins.len() == 1 && ins[0].size == out_size => {
            AVal::bits(out_size, ins[0].mask, ins[0].val)
        }
        IntZExt if ins.len() == 1 && ins[0].size < out_size => {
            let high = AVal::width(out_size) & !AVal::width(ins[0].size);
            AVal::bits(out_size, ins[0].mask | high, ins[0].val)
        }
        IntSExt if ins.len() == 1 && ins[0].size < out_size => {
            let sign = 1u64 << (8 * ins[0].size - 1);
            let high = AVal::width(out_size) & !AVal::width(ins[0].size);
            if ins[0].mask & sign == 0 {
                AVal::bits(out_size, ins[0].mask, ins[0].val)
            } else if ins[0].val & sign != 0 {
                AVal::bits(out_size, ins[0].mask | high, ins[0].val | high)
            } else {
                AVal::bits(out_size, ins[0].mask | high, ins[0].val)
            }
        }
        IntAnd | BoolAnd if binary_same => {
            let one = ins[0].known_one() & ins[1].known_one();
            let zero = ins[0].known_zero() | ins[1].known_zero();
            AVal::bits(out_size, one | zero, one)
        }
        IntOr | BoolOr if binary_same => {
            let one = ins[0].known_one() | ins[1].known_one();
            let zero = ins[0].known_zero() & ins[1].known_zero();
            AVal::bits(out_size, one | zero, one)
        }
        IntXor | BoolXor if binary_same => {
            AVal::bits(out_size, ins[0].mask & ins[1].mask, ins[0].val ^ ins[1].val)
        }
        BoolNegate if ins.len() == 1 && ins[0].size == 1 && out_size == 1 => {
            AVal::bits(1, ins[0].mask, ins[0].val ^ (ins[0].mask & 1))
        }
        IntNegate if ins.len() == 1 && ins[0].size == out_size => not_bits(&ins[0]),
        IntAdd if binary_same => add_carry(&ins[0], &ins[1], true, false, out_size),
        IntSub if binary_same => add_carry(&ins[0], &not_bits(&ins[1]), false, true, out_size),
        Int2Comp if ins.len() == 1 && ins[0].size == out_size => add_carry(
            &not_bits(&ins[0]),
            &AVal::constant(0, out_size),
            false,
            true,
            out_size,
        ),
        IntLeft | IntRight | IntSRight if ins.len() == 2 && ins[0].size == out_size => {
            match shift_counts(&ins[1]) {
                Some(counts) => meet_all(
                    counts
                        .into_iter()
                        .map(|c| shift_bits(opcode, &ins[0], c, out_size)),
                    out_size,
                ),
                None => unknown(),
            }
        }
        IntMult if binary_same => {
            let trailing = |v: &AVal| (v.known_zero() | !AVal::width(out_size)).trailing_ones();
            let zeros = (trailing(&ins[0]) + trailing(&ins[1])).min(8 * out_size);
            let low = if zeros >= 64 {
                u64::MAX
            } else {
                (1u64 << zeros) - 1
            };
            AVal::bits(out_size, low, 0)
        }
        IntEqual | IntNotEqual if ins.len() == 2 && ins[0].size == ins[1].size && out_size == 1 => {
            let differ = ins[0].mask & ins[1].mask & (ins[0].val ^ ins[1].val) != 0;
            if differ {
                AVal::constant(u64::from(opcode == IntNotEqual), 1)
            } else {
                AVal::unknown_bool()
            }
        }
        IntLess | IntLessEqual if ins.len() == 2 && ins[0].size == ins[1].size && out_size == 1 => {
            let (a, b) = (&ins[0], &ins[1]);
            let decided = if opcode == IntLess {
                if a.umax() < b.umin() {
                    Some(true)
                } else if a.umin() >= b.umax() {
                    Some(false)
                } else {
                    None
                }
            } else if a.umax() <= b.umin() {
                Some(true)
            } else if a.umin() > b.umax() {
                Some(false)
            } else {
                None
            };
            decided.map_or_else(AVal::unknown_bool, |d| AVal::constant(u64::from(d), 1))
        }
        SubPiece if ins.len() == 2 => match ins[1].as_const() {
            Some(dropped) if dropped < u64::from(ins[0].size) => {
                let shift = 8 * dropped;
                AVal::bits(out_size, ins[0].mask >> shift, ins[0].val >> shift)
            }
            _ => unknown(),
        },
        Piece if ins.len() == 2 && ins[0].size + ins[1].size == out_size => {
            let shift = 8 * ins[1].size;
            AVal::bits(
                out_size,
                (ins[0].mask << shift) | ins[1].mask,
                (ins[0].val << shift) | ins[1].val,
            )
        }
        _ => unknown(),
    }
}

/// Abstract value of `opcode` over `ins`: exact values when every input has a
/// short value list, known bits otherwise.
fn eval(opcode: PcodeOpcode, ins: &[AVal], out_size: u32, cap: usize) -> AVal {
    const MAX_COMBINATIONS: usize = 4096;
    let lists: Option<Vec<Vec<u64>>> = ins.iter().map(AVal::values).collect();
    if let Some(lists) = lists {
        let combinations = lists
            .iter()
            .try_fold(1usize, |acc, l| acc.checked_mul(l.len()));
        if combinations.is_some_and(|n| n <= MAX_COMBINATIONS) {
            let sizes: Vec<u32> = ins.iter().map(|v| v.size).collect();
            let mut out = Vec::new();
            let mut index = vec![0usize; lists.len()];
            let mut exact = true;
            'outer: loop {
                let operands: Vec<(u64, u32)> = index
                    .iter()
                    .zip(&lists)
                    .zip(&sizes)
                    .map(|((&i, list), &size)| (list[i], size))
                    .collect();
                match eval_pure(opcode, &operands, out_size) {
                    Some(v) => out.push(v),
                    None => {
                        exact = false;
                        break;
                    }
                }
                for pos in (0..index.len()).rev() {
                    index[pos] += 1;
                    if index[pos] < lists[pos].len() {
                        continue 'outer;
                    }
                    index[pos] = 0;
                }
                break;
            }
            if exact {
                return AVal::from_values(out_size, out, cap);
            }
        }
    }
    let bits = eval_bits(opcode, ins, out_size);
    match eval_pairs(opcode, ins, out_size) {
        Some(pairs) => bits.refine(pairs),
        None => bits,
    }
}

// ---------------------------------------------------------------- storage

type ByteKey = (u64, u64);
type SetKey = (u64, u64, u32);

/// One state: the pair sets of each storage byte (absent: anything), value
/// sets per varnode.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Env {
    bytes: BTreeMap<ByteKey, u16>,
    sets: BTreeMap<SetKey, Vec<u64>>,
}

/// The pair sets of one byte about which nothing is known.
const BYTE_UNKNOWN: u16 = u16::MAX;

impl Env {
    fn erase(&mut self, space: u64, offset: u64, size: u32) {
        let end = offset.saturating_add(u64::from(size));
        let doomed: Vec<ByteKey> = self
            .bytes
            .range((space, offset)..(space, end))
            .map(|(k, _)| *k)
            .collect();
        for k in doomed {
            self.bytes.remove(&k);
        }
        let doomed: Vec<SetKey> = self
            .sets
            .range((space, offset.saturating_sub(8), 0)..(space, end, 0))
            .filter(|((_, o, s), _)| *o < end && o.saturating_add(u64::from(*s)) > offset)
            .map(|(k, _)| *k)
            .collect();
        for k in doomed {
            self.sets.remove(&k);
        }
    }

    fn read(&self, vn: &Varnode, order: ByteOrder) -> Option<AVal> {
        if vn.is_constant {
            return const_value(vn).map(|v| AVal::constant(v, vn.size));
        }
        if !(1..=8).contains(&vn.size) {
            return None;
        }
        let mut pairs: Pairs = 0;
        for index in 0..vn.size {
            let byte = vn
                .offset
                .checked_add(byte_position(index, vn.size, order))
                .and_then(|offset| self.bytes.get(&(vn.space_id, offset)))
                .copied()
                .unwrap_or(BYTE_UNKNOWN);
            pairs |= Pairs::from(byte) << (16 * index);
        }
        let mut out = AVal::unknown(vn.size).refine(pairs);
        if let Some(set) = self.sets.get(&(vn.space_id, vn.offset, vn.size)) {
            out.set = Some(set.clone());
            out = out.refine(pairs_from_values(vn.size, set));
        }
        Some(out)
    }

    fn write(&mut self, vn: &Varnode, value: &AVal, order: ByteOrder) {
        self.erase(vn.space_id, vn.offset, vn.size);
        for index in 0..vn.size {
            let byte = (value.pairs >> (16 * index)) as u16;
            if byte == BYTE_UNKNOWN {
                continue;
            }
            let Some(offset) = vn.offset.checked_add(byte_position(index, vn.size, order)) else {
                continue;
            };
            self.bytes.insert((vn.space_id, offset), byte);
        }
        if let Some(set) = &value.set {
            self.sets
                .insert((vn.space_id, vn.offset, vn.size), set.clone());
        }
    }

    fn join(&self, other: &Env, cap: usize, order: ByteOrder) -> Env {
        let mut bytes = BTreeMap::new();
        for (k, &a) in &self.bytes {
            if let Some(&b) = other.bytes.get(k) {
                if a | b != BYTE_UNKNOWN {
                    bytes.insert(*k, a | b);
                }
            }
        }
        let mut sets = BTreeMap::new();
        let keys: Vec<SetKey> = self.sets.keys().chain(other.sets.keys()).copied().collect();
        for key in keys {
            if sets.contains_key(&key) {
                continue;
            }
            let vn = Varnode {
                space_id: key.0,
                offset: key.1,
                size: key.2,
                is_constant: false,
                constant_val: 0,
            };
            let side = |env: &Env| env.read(&vn, order).and_then(|v| v.values());
            if let (Some(mut a), Some(b)) = (side(self), side(other)) {
                a.extend(b);
                a.sort_unstable();
                a.dedup();
                if a.len() >= 2 && a.len() <= cap {
                    sets.insert(key, a);
                }
            }
        }
        Env { bytes, sets }
    }
}

/// The bits fixed in the entry state and in every call-return state that do
/// not have the same value in all of them: what tells those states apart (for
/// the x87 stack, the TOP field).
///
/// When a program point collects more states than
/// [`KnownBitsConfig::max_disjuncts`], states agreeing on these bits are
/// joined first, so that each configured alternative keeps its own facts.
fn partition_bits(config: &KnownBitsConfig) -> Vec<(Varnode, u64)> {
    let states: Vec<&StateFacts> = std::iter::once(&config.entry)
        .chain(&config.call_return)
        .collect();
    if states.len() < 2 {
        return Vec::new();
    }
    let mut out = Vec::new();
    for fact in states[0] {
        let mut common = fact.mask;
        let mut values = Vec::new();
        for state in &states {
            let (mask, value) = state
                .iter()
                .filter(|f| f.storage == fact.storage)
                .fold((0u64, 0u64), |(m, v), f| {
                    (m | f.mask, v | (f.value & f.mask))
                });
            common &= mask;
            values.push(value);
        }
        let differing = values.iter().fold(0u64, |acc, v| acc | (v ^ values[0]));
        let key = common & differing;
        if key != 0 && !out.iter().any(|(s, _)| *s == fact.storage) {
            out.push((fact.storage.clone(), key));
        }
    }
    out
}

/// The value of the partition bits in `env`, `None` per storage where some
/// of them are unknown.
fn partition_key(env: &Env, partition: &[(Varnode, u64)], order: ByteOrder) -> Vec<Option<u64>> {
    partition
        .iter()
        .map(|(vn, mask)| {
            let value = env.read(vn, order)?;
            (value.mask & mask == *mask).then_some(value.val & mask)
        })
        .collect()
}

/// The states that reach one program point.
#[derive(Debug, Clone, Default)]
struct Disjuncts {
    envs: Vec<Env>,
    collapsed: bool,
}

impl Disjuncts {
    fn one(env: Env) -> Self {
        Self {
            envs: vec![env],
            collapsed: false,
        }
    }

    /// Add `incoming`; returns whether the represented state set grew.
    ///
    /// Past `limit` states, those that agree on the `partition` bits are
    /// joined; if that is still too many, everything is joined into one state
    /// from then on.
    fn absorb(
        &mut self,
        incoming: &[Env],
        limit: usize,
        cap: usize,
        order: ByteOrder,
        partition: &[(Varnode, u64)],
    ) -> bool {
        let before = self.envs.clone();
        for env in incoming {
            if self.collapsed {
                self.envs[0] = self.envs[0].join(env, cap, order);
            } else if !self.envs.contains(env) {
                self.envs.push(env.clone());
            }
        }
        if !self.collapsed && self.envs.len() > limit.max(1) && !partition.is_empty() {
            let mut groups: Vec<(Vec<Option<u64>>, Env)> = Vec::new();
            for env in self.envs.drain(..) {
                let key = partition_key(&env, partition, order);
                match groups.iter_mut().find(|(k, _)| *k == key) {
                    Some((_, joined)) => *joined = joined.join(&env, cap, order),
                    None => groups.push((key, env)),
                }
            }
            self.envs = groups.into_iter().map(|(_, env)| env).collect();
        }
        if !self.collapsed && self.envs.len() > limit.max(1) {
            let mut iter = self.envs.drain(..);
            let first = iter.next().unwrap_or_default();
            let joined = iter.fold(first, |acc, env| acc.join(&env, cap, order));
            self.envs = vec![joined];
            self.collapsed = true;
        }
        self.envs != before
    }
}

// -------------------------------------------------------------- CFG shape

/// Per-block control-flow summary.
struct BlockPlan {
    opaque: bool,
    /// Per op: the op index (or `ops.len()` for the block end) an
    /// instruction-local forward branch goes to.
    local: Vec<Option<usize>>,
    /// Per op: for the first op of an internally looping instruction, the
    /// index just past that instruction's ops.
    havoc: Vec<Option<usize>>,
    terminator: Option<usize>,
    taken: Option<usize>,
    fall: Option<usize>,
    successors: Vec<usize>,
}

fn plan_block(
    func: &PcodeFunction,
    idx: usize,
    block: &PcodeBasicBlock,
    address_to_index: &rustc_hash::FxHashMap<u64, usize>,
    layout: &[Option<usize>],
    successors: &[usize],
    reachability_complete: &mut bool,
) -> BlockPlan {
    let n = block.ops.len();
    let mut local = vec![None; n];
    let mut opaque = false;
    let mut terminator = None;
    let (havoc, in_havoc) = looping_instructions(block);
    if in_havoc.last() == Some(&true) {
        // The block ends inside a looping instruction: its exits are not
        // enumerated here.
        opaque = true;
    }
    for (i, op) in block.ops.iter().enumerate() {
        if in_havoc[i] {
            continue;
        }
        match op.opcode {
            PcodeOpcode::Branch | PcodeOpcode::CBranch => {
                let Some(target) = op.inputs.first() else {
                    opaque = true;
                    continue;
                };
                let last = i + 1 == n;
                if let Some(target_seq) = instruction_local_branch_target_seq(op, target) {
                    if let Some(j) = block.ops.iter().position(|o| o.seq_num == target_seq) {
                        if j > i {
                            local[i] = Some(j);
                        } else {
                            // An instruction-internal loop.
                            opaque = true;
                        }
                    } else if !last
                        && block.ops[i + 1..].iter().all(|o| o.address == op.address)
                        && block.ops.iter().all(|o| o.seq_num < target_seq)
                    {
                        // The end of the instruction, which ends the block.
                        local[i] = Some(n);
                    } else if last {
                        terminator = Some(i);
                    } else {
                        opaque = true;
                    }
                } else if last {
                    terminator = Some(i);
                } else if let Some(j) =
                    same_block_forward_branch_target_op_idx(block, i, n, op, target)
                {
                    local[i] = Some(j);
                } else {
                    opaque = true;
                }
            }
            PcodeOpcode::BranchInd | PcodeOpcode::Return => {
                if i + 1 == n {
                    terminator = Some(i);
                } else {
                    opaque = true;
                }
            }
            _ => {}
        }
    }

    if local
        .iter()
        .flatten()
        .any(|&j| j < n && in_havoc[j] && havoc[j].is_none())
    {
        // A branch into the middle of a looping instruction.
        opaque = true;
    }

    let mut taken = None;
    let fall = layout[idx];
    if let Some(t) = terminator {
        let op = &block.ops[t];
        match op.opcode {
            // The jump-table targets the decoder records come from a table
            // scan that can stop early; they are not relied on.
            PcodeOpcode::BranchInd => *reachability_complete = false,
            PcodeOpcode::Branch | PcodeOpcode::CBranch => {
                taken = op.inputs.first().and_then(|input| {
                    resolve_branch_target_index(func, address_to_index, idx, op, input)
                });
                if taken.is_none() && !is_tail_call(func, op) {
                    *reachability_complete = false;
                }
            }
            _ => {}
        }
    }

    BlockPlan {
        opaque,
        local,
        havoc,
        terminator,
        taken,
        fall,
        successors: successors.to_vec(),
    }
}

/// An unconditional jump to an address outside `func`'s code. A conditional one
/// is not accepted: compilers move the unlikely part of a function elsewhere
/// and reach it that way, and such a part jumps back into this code.
fn is_tail_call(func: &PcodeFunction, op: &PcodeOp) -> bool {
    if op.opcode != PcodeOpcode::Branch {
        return false;
    }
    let numbering = crate::space::PcodeSpaceNumbering::detect(func);
    let Some(target) = op
        .inputs
        .first()
        .filter(|input| !input.is_constant)
        .and_then(|input| branch_target_address(input, numbering))
    else {
        return false;
    };
    let addresses = || {
        func.blocks.iter().flat_map(|block| {
            std::iter::once(block.start_address).chain(block.ops.iter().map(|op| op.address))
        })
    };
    addresses().min().is_some_and(|first| target < first)
        || addresses().max().is_some_and(|last| target > last)
}

/// The internally looping instructions of `block`: per op, the end of the
/// instruction for its first op, and whether the op belongs to one.
///
/// An instruction loops when one of its branches goes back to an earlier op
/// of the same instruction.
fn looping_instructions(block: &PcodeBasicBlock) -> (Vec<Option<usize>>, Vec<bool>) {
    let n = block.ops.len();
    let mut havoc = vec![None; n];
    let mut in_havoc = vec![false; n];
    let mut start = 0;
    while start < n {
        let address = block.ops[start].address;
        let end = block.ops[start..]
            .iter()
            .position(|o| o.address != address)
            .map_or(n, |len| start + len);
        let loops = block.ops[start..end].iter().any(|op| {
            matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch)
                && op
                    .inputs
                    .first()
                    .and_then(|target| instruction_local_branch_target_seq(op, target))
                    .is_some_and(|seq| {
                        seq < op.seq_num && block.ops[start..end].iter().any(|o| o.seq_num == seq)
                    })
        });
        if loops {
            havoc[start] = Some(end);
            in_havoc[start..end].fill(true);
        }
        start = end;
    }
    (havoc, in_havoc)
}

/// States leaving one block.
#[derive(Default)]
struct BlockExit {
    /// States that took the terminating branch.
    taken: Vec<Env>,
    /// States that reached the end of the block without branching.
    fall: Vec<Env>,
}

impl KnownBitsAnalysis {
    /// An analysis with the given configuration.
    #[must_use]
    pub fn new(config: KnownBitsConfig) -> Self {
        let partition = partition_bits(&config);
        Self { config, partition }
    }

    fn state_env(&self, facts: &StateFacts, tracked: &TrackedSpaces) -> Env {
        let order = self.config.byte_order;
        let mut env = Env::default();
        for fact in facts {
            let vn = &fact.storage;
            if vn.is_constant || !tracked.contains(vn.space_id) || !(1..=8).contains(&vn.size) {
                continue;
            }
            let current = env.read(vn, order).unwrap_or(AVal::unknown(vn.size));
            let fact = pairs_from_bits(vn.size, fact.mask, fact.value);
            env.write(vn, &current.refine(fact), order);
        }
        env
    }

    /// Analyse `func` without modifying it.
    #[must_use]
    pub fn analyze(&self, func: &PcodeFunction) -> KnownBitsFacts {
        let n = func.blocks.len();
        if n == 0 {
            return KnownBitsFacts {
                reachability_complete: true,
                ..KnownBitsFacts::unusable(0, AnalysisOutcome::Converged)
            };
        }
        if func.validate().is_err() {
            return KnownBitsFacts::unusable(
                n,
                AnalysisOutcome::Unsupported("structurally invalid p-code"),
            );
        }
        if duplicate_block_start_count(func) != 0 {
            return KnownBitsFacts::unusable(
                n,
                AnalysisOutcome::Unsupported("duplicate block start addresses"),
            );
        }
        let Some(unique_space) = function_unique_space_id(func) else {
            return KnownBitsFacts::unusable(
                n,
                AnalysisOutcome::Unsupported("no address-space numbering evidence"),
            );
        };
        let tracked = TrackedSpaces::for_unique_space(unique_space);
        let order = self.config.byte_order;
        let limit = self.config.max_disjuncts;
        let cap = self.config.max_value_set;

        let address_to_index = build_address_to_index_map(func);
        let layout = build_layout_fallthrough_map(func);
        let successor_map = build_successor_index_map(func, &address_to_index, &layout);
        let mut reachability_complete = true;
        let plans: Vec<BlockPlan> = func
            .blocks
            .iter()
            .enumerate()
            .map(|(idx, block)| {
                plan_block(
                    func,
                    idx,
                    block,
                    &address_to_index,
                    &layout,
                    &successor_map[idx],
                    &mut reachability_complete,
                )
            })
            .collect();

        let call_return: Vec<Env> = if self.config.call_return.is_empty() {
            vec![Env::default()]
        } else {
            let mut envs: Vec<Env> = Vec::new();
            for facts in &self.config.call_return {
                let env = self.state_env(facts, &tracked);
                if !envs.contains(&env) {
                    envs.push(env);
                }
            }
            envs
        };

        let mut entries: Vec<Option<Disjuncts>> = vec![None; n];
        entries[0] = Some(Disjuncts::one(self.state_env(&self.config.entry, &tracked)));
        let mut worklist: VecDeque<usize> = VecDeque::from([0]);
        let mut queued = vec![false; n];
        queued[0] = true;
        let mut visits = 0usize;

        while let Some(idx) = worklist.pop_front() {
            queued[idx] = false;
            let plan = &plans[idx];
            let entry = entries[idx].clone().unwrap_or_default();
            let (exit, _) = if plan.opaque {
                (
                    BlockExit {
                        taken: vec![Env::default()],
                        fall: vec![Env::default()],
                    },
                    Vec::new(),
                )
            } else {
                match self.run_block(
                    &func.blocks[idx],
                    plan,
                    &entry.envs,
                    &tracked,
                    &call_return,
                    &mut visits,
                ) {
                    Some(result) => result,
                    None => {
                        return KnownBitsFacts {
                            op_visits: visits,
                            ..KnownBitsFacts::unusable(n, AnalysisOutcome::BudgetExhausted)
                        };
                    }
                }
            };

            for (succ, states) in route(plan, &exit) {
                if states.is_empty() {
                    continue;
                }
                let slot = entries[succ].get_or_insert_with(Disjuncts::default);
                let was_empty = slot.envs.is_empty();
                let changed = slot.absorb(&states, limit, cap, order, &self.partition) || was_empty;
                if changed && !queued[succ] {
                    queued[succ] = true;
                    worklist.push_back(succ);
                }
            }
        }

        // Facts from the fixed point.
        let mut ops = vec![None; n];
        for idx in 0..n {
            let plan = &plans[idx];
            let Some(entry) = &entries[idx] else {
                // Never entered: no op of the block executes.
                ops[idx] = Some(vec![OpFact::default(); func.blocks[idx].ops.len()]);
                continue;
            };
            if plan.opaque || entry.envs.is_empty() {
                continue;
            }
            match self.run_block(
                &func.blocks[idx],
                plan,
                &entry.envs,
                &tracked,
                &call_return,
                &mut visits,
            ) {
                Some((_, facts)) => ops[idx] = Some(facts),
                None => {
                    return KnownBitsFacts {
                        op_visits: visits,
                        ..KnownBitsFacts::unusable(n, AnalysisOutcome::BudgetExhausted)
                    };
                }
            }
        }

        KnownBitsFacts {
            outcome: AnalysisOutcome::Converged,
            reachability_complete,
            op_visits: visits,
            ops,
            local: plans.into_iter().map(|p| p.local).collect(),
        }
    }

    /// Run one block from `entry`. `None` when the visit budget runs out.
    fn run_block(
        &self,
        block: &PcodeBasicBlock,
        plan: &BlockPlan,
        entry: &[Env],
        tracked: &TrackedSpaces,
        call_return: &[Env],
        visits: &mut usize,
    ) -> Option<(BlockExit, Vec<OpFact>)> {
        let order = self.config.byte_order;
        let limit = self.config.max_disjuncts;
        let cap = self.config.max_value_set;
        let n = block.ops.len();
        let mut facts = vec![OpFact::default(); n];
        let mut pending: Vec<Option<Disjuncts>> = vec![None; n + 1];
        let mut current: Option<Disjuncts> = Some(Disjuncts {
            envs: entry.to_vec(),
            collapsed: false,
        });
        let mut exit = BlockExit::default();

        let merge = |into: &mut Option<Disjuncts>, envs: &[Env]| {
            let slot = into.get_or_insert_with(Disjuncts::default);
            slot.absorb(envs, limit, cap, order, &self.partition);
        };

        for (i, op) in block.ops.iter().enumerate() {
            if let Some(arrived) = pending[i].take() {
                merge(&mut current, &arrived.envs);
            }
            let Some(state) = current.take() else {
                continue;
            };
            if state.envs.is_empty() {
                continue;
            }
            facts[i].reached = true;
            *visits += state.envs.len();
            if *visits > self.config.max_op_visits {
                return None;
            }

            if let Some(end) = plan.havoc[i] {
                let mut envs = state.envs;
                for (k, op) in block.ops[i..end].iter().enumerate() {
                    let fact = &mut facts[i + k];
                    fact.reached = true;
                    fact.taken = true;
                    fact.fallthrough = true;
                    envs = self.havoc(envs, op, tracked);
                }
                merge(&mut pending[end], &envs);
                continue;
            }

            if op.opcode == PcodeOpcode::ValueUserOp
                && let Some(operand) = op.inputs.last()
            {
                facts[i].last_operand = self.common_bits(&state.envs, operand);
            }

            if let Some(target) = plan.local[i] {
                if op.opcode == PcodeOpcode::Branch {
                    merge(&mut pending[target], &state.envs);
                    continue;
                }
                let (taken, fall) = self.split(&state.envs, op);
                facts[i].taken = !taken.is_empty();
                facts[i].fallthrough = !fall.is_empty();
                if !taken.is_empty() {
                    merge(&mut pending[target], &taken);
                }
                if !fall.is_empty() {
                    current = Some(Disjuncts {
                        envs: fall,
                        collapsed: false,
                    });
                }
                continue;
            }

            if plan.terminator == Some(i) {
                match op.opcode {
                    PcodeOpcode::CBranch => {
                        let (taken, fall) = self.split(&state.envs, op);
                        facts[i].taken = !taken.is_empty();
                        facts[i].fallthrough = !fall.is_empty();
                        exit.taken = taken;
                        if !fall.is_empty() {
                            current = Some(Disjuncts {
                                envs: fall,
                                collapsed: false,
                            });
                        }
                    }
                    PcodeOpcode::Return => {}
                    _ => exit.taken = state.envs,
                }
                continue;
            }

            let mut next = Disjuncts::default();
            next.absorb(
                &self.transfer(state.envs, op, tracked, call_return),
                limit,
                cap,
                order,
                &self.partition,
            );
            current = Some(next);
        }
        if let Some(arrived) = pending[n].take() {
            merge(&mut current, &arrived.envs);
        }
        if let Some(state) = current {
            exit.fall = state.envs;
        }
        Some((exit, facts))
    }

    /// The bits of `operand` known in every one of `envs` and the same in all
    /// of them, and their values.
    fn common_bits(&self, envs: &[Env], operand: &Varnode) -> (u64, u64) {
        let values = envs.iter().map(|env| {
            let value = env.read(operand, self.config.byte_order);
            value.map_or((0, 0), |value| (value.mask, value.val))
        });
        values
            .reduce(|(mask, val), (other, bits)| {
                let mask = mask & other & !(val ^ bits);
                (mask, val & mask)
            })
            .unwrap_or((0, 0))
    }

    /// A user op declared to have no effect, with no output.
    fn is_noop_userop(&self, op: &PcodeOp) -> bool {
        op.output.is_none()
            && op
                .inputs
                .first()
                .filter(|index| index.is_constant)
                .is_some_and(|index| self.config.noop_userops.contains(&index.offset))
    }

    /// `envs` after `op` ran an unknown number of times: whatever it may write
    /// becomes unknown.
    fn havoc(&self, envs: Vec<Env>, op: &PcodeOp, tracked: &TrackedSpaces) -> Vec<Env> {
        match op.opcode {
            PcodeOpcode::CallOther if self.is_noop_userop(op) => return envs,
            // Ops before it in the loop may run again after it returns, so
            // even a call's return state is not kept.
            PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther => {
                return vec![Env::default()];
            }
            PcodeOpcode::Store => return self.transfer(envs, op, tracked, &[]),
            _ => {}
        }
        let Some(out) = &op.output else {
            return envs;
        };
        envs.into_iter()
            .map(|mut env| {
                env.erase(out.space_id, out.offset, out.size);
                env
            })
            .collect()
    }

    /// Partition `envs` by the condition of the `CBranch` `op`.
    fn split(&self, envs: &[Env], op: &PcodeOp) -> (Vec<Env>, Vec<Env>) {
        let mut taken = Vec::new();
        let mut fall = Vec::new();
        let cond = op.inputs.get(1);
        for env in envs {
            let truth = cond
                .and_then(|c| env.read(c, self.config.byte_order))
                .and_then(|v| v.truth());
            match truth {
                Some(true) => taken.push(env.clone()),
                Some(false) => fall.push(env.clone()),
                None => {
                    taken.push(env.clone());
                    fall.push(env.clone());
                }
            }
        }
        (taken, fall)
    }

    fn transfer(
        &self,
        envs: Vec<Env>,
        op: &PcodeOp,
        tracked: &TrackedSpaces,
        call_return: &[Env],
    ) -> Vec<Env> {
        match op.opcode {
            PcodeOpcode::Call | PcodeOpcode::CallInd => return call_return.to_vec(),
            PcodeOpcode::CallOther if self.is_noop_userop(op) => return envs,
            // Any other user op may read or write any storage.
            PcodeOpcode::CallOther => return vec![Env::default()],
            PcodeOpcode::Store => {
                if op.inputs.len() == 3
                    && op.inputs[0].is_constant
                    && tracked.contains(op.inputs[0].constant_val as u64)
                {
                    return vec![Env::default()];
                }
                return envs;
            }
            PcodeOpcode::Branch
            | PcodeOpcode::CBranch
            | PcodeOpcode::BranchInd
            | PcodeOpcode::Return => return envs,
            _ => {}
        }
        let Some(out) = &op.output else {
            return envs;
        };
        if out.is_constant || !tracked.contains(out.space_id) {
            return envs;
        }
        let order = self.config.byte_order;
        let cap = self.config.max_value_set;
        envs.into_iter()
            .map(|mut env| {
                let value = if (1..=8).contains(&out.size) {
                    op.inputs
                        .iter()
                        .map(|input| env.read(input, order))
                        .collect::<Option<Vec<AVal>>>()
                        .map(|ins| eval(op.opcode, &ins, out.size, cap))
                } else {
                    None
                };
                match value {
                    Some(v) => env.write(out, &v, order),
                    None => env.erase(out.space_id, out.offset, out.size),
                }
                env
            })
            .collect()
    }
}

/// Which states go to which successor.
fn route(plan: &BlockPlan, exit: &BlockExit) -> Vec<(usize, Vec<Env>)> {
    let mut out: Vec<(usize, Vec<Env>)> = Vec::new();
    let mut push = |succ: usize, envs: &[Env]| {
        if let Some((_, existing)) = out.iter_mut().find(|(s, _)| *s == succ) {
            for env in envs {
                if !existing.contains(env) {
                    existing.push(env.clone());
                }
            }
        } else {
            out.push((succ, envs.to_vec()));
        }
    };
    let all: Vec<Env> = exit.taken.iter().chain(&exit.fall).cloned().collect();
    let mut covered = Vec::new();
    if let Some(taken) = plan.taken {
        push(taken, &exit.taken);
        covered.push(taken);
    }
    if plan.terminator.is_some() {
        if let Some(fall) = plan.fall {
            push(fall, &exit.fall);
            covered.push(fall);
        }
    }
    for &succ in &plan.successors {
        if !covered.contains(&succ) {
            push(succ, &all);
        }
    }
    if plan.terminator.is_none() {
        if let Some(fall) = plan.fall {
            if !plan.successors.contains(&fall) {
                push(fall, &all);
            }
        }
    }
    out
}

/// Remove the instruction-local branches `facts` proves constant and the ops
/// they make unreachable. `None` when nothing changes or the facts are not
/// usable.
///
/// Only instruction-local control flow is touched: a block's terminating
/// branch, the CFG, and every op that some execution may run stay as lifted
/// (a proven-taken local `CBranch` becomes a `Branch`). A local branch left
/// jumping to the op that now follows it is removed as well.
#[must_use]
pub fn fold_proven_local_branches(
    func: &PcodeFunction,
    facts: &KnownBitsFacts,
) -> Option<PcodeFunction> {
    if !facts.usable() || facts.ops.len() != func.blocks.len() {
        return None;
    }
    let mut changed = false;
    let mut out = func.clone();
    for (idx, block) in func.blocks.iter().enumerate() {
        let Some(op_facts) = &facts.ops[idx] else {
            continue;
        };
        let local = &facts.local[idx];
        if local.iter().all(Option::is_none) {
            continue;
        }
        if op_facts.iter().all(|f| !f.reached) {
            // An unreached block: leave it to the CFG owners.
            continue;
        }
        let n = block.ops.len();
        // (original index, op)
        let mut kept: Vec<(usize, PcodeOp)> = Vec::with_capacity(n);
        for (i, op) in block.ops.iter().enumerate() {
            if !op_facts[i].reached {
                changed = true;
                continue;
            }
            if local[i].is_some() && op.opcode == PcodeOpcode::CBranch {
                match facts.branch_fact(func, idx, i) {
                    BranchFact::NeverTaken => {
                        changed = true;
                        continue;
                    }
                    BranchFact::AlwaysTaken => {
                        let mut branch = op.clone();
                        branch.opcode = PcodeOpcode::Branch;
                        branch.inputs.truncate(1);
                        kept.push((i, branch));
                        changed = true;
                        continue;
                    }
                    _ => {}
                }
            }
            kept.push((i, op.clone()));
        }
        // Drop local branches that now jump to the op right after them.
        loop {
            let position = kept.iter().enumerate().position(|(k, (i, op))| {
                matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch)
                    && local[*i].is_some_and(|target| match kept.get(k + 1) {
                        Some((next, _)) => *next == target,
                        None => target == n,
                    })
            });
            match position {
                Some(k) => {
                    kept.remove(k);
                    changed = true;
                }
                None => break,
            }
        }
        out.blocks[idx].ops = kept.into_iter().map(|(_, op)| op).collect();
    }
    changed.then_some(out)
}
