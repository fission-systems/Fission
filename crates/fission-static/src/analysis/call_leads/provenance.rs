//! Intra-function value provenance over raw lifted p-code.
//!
//! A backward, CFG-aware reaching-definition walk: to know what a register
//! or frame slot holds just before an op, find the nearest op that writes
//! it in the block, else join the answers from every predecessor block.
//! The walk understands copies, extensions, constant arithmetic, loads
//! from read-only memory (literal pools, `.rodata` pointers) and frame
//! stores, and stops with an explicit [`UnknownReason`] everywhere else.
//!
//! Everything ISA-specific comes from [`ArgumentAbi`]; nothing here names a
//! register, mnemonic or architecture.

use fission_loader::loader::{LoadedBinary, SectionInfo};
use fission_pcode_ir::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use rustc_hash::FxHashMap;

use super::abi::{ArgumentAbi, SlotLocation};
use super::model::UnknownReason;

/// Alternatives kept per value before collapsing to `too_many_alternatives`.
const MAX_ALTERNATIVES: usize = 8;
/// Op visits allowed for one top-level query.
const QUERY_STEP_BUDGET: usize = 100_000;
/// Definition and block hops followed for one value. Each hop is a stack
/// frame; `analyze_call_leads` runs on a thread sized for this depth.
pub(crate) const MAX_DEF_DEPTH: u32 = 512;

/// Symbolic value of a location at a program point.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Sym {
    Const(u64),
    /// A narrow immediate (smaller than pointer width) in a zero-based/PIE
    /// image: still folds like a constant and can name `.rodata` strings, but
    /// must not be classified as a link-time code address.
    IntConst(u64),
    /// Entry stack pointer + offset.
    Frame(i64),
    Param {
        index: usize,
        add: i64,
    },
    CallRet {
        site: u64,
        callee: Option<u64>,
        add: i64,
    },
    Global(u64),
    Memory(Box<Sym>),
    Adjusted(Box<Sym>),
    Unknown(UnknownReason),
    /// Internal: "the value of the in-progress query `id`, plus `add`".
    /// Closing the cycle with `add == 0` means the loop leaves the value
    /// unchanged; any other displacement is a loop-carried update.
    Cycle {
        id: u32,
        add: i64,
    },
}

pub(crate) type SymSet = Vec<Sym>;

fn single(sym: Sym) -> SymSet {
    vec![sym]
}

fn unknown(reason: UnknownReason) -> SymSet {
    single(Sym::Unknown(reason))
}

fn normalize(mut set: SymSet) -> SymSet {
    set.sort();
    set.dedup();
    if set.len() > MAX_ALTERNATIVES {
        return unknown(UnknownReason::TooManyAlternatives);
    }
    set
}

fn mask(size: u32) -> u64 {
    if size >= 8 {
        u64::MAX
    } else {
        (1u64 << (size * 8)) - 1
    }
}

fn sign_extend(value: u64, size: u32) -> i64 {
    if size >= 8 || size == 0 {
        return value as i64;
    }
    let shift = 64 - size * 8;
    ((value << shift) as i64) >> shift
}

fn add_const(sym: Sym, delta: i64, size: u32) -> Sym {
    match sym {
        Sym::Const(value) => Sym::Const(value.wrapping_add(delta as u64) & mask(size)),
        Sym::IntConst(value) => Sym::IntConst(value.wrapping_add(delta as u64) & mask(size)),
        Sym::Frame(offset) => Sym::Frame(offset.wrapping_add(delta)),
        Sym::Param { index, add } => Sym::Param {
            index,
            add: add.wrapping_add(delta),
        },
        Sym::CallRet { site, callee, add } => Sym::CallRet {
            site,
            callee,
            add: add.wrapping_add(delta),
        },
        Sym::Cycle { id, add } => Sym::Cycle {
            id,
            add: add.wrapping_add(delta),
        },
        Sym::Unknown(reason) => Sym::Unknown(reason),
        adjusted @ Sym::Adjusted(_) => adjusted,
        other => Sym::Adjusted(Box::new(other)),
    }
}

/// The value after non-constant arithmetic on `sym`.
fn adjusted(sym: Sym) -> Sym {
    match sym {
        Sym::Cycle { .. } => Sym::Unknown(UnknownReason::LoopCarried),
        Sym::Unknown(reason) => Sym::Unknown(reason),
        // A constant combined with an unknown value is not an address any
        // more; it carries no origin worth following.
        Sym::Const(_) | Sym::IntConst(_) => Sym::Unknown(UnknownReason::UnsupportedOp),
        adjusted @ Sym::Adjusted(_) => adjusted,
        other => Sym::Adjusted(Box::new(other)),
    }
}

/// A location whose value the walk tracks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Loc {
    Reg { space: u64, offset: u64, size: u32 },
    Frame { offset: i64, size: u32 },
}

impl Loc {
    fn of(varnode: &Varnode) -> Self {
        Self::Reg {
            space: varnode.space_id,
            offset: varnode.offset,
            size: varnode.size,
        }
    }
}

/// A call (or tail jump) op in a lifted function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CallOp {
    pub block: usize,
    pub op: usize,
    pub address: u64,
    pub target: Option<u64>,
}

pub(crate) struct LiftedFunction {
    pub entry: u64,
    blocks: Vec<PcodeBasicBlock>,
    preds: Vec<Vec<usize>>,
    succs: Vec<Vec<usize>>,
    pub calls: Vec<CallOp>,
    reach: FxHashMap<usize, Vec<bool>>,
}

impl LiftedFunction {
    pub fn new(entry: u64, decode_entry: u64, function: PcodeFunction, ram_space: u64) -> Self {
        let mut blocks = function.blocks;
        // The entry block first: it is the one without a defining predecessor.
        if let Some(position) = blocks
            .iter()
            .position(|block| block.start_address == decode_entry)
        {
            blocks.swap(0, position);
        }
        let position_of: FxHashMap<u32, usize> = blocks
            .iter()
            .enumerate()
            .map(|(position, block)| (block.index, position))
            .collect();
        let mut succs = vec![Vec::new(); blocks.len()];
        let mut preds = vec![Vec::new(); blocks.len()];
        for (from, block) in blocks.iter().enumerate() {
            for successor in &block.successors {
                if let Some(&to) = position_of.get(successor) {
                    if !succs[from].contains(&to) {
                        succs[from].push(to);
                        preds[to].push(from);
                    }
                }
            }
        }
        for list in preds.iter_mut().chain(succs.iter_mut()) {
            list.sort_unstable();
        }
        let mut calls = Vec::new();
        for (block_position, block) in blocks.iter().enumerate() {
            for (op_index, op) in block.ops.iter().enumerate() {
                if matches!(
                    op.opcode,
                    PcodeOpcode::Call
                        | PcodeOpcode::CallInd
                        | PcodeOpcode::Branch
                        | PcodeOpcode::BranchInd
                ) {
                    let target = op
                        .inputs
                        .first()
                        .filter(|target| !target.is_constant && target.space_id == ram_space)
                        .map(|target| target.offset);
                    calls.push(CallOp {
                        block: block_position,
                        op: op_index,
                        address: op.address,
                        target,
                    });
                }
            }
        }
        Self {
            entry,
            blocks,
            preds,
            succs,
            calls,
            reach: FxHashMap::default(),
        }
    }

    /// The control transfer for the instruction at `address`: its last
    /// call op, else its last branch op.
    pub fn transfer_at(&self, address: u64) -> Option<CallOp> {
        let at_address = || {
            self.calls
                .iter()
                .filter(move |call| call.address == address)
        };
        at_address()
            .filter(|call| {
                matches!(
                    self.blocks[call.block].ops[call.op].opcode,
                    PcodeOpcode::Call | PcodeOpcode::CallInd
                )
            })
            .last()
            .or_else(|| at_address().last())
            .copied()
    }

    pub fn is_real_call(&self, call: &CallOp) -> bool {
        matches!(
            self.blocks[call.block].ops[call.op].opcode,
            PcodeOpcode::Call | PcodeOpcode::CallInd
        )
    }

    /// True when the op at `(from_block, from_op)` can execute before the
    /// op at `(to_block, to_op)` on some path.
    pub fn reaches(
        &mut self,
        from_block: usize,
        from_op: usize,
        to_block: usize,
        to_op: usize,
    ) -> bool {
        if from_block == to_block && from_op < to_op {
            return true;
        }
        let succs = &self.succs;
        let reach = self.reach.entry(from_block).or_insert_with(|| {
            let mut seen = vec![false; succs.len()];
            let mut work = succs[from_block].clone();
            while let Some(block) = work.pop() {
                if !std::mem::replace(&mut seen[block], true) {
                    work.extend(succs[block].iter().copied());
                }
            }
            seen
        });
        reach.get(to_block).copied().unwrap_or(false)
    }
}

/// Memoized evaluator for one lifted function.
pub(crate) struct Evaluator {
    /// Results that hold no cycle marker: valid for every later query.
    memo: FxHashMap<(usize, usize, Loc), SymSet>,
    /// Block-entry results of the current query that refer to in-progress
    /// queries (loops). Valid while each referenced query is still at the
    /// same stack position; without this, every path through a loop body
    /// would be re-walked and the cost grows exponentially with the number
    /// of branches inside the loop.
    entry_memo: FxHashMap<(usize, Loc), (SymSet, Vec<(u32, (usize, Loc))>)>,
    active: Vec<(usize, Loc)>,
    steps: usize,
}

impl Default for Evaluator {
    fn default() -> Self {
        Self {
            memo: FxHashMap::default(),
            entry_memo: FxHashMap::default(),
            active: Vec::new(),
            steps: 0,
        }
    }
}

pub(crate) struct EvalCtx<'a> {
    pub function: &'a LiftedFunction,
    pub abi: &'a ArgumentAbi,
    pub binary: &'a LoadedBinary,
}

impl Evaluator {
    /// Value of argument `slot` just before the call op.
    pub fn argument(&mut self, ctx: &EvalCtx<'_>, call: &CallOp, slot: usize) -> SymSet {
        self.steps = 0;
        self.active.clear();
        self.entry_memo.clear();
        let result = match ctx.abi.slot_location(slot) {
            Some(SlotLocation::Register(varnode)) => {
                self.value_before(ctx, call.block, call.op, Loc::of(&varnode), 0)
            }
            Some(SlotLocation::Stack(offset)) => {
                let Some(sp) = ctx.abi.stack_pointer_varnode() else {
                    return unknown(UnknownReason::StackSlotUnresolved);
                };
                let sp_values = self.value_before(ctx, call.block, call.op, Loc::of(&sp), 0);
                let mut out = Vec::new();
                for value in sp_values {
                    match value {
                        Sym::Frame(frame) => out.extend(self.value_before(
                            ctx,
                            call.block,
                            call.op,
                            Loc::Frame {
                                offset: frame + offset,
                                size: ctx.abi.slot_size,
                            },
                            0,
                        )),
                        _ => out.push(Sym::Unknown(UnknownReason::StackSlotUnresolved)),
                    }
                }
                normalize(out)
            }
            None => unknown(UnknownReason::NoStackArgumentModel),
        };
        strip_cycles(result)
    }

    fn value_before(
        &mut self,
        ctx: &EvalCtx<'_>,
        block: usize,
        op: usize,
        loc: Loc,
        depth: u32,
    ) -> SymSet {
        if depth > MAX_DEF_DEPTH {
            return unknown(UnknownReason::DepthLimit);
        }
        if let Some(cached) = self.memo.get(&(block, op, loc)) {
            return cached.clone();
        }
        let result = self.scan_block(ctx, block, op, loc, depth);
        if !result.iter().any(contains_cycle) {
            self.memo.insert((block, op, loc), result.clone());
        }
        result
    }

    fn scan_block(
        &mut self,
        ctx: &EvalCtx<'_>,
        block: usize,
        op: usize,
        loc: Loc,
        depth: u32,
    ) -> SymSet {
        let ops = &ctx.function.blocks[block].ops;
        // A direct RAM varnode is a load from a fixed address.
        if let Loc::Reg {
            space,
            offset,
            size,
        } = loc
        {
            if space == ctx.abi.ram_space {
                return single(load_constant_address(ctx, offset, size));
            }
        }
        for index in (0..op.min(ops.len())).rev() {
            self.steps += 1;
            if self.steps > QUERY_STEP_BUDGET {
                return unknown(UnknownReason::BudgetExhausted);
            }
            let candidate = &ops[index];
            match loc {
                Loc::Reg {
                    space,
                    offset,
                    size,
                } => {
                    let varnode = Varnode {
                        space_id: space,
                        offset,
                        size,
                        is_constant: false,
                        constant_val: 0,
                    };
                    if matches!(candidate.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd) {
                        if ctx.abi.is_return_register(&varnode) {
                            return single(Sym::CallRet {
                                site: candidate.address,
                                callee: candidate
                                    .inputs
                                    .first()
                                    .filter(|target| {
                                        !target.is_constant && target.space_id == ctx.abi.ram_space
                                    })
                                    .map(|target| target.offset),
                                add: 0,
                            });
                        }
                        if ctx.abi.is_stack_pointer(&varnode) {
                            let Some(extrapop) = ctx.abi.extrapop else {
                                return unknown(UnknownReason::StackPointerAfterCallUnknown);
                            };
                            let before = self.value_before(ctx, block, index, loc, depth + 1);
                            return before
                                .into_iter()
                                .map(|value| add_const(value, extrapop, size))
                                .collect();
                        }
                        if !ctx.abi.survives_call(&varnode) {
                            return unknown(UnknownReason::ClobberedByCall);
                        }
                        continue;
                    }
                    let Some(output) = candidate.output.as_ref() else {
                        continue;
                    };
                    if output.space_id != space
                        || output.offset >= offset + u64::from(size)
                        || offset >= output.offset + u64::from(output.size)
                    {
                        continue;
                    }
                    let low_part = if ctx.abi.big_endian {
                        output.offset + u64::from(output.size) == offset + u64::from(size)
                    } else {
                        output.offset == offset
                    };
                    if !low_part || output.size < size {
                        return unknown(UnknownReason::PartialWrite);
                    }
                    let values = self.eval_def(ctx, block, index, candidate, depth + 1);
                    return values
                        .into_iter()
                        .map(|value| truncate(value, size))
                        .collect();
                }
                Loc::Frame { offset, size } => {
                    if candidate.opcode != PcodeOpcode::Store || candidate.inputs.len() < 3 {
                        continue;
                    }
                    let address = Loc::of(&candidate.inputs[1]);
                    let stored = &candidate.inputs[2];
                    let address_values =
                        self.operand(ctx, block, index, &candidate.inputs[1], address, depth + 1);
                    let [Sym::Frame(store_offset)] = address_values.as_slice() else {
                        // A store through an unknown pointer may alias the
                        // slot; v1 does not model it (documented may-alias gap).
                        continue;
                    };
                    let store_end = store_offset + i64::from(stored.size);
                    if *store_offset >= offset + i64::from(size) || offset >= store_end {
                        continue;
                    }
                    if *store_offset != offset || stored.size != size {
                        return unknown(UnknownReason::PartialWrite);
                    }
                    return self.operand(ctx, block, index, stored, Loc::of(stored), depth + 1);
                }
            }
        }
        self.value_at_block_entry(ctx, block, loc, depth)
    }

    fn value_at_block_entry(
        &mut self,
        ctx: &EvalCtx<'_>,
        block: usize,
        loc: Loc,
        depth: u32,
    ) -> SymSet {
        if let Some(position) = self.active.iter().position(|&key| key == (block, loc)) {
            return single(Sym::Cycle {
                id: position as u32,
                add: 0,
            });
        }
        if let Some((cached, deps)) = self.entry_memo.get(&(block, loc)) {
            if deps
                .iter()
                .all(|(id, key)| self.active.get(*id as usize) == Some(key))
            {
                return cached.clone();
            }
        }
        let preds = ctx.function.preds[block].clone();
        // Block 0 is the entry: its entry value is one alternative even when
        // a loop also jumps back to it. Any other block without predecessors
        // was cut off from the lift.
        if preds.is_empty() {
            return single(if block == 0 {
                entry_value(ctx.abi, loc)
            } else {
                Sym::Unknown(UnknownReason::LiftIncomplete)
            });
        }
        let id = self.active.len() as u32;
        self.active.push((block, loc));
        let mut out = Vec::new();
        if block == 0 {
            out.push(entry_value(ctx.abi, loc));
        }
        for pred in preds {
            let end = ctx.function.blocks[pred].ops.len();
            out.extend(self.value_before(ctx, pred, end, loc, depth + 1));
            if out.len() > MAX_ALTERNATIVES * 4 {
                break;
            }
        }
        self.active.pop();
        // Back to this query unchanged: no new alternative. Back displaced:
        // the loop updates the value.
        out.retain(|value| *value != Sym::Cycle { id, add: 0 });
        for value in &mut out {
            if matches!(value, Sym::Cycle { id: cycle, .. } if *cycle == id) {
                *value = Sym::Unknown(UnknownReason::LoopCarried);
            }
        }
        let result = if out.is_empty() {
            unknown(UnknownReason::LoopCarried)
        } else {
            normalize(out)
        };
        let mut deps = Vec::new();
        for value in &result {
            collect_cycles(value, &mut deps);
        }
        if !deps.is_empty() {
            deps.sort_unstable();
            deps.dedup();
            let deps = deps
                .into_iter()
                .filter_map(|cycle| Some((cycle, *self.active.get(cycle as usize)?)))
                .collect();
            self.entry_memo.insert((block, loc), (result.clone(), deps));
        }
        result
    }

    fn operand(
        &mut self,
        ctx: &EvalCtx<'_>,
        block: usize,
        op: usize,
        varnode: &Varnode,
        loc: Loc,
        depth: u32,
    ) -> SymSet {
        if varnode.is_constant {
            let value = varnode.offset & mask(varnode.size);
            let narrow_pie_imm = ctx.binary.image_base == 0
                && ctx.abi.pointer_size > 0
                && varnode.size < ctx.abi.pointer_size;
            return single(if narrow_pie_imm {
                Sym::IntConst(value)
            } else {
                Sym::Const(value)
            });
        }
        self.value_before(ctx, block, op, loc, depth)
    }

    fn input(
        &mut self,
        ctx: &EvalCtx<'_>,
        block: usize,
        op: usize,
        def: &PcodeOp,
        index: usize,
        depth: u32,
    ) -> Option<SymSet> {
        let varnode = def.inputs.get(index)?;
        Some(self.operand(ctx, block, op, varnode, Loc::of(varnode), depth))
    }

    fn eval_def(
        &mut self,
        ctx: &EvalCtx<'_>,
        block: usize,
        index: usize,
        def: &PcodeOp,
        depth: u32,
    ) -> SymSet {
        let out_size = def.output.as_ref().map_or(8, |output| output.size);
        let Some(first) = self.input(ctx, block, index, def, 0, depth) else {
            return unknown(UnknownReason::UnsupportedOp);
        };
        match def.opcode {
            PcodeOpcode::Copy | PcodeOpcode::IntZExt | PcodeOpcode::Cast => first,
            PcodeOpcode::IntSExt => {
                let in_size = def.inputs[0].size;
                first
                    .into_iter()
                    .map(|value| match value {
                        Sym::Const(value) => {
                            Sym::Const(sign_extend(value, in_size) as u64 & mask(out_size))
                        }
                        Sym::IntConst(value) => {
                            Sym::IntConst(sign_extend(value, in_size) as u64 & mask(out_size))
                        }
                        other => other,
                    })
                    .collect()
            }
            PcodeOpcode::Load => {
                let Some(address) = self.input(ctx, block, index, def, 1, depth) else {
                    return unknown(UnknownReason::UnsupportedOp);
                };
                let mut out = Vec::new();
                for value in address {
                    match value {
                        Sym::Const(address) | Sym::IntConst(address) => {
                            out.push(load_constant_address(ctx, address, out_size))
                        }
                        Sym::Frame(offset) => out.extend(self.value_before(
                            ctx,
                            block,
                            index,
                            Loc::Frame {
                                offset,
                                size: out_size,
                            },
                            depth + 1,
                        )),
                        Sym::Cycle { .. } => out.push(Sym::Unknown(UnknownReason::LoopCarried)),
                        Sym::Unknown(reason) => out.push(Sym::Unknown(reason)),
                        other => out.push(Sym::Memory(Box::new(other))),
                    }
                }
                normalize(out)
            }
            PcodeOpcode::SubPiece => {
                let shift = def
                    .inputs
                    .get(1)
                    .filter(|varnode| varnode.is_constant)
                    .map(|varnode| varnode.offset);
                first
                    .into_iter()
                    .map(|value| match (value, shift) {
                        (Sym::Const(value), Some(shift)) if shift < 8 => {
                            Sym::Const((value >> (shift * 8)) & mask(out_size))
                        }
                        (Sym::IntConst(value), Some(shift)) if shift < 8 => {
                            Sym::IntConst((value >> (shift * 8)) & mask(out_size))
                        }
                        (value, Some(0)) => value,
                        (value, _) => adjusted(value),
                    })
                    .collect()
            }
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::PtrAdd
            | PcodeOpcode::PtrSub
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntXor
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntRight
            | PcodeOpcode::IntSRight
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntDiv
            | PcodeOpcode::IntRem => {
                // `x ^ x` and `x - x` are zero whatever x holds.
                if matches!(def.opcode, PcodeOpcode::IntXor | PcodeOpcode::IntSub)
                    && def.inputs.len() == 2
                    && def.inputs[0] == def.inputs[1]
                {
                    return single(Sym::Const(0));
                }
                let Some(second) = self.input(ctx, block, index, def, 1, depth) else {
                    return unknown(UnknownReason::UnsupportedOp);
                };
                let scale = if def.opcode == PcodeOpcode::PtrAdd {
                    match self.input(ctx, block, index, def, 2, depth).as_deref() {
                        Some([Sym::Const(scale) | Sym::IntConst(scale)]) => Some(*scale),
                        _ => None,
                    }
                } else {
                    Some(1)
                };
                let mut out = Vec::new();
                for left in &first {
                    for right in &second {
                        out.push(binary(def.opcode, left, right, scale, out_size));
                    }
                }
                normalize(out)
            }
            PcodeOpcode::IntNegate | PcodeOpcode::Int2Comp => first
                .into_iter()
                .map(|value| match value {
                    Sym::Const(value) if def.opcode == PcodeOpcode::IntNegate => {
                        Sym::Const(!value & mask(out_size))
                    }
                    Sym::Const(value) => Sym::Const(value.wrapping_neg() & mask(out_size)),
                    Sym::IntConst(value) if def.opcode == PcodeOpcode::IntNegate => {
                        Sym::IntConst(!value & mask(out_size))
                    }
                    Sym::IntConst(value) => Sym::IntConst(value.wrapping_neg() & mask(out_size)),
                    other => adjusted(other),
                })
                .collect(),
            _ => unknown(UnknownReason::UnsupportedOp),
        }
    }
}

fn const_bits(sym: &Sym) -> Option<u64> {
    match sym {
        Sym::Const(v) | Sym::IntConst(v) => Some(*v),
        _ => None,
    }
}

fn binary(opcode: PcodeOpcode, left: &Sym, right: &Sym, scale: Option<u64>, size: u32) -> Sym {
    use PcodeOpcode::*;
    if let (Some(a), Some(b)) = (const_bits(left), const_bits(right)) {
        let value = match opcode {
            IntAdd | PtrSub => a.wrapping_add(b),
            IntSub => a.wrapping_sub(b),
            PtrAdd => match scale {
                Some(scale) => a.wrapping_add(b.wrapping_mul(scale)),
                None => return Sym::Unknown(UnknownReason::UnsupportedOp),
            },
            IntAnd => a & b,
            IntOr => a | b,
            IntXor => a ^ b,
            IntLeft => a.checked_shl(b as u32).unwrap_or(0),
            IntRight => a.checked_shr(b as u32).unwrap_or(0),
            IntSRight => (sign_extend(a, size).checked_shr(b as u32).unwrap_or(-1)) as u64,
            IntMult => a.wrapping_mul(b),
            IntDiv if b != 0 => a / b,
            IntRem if b != 0 => a % b,
            _ => return Sym::Unknown(UnknownReason::UnsupportedOp),
        };
        let masked = value & mask(size);
        return if matches!(left, Sym::IntConst(_)) && matches!(right, Sym::IntConst(_)) {
            Sym::IntConst(masked)
        } else {
            Sym::Const(masked)
        };
    }
    match (opcode, right) {
        (IntAdd | PtrSub, Sym::Const(delta) | Sym::IntConst(delta)) => {
            return add_const(left.clone(), sign_extend(*delta, size), size);
        }
        (IntSub, Sym::Const(delta) | Sym::IntConst(delta)) => {
            return add_const(left.clone(), sign_extend(*delta, size).wrapping_neg(), size);
        }
        (PtrAdd, Sym::Const(delta) | Sym::IntConst(delta)) => {
            if let Some(scale) = scale {
                return add_const(
                    left.clone(),
                    sign_extend(delta.wrapping_mul(scale), size),
                    size,
                );
            }
        }
        _ => {}
    }
    if let (IntAdd, Sym::Const(delta) | Sym::IntConst(delta)) = (opcode, left) {
        return add_const(right.clone(), sign_extend(*delta, size), size);
    }
    if let (IntSub, Sym::Frame(a), Sym::Frame(b)) = (opcode, left, right) {
        return Sym::Const((a.wrapping_sub(*b)) as u64 & mask(size));
    }
    // Non-constant arithmetic: keep the origin of the pointer-like side.
    match (left, right) {
        (Sym::Const(_) | Sym::IntConst(_) | Sym::Unknown(_), other) if matches!(opcode, IntAdd) => {
            adjusted(other.clone())
        }
        (base, _) => adjusted(base.clone()),
    }
}

fn truncate(value: Sym, size: u32) -> Sym {
    match value {
        Sym::Const(value) => Sym::Const(value & mask(size)),
        Sym::IntConst(value) => Sym::IntConst(value & mask(size)),
        other => other,
    }
}

fn contains_cycle(sym: &Sym) -> bool {
    match sym {
        Sym::Cycle { .. } => true,
        Sym::Memory(inner) | Sym::Adjusted(inner) => contains_cycle(inner),
        _ => false,
    }
}

fn collect_cycles(sym: &Sym, out: &mut Vec<u32>) {
    match sym {
        Sym::Cycle { id, .. } => out.push(*id),
        Sym::Memory(inner) | Sym::Adjusted(inner) => collect_cycles(inner, out),
        _ => {}
    }
}

fn strip_cycles(set: SymSet) -> SymSet {
    let set: SymSet = set
        .into_iter()
        .map(|value| {
            if contains_cycle(&value) {
                Sym::Unknown(UnknownReason::LoopCarried)
            } else {
                value
            }
        })
        .collect();
    normalize(set)
}

fn entry_value(abi: &ArgumentAbi, loc: Loc) -> Sym {
    match loc {
        Loc::Reg {
            space,
            offset,
            size,
        } => {
            let varnode = Varnode {
                space_id: space,
                offset,
                size,
                is_constant: false,
                constant_val: 0,
            };
            if abi.is_stack_pointer(&varnode) {
                return Sym::Frame(0);
            }
            match abi.param_index_of_register(&varnode) {
                Some(index) => Sym::Param { index, add: 0 },
                None => Sym::Unknown(UnknownReason::EntryLiveIn),
            }
        }
        Loc::Frame { offset, .. } => match abi.stack_slot_for_entry_offset(offset) {
            Some(index) => Sym::Param { index, add: 0 },
            None => Sym::Unknown(UnknownReason::UninitializedStackSlot),
        },
    }
}

/// The value read from a fixed address: the file's bytes when the section
/// is not writable (so the value cannot change at run time), else `Global`.
fn load_constant_address(ctx: &EvalCtx<'_>, address: u64, size: u32) -> Sym {
    let Some(section) = section_at(ctx.binary, address) else {
        return Sym::Unknown(UnknownReason::UnmappedLoad);
    };
    if section.is_writable {
        return Sym::Global(address);
    }
    let Some(bytes) = ctx.binary.view_bytes_exact(address, size as usize) else {
        return Sym::Unknown(UnknownReason::UnmappedLoad);
    };
    let mut value = 0u64;
    if ctx.abi.big_endian {
        for &byte in bytes {
            value = (value << 8) | u64::from(byte);
        }
    } else {
        for &byte in bytes.iter().rev() {
            value = (value << 8) | u64::from(byte);
        }
    }
    Sym::Const(value)
}

/// The addressable section containing `address`, preferring one with file
/// bytes when relocatable placeholders overlap.
pub(crate) fn section_at(binary: &LoadedBinary, address: u64) -> Option<&SectionInfo> {
    binary
        .sections
        .iter()
        .filter(|section| {
            section.is_addressable()
                && address >= section.virtual_address
                && address
                    < section
                        .virtual_address
                        .saturating_add(section.virtual_size.max(section.file_size))
        })
        .max_by_key(|section| section.file_size > 0)
}
