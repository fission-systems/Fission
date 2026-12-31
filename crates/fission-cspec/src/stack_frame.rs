//! Stack facts a callee's own body proves to its callers.
//!
//! A caller sees a call as one instruction. What the callee does to the
//! stack pointer before it returns, and how far above its entry stack pointer
//! it reaches, only the callee's body says. Both are read here off raw p-code,
//! by following every value derived from the entry stack pointer as an offset
//! from it. Nothing here is specific to one ISA: the stack pointer comes from
//! the [`RegisterNamer`], and what an inner call does to it from the cspec
//! prototype (`extrapop`).
//!
//! The analysis fails closed. A fact is reported only when every path the
//! decoded body has agrees on it; anything this model cannot follow (an access
//! through a stack address with no proven offset, the address of the incoming
//! area handed to anything, a tail jump out of the function) drops the fact
//! it would affect.

use crate::{CallingConvention, RegisterNamer};
use fission_midend_core::ir::NirCalleeStackFrame;
use fission_pcode_ir::block_cfg;
use fission_pcode_ir::pcode::{PcodeBasicBlock, PcodeFunction, PcodeOp, PcodeOpcode, Varnode};
use std::collections::{BTreeMap, HashMap as StdHashMap, VecDeque};

type HashMap<K, V> = StdHashMap<K, V, rustc_hash::FxBuildHasher>;

/// A value as this analysis sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Val {
    /// Not derived from the entry stack pointer.
    Other,
    Const(i64),
    /// The entry stack pointer plus a byte offset in `lo..=hi`.
    Stack {
        lo: i64,
        hi: i64,
    },
    /// Derived from the entry stack pointer (or so on some path), at no
    /// offset this analysis can bound.
    StackAny,
}

impl Val {
    fn exact(offset: i64) -> Self {
        Self::Stack {
            lo: offset,
            hi: offset,
        }
    }

    fn is_stack(self) -> bool {
        matches!(self, Self::Stack { .. } | Self::StackAny)
    }

    /// Whether this may point at or above the entry stack pointer: into the
    /// return address or the caller's argument area.
    fn may_reach_incoming(self) -> bool {
        match self {
            Self::Stack { hi, .. } => hi >= 0,
            Self::StackAny => true,
            Self::Other | Self::Const(_) => false,
        }
    }

    fn join(self, other: Self) -> Self {
        if self == other {
            return self;
        }
        match (self, other) {
            (Self::Stack { lo: l1, hi: h1 }, Self::Stack { lo: l2, hi: h2 }) => Self::Stack {
                lo: l1.min(l2),
                hi: h1.max(h2),
            },
            (a, b) if a.is_stack() || b.is_stack() => Self::StackAny,
            _ => Self::Other,
        }
    }

    fn shift(self, delta: i64) -> Self {
        match self {
            Self::Stack { lo, hi } => match (lo.checked_add(delta), hi.checked_add(delta)) {
                (Some(lo), Some(hi)) => Self::Stack { lo, hi },
                _ => Self::StackAny,
            },
            other => other,
        }
    }
}

/// Storage key of a varnode: its space and offset. The size is kept with the
/// value so a partial overlap is recognised.
type Key = (u64, u64);

/// The values this analysis tracks, at one program point. A storage not
/// listed holds [`Val::Other`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Env {
    vals: HashMap<Key, (u32, Val)>,
}

impl Env {
    fn overlapping(&self, vn: &Varnode) -> impl Iterator<Item = (&Key, &(u32, Val))> {
        let start = vn.offset;
        let end = vn.offset.saturating_add(u64::from(vn.size.max(1)));
        self.vals
            .iter()
            .filter(move |((space, offset), (size, _))| {
                *space == vn.space_id
                    && *offset < end
                    && start < offset.saturating_add(u64::from((*size).max(1)))
            })
    }

    fn read(&self, vn: &Varnode) -> Val {
        if vn.is_constant {
            return sign_extend(vn.constant_val as u64, vn.size).map_or(Val::Other, Val::Const);
        }
        if let Some(&(size, val)) = self.vals.get(&(vn.space_id, vn.offset))
            && size == vn.size
        {
            return val;
        }
        // Part of a tracked value, or a wider read over one: no offset.
        if self.overlapping(vn).any(|(_, (_, val))| val.is_stack()) {
            Val::StackAny
        } else {
            Val::Other
        }
    }

    fn write(&mut self, vn: &Varnode, val: Val) {
        if vn.is_constant {
            return;
        }
        let stale: Vec<Key> = self.overlapping(vn).map(|(key, _)| *key).collect();
        for key in stale {
            self.vals.remove(&key);
        }
        if val != Val::Other {
            self.vals.insert((vn.space_id, vn.offset), (vn.size, val));
        }
    }

    /// Keep only what can matter in another block: constants are cheap to
    /// lose (an unknown operand only makes a result less precise).
    fn for_successor(&self) -> Self {
        Self {
            vals: self
                .vals
                .iter()
                .filter(|(_, (_, val))| val.is_stack())
                .map(|(key, value)| (*key, *value))
                .collect(),
        }
    }

    /// Join `other` into `self`; with `widen`, a stack range that still grows
    /// becomes [`Val::StackAny`] so the fixpoint terminates.
    fn join_from(&mut self, other: &Self, widen: bool) -> bool {
        let mut changed = false;
        let keys: Vec<Key> = self.vals.keys().chain(other.vals.keys()).copied().collect();
        for key in keys {
            let old = self.vals.get(&key).copied();
            let new = other.vals.get(&key).copied();
            let joined = match (old, new) {
                (Some((s1, v1)), Some((s2, v2))) if s1 == s2 => (s1, v1.join(v2)),
                (Some((s1, v1)), Some((_, v2))) => (s1, v1.join(v2).join(Val::StackAny)),
                (Some((size, val)), None) | (None, Some((size, val))) => {
                    (size, val.join(Val::Other))
                }
                (None, None) => continue,
            };
            let joined = match (widen, old, joined.1) {
                (true, Some((_, before)), Val::Stack { .. }) if before != joined.1 => {
                    (joined.0, Val::StackAny)
                }
                _ => joined,
            };
            if old != Some(joined) {
                changed = true;
                if joined.1 == Val::Other {
                    self.vals.remove(&key);
                } else {
                    self.vals.insert(key, joined);
                }
            }
        }
        changed
    }
}

fn sign_extend(val: u64, size: u32) -> Option<i64> {
    let bits = size.saturating_mul(8);
    if bits == 0 || bits > 64 {
        return None;
    }
    if bits == 64 {
        Some(val as i64)
    } else {
        let shift = 64 - bits;
        Some(((val << shift) as i64) >> shift)
    }
}

fn add(a: Val, b: Val) -> Val {
    match (a, b) {
        (Val::Const(x), Val::Const(y)) => x.checked_add(y).map_or(Val::Other, Val::Const),
        (stack @ Val::Stack { .. }, Val::Const(c)) | (Val::Const(c), stack @ Val::Stack { .. }) => {
            stack.shift(c)
        }
        (a, b) if a.is_stack() || b.is_stack() => Val::StackAny,
        _ => Val::Other,
    }
}

fn sub(a: Val, b: Val) -> Val {
    match (a, b) {
        (Val::Const(x), Val::Const(y)) => x.checked_sub(y).map_or(Val::Other, Val::Const),
        (stack @ Val::Stack { .. }, Val::Const(c)) => c
            .checked_neg()
            .map_or(Val::StackAny, |delta| stack.shift(delta)),
        // The distance between two stack addresses is a size, not an address.
        (a, b) if a.is_stack() && b.is_stack() => Val::Other,
        (a, b) if a.is_stack() || b.is_stack() => Val::StackAny,
        _ => Val::Other,
    }
}

/// `x & mask`: a mask of all ones above its low zero bits rounds a stack
/// address down to an alignment (`and esp, -16`), at most `2^zeros - 1` bytes.
fn and(a: Val, b: Val) -> Val {
    match (a, b) {
        (Val::Const(x), Val::Const(y)) => Val::Const(x & y),
        (Val::Stack { lo, hi }, Val::Const(mask)) | (Val::Const(mask), Val::Stack { lo, hi })
            if mask < 0 =>
        {
            let zeros = mask.trailing_zeros();
            if zeros >= 32 || (mask >> zeros) != -1 {
                return Val::StackAny;
            }
            let round = (1_i64 << zeros) - 1;
            lo.checked_sub(round)
                .map_or(Val::StackAny, |lo| Val::Stack { lo, hi })
        }
        (a, b) if a.is_stack() || b.is_stack() => Val::StackAny,
        _ => Val::Other,
    }
}

/// What one walk over the callee learned.
#[derive(Debug, Default)]
struct Findings {
    /// Highest end offset of any access at or above the entry stack pointer.
    extent: i64,
    extent_failed: bool,
    /// The stack pointer, relative to entry, once a return has executed.
    return_delta: Option<i64>,
    return_failed: bool,
    /// The indirect jumps out of the function whose target was popped, by the
    /// block they end (see [`popped_jumps`]).
    /// With each, whether the stack pointer was known at the jump.
    popped_jumps: BTreeMap<usize, (PoppedJump, bool)>,
    /// Something other than the caller may have written the return address.
    return_address_written: bool,
    has_call: bool,
}

impl Findings {
    fn fail_all(&mut self) {
        self.extent_failed = true;
        self.return_failed = true;
    }

    fn access(&mut self, address: Val, size: u32) {
        match address {
            Val::Stack { hi, .. } => {
                let end = hi.saturating_add(i64::from(size.max(1)));
                if end > 0 {
                    self.extent = self.extent.max(end);
                }
            }
            Val::StackAny => self.extent_failed = true,
            Val::Other | Val::Const(_) => {}
        }
    }

    fn escape(&mut self, value: Val) {
        if value.may_reach_incoming() {
            self.extent_failed = true;
        }
    }
}

struct Walk<'a> {
    pcode: &'a PcodeFunction,
    namer: &'a RegisterNamer,
    address_to_index: HashMap<u64, usize>,
    /// Every varnode that names the stack pointer in this body.
    stack_pointers: Vec<Varnode>,
    call_return_delta: Option<i64>,
    /// Where a call leaves the return address, for [`popped_jumps`].
    return_address: Option<ReturnAddressSlot>,
}

/// Where the convention's call instruction puts the return address: its offset
/// from the entry stack pointer and its size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReturnAddressSlot {
    pub offset: i64,
    pub size: u32,
}

/// What the target of an indirect jump out of a function is, when the function
/// read it off the stack and gave its slot back before it jumped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoppedJump {
    /// The return address the caller pushed: the jump is a return. `held_in`
    /// lists the storage that holds the address at the jump, and so nothing
    /// the function returns.
    ReturnAddress { held_in: Vec<Varnode> },
    /// Not known: the function calls others, which may have moved the stack
    /// pointer by more than the prototype says, or it wrote the slot.
    Unknown,
}

/// The values one block loaded off the stack, by the varnode that holds each,
/// with the slot's offset from the entry stack pointer where that is known.
#[derive(Debug, Default)]
struct StackLoads(Vec<(Varnode, Option<i64>)>);

impl StackLoads {
    fn offset_of(&self, vn: &Varnode) -> Option<Option<i64>> {
        self.0
            .iter()
            .find(|(held, _)| held == vn)
            .map(|&(_, offset)| offset)
    }

    fn holders_of(&self, offset: i64) -> Vec<Varnode> {
        self.0
            .iter()
            .filter(|&&(_, held)| held == Some(offset))
            .map(|(vn, _)| vn.clone())
            .collect()
    }

    /// Follow `op`, before its result is written: a load off the stack, and the
    /// moves that keep the loaded value whole.
    fn step(&mut self, op: &PcodeOp, env: &Env, conditional: bool) {
        if matches!(
            op.opcode,
            PcodeOpcode::Call | PcodeOpcode::CallInd | PcodeOpcode::CallOther
        ) {
            self.0.clear();
            return;
        }
        let Some(output) = op.output.as_ref() else {
            return;
        };
        let loaded = match (op.opcode, op.inputs.as_slice()) {
            (PcodeOpcode::Load, [_, address, ..]) => match env.read(address) {
                Val::Stack { lo, hi } if lo == hi => Some(Some(lo)),
                Val::Stack { .. } | Val::StackAny => Some(None),
                Val::Other | Val::Const(_) => None,
            },
            (PcodeOpcode::Copy, [value]) => self.offset_of(value),
            // `0 | value`: the bank bits a two-byte program counter lacks.
            (PcodeOpcode::IntOr, [lhs, rhs]) => match (env.read(lhs), env.read(rhs)) {
                (Val::Const(0), _) => self.offset_of(rhs),
                (_, Val::Const(0)) => self.offset_of(lhs),
                _ => None,
            },
            _ => None,
        };
        let end = |vn: &Varnode| vn.offset.saturating_add(u64::from(vn.size));
        self.0.retain(|(held, _)| {
            held.space_id != output.space_id
                || end(held) <= output.offset
                || end(output) <= held.offset
        });
        if let Some(offset) = loaded.filter(|_| !conditional) {
            self.0.push((output.clone(), offset));
        }
    }
}

impl Walk<'_> {
    fn read_stack_pointer(&self, env: &Env) -> Val {
        let mut val = None;
        for sp in &self.stack_pointers {
            let current = env.read(sp);
            val = Some(match val {
                None => current,
                Some(seen) if seen == current => seen,
                Some(_) => Val::StackAny,
            });
        }
        val.unwrap_or(Val::StackAny)
    }

    fn write_stack_pointer(&self, env: &mut Env, val: Val) {
        for sp in &self.stack_pointers {
            env.write(sp, val);
        }
    }

    fn is_register(&self, key: &Key, size: u32) -> bool {
        let vn = Varnode {
            space_id: key.0,
            offset: key.1,
            size,
            is_constant: false,
            constant_val: 0,
        };
        fission_pcode_ir::space::is_register_space_id(key.0)
            || self.namer.is_architectural_register_varnode(&vn)
    }

    /// A register other than the stack pointer that may hold an address at or
    /// above the entry stack pointer -- handed to whatever runs next.
    fn registers_escape(&self, env: &Env, findings: &mut Findings) {
        for (key, (size, val)) in &env.vals {
            if !val.may_reach_incoming() {
                continue;
            }
            if self
                .stack_pointers
                .iter()
                .any(|sp| sp.space_id == key.0 && sp.offset == key.1)
            {
                continue;
            }
            if self.is_register(key, *size) {
                findings.extent_failed = true;
                return;
            }
        }
    }

    fn step_block(
        &self,
        block_idx: usize,
        block: &PcodeBasicBlock,
        env: &mut Env,
        findings: &mut Findings,
    ) {
        // Where a load's value came from, for the return-address check.
        let mut loaded_from: HashMap<Key, Val> = HashMap::default();
        let mut stack_loads = StackLoads::default();
        // Ops after an instruction-local forward branch may be skipped.
        let mut conditional_address = None;
        for (op_idx, op) in block.ops.iter().enumerate() {
            if conditional_address.is_some_and(|address| address != op.address) {
                conditional_address = None;
            }
            if let Some(slot) = self.return_address {
                if op.opcode == PcodeOpcode::BranchInd && block.successors.is_empty() {
                    self.record_popped_jump(block_idx, op, env, slot, &stack_loads, findings);
                }
                stack_loads.step(op, env, conditional_address.is_some());
            }
            self.step_op(
                block_idx,
                block,
                op_idx,
                op,
                env,
                findings,
                &mut loaded_from,
                conditional_address.is_some(),
            );
            if matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch)
                && let Some(target) = op.inputs.first()
            {
                if let Some(start) =
                    block_cfg::same_block_backward_branch_target_op_idx(block, op_idx, op, target)
                {
                    // An instruction that loops internally (`bsr`, a string
                    // instruction): one pass over its ops is not every pass.
                    // Only a loop that never produces a stack address is
                    // followed.
                    let loops_on_stack = block.ops[start..=op_idx].iter().any(|looped| {
                        looped
                            .output
                            .as_ref()
                            .is_some_and(|output| env.read(output).is_stack())
                    });
                    if loops_on_stack {
                        findings.fail_all();
                    }
                } else if block_cfg::is_instruction_local_forward_branch(block, op_idx, op) {
                    conditional_address = Some(op.address);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn step_op(
        &self,
        block_idx: usize,
        block: &PcodeBasicBlock,
        op_idx: usize,
        op: &PcodeOp,
        env: &mut Env,
        findings: &mut Findings,
        loaded_from: &mut HashMap<Key, Val>,
        conditional: bool,
    ) {
        let input = |index: usize| op.inputs.get(index).map_or(Val::Other, |vn| env.read(vn));
        match op.opcode {
            PcodeOpcode::Load => {
                let address = input(1);
                let size = op.output.as_ref().map_or(1, |output| output.size);
                findings.access(address, size);
                if let Some(output) = op.output.as_ref() {
                    loaded_from.insert((output.space_id, output.offset), address);
                }
            }
            PcodeOpcode::Store => {
                let size = op.inputs.get(2).map_or(1, |value| value.size);
                if let Some(slot) = self.return_address {
                    findings.return_address_written |= match input(1) {
                        Val::Stack { lo, hi } => {
                            lo < slot.offset + i64::from(slot.size)
                                && slot.offset < hi.saturating_add(i64::from(size))
                        }
                        Val::StackAny => true,
                        Val::Other | Val::Const(_) => false,
                    };
                }
                findings.access(input(1), size);
                findings.escape(input(2));
            }
            PcodeOpcode::Call | PcodeOpcode::CallInd => {
                findings.has_call = true;
                for value in op.inputs.iter().skip(1) {
                    findings.escape(env.read(value));
                }
                self.registers_escape(env, findings);
                // The callee returns with the stack pointer where the cspec
                // prototype says: its entry value plus `extrapop`.
                let sp = self.read_stack_pointer(env);
                let after = match (sp, self.call_return_delta) {
                    (Val::Stack { .. }, Some(delta)) => sp.shift(delta),
                    _ => Val::StackAny,
                };
                self.write_stack_pointer(env, after);
                return;
            }
            PcodeOpcode::CallOther => {
                for value in &op.inputs {
                    findings.escape(env.read(value));
                }
            }
            PcodeOpcode::Return => {
                self.registers_escape(env, findings);
                self.record_return(op, env, findings, loaded_from);
                return;
            }
            PcodeOpcode::BranchInd => {
                // An indirect jump with no proven targets leaves the
                // function: a tail call hands this body's stack to another.
                if block.successors.is_empty() {
                    findings.fail_all();
                }
                return;
            }
            PcodeOpcode::Branch | PcodeOpcode::CBranch => {
                if !block_cfg::is_instruction_local_branch(block, op_idx, op)
                    && op.inputs.first().is_none_or(|target| {
                        block_cfg::resolve_branch_target_index(
                            self.pcode,
                            &self.address_to_index,
                            block_idx,
                            op,
                            target,
                        )
                        .is_none()
                    })
                {
                    // A jump out of the function: a tail call.
                    findings.fail_all();
                }
                return;
            }
            _ => {}
        }
        let Some(output) = op.output.as_ref() else {
            return;
        };
        let value = match op.opcode {
            PcodeOpcode::Copy => input(0),
            PcodeOpcode::IntAdd => add(input(0), input(1)),
            PcodeOpcode::IntSub => sub(input(0), input(1)),
            PcodeOpcode::IntAnd => and(input(0), input(1)),
            PcodeOpcode::IntZExt => match (input(0), op.inputs.first()) {
                (Val::Const(c), Some(narrow)) if narrow.size < 8 => {
                    Val::Const(c & ((1_i64 << (narrow.size * 8)) - 1))
                }
                (value, _) if value.is_stack() => Val::StackAny,
                _ => Val::Other,
            },
            PcodeOpcode::IntMult => match (input(0), input(1)) {
                (Val::Const(a), Val::Const(b)) => a.checked_mul(b).map_or(Val::Other, Val::Const),
                (a, b) if a.is_stack() || b.is_stack() => Val::StackAny,
                _ => Val::Other,
            },
            // A comparison yields a truth value, never an address.
            PcodeOpcode::IntEqual
            | PcodeOpcode::IntNotEqual
            | PcodeOpcode::IntSLess
            | PcodeOpcode::IntSLessEqual
            | PcodeOpcode::IntLess
            | PcodeOpcode::IntLessEqual
            | PcodeOpcode::IntCarry
            | PcodeOpcode::IntSCarry
            | PcodeOpcode::IntSBorrow
            | PcodeOpcode::BoolNegate
            | PcodeOpcode::BoolXor
            | PcodeOpcode::BoolAnd
            | PcodeOpcode::BoolOr
            | PcodeOpcode::FloatEqual
            | PcodeOpcode::FloatNotEqual
            | PcodeOpcode::FloatLess
            | PcodeOpcode::FloatLessEqual
            | PcodeOpcode::FloatNan => Val::Other,
            PcodeOpcode::Load => Val::Other,
            _ => {
                if op
                    .inputs
                    .iter()
                    .any(|value| !value.is_constant && env.read(value).is_stack())
                {
                    Val::StackAny
                } else {
                    Val::Other
                }
            }
        };
        let value = if conditional {
            env.read(output).join(value)
        } else {
            value
        };
        if op.opcode != PcodeOpcode::Load {
            loaded_from.remove(&(output.space_id, output.offset));
        }
        env.write(output, value);
    }

    /// An indirect jump out of the function: whether its target was loaded off
    /// the stack from a slot the function has given back, and which one.
    fn record_popped_jump(
        &self,
        block_idx: usize,
        op: &PcodeOp,
        env: &Env,
        slot: ReturnAddressSlot,
        stack_loads: &StackLoads,
        findings: &mut Findings,
    ) {
        findings.popped_jumps.remove(&block_idx);
        let Some((target, offset)) = op
            .inputs
            .first()
            .and_then(|target| Some((target, stack_loads.offset_of(target)?)))
        else {
            return;
        };
        let stack_pointer = self.read_stack_pointer(env);
        if matches!(stack_pointer, Val::Stack { lo, .. } if offset.is_none_or(|at| lo <= at)) {
            // Still on the stack, or picked out of a table there: a tail call
            // through an argument or a local.
            return;
        }
        let known = matches!(stack_pointer, Val::Stack { lo, hi } if lo == hi);
        let jump = if known && offset == Some(slot.offset) && target.size == slot.size {
            PoppedJump::ReturnAddress {
                held_in: stack_loads.holders_of(slot.offset),
            }
        } else {
            PoppedJump::Unknown
        };
        findings.popped_jumps.insert(block_idx, (jump, known));
    }

    /// A return: the stack pointer it leaves behind, checked against where the
    /// return address was read.
    ///
    /// A return that jumps to a value loaded through the stack pointer (x86
    /// `ret`) must load it from the entry stack pointer: that is where the
    /// call put it. Read from anywhere else, the offsets this walk computed
    /// are not the machine's -- an inner call moved the stack by more than
    /// its prototype says (`__SEH_prolog4` allocates its caller's frame) --
    /// and no fact this walk produced can be trusted.
    fn record_return(
        &self,
        op: &PcodeOp,
        env: &Env,
        findings: &mut Findings,
        loaded_from: &HashMap<Key, Val>,
    ) {
        if self.namer.abi.call_pushes_return_address()
            && let Some(target) = op.inputs.first()
            && !target.is_constant
            && loaded_from
                .get(&(target.space_id, target.offset))
                .is_none_or(|&address| address != Val::exact(0))
        {
            findings.fail_all();
            return;
        }
        match self.read_stack_pointer(env) {
            Val::Stack { lo, hi } if lo == hi => match findings.return_delta {
                None => findings.return_delta = Some(lo),
                Some(seen) if seen == lo => {}
                Some(_) => findings.return_failed = true,
            },
            _ => findings.return_failed = true,
        }
    }
}

/// The stack boundary, in bytes, that compilers for `convention` keep the
/// stack pointer aligned to at a call, where it is a fact of the ABI.
///
/// An outgoing argument area is rounded up to this boundary at its top, so
/// alignment padding there is shorter than one boundary unit. x86-32: the
/// i386 System V psABI keeps 16 bytes (GCC since 4.5, Clang, MinGW); MSVC
/// keeps 4 and pads nothing. 16 is the widest of them. Code built with a
/// wider `-mpreferred-stack-boundary` pads more than this allows, and the
/// extra pad slots then stay arguments: a smaller boundary only trims less.
/// `None` where no caller of this reads padding off the stack.
pub fn call_stack_alignment(convention: CallingConvention) -> Option<u64> {
    match convention {
        CallingConvention::X86_32 => Some(16),
        _ => None,
    }
}

/// Read the stack facts a direct callee's body proves.
///
/// `call_return_delta` is what an inner call is taken to do to the stack
/// pointer: its entry value plus this many bytes once it returns (the cspec
/// prototype's `extrapop`). `None` means unknown: past such a call the stack
/// pointer has no offset until it is restored from a register that has one
/// (`mov esp, ebp`).
///
/// The caller must pass a body decoded in full: a fact read off part of a
/// body is not a fact about the function.
///
/// Inner callees are assumed to touch only stack below this body's own entry
/// stack pointer (what this body allocated for them) and to keep the
/// registers the convention preserves. The return-address check in
/// `Walk::record_return` catches an inner call that moves the stack pointer
/// by other than its prototype says, on every path to a return.
pub fn summarize_callee_stack_frame(
    pcode: &PcodeFunction,
    namer: &RegisterNamer,
    call_return_delta: Option<i64>,
) -> NirCalleeStackFrame {
    let Some(findings) = walk_function(pcode, namer, call_return_delta, None) else {
        return NirCalleeStackFrame::default();
    };
    NirCalleeStackFrame {
        return_stack_delta: (!findings.return_failed)
            .then_some(findings.return_delta)
            .flatten(),
        incoming_stack_extent: (!findings.extent_failed)
            .then(|| u64::try_from(findings.extent).ok())
            .flatten(),
    }
}

/// The indirect jumps out of `pcode` that go to an address the function popped
/// off the stack, by the index of the block each ends.
///
/// Where the callee removes its own stack arguments, a compiler for a machine
/// whose return instruction cannot do so pops the return address, drops the
/// arguments and jumps (STM8 `popw x; addw sp, #2; jp (x)`). Such a jump is a
/// return, whatever register it goes through.
///
/// A jump that is not listed was not popped: a tail call through an argument
/// still on the stack, or through a register. `call_return_delta` is as for
/// [`summarize_callee_stack_frame`].
pub fn popped_jumps(
    pcode: &PcodeFunction,
    namer: &RegisterNamer,
    call_return_delta: Option<i64>,
    return_address: ReturnAddressSlot,
) -> Vec<(usize, PoppedJump)> {
    let leaves_by_jump = pcode.blocks.iter().any(|block| {
        block.successors.is_empty()
            && block
                .ops
                .last()
                .is_some_and(|op| op.opcode == PcodeOpcode::BranchInd)
    });
    if !leaves_by_jump {
        return Vec::new();
    }
    let Some(findings) = walk_function(pcode, namer, call_return_delta, Some(return_address))
    else {
        return Vec::new();
    };
    findings
        .popped_jumps
        .into_iter()
        .filter_map(|(block, (jump, stack_pointer_known))| match jump {
            PoppedJump::ReturnAddress { .. } if findings.return_address_written => {
                Some((block, PoppedJump::Unknown))
            }
            // Offsets past a call hold only as far as the callee did what its
            // prototype says, so there another offset is no evidence that the
            // target is something else. Without calls it is: a local.
            PoppedJump::Unknown if stack_pointer_known && !findings.has_call => None,
            jump => Some((block, jump)),
        })
        .collect()
}

/// Walk `pcode` to a fixpoint. `None` when it does not converge, or when both
/// facts of a callee summary have already failed and nothing else is asked.
fn walk_function(
    pcode: &PcodeFunction,
    namer: &RegisterNamer,
    call_return_delta: Option<i64>,
    return_address: Option<ReturnAddressSlot>,
) -> Option<Findings> {
    const MAX_VISITS_PER_BLOCK: usize = 32;
    const WIDEN_AFTER_VISITS: usize = 4;

    if pcode.blocks.is_empty() {
        return None;
    }
    let mut stack_pointers: Vec<Varnode> = Vec::new();
    for block in &pcode.blocks {
        for op in &block.ops {
            for vn in op.inputs.iter().chain(op.output.iter()) {
                // The full-width register: a narrower spelling (`sp` of
                // `esp`) is a part of it, which `Env` already tracks as such.
                if !vn.is_constant
                    && vn.size == namer.pointer_size
                    && namer.is_stack_pointer_varnode(vn)
                    && !stack_pointers.contains(vn)
                {
                    stack_pointers.push(vn.clone());
                }
            }
        }
    }
    let address_to_index = block_cfg::build_address_to_index_map(pcode);
    let layout_fallthrough = block_cfg::build_layout_fallthrough_map(pcode);
    let successors =
        block_cfg::build_successor_index_map(pcode, &address_to_index, &layout_fallthrough);
    let walk = Walk {
        pcode,
        namer,
        address_to_index,
        stack_pointers,
        call_return_delta,
        return_address,
    };

    let mut entry = Env::default();
    walk.write_stack_pointer(&mut entry, Val::exact(0));
    let mut in_envs: Vec<Option<Env>> = vec![None; pcode.blocks.len()];
    in_envs[0] = Some(entry);
    let mut visits = vec![0_usize; pcode.blocks.len()];
    let mut queued = vec![false; pcode.blocks.len()];
    let mut queue = VecDeque::from([0_usize]);
    queued[0] = true;
    let mut findings = Findings::default();
    while let Some(block_idx) = queue.pop_front() {
        queued[block_idx] = false;
        visits[block_idx] += 1;
        if visits[block_idx] > MAX_VISITS_PER_BLOCK {
            return None;
        }
        let mut env = in_envs[block_idx].clone().unwrap_or_default();
        walk.step_block(block_idx, &pcode.blocks[block_idx], &mut env, &mut findings);
        if return_address.is_none() && findings.extent_failed && findings.return_failed {
            return None;
        }
        let out = env.for_successor();
        for &succ in &successors[block_idx] {
            let changed = match in_envs[succ].as_mut() {
                Some(existing) => existing.join_from(&out, visits[succ] >= WIDEN_AFTER_VISITS),
                None => {
                    in_envs[succ] = Some(out.clone());
                    true
                }
            };
            if changed && !queued[succ] {
                queued[succ] = true;
                queue.push_back(succ);
            }
        }
    }
    Some(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CallingConvention, NirRenderOptions, test_maps::sync_preview_cspec};
    use fission_pcode_ir::space::{REGISTER_SPACE_ID, RUST_SLEIGH_UNIQUE_SPACE_ID};

    const EAX: u64 = 0x0;
    const ECX: u64 = 0x4;
    const EDI: u64 = 0x1c;
    const ESP: u64 = 0x10;
    const EBP: u64 = 0x14;
    const EIP: u64 = 0x20;

    fn namer() -> RegisterNamer {
        let mut options = NirRenderOptions {
            calling_convention: CallingConvention::X86_32,
            format: "ELF".to_string(),
            is_64bit: false,
            pointer_size: 4,
            ..Default::default()
        };
        sync_preview_cspec(&mut options);
        RegisterNamer::from_options(&options)
    }

    fn reg(offset: u64) -> Varnode {
        Varnode {
            space_id: REGISTER_SPACE_ID,
            offset,
            size: 4,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn tmp(offset: u64) -> Varnode {
        Varnode {
            space_id: RUST_SLEIGH_UNIQUE_SPACE_ID,
            offset,
            size: 4,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn cst(value: i64) -> Varnode {
        Varnode::constant(value, 4)
    }

    /// The p-code of one instruction at `address`.
    struct Asm {
        ops: Vec<PcodeOp>,
        address: u64,
    }

    impl Asm {
        fn new() -> Self {
            Self {
                ops: Vec::new(),
                address: 0x1000,
            }
        }

        fn insn(&mut self, ops: Vec<(PcodeOpcode, Option<Varnode>, Vec<Varnode>)>) -> &mut Self {
            for (opcode, output, inputs) in ops {
                let seq_num = self.ops.len() as u32;
                self.ops.push(PcodeOp {
                    seq_num,
                    opcode,
                    address: self.address,
                    output,
                    inputs,
                    asm_mnemonic: None,
                });
            }
            self.address += 4;
            self
        }

        /// `push value`
        fn push(&mut self, value: Varnode) -> &mut Self {
            self.insn(vec![
                (PcodeOpcode::Copy, Some(tmp(0x100)), vec![value]),
                (PcodeOpcode::IntSub, Some(reg(ESP)), vec![reg(ESP), cst(4)]),
                (PcodeOpcode::Store, None, vec![cst(3), reg(ESP), tmp(0x100)]),
            ])
        }

        /// `pop dest`
        fn pop(&mut self, dest: Varnode) -> &mut Self {
            self.insn(vec![
                (PcodeOpcode::Load, Some(dest), vec![cst(3), reg(ESP)]),
                (PcodeOpcode::IntAdd, Some(reg(ESP)), vec![reg(ESP), cst(4)]),
            ])
        }

        /// `mov dest, [base + disp]`
        fn load(&mut self, dest: Varnode, base: u64, disp: i64) -> &mut Self {
            self.insn(vec![
                (
                    PcodeOpcode::IntAdd,
                    Some(tmp(0x200)),
                    vec![reg(base), cst(disp)],
                ),
                (PcodeOpcode::Load, Some(dest), vec![cst(3), tmp(0x200)]),
            ])
        }

        /// `lea dest, [base + disp]`
        fn lea(&mut self, dest: Varnode, base: u64, disp: i64) -> &mut Self {
            self.insn(vec![(
                PcodeOpcode::IntAdd,
                Some(dest),
                vec![reg(base), cst(disp)],
            )])
        }

        /// `add esp, bytes` (negative: `sub esp, -bytes`), with the flag ops
        /// SLEIGH emits.
        fn adjust_esp(&mut self, bytes: i64) -> &mut Self {
            self.insn(vec![
                (
                    PcodeOpcode::IntCarry,
                    Some(reg(0x200)),
                    vec![reg(ESP), cst(bytes)],
                ),
                (
                    PcodeOpcode::IntAdd,
                    Some(reg(ESP)),
                    vec![reg(ESP), cst(bytes)],
                ),
                (
                    PcodeOpcode::IntSLess,
                    Some(reg(0x207)),
                    vec![reg(ESP), cst(0)],
                ),
                (
                    PcodeOpcode::IntAnd,
                    Some(tmp(0x300)),
                    vec![reg(ESP), cst(0xff)],
                ),
                (PcodeOpcode::PopCount, Some(tmp(0x304)), vec![tmp(0x300)]),
                (
                    PcodeOpcode::IntAnd,
                    Some(tmp(0x308)),
                    vec![tmp(0x304), cst(1)],
                ),
                (
                    PcodeOpcode::IntEqual,
                    Some(reg(0x202)),
                    vec![tmp(0x308), cst(0)],
                ),
            ])
        }

        /// `call target`
        fn call(&mut self, target: u64) -> &mut Self {
            let ret = self.address + 5;
            self.insn(vec![
                (PcodeOpcode::IntSub, Some(reg(ESP)), vec![reg(ESP), cst(4)]),
                (
                    PcodeOpcode::Store,
                    None,
                    vec![cst(3), reg(ESP), cst(ret as i64)],
                ),
                (PcodeOpcode::Call, None, vec![cst(target as i64)]),
            ])
        }

        /// `ret pop`
        fn ret(&mut self, pop: i64) -> &mut Self {
            let mut ops = vec![
                (PcodeOpcode::Load, Some(reg(EIP)), vec![cst(3), reg(ESP)]),
                (PcodeOpcode::IntAdd, Some(reg(ESP)), vec![reg(ESP), cst(4)]),
            ];
            if pop != 0 {
                ops.push((
                    PcodeOpcode::IntAdd,
                    Some(reg(ESP)),
                    vec![reg(ESP), cst(pop)],
                ));
            }
            ops.push((PcodeOpcode::Return, None, vec![reg(EIP)]));
            self.insn(ops)
        }

        /// `jmp target`
        fn jump_to(&mut self, target: Varnode) -> &mut Self {
            self.insn(vec![(PcodeOpcode::BranchInd, None, vec![target])])
        }

        fn block(&mut self, index: u32, successors: Vec<u32>) -> PcodeBasicBlock {
            let ops = std::mem::take(&mut self.ops);
            PcodeBasicBlock {
                index,
                start_address: ops.first().map_or(self.address, |op| op.address),
                successors,
                ops,
            }
        }

        fn function(&mut self) -> PcodeFunction {
            PcodeFunction {
                blocks: vec![self.block(0, vec![])],
            }
        }
    }

    fn summarize(func: &PcodeFunction) -> NirCalleeStackFrame {
        summarize_callee_stack_frame(func, &namer(), Some(4))
    }

    /// The jumps of `func` to a popped address; x86 pushes the return address
    /// at the entry stack pointer.
    fn popped(func: &PcodeFunction, call_return_delta: Option<i64>) -> Vec<(usize, PoppedJump)> {
        let slot = ReturnAddressSlot { offset: 0, size: 4 };
        popped_jumps(func, &namer(), call_return_delta, slot)
    }

    /// `mov eax, [esp+4]; add eax, [esp+8]; ret`: two parameters, caller
    /// cleans. The `ret` reads the return address at `[esp]`, so the reach is
    /// the return address and two slots.
    #[test]
    fn leaf_reading_two_parameters_reaches_two_slots_and_pops_only_the_return_address() {
        let func = Asm::new()
            .load(reg(EAX), ESP, 4)
            .load(reg(ECX), ESP, 8)
            .ret(0)
            .function();
        let frame = summarize(&func);
        assert_eq!(frame.return_stack_delta, Some(4));
        assert_eq!(frame.incoming_stack_extent, Some(12));
    }

    /// `ret 8` purges the caller's two slots: the stack pointer ends 12
    /// bytes above where the callee found it.
    #[test]
    fn ret_n_adds_its_purge_to_the_return_delta() {
        let func = Asm::new()
            .load(reg(EAX), ESP, 4)
            .load(reg(ECX), ESP, 8)
            .ret(8)
            .function();
        assert_eq!(summarize(&func).return_stack_delta, Some(12));
    }

    /// `push ebp; mov ebp, esp; mov eax, [ebp+8]; pop ebp; ret`: a parameter
    /// read through the frame pointer is the first slot.
    #[test]
    fn frame_pointer_reads_are_placed_from_the_entry_stack_pointer() {
        let func = Asm::new()
            .push(reg(EBP))
            .insn(vec![(PcodeOpcode::Copy, Some(reg(EBP)), vec![reg(ESP)])])
            .load(reg(EAX), EBP, 8)
            .pop(reg(EBP))
            .ret(0)
            .function();
        let frame = summarize(&func);
        assert_eq!(frame.return_stack_delta, Some(4));
        assert_eq!(frame.incoming_stack_extent, Some(8));
    }

    /// Two returns that purge different amounts: no one delta is the
    /// callee's. What it reaches is still proven.
    #[test]
    fn returns_that_disagree_leave_the_delta_unknown() {
        let mut asm = Asm::new();
        asm.load(reg(EAX), ESP, 4).insn(vec![(
            PcodeOpcode::CBranch,
            None,
            vec![
                Varnode {
                    space_id: 1,
                    offset: 0x100c,
                    size: 4,
                    is_constant: false,
                    constant_val: 0,
                },
                reg(0x206),
            ],
        )]);
        let entry = asm.block(0, vec![1, 2]);
        asm.ret(0);
        let plain = asm.block(1, vec![]);
        asm.ret(4);
        let popping = asm.block(2, vec![]);
        let func = PcodeFunction {
            blocks: vec![entry, plain, popping],
        };
        let frame = summarize(&func);
        assert_eq!(frame.return_stack_delta, None);
        assert_eq!(frame.incoming_stack_extent, Some(8));
    }

    /// `lea eax, [esp+4]; push eax; call g; add esp, 4; ret`: the address of
    /// the first parameter is handed to `g`, which may read anything above
    /// it. The reach is unknown; the delta is not affected.
    #[test]
    fn escaped_address_of_the_incoming_area_leaves_the_reach_unknown() {
        let func = Asm::new()
            .lea(reg(EAX), ESP, 4)
            .push(reg(EAX))
            .call(0x2000)
            .adjust_esp(4)
            .ret(0)
            .function();
        let frame = summarize(&func);
        assert_eq!(frame.incoming_stack_extent, None);
        assert_eq!(frame.return_stack_delta, Some(4));
    }

    /// `lea eax, [esp+4]; mov [0x5000], eax; xor eax, eax; ret`: the address
    /// of the first parameter is written to memory anybody may read later, so
    /// the reach is unknown even though no register holds it at the `ret`.
    #[test]
    fn incoming_address_stored_to_memory_leaves_the_reach_unknown() {
        let func = Asm::new()
            .lea(reg(EAX), ESP, 4)
            .insn(vec![(
                PcodeOpcode::Store,
                None,
                vec![cst(3), cst(0x5000), reg(EAX)],
            )])
            .insn(vec![(PcodeOpcode::Copy, Some(reg(EAX)), vec![cst(0)])])
            .ret(0)
            .function();
        let frame = summarize(&func);
        assert_eq!(frame.incoming_stack_extent, None);
        assert_eq!(frame.return_stack_delta, Some(4));
    }

    /// `mov ecx, [esp+4]; mov eax, [esp + ecx*4 + 8]; ret`: an index of
    /// unknown value makes the read's offset unbounded, so the reach is
    /// unknown -- not the 8 bytes the fixed read alone gives.
    #[test]
    fn a_read_at_an_unbounded_stack_offset_leaves_the_reach_unknown() {
        let func = Asm::new()
            .load(reg(ECX), ESP, 4)
            .insn(vec![
                (
                    PcodeOpcode::IntMult,
                    Some(tmp(0x400)),
                    vec![reg(ECX), cst(4)],
                ),
                (
                    PcodeOpcode::IntAdd,
                    Some(tmp(0x404)),
                    vec![reg(ESP), tmp(0x400)],
                ),
                (
                    PcodeOpcode::IntAdd,
                    Some(tmp(0x408)),
                    vec![tmp(0x404), cst(8)],
                ),
                (PcodeOpcode::Load, Some(reg(EAX)), vec![cst(3), tmp(0x408)]),
            ])
            .ret(0)
            .function();
        let frame = summarize(&func);
        assert_eq!(frame.incoming_stack_extent, None);
        assert_eq!(frame.return_stack_delta, Some(4));
    }

    /// `lea ecx, [esp+4]; call g; ret` (`g` a `__fastcall`/`__thiscall`
    /// callee): the address of the first parameter reaches `g` in a register,
    /// with no store anywhere, so the reach is unknown.
    #[test]
    fn incoming_address_handed_over_in_a_register_leaves_the_reach_unknown() {
        let func = Asm::new()
            .lea(reg(ECX), ESP, 4)
            .call(0x2000)
            .insn(vec![(PcodeOpcode::Copy, Some(reg(ECX)), vec![cst(0)])])
            .ret(0)
            .function();
        let frame = summarize(&func);
        assert_eq!(frame.incoming_stack_extent, None);
        assert_eq!(frame.return_stack_delta, Some(4));
    }

    /// `lea edi, [esp+4]` then an instruction that loops over its own ops
    /// (`rep stosd`) advancing `edi`: one pass over the loop is not every
    /// pass, so a stack address it moves has no bounded offset and nothing
    /// is reported.
    #[test]
    fn an_instruction_looping_over_a_stack_address_drops_every_fact() {
        let mut asm = Asm::new();
        asm.lea(reg(EDI), ESP, 4);
        let looped = asm.ops.len() as u32;
        let branch_seq = looped + 2;
        let back = i64::from(looped) - i64::from(branch_seq);
        asm.insn(vec![
            (PcodeOpcode::IntAdd, Some(reg(EDI)), vec![reg(EDI), cst(4)]),
            (PcodeOpcode::IntSub, Some(reg(ECX)), vec![reg(ECX), cst(1)]),
            (
                PcodeOpcode::CBranch,
                None,
                vec![Varnode::constant(back, 4), reg(ECX)],
            ),
        ])
        .insn(vec![(PcodeOpcode::Copy, Some(reg(EDI)), vec![cst(0)])])
        .ret(0);
        assert_eq!(summarize(&asm.function()), NirCalleeStackFrame::default());
    }

    /// Control for the escape: the address of a local handed to `g` is not
    /// the caller's stack.
    #[test]
    fn a_local_address_handed_to_a_call_keeps_the_reach() {
        let func = Asm::new()
            .adjust_esp(-0x10)
            .lea(reg(EAX), ESP, 4)
            .push(reg(EAX))
            .call(0x2000)
            .adjust_esp(0x14)
            .load(reg(EAX), ESP, 4)
            .ret(0)
            .function();
        let frame = summarize(&func);
        assert_eq!(frame.incoming_stack_extent, Some(8));
        assert_eq!(frame.return_stack_delta, Some(4));
    }

    /// `sub esp, 8; call g; add esp, 8; ret` where the cspec does not say
    /// what a call pops (`extrapop="unknown"`): past the call the stack
    /// pointer has no offset, so neither does the `ret`.
    #[test]
    fn an_inner_call_of_unknown_pop_leaves_both_facts_unknown() {
        let func = Asm::new()
            .adjust_esp(-8)
            .call(0x2000)
            .adjust_esp(8)
            .ret(0)
            .function();
        assert_eq!(
            summarize_callee_stack_frame(&func, &namer(), None),
            NirCalleeStackFrame::default()
        );
        assert_eq!(summarize(&func).return_stack_delta, Some(4));
    }

    /// `push ecx; ret`, the shape `__SEH_epilog4` ends in: the return address
    /// is not read from the entry stack pointer, so the walk's offsets are not
    /// the machine's (an inner call moved the stack by more than its
    /// prototype says) and nothing it computed is a fact.
    #[test]
    fn a_return_address_read_off_the_entry_stack_pointer_drops_every_fact() {
        let func = Asm::new()
            .load(reg(EAX), ESP, 4)
            .push(reg(ECX))
            .ret(0)
            .function();
        assert_eq!(summarize(&func), NirCalleeStackFrame::default());
    }

    /// `mov eax, [esp+4]; jmp other`: the tail callee gets this body's stack
    /// and returns to its caller itself.
    #[test]
    fn a_tail_jump_out_of_the_body_drops_every_fact() {
        let func = Asm::new()
            .load(reg(EAX), ESP, 4)
            .insn(vec![(
                PcodeOpcode::Branch,
                None,
                vec![Varnode {
                    space_id: 1,
                    offset: 0x9000,
                    size: 4,
                    is_constant: false,
                    constant_val: 0,
                }],
            )])
            .function();
        assert_eq!(summarize(&func), NirCalleeStackFrame::default());
    }

    /// `push ebp; mov ebp, esp; and esp, -16; sub esp, 0x10; mov eax,
    /// [ebp+8]; mov [esp], eax; leave; ret`: the realigned stack pointer has a
    /// range, not an offset, and the frame pointer keeps both the parameter
    /// read and the epilogue exact.
    #[test]
    fn realigned_stack_keeps_both_facts_through_the_frame_pointer() {
        let func = Asm::new()
            .push(reg(EBP))
            .insn(vec![(PcodeOpcode::Copy, Some(reg(EBP)), vec![reg(ESP)])])
            .insn(vec![(
                PcodeOpcode::IntAnd,
                Some(reg(ESP)),
                vec![reg(ESP), cst(-16)],
            )])
            .adjust_esp(-0x10)
            .load(reg(EAX), EBP, 8)
            .insn(vec![(
                PcodeOpcode::Store,
                None,
                vec![cst(3), reg(ESP), reg(EAX)],
            )])
            .insn(vec![(PcodeOpcode::Copy, Some(reg(ESP)), vec![reg(EBP)])])
            .pop(reg(EBP))
            .ret(0)
            .function();
        let frame = summarize(&func);
        assert_eq!(frame.return_stack_delta, Some(4));
        assert_eq!(frame.incoming_stack_extent, Some(8));
    }

    /// GCC's realigning `main` saves its entry pointer on its own frame
    /// (`lea ecx, [esp+4]; and esp, -16; ...; push ecx; ...; mov ecx,
    /// [ebp-4]; lea esp, [ecx-4]; ret`). Memory is not tracked, so the reload
    /// is a pointer of unknown origin: storing a stack address at or above
    /// the entry counts as handing it out, and the restored stack pointer has
    /// no offset. Both facts are dropped rather than guessed.
    #[test]
    fn an_entry_pointer_saved_to_memory_and_reloaded_drops_both_facts() {
        let func = Asm::new()
            .lea(reg(ECX), ESP, 4)
            .insn(vec![(
                PcodeOpcode::IntAnd,
                Some(reg(ESP)),
                vec![reg(ESP), cst(-16)],
            )])
            .load(reg(EAX), ECX, -4)
            .push(reg(EAX))
            .push(reg(EBP))
            .insn(vec![(PcodeOpcode::Copy, Some(reg(EBP)), vec![reg(ESP)])])
            .push(reg(ECX))
            .load(reg(EAX), ECX, 4)
            .load(reg(ECX), EBP, -4)
            .pop(reg(EBP))
            .lea(reg(ESP), ECX, -4)
            .ret(0)
            .function();
        assert_eq!(summarize(&func), NirCalleeStackFrame::default());
    }

    /// `pop ecx; mov edi, ecx; add esp, 8; jmp edi`: the callee drops its
    /// arguments and goes back to its caller. Both registers hold the address.
    #[test]
    fn a_jump_to_the_popped_return_address_is_a_return() {
        let func = Asm::new()
            .pop(reg(ECX))
            .insn(vec![(PcodeOpcode::Copy, Some(reg(EDI)), vec![reg(ECX)])])
            // The displacement of `add esp, 8` as a zero-extended byte.
            .insn(vec![
                (
                    PcodeOpcode::IntZExt,
                    Some(tmp(0x400)),
                    vec![Varnode::constant(8, 1)],
                ),
                (
                    PcodeOpcode::IntAdd,
                    Some(reg(ESP)),
                    vec![reg(ESP), tmp(0x400)],
                ),
            ])
            .jump_to(reg(EDI))
            .function();
        assert_eq!(
            popped(&func, Some(4)),
            vec![(
                0,
                PoppedJump::ReturnAddress {
                    held_in: vec![reg(ECX), reg(EDI)]
                }
            )]
        );
    }

    /// `mov ecx, [esp+4]; jmp ecx` calls through an argument, and
    /// `push edi; pop ecx; jmp ecx` through a value the function pushed.
    #[test]
    fn a_jump_to_an_argument_or_a_pushed_value_is_not_a_return() {
        let argument = Asm::new()
            .load(reg(ECX), ESP, 4)
            .jump_to(reg(ECX))
            .function();
        assert_eq!(popped(&argument, Some(4)), vec![]);
        let after_a_call = Asm::new()
            .call(0x2000)
            .load(reg(ECX), ESP, 4)
            .jump_to(reg(ECX))
            .function();
        assert_eq!(popped(&after_a_call, Some(4)), vec![]);
        let pushed = Asm::new()
            .push(reg(EDI))
            .pop(reg(ECX))
            .jump_to(reg(ECX))
            .function();
        assert_eq!(popped(&pushed, Some(4)), vec![]);
    }

    /// `mov [esp], eax; pop ecx; jmp ecx`: the slot no longer holds what the
    /// caller pushed.
    #[test]
    fn a_popped_slot_the_function_wrote_is_unknown() {
        let func = Asm::new()
            .insn(vec![(
                PcodeOpcode::Store,
                None,
                vec![cst(3), reg(ESP), reg(EAX)],
            )])
            .pop(reg(ECX))
            .jump_to(reg(ECX))
            .function();
        assert_eq!(popped(&func, Some(4)), vec![(0, PoppedJump::Unknown)]);
    }

    /// `call f; pop ecx; jmp ecx`: the return address where the prototype says
    /// what a call leaves of the stack, unknown where it does not.
    #[test]
    fn a_pop_after_a_call_depends_on_what_the_call_leaves() {
        let func = Asm::new()
            .call(0x2000)
            .pop(reg(ECX))
            .jump_to(reg(ECX))
            .function();
        assert_eq!(
            popped(&func, Some(4)),
            vec![(
                0,
                PoppedJump::ReturnAddress {
                    held_in: vec![reg(ECX)]
                }
            )]
        );
        assert_eq!(popped(&func, None), vec![(0, PoppedJump::Unknown)]);
    }
}
