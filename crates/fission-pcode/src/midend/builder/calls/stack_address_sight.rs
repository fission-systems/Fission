//! Which addresses into its caller's stack an x86-32 call can be handed.
//!
//! `x86_32_argument_slot_stores` walks back from a call over an earlier call
//! when the earlier callee's own body proves what it does through its stack
//! pointer: what it pops and how far above its entry it reaches. A callee can
//! also write its caller's stack through a pointer the caller hands it. A C++
//! argument passed by value and built in place is the usual shape: `mov
//! [esp+4], 1; mov ecx, esp; call ctor; call f`. `ctor` rewrites the slot
//! through `ecx`, and the `1` stored before it is not what `f` reads. This
//! pass finds, for every call, the lowest stack address its callee can be
//! handed, so that the walk stops where such an address reaches the slots it
//! reads.
//!
//! It is a forward dataflow over the function. A value is not a stack
//! address, or a stack address at or above a known offset from the stack
//! pointer at a reference point, or a stack address with no known place.
//! The reference point is the block entry, moved past every point where the
//! stack pointer loses its known offset: a call whose callee's purge is not
//! proven, or a write to the stack pointer that is not a constant
//! adjustment.
//!
//! A callee is taken to see:
//! - every register but the stack pointer. A preserved register can carry an
//!   argument too: MSVC's custom conventions under `/GL` and Watcom's pass
//!   arguments in `esi`, `edi` and `ebx`. The frame pointer counts as well:
//!   it names the top of the frame, above every slot a call reads, so it
//!   stops nothing.
//! - every stack address stored to memory on a path to the call: its stack
//!   arguments, and whatever it can load.
//!
//! What a call leaves in the registers it clobbers may be any address at or
//! above the lowest one it was handed, and the callee may have stored that
//! address too. A value loaded from memory may be any stack address stored
//! before the load.
//!
//! A stack address from before the reference point moved is *stale*: it
//! cannot reach the slots the walk reads. The walk never crosses such a
//! point, so every slot it reads was written after it. Live memory a stale
//! address points at (a local) lies above the stack pointer at that point,
//! and the slots below it are written later. Otherwise the address points at
//! memory that was dead by then: a popped argument, or a callee's frame.

use super::*;
use fission_pcode_ir::block_cfg;
use std::collections::{BTreeMap, VecDeque};

/// A value as this pass sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StackRef {
    /// Not an address into this function's stack.
    NotStack,
    /// A stack address from before the reference point moved.
    Stale,
    /// Exactly the stack pointer at the reference point plus this offset.
    At(i64),
    /// A stack address at or above the stack pointer at the reference point
    /// plus this offset.
    Above(i64),
    /// A stack address at no place this pass can bound.
    Unplaced,
}

impl StackRef {
    fn is_stack(self) -> bool {
        self != Self::NotStack
    }

    fn lowest(self) -> Option<i64> {
        match self {
            Self::At(offset) | Self::Above(offset) => Some(offset),
            _ => None,
        }
    }

    fn join(self, other: Self) -> Self {
        if self == other {
            return self;
        }
        match (self, other) {
            (Self::NotStack, value) | (value, Self::NotStack) => value,
            (Self::Stale, value) | (value, Self::Stale) => value,
            (Self::Unplaced, _) | (_, Self::Unplaced) => Self::Unplaced,
            (a, b) => match (a.lowest(), b.lowest()) {
                (Some(a), Some(b)) => Self::Above(a.min(b)),
                _ => Self::Unplaced,
            },
        }
    }

    fn shift(self, delta: i64) -> Self {
        match self {
            Self::At(offset) => offset.checked_add(delta).map_or(Self::Unplaced, Self::At),
            Self::Above(lo) => lo.checked_add(delta).map_or(Self::Unplaced, Self::Above),
            other => other,
        }
    }

    /// Any address a callee can derive from this one: an object starts at
    /// the address it is handed and extends up.
    fn derived(self) -> Self {
        match self {
            Self::At(offset) => Self::Above(offset),
            other => other,
        }
    }

    fn stale(self) -> Self {
        match self {
            Self::At(_) | Self::Above(_) => Self::Stale,
            other => other,
        }
    }
}

/// What the callee of one call can be handed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CallSight {
    /// The stack pointer at the call op (the callee's entry stack pointer),
    /// as an offset from the reference point.
    stack_pointer: i64,
    /// The lowest stack address the callee can be handed.
    handed: StackRef,
}

impl CallSight {
    /// Whether the callee can be handed an address below `area`, where the
    /// callee's entry stack pointer is `entry_depth` and both are bytes
    /// above the stack pointer of the call whose arguments are read.
    fn may_reach_below(self, entry_depth: i64, area: i64) -> bool {
        match self.handed {
            StackRef::NotStack | StackRef::Stale => false,
            StackRef::Unplaced => true,
            StackRef::At(lowest) | StackRef::Above(lowest) => lowest
                .checked_sub(self.stack_pointer)
                .and_then(|above_entry| above_entry.checked_add(entry_depth))
                .is_none_or(|address| address < area),
        }
    }
}

/// Every call's sight, by `(block index, op index)`; `None` when the
/// dataflow did not converge.
pub(crate) type CallSights = Option<HashMap<(usize, usize), CallSight>>;

/// Values at one program point. A storage not listed is not a stack address.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SightEnv {
    /// Registers and temporaries by `(space, offset)`: `(size, value)`.
    vals: BTreeMap<(u64, u64), (u32, StackRef)>,
    /// Every stack address stored to memory on a path to here.
    stored: StackRef,
}

impl SightEnv {
    fn entry() -> Self {
        Self {
            vals: BTreeMap::new(),
            stored: StackRef::NotStack,
        }
    }

    fn overlapping(&self, vn: &Varnode) -> impl Iterator<Item = (&(u64, u64), &(u32, StackRef))> {
        let start = vn.offset;
        let end = vn.offset.saturating_add(u64::from(vn.size.max(1)));
        self.vals
            .range((vn.space_id, 0)..=(vn.space_id, u64::MAX))
            .filter(move |((_, offset), (size, _))| {
                *offset < end && start < offset.saturating_add(u64::from((*size).max(1)))
            })
    }

    fn read(&self, vn: &Varnode) -> StackRef {
        if vn.is_constant {
            return StackRef::NotStack;
        }
        if let Some(&(size, value)) = self.vals.get(&(vn.space_id, vn.offset))
            && size == vn.size
        {
            return value;
        }
        // Part of a tracked value, or a wider read over one: no place.
        if self.overlapping(vn).any(|(_, (_, value))| value.is_stack()) {
            StackRef::Unplaced
        } else {
            StackRef::NotStack
        }
    }

    fn write(&mut self, vn: &Varnode, value: StackRef) {
        if vn.is_constant {
            return;
        }
        let start = vn.offset;
        let end = vn.offset.saturating_add(u64::from(vn.size.max(1)));
        let overlapped: Vec<(u64, u64)> = self.overlapping(vn).map(|(key, _)| *key).collect();
        let mut value = value;
        for key in overlapped {
            let Some((size, old)) = self.vals.remove(&key) else {
                continue;
            };
            let covered = start <= key.1 && key.1.saturating_add(u64::from(size.max(1))) <= end;
            // A stack address partly overwritten: its other bytes are still
            // read as part of it.
            if old.is_stack() && !covered {
                value = value.join(StackRef::Unplaced);
            }
        }
        if value.is_stack() {
            self.vals.insert((vn.space_id, vn.offset), (vn.size, value));
        }
    }

    /// The stack pointer lost its known offset: every stack address so far
    /// is stale.
    fn restart_reference(&mut self) {
        for (_, value) in self.vals.values_mut() {
            *value = value.stale();
        }
        self.stored = self.stored.stale();
    }

    /// Join `other` into `self`; with `widen`, a stack value still changing
    /// gives up its place. Returns whether `self` changed.
    fn join_from(&mut self, other: &Self, widen: bool) -> bool {
        let before = self.clone();
        let keys: Vec<(u64, u64)> = self.vals.keys().chain(other.vals.keys()).copied().collect();
        for key in keys {
            let mine = self.vals.get(&key).copied();
            let theirs = other.vals.get(&key).copied();
            let joined = match (mine, theirs) {
                (Some((size, a)), Some((other_size, b))) if size == other_size => (size, a.join(b)),
                (Some((size, a)), Some((_, b))) => (
                    size,
                    if a.is_stack() || b.is_stack() {
                        StackRef::Unplaced
                    } else {
                        StackRef::NotStack
                    },
                ),
                (Some(entry), None) | (None, Some(entry)) => entry,
                (None, None) => continue,
            };
            let joined = match mine {
                Some((_, old)) if widen && old != joined.1 && joined.1.is_stack() => {
                    (joined.0, StackRef::Unplaced)
                }
                _ => joined,
            };
            self.vals.insert(key, joined);
        }
        let stored = self.stored.join(other.stored);
        self.stored = if widen && stored != self.stored && stored.is_stack() {
            StackRef::Unplaced
        } else {
            stored
        };
        *self != before
    }
}

fn sign_extended(vn: &Varnode) -> Option<i64> {
    if !vn.is_constant {
        return None;
    }
    let bits = u32::from(vn.size).saturating_mul(8);
    let raw = vn.constant_val;
    Some(if (1..64).contains(&bits) {
        let shift = 64 - bits;
        (raw << shift) >> shift
    } else {
        raw
    })
}

impl PreviewBuilder<'_> {
    /// What the callee of each call in the function can be handed, computed
    /// once per function.
    pub(super) fn x86_32_call_sights(&self) -> std::rc::Rc<CallSights> {
        self.x86_32_call_sights_cache
            .get_or_init(|| std::rc::Rc::new(self.compute_x86_32_call_sights()))
            .clone()
    }

    /// Whether the callee of the call at `call_idx` may be handed a stack
    /// address below `area`, both measured as in
    /// [`CallSight::may_reach_below`]. Unknown counts as yes.
    pub(super) fn x86_32_call_may_be_handed_slots(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        entry_depth: i64,
        area: i64,
    ) -> bool {
        let sights = self.x86_32_call_sights();
        let Some(sights) = sights.as_ref() else {
            return true;
        };
        sights
            .get(&(block.index as usize, call_idx))
            .is_none_or(|sight| sight.may_reach_below(entry_depth, area))
    }

    /// [`Self::x86_32_call_may_be_handed_slots`] where the call's sight is
    /// known, and `false` where it is not: unknown counts as no.
    pub(super) fn x86_32_call_seen_handed_slots(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        call_idx: usize,
        entry_depth: i64,
        area: i64,
    ) -> bool {
        let sights = self.x86_32_call_sights();
        let Some(sights) = sights.as_ref() else {
            return false;
        };
        sights
            .get(&(block.index as usize, call_idx))
            .is_some_and(|sight| sight.may_reach_below(entry_depth, area))
    }

    fn compute_x86_32_call_sights(&self) -> CallSights {
        const MAX_VISITS_PER_BLOCK: usize = 32;
        const WIDEN_AFTER_VISITS: usize = 4;

        let blocks = &self.pcode.blocks;
        if blocks.is_empty() {
            return Some(HashMap::default());
        }
        let ptr_size = self.options.pointer_size;
        // The full-width registers this function names, and its stack
        // pointer.
        let mut registers: Vec<Varnode> = Vec::new();
        let mut esp = None;
        for op in blocks.iter().flat_map(|block| &block.ops) {
            for vn in op.inputs.iter().chain(op.output.iter()) {
                if !is_register_varnode(vn) || vn.size != ptr_size {
                    continue;
                }
                if self.is_x86_32_esp(vn) {
                    esp.get_or_insert_with(|| vn.clone());
                } else if !registers.contains(vn) {
                    registers.push(vn.clone());
                }
            }
        }
        // No op names the stack pointer: no call moves it or is handed it.
        let Some(esp) = esp else {
            return Some(HashMap::default());
        };
        registers.sort_by_key(|vn| (vn.space_id, vn.offset));

        let mut in_envs: Vec<Option<SightEnv>> = vec![None; blocks.len()];
        let mut entry = SightEnv::entry();
        entry.write(&esp, StackRef::At(0));
        in_envs[0] = Some(entry);
        let mut visits = vec![0_usize; blocks.len()];
        let mut queued = vec![false; blocks.len()];
        let mut queue = VecDeque::from([0_usize]);
        queued[0] = true;
        let pass = SightPass {
            builder: self,
            esp: &esp,
            registers: &registers,
        };
        while let Some(block_idx) = queue.pop_front() {
            queued[block_idx] = false;
            visits[block_idx] += 1;
            if visits[block_idx] > MAX_VISITS_PER_BLOCK {
                return None;
            }
            let mut env = in_envs[block_idx].clone().unwrap_or_else(SightEnv::entry);
            pass.step_block(&blocks[block_idx], &mut env, None);
            let out = pass.for_successor(&env);
            for &succ in self
                .heritage_successors
                .get(block_idx)
                .into_iter()
                .flatten()
            {
                let Some(slot) = in_envs.get_mut(succ) else {
                    continue;
                };
                let changed = match slot.as_mut() {
                    Some(existing) => existing.join_from(&out, visits[succ] >= WIDEN_AFTER_VISITS),
                    None => {
                        *slot = Some(out.clone());
                        true
                    }
                };
                if changed && !queued[succ] {
                    queued[succ] = true;
                    queue.push_back(succ);
                }
            }
        }
        let mut sights = HashMap::default();
        for (block_idx, block) in blocks.iter().enumerate() {
            // A block no path reaches records no sight: its calls are never
            // crossed.
            let Some(env) = in_envs[block_idx].as_ref() else {
                continue;
            };
            let mut env = env.clone();
            pass.step_block(block, &mut env, Some(&mut sights));
        }
        Some(sights)
    }
}

struct SightPass<'a, 'b> {
    builder: &'a PreviewBuilder<'b>,
    esp: &'a Varnode,
    registers: &'a [Varnode],
}

impl SightPass<'_, '_> {
    /// The state a successor starts from: registers only, measured from the
    /// stack pointer at this block's exit.
    fn for_successor(&self, env: &SightEnv) -> SightEnv {
        let mut env = env.clone();
        let exit = self.stack_pointer(&mut env);
        let rebase = |value: StackRef| value.shift(-exit);
        let mut out = SightEnv::entry();
        for (key, (size, value)) in &env.vals {
            if fission_pcode_ir::space::is_register_space_id(key.0) {
                out.vals.insert(*key, (*size, rebase(*value)));
            }
        }
        out.stored = rebase(env.stored);
        out
    }

    /// The stack pointer's offset from the reference point. One with no
    /// place (a narrower write to it) moves the reference point.
    fn stack_pointer(&self, env: &mut SightEnv) -> i64 {
        match env.read(self.esp) {
            StackRef::At(offset) => offset,
            _ => {
                self.set_stack_pointer(env, StackRef::Unplaced);
                0
            }
        }
    }

    fn set_stack_pointer(&self, env: &mut SightEnv, value: StackRef) {
        match value {
            StackRef::At(_) => env.write(self.esp, value),
            _ => {
                env.restart_reference();
                env.write(self.esp, StackRef::At(0));
            }
        }
    }

    fn step_block(
        &self,
        block: &crate::pcode::PcodeBasicBlock,
        env: &mut SightEnv,
        mut sights: Option<&mut HashMap<(usize, usize), CallSight>>,
    ) {
        // Ops after an instruction-local forward branch may be skipped.
        let mut conditional_address = None;
        for (op_idx, op) in block.ops.iter().enumerate() {
            if conditional_address.is_some_and(|address| address != op.address) {
                conditional_address = None;
            }
            let sight = self.step_op(op, env, conditional_address.is_some());
            if let (Some(sight), Some(sights)) = (sight, sights.as_deref_mut()) {
                sights.insert((block.index as usize, op_idx), sight);
            }
            if matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch)
                && let Some(target) = op.inputs.first()
            {
                if let Some(start) =
                    block_cfg::same_block_backward_branch_target_op_idx(block, op_idx, op, target)
                {
                    // An instruction that loops internally: one pass over its
                    // ops is not every pass, so what it writes has no place.
                    for looped in &block.ops[start..=op_idx] {
                        let Some(output) = looped.output.as_ref() else {
                            continue;
                        };
                        if self.builder.is_x86_32_esp(output) {
                            self.set_stack_pointer(env, StackRef::Unplaced);
                        } else if env.read(output).is_stack() {
                            env.write(output, StackRef::Unplaced);
                        }
                    }
                } else if block_cfg::is_instruction_local_forward_branch(block, op_idx, op) {
                    conditional_address = Some(op.address);
                }
            }
        }
    }

    fn step_op(&self, op: &PcodeOp, env: &mut SightEnv, conditional: bool) -> Option<CallSight> {
        match op.opcode {
            PcodeOpcode::Store => {
                let value = op
                    .inputs
                    .get(2)
                    .map_or(StackRef::NotStack, |vn| env.read(vn));
                env.stored = env.stored.join(value);
                return None;
            }
            PcodeOpcode::Call | PcodeOpcode::CallInd => return Some(self.step_call(op, env)),
            PcodeOpcode::CallOther => {
                for value in &op.inputs {
                    env.stored = env.stored.join(env.read(value).derived());
                }
            }
            _ if op.opcode.is_control_flow() => return None,
            _ => {}
        }
        let output = op.output.as_ref()?;
        let input = |index: usize| {
            op.inputs
                .get(index)
                .map_or(StackRef::NotStack, |vn| env.read(vn))
        };
        let constant = |index: usize| op.inputs.get(index).and_then(sign_extended);
        let any_stack = || {
            op.inputs
                .iter()
                .any(|vn| !vn.is_constant && env.read(vn).is_stack())
        };
        let value = match op.opcode {
            PcodeOpcode::Copy => input(0),
            PcodeOpcode::IntAdd | PcodeOpcode::PtrAdd => match (constant(0), constant(1)) {
                (_, Some(delta)) if input(0).is_stack() => input(0).shift(delta),
                (Some(delta), _) if input(1).is_stack() => input(1).shift(delta),
                _ if any_stack() => StackRef::Unplaced,
                _ => StackRef::NotStack,
            },
            PcodeOpcode::IntSub => match constant(1).and_then(i64::checked_neg) {
                Some(delta) if input(0).is_stack() => input(0).shift(delta),
                _ if any_stack() => StackRef::Unplaced,
                _ => StackRef::NotStack,
            },
            // A loaded value is whatever was stored.
            PcodeOpcode::Load => env.stored.derived(),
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
            | PcodeOpcode::FloatNan => StackRef::NotStack,
            _ if any_stack() => StackRef::Unplaced,
            _ => StackRef::NotStack,
        };
        let value = if conditional {
            env.read(output).join(value)
        } else {
            value
        };
        if self.builder.is_x86_32_esp(output) {
            self.set_stack_pointer(env, value);
        } else {
            env.write(output, value);
        }
        None
    }

    fn step_call(&self, op: &PcodeOp, env: &mut SightEnv) -> CallSight {
        let stack_pointer = self.stack_pointer(env);
        let handed = self
            .registers
            .iter()
            .fold(env.stored, |seen, vn| seen.join(env.read(vn)));
        let left = handed.derived();
        for vn in self.registers {
            if self.builder.call_clobbers_register_varnode(vn, op) {
                env.write(vn, left);
            }
        }
        env.stored = env.stored.join(left);
        // The callee's own body where analyzed, else the cspec's default
        // prototype. Unlike the coordinate walk, which reads a default pop
        // only where the caller's code agrees with it, this pass places the
        // stack pointer by the default as it always has.
        let purge = match super::callee_stack_frame_of_call(self.builder.type_context, op) {
            Some(frame) => frame.return_stack_delta,
            None => self.builder.options.cspec_extrapop,
        };
        match purge {
            Some(delta) => self.set_stack_pointer(env, StackRef::At(stack_pointer).shift(delta)),
            None => self.set_stack_pointer(env, StackRef::Unplaced),
        }
        CallSight {
            stack_pointer,
            handed,
        }
    }
}
