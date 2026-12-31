//! The emulator's execution engine: a p-code interpreter over translation
//! blocks.
//!
//! A block is decoded and lifted once, flattened into a [`PreparedBlock`]
//! (relative branches resolved, instruction starts and fall-throughs indexed,
//! ops whose value is never read marked), cached in
//! [`crate::block_cache::BlockCache`], and from then on only interpreted.
//! [`crate::pcode::eval::Evaluator`] supplies the semantics of every opcode.
//!
//! There used to be a Cranelift JIT beside this, and this module was its
//! fallback. Keeping two engines in taint and symbolic-shadow parity kept
//! producing bugs, and with the block cache the interpreter was within
//! 1.08x of the JIT's CPU over the verify gate, so the JIT was removed
//! (`docs/validation/2026-12-02-emulator-jit-vs-interpreter.md`). This is the
//! reference: its semantics are pinned by golden tests and by the
//! interpreter-vs-host-CPU differential in `tests/native_differential`.
//!
//! The relative-branch remap ([`crate::block::remap_relative_branches`]) is
//! not an optimisation: a `goto <label>` inside one instruction's semantics is
//! a *signed* op distance, so reading it as an unsigned index would send a
//! backward branch off the end.

use crate::arch::TruncOverflow;
use crate::float_ops::float_trunc_unsigned;
use crate::fp_environment::{FpEnvironment, FpRegisters, X87Integral};
use anyhow::{Result, bail};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};

use crate::block::{GuestInsn, remap_relative_branches};
use crate::core::{Emulator, GuestTrap};
use crate::pcode::eval::{CpoolContext, Evaluator, StepResult};
use crate::softfloat::Format;

/// The RISC-V spec's user operation for a truncation toward an unsigned integer.
const FLOAT_TO_UNSIGNED: &str = "float_to_unsigned";
/// What an m68k divide leaves in its destination: the old value on overflow.
const DIVISION_RESULT: &str = "division_result";

/// How a block stopped.
pub enum InterpExit {
    /// Control left the block for this address.
    Branch(u64),
    /// The block ran off its end.
    FallThrough(u64),
    /// Stopped just before a `CALL` op at a deferred prefix call site.
    PrefixCall(u64),
    /// The guest asked to stop (`exit` HLE, halt).
    Halt,
}

/// The FCW-controlled domain of an x87 arithmetic op or narrowing store.
/// Extended-width arithmetic and narrowing conversions belong to x87,
/// independently of the SSE MXCSR control/status register.
fn x87_arithmetic_domain(op: &PcodeOp) -> Option<FpRegisters> {
    let out = op.output.as_ref()?;
    match (op.opcode, op.inputs.as_slice()) {
        (PcodeOpcode::FloatFloat2Float, [a]) if matches!(out.size, 4 | 8) && a.size == 10 => {
            Some(FpRegisters::X87Store)
        }
        (
            PcodeOpcode::FloatAdd
            | PcodeOpcode::FloatSub
            | PcodeOpcode::FloatMult
            | PcodeOpcode::FloatDiv,
            [a, b],
        ) if out.size == 10 && a.size == 10 && b.size == 10 => Some(FpRegisters::X87Arithmetic),
        (PcodeOpcode::FloatSqrt, [a]) if out.size == 10 && a.size == 10 => {
            Some(FpRegisters::X87Arithmetic)
        }
        _ => None,
    }
}

/// The width FIST(P) stores: that of the `trunc` of the rounded value later
/// in the same instruction.
fn x87_stored_width(rounded: &Varnode, rest: &[PcodeOp]) -> Option<u32> {
    let whole = |v: &Varnode| (v.space_id, v.offset, v.size);
    rest.iter()
        .find(|next| {
            next.opcode == PcodeOpcode::FloatTrunc
                && next
                    .inputs
                    .first()
                    .is_some_and(|input| whole(input) == whole(rounded))
        })?
        .output
        .as_ref()
        .map(|stored| stored.size)
}

/// A translation block flattened for the interpreter: built once when the
/// block is decoded and reused every time it runs.
pub struct PreparedBlock {
    pub insns: Vec<GuestInsn>,
    entry_pc: u64,
    fallthrough: u64,
    flat: Vec<PcodeOp>,
    /// Op index → the guest PCs of every instruction starting there.
    ///
    /// A list per index, not one PC: an instruction can lift to no p-code
    /// (x86 `nop dword ptr [rax]`), and then it shares its start index with
    /// the next one. Taking just the first, or just the last, loses a real
    /// instruction from the count and from anything watching.
    starts_at: Vec<Vec<(u64, u32)>>,
    instruction_fallthroughs: crate::block_cache::PcHashMap<u64, u64>,
    /// The registers each instruction that can fault writes, by its PC.
    checkpoints: crate::block_cache::PcHashMap<u64, Vec<(u64, u32)>>,
    /// Ops whose result is overwritten before anything can read it
    /// ([`dead_value_ops`]); skipped, not removed, so branch indices hold.
    dead: Vec<bool>,
    /// Per op of `flat`, what the run loop would otherwise work out again
    /// every time the op runs.
    facts: Vec<OpFacts>,
    /// Per op, its compact form when it has one (see [`CompactOp`]).
    compact: Vec<Option<CompactOp>>,
    /// The compact ops again, as runs of pre-resolved closures (see
    /// [`Threaded`]).
    threaded: Threaded,
    /// One instruction whose only op is an unconditional branch to itself:
    /// x86 `hlt` (which SLEIGH lifts as `goto inst_start`) or `jmp .`. It
    /// changes nothing but the instruction count, so only a budget or an
    /// outside event ends it. See `Emulator::skip_self_loop`.
    pub(crate) self_loop: bool,
    /// Flowing SLEIGH context after each instruction, parallel to `insns`.
    /// Empty for blocks built directly by tests or public helpers that do not
    /// come from the emulator's decoder.
    flowing_after: Vec<Option<fission_sleigh::runtime::PackedContextOverride>>,
    /// Effective decode context at `entry_pc` when this block was decoded.
    entry_context: Option<fission_sleigh::runtime::PackedContextOverride>,
}

/// Where a compact op's operand lives, resolved when the block is cached.
#[derive(Clone, Copy, Debug)]
enum Slot {
    /// A constant, already cut to its size.
    Const(u64),
    /// Bytes of the host register file.
    Reg(u32),
    /// Bytes of the unique-space table.
    Uniq(u32),
}

/// An integer, boolean or copy op whose operands are all constants,
/// registers or temporaries of at most eight bytes.
///
/// Run without the evaluator: the operands are read straight from the
/// register file and the temporaries' table, and the value comes from
/// [`crate::pcode::eval::int_value_op`], the same definition the evaluator
/// uses. Only while nothing shadows those spaces (no taint, no symbolic
/// values), since this path neither reads nor clears a shadow.
#[derive(Clone, Copy, Debug)]
struct CompactOp {
    opcode: PcodeOpcode,
    out: Slot,
    out_size: u8,
    a: Slot,
    a_size: u8,
    b: Slot,
    b_size: u8,
}

impl CompactOp {
    fn of(op: &PcodeOp, register: u64, unique: u64) -> Option<Self> {
        use crate::pcode::eval::is_int_value_op;
        use crate::pcode::state::{HOST_REG_FILE_SIZE, UNIQUE_FILE_LIMIT};
        let copy = matches!(op.opcode, PcodeOpcode::Copy | PcodeOpcode::Cast);
        if !(copy || is_int_value_op(op.opcode)) {
            return None;
        }
        let slot = |vn: &Varnode| -> Option<(Slot, u8)> {
            if vn.size == 0 || vn.size > 8 {
                return None;
            }
            let end = vn.offset.checked_add(u64::from(vn.size))?;
            if vn.is_constant {
                let raw = vn.constant_val as u64;
                let value = if vn.size >= 8 {
                    raw
                } else {
                    raw & ((1u64 << (vn.size * 8)) - 1)
                };
                Some((Slot::Const(value), vn.size as u8))
            } else if vn.space_id == register && end <= HOST_REG_FILE_SIZE as u64 {
                Some((Slot::Reg(vn.offset as u32), vn.size as u8))
            } else if vn.space_id == unique && end <= UNIQUE_FILE_LIMIT {
                Some((Slot::Uniq(vn.offset as u32), vn.size as u8))
            } else {
                None
            }
        };
        let out = op.output.as_ref()?;
        let (out, out_size) = slot(out)?;
        if matches!(out, Slot::Const(_)) {
            return None;
        }
        let (a, a_size) = slot(op.inputs.first()?)?;
        let (b, b_size) = match op.inputs.len() {
            1 => (Slot::Const(0), 0),
            2 if !copy => slot(&op.inputs[1])?,
            _ => return None,
        };
        Some(Self {
            opcode: op.opcode,
            out,
            out_size,
            a,
            a_size,
            b,
            b_size,
        })
    }
}

impl crate::pcode::state::MachineState {
    #[inline(always)]
    fn compact_load(&self, slot: Slot, size: u8) -> u64 {
        let be = self.spaces_layout.big_endian;
        match slot {
            Slot::Const(value) => value,
            Slot::Reg(off) => {
                let slice = &self.host_reg_file[off as usize..off as usize + usize::from(size)];
                crate::pcode::state::decode_u64(slice, be)
            }
            Slot::Uniq(off) => self
                .unique_file
                .load_endian(u64::from(off), usize::from(size), be),
        }
    }

    #[inline(always)]
    fn compact_store(&mut self, slot: Slot, size: u8, value: u64) {
        let be = self.spaces_layout.big_endian;
        match slot {
            Slot::Reg(off) => {
                let slice = &mut self.host_reg_file[off as usize..off as usize + usize::from(size)];
                if be {
                    crate::pcode::state::be_store(slice, value);
                } else {
                    crate::pcode::state::le_store(slice, value);
                }
            }
            Slot::Uniq(off) => {
                self.unique_file
                    .store_endian(u64::from(off), usize::from(size), value, be)
            }
            Slot::Const(_) => unreachable!("CompactOp::of rejects a constant output"),
        }
    }

    /// Run a compact op. The caller checked nothing shadows the operands.
    #[inline]
    fn run_compact(&mut self, op: &CompactOp) {
        let a = self.compact_load(op.a, op.a_size);
        let value = if matches!(op.opcode, PcodeOpcode::Copy | PcodeOpcode::Cast) {
            a
        } else {
            let b = self.compact_load(op.b, op.b_size);
            crate::pcode::eval::int_value_op(
                op.opcode,
                a,
                u32::from(op.a_size),
                b,
                u32::from(op.b_size),
            )
            .expect("CompactOp::of admits only value ops")
        };
        self.compact_store(op.out, op.out_size, value);
    }
}

/// Facts about one cached op that do not change between executions.
#[derive(Clone, Copy, Default)]
struct OpFacts {
    /// [`Evaluator::may_step_wide`]: the wide path has to be offered it.
    wide: bool,
    /// Some varnode of the op names memory directly (not a register, a
    /// temporary or a constant). Only such an op can be a direct memory
    /// access to report or a write into code.
    memory_varnode: bool,
}

/// A compact op resolved for the threaded path: exactly what
/// [`crate::pcode::state::MachineState::run_compact`] does for it, with the
/// opcode and the kind of each operand fixed when the block is cached
/// rather than matched every time the op runs. The value still comes from
/// [`crate::pcode::eval::int_value_op`], called with the opcode as a
/// literal.
type Thread = Box<dyn Fn(&mut crate::pcode::state::MachineState) + Send + Sync>;

/// Operand kinds, as const parameters of [`thread`].
const KIND_CONST: u8 = 0;
const KIND_REG: u8 = 1;
const KIND_UNIQ: u8 = 2;

fn slot_parts(slot: Slot) -> (u8, u64) {
    match slot {
        Slot::Const(value) => (KIND_CONST, value),
        Slot::Reg(offset) => (KIND_REG, u64::from(offset)),
        Slot::Uniq(offset) => (KIND_UNIQ, u64::from(offset)),
    }
}

impl crate::pcode::state::MachineState {
    /// [`Self::compact_load`] for an operand whose kind is known. The slot
    /// is rebuilt and handed to `compact_load`, so byte order and every
    /// other rule stay defined there once; with `KIND` a constant the
    /// match folds away.
    #[inline(always)]
    fn threaded_load<const KIND: u8>(&self, at: u64, size: u8) -> u64 {
        let slot = match KIND {
            KIND_CONST => Slot::Const(at),
            KIND_REG => Slot::Reg(at as u32),
            _ => Slot::Uniq(at as u32),
        };
        self.compact_load(slot, size)
    }

    /// [`Self::compact_store`] for an output whose kind is known.
    #[inline(always)]
    fn threaded_store<const KIND: u8>(&mut self, at: u64, size: u8, value: u64) {
        let slot = match KIND {
            KIND_REG => Slot::Reg(at as u32),
            _ => Slot::Uniq(at as u32),
        };
        self.compact_store(slot, size, value)
    }
}

/// The closure for `op` with these operand kinds and this value function.
fn thread<const A: u8, const B: u8, const OUT: u8, F>(op: &CompactOp, value: F) -> Thread
where
    F: Fn(u64, u32, u64, u32) -> u64 + Send + Sync + 'static,
{
    let (a, b, out) = (slot_parts(op.a).1, slot_parts(op.b).1, slot_parts(op.out).1);
    let (a_size, b_size, out_size) = (op.a_size, op.b_size, op.out_size);
    Box::new(move |state| {
        let x = state.threaded_load::<A>(a, a_size);
        let y = state.threaded_load::<B>(b, b_size);
        let result = value(x, u32::from(a_size), y, u32::from(b_size));
        state.threaded_store::<OUT>(out, out_size, result);
    })
}

/// [`thread`], picking the instance for `op`'s operand kinds.
fn thread_for_kinds<F>(op: &CompactOp, value: F) -> Thread
where
    F: Fn(u64, u32, u64, u32) -> u64 + Send + Sync + 'static,
{
    macro_rules! by_kinds {
        ($(($a:ident, $b:ident, $out:ident)),* $(,)?) => {
            match (slot_parts(op.a).0, slot_parts(op.b).0, slot_parts(op.out).0) {
                $(($a, $b, $out) => thread::<$a, $b, $out, F>(op, value),)*
                _ => unreachable!("`CompactOp::of` rejects a constant output"),
            }
        };
    }
    by_kinds!(
        (KIND_CONST, KIND_CONST, KIND_REG),
        (KIND_CONST, KIND_CONST, KIND_UNIQ),
        (KIND_CONST, KIND_REG, KIND_REG),
        (KIND_CONST, KIND_REG, KIND_UNIQ),
        (KIND_CONST, KIND_UNIQ, KIND_REG),
        (KIND_CONST, KIND_UNIQ, KIND_UNIQ),
        (KIND_REG, KIND_CONST, KIND_REG),
        (KIND_REG, KIND_CONST, KIND_UNIQ),
        (KIND_REG, KIND_REG, KIND_REG),
        (KIND_REG, KIND_REG, KIND_UNIQ),
        (KIND_REG, KIND_UNIQ, KIND_REG),
        (KIND_REG, KIND_UNIQ, KIND_UNIQ),
        (KIND_UNIQ, KIND_CONST, KIND_REG),
        (KIND_UNIQ, KIND_CONST, KIND_UNIQ),
        (KIND_UNIQ, KIND_REG, KIND_REG),
        (KIND_UNIQ, KIND_REG, KIND_UNIQ),
        (KIND_UNIQ, KIND_UNIQ, KIND_REG),
        (KIND_UNIQ, KIND_UNIQ, KIND_UNIQ),
    )
}

/// What a compact op may skip at a given point of a block: see
/// `Emulator::compact_path`, the only thing that picks one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CompactPath {
    /// Every op goes through the general path.
    Closed,
    /// A compact op may run on its own (`run_compact`), after any per-op
    /// hook.
    OpByOp,
    /// As `OpByOp`, and nothing is called between ops, so a whole run of
    /// them may go at once.
    Runs,
}

/// The threaded form of a compact op, or `None` for an opcode with no
/// closure here: that op is left out of every run and goes op by op.
fn thread_of(op: &CompactOp) -> Option<Thread> {
    macro_rules! by_opcode {
        ($($name:ident),* $(,)?) => {
            match op.opcode {
                PcodeOpcode::Copy | PcodeOpcode::Cast => Some(thread_for_kinds(op, |a, _, _, _| a)),
                $(PcodeOpcode::$name => Some(thread_for_kinds(op, |a, a_size, b, b_size| {
                    crate::pcode::eval::int_value_op(PcodeOpcode::$name, a, a_size, b, b_size)
                        .expect("CompactOp::of admits only value ops")
                })),)*
                _ => None,
            }
        };
    }
    by_opcode!(
        IntAdd,
        IntSub,
        IntMult,
        IntAnd,
        IntOr,
        IntXor,
        IntLeft,
        IntRight,
        IntSRight,
        IntNegate,
        Int2Comp,
        IntEqual,
        IntNotEqual,
        IntLess,
        IntLessEqual,
        IntSLess,
        IntSLessEqual,
        IntCarry,
        IntSCarry,
        IntSBorrow,
        IntZExt,
        IntSExt,
        SubPiece,
        Piece,
        PopCount,
        LzCount,
        BoolNegate,
        BoolAnd,
        BoolOr,
        BoolXor,
    )
}

/// A block's compact ops as runs of closures: closure-threaded execution.
///
/// A *run* is a stretch of ops that are each compact or dead, with no
/// instruction starting inside it (one may start at its first op). From any
/// op of a run, the interpreter can run the rest of it in one go instead of
/// op by op:
///
/// - every op in it would take the compact path or be skipped;
/// - none can branch, fault or stop;
/// - no instruction boundary falls inside, with its count, budget check,
///   observers and fault checkpoint.
///
/// Counting the ops in bulk is exact for the same reasons, so long as the
/// p-code fuse cannot trip inside the run. When it could, the run is left
/// to the op-by-op path.
#[derive(Default)]
struct Threaded {
    /// Per op index, plus one past the last: the index one past the end of
    /// the run the op is in, or 0 when it is in none.
    run_end: Vec<u32>,
    /// The non-dead ops of every run, in op order.
    steps: Vec<Thread>,
    /// Per op index, plus one past the last: how many of `steps` come
    /// before it.
    steps_at: Vec<u32>,
}

impl Threaded {
    fn of(dead: &[bool], compact: &[Option<CompactOp>], starts_at: &[Vec<(u64, u32)>]) -> Self {
        let n = compact.len();
        // A live op joins a run only with a closure; one without stays
        // where the op-by-op path runs it.
        let mut threads: Vec<Option<Thread>> = compact
            .iter()
            .zip(dead)
            .map(|(op, &dead)| {
                if dead {
                    None
                } else {
                    op.as_ref().and_then(thread_of)
                }
            })
            .collect();
        let mut run_end = vec![0u32; n + 1];
        {
            let in_run = |i: usize| dead[i] || threads[i].is_some();
            for i in (0..n).rev() {
                if !in_run(i) {
                    continue;
                }
                let continues = i + 1 < n && in_run(i + 1) && starts_at[i + 1].is_empty();
                run_end[i] = if continues {
                    run_end[i + 1]
                } else {
                    (i + 1) as u32
                };
            }
        }
        let mut steps = Vec::new();
        let mut steps_at = Vec::with_capacity(n + 1);
        for thread in &mut threads {
            steps_at.push(steps.len() as u32);
            steps.extend(thread.take());
        }
        steps_at.push(steps.len() as u32);
        Self {
            run_end,
            steps,
            steps_at,
        }
    }

    /// The ops of the run from `idx` to its end, if `idx` is in one: the
    /// index after it, how many ops it spans, and its steps.
    #[inline]
    fn run_from(&self, idx: usize) -> Option<(usize, u64, &[Thread])> {
        let end = self.run_end[idx] as usize;
        (end != 0).then(|| {
            let steps = &self.steps[self.steps_at[idx] as usize..self.steps_at[end] as usize];
            (end, (end - idx) as u64, steps)
        })
    }
}

impl PreparedBlock {
    pub fn new(insns: Vec<GuestInsn>, register: u64, unique: u64) -> Result<Self> {
        Self::new_with_flow(insns, Vec::new(), None, register, unique)
    }

    pub fn new_with_flow(
        insns: Vec<GuestInsn>,
        flowing_after: Vec<Option<fission_sleigh::runtime::PackedContextOverride>>,
        entry_context: Option<fission_sleigh::runtime::PackedContextOverride>,
        register: u64,
        unique: u64,
    ) -> Result<Self> {
        if insns.is_empty() {
            bail!("interpreter: empty translation block");
        }
        if !flowing_after.is_empty() && flowing_after.len() != insns.len() {
            bail!(
                "interpreter: flowing-context vector length {} does not match {} instructions",
                flowing_after.len(),
                insns.len()
            );
        }
        let entry_pc = insns[0].pc;
        let instruction_fallthroughs = insns
            .iter()
            .map(|insn| (insn.pc, insn.pc.wrapping_add(u64::from(insn.len))))
            .collect();
        let fallthrough = {
            let last = &insns[insns.len() - 1];
            last.pc.wrapping_add(u64::from(last.len))
        };
        let mut checkpoints = crate::block_cache::PcHashMap::default();
        for insn in &insns {
            if crate::block::insn_may_fault(&insn.ops, register, unique) {
                checkpoints.insert(
                    insn.pc,
                    crate::block::insn_register_writes(&insn.ops, register),
                );
            }
        }
        // Flatten, resolving each instruction's relative branches to block
        // op indices.
        let mut flat: Vec<PcodeOp> = Vec::new();
        let mut starts_at: Vec<Vec<(u64, u32)>> = Vec::new();
        // Flat indices where an instruction the block can exit after ends (a
        // userop made a signal deliverable, a symbolic branch asked for a
        // stop), so no op before it may be dropped for a write after it.
        let mut exit_insn_ends: Vec<usize> = Vec::new();
        for insn in &insns {
            let base = flat.len();
            while starts_at.len() <= base {
                starts_at.push(Vec::new());
            }
            starts_at[base].push((insn.pc, insn.len));
            for (local_i, op) in insn.ops.iter().enumerate() {
                let mut op = op.clone();
                remap_relative_branches(&mut op, base, local_i, insn.ops.len())?;
                flat.push(op);
            }
            if insn
                .ops
                .iter()
                .any(|op| matches!(op.opcode, PcodeOpcode::CallOther | PcodeOpcode::CBranch))
            {
                exit_insn_ends.push(flat.len());
            }
        }
        while starts_at.len() <= flat.len() {
            starts_at.push(Vec::new());
        }
        let dead = dead_value_ops(&flat, register, unique, &exit_insn_ends);
        let memory = |vn: &Varnode| {
            !vn.is_constant && vn.space_id != 0 && vn.space_id != register && vn.space_id != unique
        };
        let compact: Vec<Option<CompactOp>> = flat
            .iter()
            .map(|op| CompactOp::of(op, register, unique))
            .collect();
        let threaded = Threaded::of(&dead, &compact, &starts_at);
        let self_loop = insns.len() == 1
            && flat.len() == 1
            && flat[0].opcode == PcodeOpcode::Branch
            && flat[0].inputs.first().is_some_and(|target| {
                !target.is_constant
                    && target.space_id != 0
                    && target.space_id != register
                    && target.space_id != unique
                    && target.offset == entry_pc
            });
        let facts = flat
            .iter()
            .map(|op| OpFacts {
                wide: Evaluator::may_step_wide(op),
                memory_varnode: op.output.iter().any(memory) || op.inputs.iter().any(memory),
            })
            .collect();
        Ok(Self {
            insns,
            entry_pc,
            fallthrough,
            flat,
            starts_at,
            instruction_fallthroughs,
            checkpoints,
            dead,
            facts,
            compact,
            threaded,
            self_loop,
            flowing_after,
            entry_context,
        })
    }

    /// The flowing context recorded at block entry for context-sensitive cache
    /// reuse, if this block came from the emulator's decoder.
    pub fn entry_context(&self) -> Option<fission_sleigh::runtime::PackedContextOverride> {
        self.entry_context
    }

    /// Entry PC of this translated block.
    pub(crate) fn entry_pc(&self) -> u64 {
        self.entry_pc
    }

    /// The flowing context after the instruction at `pc`. The outer `None`
    /// means this block carries no flow metadata (for example a block built
    /// directly in a test); `Some(None)` means the instruction left no
    /// flowing bits.
    pub fn flowing_after_pc(
        &self,
        pc: u64,
    ) -> Option<Option<fission_sleigh::runtime::PackedContextOverride>> {
        let index = self.insns.iter().position(|insn| insn.pc == pc)?;
        self.flowing_after.get(index).copied()
    }

    /// The address of the instruction control enters at op `idx`, coming from
    /// the one at `pc`: the first that starts there, or what follows the
    /// block. `None` while `idx` is still in the instruction at `pc`, or is
    /// its start (a zero-op instruction can be listed ahead of it there).
    fn entered_at(&self, pc: u64, idx: usize) -> Option<u64> {
        let idx = idx.min(self.flat.len());
        match self.starts_at[idx].as_slice() {
            [] => (idx == self.flat.len()).then_some(self.fallthrough),
            starts => (starts.iter().all(|&(at, _)| at != pc)).then_some(starts[0].0),
        }
    }
}

/// Which ops in a block compute a value nothing can read before it is
/// overwritten.
///
/// SLEIGH lifts every x86 arithmetic instruction with all six flags, parity
/// included (a `POPCOUNT`), and the next arithmetic instruction overwrites
/// almost all of them. `add eax,1; sub ecx,1; jnz` reads one flag and
/// computes twelve.
///
/// Backward liveness over the block, kept sound by four rules:
///
/// - **Anything that can leave the block, or stop in it, is a barrier.** A
///   branch, call, return or userop can be followed by anything, and a load,
///   a store, or a varnode naming memory can fault, after which the guest
///   (a signal handler, a debugger) sees every register as the instructions
///   before it left them. The walk forgets what it knew at each.
/// - **A write kills an earlier write only at the exact same varnode**
///   (space, offset, size): a 4-byte write to `EAX` does not cover `RAX`.
/// - **A read revives every varnode it overlaps**, so reading `RAX` keeps a
///   pending `EAX` write.
/// - **Only pure value ops are ever dropped**: never a barrier, and never
///   one whose output is memory.
/// - **The end of an instruction that holds a userop or a conditional branch
///   is a barrier** (the flat indices in `exit_insn_ends`). A userop can leave
///   a signal deliverable and a symbolic branch can ask the run to stop, and
///   the block then exits at that instruction boundary, before the next
///   instruction overwrites what this one computed after the userop or the
///   branch. The write the exit leaves behind has to have been made.
///
/// A block is also cut short by the instruction budget, but only the budget's
/// last few instructions run as a block slice, which this never sees whole.
pub(crate) fn dead_value_ops(
    flat: &[PcodeOp],
    register: u64,
    unique: u64,
    exit_insn_ends: &[usize],
) -> Vec<bool> {
    use std::collections::HashSet;

    let memory = |vn: &Varnode| {
        !vn.is_constant && vn.space_id != 0 && vn.space_id != register && vn.space_id != unique
    };
    let barrier = |op: &PcodeOp| {
        matches!(
            op.opcode,
            PcodeOpcode::Branch
                | PcodeOpcode::CBranch
                | PcodeOpcode::BranchInd
                | PcodeOpcode::Call
                | PcodeOpcode::CallInd
                | PcodeOpcode::Return
                | PcodeOpcode::CallOther
                | PcodeOpcode::Load
                | PcodeOpcode::Store
                | PcodeOpcode::Unknown
                | PcodeOpcode::FloatAdd
                | PcodeOpcode::FloatSub
                | PcodeOpcode::FloatMult
                | PcodeOpcode::FloatDiv
                | PcodeOpcode::FloatSqrt
                | PcodeOpcode::FloatInt2Float
                | PcodeOpcode::FloatFloat2Float
        ) || op.output.iter().any(memory)
            || op.inputs.iter().any(memory)
    };

    let mut dead = vec![false; flat.len()];
    // (space, offset, size) written later with nothing reading it in between.
    let mut pending: HashSet<(u64, u64, u32)> = HashSet::new();

    for (index, op) in flat.iter().enumerate().rev() {
        // The boundary right after this op: a block exit there sees the
        // registers as they are, so nothing later may kill what is written
        // up to it.
        if exit_insn_ends.contains(&(index + 1)) {
            pending.clear();
        }
        if barrier(op) {
            // Not even its own output counts as a later write: a load that
            // faults never writes it, and what it would have overwritten is
            // what the guest then sees.
            pending.clear();
        } else if let Some(out) = op.output.as_ref().filter(|out| !out.is_constant) {
            let key = (out.space_id, out.offset, out.size);
            if pending.contains(&key) {
                dead[index] = true;
                // Its inputs are not read after all.
                continue;
            }
            pending.insert(key);
        }
        for input in op.inputs.iter().filter(|vn| !vn.is_constant) {
            let lo = input.offset;
            let hi = input.offset.saturating_add(u64::from(input.size));
            pending.retain(|(space, offset, size)| {
                *space != input.space_id
                    || offset.saturating_add(u64::from(*size)) <= lo
                    || *offset >= hi
            });
        }
    }
    dead
}

/// P-code ops a budgeted run may execute before the livelock fuse trips.
///
/// Generous per guest instruction, because one instruction legitimately can be
/// a loop -- the `REP` string forms, and the bit-scan family's own
/// `<loopbegin>`/`<loopend>` walk.
pub(crate) fn pcode_budget(max_inst: u64) -> u64 {
    max_inst.saturating_mul(2048).max(16_384)
}

/// Hexagon's circular add (V68 PRM, circular addressing; QEMU `fcircadd`). With the K field
/// of `modifier` zero the buffer is the `length` bytes from the circular start register;
/// otherwise it is the pointer's 2^(K+2)-aligned block, as before V4.
fn hexagon_circular_add(pointer: u32, increment: i32, modifier: u32, start: u32) -> u32 {
    let k = (modifier >> 24) & 0xf;
    let length = modifier & 0x1_ffff;
    let new = pointer.wrapping_add_signed(increment);
    let (start, end) = if k == 0 && length >= 4 {
        (start, start.wrapping_add(length))
    } else {
        let start = pointer & !((1u32 << (k + 2)) - 1);
        (start, start | length)
    };
    if new >= end {
        new.wrapping_sub(length)
    } else if new < start {
        new.wrapping_add(length)
    } else {
        new
    }
}

/// SPARC VIS `faligndata`: the eight bytes of `first:second` from byte GSR.align (bits 2:0)
/// on (UltraSPARC Architecture, FALIGNDATA).
fn sparc_align_data(first: u64, second: u64, gsr: u64) -> u64 {
    match (gsr & 7) * 8 {
        0 => first,
        shift => first << shift | second >> (64 - shift),
    }
}

/// AArch32 FPSCR.RMode, bits 23:22.
const FPSCR_RMODE: u64 = 3 << 22;

/// Power ISA `DOUBLE()` and `SINGLE()`, the single-precision memory format.
/// `None` for any other userop.
fn ppc_single_format_userop(name: &str, inputs: &[u64]) -> anyhow::Result<Option<u64>> {
    let convert: fn(u64) -> u64 = match name {
        "ppc_double_from_single" => |v| crate::softfloat::ppc_double_from_single(v as u32),
        "ppc_single_from_double" => |v| u64::from(crate::softfloat::ppc_single_from_double(v)),
        _ => return Ok(None),
    };
    let value = *inputs
        .first()
        .ok_or_else(|| anyhow::anyhow!("{name} takes an operand"))?;
    Ok(Some(convert(value)))
}

/// SPARC `UDIV` and `SDIV` (V9 A.10): the 64-bit dividend by the divisor, or
/// the nearest 32-bit value to a quotient that does not fit. Dividing by zero
/// gives 0, as `INT_DIV` does here. `None` for any other userop.
fn saturating_divide_userop(name: &str, inputs: &[u64]) -> anyhow::Result<Option<u64>> {
    let signed = match name {
        "saturating_divide" => false,
        "signed_saturating_divide" => true,
        _ => return Ok(None),
    };
    let &[dividend, divisor] = inputs else {
        bail!("{name} takes a dividend and a divisor");
    };
    Ok(Some(if divisor == 0 {
        tracing::warn!("{name} by zero");
        0
    } else if signed {
        let quotient = i128::from(dividend as i64) / i128::from(divisor as i64);
        let nearest = quotient.clamp(i128::from(i32::MIN), i128::from(i32::MAX));
        u64::from(nearest as i32 as u32)
    } else {
        (dividend / divisor).min(u64::from(u32::MAX))
    }))
}

impl Emulator {
    /// Which x87 instruction the ten-byte `round` or `trunc` at `idx`
    /// belongs to, from its operand and the rest of the instruction's p-code:
    /// FIST(P) is `tmp = round(ST0)` then `trunc(tmp)`, FRNDINT only the
    /// round, FPREM1 rounds a computed quotient and FISTTP truncates ST0.
    fn x87_integral(
        &self,
        flat: &[PcodeOp],
        starts_at: &[Vec<(u64, u32)>],
        idx: usize,
    ) -> Option<X87Integral> {
        let op = &flat[idx];
        if !matches!(op.opcode, PcodeOpcode::FloatRound | PcodeOpcode::FloatTrunc) {
            return None;
        }
        let (out, [a]) = (op.output.as_ref()?, op.inputs.as_slice()) else {
            return None;
        };
        if a.size != 10 {
            return None;
        }
        let from_register = a.space_id == self.state.register_space();
        match op.opcode {
            PcodeOpcode::FloatTrunc => {
                (from_register && matches!(out.size, 2 | 4 | 8)).then_some(X87Integral::Fisttp)
            }
            _ if out.size != 10 => None,
            _ if !from_register => Some(X87Integral::Quotient),
            _ => {
                let end = (idx + 1..flat.len())
                    .find(|&next| !starts_at[next].is_empty())
                    .unwrap_or(flat.len());
                Some(
                    x87_stored_width(out, &flat[idx + 1..end])
                        .map_or(X87Integral::Frndint, |bytes| X87Integral::Fist { bytes }),
                )
            }
        }
    }

    /// The FCW-controlled environment of an x87 op; `None` for any other.
    /// Arithmetic and narrowing stores have a symbolic model that rounds to
    /// nearest-even, so symbolic execution refuses them. No symbolic value
    /// models an x87 operand of a rounding to an integer, so it claims none.
    fn x87_environment(
        &mut self,
        op: &PcodeOp,
        integral: Option<X87Integral>,
    ) -> anyhow::Result<Option<FpEnvironment>> {
        // Rounding to an integer reads FCW.RC but not precision control, so
        // it takes the store domain.
        let Some(domain) = integral
            .map(|_| FpRegisters::X87Store)
            .or_else(|| x87_arithmetic_domain(op))
        else {
            return Ok(None);
        };
        anyhow::ensure!(
            integral.is_some() || !matches!(self.shadow_mode, crate::observe::ShadowMode::Symbolic),
            "symbolic x87 dynamic rounding not implemented"
        );
        let control = self.read_register_u64("FPUControlWord")?;
        let status = self.read_register_u64("FPUStatusWord")?;
        self.read_register_u64("C1")?;
        let mut env = FpEnvironment::new(domain, control, status)?;
        env.integral = integral;
        if let Some(rounding) = integral.and_then(X87Integral::fixed_rounding) {
            env.rounding = rounding;
        }
        Ok(Some(env))
    }

    fn ieee_fp_environment(
        &mut self,
        op: &PcodeOp,
        x87_integral: Option<X87Integral>,
    ) -> anyhow::Result<Option<FpEnvironment>> {
        let Some(out) = &op.output else {
            return Ok(None);
        };
        let x86 = self.arch.name.starts_with("x86:");
        let arm = self.arch.name.starts_with("AARCH64");
        if x86 && let Some(env) = self.x87_environment(op, x87_integral)? {
            return Ok(Some(env));
        }
        if x86 {
            self.refuse_daz_on_unmodelled_sse_input(op)?;
        }
        let riscv = self.arch.name.starts_with("RISCV");
        let directed_guest = riscv
            || self.arch.name.starts_with("PowerPC")
            || self.arch.name.starts_with("sparc")
            || self.arch.name.starts_with("s390x");
        let ieee_size = |size| matches!(size, 4 | 8) || (arm && size == 2);
        let arm32 = self.arch.name.starts_with("ARM:");
        if !(x86 || arm || arm32 || directed_guest) || !ieee_size(out.size) {
            return Ok(None);
        }
        let admitted = match (op.opcode, op.inputs.as_slice()) {
            (
                PcodeOpcode::FloatAdd
                | PcodeOpcode::FloatSub
                | PcodeOpcode::FloatMult
                | PcodeOpcode::FloatDiv,
                [a, b],
            ) => a.size == out.size && b.size == out.size,
            (PcodeOpcode::FloatSqrt, [a]) => a.size == out.size,
            (PcodeOpcode::FloatFloat2Float, [a]) => ieee_size(a.size),
            // The RISC-V, PowerPC and s390x specs spell an unsigned doubleword
            // source as a 9 or 16 byte zero extension.
            (PcodeOpcode::FloatInt2Float, [a]) => {
                matches!(a.size, 1 | 2 | 4 | 8) || (directed_guest && a.size <= 16)
            }
            _ => false,
        };
        if !admitted {
            return Ok(None);
        }
        if directed_guest {
            return self.directed_fp_environment(op.address);
        }
        let env = if arm32 {
            // AArch32 VFP rounds by FPSCR.RMode, which holds the flags too.
            // Round-to-nearest stays on the evaluator's default path.
            let fpscr = self.read_register_u64("fpscr")?;
            if fpscr & FPSCR_RMODE == 0 {
                return Ok(None);
            }
            FpEnvironment::new(FpRegisters::Arm, fpscr & FPSCR_RMODE, fpscr)?
        } else if x86 {
            let mxcsr = self.read_register_u64("MXCSR")?;
            FpEnvironment::new(FpRegisters::Mxcsr, mxcsr, mxcsr)?
        } else {
            let fpcr = self.read_register_u64("FPCR")?;
            let fpsr = self.read_register_u64("FPSR")?;
            FpEnvironment::new(FpRegisters::Arm, fpcr, fpsr)?
        };
        // The existing symbolic arithmetic uses nearest-even. Never claim
        // a result from it under a different dynamic rounding direction.
        anyhow::ensure!(
            !matches!(self.shadow_mode, crate::observe::ShadowMode::Symbolic)
                || env.rounding == crate::softfloat::RoundingMode::NearestEven,
            "symbolic FP dynamic rounding not implemented"
        );
        Ok(Some(env))
    }

    /// The rounding direction of the RISC-V, PowerPC, SPARC or s390x
    /// instruction at `address`, for arithmetic, square roots, conversions and
    /// fused multiply-adds: the mode the instruction names, else the one the
    /// guest control register selects. `None` for round to nearest even, which
    /// is what the evaluator does without an environment. PowerPC AltiVec
    /// arithmetic, which ignores `FPSCR.RN`, is not told apart from VSX and is
    /// rounded by it too.
    fn directed_fp_environment(&mut self, address: u64) -> anyhow::Result<Option<FpEnvironment>> {
        let (registers, control) = match self.instruction_rounding(address)? {
            Some(named) => named,
            None => self.control_register_rounding()?,
        };
        if control == 0 {
            return Ok(None);
        }
        anyhow::ensure!(
            !matches!(self.shadow_mode, crate::observe::ShadowMode::Symbolic),
            "symbolic FP dynamic rounding not implemented"
        );
        Ok(Some(FpEnvironment::new(registers, control, control)?))
    }

    /// The mode in the RISC-V `rm` or s390x `M3`/`M5` field of the instruction
    /// at `address`, when it overrides the control register.
    fn instruction_rounding(&mut self, address: u64) -> anyhow::Result<Option<(FpRegisters, u64)>> {
        let riscv = self.arch.name.starts_with("RISCV");
        if !riscv && !self.arch.name.starts_with("s390x") {
            return Ok(None);
        }
        let ram = self.state.ram_space();
        let mut code = [0u8; 6];
        let len = if riscv { 4 } else { 6 };
        code[..len].copy_from_slice(&self.state.read_space(ram, address, len)?);
        Ok(if riscv {
            crate::fp_environment::riscv_static_rounding(code)
                .map(|mode| (FpRegisters::Riscv, mode))
        } else {
            crate::fp_environment::s390_static_rounding(code)?.map(|mode| (FpRegisters::S390, mode))
        })
    }

    /// `frm`, `FPSCR.RN`, `FSR.RD` or the FPC BFP rounding mode.
    fn control_register_rounding(&mut self) -> anyhow::Result<(FpRegisters, u64)> {
        let name = self.arch.name;
        Ok(if name.starts_with("RISCV") {
            (FpRegisters::Riscv, self.read_register_u64("frm")? & 7)
        } else if name.starts_with("PowerPC") {
            let high = self.read_register_u64("fp_rn0")? & 1;
            let low = self.read_register_u64("fp_rn1")? & 1;
            (FpRegisters::PowerPc, high << 1 | low)
        } else if name.starts_with("sparc") {
            let fsr = self.read_register_u64("fsr")?;
            (FpRegisters::Sparc, (fsr >> 30) & 3)
        } else {
            (FpRegisters::S390, self.read_register_u64("fpc")? & 7)
        })
    }

    /// MXCSR.DAZ for the p-code FP ops that do not take an [`FpEnvironment`]:
    /// the compares behind `(U)COMISS`/`CMPSS` and the roundings behind
    /// `CVT(T)SS2SI`/`ROUNDSS`. Under DAZ a denormal source reads as zero, which
    /// changes their answer (`ceil` of a positive denormal is 1, of zero 0), and
    /// these ops are evaluated without it. Refuse rather than answer for the
    /// unflushed operand. Without DAZ, or with no denormal input, they are exact.
    fn refuse_daz_on_unmodelled_sse_input(&mut self, op: &PcodeOp) -> anyhow::Result<()> {
        if !matches!(
            op.opcode,
            PcodeOpcode::FloatEqual
                | PcodeOpcode::FloatNotEqual
                | PcodeOpcode::FloatLess
                | PcodeOpcode::FloatLessEqual
                | PcodeOpcode::FloatTrunc
                | PcodeOpcode::FloatCeil
                | PcodeOpcode::FloatFloor
                | PcodeOpcode::FloatRound
        ) {
            return Ok(());
        }
        if self.read_register_u64("MXCSR")? & (1 << 6) == 0 {
            return Ok(());
        }
        for input in op.inputs.iter().filter(|vn| matches!(vn.size, 4 | 8)) {
            let bits = u128::from(self.varnode_value(input));
            anyhow::ensure!(
                !crate::fp_environment::is_subnormal(input.size, bits),
                "MXCSR DAZ on a denormal {:?} operand not implemented",
                op.opcode
            );
        }
        Ok(())
    }

    /// Run one translation block by interpreting its p-code.
    ///
    /// Advances `inst_count` at each guest-instruction boundary and notifies
    /// observers there too, so a block that falls back is indistinguishable
    /// from a compiled one in the metrics and in anything watching.
    /// One varnode's value, for reporting a memory access. Reporting is
    /// best-effort: a varnode that cannot be read is reported as zero rather
    /// than failing the run, because an observer must never change what the
    /// guest does.
    fn varnode_value(&mut self, vn: &Varnode) -> u64 {
        let mut evaluator = Evaluator::concrete(&mut self.state, &mut self.solver);
        evaluator.read_varnode_u64(vn).unwrap_or(0)
    }

    /// Which shortcuts a compact op may take at this point of a block. The
    /// one place that decides it: the op-by-op path and threaded runs both
    /// read it, so neither restates the other's conditions.
    #[inline(always)]
    fn compact_path(&self, shadow_off: bool) -> CompactPath {
        // A shadow on registers or temporaries carries taint through every
        // op, and the compact path does none of that bookkeeping.
        if !shadow_off
            || self.state.register_shadowed
            || self.state.unique_shadowed
            || self.state.system_ram.is_some()
        {
            return CompactPath::Closed;
        }
        // Something is called per op: the comparison observer hears every
        // comparison op, dead or not, and a run has no per-op hook. Any hook
        // the op-by-op path gains between ops belongs here too.
        if self.observe.cmp || !self.thread_blocks {
            return CompactPath::OpByOp;
        }
        CompactPath::Runs
    }

    pub fn interpret_translation_block(&mut self, insns: &[GuestInsn]) -> Result<InterpExit> {
        let block = PreparedBlock::new(
            insns.to_vec(),
            self.state.register_space(),
            self.state.unique_space(),
        )?;
        self.interpret_prepared_block(&block)
    }

    /// Run a block whose p-code was already flattened, as the decoded-block
    /// cache hands it back.
    pub fn interpret_prepared_block(&mut self, block: &PreparedBlock) -> Result<InterpExit> {
        let entry_pc = block.entry_pc;
        let fallthrough = block.fallthrough;
        let flat = &block.flat;
        let starts_at = &block.starts_at;
        let instruction_fallthroughs = &block.instruction_fallthroughs;
        let enforce_page_faults = self.state.enforce_page_faults;
        // Only `set_shadow_mode` changes this, from outside a run, and it
        // flushes the block cache.
        let shadow_off = matches!(self.shadow_mode, crate::observe::ShadowMode::Off);

        if self.observe.block {
            self.notify_block(entry_pc);
        }

        let mut idx = 0usize;
        // Guard against a p-code-level loop that never leaves the block. The
        // budget is generous per instruction (`pcode_budget`).
        let mut ops_run: u64 = 0;
        let op_ceiling = self.max_inst.map(pcode_budget).unwrap_or(u64::MAX);

        // The instruction to stop after: its execution left a signal
        // deliverable (the CALLOTHER arm) or decided a symbolic branch the run
        // is to stop at (the CBRANCH arm). The block ends at the boundary
        // right after it, once the rest of its own p-code has run.
        let mut leave_after: Option<u64> = None;

        while idx < flat.len() {
            if let Some(left) = leave_after
                && let Some(next_pc) = block.entered_at(left, idx)
            {
                self.pc = next_pc;
                return Ok(InterpExit::FallThrough(next_pc));
            }
            for &(pc, len) in &starts_at[idx] {
                self.pc = pc;
                // Before counting it: a budget of N runs N instructions. This
                // checked after, and returned without running the one it had
                // just counted -- N-1, and none at all for a budget of one.
                if let Some(limit) = self.max_inst {
                    if self.inst_count >= limit {
                        if self.metrics.exit_reason.is_none() {
                            self.metrics.exit_reason = Some("max_inst".into());
                        }
                        return Ok(InterpExit::Branch(pc));
                    }
                }
                self.note_guest_instruction(pc, len);
                self.inst_count = self.inst_count.saturating_add(1);
                if self.observe.insn {
                    self.notify_insn(pc);
                }
                if enforce_page_faults && let Some(writes) = block.checkpoints.get(&pc) {
                    self.checkpoint_instruction(writes);
                }
            }

            // Read here, per op: a shadow can land mid-block, and turning
            // `cmp` on does not flush the decoded blocks.
            let path = self.compact_path(shadow_off);

            // A run of compact ops, all at once (see `Threaded`): what the
            // op-by-op path below would do for each, with the counting done
            // in bulk. Not where the p-code fuse could trip inside it.
            if path == CompactPath::Runs
                && let Some((end, len, steps)) = block.threaded.run_from(idx)
                && ops_run.saturating_add(len) < op_ceiling
            {
                ops_run += len;
                self.pcode_ops = self.pcode_ops.saturating_add(len);
                for step in steps {
                    step(&mut self.state);
                }
                idx = end;
                continue;
            }

            ops_run = ops_run.saturating_add(1);
            self.pcode_ops = self.pcode_ops.saturating_add(1);
            if ops_run >= op_ceiling {
                if self.metrics.exit_reason.is_none() {
                    self.metrics.exit_reason = Some("pcode_budget".into());
                }
                self.pcode_budget_pc.get_or_insert(entry_pc);
                bail!(
                    "interpreter: p-code budget ({op_ceiling}) exhausted in the block at \
                     0x{entry_pc:X} -- one instruction is looping"
                );
            }

            if self.observe.cmp
                && let op = &flat[idx]
                && matches!(
                    op.opcode,
                    PcodeOpcode::IntEqual
                        | PcodeOpcode::IntNotEqual
                        | PcodeOpcode::IntLess
                        | PcodeOpcode::IntSLess
                        | PcodeOpcode::IntLessEqual
                        | PcodeOpcode::IntSLessEqual
                        | PcodeOpcode::IntSBorrow
                )
                && op.inputs.len() == 2
                && op.inputs[0].size <= 8
            {
                // Before the dead-op and compact-op shortcuts below: on x86
                // the `INT_LESS` that carries a `CMP`'s own operands (it sets
                // `CF`) is dead whenever only `ZF` is branched on, and it is
                // exactly the comparison a fuzzer wants. Its inputs are
                // computed by live ops (they also feed the subtraction); an
                // input only dead ops computed would read stale, which costs
                // the observer a useless operand, never the guest anything.
                let a = self.varnode_value(&op.inputs[0]);
                let b = self.varnode_value(&op.inputs[1]);
                let (pc, size) = (self.current_instruction_pc(), op.inputs[0].size);
                for o in &mut self.observers {
                    o.on_cmp(pc, size, a, b);
                }
            }

            if block.dead[idx] {
                idx += 1;
                continue;
            }

            // A compact op needs none of the bookkeeping below (it touches
            // no memory and can fault nowhere), unless `compact_path` says a
            // shadow needs it.
            if let Some(compact) = &block.compact[idx]
                && path != CompactPath::Closed
            {
                self.state.run_compact(compact);
                idx += 1;
                continue;
            }

            let op = &flat[idx];
            let facts = block.facts[idx];

            // A memory access, for anything watching. The JIT reported these
            // from its read/write callbacks; the interpreter has to read the
            // operands itself, because the evaluator holds the state but not
            // the observers.
            //
            // The address is read *before* the op, since a load may write its
            // output over the varnode holding its own address (`RAX = *RAX`);
            // the loaded value has to be read after.
            let pending_mem = if self.observe.mem {
                // Only RAM is guest memory. A LOAD/STORE can name another
                // space (SPARC's register-window stores use the register
                // space); reporting those would look like RAM writes at the
                // register-space offset.
                let ram = self.state.ram_space();
                let is_ram = op
                    .inputs
                    .first()
                    .is_some_and(|space| space.is_constant && space.constant_val as u64 == ram);
                match op.opcode {
                    PcodeOpcode::Load if is_ram => Some((
                        self.varnode_value(&op.inputs[1]),
                        op.output.as_ref().map_or(0, |o| o.size),
                        false,
                        0,
                    )),
                    PcodeOpcode::Store if is_ram => Some((
                        self.varnode_value(&op.inputs[1]),
                        op.inputs[2].size,
                        true,
                        self.varnode_value(&op.inputs[2]),
                    )),
                    _ => None,
                }
            } else {
                None
            };

            // Memory named directly by a varnode -- a RIP-relative or absolute
            // address SLEIGH folded into a constant, so `mov byte [g], 1` is a
            // COPY into RAM, never a STORE. Every width is reported, a 16- or
            // 32-byte vector operand included (the value is its low eight
            // bytes): reporting only LOAD/STORE, or only eight bytes or
            // less, hid those accesses from `verify`'s harness, which then
            // saw the machine leave a global untouched. Reads are reported now, with the values the op is
            // about to read; the write after the op.
            let direct_mem = if self.observe.mem
                && facts.memory_varnode
                && !matches!(op.opcode, PcodeOpcode::Load | PcodeOpcode::Store)
            {
                let ram = self.state.ram_space();
                let direct = |vn: &Varnode| !vn.is_constant && vn.space_id == ram;
                // A branch or call names its target by a RAM varnode; that is
                // an address, not an access.
                let skip = usize::from(matches!(
                    op.opcode,
                    PcodeOpcode::Branch | PcodeOpcode::CBranch | PcodeOpcode::Call
                ));
                for vn in op.inputs.iter().skip(skip).filter(|vn| direct(vn)) {
                    let value = self.varnode_value(vn);
                    self.notify_mem(vn.offset, vn.size, false, value);
                }
                op.output.as_ref().filter(|out| direct(out))
            } else {
                None
            };

            let control_mem = if matches!(self.shadow_mode, crate::observe::ShadowMode::Taint)
                && matches!(op.opcode, PcodeOpcode::Load | PcodeOpcode::Store)
                && op.inputs.len() >= 2
            {
                Some((
                    op.inputs[0].constant_val as u64,
                    self.varnode_value(&op.inputs[1]),
                ))
            } else {
                None
            };
            let taint_snapshot = self.snapshot_taint_op(op, control_mem);
            let symbolic_snapshot =
                matches!(self.shadow_mode, crate::observe::ShadowMode::Symbolic)
                    .then(|| self.snapshot_symbolic_op(op));

            // A write into an executable page drops the cached blocks there,
            // Not only STORE: a lifter
            // folds a RIP-relative address into a constant, and the write is
            // then a COPY whose output varnode is in RAM.
            let smc_write = if op.opcode == PcodeOpcode::Store && op.inputs.len() >= 3 {
                self.state
                    .spaces_layout
                    .is_ram(op.inputs[0].constant_val as u64)
                    .then(|| (self.varnode_value(&op.inputs[1]), op.inputs[2].size))
            } else if facts.memory_varnode {
                op.output
                    .as_ref()
                    .filter(|out| self.state.spaces_layout.is_ram(out.space_id))
                    .map(|out| (out.offset, out.size))
            } else {
                None
            };

            // IEEE arithmetic on x86 SSE and AArch64 reads live guest
            // control/status registers, including generic signed-integer and
            // IEEE format conversions. Explicit rounding is separate.
            // x87 arithmetic and narrowing stores use FCW instead of MXCSR;
            // physical x87 stack management remains separate.
            let x87_integral = self.x87_integral(flat, starts_at, idx);
            let fp_env = self.ieee_fp_environment(op, x87_integral)?;
            // The x87 status writes are interpreter-side effects rather than
            // explicit p-code outputs. Save them before a potentially faulting
            // direct memory conversion or the following STORE.
            if enforce_page_faults
                && fp_env.is_some_and(|env| {
                    matches!(
                        env.registers,
                        FpRegisters::X87Store | FpRegisters::X87Arithmetic
                    )
                })
            {
                let (_, status_offset, status_size) = self.register_location("FPUStatusWord")?;
                let (_, c1_offset, c1_size) = self.register_location("C1")?;
                self.extend_instruction_checkpoint(&[
                    (status_offset, status_size),
                    (c1_offset, c1_size),
                ]);
            }
            // Only a `CPOOLREF` reads the pool; the hot path pays nothing.
            let cpool = if op.opcode == PcodeOpcode::CPoolRef {
                self.binary
                    .sleigh_language_id()
                    .map(|language_id| CpoolContext {
                        language_id,
                        records: &self.binary.pool_records,
                    })
            } else {
                None
            };
            let (step, unimplemented, fp_status) = {
                let mut evaluator = Evaluator::concrete(&mut self.state, &mut self.solver)
                    .with_nan_policy(self.arch.nan_policy)
                    .with_default_nan(self.arch.default_nan)
                    .with_trunc_overflow(self.arch.trunc_overflow)
                    .with_indirect_target_scale(self.arch.indirect_target_scale())
                    .with_float_arithmetic(self.arch.float_arithmetic)
                    .with_cpool(cpool);
                evaluator.fp_environment = fp_env;
                let step = if facts.wide {
                    evaluator.step(op)?
                } else {
                    evaluator.step_narrow(op)?
                };
                (step, evaluator.unimplemented, evaluator.fp_status)
            };
            if let (Some(env), Some(status)) = (fp_env, fp_status) {
                if status != env.status {
                    let name = match env.registers {
                        FpRegisters::Mxcsr => "MXCSR",
                        FpRegisters::Arm if self.arch.name.starts_with("ARM:") => "fpscr",
                        FpRegisters::Arm => "FPSR",
                        FpRegisters::X87Store | FpRegisters::X87Arithmetic => "FPUStatusWord",
                        // `finish` hands the status back unchanged for these.
                        FpRegisters::Riscv
                        | FpRegisters::PowerPc
                        | FpRegisters::Sparc
                        | FpRegisters::S390 => unreachable!("rounding-only FP environment"),
                    };
                    self.write_register_u64(name, status)?;
                }
                if matches!(
                    env.registers,
                    FpRegisters::X87Store | FpRegisters::X87Arithmetic
                ) {
                    self.write_register_u64("C1", (status >> 9) & 1)?;
                }
            }
            if let Some(opcode) = unimplemented {
                self.metrics.note_unimplemented(opcode);
                self.vary_unimplemented(op)?;
            }
            if let Some((addr, size)) = smc_write {
                for page in self.state.exec_pages_written(addr, size as usize) {
                    let page = page & !0xFFF;
                    self.block_cache.note_exec_write(page);
                }
            }

            if let Some((addr, size, write, stored)) = pending_mem {
                let value = if write {
                    stored
                } else {
                    op.output.as_ref().map_or(0, |o| self.varnode_value(o))
                };
                self.notify_mem(addr, size, write, value);
            }
            if let Some(out) = direct_mem {
                let value = self.varnode_value(out);
                self.notify_mem(out.offset, out.size, true, value);
            }

            self.apply_taint_to_op_with_snapshot(op, control_mem, taint_snapshot.as_ref());
            if matches!(self.shadow_mode, crate::observe::ShadowMode::Taint)
                && matches!(op.opcode, PcodeOpcode::Copy | PcodeOpcode::Cast)
                && (op.output.as_ref().is_some_and(|o| {
                    !o.is_constant && o.size as usize > crate::shadow_ops::MAX_SHADOW_BYTES
                }) || op.inputs.first().is_some_and(|s| {
                    !s.is_constant && s.size as usize > crate::shadow_ops::MAX_SHADOW_BYTES
                }))
            {
                self.metrics.note_shadow_width_truncation();
            }
            if let Some(snapshot) = &symbolic_snapshot {
                self.apply_symbolic_shadow_to_op(op, snapshot);
            }
            if op.opcode == PcodeOpcode::CallOther {
                self.note_callother_shadow_dependency(
                    op,
                    symbolic_snapshot.as_ref(),
                    taint_snapshot.as_ref(),
                );
            }

            match step {
                StepResult::Next => idx += 1,
                StepResult::BranchRel(target) => {
                    if target >= flat.len() {
                        // A relative target past the block's end is a branch
                        // to the next instruction, not a defect: SLEIGH's
                        // `goto inst_next` compiles that way.
                        return Ok(InterpExit::FallThrough(fallthrough));
                    }
                    idx = target;
                }
                StepResult::Branch(addr) => {
                    let indirect = match op.opcode {
                        PcodeOpcode::CallInd => Some(crate::observe::IndirectKind::Call),
                        PcodeOpcode::BranchInd => Some(crate::observe::IndirectKind::Jump),
                        _ => None,
                    };
                    if self.observe.indirect
                        && let Some(kind) = indirect
                    {
                        let site = self.pc;
                        let site_len = instruction_fallthroughs
                            .get(&site)
                            .map_or(0, |next| next.wrapping_sub(site) as u32);
                        self.notify_indirect(site, site_len, addr, kind);
                    }
                    let is_call = matches!(op.opcode, PcodeOpcode::Call | PcodeOpcode::CallInd);
                    self.last_branch_was_call = is_call;
                    if is_call {
                        let site = self.current_instruction_pc();
                        if self.prefix_call_sites.contains(&site) {
                            return Ok(InterpExit::PrefixCall(site));
                        }
                        let return_address = self.current_instruction_fallthrough();
                        self.note_call(site, return_address, addr);
                    } else {
                        self.note_transfer(addr);
                    }
                    if self.halt_requested {
                        return Ok(InterpExit::Halt);
                    }
                    if matches!(self.shadow_mode, crate::observe::ShadowMode::Symbolic)
                        && matches!(
                            op.opcode,
                            PcodeOpcode::BranchInd | PcodeOpcode::CallInd | PcodeOpcode::Return
                        )
                        && let Some(limit) = self.symbolic_address_limit()
                        && let target_vn = &op.inputs[0]
                        && !target_vn.is_constant
                        && let Some(node) = crate::shadow_ops::operand_node(
                            self,
                            target_vn.space_id,
                            target_vn.offset,
                            target_vn.size as usize,
                        )
                        && let Some(expr) = self.solver.nodes().get(&node).cloned()
                    {
                        let report = self.solver.eval_detailed(&expr, limit.saturating_add(1));
                        if matches!(
                            report.termination,
                            fission_solver::solver::EvalTermination::Exhausted
                        ) && report.values.len() <= limit
                        {
                            let mut targets = report.values;
                            if !targets.contains(&addr) {
                                targets.push(addr);
                            }
                            targets.sort_unstable();
                            targets.dedup();
                            if targets.len() >= 2 && targets.len() <= limit {
                                let branch_pc = self.pc;
                                self.sym_events.push(crate::core::SymBranch {
                                    step_index: self.inst_count,
                                    pc: branch_pc,
                                    condition_val_taken: true,
                                    condition_node: Some(node),
                                    alt_rel_idx: None,
                                    alt_addr: Some(addr),
                                    indirect_targets: targets,
                                    target_node: Some(node),
                                });
                                if self.concolic_stop_on_branch {
                                    self.sym_stop_requested = true;
                                }
                            }
                        }
                    }
                    return Ok(InterpExit::Branch(addr));
                }
                StepResult::CBranch {
                    condition_val,
                    condition_node: _,
                    true_rel_idx,
                    true_addr,
                } => {
                    let branch_pc = self.pc;
                    if let Some(taken_pc) = true_addr
                        && let Some(&fallthrough_pc) = instruction_fallthroughs.get(&branch_pc)
                    {
                        let condition = &op.inputs[1];
                        self.note_tainted_conditional_branch(
                            branch_pc,
                            condition.space_id,
                            condition.offset,
                            taken_pc,
                            fallthrough_pc,
                        );
                    }
                    // A taint run records where the program branched, so a
                    // branch inside an instruction is not one of those.
                    let recorded = true_addr.is_some() || symbolic_snapshot.is_some();
                    if recorded
                        && let Some(node) =
                            self.branch_condition_node(op, symbolic_snapshot.as_ref())
                    {
                        // Where the way not taken leads: an address when it
                        // leaves the instruction, else an op of it.
                        let other_op = match (condition_val, true_rel_idx) {
                            (true, _) => Some(idx + 1),
                            (false, rel) => rel,
                        };
                        let alt_addr = match other_op {
                            Some(other) => block.entered_at(branch_pc, other),
                            None => true_addr,
                        };
                        self.sym_events.push(crate::core::SymBranch {
                            step_index: self.inst_count,
                            pc: branch_pc,
                            condition_val_taken: condition_val,
                            condition_node: Some(node),
                            alt_rel_idx: other_op.filter(|_| alt_addr.is_none()),
                            alt_addr,
                            indirect_targets: Vec::new(),
                            target_node: None,
                        });
                        if self.concolic_stop_on_branch {
                            self.sym_stop_requested = true;
                            leave_after = Some(branch_pc);
                            tracing::debug!(
                                "Interpreter concolic gate STOP: node={} taken={} pc=0x{:X}",
                                node,
                                condition_val,
                                branch_pc
                            );
                        }
                    }
                    if !condition_val {
                        idx += 1;
                    } else if let Some(rel) = true_rel_idx {
                        if rel >= flat.len() {
                            return Ok(InterpExit::FallThrough(fallthrough));
                        }
                        idx = rel;
                    } else if let Some(addr) = true_addr {
                        self.note_transfer(addr);
                        return Ok(InterpExit::Branch(addr));
                    } else {
                        bail!(
                            "interpreter: CBRANCH with no destination at 0x{:X}",
                            self.pc
                        );
                    }
                }
                StepResult::CallOther {
                    userop_id,
                    input_vals,
                    output_size,
                } => {
                    if let Some(extended) = self
                        .userop_map
                        .get(&userop_id)
                        .and_then(|name| fission_pcode_ir::ExtendedOp::from_name(name))
                    {
                        Evaluator::concrete(&mut self.state, &mut self.solver)
                            .extended(extended, &flat[idx])?;
                        idx += 1;
                        continue;
                    }
                    if self.scalar_userop(userop_id, &flat[idx])? {
                        idx += 1;
                        continue;
                    }
                    let dispatched = self.before_userop(userop_id, &input_vals);
                    // `__m68k_fround` reads an 80-bit float, so it is wide
                    // without being a vector operation.
                    if self.userop_map.get(&userop_id).map(String::as_str) != Some("__m68k_fround")
                        && crate::arch::vector::is_vector_userop(&flat[idx], &self.userop_map)
                    {
                        let op = flat[idx].clone();
                        if !crate::arch::vector::answer_vector_userop_checked(self, &op)? {
                            let name = self
                                .userop_map
                                .get(&userop_id)
                                .cloned()
                                .unwrap_or_else(|| format!("userop_{userop_id}"));
                            self.note_unanswered_userop(&name);
                            self.settle_unanswered_userop()?;
                            self.vary_userop(dispatched, &op)?;
                        }
                        idx += 1;
                        continue;
                    }
                    let site = self.pc;
                    self.call_other(userop_id, &input_vals, output_size, &flat[idx])?;
                    if let Some(out) = flat[idx].output.clone() {
                        // The userop's data result, not its control result
                        // (halt, jump, continue): AArch64's
                        // ExclusiveMonitorPass continues with a data result
                        // of one, and reading the control result as data
                        // sent every exclusive store down the failing path.
                        let result = self.callother_result;
                        let mut evaluator = Evaluator::concrete(&mut self.state, &mut self.solver);
                        evaluator.write_varnode_u64(&out, result)?;
                        let name = self.userop_map.get(&userop_id).map(String::as_str);
                        let converts = name == Some(FLOAT_TO_UNSIGNED);
                        let divides = name == Some(DIVISION_RESULT);
                        let (op, taint) = (&flat[idx], taint_snapshot.as_ref());
                        let symbolic = symbolic_snapshot.as_ref();
                        if converts {
                            self.shadow_float_to_unsigned(op, taint, symbolic);
                        } else if divides {
                            self.shadow_division_result(op, taint, symbolic);
                        }
                    }
                    self.vary_userop(dispatched, &flat[idx])?;
                    if self.halt_requested {
                        return Ok(InterpExit::Halt);
                    }
                    if let Some(pc) = self.pc_override.take() {
                        self.task_switch_requested = false;
                        return Ok(InterpExit::Branch(pc));
                    }
                    // A userop (a syscall: `kill`, `tgkill`, `rt_sigprocmask`
                    // unblocking, a scheduler hand-over) that leaves a signal
                    // deliverable. Linux delivers it on the way back to user
                    // mode, before the next instruction, wherever this
                    // instruction sits in a translation block. Block ends move
                    // with breakpoints, single steps, instruction budgets and
                    // what the cache already holds, so the block ends at the
                    // instruction boundary instead and the run loop delivers
                    // there on every path. The rest of this instruction's own
                    // p-code still runs.
                    if leave_after.is_none() && self.signals.peek_deliverable().is_some() {
                        leave_after = Some(site);
                    }
                    idx += 1;
                }
            }
        }

        // Trailing instructions that lifted to nothing: reached only by
        // falling out of the block. Past an instruction to stop after they
        // are the next block's.
        if let Some(left) = leave_after
            && let Some(next_pc) = block.entered_at(left, flat.len())
        {
            self.pc = next_pc;
            return Ok(InterpExit::FallThrough(next_pc));
        }
        for &(pc, len) in &starts_at[flat.len()] {
            self.pc = pc;
            self.note_guest_instruction(pc, len);
            self.inst_count = self.inst_count.saturating_add(1);
            if self.observe.insn {
                self.notify_insn(pc);
            }
        }

        Ok(InterpExit::FallThrough(fallthrough))
    }

    /// Run a scalar userop on values wider than the 64 bits [`Self::call_other`]
    /// carries: the rounding of an 80-bit float, or one that only moves bytes.
    /// `false` when the userop is none of these.
    fn scalar_userop(&mut self, userop_id: u32, op: &PcodeOp) -> anyhow::Result<bool> {
        let Some(name) = self.userop_map.get(&userop_id) else {
            return Ok(false);
        };
        let extended_float = op.output.as_ref().filter(|out| out.size == 10);
        let rounded =
            extended_float.filter(|_| matches!(&**name, "roundeven" | "round_to_integral"));
        if rounded.is_none() && !crate::arch::byte_moves::handles(name) {
            return Ok(false);
        }
        let name = name.clone();
        if let Some(out) = rounded {
            let bits = self.float_userop(&name, op)?;
            Evaluator::concrete(&mut self.state, &mut self.solver).write_float_bits(out, bits)?;
        } else {
            crate::arch::byte_moves::run(self, &name, op)?;
        }
        self.metrics.note_userop(&name);
        Ok(true)
    }

    /// The fused multiply-add and round-to-integral userops. A fused operation
    /// of a RISC-V, PowerPC, SPARC or s390x guest is rounded in its direction.
    fn float_userop(&mut self, name: &str, op: &PcodeOp) -> anyhow::Result<u128> {
        let fused = name.starts_with("fused");
        let arm32 = self.arch.name.starts_with("ARM:");
        // An AArch32 fused operation is rounded to nearest; under another
        // FPSCR.RMode the result would be wrong, so say so.
        anyhow::ensure!(
            !(arm32 && fused) || self.read_register_u64("fpscr")? & FPSCR_RMODE == 0,
            "{name}: FPSCR.RMode other than round-to-nearest not implemented"
        );
        let directed = ["RISCV", "PowerPC", "sparc", "s390x"]
            .iter()
            .any(|prefix| self.arch.name.starts_with(prefix));
        let fp_env = if fused && directed {
            self.directed_fp_environment(op.address)?
        } else {
            None
        };
        let mut evaluator = Evaluator::concrete(&mut self.state, &mut self.solver)
            .with_nan_policy(self.arch.nan_policy)
            .with_default_nan(self.arch.default_nan)
            .with_float_arithmetic(self.arch.float_arithmetic);
        evaluator.fp_environment = fp_env;
        evaluator.arm32_nan_order = arm32;
        let result = if fused {
            evaluator.fused_multiply_add(op, name == "fused_multiply_sub")?
        } else {
            evaluator.round_to_integral(op)?
        };
        Ok(result)
    }

    /// `negate_unless_nan(x)`: `-x`, and a NaN unchanged, its sign included.
    /// It is the negation of a fused `-(a * b + c)` or `c - a * b` where the
    /// ISA applies it to numbers only.
    fn negate_unless_nan(op: &PcodeOp, input_vals: &[u64]) -> anyhow::Result<u64> {
        use crate::softfloat::{Format, is_nan, negate};
        let ([_, operand], &[value, ..]) = (op.inputs.as_slice(), input_vals) else {
            anyhow::bail!("negate_unless_nan takes one operand");
        };
        let format = Format::from_size(operand.size)
            .ok_or_else(|| anyhow::anyhow!("negate_unless_nan: no float format for {operand:?}"))?;
        let bits = u128::from(value);
        Ok(if is_nan(format, bits) {
            value
        } else {
            negate(format, bits) as u64
        })
    }

    /// Run a userop (`CALLOTHER`) through the OS layer: a syscall, or a
    /// named userop the environment answers. Its data result is left in
    /// `callother_result`; the control result is applied to the emulator
    /// (`halt_requested`, `pc_override`, `task_switch_requested`).
    pub(crate) fn call_other(
        &mut self,
        userop_id: u32,
        input_vals: &[u64],
        output_size: u32,
        op: &PcodeOp,
    ) -> Result<()> {
        use crate::os::env::HleResult;
        let userop_name = self
            .userop_map
            .get(&userop_id)
            .cloned()
            .unwrap_or_else(|| format!("userop_{userop_id}"));
        tracing::debug!("CallOther: {} (id={})", userop_name, userop_id);
        self.metrics.note_userop(&userop_name);

        // The in-process emulator has no guest handler for this exception.
        // Stop before the lifted indirect branch consumes a userop result.
        if userop_name == "invalidInstructionException" && self.state.system_ram.is_none() {
            return Err(GuestTrap::InvalidInstruction {
                pc: self.current_instruction_pc(),
            }
            .into());
        }
        if userop_name == "x87CheckPending" {
            anyhow::ensure!(
                self.arch.name.starts_with("x86:") && input_vals.is_empty() && output_size == 0,
                "invalid x87 pending-exception userop"
            );
            let status = self.read_register_u64("FPUStatusWord")? as u16;
            if status & 0x80 != 0 {
                return Err(GuestTrap::X87FloatingPoint {
                    pc: self.current_instruction_pc(),
                    status,
                }
                .into());
            }
            return Ok(());
        }
        if matches!(
            userop_name.as_str(),
            "_fxsave" | "_fxsave64" | "_fxrstor" | "_fxrstor64"
        ) {
            anyhow::ensure!(
                input_vals.len() == 1 && output_size == 0,
                "invalid FX state userop"
            );
            return self.fx_state_userop(
                input_vals[0],
                userop_name.starts_with("_fxrstor"),
                userop_name.ends_with("64"),
            );
        }
        self.callother_result = 0;
        self.pending_unanswered_userop = None;
        // Alpha's `callsys` lifts to `v0 = syscall(..); a3 = syscall_error();`.
        // The handler has already set both registers, so these two values are
        // read back from them. `syscall_error` is not a second kernel entry.
        if userop_name == "syscall_error" && self.arch.name.starts_with("21264:") {
            self.callother_result = self.read_register_u64("a3")?;
            return Ok(());
        }
        if crate::arch::kvx::answer_word_count(self, &userop_name, op) {
            return self.settle_unanswered_userop();
        }
        if crate::arch::riscv::answer_vector_configuration(
            self,
            &userop_name,
            input_vals,
            output_size,
        )? {
            return Ok(());
        }
        if let Some(result) = ppc_single_format_userop(&userop_name, input_vals)? {
            self.callother_result = result;
            return Ok(());
        }
        if let Some(result) = saturating_divide_userop(&userop_name, input_vals)? {
            self.callother_result = result;
            return Ok(());
        }
        // Float operations SLEIGH has no operator for, on every ISA alike.
        if let "fused_multiply_add" | "fused_multiply_sub" | "roundeven" | "round_to_integral" =
            userop_name.as_str()
        {
            self.callother_result = self.float_userop(&userop_name, op)? as u64;
            return Ok(());
        }
        if userop_name == DIVISION_RESULT {
            let &[overflow, old, new] = input_vals else {
                bail!("division_result takes the overflow, the old and the new value");
            };
            self.callother_result = if overflow != 0 { old } else { new };
            return Ok(());
        }
        if userop_name == "negate_unless_nan" {
            self.callother_result = Self::negate_unless_nan(op, input_vals)?;
            return Ok(());
        }
        // Pure arithmetic userops declared by the Hexagon SLEIGH spec.
        if matches!(userop_name.as_str(), "min" | "minu") && input_vals.len() >= 2 {
            let width = if output_size >= 8 {
                8
            } else if output_size == 0 {
                4
            } else {
                output_size
            };
            let mask = if width >= 8 {
                u64::MAX
            } else {
                (1u64 << (width * 8)) - 1
            };
            let a = input_vals[0];
            let b = input_vals[1];
            self.callother_result = if userop_name == "minu" {
                a.min(b) & mask
            } else {
                let bits = width * 8;
                let a = if bits >= 64 {
                    a as i64
                } else {
                    let shift = 64 - bits;
                    ((a << shift) as i64) >> shift
                };
                let b = if bits >= 64 {
                    b as i64
                } else {
                    let shift = 64 - bits;
                    ((b << shift) as i64) >> shift
                };
                (a.min(b) as u64) & mask
            };
            return Ok(());
        }
        // Hexagon circular addressing, `circularAdd(Rx, increment, Mu, CSu)`.
        if userop_name == "circularAdd" {
            let (&[rx, increment, modifier, start], Some(width)) =
                (input_vals, op.inputs.get(2).map(|v| v.size))
            else {
                bail!("circularAdd takes a pointer, an increment, Mu and CSu");
            };
            anyhow::ensure!(
                (1..=4).contains(&width),
                "circularAdd: increment of {width} bytes"
            );
            let shift = 32 - width * 8;
            let increment = ((increment as u32) << shift) as i32 >> shift;
            self.callother_result = u64::from(hexagon_circular_add(
                rx as u32,
                increment,
                modifier as u32,
                start as u32,
            ));
            return Ok(());
        }
        // SPARC VIS `faligndata(rs1, rs2, GSR)`.
        if userop_name == "faligndata" {
            let &[first, second, gsr] = input_vals else {
                bail!("faligndata takes two doublewords and GSR");
            };
            self.callother_result = sparc_align_data(first, second, gsr);
            return Ok(());
        }
        // m68k `FMOVE FPn,<integer>` and `FINT`: round by FPCR's RND field
        // (M68000 PRM, FPCR mode control byte), then saturate at the
        // destination width.
        if userop_name == "__m68k_fround" {
            let (Some(source), Some(&mode)) = (op.inputs.get(1), input_vals.get(1)) else {
                bail!("__m68k_fround takes a float and FPCR");
            };
            let fmt = Format::from_size(source.size)
                .ok_or_else(|| anyhow::anyhow!("__m68k_fround: not a float"))?;
            let bits =
                Evaluator::concrete(&mut self.state, &mut self.solver).read_varnode_u128(source)?;
            anyhow::ensure!(
                !crate::softfloat::is_nan(fmt, bits),
                "__m68k_fround: the integer a NaN converts to is not modelled"
            );
            let round = match (mode >> 4) & 3 {
                0 => crate::softfloat::IntegralRound::NearestEven,
                1 => crate::softfloat::IntegralRound::Truncate,
                2 => crate::softfloat::IntegralRound::Floor,
                _ => crate::softfloat::IntegralRound::Ceil,
            };
            let rounded = crate::softfloat::round_integral(fmt, round, bits);
            self.callother_result =
                crate::float_ops::float_trunc(fmt, rounded, output_size, self.arch.trunc_overflow);
            return Ok(());
        }
        // Float to unsigned (RISC-V `FCVT.{WU,LU}`), which p-code has no
        // operator for. Out of range is the architecture's rule.
        if userop_name == FLOAT_TO_UNSIGNED {
            let source = op.inputs.get(1).and_then(|x| Format::from_size(x.size));
            let (Some(source), [bits]) = (source, input_vals) else {
                bail!("float_to_unsigned takes one float");
            };
            anyhow::ensure!(
                self.arch.trunc_overflow == TruncOverflow::SaturateNanMaximum,
                "float_to_unsigned: no out-of-range rule for {}",
                self.arch.name
            );
            self.callother_result = float_trunc_unsigned(source, u128::from(*bits), output_size);
            return Ok(());
        }
        let os = std::sync::Arc::clone(&self.os);
        let syscall_entry = self.is_syscall_entry(&userop_name, input_vals)
            && !(userop_name == "sysenter" && self.state.system_ram.is_some());
        let result = if syscall_entry {
            os.dispatch_hle(self, "syscall").unwrap_or_else(|e| {
                tracing::warn!("syscall dispatch error: {:?}", e);
                // The run goes on as if the call had returned, so the value
                // after it is one nothing answered. Say so.
                self.metrics.note_hle_miss("syscall (dispatch error)");
                HleResult::Continue
            })
        } else {
            let input_sizes: Vec<u32> = op.inputs.iter().skip(1).map(|vn| vn.size).collect();
            os.dispatch_userop_sized(self, &userop_name, input_vals, &input_sizes, output_size)
                .unwrap_or_else(|e| {
                    tracing::warn!("CallOther dispatch error: {:?}", e);
                    // A failed dispatch is swallowed into a no-op: the output
                    // keeps whatever it held, which nothing answered.
                    self.note_unanswered_userop_cause(
                        &userop_name,
                        crate::core::UnansweredUseropCause::HandlerFailed(format!("{e:#}")),
                    );
                    HleResult::Continue
                })
        };
        // SPARC's `t<cc>` lifts to `dest = sw_trap(n); call [dest]`, "falling
        // through by default": the kernel returns to the next instruction, so
        // that is what the trap's result names.
        if syscall_entry && userop_name == "sw_trap" {
            self.callother_result = self.current_instruction_fallthrough();
        }
        if syscall_entry && userop_name == "syscall" && output_size != 0 {
            if let Some(abi) = crate::os::linux::syscall_conv::SyscallAbi::try_for_arch(&self.arch)
            {
                self.callother_result = self.read_register_u64(abi.result)?;
            }
        }
        // Under `UnansweredUseropPolicy::Fail` this stops here, before the
        // caller writes `callother_result` (a `0` nothing computed) to the
        // userop's output varnode.
        self.settle_unanswered_userop()?;
        match result {
            HleResult::Schedule => self.task_switch_requested = true,
            HleResult::Deadlock => {
                self.metrics.exit_reason = Some("guest_deadlock".into());
                self.halt_requested = true;
            }
            HleResult::Halt(code) => {
                self.exit_code = Some(code);
                self.halt_requested = true;
            }
            HleResult::JumpTo(pc) => self.pc_override = Some(pc),
            HleResult::Continue => {}
            // Only an import dispatch answers this; a syscall or userop that
            // did would leave the instruction half-run, so it is an error.
            HleResult::Unimplemented(name) => {
                anyhow::bail!("no handler for `{name}` in {userop_name}")
            }
        }
        Ok(())
    }

    /// Whether this `CALLOTHER` is the guest entering the Linux kernel.
    ///
    /// Most architectures name a dedicated userop ([`is_syscall_userop`]).
    /// Some lift their kernel entry through a general trap instruction and so
    /// only count when the trap is the Linux syscall one: s390x `svc 0` (the
    /// number is in `r1`; `svc N` with N != 0 passes it as the immediate, which
    /// this does not model) and SPARC `ta 0x10` (32-bit) / `ta 0x6d` (64-bit).
    /// Any other `svc`/`ta` stays an unanswered userop.
    ///
    /// [`is_syscall_userop`]: crate::os::env::is_syscall_userop
    pub(crate) fn is_syscall_entry(&self, name: &str, input_vals: &[u64]) -> bool {
        if crate::os::env::is_syscall_userop(name) {
            return true;
        }
        let first = input_vals.first().copied();
        match name {
            // `trap #0` is the Linux entry; the other vectors are not.
            "__m68k_trap" => self.arch.name.starts_with("68000") && first == Some(0),
            "supervisor_call" => self.arch.name.starts_with("s390x") && first == Some(0),
            "sw_trap" => {
                let linux_trap = if self.arch.pointer_size == 8 {
                    0x6d
                } else {
                    0x10
                };
                self.arch.name.starts_with("sparc") && first == Some(linux_trap)
            }
            // SH-3/SH-4 Linux: `trapa #0x10..=0x1f` is a system call (the low
            // nibble says how many arguments the caller set). Lower vectors and
            // the `trapa #0x3x` breakpoint and BUG traps stay unanswered.
            "TrapAlways" => {
                self.arch.name.starts_with("SuperH4:")
                    && first.is_some_and(|vector| (0x10..=0x1f).contains(&vector))
            }
            _ => false,
        }
    }

    /// The expression of input `k` of `op` before it ran, built from all of
    /// its bytes, or `None` when no byte of it is symbolic. Also `None`, and
    /// counted as a shadow truncation, when it cannot be built: its shadow
    /// was cut at 64 bytes, or its wide bytes could not be read.
    fn snapshot_operand_expression(
        &mut self,
        op: &fission_pcode_ir::ir::PcodeOp,
        snapshot: &SymbolicOpSnapshot,
        k: usize,
    ) -> Option<fission_solver::SymExpr> {
        let vn = op.inputs.get(k)?;
        if vn.is_constant {
            return None;
        }
        let nodes = snapshot.shadows.get(k)?;
        if nodes.iter().all(Option::is_none) {
            return None;
        }
        let size = vn.size as usize;
        if size == 0 || nodes.len() != size {
            self.metrics.note_shadow_width_truncation();
            return None;
        }
        let concrete: Vec<u8> = if size <= 8 {
            let value = snapshot.values.get(k).copied().unwrap_or(0);
            crate::pcode::state::encode_u64(value, size, self.state.spaces_layout.big_endian)
                [..size]
                .to_vec()
        } else {
            match snapshot.wide_bytes.get(k).cloned().flatten() {
                Some(bytes) => bytes,
                None => {
                    self.metrics.note_shadow_width_truncation();
                    return None;
                }
            }
        };
        let lead = snapshot.leads.get(k).copied().unwrap_or(0);
        crate::shadow_ops::span_value(self, nodes, &concrete, lead)
            .and_then(|value| value.expr(self))
    }

    /// The write of `float_to_unsigned`'s answer cleared the output's shadow. Give it the
    /// operand's, as a `FLOAT_TRUNC` would.
    fn shadow_float_to_unsigned(
        &mut self,
        op: &PcodeOp,
        taint: Option<&crate::core::TaintOpSnapshot>,
        symbolic: Option<&SymbolicOpSnapshot>,
    ) {
        self.apply_taint_to_op_with_snapshot(op, None, taint);
        if let (Some(snapshot), Some(out), Some(source)) =
            (symbolic, op.output.as_ref(), op.inputs.get(1))
        {
            let expr = self.snapshot_operand_expression(op, snapshot, 1);
            crate::shadow_ops::shadow_unop_values(
                self,
                out.space_id,
                out.offset,
                u64::from(out.size),
                expr,
                u64::from(source.size),
                crate::shadow_ops::SymUnOpKind::FloatTrunc as u32,
            );
        }
    }

    /// The same for `division_result(overflow, old, new)`: `old` or `new`, by `overflow`.
    fn shadow_division_result(
        &mut self,
        op: &PcodeOp,
        taint: Option<&crate::core::TaintOpSnapshot>,
        symbolic: Option<&SymbolicOpSnapshot>,
    ) {
        use fission_solver::SymExpr;
        self.apply_taint_to_op_with_snapshot(op, None, taint);
        let (Some(snapshot), Some(out)) = (symbolic, op.output.as_ref()) else {
            return;
        };
        if !self.snapshot_any_symbolic(snapshot, &[1, 2, 3]) {
            return;
        }
        let operands = [1, 2, 3].map(|k| self.snapshot_operand_value(op, snapshot, k));
        let [Some(overflow), Some(old), Some(new)] = operands else {
            return;
        };
        let bits = u32::from(op.inputs[1].size) * 8;
        let node = self.solver.register_node(SymExpr::Ite {
            cond: Box::new(SymExpr::new_eq(overflow, SymExpr::new_const(0, bits))),
            t: Box::new(new),
            f: Box::new(old),
        });
        for i in 0..u64::from(out.size) {
            self.state
                .set_shadow_memory(out.space_id, out.offset + i, node);
        }
    }

    /// Count a `CALLOTHER` that ran with a symbolic or tainted argument: no shadow model connects
    /// its result to its arguments, so that dependency is gone from here on. Count only.
    /// (`float_to_unsigned` and `division_result` keep their dependency,
    /// [`Self::shadow_float_to_unsigned`], and so does a change of format, [`crate::arch::byte_moves`].)
    ///
    /// Two sources are counted under separate keys. The operands the op names are counted under the
    /// userop's name. A supervisor call (`syscall`, `svc`, ...) names none: its arguments are
    /// registers the p-code never mentions, so those are counted under `"<name> [registers] nr=<number>"` when
    /// any register of the syscall ABI (number and six arguments) carries a shadow, with the raw
    /// syscall number appended. That one is an upper bound: the handler may use fewer than six.
    fn note_callother_shadow_dependency(
        &mut self,
        op: &fission_pcode_ir::ir::PcodeOp,
        symbolic: Option<&SymbolicOpSnapshot>,
        taint: Option<&crate::core::TaintOpSnapshot>,
    ) {
        let arguments: Vec<usize> = (1..op.inputs.len()).collect();
        let named_operands = symbolic.is_some_and(|s| self.snapshot_any_symbolic(s, &arguments))
            || taint.is_some_and(|t| t.any_argument_tainted());
        let id = op.inputs.first().map_or(0, |vn| vn.constant_val as u32);
        let name = self
            .userop_map
            .get(&id)
            .cloned()
            .unwrap_or_else(|| format!("userop_{id}"));
        let keeps_dependency = matches!(&*name, FLOAT_TO_UNSIGNED | DIVISION_RESULT)
            || crate::arch::byte_moves::keeps_shadow(&name);
        if named_operands && !keeps_dependency {
            self.metrics.note_shadow_dependency_dropped(&name);
        }
        if crate::os::env::is_syscall_userop(&name) && self.syscall_registers_shadowed() {
            let number = self.raw_syscall_number();
            self.metrics
                .note_shadow_dependency_dropped(&format!("{name} [registers] nr={number}"));
        }
    }

    /// Whether any register of the syscall ABI holds a shadowed byte.
    fn syscall_registers_shadowed(&mut self) -> bool {
        let Some(abi) = crate::os::linux::syscall_conv::SyscallAbi::try_for_arch(&self.arch) else {
            return false;
        };
        std::iter::once(abi.number)
            .chain(abi.args.iter().copied().take(abi.register_arg_count()))
            .any(|register| {
                self.register_location(register)
                    .map(|(space, offset, size)| {
                        (0..u64::from(size).min(8))
                            .any(|i| self.state.get_shadow_memory(space, offset + i).is_some())
                    })
                    .unwrap_or(false)
            })
    }

    /// The condition of the CBRANCH `op` as a node, when it carries a shadow.
    ///
    /// Symbolic: one bit, true when any byte of the condition is nonzero, as
    /// the branch itself reads it. Taint (no `snapshot`): the label set on its
    /// first byte.
    fn branch_condition_node(
        &mut self,
        op: &fission_pcode_ir::ir::PcodeOp,
        snapshot: Option<&SymbolicOpSnapshot>,
    ) -> Option<u32> {
        let condition = op.inputs.get(1).filter(|vn| !vn.is_constant)?;
        let Some(snapshot) = snapshot else {
            return self
                .state
                .get_shadow_memory(condition.space_id, condition.offset);
        };
        let value = self.snapshot_operand_expression(op, snapshot, 1)?;
        let holds = crate::shadow_ops::is_nonzero(value);
        Some(self.solver.register_node(holds))
    }

    /// Whether any byte of the inputs `ks` was symbolic before the op.
    fn snapshot_any_symbolic(&self, snapshot: &SymbolicOpSnapshot, ks: &[usize]) -> bool {
        ks.iter().any(|&k| {
            snapshot
                .shadows
                .get(k)
                .is_some_and(|bytes| bytes.iter().any(Option::is_some))
        })
    }

    /// Input `k`'s whole value before the op as an expression of its own
    /// width: its symbolic expression, or its concrete value as a constant
    /// (one wider than eight bytes from its bytes as they were). `None` when
    /// it cannot be had (a symbolic operand with no expression, a wide
    /// constant varnode).
    fn snapshot_operand_value(
        &mut self,
        op: &fission_pcode_ir::ir::PcodeOp,
        snapshot: &SymbolicOpSnapshot,
        k: usize,
    ) -> Option<fission_solver::SymExpr> {
        use fission_solver::SymExpr;
        if self.snapshot_any_symbolic(snapshot, &[k]) {
            return self.snapshot_operand_expression(op, snapshot, k);
        }
        let vn = op.inputs.get(k)?;
        let size = vn.size as usize;
        let bits = (size * 8) as u32;
        if size == 0 {
            return None;
        }
        if size <= 8 {
            let value = snapshot.values.get(k).copied().unwrap_or(0);
            return Some(SymExpr::new_const(value, bits));
        }
        let mut bytes = snapshot.wide_bytes.get(k).cloned().flatten()?;
        if self.state.spaces_layout.big_endian {
            bytes.reverse();
        }
        SymExpr::new_bv_from_le_bytes(&bytes, bits)
    }

    /// The output expression of an op built whole from its operands' (a slice,
    /// a join, a carry or borrow, `PTRADD`), or `None` when it is concrete.
    fn composed_expression(
        &mut self,
        op: &fission_pcode_ir::ir::PcodeOp,
        snapshot: &SymbolicOpSnapshot,
    ) -> Option<fission_solver::SymExpr> {
        use fission_solver::SymExpr;
        let out = op.output.as_ref()?;
        let out_bits = u32::from(out.size).checked_mul(8)?;
        if out_bits == 0 || out.size > 8 {
            if op
                .inputs
                .iter()
                .zip(&snapshot.shadows)
                .any(|(vn, nodes)| !vn.is_constant && nodes.iter().any(Option::is_some))
            {
                self.metrics.note_shadow_width_truncation();
            }
            return None;
        }
        match op.opcode {
            PcodeOpcode::SubPiece => {
                let input = self.snapshot_operand_expression(op, snapshot, 0)?;
                let input_bits = input.get_bit_width();
                let lsb = u32::try_from(snapshot.values.get(1).copied().unwrap_or(0))
                    .ok()?
                    .checked_mul(8)?;
                if lsb >= input_bits {
                    return None;
                }
                let needed = lsb.checked_add(out_bits)?;
                let input = if needed > input_bits {
                    SymExpr::Concat(
                        Box::new(SymExpr::new_const(0, needed - input_bits)),
                        Box::new(input),
                    )
                } else {
                    input
                };
                Some(SymExpr::Extract {
                    expr: Box::new(input),
                    lsb,
                    size: out_bits,
                })
            }
            PcodeOpcode::IntCarry
            | PcodeOpcode::IntSCarry
            | PcodeOpcode::IntSBorrow
            | PcodeOpcode::BoolAnd
            | PcodeOpcode::BoolOr
            | PcodeOpcode::BoolXor => {
                if !self.snapshot_any_symbolic(snapshot, &[0, 1]) {
                    return None;
                }
                let a = self.snapshot_operand_value(op, snapshot, 0)?;
                let b = self.snapshot_operand_value(op, snapshot, 1)?;
                Some(crate::shadow_ops::one_bit_expression(op.opcode, a, b))
            }
            PcodeOpcode::PtrAdd => {
                if !self.snapshot_any_symbolic(snapshot, &[0, 1, 2]) {
                    return None;
                }
                let mut operand = |k| {
                    let value = self.snapshot_operand_value(op, snapshot, k)?;
                    Some(crate::shadow_ops::resize_expression(value, out_bits))
                };
                let (base, index, element) = (operand(0)?, operand(1)?, operand(2)?);
                let offset = SymExpr::Mul(Box::new(index), Box::new(element));
                Some(SymExpr::new_add(base, offset))
            }
            PcodeOpcode::Piece => {
                let high = self.snapshot_operand_expression(op, snapshot, 0);
                let low = self.snapshot_operand_expression(op, snapshot, 1);
                if high.is_none() && low.is_none() {
                    return None;
                }
                let operand = |k: usize, expr: Option<SymExpr>| {
                    expr.unwrap_or_else(|| {
                        let bits = op.inputs.get(k).map_or(8, |vn| u32::from(vn.size) * 8);
                        SymExpr::new_const(snapshot.values.get(k).copied().unwrap_or(0), bits)
                    })
                };
                Some(SymExpr::Concat(
                    Box::new(operand(0, high)),
                    Box::new(operand(1, low)),
                ))
            }
            _ => None,
        }
    }

    /// The inputs of `op` as they were before it ran: concrete values and
    /// per-byte shadow nodes.
    fn snapshot_symbolic_op(&mut self, op: &fission_pcode_ir::ir::PcodeOp) -> SymbolicOpSnapshot {
        let values: Vec<u64> = op.inputs.iter().map(|vn| self.varnode_value(vn)).collect();
        let shadows: Vec<Vec<Option<u32>>> = op
            .inputs
            .iter()
            .map(|vn| {
                if vn.is_constant {
                    return Vec::new();
                }
                // A branch's destination is an operand too, and it can be
                // one of the last addresses.
                (0..u64::from(vn.size).min(64))
                    .map(|i| vn.offset.wrapping_add(i))
                    .map(|at| self.state.get_shadow_memory(vn.space_id, at))
                    .collect()
            })
            .collect();
        let store_plan = if op.opcode == PcodeOpcode::Store && op.inputs.len() >= 3 {
            // The pointer's whole value, not byte 0's node: byte 0 can hold
            // a slice.
            let ptr = &op.inputs[1];
            let addr_node = (!ptr.is_constant)
                .then(|| {
                    crate::shadow_ops::operand_node(
                        self,
                        ptr.space_id,
                        ptr.offset,
                        ptr.size as usize,
                    )
                })
                .flatten();
            let value_vn = &op.inputs[2];
            let value = if value_vn.is_constant {
                crate::shadow_ops::StoreValue::Constant(value_vn.constant_val as u64)
            } else {
                crate::shadow_ops::StoreValue::Varnode {
                    space_id: value_vn.space_id,
                    offset: value_vn.offset,
                }
            };
            crate::shadow_ops::plan_symbolic_address_store(
                self,
                op.inputs[0].constant_val as u64,
                values.get(1).copied().unwrap_or(0),
                u64::from(value_vn.size),
                value,
                addr_node,
            )
        } else {
            None
        };
        // Where each input's first byte sits in the run of bytes sharing its
        // node, read before the step: the concrete write clears the output's
        // shadow, which can be the bytes just before an input (`EAX =
        // zext(AH)` clears AL).
        let leads = op
            .inputs
            .iter()
            .zip(&shadows)
            .map(|(vn, bytes)| {
                if vn.is_constant {
                    0
                } else {
                    crate::shadow_ops::shadow_run_lead(
                        self,
                        vn.space_id,
                        vn.offset,
                        bytes.first().copied().flatten(),
                    )
                }
            })
            .collect();
        // The run of a wide value right after each byte range this op
        // writes, with where it sits now (see `apply_symbolic_shadow_to_op`).
        let mut runs_after = Vec::new();
        if let Some(out) = op.output.as_ref().filter(|o| !o.is_constant) {
            runs_after.extend(crate::shadow_ops::watch_run_after_write(
                self,
                out.space_id,
                out.offset,
                u64::from(out.size),
            ));
        }
        if op.opcode == PcodeOpcode::Store && op.inputs.len() >= 3 {
            let mem_sp = op.inputs[0].constant_val as u64;
            let size = u64::from(op.inputs[2].size);
            let concrete = values.get(1).copied().unwrap_or(0);
            let targets = store_plan
                .as_ref()
                .map_or_else(|| vec![concrete], |plan| plan.targets.clone());
            for target in targets {
                runs_after.extend(crate::shadow_ops::watch_run_after_write(
                    self, mem_sp, target, size,
                ));
            }
        }
        // The bytes of each input wider than `values` holds, when the op
        // reads anything symbolic: the output can overwrite them
        // (`pxor xmm1, xmm0` writes its concrete operand).
        let any_symbolic = shadows.iter().flatten().any(Option::is_some);
        let wide_bytes = op
            .inputs
            .iter()
            .map(|vn| {
                (any_symbolic
                    && !vn.is_constant
                    && vn.size > 8
                    && u64::from(vn.size) <= crate::shadow_ops::MAX_OPERAND_BYTES)
                    .then(|| {
                        self.state
                            .read_space_readonly(vn.space_id, vn.offset, vn.size as usize)
                            .ok()
                    })
                    .flatten()
            })
            .collect();
        SymbolicOpSnapshot {
            values,
            wide_bytes,
            shadows,
            leads,
            store_plan,
            runs_after,
        }
    }

    /// Propagate symbolic expressions through `op`, which has just run.
    ///
    /// The concrete step has already written the output, and a concrete
    /// write clears the shadow it covers. So an op that reads what it writes
    /// (`ZEXT RAX <- EAX`, `EAX = EAX + 1`) would read its own cleared
    /// output as its input: the expression was lost at the first in-place
    /// op and no branch after it was symbolic. The inputs are read from
    /// `snapshot`, taken before the step, instead: their concrete values,
    /// and the shadow of any input bytes the output overwrote, put back
    /// before the expression is built (the output's shadow is then set or
    /// cleared byte by byte, as always).
    pub(crate) fn apply_symbolic_shadow_to_op(
        &mut self,
        op: &fission_pcode_ir::ir::PcodeOp,
        snapshot: &SymbolicOpSnapshot,
    ) {
        self.apply_symbolic_shadow_to_outputs(op, snapshot);
        // A byte's slice is read from its place in its run, which counts
        // back over the bytes just written: a run right after a write
        // (`AH` after `mov al, 5`) that the write moved gets the slices it
        // had.
        for &run in &snapshot.runs_after {
            crate::shadow_ops::fix_run_after_write(self, run);
        }
    }

    fn apply_symbolic_shadow_to_outputs(
        &mut self,
        op: &fission_pcode_ir::ir::PcodeOp,
        snapshot: &SymbolicOpSnapshot,
    ) {
        use crate::shadow_ops::{
            SymBinOpKind, SymUnOpKind, apply_shadow_copy_from_snapshot, shadow_binop_values,
            shadow_load, shadow_store, shadow_unop_values,
        };

        // Copy / Cast / IntZExt / IntSExt already captured per-byte input shadows in
        // `snapshot`; apply directly from the snapshot before the in-place restore loop
        // so overlaps, >64B truncations, and defined input widths match JIT identically.
        // A widening writes the widened value: its whole expression, at the
        // output's width, on every output byte. Repeating the narrow input's
        // node on the upper bytes would read back (LOAD, SUBPIECE) as copies
        // of the input, not as its zero or sign extension.
        if matches!(op.opcode, PcodeOpcode::IntZExt | PcodeOpcode::IntSExt) {
            let Some(out) = op.output.as_ref().filter(|o| !o.is_constant) else {
                return;
            };
            let out_size = (out.size as usize).min(crate::shadow_ops::MAX_SHADOW_BYTES);
            // A vector-width input: its bytes carry across one by one into the
            // low bytes (as a vector LOAD does) and the rest of the output is
            // concrete, which is exact for a zero extension.
            if let Some(in0) = op
                .inputs
                .first()
                .filter(|vn| !vn.is_constant && vn.size > 8)
            {
                let bytes = snapshot.shadows.first().map(Vec::as_slice).unwrap_or(&[]);
                if op.opcode == PcodeOpcode::IntSExt && bytes.iter().any(Option::is_some) {
                    self.metrics.note_shadow_width_truncation();
                }
                let nodes: Vec<Option<u32>> = (0..out_size)
                    .map(|i| {
                        (op.opcode == PcodeOpcode::IntZExt && i < in0.size as usize)
                            .then(|| bytes.get(i).copied().flatten())
                            .flatten()
                    })
                    .collect();
                let lead = snapshot.leads.first().copied().unwrap_or(0);
                crate::shadow_ops::carry_shadow_bytes(self, out.space_id, out.offset, &nodes, lead);
                return;
            }
            let input = self.snapshot_operand_expression(op, snapshot, 0);
            // Up to eight bytes carry the expression; wider outputs (a
            // widening into a vector register) keep it on their low eight
            // bytes and leave the rest concrete: exact for a zero extension,
            // a lost dependency (not a wrong value) for a sign extension.
            let wide_bytes = out_size.min(8);
            let widened = input.map(|input| {
                let bits = (wide_bytes * 8) as u32;
                let input_bits = input.get_bit_width();
                if input_bits >= bits {
                    crate::shadow_ops::resize_expression(input, bits)
                } else if op.opcode == PcodeOpcode::IntZExt {
                    fission_solver::SymExpr::Concat(
                        Box::new(fission_solver::SymExpr::new_const(0, bits - input_bits)),
                        Box::new(input),
                    )
                } else {
                    // Sign extension: put the input in the high bits, then
                    // shift it back down arithmetically.
                    fission_solver::SymExpr::Ashr(
                        Box::new(fission_solver::SymExpr::Concat(
                            Box::new(input),
                            Box::new(fission_solver::SymExpr::new_const(0, bits - input_bits)),
                        )),
                        Box::new(fission_solver::SymExpr::new_const(
                            u64::from(bits - input_bits),
                            bits,
                        )),
                    )
                }
            });
            if out_size > 8 && op.opcode == PcodeOpcode::IntSExt && widened.is_some() {
                self.metrics.note_shadow_width_truncation();
            }
            let node = widened.map(|expr| self.solver.register_node(expr));
            for i in 0..out_size {
                let at = out.offset + i as u64;
                match node {
                    Some(node) if i < wide_bytes => {
                        self.state.set_shadow_memory(out.space_id, at, node)
                    }
                    _ => self.state.clear_shadow_memory(out.space_id, at),
                }
            }
            return;
        }

        if matches!(op.opcode, PcodeOpcode::Copy | PcodeOpcode::Cast) {
            if let Some(out) = op.output.as_ref().filter(|o| !o.is_constant)
                && let Some(in0) = op.inputs.first()
            {
                let src_snap = (!in0.is_constant)
                    .then(|| snapshot.shadows.first().map(Vec::as_slice))
                    .flatten();
                apply_shadow_copy_from_snapshot(
                    self,
                    out.space_id,
                    out.offset,
                    u64::from(out.size),
                    src_snap,
                    u64::from(in0.size),
                    snapshot.leads.first().copied().unwrap_or(0),
                );
            }
            return;
        }

        if let Some(out) = op.output.as_ref().filter(|o| !o.is_constant) {
            let out_end = out.offset + u64::from(out.size);
            for (vn, shadow) in op.inputs.iter().zip(&snapshot.shadows) {
                if vn.is_constant || vn.space_id != out.space_id {
                    continue;
                }
                for (i, node) in shadow.iter().enumerate() {
                    let at = vn.offset + i as u64;
                    if at < out.offset || at >= out_end {
                        continue;
                    }
                    match node {
                        Some(node) => self.state.set_shadow_memory(vn.space_id, at, *node),
                        None => self.state.clear_shadow_memory(vn.space_id, at),
                    }
                }
            }
        }
        let value = |k: usize| snapshot.values.get(k).copied().unwrap_or(0);

        // SubPiece/Piece take a slice of a value and join two values. The
        // output's expression is that slice (`Extract`) or that join
        // (`Concat`) of the inputs' expressions: a byte of the input's shadow
        // can be its whole value, so moving shadow bytes across would give
        // the output the wrong value. The carries, borrows, booleans and
        // `PTRADD` are built whole the same way.
        if matches!(
            op.opcode,
            PcodeOpcode::SubPiece
                | PcodeOpcode::Piece
                | PcodeOpcode::IntCarry
                | PcodeOpcode::IntSCarry
                | PcodeOpcode::IntSBorrow
                | PcodeOpcode::BoolAnd
                | PcodeOpcode::BoolOr
                | PcodeOpcode::BoolXor
                | PcodeOpcode::PtrAdd
        ) {
            let Some(out) = op.output.as_ref().filter(|o| !o.is_constant) else {
                return;
            };
            let out_size = (out.size as usize).min(crate::shadow_ops::MAX_SHADOW_BYTES);
            let expr = self.composed_expression(op, snapshot);
            match expr.map(|expr| self.solver.register_node(expr)) {
                Some(node) => {
                    for i in 0..out_size {
                        self.state
                            .set_shadow_memory(out.space_id, out.offset + i as u64, node);
                    }
                }
                None => {
                    for i in 0..out_size {
                        self.state
                            .clear_shadow_memory(out.space_id, out.offset + i as u64);
                    }
                }
            }
            return;
        }

        match op.opcode {
            PcodeOpcode::Load => {
                if let Some(out) = &op.output {
                    if !out.is_constant && op.inputs.len() >= 2 {
                        let space_id = op.inputs[0].constant_val as u64;
                        let in1 = &op.inputs[1];
                        let addr = value(1);
                        let addr_node = self
                            .snapshot_operand_expression(op, snapshot, 1)
                            .map(|expr| self.solver.register_node(expr));
                        shadow_load(
                            self,
                            out.space_id,
                            out.offset,
                            out.size as u64,
                            space_id,
                            addr,
                            if in1.is_constant { 0 } else { in1.space_id },
                            if in1.is_constant { 0 } else { in1.offset },
                            in1.size as u64,
                            addr_node,
                        );
                    }
                }
            }
            PcodeOpcode::Store => {
                if op.inputs.len() >= 3 {
                    let space_id = op.inputs[0].constant_val as u64;
                    let in1 = &op.inputs[1];
                    let in2 = &op.inputs[2];
                    let addr = value(1);
                    // The callback's order (the JIT's): space, address,
                    // size, then the value's varnode, then the pointer's.
                    shadow_store(
                        self,
                        space_id,
                        addr,
                        in2.size as u64,
                        if in2.is_constant { 0 } else { in2.space_id },
                        if in2.is_constant { 0 } else { in2.offset },
                        if in1.is_constant { 0 } else { in1.space_id },
                        if in1.is_constant { 0 } else { in1.offset },
                        in1.size as u64,
                        snapshot.store_plan.as_ref(),
                    );
                }
            }
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntXor
            | PcodeOpcode::IntLeft
            | PcodeOpcode::IntRight
            | PcodeOpcode::IntSRight
            | PcodeOpcode::IntDiv
            | PcodeOpcode::IntSDiv
            | PcodeOpcode::IntRem
            | PcodeOpcode::IntSRem
            | PcodeOpcode::IntEqual
            | PcodeOpcode::IntNotEqual
            | PcodeOpcode::IntLess
            | PcodeOpcode::IntLessEqual
            | PcodeOpcode::IntSLess
            | PcodeOpcode::IntSLessEqual
            | PcodeOpcode::FloatAdd
            | PcodeOpcode::FloatSub
            | PcodeOpcode::FloatMult
            | PcodeOpcode::FloatDiv
            | PcodeOpcode::FloatEqual
            | PcodeOpcode::FloatNotEqual
            | PcodeOpcode::FloatLess
            | PcodeOpcode::FloatLessEqual
            | PcodeOpcode::PtrSub => {
                if let Some(out) = &op.output {
                    if !out.is_constant && op.inputs.len() >= 2 {
                        let in0 = &op.inputs[0];
                        let in1 = &op.inputs[1];
                        let a_val = value(0);
                        let b_val = value(1);
                        let kind = match op.opcode {
                            PcodeOpcode::IntAdd => SymBinOpKind::Add as u32,
                            PcodeOpcode::IntSub => SymBinOpKind::Sub as u32,
                            PcodeOpcode::IntMult => SymBinOpKind::Mul as u32,
                            PcodeOpcode::IntAnd => SymBinOpKind::And as u32,
                            PcodeOpcode::IntOr => SymBinOpKind::Or as u32,
                            PcodeOpcode::IntXor => SymBinOpKind::Xor as u32,
                            PcodeOpcode::IntLeft => SymBinOpKind::Shl as u32,
                            PcodeOpcode::IntRight => SymBinOpKind::Lshr as u32,
                            PcodeOpcode::IntSRight => SymBinOpKind::Ashr as u32,
                            PcodeOpcode::IntDiv => SymBinOpKind::Udiv as u32,
                            PcodeOpcode::IntSDiv => SymBinOpKind::Sdiv as u32,
                            PcodeOpcode::IntRem => SymBinOpKind::Urem as u32,
                            PcodeOpcode::IntSRem => SymBinOpKind::Srem as u32,
                            PcodeOpcode::IntEqual => SymBinOpKind::Eq as u32,
                            PcodeOpcode::IntNotEqual => SymBinOpKind::Neq as u32,
                            PcodeOpcode::IntLess => SymBinOpKind::Ult as u32,
                            PcodeOpcode::IntLessEqual => SymBinOpKind::Ule as u32,
                            PcodeOpcode::IntSLess => SymBinOpKind::Slt as u32,
                            PcodeOpcode::IntSLessEqual => SymBinOpKind::Sle as u32,
                            PcodeOpcode::FloatAdd => SymBinOpKind::FloatAdd as u32,
                            PcodeOpcode::FloatSub => SymBinOpKind::FloatSub as u32,
                            PcodeOpcode::FloatMult => SymBinOpKind::FloatMul as u32,
                            PcodeOpcode::FloatDiv => SymBinOpKind::FloatDiv as u32,
                            PcodeOpcode::FloatEqual => SymBinOpKind::FloatEq as u32,
                            PcodeOpcode::FloatNotEqual => SymBinOpKind::FloatNeq as u32,
                            PcodeOpcode::FloatLess => SymBinOpKind::FloatLt as u32,
                            PcodeOpcode::FloatLessEqual => SymBinOpKind::FloatLe as u32,
                            // A field offset into a structure: an addition.
                            PcodeOpcode::PtrSub => SymBinOpKind::Add as u32,
                            _ => unreachable!(),
                        };
                        // Each operand's whole value, built from all of its
                        // bytes as they were before the op: byte 0's node
                        // alone can be a slice, or concrete while another
                        // byte is symbolic.
                        let (a_expr, b_expr) = if self.snapshot_any_symbolic(snapshot, &[0, 1]) {
                            (
                                self.snapshot_operand_value(op, snapshot, 0),
                                self.snapshot_operand_value(op, snapshot, 1),
                            )
                        } else {
                            (None, None)
                        };
                        shadow_binop_values(
                            self,
                            out.space_id,
                            out.offset,
                            out.size as u64,
                            a_expr,
                            a_val,
                            u64::from(in0.size),
                            b_expr,
                            b_val,
                            u64::from(in1.size),
                            kind,
                        );
                    }
                }
            }
            PcodeOpcode::IntNegate
            | PcodeOpcode::Int2Comp
            | PcodeOpcode::BoolNegate
            | PcodeOpcode::PopCount
            | PcodeOpcode::LzCount
            | PcodeOpcode::FloatNeg
            | PcodeOpcode::FloatAbs
            | PcodeOpcode::FloatSqrt
            | PcodeOpcode::FloatNan
            | PcodeOpcode::FloatCeil
            | PcodeOpcode::FloatFloor
            | PcodeOpcode::FloatRound
            | PcodeOpcode::FloatTrunc
            | PcodeOpcode::FloatInt2Float
            | PcodeOpcode::FloatFloat2Float => {
                if let Some(out) = &op.output {
                    if !out.is_constant && !op.inputs.is_empty() {
                        let in0 = &op.inputs[0];
                        let kind = match op.opcode {
                            PcodeOpcode::IntNegate => SymUnOpKind::Not as u32,
                            PcodeOpcode::Int2Comp => SymUnOpKind::Neg as u32,
                            PcodeOpcode::BoolNegate => SymUnOpKind::BoolNot as u32,
                            PcodeOpcode::PopCount => SymUnOpKind::PopCount as u32,
                            PcodeOpcode::LzCount => SymUnOpKind::LzCount as u32,
                            PcodeOpcode::FloatNeg => SymUnOpKind::FloatNeg as u32,
                            PcodeOpcode::FloatAbs => SymUnOpKind::FloatAbs as u32,
                            PcodeOpcode::FloatSqrt => SymUnOpKind::FloatSqrt as u32,
                            PcodeOpcode::FloatNan => SymUnOpKind::FloatNan as u32,
                            // No float theory for these: a fresh float-sorted
                            // leaf, so a branch on the result is still symbolic.
                            PcodeOpcode::FloatCeil => SymUnOpKind::FloatCeil as u32,
                            PcodeOpcode::FloatFloor => SymUnOpKind::FloatFloor as u32,
                            PcodeOpcode::FloatRound => SymUnOpKind::FloatRound as u32,
                            PcodeOpcode::FloatTrunc => SymUnOpKind::FloatTrunc as u32,
                            PcodeOpcode::FloatInt2Float => SymUnOpKind::FloatInt2Float as u32,
                            PcodeOpcode::FloatFloat2Float => SymUnOpKind::FloatFloat2Float as u32,
                            _ => unreachable!(),
                        };
                        let a_expr = self.snapshot_operand_expression(op, snapshot, 0);
                        shadow_unop_values(
                            self,
                            out.space_id,
                            out.offset,
                            out.size as u64,
                            a_expr,
                            u64::from(in0.size),
                            kind,
                        );
                    }
                }
            }
            // An op with no symbolic model ends with no expression on its
            // output. Its concrete write cleared that shadow, but the restore
            // above may have put an input's back on bytes the op overwrote
            // (`EAX = INT_LEFT EAX, 1` would keep the old `EAX`'s
            // expression), so clear it again. A dependency that ends here is
            // counted (a CALLOTHER's by `note_callother_shadow_dependency`).
            _ => {
                if let Some(out) = op.output.as_ref().filter(|o| !o.is_constant) {
                    let inputs: Vec<usize> = (0..op.inputs.len()).collect();
                    if op.opcode != PcodeOpcode::CallOther
                        && self.snapshot_any_symbolic(snapshot, &inputs)
                    {
                        let name = format!("{:?}", op.opcode);
                        self.metrics.note_shadow_dependency_dropped(&name);
                    }
                    for i in 0..u64::from(out.size).min(64) {
                        self.state.clear_shadow_memory(out.space_id, out.offset + i);
                    }
                }
            }
        }
    }
}

/// What [`Emulator::apply_symbolic_shadow_to_op`] needs of an op's inputs
/// from before the op ran.
pub(crate) struct SymbolicOpSnapshot {
    values: Vec<u64>,
    /// The concrete bytes of each input wider than eight bytes, as stored,
    /// when the op reads a symbolic byte (`None` otherwise).
    wide_bytes: Vec<Option<Vec<u8>>>,
    shadows: Vec<Vec<Option<u32>>>,
    /// Each input's run lead (see `shadow_ops::shadow_run_lead`), before
    /// the op ran.
    leads: Vec<usize>,
    /// The run of a wide value right after each byte range the op writes,
    /// with where it sat before the write.
    runs_after: Vec<crate::shadow_ops::RunAfterWrite>,
    /// A STORE through a symbolic pointer, planned before the write.
    store_plan: Option<crate::shadow_ops::SymbolicStorePlan>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::ArchInfo;
    use crate::core::Emulator;
    use crate::os::{HleResult, LinuxEnv, OsEnvironment};
    use crate::pcode::state::MachineState;
    use fission_loader::loader::LoadedBinary;
    use fission_sleigh::runtime::RuntimeSleighFrontend;
    use std::path::PathBuf;

    fn test_emulator() -> Emulator {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_static_printf_malloc.elf");
        let binary = LoadedBinary::from_file(&path).expect("load test ELF");
        let mut state = MachineState::new();
        crate::os::linux::loader::load_elf(&mut state, &binary).expect("load ELF");
        let load_spec = binary.load_spec().expect("load spec").clone();
        let sleigh = RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(&load_spec)
            .expect("frontend")
            .into_iter()
            .next()
            .expect("frontend candidate");
        let arch = ArchInfo::from_language_id(load_spec.pair.language_id.as_str(), Some(&binary))
            .expect("architecture");
        Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new())).expect("emulator")
    }

    fn constant(value: i64, size: u32) -> Varnode {
        Varnode {
            space_id: 0,
            offset: value as u64,
            size,
            is_constant: true,
            constant_val: value,
        }
    }

    fn register(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: 4,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    struct JumpToEnv;

    impl OsEnvironment for JumpToEnv {
        fn patch_imports(&self, _state: &mut MachineState, _binary: &LoadedBinary) -> Result<()> {
            Ok(())
        }

        fn resolve_stub(&self, _binary: &LoadedBinary, _magic_addr: u64) -> Option<String> {
            None
        }

        fn dispatch_hle(&self, _emu: &mut Emulator, _func_name: &str) -> Result<HleResult> {
            Ok(HleResult::Continue)
        }

        fn dispatch_userop(
            &self,
            _emu: &mut Emulator,
            _userop_name: &str,
            _input_vals: &[u64],
            _output_size: u32,
        ) -> Result<HleResult> {
            Ok(HleResult::JumpTo(0x2000))
        }
    }

    #[test]
    fn interpreter_writes_callother_data_result_not_control_result() {
        let mut emu = test_emulator();
        let userop_id = 0xD00D;
        emu.userop_map.insert(userop_id, "segment_fs".to_string());
        emu.fs_base = 0x7FFF_0000_0000;

        let insns = [GuestInsn {
            pc: 0x1000,
            len: 4,
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::CallOther,
                address: 0x1000,
                output: Some(register(0, 8)),
                inputs: vec![constant(userop_id as i64, 4), constant(0x2A, 8)],
                asm_mnemonic: Some("CALLOTHER".to_string()),
            }],
        }];

        let exit = emu
            .interpret_translation_block(&insns)
            .expect("interpret CallOther");
        assert!(matches!(exit, InterpExit::FallThrough(0x1004)));
        let value = emu
            .state
            .read_space(emu.state.register_space(), 0, 8)
            .expect("read result");
        assert_eq!(
            u64::from_le_bytes(value.try_into().unwrap()),
            emu.fs_base + 0x2A
        );
    }

    /// An environment with no answer for any userop: it takes the trait's
    /// default `dispatch_userop`.
    struct NoAnswerEnv;

    impl OsEnvironment for NoAnswerEnv {
        fn patch_imports(&self, _state: &mut MachineState, _binary: &LoadedBinary) -> Result<()> {
            Ok(())
        }

        fn resolve_stub(&self, _binary: &LoadedBinary, _magic_addr: u64) -> Option<String> {
            None
        }

        fn dispatch_hle(&self, _emu: &mut Emulator, _func_name: &str) -> Result<HleResult> {
            Ok(HleResult::Continue)
        }
    }

    /// An environment whose userop handler exists and errors.
    struct HandlerFailsEnv;

    impl OsEnvironment for HandlerFailsEnv {
        fn patch_imports(&self, _state: &mut MachineState, _binary: &LoadedBinary) -> Result<()> {
            Ok(())
        }

        fn resolve_stub(&self, _binary: &LoadedBinary, _magic_addr: u64) -> Option<String> {
            None
        }

        fn dispatch_hle(&self, _emu: &mut Emulator, _func_name: &str) -> Result<HleResult> {
            Ok(HleResult::Continue)
        }

        fn dispatch_userop(
            &self,
            _emu: &mut Emulator,
            _userop_name: &str,
            _input_vals: &[u64],
            _output_size: u32,
        ) -> Result<HleResult> {
            anyhow::bail!("handler could not decide")
        }
    }

    /// One `CALLOTHER` of `userop_id` that writes `register(0, 8)`, or writes
    /// nothing when `with_output` is false.
    fn callother_insn(userop_id: u32, with_output: bool) -> [GuestInsn; 1] {
        [GuestInsn {
            pc: 0x1000,
            len: 4,
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::CallOther,
                address: 0x1000,
                output: with_output.then(|| register(0, 8)),
                inputs: vec![constant(i64::from(userop_id), 4)],
                asm_mnemonic: Some("CALLOTHER".to_string()),
            }],
        }]
    }

    const SENTINEL: u64 = 0xFEED_FACE_CAFE_BEEF;

    fn seed_output(emu: &mut Emulator) {
        let space = emu.state.register_space();
        emu.state
            .write_space(space, 0, &SENTINEL.to_le_bytes())
            .expect("seed output register");
    }

    fn read_output(emu: &mut Emulator) -> u64 {
        let space = emu.state.register_space();
        let bytes = emu.state.read_space(space, 0, 8).expect("read output");
        u64::from_le_bytes(bytes.try_into().unwrap())
    }

    /// `CALLOTHER` of `userop_id` reading `register(0x40, 8)` into `register(0, 8)`.
    fn callother_with_argument(userop_id: u32) -> [GuestInsn; 1] {
        let mut insn = callother_insn(userop_id, true);
        insn[0].ops[0].inputs.push(register(0x40, 8));
        insn
    }

    /// Run the argument-reading `CALLOTHER` under `mode` with the argument shadowed or not, and
    /// return the emulator and whether the output still has a shadow.
    fn run_callother_with_shadowed_argument(
        mode: crate::observe::ShadowMode,
        shadowed: bool,
    ) -> (Emulator, bool) {
        let mut emu = test_emulator();
        emu.os = std::sync::Arc::new(NoAnswerEnv);
        emu.userop_map.insert(0xD20, "mystery_op".to_string());
        emu.set_unanswered_userop_policy(crate::core::UnansweredUseropPolicy::ContinueAsZero);
        emu.set_shadow_mode(mode);
        let reg = emu.state.register_space();
        if shadowed {
            let node = emu.solver.register_var("arg".to_string(), 64);
            for i in 0..8 {
                emu.state.set_shadow_memory(reg, 0x40 + i, node);
            }
        }
        emu.interpret_translation_block(&callother_with_argument(0xD20))
            .expect("legacy policy runs on");
        let output_shadowed = (0..8).any(|i| emu.state.get_shadow_memory(reg, i).is_some());
        (emu, output_shadowed)
    }

    /// A userop with no shadow model severs the argument's symbolic dependency: its concrete
    /// answer is written and the output carries no expression. The run counts it.
    #[test]
    fn callother_with_a_symbolic_argument_is_counted_as_a_dropped_dependency() {
        let (emu, output_shadowed) =
            run_callother_with_shadowed_argument(crate::observe::ShadowMode::Symbolic, true);
        assert!(!output_shadowed, "the dependency really is gone");
        assert_eq!(
            emu.metrics.shadow_dependencies_dropped.get("mystery_op"),
            Some(&1)
        );
    }

    /// Same for taint: the userop's output is untainted although its argument was tainted.
    #[test]
    fn callother_with_a_tainted_argument_is_counted_as_a_dropped_dependency() {
        let (emu, _) =
            run_callother_with_shadowed_argument(crate::observe::ShadowMode::Taint, true);
        assert_eq!(
            emu.metrics.shadow_dependencies_dropped.get("mystery_op"),
            Some(&1)
        );
    }

    /// A syscall names no operands; its arguments are registers. A symbolic argument register is
    /// counted under `"syscall [registers] nr=<number>"`, a concrete one is not.
    #[test]
    fn syscall_with_a_symbolic_argument_register_is_counted_separately() {
        for (shadowed, expected) in [(true, Some(&1)), (false, None)] {
            let mut emu = test_emulator();
            emu.set_shadow_mode(crate::observe::ShadowMode::Symbolic);
            emu.userop_map.insert(0xD31, "syscall".to_string());
            emu.write_register_u64("RAX", 39).expect("getpid");
            if shadowed {
                let (space, offset, size) = emu.register_location("RDI").expect("RDI");
                let node = emu.solver.register_var("arg".to_string(), 64);
                for i in 0..u64::from(size) {
                    emu.state.set_shadow_memory(space, offset + i, node);
                }
            }
            emu.interpret_translation_block(&callother_insn(0xD31, false))
                .expect("getpid runs");
            assert_eq!(
                emu.metrics
                    .shadow_dependencies_dropped
                    .get("syscall [registers] nr=39"),
                expected,
                "shadowed: {shadowed}"
            );
            assert!(
                !emu.metrics
                    .shadow_dependencies_dropped
                    .contains_key("syscall"),
                "no named operand carried a shadow"
            );
        }
    }

    /// Controls: concrete arguments, or no shadow mode, lose nothing and count nothing.
    #[test]
    fn callother_without_a_shadowed_argument_counts_no_dropped_dependency() {
        for mode in [
            crate::observe::ShadowMode::Symbolic,
            crate::observe::ShadowMode::Taint,
        ] {
            let (emu, _) = run_callother_with_shadowed_argument(mode, false);
            assert!(emu.metrics.shadow_dependencies_dropped.is_empty());
        }
        let (emu, _) = run_callother_with_shadowed_argument(crate::observe::ShadowMode::Off, true);
        assert!(emu.metrics.shadow_dependencies_dropped.is_empty());
    }

    /// Nothing opts in: a fresh emulator stops on an unanswered userop.
    #[test]
    fn unanswered_userop_default_policy_is_fail() {
        let mut emu = test_emulator();
        assert_eq!(
            emu.unanswered_userop_policy(),
            crate::core::UnansweredUseropPolicy::Fail
        );
        emu.os = std::sync::Arc::new(NoAnswerEnv);
        emu.userop_map.insert(0xD16, "mystery_op".to_string());
        seed_output(&mut emu);

        let err = emu
            .interpret_translation_block(&callother_insn(0xD16, true))
            .err()
            .expect("the default stops on an unanswered userop");
        assert!(
            err.downcast_ref::<crate::core::UnansweredUserop>()
                .is_some()
        );
        assert_eq!(read_output(&mut emu), SENTINEL);
    }

    /// `stop` is answered for the EVM only. On any other processor the same
    /// name means something else (a low-power halt on most), so it stays
    /// unanswered: the name is not the meaning. The x86 emulator is the
    /// negative control for the EVM guard.
    #[test]
    fn stop_is_not_answered_outside_the_evm() {
        let mut emu = test_emulator();
        assert!(emu.arch.name.starts_with("x86:"));
        emu.userop_map.insert(0xD17, "stop".to_string());

        let err = emu
            .interpret_translation_block(&callother_insn(0xD17, false))
            .err()
            .expect("`stop` on x86 is not the EVM's");
        let typed = err
            .downcast_ref::<crate::core::UnansweredUserop>()
            .expect("typed unanswered-userop error");
        assert_eq!(typed.name, "stop");
    }

    /// Legacy policy: the unanswered userop is counted and its output is the
    /// invented `0`. This pins the behaviour `Fail` exists to remove.
    #[test]
    fn unanswered_userop_continue_policy_writes_invented_zero_and_counts() {
        let mut emu = test_emulator();
        emu.os = std::sync::Arc::new(NoAnswerEnv);
        emu.userop_map.insert(0xD10, "mystery_op".to_string());
        emu.set_unanswered_userop_policy(crate::core::UnansweredUseropPolicy::ContinueAsZero);
        seed_output(&mut emu);

        emu.interpret_translation_block(&callother_insn(0xD10, true))
            .expect("legacy policy runs on");

        assert_eq!(read_output(&mut emu), 0, "the output is the invented zero");
        assert_eq!(emu.metrics.unhandled_userops.get("mystery_op"), Some(&1));
    }

    /// Strict policy: the same instruction stops with a typed error, the
    /// output is never written, and the miss is still counted.
    #[test]
    fn unanswered_userop_fail_policy_stops_before_writing_a_value() {
        let mut emu = test_emulator();
        emu.os = std::sync::Arc::new(NoAnswerEnv);
        emu.userop_map.insert(0xD11, "mystery_op".to_string());
        emu.set_unanswered_userop_policy(crate::core::UnansweredUseropPolicy::Fail);
        seed_output(&mut emu);

        let err = emu
            .interpret_translation_block(&callother_insn(0xD11, true))
            .err()
            .expect("an unanswered userop must stop the run");

        let typed = err
            .downcast_ref::<crate::core::UnansweredUserop>()
            .expect("typed unanswered-userop error");
        assert_eq!(typed.name, "mystery_op");
        assert_eq!(typed.cause, crate::core::UnansweredUseropCause::NoHandler);
        assert!(
            err.downcast_ref::<GuestTrap>().is_none(),
            "an unanswered userop is not evidence of guest behaviour"
        );
        assert_eq!(read_output(&mut emu), SENTINEL, "no value was invented");
        assert_eq!(emu.metrics.unhandled_userops.get("mystery_op"), Some(&1));
    }

    /// A handler that exists and fails is not an answer either.
    #[test]
    fn unanswered_userop_fail_policy_reports_a_failing_handler() {
        let mut emu = test_emulator();
        emu.os = std::sync::Arc::new(HandlerFailsEnv);
        emu.userop_map.insert(0xD12, "flaky_op".to_string());
        emu.set_unanswered_userop_policy(crate::core::UnansweredUseropPolicy::Fail);
        seed_output(&mut emu);

        let err = emu
            .interpret_translation_block(&callother_insn(0xD12, true))
            .err()
            .expect("a failed handler must stop the run");

        let typed = err
            .downcast_ref::<crate::core::UnansweredUserop>()
            .expect("typed unanswered-userop error");
        assert!(matches!(
            typed.cause,
            crate::core::UnansweredUseropCause::HandlerFailed(ref why)
                if why.contains("handler could not decide")
        ));
        assert_eq!(read_output(&mut emu), SENTINEL);
        assert_eq!(
            emu.metrics
                .unhandled_userops
                .get("flaky_op (dispatch error)"),
            Some(&1)
        );
    }

    /// A userop with no output has no value to invent, but its effect is
    /// unmodeled all the same: it must stop under `Fail` too.
    #[test]
    fn unanswered_userop_fail_policy_stops_a_userop_with_no_output() {
        let mut emu = test_emulator();
        emu.os = std::sync::Arc::new(NoAnswerEnv);
        emu.userop_map.insert(0xD13, "effect_only_op".to_string());
        emu.set_unanswered_userop_policy(crate::core::UnansweredUseropPolicy::Fail);

        let err = emu
            .interpret_translation_block(&callother_insn(0xD13, false))
            .err()
            .expect("an effect nothing models must stop the run");
        assert!(
            err.downcast_ref::<crate::core::UnansweredUserop>()
                .is_some()
        );
    }

    /// The vector layer's own "recognized but not answered" path (a known
    /// NEON op with no output) goes through the same policy.
    #[test]
    fn unanswered_userop_fail_policy_covers_the_vector_path() {
        let mut emu = test_emulator();
        emu.userop_map.insert(0xD14, "NEON_umaxp".to_string());
        emu.set_unanswered_userop_policy(crate::core::UnansweredUseropPolicy::ContinueAsZero);

        emu.interpret_translation_block(&callother_insn(0xD14, false))
            .expect("legacy policy runs on");
        assert_eq!(emu.metrics.unhandled_userops.get("NEON_umaxp"), Some(&1));

        emu.set_unanswered_userop_policy(crate::core::UnansweredUseropPolicy::Fail);
        let err = emu
            .interpret_translation_block(&callother_insn(0xD14, false))
            .err()
            .expect("the vector path must honour the policy");
        let typed = err
            .downcast_ref::<crate::core::UnansweredUserop>()
            .expect("typed unanswered-userop error");
        assert_eq!(typed.name, "NEON_umaxp");
    }

    /// Negative control for over-trapping: an answered userop is untouched by
    /// the strict policy.
    #[test]
    fn unanswered_userop_fail_policy_leaves_an_answered_userop_alone() {
        let mut emu = test_emulator();
        emu.userop_map.insert(0xD15, "segment_fs".to_string());
        emu.fs_base = 0x7FFF_0000_0000;
        emu.set_unanswered_userop_policy(crate::core::UnansweredUseropPolicy::Fail);

        let insns = [GuestInsn {
            pc: 0x1000,
            len: 4,
            ops: vec![PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::CallOther,
                address: 0x1000,
                output: Some(register(0, 8)),
                inputs: vec![constant(0xD15, 4), constant(0x2A, 8)],
                asm_mnemonic: Some("CALLOTHER".to_string()),
            }],
        }];
        emu.interpret_translation_block(&insns)
            .expect("an answered userop runs under the strict policy");

        assert_eq!(read_output(&mut emu), emu.fs_base + 0x2A);
        assert!(emu.metrics.unhandled_userops.is_empty());
    }

    #[test]
    fn interpreter_hle_jump_to_exits_translation_block() {
        let mut emu = test_emulator();
        let userop_id = 0xD00E;
        emu.os = std::sync::Arc::new(JumpToEnv);
        emu.userop_map.insert(userop_id, "jump_to_test".to_string());

        let insns = [GuestInsn {
            pc: 0x1000,
            len: 4,
            ops: vec![
                PcodeOp {
                    seq_num: 0,
                    opcode: PcodeOpcode::CallOther,
                    address: 0x1000,
                    output: None,
                    inputs: vec![constant(userop_id as i64, 4)],
                    asm_mnemonic: Some("CALLOTHER".to_string()),
                },
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1000,
                    output: Some(register(0, 8)),
                    inputs: vec![constant(0xBAD, 8)],
                    asm_mnemonic: Some("COPY after JumpTo".to_string()),
                },
            ],
        }];

        let exit = emu
            .interpret_translation_block(&insns)
            .expect("interpret JumpTo CallOther");
        assert!(matches!(exit, InterpExit::Branch(0x2000)));

        let value = emu
            .state
            .read_space(emu.state.register_space(), 0, 8)
            .expect("read untouched register");
        assert_eq!(u64::from_le_bytes(value.try_into().unwrap()), 0);
    }

    /// A userop that raises a signal and says nothing else.
    struct RaiseEnv;

    impl OsEnvironment for RaiseEnv {
        fn patch_imports(&self, _state: &mut MachineState, _binary: &LoadedBinary) -> Result<()> {
            Ok(())
        }

        fn resolve_stub(&self, _binary: &LoadedBinary, _magic_addr: u64) -> Option<String> {
            None
        }

        fn dispatch_hle(&self, _emu: &mut Emulator, _func_name: &str) -> Result<HleResult> {
            Ok(HleResult::Continue)
        }

        fn dispatch_userop(
            &self,
            emu: &mut Emulator,
            _userop_name: &str,
            _input_vals: &[u64],
            _output_size: u32,
        ) -> Result<HleResult> {
            emu.raise_signal(crate::os::linux::signal::sig::SIGUSR1);
            Ok(HleResult::Continue)
        }
    }

    fn copy_const(pc: u64, out: Varnode, value: i64) -> PcodeOp {
        PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::Copy,
            address: pc,
            output: Some(out),
            inputs: vec![constant(value, 1)],
            asm_mnemonic: None,
        }
    }

    /// An instruction `A` that raises a signal with a userop and then writes a
    /// flag, followed by `B` that overwrites the flag. The block exits between
    /// them (the signal is delivered at that boundary), so `A`'s flag write
    /// is the machine's value there and must have been made: liveness may not
    /// call it dead because `B` would overwrite it.
    #[test]
    fn a_write_after_a_userop_survives_the_block_exit_at_the_instruction_end() {
        let mut emu = test_emulator();
        let userop_id = 0xD00F;
        emu.os = std::sync::Arc::new(RaiseEnv);
        emu.userop_map.insert(userop_id, "raise_test".to_string());
        let flag = || register(0x200, 1);

        let insns = [
            GuestInsn {
                pc: 0x1000,
                len: 4,
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::CallOther,
                        address: 0x1000,
                        output: None,
                        inputs: vec![constant(userop_id as i64, 4)],
                        asm_mnemonic: None,
                    },
                    copy_const(0x1000, flag(), 1),
                ],
            },
            GuestInsn {
                pc: 0x1004,
                len: 4,
                ops: vec![copy_const(0x1004, flag(), 2)],
            },
        ];
        let exit = emu
            .interpret_translation_block(&insns)
            .expect("interpret raise block");
        assert!(
            matches!(exit, InterpExit::FallThrough(0x1004)),
            "the block ends at the boundary after the raising instruction"
        );
        assert_eq!(emu.inst_count, 1, "only the raising instruction ran");
        let value = emu
            .state
            .read_space(emu.state.register_space(), 0x200, 1)
            .expect("read flag");
        assert_eq!(
            value,
            vec![1],
            "the raising instruction's own write after the userop was made"
        );
    }

    /// The raising instruction loops back to its own first op with a zero-op
    /// instruction listed ahead of it at that index. Re-entering the raising
    /// instruction is not reaching the next one: the block runs the loop out
    /// and exits at the boundary after it, not at the zero-op instruction
    /// that merely shares the index.
    #[test]
    fn re_entering_the_raising_instruction_is_not_the_next_instruction() {
        let mut emu = test_emulator();
        let userop_id = 0xD010;
        emu.os = std::sync::Arc::new(RaiseEnv);
        emu.userop_map.insert(userop_id, "raise_test".to_string());
        let op = |opcode, out, inputs| PcodeOp {
            seq_num: 0,
            opcode,
            address: 0x1000,
            output: Some(out),
            inputs,
            asm_mnemonic: None,
        };
        let back = Varnode {
            space_id: 0,
            offset: u64::from(-3i32 as u32),
            size: 4,
            is_constant: true,
            constant_val: -3,
        };
        let insns = [
            GuestInsn {
                pc: 0xFFC,
                len: 4,
                ops: vec![],
            },
            GuestInsn {
                pc: 0x1000,
                len: 4,
                ops: vec![
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::CallOther,
                        address: 0x1000,
                        output: None,
                        inputs: vec![constant(userop_id as i64, 4)],
                        asm_mnemonic: None,
                    },
                    op(
                        PcodeOpcode::IntAdd,
                        register(0x210, 1),
                        vec![register(0x210, 1), constant(1, 1)],
                    ),
                    op(
                        PcodeOpcode::IntNotEqual,
                        register(0x218, 1),
                        vec![register(0x210, 1), constant(2, 1)],
                    ),
                    PcodeOp {
                        seq_num: 0,
                        opcode: PcodeOpcode::CBranch,
                        address: 0x1000,
                        output: None,
                        inputs: vec![back, register(0x218, 1)],
                        asm_mnemonic: None,
                    },
                ],
            },
            GuestInsn {
                pc: 0x1004,
                len: 4,
                ops: vec![copy_const(0x1004, register(0x200, 1), 2)],
            },
        ];
        let exit = emu
            .interpret_translation_block(&insns)
            .expect("interpret loop block");
        assert!(
            matches!(exit, InterpExit::FallThrough(0x1004)),
            "the loop ran out and the block ended after the raising instruction"
        );
        let counter = emu
            .state
            .read_space(emu.state.register_space(), 0x210, 1)
            .expect("read counter");
        assert_eq!(counter, vec![2], "the loop ran to its end");
    }

    #[test]
    fn floating_arithmetic_is_not_dead_when_its_value_is_overwritten() {
        let output = Varnode {
            space_id: REG,
            offset: 0x200,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let arithmetic = value_op(
            PcodeOpcode::FloatAdd,
            output.clone(),
            vec![constant(0x3f800000, 4), constant(1, 4)],
        );
        let overwrite = value_op(PcodeOpcode::Copy, output, vec![constant(0, 4)]);
        assert_eq!(
            dead_value_ops(&[arithmetic, overwrite], REG, UNIQ, &[]),
            [false, false]
        );
    }

    #[test]
    fn floating_conversions_are_status_barriers_even_when_overwritten() {
        let output = Varnode {
            space_id: REG,
            offset: 0x200,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        for opcode in [PcodeOpcode::FloatInt2Float, PcodeOpcode::FloatFloat2Float] {
            let conversion = value_op(opcode, output.clone(), vec![constant(0, 8)]);
            let overwrite = value_op(PcodeOpcode::Copy, output.clone(), vec![constant(0, 4)]);
            assert_eq!(
                dead_value_ops(&[conversion, overwrite], REG, UNIQ, &[]),
                [false, false],
                "{opcode:?}"
            );
        }
    }

    /// The liveness pass itself: a userop instruction's end is a barrier.
    #[test]
    fn the_end_of_a_userop_instruction_is_a_dead_value_barrier() {
        // [userop, flag = 1 | flag = 2]: the first instruction ends at index 2.
        let userop = PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::CallOther,
            address: 0,
            output: None,
            inputs: vec![constant(1, 4)],
            asm_mnemonic: None,
        };
        let flat = [userop, set_flag(1), set_flag(2)];
        assert_eq!(
            dead_value_ops(&flat, REG, UNIQ, &[]),
            [false, true, false],
            "without the boundary the write is dead"
        );
        assert_eq!(
            dead_value_ops(&flat, REG, UNIQ, &[2]),
            [false, false, false]
        );
    }

    // ── dead_value_ops ───────────────────────────────────────────────────
    //
    // Spaces as the liveness pass sees them: 4 = register, 1 = unique,
    // 3 = ram. The flag at register offset 0x200 stands for any value.

    const REG: u64 = 4;
    const UNIQ: u64 = 1;

    fn value_op(opcode: PcodeOpcode, out: Varnode, inputs: Vec<Varnode>) -> PcodeOp {
        PcodeOp {
            seq_num: 0,
            opcode,
            address: 0,
            output: Some(out),
            inputs,
            asm_mnemonic: None,
        }
    }

    fn ram(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: 3,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn set_flag(value: i64) -> PcodeOp {
        value_op(
            PcodeOpcode::Copy,
            register(0x200, 1),
            vec![constant(value, 1)],
        )
    }

    #[test]
    fn a_value_overwritten_before_any_read_is_dead() {
        let flat = [set_flag(1), set_flag(2)];
        assert_eq!(dead_value_ops(&flat, REG, UNIQ, &[]), [true, false]);
    }

    #[test]
    fn a_read_of_an_overlapping_varnode_keeps_the_write() {
        // EAX = 1; RBX = RAX; EAX = 2: the 8-byte read covers the 4-byte write.
        let flat = [
            value_op(PcodeOpcode::Copy, register(0, 4), vec![constant(1, 4)]),
            value_op(PcodeOpcode::Copy, register(0x18, 8), vec![register(0, 8)]),
            value_op(PcodeOpcode::Copy, register(0, 4), vec![constant(2, 4)]),
        ];
        assert_eq!(dead_value_ops(&flat, REG, UNIQ, &[]), [false, false, false]);
    }

    #[test]
    fn a_write_of_another_width_does_not_kill() {
        // EAX = 1; RAX = 2: a different key, so the first is kept.
        let flat = [
            value_op(PcodeOpcode::Copy, register(0, 4), vec![constant(1, 4)]),
            value_op(PcodeOpcode::Copy, register(0, 8), vec![constant(2, 8)]),
        ];
        assert_eq!(dead_value_ops(&flat, REG, UNIQ, &[]), [false, false]);
    }

    #[test]
    fn an_op_that_can_fault_keeps_what_came_before_it() {
        // flag = 1; RAX = *[RBX]; flag = 2. If the load faults, the handler
        // sees flag == 1, so that write is live.
        let load = value_op(
            PcodeOpcode::Load,
            register(0, 8),
            vec![constant(3, 8), register(0x18, 8)],
        );
        let flat = [set_flag(1), load, set_flag(2)];
        assert_eq!(dead_value_ops(&flat, REG, UNIQ, &[]), [false, false, false]);

        // The same with memory named directly by a varnode.
        let direct = value_op(PcodeOpcode::Copy, register(0, 8), vec![ram(0x1000, 8)]);
        let flat = [set_flag(1), direct, set_flag(2)];
        assert_eq!(dead_value_ops(&flat, REG, UNIQ, &[]), [false, false, false]);
    }

    #[test]
    fn a_faulting_op_does_not_count_as_overwriting_its_output() {
        // RAX = 1; RAX = *[RBX]: a fault leaves RAX == 1.
        let flat = [
            value_op(PcodeOpcode::Copy, register(0, 8), vec![constant(1, 8)]),
            value_op(
                PcodeOpcode::Load,
                register(0, 8),
                vec![constant(3, 8), register(0x18, 8)],
            ),
        ];
        assert_eq!(dead_value_ops(&flat, REG, UNIQ, &[]), [false, false]);
    }

    #[test]
    fn a_write_to_memory_is_never_dead() {
        let flat = [
            value_op(PcodeOpcode::Copy, ram(0x1000, 8), vec![constant(1, 8)]),
            value_op(PcodeOpcode::Copy, ram(0x1000, 8), vec![constant(2, 8)]),
        ];
        assert_eq!(dead_value_ops(&flat, REG, UNIQ, &[]), [false, false]);
    }

    // ── Symbolic shadow coverage ─────────────────────────────────────────

    /// Run `op` as the interpreter does in `Symbolic` mode: snapshot, step,
    /// propagate.
    fn step_symbolic(emu: &mut Emulator, op: &PcodeOp) {
        let snapshot = emu.snapshot_symbolic_op(op);
        let mut evaluator = Evaluator::concrete(&mut emu.state, &mut emu.solver);
        evaluator.step(op).expect("step");
        emu.apply_symbolic_shadow_to_op(op, &snapshot);
    }

    fn node_expr(emu: &Emulator, space: u64, at: u64) -> fission_solver::SymExpr {
        let id = emu.state.get_shadow_memory(space, at).expect("shadow");
        emu.solver.nodes().get(&id).expect("node").clone()
    }

    fn sat(
        emu: &mut Emulator,
        constraints: &[fission_solver::SymExpr],
    ) -> fission_solver::SatResult {
        emu.solver
            .check_sat_with_oracle(None, constraints)
            .expect("solver")
    }

    /// A STORE through a symbolic pointer, run in the interpreter's order
    /// (snapshot, concrete write, shadow): off the concrete target the
    /// memory keeps the byte that was there before the store.
    #[test]
    fn a_symbolic_pointer_store_keeps_the_old_byte_off_its_target() {
        use fission_solver::{SatResult, SymExpr};
        let mut emu = test_emulator();
        emu.set_shadow_mode(crate::observe::ShadowMode::Symbolic);
        emu.set_symbolic_address_policy(crate::core::SymbolicAddressPolicy::Concretize {
            max_targets: 4,
        });
        let ram = emu.state.ram_space();
        let reg = emu.state.register_space();
        let base = 0x1000_0000u64;
        emu.state.page_map.map_region(
            base,
            0x1000,
            crate::pcode::page_map::prot::VALID | crate::pcode::page_map::prot::RW,
            true,
        );
        emu.state.write_space(ram, base, &[0xAA, 0xBB]).unwrap();
        let ptr_reg = 0x800u64;
        emu.state
            .write_space(reg, ptr_reg, &base.to_le_bytes())
            .unwrap();
        let p = emu.solver.register_var("p".to_string(), 64);
        let p_expr = emu.solver.nodes().get(&p).unwrap().clone();
        for i in 0..8 {
            emu.state.set_shadow_memory(reg, ptr_reg + i, p);
        }
        let at = |addr: u64| SymExpr::new_eq(p_expr.clone(), SymExpr::new_const(addr, 64));
        emu.solver
            .try_assert(SymExpr::Or(Box::new(at(base)), Box::new(at(base + 1))))
            .unwrap();
        let op = PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::Store,
            address: 0,
            output: None,
            inputs: vec![
                constant(ram as i64, 8),
                Varnode {
                    space_id: reg,
                    offset: ptr_reg,
                    size: 8,
                    is_constant: false,
                    constant_val: 0,
                },
                constant(0x55, 1),
            ],
            asm_mnemonic: None,
        };
        step_symbolic(&mut emu, &op);
        assert_eq!(emu.state.read_space(ram, base, 1).unwrap(), [0x55]);
        let byte0 = node_expr(&emu, ram, base);
        let byte1 = node_expr(&emu, ram, base + 1);
        let is = |expr: &SymExpr, value: u64| {
            SymExpr::new_eq(expr.clone(), SymExpr::new_const(value, 8))
        };
        // On the concrete target the stored byte; off it, the old 0xAA.
        assert_eq!(
            sat(
                &mut emu,
                &[
                    at(base),
                    SymExpr::new_neq(byte0.clone(), SymExpr::new_const(0x55, 8))
                ]
            ),
            SatResult::Unsat
        );
        assert_eq!(
            sat(&mut emu, &[at(base + 1), is(&byte0, 0x55)]),
            SatResult::Unsat
        );
        assert_eq!(
            sat(&mut emu, &[at(base + 1), is(&byte0, 0xAA)]),
            SatResult::Sat
        );
        // The other target: the stored byte there, its old 0xBB otherwise.
        assert_eq!(
            sat(
                &mut emu,
                &[
                    at(base + 1),
                    SymExpr::new_neq(byte1.clone(), SymExpr::new_const(0x55, 8))
                ]
            ),
            SatResult::Unsat
        );
        assert_eq!(
            sat(
                &mut emu,
                &[
                    at(base),
                    SymExpr::new_neq(byte1, SymExpr::new_const(0xBB, 8))
                ]
            ),
            SatResult::Unsat
        );
    }

    /// SUBPIECE takes its slice of the input's expression and PIECE joins
    /// two: neither copies a shadow byte that holds a whole wider value.
    #[test]
    fn subpiece_and_piece_build_the_slice_and_the_join() {
        use fission_solver::{SatResult, SymExpr};
        let mut emu = test_emulator();
        emu.set_shadow_mode(crate::observe::ShadowMode::Symbolic);
        let reg = emu.state.register_space();
        let vn = |offset: u64, size: u32| Varnode {
            space_id: reg,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let (wide, high, low, out) = (0x800u64, 0x810u64, 0x820u64, 0x830u64);

        let x = emu.solver.register_var("x".to_string(), 64);
        let x_expr = emu.solver.nodes().get(&x).unwrap().clone();
        emu.state
            .write_space(reg, wide, &0x1122_3344_5566_7788u64.to_le_bytes())
            .unwrap();
        for i in 0..8 {
            emu.state.set_shadow_memory(reg, wide + i, x);
        }
        let subpiece = PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::SubPiece,
            address: 0,
            output: Some(vn(out, 4)),
            inputs: vec![vn(wide, 8), constant(4, 4)],
            asm_mnemonic: None,
        };
        step_symbolic(&mut emu, &subpiece);
        let slice = node_expr(&emu, reg, out);
        assert_eq!(slice.get_bit_width(), 32);
        let x_is = SymExpr::new_eq(x_expr, SymExpr::new_const(0x1122_3344_5566_7788, 64));
        assert_eq!(
            sat(
                &mut emu,
                &[
                    x_is,
                    SymExpr::new_neq(slice, SymExpr::new_const(0x1122_3344, 32))
                ]
            ),
            SatResult::Unsat
        );

        let y = emu.solver.register_var("y".to_string(), 32);
        let y_expr = emu.solver.nodes().get(&y).unwrap().clone();
        emu.state
            .write_space(reg, high, &0x1234_5678u32.to_le_bytes())
            .unwrap();
        emu.state
            .write_space(reg, low, &0xCAFE_BABEu32.to_le_bytes())
            .unwrap();
        for i in 0..4 {
            emu.state.set_shadow_memory(reg, high + i, y);
            emu.state.clear_shadow_memory(reg, low + i);
        }
        let piece = PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::Piece,
            address: 0,
            output: Some(vn(out, 8)),
            inputs: vec![vn(high, 4), vn(low, 4)],
            asm_mnemonic: None,
        };
        step_symbolic(&mut emu, &piece);
        let joined = node_expr(&emu, reg, out);
        assert_eq!(joined.get_bit_width(), 64);
        let y_is = SymExpr::new_eq(y_expr, SymExpr::new_const(0x1234_5678, 32));
        assert_eq!(
            sat(
                &mut emu,
                &[
                    y_is,
                    SymExpr::new_neq(joined, SymExpr::new_const(0x1234_5678_CAFE_BABE, 64))
                ]
            ),
            SatResult::Unsat
        );
    }

    #[test]
    fn boolean_pointer_and_float_ops_keep_a_symbolic_input_symbolic() {
        let mut emu = test_emulator();
        emu.set_shadow_mode(crate::observe::ShadowMode::Symbolic);
        let reg = emu.state.register_space();
        let (a, b, out) = (0x800u64, 0x810u64, 0x820u64);
        let vn = |offset: u64, size: u32| Varnode {
            space_id: reg,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let binary = [
            PcodeOpcode::BoolAnd,
            PcodeOpcode::BoolOr,
            PcodeOpcode::BoolXor,
            PcodeOpcode::PtrSub,
        ];
        let unary = [
            PcodeOpcode::FloatNan,
            PcodeOpcode::FloatCeil,
            PcodeOpcode::FloatFloor,
            PcodeOpcode::FloatRound,
            PcodeOpcode::FloatTrunc,
            PcodeOpcode::FloatInt2Float,
            PcodeOpcode::FloatFloat2Float,
        ];
        let size = |opcode: PcodeOpcode| match opcode {
            PcodeOpcode::BoolAnd | PcodeOpcode::BoolOr | PcodeOpcode::BoolXor => 1,
            _ => 8,
        };
        for opcode in binary.into_iter().chain(unary) {
            let n = size(opcode);
            let x = emu.solver.register_var(format!("x_{opcode:?}"), n * 8);
            emu.state.write_space(reg, a, &[1; 8]).unwrap();
            emu.state.write_space(reg, b, &[2; 8]).unwrap();
            for i in 0..u64::from(n) {
                emu.state.set_shadow_memory(reg, a + i, x);
            }
            let inputs = if binary.contains(&opcode) {
                vec![vn(a, n), vn(b, n)]
            } else {
                vec![vn(a, n)]
            };
            let op = PcodeOp {
                seq_num: 0,
                opcode,
                address: 0,
                output: Some(vn(out, n)),
                inputs,
                asm_mnemonic: None,
            };
            step_symbolic(&mut emu, &op);
            assert!(
                emu.state.get_shadow_memory(reg, out).is_some(),
                "{opcode:?} of a symbolic input left no expression on its output"
            );
            for i in 0..8 {
                emu.state.clear_shadow_memory(reg, out + i);
            }
        }
    }

    /// #1598: a widening keeps its input's expression on every output byte.
    /// The upper bytes of a ZEXT/SEXT are a function of the input (zeros or
    /// copies of its sign bit), so a branch on them is still symbolic; the
    /// JIT left them with no expression at all.
    #[test]
    fn a_widening_carries_the_input_expression_into_its_upper_bytes() {
        let mut emu = test_emulator();
        emu.set_shadow_mode(crate::observe::ShadowMode::Symbolic);
        let reg = emu.state.register_space();
        let (src, out) = (0x900u64, 0x910u64);
        let vn = |offset: u64, size: u32| Varnode {
            space_id: reg,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        for opcode in [PcodeOpcode::IntZExt, PcodeOpcode::IntSExt] {
            let x = emu.solver.register_var(format!("x_{opcode:?}"), 32);
            emu.state
                .write_space(reg, src, &[0x80, 0, 0, 0x80])
                .unwrap();
            for i in 0..4 {
                emu.state.set_shadow_memory(reg, src + i, x);
            }
            let op = PcodeOp {
                seq_num: 0,
                opcode,
                address: 0,
                output: Some(vn(out, 8)),
                inputs: vec![vn(src, 4)],
                asm_mnemonic: None,
            };
            step_symbolic(&mut emu, &op);
            let widened = emu
                .state
                .get_shadow_memory(reg, out)
                .unwrap_or_else(|| panic!("{opcode:?}: the output lost the input's expression"));
            for i in 0..8 {
                assert_eq!(
                    emu.state.get_shadow_memory(reg, out + i),
                    Some(widened),
                    "{opcode:?}: output byte {i} lost the input's expression"
                );
            }
            // The upper bytes are the extension, not repeats of the input.
            let widened = emu.solver.nodes().get(&widened).unwrap().clone();
            assert_eq!(widened.get_bit_width(), 64);
            let x_expr = emu.solver.nodes().get(&x).unwrap().clone();
            let expected = if opcode == PcodeOpcode::IntZExt {
                0x0000_0000_8000_0001
            } else {
                0xFFFF_FFFF_8000_0001
            };
            assert_eq!(
                emu.solver
                    .check_sat_with_oracle(
                        None,
                        &[
                            fission_solver::SymExpr::new_eq(
                                x_expr,
                                fission_solver::SymExpr::new_const(0x8000_0001, 32)
                            ),
                            fission_solver::SymExpr::new_neq(
                                widened,
                                fission_solver::SymExpr::new_const(expected, 64)
                            ),
                        ]
                    )
                    .unwrap(),
                fission_solver::SatResult::Unsat,
                "{opcode:?}"
            );
            for i in 0..8 {
                emu.state.clear_shadow_memory(reg, out + i);
            }
        }
    }

    /// The x86-64 shape of every 32-bit register write: ZEXT into the full
    /// register, a spill to memory, a reload. The reloaded value is the
    /// zero-extended input, not the input repeated in both halves.
    #[test]
    fn a_zero_extended_spill_reloads_as_the_extended_value() {
        use fission_solver::{SatResult, SymExpr};
        let mut emu = test_emulator();
        emu.set_shadow_mode(crate::observe::ShadowMode::Symbolic);
        let reg = emu.state.register_space();
        let ram = emu.state.ram_space();
        let base = 0x1000_0000u64;
        emu.state.page_map.map_region(
            base,
            0x1000,
            crate::pcode::page_map::prot::VALID | crate::pcode::page_map::prot::RW,
            true,
        );
        let vn = |offset: u64, size: u32| Varnode {
            space_id: reg,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let (eax, rax, rdx) = (0x900u64, 0x910u64, 0x920u64);
        let x = emu.solver.register_var("x".to_string(), 32);
        let x_expr = emu.solver.nodes().get(&x).unwrap().clone();
        emu.state
            .write_space(reg, eax, &1u32.to_le_bytes())
            .unwrap();
        for i in 0..4 {
            emu.state.set_shadow_memory(reg, eax + i, x);
        }
        let op = |opcode, output, inputs| PcodeOp {
            seq_num: 0,
            opcode,
            address: 0,
            output,
            inputs,
            asm_mnemonic: None,
        };
        step_symbolic(
            &mut emu,
            &op(PcodeOpcode::IntZExt, Some(vn(rax, 8)), vec![vn(eax, 4)]),
        );
        step_symbolic(
            &mut emu,
            &op(
                PcodeOpcode::Store,
                None,
                vec![
                    constant(ram as i64, 8),
                    constant(base as i64, 8),
                    vn(rax, 8),
                ],
            ),
        );
        step_symbolic(
            &mut emu,
            &op(
                PcodeOpcode::Load,
                Some(vn(rdx, 8)),
                vec![constant(ram as i64, 8), constant(base as i64, 8)],
            ),
        );
        let reloaded = node_expr(&emu, reg, rdx);
        assert_eq!(reloaded.get_bit_width(), 64);
        assert_eq!(
            sat(
                &mut emu,
                &[
                    SymExpr::new_eq(x_expr.clone(), SymExpr::new_const(1, 32)),
                    SymExpr::new_neq(reloaded.clone(), SymExpr::new_const(1, 64)),
                ]
            ),
            SatResult::Unsat
        );
        // Its low half alone, reloaded, is the input.
        step_symbolic(
            &mut emu,
            &op(
                PcodeOpcode::Load,
                Some(vn(rdx, 4)),
                vec![constant(ram as i64, 8), constant(base as i64, 8)],
            ),
        );
        let low = node_expr(&emu, reg, rdx);
        assert_eq!(
            sat(
                &mut emu,
                &[
                    SymExpr::new_eq(x_expr, SymExpr::new_const(0xDEAD_BEEF, 32)),
                    SymExpr::new_neq(low, SymExpr::new_const(0xDEAD_BEEF, 32)),
                ]
            ),
            SatResult::Unsat
        );
    }

    /// SUBPIECE out of a register wider than eight bytes (`movq rax, xmm0`)
    /// keeps its input symbolic.
    #[test]
    fn a_subpiece_of_a_vector_register_keeps_its_slice() {
        use fission_solver::{SatResult, SymExpr};
        let mut emu = test_emulator();
        emu.set_shadow_mode(crate::observe::ShadowMode::Symbolic);
        let reg = emu.state.register_space();
        let vn = |offset: u64, size: u32| Varnode {
            space_id: reg,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let (xmm, out) = (0xA00u64, 0xA40u64);
        let x = emu.solver.register_var("x".to_string(), 64);
        let x_expr = emu.solver.nodes().get(&x).unwrap().clone();
        emu.state.write_space(reg, xmm, &[7; 16]).unwrap();
        for i in 0..8 {
            emu.state.set_shadow_memory(reg, xmm + i, x);
        }
        for i in 8..16 {
            emu.state.clear_shadow_memory(reg, xmm + i);
        }
        step_symbolic(
            &mut emu,
            &PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::SubPiece,
                address: 0,
                output: Some(vn(out, 8)),
                inputs: vec![vn(xmm, 16), constant(0, 4)],
                asm_mnemonic: None,
            },
        );
        let slice = node_expr(&emu, reg, out);
        assert_eq!(slice.get_bit_width(), 64);
        assert_eq!(
            sat(
                &mut emu,
                &[
                    SymExpr::new_eq(x_expr, SymExpr::new_const(0x1234, 64)),
                    SymExpr::new_neq(slice, SymExpr::new_const(0x1234, 64)),
                ]
            ),
            SatResult::Unsat
        );
    }

    /// `movzx eax, ah`: the output overlaps the bytes just before the input,
    /// and the concrete write clears them. The input's place in RAX's run of
    /// bytes is read before the step, so the slice is byte 1, not byte 0.
    #[test]
    fn a_zero_extension_of_ah_takes_byte_one_of_rax() {
        use fission_solver::{SatResult, SymExpr};
        let mut emu = test_emulator();
        emu.set_shadow_mode(crate::observe::ShadowMode::Symbolic);
        let reg = emu.state.register_space();
        let vn = |offset: u64, size: u32| Varnode {
            space_id: reg,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let rax = 0x900u64;
        let x = emu.solver.register_var("x".to_string(), 64);
        let x_expr = emu.solver.nodes().get(&x).unwrap().clone();
        emu.state
            .write_space(reg, rax, &0x1122_3344_5566_7788u64.to_le_bytes())
            .unwrap();
        for i in 0..8 {
            emu.state.set_shadow_memory(reg, rax + i, x);
        }
        step_symbolic(
            &mut emu,
            &PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::IntZExt,
                address: 0,
                output: Some(vn(rax, 4)),
                inputs: vec![vn(rax + 1, 1)],
                asm_mnemonic: None,
            },
        );
        assert_eq!(emu.state.read_space(reg, rax, 4).unwrap(), [0x77, 0, 0, 0]);
        let eax = node_expr(&emu, reg, rax);
        assert_eq!(eax.get_bit_width(), 32);
        assert_eq!(
            sat(
                &mut emu,
                &[
                    SymExpr::new_eq(x_expr, SymExpr::new_const(0x1122_3344_5566_7788, 64)),
                    SymExpr::new_neq(eax, SymExpr::new_const(0x77, 32)),
                ]
            ),
            SatResult::Unsat
        );
    }

    /// A zero extension of a vector register (`vmovdqa xmm1, xmm0` writes
    /// YMM1 as ZEXT of XMM0): every input byte keeps its own node and the
    /// bytes above it are concrete.
    #[test]
    fn a_vector_zero_extension_keeps_every_input_byte() {
        let mut emu = test_emulator();
        emu.set_shadow_mode(crate::observe::ShadowMode::Symbolic);
        let reg = emu.state.register_space();
        let vn = |offset: u64, size: u32| Varnode {
            space_id: reg,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let (xmm, ymm) = (0xA00u64, 0xA40u64);
        let x = emu.solver.register_var("x".to_string(), 64);
        let y = emu.solver.register_var("y".to_string(), 64);
        emu.state.write_space(reg, xmm, &[7; 16]).unwrap();
        for i in 0..8 {
            emu.state.set_shadow_memory(reg, xmm + i, x);
            emu.state.set_shadow_memory(reg, xmm + 8 + i, y);
        }
        for i in 0..32 {
            emu.state.set_shadow_memory(reg, ymm + i, x);
        }
        step_symbolic(
            &mut emu,
            &PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::IntZExt,
                address: 0,
                output: Some(vn(ymm, 32)),
                inputs: vec![vn(xmm, 16)],
                asm_mnemonic: None,
            },
        );
        for i in 0..8 {
            assert_eq!(
                emu.state.get_shadow_memory(reg, ymm + i),
                Some(x),
                "byte {i}"
            );
            assert_eq!(
                emu.state.get_shadow_memory(reg, ymm + 8 + i),
                Some(y),
                "byte {}",
                8 + i
            );
        }
        for i in 16..32 {
            assert_eq!(emu.state.get_shadow_memory(reg, ymm + i), None, "byte {i}");
        }
    }

    /// COPY gives each output byte its own source byte's node: a concrete
    /// source byte stays concrete rather than taking byte 0's expression.
    #[test]
    fn a_copy_leaves_a_concrete_source_byte_concrete() {
        let mut emu = test_emulator();
        emu.set_shadow_mode(crate::observe::ShadowMode::Symbolic);
        let reg = emu.state.register_space();
        let vn = |offset: u64, size: u32| Varnode {
            space_id: reg,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let (src, dst) = (0x900u64, 0x910u64);
        let b = emu.solver.register_var("b".to_string(), 8);
        emu.state
            .write_space(reg, src, &0x0102_0304_0506_0708u64.to_le_bytes())
            .unwrap();
        emu.state.set_shadow_memory(reg, src, b);
        step_symbolic(
            &mut emu,
            &PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Copy,
                address: 0,
                output: Some(vn(dst, 8)),
                inputs: vec![vn(src, 8)],
                asm_mnemonic: None,
            },
        );
        assert_eq!(emu.state.get_shadow_memory(reg, dst), Some(b));
        for i in 1..8 {
            assert_eq!(emu.state.get_shadow_memory(reg, dst + i), None, "byte {i}");
        }
    }

    /// A 16-byte LOAD (`movdqu xmm0, [mem]`) carries each memory byte's own
    /// node, so a SUBPIECE of its high half is the second value, not the
    /// first one's.
    #[test]
    fn a_vector_load_keeps_each_half() {
        use fission_solver::{SatResult, SymExpr};
        let mut emu = test_emulator();
        emu.set_shadow_mode(crate::observe::ShadowMode::Symbolic);
        let reg = emu.state.register_space();
        let ram = emu.state.ram_space();
        let base = 0x1000_0000u64;
        emu.state.page_map.map_region(
            base,
            0x1000,
            crate::pcode::page_map::prot::VALID | crate::pcode::page_map::prot::RW,
            true,
        );
        let vn = |offset: u64, size: u32| Varnode {
            space_id: reg,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        };
        let (xmm, out) = (0xA00u64, 0xA40u64);
        let x = emu.solver.register_var("x".to_string(), 64);
        let y = emu.solver.register_var("y".to_string(), 64);
        let y_expr = emu.solver.nodes().get(&y).unwrap().clone();
        emu.state.write_space(ram, base, &[3; 16]).unwrap();
        for i in 0..8 {
            emu.state.set_shadow_memory(ram, base + i, x);
            emu.state.set_shadow_memory(ram, base + 8 + i, y);
        }
        let op = |opcode, output, inputs| PcodeOp {
            seq_num: 0,
            opcode,
            address: 0,
            output,
            inputs,
            asm_mnemonic: None,
        };
        step_symbolic(
            &mut emu,
            &op(
                PcodeOpcode::Load,
                Some(vn(xmm, 16)),
                vec![constant(ram as i64, 8), constant(base as i64, 8)],
            ),
        );
        for i in 0..8 {
            assert_eq!(
                emu.state.get_shadow_memory(reg, xmm + i),
                Some(x),
                "byte {i}"
            );
            assert_eq!(
                emu.state.get_shadow_memory(reg, xmm + 8 + i),
                Some(y),
                "byte {}",
                8 + i
            );
        }
        step_symbolic(
            &mut emu,
            &op(
                PcodeOpcode::SubPiece,
                Some(vn(out, 8)),
                vec![vn(xmm, 16), constant(8, 4)],
            ),
        );
        let high = node_expr(&emu, reg, out);
        assert_eq!(
            sat(
                &mut emu,
                &[
                    SymExpr::new_eq(y_expr, SymExpr::new_const(0xCAFE, 64)),
                    SymExpr::new_neq(high, SymExpr::new_const(0xCAFE, 64)),
                ]
            ),
            SatResult::Unsat
        );
    }

    /// A register space, a mapped RAM page at `0x1000_0000`, and a 64-bit
    /// symbol `x`, for the run-position tests below.
    fn run_setup() -> (Emulator, u64, u64, u32, fission_solver::SymExpr) {
        let mut emu = test_emulator();
        emu.set_shadow_mode(crate::observe::ShadowMode::Symbolic);
        let reg = emu.state.register_space();
        let ram = emu.state.ram_space();
        emu.state.page_map.map_region(
            0x1000_0000,
            0x1000,
            crate::pcode::page_map::prot::VALID | crate::pcode::page_map::prot::RW,
            true,
        );
        let x = emu.solver.register_var("x".to_string(), 64);
        let x_expr = emu.solver.nodes().get(&x).unwrap().clone();
        (emu, reg, ram, x, x_expr)
    }

    fn run_op(opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
        PcodeOp {
            seq_num: 0,
            opcode,
            address: 0,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    fn run_vn(space_id: u64, offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    const RUN_X: u64 = 0x1122_3344_5566_7788;

    /// With `x == RUN_X`, the shadow at `space:at` is the concrete value
    /// there (`size` bytes, little-endian), and nothing else.
    fn shadow_is_concrete(
        emu: &mut Emulator,
        x_expr: &fission_solver::SymExpr,
        space: u64,
        at: u64,
        size: usize,
    ) -> bool {
        use fission_solver::{SatResult, SymExpr};
        let bytes = emu.state.read_space(space, at, size).unwrap();
        let concrete = SymExpr::new_bv_from_le_bytes(&bytes, (size * 8) as u32).unwrap();
        let shadow = node_expr(emu, space, at);
        let width = shadow.get_bit_width();
        assert_eq!(width as usize, size * 8, "shadow width");
        // It still depends on `x` (a constant would pass the check below).
        let depends =
            sat(emu, &[SymExpr::new_neq(shadow.clone(), concrete.clone())]) == SatResult::Sat;
        depends
            && sat(
                emu,
                &[
                    SymExpr::new_eq(x_expr.clone(), SymExpr::new_const(RUN_X, 64)),
                    SymExpr::new_neq(shadow, concrete),
                ],
            ) == SatResult::Unsat
    }

    /// `mov cl, ah` then `movzx edx, cl`: CL holds byte 1 of RAX, so EDX is
    /// 0x77, not AL's 0x88.
    #[test]
    fn a_copy_of_ah_carries_byte_one() {
        let (mut emu, reg, _ram, x, x_expr) = run_setup();
        let (rax, rcx, rdx) = (0x900u64, 0x920u64, 0x940u64);
        emu.state
            .write_space(reg, rax, &RUN_X.to_le_bytes())
            .unwrap();
        for i in 0..8 {
            emu.state.set_shadow_memory(reg, rax + i, x);
        }
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::Copy,
                Some(run_vn(reg, rcx, 1)),
                vec![run_vn(reg, rax + 1, 1)],
            ),
        );
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::IntZExt,
                Some(run_vn(reg, rdx, 4)),
                vec![run_vn(reg, rcx, 1)],
            ),
        );
        assert_eq!(emu.state.read_space(reg, rdx, 4).unwrap(), [0x77, 0, 0, 0]);
        assert!(shadow_is_concrete(&mut emu, &x_expr, reg, rdx, 4));
    }

    /// `mov [m], ah` then `movzx edx, byte [m]`: the stored byte is byte 1
    /// of RAX.
    #[test]
    fn a_store_of_ah_carries_byte_one() {
        let (mut emu, reg, ram, x, x_expr) = run_setup();
        let (rax, rdx, m) = (0x900u64, 0x940u64, 0x1000_0010u64);
        emu.state
            .write_space(reg, rax, &RUN_X.to_le_bytes())
            .unwrap();
        for i in 0..8 {
            emu.state.set_shadow_memory(reg, rax + i, x);
        }
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::Store,
                None,
                vec![
                    constant(ram as i64, 8),
                    constant(m as i64, 8),
                    run_vn(reg, rax + 1, 1),
                ],
            ),
        );
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::Load,
                Some(run_vn(reg, rdx, 1)),
                vec![constant(ram as i64, 8), constant(m as i64, 8)],
            ),
        );
        assert_eq!(emu.state.read_space(reg, rdx, 1).unwrap(), [0x77]);
        assert!(shadow_is_concrete(&mut emu, &x_expr, reg, rdx, 1));
    }

    /// A 16-byte LOAD that starts four bytes into an 8-byte value
    /// (`movdqu xmm0, [m+4]`): its low four bytes are the value's high half.
    #[test]
    fn a_vector_load_from_the_middle_of_a_value_takes_its_slice() {
        let (mut emu, reg, ram, x, x_expr) = run_setup();
        let (xmm, out, m) = (0xA00u64, 0xA80u64, 0x1000_0010u64);
        emu.state.write_space(ram, m, &RUN_X.to_le_bytes()).unwrap();
        for i in 0..8 {
            emu.state.set_shadow_memory(ram, m + i, x);
        }
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::Load,
                Some(run_vn(reg, xmm, 16)),
                vec![constant(ram as i64, 8), constant((m + 4) as i64, 8)],
            ),
        );
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::SubPiece,
                Some(run_vn(reg, out, 4)),
                vec![run_vn(reg, xmm, 16), constant(0, 4)],
            ),
        );
        assert_eq!(
            emu.state.read_space(reg, out, 4).unwrap(),
            0x1122_3344u32.to_le_bytes()
        );
        assert!(shadow_is_concrete(&mut emu, &x_expr, reg, out, 4));
    }

    /// A vector ZEXT whose input starts four bytes into a value: the
    /// output's low bytes are the value's high half.
    #[test]
    fn a_vector_zero_extension_from_the_middle_of_a_value_takes_its_slice() {
        let (mut emu, reg, _ram, x, x_expr) = run_setup();
        let (xmm, ymm, out) = (0xA00u64, 0xA40u64, 0xA80u64);
        emu.state
            .write_space(reg, xmm - 4, &RUN_X.to_le_bytes())
            .unwrap();
        for i in 0..8 {
            emu.state.set_shadow_memory(reg, xmm - 4 + i, x);
        }
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::IntZExt,
                Some(run_vn(reg, ymm, 32)),
                vec![run_vn(reg, xmm, 16)],
            ),
        );
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::SubPiece,
                Some(run_vn(reg, out, 4)),
                vec![run_vn(reg, ymm, 32), constant(0, 4)],
            ),
        );
        assert_eq!(
            emu.state.read_space(reg, out, 4).unwrap(),
            0x1122_3344u32.to_le_bytes()
        );
        assert!(shadow_is_concrete(&mut emu, &x_expr, reg, out, 4));
    }

    /// `mov [m], rax; mov [m+4], rax; mov rdx, [m]` and the same two stores
    /// the other way round: the second store must not join the first one's
    /// bytes into one run of the value.
    #[test]
    fn overlapping_stores_of_one_value_reload_as_written() {
        for offsets in [[0u64, 4], [4, 0]] {
            let (mut emu, reg, ram, x, x_expr) = run_setup();
            let (rax, rdx, m) = (0x900u64, 0x940u64, 0x1000_0010u64);
            emu.state
                .write_space(reg, rax, &RUN_X.to_le_bytes())
                .unwrap();
            for i in 0..8 {
                emu.state.set_shadow_memory(reg, rax + i, x);
            }
            for off in offsets {
                step_symbolic(
                    &mut emu,
                    &run_op(
                        PcodeOpcode::Store,
                        None,
                        vec![
                            constant(ram as i64, 8),
                            constant((m + off) as i64, 8),
                            run_vn(reg, rax, 8),
                        ],
                    ),
                );
            }
            for at in [0u64, 4, 8] {
                step_symbolic(
                    &mut emu,
                    &run_op(
                        PcodeOpcode::Load,
                        Some(run_vn(reg, rdx, 4)),
                        vec![constant(ram as i64, 8), constant((m + at) as i64, 8)],
                    ),
                );
                assert!(
                    shadow_is_concrete(&mut emu, &x_expr, reg, rdx, 4),
                    "stores at {offsets:?}, load at m+{at}"
                );
            }
        }
    }

    /// `mov [m+8], rax; mov [m+4], eax`: the second store's bytes end
    /// right where the first value starts, and the first value is still
    /// read from its own start.
    #[test]
    fn a_store_ending_at_a_copy_of_its_value_does_not_join_it() {
        let (mut emu, reg, ram, x, x_expr) = run_setup();
        let (rax, rdx, m) = (0x900u64, 0x940u64, 0x1000_0010u64);
        emu.state
            .write_space(reg, rax, &RUN_X.to_le_bytes())
            .unwrap();
        for i in 0..8 {
            emu.state.set_shadow_memory(reg, rax + i, x);
        }
        for (off, size) in [(8u64, 8u32), (4, 4)] {
            step_symbolic(
                &mut emu,
                &run_op(
                    PcodeOpcode::Store,
                    None,
                    vec![
                        constant(ram as i64, 8),
                        constant((m + off) as i64, 8),
                        run_vn(reg, rax, size),
                    ],
                ),
            );
        }
        for at in [4u64, 8, 12] {
            step_symbolic(
                &mut emu,
                &run_op(
                    PcodeOpcode::Load,
                    Some(run_vn(reg, rdx, 4)),
                    vec![constant(ram as i64, 8), constant((m + at) as i64, 8)],
                ),
            );
            assert!(
                shadow_is_concrete(&mut emu, &x_expr, reg, rdx, 4),
                "load at m+{at}"
            );
        }
    }

    /// `mov rcx, rax` and `mov rax, rcx`, with the two registers next to
    /// each other as in the x86-64 register file: the bytes land in phase,
    /// so both registers keep the value's whole node.
    #[test]
    fn aligned_register_moves_keep_the_whole_value() {
        for (src, dst) in [(0x900u64, 0x908u64), (0x908, 0x900)] {
            let (mut emu, reg, _ram, x, _x_expr) = run_setup();
            emu.state
                .write_space(reg, src, &RUN_X.to_le_bytes())
                .unwrap();
            for i in 0..8 {
                emu.state.set_shadow_memory(reg, src + i, x);
            }
            step_symbolic(
                &mut emu,
                &run_op(
                    PcodeOpcode::Copy,
                    Some(run_vn(reg, dst, 8)),
                    vec![run_vn(reg, src, 8)],
                ),
            );
            for at in [src, dst] {
                for i in 0..8 {
                    assert_eq!(
                        emu.state.get_shadow_memory(reg, at + i),
                        Some(x),
                        "{src:#x} -> {dst:#x}: byte {i} at {at:#x}"
                    );
                }
            }
        }
    }

    /// A STORE through a symbolic pointer models every target whether the
    /// pointer register holds the pointer's node (`mov rcx, rax` first) or
    /// its eight byte slices.
    #[test]
    fn a_symbolic_store_takes_the_pointers_whole_value() {
        use fission_solver::{SatResult, SymExpr};
        for sliced in [false, true] {
            let (mut emu, reg, ram, _x, _x_expr) = run_setup();
            emu.set_symbolic_address_policy(crate::core::SymbolicAddressPolicy::Concretize {
                max_targets: 4,
            });
            let base = 0x1000_0010u64;
            emu.state.write_space(ram, base, &[0xAA]).unwrap();
            emu.state.write_space(ram, base + 0x100, &[0xBB]).unwrap();
            let p = emu.solver.register_var("p".to_string(), 64);
            let p_expr = emu.solver.nodes().get(&p).unwrap().clone();
            let at = |addr: u64| SymExpr::new_eq(p_expr.clone(), SymExpr::new_const(addr, 64));
            emu.solver
                .try_assert(SymExpr::Or(Box::new(at(base)), Box::new(at(base + 0x100))))
                .unwrap();
            let (rax, rcx) = (0x900u64, 0x908u64);
            emu.state
                .write_space(reg, rax, &base.to_le_bytes())
                .unwrap();
            for i in 0..8 {
                let node = if sliced {
                    emu.solver.register_node(SymExpr::Extract {
                        expr: Box::new(p_expr.clone()),
                        lsb: (i * 8) as u32,
                        size: 8,
                    })
                } else {
                    p
                };
                emu.state.set_shadow_memory(reg, rax + i, node);
            }
            step_symbolic(
                &mut emu,
                &run_op(
                    PcodeOpcode::Copy,
                    Some(run_vn(reg, rcx, 8)),
                    vec![run_vn(reg, rax, 8)],
                ),
            );
            step_symbolic(
                &mut emu,
                &run_op(
                    PcodeOpcode::Store,
                    None,
                    vec![
                        constant(ram as i64, 8),
                        run_vn(reg, rcx, 8),
                        constant(0x55, 1),
                    ],
                ),
            );
            let here = node_expr(&emu, ram, base);
            assert_eq!(
                sat(
                    &mut emu,
                    &[
                        at(base + 0x100),
                        SymExpr::new_neq(here, SymExpr::new_const(0xAA, 8))
                    ]
                ),
                SatResult::Unsat,
                "sliced={sliced}: off its target the byte keeps 0xAA"
            );
            let there = node_expr(&emu, ram, base + 0x100);
            assert_eq!(
                sat(
                    &mut emu,
                    &[
                        at(base + 0x100),
                        SymExpr::new_neq(there, SymExpr::new_const(0x55, 8))
                    ]
                ),
                SatResult::Unsat,
                "sliced={sliced}: the other target takes the store"
            );
        }
    }

    /// A 4-byte copy of a value's low half, then an 8-byte LOAD of the
    /// value right after it: the loaded value keeps its own place.
    #[test]
    fn a_load_next_to_part_of_its_value_keeps_its_place() {
        let (mut emu, reg, ram, x, x_expr) = run_setup();
        let (rax, low, loaded, out, m) = (0x900u64, 0xB00u64, 0xB04u64, 0xC00u64, 0x1000_0020u64);
        emu.state
            .write_space(reg, rax, &RUN_X.to_le_bytes())
            .unwrap();
        emu.state.write_space(ram, m, &RUN_X.to_le_bytes()).unwrap();
        for i in 0..8 {
            emu.state.set_shadow_memory(reg, rax + i, x);
            emu.state.set_shadow_memory(ram, m + i, x);
        }
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::Copy,
                Some(run_vn(reg, low, 4)),
                vec![run_vn(reg, rax, 4)],
            ),
        );
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::Load,
                Some(run_vn(reg, loaded, 8)),
                vec![constant(ram as i64, 8), constant(m as i64, 8)],
            ),
        );
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::SubPiece,
                Some(run_vn(reg, out, 4)),
                vec![run_vn(reg, loaded, 8), constant(0, 4)],
            ),
        );
        assert!(shadow_is_concrete(&mut emu, &x_expr, reg, out, 4));
        // The copied half still reads as the value's low half.
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::SubPiece,
                Some(run_vn(reg, out, 4)),
                vec![run_vn(reg, low, 4), constant(0, 4)],
            ),
        );
        assert!(shadow_is_concrete(&mut emu, &x_expr, reg, out, 4));
    }

    /// Ten 8-byte stores of one value in a row (`rep stosq`), and eight
    /// in a row then one just before them: each lands in phase with its
    /// neighbour, but a run is counted back only so far, so every part of
    /// the block still reads as the value's own bytes.
    #[test]
    fn a_long_block_of_one_value_reads_back_everywhere() {
        for order in [
            (0..10u64).collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5, 6, 7, 8, 0],
        ] {
            a_block_of_one_value_reads_back(&order);
        }
    }

    fn a_block_of_one_value_reads_back(order: &[u64]) {
        let (mut emu, reg, ram, x, x_expr) = run_setup();
        let (rax, rdx, m) = (0x900u64, 0x940u64, 0x1000_0100u64);
        emu.state
            .write_space(reg, rax, &RUN_X.to_le_bytes())
            .unwrap();
        for i in 0..8 {
            emu.state.set_shadow_memory(reg, rax + i, x);
        }
        let end = 8 * (order.iter().max().unwrap() + 1);
        for &k in order {
            step_symbolic(
                &mut emu,
                &run_op(
                    PcodeOpcode::Store,
                    None,
                    vec![
                        constant(ram as i64, 8),
                        constant((m + 8 * k) as i64, 8),
                        run_vn(reg, rax, 8),
                    ],
                ),
            );
        }
        for at in (0..end).step_by(4) {
            step_symbolic(
                &mut emu,
                &run_op(
                    PcodeOpcode::Load,
                    Some(run_vn(reg, rdx, 4)),
                    vec![constant(ram as i64, 8), constant((m + at) as i64, 8)],
                ),
            );
            assert!(
                shadow_is_concrete(&mut emu, &x_expr, reg, rdx, 4),
                "stores {order:?}, load at m+{at}"
            );
        }
    }

    /// A LOAD through a pointer held as its eight byte slices reads every
    /// target, not only the one byte 0 alone can name.
    #[test]
    fn a_symbolic_load_takes_the_pointers_whole_value() {
        use fission_solver::{SatResult, SymExpr};
        let (mut emu, reg, ram, _x, _x_expr) = run_setup();
        emu.set_symbolic_address_policy(crate::core::SymbolicAddressPolicy::Concretize {
            max_targets: 4,
        });
        let base = 0x1000_0010u64;
        emu.state.write_space(ram, base, &[0xAA]).unwrap();
        emu.state.write_space(ram, base + 0x100, &[0xBB]).unwrap();
        let p = emu.solver.register_var("p".to_string(), 64);
        let p_expr = emu.solver.nodes().get(&p).unwrap().clone();
        let at = |addr: u64| SymExpr::new_eq(p_expr.clone(), SymExpr::new_const(addr, 64));
        emu.solver
            .try_assert(SymExpr::Or(Box::new(at(base)), Box::new(at(base + 0x100))))
            .unwrap();
        let (rax, rdx) = (0x900u64, 0x940u64);
        emu.state
            .write_space(reg, rax, &base.to_le_bytes())
            .unwrap();
        for i in 0..8 {
            let slice = emu.solver.register_node(SymExpr::Extract {
                expr: Box::new(p_expr.clone()),
                lsb: (i * 8) as u32,
                size: 8,
            });
            emu.state.set_shadow_memory(reg, rax + i, slice);
        }
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::Load,
                Some(run_vn(reg, rdx, 1)),
                vec![constant(ram as i64, 8), run_vn(reg, rax, 8)],
            ),
        );
        assert_eq!(emu.state.read_space(reg, rdx, 1).unwrap(), [0xAA]);
        let loaded = node_expr(&emu, reg, rdx);
        assert_eq!(
            sat(
                &mut emu,
                &[
                    at(base + 0x100),
                    SymExpr::new_neq(loaded, SymExpr::new_const(0xBB, 8))
                ]
            ),
            SatResult::Unsat
        );
    }

    /// A binary op reads each operand's whole value from its bytes: here RAX
    /// holds its value as eight byte slices, so byte 0's node alone is only
    /// the low byte.
    #[test]
    fn a_binop_on_a_value_held_as_slices_reads_the_whole_value() {
        use fission_solver::SymExpr;
        let (mut emu, reg, _ram, _x, x_expr) = run_setup();
        let (rax, rcx) = (0x900u64, 0x920u64);
        emu.state
            .write_space(reg, rax, &RUN_X.to_le_bytes())
            .unwrap();
        for i in 0..8 {
            let slice = emu.solver.register_node(SymExpr::Extract {
                expr: Box::new(x_expr.clone()),
                lsb: (i * 8) as u32,
                size: 8,
            });
            emu.state.set_shadow_memory(reg, rax + i, slice);
        }
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::IntAdd,
                Some(run_vn(reg, rcx, 8)),
                vec![run_vn(reg, rax, 8), constant(1, 8)],
            ),
        );
        assert_eq!(
            emu.state.read_space(reg, rcx, 8).unwrap(),
            (RUN_X + 1).to_le_bytes()
        );
        assert!(shadow_is_concrete(&mut emu, &x_expr, reg, rcx, 8));
        // A unary op the same way (`neg rax`).
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::Int2Comp,
                Some(run_vn(reg, rcx, 8)),
                vec![run_vn(reg, rax, 8)],
            ),
        );
        assert_eq!(
            emu.state.read_space(reg, rcx, 8).unwrap(),
            RUN_X.wrapping_neg().to_le_bytes()
        );
        assert!(shadow_is_concrete(&mut emu, &x_expr, reg, rcx, 8));
    }

    /// `mov al, bl` then `add rax, 1`: RAX is BL's byte under the rest of
    /// the old RAX, not BL's whole register; and a register whose byte 0
    /// is concrete (`mov al, 5`) still adds its symbolic upper bytes.
    #[test]
    fn a_binop_on_a_partly_overwritten_register_reads_each_byte() {
        use fission_solver::{SatResult, SymExpr};
        let (mut emu, reg, _ram, x, x_expr) = run_setup();
        let (rax, rbx, rcx) = (0x900u64, 0x918u64, 0x930u64);
        let y = emu.solver.register_var("y".to_string(), 64);
        let y_expr = emu.solver.nodes().get(&y).unwrap().clone();
        let y_val = 0x0102_0304_0506_0708u64;
        emu.state
            .write_space(reg, rax, &y_val.to_le_bytes())
            .unwrap();
        emu.state
            .write_space(reg, rbx, &RUN_X.to_le_bytes())
            .unwrap();
        for i in 0..8 {
            emu.state.set_shadow_memory(reg, rax + i, y);
            emu.state.set_shadow_memory(reg, rbx + i, x);
        }
        let add_one = run_op(
            PcodeOpcode::IntAdd,
            Some(run_vn(reg, rcx, 8)),
            vec![run_vn(reg, rax, 8), constant(1, 8)],
        );
        let agrees = |emu: &mut Emulator| {
            let concrete = u64::from_le_bytes(
                emu.state
                    .read_space(reg, rcx, 8)
                    .unwrap()
                    .try_into()
                    .unwrap(),
            );
            let shadow = node_expr(emu, reg, rcx);
            sat(
                emu,
                &[
                    SymExpr::new_eq(x_expr.clone(), SymExpr::new_const(RUN_X, 64)),
                    SymExpr::new_eq(y_expr.clone(), SymExpr::new_const(y_val, 64)),
                    SymExpr::new_neq(shadow, SymExpr::new_const(concrete, 64)),
                ],
            ) == SatResult::Unsat
        };
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::Copy,
                Some(run_vn(reg, rax, 1)),
                vec![run_vn(reg, rbx, 1)],
            ),
        );
        step_symbolic(&mut emu, &add_one);
        assert_eq!(
            emu.state.read_space(reg, rcx, 8).unwrap(),
            ((y_val & !0xFF) + 0x89).to_le_bytes()
        );
        assert!(agrees(&mut emu), "after mov al, bl");
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::Copy,
                Some(run_vn(reg, rax, 1)),
                vec![constant(5, 1)],
            ),
        );
        step_symbolic(&mut emu, &add_one);
        assert!(
            emu.state.get_shadow_memory(reg, rcx).is_some(),
            "the upper bytes are still symbolic"
        );
        assert!(agrees(&mut emu), "after mov al, 5");
    }

    /// `div rcx`: x86 divides the 16-byte RDX:RAX, so the p-code's operands
    /// are sixteen bytes wide. The quotient's expression is the 128-bit
    /// division, exact for the concrete run.
    #[test]
    fn a_sixteen_byte_division_is_exact() {
        let (mut emu, reg, _ram, x, x_expr) = run_setup();
        let (dividend, divisor, quotient) = (0xA00u64, 0xA20u64, 0xA40u64);
        // RDX:RAX = 3:x, divided by 0x1_0000_0001.
        let mut high = RUN_X.to_le_bytes().to_vec();
        high.extend_from_slice(&3u64.to_le_bytes());
        emu.state.write_space(reg, dividend, &high).unwrap();
        let mut d = 0x1_0000_0001u64.to_le_bytes().to_vec();
        d.extend_from_slice(&[0; 8]);
        emu.state.write_space(reg, divisor, &d).unwrap();
        for i in 0..8 {
            emu.state.set_shadow_memory(reg, dividend + i, x);
        }
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::IntDiv,
                Some(run_vn(reg, quotient, 16)),
                vec![run_vn(reg, dividend, 16), run_vn(reg, divisor, 16)],
            ),
        );
        let want = ((3u128 << 64) | u128::from(RUN_X)) / 0x1_0000_0001u128;
        assert_eq!(
            emu.state.read_space(reg, quotient, 16).unwrap(),
            want.to_le_bytes()
        );
        assert!(shadow_is_concrete(&mut emu, &x_expr, reg, quotient, 16));
    }

    /// `pxor xmm1, xmm0` with XMM0 symbolic: the output overwrites XMM1, the
    /// concrete operand, which is still read as it was before the op.
    #[test]
    fn a_vector_binop_reads_the_operand_it_overwrites() {
        let (mut emu, reg, _ram, x, x_expr) = run_setup();
        let (xmm0, xmm1) = (0xA00u64, 0xA20u64);
        let mut low = RUN_X.to_le_bytes().to_vec();
        low.extend_from_slice(&[3; 8]);
        emu.state.write_space(reg, xmm0, &low).unwrap();
        emu.state.write_space(reg, xmm1, &[5; 16]).unwrap();
        for i in 0..8 {
            emu.state.set_shadow_memory(reg, xmm0 + i, x);
        }
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::IntXor,
                Some(run_vn(reg, xmm1, 16)),
                vec![run_vn(reg, xmm1, 16), run_vn(reg, xmm0, 16)],
            ),
        );
        assert!(shadow_is_concrete(&mut emu, &x_expr, reg, xmm1, 16));
    }

    /// An x87 add on 10-byte floats has no expression here (floats are
    /// modelled at 4 and 8 bytes): its output is concrete and the
    /// truncation counted, not an 8-byte float on ten bytes.
    #[test]
    fn a_ten_byte_float_binop_is_left_concrete_and_counted() {
        let (mut emu, reg, _ram, x, _x_expr) = run_setup();
        let (st0, st1, out) = (0xA00u64, 0xA20u64, 0xA40u64);
        emu.state.write_space(reg, st0, &[0; 10]).unwrap();
        emu.state.write_space(reg, st1, &[0; 10]).unwrap();
        for i in 0..8 {
            emu.state.set_shadow_memory(reg, st0 + i, x);
        }
        for i in 0..10 {
            emu.state.set_shadow_memory(reg, out + i, x);
        }
        let before = emu.metrics.shadow_width_truncations;
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::FloatAdd,
                Some(run_vn(reg, out, 10)),
                vec![run_vn(reg, st0, 10), run_vn(reg, st1, 10)],
            ),
        );
        for i in 0..10 {
            assert_eq!(emu.state.get_shadow_memory(reg, out + i), None, "byte {i}");
        }
        assert!(emu.metrics.shadow_width_truncations > before);
    }

    /// A unary float op on a 10-byte x87 value, and a cast that writes one
    /// (`fild`), have no expression here: the output is concrete and the
    /// truncation counted, not a 64-bit float on ten bytes.
    #[test]
    fn a_ten_byte_float_unop_or_cast_is_left_concrete_and_counted() {
        let (mut emu, reg, _ram, x, _x_expr) = run_setup();
        let (src, out) = (0xA00u64, 0xA40u64);
        emu.state.write_space(reg, src, &[0; 10]).unwrap();
        for i in 0..8 {
            emu.state.set_shadow_memory(reg, src + i, x);
        }
        for (opcode, in_size) in [
            (PcodeOpcode::FloatNeg, 10),
            (PcodeOpcode::FloatInt2Float, 8),
        ] {
            for i in 0..10 {
                emu.state.set_shadow_memory(reg, out + i, x);
            }
            let before = emu.metrics.shadow_width_truncations;
            step_symbolic(
                &mut emu,
                &run_op(
                    opcode,
                    Some(run_vn(reg, out, 10)),
                    vec![run_vn(reg, src, in_size)],
                ),
            );
            for i in 0..10 {
                assert_eq!(
                    emu.state.get_shadow_memory(reg, out + i),
                    None,
                    "{opcode:?} byte {i}"
                );
            }
            assert!(emu.metrics.shadow_width_truncations > before, "{opcode:?}");
        }
    }

    /// `mov al, 5` then `movzx eax, ah`: AH is still byte 1 of the old RAX
    /// after a write to the byte before it.
    #[test]
    fn a_write_to_al_leaves_ah_its_own_byte() {
        let (mut emu, reg, _ram, x, x_expr) = run_setup();
        let (rax, rdx) = (0x900u64, 0x940u64);
        emu.state
            .write_space(reg, rax, &RUN_X.to_le_bytes())
            .unwrap();
        for i in 0..8 {
            emu.state.set_shadow_memory(reg, rax + i, x);
        }
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::Copy,
                Some(run_vn(reg, rax, 1)),
                vec![constant(5, 1)],
            ),
        );
        step_symbolic(
            &mut emu,
            &run_op(
                PcodeOpcode::IntZExt,
                Some(run_vn(reg, rdx, 4)),
                vec![run_vn(reg, rax + 1, 1)],
            ),
        );
        assert_eq!(emu.state.read_space(reg, rdx, 4).unwrap(), [0x77, 0, 0, 0]);
        assert!(shadow_is_concrete(&mut emu, &x_expr, reg, rdx, 4));
    }

    /// Every opcode `CompactOp::of` accepts has a closure, so no compact op
    /// is left out of a run for want of one. Walks every opcode there is
    /// (`to_flat_u32` numbers each one), not a list kept by hand.
    #[test]
    fn every_compact_opcode_has_a_threaded_closure() {
        let layout = MachineState::new();
        let (reg, uniq) = (layout.register_space(), layout.unique_space());
        let operand = |offset| Varnode {
            space_id: reg,
            offset,
            size: 4,
            is_constant: false,
            constant_val: 0,
        };
        let mut seen = std::collections::HashSet::new();
        let mut compact = 0;
        for n in 0..=u8::MAX {
            let opcode = PcodeOpcode::from_flat_u32(u32::from(n));
            if !seen.insert(opcode) {
                continue;
            }
            // One input or two, whichever the opcode takes.
            let accepted: Vec<CompactOp> = [vec![operand(8)], vec![operand(8), operand(16)]]
                .into_iter()
                .filter_map(|inputs| {
                    let op = PcodeOp {
                        seq_num: 0,
                        opcode,
                        address: 0,
                        output: Some(operand(0)),
                        inputs,
                        asm_mnemonic: None,
                    };
                    CompactOp::of(&op, reg, uniq)
                })
                .collect();
            if !accepted.is_empty() {
                compact += 1;
            }
            for op in &accepted {
                assert!(thread_of(op).is_some(), "no closure for {opcode:?}");
            }
        }
        // Copy, Cast and the thirty integer and boolean value ops.
        assert_eq!(compact, 32);
    }

    /// The compact path and the evaluator give every value op the same
    /// result, over random operand sizes, slots and values. Both compute the
    /// value with `int_value_op`; what this checks is the compact path's
    /// operand reads and result stores (widths, constant masking, the unique
    /// table across a page edge) against the evaluator's.
    #[test]
    fn compact_and_threaded_ops_agree_with_the_evaluator() {
        use crate::pcode::eval::Evaluator;
        use PcodeOpcode as Op;
        let opcodes = [
            Op::Copy,
            Op::IntAdd,
            Op::IntSub,
            Op::IntMult,
            Op::IntAnd,
            Op::IntOr,
            Op::IntXor,
            Op::IntLeft,
            Op::IntRight,
            Op::IntSRight,
            Op::IntNegate,
            Op::Int2Comp,
            Op::IntEqual,
            Op::IntNotEqual,
            Op::IntLess,
            Op::IntLessEqual,
            Op::IntSLess,
            Op::IntSLessEqual,
            Op::IntCarry,
            Op::IntSCarry,
            Op::IntSBorrow,
            Op::IntZExt,
            Op::IntSExt,
            Op::SubPiece,
            Op::Piece,
            Op::PopCount,
            Op::LzCount,
            Op::BoolNegate,
            Op::BoolAnd,
            Op::BoolOr,
            Op::BoolXor,
        ];
        let unary = |op: Op| {
            matches!(
                op,
                Op::Copy
                    | Op::IntNegate
                    | Op::Int2Comp
                    | Op::IntZExt
                    | Op::IntSExt
                    | Op::PopCount
                    | Op::LzCount
                    | Op::BoolNegate
            )
        };
        let layout = MachineState::new();
        let (reg, uniq) = (layout.register_space(), layout.unique_space());
        let mut seed = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let sizes = [1u32, 2, 3, 4, 8];
        // Both byte orders: register and unique values are kept in the
        // guest's, so a closure that assumed one would reverse them.
        for (big_endian, opcode) in [false, true]
            .into_iter()
            .flat_map(|be| opcodes.iter().map(move |&op| (be, op)))
        {
            for _ in 0..300 {
                let varnode = |allow_const: bool, next: &mut dyn FnMut() -> u64| {
                    let size = sizes[(next() % sizes.len() as u64) as usize];
                    match next() % if allow_const { 3 } else { 2 } {
                        0 => Varnode {
                            space_id: reg,
                            offset: next() % 0x400,
                            size,
                            is_constant: false,
                            constant_val: 0,
                        },
                        // Near a page edge of the unique table, now and then.
                        1 => Varnode {
                            space_id: uniq,
                            offset: if next() % 4 == 0 {
                                0x1000 - u64::from(size) + next() % u64::from(size)
                            } else {
                                0x2000 + next() % 0x800
                            },
                            size,
                            is_constant: false,
                            constant_val: 0,
                        },
                        _ => {
                            // Small values half the time: shift amounts and
                            // SUBPIECE offsets that land inside the width.
                            let value = if next() % 2 == 0 { next() % 70 } else { next() };
                            constant(value as i64, size)
                        }
                    }
                };
                let out = varnode(false, &mut next);
                let mut inputs = vec![varnode(true, &mut next)];
                if !unary(opcode) {
                    inputs.push(varnode(true, &mut next));
                }
                let op = PcodeOp {
                    seq_num: 0,
                    opcode,
                    address: 0,
                    output: Some(out.clone()),
                    inputs: inputs.clone(),
                    asm_mnemonic: None,
                };
                let compact = CompactOp::of(&op, reg, uniq).expect("all operands are compact");

                let mut by_evaluator = MachineState::new();
                by_evaluator.spaces_layout.big_endian = big_endian;
                for vn in inputs.iter().filter(|vn| !vn.is_constant) {
                    let bytes: Vec<u8> = (0..vn.size).map(|_| next() as u8).collect();
                    by_evaluator
                        .write_space(vn.space_id, vn.offset, &bytes)
                        .unwrap();
                }
                let mut by_compact = by_evaluator.clone();
                let mut by_thread = by_evaluator.clone();
                let mut solver = fission_solver::Solver::new();
                Evaluator::concrete(&mut by_evaluator, &mut solver)
                    .step(&op)
                    .expect("evaluator step");
                by_compact.run_compact(&compact);
                thread_of(&compact).expect("a closure for every compact opcode")(&mut by_thread);

                let want = by_evaluator
                    .read_space(out.space_id, out.offset, out.size as usize)
                    .unwrap();
                let got = by_compact
                    .read_space(out.space_id, out.offset, out.size as usize)
                    .unwrap();
                assert_eq!(
                    got, want,
                    "{opcode:?} be={big_endian} out={out:?} inputs={inputs:?}"
                );
                assert_eq!(by_compact.host_reg_file, by_evaluator.host_reg_file);
                // The threaded closure, the same as the compact op, unique
                // table included.
                let threaded = by_thread
                    .read_space(out.space_id, out.offset, out.size as usize)
                    .unwrap();
                assert_eq!(
                    threaded, want,
                    "threaded {opcode:?} be={big_endian} out={out:?} inputs={inputs:?}"
                );
                assert_eq!(by_thread.host_reg_file, by_compact.host_reg_file);
                assert_eq!(
                    by_thread.read_space_readonly(uniq, 0, 0x3000).unwrap(),
                    by_compact.read_space_readonly(uniq, 0, 0x3000).unwrap(),
                );
            }
        }
    }

    /// Temporaries written before a shadow first lands on unique space are
    /// still there after it, and register writes are visible through every
    /// read path whether or not they also reached the space's pages.
    #[test]
    fn unique_table_moves_to_the_space_map_when_shadowed() {
        let mut state = MachineState::new();
        let (reg, uniq) = (state.register_space(), state.unique_space());
        state.write_space(uniq, 0xFFE, &[1, 2, 3, 4]).unwrap();
        state.write_space(reg, 0x10, &[9, 8]).unwrap();
        assert_eq!(
            state.read_space_readonly(uniq, 0xFFE, 4).unwrap(),
            [1, 2, 3, 4]
        );
        assert_eq!(state.read_space_readonly(reg, 0x10, 2).unwrap(), [9, 8]);

        state.set_shadow_memory(uniq, 0x2000, 7);
        state.set_shadow_memory(reg, 0x40, 7);
        assert!(state.unique_shadowed && state.register_shadowed);
        assert_eq!(state.read_space(uniq, 0xFFE, 4).unwrap(), [1, 2, 3, 4]);
        assert_eq!(state.get_shadow_memory(uniq, 0x2000), Some(7));
        // A concrete write clears the shadow it covers, in both spaces.
        state.write_space(uniq, 0x2000, &[5]).unwrap();
        state.write_space(reg, 0x40, &[5]).unwrap();
        assert_eq!(state.get_shadow_memory(uniq, 0x2000), None);
        assert_eq!(state.get_shadow_memory(reg, 0x40), None);
        assert_eq!(state.read_space(reg, 0x40, 1).unwrap(), [5]);
        assert_eq!(state.read_space(reg, 0x10, 2).unwrap(), [9, 8]);
    }

    // ── Threaded runs ────────────────────────────────────────────────────

    fn op_with(opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
        PcodeOp {
            seq_num: 0,
            opcode,
            address: 0x1000,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    fn space_varnode(space_id: u64, offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    /// One instruction that loops forever inside itself: a compact op, then
    /// `body` compact ops and a branch back to the first of them. The
    /// p-code fuse ends it. Wherever the fuse falls -- inside a run or on
    /// the branch -- the threaded path stops at the same op as the op-by-op
    /// one, with the same count and the same registers.
    #[test]
    fn the_p_code_fuse_trips_at_the_same_op_in_a_threaded_run() {
        for body in 1..=6u64 {
            let run = |threaded: bool| {
                let mut emu = test_emulator();
                emu.thread_blocks = threaded;
                emu.max_inst = Some(1);
                let reg = emu.state.register_space();
                let counter = || space_varnode(reg, 0x300, 4);
                let mut ops = vec![op_with(
                    PcodeOpcode::Copy,
                    Some(space_varnode(reg, 0x308, 4)),
                    vec![constant(1, 4)],
                )];
                for _ in 0..body {
                    ops.push(op_with(
                        PcodeOpcode::IntAdd,
                        Some(counter()),
                        vec![counter(), constant(1, 4)],
                    ));
                }
                // Back to op 1, as a relative delta the block resolves.
                let back = -(body as i32);
                ops.push(op_with(
                    PcodeOpcode::CBranch,
                    None,
                    vec![
                        Varnode {
                            space_id: 0,
                            offset: u64::from(back as u32),
                            size: 4,
                            is_constant: true,
                            constant_val: i64::from(back),
                        },
                        constant(1, 1),
                    ],
                ));
                let insns = [GuestInsn {
                    pc: 0x1000,
                    len: 4,
                    ops,
                }];
                let error = emu
                    .interpret_translation_block(&insns)
                    .err()
                    .map(|e| e.to_string());
                (
                    error,
                    emu.pcode_ops,
                    emu.state.read_space(reg, 0x300, 4).unwrap(),
                )
            };
            let threaded = run(true);
            assert!(
                threaded
                    .0
                    .as_deref()
                    .is_some_and(|e| e.contains("p-code budget")),
                "{threaded:?}"
            );
            assert_eq!(threaded, run(false), "a loop body of {body}");
        }
    }

    /// A shadow put on registers or temporaries while shadow mode is off
    /// moves temporaries to the space map, and the next concrete write
    /// clears it. A threaded run, which neither reads nor clears a shadow,
    /// must not run then.
    #[test]
    fn a_threaded_run_steps_aside_while_anything_is_shadowed() {
        let run = |threaded: bool| {
            let mut emu = test_emulator();
            emu.thread_blocks = threaded;
            let (reg, uniq) = (emu.state.register_space(), emu.state.unique_space());
            emu.state.set_shadow_memory(uniq, 0x2000, 7);
            emu.state.set_shadow_memory(reg, 0x40, 7);
            let insns = [GuestInsn {
                pc: 0x1000,
                len: 4,
                ops: vec![
                    op_with(
                        PcodeOpcode::Copy,
                        Some(space_varnode(uniq, 0x2008, 4)),
                        vec![constant(5, 4)],
                    ),
                    op_with(
                        PcodeOpcode::Copy,
                        Some(space_varnode(reg, 0x300, 4)),
                        vec![space_varnode(uniq, 0x2008, 4)],
                    ),
                    op_with(
                        PcodeOpcode::Copy,
                        Some(space_varnode(reg, 0x40, 1)),
                        vec![constant(1, 1)],
                    ),
                    op_with(
                        PcodeOpcode::Branch,
                        None,
                        vec![space_varnode(emu.state.ram_space(), 0x2000, 8)],
                    ),
                ],
            }];
            emu.interpret_translation_block(&insns).expect("block");
            (
                emu.state.read_space(uniq, 0x2008, 4).unwrap(),
                emu.state.read_space(reg, 0x300, 4).unwrap(),
                emu.state.get_shadow_memory(reg, 0x40),
            )
        };
        let threaded = run(true);
        assert_eq!(threaded, (vec![5, 0, 0, 0], vec![5, 0, 0, 0], None));
        assert_eq!(threaded, run(false));
    }

    #[test]
    fn hexagon_min_userop_returns_signed_smaller_operand() {
        let mut emu = test_emulator();
        emu.userop_map.insert(0x70, "min".to_string());
        let reg = emu.state.register_space();
        let out = space_varnode(reg, 0x300, 4);
        let insns = [GuestInsn {
            pc: 0x1000,
            len: 4,
            ops: vec![op_with(
                PcodeOpcode::CallOther,
                Some(out),
                vec![constant(0x70, 4), constant(0xffff_fffb, 4), constant(3, 4)],
            )],
        }];
        emu.interpret_translation_block(&insns)
            .expect("min userop runs");
        assert_eq!(
            emu.state.read_space(reg, 0x300, 4).unwrap(),
            vec![0xfb, 0xff, 0xff, 0xff],
            "min(-5, 3) must be -5"
        );
    }
}
