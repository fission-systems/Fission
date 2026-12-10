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

use crate::fp_environment::{FpEnvironment, FpRegisters};
use anyhow::{Result, bail};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};

use crate::block::{GuestInsn, remap_relative_branches};
use crate::core::{Emulator, GuestTrap};
use crate::pcode::eval::{Evaluator, StepResult};

/// How a block stopped.
pub enum InterpExit {
    /// Control left the block for this address.
    Branch(u64),
    /// The block ran off its end.
    FallThrough(u64),
    /// The guest asked to stop (`exit` HLE, halt).
    Halt,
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
    /// One instruction whose only op is an unconditional branch to itself:
    /// x86 `hlt` (which SLEIGH lifts as `goto inst_start`) or `jmp .`. It
    /// changes nothing but the instruction count, so only a budget or an
    /// outside event ends it. See `Emulator::skip_self_loop`.
    pub(crate) self_loop: bool,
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

impl PreparedBlock {
    pub fn new(insns: Vec<GuestInsn>, register: u64, unique: u64) -> Result<Self> {
        if insns.is_empty() {
            bail!("interpreter: empty translation block");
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
        // Flat indices where an instruction that holds a userop ends: the
        // block can exit there (a signal made deliverable), so no op before
        // it may be dropped for a write after it.
        let mut userop_insn_ends: Vec<usize> = Vec::new();
        for insn in &insns {
            let base = flat.len();
            while starts_at.len() <= base {
                starts_at.push(Vec::new());
            }
            starts_at[base].push((insn.pc, insn.len));
            for (local_i, op) in insn.ops.iter().enumerate() {
                let mut op = op.clone();
                remap_relative_branches(&mut op, base, local_i, insn.ops.len());
                flat.push(op);
            }
            if insn
                .ops
                .iter()
                .any(|op| op.opcode == PcodeOpcode::CallOther)
            {
                userop_insn_ends.push(flat.len());
            }
        }
        while starts_at.len() <= flat.len() {
            starts_at.push(Vec::new());
        }
        let dead = dead_value_ops(&flat, register, unique, &userop_insn_ends);
        let memory = |vn: &Varnode| {
            !vn.is_constant && vn.space_id != 0 && vn.space_id != register && vn.space_id != unique
        };
        let compact = flat
            .iter()
            .map(|op| CompactOp::of(op, register, unique))
            .collect();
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
            self_loop,
        })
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
/// - **The end of an instruction that holds a userop is a barrier** (the flat
///   indices in `userop_insn_ends`). A userop can leave a signal deliverable,
///   and the block then exits at that instruction boundary, before the next
///   instruction overwrites what this one computed after the userop. The
///   write the exit leaves behind has to have been made.
///
/// A block is also cut short by the instruction budget, but only the budget's
/// last few instructions run as a block slice, which this never sees whole.
pub(crate) fn dead_value_ops(
    flat: &[PcodeOp],
    register: u64,
    unique: u64,
    userop_insn_ends: &[usize],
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
        if userop_insn_ends.contains(&(index + 1)) {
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

impl Emulator {
    fn ieee_fp_environment(&mut self, op: &PcodeOp) -> anyhow::Result<Option<FpEnvironment>> {
        let Some(out) = &op.output else {
            return Ok(None);
        };
        let x86 = self.arch.name.starts_with("x86:");
        let arm = self.arch.name.starts_with("AARCH64");
        // Extended-width arithmetic and narrowing conversions belong to
        // x87, independently of the SSE MXCSR control/status register.
        let x87_domain = match (op.opcode, op.inputs.as_slice()) {
            (PcodeOpcode::FloatFloat2Float, [a])
                if matches!(out.size, 4 | 8) && a.size == 10 =>
            {
                Some(FpRegisters::X87Store)
            }
            (
                PcodeOpcode::FloatAdd
                | PcodeOpcode::FloatSub
                | PcodeOpcode::FloatMult
                | PcodeOpcode::FloatDiv,
                [a, b],
            ) if out.size == 10 && a.size == 10 && b.size == 10 => {
                Some(FpRegisters::X87Arithmetic)
            }
            (PcodeOpcode::FloatSqrt, [a]) if out.size == 10 && a.size == 10 => {
                Some(FpRegisters::X87Arithmetic)
            }
            _ => None,
        };
        if x86 && let Some(domain) = x87_domain {
            anyhow::ensure!(
                !matches!(self.shadow_mode, crate::observe::ShadowMode::Symbolic),
                "symbolic x87 dynamic rounding not implemented"
            );
            let control = self.read_register_u64("FPUControlWord")?;
            let status = self.read_register_u64("FPUStatusWord")?;
            self.read_register_u64("C1")?;
            return Ok(Some(FpEnvironment::new(domain, control, status)?));
        }
        let ieee_size = |size| matches!(size, 4 | 8) || (arm && size == 2);
        if !(x86 || arm) || !ieee_size(out.size) {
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
            (PcodeOpcode::FloatInt2Float, [a]) => matches!(a.size, 1 | 2 | 4 | 8),
            _ => false,
        };
        if !admitted {
            return Ok(None);
        }
        let env = if x86 {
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

        // The instruction whose execution left a signal deliverable: the block
        // ends at the boundary right after it. See the CALLOTHER arm.
        let mut signal_after: Option<u64> = None;

        while idx < flat.len() {
            // Exit at the first instruction that starts here unless the raising
            // instruction itself starts here (a relative branch back into it,
            // where a zero-op instruction can be listed ahead of it).
            if let Some(raised_at) = signal_after
                && let Some(&(next_pc, _)) = starts_at[idx].first()
                && starts_at[idx].iter().all(|&(pc, _)| pc != raised_at)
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

            // Nothing shadows registers or temporaries: a compact op needs
            // none of the bookkeeping below (it touches no memory, can fault
            // nowhere and carries no taint).
            if let Some(compact) = &block.compact[idx]
                && shadow_off
                && !self.state.register_shadowed
                && !self.state.unique_shadowed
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
                match op.opcode {
                    PcodeOpcode::Load => Some((
                        self.varnode_value(&op.inputs[1]),
                        op.output.as_ref().map_or(0, |o| o.size),
                        false,
                        0,
                    )),
                    PcodeOpcode::Store => Some((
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
            let fp_env = self.ieee_fp_environment(op)?;
            // The x87 status writes are interpreter-side effects rather than
            // explicit p-code outputs. Save them before a potentially faulting
            // direct memory conversion or the following STORE.
            if enforce_page_faults
                && fp_env.is_some_and(|env| {
                    matches!(env.registers, FpRegisters::X87Store | FpRegisters::X87Arithmetic)
                })
            {
                let (_, status_offset, status_size) =
                    self.register_location("FPUStatusWord")?;
                let (_, c1_offset, c1_size) = self.register_location("C1")?;
                self.extend_instruction_checkpoint(&[
                    (status_offset, status_size),
                    (c1_offset, c1_size),
                ]);
            }
            let (step, unimplemented, fp_status) = {
                let mut evaluator = Evaluator::concrete(&mut self.state, &mut self.solver)
                    .with_nan_policy(self.arch.nan_policy)
                    .with_default_nan(self.arch.default_nan)
                    .with_trunc_overflow(self.arch.trunc_overflow)
                    .with_float_arithmetic(self.arch.float_arithmetic);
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
                        FpRegisters::Arm => "FPSR",
                        FpRegisters::X87Store | FpRegisters::X87Arithmetic => "FPUStatusWord",
                    };
                    self.write_register_u64(name, status)?;
                }
                if matches!(env.registers, FpRegisters::X87Store | FpRegisters::X87Arithmetic) {
                    self.write_register_u64("C1", (status >> 9) & 1)?;
                }
            }
            if let Some(opcode) = unimplemented {
                self.metrics.note_unimplemented(opcode);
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
                    if self.halt_requested {
                        return Ok(InterpExit::Halt);
                    }
                    return Ok(InterpExit::Branch(addr));
                }
                StepResult::CBranch {
                    condition_val,
                    condition_node,
                    true_rel_idx,
                    true_addr,
                } => {
                    let mut stopped_at_fallthrough = None;
                    let cond_node = condition_node.or_else(|| {
                        let cond_vn = &op.inputs[1];
                        if cond_vn.is_constant {
                            None
                        } else {
                            self.state
                                .get_shadow_memory(cond_vn.space_id, cond_vn.offset)
                        }
                    });

                    if let Some(taken_pc) = true_addr {
                        let branch_pc = self.pc;
                        if let Some(fallthrough_pc) = instruction_fallthroughs.get(&branch_pc) {
                            let condition = &op.inputs[1];
                            self.note_tainted_conditional_branch(
                                branch_pc,
                                condition.space_id,
                                condition.offset,
                                taken_pc,
                                *fallthrough_pc,
                            );

                            if let Some(node) = cond_node {
                                let alt_addr = if condition_val {
                                    *fallthrough_pc
                                } else {
                                    taken_pc
                                };
                                self.sym_events.push(crate::core::SymBranch {
                                    step_index: self.inst_count,
                                    pc: branch_pc,
                                    condition_val_taken: condition_val,
                                    condition_node: Some(node),
                                    alt_rel_idx: None,
                                    alt_addr: Some(alt_addr),
                                });
                                if self.concolic_stop_on_branch {
                                    self.sym_stop_requested = true;
                                    tracing::debug!(
                                        "Interpreter concolic gate STOP: node={} taken={} pc=0x{:X}",
                                        node,
                                        condition_val,
                                        branch_pc
                                    );
                                    if !condition_val {
                                        stopped_at_fallthrough = Some(*fallthrough_pc);
                                    }
                                }
                            }
                        }
                    }
                    if let Some(ft) = stopped_at_fallthrough {
                        return Ok(InterpExit::FallThrough(ft));
                    }
                    if !condition_val {
                        idx += 1;
                    } else if let Some(rel) = true_rel_idx {
                        if rel >= flat.len() {
                            return Ok(InterpExit::FallThrough(fallthrough));
                        }
                        idx = rel;
                    } else if let Some(addr) = true_addr {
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
                    if crate::arch::vector::is_vector_userop(&flat[idx], &self.userop_map) {
                        let op = flat[idx].clone();
                        if !crate::arch::vector::answer_vector_userop_checked(self, &op)? {
                            let name = self
                                .userop_map
                                .get(&userop_id)
                                .cloned()
                                .unwrap_or_else(|| format!("userop_{userop_id}"));
                            self.metrics.note_unhandled_userop(&name);
                        }
                        idx += 1;
                        continue;
                    }
                    let site = self.pc;
                    self.call_other(userop_id, &input_vals, output_size)?;
                    if let Some(out) = flat[idx].output.clone() {
                        // The userop's data result, not its control result
                        // (halt, jump, continue): AArch64's
                        // ExclusiveMonitorPass continues with a data result
                        // of one, and reading the control result as data
                        // sent every exclusive store down the failing path.
                        let result = self.callother_result;
                        let mut evaluator = Evaluator::concrete(&mut self.state, &mut self.solver);
                        evaluator.write_varnode_u64(&out, result)?;
                    }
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
                    if signal_after.is_none() && self.signals.peek_deliverable().is_some() {
                        signal_after = Some(site);
                    }
                    idx += 1;
                }
            }
        }

        // Trailing instructions that lifted to nothing: reached only by
        // falling out of the block. Past an instruction that left a signal
        // deliverable they are the next block's.
        if let Some(raised_at) = signal_after
            && let Some(&(next_pc, _)) = starts_at[flat.len()].first()
            && starts_at[flat.len()].iter().all(|&(pc, _)| pc != raised_at)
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

    /// Run a userop (`CALLOTHER`) through the OS layer: a syscall, or a
    /// named userop the environment answers. Its data result is left in
    /// `callother_result`; the control result is applied to the emulator
    /// (`halt_requested`, `pc_override`, `task_switch_requested`).
    pub(crate) fn call_other(
        &mut self,
        userop_id: u32,
        input_vals: &[u64],
        output_size: u32,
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
        if userop_name == "invalidInstructionException" {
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
        if matches!(userop_name.as_str(), "_fxsave" | "_fxsave64" | "_fxrstor" | "_fxrstor64") {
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
        let os = std::sync::Arc::clone(&self.os);
        let result = if crate::os::env::is_syscall_userop(&userop_name) {
            os.dispatch_hle(self, "syscall").unwrap_or_else(|e| {
                tracing::warn!("syscall dispatch error: {:?}", e);
                // The run goes on as if the call had returned, so the value
                // after it is one nothing answered. Say so.
                self.metrics.note_hle_miss("syscall (dispatch error)");
                HleResult::Continue
            })
        } else {
            os.dispatch_userop(self, &userop_name, input_vals, output_size)
                .unwrap_or_else(|e| {
                    tracing::warn!("CallOther dispatch error: {:?}", e);
                    // A failed dispatch is swallowed into a no-op: the output
                    // keeps whatever it held, which nothing answered.
                    self.metrics
                        .note_unhandled_userop(&format!("{userop_name} (dispatch error)"));
                    HleResult::Continue
                })
        };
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
        }
        Ok(())
    }

    /// The inputs of `op` as they were before it ran: concrete values and
    /// per-byte shadow nodes.
    fn snapshot_symbolic_op(&mut self, op: &fission_pcode_ir::ir::PcodeOp) -> SymbolicOpSnapshot {
        let values = op.inputs.iter().map(|vn| self.varnode_value(vn)).collect();
        let shadows = op
            .inputs
            .iter()
            .map(|vn| {
                if vn.is_constant {
                    return Vec::new();
                }
                (0..u64::from(vn.size).min(64))
                    .map(|i| self.state.get_shadow_memory(vn.space_id, vn.offset + i))
                    .collect()
            })
            .collect();
        SymbolicOpSnapshot { values, shadows }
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
        use crate::shadow_ops::{
            SymBinOpKind, SymUnOpKind, apply_shadow_copy_from_snapshot, shadow_binop, shadow_load,
            shadow_store, shadow_unop,
        };

        // Copy / Cast / IntZExt / IntSExt already captured per-byte input shadows in
        // `snapshot`; apply directly from the snapshot before the in-place restore loop
        // so overlaps, >64B truncations, and defined input widths match JIT identically.
        if matches!(
            op.opcode,
            PcodeOpcode::Copy | PcodeOpcode::Cast | PcodeOpcode::IntZExt | PcodeOpcode::IntSExt
        ) {
            if let Some(out) = op.output.as_ref().filter(|o| !o.is_constant)
                && let Some(in0) = op.inputs.first()
            {
                let extend_high = matches!(op.opcode, PcodeOpcode::IntZExt | PcodeOpcode::IntSExt);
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
                    extend_high,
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
        match op.opcode {
            PcodeOpcode::Load => {
                if let Some(out) = &op.output {
                    if !out.is_constant && op.inputs.len() >= 2 {
                        let space_id = op.inputs[0].constant_val as u64;
                        let in1 = &op.inputs[1];
                        let addr = value(1);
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
                    );
                }
            }
            PcodeOpcode::IntAdd
            | PcodeOpcode::IntSub
            | PcodeOpcode::IntMult
            | PcodeOpcode::IntAnd
            | PcodeOpcode::IntOr
            | PcodeOpcode::IntXor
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
            | PcodeOpcode::BoolAnd
            | PcodeOpcode::BoolOr
            | PcodeOpcode::BoolXor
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
                            // A boolean's operands are 0 or 1, so the bitwise
                            // expression is the boolean one.
                            PcodeOpcode::BoolAnd => SymBinOpKind::And as u32,
                            PcodeOpcode::BoolOr => SymBinOpKind::Or as u32,
                            PcodeOpcode::BoolXor => SymBinOpKind::Xor as u32,
                            // A field offset into a structure: an addition.
                            PcodeOpcode::PtrSub => SymBinOpKind::Add as u32,
                            _ => unreachable!(),
                        };
                        shadow_binop(
                            self,
                            out.space_id,
                            out.offset,
                            out.size as u64,
                            if in0.is_constant { 0 } else { in0.space_id },
                            if in0.is_constant { 0 } else { in0.offset },
                            a_val,
                            if in0.is_constant { 8 } else { in0.size as u64 },
                            if in1.is_constant { 0 } else { in1.space_id },
                            if in1.is_constant { 0 } else { in1.offset },
                            b_val,
                            if in1.is_constant { 8 } else { in1.size as u64 },
                            kind,
                        );
                    }
                }
            }
            PcodeOpcode::IntNegate
            | PcodeOpcode::Int2Comp
            | PcodeOpcode::BoolNegate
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
                        let a_val = value(0);
                        let kind = match op.opcode {
                            PcodeOpcode::IntNegate => SymUnOpKind::Not as u32,
                            PcodeOpcode::Int2Comp => SymUnOpKind::Neg as u32,
                            PcodeOpcode::BoolNegate => SymUnOpKind::BoolNot as u32,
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
                        shadow_unop(
                            self,
                            out.space_id,
                            out.offset,
                            out.size as u64,
                            if in0.is_constant { 0 } else { in0.space_id },
                            if in0.is_constant { 0 } else { in0.offset },
                            a_val,
                            if in0.is_constant { 8 } else { in0.size as u64 },
                            kind,
                        );
                    }
                }
            }
            // An op with no symbolic model ends with no expression on its
            // output. Its concrete write cleared that shadow, but the restore
            // above may have put an input's back on bytes the op overwrote
            // (`EAX = INT_LEFT EAX, 1` would keep the old `EAX`'s
            // expression), so clear it again.
            _ => {
                if let Some(out) = op.output.as_ref().filter(|o| !o.is_constant) {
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
    shadows: Vec<Vec<Option<u32>>>,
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
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/x64_static_printf_malloc.elf");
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
            for i in 0..8 {
                assert_eq!(
                    emu.state.get_shadow_memory(reg, out + i),
                    Some(x),
                    "{opcode:?}: output byte {i} lost the input's expression"
                );
            }
            for i in 0..8 {
                emu.state.clear_shadow_memory(reg, out + i);
            }
        }
    }

    /// The compact path and the evaluator give every value op the same
    /// result, over random operand sizes, slots and values. Both compute the
    /// value with `int_value_op`; what this checks is the compact path's
    /// operand reads and result stores (widths, constant masking, the unique
    /// table across a page edge) against the evaluator's.
    #[test]
    fn compact_ops_agree_with_the_evaluator() {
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
        for opcode in opcodes {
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
                for vn in inputs.iter().filter(|vn| !vn.is_constant) {
                    let bytes: Vec<u8> = (0..vn.size).map(|_| next() as u8).collect();
                    by_evaluator
                        .write_space(vn.space_id, vn.offset, &bytes)
                        .unwrap();
                }
                let mut by_compact = by_evaluator.clone();
                let mut solver = fission_solver::Solver::new();
                Evaluator::concrete(&mut by_evaluator, &mut solver)
                    .step(&op)
                    .expect("evaluator step");
                by_compact.run_compact(&compact);

                let want = by_evaluator
                    .read_space(out.space_id, out.offset, out.size as usize)
                    .unwrap();
                let got = by_compact
                    .read_space(out.space_id, out.offset, out.size as usize)
                    .unwrap();
                assert_eq!(got, want, "{opcode:?} out={out:?} inputs={inputs:?}");
                assert_eq!(by_compact.host_reg_file, by_evaluator.host_reg_file);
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
}
