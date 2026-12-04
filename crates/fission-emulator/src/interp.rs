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

use anyhow::{Result, bail};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};

use crate::block::{GuestInsn, remap_relative_branches};
use crate::core::Emulator;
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
    /// Which compact ops a chained run may leave for the next block to
    /// make dead (see [`Deferral`]).
    deferral: Deferral,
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
        match slot {
            Slot::Const(value) => value,
            Slot::Reg(off) => crate::pcode::state::le_load(
                &self.host_reg_file[off as usize..off as usize + usize::from(size)],
            ),
            Slot::Uniq(off) => self.unique_file.load(u64::from(off), usize::from(size)),
        }
    }

    #[inline(always)]
    fn compact_store(&mut self, slot: Slot, size: u8, value: u64) {
        match slot {
            Slot::Reg(off) => crate::pcode::state::le_store(
                &mut self.host_reg_file[off as usize..off as usize + usize::from(size)],
                value,
            ),
            Slot::Uniq(off) => self
                .unique_file
                .store(u64::from(off), usize::from(size), value),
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
        }
        while starts_at.len() <= flat.len() {
            starts_at.push(Vec::new());
        }
        let dead = dead_value_ops(&flat, register, unique);
        let memory = |vn: &Varnode| {
            !vn.is_constant && vn.space_id != 0 && vn.space_id != register && vn.space_id != unique
        };
        let compact: Vec<Option<CompactOp>> = flat
            .iter()
            .map(|op| CompactOp::of(op, register, unique))
            .collect();
        let deferral = Deferral::of(
            &flat,
            &dead,
            &compact,
            &starts_at,
            &checkpoints,
            register,
            unique,
        );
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
            deferral,
            dead,
            facts,
            compact,
            self_loop,
        })
    }
}

/// A byte range of one space: `(space, first byte, one past the last)`.
type ByteRange = (u64, u64, u64);

fn byte_range(vn: &Varnode) -> ByteRange {
    (
        vn.space_id,
        vn.offset,
        vn.offset.saturating_add(u64::from(vn.size)),
    )
}

fn overlaps(a: &ByteRange, b: &ByteRange) -> bool {
    a.0 == b.0 && a.1 < b.2 && b.1 < a.2
}

fn covers(outer: &ByteRange, inner: &ByteRange) -> bool {
    outer.0 == inner.0 && outer.1 <= inner.1 && inner.2 <= outer.2
}

/// No op is deferred at this index.
const NOT_DEFERRED: u8 = u8::MAX;

/// Compact ops a chained run may leave unrun at the end of a block, and run
/// only if the next block does not overwrite their results first.
///
/// [`dead_value_ops`] stops at the block's end, so the flags of a block's
/// last flag-setting instruction are always computed, and the next block's
/// first flag-setting instruction almost always overwrites them unread.
/// Deferral carries the question over the edge, and stays exact: whatever
/// the next block does, the machine is left in the state it would have
/// been in had every op run in order.
///
/// An op is *deferred* -- marked pending instead of run -- only when
/// running it later, at the block's exit, gives the same state as running
/// it in place. That holds when, for every op after it in the block:
///
/// - none can fault, stop or be observed with it pending: no load, store,
///   userop, unknown op or varnode naming memory (those can show the guest
///   or a caller every register), and no relative branch back (the block
///   must run each op at most once);
/// - none writes a byte of its inputs or its output;
/// - each that reads a byte of its output is deferred too, so it is run
///   later as well, after it, in order.
///
/// At the exit the chained run looks at the block it goes to next. A
/// pending op is dropped only if that block's [`Self::kills`] cover its
/// output -- the next block overwrites it before anything can read it,
/// fault or leave -- and every pending op reading it is dropped as well;
/// the rest are run, in order, before the next block starts. Any other way
/// out of a block (a stop, a fault, an error, a halt, an unchained
/// successor) runs every pending op first.
#[derive(Default)]
struct Deferral {
    /// Per op of the block: its bit in a pending mask, or [`NOT_DEFERRED`].
    bit: Vec<u8>,
    /// Per bit: the op's index, in op order (bit `i` precedes bit `i + 1`).
    ops: Vec<u32>,
    /// Per bit: the bytes the op writes.
    out: Vec<ByteRange>,
    /// Per bit: the later deferred ops that read a byte of its output.
    readers: Vec<u64>,
    /// Bytes every run of the block overwrites before it reads them, can
    /// fault, can stop or can leave: the writes of the block's leading run
    /// of compact ops, ending at the first other op or at the first
    /// instruction that may fault (whose register writes a fault rolls
    /// back).
    kills: Vec<ByteRange>,
}

impl Deferral {
    fn of(
        flat: &[PcodeOp],
        dead: &[bool],
        compact: &[Option<CompactOp>],
        starts_at: &[Vec<(u64, u32)>],
        checkpoints: &crate::block_cache::PcHashMap<u64, Vec<(u64, u32)>>,
        register: u64,
        unique: u64,
    ) -> Self {
        let n = flat.len();
        let inputs = |op: &PcodeOp| {
            op.inputs
                .iter()
                .filter(|vn| !vn.is_constant)
                .map(byte_range)
                .collect::<Vec<_>>()
        };
        let output = |op: &PcodeOp| {
            op.output
                .as_ref()
                .filter(|vn| !vn.is_constant)
                .map(byte_range)
        };

        // The leading ops every run of the block executes before anything
        // can read a stale byte, fault, stop or leave.
        let mut kills = Vec::new();
        let mut read = Vec::new();
        for (index, op) in flat.iter().enumerate() {
            let checkpointed = starts_at
                .get(index)
                .is_some_and(|starts| starts.iter().any(|(pc, _)| checkpoints.contains_key(pc)));
            if checkpointed || compact[index].is_none() {
                break;
            }
            // An op reads its inputs before it writes: `X = X >> 1` needs
            // the X before it. A dead op does not run, so it writes
            // nothing; its reads still count, which only shrinks the set.
            read.extend(inputs(op));
            if !dead[index]
                && let Some(out) = output(op)
                && !read.iter().any(|r| overlaps(r, &out))
            {
                kills.push(out);
            }
        }

        let mut deferred = vec![false; n];
        let relative = |op: &PcodeOp| {
            matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch)
                && op
                    .inputs
                    .first()
                    .is_some_and(|dest| dest.space_id == 0 || dest.is_constant)
        };
        let loops_back = flat.iter().enumerate().any(|(index, op)| {
            relative(op) && crate::pcode::eval::branch_target_index(&op.inputs[0]) <= index
        });
        if !loops_back {
            let memory = |vn: &Varnode| {
                !vn.is_constant
                    && vn.space_id != 0
                    && vn.space_id != register
                    && vn.space_id != unique
            };
            let barrier = |op: &PcodeOp| {
                // A branch or call names its target by a RAM varnode; that
                // is an address, not an access.
                let target = usize::from(matches!(
                    op.opcode,
                    PcodeOpcode::Branch | PcodeOpcode::CBranch | PcodeOpcode::Call
                ));
                matches!(
                    op.opcode,
                    PcodeOpcode::CallOther
                        | PcodeOpcode::Load
                        | PcodeOpcode::Store
                        | PcodeOpcode::Unknown
                ) || op.output.iter().any(memory)
                    || op.inputs.iter().skip(target).any(memory)
            };
            // Bytes written, and bytes read by an op that runs in place,
            // after the op being looked at.
            let mut written: Vec<ByteRange> = Vec::new();
            let mut read_in_place: Vec<ByteRange> = Vec::new();
            let mut count = 0usize;
            for index in (0..n).rev() {
                let op = &flat[index];
                if barrier(op) {
                    break;
                }
                let reads = inputs(op);
                let out = output(op);
                let defer = count < 64
                    && !dead[index]
                    && compact[index].is_some()
                    && out.is_some_and(|out| {
                        !written.iter().any(|w| overlaps(w, &out))
                            && !read_in_place.iter().any(|r| overlaps(r, &out))
                    })
                    && !reads.iter().any(|r| written.iter().any(|w| overlaps(w, r)));
                if defer {
                    deferred[index] = true;
                    count += 1;
                } else {
                    read_in_place.extend(reads);
                }
                written.extend(out);
            }
        }

        let mut bit = vec![NOT_DEFERRED; n];
        let mut ops = Vec::new();
        let mut out = Vec::new();
        for (index, op) in flat.iter().enumerate() {
            if deferred[index] {
                bit[index] = ops.len() as u8;
                ops.push(index as u32);
                out.push(output(op).expect("a deferred op has an output"));
            }
        }
        let readers = (0..ops.len())
            .map(|b| {
                ((b + 1)..ops.len())
                    .filter(|&later| {
                        inputs(&flat[ops[later] as usize])
                            .iter()
                            .any(|r| overlaps(r, &out[b]))
                    })
                    .fold(0u64, |mask, later| mask | (1u64 << later))
            })
            .collect();
        Self {
            bit,
            ops,
            out,
            readers,
            kills,
        }
    }
}

impl PreparedBlock {
    /// The pending ops of this block that `next`, run straight after it,
    /// makes dead: every op in the mask has its output covered by `next`'s
    /// kills, and so has every deferred op that reads it. Computed for all
    /// of this block's deferred ops, so it is exact for any subset of them
    /// that is pending: a reader of a dropped op is in the mask with it.
    pub(crate) fn deferred_killed_by(&self, next: &PreparedBlock) -> u64 {
        let deferral = &self.deferral;
        let mut killed = 0u64;
        for b in (0..deferral.ops.len()).rev() {
            if deferral.readers[b] & !killed == 0
                && next
                    .deferral
                    .kills
                    .iter()
                    .any(|kill| covers(kill, &deferral.out[b]))
            {
                killed |= 1u64 << b;
            }
        }
        killed
    }

    /// Run the pending ops in `mask`, in block order.
    pub(crate) fn run_deferred(
        &self,
        state: &mut crate::pcode::state::MachineState,
        mut mask: u64,
    ) {
        while mask != 0 {
            let b = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            let index = self.deferral.ops[b] as usize;
            let compact = self.compact[index]
                .as_ref()
                .expect("only compact ops are deferred");
            state.run_compact(compact);
        }
    }

    /// Whether this block defers anything at all.
    pub(crate) fn defers(&self) -> bool {
        !self.deferral.ops.is_empty()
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
///
/// A block is also cut short by the instruction budget, but only the budget's
/// last few instructions run as a block slice, which this never sees whole.
pub(crate) fn dead_value_ops(flat: &[PcodeOp], register: u64, unique: u64) -> Vec<bool> {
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
        ) || op.output.iter().any(memory)
            || op.inputs.iter().any(memory)
    };

    let mut dead = vec![false; flat.len()];
    // (space, offset, size) written later with nothing reading it in between.
    let mut pending: HashSet<(u64, u64, u32)> = HashSet::new();

    for (index, op) in flat.iter().enumerate().rev() {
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
        self.interpret_prepared_block_deferring(block, false)
    }

    /// [`Self::interpret_prepared_block`], leaving the block's deferred
    /// ops (see [`Deferral`]) pending in `self.deferred` when `defer` is
    /// set. The caller then owns them: it runs them, or drops the ones the
    /// next block kills, before anything else looks at the machine.
    pub(crate) fn interpret_prepared_block_deferring(
        &mut self,
        block: &PreparedBlock,
        defer: bool,
    ) -> Result<InterpExit> {
        debug_assert_eq!(self.deferred, 0, "pending ops of another block");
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

        while idx < flat.len() {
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
                let bit = block.deferral.bit[idx];
                if defer && bit != NOT_DEFERRED {
                    self.deferred |= 1u64 << bit;
                } else {
                    self.state.run_compact(compact);
                }
                idx += 1;
                continue;
            }
            // A deferred op that cannot take the compact path after all runs
            // in place, after the ones pending before it.
            if self.deferred != 0 && block.deferral.bit[idx] != NOT_DEFERRED {
                block.run_deferred(&mut self.state, std::mem::take(&mut self.deferred));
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
            // COPY into RAM, never a STORE. The JIT reported every access of
            // eight bytes or less from its space callbacks, whichever op made
            // it; reporting only LOAD/STORE here hid those writes from
            // `verify`'s harness, which then saw the machine leave a global
            // untouched. Reads are reported now, with the values the op is
            // about to read; the write after the op.
            let direct_mem = if self.observe.mem
                && facts.memory_varnode
                && !matches!(op.opcode, PcodeOpcode::Load | PcodeOpcode::Store)
            {
                let ram = self.state.ram_space();
                let direct = |vn: &Varnode| !vn.is_constant && vn.space_id == ram && vn.size <= 8;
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

            let (step, unimplemented) = {
                let mut evaluator = Evaluator::concrete(&mut self.state, &mut self.solver)
                    .with_nan_policy(self.arch.nan_policy);
                let step = if facts.wide {
                    evaluator.step(op)?
                } else {
                    evaluator.step_narrow(op)?
                };
                (step, evaluator.unimplemented)
            };
            if let Some(opcode) = unimplemented {
                self.metrics.note_unimplemented(opcode);
            }
            if let Some((addr, size)) = smc_write {
                for page in self.state.exec_pages_written(addr, size as usize) {
                    let page = page & !0xFFF;
                    if self.block_cache.has_page(page) {
                        self.block_cache.invalidate_page(page);
                    }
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
                        if !crate::arch::vector::answer_vector_userop(self, &op) {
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
                    self.call_other(userop_id, &input_vals, output_size);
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
                    idx += 1;
                }
            }
        }

        // Trailing instructions that lifted to nothing: reached only by
        // falling out of the block.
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
    pub(crate) fn call_other(&mut self, userop_id: u32, input_vals: &[u64], output_size: u32) {
        use crate::os::env::HleResult;
        let userop_name = self
            .userop_map
            .get(&userop_id)
            .cloned()
            .unwrap_or_else(|| format!("userop_{userop_id}"));
        tracing::debug!("CallOther: {} (id={})", userop_name, userop_id);
        self.metrics.note_userop(&userop_name);

        self.callother_result = 0;
        let os = std::sync::Arc::clone(&self.os);
        let result = if crate::os::env::is_syscall_userop(&userop_name) {
            os.dispatch_hle(self, "syscall").unwrap_or_else(|e| {
                tracing::warn!("syscall dispatch error: {:?}", e);
                HleResult::Continue
            })
        } else {
            os.dispatch_userop(self, &userop_name, input_vals, output_size)
                .unwrap_or_else(|e| {
                    tracing::warn!("CallOther dispatch error: {:?}", e);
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
        assert_eq!(dead_value_ops(&flat, REG, UNIQ), [true, false]);
    }

    #[test]
    fn a_read_of_an_overlapping_varnode_keeps_the_write() {
        // EAX = 1; RBX = RAX; EAX = 2: the 8-byte read covers the 4-byte write.
        let flat = [
            value_op(PcodeOpcode::Copy, register(0, 4), vec![constant(1, 4)]),
            value_op(PcodeOpcode::Copy, register(0x18, 8), vec![register(0, 8)]),
            value_op(PcodeOpcode::Copy, register(0, 4), vec![constant(2, 4)]),
        ];
        assert_eq!(dead_value_ops(&flat, REG, UNIQ), [false, false, false]);
    }

    #[test]
    fn a_write_of_another_width_does_not_kill() {
        // EAX = 1; RAX = 2: a different key, so the first is kept.
        let flat = [
            value_op(PcodeOpcode::Copy, register(0, 4), vec![constant(1, 4)]),
            value_op(PcodeOpcode::Copy, register(0, 8), vec![constant(2, 8)]),
        ];
        assert_eq!(dead_value_ops(&flat, REG, UNIQ), [false, false]);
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
        assert_eq!(dead_value_ops(&flat, REG, UNIQ), [false, false, false]);

        // The same with memory named directly by a varnode.
        let direct = value_op(PcodeOpcode::Copy, register(0, 8), vec![ram(0x1000, 8)]);
        let flat = [set_flag(1), direct, set_flag(2)];
        assert_eq!(dead_value_ops(&flat, REG, UNIQ), [false, false, false]);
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
        assert_eq!(dead_value_ops(&flat, REG, UNIQ), [false, false]);
    }

    #[test]
    fn a_write_to_memory_is_never_dead() {
        let flat = [
            value_op(PcodeOpcode::Copy, ram(0x1000, 8), vec![constant(1, 8)]),
            value_op(PcodeOpcode::Copy, ram(0x1000, 8), vec![constant(2, 8)]),
        ];
        assert_eq!(dead_value_ops(&flat, REG, UNIQ), [false, false]);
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

    // ── Deferral ─────────────────────────────────────────────────────────

    fn op(opcode: PcodeOpcode, output: Option<Varnode>, inputs: Vec<Varnode>) -> PcodeOp {
        PcodeOp {
            seq_num: 0,
            opcode,
            address: 0,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    fn in_space(space_id: u64, offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn prepared(insns: Vec<(u64, Vec<PcodeOp>)>) -> PreparedBlock {
        PreparedBlock::new(
            insns
                .into_iter()
                .map(|(pc, ops)| GuestInsn { pc, len: 4, ops })
                .collect(),
            REG,
            UNIQ,
        )
        .expect("block")
    }

    fn deferred_ops(block: &PreparedBlock) -> Vec<usize> {
        block.deferral.ops.iter().map(|&i| i as usize).collect()
    }

    fn copy_const(out: Varnode, value: i64) -> PcodeOp {
        let size = out.size;
        value_op(PcodeOpcode::Copy, out, vec![constant(value, size)])
    }

    fn goto(target: u64) -> PcodeOp {
        op(PcodeOpcode::Branch, None, vec![ram(target, 8)])
    }

    fn load_into(out: Varnode, address: u64) -> PcodeOp {
        op(
            PcodeOpcode::Load,
            Some(out),
            vec![constant(3, 8), constant(address as i64, 8)],
        )
    }

    #[test]
    fn trailing_values_are_deferred_but_not_what_the_exit_reads() {
        let block = prepared(vec![(
            0x1000,
            vec![
                copy_const(register(0x200, 1), 1),
                copy_const(register(0x201, 1), 0),
                op(
                    PcodeOpcode::CBranch,
                    None,
                    vec![ram(0x5000, 8), register(0x201, 1)],
                ),
            ],
        )]);
        assert_eq!(deferred_ops(&block), [0]);
    }

    #[test]
    fn nothing_before_a_load_or_a_userop_is_deferred() {
        for barrier in [
            load_into(register(0x10, 8), 0x10),
            op(PcodeOpcode::CallOther, None, vec![constant(7, 4)]),
        ] {
            let block = prepared(vec![(
                0x1000,
                vec![
                    copy_const(register(0x200, 1), 1),
                    barrier,
                    copy_const(register(0x201, 1), 1),
                    goto(0x2000),
                ],
            )]);
            assert_eq!(deferred_ops(&block), [2]);
        }
    }

    #[test]
    fn an_op_whose_input_or_output_is_written_later_is_not_deferred() {
        let block = prepared(vec![(
            0x1000,
            vec![
                // Reads RAX, which the next op writes.
                value_op(
                    PcodeOpcode::Copy,
                    register(0x200, 1),
                    vec![register(0x0, 1)],
                ),
                copy_const(register(0x0, 8), 5),
                // Written again, wider, by the next op.
                copy_const(register(0x300, 1), 1),
                copy_const(register(0x300, 2), 2),
                goto(0x2000),
            ],
        )]);
        assert_eq!(deferred_ops(&block), [1, 3]);
    }

    #[test]
    fn no_op_of_a_block_that_branches_back_is_deferred() {
        let back = Varnode {
            space_id: 0,
            offset: 0,
            size: 8,
            is_constant: true,
            constant_val: 0,
        };
        let mut branch_back = op(PcodeOpcode::CBranch, None, vec![back, register(0x201, 1)]);
        // Already resolved to a flat index, as `remap_relative_branches`
        // leaves it: op 0.
        branch_back.inputs[0].constant_val = 0;
        let block = prepared(vec![(
            0x1000,
            vec![copy_const(register(0x200, 1), 1), branch_back, goto(0x2000)],
        )]);
        assert!(deferred_ops(&block).is_empty());
    }

    #[test]
    fn kills_are_the_leading_writes_nothing_read_first() {
        let block = prepared(vec![
            (
                0x1000,
                vec![
                    copy_const(register(0x300, 1), 7),
                    value_op(
                        PcodeOpcode::Copy,
                        register(0x310, 1),
                        vec![register(0x308, 1)],
                    ),
                    // Read just before: not a kill.
                    copy_const(register(0x308, 1), 1),
                ],
            ),
            (
                0x1004,
                vec![
                    // Not a compact op: the kills end here.
                    value_op(
                        PcodeOpcode::FloatAdd,
                        register(0x40, 8),
                        vec![register(0x48, 8), register(0x50, 8)],
                    ),
                    copy_const(register(0x320, 1), 1),
                    goto(0x2000),
                ],
            ),
        ]);
        assert_eq!(
            block.deferral.kills,
            [(REG, 0x300, 0x301), (REG, 0x310, 0x311)]
        );
    }

    /// `X = X >> 1` reads the X the block before left: not a kill. (SSE
    /// shifts lift to exactly this, lane by lane.)
    #[test]
    fn an_op_reading_what_it_writes_is_not_a_kill() {
        let lane = || register(0x1300, 4);
        let block = prepared(vec![(
            0x1000,
            vec![
                value_op(
                    PcodeOpcode::IntSRight,
                    lane(),
                    vec![lane(), constant(31, 4)],
                ),
                goto(0x2000),
            ],
        )]);
        assert!(block.deferral.kills.is_empty());
    }

    /// A fault rolls back the register writes of the instruction that
    /// faulted, including the ones made before the faulting op: those are
    /// not kills.
    #[test]
    fn kills_end_at_the_first_instruction_that_may_fault() {
        let block = prepared(vec![
            (0x1000, vec![copy_const(register(0x300, 1), 7)]),
            (
                0x1004,
                vec![
                    copy_const(register(0x308, 1), 7),
                    load_into(register(0x10, 8), 0x10),
                ],
            ),
            (0x1008, vec![goto(0x2000)]),
        ]);
        assert_eq!(block.deferral.kills, [(REG, 0x300, 0x301)]);
    }

    #[test]
    fn a_dropped_op_takes_its_deferred_readers_with_it() {
        // X = 5; Y = X.
        let first = prepared(vec![(
            0x1000,
            vec![
                copy_const(register(0x300, 1), 5),
                value_op(
                    PcodeOpcode::Copy,
                    register(0x308, 1),
                    vec![register(0x300, 1)],
                ),
                goto(0x2000),
            ],
        )]);
        assert_eq!(deferred_ops(&first), [0, 1]);
        // Kills X but reads Y: Y runs, so X must too.
        let reads_y = prepared(vec![(
            0x2000,
            vec![
                copy_const(register(0x300, 1), 7),
                value_op(
                    PcodeOpcode::Copy,
                    register(0x310, 1),
                    vec![register(0x308, 1)],
                ),
                goto(0x3000),
            ],
        )]);
        assert_eq!(first.deferred_killed_by(&reads_y), 0);
        // Kills both.
        let kills_both = prepared(vec![(
            0x2000,
            vec![
                copy_const(register(0x308, 1), 8),
                copy_const(register(0x300, 2), 7),
                goto(0x3000),
            ],
        )]);
        assert_eq!(first.deferred_killed_by(&kills_both), 0b11);
        // Kills Y only.
        let kills_y = prepared(vec![(0x2000, vec![copy_const(register(0x308, 1), 8)])]);
        assert_eq!(first.deferred_killed_by(&kills_y), 0b10);
    }

    struct HaltEnv;

    impl OsEnvironment for HaltEnv {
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
            Ok(HleResult::Halt(0))
        }
    }

    /// Where the synthetic programs below end: a return address.
    const END: u64 = 0x9000;

    /// Run synthetic blocks, all cached up front, from the first to
    /// [`END`], with deferral on or off. `program` gets the register,
    /// unique and RAM space ids. The register bytes at 0x300..0x340 and the
    /// unique bytes at 0..0x10 come back.
    fn run_program(
        defer: bool,
        setup: impl Fn(&mut Emulator),
        program: impl Fn(u64, u64, u64) -> Vec<(u64, Vec<(u64, Vec<PcodeOp>)>)>,
    ) -> (String, Vec<u8>, Vec<u8>) {
        let mut emu = test_emulator();
        emu.defer_dead_flags = defer;
        setup(&mut emu);
        let (reg, uniq, ram) = (
            emu.state.register_space(),
            emu.state.unique_space(),
            emu.state.ram_space(),
        );
        let blocks = program(reg, uniq, ram);
        for (entry, insns) in &blocks {
            let block = PreparedBlock::new(
                insns
                    .iter()
                    .map(|(pc, ops)| GuestInsn {
                        pc: *pc,
                        len: 4,
                        ops: ops.clone(),
                    })
                    .collect(),
                reg,
                uniq,
            )
            .expect("block");
            emu.block_cache.insert(*entry, std::sync::Arc::new(block));
        }
        emu.pc = blocks[0].0;
        let outcome = match emu.run_until_pc(END) {
            Ok(outcome) => format!("{outcome:?} {:?}", emu.exit_signal),
            Err(error) => format!("error: {error:#}"),
        };
        (
            outcome,
            emu.state.read_space(reg, 0x300, 0x40).expect("registers"),
            emu.state.read_space(uniq, 0, 0x10).expect("temporaries"),
        )
    }

    /// Both ways, the same; and the deferred run's result.
    fn run_both(
        setup: impl Fn(&mut Emulator),
        program: impl Fn(u64, u64, u64) -> Vec<(u64, Vec<(u64, Vec<PcodeOp>)>)>,
    ) -> (String, Vec<u8>, Vec<u8>) {
        let deferred = run_program(true, &setup, &program);
        let in_place = run_program(false, &setup, &program);
        assert_eq!(deferred, in_place);
        deferred
    }

    /// A chain entry block, so the next block is run chained (the first
    /// block of a run never is).
    fn entry(ram: u64, to: u64) -> (u64, Vec<(u64, Vec<PcodeOp>)>) {
        (
            0x1000,
            vec![(
                0x1000,
                vec![op(PcodeOpcode::Branch, None, vec![in_space(ram, to, 8)])],
            )],
        )
    }

    #[test]
    fn a_chained_run_drops_only_what_the_next_block_kills() {
        let (outcome, registers, temporaries) = run_both(
            |_| {},
            |reg, uniq, ram| {
                let r = |offset| in_space(reg, offset, 1);
                let u = |offset| in_space(uniq, offset, 1);
                vec![
                    entry(ram, 0x2000),
                    // X = 5; Y = X; T = 3; U = 4.
                    (
                        0x2000,
                        vec![(
                            0x2000,
                            vec![
                                copy_const(r(0x300), 5),
                                value_op(PcodeOpcode::Copy, r(0x308), vec![r(0x300)]),
                                copy_const(u(0x0), 3),
                                copy_const(u(0x8), 4),
                                op(PcodeOpcode::Branch, None, vec![in_space(ram, 0x3000, 8)]),
                            ],
                        )],
                    ),
                    // X = 7 (Y still needs the 5); Z = Y; T = 6 (U is kept).
                    (
                        0x3000,
                        vec![(
                            0x3000,
                            vec![
                                copy_const(r(0x300), 7),
                                value_op(PcodeOpcode::Copy, r(0x310), vec![r(0x308)]),
                                copy_const(u(0x0), 6),
                                op(PcodeOpcode::Branch, None, vec![in_space(ram, END, 8)]),
                            ],
                        )],
                    ),
                ]
            },
        );
        assert!(outcome.starts_with("Returned"), "{outcome}");
        assert_eq!(&registers[..0x11], {
            let mut want = [0u8; 0x11];
            want[0x00] = 7;
            want[0x08] = 5;
            want[0x10] = 5;
            want
        });
        assert_eq!(temporaries[0], 6);
        assert_eq!(temporaries[8], 4);
    }

    #[test]
    fn a_fault_in_the_next_block_sees_what_its_instruction_started_with() {
        let (outcome, registers, _) = run_both(
            |emu| emu.state.enforce_page_faults = true,
            |reg, _uniq, ram| {
                let r = |offset| in_space(reg, offset, 1);
                vec![
                    entry(ram, 0x2000),
                    (
                        0x2000,
                        vec![(
                            0x2000,
                            vec![
                                copy_const(r(0x300), 5),
                                op(PcodeOpcode::Branch, None, vec![in_space(ram, 0x3000, 8)]),
                            ],
                        )],
                    ),
                    // One instruction: X = 7, then a load that faults. The
                    // fault rolls X back to the 5 the instruction began with.
                    (
                        0x3000,
                        vec![(
                            0x3000,
                            vec![
                                copy_const(r(0x300), 7),
                                op(
                                    PcodeOpcode::Load,
                                    Some(in_space(reg, 0x318, 8)),
                                    vec![constant(ram as i64, 8), constant(0x10, 8)],
                                ),
                                op(PcodeOpcode::Branch, None, vec![in_space(ram, END, 8)]),
                            ],
                        )],
                    ),
                ]
            },
        );
        assert!(!outcome.starts_with("Returned"), "{outcome}");
        assert_eq!(registers[0], 5, "{outcome}");
    }

    /// A halt ends the chain: what the block before it left pending runs.
    #[test]
    fn a_halt_leaves_nothing_pending() {
        let (outcome, registers, _) = run_both(
            |emu| {
                emu.os = std::sync::Arc::new(HaltEnv);
                emu.userop_map.insert(0xD00F, "halt_test".to_string());
            },
            |reg, _uniq, ram| {
                let r = |offset| in_space(reg, offset, 1);
                vec![
                    entry(ram, 0x2000),
                    (
                        0x2000,
                        vec![(
                            0x2000,
                            vec![
                                copy_const(r(0x300), 5),
                                op(PcodeOpcode::Branch, None, vec![in_space(ram, 0x3000, 8)]),
                            ],
                        )],
                    ),
                    (
                        0x3000,
                        vec![(
                            0x3000,
                            vec![
                                op(PcodeOpcode::CallOther, None, vec![constant(0xD00F, 4)]),
                                op(PcodeOpcode::Branch, None, vec![in_space(ram, END, 8)]),
                            ],
                        )],
                    ),
                ]
            },
        );
        assert!(outcome.starts_with("ProcessExited"), "{outcome}");
        assert_eq!(registers[0], 5);
    }
}
