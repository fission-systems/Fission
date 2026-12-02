//! Cranelift P-Code → host JIT (sole execution engine).
//!
//! - Multi-instruction translation blocks (TB) with soft direct chaining
//! - Intra-instruction relative BRANCH/CBRANCH via per-op Cranelift blocks
//! - Float ops via host callouts; values >8B via bulk byte callouts
//! - Space ids are whatever SLA assigned (no hardcoded register/ram)

use anyhow::Result;
use cranelift_codegen::Context;
use cranelift_codegen::ir::{
    AbiParam, BlockArg, InstBuilder, MemFlagsData, StackSlotData, StackSlotKind, condcodes::IntCC,
    types,
};
use cranelift_codegen::settings::{self, Configurable};
use cranelift_frontend::{FunctionBuilder, FunctionBuilderContext, Variable};
use cranelift_jit::{JITBuilder, JITModule};
use cranelift_module::{Linkage, Module, default_libcall_names};
use fission_pcode_ir::ir::{PcodeOp, PcodeOpcode, Varnode};
use std::collections::{HashMap, HashSet};

use crate::jit::callbacks::{SymBinOpKind, SymUnOpKind};
use crate::jit::float_ops::{FloatBinOp, FloatUnOp};

/// Maximum host stack buffer size permitted for a single wide-varnode JIT
/// helper temporary (`Copy`/`Cast`/`Load`/`Store`).
///
/// The widest register any shipped SLEIGH spec gives one varnode is 64 bytes
/// (x86 ZMM), so this leaves a 64x margin for a legitimate block.
pub const MAX_JIT_STACK_BUFFER_BYTES: u32 = 4096;

/// Maximum operand count permitted for a single JIT `CallOther` argument buffer.
pub const MAX_JIT_CALLOTHER_ARGS: usize = 64;

/// Alignment of every explicit stack slot the JIT creates, as a shift.
///
/// Passed to Cranelift explicitly rather than left to its "at least a machine
/// word" default, so the budget below accounts the same layout on every host:
/// a slot starts on an 8-byte boundary and occupies its size rounded up to 8.
pub const JIT_STACK_SLOT_ALIGN_SHIFT: u8 = 3;

/// Alignment of every explicit stack slot, in bytes.
pub const JIT_STACK_SLOT_ALIGN: u32 = 1 << JIT_STACK_SLOT_ALIGN_SHIFT;

/// Default ceiling on the explicit stack slots of one translation block,
/// summed after alignment. Checked before any Cranelift IR is built.
pub const MAX_JIT_TB_STACK_SLOT_BYTES: u32 = 16 * 1024;

/// Default ceiling on one translation block's whole compiled frame: explicit
/// slots plus register spills, callee-saved registers, outgoing arguments and
/// the frame-pointer/return-address pair. Checked after Cranelift lays the
/// frame out and before the code is defined, so an over-budget block is never
/// installed and never executed.
///
/// Soft chaining nests up to `MAX_CHAIN_DEPTH + 1` block frames on the host
/// stack, so the worst case is about 33 x 32 KiB = 1.06 MiB, inside Rust's
/// 2 MiB default for spawned threads. Inline stack probes (see
/// [`JitCompiler::new`]) turn anything beyond that into a guard-page fault
/// rather than a write past the stack.
pub const MAX_JIT_TB_FRAME_BYTES: u32 = 32 * 1024;

/// Size of the frame-pointer/return-address pair Cranelift's
/// `frame_to_fp_offset` excludes. Two words on every supported 64-bit host.
const JIT_FRAME_SETUP_AREA_BYTES: u32 = 16;

/// Per-translation-block host stack limits.
///
/// Only ever tightened below the defaults ([`JitCompiler::tighten_stack_limits`]);
/// a safety bound that a caller could raise would not be one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JitStackLimits {
    /// Sum of aligned explicit stack slots in one block.
    pub tb_slot_bytes: u32,
    /// Whole compiled frame of one block.
    pub tb_frame_bytes: u32,
}

impl Default for JitStackLimits {
    fn default() -> Self {
        Self {
            tb_slot_bytes: MAX_JIT_TB_STACK_SLOT_BYTES,
            tb_frame_bytes: MAX_JIT_TB_FRAME_BYTES,
        }
    }
}

/// True only when a register varnode at `(offset, size)` can be read or written
/// directly inside `MachineState::host_reg_file` using exact-width host IR ops.
///
/// Enforces:
/// 1. Exact power-of-two width in `{1, 2, 4, 8}` so narrow or odd-sized varnodes
///    cannot issue an out-of-bounds wider host load/store near the tail of the
///    buffer.
/// 2. Checked addition (`offset + size <= HOST_REG_FILE_SIZE`) with no `u64` or
///    `usize` overflow.
#[must_use]
pub fn can_direct_host_reg_access(offset: u64, size: u32) -> bool {
    if !matches!(size, 1 | 2 | 4 | 8) {
        return false;
    }
    usize::try_from(offset)
        .ok()
        .and_then(|off| off.checked_add(size as usize))
        .is_some_and(|end| end <= crate::pcode::state::HOST_REG_FILE_SIZE)
}

/// Bytes one wide-varnode slot occupies in the frame: its size rounded up to
/// the slot alignment, after the per-slot cap.
fn checked_stack_slot_bytes(bytes: u32) -> Result<u32> {
    anyhow::ensure!(
        bytes > 0 && bytes <= MAX_JIT_STACK_BUFFER_BYTES,
        "JIT wide varnode size {bytes} exceeds bounded stack buffer [1..={MAX_JIT_STACK_BUFFER_BYTES}]"
    );
    bytes
        .div_ceil(JIT_STACK_SLOT_ALIGN)
        .checked_mul(JIT_STACK_SLOT_ALIGN)
        .ok_or_else(|| anyhow::anyhow!("JIT stack slot size overflow for {bytes} bytes"))
}

/// Bytes the `CallOther` argument array of `argc` operands occupies.
fn checked_callother_slot_bytes(argc: usize) -> Result<u32> {
    anyhow::ensure!(
        argc <= MAX_JIT_CALLOTHER_ARGS,
        "JIT CallOther argc {argc} exceeds maximum {MAX_JIT_CALLOTHER_ARGS}"
    );
    // argc <= 64, so this is at most 512 and already a multiple of 8.
    Ok((argc * 8) as u32)
}

/// The explicit stack slot, if any, emission creates for `op`, in aligned
/// bytes. Mirrors every `create_sized_stack_slot` site below and may only ever
/// over-count (an op emission later skips still counts here), never under-count.
fn op_stack_slot_bytes(op: &PcodeOp) -> Result<u32> {
    match op.opcode {
        PcodeOpcode::Copy | PcodeOpcode::Cast => {
            if let (Some(out), Some(src)) = (op.output.as_ref(), op.inputs.first())
                && (out.size > 8 || src.size > 8)
            {
                return checked_stack_slot_bytes(out.size.max(src.size));
            }
        }
        PcodeOpcode::Load => {
            if let Some(out) = op.output.as_ref()
                && op.inputs.len() >= 2
                && out.size > 8
            {
                return checked_stack_slot_bytes(out.size);
            }
        }
        PcodeOpcode::Store => {
            if let Some(val_vn) = op.inputs.get(2)
                && val_vn.size > 8
            {
                return checked_stack_slot_bytes(val_vn.size);
            }
        }
        PcodeOpcode::CallOther => {
            return checked_callother_slot_bytes(op.inputs.len().saturating_sub(1));
        }
        _ => {}
    }
    Ok(0)
}

/// Check every per-slot bound and the block's aggregate explicit-slot budget
/// before any Cranelift state is touched. Returns the planned aggregate.
fn validate_tb_buffer_bounds(ops: &[PcodeOp], limits: JitStackLimits) -> Result<u32> {
    let mut total: u32 = 0;
    for op in ops {
        let bytes = op_stack_slot_bytes(op)?;
        total = total.checked_add(bytes).ok_or_else(|| {
            anyhow::anyhow!("JIT translation block aggregate stack slot size overflows u32")
        })?;
        anyhow::ensure!(
            total <= limits.tb_slot_bytes,
            "JIT translation block needs more than {} bytes of aggregate stack slots \
             (at least {total} after {}-byte alignment)",
            limits.tb_slot_bytes,
            JIT_STACK_SLOT_ALIGN
        );
    }
    Ok(total)
}

/// Create one explicit stack slot of `bytes` (already aligned by
/// [`checked_stack_slot_bytes`] / [`checked_callother_slot_bytes`]), charging
/// it against the block's budget. The plan in [`validate_tb_buffer_bounds`]
/// makes failure here unreachable; it stays a hard error so a drift between
/// the plan and the emission sites cannot silently grow the frame.
fn create_budgeted_stack_slot(
    builder: &mut FunctionBuilder<'_>,
    bytes: u32,
    used: &mut u32,
    budget: u32,
) -> Result<cranelift_codegen::ir::StackSlot> {
    debug_assert_eq!(bytes % JIT_STACK_SLOT_ALIGN, 0);
    let next = used
        .checked_add(bytes)
        .filter(|&next| next <= budget)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "JIT stack slot emission exceeded the planned aggregate budget ({budget} bytes)"
            )
        })?;
    *used = next;
    Ok(builder.create_sized_stack_slot(StackSlotData::new(
        StackSlotKind::ExplicitSlot,
        bytes,
        JIT_STACK_SLOT_ALIGN_SHIFT,
    )))
}

fn emit_host_reg_load(
    builder: &mut FunctionBuilder<'_>,
    host_reg_base: cranelift_codegen::ir::Value,
    offset: u64,
    size: u32,
) -> cranelift_codegen::ir::Value {
    debug_assert!(can_direct_host_reg_access(offset, size));
    let ptr = builder.ins().iadd_imm(host_reg_base, offset as i64);
    let flags = MemFlagsData::trusted();
    match size {
        1 => builder.ins().uload8(types::I64, flags, ptr, 0),
        2 => builder.ins().uload16(types::I64, flags, ptr, 0),
        4 => builder.ins().uload32(flags, ptr, 0),
        8 => builder.ins().load(types::I64, flags, ptr, 0),
        _ => unreachable!("can_direct_host_reg_access only admits 1/2/4/8"),
    }
}

/// One guest instruction already lifted to P-Code.
#[derive(Clone, Debug)]
pub struct GuestInsn {
    pub pc: u64,
    pub len: u32,
    pub ops: Vec<PcodeOp>,
}

/// The main JIT compiler context for Fission.
pub struct JitCompiler {
    pub module: JITModule,
    pub ctx: Context,
    pub builder_ctx: FunctionBuilderContext,
    compile_seq: u64,
    /// What the shadow layer carries in blocks compiled from now on.
    pub shadow: crate::observe::ShadowMode,
    /// What to instrument in blocks compiled from now on.
    ///
    /// Read here rather than passed per call because it is the same for every
    /// block until an observer is registered, and registering one flushes the
    /// cache anyway ([`crate::observe`]).
    pub observe: crate::observe::ObserveMask,
    /// Architectural NaN propagation policy passed to `jit_float_binop`.
    pub nan_policy: crate::arch::NanPolicy,
    /// Opcodes this compiler met and did not implement, by name.
    ///
    /// An unimplemented op lowers to nothing, so the block compiles, runs, and
    /// produces a wrong answer in silence. `EmulatorMetrics` has carried a
    /// field and a report for this since the beginning and nothing ever wrote
    /// to it; the compiler has no `Emulator` to reach, so it counts here and
    /// the caller drains it.
    pub unimplemented_ops: std::collections::BTreeMap<String, u64>,
    /// SLEIGH userop IDs answered by `arch::vector::answer_vector_userop` even when
    /// all operands are `<= 8` bytes (narrow vector / MMX / scalar NEON forms).
    vector_userop_ids: HashSet<u32>,
    /// True on AArch64 so narrow NEON `CALLOTHER` outputs invalidate all 16 bytes
    /// of the enclosing Q-register window when `answer_vector_userop` zeroes upper lanes.
    zero_vector_upper_lanes: bool,
    /// Per compiled instruction that may fault, the registers it writes;
    /// indexed by the constant its `jit_insn_checkpoint` call carries.
    /// Append-only, like the emulator's `wide_ops`: a compiled block holds
    /// indices into it.
    pub(crate) insn_reg_writes: Vec<Vec<(u64, u32)>>,
    /// Host stack limits every compiled block is held to.
    stack_limits: JitStackLimits,
    /// Whole frame size of the most recently installed block, in bytes.
    last_frame_bytes: u32,
}

impl JitCompiler {
    pub fn new() -> Result<Self> {
        let mut flag_builder = settings::builder();
        flag_builder.set("opt_level", "speed").unwrap();
        // Stack probes: a frame larger than the guard page is touched one page
        // at a time on entry, so it faults on the guard page instead of
        // stepping over it. Inline, because the outline strategy calls a
        // `__cranelift_probestack` symbol this JIT does not provide (and
        // AArch64 implements only inline). Cranelift emits nothing for frames
        // under 4 KiB, which is every ordinary block.
        flag_builder
            .set("enable_probestack", "true")
            .map_err(|e| anyhow::anyhow!("Cranelift enable_probestack: {e}"))?;
        flag_builder
            .set("probestack_strategy", "inline")
            .map_err(|e| anyhow::anyhow!("Cranelift probestack_strategy: {e}"))?;

        let isa_builder = cranelift_native::builder()
            .map_err(|e| anyhow::anyhow!("Host machine is not supported by Cranelift: {}", e))?;

        let isa = isa_builder
            .finish(settings::Flags::new(flag_builder))
            .map_err(|e| anyhow::anyhow!("Failed to build Cranelift ISA: {}", e))?;

        let mut jit_builder = JITBuilder::with_isa(isa, default_libcall_names());
        for (name, ptr) in [
            (
                "jit_read_space",
                crate::jit::callbacks::jit_read_space as *const u8,
            ),
            (
                "jit_write_space",
                crate::jit::callbacks::jit_write_space as *const u8,
            ),
            (
                "jit_flush_unique_space",
                crate::jit::callbacks::jit_flush_unique_space as *const u8,
            ),
            (
                "jit_wide_op",
                crate::jit::callbacks::jit_wide_op as *const u8,
            ),
            (
                "jit_wide_copy_with_shadow",
                crate::jit::callbacks::jit_wide_copy_with_shadow as *const u8,
            ),
            (
                "jit_read_bytes",
                crate::jit::callbacks::jit_read_bytes as *const u8,
            ),
            (
                "jit_write_bytes",
                crate::jit::callbacks::jit_write_bytes as *const u8,
            ),
            (
                "jit_float_binop",
                crate::jit::callbacks::jit_float_binop as *const u8,
            ),
            (
                "jit_float_unop",
                crate::jit::callbacks::jit_float_unop as *const u8,
            ),
            (
                "jit_int_flag",
                crate::jit::callbacks::jit_int_flag as *const u8,
            ),
            (
                "jit_call_other",
                crate::jit::callbacks::jit_call_other as *const u8,
            ),
            (
                "jit_callother_result",
                crate::jit::callbacks::jit_callother_result as *const u8,
            ),
            (
                "jit_count_insn",
                crate::jit::callbacks::jit_count_insn as *const u8,
            ),
            (
                "jit_observe_block",
                crate::jit::callbacks::jit_observe_block as *const u8,
            ),
            (
                "jit_observe_insn",
                crate::jit::callbacks::jit_observe_insn as *const u8,
            ),
            (
                "jit_observe_indirect",
                crate::jit::callbacks::jit_observe_indirect as *const u8,
            ),
            (
                "jit_count_pcode",
                crate::jit::callbacks::jit_count_pcode as *const u8,
            ),
            ("jit_chain", crate::jit::callbacks::jit_chain as *const u8),
            (
                "jit_exit_tb",
                crate::jit::callbacks::jit_exit_tb as *const u8,
            ),
            (
                "jit_sym_cbranch_gate",
                crate::jit::callbacks::jit_sym_cbranch_gate as *const u8,
            ),
            (
                "jit_taint_output",
                crate::jit::callbacks::jit_taint_output as *const u8,
            ),
            (
                "jit_insn_checkpoint",
                crate::jit::callbacks::jit_insn_checkpoint as *const u8,
            ),
            (
                "jit_host_reg_base",
                crate::jit::callbacks::jit_host_reg_base as *const u8,
            ),
            (
                "jit_shadow_copy",
                crate::jit::callbacks::jit_shadow_copy as *const u8,
            ),
            (
                "jit_shadow_extend",
                crate::jit::callbacks::jit_shadow_extend as *const u8,
            ),
            (
                "jit_shadow_clear",
                crate::jit::callbacks::jit_shadow_clear as *const u8,
            ),
            (
                "jit_shadow_load",
                crate::jit::callbacks::jit_shadow_load as *const u8,
            ),
            (
                "jit_shadow_store",
                crate::jit::callbacks::jit_shadow_store as *const u8,
            ),
            (
                "jit_shadow_binop",
                crate::jit::callbacks::jit_shadow_binop as *const u8,
            ),
            (
                "jit_shadow_unop",
                crate::jit::callbacks::jit_shadow_unop as *const u8,
            ),
            (
                "jit_read_register",
                crate::jit::callbacks::jit_read_register as *const u8,
            ),
            (
                "jit_write_register",
                crate::jit::callbacks::jit_write_register as *const u8,
            ),
            (
                "jit_read_memory",
                crate::jit::callbacks::jit_read_memory as *const u8,
            ),
            (
                "jit_write_memory",
                crate::jit::callbacks::jit_write_memory as *const u8,
            ),
        ] {
            jit_builder.symbol(name, ptr);
        }

        let module = JITModule::new(jit_builder);
        let ctx = module.make_context();
        let builder_ctx = FunctionBuilderContext::new();

        Ok(Self {
            module,
            ctx,
            builder_ctx,
            compile_seq: 0,
            observe: crate::observe::ObserveMask::NONE,
            nan_policy: crate::arch::NanPolicy::FirstOperand,
            unimplemented_ops: std::collections::BTreeMap::new(),
            insn_reg_writes: Vec::new(),
            shadow: crate::observe::ShadowMode::Off,
            vector_userop_ids: HashSet::new(),
            zero_vector_upper_lanes: false,
            stack_limits: JitStackLimits::default(),
            last_frame_bytes: 0,
        })
    }

    /// The host stack limits blocks are compiled under.
    #[must_use]
    pub fn stack_limits(&self) -> JitStackLimits {
        self.stack_limits
    }

    /// Lower the per-block stack limits. Values above the current limits are
    /// ignored: the bounds only ever get tighter.
    pub fn tighten_stack_limits(&mut self, limits: JitStackLimits) {
        self.stack_limits.tb_slot_bytes = self.stack_limits.tb_slot_bytes.min(limits.tb_slot_bytes);
        self.stack_limits.tb_frame_bytes =
            self.stack_limits.tb_frame_bytes.min(limits.tb_frame_bytes);
    }

    /// Whole host frame of the most recently installed block, in bytes
    /// (including the frame-pointer/return-address pair).
    #[must_use]
    pub fn last_compiled_frame_bytes(&self) -> u32 {
        self.last_frame_bytes
    }

    pub fn set_vector_userop_ids(&mut self, ids: HashSet<u32>) {
        self.vector_userop_ids = ids;
    }

    pub fn add_vector_userop_id(&mut self, id: u32) {
        self.vector_userop_ids.insert(id);
    }

    pub fn set_zero_vector_upper_lanes(&mut self, enabled: bool) {
        self.zero_vector_upper_lanes = enabled;
    }

    /// Compile a single guest instruction (TB of length 1).
    ///
    /// `wide_ops` is the emulator's call-out table; see
    /// [`Self::compile_translation_block`].
    pub fn compile_basic_block(
        &mut self,
        pc: u64,
        inst_len: u32,
        ops: &[PcodeOp],
        register_space: u64,
        unique_space: u64,
        check_memory_faults: bool,
        wide_ops: &mut Vec<PcodeOp>,
    ) -> Result<*const u8> {
        self.compile_translation_block(
            &[GuestInsn {
                pc,
                len: inst_len,
                ops: ops.to_vec(),
            }],
            register_space,
            unique_space,
            check_memory_faults,
            wide_ops,
        )
    }

    /// Compile a multi-instruction translation block.
    ///
    /// Host signature: `extern "C" fn(*mut Emulator) -> u64` → final next PC
    /// (after hard/soft chaining via global chain table).
    ///
    /// `register_space` is the SLA register-space id used for zero-callout
    /// host register-file loads.
    ///
    /// A block is refused -- `Err`, with nothing installed and nothing run --
    /// when one of its wide temporaries exceeds [`MAX_JIT_STACK_BUFFER_BYTES`],
    /// its explicit stack slots together exceed the aggregate budget, or its
    /// laid-out frame exceeds the frame budget ([`JitStackLimits`]). The run
    /// loop then interprets it (`Emulator::run_block_interpreted`). A refusal
    /// leaves the compiler and `wide_ops` exactly as they were, so the next
    /// block compiles from clean state.
    pub fn compile_translation_block(
        &mut self,
        insns: &[GuestInsn],
        register_space: u64,
        unique_space: u64,
        check_memory_faults: bool,
        wide_ops: &mut Vec<PcodeOp>,
    ) -> Result<*const u8> {
        let wide_ops_len = wide_ops.len();
        let reg_writes_len = self.insn_reg_writes.len();
        let result = self.compile_translation_block_inner(
            insns,
            register_space,
            unique_space,
            check_memory_faults,
            wide_ops,
        );
        if result.is_err() {
            // A failure part-way through emission leaves `FunctionBuilderContext`
            // holding the abandoned function's SSA state and `ctx` holding its
            // IR; the next block would be built on top of both. Side-table
            // entries pushed for the refused block index code that will never
            // exist, and a block refused on every visit would grow them forever.
            self.module.clear_context(&mut self.ctx);
            self.builder_ctx = FunctionBuilderContext::new();
            wide_ops.truncate(wide_ops_len);
            self.insn_reg_writes.truncate(reg_writes_len);
        }
        result
    }

    fn compile_translation_block_inner(
        &mut self,
        insns: &[GuestInsn],
        register_space: u64,
        unique_space: u64,
        check_memory_faults: bool,
        wide_ops: &mut Vec<PcodeOp>,
    ) -> Result<*const u8> {
        anyhow::ensure!(!insns.is_empty(), "empty translation block");

        let start_pc = insns[0].pc;
        // Collected locally because `self` is borrowed by the function builder
        // for the whole emission, then merged in below.
        let mut unimplemented_here: std::collections::BTreeMap<String, u64> =
            std::collections::BTreeMap::new();

        // Flatten ops with remapped relative branch targets.
        // Also record which global op index starts each guest instruction.
        let mut flat: Vec<PcodeOp> = Vec::new();
        let mut insn_starts: Vec<(usize, u64, u32)> = Vec::new(); // (op_index, pc, len)

        for insn in insns {
            let base = flat.len();
            insn_starts.push((base, insn.pc, insn.len));
            for (local_i, op) in insn.ops.iter().enumerate() {
                let mut op = op.clone();
                // SLEIGH relative BRANCH/CBRANCH offsets are from the *current*
                // p-code op, not the instruction start. Convert to absolute flat index.
                remap_relative_branches(&mut op, base, local_i, insn.ops.len());
                flat.push(op);
            }
        }
        // Validate buffer/argument bounds before mutating `self.ctx` or `self.builder_ctx`
        // so rejected TBs leave the compiler reusable without poisoning `builder_ctx`.
        let stack_limits = self.stack_limits;
        let planned_slot_bytes = validate_tb_buffer_bounds(&flat, stack_limits)?;
        let mut used_slot_bytes: u32 = 0;

        // A space that is neither constant, register nor unique is memory:
        // RAM, or whatever else a language names directly by varnode. Only
        // registers (written through to `host_reg_file`) and uniques
        // (instruction-local) may live in a variable across ops.
        let is_memory_space =
            |space: u64| space != 0 && space != register_space && space != unique_space;

        // Does any op jump *backwards* inside this block? Fault-aware blocks
        // also use the per-op fuse so a failed memory callback stops before
        // the next p-code operation can observe a fabricated zero value.
        //
        // The per-op fuse below exists to break a loop inside one
        // instruction's semantics -- `tzcnt`'s bit scan, the `rep` forms --
        // and nothing else can loop here: ops run in order and a forward
        // branch only skips ahead, so a block with no backward intra-block
        // branch finishes in at most `n_ops` steps. Emitting the fuse anyway
        // cost a host call *per p-code op*, which is ten to twenty calls per
        // guest instruction, on every block, for a hazard almost none of them
        // can have.
        let needs_pcode_fuse = flat.iter().enumerate().any(|(index, op)| {
            if !matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch) {
                return false;
            }
            op.inputs.first().is_some_and(|dest| {
                dest.is_constant && {
                    let target = dest.constant_val;
                    target >= 0 && (target as usize) < flat.len() && target as usize <= index
                }
            })
        }) || (check_memory_faults
            && flat.iter().any(|op| {
                matches!(op.opcode, PcodeOpcode::Load | PcodeOpcode::Store)
                    || op
                        .output
                        .iter()
                        .chain(op.inputs.iter().skip(
                            // A branch or call names its target by a RAM
                            // varnode; that is an address, not an access.
                            usize::from(matches!(
                                op.opcode,
                                PcodeOpcode::Branch | PcodeOpcode::CBranch | PcodeOpcode::Call
                            )),
                        ))
                        .any(|vn| !vn.is_constant && is_memory_space(vn.space_id))
            }));

        // Ops whose result nothing reads. They keep their block -- branch
        // targets are indices into `flat`, so the numbering has to stay -- and
        // simply emit nothing into it; Cranelift folds the empty blocks away.
        let dead_ops = dead_value_ops(&flat);

        // Ops an intra-block `BRANCH`/`CBRANCH` can land on: control reaches
        // them from somewhere other than the op before. Same target rule as
        // the branch lowering below.
        let mut join_ops = vec![false; flat.len()];
        for op in &flat {
            if matches!(op.opcode, PcodeOpcode::Branch | PcodeOpcode::CBranch) {
                if let Some(dest) = op.inputs.first() {
                    let abs = dest.constant_val;
                    if (dest.space_id == 0 || dest.is_constant)
                        && abs >= 0
                        && (abs as usize) < flat.len()
                    {
                        join_ops[abs as usize] = true;
                    }
                }
            }
        }

        let fallthrough_pc = {
            let last = insns.last().unwrap();
            last.pc.wrapping_add(last.len as u64)
        };

        // Instructions that can fault, and the registers each writes: a
        // fault has to leave the instruction un-retired, so these are noted
        // before it starts (`Emulator::deliver_memory_fault`).
        let mut checkpoint_at: HashMap<u64, i64> = HashMap::new();
        if check_memory_faults {
            for insn in insns {
                if insn_may_fault(&insn.ops, register_space, unique_space) {
                    checkpoint_at.insert(insn.pc, self.insn_reg_writes.len() as i64);
                    self.insn_reg_writes
                        .push(insn_register_writes(&insn.ops, register_space));
                }
            }
        }

        self.ctx.func.signature.params.clear();
        self.ctx.func.signature.returns.clear();
        self.ctx
            .func
            .signature
            .params
            .push(AbiParam::new(types::I64));
        self.ctx
            .func
            .signature
            .returns
            .push(AbiParam::new(types::I64));

        let mut builder = FunctionBuilder::new(&mut self.ctx.func, &mut self.builder_ctx);

        // ── Imports ──────────────────────────────────────────────────────────
        let mut sig_rw = self.module.make_signature();
        sig_rw.params.extend([
            AbiParam::new(types::I64),
            AbiParam::new(types::I64),
            AbiParam::new(types::I64),
            AbiParam::new(types::I64),
        ]);
        sig_rw.returns.push(AbiParam::new(types::I64));
        let read_space_fn = self
            .module
            .declare_function("jit_read_space", Linkage::Import, &sig_rw)
            .unwrap();

        let mut sig_ww = self.module.make_signature();
        sig_ww.params.extend([
            AbiParam::new(types::I64),
            AbiParam::new(types::I64),
            AbiParam::new(types::I64),
            AbiParam::new(types::I64),
            AbiParam::new(types::I64),
        ]);
        let write_space_fn = self
            .module
            .declare_function("jit_write_space", Linkage::Import, &sig_ww)
            .unwrap();
        let flush_unique_space_fn = self
            .module
            .declare_function("jit_flush_unique_space", Linkage::Import, &sig_ww)
            .unwrap();

        let mut sig_bytes = self.module.make_signature();
        sig_bytes.params.extend([
            AbiParam::new(types::I64), // emu
            AbiParam::new(types::I64), // space
            AbiParam::new(types::I64), // offset
            AbiParam::new(types::I64), // ptr
            AbiParam::new(types::I64), // size
        ]);
        // (emu, index) -> u64
        let mut sig_wide = self.module.make_signature();
        sig_wide.params.push(AbiParam::new(types::I64));
        sig_wide.params.push(AbiParam::new(types::I64));
        sig_wide.returns.push(AbiParam::new(types::I64));
        let wide_op_fn = self
            .module
            .declare_function("jit_wide_op", Linkage::Import, &sig_wide)?;
        let wide_copy_shadow_fn = self.module.declare_function(
            "jit_wide_copy_with_shadow",
            Linkage::Import,
            &sig_wide,
        )?;

        let read_bytes_fn = self
            .module
            .declare_function("jit_read_bytes", Linkage::Import, &sig_bytes)
            .unwrap();
        let write_bytes_fn = self
            .module
            .declare_function("jit_write_bytes", Linkage::Import, &sig_bytes)
            .unwrap();

        let mut sig_fbin = self.module.make_signature();
        sig_fbin.params.extend([
            AbiParam::new(types::I32),
            AbiParam::new(types::I32),
            AbiParam::new(types::I32),
            AbiParam::new(types::I64),
            AbiParam::new(types::I64),
        ]);
        sig_fbin.returns.push(AbiParam::new(types::I64));
        let float_binop_fn = self
            .module
            .declare_function("jit_float_binop", Linkage::Import, &sig_fbin)
            .unwrap();

        let mut sig_fun = self.module.make_signature();
        sig_fun.params.extend([
            AbiParam::new(types::I32),
            AbiParam::new(types::I32),
            AbiParam::new(types::I32),
            AbiParam::new(types::I64),
        ]);
        sig_fun.returns.push(AbiParam::new(types::I64));
        let float_unop_fn = self
            .module
            .declare_function("jit_float_unop", Linkage::Import, &sig_fun)
            .unwrap();

        let mut sig_iflag = self.module.make_signature();
        sig_iflag.params.extend([
            AbiParam::new(types::I32), // kind
            AbiParam::new(types::I32), // size
            AbiParam::new(types::I64), // a
            AbiParam::new(types::I64), // b
        ]);
        sig_iflag.returns.push(AbiParam::new(types::I64));
        let int_flag_fn = self
            .module
            .declare_function("jit_int_flag", Linkage::Import, &sig_iflag)
            .unwrap();

        let mut sig_callother = self.module.make_signature();
        sig_callother.params.extend([
            AbiParam::new(types::I64),
            AbiParam::new(types::I32),
            AbiParam::new(types::I64),
            AbiParam::new(types::I64),
            AbiParam::new(types::I64),
        ]);
        sig_callother.returns.push(AbiParam::new(types::I64));
        let call_other_fn = self
            .module
            .declare_function("jit_call_other", Linkage::Import, &sig_callother)
            .unwrap();

        let mut sig_count = self.module.make_signature();
        sig_count.params.extend([
            AbiParam::new(types::I64),
            AbiParam::new(types::I64),
            AbiParam::new(types::I32),
        ]);
        let count_fn = self
            .module
            .declare_function("jit_count_insn", Linkage::Import, &sig_count)
            .unwrap();

        // (emu, pc)
        let mut sig_observe = self.module.make_signature();
        sig_observe.params.push(AbiParam::new(types::I64));
        sig_observe.params.push(AbiParam::new(types::I64));
        let observe_block_fn = self
            .module
            .declare_function("jit_observe_block", Linkage::Import, &sig_observe)
            .unwrap();
        let observe_insn_fn = self
            .module
            .declare_function("jit_observe_insn", Linkage::Import, &sig_observe)
            .unwrap();

        // (emu, site, site_len, target, kind)
        let mut sig_indirect = self.module.make_signature();
        sig_indirect.params.extend([AbiParam::new(types::I64); 5]);
        let observe_indirect_fn = self
            .module
            .declare_function("jit_observe_indirect", Linkage::Import, &sig_indirect)
            .unwrap();

        let mut sig_pcode = self.module.make_signature();
        sig_pcode.params.push(AbiParam::new(types::I64));
        sig_pcode.returns.push(AbiParam::new(types::I64));
        let count_pcode_fn = self
            .module
            .declare_function("jit_count_pcode", Linkage::Import, &sig_pcode)
            .unwrap();

        // jit_callother_result(emu) -> u64
        let mut sig_cor = self.module.make_signature();
        sig_cor.params.push(AbiParam::new(types::I64));
        sig_cor.returns.push(AbiParam::new(types::I64));
        let callother_result_fn = self
            .module
            .declare_function("jit_callother_result", Linkage::Import, &sig_cor)
            .unwrap();

        let mut sig_exit = self.module.make_signature();
        sig_exit.params.push(AbiParam::new(types::I64)); // emu
        sig_exit.params.push(AbiParam::new(types::I64)); // next_pc
        sig_exit.returns.push(AbiParam::new(types::I64));
        let exit_tb_fn = self
            .module
            .declare_function("jit_exit_tb", Linkage::Import, &sig_exit)
            .unwrap();

        // jit_sym_cbranch_gate(emu, pc, cond_val, space, offset, taken, not_taken) -> u64
        let mut sig_sym = self.module.make_signature();
        sig_sym.params.extend([AbiParam::new(types::I64); 7]);
        sig_sym.returns.push(AbiParam::new(types::I64));
        let sym_gate_fn = self
            .module
            .declare_function("jit_sym_cbranch_gate", Linkage::Import, &sig_sym)
            .unwrap();

        let mut sig_taint = self.module.make_signature();
        sig_taint.params.extend([AbiParam::new(types::I64); 2]);
        let taint_output_fn = self
            .module
            .declare_function("jit_taint_output", Linkage::Import, &sig_taint)
            .unwrap();
        let checkpoint_fn = self
            .module
            .declare_function("jit_insn_checkpoint", Linkage::Import, &sig_taint)
            .unwrap();

        // jit_host_reg_base(emu) -> ptr
        let mut sig_regbase = self.module.make_signature();
        sig_regbase.params.push(AbiParam::new(types::I64));
        sig_regbase.returns.push(AbiParam::new(types::I64));
        let host_reg_base_fn = self
            .module
            .declare_function("jit_host_reg_base", Linkage::Import, &sig_regbase)
            .unwrap();

        // shadow helpers share similar shapes
        let mut sig_sh_copy = self.module.make_signature();
        sig_sh_copy.params.extend([
            AbiParam::new(types::I64), // emu
            AbiParam::new(types::I64), // dst_sp
            AbiParam::new(types::I64), // dst_off
            AbiParam::new(types::I64), // dst_sz
            AbiParam::new(types::I64), // src_sp
            AbiParam::new(types::I64), // src_off
        ]);
        let shadow_copy_fn = self
            .module
            .declare_function("jit_shadow_copy", Linkage::Import, &sig_sh_copy)
            .unwrap();

        let mut sig_sh_ext = self.module.make_signature();
        sig_sh_ext.params.extend([AbiParam::new(types::I64); 7]);
        let shadow_extend_fn = self
            .module
            .declare_function("jit_shadow_extend", Linkage::Import, &sig_sh_ext)
            .unwrap();

        let mut sig_sh_clr = self.module.make_signature();
        sig_sh_clr.params.extend([AbiParam::new(types::I64); 4]);
        let shadow_clear_fn = self
            .module
            .declare_function("jit_shadow_clear", Linkage::Import, &sig_sh_clr)
            .unwrap();

        let mut sig_sh_load = self.module.make_signature();
        sig_sh_load.params.extend([AbiParam::new(types::I64); 9]);
        let shadow_load_fn = self
            .module
            .declare_function("jit_shadow_load", Linkage::Import, &sig_sh_load)
            .unwrap();

        let mut sig_sh_store = self.module.make_signature();
        sig_sh_store.params.extend([AbiParam::new(types::I64); 9]);
        let shadow_store_fn = self
            .module
            .declare_function("jit_shadow_store", Linkage::Import, &sig_sh_store)
            .unwrap();

        // jit_shadow_binop(emu, dst_sp, dst_off, dst_sz,
        //   a_sp, a_off, a_val, a_size, b_sp, b_off, b_val, b_size, op_kind)
        let mut sig_sh_bin = self.module.make_signature();
        for _ in 0..13 {
            sig_sh_bin.params.push(AbiParam::new(types::I64));
        }
        // op_kind is i32-compatible but we pass i64 for ABI simplicity
        let shadow_binop_fn = self
            .module
            .declare_function("jit_shadow_binop", Linkage::Import, &sig_sh_bin)
            .unwrap();

        // jit_shadow_unop(emu, dst_sp, dst_off, dst_sz, a_sp, a_off, a_val, a_size, op_kind)
        let mut sig_sh_un = self.module.make_signature();
        for _ in 0..9 {
            sig_sh_un.params.push(AbiParam::new(types::I64));
        }
        let shadow_unop_fn = self
            .module
            .declare_function("jit_shadow_unop", Linkage::Import, &sig_sh_un)
            .unwrap();

        // ── Blocks ───────────────────────────────────────────────────────────
        let entry = builder.create_block();
        builder.append_block_params_for_function_params(entry);

        let n_ops = flat.len();
        let mut op_blocks = Vec::with_capacity(n_ops.max(1));
        for _ in 0..n_ops {
            op_blocks.push(builder.create_block());
        }
        let exit_block = builder.create_block();
        builder.append_block_param(exit_block, types::I64);

        builder.switch_to_block(entry);
        builder.seal_block(entry);
        let emu_ptr = builder.block_params(entry)[0];

        let read_space_ref = self
            .module
            .declare_func_in_func(read_space_fn, builder.func);
        let write_space_ref = self
            .module
            .declare_func_in_func(write_space_fn, builder.func);
        let flush_unique_space_ref = self
            .module
            .declare_func_in_func(flush_unique_space_fn, builder.func);
        let wide_op_ref = self.module.declare_func_in_func(wide_op_fn, builder.func);
        let wide_copy_shadow_ref = self
            .module
            .declare_func_in_func(wide_copy_shadow_fn, builder.func);

        let read_bytes_ref = self
            .module
            .declare_func_in_func(read_bytes_fn, builder.func);
        let write_bytes_ref = self
            .module
            .declare_func_in_func(write_bytes_fn, builder.func);
        let float_binop_ref = self
            .module
            .declare_func_in_func(float_binop_fn, builder.func);
        let float_unop_ref = self
            .module
            .declare_func_in_func(float_unop_fn, builder.func);
        let int_flag_ref = self.module.declare_func_in_func(int_flag_fn, builder.func);
        let call_other_ref = self
            .module
            .declare_func_in_func(call_other_fn, builder.func);
        let callother_result_ref = self
            .module
            .declare_func_in_func(callother_result_fn, builder.func);
        let count_ref = self.module.declare_func_in_func(count_fn, builder.func);
        let observe_block_ref = self
            .module
            .declare_func_in_func(observe_block_fn, builder.func);
        let observe_insn_ref = self
            .module
            .declare_func_in_func(observe_insn_fn, builder.func);
        let observe_indirect_ref = self
            .module
            .declare_func_in_func(observe_indirect_fn, builder.func);
        let observe = self.observe;
        let shadow = self.shadow;
        let count_pcode_ref = self
            .module
            .declare_func_in_func(count_pcode_fn, builder.func);
        let exit_tb_ref = self.module.declare_func_in_func(exit_tb_fn, builder.func);
        let sym_gate_ref = self.module.declare_func_in_func(sym_gate_fn, builder.func);
        let taint_output_ref = self
            .module
            .declare_func_in_func(taint_output_fn, builder.func);
        let checkpoint_ref = self
            .module
            .declare_func_in_func(checkpoint_fn, builder.func);
        let host_reg_base_ref = self
            .module
            .declare_func_in_func(host_reg_base_fn, builder.func);
        let shadow_copy_ref = self
            .module
            .declare_func_in_func(shadow_copy_fn, builder.func);
        let shadow_extend_ref = self
            .module
            .declare_func_in_func(shadow_extend_fn, builder.func);
        let shadow_clear_ref = self
            .module
            .declare_func_in_func(shadow_clear_fn, builder.func);
        let shadow_load_ref = self
            .module
            .declare_func_in_func(shadow_load_fn, builder.func);
        let shadow_store_ref = self
            .module
            .declare_func_in_func(shadow_store_fn, builder.func);
        let shadow_binop_ref = self
            .module
            .declare_func_in_func(shadow_binop_fn, builder.func);
        let shadow_unop_ref = self
            .module
            .declare_func_in_func(shadow_unop_fn, builder.func);

        let default_next = builder.ins().iconst(types::I64, fallthrough_pc as i64);

        // One host-reg-base load per TB — subsequent register loads use MemFlags.
        let reg_base_call = builder.ins().call(host_reg_base_ref, &[emu_ptr]);
        let host_reg_base = builder.inst_results(reg_base_call)[0];

        // Keyed by (space, offset, size) -- size MUST be part of the key.
        // The same (space, offset) can be read at different widths within
        // one TB (e.g. a 32-bit sub-register access followed by a full
        // 64-bit access to the same base register); a size-less key would
        // let a narrower access's masked value get wrongly reused by a
        // later wider access to the same offset. Found by a differential
        // against a second backend at TB 0x10067e4 -- the reason the
        // emulator keeps two engines at all.
        let mut var_map: HashMap<(u64, u64, u64), Variable> = HashMap::new();
        let mut dirty: Vec<(u64, u64, u32, Variable)> = Vec::new();

        // Map insn start op-index → guest len for count call emission.
        // Op index → the guest PCs of every instruction starting there, in
        // order. A *list*, not a map entry, because an instruction can lift to
        // no p-code at all -- x86 `nop dword ptr [rax]` does -- and then it
        // shares its start index with whatever follows. Keyed by index alone,
        // one of the two silently disappeared: `jit_count_insn` fired once for
        // the pair, so `inst_count` under-reported every p-code-less
        // instruction in the run, and `max_inst` budgets counted low with it.
        let mut insn_starts_at: Vec<Vec<(u64, u32)>> = vec![Vec::new(); n_ops + 1];
        for (i, pc, len) in &insn_starts {
            insn_starts_at[(*i).min(n_ops)].push((*pc, *len));
        }
        // The instruction each op belongs to: the last one that starts at or
        // before it, since a p-code-less instruction shares its start index
        // with the instruction that owns the op there.
        let mut owner = (start_pc, 0u32);
        let op_owner: Vec<(u64, u32)> = insn_starts_at[..n_ops]
            .iter()
            .map(|starts| {
                owner = starts.last().copied().unwrap_or(owner);
                owner
            })
            .collect();

        macro_rules! ensure_var {
            ($space:expr, $offset:expr, $size:expr) => {{
                let key = ($space, $offset, $size as u64);
                if let Some(v) = var_map.get(&key) {
                    *v
                } else {
                    // A unique read with no entry of its own width. Unique
                    // space is deliberately never written through to
                    // `MachineState` (see `store_vn!`), so the callout below
                    // would read bytes nothing ever wrote and hand back zero
                    // -- a wrong value rather than a fault. The bytes do
                    // exist, in a wider cached entry at the same offset.
                    //
                    // This is the register bug in the comment above, in the
                    // one space that fix cannot reach: there, dropping the
                    // overlapping views makes the next read re-seed from
                    // `host_reg_file`. A unique has no backing store to
                    // re-seed from, so the value has to be *derived* from the
                    // wider entry instead.
                    //
                    // Only a read wholly inside a wider cached write: the same
                    // offset narrower (measured over 60 functions / 4,719
                    // instructions, all 32 occurrences were that shape) or an
                    // inner byte offset of it. A wider read of a narrower
                    // write, or a misaligned overlap, has no single source and
                    // is not derived. Narrowing takes the low bytes after the
                    // shift, which is what `read_varnode_u64` does on every
                    // little-endian target here.
                    // A read inside a wider write -- the upper half of a
                    // temporary, say -- is the same derivation shifted by the
                    // byte distance from the entry's start. The interpreter
                    // returns those bytes; reading none of them gave zero.
                    let derived_from_wider = if $space != 0 && $space == unique_space {
                        var_map
                            .iter()
                            .filter(|(k, _)| {
                                k.0 == $space
                                    && k.1 <= $offset
                                    && k.1 + k.2 >= ($offset as u64) + ($size as u64)
                                    && (k.2 > ($size as u64) || k.1 < $offset)
                            })
                            // The narrowest covering entry, then the closest
                            // start, so the choice does not depend on `HashMap`
                            // iteration order.
                            .min_by_key(|(k, _)| (k.2, $offset - k.1, k.1))
                            .map(|(k, v)| (*v, ($offset - k.1) as u64))
                    } else {
                        None
                    };
                    let v = builder.declare_var(types::I64);
                    var_map.insert(key, v);
                    if let Some((src, distance)) = derived_from_wider {
                        let mut wide = builder.use_var(src);
                        if distance > 0 && distance < 8 {
                            wide = builder.ins().ushr_imm(wide, (distance * 8) as i64);
                        }
                        let bits = ($size as u64) * 8;
                        let val = if bits > 0 && bits < 64 {
                            builder.ins().band_imm(wide, ((1u64 << bits) - 1) as i64)
                        } else {
                            wide
                        };
                        builder.def_var(v, val);
                    } else if $space == 0 {
                        let c = builder.ins().iconst(types::I64, $offset as i64);
                        builder.def_var(v, c);
                    } else if $space == register_space
                        && can_direct_host_reg_access($offset, ($size as u32).min(8))
                    {
                        // Zero-callout width-exact register load from host_reg_file.
                        let val = emit_host_reg_load(
                            &mut builder,
                            host_reg_base,
                            $offset,
                            ($size as u32).min(8),
                        );
                        builder.def_var(v, val);
                    } else {
                        let sp = builder.ins().iconst(types::I64, $space as i64);
                        let off = builder.ins().iconst(types::I64, $offset as i64);
                        let sz = builder.ins().iconst(types::I64, ($size as i64).min(8));
                        let call = builder.ins().call(read_space_ref, &[emu_ptr, sp, off, sz]);
                        let val = builder.inst_results(call)[0];
                        builder.def_var(v, val);
                    }
                    v
                }
            }};
        }

        // `shadow.is_on()` here rather than at the callback: whether a block
        // carries shadow propagation at all is a translation-time decision, so
        // a run with no shadow compiles to code with none in it.
        macro_rules! emit_shadow_binop {
            ($out:expr, $a:expr, $b:expr, $a_val:expr, $b_val:expr, $kind:expr) => {{
                let out: &Varnode = $out;
                let a: &Varnode = $a;
                let b: &Varnode = $b;
                let a_val = $a_val;
                let b_val = $b_val;
                let kind: u32 = $kind;
                if shadow.is_on() && !out.is_constant {
                    let dsp = builder.ins().iconst(types::I64, out.space_id as i64);
                    let doff = builder.ins().iconst(types::I64, out.offset as i64);
                    let dsz = builder.ins().iconst(types::I64, out.size as i64);
                    let asp = builder.ins().iconst(
                        types::I64,
                        if a.is_constant { 0 } else { a.space_id as i64 },
                    );
                    let aoff = builder
                        .ins()
                        .iconst(types::I64, if a.is_constant { 0 } else { a.offset as i64 });
                    let asz = builder
                        .ins()
                        .iconst(types::I64, if a.is_constant { 8 } else { a.size as i64 });
                    let bsp = builder.ins().iconst(
                        types::I64,
                        if b.is_constant { 0 } else { b.space_id as i64 },
                    );
                    let boff = builder
                        .ins()
                        .iconst(types::I64, if b.is_constant { 0 } else { b.offset as i64 });
                    let bsz = builder
                        .ins()
                        .iconst(types::I64, if b.is_constant { 8 } else { b.size as i64 });
                    let kind_v = builder.ins().iconst(types::I64, kind as i64);
                    builder.ins().call(
                        shadow_binop_ref,
                        &[
                            emu_ptr, dsp, doff, dsz, asp, aoff, a_val, asz, bsp, boff, b_val, bsz,
                            kind_v,
                        ],
                    );
                }
            }};
        }

        macro_rules! emit_shadow_unop {
            ($out:expr, $a:expr, $a_val:expr, $kind:expr) => {{
                let out: &Varnode = $out;
                let a: &Varnode = $a;
                let a_val = $a_val;
                let kind: u32 = $kind;
                if shadow.is_on() && !out.is_constant {
                    let dsp = builder.ins().iconst(types::I64, out.space_id as i64);
                    let doff = builder.ins().iconst(types::I64, out.offset as i64);
                    let dsz = builder.ins().iconst(types::I64, out.size as i64);
                    let asp = builder.ins().iconst(
                        types::I64,
                        if a.is_constant { 0 } else { a.space_id as i64 },
                    );
                    let aoff = builder
                        .ins()
                        .iconst(types::I64, if a.is_constant { 0 } else { a.offset as i64 });
                    let asz = builder
                        .ins()
                        .iconst(types::I64, if a.is_constant { 8 } else { a.size as i64 });
                    let kind_v = builder.ins().iconst(types::I64, kind as i64);
                    builder.ins().call(
                        shadow_unop_ref,
                        &[emu_ptr, dsp, doff, dsz, asp, aoff, a_val, asz, kind_v],
                    );
                }
            }};
        }

        macro_rules! emit_shadow_extend {
            ($out:expr, $src:expr) => {{
                let out: &Varnode = $out;
                let src: &Varnode = $src;
                if matches!(shadow, crate::observe::ShadowMode::Symbolic) && !out.is_constant {
                    let dsp = builder.ins().iconst(types::I64, out.space_id as i64);
                    let doff = builder.ins().iconst(types::I64, out.offset as i64);
                    let dsz = builder.ins().iconst(types::I64, out.size as i64);
                    let ssp = builder.ins().iconst(
                        types::I64,
                        if src.is_constant {
                            0
                        } else {
                            src.space_id as i64
                        },
                    );
                    let soff = builder.ins().iconst(
                        types::I64,
                        if src.is_constant {
                            0
                        } else {
                            src.offset as i64
                        },
                    );
                    let ssz = builder.ins().iconst(types::I64, src.size as i64);
                    builder.ins().call(
                        shadow_extend_ref,
                        &[emu_ptr, dsp, doff, dsz, ssp, soff, ssz],
                    );
                }
            }};
        }

        macro_rules! emit_shadow_clear {
            ($out:expr) => {{
                let out: &Varnode = $out;
                if matches!(shadow, crate::observe::ShadowMode::Symbolic) && !out.is_constant {
                    let dsp = builder.ins().iconst(types::I64, out.space_id as i64);
                    let doff = builder.ins().iconst(types::I64, out.offset as i64);
                    let dsz = builder.ins().iconst(types::I64, out.size as i64);
                    builder
                        .ins()
                        .call(shadow_clear_ref, &[emu_ptr, dsp, doff, dsz]);
                }
            }};
        }

        macro_rules! load_vn {
            ($vn:expr) => {{
                let vn: &Varnode = $vn;
                if vn.is_constant {
                    // Mask to the varnode's own width. A p-code constant is a
                    // value *of a declared size*, and `constant_val` keeps the
                    // signed form: `const(-1:4)` came through as
                    // 0xFFFF_FFFF_FFFF_FFFF while the register beside it was
                    // masked to four bytes, so `EAX - (-1)` produced
                    // 0x1_0000_0000 and the `IntEqual` against zero that
                    // follows every x86 `cmp` said "not equal". mingw's CRT
                    // reads its constructor list terminator with
                    // `cmp EAX, -1`, so it never terminated.
                    let masked = if vn.size >= 8 || vn.size == 0 {
                        vn.constant_val as i64
                    } else {
                        let bits = (vn.size as u32) * 8;
                        ((vn.constant_val as u64) & ((1u64 << bits) - 1)) as i64
                    };
                    builder.ins().iconst(types::I64, masked)
                } else if is_memory_space(vn.space_id) {
                    // Memory named directly by a varnode -- x86 lifts
                    // `mov [abs], eax` to a COPY into a RAM varnode. Read at
                    // the op, never cached: a STORE through a pointer can
                    // change these bytes, and a variable would not see it.
                    let sp = builder.ins().iconst(types::I64, vn.space_id as i64);
                    let off = builder.ins().iconst(types::I64, vn.offset as i64);
                    let sz = builder.ins().iconst(types::I64, i64::from(vn.size.min(8)));
                    let call = builder.ins().call(read_space_ref, &[emu_ptr, sp, off, sz]);
                    builder.inst_results(call)[0]
                } else if vn.size > 8 {
                    // Wide: load low 8 bytes only for scalar ops; bulk path for Copy/Load/Store.
                    let v = ensure_var!(vn.space_id, vn.offset, 8);
                    builder.use_var(v)
                } else {
                    let v = ensure_var!(vn.space_id, vn.offset, vn.size);
                    builder.use_var(v)
                }
            }};
        }

        // `load_vn!` always zero-extends a narrower-than-8-byte operand into
        // its I64 Cranelift value (see `ensure_var!`'s masking and the
        // `jit_read_space` host callout, both size-aware but sign-agnostic).
        // That's correct for unsigned ops (IntLess/IntAdd/IntAnd/...) and for
        // ops where signedness of the *input* representation doesn't affect
        // the result (Add/Sub/Mult: two's-complement wraparound arithmetic
        // is identical either way once the output is masked to its own
        // width). It is **wrong** for ops whose result genuinely depends on
        // the input's sign -- signed compare/divide/remainder/arithmetic-
        // shift -- where a negative narrow value (e.g. a `dword` `-1` =
        // `0xFFFFFFFF`) must be sign-extended to a huge *negative* I64
        // (`0xFFFFFFFFFFFFFFFF`), not left as a huge *positive* one. Same
        // ishl/sshr-immediate technique `IntSExt` below already uses.
        macro_rules! sign_extend_val {
            ($val:expr, $size:expr) => {{
                let val = $val;
                let shift = 64i64 - (($size as i64) * 8);
                if shift > 0 && shift < 64 {
                    let s = builder.ins().ishl_imm(val, shift);
                    builder.ins().sshr_imm(s, shift)
                } else {
                    val
                }
            }};
        }

        macro_rules! load_vn_signed {
            ($vn:expr) => {{
                let vn: &Varnode = $vn;
                let val = load_vn!(vn);
                sign_extend_val!(val, vn.size.min(8))
            }};
        }

        macro_rules! store_vn {
            ($vn:expr, $val:expr) => {{
                let vn: &Varnode = $vn;
                let val = $val;
                if !vn.is_constant && is_memory_space(vn.space_id) {
                    // Written through at the op, like a STORE. This used to
                    // be held in a variable and flushed at block exit, which
                    // was wrong three ways: a LOAD through a pointer to the
                    // same bytes later in the block read the old value; the
                    // exit flush is a concrete write, so it cleared the
                    // taint the op had just given those bytes; and a fault,
                    // a watchpoint or an SMC invalidation landed at the end
                    // of the block instead of at the instruction.
                    let size = vn.size.min(8);
                    let sp = builder.ins().iconst(types::I64, vn.space_id as i64);
                    let off = builder.ins().iconst(types::I64, vn.offset as i64);
                    let sz = builder.ins().iconst(types::I64, i64::from(size));
                    builder
                        .ins()
                        .call(write_space_ref, &[emu_ptr, sp, off, sz, val]);
                } else if !vn.is_constant {
                    let v = ensure_var!(vn.space_id, vn.offset, vn.size.min(8));
                    // Every value in here is an I64, whatever the varnode's
                    // width, so a narrow varnode has to be truncated on the way
                    // in. The host_reg_file copy below was already size-correct
                    // -- `istore32` and friends drop the high half -- but the
                    // SSA variable was not, so a value read back *within the
                    // same block* still carried bits the guest cannot hold.
                    //
                    // `lea esp, [ebp-0xc]` is the shape that finds it: p-code
                    // for it is `ESP = EBP + 0xFFFFFFF4`, which in 64 bits is
                    // 0x1_FFFFDF4C rather than 0xFFFFDF4C. The following `pop`
                    // then loads from an address 4 GiB too high. Across a block
                    // boundary it read back correctly from host_reg_file, so
                    // this only ever went wrong inside one block -- which is
                    // why 64-bit binaries never showed it and every 32-bit PE
                    // died in its first epilogue.
                    //
                    // It is free. Measured three runs each way on the
                    // throughput fixture: 39.6-39.7M inst/s without the mask,
                    // 40.4-42.2M with it, because Cranelift folds the `band`
                    // into the 32-bit machine op. (A single sample first said
                    // this cost 14%, which is what one sample is worth.) So
                    // there is no performance case for holding narrow
                    // varnodes as native I32 values the way TCG does -- only
                    // a tidiness one.
                    let size = vn.size.min(8);
                    let val = if size < 8 {
                        let mask = (1u64 << (size as u64 * 8)) - 1;
                        builder.ins().band_imm(val, mask as i64)
                    } else {
                        val
                    };
                    builder.def_var(v, val);
                    // Zero-callout register store into host_reg_file (size-correct).
                    let rsz = vn.size.min(8);
                    let direct_reg_mirror =
                        vn.space_id == register_space && can_direct_host_reg_access(vn.offset, rsz);
                    if direct_reg_mirror {
                        let ptr = builder.ins().iadd_imm(host_reg_base, vn.offset as i64);
                        let flags = MemFlagsData::trusted();
                        match rsz {
                            1 => {
                                builder.ins().istore8(flags, val, ptr, 0);
                            }
                            2 => {
                                builder.ins().istore16(flags, val, ptr, 0);
                            }
                            4 => {
                                builder.ins().istore32(flags, val, ptr, 0);
                            }
                            8 => {
                                builder.ins().store(flags, val, ptr, 0);
                            }
                            _ => unreachable!("can_direct_host_reg_access only admits 1/2/4/8"),
                        }
                    }
                    // Unique space is per-instruction scratch: SLEIGH scopes a
                    // temporary to one instruction's semantics, and a
                    // translation block never splits an instruction, so nothing
                    // outside this block can read one. Flushing them at exit
                    // was two SipHashes, an `Arc::make_mut` and often a malloc
                    // *each*, ten or so per block, for values nobody would ever
                    // look at. It was the single largest cost in a loop that
                    // touches no memory at all.
                    if vn.space_id != unique_space {
                        dirty.push((vn.space_id, vn.offset, vn.size.min(8), v));
                    }

                    // Drop every *other* cached view of the bytes just
                    // written, so the next use re-seeds from the backing
                    // store. That is only sound if the value is *in* the
                    // backing store, which for a register means the
                    // `host_reg_file` store above actually happened -- a
                    // register outside the mirror is written to `dirty` and
                    // does not reach `MachineState` until the block exits, so
                    // re-seeding one would read a stale value. Where that is
                    // the case, write it through first.
                    // Register space only. A unique is per-instruction
                    // scratch that is deliberately never flushed, so dropping a
                    // view of one makes the next use re-seed from a
                    // `MachineState` the value never reached -- and writing it
                    // through to prevent that costs a call on every temporary,
                    // which took the register loop from 41M instructions a
                    // second to 10M.
                    if vn.space_id == register_space {
                        if !direct_reg_mirror {
                            let sp = builder.ins().iconst(types::I64, vn.space_id as i64);
                            let off = builder.ins().iconst(types::I64, vn.offset as i64);
                            let sz = builder.ins().iconst(types::I64, rsz as i64);
                            builder
                                .ins()
                                .call(flush_unique_space_ref, &[emu_ptr, sp, off, sz, val]);
                        }
                        if let Some(whi) = vn.offset.checked_add(u64::from(rsz)) {
                            let wlo = vn.offset;
                            let written = (vn.space_id, vn.offset, u64::from(rsz));
                            var_map.retain(|key, _| {
                                let (space, offset, size) = *key;
                                *key == written
                                    || space != vn.space_id
                                    || offset >= whi
                                    || offset.saturating_add(size) <= wlo
                            });
                        }
                    }

                    // A temporary has no backing store to re-seed from, so its
                    // other cached views are brought up to date rather than
                    // dropped wholesale. SLEIGH reuses a temporary's offset
                    // across the instructions of a block at different widths;
                    // left alone, a narrower view written earlier answered a
                    // later read with the old bytes.
                    //
                    // - A view inside the write: dropped. A later read derives
                    //   it from this one (`ensure_var!`).
                    // - A view the write lands inside: the written bytes are
                    //   spliced into it.
                    // - A view that straddles the edge: written through to
                    //   `MachineState`, this value over it, and dropped, so a
                    //   later read of it re-seeds the merged bytes. Not seen in
                    //   practice; it is here so that shape is right too.
                    if unique_space != 0 && vn.space_id == unique_space {
                        let (wlo, whi) = (vn.offset, vn.offset + rsz as u64);
                        let written = (vn.space_id, vn.offset, rsz as u64);
                        let mut views: Vec<((u64, u64, u64), Variable)> = var_map
                            .iter()
                            .filter(|(k, _)| {
                                **k != written && k.0 == vn.space_id && k.1 < whi && k.1 + k.2 > wlo
                            })
                            .map(|(k, v)| (*k, *v))
                            .collect();
                        // `HashMap` order must not decide anything here.
                        views.sort_by_key(|(k, _)| *k);
                        let mut straddled = false;
                        for (key, var) in views {
                            let (_, offset, size) = key;
                            if offset >= wlo && offset + size <= whi {
                                var_map.remove(&key);
                            } else if offset <= wlo && offset + size >= whi {
                                let shift = (wlo - offset) * 8;
                                let bits = u64::from(rsz) * 8;
                                let field = if bits >= 64 {
                                    u64::MAX
                                } else {
                                    ((1u64 << bits) - 1) << shift
                                };
                                let old = builder.use_var(var);
                                let kept = builder.ins().band_imm(old, !field as i64);
                                let placed = if shift > 0 {
                                    builder.ins().ishl_imm(val, shift as i64)
                                } else {
                                    val
                                };
                                let merged = builder.ins().bor(kept, placed);
                                builder.def_var(var, merged);
                            } else {
                                let old = builder.use_var(var);
                                let sp = builder.ins().iconst(types::I64, vn.space_id as i64);
                                let off = builder.ins().iconst(types::I64, offset as i64);
                                let sz = builder.ins().iconst(types::I64, size as i64);
                                builder
                                    .ins()
                                    .call(flush_unique_space_ref, &[emu_ptr, sp, off, sz, old]);
                                var_map.remove(&key);
                                straddled = true;
                            }
                        }
                        if straddled {
                            let sp = builder.ins().iconst(types::I64, vn.space_id as i64);
                            let off = builder.ins().iconst(types::I64, vn.offset as i64);
                            let sz = builder.ins().iconst(types::I64, rsz as i64);
                            builder
                                .ins()
                                .call(flush_unique_space_ref, &[emu_ptr, sp, off, sz, val]);
                        }
                    }
                }
            }};
        }

        // A bulk op (more than eight bytes) writes straight to `MachineState`,
        // bypassing the SSA variables. Any cached view of the bytes it wrote --
        // a four-byte half, the upper eight -- is stale afterwards, and so is a
        // pending exit-flush of one that the write fully covers; left alone the
        // flush would put the old value back over the new one. Drop them so the
        // next read re-seeds from the backing store.
        //
        // That includes unique space. A temporary is not written through on an
        // ordinary store, but a bulk write *does* reach `MachineState`, so
        // re-seeding a view of the bytes it covered reads the new value. A view
        // that also covers bytes outside the write was flushed first (see
        // `flush_unique_views!`), so dropping it loses nothing. Keeping them
        // was wrong: `movaps xmm0, [m]` lifts to a sixteen-byte `Copy` into a
        // temporary read back four bytes at a time, and the second `movaps` in
        // a block got the first one's lanes.
        macro_rules! drop_stale_views {
            ($out:expr) => {{
                let out: &Varnode = $out;
                let (wlo, whi) = (out.offset, out.offset + u64::from(out.size));
                var_map
                    .retain(|key, _| key.0 != out.space_id || key.1 >= whi || key.1 + key.2 <= wlo);
                dirty.retain(|(sp, off, sz, _)| {
                    !(*sp == out.space_id && *off >= wlo && *off + u64::from(*sz) <= whi)
                });
            }};
        }

        // A unique temporary written earlier in this block exists only in a
        // Cranelift variable -- unique space is never written through (see
        // `store_vn!`). Anything that reaches it through `MachineState` instead
        // -- a bulk read, the evaluator behind a wide op -- has to have it
        // written there first, or it reads bytes nothing wrote. Flushes every
        // cached view overlapping `vn`; registers need none, because their
        // stores already reach the mirror.
        macro_rules! flush_unique_views {
            ($vn:expr) => {{
                let vn: &Varnode = $vn;
                if unique_space != 0 && !vn.is_constant && vn.space_id == unique_space {
                    let (lo, hi) = (vn.offset, vn.offset + u64::from(vn.size));
                    let mut flush: Vec<((u64, u64, u64), Variable)> = var_map
                        .iter()
                        .filter(|(k, _)| k.0 == unique_space && k.1 < hi && k.1 + k.2 > lo)
                        .map(|(k, v)| (*k, *v))
                        .collect();
                    // `HashMap` order must not decide which view lands last.
                    flush.sort_by_key(|(k, _)| *k);
                    for ((space, offset, size), var) in flush {
                        let val = builder.use_var(var);
                        let sp = builder.ins().iconst(types::I64, space as i64);
                        let off = builder.ins().iconst(types::I64, offset as i64);
                        let sz = builder.ins().iconst(types::I64, size.min(8) as i64);
                        builder
                            .ins()
                            .call(flush_unique_space_ref, &[emu_ptr, sp, off, sz, val]);
                    }
                }
            }};
        }

        if observe.block {
            let pc = builder.ins().iconst(types::I64, start_pc as i64);
            builder.ins().call(observe_block_ref, &[emu_ptr, pc]);
        }

        if n_ops == 0 {
            // Still count guest insns and exit.
            for insn in insns {
                let pc = builder.ins().iconst(types::I64, insn.pc as i64);
                let len = builder.ins().iconst(types::I32, i64::from(insn.len));
                builder.ins().call(count_ref, &[emu_ptr, pc, len]);
                if observe.insn {
                    builder.ins().call(observe_insn_ref, &[emu_ptr, pc]);
                }
            }
            let arg = BlockArg::from(default_next);
            builder.ins().jump(exit_block, &[arg]);
        } else {
            builder.ins().jump(op_blocks[0], &[]);
        }

        for (idx, op) in flat.iter().enumerate() {
            builder.switch_to_block(op_blocks[idx]);

            // A join inside the block: forget every cached register view.
            //
            // `ensure_var!` declares a register's variable where it is first
            // read, and that is a point in *emission* order, not one that
            // dominates later reads. When the first read sits in an arm an
            // intra-instruction branch can skip -- AArch64 `csel` lifts to a
            // `CBRANCH` over the copy of its second operand -- the variable
            // has no definition on the skipping path, and Cranelift answers a
            // read of it there with zero. `mov w8,#2; csel w10,wzr,w8,eq;
            // mov w0,w8` returned 0 for `w0` when the condition held.
            //
            // Every register write already reaches `host_reg_file` (or is
            // written through), so dropping the views is free of loss: the
            // next read re-seeds inside this block, which dominates what
            // follows it up to the next join. Constants are re-materialised
            // the same way. Unique temporaries are not touched -- they have
            // no backing store to re-seed from, and SLEIGH defines one before
            // any path reads it.
            if join_ops[idx] {
                var_map.retain(|key, _| key.0 != 0 && key.0 != register_space);
            }

            // Per-pcode-op fuse (breaks relative CBRANCH livelocks under max_inst).
            if needs_pcode_fuse {
                let tick = builder.ins().call(count_pcode_ref, &[emu_ptr]);
                let stop = builder.inst_results(tick)[0];
                let is_stop = builder.ins().icmp_imm(IntCC::NotEqual, stop, 0);
                let stop_b = builder.create_block();
                let cont_b = builder.create_block();
                builder.ins().brif(is_stop, stop_b, &[], cont_b, &[]);
                builder.switch_to_block(stop_b);
                builder.seal_block(stop_b);
                builder
                    .ins()
                    .jump(exit_block, &[BlockArg::from(default_next)]);
                builder.switch_to_block(cont_b);
                builder.seal_block(cont_b);
            }

            // Guest-insn boundary accounting: one per instruction starting
            // here, in order, so a zero-op instruction still counts.
            for (start_pc, start_len) in &insn_starts_at[idx] {
                let pc = builder.ins().iconst(types::I64, *start_pc as i64);
                let len = builder.ins().iconst(types::I32, i64::from(*start_len));
                builder.ins().call(count_ref, &[emu_ptr, pc, len]);
                if observe.insn {
                    builder.ins().call(observe_insn_ref, &[emu_ptr, pc]);
                }
                if let Some(&index) = checkpoint_at.get(start_pc) {
                    let index = builder.ins().iconst(types::I64, index);
                    builder.ins().call(checkpoint_ref, &[emu_ptr, index]);
                }
            }

            let fallthrough = if idx + 1 < n_ops {
                Some(op_blocks[idx + 1])
            } else {
                None
            };
            let mut branched = false;

            // `Unknown` is the match's "emit nothing" arm, and standing in
            // for a dead op is how its block keeps its index -- branch targets
            // are indices into `flat` -- without keeping its work.
            let emit_opcode = if dead_ops[idx] {
                PcodeOpcode::Unknown
            } else {
                op.opcode
            };

            // Wide (>8-byte) integer ops, and vector `CALLOTHER`s, go back to
            // the evaluator rather than being lowered here. Cranelift handles
            // scalar <=8B ops natively, while routing wider integer ops through
            // the evaluator prevents eight-byte truncation and ensures both
            // engines cannot disagree.
            //
            // It costs a call per op, on ~3.5% of instructions. That is the
            // right trade for now -- a wrong answer arrives just as fast.
            let is_vector_userop = op.opcode == PcodeOpcode::CallOther
                && (crate::arch::vector::is_wide_userop(op)
                    || op.inputs.first().is_some_and(|vn| {
                        self.vector_userop_ids.contains(&(vn.constant_val as u32))
                    }));
            if !dead_ops[idx]
                && (crate::pcode::eval::Evaluator::wide_handled(op) || is_vector_userop)
            {
                let index = wide_ops.len() as i64;
                wide_ops.push(op.clone());
                // The evaluator reads its inputs from `MachineState`.
                // `x86-64 div qword ptr [m]` loads the operand into a
                // temporary and widens it; without the flush the 128-bit op
                // read zero.
                for input in &op.inputs {
                    flush_unique_views!(input);
                }
                let idx_val = builder.ins().iconst(types::I64, index);
                let call = builder.ins().call(wide_op_ref, &[emu_ptr, idx_val]);
                let failed = builder.inst_results(call)[0];
                let bad = builder.ins().icmp_imm(IntCC::NotEqual, failed, 0);
                let stop_b = builder.create_block();
                let cont_b = builder.create_block();
                builder.ins().brif(bad, stop_b, &[], cont_b, &[]);
                builder.switch_to_block(stop_b);
                builder.seal_block(stop_b);
                builder
                    .ins()
                    .jump(exit_block, &[BlockArg::from(default_next)]);
                builder.switch_to_block(cont_b);
                builder.seal_block(cont_b);

                // The evaluator wrote the result straight into `MachineState`.
                // This block may already be holding that varnode in an SSA
                // variable from an earlier op, and would go on using the stale
                // one -- `SubPiece` on a 16-byte input is the common shape,
                // because its *output* is an ordinary eight-byte register.
                // So re-read what the call just wrote.
                if let Some(out) = op
                    .output
                    .as_ref()
                    .filter(|o| !o.is_constant && !is_memory_space(o.space_id))
                {
                    // The call wrote all of `out`, up to sixteen bytes. Any
                    // other cached view of those bytes -- a four-byte half, the
                    // upper eight -- is stale now, not just the exact one.
                    let widens_to_q = is_vector_userop
                        && self.zero_vector_upper_lanes
                        && out.space_id == register_space
                        && out.offset >= 0x5000
                        && out.offset < 0x5400
                        && (out.offset - 0x5000) % 32 == 0
                        && out.size < 16;
                    let (wlo, whi) = (
                        out.offset,
                        out.offset + if widens_to_q { 16 } else { u64::from(out.size) },
                    );
                    let exact = (out.space_id, out.offset, u64::from(out.size.min(8)));
                    var_map.retain(|key, _| {
                        *key == exact
                            || key.0 != out.space_id
                            || key.1 >= whi
                            || key.1 + key.2 <= wlo
                    });
                    dirty.retain(|(sp, off, sz, _)| {
                        !(*sp == out.space_id && *off < whi && *off + u64::from(*sz) > wlo)
                    });
                    let size = out.size.min(8);
                    let v = ensure_var!(out.space_id, out.offset, size);
                    let sp = builder.ins().iconst(types::I64, out.space_id as i64);
                    let off = builder.ins().iconst(types::I64, out.offset as i64);
                    let sz = builder.ins().iconst(types::I64, size as i64);
                    let call = builder.ins().call(read_space_ref, &[emu_ptr, sp, off, sz]);
                    let fresh = builder.inst_results(call)[0];
                    builder.def_var(v, fresh);
                    // And keep the exit flush from writing the stale value
                    // back over it.
                    if out.space_id != unique_space {
                        dirty.push((out.space_id, out.offset, size, v));
                    }
                }

                if let Some(ft) = fallthrough {
                    builder.ins().jump(ft, &[]);
                } else {
                    let arg = BlockArg::from(default_next);
                    builder.ins().jump(exit_block, &[arg]);
                }
                continue;
            }

            let use_atomic_shadow_copy = shadow.is_on()
                && matches!(emit_opcode, PcodeOpcode::Copy | PcodeOpcode::Cast)
                && op.output.as_ref().is_some_and(|out| {
                    !out.is_constant
                        && op.inputs.first().is_some_and(|src| {
                            out.size > 8
                                || src.size > 8
                                || out.size != src.size
                                || is_memory_space(out.space_id)
                                || (out.space_id == register_space
                                    && !can_direct_host_reg_access(out.offset, out.size))
                        })
                });

            let taint_output_index = if matches!(shadow, crate::observe::ShadowMode::Taint)
                && !dead_ops[idx]
                && !use_atomic_shadow_copy
                && op.output.as_ref().is_some_and(|output| !output.is_constant)
                && !matches!(
                    op.opcode,
                    PcodeOpcode::Load
                        | PcodeOpcode::Store
                        | PcodeOpcode::CallOther
                        | PcodeOpcode::Branch
                        | PcodeOpcode::CBranch
                        | PcodeOpcode::Return
                ) {
                let index = wide_ops.len();
                wide_ops.push(op.clone());
                Some(index)
            } else {
                None
            };

            let mut emitted_symbolic_shadow = false;
            match emit_opcode {
                PcodeOpcode::Copy | PcodeOpcode::Cast => {
                    if let Some(out) = op.output.as_ref() {
                        if !op.inputs.is_empty() {
                            let src = &op.inputs[0];
                            if use_atomic_shadow_copy {
                                flush_unique_views!(src);
                                flush_unique_views!(out);
                                let index = wide_ops.len() as i64;
                                wide_ops.push(op.clone());
                                let idx_val = builder.ins().iconst(types::I64, index);
                                let call = builder
                                    .ins()
                                    .call(wide_copy_shadow_ref, &[emu_ptr, idx_val]);
                                let failed = builder.inst_results(call)[0];
                                let bad = builder.ins().icmp_imm(IntCC::NotEqual, failed, 0);
                                let stop_b = builder.create_block();
                                let cont_b = builder.create_block();
                                builder.ins().brif(bad, stop_b, &[], cont_b, &[]);
                                builder.switch_to_block(stop_b);
                                builder.seal_block(stop_b);
                                builder
                                    .ins()
                                    .jump(exit_block, &[BlockArg::from(default_next)]);
                                builder.switch_to_block(cont_b);
                                builder.seal_block(cont_b);
                                drop_stale_views!(out);
                                emitted_symbolic_shadow = true;
                            } else if out.size > 8 || src.size > 8 {
                                // Bulk copy via stack buffer.
                                let sz = out.size.max(src.size);
                                let slot_bytes = checked_stack_slot_bytes(sz)?;
                                let words = (slot_bytes / 8) as usize;
                                let slot = create_budgeted_stack_slot(
                                    &mut builder,
                                    slot_bytes,
                                    &mut used_slot_bytes,
                                    planned_slot_bytes,
                                )?;
                                let ptr = builder.ins().stack_addr(types::I64, slot, 0);
                                let zero = builder.ins().iconst(types::I64, 0);
                                for word in 0..words {
                                    builder.ins().stack_store(zero, slot, (word * 8) as i32);
                                }
                                let sp = builder.ins().iconst(types::I64, src.space_id as i64);
                                let off = builder.ins().iconst(types::I64, src.offset as i64);
                                // The read below and the write after it both
                                // go through `MachineState`.
                                flush_unique_views!(src);
                                flush_unique_views!(out);
                                // For constants, write bytes manually; for vars, read_bytes.
                                if src.is_constant {
                                    // The constant's low eight bytes; the rest
                                    // is zero, as the interpreter widens it.
                                    let c =
                                        builder.ins().iconst(types::I64, src.constant_val as i64);
                                    builder.ins().stack_store(c, slot, 0);
                                } else {
                                    let szv = builder.ins().iconst(types::I64, src.size as i64);
                                    builder
                                        .ins()
                                        .call(read_bytes_ref, &[emu_ptr, sp, off, ptr, szv]);
                                }
                                let dsp = builder.ins().iconst(types::I64, out.space_id as i64);
                                let doff = builder.ins().iconst(types::I64, out.offset as i64);
                                let dsz = builder.ins().iconst(types::I64, out.size as i64);
                                builder
                                    .ins()
                                    .call(write_bytes_ref, &[emu_ptr, dsp, doff, ptr, dsz]);
                                drop_stale_views!(out);
                            } else {
                                let val = load_vn!(src);
                                store_vn!(out, val);
                                // Shadow COPY
                                let dsp = builder.ins().iconst(types::I64, out.space_id as i64);
                                let doff = builder.ins().iconst(types::I64, out.offset as i64);
                                let dsz = builder.ins().iconst(types::I64, out.size as i64);
                                let ssp = builder.ins().iconst(
                                    types::I64,
                                    if src.is_constant {
                                        0
                                    } else {
                                        src.space_id as i64
                                    },
                                );
                                let soff = builder.ins().iconst(
                                    types::I64,
                                    if src.is_constant {
                                        0
                                    } else {
                                        src.offset as i64
                                    },
                                );
                                if shadow.is_on() {
                                    builder.ins().call(
                                        shadow_copy_ref,
                                        &[emu_ptr, dsp, doff, dsz, ssp, soff],
                                    );
                                    emitted_symbolic_shadow = true;
                                }
                            }
                        }
                    }
                }

                PcodeOpcode::Load => {
                    if let Some(out) = op.output.as_ref() {
                        if op.inputs.len() >= 2 {
                            let space_id = space_const(&op.inputs[0]);
                            let addr = load_vn!(&op.inputs[1]);
                            if out.size > 8 {
                                flush_unique_views!(out);
                                let slot_bytes = checked_stack_slot_bytes(out.size)?;
                                let slot = create_budgeted_stack_slot(
                                    &mut builder,
                                    slot_bytes,
                                    &mut used_slot_bytes,
                                    planned_slot_bytes,
                                )?;
                                let ptr = builder.ins().stack_addr(types::I64, slot, 0);
                                let sp = builder.ins().iconst(types::I64, space_id as i64);
                                let sz = builder.ins().iconst(types::I64, out.size as i64);
                                builder
                                    .ins()
                                    .call(read_bytes_ref, &[emu_ptr, sp, addr, ptr, sz]);
                                let dsp = builder.ins().iconst(types::I64, out.space_id as i64);
                                let doff = builder.ins().iconst(types::I64, out.offset as i64);
                                builder
                                    .ins()
                                    .call(write_bytes_ref, &[emu_ptr, dsp, doff, ptr, sz]);
                                drop_stale_views!(out);
                            } else {
                                let sp = builder.ins().iconst(types::I64, space_id as i64);
                                let sz = builder.ins().iconst(types::I64, out.size as i64);
                                let call =
                                    builder.ins().call(read_space_ref, &[emu_ptr, sp, addr, sz]);
                                let val = builder.inst_results(call)[0];
                                store_vn!(out, val);
                            }
                            // Taint from loaded memory bytes → dest varnode
                            if shadow.is_on() {
                                let dsp = builder.ins().iconst(types::I64, out.space_id as i64);
                                let doff = builder.ins().iconst(types::I64, out.offset as i64);
                                let dsz = builder.ins().iconst(types::I64, out.size as i64);
                                let msp = builder.ins().iconst(types::I64, space_id as i64);
                                let address = &op.inputs[1];
                                let asp = builder.ins().iconst(
                                    types::I64,
                                    if address.is_constant {
                                        0
                                    } else {
                                        address.space_id as i64
                                    },
                                );
                                let aoff = builder.ins().iconst(
                                    types::I64,
                                    if address.is_constant {
                                        0
                                    } else {
                                        address.offset as i64
                                    },
                                );
                                let asz = builder.ins().iconst(
                                    types::I64,
                                    if address.is_constant {
                                        0
                                    } else {
                                        address.size as i64
                                    },
                                );
                                builder.ins().call(
                                    shadow_load_ref,
                                    &[emu_ptr, dsp, doff, dsz, msp, addr, asp, aoff, asz],
                                );
                                emitted_symbolic_shadow = true;
                            }
                        }
                    }
                }

                PcodeOpcode::Store => {
                    if op.inputs.len() >= 3 {
                        let space_id = space_const(&op.inputs[0]);
                        let addr = load_vn!(&op.inputs[1]);
                        let val_vn = &op.inputs[2];
                        if val_vn.size > 8 {
                            let slot_bytes = checked_stack_slot_bytes(val_vn.size)?;
                            let words = (slot_bytes / 8) as usize;
                            let slot = create_budgeted_stack_slot(
                                &mut builder,
                                slot_bytes,
                                &mut used_slot_bytes,
                                planned_slot_bytes,
                            )?;
                            let ptr = builder.ins().stack_addr(types::I64, slot, 0);
                            if val_vn.is_constant {
                                let zero = builder.ins().iconst(types::I64, 0);
                                for word in 1..words {
                                    builder.ins().stack_store(zero, slot, (word * 8) as i32);
                                }
                                let c =
                                    builder.ins().iconst(types::I64, val_vn.constant_val as i64);
                                builder.ins().stack_store(c, slot, 0);
                            } else {
                                flush_unique_views!(val_vn);
                                let sp = builder.ins().iconst(types::I64, val_vn.space_id as i64);
                                let off = builder.ins().iconst(types::I64, val_vn.offset as i64);
                                let sz = builder.ins().iconst(types::I64, val_vn.size as i64);
                                builder
                                    .ins()
                                    .call(read_bytes_ref, &[emu_ptr, sp, off, ptr, sz]);
                            }
                            let dsp = builder.ins().iconst(types::I64, space_id as i64);
                            let sz = builder.ins().iconst(types::I64, val_vn.size as i64);
                            builder
                                .ins()
                                .call(write_bytes_ref, &[emu_ptr, dsp, addr, ptr, sz]);
                        } else {
                            let val = load_vn!(val_vn);
                            let sp = builder.ins().iconst(types::I64, space_id as i64);
                            let sz = builder.ins().iconst(types::I64, val_vn.size as i64);
                            builder
                                .ins()
                                .call(write_space_ref, &[emu_ptr, sp, addr, sz, val]);
                        }
                        // Taint memory from value varnode
                        let msp = builder.ins().iconst(types::I64, space_id as i64);
                        let sz = builder.ins().iconst(types::I64, val_vn.size as i64);
                        let vsp = builder.ins().iconst(
                            types::I64,
                            if val_vn.is_constant {
                                0
                            } else {
                                val_vn.space_id as i64
                            },
                        );
                        let voff = builder.ins().iconst(
                            types::I64,
                            if val_vn.is_constant {
                                0
                            } else {
                                val_vn.offset as i64
                            },
                        );
                        let pointer = &op.inputs[1];
                        let psp = builder.ins().iconst(
                            types::I64,
                            if pointer.is_constant {
                                0
                            } else {
                                pointer.space_id as i64
                            },
                        );
                        let poff = builder.ins().iconst(
                            types::I64,
                            if pointer.is_constant {
                                0
                            } else {
                                pointer.offset as i64
                            },
                        );
                        let psz = builder.ins().iconst(
                            types::I64,
                            if pointer.is_constant {
                                0
                            } else {
                                pointer.size as i64
                            },
                        );
                        if shadow.is_on() {
                            builder.ins().call(
                                shadow_store_ref,
                                &[emu_ptr, msp, addr, sz, vsp, voff, psp, poff, psz],
                            );
                        }
                    }
                }

                PcodeOpcode::IntAdd => {
                    if let Some(out) = op.output.as_ref() {
                        let a = load_vn!(&op.inputs[0]);
                        let b = load_vn!(&op.inputs[1]);
                        store_vn!(out, builder.ins().iadd(a, b));
                        emit_shadow_binop!(
                            out,
                            &op.inputs[0],
                            &op.inputs[1],
                            a,
                            b,
                            SymBinOpKind::Add as u32
                        );
                        emitted_symbolic_shadow = true;
                    }
                }
                // INT_CARRY / INT_SCARRY / INT_SBORROW — size-aware via host callout.
                PcodeOpcode::IntCarry | PcodeOpcode::IntSCarry | PcodeOpcode::IntSBorrow => {
                    if let Some(out) = op.output.as_ref() {
                        let a = load_vn!(&op.inputs[0]);
                        let b = load_vn!(&op.inputs[1]);
                        let kind = match op.opcode {
                            PcodeOpcode::IntCarry => 0i64,
                            PcodeOpcode::IntSCarry => 1,
                            _ => 2,
                        };
                        let size = op.inputs[0].size.max(1) as i64;
                        let k = builder.ins().iconst(types::I32, kind);
                        let s = builder.ins().iconst(types::I32, size);
                        let call = builder.ins().call(int_flag_ref, &[k, s, a, b]);
                        store_vn!(out, builder.inst_results(call)[0]);
                    }
                }
                PcodeOpcode::PtrSub => {
                    // A field offset into a structure: an addition, as in the
                    // interpreter. Only the name says "sub".
                    if let Some(out) = op.output.as_ref() {
                        let a = load_vn!(&op.inputs[0]);
                        let b = load_vn!(&op.inputs[1]);
                        store_vn!(out, builder.ins().iadd(a, b));
                        emit_shadow_binop!(
                            out,
                            &op.inputs[0],
                            &op.inputs[1],
                            a,
                            b,
                            SymBinOpKind::Add as u32
                        );
                        emitted_symbolic_shadow = true;
                    }
                }
                PcodeOpcode::IntSub => {
                    if let Some(out) = op.output.as_ref() {
                        let a = load_vn!(&op.inputs[0]);
                        let b = load_vn!(&op.inputs[1]);
                        store_vn!(out, builder.ins().isub(a, b));
                        emit_shadow_binop!(
                            out,
                            &op.inputs[0],
                            &op.inputs[1],
                            a,
                            b,
                            SymBinOpKind::Sub as u32
                        );
                        emitted_symbolic_shadow = true;
                    }
                }
                PcodeOpcode::IntMult => {
                    if let Some(out) = op.output.as_ref() {
                        let a = load_vn!(&op.inputs[0]);
                        let b = load_vn!(&op.inputs[1]);
                        store_vn!(out, builder.ins().imul(a, b));
                        emit_shadow_binop!(
                            out,
                            &op.inputs[0],
                            &op.inputs[1],
                            a,
                            b,
                            SymBinOpKind::Mul as u32
                        );
                        emitted_symbolic_shadow = true;
                    }
                }
                // Cranelift's divide instructions trap the *host* on a zero
                // divisor (and `sdiv` on `i64::MIN / -1`). The interpreter
                // answers a zero divisor with zero and wraps the overflow, so
                // the guest never reaches the trap there; swap in a harmless
                // divisor and select the interpreter's answer afterwards.
                PcodeOpcode::IntDiv | PcodeOpcode::IntRem => {
                    if let Some(out) = op.output.as_ref() {
                        let a = load_vn!(&op.inputs[0]);
                        let b = load_vn!(&op.inputs[1]);
                        let zero = builder.ins().iconst(types::I64, 0);
                        let one = builder.ins().iconst(types::I64, 1);
                        let b_is_zero = builder.ins().icmp_imm(IntCC::Equal, b, 0);
                        let safe_b = builder.ins().select(b_is_zero, one, b);
                        let value = if op.opcode == PcodeOpcode::IntDiv {
                            builder.ins().udiv(a, safe_b)
                        } else {
                            builder.ins().urem(a, safe_b)
                        };
                        store_vn!(out, builder.ins().select(b_is_zero, zero, value));
                    }
                }
                PcodeOpcode::IntSDiv | PcodeOpcode::IntSRem => {
                    if let Some(out) = op.output.as_ref() {
                        let a = load_vn_signed!(&op.inputs[0]);
                        let b = load_vn_signed!(&op.inputs[1]);
                        let zero = builder.ins().iconst(types::I64, 0);
                        let one = builder.ins().iconst(types::I64, 1);
                        let b_is_zero = builder.ins().icmp_imm(IntCC::Equal, b, 0);
                        let b_is_minus_one = builder.ins().icmp_imm(IntCC::Equal, b, -1);
                        // `x / -1` and `x % -1` need no divide at all.
                        let b_special = builder.ins().bor(b_is_zero, b_is_minus_one);
                        let safe_b = builder.ins().select(b_special, one, b);
                        let value = if op.opcode == PcodeOpcode::IntSDiv {
                            let quotient = builder.ins().sdiv(a, safe_b);
                            let negated = builder.ins().ineg(a); // wraps on i64::MIN
                            let quotient = builder.ins().select(b_is_minus_one, negated, quotient);
                            builder.ins().select(b_is_zero, zero, quotient)
                        } else {
                            let rem = builder.ins().srem(a, safe_b);
                            builder.ins().select(b_special, zero, rem)
                        };
                        store_vn!(out, value);
                    }
                }
                PcodeOpcode::BoolAnd | PcodeOpcode::BoolOr | PcodeOpcode::BoolXor => {
                    // A boolean is "non-zero", not "bit 0": the interpreter
                    // tests `a != 0`, so a raw `band`/`bor`/`bxor` of two
                    // non-zero bytes disagrees with it.
                    if let Some(out) = op.output.as_ref() {
                        let a = load_vn!(&op.inputs[0]);
                        let b = load_vn!(&op.inputs[1]);
                        let zero = builder.ins().iconst(types::I64, 0);
                        let one = builder.ins().iconst(types::I64, 1);
                        let a_nz = builder.ins().icmp_imm(IntCC::NotEqual, a, 0);
                        let b_nz = builder.ins().icmp_imm(IntCC::NotEqual, b, 0);
                        let a1 = builder.ins().select(a_nz, one, zero);
                        let b1 = builder.ins().select(b_nz, one, zero);
                        let value = match op.opcode {
                            PcodeOpcode::BoolAnd => builder.ins().band(a1, b1),
                            PcodeOpcode::BoolOr => builder.ins().bor(a1, b1),
                            _ => builder.ins().bxor(a1, b1),
                        };
                        store_vn!(out, value);
                        let kind = match op.opcode {
                            PcodeOpcode::BoolAnd => SymBinOpKind::And,
                            PcodeOpcode::BoolOr => SymBinOpKind::Or,
                            _ => SymBinOpKind::Xor,
                        };
                        emit_shadow_binop!(out, &op.inputs[0], &op.inputs[1], a, b, kind as u32);
                        emitted_symbolic_shadow = true;
                    }
                }
                PcodeOpcode::IntAnd => {
                    if let Some(out) = op.output.as_ref() {
                        let a = load_vn!(&op.inputs[0]);
                        let b = load_vn!(&op.inputs[1]);
                        store_vn!(out, builder.ins().band(a, b));
                        emit_shadow_binop!(
                            out,
                            &op.inputs[0],
                            &op.inputs[1],
                            a,
                            b,
                            SymBinOpKind::And as u32
                        );
                        emitted_symbolic_shadow = true;
                    }
                }
                PcodeOpcode::IntOr => {
                    if let Some(out) = op.output.as_ref() {
                        let a = load_vn!(&op.inputs[0]);
                        let b = load_vn!(&op.inputs[1]);
                        store_vn!(out, builder.ins().bor(a, b));
                        emit_shadow_binop!(
                            out,
                            &op.inputs[0],
                            &op.inputs[1],
                            a,
                            b,
                            SymBinOpKind::Or as u32
                        );
                        emitted_symbolic_shadow = true;
                    }
                }
                PcodeOpcode::IntXor => {
                    if let Some(out) = op.output.as_ref() {
                        let a = load_vn!(&op.inputs[0]);
                        let b = load_vn!(&op.inputs[1]);
                        store_vn!(out, builder.ins().bxor(a, b));
                        emit_shadow_binop!(
                            out,
                            &op.inputs[0],
                            &op.inputs[1],
                            a,
                            b,
                            SymBinOpKind::Xor as u32
                        );
                        emitted_symbolic_shadow = true;
                    }
                }
                PcodeOpcode::IntLeft => {
                    if let Some(out) = op.output.as_ref() {
                        let a = load_vn!(&op.inputs[0]);
                        let b = load_vn!(&op.inputs[1]);
                        // Cranelift follows the host ISA for oversized shift
                        // counts (which may mask them modulo the word size).
                        // P-code instead returns zero once the count reaches
                        // the input varnode's bit width.
                        let bit_width = (op.inputs[0].size.min(8) * 8) as i64;
                        let too_large =
                            builder
                                .ins()
                                .icmp_imm(IntCC::UnsignedGreaterThanOrEqual, b, bit_width);
                        let shifted = builder.ins().ishl(a, b);
                        let zero = builder.ins().iconst(types::I64, 0);
                        let value = builder.ins().select(too_large, zero, shifted);
                        store_vn!(out, value);
                    }
                }
                PcodeOpcode::IntRight => {
                    if let Some(out) = op.output.as_ref() {
                        let a = load_vn!(&op.inputs[0]);
                        let b = load_vn!(&op.inputs[1]);
                        let bit_width = (op.inputs[0].size.min(8) * 8) as i64;
                        let too_large =
                            builder
                                .ins()
                                .icmp_imm(IntCC::UnsignedGreaterThanOrEqual, b, bit_width);
                        let shifted = builder.ins().ushr(a, b);
                        let zero = builder.ins().iconst(types::I64, 0);
                        let value = builder.ins().select(too_large, zero, shifted);
                        store_vn!(out, value);
                    }
                }
                PcodeOpcode::IntSRight => {
                    if let Some(out) = op.output.as_ref() {
                        // Only the value being shifted needs sign-extension;
                        // the shift *count* (`b`) is a plain magnitude, not
                        // a signed quantity -- sign-extending it would be
                        // wrong if its own high bit happened to be set.
                        let a = load_vn_signed!(&op.inputs[0]);
                        let b = load_vn!(&op.inputs[1]);
                        let bit_width = (op.inputs[0].size.min(8) * 8) as i64;
                        let too_large =
                            builder
                                .ins()
                                .icmp_imm(IntCC::UnsignedGreaterThanOrEqual, b, bit_width);
                        let shifted = builder.ins().sshr(a, b);
                        let sign_fill = builder.ins().sshr_imm(a, 63);
                        let value = builder.ins().select(too_large, sign_fill, shifted);
                        store_vn!(out, value);
                    }
                }
                PcodeOpcode::IntNegate => {
                    if let Some(out) = op.output.as_ref() {
                        let a = load_vn!(&op.inputs[0]);
                        store_vn!(out, builder.ins().bnot(a));
                        emit_shadow_unop!(out, &op.inputs[0], a, SymUnOpKind::Not as u32);
                        emitted_symbolic_shadow = true;
                    }
                }
                PcodeOpcode::Int2Comp => {
                    if let Some(out) = op.output.as_ref() {
                        let a = load_vn!(&op.inputs[0]);
                        store_vn!(out, builder.ins().ineg(a));
                        emit_shadow_unop!(out, &op.inputs[0], a, SymUnOpKind::Neg as u32);
                        emitted_symbolic_shadow = true;
                    }
                }
                PcodeOpcode::BoolNegate => {
                    if let Some(out) = op.output.as_ref() {
                        let a = load_vn!(&op.inputs[0]);
                        // `a == 0`, as the interpreter has it: `a ^ 1` agrees
                        // only on 0 and 1, and left 2 true.
                        let zero = builder.ins().icmp_imm(IntCC::Equal, a, 0);
                        store_vn!(out, builder.ins().uextend(types::I64, zero));
                        emit_shadow_unop!(out, &op.inputs[0], a, SymUnOpKind::BoolNot as u32);
                        emitted_symbolic_shadow = true;
                    }
                }
                PcodeOpcode::IntEqual
                | PcodeOpcode::IntNotEqual
                | PcodeOpcode::IntSLess
                | PcodeOpcode::IntSLessEqual
                | PcodeOpcode::IntLess
                | PcodeOpcode::IntLessEqual => {
                    if let Some(out) = op.output.as_ref() {
                        // `a`/`b` (zero-extended) still feed `emit_shadow_binop!`
                        // below unchanged -- the symbolic/taint side-channel
                        // re-derives sign context itself from each operand's
                        // own declared size, so it isn't affected by (and
                        // shouldn't be given) the sign-extended values used
                        // only for the *actual* signed comparison here.
                        let a = load_vn!(&op.inputs[0]);
                        let b = load_vn!(&op.inputs[1]);
                        let signed = matches!(
                            op.opcode,
                            PcodeOpcode::IntSLess | PcodeOpcode::IntSLessEqual
                        );
                        let (cmp_a, cmp_b) = if signed {
                            (
                                sign_extend_val!(a, op.inputs[0].size.min(8)),
                                sign_extend_val!(b, op.inputs[1].size.min(8)),
                            )
                        } else {
                            (a, b)
                        };
                        let cc = match op.opcode {
                            PcodeOpcode::IntEqual => IntCC::Equal,
                            PcodeOpcode::IntNotEqual => IntCC::NotEqual,
                            PcodeOpcode::IntSLess => IntCC::SignedLessThan,
                            PcodeOpcode::IntSLessEqual => IntCC::SignedLessThanOrEqual,
                            PcodeOpcode::IntLess => IntCC::UnsignedLessThan,
                            PcodeOpcode::IntLessEqual => IntCC::UnsignedLessThanOrEqual,
                            _ => unreachable!(),
                        };
                        let b_res = builder.ins().icmp(cc, cmp_a, cmp_b);
                        store_vn!(out, builder.ins().uextend(types::I64, b_res));
                        let sk = match op.opcode {
                            PcodeOpcode::IntEqual => SymBinOpKind::Eq as u32,
                            PcodeOpcode::IntNotEqual => SymBinOpKind::Neq as u32,
                            PcodeOpcode::IntSLess => SymBinOpKind::Slt as u32,
                            PcodeOpcode::IntSLessEqual => SymBinOpKind::Sle as u32,
                            PcodeOpcode::IntLess => SymBinOpKind::Ult as u32,
                            PcodeOpcode::IntLessEqual => SymBinOpKind::Ule as u32,
                            _ => SymBinOpKind::Eq as u32,
                        };
                        emit_shadow_binop!(out, &op.inputs[0], &op.inputs[1], a, b, sk);
                        emitted_symbolic_shadow = true;
                    }
                }
                PcodeOpcode::IntZExt => {
                    if let Some(out) = op.output.as_ref() {
                        let in_vn = &op.inputs[0];
                        let val = load_vn!(in_vn);
                        let bits = (in_vn.size as u64).saturating_mul(8);
                        let mask = if bits >= 64 {
                            u64::MAX
                        } else {
                            (1u64 << bits) - 1
                        };
                        store_vn!(out, builder.ins().band_imm(val, mask as i64));
                        emit_shadow_extend!(out, in_vn);
                        emitted_symbolic_shadow = true;
                    }
                }
                PcodeOpcode::IntSExt => {
                    if let Some(out) = op.output.as_ref() {
                        let in_vn = &op.inputs[0];
                        let val = load_vn!(in_vn);
                        let shift = 64i64 - (in_vn.size as i64 * 8);
                        if shift > 0 && shift < 64 {
                            let s = builder.ins().ishl_imm(val, shift);
                            store_vn!(out, builder.ins().sshr_imm(s, shift));
                        } else {
                            store_vn!(out, val);
                        }
                        emit_shadow_extend!(out, in_vn);
                        emitted_symbolic_shadow = true;
                    }
                }
                PcodeOpcode::SubPiece => {
                    if let Some(out) = op.output.as_ref() {
                        let val = load_vn!(&op.inputs[0]);
                        let shift_bytes = if op.inputs.len() > 1 && op.inputs[1].is_constant {
                            op.inputs[1].constant_val as i64
                        } else {
                            0
                        };
                        // Cranelift takes a shift amount modulo 64; a shift
                        // past the whole value is zero, as the interpreter has it.
                        let shifted = if shift_bytes >= 8 {
                            builder.ins().iconst(types::I64, 0)
                        } else if shift_bytes > 0 {
                            builder.ins().ushr_imm(val, shift_bytes * 8)
                        } else {
                            val
                        };
                        let bits = (out.size as u64).saturating_mul(8);
                        let mask = if bits >= 64 {
                            u64::MAX
                        } else {
                            (1u64 << bits) - 1
                        };
                        store_vn!(out, builder.ins().band_imm(shifted, mask as i64));
                    }
                }
                // PIECE: concatenate high || low  →  (high << low_bits) | low
                PcodeOpcode::Piece => {
                    if let Some(out) = op.output.as_ref() {
                        let high = load_vn!(&op.inputs[0]);
                        let low = load_vn!(&op.inputs[1]);
                        let low_bits = (op.inputs[1].size as i64).saturating_mul(8);
                        // Eight low bytes leave no room for `high` in a 64-bit
                        // value (the interpreter returns `low`); clamping the
                        // shift to 63 instead put `high`'s bit 0 on `low`'s sign.
                        if low_bits >= 64 {
                            store_vn!(out, low);
                        } else {
                            let shifted = if low_bits > 0 {
                                builder.ins().ishl_imm(high, low_bits)
                            } else {
                                high
                            };
                            store_vn!(out, builder.ins().bor(shifted, low));
                        }
                    }
                }
                // EXTRACT: (val >> offset) truncated to out.size
                PcodeOpcode::Extract => {
                    if let Some(out) = op.output.as_ref() {
                        let val = load_vn!(&op.inputs[0]);
                        let offset_bits = if op.inputs.len() > 1 {
                            if op.inputs[1].is_constant {
                                op.inputs[1].constant_val as i64
                            } else {
                                // dynamic offset: use runtime value (clamped later by mask)
                                0
                            }
                        } else {
                            0
                        };
                        // A shift of 64 or more is zero, not modulo 64.
                        let shifted = if op.inputs.len() > 1 && !op.inputs[1].is_constant {
                            let off = load_vn!(&op.inputs[1]);
                            let shifted = builder.ins().ushr(val, off);
                            let past =
                                builder
                                    .ins()
                                    .icmp_imm(IntCC::UnsignedGreaterThanOrEqual, off, 64);
                            let zero = builder.ins().iconst(types::I64, 0);
                            builder.ins().select(past, zero, shifted)
                        } else if offset_bits >= 64 {
                            builder.ins().iconst(types::I64, 0)
                        } else if offset_bits > 0 {
                            builder.ins().ushr_imm(val, offset_bits)
                        } else {
                            val
                        };
                        let bits = (out.size as u64).saturating_mul(8);
                        let mask = if bits >= 64 {
                            u64::MAX
                        } else {
                            (1u64 << bits) - 1
                        };
                        store_vn!(out, builder.ins().band_imm(shifted, mask as i64));
                    }
                }
                // INSERT: dest with `src` bits inserted at offset for `size` bits
                PcodeOpcode::Insert => {
                    if let Some(out) = op.output.as_ref() {
                        // Ghidra INSERT: inputs = dest, src, position, size (const)
                        let dest = load_vn!(&op.inputs[0]);
                        let src = load_vn!(&op.inputs[1]);
                        let dynamic_pos = op.inputs.len() > 2 && !op.inputs[2].is_constant;
                        let pos = if op.inputs.len() > 2 && op.inputs[2].is_constant {
                            op.inputs[2].constant_val as u32
                        } else {
                            0
                        };
                        let nbits = if op.inputs.len() > 3 && op.inputs[3].is_constant {
                            op.inputs[3].constant_val as u32
                        } else {
                            (op.inputs[1].size * 8).min(64)
                        };
                        let nbits = nbits.min(64);
                        let mask = if nbits >= 64 {
                            u64::MAX
                        } else {
                            (1u64 << nbits) - 1
                        };
                        let src_m = builder.ins().band_imm(src, mask as i64);
                        // A position at or past 64 inserts nothing, as the
                        // interpreter has it; Cranelift would take it modulo
                        // 64. A run-time position was read as 0.
                        let result = if dynamic_pos {
                            let pos_v = load_vn!(&op.inputs[2]);
                            let mask_v = builder.ins().iconst(types::I64, mask as i64);
                            let field = builder.ins().ishl(mask_v, pos_v);
                            let not_field = builder.ins().bnot(field);
                            let cleared = builder.ins().band(dest, not_field);
                            let placed = builder.ins().ishl(src_m, pos_v);
                            let merged = builder.ins().bor(cleared, placed);
                            let past = builder.ins().icmp_imm(
                                IntCC::UnsignedGreaterThanOrEqual,
                                pos_v,
                                64,
                            );
                            builder.ins().select(past, dest, merged)
                        } else if pos >= 64 {
                            dest
                        } else {
                            let clear_mask = !(mask << pos);
                            let cleared = builder.ins().band_imm(dest, clear_mask as i64);
                            let inserted = if pos > 0 {
                                builder.ins().ishl_imm(src_m, pos as i64)
                            } else {
                                src_m
                            };
                            builder.ins().bor(cleared, inserted)
                        };
                        store_vn!(out, result);
                    }
                }
                // LZCOUNT: leading zero bits in the input (width = input size * 8)
                PcodeOpcode::LzCount => {
                    if let Some(out) = op.output.as_ref() {
                        let val = load_vn!(&op.inputs[0]);
                        let width = (op.inputs[0].size as i64).saturating_mul(8).min(64);
                        // clz on host 64-bit, then adjust for smaller widths:
                        // lzcount_n(x) = clz64(x) - (64 - n)  when x != 0; else n
                        let clz = builder.ins().clz(val);
                        let adj = builder.ins().iconst(types::I64, 64 - width);
                        let adj_clz = builder.ins().isub(clz, adj);
                        let is_zero = builder.ins().icmp_imm(
                            cranelift_codegen::ir::condcodes::IntCC::Equal,
                            val,
                            0,
                        );
                        let full = builder.ins().iconst(types::I64, width);
                        let res = builder.ins().select(is_zero, full, adj_clz);
                        store_vn!(out, res);
                    }
                }
                PcodeOpcode::SegmentOp => {
                    // Treat as base + offset (segment calc simplified).
                    if let Some(out) = op.output.as_ref() {
                        if op.inputs.len() >= 2 {
                            let base = load_vn!(&op.inputs[0]);
                            let off = load_vn!(&op.inputs[1]);
                            store_vn!(out, builder.ins().iadd(base, off));
                        }
                    }
                }
                PcodeOpcode::PtrAdd => {
                    if let Some(out) = op.output.as_ref() {
                        let ptr = load_vn!(&op.inputs[0]);
                        let off = load_vn!(&op.inputs[1]);
                        let mul = if op.inputs.len() > 2 {
                            load_vn!(&op.inputs[2])
                        } else {
                            builder.ins().iconst(types::I64, 1)
                        };
                        let scaled = builder.ins().imul(off, mul);
                        store_vn!(out, builder.ins().iadd(ptr, scaled));
                    }
                }
                PcodeOpcode::PopCount => {
                    if let Some(out) = op.output.as_ref() {
                        let x0 = load_vn!(&op.inputs[0]);
                        let m1 = builder
                            .ins()
                            .iconst(types::I64, 0x5555_5555_5555_5555u64 as i64);
                        let m2 = builder
                            .ins()
                            .iconst(types::I64, 0x3333_3333_3333_3333u64 as i64);
                        let m4 = builder
                            .ins()
                            .iconst(types::I64, 0x0f0f_0f0f_0f0f_0f0fu64 as i64);
                        let h01 = builder
                            .ins()
                            .iconst(types::I64, 0x0101_0101_0101_0101u64 as i64);
                        let s1 = builder.ins().ushr_imm(x0, 1);
                        let t1 = builder.ins().band(s1, m1);
                        let x1 = builder.ins().isub(x0, t1);
                        let s2 = builder.ins().ushr_imm(x1, 2);
                        let t2 = builder.ins().band(s2, m2);
                        let b2 = builder.ins().band(x1, m2);
                        let x2 = builder.ins().iadd(b2, t2);
                        let s4 = builder.ins().ushr_imm(x2, 4);
                        let a4 = builder.ins().iadd(x2, s4);
                        let x3 = builder.ins().band(a4, m4);
                        let x4 = builder.ins().imul(x3, h01);
                        store_vn!(out, builder.ins().ushr_imm(x4, 56));
                    }
                }

                // ── Float (host callouts) ────────────────────────────────────
                PcodeOpcode::FloatAdd
                | PcodeOpcode::FloatSub
                | PcodeOpcode::FloatMult
                | PcodeOpcode::FloatDiv
                | PcodeOpcode::FloatEqual
                | PcodeOpcode::FloatNotEqual
                | PcodeOpcode::FloatLess
                | PcodeOpcode::FloatLessEqual => {
                    if let Some(out) = op.output.as_ref() {
                        let a = load_vn!(&op.inputs[0]);
                        let b = load_vn!(&op.inputs[1]);
                        let size = op.inputs[0].size;
                        let fop = match op.opcode {
                            PcodeOpcode::FloatAdd => FloatBinOp::Add,
                            PcodeOpcode::FloatSub => FloatBinOp::Sub,
                            PcodeOpcode::FloatMult => FloatBinOp::Mul,
                            PcodeOpcode::FloatDiv => FloatBinOp::Div,
                            PcodeOpcode::FloatEqual => FloatBinOp::Equal,
                            PcodeOpcode::FloatNotEqual => FloatBinOp::NotEqual,
                            PcodeOpcode::FloatLess => FloatBinOp::Less,
                            PcodeOpcode::FloatLessEqual => FloatBinOp::LessEqual,
                            _ => unreachable!(),
                        };
                        let opi = builder.ins().iconst(types::I32, fop as i64);
                        let szi = builder.ins().iconst(types::I32, size as i64);
                        let pol = builder.ins().iconst(types::I32, self.nan_policy as i64);
                        let call = builder.ins().call(float_binop_ref, &[opi, szi, pol, a, b]);
                        store_vn!(out, builder.inst_results(call)[0]);
                        let sk = match op.opcode {
                            PcodeOpcode::FloatAdd => SymBinOpKind::FloatAdd as u32,
                            PcodeOpcode::FloatSub => SymBinOpKind::FloatSub as u32,
                            PcodeOpcode::FloatMult => SymBinOpKind::FloatMul as u32,
                            PcodeOpcode::FloatDiv => SymBinOpKind::FloatDiv as u32,
                            PcodeOpcode::FloatEqual => SymBinOpKind::FloatEq as u32,
                            PcodeOpcode::FloatNotEqual => SymBinOpKind::FloatNeq as u32,
                            PcodeOpcode::FloatLess => SymBinOpKind::FloatLt as u32,
                            PcodeOpcode::FloatLessEqual => SymBinOpKind::FloatLe as u32,
                            _ => SymBinOpKind::FloatAdd as u32,
                        };
                        emit_shadow_binop!(out, &op.inputs[0], &op.inputs[1], a, b, sk);
                        emitted_symbolic_shadow = true;
                    }
                }
                PcodeOpcode::FloatNeg
                | PcodeOpcode::FloatAbs
                | PcodeOpcode::FloatSqrt
                | PcodeOpcode::FloatNan
                | PcodeOpcode::FloatCeil
                | PcodeOpcode::FloatFloor
                | PcodeOpcode::FloatRound
                | PcodeOpcode::FloatTrunc
                | PcodeOpcode::FloatInt2Float
                | PcodeOpcode::FloatFloat2Float => {
                    if let Some(out) = op.output.as_ref() {
                        let a = load_vn!(&op.inputs[0]);
                        let in_sz = op.inputs[0].size;
                        let out_sz = out.size;
                        let fop = match op.opcode {
                            PcodeOpcode::FloatNeg => FloatUnOp::Neg,
                            PcodeOpcode::FloatAbs => FloatUnOp::Abs,
                            PcodeOpcode::FloatSqrt => FloatUnOp::Sqrt,
                            PcodeOpcode::FloatNan => FloatUnOp::Nan,
                            PcodeOpcode::FloatCeil => FloatUnOp::Ceil,
                            PcodeOpcode::FloatFloor => FloatUnOp::Floor,
                            PcodeOpcode::FloatRound => FloatUnOp::Round,
                            PcodeOpcode::FloatTrunc => FloatUnOp::Trunc,
                            PcodeOpcode::FloatInt2Float => FloatUnOp::Int2Float,
                            PcodeOpcode::FloatFloat2Float => FloatUnOp::Float2Float,
                            _ => unreachable!(),
                        };
                        let opi = builder.ins().iconst(types::I32, fop as i64);
                        let isz = builder.ins().iconst(types::I32, in_sz as i64);
                        let osz = builder.ins().iconst(types::I32, out_sz as i64);
                        let call = builder.ins().call(float_unop_ref, &[opi, isz, osz, a]);
                        store_vn!(out, builder.inst_results(call)[0]);
                        let sk = match op.opcode {
                            PcodeOpcode::FloatNeg => SymUnOpKind::FloatNeg as u32,
                            PcodeOpcode::FloatAbs => SymUnOpKind::FloatAbs as u32,
                            PcodeOpcode::FloatSqrt => SymUnOpKind::FloatSqrt as u32,
                            PcodeOpcode::FloatNan => SymUnOpKind::FloatNan as u32,
                            PcodeOpcode::FloatCeil => SymUnOpKind::FloatCeil as u32,
                            PcodeOpcode::FloatFloor => SymUnOpKind::FloatFloor as u32,
                            PcodeOpcode::FloatRound => SymUnOpKind::FloatRound as u32,
                            PcodeOpcode::FloatTrunc => SymUnOpKind::FloatTrunc as u32,
                            PcodeOpcode::FloatInt2Float => SymUnOpKind::FloatInt2Float as u32,
                            PcodeOpcode::FloatFloat2Float => SymUnOpKind::FloatFloat2Float as u32,
                            _ => SymUnOpKind::FloatNeg as u32,
                        };
                        emit_shadow_unop!(out, &op.inputs[0], a, sk);
                        emitted_symbolic_shadow = true;
                    }
                }

                PcodeOpcode::Branch => {
                    let dest = &op.inputs[0];
                    if dest.space_id == 0 || dest.is_constant {
                        let abs = dest.constant_val;
                        if abs >= 0 && (abs as usize) < n_ops {
                            builder.ins().jump(op_blocks[abs as usize], &[]);
                        } else {
                            builder
                                .ins()
                                .jump(exit_block, &[BlockArg::from(default_next)]);
                        }
                        branched = true;
                    } else {
                        let target = builder.ins().iconst(types::I64, dest.offset as i64);
                        builder.ins().jump(exit_block, &[BlockArg::from(target)]);
                        branched = true;
                    }
                }

                PcodeOpcode::CBranch => {
                    let dest = &op.inputs[0];
                    let cond_vn = &op.inputs[1];
                    let cond = load_vn!(cond_vn);

                    let is_rel = dest.space_id == 0 || dest.is_constant;

                    // Symbolic gate: only for inter-instruction conditional branches!
                    // Intra-instruction relative branches (e.g. CMOV or internal flags) do not branch to guest PCs;
                    // gating on them would clamp both outcomes to fallthrough_pc and abort the instruction prematurely.
                    if !is_rel {
                        let taken_addr = dest.offset;
                        let not_taken_addr = fallthrough_pc;
                        let csp = builder.ins().iconst(
                            types::I64,
                            if cond_vn.is_constant {
                                0i64
                            } else {
                                cond_vn.space_id as i64
                            },
                        );
                        let coff = builder.ins().iconst(
                            types::I64,
                            if cond_vn.is_constant {
                                0i64
                            } else {
                                cond_vn.offset as i64
                            },
                        );
                        let t_a = builder.ins().iconst(types::I64, taken_addr as i64);
                        let n_a = builder.ins().iconst(types::I64, not_taken_addr as i64);
                        let branch_pc = builder.ins().iconst(types::I64, op.address as i64);
                        let gcall = builder.ins().call(
                            sym_gate_ref,
                            &[emu_ptr, branch_pc, cond, csp, coff, t_a, n_a],
                        );
                        let stop = builder.inst_results(gcall)[0];
                        let is_stop = builder.ins().icmp_imm(IntCC::NotEqual, stop, 0);
                        let stop_b = builder.create_block();
                        let cont_sym = builder.create_block();
                        builder.ins().brif(is_stop, stop_b, &[], cont_sym, &[]);
                        builder.switch_to_block(stop_b);
                        builder.seal_block(stop_b);
                        // Exit at the concrete branch target so SimulationManager
                        // can resume both forks at real guest PCs.
                        let is_true = builder.ins().icmp_imm(IntCC::NotEqual, cond, 0);
                        let concrete_next = builder.ins().select(is_true, t_a, n_a);
                        builder
                            .ins()
                            .jump(exit_block, &[BlockArg::from(concrete_next)]);
                        builder.switch_to_block(cont_sym);
                        builder.seal_block(cont_sym);
                    }

                    let is_true = builder.ins().icmp_imm(IntCC::NotEqual, cond, 0);

                    if dest.space_id == 0 || dest.is_constant {
                        let abs = dest.constant_val;
                        let taken = if abs >= 0 && (abs as usize) < n_ops {
                            op_blocks[abs as usize]
                        } else {
                            exit_block
                        };
                        let not_taken = fallthrough.unwrap_or(exit_block);
                        emit_cond_branch(
                            &mut builder,
                            is_true,
                            taken,
                            not_taken,
                            exit_block,
                            default_next,
                        );
                        branched = true;
                    } else {
                        let target = builder.ins().iconst(types::I64, dest.offset as i64);
                        let then_b = builder.create_block();
                        let else_b = builder.create_block();
                        builder.ins().brif(is_true, then_b, &[], else_b, &[]);
                        builder.switch_to_block(then_b);
                        builder.seal_block(then_b);
                        builder.ins().jump(exit_block, &[BlockArg::from(target)]);
                        builder.switch_to_block(else_b);
                        builder.seal_block(else_b);
                        if let Some(ft) = fallthrough {
                            builder.ins().jump(ft, &[]);
                        } else {
                            builder
                                .ins()
                                .jump(exit_block, &[BlockArg::from(default_next)]);
                        }
                        branched = true;
                    }
                }

                // Direct CALL: destination varnode *is* the code address (offset),
                // not a memory load. (CALLIND / BRANCHIND / RETURN load a value.)
                PcodeOpcode::Call => {
                    let dest = &op.inputs[0];
                    let addr = if dest.is_constant {
                        dest.constant_val as u64
                    } else {
                        // Ghidra: (ram, off, size) means jump *to* `off`.
                        dest.offset
                    };
                    let target = builder.ins().iconst(types::I64, addr as i64);
                    builder.ins().jump(exit_block, &[BlockArg::from(target)]);
                    branched = true;
                }
                PcodeOpcode::CallInd | PcodeOpcode::BranchInd | PcodeOpcode::Return => {
                    let target = load_vn!(&op.inputs[0]);
                    if observe.indirect && op.opcode != PcodeOpcode::Return {
                        let (site, site_len) = op_owner[idx];
                        let site = builder.ins().iconst(types::I64, site as i64);
                        let site_len = builder.ins().iconst(types::I64, i64::from(site_len));
                        let kind = builder
                            .ins()
                            .iconst(types::I64, i64::from(op.opcode == PcodeOpcode::BranchInd));
                        builder.ins().call(
                            observe_indirect_ref,
                            &[emu_ptr, site, site_len, target, kind],
                        );
                    }
                    builder.ins().jump(exit_block, &[BlockArg::from(target)]);
                    branched = true;
                }

                PcodeOpcode::CallOther => {
                    // Flush dirty so HLE sees live SSA; after the call, reload
                    // those slots so exit writeback cannot clobber HLE updates
                    // (e.g. syscall RAX). This is the hot-path reg cache coherence
                    // point for mid-TB HLE.
                    let mut flushed: HashMap<(u64, u64), (u32, cranelift_frontend::Variable)> =
                        HashMap::new();
                    for (sp, off, sz, v) in &dirty {
                        flushed.insert((*sp, *off), (*sz, *v));
                    }
                    // Flush dirty before HLE:
                    // - registers → one bulk callout (host already has IR stores;
                    //   bulk re-syncs AddressSpace from SSA values)
                    // - unique/ram → per-slot write_space
                    {
                        for ((sp, off), (sz, v)) in &flushed {
                            if *sp == 0 {
                                continue;
                            }
                            if *sp == register_space && can_direct_host_reg_access(*off, *sz) {
                                // The host register file is already current --
                                // `store_vn!` writes it on every register
                                // store -- and nothing caches in front of it,
                                // so a register needs nothing at block exit.
                                continue;
                            }
                            let val = builder.use_var(*v);
                            let spv = builder.ins().iconst(types::I64, *sp as i64);
                            let offv = builder.ins().iconst(types::I64, *off as i64);
                            let szv = builder.ins().iconst(types::I64, *sz as i64);
                            builder
                                .ins()
                                .call(flush_unique_space_ref, &[emu_ptr, spv, offv, szv, val]);
                        }
                    }

                    let userop_id = if let Some(vn) = op.inputs.first() {
                        if vn.is_constant {
                            vn.constant_val as u32
                        } else {
                            vn.offset as u32
                        }
                    } else {
                        0
                    };
                    let argc = op.inputs.len().saturating_sub(1);
                    let args_bytes = checked_callother_slot_bytes(argc)?;
                    let args_ptr = if argc == 0 {
                        builder.ins().iconst(types::I64, 0)
                    } else {
                        let slot = create_budgeted_stack_slot(
                            &mut builder,
                            args_bytes,
                            &mut used_slot_bytes,
                            planned_slot_bytes,
                        )?;
                        for (i, vn) in op.inputs.iter().skip(1).enumerate() {
                            let v = load_vn!(vn);
                            builder.ins().stack_store(v, slot, (i * 8) as i32);
                        }
                        builder.ins().stack_addr(types::I64, slot, 0)
                    };
                    let uid = builder.ins().iconst(types::I32, userop_id as i64);
                    let argc_v = builder.ins().iconst(types::I64, argc as i64);
                    let out_sz = builder.ins().iconst(
                        types::I64,
                        op.output.as_ref().map(|o| o.size as i64).unwrap_or(0),
                    );
                    let call = builder
                        .ins()
                        .call(call_other_ref, &[emu_ptr, uid, args_ptr, argc_v, out_sz]);
                    let halt = builder.inst_results(call)[0];
                    let is_halt = builder.ins().icmp_imm(IntCC::NotEqual, halt, 0);
                    let halt_b = builder.create_block();
                    let cont_b = builder.create_block();
                    builder.ins().brif(is_halt, halt_b, &[], cont_b, &[]);
                    builder.switch_to_block(halt_b);
                    builder.seal_block(halt_b);
                    builder
                        .ins()
                        .jump(exit_block, &[BlockArg::from(default_next)]);
                    builder.switch_to_block(cont_b);
                    builder.seal_block(cont_b);

                    // A userop can mutate any register or memory, not just a
                    // varnode that was dirty before the call. In particular,
                    // a syscall writes its return register even when the TB
                    // only read that register before the syscall. Reload
                    // cached registers from their backing mirror, and drop
                    // cached memory views so later reads re-seed from the
                    // backing state. Unique-space values are instruction-local
                    // SSA and have no backing state to reload from.
                    let cached_registers: Vec<_> = var_map
                        .iter()
                        .filter(|(key, _)| key.0 == register_space)
                        .map(|(key, var)| (*key, *var))
                        .collect();
                    for ((sp, off, size), v) in cached_registers {
                        let rsz = size.min(8) as u32;
                        if can_direct_host_reg_access(off, rsz) {
                            let val = emit_host_reg_load(&mut builder, host_reg_base, off, rsz);
                            builder.def_var(v, val);
                            continue;
                        }
                        let spv = builder.ins().iconst(types::I64, sp as i64);
                        let offv = builder.ins().iconst(types::I64, off as i64);
                        let szv = builder.ins().iconst(types::I64, size as i64);
                        let rcall = builder
                            .ins()
                            .call(read_space_ref, &[emu_ptr, spv, offv, szv]);
                        let val = builder.inst_results(rcall)[0];
                        builder.def_var(v, val);
                    }
                    var_map.retain(|key, _| {
                        key.0 == 0 || key.0 == unique_space || key.0 == register_space
                    });
                    // Drop pre-HLE dirty so TB exit does not re-write stale SSA.
                    dirty.clear();

                    // CallOther data result after reload so it is not clobbered
                    // (e.g. segment_fs → linear address into unique/output).
                    if let Some(out) = op.output.as_ref() {
                        let rcall = builder.ins().call(callother_result_ref, &[emu_ptr]);
                        let val = builder.inst_results(rcall)[0];
                        store_vn!(out, val);
                        emit_shadow_clear!(out);
                        emitted_symbolic_shadow = true;
                    }

                    if let Some(ft) = fallthrough {
                        builder.ins().jump(ft, &[]);
                    } else {
                        builder
                            .ins()
                            .jump(exit_block, &[BlockArg::from(default_next)]);
                    }
                    branched = true;
                }

                PcodeOpcode::MultiEqual | PcodeOpcode::Indirect => {
                    if let Some(out) = op.output.as_ref() {
                        if !op.inputs.is_empty() {
                            let val = load_vn!(&op.inputs[0]);
                            store_vn!(out, val);
                        }
                    }
                }

                _ if dead_ops[idx] => {}
                _ => {
                    tracing::warn!(
                        "JIT: unimplemented opcode {:?} in TB@0x{:X} (no-op)",
                        op.opcode,
                        start_pc
                    );
                    *unimplemented_here
                        .entry(format!("{:?}", op.opcode))
                        .or_insert(0) += 1;
                }
            }

            if matches!(shadow, crate::observe::ShadowMode::Symbolic)
                && !dead_ops[idx]
                && !emitted_symbolic_shadow
                && !branched
                && let Some(out) = op.output.as_ref().filter(|o| !o.is_constant)
            {
                emit_shadow_clear!(out);
            }

            if let Some(index) = taint_output_index {
                let index = builder.ins().iconst(types::I64, index as i64);
                builder.ins().call(taint_output_ref, &[emu_ptr, index]);
            }

            if !branched {
                if let Some(ft) = fallthrough {
                    builder.ins().jump(ft, &[]);
                } else {
                    // Instructions that lift to nothing and sit at the end of
                    // the block have no op to hang their accounting on. They
                    // run only if the block is left by falling out of it --
                    // an early branch skips them -- so this is the one edge
                    // they belong on.
                    for (start_pc, start_len) in &insn_starts_at[n_ops] {
                        let pc = builder.ins().iconst(types::I64, *start_pc as i64);
                        let len = builder.ins().iconst(types::I32, i64::from(*start_len));
                        builder.ins().call(count_ref, &[emu_ptr, pc, len]);
                        if observe.insn {
                            builder.ins().call(observe_insn_ref, &[emu_ptr, pc]);
                        }
                    }
                    builder
                        .ins()
                        .jump(exit_block, &[BlockArg::from(default_next)]);
                }
            }
            // Do not seal op_blocks here: relative CBRANCH may jump backward to
            // an earlier p-code op (common in CRT). Seal after all edges exist.
        }

        for &b in &op_blocks {
            builder.seal_block(b);
        }

        // ── Exit: writeback + soft chain ─────────────────────────────────────
        builder.switch_to_block(exit_block);
        builder.seal_block(exit_block);
        let next_pc = builder.block_params(exit_block)[0];

        // TB exit writeback: registers → one bulk flush; unique/ram → per-slot.
        {
            let mut last: HashMap<(u64, u64), (u32, Variable)> = HashMap::new();
            for (sp, off, sz, v) in dirty {
                last.insert((sp, off), (sz, v));
            }
            for ((sp, off), (sz, v)) in last {
                if sp == 0 {
                    continue;
                }
                if sp == register_space && can_direct_host_reg_access(off, sz) {
                    // See above: registers need nothing at block exit.
                    continue;
                }
                let val = builder.use_var(v);
                let spv = builder.ins().iconst(types::I64, sp as i64);
                let offv = builder.ins().iconst(types::I64, off as i64);
                let szv = builder.ins().iconst(types::I64, sz as i64);
                builder
                    .ins()
                    .call(flush_unique_space_ref, &[emu_ptr, spv, offv, szv, val]);
            }
        }

        // Hard/soft TB exit — next_pc may be fallthrough or absolute branch/call.
        let call = builder.ins().call(exit_tb_ref, &[emu_ptr, next_pc]);
        let final_pc = builder.inst_results(call)[0];
        builder.ins().return_(&[final_pc]);
        builder.finalize();
        for (op, n) in unimplemented_here {
            *self.unimplemented_ops.entry(op).or_insert(0) += n;
        }

        // Diagnostic: dump Cranelift's generated IR for this TB. Used to
        // root-cause the ensure_var! cache-key bug (see its own comment);
        // kept as a permanent debugging aid for future JIT-glue issues.
        if std::env::var_os("FISSION_JIT_DUMP_IR").is_some() {
            eprintln!(
                "=== Cranelift IR for TB@0x{start_pc:x} ===\n{}",
                self.ctx.func
            );
        }
        // Lay the frame out before anything is installed: code that is never
        // defined can never be finalized, published or run. Compiling here and
        // defining the bytes (rather than `define_function`, which compiles
        // again internally) keeps it one compile per block.
        let compiled = self
            .ctx
            .compile(
                self.module.isa(),
                &mut cranelift_codegen::control::ControlPlane::default(),
            )
            .map_err(|e| anyhow::anyhow!("compile: {:?}", e.inner))?;
        let frame_bytes = compiled
            .buffer
            .frame_layout()
            .map(|layout| {
                layout
                    .frame_to_fp_offset
                    .saturating_add(JIT_FRAME_SETUP_AREA_BYTES)
            })
            .ok_or_else(|| anyhow::anyhow!("JIT frame layout unavailable; refusing block"))?;
        anyhow::ensure!(
            frame_bytes <= stack_limits.tb_frame_bytes,
            "JIT translation block frame is {frame_bytes} bytes, over the {} byte frame budget",
            stack_limits.tb_frame_bytes
        );
        let alignment = u64::from(compiled.buffer.alignment);
        let code = compiled.code_buffer().to_vec();
        let mach_relocs = compiled.buffer.relocs().to_vec();

        self.compile_seq = self.compile_seq.wrapping_add(1);
        let name = format!("jit_tb_{:X}_{}", start_pc, self.compile_seq);
        let id = self
            .module
            .declare_function(&name, Linkage::Export, &self.ctx.func.signature)
            .map_err(|e| anyhow::anyhow!("declare: {e}"))?;
        let relocs: Vec<cranelift_module::ModuleReloc> = mach_relocs
            .iter()
            .map(|reloc| cranelift_module::ModuleReloc::from_mach_reloc(reloc, &self.ctx.func, id))
            .collect();
        self.module
            .define_function_bytes(id, alignment, &code, &relocs)
            .map_err(|e| anyhow::anyhow!("define: {e}"))?;
        self.module.clear_context(&mut self.ctx);
        self.last_frame_bytes = frame_bytes;
        self.module
            .finalize_definitions()
            .map_err(|e| anyhow::anyhow!("finalize: {e}"))?;
        Ok(self.module.get_finalized_function(id))
    }
}

/// Whether an instruction's p-code can raise a guest page fault: it loads,
/// stores, names memory directly by varnode, or calls out (a userop such as
/// AArch64 `DC ZVA` writes memory). Shared by both engines, so they
/// checkpoint the same instructions.
pub(crate) fn insn_may_fault(ops: &[PcodeOp], register_space: u64, unique_space: u64) -> bool {
    let memory = |vn: &Varnode| {
        !vn.is_constant
            && vn.space_id != 0
            && vn.space_id != register_space
            && vn.space_id != unique_space
    };
    ops.iter().any(|op| {
        matches!(
            op.opcode,
            PcodeOpcode::Load | PcodeOpcode::Store | PcodeOpcode::CallOther
        ) || op.output.iter().any(memory)
            || op
                .inputs
                .iter()
                // A branch or call names its target by a RAM varnode; that
                // is an address, not an access.
                .skip(usize::from(matches!(
                    op.opcode,
                    PcodeOpcode::Branch | PcodeOpcode::CBranch | PcodeOpcode::Call
                )))
                .any(memory)
    })
}

/// The registers an instruction's p-code writes, as (offset, size) in
/// eight-byte pieces, deduplicated in first-write order.
pub(crate) fn insn_register_writes(ops: &[PcodeOp], register_space: u64) -> Vec<(u64, u32)> {
    let mut out: Vec<(u64, u32)> = Vec::new();
    for vn in ops.iter().filter_map(|op| op.output.as_ref()) {
        if vn.is_constant || vn.space_id != register_space {
            continue;
        }
        let mut offset = vn.offset;
        let end = vn.offset + u64::from(vn.size);
        while offset < end {
            let piece = ((end - offset).min(8)) as u32;
            if !out.contains(&(offset, piece)) {
                out.push((offset, piece));
            }
            offset += u64::from(piece);
        }
    }
    out
}

fn space_const(vn: &Varnode) -> u64 {
    if vn.is_constant {
        vn.constant_val as u64
    } else {
        vn.offset
    }
}

/// Convert SLEIGH relative BRANCH/CBRANCH destinations to absolute flat indices.
///
/// In lifted p-code, a constant branch target is an offset **relative to the
/// current op** within the instruction (e.g. TZCNT loop: `CBranch +5` from the
/// LSB test, `Branch -6` back to the loop head). Adding only `base` (instruction
/// start in the flat stream) treats the constant as absolute-within-insn and
/// breaks backward loops: `-6 as usize` becomes a huge out-of-range index and
/// the JIT falls through, so `tzcnt` never iterates and size-class recovery
/// livelocks (static CRT stop_pc `0x10035A3`).
/// `insn_op_count` is the number of p-code ops in the *single guest
/// instruction* `op` belongs to (before flattening into the TB-wide `flat`
/// vec) -- used to validate a candidate relative delta, not to bound the
/// search.
///
/// `pub(crate)`, not private: pure `PcodeOp`/`Varnode` manipulation with no
/// Cranelift dependency, so `crate::interp` uses this exact function rather
/// than re-deriving it. Both engines must read a relative destination the
/// same way or a differential between them tests only that disagreement.
/// Which ops in a block compute a value nothing will ever read.
///
/// SLEIGH lifts every x86 arithmetic instruction with all six flags -- parity
/// included, which costs a `PopCount` -- and in a run of arithmetic almost all
/// of them are overwritten by the next instruction before anything looks at
/// them. `add eax,1; sub ecx,1; jnz` reads exactly one flag and computes
/// twelve. QEMU's TCG never computes them at all until something asks
/// (`cc_op`/`cc_src`/`cc_dst`); this is the same saving arrived at from the
/// other end, by deleting rather than deferring.
///
/// Backward liveness over the block, with three rules that keep it sound:
///
/// - **Leaving the block makes everything live again.** A branch, a call, a
///   return, or a userop can be followed by anything, so the walk forgets what
///   it knew at each of them. A `CBRANCH` counts even though it may fall
///   through -- if it is taken, whatever it left behind is live.
/// - **A write kills an earlier write only at the exact same varnode.** The
///   key is `(space, offset, size)`, and a 4-byte write to `EAX` does not
///   cover the 8-byte `RAX` beside it. Requiring an exact match gives up some
///   opportunities and cannot invent one.
/// - **A read revives every varnode it overlaps**, not just its own key --
///   reading `RAX` has to keep a pending `EAX` write alive.
///
/// Ops that do more than produce a value are never dropped: stores, userops,
/// control flow, and loads, which can fault.
pub(crate) fn dead_value_ops(flat: &[PcodeOp]) -> Vec<bool> {
    use std::collections::HashSet;

    fn leaves_block(opcode: PcodeOpcode) -> bool {
        matches!(
            opcode,
            PcodeOpcode::Branch
                | PcodeOpcode::CBranch
                | PcodeOpcode::BranchInd
                | PcodeOpcode::Call
                | PcodeOpcode::CallInd
                | PcodeOpcode::Return
                | PcodeOpcode::CallOther
        )
    }

    /// A value-producing op with no other effect.
    fn is_pure(opcode: PcodeOpcode) -> bool {
        !leaves_block(opcode)
            && !matches!(
                opcode,
                // A store is the effect. A load can fault, and a fault the
                // guest would have taken is not ours to remove.
                PcodeOpcode::Store | PcodeOpcode::Load | PcodeOpcode::Unknown
            )
    }

    let mut dead = vec![false; flat.len()];
    // (space, offset, size) written later with nothing reading it in between.
    let mut pending: HashSet<(u64, u64, u32)> = HashSet::new();

    for (index, op) in flat.iter().enumerate().rev() {
        if leaves_block(op.opcode) {
            pending.clear();
        }

        if let Some(out) = op.output.as_ref() {
            if !out.is_constant {
                let key = (out.space_id, out.offset, out.size);
                if is_pure(op.opcode) && pending.contains(&key) {
                    dead[index] = true;
                    // Its inputs are not read after all, so they stay dead.
                    continue;
                }
                pending.insert(key);
            }
        }

        for input in &op.inputs {
            if input.is_constant {
                continue;
            }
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

pub(crate) fn remap_relative_branches(
    op: &mut PcodeOp,
    base: usize,
    local_index: usize,
    insn_op_count: usize,
) {
    match op.opcode {
        PcodeOpcode::Branch | PcodeOpcode::CBranch => {
            if let Some(dest) = op.inputs.first_mut() {
                // Two encodings of a branch destination reach here:
                // 1. An already-resolved absolute guest address (the common
                //    case -- normal cross-instruction jumps/calls).
                // 2. A relative delta, from SLEIGH's own intra-instruction
                //    control flow (loop/skip constructs within one
                //    instruction's semantic template, e.g. TZCNT's bit-scan
                //    loop) -- always small in magnitude, since it can only
                //    ever address an op within the *same* instruction.
                //
                // Ghidra's own decompiler-facing lifter tags relative deltas
                // with space_id==0 (constant space) and is_constant==true,
                // but this emulator's own SLEIGH decode path does not draw
                // that distinction the same way -- confirmed empirically
                // (real static-binary fixture, `space_id`/`is_constant` were
                // identical for both an absolute target and a relative -1/-2
                // delta; the raw delta value showed up in `offset`, not
                // `constant_val`). Rather than guess a magic-number
                // threshold, validate against the one invariant that's
                // actually true of every relative delta: it must land
                // *inside this same instruction's own op range* when added
                // to `local_index`. A real guest address essentially never
                // satisfies that by coincidence (every loaded binary in
                // practice starts well above the highest plausible
                // instruction op count).
                let raw = if dest.offset != 0 {
                    dest.offset as u32
                } else {
                    dest.constant_val as u32
                };
                let delta = i32::from_le_bytes(raw.to_le_bytes());
                let candidate = local_index as i64 + delta as i64;
                // One past the last op is a target too: SLEIGH's `goto <end>`
                // with the label after the final statement. `cmpxchg`'s
                // failing path is one; left unresolved, its delta read as a
                // flat op index and the block jumped back into an earlier
                // op, so a failed compare-exchange went on to store.
                let is_relative = delta != 0
                    && candidate >= 0
                    && (candidate as usize) <= insn_op_count
                    && candidate as usize != local_index;
                if is_relative {
                    // Downstream (this file's Branch/CBranch codegen) reads
                    // `constant_val` as a flat TB op index precisely when
                    // `space_id == 0 || is_constant` -- mark this resolved
                    // the same way, or it falls into the "absolute guest
                    // address" branch and treats the flat index as a real
                    // address instead.
                    let abs = base as i128 + candidate as i128;
                    dest.constant_val = abs as i64;
                    dest.is_constant = true;
                }
            }
        }
        _ => {}
    }
}

fn emit_cond_branch(
    builder: &mut FunctionBuilder,
    is_true: cranelift_codegen::ir::Value,
    taken: cranelift_codegen::ir::Block,
    not_taken: cranelift_codegen::ir::Block,
    exit_block: cranelift_codegen::ir::Block,
    default_next: cranelift_codegen::ir::Value,
) {
    if taken == exit_block && not_taken == exit_block {
        builder
            .ins()
            .jump(exit_block, &[BlockArg::from(default_next)]);
        return;
    }
    if taken == exit_block {
        let then_b = builder.create_block();
        let else_b = builder.create_block();
        builder.ins().brif(is_true, then_b, &[], else_b, &[]);
        builder.switch_to_block(then_b);
        builder.seal_block(then_b);
        builder
            .ins()
            .jump(exit_block, &[BlockArg::from(default_next)]);
        builder.switch_to_block(else_b);
        builder.seal_block(else_b);
        builder.ins().jump(not_taken, &[]);
        return;
    }
    if not_taken == exit_block {
        let then_b = builder.create_block();
        let else_b = builder.create_block();
        builder.ins().brif(is_true, then_b, &[], else_b, &[]);
        builder.switch_to_block(then_b);
        builder.seal_block(then_b);
        builder.ins().jump(taken, &[]);
        builder.switch_to_block(else_b);
        builder.seal_block(else_b);
        builder
            .ins()
            .jump(exit_block, &[BlockArg::from(default_next)]);
        return;
    }
    builder.ins().brif(is_true, taken, &[], not_taken, &[]);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reg(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: 4, // matches RUST_SLEIGH_REGISTER_SPACE_ID's numbering
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn imm(val: i64, size: u32) -> Varnode {
        Varnode {
            space_id: 0,
            offset: 0,
            size,
            is_constant: true,
            constant_val: val,
        }
    }

    /// A real loaded ELF is the simplest way to get a fully-formed
    /// `MachineState`/register space, even though these tests' compiled code
    /// never touches the binary's own instructions.
    fn make_emu() -> crate::core::Emulator {
        use crate::core::Emulator;
        use crate::os::LinuxEnv;
        use crate::pcode::state::MachineState;

        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/x64_static_printf_malloc.elf");
        let binary =
            fission_loader::loader::LoadedBinary::from_file(&path).expect("load real test ELF");
        let mut state = MachineState::new();
        let _info = crate::os::linux::loader::load_elf(&mut state, &binary).expect("load_elf");
        let load_spec = binary.load_spec().expect("load spec").clone();
        let sleigh =
            fission_sleigh::runtime::RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(
                &load_spec,
            )
            .expect("sleigh frontend candidates")
            .into_iter()
            .next()
            .expect("at least one sleigh frontend");
        let arch = crate::arch::ArchInfo::from_language_id(
            load_spec.pair.language_id.as_str(),
            Some(&binary),
        )
        .expect("arch info");
        Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new())).expect("emulator")
    }

    /// Compiles `ops` as a single-instruction TB via the real Cranelift
    /// `JitCompiler`, executes it against a real `Emulator`, and returns that
    /// emulator so the caller can read out whichever register-space offsets
    /// it cares about.
    fn compile_and_run(ops: Vec<PcodeOp>) -> crate::core::Emulator {
        let insns = [GuestInsn {
            pc: 0x1000,
            len: 4,
            ops,
        }];
        let mut compiler = JitCompiler::new().expect("cranelift backend available");
        // The block calls back into the emulator by index into this table, so
        // it has to be the emulator's own.
        let mut wide_ops = Vec::new();
        let func_ptr = compiler
            .compile_translation_block(&insns, 4, 2, false, &mut wide_ops)
            .expect("compile");
        let mut emu = make_emu();
        emu.wide_ops = wide_ops;
        let f: extern "C" fn(*mut crate::core::Emulator) -> u64 =
            unsafe { std::mem::transmute(func_ptr) };
        let next_pc = f(&mut emu as *mut _);
        assert_eq!(next_pc, 0x1004, "unconditional fallthrough PC");
        emu
    }

    fn read_reg(emu: &mut crate::core::Emulator, offset: u64) -> u64 {
        let bytes = emu.state.read_space(4, offset, 8).expect("read register");
        u64::from_le_bytes(bytes.try_into().unwrap())
    }

    fn copy_const(out_offset: u64, val: i64, size: u32) -> PcodeOp {
        PcodeOp {
            seq_num: 0,
            opcode: PcodeOpcode::Copy,
            address: 0x1000,
            output: Some(reg(out_offset, size)),
            inputs: vec![imm(val, size)],
            asm_mnemonic: None,
        }
    }

    fn unop_sized(opcode: PcodeOpcode, out: u64, out_size: u32, a: u64, a_size: u32) -> PcodeOp {
        PcodeOp {
            seq_num: 1,
            opcode,
            address: 0x1000,
            output: Some(reg(out, out_size)),
            inputs: vec![reg(a, a_size)],
            asm_mnemonic: None,
        }
    }

    /// A zero divisor used to reach Cranelift's `udiv`/`sdiv`/`urem`/`srem`,
    /// which trap the *host* process; `i64::MIN / -1` trapped `sdiv` the same
    /// way. The interpreter answers zero for the first and wraps the second.
    #[test]
    fn division_by_zero_and_overflow_do_not_trap_the_host() {
        let ops = vec![
            copy_const(0, 7, 8),
            copy_const(8, 0, 8),
            copy_const(16, i64::MIN, 8),
            copy_const(24, -1, 8),
            binop_sized(PcodeOpcode::IntDiv, 32, 0, 8, 8, 8),
            binop_sized(PcodeOpcode::IntRem, 40, 0, 8, 8, 8),
            binop_sized(PcodeOpcode::IntSDiv, 48, 0, 8, 8, 8),
            binop_sized(PcodeOpcode::IntSRem, 56, 0, 8, 8, 8),
            binop_sized(PcodeOpcode::IntSDiv, 64, 16, 8, 24, 8),
            binop_sized(PcodeOpcode::IntSRem, 72, 16, 8, 24, 8),
        ];
        let mut emu = compile_and_run(ops);
        for off in [32, 40, 48, 56] {
            assert_eq!(read_reg(&mut emu, off), 0, "7 op 0 is 0 (offset {off})");
        }
        assert_eq!(read_reg(&mut emu, 64), i64::MIN as u64, "MIN / -1 wraps");
        assert_eq!(read_reg(&mut emu, 72), 0, "MIN % -1 is 0");
    }

    /// `.min(63)` on the bit width turned the 8-byte mask into `2^63 - 1` and
    /// cleared bit 63 of every eight-byte result.
    #[test]
    fn eight_byte_results_keep_bit_63() {
        let top = 0x8000_0000_0000_0001u64;
        let ops = vec![
            copy_const(0, top as i64, 8),
            unop_sized(PcodeOpcode::IntZExt, 16, 8, 0, 8),
            PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::SubPiece,
                address: 0x1000,
                output: Some(reg(24, 8)),
                inputs: vec![reg(0, 8), imm(0, 4)],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::Extract,
                address: 0x1000,
                output: Some(reg(32, 8)),
                inputs: vec![reg(0, 8), imm(0, 4)],
                asm_mnemonic: None,
            },
        ];
        let mut emu = compile_and_run(ops);
        assert_eq!(read_reg(&mut emu, 16), top, "INT_ZEXT");
        assert_eq!(read_reg(&mut emu, 24), top, "SUBPIECE");
        assert_eq!(read_reg(&mut emu, 32), top, "EXTRACT");
    }

    /// `PTRSUB` is an addition. The JIT subtracted; the interpreter added.
    #[test]
    fn ptrsub_adds_its_offset() {
        let ops = vec![
            copy_const(0, 100, 8),
            copy_const(8, 5, 8),
            binop_sized(PcodeOpcode::PtrSub, 16, 0, 8, 8, 8),
        ];
        let mut emu = compile_and_run(ops);
        assert_eq!(read_reg(&mut emu, 16), 105);
    }

    /// A boolean is "non-zero". `band`/`bor`/`bxor` of the raw bytes disagree
    /// with the interpreter's `a != 0` when an operand is not exactly 0 or 1.
    #[test]
    fn boolean_ops_test_non_zero_rather_than_bit_zero() {
        let ops = vec![
            copy_const(0, 2, 1),
            copy_const(8, 1, 1),
            copy_const(16, 0, 1),
            binop_sized(PcodeOpcode::BoolAnd, 24, 0, 1, 8, 1), // 2 && 1
            binop_sized(PcodeOpcode::BoolOr, 32, 0, 1, 16, 1), // 2 || 0
            binop_sized(PcodeOpcode::BoolXor, 40, 0, 1, 8, 1), // 2 ^ 1, both true
        ];
        let mut emu = compile_and_run(ops);
        assert_eq!(read_reg(&mut emu, 24), 1);
        assert_eq!(read_reg(&mut emu, 32), 1);
        assert_eq!(read_reg(&mut emu, 40), 0);
    }

    /// Eight low bytes leave no room for the high half; clamping the shift to
    /// 63 put `high`'s bit 0 on `low`'s sign bit.
    #[test]
    fn piece_with_an_eight_byte_low_half_keeps_the_low_half() {
        let ops = vec![
            // Odd, so that a shift by 63 would put a bit on `low`'s sign.
            copy_const(0, 0xAAAB, 8),
            copy_const(8, 0x1234, 8),
            binop_sized(PcodeOpcode::Piece, 16, 0, 8, 8, 8),
        ];
        let mut emu = compile_and_run(ops);
        assert_eq!(read_reg(&mut emu, 16), 0x1234);
    }

    fn binop_sized(
        opcode: PcodeOpcode,
        out: u64,
        a: u64,
        a_size: u32,
        b: u64,
        b_size: u32,
    ) -> PcodeOp {
        PcodeOp {
            seq_num: 1,
            opcode,
            address: 0x1000,
            output: Some(reg(out, 8)),
            inputs: vec![reg(a, a_size), reg(b, b_size)],
            asm_mnemonic: None,
        }
    }

    /// Regression test for a real bug found via `fission-dir`'s
    /// emulator-grounded ground-truth tier: a *narrower-than-register*
    /// (`dword`) negative operand in a signed comparison used to evaluate
    /// wrong, because `load_vn!` always zero-extends into the I64
    /// Cranelift value it works with, and `IntSLess`/`IntSLessEqual`
    /// compared that zero-extended (i.e. now huge-positive) value directly
    /// -- `0 >= -1i32` (stored as a `dword` `0xFFFFFFFF`) evaluated false.
    /// Real repro: `clamp(0, -1, 0)` in `control_flow_gcc_O0.exe` took the
    /// wrong branch at its first `cmp`/`jge`. Also covers `IntSDiv`/
    /// `IntSRem`/`IntSRight`, which had the identical defect.
    #[test]
    fn signed_ops_on_narrow_negative_memory_operand_are_correct() {
        // r0 = -1 (dword, i.e. 0xFFFFFFFF); r1 = 0 (dword).
        let ops = vec![
            copy_const(0, -1, 4),
            copy_const(8, 0, 4),
            // 0 >= -1 (signed) -- i.e. !(0 < -1) -- must be true.
            binop_sized(PcodeOpcode::IntSLess, 16, 8, 4, 0, 4), // 0 <s -1 -> 0 (false)
            binop_sized(PcodeOpcode::IntSLessEqual, 24, 0, 4, 8, 4), // -1 <=s 0 -> 1 (true)
            binop_sized(PcodeOpcode::IntSDiv, 32, 8, 4, 0, 4),  // 0 / -1 -> 0
            binop_sized(PcodeOpcode::IntSRem, 40, 8, 4, 0, 4),  // 0 % -1 -> 0
        ];
        let mut emu = compile_and_run(ops);
        assert_eq!(read_reg(&mut emu, 16), 0, "0 <s -1 should be false");
        assert_eq!(read_reg(&mut emu, 24), 1, "-1 <=s 0 should be true");
        assert_eq!(read_reg(&mut emu, 32), 0, "0 / -1 == 0");
        assert_eq!(read_reg(&mut emu, 40), 0, "0 % -1 == 0");

        // A case where the *sign* of the divisor actually changes the
        // result: -6 / -1 == 6 (would be a huge unsigned value if -1
        // wasn't correctly sign-extended before the divide). Also checks
        // `IntSRight` (arithmetic shift) preserves the sign of a narrow
        // negative value being shifted: -8 (dword) >> 1 == -4, not some
        // huge positive value from shifting zeros into a wrongly
        // zero-extended operand.
        let ops2 = vec![
            copy_const(0, -6, 4),
            copy_const(8, -1, 4),
            copy_const(16, -8, 4),
            copy_const(24, 1, 4),
            binop_sized(PcodeOpcode::IntSDiv, 32, 0, 4, 8, 4),
            binop_sized(PcodeOpcode::IntSRight, 40, 16, 4, 24, 4),
        ];
        let mut emu2 = compile_and_run(ops2);
        assert_eq!(read_reg(&mut emu2, 32), 6, "-6 / -1 == 6");
        assert_eq!(read_reg(&mut emu2, 40) as i64, -4, "-8 >>s 1 == -4");
    }

    #[test]
    fn callother_reloads_cached_registers_after_external_mutation() {
        // x86-64 syscall userop 5, with RAX=39 (getpid). The first COPY
        // caches RAX without writing it; the syscall then changes RAX to the
        // return value. The second COPY must observe that external mutation.
        let ops = vec![
            copy(reg(16, 8), reg(0, 8), 0),
            PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::CallOther,
                address: 0x1000,
                output: None,
                inputs: vec![imm(5, 4)],
                asm_mnemonic: Some("CALLOTHER syscall".to_string()),
            },
            copy(reg(24, 8), reg(0, 8), 2),
        ];
        let insns = [GuestInsn {
            pc: 0x1000,
            len: 4,
            ops,
        }];
        let mut compiler = JitCompiler::new().expect("cranelift backend available");
        let func_ptr = compiler
            .compile_translation_block(&insns, 4, 2, false, &mut Vec::new())
            .expect("compile");
        let mut emu = make_emu();
        emu.userop_map.insert(5, "syscall".to_string());
        emu.write_register_u64("RAX", 39)
            .expect("seed getpid syscall");
        let f: extern "C" fn(*mut crate::core::Emulator) -> u64 =
            unsafe { std::mem::transmute(func_ptr) };
        assert_eq!(f(&mut emu as *mut _), 0x1004);
        assert_eq!(read_reg(&mut emu, 24), 1000);
    }

    #[test]
    fn callother_masks_reloaded_narrow_registers() {
        // A 32-bit register view must keep its own width when it is reloaded
        // after a userop. The high half is deliberately non-zero in the
        // backing register slot so an unmasked reload is observable when the
        // narrow view is copied into an eight-byte temporary.
        let ops = vec![
            copy(reg(16, 4), reg(0, 4), 0),
            PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::CallOther,
                address: 0x1000,
                output: None,
                inputs: vec![imm(17, 4)],
                asm_mnemonic: Some("CALLOTHER LOCK".to_string()),
            },
            copy(reg(24, 8), reg(16, 4), 2),
        ];
        let insns = [GuestInsn {
            pc: 0x1000,
            len: 4,
            ops,
        }];
        let mut compiler = JitCompiler::new().expect("cranelift backend available");
        let func_ptr = compiler
            .compile_translation_block(&insns, 4, 2, false, &mut Vec::new())
            .expect("compile");
        let mut emu = make_emu();
        emu.userop_map.insert(17, "LOCK".to_string());
        emu.write_register_u64("RAX", 0xABCD_0000_0000_0039)
            .expect("seed RAX");
        let f: extern "C" fn(*mut crate::core::Emulator) -> u64 =
            unsafe { std::mem::transmute(func_ptr) };
        assert_eq!(f(&mut emu as *mut _), 0x1004);
        assert_eq!(read_reg(&mut emu, 24), 0x39);
    }

    #[test]
    fn jit_stops_at_a_memory_fault_before_the_next_pcode_op() {
        let mut emu = make_emu();
        let ram = emu.state.ram_space();
        let ops = vec![
            PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Store,
                address: 0x1000,
                output: None,
                inputs: vec![imm(ram as i64, 8), imm(0xDEAD_0000, 8), imm(1, 1)],
                asm_mnemonic: Some("STORE unmapped".to_string()),
            },
            copy(reg(24, 8), imm(42, 8), 1),
        ];
        let insns = [GuestInsn {
            pc: 0x1000,
            len: 4,
            ops,
        }];
        let mut compiler = JitCompiler::new().expect("cranelift backend available");
        let func_ptr = compiler
            .compile_translation_block(&insns, 4, 2, true, &mut Vec::new())
            .expect("compile");
        let f: extern "C" fn(*mut crate::core::Emulator) -> u64 =
            unsafe { std::mem::transmute(func_ptr) };
        assert_eq!(f(&mut emu as *mut _), 0x1004);
        assert!(
            emu.memory_fault
                .as_deref()
                .is_some_and(|message| message.contains("not mapped")),
            "expected a recorded memory fault, got {:?}",
            emu.memory_fault
        );
        assert_eq!(read_reg(&mut emu, 24), 0, "the next p-code op must not run");
    }

    /// Unique space id, matching the `2` that `compile_and_run` passes as
    /// `compile_translation_block`'s `unique_space`.
    fn uniq(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: 2,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn copy(out: Varnode, input: Varnode, seq: u32) -> PcodeOp {
        PcodeOp {
            seq_num: seq,
            opcode: PcodeOpcode::Copy,
            address: 0x1000,
            output: Some(out),
            inputs: vec![input],
            asm_mnemonic: None,
        }
    }

    /// Reading a unique at a narrower width than it was written takes the low
    /// bytes of what was written, not zero.
    ///
    /// `var_map` keys cached values by `(space, offset, size)`, so a 1-byte
    /// read of a 4-byte write misses. For a register the miss re-seeds from
    /// `host_reg_file`; unique space is deliberately never written through
    /// (flushing temporaries cost 41M -> 10M inst/s), so the miss used to call
    /// `jit_read_space` on bytes nothing had ever written and get back zero --
    /// a wrong value rather than a fault.
    ///
    /// Real repro: `strb w20, [x2,#0xf18]` in control_flow_gcc-aarch64_O0
    /// lifts to `Copy unique:0x74700:4 <- X20:4` then `Store <-
    /// unique:0x74700:1`; the store wrote 0 and 396 steps later the guest read
    /// `__libc_single_threaded` as clear and took the other branch. It is bug
    /// 6 in `tests/interp_differential.rs` in the one space that fix could not
    /// reach.
    #[test]
    fn a_unique_read_narrower_than_its_write_takes_the_low_bytes() {
        let ops = vec![
            // 4 -> 1, the shape the aarch64 divergence is made of.
            copy(uniq(0x100, 4), imm(0x44332211, 4), 0),
            copy(reg(0, 1), uniq(0x100, 1), 1),
            // 8 -> 4 and 4 -> 2, so a mask that only happens to be right for
            // one byte does not pass.
            copy(uniq(0x200, 8), imm(0x0877665544332211, 8), 2),
            copy(reg(8, 4), uniq(0x200, 4), 3),
            copy(uniq(0x300, 4), imm(0x44332211, 4), 4),
            copy(reg(16, 2), uniq(0x300, 2), 5),
        ];
        let mut emu = compile_and_run(ops);
        assert_eq!(
            read_reg(&mut emu, 0) & 0xFF,
            0x11,
            "1-byte read of a 4-byte unique"
        );
        assert_eq!(
            read_reg(&mut emu, 8) & 0xFFFF_FFFF,
            0x44332211,
            "4-byte read of an 8-byte unique"
        );
        assert_eq!(
            read_reg(&mut emu, 16) & 0xFFFF,
            0x2211,
            "2-byte read of a 4-byte unique"
        );
    }
    fn unique(offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id: 2, // the unique space `compile_and_run` hands the compiler
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    /// A temporary written earlier in the block lives only in a Cranelift
    /// variable; a 128-bit op is handed to the interpreter, which reads its
    /// inputs from `MachineState`. `x86-64 div qword ptr [mem]` is exactly this
    /// shape: the loaded operand is a unique temporary that the widening
    /// consumes.
    #[test]
    fn a_wide_op_sees_a_unique_temporary_written_earlier_in_the_block() {
        let ops = vec![
            PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Copy,
                address: 0x1000,
                output: Some(unique(0x100, 8)),
                inputs: vec![imm(0x1234_5678_9abc, 8)],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::IntZExt,
                address: 0x1000,
                output: Some(reg(0x40, 16)),
                inputs: vec![unique(0x100, 8)],
                asm_mnemonic: None,
            },
        ];
        let mut emu = compile_and_run(ops);
        assert_eq!(
            read_reg(&mut emu, 0x40),
            0x1234_5678_9abc,
            "the zero-extended 16-byte result must hold the temporary's value"
        );
        assert_eq!(read_reg(&mut emu, 0x48), 0, "high half is zero");
    }
    /// A `unique` temporary read at a byte offset inside a larger one written
    /// earlier in the block (`SubPiece` of its upper half) holds the written
    /// bytes, not zero.
    #[test]
    fn a_unique_temporary_is_readable_at_an_offset_inside_a_wider_write() {
        let ops = vec![
            PcodeOp {
                seq_num: 0,
                opcode: PcodeOpcode::Copy,
                address: 0x1000,
                output: Some(unique(0x100, 8)),
                inputs: vec![imm(0x1122_3344_5566_7788, 8)],
                asm_mnemonic: None,
            },
            // the upper four bytes of the temporary, read as their own varnode
            PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::Copy,
                address: 0x1000,
                output: Some(reg(0x40, 4)),
                inputs: vec![unique(0x104, 4)],
                asm_mnemonic: None,
            },
            // the low four bytes
            PcodeOp {
                seq_num: 2,
                opcode: PcodeOpcode::Copy,
                address: 0x1000,
                output: Some(reg(0x48, 4)),
                inputs: vec![unique(0x100, 4)],
                asm_mnemonic: None,
            },
        ];
        let mut emu = compile_and_run(ops);
        assert_eq!(
            read_reg(&mut emu, 0x40) & 0xffff_ffff,
            0x1122_3344,
            "upper half"
        );
        assert_eq!(
            read_reg(&mut emu, 0x48) & 0xffff_ffff,
            0x5566_7788,
            "low half"
        );
    }

    /// A sixteen-byte `Copy` goes through the bulk path; a narrower cached view
    /// of its output (the old low half of the register) must not survive it.
    #[test]
    fn a_bulk_copy_replaces_a_narrower_cached_view_of_its_output() {
        let ops = vec![
            copy_const(0x40, 1, 4), // caches (reg, 0x40, 4)
            copy_const(0x80, 0x7777, 8),
            copy_const(0x88, 0x9999, 8),
            PcodeOp {
                seq_num: 3,
                opcode: PcodeOpcode::Copy,
                address: 0x1000,
                output: Some(reg(0x40, 16)),
                inputs: vec![reg(0x80, 16)],
                asm_mnemonic: None,
            },
            // read the old narrow view back
            PcodeOp {
                seq_num: 4,
                opcode: PcodeOpcode::Copy,
                address: 0x1000,
                output: Some(reg(0x100, 4)),
                inputs: vec![reg(0x40, 4)],
                asm_mnemonic: None,
            },
        ];
        let mut emu = compile_and_run(ops);
        assert_eq!(
            read_reg(&mut emu, 0x100) & 0xffff_ffff,
            0x7777,
            "the narrow view must reflect the bulk copy, not the earlier write"
        );
    }

    /// A narrower view of a register that a wide op then overwrites must not
    /// keep answering with the old value: only the exact eight-byte key was
    /// refreshed after the call, so the four-byte view read stale.
    #[test]
    fn a_wide_op_result_replaces_a_narrower_cached_view_of_its_output() {
        let ops = vec![
            copy_const(0x40, 1, 4), // caches (reg, 0x40, 4)
            copy_const(0x80, 0x7777, 8),
            PcodeOp {
                seq_num: 2,
                opcode: PcodeOpcode::IntZExt,
                address: 0x1000,
                output: Some(reg(0x40, 16)),
                inputs: vec![reg(0x80, 8)],
                asm_mnemonic: None,
            },
            // Reads the four-byte view of the bytes the wide op just wrote.
            unop_sized(PcodeOpcode::Copy, 0x100, 4, 0x40, 4),
        ];
        let mut emu = compile_and_run(ops);
        assert_eq!(read_reg(&mut emu, 0x100) & 0xffff_ffff, 0x7777);
    }
    /// SLEIGH reuses a temporary's offset across the instructions of a block
    /// at different widths. A wider write has to replace a narrower view of
    /// the same bytes cached earlier, and a narrower write has to update the
    /// wider view it lands inside -- or a later read gets the old bytes.
    #[test]
    fn a_write_to_a_temporary_updates_its_other_cached_views() {
        let ops = vec![
            // Narrow, then wider over it.
            copy(uniq(0x100, 4), imm(0x1111_1111, 4), 0),
            copy(reg(0x40, 4), uniq(0x100, 4), 1),
            copy(uniq(0x100, 8), imm(0x2222_2222_3333_3333, 8), 2),
            copy(reg(0x48, 4), uniq(0x100, 4), 3),
            copy(reg(0x50, 4), uniq(0x104, 4), 4),
            // Wide, then narrower inside it.
            copy(uniq(0x200, 8), imm(0xAAAA_AAAA_BBBB_BBBBu64 as i64, 8), 5),
            copy(reg(0x58, 8), uniq(0x200, 8), 6),
            copy(uniq(0x204, 2), imm(0xCCCC, 2), 7),
            copy(reg(0x60, 8), uniq(0x200, 8), 8),
        ];
        let mut emu = compile_and_run(ops);
        assert_eq!(read_reg(&mut emu, 0x48) & 0xFFFF_FFFF, 0x3333_3333);
        assert_eq!(read_reg(&mut emu, 0x50) & 0xFFFF_FFFF, 0x2222_2222);
        assert_eq!(read_reg(&mut emu, 0x60), 0xAAAA_CCCC_BBBB_BBBB);
    }

    /// The rare shape: a write that straddles the edge of a cached view. The
    /// view's bytes outside the write keep their value, the ones inside take
    /// the new one.
    #[test]
    fn a_write_straddling_a_cached_view_of_a_temporary_merges_into_it() {
        let ops = vec![
            copy(uniq(0x300, 4), imm(0x4444_3333, 4), 0),
            copy(reg(0x40, 4), uniq(0x300, 4), 1),
            copy(uniq(0x302, 4), imm(0x6666_5555, 4), 2),
            copy(reg(0x48, 4), uniq(0x300, 4), 3),
            copy(reg(0x50, 4), uniq(0x302, 4), 4),
        ];
        let mut emu = compile_and_run(ops);
        assert_eq!(read_reg(&mut emu, 0x48) & 0xFFFF_FFFF, 0x5555_3333);
        assert_eq!(read_reg(&mut emu, 0x50) & 0xFFFF_FFFF, 0x6666_5555);
    }

    /// `INSERT` at a position past the width inserts nothing, and a run-time
    /// position is the position -- the compiler read it as 0.
    #[test]
    fn insert_honours_its_position_in_range_past_it_and_at_run_time() {
        let insert = |out: u64, pos: Varnode, seq: u32| PcodeOp {
            seq_num: seq,
            opcode: PcodeOpcode::Insert,
            address: 0x1000,
            output: Some(reg(out, 8)),
            inputs: vec![reg(0x00, 8), reg(0x08, 8), pos, imm(8, 4)],
            asm_mnemonic: None,
        };
        let ops = vec![
            copy_const(0x00, 0x1111_2222_3333_4444, 8),
            copy_const(0x08, 0xAB, 8),
            insert(0x10, imm(8, 4), 2),
            insert(0x18, imm(64, 4), 3),
            copy_const(0x30, 16, 8),
            insert(0x20, reg(0x30, 8), 5),
            copy_const(0x38, 64, 8),
            insert(0x28, reg(0x38, 8), 7),
        ];
        let mut emu = compile_and_run(ops);
        assert_eq!(read_reg(&mut emu, 0x10), 0x1111_2222_3333_AB44);
        assert_eq!(
            read_reg(&mut emu, 0x18),
            0x1111_2222_3333_4444,
            "past the width"
        );
        assert_eq!(
            read_reg(&mut emu, 0x20),
            0x1111_2222_33AB_4444,
            "run-time 16"
        );
        assert_eq!(
            read_reg(&mut emu, 0x28),
            0x1111_2222_3333_4444,
            "run-time 64"
        );
    }

    /// `BOOL_NEGATE` of a non-zero value is zero. The JIT computed `a ^ 1`,
    /// which agrees with the interpreter's `a == 0` only for 0 and 1.
    #[test]
    fn bool_negate_of_any_nonzero_value_is_zero() {
        let ops = vec![
            copy_const(0x00, 2, 1),
            unop_sized(PcodeOpcode::BoolNegate, 0x08, 1, 0x00, 1),
            copy_const(0x10, 0, 1),
            unop_sized(PcodeOpcode::BoolNegate, 0x18, 1, 0x10, 1),
        ];
        let mut emu = compile_and_run(ops);
        assert_eq!(read_reg(&mut emu, 0x08) & 0xFF, 0);
        assert_eq!(read_reg(&mut emu, 0x18) & 0xFF, 1);
    }

    /// A shift by the whole width or more is zero, as the interpreter has it.
    /// Cranelift takes a shift amount modulo 64, so `SUBPIECE x, 8` and
    /// `EXTRACT` at bit 64 handed back `x` itself.
    #[test]
    fn subpiece_and_extract_past_the_input_are_zero() {
        let ops = vec![
            copy_const(0x00, 0x1122_3344_5566_7788, 8),
            PcodeOp {
                seq_num: 1,
                opcode: PcodeOpcode::SubPiece,
                address: 0x1000,
                output: Some(reg(0x08, 1)),
                inputs: vec![reg(0x00, 8), imm(8, 4)],
                asm_mnemonic: None,
            },
            PcodeOp {
                seq_num: 2,
                opcode: PcodeOpcode::Extract,
                address: 0x1000,
                output: Some(reg(0x10, 8)),
                inputs: vec![reg(0x00, 8), imm(64, 4)],
                asm_mnemonic: None,
            },
            copy_const(0x20, 64, 8),
            PcodeOp {
                seq_num: 4,
                opcode: PcodeOpcode::Extract,
                address: 0x1000,
                output: Some(reg(0x18, 8)),
                inputs: vec![reg(0x00, 8), reg(0x20, 8)],
                asm_mnemonic: None,
            },
        ];
        let mut emu = compile_and_run(ops);
        assert_eq!(read_reg(&mut emu, 0x08) & 0xFF, 0, "SUBPIECE by 8 bytes");
        assert_eq!(read_reg(&mut emu, 0x10), 0, "EXTRACT at bit 64");
        assert_eq!(read_reg(&mut emu, 0x18), 0, "EXTRACT at a run-time 64");
    }

    /// `STORE` of a constant wider than eight bytes. The stack buffer was
    /// filled only for a non-constant value, so the store copied whatever the
    /// host stack held into guest memory.
    #[test]
    fn a_wide_constant_store_writes_the_constant_zero_extended() {
        for round in 0..8i64 {
            let mut emu = make_emu();
            let ram = emu.state.ram_space();
            let target = emu.read_register_u64("RSP").expect("rsp") - 0x200;
            emu.state
                .write_space(ram, target, &[0x5A; 16])
                .expect("seed");
            let ops = vec![
                // Leave something non-zero on the host stack first.
                copy_const(0x48, -1, 8),
                PcodeOp {
                    seq_num: 1,
                    opcode: PcodeOpcode::Copy,
                    address: 0x1000,
                    output: Some(reg(0x80, 16)),
                    inputs: vec![reg(0x40, 16)],
                    asm_mnemonic: None,
                },
                PcodeOp {
                    seq_num: 2,
                    opcode: PcodeOpcode::Store,
                    address: 0x1000,
                    output: None,
                    inputs: vec![
                        imm(ram as i64, 8),
                        imm(target as i64, 8),
                        imm(0x1234 + round, 16),
                    ],
                    asm_mnemonic: None,
                },
            ];
            let insns = [GuestInsn {
                pc: 0x1000,
                len: 4,
                ops,
            }];
            let mut compiler = JitCompiler::new().expect("cranelift backend available");
            let func_ptr = compiler
                .compile_translation_block(&insns, 4, 2, false, &mut Vec::new())
                .expect("compile");
            let f: extern "C" fn(*mut crate::core::Emulator) -> u64 =
                unsafe { std::mem::transmute(func_ptr) };
            assert_eq!(f(&mut emu as *mut _), 0x1004);
            let stored = emu.state.read_space(ram, target, 16).expect("read");
            let mut want = [0u8; 16];
            want[..8].copy_from_slice(&(0x1234 + round).to_le_bytes());
            assert_eq!(stored, want, "round {round}");
        }
    }

    /// x86 `movaps xmm0, [m]` twice in one block. Each lifts to a sixteen-byte
    /// `Copy` into a temporary, read back four bytes at a time. The first
    /// read caches the four-byte views; the second bulk write has to replace
    /// them, or the second `movaps` hands back the first one's value.
    #[test]
    fn a_bulk_write_to_a_temporary_replaces_its_narrower_cached_views() {
        let wide = |out: Varnode, input: Varnode, seq: u32| PcodeOp {
            seq_num: seq,
            opcode: PcodeOpcode::Copy,
            address: 0x1000,
            output: Some(out),
            inputs: vec![input],
            asm_mnemonic: None,
        };
        let ops = vec![
            copy_const(0x80, 0x1111, 8),
            copy_const(0x88, 0x2222, 8),
            copy_const(0xa0, 0x3333, 8),
            copy_const(0xa8, 0x4444, 8),
            wide(unique(0x100, 16), reg(0x80, 16), 4),
            copy(reg(0x40, 4), unique(0x100, 4), 5),
            copy(reg(0x44, 4), unique(0x108, 4), 6),
            wide(unique(0x100, 16), reg(0xa0, 16), 7),
            copy(reg(0x50, 4), unique(0x100, 4), 8),
            copy(reg(0x54, 4), unique(0x108, 4), 9),
        ];
        let mut emu = compile_and_run(ops);
        assert_eq!(read_reg(&mut emu, 0x40), 0x2222_0000_1111, "first write");
        assert_eq!(
            read_reg(&mut emu, 0x50),
            0x4444_0000_3333,
            "the second bulk write, not the cached first one"
        );
    }

    /// The other direction: a temporary written in pieces lives only in the
    /// block's variables, and a sixteen-byte `Copy` or `Store` of it reads
    /// `MachineState`. It has to see the pieces.
    #[test]
    fn a_bulk_read_of_a_temporary_sees_its_pieces_written_earlier_in_the_block() {
        let ops = vec![
            copy(unique(0x200, 8), imm(0x5555, 8), 0),
            copy(unique(0x208, 8), imm(0x6666, 8), 1),
            PcodeOp {
                seq_num: 2,
                opcode: PcodeOpcode::Copy,
                address: 0x1000,
                output: Some(reg(0x40, 16)),
                inputs: vec![unique(0x200, 16)],
                asm_mnemonic: None,
            },
        ];
        let mut emu = compile_and_run(ops);
        assert_eq!(read_reg(&mut emu, 0x40), 0x5555);
        assert_eq!(read_reg(&mut emu, 0x48), 0x6666);
    }

    /// `COPY` of a 16-byte constant (the zeroing of a vector register's upper
    /// half lifts to one) filled the stack buffer with its low eight bytes and
    /// copied the other eight out uninitialised. The interpreter widens a
    /// constant by zero-extending it.
    #[test]
    fn a_wide_constant_copy_zero_extends_into_the_destination() {
        let wide_const = |value: i64| PcodeOp {
            seq_num: 2,
            opcode: PcodeOpcode::Copy,
            address: 0x1000,
            output: Some(reg(0x40, 16)),
            inputs: vec![imm(value, 16)],
            asm_mnemonic: None,
        };
        // Several rounds so stale stack contents cannot hide the fault by
        // happening to be zero.
        for round in 0..8 {
            let ops = vec![
                copy_const(0x48, -1, 8),
                wide_const(0x1122_3344_5566_7788 + round),
            ];
            let mut emu = compile_and_run(ops);
            assert_eq!(
                read_reg(&mut emu, 0x40),
                (0x1122_3344_5566_7788i64 + round) as u64
            );
            assert_eq!(
                read_reg(&mut emu, 0x48),
                0,
                "round {round}: the upper half is zero"
            );
        }
    }
}

#[cfg(test)]
mod wide_copy_symbolic_parity_tests {
    use super::*;
    use crate::core::Emulator;
    use crate::observe::ShadowMode;
    use crate::taint::TaintSource;
    use fission_solver::SymExpr;

    fn make_shadow_emu(mode: ShadowMode) -> Emulator {
        use crate::os::LinuxEnv;
        use crate::pcode::state::MachineState;

        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/x64_static_printf_malloc.elf");
        let binary = fission_loader::loader::LoadedBinary::from_file(&path).expect("load test ELF");
        let mut state = MachineState::new();
        let info = crate::os::linux::loader::load_elf(&mut state, &binary).expect("ELF");
        let load_spec = binary.load_spec().expect("load spec").clone();
        let sleigh =
            fission_sleigh::runtime::RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(
                &load_spec,
            )
            .expect("frontend")
            .into_iter()
            .next()
            .expect("sleigh");
        let arch = crate::arch::ArchInfo::from_language_id(
            load_spec.pair.language_id.as_str(),
            Some(&binary),
        )
        .expect("arch");
        let mut emu =
            Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new())).expect("emu");
        emu.apply_linux_image(info).expect("image");
        emu.set_shadow_mode(mode);
        emu
    }

    fn vn(space_id: u64, offset: u64, size: u32) -> Varnode {
        Varnode {
            space_id,
            offset,
            size,
            is_constant: false,
            constant_val: 0,
        }
    }

    fn cnst(val: i64, size: u32) -> Varnode {
        Varnode {
            space_id: 0,
            offset: val as u64,
            size,
            is_constant: true,
            constant_val: val,
        }
    }

    fn mk_op(
        seq_num: u32,
        opcode: PcodeOpcode,
        output: Option<Varnode>,
        inputs: Vec<Varnode>,
    ) -> PcodeOp {
        PcodeOp {
            seq_num,
            opcode,
            address: 0x1000,
            output,
            inputs,
            asm_mnemonic: None,
        }
    }

    fn run_both(
        mode: ShadowMode,
        seed: impl Fn(&mut Emulator),
        build_ops: impl Fn(&Emulator) -> Vec<PcodeOp>,
    ) -> (Emulator, Emulator) {
        let mut interp = make_shadow_emu(mode);
        seed(&mut interp);
        let insns_interp = [GuestInsn {
            pc: 0x1000,
            len: 4,
            ops: build_ops(&interp),
        }];
        let interp_exit = interp
            .interpret_translation_block(&insns_interp)
            .expect("interpret TB");

        let mut jit = make_shadow_emu(mode);
        seed(&mut jit);
        let ops_jit = build_ops(&jit);
        let insns_jit = [GuestInsn {
            pc: 0x1000,
            len: 4,
            ops: ops_jit,
        }];
        let reg_space = jit.state.register_space();
        let uniq_space = jit.state.unique_space();
        let mut compiler = JitCompiler::new().expect("JIT compiler");
        compiler.shadow = mode;
        let mut wide_ops = Vec::new();
        let fn_ptr = compiler
            .compile_translation_block(&insns_jit, reg_space, uniq_space, false, &mut wide_ops)
            .expect("compile TB");
        jit.wide_ops = wide_ops;
        // SAFETY: `fn_ptr` was compiled by `JitCompiler` for `extern "C" fn(*mut Emulator) -> u64`.
        let f: extern "C" fn(*mut Emulator) -> u64 = unsafe { std::mem::transmute(fn_ptr) };
        let next_pc = f(&raw mut jit);
        match interp_exit {
            crate::interp::InterpExit::FallThrough(pc) | crate::interp::InterpExit::Branch(pc) => {
                assert_eq!(next_pc, pc, "JIT vs interpreter exit PC mismatch");
            }
            crate::interp::InterpExit::Halt => panic!("unexpected interpreter halt"),
        }

        (jit, interp)
    }

    fn canonical_expr(expr: &SymExpr) -> String {
        match expr {
            SymExpr::Var { name, sort, .. } => {
                if name.starts_with("fsym_") {
                    let prefix = name.rsplit_once('_').map_or(name.as_str(), |(p, _)| p);
                    format!("Var({prefix},{sort:?})")
                } else {
                    format!("Var({name},{sort:?})")
                }
            }
            SymExpr::Add(a, b) => {
                format!("Add({}, {})", canonical_expr(a), canonical_expr(b))
            }
            SymExpr::And(a, b) => {
                format!("And({}, {})", canonical_expr(a), canonical_expr(b))
            }
            SymExpr::FIsNan(a) => format!("FIsNan({})", canonical_expr(a)),
            other => format!("{other:?}"),
        }
    }

    fn read_span_state(
        emu: &mut Emulator,
        space: u64,
        off: u64,
        len: usize,
    ) -> Vec<(u8, Option<String>)> {
        let bytes = emu.state.read_space(space, off, len).expect("read span");
        bytes
            .into_iter()
            .enumerate()
            .map(|(i, b)| {
                let expr = emu
                    .state
                    .get_shadow_memory(space, off + i as u64)
                    .and_then(|id| emu.solver.nodes().get(&id))
                    .map(canonical_expr);
                (b, expr)
            })
            .collect()
    }

    fn read_taint_span(
        emu: &mut Emulator,
        space: u64,
        off: u64,
        len: usize,
    ) -> Vec<(u8, Vec<String>)> {
        let bytes = emu.state.read_space(space, off, len).expect("read span");
        bytes
            .into_iter()
            .enumerate()
            .map(|(i, b)| {
                let labels = emu
                    .state
                    .get_shadow_memory(space, off + i as u64)
                    .and_then(|set| emu.taint.data_projection(set))
                    .map(|set| emu.taint.labels(set))
                    .unwrap_or_default();
                (b, labels)
            })
            .collect()
    }

    #[test]
    fn wide_copy_preserves_distinct_and_clean_byte_symbolic_nodes_across_widths() {
        for width in [8u32, 16, 32, 64] {
            for use_unique in [false, true] {
                let (mut jit, mut interp) = run_both(
                    ShadowMode::Symbolic,
                    |emu| {
                        let reg = emu.state.register_space();
                        let src_off = 0x5000u64;
                        let src_bytes: Vec<u8> =
                            (0..width as usize).map(|i| (0x30 + i) as u8).collect();
                        emu.state
                            .write_space(reg, src_off, &src_bytes)
                            .expect("seed src");
                        let n0 = emu.solver.register_node(SymExpr::new_var("sym_byte0", 8));
                        let n_last = emu.solver.register_node(SymExpr::new_var("sym_last", 8));
                        emu.state.set_shadow_memory(reg, src_off, n0);
                        emu.state
                            .set_shadow_memory(reg, src_off + u64::from(width) - 1, n_last);
                    },
                    |emu| {
                        let reg = emu.state.register_space();
                        if use_unique {
                            let uniq = emu.state.unique_space();
                            vec![
                                mk_op(
                                    0,
                                    PcodeOpcode::Copy,
                                    Some(vn(uniq, 0x100, width)),
                                    vec![vn(reg, 0x5000, width)],
                                ),
                                mk_op(
                                    1,
                                    PcodeOpcode::Copy,
                                    Some(vn(uniq, 0x200, width)),
                                    vec![vn(uniq, 0x100, width)],
                                ),
                                mk_op(
                                    2,
                                    PcodeOpcode::Copy,
                                    Some(vn(reg, 0x5200, width)),
                                    vec![vn(uniq, 0x200, width)],
                                ),
                            ]
                        } else {
                            vec![mk_op(
                                0,
                                PcodeOpcode::Copy,
                                Some(vn(reg, 0x5200, width)),
                                vec![vn(reg, 0x5000, width)],
                            )]
                        }
                    },
                );

                let j_reg = jit.state.register_space();
                let i_reg = interp.state.register_space();

                let j_state = read_span_state(&mut jit, j_reg, 0x5200, width as usize);
                let i_state = read_span_state(&mut interp, i_reg, 0x5200, width as usize);
                assert_eq!(
                    j_state, i_state,
                    "width={width} use_unique={use_unique}: JIT vs interp mismatch"
                );
                assert!(j_state[0].1.is_some());
                assert_ne!(j_state[0].1, j_state[width as usize - 1].1);

                // Byte-0 concrete + last-byte symbolic behaves identically across both engines.
                let (mut jit2, mut interp2) = run_both(
                    ShadowMode::Symbolic,
                    |emu| {
                        let reg = emu.state.register_space();
                        let src_bytes: Vec<u8> =
                            (0..width as usize).map(|i| (0xA0 + i) as u8).collect();
                        emu.state
                            .write_space(reg, 0x5000, &src_bytes)
                            .expect("seed src");
                        let n_last = emu
                            .solver
                            .register_node(SymExpr::new_var("sym_only_last", 8));
                        emu.state
                            .set_shadow_memory(reg, 0x5000 + u64::from(width) - 1, n_last);
                    },
                    |emu| {
                        let reg = emu.state.register_space();
                        if use_unique {
                            let uniq = emu.state.unique_space();
                            vec![
                                mk_op(
                                    0,
                                    PcodeOpcode::Copy,
                                    Some(vn(uniq, 0x100, width)),
                                    vec![vn(reg, 0x5000, width)],
                                ),
                                mk_op(
                                    1,
                                    PcodeOpcode::Copy,
                                    Some(vn(reg, 0x5200, width)),
                                    vec![vn(uniq, 0x100, width)],
                                ),
                            ]
                        } else {
                            vec![mk_op(
                                0,
                                PcodeOpcode::Copy,
                                Some(vn(reg, 0x5200, width)),
                                vec![vn(reg, 0x5000, width)],
                            )]
                        }
                    },
                );
                let j_reg2 = jit2.state.register_space();
                let i_reg2 = interp2.state.register_space();
                let j_state2 = read_span_state(&mut jit2, j_reg2, 0x5200, width as usize);
                let i_state2 = read_span_state(&mut interp2, i_reg2, 0x5200, width as usize);
                assert_eq!(j_state2, i_state2);
                assert_eq!(j_state2[0].1, None);
                assert!(j_state2[width as usize - 1].1.is_some());
            }
        }
    }

    #[test]
    fn overlapping_and_self_wide_copy_preserve_symbolic_bytes() {
        for width in [16u32, 32] {
            for (src_off, dst_off) in [(0x5100u64, 0x5104u64), (0x5104, 0x5100), (0x5100, 0x5100)] {
                let (mut jit, mut interp) = run_both(
                    ShadowMode::Symbolic,
                    |emu| {
                        let reg = emu.state.register_space();
                        let src_bytes: Vec<u8> =
                            (0..width as usize).map(|i| (0x40 + i) as u8).collect();
                        emu.state
                            .write_space(reg, src_off, &src_bytes)
                            .expect("seed src");
                        let n0 = emu.solver.register_node(SymExpr::new_var("ov_b0", 8));
                        let n5 = emu.solver.register_node(SymExpr::new_var("ov_b5", 8));
                        emu.state.set_shadow_memory(reg, src_off, n0);
                        emu.state.set_shadow_memory(reg, src_off + 5, n5);
                    },
                    |emu| {
                        let reg = emu.state.register_space();
                        vec![mk_op(
                            0,
                            PcodeOpcode::Copy,
                            Some(vn(reg, dst_off, width)),
                            vec![vn(reg, src_off, width)],
                        )]
                    },
                );
                let j_reg = jit.state.register_space();
                let i_reg = interp.state.register_space();
                let j_state = read_span_state(&mut jit, j_reg, dst_off, width as usize);
                let i_state = read_span_state(&mut interp, i_reg, dst_off, width as usize);
                assert_eq!(
                    j_state, i_state,
                    "width={width} src={src_off:#x} dst={dst_off:#x}"
                );
                assert!(j_state[0].1.is_some());
                assert!(j_state[5].1.is_some());
                assert_ne!(j_state[0].1, j_state[5].1);
            }
        }
    }

    #[test]
    fn wide_constant_copy_clears_destination_symbolic_shadow() {
        for width in [16u32, 32] {
            let (mut jit, mut interp) = run_both(
                ShadowMode::Symbolic,
                |emu| {
                    let reg = emu.state.register_space();
                    emu.state
                        .write_space(reg, 0x5200, &vec![0xCCu8; width as usize])
                        .expect("seed dst");
                    let stale = emu.solver.register_node(SymExpr::new_var("stale", 8));
                    for i in 0..u64::from(width) {
                        emu.state.set_shadow_memory(reg, 0x5200 + i, stale);
                    }
                },
                |emu| {
                    let reg = emu.state.register_space();
                    vec![mk_op(
                        0,
                        PcodeOpcode::Copy,
                        Some(vn(reg, 0x5200, width)),
                        vec![cnst(0x1122_3344_5566_7788_u64 as i64, width)],
                    )]
                },
            );
            let j_reg = jit.state.register_space();
            let i_reg = interp.state.register_space();
            let j_state = read_span_state(&mut jit, j_reg, 0x5200, width as usize);
            let i_state = read_span_state(&mut interp, i_reg, 0x5200, width as usize);
            assert_eq!(j_state, i_state);
            assert!(j_state.iter().all(|(_, sh)| sh.is_none()));
        }
    }

    #[test]
    fn mismatched_width_copy_respects_defined_source_bounds() {
        // Widening: dst:16 <- src:8 with unrelated shadow at src + 8 must NOT leak into dst[8..16].
        let (mut jit, mut interp) = run_both(
            ShadowMode::Symbolic,
            |emu| {
                let reg = emu.state.register_space();
                emu.state
                    .write_space(reg, 0x5000, &[0x11; 8])
                    .expect("src low");
                emu.state
                    .write_space(reg, 0x5008, &[0x99; 8])
                    .expect("neighbor");
                emu.state
                    .write_space(reg, 0x5200, &[0xEE; 16])
                    .expect("dst pre");
                let s_low = emu.solver.register_node(SymExpr::new_var("src_low", 8));
                let s_neighbor = emu.solver.register_node(SymExpr::new_var("neighbor", 8));
                let s_stale = emu.solver.register_node(SymExpr::new_var("dst_stale", 8));
                emu.state.set_shadow_memory(reg, 0x5000, s_low);
                emu.state.set_shadow_memory(reg, 0x5008, s_neighbor);
                for i in 8..16 {
                    emu.state.set_shadow_memory(reg, 0x5200 + i, s_stale);
                }
            },
            |emu| {
                let reg = emu.state.register_space();
                vec![mk_op(
                    0,
                    PcodeOpcode::Copy,
                    Some(vn(reg, 0x5200, 16)),
                    vec![vn(reg, 0x5000, 8)],
                )]
            },
        );
        let j_reg = jit.state.register_space();
        let i_reg = interp.state.register_space();
        let j_wide = read_span_state(&mut jit, j_reg, 0x5200, 16);
        let i_wide = read_span_state(&mut interp, i_reg, 0x5200, 16);
        assert_eq!(j_wide, i_wide);
        assert!(j_wide[0..8].iter().all(|(_, sh)| sh.is_some()));
        assert!(j_wide[8..16].iter().all(|(b, sh)| *b == 0 && sh.is_none()));

        // Truncating: dst:8 <- src:16 preserves low 8 bytes and leaves dst + 8 untouched.
        let (mut jit2, mut interp2) = run_both(
            ShadowMode::Symbolic,
            |emu| {
                let reg = emu.state.register_space();
                emu.state
                    .write_space(reg, 0x5000, &[0x22; 16])
                    .expect("src16");
                emu.state
                    .write_space(reg, 0x5208, &[0x77; 8])
                    .expect("dst hi");
                let s_low = emu.solver.register_node(SymExpr::new_var("trunc_low", 8));
                let s_hi = emu.solver.register_node(SymExpr::new_var("trunc_hi", 8));
                let s_guard = emu.solver.register_node(SymExpr::new_var("guard_hi", 8));
                emu.state.set_shadow_memory(reg, 0x5000, s_low);
                emu.state.set_shadow_memory(reg, 0x5008, s_hi);
                emu.state.set_shadow_memory(reg, 0x5208, s_guard);
            },
            |emu| {
                let reg = emu.state.register_space();
                vec![mk_op(
                    0,
                    PcodeOpcode::Copy,
                    Some(vn(reg, 0x5200, 8)),
                    vec![vn(reg, 0x5000, 16)],
                )]
            },
        );
        let j_reg2 = jit2.state.register_space();
        let i_reg2 = interp2.state.register_space();
        let j_trunc = read_span_state(&mut jit2, j_reg2, 0x5200, 16);
        let i_trunc = read_span_state(&mut interp2, i_reg2, 0x5200, 16);
        assert_eq!(j_trunc, i_trunc);
        assert!(j_trunc[0].1.is_some());
        assert_ne!(j_trunc[0].1, j_trunc[8].1);
    }

    #[test]
    fn wide_copy_feeds_downstream_symbolic_cbranch_in_both_engines() {
        let (jit, interp) = run_both(
            ShadowMode::Symbolic,
            |emu| {
                let reg = emu.state.register_space();
                emu.state
                    .write_space(reg, 0x5000, &[0x41; 16])
                    .expect("seed src");
                let sym = emu.solver.register_node(SymExpr::new_var("stdin_0", 8));
                emu.state.set_shadow_memory(reg, 0x5000, sym);
            },
            |emu| {
                let reg = emu.state.register_space();
                let uniq = emu.state.unique_space();
                let ram = emu.state.ram_space();
                vec![
                    mk_op(
                        0,
                        PcodeOpcode::Copy,
                        Some(vn(reg, 0x5200, 16)),
                        vec![vn(reg, 0x5000, 16)],
                    ),
                    mk_op(
                        1,
                        PcodeOpcode::IntEqual,
                        Some(vn(uniq, 0x100, 1)),
                        vec![vn(reg, 0x5200, 1), cnst(0x41, 1)],
                    ),
                    mk_op(
                        2,
                        PcodeOpcode::CBranch,
                        None,
                        vec![vn(ram, 0x2000, 8), vn(uniq, 0x100, 1)],
                    ),
                ]
            },
        );

        assert_eq!(jit.sym_events.len(), 1);
        assert_eq!(interp.sym_events.len(), 1);
        let j_expr = jit
            .solver
            .nodes()
            .get(&jit.sym_events[0].condition_node.expect("jit cond"))
            .expect("jit solver node");
        let i_expr = interp
            .solver
            .nodes()
            .get(&interp.sym_events[0].condition_node.expect("interp cond"))
            .expect("interp solver node");

        let mentions_stdin = |expr: &SymExpr| {
            let mut hit = false;
            expr.visit_preorder(&mut |e| {
                if let SymExpr::Var { name, .. } = e {
                    hit |= name == "stdin_0";
                }
            });
            hit
        };
        assert!(mentions_stdin(j_expr), "JIT lost symbolic dep: {j_expr:?}");
        assert!(
            mentions_stdin(i_expr),
            "interp lost symbolic dep: {i_expr:?}"
        );
    }

    #[test]
    fn narrow_and_wide_cast_match_between_jit_and_interpreter() {
        for width in [8u32, 16] {
            let (mut jit, mut interp) = run_both(
                ShadowMode::Symbolic,
                |emu| {
                    let reg = emu.state.register_space();
                    let bytes: Vec<u8> = (0..width as usize).map(|i| (0x60 + i) as u8).collect();
                    emu.state.write_space(reg, 0x5000, &bytes).expect("src");
                    let sym = emu.solver.register_node(SymExpr::new_var("cast_src", 8));
                    emu.state.set_shadow_memory(reg, 0x5000, sym);
                },
                |emu| {
                    let reg = emu.state.register_space();
                    vec![mk_op(
                        0,
                        PcodeOpcode::Cast,
                        Some(vn(reg, 0x5200, width)),
                        vec![vn(reg, 0x5000, width)],
                    )]
                },
            );
            let j_reg = jit.state.register_space();
            let i_reg = interp.state.register_space();
            let j_state = read_span_state(&mut jit, j_reg, 0x5200, width as usize);
            let i_state = read_span_state(&mut interp, i_reg, 0x5200, width as usize);
            assert_eq!(j_state, i_state, "CAST width={width}");
            assert!(j_state[0].1.is_some());
        }
    }

    #[test]
    fn overlapping_wide_copy_preserves_taint_set_union_semantics() {
        let (mut jit, mut interp) = run_both(
            ShadowMode::Taint,
            |emu| {
                let reg = emu.state.register_space();
                let bytes: Vec<u8> = (0..16).map(|i| (0x80 + i) as u8).collect();
                emu.state.write_space(reg, 0x5100, &bytes).expect("seed");
                let s0 = emu.taint.add_source(TaintSource {
                    label: "src_a".into(),
                    pc: 0x1000,
                    addr: 0,
                    len: 1,
                });
                let s1 = emu.taint.add_source(TaintSource {
                    label: "src_b".into(),
                    pc: 0x1000,
                    addr: 15,
                    len: 1,
                });
                emu.state.set_shadow_memory(reg, 0x5100, s0);
                emu.state.set_shadow_memory(reg, 0x510F, s1);
            },
            |emu| {
                let reg = emu.state.register_space();
                vec![mk_op(
                    0,
                    PcodeOpcode::Copy,
                    Some(vn(reg, 0x5104, 16)),
                    vec![vn(reg, 0x5100, 16)],
                )]
            },
        );

        let j_reg = jit.state.register_space();
        let i_reg = interp.state.register_space();
        let j_state = read_taint_span(&mut jit, j_reg, 0x5104, 16);
        let i_state = read_taint_span(&mut interp, i_reg, 0x5104, 16);
        assert_eq!(j_state, i_state);
        assert_eq!(j_state[0].1, vec!["src_a".to_string(), "src_b".to_string()]);
    }

    #[test]
    fn copy_wider_than_shadow_cap_reports_truncation_explicitly() {
        for mode in [ShadowMode::Symbolic, ShadowMode::Taint] {
            let (mut jit, mut interp) = run_both(
                mode,
                |emu| {
                    let reg = emu.state.register_space();
                    let bytes: Vec<u8> = (0..128).map(|i| i as u8).collect();
                    emu.state.write_space(reg, 0x5000, &bytes).expect("src");
                    let sh = match mode {
                        ShadowMode::Symbolic => {
                            emu.solver.register_node(SymExpr::new_var("wide_128", 8))
                        }
                        ShadowMode::Taint => emu.taint.add_source(TaintSource {
                            label: "wide_taint".into(),
                            pc: 0x1000,
                            addr: 0,
                            len: 1,
                        }),
                        ShadowMode::Off => unreachable!(),
                    };
                    emu.state.set_shadow_memory(reg, 0x5000, sh);
                    emu.state.set_shadow_memory(reg, 0x5000 + 80, sh);
                },
                |emu| {
                    let reg = emu.state.register_space();
                    vec![mk_op(
                        0,
                        PcodeOpcode::Copy,
                        Some(vn(reg, 0x5200, 128)),
                        vec![vn(reg, 0x5000, 128)],
                    )]
                },
            );

            let j_reg = jit.state.register_space();
            let i_reg = interp.state.register_space();
            match mode {
                ShadowMode::Symbolic => {
                    let j_state = read_span_state(&mut jit, j_reg, 0x5200, 128);
                    let i_state = read_span_state(&mut interp, i_reg, 0x5200, 128);
                    assert_eq!(j_state, i_state);
                    assert!(j_state[0].1.is_some());
                    assert!(j_state[64..].iter().all(|(_, sh)| sh.is_none()));
                }
                ShadowMode::Taint => {
                    let j_state = read_taint_span(&mut jit, j_reg, 0x5200, 128);
                    let i_state = read_taint_span(&mut interp, i_reg, 0x5200, 128);
                    assert_eq!(j_state, i_state);
                    assert_eq!(j_state[0].1, vec!["wide_taint".to_string()]);
                    assert!(j_state[64..].iter().all(|(_, sh)| sh.is_empty()));
                }
                ShadowMode::Off => unreachable!(),
            }
            assert!(jit.metrics.shadow_width_truncations > 0);
            assert_eq!(
                jit.metrics.shadow_width_truncations,
                interp.metrics.shadow_width_truncations
            );
        }
    }

    #[test]
    fn unique_flush_before_wide_copy_preserves_narrow_symbolic_shadow() {
        let (mut jit, mut interp) = run_both(
            ShadowMode::Symbolic,
            |emu| {
                let reg = emu.state.register_space();
                emu.state
                    .write_space(reg, 0x10, &0x1122_3344_5566_7788_u64.to_le_bytes())
                    .expect("reg");
                let sym = emu.solver.register_node(SymExpr::new_var("uniq_sym", 8));
                emu.state.set_shadow_memory(reg, 0x10, sym);
            },
            |emu| {
                let reg = emu.state.register_space();
                let uniq = emu.state.unique_space();
                vec![
                    mk_op(
                        0,
                        PcodeOpcode::Copy,
                        Some(vn(uniq, 0x40, 8)),
                        vec![vn(reg, 0x10, 8)],
                    ),
                    mk_op(
                        1,
                        PcodeOpcode::Copy,
                        Some(vn(reg, 0x5200, 16)),
                        vec![vn(uniq, 0x40, 16)],
                    ),
                ]
            },
        );

        let j_reg = jit.state.register_space();
        let i_reg = interp.state.register_space();
        let j_state = read_span_state(&mut jit, j_reg, 0x5200, 16);
        let i_state = read_span_state(&mut interp, i_reg, 0x5200, 16);
        assert_eq!(j_state, i_state);
        assert!(j_state[0].1.is_some());
    }

    #[test]
    fn zext_and_sext_shadow_parity_across_narrow_wide_inplace_and_constant() {
        for opcode in [PcodeOpcode::IntZExt, PcodeOpcode::IntSExt] {
            // 1. Narrow extension from tainted register and unique temporary to 8-byte register,
            //    in-place extension on RAX, constant overwrite of tainted dst, and wide 16-byte extension.
            let (mut jit, mut interp) = run_both(
                ShadowMode::Symbolic,
                |emu| {
                    let reg = emu.state.register_space();
                    let uniq = emu.state.unique_space();
                    emu.state
                        .write_space(reg, 0x0, &0x80_u64.to_le_bytes())
                        .expect("rax");
                    emu.state
                        .write_space(reg, 0x10, &0xff_u64.to_le_bytes())
                        .expect("rdx");
                    emu.state
                        .write_space(uniq, 0x40, &0xfe_u32.to_le_bytes())
                        .expect("u40");
                    emu.state
                        .write_space(reg, 0x20, &0x1111_2222_3333_4444_u64.to_le_bytes())
                        .expect("r8");

                    let sym_rax = emu.solver.register_node(SymExpr::new_var("sym_rax", 32));
                    let sym_rdx = emu.solver.register_node(SymExpr::new_var("sym_rdx", 32));
                    let sym_uniq = emu.solver.register_node(SymExpr::new_var("sym_uniq", 32));
                    let sym_stale = emu.solver.register_node(SymExpr::new_var("stale_dst", 64));

                    emu.state.set_shadow_memory(reg, 0x0, sym_rax);
                    emu.state.set_shadow_memory(reg, 0x10, sym_rdx);
                    emu.state.set_shadow_memory(uniq, 0x40, sym_uniq);
                    for i in 0..8 {
                        emu.state.set_shadow_memory(reg, 0x20 + i, sym_stale);
                    }
                },
                |emu| {
                    let reg = emu.state.register_space();
                    let uniq = emu.state.unique_space();
                    vec![
                        // Narrow reg -> reg (RDX:4 -> RBX:8)
                        mk_op(0, opcode, Some(vn(reg, 0x18, 8)), vec![vn(reg, 0x10, 4)]),
                        // Narrow unique -> reg (u40:4 -> RCX:8)
                        mk_op(1, opcode, Some(vn(reg, 0x8, 8)), vec![vn(uniq, 0x40, 4)]),
                        // In-place reg -> reg (EAX:4 -> RAX:8)
                        mk_op(2, opcode, Some(vn(reg, 0x0, 8)), vec![vn(reg, 0x0, 4)]),
                        // Constant input must clear stale shadow on R8:8
                        mk_op(3, opcode, Some(vn(reg, 0x20, 8)), vec![cnst(7, 4)]),
                        // Wide non-mirrored reg -> reg (RBX:8 -> XMM0:16)
                        mk_op(4, opcode, Some(vn(reg, 0x1200, 16)), vec![vn(reg, 0x18, 8)]),
                    ]
                },
            );

            let j_reg = jit.state.register_space();
            let i_reg = interp.state.register_space();
            for (off, len, should_be_tainted) in [
                (0x18u64, 8usize, true),
                (0x8, 8, true),
                (0x0, 8, true),
                (0x20, 8, false),
                (0x1200, 16, true),
            ] {
                let j_state = read_span_state(&mut jit, j_reg, off, len);
                let i_state = read_span_state(&mut interp, i_reg, off, len);
                assert_eq!(
                    j_state, i_state,
                    "JIT/interp mismatch for {opcode:?} at offset {off:#x}"
                );
                if should_be_tainted {
                    assert!(
                        j_state.iter().all(|(_, sh)| sh.is_some()),
                        "{opcode:?} should propagate shadow to all {len} bytes at {off:#x}: {j_state:?}"
                    );
                } else {
                    assert!(
                        j_state.iter().all(|(_, sh)| sh.is_none()),
                        "{opcode:?} constant overwrite must clear all {len} bytes at {off:#x}: {j_state:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn ops_without_symbolic_callback_clear_stale_unique_and_register_shadow() {
        let (mut jit, mut interp) = run_both(
            ShadowMode::Symbolic,
            |emu| {
                let reg = emu.state.register_space();
                let uniq = emu.state.unique_space();
                emu.state
                    .write_space(reg, 0x0, &3_u64.to_le_bytes())
                    .expect("rax");
                emu.state
                    .write_space(reg, 0x10, &10_u64.to_le_bytes())
                    .expect("rdx");
                emu.state
                    .write_space(uniq, 0x80, &0x1122_3344_5566_7788_u64.to_le_bytes())
                    .expect("u80");
                emu.state
                    .write_space(uniq, 0x100, &0x99aa_bbcc_ddee_ff00_u64.to_le_bytes())
                    .expect("u100");
                emu.state
                    .write_space(reg, 0x18, &0x5555_6666_7777_8888_u64.to_le_bytes())
                    .expect("rbx");

                // Pre-populate stale symbolic nodes on unique temporaries and RBX.
                let stale_u80 = emu.solver.register_node(SymExpr::new_var("stale_u80", 8));
                let stale_u100 = emu.solver.register_node(SymExpr::new_var("stale_u100", 8));
                let stale_rbx = emu.solver.register_node(SymExpr::new_var("stale_rbx", 8));
                for i in 0..8 {
                    emu.state.set_shadow_memory(uniq, 0x80 + i, stale_u80);
                    emu.state.set_shadow_memory(uniq, 0x100 + i, stale_u100);
                    emu.state.set_shadow_memory(reg, 0x18 + i, stale_rbx);
                }
            },
            |emu| {
                let reg = emu.state.register_space();
                let uniq = emu.state.unique_space();
                vec![
                    // Issue #1598 repro shape:
                    // 1) An op without a symbolic model (IntLeft) writes tainted unique u80.
                    mk_op(
                        0,
                        PcodeOpcode::IntLeft,
                        Some(vn(uniq, 0x80, 8)),
                        vec![vn(reg, 0x0, 8), cnst(1, 4)],
                    ),
                    // 2) Copy narrow 8B and wide 16B from u80 -> must NOT pick up stale_u80.
                    mk_op(
                        1,
                        PcodeOpcode::Copy,
                        Some(vn(reg, 0x8, 8)),
                        vec![vn(uniq, 0x80, 8)],
                    ),
                    mk_op(
                        2,
                        PcodeOpcode::Copy,
                        Some(vn(reg, 0x5200, 16)),
                        vec![vn(uniq, 0x80, 16)],
                    ),
                    // 3) Concrete IntZExt into stale unique u100, then wide 16B copy to XMM1.
                    mk_op(
                        3,
                        PcodeOpcode::IntZExt,
                        Some(vn(uniq, 0x100, 8)),
                        vec![cnst(42, 4)],
                    ),
                    mk_op(
                        4,
                        PcodeOpcode::Copy,
                        Some(vn(reg, 0x5220, 16)),
                        vec![vn(uniq, 0x100, 16)],
                    ),
                    // 4) SubPiece into stale RBX -> must clear RBX shadow.
                    mk_op(
                        5,
                        PcodeOpcode::SubPiece,
                        Some(vn(reg, 0x18, 4)),
                        vec![vn(reg, 0x10, 8), cnst(0, 4)],
                    ),
                ]
            },
        );

        let j_reg = jit.state.register_space();
        let i_reg = interp.state.register_space();
        for (off, len) in [(0x8u64, 8usize), (0x5200, 16), (0x5220, 16), (0x18, 4)] {
            let j_state = read_span_state(&mut jit, j_reg, off, len);
            let i_state = read_span_state(&mut interp, i_reg, off, len);
            assert_eq!(j_state, i_state, "mismatch at {off:#x}");
            assert!(
                j_state.iter().all(|(_, sh)| sh.is_none()),
                "stale shadow leaked at {off:#x}: {j_state:?}"
            );
        }
    }

    #[test]
    fn bool_ptrsub_and_float_unary_shadow_parity() {
        let (mut jit, mut interp) = run_both(
            ShadowMode::Symbolic,
            |emu| {
                let reg = emu.state.register_space();
                emu.state
                    .write_space(reg, 0x0, &1_u64.to_le_bytes())
                    .expect("rax");
                emu.state
                    .write_space(reg, 0x10, &0x4000_u64.to_le_bytes())
                    .expect("rdx");
                emu.state
                    .write_space(reg, 0x18, &1.5_f64.to_bits().to_le_bytes())
                    .expect("rbx");

                let sym_a = emu.solver.register_node(SymExpr::new_var("sym_bool", 8));
                let sym_p = emu.solver.register_node(SymExpr::new_var("sym_ptr", 64));
                let sym_f = emu.solver.register_node(SymExpr::new_var("sym_f", 64));
                emu.state.set_shadow_memory(reg, 0x0, sym_a);
                emu.state.set_shadow_memory(reg, 0x10, sym_p);
                emu.state.set_shadow_memory(reg, 0x18, sym_f);
            },
            |emu| {
                let reg = emu.state.register_space();
                vec![
                    mk_op(
                        0,
                        PcodeOpcode::BoolAnd,
                        Some(vn(reg, 0x8, 1)),
                        vec![vn(reg, 0x0, 1), cnst(1, 1)],
                    ),
                    mk_op(
                        1,
                        PcodeOpcode::PtrSub,
                        Some(vn(reg, 0x20, 8)),
                        vec![vn(reg, 0x10, 8), cnst(16, 8)],
                    ),
                    mk_op(
                        2,
                        PcodeOpcode::FloatNan,
                        Some(vn(reg, 0x28, 1)),
                        vec![vn(reg, 0x18, 8)],
                    ),
                    mk_op(
                        3,
                        PcodeOpcode::FloatTrunc,
                        Some(vn(reg, 0x30, 8)),
                        vec![vn(reg, 0x18, 8)],
                    ),
                ]
            },
        );

        let j_reg = jit.state.register_space();
        let i_reg = interp.state.register_space();
        for (off, len) in [(0x8u64, 1usize), (0x20, 8), (0x28, 1), (0x30, 8)] {
            let j_state = read_span_state(&mut jit, j_reg, off, len);
            let i_state = read_span_state(&mut interp, i_reg, off, len);
            assert_eq!(j_state, i_state, "parity mismatch at {off:#x}");
            assert!(
                j_state.iter().all(|(_, sh)| sh.is_some()),
                "expected symbolic node at {off:#x}: {j_state:?}"
            );
        }
    }
}
