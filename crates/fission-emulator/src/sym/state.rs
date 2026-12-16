use crate::core::{Emulator, GuestFault};
use crate::pcode::state::MachineState;
use anyhow::{Result, bail};
use fission_solver::SymExpr;
use std::any::Any;
use std::collections::BTreeMap;
use std::sync::Arc;

/// Schema version for [`ConcolicPathState`] checkpoints.
pub const CONCOLIC_PATH_STATE_VERSION: u32 = 1;

pub(crate) type InsnCheckpoint = Vec<(u64, u32, [u8; 8], [Option<u32>; 8])>;

/// Every piece of guest-visible mutable state the [`Emulator`] holds outside
/// [`MachineState`]: the simulated files, stdin, allocator cursor, TLS bases,
/// signals, clocks, exit/fault state, the interpreter's bookkeeping and the
/// OS layer's private state ([`crate::os::OsEnvironment::capture_concolic_state`]).
///
/// This is the one list of those fields. [`ConcolicPathState`] pairs it with
/// a [`MachineState`] clone; a TTD snapshot pairs it with the page map and
/// the recorder's memory deltas. A field added to the `Emulator` is added
/// here once, and both consumers have it.
#[derive(Clone)]
pub struct GuestRuntimeState {
    pub step_index: u64,
    pub pc: u64,
    pub pc_override: Option<u64>,
    pub vfs: crate::os::vfs::SimVFS,
    pub stdin_buffer: Option<Vec<u8>>,
    pub heap_cursor: u64,
    /// [`Emulator::scratch_bytes`]'s page and cursor. The page is guest
    /// memory, restored with `machine_state`; the cursor has to match it.
    pub(crate) scratch: Option<(u64, u64)>,
    /// [`Emulator::errno_address`]'s cell. The cell is guest heap, restored
    /// with `machine_state`; the address has to match it.
    pub(crate) errno_cell: Option<u64>,
    /// The standard-stream block of `LinuxStdio`; guest heap, restored with
    /// `machine_state`.
    pub(crate) stdio_block: Option<u64>,
    /// [`Emulator::call_stack`].
    pub(crate) call_stack: crate::call_stack::CallStack,
    pub image_info: Option<crate::os::linux::image_info::ImageInfo>,
    pub pe_image_info: Option<crate::os::windows::image_info::PeImageInfo>,
    pub fs_base: u64,
    pub gs_base: u64,
    pub clear_child_tid: u64,
    pub current_tid: u64,
    pub signals: crate::os::linux::signal::SignalState,
    pub win_last_error: u32,
    pub cortex_m: crate::arch::cortex_m::CortexMState,
    pub tick_count: u64,
    pub tsc_reads: u64,
    pub exit_code: Option<u32>,
    pub exit_signal: Option<i32>,
    pub last_fault: Option<GuestFault>,
    pub(crate) memory_fault: Option<String>,
    pub(crate) memory_fault_guest: Option<GuestFault>,
    pub callother_result: u64,
    pub halt_requested: bool,
    pub(crate) task_switch_requested: bool,
    pub pcode_budget_pc: Option<u64>,
    pub pcode_ops: u64,
    pub(crate) insn_checkpoint: InsnCheckpoint,
    pub(crate) blocked_syscall_events: BTreeMap<u64, u64>,
    /// The ISA mode the decoder lifts in (ARM/Thumb), a fact the guest changes.
    pub(crate) decode_context: Option<fission_sleigh::runtime::PackedContextOverride>,
    /// Flowing SLEIGH context carried from the last executed instruction.
    pub(crate) flowing_context: Option<fission_sleigh::runtime::PackedContextOverride>,
    /// Address-targeted decode-time `globalset` overrides derived from decoded
    /// instructions. A TTD seek replays from a point whose decode context
    /// included these, so they travel with the runtime state.
    pub(crate) context_commit_overrides:
        BTreeMap<u64, fission_sleigh::runtime::PackedContextOverride>,
    /// [`Emulator::host_stdin_consumed`] and [`Emulator::host_stdin_outcomes`]:
    /// where the guest was in the host stdin stream. Not restored here (a
    /// concolic path owns no stream); a TTD seek sets them and replays the log.
    pub(crate) host_stdin_consumed: u64,
    pub(crate) host_stdin_outcomes: u64,
    /// How much of `MAX_SYMBOLIC_STDIN_BYTES` the guest's reads have marked
    /// symbolic. A replay marks the same bytes again, so a count that was
    /// not rewound would exhaust the budget early and the replay would leave
    /// bytes concrete that the straight run made symbolic.
    pub(crate) symbolic_stdin_bytes: usize,
    os_state: Option<Arc<dyn Any + Send + Sync>>,
}

impl std::fmt::Debug for GuestRuntimeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestRuntimeState")
            .field("step_index", &self.step_index)
            .field("pc", &self.pc)
            .field("heap_cursor", &self.heap_cursor)
            .field("fs_base", &self.fs_base)
            .field("gs_base", &self.gs_base)
            .field("tick_count", &self.tick_count)
            .field("tsc_reads", &self.tsc_reads)
            .field("win_last_error", &self.win_last_error)
            .field("exit_code", &self.exit_code)
            .field("exit_signal", &self.exit_signal)
            .field("halt_requested", &self.halt_requested)
            .field("has_stdin", &self.stdin_buffer.is_some())
            .field("has_os_state", &self.os_state.is_some())
            .finish()
    }
}

impl GuestRuntimeState {
    /// Capture every runtime field of `emu` (see the type's docs), stdin
    /// included.
    pub(crate) fn capture(emu: &Emulator) -> Result<Self> {
        Self::capture_with(emu, emu.stdin_buffer.clone())
    }

    /// [`Self::capture`] with the stdin buffer supplied by the caller: a TTD
    /// snapshot shares an unchanged buffer with the one before it instead of
    /// deep-copying it every snapshot.
    pub(crate) fn capture_with(emu: &Emulator, stdin_buffer: Option<Vec<u8>>) -> Result<Self> {
        let os_state = emu.os.capture_concolic_state()?;
        Ok(Self {
            step_index: emu.inst_count,
            pc: emu.pc,
            pc_override: emu.pc_override,
            vfs: emu.vfs.clone(),
            stdin_buffer,
            heap_cursor: emu.heap_cursor,
            scratch: emu.scratch,
            errno_cell: emu.errno_cell,
            stdio_block: emu.stdio_block,
            call_stack: emu.call_stack.clone(),
            image_info: emu.image_info.clone(),
            pe_image_info: emu.pe_image_info.clone(),
            fs_base: emu.fs_base,
            gs_base: emu.gs_base,
            clear_child_tid: emu.clear_child_tid,
            current_tid: emu.current_tid,
            signals: emu.signals.clone(),
            win_last_error: emu.win_last_error,
            cortex_m: emu.cortex_m,
            tick_count: emu.tick_count,
            tsc_reads: emu.tsc_reads,
            exit_code: emu.exit_code,
            exit_signal: emu.exit_signal,
            last_fault: emu.last_fault,
            memory_fault: emu.memory_fault.clone(),
            memory_fault_guest: emu.memory_fault_guest,
            callother_result: emu.callother_result,
            halt_requested: emu.halt_requested,
            task_switch_requested: emu.task_switch_requested,
            pcode_budget_pc: emu.pcode_budget_pc,
            pcode_ops: emu.pcode_ops,
            insn_checkpoint: emu.insn_checkpoint.clone(),
            blocked_syscall_events: emu.blocked_syscall_events.clone(),
            decode_context: emu.decode_context,
            flowing_context: emu.flowing_context,
            context_commit_overrides: emu.context_commit_overrides.clone(),
            host_stdin_consumed: emu.host_stdin_consumed,
            host_stdin_outcomes: emu.host_stdin_outcomes,
            symbolic_stdin_bytes: emu.symbolic_stdin_bytes,
            os_state,
        })
    }

    /// A rough count of the heap this state holds *besides* the VFS buffers
    /// (which the TTD budget counts by identity): the per-snapshot clones of
    /// the OS layer's state, the image info, signals, instruction checkpoint
    /// and blocked-syscall tables. An estimate.
    pub(crate) fn approx_unshared_bytes(&self, emu: &Emulator) -> usize {
        std::mem::size_of::<Self>()
            + self
                .os_state
                .as_deref()
                .map_or(0, |state| emu.os.concolic_state_bytes(state))
            + self.insn_checkpoint.len()
                * std::mem::size_of::<(u64, u32, [u8; 8], [Option<u32>; 8])>()
            + self.blocked_syscall_events.len() * 48
            + self.context_commit_overrides.len() * 48
            + self.call_stack.approx_bytes()
            + self.image_info.as_ref().map_or(0, |_| {
                std::mem::size_of::<crate::os::linux::image_info::ImageInfo>() + 256
            })
            + self.pe_image_info.as_ref().map_or(0, |_| {
                std::mem::size_of::<crate::os::windows::image_info::PeImageInfo>() + 256
            })
    }

    /// Every captured field as deterministic text, for tests that compare two
    /// machines. It destructures the struct without `..`, so a field added
    /// here and not printed does not compile. The OS layer's private state
    /// is printed by the environment `emu` runs on
    /// ([`crate::os::OsEnvironment::describe_concolic_state`]).
    #[doc(hidden)]
    pub fn fingerprint(&self, emu: &Emulator) -> String {
        let Self {
            step_index,
            pc,
            pc_override,
            vfs,
            stdin_buffer,
            heap_cursor,
            scratch,
            errno_cell,
            stdio_block,
            call_stack,
            image_info,
            pe_image_info,
            fs_base,
            gs_base,
            clear_child_tid,
            current_tid,
            signals,
            win_last_error,
            cortex_m,
            tick_count,
            tsc_reads,
            exit_code,
            exit_signal,
            last_fault,
            memory_fault,
            memory_fault_guest,
            callother_result,
            halt_requested,
            task_switch_requested,
            pcode_budget_pc,
            pcode_ops,
            insn_checkpoint,
            blocked_syscall_events,
            decode_context,
            flowing_context,
            context_commit_overrides,
            host_stdin_consumed,
            host_stdin_outcomes,
            symbolic_stdin_bytes,
            os_state,
        } = self;
        let mut files: Vec<_> = vfs.files.iter().collect();
        files.sort_by_key(|(fd, _)| **fd);
        let mut seeds: Vec<_> = vfs.path_seeds.iter().collect();
        seeds.sort_by_key(|(name, _)| name.as_str());
        let mut aliases: Vec<_> = vfs.host_aliases.iter().collect();
        aliases.sort();
        format!(
            "step={step_index} pc={pc:#x} pc_override={pc_override:x?} \
             vfs.next_fd={} vfs.files={files:?} vfs.seeds={seeds:?} vfs.aliases={aliases:?} \
             stdin={stdin_buffer:?} heap_cursor={heap_cursor:#x} scratch={scratch:x?} errno_cell={errno_cell:x?} stdio_block={stdio_block:x?} call_stack={call_stack:x?} \
             image={image_info:?} pe_image={pe_image_info:?} fs={fs_base:#x} gs={gs_base:#x} \
             clear_child_tid={clear_child_tid:#x} tid={current_tid} signals={signals:?} \
             last_error={win_last_error} cortex_m={cortex_m:?} ticks={tick_count} tsc={tsc_reads} \
             exit={exit_code:?} exit_signal={exit_signal:?} fault={last_fault:?} \
             memory_fault={memory_fault:?}/{memory_fault_guest:?} callother={callother_result:#x} \
             halt={halt_requested} task_switch={task_switch_requested} \
             budget_pc={pcode_budget_pc:x?} pcode_ops={pcode_ops} insn_checkpoint={insn_checkpoint:?} \
             blocked={blocked_syscall_events:?} decode={decode_context:?} \
             flowing={flowing_context:?} context_commits={context_commit_overrides:?} \
             host_stdin={host_stdin_consumed}+{host_stdin_outcomes} symbolic_stdin={symbolic_stdin_bytes} os_state={}",
            vfs.next_fd,
            match os_state {
                Some(state) => emu.os.describe_concolic_state(state.as_ref()),
                None => "none".to_string(),
            }
        )
    }

    /// Put every captured field back into `emu`. The OS layer is validated and
    /// restored first, so a snapshot it cannot honour fails before anything
    /// else moves.
    pub(crate) fn restore(&self, emu: &mut Emulator) -> Result<()> {
        emu.os.restore_concolic_state(self.os_state.as_deref())?;
        emu.vfs.restore_from(&self.vfs);
        emu.inst_count = self.step_index;
        emu.pc = self.pc;
        emu.pc_override = self.pc_override;
        emu.stdin_buffer = self.stdin_buffer.clone();
        emu.heap_cursor = self.heap_cursor;
        emu.scratch = self.scratch;
        emu.errno_cell = self.errno_cell;
        emu.stdio_block = self.stdio_block;
        emu.call_stack = self.call_stack.clone();
        emu.image_info = self.image_info.clone();
        emu.pe_image_info = self.pe_image_info.clone();
        emu.fs_base = self.fs_base;
        emu.gs_base = self.gs_base;
        emu.clear_child_tid = self.clear_child_tid;
        emu.current_tid = self.current_tid;
        emu.signals = self.signals.clone();
        emu.win_last_error = self.win_last_error;
        emu.cortex_m = self.cortex_m;
        emu.tick_count = self.tick_count;
        emu.tsc_reads = self.tsc_reads;
        emu.exit_code = self.exit_code;
        emu.exit_signal = self.exit_signal;
        emu.last_fault = self.last_fault;
        emu.memory_fault = self.memory_fault.clone();
        emu.memory_fault_guest = self.memory_fault_guest;
        emu.callother_result = self.callother_result;
        emu.halt_requested = self.halt_requested;
        emu.task_switch_requested = self.task_switch_requested;
        emu.pcode_budget_pc = self.pcode_budget_pc;
        emu.pcode_ops = self.pcode_ops;
        emu.insn_checkpoint = self.insn_checkpoint.clone();
        emu.blocked_syscall_events = self.blocked_syscall_events.clone();
        emu.decode_context = self.decode_context;
        emu.flowing_context = self.flowing_context;
        emu.context_commit_overrides = self.context_commit_overrides.clone();
        emu.symbolic_stdin_bytes = self.symbolic_stdin_bytes;
        Ok(())
    }
}

/// Canonical versioned snapshot of all guest-visible mutable state for one
/// concolic execution path.
///
/// Captures both `MachineState` (registers, RAM, mappings, per-byte shadows)
/// and the guest-visible OS/process/execution state held outside
/// `MachineState` ([`GuestRuntimeState`], reachable through `Deref`), while
/// leaving global exploration telemetry and analysis budgets (`metrics`,
/// `solver`, `ttd`, `trace`, `max_inst`, `snapshots`, `observers`) on the host
/// `Emulator`.
#[derive(Clone)]
pub struct ConcolicPathState {
    pub version: u32,
    pub machine_state: MachineState,
    runtime: GuestRuntimeState,
}

impl std::ops::Deref for ConcolicPathState {
    type Target = GuestRuntimeState;
    fn deref(&self) -> &GuestRuntimeState {
        &self.runtime
    }
}

impl std::ops::DerefMut for ConcolicPathState {
    fn deref_mut(&mut self) -> &mut GuestRuntimeState {
        &mut self.runtime
    }
}

impl std::fmt::Debug for ConcolicPathState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConcolicPathState")
            .field("version", &self.version)
            .field("runtime", &self.runtime)
            .finish()
    }
}

impl ConcolicPathState {
    /// Capture a complete, isolated checkpoint of all guest-visible state from `emu`.
    pub fn capture(emu: &Emulator) -> Result<Self> {
        let runtime = GuestRuntimeState::capture(emu)?;
        let mut machine_state = emu.state.clone();
        machine_state.trace_mem_reads.clear();
        machine_state.trace_mem_writes.clear();
        machine_state.trace_shadow_writes.clear();
        Ok(Self {
            version: CONCOLIC_PATH_STATE_VERSION,
            machine_state,
            runtime,
        })
    }

    /// Restore all captured guest-visible state into `emu` and flush the
    /// decoded block cache so sibling memory versions cannot execute stale blocks.
    pub fn restore(&self, emu: &mut Emulator) -> Result<()> {
        self.restore_with(emu, Translations::Flush)
    }

    /// [`Self::restore`] for a caller that restores this *same* checkpoint
    /// over and over (a fuzzer, a sweep of calls from one baseline).
    ///
    /// The decoded block cache is kept, except blocks the restored image may
    /// not back: those on executable pages the run since the last restore
    /// wrote to, and those on pages first decoded since then that are not
    /// executable in this checkpoint's page map. Flushing everything instead
    /// made every run re-decode its whole path. Only sound when every run
    /// since the cache was last flushed started from this checkpoint: blocks
    /// decoded from another image's bytes would survive.
    pub fn restore_keeping_translations(&self, emu: &mut Emulator) -> Result<()> {
        self.restore_with(emu, Translations::KeepUnchanged)
    }

    fn restore_with(&self, emu: &mut Emulator, translations: Translations) -> Result<()> {
        if self.version != CONCOLIC_PATH_STATE_VERSION {
            bail!(
                "unsupported ConcolicPathState version {} (expected {})",
                self.version,
                CONCOLIC_PATH_STATE_VERSION
            );
        }
        // Validate and restore OS-owned state first so an unsupported or
        // mismatched OS snapshot fails before mutating the emulator.
        let decode_context_changes = emu.decode_context != self.runtime.decode_context
            || emu.flowing_context != self.runtime.flowing_context
            || emu.context_commit_overrides != self.runtime.context_commit_overrides;
        self.runtime.restore(emu)?;

        match translations {
            Translations::Flush => {
                let hooks = std::mem::take(&mut emu.state.hooks);
                emu.state = self.machine_state.clone();
                emu.state.hooks = hooks;
            }
            // The same checkpoint again and again: reuse the buffers.
            Translations::KeepUnchanged => {
                emu.state.restore_from(&self.machine_state);
            }
        }
        emu.state.normalize_host_reg_file();

        match translations {
            // Invalidate cached decoded TBs and bump the cache epoch because restored RAM
            // can contain code bytes different from the previous sibling's run.
            Translations::Flush => emu.block_cache.flush_all(),
            Translations::KeepUnchanged => {
                // The cache is keyed by address, and the same address decodes
                // to other instructions in the other ISA mode (as
                // `commit_isa_mode` flushes on a change).
                if decode_context_changes {
                    emu.block_cache.flush_all();
                }
                let page_map = &emu.state.page_map;
                emu.block_cache.drop_blocks_for_restore(|page| {
                    page_map
                        .check_access(page, crate::pcode::page_map::AccessKind::Execute)
                        .is_ok()
                });
            }
        }
        Ok(())
    }
}

/// What a restore does with the decoded block cache.
#[derive(Clone, Copy)]
enum Translations {
    Flush,
    KeepUnchanged,
}

/// A concolic execution state.
///
/// Tracks the path constraints alongside the versioned [`ConcolicPathState`]
/// snapshot of both `MachineState` and guest-visible OS/process state.
#[derive(Clone)]
pub struct SimState {
    /// The TTD step index this state is currently at.
    pub step_index: u64,
    /// The current Program Counter (PC) of this state.
    pub pc: u64,
    /// Constraints accumulated along this specific execution path.
    pub history: SimStateHistory,
    /// Copy-on-Write memory context.
    pub machine_state: MachineState,
    /// Virtual File System snapshot.
    pub vfs: Option<crate::os::vfs::SimVFS>,
    /// Mock standard input buffer snapshot.
    pub stdin_buffer: Option<Vec<u8>>,
    /// Full versioned guest/OS path-state snapshot when captured from an `Emulator`.
    pub path_state: Option<ConcolicPathState>,
}

impl std::fmt::Debug for SimState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SimState")
            .field("step_index", &self.step_index)
            .field("pc", &self.pc)
            .field("history", &self.history)
            .field("has_path_state", &self.path_state.is_some())
            .finish()
    }
}

#[derive(Debug, Clone, Default)]
pub struct SimStateHistory {
    /// The list of branch constraints that were taken to reach this state.
    pub constraints: Vec<SymExpr>,
}

impl SimState {
    pub fn new(step_index: u64, pc: u64, machine_state: MachineState) -> Self {
        Self {
            step_index,
            pc,
            history: SimStateHistory::default(),
            machine_state,
            vfs: None,
            stdin_buffer: None,
            path_state: None,
        }
    }

    /// Capture a full `SimState` snapshot from `emu`, including all guest-visible
    /// OS, allocator, clock, TLS, signal, and exit metadata.
    pub fn capture_from_emulator(emu: &Emulator) -> Result<Self> {
        let path_state = ConcolicPathState::capture(emu)?;
        Ok(Self {
            step_index: path_state.step_index,
            pc: path_state.pc,
            history: SimStateHistory::default(),
            machine_state: path_state.machine_state.clone(),
            vfs: Some(path_state.vfs.clone()),
            stdin_buffer: path_state.stdin_buffer.clone(),
            path_state: Some(path_state),
        })
    }

    /// Restore this state into `emu`, flushing the decoded block cache and resetting
    /// all path-local fields (including `stdin_buffer = None`).
    pub fn restore_into(&self, emu: &mut Emulator) -> Result<()> {
        if let Some(ref ps) = self.path_state {
            ps.restore(emu)?;
            // Keep explicit top-level overrides in sync if a caller updated
            // `SimState::{pc, step_index, vfs}` directly. stdin is already
            // restored by `ConcolicPathState::restore`; the SimState stdin
            // setters update `path_state` too, so no second restore is needed.
            emu.pc = self.pc;
            emu.inst_count = self.step_index;
            if let Some(ref vfs) = self.vfs {
                emu.vfs = vfs.clone();
            }
            return Ok(());
        }

        // Legacy/manual `SimState::new(...)` path without a captured
        // `ConcolicPathState`: still validate OS snapshot capability, preserve
        // host hooks, flush stale cached blocks, honor `stdin_buffer = None`, and
        // clear stale fault/termination metadata from any prior sibling run.
        let _ = emu.os.capture_concolic_state()?;
        let hooks = std::mem::take(&mut emu.state.hooks);
        emu.state = self.machine_state.clone();
        emu.state.hooks = hooks;
        emu.state.normalize_host_reg_file();
        emu.block_cache.flush_all();

        emu.pc = self.pc;
        emu.inst_count = self.step_index;
        if let Some(ref vfs) = self.vfs {
            emu.vfs = vfs.clone();
        }
        emu.stdin_buffer = self.stdin_buffer.clone();
        emu.pc_override = None;
        emu.exit_code = None;
        emu.exit_signal = None;
        emu.last_fault = None;
        emu.memory_fault = None;
        emu.memory_fault_guest = None;
        emu.halt_requested = false;
        emu.task_switch_requested = false;
        emu.pcode_budget_pc = None;
        emu.insn_checkpoint.clear();
        emu.blocked_syscall_events.clear();
        Ok(())
    }

    /// Capture a forked sibling state from `emu` at `target_pc` with `constraint`.
    pub fn fork_from_emulator(
        &self,
        emu: &Emulator,
        constraint: SymExpr,
        target_pc: u64,
    ) -> Result<Self> {
        let mut path_state = ConcolicPathState::capture(emu)?;
        path_state.pc = target_pc;
        path_state.halt_requested = false;
        path_state.exit_code = None;
        path_state.exit_signal = None;

        let mut history = self.history.clone();
        history.constraints.push(constraint);

        Ok(Self {
            step_index: path_state.step_index,
            pc: target_pc,
            history,
            machine_state: path_state.machine_state.clone(),
            vfs: Some(path_state.vfs.clone()),
            stdin_buffer: path_state.stdin_buffer.clone(),
            path_state: Some(path_state),
        })
    }

    /// Keep the constraints that led here. A state that finished (exited, or
    /// stopped with no further symbolic branch) is rebuilt from the machine
    /// state, and without this its path would read as unconstrained.
    pub fn with_history(mut self, history: SimStateHistory) -> Self {
        self.history = history;
        self
    }

    pub fn with_environment(
        mut self,
        vfs: crate::os::vfs::SimVFS,
        stdin_buffer: Option<Vec<u8>>,
    ) -> Self {
        self.vfs = Some(vfs.clone());
        self.stdin_buffer = stdin_buffer.clone();
        if let Some(ref mut ps) = self.path_state {
            ps.vfs = vfs;
            ps.stdin_buffer = stdin_buffer;
        }
        self
    }

    pub fn with_constraint(
        &self,
        constraint: SymExpr,
        next_step: u64,
        next_pc: u64,
        machine_state: MachineState,
    ) -> Self {
        let mut new_state = self.clone(); // Clones history, vfs, stdin_buffer, path_state
        new_state.history.constraints.push(constraint);
        new_state.step_index = next_step;
        new_state.pc = next_pc;
        new_state.machine_state = machine_state.clone();
        if let Some(ref mut ps) = new_state.path_state {
            ps.step_index = next_step;
            ps.pc = next_pc;
            ps.machine_state = machine_state;
        }
        new_state
    }

    pub fn with_constraint_and_env(
        &self,
        constraint: SymExpr,
        next_step: u64,
        next_pc: u64,
        machine_state: MachineState,
        vfs: crate::os::vfs::SimVFS,
        stdin_buffer: Option<Vec<u8>>,
    ) -> Self {
        let mut new_state = self.with_constraint(constraint, next_step, next_pc, machine_state);
        new_state.vfs = Some(vfs.clone());
        new_state.stdin_buffer = stdin_buffer.clone();
        if let Some(ref mut ps) = new_state.path_state {
            ps.vfs = vfs;
            ps.stdin_buffer = stdin_buffer;
        }
        new_state
    }
}
