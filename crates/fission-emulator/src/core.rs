use crate::arch::ArchInfo;
use crate::os::env::{HleResult, OsEnvironment};
use crate::pcode::state::MachineState;
use crate::snapshot::{EmulatorSnapshot, SnapshotLimits, SnapshotMetadata};
use crate::trace::{ExecutionTrace, TraceEntry};
use anyhow::Result;
use bincode::Options;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;
use fission_ttd::{
    BackendCheckpoint, BackendSnapshotState, CapabilitySupport, ExternalInputEvent,
    ExternalInputResult, RegisterState, TTDRecorder, TimelinePositionKind, TraceArchive,
    TraceCompleteness, TraceManifest, TtdBackend, TtdCapabilities,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

const CHECKPOINT_MAGIC: &[u8; 8] = b"FISSTTDC";
const CHECKPOINT_VERSION: u16 = 4;
const CHECKPOINT_VERSION_V3: u16 = 3;
const CHECKPOINT_VERSION_V2: u16 = 2;
const CHECKPOINT_VERSION_V1: u16 = 1;
const CHECKPOINT_HEADER_BYTES: usize = 8 + 2 + 8 + 32;
const MAX_CHECKPOINT_BYTES: u64 = 256 * 1024 * 1024;
static CHECKPOINT_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);
pub static IS_INTERRUPTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Aggregate cap on symbolic stdin byte variables registered across an emulator run.
pub const MAX_SYMBOLIC_STDIN_BYTES: usize = 64 * 1024;

/// Aggregate cap on bytes marked as taint sources across an emulator run.
pub const MAX_TAINT_MARKED_BYTES: u64 = 4 << 20;

/// How many consecutive `EINTR`s a single host stdin read absorbs before the
/// guest is told `EINTR`.
pub(crate) const HOST_STDIN_EINTR_RETRIES: usize = 16;

/// Why a read from host standard input transferred nothing, and the Linux
/// `errno` a guest `read(2)` reports for it.
///
/// The guest's descriptor is valid and the failure is in what backs it, so
/// the policy is:
///
/// | host outcome | guest sees |
/// |---|---|
/// | `Ok(0)` | `0` (end-of-file) |
/// | `Interrupted`, retried [`HOST_STDIN_EINTR_RETRIES`] times, or once the run was interrupted | `-EINTR` (4) |
/// | `WouldBlock` (non-blocking host stdin) | `-EAGAIN` (11) |
/// | anything else, or a reader claiming more bytes than its buffer | `-EIO` (5) |
///
/// Host `errno` values are never passed through: they are host-numbered
/// (macOS `EAGAIN` is 35, Linux's is 11), and a host `EBADF` would tell the
/// guest its own fd 0 is closed when it is not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostStdinError {
    Interrupted,
    WouldBlock,
    Io,
    ReplayMismatch,
    RecordingFailed,
}

impl HostStdinError {
    /// The positive Linux `errno` for this failure.
    pub(crate) fn linux_errno(self) -> i64 {
        match self {
            HostStdinError::Interrupted => 4, // EINTR
            HostStdinError::WouldBlock => 11, // EAGAIN
            HostStdinError::Io => 5,          // EIO
            HostStdinError::ReplayMismatch => 5,
            HostStdinError::RecordingFailed => 5,
        }
    }
}

/// Arch-agnostic emulator.
///
/// `pc` is the architecture-independent program counter.
/// `arch` carries all architecture-specific metadata (register names, CC, …).
/// `os`  carries all OS-specific behaviour (import patching, HLE dispatch, …).
pub struct Emulator {
    pub state: MachineState,
    pub binary: LoadedBinary,
    pub sleigh: Arc<RuntimeSleighFrontend>,
    /// Architecture-independent program counter (replaces the old `rip` field).
    pub pc: u64,
    pub register_map: std::collections::HashMap<String, (u64, u64, u32)>,
    /// The registers a TTD snapshot records, derived once from
    /// [`Self::register_map`]. See [`Self::snapshot_register_names`].
    snapshot_registers: Vec<String>,
    /// Architecture metadata: PC/SP register names, pointer size, CC, …
    pub arch: ArchInfo,
    /// OS execution environment: import patching, HLE dispatch, …
    ///
    /// Shared, not boxed: every dispatch clones the handle and calls through
    /// the clone, because the handler receives `&mut Emulator` and may
    /// replace this field. A `Box` there would free the layer whose method is
    /// still running.
    pub os: Arc<dyn OsEnvironment>,

    pub snapshots: Vec<EmulatorSnapshot>,
    pub snapshot_triggers: Vec<u64>,

    /// Execution trace (enabled when `--dump-trace` is requested).
    pub trace: ExecutionTrace,

    /// USEROP id → name table extracted from the Sleigh compiled frontend.
    pub userop_map: BTreeMap<u32, String>,
    /// The frontend userop table already merged into `userop_map`, by
    /// address: every decode returns the same shared table, and walking it
    /// per instruction cost more than the decode.
    registered_userops: usize,

    /// Count of executed instructions.
    pub inst_count: u64,
    /// Optional limit on the maximum number of instructions to execute.
    pub max_inst: Option<u64>,
    /// P-Code ops retired (intra-insn loops); used with `max_inst` as a soft fuse.
    pub pcode_ops: u64,
    /// What the per-byte shadow layer carries. See [`crate::observe::ShadowMode`].
    ///
    /// Not `pub`: changing it has to flush the block cache, so it goes through
    /// [`Emulator::set_shadow_mode`].
    pub(crate) shadow_mode: crate::observe::ShadowMode,
    /// Taint sources, interned label sets, and what reached a sink. Only
    /// meaningful under [`crate::observe::ShadowMode::Taint`].
    pub taint: crate::taint::TaintState,
    /// Aggregate count of symbolic stdin bytes registered across this run.
    pub(crate) symbolic_stdin_bytes: usize,
    /// Aggregate count of bytes marked through [`Self::taint_range`] across this run.
    pub(crate) taint_marked_bytes: u64,
    /// Dynamic-analysis watchers. See [`crate::observe`].
    ///
    /// Not `pub`: registering one has to be able to flush the block cache, so
    /// it goes through [`Emulator::add_observer`].
    pub(crate) observers: Vec<Box<dyn crate::observe::Observer>>,
    /// Union of what `observers` asked for, read by the compiler once per
    /// block. Kept beside the list rather than recomputed, because the
    /// compiler reads it on every translation.
    pub(crate) observe: crate::observe::ObserveMask,
    /// Entry PC of the translation block that exhausted the p-code fuse.
    ///
    /// Recorded where it trips rather than where the run notices, because by
    /// then the PC has already moved on to the next block.
    pub pcode_budget_pc: Option<u64>,
    /// Optional buffer to mock standard input (`stdin`).
    pub stdin_buffer: Option<Vec<u8>>,
    /// Whether a console read with no mock falls through to the *host's*
    /// standard input. Off by default: a guest REPL reading an open pipe that
    /// never closes blocks the whole process -- which is how a sweep of real
    /// programs sat for twenty minutes at no CPU, lua and duktape waiting on
    /// a background job's stdin. A harness has no human at the other end;
    /// only an interactive front end should turn this on.
    pub host_stdin: bool,
    /// Where host standard input is read from when [`Self::host_stdin`] is on.
    /// `None` is the process's own stdin; tests inject readers that fail on
    /// purpose, because a real terminal cannot be made to return `EINTR` or
    /// `EIO` on demand.
    pub(crate) host_stdin_reader: Option<Box<dyn std::io::Read + Send>>,

    /// TTD (Time-Travel Debugging) recorder.
    pub ttd: TTDRecorder,
    /// Runtime state paired with retained instruction snapshots. VFS file
    /// buffers are shared copy-on-write across these snapshots.
    ttd_runtime_snapshots: BTreeMap<u64, TtdRuntimeSnapshot>,
    /// Interval at which to record full snapshots for TTD (0 = disabled).
    pub ttd_snapshot_interval: u64,
    /// Instruction count at the last snapshot taken or restored, so a block
    /// that steps over an interval boundary still owes the snapshot.
    ttd_last_snapshot_inst: u64,
    /// Simulated tick counter used for time-related HLE APIs.
    pub tick_count: u64,
    /// How many times `RDTSC` has been read, which is what keeps two
    /// back-to-back reads from returning the same count.
    pub tsc_reads: u64,
    /// Index into the recorder's external input journal while replaying.
    external_input_cursor: usize,
    replaying_external_inputs: bool,
    /// When true, an input absent from the retained journal is a replay error
    /// instead of a fork that reads the live host source.
    strict_external_input_replay: bool,

    /// Unexplored conditional branches (used for TTD-based concolic exploration).
    pub sym_events: Vec<SymBranch>,

    /// When true, the run loop stops after the block so it can stop at a
    /// symbolic branch (concolic gate). Cleared when exploration resumes.
    pub sym_stop_requested: bool,

    /// When true, a tainted CBranch records `sym_events` **and** requests a run
    /// stop (`sym_stop_requested`). Default false so concrete sandbox runs with
    /// tainted stdin continue on the concrete path; enable for concolic explore.
    pub concolic_stop_on_branch: bool,

    /// Whether guest stdout is echoed to this process's stdout.
    /// Command-line tools that use stdout for a machine protocol disable this
    /// and surface guest output through their structured event channel instead.
    host_stdout: bool,

    /// The Virtual File System.
    pub vfs: crate::os::vfs::SimVFS,

    /// The pure-Rust Symbolic Solver context
    pub solver: fission_solver::Solver,

    /// Decoded blocks, by entry PC.
    pub block_cache: crate::block_cache::BlockCache,

    /// When set, the run loop executes exactly one guest instruction (or one
    /// HLE dispatch) and returns. See [`Self::step_instruction`].
    single_step: bool,

    /// The guest's exit code, once it has asked to terminate.
    pub exit_code: Option<u32>,

    /// A page the emulator owns inside the guest, for userops that have to
    /// return a *pointer* to something rather than a value. Mapped on first
    /// use so a run that never needs one never pays for it.
    pub(crate) scratch: Option<(u64, u64)>,

    /// Memory ranges the run loop stops on. See [`Self::set_watchpoint`].
    watchpoints: Vec<Watchpoint>,
    /// The access that tripped a watchpoint, waiting for the run loop to see
    /// it. Set inside a block, which runs to its end before the loop looks.
    watch_hit: Option<WatchHit>,
    /// The guest instruction currently executing, recorded while a watcher or
    /// taint sink needs its address. A watchpoint asks for provenance, while
    /// taint reporting needs the syscall's exact guest instruction.
    current_insn_pc: u64,
    /// Length of `current_insn_pc`, used to save task contexts at syscall
    /// fallthrough without decoding guest bytes a second time.
    current_insn_len: u32,

    /// Addresses the run loop stops at, for a debugger front end.
    ///
    /// Private because setting one has to flush the block cache: a block
    /// compiled before the breakpoint existed runs straight through it.
    /// Use [`Self::set_breakpoint`] / [`Self::clear_breakpoint`].
    breakpoints: std::collections::BTreeSet<u64>,
    /// Bounded static postdominator proofs used to end control-taint scopes.
    control_reconvergence_cache: std::collections::HashMap<(u64, u64, u64), Option<u64>>,

    /// Set by HLE/CallOther when guest requests process exit.
    pub halt_requested: bool,
    /// Optional allowlist of decoded guest PCs for bounded single-function calls.
    /// When set and non-empty, jumping or returning to a PC outside this set
    /// stops execution before decoding/executing unmodeled memory.
    /// [`Self::set_allowed_code_pcs`], hashed: it is tested once per block.
    /// `None` when unset or empty, which allows everything.
    allowed_code_pcs: Option<crate::block_cache::PcHashSet>,
    /// A Linux HLE requested a task switch, taken at the next block
    /// boundary so the block does not run on with the outgoing task's
    /// register values.
    pub(crate) task_switch_requested: bool,
    /// The trampoline region, cached from the OS environment at construction.
    /// The run loop compares every PC against it, so it is a field and not a
    /// virtual call.
    magic_range: (u64, u64),
    /// The processor mode this image's code is in, when the addresses cannot
    /// say so themselves.
    ///
    /// A stripped Cortex-M image is entirely Thumb and entirely even-addressed,
    /// because the ABI's bit-0 marker lives on function symbols that are gone.
    /// Decoding it in the language's default ARM mode does not fail loudly --
    /// ARM has an encoding for nearly every 32-bit word -- so the emulator
    /// executed plausible nonsense instead.
    decode_context: Option<fission_sleigh::runtime::PackedContextOverride>,
    /// ARMv7-M system registers. See [`crate::arch::cortex_m`]; inert on every
    /// other architecture, because nothing reaches for them.
    pub cortex_m: crate::arch::cortex_m::CortexMState,

    /// Linux ELF process image metadata (stack/auxv/brk) when loaded via ELF loader.
    pub image_info: Option<crate::os::linux::image_info::ImageInfo>,

    /// Windows PE process image metadata (stack/PEB/TEB/heap) when loaded via PE loader.
    pub pe_image_info: Option<crate::os::windows::image_info::PeImageInfo>,

    /// Linux signal pending/actions/blocked mask (user-mode).
    pub signals: crate::os::linux::signal::SignalState,

    /// Windows `GetLastError` / `SetLastError` state of the running guest thread.
    pub win_last_error: u32,

    /// If set, the next TB exit / outer PC update uses this instead of the
    /// computed next PC (e.g. `rt_sigreturn`).
    pub pc_override: Option<u64>,

    /// Coverage / quality telemetry for the current run.
    pub metrics: crate::metrics::EmulatorMetrics,

    /// Bump-pointer heap cursor for libc `malloc`/`calloc` HLE (0 = init from brk).
    pub heap_cursor: u64,

    /// Linux FS base (ARCH_SET_FS / TLS). Used by `segment` / `segment_fs` userops.
    pub fs_base: u64,
    /// Linux GS base (ARCH_SET_GS).
    pub gs_base: u64,
    /// `set_tid_address` clear_child_tid pointer (0 = none).
    pub clear_child_tid: u64,
    /// Linux guest thread id for the currently executing task.
    pub current_tid: u64,
    /// Last CallOther/userop data result (read after [`Self::call_other`]).
    pub callother_result: u64,
    /// First memory fault raised while a block ran, if any.
    pub(crate) memory_fault: Option<String>,
    /// The guest-visible part of [`Self::memory_fault`]: a page fault, as
    /// opposed to a host-side failure with no guest meaning.
    pub(crate) memory_fault_guest: Option<GuestFault>,
    /// The last guest memory access that faulted, as delivered to the guest.
    pub last_fault: Option<GuestFault>,
    /// The signal that terminated the guest, when one did (`SIGSEGV` for an
    /// unhandled fault). Set alongside `halt_requested`; `exit_code` stays
    /// `None`, as a wait status distinguishes the two.
    pub exit_signal: Option<i32>,
    /// Registers the instruction now running writes, as they were before it
    /// started: (offset, size, bytes, per-byte shadow). Taken at the start of
    /// every instruction that accesses memory while faults are enforced, so
    /// a fault can leave the instruction un-retired -- see
    /// [`Self::deliver_memory_fault`].
    pub(crate) insn_checkpoint: Vec<(u64, u32, [u8; 8], [Option<u32>; 8])>,
    /// Next monotonic translation-revision counter assigned to newly seen code shapes.
    next_translation_revision: u64,
    /// Cached code revision identities keyed by `(entry_pc, mapping_epoch, code_hash)`.
    known_code_revisions:
        std::collections::HashMap<(u64, u64, u64), crate::observe::CodeRevisionId>,
    /// Latest code revision translated/run at each block entry PC.
    /// Read and written once per block run (on every cache hit), so keyed
    /// with the cheap guest-address hash: SipHash here was 12% of an
    /// emulation-bound verify run.
    latest_block_revisions: crate::block_cache::PcHashMap<u64, crate::observe::CodeRevisionId>,
    /// Code revision of the currently executing translation block.
    active_block_revision: Option<crate::observe::CodeRevisionId>,
    /// Instruction that began execution (`on_insn_attempt`) and awaits either
    /// retirement (`on_insn_retire`) or fault attribution (`on_insn_fault`).
    pending_attempted_insn: Option<(crate::observe::CodeRevisionId, u64, u32)>,
    /// Execution deadline, after which run loops halt with `RunOutcome::Interrupted`.
    pub deadline: Option<std::time::Instant>,
    /// Monotonic event ID generator for behavior attempt/completion correlation.
    pub(crate) next_behavior_event_id: u64,
    /// Blocked syscall attempt IDs keyed by guest task ID so resumption can
    /// correlate completion status back to the original attempt.
    pub(crate) blocked_syscall_events: BTreeMap<u64, u64>,
}

/// Max guest instructions per translation block.
pub const MAX_TB_INSNS: usize = 8;

/// Ghidra x86 `define pcodeop` order (ia.sinc) — indices match CallOther const ids.
const X86_FALLBACK_USEROPS: &[(u32, &str)] = &[
    (0, "segment"),
    (1, "in"),
    (2, "out"),
    (3, "sysenter"),
    (4, "sysexit"),
    (5, "syscall"),
    (6, "sysret"),
    (7, "swapgs"),
    (8, "invlpg"),
    (9, "invlpga"),
    (10, "invpcid"),
    (11, "rdtscp"),
    (12, "mwait"),
    (13, "mwaitx"),
    (14, "monitor"),
    (15, "monitorx"),
    (16, "swi"),
    (17, "LOCK"),
    (18, "UNLOCK"),
    (19, "XACQUIRE"),
    (20, "XRELEASE"),
];

#[derive(Clone, Debug)]
pub struct SymBranch {
    pub step_index: u64,
    pub pc: u64,
    pub condition_val_taken: bool,
    /// The SymNodeId of the boolean condition AST node, if the condition was tainted/symbolic.
    pub condition_node: Option<fission_solver::ast::SymNodeId>,
    /// Target if we inverted the condition (if false it would be rel_idx, if true it would be fallback rel_idx)
    pub alt_rel_idx: Option<usize>,
    pub alt_addr: Option<u64>,
}

/// In-memory emulator checkpoint used to resume one recorded machine state.
///
/// This captures interpreter state, simulated files, time counters, allocator
/// and TLS cursors, signal state, and modeled Cortex-M state. It does not
/// snapshot opaque OS-environment internals, task schedulers, or the solver's
/// full history; callers should consult [`Emulator::ttd_capabilities`] for the
/// completeness boundary.
#[derive(Clone, Serialize, Deserialize)]
pub struct EmulatorCheckpoint {
    step_index: u64,
    pc: u64,
    state: MachineState,
    vfs: crate::os::vfs::SimVFS,
    stdin_buffer: Option<Vec<u8>>,
    tick_count: u64,
    tsc_reads: u64,
    external_input_cursor: usize,
    recording_id: Option<u128>,
    metadata: SnapshotMetadata,
    register_shadowed: bool,
    unique_shadowed: bool,
    tracing_memory: bool,
    win_last_error: u32,
    halt_requested: bool,
    exit_code: Option<u32>,
    exit_signal: Option<i32>,
    heap_cursor: u64,
    scratch: Option<(u64, u64)>,
    fs_base: u64,
    gs_base: u64,
    clear_child_tid: u64,
    current_tid: u64,
    signals: crate::os::linux::signal::SignalState,
    cortex_m: crate::arch::cortex_m::CortexMState,
    os_state: Option<crate::os::env::OsTtdState>,
}

/// Version-1 durable checkpoint wire shape, retained for backwards reads.
#[derive(Serialize, Deserialize)]
struct EmulatorCheckpointV1 {
    step_index: u64,
    pc: u64,
    state: MachineState,
    vfs: crate::os::vfs::SimVFS,
    stdin_buffer: Option<Vec<u8>>,
    tick_count: u64,
    tsc_reads: u64,
    external_input_cursor: usize,
    recording_id: Option<u128>,
    metadata: SnapshotMetadata,
    register_shadowed: bool,
    unique_shadowed: bool,
    tracing_memory: bool,
}

/// Version-2 durable checkpoint wire shape, retained for backwards reads.
#[derive(Serialize, Deserialize)]
struct EmulatorCheckpointV2 {
    step_index: u64,
    pc: u64,
    state: MachineState,
    vfs: crate::os::vfs::SimVFS,
    stdin_buffer: Option<Vec<u8>>,
    tick_count: u64,
    tsc_reads: u64,
    external_input_cursor: usize,
    recording_id: Option<u128>,
    metadata: SnapshotMetadata,
    register_shadowed: bool,
    unique_shadowed: bool,
    tracing_memory: bool,
    win_last_error: u32,
    halt_requested: bool,
    exit_code: Option<u32>,
    exit_signal: Option<i32>,
}

/// Version-3 durable checkpoint wire shape, retained for backwards reads.
#[derive(Serialize, Deserialize)]
struct EmulatorCheckpointV3 {
    step_index: u64,
    pc: u64,
    state: MachineState,
    vfs: crate::os::vfs::SimVFS,
    stdin_buffer: Option<Vec<u8>>,
    tick_count: u64,
    tsc_reads: u64,
    external_input_cursor: usize,
    recording_id: Option<u128>,
    metadata: SnapshotMetadata,
    register_shadowed: bool,
    unique_shadowed: bool,
    tracing_memory: bool,
    win_last_error: u32,
    halt_requested: bool,
    exit_code: Option<u32>,
    exit_signal: Option<i32>,
    heap_cursor: u64,
    scratch: Option<(u64, u64)>,
    fs_base: u64,
    gs_base: u64,
    clear_child_tid: u64,
    current_tid: u64,
    signals: crate::os::linux::signal::SignalState,
    cortex_m: crate::arch::cortex_m::CortexMState,
}

impl From<EmulatorCheckpointV3> for EmulatorCheckpoint {
    fn from(checkpoint: EmulatorCheckpointV3) -> Self {
        Self {
            step_index: checkpoint.step_index,
            pc: checkpoint.pc,
            state: checkpoint.state,
            vfs: checkpoint.vfs,
            stdin_buffer: checkpoint.stdin_buffer,
            tick_count: checkpoint.tick_count,
            tsc_reads: checkpoint.tsc_reads,
            external_input_cursor: checkpoint.external_input_cursor,
            recording_id: checkpoint.recording_id,
            metadata: checkpoint.metadata,
            register_shadowed: checkpoint.register_shadowed,
            unique_shadowed: checkpoint.unique_shadowed,
            tracing_memory: checkpoint.tracing_memory,
            win_last_error: checkpoint.win_last_error,
            halt_requested: checkpoint.halt_requested,
            exit_code: checkpoint.exit_code,
            exit_signal: checkpoint.exit_signal,
            heap_cursor: checkpoint.heap_cursor,
            scratch: checkpoint.scratch,
            fs_base: checkpoint.fs_base,
            gs_base: checkpoint.gs_base,
            clear_child_tid: checkpoint.clear_child_tid,
            current_tid: checkpoint.current_tid,
            signals: checkpoint.signals,
            cortex_m: checkpoint.cortex_m,
            os_state: None,
        }
    }
}

impl From<EmulatorCheckpointV2> for EmulatorCheckpoint {
    fn from(checkpoint: EmulatorCheckpointV2) -> Self {
        Self {
            step_index: checkpoint.step_index,
            pc: checkpoint.pc,
            state: checkpoint.state,
            vfs: checkpoint.vfs,
            stdin_buffer: checkpoint.stdin_buffer,
            tick_count: checkpoint.tick_count,
            tsc_reads: checkpoint.tsc_reads,
            external_input_cursor: checkpoint.external_input_cursor,
            recording_id: checkpoint.recording_id,
            metadata: checkpoint.metadata,
            register_shadowed: checkpoint.register_shadowed,
            unique_shadowed: checkpoint.unique_shadowed,
            tracing_memory: checkpoint.tracing_memory,
            win_last_error: checkpoint.win_last_error,
            halt_requested: checkpoint.halt_requested,
            exit_code: checkpoint.exit_code,
            exit_signal: checkpoint.exit_signal,
            heap_cursor: 0,
            scratch: None,
            fs_base: 0,
            gs_base: 0,
            clear_child_tid: 0,
            current_tid: 1000,
            signals: crate::os::linux::signal::SignalState::default(),
            cortex_m: crate::arch::cortex_m::CortexMState::at_reset(),
            os_state: None,
        }
    }
}

impl From<EmulatorCheckpointV1> for EmulatorCheckpoint {
    fn from(checkpoint: EmulatorCheckpointV1) -> Self {
        Self {
            step_index: checkpoint.step_index,
            pc: checkpoint.pc,
            state: checkpoint.state,
            vfs: checkpoint.vfs,
            stdin_buffer: checkpoint.stdin_buffer,
            tick_count: checkpoint.tick_count,
            tsc_reads: checkpoint.tsc_reads,
            external_input_cursor: checkpoint.external_input_cursor,
            recording_id: checkpoint.recording_id,
            metadata: checkpoint.metadata,
            register_shadowed: checkpoint.register_shadowed,
            unique_shadowed: checkpoint.unique_shadowed,
            tracing_memory: checkpoint.tracing_memory,
            win_last_error: 0,
            halt_requested: false,
            exit_code: None,
            exit_signal: None,
            heap_cursor: 0,
            scratch: None,
            fs_base: 0,
            gs_base: 0,
            clear_child_tid: 0,
            current_tid: 1000,
            signals: crate::os::linux::signal::SignalState::default(),
            cortex_m: crate::arch::cortex_m::CortexMState::at_reset(),
            os_state: None,
        }
    }
}

/// Emulator-owned runtime state that must travel with an instruction snapshot
/// for backward seek and deterministic recomputation.
#[derive(Clone, Serialize, Deserialize)]
struct TtdRuntimeSnapshot {
    vfs: crate::os::vfs::SimVFS,
    stdin_buffer: Option<Vec<u8>>,
    /// Exact consumed-input position. Several external reads can share one
    /// retired-instruction count, so reconstructing this from `step_index`
    /// would replay inputs that had already been consumed at the snapshot.
    external_input_cursor: usize,
    tick_count: u64,
    tsc_reads: u64,
    win_last_error: u32,
    halt_requested: bool,
    exit_code: Option<u32>,
    exit_signal: Option<i32>,
    solver_nodes: Option<Vec<(fission_solver::ast::SymNodeId, fission_solver::ast::SymExpr)>>,
    heap_cursor: u64,
    scratch: Option<(u64, u64)>,
    fs_base: u64,
    gs_base: u64,
    clear_child_tid: u64,
    current_tid: u64,
    signals: crate::os::linux::signal::SignalState,
    cortex_m: crate::arch::cortex_m::CortexMState,
    os_state: Option<crate::os::env::OsTtdState>,
    /// Guest mapping/protection state. Older archive schemas did not record
    /// this, so `None` means a seek cannot claim to restore the full machine.
    page_map: Option<crate::pcode::page_map::PageMap>,
}

impl TtdRuntimeSnapshot {
    /// Estimate heap retained by this runtime snapshot without serializing its
    /// VFS contents. `SimVFS` uses copy-on-write file buffers, so the estimate
    /// is conservative and may count shared backing data once per snapshot.
    fn estimated_memory_bytes(&self) -> usize {
        let mut bytes = std::mem::size_of::<Self>()
            .saturating_add(self.vfs.estimated_heap_bytes())
            .saturating_add(
                self.page_map
                    .as_ref()
                    .map_or(0, |map| map.estimated_heap_bytes()),
            )
            .saturating_add(self.stdin_buffer.as_ref().map_or(0, Vec::capacity))
            .saturating_add(
                self.signals
                    .actions
                    .capacity()
                    .saturating_mul(std::mem::size_of::<crate::os::linux::signal::SigAction>()),
            )
            .saturating_add(
                self.signals
                    .flags
                    .capacity()
                    .saturating_mul(std::mem::size_of::<u64>()),
            )
            .saturating_add(
                self.signals
                    .masks
                    .capacity()
                    .saturating_mul(std::mem::size_of::<u64>()),
            )
            .saturating_add(
                self.signals
                    .frames
                    .capacity()
                    .saturating_mul(std::mem::size_of::<crate::os::linux::signal::SignalFrame>()),
            );
        for frame in &self.signals.frames {
            if let Some(registers) = &frame.saved_registers {
                bytes = bytes.saturating_add(registers.heap_bytes());
            }
        }
        if let Some(state) = &self.os_state {
            bytes = bytes
                .saturating_add(state.state_type.capacity())
                .saturating_add(state.payload.capacity());
        }
        if let Some(nodes) = &self.solver_nodes {
            bytes = bytes.saturating_add(
                checkpoint_bincode_options()
                    .serialized_size(nodes)
                    .ok()
                    .and_then(|size| usize::try_from(size).ok())
                    .unwrap_or(usize::MAX),
            );
        }
        bytes
    }
}

/// Version-5 runtime state, preserved for backwards archive reads.
#[derive(Clone, Serialize, Deserialize)]
struct TtdRuntimeSnapshotV5 {
    vfs: crate::os::vfs::SimVFS,
    stdin_buffer: Option<Vec<u8>>,
    external_input_cursor: usize,
    tick_count: u64,
    tsc_reads: u64,
    win_last_error: u32,
    halt_requested: bool,
    exit_code: Option<u32>,
    exit_signal: Option<i32>,
    solver_nodes: Option<Vec<(fission_solver::ast::SymNodeId, fission_solver::ast::SymExpr)>>,
    heap_cursor: u64,
    scratch: Option<(u64, u64)>,
    fs_base: u64,
    gs_base: u64,
    clear_child_tid: u64,
    current_tid: u64,
    signals: crate::os::linux::signal::SignalState,
    cortex_m: crate::arch::cortex_m::CortexMState,
    os_state: Option<crate::os::env::OsTtdState>,
}

/// Version-6 archive state shared immutable VFS seeds between snapshots.
#[derive(Clone, Serialize, Deserialize)]
struct TtdRuntimeSnapshotV6 {
    runtime: TtdRuntimeSnapshotV5,
    vfs_path_seeds_shared: bool,
    shared_vfs_path_seeds: Option<HashMap<String, Arc<Vec<u8>>>>,
}

/// Version-7 archive state adds guest page mappings to runtime snapshots.
#[derive(Clone, Serialize, Deserialize)]
struct TtdRuntimeSnapshotV7 {
    runtime: TtdRuntimeSnapshot,
    vfs_path_seeds_shared: bool,
    shared_vfs_path_seeds: Option<HashMap<String, Arc<Vec<u8>>>>,
}

impl From<TtdRuntimeSnapshotV5> for TtdRuntimeSnapshot {
    fn from(snapshot: TtdRuntimeSnapshotV5) -> Self {
        Self {
            vfs: snapshot.vfs,
            stdin_buffer: snapshot.stdin_buffer,
            external_input_cursor: snapshot.external_input_cursor,
            tick_count: snapshot.tick_count,
            tsc_reads: snapshot.tsc_reads,
            win_last_error: snapshot.win_last_error,
            halt_requested: snapshot.halt_requested,
            exit_code: snapshot.exit_code,
            exit_signal: snapshot.exit_signal,
            solver_nodes: snapshot.solver_nodes,
            heap_cursor: snapshot.heap_cursor,
            scratch: snapshot.scratch,
            fs_base: snapshot.fs_base,
            gs_base: snapshot.gs_base,
            clear_child_tid: snapshot.clear_child_tid,
            current_tid: snapshot.current_tid,
            signals: snapshot.signals,
            cortex_m: snapshot.cortex_m,
            os_state: snapshot.os_state,
            page_map: None,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
struct TtdRuntimeSnapshotV1 {
    vfs: crate::os::vfs::SimVFS,
    stdin_buffer: Option<Vec<u8>>,
    tick_count: u64,
    tsc_reads: u64,
    win_last_error: u32,
    halt_requested: bool,
    exit_code: Option<u32>,
    exit_signal: Option<i32>,
}

/// Version-2 runtime sidecar wire shape, retained for backwards reads.
#[derive(Clone, Serialize, Deserialize)]
struct TtdRuntimeSnapshotV2 {
    vfs: crate::os::vfs::SimVFS,
    stdin_buffer: Option<Vec<u8>>,
    tick_count: u64,
    tsc_reads: u64,
    win_last_error: u32,
    halt_requested: bool,
    exit_code: Option<u32>,
    exit_signal: Option<i32>,
    solver_nodes: Option<Vec<(fission_solver::ast::SymNodeId, fission_solver::ast::SymExpr)>>,
}

/// Version-3 runtime sidecar wire shape, retained for backwards reads.
#[derive(Clone, Serialize, Deserialize)]
struct TtdRuntimeSnapshotV3 {
    vfs: crate::os::vfs::SimVFS,
    stdin_buffer: Option<Vec<u8>>,
    tick_count: u64,
    tsc_reads: u64,
    win_last_error: u32,
    halt_requested: bool,
    exit_code: Option<u32>,
    exit_signal: Option<i32>,
    solver_nodes: Option<Vec<(fission_solver::ast::SymNodeId, fission_solver::ast::SymExpr)>>,
    heap_cursor: u64,
    scratch: Option<(u64, u64)>,
    fs_base: u64,
    gs_base: u64,
    clear_child_tid: u64,
    current_tid: u64,
    signals: crate::os::linux::signal::SignalState,
    cortex_m: crate::arch::cortex_m::CortexMState,
}

/// Version-4 runtime sidecar wire shape, retained for backwards reads.
#[derive(Clone, Serialize, Deserialize)]
struct TtdRuntimeSnapshotV4 {
    vfs: crate::os::vfs::SimVFS,
    stdin_buffer: Option<Vec<u8>>,
    tick_count: u64,
    tsc_reads: u64,
    win_last_error: u32,
    halt_requested: bool,
    exit_code: Option<u32>,
    exit_signal: Option<i32>,
    solver_nodes: Option<Vec<(fission_solver::ast::SymNodeId, fission_solver::ast::SymExpr)>>,
    heap_cursor: u64,
    scratch: Option<(u64, u64)>,
    fs_base: u64,
    gs_base: u64,
    clear_child_tid: u64,
    current_tid: u64,
    signals: crate::os::linux::signal::SignalState,
    cortex_m: crate::arch::cortex_m::CortexMState,
    os_state: Option<crate::os::env::OsTtdState>,
}

impl From<TtdRuntimeSnapshotV4> for TtdRuntimeSnapshot {
    fn from(snapshot: TtdRuntimeSnapshotV4) -> Self {
        Self {
            vfs: snapshot.vfs,
            stdin_buffer: snapshot.stdin_buffer,
            external_input_cursor: 0,
            tick_count: snapshot.tick_count,
            tsc_reads: snapshot.tsc_reads,
            win_last_error: snapshot.win_last_error,
            halt_requested: snapshot.halt_requested,
            exit_code: snapshot.exit_code,
            exit_signal: snapshot.exit_signal,
            solver_nodes: snapshot.solver_nodes,
            heap_cursor: snapshot.heap_cursor,
            scratch: snapshot.scratch,
            fs_base: snapshot.fs_base,
            gs_base: snapshot.gs_base,
            clear_child_tid: snapshot.clear_child_tid,
            current_tid: snapshot.current_tid,
            signals: snapshot.signals,
            cortex_m: snapshot.cortex_m,
            os_state: snapshot.os_state,
            page_map: None,
        }
    }
}

impl From<TtdRuntimeSnapshotV3> for TtdRuntimeSnapshot {
    fn from(snapshot: TtdRuntimeSnapshotV3) -> Self {
        Self {
            vfs: snapshot.vfs,
            stdin_buffer: snapshot.stdin_buffer,
            external_input_cursor: 0,
            tick_count: snapshot.tick_count,
            tsc_reads: snapshot.tsc_reads,
            win_last_error: snapshot.win_last_error,
            halt_requested: snapshot.halt_requested,
            exit_code: snapshot.exit_code,
            exit_signal: snapshot.exit_signal,
            solver_nodes: snapshot.solver_nodes,
            heap_cursor: snapshot.heap_cursor,
            scratch: snapshot.scratch,
            fs_base: snapshot.fs_base,
            gs_base: snapshot.gs_base,
            clear_child_tid: snapshot.clear_child_tid,
            current_tid: snapshot.current_tid,
            signals: snapshot.signals,
            cortex_m: snapshot.cortex_m,
            os_state: None,
            page_map: None,
        }
    }
}

impl From<TtdRuntimeSnapshotV2> for TtdRuntimeSnapshot {
    fn from(snapshot: TtdRuntimeSnapshotV2) -> Self {
        let mut current = TtdRuntimeSnapshot::from(TtdRuntimeSnapshotV1 {
            vfs: snapshot.vfs,
            stdin_buffer: snapshot.stdin_buffer,
            tick_count: snapshot.tick_count,
            tsc_reads: snapshot.tsc_reads,
            win_last_error: snapshot.win_last_error,
            halt_requested: snapshot.halt_requested,
            exit_code: snapshot.exit_code,
            exit_signal: snapshot.exit_signal,
        });
        current.solver_nodes = snapshot.solver_nodes;
        current
    }
}

impl From<TtdRuntimeSnapshotV1> for TtdRuntimeSnapshot {
    fn from(snapshot: TtdRuntimeSnapshotV1) -> Self {
        Self {
            vfs: snapshot.vfs,
            stdin_buffer: snapshot.stdin_buffer,
            external_input_cursor: 0,
            tick_count: snapshot.tick_count,
            tsc_reads: snapshot.tsc_reads,
            win_last_error: snapshot.win_last_error,
            halt_requested: snapshot.halt_requested,
            exit_code: snapshot.exit_code,
            exit_signal: snapshot.exit_signal,
            solver_nodes: None,
            heap_cursor: 0,
            scratch: None,
            fs_base: 0,
            gs_base: 0,
            clear_child_tid: 0,
            current_tid: 1000,
            signals: crate::os::linux::signal::SignalState::default(),
            cortex_m: crate::arch::cortex_m::CortexMState::at_reset(),
            os_state: None,
            page_map: None,
        }
    }
}

fn ensure_archive_shadow_history_restorable(archive: &TraceArchive) -> Result<()> {
    let has_shadow_history = archive
        .snapshots()
        .iter()
        .any(|snapshot| !snapshot.shadow_deltas.is_empty());
    anyhow::ensure!(
        !has_shadow_history
            || (archive.manifest().shadow_node_ids_portable == Some(true)
                && archive.manifest().capabilities.is_some_and(|capabilities| {
                    capabilities.shadow_history == fission_ttd::CapabilitySupport::Available
                })),
        "trace archive contains solver-local shadow node ids without a restorable solver arena"
    );
    Ok(())
}

impl EmulatorCheckpoint {
    /// The guest instruction position captured by this checkpoint.
    pub fn step_index(&self) -> u64 {
        self.step_index
    }

    /// Encode this checkpoint in a bounded, checksummed durable format.
    /// Symbolic solver history is not included.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        self.validate()?;
        let payload = checkpoint_bincode_options()
            .serialize(self)
            .map_err(|err| anyhow::anyhow!("serialize emulator checkpoint: {err}"))?;
        anyhow::ensure!(
            payload.len() as u64 <= MAX_CHECKPOINT_BYTES,
            "emulator checkpoint exceeds the {MAX_CHECKPOINT_BYTES} byte limit"
        );
        let mut bytes = Vec::with_capacity(CHECKPOINT_HEADER_BYTES + payload.len());
        bytes.extend_from_slice(CHECKPOINT_MAGIC);
        bytes.extend_from_slice(&CHECKPOINT_VERSION.to_le_bytes());
        bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&crate::snapshot::sha256(&payload));
        bytes.extend_from_slice(&payload);
        Ok(bytes)
    }

    /// Atomically save this checkpoint to `path`; the parent must exist.
    pub fn save_atomic(&self, path: impl AsRef<Path>) -> Result<()> {
        let path = path.as_ref();
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        let name = path
            .file_name()
            .ok_or_else(|| anyhow::anyhow!("checkpoint path has no file name"))?
            .to_string_lossy();
        let id = CHECKPOINT_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let temporary = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), id));
        let result = (|| -> Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)?;
            file.write_all(&self.to_bytes()?)?;
            file.flush()?;
            file.sync_all()?;
            fs::rename(&temporary, path)?;
            #[cfg(unix)]
            File::open(parent)?.sync_all()?;
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result
    }

    /// Load and validate a checkpoint from disk before exposing its state.
    pub fn load_from_disk(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let file = File::open(path)?;
        let size = file.metadata()?.len();
        anyhow::ensure!(
            size >= CHECKPOINT_HEADER_BYTES as u64
                && size <= MAX_CHECKPOINT_BYTES + CHECKPOINT_HEADER_BYTES as u64,
            "checkpoint file size {size} is outside the supported range"
        );
        let mut bytes = Vec::with_capacity(usize::try_from(size)?);
        file.take(MAX_CHECKPOINT_BYTES + CHECKPOINT_HEADER_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        Self::from_bytes(&bytes)
    }

    /// Decode and structurally validate a durable emulator checkpoint.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        anyhow::ensure!(
            bytes.len() >= CHECKPOINT_HEADER_BYTES,
            "truncated emulator checkpoint header"
        );
        anyhow::ensure!(
            &bytes[..8] == CHECKPOINT_MAGIC,
            "invalid emulator checkpoint magic"
        );
        let version = u16::from_le_bytes([bytes[8], bytes[9]]);
        anyhow::ensure!(
            version == CHECKPOINT_VERSION
                || version == CHECKPOINT_VERSION_V3
                || version == CHECKPOINT_VERSION_V2
                || version == CHECKPOINT_VERSION_V1,
            "unsupported emulator checkpoint version {version}"
        );
        let payload_len = u64::from_le_bytes(bytes[10..18].try_into().expect("fixed header"));
        anyhow::ensure!(
            payload_len <= MAX_CHECKPOINT_BYTES,
            "emulator checkpoint exceeds the {MAX_CHECKPOINT_BYTES} byte limit"
        );
        let expected_len = CHECKPOINT_HEADER_BYTES
            .checked_add(usize::try_from(payload_len)?)
            .ok_or_else(|| anyhow::anyhow!("emulator checkpoint length overflow"))?;
        anyhow::ensure!(
            bytes.len() == expected_len,
            "checkpoint length does not match header"
        );
        let payload = &bytes[CHECKPOINT_HEADER_BYTES..];
        anyhow::ensure!(
            crate::snapshot::sha256(payload) == bytes[18..CHECKPOINT_HEADER_BYTES],
            "emulator checkpoint checksum mismatch"
        );
        let checkpoint: Self = match version {
            CHECKPOINT_VERSION_V1 => {
                let legacy: EmulatorCheckpointV1 = checkpoint_bincode_options()
                    .deserialize(payload)
                    .map_err(|err| anyhow::anyhow!("decode emulator checkpoint v1: {err}"))?;
                legacy.into()
            }
            CHECKPOINT_VERSION_V2 => {
                let legacy: EmulatorCheckpointV2 = checkpoint_bincode_options()
                    .deserialize(payload)
                    .map_err(|err| anyhow::anyhow!("decode emulator checkpoint v2: {err}"))?;
                legacy.into()
            }
            CHECKPOINT_VERSION_V3 => {
                let legacy: EmulatorCheckpointV3 = checkpoint_bincode_options()
                    .deserialize(payload)
                    .map_err(|err| anyhow::anyhow!("decode emulator checkpoint v3: {err}"))?;
                legacy.into()
            }
            _ => checkpoint_bincode_options()
                .deserialize(payload)
                .map_err(|err| anyhow::anyhow!("decode emulator checkpoint: {err}"))?,
        };
        checkpoint.validate()?;
        Ok(checkpoint)
    }

    fn as_snapshot(&self) -> EmulatorSnapshot {
        EmulatorSnapshot {
            state: self.state.clone(),
            pc: self.pc,
            trigger_addr: self.pc,
            created_at: SystemTime::UNIX_EPOCH,
            metadata: Some(self.metadata.clone()),
        }
    }

    fn validate(&self) -> Result<()> {
        self.validate_components()?;
        anyhow::ensure!(
            !self.has_unserialized_symbolic_state(),
            "durable emulator checkpoints do not yet include symbolic solver history"
        );
        Ok(())
    }

    fn validate_components(&self) -> Result<()> {
        self.as_snapshot().validate(&SnapshotLimits::default())?;
        self.vfs
            .validate_checkpoint_payload(MAX_CHECKPOINT_BYTES as usize)?;
        anyhow::ensure!(
            self.stdin_buffer
                .as_ref()
                .is_none_or(|buffer| buffer.len() <= MAX_CHECKPOINT_BYTES as usize),
            "checkpoint stdin buffer exceeds the byte limit"
        );
        Ok(())
    }

    fn validate_for_emulator(&self, emulator: &Emulator) -> Result<()> {
        self.validate_components()?;
        self.as_snapshot()
            .validate_for_emulator(emulator, &SnapshotLimits::default())?;
        Ok(())
    }

    fn has_unserialized_symbolic_state(&self) -> bool {
        self.state.spaces.values().any(|space| {
            space.pages.values().any(|page| match page {
                crate::pcode::state::MemoryPage::Concrete(_) => false,
                crate::pcode::state::MemoryPage::Symbolic { shadow, .. } => {
                    shadow.iter().any(Option::is_some)
                }
                crate::pcode::state::MemoryPage::ArrayTheory { .. } => true,
            })
        })
    }
}

fn checkpoint_bincode_options() -> impl Options {
    bincode::DefaultOptions::new()
        .with_fixint_encoding()
        .reject_trailing_bytes()
        .with_limit(MAX_CHECKPOINT_BYTES)
}

/// Taint inputs captured before the interpreter mutates output varnodes.
#[derive(Debug, Clone)]
pub(crate) struct TaintOpSnapshot {
    inputs: Vec<Vec<u32>>,
    loaded_bytes: Vec<Option<u32>>,
}

impl Emulator {
    /// Construct an emulator for the given binary.
    ///
    /// `arch` and `os` are chosen by the caller (typically the CLI / sandbox
    /// entry point) based on the binary's target platform.
    pub fn new(
        mut state: MachineState,
        binary: LoadedBinary,
        sleigh: RuntimeSleighFrontend,
        arch: ArchInfo,
        os: Box<dyn OsEnvironment>,
    ) -> Result<Self> {
        let pc = binary.inner().entry_point;
        state.page_map.set_64bit(binary.inner().is_64bit);

        // Patch imports (IAT/PLT/MMIO) before execution starts. Only after
        // that does the environment know how wide this process is, and so
        // where it put the trampolines.
        os.patch_imports(&mut state, &binary)?;
        let magic_range = os.magic_range();

        let register_map = if let Some(spec) = binary.load_spec() {
            // A language with no compiled form has no table; a `.sla` that
            // should exist but failed is an error, not an empty map that would
            // leave every register unnamed.
            fission_sleigh::runtime::try_register_map_for_load_spec(spec)?.unwrap_or_default()
        } else {
            std::collections::HashMap::new()
        };

        // Before the frontend is shared: the mode is a fact about this image
        // and this language, and it does not change during a run.
        // The loader's rule, as static analysis applies it
        // (`decode_context_for_address`): a stripped Cortex-M image is all
        // Thumb and all even-addressed.
        let decode_context = if binary.decodes_in_low_bit_mode(binary.entry_point) {
            sleigh.low_bit_code_mode_override()
        } else {
            None
        };

        let sleigh_arc = Arc::new(sleigh);

        // Resolve SLA-native space indices. Guest image may already have been
        // loaded under the fallback ram id (3); migrate pages if SLA differs.
        let layout = sleigh_arc
            .compiled_frontend()
            .map(crate::pcode::spaces::SpaceLayout::from_compiled)
            .unwrap_or_default();
        let old_ram = state.spaces_layout.ram;
        let old_reg = state.spaces_layout.register;
        let old_unique = state.spaces_layout.unique;
        if old_ram != layout.ram {
            if let Some(space) = state.spaces.remove(&old_ram) {
                state.spaces.insert(layout.ram, space);
            }
        }
        if old_reg != layout.register {
            if let Some(space) = state.spaces.remove(&old_reg) {
                state.spaces.insert(layout.register, space);
            }
        }
        if old_unique != layout.unique {
            if let Some(space) = state.spaces.remove(&old_unique) {
                state.spaces.insert(layout.unique, space);
            }
        }
        state.spaces_layout = layout.clone();
        for (name, &idx) in &layout.by_name {
            if !state.spaces.contains_key(&idx) {
                state
                    .spaces
                    .insert(idx, crate::pcode::state::AddressSpace::new(name.clone()));
            }
        }
        tracing::info!(
            "SpaceLayout: ram={}, register={}, unique={} (from SLA)",
            layout.ram,
            layout.register,
            layout.unique
        );

        // Prefer SLA `<userop_head>` (via packaged .sla) so CallOther names resolve
        // ("syscall", "cpuid", …). CompiledFrontend may ship without the table.
        let mut userop_map = if let Some(spec) = binary.load_spec() {
            fission_sleigh::runtime::try_userop_map_for_load_spec(spec)?.unwrap_or_default()
        } else {
            BTreeMap::new()
        };
        if let Some(cf) = sleigh_arc.compiled_frontend() {
            for (id, name) in cf.userops.iter() {
                userop_map.entry(*id).or_insert_with(|| name.clone());
            }
        }
        {
            let probe_bytes = vec![0u8; 16];
            if let Ok((_, _, details)) = sleigh_arc.decode_and_lift_with_details(&probe_bytes, pc) {
                for (id, name) in details.userops.iter() {
                    userop_map.entry(*id).or_insert_with(|| name.clone());
                }
            }
        }
        if userop_map.is_empty() {
            // Last-resort x86 ia.sinc order if SLA USEROP_HEAD still missing.
            let lang = binary
                .load_spec()
                .map(|s| s.pair.language_id.as_str())
                .unwrap_or("");
            if lang.starts_with("x86:") {
                for (id, name) in X86_FALLBACK_USEROPS {
                    userop_map.insert(*id, (*name).to_string());
                }
                tracing::warn!(
                    "SLA userops empty; using x86 fallback table ({} entries)",
                    userop_map.len()
                );
            } else {
                tracing::warn!("No Sleigh userop table loaded; CallOther names may be userop_N");
            }
        } else {
            tracing::info!(
                "Loaded {} Sleigh userops (sample: {:?})",
                userop_map.len(),
                userop_map.iter().take(8).collect::<Vec<_>>()
            );
        }

        let snapshot_registers = Self::snapshot_register_names(&register_map);

        let mut emu = Self {
            state,
            binary,
            sleigh: sleigh_arc,
            pc,
            register_map,
            snapshot_registers,
            arch,
            os: Arc::from(os),
            snapshots: Vec::new(),
            snapshot_triggers: Vec::new(),
            trace: ExecutionTrace::disabled(),
            userop_map,
            registered_userops: 0,
            inst_count: 0,
            max_inst: None,
            pcode_ops: 0,
            shadow_mode: crate::observe::ShadowMode::Off,
            taint: crate::taint::TaintState::new(),
            symbolic_stdin_bytes: 0,
            taint_marked_bytes: 0,
            observers: Vec::new(),
            observe: crate::observe::ObserveMask::NONE,
            pcode_budget_pc: None,
            stdin_buffer: None,
            host_stdin: false,
            host_stdin_reader: None,
            host_stdout: true,
            ttd: TTDRecorder::new(),
            ttd_runtime_snapshots: BTreeMap::new(),
            ttd_snapshot_interval: 0,
            ttd_last_snapshot_inst: 0,
            tick_count: 0,
            tsc_reads: 0,
            external_input_cursor: 0,
            replaying_external_inputs: false,
            strict_external_input_replay: false,
            sym_events: Vec::new(),
            sym_stop_requested: false,
            concolic_stop_on_branch: false,
            vfs: crate::os::vfs::SimVFS::new(),
            solver: fission_solver::Solver::new(),
            block_cache: crate::block_cache::BlockCache::new(),
            single_step: false,
            exit_code: None,
            scratch: None,
            watchpoints: Vec::new(),
            watch_hit: None,
            current_insn_pc: 0,
            current_insn_len: 0,
            breakpoints: std::collections::BTreeSet::new(),
            control_reconvergence_cache: std::collections::HashMap::new(),
            halt_requested: false,
            allowed_code_pcs: None,
            task_switch_requested: false,
            magic_range,
            decode_context,
            cortex_m: crate::arch::cortex_m::CortexMState::at_reset(),
            image_info: None,
            pe_image_info: None,
            signals: crate::os::linux::signal::SignalState::default(),
            win_last_error: 0,
            pc_override: None,
            metrics: crate::metrics::EmulatorMetrics::default(),
            heap_cursor: 0,
            fs_base: 0,
            gs_base: 0,
            clear_child_tid: 0,
            current_tid: 1000,
            callother_result: 0,
            memory_fault: None,
            memory_fault_guest: None,
            last_fault: None,
            exit_signal: None,
            insn_checkpoint: Vec::new(),
            next_translation_revision: 1,
            known_code_revisions: std::collections::HashMap::new(),
            latest_block_revisions: Default::default(),
            active_block_revision: None,
            pending_attempted_insn: None,
            deadline: None,
            next_behavior_event_id: 1,
            blocked_syscall_events: BTreeMap::new(),
        };

        // Default SP if no OS image applies one (bare metal): the top of the
        // stack `loader::map_binary_to_state` maps, which is also where the OS
        // images put theirs.
        let sp_init = crate::loader::default_stack_top(emu.arch.pointer_size == 8);
        let _ = emu.write_register_u64(emu.arch.sp_reg, sp_init);

        if emu.arch.name.starts_with("AARCH64") {
            crate::arch::aarch64::initialize_cpu_state(&mut emu)?;
        }

        // Enable PageFault checks for user-mode RAM after layout is ready.
        emu.state.enforce_page_faults = true;

        Ok(emu)
    }

    /// Bump-allocate `size` bytes from the guest heap (extends `brk` as needed).
    ///
    /// Aligns to 16 bytes. `free` is a no-op for this allocator (no reuse).
    ///
    /// Fails -- for the guest's `malloc`, with `NULL` -- when the break cannot
    /// move that far: the size is the guest's, and `malloc((size_t)-1)` used
    /// to saturate to the top of the address space and ask for all of it.
    pub fn heap_alloc(&mut self, size: u64) -> Result<u64> {
        let size = size
            .max(1)
            .checked_add(15)
            .map(|n| n & !15u64)
            .ok_or_else(|| anyhow::anyhow!("heap_alloc of 0x{size:X} bytes overflows"))?;
        if self.heap_cursor == 0 {
            let base = self.state.page_map.brk.max(self.state.page_map.brk_base);
            if base == 0 {
                self.state.page_map.set_brk_base(0x0000_0000_5000_0000);
            }
            self.heap_cursor = self.state.page_map.brk.max(self.state.page_map.brk_base);
        }
        let ptr = self.heap_cursor;
        let end = ptr
            .checked_add(size)
            .ok_or_else(|| anyhow::anyhow!("heap_alloc of 0x{size:X} bytes overflows"))?;
        if end > self.state.page_map.brk && self.state.page_map.set_brk(end) != end {
            anyhow::bail!("heap_alloc of 0x{size:X} bytes: the break cannot reach 0x{end:X}");
        }
        // Fresh from the allocator's point of view, so zero -- without
        // building a host buffer the size of the request.
        self.state.zero_range(ptr, size);
        self.heap_cursor = end;
        Ok(ptr)
    }

    /// Attach ELF image metadata and apply stack pointer / PC / brk from it.
    pub fn apply_linux_image(
        &mut self,
        info: crate::os::linux::image_info::ImageInfo,
    ) -> Result<()> {
        self.pc = info.entry;
        crate::os::linux::image_info::apply_stack_pointer(self, &info)?;
        self.state.page_map.brk = info.brk;
        self.state.page_map.brk_base = info.brk;
        // Heap bump starts at program break.
        self.heap_cursor = info.brk;

        // Seed VFS so openat/read/mmap (ld.so path) can see the main binary.
        let guest_name = info.execfn.clone();
        let host_path = self.binary.inner().path.clone();
        let bytes = self.binary.inner().data.as_slice().to_vec();
        self.vfs.seed_path(&guest_name, bytes.clone());
        self.vfs.seed_path(&host_path, bytes.clone());
        let execfn_path = std::path::Path::new(&info.execfn);
        let is_host_binary_path = execfn_path == std::path::Path::new(&host_path);
        let exe_link_target = if execfn_path.is_absolute() && !is_host_binary_path {
            info.execfn.clone()
        } else {
            let basename = execfn_path
                .file_name()
                .and_then(|name| name.to_str())
                .filter(|name| !name.is_empty())
                .unwrap_or("guest");
            format!("/fission-guest/{basename}")
        };
        self.vfs.seed_path(&exe_link_target, bytes);
        self.vfs.seed_symlink("/proc/self/exe", exe_link_target);
        if !host_path.is_empty() {
            self.vfs
                .alias_host(&guest_name, std::path::PathBuf::from(&host_path));
            self.vfs
                .alias_host(&host_path, std::path::PathBuf::from(&host_path));
        }
        // Also seed argv[0]-style basenames.
        if let Some(base) = std::path::Path::new(&guest_name)
            .file_name()
            .and_then(|s| s.to_str())
        {
            self.vfs
                .seed_path(base, self.binary.inner().data.as_slice().to_vec());
        }

        self.image_info = Some(info);
        Ok(())
    }

    /// Attach PE image metadata and apply stack pointer / PC from it.
    /// The active stack pointer, whatever this architecture calls it.
    pub fn read_stack_pointer(&mut self) -> u64 {
        let sp = self.arch.sp_reg;
        self.read_register_u64(sp).unwrap_or(0)
    }

    /// Write the active stack pointer.
    pub fn write_stack_pointer(&mut self, value: u64) -> Result<()> {
        let sp = self.arch.sp_reg;
        self.write_register_u64(sp, value)
    }

    /// Commit `ISAModeSwitch` to the decode context: ARM's `setISAMode`.
    ///
    /// SLEIGH models interworking in two halves. `SetISAModeSwitch(value)`
    /// writes the `ISAModeSwitch` register, and `setISAMode()` -- a userop --
    /// copies it into the `TMode` *context*, which is what the decoder reads.
    /// Only the first half is p-code; without the second the decode context
    /// never moves, so a `bx` into the other instruction set kept decoding in
    /// the mode the image started in.
    ///
    /// A mode change invalidates every cached block, because the same
    /// address decodes to different instructions in the two modes and the
    /// translation cache is keyed on the address alone. That is why the flush
    /// is conditional: `bx lr` is how every Thumb function returns, and it
    /// commits Thumb again each time. Flushing on those would be flushing
    /// on every return.
    pub fn commit_isa_mode(&mut self) {
        // Not `unwrap_or(0)`. A failed read would read as "ARM", and switching
        // a Thumb-only image into ARM mode makes every instruction after it
        // nonsense -- ARM has an encoding for nearly every word, so it would
        // not even fail. Leaving the mode alone when the answer is unknown is
        // the only safe direction.
        let Ok(raw) = self.read_register_u64("ISAModeSwitch") else {
            return;
        };
        let Some(wanted) = self.sleigh.isa_mode_override(raw != 0) else {
            return;
        };
        if self.decode_context == Some(wanted) {
            return;
        }
        tracing::debug!(
            "ISA mode -> {} at 0x{:X}",
            if raw != 0 { "Thumb" } else { "ARM" },
            self.pc
        );
        self.decode_context = Some(wanted);
        self.block_cache.flush_all();
    }

    /// The syscall number the guest asked for, in the registry's numbering.
    ///
    /// `None` means the architecture's number has no counterpart -- an honest
    /// "unknown syscall", and better than translating it into an unrelated one.
    pub fn syscall_number(&mut self) -> Option<u64> {
        let abi = crate::os::linux::syscall_conv::SyscallAbi::for_arch(&self.arch);
        let raw = self.read_register_u64(abi.number).unwrap_or(0);
        abi.canonical_number(raw)
    }

    /// The raw number the guest put in the number register, for reporting.
    pub fn raw_syscall_number(&mut self) -> u64 {
        let abi = crate::os::linux::syscall_conv::SyscallAbi::for_arch(&self.arch);
        self.read_register_u64(abi.number).unwrap_or(0)
    }

    /// Argument `n` of the syscall in progress.
    ///
    /// Not the same as [`Self::read_arg`]: a syscall's registers are not its
    /// architecture's *call* registers. x86-64 passes the fourth argument in
    /// `R10` here and `RCX` there, because `syscall` clobbers `RCX`.
    pub fn syscall_arg(&mut self, n: usize) -> u64 {
        let abi = crate::os::linux::syscall_conv::SyscallAbi::for_arch(&self.arch);
        abi.args
            .get(n)
            .and_then(|reg| self.read_register_u64(reg).ok())
            .unwrap_or(0)
    }

    /// All six argument registers, for a report.
    pub fn syscall_args(&mut self) -> [u64; 6] {
        let mut out = [0u64; 6];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = self.syscall_arg(i);
        }
        out
    }

    /// Where a syscall's result goes.
    pub fn set_syscall_return(&mut self, value: u64) -> Result<()> {
        let abi = crate::os::linux::syscall_conv::SyscallAbi::for_arch(&self.arch);
        self.write_register_u64(abi.result, value)
    }

    /// Set the FS segment base, in both places that can be asked for it.
    ///
    /// Ghidra's x86 spec resolves `fs:[x]` in 32/64-bit mode by adding the
    /// `FS_OFFSET` *register*, not by calling the `segment` userop -- the
    /// userop is the 16-bit path. So a base kept only in `self.fs_base` is
    /// invisible to lifted code, which is how every 32-bit PE ended up
    /// reading `fs:[0x18]` as address 0x18.
    pub fn set_fs_base(&mut self, base: u64) {
        self.fs_base = base;
        let _ = self.write_register_u64("FS_OFFSET", base);
    }

    /// The same for GS, which is where 64-bit Windows keeps the TEB and
    /// 64-bit Linux keeps the thread pointer.
    pub fn set_gs_base(&mut self, base: u64) {
        self.gs_base = base;
        let _ = self.write_register_u64("GS_OFFSET", base);
    }

    pub fn apply_windows_image(
        &mut self,
        info: crate::os::windows::image_info::PeImageInfo,
    ) -> Result<()> {
        crate::os::windows::image_info::apply_stack_and_entry(self, &info)?;
        self.pe_image_info = Some(info);
        Ok(())
    }

    /// Queue a Linux signal for later delivery between TBs.
    pub fn raise_signal(&mut self, signo: i32) {
        if self.signals.queue(signo) {
            tracing::info!(
                "Signal {} queued (pending=0x{:X})",
                signo,
                self.signals.pending
            );
        }
    }

    /// Deliver at most one pending unblocked signal. May rewrite PC or halt.
    pub fn process_pending_signals(&mut self) -> Result<bool> {
        use crate::os::linux::signal::DeliverResult;
        // Checked between every two blocks; nearly always nothing is pending.
        if self.signals.pending == 0 {
            return Ok(true);
        }
        match self.signals.take_delivery(self.pc) {
            DeliverResult::None => Ok(true),
            DeliverResult::Ignored { signo } => {
                tracing::debug!("Signal {} ignored", signo);
                Ok(true)
            }
            DeliverResult::Stop { signo } => {
                tracing::info!("Signal {} stop (single-thread: resume)", signo);
                Ok(true)
            }
            DeliverResult::Terminate { signo } => {
                tracing::warn!("Signal {} → process terminate", signo);
                self.exit_signal = Some(signo);
                self.halt_requested = true;
                Ok(false)
            }
            DeliverResult::Handler {
                signo,
                handler,
                old_pc,
            } => {
                tracing::info!(
                    "Deliver signal {} to handler 0x{:X} (return PC 0x{:X})",
                    signo,
                    handler,
                    old_pc
                );
                let saved_regs = self.register_state_at(old_pc);
                self.signals.set_current_frame_registers(saved_regs);

                // Honor the 128-byte System V AMD64 red zone and 16-byte stack alignment
                // before pushing the return address for the handler frame.
                let sp_reg = self.arch.sp_reg;
                let ptr_size = self.arch.pointer_size as u64;
                if let Ok(sp) = self.read_register_u64(sp_reg) {
                    let red_zone = if ptr_size == 8 { 128 } else { 0 };
                    let aligned_sp = sp.saturating_sub(red_zone) & !0xF;
                    let new_sp = aligned_sp.saturating_sub(ptr_size);
                    let _ = self.write_register_u64(sp_reg, new_sp);
                    let ram = self.state.ram_space();
                    if ptr_size == 8 {
                        let _ = self.state.write_space(ram, new_sp, &old_pc.to_le_bytes());
                    } else {
                        let _ = self
                            .state
                            .write_space(ram, new_sp, &(old_pc as u32).to_le_bytes());
                    }
                }
                // First argument: signo in the first integer arg register when possible.
                let _ = self.write_arg0_signo(signo as u64);
                self.pc = handler;
                Ok(true)
            }
        }
    }

    fn write_arg0_signo(&mut self, signo: u64) -> Result<()> {
        // Best-effort: use arch calling convention first integer arg register.
        let regs = self.arch.cc.arg_regs();
        if let Some(reg) = regs.first() {
            self.write_register_u64(reg, signo)?;
        }
        Ok(())
    }

    /// Register a dynamic-analysis watcher.
    ///
    /// Flushes the block cache whenever this widens what needs instrumenting:
    /// blocks compiled before now were compiled against the older mask and
    /// carry none of the newly-wanted callbacks. QEMU does the same on plugin
    /// load, and for the same reason.
    pub fn add_observer(&mut self, observer: Box<dyn crate::observe::Observer>) {
        self.observers.push(observer);
        self.recompute_observe_mask();
    }

    /// What needs instrumenting: the union of every observer's interest and
    /// whatever the debugger surface needs.
    ///
    /// One place, because there are now two sources. Setting the mask from
    /// `add_observer` alone meant `take_observers` reset it to `NONE` and
    /// silently disarmed any watchpoint.
    fn recompute_observe_mask(&mut self) {
        let mut mask = crate::observe::ObserveMask::NONE;
        for observer in &self.observers {
            mask = mask.union(observer.interest());
        }
        if !self.watchpoints.is_empty() {
            mask.mem = true;
            // For the instruction address in the hit: without it a watchpoint
            // can say what was written and not by what.
            mask.insn = true;
        }
        if mask != self.observe {
            // The compare hook is read by the interpreter as it runs, not
            // when a block is decoded, so turning it on or off leaves every
            // decoded block valid. A fuzzer turns it on for one run in many.
            let decoded_with =
                |m: crate::observe::ObserveMask| crate::observe::ObserveMask { cmp: false, ..m };
            let flush = decoded_with(mask) != decoded_with(self.observe);
            self.observe = mask;
            if flush {
                self.block_cache.flush_all();
            }
        }
    }

    /// Remove the observers `remove` picks and hand them back, in
    /// registration order; the rest stay registered.
    pub fn remove_observers(
        &mut self,
        mut remove: impl FnMut(&dyn crate::observe::Observer) -> bool,
    ) -> Vec<Box<dyn crate::observe::Observer>> {
        let (removed, kept) = std::mem::take(&mut self.observers)
            .into_iter()
            .partition(|o| remove(o.as_ref()));
        self.observers = kept;
        self.recompute_observe_mask();
        removed
    }

    /// Hand back everything registered, in registration order.
    ///
    /// Observers are owned by the emulator while it runs, so a caller reads
    /// its results out afterwards rather than keeping a handle across the
    /// run.
    pub fn take_observers(&mut self) -> Vec<Box<dyn crate::observe::Observer>> {
        let taken = std::mem::take(&mut self.observers);
        self.recompute_observe_mask();
        taken
    }

    /// The registered observers, in registration order, without removing them.
    pub fn observers(&self) -> &[Box<dyn crate::observe::Observer>] {
        &self.observers
    }

    /// The registered observers, mutably: for an owner that keeps state in
    /// its observer rather than behind a lock it shares with it. What each
    /// observer is interested in was read when it was added
    /// ([`Self::add_observer`]); changing that here has no effect.
    pub fn observers_mut(&mut self) -> &mut [Box<dyn crate::observe::Observer>] {
        &mut self.observers
    }

    pub fn observe_mask(&self) -> crate::observe::ObserveMask {
        self.observe
    }

    /// Turn the per-byte shadow layer on or off.
    ///
    /// Flushes the block cache: whether a block carries shadow callbacks is
    /// decided when it is compiled, so blocks compiled under the old mode
    /// carry the old decision.
    pub fn set_shadow_mode(&mut self, mode: crate::observe::ShadowMode) {
        if mode != self.shadow_mode {
            self.shadow_mode = mode;
            self.block_cache.flush_all();
        }
    }

    pub fn shadow_mode(&self) -> crate::observe::ShadowMode {
        self.shadow_mode
    }

    /// Declare a range of guest memory as untrusted input.
    ///
    /// Turns the shadow layer on if it is off: marking a source and then not
    /// propagating it would report nothing and look like a clean run, which is
    /// the worst answer available. Honors [`MAX_TAINT_MARKED_BYTES`] and checked
    /// guest-width address bounds.
    pub fn taint_range(&mut self, addr: u64, len: u64, label: impl Into<String>) {
        if !matches!(self.shadow_mode, crate::observe::ShadowMode::Taint) {
            self.set_shadow_mode(crate::observe::ShadowMode::Taint);
        }
        let budget = MAX_TAINT_MARKED_BYTES.saturating_sub(self.taint_marked_bytes);
        let span = crate::pcode::page_map::guest_addr_span(addr, self.state.page_map.is_64bit);
        let to_mark = len.min(budget).min(span);
        if to_mark == 0 {
            return;
        }
        let set = self.taint.add_source(crate::taint::TaintSource {
            label: label.into(),
            pc: self.pc,
            addr,
            len: to_mark,
        });
        let ram = self.state.ram_space();
        let mut marked = 0u64;
        for i in 0..to_mark {
            let Some(at) = addr.checked_add(i) else {
                break;
            };
            self.state.set_shadow_memory(ram, at, set);
            marked += 1;
        }
        self.taint_marked_bytes = self.taint_marked_bytes.saturating_add(marked);
    }

    /// Mark transferred stdin bytes in symbolic shadow memory (when not in
    /// pure taint mode, which owns shadow slots via [`Self::taint_range`]),
    /// honoring [`MAX_SYMBOLIC_STDIN_BYTES`] and guest address bounds.
    pub(crate) fn mark_symbolic_stdin_range(&mut self, addr: u64, len: usize) {
        if matches!(self.shadow_mode, crate::observe::ShadowMode::Taint) || len == 0 {
            return;
        }
        let budget = MAX_SYMBOLIC_STDIN_BYTES.saturating_sub(self.symbolic_stdin_bytes);
        let span = usize::try_from(crate::pcode::page_map::guest_addr_span(
            addr,
            self.state.page_map.is_64bit,
        ))
        .unwrap_or(usize::MAX);
        let to_mark = len.min(budget).min(span);
        if to_mark == 0 {
            return;
        }
        let ram = self.state.ram_space();
        let mut marked = 0usize;
        for i in 0..to_mark {
            let Some(at) = addr.checked_add(i as u64) else {
                break;
            };
            let node = self
                .solver
                .register_var(format!("stdin_{at}"), crate::bit_width_from_byte_size(1));
            self.state.set_shadow_memory(ram, at, node);
            marked += 1;
        }
        self.symbolic_stdin_bytes = self.symbolic_stdin_bytes.saturating_add(marked);
    }

    /// The taint set on a register's first byte, if any.
    ///
    /// First byte, not all of them: a tainted value reaching a sink is the
    /// finding, and a register whose low byte is clean while a higher one is
    /// tainted is still a tainted register.
    pub fn register_taint(&mut self, name: &str) -> Option<u32> {
        let (space_id, offset, size) = self
            .register_map
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)?;
        (0..u64::from(size).min(8)).find_map(|i| self.state.get_shadow_memory(space_id, offset + i))
    }

    pub(crate) fn note_guest_instruction(&mut self, pc: u64, len: u32) {
        self.current_insn_pc = pc;
        self.current_insn_len = len;
        if !matches!(self.shadow_mode, crate::observe::ShadowMode::Taint) {
            return;
        }
        self.taint.expire_control_scopes_at(pc);
    }

    pub(crate) fn record_memory_fault(
        &mut self,
        operation: &str,
        space_id: u64,
        offset: u64,
        size: usize,
        error: anyhow::Error,
    ) {
        if self.memory_fault.is_none() {
            self.metrics.memory_faults = self.metrics.memory_faults.saturating_add(1);
            let guest_pc = self.current_instruction_pc();
            self.memory_fault_guest = GuestFault::from_error(guest_pc, &error);
            self.memory_fault = Some(format!(
                "memory {operation} failed at guest PC 0x{guest_pc:X}, space {space_id} offset 0x{offset:X} size {size}: {error}"
            ));
        }
    }

    /// Note the pre-instruction value of every register in `writes`, so a
    /// fault inside the instruction can put them back.
    pub(crate) fn checkpoint_instruction(&mut self, writes: &[(u64, u32)]) {
        self.insn_checkpoint.clear();
        let reg = self.state.register_space();
        for &(offset, size) in writes {
            let size = size.min(8);
            let mut bytes = [0u8; 8];
            if self
                .state
                .read_into(reg, offset, &mut bytes[..size as usize])
                .is_err()
            {
                continue;
            }
            let mut shadow = [None; 8];
            for (i, slot) in shadow.iter_mut().enumerate().take(size as usize) {
                *slot = self.state.get_shadow_memory(reg, offset + i as u64);
            }
            self.insn_checkpoint.push((offset, size, bytes, shadow));
        }
    }

    /// Undo the register writes of the instruction that faulted. Latest
    /// first, so where two entries overlap the older value wins.
    fn restore_instruction_checkpoint(&mut self) {
        let reg = self.state.register_space();
        for (offset, size, bytes, shadow) in
            std::mem::take(&mut self.insn_checkpoint).into_iter().rev()
        {
            let _ = self.state.write_space(reg, offset, &bytes[..size as usize]);
            for (i, set) in shadow.iter().enumerate().take(size as usize) {
                match set {
                    Some(set) => self.state.set_shadow_memory(reg, offset + i as u64, *set),
                    None => self.state.clear_shadow_memory(reg, offset + i as u64),
                }
            }
        }
    }

    /// A guest memory access faulted in the instruction at `fault.pc`.
    ///
    /// The instruction does not retire: its register writes are undone, the
    /// count drops it again and the PC is left on it, which is what a CPU
    /// reports for a synchronous fault. A guest whose OS delivers fault
    /// signals (Linux) then gets `SIGSEGV` -- its handler if it installed
    /// one, otherwise the default action, which terminates the process
    /// (`exit_signal`). Elsewhere it is an error naming the instruction.
    ///
    /// Stores the instruction made before the faulting one are not undone;
    /// re-running it after a handler returns writes them again from the same
    /// registers.
    ///
    /// Returns what `run_instruction` returns: `Ok(false)` when the run must
    /// stop.
    pub(crate) fn deliver_memory_fault(
        &mut self,
        fault: GuestFault,
        message: String,
    ) -> Result<bool> {
        self.restore_instruction_checkpoint();
        self.inst_count = self.inst_count.saturating_sub(1);
        self.pc = fault.pc;
        self.metrics.stop_pc = fault.pc;
        // A load or store at an HLE import stub. A stub is a code trampoline
        // the emulator dispatches calls on, never memory, so the program was
        // reaching an imported *data* object (`optind`, `stdout`,
        // `program_invocation_name`) whose GOT/IAT slot the HLE filled with a
        // stub. That is a gap in the model, not a fault in the program: stop
        // and name it, and deliver no signal the program would never get.
        if fault.access != crate::pcode::page_map::AccessKind::Execute
            && let Some(import) = self.os.resolve_stub(&self.binary, fault.addr)
        {
            self.metrics.exit_reason = Some("unmodelled_import_data".into());
            self.last_fault = None;
            return Err(anyhow::anyhow!(
                "{message}: 0x{:x} is the HLE stub for the import `{import}`; the program \
                 accessed it as data, and imported data objects are not modelled",
                fault.addr
            ));
        }
        self.last_fault = Some(fault);
        if !self.os.delivers_fault_signals() {
            self.metrics.exit_reason = Some("memory_fault".into());
            return Err(anyhow::anyhow!(message));
        }
        use crate::os::linux::signal::{SA_SIGINFO, SigAction, sig};
        let signo = sig::SIGSEGV;
        // Linux `force_sig_fault`: a synchronous fault cannot be blocked or
        // ignored away -- either resets the signal to its default action.
        let blocked = self.signals.blocked_mask() & (1u64 << (signo - 1)) != 0;
        if blocked || self.signals.action(signo) == SigAction::Ignore {
            self.signals.set_action(signo, SigAction::Default, 0);
            let mask = self.signals.blocked_mask() & !(1u64 << (signo - 1));
            self.signals.set_blocked_mask(mask);
        }
        match self.signals.action(signo) {
            SigAction::Handler(_) => {
                let siginfo = self.signals.flags[signo as usize] & SA_SIGINFO != 0;
                self.raise_signal(signo);
                // Delivered now, not between blocks: the handler runs before
                // anything else does, as it would on hardware.
                self.process_pending_signals()?;
                if siginfo && self.write_fault_siginfo(signo, &fault).is_err() {
                    // No room for the frame: the kernel kills the process.
                    self.signals.pop_frame();
                    return Ok(self.terminate_by_fault(signo, &message));
                }
                Ok(!self.halt_requested)
            }
            _ => Ok(self.terminate_by_fault(signo, &message)),
        }
    }

    fn terminate_by_fault(&mut self, signo: i32, message: &str) -> bool {
        tracing::info!("{message}: signal {signo}, default action terminates the process");
        self.metrics.exit_reason = Some("memory_fault".into());
        self.exit_signal = Some(signo);
        self.halt_requested = true;
        false
    }

    /// Give an `SA_SIGINFO` handler the fault's `siginfo_t`: below the frame
    /// delivery built, second argument. The third (`ucontext_t *`) is null:
    /// the signal frame does not model one.
    fn write_fault_siginfo(&mut self, signo: i32, fault: &GuestFault) -> Result<()> {
        const SIGINFO_SIZE: u64 = 128;
        let ptr_size = u64::from(self.arch.pointer_size);
        let sp = self.read_register_u64(self.arch.sp_reg)?;
        // Above it the frame `process_pending_signals` pushed; keep the
        // handler's stack aligned the way it set it up.
        let info = sp.wrapping_sub(SIGINFO_SIZE) & !0xF;
        let mut bytes = vec![0u8; SIGINFO_SIZE as usize];
        bytes[0..4].copy_from_slice(&signo.to_le_bytes());
        bytes[8..12].copy_from_slice(&fault.si_code().to_le_bytes());
        // `si_addr` follows three ints, aligned to a pointer.
        let addr_at = if ptr_size == 8 { 16 } else { 12 };
        bytes[addr_at..addr_at + ptr_size as usize]
            .copy_from_slice(&fault.addr.to_le_bytes()[..ptr_size as usize]);
        // The return address `process_pending_signals` put at `sp` moves
        // down with the stack, so a handler that returns still finds it.
        let ram = self.state.ram_space();
        let ret = self.state.read_space(ram, sp, ptr_size as usize)?;
        self.state.write_space(ram, info, &bytes)?;
        let frame = info.wrapping_sub(ptr_size);
        self.state.write_space(ram, frame, &ret)?;
        self.write_register_u64(self.arch.sp_reg, frame)?;
        let regs: Vec<_> = self.arch.cc.arg_regs().iter().take(3).copied().collect();
        if let Some(reg) = regs.get(1) {
            self.write_register_u64(reg, info)?;
        }
        if let Some(reg) = regs.get(2) {
            self.write_register_u64(reg, 0)?;
        }
        Ok(())
    }

    pub(crate) fn current_instruction_pc(&self) -> u64 {
        self.current_insn_pc
    }

    pub(crate) fn current_instruction_fallthrough(&self) -> u64 {
        self.current_insn_pc
            .wrapping_add(u64::from(self.current_insn_len))
    }

    pub(crate) fn snapshot_taint_op(
        &self,
        op: &fission_pcode_ir::ir::PcodeOp,
        memory_address: Option<(u64, u64)>,
    ) -> Option<TaintOpSnapshot> {
        if !matches!(self.shadow_mode, crate::observe::ShadowMode::Taint) {
            return None;
        }
        let inputs = op
            .inputs
            .iter()
            .map(|input| {
                if input.is_constant {
                    Vec::new()
                } else {
                    (0..u64::from(input.size).min(64))
                        .filter_map(|byte| {
                            self.state
                                .get_shadow_memory(input.space_id, input.offset + byte)
                        })
                        .collect()
                }
            })
            .collect();
        let loaded_bytes = if op.opcode == fission_pcode_ir::ir::PcodeOpcode::Load {
            if let (Some((space, address)), Some(output)) = (memory_address, op.output.as_ref()) {
                (0..u64::from(output.size).min(64))
                    .map(|offset| self.state.get_shadow_memory(space, address + offset))
                    .collect()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        Some(TaintOpSnapshot {
            inputs,
            loaded_bytes,
        })
    }

    /// Start an implicit-flow scope only when the predicate is tainted and a
    /// bounded intraprocedural CFG proof identifies a concrete join.
    pub(crate) fn note_tainted_conditional_branch(
        &mut self,
        branch_pc: u64,
        condition_space: u64,
        condition_offset: u64,
        taken_pc: u64,
        fallthrough_pc: u64,
    ) {
        if !matches!(self.shadow_mode, crate::observe::ShadowMode::Taint)
            || taken_pc == fallthrough_pc
        {
            return;
        }
        let Some(predicate_set) = self
            .state
            .get_shadow_memory(condition_space, condition_offset)
        else {
            return;
        };
        let key = (branch_pc, taken_pc, fallthrough_pc);
        let join_pc = self
            .control_reconvergence_cache
            .get(&key)
            .copied()
            .unwrap_or_else(|| {
                let join = crate::control_flow::conditional_reconvergence(
                    &self.binary,
                    &self.state,
                    &self.sleigh,
                    self.decode_context,
                    branch_pc,
                    taken_pc,
                    fallthrough_pc,
                );
                if self.control_reconvergence_cache.len() >= 4096 {
                    self.control_reconvergence_cache.clear();
                }
                self.control_reconvergence_cache.insert(key, join);
                join
            });
        if let Some(join_pc) = join_pc {
            self.taint
                .begin_control_scope(branch_pc, join_pc, predicate_set);
        }
    }

    /// Propagate direct-data and active control provenance through this p-code operation.
    pub(crate) fn apply_taint_to_op_with_snapshot(
        &mut self,
        op: &fission_pcode_ir::ir::PcodeOp,
        memory_address: Option<(u64, u64)>,
        snapshot: Option<&TaintOpSnapshot>,
    ) {
        if !matches!(self.shadow_mode, crate::observe::ShadowMode::Taint) {
            return;
        }

        use fission_pcode_ir::ir::PcodeOpcode;
        if op.opcode == PcodeOpcode::CBranch {
            return;
        }

        if let Some(snapshot) = snapshot {
            self.apply_interpreter_taint_snapshot(op, memory_address, snapshot);
            return;
        }

        let input_sets = op
            .inputs
            .iter()
            .flat_map(|input| {
                (0..if input.is_constant {
                    0
                } else {
                    u64::from(input.size).min(64)
                })
                    .filter_map(|byte| {
                        self.state
                            .get_shadow_memory(input.space_id, input.offset + byte)
                    })
            })
            .collect::<Vec<_>>();
        let mut data_set = None;
        let mut control_set = self.taint.active_control_set();
        for input_set in input_sets {
            if let Some(projected) = self.taint.data_projection(input_set) {
                data_set = self.taint.union(data_set, Some(projected));
            }
            if let Some(projected) = self.taint.control_projection(input_set) {
                control_set = self.taint.union(control_set, Some(projected));
            }
        }

        match op.opcode {
            PcodeOpcode::Load => {
                let Some(out) = op.output.as_ref() else {
                    return;
                };
                let Some((space, addr)) = memory_address else {
                    return;
                };
                for offset in 0..u64::from(out.size).min(64) {
                    let memory_set = self.state.get_shadow_memory(space, addr + offset);
                    let memory_data = memory_set.and_then(|set| self.taint.data_projection(set));
                    let memory_control =
                        memory_set.and_then(|set| self.taint.control_projection(set));
                    let output_data = self
                        .state
                        .get_shadow_memory(out.space_id, out.offset + offset)
                        .and_then(|set| self.taint.data_projection(set));
                    let output_control = self
                        .state
                        .get_shadow_memory(out.space_id, out.offset + offset)
                        .and_then(|set| self.taint.control_projection(set));
                    let direct = self.taint.union(data_set, memory_data);
                    let direct = self.taint.union(direct, output_data);
                    let implicit = self.taint.union(control_set, memory_control);
                    let implicit = self.taint.union(implicit, output_control);
                    let propagated = self.taint.union(direct, implicit);
                    self.set_taint_shadow_byte(out.space_id, out.offset + offset, propagated);
                }
            }
            PcodeOpcode::Store => {
                let Some((space, addr)) = memory_address else {
                    return;
                };
                for offset in 0..u64::from(op.inputs.get(2).map_or(0, |input| input.size)).min(64) {
                    let value_set = self.state.get_shadow_memory(space, addr + offset);
                    let value_data = value_set.and_then(|set| self.taint.data_projection(set));
                    let value_control =
                        value_set.and_then(|set| self.taint.control_projection(set));
                    let direct = self.taint.union(data_set, value_data);
                    let implicit = self.taint.union(control_set, value_control);
                    let propagated = self.taint.union(direct, implicit);
                    self.set_taint_shadow_byte(space, addr + offset, propagated);
                }
                self.invalidate_control_reconvergence_for_write(
                    space,
                    addr,
                    op.inputs[2].size as u64,
                );
            }
            _ => {
                if let Some(out) = op.output.as_ref().filter(|output| !output.is_constant) {
                    let propagated = self.taint.union(data_set, control_set);
                    for offset in 0..u64::from(out.size).min(64) {
                        self.set_taint_shadow_byte(out.space_id, out.offset + offset, propagated);
                    }
                }
            }
        }
    }

    fn apply_interpreter_taint_snapshot(
        &mut self,
        op: &fission_pcode_ir::ir::PcodeOp,
        memory_address: Option<(u64, u64)>,
        snapshot: &TaintOpSnapshot,
    ) {
        use fission_pcode_ir::ir::PcodeOpcode;

        let mut data = None;
        let mut control = self.taint.active_control_set();
        for set in snapshot.inputs.iter().flatten().copied() {
            let direct = self.taint.data_projection(set);
            data = self.taint.union(data, direct);
            let implicit = self.taint.control_projection(set);
            control = self.taint.union(control, implicit);
        }

        match op.opcode {
            PcodeOpcode::Store => {
                if let Some((space, address)) = memory_address {
                    let propagated = self.taint.union(data, control);
                    let size = u64::from(op.inputs.get(2).map_or(0, |input| input.size)).min(64);
                    for offset in 0..size {
                        self.set_taint_shadow_byte(space, address + offset, propagated);
                    }
                    self.invalidate_control_reconvergence_for_write(space, address, size);
                }
            }
            PcodeOpcode::Load => {
                let Some(output) = op.output.as_ref().filter(|output| !output.is_constant) else {
                    return;
                };
                for offset in 0..u64::from(output.size).min(64) {
                    let memory_set = snapshot
                        .loaded_bytes
                        .get(offset as usize)
                        .copied()
                        .flatten();
                    let memory_data = memory_set.and_then(|set| self.taint.data_projection(set));
                    let memory_control =
                        memory_set.and_then(|set| self.taint.control_projection(set));
                    let byte_data = self.taint.union(data, memory_data);
                    let byte_control = self.taint.union(control, memory_control);
                    let propagated = self.taint.union(byte_data, byte_control);
                    self.set_taint_shadow_byte(output.space_id, output.offset + offset, propagated);
                }
            }
            _ => {
                if let Some(output) = op.output.as_ref().filter(|output| !output.is_constant) {
                    let propagated = self.taint.union(data, control);
                    for offset in 0..u64::from(output.size).min(64) {
                        self.set_taint_shadow_byte(
                            output.space_id,
                            output.offset + offset,
                            propagated,
                        );
                    }
                }
            }
        }
    }

    fn set_taint_shadow_byte(&mut self, space: u64, offset: u64, set: Option<u32>) {
        if let Some(set) = set {
            self.state.set_shadow_memory(space, offset, set);
        } else {
            self.state.clear_shadow_memory(space, offset);
        }
    }

    pub(crate) fn invalidate_control_reconvergence_for_write(
        &mut self,
        space: u64,
        address: u64,
        size: u64,
    ) {
        if space != self.state.ram_space() || size == 0 {
            return;
        }
        let write_end = address.saturating_add(size);
        let touches_code = self.binary.inner().sections.iter().any(|section| {
            if !section.is_executable {
                return false;
            }
            let section_end = section
                .virtual_address
                .saturating_add(section.virtual_size.max(section.file_size));
            address < section_end && section.virtual_address < write_end
        });
        if touches_code {
            self.control_reconvergence_cache.clear();
        }
    }

    pub(crate) fn resolve_code_revision(
        &mut self,
        entry_pc: u64,
        insns: &[crate::block::GuestInsn],
    ) -> crate::observe::CodeRevisionId {
        let mapping_epoch = self.block_cache.epoch();
        let code_hash = self.hash_block_bytes(insns);
        let key = (entry_pc, mapping_epoch, code_hash);
        let rev = if let Some(&existing) = self.known_code_revisions.get(&key) {
            existing
        } else {
            let translation_revision = self.next_translation_revision;
            self.next_translation_revision = self.next_translation_revision.saturating_add(1);
            let created = crate::observe::CodeRevisionId {
                entry_pc,
                mapping_epoch,
                translation_revision,
                code_hash,
            };
            self.known_code_revisions.insert(key, created);
            created
        };
        self.latest_block_revisions.insert(entry_pc, rev);
        rev
    }

    fn hash_block_bytes(&mut self, insns: &[crate::block::GuestInsn]) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let ram = self.state.ram_space();
        for insn in insns {
            for b in insn.pc.to_le_bytes() {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
            for b in insn.len.to_le_bytes() {
                h ^= u64::from(b);
                h = h.wrapping_mul(0x0100_0000_01b3);
            }
            let len = usize::from(u16::try_from(insn.len).unwrap_or(16)).min(16);
            if let Ok(bytes) = self.state.read_space(ram, insn.pc, len) {
                for b in bytes {
                    h ^= u64::from(b);
                    h = h.wrapping_mul(0x0100_0000_01b3);
                }
            }
        }
        h
    }

    pub(crate) fn notify_translate_revision(
        &mut self,
        revision: crate::observe::CodeRevisionId,
        insns: &[(u64, u32)],
    ) {
        self.latest_block_revisions
            .insert(revision.entry_pc, revision);
        for o in &mut self.observers {
            o.on_translate_revision(revision, insns);
        }
    }

    /// Set or clear the optional allowlist of guest code addresses permitted during a run.
    pub fn set_allowed_code_pcs(&mut self, allowed: Option<Arc<std::collections::BTreeSet<u64>>>) {
        self.allowed_code_pcs = allowed
            .filter(|allowed| !allowed.is_empty())
            .map(|allowed| allowed.iter().copied().collect());
    }

    pub(crate) fn notify_block(&mut self, pc: u64) {
        if self.pending_attempted_insn.is_some() {
            let faulted = self.memory_fault.is_some();
            self.settle_pending_instruction(faulted);
        }
        let rev = self
            .active_block_revision
            .filter(|rev| rev.entry_pc == pc)
            .or_else(|| self.latest_block_revisions.get(&pc).copied())
            .or_else(|| self.block_cache.block_revision(pc))
            .unwrap_or_else(|| {
                crate::observe::CodeRevisionId::untracked(pc, self.block_cache.epoch())
            });
        self.active_block_revision = Some(rev);
        for o in &mut self.observers {
            o.on_block_revision(rev);
        }
        if let Some(allowed) = &self.allowed_code_pcs
            && !allowed.contains(&pc)
        {
            self.halt_requested = true;
        }
    }

    pub(crate) fn notify_insn(&mut self, pc: u64) {
        if self.memory_fault.is_some() {
            self.settle_pending_instruction(true);
            return;
        }
        self.settle_pending_instruction(false);
        self.current_insn_pc = pc;
        let len = self.current_insn_len;
        let rev = self
            .active_block_revision
            .or_else(|| self.latest_block_revisions.get(&pc).copied())
            .unwrap_or_else(|| {
                crate::observe::CodeRevisionId::untracked(pc, self.block_cache.epoch())
            });
        self.pending_attempted_insn = Some((rev, pc, len));
        for o in &mut self.observers {
            o.on_insn_attempt(rev, pc, len);
        }
    }

    pub(crate) fn settle_pending_instruction(&mut self, faulted: bool) {
        let Some((rev, pc, len)) = self.pending_attempted_insn.take() else {
            return;
        };
        if faulted {
            for o in &mut self.observers {
                o.on_insn_fault(rev, pc, len);
            }
        } else {
            for o in &mut self.observers {
                o.on_insn_retire(rev, pc, len);
            }
        }
    }

    pub(crate) fn finish_block_observation(&mut self, faulted: bool) {
        self.settle_pending_instruction(faulted);
        self.active_block_revision = None;
    }

    /// An indirect call or jump at `site` is about to go to `target`.
    pub(crate) fn notify_indirect(
        &mut self,
        site: u64,
        site_len: u32,
        target: u64,
        kind: crate::observe::IndirectKind,
    ) {
        if self.observers.is_empty() {
            return;
        }
        let ram = self.state.ram_space();
        let site_bytes = self
            .state
            .read_space(ram, site, site_len as usize)
            .unwrap_or_default();
        // The target's instruction length is unknown here, and the window may
        // run into an unmapped page: keep the readable prefix.
        let readable = self
            .state
            .page_map
            .readable_extent(target, crate::observe::INDIRECT_TARGET_WINDOW);
        let target_bytes = if readable == 0 {
            Vec::new()
        } else {
            self.state
                .read_space(ram, target, readable)
                .unwrap_or_default()
        };
        let transfer = crate::observe::IndirectTransfer {
            kind,
            thread: self.current_tid,
            site,
            site_bytes,
            target,
            target_bytes,
            decode_context: self.decode_context,
        };
        for o in &mut self.observers {
            o.on_indirect_transfer(&transfer);
        }
    }

    /// A guest read or write of RAM.
    ///
    /// Only RAM: a register access is not what an observer asking about
    /// "memory" means, and every p-code op touches registers.
    pub(crate) fn notify_mem(&mut self, addr: u64, size: u32, write: bool, value: u64) {
        if !self.watchpoints.is_empty() && self.watch_hit.is_none() {
            let end = addr.saturating_add(u64::from(size));
            if let Some(watch) = self.watchpoints.iter().find(|w| {
                (if write { w.on_write } else { w.on_read })
                    && addr < w.start.saturating_add(w.len)
                    && w.start < end
            }) {
                self.watch_hit = Some(WatchHit {
                    address: addr,
                    size,
                    write,
                    value,
                    pc: self.current_insn_pc,
                    step: self.inst_count,
                    watch: *watch,
                });
            }
        }
        for o in &mut self.observers {
            o.on_mem(addr, size, write, value);
        }
    }

    pub(crate) fn next_behavior_event_id(&mut self) -> u64 {
        let id = self.next_behavior_event_id.max(1);
        self.next_behavior_event_id = id.wrapping_add(1).max(1);
        id
    }

    pub(crate) fn track_blocked_syscall(&mut self, task_id: u64, event_id: u64) {
        if event_id != 0 {
            self.blocked_syscall_events.insert(task_id, event_id);
        }
    }

    pub(crate) fn flush_resumed_blocked_syscall(&mut self) {
        let task_id = self.current_tid;
        let Some(event_id) = self.blocked_syscall_events.remove(&task_id) else {
            return;
        };
        if self.observers.is_empty() {
            return;
        }
        let abi = crate::os::linux::syscall_conv::SyscallAbi::for_arch(&self.arch);
        let ret = self.read_register_u64(abi.result).ok();
        let errno = ret.and_then(|value| {
            crate::os::linux::decode_linux_syscall_errno(value, self.arch.pointer_size)
        });
        let outcome = match errno {
            Some(err) => crate::observe::CallOutcome::error(
                ret,
                Some(err),
                Some("interrupted or failed after blocking".into()),
            ),
            None => crate::observe::CallOutcome::resumed_guest(ret),
        };
        self.notify_syscall_complete(event_id, task_id, &outcome);
    }

    pub(crate) fn notify_syscall_attempt(&mut self, attempt: &crate::observe::SyscallAttempt) {
        for o in &mut self.observers {
            o.on_syscall_attempt(attempt);
        }
    }

    pub(crate) fn notify_syscall_complete(
        &mut self,
        event_id: u64,
        task_id: u64,
        outcome: &crate::observe::CallOutcome,
    ) {
        for o in &mut self.observers {
            o.on_syscall_complete(event_id, task_id, outcome);
        }
    }

    pub(crate) fn notify_hle_attempt(&mut self, attempt: &crate::observe::HleAttempt) {
        for o in &mut self.observers {
            o.on_hle_attempt(attempt);
        }
    }

    pub(crate) fn notify_hle_complete(
        &mut self,
        event_id: u64,
        task_id: u64,
        outcome: &crate::observe::CallOutcome,
    ) {
        for o in &mut self.observers {
            o.on_hle_complete(event_id, task_id, outcome);
        }
    }

    /// Best-effort side-effect-free snapshot of up to 6 ABI entry arguments
    /// for HLE dispatch observation (reads registers and readonly RAM slots).
    pub(crate) fn read_hle_entry_args(&mut self) -> [u64; 6] {
        let mut out = [0u64; 6];
        let regs: Vec<&'static str> = self.arch.cc.arg_regs().to_vec();
        let ptr_size = usize::from(self.arch.pointer_size).min(8);
        let sp = self.read_register_u64(self.arch.sp_reg).unwrap_or(0);
        let ram = self.state.ram_space();
        for (idx, slot) in out.iter_mut().enumerate() {
            if let Some(&reg) = regs.get(idx) {
                *slot = self.read_register_u64(reg).unwrap_or(0);
            } else if sp != 0 {
                let offset = self.arch.cc.stack_arg_offset(idx - regs.len());
                if let Ok(bytes) =
                    self.state
                        .read_space_readonly(ram, sp.wrapping_add(offset), ptr_size)
                {
                    *slot = crate::arch::calling_convention::le_bytes_to_u64(&bytes);
                }
            }
        }
        out
    }

    pub(crate) fn read_return_val_best_effort(&mut self) -> Option<u64> {
        let reg = self.arch.cc.return_reg();
        self.read_register_u64(reg).ok()
    }

    /// Dispatch one HLE stub while capturing entry attempt metadata and
    /// correlating its completion outcome (`Succeeded` vs `HleMiss` vs `Error`
    /// vs `Halted`/`Blocked`/`Deadlocked`).
    pub(crate) fn dispatch_hle_observed(
        &mut self,
        magic_pc: u64,
        func_name: &str,
    ) -> Result<HleResult> {
        let observe_hle = !self.observers.is_empty() && func_name != "syscall";
        let task_id = self.current_tid;
        let event_id = if observe_hle {
            let id = self.next_behavior_event_id();
            let args = self.read_hle_entry_args();
            let attempt = crate::observe::HleAttempt {
                event_id: id,
                task_id,
                pc: magic_pc,
                name: func_name.to_string(),
                args,
            };
            self.notify_hle_attempt(&attempt);
            id
        } else {
            0
        };

        let hle_misses_before = self.metrics.hle_miss_count(func_name);
        let os_ref = Arc::clone(&self.os);
        let result = os_ref.dispatch_hle(self, func_name);

        if observe_hle && event_id != 0 {
            let hle_missed = self.metrics.hle_miss_count(func_name) > hle_misses_before;
            let ret = self.read_return_val_best_effort();
            let outcome = match &result {
                Err(err) => crate::observe::CallOutcome::error(
                    ret,
                    None,
                    Some(format!("HLE dispatch failed: {err}")),
                ),
                Ok(_) if hle_missed => crate::observe::CallOutcome::hle_miss(
                    ret,
                    format!("unimplemented HLE stub `{func_name}` returned synthetic fallback"),
                ),
                Ok(HleResult::Continue | HleResult::JumpTo(_)) => {
                    crate::observe::CallOutcome::succeeded_guest(ret)
                }
                Ok(HleResult::Halt(code)) => crate::observe::CallOutcome::halted(*code),
                Ok(HleResult::Schedule) => crate::observe::CallOutcome::blocked(None),
                Ok(HleResult::Deadlock) => crate::observe::CallOutcome::deadlocked(None),
            };
            self.notify_hle_complete(event_id, task_id, &outcome);
        }

        result
    }

    pub fn with_max_inst(mut self, max: Option<u64>) -> Self {
        self.max_inst = max;
        self
    }

    pub fn set_deadline(&mut self, deadline: Option<std::time::Instant>) {
        self.deadline = deadline;
    }

    pub fn with_deadline(mut self, deadline: Option<std::time::Instant>) -> Self {
        self.deadline = deadline;
        self
    }

    /// Let console reads with no mock reach the host's standard input.
    pub fn with_host_stdin(mut self, enabled: bool) -> Self {
        self.host_stdin = enabled;
        self
    }

    /// Replace the host standard input that console reads fall through to
    /// (only consulted while [`Self::host_stdin`] is on).
    pub fn set_host_stdin_reader(&mut self, reader: Box<dyn std::io::Read + Send>) {
        self.host_stdin_reader = Some(reader);
    }

    /// Read host stdin, recording the returned bytes or failure while TTD is
    /// active and consuming the journal during a replayed execution.
    pub(crate) fn read_host_stdin(&mut self, buf: &mut [u8]) -> Result<usize, HostStdinError> {
        if self.replaying_external_inputs || self.strict_external_input_replay {
            while let Some(event) = self
                .ttd
                .external_inputs()
                .get(self.external_input_cursor)
                .cloned()
            {
                if event.step_index < self.inst_count {
                    if self.strict_external_input_replay {
                        tracing::error!(
                            recorded_step = event.step_index,
                            current_step = self.inst_count,
                            "external input replay skipped a recorded event"
                        );
                        return Err(HostStdinError::ReplayMismatch);
                    }
                    self.external_input_cursor += 1;
                    continue;
                }
                if event.step_index == self.inst_count {
                    if event.source != "host_stdin" || event.request_len != buf.len() {
                        tracing::error!(
                            recorded_step = event.step_index,
                            requested = buf.len(),
                            recorded_request = event.request_len,
                            "external input replay diverged"
                        );
                        return Err(HostStdinError::ReplayMismatch);
                    }
                    self.external_input_cursor += 1;
                    return match event.result {
                        ExternalInputResult::Bytes(bytes) if bytes.len() <= buf.len() => {
                            buf[..bytes.len()].copy_from_slice(&bytes);
                            Ok(bytes.len())
                        }
                        ExternalInputResult::Bytes(_) => Err(HostStdinError::ReplayMismatch),
                        ExternalInputResult::Eof => Ok(0),
                        ExternalInputResult::Error(4) => Err(HostStdinError::Interrupted),
                        ExternalInputResult::Error(11) => Err(HostStdinError::WouldBlock),
                        ExternalInputResult::Error(_) => Err(HostStdinError::Io),
                    };
                }

                // The new execution reached an input operation absent from
                // the retained future. Continue live and replace that future.
                if self.strict_external_input_replay {
                    tracing::error!(
                        requested_step = self.inst_count,
                        next_recorded_step = event.step_index,
                        "external input replay diverged"
                    );
                    return Err(HostStdinError::ReplayMismatch);
                }
                self.replaying_external_inputs = false;
                self.ttd.truncate_external_inputs_after(self.inst_count);
                break;
            }
            if self.external_input_cursor >= self.ttd.external_inputs().len() {
                if self.strict_external_input_replay {
                    tracing::error!(
                        requested_step = self.inst_count,
                        "external input replay exhausted"
                    );
                    return Err(HostStdinError::ReplayMismatch);
                }
                self.replaying_external_inputs = false;
            }
        }

        let outcome = self.read_host_stdin_live(buf);
        if self.ttd.is_recording() {
            let result = match &outcome {
                Ok(0) => ExternalInputResult::Eof,
                Ok(n) => ExternalInputResult::Bytes(buf[..*n].to_vec()),
                Err(HostStdinError::Interrupted) => ExternalInputResult::Error(4),
                Err(HostStdinError::WouldBlock) => ExternalInputResult::Error(11),
                Err(
                    HostStdinError::Io
                    | HostStdinError::ReplayMismatch
                    | HostStdinError::RecordingFailed,
                ) => ExternalInputResult::Error(5),
            };
            let record_result = TtdBackend::try_record_external_input(
                self,
                ExternalInputEvent {
                    step_index: self.inst_count,
                    source: "host_stdin".to_string(),
                    request_len: buf.len(),
                    result,
                },
            );
            if let Err(error) = record_result {
                tracing::error!(%error, "failed to record host stdin input; reporting EIO");
                return Err(HostStdinError::RecordingFailed);
            }
        }
        outcome
    }

    /// Whether the next retained input event says this guest path was opened
    /// from the host at the current instruction position.
    pub(crate) fn ttd_has_recorded_host_file(&self, name: &str) -> bool {
        let source = format!("host_file:{name}");
        self.ttd
            .external_inputs()
            .get(self.external_input_cursor)
            .is_some_and(|event| event.step_index == self.inst_count && event.source == source)
    }

    /// Consume a recorded failed host-file open at the current guest
    /// instruction. Failed lookups are inputs too: the same path may exist
    /// during replay even though an open API failed while recording.
    pub(crate) fn ttd_replay_host_file_open_error(&mut self, name: &str) -> Result<Option<i32>> {
        if !(self.replaying_external_inputs || self.strict_external_input_replay) {
            return Ok(None);
        }
        let source = format!("host_file_open_error:{name}");
        let host_candidate = self.vfs.is_host_backed_candidate(name)
            || (name.starts_with('/') && !self.vfs.path_seeds.contains_key(name));
        loop {
            let Some(event) = self
                .ttd
                .external_inputs()
                .get(self.external_input_cursor)
                .cloned()
            else {
                return Ok(None);
            };
            if event.step_index < self.inst_count {
                if self.strict_external_input_replay {
                    anyhow::bail!(
                        "host file open replay skipped recorded input at instruction {}",
                        event.step_index
                    );
                }
                self.external_input_cursor += 1;
                continue;
            }
            if event.step_index > self.inst_count {
                if self.strict_external_input_replay
                    && event.source.starts_with("host_file_open_error:")
                    && (event.source == source || host_candidate)
                {
                    anyhow::bail!(
                        "host file open replay reached `{name}` at instruction {} before recorded failed open `{}` at {}",
                        self.inst_count,
                        event.source,
                        event.step_index
                    );
                }
                return Ok(None);
            }
            if event.source == source {
                anyhow::ensure!(
                    event.request_len == 0,
                    "recorded failed host open has invalid request width"
                );
                let ExternalInputResult::Error(errno) = event.result else {
                    anyhow::bail!("recorded failed host open has a malformed result");
                };
                anyhow::ensure!(errno > 0, "recorded failed host open has an invalid errno");
                self.external_input_cursor += 1;
                return Ok(Some(errno));
            }
            if self.strict_external_input_replay
                && host_candidate
                && event.source.starts_with("host_file_open_error:")
            {
                anyhow::bail!(
                    "host file open replay diverged at instruction {}: requested `{name}`, recorded `{}`",
                    self.inst_count,
                    event.source
                );
            }
            return Ok(None);
        }
    }

    /// Retain a failed host-file lookup so replay does not depend on whether
    /// that path appears or disappears on the host after recording.
    pub(crate) fn ttd_record_host_file_open_error(&mut self, name: &str, errno: i32) -> Result<()> {
        if !self.ttd.is_recording() {
            return Ok(());
        }
        TtdBackend::try_record_external_input(
            self,
            ExternalInputEvent {
                step_index: self.inst_count,
                source: format!("host_file_open_error:{name}"),
                request_len: 0,
                result: ExternalInputResult::Error(errno),
            },
        )?;
        Ok(())
    }

    /// Read the host-backed file size for Windows CRT stat calls while
    /// journaling the result. Replays consume this metadata event rather than
    /// consulting a potentially changed host filesystem.
    pub(crate) fn host_file_size(&mut self, name: &str, path: &Path) -> Result<Option<u64>> {
        let source = format!("host_file_metadata:{name}");
        let is_host_candidate = self.vfs.host_aliases.contains_key(name);
        if self.replaying_external_inputs || self.strict_external_input_replay {
            loop {
                let Some(event) = self
                    .ttd
                    .external_inputs()
                    .get(self.external_input_cursor)
                    .cloned()
                else {
                    break;
                };
                if event.step_index < self.inst_count {
                    if self.strict_external_input_replay {
                        anyhow::bail!(
                            "host metadata replay skipped recorded input at instruction {}",
                            event.step_index
                        );
                    }
                    self.external_input_cursor += 1;
                    continue;
                }
                if event.step_index == self.inst_count {
                    if event.source == source {
                        anyhow::ensure!(
                            event.request_len == std::mem::size_of::<u64>(),
                            "recorded host metadata request has an invalid width"
                        );
                        self.external_input_cursor += 1;
                        return match event.result {
                            ExternalInputResult::Bytes(bytes)
                                if bytes.len() == std::mem::size_of::<u64>() =>
                            {
                                Ok(Some(u64::from_le_bytes(
                                    bytes.try_into().expect("validated 8-byte metadata"),
                                )))
                            }
                            ExternalInputResult::Error(_) => Ok(None),
                            ExternalInputResult::Bytes(_) | ExternalInputResult::Eof => {
                                anyhow::bail!("recorded host metadata result is malformed")
                            }
                        };
                    }
                    if is_host_candidate {
                        anyhow::bail!(
                            "host metadata replay diverged at instruction {}: requested `{name}`, recorded `{}`",
                            self.inst_count,
                            event.source
                        );
                    }
                    break;
                }

                if self.strict_external_input_replay {
                    anyhow::bail!(
                        "host metadata replay reached `{name}` at instruction {} before the next recorded input at {}",
                        self.inst_count,
                        event.step_index
                    );
                }
                if is_host_candidate {
                    self.replaying_external_inputs = false;
                    self.ttd.truncate_external_inputs_after(self.inst_count);
                    break;
                }
                break;
            }
            if self.external_input_cursor >= self.ttd.external_inputs().len() {
                if self.strict_external_input_replay {
                    anyhow::bail!("host metadata replay journal exhausted at `{name}`");
                }
                self.replaying_external_inputs = false;
            }
        }

        let size = fs::metadata(path).map(|metadata| metadata.len());
        if self.ttd.is_recording() {
            let result = match &size {
                Ok(size) => ExternalInputResult::Bytes(size.to_le_bytes().to_vec()),
                Err(_) => ExternalInputResult::Error(2),
            };
            let record_result = TtdBackend::try_record_external_input(
                self,
                ExternalInputEvent {
                    step_index: self.inst_count,
                    source,
                    request_len: std::mem::size_of::<u64>(),
                    result,
                },
            );
            record_result?;
        }
        Ok(size.ok())
    }

    /// Open a VFS path while recording or replaying a host-backed file input.
    /// Seeded files remain part of checkpoint state; bytes read from the host
    /// are copied into the journal so a replay never reopens mutable input.
    pub fn open_vfs_file(
        &mut self,
        name: &str,
        fallback: Vec<u8>,
        access: crate::os::vfs::VfsOpenAccess,
    ) -> Result<u64> {
        let source = format!("host_file:{name}");
        let is_host_candidate = self.vfs.is_host_backed_candidate(name);

        if self.replaying_external_inputs || self.strict_external_input_replay {
            loop {
                let Some(event) = self
                    .ttd
                    .external_inputs()
                    .get(self.external_input_cursor)
                    .cloned()
                else {
                    break;
                };
                if event.step_index < self.inst_count {
                    if self.strict_external_input_replay {
                        anyhow::bail!(
                            "host file replay skipped recorded input at instruction {}",
                            event.step_index
                        );
                    }
                    self.external_input_cursor += 1;
                    continue;
                }
                if event.step_index == self.inst_count {
                    if event.source == source {
                        let ExternalInputResult::Bytes(bytes) = event.result else {
                            anyhow::bail!("recorded host file input has no byte payload");
                        };
                        anyhow::ensure!(
                            event.request_len == bytes.len(),
                            "recorded host file input length does not match its payload"
                        );
                        self.external_input_cursor += 1;
                        return Ok(self.vfs.open_with_recorded_content(name, bytes, access));
                    }
                    if is_host_candidate {
                        anyhow::bail!(
                            "host file replay diverged at instruction {}: requested `{name}`, recorded `{}`",
                            self.inst_count,
                            event.source
                        );
                    }
                    if event.source.starts_with("host_file:") && !self.vfs.has_seeded_content(name)
                    {
                        anyhow::bail!(
                            "host file replay diverged at instruction {}: requested `{name}`, recorded `{}`",
                            self.inst_count,
                            event.source
                        );
                    }
                    break;
                }

                if self.strict_external_input_replay
                    && (is_host_candidate || event.source == source)
                {
                    anyhow::bail!(
                        "host file replay reached `{name}` at instruction {} before the next recorded input at {}",
                        self.inst_count,
                        event.step_index
                    );
                }
                if is_host_candidate {
                    self.replaying_external_inputs = false;
                    self.ttd.truncate_external_inputs_after(self.inst_count);
                    break;
                }
                break;
            }
            if self.external_input_cursor >= self.ttd.external_inputs().len() {
                if self.strict_external_input_replay && is_host_candidate {
                    anyhow::bail!("host file replay journal exhausted at `{name}`");
                }
                self.replaying_external_inputs = false;
            }
        }

        let fd = self.vfs.open_with_access(name, fallback, access);
        if self.ttd.is_recording()
            && !self.vfs.has_seeded_content(name)
            && self
                .vfs
                .files
                .get(&fd)
                .is_some_and(|file| file.host_path.is_some())
        {
            let bytes = self.vfs.file_bytes(fd, 0, usize::MAX)?.to_vec();
            let record_result = TtdBackend::try_record_external_input(
                self,
                ExternalInputEvent {
                    step_index: self.inst_count,
                    source,
                    request_len: bytes.len(),
                    result: ExternalInputResult::Bytes(bytes),
                },
            );
            if let Err(error) = record_result {
                let _ = self.vfs.close(fd);
                anyhow::bail!("failed to record host file input: {error}");
            }
        }
        Ok(fd)
    }

    /// One raw `read` from host standard input (injected reader or the
    /// process's own stdin), with no retry or error translation.
    fn host_stdin_read_raw(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::io::Read;
        match self.host_stdin_reader.as_mut() {
            Some(reader) => reader.read(buf),
            None => std::io::stdin().read(buf),
        }
    }

    /// Read once from host standard input into `buf`, under the guest errno
    /// policy in [`HostStdinError`].
    ///
    /// `Ok(0)` is end-of-file and nothing else: a failure is never reported as
    /// one. On `Err` no host byte was handed back, so the caller has nothing
    /// to commit and must leave guest memory, shadow memory and the stdin
    /// mock as they were.
    fn read_host_stdin_live(&mut self, buf: &mut [u8]) -> Result<usize, HostStdinError> {
        let mut interrupted = 0usize;
        loop {
            match self.host_stdin_read_raw(buf) {
                Ok(n) if n <= buf.len() => return Ok(n),
                Ok(n) => {
                    // `Read` promises `n <= buf.len()`; a reader that breaks it
                    // has not told us which bytes are real.
                    tracing::warn!(
                        claimed = n,
                        capacity = buf.len(),
                        "host stdin reader claimed more bytes than its buffer; reporting EIO"
                    );
                    return Err(HostStdinError::Io);
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {
                    interrupted += 1;
                    // A host signal is not a guest signal: retry, but a bounded
                    // number of times, and not at all once the run itself has
                    // been asked to stop.
                    if interrupted >= HOST_STDIN_EINTR_RETRIES
                        || IS_INTERRUPTED.load(std::sync::atomic::Ordering::Relaxed)
                    {
                        return Err(HostStdinError::Interrupted);
                    }
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    return Err(HostStdinError::WouldBlock);
                }
                Err(error) => {
                    tracing::warn!(%error, "host stdin read failed; reporting EIO");
                    return Err(HostStdinError::Io);
                }
            }
        }
    }

    pub fn with_stdin_mock(mut self, mock: Option<String>) -> Self {
        self.stdin_buffer = mock.map(|s| s.into_bytes());
        // Keep VFS fd 0 in sync so `sys_read` (not only libc read) sees the mock.
        if let Some(ref bytes) = self.stdin_buffer {
            if let Some(f) = self.vfs.files.get_mut(&0) {
                f.content = Arc::new(bytes.clone());
                f.cursor = 0;
            }
        }
        self
    }

    /// Seed guest stdin (fd 0) with concrete bytes and optional taint sources.
    ///
    /// When `taint` is true, each byte is registered as a solver var and tagged
    /// in shadow memory only after a later read fills guest RAM — the read HLE
    /// path already taints the destination buffer. This helper mainly seeds VFS.
    pub fn seed_stdin(&mut self, data: &[u8]) {
        self.stdin_buffer = Some(data.to_vec());
        if let Some(f) = self.vfs.files.get_mut(&0) {
            f.content = Arc::new(data.to_vec());
            f.cursor = 0;
        }
    }

    /// Enable run-loop stops on tainted CBranch (for `SimulationManager` / explore).
    /// Stop the run at the first tainted `CBRANCH`.
    ///
    /// Turns the shadow layer on, because there is no such thing as a tainted
    /// branch without it. Shadow is off by default now -- asking for a
    /// behaviour that depends on it is what asks for it.
    pub fn with_concolic_stop(mut self, enabled: bool) -> Self {
        self.concolic_stop_on_branch = enabled;
        if enabled {
            // Builder, so nothing is compiled yet and the cache flush that
            // `set_shadow_mode` exists for has nothing to flush.
            self.shadow_mode = crate::observe::ShadowMode::Symbolic;
        }
        self
    }

    /// Enable TTD recording with a given snapshot interval (N instructions per snapshot).
    ///
    /// Enables memory/shadow delta tracing while recording; snapshots land at
    /// block boundaries.
    pub fn with_ttd(mut self, interval: u64) -> Self {
        self.ttd_snapshot_interval = interval;
        if interval > 0 {
            self.ttd.start_recording();
            self.state.tracing_memory = true;
        }
        self
    }

    fn ttd_effective_external_input_cursor(&self) -> usize {
        if self.replaying_external_inputs || self.strict_external_input_replay {
            self.external_input_cursor
        } else {
            self.ttd.external_inputs().len()
        }
    }

    /// Capture an in-memory checkpoint at the current instruction boundary.
    pub fn ttd_checkpoint(&self) -> Result<EmulatorCheckpoint> {
        // Capture the exact point in the input journal. Several input events
        // may share one instruction position, so a step-based partition would
        // replay already-consumed inputs when checkpointed between them.
        let external_input_cursor = self.ttd_effective_external_input_cursor();
        Ok(EmulatorCheckpoint {
            step_index: self.inst_count,
            pc: self.pc,
            state: self.state.clone(),
            vfs: self.vfs.clone(),
            stdin_buffer: self.stdin_buffer.clone(),
            tick_count: self.tick_count,
            tsc_reads: self.tsc_reads,
            external_input_cursor,
            recording_id: self.ttd.recording_id(),
            metadata: SnapshotMetadata {
                arch_name: Some(self.arch.name.to_string()),
                pointer_size: Some(self.arch.pointer_size),
                endian: Some(match self.arch.endian {
                    crate::arch::Endianness::Little => "little".to_string(),
                    crate::arch::Endianness::Big => "big".to_string(),
                }),
                binary_hash: Some(self.binary.hash.clone()),
            },
            register_shadowed: self.state.register_shadowed,
            unique_shadowed: self.state.unique_shadowed,
            tracing_memory: self.state.tracing_memory,
            win_last_error: self.win_last_error,
            halt_requested: self.halt_requested,
            exit_code: self.exit_code,
            exit_signal: self.exit_signal,
            heap_cursor: self.heap_cursor,
            scratch: self.scratch,
            fs_base: self.fs_base,
            gs_base: self.gs_base,
            clear_child_tid: self.clear_child_tid,
            current_tid: self.current_tid,
            signals: self.signals.clone(),
            cortex_m: self.cortex_m,
            os_state: self.os.capture_ttd_state()?,
        })
    }

    /// Restore a checkpoint previously captured by this emulator instance.
    /// Use [`Self::ttd_restore_checkpoint_checked`] for a loaded checkpoint or
    /// one created by another emulator. Solver history is not part of the checkpoint.
    pub fn ttd_restore_checkpoint(&mut self, checkpoint: &EmulatorCheckpoint) -> Result<()> {
        self.os.restore_ttd_state(checkpoint.os_state.as_ref())?;
        let target_lazy_memory = self.state.lazy_memory.take();
        self.state.restore_from(&checkpoint.state);
        if checkpoint.state.lazy_memory.is_none() {
            self.state.lazy_memory = target_lazy_memory;
        }
        self.state.register_shadowed = checkpoint.register_shadowed;
        self.state.unique_shadowed = checkpoint.unique_shadowed;
        self.state.tracing_memory = checkpoint.tracing_memory;
        self.vfs.restore_from(&checkpoint.vfs);
        self.pc = checkpoint.pc;
        self.inst_count = checkpoint.step_index;
        self.tick_count = checkpoint.tick_count;
        self.tsc_reads = checkpoint.tsc_reads;
        self.stdin_buffer.clone_from(&checkpoint.stdin_buffer);
        self.win_last_error = checkpoint.win_last_error;
        self.halt_requested = checkpoint.halt_requested;
        self.exit_code = checkpoint.exit_code;
        self.exit_signal = checkpoint.exit_signal;
        self.heap_cursor = checkpoint.heap_cursor;
        self.scratch = checkpoint.scratch;
        self.fs_base = checkpoint.fs_base;
        self.gs_base = checkpoint.gs_base;
        self.clear_child_tid = checkpoint.clear_child_tid;
        self.current_tid = checkpoint.current_tid;
        self.signals.clone_from(&checkpoint.signals);
        self.cortex_m = checkpoint.cortex_m;
        self.ttd_last_snapshot_inst = checkpoint.step_index;
        self.external_input_cursor = checkpoint.external_input_cursor;
        self.replaying_external_inputs =
            self.external_input_cursor < self.ttd.external_inputs().len();
        self.strict_external_input_replay = false;
        self.block_cache.flush_all();
        self.sym_events.clear();
        self.sym_stop_requested = false;
        Ok(())
    }

    /// Validate checkpoint identity and structure before restoring it.
    pub fn ttd_restore_checkpoint_checked(
        &mut self,
        checkpoint: &EmulatorCheckpoint,
    ) -> Result<()> {
        checkpoint.validate_for_emulator(self)?;
        self.ttd_restore_checkpoint(checkpoint)
    }

    /// Restore a checkpoint and execute to `target_step`, replaying journaled
    /// host stdin results instead of consulting the host reader again.
    pub fn ttd_replay_from_checkpoint(
        &mut self,
        checkpoint: &EmulatorCheckpoint,
        target_step: u64,
    ) -> Result<()> {
        anyhow::ensure!(
            checkpoint.recording_id.is_some() && checkpoint.recording_id == self.ttd.recording_id(),
            "checkpoint and input journal do not identify the same recording"
        );
        anyhow::ensure!(
            checkpoint.external_input_cursor <= self.ttd.external_inputs().len(),
            "checkpoint input cursor exceeds the retained input journal"
        );
        anyhow::ensure!(
            self.ttd.evicted_external_input_count() == 0,
            "cannot replay from a checkpoint after external input history was evicted"
        );
        if target_step < checkpoint.step_index {
            anyhow::bail!(
                "Replay target {} precedes checkpoint step {}",
                target_step,
                checkpoint.step_index
            );
        }
        self.ttd_restore_checkpoint_checked(checkpoint)?;
        let saved_interval = self.ttd_snapshot_interval;
        self.ttd_snapshot_interval = 0;
        self.strict_external_input_replay = true;
        let result = self.ttd_run_forward_to(target_step).and_then(|()| {
            if self
                .ttd
                .external_inputs()
                .get(self.external_input_cursor)
                .is_some_and(|event| event.step_index < target_step)
            {
                anyhow::bail!(
                    "Replay reached step {} without consuming the recorded external input at step {}",
                    self.inst_count,
                    self.ttd.external_inputs()[self.external_input_cursor].step_index
                );
            }
            Ok(())
        });
        self.strict_external_input_replay = false;
        self.ttd_snapshot_interval = saved_interval;
        result
    }

    /// Restore a checkpoint and replay using a complete input journal from a
    /// durable trace archive. The checkpoint must come from the same recording.
    pub fn ttd_replay_from_checkpoint_with_archive(
        &mut self,
        checkpoint: &EmulatorCheckpoint,
        archive: &TraceArchive,
        target_step: u64,
    ) -> Result<()> {
        anyhow::ensure!(
            archive.manifest().backend == "fission-emulator",
            "trace archive backend is not fission-emulator"
        );
        ensure_archive_shadow_history_restorable(archive)?;
        anyhow::ensure!(
            archive
                .completeness()
                .emitted_external_input_history_retained()
                == Some(true),
            "trace archive does not prove that its external input history is complete"
        );
        anyhow::ensure!(
            checkpoint.recording_id.is_some() && archive.recording_id() == checkpoint.recording_id,
            "trace archive and checkpoint do not identify the same recording"
        );
        anyhow::ensure!(
            checkpoint.external_input_cursor <= archive.external_inputs().len(),
            "checkpoint input cursor exceeds the archived input journal"
        );
        let (_, recorded_end) = archive
            .step_range()
            .ok_or_else(|| anyhow::anyhow!("trace archive contains no instruction snapshots"))?;
        anyhow::ensure!(
            target_step <= recorded_end,
            "replay target {target_step} exceeds the last retained trace snapshot at {recorded_end}"
        );
        anyhow::ensure!(
            archive
                .manifest()
                .binary_sha256
                .as_ref()
                .is_none_or(|hash| hash == &self.binary.hash),
            "trace archive binary identity does not match the target emulator"
        );
        anyhow::ensure!(
            archive
                .manifest()
                .architecture
                .as_ref()
                .is_none_or(|arch| arch == self.arch.name),
            "trace archive architecture does not match the target emulator"
        );
        if archive.backend_state_coverage_complete() == Some(true) {
            self.ttd_import_trace_archive(archive)?;
        } else {
            self.ttd.replace_history_from_archive(archive)?;
            self.ttd_runtime_snapshots.clear();
        }
        self.ttd_replay_from_checkpoint(checkpoint, target_step)
    }

    /// Import a durable emulator archive so its retained snapshots can be
    /// navigated with [`Self::ttd_seek`]. This restores recorded history, not
    /// the current machine state; call `ttd_seek` at a retained position.
    pub fn ttd_import_trace_archive(&mut self, archive: &TraceArchive) -> Result<()> {
        anyhow::ensure!(
            archive.manifest().backend == "fission-emulator",
            "trace archive backend is not fission-emulator"
        );
        ensure_archive_shadow_history_restorable(archive)?;
        anyhow::ensure!(
            archive
                .manifest()
                .binary_sha256
                .as_ref()
                .is_none_or(|hash| hash == &self.binary.hash),
            "trace archive binary identity does not match the target emulator"
        );
        anyhow::ensure!(
            archive
                .manifest()
                .architecture
                .as_ref()
                .is_none_or(|arch| arch == self.arch.name),
            "trace archive architecture does not match the target emulator"
        );
        anyhow::ensure!(
            archive.backend_state_coverage_complete() == Some(true),
            "trace archive does not contain emulator runtime state for every retained snapshot"
        );
        anyhow::ensure!(
            archive.recording_id().is_some(),
            "trace archive has no recording identity"
        );
        let mut runtime_snapshots = BTreeMap::new();
        let mut solver_nodes = None;
        let mut shared_vfs_path_seeds = None;
        let mut vfs_path_seeds_shared = None;
        for state in archive.backend_states() {
            anyhow::ensure!(
                state.state_type == "fission-emulator.runtime-state",
                "unsupported emulator backend state type {:?}",
                state.state_type
            );
            let mut runtime: TtdRuntimeSnapshot = match state.schema_version {
                1 => {
                    let legacy: TtdRuntimeSnapshotV1 = checkpoint_bincode_options()
                        .deserialize(&state.payload)
                        .map_err(|err| {
                            anyhow::anyhow!(
                                "decode emulator runtime state at step {}: {err}",
                                state.step_index
                            )
                        })?;
                    legacy.into()
                }
                2 => {
                    let legacy: TtdRuntimeSnapshotV2 = checkpoint_bincode_options()
                        .deserialize(&state.payload)
                        .map_err(|err| {
                            anyhow::anyhow!(
                                "decode emulator runtime state at step {}: {err}",
                                state.step_index
                            )
                        })?;
                    legacy.into()
                }
                3 => checkpoint_bincode_options()
                    .deserialize::<TtdRuntimeSnapshotV3>(&state.payload)
                    .map(TtdRuntimeSnapshot::from)
                    .map_err(|err| {
                        anyhow::anyhow!(
                            "decode emulator runtime state at step {}: {err}",
                            state.step_index
                        )
                    })?,
                4 => checkpoint_bincode_options()
                    .deserialize::<TtdRuntimeSnapshotV4>(&state.payload)
                    .map(TtdRuntimeSnapshot::from)
                    .map_err(|err| {
                        anyhow::anyhow!(
                            "decode emulator runtime state at step {}: {err}",
                            state.step_index
                        )
                    })?,
                5 => checkpoint_bincode_options()
                    .deserialize::<TtdRuntimeSnapshotV5>(&state.payload)
                    .map(TtdRuntimeSnapshot::from)
                    .map_err(|err| {
                        anyhow::anyhow!(
                            "decode emulator runtime state at step {}: {err}",
                            state.step_index
                        )
                    })?,
                6 => {
                    let archived: TtdRuntimeSnapshotV6 = checkpoint_bincode_options()
                        .deserialize(&state.payload)
                        .map_err(|err| {
                            anyhow::anyhow!(
                                "decode emulator runtime state at step {}: {err}",
                                state.step_index
                            )
                        })?;
                    if let Some(previous) = vfs_path_seeds_shared {
                        anyhow::ensure!(
                            previous == archived.vfs_path_seeds_shared,
                            "archive mixes shared and per-snapshot VFS seed encodings"
                        );
                    } else {
                        vfs_path_seeds_shared = Some(archived.vfs_path_seeds_shared);
                    }
                    if archived.vfs_path_seeds_shared {
                        anyhow::ensure!(
                            archived.runtime.vfs.path_seeds.is_empty(),
                            "shared VFS seed sidecar also contains per-snapshot seeds"
                        );
                    } else {
                        anyhow::ensure!(
                            archived.shared_vfs_path_seeds.is_none(),
                            "per-snapshot VFS seed sidecar contains a shared seed table"
                        );
                    }
                    if let Some(path_seeds) = archived.shared_vfs_path_seeds {
                        anyhow::ensure!(
                            shared_vfs_path_seeds.replace(path_seeds).is_none(),
                            "archive contains more than one shared VFS seed table"
                        );
                    }
                    TtdRuntimeSnapshot::from(archived.runtime)
                }
                7 => {
                    let archived: TtdRuntimeSnapshotV7 = checkpoint_bincode_options()
                        .deserialize(&state.payload)
                        .map_err(|err| {
                            anyhow::anyhow!(
                                "decode emulator runtime state at step {}: {err}",
                                state.step_index
                            )
                        })?;
                    anyhow::ensure!(
                        archived.runtime.page_map.is_some(),
                        "version-7 runtime state at step {} has no guest page map",
                        state.step_index
                    );
                    if let Some(previous) = vfs_path_seeds_shared {
                        anyhow::ensure!(
                            previous == archived.vfs_path_seeds_shared,
                            "archive mixes shared and per-snapshot VFS seed encodings"
                        );
                    } else {
                        vfs_path_seeds_shared = Some(archived.vfs_path_seeds_shared);
                    }
                    if archived.vfs_path_seeds_shared {
                        anyhow::ensure!(
                            archived.runtime.vfs.path_seeds.is_empty(),
                            "shared VFS seed sidecar also contains per-snapshot seeds"
                        );
                    } else {
                        anyhow::ensure!(
                            archived.shared_vfs_path_seeds.is_none(),
                            "per-snapshot VFS seed sidecar contains a shared seed table"
                        );
                    }
                    if let Some(path_seeds) = archived.shared_vfs_path_seeds {
                        anyhow::ensure!(
                            shared_vfs_path_seeds.replace(path_seeds).is_none(),
                            "archive contains more than one shared VFS seed table"
                        );
                    }
                    archived.runtime
                }
                version => {
                    anyhow::bail!("unsupported emulator runtime state schema version {version}")
                }
            };
            if state.schema_version < 5 {
                // Older sidecars did not carry an exact cursor. Their only
                // recoverable approximation is the set of inputs at earlier
                // instruction positions; same-position ordering was lost.
                runtime.external_input_cursor = archive
                    .external_inputs()
                    .partition_point(|event| event.step_index < state.step_index);
            }
            anyhow::ensure!(
                runtime.external_input_cursor <= archive.external_inputs().len(),
                "archive runtime input cursor exceeds the retained input journal at step {}",
                state.step_index
            );
            if let Some(nodes) = runtime.solver_nodes.as_ref() {
                anyhow::ensure!(
                    solver_nodes.replace(nodes.clone()).is_none(),
                    "archive contains more than one portable solver node arena"
                );
            }
            runtime_snapshots.insert(state.step_index, runtime);
        }
        if vfs_path_seeds_shared == Some(true) {
            anyhow::ensure!(
                archive
                    .backend_states()
                    .iter()
                    .all(|state| matches!(state.schema_version, 6 | 7)),
                "shared VFS seed archive must use one runtime-state schema"
            );
            let path_seeds = shared_vfs_path_seeds.ok_or_else(|| {
                anyhow::anyhow!("shared VFS seed archive is missing its seed table")
            })?;
            for runtime in runtime_snapshots.values_mut() {
                if runtime.vfs.path_seeds.is_empty() {
                    runtime.vfs.path_seeds.clone_from(&path_seeds);
                }
            }
        }
        anyhow::ensure!(
            runtime_snapshots.len() == archive.snapshots().len()
                && archive
                    .snapshots()
                    .iter()
                    .all(|snapshot| runtime_snapshots.contains_key(&snapshot.step_index)),
            "archive emulator runtime state does not cover every retained snapshot"
        );
        let has_shadow_history = archive
            .snapshots()
            .iter()
            .any(|snapshot| !snapshot.shadow_deltas.is_empty());
        if has_shadow_history {
            let nodes = solver_nodes.as_ref().ok_or_else(|| {
                anyhow::anyhow!(
                    "archive marks shadow node IDs portable but has no solver arena payload"
                )
            })?;
            let node_ids: std::collections::HashSet<_> = nodes.iter().map(|(id, _)| *id).collect();
            for delta in archive
                .snapshots()
                .iter()
                .flat_map(|snapshot| &snapshot.shadow_deltas)
            {
                for id in [delta.old_node, delta.new_node].into_iter().flatten() {
                    anyhow::ensure!(
                        node_ids.contains(&id),
                        "portable solver arena is missing shadow node {id}"
                    );
                }
            }
        }
        let restored_solver = if let Some(nodes) = solver_nodes {
            anyhow::ensure!(
                self.solver.nodes().is_empty() && self.solver.assertions().is_empty(),
                "cannot import a portable solver arena into a non-empty solver"
            );
            Some(fission_solver::Solver::from_portable_node_arena(&nodes)?)
        } else {
            None
        };
        let backend_state_bytes: Vec<_> = runtime_snapshots
            .iter()
            .map(|(step, runtime)| (*step, runtime.estimated_memory_bytes()))
            .collect();
        self.ttd
            .replace_history_from_archive_with_backend_state_bytes(archive, &backend_state_bytes)?;
        self.ttd_runtime_snapshots = runtime_snapshots;
        if let Some(solver) = restored_solver {
            self.solver = solver;
        }
        Ok(())
    }

    /// Build a durable archive containing normalized trace history and the
    /// emulator-owned state needed to restore each retained snapshot.
    pub fn ttd_trace_archive(&self, manifest: TraceManifest) -> Result<TraceArchive> {
        let mut manifest = manifest.with_ttd_status(TtdBackend::ttd_status(self));
        manifest.shadow_node_ids_portable = Some(true);
        let snapshots: Vec<_> = self.ttd.snapshots().into_iter().cloned().collect();
        let last_snapshot_step = snapshots.last().map(|snapshot| snapshot.step_index);
        let common_vfs_path_seeds = snapshots
            .first()
            .and_then(|snapshot| self.ttd_runtime_snapshots.get(&snapshot.step_index))
            .map(|runtime| runtime.vfs.path_seeds.clone());
        let share_vfs_path_seeds = common_vfs_path_seeds.as_ref().is_some_and(|common| {
            snapshots.iter().all(|snapshot| {
                self.ttd_runtime_snapshots
                    .get(&snapshot.step_index)
                    .is_some_and(|runtime| runtime.vfs.path_seeds == *common)
            })
        });
        let solver_nodes = self.solver.portable_node_arena();
        let mut completeness = self.ttd.ttd_completeness();
        let backend_states = snapshots
            .iter()
            .enumerate()
            .map(|(snapshot_index, snapshot)| {
                let mut runtime = self
                    .ttd_runtime_snapshots
                    .get(&snapshot.step_index)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "emulator runtime state unavailable for TTD snapshot at step {}",
                            snapshot.step_index
                        )
                    })?
                    .clone();
                if Some(snapshot.step_index) == last_snapshot_step {
                    runtime.solver_nodes = Some(solver_nodes.clone());
                }
                let shared_vfs_path_seeds = if share_vfs_path_seeds {
                    runtime.vfs.path_seeds.clear();
                    (snapshot_index == 0).then(|| {
                        common_vfs_path_seeds
                            .as_ref()
                            .expect("shared VFS seeds were checked")
                            .clone()
                    })
                } else {
                    None
                };
                let payload = checkpoint_bincode_options()
                    .serialize(&TtdRuntimeSnapshotV7 {
                        runtime,
                        vfs_path_seeds_shared: share_vfs_path_seeds,
                        shared_vfs_path_seeds,
                    })
                    .map_err(|err| {
                        anyhow::anyhow!(
                            "serialize emulator runtime state at step {}: {err}",
                            snapshot.step_index
                        )
                    })?;
                Ok(BackendSnapshotState {
                    step_index: snapshot.step_index,
                    state_type: "fission-emulator.runtime-state".to_string(),
                    schema_version: 7,
                    payload,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        completeness.retained_backend_states = Some(backend_states.len() as u64);
        let recording_id = self.ttd.recording_id();
        let mut archive = TraceArchive::with_history_and_backend_states(
            manifest,
            snapshots,
            self.ttd.external_inputs().to_vec(),
            backend_states,
            completeness,
        )?;
        if let Some(recording_id) = recording_id {
            archive = archive.with_recording_id(recording_id);
        }
        Ok(archive)
    }

    /// The registers a TTD snapshot should record, from the language's own
    /// register map rather than a per-architecture table.
    ///
    /// One filter: **maximal only**. `EAX`, `AX`, `AL` and `AH` are views of
    /// `RAX`'s storage, so recording them all would store the same bytes five
    /// times and -- worse -- restoring them in map order would write `AL` over
    /// the low byte `RAX` had just restored. Keeping only registers no other
    /// register contains makes the set both smaller and safe to replay in any
    /// order.
    ///
    /// Vector registers (`ZMM0`, `Q0`) are included: `RegisterState` carries
    /// anything wider than a `u64` as bytes, and they are read and written
    /// through the register space directly rather than through
    /// `read_register_u64`, which refuses them.
    ///
    /// Computed once per emulator: the containment filter is quadratic in
    /// the map size (x86-64 names around five hundred registers) and a
    /// snapshot is taken every `ttd_snapshot_interval` instructions.
    fn snapshot_register_names(
        register_map: &std::collections::HashMap<String, (u64, u64, u32)>,
    ) -> Vec<String> {
        let entries: Vec<(&str, u64, u64, u32)> = register_map
            .iter()
            .map(|(name, &(space, offset, size))| (name.as_str(), space, offset, size))
            .filter(|&(_, _, _, size)| size > 0)
            .collect();

        let mut names: Vec<String> = entries
            .iter()
            .filter(|&&(name, space, offset, size)| {
                !entries
                    .iter()
                    .any(|&(other, other_space, other_offset, other_size)| {
                        other_space == space
                        && other_offset <= offset
                        && offset + u64::from(size) <= other_offset + u64::from(other_size)
                        // A strictly larger register, or an equal-sized alias
                        // whose name sorts first, so exactly one of a pair of
                        // aliases survives.
                        && (other_size > size || (other_size == size && other < name))
                    })
            })
            .map(|&(name, _, _, _)| name.to_string())
            .collect();
        // The map is a `HashMap`; a snapshot's contents must not depend on
        // its iteration order.
        names.sort_unstable();
        names
    }

    /// Drop any compiled code covering `[address, address + len)`.
    ///
    /// Writing to memory that has been translated -- self-modifying code, or a
    /// debugger patching an instruction -- leaves the block cache holding a
    /// compilation of bytes that are no longer there. The syscall and HLE
    /// paths that map or protect memory already do this; a front end writing
    /// through the debug backend needs the same.
    pub fn invalidate_translations(&mut self, address: u64, len: usize) {
        self.block_cache
            .invalidate_range(address, len.max(1) as u64);
    }

    // ── Stepping ────────────────────────────────────────────────────────────

    /// Execute exactly one guest instruction, or dispatch one HLE stub.
    ///
    /// `run_instruction` is named for what it once did; both of its paths run
    /// a whole translation block, so the debug backend's "single step" was
    /// advancing between one and eight instructions at a time depending on
    /// where the block boundaries fell.
    pub fn step_instruction(&mut self) -> Result<RunOutcome> {
        let saved = std::mem::replace(&mut self.single_step, true);
        let outcome = self.run_inner(None);
        self.single_step = saved;
        outcome
    }

    /// The instruction at the program counter: how long it is, and whether it
    /// is a call.
    ///
    /// "Is a call" is read off the lifted p-code rather than a mnemonic, so it
    /// is the same answer on every architecture -- and it is what "step over"
    /// needs in order to know whether there is anything to step over.
    pub fn instruction_at_pc(&mut self) -> Result<InstructionShape> {
        let insns = self.collect_translation_block()?;
        let first = insns
            .first()
            .ok_or_else(|| anyhow::anyhow!("no instruction at 0x{:X}", self.pc))?;
        let is_call = first.ops.iter().any(|op| {
            matches!(
                op.opcode,
                fission_pcode_ir::ir::PcodeOpcode::Call
                    | fission_pcode_ir::ir::PcodeOpcode::CallInd
            )
        });
        let is_return = first
            .ops
            .iter()
            .any(|op| op.opcode == fission_pcode_ir::ir::PcodeOpcode::Return);
        Ok(InstructionShape {
            address: first.pc,
            length: first.len,
            is_call,
            is_return,
        })
    }

    /// Whether guest stdout should also be echoed to the host process.
    pub fn set_host_stdout_echo(&mut self, enabled: bool) {
        self.host_stdout = enabled;
    }

    /// Write bytes through the guest's virtual file system and echo standard
    /// output to the host when enabled. Guest stderr stays on host stderr.
    pub fn guest_write(
        &mut self,
        fd: u64,
        bytes: &[u8],
    ) -> std::result::Result<usize, crate::os::vfs::VfsError> {
        let written = self.vfs.write(fd, bytes)?;
        if written > 0 {
            match fd {
                1 if self.host_stdout => print!("{}", String::from_utf8_lossy(&bytes[..written])),
                2 => eprint!("{}", String::from_utf8_lossy(&bytes[..written])),
                _ => {}
            }
        }
        Ok(written)
    }

    /// Record bytes the guest wrote to its standard output, and echo them
    /// unless host stdout echo is disabled for this emulator.
    ///
    /// Recording matters more than echoing: for a program under examination
    /// the output *is* the evidence, and printing it straight to the host's
    /// terminal left nothing any caller could read back. The Linux syscall
    /// layer has always written through the simulated filesystem; the Windows
    /// stubs printed and forgot.
    pub fn guest_stdout(&mut self, bytes: &[u8]) {
        let _ = self.guest_write(1, bytes);
    }

    /// What the guest wrote to its standard error.
    ///
    /// Separate from stdout because the difference is information: a program
    /// under analysis that prints a diagnostic and one that prints a result
    /// are doing different things, and a single merged stream loses which was
    /// which.
    pub fn guest_stderr(&mut self, bytes: &[u8]) {
        let _ = self.guest_write(2, bytes);
    }

    /// Up to `limit` bytes of whatever stands in for standard input: the
    /// mock if there is one, the host's stdin if that was asked for, and
    /// end-of-file otherwise.
    pub fn guest_stdin(&mut self, limit: usize) -> Vec<u8> {
        if let Some(buffer) = self.stdin_buffer.as_mut() {
            let take = limit.min(buffer.len());
            return buffer.drain(..take).collect();
        }
        if !self.host_stdin || limit == 0 {
            return Vec::new();
        }
        let mut data = vec![0u8; limit.min(0x10_0000)];
        match self.read_host_stdin(&mut data) {
            Ok(n) => {
                data.truncate(n);
                data
            }
            // The Windows console/CRT callers of this have no error channel
            // yet, so a failure still reaches them as no data; it is logged
            // by `read_host_stdin`. The Linux `read` path does not come
            // through here and reports the errno.
            Err(_) => Vec::new(),
        }
    }

    /// Guest-visible scratch: `len` writable bytes at an address the guest
    /// can read from.
    ///
    /// Some userops answer with a pointer rather than a value -- x86's
    /// `CPUID` is defined as `tmpptr = cpuid_<leaf>(EAX)` followed by four
    /// reads from `tmpptr` -- so there has to be somewhere real to point at.
    /// One page, mapped once, handed out in order; a run that asks for more
    /// than a page's worth gets `None` rather than a wrapped pointer into
    /// somebody else's answer.
    pub fn scratch_bytes(&mut self, len: u64) -> Option<u64> {
        use crate::pcode::page_map::prot;
        const SCRATCH_LEN: u64 = 0x1000;

        let (base, used) = match self.scratch {
            Some(existing) => existing,
            None => {
                let base = self.state.page_map.mmap_anon(SCRATCH_LEN, prot::RW);
                if base == 0 {
                    return None;
                }
                (base, 0)
            }
        };
        if used + len > SCRATCH_LEN {
            return None;
        }
        self.scratch = Some((base, used + len));
        Some(base + used)
    }

    // ── Watchpoints ─────────────────────────────────────────────────────────

    /// Stop when the guest reads or writes `[start, start + len)`.
    ///
    /// Costs nothing when none are set: whether compiled code carries memory
    /// callbacks at all is decided when a block is compiled, so setting the
    /// first one flushes the block cache the same way registering an observer
    /// does.
    ///
    /// The stop is *after* the access, at the end of the translation block
    /// containing it. While a watchpoint is armed, blocks are cut after each
    /// LOAD or STORE, so for those that is the access's own instruction; an
    /// access through a varnode naming memory directly (a folded RIP-relative
    /// COPY) can stop up to the end of its block. The
    /// reported [`WatchHit`] carries the exact address, size, value and the
    /// program counter of the instruction that did it, which is the part that
    /// answers "who wrote this".
    pub fn set_watchpoint(&mut self, start: u64, len: u64, on_read: bool, on_write: bool) {
        self.watchpoints.push(Watchpoint {
            start,
            len: len.max(1),
            on_read,
            on_write,
        });
        self.recompute_observe_mask();
    }

    /// Remove every watchpoint starting at `start`. Returns how many went.
    pub fn clear_watchpoint(&mut self, start: u64) -> usize {
        let before = self.watchpoints.len();
        self.watchpoints.retain(|w| w.start != start);
        let removed = before - self.watchpoints.len();
        if removed > 0 {
            self.recompute_observe_mask();
        }
        removed
    }

    pub fn clear_all_watchpoints(&mut self) {
        if !self.watchpoints.is_empty() {
            self.watchpoints.clear();
            self.recompute_observe_mask();
        }
    }

    pub fn watchpoints(&self) -> &[Watchpoint] {
        &self.watchpoints
    }

    /// The access that stopped the last run, if a watchpoint stopped it.
    pub fn last_watch_hit(&self) -> Option<&WatchHit> {
        self.watch_hit.as_ref()
    }

    /// Whether a watchpoint has tripped and the run loop has yet to stop.
    ///
    /// The run loop reads it after every block.
    #[inline]
    pub fn watch_pending(&self) -> bool {
        self.watch_hit.is_some()
    }

    // ── Breakpoints ─────────────────────────────────────────────────────────

    /// Stop the run loop whenever the program counter reaches `address`.
    ///
    /// Flushes the block cache, because a block decoded before the breakpoint
    /// existed contains the instruction at `address` in its middle and runs
    /// straight through it. QEMU does the same thing for the same reason.
    pub fn set_breakpoint(&mut self, address: u64) {
        if self.breakpoints.insert(address) {
            self.block_cache.flush_all();
        }
    }

    /// Stop stopping at `address`. Returns whether there was a breakpoint
    /// there, so a front end can say "no breakpoint at ..." rather than
    /// silently succeeding.
    pub fn clear_breakpoint(&mut self, address: u64) -> bool {
        let had = self.breakpoints.remove(&address);
        if had {
            self.block_cache.flush_all();
        }
        had
    }

    /// Whether the run loop stops at `address`.
    pub fn has_breakpoint(&self, address: u64) -> bool {
        self.breakpoints.contains(&address)
    }

    pub fn clear_all_breakpoints(&mut self) {
        if !self.breakpoints.is_empty() {
            self.breakpoints.clear();
            self.block_cache.flush_all();
        }
    }

    /// Every breakpoint, in address order.
    pub fn breakpoints(&self) -> impl Iterator<Item = u64> + '_ {
        self.breakpoints.iter().copied()
    }

    /// Whether the run loop would stop at `address`.
    ///
    /// `pub` and `&self` so a debugger front end can ask too.
    #[inline]
    pub fn is_breakpoint(&self, address: u64) -> bool {
        !self.breakpoints.is_empty() && self.breakpoints.contains(&address)
    }

    /// Read the current registers into a [`RegisterState`].
    ///
    /// The one place registers are turned into a snapshot, so the TTD
    /// recorder and a debugger front end cannot disagree about which
    /// registers a machine has.
    pub fn register_state(&mut self) -> RegisterState {
        let names = std::mem::take(&mut self.snapshot_registers);
        let mut state = RegisterState::from_register_storage(self.pc);
        for name in &names {
            let Ok((space, offset, size)) = self.register_location(name) else {
                continue;
            };
            let Ok(bytes) = self.state.read_space(space, offset, size as usize) else {
                continue;
            };
            if size <= 8 {
                let mut value = 0u64;
                for (i, &b) in bytes.iter().enumerate() {
                    value |= u64::from(b) << (i * 8);
                }
                state.set(name, value);
            } else {
                state.set_bytes(name, &bytes);
            }
        }
        self.snapshot_registers = names;
        // Deliberately *not* overwriting the architecture's program-counter
        // register with `self.pc`. The program counter lives in `self.pc` and
        // not in the register space, so the space's own `RIP`/`PC` is stale --
        // but a snapshot records what the machine holds and restores exactly
        // that, and injecting a value the register space never had made a
        // restored machine disagree with the one it was restored from. The
        // `pc` field carries the real one. `debug_register_state` shows it,
        // because a register *view* wants the truth rather than the artifact.
        state
    }

    /// Capture all CPU registers with an explicit resume PC. Linux guest
    /// tasks share RAM, so the scheduler saves this CPU-local context while
    /// each task is runnable or waiting on a futex.
    pub(crate) fn register_state_at(&mut self, pc: u64) -> RegisterState {
        let mut state = self.register_state();
        state.pc = pc;
        state
    }

    /// The registers a debugger's register view shows.
    ///
    /// [`Self::register_state`] records every register the language defines,
    /// because a TTD snapshot has to restore all of them. That is around five
    /// hundred entries on x86-64 -- the control registers, the debug
    /// registers, the x87 status word, each condition flag on its own -- and
    /// printing them buries the sixteen anyone asked for.
    pub fn debug_register_state(&mut self) -> RegisterState {
        let mut state = RegisterState::at(self.pc);
        let mut names: Vec<&'static str> = self.arch.gp_regs.to_vec();
        names.push(self.arch.sp_reg);
        names.push(self.arch.pc_reg);
        for name in names {
            if let Ok(value) = self.read_register_u64(name) {
                state.set(name, value);
            }
        }
        state.set(self.arch.pc_reg, self.pc);
        state
    }

    /// The machine as a report: the debugger's register view (see
    /// [`Self::debug_register_state`]) and the requested `(address, size)`
    /// memory ranges, each read on its own so one unmapped range does not
    /// hide the others.
    pub fn machine_state_report(
        &mut self,
        reads: &[(u64, usize)],
    ) -> crate::metrics::MachineStateReport {
        let registers = self
            .debug_register_state()
            .iter()
            .map(|(name, value)| (name.to_string(), value))
            .collect();
        let ram = self.state.ram_space();
        let memory = reads
            .iter()
            .map(
                |&(address, size)| match self.state.read_space(ram, address, size) {
                    Ok(bytes) => crate::metrics::MemoryReadReport {
                        address,
                        size,
                        bytes: Some(bytes.iter().map(|b| format!("{b:02x}")).collect()),
                        error: None,
                    },
                    Err(err) => crate::metrics::MemoryReadReport {
                        address,
                        size,
                        bytes: None,
                        error: Some(err.to_string()),
                    },
                },
            )
            .collect();
        crate::metrics::MachineStateReport {
            step: self.inst_count,
            pc: self.pc,
            registers,
            memory,
        }
    }

    /// Write one register from a snapshot, whatever its width.
    ///
    /// `write_register_u64` refuses anything wider than eight bytes, which is
    /// why a seek used to leave vector registers holding whatever the run had
    /// left in them.
    fn restore_register(&mut self, name: &str, value: &fission_ttd::RegisterValue) -> Result<()> {
        let (space, offset, size) = self
            .register_map
            .iter()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)
            .ok_or_else(|| anyhow::anyhow!("Register {} not found in register_map", name))?;
        let mut bytes = value.to_bytes();
        bytes.resize(size as usize, 0);
        self.state.write_space(space, offset, &bytes)
    }

    /// Restore a context captured by [`Self::register_state_at`].
    pub(crate) fn restore_thread_register_state(
        &mut self,
        registers: &RegisterState,
    ) -> Result<()> {
        for (name, value) in registers.iter_all() {
            self.restore_register(name, value)?;
        }
        self.pc = registers.pc;
        Ok(())
    }

    /// Bring memory and its shadow from where the machine is (`came_from`) to
    /// the snapshot `snap`.
    ///
    /// - Back: undo the writes made after it -- those still pending in the
    ///   trace, then those in later snapshots, newest first -- shadow included.
    ///   The shadow was only cleared, so taint written after the target
    ///   survived the rewind.
    /// - Forward: replay the snapshots between the one the machine last passed
    ///   and `snap`, in order. Only `snap`'s own deltas were applied, which
    ///   are the writes since the snapshot before it -- a jump across several
    ///   left every write in between out.
    ///
    /// Then `snap`'s own deltas, either way.
    fn ttd_restore_memory(
        &mut self,
        snap: &fission_ttd::ExecutionSnapshot,
        came_from: u64,
    ) -> Result<()> {
        let ram = self.state.ram_space();
        let set_shadow =
            |state: &mut MachineState, space: u64, address: u64, node: Option<u32>| match node {
                Some(node) => state.set_shadow_memory(space, address, node),
                None => state.clear_shadow_memory(space, address),
            };

        if came_from > snap.step_index {
            let pending: Vec<(u64, Vec<u8>)> = self
                .state
                .trace_mem_writes
                .iter()
                .map(|(addr, old, _new)| (*addr, old.clone()))
                .collect();
            let pending_shadow: Vec<(u64, u64, Option<u32>)> = self
                .state
                .trace_shadow_writes
                .iter()
                .map(|(space, addr, old, _new)| (*space, *addr, *old))
                .collect();
            let later: Vec<&fission_ttd::ExecutionSnapshot> = self
                .ttd
                .snapshots()
                .into_iter()
                .filter(|s| s.step_index > snap.step_index)
                .collect();
            let later_memory: Vec<(u64, Vec<u8>)> = later
                .iter()
                .flat_map(|s| {
                    s.memory_deltas
                        .iter()
                        .map(|d| (d.address, d.old_value.clone()))
                })
                .collect();
            let later_shadow: Vec<(u64, u64, Option<u32>)> = later
                .iter()
                .flat_map(|s| {
                    s.shadow_deltas
                        .iter()
                        .map(|d| (d.space_id, d.address, d.old_node))
                })
                .collect();
            for (address, old) in pending.iter().rev().chain(later_memory.iter().rev()) {
                self.state.write_space(ram, *address, old)?;
            }
            for (space, address, old) in
                pending_shadow.iter().rev().chain(later_shadow.iter().rev())
            {
                set_shadow(&mut self.state, *space, *address, *old);
            }
        } else if came_from < snap.step_index {
            let passed = self
                .ttd
                .snapshots()
                .iter()
                .map(|s| s.step_index)
                .filter(|step| *step <= came_from)
                .max();
            let between: Vec<fission_ttd::ExecutionSnapshot> = self
                .ttd
                .snapshots()
                .into_iter()
                .filter(|s| {
                    s.step_index < snap.step_index && passed.is_none_or(|p| s.step_index > p)
                })
                .cloned()
                .collect();
            for s in &between {
                for delta in &s.memory_deltas {
                    self.state
                        .write_space(ram, delta.address, &delta.new_value)?;
                }
                for delta in &s.shadow_deltas {
                    set_shadow(
                        &mut self.state,
                        delta.space_id,
                        delta.address,
                        delta.new_node,
                    );
                }
            }
        }
        // The restore itself is not execution; do not let it be recorded as such.
        self.state.trace_mem_writes.clear();
        self.state.trace_shadow_writes.clear();

        for delta in &snap.memory_deltas {
            self.state
                .write_space(ram, delta.address, &delta.new_value)?;
        }
        for delta in &snap.shadow_deltas {
            set_shadow(
                &mut self.state,
                delta.space_id,
                delta.address,
                delta.new_node,
            );
        }
        Ok(())
    }

    /// Forget the recorded future: the snapshots taken after the current
    /// step. Call this when the machine is changed by hand -- a register or
    /// memory write from a debugger -- because what was recorded past this
    /// point is the future of the machine *before* the change. Without it, a
    /// seek forward replays that future, and a seek back undoes writes the
    /// changed machine never made.
    ///
    /// A machine that was only sought (not changed) keeps its future. Replay
    /// then uses recorded snapshots and inputs; opaque OS state such as the
    /// allocator is not captured, while simulated VFS state is.
    pub fn ttd_discard_future(&mut self) {
        let input_cursor = self.ttd_effective_external_input_cursor();
        self.ttd.truncate_after(self.inst_count);
        self.ttd.truncate_external_inputs_from_cursor(input_cursor);
        self.external_input_cursor = self.ttd.external_inputs().len();
        self.replaying_external_inputs = false;
        self.strict_external_input_replay = false;
        self.ttd_runtime_snapshots
            .retain(|step, _| *step <= self.inst_count);
    }

    /// Run from the current state until `target_step` instructions have
    /// retired, recording as the run loop always does. Propagate execution
    /// failures and reject a clean halt before the requested position.
    fn ttd_run_forward_to(&mut self, target_step: u64) -> Result<()> {
        if target_step == self.inst_count {
            return Ok(());
        }
        let saved_max = self.max_inst;
        let saved_halt = self.halt_requested;
        self.max_inst = Some(target_step);
        self.halt_requested = false;
        self.sym_stop_requested = false;
        let run_result = self.run();
        let reached_target = self.inst_count >= target_step;
        self.max_inst = saved_max;
        if !self.halt_requested {
            self.halt_requested = saved_halt;
        }
        run_result?;
        anyhow::ensure!(
            reached_target,
            "execution stopped at instruction {} before TTD target {}",
            self.inst_count,
            target_step
        );
        Ok(())
    }

    /// Record a time-travel snapshot of the machine as it is now: the
    /// registers, and the memory writes since the previous snapshot. The run
    /// loop calls this every recording interval; a debugger calls it once at
    /// launch, so a session that only single-steps (and so never reaches the
    /// loop's check) still has a step to seek back to.
    pub fn record_ttd_snapshot(&mut self) {
        if !self.ttd.is_recording() {
            return;
        }
        self.ttd_last_snapshot_inst = self.inst_count;
        let regs = self.register_state();
        let (deltas, shadow_deltas) = self.take_traced_writes();
        self.ttd
            .record_step_with_memory(self.inst_count, regs, 0, deltas, shadow_deltas);
        self.record_ttd_runtime_state();
        tracing::trace!(
            "TTD: recorded step {} at PC=0x{:X}",
            self.inst_count,
            self.pc
        );
    }

    fn record_ttd_runtime_state(&mut self) {
        let Some((first_step, last_step)) = self.ttd.step_range() else {
            self.ttd_runtime_snapshots.clear();
            return;
        };
        self.prune_ttd_runtime_snapshots(first_step, last_step);
        if self.ttd.get_snapshot(self.inst_count).is_none() {
            return;
        }
        let os_state = match self.os.capture_ttd_state() {
            Ok(state) => state,
            Err(error) => {
                self.ttd_runtime_snapshots.remove(&self.inst_count);
                tracing::error!(
                    step_index = self.inst_count,
                    %error,
                    "TTD snapshot has no restorable OS runtime state"
                );
                return;
            }
        };
        let runtime = TtdRuntimeSnapshot {
            vfs: self.vfs.clone(),
            stdin_buffer: self.stdin_buffer.clone(),
            external_input_cursor: self.ttd_effective_external_input_cursor(),
            tick_count: self.tick_count,
            tsc_reads: self.tsc_reads,
            win_last_error: self.win_last_error,
            halt_requested: self.halt_requested,
            exit_code: self.exit_code,
            exit_signal: self.exit_signal,
            solver_nodes: None,
            heap_cursor: self.heap_cursor,
            scratch: self.scratch,
            fs_base: self.fs_base,
            gs_base: self.gs_base,
            clear_child_tid: self.clear_child_tid,
            current_tid: self.current_tid,
            signals: self.signals.clone(),
            cortex_m: self.cortex_m,
            os_state,
            page_map: Some(self.state.page_map.clone()),
        };
        let auxiliary_bytes = runtime.estimated_memory_bytes();
        if !self
            .ttd
            .set_snapshot_auxiliary_bytes(self.inst_count, auxiliary_bytes)
        {
            self.prune_ttd_runtime_snapshots_to_history();
            return;
        }
        self.prune_ttd_runtime_snapshots_to_history();
        self.ttd_runtime_snapshots.insert(self.inst_count, runtime);
    }

    fn prune_ttd_runtime_snapshots(&mut self, first_step: u64, last_step: u64) {
        self.ttd_runtime_snapshots
            .retain(|step, _| *step >= first_step && *step <= last_step);
    }

    fn prune_ttd_runtime_snapshots_to_history(&mut self) {
        if let Some((first_step, last_step)) = self.ttd.step_range() {
            self.prune_ttd_runtime_snapshots(first_step, last_step);
        } else {
            self.ttd_runtime_snapshots.clear();
        }
    }

    /// The memory and shadow writes traced since the last snapshot, as the
    /// deltas a snapshot records; the trace is emptied.
    fn take_traced_writes(
        &mut self,
    ) -> (Vec<fission_ttd::MemoryDelta>, Vec<fission_ttd::ShadowDelta>) {
        let deltas = self
            .state
            .trace_mem_writes
            .iter()
            .map(|(addr, old, new)| fission_ttd::MemoryDelta::new(*addr, old.clone(), new.clone()))
            .collect();
        let shadow_deltas = self
            .state
            .trace_shadow_writes
            .iter()
            .map(
                |(space_id, addr, old_node, new_node)| fission_ttd::ShadowDelta {
                    space_id: *space_id,
                    address: *addr,
                    old_node: *old_node,
                    new_node: *new_node,
                },
            )
            .collect();
        self.state.trace_mem_writes.clear();
        self.state.trace_mem_reads.clear();
        self.state.trace_shadow_writes.clear();
        (deltas, shadow_deltas)
    }

    /// Commit a change made to the machine by hand -- a debugger writing a
    /// register or memory -- to the recorded timeline.
    ///
    /// [`Self::ttd_discard_future`] alone is not enough: a seek back restores
    /// the nearest snapshot at or before the target and re-executes from it,
    /// and that snapshot was taken before the change. A debugger that set
    /// up a call (arguments, stack, program counter) and stepped once found
    /// `back-step` replaying from the unchanged launch state -- another
    /// program counter, another stack. This records the changed machine at
    /// the current step (see `TTDRecorder::record_change_at`), so the replay
    /// starts from what actually ran. Does nothing when not recording.
    pub fn ttd_commit_hand_change(&mut self) {
        if !self.ttd.is_recording() {
            return;
        }
        let input_cursor = self.ttd_effective_external_input_cursor();
        self.ttd.truncate_external_inputs_from_cursor(input_cursor);
        self.external_input_cursor = self.ttd.external_inputs().len();
        self.replaying_external_inputs = false;
        self.strict_external_input_replay = false;
        let regs = self.register_state();
        let (deltas, shadow_deltas) = self.take_traced_writes();
        self.ttd
            .record_change_at(self.inst_count, regs, 0, deltas, shadow_deltas);
        self.record_ttd_runtime_state();
        self.ttd_last_snapshot_inst = self.inst_count;
    }

    /// Seek the TTD timeline to a given instruction step index.
    ///
    /// 1. Restore the nearest snapshot at or before `target_step` (registers,
    ///    memory/shadow deltas, and captured emulator runtime state).
    /// 2. If still short of `target_step`, **recompute** by running with
    ///    `max_inst` set to the remaining steps.
    pub fn ttd_seek(&mut self, target_step: u64) -> Result<()> {
        anyhow::ensure!(
            target_step >= self.inst_count || self.ttd.evicted_external_input_count() == 0,
            "cannot seek backward after external input history was evicted"
        );
        // Forward with no recorded future to replay -- none was recorded yet,
        // or it was discarded because the machine was changed by hand
        // (`ttd_discard_future`): run from where the machine is. Restoring
        // the last snapshot and recomputing would undo the change.
        let has_recorded_future = self
            .ttd
            .snapshots()
            .iter()
            .any(|s| s.step_index > self.inst_count && s.step_index <= target_step);
        if target_step >= self.inst_count && !has_recorded_future {
            return self.ttd_run_forward_to(target_step);
        }
        let snapshot = self
            .ttd
            .get_snapshot(target_step)
            .or_else(|| {
                // Find the closest snapshot at or before target_step
                self.ttd
                    .snapshots()
                    .into_iter()
                    .filter(|s| s.step_index <= target_step)
                    .next_back()
            })
            .cloned();

        let Some(snap) = snapshot else {
            anyhow::bail!(
                "No TTD snapshot available at or before step {}",
                target_step
            );
        };

        let runtime_snapshot = self
            .ttd_runtime_snapshots
            .get(&snap.step_index)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "emulator runtime state unavailable for TTD snapshot at step {}",
                    snap.step_index
                )
            })?
            .clone();

        let page_map = runtime_snapshot.page_map.clone().ok_or_else(|| {
            anyhow::anyhow!(
                "TTD snapshot at step {} does not contain guest page mappings; this legacy trace cannot restore memory protections",
                snap.step_index
            )
        })?;

        anyhow::ensure!(
            runtime_snapshot.external_input_cursor <= self.ttd.external_inputs().len(),
            "emulator runtime input cursor exceeds the retained input journal at step {}",
            snap.step_index
        );
        for (name, _) in snap.registers.iter_all() {
            anyhow::ensure!(
                self.register_map
                    .keys()
                    .any(|known| known.eq_ignore_ascii_case(name)),
                "TTD snapshot at step {} contains unsupported register `{name}`",
                snap.step_index
            );
        }

        // Restore OS-owned scheduler state before mutating the emulator core.
        // Unsupported or missing state is an error instead of a partial seek.
        self.os
            .restore_ttd_state(runtime_snapshot.os_state.as_ref())?;

        // Where the machine is now, before the restore moves the counter.
        let came_from = self.inst_count;
        // Bulk restore: drop register cache so restored values are authoritative.
        self.state.invalidate_reg_cache();

        self.vfs.restore_from(&runtime_snapshot.vfs);
        self.state.page_map = page_map;
        self.stdin_buffer.clone_from(&runtime_snapshot.stdin_buffer);
        self.external_input_cursor = runtime_snapshot.external_input_cursor;
        self.replaying_external_inputs =
            self.external_input_cursor < self.ttd.external_inputs().len();
        self.tick_count = runtime_snapshot.tick_count;
        self.tsc_reads = runtime_snapshot.tsc_reads;
        self.win_last_error = runtime_snapshot.win_last_error;
        self.halt_requested = runtime_snapshot.halt_requested;
        self.exit_code = runtime_snapshot.exit_code;
        self.exit_signal = runtime_snapshot.exit_signal;
        self.heap_cursor = runtime_snapshot.heap_cursor;
        self.scratch = runtime_snapshot.scratch;
        self.fs_base = runtime_snapshot.fs_base;
        self.gs_base = runtime_snapshot.gs_base;
        self.clear_child_tid = runtime_snapshot.clear_child_tid;
        self.current_tid = runtime_snapshot.current_tid;
        self.signals.clone_from(&runtime_snapshot.signals);
        self.cortex_m = runtime_snapshot.cortex_m;

        // Restore registers
        // Whatever the snapshot recorded, and only that. This used to name
        // the sixteen x86-64 general-purpose registers, so on any other
        // architecture the first write failed and the seek returned an error
        // -- the recorder had stored snapshots that could never be restored.
        let restored: Vec<(String, fission_ttd::RegisterValue)> = snap
            .registers
            .iter_all()
            .map(|(name, value)| (name.to_string(), value.clone()))
            .collect();
        for (name, value) in restored {
            self.restore_register(&name, &value)?;
        }
        self.pc = snap.registers.pc;
        self.inst_count = snap.step_index;
        self.ttd_last_snapshot_inst = snap.step_index;
        // Restoring memory is the recorder putting back what it saw, not a
        // guest access: a page unmapped or made read-only after the target
        // still takes its old bytes. Any other failure is an error.
        let enforce = std::mem::replace(&mut self.state.enforce_page_faults, false);
        let restored = self.ttd_restore_memory(&snap, came_from);
        self.state.enforce_page_faults = enforce;
        restored?;

        tracing::info!(
            "TTD: Restored to step {} (PC=0x{:X})",
            snap.step_index,
            self.pc
        );

        // Recompute remaining guest instructions to reach target_step.
        if self.inst_count < target_step {
            let saved_ttd_interval = self.ttd_snapshot_interval;
            let saved_strict_input_replay = self.strict_external_input_replay;
            let strict_replay = came_from > target_step;
            // Pause TTD recording during recompute to avoid nested snapshots.
            self.ttd_snapshot_interval = 0;
            if strict_replay {
                self.strict_external_input_replay = true;
            }
            let result = self.ttd_run_forward_to(target_step).and_then(|()| {
                if strict_replay
                    && self
                        .ttd
                        .external_inputs()
                        .get(self.external_input_cursor)
                        .is_some_and(|event| event.step_index < target_step)
                {
                    anyhow::bail!(
                        "TTD rewind skipped recorded external input at instruction {}",
                        self.ttd.external_inputs()[self.external_input_cursor].step_index
                    );
                }
                Ok(())
            });
            self.strict_external_input_replay = saved_strict_input_replay;
            self.ttd_snapshot_interval = saved_ttd_interval;
            result?;
            tracing::info!(
                "TTD: recomputed to step {} (target {}, PC=0x{:X})",
                self.inst_count,
                target_step,
                self.pc
            );
        }
        Ok(())
    }

    /// Move to the immediately preceding retired-instruction position.
    /// Returns `false` when the current position is already at the oldest
    /// retained snapshot. Restoration and recomputation use [`Self::ttd_seek`]
    /// so memory, shadow state, registers, and emulator runtime state follow
    /// the same path as ordinary timeline navigation.
    pub fn ttd_reverse_step(&mut self) -> Result<bool> {
        let saved_breakpoints = std::mem::take(&mut self.breakpoints);
        let result = self.ttd_reverse_step_position();
        self.breakpoints = saved_breakpoints;
        if !self.breakpoints.is_empty() {
            self.block_cache.flush_all();
        }
        result
    }

    fn ttd_reverse_step_position(&mut self) -> Result<bool> {
        let Some((oldest_retained, _)) = self.ttd.step_range() else {
            anyhow::bail!("No TTD snapshots are available for reverse step");
        };
        if self.inst_count <= oldest_retained {
            return Ok(false);
        }
        let target_step = self.inst_count - 1;
        if target_step < oldest_retained {
            return Ok(false);
        }
        self.ttd_seek(target_step)?;
        anyhow::ensure!(
            self.inst_count == target_step,
            "reverse step stopped at instruction {} before target {}",
            self.inst_count,
            target_step
        );
        Ok(true)
    }

    /// Continue backwards until the prior breakpoint or the oldest retained
    /// position. At most `instruction_budget` retired-instruction positions
    /// are examined; returns the hit position, or `None` at the retained start.
    /// If the budget expires or reconstruction fails, returns an error and
    /// leaves the emulator at the last successfully reconstructed position.
    pub fn ttd_reverse_continue(&mut self, instruction_budget: u64) -> Result<Option<u64>> {
        anyhow::ensure!(
            !self.breakpoints.is_empty(),
            "reverse continue requires at least one breakpoint"
        );
        anyhow::ensure!(
            instruction_budget > 0,
            "reverse-continue instruction budget must be positive"
        );
        let saved_breakpoints = std::mem::take(&mut self.breakpoints);
        let result = (|| {
            for scanned in 0..instruction_budget {
                if !self.ttd_reverse_step_position()? {
                    return Ok(None);
                }
                if saved_breakpoints.contains(&self.pc) {
                    return Ok(Some(self.inst_count));
                }
                if scanned + 1 == instruction_budget {
                    anyhow::bail!(
                        "reverse continue exhausted its {instruction_budget}-instruction budget at step {}",
                        self.inst_count
                    );
                }
            }
            unreachable!("positive reverse-continue budget has at least one iteration")
        })();
        self.breakpoints = saved_breakpoints;
        if !self.breakpoints.is_empty() {
            self.block_cache.flush_all();
        }
        result
    }

    // ── Register I/O ─────────────────────────────────────────────────────────

    /// Where the register called `name` lives, ignoring ASCII case.
    ///
    /// The map holds every register the language names -- hundreds on
    /// x86-64 -- and a case-insensitive scan of all of them cost ~10k host
    /// instructions per access, more than interpreting a guest instruction.
    /// Callers name registers in the map's own case or in its upper case
    /// (`arch` tables say `rsp`, Sleigh says `RSP`), so both are looked up
    /// directly first; the scan stays for anything else.
    fn register_location(&self, name: &str) -> Result<(u64, u64, u32)> {
        if let Some(v) = self.register_map.get(name) {
            return Ok(*v);
        }
        let mut upper = [0u8; 32];
        if name.len() <= upper.len() {
            let upper = &mut upper[..name.len()];
            upper.copy_from_slice(name.as_bytes());
            upper.make_ascii_uppercase();
            if let Some(v) = std::str::from_utf8(upper)
                .ok()
                .and_then(|u| self.register_map.get(u))
            {
                return Ok(*v);
            }
        }
        self.register_map
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)
            .ok_or_else(|| anyhow::anyhow!("Register {} not found in register_map", name))
    }

    pub fn read_register_u64(&mut self, name: &str) -> Result<u64> {
        let (space_id, offset, size) = self.register_location(name)?;

        if size > 8 {
            anyhow::bail!(
                "Register {} is too large to read as u64 (size={})",
                name,
                size
            );
        }

        let bytes = self.state.read_space(space_id, offset, size as usize)?;
        let mut val = 0u64;
        for (i, &b) in bytes.iter().enumerate() {
            val |= (b as u64) << (i * 8);
        }
        Ok(val)
    }

    pub fn write_register_u64(&mut self, name: &str, mut val: u64) -> Result<()> {
        let (space_id, offset, size) = self.register_location(name)?;

        if size > 8 {
            anyhow::bail!(
                "Register {} is too large to write as u64 (size={})",
                name,
                size
            );
        }

        let mut bytes = Vec::with_capacity(size as usize);
        for _ in 0..size {
            bytes.push((val & 0xFF) as u8);
            val >>= 8;
        }
        self.state.write_space(space_id, offset, &bytes)
    }

    // ── Arch-agnostic CC convenience helpers ─────────────────────────────────
    // These avoid the borrow-checker conflict that arises when calling
    // `emu.arch.cc.method(emu, ...)` — both borrows of `emu` would be live.

    /// Read the `index`-th integer argument according to `arch.cc`.
    pub fn read_arg(&mut self, index: usize) -> Result<u64> {
        let regs = self.arch.cc.arg_regs();
        if index < regs.len() {
            let reg = regs[index];
            self.read_register_u64(reg)
        } else {
            let n = index - regs.len();
            let stack_off = self.arch.cc.stack_arg_offset(n);
            let ptr_size = self.arch.pointer_size as usize;
            let sp_reg = self.arch.sp_reg;
            let sp = self.read_register_u64(sp_reg)?;
            let ram = self.state.ram_space();
            let bytes = self.state.read_space(ram, sp + stack_off, ptr_size)?;
            Ok(crate::arch::calling_convention::le_bytes_to_u64(&bytes))
        }
    }

    /// Set up a call the guest is about to land in: `args` where this guest's
    /// calling convention passes them, and `return_to` where it keeps the
    /// return address.
    ///
    /// For use at the moment a call has just been made -- so on a
    /// stack-return architecture the stack pointer is at the return-address
    /// slot, with stack arguments above it, and on a link-register one the
    /// address goes in that register.
    ///
    /// `return_to` must fit this guest's pointer: written truncated, the
    /// callee would return somewhere else than the caller is waiting at.
    pub fn set_call_frame(&mut self, args: &[u64], return_to: u64) -> Result<()> {
        let width = usize::from(self.arch.pointer_size).min(8);
        if width < 8 && return_to >> (width * 8) != 0 {
            anyhow::bail!(
                "return address 0x{return_to:x} does not fit this guest's {width}-byte pointer"
            );
        }
        // Register names are `'static`, so they outlive this borrow of `arch`.
        let regs: Vec<&'static str> = self.arch.cc.arg_regs().to_vec();
        let sp = self.read_register_u64(self.arch.sp_reg)?;
        let ram = self.state.ram_space();
        for (index, &value) in args.iter().enumerate() {
            match regs.get(index) {
                Some(reg) => self.write_register_u64(reg, value)?,
                None => {
                    let offset = self.arch.cc.stack_arg_offset(index - regs.len());
                    self.state.write_space(
                        ram,
                        sp.wrapping_add(offset),
                        &value.to_le_bytes()[..width],
                    )?;
                }
            }
        }
        match self.arch.cc.return_addr_reg() {
            Some(reg) => self.write_register_u64(reg, return_to)?,
            None => self
                .state
                .write_space(ram, sp, &return_to.to_le_bytes()[..width])?,
        }
        Ok(())
    }

    /// Write `value` to the return-value register according to `arch.cc`.
    pub fn write_return_val(&mut self, value: u64) -> Result<()> {
        let reg = self.arch.cc.return_reg();
        self.write_register_u64(reg, value)
    }

    /// Simulate a function return: restore PC from the return address
    /// (link register or top of stack, depending on `arch.cc`), and adjust SP
    /// by `ptr_size + self.arch.cc.callee_pop_bytes(func_name)`.
    pub fn simulate_return_for(&mut self, func_name: &str) -> Result<()> {
        let ptr_size = self.arch.pointer_size as usize;
        if let Some(lr) = self.arch.cc.return_addr_reg() {
            let ret_addr = self.read_register_u64(lr)?;
            self.pc = ret_addr;
        } else {
            let sp_reg = self.arch.sp_reg;
            let sp = self.read_register_u64(sp_reg)?;
            let ram = self.state.ram_space();
            let bytes = self.state.read_space(ram, sp, ptr_size)?;
            let ret_addr = crate::arch::calling_convention::le_bytes_to_u64(&bytes);
            self.pc = ret_addr;
            let extra_pop = self.arch.cc.callee_pop_bytes(func_name);
            self.write_register_u64(sp_reg, sp + ptr_size as u64 + extra_pop)?;
        }
        Ok(())
    }

    /// Simulate a function return: restore PC from the return address
    /// (link register or top of stack, depending on `arch.cc`).
    pub fn simulate_return(&mut self) -> Result<()> {
        let resolved = if self.pc >= self.magic_range.0 && self.pc < self.magic_range.1 {
            self.os.resolve_stub(&self.binary, self.pc)
        } else {
            None
        };
        self.simulate_return_for(resolved.as_deref().unwrap_or(""))
    }

    // ── Execution ─────────────────────────────────────────────────────────────

    /// Collect a multi-instruction TB starting at `self.pc`.
    ///
    /// `pub(crate)`: the single-step and budget-tail paths run slices of the
    /// same `GuestInsn` sequence rather than deciding where a block ends.
    pub(crate) fn collect_translation_block(&mut self) -> Result<Vec<crate::block::GuestInsn>> {
        use crate::block::GuestInsn;
        use fission_pcode_ir::ir::PcodeOpcode;

        let mut out = Vec::new();
        let mut cur = self.pc;
        let page = cur & !0xFFF;
        let ram = self.state.ram_space();

        for _ in 0..MAX_TB_INSNS {
            if (cur & !0xFFF) != page {
                break;
            }
            // Stop before an already-cached block rather than decode its
            // instructions a second time into this one.
            if !out.is_empty() && self.block_cache.lookup(cur).is_some() {
                break;
            }
            // And before a breakpoint, so the program counter lands exactly on
            // it at a block boundary where the run loop can see it. Not for the
            // first instruction: resuming from a breakpoint has to be able to
            // execute the instruction it stopped at.
            if !out.is_empty() && self.is_breakpoint(cur) {
                break;
            }
            if cur >= 0xFFFFFFF0_00000000 {
                break;
            }

            let bytes_vec = self
                .state
                .read_space(ram, cur, 16)
                .map_err(|_| anyhow::anyhow!("Failed to fetch instruction bytes at 0x{:X}", cur))?;

            let (pcode_ops, inst_len, details) = self
                .sleigh
                .decode_and_lift_with_context_override(&bytes_vec, cur, self.decode_context)
                .map_err(|e| anyhow::anyhow!("Decode/lift failed at 0x{:X}: {:#}", cur, e))?;

            let table = std::sync::Arc::as_ptr(&details.userops) as usize;
            if table != self.registered_userops {
                self.registered_userops = table;
                for (id, name) in details.userops.iter() {
                    self.userop_map.entry(*id).or_insert_with(|| name.clone());
                }
            }

            let terminates = pcode_ops.iter().any(|op| {
                matches!(
                    op.opcode,
                    PcodeOpcode::Call
                        | PcodeOpcode::CallInd
                        | PcodeOpcode::Return
                        | PcodeOpcode::BranchInd
                        | PcodeOpcode::Branch
                        | PcodeOpcode::CBranch
                ) && {
                    // Relative branches stay inside the insn; absolute exit the TB.
                    match op.opcode {
                        PcodeOpcode::Branch | PcodeOpcode::CBranch => {
                            let dest = &op.inputs[0];
                            !(dest.space_id == 0 || dest.is_constant)
                        }
                        _ => true,
                    }
                }
            });

            // With a watchpoint armed, end the block after any instruction
            // that touches memory. A block runs to its end before the loop
            // looks, so the stop would otherwise land wherever the block
            // happened to end: measured over 300 hits on the fixture, 209 of
            // them stopped between one and seven instructions past the
            // access. Ending here makes the block boundary *be* the
            // instruction boundary, so the machine stops exactly after the
            // access that tripped the watch.
            //
            // Only the memory instructions end a block, not every one, and
            // only while something is watching -- arming and disarming both
            // flush the block cache, so no block outlives the decision.
            let touches_memory = !self.watchpoints.is_empty()
                && pcode_ops
                    .iter()
                    .any(|op| matches!(op.opcode, PcodeOpcode::Load | PcodeOpcode::Store));

            let len = inst_len as u32;
            out.push(GuestInsn {
                pc: cur,
                len,
                ops: pcode_ops,
            });
            cur = cur.wrapping_add(len as u64);
            if terminates || touches_memory {
                break;
            }
        }

        if out.is_empty() {
            anyhow::bail!("TB collection produced no instructions at 0x{:X}", self.pc);
        }
        Ok(out)
    }

    pub fn run_instruction(&mut self) -> Result<bool> {
        if self.halt_requested {
            return Ok(false);
        }

        if self.snapshot_triggers.contains(&self.pc) {
            tracing::info!("Triggering snapshot at PC=0x{:X}", self.pc);
            let snapshot = EmulatorSnapshot::capture(self, self.pc);
            self.snapshots.push(snapshot);
            self.snapshot_triggers.retain(|&addr| addr != self.pc);
        }

        // A debugger's step is one instruction. Both paths below run a whole
        // translation block -- that is the point of them -- so a step takes
        // the collected block and interprets only its first instruction.
        // Decoding a block to run one of it is wasteful and is the right
        // trade: stepping happens at human speed.
        if self.single_step {
            let insns = self.collect_translation_block()?;
            return self.run_block_interpreted(&insns[..1]);
        }

        // An instruction budget means exactly that many instructions. A block
        // holds up to `MAX_TB_INSNS` and runs whole -- the p-code fuse that can
        // end one early is compiled only into blocks with a backward branch or
        // a checked memory access -- so with fewer left than a block holds,
        // run only what is left. It is the last few instructions of a budgeted
        // run, and the interpreter runs a slice of a block as the debugger's
        // step already does.
        if let Some(limit) = self.max_inst {
            let remaining = limit.saturating_sub(self.inst_count);
            if remaining < MAX_TB_INSNS as u64 {
                let insns = self.collect_translation_block().map_err(|e| {
                    self.metrics.decode_errors += 1;
                    self.trace.push(TraceEntry::DecodeError {
                        pc: self.pc,
                        reason: e.to_string(),
                    });
                    e
                })?;
                let take = (remaining as usize).clamp(1, insns.len());
                return self.run_block_interpreted(&insns[..take]);
            }
        }

        // ─── Translation block path ───────────────────────────────────────────
        //
        //   1. Cache hit  → interpret the decoded block.
        //   2. Cache miss → decode the block, cache it, interpret it.

        if let Some(block) = self.block_cache.lookup(self.pc) {
            if block.self_loop && self.skip_self_loop() {
                return Ok(!self.halt_requested);
            }
            self.metrics.tbs_cache_hits += 1;
            // The cached block's revision is the one this execution reports;
            // `notify_block` takes it from here. Not written back into
            // `latest_block_revisions` on every hit: that insert cost 7% of an
            // emulation-bound run, and the map only answers for blocks run
            // without a cached revision.
            self.active_block_revision = self.block_cache.block_revision(self.pc);
            return self.run_prepared_interpreted(&block);
        }

        let insns = self.collect_translation_block().map_err(|e| {
            self.metrics.decode_errors += 1;
            self.trace.push(TraceEntry::DecodeError {
                pc: self.pc,
                reason: e.to_string(),
            });
            e
        })?;

        let start_pc = insns[0].pc;
        let code_revision = if !self.observers.is_empty() {
            let shape: Vec<(u64, u32)> = insns.iter().map(|i| (i.pc, i.len)).collect();
            let rev = self.resolve_code_revision(start_pc, &insns);
            self.notify_translate_revision(rev, &shape);
            Some(rev)
        } else {
            None
        };

        self.active_block_revision = code_revision;
        let block = std::sync::Arc::new(crate::interp::PreparedBlock::new(
            insns,
            self.state.register_space(),
            self.state.unique_space(),
        )?);
        self.block_cache.insert(start_pc, block.clone());
        if let Some(rev) = code_revision {
            self.block_cache.set_block_revision(start_pc, rev);
        }
        self.run_prepared_interpreted(&block)
    }

    /// Spend the instruction budget on a block that branches to itself and
    /// does nothing else, at once instead of one iteration per pass of the
    /// run loop.
    ///
    /// Each iteration leaves the machine as it found it except for the
    /// instruction, p-code-op and block-cache-hit counts, so adding those up
    /// front is the same run. It stops short of the budget by what the run
    /// loop's budget tail takes (`MAX_TB_INSNS - 1` instructions), which
    /// then runs as it always did. Declined whenever anything could see or
    /// end an iteration in between: no budget, a deadline, a breakpoint at
    /// the block, block or instruction observers, a TTD recording, or a
    /// pending signal. Returns whether it skipped anything.
    fn skip_self_loop(&mut self) -> bool {
        let Some(limit) = self.max_inst else {
            return false;
        };
        let tail = MAX_TB_INSNS as u64 - 1;
        let remaining = limit.saturating_sub(self.inst_count);
        if remaining <= tail
            || self.deadline.is_some()
            || self.observe.block
            || self.observe.insn
            || self.is_breakpoint(self.pc)
            || (self.ttd_snapshot_interval > 0 && self.ttd.is_recording())
            || self.signals.pending != 0
            || self.pc_override.is_some()
            || self.sym_stop_requested
        {
            return false;
        }
        let skipped = remaining - tail;
        self.inst_count += skipped;
        self.pcode_ops = self.pcode_ops.saturating_add(skipped);
        self.metrics.tbs_cache_hits = self.metrics.tbs_cache_hits.saturating_add(skipped);
        true
    }

    /// A block stopped on a memory fault a callback recorded.
    fn memory_fault_after_block(&mut self, message: String) -> Result<bool> {
        match self.memory_fault_guest.take() {
            Some(fault) => self.deliver_memory_fault(fault, message),
            None => {
                self.metrics.exit_reason = Some("memory_fault".into());
                Err(anyhow::anyhow!(message))
            }
        }
    }

    /// Interpret one block and settle `pc`, matching `run_instruction`'s
    /// contract: `Ok(false)` means the run should stop.
    fn run_block_interpreted(&mut self, insns: &[crate::block::GuestInsn]) -> Result<bool> {
        let block = crate::interp::PreparedBlock::new(
            insns.to_vec(),
            self.state.register_space(),
            self.state.unique_space(),
        )?;
        self.run_prepared_interpreted(&block)
    }

    fn run_prepared_interpreted(&mut self, block: &crate::interp::PreparedBlock) -> Result<bool> {
        use crate::interp::InterpExit;
        let insns = &block.insns[..];
        if !self.observers.is_empty() && !insns.is_empty() {
            let entry_pc = insns[0].pc;
            if self
                .active_block_revision
                .is_none_or(|rev| rev.entry_pc != entry_pc)
            {
                let rev = self.resolve_code_revision(entry_pc, insns);
                let shape: Vec<(u64, u32)> = insns.iter().map(|i| (i.pc, i.len)).collect();
                self.notify_translate_revision(rev, &shape);
                self.active_block_revision = Some(rev);
            }
        }
        let exit = match self.interpret_prepared_block(block) {
            Ok(exit) => exit,
            Err(error) => {
                self.finish_block_observation(true);
                // The evaluator's own access failed. Name the instruction.
                let pc = self.current_instruction_pc();
                if self.memory_fault.is_none() {
                    if let Some(fault) = GuestFault::from_error(pc, &error) {
                        self.metrics.memory_faults = self.metrics.memory_faults.saturating_add(1);
                        let message =
                            format!("memory access failed at guest PC 0x{pc:X}: {error:#}");
                        return self.deliver_memory_fault(fault, message);
                    }
                }
                return Err(error.context(format!("at guest PC 0x{pc:X}")));
            }
        };
        let faulted = self.memory_fault.is_some();
        self.finish_block_observation(faulted);
        if let Some(error) = self.memory_fault.take() {
            return self.memory_fault_after_block(error);
        }
        let pc_override = self.pc_override.take();
        match exit {
            InterpExit::Branch(pc) | InterpExit::FallThrough(pc) => {
                self.pc = pc_override.unwrap_or(pc);
                Ok(!self.halt_requested)
            }
            InterpExit::Halt => {
                // Leave `pc` past the whole block, not at the instruction that
                // halted. Which is more *useful* is arguable -- the halting
                // instruction says more -- but it is the answer the emulator
                // has always given, and callers read it.
                if let Some(last) = insns.last() {
                    self.pc = last.pc.wrapping_add(u64::from(last.len));
                }
                Ok(false)
            }
        }
    }

    /// Run until something stops the machine, and say what did.
    ///
    /// [`Self::run`] discards the outcome, which is fine for a sandbox run
    /// that only wants the final state and not fine for a debugger front
    /// end, which has to tell a breakpoint from a finished program.
    pub fn resume(&mut self) -> Result<RunOutcome> {
        self.run_inner(None)
    }

    pub fn run(&mut self) -> Result<()> {
        self.resume()?;
        Ok(())
    }

    /// Like [`Self::run`], but also stops the moment `self.pc == stop_pc` --
    /// e.g. the sentinel return address a caller wrote to the link
    /// register/stack before jumping into a function, to drive "call just
    /// this one function" without reimplementing `run`'s HLE-trap/signal/TTD
    /// handling in a parallel loop (a called function may legitimately
    /// trigger the HLE-trap path itself, e.g. an internal `memcpy`/`malloc`
    /// call).
    pub fn run_until_pc(&mut self, stop_pc: u64) -> Result<RunOutcome> {
        self.run_inner(Some(stop_pc))
    }

    fn run_inner(&mut self, stop_pc: Option<u64>) -> Result<RunOutcome> {
        tracing::info!("Sandbox execution started at PC=0x{:X}", self.pc);
        self.halt_requested = false;
        self.memory_fault = None;
        self.memory_fault_guest = None;
        self.pcode_budget_pc = None;
        self.watch_hit = None;
        let mut started = false;
        let outcome = loop {
            if IS_INTERRUPTED.load(std::sync::atomic::Ordering::Relaxed) {
                tracing::warn!("Execution interrupted by Ctrl+C (SIGINT). Halting safely.");
                break RunOutcome::Interrupted;
            }
            if let Some(deadline) = self.deadline {
                if std::time::Instant::now() >= deadline {
                    tracing::warn!("Execution deadline exceeded. Halting safely.");
                    // `Interrupted` is also Ctrl+C; the report says which.
                    if self.metrics.exit_reason.is_none() {
                        self.metrics.exit_reason = Some("deadline".into());
                    }
                    break RunOutcome::Interrupted;
                }
            }
            if let Some(target) = stop_pc {
                if self.pc == target {
                    break RunOutcome::Returned;
                }
            }
            if let Some(allowed) = &self.allowed_code_pcs
                && !allowed.contains(&self.pc)
            {
                self.halt_requested = true;
                break RunOutcome::Halted;
            }
            if self.halt_requested {
                break RunOutcome::Halted;
            }
            // Not on the way in: `continue` from a breakpoint has to be able
            // to leave the address it stopped at. Armed after the first check
            // rather than after the first executed instruction, so an
            // iteration that only rewrites the PC (an HLE `JumpTo`) still
            // arms it.
            if started && self.is_breakpoint(self.pc) {
                break RunOutcome::HitBreakpoint(self.pc);
            }
            started = true;
            if self.sym_stop_requested {
                tracing::debug!(
                    "Symbolic gate stop at PC=0x{:X} ({} events)",
                    self.pc,
                    self.sym_events.len()
                );
                break RunOutcome::SymGate;
            }

            if let Some(limit) = self.max_inst {
                if self.inst_count >= limit {
                    tracing::warn!("Instruction limit ({}) reached. Halting.", limit);
                    break RunOutcome::HitBudget;
                }
                // The p-code fuse (`pcode_budget`) only ends the *block* it
                // fires in, and every later block then exits at its own first
                // op and returns its fall-through -- so the run walks forward
                // through memory until it decodes something that is not code
                // and blames that address. A real one put 21 KB between the
                // symptom and the cause.
                //
                // Ending the run is not enough on its own: ending it *quietly*
                // turns a loud wrong answer into no answer, and this fuse only
                // trips on a defect. `max_inst` is a bound the caller asked
                // for; spending 2048 p-code ops per instruction of it is a
                // lifter or emulator bug -- so it is an error, and it names the
                // block, which is the thing worth knowing.
                if let Some(at) = self.pcode_budget_pc {
                    if self.metrics.exit_reason.is_none() {
                        self.metrics.exit_reason = Some("pcode_budget".into());
                    }
                    self.metrics.stop_pc = at;
                    anyhow::bail!(
                        "p-code budget ({}) exhausted in the block at 0x{:X} after \
                         {} guest instructions -- one instruction is looping",
                        crate::interp::pcode_budget(limit),
                        at,
                        self.inst_count
                    );
                }
            }

            if !self.blocked_syscall_events.is_empty() {
                self.flush_resumed_blocked_syscall();
            }

            // ── HLE Trap Check (before fetch/compile — magic is not code) ────
            if self.pc >= self.magic_range.0 && self.pc < self.magic_range.1 {
                let magic = self.pc;
                let func_name = {
                    let opt = self.os.resolve_stub(&self.binary, magic);
                    opt.unwrap_or_else(|| format!("Unknown@0x{:X}", magic))
                };

                self.trace.push(crate::trace::TraceEntry::HleDispatch {
                    pc: magic,
                    func_name: func_name.clone(),
                });
                let result = self.dispatch_hle_observed(magic, &func_name)?;

                match result {
                    HleResult::Deadlock => {
                        self.metrics.exit_reason = Some("guest_deadlock".into());
                        self.halt_requested = true;
                        break RunOutcome::Halted;
                    }
                    HleResult::Schedule => {
                        self.pc = self.pc_override.take().unwrap_or(self.pc);
                        self.task_switch_requested = false;
                    }
                    HleResult::Halt(code) => {
                        // The OS layer has always reported the guest's exit
                        // code here and this dropped it on the floor, so
                        // "the program exited" could not be followed by
                        // "with what".
                        self.exit_code = Some(code);
                        self.halt_requested = true;
                        break RunOutcome::ProcessExited;
                    }
                    HleResult::Continue => {
                        self.simulate_return_for(&func_name)?;
                    }
                    HleResult::JumpTo(pc) => {
                        self.pc = pc;
                    }
                }
                if self.single_step {
                    break RunOutcome::Stepped;
                }
                continue;
            }

            if !self.run_instruction()? {
                // `run_instruction` returns `Ok(!self.halt_requested)`
                // (see its doc), so `Ok(false)` means EITHER a genuine
                // execution failure OR a clean halt set *during* this call --
                // a `syscall(exit_group)` inline in the block reaches
                // `halt_requested` through `call_other`,
                // which this same iteration never otherwise checks before
                // breaking. Misreading that as `LoopExit` (the pre-existing
                // behaviour) mislabels every statically linked binary's
                // ordinary exit as a failure: `smoke_ci_fixture_hello_sys`'s
                // own `exit=Some("loop_exit")` was this, on a binary that
                // halted perfectly cleanly. `exit_code` (set alongside
                // `halt_requested` on the same `HleResult::Halt` arm) is the
                // signal that this was a real process exit rather than some
                // other halt_requested trigger with no captured code.
                break if self.halt_requested {
                    if self.exit_code.is_some() || self.exit_signal.is_some() {
                        RunOutcome::ProcessExited
                    } else {
                        RunOutcome::Halted
                    }
                } else {
                    RunOutcome::LoopExit
                };
            }

            // ── Pending Linux signals (between TBs) ───────────────────────────
            if !self.process_pending_signals()? {
                break if self.exit_signal.is_some() {
                    RunOutcome::ProcessExited
                } else {
                    RunOutcome::LoopExit
                };
            }
            if self.halt_requested {
                break RunOutcome::Halted;
            }
            if let Some(hit) = self.watch_hit {
                break RunOutcome::HitWatchpoint(hit);
            }
            if self.single_step {
                break RunOutcome::Stepped;
            }

            // TTD: record a snapshot every N instructions.
            if self.ttd_snapshot_interval > 0
                && self.ttd.is_recording()
                && self.inst_count > 0
                // `inst_count` advances per instruction inside a block
                // but this runs between blocks, so ask whether a boundary was
                // crossed since the last snapshot, not whether the count sits
                // exactly on one.
                && self.inst_count / self.ttd_snapshot_interval
                    > self.ttd_last_snapshot_inst / self.ttd_snapshot_interval
            {
                self.record_ttd_snapshot();
            }
        };
        if self.ttd.is_recording() {
            let stats = self.ttd.stats();
            tracing::info!(
                "TTD recording stopped: {} snapshots, ~{} bytes",
                stats.count,
                stats.memory_bytes
            );
        }
        self.metrics.instructions = self.inst_count;
        self.metrics.stop_pc = self.pc;
        self.metrics.reg_cache_hits = self.state.reg_cache_hits;
        self.metrics.reg_cache_misses = self.state.reg_cache_misses;
        if self.metrics.exit_reason.is_none() {
            self.metrics.exit_reason = Some(match outcome {
                RunOutcome::Halted | RunOutcome::ProcessExited => "halt".into(),
                RunOutcome::SymGate => "sym_gate".into(),
                RunOutcome::HitBudget => "max_inst".into(),
                RunOutcome::Returned => "returned".into(),
                RunOutcome::Interrupted => "interrupted".into(),
                RunOutcome::LoopExit => "loop_exit".into(),
                RunOutcome::HitBreakpoint(pc) => format!("breakpoint:0x{pc:x}"),
                RunOutcome::Stepped => "stepped".into(),
                RunOutcome::HitWatchpoint(hit) => format!("watchpoint:0x{:x}", hit.address),
            });
        }
        tracing::info!(
            "Sandbox execution finished at PC=0x{:X} ({} instructions)",
            self.pc,
            self.inst_count
        );
        tracing::info!("Emulator metrics: {}", self.metrics.summary_line());
        Ok(outcome)
    }
}

/// Synchronous instruction exception observed at a guest instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GuestTrap {
    #[error("invalid guest instruction at {pc:#x}")]
    InvalidInstruction { pc: u64 },
}

/// A guest memory access that faulted: what a CPU reports and what Linux
/// puts in the `siginfo_t` of the `SIGSEGV` it delivers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GuestFault {
    /// The instruction that faulted. It did not retire.
    pub pc: u64,
    /// The first byte of the access that could not be made (`si_addr`).
    pub addr: u64,
    pub access: crate::pcode::page_map::AccessKind,
    /// Whether a page was mapped there: a protection fault
    /// (`SEGV_ACCERR`) rather than a missing page (`SEGV_MAPERR`).
    pub mapped: bool,
}

impl GuestFault {
    /// The fault a failed access means to the guest, if it is a page fault
    /// at all -- a host-side failure has no guest meaning.
    pub(crate) fn from_error(pc: u64, error: &anyhow::Error) -> Option<Self> {
        use crate::pcode::page_map::PageFault;
        match error.downcast_ref::<PageFault>()? {
            PageFault::NotMapped { addr, kind } => Some(Self {
                pc,
                addr: *addr,
                access: *kind,
                mapped: false,
            }),
            PageFault::Prot { addr, kind, .. } => Some(Self {
                pc,
                addr: *addr,
                access: *kind,
                mapped: true,
            }),
        }
    }

    /// `si_code` for the `SIGSEGV`.
    pub fn si_code(&self) -> i32 {
        const SEGV_MAPERR: i32 = 1;
        const SEGV_ACCERR: i32 = 2;
        if self.mapped {
            SEGV_ACCERR
        } else {
            SEGV_MAPERR
        }
    }
}

/// A memory range the run loop stops on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Watchpoint {
    pub start: u64,
    pub len: u64,
    pub on_read: bool,
    pub on_write: bool,
}

/// The access that tripped a [`Watchpoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WatchHit {
    /// Address of the access, which is not necessarily the watched address:
    /// an eight-byte store can straddle a one-byte watch.
    pub address: u64,
    pub size: u32,
    pub write: bool,
    pub value: u64,
    /// The instruction that made the access.
    pub pc: u64,
    /// The retired-instruction count at the access -- the same number a TTD
    /// snapshot is indexed by, so "seek back to just before this write" is a
    /// `ttd_seek` away.
    pub step: u64,
    pub watch: Watchpoint,
}

/// What the instruction at some address is, as far as stepping cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InstructionShape {
    pub address: u64,
    pub length: u32,
    pub is_call: bool,
    pub is_return: bool,
}

impl InstructionShape {
    /// Where execution continues if the instruction does not branch -- the
    /// address a "step over" of a call stops at.
    pub fn fall_through(&self) -> u64 {
        self.address.wrapping_add(u64::from(self.length))
    }
}

/// Why [`Emulator::run_inner`] (and therefore [`Emulator::run`]/
/// [`Emulator::run_until_pc`]) stopped -- distinct, reported outcomes so a
/// caller (e.g. `fission-dir`'s "call one function" driver) never has to
/// guess or silently coerce a non-`Returned` stop into a pass/fail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunOutcome {
    /// `stop_pc` (from [`Emulator::run_until_pc`]) was reached.
    Returned,
    /// `halt_requested` was set (explicit halt request, e.g. `exit`/`abort`
    /// HLE reaching a terminal state that isn't itself `ProcessExited`).
    Halted,
    /// The concolic/symbolic exploration gate requested a stop.
    SymGate,
    /// `max_inst` instruction budget was reached.
    HitBudget,
    /// An HLE call resulted in `HleResult::Halt` (e.g. the process called
    /// `exit`/`_exit`/`abort`) -- the callee terminated the whole process
    /// rather than returning normally.
    ProcessExited,
    /// `run_instruction`/signal processing returned `false` (no more code,
    /// or a fatal signal) -- the pre-existing `run()` "loop_exit" case.
    LoopExit,
    /// `Ctrl+C` (SIGINT) was observed.
    Interrupted,
    /// The program counter reached an address set with
    /// [`Emulator::set_breakpoint`]. The machine is stopped *before* the
    /// instruction there, so resuming executes it.
    HitBreakpoint(u64),
    /// [`Emulator::step_instruction`] executed its one instruction.
    Stepped,
    /// A watched memory range was accessed. Details in
    /// [`Emulator::last_watch_hit`].
    HitWatchpoint(WatchHit),
}

impl TtdBackend for Emulator {
    fn ttd_capabilities(&self) -> TtdCapabilities {
        TtdCapabilities {
            position_kind: TimelinePositionKind::InstructionCount,
            recording: if self.ttd.status() == fission_ttd::RecordingStatus::MemoryLimitReached {
                CapabilitySupport::Partial
            } else {
                CapabilitySupport::Available
            },
            checkpoint: CapabilitySupport::Available,
            seek: CapabilitySupport::Available,
            reverse_step: CapabilitySupport::Partial,
            reverse_continue: CapabilitySupport::Partial,
            state_restore: CapabilitySupport::Partial,
            // Replay is exact for the external sources explicitly journaled
            // by the emulator; other HLE and OS environment inputs remain
            // outside the replay guarantee.
            deterministic_replay: CapabilitySupport::Partial,
            memory_history: CapabilitySupport::Available,
            shadow_history: CapabilitySupport::Available,
            external_inputs: CapabilitySupport::Partial,
        }
    }

    fn ttd_completeness(&self) -> TraceCompleteness {
        let mut completeness = self.ttd.ttd_completeness();
        let retained_backend_states = self
            .ttd
            .snapshots()
            .iter()
            .filter(|snapshot| {
                self.ttd_runtime_snapshots
                    .contains_key(&snapshot.step_index)
            })
            .count();
        completeness.retained_backend_states = Some(retained_backend_states as u64);
        completeness
    }

    fn ttd_external_inputs(&self) -> Option<&[ExternalInputEvent]> {
        Some(self.ttd.external_inputs())
    }

    fn try_record_external_input(
        &mut self,
        event: ExternalInputEvent,
    ) -> Result<(), fission_ttd::ExternalInputRecordError> {
        self.ttd.try_record_external_input(event)?;
        self.prune_ttd_runtime_snapshots_to_history();
        Ok(())
    }

    fn create_checkpoint(&self) -> Result<BackendCheckpoint> {
        BackendCheckpoint::new(
            "fission-emulator",
            CHECKPOINT_VERSION,
            Emulator::ttd_checkpoint(self)?.to_bytes()?,
        )
    }

    fn restore_checkpoint(&mut self, checkpoint: &BackendCheckpoint) -> Result<()> {
        let checkpoint = decode_emulator_backend_checkpoint(checkpoint)?;
        self.ttd_restore_checkpoint_checked(&checkpoint)
    }

    fn replay_from_checkpoint(
        &mut self,
        checkpoint: &BackendCheckpoint,
        archive: Option<&TraceArchive>,
        target_position: u64,
    ) -> Result<()> {
        let checkpoint = decode_emulator_backend_checkpoint(checkpoint)?;
        let archive = archive.ok_or_else(|| {
            anyhow::anyhow!("emulator checkpoint replay requires a TTD trace archive")
        })?;
        self.ttd_replay_from_checkpoint_with_archive(&checkpoint, archive, target_position)
    }
}

fn decode_emulator_backend_checkpoint(
    checkpoint: &BackendCheckpoint,
) -> Result<EmulatorCheckpoint> {
    anyhow::ensure!(
        checkpoint.backend_id() == "fission-emulator",
        "checkpoint backend `{}` does not match `fission-emulator`",
        checkpoint.backend_id()
    );
    let payload = checkpoint.payload();
    anyhow::ensure!(payload.len() >= 10, "truncated emulator checkpoint payload");
    let encoded_version = u16::from_le_bytes([payload[8], payload[9]]);
    anyhow::ensure!(
        checkpoint.schema_version() == encoded_version,
        "checkpoint wrapper schema {} does not match payload schema {}",
        checkpoint.schema_version(),
        encoded_version
    );
    anyhow::ensure!(
        encoded_version == CHECKPOINT_VERSION
            || encoded_version == CHECKPOINT_VERSION_V3
            || encoded_version == CHECKPOINT_VERSION_V2
            || encoded_version == CHECKPOINT_VERSION_V1,
        "unsupported emulator checkpoint schema {encoded_version}"
    );
    EmulatorCheckpoint::from_bytes(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archived_shadow_node_ids_require_a_restorable_solver_arena() {
        let mut snapshot = fission_ttd::ExecutionSnapshot::new(0, RegisterState::at(0x1000), 0);
        snapshot.add_shadow_delta(fission_ttd::ShadowDelta {
            space_id: 1,
            address: 0x2000,
            old_node: None,
            new_node: Some(7),
        });
        let archive = TraceArchive::new(
            TraceManifest {
                binary_sha256: None,
                architecture: None,
                operating_system: None,
                backend: "fission-emulator".to_string(),
                position_kind: Some(fission_ttd::TimelinePositionKind::InstructionCount),
                capability_schema_version: Some(1),
                capabilities: Some(fission_ttd::TtdCapabilities::unknown()),
                shadow_node_ids_portable: Some(false),
            },
            vec![snapshot],
        )
        .unwrap();

        let error = ensure_archive_shadow_history_restorable(&archive).unwrap_err();
        assert!(error.to_string().contains("solver-local shadow node ids"));
    }

    #[test]
    fn archive_round_trip_restores_shadow_nodes_and_rewinds_their_state() {
        let mut source = fixture_emulator();
        source.ttd.start_recording();
        source.state.tracing_memory = true;
        let node_id = source.solver.register_var("archive_input".into(), 8);
        source.record_ttd_snapshot();

        let ram = source.state.ram_space();
        source.state.set_shadow_memory(ram, 0x2000, node_id);
        source.inst_count = 1;
        source.record_ttd_snapshot();
        let archive = source
            .ttd_trace_archive(TraceManifest {
                binary_sha256: Some(source.binary.hash.clone()),
                architecture: Some(source.arch.name.to_string()),
                operating_system: Some("linux".into()),
                backend: "fission-emulator".into(),
                position_kind: None,
                capability_schema_version: None,
                capabilities: None,
                shadow_node_ids_portable: None,
            })
            .unwrap();
        assert_eq!(archive.manifest().shadow_node_ids_portable, Some(true));

        let mut bytes = Vec::new();
        archive.write_to(&mut bytes).unwrap();
        let archive = TraceArchive::read_from(bytes.as_slice()).unwrap();
        assert_eq!(
            archive.manifest().capabilities.unwrap().shadow_history,
            fission_ttd::CapabilitySupport::Available
        );

        let mut restored = fixture_emulator();
        restored.ttd_import_trace_archive(&archive).unwrap();
        assert_eq!(restored.solver.node(node_id), source.solver.node(node_id));
        restored.ttd_seek(1).unwrap();
        let ram = restored.state.ram_space();
        assert_eq!(restored.state.get_shadow_memory(ram, 0x2000), Some(node_id));
        restored.ttd_seek(0).unwrap();
        assert_eq!(restored.state.get_shadow_memory(ram, 0x2000), None);
    }

    #[test]
    fn archive_import_rejects_a_portable_shadow_claim_without_an_arena() {
        let source = fixture_emulator();
        let mut snapshot = fission_ttd::ExecutionSnapshot::new(0, RegisterState::at(0x1000), 0);
        snapshot.add_shadow_delta(fission_ttd::ShadowDelta {
            space_id: 1,
            address: 0x2000,
            old_node: None,
            new_node: Some(99),
        });
        let runtime = TtdRuntimeSnapshotV1 {
            vfs: source.vfs.clone(),
            stdin_buffer: None,
            tick_count: 0,
            tsc_reads: 0,
            win_last_error: 0,
            halt_requested: false,
            exit_code: None,
            exit_signal: None,
        };
        let payload = checkpoint_bincode_options().serialize(&runtime).unwrap();
        let mut manifest = TraceManifest {
            binary_sha256: Some(source.binary.hash.clone()),
            architecture: Some(source.arch.name.to_string()),
            operating_system: Some("linux".into()),
            backend: "fission-emulator".into(),
            position_kind: None,
            capability_schema_version: None,
            capabilities: None,
            shadow_node_ids_portable: Some(true),
        }
        .with_ttd_status(TtdBackend::ttd_status(&source));
        manifest.shadow_node_ids_portable = Some(true);
        let archive = TraceArchive::with_history_and_backend_states(
            manifest,
            vec![snapshot],
            Vec::new(),
            vec![BackendSnapshotState {
                step_index: 0,
                state_type: "fission-emulator.runtime-state".into(),
                schema_version: 1,
                payload,
            }],
            TraceCompleteness {
                retained_range: Some((0, 0)),
                retained_snapshots: Some(1),
                evicted_snapshots: Some(0),
                retained_external_inputs: Some(0),
                evicted_external_inputs: Some(0),
                retained_backend_states: Some(1),
            },
        )
        .unwrap()
        .with_recording_id(77);
        let mut target = fixture_emulator();

        let error = target.ttd_import_trace_archive(&archive).unwrap_err();
        assert!(
            error.to_string().contains("has no solver arena payload"),
            "{error:#}"
        );
        assert!(target.solver.nodes().is_empty());
        assert!(target.ttd.snapshots().is_empty());
    }

    fn fixture_emulator() -> Emulator {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata/x64_static_printf_malloc.elf");
        let binary = LoadedBinary::from_file(&path).expect("load test ELF");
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
        let mut emu = Emulator::new(
            state,
            binary,
            sleigh,
            arch,
            Box::new(crate::os::LinuxEnv::new()),
        )
        .expect("emu")
        .with_max_inst(Some(1000));
        emu.apply_linux_image(info).expect("image");
        emu
    }

    #[test]
    fn emulator_reports_instruction_restore_without_external_input_replay() {
        let emulator = fixture_emulator();
        let capabilities = emulator.ttd_capabilities();
        assert_eq!(
            capabilities.position_kind,
            TimelinePositionKind::InstructionCount
        );
        assert_eq!(capabilities.state_restore, CapabilitySupport::Partial);
        assert_eq!(capabilities.checkpoint, CapabilitySupport::Available);
        assert_eq!(capabilities.reverse_step, CapabilitySupport::Partial);
        assert_eq!(capabilities.reverse_continue, CapabilitySupport::Partial);
        assert_eq!(capabilities.memory_history, CapabilitySupport::Available);
        assert_eq!(capabilities.shadow_history, CapabilitySupport::Available);
        assert_eq!(
            capabilities.deterministic_replay,
            CapabilitySupport::Partial
        );
        assert_eq!(capabilities.external_inputs, CapabilitySupport::Partial);
    }

    #[test]
    fn emulator_completeness_reports_retained_runtime_state_coverage() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        emulator.record_ttd_snapshot();
        let complete = emulator.ttd_completeness();
        assert_eq!(complete.retained_snapshots, Some(1));
        assert_eq!(complete.retained_backend_states, Some(1));
        assert_eq!(complete.backend_state_coverage_complete(), Some(true));

        let registers = emulator.register_state();
        emulator.ttd.record_step(1, registers, 0);
        let partial = emulator.ttd_completeness();
        assert_eq!(partial.retained_snapshots, Some(2));
        assert_eq!(partial.retained_backend_states, Some(1));
        assert_eq!(partial.backend_state_coverage_complete(), Some(false));
    }

    #[test]
    fn ttd_seek_restores_guest_page_map_and_brk_state() {
        use crate::pcode::page_map::prot;

        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        emulator.record_ttd_snapshot();
        let original_page_map = emulator.state.page_map.clone();
        let mapping = original_page_map
            .mappings()
            .iter()
            .find(|mapping| mapping.prot & prot::READ != 0)
            .expect("fixture has readable guest memory");
        let address = mapping.start;
        let len = mapping.len();

        emulator.state.page_map.mprotect(address, len, prot::NONE);
        emulator.state.page_map.unmap_region(address, len);
        emulator.state.page_map.mmap_hint = 0x1234_0000;
        emulator.state.page_map.brk = 0x5678_0000;
        emulator.inst_count = 1;
        emulator.record_ttd_snapshot();

        emulator.ttd_seek(0).unwrap();

        assert_eq!(
            emulator.state.page_map.mappings(),
            original_page_map.mappings()
        );
        assert_eq!(
            emulator.state.page_map.mmap_hint,
            original_page_map.mmap_hint
        );
        assert_eq!(emulator.state.page_map.brk, original_page_map.brk);
        assert_eq!(emulator.state.page_map.brk_base, original_page_map.brk_base);
        assert_eq!(emulator.state.page_map.is_64bit, original_page_map.is_64bit);
    }

    #[test]
    fn ttd_seek_rejects_legacy_runtime_state_before_mutating_machine() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        emulator.record_ttd_snapshot();
        emulator
            .ttd_runtime_snapshots
            .get_mut(&0)
            .expect("step-zero runtime state")
            .page_map = None;

        emulator.inst_count = 1;
        emulator.tick_count = 73;
        let pc = emulator.pc;
        let page_map = emulator.state.page_map.clone();
        let error = emulator
            .ttd_seek(0)
            .expect_err("legacy snapshot without a page map is not fully restorable");

        assert!(
            error
                .to_string()
                .contains("does not contain guest page mappings")
        );
        assert_eq!(emulator.inst_count, 1);
        assert_eq!(emulator.tick_count, 73);
        assert_eq!(emulator.pc, pc);
        assert_eq!(emulator.state.page_map.mappings(), page_map.mappings());
    }

    #[test]
    fn checkpoint_restores_machine_vfs_stdin_and_time_counters() {
        let mut emulator = fixture_emulator();
        let address = emulator
            .state
            .page_map
            .mappings()
            .iter()
            .find(|mapping| mapping.prot & crate::pcode::page_map::prot::WRITE != 0)
            .expect("fixture has writable guest memory")
            .start;
        let ram = emulator.state.ram_space();
        emulator.state.write_space(ram, address, &[0x11]).unwrap();
        emulator.seed_stdin(b"first");
        emulator.tick_count = 17;
        emulator.tsc_reads = 9;
        emulator.win_last_error = 5;
        emulator.halt_requested = true;
        emulator.exit_code = Some(3);
        emulator.exit_signal = Some(11);
        let checkpoint =
            EmulatorCheckpoint::from_bytes(&emulator.ttd_checkpoint().unwrap().to_bytes().unwrap())
                .unwrap();

        emulator.state.write_space(ram, address, &[0x22]).unwrap();
        emulator.seed_stdin(b"second");
        emulator.tick_count = 0;
        emulator.tsc_reads = 0;
        emulator.win_last_error = 0;
        emulator.halt_requested = false;
        emulator.exit_code = None;
        emulator.exit_signal = None;
        emulator.pc = 0xdead;
        emulator.inst_count = 42;
        emulator.ttd_restore_checkpoint(&checkpoint).unwrap();

        assert_eq!(emulator.inst_count, checkpoint.step_index());
        assert_eq!(emulator.pc, checkpoint.pc);
        assert_eq!(emulator.state.read_space(ram, address, 1).unwrap(), [0x11]);
        assert_eq!(emulator.stdin_buffer.as_deref(), Some(&b"first"[..]));
        assert_eq!(emulator.vfs.files[&0].content.as_slice(), b"first");
        assert_eq!(emulator.vfs.files[&0].cursor, 0);
        assert_eq!(emulator.tick_count, 17);
        assert_eq!(emulator.tsc_reads, 9);
        assert_eq!(emulator.win_last_error, 5);
        assert!(emulator.halt_requested);
        assert_eq!(emulator.exit_code, Some(3));
        assert_eq!(emulator.exit_signal, Some(11));
    }

    #[test]
    fn checkpoint_restores_guest_runtime_allocator_tls_thread_signal_and_cortex_state() {
        let mut emulator = fixture_emulator();
        emulator.heap_cursor = 0x1234_5000;
        emulator.scratch = Some((0x8888_0000, 12));
        emulator.fs_base = 0x1111_0000;
        emulator.gs_base = 0x2222_0000;
        emulator.clear_child_tid = 0x3333_0000;
        emulator.current_tid = 77;
        emulator.signals.pending = 1 << 9;
        emulator.signals.blocked = 1 << 3;
        emulator
            .signals
            .frames
            .push(crate::os::linux::signal::SignalFrame {
                signo: 10,
                return_pc: 0x4444,
                saved_blocked: 0x55,
                saved_registers: Some(RegisterState::at(0x6666)),
            });
        emulator.cortex_m.banked_sp = 0x7777_0000;
        emulator.cortex_m.process_stack_active = true;
        emulator.cortex_m.exception_number = 11;
        let checkpoint =
            EmulatorCheckpoint::from_bytes(&emulator.ttd_checkpoint().unwrap().to_bytes().unwrap())
                .unwrap();
        let expected_os_state = checkpoint.os_state.clone();

        emulator.heap_cursor = 0;
        emulator.scratch = None;
        emulator.fs_base = 0;
        emulator.gs_base = 0;
        emulator.clear_child_tid = 0;
        emulator.current_tid = 1;
        emulator.os = Arc::new(crate::os::linux::LinuxEnv::with_process_identity(
            crate::os::linux::GuestProcessIdentity {
                pid: 707,
                ppid: 7,
                pgid: 70,
                sid: 71,
            },
        ));
        emulator.signals = crate::os::linux::signal::SignalState::default();
        emulator.cortex_m = crate::arch::cortex_m::CortexMState::at_reset();
        emulator.ttd_restore_checkpoint(&checkpoint).unwrap();

        assert_eq!(emulator.heap_cursor, 0x1234_5000);
        assert_eq!(emulator.scratch, Some((0x8888_0000, 12)));
        assert_eq!(emulator.fs_base, 0x1111_0000);
        assert_eq!(emulator.gs_base, 0x2222_0000);
        assert_eq!(emulator.clear_child_tid, 0x3333_0000);
        assert_eq!(emulator.current_tid, 77);
        assert_eq!(emulator.os.capture_ttd_state().unwrap(), expected_os_state);
        assert_eq!(emulator.signals.pending, 1 << 9);
        assert_eq!(emulator.signals.blocked, 1 << 3);
        assert_eq!(
            emulator.signals.frames[0]
                .saved_registers
                .as_ref()
                .unwrap()
                .pc,
            0x6666
        );
        assert_eq!(emulator.cortex_m.banked_sp, 0x7777_0000);
        assert!(emulator.cortex_m.process_stack_active);
        assert_eq!(emulator.cortex_m.exception_number, 11);
    }

    #[test]
    fn ttd_seek_restores_guest_runtime_allocator_tls_thread_signal_and_cortex_state() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        emulator.heap_cursor = 0x1234_5000;
        emulator.scratch = Some((0x8888_0000, 12));
        emulator.fs_base = 0x1111_0000;
        emulator.gs_base = 0x2222_0000;
        emulator.clear_child_tid = 0x3333_0000;
        emulator.current_tid = 77;
        emulator.signals.pending = 1 << 9;
        emulator.signals.blocked = 1 << 3;
        emulator.cortex_m.banked_sp = 0x7777_0000;
        emulator.cortex_m.process_stack_active = true;
        emulator.cortex_m.exception_number = 11;
        emulator.record_ttd_snapshot();
        let archive = emulator
            .ttd_trace_archive(TraceManifest {
                binary_sha256: Some(emulator.binary.hash.clone()),
                architecture: Some(emulator.arch.name.to_string()),
                operating_system: Some("linux".to_string()),
                backend: "fission-emulator".to_string(),
                position_kind: None,
                capability_schema_version: None,
                capabilities: None,
                shadow_node_ids_portable: None,
            })
            .unwrap();
        let mut imported = fixture_emulator();
        imported.os = Arc::new(crate::os::linux::LinuxEnv::with_process_identity(
            crate::os::linux::GuestProcessIdentity {
                pid: 808,
                ppid: 8,
                pgid: 80,
                sid: 81,
            },
        ));
        imported.ttd_import_trace_archive(&archive).unwrap();
        imported.inst_count = 1;
        imported.heap_cursor = 0;
        imported.scratch = None;
        imported.fs_base = 0;
        imported.gs_base = 0;
        imported.clear_child_tid = 0;
        imported.current_tid = 1;
        imported.signals = crate::os::linux::signal::SignalState::default();
        imported.cortex_m = crate::arch::cortex_m::CortexMState::at_reset();
        imported.ttd_seek(0).unwrap();
        assert_eq!(imported.heap_cursor, 0x1234_5000);
        assert_eq!(imported.scratch, Some((0x8888_0000, 12)));
        assert_eq!(imported.fs_base, 0x1111_0000);
        assert_eq!(imported.gs_base, 0x2222_0000);
        assert_eq!(imported.clear_child_tid, 0x3333_0000);
        assert_eq!(imported.current_tid, 77);
        assert_eq!(
            imported.os.capture_ttd_state().unwrap(),
            emulator.os.capture_ttd_state().unwrap()
        );
        assert_eq!(imported.signals.pending, 1 << 9);
        assert_eq!(imported.signals.blocked, 1 << 3);
        assert_eq!(imported.cortex_m.banked_sp, 0x7777_0000);
        assert!(imported.cortex_m.process_stack_active);
        assert_eq!(imported.cortex_m.exception_number, 11);

        emulator.inst_count = 1;

        emulator.heap_cursor = 0;
        emulator.scratch = None;
        emulator.fs_base = 0;
        emulator.gs_base = 0;
        emulator.clear_child_tid = 0;
        emulator.current_tid = 1;
        emulator.signals = crate::os::linux::signal::SignalState::default();
        emulator.cortex_m = crate::arch::cortex_m::CortexMState::at_reset();
        emulator.ttd_seek(0).unwrap();

        assert_eq!(emulator.heap_cursor, 0x1234_5000);
        assert_eq!(emulator.scratch, Some((0x8888_0000, 12)));
        assert_eq!(emulator.fs_base, 0x1111_0000);
        assert_eq!(emulator.gs_base, 0x2222_0000);
        assert_eq!(emulator.clear_child_tid, 0x3333_0000);
        assert_eq!(emulator.current_tid, 77);
        assert_eq!(emulator.signals.pending, 1 << 9);
        assert_eq!(emulator.signals.blocked, 1 << 3);
        assert_eq!(emulator.cortex_m.banked_sp, 0x7777_0000);
        assert!(emulator.cortex_m.process_stack_active);
        assert_eq!(emulator.cortex_m.exception_number, 11);
    }

    #[test]
    fn seek_rejects_an_unknown_archive_register_before_mutating_machine_state() {
        let mut producer = fixture_emulator();
        producer.ttd.start_recording();
        producer.record_ttd_snapshot();
        let archive = producer
            .ttd_trace_archive(TraceManifest {
                binary_sha256: Some(producer.binary.hash.clone()),
                architecture: Some(producer.arch.name.to_string()),
                operating_system: Some("linux".to_string()),
                backend: "fission-emulator".to_string(),
                position_kind: None,
                capability_schema_version: None,
                capabilities: None,
                shadow_node_ids_portable: None,
            })
            .unwrap();
        let mut snapshots = archive.snapshots().to_vec();
        snapshots[0]
            .registers
            .set("not_a_guest_register", 0xDEAD_BEEF);
        let archive = TraceArchive::with_history_and_backend_states(
            archive.manifest().clone(),
            snapshots,
            archive.external_inputs().to_vec(),
            archive.backend_states().to_vec(),
            archive.completeness(),
        )
        .unwrap()
        .with_recording_id(archive.recording_id().expect("recording identity"));

        let mut emulator = fixture_emulator();
        emulator
            .ttd_import_trace_archive(&archive)
            .expect("archive history imports before target-specific register validation");
        emulator.inst_count = 1;
        emulator.tick_count = 99;
        let expected_pc = emulator.pc.wrapping_add(4);
        emulator.pc = expected_pc;

        let error = emulator
            .ttd_seek(0)
            .expect_err("unknown archive register must reject the seek");

        assert!(error.to_string().contains("not_a_guest_register"));
        assert_eq!(emulator.inst_count, 1);
        assert_eq!(emulator.tick_count, 99);
        assert_eq!(emulator.pc, expected_pc);
    }

    #[test]
    fn common_ttd_checkpoint_api_restores_the_backend_owned_checkpoint() {
        let mut emulator = fixture_emulator();
        let expected_pc = emulator.pc;
        let checkpoint = emulator.create_checkpoint().unwrap();
        assert_eq!(checkpoint.backend_id(), "fission-emulator");
        assert_eq!(checkpoint.schema_version(), CHECKPOINT_VERSION);

        emulator.pc = expected_pc.wrapping_add(1);
        emulator
            .restore_checkpoint(&checkpoint)
            .expect("common checkpoint restore");
        assert_eq!(emulator.pc, expected_pc);

        let foreign = BackendCheckpoint::new(
            "another-backend",
            checkpoint.schema_version(),
            checkpoint.payload().to_vec(),
        )
        .unwrap();
        assert!(emulator.restore_checkpoint(&foreign).is_err());
    }

    #[test]
    fn common_ttd_backend_contract_records_emulator_external_inputs() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        let event = ExternalInputEvent {
            step_index: 0,
            source: "test_input".to_string(),
            request_len: 1,
            result: ExternalInputResult::Bytes(vec![0x5a]),
        };

        TtdBackend::try_record_external_input(&mut emulator, event.clone())
            .expect("common external-input recording");

        assert_eq!(
            TtdBackend::ttd_external_inputs(&emulator),
            Some([event].as_slice())
        );
    }

    #[test]
    fn common_ttd_replay_api_restores_and_replays_a_matching_archive() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        emulator.record_ttd_snapshot();
        let checkpoint = emulator.create_checkpoint().unwrap();

        emulator.ttd_run_forward_to(1).unwrap();
        emulator.record_ttd_snapshot();
        let expected_pc = emulator.pc;
        let archive = emulator
            .ttd_trace_archive(TraceManifest {
                binary_sha256: Some(emulator.binary.hash.clone()),
                architecture: Some(emulator.arch.name.to_string()),
                operating_system: Some("linux".to_string()),
                backend: "fission-emulator".to_string(),
                position_kind: None,
                capability_schema_version: None,
                capabilities: None,
                shadow_node_ids_portable: None,
            })
            .unwrap();

        emulator.pc = expected_pc.wrapping_add(1);
        emulator.inst_count = 100;
        emulator
            .replay_from_checkpoint(&checkpoint, Some(&archive), 1)
            .expect("common archive replay");
        assert_eq!(emulator.pc, expected_pc);
        assert_eq!(emulator.inst_count, 1);
    }

    #[test]
    fn checkpoint_preserves_the_current_external_input_cursor() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        for byte in [b'a', b'b'] {
            assert!(emulator.ttd.record_external_input(ExternalInputEvent {
                step_index: 0,
                source: "host_stdin".to_string(),
                request_len: 1,
                result: ExternalInputResult::Bytes(vec![byte]),
            }));
        }

        emulator.external_input_cursor = 1;
        emulator.replaying_external_inputs = true;
        let replay_checkpoint = emulator.ttd_checkpoint().unwrap();
        assert_eq!(replay_checkpoint.external_input_cursor, 1);
        let replay_round_trip =
            EmulatorCheckpoint::from_bytes(&replay_checkpoint.to_bytes().unwrap()).unwrap();
        assert_eq!(replay_round_trip.external_input_cursor, 1);
        emulator.host_stdin = true;
        emulator.set_host_stdin_reader(Box::new(std::io::Cursor::new(Vec::new())));
        emulator.ttd_restore_checkpoint(&replay_round_trip).unwrap();
        let mut resumed_byte = [0];
        assert_eq!(emulator.read_host_stdin(&mut resumed_byte), Ok(1));
        assert_eq!(resumed_byte, [b'b']);

        emulator.replaying_external_inputs = false;
        let recording_checkpoint = emulator.ttd_checkpoint().unwrap();
        assert_eq!(recording_checkpoint.external_input_cursor, 2);
    }

    #[test]
    fn durable_checkpoint_round_trips_guest_state_and_rejects_corruption() {
        let mut emulator = fixture_emulator();
        let mapping = emulator
            .state
            .page_map
            .mappings()
            .iter()
            .find(|mapping| mapping.prot & crate::pcode::page_map::prot::WRITE != 0)
            .expect("fixture has writable guest memory");
        let address = mapping.start;
        let ram = emulator.state.ram_space();
        emulator.state.write_space(ram, address, &[0x31]).unwrap();
        emulator.seed_stdin(b"durable");
        emulator.tick_count = 23;
        emulator.tsc_reads = 11;
        emulator.win_last_error = 87;
        emulator.halt_requested = true;
        emulator.exit_code = Some(7);
        emulator.exit_signal = Some(9);
        let checkpoint = emulator.ttd_checkpoint().unwrap();
        let bytes = checkpoint.to_bytes().unwrap();
        let path = std::env::temp_dir().join(format!(
            "fission-emulator-checkpoint-{}-{}.fsttdc",
            std::process::id(),
            CHECKPOINT_TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        checkpoint.save_atomic(&path).unwrap();

        let restored = EmulatorCheckpoint::load_from_disk(&path).unwrap();
        fs::remove_file(path).unwrap();
        emulator.state.write_space(ram, address, &[0x42]).unwrap();
        emulator.seed_stdin(b"changed");
        emulator.tick_count = 0;
        emulator.tsc_reads = 0;
        emulator.win_last_error = 0;
        emulator.halt_requested = false;
        emulator.exit_code = None;
        emulator.exit_signal = None;
        emulator.ttd_restore_checkpoint(&restored).unwrap();

        assert_eq!(emulator.state.read_space(ram, address, 1).unwrap(), [0x31]);
        assert_eq!(emulator.vfs.files[&0].content.as_slice(), b"durable");
        assert_eq!(emulator.tick_count, 23);
        assert_eq!(emulator.tsc_reads, 11);
        assert_eq!(emulator.win_last_error, 87);
        assert!(emulator.halt_requested);
        assert_eq!(emulator.exit_code, Some(7));
        assert_eq!(emulator.exit_signal, Some(9));

        let mut damaged = bytes.clone();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(EmulatorCheckpoint::from_bytes(&damaged).is_err());
        assert!(EmulatorCheckpoint::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn durable_checkpoint_v1_defaults_new_runtime_fields() {
        let emulator = fixture_emulator();
        let checkpoint = emulator.ttd_checkpoint().unwrap();
        let legacy = EmulatorCheckpointV1 {
            step_index: checkpoint.step_index,
            pc: checkpoint.pc,
            state: checkpoint.state.clone(),
            vfs: checkpoint.vfs.clone(),
            stdin_buffer: checkpoint.stdin_buffer.clone(),
            tick_count: checkpoint.tick_count,
            tsc_reads: checkpoint.tsc_reads,
            external_input_cursor: checkpoint.external_input_cursor,
            recording_id: checkpoint.recording_id,
            metadata: checkpoint.metadata.clone(),
            register_shadowed: checkpoint.register_shadowed,
            unique_shadowed: checkpoint.unique_shadowed,
            tracing_memory: checkpoint.tracing_memory,
        };
        let payload = checkpoint_bincode_options().serialize(&legacy).unwrap();
        let mut bytes = Vec::with_capacity(CHECKPOINT_HEADER_BYTES + payload.len());
        bytes.extend_from_slice(CHECKPOINT_MAGIC);
        bytes.extend_from_slice(&CHECKPOINT_VERSION_V1.to_le_bytes());
        bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&crate::snapshot::sha256(&payload));
        bytes.extend_from_slice(&payload);

        let decoded = EmulatorCheckpoint::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.win_last_error, 0);
        assert!(!decoded.halt_requested);
        assert_eq!(decoded.exit_code, None);
        assert_eq!(decoded.exit_signal, None);
    }

    #[test]
    fn durable_checkpoint_v2_defaults_new_runtime_fields() {
        let emulator = fixture_emulator();
        let checkpoint = emulator.ttd_checkpoint().unwrap();
        let legacy = EmulatorCheckpointV2 {
            step_index: checkpoint.step_index,
            pc: checkpoint.pc,
            state: checkpoint.state.clone(),
            vfs: checkpoint.vfs.clone(),
            stdin_buffer: checkpoint.stdin_buffer.clone(),
            tick_count: checkpoint.tick_count,
            tsc_reads: checkpoint.tsc_reads,
            external_input_cursor: checkpoint.external_input_cursor,
            recording_id: checkpoint.recording_id,
            metadata: checkpoint.metadata.clone(),
            register_shadowed: checkpoint.register_shadowed,
            unique_shadowed: checkpoint.unique_shadowed,
            tracing_memory: checkpoint.tracing_memory,
            win_last_error: 23,
            halt_requested: true,
            exit_code: Some(4),
            exit_signal: Some(9),
        };
        let payload = checkpoint_bincode_options().serialize(&legacy).unwrap();
        let mut bytes = Vec::with_capacity(CHECKPOINT_HEADER_BYTES + payload.len());
        bytes.extend_from_slice(CHECKPOINT_MAGIC);
        bytes.extend_from_slice(&CHECKPOINT_VERSION_V2.to_le_bytes());
        bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&crate::snapshot::sha256(&payload));
        bytes.extend_from_slice(&payload);

        let decoded = EmulatorCheckpoint::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.win_last_error, 23);
        assert!(decoded.halt_requested);
        assert_eq!(decoded.exit_code, Some(4));
        assert_eq!(decoded.exit_signal, Some(9));
        assert_eq!(decoded.heap_cursor, 0);
        assert_eq!(decoded.current_tid, 1000);
    }

    #[test]
    fn durable_checkpoint_v3_defaults_os_runtime_state() {
        let checkpoint = fixture_emulator().ttd_checkpoint().unwrap();
        let legacy = EmulatorCheckpointV3 {
            step_index: checkpoint.step_index,
            pc: checkpoint.pc,
            state: checkpoint.state.clone(),
            vfs: checkpoint.vfs.clone(),
            stdin_buffer: checkpoint.stdin_buffer.clone(),
            tick_count: checkpoint.tick_count,
            tsc_reads: checkpoint.tsc_reads,
            external_input_cursor: checkpoint.external_input_cursor,
            recording_id: checkpoint.recording_id,
            metadata: checkpoint.metadata.clone(),
            register_shadowed: checkpoint.register_shadowed,
            unique_shadowed: checkpoint.unique_shadowed,
            tracing_memory: checkpoint.tracing_memory,
            win_last_error: checkpoint.win_last_error,
            halt_requested: checkpoint.halt_requested,
            exit_code: checkpoint.exit_code,
            exit_signal: checkpoint.exit_signal,
            heap_cursor: checkpoint.heap_cursor,
            scratch: checkpoint.scratch,
            fs_base: checkpoint.fs_base,
            gs_base: checkpoint.gs_base,
            clear_child_tid: checkpoint.clear_child_tid,
            current_tid: checkpoint.current_tid,
            signals: checkpoint.signals.clone(),
            cortex_m: checkpoint.cortex_m,
        };
        let payload = checkpoint_bincode_options().serialize(&legacy).unwrap();
        let mut bytes = Vec::with_capacity(CHECKPOINT_HEADER_BYTES + payload.len());
        bytes.extend_from_slice(CHECKPOINT_MAGIC);
        bytes.extend_from_slice(&CHECKPOINT_VERSION_V3.to_le_bytes());
        bytes.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        bytes.extend_from_slice(&crate::snapshot::sha256(&payload));
        bytes.extend_from_slice(&payload);

        let decoded = EmulatorCheckpoint::from_bytes(&bytes).unwrap();
        assert_eq!(decoded.heap_cursor, checkpoint.heap_cursor);
        assert!(decoded.os_state.is_none());
        let error = fixture_emulator()
            .ttd_restore_checkpoint_checked(&decoded)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("missing Linux task scheduler state"),
            "{error:#}"
        );
    }

    #[test]
    fn durable_checkpoint_rejects_symbolic_state_without_solver_history() {
        let mut emulator = fixture_emulator();
        let ram = emulator.state.ram_space();
        let address = emulator
            .state
            .page_map
            .mappings()
            .iter()
            .find(|mapping| mapping.prot & crate::pcode::page_map::prot::WRITE != 0)
            .expect("fixture has writable guest memory")
            .start;
        emulator
            .state
            .spaces
            .get_mut(&ram)
            .expect("RAM space exists")
            .set_shadow(address, 1);

        let error = emulator.ttd_checkpoint().unwrap().to_bytes().unwrap_err();
        assert!(error.to_string().contains("symbolic solver history"));
    }

    #[test]
    fn host_stdin_is_recorded_and_replayed_without_reading_host_again() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        emulator.host_stdin = true;
        emulator.set_host_stdin_reader(Box::new(std::io::Cursor::new(b"abc".to_vec())));
        let checkpoint = emulator.ttd_checkpoint().unwrap();
        let mut first = [0; 4];
        assert_eq!(emulator.read_host_stdin(&mut first), Ok(3));
        assert_eq!(&first[..3], b"abc");
        assert_eq!(emulator.ttd.external_inputs().len(), 1);
        assert_eq!(
            TtdBackend::ttd_external_inputs(&emulator),
            Some(emulator.ttd.external_inputs())
        );
        assert_eq!(emulator.ttd.external_inputs()[0].step_index, 0);
        assert_eq!(emulator.ttd.external_inputs()[0].request_len, 4);
        assert_eq!(
            emulator.ttd.external_inputs()[0].result,
            ExternalInputResult::Bytes(b"abc".to_vec())
        );

        emulator.set_host_stdin_reader(Box::new(std::io::Cursor::new(Vec::new())));
        emulator.ttd_restore_checkpoint(&checkpoint).unwrap();
        let mut replayed = [0; 4];
        assert_eq!(emulator.read_host_stdin(&mut replayed), Ok(3));
        assert_eq!(&replayed[..3], b"abc");
        assert_eq!(emulator.ttd.external_inputs().len(), 1);
    }

    #[test]
    fn host_stdin_recording_failure_is_reported_instead_of_returning_unrecorded_bytes() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        assert!(emulator.ttd.record_external_input(ExternalInputEvent {
            step_index: 1,
            source: "host_stdin".to_string(),
            request_len: 1,
            result: ExternalInputResult::Bytes(vec![b'j']),
        }));
        emulator.host_stdin = true;
        emulator.set_host_stdin_reader(Box::new(std::io::Cursor::new(b"x".to_vec())));

        let mut byte = [0; 1];
        assert_eq!(
            emulator.read_host_stdin(&mut byte),
            Err(HostStdinError::RecordingFailed)
        );
        assert_eq!(emulator.ttd.external_inputs().len(), 1);
    }

    #[test]
    fn host_file_open_is_journaled_and_replayed_after_the_host_file_changes() {
        let path =
            std::env::temp_dir().join(format!("fission-ttd-host-file-{}.bin", std::process::id()));
        fs::write(&path, b"recorded file bytes").unwrap();
        let guest_path = path.to_string_lossy().into_owned();
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        let checkpoint = emulator.ttd_checkpoint().unwrap();

        let fd = emulator
            .open_vfs_file(
                &guest_path,
                Vec::new(),
                crate::os::vfs::VfsOpenAccess::ReadOnly,
            )
            .unwrap();
        assert_eq!(
            emulator.vfs.file_bytes(fd, 0, 100).unwrap(),
            b"recorded file bytes"
        );
        assert_eq!(emulator.ttd.external_inputs().len(), 1);
        assert_eq!(
            emulator.ttd.external_inputs()[0].source,
            format!("host_file:{guest_path}")
        );

        fs::write(&path, b"changed host file").unwrap();
        emulator.ttd_restore_checkpoint(&checkpoint).unwrap();
        let replayed_fd = emulator
            .open_vfs_file(
                &guest_path,
                Vec::new(),
                crate::os::vfs::VfsOpenAccess::ReadOnly,
            )
            .unwrap();
        assert_eq!(
            emulator.vfs.file_bytes(replayed_fd, 0, 100).unwrap(),
            b"recorded file bytes"
        );

        emulator.ttd_restore_checkpoint(&checkpoint).unwrap();
        let error = emulator
            .open_vfs_file(
                "missing-different-file.bin",
                Vec::new(),
                crate::os::vfs::VfsOpenAccess::ReadOnly,
            )
            .unwrap_err();
        assert!(error.to_string().contains("host file replay diverged"));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn host_file_metadata_is_journaled_and_replayed_after_the_host_file_disappears() {
        let path = std::env::temp_dir().join(format!(
            "fission-ttd-host-metadata-{}.bin",
            std::process::id()
        ));
        fs::write(&path, b"old").unwrap();
        let guest_path = "C:\\inputs\\sample.bin";
        let mut emulator = fixture_emulator();
        emulator.vfs.alias_host(guest_path, &path);
        emulator.ttd.start_recording();

        assert_eq!(emulator.host_file_size(guest_path, &path).unwrap(), Some(3));
        assert_eq!(emulator.ttd.external_inputs().len(), 1);
        assert_eq!(
            emulator.ttd.external_inputs()[0].source,
            format!("host_file_metadata:{guest_path}")
        );

        fs::remove_file(&path).unwrap();
        emulator.external_input_cursor = 0;
        emulator.replaying_external_inputs = true;
        emulator.strict_external_input_replay = true;
        assert_eq!(emulator.host_file_size(guest_path, &path).unwrap(), Some(3));
        assert_eq!(emulator.external_input_cursor, 1);
    }

    #[test]
    fn host_file_metadata_recording_failure_is_reported() {
        let path = std::env::temp_dir().join(format!(
            "fission-ttd-host-metadata-order-{}.bin",
            std::process::id()
        ));
        fs::write(&path, b"file").unwrap();
        let guest_path = "C:\\inputs\\ordered.bin";
        let mut emulator = fixture_emulator();
        emulator.vfs.alias_host(guest_path, &path);
        emulator.ttd.start_recording();
        assert!(emulator.ttd.record_external_input(ExternalInputEvent {
            step_index: 1,
            source: "host_stdin".to_string(),
            request_len: 1,
            result: ExternalInputResult::Bytes(vec![b'x']),
        }));

        let error = emulator
            .host_file_size(guest_path, &path)
            .expect_err("out-of-order metadata must not be returned unrecorded");
        assert!(error.to_string().contains("out of order"), "{error:#}");
        assert_eq!(emulator.ttd.external_inputs().len(), 1);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn windows_stat_records_host_metadata_for_replay() {
        let path = std::env::temp_dir().join(format!(
            "fission-ttd-windows-stat-{}.bin",
            std::process::id()
        ));
        fs::write(&path, b"old").unwrap();
        let guest_path = "C:\\inputs\\stat.bin";
        let mut emulator = fixture_emulator();
        emulator.vfs.alias_host(guest_path, &path);
        let globals =
            crate::os::windows::crt_data::CrtGlobals::build(&mut emulator.state, true).unwrap();
        let ram = emulator.state.ram_space();
        let mut path_bytes = guest_path.as_bytes().to_vec();
        path_bytes.push(0);
        emulator
            .state
            .write_space(ram, globals.program_name, &path_bytes)
            .unwrap();
        let stat_buffer = globals.iob + 0x200;
        emulator
            .set_call_frame(&[globals.program_name, stat_buffer], 0x1000)
            .unwrap();
        emulator.ttd.start_recording();

        crate::os::windows::crt_stdio::stat64(&mut emulator, &globals, true).unwrap();
        let size = emulator.state.read_space(ram, stat_buffer + 24, 8).unwrap();
        assert_eq!(u64::from_le_bytes(size.try_into().unwrap()), 3);
        assert_eq!(emulator.ttd.external_inputs().len(), 1);

        fs::remove_file(&path).unwrap();
        emulator.external_input_cursor = 0;
        emulator.replaying_external_inputs = true;
        emulator.strict_external_input_replay = true;
        crate::os::windows::crt_stdio::stat64(&mut emulator, &globals, true).unwrap();
        let replayed_size = emulator.state.read_space(ram, stat_buffer + 24, 8).unwrap();
        assert_eq!(u64::from_le_bytes(replayed_size.try_into().unwrap()), 3);
        assert_eq!(emulator.external_input_cursor, 1);
    }

    #[test]
    fn host_file_recording_failure_closes_the_unreturned_vfs_handle() {
        let path = std::env::temp_dir().join(format!(
            "fission-ttd-host-file-order-{}.bin",
            std::process::id()
        ));
        fs::write(&path, b"host data").unwrap();
        let guest_path = path.to_string_lossy().into_owned();
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        assert!(emulator.ttd.record_external_input(ExternalInputEvent {
            step_index: 1,
            source: "host_stdin".to_string(),
            request_len: 1,
            result: ExternalInputResult::Bytes(vec![b'j']),
        }));

        let error = emulator
            .open_vfs_file(
                &guest_path,
                Vec::new(),
                crate::os::vfs::VfsOpenAccess::ReadOnly,
            )
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("failed to record host file input")
        );
        assert!(emulator.vfs.file_bytes(3, 0, 100).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn checkpoint_after_input_does_not_replay_an_already_consumed_event() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        emulator.host_stdin = true;
        emulator.set_host_stdin_reader(Box::new(std::io::Cursor::new(b"first".to_vec())));

        let mut first = [0; 5];
        assert_eq!(emulator.read_host_stdin(&mut first), Ok(5));
        assert_eq!(&first, b"first");
        let checkpoint = emulator.ttd_checkpoint().unwrap();

        emulator.set_host_stdin_reader(Box::new(std::io::Cursor::new(b"later".to_vec())));
        emulator.ttd_restore_checkpoint(&checkpoint).unwrap();
        let mut next = [0; 5];
        assert_eq!(emulator.read_host_stdin(&mut next), Ok(5));
        assert_eq!(&next, b"later");
        assert_eq!(emulator.ttd.external_inputs().len(), 2);
    }

    #[test]
    fn replay_rejects_a_checkpoint_without_its_matching_input_journal() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        let checkpoint = emulator.ttd_checkpoint().unwrap();

        let mut other_recording = fixture_emulator();
        other_recording.ttd.start_recording();
        let foreign_checkpoint = other_recording.ttd_checkpoint().unwrap();
        let error = emulator
            .ttd_replay_from_checkpoint(&foreign_checkpoint, 0)
            .unwrap_err();
        assert!(error.to_string().contains("same recording"));

        let mut invalid_cursor = checkpoint;
        invalid_cursor.external_input_cursor = 1;
        let error = emulator
            .ttd_replay_from_checkpoint(&invalid_cursor, 0)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("exceeds the retained input journal")
        );
    }

    #[test]
    fn replay_and_backward_seek_reject_evicted_external_input_history() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        emulator.record_ttd_snapshot();
        let checkpoint = emulator.ttd_checkpoint().unwrap();
        emulator.inst_count = 1;
        assert!(emulator.ttd.record_external_input(ExternalInputEvent {
            step_index: 1,
            source: "host_file:large.bin".to_string(),
            request_len: 16 * 1024 * 1024,
            result: ExternalInputResult::Bytes(vec![0; 16 * 1024 * 1024]),
        }));
        assert!(emulator.ttd.evicted_external_input_count() > 0);

        let replay_error = emulator
            .ttd_replay_from_checkpoint(&checkpoint, 0)
            .expect_err("replay must reject an incomplete bounded input journal");
        assert!(
            replay_error
                .to_string()
                .contains("external input history was evicted")
        );

        let seek_error = emulator
            .ttd_seek(0)
            .expect_err("backward seek must reject an incomplete bounded input journal");
        assert!(
            seek_error
                .to_string()
                .contains("external input history was evicted")
        );
    }

    #[test]
    fn seek_rejects_an_invalid_input_cursor_before_mutating_machine_state() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        emulator.record_ttd_snapshot();
        emulator
            .ttd_runtime_snapshots
            .get_mut(&0)
            .expect("step-zero runtime state")
            .external_input_cursor = 1;

        emulator.inst_count = 1;
        emulator.tick_count = 99;
        let expected_pc = emulator.pc.wrapping_add(4);
        emulator.pc = expected_pc;

        let error = emulator
            .ttd_seek(0)
            .expect_err("invalid input cursor must reject the snapshot");

        assert!(error.to_string().contains("runtime input cursor"));
        assert_eq!(emulator.inst_count, 1);
        assert_eq!(emulator.tick_count, 99);
        assert_eq!(emulator.pc, expected_pc);
    }

    #[test]
    fn strict_replay_fails_instead_of_reading_an_unrecorded_host_input() {
        let mut emulator = fixture_emulator();
        emulator.host_stdin = true;
        emulator.set_host_stdin_reader(Box::new(std::io::Cursor::new(b"live".to_vec())));
        emulator.strict_external_input_replay = true;

        let mut input = [0; 4];
        assert_eq!(
            emulator.read_host_stdin(&mut input),
            Err(HostStdinError::ReplayMismatch)
        );
        assert!(emulator.ttd.external_inputs().is_empty());

        emulator.strict_external_input_replay = false;
        assert_eq!(emulator.read_host_stdin(&mut input), Ok(4));
        assert_eq!(&input, b"live");
    }

    #[test]
    fn strict_replay_rejects_a_recorded_input_the_execution_skipped() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        let checkpoint = emulator.ttd_checkpoint().unwrap();
        assert!(emulator.ttd.record_external_input(ExternalInputEvent {
            step_index: 0,
            source: "host_stdin".to_string(),
            request_len: 1,
            result: ExternalInputResult::Bytes(vec![b'x']),
        }));

        let result = emulator.ttd_replay_from_checkpoint(&checkpoint, 1);
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("without consuming the recorded external input")
        );
    }

    #[test]
    fn ttd_forward_seek_propagates_execution_failures() {
        let mut emulator = fixture_emulator();
        emulator.pc = u64::MAX;

        let error = emulator
            .ttd_seek(1)
            .expect_err("seeking through an invalid PC must report execution failure");
        assert_eq!(emulator.inst_count, 0);
        assert!(
            !error.to_string().contains("before TTD target"),
            "the underlying execution error should be preserved: {error:#}"
        );
    }

    #[test]
    fn ttd_forward_seek_rejects_a_halt_before_the_requested_position() {
        let mut emulator = fixture_emulator();
        emulator.set_allowed_code_pcs(Some(Arc::new(std::collections::BTreeSet::from([0]))));

        let error = emulator
            .ttd_seek(1)
            .expect_err("a clean stop before the requested position is not a successful seek");
        assert!(
            error
                .to_string()
                .contains("stopped at instruction 0 before TTD target 1"),
            "expected an early-stop diagnostic, got {error:#}"
        );
    }

    #[test]
    fn ttd_backward_seek_recompute_propagates_execution_failures() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        emulator.ttd.record_step(2, RegisterState::at(u64::MAX), 0);
        emulator.inst_count = 2;
        emulator.record_ttd_runtime_state();
        emulator.inst_count = 4;

        let error = emulator
            .ttd_seek(3)
            .expect_err("backward seek recomputation must report execution failure");
        assert_eq!(emulator.inst_count, 2);
        assert!(
            !error.to_string().contains("before TTD target"),
            "the recompute's underlying execution error should be preserved: {error:#}"
        );
    }

    #[test]
    fn ttd_retained_byte_stats_include_runtime_sidecars_without_serializing_them() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        emulator.record_ttd_snapshot();

        let snapshot = emulator.ttd.get_snapshot(0).unwrap();
        let runtime = emulator.ttd_runtime_snapshots.get(&0).unwrap();
        assert_eq!(
            emulator.ttd.stats().memory_bytes,
            snapshot.memory_usage() + runtime.estimated_memory_bytes()
        );
    }

    #[test]
    fn ttd_backward_seek_rejects_skipped_external_input_events() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        emulator.record_ttd_snapshot();
        emulator.ttd_snapshot_interval = 5;
        assert!(emulator.ttd.record_external_input(ExternalInputEvent {
            step_index: 1,
            source: "host_stdin".to_string(),
            request_len: 1,
            result: ExternalInputResult::Bytes(vec![b'x']),
        }));
        emulator.inst_count = 3;

        let error = emulator
            .ttd_seek(2)
            .expect_err("rewind must not silently skip a retained input event");
        assert!(
            error
                .to_string()
                .contains("skipped recorded external input")
        );
        assert!(!emulator.strict_external_input_replay);
        assert_eq!(emulator.ttd_snapshot_interval, 5);
    }

    #[test]
    fn discarding_ttd_future_truncates_same_step_inputs_at_the_cursor() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        for byte in [b'a', b'b'] {
            assert!(emulator.ttd.record_external_input(ExternalInputEvent {
                step_index: 0,
                source: "host_stdin".to_string(),
                request_len: 1,
                result: ExternalInputResult::Bytes(vec![byte]),
            }));
        }
        emulator.external_input_cursor = 1;
        emulator.replaying_external_inputs = true;
        emulator.record_ttd_snapshot();
        emulator.inst_count = 1;
        emulator.record_ttd_snapshot();

        emulator.inst_count = 0;
        emulator.ttd_discard_future();

        assert_eq!(emulator.ttd.external_inputs().len(), 1);
        assert_eq!(
            emulator.ttd.external_inputs()[0].result,
            ExternalInputResult::Bytes(vec![b'a'])
        );
        assert_eq!(emulator.external_input_cursor, 1);
        assert!(!emulator.replaying_external_inputs);
    }

    #[test]
    fn hand_change_discards_unconsumed_same_step_inputs() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        for byte in [b'a', b'b'] {
            assert!(emulator.ttd.record_external_input(ExternalInputEvent {
                step_index: 0,
                source: "host_stdin".to_string(),
                request_len: 1,
                result: ExternalInputResult::Bytes(vec![byte]),
            }));
        }
        emulator.external_input_cursor = 1;
        emulator.replaying_external_inputs = true;
        emulator.record_ttd_snapshot();
        emulator.inst_count = 1;
        emulator.record_ttd_snapshot();

        emulator.inst_count = 0;
        emulator.ttd_commit_hand_change();

        assert_eq!(emulator.ttd.external_inputs().len(), 1);
        assert_eq!(
            emulator.ttd.external_inputs()[0].result,
            ExternalInputResult::Bytes(vec![b'a'])
        );
        assert_eq!(emulator.external_input_cursor, 1);
        assert!(!emulator.replaying_external_inputs);
    }

    #[test]
    fn ttd_seek_restores_vfs_file_cursor() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        let fd = emulator.vfs.open("input.txt", b"abcdef".to_vec());
        emulator.record_ttd_snapshot();

        emulator.inst_count = 1;
        assert_eq!(emulator.vfs.read(fd, 2).unwrap(), b"ab");
        assert_eq!(emulator.vfs.files[&fd].cursor, 2);
        emulator.vfs.write(fd, b"XY").unwrap();
        assert_eq!(emulator.vfs.files[&fd].content.as_slice(), b"abXYef");

        emulator.ttd_seek(0).unwrap();

        assert_eq!(emulator.vfs.files[&fd].cursor, 0);
        assert_eq!(emulator.vfs.files[&fd].content.as_slice(), b"abcdef");
        assert_eq!(emulator.vfs.read(fd, 2).unwrap(), b"ab");
    }

    #[test]
    fn archive_round_trip_restores_snapshot_runtime_state_for_seek() {
        let mut source = fixture_emulator();
        source.ttd.start_recording();
        let fd = source.vfs.open("input.txt", b"abcdef".to_vec());
        assert!(source.ttd.record_external_input(ExternalInputEvent {
            step_index: 0,
            source: "host_stdin".to_string(),
            request_len: 1,
            result: ExternalInputResult::Bytes(vec![b'x']),
        }));
        source.external_input_cursor = 1;
        source.replaying_external_inputs = true;
        source.record_ttd_snapshot();

        source.inst_count = 1;
        source.tick_count = 42;
        source.tsc_reads = 7;
        assert_eq!(source.vfs.read(fd, 2).unwrap(), b"ab");
        source.record_ttd_snapshot();

        let v5_runtime_state_bytes: usize = source
            .ttd_runtime_snapshots
            .values()
            .map(|runtime| {
                checkpoint_bincode_options()
                    .serialize(runtime)
                    .unwrap()
                    .len()
            })
            .sum();
        let manifest = TraceManifest {
            binary_sha256: Some(source.binary.hash.clone()),
            architecture: Some(source.arch.name.to_string()),
            operating_system: Some("linux".to_string()),
            backend: "fission-emulator".to_string(),
            position_kind: None,
            capability_schema_version: None,
            capabilities: None,
            shadow_node_ids_portable: None,
        };
        let archive = source.ttd_trace_archive(manifest).unwrap();
        assert_eq!(archive.backend_state_coverage_complete(), Some(true));
        assert_eq!(archive.backend_states().len(), 2);
        assert!(
            archive
                .backend_states()
                .iter()
                .all(|state| state.schema_version == 7)
        );
        let v6_runtime_state_bytes: usize = archive
            .backend_states()
            .iter()
            .map(|state| state.payload.len())
            .sum();
        assert!(
            v6_runtime_state_bytes * 4 < v5_runtime_state_bytes * 3,
            "shared VFS seed encoding did not reduce sidecar bytes enough: v5={v5_runtime_state_bytes}, v6={v6_runtime_state_bytes}"
        );

        let mut bytes = Vec::new();
        archive.write_to(&mut bytes).unwrap();
        let archive = TraceArchive::read_from(bytes.as_slice()).unwrap();
        let mut restored = fixture_emulator();
        restored.ttd_import_trace_archive(&archive).unwrap();
        for step in [0, 1] {
            assert_eq!(
                restored.ttd_runtime_snapshots[&step].vfs.path_seeds, source.vfs.path_seeds,
                "shared VFS seeds were not restored for snapshot {step}"
            );
        }
        restored.inst_count = 2;
        restored.ttd_seek(0).unwrap();

        // The event and snapshot share instruction position 0. The exact
        // cursor in the sidecar prevents replay from returning the consumed
        // byte a second time after seeking to that snapshot.
        assert_eq!(restored.external_input_cursor, 1);
        assert_eq!(restored.vfs.files[&fd].cursor, 0);
        assert_eq!(restored.vfs.files[&fd].content.as_slice(), b"abcdef");
        assert_eq!(restored.tick_count, 0);
        restored.ttd_seek(1).unwrap();
        assert_eq!(restored.vfs.files[&fd].cursor, 2);
        assert_eq!(restored.tick_count, 42);
        assert_eq!(restored.tsc_reads, 7);
    }

    #[test]
    fn archive_import_applies_decoded_runtime_memory_budget_before_replacing_history() {
        let mut source = fixture_emulator();
        source.ttd.start_recording();
        source.record_ttd_snapshot();
        let archive = source
            .ttd_trace_archive(TraceManifest {
                binary_sha256: Some(source.binary.hash.clone()),
                architecture: Some(source.arch.name.to_string()),
                operating_system: Some("linux".to_string()),
                backend: "fission-emulator".to_string(),
                position_kind: None,
                capability_schema_version: None,
                capabilities: None,
                shadow_node_ids_portable: None,
            })
            .unwrap();
        let snapshot_bytes = archive.snapshots()[0].memory_usage();
        let backend_wire_bytes: usize = archive
            .backend_states()
            .iter()
            .map(|state| state.payload.len())
            .sum();
        let decoded_runtime_bytes = source.ttd_runtime_snapshots[&0].estimated_memory_bytes();
        assert!(
            decoded_runtime_bytes > backend_wire_bytes,
            "test fixture should distinguish decoded memory from wire size"
        );

        let mut target = fixture_emulator();
        target.ttd = TTDRecorder::with_limits(100, snapshot_bytes + backend_wire_bytes + 1);
        let error = target
            .ttd_import_trace_archive(&archive)
            .expect_err("decoded runtime sidecar must respect the configured retention budget");
        assert!(error.to_string().contains("byte retention limit"));
        assert_eq!(target.ttd.snapshot_count(), 0);
        assert!(target.ttd_runtime_snapshots.is_empty());
    }

    #[test]
    fn archive_v7_keeps_per_snapshot_vfs_seeds_and_page_maps() {
        let mut source = fixture_emulator();
        source.ttd.start_recording();
        source.record_ttd_snapshot();
        let initial_page_map = source.state.page_map.clone();

        source.vfs.seed_path("/late-seed", b"late data".to_vec());
        let mapping = source.state.page_map.mappings()[0];
        source
            .state
            .page_map
            .unmap_region(mapping.start, mapping.len());
        source.inst_count = 1;
        source.record_ttd_snapshot();

        let archive = source
            .ttd_trace_archive(TraceManifest {
                binary_sha256: Some(source.binary.hash.clone()),
                architecture: Some(source.arch.name.to_string()),
                operating_system: Some("linux".to_string()),
                backend: "fission-emulator".to_string(),
                position_kind: None,
                capability_schema_version: None,
                capabilities: None,
                shadow_node_ids_portable: None,
            })
            .unwrap();
        let sidecars: Vec<_> = archive
            .backend_states()
            .iter()
            .map(|state| {
                assert_eq!(state.schema_version, 7);
                checkpoint_bincode_options()
                    .deserialize::<TtdRuntimeSnapshotV7>(&state.payload)
                    .unwrap()
            })
            .collect();
        assert!(sidecars.iter().all(|state| !state.vfs_path_seeds_shared));
        assert!(
            sidecars
                .iter()
                .all(|state| state.runtime.page_map.is_some())
        );
        assert!(
            sidecars
                .iter()
                .all(|state| state.shared_vfs_path_seeds.is_none())
        );
        assert!(
            !sidecars[0]
                .runtime
                .vfs
                .path_seeds
                .contains_key("/late-seed")
        );
        assert!(
            sidecars[1]
                .runtime
                .vfs
                .path_seeds
                .contains_key("/late-seed")
        );

        let mut restored = fixture_emulator();
        restored.ttd_import_trace_archive(&archive).unwrap();
        assert!(
            !restored.ttd_runtime_snapshots[&0]
                .vfs
                .path_seeds
                .contains_key("/late-seed")
        );
        assert!(
            restored.ttd_runtime_snapshots[&1]
                .vfs
                .path_seeds
                .contains_key("/late-seed")
        );
        restored.inst_count = 1;
        restored.ttd_seek(0).unwrap();
        assert_eq!(
            restored.state.page_map.mappings(),
            initial_page_map.mappings()
        );
    }

    #[test]
    fn ttd_seek_restores_runtime_counters_stdin_and_exit_state() {
        let mut emulator = fixture_emulator();
        emulator.seed_stdin(b"input");
        emulator.ttd.start_recording();
        emulator.record_ttd_snapshot();

        emulator.inst_count = 1;
        assert_eq!(emulator.guest_stdin(2), b"in");
        emulator.tick_count = 42;
        emulator.tsc_reads = 7;
        emulator.win_last_error = 5;
        emulator.halt_requested = true;
        emulator.exit_code = Some(3);
        emulator.exit_signal = Some(11);

        emulator.ttd_seek(0).unwrap();

        assert_eq!(emulator.tick_count, 0);
        assert_eq!(emulator.tsc_reads, 0);
        assert_eq!(emulator.win_last_error, 0);
        assert!(!emulator.halt_requested);
        assert_eq!(emulator.exit_code, None);
        assert_eq!(emulator.exit_signal, None);
        assert_eq!(emulator.guest_stdin(5), b"input");
    }

    #[test]
    fn ttd_reverse_step_moves_one_instruction_and_stops_at_retained_start() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        emulator.record_ttd_snapshot();
        emulator.ttd_run_forward_to(2).unwrap();
        assert_eq!(emulator.inst_count, 2);

        assert!(emulator.ttd_reverse_step().unwrap());
        assert_eq!(emulator.inst_count, 1);
        assert!(emulator.ttd_reverse_step().unwrap());
        assert_eq!(emulator.inst_count, 0);
        assert!(!emulator.ttd_reverse_step().unwrap());
        assert_eq!(emulator.inst_count, 0);
    }

    #[test]
    fn ttd_reverse_continue_stops_at_the_previous_breakpoint() {
        let mut probe = fixture_emulator();
        probe.ttd.start_recording();
        probe.record_ttd_snapshot();
        probe.ttd_run_forward_to(1).unwrap();
        let first_breakpoint_pc = probe.pc;
        probe.ttd_run_forward_to(2).unwrap();
        let previous_breakpoint_pc = probe.pc;
        probe.ttd_run_forward_to(3).unwrap();
        let reverse_hit_pc = probe.pc;
        probe.ttd_run_forward_to(4).unwrap();
        let next_breakpoint_pc = probe.pc;

        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        emulator.record_ttd_snapshot();
        emulator.ttd_run_forward_to(4).unwrap();
        emulator.set_breakpoint(first_breakpoint_pc);
        emulator.set_breakpoint(previous_breakpoint_pc);
        emulator.set_breakpoint(reverse_hit_pc);
        emulator.set_breakpoint(next_breakpoint_pc);

        assert_eq!(emulator.ttd_reverse_continue(4).unwrap(), Some(3));
        assert_eq!(emulator.inst_count, 3);
        assert_eq!(emulator.pc, reverse_hit_pc);
        assert!(emulator.has_breakpoint(reverse_hit_pc));
        emulator.run().unwrap();
        assert_eq!(emulator.pc, next_breakpoint_pc);
        assert_eq!(emulator.inst_count, 4);
    }

    #[test]
    fn checkpoint_replay_imports_complete_archive_input_history() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        emulator.record_ttd_snapshot();
        let checkpoint =
            EmulatorCheckpoint::from_bytes(&emulator.ttd_checkpoint().unwrap().to_bytes().unwrap())
                .unwrap();
        let event = ExternalInputEvent {
            step_index: 0,
            source: "host_stdin".to_string(),
            request_len: 1,
            result: ExternalInputResult::Bytes(vec![b'x']),
        };
        assert!(emulator.ttd.record_external_input(event));
        emulator.inst_count = 1;
        emulator.record_ttd_snapshot();
        let archive = emulator
            .ttd_trace_archive(TraceManifest {
                binary_sha256: Some(emulator.binary.hash.clone()),
                architecture: Some(emulator.arch.name.to_string()),
                operating_system: Some("linux".to_string()),
                backend: "fission-emulator".to_string(),
                position_kind: None,
                capability_schema_version: None,
                capabilities: None,
                shadow_node_ids_portable: None,
            })
            .unwrap();
        assert_eq!(archive.backend_state_coverage_complete(), Some(true));

        let mismatched = archive
            .clone()
            .with_recording_id(checkpoint.recording_id.unwrap().wrapping_add(1));
        let identity_error = emulator
            .ttd_replay_from_checkpoint_with_archive(&checkpoint, &mismatched, 1)
            .unwrap_err();
        assert!(identity_error.to_string().contains("same recording"));

        let common_checkpoint = BackendCheckpoint::new(
            "fission-emulator",
            CHECKPOINT_VERSION,
            checkpoint.to_bytes().unwrap(),
        )
        .unwrap();
        let error = emulator
            .replay_from_checkpoint(&common_checkpoint, Some(&archive), 1)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("without consuming the recorded external input")
        );
        assert_eq!(emulator.ttd.external_inputs(), archive.external_inputs());
        assert_eq!(emulator.ttd_runtime_snapshots.len(), 2);
    }

    #[test]
    fn archive_without_runtime_sidecars_clears_prior_runtime_snapshots() {
        let mut emulator = fixture_emulator();
        emulator.ttd.start_recording();
        emulator.record_ttd_snapshot();
        let checkpoint = emulator.ttd_checkpoint().unwrap();
        assert_eq!(emulator.ttd_runtime_snapshots.len(), 1);

        let archive = TraceArchive::with_history(
            TraceManifest {
                binary_sha256: Some(emulator.binary.hash.clone()),
                architecture: Some(emulator.arch.name.to_string()),
                operating_system: Some("linux".to_string()),
                backend: "fission-emulator".to_string(),
                position_kind: None,
                capability_schema_version: None,
                capabilities: None,
                shadow_node_ids_portable: None,
            },
            vec![emulator.ttd.get_snapshot(0).unwrap().clone()],
            Vec::new(),
            emulator.ttd.ttd_completeness(),
        )
        .unwrap()
        .with_recording_id(checkpoint.recording_id.unwrap());

        emulator
            .ttd_replay_from_checkpoint_with_archive(&checkpoint, &archive, 0)
            .unwrap();
        assert!(emulator.ttd_runtime_snapshots.is_empty());
        assert_eq!(emulator.ttd_completeness().retained_backend_states, Some(0));
    }

    /// Counts translation-block entries, so a test can tell how far a run got.
    struct BlockCounter(Arc<std::sync::atomic::AtomicUsize>);

    impl crate::observe::Observer for BlockCounter {
        fn interest(&self) -> crate::observe::ObserveMask {
            crate::observe::ObserveMask::block()
        }
        fn on_block(&mut self, _pc: u64) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
    }

    /// The allowlist is checked where a block is entered (`notify_block`), not
    /// only at the top of the run loop, so a run over cached blocks stops at
    /// the first stray block entry. (Written when compiled blocks chained to
    /// each other without returning to the loop; kept as the regression.)
    #[test]
    fn allowed_code_pcs_stops_a_chained_run_at_the_first_stray_block() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let mut emu = fixture_emulator().with_max_inst(Some(5000));
        let entry = emu.pc;
        let blocks = Arc::new(AtomicUsize::new(0));
        emu.add_observer(Box::new(BlockCounter(Arc::clone(&blocks))));

        // Prime the cache with no allowlist.
        let primed = emu.run_until_pc(0).expect("unrestricted run");
        let unrestricted_blocks = blocks.swap(0, Ordering::Relaxed);
        assert!(
            unrestricted_blocks > 4,
            "fixture must chain several blocks ({primed:?}, {unrestricted_blocks})"
        );

        emu.pc = entry;
        emu.inst_count = 0;
        emu.halt_requested = false;
        emu.exit_code = None;
        emu.exit_signal = None;
        emu.set_allowed_code_pcs(Some(Arc::new(std::collections::BTreeSet::from([entry]))));
        let outcome = emu.run_until_pc(0).expect("restricted run");
        assert_eq!(outcome, RunOutcome::Halted);
        // The entry block, then at most the first stray block (its entry is
        // what `notify_block` reports before it halts the chain).
        let restricted_blocks = blocks.load(Ordering::Relaxed);
        assert!(
            restricted_blocks <= 2,
            "chaining must stop at the first stray block, entered {restricted_blocks} blocks"
        );
    }

    #[test]
    fn allowed_code_pcs_halts_before_executing_stray_pc() {
        let mut emu = fixture_emulator();

        let stray_pc = 0x1u64;
        let allowed = Arc::new(std::collections::BTreeSet::from([emu.pc]));
        emu.set_allowed_code_pcs(Some(allowed));
        emu.pc = stray_pc;

        let outcome = emu.run_until_pc(0).expect("run");
        assert_eq!(outcome, RunOutcome::Halted);
        assert_eq!(emu.inst_count, 0);
        assert_eq!(emu.metrics.tbs_compiled, 0);
        assert_eq!(emu.pc, stray_pc);
    }

    /// The hardcoded fallback names are used only when the `.sla` userop table is empty, so a
    /// spec change that moves a userop id would leave them wrong without failing anything else.
    #[test]
    fn x86_fallback_userops_match_the_compiled_sla_table() {
        for fixture in ["linux_x86_32_abi.elf", "x64_static_printf_malloc.elf"] {
            let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("testdata")
                .join(fixture);
            let binary = LoadedBinary::from_file(&path).expect("load fixture");
            let spec = binary.load_spec().expect("load spec").clone();
            let table = fission_sleigh::runtime::userop_map_for_load_spec(&spec)
                .unwrap_or_else(|| panic!("{fixture}: userop table"));
            for (id, name) in X86_FALLBACK_USEROPS {
                assert_eq!(
                    table.get(id).map(String::as_str),
                    Some(*name),
                    "{fixture}: userop {id} drifted from X86_FALLBACK_USEROPS"
                );
            }
        }
    }
}
