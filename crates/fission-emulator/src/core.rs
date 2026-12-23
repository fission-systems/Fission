use crate::arch::ArchInfo;
use crate::concolic::GuestRuntimeState;
use crate::os::env::{HleResult, OsEnvironment};
use crate::pcode::state::MachineState;
use crate::snapshot::EmulatorSnapshot;
use crate::trace::{ExecutionTrace, TraceEntry};
use anyhow::Result;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;
use fission_ttd::{
    CapabilitySupport, RegisterState, TTDRecorder, TimelinePositionKind, TraceCompleteness,
    TtdBackend, TtdCapabilities,
};
use std::collections::BTreeMap;
use std::sync::Arc;
pub static IS_INTERRUPTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// The solver variable of each standard-input byte.
///
/// A path is explored by running it again from its start, and what an earlier
/// run learned about a byte has to be about the same variable the next one
/// reads: the same position in the stream, read to the same address, is the
/// same variable in every run. Two reads into one buffer are different
/// positions, so they stay two variables though they share a name.
///
/// Like the solver's nodes these belong to the emulator, not to a checkpoint.
#[derive(Default)]
struct SymbolicStdin {
    /// The variable of every byte read so far on any path.
    variables: BTreeMap<(usize, String), fission_solver::ast::SymNodeId>,
    positions: BTreeMap<fission_solver::ast::SymNodeId, usize>,
    /// Values installed for a concolic replay, by position: what the read that
    /// delivers that byte gives the guest.
    overrides: BTreeMap<usize, u8>,
}

impl SymbolicStdin {
    /// The variable of the byte at `position` when it is read under `name`,
    /// which carries the address.
    fn variable(
        &mut self,
        solver: &mut fission_solver::Solver,
        position: usize,
        name: String,
    ) -> fission_solver::ast::SymNodeId {
        let bits = crate::bit_width_from_byte_size(1);
        let read = (position, name);
        if let Some(&known) = self.variables.get(&read)
            && solver.nodes().contains_key(&known)
        {
            return known;
        }
        let variable = solver.register_var(read.1.clone(), bits);
        self.variables.insert(read, variable);
        self.positions.insert(variable, position);
        variable
    }
}

/// Aggregate cap on symbolic stdin byte variables registered across an emulator run.
pub const MAX_SYMBOLIC_STDIN_BYTES: usize = 64 * 1024;

/// How a symbolic LOAD/STORE address (and a symbolic indirect branch target)
/// is handled.
///
/// `Concretize { max_targets }`, the default with 16 targets, asks the solver
/// for every address the pointer can take on the current path. When it
/// enumerates them all and there are at most `max_targets` (the concrete
/// address counted), a LOAD reads an ITE over the candidates and a STORE
/// writes "the stored byte if the pointer is this target, else the old byte"
/// on each byte every target covers.
///
/// Otherwise the access follows the concrete address alone, as
/// `ConcreteFallback` always does (the historical concolic behaviour). That
/// fallback records no `pointer == concrete address` constraint, so a model
/// solved from the path condition may take the pointer elsewhere; a fork
/// whose replay does not reach the expected target is kept as unverified,
/// not explored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolicAddressPolicy {
    ConcreteFallback,
    Concretize { max_targets: usize },
}

impl Default for SymbolicAddressPolicy {
    fn default() -> Self {
        Self::Concretize { max_targets: 16 }
    }
}

/// What a run does when it reaches a userop (`CALLOTHER`) that no environment
/// answers.
///
/// An unanswered userop has no modeled meaning here, so any value it "returns"
/// is invented. [`Self::Fail`], the default, is the only policy that never lets
/// such a value reach guest state; [`Self::ContinueAsZero`] is the historical
/// behaviour and is kept only for a caller that reads
/// `metrics.unhandled_userops` itself and must run past the first miss (the
/// DIR harness, which attributes every later effect to it).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum UnansweredUseropPolicy {
    /// Count the userop in `metrics.unhandled_userops`, run it as a no-op and
    /// write `0` to its output. The run goes on with a value nothing answered.
    ContinueAsZero,
    /// Stop the instruction with [`UnansweredUserop`] before any value is
    /// written. The error is not a [`GuestTrap`]: a trap is something the
    /// guest did, this is something the emulator cannot say.
    #[default]
    Fail,
}

/// Why a userop counted as unanswered.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum UnansweredUseropCause {
    /// No environment (processor, OS or vector layer) has a handler for it.
    #[error("no handler")]
    NoHandler,
    /// A handler exists and failed, so its answer is not known.
    #[error("handler failed: {0}")]
    HandlerFailed(String),
}

/// A userop the emulator could not answer, reported instead of a made-up
/// value. Distinct from [`GuestTrap`]: consumers must classify this as
/// unsupported semantics, never as evidence of guest behaviour.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unanswered userop `{name}` at {pc:#x}: {cause}")]
pub struct UnansweredUserop {
    pub pc: u64,
    pub name: String,
    pub cause: UnansweredUseropCause,
}

/// Aggregate cap on bytes marked as taint sources across an emulator run.
pub const MAX_TAINT_MARKED_BYTES: u64 = 4 << 20;

/// How many consecutive `EINTR`s a single host stdin read absorbs before the
/// guest is told `EINTR`.
pub(crate) const HOST_STDIN_EINTR_RETRIES: usize = 16;

/// Most bytes of host file contents the TTD log keeps. A file that does not
/// fit is read from the host each time, and a seek that would re-execute that
/// stretch is refused ([`TtdSeekRefused::HostFilesNotLogged`]).
pub(crate) const HOST_FILE_LOG_LIMIT: usize = 64 << 20;
/// Most bytes of host stdin the TTD log keeps. Past it the log stops and a
/// seek that would need the rest is refused, not guessed.
pub(crate) const HOST_STDIN_LOG_LIMIT: usize = 16 << 20;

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
}

impl HostStdinError {
    /// The positive Linux `errno` for this failure.
    pub(crate) fn linux_errno(self) -> i64 {
        match self {
            HostStdinError::Interrupted => 4, // EINTR
            HostStdinError::WouldBlock => 11, // EAGAIN
            HostStdinError::Io => 5,          // EIO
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
    snapshot_registers: Option<Vec<String>>,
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
    /// Aggregate count of symbolic stdin bytes registered across this run:
    /// the position of the next one.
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
    /// Bytes the guest has taken from host standard input: with
    /// [`Self::host_stdin_outcomes`], where the guest is in the stream.
    pub(crate) host_stdin_consumed: u64,
    /// The latest snapshot step at or before which a host file too big for
    /// the TTD log was read; a seek from a snapshot at or before it is
    /// refused. Noticed at snapshot and seek time, so it is a bound taken from
    /// the snapshot before the read, never one after it.
    host_files_lost_from: Option<u64>,
    /// Host stdin reads that returned no bytes (end of file or a failure).
    pub(crate) host_stdin_outcomes: u64,
    /// What host stdin returned, kept while TTD records so a seek can feed a
    /// replay the same reads instead of asking a stream that cannot be
    /// rewound. A seek the log does not cover is refused
    /// ([`TtdSeekRefused::HostStdinNotLogged`]).
    pub(crate) host_stdin_log: fission_ttd::trace::StdinLog,
    /// Whether reads are logged and replayed from the log. Set by
    /// [`Emulator::with_ttd`]; unlike `ttd_snapshot_interval` it stays on
    /// while a seek re-executes.
    host_stdin_log_enabled: bool,

    /// TTD (Time-Travel Debugging) recorder.
    pub ttd: TTDRecorder,
    /// Emulator-owned runtime state paired with each retained instruction
    /// snapshot (keyed by step), so a seek restores more than registers and
    /// memory. VFS file buffers are shared copy-on-write with these copies.
    ttd_runtime_snapshots: BTreeMap<u64, TtdRuntimeEntry>,
    /// Retained heap buffers across `ttd_runtime_snapshots`: identity -> (length, holders).
    ttd_runtime_buffers: std::collections::HashMap<usize, (usize, usize)>,
    /// Bytes the retained runtime snapshots hold (distinct buffers + overhead).
    ttd_runtime_bytes: usize,
    ttd_runtime_budget: usize,
    /// Interval at which to record full snapshots for TTD (0 = disabled).
    pub ttd_snapshot_interval: u64,
    /// Instruction count at the last snapshot taken or restored, so a block
    /// that steps over an interval boundary still owes the snapshot.
    ttd_last_snapshot_inst: u64,
    /// Set only while a `ttd_seek` runs forward. (1) A stop at the
    /// instruction budget on a magic (HLE) stub does not end the run until the
    /// stub has been dispatched: an HLE event retires no instruction, so a
    /// budget of N stops *before* the stub the unbounded run goes on to
    /// dispatch at the same step N, and the seek must return the machine the
    /// unbounded run has. (2) A signal pending at the budget stop is not
    /// delivered: an unbounded run delivers it at a translation-block
    /// boundary, which a budget cut inside a block is not, so delivering it
    /// there would be a machine no straight run has (`ttd_run_forward_to`
    /// refuses the seek instead).
    ttd_seek_run: bool,
    /// Set while a seek replays steps the timeline already executed (up to
    /// [`Self::ttd_furthest_step`]; see [`Self::ttd_advance_to`]).
    /// Breakpoints and watchpoints do not stop such a replay: what it passes
    /// already ran.
    ttd_replaying: bool,
    /// The furthest step this machine's timeline has executed to: raised by
    /// every run that is not a seek's replay, lowered to the current step
    /// when the recorded future is discarded (a hand change, a run past one
    /// that was undone). A seek replays up to it as history and runs past it
    /// anew.
    ttd_furthest_step: u64,
    /// Consecutive zero-instruction HLE dispatches a seek tolerates once its
    /// budget is spent (default [`SEEK_SETTLE_DISPATCH_LIMIT`]).
    pub seek_settle_dispatch_limit: u64,
    /// Simulated tick counter used for time-related HLE APIs.
    pub tick_count: u64,
    /// How many times `RDTSC` has been read, which is what keeps two
    /// back-to-back reads from returning the same count.
    pub tsc_reads: u64,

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

    /// Set while [`Self::reverse_continue`] replays the recording: the guest's
    /// output then goes to the VFS only (a seek puts that back), never echoed
    /// to the host a second time, and what the replay runs past stays
    /// recorded.
    pub(crate) replay_quiet: bool,

    /// The Virtual File System.
    pub vfs: crate::os::vfs::SimVFS,

    /// The pure-Rust Symbolic Solver context
    pub solver: fission_solver::Solver,

    /// Policy for LOAD/STORE whose address varnode is symbolic.
    pub(crate) symbolic_address_policy: SymbolicAddressPolicy,

    /// What to do when a userop is reached that nothing answers.
    pub(crate) unanswered_userop_policy: UnansweredUseropPolicy,
    /// The userop the dispatch in progress could not answer, set by
    /// [`Self::note_unanswered_userop`] and consumed by the dispatcher.
    pub(crate) pending_unanswered_userop: Option<(String, UnansweredUseropCause)>,

    /// The variables of the standard input, and a replay's values for it.
    symbolic_stdin: SymbolicStdin,

    /// Decoded blocks, by entry PC.
    pub block_cache: crate::block_cache::BlockCache,

    /// When set, the run loop executes exactly one guest instruction (or one
    /// HLE dispatch) and returns. See [`Self::step_instruction`].
    single_step: bool,
    /// Whether the interpreter runs a cached block's compact ops as
    /// threaded runs of pre-resolved closures (`interp::Threaded`) rather
    /// than op by op. On by default; off only to compare the two. Not an
    /// API: public only so the integration tests can turn it off.
    #[doc(hidden)]
    pub thread_blocks: bool,

    /// The guest's exit code, once it has asked to terminate.
    pub exit_code: Option<u32>,

    /// A page the emulator owns inside the guest, for userops that have to
    /// return a *pointer* to something rather than a value. Mapped on first
    /// use so a run that never needs one never pays for it.
    pub(crate) scratch: Option<(u64, u64)>,

    /// Guest address of the single `errno` cell, allocated on first use by
    /// [`Self::errno_address`]. Captured with the guest runtime state so a
    /// TTD seek keeps the same address.
    pub(crate) errno_cell: Option<u64>,

    /// Guest address of the block holding the Linux standard-stream `FILE`
    /// objects, allocated by [`crate::os::linux::LinuxStdio`]. Captured with
    /// the guest runtime state like `errno_cell`.
    pub(crate) stdio_block: Option<u64>,

    /// The shadow call stack ([`crate::call_stack`]). Captured with the
    /// guest runtime state, so a TTD seek restores it.
    pub(crate) call_stack: crate::call_stack::CallStack,

    /// Memory ranges the run loop stops on. See [`Self::set_watchpoint`].
    watchpoints: Vec<Watchpoint>,
    /// The access that tripped a watchpoint, waiting for the run loop to see
    /// it. Set inside a block, which runs to its end before the loop looks.
    watch_hit: Option<WatchHit>,
    /// While an HLE stub runs: the index in `call_stack` of the frame of the
    /// guest call that reached it, so a write the stub makes is attributed
    /// to that call ([`Self::hle_write`]).
    hle_call_frame: Option<usize>,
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
    /// Call sites intercepted only when their instruction's p-code reaches the
    /// `CALL` op, after parallel-prefix work earlier in the same instruction.
    pub(crate) prefix_call_sites: std::collections::BTreeSet<u64>,
    /// Set when the interpreter stopped just before such a call op.
    pub(crate) pending_prefix_call_stop: Option<u64>,
    /// Bounded static postdominator proofs used to end control-taint scopes.
    control_reconvergence_cache: std::collections::HashMap<(u64, u64, u64), Option<u64>>,

    /// Set by HLE/CallOther when guest requests process exit.
    pub halt_requested: bool,
    /// Stop at a call to an import no stub answers instead of returning 0
    /// from it. See [`Self::set_strict_hle`].
    strict_hle: bool,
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
    pub(crate) decode_context: Option<fission_sleigh::runtime::PackedContextOverride>,
    /// Decode-time `globalset` context overrides queued for target addresses
    /// (for example Blackfin LSETUP's `lpend = 1` at the loop end).
    pub(crate) context_commit_overrides:
        std::collections::BTreeMap<u64, fission_sleigh::runtime::PackedContextOverride>,
    /// Flowing SLEIGH context bits active at the current `pc` after the last
    /// executed instruction. Explicit target commits live in
    /// `context_commit_overrides`; this carries inherited flow across a
    /// translation-block boundary, a single step, or a cached-block entry.
    pub(crate) flowing_context: Option<fission_sleigh::runtime::PackedContextOverride>,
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
    /// Active emulated-unpack tracker while [`crate::unpack::emulate_unpack`]
    /// drives this machine.
    pub(crate) unpack_tracker: Option<crate::unpack::UnpackRunState>,
    /// Whether the last block exited through a `CALL` p-code op rather than a
    /// jump/return (used by emulated-unpack OEP confirmation).
    pub(crate) last_branch_was_call: bool,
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

/// A branch whose outcome depends on symbolic input.
///
/// One instruction can record several (`bsf` tests a bit per turn of a loop in
/// its own p-code), in the order they ran.
#[derive(Clone, Debug)]
pub struct SymBranch {
    /// Instructions started when the branch ran, its own included.
    pub step_index: u64,
    /// The branching instruction.
    pub pc: u64,
    pub condition_val_taken: bool,
    /// The condition's node. Under [`crate::observe::ShadowMode::Symbolic`] a
    /// one-bit expression, true when the branch is taken.
    pub condition_node: Option<fission_solver::ast::SymNodeId>,
    /// Where the way not taken goes when it stays inside the instruction: an
    /// op index in the translation block. `alt_addr` is then `None`.
    pub alt_rel_idx: Option<usize>,
    /// Where the way not taken goes when it leaves the instruction. For an
    /// indirect branch, the concrete target.
    pub alt_addr: Option<u64>,
    /// Concrete candidate targets for a symbolic indirect branch/call/return.
    /// Empty for a conditional branch.
    pub indirect_targets: Vec<u64>,
    /// The symbolic target expression node for an indirect branch.
    pub target_node: Option<fission_solver::ast::SymNodeId>,
}

/// How many bytes of runtime state (simulated file buffers, stdin) the
/// recorder may retain across all snapshots before the oldest are evicted.
/// The count bound alone (`max_snapshots`) lets an output-heavy guest recorded
/// every instruction hold a full copy of its stdout per snapshot.
pub const DEFAULT_TTD_RUNTIME_BUDGET_BYTES: usize = 256 << 20;

/// How many HLE stubs a seek dispatches in a row, with the instruction budget
/// spent and no instruction between them, before it gives up
/// ([`TtdSeekRefused::HleSettleUnbounded`]). A seek settles the zero-instruction
/// calls at its target step; a legitimate chain (a lazy PLT binding that lands
/// on a stub) is a handful long, while a guest that hands control from stub to
/// stub forever (`__libc_start_main` with its own stub as `main`, a crafted
/// `jmp_buf`, an `_initterm` table of stubs) would otherwise spin until the
/// deadline, or for ever with none.
pub const SEEK_SETTLE_DISPATCH_LIMIT: u64 = 1024;

/// Emulator-owned state that a TTD seek puts back together with the
/// registers and memory deltas of the snapshot it lands on.
///
/// This is [`GuestRuntimeState`] -- the same field list a concolic checkpoint
/// restores, including the OS layer's private state (Linux task scheduler,
/// Windows heap/threads/import table) -- plus the guest page map. A seek that
/// restored only some of it would report success for a machine no straight
/// run ever had: a rewound `brk` with a later allocator cursor hands a
/// replayed `malloc` another pointer.
///
/// When the OS layer cannot capture (several Linux tasks, active lazy PLT
/// binding) the entry records why, and a seek to it is refused.
///
/// Not captured, because it is analysis state and not guest state: the taint
/// sources and hit log, the solver's node history, metrics, observers.
/// Host standard input cannot be rewound: a seek replays it from the TTD
/// stdin log, and is refused when the log does not hold the reads
/// (`host_stdin_consumed`, `host_stdin_outcomes`).
struct TtdRuntimeSnapshot {
    runtime: GuestRuntimeState,
    /// Shared with the previous snapshot while the guest has not touched it.
    stdin: Option<Arc<Vec<u8>>>,
    page_map: crate::pcode::page_map::PageMap,
    /// The heap buffers this snapshot keeps alive, by identity and length. A
    /// buffer shared copy-on-write with another snapshot is one buffer.
    buffers: Vec<(usize, usize)>,
    /// Bytes held that are not shared buffers (page map, tables), estimated.
    overhead: usize,
}

type TtdRuntimeEntry = Result<Arc<TtdRuntimeSnapshot>, String>;

/// Taint inputs captured before the interpreter mutates output varnodes.
#[derive(Debug, Clone)]
pub(crate) struct TaintOpSnapshot {
    inputs: Vec<Vec<u32>>,
    loaded_bytes: Vec<Option<u32>>,
}

/// Take `memory` and `shadow`, writes in the order they were made, out again.
fn undo_writes(
    state: &mut MachineState,
    memory: &[fission_ttd::MemoryDelta],
    shadow: &[fission_ttd::ShadowDelta],
) -> Result<()> {
    let ram = state.ram_space();
    for delta in memory.iter().rev() {
        state.restore_space(ram, delta.address, &delta.old_value)?;
    }
    for delta in shadow.iter().rev() {
        restore_shadow(state, delta, delta.old_node);
    }
    Ok(())
}

/// Make the writes `memory` and `shadow` again.
fn redo_writes(
    state: &mut MachineState,
    memory: &[fission_ttd::MemoryDelta],
    shadow: &[fission_ttd::ShadowDelta],
) -> Result<()> {
    let ram = state.ram_space();
    for delta in memory {
        state.restore_space(ram, delta.address, &delta.new_value)?;
    }
    for delta in shadow {
        restore_shadow(state, delta, delta.new_node);
    }
    Ok(())
}

fn restore_shadow(state: &mut MachineState, at: &fission_ttd::ShadowDelta, node: Option<u32>) {
    match node {
        Some(node) => state.set_shadow_memory(at.space_id, at.address, node),
        None => state.clear_shadow_memory(at.space_id, at.address),
    }
}

fn merge_decode_context(
    base: Option<fission_sleigh::runtime::PackedContextOverride>,
    pending: Option<fission_sleigh::runtime::PackedContextOverride>,
) -> Option<fission_sleigh::runtime::PackedContextOverride> {
    match (base, pending) {
        (Some(base), Some(pending)) => Some(base.merge_override(pending)),
        (Some(base), None) => Some(base),
        (None, Some(pending)) => Some(pending),
        (None, None) => None,
    }
}

fn effective_decode_context(
    base: Option<fission_sleigh::runtime::PackedContextOverride>,
    flowing: &mut Option<fission_sleigh::runtime::PackedContextOverride>,
    pending_at_current: Option<fission_sleigh::runtime::PackedContextOverride>,
    flow_masks: &[u32],
) -> Option<fission_sleigh::runtime::PackedContextOverride> {
    if let Some(pending_flow) = pending_at_current.and_then(|p| p.retain_flow_mask(flow_masks)) {
        *flowing = merge_decode_context(*flowing, Some(pending_flow));
    }
    merge_decode_context(merge_decode_context(base, *flowing), pending_at_current)
}

/// A decoded translation block plus the flowing context after each
/// instruction, in the same order as `insns`. The interpreter publishes the
/// entry for the instruction it actually finishes on, so a page boundary,
/// breakpoint, watchpoint, budget slice, or single step carries the same bits
/// as an uninterrupted block.
pub(crate) struct CollectedTranslationBlock {
    pub(crate) insns: Vec<crate::block::GuestInsn>,
    pub(crate) flowing_after: Vec<Option<fission_sleigh::runtime::PackedContextOverride>>,
    pub(crate) entry_context: Option<fission_sleigh::runtime::PackedContextOverride>,
}

impl TaintOpSnapshot {
    /// Whether any input past the first (for `CALLOTHER`, the userop id) carried taint.
    pub(crate) fn any_argument_tainted(&self) -> bool {
        self.inputs.iter().skip(1).any(|bytes| !bytes.is_empty())
    }
}

impl Emulator {
    /// The effective decode context at `address` under the current runtime
    /// state: the image/ISA base override, the flowing context from the
    /// previous executed instruction, and any address-targeted globalset.
    fn decode_context_at(
        &self,
        address: u64,
    ) -> Option<fission_sleigh::runtime::PackedContextOverride> {
        let pending = self.context_commit_overrides.get(&address).copied();
        merge_decode_context(
            merge_decode_context(self.decode_context, self.flowing_context),
            pending,
        )
    }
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

        // The guest's byte order is its language's (the manifest entry the
        // frontend was built from): the lifted p-code assumes it. `arch`
        // stands in only for a language that records none. A caller may pair
        // a language with another variant's `ArchInfo` (an LE PowerPC
        // language with `ArchInfo::ppc32()`); the lift still decides.
        let big_endian =
            match fission_sleigh::runtime::ProcessorRuntimeProfile::from_entry(sleigh.entry())
                .map(|profile| profile.endian)
            {
                Ok(fission_sleigh::runtime::RuntimeEndian::Big) => true,
                Ok(fission_sleigh::runtime::RuntimeEndian::Little) => false,
                _ => arch.endian == crate::arch::Endianness::Big,
            };

        // Patch imports (IAT/PLT/MMIO) before execution starts. Only after
        // that does the environment know how wide this process is, and so
        // where it put the trampolines. The slots it writes are guest words,
        // so the guest's byte order is known first (the rest of the space
        // layout comes from the frontend below).
        state.spaces_layout.big_endian = big_endian;
        os.patch_imports(&mut state, &binary)?;
        let magic_range = os.magic_range();

        // One lookup for both register and userop tables (avoids cloning twice
        // and scanning the entry catalog twice per `Emulator::new`).
        let sla_maps = if let Some(spec) = binary.load_spec() {
            // A language with no compiled form has no table; a `.sla` that
            // should exist but failed is an error, not an empty map that would
            // leave every register unnamed.
            fission_sleigh::runtime::try_sla_runtime_maps_for_load_spec(spec)?
        } else {
            None
        };
        let register_map = sla_maps
            .as_ref()
            .map(|maps| maps.registers().clone())
            .unwrap_or_default();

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
        let mut layout = sleigh_arc
            .compiled_frontend()
            .map(crate::pcode::spaces::SpaceLayout::from_compiled)
            .unwrap_or_default();
        layout.big_endian = big_endian;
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
        let mut userop_map = sla_maps
            .as_ref()
            .map(|maps| maps.userops().clone())
            .unwrap_or_default();
        if let Some(cf) = sleigh_arc.compiled_frontend() {
            for (id, name) in cf.userops.iter() {
                userop_map.entry(*id).or_insert_with(|| name.clone());
            }
        }
        // Only run the zero-byte probe when neither `.sla` nor compiled frontend
        // supplied userops; normal decoding also merges `details.userops` lazily.
        if userop_map.is_empty() {
            let probe_bytes = [0u8; 16];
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

        // Computed lazily on first `register_state()` call so non-TTD
        // emulators skip the quadratic register containment filter.
        let snapshot_registers = None;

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
            host_stdin_consumed: 0,
            host_files_lost_from: None,
            host_stdin_outcomes: 0,
            host_stdin_log: fission_ttd::trace::StdinLog::new(HOST_STDIN_LOG_LIMIT),
            host_stdin_log_enabled: false,
            host_stdout: true,
            replay_quiet: false,
            ttd: TTDRecorder::new(),
            ttd_runtime_snapshots: BTreeMap::new(),
            ttd_runtime_buffers: std::collections::HashMap::new(),
            ttd_runtime_bytes: 0,
            ttd_runtime_budget: DEFAULT_TTD_RUNTIME_BUDGET_BYTES,
            ttd_snapshot_interval: 0,
            ttd_last_snapshot_inst: 0,
            ttd_seek_run: false,
            ttd_replaying: false,
            ttd_furthest_step: 0,
            seek_settle_dispatch_limit: SEEK_SETTLE_DISPATCH_LIMIT,
            tick_count: 0,
            tsc_reads: 0,
            sym_events: Vec::new(),
            sym_stop_requested: false,
            concolic_stop_on_branch: false,
            vfs: crate::os::vfs::SimVFS::new(),
            solver: fission_solver::Solver::new(),
            symbolic_address_policy: SymbolicAddressPolicy::default(),
            unanswered_userop_policy: UnansweredUseropPolicy::default(),
            pending_unanswered_userop: None,
            symbolic_stdin: SymbolicStdin::default(),
            block_cache: crate::block_cache::BlockCache::new(),
            single_step: false,
            thread_blocks: true,
            exit_code: None,
            scratch: None,
            errno_cell: None,
            stdio_block: None,
            call_stack: crate::call_stack::CallStack::default(),
            watchpoints: Vec::new(),
            watch_hit: None,
            hle_call_frame: None,
            current_insn_pc: 0,
            current_insn_len: 0,
            breakpoints: std::collections::BTreeSet::new(),
            prefix_call_sites: std::collections::BTreeSet::new(),
            pending_prefix_call_stop: None,
            control_reconvergence_cache: std::collections::HashMap::new(),
            halt_requested: false,
            strict_hle: false,
            allowed_code_pcs: None,
            task_switch_requested: false,
            magic_range,
            decode_context,
            context_commit_overrides: std::collections::BTreeMap::new(),
            flowing_context: None,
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
            unpack_tracker: None,
            last_branch_was_call: false,
        };

        // Default SP if no OS image applies one (bare metal): the top of the
        // stack `loader::map_binary_to_state` maps, which is also where the OS
        // images put theirs.
        let sp_base = crate::loader::default_stack_top(emu.arch.pointer_size == 8);
        // A biased ABI (SPARC V9) keeps its frame at `sp + bias`; leave the
        // register-window save area there below the top of the stack.
        let sp_init = sp_base
            .saturating_sub(emu.arch.cc.register_window_save_bytes())
            .saturating_sub(emu.arch.cc.stack_bias());
        let _ = emu.write_register_u64(emu.arch.sp_reg, sp_init);

        // Architectural reset values for ordinary x86 floating-point state.
        // Some minimal language variants do not expose these registers.
        if emu.arch.name.starts_with("x86:") {
            if emu.register_location("MXCSR").is_ok() {
                emu.write_register_u64("MXCSR", 0x1f80)?;
            }
            if emu.register_location("FPUControlWord").is_ok() {
                emu.write_register_u64("FPUControlWord", 0x037f)?;
            }
            if emu.register_location("FPUTagWord").is_ok() {
                // x87 reset state: all eight physical registers are empty.
                emu.write_register_u64("FPUTagWord", 0xffff)?;
            }
        }
        if emu.arch.name.starts_with("AARCH64") {
            crate::arch::aarch64::initialize_cpu_state(&mut emu)?;
        }

        // Enable PageFault checks for user-mode RAM after layout is ready.
        emu.state.enforce_page_faults = true;

        Ok(emu)
    }

    /// Construct an emulator over a memory image that has no file behind it:
    /// a process snapshot, a memory dump, a region a debugger read.
    ///
    /// `state` already holds the image. `language_id` is the Sleigh language
    /// (`"x86:LE:32:default"`) and `format` the container the process came
    /// from (`"PE"`, `"ELF"`), which is what picks the calling convention and
    /// the OS model's width. Nothing else about a binary is needed, and
    /// nothing in `state` is written: [`Self::new`] patches the import table
    /// of the binary it is given, which for a snapshot would overwrite slots
    /// the captured process had already resolved. The OS environment still
    /// gets its `patch_imports` call (that is where it learns the process's
    /// width), with a binary that imports nothing.
    ///
    /// The program counter is left at 0; the caller sets it.
    pub fn from_image(
        state: MachineState,
        language_id: &str,
        format: &str,
        os: Box<dyn OsEnvironment>,
    ) -> Result<Self> {
        let bitness: u8 = language_id
            .split(':')
            .nth(2)
            .and_then(|size| size.parse().ok())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "`{language_id}` is not a Sleigh language id (processor:endian:size:variant)"
                )
            })?;
        let binary = fission_loader::loader::LoadedBinaryBuilder::new(
            "<memory image>".to_string(),
            fission_loader::loader::DataBuffer::Heap(Vec::new()),
        )
        .format(format)
        .arch_spec(language_id)
        .is_64bit(bitness == 64)
        .build()?;
        let load_spec = binary
            .load_spec()
            .ok_or_else(|| anyhow::anyhow!("no load spec for `{language_id}`"))?;
        let sleigh = RuntimeSleighFrontend::new_for_load_spec(load_spec)
            .map_err(|e| anyhow::anyhow!("no Sleigh frontend for `{language_id}`: {e}"))?;
        let arch = ArchInfo::from_language_id(language_id, Some(&binary))?;
        Self::new(state, binary, sleigh, arch, os)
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
        // Share one backing `Arc<Vec<u8>>` across all aliases instead of copying four times.
        let guest_name = info.execfn.clone();
        let host_path = self.binary.inner().path.clone();
        let bytes = Arc::new(self.binary.inner().data.as_slice().to_vec());
        self.vfs.seed_path_shared(&guest_name, Arc::clone(&bytes));
        self.vfs.seed_path_shared(&host_path, Arc::clone(&bytes));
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
        self.vfs
            .seed_path_shared(&exe_link_target, Arc::clone(&bytes));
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
            self.vfs.seed_path_shared(base, bytes);
        }

        self.image_info = Some(info);
        crate::os::linux::LinuxStdio::bind_data_imports(self)?;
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
        // The runtime `.sla` register map names the byte `TB`; the cspec
        // exposes it to loaders/ABI code as `ISAModeSwitch`. Accept either
        // name so an architecture that lacks the register stays inert.
        let Ok(raw) = self
            .read_register_u64("ISAModeSwitch")
            .or_else(|_| self.read_register_u64("TB"))
        else {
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
        let abi = crate::os::linux::syscall_conv::SyscallAbi::try_for_arch(&self.arch)?;
        let raw = self.read_register_u64(abi.number).unwrap_or(0);
        abi.canonical_number(raw)
    }

    /// The raw number the guest put in the number register, for reporting.
    pub fn raw_syscall_number(&mut self) -> u64 {
        let Some(abi) = crate::os::linux::syscall_conv::SyscallAbi::try_for_arch(&self.arch) else {
            return 0;
        };
        self.read_register_u64(abi.number).unwrap_or(0)
    }

    /// Argument `n` of the syscall in progress.
    ///
    /// Not the same as [`Self::read_arg`]: a syscall's registers are not its
    /// architecture's *call* registers. x86-64 passes the fourth argument in
    /// `R10` here and `RCX` there, because `syscall` clobbers `RCX`.
    pub fn syscall_arg(&mut self, n: usize) -> u64 {
        let Some(abi) = crate::os::linux::syscall_conv::SyscallAbi::try_for_arch(&self.arch) else {
            return 0;
        };
        if n >= abi.register_arg_count() {
            return self.read_syscall_stack_arg(&abi, n).unwrap_or(0);
        }
        abi.args
            .get(n)
            .and_then(|reg| self.read_register_u64(reg).ok())
            .unwrap_or(0)
    }

    /// Argument `n` of a syscall whose ABI passes it on the user stack.
    fn read_syscall_stack_arg(
        &mut self,
        abi: &crate::os::linux::syscall_conv::SyscallAbi,
        n: usize,
    ) -> Option<u64> {
        let offset = abi.stack_arg_offset(n)?;
        let width = usize::from(self.arch.pointer_size).min(8);
        let sp = self.read_stack_pointer();
        let ram = self.state.ram_space();
        let bytes = self
            .state
            .read_space(ram, sp.checked_add(offset)?, width)
            .ok()?;
        Some(crate::pcode::state::decode_u64(
            &bytes,
            self.state.spaces_layout.big_endian,
        ))
    }

    /// All six argument registers, for a report.
    pub fn syscall_args(&mut self) -> [u64; 6] {
        let mut out = [0u64; 6];
        for (i, slot) in out.iter_mut().enumerate() {
            *slot = self.syscall_arg(i);
        }
        out
    }

    /// Where a syscall's result goes, encoding errors according to the guest
    /// ABI's [`crate::os::linux::syscall_conv::SyscallErrorConvention`].
    pub fn set_syscall_return(&mut self, value: u64) -> Result<()> {
        use crate::os::linux::syscall_conv::{SyscallAbi, SyscallErrorConvention};
        let abi = SyscallAbi::try_for_arch(&self.arch).ok_or_else(|| {
            anyhow::anyhow!(
                "no Linux syscall ABI registered for architecture `{}`",
                self.arch.name
            )
        })?;
        let errno = crate::os::linux::decode_linux_syscall_errno(value, self.arch.pointer_size);
        // The number the guest sees: MIPS and SPARC number errnos above 34
        // differently, so an unlisted one is an error here, not a wrong number.
        let guest_errno = match errno {
            Some(errno) if abi.error_convention != SyscallErrorConvention::NegativeErrno => {
                Some(abi.errno_to_guest(errno).ok_or_else(|| {
                    anyhow::anyhow!(
                        "errno {errno} has no number for the `{}` syscall ABI",
                        abi.abi_name
                    )
                })?)
            }
            _ => None,
        };
        match abi.error_convention {
            SyscallErrorConvention::NegativeErrno => self.write_register_u64(abi.result, value),
            SyscallErrorConvention::MipsA3Flag => {
                if let Some(errno) = guest_errno {
                    self.write_register_u64("a3", 1)?;
                    self.write_register_u64(abi.result, errno)
                } else {
                    self.write_register_u64("a3", 0)?;
                    self.write_register_u64(abi.result, value)
                }
            }
            SyscallErrorConvention::PowerPcCr0So => {
                let cr0 = self.read_register_u64("cr0").unwrap_or(0);
                if let Some(errno) = guest_errno {
                    // `ppc_common.sinc`: setCrBit(cr0, 3, 1) sets bit 0 (0x01).
                    self.write_register_u64("cr0", cr0 | 0x01)?;
                    self.write_register_u64(abi.result, errno)
                } else {
                    self.write_register_u64("cr0", cr0 & !0x01)?;
                    self.write_register_u64(abi.result, value)
                }
            }
            SyscallErrorConvention::SparcCarryFlag => {
                let failed = u64::from(guest_errno.is_some());
                self.write_register_u64("i_cf", failed)?;
                // A 64-bit wrapper tests `%xcc`, whose condition reads `x_cf`.
                if self.arch.pointer_size == 8 {
                    self.write_register_u64("x_cf", failed)?;
                }
                self.write_register_u64(abi.result, guest_errno.unwrap_or(value))
            }
        }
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

    /// Deliver every deliverable pending signal, in Linux's order
    /// ([`crate::os::linux::signal::SignalState::peek_deliverable`]:
    /// synchronous signals first, then the lowest number), the way Linux does
    /// on the way back to user mode: a handler frame is built for
    /// one, and a second one that is still deliverable is delivered before the
    /// first handler's first instruction (its frame returns to the handler's
    /// entry). Returns `Ok(false)` when delivery halted the process.
    ///
    /// This is the one place the run loop delivers, and it does so at every
    /// instruction boundary a signal can have become deliverable at: the
    /// interpreter ends a block right after an instruction that left one
    /// deliverable, so where a signal is delivered is a property of the guest
    /// and not of where translation blocks, breakpoints, single steps or
    /// instruction budgets happen to end.
    pub fn deliver_pending_signals(&mut self) -> Result<bool> {
        while self.signals.peek_deliverable().is_some() {
            if !self.process_pending_signals()? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Deliver at most one pending unblocked signal. May rewrite PC or halt.
    pub fn process_pending_signals(&mut self) -> Result<bool> {
        use crate::os::linux::signal::DeliverResult;
        // Checked between every two blocks; nearly always nothing is pending.
        if self.signals.pending_mask() == 0 {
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
                    let size = usize::from(self.arch.pointer_size).min(8);
                    let encoded = crate::pcode::state::encode_u64(
                        old_pc,
                        size,
                        self.state.spaces_layout.big_endian,
                    );
                    let _ = self.state.write_space(ram, new_sp, &encoded[..size]);
                }
                // First argument: signo in the first integer arg register when possible.
                let _ = self.write_arg0_signo(signo as u64);
                self.pc = handler;
                Ok(true)
            }
        }
    }

    fn write_arg0_signo(&mut self, signo: u64) -> Result<()> {
        // Best-effort: use arch calling convention first integer arg register,
        // or the stack slot above the pushed return address for cdecl
        // (x86-32), where the handler reads its signo argument from the stack.
        let regs = self.arch.cc.arg_regs();
        if let Some(reg) = regs.first() {
            self.write_register_u64(reg, signo)?;
            return Ok(());
        }
        let sp = self.read_stack_pointer();
        let slot = sp.wrapping_add(self.arch.cc.stack_arg_offset(0));
        let width = usize::from(self.arch.pointer_size).min(8);
        let bytes =
            crate::pcode::state::encode_u64(signo, width, self.state.spaces_layout.big_endian);
        let ram = self.state.ram_space();
        self.state.write_space(ram, slot, &bytes[..width])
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
    pub(crate) fn recompute_observe_mask(&mut self) {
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
        if self.unpack_tracker.is_some() {
            mask.mem = true;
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

    /// Set how symbolic LOAD/STORE addresses are handled. See
    /// [`SymbolicAddressPolicy`].
    pub fn set_symbolic_address_policy(&mut self, policy: SymbolicAddressPolicy) {
        self.symbolic_address_policy = policy;
    }

    pub fn symbolic_address_policy(&self) -> SymbolicAddressPolicy {
        self.symbolic_address_policy
    }

    /// Set what happens when a userop is reached that no environment
    /// answers. See [`UnansweredUseropPolicy`].
    pub fn set_unanswered_userop_policy(&mut self, policy: UnansweredUseropPolicy) {
        self.unanswered_userop_policy = policy;
    }

    pub fn unanswered_userop_policy(&self) -> UnansweredUseropPolicy {
        self.unanswered_userop_policy
    }

    /// Record that `name` has no answer. Every site that used to count a
    /// userop in `metrics.unhandled_userops` goes through here, so the metric
    /// and the policy decision cannot drift apart.
    pub fn note_unanswered_userop(&mut self, name: &str) {
        self.note_unanswered_userop_cause(name, UnansweredUseropCause::NoHandler);
    }

    pub(crate) fn note_unanswered_userop_cause(
        &mut self,
        name: &str,
        cause: UnansweredUseropCause,
    ) {
        let counted = match &cause {
            UnansweredUseropCause::NoHandler => name.to_string(),
            UnansweredUseropCause::HandlerFailed(_) => format!("{name} (dispatch error)"),
        };
        self.metrics.note_unhandled_userop(&counted);
        self.pending_unanswered_userop = Some((name.to_string(), cause));
    }

    /// Consume the pending unanswered userop. Under
    /// [`UnansweredUseropPolicy::Fail`] it is an error, raised before the
    /// caller writes any output; otherwise it only clears the flag.
    pub(crate) fn settle_unanswered_userop(&mut self) -> anyhow::Result<()> {
        let Some((name, cause)) = self.pending_unanswered_userop.take() else {
            return Ok(());
        };
        if self.unanswered_userop_policy == UnansweredUseropPolicy::Fail {
            return Err(UnansweredUserop {
                pc: self.current_instruction_pc(),
                name,
                cause,
            }
            .into());
        }
        Ok(())
    }

    pub(crate) fn symbolic_address_limit(&self) -> Option<usize> {
        match self.symbolic_address_policy {
            SymbolicAddressPolicy::ConcreteFallback => None,
            SymbolicAddressPolicy::Concretize { max_targets } if max_targets > 0 => {
                Some(max_targets)
            }
            SymbolicAddressPolicy::Concretize { .. } => None,
        }
    }

    /// Give the guest these values for its standard input during a concolic
    /// replay, by position in the stream ([`Self::symbolic_stdin_position`]).
    pub fn set_symbolic_stdin_overrides(&mut self, overrides: BTreeMap<usize, u8>) {
        self.symbolic_stdin.overrides = overrides;
    }

    pub fn clear_symbolic_stdin_overrides(&mut self) {
        self.symbolic_stdin.overrides.clear();
    }

    /// The position in the standard input of the byte `variable` stands for,
    /// or `None` when it is not one.
    pub fn symbolic_stdin_position(
        &self,
        variable: fission_solver::ast::SymNodeId,
    ) -> Option<usize> {
        self.symbolic_stdin.positions.get(&variable).copied()
    }

    /// Put a replay's values into the standard-input bytes `chunk`, which the
    /// current read is about to deliver after the `delivered` before them.
    pub(crate) fn override_symbolic_stdin(&self, delivered: usize, chunk: &mut [u8]) {
        if self.symbolic_stdin.overrides.is_empty() {
            return;
        }
        let first = self.symbolic_stdin_bytes.saturating_add(delivered);
        for (position, byte) in (first..).zip(chunk) {
            if let Some(&value) = self.symbolic_stdin.overrides.get(&position) {
                *byte = value;
            }
        }
    }

    /// Restore a machine-state checkpoint that carries no full guest-runtime
    /// snapshot (a manually built simulation state, not a
    /// [`crate::concolic::ConcolicPathState`]).
    ///
    /// Validates the active OS environment's concolic snapshot capability,
    /// preserves host hooks, flushes stale cached blocks, clears transient
    /// fault/termination metadata, and leaves global telemetry/budgets alone.
    pub fn restore_machine_checkpoint(
        &mut self,
        machine_state: &MachineState,
        pc: u64,
        step_index: u64,
        vfs: Option<&crate::os::vfs::SimVFS>,
        stdin_buffer: Option<&[u8]>,
    ) -> Result<()> {
        let _ = self.os.capture_concolic_state()?;
        let hooks = std::mem::take(&mut self.state.hooks);
        self.state = machine_state.clone();
        self.state.hooks = hooks;
        self.state.normalize_host_reg_file();
        self.block_cache.flush_all();

        self.pc = pc;
        self.inst_count = step_index;
        if let Some(vfs) = vfs {
            self.vfs = vfs.clone();
        }
        self.stdin_buffer = stdin_buffer.map(<[u8]>::to_vec);
        self.pc_override = None;
        self.exit_code = None;
        self.exit_signal = None;
        self.last_fault = None;
        self.memory_fault = None;
        self.memory_fault_guest = None;
        self.halt_requested = false;
        self.task_switch_requested = false;
        self.pcode_budget_pc = None;
        self.insn_checkpoint.clear();
        self.blocked_syscall_events.clear();
        Ok(())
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
    /// honoring [`MAX_SYMBOLIC_STDIN_BYTES`] and guest address bounds. Each
    /// byte's variable is named `{prefix}_{address}`.
    pub(crate) fn mark_symbolic_stdin_range(&mut self, addr: u64, len: usize, prefix: &str) {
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
            let position = self.symbolic_stdin_bytes.saturating_add(i);
            let node =
                self.symbolic_stdin
                    .variable(&mut self.solver, position, format!("{prefix}_{at}"));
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
        self.extend_instruction_checkpoint(writes);
    }

    /// Save interpreter-side register effects not present in lifted p-code.
    pub(crate) fn extend_instruction_checkpoint(&mut self, writes: &[(u64, u32)]) {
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
            // Until a shadow has been put on register space there is none
            // to save (see `register_shadowed`), and looking each byte up
            // was a page-map walk per byte of every register written by
            // every instruction that touches memory.
            let mut shadow = [None; 8];
            if self.state.register_shadowed {
                for (i, slot) in shadow.iter_mut().enumerate().take(size as usize) {
                    *slot = self.state.get_shadow_memory(reg, offset + i as u64);
                }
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
        self.deliver_fault_signal(fault, message)
    }

    /// The fault an instruction fetch at the PC takes: the page there is not
    /// mapped, or not executable. Only for a guest whose OS delivers fault
    /// signals, with page faults enforced; elsewhere a fetch from an unmapped
    /// address stays the decode error it was.
    fn fetch_fault(&self) -> Option<GuestFault> {
        use crate::pcode::page_map::{AccessKind, PageFault};
        if !self.state.enforce_page_faults || !self.os.delivers_fault_signals() {
            return None;
        }
        match self
            .state
            .page_map
            .check_access(self.pc, AccessKind::Execute)
            .err()?
        {
            PageFault::NotMapped { .. } => Some(GuestFault {
                pc: self.pc,
                addr: self.pc,
                access: AccessKind::Execute,
                mapped: false,
            }),
            PageFault::Prot { .. } => Some(GuestFault {
                pc: self.pc,
                addr: self.pc,
                access: AccessKind::Execute,
                mapped: true,
            }),
        }
    }

    /// Deliver a [`Self::fetch_fault`]: `SIGSEGV`, as for a data access. The
    /// instruction that branched there retired; nothing at the target did,
    /// so there is nothing to undo and the PC stays on the target, which is
    /// also `si_addr`.
    fn deliver_fetch_fault(&mut self, fault: GuestFault) -> Result<bool> {
        self.metrics.memory_faults = self.metrics.memory_faults.saturating_add(1);
        self.metrics.stop_pc = fault.pc;
        let message = format!(
            "instruction fetch failed at guest PC 0x{:X}: the page is {}",
            fault.pc,
            if fault.mapped {
                "not executable"
            } else {
                "not mapped"
            }
        );
        self.deliver_fault_signal(fault, message)
    }

    /// Give the guest the `SIGSEGV` for `fault` (or, where its OS delivers
    /// no fault signals, return the fault as an error). The machine is
    /// already where the fault leaves it.
    fn deliver_fault_signal(&mut self, fault: GuestFault, message: String) -> Result<bool> {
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
    /// Call sites whose stub breakpoint is deferred until the instruction's
    /// p-code reaches its `CALL` op (parallel packet prefix work runs first).
    pub fn set_prefix_call_sites(&mut self, sites: std::collections::BTreeSet<u64>) {
        self.prefix_call_sites = sites;
    }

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
        self.notify_mem_from(addr, size, write, value, false);
    }

    /// [`Self::notify_mem`], for an access the guest's code made
    /// (`from_hle == false`) or an HLE stub made on its behalf.
    fn notify_mem_from(&mut self, addr: u64, size: u32, write: bool, value: u64, from_hle: bool) {
        if write {
            self.unpack_note_mem_write(addr, size, value);
        }
        if !self.watchpoints.is_empty() && self.watch_hit.is_none() {
            let end = addr.saturating_add(u64::from(size));
            if let Some(watch) = self.watchpoints.iter().find(|w| {
                (if write { w.on_write } else { w.on_read })
                    && addr < w.start.saturating_add(w.len)
                    && w.start < end
            }) {
                let watch = *watch;
                // A stub has no instruction of its own: the call that entered
                // it is what a person reads as "who wrote this".
                let call = from_hle
                    .then(|| self.hle_call_frame)
                    .flatten()
                    .and_then(|index| self.call_stack.frames().get(index))
                    .map(|frame| (frame.call_site, frame.procedure.clone()));
                let (pc, procedure) = call.unwrap_or((self.current_insn_pc, None));
                self.watch_hit = Some(WatchHit {
                    address: addr,
                    size,
                    write,
                    value,
                    pc,
                    procedure,
                    step: self.inst_count,
                    watch,
                });
            }
        }
        for o in &mut self.observers {
            o.on_mem(addr, size, write, value);
        }
    }

    /// Write `bytes` to guest RAM at `addr` on the guest's behalf, as an HLE
    /// stub or syscall does (`strcpy`'s destination, `read`'s buffer,
    /// `errno`), and report it like a store the guest made: a watchpoint the
    /// range overlaps trips, attributed to the guest call that entered the
    /// stub, and memory observers see it. The reported value is the first
    /// eight (or fewer) bytes, little-endian.
    ///
    /// Every guest-visible write in `os/` goes through here. Memory the
    /// loader or the emulator itself fills, outside anything the program
    /// asked for, uses [`MachineState::write_ram_unwatched`] instead.
    pub fn hle_write(&mut self, addr: u64, bytes: &[u8]) -> Result<()> {
        let ram = self.state.ram_space();
        self.state.write_space(ram, addr, bytes)?;
        if self.observe.mem && !bytes.is_empty() {
            let mut first = [0u8; 8];
            let n = bytes.len().min(8);
            first[..n].copy_from_slice(&bytes[..n]);
            let size = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
            self.notify_mem_from(addr, size, true, u64::from_le_bytes(first), true);
        }
        Ok(())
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

    /// Decode whether the guest's current syscall return state represents an
    /// error under its ABI's [`crate::os::linux::syscall_conv::SyscallErrorConvention`].
    pub(crate) fn read_syscall_errno(&mut self) -> Option<i64> {
        use crate::os::linux::syscall_conv::{SyscallAbi, SyscallErrorConvention};
        let abi = SyscallAbi::try_for_arch(&self.arch)?;
        let ret = self.read_register_u64(abi.result).ok()?;
        match abi.error_convention {
            SyscallErrorConvention::NegativeErrno => {
                crate::os::linux::decode_linux_syscall_errno(ret, self.arch.pointer_size)
            }
            SyscallErrorConvention::MipsA3Flag => {
                (self.read_register_u64("a3").unwrap_or(0) != 0).then(|| abi.errno_from_guest(ret))
            }
            SyscallErrorConvention::PowerPcCr0So => {
                (self.read_register_u64("cr0").unwrap_or(0) & 0x01 != 0)
                    .then(|| abi.errno_from_guest(ret))
            }
            SyscallErrorConvention::SparcCarryFlag => (self.read_register_u64("i_cf").unwrap_or(0)
                != 0)
                .then(|| abi.errno_from_guest(ret)),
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
        let Some(abi) = crate::os::linux::syscall_conv::SyscallAbi::try_for_arch(&self.arch) else {
            return;
        };
        let ret = self.read_register_u64(abi.result).ok();
        let errno = self.read_syscall_errno();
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

        // The call that reached this stub (directly or through a PLT jump)
        // left the stack pointer where it still is: that frame is the stub's.
        let stub_frame = if func_name == "syscall" {
            None
        } else {
            let sp = self.read_stack_pointer();
            self.call_stack.enter_stub(sp, func_name)
        };

        let hle_misses_before = self.metrics.hle_miss_count(func_name);
        let os_ref = Arc::clone(&self.os);
        let outer_call_frame = std::mem::replace(&mut self.hle_call_frame, stub_frame);
        let result = os_ref.dispatch_hle(self, func_name);
        self.hle_call_frame = outer_call_frame;
        if let Ok(HleResult::JumpTo(target)) = &result {
            self.note_stub_jump(stub_frame, *target);
        }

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
                Ok(HleResult::Unimplemented(_)) => crate::observe::CallOutcome::unsupported(
                    None,
                    None,
                    format!("no stub for `{func_name}`; the run stopped before the call"),
                ),
            };
            self.notify_hle_complete(event_id, task_id, &outcome);
        }

        result
    }

    /// Align an entry address carrying a language's low-bit code-mode marker
    /// (ARM/Thumb's bit 0) and select that decode mode.
    ///
    /// `call --addr 0x2061d` on a Thumb function passes the ABI's odd address
    /// the way `bx`/`blx` would; decoding from the odd address itself reads
    /// the wrong bytes. A language without a low-bit mode returns the address
    /// unchanged.
    pub fn normalize_low_bit_code_entry(&mut self, address: u64) -> u64 {
        let low_bit = address & 1 == 1;
        let wants_low = low_bit || self.binary.decodes_in_low_bit_mode(address);
        let Some(low_mode) = self.sleigh.low_bit_code_mode_override() else {
            return if low_bit { address } else { address };
        };
        let mode = if wants_low {
            low_mode
        } else {
            let Some(arm_mode) = self.sleigh.isa_mode_override(false) else {
                return if low_bit { address & !1 } else { address };
            };
            arm_mode
        };
        let merged = match self.decode_context {
            Some(base) => base.merge_override(mode),
            None => mode,
        };
        if self.decode_context != Some(merged) {
            self.decode_context = Some(merged);
            self.block_cache.flush_all();
        }
        if low_bit { address & !1 } else { address }
    }

    /// Override the SLEIGH decode context used for subsequent instructions.
    ///
    /// Most targets never need this: the loader derives the context from the
    /// image (for example a stripped Cortex-M image decodes as Thumb). A raw
    /// image whose language keeps all instruction selection in context bits
    /// (CIL's loader-painted `ok`/`sd` fields) has no container fact to derive
    /// them from, so a caller can supply the override explicitly.
    pub fn set_decode_context(
        &mut self,
        context: Option<fission_sleigh::runtime::PackedContextOverride>,
    ) {
        self.decode_context = context;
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
    pub(crate) fn read_host_stdin(&mut self, buf: &mut [u8]) -> Result<usize, HostStdinError> {
        use fission_ttd::trace::{StdinOutcome, StdinPosition, StdinReplay};
        // Nothing to take, so nothing the stream could say: not an end of file.
        if buf.is_empty() {
            return Ok(0);
        }
        if !self.host_stdin_log_enabled {
            return self.read_host_stdin_live(buf);
        }
        let at = StdinPosition {
            bytes: self.host_stdin_consumed,
            outcomes: self.host_stdin_outcomes,
        };
        // A replay is fed what the stream returned the first time.
        match self.host_stdin_log.replay(at, buf.len()) {
            StdinReplay::Data(data) => {
                buf[..data.len()].copy_from_slice(data);
                self.host_stdin_consumed += data.len() as u64;
                return Ok(data.len());
            }
            StdinReplay::Outcome(outcome) => {
                self.host_stdin_outcomes += 1;
                return match outcome {
                    StdinOutcome::Eof => Ok(0),
                    StdinOutcome::Interrupted => Err(HostStdinError::Interrupted),
                    StdinOutcome::WouldBlock => Err(HostStdinError::WouldBlock),
                    StdinOutcome::Io => Err(HostStdinError::Io),
                };
            }
            StdinReplay::Live => {}
        }
        let result = self.read_host_stdin_live(buf);
        match &result {
            Ok(0) => {
                self.host_stdin_log.record_outcome(at, StdinOutcome::Eof);
                self.host_stdin_outcomes += 1;
            }
            Ok(n) => self.host_stdin_log.record_data(at, &buf[..*n]),
            Err(error) => {
                let outcome = match error {
                    HostStdinError::Interrupted => StdinOutcome::Interrupted,
                    HostStdinError::WouldBlock => StdinOutcome::WouldBlock,
                    HostStdinError::Io => StdinOutcome::Io,
                };
                self.host_stdin_log.record_outcome(at, outcome);
                self.host_stdin_outcomes += 1;
            }
        }
        result
    }

    /// One read of the host stream itself, with the retry and errno policy.
    fn read_host_stdin_live(&mut self, buf: &mut [u8]) -> Result<usize, HostStdinError> {
        let mut interrupted = 0usize;
        loop {
            match self.host_stdin_read_raw(buf) {
                Ok(n) if n <= buf.len() => {
                    self.host_stdin_consumed = self.host_stdin_consumed.saturating_add(n as u64);
                    return Ok(n);
                }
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
                f.content = std::sync::Arc::new(bytes.clone());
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
            f.content = std::sync::Arc::new(data.to_vec());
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
            self.vfs.record_host_files(HOST_FILE_LOG_LIMIT);
            self.host_stdin_log_enabled = true;
        }
        self
    }

    /// Note, from the last snapshot taken, that a host file outgrew the log.
    fn note_host_file_loss(&mut self) {
        if self.host_files_lost_from.is_none() && self.vfs.host_files_overflowed() {
            self.host_files_lost_from = Some(self.ttd_last_snapshot_inst);
        }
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
        let outcome = self.run_on_timeline(None);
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
        let collected = self.collect_translation_block()?;
        let first = collected
            .insns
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

    /// Make a call to an import no stub answers stop the run
    /// ([`RunOutcome::Unimplemented`]) instead of returning 0 from it.
    ///
    /// A debugger turns this on: a value nothing computed, handed to the
    /// program as if a library had, is a wrong state the user would debug as
    /// the program's. Off by default, where a run that goes on past the gap
    /// (and counts it in [`crate::metrics`]'s HLE misses) is the better
    /// answer. The stop leaves the machine at the import, so resuming
    /// dispatches it again and stops again.
    pub fn set_strict_hle(&mut self, on: bool) {
        self.strict_hle = on;
    }

    /// Whether [`Self::set_strict_hle`] is on.
    pub fn strict_hle(&self) -> bool {
        self.strict_hle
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
        if written > 0 && !self.replay_quiet {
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

    /// Everything the guest has written to its standard output so far.
    pub fn guest_stdout_bytes(&self) -> Vec<u8> {
        self.vfs
            .file_size(1)
            .and_then(|len| self.vfs.peek(1, 0, len).ok())
            .unwrap_or_default()
    }

    /// Everything the guest has written to its standard error so far.
    pub fn guest_stderr_bytes(&self) -> Vec<u8> {
        self.vfs
            .file_size(2)
            .and_then(|len| self.vfs.peek(2, 0, len).ok())
            .unwrap_or_default()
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

    /// The live calls, outermost first ([`crate::call_stack`]).
    pub fn call_stack(&self) -> &[crate::call_stack::CallFrame] {
        self.call_stack.frames()
    }

    /// How many outermost frames [`Self::call_stack`] no longer holds because
    /// the stack grew past [`crate::call_stack::MAX_CALL_STACK_FRAMES`]. The
    /// stack's depth is `call_stack().len()` plus this.
    pub fn call_stack_dropped(&self) -> u64 {
        self.call_stack.dropped()
    }

    /// Whether this guest keeps a call's return address in a register (ARM,
    /// AArch64, RISC-V) rather than on the stack (x86).
    fn returns_through_link_register(&self) -> bool {
        self.arch.cc.return_addr_reg().is_some()
    }

    /// A p-code `CALL`/`CALLIND` at `site` went to `target`.
    pub(crate) fn note_call(&mut self, site: u64, return_address: u64, target: u64) {
        let sp_after_call = self.read_stack_pointer();
        self.call_stack.push(crate::call_stack::CallFrame {
            callee: target,
            call_site: site,
            return_address,
            sp_after_call,
            procedure: None,
            origin: crate::call_stack::FrameOrigin::Call,
        });
    }

    /// Control was transferred to `target` other than by a call: a taken
    /// branch, a return, a stub's simulated return.
    pub(crate) fn note_transfer(&mut self, target: u64) {
        // Most taken branches return to no frame: answer those before
        // reading the stack pointer, which runs on every one of them.
        if !self.call_stack.may_return_to(target) {
            return;
        }
        let sp = self.read_stack_pointer();
        let link_register = self.returns_through_link_register();
        self.call_stack.transfer(target, sp, link_register);
    }

    /// Where a callee entered now would find its return address: the link
    /// register (plus the ABI's offset), or the stack slot at the stack
    /// pointer.
    fn return_slot(&mut self) -> Option<u64> {
        match self.arch.cc.return_addr_reg() {
            Some(reg) => self
                .read_register_u64(reg)
                .ok()
                .map(|link| link.wrapping_add(self.arch.cc.return_addr_offset())),
            None => {
                let sp = self.read_stack_pointer();
                let width = usize::from(self.arch.pointer_size).min(8);
                let ram = self.state.ram_space();
                let bytes = self.state.read_space_readonly(ram, sp, width).ok()?;
                Some(crate::pcode::state::decode_u64(
                    &bytes,
                    self.state.spaces_layout.big_endian,
                ))
            }
        }
    }

    /// An HLE stub (its call's frame `stub_frame`) sent control to `target`.
    fn note_stub_jump(&mut self, stub_frame: Option<usize>, target: u64) {
        let sp = self.read_stack_pointer();
        let return_slot = self.return_slot();
        let link_register = self.returns_through_link_register();
        let procedure = (target >= self.magic_range.0 && target < self.magic_range.1)
            .then(|| self.os.resolve_stub(&self.binary, target))
            .flatten();
        let fallback_site = self.current_instruction_pc();
        self.call_stack.stub_jump(
            stub_frame,
            target,
            sp,
            return_slot,
            link_register,
            fallback_site,
            procedure,
        );
    }

    /// Address of the guest's `errno` cell: one 4-byte, zero-initialised slot
    /// from the guest heap, allocated on first use and stable afterwards.
    pub fn errno_address(&mut self) -> Result<u64> {
        if let Some(address) = self.errno_cell {
            return Ok(address);
        }
        let address = self.heap_alloc(4)?;
        self.errno_cell = Some(address);
        self.set_errno(0)?;
        Ok(address)
    }

    /// Store `value` in the guest's `errno` cell.
    pub fn set_errno(&mut self, value: i32) -> Result<()> {
        let address = self.errno_address()?;
        let bytes = crate::pcode::state::encode_u64(
            value as u32 as u64,
            4,
            self.state.spaces_layout.big_endian,
        );
        self.hle_write(address, &bytes[..4])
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

    /// Replace the recorded watch hit ([`Self::last_watch_hit`]), returning
    /// the one it held. For [`Self::reverse_continue`], which runs the machine
    /// and then puts back the hit the user's last stop reported, or names the
    /// write it landed on.
    pub(crate) fn replace_watch_hit(&mut self, hit: Option<WatchHit>) -> Option<WatchHit> {
        std::mem::replace(&mut self.watch_hit, hit)
    }

    /// Replace the armed watchpoints, returning the old list, without
    /// touching the observe mask or the block cache. For a caller that puts
    /// the list back before anything else runs and swaps in a list that
    /// needs the same instrumentation ([`Self::reverse_continue`]'s
    /// write-only copy: with at least one watch armed the mask is the same).
    pub(crate) fn swap_watchpoints(&mut self, watchpoints: Vec<Watchpoint>) -> Vec<Watchpoint> {
        std::mem::replace(&mut self.watchpoints, watchpoints)
    }

    /// Run from here to step `end`, the way the recording ran, and collect
    /// every write to a watched range that `keep` accepts into `hits`, in
    /// order. Watch and breakpoint stops are resumed, not reported; no
    /// snapshot is recorded. Stops short of `end` (an exit, an unimplemented
    /// call, an interrupt) are an error: the replay did not cover the window.
    ///
    /// An HLE stub the program counter stands on at `end` is not dispatched:
    /// its write belongs to step `end`, which [`Self::reverse_continue`]
    /// collects from the seek that starts the next window.
    pub(crate) fn replay_collecting_writes(
        &mut self,
        end: u64,
        keep: impl Fn(&WatchHit) -> bool,
        hits: &mut Vec<WatchHit>,
    ) -> Result<()> {
        let saved_max = self.max_inst;
        let saved_interval = self.ttd_snapshot_interval;
        self.max_inst = Some(end);
        self.ttd_snapshot_interval = 0;
        let result = loop {
            if self.inst_count >= end {
                break Ok(());
            }
            let outcome = match self.resume() {
                Ok(outcome) => outcome,
                Err(error) => break Err(error),
            };
            if let Some(hit) = self.watch_hit.take()
                && hit.write
                && keep(&hit)
            {
                hits.push(hit);
            }
            match outcome {
                // Resuming leaves the breakpoint's address without stopping
                // there again (`run_inner`'s first iteration).
                RunOutcome::HitWatchpoint(_) | RunOutcome::HitBreakpoint(_) => {}
                _ if self.inst_count >= end => break Ok(()),
                other => {
                    break Err(anyhow::anyhow!(
                        "replaying the recording toward step {end} stopped at step {} \
                         (pc 0x{:X}) with {other:?}; the recording does not replay",
                        self.inst_count,
                        self.pc
                    ));
                }
            }
        };
        self.max_inst = saved_max;
        self.ttd_snapshot_interval = saved_interval;
        result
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
        let names = self
            .snapshot_registers
            .take()
            .unwrap_or_else(|| Self::snapshot_register_names(&self.register_map));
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
        self.snapshot_registers = Some(names);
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

    /// Where the register called `name` lives (space, offset, size), ignoring
    /// ASCII case: an exact hit first, the linear scan only for a name spelled
    /// in another case.
    fn lookup_register(&self, name: &str) -> Option<(u64, u64, u32)> {
        self.register_map.get(name).copied().or_else(|| {
            self.register_map
                .iter()
                .find(|(known, _)| known.eq_ignore_ascii_case(name))
                .map(|(_, slot)| *slot)
        })
    }

    /// Write one register from a snapshot, whatever its width.
    ///
    /// `write_register_u64` refuses anything wider than eight bytes, which is
    /// why a seek used to leave vector registers holding whatever the run had
    /// left in them.
    fn restore_register(&mut self, name: &str, value: &fission_ttd::RegisterValue) -> Result<()> {
        let (space, offset, size) = self
            .lookup_register(name)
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

    /// Bring memory and its shadow to the snapshot at `target` from the one at
    /// `base`, which the machine last recorded or was restored to.
    ///
    /// The trace holds the writes since `base`, and each snapshot the writes
    /// since the one before it. So take the traced writes out, which leaves
    /// the machine at `base`, and then walk: back by undoing every snapshot
    /// after `target`, newest first, or forward by redoing every one up to
    /// it. What the machine ran past on the way here does not matter: its
    /// writes are in the trace.
    fn ttd_restore_memory(&mut self, target: u64, base: u64) -> Result<()> {
        let (memory, shadow) = self.take_traced_writes();
        undo_writes(&mut self.state, &memory, &shadow)?;
        for snapshot in self.ttd.snapshots().into_iter().rev() {
            if snapshot.step_index > target && snapshot.step_index <= base {
                undo_writes(
                    &mut self.state,
                    &snapshot.memory_deltas,
                    &snapshot.shadow_deltas,
                )?;
            }
        }
        for snapshot in self.ttd.snapshots_iter() {
            if snapshot.step_index > base && snapshot.step_index <= target {
                redo_writes(
                    &mut self.state,
                    &snapshot.memory_deltas,
                    &snapshot.shadow_deltas,
                )?;
            }
        }
        // The shadow setters trace what they do. A restore is not a write of
        // the guest's.
        self.state.trace_mem_writes.clear();
        self.state.trace_shadow_writes.clear();
        Ok(())
    }

    /// Forget the recorded future: the snapshots taken after the current
    /// step. Call this when the machine is changed by hand -- a register or
    /// memory write from a debugger -- because what was recorded past this
    /// point is the future of the machine *before* the change. Without it, a
    /// seek forward replays that future, and a seek back undoes writes the
    /// changed machine never made.
    ///
    /// A machine that was only sought (not changed) keeps its future: the
    /// replay is then exact, which re-execution is not. Every snapshot also
    /// carries the emulator's runtime state (`TtdRuntimeSnapshot`: files,
    /// stdin, allocator cursor, OS-layer state, ...), so the replay starts
    /// from the machine the snapshot was taken of.
    pub fn ttd_discard_future(&mut self) {
        self.ttd.truncate_after(self.inst_count);
        self.ttd_furthest_step = self.inst_count;
        let inst_count = self.inst_count;
        self.prune_ttd_runtime(0, inst_count);
    }

    /// The first recorded change that this machine does not have: it ran over
    /// the step from an earlier snapshot, and the change was made there after
    /// the step was first reached.
    fn ttd_missed_change(&self) -> Option<u64> {
        self.ttd
            .first_change_between(self.ttd_last_snapshot_inst, self.inst_count)
    }

    /// Forget the recording from `step` on: the machine has run past it on
    /// another timeline, or records that part again.
    fn ttd_drop_from(&mut self, step: u64) {
        let kept = step.saturating_sub(1);
        self.ttd.truncate_after(kept);
        self.prune_ttd_runtime(0, kept);
        self.ttd_furthest_step = self.inst_count;
    }

    /// Make room for a snapshot of the writes since the last one recorded or
    /// restored. One that the machine ran past since then (a single step
    /// records none) holds a part of the same writes, and a step's writes
    /// belong to one snapshot.
    fn ttd_drop_passed_snapshots(&mut self) {
        let passed = self
            .ttd
            .snapshot_at_or_after(self.ttd_last_snapshot_inst.saturating_add(1))
            .map(|snapshot| snapshot.step_index)
            .filter(|step| *step <= self.inst_count);
        if let Some(step) = passed {
            self.ttd_drop_from(step);
        }
    }

    /// Bring the machine from the current step to `target_step` on its
    /// timeline: the part up to the furthest step the timeline has executed
    /// to ([`Self::ttd_furthest_step`]) is replayed as history, the rest is
    /// run anew. A target within history is one replay.
    fn ttd_advance_to(&mut self, target_step: u64) -> Result<RunOutcome> {
        if target_step <= self.ttd_furthest_step {
            return self.ttd_run_forward_to(target_step, true);
        }
        if self.inst_count < self.ttd_furthest_step {
            let furthest = self.ttd_furthest_step;
            self.ttd_run_forward_to(furthest, true)?;
            // History ended in the program's exit: nothing runs past it.
            if self.halt_requested {
                return Err(TtdSeekRefused::BeyondProgramExit {
                    halt_step: self.inst_count,
                    target_step,
                }
                .into());
            }
        }
        self.ttd_run_forward_to(target_step, false)
    }

    /// Run from the current state until `target_step` instructions have
    /// retired (or the program stops first). `pause_recording` is for a run
    /// over steps the timeline has already executed ([`Self::ttd_advance_to`]
    /// decides): it records no snapshot, and breakpoints and watchpoints do
    /// not stop it. Without, the run executes anew, recording as the run
    /// loop always does and stopping where a run would.
    fn ttd_run_forward_to(
        &mut self,
        target_step: u64,
        pause_recording: bool,
    ) -> Result<RunOutcome> {
        if target_step == self.inst_count {
            if self.halt_requested {
                return Ok(self.halted_outcome());
            }
            if !self.pc_is_hle_stub() && self.signals.peek_deliverable().is_none() {
                return Ok(RunOutcome::Stepped);
            }
            // At the target on a stub: the unbounded run dispatches it at
            // this step, so the machine at the step is the one after it.
            // With a signal deliverable: an unbounded run delivers it before
            // the next instruction, so the machine at the step is the one
            // after the delivery. Either way the run below settles it (it
            // retires no instruction: the budget is already spent).
        }
        let saved_max = self.max_inst;
        let saved_ttd_interval = self.ttd_snapshot_interval;
        let saved_halt = self.halt_requested;
        let saved_sym_stop = self.sym_stop_requested;
        self.max_inst = Some(target_step);
        if pause_recording {
            // Seeking between sparse snapshots re-executes instructions but
            // must not append snapshots to the timeline being restored.
            self.ttd_snapshot_interval = 0;
        }
        self.halt_requested = false;
        self.sym_stop_requested = false;
        self.ttd_seek_run = true;
        self.ttd_replaying = pause_recording;
        let result = self.resume();
        self.ttd_seek_run = false;
        self.ttd_replaying = false;
        self.max_inst = saved_max;
        self.ttd_snapshot_interval = saved_ttd_interval;
        if !self.halt_requested {
            self.halt_requested = saved_halt;
        }
        if !self.sym_stop_requested {
            self.sym_stop_requested = saved_sym_stop;
        }

        let outcome = result.map_err(|error| -> anyhow::Error {
            // A typed refusal from inside the run keeps its type.
            if error.downcast_ref::<TtdSeekRefused>().is_some() {
                return error;
            }
            TtdSeekIncomplete {
                requested_step: target_step,
                reached_step: self.inst_count,
                pc: self.pc,
                reason: format!("execution failed: {error:#}"),
                outcome: None,
            }
            .into()
        })?;
        if self.inst_count != target_step {
            return Err(TtdSeekIncomplete {
                requested_step: target_step,
                reached_step: self.inst_count,
                pc: self.pc,
                reason: format!("execution stopped with {outcome:?}"),
                outcome: Some(outcome),
            }
            .into());
        }

        // A Ctrl+C or a deadline is checked before the loop settles anything,
        // so it can end the run at the target with a stub undispatched or a
        // signal undelivered: not the machine a straight run has there.
        if outcome == RunOutcome::Interrupted
            && (self.pc_is_hle_stub() || self.signals.peek_deliverable().is_some())
        {
            return Err(TtdSeekIncomplete {
                requested_step: target_step,
                reached_step: self.inst_count,
                pc: self.pc,
                reason: format!(
                    "interrupted at the target before the machine settled ({}); \
                     the seek is not complete",
                    if self.pc_is_hle_stub() {
                        "an HLE call is yet to be dispatched"
                    } else {
                        "a signal is yet to be delivered"
                    }
                ),
                outcome: Some(outcome),
            }
            .into());
        }

        // The temporary instruction budget is how the run loop stops at an
        // exact seek target. To debugger clients that is a completed seek.
        Ok(if outcome == RunOutcome::HitBudget {
            RunOutcome::Stepped
        } else {
            outcome
        })
    }

    /// Whether the program counter is on a magic stub whose HLE the run loop
    /// has yet to dispatch.
    fn pc_is_hle_stub(&self) -> bool {
        self.pc >= self.magic_range.0 && self.pc < self.magic_range.1
    }

    /// Whether a seek's run has spent its budget and stands on an HLE stub it
    /// still has to dispatch. Such a run settles the call before it stops for
    /// anything else: a breakpoint on the stub, a watchpoint the instruction
    /// that reached the stub tripped, or a symbolic-gate stop would otherwise
    /// end it at the target with the machine unsettled, and a second seek to
    /// the same step would settle it and answer with another machine. The
    /// watch hit and the gate request stay recorded
    /// ([`Self::last_watch_hit`], the gate flag) for the debugger to read.
    fn seek_is_settling(&self) -> bool {
        self.ttd_seek_run
            && self.pc_is_hle_stub()
            && self.max_inst.is_some_and(|l| self.inst_count >= l)
    }

    /// How a halted machine reports its stop, the way `run_inner` does:
    /// `ProcessExited` if the guest exited (an exit code or a fatal signal),
    /// `Halted` otherwise.
    pub fn halted_outcome(&self) -> RunOutcome {
        if self.exit_code.is_some() || self.exit_signal.is_some() {
            RunOutcome::ProcessExited
        } else {
            RunOutcome::Halted
        }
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
        self.note_host_file_loss();
        self.ttd_drop_passed_snapshots();
        // A second snapshot at a step that has one would replace it, and the
        // replacement holds only the writes since the first: the ones the
        // first recorded would be lost, and a rewind across them would leave
        // them in memory. The recorder's way to add to a step is the hand-
        // change path, which keeps the snapshot's deltas.
        if self.ttd.get_snapshot(self.inst_count).is_some() {
            self.ttd_commit_hand_change();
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

    /// Pair the snapshot just recorded at the current step with the
    /// emulator's runtime state, and drop the state of snapshots the
    /// recorder no longer holds (evicted from the front, truncated from the
    /// back). Runtime state is also bounded by bytes: past
    /// [`Self::ttd_runtime_budget_bytes`] the oldest snapshots are evicted
    /// from the recorder too, so a rewind never lands on a snapshot whose
    /// state was dropped.
    fn record_ttd_runtime_state(&mut self) {
        if self.ttd.step_range().is_none() {
            self.prune_ttd_runtime(u64::MAX, 0);
            return;
        }
        if self.ttd.get_snapshot(self.inst_count).is_some() {
            let previous = self
                .ttd_runtime_snapshots
                .range(..self.inst_count)
                .next_back()
                .and_then(|(_, entry)| entry.as_ref().ok().cloned());
            let entry: TtdRuntimeEntry = self
                .capture_ttd_runtime(previous.as_deref())
                .map(Arc::new)
                .map_err(|error| format!("{error:#}"));
            if let Ok(snapshot) = &entry {
                self.account_ttd_runtime(snapshot, true);
            }
            if let Some(Ok(replaced)) = self.ttd_runtime_snapshots.insert(self.inst_count, entry) {
                self.account_ttd_runtime(&replaced, false);
            }
        }
        if let Some((first, last)) = self.ttd.step_range() {
            self.prune_ttd_runtime(first, last);
        }
        while self.ttd_runtime_bytes > self.ttd_runtime_budget
            && self.ttd.snapshot_count() > 1
            && self.ttd.evict_oldest()
        {
            if let Some((first, last)) = self.ttd.step_range() {
                self.prune_ttd_runtime(first, last);
            }
        }
    }

    /// Drop runtime state outside `first..=last`, the steps the recorder holds.
    fn prune_ttd_runtime(&mut self, first: u64, last: u64) {
        let doomed: Vec<u64> = self
            .ttd_runtime_snapshots
            .keys()
            .copied()
            .filter(|step| *step < first || *step > last)
            .collect();
        for step in doomed {
            if let Some(Ok(snapshot)) = self.ttd_runtime_snapshots.remove(&step) {
                self.account_ttd_runtime(&snapshot, false);
            }
        }
    }

    /// Count (`add`) or release a snapshot's bytes. A buffer several
    /// snapshots share counts once, while any of them is retained.
    fn account_ttd_runtime(&mut self, snapshot: &TtdRuntimeSnapshot, add: bool) {
        for &(id, len) in &snapshot.buffers {
            if add {
                let held = self.ttd_runtime_buffers.entry(id).or_insert((len, 0));
                if held.1 == 0 {
                    self.ttd_runtime_bytes = self.ttd_runtime_bytes.saturating_add(len);
                }
                held.1 += 1;
            } else if let Some(held) = self.ttd_runtime_buffers.get_mut(&id) {
                held.1 -= 1;
                if held.1 == 0 {
                    self.ttd_runtime_bytes = self.ttd_runtime_bytes.saturating_sub(held.0);
                    self.ttd_runtime_buffers.remove(&id);
                }
            }
        }
        self.ttd_runtime_bytes = if add {
            self.ttd_runtime_bytes.saturating_add(snapshot.overhead)
        } else {
            self.ttd_runtime_bytes.saturating_sub(snapshot.overhead)
        };
    }

    /// Bytes of runtime state (file buffers, stdin, tables) the retained TTD
    /// snapshots hold; buffers shared between snapshots count once.
    pub fn ttd_runtime_retained_bytes(&self) -> usize {
        self.ttd_runtime_bytes
    }

    /// The bound on [`Self::ttd_runtime_retained_bytes`]. Recording past it
    /// evicts the oldest snapshots, as the snapshot-count bound does.
    pub fn ttd_runtime_budget_bytes(&self) -> usize {
        self.ttd_runtime_budget
    }

    pub fn set_ttd_runtime_budget_bytes(&mut self, bytes: usize) {
        self.ttd_runtime_budget = bytes;
    }

    /// The runtime state at this step, or the reason there is none.
    /// `previous` is the snapshot before, whose stdin buffer is shared when
    /// the guest has not touched it.
    fn capture_ttd_runtime(
        &self,
        previous: Option<&TtdRuntimeSnapshot>,
    ) -> Result<TtdRuntimeSnapshot> {
        let stdin = match self.stdin_buffer.as_ref() {
            None => None,
            Some(now) => Some(
                match previous
                    .and_then(|p| p.stdin.as_ref())
                    .filter(|p| ***p == *now)
                {
                    Some(shared) => Arc::clone(shared),
                    None => Arc::new(now.clone()),
                },
            ),
        };
        let runtime = GuestRuntimeState::capture_with(self, None)?;
        let page_map = self.state.page_map.clone();
        // The seeded images (the loaded program, the files the guest may open)
        // are immutable and shared with the live VFS, so a snapshot does not
        // add to them: counting them charged every snapshot for the program
        // itself and left an image over the budget one snapshot of history.
        // A file buffer is charged only once the guest has written it and it
        // is no longer one of those.
        let seeded: std::collections::HashSet<usize> = self
            .vfs
            .path_seeds
            .values()
            .map(|seed| Arc::as_ptr(seed) as usize)
            .collect();
        let mut buffers: Vec<(usize, usize)> = runtime
            .vfs
            .files
            .values()
            .map(|file| (Arc::as_ptr(&file.content) as usize, file.content.len()))
            .filter(|(id, _)| !seeded.contains(id))
            .chain(
                stdin
                    .iter()
                    .map(|buffer| (Arc::as_ptr(buffer) as usize, buffer.len())),
            )
            .collect();
        // A path seed stored under two names is one buffer.
        buffers.sort_unstable();
        buffers.dedup();
        let overhead = 4096
            + runtime.approx_unshared_bytes(self)
            + page_map.mappings().len() * 64
            + runtime.vfs.files.len() * 128
            + runtime.vfs.path_seeds.len() * 64;
        Ok(TtdRuntimeSnapshot {
            runtime,
            stdin,
            page_map,
            buffers,
            overhead,
        })
    }

    /// Put a captured runtime state back. The OS layer goes first and can
    /// refuse; nothing has moved when it does.
    fn restore_ttd_runtime(&mut self, snapshot: &TtdRuntimeSnapshot) -> Result<()> {
        snapshot.runtime.restore(self)?;
        self.stdin_buffer = snapshot.stdin.as_deref().cloned();
        self.state.page_map = snapshot.page_map.clone();
        Ok(())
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
        self.ttd_drop_passed_snapshots();
        let regs = self.register_state();
        let (deltas, shadow_deltas) = self.take_traced_writes();
        self.ttd
            .record_change_at(self.inst_count, regs, 0, deltas, shadow_deltas);
        // `record_change_at` drops the future past this step.
        self.ttd_furthest_step = self.inst_count;
        self.record_ttd_runtime_state();
        self.ttd_last_snapshot_inst = self.inst_count;
    }

    /// Seek the TTD timeline to a given instruction step index.
    ///
    /// 1. Restore the nearest snapshot at or before `target_step` (registers +
    ///    forward memory/shadow deltas recorded with that snapshot, and the
    ///    runtime state captured with it: VFS, stdin, clocks, exit/halt
    ///    state, guest page map). Refusals -- no snapshot at or before the
    ///    target, no runtime state for it, a register the language does not
    ///    name -- are decided before anything is mutated.
    /// 2. If still short of `target_step`, **recompute** by running with
    ///    `max_inst` set to the remaining steps.
    ///
    /// A seek restores or reaches the one machine a straight run from the
    /// start has at `target_step`, or returns an error ([`TtdSeekRefused`],
    /// [`TtdSeekIncomplete`]); it never returns `Ok` with another machine. At
    /// a step where the guest halted or exited, the halted machine is
    /// restored from the snapshot the halting run recorded, and a halt leaves
    /// the program counter just past the halting instruction however the run
    /// was bounded. A target past that step is refused before anything moves
    /// ([`TtdSeekRefused::BeyondProgramExit`]); a replay that ends in a halt
    /// with no snapshot of it is refused ([`TtdSeekRefused::HaltedAtTarget`]).
    ///
    /// The machine "at step N" is the one after any zero-instruction HLE
    /// call at N has been dispatched (an unbounded run dispatches it on
    /// reaching N; a budget stops before it), so a forward seek, a replay and
    /// a restore whose snapshot sits on a stub all settle that call before
    /// returning. A seek that lands on the halted step returns what a run
    /// reports for it ([`RunOutcome::ProcessExited`] if the guest exited,
    /// [`RunOutcome::Halted`] otherwise), never `Stepped`.
    ///
    /// A signal is delivered at the instruction boundary after the
    /// instruction that made it deliverable (a guest `kill`/`tgkill`, an
    /// `rt_sigprocmask` that unblocks one, a task switch), on every path:
    /// the interpreter ends a block right there, so the delivery point does
    /// not depend on block layout, breakpoints, single steps, instruction
    /// budgets or the state of the block cache. The machine at step N
    /// therefore includes the delivery of a signal the N-th instruction
    /// raised, and a seek's budget stop can neither precede nor follow it.
    /// Every deliverable signal is delivered at that boundary, in Linux's
    /// `next_signal` order: synchronous signals first, then the lowest number
    /// ([`Self::deliver_pending_signals`]).
    ///
    /// No run except an [`RunOutcome::Interrupted`] one stops with a signal
    /// deliverable: a debugger step onto an HLE stub delivers what the stub
    /// left deliverable before it stops, and a seek whose target is the
    /// current step delivers, then answers. An interrupt or deadline that
    /// ends the seek at the target with a stub undispatched or a signal
    /// undelivered is [`TtdSeekIncomplete`], not Ok.
    ///
    /// The steps up to the furthest one the timeline has executed to are
    /// replayed as history: a watched access or a breakpoint the replay
    /// passes does not stop it, since neither is a new event. Steps past it
    /// run anew, recording, and stop where a run would. Watchpoints and
    /// breakpoints stay set either way. (A hand change discards the future,
    /// so the furthest step drops to the changed machine's.)
    ///
    /// A breakpoint, a watchpoint hit or a symbolic-gate stop never ends a
    /// seek with a stub at the target undispatched: the seek settles the
    /// call first (one dispatch bound for the whole chain) and answers with
    /// the settled machine, so a repeated seek to the step answers the same.
    /// The watch hit stays readable through [`Self::last_watch_hit`], but a
    /// seek that settled a stub answers [`RunOutcome::Stepped`] rather than
    /// the hit, since the hit's program counter is the stub it dispatched.
    ///
    /// Once its budget is spent a seek dispatches the HLE stub it stands on;
    /// a chain of more than [`SEEK_SETTLE_DISPATCH_LIMIT`] stubs with no
    /// instruction between is refused
    /// ([`TtdSeekRefused::HleSettleUnbounded`]) and the machine is left where
    /// the chain was cut.
    ///
    /// If recomputation stops early, the machine is left at the actual state
    /// it reached. The error is [`TtdSeekIncomplete`] and includes that step,
    /// PC, and stop or execution-error reason; the seek is not rolled back.
    ///
    /// A restore that fails after the preflight (a memory write the recorder
    /// cannot put back) likewise leaves the machine partly restored: the
    /// registers and runtime state are already the snapshot's and the memory
    /// is not. The machine is then not a state any run had; seek again, which
    /// restores from a snapshot afresh.
    pub fn ttd_seek(&mut self, target_step: u64) -> Result<RunOutcome> {
        // Forward with no recorded future to replay -- none was recorded yet,
        // or it was discarded because the machine was changed by hand
        // (`ttd_discard_future`): run from where the machine is. Restoring
        // the last snapshot and recomputing would undo the change.
        //
        // A machine that ran past a recorded change without it (the search of
        // `reverse_continue` does) is not on the timeline: it has to be
        // restored, also to come back to its own step.
        let has_recorded_future = self.ttd_missed_change().is_some()
            || self
                .ttd
                .snapshots()
                .iter()
                .any(|s| s.step_index > self.inst_count && s.step_index <= target_step);
        if target_step >= self.inst_count && !has_recorded_future {
            // A machine that already halted has no later step: running it on
            // would execute what the program never reached.
            if self.halt_requested && target_step > self.inst_count {
                return Err(TtdSeekRefused::BeyondProgramExit {
                    halt_step: self.inst_count,
                    target_step,
                }
                .into());
            }
            return self.ttd_advance_to(target_step);
        }
        // Preflight: everything that can refuse the seek is checked before
        // the machine is touched, so a refused seek leaves it where it was
        // (a half-applied restore is a state that never ran).
        let Some((oldest, _)) = self.ttd.step_range() else {
            return Err(TtdSeekRefused::NoSnapshotRetained { target_step }.into());
        };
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
            return Err(TtdSeekRefused::BeforeRetainedHistory {
                target_step,
                oldest,
            }
            .into());
        };
        let runtime = match self.ttd_runtime_snapshots.get(&snap.step_index) {
            Some(Ok(runtime)) => Arc::clone(runtime),
            Some(Err(reason)) => {
                return Err(TtdSeekRefused::RuntimeStateNotCaptured {
                    step: snap.step_index,
                    reason: reason.clone(),
                }
                .into());
            }
            None => {
                return Err(TtdSeekRefused::RuntimeStateMissing {
                    step: snap.step_index,
                }
                .into());
            }
        };
        // A snapshot of the halted machine is the last step there is.
        if runtime.runtime.halt_requested && target_step > snap.step_index {
            return Err(TtdSeekRefused::BeyondProgramExit {
                halt_step: snap.step_index,
                target_step,
            }
            .into());
        }
        // The replay re-executes whatever the guest asked the host filesystem
        // from here; the log answers it, unless a file was too big to keep.
        self.note_host_file_loss();
        if let Some(lost_from) = self.host_files_lost_from {
            if snap.step_index <= lost_from {
                return Err(TtdSeekRefused::HostFilesNotLogged {
                    step: snap.step_index,
                    lost_from,
                }
                .into());
            }
        }
        // Host standard input is a stream, so a replay is fed from the log of
        // what it returned. A guest that has read more than the log holds
        // (the log is bounded) cannot be replayed: the host would hand it
        // the bytes that follow, not the ones it saw.
        let stdin_now = fission_ttd::trace::StdinPosition {
            bytes: self.host_stdin_consumed,
            outcomes: self.host_stdin_outcomes,
        };
        let covered = self.host_stdin_log_enabled && self.host_stdin_log.covers(stdin_now);
        let stdin_moved = self.host_stdin_consumed != runtime.runtime.host_stdin_consumed
            || self.host_stdin_outcomes != runtime.runtime.host_stdin_outcomes;
        if stdin_moved && !covered {
            return Err(TtdSeekRefused::HostStdinNotLogged {
                step: snap.step_index,
                bytes: self
                    .host_stdin_consumed
                    .saturating_sub(runtime.runtime.host_stdin_consumed),
            }
            .into());
        }
        // Every register the snapshot names, resolved once.
        let mut registers = Vec::with_capacity(snap.registers.len());
        for (name, value) in snap.registers.iter_all() {
            let Some(slot) = self.lookup_register(name) else {
                return Err(TtdSeekRefused::UnknownRegister {
                    step: snap.step_index,
                    register: name.to_string(),
                }
                .into());
            };
            registers.push((slot, value));
        }

        // Bulk restore: drop register cache so restored values are authoritative.
        self.state.invalidate_reg_cache();
        self.restore_ttd_runtime(&runtime)?;
        // Back to where the guest was in the stdin stream; the replay reads
        // the log from there.
        self.host_stdin_consumed = runtime.runtime.host_stdin_consumed;
        self.host_stdin_outcomes = runtime.runtime.host_stdin_outcomes;

        // Restore registers
        // Whatever the snapshot recorded, and only that. This used to name
        // the sixteen x86-64 general-purpose registers, so on any other
        // architecture the first write failed and the seek returned an error
        // -- the recorder had stored snapshots that could never be restored.
        for ((space, offset, size), value) in registers {
            let mut bytes = value.to_bytes();
            bytes.resize(size as usize, 0);
            self.state.restore_space(space, offset, &bytes)?;
        }
        self.pc = snap.registers.pc;
        self.inst_count = snap.step_index;
        let base = std::mem::replace(&mut self.ttd_last_snapshot_inst, snap.step_index);

        // Restoring memory is the recorder putting back what it saw, not a
        // guest access: a page unmapped or made read-only after the target
        // still takes its old bytes. Any other failure is an error.
        let enforce = std::mem::replace(&mut self.state.enforce_page_faults, false);
        let restored = self.ttd_restore_memory(snap.step_index, base);
        self.state.enforce_page_faults = enforce;
        // The rewind restored old bytes through `restore_space`, which does not
        // tell the block cache: a block decoded from self-modified code, a
        // different ISA mode or a mapping the page map no longer has would
        // run on. Flushed whether or not the memory restore succeeded -- the
        // machine has moved either way.
        self.block_cache.flush_all();
        restored.map_err(|error| {
            error.context(format!(
                "restoring memory for step {} failed after the registers and runtime \
                 state were restored: the machine is partly restored and is not at \
                 any recorded step",
                snap.step_index
            ))
        })?;

        tracing::info!(
            "TTD: Restored to step {} (PC=0x{:X})",
            snap.step_index,
            self.pc
        );

        // Recompute remaining guest instructions to reach target_step.
        // A snapshot taken at a step whose program counter is on a stub is
        // the machine before that stub's HLE; the machine at the step is the
        // one after it, so that is settled too.
        if self.inst_count < target_step || (!self.halt_requested && self.pc_is_hle_stub()) {
            let outcome = self.ttd_advance_to(target_step)?;
            if self.halt_requested {
                return Err(TtdSeekRefused::HaltedAtTarget {
                    step: target_step,
                    pc: self.pc,
                }
                .into());
            }
            tracing::info!(
                "TTD: recomputed to step {} (target {}, outcome {outcome:?}, PC=0x{:X})",
                self.inst_count,
                target_step,
                self.pc
            );
            return Ok(outcome);
        }
        // Restored onto the halted machine: report the halt as a run does.
        if self.halt_requested {
            return Ok(self.halted_outcome());
        }
        Ok(RunOutcome::Stepped)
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
    pub(crate) fn register_location(&self, name: &str) -> Result<(u64, u64, u32)> {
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
        Ok(crate::pcode::state::decode_u64(
            &bytes,
            self.state.spaces_layout.big_endian,
        ))
    }

    pub fn write_register_u64(&mut self, name: &str, val: u64) -> Result<()> {
        let (space_id, offset, size) = self.register_location(name)?;

        if size > 8 {
            anyhow::bail!(
                "Register {} is too large to write as u64 (size={})",
                name,
                size
            );
        }

        let len = size as usize;
        let bytes = crate::pcode::state::encode_u64(val, len, self.state.spaces_layout.big_endian);
        self.state.write_space(space_id, offset, &bytes[..len])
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
            Ok(crate::pcode::state::decode_u64(
                &bytes,
                self.state.spaces_layout.big_endian,
            ))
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
        let big_endian = self.state.spaces_layout.big_endian;
        for (index, &value) in args.iter().enumerate() {
            match regs.get(index) {
                Some(reg) => self.write_register_u64(reg, value)?,
                None => {
                    let offset = self.arch.cc.stack_arg_offset(index - regs.len());
                    let encoded = crate::pcode::state::encode_u64(value, width, big_endian);
                    self.state
                        .write_space(ram, sp.wrapping_add(offset), &encoded[..width])?;
                }
            }
        }
        match self.arch.cc.return_addr_reg() {
            // The callee returns to the link plus the ABI's offset
            // (MicroBlaze `rtsd r15, 8`), so the link holds `return_to` less it.
            Some(reg) => self.write_register_u64(
                reg,
                return_to.wrapping_sub(self.arch.cc.return_addr_offset()),
            )?,
            None => {
                let encoded = crate::pcode::state::encode_u64(return_to, width, big_endian);
                self.state.write_space(ram, sp, &encoded[..width])?;
            }
        }
        Ok(())
    }

    /// Write `value` to the return-value register according to `arch.cc`.
    pub fn write_return_val(&mut self, value: u64) -> Result<()> {
        let reg = self.arch.cc.return_reg();
        self.write_register_u64(reg, value)
    }

    /// Write the return register and attach a symbolic expression to all of
    /// its bytes (symbolic shadow mode only). The concrete `value` must be
    /// the concrete evaluation of `expr`; this keeps the HLE result coherent
    /// for both concrete and symbolic readers.
    pub fn write_return_val_symbolic(
        &mut self,
        value: u64,
        expr: fission_solver::SymExpr,
    ) -> Result<()> {
        self.write_return_val(value)?;
        if !matches!(self.shadow_mode, crate::observe::ShadowMode::Symbolic) {
            return Ok(());
        }
        let reg = self.arch.cc.return_reg();
        let (space, offset, size) = self.register_location(reg)?;
        let width = crate::bit_width_from_byte_size(size);
        let current = expr.get_bit_width();
        let expr = if current == width {
            expr
        } else if current < width {
            fission_solver::SymExpr::Concat(
                Box::new(fission_solver::SymExpr::new_const(0, width - current)),
                Box::new(expr),
            )
        } else {
            fission_solver::SymExpr::Extract {
                expr: Box::new(expr),
                lsb: 0,
                size: width,
            }
        };
        let node = self.solver.register_node(expr);
        for i in 0..u64::from(size) {
            self.state.set_shadow_memory(space, offset + i, node);
        }
        Ok(())
    }

    /// Mark an arbitrary guest RAM range as symbolic.
    ///
    /// Each byte gets a fresh 8-bit solver variable named
    /// `{prefix}_{address}`. Returns the number of bytes marked. This is the
    /// general source API behind stdin; callers can mark loaded argv/file
    /// buffers too (see `sandbox --sym-range`).
    pub fn symbolize_range(&mut self, addr: u64, len: usize, prefix: &str) -> usize {
        if matches!(self.shadow_mode, crate::observe::ShadowMode::Taint) || len == 0 {
            return 0;
        }
        let ram = self.state.ram_space();
        let mut marked = 0usize;
        for i in 0..len {
            let Some(at) = addr.checked_add(i as u64) else {
                break;
            };
            let node = self.solver.register_var(format!("{prefix}_{at}"), 8);
            self.state.set_shadow_memory(ram, at, node);
            marked += 1;
        }
        marked
    }

    /// Simulate a function return: restore PC from the return address
    /// (link register or top of stack, depending on `arch.cc`), and adjust SP
    /// by `ptr_size + self.arch.cc.callee_pop_bytes(func_name)`.
    pub fn simulate_return_for(&mut self, func_name: &str) -> Result<()> {
        let ptr_size = self.arch.pointer_size as usize;
        if let Some(lr) = self.arch.cc.return_addr_reg() {
            let ret_addr = self.read_register_u64(lr)?;
            self.pc = ret_addr.wrapping_add(self.arch.cc.return_addr_offset());
        } else {
            let sp_reg = self.arch.sp_reg;
            let sp = self.read_register_u64(sp_reg)?;
            let ram = self.state.ram_space();
            let bytes = self.state.read_space(ram, sp, ptr_size)?;
            let ret_addr =
                crate::pcode::state::decode_u64(&bytes, self.state.spaces_layout.big_endian);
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
    pub(crate) fn collect_translation_block(&mut self) -> Result<CollectedTranslationBlock> {
        use crate::block::GuestInsn;
        use fission_pcode_ir::ir::PcodeOpcode;

        let mut out = Vec::new();
        let mut flowing_after = Vec::new();
        let mut crossbuild_contexts: std::collections::BTreeMap<
            u64,
            fission_sleigh::runtime::PackedContextOverride,
        > = std::collections::BTreeMap::new();
        let mut cur = self.pc;
        let page = cur & !0xFFF;
        let ram = self.state.ram_space();
        let flow_masks = self.sleigh.flowing_context_masks().to_vec();
        let entry_context = self.decode_context_at(self.pc);
        let mut flowing_override: Option<fission_sleigh::runtime::PackedContextOverride> =
            self.flowing_context;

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

            let pending = self.context_commit_overrides.get(&cur).copied();
            let decode_context = effective_decode_context(
                self.decode_context,
                &mut flowing_override,
                pending,
                &flow_masks,
            );
            let decode_error = |error: anyhow::Error| {
                anyhow::anyhow!("Decode/lift failed at 0x{:X}: {:#}", cur, error)
            };
            crossbuild_contexts.insert(cur, decode_context.unwrap_or_default());
            let (pcode_ops, inst_len, details) = match self
                .sleigh
                .decode_and_lift_with_context_override(&bytes_vec, cur, decode_context)
            {
                Ok(decoded) => decoded,
                Err(first_error) => {
                    // A CROSSBUILD decode may read words earlier in the same
                    // instruction packet (Hexagon). Retry with a window that
                    // includes the preceding bytes of the current page; if
                    // that cannot help, keep the original decode error.
                    let page_base = cur & !0xFFF;
                    if cur == page_base {
                        return Err(decode_error(first_error));
                    }
                    let window_base = cur.saturating_sub(16).max(page_base);
                    let retry = (|| -> Result<_> {
                        let window_len = usize::try_from(cur - window_base + 16)
                            .map_err(|_| anyhow::anyhow!("decode window length overflow"))?;
                        let window = self.state.read_space(ram, window_base, window_len)?;
                        let instruction_offset = usize::try_from(cur - window_base)
                            .map_err(|_| anyhow::anyhow!("decode instruction offset overflow"))?;
                        self.sleigh.decode_and_lift_in_window_with_context_history(
                            &window[instruction_offset..],
                            cur,
                            &window,
                            window_base,
                            decode_context,
                            &crossbuild_contexts,
                        )
                    })();
                    match retry {
                        Ok(decoded) => decoded,
                        Err(_) => {
                            // Stop the block before an architectural `#UD` opcode so
                            // earlier instructions (e.g. installing an SEH frame) run
                            // before the illegal-instruction trap is delivered.
                            if !out.is_empty()
                                && self.arch.name.starts_with("x86:")
                                && is_x86_ud_opcode(&bytes_vec)
                            {
                                break;
                            }
                            return Err(decode_error(first_error));
                        }
                    }
                }
            };

            let mut queued_commit = false;
            for &(target_addr, word_index, mask, value) in &details.pending_context_commits {
                let flow_word = flow_masks.get(word_index as usize).copied().unwrap_or(0);
                let flow_mask = mask & flow_word;
                if target_addr == cur && flow_mask != 0 {
                    let entry = flowing_override.get_or_insert_with(
                        fission_sleigh::runtime::PackedContextOverride::default,
                    );
                    entry.merge_commit_word(word_index, flow_mask, value)?;
                } else {
                    let entry = self
                        .context_commit_overrides
                        .entry(target_addr)
                        .or_default();
                    let old_entry = *entry;
                    entry.merge_commit_word(word_index, mask, value)?;
                    if *entry != old_entry {
                        queued_commit = true;
                    }
                }
            }
            if queued_commit {
                // A block decoded earlier at the target lacks this context.
                self.block_cache.flush_all();
            }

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

            // A delay-slot branch's p-code includes its slot instruction's
            // (MIPS/SPARC/SH/MicroBlaze), so falling through must step past
            // the slot too, or the slot runs a second time. The lifter reports
            // how many slot bytes it emitted; `inst_len` covers the branch alone.
            let total_len = inst_len.saturating_add(u64::from(details.delay_slot_bytes));
            let len = total_len as u32;
            out.push(GuestInsn {
                pc: cur,
                len,
                ops: pcode_ops,
            });
            flowing_after.push(flowing_override);
            cur = cur.wrapping_add(len as u64);
            if terminates || touches_memory {
                break;
            }
        }

        if out.is_empty() {
            anyhow::bail!("TB collection produced no instructions at 0x{:X}", self.pc);
        }
        debug_assert_eq!(out.len(), flowing_after.len());
        Ok(CollectedTranslationBlock {
            insns: out,
            flowing_after,
            entry_context,
        })
    }

    /// Offer the `#UD` raised at `pc` to the OS (a 32-bit Windows guest
    /// dispatches it to its SEH chain). `true` when a handler has control.
    fn deliver_illegal_instruction(&mut self, pc: u64) -> bool {
        let os = std::sync::Arc::clone(&self.os);
        match os.dispatch_illegal_instruction(self, pc) {
            Ok(Some(handler_pc)) => {
                self.pc = handler_pc;
                true
            }
            Ok(None) => false,
            Err(error) => {
                tracing::warn!("cannot deliver #UD at 0x{pc:X}: {error:#}");
                false
            }
        }
    }

    /// [`Self::collect_translation_block`] for the run loop: an undecodable
    /// `#UD` opcode goes to the OS, and `None` means a handler has control.
    fn collect_block_or_raise(&mut self) -> Result<Option<CollectedTranslationBlock>> {
        let error = match self.collect_translation_block() {
            Ok(collected) => return Ok(Some(collected)),
            Err(error) => error,
        };
        if self.arch.name.starts_with("x86:") {
            let ram = self.state.ram_space();
            let undefined = self
                .state
                .read_space_readonly(ram, self.pc, 2)
                .is_ok_and(|bytes| is_x86_ud_opcode(&bytes));
            if undefined && self.deliver_illegal_instruction(self.pc) {
                // The raising instruction counts, as a decoded `ud2` does:
                // a handler that raises again must still reach the budget.
                self.inst_count = self.inst_count.saturating_add(1);
                return Ok(None);
            }
        }
        self.metrics.decode_errors += 1;
        self.trace.push(TraceEntry::DecodeError {
            pc: self.pc,
            reason: error.to_string(),
        });
        Err(error)
    }

    pub fn run_instruction(&mut self) -> Result<bool> {
        if self.halt_requested {
            return Ok(false);
        }
        if self.unpack_block_entry_stop() {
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
            if let Some(fault) = self.fetch_fault() {
                return self.deliver_fetch_fault(fault);
            }
            let Some(block) = self.collect_block_or_raise()? else {
                return Ok(!self.halt_requested);
            };
            return self.run_block_interpreted(
                &block.insns[..1],
                &block.flowing_after[..1],
                block.entry_context,
            );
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
                if let Some(fault) = self.fetch_fault() {
                    return self.deliver_fetch_fault(fault);
                }
                let Some(block) = self.collect_block_or_raise()? else {
                    return Ok(!self.halt_requested);
                };
                let take = (remaining as usize).clamp(1, block.insns.len());
                return self.run_block_interpreted(
                    &block.insns[..take],
                    &block.flowing_after[..take],
                    block.entry_context,
                );
            }
        }

        // ─── Translation block path ───────────────────────────────────────────
        //
        //   1. Cache hit  → interpret the decoded block.
        //   2. Cache miss → decode the block, cache it, interpret it.

        let entry_context = self.decode_context_at(self.pc);
        if let Some(block) = self
            .block_cache
            .lookup(self.pc)
            .filter(|block| block.entry_context() == entry_context)
        {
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

        // Checked on a cache miss only: a cached block's page was executable
        // when it was decoded, and unmapping or reprotecting it drops the
        // block.
        if let Some(fault) = self.fetch_fault() {
            return self.deliver_fetch_fault(fault);
        }
        let Some(collected) = self.collect_block_or_raise()? else {
            return Ok(!self.halt_requested);
        };
        let CollectedTranslationBlock {
            insns,
            flowing_after,
            entry_context,
        } = collected;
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
        let block = std::sync::Arc::new(crate::interp::PreparedBlock::new_with_flow(
            insns,
            flowing_after,
            entry_context,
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
            || self.signals.pending_mask() != 0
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
    fn run_block_interpreted(
        &mut self,
        insns: &[crate::block::GuestInsn],
        flowing_after: &[Option<fission_sleigh::runtime::PackedContextOverride>],
        entry_context: Option<fission_sleigh::runtime::PackedContextOverride>,
    ) -> Result<bool> {
        let block = crate::interp::PreparedBlock::new_with_flow(
            insns.to_vec(),
            flowing_after.to_vec(),
            entry_context,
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
        let exit_result = self.interpret_prepared_block(block);
        if let Some(flowing) = block.flowing_after_pc(self.current_instruction_pc()) {
            self.flowing_context = flowing;
        }
        let exit = match exit_result {
            Ok(exit) => exit,
            Err(error) => {
                self.finish_block_observation(true);
                // The evaluator's own access failed. Name the instruction.
                let pc = self.current_instruction_pc();
                if matches!(
                    error.downcast_ref::<GuestTrap>(),
                    Some(GuestTrap::InvalidInstruction { .. })
                ) && self.deliver_illegal_instruction(pc)
                {
                    self.unpack_note_block_exit(block.entry_pc(), false, false);
                    return Ok(!self.halt_requested);
                }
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
        let had_pc_override = pc_override.is_some();
        let was_fallthrough = matches!(&exit, InterpExit::FallThrough(_));
        let exited_via_call = std::mem::take(&mut self.last_branch_was_call);
        match exit {
            InterpExit::Branch(pc) | InterpExit::FallThrough(pc) => {
                self.pc = pc_override.unwrap_or(pc);
                self.unpack_note_block_exit(
                    block.entry_pc(),
                    was_fallthrough && !had_pc_override,
                    exited_via_call && !was_fallthrough,
                );
                Ok(!self.halt_requested)
            }
            InterpExit::PrefixCall(site) => {
                self.pc = site;
                self.pending_prefix_call_stop = Some(site);
                self.unpack_note_block_exit(block.entry_pc(), false, false);
                Ok(false)
            }
            InterpExit::Halt => {
                // Leave `pc` just past the instruction that halted. It used to
                // be past the last instruction of the slice that ran, which
                // is the halting instruction only when it ends the slice: a
                // whole block, an instruction-budget tail and a debugger's
                // single step then left three different program counters for
                // one halted machine, and a seek to the halted step answered
                // with whichever run reached it. The halting instruction is
                // the same instruction however the run was cut.
                self.pc = self.current_instruction_fallthrough();
                self.unpack_note_block_exit(block.entry_pc(), false, false);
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
        self.run_on_timeline(None)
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
        self.run_on_timeline(Some(stop_pc))
    }

    /// [`Self::run_inner`], and what it means for the recording: a run that
    /// went over a recorded change without it is the timeline from there on,
    /// also when it ended in an error. A replay of the recording is not.
    fn run_on_timeline(&mut self, stop_pc: Option<u64>) -> Result<RunOutcome> {
        let result = self.run_inner(stop_pc);
        if self.ttd_replaying || self.replay_quiet {
            return result;
        }
        if let Some(step) = self.ttd_missed_change() {
            self.ttd_drop_from(step);
        }
        result
    }

    fn run_inner(&mut self, stop_pc: Option<u64>) -> Result<RunOutcome> {
        tracing::info!("Sandbox execution started at PC=0x{:X}", self.pc);
        self.halt_requested = false;
        self.memory_fault = None;
        self.memory_fault_guest = None;
        self.pcode_budget_pc = None;
        self.watch_hit = None;
        let mut started = false;
        let mut seek_settle_dispatches = 0u64;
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
            // A signal made deliverable by something that retired no
            // instruction (a zero-instruction HLE call, a task switch) or by
            // the host before the run: delivered before the next instruction,
            // as on return to user mode.
            let frames_before = self.signals.frames.len();
            if self.signals.pending_mask() != 0
                && !self.halt_requested
                && !self.deliver_pending_signals()?
            {
                break if self.exit_signal.is_some() {
                    RunOutcome::ProcessExited
                } else {
                    RunOutcome::LoopExit
                };
            }
            // A delivery that entered a handler arrived at its entry: that is
            // a new address, not the one a `continue` from a breakpoint is
            // leaving, so a breakpoint on the handler entry is honoured even
            // on this run's first iteration.
            if self.signals.frames.len() > frames_before {
                started = true;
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
            // A seek's replay of recorded history: a breakpoint it passes is
            // not a stop. Breakpoints stay set for the next run.
            if started
                && !self.ttd_replaying
                && !self.seek_is_settling()
                && self.is_breakpoint(self.pc)
                && !self.prefix_call_sites.contains(&self.pc)
            {
                break RunOutcome::HitBreakpoint(self.pc);
            }
            started = true;
            if self.sym_stop_requested && !self.seek_is_settling() {
                tracing::debug!(
                    "Symbolic gate stop at PC=0x{:X} ({} events)",
                    self.pc,
                    self.sym_events.len()
                );
                break RunOutcome::SymGate;
            }

            if let Some(limit) = self.max_inst {
                if self.inst_count >= limit && !(self.ttd_seek_run && self.pc_is_hle_stub()) {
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
                // A seek whose budget is spent keeps dispatching the stubs it
                // stands on (see the budget check above); bound the chain.
                if self.ttd_seek_run && self.max_inst.is_some_and(|l| self.inst_count >= l) {
                    seek_settle_dispatches += 1;
                    if seek_settle_dispatches > self.seek_settle_dispatch_limit {
                        return Err(TtdSeekRefused::HleSettleUnbounded {
                            step: self.inst_count,
                            pc: self.pc,
                            dispatches: seek_settle_dispatches - 1,
                        }
                        .into());
                    }
                }
                let magic = self.pc;
                let func_name = {
                    let opt = self.os.resolve_stub(&self.binary, magic);
                    opt.unwrap_or_else(|| format!("Unknown@0x{:X}", magic))
                };

                self.trace.push(crate::trace::TraceEntry::HleDispatch {
                    pc: magic,
                    func_name: func_name.clone(),
                });
                // A seek settling on this stub ends at its step whatever the
                // stub touches, as a block's hit does not end it either.
                let settling = self.seek_is_settling();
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
                        self.note_transfer(self.pc);
                    }
                    HleResult::JumpTo(pc) => {
                        self.pc = pc;
                    }
                    HleResult::Unimplemented(name) => {
                        // The PC stays on the import, so a resume dispatches
                        // it again. The call site is the guest instruction
                        // that entered it: the call, or the PLT jump the
                        // call went through.
                        self.metrics.stop_pc = magic;
                        break RunOutcome::Unimplemented {
                            name,
                            call_site: self.current_instruction_pc(),
                        };
                    }
                }
                // A stub that leaves a signal deliverable (a raise, a task
                // switch to a task with one pending) delivers it before any
                // stop, as the loop-top delivery would for a run that went
                // on: a debugger step onto a stub must not stop with a
                // signal undelivered, or the machine it stops at is one no
                // unbounded run has.
                if self.signals.pending_mask() != 0
                    && !self.halt_requested
                    && !self.deliver_pending_signals()?
                {
                    break if self.exit_signal.is_some() {
                        RunOutcome::ProcessExited
                    } else {
                        RunOutcome::LoopExit
                    };
                }
                // A stub's write to a watched range stops here, after the
                // stub has returned, as a store stops after its instruction.
                // Outside a settling seek a hit still pending is the stub's:
                // one from the block before would have stopped that block.
                if let Some(hit) = &self.watch_hit
                    && !settling
                {
                    if self.ttd_replaying {
                        // A seek re-executes recorded history: a watched
                        // write it passes is not a new event to stop for.
                        self.watch_hit = None;
                    } else {
                        break RunOutcome::HitWatchpoint(hit.clone());
                    }
                }
                if self.single_step {
                    break RunOutcome::Stepped;
                }
                continue;
            }

            if !self.run_instruction()? {
                if let Some(site) = self.pending_prefix_call_stop.take() {
                    break RunOutcome::HitBreakpoint(site);
                }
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

            // ── Pending Linux signals: the instruction boundary the block
            // ended at (the interpreter ends a block right after an
            // instruction that left a signal deliverable) ────────────────────
            if !self.deliver_pending_signals()? {
                break if self.exit_signal.is_some() {
                    RunOutcome::ProcessExited
                } else {
                    RunOutcome::LoopExit
                };
            }
            if self.halt_requested {
                break RunOutcome::Halted;
            }
            if let Some(hit) = &self.watch_hit
                && !self.seek_is_settling()
            {
                if self.ttd_replaying {
                    // Replayed history, as above.
                    self.watch_hit = None;
                } else {
                    break RunOutcome::HitWatchpoint(hit.clone());
                }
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
        // The machine a run halts at is a step too: a seek to it restores
        // the halted machine instead of replaying (a replay would run on
        // past the exit). Recorded whenever the run halts, even where an
        // interval snapshot already sits at this step: a halt that retires no
        // instruction (an HLE exit) leaves the step and the program counter
        // as they were, so the earlier snapshot is the machine *before* the
        // exit. Recording over it merges (`record_ttd_snapshot` keeps its
        // memory writes) and replaces the registers and runtime state with
        // the halted ones, so the answer does not depend on where the
        // interval fell.
        if self.ttd_snapshot_interval > 0
            && self.ttd.is_recording()
            && matches!(outcome, RunOutcome::Halted | RunOutcome::ProcessExited)
            && self.halt_requested
        {
            self.record_ttd_snapshot();
        }
        if self.ttd.is_recording() {
            let stats = self.ttd.stats();
            tracing::info!(
                "TTD recording stopped: {} snapshots, ~{} bytes",
                stats.count,
                stats.memory_bytes
            );
        }
        if !self.ttd_replaying {
            self.ttd_furthest_step = self.ttd_furthest_step.max(self.inst_count);
        }
        self.metrics.instructions = self.inst_count;
        self.metrics.stop_pc = self.pc;
        self.metrics.reg_cache_hits = self.state.reg_cache_hits;
        self.metrics.reg_cache_misses = self.state.reg_cache_misses;
        if self.metrics.exit_reason.is_none() {
            self.metrics.exit_reason = Some(match &outcome {
                RunOutcome::Halted | RunOutcome::ProcessExited => "halt".into(),
                RunOutcome::SymGate => "sym_gate".into(),
                RunOutcome::HitBudget => "max_inst".into(),
                RunOutcome::Returned => "returned".into(),
                RunOutcome::Interrupted => "interrupted".into(),
                RunOutcome::LoopExit => "loop_exit".into(),
                RunOutcome::HitBreakpoint(pc) => format!("breakpoint:0x{pc:x}"),
                RunOutcome::Stepped => "stepped".into(),
                RunOutcome::HitWatchpoint(hit) => format!("watchpoint:0x{:x}", hit.address),
                RunOutcome::Unimplemented { name, .. } => format!("unimplemented:{name}"),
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

/// Whether `bytes` start with an opcode packers use to raise `#UD`: `ud2`, or
/// the reserved `0F 3F`.
fn is_x86_ud_opcode(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x0F, 0x3F]) || bytes.starts_with(&[0x0F, 0x0B])
}

/// Synchronous instruction exception observed at a guest instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GuestTrap {
    #[error("invalid guest instruction at {pc:#x}")]
    InvalidInstruction { pc: u64 },
    #[error("pending x87 floating-point exception (#MF) at {pc:#x}, FSW={status:#06x}")]
    X87FloatingPoint { pc: u64, status: u16 },
    #[error("x86 general-protection exception (#GP) at {pc:#x}")]
    X86GeneralProtection { pc: u64 },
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchHit {
    /// Address of the access, which is not necessarily the watched address:
    /// an eight-byte store can straddle a one-byte watch.
    pub address: u64,
    pub size: u32,
    pub write: bool,
    pub value: u64,
    /// The instruction that made the access. For a write an HLE stub made
    /// on the guest's behalf, the guest instruction that called the stub.
    pub pc: u64,
    /// The HLE stub that made the access (`strcpy`, `read`), when one did;
    /// `None` for an access the guest's own code made.
    pub procedure: Option<String>,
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
#[derive(Debug, Clone, PartialEq, Eq)]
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
    /// With [`Emulator::set_strict_hle`] on, the program called an import no
    /// stub answers. The machine is stopped at the import (`pc`), before
    /// anything ran for it; `call_site` is the guest instruction that
    /// transferred control there (the call, or the PLT jump it went
    /// through).
    Unimplemented { name: String, call_site: u64 },
}

/// Why [`Emulator::ttd_seek`] declined to restore a step. A seek returns `Ok`
/// only when the machine equals what a straight run would have at that step;
/// every case it cannot promise that for is one of these, carried in the
/// `anyhow` chain so a caller can `downcast_ref` it instead of matching text.
///
/// All but [`Self::HaltedAtTarget`] are decided before the machine is touched.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TtdSeekRefused {
    /// The recorder holds no snapshot at all.
    #[error("No TTD snapshot is retained, so step {target_step} cannot be restored")]
    NoSnapshotRetained { target_step: u64 },
    /// The target is older than the oldest retained snapshot (evicted by the
    /// count or byte bound, or never recorded).
    #[error(
        "No TTD snapshot available at or before step {target_step} (oldest retained: {oldest})"
    )]
    BeforeRetainedHistory { target_step: u64, oldest: u64 },
    /// The runtime state at the snapshot could not be captured (several Linux
    /// tasks, lazy PLT binding, ...).
    #[error(
        "TTD snapshot at step {step} cannot be restored: the emulator's runtime \
         state could not be captured there ({reason})"
    )]
    RuntimeStateNotCaptured { step: u64, reason: String },
    /// The recorder holds a snapshot the emulator did not pair with state.
    #[error(
        "TTD snapshot at step {step} has no emulator runtime state \
         (VFS, stdin, allocator, OS layer, page map) to restore"
    )]
    RuntimeStateMissing { step: u64 },
    /// The guest read host stdin since the snapshot and the log of it does
    /// not hold those reads (the log is off or hit its limit), so a replay
    /// cannot be fed them.
    #[error(
        "step {step} cannot be restored: the guest has read host stdin since that snapshot \
         ({bytes} byte(s)) and the TTD stdin log does not hold those reads"
    )]
    HostStdinNotLogged { step: u64, bytes: u64 },
    /// A host file the guest read was too big for the TTD log, so replaying
    /// from this snapshot could be told something the first run was not.
    #[error(
        "step {step} cannot be restored: a host file read at or after step {lost_from} \
         was too big for the TTD host-file log, so a replay could be told different contents"
    )]
    HostFilesNotLogged { step: u64, lost_from: u64 },
    /// The snapshot names a register this language's map does not have.
    #[error(
        "TTD snapshot at step {step} names register `{register}`, which this \
         language's register map does not have"
    )]
    UnknownRegister { step: u64, register: String },
    /// The replay reached the target by the guest halting or exiting there,
    /// and no snapshot holds the halted machine (it was evicted, or the run
    /// that halted did not record). The halted machine is the one thing a
    /// seek restores rather than recomputes, so a replay that ends in a halt
    /// is not taken for it. The machine is left at the replayed state.
    #[error(
        "step {step} is where the guest halted (pc 0x{pc:X}) and no snapshot \
         holds the halted machine; a replay is not accepted for it"
    )]
    HaltedAtTarget { step: u64, pc: u64 },
    /// The seek's instruction budget was spent and the guest kept handing
    /// control from one HLE stub to the next, no instruction in between, past
    /// [`SEEK_SETTLE_DISPATCH_LIMIT`] dispatches. No machine at the target
    /// can be named: the stubs never settle. The machine is left where the
    /// chain was cut.
    #[error(
        "step {step}: the guest dispatched {dispatches} HLE stubs in a row with no \
         instruction between them (pc 0x{pc:X}); the call at this step does not settle"
    )]
    HleSettleUnbounded { step: u64, pc: u64, dispatches: u64 },
    /// The target is past the step where the guest halted or exited. A
    /// straight run stops there, so no run has a machine at the target, and
    /// executing on from the halted machine would run code the program never
    /// reached. Decided before anything moves.
    #[error(
        "step {target_step} is past the step where the guest halted ({halt_step}); \
         the program does not run that far"
    )]
    BeyondProgramExit { halt_step: u64, target_step: u64 },
}

/// A TTD seek whose execution did not reach the requested instruction count.
///
/// The machine is left at `reached_step`; a partial seek is not rolled back.
#[derive(Debug, thiserror::Error)]
#[error(
    "TTD seek requested step {requested_step}, reached step {reached_step} at PC=0x{pc:X}: {reason}"
)]
pub struct TtdSeekIncomplete {
    pub requested_step: u64,
    pub reached_step: u64,
    pub pc: u64,
    pub reason: String,
    /// The run-loop stop when execution returned normally; absent on an error.
    pub outcome: Option<RunOutcome>,
}

impl TtdBackend for Emulator {
    fn ttd_capabilities(&self) -> TtdCapabilities {
        TtdCapabilities {
            position_kind: TimelinePositionKind::InstructionCount,
            recording: CapabilitySupport::Available,
            seek: CapabilitySupport::Available,
            reverse_step: CapabilitySupport::Partial,
            reverse_continue: CapabilitySupport::Unsupported,
            // Registers, memory/shadow deltas, the guest runtime state and
            // the OS layer's state are restored, and a seek that cannot be
            // exact is refused. Partial because taint hit logs, solver node
            // history and metrics are analysis state that is not rewound.
            state_restore: CapabilitySupport::Partial,
            // The emulator can recompute deterministic instructions, but it
            // does not record arbitrary host/device inputs for exact replay.
            deterministic_replay: CapabilitySupport::Partial,
            memory_history: CapabilitySupport::Available,
            shadow_history: CapabilitySupport::Available,
            external_inputs: CapabilitySupport::Unsupported,
        }
    }

    fn ttd_completeness(&self) -> TraceCompleteness {
        self.ttd.ttd_completeness()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_emulator() -> Emulator {
        fixture_emulator_with(Box::new(crate::os::LinuxEnv::new()))
    }

    fn fixture_emulator_with(os: Box<dyn OsEnvironment>) -> Emulator {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/x64_static_printf_malloc.elf");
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
        let mut emu = Emulator::new(state, binary, sleigh, arch, os)
            .expect("emu")
            .with_max_inst(Some(1000));
        emu.apply_linux_image(info).expect("image");
        emu
    }

    /// An emulator that records on demand only (the interval is never
    /// reached), with a snapshot at step 0.
    fn hand_recorded_emulator() -> Emulator {
        let mut emu = fixture_emulator().with_ttd(u64::MAX);
        emu.record_ttd_snapshot();
        emu
    }

    #[test]
    fn ttd_restores_shadow_overwritten_by_concrete_writes() {
        let mut emu = fixture_emulator();
        let ram = emu.state.ram_space();
        let addr = emu.heap_alloc(16).unwrap();
        let (reg, offset, size) = emu.lookup_register("RAX").unwrap();
        emu.state.write_space(ram, addr, b"a").unwrap();
        emu.state.set_shadow_memory(ram, addr, 7);
        emu.state.set_shadow_memory(reg, offset, 9);
        let mut emu = emu.with_ttd(u64::MAX);
        emu.record_ttd_snapshot();

        emu.state.write_space(ram, addr, b"b").unwrap();
        emu.state
            .write_space(reg, offset, &vec![0; size as usize])
            .unwrap();
        emu.inst_count = 1;
        emu.record_ttd_snapshot();
        assert_eq!(emu.state.get_shadow_memory(ram, addr), None);
        assert_eq!(emu.state.get_shadow_memory(reg, offset), None);

        for _ in 0..2 {
            emu.ttd_seek(0).unwrap();
            assert_eq!(emu.state.read_space(ram, addr, 1).unwrap(), b"a");
            assert_eq!(emu.state.get_shadow_memory(ram, addr), Some(7));
            assert_eq!(emu.state.get_shadow_memory(reg, offset), Some(9));
            assert!(emu.state.trace_mem_writes.is_empty());
            assert!(emu.state.trace_shadow_writes.is_empty());

            emu.ttd_seek(1).unwrap();
            assert_eq!(emu.state.read_space(ram, addr, 1).unwrap(), b"b");
            assert_eq!(emu.state.get_shadow_memory(ram, addr), None);
            assert_eq!(emu.state.get_shadow_memory(reg, offset), None);
            assert!(emu.state.trace_mem_writes.is_empty());
            assert!(emu.state.trace_shadow_writes.is_empty());
        }
    }

    /// The guest writes `bytes` to stdout, one instruction retires, and a
    /// snapshot is taken: what `--ttd-record 1` does to an output-heavy guest.
    fn write_stdout_and_snapshot(emu: &mut Emulator, bytes: usize) {
        emu.vfs
            .files
            .get_mut(&1)
            .expect("stdout")
            .write(&vec![7u8; bytes])
            .expect("write");
        emu.step_instruction().expect("step");
        emu.record_ttd_snapshot();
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
        assert_eq!(capabilities.memory_history, CapabilitySupport::Available);
        assert_eq!(capabilities.shadow_history, CapabilitySupport::Available);
        assert_eq!(
            capabilities.deterministic_replay,
            CapabilitySupport::Partial
        );
        assert_eq!(capabilities.external_inputs, CapabilitySupport::Unsupported);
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
                .join("fixtures")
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

    /// Run the fixture with recording on, then plant a snapshot at a later
    /// step whose registers name `bogus` and whose runtime state is the
    /// emulator's own, so the only thing wrong with it is the register.
    fn emulator_with_unrestorable_snapshot() -> (Emulator, u64) {
        let mut emu = fixture_emulator().with_ttd(50).with_max_inst(Some(400));
        let _ = emu.run();
        let step = emu.inst_count + 5;
        let mut registers = emu.register_state();
        registers.set("NOT_A_REGISTER_OF_THIS_LANGUAGE", 1);
        emu.ttd
            .record_step_with_memory(step, registers, 0, Vec::new(), Vec::new());
        let runtime = emu.capture_ttd_runtime(None).expect("capture");
        emu.account_ttd_runtime(&runtime, true);
        emu.ttd_runtime_snapshots
            .insert(step, Ok(Arc::new(runtime)));
        (emu, step)
    }

    /// A snapshot naming a register the language does not have cannot be
    /// restored. That is found before anything is written, not after the
    /// first registers, the VFS and the page map already were.
    #[test]
    fn a_seek_naming_an_unknown_register_is_refused_before_anything_moves() {
        let (mut emu, step) = emulator_with_unrestorable_snapshot();
        let (pc, inst_count) = (emu.pc, emu.inst_count);
        let rax = emu.read_register_u64("RAX").expect("RAX");
        emu.tick_count = 0xfeed;

        let error = emu
            .ttd_seek(step)
            .expect_err("seek to an unrestorable snapshot");
        assert!(
            error
                .to_string()
                .contains("NOT_A_REGISTER_OF_THIS_LANGUAGE"),
            "{error:#}"
        );
        assert_eq!((emu.pc, emu.inst_count), (pc, inst_count));
        assert_eq!(emu.read_register_u64("RAX").expect("RAX"), rax);
        assert_eq!(
            emu.tick_count, 0xfeed,
            "the runtime state was restored before the register was found wanting"
        );
    }

    /// Runtime state is bounded by bytes, not only by snapshot count. A guest
    /// that writes stdout between snapshots holds a distinct copy of the
    /// buffer in each (copy-on-write copies it on the first write after a
    /// snapshot); recorded every instruction that is the sum of all prefixes.
    /// Past the budget the oldest snapshots go -- from the recorder too, so a
    /// seek is refused as "before the retained history" and never lands on a
    /// snapshot without its state.
    #[test]
    fn runtime_state_is_bounded_by_bytes_and_evicts_oldest_first() {
        let mut emu = hand_recorded_emulator();
        // The machine's own seeded image is held once by every snapshot;
        // the bound under test is the room above it.
        let budget = emu.ttd_runtime_retained_bytes() + (256 << 10);
        emu.set_ttd_runtime_budget_bytes(budget);
        for _ in 0..60 {
            write_stdout_and_snapshot(&mut emu, 1 << 10);
            assert!(
                emu.ttd_runtime_retained_bytes() <= budget || emu.ttd.snapshot_count() == 1,
                "retained {} bytes past a budget of {budget}",
                emu.ttd_runtime_retained_bytes()
            );
        }
        let retained: Vec<u64> = emu.ttd.snapshots().iter().map(|s| s.step_index).collect();
        assert!(
            retained.len() > 1 && retained.len() < 61,
            "{} snapshots retained",
            retained.len()
        );
        assert!(retained[0] > 0, "nothing was evicted");
        // The byte budget evicts through the recorder, so the recorder's
        // completeness must say history was dropped.
        let completeness = emu.ttd.ttd_completeness();
        assert_eq!(
            completeness.evicted_snapshots,
            Some(61 - retained.len() as u64),
            "byte-budget evictions are not counted"
        );
        assert_eq!(
            completeness.emitted_snapshot_history_retained(),
            Some(false)
        );
        let held: Vec<u64> = emu.ttd_runtime_snapshots.keys().copied().collect();
        assert_eq!(held, retained, "runtime state and recorder disagree");

        let (oldest, newest) = (retained[0], *retained.last().unwrap());
        let error = emu.ttd_seek(oldest - 1).expect_err("before the history");
        assert!(
            error
                .to_string()
                .contains(&format!("oldest retained: {oldest}")),
            "{error:#}"
        );
        emu.ttd_seek(oldest).expect("the oldest retained step");
        emu.ttd_seek(newest).expect("the newest step");
    }

    /// A stdin buffer the guest has not touched is shared between snapshots,
    /// not deep-copied into each.
    #[test]
    fn an_untouched_stdin_buffer_is_held_once_across_snapshots() {
        let mut emu = hand_recorded_emulator();
        emu.stdin_buffer = Some(vec![1u8; 1 << 20]);
        emu.step_instruction().expect("step");
        emu.record_ttd_snapshot();
        let after_one = emu.ttd_runtime_retained_bytes();
        for _ in 0..9 {
            emu.step_instruction().expect("step");
            emu.record_ttd_snapshot();
        }
        let growth = emu.ttd_runtime_retained_bytes() - after_one;
        assert!(
            growth < 256 << 10,
            "nine more snapshots of an unchanged 1 MiB stdin held {growth} more bytes"
        );
        // And a buffer the guest drained is a new one, restored as it was.
        let drained = emu.guest_stdin(1000);
        assert_eq!(drained.len(), 1000);
        emu.step_instruction().expect("step");
        emu.record_ttd_snapshot();
        let step = emu.inst_count;
        emu.guest_stdin(1000);
        emu.step_instruction().expect("step");
        emu.record_ttd_snapshot();
        emu.ttd_seek(step).expect("seek back");
        assert_eq!(
            emu.stdin_buffer.as_ref().map(Vec::len),
            Some((1 << 20) - 1000)
        );
    }

    /// A host file too big for the log is read from the host each time, so a
    /// replay across the read could be told something else: the seek from a
    /// snapshot at or before it is refused, the machine untouched, while one
    /// from a snapshot after it is not.
    #[test]
    fn a_seek_over_a_host_file_too_big_for_the_log_is_refused_and_moves_nothing() {
        let dir = std::env::temp_dir().join(format!("fission_ttd_big_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let host = dir.join("big.bin");
        std::fs::write(&host, b"0123456789").unwrap();

        let mut emu = fixture_emulator().with_ttd(u64::MAX);
        // A log that holds 4 bytes: the 10-byte file does not fit.
        emu.vfs = crate::os::vfs::SimVFS::new();
        emu.vfs.record_host_files(4);
        emu.vfs.alias_host("big.bin", &host);
        emu.record_ttd_snapshot();
        let before_read = emu.inst_count;

        emu.step_instruction().expect("step");
        let fd = emu.vfs.open("big.bin", Vec::new());
        assert_eq!(emu.vfs.file_size(fd), Some(10), "the host file was read");
        assert!(emu.vfs.host_files_overflowed());
        emu.step_instruction().expect("step");
        emu.record_ttd_snapshot();
        let after_read = emu.inst_count;
        emu.step_instruction().expect("step");
        emu.record_ttd_snapshot();
        let (pc, tick) = (emu.pc, emu.tick_count);
        let at = emu.inst_count;

        let error = emu
            .ttd_seek(before_read)
            .expect_err("a replay cannot be told what the first run read");
        assert!(
            matches!(
                error.downcast_ref::<TtdSeekRefused>(),
                Some(TtdSeekRefused::HostFilesNotLogged { .. })
            ),
            "{error:#}"
        );
        assert_eq!((emu.inst_count, emu.pc, emu.tick_count), (at, pc, tick));

        // A snapshot taken after the read is restorable.
        emu.ttd_seek(after_read).expect("seek to after the read");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Host standard input is a stream, and a seek puts the guest back before
    /// a read of it. The replay is handed the bytes the stream returned the
    /// first time, then the stream goes on from where the guest had got to.
    #[test]
    fn a_seek_over_a_host_stdin_read_replays_it_from_the_log() {
        let mut emu = hand_recorded_emulator();
        emu.host_stdin = true;
        emu.set_host_stdin_reader(Box::new(std::io::Cursor::new(b"abcdefgh".to_vec())));
        emu.step_instruction().expect("step");
        emu.record_ttd_snapshot();
        let before_read = emu.inst_count;
        let mut buf = [0u8; 4];
        assert_eq!(emu.read_host_stdin(&mut buf).expect("read"), 4);
        assert_eq!(&buf, b"abcd");
        emu.step_instruction().expect("step");
        emu.record_ttd_snapshot();

        emu.ttd_seek(before_read).expect("seek back over the read");
        assert_eq!(emu.inst_count, before_read);
        assert_eq!(emu.host_stdin_consumed, 0, "the guest is before the read");

        // The re-executed read gets the same bytes, in a smaller buffer too,
        // and the stream then continues where the first run left it.
        let mut again = [0u8; 2];
        assert_eq!(emu.read_host_stdin(&mut again).expect("replay"), 2);
        assert_eq!(&again, b"ab");
        let mut rest = [0u8; 8];
        assert_eq!(emu.read_host_stdin(&mut rest).expect("replay"), 2);
        assert_eq!(&rest[..2], b"cd");
        assert_eq!(emu.read_host_stdin(&mut rest).expect("live"), 4);
        assert_eq!(&rest[..4], b"efgh");
    }

    /// The log is bounded. A read it could not hold cannot be fed to a replay,
    /// and the seek that would need it is refused with the machine untouched
    /// rather than reading whatever the stream has next.
    #[test]
    fn a_seek_over_a_host_stdin_read_the_log_dropped_is_refused_and_moves_nothing() {
        let mut emu = hand_recorded_emulator();
        emu.host_stdin_log = fission_ttd::trace::StdinLog::new(2);
        emu.host_stdin = true;
        emu.set_host_stdin_reader(Box::new(std::io::Cursor::new(b"abcdefgh".to_vec())));
        emu.step_instruction().expect("step");
        emu.record_ttd_snapshot();
        let before_read = emu.inst_count;
        let mut buf = [0u8; 4];
        assert_eq!(emu.read_host_stdin(&mut buf).expect("read"), 4);
        emu.step_instruction().expect("step");
        emu.record_ttd_snapshot();
        let after_read = emu.inst_count;
        let (pc, tick) = (emu.pc, emu.tick_count);

        let error = emu
            .ttd_seek(before_read)
            .expect_err("a replay cannot be fed a read the log dropped");
        assert!(error.to_string().contains("host stdin"), "{error:#}");
        assert_eq!(
            (emu.inst_count, emu.pc, emu.tick_count),
            (after_read, pc, tick)
        );
        assert_eq!(emu.host_stdin_consumed, 4, "the stream position is unmoved");

        // Positive control: a snapshot taken after the read is restorable.
        emu.step_instruction().expect("step");
        emu.record_ttd_snapshot();
        emu.ttd_seek(after_read).expect("seek to after the read");
    }

    /// An OS layer that cannot capture its state (here: lazy PLT binding in
    /// flight) makes the snapshot unrestorable, and the refusal says why.
    #[test]
    fn a_snapshot_whose_os_state_could_not_be_captured_is_refused_with_the_reason() {
        let linux = crate::os::LinuxEnv::new();
        *linux.plt_lazy.lock().unwrap() = Some(crate::os::linux::dynlink::PltLazyTable::default());
        let mut emu = fixture_emulator_with(Box::new(linux)).with_ttd(u64::MAX);
        emu.record_ttd_snapshot();
        emu.step_instruction().expect("step");
        emu.record_ttd_snapshot();
        let (pc, inst) = (emu.pc, emu.inst_count);
        let error = emu.ttd_seek(0).expect_err("unrestorable snapshot");
        let text = format!("{error:#}");
        assert!(
            text.contains("could not be captured") && text.contains("lazy PLT"),
            "{text}"
        );
        assert_eq!((emu.pc, emu.inst_count), (pc, inst));
    }

    /// The ISA mode the decoder lifts in is state the guest changes (an
    /// interworking branch). A rewind that left it at the later mode would
    /// replay Thumb code as ARM.
    #[test]
    fn a_seek_restores_the_decoders_isa_mode() {
        use fission_sleigh::runtime::PackedContextOverride;
        let early = Some(PackedContextOverride::new(0, 1));
        let late = Some(PackedContextOverride::new(1, 1));
        let mut emu = hand_recorded_emulator();
        emu.step_instruction().expect("step");
        // The modes are labels here, not real x86 context: set around the
        // snapshots only, so no instruction is decoded under them.
        let genuine = emu.decode_context;
        emu.decode_context = early;
        emu.ttd_commit_hand_change();
        let step = emu.inst_count;
        emu.decode_context = genuine;
        emu.step_instruction().expect("step");
        emu.decode_context = late;
        emu.record_ttd_snapshot();
        emu.ttd_seek(step).expect("seek back");
        assert_eq!(emu.decode_context, early);
    }

    /// Decode-time context state is part of the guest runtime: a rewind must
    /// restore both flowing context and address-targeted globalset overrides,
    /// or replay decodes under a context a straight run never had.
    #[test]
    fn a_seek_restores_flowing_context_and_context_commits() {
        use fission_sleigh::runtime::PackedContextOverride;
        let early_flow = Some(PackedContextOverride::new(0x11, 0xff));
        let late_flow = Some(PackedContextOverride::new(0x22, 0xff));
        let early_commit = PackedContextOverride::new(0x44, 0x0f);
        let mut early_commits = std::collections::BTreeMap::new();
        early_commits.insert(0x2000, early_commit);

        let mut emu = hand_recorded_emulator();
        emu.step_instruction().expect("step");
        let genuine_flow = emu.flowing_context;
        let genuine_commits = emu.context_commit_overrides.clone();
        emu.flowing_context = early_flow;
        emu.context_commit_overrides = early_commits.clone();
        emu.ttd_commit_hand_change();
        let step = emu.inst_count;
        emu.flowing_context = genuine_flow;
        emu.context_commit_overrides = genuine_commits;
        emu.step_instruction().expect("step");
        emu.flowing_context = late_flow;
        emu.context_commit_overrides.insert(0x3000, early_commit);
        emu.record_ttd_snapshot();
        emu.ttd_seek(step).expect("seek back");
        assert_eq!(emu.flowing_context, early_flow);
        assert_eq!(emu.context_commit_overrides, early_commits);
    }

    /// Measurement, not a gate: bytes retained for a guest that writes
    /// `total` of stdout in 64 KiB chunks with a snapshot after each, under
    /// no byte bound (what the count bound alone gave) and the default one.
    /// `cargo test -p fission-emulator measure_runtime_retention -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn measure_runtime_retention() {
        for total_mb in [1usize, 4, 10] {
            for (label, budget) in [
                ("count bound only", usize::MAX),
                ("default byte budget", DEFAULT_TTD_RUNTIME_BUDGET_BYTES),
            ] {
                let mut emu = hand_recorded_emulator();
                emu.set_ttd_runtime_budget_bytes(budget);
                for _ in 0..(total_mb * 16) {
                    write_stdout_and_snapshot(&mut emu, 64 << 10);
                }
                eprintln!(
                    "stdout {total_mb} MB, {label}: {} snapshots, {:.1} MiB retained",
                    emu.ttd.snapshot_count(),
                    emu.ttd_runtime_retained_bytes() as f64 / (1 << 20) as f64
                );
            }
        }
    }

    /// The runtime state kept beside the snapshots follows the recorder: it
    /// is dropped with snapshots the recorder evicts and with the future a
    /// hand change discards, or it grows for the life of the session.
    #[test]
    fn runtime_state_is_kept_only_for_retained_snapshots() {
        let mut emu = fixture_emulator().with_max_inst(Some(1500));
        emu.ttd = TTDRecorder::with_max_snapshots(4);
        emu.ttd.start_recording();
        emu = emu.with_ttd(25);
        let _ = emu.run();
        assert_eq!(emu.ttd.snapshot_count(), 4, "fixture must hit the bound");
        assert!(emu.ttd.evicted_snapshot_count() > 0);
        let retained: Vec<u64> = emu.ttd.snapshots().iter().map(|s| s.step_index).collect();
        let held: Vec<u64> = emu.ttd_runtime_snapshots.keys().copied().collect();
        assert_eq!(held, retained);

        let keep = retained[1];
        emu.ttd_seek(keep).expect("seek back");
        emu.ttd_discard_future();
        let held: Vec<u64> = emu.ttd_runtime_snapshots.keys().copied().collect();
        let retained: Vec<u64> = emu.ttd.snapshots().iter().map(|s| s.step_index).collect();
        assert_eq!(held, retained);
        assert!(held.iter().all(|step| *step <= keep));
    }
    /// The seeded images are shared with the live VFS and are not what the
    /// byte budget bounds: a program larger than the budget used to leave
    /// one snapshot of history.
    #[test]
    fn a_seeded_image_over_the_budget_does_not_evict_history() {
        let mut emu = hand_recorded_emulator();
        emu.vfs
            .path_seeds
            .insert("/big-image".into(), Arc::new(vec![1u8; 4 << 20]));
        emu.set_ttd_runtime_budget_bytes(1 << 20);
        for _ in 0..5 {
            emu.step_instruction().expect("step");
            emu.record_ttd_snapshot();
        }
        assert_eq!(
            emu.ttd.snapshot_count(),
            6,
            "a 4 MiB seeded image evicted history under a 1 MiB budget \
             ({} bytes retained)",
            emu.ttd_runtime_retained_bytes()
        );
        assert!(emu.ttd_runtime_retained_bytes() < 1 << 20);
    }

    /// The per-snapshot clones of the OS layer and the interpreter's tables
    /// count toward the budget, not only the file buffers.
    #[test]
    fn tables_cloned_into_each_snapshot_count_toward_the_budget() {
        let mut emu = hand_recorded_emulator();
        let before = emu.ttd_runtime_retained_bytes();
        for tid in 0..20_000u64 {
            emu.blocked_syscall_events.insert(tid, tid);
        }
        emu.step_instruction().expect("step");
        emu.record_ttd_snapshot();
        let held = emu.ttd_runtime_retained_bytes() - before;
        assert!(
            held >= 20_000 * 32,
            "20k blocked-syscall entries cost {held} bytes"
        );
        // And that makes the byte bound evict when they pile up.
        emu.set_ttd_runtime_budget_bytes(emu.ttd_runtime_retained_bytes() + (1 << 20));
        for _ in 0..8 {
            emu.step_instruction().expect("step");
            emu.record_ttd_snapshot();
        }
        assert!(emu.ttd.snapshot_count() < 10, "nothing was evicted");
    }

    /// The symbolic-stdin budget counts bytes the guest's reads marked; a
    /// replay marks them again, so the count travels with the snapshot.
    #[test]
    fn a_seek_restores_the_symbolic_stdin_count() {
        let mut emu = hand_recorded_emulator();
        emu.step_instruction().expect("step");
        emu.symbolic_stdin_bytes = 7;
        emu.ttd_commit_hand_change();
        let step = emu.inst_count;
        emu.step_instruction().expect("step");
        emu.symbolic_stdin_bytes = 99;
        emu.record_ttd_snapshot();
        emu.ttd_seek(step).expect("seek back");
        assert_eq!(emu.symbolic_stdin_bytes, 7);
    }

    /// So does the taint budget: a replay of a read labels its bytes again.
    #[test]
    fn a_seek_restores_the_taint_budget() {
        let mut emu = hand_recorded_emulator();
        emu.step_instruction().expect("step");
        emu.taint_range(0x10_0000, 7, "read");
        emu.ttd_commit_hand_change();
        let step = emu.inst_count;
        emu.step_instruction().expect("step");
        emu.taint_range(0x10_0000, 92, "read");
        emu.record_ttd_snapshot();
        assert_eq!(emu.taint_marked_bytes, 99);
        emu.ttd_seek(step).expect("seek back");
        assert_eq!(emu.taint_marked_bytes, 7);
    }

    /// A path checkpoint taken in another ISA mode flushes the block cache
    /// even when the caller keeps translations: the cache is keyed by
    /// address, and an address decodes differently in the other mode.
    #[test]
    fn restoring_a_checkpoint_in_another_isa_mode_flushes_kept_translations() {
        use crate::concolic::ConcolicPathState;
        use fission_sleigh::runtime::PackedContextOverride;
        let mut emu = fixture_emulator();
        let genuine = emu.decode_context;
        // A label, set only around the capture: nothing decodes under it.
        emu.decode_context = Some(PackedContextOverride::new(1, 1));
        let checkpoint = ConcolicPathState::capture(&emu).expect("capture");
        emu.decode_context = genuine;
        emu.run().expect("run");
        assert!(!emu.block_cache.is_empty(), "the run cached nothing");

        checkpoint
            .restore_keeping_translations(&mut emu)
            .expect("restore");
        assert_eq!(emu.decode_context, Some(PackedContextOverride::new(1, 1)));
        assert!(
            emu.block_cache.is_empty(),
            "blocks decoded in the other ISA mode survived the restore"
        );

        // Positive control: the same mode keeps what it decoded.
        emu.decode_context = genuine;
        let same = ConcolicPathState::capture(&emu).expect("capture");
        emu.run().expect("run");
        let cached = emu.block_cache.len();
        assert!(cached > 0);
        same.restore_keeping_translations(&mut emu)
            .expect("restore");
        assert!(
            emu.block_cache.len() > 0,
            "an unchanged mode flushed everything"
        );
    }
}
