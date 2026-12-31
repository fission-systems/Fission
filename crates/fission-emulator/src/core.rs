mod abi;
mod debug;
mod exec;
mod faults;
mod init;
mod made_up;
mod observe;
mod taint_tracking;
mod ttd;
mod types;

pub(crate) use taint_tracking::TaintOpSnapshot;
use ttd::TtdRuntimeEntry;
use types::SymbolicStdin;
// Referenced by intra-doc link in `os/linux/syscall.rs`.
#[allow(unused_imports)]
pub(crate) use types::HostStdinError;
pub use types::{
    DEFAULT_TTD_RUNTIME_BUDGET_BYTES, GuestFault, GuestTrap, IS_INTERRUPTED, InstructionShape,
    MAX_SYMBOLIC_STDIN_BYTES, MAX_TAINT_MARKED_BYTES, MAX_TB_INSNS, RunOutcome,
    SEEK_SETTLE_DISPATCH_LIMIT, SymBranch, SymbolicAddressPolicy, TtdSeekIncomplete,
    TtdSeekRefused, UnansweredUserop, UnansweredUseropCause, UnansweredUseropPolicy, WatchHit,
    Watchpoint,
};

use crate::arch::ArchInfo;
use crate::os::env::OsEnvironment;
use crate::pcode::state::MachineState;
use crate::snapshot::EmulatorSnapshot;
use crate::trace::ExecutionTrace;
use fission_loader::loader::LoadedBinary;
use fission_sleigh::runtime::RuntimeSleighFrontend;
use fission_ttd::TTDRecorder;
use std::collections::BTreeMap;
use std::sync::Arc;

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
    /// The value a run gives for what nothing answers, see [`Self::set_made_up_answer`].
    made_up: made_up::MadeUpAnswers,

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
    /// Set when the running block committed an ISA mode (`setISAMode`).
    pub(crate) isa_mode_committed: bool,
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
    /// Nanoseconds the guest has slept: how far its clocks are past the epoch.
    pub slept_ns: u64,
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

#[cfg(test)]
pub(crate) mod tests;
