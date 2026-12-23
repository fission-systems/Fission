#[cfg(doc)]
use super::Emulator;
use std::collections::BTreeMap;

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
pub(super) struct SymbolicStdin {
    /// The variable of every byte read so far on any path.
    variables: BTreeMap<(usize, String), fission_solver::ast::SymNodeId>,
    pub(super) positions: BTreeMap<fission_solver::ast::SymNodeId, usize>,
    /// Values installed for a concolic replay, by position: what the read that
    /// delivers that byte gives the guest.
    pub(super) overrides: BTreeMap<usize, u8>,
}

impl SymbolicStdin {
    /// The variable of the byte at `position` when it is read under `name`,
    /// which carries the address.
    pub(super) fn variable(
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

/// Max guest instructions per translation block.
pub const MAX_TB_INSNS: usize = 8;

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
