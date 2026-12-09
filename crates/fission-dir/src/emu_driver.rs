//! Drives the real `fission-emulator::Emulator` to call one function inside
//! a real, loaded binary image with concrete argument values and read back
//! its real return value -- the ground-truth oracle [`crate::ground_truth`]
//! checks transitional PreHIR/HIR concrete evaluation against.
//!
//! There is no "call just this one function" primitive in `fission-emulator`
//! today (only whole-binary-image `run()`); this module builds it entirely
//! out of existing, exported primitives (`read_register_u64`/
//! `write_register_u64`, `ArchInfo::from_language_id`, `Emulator::
//! run_until_pc`) plus the same image-setup sequence `fission-cli`'s
//! `sandbox` command already uses (`crates/fission-cli/src/cli/oneshot/
//! mod.rs`), rather than reimplementing binary loading.

use anyhow::{Context, Result, bail};
use fission_emulator::arch::Endianness;
use fission_emulator::arch::typed_abi::{AbiBytes, AbiType, AbiValue, TypedCallLayout};
use fission_emulator::pcode::page_map::{AccessKind, PageFault, prot};
use fission_emulator::{
    ArchInfo, Emulator, LinuxEnv, MachineState, OsEnvironment, RunOutcome, WindowsEnv,
};
use fission_loader::loader::LoadedBinary;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

/// A sentinel return address never mapped by the ELF/PE loaders. If control
/// ever reaches it unexpectedly (a bug in the call-setup below, or the
/// callee corrupting its own return address), the next instruction fetch
/// faults loudly instead of running garbage.
const SENTINEL_RET: u64 = 0x0;

/// Outcome of calling one function through the real emulator. Distinct,
/// reported outcomes -- never coerced into a silent pass/fail.
#[derive(Debug)]
pub enum CallOutcome {
    /// The function returned normally; the value read from the
    /// architecture's return register (unmasked -- caller narrows to the
    /// function's declared return width).
    Returned(u64),
    /// Hit the instruction budget before returning (non-terminating or very
    /// deep call).
    HitBudget,
    /// The callee terminated the whole process (e.g. called `exit`/`abort`)
    /// rather than returning normally.
    ProcessExited,
    /// Execution stopped for a reason that isn't a normal return (fault,
    /// unsupported instruction, symbolic gate, interrupt, etc).
    Other(RunOutcome),
}

/// Outcome of executing a real guest call using a trusted fixed prototype.
/// Unlike the integer call path, the returned value retains its ABI class
/// and full width. A non-returning run has no value at all.
#[derive(Debug)]
pub enum TypedCallOutcome {
    Returned(Option<AbiValue>),
    Other(RunOutcome),
}

/// A byte-exact fixed-prototype machine return, including wide SIMD values.
#[derive(Debug)]
pub enum TypedByteCallOutcome {
    Returned(Option<AbiBytes>),
    Other(RunOutcome),
}

/// One call the function made, seen at the call instruction before it ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedCall {
    /// The call instruction's address.
    pub site: u64,
    /// The calling convention's integer argument registers, in order.
    pub args: Vec<u64>,
}

/// How a stubbed run ended.
#[derive(Debug)]
pub enum StubbedEnd {
    /// The function returned: the return register's raw value.
    Returned(u64),
    /// It reached a call the decoder found no fall-through for -- a call
    /// that does not return. The run stops there.
    NoReturnCall(u64),
    /// Execution reached code the decode did not cover (a switch case it
    /// did not resolve, an indirect tail jump). Calls there are not stubbed,
    /// so the run says nothing about the tree.
    LeftDecodedCode(u64),
    /// Anything else: budget, fault, exit.
    Other(CallOutcome),
}

/// What a 32-bit target's return register pair held when the function
/// returned. The ABI table says which registers are the pair
/// ([`fission_emulator::arch::CallingConvention::wide_return_regs`]); this
/// records them so a check can read the whole location instead of the primary
/// register alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReturnPair {
    /// The low word's register, as it stood at return.
    pub low: u64,
    /// The high word's register, as it stood at return.
    pub high: u64,
    /// The high word's register as it stood at entry. A function that
    /// returns a value of one word leaves the high register alone or uses it
    /// as scratch; a difference here is all the machine says about it.
    pub high_at_entry: u64,
}

/// How far above `entry_sp` is inspected when auditing writes into caller
/// stack space outside ABI home/shadow slots.
const CALLER_STACK_AUDIT_WINDOW: u64 = 4096;

/// Maximum representative addresses retained in per-run audit summaries.
const MAX_AUDIT_SAMPLES: usize = 16;

/// Exact ABI-derived specification of which addresses belong to a called
/// function's private stack frame versus observable caller-owned / aliased
/// storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameExclusionSpec {
    pub entry_sp: u64,
    pub cfa: u64,
    pub pointer_size: u64,
    /// `[entry_sp - FRAME_BELOW .. entry_sp)`: function's private stack locals.
    pub private_below: std::ops::Range<u64>,
    /// Return-address push slot `[entry_sp .. entry_sp + pointer_size)` for
    /// stack-return ABIs (`None` for link-register ABIs). Never excluded.
    pub return_addr_slot: Option<std::ops::Range<u64>>,
    /// Mandatory callee-owned spill/home region above `cfa` (32B on Win64;
    /// empty on SysV64/x86-32). For link-register ABIs this covers
    /// `[entry_sp .. entry_sp + base_offset)`.
    pub abi_home_space: std::ops::Range<u64>,
    /// Outgoing caller-prepared stack argument slots above `abi_home_space`.
    /// Never excluded.
    pub caller_stack_args: std::ops::Range<u64>,
    /// Incoming argument values (by slot) that point into the private frame.
    /// No fixed window after such a pointer is assumed observable: the
    /// object it designates is bounded later, by the ground-truth check, from
    /// objects whose extent is known, or the comparison is not justified.
    pub aliased_inputs: Vec<(usize, u64)>,
}

impl FrameExclusionSpec {
    /// Construct an ABI-justified exclusion specification for a call entered at
    /// `entry_sp` with `args`.
    #[must_use]
    pub fn from_abi(
        entry_sp: u64,
        pointer_size: u64,
        has_link_reg: bool,
        stack_arg_offset_0: u64,
        reg_arg_count: usize,
        args: &[u64],
    ) -> Self {
        let ptr_size = pointer_size.max(1);
        let (cfa, return_addr_slot, abi_home_space) = if has_link_reg {
            (
                entry_sp,
                None,
                entry_sp..entry_sp.saturating_add(stack_arg_offset_0),
            )
        } else {
            let cfa = entry_sp.wrapping_add(ptr_size);
            let ret_slot = entry_sp..cfa;
            let home_end = entry_sp.saturating_add(stack_arg_offset_0.max(ptr_size));
            (cfa, Some(ret_slot), cfa..home_end)
        };
        let stack_arg_count = args.len().saturating_sub(reg_arg_count) as u64;
        let args_start = entry_sp.saturating_add(stack_arg_offset_0);
        let args_end = args_start.saturating_add(stack_arg_count.saturating_mul(ptr_size));
        let caller_stack_args = args_start..args_end;
        let private_below = entry_sp.saturating_sub(FRAME_BELOW)..entry_sp;

        let mut spec = Self {
            entry_sp,
            cfa,
            pointer_size: ptr_size,
            private_below,
            return_addr_slot,
            abi_home_space,
            caller_stack_args,
            aliased_inputs: Vec::new(),
        };
        for (slot, &arg) in args.iter().enumerate() {
            if spec.in_private_frame(arg) {
                spec.aliased_inputs.push((slot, arg));
            }
        }
        spec
    }

    /// True if `addr` lies in the function's private stack area (`private_below`
    /// or `abi_home_space`) and is NOT the return address slot or caller stack
    /// arguments.
    #[must_use]
    pub fn in_private_frame(&self, addr: u64) -> bool {
        let in_candidate =
            self.private_below.contains(&addr) || self.abi_home_space.contains(&addr);
        let in_ret = self
            .return_addr_slot
            .as_ref()
            .is_some_and(|r| r.contains(&addr));
        let in_caller_args = self.caller_stack_args.contains(&addr);
        in_candidate && !in_ret && !in_caller_args
    }

    /// True if a write at `addr` is excluded from the default external-memory
    /// diff. Frame objects whose address escapes are put back by the
    /// ground-truth check over their full known extent; see
    /// [`FrameExclusionJustification::RequiresObjectBounds`].
    #[must_use]
    pub fn is_excluded(&self, addr: u64) -> bool {
        self.in_private_frame(addr)
    }

    /// True if `addr` lies in caller-owned stack space above/at `entry_sp`
    /// outside ABI callee home slots.
    #[must_use]
    pub fn is_caller_stack(&self, addr: u64) -> bool {
        let above_entry =
            addr >= self.entry_sp && addr < self.entry_sp.saturating_add(CALLER_STACK_AUDIT_WINDOW);
        above_entry && !self.abi_home_space.contains(&addr)
    }

    /// Retain only writes outside the audited private frame exclusion.
    #[must_use]
    pub fn filter_observable(&self, writes: &BTreeMap<u64, u8>) -> BTreeMap<u64, u8> {
        writes
            .iter()
            .filter(|(addr, _)| !self.is_excluded(**addr))
            .map(|(addr, value)| (*addr, *value))
            .collect()
    }
}

/// How an address within the private frame escaped the function.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EscapedFramePointer {
    Returned(u64),
    StoredExternally {
        at: u64,
        target: u64,
    },
    PassedToCall {
        call_index: usize,
        site: u64,
        ptr: u64,
    },
    /// An incoming argument already pointed into the private frame.
    AliasedInput {
        slot: usize,
        ptr: u64,
    },
}

impl EscapedFramePointer {
    /// The frame address that escaped.
    #[must_use]
    pub fn pointer(&self) -> u64 {
        match self {
            Self::Returned(ptr)
            | Self::StoredExternally { target: ptr, .. }
            | Self::PassedToCall { ptr, .. }
            | Self::AliasedInput { ptr, .. } => *ptr,
        }
    }
}

/// Whether excluding private frame writes in this run is justified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FrameExclusionJustification {
    /// No private-frame pointer escaped, SP balanced, no overlapping accesses.
    JustifiedPrivateFrame,
    /// Private-frame pointers were passed to callees or arrived as input
    /// arguments while the function ran. The frame bytes behind them are
    /// observable, so excluding the frame is justified only once every such
    /// pointer is bounded by an object of known extent, which is then
    /// compared in full; an unbounded one leaves the run inconclusive.
    RequiresObjectBounds { count: usize },
    /// Frame exclusion could not be fully justified as unobservable private
    /// storage (e.g. frame pointer returned/stored externally, SP mismatch, or
    /// write straddling the frame boundary).
    Unjustified { reasons: Vec<String> },
}

/// Full frame-exclusion and ABI-preservation audit for one emulated run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FrameExclusionAudit {
    pub spec: FrameExclusionSpec,
    /// Byte order of pointers stored in memory, to follow pointers held in
    /// escaped frame objects.
    pub endian: Endianness,
    pub excluded_write_bytes: usize,
    pub caller_stack_write_addrs: Vec<u64>,
    pub aliased_input_addrs: Vec<u64>,
    pub escaped_frame_pointers: Vec<EscapedFramePointer>,
    pub boundary_overlaps: Vec<(u64, u32)>,
    pub sp_delta: Option<i64>,
    pub clobbered_callee_saved: Vec<String>,
    pub justification: FrameExclusionJustification,
}

/// Audit of memory mapping/permission compliance versus `lazy_memory` fallback.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MemoryAccessAudit {
    pub lazy_memory_active: bool,
    pub synthetic_unmapped_reads: Vec<u64>,
    pub synthetic_unmapped_writes: Vec<u64>,
    pub permission_violations: Vec<u64>,
    pub total_synthetic_pages: usize,
}

impl MemoryAccessAudit {
    #[must_use]
    pub fn used_synthetic_memory(&self) -> bool {
        !self.synthetic_unmapped_reads.is_empty()
            || !self.synthetic_unmapped_writes.is_empty()
            || !self.permission_violations.is_empty()
    }
}

/// A call into one function with every call it makes stubbed out.
#[derive(Debug)]
pub struct StubbedRun {
    pub end: StubbedEnd,
    pub calls: Vec<ObservedCall>,
    /// Every byte the function stored outside its audited private frame, with
    /// the value it held when the run ended.
    pub writes: BTreeMap<u64, u8>,
    /// All bytes written by the function before frame exclusion, used to audit
    /// escaped frame storage.
    pub all_writes: BTreeMap<u64, u8>,
    /// The first byte of the function's own frame, below its entry stack
    /// pointer, that it read before anything in this run wrote it.
    pub undefined_frame_read: Option<u64>,
    /// What the run reached that nothing in the environment answers, by name
    /// and count, for this run only: a userop with no handler, an HLE stub or
    /// syscall the environment does not implement, a dispatch that failed.
    /// The emulator carries on with a made-up value (zero), so whatever the
    /// run computed after the first of them rests on a value nothing defined.
    pub unanswered: BTreeMap<String, u64>,
    /// How many of `calls` were made before the first of `unanswered` was
    /// reached; all of them when nothing was. Those calls' sites and arguments
    /// come from the function's own computation, so they stay evidence.
    pub calls_before_unanswered: usize,
    pub exit_code: Option<u32>,
    pub exit_signal: Option<i32>,
    pub frame_audit: FrameExclusionAudit,
    pub memory_audit: MemoryAccessAudit,
    /// Whether the machine read a byte the run seeded in zero-initialized
    /// image memory (see [`EmulatorHarness::begin_run`]).
    pub read_seeded_zero_init: bool,
    /// The return register pair, for a function that returned on a target
    /// whose ABI returns a two-word value in two registers; `None` elsewhere.
    pub return_pair: Option<ReturnPair>,
}

/// Per-call observation state installed into [`HarnessObserver`] without
/// changing [`ObserveMask`] or invalidating `Emulator::block_cache`.
struct ActiveRunObservers {
    below_entry: std::ops::Range<u64>,
    frame_written: BTreeSet<u64>,
    first_undefined_read: Option<u64>,
    writes: Vec<(u64, u32)>,
    read_pages: BTreeMap<u64, u64>,
    /// Only typed leaf observations collect byte ranges; legacy verify
    /// keeps its existing low-cost page observer.
    typed_reads: Option<Vec<(u64, u32)>>,
    typed_return_slot: Option<std::ops::Range<u64>>,
    /// The seeded zero-initialized ranges of this run (empty when unseeded).
    seeded: Vec<std::ops::Range<u64>>,
    /// Whether the run read any byte of `seeded`.
    read_seeded: bool,
}

/// Persistent single observer installed once on [`EmulatorHarness::build`].
///
/// Keeping one observer registered keeps `ObserveMask` constant across runs so
/// `Emulator::block_cache` stays hot instead of flushing twice per call.
///
/// It owns the state of the run in progress (`None` between runs), and the
/// harness reaches it through `Emulator::observers_mut`. It used to share it
/// behind an `Arc<Mutex>`, and the lock taken on every block and memory
/// access cost 13% of an emulation-bound `verify`.
struct HarnessObserver {
    run: Option<ActiveRunObservers>,
}

impl fission_emulator::observe::Observer for HarnessObserver {
    fn interest(&self) -> fission_emulator::observe::ObserveMask {
        fission_emulator::observe::ObserveMask {
            // Not `block`: the stray-PC check it fed duplicated the
            // emulator's own allowlist (see `run_prepared`), and a call per
            // block cost 12% of an emulation-bound `verify`.
            mem: true,
            ..fission_emulator::observe::ObserveMask::NONE
        }
    }

    fn on_mem(&mut self, addr: u64, size: u32, write: bool, _value: u64) {
        let Some(run) = self.run.as_mut() else {
            return;
        };

        if write {
            run.writes.push((addr, size));
        } else if size > 0 {
            if let Some(reads) = &mut run.typed_reads {
                reads.push((addr, size));
            }
            if !run.read_seeded && !run.seeded.is_empty() {
                let end = addr.saturating_add(u64::from(size));
                run.read_seeded = run.seeded.iter().any(|r| addr < r.end && r.start < end);
            }
            let first_page = addr & !0xfff;
            let last_page = addr.saturating_add(u64::from(size) - 1) & !0xfff;
            let mut page = first_page;
            loop {
                let sample = if page == first_page { addr } else { page };
                run.read_pages.entry(page).or_insert(sample);
                if page >= last_page {
                    break;
                }
                page = page.saturating_add(4096);
            }
        }

        if size > 0 && !run.below_entry.is_empty() {
            let overlaps = match addr.checked_add(u64::from(size)) {
                Some(end) => addr < run.below_entry.end && end > run.below_entry.start,
                None => true,
            };
            if overlaps {
                for at in (0..u64::from(size)).map(|i| addr.wrapping_add(i)) {
                    if !run.below_entry.contains(&at) {
                        continue;
                    }
                    if write {
                        run.frame_written.insert(at);
                    } else if !run.frame_written.contains(&at) && run.first_undefined_read.is_none()
                    {
                        run.first_undefined_read = Some(at);
                    }
                }
            }
        }
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    fn as_any_mut(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }
}

/// Stubbed calls one run may make before it is stopped as over budget.
///
/// A stub returns the same values whatever it is passed, so a loop that
/// waits on a callee to make progress (`while (n) n -= read(..)`) never ends.
/// Each call is a round trip out of compiled code; the instruction budget
/// alone let such a loop run for minutes.
pub const MAX_STUBBED_CALLS: usize = 256;

/// What a stand-in for each callee does: the same on both sides of a check,
/// so a call has one effect whichever side makes it.
pub struct CallStub<'a> {
    /// The value the `n`th call returns.
    pub result: &'a dyn Fn(usize) -> u64,
    /// What the `n`th call leaves in the `index`th register the convention
    /// lets a callee overwrite (`killed_by_call`). `None` leaves them alone.
    pub clobber: Option<&'a dyn Fn(usize, usize) -> u64>,
    /// The bytes the `n`th call, given these argument registers, writes.
    pub writes: &'a dyn Fn(usize, &[u64]) -> Vec<(u64, u8)>,
}

impl<'a> CallStub<'a> {
    /// A stub that returns `result(n)` and does nothing else.
    pub fn returning(result: &'a dyn Fn(usize) -> u64) -> Self {
        Self {
            result,
            clobber: None,
            writes: &no_writes,
        }
    }
}

fn no_writes(_: usize, _: &[u64]) -> Vec<(u64, u8)> {
    Vec::new()
}

/// Read written guest bytes in contiguous same-page spans instead of one
/// 1-byte `read_space` lookup per byte.
fn read_written_spans(
    state: &mut MachineState,
    ram: u64,
    all_written_addrs: &BTreeSet<u64>,
    observable_written: &BTreeSet<u64>,
) -> (BTreeMap<u64, u8>, BTreeMap<u64, u8>) {
    let mut all_writes = BTreeMap::new();
    let mut writes = BTreeMap::new();
    let mut flush = |run_start: u64, run_len: usize| {
        if let Ok(bytes) = state.read_space(ram, run_start, run_len) {
            for (i, b) in bytes.into_iter().enumerate() {
                let at = run_start.wrapping_add(i as u64);
                all_writes.insert(at, b);
                if observable_written.contains(&at) {
                    writes.insert(at, b);
                }
            }
        }
    };

    let mut run_start = 0u64;
    let mut run_len = 0usize;
    for &at in all_written_addrs {
        if run_len > 0
            && at == run_start.saturating_add(run_len as u64)
            && (at >> 12) == (run_start >> 12)
        {
            run_len += 1;
        } else {
            if run_len > 0 {
                flush(run_start, run_len);
            }
            run_start = at;
            run_len = 1;
        }
    }
    if run_len > 0 {
        flush(run_start, run_len);
    }
    (all_writes, writes)
}

/// How far below the entry stack pointer a function's own frame may reach.
/// Writes there are its locals, which the decompiled body keeps in variables.
const FRAME_BELOW: u64 = 1 << 20;

/// The guest-visible state a run can change that lives on the [`Emulator`]
/// rather than in its [`MachineState`], as it stood when the harness was
/// built. [`fission_emulator::sym::state::ConcolicPathState`] is the complete
/// checkpoint; the harness keeps its own machine-state baseline (it re-bases
/// it for scratch buffers and register blocks) and its own block-cache
/// policy, so it restores only these alongside.
#[derive(Clone)]
struct ProcessBaseline {
    tick_count: u64,
    tsc_reads: u64,
    heap_cursor: u64,
    fs_base: u64,
    gs_base: u64,
    clear_child_tid: u64,
    current_tid: u64,
    win_last_error: u32,
    callother_result: u64,
    pc_override: Option<u64>,
    stdin_buffer: Option<Vec<u8>>,
    signals: fission_emulator::os::linux::signal::SignalState,
    vfs: fission_emulator::os::vfs::SimVFS,
    cortex_m: fission_emulator::arch::cortex_m::CortexMState,
    last_fault: Option<fission_emulator::core::GuestFault>,
}

impl ProcessBaseline {
    fn capture(emu: &Emulator) -> Self {
        Self {
            tick_count: emu.tick_count,
            tsc_reads: emu.tsc_reads,
            heap_cursor: emu.heap_cursor,
            fs_base: emu.fs_base,
            gs_base: emu.gs_base,
            clear_child_tid: emu.clear_child_tid,
            current_tid: emu.current_tid,
            win_last_error: emu.win_last_error,
            callother_result: emu.callother_result,
            pc_override: emu.pc_override,
            stdin_buffer: emu.stdin_buffer.clone(),
            signals: emu.signals.clone(),
            vfs: emu.vfs.clone(),
            cortex_m: emu.cortex_m,
            last_fault: emu.last_fault,
        }
    }

    fn restore(&self, emu: &mut Emulator) {
        emu.tick_count = self.tick_count;
        emu.tsc_reads = self.tsc_reads;
        emu.heap_cursor = self.heap_cursor;
        emu.fs_base = self.fs_base;
        emu.gs_base = self.gs_base;
        emu.clear_child_tid = self.clear_child_tid;
        emu.current_tid = self.current_tid;
        emu.win_last_error = self.win_last_error;
        emu.callother_result = self.callother_result;
        emu.pc_override = self.pc_override;
        emu.stdin_buffer.clone_from(&self.stdin_buffer);
        emu.signals.clone_from(&self.signals);
        emu.vfs.restore_from(&self.vfs);
        emu.cortex_m = self.cortex_m;
        emu.last_fault = self.last_fault;
    }
}

/// A real emulator with a real, loaded process image, reusable across many
/// concrete calls into the same binary. Restores to the post-image-setup
/// baseline before every call (see [`Self::call`]) so one call's global/heap
/// side effects can't leak into the next.
pub struct EmulatorHarness {
    emu: Emulator,
    baseline_state: MachineState,
    baseline_pc: u64,
    baseline_process: ProcessBaseline,
    /// Address and byte length of the scratch buffer, once installed.
    scratch: Option<(u64, usize)>,
    lazy_memory_active: bool,
    last_call_args: Vec<u64>,
    /// See [`EmulatorHarness::last_run_unanswered`].
    last_unanswered: BTreeMap<String, u64>,
    /// See [`EmulatorHarness::last_failed_run_calls`].
    last_calls: Vec<ObservedCall>,
    last_calls_before_unanswered: usize,
    /// Writable, zero-initialized parts of the image (`.bss` and the like),
    /// capped at [`MAX_SEEDED_ZERO_INIT_BYTES`] bytes in all.
    zero_init: Vec<std::ops::Range<u64>>,
    /// The state whose bytes the current run put into `zero_init`, when it
    /// did. See [`EmulatorHarness::begin_run`].
    seeded: Option<crate::initial_state::InitialState>,
}

/// The most zero-initialized image bytes one run seeds. Bounds the per-run
/// cost; ranges past it keep their zeros.
const MAX_SEEDED_ZERO_INIT_BYTES: u64 = 256 * 1024;

/// The writable, zero-initialized byte ranges of `binary`'s image: the part
/// of a writable section past its file bytes (all of a `.bss`). Excluded:
/// a range another section with file bytes also covers, which is how an ELF
/// `.tbss` (a TLS template with no storage of its own) overlaps the data
/// behind it.
fn zero_init_ranges(binary: &LoadedBinary) -> Vec<std::ops::Range<u64>> {
    let sections = &binary.inner().sections;
    let file_backed: Vec<std::ops::Range<u64>> = sections
        .iter()
        .filter(|s| s.is_addressable() && s.file_size > 0 && s.virtual_size > 0)
        .map(|s| {
            s.virtual_address
                ..s.virtual_address
                    .saturating_add(s.file_size.min(s.virtual_size))
        })
        .collect();
    let mut out: Vec<std::ops::Range<u64>> = Vec::new();
    let mut budget = MAX_SEEDED_ZERO_INIT_BYTES;
    for s in sections {
        if !s.is_writable || s.virtual_size <= s.file_size || s.name.starts_with(".tbss") {
            continue;
        }
        let start = s.virtual_address.saturating_add(s.file_size);
        let end = s
            .virtual_address
            .saturating_add(s.virtual_size)
            .min(start.saturating_add(budget));
        if end <= start {
            continue;
        }
        if file_backed.iter().any(|f| f.start < end && start < f.end) {
            continue;
        }
        budget -= end - start;
        out.push(start..end);
    }
    out
}

fn collect_memory_access_audit(
    lazy_memory_active: bool,
    baseline_state: &MachineState,
    read_pages: &BTreeMap<u64, u64>,
    write_pages: &BTreeMap<u64, u64>,
) -> MemoryAccessAudit {
    let mut synthetic_unmapped_reads = Vec::new();
    let mut synthetic_unmapped_writes = Vec::new();
    let mut permission_violations = Vec::new();
    let mut synthetic_pages = BTreeSet::new();

    if baseline_state.enforce_page_faults {
        for (&page, &addr) in read_pages {
            match baseline_state.page_map.check_access(addr, AccessKind::Read) {
                Ok(()) => {}
                Err(PageFault::NotMapped { .. }) => {
                    synthetic_pages.insert(page);
                    if synthetic_unmapped_reads.len() < MAX_AUDIT_SAMPLES {
                        synthetic_unmapped_reads.push(addr);
                    }
                }
                Err(PageFault::Prot { .. }) => {
                    synthetic_pages.insert(page);
                    if permission_violations.len() < MAX_AUDIT_SAMPLES {
                        permission_violations.push(addr);
                    }
                }
            }
        }
        for (&page, &addr) in write_pages {
            match baseline_state
                .page_map
                .check_access(addr, AccessKind::Write)
            {
                Ok(()) => {}
                Err(PageFault::NotMapped { .. }) => {
                    synthetic_pages.insert(page);
                    if synthetic_unmapped_writes.len() < MAX_AUDIT_SAMPLES {
                        synthetic_unmapped_writes.push(addr);
                    }
                }
                Err(PageFault::Prot { .. }) => {
                    synthetic_pages.insert(page);
                    if permission_violations.len() < MAX_AUDIT_SAMPLES {
                        permission_violations.push(addr);
                    }
                }
            }
        }
    }

    MemoryAccessAudit {
        lazy_memory_active,
        synthetic_unmapped_reads,
        synthetic_unmapped_writes,
        permission_violations,
        total_synthetic_pages: synthetic_pages.len(),
    }
}

/// Every way a private-frame address left the function in this run.
///
/// Complete by construction: escapes decide whether excluding the frame is
/// justified, so they are never truncated to a sample size. The list is
/// bounded by the run itself (at most [`MAX_STUBBED_CALLS`] calls times the
/// argument registers, plus one entry per pointer-sized observable store).
fn collect_escaped_frame_pointers(
    returned: Option<u64>,
    calls: &[ObservedCall],
    observable_writes: &BTreeMap<u64, u8>,
    spec: &FrameExclusionSpec,
    ptr_size: u8,
    endian: Endianness,
) -> Vec<EscapedFramePointer> {
    let mut escaped: Vec<EscapedFramePointer> = spec
        .aliased_inputs
        .iter()
        .map(|&(slot, ptr)| EscapedFramePointer::AliasedInput { slot, ptr })
        .collect();
    if let Some(ret) = returned
        && spec.in_private_frame(ret)
    {
        escaped.push(EscapedFramePointer::Returned(ret));
    }
    for (call_index, call) in calls.iter().enumerate() {
        for &arg in &call.args {
            if spec.in_private_frame(arg) {
                escaped.push(EscapedFramePointer::PassedToCall {
                    call_index,
                    site: call.site,
                    ptr: arg,
                });
            }
        }
    }
    for (at, target) in stored_frame_pointers(observable_writes, spec, ptr_size, endian) {
        escaped.push(EscapedFramePointer::StoredExternally { at, target });
    }
    escaped
}

/// Whether excluding the private frame is justified given `escaped`, the
/// stack-pointer delta across the return, and stores straddling the frame
/// edge.
fn justify_frame_exclusion(
    escaped: &[EscapedFramePointer],
    sp_delta: Option<i64>,
    boundary_overlaps: &[(u64, u32)],
) -> FrameExclusionJustification {
    let mut unjustified_reasons = Vec::new();
    let mut needs_bounds = 0usize;
    for esc in escaped {
        match esc {
            EscapedFramePointer::Returned(ptr) => unjustified_reasons.push(format!(
                "function returned pointer {ptr:#x} inside its private frame"
            )),
            EscapedFramePointer::StoredExternally { at, target } => {
                unjustified_reasons.push(format!(
                    "function stored frame pointer {target:#x} to external address {at:#x}"
                ));
            }
            EscapedFramePointer::PassedToCall { .. } | EscapedFramePointer::AliasedInput { .. } => {
                needs_bounds += 1;
            }
        }
    }
    if let Some(delta) = sp_delta
        && delta != 0
    {
        unjustified_reasons.push(format!(
            "stack pointer shifted by {delta} bytes across return"
        ));
    }
    if let Some(&(at, size)) = boundary_overlaps.first() {
        unjustified_reasons.push(format!(
            "write at {at:#x} ({size} bytes) straddles the excluded frame boundary"
        ));
    }
    if !unjustified_reasons.is_empty() {
        FrameExclusionJustification::Unjustified {
            reasons: unjustified_reasons,
        }
    } else if needs_bounds > 0 {
        FrameExclusionJustification::RequiresObjectBounds {
            count: needs_bounds,
        }
    } else {
        FrameExclusionJustification::JustifiedPrivateFrame
    }
}

/// Decode a `ptr_size`-byte pointer at `addr` from `bytes`, when every byte of
/// it is present.
pub(crate) fn read_pointer(
    bytes: &BTreeMap<u64, u8>,
    addr: u64,
    ptr_size: u8,
    endian: Endianness,
) -> Option<u64> {
    let size = usize::from(ptr_size);
    if size != 4 && size != 8 {
        return None;
    }
    let mut raw = [0u8; 8];
    for (off, slot) in raw.iter_mut().take(size).enumerate() {
        *slot = *bytes.get(&addr.wrapping_add(off as u64))?;
    }
    Some(match (size, endian) {
        (8, Endianness::Little) => u64::from_le_bytes(raw),
        (8, Endianness::Big) => u64::from_be_bytes(raw),
        (4, Endianness::Little) => {
            u64::from(u32::from_le_bytes(raw[..4].try_into().expect("4 bytes")))
        }
        (_, _) => u64::from(u32::from_be_bytes(raw[..4].try_into().expect("4 bytes"))),
    })
}

/// Every `(at, target)` where `writes` holds a whole pointer at `at` whose
/// value lies in the private frame. Unaligned positions are scanned too: a
/// packed store still hands the address out.
fn stored_frame_pointers(
    writes: &BTreeMap<u64, u8>,
    spec: &FrameExclusionSpec,
    ptr_size: u8,
    endian: Endianness,
) -> Vec<(u64, u64)> {
    writes
        .keys()
        .filter_map(|&at| {
            let target = read_pointer(writes, at, ptr_size, endian)?;
            spec.in_private_frame(target).then_some((at, target))
        })
        .collect()
}

/// Stack pointer at the callee's entry for a call with `stack_args` stack
/// passed arguments, given the caller's baseline `sp`.
///
/// The return address sits at the new `sp`, the calling convention's own gap
/// (`shadow_space`: Win64's 32 bytes, zero elsewhere) above it, and the
/// stack-passed arguments above that. All of them have to live *below* the
/// baseline `sp`: that is where a real caller's outgoing area is, whereas the
/// memory at and above `sp` belongs to the entry frame (the auxv/argv tables
/// on Linux, the top of the mapped stack on Windows).
fn call_frame_sp(sp: u64, ptr_size: u64, shadow_space: u64, stack_args: u64) -> u64 {
    // Round the argument area up to 16 so the entry alignment survives.
    let arg_area = (stack_args * ptr_size).div_ceil(16) * 16;
    sp - arg_area - ptr_size - shadow_space
}

/// Stack pointer at the callee's entry for a link-register ABI (ARM/AArch64/
/// MIPS/PowerPC) where no return address is pushed on the stack, reserving
/// room below baseline `sp` for outgoing stack arguments (and any ABI base
/// offset such as MIPS o32's 16-byte home area).
fn link_reg_call_frame_sp(sp: u64, ptr_size: u64, base_offset: u64, stack_args: u64) -> u64 {
    let outgoing = base_offset.saturating_add(stack_args.saturating_mul(ptr_size));
    let frame = outgoing.div_ceil(16) * 16;
    sp.saturating_sub(frame)
}

fn encode_word(value: u64, ptr_size: u8, endian: Endianness) -> Vec<u8> {
    let size = usize::from(ptr_size).min(8);
    match endian {
        Endianness::Little => value.to_le_bytes()[..size].to_vec(),
        Endianness::Big => value.to_be_bytes()[8 - size..].to_vec(),
    }
}

/// Everything the emulator ran past with a value nothing answered, by name:
/// userops no environment handles, HLE stubs it does not implement, and
/// syscall numbers it does not know. Each ran as a no-op returning zero.
fn unanswered_counts(
    metrics: &fission_emulator::metrics::EmulatorMetrics,
) -> BTreeMap<String, u64> {
    let mut all = metrics.unhandled_userops.clone();
    for (name, count) in &metrics.hle_misses {
        *all.entry(format!("{name} (unimplemented HLE)"))
            .or_insert(0) += count;
    }
    for (number, count) in &metrics.unknown_syscalls {
        *all.entry(format!("syscall {number} (unknown)"))
            .or_insert(0) += count;
    }
    all
}

/// What `after` counts beyond `before`, by name.
fn unanswered_since(
    before: &BTreeMap<String, u64>,
    after: &BTreeMap<String, u64>,
) -> BTreeMap<String, u64> {
    after
        .iter()
        .filter_map(|(name, &count)| {
            let new = count.saturating_sub(before.get(name).copied().unwrap_or(0));
            (new > 0).then(|| (name.clone(), new))
        })
        .collect()
}

impl EmulatorHarness {
    /// Build a fully-loaded emulator for `binary_path`, mirroring
    /// `fission-cli`'s `sandbox` setup sequence exactly (format-aware image
    /// load, Sleigh frontend selection, `ArchInfo` derived from the
    /// binary's own language ID -- independent of any decompiler-side
    /// `CallingConvention` enum).
    pub fn build(binary_path: &Path, max_inst: Option<u64>) -> Result<Self> {
        let binary = LoadedBinary::from_file(binary_path)
            .with_context(|| format!("failed to read binary at {}", binary_path.display()))?;
        Self::from_binary(binary, max_inst)
    }

    /// [`EmulatorHarness::build`] for a binary already in memory: an
    /// embedder with no file path (the wasm module) loads the same image the
    /// same way.
    pub fn from_binary(binary: LoadedBinary, max_inst: Option<u64>) -> Result<Self> {
        let zero_init = zero_init_ranges(&binary);
        let mut state = MachineState::new();
        let mut linux_image = None;
        let mut pe_image = None;
        match binary.format.as_str() {
            "PE" => {
                pe_image = Some(fission_emulator::os::windows::loader::load_pe(
                    &mut state, &binary,
                )?);
            }
            "ELF" | "ELF32" | "ELF64" => {
                linux_image = Some(fission_emulator::os::linux::loader::load_elf(
                    &mut state, &binary,
                )?);
            }
            // A flat image (raw `--base`, Intel HEX, S-record, UF2) has no
            // loader of its own: its sections are the image, and there is no
            // operating system under it.
            fmt if fission_emulator::os::is_flat_image_format(fmt) => {
                fission_emulator::loader::map_binary_to_state(&mut state, &binary)?
            }
            fmt => bail!("unsupported binary format for emulator ground truth: {fmt}"),
        }

        let load_spec = binary
            .load_spec()
            .context("binary lacks a load_spec (can't select a Sleigh frontend)")?;
        let frontends =
            fission_sleigh::runtime::RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(
                load_spec,
            )
            .context("failed to create Sleigh frontend candidates")?;
        let sleigh = frontends
            .into_iter()
            .next()
            .context("no suitable Sleigh frontend found")?;

        let lang_id = load_spec.pair.language_id.as_str();
        let arch = ArchInfo::from_language_id(lang_id, Some(&binary))
            .with_context(|| format!("unsupported architecture: {lang_id}"))?;

        let os: Box<dyn OsEnvironment> = match binary.format.as_str() {
            "PE" => Box::new(WindowsEnv::new()),
            "ELF" | "ELF32" | "ELF64" => Box::new(LinuxEnv::new()),
            fmt if fission_emulator::os::is_flat_image_format(fmt) => {
                Box::new(fission_emulator::os::BareMetalEnv::new())
            }
            fmt => bail!("unsupported binary format for emulator ground truth: {fmt}"),
        };

        let mut emu = Emulator::new(state, binary, sleigh, arch, os)?.with_max_inst(max_inst);
        // A verification harness reports through its caller: guest console
        // writes must not land on this process's stdout, where a `--json`
        // report is the only thing that may be.
        emu.set_host_stdout_echo(false);

        if let Some(info) = linux_image {
            emu.apply_linux_image(info)?;
        }
        if let Some(info) = pe_image {
            emu.apply_windows_image(info)?;
        }

        emu.add_observer(Box::new(HarnessObserver { run: None }));

        // Ground truth never needs a host file the caller did not seed: a
        // harness starts with no host-file access (image load above has
        // already done any dynlink reads it was configured for). A caller
        // that wants them back says so through `set_host_files`.
        emu.vfs.host_files = fission_emulator::os::vfs::HostFiles::Deny;

        let baseline_state = emu.state.clone();
        let baseline_pc = emu.pc;
        let baseline_process = ProcessBaseline::capture(&emu);
        Ok(Self {
            emu,
            baseline_state,
            baseline_pc,
            baseline_process,
            scratch: None,
            lazy_memory_active: false,
            last_call_args: Vec::new(),
            last_unanswered: BTreeMap::new(),
            last_calls: Vec::new(),
            last_calls_before_unanswered: 0,
            zero_init,
            seeded: None,
        })
    }

    /// Set whether guest code may open host files it was not explicitly
    /// given. The harness starts at `Deny`. The policy is applied to the live
    /// VFS and to the stored baseline VFS, so it holds structurally across
    /// the per-call restore rather than relying on `restore_from` ignoring it.
    pub fn set_host_files(&mut self, policy: fission_emulator::os::vfs::HostFiles) {
        self.emu.vfs.host_files = policy;
        self.baseline_process.vfs.host_files = policy;
    }

    /// The live VFS's host-file policy.
    pub fn host_files(&self) -> fission_emulator::os::vfs::HostFiles {
        self.emu.vfs.host_files
    }

    /// Whether the guest's file system currently knows `path`. For tests of
    /// the host-file policy.
    pub fn guest_path_known(&self, path: &str) -> bool {
        self.emu.vfs.path_known(path)
    }

    /// Run the per-call process restore without a call (tests of what
    /// survives it).
    pub fn restore_process_baseline_for_test(&mut self) {
        self.baseline_process.restore(&mut self.emu);
    }

    /// Map a readable/writable scratch buffer and fill it, returning its
    /// address.
    ///
    /// Exists so a pointer parameter can be given something real to point at.
    /// Without it, a boundary-value sweep hands a function like `list_sum` the
    /// integers `0`, `1`, `-1`: every one but null faults the call outright,
    /// and null returns before the loop body runs. The function grounds on one
    /// sample of seven and none of its control flow is ever exercised, which
    /// is why this tier could not see a structuring bug.
    ///
    /// The buffer becomes part of the restored baseline, so its contents are
    /// identical for every call rather than carrying one sample's writes into
    /// the next. The caller is responsible for placing the same bytes at the
    /// same address in whatever evaluates the decompiled side -- the two
    /// memories only agree because both are told the same thing.
    pub fn install_scratch(&mut self, contents: &[u8]) -> Result<u64> {
        let ram = self.emu.state.ram_space();
        if let Some((addr, mapped_len)) = self.scratch
            && contents.len() <= mapped_len
        {
            if self
                .baseline_state
                .read_space_readonly(ram, addr, contents.len())
                .ok()
                .as_deref()
                == Some(contents)
            {
                return Ok(addr);
            }
            self.emu.state = self.baseline_state.clone();
            self.emu
                .state
                .write_space(ram, addr, contents)
                .context("failed to update the scratch buffer")?;
            self.baseline_state = self.emu.state.clone();
            return Ok(addr);
        }
        self.emu.state = self.baseline_state.clone();
        let len = contents.len().max(1) as u64;
        let addr = self
            .emu
            .state
            .page_map
            .mmap_anon(len, prot::READ | prot::WRITE);
        self.emu
            .state
            .write_space(ram, addr, contents)
            .context("failed to fill the scratch buffer")?;
        // Re-baseline so every later call sees the buffer, and sees it
        // unmodified.
        self.baseline_state = self.emu.state.clone();
        self.scratch = Some((addr, len as usize));
        Ok(addr)
    }

    /// Write `bytes` at `addr` into the restored baseline, so every later
    /// call starts with them there -- a global the caller wants to carry
    /// from one call to the next, say. The address must already be mapped
    /// (the image, or a buffer installed here).
    pub fn write_baseline(&mut self, addr: u64, bytes: &[u8]) -> Result<()> {
        if self.baseline_state.enforce_page_faults
            && (0..bytes.len() as u64).any(|offset| {
                self.baseline_state
                    .page_map
                    .check_access(
                        addr + offset,
                        fission_emulator::pcode::page_map::AccessKind::Read,
                    )
                    .is_err()
            })
        {
            bail!("{addr:#x}: not mapped in the baseline");
        }
        let ram = self.baseline_state.ram_space();
        // Bytes already there need no write, so read-only memory (a constant
        // table) can be passed back unchanged.
        if self
            .baseline_state
            .read_space_readonly(ram, addr, bytes.len())
            .ok()
            .as_deref()
            == Some(bytes)
        {
            return Ok(());
        }
        self.baseline_state
            .write_space(ram, addr, bytes)
            .context("failed to write the baseline")
    }

    /// Map a readable/writable block holding `contents`, point `register`
    /// at it, and make both part of the restored baseline. Returns the
    /// block's address.
    ///
    /// For a register the caller sets up and a function only reads memory
    /// through -- the thread pointer, whose block holds thread-local storage
    /// such as the stack protector's canary. Without it that register is 0
    /// at every call and the first such read faults.
    pub fn install_register_block(&mut self, register: &str, contents: &[u8]) -> Result<u64> {
        self.emu.state = self.baseline_state.clone();
        let len = contents.len().max(1) as u64;
        let addr = self
            .emu
            .state
            .page_map
            .mmap_anon(len, prot::READ | prot::WRITE);
        let ram = self.emu.state.ram_space();
        self.emu
            .state
            .write_space(ram, addr, contents)
            .context("failed to fill the register's block")?;
        self.emu
            .write_register_u64(register, addr)
            .with_context(|| format!("failed to point {register} at its block"))?;
        self.baseline_state = self.emu.state.clone();
        Ok(addr)
    }

    /// Read the machine registers a decompiled body might name, as they
    /// stand at the start of a call.
    ///
    /// A decompiled body routinely reads a register the function never wrote
    /// -- `rax`, `cf`, `rbp` -- because the value came from the caller. The
    /// interpreter has no such state and refuses, which is right in isolation
    /// but leaves those functions permanently uncheckable: measured on the
    /// corpus's own functions, undeclared reads are the second largest reason
    /// this tier says nothing, and roughly five in six of them are registers.
    ///
    /// So take the values from the machine and hand the interpreter the same
    /// ones -- the same trick as the scratch buffer, and sound for the same
    /// reason: the two sides agree because both were told what the *emulator*
    /// is about to do, not because either guessed.
    ///
    /// Call after [`Self::install_scratch`] and before [`Self::call`]; the
    /// values come from the restored baseline, which is what every call
    /// starts from.
    pub fn entry_registers(&mut self, names: &[String]) -> Vec<(String, i64)> {
        self.emu.state = self.baseline_state.clone();
        names
            .iter()
            .filter_map(|n| {
                self.emu
                    .read_register_u64(n)
                    .ok()
                    .map(|v| (n.clone(), v as i64))
            })
            .collect()
    }

    /// Call `address` with `args` (in declared-parameter order, restricted
    /// by the caller to `Bool`/`Int`-typed parameters -- see this crate's
    /// scope notes), and read back the real return value. Restores the
    /// post-image-setup baseline first, so this is safe to call repeatedly
    /// for a boundary-value sweep without one sample's side effects leaking
    /// into the next.
    pub fn call(&mut self, address: u64, args: &[u64]) -> Result<CallOutcome> {
        self.emu.clear_all_breakpoints();
        self.prepare_call(address, args)?;
        let outcome = self.emu.run_until_pc(SENTINEL_RET)?;
        self.finish_outcome(outcome)
    }

    /// Execute a call with an independently known fixed prototype.
    /// This is a machine-side primitive, not an equivalence judgment: the
    /// HIR interpreter and machine-derived signature evidence must also
    /// model the same typed values before ground truth can use it.
    pub fn call_typed(
        &mut self,
        address: u64,
        args: &[AbiValue],
        return_type: Option<AbiType>,
    ) -> Result<TypedCallOutcome> {
        self.call_typed_with_prefix(address, args, return_type, None)
    }

    /// Machine-side variadic call with an independently known fixed prefix.
    /// The unnamed tail must already have been promoted by the caller.
    pub fn call_typed_variadic(
        &mut self,
        address: u64,
        args: &[AbiValue],
        fixed_count: usize,
        return_type: Option<AbiType>,
    ) -> Result<TypedCallOutcome> {
        self.call_typed_with_prefix(address, args, return_type, Some(fixed_count))
    }

    fn call_typed_with_prefix(
        &mut self,
        address: u64,
        args: &[AbiValue],
        return_type: Option<AbiType>,
        fixed_count: Option<usize>,
    ) -> Result<TypedCallOutcome> {
        self.emu.clear_all_breakpoints();
        self.restore_baseline();
        let types: Vec<_> = args.iter().map(|arg| arg.ty).collect();
        let layout = match fixed_count {
            Some(count) => self.emu.typed_variadic_call_layout(&types, count)?.frame,
            None => self.emu.typed_call_layout(&types)?,
        };
        if let Some(ty) = return_type {
            self.emu.typed_call_layout(&[ty])?;
        }
        self.reserve_typed_stack(&layout)?;
        match fixed_count {
            Some(count) => self
                .emu
                .set_typed_variadic_call_frame(args, count, SENTINEL_RET)?,
            None => self.emu.set_typed_call_frame(args, SENTINEL_RET)?,
        }
        let outcome = self.run_typed_machine(address)?;
        match outcome {
            RunOutcome::Returned => Ok(TypedCallOutcome::Returned(
                return_type
                    .map(|ty| self.emu.read_typed_return(ty))
                    .transpose()?,
            )),
            outcome => Ok(TypedCallOutcome::Other(outcome)),
        }
    }

    /// Byte-exact machine-side call for a trusted fixed prototype. This also
    /// supports the SysV AMD64 wide vector carriers without truncation.
    pub fn call_typed_bytes(
        &mut self,
        address: u64,
        args: &[AbiBytes],
        return_type: Option<AbiType>,
    ) -> Result<TypedByteCallOutcome> {
        self.emu.clear_all_breakpoints();
        self.restore_baseline();
        let types: Vec<_> = args.iter().map(AbiBytes::ty).collect();
        let layout = self.emu.typed_byte_call_layout(&types)?;
        if let Some(ty) = return_type {
            self.emu.typed_byte_call_layout(&[ty])?;
        }
        self.reserve_typed_stack(&layout)?;
        self.emu.set_typed_byte_call_frame(args, SENTINEL_RET)?;
        match self.run_typed_machine(address)? {
            RunOutcome::Returned => Ok(TypedByteCallOutcome::Returned(
                return_type
                    .map(|ty| self.emu.read_typed_byte_return(ty))
                    .transpose()?,
            )),
            other => Ok(TypedByteCallOutcome::Other(other)),
        }
    }

    fn reserve_typed_stack(&mut self, layout: &TypedCallLayout) -> Result<()> {
        let sp_reg = self.emu.arch.sp_reg;
        let sp = self.emu.read_register_u64(sp_reg)?;
        let bias = layout.entry_sp_remainder();
        let entry = sp
            .checked_sub(layout.stack_bytes)
            .and_then(|top| top.checked_sub(bias))
            .context("typed call stack reservation underflow")?
            & !(layout.entry_sp_alignment - 1);
        self.emu.write_register_u64(sp_reg, entry + bias)
    }

    fn run_typed_machine(&mut self, address: u64) -> Result<RunOutcome> {
        // The typed harness constructs an ordinary ABI caller. Seed saved
        // SIMD slices so a callee clearing a previously zero register cannot
        // accidentally pass the preservation check.
        // The synthetic x86 return address is caller bookkeeping, not a
        // tree memory input. Capture its exact slot before the machine runs.
        let return_slot = if self.emu.arch.cc.return_addr_reg().is_none() {
            let sp = self.emu.read_register_u64(self.emu.arch.sp_reg)?;
            Some(
                sp..sp
                    .checked_add(u64::from(self.emu.arch.pointer_size))
                    .context("return slot wraps")?,
            )
        } else {
            None
        };
        if let Some(run) = self.harness_observer().run.as_mut() {
            if run.typed_reads.is_some() {
                run.typed_return_slot = return_slot;
            }
        }
        self.emu.seed_preserved_simd()?;
        let fp_entry = self.emu.snapshot_preserved_fp()?;
        self.emu.pc = address;
        let before = unanswered_counts(&self.emu.metrics);
        let unimplemented_before = self.emu.metrics.unimplemented_opcodes.clone();
        let outcome = self.emu.run_until_pc(SENTINEL_RET)?;
        let mut unanswered = unanswered_since(&before, &unanswered_counts(&self.emu.metrics));
        for (opcode, count) in unanswered_since(
            &unimplemented_before,
            &self.emu.metrics.unimplemented_opcodes,
        ) {
            unanswered.insert(format!("{opcode} (unimplemented p-code opcode)"), count);
        }
        if !unanswered.is_empty() {
            bail!("typed call reached unanswered guest operations: {unanswered:?}");
        }
        if matches!(outcome, RunOutcome::Returned) {
            let changed = fp_entry.changed(&self.emu.snapshot_preserved_fp()?)?;
            if !changed.is_empty() {
                bail!("typed ordinary call changed preserved FP/SIMD state: {changed:?}");
            }
        }
        Ok(outcome)
    }

    /// Read mapped bytes of the unseeded baseline for a bounded typed
    /// observation. Clear any seed left by an earlier independent run.
    pub(crate) fn typed_observation_image(
        &mut self,
        addresses: &BTreeSet<u64>,
    ) -> Result<Vec<(u64, u8)>> {
        self.restore_baseline();
        addresses
            .iter()
            .map(|&addr| {
                self.baseline_byte(addr)
                    .map(|byte| (addr, byte))
                    .with_context(|| {
                        format!("typed observation: unreadable initial byte {addr:#x}")
                    })
            })
            .collect()
    }

    /// Strict leaf-only machine-side observation. No stack-frame exclusion,
    /// calls, userops or syscalls are admitted by this initial memory tier.
    /// Any reported write outside the independent address set refuses the
    /// observation rather than silently ignoring a potential side effect.
    pub(crate) fn call_typed_observed_leaf(
        &mut self,
        address: u64,
        args: &[AbiValue],
        return_type: AbiType,
        addresses: &BTreeSet<u64>,
    ) -> Result<(TypedCallOutcome, BTreeSet<u64>, BTreeSet<u64>)> {
        self.observe_typed_leaf(
            address,
            addresses,
            |harness| harness.call_typed(address, args, Some(return_type)),
            |outcome| matches!(outcome, TypedCallOutcome::Returned(_)),
        )
    }

    pub(crate) fn call_typed_bytes_observed_leaf(
        &mut self,
        address: u64,
        args: &[AbiBytes],
        return_type: AbiType,
        addresses: &BTreeSet<u64>,
    ) -> Result<(TypedByteCallOutcome, BTreeSet<u64>, BTreeSet<u64>)> {
        self.observe_typed_leaf(
            address,
            addresses,
            |harness| harness.call_typed_bytes(address, args, Some(return_type)),
            |outcome| matches!(outcome, TypedByteCallOutcome::Returned(_)),
        )
    }

    fn observe_typed_leaf<T>(
        &mut self,
        address: u64,
        addresses: &BTreeSet<u64>,
        call: impl FnOnce(&mut Self) -> Result<T>,
        returned: impl FnOnce(&T) -> bool,
    ) -> Result<(T, BTreeSet<u64>, BTreeSet<u64>)> {
        let flow = crate::call_sites::call_sites(&self.emu.binary, address)?;
        anyhow::ensure!(
            flow.calls.is_empty() && flow.tail_jumps.is_empty() && !flow.instructions.is_empty(),
            "typed memory observation requires a decoded leaf function"
        );
        self.harness_observer().run = Some(ActiveRunObservers {
            below_entry: 0..0,
            frame_written: BTreeSet::new(),
            first_undefined_read: None,
            writes: Vec::new(),
            read_pages: BTreeMap::new(),
            typed_reads: Some(Vec::new()),
            typed_return_slot: None,
            seeded: Vec::new(),
            read_seeded: false,
        });
        self.emu
            .set_allowed_code_pcs(Some(Arc::new(flow.instructions)));
        let userops_before = self.emu.metrics.userops.clone();
        let syscalls_before = self.emu.metrics.syscalls.clone();
        let result = call(self);
        let observer = self.release_run().expect("typed leaf observer installed");
        let outcome = result?;
        anyhow::ensure!(
            unanswered_since(&userops_before, &self.emu.metrics.userops).is_empty()
                && self.emu.metrics.syscalls == syscalls_before,
            "typed memory observation refuses userops or syscalls"
        );
        let mut written = BTreeSet::new();
        let mut read = BTreeSet::new();
        if returned(&outcome) {
            if let Some(slot) = &observer.typed_return_slot {
                anyhow::ensure!(
                    !addresses.iter().any(|addr| slot.contains(addr)),
                    "typed observation ranges overlap synthetic return address"
                );
            }
            for (start, size) in observer.typed_reads.unwrap_or_default() {
                let end = start
                    .checked_add(u64::from(size))
                    .context("typed observed read wraps address space")?;
                // Only a complete access inside the exact synthetic slot is
                // exempt. Stack args/private spills are not silently excluded.
                if observer
                    .typed_return_slot
                    .as_ref()
                    .is_some_and(|slot| start >= slot.start && end <= slot.end)
                {
                    continue;
                }
                for addr in start..end {
                    anyhow::ensure!(
                        addresses.contains(&addr),
                        "typed memory observation: read outside declared ranges at {addr:#x}"
                    );
                    read.insert(addr);
                }
            }
            for (start, size) in observer.writes {
                let end = start
                    .checked_add(u64::from(size))
                    .context("typed observed write wraps address space")?;
                for addr in start..end {
                    anyhow::ensure!(
                        addresses.contains(&addr),
                        "typed memory observation: write outside declared ranges at {addr:#x}"
                    );
                    written.insert(addr);
                }
            }
        }
        Ok((outcome, written, read))
    }

    /// Read `len` bytes of RAM as the last [`Self::call`] left them -- the
    /// state a caller sees after the function returns, before the next call
    /// restores the baseline.
    pub fn read_memory(&mut self, addr: u64, len: usize) -> Result<Vec<u8>> {
        let ram = self.emu.state.ram_space();
        self.emu.state.read_space(ram, addr, len)
    }

    /// Read one byte of the restored baseline: the program image as every
    /// call starts from it. `None` where nothing is mapped.
    /// Whether the loaded image maps `addr`.
    pub fn in_image(&self, addr: u64) -> bool {
        self.baseline_byte(addr).is_some()
    }

    pub fn baseline_byte(&self, addr: u64) -> Option<u8> {
        if let Some(byte) = self.seeded_byte(addr) {
            return Some(byte);
        }
        // The raw space read zero-fills a page nothing mapped, which would
        // let a tree's stray load agree with machine code that never made it.
        if self.baseline_state.enforce_page_faults
            && self
                .baseline_state
                .page_map
                .check_access(addr, fission_emulator::pcode::page_map::AccessKind::Read)
                .is_err()
        {
            return None;
        }
        let ram = self.baseline_state.ram_space();
        self.baseline_state
            .read_space_readonly(ram, addr, 1)
            .ok()
            .and_then(|bytes| bytes.first().copied())
    }

    /// The byte the current run seeded at `addr` in zero-initialized image
    /// memory, if it did.
    pub fn seeded_byte(&self, addr: u64) -> Option<u8> {
        let state = self.seeded.as_ref()?;
        self.zero_init
            .iter()
            .any(|r| r.contains(&addr))
            .then(|| state.memory_byte(addr))
    }

    /// Whether the current run replaced the zeros of zero-initialized image
    /// memory with bytes of its initial state.
    pub fn seeded_zero_init(&self) -> bool {
        self.seeded.is_some()
    }

    /// Call `address` as [`Self::call`] does, but stop at every call
    /// instruction in `flow` instead of running the callee: record the
    /// argument registers, put `call_return(n)` in the return register and
    /// continue at the site's fall-through. A call mapped to `None` does not
    /// return and ends the run. A tail jump is a call whose return is this
    /// function's: it is recorded and stubbed the same way, then returns.
    ///
    /// Stubbing is what lets the decompiled body be compared at all: both
    /// sides see the same return values without either having to model the
    /// callee. This entry point stubs only the return value; see
    /// [`CallStub`] for one that also overwrites what a callee may.
    pub fn call_stubbed(
        &mut self,
        address: u64,
        args: &[u64],
        flow: &crate::call_sites::MachineFlow,
        call_return: &dyn Fn(usize) -> u64,
    ) -> Result<StubbedRun> {
        self.prepare_call(address, args)?;
        self.run_prepared(flow, &CallStub::returning(call_return))
    }

    /// Set up one run of `address` from `state`: the baseline image, with
    /// every unmapped byte, every general-purpose register and every argument
    /// slot taken from `state`. `args` are the raw slot words
    /// ([`crate::initial_state::InitialState::argument_word`]).
    ///
    /// The machine is left stopped at the function's first instruction, so
    /// the caller can read registers ([`Self::registers`]) before
    /// [`Self::run_prepared`] runs it.
    pub fn begin_run(
        &mut self,
        address: u64,
        args: &[u64],
        state: &crate::initial_state::InitialState,
    ) -> Result<()> {
        self.restore_baseline();
        let lazy = *state;
        self.emu.state.lazy_memory = Some(Arc::new(move |addr| lazy.memory_byte(addr)));
        self.lazy_memory_active = true;
        // A global the program has already written holds whatever it holds
        // when a function is called, not the zeros the loader left. Every
        // other run starts from those zeros, so the image's own bytes stay
        // exercised; the odd runs fill them from the state, which is what
        // lets a store wider than the machine's show: over a zero it
        // changes nothing the comparison could see.
        if state.run() % 2 == 1 && !self.zero_init.is_empty() {
            let ram = self.emu.state.ram_space();
            for range in self.zero_init.clone() {
                let bytes: Vec<u8> = range.clone().map(|a| state.memory_byte(a)).collect();
                self.emu.state.write_space(ram, range.start, &bytes)?;
            }
            self.seeded = Some(*state);
        }
        let sp = self.emu.arch.sp_reg;
        let pc = self.emu.arch.pc_reg;
        let link = self.emu.arch.cc.return_addr_reg();
        let gp: Vec<&'static str> = self.emu.arch.gp_regs.to_vec();
        for (index, name) in gp.iter().enumerate() {
            let fixed = [Some(sp), Some(pc), link]
                .iter()
                .flatten()
                .any(|reg| reg.eq_ignore_ascii_case(name));
            if !fixed {
                self.emu
                    .write_register_u64(name, state.register_word(index as u64))?;
            }
        }
        self.setup_call(address, args)
    }

    /// Set up a strict native-admissible run of `address` with `args`: NO
    /// `lazy_memory`, strict `PageMap` page-fault enforcement, and baseline
    /// registers unmodified outside the ABI argument slots.
    pub fn begin_native_run(&mut self, address: u64, args: &[u64]) -> Result<()> {
        self.restore_baseline();
        self.emu.state.lazy_memory = None;
        self.emu.state.enforce_page_faults = true;
        self.lazy_memory_active = false;
        self.setup_call(address, args)
    }

    /// Width of an argument slot: the target's pointer size, in bits.
    pub fn pointer_bits(&self) -> u32 {
        u32::from(self.emu.arch.pointer_size) * 8
    }

    /// The canonical frame address of the call [`Self::begin_run`] set up:
    /// the stack pointer before the call. A target that pushes its return
    /// address (x86) entered one word below it; one that keeps it in a link
    /// register entered at it.
    pub fn cfa(&mut self) -> Result<u64> {
        let sp = self.emu.read_register_u64(self.emu.arch.sp_reg)?;
        Ok(if self.emu.arch.cc.return_addr_reg().is_some() {
            sp
        } else {
            sp.wrapping_add(u64::from(self.emu.arch.pointer_size))
        })
    }

    /// The part of the frame below the entry stack pointer in the run
    /// [`Self::begin_run`] set up: what the function's own locals occupy, and
    /// what C leaves undefined until the function writes it.
    pub fn frame_below_entry(&mut self) -> Result<std::ops::Range<u64>> {
        let entry_sp = self.emu.read_register_u64(self.emu.arch.sp_reg)?;
        Ok(entry_sp.saturating_sub(FRAME_BELOW)..entry_sp)
    }

    /// ABI-derived private frame range for [`Self::begin_run`]. Covers locals
    /// below `entry_sp` and mandatory ABI home/shadow slots above `cfa` (e.g.
    /// 32B Win64 shadow space), excluding caller stack arguments. See
    /// [`Self::frame_exclusion_spec`] for full return-slot/alias exclusions.
    pub fn frame_range(&mut self) -> Result<std::ops::Range<u64>> {
        let entry_sp = self.emu.read_register_u64(self.emu.arch.sp_reg)?;
        let above = self.emu.arch.cc.stack_arg_offset(0);
        Ok(entry_sp.saturating_sub(FRAME_BELOW)..entry_sp.saturating_add(above))
    }

    /// Audited ABI exclusion specification for the call currently prepared on
    /// this harness.
    pub fn frame_exclusion_spec(&mut self) -> Result<FrameExclusionSpec> {
        let entry_sp = self.emu.read_register_u64(self.emu.arch.sp_reg)?;
        Ok(FrameExclusionSpec::from_abi(
            entry_sp,
            u64::from(self.emu.arch.pointer_size),
            self.emu.arch.cc.return_addr_reg().is_some(),
            self.emu.arch.cc.stack_arg_offset(0),
            self.emu.arch.cc.arg_regs().len(),
            &self.last_call_args,
        ))
    }

    /// The whole register file as it stands now: every byte of the register
    /// space from offset 0 to the end of the last register the language
    /// names. Flags, segment bases and vector registers included -- what an
    /// independent interpreter needs to start from exactly this state.
    pub fn register_file(&mut self) -> Result<Vec<u8>> {
        let space = self.emu.state.register_space();
        let end = self
            .emu
            .register_map
            .values()
            .filter(|(s, _, _)| *s == space)
            .map(|(_, offset, size)| offset + u64::from(*size))
            .max()
            .unwrap_or(0);
        self.emu.state.read_space_readonly(space, 0, end as usize)
    }

    /// Where register `name` sits in [`Self::register_file`]: its offset and
    /// size in bytes. `None` for a name the language does not define.
    pub fn register_location(&self, name: &str) -> Option<(u64, u32)> {
        let space = self.emu.state.register_space();
        self.emu
            .register_map
            .iter()
            .find(|(k, (s, _, _))| k.eq_ignore_ascii_case(name) && *s == space)
            .map(|(_, (_, offset, size))| (*offset, *size))
    }

    /// The target's general-purpose registers, in the order
    /// [`crate::initial_state::InitialState::register_word`] indexes them.
    pub fn general_registers(&self) -> Vec<&'static str> {
        self.emu.arch.gp_regs.to_vec()
    }

    /// The two registers a value of twice the register width returns in, as
    /// `[low word, high word]`: `Some` only on a 32-bit target whose ABI table
    /// names the pair. On a 64-bit target one register is the whole value.
    pub fn wide_return_registers(&self) -> Option<[&'static str; 2]> {
        if self.emu.arch.pointer_size != 4 {
            return None;
        }
        self.emu.arch.cc.wide_return_regs(self.emu.arch.endian)
    }

    /// The calling convention's return-value register.
    pub fn return_register(&self) -> &'static str {
        self.emu.arch.cc.return_reg()
    }

    /// The stack pointer and program counter registers.
    pub fn stack_and_pc_registers(&self) -> (&'static str, &'static str) {
        (self.emu.arch.sp_reg, self.emu.arch.pc_reg)
    }

    /// How many integer argument registers the calling convention has.
    pub fn argument_register_count(&self) -> usize {
        self.emu.arch.cc.arg_regs().len()
    }

    /// Registers as they stand now -- after [`Self::begin_run`], what the
    /// function finds at entry. Names the machine does not know are left out.
    pub fn registers(&mut self, names: &[String]) -> Vec<(String, i64)> {
        names
            .iter()
            .filter_map(|n| {
                self.emu
                    .read_register_u64(n)
                    .ok()
                    .map(|v| (n.clone(), v as i64))
            })
            .collect()
    }

    /// What a run from `state` finds at `addr` before anything writes it: the
    /// image where the image maps it, the state's own byte elsewhere -- what
    /// the machine's lazy memory fills an unmapped page with.
    pub fn initial_byte(&self, state: &crate::initial_state::InitialState, addr: u64) -> u8 {
        self.baseline_byte(addr)
            .unwrap_or_else(|| state.memory_byte(addr))
    }

    /// Run the call [`Self::prepare_call`] or [`Self::begin_run`] set up, as
    /// [`Self::call_stubbed`] describes.
    pub fn run_prepared(
        &mut self,
        flow: &crate::call_sites::MachineFlow,
        stub: &CallStub<'_>,
    ) -> Result<StubbedRun> {
        // The counters live on the emulator for its whole life; this run's
        // share is the difference. It is kept even when the run fails: a
        // fault the machine reached after a made-up value is not evidence
        // either.
        let before = unanswered_counts(&self.emu.metrics);
        let mut calls = Vec::new();
        let mut calls_before_unanswered: Option<usize> = None;
        let result = self.run_prepared_counting(
            flow,
            stub,
            &before,
            &mut calls,
            &mut calls_before_unanswered,
        );
        self.last_unanswered = unanswered_since(&before, &unanswered_counts(&self.emu.metrics));
        // A run that fails still made the calls it made, and the ones ahead of
        // the first made-up value are evidence the failure does not erase.
        self.last_calls_before_unanswered = calls_before_unanswered.unwrap_or(calls.len());
        self.last_calls = if result.is_err() { calls } else { Vec::new() };
        result.map(|mut run| {
            run.unanswered = self.last_unanswered.clone();
            run
        })
    }

    /// What the last [`Self::run_prepared`] ran past with a value nothing
    /// answered, whether or not the run finished.
    pub fn last_run_unanswered(&self) -> &BTreeMap<String, u64> {
        &self.last_unanswered
    }

    /// The calls the last [`Self::run_prepared`] made before it failed, and how
    /// many of them came before the first value nothing answered. Empty after
    /// a run that finished: [`StubbedRun`] carries them then.
    pub fn last_failed_run_calls(&self) -> (&[ObservedCall], usize) {
        (&self.last_calls, self.last_calls_before_unanswered)
    }

    fn run_prepared_counting(
        &mut self,
        flow: &crate::call_sites::MachineFlow,
        stub: &CallStub<'_>,
        unanswered_before: &BTreeMap<String, u64>,
        calls: &mut Vec<ObservedCall>,
        calls_before_unanswered: &mut Option<usize>,
    ) -> Result<StubbedRun> {
        let unanswered_total_before: u64 = unanswered_before.values().sum();
        let sp_reg = self.emu.arch.sp_reg;
        let pc_reg = self.emu.arch.pc_reg;
        let return_reg = self.emu.arch.cc.return_reg();
        let link_reg = self.emu.arch.cc.return_addr_reg();
        let arg_regs: Vec<&'static str> = self.emu.arch.cc.arg_regs().to_vec();
        let killed: Vec<&'static str> = self.emu.arch.cc.killed_by_call().to_vec();

        let entry_sp = self.emu.read_register_u64(sp_reg)?;
        let ptr_size_u8 = self.emu.arch.pointer_size;
        let endian = self.emu.arch.endian;
        let frame_spec = FrameExclusionSpec::from_abi(
            entry_sp,
            u64::from(ptr_size_u8),
            link_reg.is_some(),
            self.emu.arch.cc.stack_arg_offset(0),
            arg_regs.len(),
            &self.last_call_args,
        );

        let callee_saved_names: Vec<&'static str> = self
            .emu
            .arch
            .gp_regs
            .iter()
            .copied()
            .filter(|name| {
                let is_special = [Some(sp_reg), Some(pc_reg), Some(return_reg), link_reg]
                    .into_iter()
                    .flatten()
                    .any(|r| r.eq_ignore_ascii_case(name));
                let is_arg = arg_regs.iter().any(|r| r.eq_ignore_ascii_case(name));
                let is_killed = killed.iter().any(|r| r.eq_ignore_ascii_case(name));
                !is_special && !is_arg && !is_killed
            })
            .collect();
        let wide_regs = self.wide_return_registers();
        let high_at_entry = wide_regs.and_then(|[_, high]| self.emu.read_register_u64(high).ok());
        let entry_callee_saved: Vec<(&'static str, u64)> = callee_saved_names
            .iter()
            .filter_map(|&name| self.emu.read_register_u64(name).ok().map(|val| (name, val)))
            .collect();

        // Use the same ABI-owned FP/SIMD preservation masks as the typed
        // harness, without modifying the caller's actual initial state.
        let entry_fp = self.emu.snapshot_preserved_fp_if_supported()?;

        let below_entry = frame_spec.private_below.clone();
        let instructions_arc = Arc::new(flow.instructions.clone());
        {
            self.harness_observer().run = Some(ActiveRunObservers {
                below_entry: below_entry.clone(),
                frame_written: BTreeSet::new(),
                first_undefined_read: None,
                writes: Vec::new(),
                read_pages: BTreeMap::new(),
                typed_reads: None,
                typed_return_slot: None,
                seeded: if self.seeded.is_some() {
                    self.zero_init.clone()
                } else {
                    Vec::new()
                },
                read_seeded: false,
            });
        }
        self.emu.set_allowed_code_pcs(
            (!instructions_arc.is_empty()).then(|| Arc::clone(&instructions_arc)),
        );

        let desired_breakpoints: BTreeSet<u64> =
            flow.calls.keys().chain(&flow.tail_jumps).copied().collect();
        let breakpoints_match = self
            .emu
            .breakpoints()
            .eq(desired_breakpoints.iter().copied());
        if !breakpoints_match {
            self.emu.clear_all_breakpoints();
            for site in desired_breakpoints {
                self.emu.set_breakpoint(site);
            }
        }

        let end = loop {
            // The emulator does not stop at a breakpoint on the PC it starts
            // from -- a debugger has to be able to continue past one -- so a
            // site at the entry, or one right after the previous stub's
            // fall-through, is handled before resuming rather than run.
            let pc = self.emu.pc;
            if pc == SENTINEL_RET {
                break StubbedEnd::Returned(self.emu.read_register_u64(return_reg)?);
            }
            if !instructions_arc.is_empty() && !instructions_arc.contains(&pc) {
                break StubbedEnd::LeftDecodedCode(pc);
            }
            let is_call = flow.calls.contains_key(&pc);
            if is_call || flow.tail_jumps.contains(&pc) {
                if calls.len() >= MAX_STUBBED_CALLS {
                    break StubbedEnd::Other(CallOutcome::HitBudget);
                }
                let args = arg_regs
                    .iter()
                    .map(|reg| self.emu.read_register_u64(reg))
                    .collect::<Result<Vec<_>>>()?;
                let n = calls.len();
                // The arguments above were read from the machine; whether a
                // made-up value could already have reached them is known
                // here and nowhere else.
                if calls_before_unanswered.is_none()
                    && unanswered_counts(&self.emu.metrics).values().sum::<u64>()
                        > unanswered_total_before
                {
                    *calls_before_unanswered = Some(n);
                }
                let writes = (stub.writes)(n, &args);
                calls.push(ObservedCall { site: pc, args });
                if is_call && flow.calls[&pc].is_none() {
                    break StubbedEnd::NoReturnCall(pc);
                }
                // What the callee may do: write the memory the stub says,
                // leave anything in the registers a call kills, and return.
                // Written straight into the state, these are not stores the
                // function made.
                let ram = self.emu.state.ram_space();
                let mut wrote_frame_addrs = Vec::new();
                for (addr, byte) in writes {
                    if self.emu.state.write_space(ram, addr, &[byte]).is_ok()
                        && below_entry.contains(&addr)
                    {
                        wrote_frame_addrs.push(addr);
                    }
                }
                if !wrote_frame_addrs.is_empty()
                    && let Some(run) = self.harness_observer().run.as_mut()
                {
                    run.frame_written.extend(wrote_frame_addrs);
                }
                if let Some(clobber) = stub.clobber {
                    for (index, reg) in killed.iter().enumerate() {
                        let _ = self.emu.write_register_u64(reg, clobber(n, index));
                    }
                }
                self.emu.write_register_u64(return_reg, (stub.result)(n))?;
                if is_call {
                    self.emu.pc = flow.calls[&pc].expect("checked above");
                } else {
                    // Return to this function's caller, as the callee would.
                    self.emu.simulate_return_for("")?;
                }
                continue;
            }
            let outcome = match self.emu.run_until_pc(SENTINEL_RET) {
                Ok(outcome) => outcome,
                Err(err) => {
                    self.release_run();
                    return Err(err);
                }
            };
            // Stray-PC defence: the emulator's allowlist
            // (`set_allowed_code_pcs`, checked by the run loop before every
            // block, covered by `allowed_code_pcs_halts_before_executing_stray_pc`)
            // halts at the first address outside the function, and the check
            // below names it. The allowlist is armed by this very function
            // from the same `instructions` set. (A per-block observer check
            // used to repeat the allowlist's test; every block goes through
            // the run loop since the JIT is gone, so it could not fire first.)
            if !instructions_arc.is_empty()
                && self.emu.pc != SENTINEL_RET
                && !instructions_arc.contains(&self.emu.pc)
            {
                break StubbedEnd::LeftDecodedCode(self.emu.pc);
            }
            match outcome {
                RunOutcome::HitBreakpoint(_) => continue,
                RunOutcome::Returned => {
                    break StubbedEnd::Returned(self.emu.read_register_u64(return_reg)?);
                }
                other => break StubbedEnd::Other(self.finish_outcome(other)?),
            }
        };
        let obs = self.release_run();

        let (sp_delta, clobbered_callee_saved) = if matches!(end, StubbedEnd::Returned(_)) {
            let expected_sp = frame_spec.cfa;
            let delta = self
                .emu
                .read_register_u64(sp_reg)
                .ok()
                .map(|exit_sp| exit_sp.wrapping_sub(expected_sp) as i64);
            let mut clobbered = Vec::new();
            for (name, before) in &entry_callee_saved {
                if let Ok(after) = self.emu.read_register_u64(name)
                    && after != *before
                {
                    clobbered.push((*name).to_string());
                }
            }
            if let Some(before) = entry_fp {
                let after = self.emu.snapshot_preserved_fp()?;
                clobbered.extend(before.changed(&after)?.into_iter().map(str::to_string));
            }
            (delta, clobbered)
        } else {
            (None, Vec::new())
        };

        let ram = self.emu.state.ram_space();
        let obs = obs.expect("active observer state installed");
        let collect_written_values =
            matches!(end, StubbedEnd::Returned(_) | StubbedEnd::NoReturnCall(_));

        let mut all_written_addrs = BTreeSet::new();
        let mut written = BTreeSet::new();
        let mut boundary_overlaps = Vec::new();
        let mut caller_stack_addrs = BTreeSet::new();
        let mut excluded_addrs = BTreeSet::new();
        let mut write_pages: BTreeMap<u64, u64> = BTreeMap::new();
        let mut last_logged_page: Option<u64> = None;

        for &(addr, size) in &obs.writes {
            if size == 0 {
                continue;
            }
            let first_page = addr & !0xfff;
            let last_page = addr.saturating_add(u64::from(size) - 1) & !0xfff;
            if first_page != last_page || Some(first_page) != last_logged_page {
                let mut page = first_page;
                loop {
                    let sample = if page == first_page { addr } else { page };
                    write_pages.entry(page).or_insert(sample);
                    if page >= last_page {
                        break;
                    }
                    page = page.saturating_add(4096);
                }
                last_logged_page = Some(last_page);
            }

            if !collect_written_values {
                continue;
            }

            let mut any_excluded = false;
            let mut any_observable = false;
            for i in 0..u64::from(size) {
                let at = addr.wrapping_add(i);
                all_written_addrs.insert(at);
                if frame_spec.is_excluded(at) {
                    any_excluded = true;
                } else {
                    any_observable = true;
                }
            }
            let overlaps = any_excluded && any_observable;
            if overlaps && boundary_overlaps.len() < MAX_AUDIT_SAMPLES {
                boundary_overlaps.push((addr, size));
            }
            for i in 0..u64::from(size) {
                let at = addr.wrapping_add(i);
                if !overlaps && frame_spec.is_excluded(at) {
                    excluded_addrs.insert(at);
                } else {
                    written.insert(at);
                    if frame_spec.is_caller_stack(at)
                        && caller_stack_addrs.len() < MAX_AUDIT_SAMPLES
                    {
                        caller_stack_addrs.insert(at);
                    }
                }
            }
        }

        let (all_writes, writes) = if collect_written_values {
            read_written_spans(&mut self.emu.state, ram, &all_written_addrs, &written)
        } else {
            (BTreeMap::new(), BTreeMap::new())
        };

        let undefined_frame_read = obs.first_undefined_read;

        let returned = match end {
            StubbedEnd::Returned(ret) => Some(ret),
            _ => None,
        };
        let escaped_frame_pointers = collect_escaped_frame_pointers(
            returned,
            &calls,
            &writes,
            &frame_spec,
            ptr_size_u8,
            endian,
        );
        let justification =
            justify_frame_exclusion(&escaped_frame_pointers, sp_delta, &boundary_overlaps);

        let aliased_input_addrs: Vec<u64> = frame_spec
            .aliased_inputs
            .iter()
            .map(|&(_, ptr)| ptr)
            .collect();
        let frame_audit = FrameExclusionAudit {
            spec: frame_spec,
            endian,
            excluded_write_bytes: excluded_addrs.len(),
            caller_stack_write_addrs: caller_stack_addrs.into_iter().collect(),
            aliased_input_addrs,
            escaped_frame_pointers,
            boundary_overlaps,
            sp_delta,
            clobbered_callee_saved,
            justification,
        };

        let memory_audit = collect_memory_access_audit(
            self.lazy_memory_active,
            &self.baseline_state,
            &obs.read_pages,
            &write_pages,
        );

        let return_pair = match (&end, wide_regs, high_at_entry) {
            (StubbedEnd::Returned(_), Some([low, high]), Some(high_at_entry)) => {
                match (
                    self.emu.read_register_u64(low),
                    self.emu.read_register_u64(high),
                ) {
                    (Ok(low), Ok(high)) => Some(ReturnPair {
                        low,
                        high,
                        high_at_entry,
                    }),
                    _ => None,
                }
            }
            _ => None,
        };

        let calls = std::mem::take(calls);
        let calls_before_unanswered = calls_before_unanswered.unwrap_or(calls.len());
        Ok(StubbedRun {
            end,
            calls,
            writes,
            all_writes,
            undefined_frame_read,
            unanswered: BTreeMap::new(),
            calls_before_unanswered,
            exit_code: self.emu.exit_code,
            exit_signal: self.emu.exit_signal,
            frame_audit,
            memory_audit,
            return_pair,
            read_seeded_zero_init: obs.read_seeded,
        })
    }

    /// Undo what [`Self::run_prepared`] armed for one run without flushing the block cache.
    fn release_run(&mut self) -> Option<ActiveRunObservers> {
        self.emu.set_allowed_code_pcs(None);
        self.harness_observer().run.take()
    }

    /// The observer [`Self::build`] installed.
    fn harness_observer(&mut self) -> &mut HarnessObserver {
        self.emu
            .observers_mut()
            .iter_mut()
            .find_map(|o| o.as_any_mut()?.downcast_mut::<HarnessObserver>())
            .expect("EmulatorHarness::build installs a HarnessObserver")
    }

    fn finish_outcome(&mut self, outcome: RunOutcome) -> Result<CallOutcome> {
        match outcome {
            RunOutcome::Returned => {
                let reg = self.emu.arch.cc.return_reg();
                Ok(CallOutcome::Returned(self.emu.read_register_u64(reg)?))
            }
            RunOutcome::HitBudget => Ok(CallOutcome::HitBudget),
            RunOutcome::ProcessExited => Ok(CallOutcome::ProcessExited),
            other => Ok(CallOutcome::Other(other)),
        }
    }

    /// Restore the baseline and set up a call of `address` with `args`,
    /// stopped at its first instruction.
    fn prepare_call(&mut self, address: u64, args: &[u64]) -> Result<()> {
        self.restore_baseline();
        self.setup_call(address, args)
    }

    /// Restore the baseline -- a called function can mutate globals/heap.
    fn restore_baseline(&mut self) {
        self.emu.state = self.baseline_state.clone();
        self.emu.pc = self.baseline_pc;
        // The cache is kept across calls so repeated runs stay hot, but a run
        // that wrote to an executable page invalidated blocks and may have
        // compiled new ones from the patched bytes. Restoring the image
        // reverts the bytes, not those blocks, so drop the blocks on every
        // page the run wrote to (and only those: the rest stay hot).
        self.emu.block_cache.drop_blocks_on_written_pages();
        // The instruction budget is per call. The count lives on the
        // emulator, not in the restored state, so without this every call
        // spent what the earlier ones left and a batch ran out partway.
        self.emu.inst_count = 0;
        self.emu.exit_code = None;
        self.emu.exit_signal = None;
        self.emu.halt_requested = false;
        // What a run changed outside the machine state: the time-stamp
        // counter's read count, the heap cursor, the TLS bases, signals, the
        // file system... Kept, a second call of a function that reads any of
        // them saw what the first left.
        self.baseline_process.restore(&mut self.emu);
        self.lazy_memory_active = false;
        self.seeded = None;
        self.last_call_args.clear();
    }

    /// Set up a call of `address` with `args` on the current state, stopped
    /// at its first instruction.
    fn setup_call(&mut self, address: u64, args: &[u64]) -> Result<()> {
        self.last_call_args = args.to_vec();
        // Set up the call like a real `call`/`bl`: write the sentinel
        // return address to the link register (ARM/MIPS/PPC) or push it on
        // the stack (x86) -- exactly what `simulate_return()` already
        // expects to read back when the callee's own `ret` executes.
        let sp_reg = self.emu.arch.sp_reg;
        let ptr_size_u8 = self.emu.arch.pointer_size;
        let ptr_size = u64::from(ptr_size_u8);
        let endian = self.emu.arch.endian;
        let sp = self.emu.read_register_u64(sp_reg)?;
        let arg_regs: Vec<&'static str> = self.emu.arch.cc.arg_regs().to_vec();
        let stack_args = (args.len().saturating_sub(arg_regs.len())) as u64;

        self.emu.pc = address;
        if let Some(lr) = self.emu.arch.cc.return_addr_reg() {
            // The callee returns to the link plus the ABI's offset
            // (MicroBlaze `rtsd r15, 8`).
            let link = SENTINEL_RET.wrapping_sub(self.emu.arch.cc.return_addr_offset());
            self.emu.write_register_u64(lr, link)?;
            let base_offset = self.emu.arch.cc.stack_arg_offset(0);
            let new_sp = link_reg_call_frame_sp(sp, ptr_size, base_offset, stack_args);
            if new_sp != sp {
                self.emu.write_register_u64(sp_reg, new_sp)?;
            }
        } else {
            // `stack_arg_offset(0) - ptr_size` is the CC's own required gap
            // between the return address and the first stack-passed arg --
            // on Win64 that's the mandatory 32-byte "shadow space" the
            // callee's prologue spills its register args into (`stack_
            // arg_offset(0) == 0x28`: 8-byte return address + 0x20 shadow
            // space); SysV64/cdecl have no such gap (`stack_arg_offset(0)
            // == ptr_size`, so this is 0). Without reserving it, a callee
            // that spills its register args to their stack home slots (as
            // `clamp`'s real prologue does) corrupts whatever memory
            // happens to sit above our minimal stack frame.
            let shadow_space = self
                .emu
                .arch
                .cc
                .stack_arg_offset(0)
                .saturating_sub(ptr_size);
            let new_sp = call_frame_sp(sp, ptr_size, shadow_space, stack_args);
            let ram = self.emu.state.ram_space();
            let bytes = encode_word(SENTINEL_RET, ptr_size_u8, endian);
            self.emu.state.write_space(ram, new_sp, &bytes)?;
            self.emu.write_register_u64(sp_reg, new_sp)?;
        }

        // Inject args via the calling convention's arg registers/stack
        // slots -- mirrors `read_arg`'s logic in reverse.
        for (i, &value) in args.iter().enumerate() {
            if i < arg_regs.len() {
                self.emu.write_register_u64(arg_regs[i], value)?;
            } else {
                let n = i - arg_regs.len();
                let stack_off = self.emu.arch.cc.stack_arg_offset(n);
                let sp = self.emu.read_register_u64(sp_reg)?;
                let ram = self.emu.state.ram_space();
                let bytes = encode_word(value, ptr_size_u8, endian);
                self.emu.state.write_space(ram, sp + stack_off, &bytes)?;
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CallOutcome, EmulatorHarness, EscapedFramePointer, FrameExclusionJustification,
        FrameExclusionSpec, MAX_AUDIT_SAMPLES, ObservedCall, SENTINEL_RET, call_frame_sp,
        collect_escaped_frame_pointers, encode_word, justify_frame_exclusion,
        link_reg_call_frame_sp, read_pointer, read_written_spans,
    };
    use fission_emulator::arch::Endianness;
    use fission_emulator::arch::typed_abi::{AbiType, AbiValue};
    use fission_emulator::os::vfs::HostFiles;
    use std::collections::BTreeMap;

    /// Where the callee finds stack argument `n`, as `call` writes it:
    /// `new_sp + stack_arg_offset(n)` with `stack_arg_offset(n) = ptr + shadow
    /// + n * ptr` (SysV/cdecl have `shadow == 0`, Win64 has 32).
    fn arg_slot(new_sp: u64, ptr: u64, shadow: u64, n: u64) -> u64 {
        new_sp + ptr + shadow + n * ptr
    }

    /// A run of written bytes that crosses into a page the guest cannot read
    /// must still report the bytes on the readable side: the span is split at
    /// the page boundary so one unreadable page does not drop its neighbour.
    #[test]
    fn written_span_crossing_into_an_unreadable_page_keeps_the_readable_part() {
        use fission_emulator::pcode::page_map::prot;
        use fission_emulator::pcode::state::MachineState;
        use std::collections::BTreeSet;

        let mut state = MachineState::new();
        let ram = state.ram_space();
        state.page_map.map_region(0x10000, 0x1000, prot::RW, true);
        state
            .write_space(ram, 0x10ff8, &[0xaa; 8])
            .expect("write the mapped page");
        state.enforce_page_faults = true;

        let written: BTreeSet<u64> = (0x10ff8..0x11008).collect();
        let (all, observable) = read_written_spans(&mut state, ram, &written, &written);
        let readable: Vec<u64> = (0x10ff8..0x11000).collect();
        assert_eq!(all.keys().copied().collect::<Vec<_>>(), readable);
        assert_eq!(observable.len(), readable.len());
        assert!(all.values().all(|b| *b == 0xaa));
    }

    #[test]
    fn stack_arguments_live_below_the_baseline_sp() {
        for (ptr, shadow) in [(8u64, 0u64), (8, 32), (4, 0)] {
            for stack_args in [0u64, 1, 2, 5, 9] {
                let sp = 0x7fff_ffff_e000u64;
                let new_sp = call_frame_sp(sp, ptr, shadow, stack_args);
                for n in 0..stack_args {
                    let slot = arg_slot(new_sp, ptr, shadow, n);
                    assert!(
                        slot + ptr <= sp,
                        "ptr {ptr} shadow {shadow}: argument {n} of {stack_args} at {slot:#x} reaches the baseline sp {sp:#x}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_entry_stack_pointer_keeps_its_abi_alignment() {
        // At function entry (return address just pushed) `sp + ptr` is 16-byte
        // aligned on SysV and Win64, whatever the number of stack arguments.
        for (ptr, shadow) in [(8u64, 0u64), (8, 32)] {
            for stack_args in 0..12u64 {
                let new_sp = call_frame_sp(0x7fff_ffff_e000, ptr, shadow, stack_args);
                assert_eq!(
                    (new_sp + ptr) % 16,
                    0,
                    "ptr {ptr} shadow {shadow} stack_args {stack_args}"
                );
            }
        }
    }

    #[test]
    fn a_call_without_stack_arguments_is_unchanged() {
        assert_eq!(call_frame_sp(0x1000, 8, 0, 0), 0x1000 - 8);
        assert_eq!(call_frame_sp(0x1000, 8, 32, 0), 0x1000 - 8 - 32);
    }

    #[test]
    fn link_register_stack_args_reserve_aligned_frame_below_baseline_sp() {
        let sp = 0x7fff_ffff_e000u64;
        for (ptr, base) in [(8u64, 0u64), (4, 0), (4, 0x10), (4, 0x08)] {
            for stack_args in 1..=6u64 {
                let new_sp = link_reg_call_frame_sp(sp, ptr, base, stack_args);
                assert_eq!(new_sp % 16, 0);
                for n in 0..stack_args {
                    let slot = new_sp + base + n * ptr;
                    assert!(
                        slot + ptr <= sp,
                        "ptr={ptr} base={base:#x} arg {n}: {slot:#x} reaches {sp:#x}"
                    );
                }
            }
        }
    }

    #[test]
    fn encode_word_respects_endianness_and_pointer_width() {
        assert_eq!(
            encode_word(0x1234_5678, 4, Endianness::Little),
            vec![0x78, 0x56, 0x34, 0x12]
        );
        assert_eq!(
            encode_word(0x1234_5678, 4, Endianness::Big),
            vec![0x12, 0x34, 0x56, 0x78]
        );
        assert_eq!(
            encode_word(0x0102_0304_0506_0708, 8, Endianness::Big),
            vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]
        );
    }

    /// The time-stamp counter is the emulator's own state, not the machine
    /// state's: `rdtsc` reads `instructions * 4 + reads so far`. Each call
    /// starts from the baseline, so two calls of `rdtsc; ret` return the
    /// same count; a read count kept from the first call made the second
    /// one return one more.
    #[test]
    fn a_call_does_not_see_the_time_stamp_reads_of_the_call_before() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/testdata/ground_truth_fixture.elf"
        );
        let mut harness = EmulatorHarness::build(std::path::Path::new(path), Some(1000))
            .expect("build harness from fixture");
        // sum_bytes, rewritten in the baseline as `rdtsc; ret` (its page
        // made writable for the patch, then read/execute again).
        use fission_emulator::pcode::page_map::prot;
        let function = 0x201470;
        let page = function & !0xfff;
        let map = &mut harness.baseline_state.page_map;
        map.mprotect(page, 0x1000, prot::READ | prot::WRITE | prot::EXEC);
        harness
            .write_baseline(function, &[0x0f, 0x31, 0xc3])
            .expect("patch the baseline");
        let map = &mut harness.baseline_state.page_map;
        map.mprotect(page, 0x1000, prot::READ | prot::EXEC);
        let first = harness.call(function, &[]).expect("first call");
        let second = harness.call(function, &[]).expect("second call");
        let (CallOutcome::Returned(first), CallOutcome::Returned(second)) = (&first, &second)
        else {
            panic!("both calls return: {first:?}, {second:?}");
        };
        assert_eq!(first, second);
    }

    #[test]
    fn install_scratch_expands_or_rewrites_when_buffer_grows() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../fission-emulator/testdata/win_x64_write.exe"
        );
        let mut harness = EmulatorHarness::build(std::path::Path::new(path), Some(1000))
            .expect("build harness from fixture");
        let small = vec![0xAAu8; 128];
        let addr_small = harness.install_scratch(&small).expect("install 128B");
        assert_eq!(harness.baseline_byte(addr_small + 127), Some(0xAA));

        let large = vec![0x55u8; 512];
        let addr_large = harness.install_scratch(&large).expect("install 512B");
        assert_eq!(harness.baseline_byte(addr_large + 511), Some(0x55));
    }

    #[test]
    fn frame_exclusion_spec_respects_abi_boundaries_and_aliases() {
        let entry_sp = 0x7fff_0000_u64;
        // SysV64: 8B return address at [entry_sp..entry_sp+8), 0 shadow space,
        // arg6 at [entry_sp+8..entry_sp+16).
        let sysv = FrameExclusionSpec::from_abi(entry_sp, 8, false, 8, 6, &[1, 2, 3, 4, 5, 6, 7]);
        assert!(sysv.is_excluded(entry_sp - 4));
        assert!(!sysv.is_excluded(entry_sp));
        assert!(!sysv.is_excluded(entry_sp + 4));
        assert!(!sysv.is_excluded(entry_sp + 8));
        assert!(!sysv.is_excluded(entry_sp + 16));
        assert!(sysv.is_caller_stack(entry_sp + 16));
        assert!(sysv.is_caller_stack(entry_sp));

        // Win64: 8B return address at [entry_sp..entry_sp+8), 32B shadow space at
        // [entry_sp+8..entry_sp+0x28), stack arg at [entry_sp+0x28..entry_sp+0x30).
        let win64 = FrameExclusionSpec::from_abi(entry_sp, 8, false, 0x28, 4, &[1, 2, 3, 4, 5]);
        assert!(win64.is_excluded(entry_sp - 16));
        assert!(!win64.is_excluded(entry_sp));
        assert!(win64.is_excluded(entry_sp + 8));
        assert!(win64.is_excluded(entry_sp + 0x20));
        assert!(!win64.is_excluded(entry_sp + 0x28));
        assert!(!win64.is_caller_stack(entry_sp + 8));
        assert!(win64.is_caller_stack(entry_sp + 0x28));

        // An input pointer into the private frame is recorded, not given a
        // guessed observable window: the ground-truth check bounds it by a
        // known object or reports it unbounded.
        let alias_ptr = entry_sp - 0x200;
        let aliased = FrameExclusionSpec::from_abi(entry_sp, 8, false, 8, 6, &[7, alias_ptr]);
        assert!(aliased.in_private_frame(alias_ptr));
        assert_eq!(aliased.aliased_inputs, vec![(1, alias_ptr)]);
        assert!(aliased.is_excluded(alias_ptr + 0x100));
        assert!(aliased.is_excluded(entry_sp - 4));
    }

    fn sysv_spec() -> FrameExclusionSpec {
        FrameExclusionSpec::from_abi(0x7fff_0000, 8, false, 8, 6, &[])
    }

    #[test]
    fn escape_collection_is_not_truncated_by_the_audit_sample_cap() {
        let spec = sysv_spec();
        let frame_ptr = spec.entry_sp - 0x80;
        let calls: Vec<ObservedCall> = (0..(MAX_AUDIT_SAMPLES as u64 + 4))
            .map(|n| ObservedCall {
                site: 0x1000 + n,
                args: vec![frame_ptr],
            })
            .collect();
        let global = 0x60_0000_u64;
        let writes: BTreeMap<u64, u8> = frame_ptr
            .to_le_bytes()
            .iter()
            .enumerate()
            .map(|(i, b)| (global + i as u64, *b))
            .collect();
        let escaped =
            collect_escaped_frame_pointers(None, &calls, &writes, &spec, 8, Endianness::Little);
        assert_eq!(
            escaped
                .iter()
                .filter(|e| matches!(e, EscapedFramePointer::PassedToCall { .. }))
                .count(),
            calls.len()
        );
        assert!(escaped.contains(&EscapedFramePointer::StoredExternally {
            at: global,
            target: frame_ptr
        }));
        assert!(matches!(
            justify_frame_exclusion(&escaped, Some(0), &[]),
            FrameExclusionJustification::Unjustified { .. }
        ));
    }

    #[test]
    fn callee_and_input_escapes_require_object_bounds() {
        let spec = FrameExclusionSpec::from_abi(0x7fff_0000, 8, false, 8, 6, &[0x7fff_0000 - 0x40]);
        let calls = vec![ObservedCall {
            site: 0x1000,
            args: vec![0x7fff_0000 - 0x80],
        }];
        let escaped = collect_escaped_frame_pointers(
            Some(1),
            &calls,
            &BTreeMap::new(),
            &spec,
            8,
            Endianness::Little,
        );
        assert_eq!(escaped.len(), 2);
        assert_eq!(
            justify_frame_exclusion(&escaped, Some(0), &[]),
            FrameExclusionJustification::RequiresObjectBounds { count: 2 }
        );
        assert_eq!(
            justify_frame_exclusion(&[], Some(0), &[]),
            FrameExclusionJustification::JustifiedPrivateFrame
        );
        assert!(matches!(
            justify_frame_exclusion(&[], Some(8), &[]),
            FrameExclusionJustification::Unjustified { .. }
        ));
    }

    #[test]
    fn read_pointer_needs_every_byte_and_respects_width() {
        let bytes: BTreeMap<u64, u8> = (0..8u64).map(|i| (0x100 + i, i as u8 + 1)).collect();
        assert_eq!(
            read_pointer(&bytes, 0x100, 8, Endianness::Little),
            Some(0x0807_0605_0403_0201)
        );
        assert_eq!(
            read_pointer(&bytes, 0x100, 4, Endianness::Big),
            Some(0x0102_0304)
        );
        assert_eq!(read_pointer(&bytes, 0x101, 8, Endianness::Little), None);
        assert_eq!(read_pointer(&bytes, 0x100, 2, Endianness::Little), None);
    }

    #[test]
    fn repeated_call_stubbed_reuses_hot_block_cache() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../fission-emulator/testdata/win_x64_write.exe"
        );
        let binary = fission_loader::loader::LoadedBinary::from_file(std::path::Path::new(path))
            .expect("load win_x64_write");
        let entry = binary.entry_point;
        let flow = crate::call_sites(&binary, entry).expect("decode entry call_sites");
        let mut harness = EmulatorHarness::build(std::path::Path::new(path), Some(20_000))
            .expect("build harness");

        let _ = harness
            .call_stubbed(entry, &[], &flow, &|_| 0)
            .expect("first call_stubbed");
        let hits_before = harness.emu.metrics.tbs_cache_hits;

        let _ = harness
            .call_stubbed(entry, &[], &flow, &|_| 0)
            .expect("second call_stubbed");
        assert!(
            harness.emu.metrics.tbs_cache_hits > hits_before,
            "expected block cache hits to increase across unchanged-flow calls (before={hits_before}, after={})",
            harness.emu.metrics.tbs_cache_hits
        );
    }

    #[test]
    fn nonreturning_exit_in_musl_fixture_halts_before_stray_runaway() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../fission-causal/testdata/x64_xor_gate_o2.elf"
        );
        let binary = fission_loader::loader::LoadedBinary::from_file(std::path::Path::new(path))
            .expect("load x64_xor_gate_o2");
        let exit_addr = binary
            .functions
            .iter()
            .find(|f| f.name == "exit")
            .expect("exit function in fixture")
            .address;
        let flow = crate::call_sites(&binary, exit_addr).expect("decode exit call_sites");
        let mut harness = EmulatorHarness::build(std::path::Path::new(path), Some(200_000))
            .expect("build harness");
        let state = crate::initial_state::InitialState::new(crate::initial_state::DEFAULT_SEED, 1);
        harness
            .begin_run(exit_addr, &[0], &state)
            .expect("begin_run on exit");

        let run = harness
            .run_prepared(&flow, &super::CallStub::returning(&|_| 0))
            .expect("run_prepared on exit");
        assert!(
            matches!(
                run.end,
                super::StubbedEnd::LeftDecodedCode(_) | super::StubbedEnd::NoReturnCall(_)
            ),
            "expected exit to halt on no-return or leaving decoded code, got {:?}",
            run.end
        );
        assert!(
            harness.emu.inst_count < 1000,
            "expected exit to stop immediately without stray execution, executed {} instructions",
            harness.emu.inst_count
        );
    }

    fn tiny_elf_harness() -> EmulatorHarness {
        let mut elf32 = vec![0u8; 84 + 20];
        elf32[0..16].copy_from_slice(&[0x7f, b'E', b'L', b'F', 1, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        elf32[16..18].copy_from_slice(&2u16.to_be_bytes());
        elf32[18..20].copy_from_slice(&189u16.to_be_bytes());
        elf32[20..24].copy_from_slice(&1u32.to_be_bytes());
        elf32[24..28].copy_from_slice(&0x0040_0054u32.to_be_bytes());
        elf32[28..32].copy_from_slice(&52u32.to_be_bytes());
        elf32[40..42].copy_from_slice(&52u16.to_be_bytes());
        elf32[42..44].copy_from_slice(&32u16.to_be_bytes());
        elf32[44..46].copy_from_slice(&1u16.to_be_bytes());
        elf32[52..56].copy_from_slice(&1u32.to_be_bytes());
        elf32[60..64].copy_from_slice(&0x0040_0000u32.to_be_bytes());
        elf32[64..68].copy_from_slice(&0x0040_0000u32.to_be_bytes());
        elf32[68..72].copy_from_slice(&(84u32 + 20).to_be_bytes());
        elf32[72..76].copy_from_slice(&(84u32 + 20).to_be_bytes());
        elf32[76..80].copy_from_slice(&7u32.to_be_bytes());
        elf32[80..84].copy_from_slice(&0x1000u32.to_be_bytes());
        elf32[84..].copy_from_slice(&[
            0x30, 0x60, 0x12, 0x34, 0x30, 0x80, 0xff, 0xf9, 0x00, 0xa3, 0x20, 0x00, 0xb6, 0x0f,
            0x00, 0x08, 0x80, 0x00, 0x00, 0x00,
        ]);
        let binary =
            fission_loader::loader::LoadedBinary::from_bytes(elf32, "microblaze_be.elf".into())
                .expect("load ELF32");
        EmulatorHarness::from_binary(binary, Some(128)).expect("from_binary ELF32")
    }

    fn host_secret(tag: &str) -> (std::path::PathBuf, String) {
        let dir =
            std::env::temp_dir().join(format!("fission_harness_{tag}_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("secret.txt");
        std::fs::write(&file, b"TOPSECRET").unwrap();
        let name = file.to_str().unwrap().to_string();
        (dir, name)
    }

    /// A harness (what `verify`'s ground-truth tier runs on) starts with no
    /// host-file access, and keeps none across the per-call restore.
    #[test]
    fn a_fresh_harness_denies_host_files_across_the_call_restore() {
        let (dir, name) = host_secret("fresh");
        let mut harness = tiny_elf_harness();
        assert_eq!(harness.host_files(), HostFiles::Deny);
        assert!(!harness.guest_path_known(&name));
        harness.restore_process_baseline_for_test();
        assert_eq!(harness.host_files(), HostFiles::Deny);
        assert!(!harness.guest_path_known(&name));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// `set_host_files` reaches the stored baseline too, so the policy holds
    /// through the restore `call` does, in both directions.
    #[test]
    fn set_host_files_survives_the_baseline_restore_both_ways() {
        let (dir, name) = host_secret("both");
        let mut harness = tiny_elf_harness();
        harness.set_host_files(HostFiles::Allow);
        harness.restore_process_baseline_for_test();
        assert!(harness.guest_path_known(&name));
        harness.set_host_files(HostFiles::Deny);
        // Dirty the live policy as a hostile restore would, then restore.
        harness.restore_process_baseline_for_test();
        assert_eq!(harness.baseline_process.vfs.host_files, HostFiles::Deny);
        assert!(!harness.guest_path_known(&name));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn elf32_promoted_architectures_build_emulator_harness() {
        let mut elf32 = vec![0u8; 84 + 20];
        elf32[0..16].copy_from_slice(&[0x7f, b'E', b'L', b'F', 1, 2, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        elf32[16..18].copy_from_slice(&2u16.to_be_bytes()); // ET_EXEC
        elf32[18..20].copy_from_slice(&189u16.to_be_bytes()); // EM_MICROBLAZE
        elf32[20..24].copy_from_slice(&1u32.to_be_bytes());
        elf32[24..28].copy_from_slice(&0x0040_0054u32.to_be_bytes());
        elf32[28..32].copy_from_slice(&52u32.to_be_bytes());
        elf32[40..42].copy_from_slice(&52u16.to_be_bytes());
        elf32[42..44].copy_from_slice(&32u16.to_be_bytes());
        elf32[44..46].copy_from_slice(&1u16.to_be_bytes());
        // PT_LOAD
        elf32[52..56].copy_from_slice(&1u32.to_be_bytes());
        elf32[60..64].copy_from_slice(&0x0040_0000u32.to_be_bytes());
        elf32[64..68].copy_from_slice(&0x0040_0000u32.to_be_bytes());
        elf32[68..72].copy_from_slice(&(84u32 + 20).to_be_bytes());
        elf32[72..76].copy_from_slice(&(84u32 + 20).to_be_bytes());
        elf32[76..80].copy_from_slice(&7u32.to_be_bytes());
        elf32[80..84].copy_from_slice(&0x1000u32.to_be_bytes());
        elf32[84..].copy_from_slice(&[
            0x30, 0x60, 0x12, 0x34, 0x30, 0x80, 0xff, 0xf9, 0x00, 0xa3, 0x20, 0x00, 0xb6, 0x0f,
            0x00, 0x08, 0x80, 0x00, 0x00, 0x00,
        ]);

        let binary =
            fission_loader::loader::LoadedBinary::from_bytes(elf32, "microblaze_be.elf".into())
                .expect("load ELF32");
        assert!(matches!(binary.format.as_str(), "ELF" | "ELF32"));
        let mut harness =
            EmulatorHarness::from_binary(binary, Some(128)).expect("from_binary ELF32");
        // The call the verifier makes: the callee's `rtsd r15, 8` must reach
        // the sentinel return address.
        harness
            .setup_call(0x0040_0054, &[])
            .expect("set up the call");
        let outcome = harness.emu.run_until_pc(SENTINEL_RET).expect("run ELF32");
        assert!(
            matches!(outcome, fission_emulator::core::RunOutcome::Returned),
            "{outcome:?}"
        );
        assert_eq!(harness.emu.read_register_u64("r5").unwrap(), 0x122d);
    }
}
