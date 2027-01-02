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
use fission_emulator::os::linux::image_info::PiePlacement;
use fission_emulator::pcode::page_map::{AccessKind, PageFault, prot};
use fission_emulator::{
    ArchInfo, Emulator, LinuxEnv, MachineState, OsEnvironment, RunOutcome, WindowsEnv,
};
use fission_loader::loader::LoadedBinary;
use std::collections::{BTreeMap, BTreeSet, HashMap};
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
    /// Integer registers in ABI order, followed by any requested stack
    /// words the caller demonstrably initialized before this call.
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
    /// The companion word's register (whichever of the pair is not the primary
    /// single-word `return_reg`), as it stood at return.
    pub companion: u64,
    /// The companion register as it stood at entry. A function that returns a
    /// value of one word leaves the companion register alone or uses it as
    /// scratch; a difference here is all the machine says about it.
    pub companion_at_entry: u64,
    /// ABI name of the companion register.
    pub companion_name: &'static str,
}

/// How far above `entry_sp` is inspected when auditing writes into caller
/// stack space outside ABI home/shadow slots.
const CALLER_STACK_AUDIT_WINDOW: u64 = 4096;

/// Maximum representative addresses retained in per-run audit summaries.
const MAX_AUDIT_SAMPLES: usize = 16;

type RegisterLocation = (u64, u64, u32);

/// Register names read by a verify harness stay the same across its many
/// sampled calls. Cache the emulator's case-insensitive lookup once per name
/// so a mixed-case SLEIGH name does not scan the language's full register map
/// for every run.
#[derive(Default)]
struct RegisterLocationCache(HashMap<String, Option<RegisterLocation>>);

impl RegisterLocationCache {
    fn get_or_lookup(
        &mut self,
        register_map: &HashMap<String, RegisterLocation>,
        name: &str,
    ) -> Option<RegisterLocation> {
        if let Some(cached) = self.0.get(name) {
            return *cached;
        }
        let location = lookup_register_location(register_map, name);
        self.0.insert(name.to_owned(), location);
        location
    }
}

/// Match `Emulator::register_location` while resolving a name for the first
/// time in this harness. Keeping exact and uppercase lookups before the scan
/// preserves the emulator's register alias precedence.
fn lookup_register_location(
    register_map: &HashMap<String, RegisterLocation>,
    name: &str,
) -> Option<RegisterLocation> {
    if let Some(location) = register_map.get(name) {
        return Some(*location);
    }
    let mut uppercase = [0u8; 32];
    if name.len() <= uppercase.len() {
        let uppercase = &mut uppercase[..name.len()];
        uppercase.copy_from_slice(name.as_bytes());
        uppercase.make_ascii_uppercase();
        if let Some(location) = std::str::from_utf8(uppercase)
            .ok()
            .and_then(|name| register_map.get(name))
        {
            return Some(*location);
        }
    }
    register_map
        .iter()
        .find(|(register, _)| register.eq_ignore_ascii_case(name))
        .map(|(_, location)| *location)
}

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
    /// Whether the machine read zero-initialized image memory past
    /// [`MAX_SEEDED_ZERO_INIT_BYTES`], which stayed zero on every run (#3009).
    pub read_unseeded_zero_init: bool,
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
    /// Zero-initialized ranges past the seeding cap (empty when unseeded).
    unseeded: Vec<std::ops::Range<u64>>,
    /// Whether the run read any byte of `seeded`.
    read_seeded: bool,
    /// Whether the run read any byte of `unseeded`.
    read_unseeded: bool,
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
            if !run.read_unseeded && !run.unseeded.is_empty() {
                let end = addr.saturating_add(u64::from(size));
                run.read_unseeded = run.unseeded.iter().any(|r| addr < r.end && r.start < end);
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
    /// The bytes the `n`th call, given these observed argument slots, writes.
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
/// built. [`fission_emulator::ConcolicPathState`] is the complete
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
    register_locations: RegisterLocationCache,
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
    /// Zero-initialized image ranges past [`MAX_SEEDED_ZERO_INIT_BYTES`] that
    /// stayed zero in every run (#3009).
    zero_init_unseeded: Vec<std::ops::Range<u64>>,
    /// The state whose bytes the current run put into `zero_init`, when it
    /// did. See [`EmulatorHarness::begin_run`].
    seeded: Option<crate::initial_state::InitialState>,
    /// The PowerPC64 TOC base (`.TOC.` symbol), used to seed r2/r12 per the
    /// ELFv1/ELFv2 entry conventions.
    ppc64_toc: Option<u64>,
    /// The data pointer register the ABI fixes, and its value from the
    /// image's symbols (loader address).
    global_pointer: Option<(&'static str, u64)>,
    /// Runtime load bias applied to a PIE ELF (`guest_va - loader_va`): zero
    /// unless it was built with [`PiePlacement::Process`].
    image_bias: u64,
    /// Extent of the mapped image relative to `image_bias` (for translating
    /// observed image-range addresses back to loader coordinates).
    image_end: u64,
}

/// The most zero-initialized image bytes one run seeds. Bounds the per-run
/// cost; ranges past it keep their zeros.
const MAX_SEEDED_ZERO_INIT_BYTES: u64 = 256 * 1024;

/// The writable, zero-initialized byte ranges of `binary`'s image: the part
/// of a writable section past its file bytes (all of a `.bss`). Excluded:
/// a range another section with file bytes also covers, which is how an ELF
/// `.tbss` (a TLS template with no storage of its own) overlaps the data
/// behind it.
fn zero_init_ranges(
    binary: &LoadedBinary,
) -> (Vec<std::ops::Range<u64>>, Vec<std::ops::Range<u64>>) {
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
    let mut seeded: Vec<std::ops::Range<u64>> = Vec::new();
    let mut unseeded: Vec<std::ops::Range<u64>> = Vec::new();
    let mut budget = MAX_SEEDED_ZERO_INIT_BYTES;
    for s in sections {
        if !s.is_writable || s.virtual_size <= s.file_size || s.name.starts_with(".tbss") {
            continue;
        }
        let start = s.virtual_address.saturating_add(s.file_size);
        let full_end = s.virtual_address.saturating_add(s.virtual_size);
        if full_end <= start {
            continue;
        }
        if file_backed
            .iter()
            .any(|f| f.start < full_end && start < f.end)
        {
            continue;
        }
        let seed_end = full_end.min(start.saturating_add(budget));
        if seed_end > start {
            budget -= seed_end - start;
            seeded.push(start..seed_end);
        }
        if full_end > seed_end {
            unseeded.push(seed_end..full_end);
        }
    }
    (seeded, unseeded)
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
/// argument registers and bounded stack slots, plus observable stores).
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

/// Stack pointer at the callee's entry where the stack grows up (PA-RISC):
/// above baseline `sp` by the frame marker, the register arguments' home slots
/// and the stack arguments. `base_offset` is the first stack argument's
/// (negative) offset. The ABI keeps the stack pointer 64-byte aligned.
fn upward_call_frame_sp(sp: u64, ptr_size: u64, base_offset: u64, stack_args: u64) -> u64 {
    let below_the_arguments = base_offset.wrapping_neg().saturating_sub(ptr_size);
    let outgoing = below_the_arguments + stack_args * ptr_size;
    (sp + outgoing).next_multiple_of(64)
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
    ///
    /// A position-independent image is mapped at its link-time addresses
    /// ([`PiePlacement::LinkTime`]): a decompiled tree names those, so what
    /// the machine computes from an address is what the tree computes (#3172).
    ///
    /// A target whose stack grows up is refused, for its frame cannot be
    /// audited (see [`Self::ensure_the_frame_is_below_entry`]).
    pub fn from_binary(binary: LoadedBinary, max_inst: Option<u64>) -> Result<Self> {
        let harness = Self::from_binary_with_placement(binary, max_inst, PiePlacement::LinkTime)?;
        harness.ensure_the_frame_is_below_entry()?;
        Ok(harness)
    }

    /// The frame audit ([`FrameExclusionSpec`], [`Self::frame_range`]) places a
    /// function's locals below its entry stack pointer and its caller's
    /// storage above. On PA-RISC they are the other way round, so it would
    /// call the function's stores observable and the caller's private.
    fn ensure_the_frame_is_below_entry(&self) -> Result<()> {
        anyhow::ensure!(
            !self.emu.arch.cc.stack_grows_up(),
            "unsupported architecture: {}: a frame on a stack that grows up is not audited",
            self.emu.arch.name
        );
        Ok(())
    }

    /// [`EmulatorHarness::from_binary`] with a position-independent image
    /// mapped as `placement` says. [`PiePlacement::Process`] is for a caller
    /// that only runs the machine, such as `call`: page 0 stays unmapped, so a
    /// null dereference faults (#2952). Do not compare such a run with a tree.
    pub fn from_binary_with_placement(
        binary: LoadedBinary,
        max_inst: Option<u64>,
        placement: PiePlacement,
    ) -> Result<Self> {
        let (zero_init, zero_init_unseeded) = zero_init_ranges(&binary);
        let ppc64_toc = binary
            .inner()
            .global_symbols
            .iter()
            .find_map(|(&addr, name)| (name == ".TOC.").then_some(addr));
        let mut state = MachineState::new();
        state.pie_placement = placement;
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
        let sleigh = fission_sleigh::runtime::RuntimeSleighFrontend::new_for_load_spec(load_spec)
            .context("failed to create Sleigh frontend")?;

        let lang_id = load_spec.pair.language_id.as_str();
        let arch = ArchInfo::from_language_id(lang_id, Some(&binary))
            .with_context(|| format!("unsupported architecture: {lang_id}"))?;
        // Everything this harness does is call functions.
        if !arch.cc.models_call_frame() {
            bail!("unsupported architecture for calls: {lang_id} (its call frame is not modelled)");
        }

        let os: Box<dyn OsEnvironment> = match binary.format.as_str() {
            "PE" => Box::new(WindowsEnv::new()),
            "ELF" | "ELF32" | "ELF64" => Box::new(LinuxEnv::new()),
            fmt if fission_emulator::os::is_flat_image_format(fmt) => {
                Box::new(fission_emulator::os::BareMetalEnv::new())
            }
            fmt => bail!("unsupported binary format for emulator ground truth: {fmt}"),
        };

        let mut emu = Emulator::new(state, binary, sleigh, arch, os)?.with_max_inst(max_inst);
        // The harness does its own accounting of everything nothing answered
        // (`unanswered_counts`): it must run on past the first miss to say
        // which calls came before it (`calls_before_unanswered`) and to refuse
        // a verdict after it. Stopping there would lose that attribution.
        emu.set_unanswered_userop_policy(fission_emulator::UnansweredUseropPolicy::ContinueAsZero);
        // A verification harness reports through its caller: guest console
        // writes must not land on this process's stdout, where a `--json`
        // report is the only thing that may be.
        emu.set_host_stdout_echo(false);

        let mut image_bias = 0u64;
        let mut image_end = 0u64;
        if let Some(info) = linux_image {
            image_bias = info.load_addr.wrapping_sub(emu.binary.inner().image_base);
            image_end = info.brk.saturating_sub(info.load_addr);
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

        fission_emulator::os::linux::irelative::fill_irelative_slots(&mut emu)?;

        let global_pointer = emu.arch.cc.global_pointer().and_then(|(register, symbol)| {
            let symbols = &emu.binary.inner().global_symbols;
            let value = symbols.iter().find(|(_, name)| *name == symbol)?.0;
            Some((register, *value))
        });

        let baseline_state = emu.state.clone();
        let baseline_pc = emu.pc;
        let baseline_process = ProcessBaseline::capture(&emu);
        Ok(Self {
            register_locations: RegisterLocationCache::default(),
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
            zero_init_unseeded,
            seeded: None,
            ppc64_toc,
            global_pointer,
            image_bias,
            image_end,
        })
    }

    fn guest_addr(&self, addr: u64) -> u64 {
        addr.wrapping_add(self.image_bias)
    }

    fn loader_addr(&self, addr: u64) -> u64 {
        if self.image_bias != 0
            && addr >= self.image_bias
            && addr < self.image_bias.saturating_add(self.image_end)
        {
            addr - self.image_bias
        } else {
            addr
        }
    }

    fn relocate_flow<'a>(
        &self,
        flow: &'a crate::call_sites::MachineFlow,
    ) -> std::borrow::Cow<'a, crate::call_sites::MachineFlow> {
        let bias = self.image_bias;
        if bias == 0 {
            return std::borrow::Cow::Borrowed(flow);
        }
        std::borrow::Cow::Owned(crate::call_sites::MachineFlow {
            calls: flow
                .calls
                .iter()
                .map(|(&site, &ret)| (site.wrapping_add(bias), ret.map(|r| r.wrapping_add(bias))))
                .collect(),
            status_exits: flow
                .status_exits
                .iter()
                .map(|&a| a.wrapping_add(bias))
                .collect(),
            tail_jumps: flow
                .tail_jumps
                .iter()
                .map(|&a| a.wrapping_add(bias))
                .collect(),
            return_jumps: flow
                .return_jumps
                .iter()
                .map(|&a| a.wrapping_add(bias))
                .collect(),
            return_address_calls: flow
                .return_address_calls
                .iter()
                .map(|&a| a.wrapping_add(bias))
                .collect(),
            conditional_exits: flow
                .conditional_exits
                .iter()
                .map(|(&site, &target)| (site.wrapping_add(bias), target.wrapping_add(bias)))
                .collect(),
            fallthrough_exits: flow
                .fallthrough_exits
                .iter()
                .map(|(&next, &site)| (next.wrapping_add(bias), site.wrapping_add(bias)))
                .collect(),
            delay_slots: flow
                .delay_slots
                .iter()
                .map(|(&site, &(start, end))| {
                    (
                        site.wrapping_add(bias),
                        (start.wrapping_add(bias), end.wrapping_add(bias)),
                    )
                })
                .collect(),
            prefix_calls: flow
                .prefix_calls
                .iter()
                .map(|&a| a.wrapping_add(bias))
                .collect(),
            instructions: flow
                .instructions
                .iter()
                .map(|&a| a.wrapping_add(bias))
                .collect(),
            fp_boundary_site: flow.fp_boundary_site.map(|a| a.wrapping_add(bias)),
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

    /// What `run` (one or more calls, each from the baseline) reports, with
    /// the operations it ran past that nothing answers: userops, HLE stubs and
    /// syscalls nothing implements, and p-code opcodes the evaluator does not
    /// execute.
    ///
    /// Each of those gave a zero nothing vouches for, so with any the run is
    /// repeated with other answers in their place, and this is an error unless
    /// it reports the same every time. That is a test, not a proof: a run that
    /// compares an answer with one particular value passes it, and so does one
    /// that depends on a side effect the operation should have had, except
    /// where the operation has no value to vary or was handed memory it could
    /// have written. The operations are returned for the caller to report.
    pub fn run_past_unanswered<T: PartialEq>(
        &mut self,
        run: impl Fn(&mut Self) -> Result<T>,
    ) -> Result<(T, Vec<String>)> {
        const OTHER_ANSWERS: [u64; 4] = [1, 2, u64::MAX, 0x5a5a_5a5a_5a5a_5a5a];
        let before = self.unanswered_operations();
        let reported = run(self);
        let unanswered = unanswered_since(&before, &self.unanswered_operations());
        let names: Vec<String> = unanswered.into_keys().collect();
        if names.is_empty() {
            return Ok((reported?, names));
        }
        let reached = || {
            format!(
                "the call reached operations the emulator does not answer ({})",
                names.join(", ")
            )
        };
        let reported = reported.with_context(reached)?;
        for answer in OTHER_ANSWERS {
            let before = self.emu.metrics.unanswered_total();
            self.emu.set_made_up_answer(Some(answer));
            let other = run(self);
            let varied = self.emu.varied_answers();
            self.emu.set_made_up_answer(None);
            if varied != self.emu.metrics.unanswered_total() - before {
                bail!("{}; what they would have done is unknown", reached());
            }
            if other.ok().as_ref() != Some(&reported) {
                bail!("{}; its result depends on their values", reached());
            }
        }
        Ok((reported, names))
    }

    /// Everything the machine has run past without an answer since it was
    /// built.
    fn unanswered_operations(&self) -> BTreeMap<String, u64> {
        let mut all = unanswered_counts(&self.emu.metrics);
        for (opcode, &count) in &self.emu.metrics.unimplemented_opcodes {
            all.insert(format!("{opcode} (unimplemented p-code opcode)"), count);
        }
        all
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
        let before = unanswered_counts(&self.emu.metrics);
        let outcome = self.emu.run_until_pc(SENTINEL_RET);
        self.last_unanswered = unanswered_since(&before, &unanswered_counts(&self.emu.metrics));
        self.finish_outcome(outcome?)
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
        let normalized = self.emu.normalize_low_bit_code_entry(address);
        let address = self.guest_addr(normalized);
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
            flow.calls.is_empty()
                && flow.tail_jumps.is_empty()
                && flow.return_jumps.is_empty()
                && flow.fallthrough_exits.is_empty()
                && !flow.instructions.is_empty(),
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
            unseeded: Vec::new(),
            read_seeded: false,
            read_unseeded: false,
        });
        let flow_instructions: BTreeSet<u64> = flow
            .instructions
            .iter()
            .map(|&a| self.guest_addr(a))
            .collect();
        self.emu
            .set_allowed_code_pcs(Some(Arc::new(flow_instructions)));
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
                    let addr = self.loader_addr(addr);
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
                    let addr = self.loader_addr(addr);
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

    fn baseline_guest_addr(&self, addr: u64) -> u64 {
        if self.image_bias != 0
            && addr >= fission_emulator::pcode::page_map::PAGE_SIZE
            && addr < self.image_end
        {
            addr.wrapping_add(self.image_bias)
        } else {
            addr
        }
    }

    pub fn baseline_byte(&self, addr: u64) -> Option<u8> {
        if let Some(byte) = self.seeded_byte(addr) {
            return Some(byte);
        }
        let addr = self.baseline_guest_addr(addr);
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
                self.emu
                    .state
                    .write_space(ram, self.guest_addr(range.start), &bytes)?;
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

    /// What a caller on this target leaves above a 32-bit argument of a
    /// function whose tree was built for `abi`.
    pub fn word32_extension(
        &self,
        abi: fission_midend_core::CallingConvention,
    ) -> crate::initial_state::Word32Extension {
        crate::initial_state::Word32Extension::for_target(abi, self.emu.arch.name)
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
                let (space, offset, size) = self
                    .register_locations
                    .get_or_lookup(&self.emu.register_map, n)?;
                let size = size as usize;
                if size > 8 {
                    return None;
                }
                self.emu
                    .state
                    .read_space_u64(space, offset, size)
                    .ok()
                    .map(|value| (n.clone(), value as i64))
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
        self.run_prepared_with_slots(flow, stub, &|_, _| 0)
    }

    /// The caller supplies only how many integer slots to inspect at this
    /// dynamic call and site. All values come from the machine.
    pub(crate) fn run_prepared_with_slots(
        &mut self,
        flow: &crate::call_sites::MachineFlow,
        stub: &CallStub<'_>,
        requested: &dyn Fn(usize, u64) -> usize,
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
            requested,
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

    /// What the last [`Self::call`] or [`Self::run_prepared`] ran past with a value nothing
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
        requested: &dyn Fn(usize, u64) -> usize,
        unanswered_before: &BTreeMap<String, u64>,
        calls: &mut Vec<ObservedCall>,
        calls_before_unanswered: &mut Option<usize>,
    ) -> Result<StubbedRun> {
        self.ensure_the_frame_is_below_entry()?;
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
        let companion_reg = wide_regs.map(|[low, high]| {
            if high.eq_ignore_ascii_case(return_reg) {
                low
            } else {
                high
            }
        });
        let companion_at_entry = companion_reg.and_then(|reg| self.emu.read_register_u64(reg).ok());
        let entry_callee_saved: Vec<(&'static str, u64)> = callee_saved_names
            .iter()
            .filter_map(|&name| self.emu.read_register_u64(name).ok().map(|val| (name, val)))
            .collect();

        // Use the same ABI-owned FP/SIMD preservation masks as the typed
        // harness, without modifying the caller's actual initial state.
        let entry_fp = self.emu.snapshot_preserved_fp_if_supported()?;

        let flow = self.relocate_flow(flow).into_owned();
        let flow = &flow;
        let below_entry = frame_spec.private_below.clone();
        let instructions_arc = Arc::new(flow.instructions.clone());
        let mut allowed_code_pcs = flow.instructions.clone();
        for &(start, end) in flow.delay_slots.values() {
            for addr in start..end {
                allowed_code_pcs.insert(addr);
            }
        }
        let allowed_code_pcs = Arc::new(allowed_code_pcs);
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
                    self.zero_init
                        .iter()
                        .map(|r| self.guest_addr(r.start)..self.guest_addr(r.end))
                        .collect()
                } else {
                    Vec::new()
                },
                unseeded: if self.seeded.is_some() {
                    self.zero_init_unseeded
                        .iter()
                        .map(|r| self.guest_addr(r.start)..self.guest_addr(r.end))
                        .collect()
                } else {
                    Vec::new()
                },
                read_seeded: false,
                read_unseeded: false,
            });
        }
        self.emu.set_allowed_code_pcs(
            (!allowed_code_pcs.is_empty()).then(|| Arc::clone(&allowed_code_pcs)),
        );
        self.emu.set_prefix_call_sites(flow.prefix_calls.clone());

        let desired_breakpoints: BTreeSet<u64> = flow
            .calls
            .keys()
            .chain(&flow.tail_jumps)
            .chain(&flow.return_jumps)
            .chain(flow.fallthrough_exits.keys())
            .copied()
            .collect();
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

        let outside = |pc: u64| {
            !instructions_arc.is_empty()
                && !instructions_arc.contains(&pc)
                && !flow.fallthrough_exits.contains_key(&pc)
        };
        let mut write_cursor = 0;
        let end = loop {
            // The emulator does not stop at a breakpoint on the PC it starts
            // from -- a debugger has to be able to continue past one -- so a
            // site at the entry, or one right after the previous stub's
            // fall-through, is handled before resuming rather than run.
            let pc = self.emu.pc;
            if pc == SENTINEL_RET {
                break StubbedEnd::Returned(self.emu.read_register_u64(return_reg)?);
            }
            if outside(pc) {
                break StubbedEnd::LeftDecodedCode(self.loader_addr(pc));
            }
            if flow.return_jumps.contains(&pc) {
                self.emu.simulate_return_for("")?;
                continue;
            }
            let is_call = flow.calls.contains_key(&pc);
            let fell_from = flow.fallthrough_exits.get(&pc);
            if is_call || fell_from.is_some() || flow.tail_jumps.contains(&pc) {
                // A conditional jump out of the function is a tail call only
                // on the runs where it is taken. Execute it and see where it
                // went: untaken, execution goes on in this function.
                if let Some(&target) = flow.conditional_exits.get(&pc) {
                    let outcome = match self.emu.step_instruction() {
                        Ok(outcome) => outcome,
                        Err(err) => {
                            self.release_run();
                            return Err(err);
                        }
                    };
                    if self.emu.pc != target {
                        match outcome {
                            RunOutcome::Stepped => {}
                            other => break StubbedEnd::Other(self.finish_outcome(other)?),
                        }
                        continue;
                    }
                }
                if calls.len() >= MAX_STUBBED_CALLS {
                    break StubbedEnd::Other(CallOutcome::HitBudget);
                }
                if let Some(&slot) = flow.delay_slots.get(&pc)
                    && let Some(outcome) = self.execute_delay_slot(slot)?
                {
                    break StubbedEnd::Other(self.finish_outcome(outcome)?);
                }
                let mut args = arg_regs
                    .iter()
                    .map(|reg| self.emu.read_register_u64(reg))
                    .collect::<Result<Vec<_>>>()?;
                let n = calls.len();
                let site = self.loader_addr(*fell_from.unwrap_or(&pc));
                // A tail transfer reuses the incoming frame. Its slots are
                // not outgoing stores at an ordinary call instruction.
                let slots = if is_call { requested(n, site) } else { 0 };
                self.observe_stack_arguments(&mut args, slots, &mut write_cursor);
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
                let ends_run = is_call && flow.call_ends_run(pc, args.first().copied());
                calls.push(ObservedCall { site, args });
                if ends_run {
                    break StubbedEnd::NoReturnCall(self.loader_addr(pc));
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
            if self.emu.pc != SENTINEL_RET && outside(self.emu.pc) {
                break StubbedEnd::LeftDecodedCode(self.loader_addr(self.emu.pc));
            }
            // Not in the allowlist either, so the run may have halted there.
            if flow.fallthrough_exits.contains_key(&self.emu.pc) {
                continue;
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
            let (all_w, w) =
                read_written_spans(&mut self.emu.state, ram, &all_written_addrs, &written);
            if self.image_bias != 0 {
                (
                    all_w
                        .into_iter()
                        .map(|(a, b)| (self.loader_addr(a), b))
                        .collect(),
                    w.into_iter()
                        .map(|(a, b)| (self.loader_addr(a), b))
                        .collect(),
                )
            } else {
                (all_w, w)
            }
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

        let return_pair = match (&end, wide_regs, companion_reg, companion_at_entry) {
            (
                StubbedEnd::Returned(_),
                Some([low_name, high_name]),
                Some(companion_name),
                Some(companion_at_entry),
            ) => match (
                self.emu.read_register_u64(low_name),
                self.emu.read_register_u64(high_name),
            ) {
                (Ok(low), Ok(high)) => {
                    let companion = if companion_name.eq_ignore_ascii_case(low_name) {
                        low
                    } else {
                        high
                    };
                    Some(ReturnPair {
                        low,
                        high,
                        companion,
                        companion_at_entry,
                        companion_name,
                    })
                }
                _ => None,
            },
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
            read_unseeded_zero_init: obs.read_unseeded,
        })
    }

    /// Snapshot an initialized prefix of outgoing integer words before
    /// the stub can change RAM. Never manufacture a slot from lazy memory,
    /// an earlier call's stores, or a partial write into an old frame.
    fn observe_stack_arguments(
        &mut self,
        args: &mut Vec<u64>,
        requested: usize,
        cursor: &mut usize,
    ) {
        let Some(run) = self.harness_observer().run.as_ref() else {
            return;
        };
        let start = std::mem::replace(cursor, run.writes.len());
        if requested <= args.len() || !self.emu.arch.cc.takes_call_arguments() {
            return;
        }
        let width = self.emu.arch.pointer_size;
        if !matches!(width, 4 | 8) || self.emu.arch.cc.stack_grows_up() {
            return;
        }
        let Ok(sp) = self.emu.read_register_u64(self.emu.arch.sp_reg) else {
            return;
        };
        // stack_arg_offset is relative to callee entry. The intercepted
        // call has not yet pushed its return address. Keep any home area.
        let pushed = u64::from(self.emu.arch.cc.return_addr_reg().is_none()) * u64::from(width);
        let ram = self.emu.state.ram_space();
        for slot in 0..requested - args.len() {
            let offset = self.emu.arch.cc.stack_arg_offset(slot);
            let Some(addr) = offset.checked_sub(pushed).and_then(|n| sp.checked_add(n)) else {
                break;
            };
            if !self.stack_word_written_since(start, addr, width) {
                break;
            }
            let Ok(value) = self.emu.state.read_space_u64(ram, addr, usize::from(width)) else {
                break;
            };
            args.push(value);
        }
    }

    fn stack_word_written_since(&mut self, start: usize, addr: u64, width: u8) -> bool {
        let Some(run) = self.harness_observer().run.as_ref() else {
            return false;
        };
        let Some(end) = addr.checked_add(u64::from(width)) else {
            return false;
        };
        if addr < run.below_entry.start || end > run.below_entry.end {
            return false;
        }
        run.writes[start..].iter().rev().any(|&(base, size)| {
            base <= addr
                && base
                    .checked_add(u64::from(size))
                    .is_some_and(|limit| limit >= end)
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

    /// Execute the delay-slot instruction(s) of a stubbed call or tail jump
    /// through the emulator's normal single-step path, so argument setup and
    /// memory/register side effects in the slot happen before the stub reads
    /// arguments. Returns the non-`Stepped` outcome if execution did not finish
    /// the slot cleanly.
    fn execute_delay_slot(&mut self, (start, end): (u64, u64)) -> Result<Option<RunOutcome>> {
        if start >= end {
            return Ok(None);
        }
        let mut pc = start;
        let mut steps = 0u32;
        while pc < end {
            if steps >= 16 {
                bail!(
                    "delay slot at 0x{start:x}..0x{end:x} did not reach its end (stopped at 0x{pc:x})"
                );
            }
            self.emu.pc = pc;
            let outcome = self
                .emu
                .step_instruction()
                .with_context(|| format!("delay-slot instruction at 0x{pc:x} failed"))?;
            if !matches!(outcome, RunOutcome::Stepped) {
                return Ok(Some(outcome));
            }
            let next = self.emu.pc;
            if next <= pc || next > end {
                bail!(
                    "delay-slot instruction at 0x{pc:x} left its range 0x{start:x}..0x{end:x} (pc=0x{next:x})"
                );
            }
            pc = next;
            steps += 1;
        }
        Ok(None)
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
        if !args.is_empty() && !self.emu.arch.cc.takes_call_arguments() {
            bail!(
                "passing arguments is not modeled for {}: the method would not see them",
                self.emu.arch.name
            );
        }
        let normalized = self.emu.normalize_low_bit_code_entry(address);
        let address = self.guest_addr(normalized);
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
        for &(register, value) in self.emu.arch.cc.entry_registers().to_vec().iter() {
            self.emu.write_register_u64(register, value)?;
        }
        // ELFv2 PowerPC64 global entry points expect r12 to hold the entry
        // address so they can materialize the TOC pointer from it.
        if let Some(toc) = self.ppc64_toc {
            if self.emu.arch.name.starts_with("PowerPC:") {
                self.emu.write_register_u64("r2", self.guest_addr(toc))?;
                if self.emu.arch.endian == fission_emulator::arch::Endianness::Little {
                    self.emu.write_register_u64("r12", address)?;
                }
            }
        }
        if let Some((register, value)) = self.global_pointer {
            self.emu
                .write_register_u64(register, self.guest_addr(value))?;
        }
        if let Some(lr) = self.emu.arch.cc.return_addr_reg() {
            // The callee returns to the link plus the ABI's offset
            // (MicroBlaze `rtsd r15, 8`).
            let link = SENTINEL_RET.wrapping_sub(self.emu.arch.cc.return_addr_offset());
            self.emu.write_register_u64(lr, link)?;
            let base_offset = self.emu.arch.cc.stack_arg_offset(0);
            let new_sp = if self.emu.arch.cc.stack_grows_up() {
                upward_call_frame_sp(sp, ptr_size, base_offset, stack_args)
            } else {
                link_reg_call_frame_sp(sp, ptr_size, base_offset, stack_args)
            };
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
            let mut new_sp = call_frame_sp(sp, ptr_size, shadow_space, stack_args);
            // An ELF process entry point is not called: the kernel enters it
            // with sp 16-byte aligned, and `_start` code relies on that. The
            // sentinel stays at `new_sp` so a returning run is still seen.
            let is_process_entry =
                self.emu.binary.format.starts_with("ELF") && address == self.emu.binary.entry_point;
            if is_process_entry {
                new_sp &= !0xF;
            }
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
                self.emu
                    .state
                    .write_space(ram, sp.wrapping_add(stack_off), &bytes)?;
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests;
