use crate::core::Emulator;
use crate::pcode::state::MachineState;
use crate::softfloat::{Format, remainder};
use anyhow::Result;
use fission_loader::loader::LoadedBinary;

/// Result of a single HLE dispatch.
pub enum HleResult {
    /// Execution should continue normally (return address has been restored).
    Continue,
    /// A guest task switch has restored the next task's registers and stored
    /// its resume PC in `Emulator::pc_override`.
    Schedule,
    /// No guest task can make progress; stop with an explicit deadlock reason
    /// instead of inventing a syscall result for a blocked task.
    Deadlock,
    /// The emulated program has requested termination with the given exit code.
    Halt(u32),
    /// Jump to `pc` without popping a return address (e.g. `__libc_start_main` → main).
    JumpTo(u64),
    /// No stub answers the named import and strict HLE is on
    /// ([`Emulator::set_strict_hle`]): the handler changed nothing, and the
    /// run stops at the import instead of making up a return value.
    Unimplemented(String),
}

/// Abstraction over an OS execution environment.
///
/// Each concrete implementation handles one OS (Windows, Linux, bare-metal…)
/// independently of the guest architecture.  The emulator holds a
/// `Box<dyn OsEnvironment>` and calls into it:
///
/// 1. Once at load time, to patch import stubs into the RAM image.
/// 2. On every HLE trap (magic address hit), to identify and emulate the
///    intercepted function.
/// 3. On every `CallOther` (USEROP) P-Code op, to emulate the user-defined
///    operation (e.g. LOCK prefix, REP string ops, CPUID, RDTSC, etc.).
pub trait OsEnvironment: Send + Sync {
    /// Patch all external-function stubs in `state` for the given `binary`.
    ///
    /// - PE: overwrites IAT entries with magic trampolines
    /// - ELF: overwrites GOT slots for PLT entries
    /// - Bare-metal: registers MMIO ranges
    fn patch_imports(&self, state: &mut MachineState, binary: &LoadedBinary) -> Result<()>;

    /// Resolve `magic_addr` to a function name, or `None` if the address is
    /// not a known stub (the emulator should treat this as a fatal error).
    fn resolve_stub(&self, binary: &LoadedBinary, magic_addr: u64) -> Option<String>;

    /// Resolve `magic_addr` to `(module, symbol)` when the OS layer recorded
    /// the module a stub was resolved from (Windows `LoadLibrary` +
    /// `GetProcAddress`); defaults to the symbol alone.
    fn describe_import_stub(
        &self,
        binary: &LoadedBinary,
        magic_addr: u64,
    ) -> Option<(Option<String>, String)> {
        self.resolve_stub(binary, magic_addr)
            .map(|symbol| (None, symbol))
    }

    /// The half-open address range this environment's trampolines occupy.
    ///
    /// The run loop tests every PC against it, so it has to be somewhere the
    /// guest can never map -- and *where* that is depends on the process. In
    /// 64 bits it is above the canonical hole; a 32-bit process has no such
    /// address, so its region has to sit in the part of its own address space
    /// the loader leaves empty. Read after `patch_imports`, which is where an
    /// implementation learns which of the two it is looking at.
    fn magic_range(&self) -> (u64, u64) {
        (0xFFFF_FFF0_0000_0000, u64::MAX)
    }

    /// Called when an emulated unpack starts: put the image in the shape a
    /// stub expects to read, and return the other addresses that stand for a
    /// trampoline (address to trampoline), which a stub may copy into the
    /// import slots it builds.
    fn prepare_emulated_unpack(
        &self,
        _state: &mut MachineState,
        _binary: &LoadedBinary,
    ) -> Result<std::collections::BTreeMap<u64, u64>> {
        Ok(Default::default())
    }

    /// Dispatch an HLE call for `func_name`.
    ///
    /// Implementations should:
    /// 1. Parse arguments via `emu.arch.cc.read_arg(emu, n)`.
    /// 2. Write a return value via `emu.arch.cc.write_return(emu, val)`.
    /// 3. Return `HleResult::Continue` (the emulator will call
    ///    `emu.arch.cc.simulate_return(emu)` afterward to restore PC), or
    ///    `Schedule` after restoring a different guest task's context.
    /// 4. Return `HleResult::Halt(code)` for termination requests or `Deadlock`
    ///    when modeled guest tasks cannot make progress.
    fn dispatch_hle(&self, emu: &mut Emulator, func_name: &str) -> Result<HleResult>;

    /// Whether a faulting guest memory access becomes a signal to the guest
    /// (`SIGSEGV` on Linux) rather than an error from the run. Only an OS
    /// whose fault delivery is modelled says yes.
    fn delivers_fault_signals(&self) -> bool {
        false
    }

    /// Dispatch a guest illegal-instruction (`#UD`) trap if the OS delivers
    /// exceptions (e.g. 32-bit Windows SEH `STATUS_ILLEGAL_INSTRUCTION`).
    /// Returns `Some(handler_pc)` when control transferred into a handler.
    fn dispatch_illegal_instruction(
        &self,
        _emu: &mut Emulator,
        _fault_pc: u64,
    ) -> Result<Option<u64>> {
        Ok(None)
    }

    /// Dispatch a Sleigh USEROP (`CallOther`) operation.
    ///
    /// `userop_name` is the name from the `.sla` `<userop_head>` table, e.g.
    /// `"lock_cmpxchg"`, `"rep_stosb"`, `"cpuid"`.
    /// `input_vals` are the evaluated input operand values.
    /// `output_size` is the byte-width of the output varnode (0 if no output).
    ///
    /// Default: log a warning and treat as no-op (returns 0 to any output).
    fn dispatch_userop(
        &self,
        emu: &mut Emulator,
        userop_name: &str,
        _input_vals: &[u64],
        _output_size: u32,
    ) -> Result<HleResult> {
        if answer_processor_userop(emu, userop_name, _input_vals) {
            return Ok(HleResult::Continue);
        }
        tracing::warn!(
            "Unimplemented USEROP: '{}'. Treating as no-op (returns 0).",
            userop_name
        );
        // A no-op behind a warning is a wrong value the run never mentions.
        // Recording it is what lets a report say which of the userops a corpus
        // reaches are actually answered.
        emu.note_unanswered_userop(userop_name);
        Ok(HleResult::Continue)
    }

    /// Variant of [`Self::dispatch_userop`] carrying exact byte widths of each
    /// operand (needed by width-sensitive ops such as x86 `OUT port, val`).
    /// Defaults to forwarding to [`Self::dispatch_userop`].
    fn dispatch_userop_sized(
        &self,
        emu: &mut Emulator,
        userop_name: &str,
        input_vals: &[u64],
        _input_sizes: &[u32],
        output_size: u32,
    ) -> Result<HleResult> {
        self.dispatch_userop(emu, userop_name, input_vals, output_size)
    }

    /// Capture private OS-layer mutable state for a concolic path snapshot.
    ///
    /// Implementations with private mutable state outside [`Emulator`] must
    /// either capture a restorable snapshot or return `Err` when complete
    /// restoration cannot be guaranteed (e.g., multi-task schedulers or
    /// deferred dynamic-linker tables).
    fn capture_concolic_state(
        &self,
    ) -> Result<Option<std::sync::Arc<dyn std::any::Any + Send + Sync>>> {
        Ok(None)
    }

    /// A rough count of the heap bytes a snapshot [`Self::capture_concolic_state`]
    /// produced holds, for the TTD runtime byte budget. An estimate (entries
    /// times a typical entry size), not an allocator measurement; an
    /// environment with no private state holds none.
    fn concolic_state_bytes(&self, _snapshot: &(dyn std::any::Any + Send + Sync)) -> usize {
        0
    }

    /// The content of a snapshot [`Self::capture_concolic_state`] produced,
    /// as deterministic text, for tests that compare two machines. This is a
    /// diagnostic description, not an equality contract. An environment with
    /// private state overrides it; the default says only that the snapshot is
    /// opaque.
    fn describe_concolic_state(&self, _snapshot: &(dyn std::any::Any + Send + Sync)) -> String {
        "opaque".to_string()
    }

    /// Whether two captured OS snapshots are semantically equal.
    ///
    /// The default is fail-closed: an opaque snapshot has no proven equality
    /// contract, so state-merging callers must not treat two independently
    /// captured snapshots as interchangeable. Implementations that can prove
    /// complete equality may override this.
    fn concolic_states_equal(
        &self,
        _a: &(dyn std::any::Any + Send + Sync),
        _b: &(dyn std::any::Any + Send + Sync),
    ) -> bool {
        false
    }

    /// Restore private OS-layer mutable state from a snapshot produced by
    /// [`Self::capture_concolic_state`].
    fn restore_concolic_state(
        &self,
        _snapshot: Option<&(dyn std::any::Any + Send + Sync)>,
    ) -> Result<()> {
        Ok(())
    }
}

/// Does this `CALLOTHER` mean "enter the kernel"?
///
/// Every architecture's SLEIGH spec names its own: x86 has `syscall` and
/// `sysenter`, aarch64's `svc` lifts to `CallSupervisor`, and ARM32's to
/// `software_interrupt`. The router used to test for the name *containing*
/// "syscall", which the last two do not, so those architectures could not make
/// a syscall at all.
///
/// The list itself is [`fission_sleigh::runtime::is_supervisor_call_userop`],
/// so a static report, the router and the decompiler read the same one. The
/// report and the router were separate for exactly one revision, and the
/// report answered "`software_interrupt`: nothing answers this" about a name
/// the router had been handling all along.
pub fn is_syscall_userop(name: &str) -> bool {
    fission_sleigh::runtime::is_supervisor_call_userop(name)
}

/// A `CALLOTHER` that is processor semantics rather than an OS service.
///
/// One enum, so the list of names and the behaviour cannot drift apart: a
/// static report asks [`classify_processor_userop`] whether a name is answered
/// at all, and [`answer_processor_userop`] answers it. Two separate match
/// statements would eventually disagree, and the report is only useful while
/// it tells the truth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessorUserop {
    /// The `ldxr`/`ldrex` side: mark the monitor.
    ExclusiveAccessMark,
    /// The `stxr`/`strex` side: did the monitor survive?
    ExclusiveMonitorPass,
    StoreExclusivePass,
    ClearExclusive,
    /// The status the exclusive store reports.
    ExclusiveMonitorStatus,
    /// Ordering against observers that do not exist here.
    Barrier,
    /// Advisory.
    Hint,
    /// Commit `ISAModeSwitch` to the decode context: ARM/Thumb interworking.
    SetIsaMode,
    /// `CPUID`, which SLEIGH splits into one userop per leaf.
    Cpuid,
    /// `RDTSC`: the cycle counter the guest reads to time itself.
    Rdtsc,
    /// Zero one AArch64 data-cache block.
    DataCacheZero,
    /// Clean/invalidate one AArch64 cache line by virtual address; drops any
    /// cached translated blocks on that page so self-modifying code sees the
    /// updated bytes.
    CacheInvalidateLine,
    /// Invalidate the whole instruction cache (`IC IALLU` / `IC IALLUIS`).
    CacheInvalidateAll,
    /// ARM CP15 c13,c0 thread-pointer read (TPIDRURO/TPIDRURW).
    ReadThreadPointer,
    /// ARM CP15 c13,c0 thread-pointer write.
    WriteThreadPointer,

    // ── ARMv7-M system registers ────────────────────────────────────────────
    GetMainStackPointer,
    SetMainStackPointer,
    GetProcessStackPointer,
    SetProcessStackPointer,
    GetMainStackLimit,
    SetMainStackLimit,
    GetProcessStackLimit,
    SetProcessStackLimit,
    GetBasePriority,
    SetBasePriority,
    EnableIrq,
    DisableIrq,
    IsIrqEnabled,
    EnableFault,
    DisableFault,
    IsFaultEnabled,
    IsCurrentModePrivileged,
    IsThreadMode,
    IsThreadModePrivileged,
    SetThreadModePrivileged,
    IsUsingMainStack,
    SetStackMode,
    CurrentExceptionNumber,
}

/// Which processor userop a name is, if any.
pub fn classify_processor_userop(name: &str) -> Option<ProcessorUserop> {
    use ProcessorUserop::*;
    Some(match name {
        // SLEIGH does not emit a bare `cpuid` for the leaves it knows: the
        // x86 spec branches on EAX and calls a userop named for that leaf,
        // so matching `"cpuid"` alone caught none of them. A real program's
        // C runtime asks on startup -- `cpuid_basic_info` was the one
        // unanswered CALLOTHER in a sweep of six of them.
        name if name.starts_with("cpuid") => Cpuid,

        // `RDTSC` is `tmp:8 = rdtsc(); EDX = tmp(4); EAX = tmp(0)` -- a
        // value, not a pointer. Both OS layers had an arm for it that only
        // logged, so the guest read whatever the previous CALLOTHER had left
        // in the result slot and called it a timestamp. Two reads could come
        // back equal, or backwards, and a loop that divides by the delta
        // divides by zero.
        "rdtsc" => Rdtsc,
        "DC_ZVA" => DataCacheZero,
        "DC_CVAU" | "DC_CIVAC" | "DC_CVAC" | "DC_CVAP" | "IC_IVAU" => CacheInvalidateLine,
        // SuperH `icbi`.
        "InvalidateCacheBlock" => CacheInvalidateLine,
        "IC_IALLU" | "IC_IALLUIS" => CacheInvalidateAll,
        "coproc_movefrom_User_RW_Thread_and_Process_ID"
        | "coproc_movefrom_User_R_Thread_and_Process_ID"
        | "coproc_movefrom_Privileged_only_Thread_and_Process_ID" => ReadThreadPointer,
        "coproc_moveto_User_RW_Thread_and_Process_ID"
        | "coproc_moveto_User_R_Thread_and_Process_ID"
        | "coproc_moveto_Privileged_only_Thread_and_Process_ID" => WriteThreadPointer,

        "ExclusiveAccess" => ExclusiveAccessMark,
        "ExclusiveMonitorPass" => ExclusiveMonitorPass,
        "hasExclusiveAccess" => StoreExclusivePass,
        "ClearExclusiveLocal" => ClearExclusive,
        "ExclusiveMonitorsStatus" => ExclusiveMonitorStatus,

        "DataMemoryBarrier"
        | "DataSynchronizationBarrier"
        | "InstructionSynchronizationBarrier"
        | "SpeculationBarrier"
        | "LOAcquire"
        | "LORelease"
        | "LOCK"
        | "UNLOCK"
        | "XACQUIRE"
        | "XRELEASE"
        // SuperH `ocbi`/`ocbp`/`ocbwb`/`synco`: there is no data cache and no
        // other observer.
        | "CacheBlockInvalidate"
        | "CacheBlockPurge"
        | "CacheBlockWriteBack"
        | "SynchronizeDataOperation" => Barrier,

        "HintPreloadData"
        | "HintPreloadDataForWrite"
        | "HintPreloadInstruction"
        | "HintDebug"
        | "HintYield" => Hint,

        "setISAMode" => SetIsaMode,

        "getMainStackPointer" => GetMainStackPointer,
        "setMainStackPointer" => SetMainStackPointer,
        "getProcessStackPointer" => GetProcessStackPointer,
        "setProcessStackPointer" => SetProcessStackPointer,
        "getMainStackPointerLimit" => GetMainStackLimit,
        "setMainStackPointerLimit" => SetMainStackLimit,
        "getProcessStackPointerLimit" => GetProcessStackLimit,
        // The second name is the one the ARMv8-M spec declares.
        "setProcessStackPointerLimit" | "setProcStackPointerLimit" => SetProcessStackLimit,
        "getBasePriority" => GetBasePriority,
        "setBasePriority" => SetBasePriority,
        "enableIRQinterrupts" => EnableIrq,
        "disableIRQinterrupts" => DisableIrq,
        "isIRQinterruptsEnabled" => IsIrqEnabled,
        "enableFIQinterrupts" => EnableFault,
        "disableFIQinterrupts" => DisableFault,
        "isFIQinterruptsEnabled" => IsFaultEnabled,
        "isCurrentModePrivileged" => IsCurrentModePrivileged,
        "isThreadMode" => IsThreadMode,
        "isThreadModePrivileged" => IsThreadModePrivileged,
        "setThreadModePrivileged" => SetThreadModePrivileged,
        "isUsingMainStack" => IsUsingMainStack,
        "setStackMode" => SetStackMode,
        "getCurrentExceptionNumber" => CurrentExceptionNumber,

        _ => return None,
    })
}

/// Userops whose meaning belongs to one architecture, answered only there.
///
/// A name is not a meaning: `stop` is declared as a pcodeop by about twenty
/// SLEIGH processors (RL78, HCS08/HCS12, 65816, S12Z, 78K0, Z8, 68000, Hexagon,
/// CSKY, ...) and on most of them it is a low-power halt, not what it is on the
/// EVM. So this is keyed on the language, and every other processor's `stop`
/// stays unanswered (an error under `UnansweredUseropPolicy::Fail`) until its
/// own semantics are modeled.
///
/// - HuC6280 `setClockLow`/`setClockHigh`/`st0`-`st2`: no machine state the
///   program can observe here.
/// - EVM `stop`: `STOP` lifts to `stop(); return [0:4];`. The userop is a
///   marker with no operands and no output; the termination is the `return`
///   that follows it, so there is nothing for the userop itself to do.
/// - JVM and Dalvik `fremOp`/`dremOp`: `frem`/`drem` and `rem-float`/
///   `rem-double`, the remainder of the truncating quotient with the sign of
///   the dividend (JVMS 6.5 frem; JLS 15.17.3), which is C's `fmod`. A NaN
///   result is Java's canonical one.
/// - Memory ordering, prefetch and cache maintenance compiled code uses
///   ([`orders_or_hints`]).
/// - FT32 `bit_insert` and `flip` compute a value ([`ft32_bit_insert`],
///   [`ft32_flip`]). They stay user operations because the p-code of a `flip`
///   is five mask-and-shift steps that nothing reads back as one operation.
fn answer_architecture_scoped_userop(emu: &mut Emulator, name: &str, inputs: &[u64]) -> bool {
    if emu.arch.name.starts_with("21264:") && answer_alpha_userop(emu, name, inputs) {
        return true;
    }
    if orders_or_hints(emu.arch.name, name) {
        emu.callother_result = 0;
        return true;
    }
    if emu.arch.name.starts_with("ft32:") {
        if let ("bit_insert" | "flip", &[value, operand]) = (name, inputs) {
            let answer = if name == "flip" {
                ft32_flip
            } else {
                ft32_bit_insert
            };
            emu.callother_result = u64::from(answer(value as u32, operand as u32));
            return true;
        }
    }
    if name == "stop" && emu.arch.name.starts_with("EVM:") {
        emu.callother_result = 0;
        return true;
    }
    // CSL/CSH change only the clock speed, which is not modelled. ST0/1/2 write
    // the video display controller, a device the emulator does not have.
    if emu.arch.name.starts_with("HuC6280:")
        && matches!(name, "setClockLow" | "setClockHigh" | "st0" | "st1" | "st2")
    {
        emu.callother_result = 0;
        return true;
    }
    if (emu.arch.name.starts_with("JVM:") || emu.arch.name.starts_with("Dalvik:"))
        && let [dividend, divisor, ..] = *inputs
    {
        match name {
            "fremOp" => {
                let rest = remainder(Format::Single, dividend.into(), divisor.into());
                emu.callother_result = rest.map_or(0x7fc0_0000, |bits| bits as u64);
                return true;
            }
            "dremOp" => {
                let rest = remainder(Format::Double, dividend.into(), divisor.into());
                emu.callother_result = rest.map_or(0x7ff8_0000_0000_0000, |bits| bits as u64);
                return true;
            }
            _ => {}
        }
    }
    if emu.arch.name.starts_with("SM83:") {
        match name {
            // A load or store that may reach a switchable RAM bank. Memory
            // here is flat, so the value passes through (the identity its
            // specification documents).
            "bank_ram" => {
                emu.callother_result = inputs.first().copied().unwrap_or(0);
                return true;
            }
            // A cartridge mapper register. An image that fits the 32 KiB ROM
            // window has no other bank to switch in, so the write has no
            // effect; a larger one needs a mapper model and stays unanswered.
            "mbc_write"
                if emu
                    .binary
                    .sections
                    .iter()
                    .all(|s| s.virtual_address + s.virtual_size <= 0x8000) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// Whether `name` is, on the language `arch`, an operation that orders memory
/// accesses, hints at them, or writes back or drops a cache line. One processor
/// running in program order has nothing to order, there is no cache to see, and
/// a write to code drops its translation by itself.
fn orders_or_hints(arch: &str, name: &str) -> bool {
    match arch.split(':').next() {
        Some("x86") => matches!(name, "clflush" | "clflushopt" | "clwb"),
        Some("AARCH64") => matches!(name, "Hint_Prefetch" | "Yield"),
        Some("MIPS") => matches!(name, "SYNC" | "synch" | "prefetch"),
        Some("PowerPC") => matches!(
            name,
            "sync"
                | "instructionSynchronize"
                | "enforceInOrderExecutionIO"
                | "dataCacheBlockTouch"
                | "dataCacheBlockTouchForStore"
                | "dataCacheBlockStore"
                | "dataCacheBlockFlush"
                | "instructionCacheBlockInvalidate"
        ),
        Some("RISCV") => matches!(name, "fence" | "fence.i"),
        _ => false,
    }
}

/// FT32 `bins`: the bits of `operand` above bit 9 go into `value` at the
/// position in bits 0-4, at the width in bits 5-8 (0 means 16).
fn ft32_bit_insert(value: u32, operand: u32) -> u32 {
    let width = match (operand >> 5) & 0xf {
        0 => 16,
        width => width,
    };
    let position = operand & 0x1f;
    let mask = ((1 << width) - 1) << position;
    (value & !mask) | (((operand >> 10) << position) & mask)
}

/// FT32 `flip`: bit `n` of `operand` swaps the adjacent groups of `2^n` bits
/// of `value`, so 31 reverses the bits and 24 the bytes.
fn ft32_flip(value: u32, operand: u32) -> u32 {
    const LOW_GROUPS: [u32; 5] = [
        0x5555_5555,
        0x3333_3333,
        0x0f0f_0f0f,
        0x00ff_00ff,
        0x0000_ffff,
    ];
    let mut flipped = value;
    for (n, low) in LOW_GROUPS.into_iter().enumerate() {
        if operand & (1 << n) != 0 {
            flipped = ((flipped & low) << (1 << n)) | ((flipped >> (1 << n)) & low);
        }
    }
    flipped
}

/// The Alpha userops (`alpha.sinc`), per the Alpha Architecture Handbook.
fn answer_alpha_userop(emu: &mut Emulator, name: &str, inputs: &[u64]) -> bool {
    /// The `AMASK` feature bits of the CPU `qemu-alpha` runs by default
    /// (EV67): BWX, FIX, CIX, MVI, precise traps and prefetch-with-modify.
    const AMASK_FEATURES: u64 = 0x1307;
    let arg = inputs.first().copied().unwrap_or(0);
    emu.callother_result = 0;
    match name {
        // Ordering only: one processor, executing in program order.
        "exception_barrier" | "trap_barrier" | "barrier" | "write_barrier" => {}
        // Advisory.
        "prefetch"
        | "write_hint_64"
        | "write_hint_64_evict_next"
        | "fetch"
        | "fetch_m"
        | "evict_cache_block" => {}
        "instruction_memory_barrier" => emu.block_cache.flush_all(),
        // `rduniq`/`wruniq`: the per-thread unique value, the thread pointer.
        "read_unique" => emu.callother_result = emu.fs_base,
        "write_unique" => emu.fs_base = arg,
        "cycle_counter" => return answer_processor_userop(emu, "rdtsc", &[]),
        // `AMASK` clears the bits of the features the processor has.
        "amask" => emu.callother_result = arg & !AMASK_FEATURES,
        _ => return false,
    }
    true
}

/// Answer a processor userop. Returns whether it was one.
///
/// The result, if the op has an output, is left in `emu.callother_result`.
///
/// # Why "do nothing" has to be said out loud
///
/// Several of these really are no-ops here, and it matters that they are
/// *listed* as such. An unanswered userop falls through to a warning and a
/// zero, and until it is named nobody can tell the two cases apart: "a
/// barrier, and one processor has nothing to order" reads exactly like "we
/// have no idea what this instruction does". The unanswered list is only a
/// work queue if the deliberate silences are taken out of it.
pub fn answer_processor_userop(emu: &mut Emulator, name: &str, inputs: &[u64]) -> bool {
    use ProcessorUserop::*;
    if answer_architecture_scoped_userop(emu, name, inputs) {
        return true;
    }
    let Some(op) = classify_processor_userop(name) else {
        return false;
    };
    let arg = |n: usize| inputs.get(n).copied().unwrap_or(0);
    emu.callother_result = 0;

    match op {
        // ── Exclusive access: ldxr/stxr, ldrex/strex ────────────────────────
        //
        // One processor and no other observer, so the monitor cannot be stolen
        // between the load and the store. The pass succeeds, and the store
        // reports success -- which is *zero*, because that is what the
        // architecture puts in the status register.
        //
        // Getting this wrong is not a small error. Both ARM specs pre-set the
        // status to "failed" and only overwrite it on the success path, so an
        // unanswered `ExclusiveMonitorPass` makes every compare-and-swap retry
        // loop spin for ever. The two aarch64 binaries in the dev corpus that
        // ran to the instruction budget without finishing were doing exactly
        // that, half a million times.
        // ── CPUID ───────────────────────────────────────────────────────────
        //
        // The userop returns a *pointer*: the x86 spec writes
        // `tmpptr = cpuid_<leaf>_info(EAX)` and the instruction then reads
        // EAX/EBX/EDX/ECX from `tmpptr + 0/4/8/12`. Answering zero therefore
        // does not mean "no features" -- it means the guest reads four
        // registers out of address zero, and gets whatever is there.
        //
        // What this claims to be is a decision, not a detail. Claiming more
        // than the emulator implements is the dangerous direction: a program
        // told it has AVX-512 will use it, and this emulator decodes those
        // registers to an empty handle. So: the x86-64 baseline and nothing
        // above it. Every program that runs on x86-64 at all already assumes
        // this much.
        Cpuid => {
            let leaf = arg(0);
            let (eax, ebx, edx, ecx) = cpuid_leaf(leaf);
            let Some(address) = emu.scratch_bytes(16) else {
                return false;
            };
            let mut bytes = [0u8; 16];
            bytes[0..4].copy_from_slice(&eax.to_le_bytes());
            bytes[4..8].copy_from_slice(&ebx.to_le_bytes());
            bytes[8..12].copy_from_slice(&edx.to_le_bytes());
            bytes[12..16].copy_from_slice(&ecx.to_le_bytes());
            if emu.state.write_ram_unwatched(address, &bytes).is_err() {
                return false;
            }
            emu.callother_result = address;
        }

        // Tied to instructions retired, so it advances with execution rather
        // than with wall clock -- a replay to the same step reads the same
        // count -- and nudged by one per read, so two back-to-back reads can
        // never come back equal.
        Rdtsc => {
            const CYCLES_PER_INSTRUCTION: u64 = 4;
            emu.tsc_reads = emu.tsc_reads.wrapping_add(1);
            emu.callother_result = emu
                .inst_count
                .saturating_mul(CYCLES_PER_INSTRUCTION)
                .saturating_add(emu.tsc_reads);
        }

        DataCacheZero => crate::arch::aarch64::data_cache_zero(emu, arg(0)),
        CacheInvalidateLine => emu.block_cache.invalidate_page(arg(0) & !0xfff),
        CacheInvalidateAll => emu.block_cache.flush_all(),

        // ARM user-mode TLS pointer (`mrc/mcr p15, 0, Rd, c13, c0, {2,3}`).
        // The guest's thread pointer is `%fs_base` in the shared CPU state; the
        // ARM kernel exposes the same value as TPIDRURO to user mode.
        ReadThreadPointer => emu.callother_result = emu.fs_base,
        WriteThreadPointer => emu.fs_base = arg(0),

        // The monitor is the A32/T32 one. AArch64's userops above keep
        // succeeding: its load-exclusives say nothing to open a monitor with.
        ExclusiveAccessMark => emu.cortex_m.exclusive_open = true,
        StoreExclusivePass => {
            emu.callother_result = u64::from(emu.cortex_m.exclusive_open);
            emu.cortex_m.exclusive_open = false;
        }
        ClearExclusive => emu.cortex_m.exclusive_open = false,
        ExclusiveMonitorPass => emu.callother_result = 1,
        ExclusiveMonitorStatus => emu.callother_result = 0,

        // A barrier orders this processor's accesses against what another
        // observer can see. There is no other observer, and this emulator
        // executes one instruction at a time in program order.
        Barrier => {}
        // Advisory by definition: a prefetch that does not happen changes
        // timing, and there is no timing here.
        Hint => {}

        // ── ARM/Thumb interworking ──────────────────────────────────────────
        SetIsaMode => emu.commit_isa_mode(),

        // ── ARMv7-M system registers ────────────────────────────────────────
        //
        // `sp` is the *active* stack pointer, banked by `CONTROL.SPSEL`, so
        // only the inactive one is stored. Reading the active one has to go
        // through `sp` or it reports a stale bank.
        GetMainStackPointer => {
            emu.callother_result = if emu.cortex_m.process_stack_active {
                emu.cortex_m.banked_sp
            } else {
                emu.read_stack_pointer()
            };
        }
        SetMainStackPointer => {
            if emu.cortex_m.process_stack_active {
                emu.cortex_m.banked_sp = arg(0);
            } else {
                let _ = emu.write_stack_pointer(arg(0));
            }
        }
        GetProcessStackPointer => {
            emu.callother_result = if emu.cortex_m.process_stack_active {
                emu.read_stack_pointer()
            } else {
                emu.cortex_m.banked_sp
            };
        }
        SetProcessStackPointer => {
            if emu.cortex_m.process_stack_active {
                let _ = emu.write_stack_pointer(arg(0));
            } else {
                emu.cortex_m.banked_sp = arg(0);
            }
        }
        GetMainStackLimit => emu.callother_result = emu.cortex_m.main_stack_limit,
        SetMainStackLimit => emu.cortex_m.main_stack_limit = arg(0),
        GetProcessStackLimit => emu.callother_result = emu.cortex_m.process_stack_limit,
        SetProcessStackLimit => emu.cortex_m.process_stack_limit = arg(0),

        GetBasePriority => emu.callother_result = emu.cortex_m.base_priority,
        SetBasePriority => emu.cortex_m.base_priority = arg(0),

        // No interrupt controller is wired to this emulator, so the masks are
        // recorded and nothing is ever delivered either way. Firmware that
        // reads one back sees what it wrote, which is the part it can tell.
        EnableIrq => emu.cortex_m.irq_enabled = true,
        DisableIrq => emu.cortex_m.irq_enabled = false,
        IsIrqEnabled => emu.callother_result = u64::from(emu.cortex_m.irq_enabled),
        EnableFault => emu.cortex_m.fault_enabled = true,
        DisableFault => emu.cortex_m.fault_enabled = false,
        IsFaultEnabled => emu.callother_result = u64::from(emu.cortex_m.fault_enabled),

        IsCurrentModePrivileged => {
            emu.callother_result = u64::from(emu.cortex_m.current_mode_privileged());
        }
        IsThreadMode => emu.callother_result = u64::from(emu.cortex_m.in_thread_mode()),
        IsThreadModePrivileged => {
            emu.callother_result = u64::from(emu.cortex_m.thread_mode_privileged);
        }
        SetThreadModePrivileged => emu.cortex_m.thread_mode_privileged = arg(0) != 0,
        IsUsingMainStack => {
            emu.callother_result = u64::from(!emu.cortex_m.process_stack_active);
        }
        // The argument is "main stack selected", so selecting the other one
        // swaps which pointer lives in `sp`.
        SetStackMode => {
            let want_process = arg(0) == 0;
            if want_process != emu.cortex_m.process_stack_active {
                let active = emu.read_stack_pointer();
                let _ = emu.write_stack_pointer(emu.cortex_m.banked_sp);
                emu.cortex_m.banked_sp = active;
                emu.cortex_m.process_stack_active = want_process;
            }
        }
        CurrentExceptionNumber => {
            emu.callother_result = u64::from(emu.cortex_m.exception_number);
        }
    }
    true
}

/// What this processor answers for one CPUID leaf: `(EAX, EBX, EDX, ECX)`.
///
/// The x86-64 baseline, deliberately. Every feature claimed here is one the
/// guest may then use, and a claim the emulator cannot honour is worse than
/// an absent one -- a program told it has AVX-512 will reach for registers
/// this emulator decodes to an empty handle. Everything a 64-bit program is
/// already entitled to assume is claimed; nothing else is.
fn cpuid_leaf(leaf: u64) -> (u32, u32, u32, u32) {
    match leaf {
        // Leaf 0: the highest leaf this answers, and the vendor string in
        // EBX:EDX:ECX. "GenuineIntel" rather than something invented, because
        // runtime libraries switch on it and an unknown vendor sends them
        // down paths nobody tests.
        0 => (1, 0x756e_6547, 0x4965_6e69, 0x6c65_746e),

        // Leaf 1: family/model/stepping, then the feature words. EDX carries
        // the ones x86-64 guarantees -- FPU, TSC, CMOV, MMX, FXSR, SSE, SSE2
        // -- and ECX carries none, so SSE3 and everything after it reads as
        // absent and the guest takes its portable path.
        1 => {
            const FPU: u32 = 1 << 0;
            const TSC: u32 = 1 << 4;
            const MSR: u32 = 1 << 5;
            const PAE: u32 = 1 << 6;
            const CX8: u32 = 1 << 8;
            const CMOV: u32 = 1 << 15;
            const MMX: u32 = 1 << 23;
            const FXSR: u32 = 1 << 24;
            const SSE: u32 = 1 << 25;
            const SSE2: u32 = 1 << 26;
            let edx = FPU | TSC | MSR | PAE | CX8 | CMOV | MMX | FXSR | SSE | SSE2;
            // Family 6, model 15, stepping 1: an ordinary 64-bit part.
            (0x0000_06F1, 0, edx, 0)
        }

        // Anything else: all zeroes, which for a leaf above the reported
        // maximum is what a real processor returns.
        _ => (0, 0, 0, 0),
    }
}

#[cfg(test)]
mod tests {
    use super::classify_processor_userop;

    #[test]
    fn aarch64_cache_maintenance_userops_are_classified() {
        for name in [
            "DC_CVAU",
            "DC_CIVAC",
            "DC_CVAC",
            "DC_CVAP",
            "IC_IVAU",
            "IC_IALLU",
            "IC_IALLUIS",
        ] {
            assert!(
                classify_processor_userop(name).is_some(),
                "expected AArch64 cache maintenance userop `{name}` to be classified"
            );
        }
    }
}
