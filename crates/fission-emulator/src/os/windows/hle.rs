mod console_io;
mod dispatch;
mod memory_and_crt;
mod modules;
mod seh;
mod strings;
#[cfg(test)]
mod tests;

pub(super) use console_io::{read_string, read_wide_string};
pub(super) use memory_and_crt::heap_alloc_mapped;
pub(crate) use modules::DUPLICATED_SELF_HANDLE;

use crate::core::Emulator;
use crate::os::env::{HleResult, OsEnvironment};
use crate::os::windows::crt_data::CrtGlobals;
use crate::os::windows::heap::DummyHeap;
use crate::os::windows::imports::{ImportTable, SharedImportTable};
use crate::os::windows::ldr::MappedDlls;
use crate::os::windows::legacy_api::LegacyState;
use crate::os::windows::threads::{StartConvention, WindowsThreads};
use crate::pcode::state::MachineState;
use anyhow::Result;
use fission_loader::loader::LoadedBinary;
use seh::{STATUS_ILLEGAL_INSTRUCTION, raise_x86_32_seh_at};
use std::sync::Mutex;

/// The one instant this process believes it started at: 2026-01-01T00:00:00Z.
/// Fixed, because a replay has to read the same clock.
const FIXED_EPOCH_SECONDS: u64 = 1_767_225_600;
/// Seconds between the FILETIME epoch (1601) and the Unix one.
const FILETIME_UNIX_OFFSET_SECONDS: u64 = 11_644_473_600;
/// The same instant in FILETIME units, 100 ns since 1601.
pub(crate) const FIXED_FILETIME_BASE: u64 =
    (FIXED_EPOCH_SECONDS + FILETIME_UNIX_OFFSET_SECONDS) * 10_000_000;

/// How long the machine had been up when this process started. The clocks
/// that count from boot -- `GetTickCount`, `QueryPerformanceCounter`,
/// `InterruptTime` -- start here rather than at zero: zero is not a value
/// they take on a running machine, and the Go runtime stops on it
/// ("nanotime returning zero"). Fixed, for the same reason the epoch is.
pub(crate) const UPTIME_AT_START_MS: u64 = 60_000;

/// Milliseconds since boot.
fn uptime_ms(emu: &Emulator) -> u64 {
    UPTIME_AT_START_MS.wrapping_add(emu.tick_count)
}

/// Move the process clock forward. `KUSER_SHARED_DATA` carries the same clock
/// and is read without a call, so it moves with it.
pub(crate) fn advance_clock(emu: &mut Emulator, ms: u64) {
    emu.tick_count = emu.tick_count.wrapping_add(ms);
    if let Err(error) =
        crate::os::windows::peb_teb::write_shared_user_time(&mut emu.state, emu.tick_count)
    {
        tracing::warn!("KUSER_SHARED_DATA clock not updated: {error:#}");
    }
}

/// Standard handle cookies returned by GetStdHandle (and accepted by WriteFile).
const STD_INPUT_HANDLE: u64 = 0x50;
const STD_OUTPUT_HANDLE: u64 = 0x51;
const STD_ERROR_HANDLE: u64 = 0x52;
/// Legacy cookie used by older HLE paths.
const LEGACY_STDOUT: u64 = 0x77777777;

/// Windows PE execution environment.
///
/// - Import patching: overwrites IAT entries with sequential magic trampolines.
/// - Stub resolution: maps magic address back to import name (O(1) table).
/// - GetProcAddress allocates new magic stubs into the same table.
/// - HLE dispatch: emulates Win32 API functions by name.
/// One `_initterm` call in progress.
///
/// `_initterm` walks a table of function pointers and calls each one, so the
/// stub cannot answer in a single step: it has to hand control back to the
/// guest and be re-entered when that constructor returns. This is the cursor
/// it resumes from.
#[derive(Debug, Clone, Copy)]
struct InitTermCall {
    /// Next table slot to call.
    cursor: u64,
    /// One past the last slot.
    end: u64,
    /// Where the guest's own `call _initterm` wanted to return to. The stub
    /// overwrites the return slot with its own address to get re-entered, so
    /// this is the only copy.
    caller_return: u64,
    /// Stack pointer at entry, which is what tells a re-entry (SP is one slot
    /// higher, the constructor having popped our address) from a fresh
    /// nested call.
    entry_sp: u64,
}

pub struct WindowsEnv {
    pub heap: Mutex<DummyHeap>,
    imports: SharedImportTable,
    /// The synthetic system DLLs and where each is mapped: what a module
    /// handle names.
    dlls: Mutex<MappedDlls>,
    /// What `SetCurrentDirectory*` last stored.
    /// As `SetCurrentDirectoryA` was given it; UTF-8 when set by the wide call.
    current_dir: Mutex<Vec<u8>>,
    /// `_initterm` calls in progress, innermost last.
    initterm: Mutex<Vec<InitTermCall>>,
    /// Built when imports are patched, because the IAT points into it.
    crt_globals: Mutex<Option<CrtGlobals>>,
    /// Primary PE module `(image_base, image_size, is_64bit, exe_name)`.
    image: Mutex<Option<(u64, u64, bool, String)>>,
    /// Guest threads, events and TLS. See `os::windows::threads`.
    threads: Mutex<WindowsThreads>,
    /// `Local*`/`Global*` lock counts. See `os::windows::legacy_api`.
    pub(super) legacy: Mutex<LegacyState>,
    /// Active 32-bit SEH handler invocations waiting on `FissionSehReturn`.
    seh_frames: Mutex<Vec<SehInvocation>>,
}

#[derive(Debug, Clone)]
struct SehInvocation {
    context_ptr: u64,
    exc_record_ptr: u64,
    /// Where the handler's arguments are, reused for the next handler.
    frame_sp: u64,
    /// The registration record after the one whose handler is running.
    next_record: u32,
    /// Handlers called for this exception so far.
    depth: u32,
}

/// A 32-bit guest called an import the emulator has no handler for, and the
/// stack-cleanup table does not say how many argument bytes that API's
/// callee pops. Returning to the guest would be a guess: pop too few and every
/// later `ESP`-relative access is off by the difference, pop too many and it
/// is off the other way, and the run looks fine until it reads a wrong local.
/// The run stops here instead; add the API, and its entry in
/// `win32_stdcall_pop_known`, to continue.
///
/// Downcast the error `Emulator::run` returns to find it:
/// `error.downcast_ref::<UnmodelledStdcall>()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnmodelledStdcall {
    /// The API's name as the guest imported it, without the DLL.
    pub api: String,
}

impl std::fmt::Display for UnmodelledStdcall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "unmodelled Win32 API `{}`: no handler, and its callee-cleaned argument size is \
             unknown, so the guest's stack cannot be returned to",
            self.api
        )
    }
}

impl std::error::Error for UnmodelledStdcall {}

impl WindowsEnv {
    pub fn new() -> Self {
        Self {
            heap: Mutex::new(DummyHeap::new(0x20000000)), // Dummy heap base
            imports: Mutex::new(ImportTable::default()),
            dlls: Mutex::new(MappedDlls::default()),
            current_dir: Mutex::new(b"C:\\".to_vec()),
            initterm: Mutex::new(Vec::new()),
            crt_globals: Mutex::new(None),
            image: Mutex::new(None),
            threads: Mutex::new(WindowsThreads::default()),
            legacy: Mutex::new(LegacyState::default()),
            seh_frames: Mutex::new(Vec::new()),
        }
    }
}

/// The name of the stub a thread's start routine returns to.
const THREAD_RETURN_STUB: &str = "FissionThreadReturn";
const CREATE_SUSPENDED: u64 = 0x4;
const CREATE_EVENT_MANUAL_RESET: u64 = 0x1;
const CREATE_EVENT_INITIAL_SET: u64 = 0x2;

impl WindowsEnv {
    /// The trampoline address for the API `name`, allocated on first use.
    ///
    /// For an embedder that restores a process image whose import slots hold
    /// real system-DLL addresses and patches them itself (`fission-fuzz`'s
    /// Windows snapshot harness): the slot gets this address, and a call
    /// through it reaches [`OsEnvironment::dispatch_hle`] under `name`. Only
    /// meaningful after [`OsEnvironment::patch_imports`] has run, because that
    /// is where the environment learns the process is 32 bits wide and picks
    /// its trampoline region.
    pub fn import_stub(&self, name: &str) -> u64 {
        self.imports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stub_for(name)
    }

    fn sync_heap_base(&self, emu: &Emulator) -> u64 {
        let mut heap = self.heap.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(info) = emu.pe_image_info.as_ref() {
            let min_next = info.heap_base.saturating_add(0x20000);
            if heap.allocations.is_empty() {
                if heap.base_addr != info.heap_base {
                    heap.base_addr = info.heap_base;
                    // Reserve [heap_base, heap_base + 0x20000) because image_info places
                    // guest path strings at heap_base + 0x10000.
                    heap.next_addr = min_next;
                } else if heap.next_addr < min_next {
                    heap.next_addr = min_next;
                }
            }
        }
        heap.base_addr
    }

    /// Whether returning from `func_name` would be a guess about the stack:
    /// the convention's callee pops bytes the table does not know, and the
    /// import came from a DLL that is not a C runtime (a C runtime's exports
    /// are `cdecl`, so for those popping nothing is the right answer).
    fn stack_cleanup_unknown(&self, emu: &Emulator, func_name: &str) -> bool {
        !emu.arch.cc.callee_pop_known(func_name)
            && self
                .imports
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .is_win32_import(func_name)
    }

    fn lock_threads(&self) -> std::sync::MutexGuard<'_, WindowsThreads> {
        self.threads.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Create a guest thread, or `None` if there is no room for its stack or
    /// TEB (the API then reports failure).
    fn spawn_thread(
        &self,
        emu: &mut Emulator,
        start: u64,
        parameter: u64,
        stack_size: u64,
        suspended: bool,
        convention: StartConvention,
    ) -> Result<Option<(u64, u64)>> {
        let return_stub = self
            .imports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .stub_for(THREAD_RETURN_STUB);
        match self.lock_threads().create_thread(
            emu,
            start,
            parameter,
            stack_size,
            suspended,
            convention,
            return_stub,
        ) {
            Ok(created) => {
                tracing::info!(
                    "thread {} created at 0x{start:X} (handle 0x{:X})",
                    created.1,
                    created.0
                );
                Ok(Some(created))
            }
            Err(error) => {
                tracing::warn!("thread creation failed: {error:#}");
                Ok(None)
            }
        }
    }
}

impl Default for WindowsEnv {
    fn default() -> Self {
        Self::new()
    }
}

/// Everything [`WindowsEnv`] holds that a run changes: the heap, the import
/// table (`GetProcAddress` adds trampolines), `_initterm` re-entry cursors,
/// the CRT data page's addresses, the cooperative threads and the legacy
/// calls' lock counts. A TTD seek
/// puts all of it back, so a replayed `HeapAlloc` returns the pointer the
/// straight run got and a replayed thread switch picks the same thread.
#[derive(Debug)]
struct WindowsEnvSnapshot {
    heap: DummyHeap,
    imports: ImportTable,
    dlls: MappedDlls,
    current_dir: Vec<u8>,
    initterm: Vec<InitTermCall>,
    crt_globals: Option<CrtGlobals>,
    image: Option<(u64, u64, bool, String)>,
    threads: WindowsThreads,
    legacy: LegacyState,
    seh_frames: Vec<SehInvocation>,
}

impl OsEnvironment for WindowsEnv {
    fn capture_concolic_state(
        &self,
    ) -> Result<Option<std::sync::Arc<dyn std::any::Any + Send + Sync>>> {
        Ok(Some(std::sync::Arc::new(WindowsEnvSnapshot {
            heap: self.heap.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            imports: self
                .imports
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            dlls: self.dlls.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            current_dir: self
                .current_dir
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            initterm: self
                .initterm
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            crt_globals: *self.crt_globals.lock().unwrap_or_else(|e| e.into_inner()),
            image: self.image.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            threads: self
                .threads
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            legacy: self
                .legacy
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
            seh_frames: self
                .seh_frames
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clone(),
        })))
    }

    fn concolic_state_bytes(&self, snapshot: &(dyn std::any::Any + Send + Sync)) -> usize {
        snapshot
            .downcast_ref::<WindowsEnvSnapshot>()
            .map_or(0, |saved| {
                std::mem::size_of::<WindowsEnvSnapshot>()
                    + saved.heap.allocations.len() * 48
                    + saved.imports.approx_bytes()
                    + saved.dlls.approx_bytes()
                    + saved.current_dir.len()
                    + saved.initterm.len() * std::mem::size_of::<InitTermCall>()
                    + saved.threads.approx_bytes()
                    + saved.legacy.locks.len() * 48
                    + saved.seh_frames.len() * std::mem::size_of::<SehInvocation>()
            })
    }

    fn describe_concolic_state(&self, snapshot: &(dyn std::any::Any + Send + Sync)) -> String {
        match snapshot.downcast_ref::<WindowsEnvSnapshot>() {
            Some(saved) => format!("{saved:?}"),
            None => "mismatched snapshot type".to_string(),
        }
    }

    fn restore_concolic_state(
        &self,
        snapshot: Option<&(dyn std::any::Any + Send + Sync)>,
    ) -> Result<()> {
        let Some(any) = snapshot else {
            anyhow::bail!("missing WindowsEnv state snapshot during restore");
        };
        let Some(saved) = any.downcast_ref::<WindowsEnvSnapshot>() else {
            anyhow::bail!("mismatched OS state snapshot type for WindowsEnv");
        };
        *self.heap.lock().unwrap_or_else(|e| e.into_inner()) = saved.heap.clone();
        *self.imports.lock().unwrap_or_else(|e| e.into_inner()) = saved.imports.clone();
        *self.dlls.lock().unwrap_or_else(|e| e.into_inner()) = saved.dlls.clone();
        *self.current_dir.lock().unwrap_or_else(|e| e.into_inner()) = saved.current_dir.clone();
        *self.initterm.lock().unwrap_or_else(|e| e.into_inner()) = saved.initterm.clone();
        *self.crt_globals.lock().unwrap_or_else(|e| e.into_inner()) = saved.crt_globals;
        *self.image.lock().unwrap_or_else(|e| e.into_inner()) = saved.image.clone();
        *self.threads.lock().unwrap_or_else(|e| e.into_inner()) = saved.threads.clone();
        *self.legacy.lock().unwrap_or_else(|e| e.into_inner()) = saved.legacy.clone();
        *self.seh_frames.lock().unwrap_or_else(|e| e.into_inner()) = saved.seh_frames.clone();
        Ok(())
    }

    fn patch_imports(&self, state: &mut MachineState, binary: &LoadedBinary) -> Result<()> {
        // The data page has to exist before the IAT is written, because some
        // of those slots point into it.
        let globals = CrtGlobals::build(state, binary.inner().is_64bit)?;
        *self.crt_globals.lock().unwrap_or_else(|e| e.into_inner()) = Some(globals);
        let mut imports = self.imports.lock().unwrap_or_else(|e| e.into_inner());
        imports.patch_iat(state, binary, &globals)?;
        if binary.format != "PE" {
            return Ok(());
        }
        // Programs without an import table find their APIs through
        // `PEB.Ldr`; the module list's stubs follow the IAT's trampolines.
        let inner = binary.inner();
        let image_size = inner
            .sections
            .iter()
            .map(|s| s.virtual_address.saturating_add(s.virtual_size))
            .max()
            .map_or(0, |end| end.saturating_sub(inner.image_base));
        let exe_name = std::path::Path::new(&inner.path)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("image.exe");
        *self.image.lock().unwrap_or_else(|e| e.into_inner()) = Some((
            inner.image_base,
            image_size,
            inner.is_64bit,
            exe_name.to_string(),
        ));
        let dlls = crate::os::windows::ldr::install(
            state,
            inner.is_64bit,
            inner.image_base,
            image_size,
            inner.entry_point,
            exe_name,
            &mut imports,
        )?;
        *self.dlls.lock().unwrap_or_else(|e| e.into_inner()) = dlls;
        Ok(())
    }

    fn prepare_emulated_unpack(
        &self,
        state: &mut MachineState,
        binary: &LoadedBinary,
    ) -> Result<std::collections::BTreeMap<u64, u64>> {
        if binary.format != "PE" {
            return Ok(Default::default());
        }
        let imports = self.imports.lock().unwrap_or_else(|e| e.into_inner());
        self.dlls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .redirect_iat(state, binary, &imports)
    }

    fn resolve_stub(&self, _binary: &LoadedBinary, magic_addr: u64) -> Option<String> {
        self.imports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .resolve(magic_addr)
    }

    fn describe_import_stub(
        &self,
        _binary: &LoadedBinary,
        magic_addr: u64,
    ) -> Option<(Option<String>, String)> {
        self.imports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .describe(magic_addr)
    }

    fn magic_range(&self) -> (u64, u64) {
        self.imports
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .magic_range()
    }

    fn dispatch_hle(&self, emu: &mut Emulator, func_name: &str) -> Result<HleResult> {
        self.dispatch_hle_inner(emu, func_name)
    }

    fn dispatch_illegal_instruction(
        &self,
        emu: &mut Emulator,
        fault_pc: u64,
    ) -> Result<Option<u64>> {
        if emu.arch.pointer_size == 4 && emu.arch.name.starts_with("x86:") {
            return raise_x86_32_seh_at(emu, self, STATUS_ILLEGAL_INSTRUCTION, fault_pc);
        }
        Ok(None)
    }

    fn dispatch_userop(
        &self,
        emu: &mut Emulator,
        userop_name: &str,
        inputs: &[u64],
        output_size: u32,
    ) -> Result<HleResult> {
        self.dispatch_userop_inner(emu, userop_name, inputs, output_size)
    }
}
