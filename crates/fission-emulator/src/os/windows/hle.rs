use crate::core::Emulator;
use crate::os::env::{HleResult, OsEnvironment};
use crate::os::windows::crt_data::CrtGlobals;
use crate::os::windows::files;
use crate::os::windows::heap::DummyHeap;
use crate::os::windows::imports::{ImportTable, SharedImportTable};
use crate::os::windows::ldr::MappedDlls;
use crate::os::windows::legacy_api::{self, LegacyState};
use crate::os::windows::threads::{StartConvention, WindowsThreads};
use crate::pcode::state::MachineState;
use anyhow::Result;
use fission_loader::loader::LoadedBinary;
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
        tracing::info!("HLE Intercept: {}", func_name);
        emu.metrics.note_userop(&format!("win32:{func_name}"));
        let globals = *self.crt_globals.lock().unwrap_or_else(|e| e.into_inner());
        match func_name {
            "LoadLibraryA" | "LoadLibraryExA" => handle_load_library_a(emu, self)?,
            "LoadLibraryW" | "LoadLibraryExW" => handle_load_library_w(emu, self)?,
            "GetProcAddress" => handle_get_proc_address(emu, self)?,
            "FreeLibrary" => {
                emu.write_return_val(1)?;
            }
            "VirtualAlloc" | "VirtualAllocEx" => handle_virtual_alloc(emu)?,
            "VirtualFree" | "VirtualFreeEx" => {
                let addr = emu.read_arg(0).unwrap_or(0);
                let size = emu.read_arg(1).unwrap_or(0);
                let free_type = emu.read_arg(2).unwrap_or(0);
                let free_size = if (free_type & 0x8000) != 0 {
                    // MEM_RELEASE (0x8000): dwSize must be 0 per MSDN.
                    // Release the entire region starting at or containing addr.
                    if size > 0 {
                        size
                    } else if let Some(m) = emu
                        .state
                        .page_map
                        .mappings()
                        .iter()
                        .find(|m| m.contains(addr) || m.start == (addr & !0xFFFu64))
                    {
                        m.end.saturating_sub(addr & !0xFFFu64)
                    } else {
                        0x1000
                    }
                } else {
                    size
                };
                if free_size > 0 {
                    emu.block_cache.invalidate_range(addr, free_size);
                    emu.state.page_map.unmap_region(addr, free_size);
                }
                emu.win_last_error = 0;
                emu.write_return_val(1)?;
            }
            "VirtualProtect" => handle_virtual_protect(emu)?,
            "VirtualQuery" => handle_virtual_query(emu)?,

            // Heap
            "GetProcessHeap" => {
                let heap = self.sync_heap_base(emu);
                emu.write_return_val(heap)?;
            }
            "HeapCreate" => {
                let heap = self.sync_heap_base(emu);
                emu.write_return_val(heap)?;
            }
            "HeapAlloc" | "RtlAllocateHeap" => handle_heap_alloc(emu, self)?,
            "HeapFree" | "RtlFreeHeap" => handle_heap_free(emu, self)?,
            "HeapReAlloc" => handle_heap_realloc(emu, self)?,
            "HeapSize" => {
                let _h = emu.read_arg(0)?;
                let _f = emu.read_arg(1)?;
                let _p = emu.read_arg(2)?;
                emu.write_return_val(0x1000)?;
            }

            // Console / stdio / CRT bootstrap
            "GetStdHandle" => handle_get_std_handle(emu)?,
            "GetConsoleMode" => handle_get_console_mode(emu)?,
            "SetConsoleMode" => {
                emu.write_return_val(1)?;
            }
            "WriteConsoleA" => handle_write_console_a(emu)?,
            "WriteFile" => match files::file_argument(emu)? {
                Some(fd) => files::write_file(emu, fd)?,
                None => handle_write_file(emu)?,
            },
            "WriteConsoleW" => handle_write_console_w(emu)?,
            "ReadConsoleA" => handle_read_console_a(emu)?,
            "ReadFile" => {
                let handle = emu.read_arg(0)?;
                match files::descriptor_for_handle(emu, handle) {
                    Some(fd) => files::read_file(emu, fd)?,
                    None if is_console_or_stdout_handle(handle) => handle_read_console_a(emu)?,
                    None => files::bad_handle(emu)?,
                }
            }
            "ReadConsoleW" => handle_read_console_w(emu)?,
            "AllocConsole" | "AttachConsole" | "FreeConsole" => {
                emu.write_return_val(1)?;
            }
            "FlushFileBuffers" | "SetEndOfFile" => {
                emu.write_return_val(1)?;
            }
            "CreateFileA" => handle_create_file_a(emu)?,
            "CreateFileW" => handle_create_file_w(emu)?,
            "GetFileSize" => match files::file_argument(emu)? {
                Some(fd) => files::get_file_size(emu, fd)?,
                None => emu.write_return_val(0)?,
            },
            "GetFileSizeEx" => match files::file_argument(emu)? {
                Some(fd) => files::get_file_size_ex(emu, fd)?,
                None => emu.write_return_val(0)?,
            },
            "SetFilePointer" => match files::file_argument(emu)? {
                Some(fd) => files::set_file_pointer(emu, fd)?,
                None => files::set_file_pointer_bad_handle(emu, false)?,
            },
            "SetFilePointerEx" => match files::file_argument(emu)? {
                Some(fd) => files::set_file_pointer_ex(emu, fd)?,
                None => files::set_file_pointer_bad_handle(emu, true)?,
            },
            "GetStartupInfoA" => handle_get_startup_info_a(emu)?,
            "GetStartupInfoW" => handle_get_startup_info_w(emu)?,
            "GetACP" | "GetOEMCP" => {
                emu.write_return_val(65001)?;
            } // UTF-8
            "IsProcessorFeaturePresent" => {
                emu.write_return_val(0)?;
            }
            // Zero means the call failed, and a caller is entitled to stop
            // there: the Go runtime does, with "Unable to determine system
            // directory", before it reaches `main`.
            "GetSystemDirectoryA" => handle_directory_a(emu, SYSTEM_DIRECTORY)?,
            "GetSystemDirectoryW" => handle_directory_w(emu, SYSTEM_DIRECTORY)?,
            "GetWindowsDirectoryA" => handle_directory_a(emu, WINDOWS_DIRECTORY)?,
            "GetWindowsDirectoryW" => handle_directory_w(emu, WINDOWS_DIRECTORY)?,
            "GetCurrentDirectoryA" | "GetCurrentDirectoryW" => {
                let dir = self
                    .current_dir
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .clone();
                if func_name == "GetCurrentDirectoryW" {
                    handle_current_directory_w(emu, &String::from_utf8_lossy(&dir))?;
                } else {
                    handle_current_directory_a(emu, &dir)?;
                }
            }
            "SetCurrentDirectoryA" => handle_set_current_directory(emu, self, false)?,
            "SetCurrentDirectoryW" => handle_set_current_directory(emu, self, true)?,
            "FlsAlloc" => {
                emu.write_return_val(1)?;
            }
            "FlsGetValue" => {
                emu.write_return_val(0)?;
            }
            "FlsSetValue" | "FlsFree" => {
                emu.write_return_val(1)?;
            }
            // Thread / Sync / process identity
            "CreateThread" | "_beginthreadex" => {
                // (attributes, stack size, start, parameter, flags, &id)
                let stack_size = emu.read_arg(1)?;
                let start = emu.read_arg(2)?;
                let parameter = emu.read_arg(3)?;
                let flags = emu.read_arg(4)?;
                let id_out = emu.read_arg(5)?;
                let handle = self.spawn_thread(
                    emu,
                    start,
                    parameter,
                    stack_size,
                    flags & CREATE_SUSPENDED != 0,
                    StartConvention::Stdcall,
                )?;
                if let Some((handle, tid)) = handle {
                    if id_out != 0 {
                        emu.hle_write(id_out, &(tid as u32).to_le_bytes())?;
                    }
                    emu.write_return_val(handle)?;
                } else {
                    emu.write_return_val(0)?;
                }
            }
            "_beginthread" => {
                // (start, stack size, argument) -> handle, or -1
                let start = emu.read_arg(0)?;
                let stack_size = emu.read_arg(1)?;
                let parameter = emu.read_arg(2)?;
                let handle = self.spawn_thread(
                    emu,
                    start,
                    parameter,
                    stack_size,
                    false,
                    StartConvention::Cdecl,
                )?;
                emu.write_return_val(handle.map_or(u64::MAX, |(h, _)| h))?;
            }
            "ExitThread" | "_endthreadex" => {
                let code = emu.read_arg(0).unwrap_or(0) as u32;
                return self.lock_threads().exit_current(emu, code);
            }
            "_endthread" => return self.lock_threads().exit_current(emu, 0),
            SEH_RETURN_STUB => return handle_seh_return(emu, self),
            THREAD_RETURN_STUB => {
                // A start routine returned: its value is the exit code.
                let code = emu.read_register_u64(emu.arch.cc.return_reg())? as u32;
                return self.lock_threads().exit_current(emu, code);
            }
            "ResumeThread" => {
                let handle = emu.read_arg(0)?;
                let previous = self.lock_threads().resume_thread(handle);
                emu.write_return_val(previous)?;
            }
            "SuspendThread" => {
                // A thread here runs only when the running one gives way, so
                // another thread is never mid-instruction to be suspended,
                // and its context is not exposed to `GetThreadContext`.
                // -1 is the documented failure; the Go runtime treats it as
                // "the thread has gone" and drops the preemption request.
                emu.write_return_val(crate::os::windows::threads::WAIT_FAILED)?;
            }
            "GetExitCodeThread" => {
                let handle = emu.read_arg(0)?;
                let out = emu.read_arg(1)?;
                match self.lock_threads().exit_code(handle) {
                    Some(code) => {
                        if out != 0 {
                            emu.hle_write(out, &(code as u32).to_le_bytes())?;
                        }
                        emu.write_return_val(1)?;
                    }
                    None => emu.write_return_val(0)?,
                }
            }
            // Events: (attributes, manual reset, initial state, name) and the
            // Ex form (attributes, name, flags, access).
            "CreateEventA" | "CreateEventW" => {
                let manual = emu.read_arg(1)? & 0xFFFF_FFFF != 0;
                let initial = emu.read_arg(2)? & 0xFFFF_FFFF != 0;
                let handle = self.lock_threads().create_event(emu, manual, initial);
                emu.write_return_val(handle)?;
            }
            "CreateEventExA" | "CreateEventExW" => {
                let flags = emu.read_arg(2)?;
                let handle = self.lock_threads().create_event(
                    emu,
                    flags & CREATE_EVENT_MANUAL_RESET != 0,
                    flags & CREATE_EVENT_INITIAL_SET != 0,
                );
                emu.write_return_val(handle)?;
            }
            "SetEvent" => {
                let handle = emu.read_arg(0)?;
                let ok = self.lock_threads().set_event(emu, handle);
                emu.write_return_val(u64::from(ok))?;
            }
            "ResetEvent" => {
                let handle = emu.read_arg(0)?;
                let ok = self.lock_threads().reset_event(handle);
                emu.write_return_val(u64::from(ok))?;
            }
            "WaitForMultipleObjects" | "WaitForMultipleObjectsEx" => {
                // (count, handles, wait all, milliseconds)
                let count = emu.read_arg(0)? & 0xFFFF_FFFF;
                let array = emu.read_arg(1)?;
                let all = emu.read_arg(2)? & 0xFFFF_FFFF != 0;
                let timeout = emu.read_arg(3)? & 0xFFFF_FFFF;
                if count == 0 || count > 64 || array == 0 {
                    emu.write_return_val(crate::os::windows::threads::WAIT_FAILED)?;
                } else {
                    let mut handles = Vec::with_capacity(count as usize);
                    for index in 0..count {
                        let at = array + index * u64::from(emu.arch.pointer_size);
                        handles.push(crate::os::windows::threads::read_pointer(emu, at)?);
                    }
                    return self
                        .lock_threads()
                        .wait(emu, func_name, handles, all, timeout);
                }
            }
            "SwitchToThread" => return self.lock_threads().yield_now(emu, func_name),
            // A condition variable is a pointer-sized word the caller owns.
            // Nothing here schedules, so initialising it to zero and waking
            // nobody is the whole of it -- and a program that waits on one
            // would deadlock against a stub that pretended to block.
            "InitializeConditionVariable" => {
                let pointer = emu.read_arg(0).unwrap_or(0);
                if pointer != 0 {
                    // Pointer-sized: 8 bytes here was 4 too many on a
                    // 32-bit guest.
                    let width = usize::from(emu.arch.pointer_size).min(8);
                    let _ = emu.hle_write(pointer, &0u64.to_le_bytes()[..width]);
                }
                emu.write_return_val(0)?;
            }
            "WakeConditionVariable" | "WakeAllConditionVariable" => {
                emu.write_return_val(0)?;
            }
            "SetConsoleCtrlHandler" => {
                // Installed and never called: there is no Ctrl-C here.
                emu.write_return_val(1)?;
            }
            "GetSystemInfo" | "GetNativeSystemInfo" => handle_get_system_info(emu)?,
            "SystemTimeToFileTime" => handle_system_time_to_file_time(emu)?,
            "GetConsoleScreenBufferInfo" => handle_console_screen_buffer_info(emu)?,
            "SetConsoleTextAttribute" | "SetConsoleCP" | "SetConsoleOutputCP" => {
                emu.write_return_val(1)?;
            }
            // A fixed instant, because a replay has to read the same one. A
            // program that prints a timestamp prints this one; a program that
            // measures an interval gets zero, which is what a machine this
            // fast would report anyway.
            "time" | "_time64" | "_time32" => {
                // `_time32` stores a 4-byte `__time32_t` and `_time64` an
                // 8-byte one; `time` is the CRT's `time_t`, which is 32-bit
                // in a 32-bit msvcrt and 64-bit in a 64-bit one. All three
                // stored 8 bytes, over whatever followed a 4-byte one.
                let width = match func_name {
                    "_time32" => 4,
                    "_time64" => 8,
                    _ => usize::from(emu.arch.pointer_size).min(8),
                };
                let pointer = emu.read_arg(0).unwrap_or(0);
                if pointer != 0 {
                    let _ = emu.hle_write(pointer, &FIXED_EPOCH_SECONDS.to_le_bytes()[..width]);
                }
                emu.write_return_val(FIXED_EPOCH_SECONDS)?;
            }
            // Installed and never delivered: nothing here raises a signal.
            // Reporting the previous handler as SIG_DFL is what a first
            // installation sees.
            "signal" | "raise" => {
                emu.write_return_val(0)?;
            }
            // `setjmp` records where it was called from and returns zero;
            // `longjmp` returns there a second time with a non-zero value.
            //
            // This used to answer zero and save nothing, under a comment
            // saying a program that took the `longjmp` path "stops being
            // followed". It did not stop: `longjmp` fell through to the
            // generic miss, returned zero and carried on. Both script engines
            // in the corpus report every error that way -- duktape aborted on
            // a ReferenceError, Lua spun for two hundred million instructions
            // after its first.
            "__intrinsic_setjmpex" | "__intrinsic_setjmp" | "_setjmpex" | "_setjmp" | "setjmp" => {
                handle_setjmp(emu)?
            }
            "longjmp" | "_longjmp" => return handle_longjmp(emu),
            "WaitForSingleObject" | "WaitForSingleObjectEx" => {
                let handle = emu.read_arg(0)?;
                let timeout = emu.read_arg(1)? & 0xFFFF_FFFF;
                return self
                    .lock_threads()
                    .wait(emu, func_name, vec![handle], false, timeout);
            }
            "CloseHandle" => match files::file_argument(emu)? {
                Some(fd) => files::close_file(emu, fd)?,
                None => emu.write_return_val(1)?,
            },
            "GetCurrentProcess" => {
                emu.write_return_val(!0u64)?;
            } // pseudo -1
            "DuplicateHandle" => {
                let current_thread = self.lock_threads().current_handle(emu);
                handle_duplicate_handle(emu, current_thread)?
            }
            "NtGetContextThread" | "GetThreadContext" => {
                let handle = emu.read_arg(0)?;
                let context = emu.read_arg(1)?;
                let current = self.lock_threads().current_handle(emu);
                let pseudo = crate::os::windows::thread_context::is_current_thread_pseudo_handle(
                    handle,
                    emu.arch.pointer_size,
                );
                let status = if pseudo || handle == current {
                    crate::os::windows::thread_context::get_context(emu, context)?
                } else {
                    // Another thread's registers are not kept in a form this
                    // can answer from.
                    emu.metrics.note_hle_miss(func_name);
                    crate::os::windows::thread_context::STATUS_NOT_IMPLEMENTED
                };
                if func_name == "NtGetContextThread" {
                    emu.write_return_val(u64::from(status))?;
                } else {
                    if status != 0 {
                        emu.win_last_error =
                            crate::os::windows::thread_context::last_error_for(status);
                    }
                    emu.write_return_val(u64::from(status == 0))?;
                }
            }
            "GetCurrentProcessId" => {
                emu.write_return_val(1000)?;
            }
            "NtQueryInformationProcess" => {
                crate::os::windows::nt_info::handle_query_information_process(emu, 1000)?
            }
            "NtQuerySystemInformation" => handle_nt_query_system_information(emu)?,
            "GetCurrentThread" => {
                // The pseudo-handle is -2; -1 is the process's.
                emu.write_return_val(!1u64)?;
            }
            "GetCurrentThreadId" => {
                let tid = self.lock_threads().current_tid();
                emu.write_return_val(tid)?;
            }
            // TLS lives in each thread's TEB, where programs also read it
            // directly through the segment register.
            "TlsAlloc" => {
                let index = self.lock_threads().tls_alloc(emu)?;
                if index == crate::os::windows::threads::TLS_OUT_OF_INDEXES {
                    emu.win_last_error = 8; // ERROR_NOT_ENOUGH_MEMORY
                }
                emu.write_return_val(index)?;
            }
            "TlsFree" => {
                let index = emu.read_arg(0)? & 0xFFFF_FFFF;
                let ok = self.lock_threads().tls_free(index);
                if !ok {
                    emu.win_last_error = 87; // ERROR_INVALID_PARAMETER
                }
                emu.write_return_val(u64::from(ok))?;
            }
            "TlsGetValue" => {
                let index = emu.read_arg(0)? & 0xFFFF_FFFF;
                let slot = self.lock_threads().tls_slot(emu, index);
                match slot {
                    Some(slot) => {
                        let value = crate::os::windows::threads::read_pointer(emu, slot)?;
                        emu.win_last_error = 0; // ERROR_SUCCESS
                        emu.write_return_val(value)?;
                    }
                    None => {
                        emu.win_last_error = 87; // ERROR_INVALID_PARAMETER
                        emu.write_return_val(0)?;
                    }
                }
            }
            "TlsSetValue" => {
                let index = emu.read_arg(0)? & 0xFFFF_FFFF;
                let value = emu.read_arg(1)?;
                let slot = self.lock_threads().tls_slot(emu, index);
                match slot {
                    Some(slot) => {
                        crate::os::windows::threads::write_pointer(emu, slot, value)?;
                        emu.write_return_val(1)?;
                    }
                    None => {
                        emu.win_last_error = 87; // ERROR_INVALID_PARAMETER
                        emu.write_return_val(0)?;
                    }
                }
            }
            "InitializeCriticalSection"
            | "InitializeCriticalSectionEx"
            | "InitializeCriticalSectionAndSpinCount"
            | "EnterCriticalSection"
            | "LeaveCriticalSection"
            | "DeleteCriticalSection"
            | "InitializeSListHead" => {
                emu.write_return_val(1)?;
            }

            // Error state
            "GetLastError" => {
                emu.write_return_val(emu.win_last_error as u64)?;
            }
            "SetLastError" => {
                emu.win_last_error = emu.read_arg(0).unwrap_or(0) as u32;
                emu.write_return_val(0)?;
            }
            "SetUnhandledExceptionFilter" => {
                emu.write_return_val(0)?;
            }
            "IsDebuggerPresent" => {
                emu.write_return_val(0)?;
            }
            "IsBadReadPtr" | "IsBadWritePtr" => {
                let ptr = emu.read_arg(0).unwrap_or(0);
                let len = emu.read_arg(1).unwrap_or(0) as usize;
                let kind = if func_name == "IsBadWritePtr" {
                    crate::pcode::page_map::AccessKind::Write
                } else {
                    crate::pcode::page_map::AccessKind::Read
                };
                let bad = if len == 0 {
                    false
                } else if ptr == 0 {
                    true
                } else {
                    // Walks mappings, not bytes, so the length can be anything.
                    emu.state.page_map.check_range(ptr, len, kind).is_err()
                };
                emu.write_return_val(u64::from(bad))?;
            }
            "RegOpenKeyA" | "RegOpenKeyW" => {
                let phk = emu.read_arg(2).unwrap_or(0);
                if phk != 0 {
                    let zeros = if emu.arch.pointer_size >= 8 {
                        &0u64.to_le_bytes()[..8]
                    } else {
                        &0u32.to_le_bytes()[..4]
                    };
                    let _ = emu.hle_write(phk, zeros);
                }
                emu.write_return_val(2)?; // ERROR_FILE_NOT_FOUND
            }
            "RegOpenKeyExA" | "RegOpenKeyExW" => {
                let phk = emu.read_arg(4).unwrap_or(0);
                if phk != 0 {
                    let zeros = if emu.arch.pointer_size >= 8 {
                        &0u64.to_le_bytes()[..8]
                    } else {
                        &0u32.to_le_bytes()[..4]
                    };
                    let _ = emu.hle_write(phk, zeros);
                }
                emu.write_return_val(2)?; // ERROR_FILE_NOT_FOUND
            }
            "RegQueryValueExA" | "RegQueryValueExW" => {
                emu.write_return_val(2)?; // ERROR_FILE_NOT_FOUND
            }
            "RegCloseKey" => {
                emu.write_return_val(0)?; // ERROR_SUCCESS
            }
            "GetForegroundWindow" => {
                emu.write_return_val(0)?; // No foreground window in headless emulation
            }
            "GetWindowTextA" | "GetClassNameA" => {
                let buf = emu.read_arg(1).unwrap_or(0);
                let max = emu.read_arg(2).unwrap_or(0) as i32;
                if buf != 0 && max > 0 {
                    let _ = emu.hle_write(buf, &[0u8]);
                }
                emu.win_last_error = 1400; // ERROR_INVALID_WINDOW_HANDLE
                emu.write_return_val(0)?;
            }
            "GetWindowTextW" | "GetClassNameW" => {
                let buf = emu.read_arg(1).unwrap_or(0);
                let max = emu.read_arg(2).unwrap_or(0) as i32;
                if buf != 0 && max > 0 {
                    let _ = emu.hle_write(buf, &[0u8; 2]);
                }
                emu.win_last_error = 1400; // ERROR_INVALID_WINDOW_HANDLE
                emu.write_return_val(0)?;
            }
            "FindWindowA" | "FindWindowW" | "FindWindowExA" | "FindWindowExW" => {
                emu.win_last_error = 0;
                emu.write_return_val(0)?; // No matching window in headless emulation
            }
            "CharLowerBuffA" | "CharUpperBuffA" => {
                let ptr = emu.read_arg(0)?;
                let len = emu.read_arg(1)? as usize;
                let upper = func_name == "CharUpperBuffA";
                if ptr != 0 && len > 0 {
                    let cap = len.min(0x10_0000);
                    let mut buf = emu.state.read_space(emu.state.ram_space(), ptr, cap)?;
                    for b in &mut buf {
                        *b = if upper {
                            b.to_ascii_uppercase()
                        } else {
                            b.to_ascii_lowercase()
                        };
                    }
                    emu.hle_write(ptr, &buf)?;
                    emu.write_return_val(cap as u64)?;
                } else {
                    emu.write_return_val(0)?;
                }
            }
            "CharLowerA" | "CharUpperA" => {
                let arg = emu.read_arg(0)?;
                let upper = func_name == "CharUpperA";
                if arg < 0x1_0000 {
                    let c = arg as u8;
                    let out = if upper {
                        c.to_ascii_uppercase()
                    } else {
                        c.to_ascii_lowercase()
                    };
                    emu.write_return_val(u64::from(out))?;
                } else {
                    // In place: the guest's bytes, as many as it has.
                    let mut s = read_string_bytes(emu, arg, STRING_BYTES_MAX)?;
                    if upper {
                        s.make_ascii_uppercase();
                    } else {
                        s.make_ascii_lowercase();
                    }
                    emu.hle_write(arg, &s)?;
                    emu.write_return_val(arg)?;
                }
            }
            "CreateToolhelp32Snapshot" => {
                emu.win_last_error = 0;
                emu.write_return_val(u64::MAX)?; // INVALID_HANDLE_VALUE
            }
            "Process32First" | "Process32Next" | "Module32First" | "Module32Next" => {
                emu.win_last_error = 18; // ERROR_NO_MORE_FILES
                emu.write_return_val(0)?;
            }
            "GetVersion" => {
                // Windows 10.0 build 19045 packed as DWORD:
                // low byte = major (10), next = minor (0), high word = build (19045).
                emu.write_return_val(10 | (19045 << 16))?;
            }
            "GetVersionExA" => {
                handle_get_version_ex(emu, false)?;
            }
            "GetVersionExW" => {
                handle_get_version_ex(emu, true)?;
            }
            "RtlGetVersion" => {
                const STATUS_INVALID_PARAMETER: u64 = 0xC000_000D;
                let filled = handle_get_version_ex(emu, true)?;
                emu.write_return_val(if filled { 0 } else { STATUS_INVALID_PARAMETER })?;
            }
            "CheckRemoteDebuggerPresent" => {
                let p = emu.read_arg(1).unwrap_or(0);
                if p != 0 {
                    let _ = emu.hle_write(p, &[0u8; 4]);
                }
                emu.write_return_val(1)?;
            }
            "OutputDebugStringA" => {
                let p = emu.read_arg(0).unwrap_or(0);
                if p != 0 {
                    if let Ok(s) = read_string(emu, p) {
                        tracing::debug!("OutputDebugStringA: {}", s);
                    }
                }
                emu.write_return_val(0)?;
            }
            "OutputDebugStringW" => {
                emu.write_return_val(0)?;
            }

            // Str / Mem / codepage
            "lstrcpy" | "lstrcpyA" | "strcpy" => handle_lstrcpy_a(emu)?,
            "strcmp" | "lstrcmpA" => handle_strcmp(emu, None)?,
            "lstrcmpiA" | "_stricmp" | "stricmp" => handle_stricmp(emu)?,
            "strncmp" => {
                let limit = emu.read_arg(2).unwrap_or(0);
                handle_strcmp(emu, Some(limit))?;
            }
            "strrchr" => handle_strrchr(emu)?,
            "strchr" => handle_strchr(emu)?,
            // The C-locale character classes. Lua's `tonumber` asked `isalpha`
            // and got zero -- "no letter here" -- for every character.
            "isalpha" | "isdigit" | "isspace" | "isalnum" | "isxdigit" | "isupper" | "islower"
            | "ispunct" | "iscntrl" | "isprint" | "isgraph" | "isblank" | "_isctype" => {
                handle_ctype(emu, func_name)?
            }
            "toupper" | "tolower" | "_toupper" | "_tolower" => handle_case(emu, func_name)?,
            "strpbrk" => handle_strpbrk(emu)?,
            "strspn" => handle_strspn(emu, true)?,
            "strcspn" => handle_strspn(emu, false)?,
            // The wide-character spellings, which a `wmain` program reaches
            // for before anything else. libdeflate's gzip driver is one.
            "wcslen" | "lstrlenW" => handle_wcslen(emu)?,
            "wcsrchr" => handle_wcsrchr(emu)?,
            "wcscmp" | "lstrcmpW" => handle_wcscmp(emu, false)?,
            "_wcsicmp" | "lstrcmpiW" => handle_wcscmp(emu, true)?,
            "strstr" => handle_strstr(emu)?,
            "strncpy" | "lstrcpynA" => handle_strncpy(emu)?,
            "memcmp" | "RtlCompareMemory" => handle_memcmp(emu)?,
            "lstrcatA" | "strcat" => handle_lstrcat_a(emu)?,
            "lstrlenA" | "strlen" => handle_lstrlen_a(emu)?,
            "RtlMoveMemory" => handle_rtl_move_memory(emu)?,
            // `memcpy` and `memmove` return the destination, which
            // `RtlMoveMemory` (void) does not; a caller chaining on the result
            // got a null pointer.
            "memmove" | "memcpy" => {
                handle_rtl_move_memory(emu)?;
                let dst = emu.read_arg(0)?;
                emu.write_return_val(dst)?;
            }
            "RtlZeroMemory" => handle_rtl_zero_memory(emu)?,
            "memset" => handle_memset(emu)?,
            "MultiByteToWideChar" => handle_multi_byte_to_wide_char(emu)?,
            "WideCharToMultiByte" => handle_wide_char_to_multi_byte(emu)?,

            // Module
            "GetModuleHandleA" => handle_get_module_handle_a(emu, self)?,
            "GetModuleHandleW" => handle_get_module_handle_w(emu, self)?,
            "GetModuleHandleExA" => handle_get_module_handle_ex(emu, self, false)?,
            "GetModuleHandleExW" => handle_get_module_handle_ex(emu, self, true)?,
            "GetModuleFileNameA" => handle_get_module_file_name_a(emu)?,
            "GetModuleFileNameW" => handle_get_module_file_name_w(emu)?,
            "GetCommandLineA" => handle_get_command_line_a(emu, self)?,
            "GetCommandLineW" => handle_get_command_line_w(emu, self)?,
            "GetEnvironmentStringsW" => {
                // A block of `NAME=value\0` strings ending in an empty one.
                // Each call gets its own copy, as on Windows, which is what
                // `FreeEnvironmentStrings` is for.
                let data = "PATH=C:\\Windows\\System32\0\0"
                    .encode_utf16()
                    .flat_map(|c| c.to_le_bytes())
                    .collect::<Vec<_>>();
                let block = guest_block(emu, self, &data)?;
                emu.write_return_val(block)?;
            }
            "FreeEnvironmentStringsW" | "FreeEnvironmentStringsA" => {
                emu.write_return_val(1)?;
            }

            "ExitProcess" | "TerminateProcess" => {
                let code = emu.read_arg(0).unwrap_or(0) as u32;
                tracing::info!("ExitProcess({}). Emulation finished.", code);
                return Ok(HleResult::Halt(code));
            }

            // ── msvcrt: what a mingw binary imports before it reaches main ──
            //
            // These are imports, not code in the image: mingw links against
            // msvcrt.dll, so the CRT's own start-up runs through the PLT and
            // ends up here. Without them `exit` did not exit, and start-up
            // looped for as long as the instruction budget allowed.
            "exit" | "_exit" | "_Exit" | "quick_exit" | "abort" => {
                let code = if func_name == "abort" {
                    3
                } else {
                    emu.read_arg(0).unwrap_or(0) as u32
                };
                tracing::info!("{func_name}({code}). Emulation finished.");
                return Ok(HleResult::Halt(code));
            }
            "malloc" => {
                let bytes = emu.read_arg(0)? as usize;
                let addr = heap_alloc_mapped(emu, self, bytes);
                tracing::debug!("malloc({bytes}) -> 0x{addr:X}");
                emu.write_return_val(addr)?;
            }
            "calloc" => {
                let count = emu.read_arg(0)? as usize;
                let size = emu.read_arg(1)? as usize;
                let addr = match count.checked_mul(size) {
                    Some(bytes) => {
                        let addr = heap_alloc_mapped(emu, self, bytes);
                        if addr != 0 {
                            emu.state.zero_range(addr, bytes as u64);
                        }
                        addr
                    }
                    // `count * size` overflows: NULL, as the CRT returns.
                    None => 0,
                };
                emu.write_return_val(addr)?;
            }
            "free" => {
                let addr = emu.read_arg(0)?;
                if addr != 0 {
                    self.heap
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .free(addr);
                }
                emu.write_return_val(0)?;
            }
            "realloc" => {
                let old = emu.read_arg(0)?;
                let bytes = emu.read_arg(1)? as usize;
                // The old block's size, which the heap records. This copied
                // the *new* size out of the old block, so a grown block came
                // back holding whatever had been allocated after the old one.
                let old_size = self
                    .heap
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .allocations
                    .get(&old)
                    .copied();
                let addr = heap_alloc_mapped(emu, self, bytes);
                if old != 0 && addr != 0 && bytes > 0 {
                    // A pointer this heap did not hand out has no recorded
                    // size: copy what is readable of the new size, as before.
                    let keep = match old_size {
                        Some(size) => size.min(bytes),
                        None => emu.state.readable_len(old, bytes),
                    };
                    let ram = emu.state.ram_space();
                    if keep > 0 {
                        let prev = emu.state.read_space(ram, old, keep)?;
                        emu.hle_write(addr, &prev)?;
                    }
                    self.heap
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .free(old);
                }
                emu.write_return_val(addr)?;
            }
            // Registration of an at-exit handler. Nothing here runs at exit --
            // `Halt` ends the run -- so this reports success by handing the
            // function back, which is what `_onexit` returns on success.
            // libgcc's exception tables. Nothing here unwinds, so registering
            // one is a no-op -- but it has to *answer*, because mingw's
            // start-up calls it before `main`.
            "__register_frame_info"
            | "__deregister_frame_info"
            | "__register_frame_info_bases"
            | "__deregister_frame_info_bases" => {
                emu.write_return_val(0)?;
            }
            "_onexit" | "atexit" | "__dllonexit" => {
                let func = emu.read_arg(0).unwrap_or(0);
                emu.write_return_val(if func_name == "atexit" { 0 } else { func })?;
            }
            "_initterm" | "_initterm_e" => {
                return handle_initterm(emu, self, func_name);
            }
            // Console vs GUI. Nothing here behaves differently, so recording
            // it would be recording a number nobody reads.
            "__set_app_type"
            | "_set_app_type"
            | "__setusermatherr"
            | "_configure_narrow_argv"
            | "_configure_wide_argv"
            | "_initialize_narrow_environment"
            | "_initialize_wide_environment" => {
                emu.write_return_val(0)?;
            }
            "__getmainargs" => handle_getmainargs(emu, self, false)?,
            "__wgetmainargs" => handle_getmainargs(emu, self, true)?,
            // The `__p_*` family: each returns the *address* of a CRT global.
            // A stub that returned zero here is why every UCRT binary in the
            // dev corpus died -- the start-up assigns through the pointer
            // before `main` is reached.
            "__p___argc" | "__p___argv" | "__p___wargv" | "__p__environ" | "__p__wenviron"
            | "__p__commode" | "__p__fmode" | "__p__acmdln" | "__p__wcmdln" => {
                let g = crt_globals(emu, self)?;
                let addr = match func_name {
                    "__p___argc" => g.argc,
                    // The wide forms get their own UTF-16 storage. They used
                    // to share the narrow cells on the grounds that nothing
                    // read them as text; a `wmain` program does.
                    "__p___argv" => g.argv,
                    "__p___wargv" => g.wargv,
                    "__p__environ" => g.environ,
                    "__p__wenviron" => g.wenviron,
                    "__p__commode" => g.commode,
                    "__p__acmdln" => g.acmdln,
                    "__p__wcmdln" => g.wcmdln,
                    _ => g.fmode,
                };
                emu.write_return_val(addr)?;
            }
            // UCRT's own accessors for the same two vectors, which hand back
            // the vector rather than its address.
            "_get_initial_narrow_environment" => {
                let g = crt_globals(emu, self)?;
                emu.write_return_val(g.environ_vector)?;
            }
            "_get_initial_wide_environment" => {
                let g = crt_globals(emu, self)?;
                emu.write_return_val(g.wenviron_vector)?;
            }
            // At-exit registration, UCRT spelling. Nothing runs at exit here,
            // so this is the same answer `atexit` gives: registered fine.
            "_crt_atexit"
            | "_crt_at_quick_exit"
            | "_register_onexit_function"
            | "_initialize_onexit_table"
            | "_register_thread_local_exe_atexit_callback" => {
                emu.write_return_val(0)?;
            }
            // Policy knobs. Each returns the *previous* setting, and the
            // previous setting is always the default, because nothing here
            // ever changes behaviour on them.
            "_set_invalid_parameter_handler"
            | "_set_thread_local_invalid_parameter_handler"
            | "_set_new_mode"
            | "_set_error_mode"
            | "_configthreadlocale"
            | "_controlfp_s"
            | "__setusermatherr_ucrt" => {
                emu.write_return_val(0)?;
            }
            // Time / Process identity (deterministic, tick-based)
            "Sleep" | "SleepEx" => {
                let ms = emu.read_arg(0).unwrap_or(0) & 0xFFFF_FFFF;
                let mut threads = self.lock_threads();
                if threads.has_other_threads() {
                    return threads.sleep(emu, func_name, ms);
                }
                // One thread: nothing else could run, so the clock simply
                // moves on (no real sleep).
                drop(threads);
                advance_clock(emu, ms);
                tracing::debug!("Sleep({}ms) — tick_count now {}", ms, emu.tick_count);
                emu.write_return_val(0)?;
            }
            "GetTickCount" | "timeGetTime" => {
                advance_clock(emu, 15); // ~15ms per call
                emu.write_return_val(uptime_ms(emu) & 0xFFFF_FFFF)?;
            }
            "GetTickCount64" => {
                advance_clock(emu, 15);
                emu.write_return_val(uptime_ms(emu))?;
            }
            "GetSystemTimeAsFileTime" | "GetSystemTimePreciseAsFileTime" => {
                // lpSystemTimeAsFileTime: pointer in RCX (arg 0)
                // Return a deterministic fake FILETIME (100-ns intervals since 1601-01-01).
                // The same instant `_time64` reports, plus the tick offset. These
                // were two clocks a year apart: a program comparing a FILETIME
                // with a `time_t` saw its own start-up happen in 2025.
                let file_time_base: u64 = FIXED_FILETIME_BASE;
                let fake_time = file_time_base.wrapping_add(emu.tick_count.wrapping_mul(10_000));
                let ptr = emu.read_arg(0).unwrap_or(0);
                if ptr != 0 {
                    let _ = emu.hle_write(ptr, &fake_time.to_le_bytes());
                }
                advance_clock(emu, 1);
                // void return
            }
            "QueryPerformanceCounter" => {
                // lpPerformanceCount: pointer in RCX
                let ptr = emu.read_arg(0).unwrap_or(0);
                if ptr != 0 {
                    let counter = uptime_ms(emu).wrapping_mul(10_000);
                    let _ = emu.hle_write(ptr, &counter.to_le_bytes());
                }
                advance_clock(emu, 1);
                emu.write_return_val(1)?; // TRUE = success
            }
            "QueryPerformanceFrequency" => {
                let ptr = emu.read_arg(0).unwrap_or(0);
                if ptr != 0 {
                    // Return 10,000,000 Hz (100-ns resolution, matches FILETIME)
                    let freq: u64 = 10_000_000;
                    let _ = emu.hle_write(ptr, &freq.to_le_bytes());
                }
                emu.write_return_val(1)?;
            }
            "GetEnvironmentVariableA" | "GetEnvironmentVariableW" => {
                let name_ptr = emu.read_arg(0).unwrap_or(0);
                let name = if name_ptr != 0 {
                    if func_name == "GetEnvironmentVariableW" {
                        read_wide_string(emu, name_ptr).unwrap_or_default()
                    } else {
                        read_string(emu, name_ptr).unwrap_or_default()
                    }
                } else {
                    String::new()
                };
                tracing::info!("{func_name}(\"{name}\")");
                emu.win_last_error = 203; // ERROR_ENVVAR_NOT_FOUND
                emu.write_return_val(0)?; // not found
            }
            other => {
                // The C runtime's own surface, which needs the process data
                // page the loader built -- `__acrt_iob_func` hands out
                // addresses inside it.
                let handled = legacy_api::dispatch(emu, self, other)?
                    || crate::os::windows::crt_math::dispatch(emu, other)?
                    || match globals.as_ref() {
                        Some(globals) => {
                            crate::os::windows::crt_stdio::dispatch(emu, globals, other)?
                        }
                        None => false,
                    };
                if !handled && emu.strict_hle() {
                    return Ok(HleResult::Unimplemented(func_name.to_string()));
                }
                if !handled {
                    emu.metrics.note_hle_miss(func_name);
                    if self.stack_cleanup_unknown(emu, func_name) {
                        return Err(UnmodelledStdcall {
                            api: func_name.to_string(),
                        }
                        .into());
                    }
                    tracing::warn!("Unimplemented Win32 API: {}. Returning 0.", func_name);
                    emu.win_last_error = 127; // ERROR_PROC_NOT_FOUND-ish
                    emu.write_return_val(0)?;
                }
            }
        }
        Ok(HleResult::Continue)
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
        _output_size: u32,
    ) -> Result<HleResult> {
        match userop_name {
            // `fs:[x]` in 32 bits and `gs:[x]` in 64 both mean the TEB, which
            // the loader maps and `apply_stack_and_entry` records the address
            // of. This used to log the offset and return nothing, back when
            // there was no TEB to point at; a zero here reads address 0x18 and
            // the CRT walks off into nothing.
            "segment_fs" | "segment_gs" | "segment" => {
                let (base, offset) = segment_base(emu, userop_name, inputs);
                emu.callother_result = base.wrapping_add(offset);
                tracing::debug!(
                    "Win32 HLE: {userop_name} base=0x{base:X} off=0x{offset:X} -> 0x{:X}",
                    emu.callother_result
                );
            }
            "LocalDescriptorTableRegister" => {
                // On a standard Windows host, the LDT selector (`SLDT`) is 0.
                emu.callother_result = 0;
            }
            "InterruptDescriptorTableRegister" => {
                // Bare-metal Windows x86 IDT base (high-byte 0x80 avoids VM/sandbox
                // RedPill ranges such as 0xE8xx/0xFFxx).
                emu.callother_result = if emu.arch.pointer_size >= 8 {
                    0xFFFF_F800_0000_F000
                } else {
                    0x8003_F400
                };
            }
            "GlobalDescriptorTableRegister" => {
                emu.callother_result = if emu.arch.pointer_size >= 8 {
                    0xFFFF_F800_0000_E000
                } else {
                    0x8003_F000
                };
            }
            "in" | "out" if emu.arch.pointer_size == 4 => {
                if let Some(handler_va) =
                    raise_x86_32_seh(emu, self, STATUS_PRIVILEGED_INSTRUCTION)?
                {
                    return Ok(HleResult::JumpTo(handler_va));
                }
                emu.note_unanswered_userop(userop_name);
            }
            // Processor semantics rather than OS services: barriers,
            // exclusive access, hints. The same answer under every
            // environment, so it is written once.
            _ if crate::os::env::answer_processor_userop(emu, userop_name, inputs) => {}
            _ => {
                tracing::debug!(
                    "Win32 HLE: Unhandled USEROP: {} (inputs: {:?})",
                    userop_name,
                    inputs
                );
                emu.note_unanswered_userop(userop_name);
            }
        }
        Ok(HleResult::Continue)
    }
}

// ── helpers ──────────────────────────────────────────────────────────────────

/// How far a string that is copied or rewritten in guest memory is followed.
const STRING_BYTES_MAX: usize = 0x10_0000;

/// The NUL-terminated string at `addr` as the guest stores it, without the
/// NUL and cut at `limit` bytes. What is written back to the guest is taken
/// from this: decoding it first would change its length.
fn read_string_bytes(emu: &mut Emulator, addr: u64, limit: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut cur = addr;
    while bytes.len() < limit {
        let b = emu.state.read_space(emu.state.ram_space(), cur, 1)?[0];
        if b == 0 {
            break;
        }
        bytes.push(b);
        cur = cur.wrapping_add(1);
    }
    Ok(bytes)
}

pub(super) fn read_string(emu: &mut Emulator, addr: u64) -> Result<String> {
    Ok(String::from_utf8_lossy(&read_string_bytes(emu, addr, 4097)?).into_owned())
}

pub(super) fn read_wide_string(emu: &mut Emulator, addr: u64) -> Result<String> {
    let mut chars = Vec::new();
    let mut cur = addr;
    loop {
        let pair = emu.state.read_space(emu.state.ram_space(), cur, 2)?;
        let wc = pair[0] as u16 | ((pair[1] as u16) << 8);
        if wc == 0 {
            break;
        }
        chars.push(wc);
        cur += 2;
        if chars.len() > 4096 {
            break;
        }
    }
    Ok(String::from_utf16_lossy(&chars))
}

// ── Win32 API handlers ────────────────────────────────────────────────────────

const ERROR_MOD_NOT_FOUND: u32 = 126;
const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u64 = 0x4;

fn resolve_module_handle(env: &WindowsEnv, name: Option<&str>, is_64bit: bool) -> u64 {
    let image = env.image.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let Some(raw) = name else {
        return image.map_or(0, |(base, _, _, _)| base);
    };
    let trimmed = raw.rsplit(['\\', '/']).next().unwrap_or(raw).trim();
    if trimmed.is_empty() {
        return 0;
    }
    if let Some((base, _, _, ref exe_name)) = image {
        let exe_stem = crate::os::windows::ldr::strip_suffix_ignore_ascii_case(exe_name, ".exe")
            .unwrap_or(exe_name);
        let req_stem = crate::os::windows::ldr::strip_suffix_ignore_ascii_case(trimmed, ".exe")
            .filter(|stem| !stem.is_empty())
            .unwrap_or(trimmed);
        if trimmed.eq_ignore_ascii_case(exe_name) || req_stem.eq_ignore_ascii_case(exe_stem) {
            return base;
        }
    }
    env.dlls
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .base_of(raw, is_64bit)
        .unwrap_or(0)
}

/// The bytes the loader maps for an image whose last section ends at `size`:
/// whole pages, so the tail of the last page still belongs to the image.
fn mapped_image_span(size: u64) -> u64 {
    const PAGE: u64 = 0x1000;
    size.max(PAGE).saturating_add(PAGE - 1) & !(PAGE - 1)
}

fn resolve_module_from_address(env: &WindowsEnv, address: u64, is_64bit: bool) -> u64 {
    if let Some((base, size, _, _)) = *env.image.lock().unwrap_or_else(|e| e.into_inner())
        && address >= base
        && address < base.saturating_add(mapped_image_span(size))
    {
        return base;
    }
    env.dlls
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .containing(address, is_64bit)
        .unwrap_or(0)
}

fn handle_get_module_handle_a(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let addr = emu.read_arg(0)?;
    let name = if addr == 0 {
        None
    } else {
        Some(read_string(emu, addr)?)
    };
    let is_64bit = emu.arch.pointer_size >= 8;
    let h_mod = resolve_module_handle(env, name.as_deref(), is_64bit);
    emu.win_last_error = if h_mod == 0 { ERROR_MOD_NOT_FOUND } else { 0 };
    tracing::info!("GetModuleHandleA({:?}) -> {:#X}", name, h_mod);
    emu.write_return_val(h_mod)?;
    Ok(())
}

fn handle_get_module_handle_w(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let addr = emu.read_arg(0)?;
    let name = if addr == 0 {
        None
    } else {
        Some(read_wide_string(emu, addr)?)
    };
    let is_64bit = emu.arch.pointer_size >= 8;
    let h_mod = resolve_module_handle(env, name.as_deref(), is_64bit);
    emu.win_last_error = if h_mod == 0 { ERROR_MOD_NOT_FOUND } else { 0 };
    tracing::info!("GetModuleHandleW({:?}) -> {:#X}", name, h_mod);
    emu.write_return_val(h_mod)?;
    Ok(())
}

fn handle_get_module_handle_ex(emu: &mut Emulator, env: &WindowsEnv, wide: bool) -> Result<()> {
    let flags = emu.read_arg(0)?;
    let arg1 = emu.read_arg(1)?;
    let out_ptr = emu.read_arg(2)?;
    let is_64bit = emu.arch.pointer_size >= 8;
    let h_mod = if (flags & GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) != 0 {
        resolve_module_from_address(env, arg1, is_64bit)
    } else if arg1 == 0 {
        resolve_module_handle(env, None, is_64bit)
    } else {
        let name = if wide {
            read_wide_string(emu, arg1)?
        } else {
            read_string(emu, arg1)?
        };
        resolve_module_handle(env, Some(&name), is_64bit)
    };
    if out_ptr != 0 {
        if is_64bit {
            emu.hle_write(out_ptr, &h_mod.to_le_bytes())?;
        } else {
            emu.hle_write(out_ptr, &(h_mod as u32).to_le_bytes())?;
        }
    }
    emu.win_last_error = if h_mod == 0 { ERROR_MOD_NOT_FOUND } else { 0 };
    emu.write_return_val(u64::from(h_mod != 0))?;
    Ok(())
}

fn handle_load_library_a(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let addr = emu.read_arg(0)?;
    let name = if addr == 0 {
        None
    } else {
        Some(read_string(emu, addr)?)
    };
    let is_64bit = emu.arch.pointer_size >= 8;
    let h_mod = resolve_module_handle(env, name.as_deref(), is_64bit);
    emu.win_last_error = if h_mod == 0 { ERROR_MOD_NOT_FOUND } else { 0 };
    tracing::info!(
        "LoadLibraryA(\"{}\") -> {:#X}",
        name.as_deref().unwrap_or("<null>"),
        h_mod
    );
    emu.write_return_val(h_mod)?;
    Ok(())
}

fn handle_load_library_w(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let addr = emu.read_arg(0)?;
    let name = if addr == 0 {
        None
    } else {
        Some(read_wide_string(emu, addr)?)
    };
    let is_64bit = emu.arch.pointer_size >= 8;
    let h_mod = resolve_module_handle(env, name.as_deref(), is_64bit);
    emu.win_last_error = if h_mod == 0 { ERROR_MOD_NOT_FOUND } else { 0 };
    tracing::info!(
        "LoadLibraryW(\"{}\") -> {:#X}",
        name.as_deref().unwrap_or("<null>"),
        h_mod
    );
    emu.write_return_val(h_mod)?;
    Ok(())
}

fn handle_get_proc_address(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let h_module = emu.read_arg(0)?;
    let name_ptr = emu.read_arg(1)?;
    let proc_name = if name_ptr < 0xFFFF {
        format!("Ordinal_{}", name_ptr)
    } else {
        read_string(emu, name_ptr)?
    };
    // The handle may come from `LoadLibrary*`, `GetModuleHandle*` or a walk
    // of the loader's module list.
    let module = env
        .dlls
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .name_at(h_module, emu.arch.pointer_size >= 8)
        .map(str::to_string);
    let magic = env
        .imports
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .alloc_stub_with_module(&proc_name, module);
    tracing::info!(
        "GetProcAddress(0x{:X}, \"{}\") -> trampoline 0x{:X}",
        h_module,
        proc_name,
        magic
    );
    emu.win_last_error = 0;
    emu.write_return_val(magic)?;
    Ok(())
}

fn handle_get_std_handle(emu: &mut Emulator) -> Result<()> {
    // nStdHandle: -10 stdin, -11 stdout, -12 stderr (as unsigned 32/64).
    let n = emu.read_arg(0)? as i32;
    let h = match n {
        -10 => STD_INPUT_HANDLE,
        -11 => STD_OUTPUT_HANDLE,
        -12 => STD_ERROR_HANDLE,
        _ => 0xFFFF_FFFF_FFFF_FFFF, // INVALID_HANDLE_VALUE
    };
    if h == 0xFFFF_FFFF_FFFF_FFFF {
        emu.win_last_error = 6; // ERROR_INVALID_HANDLE
    } else {
        emu.win_last_error = 0;
    }
    emu.write_return_val(h)?;
    Ok(())
}

const SEH_RETURN_STUB: &str = "FissionSehReturn";
const STATUS_PRIVILEGED_INSTRUCTION: u32 = 0xC000_0096;
const STATUS_ILLEGAL_INSTRUCTION: u32 = 0xC000_001D;
/// Handlers tried for one exception; a longer chain is a loop.
const MAX_SEH_CHAIN: u32 = 256;
/// Invocations remembered. A handler may unwind instead of returning, and a
/// guest may raise from inside a handler forever, so the oldest are dropped.
const MAX_PENDING_SEH: usize = 64;
/// The flags a 32-bit `CONTEXT.EFlags` carries, by bit. The register file
/// keeps each on its own.
const EFLAGS_BITS: [(&str, u32); 12] = [
    ("CF", 0),
    ("PF", 2),
    ("AF", 4),
    ("ZF", 6),
    ("SF", 7),
    ("TF", 8),
    ("IF", 9),
    ("DF", 10),
    ("OF", 11),
    ("NT", 14),
    ("AC", 18),
    ("ID", 21),
];

fn read_eflags(emu: &mut Emulator) -> u32 {
    // Bit 1 is always set, and user mode runs with interrupts enabled.
    EFLAGS_BITS.iter().fold(0x202, |flags, &(name, bit)| {
        flags | (u32::from(emu.read_register_u64(name).is_ok_and(|v| v != 0)) << bit)
    })
}

/// Put back what a handler may have edited in `CONTEXT.EFlags`. `IF` is not
/// user mode's to change.
fn write_eflags(emu: &mut Emulator, flags: u32) -> Result<()> {
    for (name, bit) in EFLAGS_BITS {
        if name != "IF" {
            emu.write_register_u64(name, u64::from((flags >> bit) & 1))?;
        }
    }
    Ok(())
}

/// The `{ Next, Handler }` registration record at `at`, or `None` at the end
/// of the chain.
fn read_seh_record(emu: &mut Emulator, at: u32) -> Result<Option<(u32, u32)>> {
    if at == 0 || at == u32::MAX {
        return Ok(None);
    }
    let ram = emu.state.ram_space();
    let rec = emu.state.read_space(ram, u64::from(at), 8)?;
    let next = u32::from_le_bytes([rec[0], rec[1], rec[2], rec[3]]);
    let handler = u32::from_le_bytes([rec[4], rec[5], rec[6], rec[7]]);
    Ok((handler != 0).then_some((next, handler)))
}

/// Lay out the `cdecl` call of the handler registered at `record`.
fn call_seh_handler(
    emu: &mut Emulator,
    env: &WindowsEnv,
    invocation: &SehInvocation,
    record: u32,
) -> Result<()> {
    let words = [
        env.import_stub(SEH_RETURN_STUB) as u32,
        invocation.exc_record_ptr as u32,
        record,
        invocation.context_ptr as u32,
        0,
    ];
    let call_args: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
    emu.hle_write(invocation.frame_sp, &call_args)?;
    emu.write_register_u64("ESP", invocation.frame_sp)
}

fn raise_x86_32_seh(
    emu: &mut Emulator,
    env: &WindowsEnv,
    exception_code: u32,
) -> Result<Option<u64>> {
    let fault_pc = emu.current_instruction_pc();
    raise_x86_32_seh_at(emu, env, exception_code, fault_pc)
}

fn raise_x86_32_seh_at(
    emu: &mut Emulator,
    env: &WindowsEnv,
    exception_code: u32,
    fault_pc_u64: u64,
) -> Result<Option<u64>> {
    let fs_base = emu.fs_base;
    if fs_base == 0 {
        return Ok(None);
    }
    let ram = emu.state.ram_space();
    let head_bytes = emu.state.read_space(ram, fs_base, 4)?;
    let seh_head = u32::from_le_bytes([head_bytes[0], head_bytes[1], head_bytes[2], head_bytes[3]]);
    let Some((next_record, handler)) = read_seh_record(emu, seh_head)? else {
        return Ok(None);
    };

    let fault_pc = fault_pc_u64 as u32;
    let esp = emu.read_register_u64("ESP")? as u32;
    let eax = emu.read_register_u64("EAX").unwrap_or(0) as u32;
    let ecx = emu.read_register_u64("ECX").unwrap_or(0) as u32;
    let edx = emu.read_register_u64("EDX").unwrap_or(0) as u32;
    let ebx = emu.read_register_u64("EBX").unwrap_or(0) as u32;
    let ebp = emu.read_register_u64("EBP").unwrap_or(0) as u32;
    let esi = emu.read_register_u64("ESI").unwrap_or(0) as u32;
    let edi = emu.read_register_u64("EDI").unwrap_or(0) as u32;
    let eflags = read_eflags(emu);

    // Reserve space on the guest stack for CONTEXT (0x2CC bytes),
    // EXCEPTION_RECORD (0x50 bytes), and the 4 handler args + return stub.
    let ctx_ptr = esp.wrapping_sub(0x2D0) & !3;
    let exc_ptr = ctx_ptr.wrapping_sub(0x50) & !3;
    let frame_sp = exc_ptr.wrapping_sub(20);

    let mut ctx = vec![0u8; 0x2CC];
    ctx[0x00..0x04].copy_from_slice(&0x0001_003Fu32.to_le_bytes()); // CONTEXT_ALL | CONTEXT_i386
    ctx[0x8C..0x90].copy_from_slice(&0x2Bu32.to_le_bytes()); // SegGs
    ctx[0x90..0x94].copy_from_slice(&0x53u32.to_le_bytes()); // SegFs
    ctx[0x94..0x98].copy_from_slice(&0x2Bu32.to_le_bytes()); // SegEs
    ctx[0x98..0x9C].copy_from_slice(&0x2Bu32.to_le_bytes()); // SegDs
    ctx[0x9C..0xA0].copy_from_slice(&edi.to_le_bytes());
    ctx[0xA0..0xA4].copy_from_slice(&esi.to_le_bytes());
    ctx[0xA4..0xA8].copy_from_slice(&ebx.to_le_bytes());
    ctx[0xA8..0xAC].copy_from_slice(&edx.to_le_bytes());
    ctx[0xAC..0xB0].copy_from_slice(&ecx.to_le_bytes());
    ctx[0xB0..0xB4].copy_from_slice(&eax.to_le_bytes());
    ctx[0xB4..0xB8].copy_from_slice(&ebp.to_le_bytes());
    ctx[0xB8..0xBC].copy_from_slice(&fault_pc.to_le_bytes());
    ctx[0xBC..0xC0].copy_from_slice(&0x23u32.to_le_bytes()); // SegCs
    ctx[0xC0..0xC4].copy_from_slice(&eflags.to_le_bytes());
    ctx[0xC4..0xC8].copy_from_slice(&esp.to_le_bytes());
    ctx[0xC8..0xCC].copy_from_slice(&0x2Bu32.to_le_bytes()); // SegSs

    let mut exc = vec![0u8; 0x50];
    exc[0x00..0x04].copy_from_slice(&exception_code.to_le_bytes());
    exc[0x0C..0x10].copy_from_slice(&fault_pc.to_le_bytes());

    emu.hle_write(u64::from(ctx_ptr), &ctx)?;
    emu.hle_write(u64::from(exc_ptr), &exc)?;
    let invocation = SehInvocation {
        context_ptr: u64::from(ctx_ptr),
        exc_record_ptr: u64::from(exc_ptr),
        frame_sp: u64::from(frame_sp),
        next_record,
        depth: 1,
    };
    call_seh_handler(emu, env, &invocation, seh_head)?;

    let mut pending = env.seh_frames.lock().unwrap_or_else(|e| e.into_inner());
    if pending.len() >= MAX_PENDING_SEH {
        pending.remove(0);
    }
    pending.push(invocation);
    tracing::info!(
        "SEH dispatch code={exception_code:#X} pc={fault_pc:#X} frame={seh_head:#X} handler={handler:#X} ctx={ctx_ptr:#X}"
    );
    Ok(Some(u64::from(handler)))
}

fn handle_seh_return(emu: &mut Emulator, env: &WindowsEnv) -> Result<HleResult> {
    let disposition = emu.read_register_u64("EAX").unwrap_or(1) as u32;
    let frame = env
        .seh_frames
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .pop();
    let Some(mut frame) = frame else {
        anyhow::bail!("FissionSehReturn reached with no active SEH invocation");
    };
    if disposition == 0 {
        // ExceptionContinueExecution: restore modified CONTEXT and resume at EIP.
        let ram = emu.state.ram_space();
        let ctx = emu.state.read_space(ram, frame.context_ptr, 0xCC)?;
        let u32_at = |off: usize| -> u64 {
            u64::from(u32::from_le_bytes([
                ctx[off],
                ctx[off + 1],
                ctx[off + 2],
                ctx[off + 3],
            ]))
        };
        emu.write_register_u64("EDI", u32_at(0x9C))?;
        emu.write_register_u64("ESI", u32_at(0xA0))?;
        emu.write_register_u64("EBX", u32_at(0xA4))?;
        emu.write_register_u64("EDX", u32_at(0xA8))?;
        emu.write_register_u64("ECX", u32_at(0xAC))?;
        emu.write_register_u64("EAX", u32_at(0xB0))?;
        emu.write_register_u64("EBP", u32_at(0xB4))?;
        let new_eip = u32_at(0xB8);
        let new_esp = u32_at(0xC4);
        write_eflags(emu, u32_at(0xC0) as u32)?;
        emu.write_register_u64("ESP", new_esp)?;
        return Ok(HleResult::JumpTo(new_eip));
    }
    // ExceptionContinueSearch: the next record's handler gets the same
    // exception and CONTEXT.
    const CONTINUE_SEARCH: u32 = 1;
    if disposition == CONTINUE_SEARCH && frame.depth < MAX_SEH_CHAIN {
        let record = frame.next_record;
        if let Some((next_record, handler)) = read_seh_record(emu, record)? {
            frame.next_record = next_record;
            frame.depth += 1;
            call_seh_handler(emu, env, &frame, record)?;
            env.seh_frames
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(frame);
            return Ok(HleResult::JumpTo(u64::from(handler)));
        }
    }
    anyhow::bail!("unhandled 32-bit SEH exception (disposition {disposition})");
}

fn handle_nt_query_system_information(emu: &mut Emulator) -> Result<()> {
    const SYSTEM_MODULE_INFORMATION: u32 = 11;
    const STATUS_SUCCESS: u64 = 0;
    const STATUS_NOT_IMPLEMENTED: u64 = 0xC000_0002;
    const STATUS_INFO_LENGTH_MISMATCH: u64 = 0xC000_0004;

    let class = emu.read_arg(0)? as u32;
    let buf = emu.read_arg(1)?;
    let len = emu.read_arg(2)? as u32;
    let ret_len_ptr = emu.read_arg(3)?;
    let is_64 = emu.arch.pointer_size >= 8;

    match class {
        SYSTEM_MODULE_INFORMATION => {
            // RTL_PROCESS_MODULES { ULONG NumberOfModules; RTL_PROCESS_MODULE_INFORMATION Modules[1]; }
            // Align Modules[0] to pointer size (offset 8 on 64-bit, 4 on 32-bit).
            let hdr_size = if is_64 { 8usize } else { 4 };
            let entry_size = if is_64 { 296usize } else { 284 };
            let total = hdr_size + entry_size;
            if ret_len_ptr != 0 {
                let _ = emu.hle_write(ret_len_ptr, &(total as u32).to_le_bytes());
            }
            if buf == 0 || (len as usize) < total {
                emu.write_return_val(STATUS_INFO_LENGTH_MISMATCH)?;
                return Ok(());
            }
            let mut out = vec![0u8; total];
            out[0..4].copy_from_slice(&1u32.to_le_bytes()); // NumberOfModules = 1
            let e = &mut out[hdr_size..];
            let (base_off, size_off, meta_off, name_off): (usize, usize, usize, usize) = if is_64 {
                e[16..24].copy_from_slice(&0xFFFF_F800_0000_0000u64.to_le_bytes());
                (16, 24, 32, 40)
            } else {
                e[8..12].copy_from_slice(&0x8040_0000u32.to_le_bytes());
                (8, 12, 20, 28)
            };
            let _ = base_off;
            e[size_off..size_off + 4].copy_from_slice(&0x0020_0000u32.to_le_bytes());
            let path = b"\\SystemRoot\\system32\\ntoskrnl.exe\0";
            let file_off: u16 = 21; // offset of "ntoskrnl.exe"
            e[meta_off + 6..meta_off + 8].copy_from_slice(&file_off.to_le_bytes());
            e[name_off..name_off + path.len()].copy_from_slice(path);
            emu.hle_write(buf, &out)?;
            emu.write_return_val(STATUS_SUCCESS)?;
        }
        _ => {
            if ret_len_ptr != 0 {
                let _ = emu.hle_write(ret_len_ptr, &0u32.to_le_bytes());
            }
            emu.write_return_val(STATUS_NOT_IMPLEMENTED)?;
        }
    }
    Ok(())
}

/// Fill the caller's `OSVERSIONINFO[EX]`. `false`, with the call answered as
/// failed, when there is no structure or its declared size is neither one.
fn handle_get_version_ex(emu: &mut Emulator, wide: bool) -> Result<bool> {
    let ptr = emu.read_arg(0)?;
    if ptr == 0 {
        emu.win_last_error = 87; // ERROR_INVALID_PARAMETER
        emu.write_return_val(0)?;
        return Ok(false);
    }
    let sz_bytes = emu.state.read_space(emu.state.ram_space(), ptr, 4)?;
    let cb_size = u32::from_le_bytes([sz_bytes[0], sz_bytes[1], sz_bytes[2], sz_bytes[3]]);
    let info_len = if wide { 276usize } else { 148 };
    let ex_len = if wide { 284usize } else { 156 };
    let total = cb_size as usize;
    if total != info_len && total != ex_len {
        emu.win_last_error = 122; // ERROR_INSUFFICIENT_BUFFER
        emu.write_return_val(0)?;
        return Ok(false);
    }
    let mut buf = vec![0u8; total];
    buf[0..4].copy_from_slice(&cb_size.to_le_bytes());
    buf[4..8].copy_from_slice(&10u32.to_le_bytes()); // dwMajorVersion = 10
    buf[8..12].copy_from_slice(&0u32.to_le_bytes()); // dwMinorVersion = 0
    buf[12..16].copy_from_slice(&19045u32.to_le_bytes()); // dwBuildNumber = 19045 (matches KUSER_SHARED_DATA)
    buf[16..20].copy_from_slice(&2u32.to_le_bytes()); // VER_PLATFORM_WIN32_NT
    if total >= ex_len {
        // wProductType = VER_NT_WORKSTATION (1) at offset ex_len - 2.
        buf[ex_len - 2] = 1;
    }
    emu.hle_write(ptr, &buf)?;
    emu.win_last_error = 0;
    emu.write_return_val(1)?;
    Ok(true)
}

fn handle_get_console_mode(emu: &mut Emulator) -> Result<()> {
    let _h = emu.read_arg(0)?;
    let mode_ptr = emu.read_arg(1)?;
    if mode_ptr != 0 {
        // ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT
        let mode: u32 = 0x3;
        let _ = emu.hle_write(mode_ptr, &mode.to_le_bytes());
    }
    emu.write_return_val(1)?;
    Ok(())
}

/// `GetStartupInfoA/W(lpStartupInfo)`: a zeroed `STARTUPINFO` with `cb` set.
/// The structure holds pointers and handles, so it is 68 bytes on a 32-bit
/// guest and 104 on a 64-bit one, for both variants. The ANSI one was
/// written at 68 bytes everywhere and the wide one at 104, so a 64-bit
/// guest's `STARTUPINFOA` came back with its handles never written and a
/// 32-bit guest's `STARTUPINFOW` was overrun by 36 bytes.
fn write_startup_info(emu: &mut Emulator) -> Result<()> {
    let ptr = emu.read_arg(0)?;
    if ptr != 0 {
        let size: u32 = if emu.arch.pointer_size == 4 { 68 } else { 104 };
        let mut buf = vec![0u8; size as usize];
        buf[0..4].copy_from_slice(&size.to_le_bytes());
        let _ = emu.hle_write(ptr, &buf);
    }
    Ok(())
}

fn handle_get_startup_info_a(emu: &mut Emulator) -> Result<()> {
    write_startup_info(emu)
}

fn handle_get_startup_info_w(emu: &mut Emulator) -> Result<()> {
    write_startup_info(emu)
}

fn is_console_or_stdout_handle(h: u64) -> bool {
    matches!(
        h,
        STD_INPUT_HANDLE | STD_OUTPUT_HANDLE | STD_ERROR_HANDLE | LEGACY_STDOUT
    )
}

/// WriteFile(hFile, lpBuffer, nNumberOfBytesToWrite, lpNumberOfBytesWritten, lpOverlapped)
fn handle_write_file(emu: &mut Emulator) -> Result<()> {
    let h = emu.read_arg(0)?;
    let buf_ptr = emu.read_arg(1)?;
    let n = emu.read_arg(2)? as usize;
    let p_written = emu.read_arg(3)?;
    let _overlapped = emu.read_arg(4).unwrap_or(0);

    if !is_console_or_stdout_handle(h) {
        // Unknown disk handle — still attempt a best-effort write to host for debugging.
        tracing::debug!(
            "WriteFile: non-std handle 0x{:X}, treating as console-like",
            h
        );
    }

    let raw = if n == 0 || buf_ptr == 0 {
        Vec::new()
    } else {
        emu.state
            .read_space(emu.state.ram_space(), buf_ptr, n.min(0x10_0000))?
    };
    if !is_console_or_stdout_handle(h) && h != LEGACY_STDOUT {
        tracing::debug!(
            "WriteFile(disk-ish): {} bytes: {:?}",
            raw.len(),
            String::from_utf8_lossy(&raw)
                .chars()
                .take(64)
                .collect::<String>()
        );
    }
    emu.guest_stdout(&raw);

    if p_written != 0 {
        emu.hle_write(p_written, &(raw.len() as u32).to_le_bytes())?;
    }
    emu.win_last_error = 0;
    emu.write_return_val(1)?;
    Ok(())
}

fn handle_virtual_alloc(emu: &mut Emulator) -> Result<()> {
    use crate::pcode::page_map::prot;
    let lp_address = emu.read_arg(0)?;
    let dw_size = emu.read_arg(1)?;
    let alloc_type = emu.read_arg(2)?;
    let protect = emu.read_arg(3)?;
    // Map PAGE_* protect bits loosely onto page_map prot.
    let mut page_prot = prot::VALID | prot::READ;
    if protect & 0x04 != 0 || protect & 0x40 != 0 {
        // PAGE_READWRITE / EXECUTE_READWRITE
        page_prot |= prot::WRITE;
    }
    if protect & 0x10 != 0 || protect & 0x20 != 0 || protect & 0x40 != 0 {
        page_prot |= prot::EXEC;
    }
    if protect & 0x02 != 0 {
        page_prot |= prot::READ;
    }
    let size = dw_size.max(0x1000);
    // The pages this call brings into being, which are the ones that start
    // out zero. At an address the caller names, pages already there keep
    // what they hold: committing committed memory changes nothing.
    let fresh = if lp_address == 0 {
        None
    } else {
        Some(emu.state.page_map.unmapped_ranges(lp_address, size))
    };
    let base = if lp_address == 0 {
        emu.state.page_map.mmap_anon(size, page_prot)
    } else {
        emu.state
            .page_map
            .map_region(lp_address, size, page_prot, true);
        lp_address
    };
    if base == 0 {
        // No free hole: VirtualAlloc fails with NULL / ERROR_NOT_ENOUGH_MEMORY.
        tracing::warn!("VirtualAlloc(size=0x{size:X}) -> NULL");
        emu.win_last_error = 8; // ERROR_NOT_ENOUGH_MEMORY
        emu.write_return_val(0)?;
        return Ok(());
    }
    // New pages are zero: all of them, whatever protection was asked for and
    // whatever an earlier mapping left behind at these addresses. This wrote
    // zeros over the first megabyte only, through the guest's own write
    // check, and over pages that were already committed.
    emu.block_cache.invalidate_range(base, size);
    for (start, len) in fresh.unwrap_or_else(|| vec![(base, size)]) {
        emu.state.zero_range(start, len);
    }
    tracing::info!(
        "VirtualAlloc(0x{:X}, 0x{:X}, type=0x{:X}, prot=0x{:X}) -> 0x{:X}",
        lp_address,
        dw_size,
        alloc_type,
        protect,
        base
    );
    emu.win_last_error = 0;
    emu.write_return_val(base)?;
    Ok(())
}

fn handle_virtual_protect(emu: &mut Emulator) -> Result<()> {
    use crate::pcode::page_map::prot;
    let addr = emu.read_arg(0)?;
    let size = emu.read_arg(1)?;
    let new_prot = emu.read_arg(2)? as u8;
    let old_ptr = emu.read_arg(3)?;
    if old_ptr != 0 {
        let _ = emu.hle_write(old_ptr, &4u32.to_le_bytes());
    }
    let mut p = prot::VALID | prot::READ;
    if new_prot & 0x04 != 0 || new_prot & 0x40 != 0 {
        p |= prot::WRITE;
    }
    if new_prot & 0x10 != 0 || new_prot & 0x20 != 0 || new_prot & 0x40 != 0 {
        p |= prot::EXEC;
    }
    emu.state.page_map.mprotect(addr, size.max(1), p);
    // SMC
    emu.block_cache.invalidate_range(addr, size.max(1));
    emu.write_return_val(1)?;
    Ok(())
}

fn handle_virtual_query(emu: &mut Emulator) -> Result<()> {
    use crate::pcode::page_map::prot;
    let addr = emu.read_arg(0)?;
    let buf = emu.read_arg(1)?;
    let len = emu.read_arg(2)?;
    if buf == 0 || len == 0 {
        emu.write_return_val(0)?;
        return Ok(());
    }

    let page_addr = addr & !0xFFFu64;
    let mapping = emu
        .state
        .page_map
        .mappings()
        .iter()
        .find(|m| m.contains(page_addr) || m.start == page_addr);

    let (base_address, alloc_base, alloc_protect, region_size, state, protect, mem_type) =
        if let Some(m) = mapping {
            let prot_val = if (m.prot & prot::EXEC != 0) && (m.prot & prot::WRITE != 0) {
                0x40u32 // PAGE_EXECUTE_READWRITE
            } else if m.prot & prot::EXEC != 0 {
                0x20u32 // PAGE_EXECUTE_READ
            } else if m.prot & prot::WRITE != 0 {
                0x04u32 // PAGE_READWRITE
            } else if m.prot & prot::READ != 0 {
                0x02u32 // PAGE_READONLY
            } else {
                0x01u32 // PAGE_NOACCESS
            };
            let reg_sz = m.end.saturating_sub(page_addr).max(0x1000);
            let type_val = if m.anon {
                0x20000u32 // MEM_PRIVATE
            } else {
                0x1000000u32 // MEM_IMAGE
            };
            (
                page_addr, m.start, prot_val, reg_sz, 0x1000u32, // MEM_COMMIT
                prot_val, type_val,
            )
        } else {
            // Unmapped region
            (
                page_addr, 0u64, 0u32, 0x1000u64, 0x10000u32, // MEM_FREE
                0x01u32,    // PAGE_NOACCESS
                0u32,
            )
        };

    let mbi = if emu.arch.pointer_size == 4 {
        let mut data = vec![0u8; 28];
        data[0..4].copy_from_slice(&(base_address as u32).to_le_bytes());
        data[4..8].copy_from_slice(&(alloc_base as u32).to_le_bytes());
        data[8..12].copy_from_slice(&alloc_protect.to_le_bytes());
        data[12..16].copy_from_slice(&(region_size as u32).to_le_bytes());
        data[16..20].copy_from_slice(&state.to_le_bytes());
        data[20..24].copy_from_slice(&protect.to_le_bytes());
        data[24..28].copy_from_slice(&mem_type.to_le_bytes());
        data
    } else {
        let mut data = vec![0u8; 48];
        data[0..8].copy_from_slice(&base_address.to_le_bytes());
        data[8..16].copy_from_slice(&alloc_base.to_le_bytes());
        data[16..20].copy_from_slice(&alloc_protect.to_le_bytes());
        data[20..24].copy_from_slice(&0u32.to_le_bytes()); // padding
        data[24..32].copy_from_slice(&region_size.to_le_bytes());
        data[32..36].copy_from_slice(&state.to_le_bytes());
        data[36..40].copy_from_slice(&protect.to_le_bytes());
        data[40..44].copy_from_slice(&mem_type.to_le_bytes());
        data[44..48].copy_from_slice(&0u32.to_le_bytes()); // padding
        data
    };

    let write_len = (len as usize).min(mbi.len());
    let _ = emu.hle_write(buf, &mbi[..write_len]);
    emu.write_return_val(write_len as u64)?;
    Ok(())
}

fn handle_create_file_a(emu: &mut Emulator) -> Result<()> {
    let name_ptr = emu.read_arg(0)?;
    let name = if name_ptr == 0 {
        "<null>".into()
    } else {
        read_string(emu, name_ptr)?
    };
    files::create_file(emu, &name, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE)
}

fn handle_create_file_w(emu: &mut Emulator) -> Result<()> {
    let name_ptr = emu.read_arg(0)?;
    let name = if name_ptr == 0 {
        "<null>".into()
    } else {
        read_wide_string(emu, name_ptr)?
    };
    files::create_file(emu, &name, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE)
}

fn handle_rtl_zero_memory(emu: &mut Emulator) -> Result<()> {
    let dst = emu.read_arg(0)?;
    let len = emu.read_arg(1)?;
    // The whole length, a bounded piece at a time: this stopped at the first
    // megabyte and reported the rest as done.
    let zeros = [0u8; 0x1000];
    let mut done = 0u64;
    while done < len {
        let n = (len - done).min(zeros.len() as u64) as usize;
        emu.hle_write(dst.wrapping_add(done), &zeros[..n])?;
        done += n as u64;
    }
    emu.write_return_val(0)?;
    Ok(())
}

/// An `int` argument: the low 32 bits of its slot, sign-extended. A caller
/// that passes -1 in a 64-bit register sets only the low half (`mov r9d,
/// -1`), and on a 32-bit guest the slot is 32 bits wide to begin with, so
/// reading the whole slot as a 64-bit number made -1 four billion.
fn read_int_arg(emu: &mut Emulator, index: usize) -> Result<i32> {
    Ok(emu.read_arg(index)? as u32 as i32)
}

/// The text of a conversion's input: `len` units of `unit` bytes at `addr`,
/// or -- for a length of -1 -- up to and including its terminating NUL.
/// `None`, with the call already answered as failed, when the arguments are
/// invalid or the bytes are not readable.
fn conversion_input(
    emu: &mut Emulator,
    addr: u64,
    len: i32,
    unit: usize,
) -> Result<Option<Vec<u8>>> {
    if addr == 0 || len == 0 || len < -1 {
        emu.win_last_error = 87; // ERROR_INVALID_PARAMETER
        emu.write_return_val(0)?;
        return Ok(None);
    }
    if len == -1 {
        let mut bytes = if unit == 2 {
            read_wide_string(emu, addr)?
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>()
        } else {
            read_string(emu, addr)?.into_bytes()
        };
        bytes.extend(std::iter::repeat_n(0, unit));
        return Ok(Some(bytes));
    }
    let size = len as usize * unit;
    if emu.state.readable_len(addr, size) < size {
        emu.win_last_error = 998; // ERROR_NOACCESS
        emu.write_return_val(0)?;
        return Ok(None);
    }
    Ok(Some(emu.state.read_space(
        emu.state.ram_space(),
        addr,
        size,
    )?))
}

/// Store a conversion's output, or report its size. `capacity` is in units;
/// 0 asks for the size needed. A buffer too small is an error, as it is on
/// Windows -- not a silently truncated result.
fn conversion_output(
    emu: &mut Emulator,
    dst: u64,
    capacity: i32,
    out: &[u8],
    unit: usize,
) -> Result<()> {
    let units = out.len() / unit;
    if capacity == 0 {
        return emu.write_return_val(units as u64);
    }
    if capacity < 0 || dst == 0 {
        emu.win_last_error = 87; // ERROR_INVALID_PARAMETER
        return emu.write_return_val(0);
    }
    if (capacity as usize) < units {
        emu.win_last_error = 122; // ERROR_INSUFFICIENT_BUFFER
        return emu.write_return_val(0);
    }
    emu.hle_write(dst, out)?;
    emu.write_return_val(units as u64)
}

/// `MultiByteToWideChar(CodePage, dwFlags, lpMultiByteStr, cbMultiByte,
/// lpWideCharStr, cchWideChar)`. The code page is taken to be UTF-8 (which
/// covers ASCII); the lengths are `int`s, -1 meaning "NUL-terminated, NUL
/// included", and an explicit length converts exactly that many bytes with
/// no NUL added.
fn handle_multi_byte_to_wide_char(emu: &mut Emulator) -> Result<()> {
    let src = emu.read_arg(2)?;
    let cb = read_int_arg(emu, 3)?;
    let dst = emu.read_arg(4)?;
    let cch = read_int_arg(emu, 5)?;
    let Some(raw) = conversion_input(emu, src, cb, 1)? else {
        return Ok(());
    };
    let wide: Vec<u8> = String::from_utf8_lossy(&raw)
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    conversion_output(emu, dst, cch, &wide, 2)
}

/// `WideCharToMultiByte(CodePage, dwFlags, lpWideCharStr, cchWideChar,
/// lpMultiByteStr, cbMultiByte, ...)`, the converse. `cchWideChar` used to be
/// read and dropped: the input was taken to its first NUL whatever length
/// the caller gave.
fn handle_wide_char_to_multi_byte(emu: &mut Emulator) -> Result<()> {
    let src = emu.read_arg(2)?;
    let cch = read_int_arg(emu, 3)?;
    let dst = emu.read_arg(4)?;
    let cb = read_int_arg(emu, 5)?;
    let Some(raw) = conversion_input(emu, src, cch, 2)? else {
        return Ok(());
    };
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect();
    let narrow = String::from_utf16_lossy(&units).into_bytes();
    conversion_output(emu, dst, cb, &narrow, 1)
}

fn handle_get_module_file_name_w(emu: &mut Emulator) -> Result<()> {
    let _h = emu.read_arg(0)?;
    let buf = emu.read_arg(1)?;
    let size = emu.read_arg(2)? as usize;
    let path: Vec<u16> = "C:\\sandbox\\test.exe"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let n = path.len().min(size.max(1));
    let mut bytes = Vec::with_capacity(n * 2);
    for &c in &path[..n] {
        bytes.extend_from_slice(&c.to_le_bytes());
    }
    if buf != 0 {
        emu.hle_write(buf, &bytes)?;
    }
    emu.write_return_val((n.saturating_sub(1)) as u64)?;
    Ok(())
}

fn handle_get_command_line_a(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let block = guest_block(emu, env, b"test.exe\0")?;
    emu.write_return_val(block)?;
    Ok(())
}

fn handle_get_command_line_w(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let bytes: Vec<u8> = "test.exe\0"
        .encode_utf16()
        .flat_map(|c| c.to_le_bytes())
        .collect();
    let block = guest_block(emu, env, &bytes)?;
    emu.write_return_val(block)?;
    Ok(())
}

/// Put `bytes` somewhere the guest can read them and answer with the address.
///
/// These answers used to go to fixed addresses (`0x2100_0000` and up) that
/// nothing mapped, so the write failed -- silently, for the environment block
/// -- and the guest got a pointer to an unmapped page. The Go runtime reads
/// its environment through one before `main`.
fn guest_block(emu: &mut Emulator, env: &WindowsEnv, bytes: &[u8]) -> Result<u64> {
    let addr = heap_alloc_mapped(emu, env, bytes.len());
    if addr == 0 {
        anyhow::bail!("guest heap exhausted");
    }
    emu.hle_write(addr, bytes)?;
    Ok(addr)
}

/// Allocate on the emulated heap **and make the pages exist**.
///
/// `DummyHeap` only hands out addresses; nothing mapped them. That went
/// unnoticed for as long as every caller merely returned the pointer to the
/// guest -- `HeapAlloc` writes only when asked to zero -- and surfaced the
/// moment something built a structure there: "page not mapped at 0x20000000".
/// A pointer the guest cannot write to is not an allocation.
pub(super) fn heap_alloc_mapped(emu: &mut Emulator, env: &WindowsEnv, bytes: usize) -> u64 {
    use crate::pcode::page_map::prot;
    let _ = env.sync_heap_base(emu);
    let addr = env
        .heap
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .alloc(bytes);
    if addr == 0 {
        return 0;
    }
    let len = (bytes as u64).max(1);
    emu.state.page_map.map_region(
        addr & !0xFFF,
        (len + (addr & 0xFFF)).div_ceil(0x1000) * 0x1000,
        prot::VALID | prot::READ | prot::WRITE,
        true,
    );
    addr
}

/// The CRT variables, which `patch_imports` built.
fn crt_globals(_emu: &mut Emulator, env: &WindowsEnv) -> Result<CrtGlobals> {
    env.crt_globals
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .ok_or_else(|| anyhow::anyhow!("the CRT data page was never built"))
}

/// `__getmainargs(&argc, &argv, &env, doWildCard, startupinfo)` -- mingw's CRT
/// asks msvcrt for the command line before it calls `main`.
///
/// The vectors live in the CRT data page, which is the same storage
/// `__p___argv` hands out and the same storage the IAT's `__argv` slot points
/// at -- there is one argv, and this is a third window onto it.
fn handle_getmainargs(emu: &mut Emulator, env: &WindowsEnv, wide: bool) -> Result<()> {
    let ptr = u64::from(emu.arch.pointer_size);
    let argc_out = emu.read_arg(0)?;
    let argv_out = emu.read_arg(1)?;
    let envp_out = emu.read_arg(2)?;
    let g = crt_globals(emu, env)?;

    if argc_out != 0 {
        emu.hle_write(argc_out, &1u32.to_le_bytes())?;
    }
    let (argv, envp) = if wide {
        (g.wargv_vector, g.wenviron_vector)
    } else {
        (g.argv_vector, g.environ_vector)
    };
    if argv_out != 0 {
        write_ptr(emu, argv_out, argv, ptr)?;
    }
    if envp_out != 0 {
        write_ptr(emu, envp_out, envp, ptr)?;
    }
    emu.write_return_val(0)?;
    Ok(())
}

/// `_initterm(start, end)` -- call every non-null function pointer in
/// `[start, end)`.
///
/// This is the one stub that has to run *guest* code, so it cannot answer in
/// one step. It works as a trampoline: overwrite the return slot with this
/// stub's own address, jump to the constructor, and get re-entered when the
/// constructor returns. `emu.pc` is that address -- the HLE trap fires on the
/// magic PC and leaves it in place -- so the stub does not need to look itself
/// up.
///
/// Stack bookkeeping, which is the part that has to be exactly right:
///
/// ```text
/// entry            SP = S,   [S] = caller's return address
/// call ctor[i]     [S] = this stub; jump to ctor        SP = S
/// ctor returns     ret pops our address                 SP = S+8
/// call ctor[i+1]   push our address again               SP = S
/// finished         push the caller's address, Continue  SP = S+8 after the pop
/// ```
///
/// which is the same net effect as the guest's own `call`/`ret` pair.
fn handle_initterm(emu: &mut Emulator, env: &WindowsEnv, func_name: &str) -> Result<HleResult> {
    let ptr = u64::from(emu.arch.pointer_size);
    let sp_reg = emu.arch.sp_reg;
    let sp = emu.read_register_u64(sp_reg)?;
    let stub = emu.pc;

    let mut stack = env.initterm.lock().unwrap_or_else(|e| e.into_inner());

    // A re-entry leaves SP one slot above where this call started, because the
    // constructor popped the address we planted. Anything else is a new call --
    // including a genuinely nested `_initterm`, which is why this is a stack.
    let resuming = matches!(stack.last(), Some(top) if sp == top.entry_sp + ptr);
    if !resuming {
        let caller_return = read_ptr(emu, sp, ptr)?;
        let start = emu.read_arg(0)?;
        let end = emu.read_arg(1)?;
        tracing::debug!("{func_name}(0x{start:X}, 0x{end:X})");
        stack.push(InitTermCall {
            cursor: start,
            end,
            caller_return,
            entry_sp: sp,
        });
    }

    let call = stack.last_mut().expect("pushed above");

    // Skip null slots -- the tables are padded with them.
    let mut target = 0u64;
    while call.cursor < call.end {
        let slot = call.cursor;
        call.cursor = call.cursor.saturating_add(ptr);
        let value = read_ptr(emu, slot, ptr).unwrap_or(0);
        if value != 0 {
            target = value;
            break;
        }
    }

    if target != 0 {
        let entry_sp = call.entry_sp;
        drop(stack);
        // Plant our own address as the constructor's return address.
        write_ptr(emu, entry_sp, stub, ptr)?;
        emu.write_register_u64(sp_reg, entry_sp)?;
        return Ok(HleResult::JumpTo(target));
    }

    // Table exhausted: put the caller's address back where a `ret` will find
    // it, and return the ordinary way.
    let finished = stack.pop().expect("pushed above");
    drop(stack);
    write_ptr(emu, finished.entry_sp, finished.caller_return, ptr)?;
    emu.write_register_u64(sp_reg, finished.entry_sp)?;
    // `_initterm_e` reports the first failing initialiser; nothing here can
    // fail, so it reports none.
    emu.write_return_val(0)?;
    Ok(HleResult::Continue)
}

/// Which segment base a `segment*` userop meant, and the offset into it.
///
/// The bare `segment` form carries the selector as its first input, so a small
/// first value is a selector and not an address -- the same reading the Linux
/// side takes, because it is the same SLEIGH.
fn segment_base(emu: &Emulator, userop_name: &str, inputs: &[u64]) -> (u64, u64) {
    let default_base = if emu.arch.pointer_size >= 8 {
        emu.gs_base
    } else {
        emu.fs_base
    };
    match userop_name {
        "segment_fs" => (emu.fs_base, inputs.last().copied().unwrap_or(0)),
        "segment_gs" => (emu.gs_base, inputs.last().copied().unwrap_or(0)),
        _ => match inputs {
            [] => (default_base, 0),
            [offset] => (default_base, *offset),
            [selector, offset, ..] if *selector <= 0x100 => (default_base, *offset),
            [base, offset, ..] => (*base, *offset),
        },
    }
}

fn read_ptr(emu: &mut Emulator, addr: u64, ptr: u64) -> Result<u64> {
    let ram = emu.state.ram_space();
    let bytes = emu.state.read_space(ram, addr, ptr as usize)?;
    Ok(crate::arch::calling_convention::le_bytes_to_u64(&bytes))
}

fn write_ptr(emu: &mut Emulator, addr: u64, value: u64, ptr: u64) -> Result<()> {
    let bytes = value.to_le_bytes();
    emu.hle_write(addr, &bytes[..ptr as usize])?;
    Ok(())
}

fn handle_heap_alloc(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let _h_heap = emu.read_arg(0)?;
    let flags = emu.read_arg(1)?;
    let bytes = emu.read_arg(2)? as usize;
    let addr = heap_alloc_mapped(emu, env, bytes);
    if addr != 0 && (flags & 8) != 0 {
        // HEAP_ZERO_MEMORY. Only for a block that exists -- this zeroed
        // through a host buffer of the requested size before looking, so a
        // request the heap refuses took the host down instead of being NULL.
        emu.state.zero_range(addr, bytes as u64);
    }
    tracing::info!("HeapAlloc(size: {}) -> 0x{:X}", bytes, addr);
    emu.write_return_val(addr)?;
    Ok(())
}

fn handle_heap_free(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let _h_heap = emu.read_arg(0)?;
    let _flags = emu.read_arg(1)?;
    let addr = emu.read_arg(2)?;
    let success = env
        .heap
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .free(addr);
    tracing::info!("HeapFree(0x{:X}) -> {}", addr, success);
    emu.write_return_val(if success { 1 } else { 0 })?;
    Ok(())
}

fn handle_heap_realloc(emu: &mut Emulator, env: &WindowsEnv) -> Result<()> {
    let _h_heap = emu.read_arg(0)?;
    let flags = emu.read_arg(1)?;
    let addr = emu.read_arg(2)?;
    let bytes = emu.read_arg(3)? as usize;
    // An address the heap never handed out is an invalid pointer: NULL.
    let old_size = env
        .heap
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .allocations
        .get(&addr)
        .copied();
    let Some(old_size) = old_size else {
        emu.write_return_val(0)?;
        return Ok(());
    };
    // A new, mapped block (the old `realloc` returned an address nobody had
    // mapped), then the old contents carried over: a reallocation that returns
    // a zeroed or unmapped block loses the caller's data.
    let new_addr = heap_alloc_mapped(emu, env, bytes);
    if new_addr == 0 {
        emu.write_return_val(0)?;
        return Ok(());
    }
    let keep = old_size.min(bytes);
    if keep > 0 {
        let ram = emu.state.ram_space();
        let data = emu.state.read_space(ram, addr, keep)?;
        emu.hle_write(new_addr, &data)?;
    }
    if (flags & 8) != 0 && bytes > keep {
        // HEAP_ZERO_MEMORY: the part past the old contents.
        emu.state
            .zero_range(new_addr + keep as u64, (bytes - keep) as u64);
    }
    env.heap
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .free(addr);
    tracing::info!("HeapReAlloc(0x{:X}, {}) -> 0x{:X}", addr, bytes, new_addr);
    emu.write_return_val(new_addr)?;
    Ok(())
}

/// The `len` bytes of a console write's buffer, or `None` when the guest
/// does not have that many readable bytes there -- for which the call
/// answers `FALSE` and `ERROR_NOACCESS`, as Windows does, rather than
/// stopping the run or (as it used to, for a length that overflowed or that
/// no buffer could have) the host.
fn console_buffer(emu: &mut Emulator, addr: u64, len: Option<usize>) -> Result<Option<Vec<u8>>> {
    let ram = emu.state.ram_space();
    let raw = len
        .filter(|len| emu.state.readable_len(addr, *len) == *len)
        .and_then(|len| emu.state.read_space(ram, addr, len).ok());
    if raw.is_none() {
        emu.win_last_error = 998; // ERROR_NOACCESS
        emu.write_return_val(0)?;
    }
    Ok(raw)
}

fn handle_write_console_a(emu: &mut Emulator) -> Result<()> {
    let _h_console = emu.read_arg(0)?;
    let buf_ptr = emu.read_arg(1)?;
    // A DWORD: the upper half of the register is not part of the argument.
    let n_chars = (emu.read_arg(2)? & 0xFFFF_FFFF) as usize;
    let p_written = emu.read_arg(3)?;

    let Some(raw) = console_buffer(emu, buf_ptr, Some(n_chars))? else {
        return Ok(());
    };
    emu.guest_stdout(&raw);

    if p_written != 0 {
        emu.hle_write(p_written, &(n_chars as u32).to_le_bytes())?;
    }
    emu.write_return_val(1)?;
    Ok(())
}

fn handle_write_console_w(emu: &mut Emulator) -> Result<()> {
    let _h_console = emu.read_arg(0)?;
    let buf_ptr = emu.read_arg(1)?;
    // A DWORD: the upper half of the register is not part of the argument.
    let n_chars = (emu.read_arg(2)? & 0xFFFF_FFFF) as usize;
    let p_written = emu.read_arg(3)?;

    let Some(raw) = console_buffer(emu, buf_ptr, n_chars.checked_mul(2))? else {
        return Ok(());
    };
    let chars: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    emu.guest_stdout(String::from_utf16_lossy(&chars).as_bytes());

    if p_written != 0 {
        emu.hle_write(p_written, &(n_chars as u32).to_le_bytes())?;
    }
    emu.write_return_val(1)?;
    Ok(())
}

/// `DuplicateHandle(srcProcess, srcHandle, dstProcess, &dstHandle, ...)`.
///
/// Nothing here owns kernel objects, so the duplicate is the handle itself --
/// except for the pseudo-handles of the current process and thread, which a
/// duplicate exists to turn into real ones; those get the identifiers the
/// rest of the HLE already answers with. Zero is failure, and the Go runtime
/// stops on it ("runtime.minit: duplicatehandle failed") before `main`.
fn handle_duplicate_handle(emu: &mut Emulator, current_thread: u64) -> Result<()> {
    let ptr = u64::from(emu.arch.pointer_size);
    let source = emu.read_arg(1)?;
    let target = emu.read_arg(3)?;
    let mask = if ptr >= 8 {
        u64::MAX
    } else {
        (1u64 << (ptr * 8)) - 1
    };
    let duplicate = match source & mask {
        // GetCurrentThread() is -2: the duplicate names the running thread.
        h if h == mask - 1 => current_thread,
        // GetCurrentProcess() is -1.
        h if h == mask => DUPLICATED_SELF_HANDLE,
        h => h,
    };
    if target != 0 {
        write_ptr(emu, target, duplicate, ptr)?;
    }
    emu.write_return_val(1)?;
    Ok(())
}

/// A real handle for the current process or thread, once duplicated.
pub(crate) const DUPLICATED_SELF_HANDLE: u64 = 0x3E8;

fn handle_lstrcpy_a(emu: &mut Emulator) -> Result<()> {
    let dst = emu.read_arg(0)?;
    let src = emu.read_arg(1)?;
    let mut bytes = read_string_bytes(emu, src, STRING_BYTES_MAX)?;
    bytes.push(0);
    emu.hle_write(dst, &bytes)?;
    emu.write_return_val(dst)?;
    Ok(())
}

fn handle_lstrcat_a(emu: &mut Emulator) -> Result<()> {
    let dst = emu.read_arg(0)?;
    let src = emu.read_arg(1)?;
    let end = read_string_bytes(emu, dst, STRING_BYTES_MAX)?.len() as u64;
    let mut bytes = read_string_bytes(emu, src, STRING_BYTES_MAX)?;
    bytes.push(0);
    emu.hle_write(dst.wrapping_add(end), &bytes)?;
    emu.write_return_val(dst)?;
    Ok(())
}

fn handle_lstrlen_a(emu: &mut Emulator) -> Result<()> {
    let src = emu.read_arg(0)?;
    let s = read_string(emu, src)?;
    let symbolic = crate::os::linux::libc::symbolic_strlen(emu, src);
    crate::os::linux::libc::write_symbolic_or_concrete_return(emu, s.len() as u64, symbolic)?;
    Ok(())
}

fn handle_rtl_move_memory(emu: &mut Emulator) -> Result<()> {
    let dst = emu.read_arg(0)?;
    let src = emu.read_arg(1)?;
    let len = emu.read_arg(2)? as usize;
    let data = emu.state.read_space(emu.state.ram_space(), src, len)?;
    emu.hle_write(dst, &data)?;
    emu.write_return_val(0)?; // void
    Ok(())
}

fn handle_get_module_file_name_a(emu: &mut Emulator) -> Result<()> {
    let _h_module = emu.read_arg(0)?;
    let buf = emu.read_arg(1)?;
    let size = emu.read_arg(2)? as usize;

    let (bytes, ret) = module_file_name_reply("C:\\sandbox\\test.exe", size);
    if !bytes.is_empty() {
        emu.hle_write(buf, &bytes)?;
    }
    emu.write_return_val(ret)?;
    Ok(())
}

/// What `GetModuleFileNameA` writes and returns for a buffer of `size` bytes.
/// A buffer of zero bytes gets nothing and `0` (the old code computed
/// `copied - 1` on `0`, which wraps). One that is too small gets the string
/// truncated *and* NUL-terminated, and the return value is `size`.
pub(crate) fn module_file_name_reply(path: &str, size: usize) -> (Vec<u8>, u64) {
    if size == 0 {
        return (Vec::new(), 0);
    }
    let mut bytes = path.as_bytes().to_vec();
    if bytes.len() < size {
        let len = bytes.len() as u64;
        bytes.push(0);
        return (bytes, len);
    }
    bytes.truncate(size - 1);
    bytes.push(0);
    (bytes, size as u64)
}

/// The directories the guest is told it has. The same `System32` the
/// environment block's `PATH` already names.
const SYSTEM_DIRECTORY: &str = "C:\\Windows\\System32";
const WINDOWS_DIRECTORY: &str = "C:\\Windows";

/// What `GetSystemDirectory`/`GetWindowsDirectory` write and return for a
/// buffer of `size` characters. Unlike `GetModuleFileName`, a buffer that is
/// too small gets nothing, and the return value is the size it needs
/// *including* the terminator; one that fits gets the path and its NUL, and
/// the return value excludes the terminator.
pub(crate) fn directory_reply<T: Copy + Default>(path: &[T], size: usize) -> (Vec<T>, u64) {
    if size > path.len() {
        let mut units = path.to_vec();
        units.push(T::default());
        return (units, path.len() as u64);
    }
    (Vec::new(), path.len() as u64 + 1)
}

fn handle_directory_a(emu: &mut Emulator, path: &str) -> Result<()> {
    let buf = emu.read_arg(0)?;
    let size = emu.read_arg(1)? as u32 as usize;
    let (bytes, ret) = directory_reply(path.as_bytes(), size);
    if buf != 0 && !bytes.is_empty() {
        emu.hle_write(buf, &bytes)?;
    }
    emu.write_return_val(ret)?;
    Ok(())
}

fn handle_current_directory_a(emu: &mut Emulator, path: &[u8]) -> Result<()> {
    let size = emu.read_arg(0)? as u32 as usize;
    let buf = emu.read_arg(1)?;
    let (bytes, ret) = directory_reply(path, size);
    if buf != 0 && !bytes.is_empty() {
        emu.hle_write(buf, &bytes)?;
    }
    emu.write_return_val(ret)?;
    Ok(())
}

fn handle_current_directory_w(emu: &mut Emulator, path: &str) -> Result<()> {
    let size = emu.read_arg(0)? as u32 as usize;
    let buf = emu.read_arg(1)?;
    let wide: Vec<u16> = path.encode_utf16().collect();
    let (units, ret) = directory_reply(&wide, size);
    if buf != 0 && !units.is_empty() {
        let bytes: Vec<u8> = units.iter().flat_map(|c| c.to_le_bytes()).collect();
        emu.hle_write(buf, &bytes)?;
    }
    emu.write_return_val(ret)?;
    Ok(())
}

/// `SetCurrentDirectory*(path)`: only an absolute path is stored; a relative
/// one is refused rather than reported as a change that did not happen.
fn handle_set_current_directory(emu: &mut Emulator, env: &WindowsEnv, wide: bool) -> Result<()> {
    const ERROR_PATH_NOT_FOUND: u32 = 3;
    const ERROR_FILENAME_EXCED_RANGE: u32 = 206;
    const MAX_PATH: usize = 260;
    let addr = emu.read_arg(0)?;
    let path = if addr == 0 {
        Vec::new()
    } else if wide {
        read_wide_string(emu, addr)?.into_bytes()
    } else {
        read_string_bytes(emu, addr, 4097)?
    };
    let drive_absolute = path.len() >= 3
        && path[0].is_ascii_alphabetic()
        && path[1] == b':'
        && matches!(path[2], b'\\' | b'/');
    if !drive_absolute && !path.starts_with(b"\\\\") {
        emu.win_last_error = ERROR_PATH_NOT_FOUND;
        return emu.write_return_val(0);
    }
    // ANSI paths are counted in bytes, wide ones in UTF-16 units.
    let chars = if wide {
        String::from_utf8_lossy(&path).encode_utf16().count()
    } else {
        path.len()
    };
    if chars >= MAX_PATH {
        emu.win_last_error = ERROR_FILENAME_EXCED_RANGE;
        return emu.write_return_val(0);
    }
    let end = path
        .iter()
        .rposition(|&b| b != b'\\' && b != b'/')
        .map_or(0, |at| at + 1);
    let mut stored = path[..end].to_vec();
    if stored.len() == 2 {
        stored.push(b'\\');
    }
    *env.current_dir.lock().unwrap_or_else(|e| e.into_inner()) = stored;
    emu.win_last_error = 0;
    emu.write_return_val(1)
}

fn handle_directory_w(emu: &mut Emulator, path: &str) -> Result<()> {
    let buf = emu.read_arg(0)?;
    let size = emu.read_arg(1)? as u32 as usize;
    let wide: Vec<u16> = path.encode_utf16().collect();
    let (units, ret) = directory_reply(&wide, size);
    if buf != 0 && !units.is_empty() {
        let bytes: Vec<u8> = units.iter().flat_map(|c| c.to_le_bytes()).collect();
        emu.hle_write(buf, &bytes)?;
    }
    emu.write_return_val(ret)?;
    Ok(())
}

fn handle_read_console_a(emu: &mut Emulator) -> Result<()> {
    let _h_console = emu.read_arg(0)?;
    let buf = emu.read_arg(1)?;
    let chars_to_read = emu.read_arg(2)? as usize;
    let p_chars_read = emu.read_arg(3)?;
    let _p_input_ctrl = emu.read_arg(4)?;

    let mut data = emu.guest_stdin(chars_to_read);
    let bytes_read = data.len();

    if bytes_read > 0 {
        emu.override_symbolic_stdin(0, &mut data);
        emu.hle_write(buf, &data)?;
        emu.mark_symbolic_stdin_range(buf, bytes_read, "stdin_console");
    }
    if p_chars_read != 0 {
        emu.hle_write(p_chars_read, &(bytes_read as u32).to_le_bytes())?;
    }

    emu.write_return_val(1)?; // non-zero on success
    Ok(())
}

fn handle_read_console_w(emu: &mut Emulator) -> Result<()> {
    let _h_console = emu.read_arg(0)?;
    let buf = emu.read_arg(1)?;
    let chars_to_read = emu.read_arg(2)? as usize;
    let p_chars_read = emu.read_arg(3)?;
    let _p_input_ctrl = emu.read_arg(4)?;

    // Bytes read as ASCII and widened below, which is enough for the
    // console input a crackme asks for.
    let data = emu.guest_stdin(chars_to_read);
    let chars_read = data.len();

    if chars_read > 0 {
        // Expand ASCII to UTF-16
        let mut wdata = Vec::with_capacity(chars_read * 2);
        for &b in &data[..chars_read] {
            wdata.push(b);
            wdata.push(0);
        }
        emu.hle_write(buf, &wdata)?;
    }
    if p_chars_read != 0 {
        emu.hle_write(p_chars_read, &(chars_read as u32).to_le_bytes())?;
    }

    emu.write_return_val(1)?;
    Ok(())
}

/// `strcmp(a, b)` and, with a limit, `strncmp(a, b, n)`.
fn handle_strcmp(emu: &mut Emulator, limit: Option<u64>) -> Result<()> {
    let a = emu.read_arg(0).unwrap_or(0);
    let b = emu.read_arg(1).unwrap_or(0);
    let limit = limit.unwrap_or(u64::MAX);

    let space = emu.state.ram_space();
    let mut result: i64 = 0;
    let mut i = 0u64;
    while i < limit {
        let left = emu
            .state
            .read_space(space, a.wrapping_add(i), 1)
            .map(|v| v[0])
            .unwrap_or(0);
        let right = emu
            .state
            .read_space(space, b.wrapping_add(i), 1)
            .map(|v| v[0])
            .unwrap_or(0);
        if left != right {
            result = left as i64 - right as i64;
            break;
        }
        if left == 0 {
            break;
        }
        i += 1;
        if i > 0x10_0000 {
            break;
        }
    }
    let limit = (limit != u64::MAX).then_some(limit);
    let symbolic = crate::os::linux::libc::symbolic_compare(emu, a, b, limit, true);
    crate::os::linux::libc::write_symbolic_or_concrete_return(emu, result as u64, symbolic)
}

/// `lstrcmpiA(a, b)` / `_stricmp(a, b)`: ASCII case-insensitive compare.
fn handle_stricmp(emu: &mut Emulator) -> Result<()> {
    let a = emu.read_arg(0).unwrap_or(0);
    let b = emu.read_arg(1).unwrap_or(0);
    let space = emu.state.ram_space();
    let mut result: i64 = 0;
    let mut i = 0u64;
    while i <= 0x10_0000 {
        let left = emu
            .state
            .read_space(space, a.wrapping_add(i), 1)
            .map(|v| v[0])
            .unwrap_or(0)
            .to_ascii_lowercase();
        let right = emu
            .state
            .read_space(space, b.wrapping_add(i), 1)
            .map(|v| v[0])
            .unwrap_or(0)
            .to_ascii_lowercase();
        if left != right {
            result = left as i64 - right as i64;
            break;
        }
        if left == 0 {
            break;
        }
        i += 1;
    }
    emu.write_return_val(result as u64)
}

/// `strrchr(s, c)` -- the *last* occurrence, which is what a path split uses.
fn handle_strrchr(emu: &mut Emulator) -> Result<()> {
    let s = emu.read_arg(0).unwrap_or(0);
    let needle = emu.read_arg(1).unwrap_or(0) as u8;

    let space = emu.state.ram_space();
    let mut found = 0u64;
    let mut i = 0u64;
    loop {
        let byte = emu
            .state
            .read_space(space, s.wrapping_add(i), 1)
            .map(|v| v[0])
            .unwrap_or(0);
        if byte == needle {
            found = s.wrapping_add(i);
        }
        if byte == 0 || i > 0x10_0000 {
            break;
        }
        i += 1;
    }
    emu.write_return_val(found)
}

/// `GetSystemInfo(&info)` -- one processor, four-kilobyte pages.
fn handle_get_system_info(emu: &mut Emulator) -> Result<()> {
    let pointer = emu.read_arg(0).unwrap_or(0);
    if pointer == 0 {
        return emu.write_return_val(0);
    }
    // SYSTEM_INFO has three pointer-sized members, so it is 48 bytes on a
    // 64-bit guest and 36 on a 32-bit one -- which got the 48-byte layout,
    // its fields at the wrong offsets and 12 bytes past the structure.
    let info = if emu.arch.pointer_size == 4 {
        let mut info = vec![0u8; 36];
        // wProcessorArchitecture = PROCESSOR_ARCHITECTURE_INTEL (0)
        info[4..8].copy_from_slice(&0x1000u32.to_le_bytes()); // dwPageSize
        info[8..12].copy_from_slice(&0x1_0000u32.to_le_bytes()); // lpMinimumApplicationAddress
        info[12..16].copy_from_slice(&0x7FFE_FFFFu32.to_le_bytes()); // lpMaximum...
        info[16..20].copy_from_slice(&1u32.to_le_bytes()); // dwActiveProcessorMask
        info[20..24].copy_from_slice(&1u32.to_le_bytes()); // dwNumberOfProcessors
        info[24..28].copy_from_slice(&586u32.to_le_bytes()); // PROCESSOR_INTEL_PENTIUM
        info[28..32].copy_from_slice(&0x1_0000u32.to_le_bytes()); // dwAllocationGranularity
        info
    } else {
        let mut info = vec![0u8; 48];
        info[0..4].copy_from_slice(&9u32.to_le_bytes()); // PROCESSOR_ARCHITECTURE_AMD64
        info[4..8].copy_from_slice(&0x1000u32.to_le_bytes()); // dwPageSize
        info[8..16].copy_from_slice(&0x1_0000u64.to_le_bytes()); // lpMinimumApplicationAddress
        info[16..24].copy_from_slice(&0x7FFF_FFFE_0000u64.to_le_bytes()); // lpMaximum...
        info[24..32].copy_from_slice(&1u64.to_le_bytes()); // dwActiveProcessorMask
        info[32..36].copy_from_slice(&1u32.to_le_bytes()); // dwNumberOfProcessors
        info[36..40].copy_from_slice(&8664u32.to_le_bytes()); // dwProcessorType
        info[40..44].copy_from_slice(&0x1_0000u32.to_le_bytes()); // dwAllocationGranularity
        info
    };
    emu.hle_write(pointer, &info)?;
    emu.write_return_val(0)
}

/// `strchr(s, c)` -- the first occurrence. The NUL counts, which is how
/// `strchr(s, 0)` finds the end of a string.
fn handle_strchr(emu: &mut Emulator) -> Result<()> {
    let s = emu.read_arg(0).unwrap_or(0);
    let needle = emu.read_arg(1).unwrap_or(0) as u8;
    let space = emu.state.ram_space();
    let mut i = 0u64;
    loop {
        let byte = emu
            .state
            .read_space(space, s.wrapping_add(i), 1)
            .map(|v| v[0])
            .unwrap_or(0);
        if byte == needle {
            return emu.write_return_val(s.wrapping_add(i));
        }
        if byte == 0 || i > 0x10_0000 {
            return emu.write_return_val(0);
        }
        i += 1;
    }
}

/// `strstr(haystack, needle)`.
fn handle_strstr(emu: &mut Emulator) -> Result<()> {
    let haystack_at = emu.read_arg(0).unwrap_or(0);
    let needle_at = emu.read_arg(1).unwrap_or(0);
    let haystack = read_string(emu, haystack_at).unwrap_or_default();
    let needle = read_string(emu, needle_at).unwrap_or_default();
    match haystack.find(&needle) {
        Some(at) => emu.write_return_val(haystack_at + at as u64),
        None => emu.write_return_val(0),
    }
}

/// `strncpy(dst, src, n)` -- and the padding, which is the part programs
/// depend on: the destination is filled to `n` with NULs, and is *not*
/// terminated if the source was longer.
fn handle_strncpy(emu: &mut Emulator) -> Result<()> {
    let dst = emu.read_arg(0).unwrap_or(0);
    let src = emu.read_arg(1).unwrap_or(0);
    let n = emu.read_arg(2).unwrap_or(0).min(0x10_0000) as usize;
    let space = emu.state.ram_space();

    let mut bytes = Vec::with_capacity(n);
    let mut ended = false;
    for i in 0..n {
        let byte = if ended {
            0
        } else {
            emu.state
                .read_space(space, src.wrapping_add(i as u64), 1)
                .map(|v| v[0])
                .unwrap_or(0)
        };
        if byte == 0 {
            ended = true;
        }
        bytes.push(byte);
    }
    if !bytes.is_empty() && dst != 0 {
        emu.hle_write(dst, &bytes)?;
    }
    emu.write_return_val(dst)
}

/// `memcmp(a, b, n)`.
fn handle_memcmp(emu: &mut Emulator) -> Result<()> {
    let a = emu.read_arg(0).unwrap_or(0);
    let b = emu.read_arg(1).unwrap_or(0);
    let n = emu.read_arg(2).unwrap_or(0).min(0x100_0000) as usize;
    let space = emu.state.ram_space();

    let left = emu.state.read_space(space, a, n).unwrap_or_default();
    let right = emu.state.read_space(space, b, n).unwrap_or_default();
    let result = left
        .iter()
        .zip(right.iter())
        .find_map(|(l, r)| (l != r).then(|| *l as i64 - *r as i64))
        .unwrap_or(0);
    let symbolic = crate::os::linux::libc::symbolic_compare(emu, a, b, Some(n as u64), false);
    crate::os::linux::libc::write_symbolic_or_concrete_return(emu, result as u64, symbolic)
}

/// `GetConsoleScreenBufferInfo(handle, &info)` -- an eighty-column console,
/// which is what a program formats its output for.
fn handle_console_screen_buffer_info(emu: &mut Emulator) -> Result<()> {
    let pointer = emu.read_arg(1).unwrap_or(0);
    if pointer == 0 {
        return emu.write_return_val(0);
    }
    let mut info = [0u8; 22];
    info[0..2].copy_from_slice(&80u16.to_le_bytes()); // dwSize.X
    info[2..4].copy_from_slice(&300u16.to_le_bytes()); // dwSize.Y
    // dwCursorPosition stays at the origin.
    info[8..10].copy_from_slice(&7u16.to_le_bytes()); // wAttributes: grey on black
    info[14..16].copy_from_slice(&79u16.to_le_bytes()); // srWindow.Right
    info[16..18].copy_from_slice(&24u16.to_le_bytes()); // srWindow.Bottom
    info[18..20].copy_from_slice(&80u16.to_le_bytes()); // dwMaximumWindowSize.X
    info[20..22].copy_from_slice(&25u16.to_le_bytes());
    emu.hle_write(pointer, &info)?;
    emu.write_return_val(1)
}

/// The UTF-16 units of a wide string, stopping at the NUL.
fn read_wide(emu: &mut Emulator, address: u64) -> Vec<u16> {
    let space = emu.state.ram_space();
    let mut units = Vec::new();
    let mut cursor = address;
    while units.len() < 0x10000 {
        let Ok(pair) = emu.state.read_space(space, cursor, 2) else {
            break;
        };
        let unit = u16::from_le_bytes([pair[0], pair[1]]);
        if unit == 0 {
            break;
        }
        units.push(unit);
        cursor = cursor.wrapping_add(2);
    }
    units
}

/// `wcslen(s)` -- in characters, not bytes, which is the mistake this would
/// otherwise make.
fn handle_wcslen(emu: &mut Emulator) -> Result<()> {
    let s = emu.read_arg(0).unwrap_or(0);
    let length = read_wide(emu, s).len() as u64;
    emu.write_return_val(length)
}

/// `wcsrchr(s, c)`.
fn handle_wcsrchr(emu: &mut Emulator) -> Result<()> {
    let s = emu.read_arg(0).unwrap_or(0);
    let needle = emu.read_arg(1).unwrap_or(0) as u16;
    let units = read_wide(emu, s);
    match units.iter().rposition(|unit| *unit == needle) {
        Some(at) => emu.write_return_val(s + at as u64 * 2),
        None => emu.write_return_val(0),
    }
}

/// `wcscmp(a, b)`, and case-insensitively for `_wcsicmp`.
fn handle_wcscmp(emu: &mut Emulator, fold_case: bool) -> Result<()> {
    let a = emu.read_arg(0).unwrap_or(0);
    let b = emu.read_arg(1).unwrap_or(0);
    let fold = |units: Vec<u16>| -> Vec<u16> {
        if fold_case {
            units
                .into_iter()
                .map(|unit| match u8::try_from(unit) {
                    Ok(byte) => byte.to_ascii_lowercase() as u16,
                    Err(_) => unit,
                })
                .collect()
        } else {
            units
        }
    };
    let left = fold(read_wide(emu, a));
    let right = fold(read_wide(emu, b));
    let result = match left.cmp(&right) {
        std::cmp::Ordering::Less => -1i64,
        std::cmp::Ordering::Equal => 0,
        std::cmp::Ordering::Greater => 1,
    };
    emu.write_return_val(result as u64)
}

/// `memset(dst, c, n)` -- which is not `RtlZeroMemory(dst, len)`.
///
/// It shared that handler, so the fill byte was read as the *length* and the
/// real length ignored: `memset(table, 0xFF, n)` wrote 255 zeros and returned
/// null. duktape initialises an open-addressing hash table that way, marking
/// every slot empty with -1, and then probed a table with no empty slot for
/// sixty million instructions.
fn handle_memset(emu: &mut Emulator) -> Result<()> {
    let dst = emu.read_arg(0)?;
    let fill = emu.read_arg(1)? as u8;
    let len = emu.read_arg(2)? as usize;
    if len > 0 && dst != 0 {
        let bytes = vec![fill; len.min(0x100_0000)];
        emu.hle_write(dst, &bytes)?;
    }
    emu.write_return_val(dst)?;
    Ok(())
}

/// `SystemTimeToFileTime(&system_time, &file_time)`.
///
/// SYSTEMTIME is eight `u16`s: year, month, day-of-week (ignored, as Windows
/// ignores it), day, hour, minute, second, millisecond. A field out of range
/// fails the call, which is the documented behaviour and the one a caller's
/// error path is written for.
fn handle_system_time_to_file_time(emu: &mut Emulator) -> Result<()> {
    let system_at = emu.read_arg(0).unwrap_or(0);
    let file_at = emu.read_arg(1).unwrap_or(0);
    if system_at == 0 || file_at == 0 {
        return emu.write_return_val(0);
    }
    let raw = emu.state.read_space(emu.state.ram_space(), system_at, 16)?;
    let field = |i: usize| u16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]]) as i64;
    let (year, month, day) = (field(0), field(1), field(3));
    let (hour, minute, second, milli) = (field(4), field(5), field(6), field(7));
    let valid = (1601..=30827).contains(&year)
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && hour < 24
        && minute < 60
        && second < 60
        && milli < 1000;
    if !valid {
        emu.win_last_error = 87; // ERROR_INVALID_PARAMETER
        return emu.write_return_val(0);
    }
    let days = days_from_civil(year, month, day) + (FILETIME_UNIX_OFFSET_SECONDS / 86_400) as i64;
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second;
    let file_time = (seconds as u64) * 10_000_000 + (milli as u64) * 10_000;
    emu.hle_write(file_at, &file_time.to_le_bytes())?;
    emu.write_return_val(1)
}

/// Days from 1970-01-01 to a proleptic Gregorian date (Hinnant's algorithm).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The callee-saved state of the x64 ABI, in `_JUMP_BUFFER` order.
///
/// `Frame` sits at 0 and `Rip` at 80, `MxCsr` at 88 and `Xmm6`..`Xmm15` from
/// 96, sixteen bytes each: 256 in all, the size of mingw's `jmp_buf`. Both
/// halves of the buffer are written and read here, so only self-consistency
/// is strictly required -- the real layout is kept so a debugger reading the
/// buffer sees what it expects.
const JMP_GP_SLOTS: [(u64, &str); 8] = [
    (8, "RBX"),
    (24, "RBP"),
    (32, "RSI"),
    (40, "RDI"),
    (48, "R12"),
    (56, "R13"),
    (64, "R14"),
    (72, "R15"),
];
const JMP_RSP: u64 = 16;
const JMP_RIP: u64 = 80;
const JMP_MXCSR: u64 = 88;
const JMP_XMM_BASE: u64 = 96;

/// `setjmp(buf)`: the stub was entered by a `call`, so `[RSP]` is where
/// `setjmp` returns to and `RSP + 8` is the stack pointer after it does.
fn handle_setjmp(emu: &mut Emulator) -> Result<()> {
    let buf = emu.read_arg(0)?;
    if emu.arch.pointer_size != 8 || buf == 0 {
        // The 32-bit buffer is laid out differently and not written here;
        // saying so beats a zero that pretends to have saved something.
        emu.metrics.note_hle_miss("setjmp (32-bit or null buffer)");
        return emu.write_return_val(0);
    }
    let space = emu.state.ram_space();
    let sp = emu.read_register_u64("RSP")?;
    let rip = u64::from_le_bytes(emu.state.read_space(space, sp, 8)?[..8].try_into()?);

    let mut bytes = vec![0u8; 256];
    let mut put = |at: u64, value: u64| {
        bytes[at as usize..at as usize + 8].copy_from_slice(&value.to_le_bytes());
    };
    put(0, sp + 8); // Frame
    for (at, register) in JMP_GP_SLOTS {
        put(at, emu.read_register_u64(register)?);
    }
    put(JMP_RSP, sp + 8);
    put(JMP_RIP, rip);
    let mxcsr = emu.read_register_u64("MXCSR").unwrap_or(0x1F80) as u32;
    bytes[JMP_MXCSR as usize..JMP_MXCSR as usize + 4].copy_from_slice(&mxcsr.to_le_bytes());
    for n in 0..10u64 {
        let at = (JMP_XMM_BASE + n * 16) as usize;
        let low = emu.read_register_u64(&format!("XMM{}_Qa", n + 6))?;
        let high = emu.read_register_u64(&format!("XMM{}_Qb", n + 6))?;
        bytes[at..at + 8].copy_from_slice(&low.to_le_bytes());
        bytes[at + 8..at + 16].copy_from_slice(&high.to_le_bytes());
    }
    emu.hle_write(buf, &bytes)?;
    emu.write_return_val(0)
}

/// `longjmp(buf, value)`: restore what `setjmp` saved and return from that
/// `setjmp` again, with `value` -- or 1, since a `setjmp` that returns zero
/// means "first time" and C forbids `longjmp` from saying that.
fn handle_longjmp(emu: &mut Emulator) -> Result<HleResult> {
    let buf = emu.read_arg(0)?;
    let value = emu.read_arg(1)? as u32;
    if emu.arch.pointer_size != 8 || buf == 0 {
        emu.metrics.note_hle_miss("longjmp (32-bit or null buffer)");
        anyhow::bail!("longjmp through an unsupported jump buffer at 0x{buf:x}");
    }
    let space = emu.state.ram_space();
    let bytes = emu.state.read_space(space, buf, 256)?;
    let get = |at: u64| -> Result<u64> {
        let off = at as usize;
        let slice = bytes
            .get(off..off + 8)
            .ok_or_else(|| anyhow::anyhow!("longjmp buffer truncated"))?;
        Ok(u64::from_le_bytes(slice.try_into()?))
    };

    for (at, register) in JMP_GP_SLOTS {
        emu.write_register_u64(register, get(at)?)?;
    }
    emu.write_register_u64("RSP", get(JMP_RSP)?)?;
    let mxcsr = u32::from_le_bytes(bytes[88..92].try_into()?) as u64;
    let _ = emu.write_register_u64("MXCSR", mxcsr);
    for n in 0..10u64 {
        let at = JMP_XMM_BASE + n * 16;
        emu.write_register_u64(&format!("XMM{}_Qa", n + 6), get(at)?)?;
        emu.write_register_u64(&format!("XMM{}_Qb", n + 6), get(at + 8)?)?;
    }
    emu.write_return_val(if value == 0 { 1 } else { value as u64 })?;
    // No `simulate_return`: the stack pointer was just restored to the one
    // `setjmp`'s caller had, and control goes straight to where `setjmp`
    // returned the first time.
    Ok(HleResult::JumpTo(get(JMP_RIP)?))
}

fn read_c_bytes(emu: &mut Emulator, at: u64) -> Vec<u8> {
    let space = emu.state.ram_space();
    let mut bytes = Vec::new();
    let mut cursor = at;
    while at != 0 && bytes.len() < 0x10_0000 {
        match emu.state.read_space(space, cursor, 1) {
            Ok(b) if !b.is_empty() && b[0] != 0 => bytes.push(b[0]),
            _ => break,
        }
        cursor += 1;
    }
    bytes
}

/// `strpbrk(s, accept)` -- the first byte of `s` that is in `accept`.
/// Lua's number parser asks it for `"nN"` to refuse "inf" and "nan"; answered
/// with null it believed every string had one.
fn handle_strpbrk(emu: &mut Emulator) -> Result<()> {
    let s = emu.read_arg(0)?;
    let accept_at = emu.read_arg(1)?;
    let text = read_c_bytes(emu, s);
    let accept = read_c_bytes(emu, accept_at);
    match text.iter().position(|b| accept.contains(b)) {
        Some(at) => emu.write_return_val(s + at as u64),
        None => emu.write_return_val(0),
    }
}

/// `strspn(s, set)` -- the length of the prefix made of bytes in `set` --
/// and, with `inside` false, `strcspn`: the prefix made of bytes *not* in it.
fn handle_strspn(emu: &mut Emulator, inside: bool) -> Result<()> {
    let s = emu.read_arg(0)?;
    let set_at = emu.read_arg(1)?;
    let text = read_c_bytes(emu, s);
    let set = read_c_bytes(emu, set_at);
    let length = text
        .iter()
        .position(|b| set.contains(b) != inside)
        .unwrap_or(text.len());
    emu.write_return_val(length as u64)
}

/// A character class in the C locale, which is the only one this process
/// has: nothing here calls `setlocale`.
///
/// The argument is an `int` that is either `EOF` (-1) or an `unsigned char`
/// value; anything outside that range is in no class. The answer is non-zero
/// for "yes", and the value does not matter -- the UCRT returns the class
/// bit, callers only test it.
fn handle_ctype(emu: &mut Emulator, name: &str) -> Result<()> {
    let value = emu.read_arg(0)? as i32;
    let Ok(byte) = u8::try_from(value) else {
        return emu.write_return_val(0);
    };
    let c = byte as char;
    let yes = match name {
        "isalpha" => c.is_ascii_alphabetic(),
        "isdigit" => c.is_ascii_digit(),
        // C's isspace includes vertical tab (0x0B); Rust's is_ascii_whitespace
        // does not, so it is spelled out.
        "isspace" => matches!(byte, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r'),
        "isalnum" => c.is_ascii_alphanumeric(),
        "isxdigit" => c.is_ascii_hexdigit(),
        "isupper" => c.is_ascii_uppercase(),
        "islower" => c.is_ascii_lowercase(),
        "ispunct" => c.is_ascii_punctuation(),
        "iscntrl" => c.is_ascii_control(),
        "isprint" => (0x20..=0x7E).contains(&byte),
        "isgraph" => c.is_ascii_graphic(),
        "isblank" => matches!(byte, b' ' | b'\t'),
        // `_isctype(c, mask)`: the UCRT's bit layout.
        _ => {
            let mask = emu.read_arg(1)? as u32;
            let mut bits = 0u32;
            if c.is_ascii_uppercase() {
                bits |= 0x1;
            }
            if c.is_ascii_lowercase() {
                bits |= 0x2;
            }
            if c.is_ascii_digit() {
                bits |= 0x4;
            }
            if matches!(byte, b' ' | b'\t' | b'\n' | 0x0B | 0x0C | b'\r') {
                bits |= 0x8;
            }
            if c.is_ascii_punctuation() {
                bits |= 0x10;
            }
            if c.is_ascii_control() {
                bits |= 0x20;
            }
            if byte == b' ' {
                bits |= 0x40;
            }
            if c.is_ascii_hexdigit() {
                bits |= 0x80;
            }
            if c.is_ascii_alphabetic() {
                bits |= 0x100;
            }
            bits & mask != 0
        }
    };
    emu.write_return_val(u64::from(yes))
}

/// `toupper`/`tolower`: ASCII letters change, everything else -- `EOF`
/// included -- comes back as it went in.
fn handle_case(emu: &mut Emulator, name: &str) -> Result<()> {
    let value = emu.read_arg(0)? as i32;
    let converted = match u8::try_from(value) {
        Ok(byte) if name.ends_with("upper") => byte.to_ascii_uppercase() as i32,
        Ok(byte) => byte.to_ascii_lowercase() as i32,
        Err(_) => value,
    };
    emu.write_return_val(converted as i64 as u64)
}

#[cfg(test)]
mod heap_realloc_tests {
    use super::*;
    use crate::os::LinuxEnv;
    use crate::pcode::state::MachineState;

    /// A real emulator (a SysV x86-64 one; `HeapReAlloc`'s arguments are read
    /// through its calling convention: rdi, rsi, rdx, rcx).
    pub(super) fn emulator() -> Emulator {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures/x64_static_printf_malloc.elf");
        let binary = fission_loader::loader::LoadedBinary::from_file(&path).expect("load ELF");
        let mut state = MachineState::new();
        crate::os::linux::loader::load_elf(&mut state, &binary).expect("load_elf");
        let load_spec = binary.load_spec().expect("load spec").clone();
        let sleigh =
            fission_sleigh::runtime::RuntimeSleighFrontend::new_candidate_frontends_for_load_spec(
                &load_spec,
            )
            .expect("sleigh frontends")
            .into_iter()
            .next()
            .expect("a sleigh frontend");
        let arch = crate::arch::ArchInfo::from_language_id(
            load_spec.pair.language_id.as_str(),
            Some(&binary),
        )
        .expect("arch");
        Emulator::new(state, binary, sleigh, arch, Box::new(LinuxEnv::new())).expect("emulator")
    }

    fn call_realloc(emu: &mut Emulator, env: &WindowsEnv, flags: u64, ptr: u64, bytes: u64) -> u64 {
        emu.write_register_u64("rdi", 0).unwrap();
        emu.write_register_u64("rsi", flags).unwrap();
        emu.write_register_u64("rdx", ptr).unwrap();
        emu.write_register_u64("rcx", bytes).unwrap();
        handle_heap_realloc(emu, env).expect("HeapReAlloc");
        emu.read_register_u64("rax").unwrap()
    }

    #[test]
    fn heap_realloc_carries_the_old_contents_into_a_mapped_block() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        let old = heap_alloc_mapped(&mut emu, &env, 16);
        let ram = emu.state.ram_space();
        let payload: Vec<u8> = (1..=16).collect();
        emu.state.write_ram_unwatched(old, &payload).unwrap();

        let new = call_realloc(&mut emu, &env, 0, old, 4096);
        assert_ne!(new, 0);
        assert_ne!(new, old, "a larger request moves the block");
        assert_eq!(emu.state.read_space(ram, new, 16).unwrap(), payload);
        // The whole new block is mapped, not just where the allocation began.
        assert!(emu.state.page_map.is_mapped(new + 4095));
        assert!(!env.heap.lock().unwrap().allocations.contains_key(&old));
    }

    #[test]
    fn heap_realloc_to_a_smaller_size_keeps_what_fits_and_rejects_a_foreign_pointer() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        let old = heap_alloc_mapped(&mut emu, &env, 32);
        let ram = emu.state.ram_space();
        let payload: Vec<u8> = (0..32).collect();
        emu.state.write_ram_unwatched(old, &payload).unwrap();

        let new = call_realloc(&mut emu, &env, 0, old, 8);
        assert_eq!(emu.state.read_space(ram, new, 8).unwrap(), payload[..8]);

        // A pointer the heap never returned is NULL, not a fresh allocation.
        assert_eq!(call_realloc(&mut emu, &env, 0, 0xdead_0000, 8), 0);
    }
}

/// Sizes the guest chooses must not become host allocations of that size.
#[cfg(test)]
mod guest_size_tests {
    use super::heap_realloc_tests::emulator;
    use super::*;

    fn set_args(emu: &mut Emulator, args: [u64; 4]) {
        for (reg, value) in ["rdi", "rsi", "rdx", "rcx"].into_iter().zip(args) {
            emu.write_register_u64(reg, value).unwrap();
        }
    }

    /// `HeapAlloc(heap, HEAP_ZERO_MEMORY, (SIZE_T)-1)` is NULL. The zeroing
    /// built a host buffer of the requested size before looking at whether
    /// the allocation had succeeded.
    #[test]
    fn heap_alloc_of_an_impossible_size_with_zeroing_is_null() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        set_args(&mut emu, [0, 8, u64::MAX, 0]);
        handle_heap_alloc(&mut emu, &env).expect("HeapAlloc");
        assert_eq!(emu.read_register_u64("rax").unwrap(), 0);

        // Positive control: an ordinary zeroed allocation is mapped and zero,
        // even where the heap's pages held something before.
        set_args(&mut emu, [0, 8, 0x3000, 0]);
        handle_heap_alloc(&mut emu, &env).expect("HeapAlloc");
        let block = emu.read_register_u64("rax").unwrap();
        assert_ne!(block, 0);
        let ram = emu.state.ram_space();
        assert_eq!(
            emu.state.read_space(ram, block, 0x3000).unwrap(),
            vec![0u8; 0x3000]
        );
    }

    fn virtual_alloc(emu: &mut Emulator, address: u64, size: u64) -> u64 {
        const MEM_COMMIT_RESERVE: u64 = 0x3000;
        const PAGE_READWRITE: u64 = 4;
        set_args(emu, [address, size, MEM_COMMIT_RESERVE, PAGE_READWRITE]);
        handle_virtual_alloc(emu).expect("VirtualAlloc");
        emu.read_register_u64("rax").unwrap()
    }

    /// Pages `VirtualAlloc` brings into being are zero for the whole region,
    /// and pages that were already committed keep their contents. It wrote
    /// zeros over the first megabyte either way: stale bytes past it in a
    /// region that reuses freed addresses, and a wiped megabyte when a
    /// program committed memory it was already using.
    #[test]
    fn virtual_alloc_zeroes_new_pages_and_keeps_committed_ones() {
        let mut emu = emulator();
        const LEN: u64 = 0x30_0000;
        let base = virtual_alloc(&mut emu, 0, LEN);
        assert_ne!(base, 0);
        let ram = emu.state.ram_space();
        let far = base + 0x28_0000;
        emu.state.write_ram_unwatched(base, b"near").unwrap();
        emu.state.write_ram_unwatched(far, b"far!").unwrap();

        // Committing what is committed changes nothing.
        assert_eq!(virtual_alloc(&mut emu, base, LEN), base);
        assert_eq!(emu.state.read_space(ram, base, 4).unwrap(), b"near");
        assert_eq!(emu.state.read_space(ram, far, 4).unwrap(), b"far!");

        // Released and allocated again, the same addresses are fresh.
        emu.state.page_map.unmap_region(base, LEN);
        assert_eq!(virtual_alloc(&mut emu, base, LEN), base);
        assert_eq!(emu.state.read_space(ram, base, 4).unwrap(), [0u8; 4]);
        assert_eq!(emu.state.read_space(ram, far, 4).unwrap(), [0u8; 4]);
    }

    /// `WriteConsoleW` doubled the character count unchecked, and both
    /// console writes read a buffer of whatever length the guest named.
    #[test]
    fn a_console_write_of_an_impossible_length_fails_in_the_guest() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        let text = heap_alloc_mapped(&mut emu, &env, 16);
        let written = heap_alloc_mapped(&mut emu, &env, 8);
        let ram = emu.state.ram_space();
        emu.state.write_ram_unwatched(text, b"h\0i\0").unwrap();

        for count in [u64::MAX, 0x8000_0000, 0x7FFF_FFFF] {
            set_args(&mut emu, [0, text, count, written]);
            handle_write_console_w(&mut emu).expect("WriteConsoleW");
            assert_eq!(emu.read_register_u64("rax").unwrap(), 0, "FALSE");
            assert_eq!(emu.win_last_error, 998, "ERROR_NOACCESS");
            set_args(&mut emu, [0, text, count, written]);
            handle_write_console_a(&mut emu).expect("WriteConsoleA");
            assert_eq!(emu.read_register_u64("rax").unwrap(), 0, "FALSE");
        }
        assert!(emu.vfs.files[&1].content.is_empty(), "nothing was written");

        // Positive control: a real write succeeds and reports its length.
        // The count is a DWORD, so whatever the upper half of the register
        // holds is not part of it -- doubled unchecked, `1 << 63` overflowed.
        set_args(&mut emu, [0, text, (1 << 63) | 2, written]);
        handle_write_console_w(&mut emu).expect("WriteConsoleW");
        assert_eq!(emu.read_register_u64("rax").unwrap(), 1);
        assert_eq!(emu.state.read_space(ram, written, 4).unwrap(), [2, 0, 0, 0]);
        assert_eq!(emu.vfs.files[&1].content.as_slice(), b"hi");
    }
}

#[cfg(test)]
mod module_file_name_tests {
    use super::module_file_name_reply;

    #[test]
    fn a_zero_sized_buffer_gets_nothing_and_does_not_wrap() {
        assert_eq!(module_file_name_reply("C:\\a.exe", 0), (Vec::new(), 0));
    }

    #[test]
    fn a_fitting_buffer_gets_the_path_and_its_length() {
        let (bytes, ret) = module_file_name_reply("C:\\a.exe", 64);
        assert_eq!(bytes, b"C:\\a.exe\0");
        assert_eq!(ret, 8);
    }

    #[test]
    fn a_small_buffer_gets_a_truncated_nul_terminated_path_and_size() {
        let (bytes, ret) = module_file_name_reply("C:\\a.exe", 4);
        assert_eq!(bytes, b"C:\\\0");
        assert_eq!(ret, 4);
    }
}

/// The Win32 HLE answers in the guest's own ABI: string lengths are `int`s,
/// structures and scalars have their 32-bit sizes on a 32-bit guest.
#[cfg(test)]
mod win32_abi_tests {
    use super::heap_realloc_tests::emulator;
    use super::*;
    use crate::arch::ArchInfo;

    const RAM_BASE: u64 = 0x3000_0000;

    /// A mapped page of guest memory, filled with `0xEE` so a write shows.
    fn scratch(emu: &mut Emulator, at: u64) -> u64 {
        use crate::pcode::page_map::prot;
        emu.state.page_map.map_region(at, 0x1000, prot::RW, true);
        emu.state.write_ram_unwatched(at, &[0xEE; 0x1000]).unwrap();
        at
    }

    fn put(emu: &mut Emulator, at: u64, bytes: &[u8]) {
        emu.state.write_ram_unwatched(at, bytes).unwrap();
    }

    fn get(emu: &mut Emulator, at: u64, len: usize) -> Vec<u8> {
        let ram = emu.state.ram_space();
        emu.state.read_space(ram, at, len).unwrap()
    }

    /// SysV-register arguments, the harness emulator's convention.
    fn args64(emu: &mut Emulator, args: &[u64]) {
        for (reg, value) in ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
            .into_iter()
            .zip(args)
        {
            emu.write_register_u64(reg, *value).unwrap();
        }
    }

    /// Make the guest a 32-bit Windows one and place `args` on its stack
    /// the way `stdcall` passes them, above a return address.
    fn as_win32(emu: &mut Emulator, args: &[u32]) {
        emu.arch = ArchInfo::x86_32_win();
        let stack = scratch(emu, RAM_BASE + 0x8000);
        let sp = stack + 0x800;
        emu.write_register_u64("ESP", sp).unwrap();
        let mut frame = 0xDEAD_u32.to_le_bytes().to_vec();
        for value in args {
            frame.extend_from_slice(&value.to_le_bytes());
        }
        put(emu, sp, &frame);
    }

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    /// `MultiByteToWideChar(..., -1, ...)` means "NUL-terminated". The
    /// length is an `int` in a register whose upper half the caller does not
    /// set (`mov r9d, -1` leaves `0x00000000FFFFFFFF`), so reading it as a
    /// 64-bit number made -1 four billion: a read of that many bytes.
    #[test]
    fn multi_byte_to_wide_char_reads_its_lengths_as_ints() {
        let mut emu = emulator();
        let buf = scratch(&mut emu, RAM_BASE);
        put(&mut emu, buf, b"hi\0XYZ");
        let out = buf + 0x100;
        // (codepage, flags, src, -1, dst, 0): the size needed, NUL included.
        args64(&mut emu, &[65001, 0, buf, 0xFFFF_FFFF, out, 0]);
        handle_multi_byte_to_wide_char(&mut emu).expect("MultiByteToWideChar");
        assert_eq!(emu.read_register_u64("rax").unwrap(), 3);
        // And with room, the string and its NUL.
        args64(
            &mut emu,
            &[65001, 0, buf, 0xFFFF_FFFF, out, 0xFFFF_FFFF_0000_0010],
        );
        handle_multi_byte_to_wide_char(&mut emu).expect("MultiByteToWideChar");
        assert_eq!(emu.read_register_u64("rax").unwrap(), 3);
        assert_eq!(get(&mut emu, out, 6), wide("hi\0"));

        // An explicit length is exactly that many bytes, and no NUL is
        // added that the input did not have.
        let out2 = buf + 0x200;
        args64(&mut emu, &[65001, 0, buf, 2, out2, 16]);
        handle_multi_byte_to_wide_char(&mut emu).expect("MultiByteToWideChar");
        assert_eq!(emu.read_register_u64("rax").unwrap(), 2);
        assert_eq!(get(&mut emu, out2, 6), [b'h', 0, b'i', 0, 0xEE, 0xEE]);

        // A buffer too small is an error, not a truncation.
        args64(&mut emu, &[65001, 0, buf, 0xFFFF_FFFF, out2, 1]);
        handle_multi_byte_to_wide_char(&mut emu).expect("MultiByteToWideChar");
        assert_eq!(emu.read_register_u64("rax").unwrap(), 0);
        assert_eq!(emu.win_last_error, 122, "ERROR_INSUFFICIENT_BUFFER");
    }

    /// `WideCharToMultiByte`'s `cchWideChar` was ignored: the input was read
    /// to its first NUL whatever the caller said its length was.
    #[test]
    fn wide_char_to_multi_byte_converts_the_length_it_is_given() {
        let mut emu = emulator();
        let buf = scratch(&mut emu, RAM_BASE);
        let mut text = wide("hiXY");
        text.extend_from_slice(&[0, 0]);
        put(&mut emu, buf, &text);
        let out = buf + 0x100;
        args64(&mut emu, &[65001, 0, buf, 2, out, 16]);
        handle_wide_char_to_multi_byte(&mut emu).expect("WideCharToMultiByte");
        assert_eq!(emu.read_register_u64("rax").unwrap(), 2);
        assert_eq!(get(&mut emu, out, 3), [b'h', b'i', 0xEE]);

        // Positive control: -1 (as an int) is "to the NUL, NUL included".
        args64(&mut emu, &[65001, 0, buf, 0xFFFF_FFFF, out, 16]);
        handle_wide_char_to_multi_byte(&mut emu).expect("WideCharToMultiByte");
        assert_eq!(emu.read_register_u64("rax").unwrap(), 5);
        assert_eq!(get(&mut emu, out, 5), b"hiXY\0");
    }

    /// The CRT's `realloc` copied the *new* size out of the old block, so a
    /// grown block came back holding whatever was allocated after the old
    /// one -- another allocation's data.
    #[test]
    fn crt_realloc_copies_only_the_old_block() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        let malloc = |emu: &mut Emulator, size: u64| {
            args64(emu, &[size]);
            env.dispatch_hle(emu, "malloc").expect("malloc");
            emu.read_register_u64("rax").unwrap()
        };
        let a = malloc(&mut emu, 16);
        let b = malloc(&mut emu, 16);
        put(&mut emu, a, &[0xAA; 16]);
        put(&mut emu, b, &[0xBB; 16]);
        args64(&mut emu, &[a, 64]);
        env.dispatch_hle(&mut emu, "realloc").expect("realloc");
        let c = emu.read_register_u64("rax").unwrap();
        assert_ne!(c, 0);
        assert_eq!(get(&mut emu, c, 16), [0xAA; 16], "the old contents");
        assert!(
            !get(&mut emu, c + 16, 48).contains(&0xBB),
            "nothing of the next allocation"
        );
    }

    /// A 32-bit guest's `time32_t`, `CONDITION_VARIABLE`, `STARTUPINFOW` and
    /// `SYSTEM_INFO` are 4, 4, 68 and 36 bytes. Each was written at its
    /// 64-bit size, over whatever the guest kept after it.
    #[test]
    fn a_32_bit_guest_gets_32_bit_sizes() {
        let env = WindowsEnv::new();
        let check = |name: &str, size: usize| {
            let mut emu = emulator();
            let buf = scratch(&mut emu, RAM_BASE);
            as_win32(&mut emu, &[buf as u32]);
            match name {
                "GetStartupInfoW" => handle_get_startup_info_w(&mut emu).unwrap(),
                "GetStartupInfoA" => handle_get_startup_info_a(&mut emu).unwrap(),
                "GetSystemInfo" => handle_get_system_info(&mut emu).unwrap(),
                _ => {
                    env.dispatch_hle(&mut emu, name).expect(name);
                }
            }
            let bytes = get(&mut emu, buf, size + 4);
            assert_eq!(
                &bytes[size..],
                [0xEE; 4],
                "{name}: nothing past {size} bytes"
            );
            assert_ne!(&bytes[..size], &[0xEE; 4096][..size], "{name}: written");
            bytes
        };
        check("_time32", 4);
        check("time", 4);
        check("InitializeConditionVariable", 4);
        let startup = check("GetStartupInfoW", 68);
        assert_eq!(&startup[..4], 68u32.to_le_bytes(), "cb");
        check("GetStartupInfoA", 68);
        let info = check("GetSystemInfo", 36);
        assert_eq!(&info[..2], [0, 0], "PROCESSOR_ARCHITECTURE_INTEL");
        assert_eq!(&info[4..8], 0x1000u32.to_le_bytes(), "dwPageSize");
        assert_eq!(&info[20..24], 1u32.to_le_bytes(), "dwNumberOfProcessors");
        assert_eq!(
            &info[28..32],
            0x1_0000u32.to_le_bytes(),
            "dwAllocationGranularity"
        );
    }

    /// And a 64-bit guest keeps its 64-bit sizes -- including
    /// `STARTUPINFOA`, which was written at its 32-bit 68 bytes there.
    #[test]
    fn a_64_bit_guest_keeps_64_bit_sizes() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        let buf = scratch(&mut emu, RAM_BASE);
        for (name, size) in [
            ("_time64", 8usize),
            ("time", 8),
            ("_time32", 4),
            ("InitializeConditionVariable", 8),
            ("GetStartupInfoA", 104),
            ("GetStartupInfoW", 104),
            ("GetSystemInfo", 48),
        ] {
            put(&mut emu, buf, &[0xEE; 0x200]);
            args64(&mut emu, &[buf]);
            env.dispatch_hle(&mut emu, name).expect(name);
            let bytes = get(&mut emu, buf, size + 4);
            assert_eq!(
                &bytes[size..],
                [0xEE; 4],
                "{name}: nothing past {size} bytes"
            );
            assert_ne!(
                &bytes[size - 4..size],
                [0xEE; 4],
                "{name}: written to {size}"
            );
        }
    }

    #[test]
    fn windows_heap_syncs_with_pe_image_info_heap_base() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        let custom_heap = 0x1_4020_0000u64;
        emu.pe_image_info = Some(crate::os::windows::image_info::PeImageInfo {
            image_base: 0x1_4000_0000,
            entry: 0x1_4000_1000,
            start_code: 0x1_4000_1000,
            end_code: 0x1_4000_2000,
            start_data: 0x1_4000_2000,
            end_data: 0x1_4000_3000,
            start_stack: 0x7FFF_FFFF_EFE0,
            stack_limit: 0x7FFF_FF7F_F000,
            peb_addr: crate::os::windows::peb_teb::PEB_ADDR_64,
            teb_addr: crate::os::windows::peb_teb::TEB_ADDR_64,
            module_path: "test.exe".to_string(),
            is_64bit: true,
            heap_base: custom_heap,
        });

        env.dispatch_hle(&mut emu, "GetProcessHeap")
            .expect("GetProcessHeap");
        assert_eq!(emu.read_register_u64("rax").unwrap(), custom_heap);

        let ptr = heap_alloc_mapped(&mut emu, &env, 64);
        assert!(
            ptr >= custom_heap + 0x20000,
            "heap allocation 0x{ptr:x} collided with image_info path region"
        );
        assert!(emu.state.page_map.is_mapped(ptr));
    }
}

#[cfg(test)]
mod concolic_state_tests {
    use super::*;

    /// What a TTD seek relies on for a Windows guest: put the environment back
    /// and the same calls give the same answers. The allocator cursor, the
    /// `_initterm` cursors and the thread table all moved in between.
    #[test]
    fn a_restored_windows_environment_repeats_its_allocations_and_cursors() {
        let env = WindowsEnv::new();
        let saved = env
            .capture_concolic_state()
            .expect("capture")
            .expect("a Windows snapshot");

        let first = env.heap.lock().unwrap().alloc(48);
        let second = env.heap.lock().unwrap().alloc(48);
        assert_ne!(first, second);
        env.initterm.lock().unwrap().push(InitTermCall {
            cursor: 1,
            end: 2,
            caller_return: 3,
            entry_sp: 4,
        });
        env.imports.lock().unwrap().clear();

        env.restore_concolic_state(Some(&*saved)).expect("restore");
        assert_eq!(
            env.heap.lock().unwrap().alloc(48),
            first,
            "a replayed HeapAlloc returned another pointer"
        );
        assert!(
            env.initterm.lock().unwrap().is_empty(),
            "an _initterm cursor from the abandoned future survived"
        );
    }

    /// The byte budget sees what a Windows snapshot holds, and a content
    /// fingerprint tells two heaps apart (an opaque "has state" did not).
    #[test]
    fn a_windows_snapshot_reports_its_size_and_content() {
        let env = WindowsEnv::new();
        let empty = env.capture_concolic_state().unwrap().unwrap();
        for _ in 0..1000 {
            env.heap.lock().unwrap().alloc(48);
        }
        let full = env.capture_concolic_state().unwrap().unwrap();
        assert!(
            env.concolic_state_bytes(&*full) >= env.concolic_state_bytes(&*empty) + 1000 * 32,
            "1000 allocations were not counted"
        );
        assert_ne!(
            env.describe_concolic_state(&*empty),
            env.describe_concolic_state(&*full)
        );
        assert_eq!(
            env.describe_concolic_state(&*full),
            env.describe_concolic_state(&*env.capture_concolic_state().unwrap().unwrap()),
            "the same state fingerprints differently"
        );
    }

    #[test]
    fn another_environments_snapshot_is_refused() {
        let env = WindowsEnv::new();
        let foreign: std::sync::Arc<dyn std::any::Any + Send + Sync> = std::sync::Arc::new(0u32);
        assert!(env.restore_concolic_state(Some(&*foreign)).is_err());
        assert!(env.restore_concolic_state(None).is_err());
    }
}

#[cfg(test)]
mod get_context_tests {
    use super::heap_realloc_tests::emulator;
    use super::*;

    const BUF: u64 = 0x2000_0000;

    fn call(emu: &mut Emulator, env: &WindowsEnv, name: &str, handle: u64, ctx: u64) -> u64 {
        emu.write_register_u64("rdi", handle).unwrap();
        emu.write_register_u64("rsi", ctx).unwrap();
        env.dispatch_hle(emu, name).expect(name);
        emu.read_register_u64("rax").unwrap()
    }

    fn context_with_flags(emu: &mut Emulator, flags: u32) {
        emu.state.page_map.map_region(
            BUF,
            0x1000,
            crate::pcode::page_map::prot::RW | crate::pcode::page_map::prot::ANON,
            true,
        );
        let ram = emu.state.ram_space();
        emu.state.write_space(ram, BUF, &[0xAA; 0x100]).unwrap();
        emu.state
            .write_space(ram, BUF + 0x30, &flags.to_le_bytes())
            .unwrap();
    }

    #[test]
    fn debug_registers_are_zero_and_the_rest_is_untouched() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        context_with_flags(&mut emu, 0x0010_0010);
        assert_eq!(call(&mut emu, &env, "NtGetContextThread", !1u64, BUF), 0);
        let ram = emu.state.ram_space();
        assert_eq!(
            emu.state.read_space(ram, BUF + 0x48, 48).unwrap(),
            vec![0u8; 48]
        );
        assert_eq!(
            emu.state.read_space(ram, BUF + 0x40, 8).unwrap(),
            vec![0xAA; 8]
        );
        assert_eq!(
            emu.state.read_space(ram, BUF + 0x78, 8).unwrap(),
            vec![0xAA; 8]
        );
    }

    #[test]
    fn get_thread_context_returns_a_bool() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        context_with_flags(&mut emu, 0x0010_0010);
        assert_eq!(call(&mut emu, &env, "GetThreadContext", !1u64, BUF), 1);
    }

    #[test]
    fn other_parts_and_other_threads_are_counted_misses() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        context_with_flags(&mut emu, 0x0010_001F);
        let before = emu.metrics.hle_miss_total();
        assert_eq!(
            call(&mut emu, &env, "NtGetContextThread", !1u64, BUF),
            0xC000_0002
        );
        assert_eq!(call(&mut emu, &env, "GetThreadContext", !1u64, BUF), 0);
        context_with_flags(&mut emu, 0x0010_0010);
        assert_eq!(
            call(&mut emu, &env, "NtGetContextThread", 0x7777, BUF),
            0xC000_0002
        );
        assert_eq!(emu.metrics.hle_miss_total(), before + 3);
    }

    /// A `CONTEXT` pointer at the top of the address space is a fault: the
    /// offset added to it does not panic or wrap into low memory.
    #[test]
    fn a_context_at_the_top_of_the_address_space_is_an_access_violation() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        for ctx in [u64::MAX, u64::MAX - 0x30, u64::MAX - 0x50] {
            assert_eq!(
                call(&mut emu, &env, "NtGetContextThread", !1u64, ctx),
                0xC000_0005,
                "{ctx:#x}"
            );
        }
    }

    /// `GetThreadContext` on a `CONTEXT` it cannot read leaves
    /// `ERROR_NOACCESS`; a request it does not answer leaves
    /// `ERROR_CALL_NOT_IMPLEMENTED`.
    #[test]
    fn get_thread_context_sets_the_last_error_for_its_failure() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        assert_eq!(
            call(&mut emu, &env, "GetThreadContext", !1u64, 0x7000_0000),
            0
        );
        assert_eq!(emu.win_last_error, 998);
        assert_eq!(call(&mut emu, &env, "GetThreadContext", !1u64, u64::MAX), 0);
        assert_eq!(emu.win_last_error, 998);
        context_with_flags(&mut emu, 0x0010_001F);
        assert_eq!(call(&mut emu, &env, "GetThreadContext", !1u64, BUF), 0);
        assert_eq!(emu.win_last_error, 120);
    }

    #[test]
    fn a_32_bit_guests_pseudo_handle_is_the_current_thread() {
        let mut emu = emulator();
        let env = WindowsEnv::new();
        // A 32-bit guest: CONTEXT_i386 | CONTEXT_DEBUG_REGISTERS at offset 0,
        // and GetCurrentThread() is 0xFFFF_FFFE, not !1u64.
        emu.arch.pointer_size = 4;
        context_with_flags(&mut emu, 0);
        let ram = emu.state.ram_space();
        emu.state
            .write_space(ram, BUF, &0x0001_0010u32.to_le_bytes())
            .unwrap();
        assert_eq!(
            call(&mut emu, &env, "NtGetContextThread", 0xFFFF_FFFE, BUF),
            0
        );
        assert_eq!(
            emu.state.read_space(ram, BUF + 4, 24).unwrap(),
            vec![0u8; 24]
        );
        assert_eq!(
            emu.state.read_space(ram, BUF + 28, 4).unwrap(),
            vec![0xAA; 4]
        );
    }
}

/// The guest-facing half of `NtQueryInformationProcess`: argument handling,
/// the length check and the `ReturnLength` write.
#[cfg(test)]
mod nt_query_tests {
    use super::heap_realloc_tests::emulator;
    use super::*;
    use crate::pcode::page_map::prot;

    const BUFFER: u64 = 0x5000_0000;
    const RETURN_LENGTH: u64 = 0x5000_0100;

    fn call(emu: &mut Emulator, class: u64, buffer: u64, length: u64, return_length: u64) -> u32 {
        for (reg, value) in ["rdi", "rsi", "rdx", "rcx", "r8"].into_iter().zip([
            !0u64,
            class,
            buffer,
            length,
            return_length,
        ]) {
            emu.write_register_u64(reg, value).unwrap();
        }
        crate::os::windows::nt_info::handle_query_information_process(emu, 1000).unwrap();
        emu.read_register_u64("rax").unwrap() as u32
    }

    fn mapped() -> Emulator {
        let mut emu = emulator();
        emu.state
            .page_map
            .map_region(BUFFER, 0x1000, prot::RW | prot::ANON, true);
        emu
    }

    #[test]
    fn debug_flags_are_written_with_the_length() {
        let mut emu = mapped();
        let ram = emu.state.ram_space();
        let status = call(&mut emu, 31, BUFFER, 4, RETURN_LENGTH);
        assert_eq!(status, 0);
        assert_eq!(emu.state.read_space(ram, BUFFER, 4).unwrap(), [1, 0, 0, 0]);
        assert_eq!(
            emu.state.read_space(ram, RETURN_LENGTH, 4).unwrap(),
            [4, 0, 0, 0]
        );
    }

    #[test]
    fn a_short_buffer_gets_the_length_mismatch_and_is_left_alone() {
        let mut emu = mapped();
        let ram = emu.state.ram_space();
        emu.state.write_ram_unwatched(BUFFER, &[0xAA; 8]).unwrap();
        let status = call(&mut emu, 7, BUFFER, 4, RETURN_LENGTH);
        assert_eq!(status, 0xC000_0004);
        assert_eq!(emu.state.read_space(ram, BUFFER, 8).unwrap(), [0xAA; 8]);
        // The needed size: a pointer.
        assert_eq!(
            emu.state.read_space(ram, RETURN_LENGTH, 4).unwrap(),
            [8, 0, 0, 0]
        );
    }

    #[test]
    fn a_missing_debug_object_is_reported_and_its_handle_is_zero() {
        let mut emu = mapped();
        let ram = emu.state.ram_space();
        emu.state.write_ram_unwatched(BUFFER, &[0xAA; 8]).unwrap();
        assert_eq!(call(&mut emu, 30, BUFFER, 8, 0), 0xC000_0353);
        assert_eq!(emu.state.read_space(ram, BUFFER, 8).unwrap(), [0; 8]);
    }

    #[test]
    fn an_unmodelled_class_is_a_counted_miss_not_an_invented_answer() {
        let mut emu = mapped();
        let before = emu.metrics.hle_miss_count("NtQueryInformationProcess");
        assert_eq!(call(&mut emu, 27, BUFFER, 64, 0), 0xC000_0002);
        assert_eq!(
            emu.metrics.hle_miss_count("NtQueryInformationProcess"),
            before + 1
        );
    }
}

#[cfg(test)]
mod module_handle_tests {
    use super::heap_realloc_tests::emulator;
    use super::*;
    use crate::pcode::page_map::prot;

    const BUF: u64 = 0x5000_0000;
    const OUT_PTR: u64 = 0x5000_0400;
    const IMG_BASE: u64 = 0x1_4000_0000;

    fn setup() -> (Emulator, WindowsEnv) {
        let mut emu = emulator();
        emu.state
            .page_map
            .map_region(BUF, 0x1000, prot::RW | prot::ANON, true);
        let env = WindowsEnv::new();
        *env.image.lock().unwrap() = Some((IMG_BASE, 0x4000, true, "sample.exe".to_string()));
        (emu, env)
    }

    fn write_cstr(emu: &mut Emulator, addr: u64, s: &str) {
        let mut bytes = s.as_bytes().to_vec();
        bytes.push(0);
        emu.state.write_ram_unwatched(addr, &bytes).unwrap();
    }

    fn write_wstr(emu: &mut Emulator, addr: u64, s: &str) {
        let mut bytes = Vec::new();
        for unit in s.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes.extend_from_slice(&[0, 0]);
        emu.state.write_ram_unwatched(addr, &bytes).unwrap();
    }

    #[test]
    fn non_ascii_module_names_are_not_found_instead_of_panicking() {
        let (mut emu, env) = setup();
        let ret_reg = emu.arch.cc.return_reg();
        let arg0 = emu.arch.cc.arg_regs()[0];
        // Six UTF-8 bytes: `len() - 4` lands inside the first character.
        for name in ["中文", "中文.exe", "中文.dll"] {
            assert_eq!(resolve_module_handle(&env, Some(name), true), 0, "{name}");
            write_wstr(&mut emu, BUF, name);
            emu.write_register_u64(arg0, BUF).unwrap();
            handle_get_module_handle_w(&mut emu, &env).unwrap();
            assert_eq!(emu.read_register_u64(ret_reg).unwrap(), 0, "{name}");
            assert_eq!(emu.win_last_error, ERROR_MOD_NOT_FOUND, "{name}");
            emu.write_register_u64(arg0, BUF).unwrap();
            handle_load_library_w(&mut emu, &env).unwrap();
            assert_eq!(emu.read_register_u64(ret_reg).unwrap(), 0, "{name}");
            assert_eq!(emu.win_last_error, ERROR_MOD_NOT_FOUND, "{name}");
        }
        // The ASCII suffix rules still apply.
        assert_eq!(
            resolve_module_handle(&env, Some("C:\\dir\\SAMPLE.EXE"), true),
            IMG_BASE
        );
        assert_eq!(resolve_module_handle(&env, Some("sample"), true), IMG_BASE);
    }

    #[test]
    fn addresses_in_the_mapped_tail_of_the_last_page_belong_to_the_image() {
        let env = WindowsEnv::new();
        // The last section ends mid-page; the loader maps the whole page.
        *env.image.lock().unwrap() = Some((IMG_BASE, 0x3123, true, "sample.exe".to_string()));
        assert_eq!(
            resolve_module_from_address(&env, IMG_BASE + 0x3200, true),
            IMG_BASE
        );
        assert_eq!(
            resolve_module_from_address(&env, IMG_BASE + 0x3fff, true),
            IMG_BASE
        );
        assert_eq!(
            resolve_module_from_address(&env, IMG_BASE + 0x4000, true),
            0
        );
        assert_eq!(resolve_module_from_address(&env, IMG_BASE - 1, true), 0);
    }

    #[test]
    fn load_library_and_get_module_handle_return_mapped_bases_or_zero() {
        let (mut emu, env) = setup();
        let ret_reg = emu.arch.cc.return_reg();
        let arg0 = emu.arch.cc.arg_regs()[0];
        let arg1 = emu.arch.cc.arg_regs()[1];
        let arg2 = emu.arch.cc.arg_regs()[2];

        // LoadLibraryA("C:\\Windows\\System32\\KERNEL32.DLL") -> mapped kernel32 base
        write_cstr(&mut emu, BUF, "C:\\Windows\\System32\\KERNEL32.DLL");
        emu.write_register_u64(arg0, BUF).unwrap();
        handle_load_library_a(&mut emu, &env).unwrap();
        assert_eq!(
            emu.read_register_u64(ret_reg).unwrap(),
            crate::os::windows::ldr::module_base("kernel32.dll", true).unwrap()
        );
        assert_eq!(emu.win_last_error, 0);

        // LoadLibraryW("user32.dll") -> mapped user32 base
        write_wstr(&mut emu, BUF, "user32.dll");
        emu.write_register_u64(arg0, BUF).unwrap();
        handle_load_library_w(&mut emu, &env).unwrap();
        assert_eq!(
            emu.read_register_u64(ret_reg).unwrap(),
            crate::os::windows::ldr::module_base("user32.dll", true).unwrap()
        );
        assert_eq!(emu.win_last_error, 0);

        // LoadLibraryW("nonexistent_probe.dll") -> 0 + ERROR_MOD_NOT_FOUND
        write_wstr(&mut emu, BUF, "nonexistent_probe.dll");
        emu.write_register_u64(arg0, BUF).unwrap();
        handle_load_library_w(&mut emu, &env).unwrap();
        assert_eq!(emu.read_register_u64(ret_reg).unwrap(), 0);
        assert_eq!(emu.win_last_error, ERROR_MOD_NOT_FOUND);

        // GetModuleHandleA(NULL) -> image_base; GetModuleHandleW("ntdll") -> ntdll base
        emu.write_register_u64(arg0, 0).unwrap();
        handle_get_module_handle_a(&mut emu, &env).unwrap();
        assert_eq!(emu.read_register_u64(ret_reg).unwrap(), IMG_BASE);
        write_wstr(&mut emu, BUF, "ntdll");
        emu.write_register_u64(arg0, BUF).unwrap();
        handle_get_module_handle_w(&mut emu, &env).unwrap();
        assert_eq!(
            emu.read_register_u64(ret_reg).unwrap(),
            crate::os::windows::ldr::module_base("ntdll.dll", true).unwrap()
        );

        // GetModuleHandleExA(FROM_ADDRESS, IMG_BASE + 0x100, &out) -> TRUE + IMG_BASE
        emu.write_register_u64(arg0, GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS)
            .unwrap();
        emu.write_register_u64(arg1, IMG_BASE + 0x100).unwrap();
        emu.write_register_u64(arg2, OUT_PTR).unwrap();
        handle_get_module_handle_ex(&mut emu, &env, false).unwrap();
        assert_eq!(emu.read_register_u64(ret_reg).unwrap(), 1);
        let ram = emu.state.ram_space();
        let out_bytes = emu.state.read_space(ram, OUT_PTR, 8).unwrap();
        assert_eq!(u64::from_le_bytes(out_bytes.try_into().unwrap()), IMG_BASE);
    }
}

#[cfg(test)]
mod win32_unpack_support_tests {
    use super::heap_realloc_tests::emulator;
    use super::*;
    use crate::pcode::page_map::prot;

    const BUF: u64 = 0x5100_0000;

    fn setup() -> (Emulator, WindowsEnv) {
        let mut emu = emulator();
        emu.state
            .page_map
            .map_region(BUF, 0x2000, prot::RW | prot::ANON, true);
        let env = WindowsEnv::new();
        (emu, env)
    }

    fn call(emu: &mut Emulator, env: &WindowsEnv, api: &str, args: &[u64]) -> u64 {
        for (i, &val) in args.iter().enumerate() {
            let reg = emu.arch.cc.arg_regs()[i];
            emu.write_register_u64(reg, val).unwrap();
        }
        let res = env.dispatch_hle(emu, api).unwrap();
        assert!(matches!(res, HleResult::Continue));
        emu.read_register_u64(emu.arch.cc.return_reg()).unwrap()
    }

    #[test]
    fn version_registry_and_env_var_apis_report_expected_win10_defaults() {
        let (mut emu, env) = setup();
        assert_eq!(call(&mut emu, &env, "GetVersion", &[]), 10 | (19045 << 16));

        // OSVERSIONINFOEXA (cbSize = 156)
        emu.state
            .write_ram_unwatched(BUF, &156u32.to_le_bytes())
            .unwrap();
        assert_eq!(call(&mut emu, &env, "GetVersionExA", &[BUF]), 1);
        let ram = emu.state.ram_space();
        let ver = emu.state.read_space(ram, BUF, 156).unwrap();
        assert_eq!(u32::from_le_bytes(ver[4..8].try_into().unwrap()), 10);
        assert_eq!(u32::from_le_bytes(ver[12..16].try_into().unwrap()), 19045);
        assert_eq!(ver[154], 1); // VER_NT_WORKSTATION

        // RegOpenKeyA clears *phkResult and returns ERROR_FILE_NOT_FOUND (2)
        emu.state
            .write_ram_unwatched(BUF + 0x100, &0xDEAD_BEEFu64.to_le_bytes())
            .unwrap();
        assert_eq!(
            call(
                &mut emu,
                &env,
                "RegOpenKeyA",
                &[0x8000_0002, BUF, BUF + 0x100]
            ),
            2
        );
        let hk = emu.state.read_space(ram, BUF + 0x100, 8).unwrap();
        assert_eq!(u64::from_le_bytes(hk.try_into().unwrap()), 0);
        assert_eq!(call(&mut emu, &env, "RegCloseKey", &[0]), 0);

        // GetEnvironmentVariableA sets ERROR_ENVVAR_NOT_FOUND (203)
        emu.state
            .write_ram_unwatched(BUF, b"MISSING_VAR\0")
            .unwrap();
        assert_eq!(
            call(
                &mut emu,
                &env,
                "GetEnvironmentVariableA",
                &[BUF, BUF + 0x200, 64]
            ),
            0
        );
        assert_eq!(emu.win_last_error, 203);
    }

    #[test]
    fn memory_probe_string_compare_and_system_modules_work() {
        let (mut emu, env) = setup();
        assert_eq!(call(&mut emu, &env, "IsBadReadPtr", &[BUF, 16]), 0);
        assert_eq!(call(&mut emu, &env, "IsBadReadPtr", &[0, 4]), 1);
        assert_eq!(call(&mut emu, &env, "IsBadReadPtr", &[0x6F99_0000, 4]), 1);

        emu.state
            .write_ram_unwatched(BUF, b"NtOsKrNl.ExE\0")
            .unwrap();
        emu.state
            .write_ram_unwatched(BUF + 0x40, b"ntoskrnl.exe\0")
            .unwrap();
        assert_eq!(call(&mut emu, &env, "lstrcmpiA", &[BUF, BUF + 0x40]), 0);

        // NtQuerySystemInformation(SystemModuleInformation = 11)
        let mod_buf = BUF + 0x400;
        let ret_len = BUF + 0x800;
        assert_eq!(
            call(
                &mut emu,
                &env,
                "NtQuerySystemInformation",
                &[11, mod_buf, 0x400, ret_len]
            ),
            0
        );
        let ram = emu.state.ram_space();
        let count = emu.state.read_space(ram, mod_buf, 4).unwrap();
        assert_eq!(u32::from_le_bytes(count.try_into().unwrap()), 1);
        let name = emu.state.read_space(ram, mod_buf + 8 + 40, 33).unwrap();
        assert!(name.starts_with(b"\\SystemRoot\\system32\\ntoskrnl.exe"));

        // Window / directory / case helpers
        assert_eq!(call(&mut emu, &env, "GetForegroundWindow", &[]), 0);
        assert_eq!(call(&mut emu, &env, "FindWindowA", &[BUF, 0]), 0);
        emu.state
            .write_ram_unwatched(BUF + 0x80, b"AbCd\0")
            .unwrap();
        assert_eq!(call(&mut emu, &env, "CharUpperBuffA", &[BUF + 0x80, 4]), 4);
        assert_eq!(emu.state.read_space(ram, BUF + 0x80, 4).unwrap(), b"ABCD");
        assert_eq!(
            call(&mut emu, &env, "GetCurrentDirectoryA", &[64, BUF + 0x90]),
            3
        );
        assert_eq!(emu.state.read_space(ram, BUF + 0x90, 4).unwrap(), b"C:\\\0");
        assert_eq!(
            call(&mut emu, &env, "SetCurrentDirectoryA", &[BUF + 0x90]),
            1
        );
    }

    #[test]
    fn descriptor_table_userops_return_non_vm_values() {
        let (mut emu, env) = setup();
        env.dispatch_userop(&mut emu, "LocalDescriptorTableRegister", &[], 2)
            .unwrap();
        assert_eq!(emu.callother_result, 0);
        env.dispatch_userop(&mut emu, "InterruptDescriptorTableRegister", &[], 8)
            .unwrap();
        assert_eq!(emu.callother_result, 0xFFFF_F800_0000_F000);
        env.dispatch_userop(&mut emu, "GlobalDescriptorTableRegister", &[], 8)
            .unwrap();
        assert_eq!(emu.callother_result, 0xFFFF_F800_0000_E000);
    }

    #[test]
    fn x86_32_seh_dispatch_and_continue_execution_restore_context() {
        let (mut emu, env) = setup();
        // Set up a 32-bit-like TEB + SEH registration record at BUF.
        emu.fs_base = BUF;
        let seh_record = BUF + 0x200;
        let handler_va = 0x0058_1234u32;
        emu.state
            .write_ram_unwatched(emu.fs_base, &(seh_record as u32).to_le_bytes())
            .unwrap();
        emu.state
            .write_ram_unwatched(seh_record, &0xFFFF_FFFFu32.to_le_bytes())
            .unwrap();
        emu.state
            .write_ram_unwatched(seh_record + 4, &handler_va.to_le_bytes())
            .unwrap();
        let saved_esp = (BUF + 0x1000) as u32;
        emu.write_register_u64("ESP", u64::from(saved_esp)).unwrap();
        emu.write_register_u64("EAX", 0x1111_2222).unwrap();

        let target = raise_x86_32_seh_at(&mut emu, &env, STATUS_ILLEGAL_INSTRUCTION, 0x0040_1000)
            .unwrap()
            .expect("handler VA");
        assert_eq!(target, u64::from(handler_va));

        // Verify EXCEPTION_RECORD and handler args were written on stack.
        let ram = emu.state.ram_space();
        let sp = emu.read_register_u64("ESP").unwrap();
        let exc_ptr = u32::from_le_bytes(
            emu.state
                .read_space(ram, sp + 4, 4)
                .unwrap()
                .try_into()
                .unwrap(),
        ) as u64;
        let ctx_ptr = u32::from_le_bytes(
            emu.state
                .read_space(ram, sp + 12, 4)
                .unwrap()
                .try_into()
                .unwrap(),
        ) as u64;
        let code = u32::from_le_bytes(
            emu.state
                .read_space(ram, exc_ptr, 4)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        assert_eq!(code, STATUS_ILLEGAL_INSTRUCTION);

        // Simulate handler patching CONTEXT.Eip and CONTEXT.Eax and returning 0 (ExceptionContinueExecution).
        emu.state
            .write_ram_unwatched(ctx_ptr + 0xB0, &0xAABB_CCDDu32.to_le_bytes())
            .unwrap();
        emu.state
            .write_ram_unwatched(ctx_ptr + 0xB8, &0x0040_1004u32.to_le_bytes())
            .unwrap();
        emu.write_register_u64("EAX", 0).unwrap();
        let ret = handle_seh_return(&mut emu, &env).unwrap();
        assert!(matches!(ret, HleResult::JumpTo(0x0040_1004)));
        assert_eq!(emu.read_register_u64("EAX").unwrap(), 0xAABB_CCDD);
        assert_eq!(emu.read_register_u64("ESP").unwrap(), u64::from(saved_esp));
    }

    const SEH_RECORDS: u64 = BUF + 0x200;

    /// A TEB at `BUF` whose chain is `handlers`, in order, and a stack
    /// pointer to raise on.
    fn seh_chain(emu: &mut Emulator, handlers: &[u32]) {
        emu.fs_base = BUF;
        emu.state
            .write_ram_unwatched(BUF, &(SEH_RECORDS as u32).to_le_bytes())
            .unwrap();
        for (i, handler) in handlers.iter().enumerate() {
            let record = SEH_RECORDS + i as u64 * 8;
            let next = if i + 1 == handlers.len() {
                u32::MAX
            } else {
                (record + 8) as u32
            };
            emu.state
                .write_ram_unwatched(record, &next.to_le_bytes())
                .unwrap();
            emu.state
                .write_ram_unwatched(record + 4, &handler.to_le_bytes())
                .unwrap();
        }
        emu.write_register_u64("ESP", BUF + 0x1800).unwrap();
    }

    fn u32_at(emu: &mut Emulator, at: u64) -> u32 {
        let ram = emu.state.ram_space();
        u32::from_le_bytes(
            emu.state
                .read_space(ram, at, 4)
                .unwrap()
                .try_into()
                .unwrap(),
        )
    }

    #[test]
    fn seh_continue_execution_restores_the_interrupted_flags() {
        let (mut emu, env) = setup();
        seh_chain(&mut emu, &[0x0058_1234]);
        for (flag, value) in [("CF", 1), ("ZF", 1), ("SF", 0), ("DF", 1)] {
            emu.write_register_u64(flag, value).unwrap();
        }
        raise_x86_32_seh_at(&mut emu, &env, STATUS_ILLEGAL_INSTRUCTION, 0x0040_1000)
            .unwrap()
            .expect("handler");
        let sp = emu.read_register_u64("ESP").unwrap();
        let ctx = u64::from(u32_at(&mut emu, sp + 12));
        let eflags = u32_at(&mut emu, ctx + 0xC0);
        assert_eq!(eflags & 0x4C1, 0x441, "CONTEXT.EFlags {eflags:#x}");
        // The handler's own arithmetic changes every flag.
        for (flag, value) in [("CF", 0), ("ZF", 0), ("SF", 1), ("DF", 0)] {
            emu.write_register_u64(flag, value).unwrap();
        }
        emu.write_register_u64("EAX", 0).unwrap();
        handle_seh_return(&mut emu, &env).unwrap();
        for (flag, value) in [("CF", 1), ("ZF", 1), ("SF", 0), ("DF", 1)] {
            assert_eq!(emu.read_register_u64(flag).unwrap(), value, "{flag}");
        }
    }

    #[test]
    fn seh_continue_search_reaches_the_outer_handler() {
        let (mut emu, env) = setup();
        seh_chain(&mut emu, &[0x0058_1000, 0x0058_2000]);
        let first = raise_x86_32_seh_at(&mut emu, &env, STATUS_ILLEGAL_INSTRUCTION, 0x0040_1000)
            .unwrap()
            .expect("inner handler");
        assert_eq!(first, 0x0058_1000);
        let sp = emu.read_register_u64("ESP").unwrap();
        let context = u32_at(&mut emu, sp + 12);
        // The handler returns: its return address is popped.
        emu.write_register_u64("ESP", sp + 4).unwrap();
        emu.write_register_u64("EAX", 1).unwrap(); // ExceptionContinueSearch
        let next = handle_seh_return(&mut emu, &env).expect("the outer handler");
        assert!(matches!(next, HleResult::JumpTo(0x0058_2000)));
        let sp = emu.read_register_u64("ESP").unwrap();
        assert_eq!(u32_at(&mut emu, sp + 8), (SEH_RECORDS + 8) as u32);
        assert_eq!(u32_at(&mut emu, sp + 12), context, "same CONTEXT");

        // Nothing left after the outer one.
        emu.write_register_u64("EAX", 1).unwrap();
        assert!(handle_seh_return(&mut emu, &env).is_err());
    }

    #[test]
    fn a_cyclic_seh_chain_ends() {
        let (mut emu, env) = setup();
        seh_chain(&mut emu, &[0x0058_1000]);
        // The only record names itself as the next one.
        emu.state
            .write_ram_unwatched(SEH_RECORDS, &(SEH_RECORDS as u32).to_le_bytes())
            .unwrap();
        raise_x86_32_seh_at(&mut emu, &env, STATUS_ILLEGAL_INSTRUCTION, 0x0040_1000)
            .unwrap()
            .expect("handler");
        let mut declined = 0;
        while declined < 10_000 {
            emu.write_register_u64("EAX", 1).unwrap();
            if handle_seh_return(&mut emu, &env).is_err() {
                break;
            }
            declined += 1;
        }
        assert!((1..10_000).contains(&declined), "declined {declined} times");
    }

    /// A handler may unwind instead of returning, and a guest can raise from
    /// inside a handler forever: neither may grow host memory without bound.
    #[test]
    fn pending_seh_invocations_are_bounded() {
        let (mut emu, env) = setup();
        seh_chain(&mut emu, &[0x0058_1000]);
        for _ in 0..1_000 {
            emu.write_register_u64("ESP", BUF + 0x1800).unwrap();
            raise_x86_32_seh_at(&mut emu, &env, STATUS_ILLEGAL_INSTRUCTION, 0x0040_1000)
                .unwrap()
                .expect("delivered");
        }
        let pending = env.seh_frames.lock().unwrap().len();
        assert!(pending <= 64, "{pending} pending invocations");
    }

    #[test]
    fn get_proc_address_on_a_get_module_handle_result_records_the_dll() {
        let (mut emu, env) = setup();
        emu.state
            .write_ram_unwatched(BUF, b"kernel32.dll\0")
            .unwrap();
        emu.state
            .write_ram_unwatched(BUF + 0x40, b"ExitProcess\0")
            .unwrap();
        let module = call(&mut emu, &env, "GetModuleHandleA", &[BUF]);
        let stub = call(&mut emu, &env, "GetProcAddress", &[module, BUF + 0x40]);
        assert_eq!(
            env.imports.lock().unwrap().describe(stub),
            Some((Some("kernel32.dll".to_string()), "ExitProcess".to_string()))
        );
    }

    #[test]
    fn is_bad_read_ptr_checks_the_whole_range() {
        let (mut emu, env) = setup();
        const REGION: u64 = 0x5300_0000;
        emu.state
            .page_map
            .map_region(REGION, 0x10_0000, prot::RW | prot::ANON, true);
        assert_eq!(
            call(&mut emu, &env, "IsBadReadPtr", &[REGION, 0x10_0000]),
            0
        );
        // The first MiB is readable and the page after it is not.
        for api in ["IsBadReadPtr", "IsBadWritePtr"] {
            assert_eq!(call(&mut emu, &env, api, &[REGION, 0x10_1000]), 1, "{api}");
        }
    }

    #[test]
    fn version_queries_with_an_unsupported_size_write_nothing() {
        let (mut emu, env) = setup();
        let ram = emu.state.ram_space();
        for (api, refused) in [
            ("GetVersionExA", 0),
            ("GetVersionExW", 0),
            ("RtlGetVersion", 0xC000_000D),
        ] {
            emu.state.write_ram_unwatched(BUF, &[0xAA; 0x200]).unwrap();
            emu.state
                .write_ram_unwatched(BUF, &4u32.to_le_bytes())
                .unwrap();
            assert_eq!(call(&mut emu, &env, api, &[BUF]), refused, "{api}");
            let after = emu.state.read_space(ram, BUF + 4, 0x1FC).unwrap();
            assert!(
                after.iter().all(|&b| b == 0xAA),
                "{api} wrote past the size"
            );
        }
    }

    fn read(emu: &mut Emulator, at: u64, len: usize) -> Vec<u8> {
        let ram = emu.state.ram_space();
        emu.state.read_space(ram, at, len).unwrap()
    }

    #[test]
    fn case_conversion_keeps_the_bytes_of_a_string_that_is_not_utf8() {
        let (mut emu, env) = setup();
        // Latin-1: decoded as UTF-8, 0xC9 would come back as three bytes.
        emu.state
            .write_ram_unwatched(BUF, b"CaF\xC9\0\xAA\xAA\xAA")
            .unwrap();
        assert_eq!(call(&mut emu, &env, "CharLowerA", &[BUF]), BUF);
        assert_eq!(read(&mut emu, BUF, 8), b"caf\xC9\0\xAA\xAA\xAA");
        assert_eq!(call(&mut emu, &env, "CharUpperA", &[BUF]), BUF);
        assert_eq!(read(&mut emu, BUF, 8), b"CAF\xC9\0\xAA\xAA\xAA");
    }

    #[test]
    fn case_conversion_reaches_the_end_of_a_long_string() {
        let (mut emu, env) = setup();
        let mut text = vec![b'a'; 0x1800];
        text.push(0);
        emu.state.write_ram_unwatched(BUF, &text).unwrap();
        call(&mut emu, &env, "CharUpperA", &[BUF]);
        let mut expected = vec![b'A'; 0x1800];
        expected.push(0);
        assert!(read(&mut emu, BUF, expected.len()) == expected, "cut short");
    }

    #[test]
    fn lstrcpy_and_lstrcat_copy_the_bytes_they_are_given() {
        let (mut emu, env) = setup();
        emu.state.write_ram_unwatched(BUF, b"caf\xE9\0").unwrap();
        emu.state
            .write_ram_unwatched(BUF + 0x100, &[0xAA; 16])
            .unwrap();
        call(&mut emu, &env, "lstrcpy", &[BUF + 0x100, BUF]);
        assert_eq!(read(&mut emu, BUF + 0x100, 6), b"caf\xE9\0\xAA");
        call(&mut emu, &env, "lstrcatA", &[BUF + 0x100, BUF]);
        assert_eq!(read(&mut emu, BUF + 0x100, 10), b"caf\xE9caf\xE9\0\xAA");
    }

    #[test]
    fn a_current_directory_is_read_back_byte_for_byte() {
        let (mut emu, env) = setup();
        emu.state
            .write_ram_unwatched(BUF, b"C:\\caf\xE9\0")
            .unwrap();
        assert_eq!(call(&mut emu, &env, "SetCurrentDirectoryA", &[BUF]), 1);
        assert_eq!(
            call(&mut emu, &env, "GetCurrentDirectoryA", &[64, BUF + 0x100]),
            7
        );
        assert_eq!(read(&mut emu, BUF + 0x100, 8), b"C:\\caf\xE9\0");
    }

    #[test]
    fn set_current_directory_is_read_back_and_relative_paths_are_refused() {
        let (mut emu, env) = setup();
        let ram = emu.state.ram_space();
        emu.state.write_ram_unwatched(BUF, b"D:\\work\\\0").unwrap();
        assert_eq!(call(&mut emu, &env, "SetCurrentDirectoryA", &[BUF]), 1);
        let out = BUF + 0x100;
        assert_eq!(call(&mut emu, &env, "GetCurrentDirectoryA", &[64, out]), 7);
        assert_eq!(emu.state.read_space(ram, out, 8).unwrap(), b"D:\\work\0");

        emu.state.write_ram_unwatched(BUF, b"elsewhere\0").unwrap();
        assert_eq!(call(&mut emu, &env, "SetCurrentDirectoryA", &[BUF]), 0);
        assert_eq!(
            call(&mut emu, &env, "GetCurrentDirectoryA", &[64, out]),
            7,
            "a refused change keeps the old directory"
        );
    }
}
