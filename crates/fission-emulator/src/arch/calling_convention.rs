use super::{Endianness, typed_abi::TypedAbi};

/// Describes how a particular ABI passes arguments, receives return values,
/// and manages the return address for HLE function interception.
pub trait CallingConvention: Send + Sync {
    /// Fixed-prototype typed call support; unknown ABIs refuse rather than
    /// falling back to integer argument slots.
    fn typed_abi(&self) -> Option<TypedAbi> {
        None
    }

    /// Names of the registers used for the first N integer arguments (in order).
    /// If the caller needs more args than this list covers, `stack_arg_offset` is used.
    fn arg_regs(&self) -> &[&'static str];

    /// Name of the register that holds the integer return value.
    fn return_reg(&self) -> &'static str;

    /// Name of the register that holds the return address, if the architecture
    /// stores it in a link register (ARM lr, MIPS ra). Returns `None` for
    /// stack-based return (x86 call/ret).
    fn return_addr_reg(&self) -> Option<&'static str>;

    /// Byte offset from the stack pointer of the `n`-th *extra* argument
    /// (i.e., arguments beyond `arg_regs().len()`). `n` is zero-indexed
    /// within the overflow region.
    ///
    /// x86-64 Win64: offset = 0x28 + n * 8  (4 slots shadow space + retaddr)
    /// x86-64 SysV:  offset = 0x00 + n * 8  (no shadow space)
    fn stack_arg_offset(&self, n: usize) -> u64;

    /// The callee returns to `return_addr_reg() + return_addr_offset()`.
    /// MicroBlaze `brlid r15` leaves the call's own address in r15 and
    /// `rtsd r15, 8` returns past the call and its delay slot; SPARC `call`
    /// leaves it in `%o7` and `ret`/`retl` jump to `%o7 + 8`. Link-register
    /// ABIs that hold the return address itself, and stack-return ones, use 0.
    fn return_addr_offset(&self) -> u64 {
        0
    }

    /// The register pair that carries a return value twice the register width,
    /// as `[low word, high word]`, for the target's byte order.
    ///
    /// `None` where the ABI returns such a value in one register (a 64-bit
    /// target), or where this table does not know the pair. A caller that
    /// needs the wide value must then treat its width as unresolved instead
    /// of reading one register.
    fn wide_return_regs(&self, _endian: Endianness) -> Option<[&'static str; 2]> {
        None
    }

    /// The integer registers a callee may leave holding anything: the ABI's
    /// caller-saved set, the return register included. A caller that needs
    /// one of them after a call saves it first, so a stand-in for the callee
    /// may overwrite every one.
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }

    /// Constant the ABI subtracts from the stack pointer: the frame lives at
    /// `sp + stack_bias()`. SPARC V9 uses 2047 (0x7ff); every other ABI 0.
    fn stack_bias(&self) -> u64 {
        0
    }

    /// Bytes above the (biased) stack pointer that the ABI reserves for
    /// the register-window save area, which the process entry's argument
    /// block starts past: glibc's sparc64 `_start` reads argc at
    /// `%sp + STACK_BIAS + 16*8`. Zero for ABIs without register windows.
    fn register_window_save_bytes(&self) -> u64 {
        0
    }

    /// Extra stack bytes popped by the callee on return (e.g. x86-32 `stdcall` `ret N`).
    /// Defaults to 0 for caller-cleanup conventions (`cdecl`, `SysV64`, `Win64`, RISC ABIs).
    fn callee_pop_bytes(&self, _func_name: &str) -> u64 {
        0
    }

    /// Whether [`Self::callee_pop_bytes`] is an answer for `func_name` rather
    /// than a default. A convention whose callee never pops (everything but
    /// x86-32 `stdcall`) always knows.
    fn callee_pop_known(&self, _func_name: &str) -> bool {
        true
    }
}

// --- Concrete implementations ---

/// x86-64 Windows ABI (Win64 / MSVC fastcall)
/// Integer args: RCX, RDX, R8, R9; shadow space = 0x20 bytes
pub struct Win64Cc;
impl CallingConvention for Win64Cc {
    fn typed_abi(&self) -> Option<TypedAbi> {
        Some(TypedAbi::Win64)
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["rcx", "rdx", "r8", "r9"]
    }
    fn return_reg(&self) -> &'static str {
        "rax"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        0x28 + n as u64 * 8
    }
}

/// x86-64 System V ABI (Linux / macOS)
/// Integer args: RDI, RSI, RDX, RCX, R8, R9; no shadow space
pub struct SysV64Cc;
impl CallingConvention for SysV64Cc {
    fn typed_abi(&self) -> Option<TypedAbi> {
        Some(TypedAbi::SysV64)
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["rdi", "rsi", "rdx", "rcx", "r8", "r9"]
    }
    fn return_reg(&self) -> &'static str {
        "rax"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        0x08 + n as u64 * 8
    }
}

/// x86-32 cdecl (all args on stack, caller cleans up)
pub struct Cdecl32Cc;
impl CallingConvention for Cdecl32Cc {
    fn wide_return_regs(&self, _endian: Endianness) -> Option<[&'static str; 2]> {
        // System V i386 / MS x86: a 64-bit integer returns in edx:eax.
        Some(["eax", "edx"])
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &["eax", "ecx", "edx"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "eax"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        0x04 + n as u64 * 4
    }
}

/// x86-32 stdcall (args on stack, callee cleans up — Win32 API default)
pub struct Stdcall32Cc;
impl CallingConvention for Stdcall32Cc {
    fn wide_return_regs(&self, _endian: Endianness) -> Option<[&'static str; 2]> {
        Some(["eax", "edx"])
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &["eax", "ecx", "edx"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "eax"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        0x04 + n as u64 * 4
    }
    fn callee_pop_bytes(&self, func_name: &str) -> u64 {
        win32_stdcall_pop_bytes(func_name)
    }
    fn callee_pop_known(&self, func_name: &str) -> bool {
        win32_stdcall_pop_known(func_name).is_some()
    }
}

/// Callee-cleaned stack byte count (`ret N`) for 32-bit Windows `__stdcall` APIs.
/// Returns `0` for `cdecl` CRT routines (`malloc`, `printf`, `memcpy`, etc.) or zero-arg Win32 APIs,
/// and also for a name the table has never heard of -- see [`win32_stdcall_pop_known`].
pub fn win32_stdcall_pop_bytes(func_name: &str) -> u64 {
    win32_stdcall_pop_known(func_name).unwrap_or(0)
}

/// The same table, but an API it does not list is `None` rather than `0`.
///
/// `0` is a real answer (`GetLastError`, every `cdecl` routine), so a caller
/// that cannot tell "pops nothing" from "no idea" will pop nothing for an
/// stdcall API that takes arguments and leave the guest's stack that many
/// bytes short. `None` is what lets the HLE refuse instead.
pub fn win32_stdcall_pop_known(func_name: &str) -> Option<u64> {
    let base = func_name
        .rsplit_once('!')
        .or_else(|| func_name.rsplit_once('.'))
        .map(|(_, sym)| sym)
        .unwrap_or(func_name);
    if let Some((_, suffix)) = base.rsplit_once('@') {
        if let Ok(bytes) = suffix.parse::<u64>() {
            return Some(bytes);
        }
    }
    let clean = base.strip_prefix('_').unwrap_or(base);
    match clean {
        // 0 args (0 bytes)
        "GetProcessHeap"
        | "GetACP"
        | "GetOEMCP"
        | "AllocConsole"
        | "FreeConsole"
        | "GetCurrentProcess"
        | "GetCurrentProcessId"
        | "GetCurrentThread"
        | "GetCurrentThreadId"
        | "TlsAlloc"
        | "GetLastError"
        | "IsDebuggerPresent"
        | "GetCommandLineA"
        | "GetCommandLineW"
        | "GetEnvironmentStrings"
        | "GetEnvironmentStringsA"
        | "GetEnvironmentStringsW"
        | "GetTickCount"
        | "GetTickCount64"
        | "GetConsoleCP"
        | "GetConsoleOutputCP"
        | "GetForegroundWindow"
        | "GetVersion"
        | "timeGetTime"
        // `wsprintf` is the one `cdecl` export of USER32: the caller pops.
        | "wsprintfA" => Some(0),

        // 1 arg (4 bytes)
        "LoadLibraryA"
        | "LoadLibraryW"
        | "FreeLibrary"
        | "GetStdHandle"
        | "AttachConsole"
        | "CharLowerA"
        | "CharUpperA"
        | "FlushFileBuffers"
        | "SetEndOfFile"
        | "GetStartupInfoA"
        | "GetStartupInfoW"
        | "IsProcessorFeaturePresent"
        | "FlsAlloc"
        | "FlsGetValue"
        | "FlsFree"
        | "InitializeConditionVariable"
        | "WakeConditionVariable"
        | "WakeAllConditionVariable"
        | "GetSystemInfo"
        | "GetNativeSystemInfo"
        | "SetConsoleCP"
        | "SetConsoleOutputCP"
        | "CloseHandle"
        | "TlsGetValue"
        | "TlsFree"
        | "InitializeCriticalSection"
        | "EnterCriticalSection"
        | "LeaveCriticalSection"
        | "DeleteCriticalSection"
        | "TryEnterCriticalSection"
        | "InitializeSListHead"
        | "InterlockedFlushSList"
        | "InterlockedPopEntrySList"
        | "SetLastError"
        | "SetUnhandledExceptionFilter"
        | "UnhandledExceptionFilter"
        | "OutputDebugStringA"
        | "OutputDebugStringW"
        | "lstrlenA"
        | "lstrlenW"
        | "GetModuleHandleA"
        | "GetModuleHandleW"
        | "SetCurrentDirectoryA"
        | "SetCurrentDirectoryW"
        | "FreeEnvironmentStringsA"
        | "FreeEnvironmentStringsW"
        | "ExitProcess"
        | "ExitThread"
        | "Sleep"
        | "GetSystemTimeAsFileTime"
        | "GetSystemTimePreciseAsFileTime"
        | "GetSystemTime"
        | "GetLocalTime"
        | "GetVersionExA"
        | "GetVersionExW"
        | "RtlGetVersion"
        | "QueryPerformanceCounter"
        | "QueryPerformanceFrequency"
        | "EncodePointer"
        | "DecodePointer"
        | "DeleteFileA"
        | "DeleteFileW"
        | "IsValidCodePage"
        | "RegCloseKey"
        | "SetEvent"
        | "ResetEvent"
        | "ResumeThread"
        | "SuspendThread"
        // The Local*/Global* memory family, and `_lclose` (the leading
        // underscore is stripped above).
        | "LocalFree"
        | "LocalLock"
        | "LocalUnlock"
        | "LocalSize"
        | "LocalHandle"
        | "GlobalFree"
        | "GlobalLock"
        | "GlobalUnlock"
        | "GlobalSize"
        | "GlobalHandle"
        | "lclose" => Some(4),

        // 2 args (8 bytes)
        "GetProcAddress"
        | "NtGetContextThread"
        | "GetThreadContext"
        | "GetConsoleMode"
        | "SetConsoleMode"
        | "GetFileSize"
        | "GetFileSizeEx"
        | "FlsSetValue"
        | "SetConsoleCtrlHandler"
        | "SystemTimeToFileTime"
        | "GetConsoleScreenBufferInfo"
        | "SetConsoleTextAttribute"
        | "WaitForSingleObject"
        | "TlsSetValue"
        | "InitializeCriticalSectionAndSpinCount"
        | "InterlockedPushEntrySList"
        | "CheckRemoteDebuggerPresent"
        | "lstrcpy"
        | "lstrcpyA"
        | "lstrcpyW"
        | "lstrcmpA"
        | "lstrcmpW"
        | "lstrcmpiA"
        | "lstrcmpiW"
        | "lstrcatA"
        | "lstrcatW"
        | "RtlZeroMemory"
        | "TerminateProcess"
        | "GetSystemDirectoryA"
        | "GetSystemDirectoryW"
        | "GetWindowsDirectoryA"
        | "GetWindowsDirectoryW"
        | "GetCurrentDirectoryA"
        | "GetCurrentDirectoryW"
        | "GetCPInfo"
        | "LocalAlloc"
        | "GlobalAlloc"
        | "IsBadReadPtr"
        | "IsBadWritePtr"
        | "CharLowerBuffA"
        | "CharUpperBuffA"
        | "FindWindowA"
        | "FindWindowW"
        | "CreateToolhelp32Snapshot"
        | "Process32First"
        | "Process32Next"
        | "Module32First"
        | "Module32Next"
        | "lopen" => Some(8),

        // 3 args (12 bytes)
        "LoadLibraryExA"
        | "LoadLibraryExW"
        | "RegOpenKeyA"
        | "RegOpenKeyW"
        | "GetWindowTextA"
        | "GetWindowTextW"
        | "GetClassNameA"
        | "GetClassNameW"
        | "VirtualFree"
        | "VirtualQuery"
        | "HeapCreate"
        | "HeapAlloc"
        | "RtlAllocateHeap"
        | "HeapFree"
        | "RtlFreeHeap"
        | "HeapSize"
        | "WaitForSingleObjectEx"
        | "InitializeCriticalSectionEx"
        | "lstrcpynA"
        | "lstrcpynW"
        | "RtlMoveMemory"
        | "RtlCompareMemory"
        | "GetModuleHandleExA"
        | "GetModuleHandleExW"
        | "GetModuleFileNameA"
        | "GetModuleFileNameW"
        | "GetEnvironmentVariableA"
        | "GetEnvironmentVariableW"
        | "LocalReAlloc"
        | "GlobalReAlloc"
        | "OpenFile"
        | "lread"
        | "llseek"
        | "MulDiv" => Some(12),

        // 4 args (16 bytes)
        "VirtualAlloc" | "VirtualProtect" | "VirtualFreeEx" | "HeapReAlloc"
        | "RtlReAllocateHeap" | "MessageBoxA" | "MessageBoxW" | "GetPrivateProfileIntA"
        | "LoadStringA"
        | "FindWindowExA"
        | "FindWindowExW"
        | "NtQuerySystemInformation"
        | "SetFilePointer" => Some(16),

        // 5 args / 20 bytes
        "VirtualAllocEx" | "WriteConsoleA" | "WriteConsoleW" | "WriteFile" | "ReadConsoleA"
        | "ReadConsoleW" | "ReadFile" | "SetFilePointerEx" | "GetStringTypeW" | "RegOpenKeyExA"
        | "RegOpenKeyExW" | "NtQueryInformationProcess" => Some(20),

        // 6 args (24 bytes)
        "CreateThread"
        | "MultiByteToWideChar"
        | "LCMapStringA"
        | "LCMapStringW"
        | "RegQueryValueExA"
        | "RegQueryValueExW"
        | "GetPrivateProfileStringA" => Some(24),

        // 7 args (28 bytes)
        "CreateFileA" | "CreateFileW" | "DuplicateHandle" => Some(28),

        // Thread and event objects.
        "SleepEx" | "GetExitCodeThread" => Some(8),
        "CreateEventA"
        | "CreateEventW"
        | "CreateEventExA"
        | "CreateEventExW"
        | "WaitForMultipleObjects" => Some(16),
        "WaitForMultipleObjectsEx" => Some(20),

        // 8 args (32 bytes)
        "WideCharToMultiByte" => Some(32),

        // 9 args (36 bytes)
        "LCMapStringEx" => Some(36),

        _ => None,
    }
}

/// ARM64 / AArch64 AAPCS
/// Integer args: X0–X7; return address in LR (X30)
pub struct Aarch64Cc;
impl CallingConvention for Aarch64Cc {
    fn typed_abi(&self) -> Option<TypedAbi> {
        Some(TypedAbi::Aapcs64)
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
            "x14", "x15", "x16", "x17",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"]
    }
    fn return_reg(&self) -> &'static str {
        "x0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("x30")
    } // LR
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// ARM32 AAPCS
/// Integer args: R0–R3; return address in LR (R14)
pub struct Arm32Cc;
impl CallingConvention for Arm32Cc {
    fn wide_return_regs(&self, endian: Endianness) -> Option<[&'static str; 2]> {
        // AAPCS: a 64-bit integer returns in r0:r1 as if loaded by LDM, so the
        // low word is r0 on little-endian and r1 on big-endian.
        Some(match endian {
            Endianness::Little => ["r0", "r1"],
            Endianness::Big => ["r1", "r0"],
        })
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r12"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("lr")
    } // LR (ARM.sinc names r14 `lr`)
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// MIPS o32 ABI
/// Integer args: $a0–$a3; return address in $ra
pub struct MipsO32Cc;
impl CallingConvention for MipsO32Cc {
    fn wide_return_regs(&self, endian: Endianness) -> Option<[&'static str; 2]> {
        // o32: a 64-bit integer returns in v0:v1; the first register holds the
        // most significant word on big-endian targets.
        Some(match endian {
            Endianness::Little => ["v0", "v1"],
            Endianness::Big => ["v1", "v0"],
        })
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
            "t7", "t8", "t9",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "a2", "a3"]
    }
    fn return_reg(&self) -> &'static str {
        "v0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        0x10 + n as u64 * 4
    }
}

/// PowerPC ELF ABI
/// Integer args: R3–R10; return address in LR
///
/// Shared by 32-bit and 64-bit PowerPC. The register pair below is the 32-bit
/// ABI's; a 64-bit target returns every integer in one register and a caller
/// must not consult the pair there (`EmulatorHarness::wide_return_registers`
/// checks the pointer size).
pub struct PpcElfCc;
impl CallingConvention for PpcElfCc {
    fn wide_return_regs(&self, endian: Endianness) -> Option<[&'static str; 2]> {
        // 32-bit PowerPC SysV: r3 holds the high word, r4 the low word. A
        // little-endian 32-bit PowerPC ABI is not one this table knows.
        match endian {
            Endianness::Big => Some(["r4", "r3"]),
            Endianness::Little => None,
        }
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "CTR",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"]
    }
    fn return_reg(&self) -> &'static str {
        "r3"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("lr")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        0x08 + n as u64 * 4
    }
}

/// PowerPC 64-bit ELF ABI (both endiannesses): integer args r3-r10, return
/// in r3 (one register, no pair), link in LR. The caller reserves the ABI
/// parameter-save/frame-header area above the entry stack pointer: 0x60 bytes
/// on ELFv2 (little-endian) and 0x70 on ELFv1 (big-endian).
pub struct Ppc64ElfCc {
    big_endian: bool,
}

impl Ppc64ElfCc {
    pub fn big_endian() -> Self {
        Self { big_endian: true }
    }

    pub fn little_endian() -> Self {
        Self { big_endian: false }
    }
}

impl CallingConvention for Ppc64ElfCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "CTR",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10"]
    }
    fn return_reg(&self) -> &'static str {
        "r3"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("lr")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        let base = if self.big_endian { 0x70 } else { 0x60 };
        base + n as u64 * 8
    }
}

/// IBM z/Architecture (s390x) ELF ABI
/// Integer args: r2–r6; return address in r14
pub struct S390xCc;
impl CallingConvention for S390xCc {
    /// r6 carries the fifth argument but is call-saved: the ELF ABI
    /// supplement preserves r6–r13 and r15 across a call.
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "r14"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r2", "r3", "r4", "r5", "r6"]
    }
    fn return_reg(&self) -> &'static str {
        "r2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("r14")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        160 + n as u64 * 8
    }
}

/// DEC Alpha Unix/OSF1/Linux ABI
/// Integer args: a0–a5; return address in ra
pub struct AlphaUnixCc;
impl CallingConvention for AlphaUnixCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "v0", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "a0", "a1", "a2", "a3", "a4",
            "a5", "t8", "t9", "t10", "t11", "ra", "t12", "at",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "a2", "a3", "a4", "a5"]
    }
    fn return_reg(&self) -> &'static str {
        "v0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// Xilinx MicroBlaze 32-bit ABI
/// Integer args: r5–r10; return in r3; link register r15
pub struct MicroBlazeCc;
impl CallingConvention for MicroBlazeCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r15",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r5", "r6", "r7", "r8", "r9", "r10"]
    }
    fn return_reg(&self) -> &'static str {
        "r3"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("r15")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        28 + n as u64 * 4
    }
    fn return_addr_offset(&self) -> u64 {
        8
    }
}

/// Altera/Intel Nios II 32-bit ABI
/// Integer args: r4–r7; return in r2; link register ra
pub struct Nios2Cc;
impl CallingConvention for Nios2Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
            "r15", "ra",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r4", "r5", "r6", "r7"]
    }
    fn return_reg(&self) -> &'static str {
        "r2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Renesas/Hitachi SuperH 32-bit ABI (SH-2E / SH-3 / SH-3E / SH4AL-DSP)
/// Integer args: R4–R7; return in R0; link register PR
pub struct SuperH32Cc;
impl CallingConvention for SuperH32Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R4", "R5", "R6", "R7"]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("PR")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Renesas RX 32-bit ABI
/// Integer args: R1–R4; return in R1; return address pushed to stack on call
pub struct RxCc;
impl CallingConvention for RxCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R1", "R2", "R3", "R4", "R5", "R14", "R15"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R1", "R2", "R3", "R4"]
    }
    fn return_reg(&self) -> &'static str {
        "R1"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        0x04 + n as u64 * 4
    }
}

/// Knuth MMIX 64-bit ABI
pub struct MmixCc;
impl CallingConvention for MmixCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["retval"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "retval"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("rJ")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// DEC VAX 32-bit CALLS ABI (`vax.cspec`)
pub struct VaxCc;
impl CallingConvention for VaxCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R0", "R1"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// Lanai v11 32-bit ABI (`lanai.cspec`)
pub struct LanaiCc;
impl CallingConvention for LanaiCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r3", "r6", "r7", "rv", "r9", "rr1", "rr2", "r12", "r13", "r14", "rca", "r16", "r17",
            "r18", "r19",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r6", "r7", "r18", "r19"]
    }
    fn return_reg(&self) -> &'static str {
        "rv"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("rca")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// XMOS xCORE 32-bit ABI (`xcore.cspec`)
pub struct XcoreCc;
impl CallingConvention for XcoreCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r11", "lr"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("lr")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// Solana sBPF 64-bit ABI (`sbpf.cspec`)
pub struct SbpfCc;
impl CallingConvention for SbpfCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "RA"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r1", "r2", "r3", "r4", "r5"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("RA")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// WebAssembly 32-bit lowered ABI (`Wasm.cspec`)
pub struct WasmCc;
impl CallingConvention for WasmCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "ri0", "rl0", "rf0", "rd0", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"]
    }
    fn return_reg(&self) -> &'static str {
        "ri0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 16
    }
}

/// EFI Byte Code (EBC, UEFI Spec Ch. 22)
/// Args on stack starting at R0+8 (64-bit) or SP32+8 (32-bit); result in R7.
pub struct EbcCc {
    pub arg_stride: u64,
}
impl CallingConvention for EbcCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R4", "R5", "R6", "R7"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "R7"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        8 + n as u64 * self.arg_stride
    }
}

/// AMDGPU (GCN / RDNA / CDNA) scalar+vector default kernel ABI
pub struct AmdgpuCc;
impl CallingConvention for AmdgpuCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["s0_1", "s2_3", "s4_5", "s6_7", "s8_9", "v0", "v1", "v2"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["s0_1", "s2_3", "s4_5", "s6_7", "s8_9", "v0", "v1", "v2"]
    }
    fn return_reg(&self) -> &'static str {
        "v0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("s30_31")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Synopsys ARC (ARCompact / ARCv2 ELF ABI)
/// Integer args in r0-r7, return value in r0, return address in blink.
pub struct ArcCc;
impl CallingConvention for ArcCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
            "blink",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("blink")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// C-SKY ABIv2 (CK801-CK860)
/// Integer args in r0-r3, return value in r0, return address in r15.
pub struct CskyV2Cc;
impl CallingConvention for CskyV2Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r12", "r13", "r15"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("r15")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// C-SKY ABIv1 (CK510 / CK610)
/// Integer args in r2-r7, return value in r2, return address in r15.
pub struct CskyV1Cc;
impl CallingConvention for CskyV1Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r1", "r2", "r3", "r4", "r5", "r6", "r7", "r15"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r2", "r3", "r4", "r5", "r6", "r7"]
    }
    fn return_reg(&self) -> &'static str {
        "r2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("r15")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Analog Devices Blackfin ABI
/// Args in R0-R2, result in R0, return address in RETS.
pub struct BlackfinCc;
impl CallingConvention for BlackfinCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R0", "R1", "R2", "R3", "P0", "P1", "P2", "RETS"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R0", "R1", "R2"]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("RETS")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        12 + n as u64 * 4
    }
}

/// Renesas RL78 GCC ABI
/// Stack-passed arguments starting at SP+4; return value in RB1_AX (r8-r9).
pub struct Rl78Cc;
impl CallingConvention for Rl78Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "X", "BC", "DE", "HL", "RB1_X", "RB1_AX", "RB1_BCAX"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "RB1_AX"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 2
    }
}

/// TI PRU EABI
/// Args in r14-r19, return value in r14, return address in ra.w2.
pub struct PruCc;
impl CallingConvention for PruCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r14", "r15", "r16", "r17", "r18", "r19", "ra.w2",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r14", "r15", "r16", "r17", "r18", "r19"]
    }
    fn return_reg(&self) -> &'static str {
        "r14"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra.w2")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Renesas M32R ABI
/// Args in r0-r3, return value in r0, link register in lr.
pub struct M32rCc;
impl CallingConvention for M32rCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "lr"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("lr")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Cell Broadband Engine SPU ABI
/// Scalar word0 args in r3_w0..r8_w0, return value in r3_w0, link in lr_w0.
pub struct SpuCc;
impl CallingConvention for SpuCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r3_w0", "r4_w0", "r5_w0", "r6_w0", "r7_w0", "r8_w0", "lr_w0",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r3_w0", "r4_w0", "r5_w0", "r6_w0", "r7_w0", "r8_w0"]
    }
    fn return_reg(&self) -> &'static str {
        "r3_w0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("lr_w0")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        32 + n as u64 * 16
    }
}

/// RISC-V 64-bit LP64 ABI (`riscv64.cspec`)
/// Integer args: a0–a7; return values in a0/a1; link register in ra.
/// Integer convention only (soft-float, the `riscv64.cspec` subset): the
/// LP64D floating-point arguments and returns in fa0–fa7 are not modeled,
/// and the ft*/fa* registers are not listed as killed by a call.
pub struct Riscv64Cc;
impl CallingConvention for Riscv64Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "ra", "t0", "t1", "t2", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "t3", "t4",
            "t5", "t6",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"]
    }
    fn return_reg(&self) -> &'static str {
        "a0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// RISC-V 32-bit ILP32 ABI (`riscv32.cspec`)
/// Integer args: a0–a7; return values in a0/a1; link register in ra.
/// Integer convention only (soft-float, the `riscv32.cspec` subset): the
/// ILP32D/ILP32F floating-point arguments and returns in fa0–fa7 are not
/// modeled, and the ft*/fa* registers are not listed as killed by a call.
pub struct Riscv32Cc;
impl CallingConvention for Riscv32Cc {
    fn wide_return_regs(&self, endian: Endianness) -> Option<[&'static str; 2]> {
        match endian {
            Endianness::Little => Some(["a0", "a1"]),
            Endianness::Big => Some(["a1", "a0"]),
        }
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "ra", "t0", "t1", "t2", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "t3", "t4",
            "t5", "t6",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"]
    }
    fn return_reg(&self) -> &'static str {
        "a0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// MIPS64 N64 ABI (`mips64le.cspec` / `mips64be.cspec`)
/// Integer args: a0–a3, t0–t3 (GPR 4..11); return values in v0/v1; link in ra.
pub struct Mips64Cc;
impl CallingConvention for Mips64Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "at", "v0", "v1", "a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3", "t4", "t5", "t6",
            "t7", "t8", "t9", "ra",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3"]
    }
    fn return_reg(&self) -> &'static str {
        "v0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// LoongArch 64-bit LP64 ABI (`lp64d.cspec`)
/// Integer args: a0–a7; return value in a0; link register in ra.
pub struct LoongArch64Cc;
impl CallingConvention for LoongArch64Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "ra", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "a0", "a1", "a2", "a3",
            "a4", "a5", "a6", "a7",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"]
    }
    fn return_reg(&self) -> &'static str {
        "a0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// LoongArch 32-bit ILP32 ABI (`a0`–`a7`, return in `a0`, return address in `ra`)
pub struct LoongArch32Cc;
impl CallingConvention for LoongArch32Cc {
    fn wide_return_regs(&self, _endian: Endianness) -> Option<[&'static str; 2]> {
        // LoongArch procedure call standard (la-abi-specs `lapcs.adoc`, which
        // covers LA32): a value returns as the first named argument of its
        // type would be passed, and a scalar of up to 2×GRLEN bits is passed
        // in adjacent GARs with the low-order GRLEN bits in the lower-numbered
        // one. So a 64-bit integer on LA32 returns low word in a0, high in a1.
        Some(["a0", "a1"])
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "ra", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "a0", "a1", "a2", "a3",
            "a4", "a5", "a6", "a7",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"]
    }
    fn return_reg(&self) -> &'static str {
        "a0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Qualcomm Hexagon 32-bit ABI (`R0`–`R5` arguments, `R1R0` pair return,
/// link in `LR`/`R31`).
pub struct HexagonCc;
impl CallingConvention for HexagonCc {
    fn wide_return_regs(&self, endian: Endianness) -> Option<[&'static str; 2]> {
        Some(match endian {
            Endianness::Little => ["R0", "R1"],
            Endianness::Big => ["R1", "R0"],
        })
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11", "R12", "R13",
            "R14", "R15", "R28",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R0", "R1", "R2", "R3", "R4", "R5"]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("LR")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// SPARC 64-bit V9 ABI (`o0`–`o5`, return in `o0`, link in `o7`)
pub struct Sparc64Cc;
impl CallingConvention for Sparc64Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "G1", "G2", "G3", "G4", "G5", "O0", "O1", "O2", "O3", "O4", "O5", "O7",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["O0", "O1", "O2", "O3", "O4", "O5"]
    }
    fn return_reg(&self) -> &'static str {
        "O0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("O7")
    }
    /// SPARC V9 (SCD 2.4.1 / Linux): above the biased `%sp` sit the 16-word
    /// register-window save area (128 B) and six 8-byte home slots for the
    /// register arguments (48 B), so the 7th argument is at
    /// `%sp + 0x7ff + 0xb0` (clang emits `ldx [%sp+0x8af]`).
    fn stack_arg_offset(&self, n: usize) -> u64 {
        self.stack_bias() + 0xb0 + (n as u64) * 8
    }
    fn stack_bias(&self) -> u64 {
        0x7ff
    }
    fn return_addr_offset(&self) -> u64 {
        8
    }
    fn register_window_save_bytes(&self) -> u64 {
        16 * 8
    }
}

/// SPARC 32-bit V8/V9 ABI (`o0`–`o5`, return in `o0`, link in `o7`)
pub struct Sparc32Cc;
impl CallingConvention for Sparc32Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "G1", "G2", "G3", "G4", "G5", "O0", "O1", "O2", "O3", "O4", "O5", "O7",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["O0", "O1", "O2", "O3", "O4", "O5"]
    }
    fn return_reg(&self) -> &'static str {
        "O0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("O7")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        0x5c + (n as u64) * 4
    }
    fn return_addr_offset(&self) -> u64 {
        8
    }
}

/// DEC Alpha Windows NT ABI (`alphant.cspec`)
pub struct AlphaNtCc;
impl CallingConvention for AlphaNtCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "v0", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "t7", "t8", "t9", "t10", "t11", "t12",
            "a0", "a1", "a2", "a3", "a4", "a5", "at", "ra",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "a2", "a3", "a4", "a5"]
    }
    fn return_reg(&self) -> &'static str {
        "v0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// DEC Alpha OpenVMS ABI (`alphavms.cspec`)
pub struct AlphaVmsCc;
impl CallingConvention for AlphaVmsCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "R0", "R1", "R16", "R17", "R18", "R19", "R20", "R21", "R22", "R23", "R24", "AI", "RA",
            "PV", "R28",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R16", "R17", "R18", "R19", "R20", "R21"]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("RA")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// LatticeMico32 ELF ABI (`lm32.cspec`)
pub struct Lm32Cc;
impl CallingConvention for Lm32Cc {
    fn wide_return_regs(&self, endian: Endianness) -> Option<[&'static str; 2]> {
        // lm32.cspec: 64-bit result joins piece1=r1, piece2=r2; the high piece
        // is first on little-endian, so the low word is r2 there and r1 on BE.
        Some(match endian {
            Endianness::Little => ["r2", "r1"],
            Endianness::Big => ["r1", "r2"],
        })
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "ra",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"]
    }
    fn return_reg(&self) -> &'static str {
        "r1"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// Ethereum Virtual Machine Cancun (`evm.cspec`)
pub struct EvmCc;
impl CallingConvention for EvmCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["RV"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "RV"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 32
    }
}

/// JVM bytecode (`JVM.cspec`): parameters are in the `parameterSpace` (the
/// callee's locals), not in registers; the result is `cat2_return_value`.
pub struct JvmCc;
impl CallingConvention for JvmCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["cat2_return_value"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "cat2_return_value"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Dalvik bytecode (`Dalvik_Base.cspec`): parameters are the highest frame
/// registers (mapped from the `0x100` input block on entry), the result is
/// `resultregw`.
pub struct DalvikCc;
impl CallingConvention for DalvikCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["resultregw"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "resultregw"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// WDC 65816 (`65816.cspec`)
pub struct W65816Cc;
impl CallingConvention for W65816Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "X", "Y"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        1 + n as u64 * 2
    }
}

/// Motorola M6800 / M6801 / HD6301 / MC68HC11 (`mc6800.cspec`)
pub struct M6800Cc;
impl CallingConvention for M6800Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "B", "X"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "B", "X"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Panasonic / Matsushita MN10300 (`mn103.cspec`)
pub struct Mn103Cc;
impl CallingConvention for Mn103Cc {
    fn wide_return_regs(&self, _endian: Endianness) -> Option<[&'static str; 2]> {
        // mn103.cspec: 64-bit result in d1:d0 (piece1=D1 high, piece2=D0 low).
        Some(["D0", "D1"])
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "D0", "D1", "A0", "A1", "MDR", "ZF", "NF", "CF", "VF", "R0", "R1", "R2", "R3",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["D0", "D1"]
    }
    fn return_reg(&self) -> &'static str {
        "D0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        12 + n as u64 * 4
    }
}

/// Telink TC32 (`tc32.cspec`)
pub struct Tc32Cc;
impl CallingConvention for Tc32Cc {
    fn wide_return_regs(&self, _endian: Endianness) -> Option<[&'static str; 2]> {
        // tc32.cspec: 64-bit result joins piece1=r1 (high), piece2=r0 (low).
        Some(["r0", "r1"])
    }
    fn killed_by_call(&self) -> &[&'static str] {
        // tc32.cspec kills r0-r3 and ip; lr is the link register and is not
        // listed unaffected, so it is caller-visible scratch too.
        &["r0", "r1", "r2", "r3", "ip", "lr"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("lr")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Broadcom VideoCore IV (`vc4.cspec`)
pub struct VideoCore4Cc;
impl CallingConvention for VideoCore4Cc {
    fn wide_return_regs(&self, _endian: Endianness) -> Option<[&'static str; 2]> {
        // vc4.cspec: 64-bit result joins piece1=r1 (high), piece2=r0 (low).
        Some(["r0", "r1"])
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "sr"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("lr")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Intel i860 XR/XP (`i860.cspec`)
pub struct I860Cc;
impl CallingConvention for I860Cc {
    fn wide_return_regs(&self, _endian: Endianness) -> Option<[&'static str; 2]> {
        // i860.cspec: 64-bit integer result joins piece1=r17 (high), piece2=r16 (low).
        Some(["r16", "r17"])
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r1", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26",
            "r27", "r28", "r29", "r30", "r31",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[
            "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26", "r27",
        ]
    }
    fn return_reg(&self) -> &'static str {
        "r16"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("r1")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Rabbit 2000/3000/4000/6000 (`rabbit.cspec`)
pub struct RabbitCc;
impl CallingConvention for RabbitCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["AF", "BC", "DE", "HL", "IY"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["HL"]
    }
    fn return_reg(&self) -> &'static str {
        "HL"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Padauk PDK microcontroller (`pdk13.cspec`)
pub struct PdkCc;
impl CallingConvention for PdkCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// CPython 3.12 bytecode (`cpython.cspec`)
pub struct CPythonCc;
impl CallingConvention for CPythonCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "RV", "fast0", "fast1", "fast2", "fast3", "fast4", "fast5", "fast6", "fast7",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[
            "fast0", "fast1", "fast2", "fast3", "fast4", "fast5", "fast6", "fast7",
        ]
    }
    fn return_reg(&self) -> &'static str {
        "RV"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// Lua 5.1-5.4 VM bytecode (`lua.cspec`)
pub struct LuaCc;
impl CallingConvention for LuaCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["RV", "CR", "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7"]
    }
    fn return_reg(&self) -> &'static str {
        "RV"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("LR")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
    }
}

/// NEC V30MZ (WonderSwan) hand-written register convention (`__wsasm`).
pub struct V30mzCc;
impl CallingConvention for V30mzCc {
    fn wide_return_regs(&self, _endian: Endianness) -> Option<[&'static str; 2]> {
        // v30mz.cspec: 32-bit returns join DX:AX (piece1=DX high, piece2=AX low).
        Some(["AX", "DX"])
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &["AX", "BX", "CX", "DX", "SI", "DI", "ES", "BP"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["AX", "BX", "CX", "DX", "SI", "DI", "ES", "BP"]
    }
    fn return_reg(&self) -> &'static str {
        "AX"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Nintendo 64 RSP scalar convention (`rsp.cspec`).
pub struct RspCc;
impl CallingConvention for RspCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
            "r26", "r27", "r28", "r30", "ra",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r4"]
    }
    fn return_reg(&self) -> &'static str {
        "r1"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// CHIP-8 interpreter bytecode convention (`chip8.cspec`).
pub struct Chip8Cc;
impl CallingConvention for Chip8Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "V0", "V1", "V2", "V3", "V4", "V5", "V6", "V7", "V8", "V9", "VA", "VB", "VC", "VD",
            "VE", "VF",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["V0", "V1", "V2", "V3"]
    }
    fn return_reg(&self) -> &'static str {
        "V0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Sharp SM83 (Game Boy CPU) bare-metal convention (`sm83.cspec`).
pub struct Sm83Cc;
impl CallingConvention for Sm83Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "F", "HL", "BC", "DE"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "HL", "BC", "DE"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64
    }
}

/// NEC V810 (`v810.cspec`).
pub struct V810Cc;
impl CallingConvention for V810Cc {
    fn wide_return_regs(&self, _endian: Endianness) -> Option<[&'static str; 2]> {
        // v810.cspec: 64-bit return joins r11:r10 (piece1=r11 high, piece2=r10 low).
        Some(["r10", "r11"])
    }
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r1", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "r16", "r17",
            "r18", "r19", "r30",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r6", "r7", "r8", "r9"]
    }
    fn return_reg(&self) -> &'static str {
        "r10"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("lp")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        16 + n as u64 * 4
    }
}

/// RCA CDP1802 bare-metal convention (`1802.cspec`).
pub struct Cdp1802Cc;
impl CallingConvention for Cdp1802Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "D", "DF", "Q", "T", "P", "R0", "R1", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "RA",
            "RB", "RC", "RD", "RE", "RF",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "D"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 2
    }
}

/// Intel 8080-style convention for the Intel 8008 (`8008.cspec`).
pub struct Intel8008Cc;
impl CallingConvention for Intel8008Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "A", "B", "C", "D", "E", "H", "L", "S_flag", "Z_flag", "P_flag", "CY_flag",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "B", "C", "D", "E"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Intel 4004/4040 bare-metal convention (`4004.cspec`).
pub struct Intel4004Cc;
impl CallingConvention for Intel4004Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "CY", "SRC"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64
    }
}

/// Uxn stack VM (`uxn.cspec`): values pass on the working/return stacks.
pub struct UxnCc;
impl CallingConvention for UxnCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["WP", "RP"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        // Stack VM has no register return; the stack pointer is the only
        // standing result carrier this table can name.
        "WP"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64
    }
}

/// Zilog eZ80 24-bit ADL mode (`ez80_adl.cspec`).
pub struct Ez80AdlCc;
impl CallingConvention for Ez80AdlCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "F", "BC", "DE", "HL"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        3 + n as u64 * 3
    }
}

/// Zilog eZ80 16-bit Z80 mode (`ez80_z80.cspec`).
pub struct Ez80Z80Cc;
impl CallingConvention for Ez80Z80Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "F", "BCs", "DEs", "HLs"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Zilog Z8 assembly convention (`z8.cspec` / `z8_extstack.cspec`).
pub struct Z8Cc;
impl CallingConvention for Z8Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["C", "Z", "S", "V", "D", "H"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        // The __asm prototype has no register output; SP is the frame carrier.
        "SP"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// SPC700 bare-metal convention (`spc700.cspec`).
pub struct Spc700Cc;
impl CallingConvention for Spc700Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "X", "Y", "YA"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "X", "Y"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Seiko Epson S1C88 bare-metal convention (`s1c88.cspec`).
pub struct S1c88Cc;
impl CallingConvention for S1c88Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "A", "B", "L", "H", "BA", "HL", "IX", "IY", "Z", "C", "V", "N",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "B", "L", "H", "IX", "IY"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Signetics 2650 bare-metal convention (`2650.cspec`).
pub struct S2650Cc;
impl CallingConvention for S2650Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R0", "R1", "R2", "R3", "CC", "C"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Texas Instruments TMS9900 workspace-register convention (`tms9900.cspec`).
pub struct Tms9900Cc;
impl CallingConvention for Tms9900Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R11", "R12", "R13", "R14",
            "R15",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 2
    }
}

/// Moxie `__stdcall` convention (`moxie.cspec`).
pub struct MoxieCc;
impl CallingConvention for MoxieCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "r12", "r13"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        12 + n as u64 * 4
    }
}

/// Samsung SAM8/SAM88RCRI assembly convention (`sam8.cspec`).
pub struct Sam8Cc;
impl CallingConvention for Sam8Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["C", "Z", "S", "V", "D", "H"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        // No register output in the __asm prototype; SPL is the frame carrier.
        "SPL"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// National Semiconductor SC/MP assembly convention (`scmp.cspec`).
pub struct ScmpCc;
impl CallingConvention for ScmpCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["AC", "E", "CY", "OV", "SRX"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "AC"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 2
    }
}

/// Xilinx PicoBlaze KCPSM3 / KCPSM6 assembly convention (`picoblaze` cspecs).
pub struct PicoblazeCc;
impl CallingConvention for PicoblazeCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "SP", "Z", "C", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "sA", "sB",
            "sC", "sD", "sE", "sF",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        // The prototype has no register output; SP is the frame carrier.
        "SP"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 2
    }
}

/// Sanyo LC8670 VMU assembly convention (`vmu.cspec`).
pub struct VmuCc;
impl CallingConvention for VmuCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["acc", "psw", "b", "c"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        // No register output in the __stdcall prototype; ACC is the accumulator.
        "acc"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Zilog Z8001 segmented assembly convention (`z8001.cspec`).
pub struct Z8001Cc;
impl CallingConvention for Z8001Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R4", "R5", "R6", "R7", "C", "Z", "S", "V", "D", "H"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R7", "R6", "R5", "R4"]
    }
    fn return_reg(&self) -> &'static str {
        "R7"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 2
    }
}

/// Zilog Z8002 non-segmented assembly convention (`z8002.cspec`).
pub struct Z8002Cc;
impl CallingConvention for Z8002Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R4", "R5", "R6", "R7", "C", "Z", "S", "V", "D", "H"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R7", "R6", "R5", "R4"]
    }
    fn return_reg(&self) -> &'static str {
        "R7"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// NEC 78K/0 / 78K/0S assembly convention (`78k0.cspec` / `78k0s.cspec`).
pub struct Nec78k0Cc;
impl CallingConvention for Nec78k0Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["X", "A", "C", "B", "E", "D", "L", "H", "CY", "Z", "AC"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Hudson Soft HuC6280 convention (`huc6280.cspec`).
pub struct Huc6280Cc;
impl CallingConvention for Huc6280Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "X", "Y"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "X", "Y"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// STMicroelectronics ST7 / ST72 convention (`ST7.cspec`).
pub struct St7Cc;
impl CallingConvention for St7Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["X", "A", "Y"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["X", "A"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 2
    }
}

/// Mitsubishi MELPS 740 convention (`melps740.cspec`).
pub struct Melps740Cc;
impl CallingConvention for Melps740Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "X", "Y"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "X", "Y"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// STMicroelectronics STM8 convention (`STM8.cspec`).
pub struct Stm8Cc;
impl CallingConvention for Stm8Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "X", "CC"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "X"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        3 + n as u64
    }
}

/// Konami CPU convention (`konami.cspec`).
pub struct KonamiCc;
impl CallingConvention for KonamiCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "B", "D", "X", "Y", "U"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "B", "X", "Y", "U"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Zilog Z380 convention (`z380.cspec`).
pub struct Z380Cc;
impl CallingConvention for Z380Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "F", "HL", "BC", "DE", "IX", "IY"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["HL"]
    }
    fn return_reg(&self) -> &'static str {
        "HL"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Seiko Epson S1C6200 assembly convention (`s1c6200.cspec`).
pub struct S1c6200Cc;
impl CallingConvention for S1c6200Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "B", "C", "Z"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "B"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        3 + n as u64
    }
}

/// XaviX convention (`XaviX.cspec`).
pub struct XavixCc;
impl CallingConvention for XavixCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "X", "Y", "N", "V", "B", "D", "Z", "C"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "X", "Y"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Toshiba TLCS-90 convention (`tlcs90.cspec`).
pub struct Tlcs90Cc;
impl CallingConvention for Tlcs90Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "A", "BC", "DE", "HL", "fS", "fZ", "fH", "fX", "fV", "fN", "fC",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "BC", "DE", "HL"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Fujitsu F2MC-16 C near convention (`F2MC.cspec`).
pub struct F2mc16Cc;
impl CallingConvention for F2mc16Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "AL", "RL0", "C", "V", "Z", "N", "T"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "AL"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Mitsubishi / Renesas 7700 and 7900 NC77/NC79 convention.
pub struct Mitsubishi7700Cc;
impl CallingConvention for Mitsubishi7700Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "B", "X", "Y", "fN", "fV", "fZ", "fC"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        3 + n as u64
    }
}

/// STMicroelectronics ST9 / ST9+ `__stdcall` convention.
pub struct St9Cc;
impl CallingConvention for St9Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["RRE0", "RRE2", "RRE4", "RRE6"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "RRE0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64
    }
}

/// Fairchild F8 compiler convention (`F8.cspec`).
pub struct F8Cc;
impl CallingConvention for F8Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "W", "IS"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64
    }
}

/// Toshiba TLCS-900/H cc900 convention (`tlcs900h.cspec`).
pub struct Tlcs900hCc;
impl CallingConvention for Tlcs900hCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["L", "XWA", "XBC", "XDE", "XHL"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "L"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 2
    }
}

/// NEC uCOM-87AD / uPD78C1x convention (`upd78.cspec`).
pub struct Upd78Cc;
impl CallingConvention for Upd78Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "B", "CY", "Z", "HC", "SK", "L0", "L1"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "B"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// NEC uPD7810 / uPD78C1x assembly convention (`upd7810.cspec`).
pub struct Upd7810Cc;
impl CallingConvention for Upd7810Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "BC", "DE", "HL", "EA"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "BC", "DE", "HL", "EA"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Texas Instruments TMS320C1x assembly convention (`tms320c1x.cspec`).
pub struct Tms320c1xCc;
impl CallingConvention for Tms320c1xCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["ACC", "PREG", "OV", "OVM", "INTM", "ARP", "DP"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["ACC"]
    }
    fn return_reg(&self) -> &'static str {
        "ACC"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64
    }
}

/// Toshiba TLCS-870 / TLCS-870C assembly convention (`tlcs870.cspec`).
pub struct Tlcs870Cc;
impl CallingConvention for Tlcs870Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "BC", "DE", "HL", "JF", "ZF", "CF", "HF"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "BC", "DE", "HL"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Parallax Propeller 1 assembly convention (`propeller.cspec`).
pub struct PropellerCc;
impl CallingConvention for PropellerCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["res", "zf", "cf"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "res"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64
    }
}

/// Parallax Propeller 2 assembly convention (`propeller2.cspec`).
pub struct Propeller2Cc;
impl CallingConvention for Propeller2Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["res", "cf", "zf"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "res"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("RA")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64
    }
}

/// Hitachi H8/500 assembly convention (`h8500_max.cspec` / `h8500_min.cspec`).
pub struct H8500Cc;
impl CallingConvention for H8500Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R0", "R1", "R2", "R3", "fN", "fZ", "fV", "fC"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R0", "R1", "R2", "R3"]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// Philips/NXP XA assembly convention (`xa.cspec` / `xa_page0.cspec`).
pub struct XaCc;
impl CallingConvention for XaCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "R0", "R1", "R2", "R3", "R4", "R5", "R6", "C", "AC", "V", "N", "Z",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R0", "R1", "R2", "R3", "R4", "R5", "R6"]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 2
    }
}

/// Nintendo SuperFX assembly convention (`superfx.cspec`).
pub struct SuperFxCc;
impl CallingConvention for SuperFxCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R0", "R1", "R2", "R3"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R0", "R1", "R2", "R3"]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64
    }
}

/// NXP S12Z assembly convention (`s12z.cspec`).
pub struct S12zCc;
impl CallingConvention for S12zCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["D2", "D6", "fC", "fV", "fZ", "fN", "fH"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["D2", "D6"]
    }
    fn return_reg(&self) -> &'static str {
        "D2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        3 + n as u64 * 2
    }
}

/// Cortus APS3 assembly convention (`aps3.cspec`).
pub struct CortusCc;
impl CallingConvention for CortusCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r2", "r3", "r4", "r5", "r6", "r7", "r15"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r2", "r3", "r4", "r5", "r6", "r7"]
    }
    fn return_reg(&self) -> &'static str {
        "r2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("r15")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Adapteva Epiphany assembly convention (`epiphany.cspec`).
pub struct EpiphanyCc;
impl CallingConvention for EpiphanyCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r2", "r3", "ip", "lr", "r16", "r17", "r18", "r19", "r20", "r21", "r22",
            "r23", "r24", "r25", "r26", "r27", "r28", "r29", "r30", "r31", "r44", "r45", "r46",
            "r47", "r48", "r49", "r50", "r51", "r52", "r53", "r54", "r55", "r56", "r57", "r58",
            "r59", "r60", "r61", "r62", "r63",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("lr")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// FTDI FT32 assembly convention (`ft32.cspec`).
pub struct Ft32Cc;
impl CallingConvention for Ft32Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r28",
            "cc",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// Fujitsu FR family convention (`fr.cspec`).
pub struct FrCc;
impl CallingConvention for FrCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r12", "r13", "rp", "mdh", "mdl",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r4", "r5", "r6", "r7"]
    }
    fn return_reg(&self) -> &'static str {
        "r4"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("rp")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// AMD 29K calling convention (`a29k.cspec`).
pub struct A29kCc;
impl CallingConvention for A29kCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "gr96", "gr97", "gr98", "gr99", "gr100", "gr101", "gr102", "gr103", "gr104", "gr105",
            "gr106", "gr107", "gr108", "gr109", "gr110", "gr111", "gr112", "gr113", "gr114",
            "gr115", "gr116", "gr117", "gr118", "gr119", "gr120", "gr121", "gr122", "gr123",
            "gr124", "ipa", "ipb", "ipc", "q", "V", "N", "Z", "C", "DF",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "gr96"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        8 + n as u64 * 4
    }
}

/// Data General Nova assembler convention (`nova.cspec`).
pub struct NovaCc;
impl CallingConvention for NovaCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["AC0", "AC1", "AC2", "AC3", "C"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["AC0", "AC1", "AC2"]
    }
    fn return_reg(&self) -> &'static str {
        "AC0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("AC3")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 2
    }
}

/// Skeleton Processor (TopSM) convention (`topsm.cspec`).
pub struct TopSmCc;
impl CallingConvention for TopSmCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 2
    }
}

/// Toshiba MeP assembly convention (`mep.cspec`).
pub struct MePCc;
impl CallingConvention for MePCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r2", "r3", "r4", "r9", "r10", "r11", "r12", "lp", "hi", "lo",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r1", "r2", "r3", "r4"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("lp")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Vitesse IQ2000 assembly convention (`iq2000.cspec`).
pub struct Iq2000Cc;
impl CallingConvention for Iq2000Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "r24", "r25", "r31",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11"]
    }
    fn return_reg(&self) -> &'static str {
        "r2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("r31")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// Motorola 88000 (88open) convention (`m88k.cspec`).
pub struct M88kCc;
impl CallingConvention for M88kCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9"]
    }
    fn return_reg(&self) -> &'static str {
        "r2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("r1")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        32 + n as u64 * 4
    }
}

/// ST20 transputer-stack convention (`st20.cspec`).
pub struct St20Cc;
impl CallingConvention for St20Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["Areg", "Breg", "Creg"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "Areg"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// Visium assembly convention (`visium.cspec`).
pub struct VisiumCc;
impl CallingConvention for VisiumCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r20", "r21", "r24",
            "r25", "r26", "r27", "r28", "r31", "md", "mdc",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8"]
    }
    fn return_reg(&self) -> &'static str {
        "r1"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("r21")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

/// DEC PDP-11 cdecl convention (`pdp11.cspec`).
pub struct Pdp11Cc;
impl CallingConvention for Pdp11Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R0", "R1"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// NEC uPD7725 / uPD96050 assembly convention (`upd7725.cspec`).
pub struct Upd7725Cc;
impl CallingConvention for Upd7725Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "B", "TR", "TRB", "DP", "RP", "K", "L", "IDB", "SO"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 2
    }
}

/// Fairchild/Intergraph CLIPPER convention (`clipper.cspec`).
pub struct ClipperCc;
impl CallingConvention for ClipperCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "f0", "f1", "f2", "f3"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// IBM ROMP (RT PC) convention (`romp.cspec`).
pub struct RompCc;
impl CallingConvention for RompCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r2", "r3", "r4", "r5", "r15"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r2", "r3", "r4", "r5"]
    }
    fn return_reg(&self) -> &'static str {
        "r2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("r15")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        16 + n as u64 * 4
    }
}

/// Matsushita MN102 convention (`MN102.cspec`).
pub struct Mn102Cc;
impl CallingConvention for Mn102Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "D0", "D1", "A0", "MDR", "ZF", "NF", "CF", "VF", "ZX", "NX", "CX", "VX",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["D0", "D1"]
    }
    fn return_reg(&self) -> &'static str {
        "D0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 2
    }
}

/// Angstrem KR1878VE1 convention (`kr1878.cspec`).
pub struct Kr1878Cc;
impl CallingConvention for Kr1878Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["SR0"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "SR0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64
    }
}

/// ADSP218x selected entry convention.
pub struct Adsp218xCc;
impl CallingConvention for Adsp218xCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["AZ", "AN", "AV", "AC", "AS", "AQ", "MV", "SS", "AVN"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["AR", "AX0", "AX1", "AY0", "AY1", "MX0", "MY0", "SI"]
    }
    fn return_reg(&self) -> &'static str {
        "AR"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// C7x selected entry convention.
pub struct C7xCc;
impl CallingConvention for C7xCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "A0", "A1", "A2", "A3", "A4", "A5", "A6", "A7", "AL0", "AL1", "AL2",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A4", "A5", "A6", "A7", "A8", "A9", "A10", "A11", "A12"]
    }
    fn return_reg(&self) -> &'static str {
        "A4"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        8 + n as u64 * 8
    }
}

/// CIL selected entry convention.
pub struct CilCc;
impl CallingConvention for CilCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["rv"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[
            "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11", "a12", "a13",
            "a14", "a15",
        ]
    }
    fn return_reg(&self) -> &'static str {
        "rv"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        8 + n as u64 * 8
    }
}

/// DSP56000 selected entry convention.
pub struct Dsp56000Cc;
impl CallingConvention for Dsp56000Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["C", "V", "Z", "N", "U", "E"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[
            "A", "B", "X0", "X1", "Y0", "Y1", "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7",
        ]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// DSP56156 selected entry convention.
pub struct Dsp56156Cc;
impl CallingConvention for Dsp56156Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["C", "V", "Z", "N", "U", "E"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "B", "X0", "X1", "Y0", "Y1", "R0", "R1", "R2", "R3"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// DSP56300 selected entry convention.
pub struct Dsp56300Cc;
impl CallingConvention for Dsp56300Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["a", "b", "x0", "x1", "y0", "y1", "la", "lc"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[
            "a", "b", "x0", "x1", "y0", "y1", "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "n0",
            "n1", "n2", "n3", "n4", "n5", "n6", "n7",
        ]
    }
    fn return_reg(&self) -> &'static str {
        "a"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        3 + n as u64 * 3
    }
}

/// ESRL selected entry convention.
pub struct EsrlCc;
impl CallingConvention for EsrlCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "S"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        3 + n as u64 * 3
    }
}

/// FRV selected entry convention.
pub struct FrvCc;
impl CallingConvention for FrvCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "gr3", "gr4", "gr5", "gr6", "gr7", "gr8", "gr9", "gr10", "gr11", "gr12", "gr13",
            "gr14", "gr15", "lr", "icc0", "icc1", "icc2", "icc3",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["gr8", "gr9", "gr10", "gr11", "gr12", "gr13"]
    }
    fn return_reg(&self) -> &'static str {
        "gr8"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// JavaCard selected entry convention.
pub struct JavacardCc;
impl CallingConvention for JavacardCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["L0", "L1", "L2", "L3", "L4", "L5", "L6", "L7"]
    }
    fn return_reg(&self) -> &'static str {
        "RV"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// JieLi selected entry convention.
pub struct JieliCc;
impl CallingConvention for JieliCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// KVX selected entry convention.
pub struct KvxCc;
impl CallingConvention for KvxCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r15", "r16",
            "r17", "ra",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11",
        ]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        8 + n as u64 * 8
    }
}

/// MC68HC16 selected entry convention.
pub struct Mc68hc16Cc;
impl CallingConvention for Mc68hc16Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "B", "D", "E", "IY", "IZ", "CCR"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["D"]
    }
    fn return_reg(&self) -> &'static str {
        "D"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        3 + n as u64 * 3
    }
}

/// META selected entry convention.
pub struct MetaCc;
impl CallingConvention for MetaCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["D1RtP"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["D1Ar1", "D0Ar2", "D1Ar3", "D0Ar4", "D1Ar5", "D0Ar6"]
    }
    fn return_reg(&self) -> &'static str {
        "D0Re0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// MULTOS selected entry convention.
pub struct MultosCc;
impl CallingConvention for MultosCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "DT"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// ND100 selected entry convention.
pub struct Nd100Cc;
impl CallingConvention for Nd100Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A", "D", "T", "X", "L", "C", "Q", "M", "K"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A", "T", "D", "X"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// NFP selected entry convention.
pub struct NfpCc;
impl CallingConvention for NfpCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "SP"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// NS32000 selected entry convention.
pub struct Ns32000Cc;
impl CallingConvention for Ns32000Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R0", "R1", "R2", "F0", "F1", "F2", "F3"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// PIC16F153xx selected entry convention.
pub struct Pic16f153xxCc;
impl CallingConvention for Pic16f153xxCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["W"]
    }
    fn return_reg(&self) -> &'static str {
        "W"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// PXF selected entry convention.
pub struct PxfCc;
impl CallingConvention for PxfCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "sp_none"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// R32C selected entry convention.
pub struct R32cCc;
impl CallingConvention for R32cCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R2R0"]
    }
    fn return_reg(&self) -> &'static str {
        "R2R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// RadeonF32 selected entry convention.
pub struct RadeonF32Cc;
impl CallingConvention for RadeonF32Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r2", "r3", "r4", "r5", "r6", "r8", "r9", "r10"]
    }
    fn return_reg(&self) -> &'static str {
        "r2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        8 + n as u64 * 8
    }
}

/// S1C selected entry convention.
pub struct S1cCc;
impl CallingConvention for S1cCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "C", "V", "Z", "N"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        3 + n as u64 * 3
    }
}

/// Epson S1C33 selected entry convention (`s1c33.cspec`).
pub struct S1c33Cc;
impl CallingConvention for S1c33Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "alr", "ahr", "C", "V", "Z", "N",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r6", "r7", "r8", "r9"]
    }
    fn return_reg(&self) -> &'static str {
        "r4"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// SH5 selected entry convention.
pub struct Sh5Cc;
impl CallingConvention for Sh5Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r18", "tr0", "tr1", "tr2",
            "tr3", "tr4",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9"]
    }
    fn return_reg(&self) -> &'static str {
        "r2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        8 + n as u64 * 8
    }
}

/// SHARC selected entry convention.
pub struct SharcCc;
impl CallingConvention for SharcCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "R0", "R1", "R2", "R4", "R8", "R12", "I4", "I12", "I13", "M4", "M12", "MRF", "MRB",
            "MR2F", "MR2B", "PX", "ASTATX", "ASTATY", "STKYX", "SF",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["R4", "R8", "R12"]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// Si4440 selected entry convention.
pub struct Si4440Cc;
impl CallingConvention for Si4440Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[
            "ACC", "DPTR", "B", "R0", "R1", "R2", "R3", "R4", "R5", "R6", "R7",
        ]
    }
    fn return_reg(&self) -> &'static str {
        "ACC"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// StarCore selected entry convention.
pub struct StarCoreCc;
impl CallingConvention for StarCoreCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["D0", "D1", "R0", "R1"]
    }
    fn return_reg(&self) -> &'static str {
        "D0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// TILEGX selected entry convention.
pub struct TilegxCc;
impl CallingConvention for TilegxCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
            "r26", "r27", "r28", "r29", "lr",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        8 + n as u64 * 8
    }
}

/// TILEPRO selected entry convention.
pub struct TileproCc;
impl CallingConvention for TileproCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25",
            "r26", "r27", "r28", "r29", "lr",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9"]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// TMS320C24x selected entry convention.
pub struct Tms320c24xCc;
impl CallingConvention for Tms320c24xCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "ACC"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// TMS320C2x selected entry convention.
pub struct Tms320c2xCc;
impl CallingConvention for Tms320c2xCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "ACC"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// TMS320C3x selected entry convention.
pub struct Tms320c3xCc;
impl CallingConvention for Tms320c3xCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "R0", "R1", "R2", "R3", "AR0", "AR1", "AR2", "IR0", "IR1", "BK", "RS", "RE", "RC",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["AR2", "R2", "R3", "RC", "RS", "RE"]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// TMS320C54x selected entry convention.
pub struct Tms320c54xCc;
impl CallingConvention for Tms320c54xCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A"]
    }
    fn return_reg(&self) -> &'static str {
        "A"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// TMS34010 selected entry convention.
pub struct Tms34010Cc;
impl CallingConvention for Tms34010Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["A8"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "A8"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// TeakLite selected entry convention.
pub struct TeakLiteCc;
impl CallingConvention for TeakLiteCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["a0", "a1", "b0", "b1"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "b0", "b1"]
    }
    fn return_reg(&self) -> &'static str {
        "a0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// V60 selected entry convention.
pub struct V60Cc;
impl CallingConvention for V60Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &["R0", "R1"]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "R0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// V8Ignition selected entry convention.
pub struct V8IgnitionCc;
impl CallingConvention for V8IgnitionCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["this", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"]
    }
    fn return_reg(&self) -> &'static str {
        "RV"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        8 + n as u64 * 8
    }
}

/// WE32100 selected entry convention.
pub struct We32100Cc;
impl CallingConvention for We32100Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "r0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        4 + n as u64 * 4
    }
}

/// unSP selected entry convention.
pub struct UnspCc;
impl CallingConvention for UnspCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &[]
    }
    fn return_reg(&self) -> &'static str {
        "r2"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        None
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        2 + n as u64 * 2
    }
}

/// nanoMIPS32 p32 convention (`nanomips_p32.cspec`).
pub struct NanoMipsCc;
impl CallingConvention for NanoMipsCc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "at", "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "t0", "t1", "t2", "t3", "t4",
            "t5", "t8", "t9", "k0", "k1", "ra",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7"]
    }
    fn return_reg(&self) -> &'static str {
        "a0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("ra")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 4
    }
}

// --- helpers ---

pub(crate) fn le_bytes_to_u64(bytes: &[u8]) -> u64 {
    let mut val = 0u64;
    for (i, &b) in bytes.iter().enumerate() {
        val |= (b as u64) << (i * 8);
    }
    val
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arch::ArchInfo;
    use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder};

    #[test]
    fn stdcall32_callee_pop_bytes_matches_win32_abi_and_keeps_crt_cdecl_zero() {
        let cc = Stdcall32Cc;
        assert_eq!(cc.callee_pop_bytes("GetLastError"), 0);
        assert_eq!(cc.callee_pop_bytes("GetStdHandle"), 4);
        assert_eq!(cc.callee_pop_bytes("GetProcAddress"), 8);
        assert_eq!(cc.callee_pop_bytes("HeapAlloc"), 12);
        assert_eq!(cc.callee_pop_bytes("VirtualAlloc"), 16);
        // SetFilePointer(hFile, lDistanceToMove, lpDistanceToMoveHigh, dwMoveMethod)
        assert_eq!(cc.callee_pop_bytes("SetFilePointer"), 16);
        assert_eq!(cc.callee_pop_bytes("SetFilePointerEx"), 20);
        assert_eq!(cc.callee_pop_bytes("WriteFile"), 20);
        assert_eq!(cc.callee_pop_bytes("CreateFileA"), 28);
        assert_eq!(cc.callee_pop_bytes("WideCharToMultiByte"), 32);
        assert_eq!(cc.callee_pop_bytes("_CustomApi@24"), 24);
        assert_eq!(cc.callee_pop_bytes("KERNEL32.dll!VirtualProtect"), 16);
        // CRT functions are cdecl on 32-bit Windows (caller cleans up)
        assert_eq!(cc.callee_pop_bytes("malloc"), 0);
        assert_eq!(cc.callee_pop_bytes("printf"), 0);
        assert_eq!(cc.callee_pop_bytes("memcpy"), 0);
    }

    /// `0` ("pops nothing") and "not in the table" are different answers: the
    /// second is what lets the HLE refuse to guess for an API with arguments.
    #[test]
    fn stdcall32_table_tells_zero_bytes_from_unknown() {
        let cc = Stdcall32Cc;
        assert_eq!(win32_stdcall_pop_known("GetLastError"), Some(0));
        assert_eq!(
            win32_stdcall_pop_known("wsprintfA"),
            Some(0),
            "cdecl: the caller pops"
        );
        assert_eq!(win32_stdcall_pop_known("LocalAlloc"), Some(8));
        assert_eq!(
            win32_stdcall_pop_known("KERNEL32.dll!GlobalReAlloc"),
            Some(12)
        );
        assert_eq!(
            win32_stdcall_pop_known("_lopen"),
            Some(8),
            "the leading underscore is not part of the name"
        );
        assert_eq!(
            win32_stdcall_pop_known("_Custom@12"),
            Some(12),
            "a decorated name states its size"
        );
        assert_eq!(win32_stdcall_pop_known("GetLogicalDriveStringsA"), None);
        assert_eq!(win32_stdcall_pop_known("malloc"), None);
        assert!(cc.callee_pop_known("MulDiv"));
        assert!(!cc.callee_pop_known("GetLogicalDriveStringsA"));
        // The byte count itself is unchanged for the unknown: no pop.
        assert_eq!(cc.callee_pop_bytes("GetLogicalDriveStringsA"), 0);
        // Conventions whose callee never pops always know.
        assert!(Cdecl32Cc.callee_pop_known("GetLogicalDriveStringsA"));
        assert!(Win64Cc.callee_pop_known("GetLogicalDriveStringsA"));
    }

    /// An stdcall API the table does not list is refused at run time, so every
    /// one the HLE implements for the unpacker states its size.
    #[test]
    fn stdcall32_table_lists_every_anti_analysis_api() {
        for (bytes, names) in [
            (
                0,
                &[
                    "GetForegroundWindow",
                    "GetVersion",
                    "GetTickCount",
                    "timeGetTime",
                ][..],
            ),
            (
                4,
                &[
                    "CharLowerA",
                    "CharUpperA",
                    "GetVersionExA",
                    "GetVersionExW",
                    "RegCloseKey",
                    "RtlGetVersion",
                    "SetCurrentDirectoryA",
                    "SetCurrentDirectoryW",
                ][..],
            ),
            (
                8,
                &[
                    "CharLowerBuffA",
                    "CharUpperBuffA",
                    "CreateToolhelp32Snapshot",
                    "FindWindowA",
                    "FindWindowW",
                    "GetCurrentDirectoryA",
                    "GetCurrentDirectoryW",
                    "IsBadReadPtr",
                    "IsBadWritePtr",
                    "Module32First",
                    "Module32Next",
                    "Process32First",
                    "Process32Next",
                    "lstrcmpiA",
                    "lstrcpy",
                ][..],
            ),
            (
                12,
                &[
                    "GetClassNameA",
                    "GetClassNameW",
                    "GetWindowTextA",
                    "GetWindowTextW",
                    "LoadLibraryExA",
                    "LoadLibraryExW",
                    "RegOpenKeyA",
                    "RegOpenKeyW",
                ][..],
            ),
            (
                16,
                &["FindWindowExA", "FindWindowExW", "NtQuerySystemInformation"][..],
            ),
            (20, &["RegOpenKeyExA", "RegOpenKeyExW"][..]),
            (24, &["RegQueryValueExA", "RegQueryValueExW"][..]),
        ] {
            for name in names {
                assert_eq!(win32_stdcall_pop_known(name), Some(bytes), "{name}");
            }
        }
    }

    #[test]
    fn from_language_id_selects_stdcall32_for_pe_and_cdecl32_for_elf() {
        let pe = LoadedBinaryBuilder::new("app.exe".into(), DataBuffer::Heap(Vec::new()))
            .format("PE")
            .build()
            .expect("pe");
        let elf = LoadedBinaryBuilder::new("app.elf".into(), DataBuffer::Heap(Vec::new()))
            .format("ELF")
            .build()
            .expect("elf");

        let win_arch = ArchInfo::from_language_id("x86:LE:32:default", Some(&pe)).unwrap();
        let elf_arch = ArchInfo::from_language_id("x86:LE:32:default", Some(&elf)).unwrap();

        assert_eq!(win_arch.cc.callee_pop_bytes("VirtualAlloc"), 16);
        assert_eq!(elf_arch.cc.callee_pop_bytes("VirtualAlloc"), 0);
    }
}

#[cfg(test)]
mod killed_by_call_tests {
    use super::*;

    /// Every register an argument or the result travels in is the callee's
    /// to overwrite, under every convention that names its killed set, but
    /// for the one argument register an ABI says the callee preserves.
    #[test]
    fn a_call_kills_its_argument_and_return_registers() {
        // (convention, argument registers its ABI makes call-saved)
        let conventions: [(&dyn CallingConvention, &[&str]); 118] = [
            (&LoongArch32Cc, &[]),
            (&Sparc64Cc, &[]),
            (&Sparc32Cc, &[]),
            (&Win64Cc, &[]),
            (&SysV64Cc, &[]),
            (&Cdecl32Cc, &[]),
            (&Stdcall32Cc, &[]),
            (&Aarch64Cc, &[]),
            (&Arm32Cc, &[]),
            (&MipsO32Cc, &[]),
            (&PpcElfCc, &[]),
            (&S390xCc, &["r6"]),
            (&AlphaUnixCc, &[]),
            (&MicroBlazeCc, &[]),
            (&Nios2Cc, &[]),
            (&SuperH32Cc, &[]),
            (&RxCc, &[]),
            (&MmixCc, &[]),
            (&VaxCc, &[]),
            (&LanaiCc, &[]),
            (&XcoreCc, &[]),
            (&SbpfCc, &[]),
            (&WasmCc, &[]),
            (&EbcCc { arg_stride: 8 }, &[]),
            (&EbcCc { arg_stride: 4 }, &[]),
            (&AmdgpuCc, &[]),
            (&ArcCc, &[]),
            (&NanoMipsCc, &[]),
            (&CskyV2Cc, &[]),
            (&CskyV1Cc, &[]),
            (&BlackfinCc, &[]),
            (&Rl78Cc, &[]),
            (&PruCc, &[]),
            (&M32rCc, &[]),
            (&SpuCc, &[]),
            (&Riscv64Cc, &[]),
            (&Riscv32Cc, &[]),
            (&Mips64Cc, &[]),
            (&LoongArch64Cc, &[]),
            (&AlphaNtCc, &[]),
            (&AlphaVmsCc, &[]),
            (&Lm32Cc, &[]),
            (&EvmCc, &[]),
            (&W65816Cc, &[]),
            (&M6800Cc, &[]),
            (&Mn103Cc, &[]),
            (&Tc32Cc, &[]),
            (&VideoCore4Cc, &[]),
            (&I860Cc, &[]),
            (&RabbitCc, &[]),
            (&PdkCc, &[]),
            (&CPythonCc, &[]),
            (&LuaCc, &[]),
            (&V30mzCc, &[]),
            (&RspCc, &[]),
            (&Chip8Cc, &[]),
            (&Sm83Cc, &[]),
            (&V810Cc, &[]),
            (&Cdp1802Cc, &[]),
            (&Intel8008Cc, &[]),
            (&Intel4004Cc, &[]),
            (&UxnCc, &[]),
            (&Ez80AdlCc, &[]),
            (&Ez80Z80Cc, &[]),
            (&Spc700Cc, &[]),
            (&S1c88Cc, &[]),
            (&S2650Cc, &[]),
            (&Tms9900Cc, &[]),
            (&MoxieCc, &[]),
            (&ScmpCc, &[]),
            (&PicoblazeCc, &[]),
            (&VmuCc, &[]),
            (&Z8001Cc, &[]),
            (&Z8002Cc, &[]),
            (&Nec78k0Cc, &[]),
            (&Huc6280Cc, &[]),
            (&St7Cc, &[]),
            (&Melps740Cc, &[]),
            (&Stm8Cc, &[]),
            (&KonamiCc, &[]),
            (&Z380Cc, &[]),
            (&S1c6200Cc, &[]),
            (&XavixCc, &[]),
            (&Tlcs90Cc, &[]),
            (&F2mc16Cc, &[]),
            (&Mitsubishi7700Cc, &[]),
            (&St9Cc, &[]),
            (&F8Cc, &[]),
            (&Tlcs900hCc, &[]),
            (&Upd78Cc, &[]),
            (&Upd7810Cc, &[]),
            (&Tms320c1xCc, &[]),
            (&Tlcs870Cc, &[]),
            (&PropellerCc, &[]),
            (&Propeller2Cc, &[]),
            (&S1c33Cc, &[]),
            (&H8500Cc, &[]),
            (&XaCc, &[]),
            (&SuperFxCc, &[]),
            (&S12zCc, &[]),
            (&CortusCc, &[]),
            (&EpiphanyCc, &[]),
            (&Ft32Cc, &[]),
            (&FrCc, &[]),
            (&A29kCc, &[]),
            (&NovaCc, &[]),
            (&TopSmCc, &[]),
            (&MePCc, &[]),
            (&Iq2000Cc, &[]),
            (&M88kCc, &[]),
            (&St20Cc, &[]),
            (&VisiumCc, &[]),
            (&Pdp11Cc, &[]),
            (&Upd7725Cc, &[]),
            (&ClipperCc, &[]),
            (&RompCc, &[]),
            (&Mn102Cc, &[]),
            (&Kr1878Cc, &[]),
        ];
        for (cc, preserved) in conventions {
            let killed = cc.killed_by_call();
            assert!(killed.contains(&cc.return_reg()), "{killed:?}");
            for arg in cc.arg_regs() {
                if preserved.contains(arg) {
                    continue;
                }
                assert!(killed.contains(arg), "{arg} missing from {killed:?}");
            }
        }
    }

    /// The killed sets the ABIs give: s390x preserves r6 (an argument
    /// register); Alpha's procedure value t12 (r27) and assembler temporary
    /// at (r28) are scratch; a MicroBlaze or Nios II call overwrites its
    /// link register (r15, ra).
    #[test]
    fn killed_sets_follow_their_abis() {
        assert!(!S390xCc.killed_by_call().contains(&"r6"));
        for reg in ["t12", "at"] {
            assert!(AlphaUnixCc.killed_by_call().contains(&reg), "{reg}");
        }
        assert!(MicroBlazeCc.killed_by_call().contains(&"r15"));
        assert!(Nios2Cc.killed_by_call().contains(&"ra"));
    }
}

#[cfg(test)]
mod wide_return_tests {
    use super::*;

    /// The pair lists the low word first, whichever register holds it: the
    /// manuals put the low word of a 64-bit integer in r0 / v0 / eax on a
    /// little-endian target and in the other register of the pair on a
    /// big-endian one (PowerPC's r3 is the high word).
    #[test]
    fn the_pair_is_ordered_low_word_first_for_the_targets_byte_order() {
        use Endianness::{Big, Little};
        assert_eq!(Cdecl32Cc.wide_return_regs(Little), Some(["eax", "edx"]));
        assert_eq!(Stdcall32Cc.wide_return_regs(Little), Some(["eax", "edx"]));
        assert_eq!(Arm32Cc.wide_return_regs(Little), Some(["r0", "r1"]));
        assert_eq!(Arm32Cc.wide_return_regs(Big), Some(["r1", "r0"]));
        assert_eq!(MipsO32Cc.wide_return_regs(Little), Some(["v0", "v1"]));
        assert_eq!(MipsO32Cc.wide_return_regs(Big), Some(["v1", "v0"]));
        assert_eq!(PpcElfCc.wide_return_regs(Big), Some(["r4", "r3"]));
        assert_eq!(PpcElfCc.wide_return_regs(Little), None);
        assert_eq!(Riscv32Cc.wide_return_regs(Little), Some(["a0", "a1"]));
        assert_eq!(Riscv32Cc.wide_return_regs(Big), Some(["a1", "a0"]));
        assert_eq!(Riscv64Cc.wide_return_regs(Little), None);
        assert_eq!(Lm32Cc.wide_return_regs(Little), Some(["r2", "r1"]));
        assert_eq!(Lm32Cc.wide_return_regs(Big), Some(["r1", "r2"]));
        assert_eq!(Mn103Cc.wide_return_regs(Little), Some(["D0", "D1"]));
        assert_eq!(Tc32Cc.wide_return_regs(Little), Some(["r0", "r1"]));
        assert_eq!(VideoCore4Cc.wide_return_regs(Little), Some(["r0", "r1"]));
        assert_eq!(I860Cc.wide_return_regs(Little), Some(["r16", "r17"]));
        assert_eq!(V30mzCc.wide_return_regs(Little), Some(["AX", "DX"]));
        assert_eq!(V810Cc.wide_return_regs(Little), Some(["r10", "r11"]));
    }

    /// A 64-bit target returns the whole value in one register; it has no pair.
    #[test]
    fn a_64_bit_convention_has_no_pair() {
        for cc in [
            &Win64Cc as &dyn CallingConvention,
            &SysV64Cc,
            &Aarch64Cc,
            &Mips64Cc,
            &LoongArch64Cc,
        ] {
            assert_eq!(cc.wide_return_regs(Endianness::Little), None);
        }
    }

    /// A 32-bit target whose convention gave no pair would let a verifier skip
    /// the second return register without saying so; every one that exists
    /// today names its pair.
    #[test]
    fn ppc64_elf_cc_uses_64bit_parameter_area_and_has_no_return_pair() {
        let be = Ppc64ElfCc::big_endian();
        let le = Ppc64ElfCc::little_endian();
        assert_eq!(be.wide_return_regs(Endianness::Big), None);
        assert_eq!(le.wide_return_regs(Endianness::Little), None);
        assert_eq!(be.stack_arg_offset(0), 0x70);
        assert_eq!(be.stack_arg_offset(1), 0x78);
        assert_eq!(le.stack_arg_offset(0), 0x60);
        assert_eq!(le.stack_arg_offset(1), 0x68);
        assert!(be.killed_by_call().contains(&"CTR"));
        assert!(!be.killed_by_call().contains(&"r2"));
    }

    #[test]
    fn every_32_bit_arch_names_its_pair() {
        use crate::arch::ArchInfo;
        for arch in [
            ArchInfo::x86_32(),
            ArchInfo::x86_32_win(),
            ArchInfo::arm32(),
            ArchInfo::mips32be(),
            ArchInfo::mips32le(),
            ArchInfo::ppc32(),
            ArchInfo::riscv32(),
            ArchInfo::lm32(true),
            ArchInfo::lm32(false),
            ArchInfo::mn103("mn10300:LE:32:default"),
            ArchInfo::tc32(),
            ArchInfo::videocore4(),
            ArchInfo::i860("i860:LE:32:XP"),
            ArchInfo::v810(),
        ] {
            assert_eq!(arch.pointer_size, 4, "{}", arch.name);
            assert!(
                arch.cc.wide_return_regs(arch.endian).is_some(),
                "{} returns a 64-bit integer in two registers but names no pair",
                arch.name
            );
        }
    }

    /// Every register of a pair is one the callee may leave holding anything.
    #[test]
    fn a_pair_is_inside_the_killed_set() {
        for (cc, endian) in [
            (&Cdecl32Cc as &dyn CallingConvention, Endianness::Little),
            (&Stdcall32Cc, Endianness::Little),
            (&Arm32Cc, Endianness::Little),
            (&MipsO32Cc, Endianness::Big),
            (&PpcElfCc, Endianness::Big),
            (&Riscv32Cc, Endianness::Little),
            (&Lm32Cc, Endianness::Little),
            (&Mn103Cc, Endianness::Little),
            (&Tc32Cc, Endianness::Little),
            (&VideoCore4Cc, Endianness::Little),
            (&I860Cc, Endianness::Little),
            (&V810Cc, Endianness::Little),
        ] {
            let killed = cc.killed_by_call();
            for reg in cc.wide_return_regs(endian).expect("a pair") {
                assert!(killed.contains(&reg), "{reg} missing from {killed:?}");
            }
        }
    }
}

#[cfg(test)]
mod cspec_parity_tests {
    use crate::arch::ArchInfo;

    fn cspec_doc(language_id: &str) -> fission_cspec::CspecDocument {
        let root = fission_cspec::apply::sleigh_languages_root();
        for compiler in ["default", "gcc", "d64"] {
            if let Some(path) =
                fission_cspec::loader::cspec_path_for_pair(&root, language_id, compiler)
                && path.exists()
            {
                return fission_cspec::CspecDocument::parse_file(&path)
                    .unwrap_or_else(|| panic!("parse cspec {path:?} for {language_id}"));
            }
        }
        panic!("no cspec for {language_id} under {root:?}");
    }

    fn integer_inputs(proto: &fission_cspec::CspecPrototype) -> Vec<String> {
        proto
            .input
            .iter()
            .filter_map(|p| match p {
                fission_cspec::CspecPentry::Register {
                    name,
                    metatype,
                    storage,
                    ..
                } if metatype.as_deref() != Some("float") && storage.is_none() => {
                    Some(name.clone())
                }
                _ => None,
            })
            .collect()
    }

    fn output_registers(proto: &fission_cspec::CspecPrototype) -> Vec<String> {
        let mut out = Vec::new();
        for p in &proto.output {
            match p {
                fission_cspec::CspecPentry::Register { name, .. } => out.push(name.clone()),
                fission_cspec::CspecPentry::OutputJoin { register_names } => {
                    out.extend(register_names.iter().cloned());
                }
                _ => {}
            }
        }
        out
    }

    /// The trait tables in this file are hand-written; every register a
    /// convention names must be one the `.cspec` default prototype passes or
    /// returns, and must be present in the emulator's `gp_regs` inventory.
    #[test]
    fn convention_tables_match_checked_in_cspecs_and_arch_inventories() {
        let cases: Vec<(ArchInfo, &str)> = vec![
            (ArchInfo::arm32(), "ARM:LE:32:v7"),
            (ArchInfo::arm32be(), "ARM:BE:32:v7"),
            (ArchInfo::riscv32(), "RISCV:LE:32:default"),
            (ArchInfo::riscv64(), "RISCV:LE:64:default"),
            (ArchInfo::mips64be(), "MIPS:BE:64:default"),
            (ArchInfo::mips64le(), "MIPS:LE:64:default"),
            (ArchInfo::loongarch64(), "Loongarch:LE:64:lp64d"),
            (ArchInfo::alpha_nt(), "21264:LE:64:nt"),
            (ArchInfo::alpha_vms(), "21264:LE:64:vms"),
            (ArchInfo::lm32(false), "lm32:LE:32:default"),
            (ArchInfo::lm32(true), "lm32:BE:32:default"),
            (ArchInfo::evm(), "EVM:BE:32:Cancun"),
            (ArchInfo::jvm(), "JVM:BE:32:default"),
            (
                ArchInfo::dalvik("Dalvik:LE:32:default"),
                "Dalvik:LE:32:default",
            ),
            (ArchInfo::w65816(), "65816:LE:16:default"),
            (
                ArchInfo::m6800("MC6800:BE:16:default"),
                "MC6800:BE:16:default",
            ),
            (
                ArchInfo::mn103("mn10300:LE:32:default"),
                "mn10300:LE:32:default",
            ),
            (ArchInfo::tc32(), "TC32:LE:32:default"),
            (ArchInfo::videocore4(), "vc4:LE:32:default"),
            (ArchInfo::i860("i860:LE:32:XP"), "i860:LE:32:XP"),
            (ArchInfo::i860("i860:LE:32:XR"), "i860:LE:32:XR"),
            (
                ArchInfo::rabbit("Rabbit2000:LE:16:default"),
                "Rabbit2000:LE:16:default",
            ),
            (ArchInfo::pdk("pdk13:LE:16:default"), "pdk13:LE:16:default"),
            (ArchInfo::cpython312(), "CPython:LE:32:3.12"),
            (ArchInfo::lua("Lua:LE:32:5.4"), "Lua:LE:32:5.4"),
            (ArchInfo::v30mz(), "V30MZ:LE:16:default"),
            (ArchInfo::n64rsp(), "RSP:BE:32:default"),
            (ArchInfo::chip8("CHIP8:BE:16:VIP"), "CHIP8:BE:16:VIP"),
            (ArchInfo::chip8("CHIP8:BE:16:SCHIP"), "CHIP8:BE:16:SCHIP"),
            (ArchInfo::sm83(), "SM83:LE:16:default"),
            (ArchInfo::v810(), "V810:LE:32:default"),
            (
                ArchInfo::cdp1802("CDP1802:BE:16:default"),
                "CDP1802:BE:16:default",
            ),
            (ArchInfo::intel8008(), "8008:LE:16:default"),
            (ArchInfo::intel4004(), "4004:LE:16:default"),
            (ArchInfo::uxn(), "Uxn:BE:16:default"),
            (ArchInfo::ez80_adl(), "eZ80:LE:24:ADL"),
            (ArchInfo::ez80_z80(), "eZ80:LE:24:Z80"),
            (ArchInfo::z8("Z8:BE:16:default", false), "Z8:BE:16:default"),
            (ArchInfo::z8("Z8:BE:16:extstack", true), "Z8:BE:16:extstack"),
            (
                ArchInfo::spc700("spc700:LE:16:default"),
                "spc700:LE:16:default",
            ),
            (ArchInfo::spc700("spc700:LE:16:65816"), "spc700:LE:16:65816"),
            (ArchInfo::s1c88(), "S1C88:LE:16:default"),
            (ArchInfo::s2650(), "2650:BE:16:default"),
            (ArchInfo::tms9900(), "TMS9900:BE:16:default"),
            (ArchInfo::moxie(true), "moxie:BE:32:default"),
            (ArchInfo::moxie(false), "moxie:LE:32:default"),
            (ArchInfo::sam8("SAM8:BE:16:default"), "SAM8:BE:16:default"),
            (
                ArchInfo::sam8("SAM88RCRI:BE:16:default"),
                "SAM88RCRI:BE:16:default",
            ),
            (ArchInfo::scmp(), "SCMP:LE:16:default"),
            (
                ArchInfo::picoblaze("KCPSM3:BE:24:default"),
                "KCPSM3:BE:24:default",
            ),
            (
                ArchInfo::picoblaze("KCPSM6:BE:24:default"),
                "KCPSM6:BE:24:default",
            ),
            (ArchInfo::vmu("LC8670:LE:8:VMU"), "LC8670:LE:8:VMU"),
            (
                ArchInfo::vmu("LC8670:LE:8:VMU-dynamic"),
                "LC8670:LE:8:VMU-dynamic",
            ),
            (
                ArchInfo::z8000("Z8001:BE:32:segmented", true),
                "Z8001:BE:32:segmented",
            ),
            (
                ArchInfo::z8000("Z8002:BE:16:default", false),
                "Z8002:BE:16:default",
            ),
            (
                ArchInfo::nec78k0("78K0:LE:16:default"),
                "78K0:LE:16:default",
            ),
            (
                ArchInfo::nec78k0("78K0S:LE:16:default"),
                "78K0S:LE:16:default",
            ),
            (ArchInfo::huc6280(), "HuC6280:LE:16:default"),
            (ArchInfo::st7("ST7:BE:16:default"), "ST7:BE:16:default"),
            (ArchInfo::st7("ST72:BE:16:default"), "ST72:BE:16:default"),
            (
                ArchInfo::melps740("MELPS740:LE:16:default"),
                "MELPS740:LE:16:default",
            ),
            (
                ArchInfo::melps740("MELPS740:LE:16:muldiv"),
                "MELPS740:LE:16:muldiv",
            ),
            (
                ArchInfo::melps740("MELPS740:LE:16:wit"),
                "MELPS740:LE:16:wit",
            ),
            (
                ArchInfo::stm8("STM8:BE:24:default", 3),
                "STM8:BE:24:default",
            ),
            (
                ArchInfo::stm8("STM8:BE:16:default", 2),
                "STM8:BE:16:default",
            ),
            (ArchInfo::konami(), "KONAMI:BE:16:default"),
            (ArchInfo::z380(), "Z380:LE:32:default"),
            (ArchInfo::s1c6200(), "S1C6200:BE:16:default"),
            (ArchInfo::xavix(), "XaviX:LE:24:default"),
            (ArchInfo::tlcs90(), "TLCS90:LE:16:default"),
            (ArchInfo::f2mc16(), "F2MC:LE:24:default"),
            (
                ArchInfo::m7700("M7700:LE:24:default"),
                "M7700:LE:24:default",
            ),
            (
                ArchInfo::m7900("M7900:LE:24:default"),
                "M7900:LE:24:default",
            ),
            (ArchInfo::m7900("M7900:LE:24:DPR4"), "M7900:LE:24:DPR4"),
            (ArchInfo::st9("ST9:BE:16:default"), "ST9:BE:16:default"),
            (ArchInfo::st9("ST9:BE:24:ST9+"), "ST9:BE:24:ST9+"),
            (ArchInfo::f8("F8:BE:16:default"), "F8:BE:16:default"),
            (ArchInfo::f8("F8:BE:16:F3850"), "F8:BE:16:F3850"),
            (ArchInfo::f8("F8:BE:16:MK3870"), "F8:BE:16:MK3870"),
            (ArchInfo::f8("F8:BE:16:F3870"), "F8:BE:16:F3870"),
            (ArchInfo::f8("F8:BE:16:MK3873"), "F8:BE:16:MK3873"),
            (ArchInfo::tlcs900h(), "TLCS900H:LE:32:default"),
            (ArchInfo::upd78(), "upd78:LE:16:default"),
            (ArchInfo::upd7810(), "uPD7810:LE:16:default"),
            (
                ArchInfo::tms320c1x("TMS320C1x:BE:16:default", true),
                "TMS320C1x:BE:16:default",
            ),
            (
                ArchInfo::tms320c1x("TMS320C1x:LE:16:default", false),
                "TMS320C1x:LE:16:default",
            ),
            (
                ArchInfo::tlcs870("TLCS870:LE:16:default"),
                "TLCS870:LE:16:default",
            ),
            (
                ArchInfo::tlcs870("TLCS870C:LE:16:default"),
                "TLCS870C:LE:16:default",
            ),
            (ArchInfo::propeller(), "propeller:LE:16:default"),
            (ArchInfo::propeller2(), "propeller2:LE:32:default"),
            (
                ArchInfo::h8500("H8500:BE:24:maximum", 4),
                "H8500:BE:24:maximum",
            ),
            (
                ArchInfo::h8500("H8500:BE:16:minimum", 2),
                "H8500:BE:16:minimum",
            ),
            (ArchInfo::xa("XA:LE:24:default"), "XA:LE:24:default"),
            (ArchInfo::xa("XA:LE:24:page0"), "XA:LE:24:page0"),
            (ArchInfo::superfx(), "SuperFX:LE:24:default"),
            (ArchInfo::s12z(), "S12Z:BE:24:default"),
            (ArchInfo::cortus(), "Cortus:LE:32:APS3"),
            (ArchInfo::epiphany(), "epiphany:LE:32:default"),
            (ArchInfo::ft32(), "ft32:LE:32:default"),
            (ArchInfo::fr(), "FR:BE:32:default"),
            (ArchInfo::a29k(true), "a29k:BE:32:default"),
            (ArchInfo::a29k(false), "a29k:LE:32:default"),
            (ArchInfo::nova(), "Nova:BE:16:default"),
            (ArchInfo::topsm(), "topsm:LE:16:default"),
            (ArchInfo::mep(true), "MeP:BE:32:default"),
            (ArchInfo::mep(false), "MeP:LE:32:default"),
            (ArchInfo::iq2000(), "iq2000:BE:32:default"),
            (ArchInfo::m88k(), "88000:BE:32:default"),
            (ArchInfo::st20(), "ST20:LE:32:default"),
            (ArchInfo::visium(), "visium:BE:32:default"),
            (ArchInfo::pdp11(), "PDP-11:LE:16:default"),
            (
                ArchInfo::upd7725("uPD7725:LE:16:default"),
                "uPD7725:LE:16:default",
            ),
            (
                ArchInfo::upd7725("uPD96050:LE:16:default"),
                "uPD96050:LE:16:default",
            ),
            (ArchInfo::clipper(), "clipper:LE:32:default"),
            (ArchInfo::romp(), "ROMP:BE:32:default"),
            (ArchInfo::mn102(), "MN102:BE:24:default"),
            (ArchInfo::kr1878(), "KR1878:LE:16:default"),
            (ArchInfo::adsp218x(), "ADSP218x:BE:16:default"),
            (ArchInfo::c7x("C7x:LE:64:C7100"), "C7x:LE:64:C7100"),
            (ArchInfo::c7x("C7x:LE:64:C7120"), "C7x:LE:64:C7120"),
            (ArchInfo::c7x("C7x:LE:64:C7504"), "C7x:LE:64:C7504"),
            (ArchInfo::c7x("C7x:LE:64:C7524"), "C7x:LE:64:C7524"),
            (ArchInfo::cil(), "CIL:LE:64:default"),
            (
                ArchInfo::dsp56000("DSP56000:BE:16:default"),
                "DSP56000:BE:16:default",
            ),
            (
                ArchInfo::dsp56000("DSP56000:BE:16:DSP56156"),
                "DSP56000:BE:16:DSP56156",
            ),
            (
                ArchInfo::dsp56300("DSP56300:LE:24:default"),
                "DSP56300:LE:24:default",
            ),
            (
                ArchInfo::dsp56300("DSP56300:LE:24:modulo"),
                "DSP56300:LE:24:modulo",
            ),
            (ArchInfo::esrl(), "ESR-L:LE:20:default"),
            (ArchInfo::frv_arch(), "FRV:BE:32:default"),
            (ArchInfo::javacard(), "JavaCard:BE:16:3.1"),
            (ArchInfo::jieli(), "q32s:LE:32:default"),
            (ArchInfo::kvx("KVX:LE:64:kv3-1"), "KVX:LE:64:kv3-1"),
            (ArchInfo::kvx("KVX:LE:64:kv3-2"), "KVX:LE:64:kv3-2"),
            (
                ArchInfo::mc68hc16("68HC16:BE:24:cpu16"),
                "68HC16:BE:24:cpu16",
            ),
            (
                ArchInfo::mc68hc16("68HC16:BE:24:default"),
                "68HC16:BE:24:default",
            ),
            (ArchInfo::mc68hc16("68HC16:BE:24:JTEC"), "68HC16:BE:24:JTEC"),
            (ArchInfo::meta(), "META:LE:32:default"),
            (ArchInfo::multos(), "MULTOS:BE:16:MEL"),
            (ArchInfo::nd100(), "ND100:BE:16:default"),
            (ArchInfo::nfp(), "NFP:LE:32:ME28"),
            (
                ArchInfo::ns32000("NS32016:LE:32:default"),
                "NS32016:LE:32:default",
            ),
            (
                ArchInfo::ns32000("NS32016:LE:32:NS32532"),
                "NS32016:LE:32:NS32532",
            ),
            (ArchInfo::pic16f153xx(), "PIC-16:LE:16:PIC-16F153xx"),
            (ArchInfo::pxf(), "PXF:BE:16:NSE-100"),
            (ArchInfo::r32c(), "R32C:LE:32:default"),
            (ArchInfo::radeon_f32(true), "F32:BE:64:default"),
            (ArchInfo::radeon_f32(false), "F32:LE:64:default"),
            (ArchInfo::s1c(), "S1C17:LE:24:default"),
            (ArchInfo::s1c33(), "S1C33:LE:32:default"),
            (ArchInfo::sh5(true), "SH5:BE:64:SHmedia"),
            (ArchInfo::sh5(false), "SH5:LE:64:SHmedia"),
            (ArchInfo::sharc(), "SHARC:BE:32:214xx"),
            (ArchInfo::si4440(), "8051:BE:24:si4440"),
            (ArchInfo::starcore(), "StarCore:LE:32:SC140"),
            (ArchInfo::tilegx(), "TILEGX:LE:64:default"),
            (ArchInfo::tilepro(), "TILEPRO:LE:32:default"),
            (ArchInfo::tms320c24x(false), "TMS320c24x:LE:16:default"),
            (ArchInfo::tms320c24x(true), "TMS320c24x:BE:16:default"),
            (
                ArchInfo::tms320c2x("TMS320C2x:BE:16:default"),
                "TMS320C2x:BE:16:default",
            ),
            (
                ArchInfo::tms320c2x("TMS320C2x:LE:16:default"),
                "TMS320C2x:LE:16:default",
            ),
            (
                ArchInfo::tms320c2x("TMS320C5x:BE:16:default"),
                "TMS320C5x:BE:16:default",
            ),
            (
                ArchInfo::tms320c2x("TMS320C5x:LE:16:default"),
                "TMS320C5x:LE:16:default",
            ),
            (ArchInfo::tms320c3x(), "TMS320C3x:LE:32:default"),
            (ArchInfo::tms320c54x(), "TMS320C54x:BE:16:default"),
            (
                ArchInfo::tms34010("tms34010:LE:32:default"),
                "tms34010:LE:32:default",
            ),
            (
                ArchInfo::tms34010("tms34020:LE:32:default"),
                "tms34020:LE:32:default",
            ),
            (
                ArchInfo::teaklite("oakdsp:LE:16:default"),
                "oakdsp:LE:16:default",
            ),
            (
                ArchInfo::teaklite("oakdsp:LE:16:modulo"),
                "oakdsp:LE:16:modulo",
            ),
            (
                ArchInfo::teaklite("teak:LE:16:default"),
                "teak:LE:16:default",
            ),
            (ArchInfo::teaklite("teak:LE:16:modulo"), "teak:LE:16:modulo"),
            (ArchInfo::v60(), "V60:LE:32:default"),
            (ArchInfo::v8ignition(), "V8Ignition:LE:32:13.6"),
            (ArchInfo::we32100(), "WE32100:BE:32:default"),
            (ArchInfo::unsp(), "unsp:LE:16:default"),
            (ArchInfo::arc32(true), "ARC:BE:32:ARCompact"),
            (ArchInfo::arc32(false), "ARC:LE:32:ARCompact"),
            (ArchInfo::arc32(true), "ARC:BE:32:ARCv2"),
            (ArchInfo::arc32(false), "ARC:LE:32:ARCv2"),
            (ArchInfo::nanomips(true), "nanoMIPS:BE:32:default"),
            (ArchInfo::nanomips(false), "nanoMIPS:LE:32:default"),
        ];
        for (arch, language_id) in cases {
            let doc = cspec_doc(language_id);
            let proto = doc.default_proto.as_ref().expect("default prototype");
            let expected_inputs = integer_inputs(proto);
            assert_eq!(
                arch.cc.arg_regs(),
                expected_inputs
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .as_slice(),
                "{language_id}: arg_regs disagree with .cspec input"
            );
            let outputs = output_registers(proto);
            if !outputs.is_empty() {
                assert!(
                    outputs
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(arch.cc.return_reg())),
                    "{language_id}: return_reg {} not in .cspec outputs {outputs:?}",
                    arch.cc.return_reg()
                );
            } else if expected_inputs.is_empty() {
                // 65816/65816.cspec declares `type="unknown"` with empty input/output.
                assert_eq!(arch.cc.arg_regs(), &[] as &[&str], "{language_id}");
            }
            // Every argument/return/killed register is in the arch inventory
            // (apart from the stack pointer and return address, which ArchInfo
            // names separately).
            let inventory: Vec<String> = arch
                .gp_regs
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .chain([arch.sp_reg.to_ascii_lowercase()])
                .collect();
            let mut named: Vec<&str> = Vec::new();
            named.extend(arch.cc.arg_regs());
            named.push(arch.cc.return_reg());
            named.extend(arch.cc.killed_by_call());
            if let Some(reg) = arch.cc.return_addr_reg() {
                named.push(reg);
            }
            for reg in named {
                assert!(
                    inventory.contains(&reg.to_ascii_lowercase()),
                    "{language_id}: convention register `{reg}` missing from ArchInfo gp_regs"
                );
            }
        }
    }
}
