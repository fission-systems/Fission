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
    /// `rtsd r15, 8` returns past the call and its delay slot; link-register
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
        // `wsprintf` is the one `cdecl` export of USER32: the caller pops.
        | "wsprintfA" => Some(0),

        // 1 arg (4 bytes)
        "LoadLibraryA"
        | "LoadLibraryW"
        | "FreeLibrary"
        | "GetStdHandle"
        | "AttachConsole"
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
        | "FreeEnvironmentStringsA"
        | "FreeEnvironmentStringsW"
        | "ExitProcess"
        | "ExitThread"
        | "Sleep"
        | "GetSystemTimeAsFileTime"
        | "GetSystemTimePreciseAsFileTime"
        | "GetSystemTime"
        | "GetLocalTime"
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
        | "GetCPInfo"
        | "LocalAlloc"
        | "GlobalAlloc"
        | "lopen" => Some(8),

        // 3 args (12 bytes)
        "LoadLibraryExA"
        | "LoadLibraryExW"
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
        | "LoadStringA" | "SetFilePointer" => Some(16),

        // 5 args / 20 bytes
        "VirtualAllocEx" | "WriteConsoleA" | "WriteConsoleW" | "WriteFile" | "ReadConsoleA"
        | "ReadConsoleW" | "ReadFile" | "SetFilePointerEx" | "GetStringTypeW" | "RegOpenKeyExA"
        | "RegOpenKeyExW" => Some(20),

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
        Some("r14")
    } // LR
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
            "r0", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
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
        let conventions: [(&dyn CallingConvention, &[&str]); 31] = [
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
            (&CskyV2Cc, &[]),
            (&CskyV1Cc, &[]),
            (&BlackfinCc, &[]),
            (&Rl78Cc, &[]),
            (&PruCc, &[]),
            (&M32rCc, &[]),
            (&SpuCc, &[]),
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
    }

    /// A 64-bit target returns the whole value in one register; it has no pair.
    #[test]
    fn a_64_bit_convention_has_no_pair() {
        for cc in [&Win64Cc as &dyn CallingConvention, &SysV64Cc, &Aarch64Cc] {
            assert_eq!(cc.wide_return_regs(Endianness::Little), None);
        }
    }

    /// A 32-bit target whose convention gave no pair would let a verifier skip
    /// the second return register without saying so; every one that exists
    /// today names its pair.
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
        ] {
            let killed = cc.killed_by_call();
            for reg in cc.wide_return_regs(endian).expect("a pair") {
                assert!(killed.contains(&reg), "{reg} missing from {killed:?}");
            }
        }
    }
}
