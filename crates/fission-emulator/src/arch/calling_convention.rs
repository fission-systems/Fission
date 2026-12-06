/// Describes how a particular ABI passes arguments, receives return values,
/// and manages the return address for HLE function interception.
pub trait CallingConvention: Send + Sync {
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
}

// --- Concrete implementations ---

/// x86-64 Windows ABI (Win64 / MSVC fastcall)
/// Integer args: RCX, RDX, R8, R9; shadow space = 0x20 bytes
pub struct Win64Cc;
impl CallingConvention for Win64Cc {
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
}

/// Callee-cleaned stack byte count (`ret N`) for 32-bit Windows `__stdcall` APIs.
/// Returns `0` for `cdecl` CRT routines (`malloc`, `printf`, `memcpy`, etc.) or zero-arg Win32 APIs.
pub fn win32_stdcall_pop_bytes(func_name: &str) -> u64 {
    let base = func_name
        .rsplit_once('!')
        .or_else(|| func_name.rsplit_once('.'))
        .map(|(_, sym)| sym)
        .unwrap_or(func_name);
    if let Some((_, suffix)) = base.rsplit_once('@') {
        if let Ok(bytes) = suffix.parse::<u64>() {
            return bytes;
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
        | "GetConsoleOutputCP" => 0,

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
        | "SuspendThread" => 4,

        // 2 args (8 bytes)
        "GetProcAddress"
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
        | "GetCPInfo" => 8,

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
        | "GetEnvironmentVariableW" => 12,

        // 4 args (16 bytes)
        "SetFilePointer" | "VirtualAlloc" | "VirtualProtect" | "VirtualFreeEx" | "HeapReAlloc"
        | "RtlReAllocateHeap" | "MessageBoxA" | "MessageBoxW" => 16,

        // 5 args / 20 bytes
        "VirtualAllocEx" | "WriteConsoleA" | "WriteConsoleW" | "WriteFile" | "ReadConsoleA"
        | "ReadConsoleW" | "ReadFile" | "SetFilePointerEx" | "GetStringTypeW" | "RegOpenKeyExA"
        | "RegOpenKeyExW" => 20,

        // 6 args (24 bytes)
        "CreateThread"
        | "MultiByteToWideChar"
        | "LCMapStringA"
        | "LCMapStringW"
        | "RegQueryValueExA"
        | "RegQueryValueExW" => 24,

        // 7 args (28 bytes)
        "CreateFileA" | "CreateFileW" | "DuplicateHandle" => 28,

        // Thread and event objects.
        "SleepEx" | "GetExitCodeThread" => 8,
        "CreateEventA"
        | "CreateEventW"
        | "CreateEventExA"
        | "CreateEventExW"
        | "WaitForMultipleObjects" => 16,
        "WaitForMultipleObjectsEx" => 20,

        // 8 args (32 bytes)
        "WideCharToMultiByte" => 32,

        // 9 args (36 bytes)
        "LCMapStringEx" => 36,

        _ => 0,
    }
}

/// ARM64 / AArch64 AAPCS
/// Integer args: X0–X7; return address in LR (X30)
pub struct Aarch64Cc;
impl CallingConvention for Aarch64Cc {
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
pub struct PpcElfCc;
impl CallingConvention for PpcElfCc {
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
    fn killed_by_call(&self) -> &[&'static str] {
        &["r0", "r1", "r2", "r3", "r4", "r5", "r6", "r14"]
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
            "a5", "t8", "t9", "t10", "t11", "ra",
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
            "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12",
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
}

/// Altera/Intel Nios II 32-bit ABI
/// Integer args: r4–r7; return in r2; link register ra
pub struct Nios2Cc;
impl CallingConvention for Nios2Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14",
            "r15",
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
    /// to overwrite, under every convention that names its killed set.
    #[test]
    fn a_call_kills_its_argument_and_return_registers() {
        let conventions: [&dyn CallingConvention; 30] = [
            &Win64Cc,
            &SysV64Cc,
            &Cdecl32Cc,
            &Stdcall32Cc,
            &Aarch64Cc,
            &Arm32Cc,
            &MipsO32Cc,
            &PpcElfCc,
            &S390xCc,
            &AlphaUnixCc,
            &MicroBlazeCc,
            &Nios2Cc,
            &SuperH32Cc,
            &RxCc,
            &MmixCc,
            &VaxCc,
            &LanaiCc,
            &XcoreCc,
            &SbpfCc,
            &WasmCc,
            &EbcCc { arg_stride: 8 },
            &EbcCc { arg_stride: 4 },
            &AmdgpuCc,
            &ArcCc,
            &CskyV2Cc,
            &CskyV1Cc,
            &BlackfinCc,
            &Rl78Cc,
            &PruCc,
            &M32rCc,
        ];
        let mut all_conventions: Vec<&dyn CallingConvention> = conventions.to_vec();
        all_conventions.push(&SpuCc);
        for cc in all_conventions {
            let killed = cc.killed_by_call();
            assert!(killed.contains(&cc.return_reg()), "{killed:?}");
            for arg in cc.arg_regs() {
                assert!(killed.contains(arg), "{arg} missing from {killed:?}");
            }
        }
    }
}
