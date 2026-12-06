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

    /// Constant the ABI subtracts from the stack pointer: the frame lives at
    /// `sp + stack_bias()`. SPARC V9 uses 2047 (0x7ff); every other ABI 0.
    fn stack_bias(&self) -> u64 {
        0
    }

    /// The callee returns to `return_addr_reg() + return_addr_offset()`.
    /// SPARC `call` leaves the call's own address in `%o7` and `ret`/`retl`
    /// jump to `%o7 + 8` (past the delay slot); link-register ABIs that hold
    /// the return address itself use 0.
    fn return_addr_offset(&self) -> u64 {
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
        Some("lr")
    }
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

/// RISC-V 64-bit LP64 ABI (`a0`–`a7`, return in `a0`, return address in `ra`)
pub struct Riscv64Cc;
impl CallingConvention for Riscv64Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "ra", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "a0", "a1", "a2", "a3", "a4", "a5",
            "a6", "a7",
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

/// RISC-V 32-bit ILP32 ABI (`a0`–`a7`, return in `a0`, return address in `ra`)
pub struct Riscv32Cc;
impl CallingConvention for Riscv32Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "ra", "t0", "t1", "t2", "t3", "t4", "t5", "t6", "a0", "a1", "a2", "a3", "a4", "a5",
            "a6", "a7",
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

/// LoongArch 64-bit LP64 ABI (`a0`–`a7`, return in `a0`, return address in `ra`)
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

/// MIPS64 N64 ABI (`a0`–`a3`, `t0`–`t3` in Ghidra SLA `$4..$11`, return in `v0`, link in `ra`)
pub struct Mips64Cc;
impl CallingConvention for Mips64Cc {
    fn killed_by_call(&self) -> &[&'static str] {
        &[
            "AT", "V0", "V1", "A0", "A1", "A2", "A3", "T0", "T1", "T2", "T3", "T4", "T5", "T6",
            "T7", "T8", "T9", "RA",
        ]
    }
    fn arg_regs(&self) -> &[&'static str] {
        &["A0", "A1", "A2", "A3", "T0", "T1", "T2", "T3"]
    }
    fn return_reg(&self) -> &'static str {
        "V0"
    }
    fn return_addr_reg(&self) -> Option<&'static str> {
        Some("RA")
    }
    fn stack_arg_offset(&self, n: usize) -> u64 {
        n as u64 * 8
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
        let conventions: [&dyn CallingConvention; 15] = [
            &Win64Cc,
            &SysV64Cc,
            &Cdecl32Cc,
            &Stdcall32Cc,
            &Aarch64Cc,
            &Arm32Cc,
            &MipsO32Cc,
            &Mips64Cc,
            &PpcElfCc,
            &Riscv64Cc,
            &Riscv32Cc,
            &LoongArch64Cc,
            &LoongArch32Cc,
            &Sparc64Cc,
            &Sparc32Cc,
        ];
        for cc in conventions {
            let killed = cc.killed_by_call();
            assert!(killed.contains(&cc.return_reg()), "{killed:?}");
            for arg in cc.arg_regs() {
                assert!(killed.contains(arg), "{arg} missing from {killed:?}");
            }
        }
    }
}
