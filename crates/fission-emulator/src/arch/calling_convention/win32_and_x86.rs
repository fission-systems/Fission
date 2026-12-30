use super::{CallingConvention, Endianness, TypedAbi};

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
    fn fp_return_regs(&self) -> Option<&'static [&'static str]> {
        Some(&["ST0"])
    }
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
    fn fp_return_regs(&self) -> Option<&'static [&'static str]> {
        Some(&["ST0"])
    }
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
        | "HeapSetInformation" | "RtlReAllocateHeap" | "MessageBoxA" | "MessageBoxW"
        | "GetPrivateProfileIntA"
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
