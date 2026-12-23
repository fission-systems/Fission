//! `PEB.Ldr`: the loader's module list, and the DLL images it points at.
//!
//! A program with no import table finds its APIs itself. It reads
//! `PEB->Ldr->InMemoryOrderModuleList`, picks a module by the hash of its
//! `BaseDllName`, walks that image's export directory and hashes each export
//! name. Shellcode, packers and some hand-written crackmes do this, and so
//! does anything that avoids a visible IAT. Without a module list the first
//! lookup returns null and the program calls address zero.
//!
//! This builds what that walk reads, in guest memory:
//!
//! * `PEB_LDR_DATA` with the three module lists, holding the executable,
//!   `ntdll.dll`, `kernel32.dll` and `KERNELBASE.dll` in the order Windows
//!   gives them;
//! * a minimal PE image for each DLL: DOS and NT headers, one section, and a
//!   real export directory (sorted names, ordinals, function RVAs);
//! * for every export a few bytes of code that jump to the same trampoline an
//!   IAT slot would hold, so the API runs through the existing HLE.
//!
//! The DLLs export the names below and nothing else. A name the emulator does
//! not model still resolves, then stops the run at the same place an
//! unmodelled import does. A name that is not listed does not resolve, as on
//! a Windows build that lacks it.

use anyhow::Result;

use crate::os::windows::imports::ImportTable;
use crate::os::windows::peb_teb::{PEB_ADDR_32, PEB_ADDR_64};
use crate::pcode::page_map::prot;
use crate::pcode::state::MachineState;

/// Each DLL image gets this much address space; the export directory of the
/// largest list fits well inside it.
const IMAGE_SPAN: u64 = 0x1_0000;
/// Where the headers end and the section starts.
const SECTION_RVA: u64 = 0x1000;
/// The loader's own data: the list heads, the entries and the name strings.
const LDR_DATA_SPAN: u64 = 0x4000;

struct DllSpec {
    name: &'static str,
    base_64: u64,
    base_32: u64,
    exports: &'static [&'static str],
}

const NTDLL_64: u64 = 0x7FF8_A000_0000;
const KERNEL32_64: u64 = 0x7FF8_9000_0000;
const KERNELBASE_64: u64 = 0x7FF8_8000_0000;
const USER32_64: u64 = 0x7FF8_7000_0000;
const ADVAPI32_64: u64 = 0x7FF8_6000_0000;
const WINMM_64: u64 = 0x7FF8_5000_0000;
const GDI32_64: u64 = 0x7FF8_4000_0000;
const OLE32_64: u64 = 0x7FF8_3000_0000;
const SHLWAPI_64: u64 = 0x7FF8_2000_0000;
const GDIPLUS_64: u64 = 0x7FF8_1000_0000;
const WS2_32_64: u64 = 0x7FF8_0000_0000;
const SHELL32_64: u64 = 0x7FF7_F000_0000;
const OLEAUT32_64: u64 = 0x7FF7_E000_0000;
const COMCTL32_64: u64 = 0x7FF7_D000_0000;
const VERSION_64: u64 = 0x7FF7_C000_0000;
const LDR_DATA_64: u64 = 0x7FF8_C000_0000;
const NTDLL_32: u64 = 0x7700_0000;
const KERNEL32_32: u64 = 0x7600_0000;
const KERNELBASE_32: u64 = 0x7500_0000;
const USER32_32: u64 = 0x7400_0000;
const ADVAPI32_32: u64 = 0x7300_0000;
const WINMM_32: u64 = 0x7200_0000;
const GDI32_32: u64 = 0x7100_0000;
// Skip 0x7000_0000 (unit tests treat it as an unmapped pointer).
const OLE32_32: u64 = 0x6F00_0000;
const SHLWAPI_32: u64 = 0x6E00_0000;
const GDIPLUS_32: u64 = 0x6D00_0000;
const WS2_32_32: u64 = 0x6C00_0000;
const SHELL32_32: u64 = 0x6B00_0000;
const OLEAUT32_32: u64 = 0x6A00_0000;
const COMCTL32_32: u64 = 0x6900_0000;
const VERSION_32: u64 = 0x6800_0000;
const LDR_DATA_32: u64 = 0x74F0_0000;

/// Windows order after the executable: ntdll, kernel32, KernelBase,
/// followed by commonly loaded Win32 system DLLs.
const DLLS: [DllSpec; 15] = [
    DllSpec {
        name: "ntdll.dll",
        base_64: NTDLL_64,
        base_32: NTDLL_32,
        exports: NTDLL_EXPORTS,
    },
    DllSpec {
        name: "kernel32.dll",
        base_64: KERNEL32_64,
        base_32: KERNEL32_32,
        exports: KERNEL32_EXPORTS,
    },
    DllSpec {
        name: "KERNELBASE.dll",
        base_64: KERNELBASE_64,
        base_32: KERNELBASE_32,
        exports: KERNEL32_EXPORTS,
    },
    DllSpec {
        name: "user32.dll",
        base_64: USER32_64,
        base_32: USER32_32,
        exports: USER32_EXPORTS,
    },
    DllSpec {
        name: "advapi32.dll",
        base_64: ADVAPI32_64,
        base_32: ADVAPI32_32,
        exports: ADVAPI32_EXPORTS,
    },
    DllSpec {
        name: "winmm.dll",
        base_64: WINMM_64,
        base_32: WINMM_32,
        exports: WINMM_EXPORTS,
    },
    DllSpec {
        name: "gdi32.dll",
        base_64: GDI32_64,
        base_32: GDI32_32,
        exports: GDI32_EXPORTS,
    },
    DllSpec {
        name: "ole32.dll",
        base_64: OLE32_64,
        base_32: OLE32_32,
        exports: OLE32_EXPORTS,
    },
    DllSpec {
        name: "shlwapi.dll",
        base_64: SHLWAPI_64,
        base_32: SHLWAPI_32,
        exports: SHLWAPI_EXPORTS,
    },
    DllSpec {
        name: "gdiplus.dll",
        base_64: GDIPLUS_64,
        base_32: GDIPLUS_32,
        exports: GDIPLUS_EXPORTS,
    },
    DllSpec {
        name: "ws2_32.dll",
        base_64: WS2_32_64,
        base_32: WS2_32_32,
        exports: WS2_32_EXPORTS,
    },
    DllSpec {
        name: "shell32.dll",
        base_64: SHELL32_64,
        base_32: SHELL32_32,
        exports: SHELL32_EXPORTS,
    },
    DllSpec {
        name: "oleaut32.dll",
        base_64: OLEAUT32_64,
        base_32: OLEAUT32_32,
        exports: OLEAUT32_EXPORTS,
    },
    DllSpec {
        name: "comctl32.dll",
        base_64: COMCTL32_64,
        base_32: COMCTL32_32,
        exports: COMCTL32_EXPORTS,
    },
    DllSpec {
        name: "version.dll",
        base_64: VERSION_64,
        base_32: VERSION_32,
        exports: VERSION_EXPORTS,
    },
];

/// `name` without a trailing `suffix`, compared ASCII case-insensitively.
///
/// Guest names are decoded from UTF-16, so the split point can fall inside a
/// multi-byte character; a checked split never panics on it.
pub(super) fn strip_suffix_ignore_ascii_case<'a>(name: &'a str, suffix: &str) -> Option<&'a str> {
    let split = name.len().checked_sub(suffix.len())?;
    let (stem, tail) = (name.get(..split)?, name.get(split..)?);
    tail.eq_ignore_ascii_case(suffix).then_some(stem)
}

/// Return the mapped PE image base for a DLL installed by [`install`], or
/// `None` if the module is not mapped in guest memory.
///
/// Matches Windows loader lookup conventions: strips directory prefixes,
/// compares ASCII case-insensitively, and accepts names without `.dll`.
pub(super) fn module_base(name: &str, is_64bit: bool) -> Option<u64> {
    let base = name.rsplit(['\\', '/']).next().unwrap_or(name).trim();
    if base.is_empty() {
        return None;
    }
    let stem = strip_suffix_ignore_ascii_case(base, ".dll").unwrap_or(base);
    DLLS.iter()
        .find(|spec| {
            let spec_stem = strip_suffix_ignore_ascii_case(spec.name, ".dll").unwrap_or(spec.name);
            stem.eq_ignore_ascii_case(spec_stem)
        })
        .map(|spec| if is_64bit { spec.base_64 } else { spec.base_32 })
}

/// Return the mapped module base that contains `address`, if any.
pub(super) fn module_containing(address: u64, is_64bit: bool) -> Option<u64> {
    DLLS.iter()
        .map(|spec| if is_64bit { spec.base_64 } else { spec.base_32 })
        .find(|&base| address >= base && address < base.saturating_add(IMAGE_SPAN))
}

/// Return the mapped export stub VA for `symbol` inside the DLL loaded at
/// `dll_base`, if that DLL is one of the synthetic system images installed by
/// [`install`] and exports `symbol`.
pub(super) fn export_stub_address(dll_base: u64, symbol: &str, is_64bit: bool) -> Option<u64> {
    let spec = DLLS
        .iter()
        .find(|s| (if is_64bit { s.base_64 } else { s.base_32 }) == dll_base)?;
    let mut names: Vec<&str> = spec.exports.to_vec();
    names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    names.dedup();
    let idx = names
        .binary_search_by(|n| n.as_bytes().cmp(symbol.as_bytes()))
        .ok()?;
    let stub_len = if is_64bit { 16u64 } else { 8 };
    Some(dll_base + SECTION_RVA + (idx as u64) * stub_len)
}

/// Redirect IAT slots belonging to mapped system DLLs (`ntdll`, `kernel32`,
/// `KERNELBASE`) from bare magic trampoline addresses to their real export
/// stubs inside those mapped PE images. Calling a slot still reaches the exact
/// same HLE trampoline in two instructions (`mov eax, magic; jmp eax`), while
/// reading a slot as data (e.g. a packer walking backwards from an API pointer
/// to find the DLL's `MZ` header) sees a valid PE image.
pub(super) fn redirect_iat_to_mapped_dlls(
    state: &mut MachineState,
    binary: &fission_loader::loader::LoadedBinary,
) -> Result<()> {
    let inner = binary.inner();
    if binary.format != "PE" {
        return Ok(());
    }
    let is_64bit = inner.is_64bit;
    let ptr_size = if is_64bit { 8 } else { 4 };
    let mut entries: Vec<_> = inner.iat_symbols.iter().collect();
    entries.sort_by_key(|&(&addr, _)| addr);
    for (&addr, full_name) in entries {
        let Some(dll) = crate::os::windows::imports::import_dll(full_name) else {
            continue;
        };
        let Some(base) = module_base(dll, is_64bit) else {
            continue;
        };
        let sym = crate::os::windows::imports::bare_api_name(full_name);
        let Some(stub_va) = export_stub_address(base, &sym, is_64bit) else {
            continue;
        };
        let bytes = stub_va.to_le_bytes();
        state.write_ram_unwatched(addr, &bytes[..ptr_size])?;
    }
    Ok(())
}

/// The Win32 half of what `hle.rs` models, plus the calls that anti-analysis
/// and loader code look up by name.
const KERNEL32_EXPORTS: &[&str] = &[
    "AllocConsole",
    "AttachConsole",
    "CheckRemoteDebuggerPresent",
    "CloseHandle",
    "CreateEventA",
    "CreateEventExA",
    "CreateEventExW",
    "CreateEventW",
    "CreateFileA",
    "CreateFileW",
    "CreateMutexA",
    "CreateMutexW",
    "CreateProcessA",
    "CreateProcessW",
    "CreateRemoteThread",
    "CreateThread",
    "CreateToolhelp32Snapshot",
    "DebugBreak",
    "DeleteCriticalSection",
    "DeleteFileA",
    "DeleteFileW",
    "DuplicateHandle",
    "EnterCriticalSection",
    "ExitProcess",
    "ExitThread",
    "FindClose",
    "FindFirstFileA",
    "FindFirstFileW",
    "FindNextFileA",
    "FindNextFileW",
    "FlsAlloc",
    "FlsFree",
    "FlsGetValue",
    "FlsSetValue",
    "FlushFileBuffers",
    "FreeConsole",
    "FreeEnvironmentStringsA",
    "FreeEnvironmentStringsW",
    "FreeLibrary",
    "GetACP",
    "GetCommandLineA",
    "GetCommandLineW",
    "GetComputerNameA",
    "GetConsoleMode",
    "GetConsoleScreenBufferInfo",
    "GetConsoleWindow",
    "GetCurrentDirectoryA",
    "GetCurrentDirectoryW",
    "GetCurrentProcess",
    "GetCurrentProcessId",
    "GetCurrentThread",
    "GetCurrentThreadId",
    "GetEnvironmentStringsW",
    "GetEnvironmentVariableA",
    "GetEnvironmentVariableW",
    "GetExitCodeThread",
    "GetFileAttributesA",
    "GetFileAttributesW",
    "GetFileSize",
    "GetFileSizeEx",
    "GetLastError",
    "GetLocalTime",
    "GetModuleFileNameA",
    "GetModuleFileNameW",
    "GetModuleHandleA",
    "GetModuleHandleExA",
    "GetModuleHandleExW",
    "GetModuleHandleW",
    "GetNativeSystemInfo",
    "GetNumberOfConsoleInputEvents",
    "GetOEMCP",
    "GetProcAddress",
    "GetProcessHeap",
    "GetProcessId",
    "GetStartupInfoA",
    "GetStartupInfoW",
    "GetStdHandle",
    "GetSystemDirectoryA",
    "GetSystemDirectoryW",
    "GetSystemInfo",
    "GetSystemTime",
    "GetSystemTimeAsFileTime",
    "GetSystemTimePreciseAsFileTime",
    "GetThreadContext",
    "GetTickCount",
    "GetTickCount64",
    "GetVersion",
    "GetVersionExA",
    "GetVersionExW",
    "GetWindowsDirectoryA",
    "GetWindowsDirectoryW",
    "GlobalAlloc",
    "GlobalFree",
    "HeapAlloc",
    "HeapCreate",
    "HeapFree",
    "HeapReAlloc",
    "HeapSize",
    "InitializeConditionVariable",
    "InitializeCriticalSection",
    "InitializeCriticalSectionAndSpinCount",
    "InitializeCriticalSectionEx",
    "InitializeSListHead",
    "IsBadReadPtr",
    "IsBadWritePtr",
    "IsDebuggerPresent",
    "IsProcessorFeaturePresent",
    "IsWow64Process",
    "LeaveCriticalSection",
    "LoadLibraryA",
    "LoadLibraryExA",
    "LoadLibraryExW",
    "LoadLibraryW",
    "LocalAlloc",
    "LocalFree",
    "MapViewOfFile",
    "Module32First",
    "Module32Next",
    "MultiByteToWideChar",
    "OpenMutexA",
    "OpenProcess",
    "OutputDebugStringA",
    "OutputDebugStringW",
    "PeekConsoleInputA",
    "Process32First",
    "Process32Next",
    "QueryPerformanceCounter",
    "QueryPerformanceFrequency",
    "ReadConsoleA",
    "ReadConsoleInputA",
    "ReadConsoleW",
    "ReadFile",
    "ReadProcessMemory",
    "ReleaseMutex",
    "ResetEvent",
    "ResumeThread",
    "SetConsoleCP",
    "SetConsoleCtrlHandler",
    "SetConsoleMode",
    "SetConsoleOutputCP",
    "SetConsoleTextAttribute",
    "SetConsoleTitleA",
    "SetCurrentDirectoryA",
    "SetCurrentDirectoryW",
    "SetEndOfFile",
    "SetEvent",
    "SetFilePointer",
    "SetFilePointerEx",
    "SetLastError",
    "SetThreadContext",
    "SetUnhandledExceptionFilter",
    "Sleep",
    "SleepEx",
    "SuspendThread",
    "SwitchToThread",
    "SystemTimeToFileTime",
    "TerminateProcess",
    "TlsAlloc",
    "TlsFree",
    "TlsGetValue",
    "TlsSetValue",
    "UnmapViewOfFile",
    "VirtualAlloc",
    "VirtualAllocEx",
    "VirtualFree",
    "VirtualFreeEx",
    "VirtualProtect",
    "VirtualProtectEx",
    "VirtualQuery",
    "VirtualQueryEx",
    "WaitForMultipleObjects",
    "WaitForMultipleObjectsEx",
    "WaitForSingleObject",
    "WaitForSingleObjectEx",
    "WakeAllConditionVariable",
    "WakeConditionVariable",
    "WideCharToMultiByte",
    "WriteConsoleA",
    "WriteConsoleW",
    "WriteFile",
    "WriteProcessMemory",
    "lstrcatA",
    "lstrcmpA",
    "lstrcmpW",
    "lstrcmpiA",
    "lstrcmpiW",
    "lstrcpy",
    "lstrcpyA",
    "lstrcpynA",
    "lstrlenA",
    "lstrlenW",
];

const USER32_EXPORTS: &[&str] = &[
    "CharLowerA",
    "CharLowerBuffA",
    "CharUpperA",
    "CharUpperBuffA",
    "FindWindowA",
    "FindWindowExA",
    "FindWindowExW",
    "FindWindowW",
    "GetClassNameA",
    "GetClassNameW",
    "GetForegroundWindow",
    "GetWindowTextA",
    "GetWindowTextW",
    "MessageBoxA",
    "MessageBoxW",
    "wsprintfA",
    "wsprintfW",
];

const ADVAPI32_EXPORTS: &[&str] = &[
    "RegCloseKey",
    "RegOpenKeyA",
    "RegOpenKeyExA",
    "RegOpenKeyExW",
    "RegOpenKeyW",
    "RegQueryValueExA",
    "RegQueryValueExW",
];

const WINMM_EXPORTS: &[&str] = &["timeGetTime"];

const GDI32_EXPORTS: &[&str] = &["GetStockObject", "SelectObject", "DeleteObject"];

const OLE32_EXPORTS: &[&str] = &["CoInitialize", "CoInitializeEx", "CoUninitialize"];

const SHLWAPI_EXPORTS: &[&str] = &["PathFileExistsA", "PathFileExistsW", "PathRemoveFileSpecA"];

const GDIPLUS_EXPORTS: &[&str] = &["GdiplusStartup", "GdiplusShutdown"];

const WS2_32_EXPORTS: &[&str] = &["WSAStartup", "WSACleanup", "WSAGetLastError"];

const SHELL32_EXPORTS: &[&str] = &["CommandLineToArgvW", "ShellExecuteA", "ShellExecuteW"];

const OLEAUT32_EXPORTS: &[&str] = &["SysAllocString", "SysFreeString", "VariantInit"];

const COMCTL32_EXPORTS: &[&str] = &["InitCommonControls", "InitCommonControlsEx"];

const VERSION_EXPORTS: &[&str] = &["GetFileVersionInfoA", "GetFileVersionInfoSizeA"];

const NTDLL_EXPORTS: &[&str] = &[
    "DbgBreakPoint",
    "DbgUiRemoteBreakin",
    "KiUserExceptionDispatcher",
    "LdrGetDllHandle",
    "LdrGetProcedureAddress",
    "LdrLoadDll",
    "NtAllocateVirtualMemory",
    "NtClose",
    "NtContinue",
    "NtCreateFile",
    "NtCreateThreadEx",
    "NtDelayExecution",
    "NtFreeVirtualMemory",
    "NtGetContextThread",
    "NtOpenProcess",
    "NtProtectVirtualMemory",
    "NtQueryInformationProcess",
    "NtQueryInformationThread",
    "NtQueryPerformanceCounter",
    "NtQuerySystemInformation",
    "NtQueryVirtualMemory",
    "NtReadFile",
    "NtSetContextThread",
    "NtSetInformationThread",
    "NtTerminateProcess",
    "NtWaitForSingleObject",
    "NtWriteFile",
    "NtYieldExecution",
    "RtlAddVectoredExceptionHandler",
    "RtlAllocateHeap",
    "RtlCaptureContext",
    "RtlCompareMemory",
    "RtlExitUserProcess",
    "RtlFreeHeap",
    "RtlGetCurrentPeb",
    "RtlGetVersion",
    "RtlInitUnicodeString",
    "RtlLookupFunctionEntry",
    "RtlMoveMemory",
    "RtlReAllocateHeap",
    "RtlRemoveVectoredExceptionHandler",
    "RtlUnwind",
    "RtlVirtualUnwind",
    "RtlZeroMemory",
    "memcpy",
    "memmove",
    "memset",
];

/// One entry the install lays out: where its pieces are in guest memory.
struct ModuleEntry {
    base: u64,
    entry_point: u64,
    size: u64,
    base_name: String,
    full_name: String,
}

/// Little-endian field writers over a byte buffer.
struct Image(Vec<u8>);

impl Image {
    fn u16(&mut self, at: usize, v: u16) {
        self.0[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn u32(&mut self, at: usize, v: u32) {
        self.0[at..at + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn u64(&mut self, at: usize, v: u64) {
        self.0[at..at + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn bytes(&mut self, at: usize, v: &[u8]) {
        self.0[at..at + v.len()].copy_from_slice(v);
    }
}

fn align(value: usize, to: usize) -> usize {
    value.div_ceil(to) * to
}

/// Bytes that jump to `target`, clobbering only the volatile `RAX`/`EAX`:
/// the call's arguments and return address are untouched.
fn stub_code(target: u64, is_64bit: bool) -> Vec<u8> {
    let mut code = if is_64bit {
        let mut c = vec![0x48, 0xB8]; // movabs rax, imm64
        c.extend_from_slice(&target.to_le_bytes());
        c
    } else {
        let mut c = vec![0xB8]; // mov eax, imm32
        c.extend_from_slice(&(target as u32).to_le_bytes());
        c
    };
    code.extend_from_slice(&[0xFF, 0xE0]); // jmp rax / jmp eax
    code
}

/// A PE image with `exports` and a code stub per export. Returns the image
/// bytes and the export directory's `(rva, size)`.
fn build_dll_image(
    spec: &DllSpec,
    base: u64,
    is_64bit: bool,
    targets: &[u64],
) -> (Vec<u8>, (u32, u32)) {
    let mut names: Vec<(&str, u64)> = spec
        .exports
        .iter()
        .copied()
        .zip(targets.iter().copied())
        .collect();
    // The export name table is sorted by byte value: resolvers that binary
    // search it depend on that, and `GetProcAddress` does.
    names.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    names.dedup_by(|a, b| a.0 == b.0);
    let count = names.len();

    let stub_len = if is_64bit { 16 } else { 8 };
    let code_at = SECTION_RVA as usize;
    let dir_at = align(code_at + count * stub_len, 16);
    let funcs_at = dir_at + 40;
    let names_at = funcs_at + count * 4;
    let ords_at = names_at + count * 4;
    let dll_name_at = align(ords_at + count * 2, 4);
    let strings_at = dll_name_at + spec.name.len() + 1;
    let strings_len: usize = names.iter().map(|(n, _)| n.len() + 1).sum();
    let end = strings_at + strings_len;
    assert!(end < IMAGE_SPAN as usize, "export list outgrew the image");

    let mut img = Image(vec![0u8; IMAGE_SPAN as usize]);
    // DOS header: "MZ" and the NT header offset.
    img.bytes(0, b"MZ");
    img.u32(0x3C, 0x80);
    // NT headers.
    let nt = 0x80;
    img.bytes(nt, b"PE\0\0");
    let coff = nt + 4;
    img.u16(coff, if is_64bit { 0x8664 } else { 0x014C });
    img.u16(coff + 2, 1); // one section
    img.u16(coff + 16, if is_64bit { 0xF0 } else { 0xE0 });
    img.u16(coff + 18, if is_64bit { 0x2022 } else { 0x2102 }); // DLL, executable
    let opt = coff + 20;
    img.u16(opt, if is_64bit { 0x20B } else { 0x10B });
    img.u32(opt + 4, (end - code_at) as u32); // SizeOfCode
    img.u32(opt + 20, SECTION_RVA as u32); // BaseOfCode
    let after_base = if is_64bit {
        img.u64(opt + 24, base);
        opt + 32
    } else {
        img.u32(opt + 24, SECTION_RVA as u32); // BaseOfData
        img.u32(opt + 28, base as u32);
        opt + 32
    };
    img.u32(after_base, 0x1000); // SectionAlignment
    img.u32(after_base + 4, 0x200); // FileAlignment
    img.u16(after_base + 8, 6); // OS version 6.0
    img.u16(after_base + 16, 6); // subsystem version 6.0
    img.u32(after_base + 24, IMAGE_SPAN as u32); // SizeOfImage
    img.u32(after_base + 28, 0x400); // SizeOfHeaders
    img.u16(after_base + 36, 3); // Subsystem: console
    let sizes_at = after_base + 40;
    let (rvas_at, section_at) = if is_64bit {
        for i in 0..4 {
            img.u64(sizes_at + i * 8, 0x10_0000);
        }
        (sizes_at + 32 + 4, opt + 0xF0)
    } else {
        for i in 0..4 {
            img.u32(sizes_at + i * 4, 0x10_0000);
        }
        (sizes_at + 16 + 4, opt + 0xE0)
    };
    img.u32(rvas_at, 16); // NumberOfRvaAndSizes
    let dir_size = (end - dir_at) as u32;
    img.u32(rvas_at + 4, dir_at as u32); // export directory RVA
    img.u32(rvas_at + 8, dir_size);
    // The one section.
    img.bytes(section_at, b".text\0\0\0");
    img.u32(section_at + 8, (IMAGE_SPAN - SECTION_RVA) as u32);
    img.u32(section_at + 12, SECTION_RVA as u32);
    img.u32(section_at + 16, (IMAGE_SPAN - SECTION_RVA) as u32);
    img.u32(section_at + 20, SECTION_RVA as u32);
    img.u32(section_at + 36, 0x6000_0020); // code, executable, readable

    // Export directory.
    img.u32(dir_at + 12, dll_name_at as u32);
    img.u32(dir_at + 16, 1); // ordinal base
    img.u32(dir_at + 20, count as u32);
    img.u32(dir_at + 24, count as u32);
    img.u32(dir_at + 28, funcs_at as u32);
    img.u32(dir_at + 32, names_at as u32);
    img.u32(dir_at + 36, ords_at as u32);
    img.bytes(dll_name_at, spec.name.as_bytes());

    let mut string_at = strings_at;
    for (i, (name, target)) in names.iter().enumerate() {
        let code = stub_code(*target, is_64bit);
        img.bytes(code_at + i * stub_len, &code);
        img.u32(funcs_at + i * 4, (code_at + i * stub_len) as u32);
        img.u32(names_at + i * 4, string_at as u32);
        img.u16(ords_at + i * 2, i as u16);
        img.bytes(string_at, name.as_bytes());
        string_at += name.len() + 1;
    }
    (img.0, (dir_at as u32, dir_size))
}

fn utf16le(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Install `PEB.Ldr` and the DLL images it lists. Call after the PEB exists
/// and after the import table is patched: the export stubs take their
/// trampolines from `imports`.
pub fn install(
    state: &mut MachineState,
    is_64bit: bool,
    image_base: u64,
    image_size: u64,
    entry_point: u64,
    exe_name: &str,
    imports: &mut ImportTable,
) -> Result<()> {
    let (ldr_at, peb_at) = if is_64bit {
        (LDR_DATA_64, PEB_ADDR_64)
    } else {
        (LDR_DATA_32, PEB_ADDR_32)
    };
    let mut modules = vec![ModuleEntry {
        base: image_base,
        entry_point,
        size: image_size,
        base_name: exe_name.to_string(),
        full_name: format!("C:\\{exe_name}"),
    }];

    for spec in &DLLS {
        let base = if is_64bit { spec.base_64 } else { spec.base_32 };
        let targets: Vec<u64> = spec
            .exports
            .iter()
            .map(|name| imports.alloc_stub(&format!("{}!{name}", spec.name)))
            .collect();
        let (image, _) = build_dll_image(spec, base, is_64bit, &targets);
        state.page_map.map_region(
            base,
            IMAGE_SPAN,
            prot::VALID | prot::READ | prot::EXEC,
            false,
        );
        state.write_ram_unwatched(base, &image)?;
        modules.push(ModuleEntry {
            base,
            entry_point: 0,
            size: IMAGE_SPAN,
            base_name: spec.name.to_string(),
            full_name: format!("C:\\Windows\\System32\\{}", spec.name),
        });
    }

    state
        .page_map
        .map_region(ldr_at, LDR_DATA_SPAN, prot::RW | prot::ANON, true);

    let ptr = if is_64bit { 8usize } else { 4 };
    let word = |v: u64| v.to_le_bytes()[..ptr].to_vec();
    // Field offsets: PEB_LDR_DATA, then LDR_DATA_TABLE_ENTRY.
    let (load_head, mem_head, init_head, ldr_len) = if is_64bit {
        (0x10u64, 0x20u64, 0x30u64, 0x58u32)
    } else {
        (0x0C, 0x14, 0x1C, 0x30)
    };
    let (mem_link, init_link) = if is_64bit {
        (0x10u64, 0x20u64)
    } else {
        (0x08, 0x10)
    };
    let (dll_base, entry_off, size_off, full_off, base_off, flags_off) = if is_64bit {
        (0x30u64, 0x38u64, 0x40u64, 0x48u64, 0x58u64, 0x68u64)
    } else {
        (0x18, 0x1C, 0x20, 0x24, 0x2C, 0x34)
    };
    let entry_stride = 0x100u64;
    let entries_at = ldr_at + 0x100;
    let strings_at = ldr_at + 0x1000;

    state.write_ram_unwatched(ldr_at, &ldr_len.to_le_bytes())?;
    state.write_ram_unwatched(ldr_at + 4, &[1])?; // Initialized
    state.write_ram_unwatched(peb_at + if is_64bit { 0x18 } else { 0x0C }, &word(ldr_at))?;

    let mut string_cursor = strings_at;
    for (i, module) in modules.iter().enumerate() {
        let entry = entries_at + i as u64 * entry_stride;
        let mut write_unicode = |state: &mut MachineState, field: u64, text: &str| -> Result<()> {
            let bytes = utf16le(text);
            let at = string_cursor;
            state.write_ram_unwatched(at, &bytes)?;
            string_cursor += (bytes.len() as u64 + 2 + 7) & !7;
            let mut us = Vec::new();
            us.extend_from_slice(&(bytes.len() as u16).to_le_bytes());
            us.extend_from_slice(&(bytes.len() as u16 + 2).to_le_bytes());
            us.resize(ptr, 0);
            us.extend_from_slice(&word(at));
            state.write_ram_unwatched(entry + field, &us)
        };
        write_unicode(state, full_off, &module.full_name)?;
        write_unicode(state, base_off, &module.base_name)?;
        state.write_ram_unwatched(entry + dll_base, &word(module.base))?;
        state.write_ram_unwatched(entry + entry_off, &word(module.entry_point))?;
        state.write_ram_unwatched(entry + size_off, &(module.size as u32).to_le_bytes())?;
        // LDRP_IMAGE_DLL | LDRP_ENTRY_PROCESSED, as for a loaded DLL; the
        // executable carries only the processed bit.
        let flags: u32 = if i == 0 { 0x0000_4000 } else { 0x0000_4004 };
        state.write_ram_unwatched(entry + flags_off, &flags.to_le_bytes())?;
        state.write_ram_unwatched(entry + flags_off + 4, &0xFFFFu16.to_le_bytes())?; // LoadCount
    }

    // Link every entry into the three lists. The executable is on the load and
    // memory lists only, as on Windows.
    let link_list = |state: &mut MachineState, head: u64, members: &[u64]| -> Result<()> {
        let mut prev = head;
        for &member in members {
            state.write_ram_unwatched(prev, &word(member))?; // prev.Flink
            state.write_ram_unwatched(member + ptr as u64, &word(prev))?; // member.Blink
            prev = member;
        }
        state.write_ram_unwatched(prev, &word(head))?; // last.Flink
        state.write_ram_unwatched(head + ptr as u64, &word(prev)) // head.Blink
    };
    let entry_at = |i: usize| entries_at + i as u64 * entry_stride;
    let load: Vec<u64> = (0..modules.len()).map(entry_at).collect();
    let memory: Vec<u64> = (0..modules.len()).map(|i| entry_at(i) + mem_link).collect();
    let init: Vec<u64> = (1..modules.len())
        .map(|i| entry_at(i) + init_link)
        .collect();
    link_list(state, ldr_at + load_head, &load)?;
    link_list(state, ldr_at + mem_head, &memory)?;
    link_list(state, ldr_at + init_head, &init)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::os::windows::peb_teb::initialize_peb_teb;

    fn read(state: &mut MachineState, at: u64, len: usize) -> Vec<u8> {
        let ram = state.ram_space();
        state.read_space(ram, at, len).unwrap()
    }

    fn word(state: &mut MachineState, at: u64, is_64bit: bool) -> u64 {
        let bytes = read(state, at, if is_64bit { 8 } else { 4 });
        let mut buf = [0u8; 8];
        buf[..bytes.len()].copy_from_slice(&bytes);
        u64::from_le_bytes(buf)
    }

    fn u32_at(state: &mut MachineState, at: u64) -> u32 {
        u32::from_le_bytes(read(state, at, 4).try_into().unwrap())
    }

    /// The walk a hash-resolving program does: PEB -> Ldr -> memory-order list
    /// -> module by `BaseDllName` -> export directory -> export by name ->
    /// code at the function RVA.
    fn resolve(
        state: &mut MachineState,
        is_64bit: bool,
        module: &str,
        export: &str,
    ) -> Option<u64> {
        let peb = if is_64bit { PEB_ADDR_64 } else { PEB_ADDR_32 };
        let ldr = word(state, peb + if is_64bit { 0x18 } else { 0x0C }, is_64bit);
        let head = ldr + if is_64bit { 0x20 } else { 0x14 };
        let (dll_base, base_name, ptr) = if is_64bit {
            (0x30 - 0x10, 0x58 - 0x10, 8u64)
        } else {
            (0x18 - 0x08, 0x2C - 0x08, 4)
        };
        let mut link = word(state, head, is_64bit);
        let mut guard = 0;
        while link != head && guard < 16 {
            guard += 1;
            let len = u16::from_le_bytes(read(state, link + base_name, 2).try_into().unwrap());
            let buf = word(state, link + base_name + ptr, is_64bit);
            let raw = read(state, buf, usize::from(len));
            let name = String::from_utf16_lossy(
                &raw.chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect::<Vec<_>>(),
            );
            if name.eq_ignore_ascii_case(module) {
                let base = word(state, link + dll_base, is_64bit);
                assert_eq!(read(state, base, 2), b"MZ");
                let nt = base + u64::from(u32_at(state, base + 0x3C));
                let opt = nt + 24;
                let dir_off = if is_64bit { 0x70 } else { 0x60 };
                let export_dir = base + u64::from(u32_at(state, opt + dir_off));
                let count = u32_at(state, export_dir + 24);
                let funcs = base + u64::from(u32_at(state, export_dir + 28));
                let names = base + u64::from(u32_at(state, export_dir + 32));
                let ords = base + u64::from(u32_at(state, export_dir + 36));
                for i in 0..u64::from(count) {
                    let name_at = base + u64::from(u32_at(state, names + i * 4));
                    let raw = read(state, name_at, export.len() + 1);
                    if &raw[..export.len()] == export.as_bytes() && raw[export.len()] == 0 {
                        let ord =
                            u16::from_le_bytes(read(state, ords + i * 2, 2).try_into().unwrap());
                        let rva = u32_at(state, funcs + u64::from(ord) * 4);
                        return Some(base + u64::from(rva));
                    }
                }
                return None;
            }
            link = word(state, link, is_64bit);
        }
        None
    }

    fn installed(is_64bit: bool) -> (MachineState, ImportTable) {
        let mut state = MachineState::new();
        initialize_peb_teb(&mut state, is_64bit).unwrap();
        let mut imports = ImportTable::for_process(is_64bit);
        let base = if is_64bit { 0x1_4000_0000 } else { 0x40_0000 };
        install(
            &mut state,
            is_64bit,
            base,
            0x6000,
            base + 0x1000,
            "crackme.exe",
            &mut imports,
        )
        .unwrap();
        (state, imports)
    }

    #[test]
    fn a_module_and_export_walk_reaches_a_stub_for_the_named_api() {
        for is_64bit in [true, false] {
            let (mut state, imports) = installed(is_64bit);
            for (module, export) in [
                ("kernel32.dll", "ExitProcess"),
                ("KERNEL32.DLL", "GetThreadContext"),
                ("ntdll.dll", "NtQueryInformationProcess"),
                ("KERNELBASE.dll", "ReadFile"),
            ] {
                let code = resolve(&mut state, is_64bit, module, export)
                    .unwrap_or_else(|| panic!("{module}!{export} ({is_64bit})"));
                let bytes = read(&mut state, code, 12);
                let target = if is_64bit {
                    assert_eq!(&bytes[..2], &[0x48, 0xB8]);
                    assert_eq!(&bytes[10..12], &[0xFF, 0xE0]);
                    u64::from_le_bytes(bytes[2..10].try_into().unwrap())
                } else {
                    assert_eq!(bytes[0], 0xB8);
                    assert_eq!(&bytes[5..7], &[0xFF, 0xE0]);
                    u64::from(u32::from_le_bytes(bytes[1..5].try_into().unwrap()))
                };
                assert_eq!(imports.resolve(target).as_deref(), Some(export));
            }
        }
    }

    #[test]
    fn a_name_the_dlls_do_not_export_does_not_resolve() {
        let (mut state, _) = installed(true);
        assert_eq!(resolve(&mut state, true, "kernel32.dll", "NoSuchApi"), None);
        assert_eq!(resolve(&mut state, true, "user32.dll", "ExitProcess"), None);
    }

    #[test]
    fn the_executable_leads_the_lists_and_the_lists_are_circular() {
        let (mut state, _) = installed(true);
        let ldr = word(&mut state, PEB_ADDR_64 + 0x18, true);
        for head_off in [0x10u64, 0x20, 0x30] {
            let head = ldr + head_off;
            let first = word(&mut state, head, true);
            let last = word(&mut state, head + 8, true);
            assert_eq!(word(&mut state, first + 8, true), head, "first.Blink");
            assert_eq!(word(&mut state, last, true), head, "last.Flink");
        }
        // Load order: executable first, with its own image base.
        let first = word(&mut state, ldr + 0x10, true);
        assert_eq!(word(&mut state, first + 0x30, true), 0x1_4000_0000);
        // The executable is not on the initialization-order list.
        let init_first = word(&mut state, ldr + 0x30, true);
        let init_dll_base = word(&mut state, init_first - 0x20 + 0x30, true);
        assert_eq!(init_dll_base, NTDLL_64);
    }

    #[test]
    fn export_names_are_sorted_for_binary_search() {
        for spec in &DLLS {
            let mut seen = std::collections::HashSet::new();
            for name in spec.exports {
                assert!(
                    seen.insert(*name),
                    "duplicate export {name} in {}",
                    spec.name
                );
            }
            let targets = vec![0u64; spec.exports.len()];
            let (image, (dir, _)) = build_dll_image(spec, spec.base_64, true, &targets);
            let at =
                |off: usize| u32::from_le_bytes(image[off..off + 4].try_into().unwrap()) as usize;
            let count = at(dir as usize + 24);
            let names = at(dir as usize + 32);
            let mut previous: Option<&[u8]> = None;
            for i in 0..count {
                let start = at(names + i * 4);
                let end = start + image[start..].iter().position(|&b| b == 0).unwrap();
                let name = &image[start..end];
                if let Some(prev) = previous {
                    assert!(prev < name, "{}: {:?} before {:?}", spec.name, prev, name);
                }
                previous = Some(name);
            }
        }
    }

    #[test]
    fn module_base_resolves_mapped_dlls_case_insensitively_and_rejects_unknown() {
        assert_eq!(module_base("kernel32.dll", true), Some(KERNEL32_64));
        assert_eq!(module_base("KERNEL32", true), Some(KERNEL32_64));
        assert_eq!(
            module_base("C:\\Windows\\System32\\NtDll.Dll", true),
            Some(NTDLL_64)
        );
        assert_eq!(
            module_base("c:/windows/syswow64/kernelbase.dll", false),
            Some(KERNELBASE_32)
        );
        assert_eq!(module_base("user32.dll", true), Some(USER32_64));
        assert_eq!(module_base("advapi32.dll", false), Some(ADVAPI32_32));
        assert_eq!(module_base("gdi32.dll", false), Some(GDI32_32));
        assert_eq!(module_base("ole32.dll", false), Some(OLE32_32));
        assert_eq!(module_base("shlwapi.dll", false), Some(SHLWAPI_32));
        assert_eq!(module_base("gdiplus.dll", false), Some(GDIPLUS_32));
        assert_eq!(module_base("ws2_32.dll", false), Some(WS2_32_32));
        assert_eq!(module_base("nonexistent_probe.dll", true), None);
        assert_eq!(module_base("", true), None);
        // A multi-byte name whose last four bytes split a character.
        assert_eq!(module_base("中文", true), None);
        assert_eq!(module_base("中文.dll", true), None);
        assert_eq!(
            module_containing(KERNEL32_64 + 0x3c, true),
            Some(KERNEL32_64)
        );
        assert_eq!(module_containing(0x1000_0000, true), None);
    }

    #[test]
    fn export_stub_address_points_inside_mapped_pe_image() {
        let (mut state, _) = installed(false);
        let stub = export_stub_address(KERNEL32_32, "lstrcpy", false).expect("lstrcpy stub");
        assert!(stub >= KERNEL32_32 + SECTION_RVA && stub < KERNEL32_32 + IMAGE_SPAN);
        let mz = read(&mut state, KERNEL32_32, 2);
        assert_eq!(&mz, b"MZ");
        let code = read(&mut state, stub, 7);
        assert_eq!(code[0], 0xB8); // mov eax, imm32
        assert_eq!(&code[5..7], &[0xFF, 0xE0]); // jmp eax
        assert_eq!(
            module_containing(stub, false),
            Some(KERNEL32_32),
            "stub belongs to kernel32"
        );
        assert_eq!(export_stub_address(KERNEL32_32, "NoSuchApi", false), None);
    }
}
