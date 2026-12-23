//! PE IAT trampoline table + dynamic GetProcAddress stubs.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use anyhow::Result;
use fission_loader::loader::LoadedBinary;

use crate::os::windows::crt_data::CrtGlobals;
use crate::pcode::state::MachineState;

/// Where trampolines live in a 64-bit process: above everything a guest can
/// map, so a PC landing there can only be a call through a patched slot.
pub const MAGIC_BASE: u64 = 0xFFFFFFF000000000;

/// The same for a 32-bit process, where that address does not exist.
///
/// A 32-bit IAT slot is four bytes wide, so a 64-bit magic address written
/// into it keeps only its low half -- which for `MAGIC_BASE` is `index * 8`,
/// a jump to address 0xA0 or 0xC0. Every 32-bit PE in the dev corpus died
/// that way, at the first call through the IAT.
///
/// This region sits just above the PEB/TEB pages and well below the stack,
/// so it collides with nothing the loader maps. Windows itself keeps
/// `SharedUserData` next door at 0x7FFE0000.
pub const MAGIC_BASE_32: u64 = 0x7FFF_0000;

/// How far the trampoline region reaches. 8 bytes per stub either way, so
/// this is 8192 imports -- more than any real PE, and bounded so that a wild
/// jump lands outside it and is reported as a wild jump.
pub const MAGIC_SPAN: u64 = 0x1_0000;

/// Bare Win32 API name extracted from `Dll!Func` / ordinal forms.
pub fn bare_api_name(raw: &str) -> String {
    if let Some(idx) = raw.find('!') {
        return raw[idx + 1..].to_string();
    }
    // Loader ordinal form: `kernel32.dll:Ordinal_N` or `dll:Ordinal_N`
    if let Some(idx) = raw.rfind(':') {
        let rest = &raw[idx + 1..];
        if rest.starts_with("Ordinal_") || rest.starts_with("ordinal_") {
            return rest.to_string();
        }
    }
    raw.to_string()
}

/// The DLL a raw import name came from: `KERNEL32.dll` in
/// `KERNEL32.dll!LoadStringA`, or in the loader's `kernel32.dll:Ordinal_12`.
pub fn import_dll(raw: &str) -> Option<&str> {
    if let Some(idx) = raw.find('!') {
        return Some(&raw[..idx]);
    }
    let (dll, rest) = raw.rsplit_once(':')?;
    (rest.starts_with("Ordinal_") || rest.starts_with("ordinal_")).then_some(dll)
}

/// Whether `dll` is a C runtime (or compiler support library): the DLLs
/// whose exports are `cdecl`, so that an API of theirs the emulator does not
/// model still leaves a 32-bit guest's stack correct when it pops nothing.
/// Every other DLL's convention is unknown unless the name says otherwise.
pub fn is_c_runtime_dll(dll: &str) -> bool {
    let dll = dll.to_ascii_lowercase();
    [
        "msvcr",
        "msvcp",
        "ucrtbase",
        "api-ms-win-crt-",
        "vcruntime",
        "crtdll",
        "libgcc",
        "libstdc++",
        "libwinpthread",
    ]
    .iter()
    .any(|prefix| dll.starts_with(prefix))
}

#[derive(Default, Clone)]
pub struct ImportTable {
    /// Magic trampoline address → bare API name.
    by_magic: HashMap<u64, String>,
    /// Magic trampoline address → DLL it was resolved from, when known.
    module_by_magic: HashMap<u64, Option<String>>,
    /// Next free trampoline index (IAT + GetProcAddress).
    next_index: u64,
    /// Where this process's trampolines live, and how wide a slot is. Both
    /// follow the image: a 32-bit process cannot hold a 64-bit address.
    base: u64,
    ptr_size: usize,
    /// Bare names the program imports from a DLL that is not a C runtime.
    /// Of these, a 32-bit guest cannot assume `cdecl`: see
    /// [`Self::is_win32_import`].
    win32_imports: HashSet<String>,
}

impl ImportTable {
    /// An empty table for a process of this width, as `patch_iat` would leave
    /// it before any import is added.
    pub fn for_process(is_64bit: bool) -> Self {
        Self {
            base: if is_64bit { MAGIC_BASE } else { MAGIC_BASE_32 },
            ptr_size: if is_64bit { 8 } else { 4 },
            ..Self::default()
        }
    }

    /// A rough count of the heap the trampoline table holds.
    pub fn approx_bytes(&self) -> usize {
        std::mem::size_of::<Self>()
            + self
                .by_magic
                .values()
                .map(|name| 48 + name.len())
                .sum::<usize>()
            + self
                .module_by_magic
                .values()
                .filter_map(|m| m.as_ref())
                .map(|name| 48 + name.len())
                .sum::<usize>()
            + self
                .win32_imports
                .iter()
                .map(|name| 48 + name.len())
                .sum::<usize>()
    }

    pub fn clear(&mut self) {
        self.by_magic.clear();
        self.module_by_magic.clear();
        self.win32_imports.clear();
        self.next_index = 0;
    }

    /// The trampoline region, as a half-open range. Before any image is
    /// patched this is the 64-bit one, which is also the right answer for a
    /// process that has no imports at all.
    pub fn magic_range(&self) -> (u64, u64) {
        let base = if self.base == 0 {
            MAGIC_BASE
        } else {
            self.base
        };
        (base, base + MAGIC_SPAN)
    }

    /// Whether `bare_name` was imported from a DLL other than a C runtime.
    ///
    /// The import's DLL is the only thing that says which calling convention
    /// an API without an `@N` suffix uses on a 32-bit guest: `malloc` from
    /// `msvcrt.dll` pops nothing, `LoadStringA` from `user32.dll` pops sixteen
    /// bytes, and the name alone does not tell them apart.
    pub fn is_win32_import(&self, bare_name: &str) -> bool {
        self.win32_imports.contains(bare_name)
    }

    pub fn resolve(&self, magic_addr: u64) -> Option<String> {
        self.by_magic.get(&magic_addr).cloned()
    }

    /// The symbol and the DLL a `GetProcAddress` resolved it from, when the
    /// DLL is known (from the loader's import table or `LoadLibrary`).
    pub fn describe(&self, magic_addr: u64) -> Option<(Option<String>, String)> {
        let symbol = self.by_magic.get(&magic_addr)?.clone();
        let module = self.module_by_magic.get(&magic_addr).cloned().flatten();
        Some((module, symbol))
    }

    pub fn alloc_stub(&mut self, name: &str) -> u64 {
        self.alloc_stub_with_module(name, import_dll(name).map(str::to_string))
    }

    pub fn alloc_stub_with_module(&mut self, name: &str, module: Option<String>) -> u64 {
        if self.base == 0 {
            self.base = MAGIC_BASE;
        }
        let magic = self.base + self.next_index * 8;
        let bare = bare_api_name(name);
        if import_dll(name).is_some_and(|dll| !is_c_runtime_dll(dll)) {
            self.win32_imports.insert(bare.clone());
        }
        self.by_magic.insert(magic, bare);
        self.module_by_magic.insert(magic, module);
        self.next_index += 1;
        magic
    }

    /// The stub for `name`, allocating it the first time. For addresses the
    /// emulator itself hands to the guest -- where a thread's start routine
    /// returns -- which have no IAT slot.
    pub fn stub_for(&mut self, name: &str) -> u64 {
        let bare = bare_api_name(name);
        if let Some((&magic, _)) = self.by_magic.iter().find(|(_, n)| **n == bare) {
            return magic;
        }
        self.alloc_stub(name)
    }

    /// Patch IAT slots from loader facts; build magic → name map.
    ///
    /// `globals` is where imported *data* lives: an IAT slot naming a msvcrt
    /// variable holds a pointer to the variable, and the program writes
    /// through it, so those slots get a cell rather than a trampoline.
    pub fn patch_iat(
        &mut self,
        state: &mut MachineState,
        binary: &LoadedBinary,
        globals: &CrtGlobals,
    ) -> Result<()> {
        self.clear();
        if binary.format != "PE" {
            return Ok(());
        }
        let is_64bit = binary.inner().is_64bit;
        self.base = if is_64bit { MAGIC_BASE } else { MAGIC_BASE_32 };
        self.ptr_size = if is_64bit { 8 } else { 4 };
        let mut iat_entries: Vec<_> = binary.inner().iat_symbols.iter().collect();
        iat_entries.sort_by_key(|&(&addr, _)| addr);
        let mut unknown_data = 0u64;
        for (&addr, name) in iat_entries {
            if let Some(cell) = globals.data_cell(&bare_api_name(name), unknown_data) {
                unknown_data += 1;
                tracing::debug!(
                    "IAT patch: {} @ 0x{:X} → data cell 0x{:X}",
                    name,
                    addr,
                    cell
                );
                let bytes = cell.to_le_bytes();
                state.write_ram_unwatched(addr, &bytes[..self.ptr_size])?;
                continue;
            }
            let magic = self.alloc_stub(name);
            tracing::debug!(
                "IAT patch: {} @ 0x{:X} → trampoline 0x{:X}",
                name,
                addr,
                magic
            );
            // Exactly one slot wide: eight bytes into a four-byte slot would
            // also overwrite the next import.
            let bytes = magic.to_le_bytes();
            state.write_ram_unwatched(addr, &bytes[..self.ptr_size])?;
        }
        Ok(())
    }
}

/// Shared import table for WindowsEnv (interior mutability for GetProcAddress).
pub type SharedImportTable = Mutex<ImportTable>;

impl std::fmt::Debug for ImportTable {
    /// Sorted by trampoline address: the map's own order is not stable, and
    /// this text is compared between machines.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut by_magic: Vec<_> = self.by_magic.iter().collect();
        by_magic.sort();
        let mut module_by_magic: Vec<_> = self.module_by_magic.iter().collect();
        module_by_magic.sort();
        let mut win32_imports: Vec<_> = self.win32_imports.iter().collect();
        win32_imports.sort();
        f.debug_struct("ImportTable")
            .field("by_magic", &by_magic)
            .field("module_by_magic", &module_by_magic)
            .field("next_index", &self.next_index)
            .field("base", &self.base)
            .field("ptr_size", &self.ptr_size)
            .field("win32_imports", &win32_imports)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_dll_is_read_from_both_import_name_forms() {
        assert_eq!(import_dll("KERNEL32.dll!LoadStringA"), Some("KERNEL32.dll"));
        assert_eq!(import_dll("user32.dll:Ordinal_12"), Some("user32.dll"));
        assert_eq!(import_dll("GetProcAddressName"), None);
        assert_eq!(import_dll("ns::sym"), None, "a scope is not a DLL");
    }

    #[test]
    fn only_c_runtimes_are_exempt_from_the_stack_cleanup_question() {
        for dll in [
            "msvcrt.dll",
            "MSVCR120.dll",
            "ucrtbase.dll",
            "api-ms-win-crt-stdio-l1-1-0.dll",
            "VCRUNTIME140.dll",
            "libgcc_s_dw2-1.dll",
        ] {
            assert!(is_c_runtime_dll(dll), "{dll}");
        }
        for dll in [
            "kernel32.dll",
            "USER32.dll",
            "api-ms-win-core-heap-l1-1-0.dll",
            "zlib1.dll",
        ] {
            assert!(!is_c_runtime_dll(dll), "{dll}");
        }
    }

    /// The stub for a name is flagged by where it was imported from: the same
    /// bare name from a C runtime is not.
    #[test]
    fn an_import_is_a_win32_import_unless_it_comes_from_a_c_runtime() {
        let mut table = ImportTable::default();
        table.alloc_stub("USER32.dll!LoadStringA");
        table.alloc_stub("msvcrt.dll!_amsg_exit");
        table.alloc_stub("FissionThreadReturn");
        assert!(table.is_win32_import("LoadStringA"));
        assert!(!table.is_win32_import("_amsg_exit"));
        assert!(
            !table.is_win32_import("FissionThreadReturn"),
            "no DLL, no claim"
        );
        table.clear();
        assert!(!table.is_win32_import("LoadStringA"));
    }
}
