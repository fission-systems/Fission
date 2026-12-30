//! Dynlink types, process-wide options and lazy-bind marks/table.

use crate::pcode::state::MachineState;
use fission_loader::loader::LoadedBinary;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// How the process image will resolve dynamic symbols / entry.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DynlinkMode {
    /// Static binary (no PT_INTERP / no iat_symbols).
    #[default]
    Static,
    /// Dynamic binary using emulator GOT HLE (no host ld.so).
    HleGot,
    /// Fission mini-dynlink loaded DT_NEEDED shared libs + BIND_NOW RELA.
    SharedLibs,
    /// Mapped host interpreter; entry is interpreter entry + bias.
    Interpreter,
}

/// Provenance and load mapping of one resolved shared library.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LoadedLibIdentity {
    pub soname: String,
    pub canonical_path: PathBuf,
    pub blake3: String,
    pub base: u64,
    pub bias: u64,
    #[serde(default)]
    pub needed: Vec<String>,
}

/// Strong-vs-strong global symbol collision observed during scope assembly.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SymbolConflict {
    pub symbol: String,
    pub chosen_module: String,
    pub chosen_addr: u64,
    pub shadowed_module: String,
    pub shadowed_addr: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct DynlinkInfo {
    pub mode: DynlinkMode,
    /// Guest path string from PT_INTERP (e.g. `/lib/ld-musl-x86_64.so.1`).
    pub interp_path: Option<String>,
    /// Host path actually loaded (if any).
    pub host_interp_path: Option<String>,
    /// Blake3 of that host interpreter file, taken when it was mapped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_interp_blake3: Option<String>,
    /// Whether mapping the guest's own interpreter was asked for
    /// (`FISSION_ENABLE_DYNLINK` or the caller's option), as it stood at
    /// launch. Asking and getting it differ: the host may not have the file.
    #[serde(default)]
    pub host_interpreter_requested: bool,
    /// Whether lazy PLT binding was on at launch.
    #[serde(default)]
    pub lazy_bind: bool,
    /// Guest load base of the interpreter image.
    pub interp_base: u64,
    /// Guest entry of the interpreter (entry_point + bias).
    pub interp_entry: u64,
    /// Original main-binary entry (AT_ENTRY when using interpreter).
    pub main_entry: u64,
    /// Shared libraries loaded by the mini-dynlink loop (soname → guest base).
    #[serde(default)]
    pub loaded_libs: Vec<(String, u64)>,
    /// Full cryptographic identity and dependency metadata for each loaded module.
    #[serde(default)]
    pub loaded_lib_identities: Vec<LoadedLibIdentity>,
    /// Standard runtime libraries absent from target roots that Linux HLE models.
    #[serde(default)]
    pub hle_modeled_libs: Vec<String>,
    /// Dependency cycle edges observed and broken deterministically `(from, to)`.
    #[serde(default)]
    pub cycles_detected: Vec<(String, String)>,
    /// Conflicting global definitions encountered during scope construction.
    #[serde(default)]
    pub symbol_conflicts: Vec<SymbolConflict>,
    /// Whether DF_BIND_NOW / DT_FLAGS_1 NOW was applied eagerly.
    #[serde(default)]
    pub bind_now: bool,
    /// Global symbols from main + DT_NEEDED (for lazy PLT resolution).
    #[serde(default)]
    pub global_symbols: std::collections::HashMap<String, u64>,
    /// Why the shared-library closure was abandoned and the HLE GOT path taken.
    ///
    /// Set only when target roots were not configured, so an unsatisfiable
    /// closure degrades to high-level emulation instead of failing the run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure_error: Option<String>,
}

pub(super) const PT_INTERP: u32 = 3;
pub(super) const PT_LOAD: u32 = 1;
pub(super) const PT_DYNAMIC: u32 = 2;
pub(super) const EM_X86_64: u16 = 62;
pub(super) const EM_AARCH64: u16 = 183;
pub(super) const EM_RISCV: u16 = 243;
pub(super) const EM_LOONGARCH: u16 = 258;
/// Bound transitive shared library closure so cyclic or host-polluted graphs remain finite.
pub(super) const MAX_SHARED_LIBS: usize = 64;
/// Preferred guest base for a PIE-style dynamic linker image.
pub(super) const DEFAULT_INTERP_BASE: u64 = 0x0000_5555_5555_0000;
/// First guest base for DT_NEEDED shared libraries (grows upward).
pub(super) const SHARED_LIB_BASE_START: u64 = 0x0000_7F00_0000_0000;
pub(super) const LIB_BASE_STRIDE: u64 = 0x0000_0000_0200_0000; // 32 MiB slots

/// Magic PLT lazy-resolver entry (not a real GOT slot index).
/// First call through an unresolved PLT jumps here; the stub binds then tail-calls.
pub const PLT_RESOLVER_STUB: u64 = 0xFFFFFFF1_FFFF_FFF0;
pub const PLT_RESOLVER_STUB_32: u64 = 0x7FFF_FFF0;

/// Per-slot lazy marker base: GOT entries hold `PLT_LAZY_MARK | (index << 3)` until bound.
pub const PLT_LAZY_MARK: u64 = 0xFFFFFFF1_8000_0000;
pub const PLT_LAZY_MARK_32: u64 = 0x7FFF_8000;

/// Dynamic-linking choices a caller makes for the whole process, in place of
/// the `FISSION_ENABLE_DYNLINK` / `FISSION_LD_SO` / `FISSION_LIB_PATH` /
/// `FISSION_LAZY_BIND` environment variables. Each option that is set wins
/// over its variable; an unset one leaves the variable in charge.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DynlinkOptions {
    /// Map the guest's own `PT_INTERP` loader from the host and let it bind
    /// the GOT, instead of high-level emulation of the imports.
    pub host_interpreter: Option<bool>,
    /// The host `ld.so` to map in that mode.
    pub ld_so: Option<PathBuf>,
    /// Directories searched first for `DT_NEEDED` libraries.
    pub lib_paths: Vec<PathBuf>,
    /// Bind PLT slots on first call instead of at load.
    pub lazy_bind: Option<bool>,
}

pub(super) static DYNLINK_OPTIONS: std::sync::OnceLock<DynlinkOptions> = std::sync::OnceLock::new();

/// Set the process's dynamic-linking options. Only the first call takes
/// effect, like the environment it replaces, so every emulator in the
/// process links the same way; returns `false` when options were already set.
pub fn set_dynlink_options(options: DynlinkOptions) -> bool {
    DYNLINK_OPTIONS.set(options).is_ok()
}

pub(super) fn env_flag(name: &str) -> bool {
    matches!(
        std::env::var(name).as_deref(),
        Ok("1") | Ok("true") | Ok("yes")
    )
}

/// True when lazy PLT binding is requested (`FISSION_LAZY_BIND=1`).
pub fn lazy_bind_enabled() -> bool {
    DYNLINK_OPTIONS
        .get()
        .and_then(|options| options.lazy_bind)
        .unwrap_or_else(|| env_flag("FISSION_LAZY_BIND"))
}

/// Decode a lazy GOT marker into a table index.
pub fn lazy_mark_index(addr: u64) -> Option<usize> {
    if addr == PLT_RESOLVER_STUB || addr == PLT_RESOLVER_STUB_32 {
        return None;
    }
    if (PLT_LAZY_MARK..PLT_RESOLVER_STUB).contains(&addr) {
        Some(((addr - PLT_LAZY_MARK) >> 3) as usize)
    } else if (PLT_LAZY_MARK_32..PLT_RESOLVER_STUB_32).contains(&addr) {
        Some(((addr - PLT_LAZY_MARK_32) >> 3) as usize)
    } else {
        None
    }
}

pub fn make_lazy_mark(index: usize) -> u64 {
    PLT_LAZY_MARK | ((index as u64) << 3)
}

pub fn make_lazy_mark_32(index: usize) -> u64 {
    PLT_LAZY_MARK_32 | ((index as u64) << 3)
}

pub fn make_lazy_mark_for_arch(index: usize, is_64bit: bool) -> u64 {
    if is_64bit {
        make_lazy_mark(index)
    } else {
        make_lazy_mark_32(index)
    }
}

/// True when `val` looks like a mini-dynlink **shared-lib** binding we should keep.
///
/// Unresolved JUMP_SLOT entries in the ELF image usually still point into the
/// main binary's PLT stub (non-zero, non-magic). Those must **not** be treated
/// as resolved — HLE / lazy markers still need to overwrite them.
///
/// Successful SharedLibs resolves land at [`SHARED_LIB_BASE_START`] and above.
pub fn is_resolved_got_target(val: u64) -> bool {
    if val == 0 {
        return false;
    }
    if lazy_mark_index(val).is_some() {
        return false;
    }
    // Linux HLE trampolines live at/above 0xFFFFFFF0_0000_0000 (64-bit)
    // or in 0x7FFF_0000..0x8000_0000 (32-bit).
    if val >= 0xFFFFFFF0_0000_0000 || (0x7FFF_0000..0x8000_0000).contains(&val) {
        return false;
    }
    val >= SHARED_LIB_BASE_START
}

/// Whether the GOT slot holding `val` was bound by the mini dynamic linker
/// and must be left alone by the HLE import patch.
///
/// [`is_resolved_got_target`] answers from the value alone: at or above the
/// address libraries linked at 0 are placed. A library linked at an address
/// of its own -- a prelinked one -- is mapped there instead, below that
/// line, so its bindings read as unresolved and were replaced with HLE
/// trampolines. What a binding is, is a pointer into mapped memory that is
/// not the main image: an unbound slot holds 0 or the address of the main
/// image's own PLT stub.
pub fn is_bound_got_slot(state: &MachineState, binary: &LoadedBinary, val: u64) -> bool {
    if is_resolved_got_target(val) {
        return true;
    }
    if val == 0
        || lazy_mark_index(val).is_some()
        || val >= 0xFFFFFFF0_0000_0000
        || (0x7FFF_0000..0x8000_0000).contains(&val)
    {
        return false;
    }
    // A bound GLOB_DAT slot for a global defined in the main image points into
    // its writable/read-only data section; only an executable section (a PLT
    // stub) can hold an unbound lazy-binding target.
    let load_bias =
        crate::os::linux::image_info::elf_load_bias(binary.inner(), state.pie_placement);
    let in_main_exec = binary.inner().sections.iter().any(|section| {
        let va = section.virtual_address.wrapping_add(load_bias);
        section.is_executable && val >= va && val - va < section.virtual_size
    });
    !in_main_exec && state.page_map.is_mapped(val)
}

/// Runtime table for deferred PLT/GOT binding.
#[derive(Clone, Debug)]
pub struct PltLazyTable {
    /// index → (GOT virtual address, symbol name)
    pub entries: Vec<(u64, String)>,
    /// Global symbol VA map accumulated from main + DT_NEEDED libs.
    pub globals: std::collections::HashMap<String, u64>,
    /// Target architecture bitness.
    pub is_64bit: bool,
}

impl Default for PltLazyTable {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            globals: std::collections::HashMap::new(),
            is_64bit: true,
        }
    }
}

impl PltLazyTable {
    /// Resolve `name` to a guest VA: table globals, extra globals, then HLE trampoline.
    pub fn resolve_target(
        &self,
        name: &str,
        hle_magic_base: u64,
        extra_globals: &std::collections::HashMap<String, u64>,
    ) -> u64 {
        if let Some(&va) = self.globals.get(name).or_else(|| extra_globals.get(name)) {
            return va;
        }
        if let Some((idx, _)) = self
            .entries
            .iter()
            .enumerate()
            .find(|(_, (_, n))| n == name)
        {
            return hle_magic_base + (idx as u64) * 8;
        }
        hle_magic_base
    }

    /// Bind slot `index`: write final target into GOT, return target VA.
    pub fn bind_slot(
        &self,
        state: &mut MachineState,
        index: usize,
        hle_magic_base: u64,
        extra_globals: &std::collections::HashMap<String, u64>,
    ) -> Option<u64> {
        let (got_va, name) = self.entries.get(index)?.clone();
        let target = self.resolve_target(&name, hle_magic_base, extra_globals);
        let ptr_size = if self.is_64bit { 8 } else { 4 };
        let bytes =
            crate::pcode::state::encode_u64(target, ptr_size, state.spaces_layout.big_endian);
        let _ = state.write_ram_unwatched(got_va, &bytes[..ptr_size]);
        tracing::info!(
            "plt lazy bind: [{}] {} @ GOT 0x{:X} -> 0x{:X}",
            index,
            name,
            got_va,
            target
        );
        Some(target)
    }
}
