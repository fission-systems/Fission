//! ELF dynamic linker scaffolding (cleanroom; no QEMU/vendor deps).
//!
//! Dynamic binaries use one of these paths:
//! 1. **HLE GOT** (default): patch JUMP_SLOT/GLOB_DAT to magic trampolines and
//!    emulate libc entry (`__libc_start_main`) without loading `ld.so`.
//! 2. **Interpreter**: when `FISSION_ENABLE_DYNLINK=1` and the host can open the
//!    `PT_INTERP` path (or `FISSION_LD_SO` override), map the interpreter into
//!    guest memory and transfer entry to it. Full glibc/musl ld.so still needs
//!    richer openat/mmap/read coverage — this is the structural path, not a
//!    claim of complete dynamic linking.
//!
//! AArch64 currently uses the HLE GOT path only. It applies `RELATIVE`,
//! `ABS64`, `GLOB_DAT`, and `JUMP_SLOT` relocations from the ELF dynamic table;
//! imported calls are then routed through the registered HLE procedures.
//! AArch64 interpreters and guest shared libraries are not loaded yet. This
//! path never searches host library directories by soname.

use crate::pcode::page_map::prot;
use crate::pcode::state::MachineState;
use anyhow::{Context, Result};
use fission_loader::loader::LoadedBinary;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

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

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DynlinkInfo {
    pub mode: DynlinkMode,
    /// Guest path string from PT_INTERP (e.g. `/lib/ld-musl-x86_64.so.1`).
    pub interp_path: Option<String>,
    /// Host path actually loaded (if any).
    pub host_interp_path: Option<String>,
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

const PT_INTERP: u32 = 3;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
/// Bound transitive shared library closure so cyclic or host-polluted graphs remain finite.
const MAX_SHARED_LIBS: usize = 64;
/// Preferred guest base for a PIE-style dynamic linker image.
const DEFAULT_INTERP_BASE: u64 = 0x0000_5555_5555_0000;
/// First guest base for DT_NEEDED shared libraries (grows upward).
const SHARED_LIB_BASE_START: u64 = 0x0000_7F00_0000_0000;
const LIB_BASE_STRIDE: u64 = 0x0000_0000_0200_0000; // 32 MiB slots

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

static DYNLINK_OPTIONS: std::sync::OnceLock<DynlinkOptions> = std::sync::OnceLock::new();

/// Set the process's dynamic-linking options. Only the first call takes
/// effect, like the environment it replaces, so every emulator in the
/// process links the same way; returns `false` when options were already set.
pub fn set_dynlink_options(options: DynlinkOptions) -> bool {
    DYNLINK_OPTIONS.set(options).is_ok()
}

fn env_flag(name: &str) -> bool {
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
    if addr & 0xFFFF_FFFF_8000_0000 == PLT_LAZY_MARK {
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
    let in_main_image = binary.inner().sections.iter().any(|section| {
        val >= section.virtual_address && val - section.virtual_address < section.virtual_size
    });
    !in_main_image && state.page_map.is_mapped(val)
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
        let _ = state.write_space(state.ram_space(), got_va, &bytes[..ptr_size]);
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

// DT_* tags (ELF)
const DT_NULL: i64 = 0;
const DT_NEEDED: i64 = 1;
const DT_STRTAB: i64 = 5;
const DT_STRSZ: i64 = 10;
const DT_FLAGS: i64 = 30;
const DT_FLAGS_1: i64 = 0x6fff_fffb;
const DF_BIND_NOW: u64 = 0x8;
const DF_1_NOW: u64 = 0x1;
const STT_FUNC: u8 = 2;
const STT_OBJECT: u8 = 1;
const STB_GLOBAL: u8 = 1;
const STB_WEAK: u8 = 2;
const SHN_UNDEF: u16 = 0;

/// Read PT_INTERP path from raw ELF bytes (64-bit LE).
pub fn parse_pt_interp(data: &[u8]) -> Option<String> {
    if data.len() < 64 || data[0..4] != [0x7f, b'E', b'L', b'F'] {
        return None;
    }
    let is_64 = data[4] == 2;
    let is_le = data[5] == 1;
    if !is_64 || !is_le {
        return None;
    }
    let phoff = usize::try_from(u64::from_le_bytes(data[32..40].try_into().ok()?)).ok()?;
    let phentsize = usize::from(u16::from_le_bytes(data[54..56].try_into().ok()?));
    let phnum = usize::from(u16::from_le_bytes(data[56..58].try_into().ok()?));
    if phentsize < 56 {
        return None;
    }
    for i in 0..phnum {
        let off = phoff.checked_add(i.checked_mul(phentsize)?)?;
        let Some(end) = off.checked_add(56) else {
            return None;
        };
        if end > data.len() {
            break;
        }
        let p_type = u32::from_le_bytes(data[off..off + 4].try_into().ok()?);
        if p_type != PT_INTERP {
            continue;
        }
        let p_offset =
            usize::try_from(u64::from_le_bytes(data[off + 8..off + 16].try_into().ok()?)).ok()?;
        let p_filesz = usize::try_from(u64::from_le_bytes(
            data[off + 32..off + 40].try_into().ok()?,
        ))
        .ok()?;
        let Some(file_end) = p_offset.checked_add(p_filesz) else {
            return None;
        };
        if p_offset == 0 || p_filesz == 0 || file_end > data.len() {
            return None;
        }
        let raw = data.get(p_offset..file_end)?;
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        let s = String::from_utf8_lossy(&raw[..end]).into_owned();
        if s.is_empty() {
            return None;
        }
        return Some(s);
    }
    None
}

pub(crate) fn host_interp_candidate(guest_path: &str) -> Option<PathBuf> {
    if let Some(pb) = DYNLINK_OPTIONS
        .get()
        .and_then(|options| options.ld_so.clone())
    {
        if pb.is_file() {
            return Some(pb);
        }
    }
    if let Ok(p) = std::env::var("FISSION_LD_SO") {
        let pb = PathBuf::from(p);
        if pb.is_file() {
            return Some(pb);
        }
    }
    let pb = PathBuf::from(guest_path);
    if pb.is_file() {
        return Some(pb);
    }
    // Common musl/glibc names on a Linux host when the embedded path is absolute.
    None
}

pub(crate) fn dynlink_enabled() -> bool {
    DYNLINK_OPTIONS
        .get()
        .and_then(|options| options.host_interpreter)
        .unwrap_or_else(|| env_flag("FISSION_ENABLE_DYNLINK"))
}

/// True when GOT should be left for a host-mapped ld.so (opt-in interpreter mode).
pub fn should_skip_got_hle(binary: &LoadedBinary) -> bool {
    if !dynlink_enabled() {
        return false;
    }
    let Some(gpath) = parse_pt_interp(binary.inner().data.as_slice()) else {
        return false;
    };
    host_interp_candidate(&gpath).is_some()
}

/// Decide dynlink mode and optionally map the host interpreter into `state`.
///
/// Returns info; on `Interpreter` mode also maps PT_LOAD segments of the
/// interpreter and sets `interp_entry` for the process image entry override.
pub fn prepare_dynlink(state: &mut MachineState, binary: &LoadedBinary) -> Result<DynlinkInfo> {
    let search = lib_search_paths();
    prepare_dynlink_with_search_paths(state, binary, &search)
}

/// Same as [`prepare_dynlink`], using caller-supplied target library search roots
/// instead of global options/environment.
pub fn prepare_dynlink_with_search_paths(
    state: &mut MachineState,
    binary: &LoadedBinary,
    search_paths: &[PathBuf],
) -> Result<DynlinkInfo> {
    let data = binary.inner().data.as_slice();
    let main_entry = binary.inner().entry_point;
    let interp = parse_pt_interp(data);
    let has_got = !binary.inner().iat_symbols.is_empty();
    let has_dynamic = elf64_has_pt_dynamic(data)?;

    if interp.is_none() && !has_got && !has_dynamic {
        return Ok(DynlinkInfo {
            mode: DynlinkMode::Static,
            main_entry,
            ..Default::default()
        });
    }

    let machine = elf64_machine(data)?;
    match machine {
        EM_X86_64 => prepare_dynlink_x86_64(state, binary, interp, has_got, search_paths),
        EM_AARCH64 => prepare_dynlink_aarch64(state, binary, interp),
        other => anyhow::bail!(
            "unsupported ELF e_machine {other} in dynamic-link path (expected x86-64 ({EM_X86_64}) or AArch64 ({EM_AARCH64}))"
        ),
    }
}

fn prepare_dynlink_x86_64(
    state: &mut MachineState,
    binary: &LoadedBinary,
    guest_interp: Option<String>,
    has_got: bool,
    search_paths: &[PathBuf],
) -> Result<DynlinkInfo> {
    let main_entry = binary.inner().entry_point;

    if dynlink_enabled() {
        if let Some(ref gpath) = guest_interp {
            if let Some(host) = host_interp_candidate(gpath) {
                match map_interpreter(state, &host, DEFAULT_INTERP_BASE, EM_X86_64) {
                    Ok(mapped) => {
                        tracing::info!(
                            "dynlink: mapped interpreter {} at base=0x{:X} entry=0x{:X}",
                            host.display(),
                            mapped.base,
                            mapped.entry
                        );
                        return Ok(DynlinkInfo {
                            mode: DynlinkMode::Interpreter,
                            interp_path: guest_interp,
                            host_interp_path: Some(host.display().to_string()),
                            interp_base: mapped.base,
                            interp_entry: mapped.entry,
                            main_entry,
                            ..Default::default()
                        });
                    }
                    Err(e) => {
                        tracing::warn!(
                            "dynlink: failed to map interpreter {}: {e:#}; falling back to HLE GOT",
                            host.display()
                        );
                    }
                }
            } else {
                tracing::debug!(
                    "dynlink: host cannot open PT_INTERP `{}` (set FISSION_LD_SO); HLE GOT",
                    gpath
                );
            }
        }
    }

    // Mini-dynlink: discover transitive closure, map staged libs, build global
    // scope, and apply validated relocations before mutating `state`.
    let mut shared = SharedLoadResult::default();
    let mut closure_error: Option<String> = None;
    if has_got
        || guest_interp.is_some()
        || !parse_dt_needed(binary.inner().data.as_slice()).0.is_empty()
    {
        match load_shared_libraries_with_paths(state, binary, search_paths) {
            Ok(loaded) => shared = loaded,
            // With no configured roots there is nothing the closure could have
            // resolved against, so refusing here would make every real
            // glibc-linked binary un-runnable. `state` is untouched on error
            // (all four phases stage before committing), so the documented HLE
            // GOT path is still available.
            Err(err) if search_paths.is_empty() => {
                tracing::warn!(
                    "dynlink: dependency closure unavailable ({err:#}); using HLE GOT (pass --lib-path or FISSION_LIB_PATH to load staged libraries)"
                );
                closure_error = Some(format!("{err:#}"));
                // The HLE GOT path still needs the main image's own
                // self-contained fixups (RELATIVE tables, vtables, ...) and its
                // exports; skipping them left every PIE pointer table zeroed.
                let fallback = apply_main_fixups_without_closure(state, binary)?;
                shared.globals = fallback.globals;
                shared.hle_modeled_libs = fallback.hle_modeled_libs;
            }
            Err(err) => return Err(err),
        }
        if !shared.loaded_libs.is_empty() || shared.bind_now_applied {
            tracing::info!(
                "dynlink: SharedLibs mode — {} libs, bind_now={}, globals={}",
                shared.loaded_libs.len(),
                shared.bind_now_applied,
                shared.globals.len()
            );
            return Ok(DynlinkInfo {
                mode: DynlinkMode::SharedLibs,
                interp_path: guest_interp,
                host_interp_path: None,
                interp_base: 0,
                interp_entry: 0,
                main_entry,
                loaded_libs: shared.loaded_libs,
                loaded_lib_identities: shared.identities,
                hle_modeled_libs: shared.hle_modeled_libs,
                cycles_detected: shared.cycles_detected,
                symbol_conflicts: shared.symbol_conflicts,
                // bind_now false when lazy mode forced even if DT flags say NOW
                bind_now: shared.bind_now_applied && !lazy_bind_enabled(),
                global_symbols: shared.globals,
                closure_error: None,
            });
        }
    }

    Ok(DynlinkInfo {
        mode: DynlinkMode::HleGot,
        interp_path: guest_interp,
        host_interp_path: None,
        interp_base: 0,
        interp_entry: 0,
        main_entry,
        loaded_libs: Vec::new(),
        loaded_lib_identities: Vec::new(),
        hle_modeled_libs: shared.hle_modeled_libs,
        cycles_detected: shared.cycles_detected,
        symbol_conflicts: shared.symbol_conflicts,
        bind_now: false,
        global_symbols: shared.globals,
        closure_error,
    })
}

fn prepare_dynlink_aarch64(
    state: &mut MachineState,
    binary: &LoadedBinary,
    guest_interp: Option<String>,
) -> Result<DynlinkInfo> {
    if dynlink_enabled() && guest_interp.is_some() {
        anyhow::bail!(
            "AArch64 PT_INTERP execution is not supported; unset FISSION_ENABLE_DYNLINK to use the documented AArch64 HLE GOT path"
        );
    }

    // Image segments are mapped at their ELF virtual addresses, so this loader
    // currently has no load bias to add. Imports not defined by the main image
    // are left for LinuxEnv::patch_imports to bind to HLE trampolines.
    let globals = collect_global_symbols(binary.inner().data.as_slice(), 0);
    let stats = apply_rela_aarch64(state, binary.inner().data.as_slice(), 0, |name| {
        globals.get(name).copied()
    })?;
    tracing::info!(
        "AArch64 HLE dynlink: relative={} jump_slot={} glob_dat={} unresolved={}",
        stats.relative,
        stats.jump_slot,
        stats.glob_dat,
        stats.unresolved
    );

    Ok(DynlinkInfo {
        mode: DynlinkMode::HleGot,
        interp_path: guest_interp,
        host_interp_path: None,
        interp_base: 0,
        interp_entry: 0,
        main_entry: binary.inner().entry_point,
        loaded_libs: Vec::new(),
        bind_now: !lazy_bind_enabled(),
        global_symbols: globals,
        ..Default::default()
    })
}

fn elf64_machine(data: &[u8]) -> Result<u16> {
    if data.len() < 64 || data[0..4] != [0x7f, b'E', b'L', b'F'] {
        anyhow::bail!("dynamic-link input is not an ELF64 image");
    }
    if data[4] != 2 || data[5] != 1 {
        anyhow::bail!("dynamic-link path supports ELF64 little-endian images only");
    }
    Ok(u16::from_le_bytes([data[18], data[19]]))
}

fn elf64_has_pt_dynamic(data: &[u8]) -> Result<bool> {
    if data.len() < 64 || data[0..4] != [0x7f, b'E', b'L', b'F'] || data[4] != 2 || data[5] != 1 {
        // ELF32 and non-ELF images have separate/no current dynamic-link path.
        return Ok(false);
    }
    let phoff = usize::try_from(u64::from_le_bytes(data[32..40].try_into().unwrap()))
        .context("program-header offset too large")?;
    let phentsize = usize::from(u16::from_le_bytes(data[54..56].try_into().unwrap()));
    let phnum = usize::from(u16::from_le_bytes(data[56..58].try_into().unwrap()));
    if phnum == 0 {
        return Ok(false);
    }
    if phentsize < 56 {
        anyhow::bail!("invalid ELF program-header size {phentsize}");
    }
    for i in 0..phnum {
        let off = phoff
            .checked_add(
                i.checked_mul(phentsize)
                    .context("program-header offset overflow")?,
            )
            .context("program-header offset overflow")?;
        let header_end = off
            .checked_add(4)
            .context("program-header bounds overflow")?;
        let header = data
            .get(off..header_end)
            .context("truncated ELF program header")?;
        if u32::from_le_bytes(header.try_into().unwrap()) == PT_DYNAMIC {
            return Ok(true);
        }
    }
    Ok(false)
}

// ── DT_NEEDED shared library load loop ──────────────────────────────────────

#[derive(Default)]
struct SharedLoadResult {
    loaded_libs: Vec<(String, u64)>,
    identities: Vec<LoadedLibIdentity>,
    hle_modeled_libs: Vec<String>,
    cycles_detected: Vec<(String, String)>,
    symbol_conflicts: Vec<SymbolConflict>,
    bind_now_applied: bool,
    globals: std::collections::HashMap<String, u64>,
}

/// Configured target library roots only (`DynlinkOptions.lib_paths` then
/// `FISSION_LIB_PATH`). Never falls back to unrestricted host system dirs: an
/// empty result means no libraries were staged, and a closure that cannot be
/// satisfied then degrades to the HLE GOT path instead of failing the run.
fn lib_search_paths() -> Vec<PathBuf> {
    let mut paths: Vec<PathBuf> = DYNLINK_OPTIONS
        .get()
        .map(|options| options.lib_paths.clone())
        .unwrap_or_default();
    if let Ok(p) = std::env::var("FISSION_LIB_PATH") {
        for part in p.split(':') {
            if !part.is_empty() {
                paths.push(PathBuf::from(part));
            }
        }
    }
    paths
}

/// `DT_NEEDED` may be a bare soname, a relative path, or an absolute path.
/// Under the target-root policy all three are resolved *inside* a configured
/// root: the leading `/` is stripped, and traversal, backslashes and NUL are
/// rejected so a crafted dependency cannot escape the root.
fn validate_soname_for_root_lookup(soname: &str) -> Result<()> {
    if soname.is_empty()
        || soname.trim_start_matches('/').is_empty()
        || soname.contains('\\')
        || soname.contains('\0')
        || soname.contains("..")
    {
        anyhow::bail!("unsafe DT_NEEDED soname `{soname}` rejected by target-root policy");
    }
    Ok(())
}

fn is_hle_modeled_runtime_soname(soname: &str) -> bool {
    const HLE_PREFIXES: &[&str] = &[
        "libc.so",
        "libc.musl-",
        "libm.so",
        "libpthread.so",
        "libdl.so",
        "librt.so",
        "ld-linux",
        "ld-musl",
        "libgcc_s.so",
    ];
    HLE_PREFIXES.iter().any(|prefix| soname.starts_with(prefix))
}

/// Search only within configured target roots, verifying that canonicalized
/// candidates do not escape the root directory (e.g. via symlinks or traversal).
fn find_library_in_roots(soname: &str, search: &[PathBuf]) -> Option<PathBuf> {
    if validate_soname_for_root_lookup(soname).is_err() {
        return None;
    }
    // An absolute or relative `DT_NEEDED` path resolves inside each root, never
    // against the host filesystem.
    let relative = soname.trim_start_matches('/');
    for dir in search {
        let Ok(canon_dir) = std::fs::canonicalize(dir) else {
            continue;
        };
        let cand = canon_dir.join(relative);
        let Ok(canon_cand) = std::fs::canonicalize(&cand) else {
            continue;
        };
        if canon_cand.starts_with(&canon_dir) && canon_cand.is_file() {
            return Some(canon_cand);
        }
    }
    None
}

/// Bounds-checked little-endian reads of an ELF file's bytes.
///
/// Every offset, size, count and index in a dynamic image comes from the
/// file, and the readers below used them in plain arithmetic -- `shoff + i *
/// shentsize`, `str_off + st_name` -- so a file that names an offset near the
/// top of the address range was an overflow panic in a checked build and a
/// wrapped, wrong offset in an unchecked one. Here an offset that does not
/// fit, or a range that is not in the file, is `None`.
#[derive(Clone, Copy)]
struct Elf<'a>(&'a [u8]);

/// The fields of a program header these readers use.
struct ProgramHeader {
    p_type: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
}

impl<'a> Elf<'a> {
    fn bytes(self, offset: usize, len: usize) -> Option<&'a [u8]> {
        self.0.get(offset..offset.checked_add(len)?)
    }

    fn u16(self, offset: usize) -> Option<u16> {
        Some(u16::from_le_bytes(self.bytes(offset, 2)?.try_into().ok()?))
    }

    fn u32(self, offset: usize) -> Option<u32> {
        Some(u32::from_le_bytes(self.bytes(offset, 4)?.try_into().ok()?))
    }

    fn u64(self, offset: usize) -> Option<u64> {
        Some(u64::from_le_bytes(self.bytes(offset, 8)?.try_into().ok()?))
    }

    /// A 64-bit field holding a file offset or size, as a `usize`.
    fn size(self, offset: usize) -> Option<usize> {
        usize::try_from(self.u64(offset)?).ok()
    }

    /// Where entry `index` of a table at `base` with `entry_size`-byte
    /// entries starts.
    fn entry(base: usize, index: usize, entry_size: usize) -> Option<usize> {
        base.checked_add(index.checked_mul(entry_size)?)
    }

    /// The NUL-terminated string at `offset`; `None` when it is outside the
    /// file or runs off its end.
    fn cstr(self, offset: usize) -> Option<String> {
        let tail = self.0.get(offset..)?;
        let len = tail.iter().position(|&b| b == 0)?;
        Some(String::from_utf8_lossy(&tail[..len]).into_owned())
    }

    /// The ELF64 program headers that lie wholly inside the file, in order.
    fn program_headers(self) -> impl Iterator<Item = ProgramHeader> + 'a {
        let table = self.size(32).zip(self.u16(54)).zip(self.u16(56));
        let (phoff, phentsize, phnum) = match table {
            Some(((phoff, phentsize), phnum)) => (phoff, usize::from(phentsize), phnum),
            None => (0, 0, 0),
        };
        (0..usize::from(phnum)).map_while(move |index| {
            let header = self.bytes(Self::entry(phoff, index, phentsize)?, 56)?;
            let field = |at: usize| u64::from_le_bytes(header[at..at + 8].try_into().unwrap());
            Some(ProgramHeader {
                p_type: u32::from_le_bytes(header[0..4].try_into().unwrap()),
                p_offset: field(8),
                p_vaddr: field(16),
                p_filesz: field(32),
            })
        })
    }
}

const DT_SONAME: i64 = 14;
const DT_VERSYM: i64 = 0x6fff_fff0;
const DT_VERDEF: i64 = 0x6fff_fffc;
const DT_VERNEED: i64 = 0x6fff_fffe;
const STT_GNU_IFUNC: u8 = 10;
const STV_DEFAULT: u8 = 0;
const STV_PROTECTED: u8 = 3;
const R_X86_64_IRELATIVE: u32 = 37;

/// Parse DT_NEEDED, DT_SONAME, and bind-now flags safely from `PT_DYNAMIC`.
fn parse_dynamic_deps_and_soname(data: &[u8]) -> (Vec<String>, Option<String>, bool) {
    let mut needed = Vec::new();
    let mut soname = None;
    let mut bind_now = false;
    if data.len() < 64 || data[0..4] != [0x7f, b'E', b'L', b'F'] || data[4] != 2 || data[5] != 1 {
        return (needed, soname, bind_now);
    }
    let elf = Elf(data);
    let Some(dynamic) = elf.program_headers().find(|ph| ph.p_type == PT_DYNAMIC) else {
        return (needed, soname, bind_now);
    };
    let dyn_off = usize::try_from(dynamic.p_offset).unwrap_or(usize::MAX);
    let dyn_filesz = usize::try_from(dynamic.p_filesz).unwrap_or(usize::MAX);

    let mut tags: Vec<(i64, u64)> = Vec::new();
    let mut i = 0usize;
    while i < dyn_filesz {
        let Some(entry) = dyn_off.checked_add(i).and_then(|at| elf.bytes(at, 16)) else {
            break;
        };
        let tag = i64::from_le_bytes(entry[..8].try_into().unwrap());
        let val = u64::from_le_bytes(entry[8..].try_into().unwrap());
        if tag == DT_NULL {
            break;
        }
        tags.push((tag, val));
        i += 16;
    }

    let strtab_va = tags.iter().find(|(t, _)| *t == DT_STRTAB).map(|(_, v)| *v);
    let strsz = tags
        .iter()
        .find(|(t, _)| *t == DT_STRSZ)
        .map(|(_, v)| *v)
        .unwrap_or(0);
    let strtab_off = strtab_va.and_then(|va| vaddr_to_offset(data, va));

    let read_str = |val: u64| -> Option<String> {
        let soff = strtab_off?;
        if strsz == 0 {
            return None;
        }
        let off = soff.checked_add(usize::try_from(val).ok()?)?;
        elf.cstr(off)
            .or_else(|| {
                let tail = data.get(off..)?;
                let tail = &tail[..tail.len().min(256)];
                Some(String::from_utf8_lossy(tail).into_owned())
            })
            .filter(|s| !s.is_empty())
    };

    for &(tag, val) in &tags {
        if tag == DT_FLAGS && (val & DF_BIND_NOW) != 0 {
            bind_now = true;
        }
        if tag == DT_FLAGS_1 && (val & DF_1_NOW) != 0 {
            bind_now = true;
        }
        if tag == DT_NEEDED {
            if let Some(name) = read_str(val) {
                needed.push(name);
            }
        }
        if tag == DT_SONAME && soname.is_none() {
            soname = read_str(val);
        }
    }
    // Mini-dynlink always uses eager BIND_NOW semantics when loading shared libs.
    let _ = bind_now;
    (needed, soname, true)
}

/// Report whether a module carries GNU symbol-versioning tables.
fn symbol_versioning_present(data: &[u8]) -> bool {
    if data.len() < 64 {
        return false;
    }
    let elf = Elf(data);
    let Some(dynamic) = elf.program_headers().find(|ph| ph.p_type == PT_DYNAMIC) else {
        return false;
    };
    let dyn_off = usize::try_from(dynamic.p_offset).unwrap_or(usize::MAX);
    let dyn_filesz = usize::try_from(dynamic.p_filesz).unwrap_or(usize::MAX);
    let mut i = 0usize;
    while i < dyn_filesz {
        let Some(entry) = dyn_off.checked_add(i).and_then(|at| elf.bytes(at, 16)) else {
            break;
        };
        let tag = i64::from_le_bytes(entry[..8].try_into().unwrap());
        if tag == DT_NULL {
            break;
        }
        if matches!(tag, DT_VERSYM | DT_VERDEF | DT_VERNEED) {
            return true;
        }
        i += 16;
    }
    false
}

/// Symbol versioning is not a reason to refuse a module.
///
/// Essentially every glibc-linked object carries `DT_VERNEED`/`DT_VERSYM`, so
/// treating it as unsupported rejected real binaries before they could run.
/// The mini-dynlinker resolves by bare symbol name, which satisfies a versioned
/// reference with whatever definition the global scope holds -- an
/// approximation worth a warning, not a load failure.
fn check_unsupported_symbol_versioning(data: &[u8], module: &str) -> Result<()> {
    if symbol_versioning_present(data) {
        tracing::warn!(
            "dynlink: `{module}` carries ELF symbol versioning (DT_VER*); symbols are bound by name and version requirements are ignored"
        );
    }
    Ok(())
}

/// Parse DT_NEEDED sonames and bind-now flag from ELF dynamic section.
pub fn parse_dt_needed(data: &[u8]) -> (Vec<String>, bool) {
    let (needed, _, bind_now) = parse_dynamic_deps_and_soname(data);
    (needed, bind_now)
}

fn vaddr_to_offset(data: &[u8], va: u64) -> Option<usize> {
    for ph in Elf(data).program_headers() {
        if ph.p_type != PT_LOAD {
            continue;
        }
        if va >= ph.p_vaddr && va - ph.p_vaddr < ph.p_filesz {
            return usize::try_from(ph.p_offset.checked_add(va - ph.p_vaddr)?).ok();
        }
    }
    // PIE often has vaddr == offset for early segments.
    usize::try_from(va)
        .ok()
        .filter(|offset| *offset < data.len())
}

fn collect_global_symbols(data: &[u8], load_bias: u64) -> std::collections::HashMap<String, u64> {
    collect_module_exports(data, load_bias, "<main>", false)
        .unwrap_or_default()
        .into_iter()
        .map(|(name, val, _bind)| (name, val))
        .collect()
}

fn parse_dynsym_exports(
    elf: Elf<'_>,
    (sym_off, count, entsz): (usize, usize, usize),
    (str_off, str_size): (usize, usize),
    load_bias: u64,
    module: &str,
    strict_ifunc: bool,
    seen: &mut std::collections::HashSet<String>,
    exports: &mut Vec<(String, u64, u8)>,
) -> Result<()> {
    for index in 0..count {
        let Some(sym) = Elf::entry(sym_off, index, entsz).and_then(|at| elf.bytes(at, 24)) else {
            break;
        };
        let st_name = u32::from_le_bytes(sym[0..4].try_into().unwrap()) as usize;
        let st_info = sym[4];
        let st_other = sym[5];
        let st_shndx = u16::from_le_bytes(sym[6..8].try_into().unwrap());
        let st_value = u64::from_le_bytes(sym[8..16].try_into().unwrap());
        if st_shndx == SHN_UNDEF || st_value == 0 || st_name >= str_size {
            continue;
        }
        let bind = st_info >> 4;
        let ty = st_info & 0xf;
        if bind != STB_GLOBAL && bind != STB_WEAK {
            continue;
        }
        let visibility = st_other & 0x3;
        if visibility != STV_DEFAULT && visibility != STV_PROTECTED {
            continue;
        }
        let Some(name) = str_off
            .checked_add(st_name)
            .and_then(|off| elf.cstr(off))
            .filter(|n| !n.is_empty())
        else {
            continue;
        };
        if ty == STT_GNU_IFUNC {
            if strict_ifunc {
                anyhow::bail!(
                    "module `{module}` exports unsupported STT_GNU_IFUNC symbol `{name}`"
                );
            }
            continue;
        }
        if ty != STT_FUNC && ty != STT_OBJECT && ty != 0 {
            continue;
        }
        if seen.insert(name.clone()) {
            exports.push((name, st_value.saturating_add(load_bias), bind));
        }
    }
    Ok(())
}

fn collect_module_exports(
    data: &[u8],
    load_bias: u64,
    module: &str,
    strict_ifunc: bool,
) -> Result<Vec<(String, u64, u8)>> {
    let mut exports = Vec::new();
    let mut seen = std::collections::HashSet::new();
    if data.len() < 64 {
        return Ok(exports);
    }
    let elf = Elf(data);

    let shoff = elf.size(40).unwrap_or(0);
    let shentsize = usize::from(elf.u16(58).unwrap_or(0));
    let shnum = usize::from(elf.u16(60).unwrap_or(0));
    if shentsize >= 64 && shoff != 0 {
        let section =
            |index: usize| Elf::entry(shoff, index, shentsize).and_then(|at| elf.bytes(at, 64));
        let field =
            |header: &[u8], at: usize| u64::from_le_bytes(header[at..at + 8].try_into().unwrap());
        for si in 0..shnum {
            let Some(header) = section(si) else { break };
            let sh_type = u32::from_le_bytes(header[4..8].try_into().unwrap());
            // SHT_DYNSYM = 11
            if sh_type != 11 {
                continue;
            }
            let (Ok(sym_off), Ok(sym_size)) = (
                usize::try_from(field(header, 24)),
                usize::try_from(field(header, 32)),
            ) else {
                continue;
            };
            let entsz = match usize::try_from(field(header, 56)) {
                Ok(e) if e > 0 => e,
                _ => 24,
            };
            let str_link = u32::from_le_bytes(header[40..44].try_into().unwrap()) as usize;
            if str_link >= shnum {
                continue;
            }
            let Some(strings) = section(str_link) else {
                continue;
            };
            let (Ok(str_off), Ok(str_size)) = (
                usize::try_from(field(strings, 24)),
                usize::try_from(field(strings, 32)),
            ) else {
                continue;
            };
            parse_dynsym_exports(
                elf,
                (sym_off, sym_size / entsz, entsz),
                (str_off, str_size),
                load_bias,
                module,
                strict_ifunc,
                &mut seen,
                &mut exports,
            )?;
        }
    }
    if exports.is_empty() {
        if let Ok(tables) = elf64_dynamic_tables(data) {
            if let (Some(sym_off), Some(strtab)) = (tables.symtab_offset, tables.strtab) {
                let count = tables.symbol_count.unwrap_or(0);
                let entsz = tables.sym_entry_size.max(24);
                parse_dynsym_exports(
                    elf,
                    (sym_off, count, entsz),
                    strtab,
                    load_bias,
                    module,
                    strict_ifunc,
                    &mut seen,
                    &mut exports,
                )?;
            }
        }
    }
    Ok(exports)
}

struct DiscoveredModule {
    soname: String,
    canonical_soname: String,
    canonical_path: PathBuf,
    blake3: String,
    bytes: Vec<u8>,
    needed: Vec<String>,
}

struct MappedModule {
    soname: String,
    canonical_path: PathBuf,
    blake3: String,
    base: u64,
    bias: u64,
    bytes: Vec<u8>,
    needed: Vec<String>,
}

fn reaches_in_graph(
    edges: &std::collections::HashMap<String, Vec<String>>,
    start: &str,
    goal: &str,
) -> bool {
    if start == goal {
        return true;
    }
    let mut visited = std::collections::HashSet::new();
    let mut queue = std::collections::VecDeque::new();
    visited.insert(start);
    queue.push_back(start);
    while let Some(node) = queue.pop_front() {
        if let Some(neighbors) = edges.get(node) {
            for next in neighbors {
                if next == goal {
                    return true;
                }
                if visited.insert(next.as_str()) {
                    queue.push_back(next.as_str());
                }
            }
        }
    }
    false
}

/// Phase 1: Bounded BFS transitive dependency closure within configured target
/// search roots, detecting cycles and duplicate identities without mapping.
fn discover_dependency_closure(
    main_data: &[u8],
    search_paths: &[PathBuf],
) -> Result<(
    Vec<DiscoveredModule>,
    Vec<String>,
    Vec<(String, String)>,
    bool,
)> {
    check_unsupported_symbol_versioning(main_data, "<main>")?;
    let (main_needed, _, bind_now) = parse_dynamic_deps_and_soname(main_data);

    let mut discovered: Vec<DiscoveredModule> = Vec::new();
    let mut visited_by_name: std::collections::HashMap<String, usize> =
        std::collections::HashMap::new();
    let mut visited_by_identity: std::collections::HashMap<(PathBuf, String), usize> =
        std::collections::HashMap::new();
    let mut hle_modeled_libs: Vec<String> = Vec::new();
    let mut cycles_detected: Vec<(String, String)> = Vec::new();
    let mut edges: std::collections::HashMap<String, Vec<String>> =
        std::collections::HashMap::new();
    let mut queue: std::collections::VecDeque<(String, String)> = main_needed
        .into_iter()
        .map(|dep| ("<main>".to_string(), dep))
        .collect();

    while let Some((requester, soname)) = queue.pop_front() {
        validate_soname_for_root_lookup(&soname)
            .with_context(|| format!("invalid dependency requested by `{requester}`"))?;

        if let Some(&idx) = visited_by_name.get(&soname) {
            let target_name = discovered[idx].canonical_soname.clone();
            if reaches_in_graph(&edges, &target_name, &requester) {
                cycles_detected.push((requester.clone(), target_name.clone()));
            }
            edges.entry(requester).or_default().push(target_name);
            continue;
        }

        let Some(canonical_path) = find_library_in_roots(&soname, search_paths) else {
            if is_hle_modeled_runtime_soname(&soname) {
                if !hle_modeled_libs.contains(&soname) {
                    hle_modeled_libs.push(soname);
                }
                continue;
            }
            anyhow::bail!(
                "missing required shared library `{soname}` (needed by `{requester}`) in configured target library roots"
            );
        };

        let lib_bin = LoadedBinary::from_file(&canonical_path)
            .with_context(|| format!("load shared library {}", canonical_path.display()))?;
        let blake3 = lib_bin.hash.clone();
        let bytes = lib_bin.inner().data.as_slice().to_vec();
        let machine = elf64_machine(&bytes)
            .with_context(|| format!("validate ELF64 header of shared library `{soname}`"))?;
        if machine != EM_X86_64 {
            anyhow::bail!(
                "shared library `{soname}` e_machine={machine} mismatch (expected {EM_X86_64})"
            );
        }
        check_unsupported_symbol_versioning(&bytes, &soname)?;

        if let Some(&idx) = visited_by_identity.get(&(canonical_path.clone(), blake3.clone())) {
            let target_name = discovered[idx].canonical_soname.clone();
            visited_by_name.insert(soname, idx);
            if reaches_in_graph(&edges, &target_name, &requester) {
                cycles_detected.push((requester.clone(), target_name.clone()));
            }
            edges.entry(requester).or_default().push(target_name);
            continue;
        }

        if discovered.len() >= MAX_SHARED_LIBS {
            anyhow::bail!(
                "transitive shared library closure exceeded bound of {MAX_SHARED_LIBS} modules"
            );
        }

        let (child_needed, dt_soname, _) = parse_dynamic_deps_and_soname(&bytes);
        let canonical_soname = dt_soname.unwrap_or_else(|| soname.clone());
        let idx = discovered.len();
        visited_by_name.insert(soname.clone(), idx);
        visited_by_name.insert(canonical_soname.clone(), idx);
        visited_by_identity.insert((canonical_path.clone(), blake3.clone()), idx);
        edges
            .entry(requester)
            .or_default()
            .push(canonical_soname.clone());

        for dep in &child_needed {
            queue.push_back((canonical_soname.clone(), dep.clone()));
        }

        discovered.push(DiscoveredModule {
            soname,
            canonical_soname,
            canonical_path,
            blake3,
            bytes,
            needed: child_needed,
        });
    }

    Ok((discovered, hle_modeled_libs, cycles_detected, bind_now))
}

/// Phase 2: Map every discovered library into `staged_state` in deterministic
/// order while checking segment collisions against main image and earlier libs.
fn map_discovered_libraries(
    staged_state: &mut MachineState,
    binary: &LoadedBinary,
    discovered: Vec<DiscoveredModule>,
) -> Result<Vec<MappedModule>> {
    let mut occupied_ranges: Vec<(u64, u64, String)> = binary
        .inner()
        .sections
        .iter()
        .filter(|s| s.virtual_size > 0)
        .map(|s| {
            (
                s.virtual_address,
                s.virtual_address.saturating_add(s.virtual_size),
                "<main>".to_string(),
            )
        })
        .collect();

    let mut mapped_modules = Vec::with_capacity(discovered.len());
    let mut next_base = SHARED_LIB_BASE_START;

    for module in discovered {
        let mapped = map_elf64_segments(
            staged_state,
            &module.bytes,
            next_base,
            EM_X86_64,
            &module.soname,
            Some(&mut occupied_ranges),
        )
        .with_context(|| {
            format!(
                "map shared lib {} ({})",
                module.soname,
                module.canonical_path.display()
            )
        })?;
        tracing::info!(
            "dynlink: mapped `{}` from {} at base=0x{:X} (blake3={})",
            module.soname,
            module.canonical_path.display(),
            mapped.base,
            module.blake3
        );
        if mapped.bias != 0 {
            let aligned_end = (mapped.max_end.saturating_add(0xFFF)) & !0xFFF;
            next_base = next_base
                .saturating_add(LIB_BASE_STRIDE)
                .max(aligned_end.saturating_add(0x1000));
        }
        mapped_modules.push(MappedModule {
            soname: module.soname,
            canonical_path: module.canonical_path,
            blake3: module.blake3,
            base: mapped.base,
            bias: mapped.bias,
            bytes: module.bytes,
            needed: module.needed,
        });
    }

    Ok(mapped_modules)
}

/// Phase 3: Build complete deterministic global symbol scope across `[main, lib_1, ...]`
/// enforcing visibility and strong-vs-weak rules while recording strong collisions.
fn build_global_symbol_scope(
    main_data: &[u8],
    main_bias: u64,
    mapped_modules: &[MappedModule],
) -> Result<(std::collections::HashMap<String, u64>, Vec<SymbolConflict>)> {
    let mut chosen: std::collections::HashMap<String, (u64, u8, String)> =
        std::collections::HashMap::new();
    let mut conflicts: Vec<SymbolConflict> = Vec::new();

    let mut ingest = |module: &str, bytes: &[u8], bias: u64| -> Result<()> {
        for (name, addr, bind) in collect_module_exports(bytes, bias, module, true)? {
            match chosen.get(&name) {
                None => {
                    chosen.insert(name, (addr, bind, module.to_string()));
                }
                // Linux (glibc `do_lookup_x`, musl `find_sym`) binds to the first
                // definition in scope order, weak or strong: a later strong
                // definition does not displace an earlier weak one.
                Some(&(prev_addr, prev_bind, ref prev_mod)) => {
                    if prev_bind == STB_GLOBAL && bind == STB_GLOBAL && prev_mod != module {
                        conflicts.push(SymbolConflict {
                            symbol: name,
                            chosen_module: prev_mod.clone(),
                            chosen_addr: prev_addr,
                            shadowed_module: module.to_string(),
                            shadowed_addr: addr,
                        });
                    }
                }
            }
        }
        Ok(())
    };

    ingest("<main>", main_data, main_bias)?;
    for module in mapped_modules {
        ingest(&module.soname, &module.bytes, module.bias)?;
    }

    let globals = chosen
        .into_iter()
        .map(|(name, (addr, _, _))| (name, addr))
        .collect();
    Ok((globals, conflicts))
}

/// What the HLE GOT path keeps from the main image when the strict closure
/// could not be satisfied.
struct MainOnlyFixups {
    globals: std::collections::HashMap<String, u64>,
    hle_modeled_libs: Vec<String>,
}

/// Lenient, main-image-only relocation used when there are no library roots
/// and the strict pipeline refused (an unmodeled `DT_NEEDED`, or a relocation
/// outside the strict subset such as `R_X86_64_COPY`). Unlike the strict
/// pipeline it never fails on what it cannot resolve: RELATIVE / ABS64 /
/// self-defined symbol slots are written, everything else is left for the HLE
/// GOT patching. It is committed to `state` only if every write succeeds.
fn apply_main_fixups_without_closure(
    state: &mut MachineState,
    binary: &LoadedBinary,
) -> Result<MainOnlyFixups> {
    let main_data = binary.inner().data.as_slice();
    let main_is_dyn = Elf(main_data).u16(16) == Some(ET_DYN);
    let main_bias = if main_is_dyn {
        binary.inner().image_base
    } else {
        0
    };
    let (needed, bind_now) = parse_dt_needed(main_data);
    let globals = collect_global_symbols(main_data, main_bias);

    let mut hle_modeled_libs: Vec<String> = Vec::new();
    for soname in needed {
        if is_hle_modeled_runtime_soname(&soname) && !hle_modeled_libs.contains(&soname) {
            hle_modeled_libs.push(soname);
        }
    }

    let eager = bind_now && !lazy_bind_enabled();
    let mut staged = state.clone();
    let stats = apply_rela_x86_64(&mut staged, main_data, main_bias, |name| {
        if eager {
            globals.get(name).copied()
        } else {
            None
        }
    })
    .context("apply main-image relocations without a library closure")?;
    tracing::info!(
        "dynlink: HLE GOT fallback — applied {} RELATIVE, {} ABS64 to the main image",
        stats.relative,
        stats.absolute
    );
    *state = staged;
    Ok(MainOnlyFixups {
        globals,
        hle_modeled_libs,
    })
}

/// Four-phase mini dynamic linker:
/// 1. Discover bounded transitive closure (failing on missing required modules)
/// 2. Map all modules into staged `MachineState` (checking range collisions)
/// 3. Construct complete global symbol scope with visibility/conflict tracking
/// 4. Validate and apply relocations for libraries and main before committing `state`.
fn load_shared_libraries_with_paths(
    state: &mut MachineState,
    binary: &LoadedBinary,
    search_paths: &[PathBuf],
) -> Result<SharedLoadResult> {
    let main_data = binary.inner().data.as_slice();
    let main_base = binary.inner().image_base;
    let main_is_dyn = Elf(main_data).u16(16) == Some(ET_DYN);
    let main_bias = if main_is_dyn { main_base } else { 0 };

    // Phase 1: Bounded transitive closure discovery.
    let (discovered, hle_modeled_libs, cycles_detected, bind_now) =
        discover_dependency_closure(main_data, search_paths)?;

    // Phase 2: Map every discovered library into a staged state copy.
    let mut staged_state = state.clone();
    let mapped_modules = map_discovered_libraries(&mut staged_state, binary, discovered)?;

    // Phase 3: Build global symbol scope across main and all mapped modules.
    let (globals, symbol_conflicts) =
        build_global_symbol_scope(main_data, main_bias, &mapped_modules)?;

    // Phase 4: Strict relocation across libraries and main against complete scope.
    let mut loaded_libs = Vec::with_capacity(mapped_modules.len());
    let mut identities = Vec::with_capacity(mapped_modules.len());
    for module in mapped_modules {
        let _lib_stats = apply_rela_x86_64_strict(
            &mut staged_state,
            &module.bytes,
            module.bias,
            &module.soname,
            |_| false,
            |name| globals.get(name).copied(),
        )
        .with_context(|| format!("relocate shared library `{}`", module.soname))?;
        loaded_libs.push((module.soname.clone(), module.base));
        identities.push(LoadedLibIdentity {
            soname: module.soname,
            canonical_path: module.canonical_path,
            blake3: module.blake3,
            base: module.base,
            bias: module.bias,
            needed: module.needed,
        });
    }

    let has_hle_runtime = !hle_modeled_libs.is_empty();
    let hle_got_only = loaded_libs.is_empty() && hle_modeled_libs.is_empty();
    let iat_symbols = &binary.inner().iat_symbols;
    let main_allows_hle_slot = |slot: u64| -> bool {
        has_hle_runtime || (hle_got_only && iat_symbols.contains_key(&slot))
    };

    let mut bind_now_applied = false;
    let eager = bind_now && !lazy_bind_enabled();
    if eager {
        // Eager BIND_NOW: RELATIVE + symbols found in loaded modules.
        // Main imports belonging to HLE-modeled runtime libs remain for patch_imports.
        let stats = apply_rela_x86_64_strict(
            &mut staged_state,
            main_data,
            main_bias,
            "<main>",
            main_allows_hle_slot,
            |name| globals.get(name).copied(),
        )
        .context("relocate main ELF dynamic entries")?;
        bind_now_applied = stats.jump_slot > 0 || stats.relative > 0 || stats.glob_dat > 0;
    } else {
        let stats = apply_rela_x86_64_strict(
            &mut staged_state,
            main_data,
            main_bias,
            "<main>",
            |_| true,
            |_name| None,
        )
        .context("apply RELATIVE fixups for lazy PLT mode")?;
        tracing::info!(
            "dynlink: lazy bind mode — applied {} RELATIVE, JUMP_SLOT deferred",
            stats.relative
        );
    }

    *state = staged_state;
    Ok(SharedLoadResult {
        loaded_libs,
        identities,
        hle_modeled_libs,
        cycles_detected,
        symbol_conflicts,
        bind_now_applied,
        globals,
    })
}

/// Build a lazy PLT table from main binary `iat_symbols` + shared globals.
pub fn build_plt_lazy_table(
    binary: &LoadedBinary,
    globals: std::collections::HashMap<String, u64>,
) -> PltLazyTable {
    let is_64bit = binary.inner().is_64bit;
    let mut entries: Vec<(u64, String)> = binary
        .inner()
        .iat_symbols
        .iter()
        .map(|(&addr, name)| {
            let bare = name
                .split('@')
                .next()
                .unwrap_or(name)
                .split('!')
                .next_back()
                .unwrap_or(name)
                .to_string();
            (addr, bare)
        })
        .collect();
    entries.sort_by_key(|(addr, _)| *addr);
    PltLazyTable {
        entries,
        globals,
        is_64bit,
    }
}

/// Write lazy markers into GOT slots (in-memory). Call after sections are mapped.
pub fn install_lazy_got(state: &mut MachineState, table: &PltLazyTable) -> Result<()> {
    let ptr_size = if table.is_64bit { 8 } else { 4 };
    for (i, (got_va, name)) in table.entries.iter().enumerate() {
        let mark = make_lazy_mark_for_arch(i, table.is_64bit);
        let bytes = crate::pcode::state::encode_u64(mark, ptr_size, state.spaces_layout.big_endian);
        state.write_space(state.ram_space(), *got_va, &bytes[..ptr_size])?;
        tracing::debug!(
            "plt lazy install: [{}] {} GOT 0x{:X} mark=0x{:X}",
            i,
            name,
            got_va,
            mark
        );
    }
    Ok(())
}

#[derive(Debug)]
struct MappedInterp {
    /// The lowest address the image occupies.
    base: u64,
    /// What was added to its link addresses to put it there: `base` for an
    /// image linked at 0, and 0 for one linked at an address of its own.
    bias: u64,
    entry: u64,
    max_end: u64,
}

/// Map a host ELF interpreter into guest RAM at `preferred_base` (PIE-friendly).
fn map_interpreter(
    state: &mut MachineState,
    path: &Path,
    preferred_base: u64,
    expected_machine: u16,
) -> Result<MappedInterp> {
    let interp_bin =
        LoadedBinary::from_file(path).with_context(|| format!("load interp {}", path.display()))?;
    let data = interp_bin.inner().data.as_slice();
    map_elf64_segments(
        state,
        data,
        preferred_base,
        expected_machine,
        &path.display().to_string(),
        None,
    )
}

fn map_elf64_segments(
    state: &mut MachineState,
    data: &[u8],
    preferred_base: u64,
    expected_machine: u16,
    module_name: &str,
    mut occupied_ranges: Option<&mut Vec<(u64, u64, String)>>,
) -> Result<MappedInterp> {
    let machine = elf64_machine(data).context("invalid ELF64 header")?;
    if machine != expected_machine {
        if occupied_ranges.is_none() {
            anyhow::bail!(
                "interpreter architecture mismatch: e_machine={machine}, expected {expected_machine}"
            );
        }
        anyhow::bail!(
            "module `{module_name}` architecture mismatch: e_machine={machine}, expected {expected_machine}"
        );
    }
    let e_entry = u64::from_le_bytes(data[24..32].try_into().unwrap());
    let phoff = usize::try_from(u64::from_le_bytes(data[32..40].try_into().unwrap()))
        .context("ELF phoff overflows usize")?;
    let phentsize = u16::from_le_bytes(data[54..56].try_into().unwrap()) as usize;
    let phnum = u16::from_le_bytes(data[56..58].try_into().unwrap()) as usize;
    if phentsize < 56 {
        anyhow::bail!("module `{module_name}` has invalid program-header size {phentsize}");
    }

    let mut headers = Vec::with_capacity(phnum);
    for i in 0..phnum {
        let off = phoff
            .checked_add(
                i.checked_mul(phentsize)
                    .context("program-header offset overflow")?,
            )
            .context("program-header offset overflow")?;
        let end = off
            .checked_add(56)
            .context("program-header bounds overflow")?;
        let ph = data.get(off..end).context("truncated ELF program header")?;
        headers.push((
            u32::from_le_bytes(ph[0..4].try_into().unwrap()),
            u32::from_le_bytes(ph[4..8].try_into().unwrap()),
            u64::from_le_bytes(ph[8..16].try_into().unwrap()),
            u64::from_le_bytes(ph[16..24].try_into().unwrap()),
            u64::from_le_bytes(ph[32..40].try_into().unwrap()),
            u64::from_le_bytes(ph[40..48].try_into().unwrap()),
        ));
    }

    // Prefer ELF preferred vaddrs; if PIE (min vaddr 0), place at preferred_base.
    let mut min_vaddr = u64::MAX;
    for &(p_type, _, _, p_vaddr, _, p_memsz) in &headers {
        if p_type != PT_LOAD {
            continue;
        }
        if p_memsz > 0 {
            min_vaddr = min_vaddr.min(p_vaddr);
        }
    }
    if min_vaddr == u64::MAX {
        anyhow::bail!("module `{module_name}` has no PT_LOAD");
    }
    let bias = if min_vaddr == 0 { preferred_base } else { 0 };

    let mut segments = Vec::new();
    let mut max_end = 0u64;
    for &(p_type, p_flags, p_offset, p_vaddr, p_filesz, p_memsz) in &headers {
        if p_type != PT_LOAD {
            continue;
        }
        if p_memsz < p_filesz {
            anyhow::bail!("module `{module_name}` PT_LOAD has p_memsz smaller than p_filesz");
        }
        let p_offset = usize::try_from(p_offset).context("segment file offset too large")?;
        let p_filesz = usize::try_from(p_filesz).context("segment file size too large")?;
        let file_end = p_offset
            .checked_add(p_filesz)
            .context("segment file range overflow")?;
        if file_end > data.len() {
            anyhow::bail!("module `{module_name}` PT_LOAD extends past end of file");
        }
        let guest_va = p_vaddr
            .checked_add(bias)
            .context("segment address overflow")?;
        let seg_end = guest_va
            .checked_add(p_memsz)
            .filter(|end| *end <= 1 << 47)
            .context("segment does not fit the address space")?;
        if let Some(existing) = occupied_ranges.as_deref() {
            for &(o_start, o_end, ref owner) in existing {
                if guest_va < o_end && o_start < seg_end {
                    anyhow::bail!(
                        "shared library `{module_name}` segment [0x{guest_va:X}, 0x{seg_end:X}) overlaps `{owner}` [0x{o_start:X}, 0x{o_end:X})"
                    );
                }
            }
        }
        max_end = max_end.max(seg_end);
        let mut page_prot = prot::VALID | prot::READ;
        if p_flags & 2 != 0 {
            page_prot |= prot::WRITE;
        }
        if p_flags & 1 != 0 {
            page_prot |= prot::EXEC;
        }
        segments.push((
            guest_va,
            p_memsz,
            seg_end,
            page_prot,
            &data[p_offset..file_end],
        ));
    }

    let mut staged = state.clone();
    for (guest_va, p_memsz, seg_end, page_prot, bytes) in segments {
        staged
            .load_image_range(guest_va, p_memsz, bytes)
            .with_context(|| format!("map segment of `{module_name}` at 0x{guest_va:X}"))?;
        staged
            .page_map
            .map_region(guest_va, p_memsz, page_prot, false);
        if let Some(existing) = occupied_ranges.as_deref_mut() {
            existing.push((guest_va, seg_end, module_name.to_string()));
        }
    }
    *state = staged;

    Ok(MappedInterp {
        base: if bias != 0 { bias } else { min_vaddr },
        bias,
        entry: e_entry.saturating_add(bias),
        max_end,
    })
}

// ── RELA application (mini dynamic linker for HLE / bootstrap) ─────────────

const R_X86_64_NONE: u32 = 0;
const R_X86_64_64: u32 = 1;
const R_X86_64_GLOB_DAT: u32 = 6;
const R_X86_64_JUMP_SLOT: u32 = 7;
const R_X86_64_RELATIVE: u32 = 8;
const R_AARCH64_ABS64: u32 = 257;
const R_AARCH64_GLOB_DAT: u32 = 1025;
const R_AARCH64_JUMP_SLOT: u32 = 1026;
const R_AARCH64_RELATIVE: u32 = 1027;
const SHT_RELA: u32 = 4;
const DT_PLTRELSZ: i64 = 2;
const DT_HASH: i64 = 4;
const DT_SYMTAB: i64 = 6;
const DT_RELA: i64 = 7;
const DT_RELASZ: i64 = 8;
const DT_RELAENT: i64 = 9;
const DT_SYMENT: i64 = 11;
const DT_REL: i64 = 17;
const DT_RELSZ: i64 = 18;
const DT_PLTREL: i64 = 20;
const DT_JMPREL: i64 = 23;
const DT_GNU_HASH: i64 = 0x6fff_fef5;
pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
const SHN_ABS: u16 = 0xfff1;

/// Result of applying dynamic relocations to a guest image.
#[derive(Clone, Debug, Default)]
pub struct RelaApplyStats {
    pub relative: u64,
    pub absolute: u64,
    pub jump_slot: u64,
    pub glob_dat: u64,
    pub other: u64,
    pub unresolved: u64,
}

fn section_sym_value(
    data: &[u8],
    symtab: Option<(usize, usize, usize)>,
    r_sym: usize,
    load_bias: u64,
    is_et_dyn: bool,
) -> Option<u64> {
    let (sym_off, sym_size, entsz) = symtab?;
    let eoff = Elf::entry(sym_off, r_sym, entsz)?;
    let sym = Elf(data).bytes(eoff, 24)?;
    if eoff.checked_add(entsz)? > sym_off.checked_add(sym_size)? {
        return None;
    }
    let section_index = u16::from_le_bytes(sym[6..8].try_into().ok()?);
    let value = u64::from_le_bytes(sym[8..16].try_into().ok()?);
    if section_index == SHN_UNDEF {
        None
    } else if section_index == SHN_ABS {
        Some(value)
    } else {
        Some(if is_et_dyn {
            load_bias.wrapping_add(value)
        } else {
            value
        })
    }
}

/// Apply SHT_RELA entries for an already-mapped ELF image in guest memory.
///
/// - `R_X86_64_RELATIVE`: `*slot = base + addend`
/// - `R_X86_64_JUMP_SLOT` / `GLOB_DAT`: write `resolve(name)` (typically HLE magic)
/// - Others: counted but left unchanged
///
/// This is the Fission mini-dynlink path used when full `ld.so` is unavailable.
pub fn apply_rela_x86_64(
    state: &mut MachineState,
    elf_bytes: &[u8],
    load_bias: u64,
    mut resolve: impl FnMut(&str) -> Option<u64>,
) -> Result<RelaApplyStats> {
    if elf_bytes.len() < 64 || elf_bytes[0..4] != [0x7f, b'E', b'L', b'F'] {
        anyhow::bail!("apply_rela: not ELF");
    }
    if elf_bytes[4] != 2 || elf_bytes[5] != 1 {
        anyhow::bail!("apply_rela: only ELF64 LE");
    }
    let machine = elf64_machine(elf_bytes)?;
    if machine != EM_X86_64 {
        anyhow::bail!("apply_rela_x86_64: e_machine={machine}, expected {EM_X86_64}");
    }
    let e_type = u16::from_le_bytes(elf_bytes[16..18].try_into().unwrap());
    let is_et_dyn = e_type == ET_DYN;
    let effective_bias = if is_et_dyn { load_bias } else { 0 };

    let mut stats = RelaApplyStats::default();

    if let Ok(tables) = elf64_dynamic_tables(elf_bytes) {
        if !tables.rela_ranges.is_empty() {
            for &(range_offset, range_size) in &tables.rela_ranges {
                let end = range_offset
                    .checked_add(range_size)
                    .context("x86-64 RELA range overflow")?;
                let bytes = elf_bytes
                    .get(range_offset..end)
                    .context("x86-64 RELA range is outside the ELF file")?;
                for relocation in bytes.chunks_exact(24) {
                    let r_offset = u64::from_le_bytes(relocation[0..8].try_into().unwrap());
                    let r_info = u64::from_le_bytes(relocation[8..16].try_into().unwrap());
                    let r_addend = i64::from_le_bytes(relocation[16..24].try_into().unwrap());
                    let r_type = (r_info & 0xffff_ffff) as u32;
                    let r_sym = (r_info >> 32) as usize;

                    let slot = effective_bias.wrapping_add(r_offset);

                    match r_type {
                        R_X86_64_NONE => {}
                        R_X86_64_RELATIVE => {
                            let val = (effective_bias as i64).wrapping_add(r_addend) as u64;
                            state.write_space(state.ram_space(), slot, &val.to_le_bytes())?;
                            stats.relative += 1;
                        }
                        R_X86_64_JUMP_SLOT | R_X86_64_GLOB_DAT => {
                            let (name, defined_value) =
                                elf64_dynamic_symbol(elf_bytes, &tables, r_sym, effective_bias)
                                    .unwrap_or_default();
                            let bare = name.split('@').next().unwrap_or(&name);
                            let target = if !bare.is_empty() {
                                resolve(bare).or(defined_value)
                            } else {
                                defined_value
                            };
                            if let Some(target) = target {
                                let val = target.wrapping_add(r_addend as u64);
                                state.write_space(state.ram_space(), slot, &val.to_le_bytes())?;
                                if r_type == R_X86_64_JUMP_SLOT {
                                    stats.jump_slot += 1;
                                } else {
                                    stats.glob_dat += 1;
                                }
                            } else {
                                stats.other += 1;
                            }
                        }
                        R_X86_64_64 => {
                            if r_sym == 0 {
                                let val = effective_bias.wrapping_add(r_addend as u64);
                                state.write_space(state.ram_space(), slot, &val.to_le_bytes())?;
                                stats.absolute += 1;
                            } else {
                                let (name, defined_value) =
                                    elf64_dynamic_symbol(elf_bytes, &tables, r_sym, effective_bias)
                                        .unwrap_or_default();
                                let bare = name.split('@').next().unwrap_or(&name);
                                let target = if !bare.is_empty() {
                                    resolve(bare).or(defined_value)
                                } else {
                                    defined_value
                                };
                                if let Some(target) = target {
                                    let val = target.wrapping_add(r_addend as u64);
                                    state.write_space(
                                        state.ram_space(),
                                        slot,
                                        &val.to_le_bytes(),
                                    )?;
                                    stats.absolute += 1;
                                } else {
                                    stats.other += 1;
                                }
                            }
                        }
                        _ => {
                            stats.other += 1;
                        }
                    }
                }
            }
            tracing::info!(
                "apply_rela: relative={} absolute={} jump_slot={} glob_dat={} other={}",
                stats.relative,
                stats.absolute,
                stats.jump_slot,
                stats.glob_dat,
                stats.other
            );
            return Ok(stats);
        }
    }

    let elf = Elf(elf_bytes);
    let shoff = elf.size(40).unwrap_or(0);
    let shentsize = usize::from(elf.u16(58).unwrap_or(0));
    let shnum = usize::from(elf.u16(60).unwrap_or(0));
    if shentsize < 64 || shoff == 0 {
        return Ok(stats);
    }

    for si in 0..shnum {
        let Some(header) = Elf::entry(shoff, si, shentsize).and_then(|at| elf.bytes(at, 64)) else {
            break;
        };
        let sh_type = u32::from_le_bytes(header[4..8].try_into().unwrap());
        if sh_type != SHT_RELA {
            continue;
        }
        let field =
            |at: usize| usize::try_from(u64::from_le_bytes(header[at..at + 8].try_into().unwrap()));
        let (Ok(sh_offset), Ok(sh_size), Ok(sh_entsize)) = (field(24), field(32), field(56)) else {
            continue;
        };
        let sh_link = u32::from_le_bytes(header[40..44].try_into().unwrap()) as usize;
        let entsz = if sh_entsize > 0 { sh_entsize } else { 24 };
        let count = sh_size / entsz;

        let (symtab, strtab) = symtab_strtab(elf_bytes, shoff, shentsize, shnum, sh_link);

        for ri in 0..count {
            let Some(relocation) =
                Elf::entry(sh_offset, ri, entsz).and_then(|at| elf.bytes(at, 24))
            else {
                break;
            };
            let r_offset = u64::from_le_bytes(relocation[0..8].try_into().unwrap());
            let r_info = u64::from_le_bytes(relocation[8..16].try_into().unwrap());
            let r_addend = i64::from_le_bytes(relocation[16..24].try_into().unwrap());
            let r_type = (r_info & 0xffff_ffff) as u32;
            let r_sym = (r_info >> 32) as usize;
            let slot = effective_bias.wrapping_add(r_offset);

            match r_type {
                R_X86_64_NONE => {}
                R_X86_64_RELATIVE => {
                    let val = (effective_bias as i64).wrapping_add(r_addend) as u64;
                    state.write_space(state.ram_space(), slot, &val.to_le_bytes())?;
                    stats.relative += 1;
                }
                R_X86_64_JUMP_SLOT | R_X86_64_GLOB_DAT => {
                    let name = sym_name(elf_bytes, symtab, strtab, r_sym).unwrap_or_default();
                    let bare = name.split('@').next().unwrap_or(&name);
                    let defined_value =
                        section_sym_value(elf_bytes, symtab, r_sym, effective_bias, is_et_dyn);
                    let target = if !bare.is_empty() {
                        resolve(bare).or(defined_value)
                    } else {
                        defined_value
                    };
                    if let Some(target) = target {
                        let val = target.wrapping_add(r_addend as u64);
                        state.write_space(state.ram_space(), slot, &val.to_le_bytes())?;
                        if r_type == R_X86_64_JUMP_SLOT {
                            stats.jump_slot += 1;
                        } else {
                            stats.glob_dat += 1;
                        }
                    } else {
                        stats.other += 1;
                    }
                }
                R_X86_64_64 => {
                    if r_sym == 0 {
                        let val = effective_bias.wrapping_add(r_addend as u64);
                        state.write_space(state.ram_space(), slot, &val.to_le_bytes())?;
                        stats.absolute += 1;
                    } else {
                        let name = sym_name(elf_bytes, symtab, strtab, r_sym).unwrap_or_default();
                        let bare = name.split('@').next().unwrap_or(&name);
                        let defined_value =
                            section_sym_value(elf_bytes, symtab, r_sym, effective_bias, is_et_dyn);
                        let target = if !bare.is_empty() {
                            resolve(bare).or(defined_value)
                        } else {
                            defined_value
                        };
                        if let Some(target) = target {
                            let val = target.wrapping_add(r_addend as u64);
                            state.write_space(state.ram_space(), slot, &val.to_le_bytes())?;
                            stats.absolute += 1;
                        } else {
                            stats.other += 1;
                        }
                    }
                }
                _ => {
                    stats.other += 1;
                }
            }
        }
    }

    tracing::info!(
        "apply_rela: relative={} absolute={} jump_slot={} glob_dat={} other={}",
        stats.relative,
        stats.absolute,
        stats.jump_slot,
        stats.glob_dat,
        stats.other
    );
    Ok(stats)
}

/// Strict relocation pass for the mini-dynlink pipeline: validates every
/// dynamic relocation record against the complete symbol scope, rejects
/// unsupported relocation types/IFUNC and propagates missing required symbols
/// before the first write. `state` must be a staging copy: a write that fails
/// midway (an unmapped slot) leaves it partially updated.
fn apply_rela_x86_64_strict(
    state: &mut MachineState,
    elf_bytes: &[u8],
    load_bias: u64,
    module_name: &str,
    allow_hle_slot: impl Fn(u64) -> bool,
    mut resolve: impl FnMut(&str) -> Option<u64>,
) -> Result<RelaApplyStats> {
    let machine = elf64_machine(elf_bytes)?;
    if machine != EM_X86_64 {
        anyhow::bail!("module `{module_name}` e_machine={machine}, expected {EM_X86_64}");
    }
    let e_type = u16::from_le_bytes(elf_bytes[16..18].try_into().unwrap());
    let effective_bias = if e_type == ET_DYN { load_bias } else { 0 };
    let tables = match elf64_dynamic_tables(elf_bytes) {
        Ok(t) => t,
        Err(e) => {
            if !elf64_has_pt_dynamic(elf_bytes)? {
                return Ok(RelaApplyStats::default());
            }
            return Err(e).with_context(|| format!("invalid dynamic tables in `{module_name}`"));
        }
    };

    let sym_off = tables.symtab_offset;
    let strtab = tables.strtab;
    let sym_entsz = tables.sym_entry_size.max(24);
    let sym_count = tables.symbol_count;
    let elf = Elf(elf_bytes);
    let mut stats = RelaApplyStats::default();
    let mut writes: Vec<(u64, u64)> = Vec::new();

    let inspect_sym = |r_sym: usize| -> Result<(String, Option<u64>, u8, u8)> {
        let Some(so) = sym_off else {
            anyhow::bail!("module `{module_name}` relocation references symbol without DT_SYMTAB");
        };
        let Some((st_off, st_sz)) = strtab else {
            anyhow::bail!("module `{module_name}` relocation references symbol without DT_STRTAB");
        };
        if let Some(count) = sym_count {
            if r_sym >= count {
                anyhow::bail!(
                    "module `{module_name}` symbol index {r_sym} out of bounds (count={count})"
                );
            }
        }
        let Some(sym) = Elf::entry(so, r_sym, sym_entsz).and_then(|at| elf.bytes(at, 24)) else {
            anyhow::bail!("module `{module_name}` symbol entry {r_sym} out of bounds");
        };
        let name_off = u32::from_le_bytes(sym[0..4].try_into().unwrap()) as usize;
        if name_off >= st_sz {
            anyhow::bail!("module `{module_name}` symbol name offset {name_off} out of bounds");
        }
        let name = st_off
            .checked_add(name_off)
            .and_then(|off| elf.cstr(off))
            .with_context(|| {
                format!("module `{module_name}` invalid symbol string for idx {r_sym}")
            })?;
        let st_info = sym[4];
        let bind = st_info >> 4;
        let ty = st_info & 0xf;
        if ty == STT_GNU_IFUNC {
            anyhow::bail!(
                "module `{module_name}` relocation references unsupported STT_GNU_IFUNC symbol `{name}`"
            );
        }
        let shndx = u16::from_le_bytes(sym[6..8].try_into().unwrap());
        let val = u64::from_le_bytes(sym[8..16].try_into().unwrap());
        let defined = if shndx == SHN_UNDEF {
            None
        } else if shndx == SHN_ABS {
            Some(val)
        } else {
            Some(effective_bias.wrapping_add(val))
        };
        Ok((name, defined, bind, ty))
    };

    for &(range_offset, range_size) in &tables.rela_ranges {
        let end = range_offset
            .checked_add(range_size)
            .context("x86-64 RELA range overflow")?;
        let bytes = elf_bytes
            .get(range_offset..end)
            .with_context(|| format!("RELA range out of bounds in `{module_name}`"))?;
        for relocation in bytes.chunks_exact(24) {
            let r_offset = u64::from_le_bytes(relocation[0..8].try_into().unwrap());
            let r_info = u64::from_le_bytes(relocation[8..16].try_into().unwrap());
            let r_addend = i64::from_le_bytes(relocation[16..24].try_into().unwrap());
            let r_type = (r_info & 0xffff_ffff) as u32;
            let r_sym = (r_info >> 32) as usize;
            let slot = effective_bias
                .checked_add(r_offset)
                .with_context(|| format!("relocation slot overflow in `{module_name}`"))?;

            match r_type {
                R_X86_64_NONE => {}
                R_X86_64_RELATIVE => {
                    if r_sym != 0 {
                        anyhow::bail!(
                            "invalid R_X86_64_RELATIVE in `{module_name}` at 0x{r_offset:X}: r_sym={r_sym}"
                        );
                    }
                    writes.push((slot, (effective_bias as i64).wrapping_add(r_addend) as u64));
                    stats.relative += 1;
                }
                R_X86_64_JUMP_SLOT | R_X86_64_GLOB_DAT | R_X86_64_64 => {
                    if r_type == R_X86_64_64 && r_sym == 0 {
                        writes.push((slot, effective_bias.wrapping_add(r_addend as u64)));
                        stats.absolute += 1;
                        continue;
                    }
                    let (name, defined_value, bind, _ty) = inspect_sym(r_sym)?;
                    let bare = name.split('@').next().unwrap_or(&name);
                    let target = if !bare.is_empty() {
                        resolve(bare).or(defined_value)
                    } else {
                        defined_value
                    };
                    if let Some(target) = target {
                        writes.push((slot, target.wrapping_add(r_addend as u64)));
                        match r_type {
                            R_X86_64_JUMP_SLOT => stats.jump_slot += 1,
                            R_X86_64_GLOB_DAT => stats.glob_dat += 1,
                            R_X86_64_64 => stats.absolute += 1,
                            _ => unreachable!(),
                        }
                    } else if bind == STB_WEAK && defined_value.is_none() {
                        writes.push((slot, 0));
                        // Weak undefined symbols default to 0 without counting as a
                        // loaded-module resolution that would flip HleGot -> SharedLibs.
                        stats.unresolved += 1;
                    } else if allow_hle_slot(slot)
                        && (r_type == R_X86_64_JUMP_SLOT || r_type == R_X86_64_GLOB_DAT)
                        && r_addend == 0
                        && !bare.is_empty()
                    {
                        stats.unresolved += 1;
                    } else {
                        anyhow::bail!(
                            "unresolved required symbol `{bare}` in `{module_name}` relocation (type={r_type}, slot=0x{slot:X})"
                        );
                    }
                }
                R_X86_64_IRELATIVE => {
                    anyhow::bail!(
                        "unsupported R_X86_64_IRELATIVE relocation in `{module_name}` at 0x{r_offset:X}"
                    );
                }
                other => {
                    anyhow::bail!(
                        "unsupported x86-64 ELF relocation type {other} in `{module_name}` at 0x{r_offset:X}"
                    );
                }
            }
        }
    }

    // Every record validated above; the caller passes a staging copy of the
    // machine state (it is discarded on error), so write in place rather than
    // cloning the whole address space once per module.
    let ram = state.ram_space();
    for (slot, val) in writes {
        state
            .write_space(ram, slot, &val.to_le_bytes())
            .with_context(|| format!("write relocation slot 0x{slot:X} for `{module_name}`"))?;
    }
    Ok(stats)
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Elf64DynamicTables {
    pub(crate) rela_ranges: Vec<(usize, usize)>,
    pub(crate) symtab_offset: Option<usize>,
    pub(crate) strtab: Option<(usize, usize)>,
    pub(crate) sym_entry_size: usize,
    pub(crate) symbol_count: Option<usize>,
}

pub(crate) type Aarch64DynamicTables = Elf64DynamicTables;

fn aarch64_dynamic_tables(data: &[u8]) -> Result<Aarch64DynamicTables> {
    elf64_dynamic_tables(data)
}

/// Apply the AArch64 dynamic relocation subset supported by the Linux HLE path.
///
/// `load_bias` is added to ELF virtual addresses. The current process-image
/// loader maps segments at their declared virtual addresses and passes zero.
/// All relocation records are decoded and checked before any guest bytes are
/// written, so an unsupported type or malformed symbol table leaves the image
/// untouched.
pub fn apply_rela_aarch64(
    state: &mut MachineState,
    elf_bytes: &[u8],
    load_bias: u64,
    mut resolve: impl FnMut(&str) -> Option<u64>,
) -> Result<RelaApplyStats> {
    let machine = elf64_machine(elf_bytes)?;
    if machine != EM_AARCH64 {
        anyhow::bail!("apply_rela_aarch64: e_machine={machine}, expected {EM_AARCH64}");
    }
    let tables = aarch64_dynamic_tables(elf_bytes)?;
    let mut stats = RelaApplyStats::default();
    let mut writes = Vec::new();

    for &(range_offset, range_size) in &tables.rela_ranges {
        let end = range_offset
            .checked_add(range_size)
            .context("AArch64 RELA range overflow")?;
        let bytes = elf_bytes
            .get(range_offset..end)
            .context("AArch64 RELA range is outside the ELF file")?;
        for relocation in bytes.chunks_exact(24) {
            let r_offset = u64::from_le_bytes(relocation[0..8].try_into().unwrap());
            let r_info = u64::from_le_bytes(relocation[8..16].try_into().unwrap());
            let r_addend = i64::from_le_bytes(relocation[16..24].try_into().unwrap());
            let r_type = (r_info & 0xffff_ffff) as u32;
            let r_sym = (r_info >> 32) as usize;

            if r_type == 0 {
                continue; // R_AARCH64_NONE
            }
            let slot = r_offset
                .checked_add(load_bias)
                .context("AArch64 relocation target address overflow")?;
            match r_type {
                R_AARCH64_RELATIVE => {
                    if r_sym != 0 {
                        anyhow::bail!(
                            "invalid R_AARCH64_RELATIVE at 0x{r_offset:X}: symbol index is {r_sym}"
                        );
                    }
                    writes.push((slot, load_bias.wrapping_add(r_addend as u64)));
                    stats.relative += 1;
                }
                R_AARCH64_ABS64 | R_AARCH64_GLOB_DAT | R_AARCH64_JUMP_SLOT => {
                    let (name, defined_value) =
                        aarch64_dynamic_symbol(elf_bytes, &tables, r_sym, load_bias)?;
                    let target = if !name.is_empty() {
                        resolve(&name).or(defined_value)
                    } else {
                        defined_value
                    };
                    if let Some(target) = target {
                        writes.push((slot, target.wrapping_add(r_addend as u64)));
                        match r_type {
                            R_AARCH64_ABS64 => stats.absolute += 1,
                            R_AARCH64_GLOB_DAT => stats.glob_dat += 1,
                            R_AARCH64_JUMP_SLOT => stats.jump_slot += 1,
                            _ => unreachable!(),
                        }
                    } else if r_type == R_AARCH64_JUMP_SLOT || r_type == R_AARCH64_GLOB_DAT {
                        if name.is_empty() {
                            anyhow::bail!(
                                "AArch64 relocation type {r_type} at 0x{r_offset:X} has no symbol name"
                            );
                        }
                        if r_addend != 0 {
                            anyhow::bail!(
                                "unresolved AArch64 import `{name}` at 0x{r_offset:X} has unsupported addend {r_addend}"
                            );
                        }
                        // LinuxEnv patches these imported slots to its HLE
                        // trampolines after the image and architecture exist.
                        stats.unresolved += 1;
                    } else {
                        anyhow::bail!(
                            "unresolved R_AARCH64_ABS64 symbol `{name}` at 0x{r_offset:X}"
                        );
                    }
                }
                other => anyhow::bail!(
                    "unsupported AArch64 ELF relocation type {other} at 0x{r_offset:X}"
                ),
            }
        }
    }

    // Commit only after every record is valid and every target write succeeds.
    let mut staged = state.clone();
    let ram = staged.ram_space();
    for (slot, value) in writes {
        staged.write_space(ram, slot, &value.to_le_bytes())?;
    }
    *state = staged;
    Ok(stats)
}

fn elf64_dynamic_tables(data: &[u8]) -> Result<Elf64DynamicTables> {
    let phoff = usize::try_from(u64::from_le_bytes(data[32..40].try_into().unwrap()))
        .context("program-header offset too large")?;
    let phentsize = usize::from(u16::from_le_bytes(data[54..56].try_into().unwrap()));
    let phnum = usize::from(u16::from_le_bytes(data[56..58].try_into().unwrap()));
    if phentsize < 56 {
        anyhow::bail!("invalid ELF program-header size {phentsize}");
    }

    let mut dynamic_range = None;
    for index in 0..phnum {
        let off = phoff
            .checked_add(
                index
                    .checked_mul(phentsize)
                    .context("program-header overflow")?,
            )
            .context("program-header overflow")?;
        let end = off
            .checked_add(56)
            .context("program-header bounds overflow")?;
        let ph = data.get(off..end).context("truncated ELF program header")?;
        if u32::from_le_bytes(ph[0..4].try_into().unwrap()) == PT_DYNAMIC {
            let file_offset = usize::try_from(u64::from_le_bytes(ph[8..16].try_into().unwrap()))
                .context("PT_DYNAMIC file offset too large")?;
            let file_size = usize::try_from(u64::from_le_bytes(ph[32..40].try_into().unwrap()))
                .context("PT_DYNAMIC file size too large")?;
            if dynamic_range.replace((file_offset, file_size)).is_some() {
                anyhow::bail!("ELF contains multiple PT_DYNAMIC segments");
            }
        }
    }

    let Some((dynamic_offset, dynamic_size)) = dynamic_range else {
        anyhow::bail!("dynamic ELF has no PT_DYNAMIC segment");
    };
    if dynamic_size % 16 != 0 {
        anyhow::bail!("PT_DYNAMIC size is not a multiple of ELF64_Dyn");
    }
    let dynamic_end = dynamic_offset
        .checked_add(dynamic_size)
        .context("PT_DYNAMIC range overflow")?;
    let dynamic_bytes = data
        .get(dynamic_offset..dynamic_end)
        .context("PT_DYNAMIC range extends past end of ELF file")?;
    let mut tags = std::collections::HashMap::new();
    let mut terminated = false;
    for entry in dynamic_bytes.chunks_exact(16) {
        let tag = i64::from_le_bytes(entry[0..8].try_into().unwrap());
        let value = u64::from_le_bytes(entry[8..16].try_into().unwrap());
        if tag == DT_NULL {
            terminated = true;
            break;
        }
        if matches!(
            tag,
            DT_NULL
                | DT_PLTRELSZ
                | DT_HASH
                | DT_SYMTAB
                | DT_RELA
                | DT_RELASZ
                | DT_RELAENT
                | DT_STRSZ
                | DT_SYMENT
                | DT_REL
                | DT_RELSZ
                | DT_PLTREL
                | DT_JMPREL
                | DT_STRTAB
                | DT_GNU_HASH
        ) {
            if let Some(old) = tags.insert(tag, value)
                && old != value
            {
                anyhow::bail!("ELF has conflicting dynamic tag values for {tag}");
            }
        } else {
            // Tags such as DT_NEEDED may legally repeat with different values.
            tags.entry(tag).or_insert(value);
        }
    }
    if !terminated {
        anyhow::bail!("PT_DYNAMIC has no DT_NULL terminator");
    }

    if tags.get(&DT_RELSZ).copied().unwrap_or(0) != 0 {
        anyhow::bail!("DT_REL relocations are unsupported; expected RELA");
    }
    let mut ranges = Vec::new();
    let rela_size = tags.get(&DT_RELASZ).copied().unwrap_or(0);
    if rela_size > 0 {
        let rela_addr = *tags
            .get(&DT_RELA)
            .context("DT_RELASZ is present without DT_RELA")?;
        let rela_ent = tags.get(&DT_RELAENT).copied().unwrap_or(24);
        if rela_ent != 24 || rela_size % rela_ent != 0 {
            anyhow::bail!("unsupported DT_RELA entry size {rela_ent}");
        }
        ranges.push((
            elf64_vaddr_to_offset(data, rela_addr, rela_size)?,
            usize::try_from(rela_size).context("DT_RELASZ too large")?,
        ));
    }

    let plt_size = tags.get(&DT_PLTRELSZ).copied().unwrap_or(0);
    if plt_size > 0 {
        let plt_addr = *tags
            .get(&DT_JMPREL)
            .context("DT_PLTRELSZ is present without DT_JMPREL")?;
        if tags.get(&DT_PLTREL).copied() != Some(DT_RELA as u64) {
            anyhow::bail!("PLT relocations must use DT_RELA");
        }
        let rela_ent = tags.get(&DT_RELAENT).copied().unwrap_or(24);
        if rela_ent != 24 || plt_size % rela_ent != 0 {
            anyhow::bail!("unsupported PLT RELA entry size {rela_ent}");
        }
        ranges.push((
            elf64_vaddr_to_offset(data, plt_addr, plt_size)?,
            usize::try_from(plt_size).context("DT_PLTRELSZ too large")?,
        ));
    }

    ranges.sort_unstable();
    ranges.dedup();
    for pair in ranges.windows(2) {
        let left_end = pair[0]
            .0
            .checked_add(pair[0].1)
            .context("RELA range overflow")?;
        if left_end > pair[1].0 {
            anyhow::bail!("dynamic relocation ranges overlap");
        }
    }

    let symtab_offset = tags
        .get(&DT_SYMTAB)
        .map(|&addr| elf64_vaddr_to_offset(data, addr, 24))
        .transpose()?;
    let strtab = match (tags.get(&DT_STRTAB), tags.get(&DT_STRSZ)) {
        (Some(&addr), Some(&size)) => Some((
            elf64_vaddr_to_offset(data, addr, size)?,
            usize::try_from(size).context("DT_STRSZ too large")?,
        )),
        (None, None) => None,
        _ => anyhow::bail!("incomplete dynamic string-table metadata"),
    };
    let syment = tags.get(&DT_SYMENT).copied().unwrap_or(24);
    if syment != 24 {
        anyhow::bail!("unsupported dynamic symbol size {syment}");
    }
    let sym_entry_size = usize::try_from(syment).context("DT_SYMENT too large")?;

    let mut symbol_count = None;
    if let Some(&hash_addr) = tags.get(&DT_HASH) {
        if let Ok(hash_off) = elf64_vaddr_to_offset(data, hash_addr, 8) {
            if hash_off + 8 <= data.len() {
                let nchain =
                    u32::from_le_bytes(data[hash_off + 4..hash_off + 8].try_into().unwrap())
                        as usize;
                symbol_count = Some(nchain);
            }
        }
    }
    if symbol_count.is_none() {
        if let Some(&gnu_hash_addr) = tags.get(&DT_GNU_HASH) {
            if let Ok(gnu_hash_off) = elf64_vaddr_to_offset(data, gnu_hash_addr, 16) {
                if gnu_hash_off + 16 <= data.len() {
                    let nbuckets = u32::from_le_bytes(
                        data[gnu_hash_off..gnu_hash_off + 4].try_into().unwrap(),
                    ) as usize;
                    let symoffset = u32::from_le_bytes(
                        data[gnu_hash_off + 4..gnu_hash_off + 8].try_into().unwrap(),
                    ) as usize;
                    let bloom_size = u32::from_le_bytes(
                        data[gnu_hash_off + 8..gnu_hash_off + 12]
                            .try_into()
                            .unwrap(),
                    ) as usize;
                    if let Some(buckets_off) = bloom_size
                        .checked_mul(8)
                        .and_then(|bs| gnu_hash_off.checked_add(16)?.checked_add(bs))
                    {
                        if let Some(chains_off) = nbuckets
                            .checked_mul(4)
                            .and_then(|nb| buckets_off.checked_add(nb))
                        {
                            if nbuckets > 0
                                && nbuckets
                                    .checked_mul(4)
                                    .and_then(|n| buckets_off.checked_add(n))
                                    .is_some_and(|end| end <= data.len())
                            {
                                let mut max_bucket = 0usize;
                                for b in 0..nbuckets {
                                    let b_val = u32::from_le_bytes(
                                        data[buckets_off + b * 4..buckets_off + b * 4 + 4]
                                            .try_into()
                                            .unwrap(),
                                    ) as usize;
                                    if b_val > max_bucket {
                                        max_bucket = b_val;
                                    }
                                }
                                if max_bucket >= symoffset {
                                    let mut chain_idx = max_bucket - symoffset;
                                    while chain_idx
                                        .checked_add(1)
                                        .and_then(|n| n.checked_mul(4))
                                        .and_then(|n| chains_off.checked_add(n))
                                        .is_some_and(|end| end <= data.len())
                                    {
                                        let entry_off = chains_off + chain_idx * 4;
                                        let hash_val = u32::from_le_bytes(
                                            data[entry_off..entry_off + 4].try_into().unwrap(),
                                        );
                                        chain_idx += 1;
                                        if (hash_val & 1) != 0 {
                                            break;
                                        }
                                    }
                                    symbol_count = Some(symoffset.saturating_add(chain_idx));
                                } else if max_bucket == 0 {
                                    symbol_count = Some(symoffset);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if symbol_count.is_none() {
        if let (Some(sym_off), Some((str_off, _))) = (symtab_offset, strtab) {
            if str_off > sym_off {
                symbol_count = Some((str_off - sym_off) / sym_entry_size);
            }
        }
    }

    Ok(Elf64DynamicTables {
        rela_ranges: ranges,
        symtab_offset,
        strtab,
        sym_entry_size,
        symbol_count,
    })
}

fn elf64_vaddr_to_offset(data: &[u8], address: u64, size: u64) -> Result<usize> {
    let phoff = usize::try_from(u64::from_le_bytes(data[32..40].try_into().unwrap()))
        .context("program-header offset too large")?;
    let phentsize = usize::from(u16::from_le_bytes(data[54..56].try_into().unwrap()));
    let phnum = usize::from(u16::from_le_bytes(data[56..58].try_into().unwrap()));
    if phentsize < 56 {
        anyhow::bail!("invalid ELF program-header size {phentsize}");
    }
    let requested_end = address
        .checked_add(size)
        .context("ELF virtual range overflow")?;
    for index in 0..phnum {
        let off = phoff
            .checked_add(
                index
                    .checked_mul(phentsize)
                    .context("program-header overflow")?,
            )
            .context("program-header overflow")?;
        let end = off
            .checked_add(56)
            .context("program-header bounds overflow")?;
        let ph = data.get(off..end).context("truncated ELF program header")?;
        if u32::from_le_bytes(ph[0..4].try_into().unwrap()) != PT_LOAD {
            continue;
        }
        let file_offset = u64::from_le_bytes(ph[8..16].try_into().unwrap());
        let vaddr = u64::from_le_bytes(ph[16..24].try_into().unwrap());
        let filesz = u64::from_le_bytes(ph[32..40].try_into().unwrap());
        let segment_end = vaddr
            .checked_add(filesz)
            .context("PT_LOAD virtual range overflow")?;
        if address < vaddr || requested_end > segment_end {
            continue;
        }
        let offset = file_offset
            .checked_add(address - vaddr)
            .context("PT_LOAD file offset overflow")?;
        let offset = usize::try_from(offset).context("PT_LOAD file offset too large")?;
        let size = usize::try_from(size).context("ELF virtual range too large")?;
        offset
            .checked_add(size)
            .filter(|&end| end <= data.len())
            .context("ELF virtual range extends past end of file")?;
        return Ok(offset);
    }
    anyhow::bail!("ELF virtual address range 0x{address:X}..0x{requested_end:X} is not file-backed")
}

fn aarch64_dynamic_symbol(
    data: &[u8],
    tables: &Aarch64DynamicTables,
    index: usize,
    load_bias: u64,
) -> Result<(String, Option<u64>)> {
    elf64_dynamic_symbol(data, tables, index, load_bias)
}

fn elf64_dynamic_symbol(
    data: &[u8],
    tables: &Elf64DynamicTables,
    index: usize,
    load_bias: u64,
) -> Result<(String, Option<u64>)> {
    if index == 0 {
        return Ok((String::new(), Some(0)));
    }
    let symtab = tables
        .symtab_offset
        .context("dynamic relocation references a symbol but DT_SYMTAB is absent")?;
    let entry_offset = index
        .checked_mul(tables.sym_entry_size)
        .and_then(|delta| symtab.checked_add(delta))
        .context("dynamic symbol offset overflow")?;
    let entry_end = entry_offset
        .checked_add(24)
        .context("dynamic symbol range overflow")?;
    let entry = data
        .get(entry_offset..entry_end)
        .context("dynamic symbol entry is outside the ELF file")?;
    let name_offset = u32::from_le_bytes(entry[0..4].try_into().unwrap()) as usize;
    let section_index = u16::from_le_bytes(entry[6..8].try_into().unwrap());
    let value = u64::from_le_bytes(entry[8..16].try_into().unwrap());
    let strtab = tables
        .strtab
        .context("dynamic relocation references a symbol but DT_STRTAB is absent")?;
    if name_offset >= strtab.1 {
        anyhow::bail!("dynamic symbol name offset is outside DT_STRTAB");
    }
    let name_start = strtab
        .0
        .checked_add(name_offset)
        .context("dynamic symbol name offset overflow")?;
    let name_limit = strtab
        .0
        .checked_add(strtab.1)
        .context("dynamic string-table range overflow")?;
    let name_bytes = data
        .get(name_start..name_limit)
        .context("dynamic string table is outside the ELF file")?;
    let name_end = name_bytes
        .iter()
        .position(|&byte| byte == 0)
        .context("unterminated dynamic symbol name")?;
    let name = String::from_utf8_lossy(&name_bytes[..name_end]).into_owned();
    let defined_value = if section_index == 0 {
        None
    } else if section_index == SHN_ABS {
        Some(value)
    } else {
        Some(load_bias.wrapping_add(value))
    };
    Ok((name, defined_value))
}

fn symtab_strtab(
    data: &[u8],
    shoff: usize,
    shentsize: usize,
    shnum: usize,
    sh_link: usize,
) -> (Option<(usize, usize, usize)>, Option<(usize, usize)>) {
    if sh_link >= shnum {
        return (None, None);
    }
    let elf = Elf(data);
    let section =
        |index: usize| Elf::entry(shoff, index, shentsize).and_then(|at| elf.bytes(at, 64));
    let field = |header: &[u8], at: usize| {
        usize::try_from(u64::from_le_bytes(header[at..at + 8].try_into().unwrap())).ok()
    };
    let Some(header) = section(sh_link) else {
        return (None, None);
    };
    let (Some(sym_off), Some(sym_size), Some(sym_entsize)) =
        (field(header, 24), field(header, 32), field(header, 56))
    else {
        return (None, None);
    };
    let symtab = Some((
        sym_off,
        sym_size,
        if sym_entsize > 0 { sym_entsize } else { 24 },
    ));
    let str_link = u32::from_le_bytes(header[40..44].try_into().unwrap()) as usize;
    if str_link >= shnum {
        return (symtab, None);
    }
    let strtab =
        section(str_link).and_then(|strings| Some((field(strings, 24)?, field(strings, 32)?)));
    (symtab, strtab)
}

fn sym_name(
    data: &[u8],
    symtab: Option<(usize, usize, usize)>,
    strtab: Option<(usize, usize)>,
    index: usize,
) -> Option<String> {
    let (sym_off, sym_size, entsz) = symtab?;
    let (str_off, str_size) = strtab?;
    let elf = Elf(data);
    let eoff = Elf::entry(sym_off, index, entsz)?;
    if eoff.checked_add(entsz)? > sym_off.checked_add(sym_size)? {
        return None;
    }
    let st_name = elf.u32(eoff)? as usize;
    if st_name >= str_size {
        return None;
    }
    let start = str_off.checked_add(st_name)?;
    elf.cstr(start).or_else(|| {
        // Unterminated: what the file has from there, at most 256 bytes.
        let tail = data.get(start..)?;
        (!tail.is_empty())
            .then(|| String::from_utf8_lossy(&tail[..tail.len().min(256)]).into_owned())
    })
}

#[cfg(test)]
mod tests {
    /// A directory given through `DynlinkOptions` is searched before the
    /// environment's and the system's. (Only `lib_paths` is set, so the
    /// process-wide options cannot change what another test in the same
    /// process sees about binding or the host interpreter.)
    #[test]
    fn option_lib_paths_are_searched_first() {
        let first = PathBuf::from("/opt/fission-test-libs");
        let set = super::set_dynlink_options(super::DynlinkOptions {
            lib_paths: vec![first.clone()],
            ..Default::default()
        });
        if set {
            assert_eq!(super::lib_search_paths().first(), Some(&first));
        } else {
            // Another test in this process set them first; the order rule
            // is still that options come before everything else.
            let options = super::DYNLINK_OPTIONS.get().unwrap();
            assert_eq!(
                super::lib_search_paths()[..options.lib_paths.len()],
                options.lib_paths[..]
            );
        }
    }

    use super::*;

    /// Committed under `testdata/`; a missing copy is a broken checkout.
    fn dyn_puts_fixture() -> PathBuf {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/x64_dyn_puts.elf");
        assert!(
            path.is_file(),
            "committed fixture missing: {}",
            path.display()
        );
        path
    }

    fn testdata(name: &str) -> Vec<u8> {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata")
            .join(name);
        std::fs::read(path).expect("read fixture")
    }

    /// An `ET_EXEC`'s symbol values are addresses already. The main image's
    /// were collected with its base added, whatever its type, so a
    /// non-PIE executable's own symbols were offered to its libraries at
    /// twice their address.
    #[test]
    fn an_executables_symbols_are_not_biased_by_its_own_base() {
        let data = testdata("x64_needs_prelinked.elf");
        let entry = u64::from_le_bytes(data[24..32].try_into().unwrap());
        let binary = LoadedBinary::from_bytes(data, "fixture".into()).unwrap();
        let testdata_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata");
        let mut state = MachineState::new();
        let shared =
            load_shared_libraries_with_paths(&mut state, &binary, &[testdata_dir]).unwrap();
        assert_eq!(shared.globals.get("_start").copied(), Some(entry));
        assert_eq!(shared.identities.len(), 1);
        assert_eq!(shared.identities[0].soname, "x64_prelinked_lib.so");
    }

    /// Whatever a dynamic image's headers and tables say, reading them is
    /// not a panic. Each of these offsets holds a file offset, a size, a
    /// count or an index that the readers used in unchecked arithmetic.
    #[test]
    fn corrupt_dynamic_headers_and_tables_are_read_without_panicking() {
        for name in [
            "x64_dyn_puts.elf",
            "x64_dyn_printf_malloc.elf",
            "x64_needs_prelinked.elf",
            "aarch64_dyn_import.elf",
        ] {
            let original = testdata(name);
            // The ELF header, the program headers, the section headers and
            // the dynamic section: every 8-byte field of each.
            let phoff = u64::from_le_bytes(original[32..40].try_into().unwrap()) as usize;
            let phnum = u16::from_le_bytes(original[56..58].try_into().unwrap()) as usize;
            let shoff = u64::from_le_bytes(original[40..48].try_into().unwrap()) as usize;
            let shnum = u16::from_le_bytes(original[60..62].try_into().unwrap()) as usize;
            let mut regions = vec![(16, 64), (phoff, phoff + phnum * 56)];
            if shoff != 0 {
                regions.push((shoff, shoff + shnum * 64));
            }
            for i in 0..phnum {
                let at = phoff + i * 56;
                if u32::from_le_bytes(original[at..at + 4].try_into().unwrap()) == PT_DYNAMIC {
                    let off = u64::from_le_bytes(original[at + 8..at + 16].try_into().unwrap());
                    let size = u64::from_le_bytes(original[at + 32..at + 40].try_into().unwrap());
                    regions.push((off as usize, (off + size) as usize));
                }
            }
            let mut tried = 0usize;
            for (start, end) in regions {
                for at in (start..end.min(original.len())).step_by(2) {
                    for width in [2usize, 4, 8] {
                        if at + width > original.len() {
                            continue;
                        }
                        for fill in [0xFFu8, 0x7F, 0x80] {
                            let mut data = original.clone();
                            data[at..at + width].fill(fill);
                            if width > 1 && fill != 0xFF {
                                // 0x7FFF.. / 0x8000..: just under and over
                                // the signed boundary.
                                data[at..at + width - 1].fill(if fill == 0x7F { 0xFF } else { 0 });
                            }
                            tried += 1;
                            let outcome = std::panic::catch_unwind(|| {
                                let _ = parse_pt_interp(&data);
                                let _ = parse_dt_needed(&data);
                                let _ = collect_global_symbols(&data, 0x1000);
                                let _ = elf64_has_pt_dynamic(&data);
                                let mut state = MachineState::new();
                                let _ = apply_rela_x86_64(&mut state, &data, 0x1000, |_| Some(1));
                                let _ = apply_rela_aarch64(&mut state, &data, 0x1000, |_| Some(1));
                            });
                            assert!(
                                outcome.is_ok(),
                                "{name}: {width} bytes of 0x{fill:02X} at file offset 0x{at:X} panicked"
                            );
                        }
                    }
                }
            }
            assert!(tried > 1000, "{name}: the sweep covered {tried} mutations");
        }
    }

    #[test]
    fn parse_interp_from_dyn_puts_fixture() {
        let path = dyn_puts_fixture();
        let data = std::fs::read(&path).unwrap();
        let interp = parse_pt_interp(&data).expect("PT_INTERP");
        assert!(
            interp.contains("ld-musl") || interp.contains("ld-linux"),
            "unexpected interp: {interp}"
        );
    }

    #[test]
    fn prepare_dynlink_defaults_to_hle_without_env() {
        let path = dyn_puts_fixture();
        // Ensure env is off for this unit test (Rust 2024: env mut is unsafe).
        unsafe {
            std::env::remove_var("FISSION_ENABLE_DYNLINK");
        }
        let binary = LoadedBinary::from_file(&path).unwrap();
        let mut state = MachineState::new();
        let info = prepare_dynlink(&mut state, &binary).unwrap();
        assert_eq!(info.mode, DynlinkMode::HleGot);
        assert!(info.interp_path.is_some());
    }

    #[test]
    fn apply_rela_writes_jump_slots_for_dyn_puts() {
        let path = dyn_puts_fixture();
        let binary = LoadedBinary::from_file(&path).unwrap();
        let mut state = MachineState::new();
        // Map sections like the image loader would.
        let info = crate::os::linux::image_info::load_elf_image(
            &mut state,
            &binary,
            &crate::os::linux::image_info::ProcessArgs::default(),
        )
        .unwrap();
        let data = binary.inner().data.as_slice();
        let mut resolved = 0u64;
        let stats = apply_rela_x86_64(&mut state, data, info.load_addr, |name| {
            if name == "puts" || name == "__libc_start_main" {
                resolved += 1;
                Some(0xFFFFFFF1_00000000 + resolved * 8)
            } else {
                Some(0)
            }
        })
        .expect("apply_rela");
        assert!(
            stats.jump_slot >= 1 || stats.glob_dat >= 1,
            "expected JUMP_SLOT/GLOB_DAT applies: {stats:?}"
        );
    }

    #[test]
    fn parse_dt_needed_from_dyn_puts() {
        let path = dyn_puts_fixture();
        let data = std::fs::read(&path).unwrap();
        let (needed, bind_now) = parse_dt_needed(&data);
        // musl dynamic hello typically needs libc.so
        assert!(
            needed
                .iter()
                .any(|n| n.contains("libc") || n.contains("ld-")),
            "expected libc/ld in DT_NEEDED, got {needed:?}"
        );
        assert!(bind_now, "mini-dynlink defaults BIND_NOW");
    }

    #[test]
    fn lazy_mark_roundtrip() {
        let m = make_lazy_mark(3);
        assert_eq!(lazy_mark_index(m), Some(3));
        let m32 = make_lazy_mark_32(5);
        assert_eq!(lazy_mark_index(m32), Some(5));
        assert!(lazy_mark_index(PLT_RESOLVER_STUB).is_none());
        assert!(lazy_mark_index(PLT_RESOLVER_STUB_32).is_none());
        assert!(lazy_mark_index(0x400000).is_none());
    }

    #[test]
    fn plt_lazy_bind_writes_got() {
        let mut state = MachineState::new();
        let got = 0x1000u64;
        state.page_map.map_region(got, 0x1000, prot::RW, true);
        state
            .write_space(state.ram_space(), got, &make_lazy_mark(0).to_le_bytes())
            .unwrap();
        let mut table = PltLazyTable::default();
        table.entries.push((got, "puts".into()));
        table.globals.insert("puts".into(), 0x401000);
        let empty = std::collections::HashMap::new();
        let t = table
            .bind_slot(&mut state, 0, 0xFFFFFFF100000000, &empty)
            .unwrap();
        assert_eq!(t, 0x401000);
        let bytes = state.read_space(state.ram_space(), got, 8).unwrap();
        assert_eq!(u64::from_le_bytes(bytes.try_into().unwrap()), 0x401000);
    }

    #[test]
    fn plt_lazy_bind_writes_got_32_does_not_corrupt_adjacent_slot() {
        let mut state = MachineState::new();
        let got = 0x1000u64;
        state.page_map.map_region(got, 0x1000, prot::RW, true);
        // Write sentinel value into adjacent slot (got + 4)
        state
            .write_space(state.ram_space(), got + 4, &[0xAA, 0xBB, 0xCC, 0xDD])
            .unwrap();
        state
            .write_space(
                state.ram_space(),
                got,
                &(make_lazy_mark_32(0) as u32).to_le_bytes(),
            )
            .unwrap();
        let mut table = PltLazyTable {
            entries: vec![(got, "puts".into())],
            globals: std::collections::HashMap::new(),
            is_64bit: false,
        };
        table.globals.insert("puts".into(), 0x7FFF_1234);
        let empty = std::collections::HashMap::new();
        let t = table.bind_slot(&mut state, 0, 0x7FFF_0000, &empty).unwrap();
        assert_eq!(t, 0x7FFF_1234);
        let bytes = state.read_space(state.ram_space(), got, 4).unwrap();
        assert_eq!(u32::from_le_bytes(bytes.try_into().unwrap()), 0x7FFF_1234);
        // Verify adjacent slot is untouched
        let adj_bytes = state.read_space(state.ram_space(), got + 4, 4).unwrap();
        assert_eq!(adj_bytes, vec![0xAA, 0xBB, 0xCC, 0xDD]);
    }

    /// On a big-endian guest the lazy marker and the bound target land in
    /// the GOT most significant byte first, as the guest's loads read them.
    #[test]
    fn plt_lazy_got_on_a_big_endian_guest_is_big_endian() {
        let mut state = MachineState::new();
        state.spaces_layout.big_endian = true;
        let got = 0x1000u64;
        state.page_map.map_region(got, 0x1000, prot::RW, true);
        let mut table = PltLazyTable {
            entries: vec![(got, "puts".into())],
            globals: std::collections::HashMap::new(),
            is_64bit: false,
        };
        install_lazy_got(&mut state, &table).unwrap();
        let bytes = state.read_space(state.ram_space(), got, 4).unwrap();
        assert_eq!(bytes, (make_lazy_mark_32(0) as u32).to_be_bytes());

        table.globals.insert("puts".into(), 0x7FFF_1234);
        let empty = std::collections::HashMap::new();
        table.bind_slot(&mut state, 0, 0x7FFF_0000, &empty).unwrap();
        let bytes = state.read_space(state.ram_space(), got, 4).unwrap();
        assert_eq!(bytes, 0x7FFF_1234u32.to_be_bytes());
    }

    #[test]
    fn is_resolved_got_target_filters_magic_and_plt_stubs() {
        // Main-image PLT stubs must NOT count as resolved.
        assert!(!is_resolved_got_target(0x401000));
        assert!(!is_resolved_got_target(0));
        assert!(!is_resolved_got_target(0xFFFFFFF1_0000_0000));
        assert!(!is_resolved_got_target(0x7FFF_0000));
        assert!(!is_resolved_got_target(make_lazy_mark(2)));
        assert!(!is_resolved_got_target(make_lazy_mark_32(2)));
        // Shared-lib slot range used by mini-dynlink.
        assert!(is_resolved_got_target(SHARED_LIB_BASE_START + 0x1234));
    }

    /// After full image load, RELA JUMP_SLOT writes must stick (map → rela order).
    #[test]
    fn load_elf_then_rela_jump_slot_persists() {
        let path = dyn_puts_fixture();
        let binary = LoadedBinary::from_file(&path).unwrap();
        let mut state = MachineState::new();
        let info = crate::os::linux::image_info::load_elf_image(
            &mut state,
            &binary,
            &crate::os::linux::image_info::ProcessArgs::default(),
        )
        .unwrap();
        let data = binary.inner().data.as_slice();
        let sentinel = 0x0000_0000_0042_4242u64;
        let stats = apply_rela_x86_64(&mut state, data, info.load_addr, |name| {
            if name == "puts" || name == "__libc_start_main" {
                Some(sentinel)
            } else {
                None
            }
        })
        .expect("apply_rela");
        assert!(
            stats.jump_slot >= 1 || stats.glob_dat >= 1,
            "expected JUMP_SLOT/GLOB_DAT: {stats:?}"
        );
        // At least one iat slot should now hold the sentinel.
        let mut found = false;
        for &addr in binary.inner().iat_symbols.keys() {
            if let Ok(bytes) = state.read_space(state.ram_space(), addr, 8) {
                let v = u64::from_le_bytes(bytes.try_into().unwrap());
                if v == sentinel {
                    found = true;
                    break;
                }
            }
        }
        assert!(found, "RELA sentinel wiped or not applied to any GOT slot");
    }

    fn aarch64_dyn_fixture() -> (PathBuf, Vec<u8>) {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("testdata/aarch64_dyn_import.elf");
        let bytes = std::fs::read(&path).expect("read checked-in AArch64 dynamic fixture");
        (path, bytes)
    }

    fn relocation_entries(data: &[u8]) -> Vec<(u64, u32, i64, usize)> {
        let tables = aarch64_dynamic_tables(data).expect("parse AArch64 dynamic tables");
        tables
            .rela_ranges
            .iter()
            .flat_map(|&(offset, size)| {
                data[offset..offset + size]
                    .chunks_exact(24)
                    .enumerate()
                    .map(move |(index, relocation)| {
                        (
                            u64::from_le_bytes(relocation[0..8].try_into().unwrap()),
                            (u64::from_le_bytes(relocation[8..16].try_into().unwrap())
                                & 0xffff_ffff) as u32,
                            i64::from_le_bytes(relocation[16..24].try_into().unwrap()),
                            offset + index * 24,
                        )
                    })
            })
            .collect()
    }

    #[test]
    fn aarch64_dynamic_fixture_applies_relative_and_import_relocations() {
        let (path, data) = aarch64_dyn_fixture();
        assert_eq!(elf64_machine(&data).unwrap(), EM_AARCH64);
        let binary = LoadedBinary::from_file(&path).expect("load AArch64 fixture");
        assert!(
            binary
                .inner()
                .iat_symbols
                .values()
                .any(|name| name == "puts")
        );

        let mut state = MachineState::new();
        let image = crate::os::linux::image_info::load_elf_image(
            &mut state,
            &binary,
            &crate::os::linux::image_info::ProcessArgs::default(),
        )
        .expect("map AArch64 image and apply HLE relocations");
        assert_eq!(image.dynlink.mode, DynlinkMode::HleGot);
        assert!(image.dynlink.loaded_libs.is_empty());

        let entries = relocation_entries(&data);
        let (relative_slot, relative_addend) = entries
            .iter()
            .find(|(_, kind, _, _)| *kind == R_AARCH64_RELATIVE)
            .map(|(slot, _, addend, _)| (*slot, *addend))
            .expect("fixture contains R_AARCH64_RELATIVE");
        let relocated = state
            .read_space(state.ram_space(), relative_slot, 8)
            .unwrap();
        assert_eq!(
            u64::from_le_bytes(relocated.try_into().unwrap()),
            relative_addend as u64
        );

        let sentinel = 0x0000_0000_0042_4242u64;
        let stats = apply_rela_aarch64(&mut state, &data, 0, |name| {
            (name == "puts").then_some(sentinel)
        })
        .expect("apply supported AArch64 relocations");
        assert_eq!(stats.relative, 1);
        assert_eq!(stats.jump_slot, 1);
        assert_eq!(stats.unresolved, 0);
        let jump_slot = entries
            .iter()
            .find(|(_, kind, _, _)| *kind == R_AARCH64_JUMP_SLOT)
            .map(|(slot, _, _, _)| *slot)
            .expect("fixture contains R_AARCH64_JUMP_SLOT");
        let imported = state.read_space(state.ram_space(), jump_slot, 8).unwrap();
        assert_eq!(u64::from_le_bytes(imported.try_into().unwrap()), sentinel);
    }

    #[test]
    fn unsupported_aarch64_relocation_leaves_prior_slots_unchanged() {
        let (_, mut data) = aarch64_dyn_fixture();
        let entries = relocation_entries(&data);
        let relative_slot = entries
            .iter()
            .find(|(_, kind, _, _)| *kind == R_AARCH64_RELATIVE)
            .map(|(slot, _, _, _)| *slot)
            .unwrap();
        let jump = entries
            .iter()
            .find(|(_, kind, _, _)| *kind == R_AARCH64_JUMP_SLOT)
            .unwrap();
        let jump_slot = jump.0;
        let jump_info_offset = jump.3 + 8;
        let old_info = u64::from_le_bytes(
            data[jump_info_offset..jump_info_offset + 8]
                .try_into()
                .unwrap(),
        );
        let unknown_info = (old_info & !0xffff_ffff) | 0x7fff;
        data[jump_info_offset..jump_info_offset + 8].copy_from_slice(&unknown_info.to_le_bytes());

        let mut state = MachineState::new();
        state
            .page_map
            .map_region(0x20_000, 0x12_000, prot::RW, true);
        let before_relative = 0x1111_2222_3333_4444u64;
        let before_jump = 0x5555_6666_7777_8888u64;
        state
            .write_space(
                state.ram_space(),
                relative_slot,
                &before_relative.to_le_bytes(),
            )
            .unwrap();
        state
            .write_space(state.ram_space(), jump_slot, &before_jump.to_le_bytes())
            .unwrap();

        let error = apply_rela_aarch64(&mut state, &data, 0, |_| None)
            .expect_err("unknown relocation must fail");
        assert!(format!("{error:#}").contains("unsupported AArch64 ELF relocation type"));
        let relative = state
            .read_space(state.ram_space(), relative_slot, 8)
            .unwrap();
        let jump = state.read_space(state.ram_space(), jump_slot, 8).unwrap();
        assert_eq!(
            u64::from_le_bytes(relative.try_into().unwrap()),
            before_relative
        );
        assert_eq!(u64::from_le_bytes(jump.try_into().unwrap()), before_jump);
    }

    #[test]
    fn interpreter_architecture_is_checked_before_mapping_segments() {
        let (path, _) = aarch64_dyn_fixture();
        let mut state = MachineState::new();
        let error = map_interpreter(&mut state, &path, DEFAULT_INTERP_BASE, EM_X86_64)
            .expect_err("AArch64 image cannot be mapped as an x86-64 interpreter");
        assert!(format!("{error:#}").contains("interpreter architecture mismatch"));
        assert!(state.page_map.mappings().is_empty());
    }

    #[test]
    fn x86_relocator_rejects_aarch64_elf_before_writing() {
        let (_, data) = aarch64_dyn_fixture();
        let mut state = MachineState::new();
        let error = apply_rela_x86_64(&mut state, &data, 0, |_| Some(0x1234))
            .expect_err("x86-64 relocation path must reject AArch64 ELF");
        assert!(format!("{error:#}").contains("expected 62"));
        assert!(state.page_map.mappings().is_empty());
    }

    #[test]
    fn stripped_elf_applies_relocations_via_pt_dynamic() {
        let path = dyn_puts_fixture();
        let mut data = std::fs::read(&path).unwrap();
        // Strip section headers: e_shoff = 0, e_shentsize = 0, e_shnum = 0.
        data[40..48].fill(0);
        data[58..60].fill(0);
        data[60..62].fill(0);

        let binary = LoadedBinary::from_file(&path).unwrap();
        let mut state = MachineState::new();
        let info = crate::os::linux::image_info::load_elf_image(
            &mut state,
            &binary,
            &crate::os::linux::image_info::ProcessArgs::default(),
        )
        .unwrap();

        let mut resolved = 0u64;
        let stats = apply_rela_x86_64(&mut state, &data, info.load_addr, |name| {
            if name == "puts" || name == "__libc_start_main" {
                resolved += 1;
                Some(0xFFFFFFF1_00000000 + resolved * 8)
            } else {
                Some(0)
            }
        })
        .expect("apply_rela on stripped binary");

        assert!(
            stats.jump_slot >= 1 || stats.glob_dat >= 1,
            "expected JUMP_SLOT/GLOB_DAT applies on stripped binary: {stats:?}"
        );
    }

    #[test]
    fn stripped_elf_collects_global_symbols_via_pt_dynamic() {
        let mut elf = vec![0u8; 0x1000];
        // ELF header
        elf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        elf[4] = 2; // ELF64
        elf[5] = 1; // LE
        elf[6] = 1; // version
        elf[16..18].copy_from_slice(&ET_DYN.to_le_bytes()); // ET_DYN
        elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // phnum
        // Section headers are stripped: shoff = 0, shentsize = 0, shnum = 0

        // PT_LOAD
        let ph0 = 64;
        elf[ph0..ph0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[ph0 + 4..ph0 + 8].copy_from_slice(&7u32.to_le_bytes());
        elf[ph0 + 8..ph0 + 16].copy_from_slice(&0u64.to_le_bytes());
        elf[ph0 + 16..ph0 + 24].copy_from_slice(&0u64.to_le_bytes());
        elf[ph0 + 32..ph0 + 40].copy_from_slice(&0x1000u64.to_le_bytes());
        elf[ph0 + 40..ph0 + 48].copy_from_slice(&0x1000u64.to_le_bytes());

        // PT_DYNAMIC
        let ph1 = 64 + 56;
        let dyn_off = 0x100usize;
        let dyn_sz = 6 * 16u64;
        elf[ph1..ph1 + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
        elf[ph1 + 4..ph1 + 8].copy_from_slice(&6u32.to_le_bytes());
        elf[ph1 + 8..ph1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        elf[ph1 + 16..ph1 + 24].copy_from_slice(&(dyn_off as u64).to_le_bytes());
        elf[ph1 + 32..ph1 + 40].copy_from_slice(&dyn_sz.to_le_bytes());
        elf[ph1 + 40..ph1 + 48].copy_from_slice(&dyn_sz.to_le_bytes());

        let tags: [(i64, u64); 6] = [
            (DT_SYMTAB, 0x200),
            (DT_SYMENT, 24),
            (DT_STRTAB, 0x300),
            (DT_STRSZ, 32),
            (DT_HASH, 0x400),
            (DT_NULL, 0),
        ];
        for (i, (tag, val)) in tags.iter().enumerate() {
            let off = dyn_off + i * 16;
            elf[off..off + 8].copy_from_slice(&tag.to_le_bytes());
            elf[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
        }

        // DT_HASH at 0x400: nbucket = 1, nchain = 2
        elf[0x400..0x404].copy_from_slice(&1u32.to_le_bytes());
        elf[0x404..0x408].copy_from_slice(&2u32.to_le_bytes());

        // DT_STRTAB at 0x300: \0my_func\0
        elf[0x300..0x309].copy_from_slice(b"\0my_func\0");

        // DT_SYMTAB at 0x200
        // Symbol 1 at 0x200 + 24
        let sym1 = 0x200 + 24;
        elf[sym1..sym1 + 4].copy_from_slice(&1u32.to_le_bytes()); // st_name = 1 ("my_func")
        elf[sym1 + 4] = (STB_GLOBAL << 4) | STT_FUNC;
        elf[sym1 + 6..sym1 + 8].copy_from_slice(&1u16.to_le_bytes()); // st_shndx = 1
        elf[sym1 + 8..sym1 + 16].copy_from_slice(&0x1000u64.to_le_bytes()); // st_value = 0x1000

        let symbols = collect_global_symbols(&elf, 0x40000);
        assert_eq!(
            symbols.get("my_func"),
            Some(&0x41000),
            "expected my_func resolved on stripped shared library, got {symbols:?}"
        );
    }

    #[test]
    fn et_dyn_low_base_addressing_and_r_x86_64_64_r_sym_zero() {
        let mut elf = vec![0u8; 0x1000];
        // ELF header
        elf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        elf[4] = 2; // ELF64
        elf[5] = 1; // LE
        elf[6] = 1; // version
        elf[16..18].copy_from_slice(&ET_DYN.to_le_bytes()); // ET_DYN
        elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // phnum
        // Section headers are stripped: shoff = 0, shentsize = 0, shnum = 0

        // Program header 0: PT_LOAD
        let ph0 = 64;
        elf[ph0..ph0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[ph0 + 4..ph0 + 8].copy_from_slice(&7u32.to_le_bytes()); // PF_R | PF_W | PF_X
        elf[ph0 + 8..ph0 + 16].copy_from_slice(&0u64.to_le_bytes()); // p_offset
        elf[ph0 + 16..ph0 + 24].copy_from_slice(&0u64.to_le_bytes()); // p_vaddr
        elf[ph0 + 32..ph0 + 40].copy_from_slice(&0x1000u64.to_le_bytes()); // p_filesz
        elf[ph0 + 40..ph0 + 48].copy_from_slice(&0x100_000u64.to_le_bytes()); // p_memsz

        // Program header 1: PT_DYNAMIC
        let ph1 = 64 + 56;
        let dyn_off = 0x200u64;
        let dyn_sz = 4 * 16u64; // 4 entries: DT_RELA, DT_RELASZ, DT_RELAENT, DT_NULL
        elf[ph1..ph1 + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
        elf[ph1 + 4..ph1 + 8].copy_from_slice(&6u32.to_le_bytes());
        elf[ph1 + 8..ph1 + 16].copy_from_slice(&dyn_off.to_le_bytes());
        elf[ph1 + 16..ph1 + 24].copy_from_slice(&dyn_off.to_le_bytes()); // vaddr == offset
        elf[ph1 + 32..ph1 + 40].copy_from_slice(&dyn_sz.to_le_bytes());
        elf[ph1 + 40..ph1 + 48].copy_from_slice(&dyn_sz.to_le_bytes());

        // PT_DYNAMIC entries at dyn_off
        let rela_off = 0x300u64;
        let rela_sz = 2 * 24u64; // 2 relocations
        let mut doff = dyn_off as usize;
        // DT_RELA
        elf[doff..doff + 8].copy_from_slice(&DT_RELA.to_le_bytes());
        elf[doff + 8..doff + 16].copy_from_slice(&rela_off.to_le_bytes());
        doff += 16;
        // DT_RELASZ
        elf[doff..doff + 8].copy_from_slice(&DT_RELASZ.to_le_bytes());
        elf[doff + 8..doff + 16].copy_from_slice(&rela_sz.to_le_bytes());
        doff += 16;
        // DT_RELAENT
        elf[doff..doff + 8].copy_from_slice(&DT_RELAENT.to_le_bytes());
        elf[doff + 8..doff + 16].copy_from_slice(&24u64.to_le_bytes());
        doff += 16;
        // DT_NULL
        elf[doff..doff + 8].copy_from_slice(&DT_NULL.to_le_bytes());
        elf[doff + 8..doff + 16].copy_from_slice(&0u64.to_le_bytes());

        // RELA records at rela_off
        let mut roff = rela_off as usize;
        // Entry 0: R_X86_64_RELATIVE at r_offset = 0x20000, addend = 0x50
        // Notice r_offset (0x20000) >= load_bias (0x10000)!
        elf[roff..roff + 8].copy_from_slice(&0x20000u64.to_le_bytes());
        elf[roff + 8..roff + 16].copy_from_slice(&(R_X86_64_RELATIVE as u64).to_le_bytes());
        elf[roff + 16..roff + 24].copy_from_slice(&0x50i64.to_le_bytes());
        roff += 24;
        // Entry 1: R_X86_64_64 at r_offset = 0x20008, r_sym = 0, addend = 0x100
        elf[roff..roff + 8].copy_from_slice(&0x20008u64.to_le_bytes());
        elf[roff + 8..roff + 16].copy_from_slice(&(R_X86_64_64 as u64).to_le_bytes()); // r_sym = 0
        elf[roff + 16..roff + 24].copy_from_slice(&0x100i64.to_le_bytes());

        let mut state = MachineState::new();
        let load_bias = 0x10000u64;
        // Map region at slot addresses: load_bias + r_offset = 0x10000 + 0x20000 = 0x30000
        state.page_map.map_region(0x30000, 0x2000, prot::RW, true);

        let stats = apply_rela_x86_64(&mut state, &elf, load_bias, |_| None)
            .expect("apply relocations on synthetic ET_DYN");
        assert_eq!(stats.relative, 1);
        assert_eq!(stats.absolute, 1);

        // Verify slot 0x30000 received load_bias + 0x50 = 0x10050
        let bytes0 = state.read_space(state.ram_space(), 0x30000, 8).unwrap();
        assert_eq!(u64::from_le_bytes(bytes0.try_into().unwrap()), 0x10050);

        // Verify slot 0x30008 received load_bias + 0x100 = 0x10100
        let bytes1 = state.read_space(state.ram_space(), 0x30008, 8).unwrap();
        assert_eq!(u64::from_le_bytes(bytes1.try_into().unwrap()), 0x10100);
    }

    #[test]
    fn apply_rela_et_exec_does_not_bias_with_nonzero_arg_and_gnu_hash_checked() {
        // Non-PIE ET_EXEC image at fixed virtual address 0x400000 with non-zero load_bias arg:
        // R_X86_64_RELATIVE / defined symbols must NOT receive the bias again, and
        // malformed GNU hash tables near usize::MAX must not overflow.
        let mut elf = vec![0u8; 0x500];
        elf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        elf[4] = 2; // ELF64
        elf[5] = 1; // LE
        elf[6] = 1;
        elf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
        elf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes());
        elf[52..54].copy_from_slice(&64u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56u16.to_le_bytes());
        elf[56..58].copy_from_slice(&2u16.to_le_bytes());

        // PT_LOAD covering 0x400000..0x401000 at offset 0
        let ph0 = 64;
        elf[ph0..ph0 + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        elf[ph0 + 4..ph0 + 8].copy_from_slice(&7u32.to_le_bytes());
        elf[ph0 + 8..ph0 + 16].copy_from_slice(&0u64.to_le_bytes());
        elf[ph0 + 16..ph0 + 24].copy_from_slice(&0x400000u64.to_le_bytes());
        elf[ph0 + 32..ph0 + 40].copy_from_slice(&0x500u64.to_le_bytes());
        elf[ph0 + 40..ph0 + 48].copy_from_slice(&0x1000u64.to_le_bytes());

        // PT_DYNAMIC
        let ph1 = 64 + 56;
        let dyn_off = 0x100u64;
        let dyn_sz = 9 * 16u64;
        elf[ph1..ph1 + 4].copy_from_slice(&PT_DYNAMIC.to_le_bytes());
        elf[ph1 + 4..ph1 + 8].copy_from_slice(&6u32.to_le_bytes());
        elf[ph1 + 8..ph1 + 16].copy_from_slice(&dyn_off.to_le_bytes());
        elf[ph1 + 16..ph1 + 24].copy_from_slice(&(0x400000u64 + dyn_off).to_le_bytes());
        elf[ph1 + 32..ph1 + 40].copy_from_slice(&dyn_sz.to_le_bytes());
        elf[ph1 + 40..ph1 + 48].copy_from_slice(&dyn_sz.to_le_bytes());

        let rela_off = 0x200u64;
        let symtab_off = 0x260u64;
        let strtab_off = 0x2c0u64;
        let gnuhash_off = 0x300u64;
        let entries = [
            (DT_RELA, 0x400000 + rela_off),
            (DT_RELASZ, 48),
            (DT_RELAENT, 24),
            (DT_SYMTAB, 0x400000 + symtab_off),
            (DT_SYMENT, 24),
            (DT_STRTAB, 0x400000 + strtab_off),
            (DT_STRSZ, 16),
            (DT_GNU_HASH, 0x400000 + gnuhash_off),
            (DT_NULL, 0),
        ];
        for (i, &(tag, val)) in entries.iter().enumerate() {
            let off = dyn_off as usize + i * 16;
            elf[off..off + 8].copy_from_slice(&tag.to_le_bytes());
            elf[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
        }

        // strtab: "\0local_fn\0"
        elf[strtab_off as usize..strtab_off as usize + 10].copy_from_slice(b"\0local_fn\0");
        // sym 1 at symtab + 24: st_name=1, st_info=GLOBAL(0x10), st_shndx=1, st_value=0x400777
        let sym1 = symtab_off as usize + 24;
        elf[sym1..sym1 + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[sym1 + 4] = 0x10;
        elf[sym1 + 6..sym1 + 8].copy_from_slice(&1u16.to_le_bytes());
        elf[sym1 + 8..sym1 + 16].copy_from_slice(&0x400777u64.to_le_bytes());

        // RELA 0: R_X86_64_RELATIVE at 0x400900 addend=0x400888
        let r0 = rela_off as usize;
        elf[r0..r0 + 8].copy_from_slice(&0x400900u64.to_le_bytes());
        elf[r0 + 8..r0 + 16].copy_from_slice(&(R_X86_64_RELATIVE as u64).to_le_bytes());
        elf[r0 + 16..r0 + 24].copy_from_slice(&0x400888i64.to_le_bytes());
        // RELA 1: R_X86_64_GLOB_DAT referencing defined sym 1 at 0x400908
        let r1 = r0 + 24;
        elf[r1..r1 + 8].copy_from_slice(&0x400908u64.to_le_bytes());
        elf[r1 + 8..r1 + 16]
            .copy_from_slice(&((1u64 << 32) | R_X86_64_GLOB_DAT as u64).to_le_bytes());
        elf[r1 + 16..r1 + 24].copy_from_slice(&0i64.to_le_bytes());

        // Malformed GNU_HASH: bucket holds 0xffffffff so chain_idx + 1 would wrap in 32/64-bit math.
        let gh = gnuhash_off as usize;
        elf[gh..gh + 4].copy_from_slice(&1u32.to_le_bytes()); // nbuckets
        elf[gh + 4..gh + 8].copy_from_slice(&1u32.to_le_bytes()); // symoffset
        elf[gh + 8..gh + 12].copy_from_slice(&1u32.to_le_bytes()); // bloom_size
        elf[gh + 12..gh + 16].copy_from_slice(&1u32.to_le_bytes()); // bloom_shift
        // bucket[0] at gh + 16 + 8 = gh + 24
        elf[gh + 24..gh + 28].copy_from_slice(&u32::MAX.to_le_bytes());

        let mut state = MachineState::new();
        state.page_map.map_region(0x400000, 0x1000, prot::RW, true);

        let stats = apply_rela_x86_64(&mut state, &elf, 0x400000, |_| None)
            .expect("ET_EXEC relocation with bogus GNU_HASH must not fail or double-bias");
        assert_eq!(stats.relative, 1);
        assert_eq!(stats.glob_dat, 1);

        let rel_val = u64::from_le_bytes(
            state
                .read_space(state.ram_space(), 0x400900, 8)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let glob_val = u64::from_le_bytes(
            state
                .read_space(state.ram_space(), 0x400908, 8)
                .unwrap()
                .try_into()
                .unwrap(),
        );
        assert_eq!(rel_val, 0x400888);
        assert_eq!(glob_val, 0x400777);
    }
}
