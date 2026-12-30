//! DT_* constants, PT_INTERP parsing and the `prepare_dynlink*` entry points.

use super::closure::{
    SharedLoadResult, apply_main_fixups_without_closure, lib_search_paths,
    load_shared_libraries_with_paths,
};
use super::elf_read::{collect_global_symbols, parse_dt_needed};
use super::elf_tables::{apply_rela_aarch64, apply_rela_loongarch64, apply_rela_riscv64};
use super::elf32::{EM_386, EM_ARM, apply_main_fixups_elf32};
use super::mapping::map_interpreter;
use super::options::{
    DEFAULT_INTERP_BASE, DYNLINK_OPTIONS, DynlinkInfo, DynlinkMode, EM_AARCH64, EM_LOONGARCH,
    EM_RISCV, EM_X86_64, PT_DYNAMIC, PT_INTERP, env_flag, lazy_bind_enabled,
};
use crate::pcode::state::MachineState;
use anyhow::{Context, Result};
use fission_loader::loader::LoadedBinary;
use std::path::PathBuf;

// DT_* tags (ELF)
pub(super) const DT_NULL: i64 = 0;
pub(super) const DT_NEEDED: i64 = 1;
pub(super) const DT_STRTAB: i64 = 5;
pub(super) const DT_STRSZ: i64 = 10;
pub(super) const DT_FLAGS: i64 = 30;
pub(super) const DT_FLAGS_1: i64 = 0x6fff_fffb;
pub(super) const DF_BIND_NOW: u64 = 0x8;
pub(super) const DF_1_NOW: u64 = 0x1;
pub(super) const STT_FUNC: u8 = 2;
pub(super) const STT_OBJECT: u8 = 1;
pub(super) const STB_GLOBAL: u8 = 1;
pub(super) const STB_WEAK: u8 = 2;
pub(super) const SHN_UNDEF: u16 = 0;

/// Read PT_INTERP path from raw ELF bytes (ELF32 or ELF64, little-endian).
pub fn parse_pt_interp(data: &[u8]) -> Option<String> {
    if data.len() < 52 || data[0..4] != [0x7f, b'E', b'L', b'F'] || data[5] != 1 {
        return None;
    }
    let (phoff, phentsize, phnum, header_size, offset_at, filesz_at) = match data[4] {
        2 => {
            if data.len() < 64 {
                return None;
            }
            (
                usize::try_from(u64::from_le_bytes(data[32..40].try_into().ok()?)).ok()?,
                usize::from(u16::from_le_bytes(data[54..56].try_into().ok()?)),
                usize::from(u16::from_le_bytes(data[56..58].try_into().ok()?)),
                56usize,
                8usize,
                32usize,
            )
        }
        1 => (
            u32::from_le_bytes(data[28..32].try_into().ok()?) as usize,
            usize::from(u16::from_le_bytes(data[42..44].try_into().ok()?)),
            usize::from(u16::from_le_bytes(data[44..46].try_into().ok()?)),
            32usize,
            4usize,
            16usize,
        ),
        _ => return None,
    };
    if phentsize < header_size {
        return None;
    }
    for i in 0..phnum {
        let off = phoff.checked_add(i.checked_mul(phentsize)?)?;
        let Some(end) = off.checked_add(header_size) else {
            return None;
        };
        if end > data.len() {
            break;
        }
        let p_type = u32::from_le_bytes(data[off..off + 4].try_into().ok()?);
        if p_type != PT_INTERP {
            continue;
        }
        let field = |at: usize| -> Option<usize> {
            if data[4] == 2 {
                usize::try_from(u64::from_le_bytes(
                    data[off + at..off + at + 8].try_into().ok()?,
                ))
                .ok()
            } else {
                Some(u32::from_le_bytes(data[off + at..off + at + 4].try_into().ok()?) as usize)
            }
        };
        let p_offset = field(offset_at)?;
        let p_filesz = field(filesz_at)?;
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
    // Interpreter mapping is ELF64-only: the host loader is mapped by the
    // ELF64 segment mapper and there is no 32-bit interpreter path yet.
    let data = binary.inner().data.as_slice();
    if data.len() < 5 || data[4] != 2 {
        return false;
    }
    let Some(gpath) = parse_pt_interp(data) else {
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
    let mut info = prepare_dynlink_inner(state, binary, search_paths)?;
    // The options as they stood while this launch decided, not as they are
    // when somebody asks later: the environment can change under a process.
    info.host_interpreter_requested = dynlink_enabled();
    info.lazy_bind = super::options::lazy_bind_enabled();
    Ok(info)
}

fn prepare_dynlink_inner(
    state: &mut MachineState,
    binary: &LoadedBinary,
    search_paths: &[PathBuf],
) -> Result<DynlinkInfo> {
    let data = binary.inner().data.as_slice();
    let main_bias =
        crate::os::linux::image_info::elf_load_bias(binary.inner(), state.pie_placement);
    let main_entry = binary.inner().entry_point.wrapping_add(main_bias);
    let interp = parse_pt_interp(data);
    let has_got = !binary.inner().iat_symbols.is_empty();
    let has_dynamic = elf_has_pt_dynamic(data)?;

    if interp.is_none() && !has_got && !has_dynamic {
        return Ok(DynlinkInfo {
            mode: DynlinkMode::Static,
            main_entry,
            ..Default::default()
        });
    }

    let class = elf_class(data)?;
    let machine = elf_machine(data)?;
    match (class, machine) {
        (2, EM_X86_64) => {
            prepare_dynlink_x86_64(state, binary, interp, has_got, search_paths, main_bias)
        }
        (2, EM_AARCH64) => {
            prepare_dynlink_elf64_hle(state, binary, interp, EM_AARCH64, "AArch64", main_bias)
        }
        (2, EM_RISCV) => {
            prepare_dynlink_elf64_hle(state, binary, interp, EM_RISCV, "RISC-V64", main_bias)
        }
        (2, EM_LOONGARCH) => prepare_dynlink_elf64_hle(
            state,
            binary,
            interp,
            EM_LOONGARCH,
            "LoongArch64",
            main_bias,
        ),
        (1, EM_386) | (1, EM_ARM) => prepare_dynlink_elf32(state, binary, interp, main_bias),
        (class, other) => anyhow::bail!(
            "unsupported ELF class {class} e_machine {other} in dynamic-link path (expected ELF64 x86-64 ({EM_X86_64})/AArch64 ({EM_AARCH64})/RISC-V ({EM_RISCV})/LoongArch ({EM_LOONGARCH}) or ELF32 i386 ({EM_386})/ARM ({EM_ARM}))"
        ),
    }
}

fn prepare_dynlink_elf32(
    state: &mut MachineState,
    binary: &LoadedBinary,
    guest_interp: Option<String>,
    main_bias: u64,
) -> Result<DynlinkInfo> {
    if dynlink_enabled() && guest_interp.is_some() {
        anyhow::bail!(
            "ELF32 PT_INTERP execution is not supported; unset FISSION_ENABLE_DYNLINK to use the documented ELF32 HLE GOT path"
        );
    }
    let (fixups, stats) = apply_main_fixups_elf32(state, binary)?;
    tracing::info!(
        "ELF32 HLE dynlink: relative={} absolute={} jump_slot={} glob_dat={} unresolved={} other={}",
        stats.relative,
        stats.absolute,
        stats.jump_slot,
        stats.glob_dat,
        stats.unresolved,
        stats.other
    );
    Ok(DynlinkInfo {
        mode: DynlinkMode::HleGot,
        interp_path: guest_interp,
        host_interp_path: None,
        interp_base: 0,
        interp_entry: 0,
        main_entry: binary.inner().entry_point.wrapping_add(main_bias),
        loaded_libs: Vec::new(),
        loaded_lib_identities: Vec::new(),
        hle_modeled_libs: fixups.hle_modeled_libs,
        cycles_detected: Vec::new(),
        symbol_conflicts: Vec::new(),
        bind_now: !lazy_bind_enabled(),
        global_symbols: fixups.globals,
        closure_error: None,
        ..Default::default()
    })
}

fn prepare_dynlink_x86_64(
    state: &mut MachineState,
    binary: &LoadedBinary,
    guest_interp: Option<String>,
    has_got: bool,
    search_paths: &[PathBuf],
    main_bias: u64,
) -> Result<DynlinkInfo> {
    let main_entry = binary.inner().entry_point.wrapping_add(main_bias);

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
                            host_interp_blake3: Some(mapped.blake3),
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
                ..Default::default()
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
        ..Default::default()
    })
}

fn prepare_dynlink_elf64_hle(
    state: &mut MachineState,
    binary: &LoadedBinary,
    guest_interp: Option<String>,
    machine: u16,
    label: &str,
    main_bias: u64,
) -> Result<DynlinkInfo> {
    if dynlink_enabled() && guest_interp.is_some() {
        anyhow::bail!(
            "{label} PT_INTERP execution is not supported; unset FISSION_ENABLE_DYNLINK to use the documented {label} HLE GOT path"
        );
    }

    // Apply `main_bias` to ET_DYN images linked at 0 so segments and dynamic
    // relocations agree with `image_info::load_elf_image`. Imports not defined
    // by the main image are left for LinuxEnv::patch_imports to bind to HLE
    // trampolines.
    let globals = collect_global_symbols(binary.inner().data.as_slice(), main_bias);
    let stats = match machine {
        EM_AARCH64 => {
            apply_rela_aarch64(state, binary.inner().data.as_slice(), main_bias, |name| {
                globals.get(name).copied()
            })?
        }
        EM_RISCV => apply_rela_riscv64(state, binary.inner().data.as_slice(), main_bias, |name| {
            globals.get(name).copied()
        })?,
        EM_LOONGARCH => {
            apply_rela_loongarch64(state, binary.inner().data.as_slice(), main_bias, |name| {
                globals.get(name).copied()
            })?
        }
        other => anyhow::bail!("unexpected ELF64 HLE machine {other}"),
    };
    tracing::info!(
        "{label} HLE dynlink: relative={} jump_slot={} glob_dat={} unresolved={}",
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
        main_entry: binary.inner().entry_point.wrapping_add(main_bias),
        loaded_libs: Vec::new(),
        bind_now: !lazy_bind_enabled(),
        global_symbols: globals,
        ..Default::default()
    })
}

pub(super) fn elf_class(data: &[u8]) -> Result<u8> {
    if data.len() < 52 || data[0..4] != [0x7f, b'E', b'L', b'F'] {
        anyhow::bail!("dynamic-link input is not an ELF image");
    }
    if data[5] != 1 {
        anyhow::bail!("dynamic-link path supports little-endian images only");
    }
    match data[4] {
        1 | 2 => Ok(data[4]),
        other => anyhow::bail!("unsupported ELF class {other} in dynamic-link path"),
    }
}

pub(super) fn elf_machine(data: &[u8]) -> Result<u16> {
    let class = elf_class(data)?;
    if class == 2 && data.len() < 64 {
        anyhow::bail!("dynamic-link input is not an ELF64 image");
    }
    Ok(u16::from_le_bytes([data[18], data[19]]))
}

pub(super) fn elf64_machine(data: &[u8]) -> Result<u16> {
    if data.len() < 64 || data[0..4] != [0x7f, b'E', b'L', b'F'] {
        anyhow::bail!("dynamic-link input is not an ELF64 image");
    }
    if data[4] != 2 || data[5] != 1 {
        anyhow::bail!("dynamic-link path supports ELF64 little-endian images only");
    }
    Ok(u16::from_le_bytes([data[18], data[19]]))
}

pub(super) fn elf_has_pt_dynamic(data: &[u8]) -> Result<bool> {
    if data.len() < 52 || data[0..4] != [0x7f, b'E', b'L', b'F'] || data[5] != 1 {
        return Ok(false);
    }
    let (phoff, phentsize, phnum, header_size) = match data[4] {
        2 => {
            if data.len() < 64 {
                return Ok(false);
            }
            let phoff = super::elf_read::le_u64(data, 32)
                .and_then(|v| usize::try_from(v).ok())
                .context("program-header offset too large")?;
            (
                phoff,
                usize::from(super::elf_read::le_u16(data, 54).context("truncated ELF header")?),
                usize::from(super::elf_read::le_u16(data, 56).context("truncated ELF header")?),
                56usize,
            )
        }
        1 => (
            super::elf_read::le_u32(data, 28)
                .map(|v| v as usize)
                .context("truncated ELF header")?,
            usize::from(super::elf_read::le_u16(data, 42).context("truncated ELF header")?),
            usize::from(super::elf_read::le_u16(data, 44).context("truncated ELF header")?),
            32usize,
        ),
        _ => return Ok(false),
    };
    if phnum == 0 {
        return Ok(false);
    }
    if phentsize < header_size {
        anyhow::bail!("invalid ELF program-header size {phentsize}");
    }
    for i in 0..phnum {
        let off = phoff
            .checked_add(
                i.checked_mul(phentsize)
                    .context("program-header offset overflow")?,
            )
            .context("program-header offset overflow")?;
        if super::elf_read::le_u32(data, off).context("truncated ELF program header")? == PT_DYNAMIC
        {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(super) fn elf64_has_pt_dynamic(data: &[u8]) -> Result<bool> {
    elf_has_pt_dynamic(data)
}
