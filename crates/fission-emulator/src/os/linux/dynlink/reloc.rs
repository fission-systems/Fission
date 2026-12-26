//! x86-64 RELA application (mini dynamic linker) and relocation constants.

use super::elf_read::{Elf, R_X86_64_IRELATIVE, STT_GNU_IFUNC};
use super::elf_tables::{elf64_dynamic_symbol, elf64_dynamic_tables, sym_name, symtab_strtab};
use super::options::EM_X86_64;
use super::prepare::{SHN_UNDEF, STB_WEAK, elf64_has_pt_dynamic, elf64_machine};
use crate::pcode::state::MachineState;
use anyhow::{Context, Result};

// ── RELA application (mini dynamic linker for HLE / bootstrap) ─────────────

const R_X86_64_NONE: u32 = 0;
pub(super) const R_X86_64_64: u32 = 1;
pub(super) const R_X86_64_COPY: u32 = 5;
pub(super) const R_X86_64_GLOB_DAT: u32 = 6;
const R_X86_64_JUMP_SLOT: u32 = 7;
pub(super) const R_X86_64_RELATIVE: u32 = 8;
pub(super) const R_AARCH64_ABS64: u32 = 257;
pub(super) const R_AARCH64_GLOB_DAT: u32 = 1025;
pub(super) const R_AARCH64_JUMP_SLOT: u32 = 1026;
pub(super) const R_AARCH64_RELATIVE: u32 = 1027;
pub(super) const R_RISCV_64: u32 = 2;
pub(super) const R_RISCV_RELATIVE: u32 = 3;
pub(super) const R_RISCV_JUMP_SLOT: u32 = 5;
pub(super) const R_LARCH_64: u32 = 2;
pub(super) const R_LARCH_RELATIVE: u32 = 3;
pub(super) const R_LARCH_JUMP_SLOT: u32 = 5;
const SHT_RELA: u32 = 4;
pub(super) const DT_PLTRELSZ: i64 = 2;
pub(super) const DT_HASH: i64 = 4;
pub(super) const DT_SYMTAB: i64 = 6;
pub(super) const DT_RELA: i64 = 7;
pub(super) const DT_RELASZ: i64 = 8;
pub(super) const DT_RELAENT: i64 = 9;
pub(super) const DT_SYMENT: i64 = 11;
pub(super) const DT_REL: i64 = 17;
pub(super) const DT_RELSZ: i64 = 18;
pub(super) const DT_PLTREL: i64 = 20;
pub(super) const DT_JMPREL: i64 = 23;
pub(super) const DT_GNU_HASH: i64 = 0x6fff_fef5;
pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
pub(super) const SHN_ABS: u16 = 0xfff1;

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
    let e_type = super::elf_read::le_u16(elf_bytes, 16).context("truncated ELF header")?;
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
                    let r_offset = super::elf_read::le_u64(relocation, 0)
                        .context("truncated x86-64 relocation")?;
                    let r_info = super::elf_read::le_u64(relocation, 8)
                        .context("truncated x86-64 relocation")?;
                    let r_addend = super::elf_read::le_i64(relocation, 16)
                        .context("truncated x86-64 relocation")?;
                    let r_type = (r_info & 0xffff_ffff) as u32;
                    let r_sym = (r_info >> 32) as usize;

                    let slot = effective_bias.wrapping_add(r_offset);

                    match r_type {
                        R_X86_64_NONE => {}
                        R_X86_64_RELATIVE => {
                            let val = (effective_bias as i64).wrapping_add(r_addend) as u64;
                            state.write_ram_unwatched(slot, &val.to_le_bytes())?;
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
                                state.write_ram_unwatched(slot, &val.to_le_bytes())?;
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
                                state.write_ram_unwatched(slot, &val.to_le_bytes())?;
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
                                    state.write_ram_unwatched(slot, &val.to_le_bytes())?;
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
        let Some(sh_type) = super::elf_read::le_u32(header, 4) else {
            continue;
        };
        if sh_type != SHT_RELA {
            continue;
        }
        let field = |at: usize| {
            super::elf_read::le_u64(header, at)
                .and_then(|v| usize::try_from(v).ok())
                .ok_or(())
        };
        let (Ok(sh_offset), Ok(sh_size), Ok(sh_entsize)) = (field(24), field(32), field(56)) else {
            continue;
        };
        let Some(sh_link) = super::elf_read::le_u32(header, 40).map(|v| v as usize) else {
            continue;
        };
        let entsz = if sh_entsize > 0 { sh_entsize } else { 24 };
        let count = sh_size / entsz;

        let (symtab, strtab) = symtab_strtab(elf_bytes, shoff, shentsize, shnum, sh_link);

        for ri in 0..count {
            let Some(relocation) =
                Elf::entry(sh_offset, ri, entsz).and_then(|at| elf.bytes(at, 24))
            else {
                break;
            };
            let (Some(r_offset), Some(r_info), Some(r_addend)) = (
                super::elf_read::le_u64(relocation, 0),
                super::elf_read::le_u64(relocation, 8),
                super::elf_read::le_i64(relocation, 16),
            ) else {
                break;
            };
            let r_type = (r_info & 0xffff_ffff) as u32;
            let r_sym = (r_info >> 32) as usize;
            let slot = effective_bias.wrapping_add(r_offset);

            match r_type {
                R_X86_64_NONE => {}
                R_X86_64_RELATIVE => {
                    let val = (effective_bias as i64).wrapping_add(r_addend) as u64;
                    state.write_ram_unwatched(slot, &val.to_le_bytes())?;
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
                        state.write_ram_unwatched(slot, &val.to_le_bytes())?;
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
                        state.write_ram_unwatched(slot, &val.to_le_bytes())?;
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
                            state.write_ram_unwatched(slot, &val.to_le_bytes())?;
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
/// midway (an unmapped slot) leaves it partially updated. `resolve_copy_source`
/// supplies the defining dependency object for `R_X86_64_COPY`, excluding the
/// main executable's own BSS slot.
pub(super) fn apply_rela_x86_64_strict_with_copy_scope(
    state: &mut MachineState,
    elf_bytes: &[u8],
    load_bias: u64,
    module_name: &str,
    allow_hle_slot: impl Fn(u64) -> bool,
    mut resolve: impl FnMut(&str) -> Option<u64>,
    resolve_copy_source: impl Fn(&str) -> Option<u64>,
) -> Result<RelaApplyStats> {
    let machine = elf64_machine(elf_bytes)?;
    if machine != EM_X86_64 {
        anyhow::bail!("module `{module_name}` e_machine={machine}, expected {EM_X86_64}");
    }
    let e_type = super::elf_read::le_u16(elf_bytes, 16).context("truncated ELF header")?;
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
    let mut copy_writes: Vec<(u64, Vec<u8>)> = Vec::new();

    let inspect_sym = |r_sym: usize| -> Result<(String, Option<u64>, u64, u8, u8)> {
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
        let name_off = super::elf_read::le_u32(sym, 0)
            .with_context(|| format!("module `{module_name}` truncated symbol entry"))?
            as usize;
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
        let shndx = super::elf_read::le_u16(sym, 6)
            .with_context(|| format!("module `{module_name}` truncated symbol shndx"))?;
        let val = super::elf_read::le_u64(sym, 8)
            .with_context(|| format!("module `{module_name}` truncated symbol value"))?;
        let size = super::elf_read::le_u64(sym, 16)
            .with_context(|| format!("module `{module_name}` truncated symbol size"))?;
        let defined = if shndx == SHN_UNDEF {
            None
        } else if shndx == SHN_ABS {
            Some(val)
        } else {
            Some(effective_bias.wrapping_add(val))
        };
        Ok((name, defined, size, bind, ty))
    };

    for &(range_offset, range_size) in &tables.rela_ranges {
        let end = range_offset
            .checked_add(range_size)
            .context("x86-64 RELA range overflow")?;
        let bytes = elf_bytes
            .get(range_offset..end)
            .with_context(|| format!("RELA range out of bounds in `{module_name}`"))?;
        for relocation in bytes.chunks_exact(24) {
            let r_offset =
                super::elf_read::le_u64(relocation, 0).context("truncated x86-64 relocation")?;
            let r_info =
                super::elf_read::le_u64(relocation, 8).context("truncated x86-64 relocation")?;
            let r_addend =
                super::elf_read::le_i64(relocation, 16).context("truncated x86-64 relocation")?;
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
                R_X86_64_COPY => {
                    const MAX_COPY_RELOC_BYTES: u64 = 64 * 1024 * 1024;
                    let (name, _defined_value, sym_size, bind, _ty) = inspect_sym(r_sym)?;
                    let bare = name.split('@').next().unwrap_or(&name);
                    if sym_size > MAX_COPY_RELOC_BYTES {
                        anyhow::bail!(
                            "R_X86_64_COPY symbol `{bare}` in `{module_name}` exceeds size limit ({sym_size} bytes)"
                        );
                    }
                    // For a COPY relocation the defining object lives in a
                    // dependency rather than at the destination slot itself.
                    let src = (!bare.is_empty())
                        .then(|| resolve_copy_source(bare).or_else(|| resolve(bare)))
                        .flatten()
                        .filter(|&addr| addr != slot);
                    if let Some(src) = src {
                        let copied = if sym_size == 0 {
                            Vec::new()
                        } else {
                            let len = usize::try_from(sym_size).with_context(|| {
                                format!("R_X86_64_COPY size overflow for `{bare}`")
                            })?;
                            state
                                .read_space_readonly(state.ram_space(), src, len)
                                .with_context(|| {
                                    format!(
                                        "read {len} bytes for R_X86_64_COPY `{bare}` from 0x{src:X} in `{module_name}`"
                                    )
                                })?
                        };
                        copy_writes.push((slot, copied));
                        stats.absolute += 1;
                    } else if bind == STB_WEAK {
                        stats.unresolved += 1;
                    } else {
                        // Unlike JUMP_SLOT/GLOB_DAT, a COPY relocation populates
                        // data bytes in `<main>` and cannot be intercepted via an
                        // HLE GOT trampoline; fail strict closure so callers can
                        // fall back to HleGot while keeping main RELATIVE fixups.
                        anyhow::bail!(
                            "unresolved required symbol `{bare}` in `{module_name}` R_X86_64_COPY relocation (slot=0x{slot:X})"
                        );
                    }
                }
                R_X86_64_JUMP_SLOT | R_X86_64_GLOB_DAT | R_X86_64_64 => {
                    if r_type == R_X86_64_64 && r_sym == 0 {
                        writes.push((slot, effective_bias.wrapping_add(r_addend as u64)));
                        stats.absolute += 1;
                        continue;
                    }
                    let (name, defined_value, _sym_size, bind, _ty) = inspect_sym(r_sym)?;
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
    for (slot, val) in writes {
        state
            .write_ram_unwatched(slot, &val.to_le_bytes())
            .with_context(|| format!("write relocation slot 0x{slot:X} for `{module_name}`"))?;
    }
    for (slot, data) in copy_writes {
        if !data.is_empty() {
            state.write_ram_unwatched(slot, &data).with_context(|| {
                format!("write R_X86_64_COPY slot 0x{slot:X} for `{module_name}`")
            })?;
        }
    }
    Ok(stats)
}
