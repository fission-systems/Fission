//! ELF64 dynamic tables and atomic HLE relocation application (AArch64, RISC-V, LoongArch).

use super::elf_read::{Elf, le_i64, le_u16, le_u32, le_u64};
use super::options::{EM_AARCH64, EM_LOONGARCH, EM_RISCV, PT_DYNAMIC, PT_LOAD};
use super::prepare::{DT_NULL, DT_STRSZ, DT_STRTAB, elf64_machine};
use super::reloc::{
    DT_GNU_HASH, DT_HASH, DT_JMPREL, DT_PLTREL, DT_PLTRELSZ, DT_REL, DT_RELA, DT_RELAENT,
    DT_RELASZ, DT_RELSZ, DT_SYMENT, DT_SYMTAB, R_AARCH64_ABS64, R_AARCH64_GLOB_DAT,
    R_AARCH64_JUMP_SLOT, R_AARCH64_RELATIVE, R_LARCH_64, R_LARCH_JUMP_SLOT, R_LARCH_RELATIVE,
    R_RISCV_64, R_RISCV_JUMP_SLOT, R_RISCV_RELATIVE, RelaApplyStats, SHN_ABS,
};
use crate::pcode::state::MachineState;
use anyhow::{Context, Result};

#[derive(Clone, Debug, Default)]
pub(crate) struct Elf64DynamicTables {
    pub(crate) rela_ranges: Vec<(usize, usize)>,
    pub(crate) symtab_offset: Option<usize>,
    pub(crate) strtab: Option<(usize, usize)>,
    pub(crate) sym_entry_size: usize,
    pub(crate) symbol_count: Option<usize>,
}

pub(crate) type Aarch64DynamicTables = Elf64DynamicTables;

#[cfg(test)]
pub(super) fn aarch64_dynamic_tables(data: &[u8]) -> Result<Aarch64DynamicTables> {
    elf64_dynamic_tables(data)
}

struct Elf64HleRelocSpec {
    label: &'static str,
    machine: u16,
    none: u32,
    relative: u32,
    abs64: u32,
    glob_dat: Option<u32>,
    jump_slot: u32,
}

const AARCH64_HLE_RELOCS: Elf64HleRelocSpec = Elf64HleRelocSpec {
    label: "AArch64",
    machine: EM_AARCH64,
    none: 0,
    relative: R_AARCH64_RELATIVE,
    abs64: R_AARCH64_ABS64,
    glob_dat: Some(R_AARCH64_GLOB_DAT),
    jump_slot: R_AARCH64_JUMP_SLOT,
};

const RISCV64_HLE_RELOCS: Elf64HleRelocSpec = Elf64HleRelocSpec {
    label: "RISC-V64",
    machine: EM_RISCV,
    none: 0,
    relative: R_RISCV_RELATIVE,
    abs64: R_RISCV_64,
    glob_dat: None,
    jump_slot: R_RISCV_JUMP_SLOT,
};

const LOONGARCH64_HLE_RELOCS: Elf64HleRelocSpec = Elf64HleRelocSpec {
    label: "LoongArch64",
    machine: EM_LOONGARCH,
    none: 0,
    relative: R_LARCH_RELATIVE,
    abs64: R_LARCH_64,
    glob_dat: None,
    jump_slot: R_LARCH_JUMP_SLOT,
};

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
    resolve: impl FnMut(&str) -> Option<u64>,
) -> Result<RelaApplyStats> {
    apply_rela_elf64_hle(state, elf_bytes, load_bias, &AARCH64_HLE_RELOCS, resolve)
}

/// Apply the RISC-V 64 dynamic relocation subset supported by the Linux HLE path.
pub fn apply_rela_riscv64(
    state: &mut MachineState,
    elf_bytes: &[u8],
    load_bias: u64,
    resolve: impl FnMut(&str) -> Option<u64>,
) -> Result<RelaApplyStats> {
    apply_rela_elf64_hle(state, elf_bytes, load_bias, &RISCV64_HLE_RELOCS, resolve)
}

/// Apply the LoongArch 64 dynamic relocation subset supported by the Linux HLE path.
pub fn apply_rela_loongarch64(
    state: &mut MachineState,
    elf_bytes: &[u8],
    load_bias: u64,
    resolve: impl FnMut(&str) -> Option<u64>,
) -> Result<RelaApplyStats> {
    apply_rela_elf64_hle(
        state,
        elf_bytes,
        load_bias,
        &LOONGARCH64_HLE_RELOCS,
        resolve,
    )
}

fn apply_rela_elf64_hle(
    state: &mut MachineState,
    elf_bytes: &[u8],
    load_bias: u64,
    spec: &Elf64HleRelocSpec,
    mut resolve: impl FnMut(&str) -> Option<u64>,
) -> Result<RelaApplyStats> {
    let label = spec.label;
    let machine = elf64_machine(elf_bytes)?;
    if machine != spec.machine {
        anyhow::bail!(
            "apply_rela_{label}: e_machine={machine}, expected {}",
            spec.machine
        );
    }
    let tables = elf64_dynamic_tables(elf_bytes)?;
    let mut stats = RelaApplyStats::default();
    let mut writes = Vec::new();

    for &(range_offset, range_size) in &tables.rela_ranges {
        let end = range_offset
            .checked_add(range_size)
            .with_context(|| format!("{label} RELA range overflow"))?;
        let bytes = elf_bytes
            .get(range_offset..end)
            .with_context(|| format!("{label} RELA range is outside the ELF file"))?;
        for relocation in bytes.chunks_exact(24) {
            let r_offset =
                le_u64(relocation, 0).with_context(|| format!("truncated {label} relocation"))?;
            let r_info =
                le_u64(relocation, 8).with_context(|| format!("truncated {label} relocation"))?;
            let r_addend =
                le_i64(relocation, 16).with_context(|| format!("truncated {label} relocation"))?;
            let r_type = (r_info & 0xffff_ffff) as u32;
            let r_sym = (r_info >> 32) as usize;

            if r_type == spec.none {
                continue;
            }
            let slot = r_offset
                .checked_add(load_bias)
                .with_context(|| format!("{label} relocation target address overflow"))?;
            if r_type == spec.relative {
                if r_sym != 0 {
                    anyhow::bail!(
                        "invalid {label} RELATIVE relocation at 0x{r_offset:X}: symbol index is {r_sym}"
                    );
                }
                writes.push((slot, load_bias.wrapping_add(r_addend as u64)));
                stats.relative += 1;
            } else if r_type == spec.abs64
                || spec.glob_dat == Some(r_type)
                || r_type == spec.jump_slot
            {
                let (name, defined_value) =
                    aarch64_dynamic_symbol(elf_bytes, &tables, r_sym, load_bias)?;
                let target = if !name.is_empty() {
                    resolve(&name).or(defined_value)
                } else {
                    defined_value
                };
                if let Some(target) = target {
                    writes.push((slot, target.wrapping_add(r_addend as u64)));
                    if r_type == spec.abs64 {
                        stats.absolute += 1;
                    } else if spec.glob_dat == Some(r_type) {
                        stats.glob_dat += 1;
                    } else {
                        stats.jump_slot += 1;
                    }
                } else if r_type == spec.jump_slot || spec.glob_dat == Some(r_type) {
                    if name.is_empty() {
                        anyhow::bail!(
                            "{label} relocation type {r_type} at 0x{r_offset:X} has no symbol name"
                        );
                    }
                    if r_addend != 0 {
                        anyhow::bail!(
                            "unresolved {label} import `{name}` at 0x{r_offset:X} has unsupported addend {r_addend}"
                        );
                    }
                    // LinuxEnv patches these imported slots to its HLE
                    // trampolines after the image and architecture exist.
                    stats.unresolved += 1;
                } else {
                    anyhow::bail!("unresolved {label} ABS64 symbol `{name}` at 0x{r_offset:X}");
                }
            } else {
                anyhow::bail!(
                    "unsupported {label} ELF relocation type {other} at 0x{r_offset:X}",
                    other = r_type
                );
            }
        }
    }

    // Commit only after every record is valid and every target write succeeds.
    let mut staged = state.clone();
    for (slot, value) in writes {
        staged.write_ram_unwatched(slot, &value.to_le_bytes())?;
    }
    *state = staged;
    Ok(stats)
}

pub(super) fn elf64_dynamic_tables(data: &[u8]) -> Result<Elf64DynamicTables> {
    let elf = Elf(data);
    let phoff = elf.size(32).context("program-header offset too large")?;
    let phentsize = usize::from(elf.u16(54).context("truncated ELF program-header size")?);
    let phnum = usize::from(elf.u16(56).context("truncated ELF program-header count")?);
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
        let ph = elf.bytes(off, 56).context("truncated ELF program header")?;
        if le_u32(ph, 0) == Some(PT_DYNAMIC) {
            let file_offset = le_u64(ph, 8)
                .and_then(|v| usize::try_from(v).ok())
                .context("PT_DYNAMIC file offset too large")?;
            let file_size = le_u64(ph, 32)
                .and_then(|v| usize::try_from(v).ok())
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
        let tag = le_i64(entry, 0).context("truncated ELF64_Dyn tag")?;
        let value = le_u64(entry, 8).context("truncated ELF64_Dyn value")?;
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
            if let Some(nchain) = le_u32(data, hash_off + 4) {
                symbol_count = Some(nchain as usize);
            }
        }
    }
    if symbol_count.is_none() {
        if let Some(&gnu_hash_addr) = tags.get(&DT_GNU_HASH) {
            if let Ok(gnu_hash_off) = elf64_vaddr_to_offset(data, gnu_hash_addr, 16) {
                if let Some((nbuckets, symoffset, bloom_size)) = le_u32(data, gnu_hash_off)
                    .zip(le_u32(data, gnu_hash_off + 4))
                    .zip(le_u32(data, gnu_hash_off + 8))
                    .map(|((n, s), b)| (n as usize, s as usize, b as usize))
                {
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
                                    let Some(b_val) =
                                        le_u32(data, buckets_off + b * 4).map(|v| v as usize)
                                    else {
                                        break;
                                    };
                                    if b_val > max_bucket {
                                        max_bucket = b_val;
                                    }
                                }
                                if max_bucket >= symoffset {
                                    let mut chain_idx = max_bucket - symoffset;
                                    while let Some(hash_val) = chain_idx
                                        .checked_mul(4)
                                        .and_then(|n| chains_off.checked_add(n))
                                        .and_then(|off| le_u32(data, off))
                                    {
                                        chain_idx += 1;
                                        if (hash_val & 1) != 0 {
                                            break;
                                        }
                                    }
                                    symbol_count = Some(symoffset.saturating_add(chain_idx));
                                }
                                // When every bucket is 0 the table is empty, so
                                // `symoffset` is only a lower bound; fall through
                                // to the `.dynsym`/`.dynstr` span below.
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
    let elf = Elf(data);
    let phoff = elf.size(32).context("program-header offset too large")?;
    let phentsize = usize::from(elf.u16(54).context("truncated ELF program-header size")?);
    let phnum = usize::from(elf.u16(56).context("truncated ELF program-header count")?);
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
        let ph = elf.bytes(off, 56).context("truncated ELF program header")?;
        if le_u32(ph, 0) != Some(PT_LOAD) {
            continue;
        }
        let file_offset = le_u64(ph, 8).context("truncated PT_LOAD offset")?;
        let vaddr = le_u64(ph, 16).context("truncated PT_LOAD vaddr")?;
        let filesz = le_u64(ph, 32).context("truncated PT_LOAD filesz")?;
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

pub(super) fn elf64_dynamic_symbol(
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
    let name_offset = le_u32(entry, 0).context("truncated dynamic symbol name")? as usize;
    let section_index = le_u16(entry, 6).context("truncated dynamic symbol shndx")?;
    let value = le_u64(entry, 8).context("truncated dynamic symbol value")?;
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

pub(super) fn symtab_strtab(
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
    let field = |header: &[u8], at: usize| le_u64(header, at).and_then(|v| usize::try_from(v).ok());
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
    let Some(str_link) = le_u32(header, 40).map(|v| v as usize) else {
        return (symtab, None);
    };
    if str_link >= shnum {
        return (symtab, None);
    }
    let strtab =
        section(str_link).and_then(|strings| Some((field(strings, 24)?, field(strings, 32)?)));
    (symtab, strtab)
}

pub(super) fn sym_name(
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
