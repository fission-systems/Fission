//! ELF32 dynamic tables, symbols and 32-bit relocation application.
//!
//! ELF32 dynamic images (x86-32 and ARM32/Thumb) use the same DT_* model as
//! ELF64 but with 8-byte `Elf32_Dyn` entries, 16-byte `Elf32_Sym`, and `REL`
//! relocations whose addend is stored in the target word. The HLE GOT path
//! applies the main image's self-contained fixups (`RELATIVE`, `ABS32`, and
//! resolved `GLOB_DAT`/`JUMP_SLOT` symbols) and leaves runtime imports for
//! `LinuxEnv::patch_imports` to bind to HLE trampolines, mirroring the
//! existing x86-64/AArch64 paths.

use super::closure::MainOnlyFixups;
use super::elf_read::{le_u16, le_u32};

fn le_i32(data: &[u8], offset: usize) -> Option<i32> {
    le_u32(data, offset).map(|value| value as i32)
}
use super::options::{PT_DYNAMIC, PT_LOAD};
use super::prepare::{
    DF_1_NOW, DF_BIND_NOW, DT_FLAGS, DT_FLAGS_1, DT_NEEDED, DT_NULL, DT_STRSZ, DT_STRTAB,
    SHN_UNDEF, STB_GLOBAL, STB_WEAK, STT_FUNC, STT_OBJECT,
};
use super::reloc::{
    DT_GNU_HASH, DT_HASH, DT_JMPREL, DT_PLTREL, DT_PLTRELSZ, DT_REL, DT_RELA, DT_RELAENT,
    DT_RELASZ, DT_RELSZ, DT_SYMENT, DT_SYMTAB, ET_DYN, RelaApplyStats, SHN_ABS,
};
use crate::pcode::state::MachineState;
use anyhow::{Context, Result};
use fission_loader::loader::LoadedBinary;

pub(super) const EM_386: u16 = 3;
pub(super) const EM_ARM: u16 = 40;

const DT_RELENT: i64 = 19;
const DT_SONAME: i64 = 14;
const STT_GNU_IFUNC: u8 = 10;
const STV_DEFAULT: u8 = 0;
const STV_PROTECTED: u8 = 3;
const SHT_DYNSYM: u32 = 11;

const R_386_NONE: u32 = 0;
const R_386_32: u32 = 1;
const R_386_PC32: u32 = 2;
const R_386_GLOB_DAT: u32 = 6;
const R_386_JMP_SLOT: u32 = 7;
const R_386_RELATIVE: u32 = 8;

const R_ARM_NONE: u32 = 0;
const R_ARM_ABS32: u32 = 2;
const R_ARM_GLOB_DAT: u32 = 21;
const R_ARM_JUMP_SLOT: u32 = 22;
const R_ARM_RELATIVE: u32 = 23;

#[derive(Clone, Debug, Default)]
pub(super) struct Elf32DynamicTables {
    pub(super) rel_ranges: Vec<(usize, usize)>,
    pub(super) rela_ranges: Vec<(usize, usize)>,
    pub(super) symtab_offset: Option<usize>,
    pub(super) strtab: Option<(usize, usize)>,
    pub(super) sym_entry_size: usize,
    pub(super) symbol_count: Option<usize>,
}

fn check_elf32_le(data: &[u8]) -> Result<()> {
    if data.len() < 52 || data[0..4] != [0x7f, b'E', b'L', b'F'] {
        anyhow::bail!("input is not an ELF32 image");
    }
    if data[4] != 1 || data[5] != 1 {
        anyhow::bail!("ELF32 dynamic path supports little-endian images only");
    }
    Ok(())
}

pub(super) fn elf32_machine(data: &[u8]) -> Result<u16> {
    check_elf32_le(data)?;
    Ok(le_u16(data, 18).context("truncated ELF header")?)
}

struct ProgramHeader32 {
    p_type: u32,
    p_offset: u32,
    p_vaddr: u32,
    p_filesz: u32,
}

fn program_headers(data: &[u8]) -> Result<Vec<ProgramHeader32>> {
    check_elf32_le(data)?;
    let phoff = le_u32(data, 28).context("truncated ELF header")? as usize;
    let phentsize = usize::from(le_u16(data, 42).context("truncated ELF header")?);
    let phnum = usize::from(le_u16(data, 44).context("truncated ELF header")?);
    if phnum == 0 {
        return Ok(Vec::new());
    }
    if phentsize < 32 {
        anyhow::bail!("invalid ELF32 program-header size {phentsize}");
    }
    let mut out = Vec::with_capacity(phnum);
    for index in 0..phnum {
        let off = phoff
            .checked_add(
                index
                    .checked_mul(phentsize)
                    .context("program-header offset overflow")?,
            )
            .context("program-header offset overflow")?;
        let end = off
            .checked_add(32)
            .context("program-header bounds overflow")?;
        let ph = data
            .get(off..end)
            .context("truncated ELF32 program header")?;
        out.push(ProgramHeader32 {
            p_type: le_u32(ph, 0).context("truncated ELF32 program header")?,
            p_offset: le_u32(ph, 4).context("truncated ELF32 program header")?,
            p_vaddr: le_u32(ph, 8).context("truncated ELF32 program header")?,
            p_filesz: le_u32(ph, 16).context("truncated ELF32 program header")?,
        });
    }
    Ok(out)
}

fn dynamic_bytes(data: &[u8]) -> Result<(usize, usize)> {
    let headers = program_headers(data)?;
    let mut range = None;
    for ph in headers {
        if ph.p_type == PT_DYNAMIC {
            let file_offset =
                usize::try_from(ph.p_offset).context("PT_DYNAMIC offset too large")?;
            let file_size = usize::try_from(ph.p_filesz).context("PT_DYNAMIC size too large")?;
            if range.replace((file_offset, file_size)).is_some() {
                anyhow::bail!("ELF32 contains multiple PT_DYNAMIC segments");
            }
        }
    }
    let (offset, size) = range.context("dynamic ELF32 has no PT_DYNAMIC segment")?;
    if size % 8 != 0 {
        anyhow::bail!("PT_DYNAMIC size is not a multiple of Elf32_Dyn");
    }
    let end = offset
        .checked_add(size)
        .context("PT_DYNAMIC range overflow")?;
    if end > data.len() {
        anyhow::bail!("PT_DYNAMIC range extends past end of ELF32 file");
    }
    Ok((offset, size))
}

fn dynamic_tags(data: &[u8]) -> Result<Vec<(i64, u64)>> {
    let (offset, size) = dynamic_bytes(data)?;
    let bytes = &data[offset..offset + size];
    let mut tags = Vec::new();
    let mut terminated = false;
    for entry in bytes.chunks_exact(8) {
        let tag = i64::from(le_i32(entry, 0).context("truncated Elf32_Dyn tag")?);
        let val = u64::from(le_u32(entry, 4).context("truncated Elf32_Dyn value")?);
        if tag == DT_NULL {
            terminated = true;
            break;
        }
        tags.push((tag, val));
    }
    if !terminated {
        anyhow::bail!("PT_DYNAMIC has no DT_NULL terminator");
    }
    Ok(tags)
}

fn vaddr_to_offset(data: &[u8], address: u64, size: u64) -> Result<usize> {
    let requested_end = address
        .checked_add(size)
        .context("ELF32 virtual range overflow")?;
    for ph in program_headers(data)? {
        if ph.p_type != PT_LOAD {
            continue;
        }
        let vaddr = u64::from(ph.p_vaddr);
        let filesz = u64::from(ph.p_filesz);
        let segment_end = vaddr
            .checked_add(filesz)
            .context("PT_LOAD virtual range overflow")?;
        if address < vaddr || requested_end > segment_end {
            continue;
        }
        let file_offset = u64::from(ph.p_offset)
            .checked_add(address - vaddr)
            .context("PT_LOAD file offset overflow")?;
        let offset = usize::try_from(file_offset).context("PT_LOAD file offset too large")?;
        let len = usize::try_from(size).context("ELF32 virtual range too large")?;
        let end = offset.checked_add(len).context("ELF32 range overflow")?;
        if end > data.len() {
            anyhow::bail!("ELF32 virtual range extends past end of file");
        }
        return Ok(offset);
    }
    anyhow::bail!(
        "ELF32 virtual address range 0x{address:X}..0x{requested_end:X} is not file-backed"
    )
}

fn tag_value(tags: &[(i64, u64)], tag: i64) -> Option<u64> {
    tags.iter()
        .find(|(candidate, _)| *candidate == tag)
        .map(|(_, value)| *value)
}

fn unique_tag(tags: &[(i64, u64)], tag: i64) -> Result<Option<u64>> {
    let mut seen: Option<u64> = None;
    for &(candidate, value) in tags {
        if candidate != tag {
            continue;
        }
        if let Some(old) = seen
            && old != value
        {
            anyhow::bail!("ELF32 has conflicting dynamic tag values for {tag}");
        }
        seen = Some(value);
    }
    Ok(seen)
}

pub(super) fn elf32_dynamic_tables(data: &[u8]) -> Result<Elf32DynamicTables> {
    check_elf32_le(data)?;
    let tags = dynamic_tags(data)?;

    let mut rel_ranges = Vec::new();
    let mut rela_ranges = Vec::new();

    let relsz = unique_tag(&tags, DT_RELSZ)?.unwrap_or(0);
    if relsz > 0 {
        let rel_addr = unique_tag(&tags, DT_REL)?.context("DT_RELSZ is present without DT_REL")?;
        let relent = unique_tag(&tags, DT_RELENT)?.unwrap_or(8);
        if relent != 8 || relsz % 8 != 0 {
            anyhow::bail!("unsupported ELF32 DT_REL entry size {relent}");
        }
        rel_ranges.push((
            vaddr_to_offset(data, rel_addr, relsz)?,
            usize::try_from(relsz).context("DT_RELSZ too large")?,
        ));
    }

    let relasz = unique_tag(&tags, DT_RELASZ)?.unwrap_or(0);
    if relasz > 0 {
        let rela_addr =
            unique_tag(&tags, DT_RELA)?.context("DT_RELASZ is present without DT_RELA")?;
        let relaent = unique_tag(&tags, DT_RELAENT)?.unwrap_or(12);
        if relaent != 12 || relasz % 12 != 0 {
            anyhow::bail!("unsupported ELF32 DT_RELA entry size {relaent}");
        }
        rela_ranges.push((
            vaddr_to_offset(data, rela_addr, relasz)?,
            usize::try_from(relasz).context("DT_RELASZ too large")?,
        ));
    }

    let plt_size = unique_tag(&tags, DT_PLTRELSZ)?.unwrap_or(0);
    if plt_size > 0 {
        let plt_addr =
            unique_tag(&tags, DT_JMPREL)?.context("DT_PLTRELSZ is present without DT_JMPREL")?;
        match unique_tag(&tags, DT_PLTREL)? {
            Some(value) if value == DT_REL as u64 => {
                if plt_size % 8 != 0 {
                    anyhow::bail!("ELF32 PLT REL size is not a multiple of 8");
                }
                rel_ranges.push((
                    vaddr_to_offset(data, plt_addr, plt_size)?,
                    usize::try_from(plt_size).context("DT_PLTRELSZ too large")?,
                ));
            }
            Some(value) if value == DT_RELA as u64 => {
                if plt_size % 12 != 0 {
                    anyhow::bail!("ELF32 PLT RELA size is not a multiple of 12");
                }
                rela_ranges.push((
                    vaddr_to_offset(data, plt_addr, plt_size)?,
                    usize::try_from(plt_size).context("DT_PLTRELSZ too large")?,
                ));
            }
            other => anyhow::bail!("unsupported ELF32 DT_PLTREL value {other:?}"),
        }
    }

    rel_ranges.sort_unstable();
    rel_ranges.dedup();
    rela_ranges.sort_unstable();
    rela_ranges.dedup();
    for pairs in [&rel_ranges, &rela_ranges] {
        for pair in pairs.windows(2) {
            let left_end = pair[0]
                .0
                .checked_add(pair[0].1)
                .context("ELF32 relocation range overflow")?;
            if left_end > pair[1].0 {
                anyhow::bail!("ELF32 dynamic relocation ranges overlap");
            }
        }
    }

    let syment = unique_tag(&tags, DT_SYMENT)?.unwrap_or(16);
    if syment != 16 {
        anyhow::bail!("unsupported ELF32 dynamic symbol size {syment}");
    }
    let sym_entry_size = usize::try_from(syment).context("DT_SYMENT too large")?;
    let symtab_offset = unique_tag(&tags, DT_SYMTAB)?
        .map(|addr| vaddr_to_offset(data, addr, 16))
        .transpose()?;
    let strtab = match (unique_tag(&tags, DT_STRTAB)?, unique_tag(&tags, DT_STRSZ)?) {
        (Some(addr), Some(size)) => Some((
            vaddr_to_offset(data, addr, size)?,
            usize::try_from(size).context("DT_STRSZ too large")?,
        )),
        (None, None) => None,
        _ => anyhow::bail!("incomplete ELF32 dynamic string-table metadata"),
    };

    let mut symbol_count = None;
    if let Some(hash_addr) = unique_tag(&tags, DT_HASH)? {
        if let Ok(hash_off) = vaddr_to_offset(data, hash_addr, 8) {
            symbol_count = le_u32(data, hash_off + 4).map(|n| n as usize);
        }
    }
    if symbol_count.is_none() {
        if let Some(gnu_hash_addr) = unique_tag(&tags, DT_GNU_HASH)? {
            if let Ok(gnu_hash_off) = vaddr_to_offset(data, gnu_hash_addr, 16)
                && let (Some(nbuckets), Some(symoffset), Some(bloom_size)) = (
                    le_u32(data, gnu_hash_off).map(|v| v as usize),
                    le_u32(data, gnu_hash_off + 4).map(|v| v as usize),
                    le_u32(data, gnu_hash_off + 8).map(|v| v as usize),
                )
            {
                let buckets_off = bloom_size
                    .checked_mul(4)
                    .and_then(|bs| gnu_hash_off.checked_add(16)?.checked_add(bs));
                let chains_off = buckets_off
                    .and_then(|off| nbuckets.checked_mul(4).and_then(|nb| off.checked_add(nb)));
                if let (Some(buckets_off), Some(chains_off)) = (buckets_off, chains_off)
                    && nbuckets > 0
                    && buckets_off
                        .checked_add(nbuckets * 4)
                        .is_some_and(|end| end <= data.len())
                {
                    let mut max_bucket = 0usize;
                    for b in 0..nbuckets {
                        let Some(value) = le_u32(data, buckets_off + b * 4).map(|v| v as usize)
                        else {
                            break;
                        };
                        max_bucket = max_bucket.max(value);
                    }
                    if max_bucket >= symoffset {
                        let mut chain_idx = max_bucket - symoffset;
                        while let Some(hash_val) = chain_idx
                            .checked_mul(4)
                            .and_then(|n| chains_off.checked_add(n))
                            .and_then(|off| le_u32(data, off))
                        {
                            chain_idx += 1;
                            if hash_val & 1 != 0 {
                                break;
                            }
                        }
                        symbol_count = Some(symoffset.saturating_add(chain_idx));
                    }
                    // When every bucket is 0 the table is empty, so
                    // `symoffset` is only a lower bound; fall through to the
                    // `.dynsym`/`.dynstr` span below.
                }
            }
        }
    }
    if symbol_count.is_none()
        && let (Some(sym_off), Some((str_off, _))) = (symtab_offset, strtab)
        && str_off > sym_off
    {
        symbol_count = Some((str_off - sym_off) / sym_entry_size);
    }

    Ok(Elf32DynamicTables {
        rel_ranges,
        rela_ranges,
        symtab_offset,
        strtab,
        sym_entry_size,
        symbol_count,
    })
}

fn dynamic_symbol(
    data: &[u8],
    tables: &Elf32DynamicTables,
    index: usize,
    load_bias: u64,
) -> Result<(String, Option<u64>, u8)> {
    if index == 0 {
        return Ok((String::new(), Some(0), 0));
    }
    let symtab = tables
        .symtab_offset
        .context("ELF32 dynamic relocation references a symbol but DT_SYMTAB is absent")?;
    let entry_offset = index
        .checked_mul(tables.sym_entry_size)
        .and_then(|delta| symtab.checked_add(delta))
        .context("ELF32 dynamic symbol offset overflow")?;
    let entry = data
        .get(entry_offset..entry_offset + 16)
        .context("ELF32 dynamic symbol entry outside ELF file")?;
    let name_offset = le_u32(entry, 0).context("truncated ELF32 dynamic symbol name")? as usize;
    let value = u64::from(le_u32(entry, 4).context("truncated ELF32 dynamic symbol value")?);
    let info = entry[12];
    let section_index = le_u16(entry, 14).context("truncated ELF32 dynamic symbol shndx")?;
    let strtab = tables
        .strtab
        .context("ELF32 dynamic relocation references a symbol but DT_STRTAB is absent")?;
    if name_offset >= strtab.1 {
        anyhow::bail!("ELF32 dynamic symbol name offset is outside DT_STRTAB");
    }
    let name_start = strtab
        .0
        .checked_add(name_offset)
        .context("ELF32 dynamic symbol name offset overflow")?;
    let name_limit = strtab
        .0
        .checked_add(strtab.1)
        .context("ELF32 dynamic string-table range overflow")?;
    let name_bytes = data
        .get(name_start..name_limit)
        .context("ELF32 dynamic string table is outside ELF file")?;
    let name_end = name_bytes
        .iter()
        .position(|&byte| byte == 0)
        .context("unterminated ELF32 dynamic symbol name")?;
    let name = String::from_utf8_lossy(&name_bytes[..name_end]).into_owned();
    let defined = if section_index == SHN_UNDEF {
        None
    } else if section_index == SHN_ABS {
        Some(value)
    } else {
        Some(load_bias.wrapping_add(value) & 0xffff_ffff)
    };
    Ok((name, defined, info >> 4))
}

pub(super) fn collect_global_symbols_elf32(
    data: &[u8],
    load_bias: u64,
) -> std::collections::HashMap<String, u64> {
    collect_module_exports_elf32(data, load_bias, "<main>", false)
        .unwrap_or_default()
        .into_iter()
        .map(|(name, value, _)| (name, value))
        .collect()
}

fn collect_module_exports_elf32(
    data: &[u8],
    load_bias: u64,
    module: &str,
    strict_ifunc: bool,
) -> Result<Vec<(String, u64, u8)>> {
    let mut exports = Vec::new();
    let mut seen = std::collections::HashSet::new();
    if data.len() < 52 || data[0..4] != [0x7f, b'E', b'L', b'F'] || data[4] != 1 || data[5] != 1 {
        return Ok(exports);
    }
    let shoff = u32::from_le_bytes(data[32..36].try_into().ok().unwrap_or_default()) as usize;
    let shentsize = u16::from_le_bytes(data[46..48].try_into().ok().unwrap_or_default()) as usize;
    let shnum = u16::from_le_bytes(data[48..50].try_into().ok().unwrap_or_default()) as usize;
    if shentsize >= 40 && shoff != 0 {
        let section = |index: usize| -> Option<&[u8]> {
            let off = shoff.checked_add(index.checked_mul(shentsize)?)?;
            data.get(off..off.checked_add(40)?)
        };
        for si in 0..shnum {
            let Some(header) = section(si) else { break };
            if le_u32(header, 4) != Some(SHT_DYNSYM) {
                continue;
            }
            let (Some(sym_off), Some(sym_size)) = (
                le_u32(header, 16).map(|v| v as usize),
                le_u32(header, 20).map(|v| v as usize),
            ) else {
                continue;
            };
            let entsz = le_u32(header, 36).unwrap_or(0) as usize;
            let entsz = if entsz > 0 { entsz } else { 16 };
            let str_link = le_u32(header, 24).unwrap_or(0) as usize;
            let Some(strings) = section(str_link) else {
                continue;
            };
            let (Some(str_off), Some(str_size)) = (
                le_u32(strings, 16).map(|v| v as usize),
                le_u32(strings, 20).map(|v| v as usize),
            ) else {
                continue;
            };
            let count = sym_size / entsz;
            for index in 0..count {
                let Some(off) = index
                    .checked_mul(entsz)
                    .and_then(|delta| sym_off.checked_add(delta))
                else {
                    break;
                };
                if off.checked_add(16).is_none_or(|end| end > data.len()) {
                    break;
                }
                let sym = &data[off..off + 16];
                let st_name = le_u32(sym, 0).unwrap_or(0) as usize;
                let st_value = u64::from(le_u32(sym, 4).unwrap_or(0));
                let st_info = sym[12];
                let st_other = sym[13];
                let st_shndx = le_u16(sym, 14).unwrap_or(0);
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
                    .and_then(|off| data.get(off..str_off + str_size))
                    .and_then(|bytes| {
                        let end = bytes.iter().position(|&b| b == 0)?;
                        Some(String::from_utf8_lossy(&bytes[..end]).into_owned())
                    })
                    .filter(|name| !name.is_empty())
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
                    exports.push((name, st_value.saturating_add(load_bias) & 0xffff_ffff, bind));
                }
            }
        }
    }
    if exports.is_empty()
        && let Ok(tables) = elf32_dynamic_tables(data)
        && let (Some(sym_off), Some(strtab)) = (tables.symtab_offset, tables.strtab)
    {
        let count = tables.symbol_count.unwrap_or(0);
        for index in 1..count {
            let Ok((name, defined, bind)) = dynamic_symbol(data, &tables, index, load_bias) else {
                break;
            };
            let Some(value) = defined else { continue };
            if value == 0 || name.is_empty() || (bind != STB_GLOBAL && bind != STB_WEAK) {
                continue;
            }
            // The dynamic path has no symbol-type filter here; skip names that
            // are only present as undefined imports.
            if seen.insert(name.clone()) {
                exports.push((name, value, bind));
            }
        }
        let _ = (sym_off, strtab);
    }
    Ok(exports)
}

pub(super) fn parse_dynamic_deps_and_soname_elf32(
    data: &[u8],
) -> (Vec<String>, Option<String>, bool) {
    let mut needed = Vec::new();
    let mut soname = None;
    let Ok(tags) = dynamic_tags(data) else {
        return (needed, soname, false);
    };
    let strtab_off = tag_value(&tags, DT_STRTAB).and_then(|va| vaddr_to_offset(data, va, 1).ok());
    let strsz = tag_value(&tags, DT_STRSZ).unwrap_or(0);
    let read_str = |val: u64| -> Option<String> {
        let soff = strtab_off?;
        if strsz == 0 {
            return None;
        }
        let off = soff.checked_add(usize::try_from(val).ok()?)?;
        let tail = data.get(off..)?;
        let len = tail.iter().position(|&b| b == 0)?;
        Some(String::from_utf8_lossy(&tail[..len]).into_owned()).filter(|s| !s.is_empty())
    };
    let mut bind_now = false;
    for &(tag, val) in &tags {
        if tag == DT_FLAGS && (val & DF_BIND_NOW) != 0 {
            bind_now = true;
        }
        if tag == DT_FLAGS_1 && (val & DF_1_NOW) != 0 {
            bind_now = true;
        }
        if tag == DT_NEEDED
            && let Some(name) = read_str(val)
        {
            needed.push(name);
        }
        if tag == DT_SONAME && soname.is_none() {
            soname = read_str(val);
        }
    }
    let _ = bind_now;
    (needed, soname, true)
}

fn write_u32(state: &mut MachineState, slot: u64, value: u64) -> Result<()> {
    state
        .write_space(state.ram_space(), slot, &(value as u32).to_le_bytes())
        .with_context(|| format!("write ELF32 relocation slot 0x{slot:X}"))
}

fn read_u32(state: &mut MachineState, slot: u64) -> Result<u32> {
    let bytes = state
        .read_space(state.ram_space(), slot, 4)
        .with_context(|| format!("read ELF32 relocation slot 0x{slot:X}"))?;
    let bytes: [u8; 4] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| anyhow::anyhow!("short ELF32 relocation slot 0x{slot:X}"))?;
    Ok(u32::from_le_bytes(bytes))
}

/// Apply the ELF32 dynamic relocation subset used by the HLE GOT path.
///
/// Returns counts like [`apply_rela_x86_64`]; unresolved `GLOB_DAT`/`JUMP_SLOT`
/// imports are left in place for `LinuxEnv::patch_imports`.
pub fn apply_relocations_elf32(
    state: &mut MachineState,
    elf_bytes: &[u8],
    load_bias: u64,
    mut resolve: impl FnMut(&str) -> Option<u64>,
) -> Result<RelaApplyStats> {
    let machine = elf32_machine(elf_bytes)?;
    if machine != EM_386 && machine != EM_ARM {
        anyhow::bail!(
            "apply_relocations_elf32: e_machine={machine}, expected i386 ({EM_386}) or ARM ({EM_ARM})"
        );
    }
    let e_type = le_u16(elf_bytes, 16).context("truncated ELF header")?;
    let effective_bias = if e_type == ET_DYN {
        load_bias & 0xffff_ffff
    } else {
        0
    };
    let tables = elf32_dynamic_tables(elf_bytes)?;
    let mut stats = RelaApplyStats::default();

    let mut apply_one = |state: &mut MachineState,
                         stats: &mut RelaApplyStats,
                         r_offset: u32,
                         r_info: u32,
                         explicit_addend: Option<i64>|
     -> Result<()> {
        let r_type = r_info & 0xff;
        let r_sym = (r_info >> 8) as usize;
        let slot = effective_bias.wrapping_add(u64::from(r_offset));
        let addend = match explicit_addend {
            Some(value) => u64::from(value as u32),
            None => {
                if r_type == 0 {
                    0
                } else {
                    u64::from(read_u32(state, slot)?)
                }
            }
        };
        let lookup_target = |resolve: &mut dyn FnMut(&str) -> Option<u64>| -> Result<Option<u64>> {
            let (name, defined, _bind) = dynamic_symbol(elf_bytes, &tables, r_sym, effective_bias)?;
            let bare = name.split('@').next().unwrap_or(&name);
            Ok(if !bare.is_empty() {
                resolve(bare).or(defined)
            } else {
                defined
            })
        };
        match (machine, r_type) {
            (EM_386, R_386_NONE) | (EM_ARM, R_ARM_NONE) => {}
            (EM_386, R_386_RELATIVE) | (EM_ARM, R_ARM_RELATIVE) => {
                write_u32(state, slot, effective_bias.wrapping_add(addend))?;
                stats.relative += 1;
            }
            (EM_386, R_386_32) | (EM_ARM, R_ARM_ABS32) => {
                let target = if r_sym == 0 {
                    Some(0)
                } else {
                    lookup_target(&mut resolve)?
                };
                if let Some(target) = target {
                    write_u32(state, slot, target.wrapping_add(addend))?;
                    stats.absolute += 1;
                } else {
                    stats.other += 1;
                }
            }
            (EM_386, R_386_PC32) => {
                let target = if r_sym == 0 {
                    Some(0)
                } else {
                    lookup_target(&mut resolve)?
                };
                if let Some(target) = target {
                    let place = slot.wrapping_add(effective_bias);
                    write_u32(state, slot, target.wrapping_add(addend).wrapping_sub(place))?;
                    stats.other += 1;
                } else {
                    stats.other += 1;
                }
            }
            (EM_386, R_386_GLOB_DAT)
            | (EM_ARM, R_ARM_GLOB_DAT)
            | (EM_386, R_386_JMP_SLOT)
            | (EM_ARM, R_ARM_JUMP_SLOT) => {
                let target = lookup_target(&mut resolve)?;
                if let Some(target) = target {
                    write_u32(state, slot, target)?;
                    if matches!(r_type, R_386_JMP_SLOT | R_ARM_JUMP_SLOT) {
                        stats.jump_slot += 1;
                    } else {
                        stats.glob_dat += 1;
                    }
                } else {
                    stats.unresolved += 1;
                }
            }
            _ => {
                stats.other += 1;
            }
        }
        Ok(())
    };

    for &(range_offset, range_size) in &tables.rel_ranges {
        let end = range_offset
            .checked_add(range_size)
            .context("ELF32 REL range overflow")?;
        let bytes = elf_bytes
            .get(range_offset..end)
            .context("ELF32 REL range is outside the ELF file")?;
        for relocation in bytes.chunks_exact(8) {
            let r_offset = le_u32(relocation, 0).context("truncated ELF32 REL")?;
            let r_info = le_u32(relocation, 4).context("truncated ELF32 REL")?;
            apply_one(state, &mut stats, r_offset, r_info, None)?;
        }
    }
    for &(range_offset, range_size) in &tables.rela_ranges {
        let end = range_offset
            .checked_add(range_size)
            .context("ELF32 RELA range overflow")?;
        let bytes = elf_bytes
            .get(range_offset..end)
            .context("ELF32 RELA range is outside the ELF file")?;
        for relocation in bytes.chunks_exact(12) {
            let r_offset = le_u32(relocation, 0).context("truncated ELF32 RELA")?;
            let r_info = le_u32(relocation, 4).context("truncated ELF32 RELA")?;
            let r_addend = le_i32(relocation, 8).context("truncated ELF32 RELA")?;
            apply_one(
                state,
                &mut stats,
                r_offset,
                r_info,
                Some(i64::from(r_addend)),
            )?;
        }
    }
    tracing::info!(
        "ELF32 apply_relocations: relative={} absolute={} jump_slot={} glob_dat={} unresolved={} other={}",
        stats.relative,
        stats.absolute,
        stats.jump_slot,
        stats.glob_dat,
        stats.unresolved,
        stats.other
    );
    Ok(stats)
}

pub(super) fn apply_main_fixups_elf32(
    state: &mut MachineState,
    binary: &LoadedBinary,
) -> Result<(MainOnlyFixups, RelaApplyStats)> {
    let main_data = binary.inner().data.as_slice();
    let e_type = le_u16(main_data, 16).context("truncated ELF header")?;
    let main_bias = if e_type == ET_DYN {
        binary
            .inner()
            .image_base
            .wrapping_add(crate::os::linux::image_info::elf_load_bias(
                binary.inner(),
                state.pie_placement,
            ))
            & 0xffff_ffff
    } else {
        0
    };
    let (needed, _, bind_now) = parse_dynamic_deps_and_soname_elf32(main_data);
    let globals = collect_global_symbols_elf32(main_data, main_bias);
    let mut hle_modeled_libs = Vec::new();
    for soname in needed {
        if super::closure::is_hle_modeled_runtime_soname(&soname)
            && !hle_modeled_libs.contains(&soname)
        {
            hle_modeled_libs.push(soname);
        }
    }
    let eager = bind_now && !super::options::lazy_bind_enabled();
    let mut staged = state.clone();
    let stats = apply_relocations_elf32(&mut staged, main_data, main_bias, |name| {
        if eager {
            globals.get(name).copied()
        } else {
            None
        }
    })
    .context("apply ELF32 main-image relocations")?;
    *state = staged;
    Ok((
        MainOnlyFixups {
            globals,
            hle_modeled_libs,
        },
        stats,
    ))
}
