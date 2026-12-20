//! Bounds-checked ELF reader, dynamic dependency/soname parsing and symbol export collection.

use super::elf_tables::elf64_dynamic_tables;
use super::options::{PT_DYNAMIC, PT_LOAD};
use super::prepare::{
    DF_1_NOW, DF_BIND_NOW, DT_FLAGS, DT_FLAGS_1, DT_NEEDED, DT_NULL, DT_STRSZ, DT_STRTAB,
    SHN_UNDEF, STB_GLOBAL, STB_WEAK, STT_FUNC, STT_OBJECT,
};
use anyhow::Result;

/// Bounds-checked little-endian reads of an ELF file's bytes.
///
/// Every offset, size, count and index in a dynamic image comes from the
/// file, and the readers below used them in plain arithmetic -- `shoff + i *
/// shentsize`, `str_off + st_name` -- so a file that names an offset near the
/// top of the address range was an overflow panic in a checked build and a
/// wrapped, wrong offset in an unchecked one. Here an offset that does not
/// fit, or a range that is not in the file, is `None`.
#[derive(Clone, Copy)]
pub(super) struct Elf<'a>(pub(super) &'a [u8]);

/// The fields of a program header these readers use.
struct ProgramHeader {
    p_type: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
}

pub(super) fn le_u16(bytes: &[u8], offset: usize) -> Option<u16> {
    let end = offset.checked_add(2)?;
    Some(u16::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

pub(super) fn le_u32(bytes: &[u8], offset: usize) -> Option<u32> {
    let end = offset.checked_add(4)?;
    Some(u32::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

pub(super) fn le_u64(bytes: &[u8], offset: usize) -> Option<u64> {
    let end = offset.checked_add(8)?;
    Some(u64::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

pub(super) fn le_i64(bytes: &[u8], offset: usize) -> Option<i64> {
    let end = offset.checked_add(8)?;
    Some(i64::from_le_bytes(bytes.get(offset..end)?.try_into().ok()?))
}

impl<'a> Elf<'a> {
    pub(super) fn bytes(self, offset: usize, len: usize) -> Option<&'a [u8]> {
        self.0.get(offset..offset.checked_add(len)?)
    }

    pub(super) fn u16(self, offset: usize) -> Option<u16> {
        le_u16(self.0, offset)
    }

    pub(super) fn u32(self, offset: usize) -> Option<u32> {
        le_u32(self.0, offset)
    }

    pub(super) fn u64(self, offset: usize) -> Option<u64> {
        le_u64(self.0, offset)
    }

    /// A 64-bit field holding a file offset or size, as a `usize`.
    pub(super) fn size(self, offset: usize) -> Option<usize> {
        usize::try_from(self.u64(offset)?).ok()
    }

    /// Where entry `index` of a table at `base` with `entry_size`-byte
    /// entries starts.
    pub(super) fn entry(base: usize, index: usize, entry_size: usize) -> Option<usize> {
        base.checked_add(index.checked_mul(entry_size)?)
    }

    /// The NUL-terminated string at `offset`; `None` when it is outside the
    /// file or runs off its end.
    pub(super) fn cstr(self, offset: usize) -> Option<String> {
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
            Some(ProgramHeader {
                p_type: le_u32(header, 0)?,
                p_offset: le_u64(header, 8)?,
                p_vaddr: le_u64(header, 16)?,
                p_filesz: le_u64(header, 32)?,
            })
        })
    }
}

const DT_SONAME: i64 = 14;
const DT_VERSYM: i64 = 0x6fff_fff0;
const DT_VERDEF: i64 = 0x6fff_fffc;
const DT_VERNEED: i64 = 0x6fff_fffe;
pub(super) const STT_GNU_IFUNC: u8 = 10;
const STV_DEFAULT: u8 = 0;
const STV_PROTECTED: u8 = 3;
pub(super) const R_X86_64_IRELATIVE: u32 = 37;

/// Parse DT_NEEDED, DT_SONAME, and bind-now flags safely from `PT_DYNAMIC`.
pub(super) fn parse_dynamic_deps_and_soname(data: &[u8]) -> (Vec<String>, Option<String>, bool) {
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
        let (Some(tag), Some(val)) = (le_i64(entry, 0), le_u64(entry, 8)) else {
            break;
        };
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
        let Some(tag) = le_i64(entry, 0) else {
            break;
        };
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
pub(super) fn check_unsupported_symbol_versioning(data: &[u8], module: &str) -> Result<()> {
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

pub(super) fn collect_global_symbols(
    data: &[u8],
    load_bias: u64,
) -> std::collections::HashMap<String, u64> {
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
        let Some(st_name) = le_u32(sym, 0).map(|v| v as usize) else {
            break;
        };
        let st_info = sym[4];
        let st_other = sym[5];
        let (Some(st_shndx), Some(st_value)) = (le_u16(sym, 6), le_u64(sym, 8)) else {
            break;
        };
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

pub(super) fn collect_module_exports(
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
        for si in 0..shnum {
            let Some(header) = section(si) else { break };
            let Some(sh_type) = le_u32(header, 4) else {
                continue;
            };
            // SHT_DYNSYM = 11
            if sh_type != 11 {
                continue;
            }
            let (Some(sym_off), Some(sym_size)) = (
                le_u64(header, 24).and_then(|v| usize::try_from(v).ok()),
                le_u64(header, 32).and_then(|v| usize::try_from(v).ok()),
            ) else {
                continue;
            };
            let entsz = match le_u64(header, 56).and_then(|v| usize::try_from(v).ok()) {
                Some(e) if e > 0 => e,
                _ => 24,
            };
            let Some(str_link) = le_u32(header, 40).map(|v| v as usize) else {
                continue;
            };
            if str_link >= shnum {
                continue;
            }
            let Some(strings) = section(str_link) else {
                continue;
            };
            let (Some(str_off), Some(str_size)) = (
                le_u64(strings, 24).and_then(|v| usize::try_from(v).ok()),
                le_u64(strings, 32).and_then(|v| usize::try_from(v).ok()),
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
