//! Architecture-specific ELF relocation decoding and patch application.

use super::*;

/// File offset of relocation entry `index` in a table starting at `start`,
/// if the whole entry lies inside a file of `len` bytes.
///
/// `start` and `entry_size` come from a section header, so the sums are
/// checked: `start + index * entry_size` near `usize::MAX` wrapped in release
/// builds, passed the bounds test, and read from the start of the file.
fn relocation_entry_offset(
    start: usize,
    index: usize,
    entry_size: usize,
    len: usize,
) -> Option<usize> {
    let offset = start.checked_add(index.checked_mul(entry_size)?)?;
    (offset.checked_add(entry_size)? <= len).then_some(offset)
}

pub(super) fn ppc64_function_descriptor_map_64(
    full_data: &[u8],
    shdrs: &[Elf64Shdr],
    section_addresses: &[u64],
    section_names: &[String],
    endian: Endian,
) -> HashMap<u64, u64> {
    let mut descriptors = HashMap::new();
    let reader = ByteReader::new(full_data, endian);
    for relocation_section in shdrs
        .iter()
        .filter(|shdr| shdr.sh_type == SHT_RELA)
        .filter(|shdr| {
            section_names
                .get(shdr.sh_info as usize)
                .map(|name| name == ".opd")
                .unwrap_or(false)
        })
    {
        let Some(opd_base) = section_addresses
            .get(relocation_section.sh_info as usize)
            .copied()
        else {
            continue;
        };
        let Some(symtab) = shdrs.get(relocation_section.sh_link as usize) else {
            continue;
        };
        let entry_size = if relocation_section.sh_entsize > 0 {
            relocation_section.sh_entsize as usize
        } else {
            24
        };
        let count = (relocation_section.sh_size as usize)
            .checked_div(entry_size)
            .unwrap_or(0);
        let start = relocation_section.sh_offset as usize;
        for index in 0..count {
            let Some(offset) = relocation_entry_offset(start, index, entry_size, full_data.len())
            else {
                break;
            };
            let Ok(r_offset) = reader.u64(offset) else {
                break;
            };
            let Ok(r_info) = reader.u64(offset + 8) else {
                break;
            };
            let Ok(addend) = reader.u64(offset + 16) else {
                break;
            };
            let reloc_type = (r_info & 0xffff_ffff) as u32;
            if reloc_type != R_PPC64_ADDR64 {
                continue;
            }
            let symbol_index = (r_info >> 32) as usize;
            let Some(symbol_value) =
                symbol_value_64(full_data, symtab, section_addresses, symbol_index, endian)
            else {
                continue;
            };
            descriptors.insert(
                opd_base.saturating_add(r_offset),
                symbol_value.wrapping_add(addend),
            );
        }
    }
    descriptors
}

/// Function-descriptor table of a linked (ET_EXEC/ET_DYN) 64-bit big-endian
/// PowerPC ELFv1 image. `.opd` holds resolved {code, TOC, environment}
/// descriptor slots instead of toolchain relocations, so each slot whose first
/// word points into an executable section maps its own address to that code
/// entry. Symbols and `e_entry` name the descriptor, not the function.
pub(super) fn ppc64_linked_function_descriptor_map_64(
    full_data: &[u8],
    shdrs: &[Elf64Shdr],
    section_addresses: &[u64],
    section_names: &[String],
    endian: Endian,
) -> HashMap<u64, u64> {
    let mut descriptors = HashMap::new();
    let executable_ranges: Vec<(u64, u64)> = shdrs
        .iter()
        .enumerate()
        .filter(|(_, shdr)| (shdr.sh_flags & SHF_EXECINSTR) != 0 && shdr.sh_size != 0)
        .filter_map(|(index, shdr)| {
            let base = section_addresses.get(index).copied()?;
            Some((base, base.saturating_add(shdr.sh_size)))
        })
        .collect();
    if executable_ranges.is_empty() {
        return descriptors;
    }
    for (index, shdr) in shdrs.iter().enumerate() {
        if section_names.get(index).map(String::as_str) != Some(".opd") {
            continue;
        }
        let Some(opd_base) = section_addresses.get(index).copied() else {
            continue;
        };
        let Some(opd) = section_bytes(full_data, shdr.sh_offset, shdr.sh_size) else {
            continue;
        };
        let reader = ByteReader::new(opd, endian);
        let mut offset = 0usize;
        while offset.saturating_add(8) <= opd.len() {
            if let Ok(code_address) = reader.u64(offset)
                && code_address != 0
                && executable_ranges
                    .iter()
                    .any(|&(start, end)| code_address >= start && code_address < end)
            {
                descriptors.insert(opd_base.saturating_add(offset as u64), code_address);
            }
            offset += 8;
        }
    }
    descriptors
}

pub(super) fn riscv_relocation_patches_64(
    full_data: &[u8],
    shdrs: &[Elf64Shdr],
    section_addresses: &[u64],
    endian: Endian,
    externals: &ExternalSlots,
) -> Vec<(usize, u32)> {
    let reader = ByteReader::new(full_data, endian);
    let mut patches = Vec::new();
    for shdr in shdrs.iter().filter(|shdr| shdr.sh_type == SHT_RELA) {
        let Some(target_section) = shdrs.get(shdr.sh_info as usize) else {
            continue;
        };
        let Some(symtab) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let entry_size = if shdr.sh_entsize > 0 {
            shdr.sh_entsize as usize
        } else {
            24
        };
        let count = (shdr.sh_size as usize).checked_div(entry_size).unwrap_or(0);
        let start = shdr.sh_offset as usize;
        for index in 0..count {
            let Some(offset) = relocation_entry_offset(start, index, entry_size, full_data.len())
            else {
                break;
            };
            let Ok(r_offset) = reader.u64(offset) else {
                break;
            };
            let Ok(r_info) = reader.u64(offset + 8) else {
                break;
            };
            let Ok(addend) = reader.u64(offset + 16) else {
                break;
            };
            let reloc_type = (r_info & 0xffff_ffff) as u32;
            if reloc_type == R_RISCV_RELAX {
                continue;
            }
            let symbol_index = (r_info >> 32) as usize;
            let Some(symbol_value) =
                symbol_value_64(full_data, symtab, section_addresses, symbol_index, endian)
                    .or_else(|| externals.symbol(shdr.sh_link as usize, symbol_index))
            else {
                continue;
            };
            let patch_offset = target_section
                .sh_offset
                .checked_add(r_offset)
                .and_then(|value| usize::try_from(value).ok());
            let Some(patch_offset) = patch_offset else {
                continue;
            };
            let Ok(word) = reader.u32(patch_offset) else {
                continue;
            };
            if let Some(patched) =
                apply_riscv_relocation_to_word(word, reloc_type, symbol_value, addend as i64)
            {
                patches.push((patch_offset, patched));
            }
        }
    }
    patches
}

/// Where a relocatable object's undefined symbols live once it is loaded.
///
/// A relocation against a symbol the object does not define has no target
/// until the link, so it used to be skipped and the bytes kept the
/// assembler's placeholder. That placeholder is not neutral: an x86 call's
/// displacement is then zero, which SLEIGH decodes as a different
/// instruction -- `push; goto inst_next`, the get-PC idiom -- a branch to the
/// next instruction rather than a call. A relocatable object's code therefore
/// read differently from the same code linked: calls were not calls, a tail
/// jump fell through into whatever followed it.
///
/// Ghidra gives each such symbol a slot in an EXTERNAL block after the image;
/// this does the same: one 8-byte slot per undefined symbol, in symbol-table
/// order, in a block that starts on the first page boundary past the last
/// allocated section. The block is not mapped, so nothing decodes there; a
/// relocation now has a distinct target that carries the symbol's name, and
/// the instruction decodes as what it is once linked.
///
/// A COMMON symbol has no address before the link either (`st_value` is its
/// alignment), so it gets a slot too, `st_size` bytes long, after the
/// undefined ones.
#[derive(Debug, Default)]
pub(super) struct ExternalSlots {
    /// `(symbol table section index, symbol index)` -> slot address.
    by_symbol: HashMap<(usize, usize), u64>,
    by_name: HashMap<String, u64>,
}

const EXTERNAL_SLOT_SIZE: u64 = 8;
const EXTERNAL_BLOCK_ALIGN: u64 = 0x1000;

/// Whether a symbol is only reserved, not placed: a COMMON one (`-fcommon`),
/// whose section index says so and whose `st_value` is its alignment.
pub(super) fn is_common_symbol(st_shndx: u16, st_type: u8, machine: u16) -> bool {
    st_type != STT_TLS
        && (st_shndx == SHN_COMMON
            || (machine == EM_X86_64 && st_shndx == SHN_X86_64_LCOMMON)
            || (machine == EM_MIPS && st_shndx == SHN_MIPS_SCOMMON))
}

struct CommonSymbol {
    key: (usize, usize),
    name: String,
    alignment: u64,
    size: u64,
}

/// The first slot of the external block: the page after the last allocated
/// section.
fn first_external_slot(allocated: impl Iterator<Item = (u64, u64)>) -> u64 {
    let image_end = allocated
        .map(|(address, size)| address.saturating_add(size))
        .max()
        .unwrap_or(RELOCATABLE_IMAGE_BASE);
    image_end
        .checked_add(EXTERNAL_BLOCK_ALIGN - 1)
        .map_or(image_end, |end| end & !(EXTERNAL_BLOCK_ALIGN - 1))
}

impl ExternalSlots {
    /// Give the undefined symbol `name` at `(symtab_index, symbol_index)` its
    /// slot: one per name, in the order the names are first seen.
    fn assign(&mut self, next: &mut u64, key: (usize, usize), name: String) {
        let address = *self.by_name.entry(name).or_insert_with(|| {
            let slot = *next;
            *next = next.saturating_add(EXTERNAL_SLOT_SIZE);
            slot
        });
        self.by_symbol.insert(key, address);
    }

    /// Give each COMMON symbol its own `size` bytes below `limit`. One that
    /// does not fit gets no address.
    fn assign_commons(&mut self, next: &mut u64, commons: Vec<CommonSymbol>, limit: u64) {
        for common in commons {
            let alignment = common
                .alignment
                .clamp(EXTERNAL_SLOT_SIZE, EXTERNAL_BLOCK_ALIGN)
                .next_power_of_two();
            let Some(start) = next.checked_next_multiple_of(alignment) else {
                continue;
            };
            let Some(end) = common
                .size
                .max(1)
                .checked_next_multiple_of(EXTERNAL_SLOT_SIZE)
                .and_then(|length| start.checked_add(length))
                .filter(|&end| end <= limit)
            else {
                continue;
            };
            *next = end;
            self.by_name.insert(common.name, start);
            self.by_symbol.insert(common.key, start);
        }
    }

    /// The slots of a 32-bit object. Only i386 relocations are applied against
    /// undefined symbols; COMMON symbols need an address on every machine.
    pub(super) fn for_relocatable_32(
        full_data: &[u8],
        shdrs: &[Elf32Shdr],
        section_addresses: &[u64],
        endian: Endian,
        machine: u16,
    ) -> Self {
        let mut commons = Vec::new();
        let mut next = first_external_slot(
            shdrs
                .iter()
                .zip(section_addresses)
                .filter(|(shdr, _)| {
                    (u64::from(shdr.sh_flags) & SHF_ALLOC) != 0 && shdr.sh_size != 0
                })
                .map(|(shdr, &address)| (address, u64::from(shdr.sh_size))),
        );
        let mut slots = Self::default();
        let reader = ByteReader::new(full_data, endian);
        for (symtab_index, symtab) in shdrs.iter().enumerate() {
            if symtab.sh_type != SHT_SYMTAB {
                continue;
            }
            let Some(strtab) = symbol_string_table_32(full_data, shdrs, symtab) else {
                continue;
            };
            let entry_size = if symtab.sh_entsize > 0 {
                symtab.sh_entsize as usize
            } else {
                Elf32Sym::SIZE
            };
            let count = (symtab.sh_size as usize)
                .checked_div(entry_size)
                .unwrap_or(0);
            // Index 0 is the null symbol.
            for symbol_index in 1..count {
                let Some(offset) = relocation_entry_offset(
                    symtab.sh_offset as usize,
                    symbol_index,
                    entry_size,
                    full_data.len(),
                ) else {
                    break;
                };
                let Ok(symbol) = Elf32Sym::parse(&reader, offset) else {
                    break;
                };
                let common = is_common_symbol(symbol.st_shndx, symbol.st_info & 0xf, machine);
                if !common && (symbol.st_shndx != SHN_UNDEF || machine != EM_386) {
                    continue;
                }
                let Some(name) = symbol_name_32(full_data, symtab, strtab, symbol_index, endian)
                else {
                    continue;
                };
                let key = (symtab_index, symbol_index);
                if common {
                    commons.push(CommonSymbol {
                        key,
                        name,
                        alignment: u64::from(symbol.st_value),
                        size: u64::from(symbol.st_size),
                    });
                } else {
                    slots.assign(&mut next, key, name);
                }
            }
        }
        slots.assign_commons(&mut next, commons, 1 << 32);
        slots
    }

    pub(super) fn for_relocatable_64(
        full_data: &[u8],
        shdrs: &[Elf64Shdr],
        section_addresses: &[u64],
        endian: Endian,
        machine: u16,
    ) -> Self {
        let mut commons = Vec::new();
        let mut next = first_external_slot(
            shdrs
                .iter()
                .zip(section_addresses)
                .filter(|(shdr, _)| (shdr.sh_flags & SHF_ALLOC) != 0 && shdr.sh_size != 0)
                .map(|(shdr, &address)| (address, shdr.sh_size)),
        );
        let mut slots = Self::default();
        let reader = ByteReader::new(full_data, endian);
        for (symtab_index, symtab) in shdrs.iter().enumerate() {
            if symtab.sh_type != SHT_SYMTAB {
                continue;
            }
            let Some(strtab) = symbol_string_table_64(full_data, shdrs, symtab) else {
                continue;
            };
            let entry_size = if symtab.sh_entsize > 0 {
                symtab.sh_entsize as usize
            } else {
                std::mem::size_of::<Elf64Sym>()
            };
            let count = (symtab.sh_size as usize)
                .checked_div(entry_size)
                .unwrap_or(0);
            // Index 0 is the null symbol.
            for symbol_index in 1..count {
                let Some(offset) = relocation_entry_offset(
                    symtab.sh_offset as usize,
                    symbol_index,
                    entry_size,
                    full_data.len(),
                ) else {
                    break;
                };
                let Ok(symbol) = Elf64Sym::parse(&reader, offset) else {
                    break;
                };
                let common = is_common_symbol(symbol.st_shndx, symbol.st_info & 0xf, machine);
                if !common && symbol.st_shndx != SHN_UNDEF {
                    continue;
                }
                let Some(name) = symbol_name_64(full_data, symtab, strtab, symbol_index, endian)
                else {
                    continue;
                };
                if common {
                    commons.push(CommonSymbol {
                        key: (symtab_index, symbol_index),
                        name,
                        alignment: symbol.st_value,
                        size: symbol.st_size,
                    });
                    continue;
                }
                slots.assign(&mut next, (symtab_index, symbol_index), name);
            }
        }
        slots.assign_commons(&mut next, commons, u64::MAX);
        slots
    }

    /// The slot of symbol `symbol_index` of the symbol table at section
    /// `symtab_index`, when that symbol is undefined here.
    pub(super) fn symbol(&self, symtab_index: usize, symbol_index: usize) -> Option<u64> {
        self.by_symbol.get(&(symtab_index, symbol_index)).copied()
    }

    /// The slot of the undefined symbol called `name`.
    pub(super) fn named(&self, name: &str) -> Option<u64> {
        self.by_name.get(name).copied()
    }
}

pub(super) fn symbol_value_64(
    full_data: &[u8],
    symtab: &Elf64Shdr,
    section_addresses: &[u64],
    symbol_index: usize,
    endian: Endian,
) -> Option<u64> {
    let entry_size = if symtab.sh_entsize > 0 {
        symtab.sh_entsize as usize
    } else {
        std::mem::size_of::<Elf64Sym>()
    };
    let offset = (symtab.sh_offset as usize).checked_add(symbol_index.checked_mul(entry_size)?)?;
    if offset.checked_add(entry_size)? > full_data.len() {
        return None;
    }
    let reader = ByteReader::new(full_data, endian);
    let symbol = Elf64Sym::parse(&reader, offset).ok()?;
    if symbol.st_shndx == SHN_UNDEF {
        return None;
    }
    if symbol.st_shndx == SHN_ABS {
        return Some(symbol.st_value);
    }
    let base = section_addresses.get(symbol.st_shndx as usize).copied()?;
    Some(base.saturating_add(symbol.st_value))
}

/// The address a relocation's symbol is defined at, or `None` when the symbol
/// is undefined here. In a relocatable object a symbol's value is relative to
/// its section; in an executable or shared object it is already an address.
pub(super) fn defined_symbol_address_64(
    full_data: &[u8],
    symtab: &Elf64Shdr,
    section_addresses: &[u64],
    is_relocatable: bool,
    symbol_index: usize,
    endian: Endian,
) -> Option<u64> {
    if is_relocatable {
        return symbol_value_64(full_data, symtab, section_addresses, symbol_index, endian);
    }
    let entry_size = if symtab.sh_entsize > 0 {
        symtab.sh_entsize as usize
    } else {
        std::mem::size_of::<Elf64Sym>()
    };
    let offset = (symtab.sh_offset as usize).checked_add(symbol_index.checked_mul(entry_size)?)?;
    if offset.checked_add(entry_size)? > full_data.len() {
        return None;
    }
    let reader = ByteReader::new(full_data, endian);
    let symbol = Elf64Sym::parse(&reader, offset).ok()?;
    (symbol.st_shndx != SHN_UNDEF && symbol.st_value != 0).then_some(symbol.st_value)
}

/// See [`defined_symbol_address_64`].
pub(super) fn defined_symbol_address_32(
    full_data: &[u8],
    symtab: &Elf32Shdr,
    section_addresses: &[u64],
    is_relocatable: bool,
    symbol_index: usize,
    endian: Endian,
) -> Option<u64> {
    if is_relocatable {
        return symbol_value_32(full_data, symtab, section_addresses, symbol_index, endian);
    }
    let entry_size = if symtab.sh_entsize > 0 {
        symtab.sh_entsize as usize
    } else {
        Elf32Sym::SIZE
    };
    let offset = (symtab.sh_offset as usize).checked_add(symbol_index.checked_mul(entry_size)?)?;
    if offset.checked_add(entry_size)? > full_data.len() {
        return None;
    }
    let reader = ByteReader::new(full_data, endian);
    let symbol = Elf32Sym::parse(&reader, offset).ok()?;
    (symbol.st_shndx != SHN_UNDEF && symbol.st_value != 0).then_some(u64::from(symbol.st_value))
}

pub(super) fn apply_riscv_relocation_to_word(
    word: u32,
    reloc_type: u32,
    symbol_value: u64,
    addend: i64,
) -> Option<u32> {
    let value = (symbol_value as i128).wrapping_add(addend as i128);
    match reloc_type {
        R_RISCV_HI20 => {
            let imm20 = ((value + 0x800) >> 12) as u32 & 0x000f_ffff;
            Some((word & 0x0000_0fff) | (imm20 << 12))
        }
        R_RISCV_LO12_I => {
            let imm12 = value as u32 & 0x0000_0fff;
            Some((word & !(0x0000_0fff << 20)) | (imm12 << 20))
        }
        R_RISCV_LO12_S => {
            let imm12 = value as u32 & 0x0000_0fff;
            Some(
                (word & !((0x7f << 25) | (0x1f << 7)))
                    | ((imm12 >> 5) << 25)
                    | ((imm12 & 0x1f) << 7),
            )
        }
        _ => None,
    }
}

pub(super) fn loongarch_relocation_patches_64(
    full_data: &[u8],
    shdrs: &[Elf64Shdr],
    section_addresses: &[u64],
    endian: Endian,
    externals: &ExternalSlots,
) -> Vec<(usize, u32)> {
    let reader = ByteReader::new(full_data, endian);
    let mut patches = Vec::new();
    for shdr in shdrs.iter().filter(|shdr| shdr.sh_type == SHT_RELA) {
        let Some(target_section) = shdrs.get(shdr.sh_info as usize) else {
            continue;
        };
        let Some(target_base) = section_addresses.get(shdr.sh_info as usize).copied() else {
            continue;
        };
        let Some(symtab) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let entry_size = if shdr.sh_entsize > 0 {
            shdr.sh_entsize as usize
        } else {
            24
        };
        let count = (shdr.sh_size as usize).checked_div(entry_size).unwrap_or(0);
        let start = shdr.sh_offset as usize;
        for index in 0..count {
            let Some(offset) = relocation_entry_offset(start, index, entry_size, full_data.len())
            else {
                break;
            };
            let Ok(r_offset) = reader.u64(offset) else {
                break;
            };
            let Ok(r_info) = reader.u64(offset + 8) else {
                break;
            };
            let Ok(addend_raw) = reader.u64(offset + 16) else {
                break;
            };
            let addend = addend_raw as i64;
            let reloc_type = (r_info & 0xffff_ffff) as u32;
            let symbol_index = (r_info >> 32) as usize;
            let Some(symbol_value) =
                symbol_value_64(full_data, symtab, section_addresses, symbol_index, endian)
                    .or_else(|| externals.symbol(shdr.sh_link as usize, symbol_index))
            else {
                continue;
            };
            let patch_offset = target_section
                .sh_offset
                .checked_add(r_offset)
                .and_then(|value| usize::try_from(value).ok());
            let Some(patch_offset) = patch_offset else {
                continue;
            };
            let Ok(word) = reader.u32(patch_offset) else {
                continue;
            };
            let place = target_base.saturating_add(r_offset);
            if let Some(patched) =
                apply_loongarch_relocation_to_word(word, reloc_type, symbol_value, place, addend)
            {
                patches.push((patch_offset, patched));
            }
        }
    }
    patches
}

pub(super) fn loongarch_relocation_patches_32(
    full_data: &[u8],
    shdrs: &[Elf32Shdr],
    section_addresses: &[u64],
    endian: Endian,
    externals: &ExternalSlots,
) -> Vec<(usize, u32)> {
    let reader = ByteReader::new(full_data, endian);
    let mut patches = Vec::new();
    for shdr in shdrs.iter().filter(|shdr| shdr.sh_type == SHT_RELA) {
        let Some(target_section) = shdrs.get(shdr.sh_info as usize) else {
            continue;
        };
        let Some(target_base) = section_addresses.get(shdr.sh_info as usize).copied() else {
            continue;
        };
        let Some(symtab) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let entry_size = if shdr.sh_entsize > 0 {
            shdr.sh_entsize as usize
        } else {
            12
        };
        let count = (shdr.sh_size as usize).checked_div(entry_size).unwrap_or(0);
        let start = shdr.sh_offset as usize;
        for index in 0..count {
            let Some(offset) = relocation_entry_offset(start, index, entry_size, full_data.len())
            else {
                break;
            };
            let Ok(r_offset) = reader.u32(offset) else {
                break;
            };
            let Ok(r_info) = reader.u32(offset + 4) else {
                break;
            };
            let Ok(addend) = reader.i32(offset + 8) else {
                break;
            };
            let reloc_type = r_info & 0xff;
            let symbol_index = (r_info >> 8) as usize;
            let Some(symbol_value) =
                symbol_value_32(full_data, symtab, section_addresses, symbol_index, endian)
                    .or_else(|| externals.symbol(shdr.sh_link as usize, symbol_index))
            else {
                continue;
            };
            let patch_offset = target_section
                .sh_offset
                .checked_add(r_offset)
                .and_then(|value| usize::try_from(value).ok());
            let Some(patch_offset) = patch_offset else {
                continue;
            };
            let Ok(word) = reader.u32(patch_offset) else {
                continue;
            };
            let place = target_base.saturating_add(u64::from(r_offset));
            if let Some(patched) = apply_loongarch_relocation_to_word(
                word,
                reloc_type,
                symbol_value,
                place,
                i64::from(addend),
            ) {
                patches.push((patch_offset, patched));
            }
        }
    }
    patches
}

pub(super) fn apply_loongarch_relocation_to_word(
    word: u32,
    reloc_type: u32,
    symbol_value: u64,
    place: u64,
    addend: i64,
) -> Option<u32> {
    let value = (symbol_value as i128)
        .wrapping_add(addend as i128)
        .wrapping_sub(place as i128);
    match reloc_type {
        R_LARCH_B16 => {
            let imm16 = ((value >> 2) as u32) & 0xffff;
            Some((word & !(0xffff << 10)) | (imm16 << 10))
        }
        R_LARCH_B21 => {
            let imm21 = ((value >> 2) as u32) & 0x1f_ffff;
            Some(
                (word & !(0x1f | (0xffff << 10)))
                    | ((imm21 >> 16) & 0x1f)
                    | ((imm21 & 0xffff) << 10),
            )
        }
        R_LARCH_B26 => {
            let imm26 = ((value >> 2) as u32) & 0x03ff_ffff;
            Some(
                (word & !(0x03ff | (0xffff << 10)))
                    | ((imm26 >> 16) & 0x03ff)
                    | ((imm26 & 0xffff) << 10),
            )
        }
        _ => None,
    }
}

pub(super) fn arm_relocation_patches_32(
    full_data: &[u8],
    shdrs: &[Elf32Shdr],
    section_addresses: &[u64],
    endian: Endian,
    externals: &ExternalSlots,
) -> Vec<(usize, u32)> {
    let reader = ByteReader::new(full_data, endian);
    let mut patches = Vec::new();
    for shdr in shdrs
        .iter()
        .filter(|shdr| matches!(shdr.sh_type, SHT_REL | SHT_RELA))
    {
        let Some(target_section) = shdrs.get(shdr.sh_info as usize) else {
            continue;
        };
        let Some(target_base) = section_addresses.get(shdr.sh_info as usize).copied() else {
            continue;
        };
        let Some(symtab) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let entry_size = if shdr.sh_entsize > 0 {
            shdr.sh_entsize as usize
        } else if shdr.sh_type == SHT_RELA {
            12
        } else {
            8
        };
        let count = (shdr.sh_size as usize).checked_div(entry_size).unwrap_or(0);
        let start = shdr.sh_offset as usize;
        for index in 0..count {
            let Some(offset) = relocation_entry_offset(start, index, entry_size, full_data.len())
            else {
                break;
            };
            let Ok(r_offset) = reader.u32(offset) else {
                break;
            };
            let Ok(r_info) = reader.u32(offset + 4) else {
                break;
            };
            let reloc_type = r_info & 0xff;
            let symbol_index = (r_info >> 8) as usize;
            let Some(symbol_value) =
                symbol_value_32(full_data, symtab, section_addresses, symbol_index, endian)
                    .or_else(|| externals.symbol(shdr.sh_link as usize, symbol_index))
            else {
                continue;
            };
            let patch_offset = target_section
                .sh_offset
                .checked_add(r_offset)
                .and_then(|value| usize::try_from(value).ok());
            let Some(patch_offset) = patch_offset else {
                continue;
            };
            let Ok(word) = reader.u32(patch_offset) else {
                continue;
            };
            let place = target_base.saturating_add(r_offset as u64);
            let explicit_addend = if shdr.sh_type == SHT_RELA {
                reader.i32(offset + 8).ok().map(i64::from)
            } else {
                None
            };
            if let Some(patched) = apply_arm_relocation_to_word(
                word,
                reloc_type,
                symbol_value,
                place,
                explicit_addend,
                endian,
            ) {
                patches.push((patch_offset, patched));
            }
        }
    }
    patches
}

pub(super) fn symbol_value_32(
    full_data: &[u8],
    symtab: &Elf32Shdr,
    section_addresses: &[u64],
    symbol_index: usize,
    endian: Endian,
) -> Option<u64> {
    let entry_size = if symtab.sh_entsize > 0 {
        symtab.sh_entsize as usize
    } else {
        Elf32Sym::SIZE
    };
    let offset = (symtab.sh_offset as usize).checked_add(symbol_index.checked_mul(entry_size)?)?;
    if offset.checked_add(entry_size)? > full_data.len() {
        return None;
    }
    let reader = ByteReader::new(full_data, endian);
    let symbol = Elf32Sym::parse(&reader, offset).ok()?;
    if symbol.st_shndx == SHN_UNDEF {
        return None;
    }
    if symbol.st_shndx == SHN_ABS {
        return Some(symbol.st_value as u64);
    }
    let base = section_addresses.get(symbol.st_shndx as usize).copied()?;
    Some(base.saturating_add(symbol.st_value as u64))
}

pub(super) fn apply_arm_relocation_to_word(
    word: u32,
    reloc_type: u32,
    symbol_value: u64,
    place: u64,
    explicit_addend: Option<i64>,
    endian: Endian,
) -> Option<u32> {
    match reloc_type {
        R_ARM_ABS32 => {
            let addend = explicit_addend.unwrap_or(word as i32 as i64);
            let value = (symbol_value as i128).wrapping_add(addend as i128) as u32;
            Some(value)
        }
        R_ARM_MOVW_ABS_NC | R_ARM_MOVT_ABS => {
            let encoded_addend = (((word & 0x000f_0000) >> 4) | (word & 0x0000_0fff)) as u16;
            let addend = explicit_addend.unwrap_or_else(|| sign_extend_i16(encoded_addend));
            let mut value = (symbol_value as i128).wrapping_add(addend as i128) as u32;
            if reloc_type == R_ARM_MOVT_ABS {
                value >>= 16;
            }
            let patched =
                (word & 0xfff0_f000) | ((value & 0x0000_f000) << 4) | (value & 0x0000_0fff);
            Some(patched)
        }
        R_ARM_THM_MOVW_ABS_NC | R_ARM_THM_MOVT_ABS => {
            let old_value = thumb_relocation_word(word, endian);
            let encoded_addend = (((old_value >> 4) & 0x0000_f000)
                | ((old_value >> 15) & 0x0000_0800)
                | ((old_value >> 4) & 0x0000_0700)
                | (old_value & 0x0000_00ff)) as u16;
            let addend = explicit_addend.unwrap_or_else(|| sign_extend_i16(encoded_addend));
            let mut value = (symbol_value as i128).wrapping_add(addend as i128) as u32;
            if reloc_type == R_ARM_THM_MOVT_ABS {
                value >>= 16;
            }
            let patched = (old_value & 0xfbf0_8f00)
                | ((value & 0x0000_f000) << 4)
                | ((value & 0x0000_0800) << 15)
                | ((value & 0x0000_0700) << 4)
                | (value & 0x0000_00ff);
            Some(thumb_relocation_word_to_file_word(patched, endian))
        }
        R_ARM_PC24 | R_ARM_CALL | R_ARM_JUMP24 => {
            let addend = explicit_addend.unwrap_or_else(|| arm_branch_addend(word));
            let value = (symbol_value as i128)
                .wrapping_add(addend as i128)
                .wrapping_sub(place as i128);
            let encoded = ((value >> 2) as i32 as u32) & 0x00ff_ffff;
            Some((word & 0xff00_0000) | encoded)
        }
        _ => None,
    }
}

fn sign_extend_i16(value: u16) -> i64 {
    i64::from(i16::from_ne_bytes(value.to_ne_bytes()))
}

fn thumb_relocation_word(word: u32, endian: Endian) -> u32 {
    match endian {
        Endian::Little => ((word & 0x0000_ffff) << 16) | (word >> 16),
        Endian::Big => word,
    }
}

fn thumb_relocation_word_to_file_word(value: u32, endian: Endian) -> u32 {
    match endian {
        Endian::Little => ((value & 0x0000_ffff) << 16) | (value >> 16),
        Endian::Big => value,
    }
}

pub(super) fn arm_branch_addend(word: u32) -> i64 {
    let imm24 = word & 0x00ff_ffff;
    let signed = ((imm24 << 8) as i32) >> 6;
    i64::from(signed)
}

pub(super) fn apply_u32_relocation_patches(
    data: &mut DataBuffer,
    patches: impl IntoIterator<Item = (usize, u32)>,
    endian: Endian,
) {
    let bytes = data.to_mut_vec();
    for (offset, value) in patches {
        let Some(dst) = bytes.get_mut(offset..offset.saturating_add(4)) else {
            continue;
        };
        let raw = match endian {
            Endian::Little => value.to_le_bytes(),
            Endian::Big => value.to_be_bytes(),
        };
        dst.copy_from_slice(&raw);
    }
}

pub(super) fn apply_u64_relocation_patches(
    data: &mut DataBuffer,
    patches: impl IntoIterator<Item = (usize, u64)>,
    endian: Endian,
) {
    let bytes = data.to_mut_vec();
    for (offset, value) in patches {
        let Some(dst) = bytes.get_mut(offset..offset.saturating_add(8)) else {
            continue;
        };
        let raw = match endian {
            Endian::Little => value.to_le_bytes(),
            Endian::Big => value.to_be_bytes(),
        };
        dst.copy_from_slice(&raw);
    }
}

/// `B`/`BL` encode a signed 26-bit word displacement: a 4-byte aligned delta in
/// `[-128 MiB, 128 MiB)`. Anything else wraps to an unrelated address.
fn aarch64_branch_delta_reachable(delta: i128) -> bool {
    delta % 4 == 0 && (-(1i128 << 27)..(1i128 << 27)).contains(&delta)
}

pub(super) fn apply_aarch64_relocation_to_word(
    word: u32,
    reloc_type: u32,
    symbol_value: u64,
    place: u64,
    addend: i64,
) -> Option<u32> {
    let target = (symbol_value as i128).wrapping_add(addend as i128);
    match reloc_type {
        R_AARCH64_ABS32 => Some(target as u32),
        R_AARCH64_PREL32 => Some(target.wrapping_sub(place as i128) as u32),
        R_AARCH64_ADR_PREL_PG_HI21 => {
            let target_page = target & !0xfffi128;
            let place_page = (place & !0xfff) as i128;
            let imm21 = ((target_page.wrapping_sub(place_page) >> 12) as u32) & 0x1f_ffff;
            let immlo = imm21 & 0x3;
            let immhi = (imm21 >> 2) & 0x7_ffff;
            Some((word & !((0x3 << 29) | (0x7_ffff << 5))) | (immlo << 29) | (immhi << 5))
        }
        R_AARCH64_ADD_ABS_LO12_NC | R_AARCH64_LDST8_ABS_LO12_NC => {
            let imm12 = (target as u32) & 0xfff;
            Some((word & !(0xfff << 10)) | (imm12 << 10))
        }
        R_AARCH64_LDST16_ABS_LO12_NC => {
            let imm12 = ((target as u32) & 0xfff) >> 1;
            Some((word & !(0xfff << 10)) | (imm12 << 10))
        }
        R_AARCH64_LDST32_ABS_LO12_NC => {
            let imm12 = ((target as u32) & 0xfff) >> 2;
            Some((word & !(0xfff << 10)) | (imm12 << 10))
        }
        R_AARCH64_LDST64_ABS_LO12_NC => {
            let imm12 = ((target as u32) & 0xfff) >> 3;
            Some((word & !(0xfff << 10)) | (imm12 << 10))
        }
        R_AARCH64_LDST128_ABS_LO12_NC => {
            let imm12 = ((target as u32) & 0xfff) >> 4;
            Some((word & !(0xfff << 10)) | (imm12 << 10))
        }
        R_AARCH64_JUMP26 | R_AARCH64_CALL26 => {
            let delta = target.wrapping_sub(place as i128);
            if !aarch64_branch_delta_reachable(delta) {
                return None;
            }
            let imm26 = ((delta >> 2) as u32) & 0x03ff_ffff;
            Some((word & !0x03ff_ffff) | imm26)
        }
        _ => None,
    }
}

pub(super) fn aarch64_relocation_patches_64(
    full_data: &[u8],
    shdrs: &[Elf64Shdr],
    section_addresses: &[u64],
    endian: Endian,
    externals: &ExternalSlots,
) -> Result<(Vec<(usize, u64)>, Vec<(usize, u32)>)> {
    let reader = ByteReader::new(full_data, endian);
    let mut patches_64 = Vec::new();
    let mut patches_32 = Vec::new();
    for (table_index, shdr) in shdrs
        .iter()
        .enumerate()
        .filter(|(_, shdr)| shdr.sh_type == SHT_RELA)
    {
        let Some(target_section) = shdrs.get(shdr.sh_info as usize) else {
            continue;
        };
        if (target_section.sh_flags & SHF_ALLOC) == 0 || target_section.sh_size == 0 {
            continue;
        }
        let Some(target_base) = section_addresses.get(shdr.sh_info as usize).copied() else {
            continue;
        };
        let Some(symtab) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let entry_size = if shdr.sh_entsize > 0 {
            shdr.sh_entsize as usize
        } else {
            24
        };
        let count = (shdr.sh_size as usize).checked_div(entry_size).unwrap_or(0);
        let start = shdr.sh_offset as usize;
        for index in 0..count {
            // A table that claims entries the file does not hold is malformed:
            // applying only the leading patches would leave a half-relocated image.
            let truncated = || {
                err!(
                    loader,
                    "AArch64 relocation table (section {table_index}) is truncated at entry {index}"
                )
            };
            let offset = relocation_entry_offset(start, index, entry_size, full_data.len())
                .ok_or_else(truncated)?;
            let r_offset = reader.u64(offset).map_err(|_| truncated())?;
            let r_info = reader.u64(offset + 8).map_err(|_| truncated())?;
            let addend_raw = reader.u64(offset + 16).map_err(|_| truncated())?;
            let addend = addend_raw as i64;
            let reloc_type = (r_info & 0xffff_ffff) as u32;
            let symbol_index = (r_info >> 32) as usize;
            let Some(symbol_value) =
                symbol_value_64(full_data, symtab, section_addresses, symbol_index, endian)
                    .or_else(|| externals.symbol(shdr.sh_link as usize, symbol_index))
            else {
                continue;
            };
            let write_size: u64 = if reloc_type == R_AARCH64_ABS64 { 8 } else { 4 };
            if !r_offset
                .checked_add(write_size)
                .is_some_and(|end| end <= target_section.sh_size)
            {
                return Err(err!(
                    loader,
                    "AArch64 relocation type {reloc_type} at offset {r_offset:#x} writes {write_size} bytes past the end of its {:#x}-byte target section",
                    target_section.sh_size
                ));
            }
            let Some(patch_offset) = target_section
                .sh_offset
                .checked_add(r_offset)
                .and_then(|val| usize::try_from(val).ok())
            else {
                continue;
            };
            if reloc_type == R_AARCH64_ABS64 {
                let value = (symbol_value as i128).wrapping_add(addend as i128) as u64;
                patches_64.push((patch_offset, value));
                continue;
            }
            let Ok(word) = reader.u32(patch_offset) else {
                continue;
            };
            let place = target_base.saturating_add(r_offset);
            if matches!(reloc_type, R_AARCH64_JUMP26 | R_AARCH64_CALL26) {
                let target = (symbol_value as i128).wrapping_add(addend as i128);
                let delta = target.wrapping_sub(place as i128);
                if !aarch64_branch_delta_reachable(delta) {
                    return Err(err!(
                        loader,
                        "AArch64 branch relocation at {place:#x} cannot reach its target {target:#x} (displacement {delta} is outside the +/-128 MiB range)"
                    ));
                }
            }
            if let Some(patched) =
                apply_aarch64_relocation_to_word(word, reloc_type, symbol_value, place, addend)
            {
                patches_32.push((patch_offset, patched));
            }
        }
    }
    Ok((patches_64, patches_32))
}

/// Byte patches for an i386 relocatable object, and the implicit addend of
/// every `SHT_REL` entry by use site.
pub(super) struct I386Patches {
    pub(super) words: Vec<(usize, u32)>,
    pub(super) implicit_addends: HashMap<u64, i64>,
}

/// The addends of the `R_386_TLS_LE` fields of a linked i386 image
/// (`--emit-relocs`), by use site. The field holds the symbol's offset from the
/// thread pointer plus the addend, and the thread pointer is at the end of the
/// `PT_TLS` block, rounded up to its alignment.
pub(super) fn i386_linked_tls_addends(
    full_data: &[u8],
    shdrs: &[Elf32Shdr],
    phdrs: &[Elf32Phdr],
    endian: Endian,
) -> HashMap<u64, i64> {
    let mut addends = HashMap::new();
    let Some(tls) = phdrs.iter().find(|phdr| phdr.p_type == PT_TLS) else {
        return addends;
    };
    let align = u64::from(tls.p_align.max(1));
    let block = u64::from(tls.p_memsz).div_ceil(align).saturating_mul(align);
    let reader = ByteReader::new(full_data, endian);
    for shdr in shdrs.iter().filter(|shdr| shdr.sh_type == SHT_REL) {
        let Some(target) = shdrs.get(shdr.sh_info as usize) else {
            continue;
        };
        let Some(symtab) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let entry_size = if shdr.sh_entsize > 0 {
            shdr.sh_entsize as usize
        } else {
            8
        };
        let symbol_size = if symtab.sh_entsize > 0 {
            symtab.sh_entsize as usize
        } else {
            Elf32Sym::SIZE
        };
        let count = (shdr.sh_size as usize).checked_div(entry_size).unwrap_or(0);
        for index in 0..count {
            let Some(offset) = relocation_entry_offset(
                shdr.sh_offset as usize,
                index,
                entry_size,
                full_data.len(),
            ) else {
                break;
            };
            let (Ok(site), Ok(info)) = (reader.u32(offset), reader.u32(offset + 4)) else {
                break;
            };
            if info & 0xFF != R_386_TLS_LE {
                continue;
            }
            let Some(field) = site
                .checked_sub(target.sh_addr)
                .filter(|&field| field < target.sh_size)
                .and_then(|field| target.sh_offset.checked_add(field))
                .and_then(|at| reader.i32(at as usize).ok())
            else {
                continue;
            };
            let Some(symbol) = relocation_entry_offset(
                symtab.sh_offset as usize,
                (info >> 8) as usize,
                symbol_size,
                full_data.len(),
            )
            .and_then(|at| Elf32Sym::parse(&reader, at).ok()) else {
                continue;
            };
            let thread_offset = i64::from(symbol.st_value).wrapping_sub(block as i64);
            addends.insert(
                u64::from(site),
                i64::from(field).wrapping_sub(thread_offset),
            );
        }
    }
    addends
}

/// What the link would write for `R_386_32`, `R_386_PC32`, `R_386_PLT32` and
/// `R_386_GOTOFF`. The GOT base is taken as zero, so a `GOTOFF` field holds
/// the symbol's address: the register that adds the base is the one the
/// reader drops.
pub(super) fn i386_relocation_patches_32(
    full_data: &[u8],
    shdrs: &[Elf32Shdr],
    section_addresses: &[u64],
    endian: Endian,
    externals: &ExternalSlots,
) -> I386Patches {
    let reader = ByteReader::new(full_data, endian);
    let mut patches = I386Patches {
        words: Vec::new(),
        implicit_addends: HashMap::new(),
    };
    for shdr in shdrs
        .iter()
        .filter(|shdr| matches!(shdr.sh_type, SHT_REL | SHT_RELA))
    {
        let Some(target_section) = shdrs.get(shdr.sh_info as usize) else {
            continue;
        };
        if (u64::from(target_section.sh_flags) & SHF_ALLOC) == 0 || target_section.sh_size == 0 {
            continue;
        }
        let Some(target_base) = section_addresses.get(shdr.sh_info as usize).copied() else {
            continue;
        };
        let Some(symtab) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let entry_size = if shdr.sh_entsize > 0 {
            shdr.sh_entsize as usize
        } else if shdr.sh_type == SHT_RELA {
            12
        } else {
            8
        };
        let count = (shdr.sh_size as usize).checked_div(entry_size).unwrap_or(0);
        let start = shdr.sh_offset as usize;
        for index in 0..count {
            let Some(offset) = relocation_entry_offset(start, index, entry_size, full_data.len())
            else {
                break;
            };
            let (Ok(r_offset), Ok(r_info)) = (reader.u32(offset), reader.u32(offset + 4)) else {
                break;
            };
            let reloc_type = r_info & 0xff;
            if !matches!(
                reloc_type,
                R_386_32
                    | R_386_PC32
                    | R_386_PLT32
                    | R_386_GOTOFF
                    | R_386_GOT32
                    | R_386_GOT32X
                    | R_386_TLS_LE
            ) {
                continue;
            }
            let Some(patch_offset) = u64::from(target_section.sh_offset)
                .checked_add(u64::from(r_offset))
                .and_then(|value| usize::try_from(value).ok())
            else {
                continue;
            };
            let place = target_base.saturating_add(u64::from(r_offset));
            let addend = if shdr.sh_type == SHT_RELA {
                let Ok(addend) = reader.i32(offset + 8) else {
                    break;
                };
                i64::from(addend)
            } else {
                let Ok(addend) = reader.i32(patch_offset) else {
                    continue;
                };
                patches.implicit_addends.insert(place, i64::from(addend));
                i64::from(addend)
            };
            // GOT slots and thread offsets are not laid out: the addend is
            // recorded and the field keeps it.
            if matches!(reloc_type, R_386_GOT32 | R_386_GOT32X | R_386_TLS_LE) {
                continue;
            }
            let symbol_index = (r_info >> 8) as usize;
            let Some(symbol_value) =
                symbol_value_32(full_data, symtab, section_addresses, symbol_index, endian)
                    .or_else(|| externals.symbol(shdr.sh_link as usize, symbol_index))
            else {
                continue;
            };
            let mut value = (symbol_value as i128).wrapping_add(i128::from(addend));
            if matches!(reloc_type, R_386_PC32 | R_386_PLT32) {
                value = value.wrapping_sub(place as i128);
            }
            patches.words.push((patch_offset, value as u32));
        }
    }
    patches
}

pub(super) fn x86_64_relocation_patches_64(
    full_data: &[u8],
    shdrs: &[Elf64Shdr],
    section_addresses: &[u64],
    endian: Endian,
    externals: &ExternalSlots,
) -> (Vec<(usize, u64)>, Vec<(usize, u32)>) {
    let reader = ByteReader::new(full_data, endian);
    let mut patches_64 = Vec::new();
    let mut patches_32 = Vec::new();
    for shdr in shdrs.iter().filter(|shdr| shdr.sh_type == SHT_RELA) {
        let Some(target_section) = shdrs.get(shdr.sh_info as usize) else {
            continue;
        };
        if (target_section.sh_flags & SHF_ALLOC) == 0 || target_section.sh_size == 0 {
            continue;
        }
        let Some(symtab) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let entry_size = if shdr.sh_entsize > 0 {
            shdr.sh_entsize as usize
        } else {
            24
        };
        let count = (shdr.sh_size as usize).checked_div(entry_size).unwrap_or(0);
        let start = shdr.sh_offset as usize;
        for index in 0..count {
            let Some(offset) = relocation_entry_offset(start, index, entry_size, full_data.len())
            else {
                break;
            };
            let Ok(r_offset) = reader.u64(offset) else {
                break;
            };
            let Ok(r_info) = reader.u64(offset + 8) else {
                break;
            };
            let Ok(addend_raw) = reader.u64(offset + 16) else {
                break;
            };
            let addend = addend_raw as i64;
            let reloc_type = (r_info & 0xffff_ffff) as u32;
            let symbol_index = (r_info >> 32) as usize;

            // if reloc_type == R_X86_64_64 || reloc_type == R_X86_64_32 || reloc_type == R_X86_64_32S || reloc_type == R_X86_64_PC32 {
            //     println!(
            //         "[reloc-all] index: {}, type: {}, symbol_idx: {}, r_offset: 0x{:x}, addend: {}",
            //         index, reloc_type, symbol_index, r_offset, addend
            //     );
            // }

            let Some(symbol_value) =
                symbol_value_64(full_data, symtab, section_addresses, symbol_index, endian)
                    .or_else(|| externals.symbol(shdr.sh_link as usize, symbol_index))
            else {
                // if reloc_type == R_X86_64_64 || reloc_type == R_X86_64_32 || reloc_type == R_X86_64_32S || reloc_type == R_X86_64_PC32 {
                //     println!("[reloc-fail] symbol_value_64 returned None for symbol_idx: {}", symbol_index);
                // }
                continue;
            };

            let patch_offset = target_section
                .sh_offset
                .checked_add(r_offset)
                .and_then(|val| usize::try_from(val).ok());
            let Some(patch_offset) = patch_offset else {
                continue;
            };

            // if reloc_type == R_X86_64_64 || reloc_type == R_X86_64_32 || reloc_type == R_X86_64_32S || reloc_type == R_X86_64_PC32 {
            //     let value = (symbol_value as i128).wrapping_add(addend as i128);
            //     println!(
            //         "[reloc-success] final_val: 0x{:x}, patch_offset: 0x{:x}",
            //         value, patch_offset
            //     );
            // }

            match reloc_type {
                R_X86_64_64 => {
                    let value = (symbol_value as i128).wrapping_add(addend as i128) as u64;
                    patches_64.push((patch_offset, value));
                }
                R_X86_64_32 | R_X86_64_32S => {
                    let value = (symbol_value as i128).wrapping_add(addend as i128) as u32;
                    patches_32.push((patch_offset, value));
                }
                R_X86_64_PC32 | R_X86_64_PLT32 => {
                    let Some(target_base) = section_addresses.get(shdr.sh_info as usize).copied()
                    else {
                        continue;
                    };
                    let place = target_base.saturating_add(r_offset);
                    let value = (symbol_value as i128)
                        .wrapping_add(addend as i128)
                        .wrapping_sub(place as i128) as u32;
                    patches_32.push((patch_offset, value));
                }
                _ => {}
            }
        }
    }
    (patches_64, patches_32)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One `.text` section, one defined function symbol at `.text + 0x20`, and a
    /// single RELA entry of `reloc_type` at `.text + 1` (the rel32 of an `e8`).
    fn patches_for(reloc_type: u32) -> (Vec<(usize, u64)>, Vec<(usize, u32)>) {
        let mut data = vec![0u8; 0x400];
        // .symtab at 0x100: entry 1 = GLOBAL FUNC, shndx 1 (.text), value 0x20.
        let sym = 0x100 + 24;
        data[sym + 4] = 0x12;
        data[sym + 6..sym + 8].copy_from_slice(&1u16.to_le_bytes());
        data[sym + 8..sym + 16].copy_from_slice(&0x20u64.to_le_bytes());
        // .rela at 0x200: r_offset 1, symbol 1, addend -4.
        data[0x200..0x208].copy_from_slice(&1u64.to_le_bytes());
        data[0x208..0x210].copy_from_slice(&((1u64 << 32) | u64::from(reloc_type)).to_le_bytes());
        data[0x210..0x218].copy_from_slice(&(-4i64).to_le_bytes());

        let shdr = |sh_type, sh_flags, sh_offset, sh_size, sh_link, sh_info| Elf64Shdr {
            sh_name: 0,
            sh_type,
            sh_flags,
            sh_addr: 0,
            sh_offset,
            sh_size,
            sh_link,
            sh_info,
            sh_addralign: 1,
            sh_entsize: 24,
        };
        let shdrs = vec![
            shdr(0, 0, 0, 0, 0, 0),
            shdr(1, SHF_ALLOC, 0x300, 0x10, 0, 0), // .text
            shdr(2, 0, 0x100, 48, 0, 0),           // .symtab
            shdr(SHT_RELA, 0, 0x200, 24, 2, 1),    // .rela.text -> .text
        ];
        let section_addresses = [0, 0x100000, 0, 0];
        x86_64_relocation_patches_64(
            &data,
            &shdrs,
            &section_addresses,
            Endian::Little,
            &ExternalSlots::default(),
        )
    }

    #[test]
    fn a_pc_relative_call_is_patched_whether_it_is_pc32_or_plt32() {
        // S + A - P = 0x100020 - 4 - 0x100001.
        let expected = vec![(0x301usize, 0x1bu32)];
        assert_eq!(patches_for(R_X86_64_PC32).1, expected);
        // Modern compilers emit PLT32 for `call`; it used to be dropped.
        assert_eq!(patches_for(R_X86_64_PLT32).1, expected);
    }

    #[test]
    fn a_relocation_type_it_does_not_apply_patches_nothing() {
        assert!(patches_for(9999).0.is_empty());
        assert!(patches_for(9999).1.is_empty());
    }

    #[test]
    fn aarch64_relocation_encodings_patch_adrp_lo12_and_branches() {
        // adrp x0, 0 -> target page +0x2000 from place 0x1004 (page delta = +0x1000, imm21 = 1)
        let adrp = apply_aarch64_relocation_to_word(
            0x9000_0000,
            R_AARCH64_ADR_PREL_PG_HI21,
            0x2034,
            0x1004,
            0,
        )
        .expect("adrp patched");
        assert_eq!(adrp, 0xb000_0000);

        // add x0, x0, #0 -> lo12 = 0x034
        let add = apply_aarch64_relocation_to_word(
            0x9100_0000,
            R_AARCH64_ADD_ABS_LO12_NC,
            0x2034,
            0x1008,
            0,
        )
        .expect("add patched");
        assert_eq!(add, 0x9100_d000);

        // ldr x0, [x0, #0] -> lo12 = 0x040 scaled by 8 -> imm12 = 8
        let ldr64 = apply_aarch64_relocation_to_word(
            0xf940_0000,
            R_AARCH64_LDST64_ABS_LO12_NC,
            0x2040,
            0x100c,
            0,
        )
        .expect("ldr64 patched");
        assert_eq!(ldr64, 0xf940_2000);

        // ldr w0, [x0, #0] -> lo12 = 0x044 scaled by 4 -> imm12 = 0x11
        let ldr32 = apply_aarch64_relocation_to_word(
            0xb940_0000,
            R_AARCH64_LDST32_ABS_LO12_NC,
            0x2044,
            0x100c,
            0,
        )
        .expect("ldr32 patched");
        assert_eq!(ldr32, 0xb940_4400);

        // bl .+0x20 from 0x1000 -> imm26 = 8
        let bl = apply_aarch64_relocation_to_word(0x9400_0000, R_AARCH64_CALL26, 0x1020, 0x1000, 0)
            .expect("bl patched");
        assert_eq!(bl, 0x9400_0008);

        // b .-0x10 from 0x1010 -> imm26 = -4 (0x03ff_fffc)
        let b = apply_aarch64_relocation_to_word(0x1400_0000, R_AARCH64_JUMP26, 0x1000, 0x1010, 0)
            .expect("b patched");
        assert_eq!(b, 0x17ff_fffc);

        assert_eq!(
            apply_aarch64_relocation_to_word(0, 9999, 0x1000, 0x1000, 0),
            None
        );
    }

    #[test]
    fn aarch64_relocation_patches_64_applies_abs64_and_call26() {
        let mut data = vec![0u8; 0x400];
        // .symtab entry 1: GLOBAL FUNC, shndx 1 (.text), value 0x20
        let sym = 0x100 + 24;
        data[sym + 4] = 0x12;
        data[sym + 6..sym + 8].copy_from_slice(&1u16.to_le_bytes());
        data[sym + 8..sym + 16].copy_from_slice(&0x20u64.to_le_bytes());
        // .rela.text entry 0: R_AARCH64_CALL26 at .text+0 -> sym 1
        data[0x200..0x208].copy_from_slice(&0u64.to_le_bytes());
        data[0x208..0x210]
            .copy_from_slice(&((1u64 << 32) | u64::from(R_AARCH64_CALL26)).to_le_bytes());
        data[0x210..0x218].copy_from_slice(&0i64.to_le_bytes());
        // .rela.text entry 1: R_AARCH64_ABS64 at .text+8 -> sym 1 + 4
        data[0x218..0x220].copy_from_slice(&8u64.to_le_bytes());
        data[0x220..0x228]
            .copy_from_slice(&((1u64 << 32) | u64::from(R_AARCH64_ABS64)).to_le_bytes());
        data[0x228..0x230].copy_from_slice(&4i64.to_le_bytes());
        // Placeholder `bl #0` at .text+0
        data[0x300..0x304].copy_from_slice(&0x9400_0000u32.to_le_bytes());

        let shdr = |sh_type, sh_flags, sh_offset, sh_size, sh_link, sh_info| Elf64Shdr {
            sh_name: 0,
            sh_type,
            sh_flags,
            sh_addr: 0,
            sh_offset,
            sh_size,
            sh_link,
            sh_info,
            sh_addralign: 1,
            sh_entsize: 24,
        };
        let shdrs = vec![
            shdr(0, 0, 0, 0, 0, 0),
            shdr(1, SHF_ALLOC, 0x300, 0x20, 0, 0),
            shdr(2, 0, 0x100, 48, 0, 0),
            shdr(SHT_RELA, 0, 0x200, 48, 2, 1),
        ];
        let (p64, p32) = aarch64_relocation_patches_64(
            &data,
            &shdrs,
            &[0, 0x100000, 0, 0],
            Endian::Little,
            &ExternalSlots::default(),
        )
        .expect("well-formed relocations apply");
        assert_eq!(p64, vec![(0x308usize, 0x100024u64)]);
        assert_eq!(p32, vec![(0x300usize, 0x9400_0008u32)]);
    }

    /// One `.rela.text` entry in a 0x20-byte `.text` mapped at `base`, against
    /// a defined symbol at `symbol_value`; `rela_size` may claim more entries
    /// than the file holds.
    fn single_aarch64_relocation(
        reloc_type: u32,
        r_offset: u64,
        symbol_value: u64,
        rela_size: u64,
    ) -> Result<(Vec<(usize, u64)>, Vec<(usize, u32)>)> {
        single_aarch64_relocation_at(0x100000, reloc_type, r_offset, symbol_value, 0, rela_size)
    }

    fn single_aarch64_relocation_at(
        base: u64,
        reloc_type: u32,
        r_offset: u64,
        symbol_value: u64,
        addend: i64,
        rela_size: u64,
    ) -> Result<(Vec<(usize, u64)>, Vec<(usize, u32)>)> {
        let mut data = vec![0u8; 0x400];
        let sym = 0x100 + 24;
        data[sym + 4] = 0x12;
        data[sym + 6..sym + 8].copy_from_slice(&1u16.to_le_bytes());
        data[sym + 8..sym + 16].copy_from_slice(&symbol_value.to_le_bytes());
        data[0x200..0x208].copy_from_slice(&r_offset.to_le_bytes());
        data[0x208..0x210].copy_from_slice(&((1u64 << 32) | u64::from(reloc_type)).to_le_bytes());
        data[0x210..0x218].copy_from_slice(&addend.to_le_bytes());
        data[0x300..0x304].copy_from_slice(&0x9400_0000u32.to_le_bytes());
        let shdr = |sh_type, sh_flags, sh_offset, sh_size, sh_link, sh_info| Elf64Shdr {
            sh_name: 0,
            sh_type,
            sh_flags,
            sh_addr: 0,
            sh_offset,
            sh_size,
            sh_link,
            sh_info,
            sh_addralign: 1,
            sh_entsize: 24,
        };
        let shdrs = vec![
            shdr(0, 0, 0, 0, 0, 0),
            shdr(1, SHF_ALLOC, 0x300, 0x20, 0, 0),
            shdr(2, 0, 0x100, 48, 0, 0),
            shdr(SHT_RELA, 0, 0x200, rela_size, 2, 1),
        ];
        aarch64_relocation_patches_64(
            &data,
            &shdrs,
            &[0, base, 0, 0],
            Endian::Little,
            &ExternalSlots::default(),
        )
    }

    #[test]
    fn aarch64_patch_past_the_end_of_its_section_is_a_loader_error() {
        // 0x20-byte section: an 8-byte ABS64 may start at 0x18, not 0x1c.
        assert!(single_aarch64_relocation(R_AARCH64_ABS64, 0x18, 0x100020, 24).is_ok());
        let error = single_aarch64_relocation(R_AARCH64_ABS64, 0x1c, 0x100020, 24)
            .expect_err("ABS64 at 0x1c crosses the section end");
        assert!(error.to_string().contains("past the end"), "{error}");
        // A 4-byte word may start at 0x1c, not 0x20.
        assert!(single_aarch64_relocation(R_AARCH64_CALL26, 0x1c, 0x100040, 24).is_ok());
        assert!(single_aarch64_relocation(R_AARCH64_CALL26, 0x20, 0x100040, 24).is_err());
        // An offset near u64::MAX must not wrap into range.
        assert!(single_aarch64_relocation(R_AARCH64_ABS64, u64::MAX - 3, 0x100020, 24).is_err());
    }

    #[test]
    fn aarch64_branch_beyond_128_mib_is_a_loader_error_not_a_wrapped_branch() {
        // Target = section base + symbol value + addend; place = section base.
        let branch = |reloc_type, addend: i64| {
            single_aarch64_relocation_at(0x2000_0000, reloc_type, 0, 0, addend, 24)
        };
        let reach = 1i64 << 27;
        // The last word below +128 MiB and the first at -128 MiB encode.
        assert!(branch(R_AARCH64_CALL26, reach - 4).is_ok());
        assert!(branch(R_AARCH64_JUMP26, -reach).is_ok());
        // One word further either way would wrap to an unrelated address.
        let far = branch(R_AARCH64_CALL26, reach).expect_err("+128 MiB is out of range");
        assert!(far.to_string().contains("cannot reach"), "{far}");
        assert!(branch(R_AARCH64_JUMP26, reach + 0x1000).is_err());
        assert!(branch(R_AARCH64_CALL26, -reach - 4).is_err());
        // A misaligned target cannot be encoded either.
        assert!(branch(R_AARCH64_CALL26, 2).is_err());
        // The word encoder refuses what the patcher reports.
        assert_eq!(
            apply_aarch64_relocation_to_word(
                0x9400_0000,
                R_AARCH64_CALL26,
                0x2000_0000 + (1 << 27),
                0x2000_0000,
                0
            ),
            None
        );
    }

    #[test]
    fn aarch64_truncated_relocation_table_is_a_loader_error() {
        // The header claims 100 entries; the file holds the one that was written.
        let error = single_aarch64_relocation(R_AARCH64_ABS64, 0, 0x100020, 24 * 100)
            .expect_err("entry 1 lies past the end of the file");
        assert!(error.to_string().contains("truncated"), "{error}");
    }
}
