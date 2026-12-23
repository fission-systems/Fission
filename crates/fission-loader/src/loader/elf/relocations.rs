use super::symbols::{entry_offset, symbol_name_32, symbol_string_table_32};
use super::*;

/// True for a dynamic-link import slot relocation (a GOT slot the dynamic
/// linker fills with an imported symbol's address: `GLOB_DAT` / `JUMP_SLOT`).
///
/// Relocation type numbers are per machine: 6 and 7 are the x86 pair but
/// RISC-V's TLS module ids, and ARM's `JUMP_SLOT` is 22. A machine not listed
/// names no import slot rather than borrowing another machine's numbers.
/// Values: the psABI of each machine (as in `elf.h`).
pub(super) fn is_elf_import_reloc_type(machine: u16, r_type: u32) -> bool {
    match machine {
        EM_X86_64 => matches!(r_type, R_X86_64_GLOB_DAT | R_X86_64_JUMP_SLOT),
        EM_386 => matches!(r_type, R_386_GLOB_DAT | R_386_JMP_SLOT),
        EM_AARCH64 => matches!(r_type, R_AARCH64_GLOB_DAT | R_AARCH64_JUMP_SLOT),
        EM_ARM => matches!(r_type, R_ARM_GLOB_DAT | R_ARM_JUMP_SLOT),
        EM_PPC | EM_PPC64 => matches!(r_type, R_PPC_GLOB_DAT | R_PPC_JMP_SLOT),
        EM_RISCV => r_type == R_RISCV_JUMP_SLOT,
        EM_LOONGARCH => r_type == R_LARCH_JUMP_SLOT,
        EM_MIPS => matches!(r_type, R_MIPS_GLOB_DAT | R_MIPS_JUMP_SLOT),
        EM_S390 => matches!(r_type, R_390_GLOB_DAT | R_390_JMP_SLOT),
        _ => false,
    }
}

/// Resolve relocation site VA.
/// ET_REL: section base + r_offset; ET_EXEC/ET_DYN: r_offset is already VA.
fn elf_reloc_site_addr(is_relocatable: bool, section_base: u64, r_offset: u64) -> u64 {
    if is_relocatable {
        section_base.saturating_add(r_offset)
    } else {
        r_offset
    }
}

/// Populate `iat_symbols` from ELF JUMP_SLOT / GLOB_DAT relocations (GOT slots).
///
/// Keys are guest virtual addresses of the GOT/PLT slots so the emulator can
/// patch them like PE IAT entries.
pub(super) fn parse_elf_iat_symbols_64(
    full_data: &[u8],
    shdrs: &[Elf64Shdr],
    section_addresses: &[u64],
    is_relocatable: bool,
    endian: Endian,
    machine: u16,
    out: &mut HashMap<u64, String>,
) {
    let reader = ByteReader::new(full_data, endian);
    for shdr in shdrs
        .iter()
        .filter(|shdr| matches!(shdr.sh_type, SHT_RELA | SHT_REL))
    {
        let section_base = section_addresses
            .get(shdr.sh_info as usize)
            .copied()
            .unwrap_or(0);
        let Some(symtab) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let Some(strtab) = symbol_string_table_64(full_data, shdrs, symtab) else {
            continue;
        };
        let entry_size = if shdr.sh_entsize > 0 {
            shdr.sh_entsize as usize
        } else if shdr.sh_type == SHT_RELA {
            24
        } else {
            16
        };
        let count = (shdr.sh_size as usize).checked_div(entry_size).unwrap_or(0);
        let start = shdr.sh_offset as usize;
        for index in 0..count {
            let Some(offset) = entry_offset(full_data.len(), start, index, entry_size) else {
                break;
            };
            let Ok(r_offset) = reader.u64(offset) else {
                break;
            };
            let Ok(r_info) = reader.u64(offset + 8) else {
                break;
            };
            let r_type = (r_info & 0xffff_ffff) as u32;
            if !is_elf_import_reloc_type(machine, r_type) {
                continue;
            }
            let sym_index = (r_info >> 32) as usize;
            let Some(name) = symbol_name_64(full_data, symtab, strtab, sym_index, endian) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            // Strip version suffix: puts@GLIBC_2.2.5 → puts
            let bare = name.split('@').next().unwrap_or(&name).to_string();
            let addr = elf_reloc_site_addr(is_relocatable, section_base, r_offset);
            out.entry(addr).or_insert(bare);
        }
    }
}

pub(super) fn parse_elf_iat_symbols_32(
    full_data: &[u8],
    shdrs: &[Elf32Shdr],
    section_addresses: &[u64],
    is_relocatable: bool,
    endian: Endian,
    machine: u16,
    out: &mut HashMap<u64, String>,
) {
    let reader = ByteReader::new(full_data, endian);
    for shdr in shdrs
        .iter()
        .filter(|shdr| matches!(shdr.sh_type, SHT_RELA | SHT_REL))
    {
        let section_base = section_addresses
            .get(shdr.sh_info as usize)
            .copied()
            .unwrap_or(0);
        let Some(symtab) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let Some(strtab) = symbol_string_table_32(full_data, shdrs, symtab) else {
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
            let Some(offset) = entry_offset(full_data.len(), start, index, entry_size) else {
                break;
            };
            let Ok(r_offset) = reader.u32(offset) else {
                break;
            };
            let Ok(r_info) = reader.u32(offset + 4) else {
                break;
            };
            let r_type = r_info & 0xff;
            if !is_elf_import_reloc_type(machine, r_type) {
                continue;
            }
            let sym_index = (r_info >> 8) as usize;
            let Some(name) = symbol_name_32(full_data, symtab, strtab, sym_index, endian) else {
                continue;
            };
            if name.is_empty() {
                continue;
            }
            let bare = name.split('@').next().unwrap_or(&name).to_string();
            let addr = elf_reloc_site_addr(is_relocatable, section_base, r_offset as u64);
            out.entry(addr).or_insert(bare);
        }
    }
}

/// Decode a single `jmp *disp32(...)` (opcode `ff 25`) indirect-jump stub
/// starting anywhere in `stub_bytes`, returning the GOT slot address it
/// dereferences. Scans for the opcode rather than assuming a fixed layout:
/// toolchains vary on whether a `bnd` prefix (`f2`) or a leading `endbr64`
/// (`f3 0f 1e fa`, CET) precedes it, and PLT0 -- the lazy-binding resolver
/// stub, not a real import -- starts with `ff 35` (push), not `ff 25`, so it
/// never matches here.
pub(super) fn decode_plt_stub_got_slot(
    stub_addr: u64,
    stub_bytes: &[u8],
    rip_relative: bool,
) -> Option<u64> {
    for start in 0..stub_bytes.len().checked_sub(5)? {
        if stub_bytes[start] != 0xff || stub_bytes[start + 1] != 0x25 {
            continue;
        }
        let disp_off = start + 2;
        let disp_bytes: [u8; 4] = stub_bytes.get(disp_off..disp_off + 4)?.try_into().ok()?;
        let disp = i32::from_le_bytes(disp_bytes);
        return Some(if rip_relative {
            // x86-64: RIP-relative, RIP is the address right after this
            // instruction's 4-byte displacement operand.
            stub_addr
                .wrapping_add(disp_off as u64)
                .wrapping_add(4)
                .wrapping_add(disp as i64 as u64)
        } else {
            // i386: the operand is an absolute GOT slot address.
            disp as u32 as u64
        });
    }
    None
}

/// Resolve `.plt`/`.plt.sec` indirect-jump stubs to the import name their
/// GOT slot holds, and return synthetic `FunctionInfo` entries for each
/// stub at its *real* address.
///
/// The dynsym-derived import `FunctionInfo` entries created elsewhere in
/// this loader live at a synthetic address space (`ELF_EXTERNAL_IMAGE_BASE
/// + ...`), not at the PLT stub address a `call`/`jmp` instruction in the
/// binary's own code actually targets -- and a PLT-indirected call is the
/// *only* way a dynamically-imported function is ever called on ELF. So
/// without this, a call through the PLT was never resolvable to its import
/// name at all, regardless of how good FID/symbol matching elsewhere was.
/// Confirmed on a real sample-set ELF (bin_000.elf): `select`, `read`,
/// `close`, `pause` all called through `.plt.sec` stubs, none resolved to a
/// name; every one of the 106 dynamic imports fell back to `sub_<addr>`.
///
/// Decoded for x86, x86-64, AArch64, ARM/Thumb-2, RISC-V, LoongArch, MIPS and s390x (`plt.rs`); other machines'
/// PLT encodings are not decoded and keep their unnamed stubs.
/// Byte order of the instructions in `.plt`, which is the image's data order
/// except for ARM BE8, where code stays little-endian under big-endian data.
pub(super) fn plt_instruction_endian(machine: u16, e_flags: u32, data_endian: Endian) -> Endian {
    if machine == EM_ARM && e_flags & EF_ARM_BE8 != 0 {
        Endian::Little
    } else {
        data_endian
    }
}

pub(super) fn resolve_elf_plt_stub_imports(
    full_data: &[u8],
    sections: &[SectionInfo],
    machine: u16,
    endian: Endian,
    iat_symbols: &HashMap<u64, String>,
) -> Vec<FunctionInfo> {
    let mut out = Vec::new();
    let got_plt = sections
        .iter()
        .find(|section| section.name == ".got.plt")
        .map(|section| section.virtual_address);
    for section in sections {
        if !section.is_executable || !matches!(section.name.as_str(), ".plt" | ".plt.sec") {
            continue;
        }
        let start = section.file_offset as usize;
        let end = start.saturating_add(section.file_size as usize);
        let Some(section_bytes) = full_data.get(start..end) else {
            continue;
        };
        for entry in plt::decode_entries(
            machine,
            section.virtual_address,
            section_bytes,
            got_plt,
            endian,
        ) {
            let Some(name) = iat_symbols.get(&entry.got_slot) else {
                continue;
            };
            out.push(FunctionInfo {
                name: name.clone(),
                address: entry.address,
                size: entry.size,
                is_export: false,
                is_import: true,
                origin: Some("elf-plt-stub".to_string()),
                kind: Some("import_thunk".to_string()),
                source_section: Some(section.name.clone()),
                external_library: None,
                is_thunk_like: true,
                thunk_target: None,
            });
        }
    }
    out
}

/// A PLT stub whose symbol this module defines is a thunk to that
/// definition, not an import.
///
/// A shared object built without `-Bsymbolic` calls its own exported
/// functions through the PLT, so they stay interposable: the stub's GOT slot
/// carries a `JUMP_SLOT` for a symbol the same `.dynsym` defines. Reading every
/// such stub as an import listed a library's own API among what it imports
/// and left the call pointing at a stub with no way to the body. The stub
/// keeps its address and name; it becomes a `plt_thunk` whose
/// `thunk_target` is the definition. Only an unambiguous definition (one
/// address for the name) is linked.
pub(super) fn link_plt_stubs_to_local_definitions(
    mut stubs: Vec<FunctionInfo>,
    functions: &[FunctionInfo],
) -> Vec<FunctionInfo> {
    let bare = |name: &str| name.split('@').next().unwrap_or(name).to_string();
    let mut definitions: HashMap<String, Option<u64>> = HashMap::new();
    for function in functions {
        if function.is_import || function.is_thunk_like || function.address == 0 {
            continue;
        }
        if !matches!(
            function.origin.as_deref(),
            Some("elf-dynsym" | "elf-symtab")
        ) {
            continue;
        }
        definitions
            .entry(bare(&function.name))
            .and_modify(|seen| {
                if *seen != Some(function.address) {
                    *seen = None;
                }
            })
            .or_insert(Some(function.address));
    }
    for stub in &mut stubs {
        if let Some(Some(definition)) = definitions.get(&bare(&stub.name))
            && *definition != stub.address
        {
            stub.is_import = false;
            stub.kind = Some("plt_thunk".to_string());
            stub.thunk_target = Some(*definition);
        }
    }
    stubs
}

pub(super) fn parse_relocation_symbols_64(
    full_data: &[u8],
    shdrs: &[Elf64Shdr],
    section_addresses: &[u64],
    is_relocatable: bool,
    out: &mut HashMap<u64, String>,
    endian: Endian,
) {
    let reader = ByteReader::new(full_data, endian);
    for shdr in shdrs
        .iter()
        .filter(|shdr| matches!(shdr.sh_type, SHT_RELA | SHT_REL))
    {
        let target_base = if is_relocatable {
            let Some(base) = section_addresses.get(shdr.sh_info as usize).copied() else {
                continue;
            };
            base
        } else {
            0
        };
        let Some(symtab) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let Some(strtab) = symbol_string_table_64(full_data, shdrs, symtab) else {
            continue;
        };
        let entry_size = if shdr.sh_entsize > 0 {
            shdr.sh_entsize as usize
        } else if shdr.sh_type == SHT_RELA {
            24
        } else {
            16
        };
        let count = (shdr.sh_size as usize).checked_div(entry_size).unwrap_or(0);
        let start = shdr.sh_offset as usize;
        for index in 0..count {
            let Some(offset) = entry_offset(full_data.len(), start, index, entry_size) else {
                break;
            };
            let Ok(r_offset) = reader.u64(offset) else {
                break;
            };
            let Ok(r_info) = reader.u64(offset + 8) else {
                break;
            };
            let sym_index = (r_info >> 32) as usize;
            let Some(name) = symbol_name_64(full_data, symtab, strtab, sym_index, endian) else {
                continue;
            };
            let addr = elf_reloc_site_addr(is_relocatable, target_base, r_offset);
            out.entry(addr).or_insert(name);
        }
    }
}

pub(super) fn parse_relocation_symbols_32(
    full_data: &[u8],
    shdrs: &[Elf32Shdr],
    section_addresses: &[u64],
    is_relocatable: bool,
    out: &mut HashMap<u64, String>,
    endian: Endian,
) {
    let reader = ByteReader::new(full_data, endian);
    for shdr in shdrs
        .iter()
        .filter(|shdr| matches!(shdr.sh_type, SHT_RELA | SHT_REL))
    {
        let target_base = if is_relocatable {
            let Some(base) = section_addresses.get(shdr.sh_info as usize).copied() else {
                continue;
            };
            base
        } else {
            0
        };
        let Some(symtab) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let Some(strtab) = symbol_string_table_32(full_data, shdrs, symtab) else {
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
            let Some(offset) = entry_offset(full_data.len(), start, index, entry_size) else {
                break;
            };
            let Ok(r_offset) = reader.u32(offset) else {
                break;
            };
            let Ok(r_info) = reader.u32(offset + 4) else {
                break;
            };
            let sym_index = (r_info >> 8) as usize;
            let Some(name) = symbol_name_32(full_data, symtab, strtab, sym_index, endian) else {
                continue;
            };
            let addr = elf_reloc_site_addr(is_relocatable, target_base, r_offset as u64);
            out.entry(addr).or_insert(name);
        }
    }
}

pub(super) fn parse_relocations_64(
    full_data: &[u8],
    shdrs: &[Elf64Shdr],
    section_addresses: &[u64],
    is_relocatable: bool,
    endian: Endian,
) -> Vec<crate::loader::types::RelocationEntry> {
    let reader = ByteReader::new(full_data, endian);
    let mut relocs = Vec::new();
    for shdr in shdrs
        .iter()
        .filter(|shdr| matches!(shdr.sh_type, SHT_RELA | SHT_REL))
    {
        // `r_offset` is a section offset only in a relocatable object; in an
        // executable or shared object it is already a virtual address.
        let target_base = if is_relocatable {
            let Some(base) = section_addresses.get(shdr.sh_info as usize).copied() else {
                continue;
            };
            base
        } else {
            0
        };
        let symtab = shdrs.get(shdr.sh_link as usize);
        let strtab = symtab.and_then(|sym| symbol_string_table_64(full_data, shdrs, sym));

        let entry_size = if shdr.sh_entsize > 0 {
            shdr.sh_entsize as usize
        } else if shdr.sh_type == SHT_RELA {
            24
        } else {
            16
        };
        let count = (shdr.sh_size as usize).checked_div(entry_size).unwrap_or(0);
        let start = shdr.sh_offset as usize;
        for index in 0..count {
            let Some(offset) = entry_offset(full_data.len(), start, index, entry_size) else {
                break;
            };
            let Ok(r_offset) = reader.u64(offset) else {
                break;
            };
            let Ok(r_info) = reader.u64(offset + 8) else {
                break;
            };
            let r_type = (r_info & 0xFFFFFFFF) as u32;
            let sym_index = (r_info >> 32) as usize;

            let addend = if shdr.sh_type == SHT_RELA {
                reader.i64(offset + 16).unwrap_or(0)
            } else {
                0
            };

            let symbol_name = symtab.and_then(|sym| {
                strtab
                    .and_then(|str_tab| symbol_name_64(full_data, sym, str_tab, sym_index, endian))
            });

            let address = target_base.saturating_add(r_offset);
            let size = match r_type {
                1 => 8,               // R_X86_64_64
                2 | 4 | 10 | 11 => 4, // R_X86_64_PC32 / PLT32 / 32 / 32S
                _ => 8,
            };

            let symbol_address = symtab.and_then(|sym| {
                relocation_patches::defined_symbol_address_64(
                    full_data,
                    sym,
                    section_addresses,
                    is_relocatable,
                    sym_index,
                    endian,
                )
            });

            relocs.push(crate::loader::types::RelocationEntry {
                address,
                r_type,
                size,
                addend,
                symbol_name,
                symbol_address,
            });
        }
    }
    relocs
}

pub(super) fn parse_relocations_32(
    full_data: &[u8],
    shdrs: &[Elf32Shdr],
    section_addresses: &[u64],
    is_relocatable: bool,
    endian: Endian,
) -> Vec<crate::loader::types::RelocationEntry> {
    let reader = ByteReader::new(full_data, endian);
    let mut relocs = Vec::new();
    for shdr in shdrs
        .iter()
        .filter(|shdr| matches!(shdr.sh_type, SHT_RELA | SHT_REL))
    {
        // `r_offset` is a section offset only in a relocatable object; in an
        // executable or shared object it is already a virtual address.
        let target_base = if is_relocatable {
            let Some(base) = section_addresses.get(shdr.sh_info as usize).copied() else {
                continue;
            };
            base
        } else {
            0
        };
        let symtab = shdrs.get(shdr.sh_link as usize);
        let strtab = symtab.and_then(|sym| symbol_string_table_32(full_data, shdrs, sym));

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
            let Some(offset) = entry_offset(full_data.len(), start, index, entry_size) else {
                break;
            };
            let Ok(r_offset) = reader.u32(offset) else {
                break;
            };
            let Ok(r_info) = reader.u32(offset + 4) else {
                break;
            };
            let r_type = (r_info & 0xFF) as u32;
            let sym_index = (r_info >> 8) as usize;

            let addend = if shdr.sh_type == SHT_RELA {
                reader.i32(offset + 8).unwrap_or(0) as i64
            } else {
                0
            };

            let symbol_name = symtab.and_then(|sym| {
                strtab
                    .and_then(|str_tab| symbol_name_32(full_data, sym, str_tab, sym_index, endian))
            });

            let address = target_base.saturating_add(r_offset as u64);
            let size = match r_type {
                2 => 4, // R_ARM_ABS32
                _ => 4,
            };

            let symbol_address = symtab.and_then(|sym| {
                relocation_patches::defined_symbol_address_32(
                    full_data,
                    sym,
                    section_addresses,
                    is_relocatable,
                    sym_index,
                    endian,
                )
            });

            relocs.push(crate::loader::types::RelocationEntry {
                address,
                r_type,
                size,
                addend,
                symbol_name,
                symbol_address,
            });
        }
    }
    relocs
}
