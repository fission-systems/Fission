use crate::loader::reader::{ByteReader, Endian};
use crate::loader::types::{
    DataBuffer, FunctionInfo, LoadedBinary, LoadedBinaryBuilder, LoaderSymbolInfo,
    LoaderSymbolKind, SectionInfo, extract_cstring,
};
use crate::prelude::*;
use fission_core::architecture::select_elf_load_spec;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};

pub mod eh_frame;
pub mod lsda;
pub mod schema;
use schema::*;

mod packed_relocs;
mod plt;
mod relocation_patches;
use relocation_patches::{
    ExternalSlots, aarch64_relocation_patches_64, apply_u32_relocation_patches,
    apply_u64_relocation_patches, arm_relocation_patches_32, loongarch_relocation_patches_32,
    loongarch_relocation_patches_64, ppc64_function_descriptor_map_64,
    ppc64_linked_function_descriptor_map_64, riscv_relocation_patches_64,
    x86_64_relocation_patches_64,
};
#[cfg(test)]
use relocation_patches::{
    apply_arm_relocation_to_word, apply_loongarch_relocation_to_word,
    apply_riscv_relocation_to_word, arm_branch_addend, symbol_value_32, symbol_value_64,
};
pub struct ElfLoader;

/// A loadable ELF program-header range, retaining the file/virtual-coordinate
/// pair needed to correlate an ELF image with process mappings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElfLoadSegment {
    /// Byte offset of the segment in the ELF file.
    pub file_offset: u64,
    /// ELF virtual address corresponding to `file_offset`.
    pub virtual_address: u64,
    /// Number of file-backed bytes in the segment.
    pub file_size: u64,
    /// Number of bytes occupied in memory, including any zero-filled tail.
    pub memory_size: u64,
}

const ET_REL: u16 = 1;
const PT_LOAD: u32 = 1;
const PF_X: u32 = 0x1;
const PF_W: u32 = 0x2;
const PF_R: u32 = 0x4;
const SHT_SYMTAB: u32 = 2;
const SHT_RELA: u32 = 4;
const SHT_REL: u32 = 9;
const SHT_DYNSYM: u32 = 11;
const SHF_WRITE: u64 = 0x1;
const SHF_ALLOC: u64 = 0x2;
const SHF_EXECINSTR: u64 = 0x4;
const SHT_NOBITS: u32 = 8;
const SHN_UNDEF: u16 = 0;
const _SHN_LORESERVE: u16 = 0xff00;
const SHN_XINDEX: u16 = 0xffff;
const PN_XNUM: u16 = 0xffff;
const SHN_ABS: u16 = 0xfff1;
const STT_NOTYPE: u8 = 0;
const STT_OBJECT: u8 = 1;
const STT_FUNC: u8 = 2;
const STB_LOCAL: u8 = 0;
const STB_GLOBAL: u8 = 1;
const STB_WEAK: u8 = 2;
const EM_MIPS: u16 = 8;
const EM_PPC: u16 = 20;
const EM_PPC64: u16 = 21;
const EM_S390: u16 = 22;
const EM_ARM: u16 = 40;
const EM_RISCV: u16 = 243;
const EM_LOONGARCH: u16 = 258;
const EM_386: u16 = 3;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
const R_X86_64_64: u32 = 1;
const R_X86_64_PC32: u32 = 2;
/// A call/jump to a symbol through the PLT; against a symbol defined in the same
/// object it is `S + A - P`, exactly `R_X86_64_PC32`.
const R_X86_64_PLT32: u32 = 4;
const R_X86_64_GLOB_DAT: u32 = 6;
const R_X86_64_JUMP_SLOT: u32 = 7;
const R_X86_64_32: u32 = 10;
const R_X86_64_32S: u32 = 11;
// i386 uses the same type ids as x86_64 for GLOB_DAT/JMP_SLOT (6/7).
// AArch64 dynamic import slots
const R_AARCH64_ABS64: u32 = 257;
const R_AARCH64_ABS32: u32 = 258;
const R_AARCH64_PREL32: u32 = 261;
const R_AARCH64_ADR_PREL_PG_HI21: u32 = 275;
const R_AARCH64_ADD_ABS_LO12_NC: u32 = 277;
const R_AARCH64_LDST8_ABS_LO12_NC: u32 = 278;
const R_AARCH64_JUMP26: u32 = 282;
const R_AARCH64_CALL26: u32 = 283;
const R_AARCH64_LDST16_ABS_LO12_NC: u32 = 284;
const R_AARCH64_LDST32_ABS_LO12_NC: u32 = 285;
const R_AARCH64_LDST64_ABS_LO12_NC: u32 = 286;
const R_AARCH64_LDST128_ABS_LO12_NC: u32 = 299;
const R_AARCH64_GLOB_DAT: u32 = 1025;
const R_AARCH64_JUMP_SLOT: u32 = 1026;
const R_386_GLOB_DAT: u32 = 6;
const R_386_JMP_SLOT: u32 = 7;
const R_ARM_GLOB_DAT: u32 = 21;
const R_ARM_JUMP_SLOT: u32 = 22;
const R_PPC_GLOB_DAT: u32 = 20;
const R_PPC_JMP_SLOT: u32 = 21;
const R_RISCV_JUMP_SLOT: u32 = 5;
const R_LARCH_JUMP_SLOT: u32 = 5;
const R_MIPS_GLOB_DAT: u32 = 51;
const R_MIPS_JUMP_SLOT: u32 = 127;
const R_390_GLOB_DAT: u32 = 10;
const R_390_JMP_SLOT: u32 = 11;
/// `e_flags` bit of an ARM image whose instructions are little-endian although
/// its data (`EI_DATA`) is big-endian (BE8).
const EF_ARM_BE8: u32 = 0x0080_0000;
const R_ARM_PC24: u32 = 1;
const R_ARM_ABS32: u32 = 2;
const R_ARM_CALL: u32 = 28;
const R_ARM_JUMP24: u32 = 29;
const R_ARM_MOVW_ABS_NC: u32 = 43;
const R_ARM_MOVT_ABS: u32 = 44;
const R_ARM_THM_MOVW_ABS_NC: u32 = 47;
const R_ARM_THM_MOVT_ABS: u32 = 48;
const R_PPC64_ADDR64: u32 = 38;
const R_RISCV_HI20: u32 = 26;
const R_RISCV_LO12_I: u32 = 27;
const R_RISCV_LO12_S: u32 = 28;
const R_RISCV_RELAX: u32 = 51;
const R_LARCH_B16: u32 = 64;
const R_LARCH_B21: u32 = 65;
const R_LARCH_B26: u32 = 66;
const RELOCATABLE_IMAGE_BASE: u64 = 0x100000;
const ELF_EXTERNAL_IMAGE_BASE: u64 = 0xffff_2000_0000_0000;

fn elf_section_runtime_access(sh_flags: u64) -> (bool, bool, bool) {
    let allocated = sh_flags & SHF_ALLOC != 0;
    (
        allocated && sh_flags & SHF_EXECINSTR != 0,
        allocated,
        allocated && sh_flags & SHF_WRITE != 0,
    )
}

fn elf_section_file_size(section_type: u32, virtual_size: u64) -> u64 {
    if section_type == SHT_NOBITS {
        0
    } else {
        virtual_size
    }
}

impl ElfLoader {
    /// Read the `PT_LOAD` facts needed to map file offsets to ELF virtual
    /// addresses. This deliberately avoids the full loader pipeline: callers
    /// such as a live debugger need only the program-header coordinate pairs,
    /// not symbol analysis or post-load enrichment.
    pub fn load_segments(bytes: &[u8]) -> Result<Vec<ElfLoadSegment>> {
        Self::load_segments_from_reader(&mut std::io::Cursor::new(bytes))
    }

    /// Read loadable segment facts without loading or analyzing the whole
    /// mapped file. The reader is repositioned as needed and may be reused by
    /// callers that also need to verify the file identity.
    pub fn load_segments_from_reader<R: Read + Seek>(
        reader: &mut R,
    ) -> Result<Vec<ElfLoadSegment>> {
        reader
            .seek(SeekFrom::Start(0))
            .map_err(|error| err!(loader, "Could not seek to ELF header: {error}"))?;
        let mut ident_bytes = [0; 16];
        reader
            .read_exact(&mut ident_bytes)
            .map_err(|error| err!(loader, "Could not read ELF identification: {error}"))?;
        let ident = ElfIdent::parse(&ident_bytes)?;
        let endian = match ident.endian {
            1 => Endian::Little,
            2 => Endian::Big,
            other => return Err(err!(loader, "Invalid ELF byte order {other}")),
        };

        let segments = match ident.class {
            2 => {
                reader
                    .seek(SeekFrom::Start(0))
                    .map_err(|error| err!(loader, "Could not seek to ELF64 header: {error}"))?;
                let mut header_bytes = [0; 64];
                reader
                    .read_exact(&mut header_bytes)
                    .map_err(|error| err!(loader, "Could not read ELF64 header: {error}"))?;
                let header_reader = ByteReader::new(&header_bytes, endian);
                let header = Elf64Header::parse(&header_bytes, &header_reader)?;
                read_load_segments_64(reader, &header, endian)?
            }
            1 => {
                reader
                    .seek(SeekFrom::Start(0))
                    .map_err(|error| err!(loader, "Could not seek to ELF32 header: {error}"))?;
                let mut header_bytes = [0; 52];
                reader
                    .read_exact(&mut header_bytes)
                    .map_err(|error| err!(loader, "Could not read ELF32 header: {error}"))?;
                let header_reader = ByteReader::new(&header_bytes, endian);
                let header = Elf32Header::parse(&header_bytes, &header_reader)?;
                read_load_segments_32(reader, &header, endian)?
            }
            other => return Err(err!(loader, "Unsupported ELF class {other}")),
        };

        Ok(segments)
    }

    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        Self::parse_with_language(data, path, None)
    }

    pub fn parse_with_language(
        data: DataBuffer,
        path: String,
        language: Option<&crate::loader::pipeline::ExplicitLanguage>,
    ) -> Result<LoadedBinary> {
        // 1. Read Identification (first 16 bytes)
        let ident = ElfIdent::parse(data.as_slice())?;

        let is_64 = ident.class == 2;
        let is_little = ident.endian == 1; // 1=Little, 2=Big
        let endian = if is_little {
            Endian::Little
        } else {
            Endian::Big
        };

        // Now we can move `data`
        if is_64 {
            Self::parse_64(data, path, endian, language)
        } else {
            Self::parse_32(data, path, endian, language)
        }
    }

    fn resolve_load_spec(
        machine: u16,
        class: u8,
        endian: u8,
        flags: u32,
        image_base: u64,
        language: Option<&crate::loader::pipeline::ExplicitLanguage>,
    ) -> Result<(
        fission_core::architecture::ArchitectureDescriptor,
        fission_core::architecture::BinaryLoadSpec,
    )> {
        if let Some(explicit) = language {
            let compiler_spec_id =
                fission_core::architecture::preferred_compiler_spec_id(&explicit.language_id)
                    .unwrap_or_else(|| "default".to_string());
            return Ok((
                explicit.architecture.clone(),
                fission_core::architecture::BinaryLoadSpec::new(
                    "ELF",
                    image_base,
                    &explicit.language_id,
                    compiler_spec_id,
                    &explicit.source,
                ),
            ));
        }
        select_elf_load_spec(machine, class, endian, flags, image_base)
            .map_err(|e| err!(loader, "{}", e))
    }

    fn parse_64(
        mut data: DataBuffer,
        path: String,
        endian: Endian,
        language: Option<&crate::loader::pipeline::ExplicitLanguage>,
    ) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        let reader = ByteReader::new(bytes, endian);
        // Read Header
        let header = Elf64Header::parse(bytes, &reader)?;

        let is_64bit = true;
        let mut entry_point = header.entry;
        let is_relocatable = header.type_ == ET_REL;

        let mut sections_info = Vec::new();
        let mut functions_info = Vec::new();
        let mut existing_addresses = HashSet::new();
        let mut existing_imports = HashSet::new();
        let mut function_aliases = Vec::new();
        let mut global_symbols = HashMap::new();
        let mut global_symbol_sizes = HashMap::new();
        let mut relocation_symbols = HashMap::new();
        let mut iat_symbols = HashMap::new();
        let mut relocs = Vec::new();
        let mut symbol_versions = HashMap::new();
        let mut symbol_version_names = HashMap::new();
        let ext_nums = resolve_extended_numbers_64(bytes, &header, endian);
        let phdrs = read_program_headers_64(bytes, &header, ext_nums.phnum, endian);
        let mut image_base = if !is_relocatable {
            image_base_from_phdrs_64(&phdrs).unwrap_or(u64::MAX)
        } else {
            u64::MAX
        };

        // Parse Sections
        if header.shoff != 0 && ext_nums.shnum > 0 {
            let mut shdrs = Vec::with_capacity(ext_nums.shnum);
            let section_header_size = if header.shentsize > 0 {
                header.shentsize as usize
            } else {
                Elf64Shdr::SIZE
            };
            for index in 0..ext_nums.shnum {
                let offset = header
                    .shoff
                    .saturating_add((index * section_header_size) as u64)
                    as usize;
                shdrs.push(Elf64Shdr::parse(&reader, offset)?);
            }

            let section_addresses = if is_relocatable {
                assign_relocatable_section_addresses_64(&shdrs)
            } else {
                shdrs.iter().map(|shdr| shdr.sh_addr).collect()
            };

            // Get String Table for Section Names
            let strtab_idx = ext_nums.shstrndx;
            let mut strtab_data = Vec::new();
            if strtab_idx < shdrs.len() {
                let strtab_shdr = &shdrs[strtab_idx];
                if let Some(section) =
                    section_bytes(bytes, strtab_shdr.sh_offset, strtab_shdr.sh_size)
                {
                    strtab_data = section.to_vec();
                }
            }
            let section_names: Vec<String> = shdrs
                .iter()
                .map(|shdr| extract_cstring(&strtab_data, shdr.sh_name as usize))
                .collect();
            let external_slots = if is_relocatable {
                ExternalSlots::for_relocatable_64(bytes, &shdrs, &section_addresses, endian)
            } else {
                ExternalSlots::default()
            };
            let ppc64_function_descriptors = if header.machine == EM_PPC64 {
                if is_relocatable {
                    ppc64_function_descriptor_map_64(
                        bytes,
                        &shdrs,
                        &section_addresses,
                        &section_names,
                        endian,
                    )
                } else {
                    ppc64_linked_function_descriptor_map_64(
                        bytes,
                        &shdrs,
                        &section_addresses,
                        &section_names,
                        endian,
                    )
                }
            } else {
                HashMap::new()
            };
            if let Some(code_address) = ppc64_function_descriptors.get(&entry_point) {
                entry_point = *code_address;
            }

            for (index, shdr) in shdrs.iter().enumerate() {
                let virtual_address = section_addresses
                    .get(index)
                    .copied()
                    .unwrap_or(shdr.sh_addr);
                // Calculate simplified Image Base (lowest VA of loadable section)
                if (shdr.sh_flags & SHF_ALLOC) != 0
                    && virtual_address < image_base
                    && virtual_address != 0
                {
                    image_base = virtual_address;
                }

                let name = section_names.get(index).cloned().unwrap_or_default();

                let (is_executable, is_readable, is_writable) =
                    elf_section_runtime_access(shdr.sh_flags);
                sections_info.push(SectionInfo {
                    name: name.clone(),
                    virtual_address,
                    virtual_size: shdr.sh_size, // ELF does not distinguish VSize/RawSize clearly in SH, mostly same
                    file_offset: shdr.sh_offset,
                    file_size: elf_section_file_size(shdr.sh_type, shdr.sh_size),
                    is_executable,
                    is_readable,
                    is_writable,
                });

                // If this is a symbol table, read functions
                if shdr.sh_type == SHT_SYMTAB || shdr.sh_type == SHT_DYNSYM {
                    // SYMTAB or DYNSYM
                    Self::parse_symbols_64(
                        bytes,
                        shdr.sh_offset,
                        shdr.sh_size,
                        shdr.sh_entsize,
                        shdr.sh_link as usize, // Link to String Table
                        &shdrs,
                        &section_addresses,
                        &section_names,
                        is_relocatable,
                        shdr.sh_type == SHT_DYNSYM,
                        &mut functions_info,
                        &mut existing_addresses,
                        &mut existing_imports,
                        &mut global_symbols,
                        &mut global_symbol_sizes,
                        &mut function_aliases,
                        &ppc64_function_descriptors,
                        &external_slots,
                        endian,
                        header.machine,
                    );
                }
            }

            // eh_frame parsing for 64-bit
            if let Some(eh_frame_sec) = sections_info.iter().find(|s| s.name == ".eh_frame") {
                let text_addr = sections_info
                    .iter()
                    .find(|s| s.name == ".text")
                    .map(|s| s.virtual_address)
                    .unwrap_or(0);
                let data_addr = sections_info
                    .iter()
                    .find(|s| s.name == ".data")
                    .map(|s| s.virtual_address)
                    .unwrap_or(0);
                let start = eh_frame_sec.file_offset as usize;
                let end = start.saturating_add(eh_frame_sec.file_size as usize);
                if let Some(eh_frame_data) = bytes.get(start..end) {
                    let eh_funcs = eh_frame::parse_eh_frame(
                        eh_frame_data,
                        eh_frame_sec.virtual_address,
                        text_addr,
                        data_addr,
                        endian == Endian::Little,
                        true,
                    );
                    functions_info.extend(eh_funcs);
                }
            }

            // Android-packed and RELR relocations, expanded to ordinary RELA.
            let packed = packed_relocs::expand(bytes, &shdrs, endian, header.machine);
            let (reloc_bytes, reloc_shdrs): (&[u8], &[Elf64Shdr]) = match &packed {
                Some((data, shdrs)) => (data, shdrs),
                None => (bytes, &shdrs),
            };
            parse_relocation_symbols_64(
                reloc_bytes,
                reloc_shdrs,
                &section_addresses,
                is_relocatable,
                &mut relocation_symbols,
                endian,
            );
            parse_elf_iat_symbols_64(
                reloc_bytes,
                reloc_shdrs,
                &section_addresses,
                is_relocatable,
                endian,
                header.machine,
                &mut iat_symbols,
            );
            let plt_stubs = resolve_elf_plt_stub_imports(
                bytes,
                &sections_info,
                header.machine,
                plt_instruction_endian(header.machine, header.flags, endian),
                &iat_symbols,
            );
            functions_info.extend(link_plt_stubs_to_local_definitions(
                plt_stubs,
                &functions_info,
            ));
            let patches_riscv = if is_relocatable && header.machine == EM_RISCV {
                Some(riscv_relocation_patches_64(
                    bytes,
                    &shdrs,
                    &section_addresses,
                    endian,
                    &external_slots,
                ))
            } else {
                None
            };
            let patches_loong = if is_relocatable && header.machine == EM_LOONGARCH {
                Some(loongarch_relocation_patches_64(
                    bytes,
                    &shdrs,
                    &section_addresses,
                    endian,
                    &external_slots,
                ))
            } else {
                None
            };
            let patches_aarch64 = if is_relocatable && header.machine == EM_AARCH64 {
                Some(aarch64_relocation_patches_64(
                    bytes,
                    &shdrs,
                    &section_addresses,
                    endian,
                    &external_slots,
                )?)
            } else {
                None
            };
            let patches_x86 = if is_relocatable && header.machine == EM_X86_64 {
                Some(x86_64_relocation_patches_64(
                    bytes,
                    &shdrs,
                    &section_addresses,
                    endian,
                    &external_slots,
                ))
            } else {
                None
            };

            if let Some(patches) = patches_riscv {
                apply_u32_relocation_patches(&mut data, patches, endian);
            }
            if let Some(patches) = patches_loong {
                apply_u32_relocation_patches(&mut data, patches, endian);
            }
            if let Some((patches_64, patches_32)) = patches_aarch64 {
                apply_u64_relocation_patches(&mut data, patches_64, endian);
                apply_u32_relocation_patches(&mut data, patches_32, endian);
            }
            if let Some((patches_64, patches_32)) = patches_x86 {
                apply_u64_relocation_patches(&mut data, patches_64, endian);
                apply_u32_relocation_patches(&mut data, patches_32, endian);
            }

            let bytes_patched = data.as_slice();
            let (reloc_bytes, reloc_shdrs): (&[u8], &[Elf64Shdr]) = match &packed {
                Some((data, shdrs)) => (data, shdrs),
                None => (bytes_patched, &shdrs),
            };
            relocs = parse_relocations_64(
                reloc_bytes,
                reloc_shdrs,
                &section_addresses,
                is_relocatable,
                endian,
            );
            let ver_names = parse_gnu_versions_64(bytes_patched, &shdrs, endian);
            let (mut sym_vers, sym_ver_names) =
                map_symbol_versions_64(bytes_patched, &shdrs, endian, &ver_names);
            for (addr, name) in &iat_symbols {
                if let Some(ver) = sym_ver_names.get(name) {
                    sym_vers.entry(*addr).or_insert_with(|| ver.clone());
                }
            }
            symbol_versions = sym_vers;
            symbol_version_names = sym_ver_names;
        }

        if sections_info.is_empty() && !is_relocatable {
            sections_info.extend(load_segments_as_sections_64(&phdrs));
        }

        if image_base == u64::MAX {
            image_base = sections_info
                .iter()
                .map(|s| s.virtual_address)
                .filter(|&a| a != 0)
                .min()
                .unwrap_or(0);
        }
        let (architecture, load_spec) = Self::resolve_load_spec(
            header.machine,
            header.ident.class,
            header.ident.endian,
            header.flags,
            image_base,
            language,
        )?;

        // Entry point fallback
        if entry_point != 0 && !functions_info.iter().any(|f| f.address == entry_point) {
            functions_info.push(FunctionInfo {
                name: "_start".to_string(),
                address: entry_point,
                size: 0,
                is_export: false,
                is_import: false,
                origin: Some("elf-entry".to_string()),
                kind: Some("entry".to_string()),
                source_section: None,
                external_library: None,
                is_thunk_like: false,
                thunk_target: None,
            });
        }

        // Apply PT_GNU_RELRO protection (Gap 6)
        let pt_gnu_relro = 0x6474e552;
        for phdr in &phdrs {
            if phdr.p_type == pt_gnu_relro {
                let relro_start = phdr.p_vaddr;
                let relro_end = phdr.p_vaddr.saturating_add(phdr.p_memsz);
                for section in &mut sections_info {
                    let sec_start = section.virtual_address;
                    let sec_end = section.virtual_address.saturating_add(section.virtual_size);
                    if sec_start < relro_end && sec_end > relro_start {
                        section.is_writable = false;
                    }
                }
            }
        }

        let (header_types, header_symbols) = generate_elf_header_types(
            true,
            image_base,
            header.phoff,
            ext_nums.phnum,
            header.shoff,
            ext_nums.shnum,
        );
        global_symbols.extend(header_symbols);

        LoadedBinaryBuilder::new(path, data)
            .format("ELF64")
            .architecture(architecture)
            .load_spec(load_spec)
            .entry_point(entry_point)
            .image_base(image_base)
            .is_64bit(is_64bit)
            .add_sections(sections_info)
            .add_loader_symbols(distinct_function_aliases(&functions_info, function_aliases))
            .add_functions(functions_info)
            .add_global_symbols(global_symbols)
            .add_global_symbol_sizes(global_symbol_sizes)
            .add_relocation_symbols(relocation_symbols)
            .add_iat_symbols(iat_symbols)
            .add_inferred_types(header_types)
            .add_relocations(relocs)
            .add_symbol_versions(symbol_versions)
            .add_symbol_version_names(symbol_version_names)
            .build()
    }

    fn parse_32(
        mut data: DataBuffer,
        path: String,
        endian: Endian,
        language: Option<&crate::loader::pipeline::ExplicitLanguage>,
    ) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        let reader = ByteReader::new(bytes, endian);
        // Read Header
        let header = Elf32Header::parse(bytes, &reader)?;

        let is_64bit = false;
        let entry_point = header.entry as u64;
        let is_relocatable = header.type_ == ET_REL;

        let mut sections_info = Vec::new();
        let mut functions_info = Vec::new();
        let mut existing_addresses = HashSet::new();
        let mut existing_imports = HashSet::new();
        let mut function_aliases = Vec::new();
        let mut global_symbols = HashMap::new();
        let mut global_symbol_sizes = HashMap::new();
        let mut low_bit_mode_starts: Vec<u64> = Vec::new();
        let mut relocation_symbols = HashMap::new();
        let mut iat_symbols = HashMap::new();
        let mut relocs = Vec::new();
        let mut symbol_versions = HashMap::new();
        let mut symbol_version_names = HashMap::new();
        let ext_nums = resolve_extended_numbers_32(bytes, &header, endian);
        let phdrs = read_program_headers_32(bytes, &header, ext_nums.phnum, endian);
        let mut image_base = if !is_relocatable {
            image_base_from_phdrs_32(&phdrs).unwrap_or(u64::MAX)
        } else {
            u64::MAX
        };

        // Parse Sections
        if header.shoff != 0 && ext_nums.shnum > 0 {
            let mut shdrs = Vec::with_capacity(ext_nums.shnum);
            let section_header_size = if header.shentsize > 0 {
                header.shentsize as usize
            } else {
                Elf32Shdr::SIZE
            };
            for index in 0..ext_nums.shnum {
                let offset = header
                    .shoff
                    .saturating_add((index * section_header_size) as u32)
                    as usize;
                shdrs.push(Elf32Shdr::parse(&reader, offset)?);
            }

            let section_addresses = if is_relocatable {
                assign_relocatable_section_addresses_32(&shdrs)
            } else {
                shdrs.iter().map(|shdr| shdr.sh_addr as u64).collect()
            };

            // Get String Table for Section Names
            let strtab_idx = ext_nums.shstrndx;
            let mut strtab_data = Vec::new();
            if strtab_idx < shdrs.len() {
                let strtab_shdr = &shdrs[strtab_idx];
                if let Some(section) =
                    section_bytes(bytes, strtab_shdr.sh_offset, strtab_shdr.sh_size)
                {
                    strtab_data = section.to_vec();
                }
            }
            let section_names: Vec<String> = shdrs
                .iter()
                .map(|shdr| extract_cstring(&strtab_data, shdr.sh_name as usize))
                .collect();

            for (index, shdr) in shdrs.iter().enumerate() {
                let virtual_address = section_addresses
                    .get(index)
                    .copied()
                    .unwrap_or(shdr.sh_addr as u64);
                // Calculate simplified Image Base
                if (shdr.sh_flags as u64 & SHF_ALLOC) != 0
                    && virtual_address < image_base
                    && virtual_address != 0
                {
                    image_base = virtual_address;
                }

                let name = section_names.get(index).cloned().unwrap_or_default();

                let (is_executable, is_readable, is_writable) =
                    elf_section_runtime_access(shdr.sh_flags as u64);
                sections_info.push(SectionInfo {
                    name,
                    virtual_address,
                    virtual_size: shdr.sh_size as u64,
                    file_offset: shdr.sh_offset as u64,
                    file_size: elf_section_file_size(shdr.sh_type, shdr.sh_size as u64),
                    is_executable,
                    is_readable,
                    is_writable,
                });

                // If this is a symbol table, read functions
                if shdr.sh_type == SHT_SYMTAB || shdr.sh_type == SHT_DYNSYM {
                    Self::parse_symbols_32(
                        bytes,
                        shdr.sh_offset as u64,
                        shdr.sh_size as u64,
                        shdr.sh_entsize as u64,
                        shdr.sh_link as usize,
                        &shdrs,
                        &section_addresses,
                        &section_names,
                        is_relocatable,
                        shdr.sh_type == SHT_DYNSYM,
                        &mut functions_info,
                        &mut existing_addresses,
                        &mut existing_imports,
                        &mut global_symbols,
                        &mut global_symbol_sizes,
                        &mut function_aliases,
                        &mut low_bit_mode_starts,
                        endian,
                        header.machine == EM_ARM,
                    );
                }
            }

            // eh_frame parsing for 32-bit
            if let Some(eh_frame_sec) = sections_info.iter().find(|s| s.name == ".eh_frame") {
                let text_addr = sections_info
                    .iter()
                    .find(|s| s.name == ".text")
                    .map(|s| s.virtual_address)
                    .unwrap_or(0);
                let data_addr = sections_info
                    .iter()
                    .find(|s| s.name == ".data")
                    .map(|s| s.virtual_address)
                    .unwrap_or(0);
                let start = eh_frame_sec.file_offset as usize;
                let end = start.saturating_add(eh_frame_sec.file_size as usize);
                if let Some(eh_frame_data) = bytes.get(start..end) {
                    let eh_funcs = eh_frame::parse_eh_frame(
                        eh_frame_data,
                        eh_frame_sec.virtual_address,
                        text_addr,
                        data_addr,
                        endian == Endian::Little,
                        false,
                    );
                    functions_info.extend(eh_funcs);
                }
            }

            // Android-packed and RELR relocations, expanded to ordinary RELA.
            let packed = packed_relocs::expand(bytes, &shdrs, endian, header.machine);
            let (reloc_bytes, reloc_shdrs): (&[u8], &[Elf32Shdr]) = match &packed {
                Some((data, shdrs)) => (data, shdrs),
                None => (bytes, &shdrs),
            };
            parse_relocation_symbols_32(
                reloc_bytes,
                reloc_shdrs,
                &section_addresses,
                is_relocatable,
                &mut relocation_symbols,
                endian,
            );
            parse_elf_iat_symbols_32(
                reloc_bytes,
                reloc_shdrs,
                &section_addresses,
                is_relocatable,
                endian,
                header.machine,
                &mut iat_symbols,
            );
            let plt_stubs = resolve_elf_plt_stub_imports(
                bytes,
                &sections_info,
                header.machine,
                plt_instruction_endian(header.machine, header.flags, endian),
                &iat_symbols,
            );
            functions_info.extend(link_plt_stubs_to_local_definitions(
                plt_stubs,
                &functions_info,
            ));
            let patches_arm = if is_relocatable && header.machine == EM_ARM {
                Some(arm_relocation_patches_32(
                    bytes,
                    &shdrs,
                    &section_addresses,
                    endian,
                ))
            } else {
                None
            };
            let patches_loong = if is_relocatable && header.machine == EM_LOONGARCH {
                Some(loongarch_relocation_patches_32(
                    bytes,
                    &shdrs,
                    &section_addresses,
                    endian,
                ))
            } else {
                None
            };

            if let Some(patches) = patches_arm {
                apply_u32_relocation_patches(&mut data, patches, endian);
            }
            if let Some(patches) = patches_loong {
                apply_u32_relocation_patches(&mut data, patches, endian);
            }

            let bytes_patched = data.as_slice();
            let (reloc_bytes, reloc_shdrs): (&[u8], &[Elf32Shdr]) = match &packed {
                Some((data, shdrs)) => (data, shdrs),
                None => (bytes_patched, &shdrs),
            };
            relocs = parse_relocations_32(
                reloc_bytes,
                reloc_shdrs,
                &section_addresses,
                is_relocatable,
                endian,
            );
            let ver_names = parse_gnu_versions_32(bytes_patched, &shdrs, endian);
            let (mut sym_vers, sym_ver_names) =
                map_symbol_versions_32(bytes_patched, &shdrs, endian, &ver_names);
            for (addr, name) in &iat_symbols {
                if let Some(ver) = sym_ver_names.get(name) {
                    sym_vers.entry(*addr).or_insert_with(|| ver.clone());
                }
            }
            symbol_versions = sym_vers;
            symbol_version_names = sym_ver_names;
        }

        if sections_info.is_empty() && !is_relocatable {
            sections_info.extend(load_segments_as_sections_32(&phdrs));
        }

        if image_base == u64::MAX {
            image_base = sections_info
                .iter()
                .map(|s| s.virtual_address)
                .filter(|&a| a != 0)
                .min()
                .unwrap_or(0);
        }
        let (architecture, load_spec) = Self::resolve_load_spec(
            header.machine,
            header.ident.class,
            header.ident.endian,
            header.flags,
            image_base,
            language,
        )?;

        // Entry point fallback
        if entry_point != 0 && !functions_info.iter().any(|f| f.address == entry_point) {
            functions_info.push(FunctionInfo {
                name: "_start".to_string(),
                address: entry_point,
                size: 0,
                is_export: false,
                is_import: false,
                origin: Some("elf-entry".to_string()),
                kind: Some("entry".to_string()),
                source_section: None,
                external_library: None,
                is_thunk_like: false,
                thunk_target: None,
            });
        }

        // Apply PT_GNU_RELRO protection (Gap 6)
        let pt_gnu_relro = 0x6474e552;
        for phdr in &phdrs {
            if phdr.p_type == pt_gnu_relro {
                let relro_start = phdr.p_vaddr as u64;
                let relro_end = (phdr.p_vaddr as u64).saturating_add(phdr.p_memsz as u64);
                for section in &mut sections_info {
                    let sec_start = section.virtual_address;
                    let sec_end = section.virtual_address.saturating_add(section.virtual_size);
                    if sec_start < relro_end && sec_end > relro_start {
                        section.is_writable = false;
                    }
                }
            }
        }

        let (header_types, header_symbols) = generate_elf_header_types(
            false,
            image_base,
            header.phoff as u64,
            ext_nums.phnum,
            header.shoff as u64,
            ext_nums.shnum,
        );
        global_symbols.extend(header_symbols);

        LoadedBinaryBuilder::new(path, data)
            .format("ELF32")
            .architecture(architecture)
            .load_spec(load_spec)
            .entry_point(entry_point)
            .image_base(image_base)
            .is_64bit(is_64bit)
            .add_sections(sections_info)
            .add_loader_symbols(distinct_function_aliases(&functions_info, function_aliases))
            .add_functions(functions_info)
            .add_global_symbols(global_symbols)
            .add_global_symbol_sizes(global_symbol_sizes)
            .add_relocation_symbols(relocation_symbols)
            .add_iat_symbols(iat_symbols)
            .add_inferred_types(header_types)
            .add_relocations(relocs)
            .add_symbol_versions(symbol_versions)
            .add_symbol_version_names(symbol_version_names)
            .low_bit_mode_starts(low_bit_mode_starts)
            .build()
    }

    fn parse_symbols_64(
        full_data: &[u8],
        offset: u64,
        size: u64,
        entsize: u64,
        strtab_shndx: usize,
        shdrs: &[Elf64Shdr],
        section_addresses: &[u64],
        section_names: &[String],
        is_relocatable: bool,
        is_dynamic_table: bool,
        out_funcs: &mut Vec<FunctionInfo>,
        existing_addresses: &mut HashSet<u64>,
        existing_imports: &mut HashSet<String>,
        out_globals: &mut HashMap<u64, String>,
        out_global_sizes: &mut HashMap<u64, u64>,
        out_aliases: &mut Vec<LoaderSymbolInfo>,
        function_descriptors: &HashMap<u64, u64>,
        external_slots: &ExternalSlots,
        endian: Endian,
        machine: u16,
    ) {
        // Resolve the symbol string table from the linked section header
        let strtab = if strtab_shndx < shdrs.len() {
            let sh = &shdrs[strtab_shndx];
            let start = sh.sh_offset as usize;
            let Some(end) = start.checked_add(sh.sh_size as usize) else {
                return;
            };
            if end <= full_data.len() {
                &full_data[start..end]
            } else {
                return;
            }
        } else {
            return;
        };

        let entry_size = if entsize > 0 {
            entsize as usize
        } else {
            std::mem::size_of::<Elf64Sym>()
        };
        let count = (size as usize).checked_div(entry_size).unwrap_or(0);

        let sym_start = offset as usize;
        let Some(sym_end) = sym_start.checked_add(size as usize) else {
            return;
        };
        if sym_end > full_data.len() {
            return;
        }

        let reader = ByteReader::new(full_data, endian);
        let mut deferred_labels: Vec<FunctionInfo> = Vec::new();
        for index in 0..count {
            let Some(offset) = entry_offset(full_data.len(), sym_start, index, entry_size) else {
                break;
            };
            let sym = match Elf64Sym::parse(&reader, offset) {
                Ok(sym) => sym,
                Err(_) => break,
            };

            let sym_type = sym.st_info & 0xf;
            let name = extract_cstring(strtab, sym.st_name as usize);
            if name.is_empty() {
                continue;
            }
            if is_elf_mapping_symbol(&name) {
                continue;
            }
            let binding = sym.st_info >> 4;
            let externally_visible = binding == STB_GLOBAL || binding == STB_WEAK;

            if sym.st_shndx == SHN_UNDEF {
                if (is_dynamic_table || is_relocatable)
                    && externally_visible
                    && (sym_type == STT_FUNC || sym_type == STT_NOTYPE)
                {
                    push_unique_function(
                        out_funcs,
                        existing_addresses,
                        existing_imports,
                        FunctionInfo {
                            // A relocatable object's relocations point at
                            // the symbol's external slot; a linked image's
                            // imports go through the PLT/GOT instead.
                            address: external_slots.named(&name).unwrap_or(
                                ELF_EXTERNAL_IMAGE_BASE + existing_imports.len() as u64 * 8,
                            ),
                            name,
                            size: 0,
                            is_export: false,
                            is_import: true,
                            origin: Some(
                                if is_dynamic_table {
                                    "elf-dynsym"
                                } else {
                                    "elf-symtab"
                                }
                                .to_string(),
                            ),
                            kind: Some("undefined_external".to_string()),
                            source_section: None,
                            external_library: None,
                            is_thunk_like: false,
                            thunk_target: None,
                        },
                    );
                }
                continue;
            }

            let section_index = sym.st_shndx as usize;
            let section_is_exec = shdrs
                .get(section_index)
                .map(|shdr| (shdr.sh_flags & SHF_EXECINSTR) != 0)
                .unwrap_or(false);

            let raw_address = if is_relocatable && sym.st_shndx != SHN_ABS {
                section_addresses
                    .get(sym.st_shndx as usize)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(sym.st_value)
            } else {
                sym.st_value
            };

            if sym_type == STT_OBJECT {
                out_globals.entry(raw_address).or_insert(name);
                if sym.st_size != 0 {
                    out_global_sizes.entry(raw_address).or_insert(sym.st_size);
                }
                continue;
            }
            if machine == EM_PPC64 && name == ".TOC." {
                out_globals.entry(raw_address).or_insert(name);
                continue;
            }

            if sym_type != STT_FUNC && !(sym_type == STT_NOTYPE && section_is_exec) {
                continue;
            }
            if sym_type == STT_NOTYPE && is_assembler_local_label(&name, binding) {
                continue;
            }
            let address = function_descriptors
                .get(&raw_address)
                .copied()
                .unwrap_or(raw_address);

            // ELFv2 PowerPC64 encodes another entry point in `st_other`
            // (the local entry skipping the TOC-setup prologue). Interior
            // calls target that offset, so name it as the same function for
            // call-target resolution.
            if let Some(descriptor_address) = function_descriptors.get_key_value(&raw_address)
                && *descriptor_address.1 == address
                && descriptor_address.0 != &address
            {
                out_globals
                    .entry(*descriptor_address.0)
                    .or_insert_with(|| name.clone());
            }
            if machine == EM_PPC64 && section_is_exec {
                let local_entry = ppc64_local_entry_offset(sym.st_other);
                if local_entry > 0
                    && (sym.st_size == 0 || local_entry < sym.st_size)
                    && let Some(local_address) = address.checked_add(local_entry)
                {
                    out_globals
                        .entry(local_address)
                        .or_insert_with(|| name.clone());
                }
            }

            let function = FunctionInfo {
                name,
                address,
                size: sym.st_size,
                is_export: externally_visible,
                is_import: false,
                origin: Some(
                    if is_dynamic_table {
                        "elf-dynsym"
                    } else {
                        "elf-symtab"
                    }
                    .to_string(),
                ),
                kind: Some("code".to_string()),
                source_section: section_names.get(section_index).cloned(),
                external_library: None,
                is_thunk_like: false,
                thunk_target: None,
            };
            // A `NOTYPE` label waits until every `FUNC` symbol of the table
            // has claimed its address: locals come first in an ELF symbol
            // table, so a label at a function's entry would otherwise take
            // the function's name.
            if sym_type == STT_NOTYPE {
                deferred_labels.push(function);
            } else {
                if existing_addresses.contains(&function.address) {
                    out_aliases.push(function_alias(&function));
                }
                push_unique_function(out_funcs, existing_addresses, existing_imports, function);
            }
        }
        for function in deferred_labels {
            push_unique_function(out_funcs, existing_addresses, existing_imports, function);
        }
    }

    fn parse_symbols_32(
        full_data: &[u8],
        offset: u64,
        size: u64,
        entsize: u64,
        strtab_shndx: usize,
        shdrs: &[Elf32Shdr],
        section_addresses: &[u64],
        section_names: &[String],
        is_relocatable: bool,
        is_dynamic_table: bool,
        out_funcs: &mut Vec<FunctionInfo>,
        existing_addresses: &mut HashSet<u64>,
        existing_imports: &mut HashSet<String>,
        out_globals: &mut HashMap<u64, String>,
        out_global_sizes: &mut HashMap<u64, u64>,
        out_aliases: &mut Vec<LoaderSymbolInfo>,
        out_low_bit_mode_starts: &mut Vec<u64>,
        endian: Endian,
        is_arm: bool,
    ) {
        let strtab = if strtab_shndx < shdrs.len() {
            let sh = &shdrs[strtab_shndx];
            let start = sh.sh_offset as usize;
            let Some(end) = start.checked_add(sh.sh_size as usize) else {
                return;
            };
            if end <= full_data.len() {
                &full_data[start..end]
            } else {
                return;
            }
        } else {
            return;
        };

        let entry_size = if entsize > 0 {
            entsize as usize
        } else {
            std::mem::size_of::<Elf32Sym>()
        };
        let count = (size as usize).checked_div(entry_size).unwrap_or(0);

        let sym_start = offset as usize;
        let Some(sym_end) = sym_start.checked_add(size as usize) else {
            return;
        };
        if sym_end > full_data.len() {
            return;
        }

        // `$t`/`$a` mapping symbols: where Thumb and ARM code begin.
        let mut mapping_symbols: Vec<(u64, bool)> = Vec::new();
        let functions_before = out_funcs.len();
        let reader = ByteReader::new(full_data, endian);
        let mut deferred_labels: Vec<FunctionInfo> = Vec::new();
        for index in 0..count {
            let Some(offset) = entry_offset(full_data.len(), sym_start, index, entry_size) else {
                break;
            };
            let sym = match Elf32Sym::parse(&reader, offset) {
                Ok(sym) => sym,
                Err(_) => break,
            };

            let sym_type = sym.st_info & 0xf;
            let name = extract_cstring(strtab, sym.st_name as usize);
            if name.is_empty() {
                continue;
            }
            if is_elf_mapping_symbol(&name) {
                if is_arm && sym.st_shndx != SHN_UNDEF && sym.st_shndx != SHN_ABS {
                    let address = if is_relocatable {
                        section_addresses
                            .get(sym.st_shndx as usize)
                            .copied()
                            .unwrap_or(0)
                            .saturating_add(sym.st_value as u64)
                    } else {
                        sym.st_value as u64
                    };
                    mapping_symbols.push((address, name.starts_with("$t")));
                }
                continue;
            }

            let binding = sym.st_info >> 4;
            let externally_visible = binding == STB_GLOBAL || binding == STB_WEAK;

            if sym.st_shndx == SHN_UNDEF {
                if (is_dynamic_table || is_relocatable)
                    && externally_visible
                    && (sym_type == STT_FUNC || sym_type == STT_NOTYPE)
                {
                    push_unique_function(
                        out_funcs,
                        existing_addresses,
                        existing_imports,
                        FunctionInfo {
                            name,
                            address: ELF_EXTERNAL_IMAGE_BASE + existing_imports.len() as u64 * 8,
                            size: 0,
                            is_export: false,
                            is_import: true,
                            origin: Some(
                                if is_dynamic_table {
                                    "elf-dynsym"
                                } else {
                                    "elf-symtab"
                                }
                                .to_string(),
                            ),
                            kind: Some("undefined_external".to_string()),
                            source_section: None,
                            external_library: None,
                            is_thunk_like: false,
                            thunk_target: None,
                        },
                    );
                }
                continue;
            }

            let section_index = sym.st_shndx as usize;
            let section_is_exec = shdrs
                .get(section_index)
                .map(|shdr| (shdr.sh_flags as u64 & SHF_EXECINSTR) != 0)
                .unwrap_or(false);

            let address = if is_relocatable && sym.st_shndx != SHN_ABS {
                section_addresses
                    .get(sym.st_shndx as usize)
                    .copied()
                    .unwrap_or(0)
                    .saturating_add(sym.st_value as u64)
            } else {
                sym.st_value as u64
            };
            let thumb_marked = is_arm && sym_type == STT_FUNC && address & 1 == 1;
            let address = elf32_symbol_entry_address(address, is_arm, sym_type);
            if thumb_marked {
                out_low_bit_mode_starts.push(address);
            }

            if sym_type == STT_OBJECT {
                out_globals.entry(address).or_insert(name);
                if sym.st_size != 0 {
                    out_global_sizes
                        .entry(address)
                        .or_insert(u64::from(sym.st_size));
                }
                continue;
            }

            if sym_type != STT_FUNC && !(sym_type == STT_NOTYPE && section_is_exec) {
                continue;
            }
            if sym_type == STT_NOTYPE && is_assembler_local_label(&name, binding) {
                continue;
            }

            let function = FunctionInfo {
                name,
                address,
                size: sym.st_size as u64,
                is_export: externally_visible,
                is_import: false,
                origin: Some(
                    if is_dynamic_table {
                        "elf-dynsym"
                    } else {
                        "elf-symtab"
                    }
                    .to_string(),
                ),
                kind: Some("code".to_string()),
                source_section: section_names.get(section_index).cloned(),
                external_library: None,
                is_thunk_like: false,
                thunk_target: None,
            };
            // A `NOTYPE` label waits until every `FUNC` symbol of the table
            // has claimed its address: locals come first in an ELF symbol
            // table, so a label at a function's entry would otherwise take
            // the function's name.
            if sym_type == STT_NOTYPE {
                deferred_labels.push(function);
            } else {
                if existing_addresses.contains(&function.address) {
                    out_aliases.push(function_alias(&function));
                }
                push_unique_function(out_funcs, existing_addresses, existing_imports, function);
            }
        }
        for function in deferred_labels {
            push_unique_function(out_funcs, existing_addresses, existing_imports, function);
        }

        // A function whose symbol carries no Thumb bit (a `NOTYPE` label, or a
        // toolchain that omits it) still starts in Thumb when the nearest
        // mapping symbol before it is `$t`.
        mapping_symbols.sort_unstable_by_key(|(address, _)| *address);
        for function in out_funcs[functions_before..]
            .iter()
            .filter(|function| !function.is_import)
        {
            let nearest = mapping_symbols
                .partition_point(|(address, _)| *address <= function.address)
                .checked_sub(1)
                .map(|index| mapping_symbols[index].1);
            if is_arm && nearest == Some(true) {
                out_low_bit_mode_starts.push(function.address);
            }
        }
    }
}

/// Where a symbol's code or data actually begins.
///
/// The ARM ELF ABI encodes Thumb state in bit 0 of a *function* symbol's
/// value; the instruction itself is at the even address. Left set, every Thumb
/// function registers one byte past where it begins, an address lookup misses
/// it and lands on the symbol before -- which names every function in the
/// image after its neighbour. Measured on ARM firmware: not one of twenty
/// functions carried its own name in either program tried, against twenty of
/// twenty on every x86-64 program.
///
/// Only function symbols. For data, bit 0 is address, not state.
/// The bytes a section header claims, or `None` if it does not fit the file.
///
/// `sh_offset` and `sh_size` come straight out of the file, and a fuzzer will
/// hand you a pair whose sum is past `u64::MAX`. Added directly that wraps --
/// in release the wrapped sum makes the bounds test pass or fail by accident,
/// and with overflow checks on (which is how `cargo fuzz` builds) it panics.
/// `crash-ad595e24` on `fuzz_elf_parser` was exactly this.
fn section_bytes(data: &[u8], sh_offset: impl Into<u64>, sh_size: impl Into<u64>) -> Option<&[u8]> {
    let sh_offset: u64 = sh_offset.into();
    let end = sh_offset.checked_add(sh_size.into())?;
    let start = usize::try_from(sh_offset).ok()?;
    let end = usize::try_from(end).ok()?;
    data.get(start..end)
}

fn elf32_symbol_entry_address(address: u64, is_arm: bool, sym_type: u8) -> u64 {
    if is_arm && sym_type == STT_FUNC {
        address & !1
    } else {
        address
    }
}

/// True for a dynamic-link import slot relocation (a GOT slot the dynamic
/// linker fills with an imported symbol's address: `GLOB_DAT` / `JUMP_SLOT`).
///
/// Relocation type numbers are per machine: 6 and 7 are the x86 pair but
/// RISC-V's TLS module ids, and ARM's `JUMP_SLOT` is 22. A machine not listed
/// names no import slot rather than borrowing another machine's numbers.
/// Values: the psABI of each machine (as in `elf.h`).
fn is_elf_import_reloc_type(machine: u16, r_type: u32) -> bool {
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
fn parse_elf_iat_symbols_64(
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

fn parse_elf_iat_symbols_32(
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
fn decode_plt_stub_got_slot(stub_addr: u64, stub_bytes: &[u8], rip_relative: bool) -> Option<u64> {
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
fn plt_instruction_endian(machine: u16, e_flags: u32, data_endian: Endian) -> Endian {
    if machine == EM_ARM && e_flags & EF_ARM_BE8 != 0 {
        Endian::Little
    } else {
        data_endian
    }
}

fn resolve_elf_plt_stub_imports(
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
fn link_plt_stubs_to_local_definitions(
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

fn parse_relocation_symbols_64(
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

fn parse_relocation_symbols_32(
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

/// File offset of fixed-size entry `index` of a table that starts at `start`,
/// or `None` if the entry -- or the arithmetic that locates it -- leaves a file
/// of `len` bytes. Header fields are attacker-controlled, so `start + index *
/// entry_size` is checked rather than added.
fn entry_offset(len: usize, start: usize, index: usize, entry_size: usize) -> Option<usize> {
    let offset = start.checked_add(index.checked_mul(entry_size)?)?;
    (offset.checked_add(entry_size)? <= len).then_some(offset)
}

fn symbol_string_table_64<'a>(
    full_data: &'a [u8],
    shdrs: &[Elf64Shdr],
    symtab: &Elf64Shdr,
) -> Option<&'a [u8]> {
    let strtab = shdrs.get(symtab.sh_link as usize)?;
    let start = strtab.sh_offset as usize;
    let end = start.checked_add(strtab.sh_size as usize)?;
    // `then_some` evaluates its argument first, so slicing here panicked on an
    // out-of-range `sh_offset` before the length check could reject it.
    (end <= full_data.len()).then(|| &full_data[start..end])
}

fn symbol_string_table_32<'a>(
    full_data: &'a [u8],
    shdrs: &[Elf32Shdr],
    symtab: &Elf32Shdr,
) -> Option<&'a [u8]> {
    let strtab = shdrs.get(symtab.sh_link as usize)?;
    let start = strtab.sh_offset as usize;
    let end = start.checked_add(strtab.sh_size as usize)?;
    // `then_some` evaluates its argument first, so slicing here panicked on an
    // out-of-range `sh_offset` before the length check could reject it.
    (end <= full_data.len()).then(|| &full_data[start..end])
}

fn symbol_name_64(
    full_data: &[u8],
    symtab: &Elf64Shdr,
    strtab: &[u8],
    sym_index: usize,
    endian: Endian,
) -> Option<String> {
    let entry_size = if symtab.sh_entsize > 0 {
        symtab.sh_entsize as usize
    } else {
        Elf64Sym::SIZE
    };
    let offset = (symtab.sh_offset as usize).checked_add(sym_index.checked_mul(entry_size)?)?;
    if offset.checked_add(entry_size)? > full_data.len() {
        return None;
    }
    let reader = ByteReader::new(full_data, endian);
    let sym = Elf64Sym::parse(&reader, offset).ok()?;
    let name = extract_cstring(strtab, sym.st_name as usize);
    (!name.is_empty() && !is_elf_mapping_symbol(&name)).then_some(name)
}

fn symbol_name_32(
    full_data: &[u8],
    symtab: &Elf32Shdr,
    strtab: &[u8],
    sym_index: usize,
    endian: Endian,
) -> Option<String> {
    let entry_size = if symtab.sh_entsize > 0 {
        symtab.sh_entsize as usize
    } else {
        Elf32Sym::SIZE
    };
    let offset = (symtab.sh_offset as usize).checked_add(sym_index.checked_mul(entry_size)?)?;
    if offset.checked_add(entry_size)? > full_data.len() {
        return None;
    }
    let reader = ByteReader::new(full_data, endian);
    let sym = Elf32Sym::parse(&reader, offset).ok()?;
    let name = extract_cstring(strtab, sym.st_name as usize);
    (!name.is_empty() && !is_elf_mapping_symbol(&name)).then_some(name)
}

/// Local entry offset encoded in an ELFv2 PowerPC64 symbol's `st_other`:
/// code 0 is the global entry only, code 1 is offset 1, codes 2..=6 are
/// `1 << code` bytes, and code 7 is reserved.
fn ppc64_local_entry_offset(st_other: u8) -> u64 {
    match (st_other & 0xe0) >> 5 {
        0 => 0,
        1 => 1,
        code @ 2..=6 => 1u64 << code,
        _ => 0,
    }
}

/// The alias record for a function symbol whose address another symbol
/// already named.
fn function_alias(function: &FunctionInfo) -> LoaderSymbolInfo {
    LoaderSymbolInfo {
        address: function.address,
        name: function.name.clone(),
        kind: LoaderSymbolKind::FunctionAlias {
            exported: function.is_export,
        },
        origin: function.origin.clone().unwrap_or_default(),
    }
}

/// The aliases that name something new: not the name the function itself
/// carries (`.symtab` repeats `.dynsym`), and each `(address, name)` once.
fn distinct_function_aliases(
    functions: &[FunctionInfo],
    aliases: Vec<LoaderSymbolInfo>,
) -> Vec<LoaderSymbolInfo> {
    let mut primary: HashMap<u64, &str> = HashMap::new();
    for function in functions
        .iter()
        .filter(|f| !f.is_import && !f.name.is_empty())
    {
        primary
            .entry(function.address)
            .or_insert(function.name.as_str());
    }
    let mut seen = HashSet::new();
    aliases
        .into_iter()
        .filter(|alias| {
            primary
                .get(&alias.address)
                .is_some_and(|name| *name != alias.name)
        })
        .filter(|alias| seen.insert((alias.address, alias.name.clone())))
        .collect()
}

fn push_unique_function(
    out: &mut Vec<FunctionInfo>,
    existing_addresses: &mut HashSet<u64>,
    existing_imports: &mut HashSet<String>,
    function: FunctionInfo,
) {
    if existing_addresses.contains(&function.address) {
        return;
    }
    if function.is_import && existing_imports.contains(&function.name) {
        return;
    }
    existing_addresses.insert(function.address);
    if function.is_import {
        existing_imports.insert(function.name.clone());
    }
    out.push(function);
}

/// An assembler-local label (`.L` prefix, local binding) names a point inside
/// code -- a branch target, a `%pcrel_hi` anchor -- never a function entry.
/// GNU `as` drops them; LLVM keeps them in the symbol table on some targets
/// (RISC-V keeps thousands), where they would each become a "function" and,
/// sitting at a real function's entry, replace its name.
fn is_assembler_local_label(name: &str, binding: u8) -> bool {
    binding == STB_LOCAL && name.starts_with(".L")
}

fn is_elf_mapping_symbol(name: &str) -> bool {
    matches!(name, "$a" | "$d" | "$t" | "$x")
        || name
            .strip_prefix("$a.")
            .or_else(|| name.strip_prefix("$d."))
            .or_else(|| name.strip_prefix("$t."))
            .or_else(|| name.strip_prefix("$x."))
            .is_some()
}

#[derive(Debug, Clone, Copy)]
struct ElfExtendedNumbers {
    phnum: usize,
    shnum: usize,
    shstrndx: usize,
}

/// Number of `entsize`-byte table entries that fit between `offset` and the
/// end of a `file_len`-byte file (`entsize` 0 falls back to `default_size`).
fn table_entries_in_file(file_len: usize, offset: u64, entsize: u16, default_size: usize) -> usize {
    let entry = if entsize == 0 {
        default_size as u64
    } else {
        u64::from(entsize)
    };
    if entry == 0 {
        return 0;
    }
    usize::try_from((file_len as u64).saturating_sub(offset) / entry).unwrap_or(usize::MAX)
}

fn resolve_extended_numbers_64(
    bytes: &[u8],
    header: &Elf64Header,
    endian: Endian,
) -> ElfExtendedNumbers {
    let mut phnum = header.phnum as usize;
    let mut shnum = header.shnum as usize;
    let mut shstrndx = header.shstrndx as usize;

    if header.shoff != 0 {
        let reader = ByteReader::new(bytes, endian);
        if let Ok(shdr0) = Elf64Shdr::parse(&reader, header.shoff as usize) {
            if shnum == 0 && shdr0.sh_size > 0 {
                shnum = shdr0.sh_size as usize;
            }
            if header.shstrndx == SHN_XINDEX {
                shstrndx = shdr0.sh_link as usize;
            }
            if header.phnum == PN_XNUM {
                phnum = shdr0.sh_info as usize;
            }
        }
    }

    // `sh_size`/`sh_info` of section 0 are 64/32-bit counts read from the
    // file; bound them by the entries the file can actually hold so a corrupt
    // count cannot drive a huge allocation or loop.
    shnum = shnum.min(table_entries_in_file(
        bytes.len(),
        header.shoff as u64,
        header.shentsize,
        Elf64Shdr::SIZE,
    ));
    phnum = phnum.min(table_entries_in_file(
        bytes.len(),
        header.phoff as u64,
        header.phentsize,
        Elf64Phdr::SIZE,
    ));

    ElfExtendedNumbers {
        phnum,
        shnum,
        shstrndx,
    }
}

fn resolve_extended_numbers_32(
    bytes: &[u8],
    header: &Elf32Header,
    endian: Endian,
) -> ElfExtendedNumbers {
    let mut phnum = header.phnum as usize;
    let mut shnum = header.shnum as usize;
    let mut shstrndx = header.shstrndx as usize;

    if header.shoff != 0 {
        let reader = ByteReader::new(bytes, endian);
        if let Ok(shdr0) = Elf32Shdr::parse(&reader, header.shoff as usize) {
            if shnum == 0 && shdr0.sh_size > 0 {
                shnum = shdr0.sh_size as usize;
            }
            if header.shstrndx == SHN_XINDEX {
                shstrndx = shdr0.sh_link as usize;
            }
            if header.phnum == PN_XNUM {
                phnum = shdr0.sh_info as usize;
            }
        }
    }

    // `sh_size`/`sh_info` of section 0 are 64/32-bit counts read from the
    // file; bound them by the entries the file can actually hold so a corrupt
    // count cannot drive a huge allocation or loop.
    shnum = shnum.min(table_entries_in_file(
        bytes.len(),
        header.shoff as u64,
        header.shentsize,
        Elf32Shdr::SIZE,
    ));
    phnum = phnum.min(table_entries_in_file(
        bytes.len(),
        header.phoff as u64,
        header.phentsize,
        Elf32Phdr::SIZE,
    ));

    ElfExtendedNumbers {
        phnum,
        shnum,
        shstrndx,
    }
}

fn read_load_segments_64<R: Read + Seek>(
    reader: &mut R,
    header: &Elf64Header,
    endian: Endian,
) -> Result<Vec<ElfLoadSegment>> {
    if header.phoff == 0 || header.phnum == 0 {
        return Ok(Vec::new());
    }
    let mut phnum = header.phnum as u64;
    if header.phnum == PN_XNUM && header.shoff != 0 {
        if reader.seek(SeekFrom::Start(header.shoff)).is_ok() {
            let mut shdr0_bytes = [0; Elf64Shdr::SIZE];
            if reader.read_exact(&mut shdr0_bytes).is_ok() {
                if let Ok(shdr0) = Elf64Shdr::parse(&ByteReader::new(&shdr0_bytes, endian), 0) {
                    phnum = shdr0.sh_info as u64;
                }
            }
        }
    }
    if phnum == 0 {
        return Ok(Vec::new());
    }
    let entry_size = if header.phentsize == 0 {
        Elf64Phdr::SIZE
    } else {
        header.phentsize as usize
    };
    if entry_size < Elf64Phdr::SIZE {
        return Err(err!(loader, "ELF64 program-header entry is too small"));
    }

    let mut segments = Vec::new();
    for index in 0..phnum {
        let offset = header
            .phoff
            .checked_add(
                index
                    .checked_mul(entry_size as u64)
                    .ok_or_else(|| err!(loader, "ELF64 program-header offset overflow"))?,
            )
            .ok_or_else(|| err!(loader, "ELF64 program-header offset overflow"))?;
        reader
            .seek(SeekFrom::Start(offset))
            .map_err(|error| err!(loader, "Could not seek to ELF64 program header: {error}"))?;
        let mut bytes = [0; Elf64Phdr::SIZE];
        reader
            .read_exact(&mut bytes)
            .map_err(|error| err!(loader, "Truncated ELF64 program-header table: {error}"))?;
        let phdr = Elf64Phdr::parse(&ByteReader::new(&bytes, endian), 0)?;
        if phdr.p_type == PT_LOAD && phdr.p_memsz > 0 {
            segments.push(ElfLoadSegment {
                file_offset: phdr.p_offset,
                virtual_address: phdr.p_vaddr,
                file_size: phdr.p_filesz,
                memory_size: phdr.p_memsz,
            });
        }
    }
    Ok(segments)
}

fn read_load_segments_32<R: Read + Seek>(
    reader: &mut R,
    header: &Elf32Header,
    endian: Endian,
) -> Result<Vec<ElfLoadSegment>> {
    if header.phoff == 0 || header.phnum == 0 {
        return Ok(Vec::new());
    }
    let mut phnum = header.phnum as u64;
    if header.phnum == PN_XNUM && header.shoff != 0 {
        if reader.seek(SeekFrom::Start(header.shoff as u64)).is_ok() {
            let mut shdr0_bytes = [0; Elf32Shdr::SIZE];
            if reader.read_exact(&mut shdr0_bytes).is_ok() {
                if let Ok(shdr0) = Elf32Shdr::parse(&ByteReader::new(&shdr0_bytes, endian), 0) {
                    phnum = shdr0.sh_info as u64;
                }
            }
        }
    }
    if phnum == 0 {
        return Ok(Vec::new());
    }
    let entry_size = if header.phentsize == 0 {
        Elf32Phdr::SIZE
    } else {
        header.phentsize as usize
    };
    if entry_size < Elf32Phdr::SIZE {
        return Err(err!(loader, "ELF32 program-header entry is too small"));
    }

    let mut segments = Vec::new();
    for index in 0..phnum {
        let offset = (header.phoff as u64)
            .checked_add(
                index
                    .checked_mul(entry_size as u64)
                    .ok_or_else(|| err!(loader, "ELF32 program-header offset overflow"))?,
            )
            .ok_or_else(|| err!(loader, "ELF32 program-header offset overflow"))?;
        reader
            .seek(SeekFrom::Start(offset))
            .map_err(|error| err!(loader, "Could not seek to ELF32 program header: {error}"))?;
        let mut bytes = [0; Elf32Phdr::SIZE];
        reader
            .read_exact(&mut bytes)
            .map_err(|error| err!(loader, "Truncated ELF32 program-header table: {error}"))?;
        let phdr = Elf32Phdr::parse(&ByteReader::new(&bytes, endian), 0)?;
        if phdr.p_type == PT_LOAD && phdr.p_memsz > 0 {
            segments.push(ElfLoadSegment {
                file_offset: phdr.p_offset as u64,
                virtual_address: phdr.p_vaddr as u64,
                file_size: phdr.p_filesz as u64,
                memory_size: phdr.p_memsz as u64,
            });
        }
    }
    Ok(segments)
}

fn read_program_headers_64(
    bytes: &[u8],
    header: &Elf64Header,
    phnum: usize,
    endian: Endian,
) -> Vec<Elf64Phdr> {
    if header.phoff == 0 || phnum == 0 {
        return Vec::new();
    }
    let reader = ByteReader::new(bytes, endian);
    let entry_size = if header.phentsize > 0 {
        header.phentsize as usize
    } else {
        Elf64Phdr::SIZE
    };
    (0..phnum)
        .filter_map(|index| {
            let offset = header
                .phoff
                .saturating_add(index as u64 * entry_size as u64) as usize;
            Elf64Phdr::parse(&reader, offset).ok()
        })
        .collect()
}

fn read_program_headers_32(
    bytes: &[u8],
    header: &Elf32Header,
    phnum: usize,
    endian: Endian,
) -> Vec<Elf32Phdr> {
    if header.phoff == 0 || phnum == 0 {
        return Vec::new();
    }
    let reader = ByteReader::new(bytes, endian);
    let entry_size = if header.phentsize > 0 {
        header.phentsize as usize
    } else {
        Elf32Phdr::SIZE
    };
    (0..phnum)
        .filter_map(|index| {
            let offset =
                (header.phoff as u64).saturating_add(index as u64 * entry_size as u64) as usize;
            Elf32Phdr::parse(&reader, offset).ok()
        })
        .collect()
}

fn image_base_from_phdrs_64(phdrs: &[Elf64Phdr]) -> Option<u64> {
    phdrs
        .iter()
        .filter(|phdr| phdr.p_type == PT_LOAD && phdr.p_memsz > 0)
        .map(|phdr| phdr.p_vaddr)
        .min()
}

fn image_base_from_phdrs_32(phdrs: &[Elf32Phdr]) -> Option<u64> {
    phdrs
        .iter()
        .filter(|phdr| phdr.p_type == PT_LOAD && phdr.p_memsz > 0)
        .map(|phdr| phdr.p_vaddr as u64)
        .min()
}

fn load_segments_as_sections_64(phdrs: &[Elf64Phdr]) -> Vec<SectionInfo> {
    phdrs
        .iter()
        .enumerate()
        .filter(|(_, phdr)| phdr.p_type == PT_LOAD && phdr.p_memsz > 0)
        .map(|(index, phdr)| SectionInfo {
            name: format!("PT_LOAD_{index}"),
            virtual_address: phdr.p_vaddr,
            virtual_size: phdr.p_memsz,
            file_offset: phdr.p_offset,
            file_size: phdr.p_filesz,
            is_executable: (phdr.p_flags & PF_X) != 0,
            is_readable: (phdr.p_flags & PF_R) != 0,
            is_writable: (phdr.p_flags & PF_W) != 0,
        })
        .collect()
}

fn load_segments_as_sections_32(phdrs: &[Elf32Phdr]) -> Vec<SectionInfo> {
    phdrs
        .iter()
        .enumerate()
        .filter(|(_, phdr)| phdr.p_type == PT_LOAD && phdr.p_memsz > 0)
        .map(|(index, phdr)| SectionInfo {
            name: format!("PT_LOAD_{index}"),
            virtual_address: phdr.p_vaddr as u64,
            virtual_size: phdr.p_memsz as u64,
            file_offset: phdr.p_offset as u64,
            file_size: phdr.p_filesz as u64,
            is_executable: (phdr.p_flags & PF_X) != 0,
            is_readable: (phdr.p_flags & PF_R) != 0,
            is_writable: (phdr.p_flags & PF_W) != 0,
        })
        .collect()
}

fn assign_relocatable_section_addresses_64(shdrs: &[Elf64Shdr]) -> Vec<u64> {
    let mut next = RELOCATABLE_IMAGE_BASE;
    let mut addresses = vec![0; shdrs.len()];
    for (index, shdr) in shdrs.iter().enumerate() {
        if (shdr.sh_flags & SHF_ALLOC) == 0 || shdr.sh_size == 0 {
            continue;
        }
        next = align_up(next, shdr.sh_addralign);
        addresses[index] = next;
        next = next.saturating_add(shdr.sh_size);
    }
    addresses
}

fn assign_relocatable_section_addresses_32(shdrs: &[Elf32Shdr]) -> Vec<u64> {
    let mut next = RELOCATABLE_IMAGE_BASE;
    let mut addresses = vec![0; shdrs.len()];
    for (index, shdr) in shdrs.iter().enumerate() {
        if (shdr.sh_flags as u64 & SHF_ALLOC) == 0 || shdr.sh_size == 0 {
            continue;
        }
        next = align_up(next, shdr.sh_addralign as u64);
        addresses[index] = next;
        next = next.saturating_add(shdr.sh_size as u64);
    }
    addresses
}

fn align_up(value: u64, alignment: u64) -> u64 {
    let alignment = alignment.max(1);
    if !alignment.is_power_of_two() {
        return value;
    }
    // `sh_addralign` is untrusted: an alignment near 2^63 has no aligned
    // address above `value`, so leave the address where it is.
    value
        .checked_add(alignment - 1)
        .map_or(value, |bumped| bumped & !(alignment - 1))
}

fn generate_elf_header_types(
    is_64bit: bool,
    image_base: u64,
    phoff: u64,
    phnum: usize,
    shoff: u64,
    shnum: usize,
) -> (
    Vec<crate::loader::types::InferredTypeInfo>,
    std::collections::HashMap<u64, String>,
) {
    use crate::loader::types::{InferredFieldInfo, InferredTypeInfo};
    let mut types = Vec::new();
    // Struct layouts (below) are address-scoped and only surface via
    // explicit type-at-address lookups, so they're safe to generate
    // regardless of image_base. Symbol *names* used to be registered here
    // too, but that fed the constant-pointer-canonicalization pass and
    // caused unrelated computed addresses throughout the binary to render
    // as `&ELF_HEADER [+ offset]` -- see the comment at the first
    // (removed) `symbols.insert` call site below for details. This map is
    // kept only for call-site signature compatibility.
    let symbols = std::collections::HashMap::new();

    // 1. ELF Header
    let ehdr_name = if is_64bit { "Elf64_Ehdr" } else { "Elf32_Ehdr" };
    let ehdr_size = if is_64bit { 64 } else { 52 };
    let ehdr_fields = if is_64bit {
        vec![
            InferredFieldInfo {
                name: "e_ident".to_string(),
                type_name: "unsigned char[16]".to_string(),
                offset: 0,
                size: 16,
            },
            InferredFieldInfo {
                name: "e_type".to_string(),
                type_name: "Elf64_Half".to_string(),
                offset: 16,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_machine".to_string(),
                type_name: "Elf64_Half".to_string(),
                offset: 18,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_version".to_string(),
                type_name: "Elf64_Word".to_string(),
                offset: 20,
                size: 4,
            },
            InferredFieldInfo {
                name: "e_entry".to_string(),
                type_name: "Elf64_Addr".to_string(),
                offset: 24,
                size: 8,
            },
            InferredFieldInfo {
                name: "e_phoff".to_string(),
                type_name: "Elf64_Off".to_string(),
                offset: 32,
                size: 8,
            },
            InferredFieldInfo {
                name: "e_shoff".to_string(),
                type_name: "Elf64_Off".to_string(),
                offset: 40,
                size: 8,
            },
            InferredFieldInfo {
                name: "e_flags".to_string(),
                type_name: "Elf64_Word".to_string(),
                offset: 48,
                size: 4,
            },
            InferredFieldInfo {
                name: "e_ehsize".to_string(),
                type_name: "Elf64_Half".to_string(),
                offset: 52,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_phentsize".to_string(),
                type_name: "Elf64_Half".to_string(),
                offset: 54,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_phnum".to_string(),
                type_name: "Elf64_Half".to_string(),
                offset: 56,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_shentsize".to_string(),
                type_name: "Elf64_Half".to_string(),
                offset: 58,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_shnum".to_string(),
                type_name: "Elf64_Half".to_string(),
                offset: 60,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_shstrndx".to_string(),
                type_name: "Elf64_Half".to_string(),
                offset: 62,
                size: 2,
            },
        ]
    } else {
        vec![
            InferredFieldInfo {
                name: "e_ident".to_string(),
                type_name: "unsigned char[16]".to_string(),
                offset: 0,
                size: 16,
            },
            InferredFieldInfo {
                name: "e_type".to_string(),
                type_name: "Elf32_Half".to_string(),
                offset: 16,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_machine".to_string(),
                type_name: "Elf32_Half".to_string(),
                offset: 18,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_version".to_string(),
                type_name: "Elf32_Word".to_string(),
                offset: 20,
                size: 4,
            },
            InferredFieldInfo {
                name: "e_entry".to_string(),
                type_name: "Elf32_Addr".to_string(),
                offset: 24,
                size: 4,
            },
            InferredFieldInfo {
                name: "e_phoff".to_string(),
                type_name: "Elf32_Off".to_string(),
                offset: 28,
                size: 4,
            },
            InferredFieldInfo {
                name: "e_shoff".to_string(),
                type_name: "Elf32_Off".to_string(),
                offset: 32,
                size: 4,
            },
            InferredFieldInfo {
                name: "e_flags".to_string(),
                type_name: "Elf32_Word".to_string(),
                offset: 36,
                size: 4,
            },
            InferredFieldInfo {
                name: "e_ehsize".to_string(),
                type_name: "Elf32_Half".to_string(),
                offset: 40,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_phentsize".to_string(),
                type_name: "Elf32_Half".to_string(),
                offset: 42,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_phnum".to_string(),
                type_name: "Elf32_Half".to_string(),
                offset: 44,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_shentsize".to_string(),
                type_name: "Elf32_Half".to_string(),
                offset: 46,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_shnum".to_string(),
                type_name: "Elf32_Half".to_string(),
                offset: 48,
                size: 2,
            },
            InferredFieldInfo {
                name: "e_shstrndx".to_string(),
                type_name: "Elf32_Half".to_string(),
                offset: 50,
                size: 2,
            },
        ]
    };
    types.push(InferredTypeInfo {
        name: ehdr_name.to_string(),
        mangled_name: ehdr_name.to_string(),
        kind: "struct".to_string(),
        source: "elf_header".to_string(),
        fields: ehdr_fields,
        size: ehdr_size,
        metadata_address: image_base,
        vtables: Vec::new(),
        bases: Vec::new(),
    });
    // Deliberately not registered into `symbols`: this map feeds the
    // constant-pointer-canonicalization pass, which rewrites any raw
    // address constant into `&SYMBOL_NAME [+ offset]`. `image_base` is the
    // base every other address in the binary is naturally computed
    // relative to (e.g. ADRP-style page-then-offset address construction),
    // so registering a name here causes unrelated computed addresses --
    // most commonly a plain function pointer -- to render as
    // `&ELF_HEADER + <large offset>` instead of the real symbol they
    // actually point to. Genuine ELF-header self-introspection is rare
    // enough that this isn't worth the collateral damage; the struct type
    // above is still available for explicit type-at-address lookups.

    // 2. Program Headers
    if phoff != 0 && phnum > 0 {
        let phdr_name = if is_64bit { "Elf64_Phdr" } else { "Elf32_Phdr" };
        let phdr_size = if is_64bit { 56 } else { 32 };
        let phdr_fields = if is_64bit {
            vec![
                InferredFieldInfo {
                    name: "p_type".to_string(),
                    type_name: "Elf64_Word".to_string(),
                    offset: 0,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "p_flags".to_string(),
                    type_name: "Elf64_Word".to_string(),
                    offset: 4,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "p_offset".to_string(),
                    type_name: "Elf64_Off".to_string(),
                    offset: 8,
                    size: 8,
                },
                InferredFieldInfo {
                    name: "p_vaddr".to_string(),
                    type_name: "Elf64_Addr".to_string(),
                    offset: 16,
                    size: 8,
                },
                InferredFieldInfo {
                    name: "p_paddr".to_string(),
                    type_name: "Elf64_Addr".to_string(),
                    offset: 24,
                    size: 8,
                },
                InferredFieldInfo {
                    name: "p_filesz".to_string(),
                    type_name: "Elf64_Xword".to_string(),
                    offset: 32,
                    size: 8,
                },
                InferredFieldInfo {
                    name: "p_memsz".to_string(),
                    type_name: "Elf64_Xword".to_string(),
                    offset: 40,
                    size: 8,
                },
                InferredFieldInfo {
                    name: "p_align".to_string(),
                    type_name: "Elf64_Xword".to_string(),
                    offset: 48,
                    size: 8,
                },
            ]
        } else {
            vec![
                InferredFieldInfo {
                    name: "p_type".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 0,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "p_offset".to_string(),
                    type_name: "Elf32_Off".to_string(),
                    offset: 4,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "p_vaddr".to_string(),
                    type_name: "Elf32_Addr".to_string(),
                    offset: 8,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "p_paddr".to_string(),
                    type_name: "Elf32_Addr".to_string(),
                    offset: 12,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "p_filesz".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 16,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "p_memsz".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 20,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "p_flags".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 24,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "p_align".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 28,
                    size: 4,
                },
            ]
        };
        if let Some(phdr_va) = image_base.checked_add(phoff) {
            types.push(InferredTypeInfo {
                name: phdr_name.to_string(),
                mangled_name: phdr_name.to_string(),
                kind: "struct".to_string(),
                source: "elf_header".to_string(),
                fields: phdr_fields,
                size: u32::try_from((phdr_size as usize).saturating_mul(phnum)).unwrap_or(u32::MAX),
                metadata_address: phdr_va,
                vtables: Vec::new(),
                bases: Vec::new(),
            });
        }
    }

    // 3. Section Headers
    if shoff != 0 && shnum > 0 {
        let shdr_name = if is_64bit { "Elf64_Shdr" } else { "Elf32_Shdr" };
        let shdr_size = if is_64bit { 64 } else { 40 };
        let shdr_fields = if is_64bit {
            vec![
                InferredFieldInfo {
                    name: "sh_name".to_string(),
                    type_name: "Elf64_Word".to_string(),
                    offset: 0,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_type".to_string(),
                    type_name: "Elf64_Word".to_string(),
                    offset: 4,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_flags".to_string(),
                    type_name: "Elf64_Xword".to_string(),
                    offset: 8,
                    size: 8,
                },
                InferredFieldInfo {
                    name: "sh_addr".to_string(),
                    type_name: "Elf64_Addr".to_string(),
                    offset: 16,
                    size: 8,
                },
                InferredFieldInfo {
                    name: "sh_offset".to_string(),
                    type_name: "Elf64_Off".to_string(),
                    offset: 24,
                    size: 8,
                },
                InferredFieldInfo {
                    name: "sh_size".to_string(),
                    type_name: "Elf64_Xword".to_string(),
                    offset: 32,
                    size: 8,
                },
                InferredFieldInfo {
                    name: "sh_link".to_string(),
                    type_name: "Elf64_Word".to_string(),
                    offset: 40,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_info".to_string(),
                    type_name: "Elf64_Word".to_string(),
                    offset: 44,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_addralign".to_string(),
                    type_name: "Elf64_Xword".to_string(),
                    offset: 48,
                    size: 8,
                },
                InferredFieldInfo {
                    name: "sh_entsize".to_string(),
                    type_name: "Elf64_Xword".to_string(),
                    offset: 56,
                    size: 8,
                },
            ]
        } else {
            vec![
                InferredFieldInfo {
                    name: "sh_name".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 0,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_type".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 4,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_flags".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 8,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_addr".to_string(),
                    type_name: "Elf32_Addr".to_string(),
                    offset: 12,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_offset".to_string(),
                    type_name: "Elf32_Off".to_string(),
                    offset: 16,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_size".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 20,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_link".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 24,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_info".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 28,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_addralign".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 32,
                    size: 4,
                },
                InferredFieldInfo {
                    name: "sh_entsize".to_string(),
                    type_name: "Elf32_Word".to_string(),
                    offset: 36,
                    size: 4,
                },
            ]
        };
        if let Some(shdr_va) = image_base.checked_add(shoff) {
            types.push(InferredTypeInfo {
                name: shdr_name.to_string(),
                mangled_name: shdr_name.to_string(),
                kind: "struct".to_string(),
                source: "elf_header".to_string(),
                fields: shdr_fields,
                size: u32::try_from((shdr_size as usize).saturating_mul(shnum)).unwrap_or(u32::MAX),
                metadata_address: shdr_va,
                vtables: Vec::new(),
                bases: Vec::new(),
            });
        }
    }

    (types, symbols)
}

fn parse_relocations_64(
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

fn parse_relocations_32(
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

fn parse_gnu_versions_64(
    full_data: &[u8],
    shdrs: &[Elf64Shdr],
    endian: Endian,
) -> HashMap<u32, String> {
    let reader = ByteReader::new(full_data, endian);
    let mut ver_names = HashMap::new();

    // 1. Parse SHT_GNU_verdef
    for shdr in shdrs.iter().filter(|s| s.sh_type == 0x6ffffffd) {
        let Some(strtab_shdr) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let Some(strtab_data) =
            section_bytes(full_data, strtab_shdr.sh_offset, strtab_shdr.sh_size)
        else {
            continue;
        };

        let mut offset = shdr.sh_offset as usize;
        let Some(end) = offset.checked_add(shdr.sh_size as usize) else {
            continue;
        };

        while offset + 20 <= end {
            let Ok(vd_version) = reader.u16(offset) else {
                break;
            };
            if vd_version == 0 {
                break;
            }
            let Ok(vd_ndx) = reader.u16(offset + 4) else {
                break;
            };
            let Ok(vd_aux) = reader.u32(offset + 12) else {
                break;
            };
            let Ok(vd_next) = reader.u32(offset + 16) else {
                break;
            };

            let aux_offset = offset + vd_aux as usize;
            if aux_offset + 8 <= full_data.len() {
                let Ok(vda_name) = reader.u32(aux_offset) else {
                    break;
                };
                let ver_name = extract_cstring(strtab_data, vda_name as usize);
                if !ver_name.is_empty() {
                    ver_names.insert(vd_ndx as u32, ver_name);
                }
            }

            if vd_next == 0 {
                break;
            }
            offset += vd_next as usize;
        }
    }

    // 2. Parse SHT_GNU_verneed
    for shdr in shdrs.iter().filter(|s| s.sh_type == 0x6ffffffe) {
        let Some(strtab_shdr) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let Some(strtab_data) =
            section_bytes(full_data, strtab_shdr.sh_offset, strtab_shdr.sh_size)
        else {
            continue;
        };

        let mut offset = shdr.sh_offset as usize;
        let Some(end) = offset.checked_add(shdr.sh_size as usize) else {
            continue;
        };

        while offset + 16 <= end {
            let Ok(vn_version) = reader.u16(offset) else {
                break;
            };
            if vn_version == 0 {
                break;
            }
            let Ok(vn_cnt) = reader.u16(offset + 2) else {
                break;
            };
            let Ok(vn_aux) = reader.u32(offset + 8) else {
                break;
            };
            let Ok(vn_next) = reader.u32(offset + 12) else {
                break;
            };

            let mut aux_offset = offset + vn_aux as usize;
            for _ in 0..vn_cnt {
                if aux_offset + 16 > full_data.len() {
                    break;
                }
                let Ok(vna_other) = reader.u16(aux_offset + 6) else {
                    break;
                };
                let Ok(vna_name) = reader.u32(aux_offset + 8) else {
                    break;
                };
                let Ok(vna_next) = reader.u32(aux_offset + 12) else {
                    break;
                };

                let ver_name = extract_cstring(strtab_data, vna_name as usize);
                if !ver_name.is_empty() {
                    ver_names.insert(vna_other as u32, ver_name);
                }

                if vna_next == 0 {
                    break;
                }
                aux_offset += vna_next as usize;
            }

            if vn_next == 0 {
                break;
            }
            offset += vn_next as usize;
        }
    }

    ver_names
}

fn map_symbol_versions_64(
    full_data: &[u8],
    shdrs: &[Elf64Shdr],
    endian: Endian,
    ver_names: &HashMap<u32, String>,
) -> (HashMap<u64, String>, HashMap<String, String>) {
    let reader = ByteReader::new(full_data, endian);
    let mut symbol_versions = HashMap::new();
    let mut symbol_version_names = HashMap::new();

    for shdr in shdrs.iter().filter(|s| s.sh_type == 0x6fffffff) {
        let Some(symtab_shdr) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let strtab = symbol_string_table_64(full_data, shdrs, symtab_shdr);

        let versym_offset = shdr.sh_offset as usize;
        let versym_count = (shdr.sh_size as usize) / 2;

        let symtab_offset = symtab_shdr.sh_offset as usize;
        let symtab_entry_size = if symtab_shdr.sh_entsize > 0 {
            symtab_shdr.sh_entsize as usize
        } else {
            Elf64Sym::SIZE
        };
        let symtab_count = (symtab_shdr.sh_size as usize) / symtab_entry_size;

        let count = versym_count.min(symtab_count);
        for idx in 0..count {
            let Ok(ver_idx) = reader.u16(versym_offset.saturating_add(idx * 2)) else {
                break;
            };
            let clean_ver_idx = (ver_idx & 0x7FFF) as u32;

            if clean_ver_idx >= 2 {
                if let Some(ver_name) = ver_names.get(&clean_ver_idx) {
                    let sym_offset =
                        entry_offset(full_data.len(), symtab_offset, idx, symtab_entry_size);
                    if let Some(sym_offset) = sym_offset {
                        if let Ok(sym_val) = reader.u64(sym_offset + 8) {
                            if sym_val != 0 {
                                symbol_versions.insert(sym_val, ver_name.clone());
                            }
                        }
                    }
                    if let Some(strtab_data) = strtab {
                        if let Some(name) =
                            symbol_name_64(full_data, symtab_shdr, strtab_data, idx, endian)
                        {
                            let is_default = (ver_idx & 0x8000) == 0;
                            let bare = name.split('@').next().unwrap_or(&name).to_string();
                            symbol_version_names.insert(name.clone(), ver_name.clone());
                            symbol_version_names
                                .insert(format!("{bare}@{ver_name}"), ver_name.clone());
                            symbol_version_names
                                .insert(format!("{bare}@@{ver_name}"), ver_name.clone());
                            if is_default || !symbol_version_names.contains_key(&bare) {
                                symbol_version_names.insert(bare, ver_name.clone());
                            }
                        }
                    }
                }
            }
        }
    }

    (symbol_versions, symbol_version_names)
}

fn parse_gnu_versions_32(
    full_data: &[u8],
    shdrs: &[Elf32Shdr],
    endian: Endian,
) -> HashMap<u32, String> {
    let reader = ByteReader::new(full_data, endian);
    let mut ver_names = HashMap::new();

    // 1. Parse SHT_GNU_verdef
    for shdr in shdrs.iter().filter(|s| s.sh_type == 0x6ffffffd) {
        let Some(strtab_shdr) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let Some(strtab_data) =
            section_bytes(full_data, strtab_shdr.sh_offset, strtab_shdr.sh_size)
        else {
            continue;
        };

        let mut offset = shdr.sh_offset as usize;
        let Some(end) = offset.checked_add(shdr.sh_size as usize) else {
            continue;
        };

        while offset + 20 <= end {
            let Ok(vd_version) = reader.u16(offset) else {
                break;
            };
            if vd_version == 0 {
                break;
            }
            let Ok(vd_ndx) = reader.u16(offset + 4) else {
                break;
            };
            let Ok(vd_aux) = reader.u32(offset + 12) else {
                break;
            };
            let Ok(vd_next) = reader.u32(offset + 16) else {
                break;
            };

            let aux_offset = offset + vd_aux as usize;
            if aux_offset + 8 <= full_data.len() {
                let Ok(vda_name) = reader.u32(aux_offset) else {
                    break;
                };
                let ver_name = extract_cstring(strtab_data, vda_name as usize);
                if !ver_name.is_empty() {
                    ver_names.insert(vd_ndx as u32, ver_name);
                }
            }

            if vd_next == 0 {
                break;
            }
            offset += vd_next as usize;
        }
    }

    // 2. Parse SHT_GNU_verneed
    for shdr in shdrs.iter().filter(|s| s.sh_type == 0x6ffffffe) {
        let Some(strtab_shdr) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let Some(strtab_data) =
            section_bytes(full_data, strtab_shdr.sh_offset, strtab_shdr.sh_size)
        else {
            continue;
        };

        let mut offset = shdr.sh_offset as usize;
        let Some(end) = offset.checked_add(shdr.sh_size as usize) else {
            continue;
        };

        while offset + 16 <= end {
            let Ok(vn_version) = reader.u16(offset) else {
                break;
            };
            if vn_version == 0 {
                break;
            }
            let Ok(vn_cnt) = reader.u16(offset + 2) else {
                break;
            };
            let Ok(vn_aux) = reader.u32(offset + 8) else {
                break;
            };
            let Ok(vn_next) = reader.u32(offset + 12) else {
                break;
            };

            let mut aux_offset = offset + vn_aux as usize;
            for _ in 0..vn_cnt {
                if aux_offset + 16 > full_data.len() {
                    break;
                }
                let Ok(vna_other) = reader.u16(aux_offset + 6) else {
                    break;
                };
                let Ok(vna_name) = reader.u32(aux_offset + 8) else {
                    break;
                };
                let Ok(vna_next) = reader.u32(aux_offset + 12) else {
                    break;
                };

                let ver_name = extract_cstring(strtab_data, vna_name as usize);
                if !ver_name.is_empty() {
                    ver_names.insert(vna_other as u32, ver_name);
                }

                if vna_next == 0 {
                    break;
                }
                aux_offset += vna_next as usize;
            }

            if vn_next == 0 {
                break;
            }
            offset += vn_next as usize;
        }
    }

    ver_names
}

fn map_symbol_versions_32(
    full_data: &[u8],
    shdrs: &[Elf32Shdr],
    endian: Endian,
    ver_names: &HashMap<u32, String>,
) -> (HashMap<u64, String>, HashMap<String, String>) {
    let reader = ByteReader::new(full_data, endian);
    let mut symbol_versions = HashMap::new();
    let mut symbol_version_names = HashMap::new();

    for shdr in shdrs.iter().filter(|s| s.sh_type == 0x6fffffff) {
        let Some(symtab_shdr) = shdrs.get(shdr.sh_link as usize) else {
            continue;
        };
        let strtab = symbol_string_table_32(full_data, shdrs, symtab_shdr);

        let versym_offset = shdr.sh_offset as usize;
        let versym_count = (shdr.sh_size as usize) / 2;

        let symtab_offset = symtab_shdr.sh_offset as usize;
        let symtab_entry_size = if symtab_shdr.sh_entsize > 0 {
            symtab_shdr.sh_entsize as usize
        } else {
            Elf32Sym::SIZE
        };
        let symtab_count = (symtab_shdr.sh_size as usize) / symtab_entry_size;

        let count = versym_count.min(symtab_count);
        for idx in 0..count {
            let Ok(ver_idx) = reader.u16(versym_offset.saturating_add(idx * 2)) else {
                break;
            };
            let clean_ver_idx = (ver_idx & 0x7FFF) as u32;

            if clean_ver_idx >= 2 {
                if let Some(ver_name) = ver_names.get(&clean_ver_idx) {
                    let sym_offset =
                        entry_offset(full_data.len(), symtab_offset, idx, symtab_entry_size);
                    if let Some(sym_offset) = sym_offset {
                        if let Ok(sym_val) = reader.u32(sym_offset + 4) {
                            if sym_val != 0 {
                                symbol_versions.insert(sym_val as u64, ver_name.clone());
                            }
                        }
                    }
                    if let Some(strtab_data) = strtab {
                        if let Some(name) =
                            symbol_name_32(full_data, symtab_shdr, strtab_data, idx, endian)
                        {
                            let is_default = (ver_idx & 0x8000) == 0;
                            let bare = name.split('@').next().unwrap_or(&name).to_string();
                            symbol_version_names.insert(name.clone(), ver_name.clone());
                            symbol_version_names
                                .insert(format!("{bare}@{ver_name}"), ver_name.clone());
                            symbol_version_names
                                .insert(format!("{bare}@@{ver_name}"), ver_name.clone());
                            if is_default || !symbol_version_names.contains_key(&bare) {
                                symbol_version_names.insert(bare, ver_name.clone());
                            }
                        }
                    }
                }
            }
        }
    }

    (symbol_versions, symbol_version_names)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// `sh_type` of a string table; only the test headers need it.
    const SHT_STRTAB: u32 = 3;

    fn shdr32(sh_offset: u32, sh_size: u32) -> Elf32Shdr {
        Elf32Shdr {
            sh_name: 0,
            sh_type: SHT_STRTAB,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset,
            sh_size,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 1,
            sh_entsize: 0,
        }
    }

    fn shdr64(sh_offset: u64, sh_size: u64) -> Elf64Shdr {
        Elf64Shdr {
            sh_name: 0,
            sh_type: SHT_STRTAB,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset,
            sh_size,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 1,
            sh_entsize: 0,
        }
    }

    /// A symbol table whose string table starts past the end of the file is
    /// malformed input, not a reason to panic: `then_some(&data[start..end])`
    /// sliced before it checked the bounds (found by `fuzz_elf_parser`).
    #[test]
    fn symbol_string_table_rejects_a_range_outside_the_file() {
        let data = [0u8; 191];

        // sh_link = 0, so the section is its own string table.
        let past_end32 = shdr32(1_560_281_088, 16);
        assert!(symbol_string_table_32(&data, &[past_end32.clone()], &past_end32).is_none());
        let past_end64 = shdr64(1_560_281_088, 16);
        assert!(symbol_string_table_64(&data, &[past_end64.clone()], &past_end64).is_none());

        // Starts inside the file, ends outside it.
        let straddles32 = shdr32(180, 100);
        assert!(symbol_string_table_32(&data, &[straddles32.clone()], &straddles32).is_none());
        let straddles64 = shdr64(180, 100);
        assert!(symbol_string_table_64(&data, &[straddles64.clone()], &straddles64).is_none());

        // The in-range case still resolves.
        let inside32 = shdr32(100, 50);
        assert_eq!(
            symbol_string_table_32(&data, &[inside32.clone()], &inside32).map(<[u8]>::len),
            Some(50)
        );
        let inside64 = shdr64(100, 50);
        assert_eq!(
            symbol_string_table_64(&data, &[inside64.clone()], &inside64).map(<[u8]>::len),
            Some(50)
        );
    }

    /// `start + index * entry_size` is attacker-controlled arithmetic.
    #[test]
    fn entry_offset_rejects_overflow_and_out_of_file_entries() {
        // In range: the third 24-byte entry of a table at 100 in a 200-byte file.
        assert_eq!(entry_offset(200, 100, 2, 24), Some(148));
        // Entry runs past the end of the file.
        assert_eq!(entry_offset(200, 100, 4, 24), None);
        // The multiplication overflows.
        assert_eq!(entry_offset(200, 0, usize::MAX, 24), None);
        // The addition overflows.
        assert_eq!(entry_offset(200, usize::MAX - 8, 1, 24), None);
        // The final `+ entry_size` overflows.
        assert_eq!(entry_offset(usize::MAX, usize::MAX - 8, 0, 24), None);
        // Zero-sized entries never go out of range.
        assert_eq!(entry_offset(200, 100, 5, 0), Some(100));
    }

    #[test]
    fn elf_nobits_sections_have_no_file_bytes() {
        assert_eq!(elf_section_file_size(SHT_NOBITS, 0x158), 0);
        assert_eq!(elf_section_file_size(SHT_SYMTAB, 0x158), 0x158);
    }

    #[test]
    fn non_allocated_sections_do_not_claim_runtime_access() {
        for flags in [SHF_WRITE, SHF_EXECINSTR, SHF_WRITE | SHF_EXECINSTR] {
            assert_eq!(elf_section_runtime_access(flags), (false, false, false));
        }

        assert_eq!(elf_section_runtime_access(SHF_ALLOC), (false, true, false));
        assert_eq!(
            elf_section_runtime_access(SHF_ALLOC | SHF_WRITE | SHF_EXECINSTR),
            (true, true, true)
        );
    }

    #[test]
    fn load_segments_exposes_file_and_va_coordinates_for_exec_and_pie() {
        let exec_path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_lsda_test.elf");
        let pie_path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_lsda_pie_test.elf");
        let exec_bytes = std::fs::read(exec_path).expect("read ET_EXEC fixture");
        let pie_bytes = std::fs::read(pie_path).expect("read ET_DYN fixture");

        let exec = ElfLoader::load_segments(&exec_bytes).expect("parse ET_EXEC PT_LOADs");
        let pie = ElfLoader::load_segments(&pie_bytes).expect("parse ET_DYN PT_LOADs");

        assert!(
            exec.len() >= 2,
            "expected multiple ET_EXEC PT_LOAD segments"
        );
        assert!(pie.len() >= 2, "expected multiple ET_DYN PT_LOAD segments");
        assert!(exec.iter().all(|segment| segment.memory_size > 0));
        assert!(pie.iter().all(|segment| segment.memory_size > 0));
        assert!(
            exec.iter()
                .any(|segment| segment.virtual_address >= 0x400000)
        );
        assert_eq!(
            pie.iter().map(|segment| segment.virtual_address).min(),
            Some(0),
            "PIE fixture should use the conventional ET_DYN zero-based VA domain"
        );
    }

    #[test]
    fn riscv_relocation_patch_encodes_hi20_and_lo12_fields() {
        let lui_a4_zero = 0x0000_0737;
        let ld_a4_a4_zero = 0x0007_3703;
        let sd_a4_a5_zero = 0x00e7_b023;

        assert_eq!(
            apply_riscv_relocation_to_word(lui_a4_zero, R_RISCV_HI20, 0x100098, 0)
                .expect("HI20 patch"),
            0x0010_0737
        );
        assert_eq!(
            apply_riscv_relocation_to_word(ld_a4_a4_zero, R_RISCV_LO12_I, 0x100098, 0)
                .expect("LO12_I patch"),
            0x0987_3703
        );
        assert_eq!(
            apply_riscv_relocation_to_word(sd_a4_a5_zero, R_RISCV_LO12_S, 0x1000a0, 0)
                .expect("LO12_S patch"),
            0x0ae7_b023
        );
    }

    #[test]
    fn arm_call_relocation_patch_encodes_pc_relative_branch_field() {
        let bl_self_loop = 0xebff_fffe;

        assert_eq!(
            arm_branch_addend(bl_self_loop),
            -8,
            "REL addend is encoded in the ARM branch immediate"
        );
        assert_eq!(
            apply_arm_relocation_to_word(
                bl_self_loop,
                R_ARM_CALL,
                0x100000,
                0x100018,
                None,
                Endian::Big,
            )
            .expect("ARM CALL patch"),
            0xebff_fff8
        );
    }

    #[test]
    fn arm_thumb_state_bit_is_not_part_of_a_function_address() {
        // Odd function symbol on ARM: the Thumb bit, not the address.
        assert_eq!(elf32_symbol_entry_address(0x8001, true, STT_FUNC), 0x8000);
        // Even one is already the address.
        assert_eq!(elf32_symbol_entry_address(0x8040, true, STT_FUNC), 0x8040);
        // Data keeps bit 0 -- an odd datum is genuinely at an odd address.
        assert_eq!(elf32_symbol_entry_address(0x9001, true, STT_OBJECT), 0x9001);
        // Every other machine addresses code bytewise; nothing is masked.
        assert_eq!(elf32_symbol_entry_address(0x8001, false, STT_FUNC), 0x8001);
    }

    #[test]
    fn arm_thumb_movw_movt_relocations_patch_symbol_address() {
        let movw_r1_zero_le_file_word = 0x0100_f240;
        let movt_r1_zero_le_file_word = 0x0100_f2c0;

        assert_eq!(
            apply_arm_relocation_to_word(
                movw_r1_zero_le_file_word,
                R_ARM_THM_MOVW_ABS_NC,
                0x100054,
                0x100044,
                None,
                Endian::Little,
            )
            .expect("THM MOVW patch"),
            0x0154_f240
        );
        assert_eq!(
            apply_arm_relocation_to_word(
                movt_r1_zero_le_file_word,
                R_ARM_THM_MOVT_ABS,
                0x100054,
                0x100048,
                None,
                Endian::Little,
            )
            .expect("THM MOVT patch"),
            0x0110_f2c0
        );
    }

    /// A relocatable object built from `fixtures/reloc_arches.c` (build lines
    /// in its header). These tests read a `benchmark/binary/...` tree that no
    /// checkout has, and returned without loading anything.
    fn reloc_fixture(name: &str) -> LoadedBinary {
        let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("fixtures")
            .join(name);
        LoadedBinary::from_file(&path)
            .unwrap_or_else(|e| panic!("load committed fixture {}: {e}", path.display()))
    }

    fn function_address(binary: &LoadedBinary, name: &str) -> u64 {
        binary
            .functions
            .iter()
            .find(|function| function.name == name)
            .unwrap_or_else(|| panic!("{name} symbol"))
            .address
    }

    #[test]
    fn elf32_arm_relocatable_call_relocations_patch_loaded_image() {
        let binary = reloc_fixture("armv4t_be_reloc_arches.o");
        assert_eq!(function_address(&binary, "recursive_fib"), 0x100008);
        let call = binary
            .view_bytes(0x100020, 4)
            .expect("recursive_fib call bytes");
        // BL with imm24 = -8: 0x100020 + 8 - 32 = 0x100008.
        assert_eq!(
            call,
            [0xeb, 0xff, 0xff, 0xf8],
            "R_ARM_CALL should retarget recursive_fib's BL to itself at 0x100008"
        );
    }

    #[test]
    fn elf32_arm_thumb_movw_movt_relocations_patch_loaded_image() {
        let binary = reloc_fixture("armv8m_reloc_arches.o");
        let movw = binary
            .view_bytes(0x100044, 4)
            .expect("math_sink MOVW bytes");
        let movt = binary
            .view_bytes(0x100048, 4)
            .expect("math_sink MOVT bytes");
        // T3 MOVW/MOVT: imm16 = imm4:i:imm3:imm8 across the two halfwords.
        let imm16 = |w: &[u8]| -> u32 {
            let hw1 = u32::from(u16::from_le_bytes([w[0], w[1]]));
            let hw2 = u32::from(u16::from_le_bytes([w[2], w[3]]));
            ((hw1 & 0xf) << 12)
                | (((hw1 >> 10) & 1) << 11)
                | (((hw2 >> 12) & 7) << 8)
                | (hw2 & 0xff)
        };
        let address = u64::from(imm16(&movw) | (imm16(&movt) << 16));
        assert_eq!(
            binary.inner().global_symbols.get(&address),
            Some(&"math_sink".to_string()),
            "R_ARM_THM_MOVW_ABS_NC/MOVT_ABS should materialize math_sink, got 0x{address:x}"
        );
        assert_eq!(
            [movw, movt].concat(),
            [0x40, 0xf2, 0xc8, 0x01, 0xc0, 0xf2, 0x10, 0x01]
        );
    }

    #[test]
    fn loongarch_branch_relocation_patch_encodes_split_immediates() {
        let bltu_a0_a1_self = 0x6800_0085;
        let bl_self = 0x5400_0000;

        assert_eq!(
            apply_loongarch_relocation_to_word(bltu_a0_a1_self, R_LARCH_B16, 0x100048, 0x100020, 0)
                .expect("B16 patch"),
            0x6800_2885
        );
        assert_eq!(
            apply_loongarch_relocation_to_word(bl_self, R_LARCH_B26, 0x100000, 0x100034, 0)
                .expect("B26 patch"),
            0x57ff_cfff
        );
    }

    #[test]
    fn elf64_loongarch_relocatable_branch_relocations_patch_loaded_image() {
        let binary = reloc_fixture("loongarch64_reloc_arches.o");
        let first_branch = binary
            .view_bytes(0x100040, 4)
            .expect("recursive_fib first branch bytes");
        let loop_branch = binary
            .view_bytes(0x100064, 4)
            .expect("recursive_fib loop branch bytes");
        // B16: offs16 in bits 25:10, in words.
        assert_eq!(
            first_branch,
            [0xd8, 0x2a, 0x00, 0x60],
            "R_LARCH_B16 should retarget the base-case branch to 0x100068"
        );
        assert_eq!(
            loop_branch,
            [0xd8, 0xee, 0xff, 0x67],
            "R_LARCH_B16 should retarget the loop branch to 0x100050"
        );
    }

    #[test]
    fn elf32_loongarch_relocatable_branch_relocations_patch_loaded_image() {
        let binary = reloc_fixture("loongarch32_reloc_arches.o");
        assert_eq!(function_address(&binary, "recursive_fib"), 0x100020);
        let recursive_call = binary
            .view_bytes(0x100054, 4)
            .expect("recursive_fib call bytes");
        assert_eq!(
            recursive_call,
            [0xff, 0xcf, 0xff, 0x57],
            "R_LARCH_B26 should retarget recursive_fib BL to 0x100020"
        );
    }

    #[test]
    fn elf64_ppc_be_relocatable_opd_symbols_resolve_to_text_addresses() {
        let binary = reloc_fixture("ppc64_be_reloc_arches.o");
        // Each `.opd` descriptor holds 0 plus an addend into `.text`, so only
        // an applied R_PPC64_ADDR64 puts these where their code is.
        assert_eq!(
            function_address(&binary, "recursive_fib"),
            0x100018,
            "ELFv1 .opd function descriptor must resolve to relocated .text entry"
        );
        assert_eq!(function_address(&binary, "dispatch"), 0x10010c);
        assert_eq!(
            binary.view_bytes(0x100018, 4).expect("recursive_fib bytes"),
            [0x7c, 0x08, 0x02, 0xa6],
            "recursive_fib starts with mflr r0"
        );
    }

    #[test]
    fn elf64_x86_64_relocatable_jump_table_patch_loaded_image() {
        let binary = reloc_fixture("x64_reloc_arches.o");
        let rodata = binary
            .sections
            .iter()
            .find(|section| section.name == ".rodata")
            .expect(".rodata section")
            .virtual_address;
        let dispatch = function_address(&binary, "dispatch");
        assert_eq!(dispatch, 0x100090);
        // `.rela.rodata`: five R_X86_64_64 against `.text` + the case offsets.
        for (slot, text_offset) in [0x9e_u64, 0xe8, 0xbe, 0xce, 0xae].into_iter().enumerate() {
            let entry = binary
                .view_bytes(rodata + 8 * slot as u64, 8)
                .expect("jump table entry");
            let target = u64::from_le_bytes(entry.try_into().expect("8 bytes"));
            assert_eq!(target, 0x100000 + text_offset, "jump table slot {slot}");
            assert!(
                (dispatch..dispatch + 113).contains(&target),
                "slot {slot} must land inside dispatch, got 0x{target:x}"
            );
        }
    }

    /// A call to a symbol the object does not define used to keep its zero
    /// displacement, which x86 SLEIGH decodes as a branch to the next
    /// instruction rather than a call. It now lands on the symbol's external
    /// slot, the address its import entry carries.
    #[test]
    fn elf64_x86_64_relocatable_calls_to_undefined_symbols_reach_their_external_slot() {
        let binary = reloc_fixture("x64_reloc_object.o");
        let import = binary
            .functions
            .iter()
            .find(|function| function.is_import && function.name == "external_sink")
            .expect("external_sink import");
        let text_end = binary
            .sections
            .iter()
            .filter(|section| section.virtual_address != 0)
            .map(|section| section.virtual_address + section.virtual_size)
            .max()
            .expect("allocated sections");
        assert!(
            import.address >= text_end && import.address < text_end + 0x2000,
            "slot 0x{:x} follows the image (ends 0x{text_end:x})",
            import.address
        );
        let (&site, _) = binary
            .inner()
            .relocation_symbols
            .iter()
            .find(|(_, name)| name.as_str() == "external_sink")
            .expect("relocation against external_sink");
        let displacement = binary.view_bytes(site, 4).expect("rel32 bytes");
        let displacement = i32::from_le_bytes(displacement.try_into().expect("4 bytes"));
        let target = (site + 4).wrapping_add_signed(i64::from(displacement));
        assert_eq!(target, import.address, "rel32 at 0x{site:x}");
    }

    /// `function_alias.c`: four FUNC symbols at one address. The function
    /// keeps the name it always got (the first in the table, a local); the
    /// other three used to be dropped and are now loader symbols, each with
    /// its own binding.
    #[test]
    fn elf_function_aliases_are_kept_as_loader_symbols() {
        let binary = reloc_fixture("x64_function_alias.o");
        let functions: Vec<_> = binary
            .functions
            .iter()
            .filter(|f| !f.is_import && f.address == 0x100000)
            .collect();
        assert_eq!(functions.len(), 1, "{functions:?}");
        assert_eq!(functions[0].name, "alias_local");
        let mut aliases: Vec<(&str, LoaderSymbolKind)> = binary
            .loader_symbols
            .iter()
            .filter(|s| s.address == 0x100000)
            .map(|s| (s.name.as_str(), s.kind))
            .collect();
        aliases.sort();
        let exported = LoaderSymbolKind::FunctionAlias { exported: true };
        assert_eq!(
            aliases,
            [
                ("alias_hidden", exported),
                ("alias_target", exported),
                ("alias_weak", exported)
            ]
        );
    }

    #[test]
    fn test_parse_elf_relro_and_symbol_versions() {
        let mut data = vec![0u8; 4096];

        // 1. ELF Identification
        data[0..4].copy_from_slice(&[0x7f, 0x45, 0x4c, 0x46]); // \x7fELF
        data[4] = 2; // Class 64-bit
        data[5] = 1; // Little Endian
        data[6] = 1; // Version 1

        // 2. ELF Header
        // e_type = ET_EXEC (2)
        data[16..18].copy_from_slice(&2u16.to_le_bytes());
        // e_machine = EM_X86_64 (62)
        data[18..20].copy_from_slice(&62u16.to_le_bytes());
        // e_version = 1
        data[20..24].copy_from_slice(&1u32.to_le_bytes());
        // e_entry = 0x1000
        data[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
        // e_phoff = 64
        data[32..40].copy_from_slice(&64u64.to_le_bytes());
        // e_shoff = 176 (64 + 2 * 56)
        data[40..48].copy_from_slice(&176u64.to_le_bytes());
        // e_ehsize = 64
        data[52..54].copy_from_slice(&64u16.to_le_bytes());
        // e_phentsize = 56
        data[54..56].copy_from_slice(&56u16.to_le_bytes());
        // e_phnum = 2
        data[56..58].copy_from_slice(&2u16.to_le_bytes());
        // e_shentsize = 64
        data[58..60].copy_from_slice(&64u16.to_le_bytes());
        // e_shnum = 7
        data[60..62].copy_from_slice(&7u16.to_le_bytes());
        // e_shstrndx = 6
        data[62..64].copy_from_slice(&6u16.to_le_bytes());

        // 3. Program Headers (at 64, size 56)
        // Program Header 0 (PT_LOAD)
        // p_type = 1
        data[64..68].copy_from_slice(&1u32.to_le_bytes());
        // p_flags = PF_R | PF_X (5)
        data[68..72].copy_from_slice(&5u32.to_le_bytes());
        // p_offset = 0
        data[72..80].copy_from_slice(&0u64.to_le_bytes());
        // p_vaddr = 0x1000
        data[80..88].copy_from_slice(&0x1000u64.to_le_bytes());
        // p_filesz = 1024
        data[96..104].copy_from_slice(&1024u64.to_le_bytes());
        // p_memsz = 1024
        data[104..112].copy_from_slice(&1024u64.to_le_bytes());

        // Program Header 1 (PT_GNU_RELRO)
        // p_type = 0x6474e552
        data[120..124].copy_from_slice(&0x6474e552u32.to_le_bytes());
        // p_flags = 4 (R)
        data[124..128].copy_from_slice(&4u32.to_le_bytes());
        // p_offset = 0x300
        data[128..136].copy_from_slice(&0x300u64.to_le_bytes());
        // p_vaddr = 0x2000
        data[136..144].copy_from_slice(&0x2000u64.to_le_bytes());
        // p_filesz = 0x100
        data[152..160].copy_from_slice(&0x100u64.to_le_bytes());
        // p_memsz = 0x100
        data[160..168].copy_from_slice(&0x100u64.to_le_bytes());

        // 4. Section Headers (at 176, size 64 each)
        // Section 0 (NULL) - stays all 0s

        // Section 1 (.data.rel.ro) - at 240
        // sh_name = 1 (offset into shstrtab)
        data[240..244].copy_from_slice(&1u32.to_le_bytes());
        // sh_type = 1 (SHT_PROGBITS)
        data[244..248].copy_from_slice(&1u32.to_le_bytes());
        // sh_flags = SHF_WRITE | SHF_ALLOC (3)
        data[248..256].copy_from_slice(&3u64.to_le_bytes());
        // sh_addr = 0x2000
        data[256..264].copy_from_slice(&0x2000u64.to_le_bytes());
        // sh_offset = 0x300
        data[264..272].copy_from_slice(&0x300u64.to_le_bytes());
        // sh_size = 0x100
        data[272..280].copy_from_slice(&0x100u64.to_le_bytes());

        // Section 2 (.dynsym) - at 304
        // sh_name = 14
        data[304..308].copy_from_slice(&14u32.to_le_bytes());
        // sh_type = 11 (SHT_DYNSYM)
        data[308..312].copy_from_slice(&11u32.to_le_bytes());
        // sh_flags = SHF_ALLOC (2)
        data[312..320].copy_from_slice(&2u64.to_le_bytes());
        // sh_addr = 0x2100
        data[320..328].copy_from_slice(&0x2100u64.to_le_bytes());
        // sh_offset = 0x400
        data[328..336].copy_from_slice(&0x400u64.to_le_bytes());
        // sh_size = 48 (2 entries of 24 bytes)
        data[336..344].copy_from_slice(&48u64.to_le_bytes());
        // sh_link = 3 (link to .dynstr)
        data[344..348].copy_from_slice(&3u32.to_le_bytes());
        // sh_entsize = 24
        data[360..368].copy_from_slice(&24u64.to_le_bytes());

        // Section 3 (.dynstr) - at 368
        // sh_name = 23
        data[368..372].copy_from_slice(&23u32.to_le_bytes());
        // sh_type = 3 (SHT_STRTAB)
        data[372..376].copy_from_slice(&3u32.to_le_bytes());
        // sh_flags = SHF_ALLOC (2)
        data[376..384].copy_from_slice(&2u64.to_le_bytes());
        // sh_addr = 0x2200
        data[384..392].copy_from_slice(&0x2200u64.to_le_bytes());
        // sh_offset = 0x500
        data[392..400].copy_from_slice(&0x500u64.to_le_bytes());
        // sh_size = 100
        data[400..408].copy_from_slice(&100u64.to_le_bytes());

        // Section 4 (.gnu.version) - at 432
        // sh_name = 31
        data[432..436].copy_from_slice(&31u32.to_le_bytes());
        // sh_type = 0x6fffffff (SHT_GNU_versym)
        data[436..440].copy_from_slice(&0x6fffffffu32.to_le_bytes());
        // sh_flags = SHF_ALLOC (2)
        data[440..448].copy_from_slice(&2u64.to_le_bytes());
        // sh_addr = 0x2300
        data[448..456].copy_from_slice(&0x2300u64.to_le_bytes());
        // sh_offset = 0x600
        data[456..464].copy_from_slice(&0x600u64.to_le_bytes());
        // sh_size = 4 (2 entries of 2 bytes)
        data[464..472].copy_from_slice(&4u64.to_le_bytes());
        // sh_link = 2 (link to .dynsym)
        data[472..476].copy_from_slice(&2u32.to_le_bytes());

        // Section 5 (.gnu.version_d) - at 496
        // sh_name = 45
        data[496..500].copy_from_slice(&45u32.to_le_bytes());
        // sh_type = 0x6ffffffd (SHT_GNU_verdef)
        data[500..504].copy_from_slice(&0x6ffffffdu32.to_le_bytes());
        // sh_flags = SHF_ALLOC (2)
        data[504..512].copy_from_slice(&2u64.to_le_bytes());
        // sh_addr = 0x2400
        data[512..520].copy_from_slice(&0x2400u64.to_le_bytes());
        // sh_offset = 0x700
        data[520..528].copy_from_slice(&0x700u64.to_le_bytes());
        // sh_size = 32
        data[528..536].copy_from_slice(&32u64.to_le_bytes());
        // sh_link = 3 (link to .dynstr)
        data[536..540].copy_from_slice(&3u32.to_le_bytes());

        // Section 6 (.shstrtab) - at 560
        // sh_name = 60
        data[560..564].copy_from_slice(&60u32.to_le_bytes());
        // sh_type = 3 (SHT_STRTAB)
        data[564..568].copy_from_slice(&3u32.to_le_bytes());
        // sh_offset = 0x800
        data[584..592].copy_from_slice(&0x800u64.to_le_bytes());
        // sh_size = 100
        data[592..600].copy_from_slice(&100u64.to_le_bytes());

        // 5. Dynsym content (at 0x400)
        // Entry 0: all zeroes
        // Entry 1: symbol name = 0, address = 0x2020 (st_value is at offset 8, size 8)
        data[0x400 + 24 + 8..0x400 + 24 + 16].copy_from_slice(&0x2020u64.to_le_bytes());
        // shndx = 1 (offset 6, 2 bytes)
        data[0x400 + 24 + 6..0x400 + 24 + 8].copy_from_slice(&1u16.to_le_bytes());

        // 6. Dynstr content (at 0x500)
        // Strtab index 0 starts with name: "GLIBC_2.2.5\0"
        data[0x500..0x50c].copy_from_slice(b"GLIBC_2.2.5\0");

        // 7. Versym content (at 0x600)
        // Entry 0: 0
        // Entry 1: 2
        data[0x600..0x602].copy_from_slice(&0u16.to_le_bytes());
        data[0x602..0x604].copy_from_slice(&2u16.to_le_bytes());

        // 8. Verdef content (at 0x700)
        // vd_version = 1
        data[0x700..0x702].copy_from_slice(&1u16.to_le_bytes());
        // vd_ndx = 2
        data[0x704..0x706].copy_from_slice(&2u16.to_le_bytes());
        // vd_cnt = 1
        data[0x706..0x708].copy_from_slice(&1u16.to_le_bytes());
        // vd_aux = 20
        data[0x70C..0x710].copy_from_slice(&20u32.to_le_bytes());
        // Aux structure (at 0x714): vda_name = 0
        data[0x714..0x718].copy_from_slice(&0u32.to_le_bytes());

        // 9. Shstrtab content (at 0x800)
        // Section names
        let shstr_data =
            b"\0.data.rel.ro\0.dynsym\0.dynstr\0.gnu.version\0.gnu.version_d\0.shstrtab\0";
        data[0x800..0x800 + shstr_data.len()].copy_from_slice(shstr_data);

        let result = ElfLoader::parse(DataBuffer::Heap(data), "synthetic_elf".to_string());
        assert!(result.is_ok());
        let bin = result.expect("synthetic elf should parse");

        // Verify PT_GNU_RELRO marked writable = false
        let relro_sec = bin
            .sections
            .iter()
            .find(|s| s.name == ".data.rel.ro")
            .expect("find .data.rel.ro");
        assert_eq!(
            relro_sec.is_writable, false,
            ".data.rel.ro should be marked read-only by RELRO"
        );

        // Verify GNU Version parsed
        let ver = bin
            .symbol_versions
            .get(&0x2020)
            .expect("should find version for address 0x2020");
        assert_eq!(ver, "GLIBC_2.2.5");
    }

    #[test]
    fn dynamic_elf_populates_iat_symbols_from_got_plt() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_puts.elf");
        assert!(
            path.is_file(),
            "missing fixture {} (rebuild with zig if needed)",
            path.display()
        );
        let bin = LoadedBinary::from_file(&path).expect("load dynamic ELF");
        assert!(
            !bin.inner().iat_symbols.is_empty(),
            "expected JUMP_SLOT/GLOB_DAT iat_symbols, got empty"
        );
        let names: Vec<_> = bin.inner().iat_symbols.values().cloned().collect();
        assert!(
            names.iter().any(|n| n == "puts" || n.starts_with("puts")),
            "expected puts in iat_symbols, got {names:?}"
        );
        // Addresses must look like guest VAs (not zero).
        assert!(
            bin.inner().iat_symbols.keys().all(|&a| a > 0x1000),
            "iat keys look invalid: {:?}",
            bin.inner().iat_symbols.keys().collect::<Vec<_>>()
        );
    }

    /// Regression test for a real sample-set finding: a `call`/`jmp` to a
    /// dynamically-imported function always lands on its `.plt`/`.plt.sec`
    /// stub address, never on the synthetic address the dynsym-derived
    /// `FunctionInfo` entries above use -- so without PLT stub resolution,
    /// `binary.function_at(<the address a real call instruction targets>)`
    /// can never find the import, and every PLT-indirected call falls back
    /// to a generic `sub_<addr>` name regardless of how good FID/symbol
    /// matching is elsewhere. Confirmed on bin_000.elf from the benchmark
    /// sample-set: `select`/`read`/`close`/`pause` (106 dynamic imports
    /// total) all called through `.plt.sec`, none resolved to a name.
    #[test]
    fn dynamic_elf_resolves_plt_stub_to_import_name_at_its_real_address() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_puts.elf");
        assert!(
            path.is_file(),
            "missing fixture {} (rebuild with zig if needed)",
            path.display()
        );
        let bin = LoadedBinary::from_file(&path).expect("load dynamic ELF");
        let plt_puts = bin.inner().functions.iter().find(|f| {
            f.is_import && f.name.starts_with("puts") && f.address < ELF_EXTERNAL_IMAGE_BASE
        });
        let Some(plt_puts) = plt_puts else {
            panic!(
                "expected a PLT-stub-address FunctionInfo for puts (real address, not the \
                 synthetic dynsym-entry address), got imports: {:?}",
                bin.inner()
                    .functions
                    .iter()
                    .filter(|f| f.is_import)
                    .map(|f| (f.name.clone(), f.address))
                    .collect::<Vec<_>>()
            );
        };
        assert!(
            plt_puts.is_thunk_like,
            "PLT stub entry should be marked thunk-like"
        );
        assert!(
            plt_puts.address > 0x1000,
            "PLT stub address should be a real guest VA"
        );
    }

    /// `fixtures/arm_dyn_plt.c`: an ARM image's GOT slots carry
    /// `R_ARM_JUMP_SLOT` (22), not x86's 7. Read with x86's numbers the image
    /// had no import slot at all, so nothing downstream could name a PLT call.
    #[test]
    fn arm_jump_slot_relocations_are_import_slots() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/arm_dyn_plt_arm.elf");
        let bin = LoadedBinary::from_file(&path).expect("load ARM dynamic ELF");
        // `llvm-objdump -R`: the slot each JUMP_SLOT relocation patches.
        let expected = [
            (0x200c, "strcpy"),
            (0x2010, "puts"),
            (0x2018, "system"),
            (0x201c, "__stack_chk_fail"),
            (0x2028, "strlen"),
        ];
        for (slot, name) in expected {
            assert_eq!(
                bin.inner().iat_symbols.get(&slot).map(String::as_str),
                Some(name),
                "slot {slot:#x}: {:?}",
                bin.inner().iat_symbols
            );
        }
    }

    /// `fixtures/s390x_dyn_plt.elf` (`readelf -r`: `R_390_JMP_SLOT` slots at
    /// 0x1002840/48/50): the s390 import slot types are 10 and 11, so every
    /// PLT stub the s390x decoder finds can be named, and a call through it
    /// resolves to the import instead of a generic `sub_<addr>`.
    #[test]
    fn s390x_jump_slot_relocations_name_plt_stubs() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/s390x_dyn_plt.elf");
        let bin = LoadedBinary::from_file(&path).expect("load s390x dynamic ELF");
        for (slot, name) in [(0x1002848, "puts"), (0x1002850, "system")] {
            let named = bin.inner().iat_symbols.get(&slot).map(String::as_str);
            assert!(
                named.is_some_and(|n| n.starts_with(name)),
                "slot {slot:#x}: {named:?} in {:?}",
                bin.inner().iat_symbols
            );
        }
        for name in ["puts", "system"] {
            let stub = bin
                .inner()
                .functions
                .iter()
                .find(|f| {
                    f.is_import
                        && f.name.starts_with(name)
                        && f.origin.as_deref() == Some("elf-plt-stub")
                })
                .unwrap_or_else(|| panic!("no PLT stub named {name}"));
            // `.plt` is 0x1001670..0x16f0; PLT0 is the resolver, not an import.
            assert!((0x1001670..0x10016f0).contains(&stub.address), "{stub:?}");
        }
    }

    /// An ARM BE8 image stores its data big-endian but its instructions
    /// little-endian, so its `.plt` must be decoded little-endian even though
    /// `EI_DATA` says big-endian.
    #[test]
    fn arm_be8_plt_stubs_are_decoded_in_instruction_byte_order() {
        let code: Vec<u8> = [0xe28f_c600u32, 0xe28c_ca01, 0xe28c_ca02, 0xe53c_f010]
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect();
        let plt = SectionInfo {
            name: ".plt".to_string(),
            virtual_address: 0x4000,
            virtual_size: code.len() as u64,
            file_offset: 0,
            file_size: code.len() as u64,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        };
        let slots = HashMap::from([(0x6ff8u64, "puts".to_string())]);
        let stubs = |e_flags: u32| {
            resolve_elf_plt_stub_imports(
                &code,
                std::slice::from_ref(&plt),
                EM_ARM,
                plt_instruction_endian(EM_ARM, e_flags, Endian::Big),
                &slots,
            )
        };
        let be8 = stubs(EF_ARM_BE8);
        assert_eq!(be8.len(), 1, "{be8:?}");
        assert_eq!((be8[0].name.as_str(), be8[0].address), ("puts", 0x4000));
        // Plain big-endian ARM (BE32) reads the same bytes big-endian: no stub.
        assert!(stubs(0).is_empty());
    }

    /// Relocation type numbers belong to their machine: x86's `JUMP_SLOT` (7)
    /// is RISC-V's `TLS_DTPMOD64`, and ARM's `JUMP_SLOT` (22) means nothing
    /// to x86.
    #[test]
    fn import_slot_relocation_types_are_read_per_machine() {
        assert!(is_elf_import_reloc_type(EM_X86_64, R_X86_64_JUMP_SLOT));
        assert!(is_elf_import_reloc_type(EM_386, R_386_JMP_SLOT));
        assert!(is_elf_import_reloc_type(EM_ARM, R_ARM_JUMP_SLOT));
        assert!(is_elf_import_reloc_type(EM_ARM, R_ARM_GLOB_DAT));
        assert!(is_elf_import_reloc_type(EM_AARCH64, R_AARCH64_JUMP_SLOT));
        assert!(is_elf_import_reloc_type(EM_RISCV, R_RISCV_JUMP_SLOT));
        assert!(!is_elf_import_reloc_type(EM_RISCV, 7));
        assert!(!is_elf_import_reloc_type(EM_ARM, 7));
        assert!(!is_elf_import_reloc_type(EM_X86_64, R_ARM_JUMP_SLOT));
        assert!(!is_elf_import_reloc_type(0xffff, R_X86_64_JUMP_SLOT));
        // `elf.h`: these two machines' slots; each is its own machine's number.
        assert!(is_elf_import_reloc_type(EM_S390, R_390_JMP_SLOT));
        assert!(is_elf_import_reloc_type(EM_S390, R_390_GLOB_DAT));
        assert!(is_elf_import_reloc_type(EM_MIPS, R_MIPS_JUMP_SLOT));
        assert!(is_elf_import_reloc_type(EM_MIPS, R_MIPS_GLOB_DAT));
        assert!(!is_elf_import_reloc_type(EM_S390, R_MIPS_JUMP_SLOT));
        assert!(!is_elf_import_reloc_type(EM_MIPS, R_390_JMP_SLOT));
    }

    /// `fixtures/self_plt.c`: the library calls its own export through the
    /// PLT. That stub is a thunk to the definition; the stub for the symbol
    /// it really imports stays an import.
    #[test]
    fn plt_stub_for_a_symbol_the_object_defines_is_a_thunk_not_an_import() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_self_plt.so");
        let bin = LoadedBinary::from_file(&path).expect("load shared object");
        let stub = |name: &str| {
            bin.inner()
                .functions
                .iter()
                .find(|f| f.origin.as_deref() == Some("elf-plt-stub") && f.name == name)
                .unwrap_or_else(|| panic!("no PLT stub for {name}"))
                .clone()
        };
        let definition = bin
            .inner()
            .functions
            .iter()
            .find(|f| f.name == "self_plt_callee" && f.origin.as_deref() == Some("elf-dynsym"))
            .expect("the exported definition")
            .address;

        let own = stub("self_plt_callee");
        assert!(!own.is_import, "{own:?}");
        assert_eq!(own.kind.as_deref(), Some("plt_thunk"));
        assert_eq!(own.thunk_target, Some(definition));
        assert_ne!(own.address, definition);

        let external = stub("external_helper");
        assert!(external.is_import);
        assert_eq!(external.kind.as_deref(), Some("import_thunk"));
        assert_eq!(external.thunk_target, None);

        let imports: Vec<_> = crate::loader::function_view::canonical_imports_sorted(&bin)
            .into_iter()
            .map(|f| f.name.as_str())
            .collect();
        assert!(!imports.contains(&"self_plt_callee"), "{imports:?}");
        assert!(imports.contains(&"external_helper"), "{imports:?}");
    }

    #[test]
    fn elf64_extended_numbering_shnum_zero_and_shstrndx_xindex() {
        let mut data = vec![0u8; 1024];
        // 1. Identification
        data[0..4].copy_from_slice(b"\x7fELF");
        data[4] = 2; // 64-bit
        data[5] = 1; // Little-endian
        data[6] = 1; // Version
        data[7] = 0; // System V ABI

        // 2. ELF Header
        data[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        data[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        data[20..24].copy_from_slice(&1u32.to_le_bytes()); // Version 1
        data[24..32].copy_from_slice(&0x401000u64.to_le_bytes()); // entry
        data[32..40].copy_from_slice(&0u64.to_le_bytes()); // phoff
        data[40..48].copy_from_slice(&64u64.to_le_bytes()); // shoff = 64
        data[48..52].copy_from_slice(&0u32.to_le_bytes()); // flags
        data[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
        data[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize
        data[56..58].copy_from_slice(&0u16.to_le_bytes()); // phnum
        data[58..60].copy_from_slice(&64u16.to_le_bytes()); // shentsize = 64
        data[60..62].copy_from_slice(&0u16.to_le_bytes()); // e_shnum = 0 (extended numbering!)
        data[62..64].copy_from_slice(&SHN_XINDEX.to_le_bytes()); // e_shstrndx = 0xffff (extended numbering!)

        // Section 0 (NULL) at offset 64:
        // sh_size = 3 (real section count), sh_link = 2 (real shstrndx)
        data[64 + 32..64 + 40].copy_from_slice(&3u64.to_le_bytes()); // sh_size
        data[64 + 40..64 + 44].copy_from_slice(&2u32.to_le_bytes()); // sh_link

        // Section 1 (.text) at offset 128:
        data[128..132].copy_from_slice(&1u32.to_le_bytes()); // sh_name = 1
        data[132..136].copy_from_slice(&1u32.to_le_bytes()); // SHT_PROGBITS
        data[136..144].copy_from_slice(&(SHF_ALLOC | SHF_EXECINSTR).to_le_bytes()); // flags
        data[144..152].copy_from_slice(&0x401000u64.to_le_bytes()); // sh_addr
        data[152..160].copy_from_slice(&0x200u64.to_le_bytes()); // sh_offset
        data[160..168].copy_from_slice(&0x100u64.to_le_bytes()); // sh_size

        // Section 2 (.shstrtab) at offset 192:
        data[192..196].copy_from_slice(&7u32.to_le_bytes()); // sh_name = 7
        data[196..200].copy_from_slice(&3u32.to_le_bytes()); // SHT_STRTAB
        data[192 + 24..192 + 32].copy_from_slice(&0x300u64.to_le_bytes()); // sh_offset = 0x300
        data[192 + 32..192 + 40].copy_from_slice(&32u64.to_le_bytes()); // sh_size = 32

        // String table at 0x300: "\0.text\0.shstrtab\0" (17 bytes)
        data[0x300..0x311].copy_from_slice(b"\0.text\0.shstrtab\0");

        let binary = ElfLoader::parse(DataBuffer::Heap(data), "test_ext_shnum".to_string())
            .expect("parse ELF with extended section numbering");
        assert_eq!(binary.sections.len(), 3);
        let text_sec = binary
            .sections
            .iter()
            .find(|s| s.name == ".text")
            .expect("found .text section");
        assert_eq!(text_sec.virtual_address, 0x401000);
        assert!(text_sec.is_executable);
        assert!(binary.sections.iter().any(|s| s.name == ".shstrtab"));
    }

    #[test]
    fn elf64_extended_numbering_bounds_corrupt_section_count_by_file_size() {
        let mut data = vec![0u8; 1024];
        data[0..4].copy_from_slice(b"\x7fELF");
        data[4] = 2; // 64-bit
        data[5] = 1; // Little-endian
        data[6] = 1;
        data[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        data[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        data[20..24].copy_from_slice(&1u32.to_le_bytes());
        data[40..48].copy_from_slice(&64u64.to_le_bytes()); // shoff = 64
        data[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
        data[58..60].copy_from_slice(&64u16.to_le_bytes()); // shentsize
        data[60..62].copy_from_slice(&0u16.to_le_bytes()); // e_shnum = 0 -> read sh0.sh_size
        // sh0.sh_size claims 2^40 section headers in a 1 KiB file.
        data[64 + 32..64 + 40].copy_from_slice(&(1u64 << 40).to_le_bytes());

        let reader = ByteReader::new(&data, Endian::Little);
        let header = Elf64Header::parse(&data, &reader).expect("ELF64 header");
        let ext = resolve_extended_numbers_64(&data, &header, Endian::Little);
        assert_eq!(ext.shnum, (1024 - 64) / 64);
    }

    #[test]
    fn elf64_extended_numbering_pn_xnum() {
        let mut data = vec![0u8; 1024];
        // 1. Identification
        data[0..4].copy_from_slice(b"\x7fELF");
        data[4] = 2; // 64-bit
        data[5] = 1; // Little-endian
        data[6] = 1; // Version
        data[7] = 0; // System V ABI

        // 2. ELF Header
        data[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        data[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        data[20..24].copy_from_slice(&1u32.to_le_bytes()); // Version 1
        data[24..32].copy_from_slice(&0x400000u64.to_le_bytes()); // entry
        data[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff = 64
        data[40..48].copy_from_slice(&120u64.to_le_bytes()); // shoff = 120 (64 + 56)
        data[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
        data[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize = 56
        data[56..58].copy_from_slice(&PN_XNUM.to_le_bytes()); // e_phnum = 0xffff (PN_XNUM!)
        data[58..60].copy_from_slice(&64u16.to_le_bytes()); // shentsize = 64
        data[60..62].copy_from_slice(&1u16.to_le_bytes()); // e_shnum = 1
        data[62..64].copy_from_slice(&0u16.to_le_bytes()); // e_shstrndx = 0

        // Program Header 0 at offset 64: PT_LOAD
        data[64..68].copy_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
        data[68..72].copy_from_slice(&5u32.to_le_bytes()); // p_flags = R + X
        data[72..80].copy_from_slice(&0u64.to_le_bytes()); // p_offset = 0
        data[80..88].copy_from_slice(&0x400000u64.to_le_bytes()); // p_vaddr
        data[96..104].copy_from_slice(&0x1000u64.to_le_bytes()); // p_filesz
        data[104..112].copy_from_slice(&0x1000u64.to_le_bytes()); // p_memsz

        // Section Header 0 at offset 120:
        // sh_info = 1 (real phnum = 1!)
        data[120 + 44..120 + 48].copy_from_slice(&1u32.to_le_bytes()); // sh_info

        let segments = ElfLoader::load_segments(&data).expect("load segments with PN_XNUM");
        assert_eq!(segments.len(), 1);
        assert_eq!(segments[0].virtual_address, 0x400000);
        assert_eq!(segments[0].memory_size, 0x1000);

        let binary = ElfLoader::parse(DataBuffer::Heap(data), "test_ext_phnum".to_string())
            .expect("parse ELF with PN_XNUM");
        assert_eq!(binary.image_base, 0x400000);
    }

    #[test]
    fn elf64_stripped_binary_synthesizes_sections_from_pt_load() {
        let mut data = vec![0u8; 4096];
        // 1. Identification
        data[0..4].copy_from_slice(b"\x7fELF");
        data[4] = 2; // 64-bit
        data[5] = 1; // Little-endian
        data[6] = 1; // Version
        data[7] = 0; // System V ABI

        // 2. ELF Header
        data[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        data[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        data[20..24].copy_from_slice(&1u32.to_le_bytes()); // Version 1
        data[24..32].copy_from_slice(&0x401000u64.to_le_bytes()); // entry
        data[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff = 64
        data[40..48].copy_from_slice(&0u64.to_le_bytes()); // shoff = 0 (stripped! no section headers)
        data[52..54].copy_from_slice(&64u16.to_le_bytes()); // ehsize
        data[54..56].copy_from_slice(&56u16.to_le_bytes()); // phentsize = 56
        data[56..58].copy_from_slice(&2u16.to_le_bytes()); // phnum = 2
        data[58..60].copy_from_slice(&0u16.to_le_bytes()); // shentsize = 0
        data[60..62].copy_from_slice(&0u16.to_le_bytes()); // shnum = 0
        data[62..64].copy_from_slice(&0u16.to_le_bytes()); // shstrndx = 0

        // Program Header 0 (PT_LOAD R+X) at offset 64:
        data[64..68].copy_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
        data[68..72].copy_from_slice(&5u32.to_le_bytes()); // p_flags = PF_R | PF_X (5)
        data[72..80].copy_from_slice(&0u64.to_le_bytes()); // p_offset = 0
        data[80..88].copy_from_slice(&0x400000u64.to_le_bytes()); // p_vaddr
        data[96..104].copy_from_slice(&0x1000u64.to_le_bytes()); // p_filesz
        data[104..112].copy_from_slice(&0x1000u64.to_le_bytes()); // p_memsz

        // Program Header 1 (PT_LOAD R+W) at offset 120 (64 + 56):
        data[120..124].copy_from_slice(&1u32.to_le_bytes()); // p_type = PT_LOAD
        data[124..128].copy_from_slice(&6u32.to_le_bytes()); // p_flags = PF_R | PF_W (6)
        data[128..136].copy_from_slice(&0x1000u64.to_le_bytes()); // p_offset
        data[136..144].copy_from_slice(&0x402000u64.to_le_bytes()); // p_vaddr
        data[152..160].copy_from_slice(&0x500u64.to_le_bytes()); // p_filesz
        data[160..168].copy_from_slice(&0x800u64.to_le_bytes()); // p_memsz

        let binary = ElfLoader::parse(DataBuffer::Heap(data), "test_stripped".to_string())
            .expect("parse stripped ELF");
        assert_eq!(binary.sections.len(), 2);
        assert_eq!(binary.sections[0].name, "PT_LOAD_0");
        assert_eq!(binary.sections[0].virtual_address, 0x400000);
        assert_eq!(binary.sections[0].virtual_size, 0x1000);
        assert!(binary.sections[0].is_readable);
        assert!(binary.sections[0].is_executable);
        assert!(!binary.sections[0].is_writable);

        assert_eq!(binary.sections[1].name, "PT_LOAD_1");
        assert_eq!(binary.sections[1].virtual_address, 0x402000);
        assert_eq!(binary.sections[1].virtual_size, 0x800);
        assert!(binary.sections[1].is_readable);
        assert!(!binary.sections[1].is_executable);
        assert!(binary.sections[1].is_writable);

        assert_eq!(binary.image_base, 0x400000);
        assert_eq!(binary.entry_point, 0x401000);
    }

    #[test]
    fn parse_relocation_symbols_preserves_va_on_non_relocatable_and_adds_base_on_relocatable() {
        let mut data = vec![0u8; 512];
        // Strtab at 0x80: "\0_ZTV3Foo\0puts\0"
        let strtab = b"\0_ZTV3Foo\0puts\0";
        data[0x80..0x80 + strtab.len()].copy_from_slice(strtab);

        // 64-bit symtab at 0x100 (2 entries * 24 bytes):
        // sym 1: st_name = 1 ("_ZTV3Foo")
        data[0x100 + 24..0x100 + 28].copy_from_slice(&1u32.to_le_bytes());
        // 64-bit rela at 0x160 (1 entry * 24 bytes):
        // r_offset = 0x404018, r_info = (1 << 32) | 7
        data[0x160..0x168].copy_from_slice(&0x404018u64.to_le_bytes());
        data[0x168..0x170].copy_from_slice(&((1u64 << 32) | 7).to_le_bytes());

        let shdrs_64 = vec![
            Elf64Shdr {
                sh_name: 0,
                sh_type: 0,
                sh_flags: 0,
                sh_addr: 0,
                sh_offset: 0,
                sh_size: 0,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 0,
                sh_entsize: 0,
            },
            // Section 1: .got.plt at 0x404000
            Elf64Shdr {
                sh_name: 0,
                sh_type: 1,
                sh_flags: SHF_ALLOC | SHF_WRITE,
                sh_addr: 0x404000,
                sh_offset: 0x20,
                sh_size: 0x40,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 8,
                sh_entsize: 0,
            },
            // Section 2: .dynsym
            Elf64Shdr {
                sh_name: 0,
                sh_type: SHT_DYNSYM,
                sh_flags: SHF_ALLOC,
                sh_addr: 0,
                sh_offset: 0x100,
                sh_size: 48,
                sh_link: 3,
                sh_info: 0,
                sh_addralign: 8,
                sh_entsize: 24,
            },
            // Section 3: .dynstr
            Elf64Shdr {
                sh_name: 0,
                sh_type: 3,
                sh_flags: SHF_ALLOC,
                sh_addr: 0,
                sh_offset: 0x80,
                sh_size: strtab.len() as u64,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 1,
                sh_entsize: 0,
            },
            // Section 4: .rela.plt (sh_info = 1 -> .got.plt at 0x404000)
            Elf64Shdr {
                sh_name: 0,
                sh_type: SHT_RELA,
                sh_flags: SHF_ALLOC,
                sh_addr: 0,
                sh_offset: 0x160,
                sh_size: 24,
                sh_link: 2,
                sh_info: 1,
                sh_addralign: 8,
                sh_entsize: 24,
            },
        ];
        let section_addrs_64 = vec![0, 0x404000, 0, 0, 0];

        // Non-relocatable (ET_EXEC / ET_DYN): r_offset (0x404018) is already VA, must NOT double to 0x808018
        let mut out_exec = HashMap::new();
        parse_relocation_symbols_64(
            &data,
            &shdrs_64,
            &section_addrs_64,
            false,
            &mut out_exec,
            Endian::Little,
        );
        assert_eq!(out_exec.get(&0x404018), Some(&"_ZTV3Foo".to_string()));
        assert!(!out_exec.contains_key(&0x808018));

        // Relocatable (ET_REL): section_base (0x404000) + r_offset (0x404018) = 0x808018
        let mut out_rel = HashMap::new();
        parse_relocation_symbols_64(
            &data,
            &shdrs_64,
            &section_addrs_64,
            true,
            &mut out_rel,
            Endian::Little,
        );
        assert_eq!(out_rel.get(&0x808018), Some(&"_ZTV3Foo".to_string()));

        // 32-bit symtab at 0x190 (2 entries * 16 bytes):
        // sym 1: st_name = 10 ("puts")
        data[0x190 + 16..0x190 + 20].copy_from_slice(&10u32.to_le_bytes());
        // 32-bit rel at 0x1c0 (1 entry * 8 bytes):
        // r_offset = 0x0804a010, r_info = (1 << 8) | 7
        data[0x1c0..0x1c4].copy_from_slice(&0x0804_a010u32.to_le_bytes());
        data[0x1c4..0x1c8].copy_from_slice(&((1u32 << 8) | 7).to_le_bytes());

        let shdrs_32 = vec![
            Elf32Shdr {
                sh_name: 0,
                sh_type: 0,
                sh_flags: 0,
                sh_addr: 0,
                sh_offset: 0,
                sh_size: 0,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 0,
                sh_entsize: 0,
            },
            Elf32Shdr {
                sh_name: 0,
                sh_type: 1,
                sh_flags: (SHF_ALLOC | SHF_WRITE) as u32,
                sh_addr: 0x0804_a000,
                sh_offset: 0x20,
                sh_size: 0x40,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 4,
                sh_entsize: 0,
            },
            Elf32Shdr {
                sh_name: 0,
                sh_type: SHT_DYNSYM,
                sh_flags: SHF_ALLOC as u32,
                sh_addr: 0,
                sh_offset: 0x190,
                sh_size: 32,
                sh_link: 3,
                sh_info: 0,
                sh_addralign: 4,
                sh_entsize: 16,
            },
            Elf32Shdr {
                sh_name: 0,
                sh_type: 3,
                sh_flags: SHF_ALLOC as u32,
                sh_addr: 0,
                sh_offset: 0x80,
                sh_size: strtab.len() as u32,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 1,
                sh_entsize: 0,
            },
            Elf32Shdr {
                sh_name: 0,
                sh_type: SHT_REL,
                sh_flags: SHF_ALLOC as u32,
                sh_addr: 0,
                sh_offset: 0x1c0,
                sh_size: 8,
                sh_link: 2,
                sh_info: 1,
                sh_addralign: 4,
                sh_entsize: 8,
            },
        ];
        let section_addrs_32 = vec![0, 0x0804_a000, 0, 0, 0];

        let mut out32_exec = HashMap::new();
        parse_relocation_symbols_32(
            &data,
            &shdrs_32,
            &section_addrs_32,
            false,
            &mut out32_exec,
            Endian::Little,
        );
        assert_eq!(out32_exec.get(&0x0804_a010), Some(&"puts".to_string()));
        assert!(!out32_exec.contains_key(&0x1009_4010));
    }

    #[test]
    fn symbol_value_resolves_shn_abs_and_relocatable_symtab_synthesizes_imports() {
        let mut data = vec![0u8; 128];
        // Symbol 0 (24 bytes): null
        // Symbol 1 (offset 24, 24 bytes): st_name=1 ("printf"), st_info=(STB_GLOBAL<<4)|STT_FUNC, st_shndx=SHN_UNDEF
        data[24..28].copy_from_slice(&1u32.to_le_bytes());
        data[28] = (STB_GLOBAL << 4) | STT_FUNC;
        data[30..32].copy_from_slice(&SHN_UNDEF.to_le_bytes());
        // Symbol 2 (offset 48, 24 bytes): st_name=8 ("abs_sym"), st_info=(STB_GLOBAL<<4)|STT_NOTYPE, st_shndx=SHN_ABS, st_value=0xdead_beef
        data[48..52].copy_from_slice(&8u32.to_le_bytes());
        data[52] = (STB_GLOBAL << 4) | STT_NOTYPE;
        data[54..56].copy_from_slice(&SHN_ABS.to_le_bytes());
        data[56..64].copy_from_slice(&0xdead_beef_u64.to_le_bytes());

        // String table at offset 72: "\0printf\0abs_sym\0"
        let strtab_bytes = b"\0printf\0abs_sym\0";
        data[72..72 + strtab_bytes.len()].copy_from_slice(strtab_bytes);

        let symtab_shdr = Elf64Shdr {
            sh_name: 0,
            sh_type: SHT_SYMTAB,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: 0,
            sh_size: 72,
            sh_link: 1,
            sh_info: 0,
            sh_addralign: 8,
            sh_entsize: 24,
        };
        let strtab_shdr = Elf64Shdr {
            sh_name: 0,
            sh_type: 3,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: 72,
            sh_size: strtab_bytes.len() as u64,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 1,
            sh_entsize: 0,
        };
        let shdrs = vec![symtab_shdr, strtab_shdr];
        let section_addresses = vec![0u64, 0u64];
        let section_names = vec![".symtab".to_string(), ".strtab".to_string()];

        assert_eq!(
            symbol_value_64(&data, &shdrs[0], &section_addresses, 2, Endian::Little),
            Some(0xdead_beef)
        );

        let mut funcs = Vec::new();
        let mut addrs = HashSet::new();
        let mut imports = HashSet::new();
        let mut globals = HashMap::new();
        let mut global_sizes = HashMap::new();
        ElfLoader::parse_symbols_64(
            &data,
            0,
            72,
            24,
            1,
            &shdrs,
            &section_addresses,
            &section_names,
            true,
            false,
            &mut funcs,
            &mut addrs,
            &mut imports,
            &mut globals,
            &mut global_sizes,
            &mut Vec::new(),
            &HashMap::new(),
            &ExternalSlots::default(),
            Endian::Little,
            EM_X86_64,
        );
        assert!(
            funcs.iter().any(|f| f.is_import && f.name == "printf"),
            "relocatable symtab should synthesize import FunctionInfo for undefined external function: {funcs:?}"
        );

        // Also check 32-bit SHN_ABS
        let mut data32 = vec![0u8; 32];
        // Elf32Sym at offset 0: st_name=0, st_value=0x1234_5678, st_size=0, st_info=0, st_other=0, st_shndx=SHN_ABS
        data32[4..8].copy_from_slice(&0x1234_5678_u32.to_le_bytes());
        data32[14..16].copy_from_slice(&SHN_ABS.to_le_bytes());
        let symtab32 = Elf32Shdr {
            sh_name: 0,
            sh_type: SHT_SYMTAB,
            sh_flags: 0,
            sh_addr: 0,
            sh_offset: 0,
            sh_size: 16,
            sh_link: 0,
            sh_info: 0,
            sh_addralign: 4,
            sh_entsize: 16,
        };
        assert_eq!(
            symbol_value_32(&data32, &symtab32, &[0], 0, Endian::Little),
            Some(0x1234_5678)
        );
    }

    #[test]
    fn dynamic_elf_populates_symbol_versions_for_imported_symbols() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_enum_test.elf");
        if !path.is_file() {
            return;
        }
        let bin = LoadedBinary::from_file(&path).expect("load dynamic ELF");
        assert!(
            !bin.inner().symbol_version_names.is_empty(),
            "expected non-empty symbol_version_names for ELF with .gnu.version_r"
        );
        assert_eq!(
            bin.inner().symbol_version_names.get("__libc_start_main"),
            Some(&"GLIBC_2.34".to_string())
        );
        assert!(
            bin.inner()
                .symbol_versions
                .values()
                .any(|v| v == "GLIBC_2.34"),
            "expected GOT slot address to map to GLIBC_2.34"
        );
    }
    #[test]
    fn relocations_of_an_executable_are_at_their_r_offset_not_offset_by_a_section_base() {
        // In ET_EXEC/ET_DYN `r_offset` is already a virtual address. `.rela.plt`
        // carries a non-zero `sh_info` (the section it patches), and adding that
        // section's address on top moved every PLT relocation out of the image.
        for name in [
            "x64_dyn_lsda_test.elf",
            "x64_dyn_puts.elf",
            "x64_dyn_lsda_pie_test.elf",
        ] {
            let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("fixtures")
                .join(name);
            if !path.is_file() {
                continue;
            }
            let bin = LoadedBinary::from_file(&path).expect("load ELF");
            let inner = bin.inner();
            assert!(
                !inner.relocations.is_empty(),
                "{name}: expected relocations"
            );
            for reloc in &inner.relocations {
                let in_image = inner.sections.iter().any(|section| {
                    let end = section
                        .virtual_address
                        .saturating_add(section.virtual_size.max(section.file_size));
                    reloc.address >= section.virtual_address && reloc.address < end
                });
                assert!(
                    in_image,
                    "{name}: relocation at {:#x} (type {}) is outside every section",
                    reloc.address, reloc.r_type
                );
            }
        }
    }
    #[test]
    fn thumb_functions_of_a_mixed_arm_image_are_recorded_by_their_symbols() {
        // arm_a, arm_b, arm_c are ARM; thumb_a, thumb_b, thumb_c, thumb_d are Thumb.
        // The ABI marks a Thumb function by bit 0 of its symbol value, which
        // the loader strips from the address, so the mode is kept separately.
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/arm_mixed_mode.elf");
        let bin = LoadedBinary::from_file(&path).expect("load mixed ELF");
        assert_eq!(
            bin.inner().low_bit_mode_starts,
            vec![0x20188, 0x201d0, 0x201f4, 0x20248]
        );
        for thumb in [0x20188, 0x201d0, 0x201f4, 0x20248] {
            assert!(bin.runs_in_low_bit_mode(thumb), "{thumb:#x}");
            assert!(
                bin.runs_in_low_bit_mode(thumb | 1),
                "{thumb:#x} with the bit"
            );
        }
        for arm in [0x20140, 0x201b0, 0x20214, 0x2026c] {
            assert!(!bin.runs_in_low_bit_mode(arm), "{arm:#x}");
        }
        // No symbols, no information: the stripped image says nothing.
        let stripped =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/arm_mixed_mode_stripped.elf");
        let bin = LoadedBinary::from_file(&stripped).expect("load stripped mixed ELF");
        assert!(bin.inner().low_bit_mode_starts.is_empty());
    }

    #[test]
    fn an_x86_64_elf_has_no_low_bit_mode_functions() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("fixtures/x64_dyn_enum_test.elf");
        let bin = LoadedBinary::from_file(&path).expect("load ELF");
        assert!(bin.inner().low_bit_mode_starts.is_empty());
    }

    #[test]
    fn generate_elf_header_types_handles_high_image_base_without_overflow() {
        let (types, _) =
            generate_elf_header_types(true, u64::MAX - 0x10, 0x40, 1, 0x80, usize::MAX / 64);
        // Header type at `image_base` still emits, while overflowing phdr/shdr VAs are skipped.
        assert_eq!(types.len(), 1);
        assert_eq!(types[0].name, "Elf64_Ehdr");

        let (types, _) = generate_elf_header_types(true, 0x40_0000, 0x40, 2, 0x100, 3);
        assert_eq!(types.len(), 3);
        assert_eq!(types[1].metadata_address, 0x40_0040);
        assert_eq!(types[2].metadata_address, 0x40_0100);
    }

    #[test]
    fn parse_symbols_64_maps_ppc64_elfv2_local_entry_and_toc_symbols() {
        let mut data = vec![0u8; 160];
        // Symbol 1 (offset 24): func, st_other=0x60 (local entry +8), .text
        data[24..28].copy_from_slice(&1u32.to_le_bytes());
        data[28] = (STB_GLOBAL << 4) | STT_FUNC;
        data[29] = 0x60;
        data[30..32].copy_from_slice(&1u16.to_le_bytes());
        data[32..40].copy_from_slice(&0x1000u64.to_le_bytes());
        data[40..48].copy_from_slice(&0x20u64.to_le_bytes());
        // Symbol 2 (offset 48): .TOC. in .got
        data[48..52].copy_from_slice(&6u32.to_le_bytes());
        data[52] = STT_NOTYPE;
        data[54..56].copy_from_slice(&3u16.to_le_bytes());
        data[56..64].copy_from_slice(&0x3000u64.to_le_bytes());
        let strtab = b"\0func\0.TOC.\0";
        data[72..72 + strtab.len()].copy_from_slice(strtab);
        let shdr = |_name: &str, typ: u32, flags: u64, off: u64, size: u64, link: u32, ent: u64| {
            Elf64Shdr {
                sh_name: 0,
                sh_type: typ,
                sh_flags: flags,
                sh_addr: 0,
                sh_offset: off,
                sh_size: size,
                sh_link: link,
                sh_info: 0,
                sh_addralign: 8,
                sh_entsize: ent,
            }
        };
        let shdrs = vec![
            shdr(".symtab", SHT_SYMTAB, 0, 0, 72, 2, 24),
            shdr(".text", 1, SHF_ALLOC | SHF_EXECINSTR, 0, 0x20, 0, 0),
            shdr(".strtab", SHT_STRTAB, 0, 72, strtab.len() as u64, 0, 0),
            shdr(".got", 1, SHF_ALLOC | SHF_WRITE, 0, 0x100, 0, 0),
        ];
        let mut funcs = Vec::new();
        let mut addrs = HashSet::new();
        let mut imports = HashSet::new();
        let mut globals = HashMap::new();
        let mut global_sizes = HashMap::new();
        ElfLoader::parse_symbols_64(
            &data,
            0,
            72,
            24,
            2,
            &shdrs,
            &[0, 0x1000, 0, 0x3000],
            &[
                ".symtab".into(),
                ".text".into(),
                ".strtab".into(),
                ".got".into(),
            ],
            false,
            false,
            &mut funcs,
            &mut addrs,
            &mut imports,
            &mut globals,
            &mut global_sizes,
            &mut Vec::new(),
            &HashMap::new(),
            &ExternalSlots::default(),
            Endian::Little,
            EM_PPC64,
        );
        assert!(
            funcs
                .iter()
                .any(|f| f.name == "func" && f.address == 0x1000)
        );
        assert_eq!(globals.get(&0x1008).map(String::as_str), Some("func"));
        assert_eq!(globals.get(&0x3000).map(String::as_str), Some(".TOC."));
    }

    #[test]
    fn ppc64_elfv2_local_entry_offsets_follow_st_other_encoding() {
        assert_eq!(ppc64_local_entry_offset(0x00), 0);
        assert_eq!(ppc64_local_entry_offset(0x20), 1);
        assert_eq!(ppc64_local_entry_offset(0x40), 4);
        assert_eq!(ppc64_local_entry_offset(0x60), 8);
        assert_eq!(ppc64_local_entry_offset(0x80), 16);
        assert_eq!(ppc64_local_entry_offset(0xa0), 32);
        assert_eq!(ppc64_local_entry_offset(0xc0), 64);
        assert_eq!(ppc64_local_entry_offset(0xe0), 0);
    }

    #[test]
    fn linked_ppc64_be_opd_entry_maps_to_text() {
        // Minimal linked big-endian ELFv1 PowerPC64 image: a `.opd` descriptor
        // at 0x1000_0120 points into executable `.text` at 0x1000_0100.
        let mut elf = vec![0u8; 0x280];
        let put16 = |buf: &mut [u8], at: usize, v: u16| {
            buf[at..at + 2].copy_from_slice(&v.to_be_bytes());
        };
        let put32 = |buf: &mut [u8], at: usize, v: u32| {
            buf[at..at + 4].copy_from_slice(&v.to_be_bytes());
        };
        let put64 = |buf: &mut [u8], at: usize, v: u64| {
            buf[at..at + 8].copy_from_slice(&v.to_be_bytes());
        };
        elf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        elf[4] = 2; // ELFCLASS64
        elf[5] = 2; // ELFDATA2MSB
        elf[6] = 1; // EV_CURRENT
        put16(&mut elf, 16, 2); // ET_EXEC
        put16(&mut elf, 18, EM_PPC64);
        put32(&mut elf, 20, 1);
        put64(&mut elf, 24, 0x1000_0120); // e_entry names the .opd descriptor
        put64(&mut elf, 32, 0x40); // e_phoff
        put64(&mut elf, 40, 0x180); // e_shoff
        put16(&mut elf, 52, 64); // e_ehsize
        put16(&mut elf, 54, 56); // e_phentsize
        put16(&mut elf, 56, 1); // e_phnum
        put16(&mut elf, 58, 64); // e_shentsize
        put16(&mut elf, 60, 4); // e_shnum
        put16(&mut elf, 62, 3); // e_shstrndx

        // One PT_LOAD covering the image at 0x1000_0000.
        let ph = 0x40;
        put32(&mut elf, ph, PT_LOAD);
        put32(&mut elf, ph + 4, PF_R | PF_X);
        put64(&mut elf, ph + 8, 0);
        put64(&mut elf, ph + 16, 0x1000_0000);
        put64(&mut elf, ph + 24, 0x1000_0000);
        let file_len = elf.len() as u64;
        put64(&mut elf, ph + 32, file_len);
        put64(&mut elf, ph + 40, file_len);
        put64(&mut elf, ph + 48, 0x1000);

        // .text code bytes (any non-empty instruction words).
        elf[0x100..0x110]
            .copy_from_slice(&[0x7c, 0x08, 0x02, 0xa6, 0x4e, 0x80, 0x00, 0x20].repeat(2));
        // .opd: {code, TOC, env} for main.
        put64(&mut elf, 0x120, 0x1000_0100);
        put64(&mut elf, 0x128, 0x1000_2000);
        put64(&mut elf, 0x130, 0);
        // .shstrtab
        let shstrtab = b"\0.text\0.opd\0.shstrtab\0";
        elf[0x140..0x140 + shstrtab.len()].copy_from_slice(shstrtab);

        let write_shdr = |buf: &mut [u8],
                          index: usize,
                          name: u32,
                          sh_type: u32,
                          flags: u64,
                          addr: u64,
                          offset: u64,
                          size: u64| {
            let at = 0x180 + index * 64;
            put32(buf, at, name);
            put32(buf, at + 4, sh_type);
            put64(buf, at + 8, flags);
            put64(buf, at + 16, addr);
            put64(buf, at + 24, offset);
            put64(buf, at + 32, size);
            put32(buf, at + 40, 0);
            put32(buf, at + 44, 0);
            put64(buf, at + 48, 1);
            put64(buf, at + 56, 0);
        };
        // Section 0 is the mandatory null header.
        write_shdr(
            &mut elf,
            1,
            1,
            1,
            SHF_ALLOC | SHF_EXECINSTR,
            0x1000_0100,
            0x100,
            16,
        );
        write_shdr(&mut elf, 2, 7, 1, SHF_ALLOC, 0x1000_0120, 0x120, 24);
        write_shdr(
            &mut elf,
            3,
            12,
            SHT_STRTAB,
            0,
            0,
            0x140,
            shstrtab.len() as u64,
        );

        let loaded = ElfLoader::parse(DataBuffer::Heap(elf), "linked-ppc64be.elf".to_string())
            .expect("parse linked ELFv1 PPC64");
        assert_eq!(
            loaded.entry_point, 0x1000_0100,
            "entry descriptor must map to the .text code address"
        );
    }

    #[test]
    fn parse_with_language_allows_explicit_language_on_unsupported_elf_machine() {
        // Minimal ELF32 little-endian header with e_machine = 0x00a4 (EM_HEXAGON),
        // which auto-selection currently rejects, plus one PT_LOAD segment.
        let mut elf = vec![0u8; 0x100];
        elf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
        elf[4] = 1; // ELFCLASS32
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&0x00a4u16.to_le_bytes()); // EM_HEXAGON
        elf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
        elf[24..28].copy_from_slice(&0x10080u32.to_le_bytes()); // e_entry
        elf[28..32].copy_from_slice(&52u32.to_le_bytes()); // e_phoff
        elf[40..42].copy_from_slice(&52u16.to_le_bytes()); // e_ehsize
        elf[42..44].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize
        elf[44..46].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

        // One PT_LOAD at offset 52 covering 0x10000..0x10100.
        let ph = 52;
        elf[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        elf[ph + 4..ph + 8].copy_from_slice(&0u32.to_le_bytes()); // p_offset
        elf[ph + 8..ph + 12].copy_from_slice(&0x10000u32.to_le_bytes()); // p_vaddr
        elf[ph + 12..ph + 16].copy_from_slice(&0x10000u32.to_le_bytes()); // p_paddr
        elf[ph + 16..ph + 20].copy_from_slice(&0x100u32.to_le_bytes()); // p_filesz
        elf[ph + 20..ph + 24].copy_from_slice(&0x100u32.to_le_bytes()); // p_memsz
        elf[ph + 24..ph + 28].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X

        assert!(
            ElfLoader::parse(DataBuffer::Heap(elf.clone()), "hexagon.elf".to_string()).is_err(),
            "auto-detection should still reject unpromoted EM_HEXAGON"
        );

        let explicit = crate::loader::pipeline::ExplicitLanguage {
            language_id: "Hexagon:LE:32:default".to_string(),
            architecture: fission_core::architecture::ArchitectureDescriptor::new(
                "Hexagon", "little", 32, "default", None, "Hexagon",
            ),
            source: "cli-language".to_string(),
        };
        let loaded = ElfLoader::parse_with_language(
            DataBuffer::Heap(elf),
            "hexagon.elf".to_string(),
            Some(&explicit),
        )
        .expect("explicit --language should bypass ELF opinion rejection");
        assert_eq!(loaded.sleigh_language_id(), Some("Hexagon:LE:32:default"));
        assert_eq!(loaded.entry_point, 0x10080);
    }
}
