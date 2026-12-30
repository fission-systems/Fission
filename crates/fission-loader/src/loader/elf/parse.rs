use super::arm_attributes;
use super::header_types::generate_elf_header_types;
use super::headers::{
    assign_relocatable_section_addresses_32, assign_relocatable_section_addresses_64,
    image_base_from_phdrs_32, image_base_from_phdrs_64, load_segments_as_sections_32,
    load_segments_as_sections_64, read_program_headers_32, read_program_headers_64,
    resolve_extended_numbers_32, resolve_extended_numbers_64,
};
use super::relocations::{
    link_plt_stubs_to_local_definitions, parse_elf_iat_symbols_32, parse_elf_iat_symbols_64,
    parse_relocation_symbols_32, parse_relocation_symbols_64, parse_relocations_32,
    parse_relocations_64, plt_instruction_endian, resolve_elf_plt_stub_imports,
};
use super::symbols::{distinct_function_aliases, mapped_data_ranges};
use super::versions::{
    map_symbol_versions_32, map_symbol_versions_64, parse_gnu_versions_32, parse_gnu_versions_64,
};
use super::*;

impl ElfLoader {
    pub(super) fn parse_64(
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
        let mut mapping_marks = Vec::new();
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
                        &mut mapping_marks,
                        endian,
                        header.machine,
                    );
                }
            }

            // eh_frame parsing for 64-bit. Skip relocatable objects (`ET_REL`):
            // `.rela.eh_frame` is not applied before FDE decoding, so raw
            // `pc_begin` resolves to phantom addresses inside `.eh_frame`
            // itself while `.symtab` already names the object's functions.
            if !is_relocatable
                && let Some(eh_frame_sec) = sections_info.iter().find(|s| s.name == ".eh_frame")
            {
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
                    let mut eh_funcs = eh_frame::parse_eh_frame(
                        eh_frame_data,
                        eh_frame_sec.virtual_address,
                        text_addr,
                        data_addr,
                        endian == Endian::Little,
                        true,
                    );
                    eh_frame::drop_eh_frame_plt_entries(&mut eh_funcs, &sections_info);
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
            let patches_bpf = if is_relocatable && header.machine == EM_BPF {
                Some(bpf_relocation_patches_64(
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
            if let Some((patches_64, patches_32)) = patches_bpf {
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
        let compiler_hint = Self::has_go_pclntab(&sections_info).then_some("golang");
        let (architecture, load_spec) = Self::resolve_load_spec(
            header.machine,
            header.ident.class,
            header.ident.endian,
            header.flags,
            image_base,
            compiler_hint,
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
            .mapped_data_ranges(mapped_data_ranges(mapping_marks))
            .build()
    }

    pub(super) fn parse_32(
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
        let mut mapping_marks = Vec::new();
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
                        &mut mapping_marks,
                        endian,
                        header.machine == EM_ARM,
                    );
                }
            }

            // eh_frame parsing for 32-bit. Skip relocatable objects (`ET_REL`)
            // for the same reason as 64-bit above.
            if !is_relocatable
                && let Some(eh_frame_sec) = sections_info.iter().find(|s| s.name == ".eh_frame")
            {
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
                    let mut eh_funcs = eh_frame::parse_eh_frame(
                        eh_frame_data,
                        eh_frame_sec.virtual_address,
                        text_addr,
                        data_addr,
                        endian == Endian::Little,
                        false,
                    );
                    eh_frame::drop_eh_frame_plt_entries(&mut eh_funcs, &sections_info);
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
        let compiler_hint = Self::has_go_pclntab(&sections_info).then_some("golang");
        let (architecture, mut load_spec) = Self::resolve_load_spec(
            header.machine,
            header.ident.class,
            header.ident.endian,
            header.flags,
            image_base,
            compiler_hint,
            language,
        )?;

        // `EM_ARM` covers Cortex-A and Cortex-M; only the build attributes
        // say which. An explicit language always wins.
        if language.is_none()
            && header.machine == EM_ARM
            && let Some(language_id) = sections_info
                .iter()
                .find(|section| section.name == ".ARM.attributes")
                .and_then(|section| {
                    let start = usize::try_from(section.file_offset).ok()?;
                    let end = start.checked_add(usize::try_from(section.file_size).ok()?)?;
                    data.as_slice().get(start..end)
                })
                .and_then(|section| {
                    let little = matches!(endian, Endian::Little);
                    arm_attributes::m_profile_language(section, little)
                })
        {
            load_spec = fission_core::architecture::BinaryLoadSpec::new(
                "ELF",
                image_base,
                language_id,
                load_spec.pair.compiler_spec_id.as_str(),
                &format!("{}, .ARM.attributes profile M", load_spec.source),
            );
        }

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
            .mapped_data_ranges(mapped_data_ranges(mapping_marks))
            .build()
    }
}
