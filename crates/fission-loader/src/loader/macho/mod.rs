use crate::loader::reader::{ByteReader, Endian};
use crate::loader::types::{
    DataBuffer, FunctionInfo, LoadedBinary, LoadedBinaryBuilder, SectionInfo, extract_cstring,
    extract_fixed_string,
};
use crate::prelude::*;
use fission_core::architecture::select_macho_load_spec_with_endian;
use fission_core::constants::binary_format::*;
use std::collections::{HashMap, HashSet};

pub mod apple;
pub mod schema;
use schema::*;

pub struct MachoLoader;

#[derive(Debug, Clone, Copy)]
struct MachoSectionRelocInfo {
    virtual_address: u64,
    virtual_size: u64,
    reloff: u32,
    nreloc: u32,
}

/// A section whose entries the indirect symbol table names one by one:
/// symbol stubs, and lazy or non-lazy symbol pointers.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MachoIndirectSection {
    name: String,
    address: u64,
    size: u64,
    /// Bytes per entry: `reserved2` for stubs, a pointer otherwise.
    entry_size: u64,
    /// `reserved1`: where this section's entries start in the table.
    first_index: u32,
}

impl MachoIndirectSection {
    fn of(
        sectname: &[u8],
        address: u64,
        size: u64,
        flags: u32,
        reserved1: u32,
        reserved2: u32,
        pointer_size: u64,
    ) -> Option<Self> {
        const SECTION_TYPE: u32 = 0xff;
        const S_NON_LAZY_SYMBOL_POINTERS: u32 = 0x6;
        const S_LAZY_SYMBOL_POINTERS: u32 = 0x7;
        const S_SYMBOL_STUBS: u32 = 0x8;
        let entry_size = match flags & SECTION_TYPE {
            S_NON_LAZY_SYMBOL_POINTERS | S_LAZY_SYMBOL_POINTERS => pointer_size,
            S_SYMBOL_STUBS => u64::from(reserved2),
            _ => return None,
        };
        (entry_size != 0).then(|| Self {
            name: extract_fixed_string(sectname),
            address,
            size,
            entry_size,
            first_index: reserved1,
        })
    }
}

impl MachoLoader {
    pub fn parse(data: DataBuffer, path: String) -> Result<LoadedBinary> {
        // Read Magic
        let bytes = data.as_slice();
        if let Some(slice) = select_fat_slice(bytes) {
            // A universal file holds thin images. One whose slice is another
            // universal file would send the loader through itself once per
            // level, copying the remainder each time: a few thousand nested
            // 28-byte headers are enough to run out of stack.
            if is_universal_magic(&bytes[slice.clone()]) {
                return Err(err!(
                    loader,
                    "MalformedHeader: universal Mach-O slice is itself a universal file"
                ));
            }
            // Back through the pipeline, not straight back into this loader:
            // a universal file's slices are not all Mach-O. Xcode ships fat
            // `.a`s whose every slice is a Unix archive, and recursing here
            // reported them as `Not a Mach-O binary (magic: 213c6172)` --
            // that magic is `!<ar`. Routing again gets the same
            // `ContainerRequiresExtraction(UnixArchive)` a thin `.a` gets.
            return crate::loader::pipeline::LoaderPipeline::load(
                DataBuffer::Heap(bytes[slice].to_vec()),
                path,
            );
        }
        let magic = ByteReader::big(bytes).u32(0)?;

        // Detect Props
        let (is_64, _is_swap) = match magic {
            MACHO_MAGIC_32_BE => (false, false),
            MACHO_MAGIC_32_LE => (false, true),
            MACHO_MAGIC_64_BE => (true, false),
            MACHO_MAGIC_64_LE => (true, true),
            _ => return Err(err!(loader, "Not a Mach-O binary (magic: {:x})", magic)),
        };

        let endian = match magic {
            MACHO_MAGIC_32_BE => Endian::Big,
            MACHO_MAGIC_64_BE => Endian::Big,
            MACHO_MAGIC_32_LE => Endian::Little,
            MACHO_MAGIC_64_LE => Endian::Little,
            _ => return Err(err!(loader, "Unknown Magic")),
        };

        if is_64 {
            Self::parse_64(data, path, endian)
        } else {
            Self::parse_32(data, path, endian)
        }
    }

    fn parse_64(data: DataBuffer, path: String, endian: Endian) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        let reader = ByteReader::new(bytes, endian);
        let header = MachHeader64::parse(&reader)?;

        let is_64bit = true;
        let cputype = header.cputype;

        let mut sections_info = Vec::new();
        // 1-based n_sect -> the address range of an instruction section, `None` otherwise.
        let mut section_code_ranges: Vec<Option<(u64, u64)>> = Vec::new();
        let mut section_relocs = Vec::new();
        let mut indirect_sections = Vec::new();
        let mut functions_info = Vec::new();
        let mut image_base = u64::MAX;
        let mut entry_point = 0u64;
        let mut text_segment_vmaddr = 0u64;

        // Store symbol table info for later use
        let mut symtab_info: Option<SymtabCommand> = None;
        let mut dysymtab_info: Option<DysymtabCommand> = None;
        // GAP-8: LC_FUNCTION_STARTS blob location (file_offset, size)
        let mut function_starts_info: Option<(u32, u32)> = None;
        // vmaddr of the first `LC_SEGMENT_64`: the base of `LC_DYSYMTAB` relocation offsets.
        let mut first_segment_vmaddr: Option<u64> = None;

        // First pass: collect segment/section info and load commands
        let mut cursor = 32usize;
        for _ in 0..header.ncmds {
            let cmd_start = cursor;
            let cmd_header = LoadCommand::parse(&reader, cmd_start)?;
            let cmd_end = load_command_end(cmd_start, cmd_header.cmdsize, bytes.len())?;

            if cmd_header.cmd == LC_SEGMENT_64 {
                let seg = SegmentCommand64::parse(&reader, cmd_start)?;
                first_segment_vmaddr.get_or_insert(seg.vmaddr);
                ensure_sections_fit(
                    SegmentCommand64::SIZE,
                    Section64::SIZE,
                    seg.nsects,
                    cmd_header.cmdsize,
                )?;
                let seg_name = extract_fixed_string(&seg.segname);

                // Use __TEXT segment's vmaddr as image base (most reliable)
                if seg_name == "__TEXT" && seg.vmaddr != 0 {
                    text_segment_vmaddr = seg.vmaddr;
                    if seg.vmaddr < image_base {
                        image_base = seg.vmaddr;
                    }
                }

                // Process Sections
                let mut section_offset = cmd_start + SegmentCommand64::SIZE;
                for _ in 0..seg.nsects {
                    let sect = Section64::parse(&reader, section_offset)?;
                    section_offset += Section64::SIZE;

                    // In relocatable Mach-O objects, the segment can have execute
                    // protection even when data sections such as __common live in
                    // the same segment. Section instruction flags are the code
                    // ownership signal Ghidra's symbol classifiers rely on.
                    let is_executable = macho_section_has_instructions(sect.flags);
                    indirect_sections.extend(MachoIndirectSection::of(
                        &sect.sectname,
                        sect.addr,
                        sect.size,
                        sect.flags,
                        sect.reserved1,
                        sect.reserved2,
                        8,
                    ));
                    section_code_ranges.push(is_executable.then_some((sect.addr, sect.size)));
                    section_relocs.push(MachoSectionRelocInfo {
                        virtual_address: sect.addr,
                        virtual_size: sect.size,
                        reloff: sect.reloff,
                        nreloc: sect.nreloc,
                    });

                    sections_info.push(SectionInfo {
                        name: extract_fixed_string(&sect.sectname),
                        virtual_address: sect.addr,
                        virtual_size: sect.size,
                        file_offset: sect.offset as u64,
                        file_size: macho_section_file_size(sect.flags, sect.size),
                        is_executable,
                        is_readable: macho_segment_is_readable(seg.initprot),
                        is_writable: (seg.initprot & 0x02) != 0, // VM_PROT_WRITE = 0x02
                    });
                }

                cursor = cmd_end;
                continue;
            } else if cmd_header.cmd == LC_SYMTAB {
                let symtab = SymtabCommand::parse(&reader, cmd_start)?;
                symtab_info = Some(symtab.clone());
            } else if cmd_header.cmd == LC_DYSYMTAB {
                let dysymtab = DysymtabCommand::parse(&reader, cmd_start)?;
                dysymtab_info = Some(dysymtab);
            } else if cmd_header.cmd == LC_MAIN {
                // Parse LC_MAIN for entry point
                let entry_cmd = EntryPointCommand::parse(&reader, cmd_start)?;
                // entryoff is offset from __TEXT segment start
                entry_point = macho_entry_point(text_segment_vmaddr, entry_cmd.entryoff)?;
            } else if matches!(cmd_header.cmd, LC_THREAD | LC_UNIXTHREAD) && entry_point == 0 {
                if let Some(thread_entry) =
                    parse_macho_thread_entry_point(&reader, cmd_start, cmd_header.cmdsize, cputype)?
                {
                    entry_point = thread_entry;
                }
            } else if cmd_header.cmd == LC_FUNCTION_STARTS {
                // GAP-8: Parse LC_FUNCTION_STARTS — ULEB128-encoded function addresses.
                // Equivalent to Ghidra's MachoFunctionStartsAnalyzer which uses this
                // table to discover all functions including unsymbolicated ones.
                let lc = LinkeditDataCommand::parse(&reader, cmd_start)?;
                if lc.datasize > 0 {
                    function_starts_info = Some((lc.dataoff, lc.datasize));
                }
            }

            // Skip command
            cursor = cmd_end;
        }

        if image_base == u64::MAX {
            image_base = 0;
        }
        let (architecture, load_spec) = select_macho_load_spec_with_endian(
            cputype,
            header.cpusubtype,
            is_64bit,
            endian == Endian::Big,
            image_base,
        )
        .map_err(|e| err!(loader, "{}", e))?;

        // Parse symbols after all sections are collected so n_sect can be filtered
        // against executable sections. This avoids treating data symbols as functions.
        let mut global_symbols = HashMap::new();
        let mut relocation_symbols = HashMap::new();
        if let Some(symtab) = symtab_info.as_ref() {
            Self::parse_symbols_64(
                bytes,
                symtab,
                endian,
                &section_code_ranges,
                &mut functions_info,
                &mut global_symbols,
            );
            parse_macho_relocation_symbols_64(
                bytes,
                symtab,
                endian,
                &section_relocs,
                &mut relocation_symbols,
            );
        }

        // Parse dynamic symbols to get external function imports
        let mut iat_symbols = std::collections::HashMap::new();
        if let (Some(symtab), Some(dysymtab)) = (symtab_info, dysymtab_info) {
            Self::parse_dynamic_symbols(
                bytes,
                &dysymtab,
                symtab.nsyms,
                &indirect_sections,
                endian,
                |sym_idx| Self::get_symbol_name(bytes, &symtab, sym_idx, endian),
                &mut iat_symbols,
                &mut functions_info,
            );
            // A kext is linked without dyld info: the slots it imports through
            // (`__got`, vtable pointers) are bound by `LC_DYSYMTAB` relocations.
            if header.filetype == MH_KEXT_BUNDLE {
                parse_macho_external_relocation_symbols(
                    bytes,
                    &symtab,
                    &dysymtab,
                    endian,
                    first_segment_vmaddr.unwrap_or(0),
                    |idx| Self::get_symbol_name(bytes, &symtab, idx, endian),
                    &mut relocation_symbols,
                );
            }
        }

        // GAP-8: Decode LC_FUNCTION_STARTS ULEB128 address table.
        // This mirrors Ghidra's MachoFunctionStartsAnalyzer which recovers
        // function boundaries for unsymbolicated / stripped binaries.
        if let Some((fs_offset, fs_size)) = function_starts_info {
            let fs_end = (fs_offset as usize).saturating_add(fs_size as usize);
            if fs_end <= bytes.len() {
                let fs_data = &bytes[fs_offset as usize..fs_end];
                let starts_base = if text_segment_vmaddr != 0 {
                    text_segment_vmaddr
                } else {
                    image_base
                };
                let mut new_count = 0usize;
                let mut known_addresses: HashSet<u64> =
                    functions_info.iter().map(|f| f.address).collect();
                for current_addr in decode_macho_function_starts(fs_data, starts_base) {
                    // Only add if not already known
                    if !known_addresses.contains(&current_addr) && current_addr > starts_base {
                        known_addresses.insert(current_addr);
                        functions_info.push(FunctionInfo {
                            name: String::new(),
                            address: current_addr,
                            size: 0,
                            is_export: false,
                            is_import: false,
                            origin: Some("macho-function-starts".to_string()),
                            kind: Some("code".to_string()),
                            source_section: None,
                            external_library: None,
                            is_thunk_like: false,
                            thunk_target: None,
                        });
                        new_count += 1;
                    }
                }
                if new_count > 0 {
                    eprintln!(
                        "[MachoLoader] LC_FUNCTION_STARTS: added {} function entry points",
                        new_count
                    );
                }
            }
        }

        infer_macho_function_sizes(&mut functions_info, &sections_info);

        LoadedBinaryBuilder::new(path, data)
            .format("Mach-O 64")
            .architecture(architecture)
            .load_spec(load_spec)
            .entry_point(entry_point)
            .image_base(image_base)
            .is_64bit(is_64bit)
            .add_sections(sections_info)
            .add_functions(functions_info)
            .add_iat_symbols(iat_symbols)
            .add_global_symbols(global_symbols)
            .add_relocation_symbols(relocation_symbols)
            .build()
    }

    fn parse_32(data: DataBuffer, path: String, endian: Endian) -> Result<LoadedBinary> {
        let bytes = data.as_slice();
        let reader = ByteReader::new(bytes, endian);
        let header = MachHeader32::parse(&reader)?;

        let is_64bit = false;
        let cputype = header.cputype;
        let mut sections_info = Vec::new();
        let mut section_code_ranges = Vec::new();
        let mut section_relocs = Vec::new();
        let mut indirect_sections = Vec::new();
        let mut functions_info = Vec::new();
        let mut image_base = u64::MAX;
        let mut entry_point = 0u64;
        let mut text_segment_vmaddr = 0u64;
        let mut symtab_info: Option<SymtabCommand> = None;
        let mut dysymtab_info: Option<DysymtabCommand> = None;

        let mut cursor = 28usize;
        for _ in 0..header.ncmds {
            let cmd_start = cursor;
            let cmd_header = LoadCommand::parse(&reader, cmd_start)?;
            let cmd_end = load_command_end(cmd_start, cmd_header.cmdsize, bytes.len())?;

            if cmd_header.cmd == LC_SEGMENT {
                let seg = SegmentCommand32::parse(&reader, cmd_start)?;
                ensure_sections_fit(
                    SegmentCommand32::SIZE,
                    Section32::SIZE,
                    seg.nsects,
                    cmd_header.cmdsize,
                )?;
                let seg_name = extract_fixed_string(&seg.segname);
                if seg_name == "__TEXT" && seg.vmaddr != 0 {
                    text_segment_vmaddr = seg.vmaddr as u64;
                    image_base = image_base.min(seg.vmaddr as u64);
                }
                let mut section_offset = cmd_start + SegmentCommand32::SIZE;
                for _ in 0..seg.nsects {
                    let sect = Section32::parse(&reader, section_offset)?;
                    section_offset += Section32::SIZE;
                    let is_executable = macho_section_has_instructions(sect.flags);
                    indirect_sections.extend(MachoIndirectSection::of(
                        &sect.sectname,
                        u64::from(sect.addr),
                        u64::from(sect.size),
                        sect.flags,
                        sect.reserved1,
                        sect.reserved2,
                        4,
                    ));
                    section_code_ranges
                        .push(is_executable.then_some((sect.addr as u64, sect.size as u64)));
                    section_relocs.push(MachoSectionRelocInfo {
                        virtual_address: sect.addr as u64,
                        virtual_size: sect.size as u64,
                        reloff: sect.reloff,
                        nreloc: sect.nreloc,
                    });
                    sections_info.push(SectionInfo {
                        name: extract_fixed_string(&sect.sectname),
                        virtual_address: sect.addr as u64,
                        virtual_size: sect.size as u64,
                        file_offset: sect.offset as u64,
                        file_size: macho_section_file_size(sect.flags, sect.size as u64),
                        is_executable,
                        is_readable: macho_segment_is_readable(seg.initprot),
                        is_writable: (seg.initprot & 0x02) != 0,
                    });
                }
            } else if cmd_header.cmd == LC_SYMTAB {
                symtab_info = Some(SymtabCommand::parse(&reader, cmd_start)?);
            } else if cmd_header.cmd == LC_DYSYMTAB {
                dysymtab_info = Some(DysymtabCommand::parse(&reader, cmd_start)?);
            } else if cmd_header.cmd == LC_MAIN {
                let entry_cmd = EntryPointCommand::parse(&reader, cmd_start)?;
                entry_point = macho_entry_point(text_segment_vmaddr, entry_cmd.entryoff)?;
            } else if matches!(cmd_header.cmd, LC_THREAD | LC_UNIXTHREAD) && entry_point == 0 {
                if let Some(thread_entry) =
                    parse_macho_thread_entry_point(&reader, cmd_start, cmd_header.cmdsize, cputype)?
                {
                    entry_point = thread_entry;
                }
            }

            cursor = cmd_end;
        }

        if image_base == u64::MAX {
            image_base = 0;
        }
        let (architecture, load_spec) = select_macho_load_spec_with_endian(
            cputype,
            header.cpusubtype,
            is_64bit,
            endian == Endian::Big,
            image_base,
        )
        .map_err(|e| err!(loader, "{}", e))?;

        let mut global_symbols = HashMap::new();
        let mut relocation_symbols = HashMap::new();
        if let Some(symtab) = symtab_info.as_ref() {
            Self::parse_symbols_32(
                bytes,
                symtab,
                endian,
                &section_code_ranges,
                &mut functions_info,
                &mut global_symbols,
            );
            parse_macho_relocation_symbols_32(
                bytes,
                symtab,
                endian,
                &section_relocs,
                &mut relocation_symbols,
            );
        }
        let mut iat_symbols = std::collections::HashMap::new();
        if let (Some(symtab), Some(dysymtab)) = (symtab_info, dysymtab_info) {
            Self::parse_dynamic_symbols(
                bytes,
                &dysymtab,
                symtab.nsyms,
                &indirect_sections,
                endian,
                |sym_idx| Self::get_symbol_name_32(bytes, &symtab, sym_idx, endian),
                &mut iat_symbols,
                &mut functions_info,
            );
        }

        infer_macho_function_sizes(&mut functions_info, &sections_info);

        LoadedBinaryBuilder::new(path, data)
            .format("Mach-O 32")
            .architecture(architecture)
            .load_spec(load_spec)
            .entry_point(entry_point)
            .image_base(image_base)
            .is_64bit(is_64bit)
            .add_sections(sections_info)
            .add_functions(functions_info)
            .add_iat_symbols(iat_symbols)
            .add_global_symbols(global_symbols)
            .add_relocation_symbols(relocation_symbols)
            .build()
    }

    fn parse_symbols_64(
        data: &[u8],
        symtab: &SymtabCommand,
        endian: Endian,
        section_code_ranges: &[Option<(u64, u64)>],
        out: &mut Vec<FunctionInfo>,
        global_symbols: &mut HashMap<u64, String>,
    ) {
        let sym_off = symtab.symoff as u64;
        let str_off = symtab.stroff as u64;
        let nsyms = symtab.nsyms;

        if sym_off as usize >= data.len() {
            return;
        }

        let reader = ByteReader::new(data, endian);

        // We can't easily iterate N times due to seek.
        // But symbols are contiguous Nlist64 structs.
        for index in 0..nsyms {
            let offset = sym_off as usize + index as usize * Nlist64::SIZE;
            if let Ok(nlist) = Nlist64::parse(&reader, offset) {
                // Exclude STABS debug symbols ((n_type & 0xe0) != 0).
                // Only keep N_SECT symbols ((n_type & 0x0e) == 0x0e).
                if (nlist.n_type & 0xe0) == 0 && (nlist.n_type & 0x0e) == 0x0e {
                    // Only keep symbols that belong to executable sections.
                    // n_sect is 1-based across all sections in Mach-O.
                    let sect_index = nlist.n_sect as usize;
                    if sect_index == 0 || sect_index > section_code_ranges.len() {
                        continue;
                    }
                    // Extract name using shared utility function
                    // Use checked_add to prevent potential overflow
                    let name_offset = (str_off as usize).checked_add(nlist.n_strx as usize);
                    let extracted_name = match name_offset {
                        Some(offset) if offset < data.len() => extract_cstring(data, offset),
                        _ => String::new(),
                    };

                    // Use fallback name if extracted name is empty or extraction failed
                    let final_name = if extracted_name.is_empty() {
                        FunctionInfo::generic_name(nlist.n_value)
                    } else {
                        normalize_macho_symbol_name(&extracted_name)
                    };

                    let is_external = (nlist.n_type & 0x01) != 0;
                    if symbol_is_inside_code_section(
                        section_code_ranges[sect_index - 1],
                        nlist.n_value,
                    ) {
                        out.push(FunctionInfo {
                            name: final_name,
                            address: nlist.n_value,
                            size: 0,
                            is_export: is_external,
                            is_import: false,
                            origin: Some("macho-symtab".to_string()),
                            kind: Some("code".to_string()),
                            source_section: Some(format!("section_{}", sect_index)),
                            external_library: None,
                            is_thunk_like: false,
                            thunk_target: None,
                        });
                    } else if !final_name.is_empty() {
                        insert_macho_global_symbol(
                            global_symbols,
                            nlist.n_value,
                            final_name,
                            is_external,
                        );
                    }
                }
            } else {
                break;
            }
        }
    }

    /// Name every entry the indirect symbol table describes: the stubs and
    /// symbol pointers through which the image reaches imported symbols.
    ///
    /// Each such section says where its entries begin in the table
    /// (`reserved1`) and, for stubs, how wide one is (`reserved2`). The table
    /// used to be indexed by assumption instead -- stubs at index 0, six or
    /// twelve bytes each by architecture, the GOT straight after them -- which
    /// holds for the plainest layouts and misnames every slot otherwise, as in
    /// an arm64e image, whose `__auth_stubs` and `__auth_got` come first.
    fn parse_dynamic_symbols(
        data: &[u8],
        dysymtab: &DysymtabCommand,
        nsyms: u32,
        indirect_sections: &[MachoIndirectSection],
        endian: Endian,
        symbol_name: impl Fn(u32) -> String,
        iat_symbols: &mut std::collections::HashMap<u64, String>,
        functions: &mut Vec<FunctionInfo>,
    ) {
        if dysymtab.nindirectsyms == 0 {
            return;
        }
        let reader = ByteReader::new(data, endian);
        let table = dysymtab.indirectsymoff as u64;
        let entries_in_table = u64::from(dysymtab.nindirectsyms);
        let Some(table_end) = (dysymtab.nindirectsyms as usize)
            .checked_mul(4)
            .and_then(|bytes| (table as usize).checked_add(bytes))
        else {
            return;
        };
        if table_end > data.len() {
            return;
        }

        let mut import_addresses: HashSet<u64> = functions
            .iter()
            .filter(|f| f.is_import)
            .map(|f| f.address)
            .collect();

        for section in indirect_sections {
            for i in 0..section.size / section.entry_size {
                let index = u64::from(section.first_index) + i;
                if index >= entries_in_table {
                    break;
                }
                let Some(address) = section.address.checked_add(i * section.entry_size) else {
                    break;
                };
                let Ok(sym_idx) = reader.u32((table + index * 4) as usize) else {
                    break;
                };
                // `INDIRECT_SYMBOL_LOCAL` and `INDIRECT_SYMBOL_ABS` are flag
                // values far above any symbol index: such an entry has no name.
                if sym_idx >= nsyms {
                    continue;
                }
                let name = symbol_name(sym_idx);
                if name.is_empty() {
                    continue;
                }
                iat_symbols.insert(address, name.clone());
                push_macho_import(
                    functions,
                    &mut import_addresses,
                    address,
                    name,
                    &section.name,
                );
            }
        }
    }

    fn parse_symbols_32(
        data: &[u8],
        symtab: &SymtabCommand,
        endian: Endian,
        section_code_ranges: &[Option<(u64, u64)>],
        out: &mut Vec<FunctionInfo>,
        global_symbols: &mut HashMap<u64, String>,
    ) {
        let reader = ByteReader::new(data, endian);
        for index in 0..symtab.nsyms {
            let offset = symtab.symoff as usize + index as usize * Nlist32::SIZE;
            let Ok(nlist) = Nlist32::parse(&reader, offset) else {
                break;
            };
            // Exclude STABS debug symbols ((n_type & 0xe0) != 0).
            // Only keep N_SECT symbols ((n_type & 0x0e) == 0x0e).
            if (nlist.n_type & 0xe0) != 0 || (nlist.n_type & 0x0e) != 0x0e {
                continue;
            }
            let sect_index = nlist.n_sect as usize;
            if sect_index == 0 || sect_index > section_code_ranges.len() {
                continue;
            }
            let name_offset = (symtab.stroff as usize).checked_add(nlist.n_strx as usize);
            let extracted_name = match name_offset {
                Some(offset) if offset < data.len() => extract_cstring(data, offset),
                _ => String::new(),
            };
            let final_name = if extracted_name.is_empty() {
                FunctionInfo::generic_name(u64::from(nlist.n_value))
            } else {
                normalize_macho_symbol_name(&extracted_name)
            };
            let is_external = (nlist.n_type & 0x01) != 0;
            if symbol_is_inside_code_section(
                section_code_ranges[sect_index - 1],
                nlist.n_value as u64,
            ) {
                out.push(FunctionInfo {
                    name: final_name,
                    address: nlist.n_value as u64,
                    size: 0,
                    is_export: is_external,
                    is_import: false,
                    origin: Some("macho-symtab".to_string()),
                    kind: Some("code".to_string()),
                    source_section: Some(format!("section_{}", sect_index)),
                    external_library: None,
                    is_thunk_like: false,
                    thunk_target: None,
                });
            } else if !final_name.is_empty() {
                insert_macho_global_symbol(
                    global_symbols,
                    nlist.n_value as u64,
                    final_name,
                    is_external,
                );
            }
        }
    }

    fn get_symbol_name(
        data: &[u8],
        symtab: &SymtabCommand,
        sym_idx: u32,
        endian: Endian,
    ) -> String {
        let sym_off = symtab.symoff as u64 + (sym_idx as u64 * 16); // Nlist64 is 16 bytes
        let reader = ByteReader::new(data, endian);

        if let Ok(nlist) = Nlist64::parse(&reader, sym_off as usize) {
            let str_off = symtab.stroff as usize + nlist.n_strx as usize;
            if str_off < data.len() {
                return normalize_macho_symbol_name(&extract_cstring(data, str_off));
            }
        }
        String::new()
    }

    fn get_symbol_name_32(
        data: &[u8],
        symtab: &SymtabCommand,
        sym_idx: u32,
        endian: Endian,
    ) -> String {
        let sym_off = symtab.symoff as u64 + (sym_idx as u64 * 12);
        let reader = ByteReader::new(data, endian);

        if let Ok(nlist) = Nlist32::parse(&reader, sym_off as usize) {
            let str_off = symtab.stroff as usize + nlist.n_strx as usize;
            if str_off < data.len() {
                return normalize_macho_symbol_name(&extract_cstring(data, str_off));
            }
        }
        String::new()
    }
}

/// A symbol names code only if it points inside its instruction section.
/// `__mh_execute_header` is the counterexample that motivates this: it is
/// defined in `__text`'s section number but at the segment start, on the Mach-O
/// header, so it was listed as a function that could not be decompiled.
fn symbol_is_inside_code_section(range: Option<(u64, u64)>, address: u64) -> bool {
    range.is_some_and(|(start, size)| address >= start && address - start < size)
}

fn normalize_macho_symbol_name(name: &str) -> String {
    if name.starts_with("_Z")
        || name.starts_with("_R")
        || name.starts_with("_$")
        || name.starts_with("__")
        || name.starts_with("_OBJC_")
    {
        return name.to_string();
    }
    name.strip_prefix('_').unwrap_or(name).to_string()
}

fn macho_section_has_instructions(flags: u32) -> bool {
    const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
    const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;
    (flags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS)) != 0
}

fn macho_segment_is_readable(initprot: i32) -> bool {
    const VM_PROT_READ: i32 = 0x01;
    initprot & VM_PROT_READ != 0
}

fn macho_section_file_size(flags: u32, virtual_size: u64) -> u64 {
    const SECTION_TYPE_MASK: u32 = 0x0000_00ff;
    const S_ZEROFILL: u32 = 0x1;
    const S_GB_ZEROFILL: u32 = 0xc;
    const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;

    match flags & SECTION_TYPE_MASK {
        S_ZEROFILL | S_GB_ZEROFILL | S_THREAD_LOCAL_ZEROFILL => 0,
        _ => virtual_size,
    }
}

fn infer_macho_function_sizes(functions: &mut [FunctionInfo], sections: &[SectionInfo]) {
    let mut code_starts: Vec<u64> = functions
        .iter()
        .filter(|function| !function.is_import && function.kind.as_deref() == Some("code"))
        .map(|function| function.address)
        .collect();
    code_starts.sort_unstable();
    code_starts.dedup();

    for function in functions.iter_mut() {
        if function.size != 0 || function.is_import || function.kind.as_deref() != Some("code") {
            continue;
        }
        let Some(section) = sections.iter().find(|section| {
            section.is_executable && section_contains_addr(section, function.address)
        }) else {
            continue;
        };
        let section_end = section.virtual_address.saturating_add(section.virtual_size);
        let next_index = code_starts.partition_point(|&start| start <= function.address);
        let next_start = code_starts
            .get(next_index)
            .copied()
            .filter(|&start| start < section_end)
            .unwrap_or(section_end);
        function.size = next_start.saturating_sub(function.address);
    }
}

fn section_contains_addr(section: &SectionInfo, address: u64) -> bool {
    let section_end = section.virtual_address.saturating_add(section.virtual_size);
    address >= section.virtual_address && address < section_end
}

fn insert_macho_global_symbol(
    global_symbols: &mut HashMap<u64, String>,
    address: u64,
    name: String,
    is_external: bool,
) {
    if is_external {
        global_symbols.insert(address, name);
    } else {
        global_symbols.entry(address).or_insert(name);
    }
}

const MACHO_R_SCATTERED: u32 = 0x8000_0000;
const MACHO_GENERIC_RELOC_PAIR: u8 = 1;
const MACHO_GENERIC_RELOC_SECTDIFF: u8 = 2;
const MACHO_GENERIC_RELOC_LOCAL_SECTDIFF: u8 = 3;
const MACHO_ARM_RELOC_HALF: u8 = 8;
const MACHO_ARM_RELOC_HALF_SECTDIFF: u8 = 9;
const MACHO_X86_64_RELOC_SUBTRACTOR: u8 = 5;

fn is_macho_paired_reloc_type(r_type: u8, is_64bit: bool) -> bool {
    if is_64bit {
        r_type == MACHO_X86_64_RELOC_SUBTRACTOR
    } else {
        matches!(
            r_type,
            MACHO_GENERIC_RELOC_SECTDIFF
                | MACHO_GENERIC_RELOC_LOCAL_SECTDIFF
                | MACHO_ARM_RELOC_HALF
                | MACHO_ARM_RELOC_HALF_SECTDIFF
        )
    }
}

fn decode_macho_relocation_info(r_info: u32, endian: Endian) -> (u32, bool, u8) {
    match endian {
        Endian::Little => {
            let r_symbolnum = r_info & 0x00ff_ffff;
            let r_extern = ((r_info >> 27) & 1) != 0;
            let r_type = ((r_info >> 28) & 0x0f) as u8;
            (r_symbolnum, r_extern, r_type)
        }
        Endian::Big => {
            let r_symbolnum = (r_info >> 8) & 0x00ff_ffff;
            let r_extern = ((r_info >> 4) & 1) != 0;
            let r_type = (r_info & 0x0f) as u8;
            (r_symbolnum, r_extern, r_type)
        }
    }
}

fn parse_macho_relocation_symbols_64(
    data: &[u8],
    symtab: &SymtabCommand,
    endian: Endian,
    sections: &[MachoSectionRelocInfo],
    out: &mut HashMap<u64, String>,
) {
    parse_macho_relocation_symbols(
        data,
        symtab,
        endian,
        sections,
        true,
        MachoLoader::get_symbol_name,
        out,
    );
}

fn parse_macho_relocation_symbols_32(
    data: &[u8],
    symtab: &SymtabCommand,
    endian: Endian,
    sections: &[MachoSectionRelocInfo],
    out: &mut HashMap<u64, String>,
) {
    parse_macho_relocation_symbols(
        data,
        symtab,
        endian,
        sections,
        false,
        MachoLoader::get_symbol_name_32,
        out,
    );
}

fn parse_macho_relocation_symbols<F>(
    data: &[u8],
    symtab: &SymtabCommand,
    endian: Endian,
    sections: &[MachoSectionRelocInfo],
    is_64bit: bool,
    symbol_name: F,
    out: &mut HashMap<u64, String>,
) where
    F: Fn(&[u8], &SymtabCommand, u32, Endian) -> String,
{
    let reader = ByteReader::new(data, endian);
    for section in sections {
        let reloc_start = section.reloff as usize;
        let reloc_count = section.nreloc as usize;
        let Some(reloc_bytes) = reloc_count.checked_mul(8) else {
            continue;
        };
        let Some(reloc_end) = reloc_start.checked_add(reloc_bytes) else {
            continue;
        };
        if reloc_count == 0 || reloc_end > data.len() {
            continue;
        }
        let mut index = 0usize;
        while index < reloc_count {
            let offset = reloc_start + index * 8;
            let Ok(r_address) = reader.u32(offset) else {
                index += 1;
                continue;
            };
            if (r_address & MACHO_R_SCATTERED) != 0 {
                let _sect_offset = r_address & 0x00ff_ffff;
                let r_type = ((r_address >> 24) & 0x0f) as u8;
                index += if is_macho_paired_reloc_type(r_type, is_64bit) {
                    2
                } else {
                    1
                };
                continue;
            }
            let Ok(r_info) = reader.u32(offset + 4) else {
                index += 1;
                continue;
            };
            let (r_symbolnum, r_extern, r_type) = decode_macho_relocation_info(r_info, endian);
            let step = if is_macho_paired_reloc_type(r_type, is_64bit) {
                2
            } else {
                1
            };
            if (!is_64bit && r_type == MACHO_GENERIC_RELOC_PAIR)
                || !r_extern
                || r_symbolnum >= symtab.nsyms
            {
                index += step;
                continue;
            }
            let name = symbol_name(data, symtab, r_symbolnum, endian);
            if !name.is_empty() {
                let reloc_addr = macho_relocation_site(section, u64::from(r_address));
                out.entry(reloc_addr).or_insert(name);
            }
            index += step;
        }
    }
}

/// `MH_KEXT_BUNDLE`.
const MH_KEXT_BUNDLE: u32 = 0xb;

/// Names the slots that `LC_DYSYMTAB` external relocations (`extreloff`,
/// `nextrel`) bind to a symbol. In a kext the relocation offset is counted from
/// the first segment's address (measured on a real x86-64 kext, Lilu 1.7.2: the
/// first entry, offset `0x1f000`, is the first `__got` slot, and the first
/// writable segment starts there too, so a base of "first writable segment"
/// would put it outside the image). Non-extern (local) entries name no symbol.
/// Other file types are not read: their base rule was not measured.
fn parse_macho_external_relocation_symbols<F>(
    data: &[u8],
    symtab: &SymtabCommand,
    dysymtab: &DysymtabCommand,
    endian: Endian,
    base: u64,
    symbol_name: F,
    out: &mut HashMap<u64, String>,
) where
    F: Fn(u32) -> String,
{
    let reader = ByteReader::new(data, endian);
    let start = dysymtab.extreloff as usize;
    let Some(end) = (dysymtab.nextrel as usize)
        .checked_mul(8)
        .and_then(|n| start.checked_add(n))
    else {
        return;
    };
    if dysymtab.nextrel == 0 || end > data.len() {
        return;
    }
    for index in 0..dysymtab.nextrel as usize {
        let offset = start + index * 8;
        let (Ok(r_address), Ok(r_info)) = (reader.u32(offset), reader.u32(offset + 4)) else {
            continue;
        };
        if (r_address & MACHO_R_SCATTERED) != 0 {
            continue;
        }
        let (r_symbolnum, r_extern, _) = decode_macho_relocation_info(r_info, endian);
        if !r_extern || r_symbolnum >= symtab.nsyms {
            continue;
        }
        let name = symbol_name(r_symbolnum);
        if !name.is_empty() {
            out.entry(base.saturating_add(u64::from(r_address)))
                .or_insert(name);
        }
    }
}

fn macho_relocation_site(section: &MachoSectionRelocInfo, r_address: u64) -> u64 {
    if r_address < section.virtual_size {
        section.virtual_address.saturating_add(r_address)
    } else {
        r_address
    }
}

fn macho_thread_state_layout(cputype: i32) -> Option<(u32, usize, usize)> {
    match cputype {
        MACHO_CPU_TYPE_X86 => Some((1, 4, 10)),
        MACHO_CPU_TYPE_X86_64 => Some((4, 8, 16)),
        MACHO_CPU_TYPE_ARM => Some((1, 4, 15)),
        MACHO_CPU_TYPE_ARM64 => Some((6, 8, 32)),
        _ => None,
    }
}

fn parse_macho_thread_entry_point(
    reader: &ByteReader<'_>,
    cmd_start: usize,
    cmd_size: u32,
    cputype: i32,
) -> Result<Option<u64>> {
    let Some((expected_flavor, word_size, pc_index)) = macho_thread_state_layout(cputype) else {
        return Ok(None);
    };
    let Some(command_end) = cmd_start.checked_add(cmd_size as usize) else {
        return Ok(None);
    };
    let Some(mut cursor) = cmd_start.checked_add(8) else {
        return Ok(None);
    };

    while let Some(header_end) = cursor.checked_add(8) {
        if header_end > command_end {
            break;
        }
        let flavor = reader.u32(cursor)?;
        let count = reader.u32(cursor + 4)? as usize;
        let state_start = header_end;
        let Some(state_size) = count.checked_mul(word_size) else {
            return Ok(None);
        };
        let Some(state_end) = state_start.checked_add(state_size) else {
            return Ok(None);
        };
        if state_end > command_end {
            return Ok(None);
        }

        if flavor == expected_flavor && count > pc_index {
            let Some(pc_offset) = state_start.checked_add(pc_index * word_size) else {
                return Ok(None);
            };
            let pc = if word_size == 8 {
                reader.u64(pc_offset)?
            } else {
                reader.u32(pc_offset)? as u64
            };
            return Ok(Some(pc));
        }
        cursor = state_end;
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::{
        MachoLoader, MachoSectionRelocInfo, infer_macho_function_sizes, macho_section_file_size,
        macho_section_has_instructions, macho_segment_is_readable, macho_thread_state_layout,
        normalize_macho_symbol_name, parse_macho_relocation_symbols_32,
        parse_macho_relocation_symbols_64, parse_macho_thread_entry_point,
    };
    use crate::loader::macho::schema::{LC_UNIXTHREAD, SymtabCommand};
    use crate::loader::reader::{ByteReader, Endian};
    use crate::loader::types::{FunctionInfo, SectionInfo};
    use std::collections::HashMap;

    #[test]
    fn normalize_macho_symbol_name_strips_plain_c_abi_underscore() {
        assert_eq!(normalize_macho_symbol_name("_op_add"), "op_add");
        assert_eq!(normalize_macho_symbol_name("_main"), "main");
    }

    #[test]
    fn normalize_macho_symbol_name_preserves_mangled_and_runtime_prefixes() {
        assert_eq!(normalize_macho_symbol_name("_Z3fooi"), "_Z3fooi");
        assert_eq!(
            normalize_macho_symbol_name("_$s4main3fooyyF"),
            "_$s4main3fooyyF"
        );
        assert_eq!(
            normalize_macho_symbol_name("_OBJC_CLASS_$_Widget"),
            "_OBJC_CLASS_$_Widget"
        );
        assert_eq!(
            normalize_macho_symbol_name("__mh_execute_header"),
            "__mh_execute_header"
        );
    }

    #[test]
    fn macho_thread_commands_recover_architecture_program_counters() {
        let cases = [
            (
                fission_core::constants::binary_format::MACHO_CPU_TYPE_X86,
                0x1234_5678u64,
            ),
            (
                fission_core::constants::binary_format::MACHO_CPU_TYPE_X86_64,
                0x1234_5678_9abc_def0,
            ),
            (
                fission_core::constants::binary_format::MACHO_CPU_TYPE_ARM,
                0x8765_4321u64,
            ),
            (
                fission_core::constants::binary_format::MACHO_CPU_TYPE_ARM64,
                0xfedc_ba98_7654_3210,
            ),
        ];

        for (cputype, expected_pc) in cases {
            let (flavor, word_size, pc_index) = macho_thread_state_layout(cputype).unwrap();
            let count = pc_index + 1;
            let command_size = 16 + count * word_size;
            let mut bytes = vec![0u8; command_size];
            bytes[0..4].copy_from_slice(&LC_UNIXTHREAD.to_le_bytes());
            bytes[4..8].copy_from_slice(&(command_size as u32).to_le_bytes());
            bytes[8..12].copy_from_slice(&flavor.to_le_bytes());
            bytes[12..16].copy_from_slice(&(count as u32).to_le_bytes());
            let pc_offset = 16 + pc_index * word_size;
            if word_size == 8 {
                bytes[pc_offset..pc_offset + 8].copy_from_slice(&expected_pc.to_le_bytes());
            } else {
                bytes[pc_offset..pc_offset + 4]
                    .copy_from_slice(&(expected_pc as u32).to_le_bytes());
            }

            let reader = ByteReader::new(&bytes, Endian::Little);
            assert_eq!(
                parse_macho_thread_entry_point(&reader, 0, command_size as u32, cputype).unwrap(),
                Some(expected_pc)
            );
        }
    }

    #[test]
    fn macho_thread_commands_fail_closed_for_unknown_or_truncated_state() {
        let bytes = [0u8; 16];
        let reader = ByteReader::new(&bytes, Endian::Little);
        assert_eq!(
            parse_macho_thread_entry_point(&reader, 0, bytes.len() as u32, 0x7fff_ffff,).unwrap(),
            None
        );

        let mut truncated = vec![0u8; 16];
        truncated[8..12].copy_from_slice(&4u32.to_le_bytes());
        truncated[12..16].copy_from_slice(&17u32.to_le_bytes());
        let reader = ByteReader::new(&truncated, Endian::Little);
        assert_eq!(
            parse_macho_thread_entry_point(
                &reader,
                0,
                truncated.len() as u32,
                fission_core::constants::binary_format::MACHO_CPU_TYPE_X86_64,
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn macho_executability_uses_section_instruction_flags_not_segment_protection() {
        assert!(macho_section_has_instructions(0x8000_0400));
        assert!(macho_section_has_instructions(0x0000_0400));
        assert!(!macho_section_has_instructions(0x0000_0001));
    }

    #[test]
    fn macho_readability_uses_segment_protection() {
        assert!(macho_segment_is_readable(0x01));
        assert!(macho_segment_is_readable(0x03));
        assert!(!macho_segment_is_readable(0x00));
        assert!(!macho_segment_is_readable(0x02));
    }

    #[test]
    fn macho_zero_fill_sections_have_no_file_bytes() {
        assert_eq!(macho_section_file_size(0x1, 0x158), 0);
        assert_eq!(macho_section_file_size(0xc, 0x158), 0);
        assert_eq!(macho_section_file_size(0x12, 0x158), 0);
        assert_eq!(macho_section_file_size(0x8000_0400, 0x158), 0x158);
    }

    #[test]
    fn macho_symtab_keeps_zero_text_symbol_and_rejects_common_data_symbol() {
        let mut data = Vec::new();
        let symoff = 0u32;
        let nsyms = 2u32;
        let stroff = 32u32;

        push_nlist64(&mut data, 1, 0x0f, 1, 0);
        push_nlist64(&mut data, 13, 0x0f, 2, 0xa0);
        data.extend_from_slice(b"\0_llvm_smoke\0_llvm_smoke_sink\0");

        let symtab = SymtabCommand {
            cmd: 0,
            cmdsize: 0,
            symoff,
            nsyms,
            stroff,
            strsize: (data.len() as u32).saturating_sub(stroff),
        };
        let mut functions = Vec::<FunctionInfo>::new();
        let mut globals = HashMap::new();

        MachoLoader::parse_symbols_64(
            &data,
            &symtab,
            Endian::Little,
            &[Some((0, 0x40)), None],
            &mut functions,
            &mut globals,
        );

        assert_eq!(functions.len(), 1, "{functions:?}");
        assert_eq!(functions[0].name, "llvm_smoke");
        assert_eq!(functions[0].address, 0);
        assert_eq!(functions[0].source_section.as_deref(), Some("section_1"));
        assert_eq!(
            globals.get(&0xa0).map(String::as_str),
            Some("llvm_smoke_sink")
        );
    }

    #[test]
    fn macho_header_symbol_numbered_in_text_is_not_a_function() {
        // `__mh_execute_header` carries `__text`'s section number but sits at
        // the segment start, on the Mach-O header, before `__text` begins.
        let mut data = Vec::new();
        push_nlist64(&mut data, 1, 0x0f, 1, 0x1_0000_0000);
        push_nlist64(&mut data, 21, 0x0f, 1, 0x1_0000_04b0);
        let stroff = data.len() as u32;
        data.extend_from_slice(b"\0__mh_execute_header\0_sum_to\0");
        let symtab = SymtabCommand {
            cmd: 0,
            cmdsize: 0,
            symoff: 0,
            nsyms: 2,
            stroff,
            strsize: (data.len() as u32).saturating_sub(stroff),
        };
        let mut functions = Vec::<FunctionInfo>::new();
        let mut globals = HashMap::new();

        MachoLoader::parse_symbols_64(
            &data,
            &symtab,
            Endian::Little,
            &[Some((0x1_0000_04b0, 0x100))],
            &mut functions,
            &mut globals,
        );

        let names: Vec<&str> = functions.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["sum_to"], "{functions:?}");
    }

    #[test]
    fn macho_external_data_symbol_overrides_local_label() {
        let mut data = Vec::new();
        let symoff = 0u32;
        let nsyms = 2u32;
        let stroff = 32u32;

        push_nlist64(&mut data, 1, 0x0e, 2, 0xa0);
        push_nlist64(&mut data, 8, 0x0f, 2, 0xa0);
        data.extend_from_slice(b"\0ltmp1\0_llvm_smoke_sink\0");

        let symtab = SymtabCommand {
            cmd: 0,
            cmdsize: 0,
            symoff,
            nsyms,
            stroff,
            strsize: (data.len() as u32).saturating_sub(stroff),
        };
        let mut functions = Vec::<FunctionInfo>::new();
        let mut globals = HashMap::new();

        MachoLoader::parse_symbols_64(
            &data,
            &symtab,
            Endian::Little,
            &[None, None],
            &mut functions,
            &mut globals,
        );

        assert!(functions.is_empty(), "{functions:?}");
        assert_eq!(
            globals.get(&0xa0).map(String::as_str),
            Some("llvm_smoke_sink")
        );
    }

    #[test]
    fn macho_external_relocations_map_use_site_to_symbol_name() {
        let mut data = Vec::new();
        push_nlist64(&mut data, 1, 0x0f, 2, 0xa0);
        data.extend_from_slice(&0x94u32.to_le_bytes());
        data.extend_from_slice(&((1u32 << 27) | (4u32 << 28)).to_le_bytes());
        data.extend_from_slice(b"\0_llvm_smoke_sink\0");

        let symtab = SymtabCommand {
            cmd: 0,
            cmdsize: 0,
            symoff: 0,
            nsyms: 1,
            stroff: 24,
            strsize: (data.len() as u32).saturating_sub(24),
        };
        let sections = [MachoSectionRelocInfo {
            virtual_address: 0,
            virtual_size: 0x9c,
            reloff: 16,
            nreloc: 1,
        }];
        let mut relocations = HashMap::new();

        parse_macho_relocation_symbols_64(
            &data,
            &symtab,
            Endian::Little,
            &sections,
            &mut relocations,
        );

        assert_eq!(
            relocations.get(&0x94).map(String::as_str),
            Some("llvm_smoke_sink")
        );
    }

    #[test]
    fn macho_relocations_handle_scattered_paired_and_big_endian_entries() {
        // 1. 32-bit Little-Endian with scattered SECTDIFF pair + normal external relocation
        let mut data32 = Vec::new();
        // Nlist32 (12 bytes): n_strx=1, n_type=0x0f, n_sect=1, n_desc=0, n_value=0x100
        data32.extend_from_slice(&1u32.to_le_bytes());
        data32.push(0x0f);
        data32.push(1);
        data32.extend_from_slice(&0u16.to_le_bytes());
        data32.extend_from_slice(&0x100u32.to_le_bytes());

        let reloff = data32.len() as u32;
        // Entry 0: scattered SECTDIFF (r_scattered=1, r_type=2, offset=0x10), r_value with bit 27 set
        data32.extend_from_slice(&(0x8000_0010u32 | (2u32 << 24)).to_le_bytes());
        data32.extend_from_slice(&(1u32 << 27).to_le_bytes());
        // Entry 1: PAIR for entry 0 whose second word looks like r_extern=1, r_symbolnum=0 if not skipped
        data32.extend_from_slice(&0x20u32.to_le_bytes());
        data32.extend_from_slice(&((1u32 << 27) | (1u32 << 28)).to_le_bytes());
        // Entry 2: valid external relocation at offset 0x40 -> symbol 0 ("_target_fn")
        data32.extend_from_slice(&0x40u32.to_le_bytes());
        data32.extend_from_slice(&(1u32 << 27).to_le_bytes());

        let stroff = data32.len() as u32;
        data32.extend_from_slice(b"\0_target_fn\0");

        let symtab32 = SymtabCommand {
            cmd: 0,
            cmdsize: 0,
            symoff: 0,
            nsyms: 1,
            stroff,
            strsize: (data32.len() as u32).saturating_sub(stroff),
        };
        let sections32 = [MachoSectionRelocInfo {
            virtual_address: 0x1000,
            virtual_size: 0x100,
            reloff,
            nreloc: 3,
        }];
        let mut relocs32 = HashMap::new();
        parse_macho_relocation_symbols_32(
            &data32,
            &symtab32,
            Endian::Little,
            &sections32,
            &mut relocs32,
        );
        assert_eq!(relocs32.len(), 1, "{relocs32:?}");
        assert_eq!(relocs32.get(&0x1040).map(String::as_str), Some("target_fn"));

        // 2. 32-bit Big-Endian (PowerPC) external relocation bitfield packing
        let mut data_be = Vec::new();
        // Symbol 0 (dummy), Symbol 1 ("_ppc_ext")
        for (n_strx, n_value) in [(0u32, 0u32), (1u32, 0x200u32)] {
            data_be.extend_from_slice(&n_strx.to_be_bytes());
            data_be.push(0x0f);
            data_be.push(1);
            data_be.extend_from_slice(&0u16.to_be_bytes());
            data_be.extend_from_slice(&n_value.to_be_bytes());
        }
        let reloff_be = data_be.len() as u32;
        // Big-endian r_info: r_symbolnum = 1 (bits 8..31), r_extern = 1 (bit 4), r_type = 0 (bits 0..3)
        let r_info_be = (1u32 << 8) | (1u32 << 4);
        data_be.extend_from_slice(&0x58u32.to_be_bytes());
        data_be.extend_from_slice(&r_info_be.to_be_bytes());
        let stroff_be = data_be.len() as u32;
        data_be.extend_from_slice(b"\0_ppc_ext\0");

        let symtab_be = SymtabCommand {
            cmd: 0,
            cmdsize: 0,
            symoff: 0,
            nsyms: 2,
            stroff: stroff_be,
            strsize: (data_be.len() as u32).saturating_sub(stroff_be),
        };
        let sections_be = [MachoSectionRelocInfo {
            virtual_address: 0x2000,
            virtual_size: 0x100,
            reloff: reloff_be,
            nreloc: 1,
        }];
        let mut relocs_be = HashMap::new();
        parse_macho_relocation_symbols_32(
            &data_be,
            &symtab_be,
            Endian::Big,
            &sections_be,
            &mut relocs_be,
        );
        assert_eq!(relocs_be.get(&0x2058).map(String::as_str), Some("ppc_ext"));
    }

    #[test]
    fn macho_function_sizes_use_next_code_symbol_or_executable_section_end() {
        let mut functions = vec![
            function("first", 0x0),
            function("second", 0x44),
            FunctionInfo {
                name: "sink".to_string(),
                address: 0xa0,
                size: 0,
                is_export: true,
                is_import: false,
                origin: Some("macho-symtab".to_string()),
                kind: Some("data".to_string()),
                source_section: Some("section_2".to_string()),
                external_library: None,
                is_thunk_like: false,
                thunk_target: None,
            },
        ];
        let sections = vec![
            section("__text", 0x0, 0x9c, true),
            section("__common", 0xa0, 0x8, false),
        ];

        infer_macho_function_sizes(&mut functions, &sections);

        assert_eq!(functions[0].size, 0x44);
        assert_eq!(functions[1].size, 0x58);
        assert_eq!(functions[2].size, 0);
    }

    #[test]
    fn macho_function_sizes_ignore_aliases_and_starts_in_later_sections() {
        let mut known = function("known", 0x1020);
        known.size = 4;
        let mut functions = [
            function("other_section", 0x2000),
            function("alias", 0x1000),
            known,
            function("first", 0x1000),
        ];
        let sections = vec![
            section("__text", 0x1000, 0x40, true),
            section("__text_other", 0x2000, 0x20, true),
        ];

        infer_macho_function_sizes(&mut functions, &sections);

        assert_eq!(
            functions.map(|function| function.size),
            [0x20, 0x20, 4, 0x20]
        );
    }

    #[test]
    fn parse_symbols_64_distinguishes_exports_and_filters_stabs() {
        let mut data = Vec::new();
        let str_off = 100;

        // Symbol 1: exported fn (n_type = 0x0f = N_SECT | N_EXT)
        push_nlist64(&mut data, 1, 0x0f, 1, 0x1000);
        // Symbol 2: local fn (n_type = 0x0e = N_SECT)
        push_nlist64(&mut data, 14, 0x0e, 1, 0x2000);
        // Symbol 3: STABS debug symbol (n_type = 0xee = 0xe0 | 0x0e)
        push_nlist64(&mut data, 24, 0xee, 1, 0x3000);

        data.resize(str_off, 0);
        data.extend_from_slice(b"\0_exported_fn\0_local_fn\0_stab_sym\0");

        let section_code_ranges = vec![Some((0x1000, 0x2000))];
        let mut functions = Vec::new();
        let mut global_symbols = HashMap::new();

        let symtab = SymtabCommand {
            cmd: 0,
            cmdsize: 0,
            symoff: 0,
            nsyms: 3,
            stroff: 100,
            strsize: 40,
        };

        MachoLoader::parse_symbols_64(
            &data,
            &symtab,
            Endian::Little,
            &section_code_ranges,
            &mut functions,
            &mut global_symbols,
        );

        assert_eq!(functions.len(), 2);
        assert_eq!(functions[0].name, "exported_fn");
        assert_eq!(functions[0].address, 0x1000);
        assert!(functions[0].is_export);

        assert_eq!(functions[1].name, "local_fn");
        assert_eq!(functions[1].address, 0x2000);
        assert!(!functions[1].is_export);
    }

    fn push_nlist64(data: &mut Vec<u8>, n_strx: u32, n_type: u8, n_sect: u8, n_value: u64) {
        data.extend_from_slice(&n_strx.to_le_bytes());
        data.push(n_type);
        data.push(n_sect);
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&n_value.to_le_bytes());
    }

    fn function(name: &str, address: u64) -> FunctionInfo {
        FunctionInfo {
            name: name.to_string(),
            address,
            size: 0,
            is_export: true,
            is_import: false,
            origin: Some("macho-symtab".to_string()),
            kind: Some("code".to_string()),
            source_section: Some("section_1".to_string()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        }
    }

    fn section(
        name: &str,
        virtual_address: u64,
        virtual_size: u64,
        is_executable: bool,
    ) -> SectionInfo {
        SectionInfo {
            name: name.to_string(),
            virtual_address,
            virtual_size,
            file_offset: 0,
            file_size: virtual_size,
            is_executable,
            is_readable: true,
            is_writable: false,
        }
    }
}

fn push_macho_import(
    functions: &mut Vec<FunctionInfo>,
    import_addresses: &mut HashSet<u64>,
    address: u64,
    name: String,
    section: &str,
) {
    if import_addresses.contains(&address) {
        return;
    }
    import_addresses.insert(address);
    functions.push(FunctionInfo {
        name,
        address,
        size: 0,
        is_export: false,
        is_import: true,
        origin: Some("macho-indirect-symbols".to_string()),
        kind: Some("import_thunk".to_string()),
        source_section: Some(section.to_string()),
        external_library: None,
        is_thunk_like: true,
        thunk_target: None,
    });
}

/// One architecture inside a Mach-O universal ("fat") file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UniversalSlice {
    /// `arch(1)`'s name for it -- `x86_64`, `arm64e`, and so on.
    pub arch: String,
    pub cputype: i32,
    pub cpusubtype: i32,
    pub offset: usize,
    pub size: usize,
}

/// `arch(1)`'s name for a `(cputype, cpusubtype)` pair.
///
/// The subtype matters for exactly the case an operator is most likely to hit
/// on this platform: `arm64` and `arm64e` are the same cputype, and an Apple
/// Silicon system binary ships both that and an `x86_64` slice.
fn macho_arch_name(cputype: i32, cpusubtype: i32) -> String {
    let subtype = cpusubtype & 0x00ff_ffff;
    match (cputype, subtype) {
        (MACHO_CPU_TYPE_X86_64, _) => "x86_64".to_string(),
        (MACHO_CPU_TYPE_X86, _) => "i386".to_string(),
        (MACHO_CPU_TYPE_ARM64, 2) => "arm64e".to_string(),
        (MACHO_CPU_TYPE_ARM64, _) => "arm64".to_string(),
        (MACHO_CPU_TYPE_ARM, 9) => "armv7".to_string(),
        (MACHO_CPU_TYPE_ARM, 11) => "armv7s".to_string(),
        (MACHO_CPU_TYPE_ARM, _) => "arm".to_string(),
        _ => format!("cputype{cputype}.{subtype}"),
    }
}

/// Every architecture a universal file carries, in header order.
///
/// Empty for a file that is not universal, so a caller can use a non-empty
/// result as the test for "this file holds more than one architecture".
pub fn universal_slices(bytes: &[u8]) -> Vec<UniversalSlice> {
    const FAT_HEADER: usize = 8;
    const FAT_ARCH: usize = 20;

    let mut out = Vec::new();
    let Some(magic) = bytes
        .get(0..4)
        .and_then(|head| head.try_into().ok())
        .map(u32::from_be_bytes)
    else {
        return out;
    };
    // The header is big-endian on disk whatever the slices are. `FAT_CIGAM`
    // is the same header written little-endian: accept it, and then read it
    // that way -- the magic used to be accepted and the fields still decoded
    // big-endian, turning `nfat_arch = 1` into sixteen million.
    let big_endian = match magic {
        MACHO_FAT_MAGIC => true,
        MACHO_FAT_CIGAM => false,
        _ => return out,
    };
    let read = |at: usize| -> Option<u32> {
        let word: [u8; 4] = bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if big_endian {
            u32::from_be_bytes(word)
        } else {
            u32::from_le_bytes(word)
        })
    };
    let Some(nfat_arch) = read(4).map(|count| count as usize) else {
        return out;
    };
    // Slices follow the architecture table. One that starts inside it -- at
    // offset 0 it is the whole file again -- is not a slice, and loading it
    // sent the loader back into the same bytes until the stack ran out.
    let Some(table_end) = nfat_arch
        .checked_mul(FAT_ARCH)
        .and_then(|table| table.checked_add(FAT_HEADER))
    else {
        return out;
    };
    for index in 0..nfat_arch {
        let offset = FAT_HEADER + index * FAT_ARCH;
        let (Some(cputype), Some(cpusubtype), Some(slice_offset), Some(slice_size)) = (
            read(offset),
            read(offset + 4),
            read(offset + 8),
            read(offset + 12),
        ) else {
            break;
        };
        let (cputype, cpusubtype) = (cputype as i32, cpusubtype as i32);
        let (slice_offset, slice_size) = (slice_offset as usize, slice_size as usize);
        if slice_offset >= table_end && slice_offset.saturating_add(slice_size) <= bytes.len() {
            out.push(UniversalSlice {
                arch: macho_arch_name(cputype, cpusubtype),
                cputype,
                cpusubtype,
                offset: slice_offset,
                size: slice_size,
            });
        }
    }
    out
}

/// The byte range of the slice named `arch`, if the file carries it.
///
/// Matched against `arch(1)`'s names, and `arm64` also accepts `arm64e` when
/// the file has only the latter -- asking for the 64-bit ARM code of a file
/// that ships one flavour of it should not be a miss.
pub fn universal_slice_range(bytes: &[u8], arch: &str) -> Option<std::ops::Range<usize>> {
    let slices = universal_slices(bytes);
    let exact = slices.iter().find(|slice| slice.arch == arch);
    let fallback = || {
        (arch == "arm64")
            .then(|| {
                slices
                    .iter()
                    .find(|slice| slice.cputype == MACHO_CPU_TYPE_ARM64)
            })
            .flatten()
    };
    exact
        .or_else(fallback)
        .map(|slice| slice.offset..slice.offset + slice.size)
}

/// The slice this loader analyses when the caller did not name one.
///
/// Preference order rather than header order: a universal file lists its
/// slices in whatever order the linker wrote them, and taking the first
/// recognised one means the answer depends on that. This still cannot know
/// which architecture the operator wants -- `info` reports what was chosen so
/// the choice is at least visible, and `--arch` overrides it.
pub fn default_universal_slice_range(bytes: &[u8]) -> Option<std::ops::Range<usize>> {
    select_fat_slice(bytes)
}

fn select_fat_slice(bytes: &[u8]) -> Option<std::ops::Range<usize>> {
    let slices = universal_slices(bytes);
    if slices.is_empty() {
        return None;
    }
    const PREFERENCE: [i32; 4] = [
        MACHO_CPU_TYPE_ARM64,
        MACHO_CPU_TYPE_X86_64,
        MACHO_CPU_TYPE_ARM,
        MACHO_CPU_TYPE_X86,
    ];
    PREFERENCE
        .iter()
        .find_map(|wanted| slices.iter().find(|slice| slice.cputype == *wanted))
        .or_else(|| slices.first())
        .map(|slice| slice.offset..slice.offset + slice.size)
}

/// Whether `bytes` begin with either byte order of the universal magic.
fn is_universal_magic(bytes: &[u8]) -> bool {
    bytes
        .get(0..4)
        .and_then(|head| head.try_into().ok())
        .map(u32::from_be_bytes)
        .is_some_and(|magic| matches!(magic, MACHO_FAT_MAGIC | MACHO_FAT_CIGAM))
}

/// The offset just past the load command at `cmd_start`.
///
/// `cmdsize` is untrusted. A command shorter than its own eight-byte header
/// cannot be stepped over -- `cmdsize == 0` leaves the cursor where it is, and
/// the loader then re-read that command `ncmds` times, up to four billion,
/// appending a segment's sections again on every pass. One that runs past the
/// end of the file is not a command either. With both refused, every iteration
/// advances by at least eight bytes inside the file, which bounds the loop by
/// the file's length whatever `ncmds` claims.
fn load_command_end(cmd_start: usize, cmdsize: u32, file_len: usize) -> Result<usize> {
    const LOAD_COMMAND_HEADER: u32 = 8;
    let end = cmd_start.checked_add(cmdsize as usize);
    match end {
        Some(end) if cmdsize >= LOAD_COMMAND_HEADER && end <= file_len => Ok(end),
        _ => Err(err!(
            loader,
            "MalformedHeader: Mach-O load command at {cmd_start:#x} has size {cmdsize}"
        )),
    }
}

/// A segment command's section headers lie inside the command.
fn ensure_sections_fit(
    segment_size: usize,
    section_size: usize,
    nsects: u32,
    cmdsize: u32,
) -> Result<()> {
    let needed = (nsects as usize)
        .checked_mul(section_size)
        .and_then(|sections| sections.checked_add(segment_size));
    match needed {
        Some(needed) if needed <= cmdsize as usize => Ok(()),
        _ => Err(err!(
            loader,
            "MalformedHeader: Mach-O segment claims {nsects} sections in a {cmdsize}-byte command"
        )),
    }
}

/// `LC_MAIN`'s entry point: an offset from the start of `__TEXT`.
fn macho_entry_point(text_vmaddr: u64, entryoff: u64) -> Result<u64> {
    text_vmaddr.checked_add(entryoff).ok_or_else(|| {
        err!(
            loader,
            "MalformedHeader: Mach-O entry offset {entryoff:#x} is outside the address space"
        )
    })
}

fn decode_macho_function_starts(fs_data: &[u8], base_addr: u64) -> Vec<u64> {
    let mut addresses = Vec::new();
    let mut current_addr = base_addr;
    let mut i = 0usize;
    while i < fs_data.len() {
        let mut delta: u64 = 0;
        let mut shift = 0u32;
        let mut consumed = 0usize;
        let mut completed = false;
        while i + consumed < fs_data.len() {
            let b = fs_data[i + consumed];
            consumed += 1;
            if shift < 64 {
                delta |= u64::from(b & 0x7f) << shift;
            }
            shift += 7;
            if b & 0x80 == 0 {
                completed = true;
                break;
            }
            if shift >= 70 {
                break;
            }
        }
        if !completed || delta == 0 {
            break;
        }
        i += consumed;
        current_addr = current_addr.wrapping_add(delta);
        addresses.push(current_addr);
    }
    addresses
}

#[cfg(test)]
mod universal_tests {
    use super::{
        decode_macho_function_starts, select_fat_slice, universal_slice_range, universal_slices,
    };
    use fission_core::constants::binary_format::{
        MACHO_CPU_TYPE_ARM64, MACHO_CPU_TYPE_X86_64, MACHO_FAT_MAGIC,
    };

    /// A fat header carrying `slices` of `(cputype, cpusubtype)`, each with a
    /// one-byte body, laid out the way `lipo` writes one.
    fn fat(slices: &[(i32, i32)]) -> Vec<u8> {
        let header = 8 + slices.len() * 20;
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&MACHO_FAT_MAGIC.to_be_bytes());
        bytes.extend_from_slice(&(slices.len() as u32).to_be_bytes());
        for (index, (cputype, cpusubtype)) in slices.iter().enumerate() {
            bytes.extend_from_slice(&(*cputype as u32).to_be_bytes());
            bytes.extend_from_slice(&(*cpusubtype as u32).to_be_bytes());
            bytes.extend_from_slice(&((header + index) as u32).to_be_bytes()); // offset
            bytes.extend_from_slice(&1u32.to_be_bytes()); // size
            bytes.extend_from_slice(&0u32.to_be_bytes()); // align
        }
        bytes.resize(header + slices.len(), 0xcc);
        bytes
    }

    #[test]
    fn a_universal_file_reports_every_architecture_it_carries() {
        let bytes = fat(&[(MACHO_CPU_TYPE_X86_64, 3), (MACHO_CPU_TYPE_ARM64, 2)]);
        let names: Vec<String> = universal_slices(&bytes)
            .into_iter()
            .map(|slice| slice.arch)
            .collect();
        // `arm64` and `arm64e` share a cputype; only the subtype tells them
        // apart, and an Apple Silicon system binary is exactly this pair.
        assert_eq!(names, ["x86_64", "arm64e"]);
        assert!(universal_slices(b"not a fat file at all").is_empty());
    }

    #[test]
    fn the_default_slice_is_a_preference_not_the_header_order() {
        // `/bin/ls` lists x86_64 first. Taking the first recognised slice
        // meant an Apple Silicon host analysed the x86_64 code of every
        // system binary, which is not the code that runs there.
        let x86_first = fat(&[(MACHO_CPU_TYPE_X86_64, 3), (MACHO_CPU_TYPE_ARM64, 2)]);
        let arm_first = fat(&[(MACHO_CPU_TYPE_ARM64, 2), (MACHO_CPU_TYPE_X86_64, 3)]);
        let arm_offset = |bytes: &[u8]| {
            universal_slices(bytes)
                .iter()
                .find(|slice| slice.cputype == MACHO_CPU_TYPE_ARM64)
                .map(|slice| slice.offset)
                .expect("arm64 slice")
        };
        assert_eq!(
            select_fat_slice(&x86_first).expect("slice").start,
            arm_offset(&x86_first)
        );
        assert_eq!(
            select_fat_slice(&arm_first).expect("slice").start,
            arm_offset(&arm_first)
        );
    }

    #[test]
    fn a_slice_can_be_named_and_arm64_accepts_arm64e() {
        let bytes = fat(&[(MACHO_CPU_TYPE_X86_64, 3), (MACHO_CPU_TYPE_ARM64, 2)]);
        let slices = universal_slices(&bytes);
        let offset_of = |arch: &str| {
            slices
                .iter()
                .find(|slice| slice.arch == arch)
                .map(|slice| slice.offset)
                .expect(arch)
        };
        assert_eq!(
            universal_slice_range(&bytes, "x86_64")
                .expect("x86_64")
                .start,
            offset_of("x86_64")
        );
        // The file carries `arm64e`, not a plain `arm64`. Asking for the
        // 64-bit ARM code of a file that ships one flavour of it is not a
        // miss -- `lipo -thin arm64` on such a file is the same request.
        assert_eq!(
            universal_slice_range(&bytes, "arm64").expect("arm64").start,
            offset_of("arm64e")
        );
        assert!(universal_slice_range(&bytes, "ppc").is_none());
        assert!(universal_slice_range(b"thin file", "arm64").is_none());
    }

    #[test]
    fn decode_macho_function_starts_rejects_oversized_and_truncated_uleb128() {
        // 12 continuation bytes (0x80) followed by 0x01 must not panic on shift overflow
        let oversized = [
            0x80u8, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01,
        ];
        assert!(decode_macho_function_starts(&oversized, 0x100000000).is_empty());

        // Truncated continuation byte at end of buffer must not be ingested
        let truncated = [0x10u8, 0x81];
        assert_eq!(
            decode_macho_function_starts(&truncated, 0x100000000),
            vec![0x100000010]
        );
    }

    #[test]
    fn indirect_sections_are_recognised_by_type_and_sized_by_their_header() {
        use crate::loader::macho::MachoIndirectSection;

        let name = b"__auth_stubs\0\0\0\0";
        // S_SYMBOL_STUBS with attribute bits set, 16-byte stubs from index 4.
        let stubs = MachoIndirectSection::of(name, 0x1000, 0x40, 0x8000_0408, 4, 16, 8)
            .expect("stubs are indirect");
        assert_eq!(stubs.name, "__auth_stubs");
        assert_eq!((stubs.entry_size, stubs.first_index), (16, 4));
        // Symbol pointers are one pointer wide, whatever `reserved2` holds.
        for section_type in [0x6, 0x7] {
            let wide = MachoIndirectSection::of(b"__got", 0, 16, section_type, 9, 0, 8).unwrap();
            assert_eq!((wide.entry_size, wide.first_index), (8, 9));
            let narrow = MachoIndirectSection::of(b"__got", 0, 16, section_type, 9, 0, 4).unwrap();
            assert_eq!(narrow.entry_size, 4);
        }
        // Ordinary sections, and stubs that claim no width, name nothing.
        assert_eq!(
            MachoIndirectSection::of(b"__text", 0, 16, 0x8000_0400, 0, 0, 8),
            None
        );
        assert_eq!(
            MachoIndirectSection::of(b"__stubs", 0, 16, 0x8, 0, 0, 8),
            None
        );
    }
}
