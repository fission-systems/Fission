use super::*;

impl ElfLoader {
    pub(super) fn parse_symbols_64(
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
        out_mapping_marks: &mut Vec<MappingMark>,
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
                if let Some(shdr) = shdrs.get(sym.st_shndx as usize) {
                    let (base, value) = if is_relocatable {
                        let base = section_addresses.get(sym.st_shndx as usize).copied();
                        let base = base.unwrap_or(0);
                        (base, base.saturating_add(sym.st_value))
                    } else {
                        (shdr.sh_addr, sym.st_value)
                    };
                    out_mapping_marks.push(MappingMark {
                        section_end: base.saturating_add(shdr.sh_size),
                        address: value,
                        is_data: name.starts_with("$d"),
                    });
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
                // `SHN_ABS` symbols with size 0 (e.g. ELF version-definition
                // symbols such as `VL_1.0` / `ZLIB_1.2.2` at value 0) are
                // absolute constants, not section-backed data objects.
                if sym.st_shndx == SHN_ABS && sym.st_size == 0 {
                    continue;
                }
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
        drop_kernel_prefix_padding_symbols(out_funcs, existing_addresses);
    }

    pub(super) fn parse_symbols_32(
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
        out_mapping_marks: &mut Vec<MappingMark>,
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
                if let Some(shdr) = shdrs.get(sym.st_shndx as usize) {
                    let (base, value) = if is_relocatable {
                        let base = section_addresses.get(sym.st_shndx as usize).copied();
                        let base = base.unwrap_or(0);
                        (base, base.saturating_add(u64::from(sym.st_value)))
                    } else {
                        (u64::from(shdr.sh_addr), u64::from(sym.st_value))
                    };
                    out_mapping_marks.push(MappingMark {
                        section_end: base.saturating_add(u64::from(shdr.sh_size)),
                        address: value,
                        is_data: name.starts_with("$d"),
                    });
                }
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
                // `SHN_ABS` symbols with size 0 (e.g. ELF version-definition
                // symbols at value 0) are absolute constants, not data objects.
                if sym.st_shndx == SHN_ABS && sym.st_size == 0 {
                    continue;
                }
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
        drop_kernel_prefix_padding_symbols(out_funcs, existing_addresses);
    }
}

/// One `$a`/`$t`/`$x`/`$d` mapping symbol: what starts at `address`.
pub(super) struct MappingMark {
    section_end: u64,
    address: u64,
    is_data: bool,
}

/// The stretches `$d` mapping symbols mark as data, each running to the next
/// mapping symbol of its section or to the section's end.
pub(super) fn mapped_data_ranges(mut marks: Vec<MappingMark>) -> Vec<(u64, u64)> {
    marks.sort_unstable_by_key(|mark| (mark.section_end, mark.address, mark.is_data));
    let mut ranges = Vec::new();
    for (index, mark) in marks.iter().enumerate() {
        if !mark.is_data {
            continue;
        }
        let end = marks[index + 1..]
            .iter()
            .find(|next| next.section_end != mark.section_end || next.address > mark.address)
            .filter(|next| next.section_end == mark.section_end)
            .map_or(mark.section_end, |next| next.address);
        if end > mark.address {
            ranges.push((mark.address, end));
        }
    }
    ranges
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
pub(super) fn section_bytes(
    data: &[u8],
    sh_offset: impl Into<u64>,
    sh_size: impl Into<u64>,
) -> Option<&[u8]> {
    let sh_offset: u64 = sh_offset.into();
    let end = sh_offset.checked_add(sh_size.into())?;
    let start = usize::try_from(sh_offset).ok()?;
    let end = usize::try_from(end).ok()?;
    data.get(start..end)
}

pub(super) fn elf32_symbol_entry_address(address: u64, is_arm: bool, sym_type: u8) -> u64 {
    if is_arm && sym_type == STT_FUNC {
        address & !1
    } else {
        address
    }
}

/// File offset of fixed-size entry `index` of a table that starts at `start`,
/// or `None` if the entry -- or the arithmetic that locates it -- leaves a file
/// of `len` bytes. Header fields are attacker-controlled, so `start + index *
/// entry_size` is checked rather than added.
pub(super) fn entry_offset(
    len: usize,
    start: usize,
    index: usize,
    entry_size: usize,
) -> Option<usize> {
    let offset = start.checked_add(index.checked_mul(entry_size)?)?;
    (offset.checked_add(entry_size)? <= len).then_some(offset)
}

pub(super) fn symbol_string_table_64<'a>(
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

pub(super) fn symbol_string_table_32<'a>(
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

pub(super) fn symbol_name_64(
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

pub(super) fn symbol_name_32(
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
pub(super) fn ppc64_local_entry_offset(st_other: u8) -> u64 {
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
pub(super) fn distinct_function_aliases(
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

/// Drop Linux kernel function-prefix padding symbols (`__pfx_<name>`) that
/// immediately precede `<name>`.
///
/// Kernels built with call-depth tracking / FineIBT / kCFI emit a short
/// `__pfx_<name>` padding slot (typically 16 bytes) right before `<name>`.
/// It is not a standalone callable body, so listing it as a function fills
/// `.ko` inventories with entries that fail to decode.
fn drop_kernel_prefix_padding_symbols(
    out_funcs: &mut Vec<FunctionInfo>,
    existing_addresses: &mut HashSet<u64>,
) {
    let mut entries: HashMap<String, Vec<u64>> = HashMap::new();
    for function in out_funcs.iter().filter(|f| !f.is_import) {
        entries
            .entry(function.name.clone())
            .or_default()
            .push(function.address);
    }
    let is_prefix_padding = |function: &FunctionInfo| {
        if function.is_import {
            return false;
        }
        let Some(base) = function.name.strip_prefix("__pfx_") else {
            return false;
        };
        if base.is_empty() {
            return false;
        }
        let Some(target_addrs) = entries.get(base) else {
            return false;
        };
        target_addrs.iter().any(|&target_addr| {
            let Some(gap) = target_addr.checked_sub(function.address) else {
                return false;
            };
            if function.size > 0 {
                function.size <= 32 && gap == function.size
            } else {
                (1..=32).contains(&gap)
            }
        })
    };
    out_funcs.retain(|function| {
        if is_prefix_padding(function) {
            existing_addresses.remove(&function.address);
            false
        } else {
            true
        }
    });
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

#[cfg(test)]
mod tests {
    use super::{MappingMark, mapped_data_ranges};

    #[test]
    fn data_runs_to_the_next_mapping_symbol_of_its_section() {
        let mark = |section_end, address, is_data| MappingMark {
            section_end,
            address,
            is_data,
        };
        // Two sections, symbols out of order, data closing both of them.
        let ranges = mapped_data_ranges(vec![
            mark(0x300, 0x2f8, true),
            mark(0x200, 0x140, true),
            mark(0x200, 0x100, false),
            mark(0x200, 0x1f0, true),
            mark(0x200, 0x150, false),
            mark(0x300, 0x200, false),
        ]);
        assert_eq!(ranges, [(0x140, 0x150), (0x1f0, 0x200), (0x2f8, 0x300)]);
    }
}
