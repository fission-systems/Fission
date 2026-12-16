//! Construction of snapshot tables from a loaded binary.

use super::*;
use fission_loader::{FunctionInfo, LoadedBinary, LoaderSymbolKind};
use std::collections::HashMap;

pub(super) fn build_memory_blocks(binary: &LoadedBinary) -> Vec<MemoryBlock> {
    let mut sorted = binary.sections.clone();
    sorted.sort_by(|left, right| {
        left.virtual_address
            .cmp(&right.virtual_address)
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.file_offset.cmp(&right.file_offset))
    });

    let mut blocks = Vec::with_capacity(sorted.len() + 1);
    if is_pe_format(&binary.format) {
        let first_section_start = sorted.first().map(|section| section.virtual_address);
        let first_raw_offset = sorted
            .iter()
            .filter_map(|section| (section.file_offset != 0).then_some(section.file_offset))
            .min();
        if let (Some(section_start), Some(raw_size)) = (first_section_start, first_raw_offset) {
            let address_gap = section_start.saturating_sub(binary.image_base);
            if binary.image_base != 0 && raw_size != 0 && raw_size <= address_gap {
                blocks.push(MemoryBlock {
                    id: MemoryBlockId(0),
                    name: "Headers".into(),
                    start: binary.image_base,
                    size: raw_size,
                    virtual_size: raw_size,
                    file_offset: 0,
                    file_size: raw_size,
                    permissions: Permissions {
                        read: true,
                        write: false,
                        execute: false,
                    },
                    provenance: Provenance {
                        source: FactSource::Loader,
                        confidence: FactConfidence::Proven,
                        detail: Some("PE mapped headers".into()),
                    },
                });
            }
        }
    }

    blocks.extend(sorted.into_iter().map(|section| MemoryBlock {
        id: MemoryBlockId(0),
        name: section.name,
        start: section.virtual_address,
        size: section.virtual_size.max(section.file_size),
        virtual_size: section.virtual_size,
        file_offset: section.file_offset,
        file_size: section.file_size,
        permissions: Permissions {
            read: section.is_readable,
            write: section.is_writable,
            execute: section.is_executable,
        },
        provenance: Provenance {
            source: FactSource::SectionTable,
            confidence: FactConfidence::Proven,
            detail: None,
        },
    }));
    for (index, block) in blocks.iter_mut().enumerate() {
        block.id = MemoryBlockId(index as u32);
    }
    blocks
}

fn is_pe_format(format: &str) -> bool {
    let normalized = format.trim().to_ascii_lowercase();
    normalized == "pe" || normalized == "portable executable"
}

pub(crate) fn block_contains_function(block: &MemoryBlock, entry: u64, size: u64) -> bool {
    let Some(end) = block.start.checked_add(block.size) else {
        return false;
    };
    if entry < block.start {
        return false;
    }
    if size == 0 {
        entry < end
    } else {
        entry
            .checked_add(size)
            .is_some_and(|func_end| func_end <= end)
    }
}

pub(super) fn build_functions(
    functions: &[FunctionInfo],
    blocks: &[MemoryBlock],
    block_intervals: &AddressIntervalIndex,
) -> Vec<FunctionRecord> {
    let mut sorted = functions.to_vec();
    sorted.retain(|function| {
        // Import slots live in IAT/GOT data, so they only need to be mapped;
        // every non-import function is kept as the loader reported it.
        !function.is_import
            || blocks.is_empty()
            || block_intervals.any_containing(function.address, |_| true)
    });
    sorted.sort_by(|left, right| {
        left.address
            .cmp(&right.address)
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.size.cmp(&right.size))
    });
    sorted
        .into_iter()
        .enumerate()
        .map(|(index, function)| {
            let source = fact_source(function.origin.as_deref());
            let kind = function_kind(&function);
            let block = block_intervals
                .find_best(function.address, |candidate, current| {
                    block_contains_function(&blocks[candidate], function.address, function.size)
                        && current.is_none_or(|current| {
                            (blocks[candidate].start, blocks[candidate].id)
                                < (blocks[current].start, blocks[current].id)
                        })
                })
                .and_then(|index| blocks.get(index));
            FunctionRecord {
                id: FunctionId(index as u32),
                name: function.name,
                entry: function.address,
                size: function.size,
                kind,
                is_import: function.is_import,
                is_export: function.is_export,
                is_thunk: function.is_thunk_like,
                thunk_target: function.thunk_target,
                memory_block: block.map(|value| value.id),
                external_library: function.external_library,
                provenance: Provenance {
                    source,
                    confidence: confidence_for_source(source),
                    detail: function.origin,
                },
            }
        })
        .collect()
}

pub(super) fn build_symbols(
    binary: &LoadedBinary,
    functions: &[FunctionRecord],
) -> Vec<SymbolRecord> {
    struct RawSymbol<'a> {
        address: u64,
        kind: SymbolKind,
        name: &'a str,
        seq: usize,
        is_iat: bool,
        size: Option<u64>,
        source: FactSource,
    }

    let lookup_version = |name: &str, addr: &u64| {
        binary
            .symbol_version_names
            .get(name)
            .or_else(|| {
                let bare = name.split('@').next().unwrap_or(name);
                binary.symbol_version_names.get(bare)
            })
            .or_else(|| binary.symbol_versions.get(addr))
            .cloned()
    };

    let capacity = functions.len()
        + binary.iat_symbols.len()
        + binary.global_symbols.len()
        + binary.loader_symbols.len();
    let mut raw: Vec<RawSymbol<'_>> = Vec::with_capacity(capacity);
    let mut seq = 0usize;

    for function in functions {
        if function.name.is_empty() {
            continue;
        }
        let kind = if function.is_import {
            SymbolKind::Import
        } else if function.is_export {
            SymbolKind::Export
        } else {
            SymbolKind::Function
        };
        raw.push(RawSymbol {
            address: function.entry,
            kind,
            name: function.name.as_str(),
            seq,
            is_iat: false,
            size: (function.size != 0).then_some(function.size),
            source: function.provenance.source,
        });
        seq += 1;
    }
    for (address, name) in &binary.iat_symbols {
        raw.push(RawSymbol {
            address: *address,
            kind: SymbolKind::Import,
            name: name.as_str(),
            seq,
            is_iat: true,
            size: None,
            source: FactSource::ImportTable,
        });
        seq += 1;
    }
    for (address, name) in &binary.global_symbols {
        raw.push(RawSymbol {
            address: *address,
            kind: SymbolKind::Data,
            name: name.as_str(),
            seq,
            is_iat: false,
            size: binary.global_symbol_sizes.get(address).copied(),
            source: FactSource::SymbolTable,
        });
        seq += 1;
    }
    for symbol in &binary.loader_symbols {
        let (kind, size) = match symbol.kind {
            LoaderSymbolKind::CodeLabel => (SymbolKind::Label, None),
            LoaderSymbolKind::Data => (
                SymbolKind::Data,
                binary.global_symbol_sizes.get(&symbol.address).copied(),
            ),
            // Exported by name, implemented elsewhere: an export of this
            // image whose address is its forwarder string, not code.
            LoaderSymbolKind::ExportForwarder => (SymbolKind::Export, None),
            // Not projected yet. Every symbol row becomes a name fact for its
            // address, and the decompiler picks among equal-priority facts by
            // order, so a second name for a function would change which one
            // its output prints. The loader keeps aliases for consumers that
            // resolve calls by name (`fission_decompiler::fid::build`).
            LoaderSymbolKind::FunctionAlias { .. } => continue,
        };
        raw.push(RawSymbol {
            address: symbol.address,
            kind,
            name: symbol.name.as_str(),
            seq,
            is_iat: false,
            size,
            source: FactSource::SymbolTable,
        });
        seq += 1;
    }

    raw.sort_unstable_by(|left, right| {
        (left.address, left.kind, left.name, left.seq).cmp(&(
            right.address,
            right.kind,
            right.name,
            right.seq,
        ))
    });

    let mut records: Vec<SymbolRecord> =
        Vec::with_capacity(raw.len() + binary.relocation_symbols.len());
    let mut i = 0;
    while i < raw.len() {
        let mut winner = &raw[i];
        let mut j = i + 1;
        while j < raw.len()
            && raw[j].address == winner.address
            && raw[j].kind == winner.kind
            && raw[j].name == winner.name
        {
            if !raw[j].is_iat {
                winner = &raw[j];
            }
            j += 1;
        }
        records.push(SymbolRecord {
            id: SymbolId(0),
            name: winner.name.to_string(),
            address: winner.address,
            kind: winner.kind,
            size: winner.size,
            version: lookup_version(winner.name, &winner.address),
            provenance: Provenance {
                source: winner.source,
                confidence: confidence_for_source(winner.source),
                detail: None,
            },
        });
        i = j;
    }

    let base_len = records.len();
    for (&address, name) in &binary.relocation_symbols {
        let start = records[..base_len].partition_point(|row| row.address < address);
        let already_exists = records[start..base_len]
            .iter()
            .take_while(|row| row.address == address)
            .any(|row| row.name == *name);
        if already_exists {
            continue;
        }
        records.push(SymbolRecord {
            id: SymbolId(0),
            name: name.clone(),
            address,
            kind: SymbolKind::RelocationTarget,
            size: binary.global_symbol_sizes.get(&address).copied(),
            version: lookup_version(name, &address),
            provenance: Provenance {
                source: FactSource::RelocationTable,
                confidence: confidence_for_source(FactSource::RelocationTable),
                detail: None,
            },
        });
    }
    if records.len() > base_len {
        records.sort_by(symbol_order);
    }
    for (index, row) in records.iter_mut().enumerate() {
        row.id = SymbolId(index as u32);
    }
    records
}

fn lookup_symbol_at_address(
    symbols: &[SymbolRecord],
    address: u64,
    name: &str,
) -> Option<SymbolId> {
    let start = symbols.partition_point(|symbol| symbol.address < address);
    for symbol in &symbols[start..] {
        if symbol.address != address {
            break;
        }
        if symbol.name == name {
            return Some(symbol.id);
        }
    }
    None
}

pub(super) fn build_relocations(
    binary: &LoadedBinary,
    symbols: &[SymbolRecord],
) -> Vec<RelocationRecord> {
    if binary.relocations.is_empty() {
        return Vec::new();
    }
    let first_symbol_id_by_name: std::cell::OnceCell<HashMap<&str, SymbolId>> =
        std::cell::OnceCell::new();
    let lookup_first_by_name = |name: &str| -> Option<SymbolId> {
        let map = first_symbol_id_by_name.get_or_init(|| {
            let mut map = HashMap::with_capacity(symbols.len());
            for symbol in symbols {
                map.entry(symbol.name.as_str()).or_insert(symbol.id);
            }
            map
        });
        map.get(name).copied()
    };

    let mut rows = binary.relocations.clone();
    rows.sort_by(|left, right| {
        left.address
            .cmp(&right.address)
            .then_with(|| left.r_type.cmp(&right.r_type))
            .then_with(|| left.symbol_name.cmp(&right.symbol_name))
    });
    rows.into_iter()
        .enumerate()
        .map(|(index, relocation)| {
            let symbol = relocation.symbol_name.as_deref().and_then(|name| {
                // The symbol-table index the relocation carried, resolved to an
                // address by the loader, says which of several same-named
                // symbols it means. Without one, the first of that name.
                relocation
                    .symbol_address
                    .and_then(|address| lookup_symbol_at_address(symbols, address, name))
                    .or_else(|| lookup_symbol_at_address(symbols, relocation.address, name))
                    .or_else(|| lookup_first_by_name(name))
            });
            RelocationRecord {
                id: RelocationId(index as u32),
                address: relocation.address,
                relocation_type: relocation.r_type,
                size: relocation.size,
                addend: relocation.addend,
                symbol,
                symbol_name: relocation.symbol_name,
                provenance: Provenance {
                    source: FactSource::RelocationTable,
                    confidence: FactConfidence::Proven,
                    detail: None,
                },
            }
        })
        .collect()
}

fn function_kind(function: &FunctionInfo) -> FunctionKind {
    match function
        .kind
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("code") => FunctionKind::Code,
        Some("import") => FunctionKind::Import,
        Some("import_thunk") => FunctionKind::ImportThunk,
        Some("export") => FunctionKind::Export,
        Some("debug_symbol") => FunctionKind::DebugSymbol,
        Some("thunk") => FunctionKind::Thunk,
        Some("discovered") => FunctionKind::Discovered,
        _ if function.is_import && function.is_thunk_like => FunctionKind::ImportThunk,
        _ if function.is_import => FunctionKind::Import,
        _ if function.is_export => FunctionKind::Export,
        _ if function.is_thunk_like => FunctionKind::Thunk,
        _ => FunctionKind::Unknown,
    }
}

fn fact_source(origin: Option<&str>) -> FactSource {
    let origin = origin.unwrap_or_default().to_ascii_lowercase();
    if origin.contains("import") || origin.contains("iat") {
        FactSource::ImportTable
    } else if origin.contains("export") {
        FactSource::ExportTable
    } else if origin.contains("dwarf") || origin.contains("pdb") || origin.contains("debug") {
        FactSource::DebugInfo
    } else if origin.contains("symbol") {
        FactSource::SymbolTable
    } else if origin.contains("discover") || origin.contains("candidate") {
        FactSource::StaticDiscovery
    } else if origin.is_empty() {
        FactSource::Unknown
    } else {
        FactSource::Loader
    }
}

fn confidence_for_source(source: FactSource) -> FactConfidence {
    match source {
        FactSource::ConstantPool
        | FactSource::SectionTable
        | FactSource::ImportTable
        | FactSource::ExportTable
        | FactSource::DebugInfo
        | FactSource::RelocationTable => FactConfidence::Proven,
        FactSource::SymbolTable | FactSource::Loader => FactConfidence::High,
        FactSource::StaticDiscovery => FactConfidence::Medium,
        FactSource::Unknown => FactConfidence::Low,
    }
}

/// The loader's constant-pool entries as canonical rows. The loader already
/// sorts and de-duplicates them by `(space, token)`; the row ID is the
/// position, so the table is canonical as built.
pub(super) fn build_constant_pool(binary: &LoadedBinary) -> Vec<ConstantPoolRecord> {
    binary
        .pool_records
        .iter()
        .enumerate()
        .map(|(index, row)| ConstantPoolRecord {
            id: ConstantPoolId(index as u32),
            space: row.space,
            token: row.token,
            kind: row.kind,
            owner: row.owner.clone(),
            name: row.name.clone(),
            descriptor: row.descriptor.clone(),
            value: row.value.clone(),
            provenance: Provenance {
                source: FactSource::ConstantPool,
                confidence: confidence_for_source(FactSource::ConstantPool),
                detail: None,
            },
        })
        .collect()
}
