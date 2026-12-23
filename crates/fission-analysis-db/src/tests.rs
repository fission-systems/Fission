//! Unit tests for the program snapshot crate.

use super::*;
use fission_loader::loader::{DataBuffer, LoadedBinaryBuilder, RelocationEntry};
use fission_loader::{FunctionInfo, LoadedBinary, LoaderSymbolInfo, LoaderSymbolKind, SectionInfo};

fn fixture(reverse: bool) -> LoadedBinary {
    let functions = vec![
        FunctionInfo {
            name: "second".into(),
            address: 0x1010,
            size: 8,
            origin: Some("static_discovery".into()),
            ..FunctionInfo::default()
        },
        FunctionInfo {
            name: "first".into(),
            address: 0x1000,
            size: 16,
            is_export: true,
            origin: Some("export_table".into()),
            kind: Some("export".into()),
            ..FunctionInfo::default()
        },
    ];
    let sections = vec![SectionInfo {
        name: ".text".into(),
        virtual_address: 0x1000,
        virtual_size: 0x100,
        file_offset: 0x200,
        file_size: 0x120,
        is_executable: true,
        is_readable: true,
        is_writable: false,
    }];
    let ordered = if reverse {
        functions.into_iter().rev().collect::<Vec<_>>()
    } else {
        functions
    };
    LoadedBinaryBuilder::new("fixture.bin".into(), DataBuffer::Heap(vec![0; 16]))
        .format("PE")
        .image_base(0x1000)
        .entry_point(0x1000)
        .is_64bit(true)
        .add_functions(ordered)
        .add_sections(sections)
        .add_global_symbol(0x1020, "global_value".into())
        .add_relocations([RelocationEntry {
            address: 0x1020,
            r_type: 3,
            size: 8,
            addend: 0,
            symbol_name: Some("global_value".into()),
            symbol_address: None,
        }])
        .build()
        .expect("fixture should build")
}

#[test]
fn snapshot_ids_are_deterministic() {
    let left = ProgramSnapshot::try_from_loaded_binary(&fixture(false)).expect("left valid");
    let right = ProgramSnapshot::try_from_loaded_binary(&fixture(true)).expect("right valid");
    assert_eq!(
        serde_json::to_string(&left).unwrap(),
        serde_json::to_string(&right).unwrap()
    );
    assert_eq!(left.function_at(0x1000).unwrap().id, FunctionId(0));
    assert_eq!(
        left.memory_block_containing(0x1010).unwrap().id,
        MemoryBlockId(0)
    );
    assert_eq!(left.memory_blocks()[0].size, 0x120);
    assert_eq!(left.memory_blocks()[0].virtual_size, 0x100);
}

/// Snapshot identity is a pure function of the loaded binary: a project
/// sidecar that appears (or changes) on disk beside the binary must not
/// move it. Project decisions reach identity only through the typed
/// `user_*` facts the project layer loads into the `LoadedBinary`.
#[test]
fn identity_does_not_depend_on_sidecar_files_on_disk() {
    let dir = std::env::temp_dir().join(format!(
        "fission-analysis-db-sidecar-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::create_dir_all(&dir).expect("create scratch dir");
    let mut binary = fixture(false);
    binary.path = dir.join("cat.exe").to_string_lossy().into_owned();

    let before_identity = ProgramViewIdentity::from_loaded_binary(&binary);
    let before_snapshot = ProgramSnapshot::try_from_loaded_binary(&binary).expect("valid");

    // The project layer names its sidecar `<binary file name>.fission.json`;
    // also plant the extension-replaced spelling so neither can leak in.
    for name in ["cat.exe.fission.json", "cat.fission.json"] {
        std::fs::write(dir.join(name), br#"{"renames":{"0x1000":"main"}}"#).expect("write sidecar");
    }

    let after_identity = ProgramViewIdentity::from_loaded_binary(&binary);
    let after_snapshot = ProgramSnapshot::try_from_loaded_binary(&binary).expect("valid");
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(before_identity, after_identity);
    assert_eq!(before_snapshot.identity(), after_snapshot.identity());
    assert!(!after_identity.has_project_decisions);
    // The earlier snapshot still joins with the binary once a sidecar exists.
    before_snapshot
        .validate_for_loaded_binary(&binary)
        .expect("identity must not move when a sidecar appears");
}

#[test]
fn snapshot_preserves_provenance_and_links() {
    let snapshot = ProgramSnapshot::try_from_loaded_binary(&fixture(false)).expect("valid");
    let first = snapshot.function_at(0x1000).unwrap();
    assert_eq!(first.provenance.source, FactSource::ExportTable);
    assert_eq!(first.provenance.confidence, FactConfidence::Proven);
    assert_eq!(first.memory_block, Some(MemoryBlockId(0)));
    assert_eq!(snapshot.relocations().len(), 1);
    assert!(snapshot.relocations()[0].symbol.is_some());
}

/// Two symbols named `dup` (static functions in different files); the
/// relocation's own symbol address says which one it means.
#[test]
fn a_relocation_binds_to_the_same_named_symbol_it_points_at() {
    let binary = LoadedBinaryBuilder::new("fixture.bin".into(), DataBuffer::Heap(vec![0; 16]))
        .format("ELF")
        .image_base(0x1000)
        .entry_point(0x1000)
        .is_64bit(true)
        .add_global_symbol(0x1000, "dup".into())
        .add_global_symbol(0x1010, "dup".into())
        .add_relocations([RelocationEntry {
            address: 0x2000,
            r_type: 1,
            size: 8,
            addend: 0,
            symbol_name: Some("dup".into()),
            symbol_address: Some(0x1010),
        }])
        .build()
        .expect("fixture should build");
    let snapshot = ProgramSnapshot::try_from_loaded_binary(&binary).expect("valid");
    let bound = snapshot.relocations()[0].symbol.expect("bound to a symbol");
    let symbol = snapshot
        .symbols()
        .iter()
        .find(|symbol| symbol.id == bound)
        .expect("the bound symbol exists");
    assert_eq!(symbol.address, 0x1010);
}

#[test]
fn snapshot_integrity_and_inventory_cover_all_fact_tables() {
    let snapshot = ProgramSnapshot::try_from_loaded_binary(&fixture(false))
        .expect("fixture snapshot should satisfy the canonical contract");
    let report = snapshot.integrity_report();
    assert!(report.is_valid(), "{:#?}", report.issues);

    let inventory = snapshot.fact_inventory();
    assert_eq!(inventory.total, 7);
    assert_eq!(inventory.memory_blocks, 1);
    assert_eq!(inventory.functions, 2);
    assert_eq!(inventory.symbols, 3);
    assert_eq!(inventory.relocations, 1);
    assert_eq!(
        inventory.by_source.get(&FactSource::StaticDiscovery),
        Some(&2)
    );
    assert_eq!(
        inventory.by_confidence.get(&FactConfidence::Medium),
        Some(&2)
    );
}

#[test]
fn snapshot_range_queries_are_deterministic() {
    let snapshot = ProgramSnapshot::try_from_loaded_binary(&fixture(false)).expect("valid");
    assert_eq!(snapshot.functions_at(0x1000).count(), 1);
    assert_eq!(
        snapshot
            .function_containing(0x1008)
            .map(|row| row.name.as_str()),
        Some("first")
    );
    assert_eq!(
        snapshot
            .function_containing(0x1012)
            .map(|row| row.name.as_str()),
        Some("second")
    );
    assert_eq!(snapshot.relocations_at(0x1020).count(), 1);
    assert_eq!(
        snapshot.memory_blocks_overlapping(0x1010, 0x1030).count(),
        1
    );
    assert_eq!(
        snapshot.memory_blocks_overlapping(0x1030, 0x1030).count(),
        0
    );
}

/// A zero-sized label at a function's entry used to win the query *at the
/// entry only*, so `entry` and `entry + 4` of one function disagreed.
#[test]
fn a_zero_sized_alias_does_not_shadow_the_function_it_starts() {
    let function = |name: &str, address: u64, size: u64| FunctionInfo {
        name: name.into(),
        address,
        size,
        ..FunctionInfo::default()
    };
    let binary = LoadedBinaryBuilder::new("alias.bin".into(), DataBuffer::Heap(vec![0; 16]))
        .format("ELF")
        .image_base(0x1000)
        .is_64bit(true)
        // Sorts ahead of `real_body` by name, which is what `function_at` returns.
        .add_functions([
            function("_start", 0x1000, 0),
            function("real_body", 0x1000, 256),
        ])
        .add_sections([SectionInfo {
            name: ".text".into(),
            virtual_address: 0x1000,
            virtual_size: 0x100,
            file_offset: 0,
            file_size: 0x100,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        }])
        .build()
        .expect("fixture should build");
    let snapshot = ProgramSnapshot::try_from_loaded_binary(&binary).expect("valid");
    for address in [0x1000u64, 0x1004, 0x10ff] {
        assert_eq!(
            snapshot
                .function_containing(address)
                .map(|row| row.name.as_str()),
            Some("real_body"),
            "0x{address:x}"
        );
    }
    // Nothing sized covers it, so the label is the only answer there is.
    let lone = LoadedBinaryBuilder::new("lone.bin".into(), DataBuffer::Heap(vec![0; 16]))
        .format("ELF")
        .image_base(0x1000)
        .is_64bit(true)
        .add_functions([function("_label", 0x2000, 0)])
        .build()
        .expect("fixture should build");
    assert_eq!(
        ProgramSnapshot::try_from_loaded_binary(&lone)
            .expect("valid")
            .function_containing(0x2000)
            .map(|row| row.name.as_str()),
        Some("_label")
    );
}

#[test]
fn address_interval_index_preserves_specificity_and_candidate_filtering() {
    let ranges = [(0x1000, 0x1100), (0x1020, 0x1030), (0x2000, 0x2010)];
    let index = AddressIntervalIndex::from_items(&ranges, |range| Some(*range));

    let best = index.find_best(0x1028, |candidate, current| {
        current.is_none_or(|current| {
            (ranges[candidate].1 - ranges[candidate].0) < (ranges[current].1 - ranges[current].0)
        })
    });
    assert_eq!(best, Some(1));
    assert_eq!(
        index.find_best(0x1050, |candidate, _| candidate == 0),
        Some(0)
    );
    assert!(index.any_containing(0x1028, |candidate| candidate == 1));
    assert!(!index.any_containing(0x1800, |_| true));
}

#[test]
fn snapshot_integrity_reports_corrupt_ids_links_and_ranges() {
    let mut snapshot = ProgramSnapshot::try_from_loaded_binary(&fixture(false)).expect("valid");
    snapshot.functions[0].id = FunctionId(9);
    snapshot.functions[0].memory_block = Some(MemoryBlockId(9));
    snapshot.relocations[0].symbol = Some(SymbolId(9));
    snapshot.memory_blocks[0].start = u64::MAX - 1;
    snapshot.memory_blocks[0].size = 8;

    let report = snapshot.integrity_report();
    assert!(!report.is_valid());
    assert!(report.issues.iter().any(|issue| matches!(
        issue,
        SnapshotIntegrityIssue::InvalidTableId {
            table: SnapshotTable::Functions,
            ..
        }
    )));
    assert!(report.issues.iter().any(|issue| matches!(
        issue,
        SnapshotIntegrityIssue::AddressRangeOverflow {
            table: SnapshotTable::MemoryBlocks,
            ..
        }
    )));
    assert!(report.issues.iter().any(|issue| matches!(
        issue,
        SnapshotIntegrityIssue::DanglingReference {
            table: SnapshotTable::Functions,
            target_table: SnapshotTable::MemoryBlocks,
            ..
        }
    )));
    assert!(report.issues.iter().any(|issue| matches!(
        issue,
        SnapshotIntegrityIssue::DanglingReference {
            table: SnapshotTable::Relocations,
            target_table: SnapshotTable::Symbols,
            ..
        }
    )));
}

#[test]
fn non_executable_import_slots_populate_import_functions_and_symbols() {
    let binary = LoadedBinaryBuilder::new("imports.exe".into(), DataBuffer::Heap(vec![0; 16]))
        .format("PE")
        .image_base(0x1000)
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".idata".into(),
            virtual_address: 0x3000,
            virtual_size: 0x100,
            file_offset: 0,
            file_size: 0x100,
            is_executable: false,
            is_readable: true,
            is_writable: true,
        })
        .add_function(FunctionInfo {
            name: "example.dll!imported".into(),
            address: 0x3010,
            is_import: true,
            origin: Some("pe-import-table".into()),
            kind: Some("import".into()),
            external_library: Some("example.dll".into()),
            ..FunctionInfo::default()
        })
        .add_iat_symbol(0x3010, "example.dll!imported".into())
        .build()
        .expect("fixture should build");

    let snapshot = ProgramSnapshot::try_from_loaded_binary(&binary).expect("valid");
    let imported = snapshot
        .function_at(0x3010)
        .expect("IAT import function should be retained in snapshot");
    assert_eq!(imported.kind, FunctionKind::Import);
    assert!(imported.is_import);
    assert_eq!(imported.external_library.as_deref(), Some("example.dll"));
    assert_eq!(imported.provenance.source, FactSource::ImportTable);
    assert!(
        snapshot
            .symbols()
            .iter()
            .any(|symbol| { symbol.address == 0x3010 && symbol.kind == SymbolKind::Import })
    );
}

#[test]
fn typed_loader_code_labels_remain_labels_in_the_snapshot() {
    let binary = LoadedBinaryBuilder::new("labels.exe".into(), DataBuffer::Heap(vec![0; 16]))
        .format("PE")
        .image_base(0x1000)
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".text".into(),
            virtual_address: 0x1000,
            virtual_size: 0x100,
            file_offset: 0,
            file_size: 0x100,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .add_loader_symbols([LoaderSymbolInfo {
            address: 0x1020,
            name: ".l_start".into(),
            kind: LoaderSymbolKind::CodeLabel,
            origin: "pe-coff-symbol-table".into(),
        }])
        .add_global_symbol_sizes([(0x1020, 64)].into())
        .build()
        .expect("fixture should build");

    let snapshot = ProgramSnapshot::try_from_loaded_binary(&binary).expect("valid");
    let label = snapshot
        .symbols()
        .iter()
        .find(|symbol| symbol.address == 0x1020)
        .expect("loader label should reach the canonical symbol table");
    assert_eq!(label.name, ".l_start");
    assert_eq!(label.kind, SymbolKind::Label);
    assert_eq!(label.size, None);
    assert_eq!(label.provenance.source, FactSource::SymbolTable);
}

#[test]
fn export_forwarders_are_exports_in_the_snapshot() {
    let binary = LoadedBinaryBuilder::new("fwd.dll".into(), DataBuffer::Heap(vec![0; 16]))
        .format("PE")
        .image_base(0x1000)
        .is_64bit(true)
        .add_loader_symbols([LoaderSymbolInfo {
            address: 0x1080,
            name: "HeapAlloc".into(),
            kind: LoaderSymbolKind::ExportForwarder,
            origin: "pe-export-table".into(),
        }])
        .build()
        .expect("fixture should build");

    let snapshot = ProgramSnapshot::try_from_loaded_binary(&binary).expect("valid");
    let export = snapshot
        .symbols()
        .iter()
        .find(|symbol| symbol.name == "HeapAlloc")
        .expect("a forwarded export reaches the canonical symbol table");
    assert_eq!(export.kind, SymbolKind::Export);
    assert_eq!(export.address, 0x1080);
    // Not code: no function is made for it.
    assert!(snapshot.functions().iter().all(|f| f.name != "HeapAlloc"));
}

#[test]
fn pe_snapshot_maps_file_headers_before_first_section() {
    let binary = LoadedBinaryBuilder::new("headers.exe".into(), DataBuffer::Heap(vec![0; 16]))
        .format("PE")
        .image_base(0x140000000)
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".text".into(),
            virtual_address: 0x140001000,
            virtual_size: 0x1000,
            file_offset: 0x600,
            file_size: 0x800,
            is_executable: true,
            is_readable: true,
            is_writable: false,
        })
        .build()
        .expect("fixture should build");

    let snapshot = ProgramSnapshot::try_from_loaded_binary(&binary).expect("valid");
    let headers = &snapshot.memory_blocks()[0];
    assert_eq!(headers.name, "Headers");
    assert_eq!(headers.start, 0x140000000);
    assert_eq!(headers.size, 0x600);
    assert_eq!(headers.file_size, 0x600);
    assert_eq!(
        headers.permissions,
        Permissions {
            read: true,
            write: false,
            execute: false,
        }
    );
    assert_eq!(headers.provenance.source, FactSource::Loader);
    assert_eq!(snapshot.memory_blocks()[1].name, ".text");
}

#[test]
fn imported_and_aliased_symbols_retain_correct_version_strings() {
    let mut ver_names = std::collections::HashMap::new();
    ver_names.insert("puts".to_string(), "GLIBC_2.2.5".to_string());
    ver_names.insert("puts@GLIBC_2.2.5".to_string(), "GLIBC_2.2.5".to_string());
    ver_names.insert("alias_v1".to_string(), "VER_1.0".to_string());
    ver_names.insert("alias_v2".to_string(), "VER_2.0".to_string());

    let binary =
        LoadedBinaryBuilder::new("elf_version_test.bin".into(), DataBuffer::Heap(vec![0; 16]))
            .format("ELF")
            .image_base(0x400000)
            .is_64bit(true)
            .add_iat_symbol(0x404018, "puts".into())
            .add_function(FunctionInfo {
                name: "alias_v1".into(),
                address: 0x401000,
                size: 32,
                is_export: true,
                ..FunctionInfo::default()
            })
            .add_function(FunctionInfo {
                name: "alias_v2".into(),
                address: 0x401000,
                size: 32,
                is_export: true,
                ..FunctionInfo::default()
            })
            .add_symbol_version_names(ver_names)
            .build()
            .expect("binary should build");

    let snapshot = ProgramSnapshot::try_from_loaded_binary(&binary).expect("valid");

    // 1. IAT symbol (puts at GOT slot 0x404018) should have version GLIBC_2.2.5
    let puts_sym = snapshot
        .symbols()
        .iter()
        .find(|s| s.name == "puts")
        .expect("puts symbol must exist");
    assert_eq!(puts_sym.kind, SymbolKind::Import);
    assert_eq!(puts_sym.version.as_deref(), Some("GLIBC_2.2.5"));

    // 2. Aliased functions sharing address 0x401000 should retain distinct versions
    let alias1 = snapshot
        .symbols()
        .iter()
        .find(|s| s.name == "alias_v1")
        .expect("alias_v1 must exist");
    assert_eq!(alias1.address, 0x401000);
    assert_eq!(alias1.version.as_deref(), Some("VER_1.0"));

    let alias2 = snapshot
        .symbols()
        .iter()
        .find(|s| s.name == "alias_v2")
        .expect("alias_v2 must exist");
    assert_eq!(alias2.address, 0x401000);
    assert_eq!(alias2.version.as_deref(), Some("VER_2.0"));
}

#[test]
fn snapshot_includes_relocation_symbols_and_links_relocations() {
    let binary = LoadedBinaryBuilder::new("relocs.bin".into(), DataBuffer::Heap(vec![0; 16]))
        .format("ELF")
        .image_base(0x1000)
        .is_64bit(true)
        .add_section(SectionInfo {
            name: ".got".into(),
            virtual_address: 0x2000,
            virtual_size: 0x100,
            file_offset: 0,
            file_size: 0x100,
            is_executable: false,
            is_readable: true,
            is_writable: true,
        })
        .add_relocation_symbols([(0x2010, "external_printf".into())].into())
        .add_relocations([RelocationEntry {
            address: 0x2010,
            r_type: 7,
            size: 8,
            addend: 0,
            symbol_name: Some("external_printf".into()),
            symbol_address: None,
        }])
        .build()
        .expect("fixture should build");

    let snapshot = ProgramSnapshot::try_from_loaded_binary(&binary).expect("valid");
    let sym = snapshot
        .symbols()
        .iter()
        .find(|s| s.name == "external_printf")
        .expect("relocation target symbol must be in snapshot.symbols");
    assert_eq!(sym.address, 0x2010);
    assert_eq!(sym.kind, SymbolKind::RelocationTarget);
    assert_eq!(sym.provenance.source, FactSource::RelocationTable);

    let reloc = &snapshot.relocations()[0];
    assert_eq!(reloc.symbol, Some(sym.id));
    assert_eq!(reloc.symbol_name.as_deref(), Some("external_printf"));
}

#[test]
fn snapshot_integrity_detects_function_overflowing_memory_block() {
    let mut builder = ProgramSnapshot::try_from_loaded_binary(&fixture(false))
        .expect("valid")
        .to_builder();
    let block_end = {
        let block = &builder.memory_blocks[0];
        block.start + block.size
    };
    builder.functions[0].entry = block_end - 10;
    builder.functions[0].size = 50;

    let Err(report) = builder.build() else {
        panic!("overflowing function must be rejected at publication");
    };
    assert!(!report.is_valid());
    assert!(report.issues.iter().any(|issue| matches!(
        issue,
        SnapshotIntegrityIssue::FunctionOutsideMemoryBlock { .. }
    )));
}

#[test]
fn build_functions_and_symbols_preserve_block_containment_import_size_and_primary_symbol_id() {
    let binary = LoadedBinaryBuilder::new("pe_check.exe".into(), DataBuffer::Heap(vec![0; 64]))
        .format("PE")
        .image_base(0x140000000)
        .is_64bit(true)
        .add_sections([
            SectionInfo {
                name: ".text".into(),
                virtual_address: 0x140001000,
                virtual_size: 0x100,
                file_offset: 0x200,
                file_size: 0x100,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            },
            SectionInfo {
                name: ".idata".into(),
                virtual_address: 0x140002000,
                virtual_size: 0x100,
                file_offset: 0x300,
                file_size: 0x100,
                is_executable: false,
                is_readable: true,
                is_writable: true,
            },
        ])
        .add_functions([
            FunctionInfo {
                name: "overflow_fn".into(),
                address: 0x1400010f0,
                size: 0x40,
                origin: Some("static_discovery".into()),
                ..FunctionInfo::default()
            },
            FunctionInfo {
                name: "kernel32.dll!CreateFileW".into(),
                address: 0x140002010,
                size: 8,
                is_import: true,
                origin: Some("pe-import-table".into()),
                ..FunctionInfo::default()
            },
        ])
        .add_iat_symbol(0x140002010, "kernel32.dll!CreateFileW".into())
        .add_relocation_symbols([(0x140002010, "kernel32.dll!CreateFileW".into())].into())
        .add_relocations([RelocationEntry {
            address: 0x140001020,
            r_type: 1,
            size: 8,
            addend: 0,
            symbol_name: Some("kernel32.dll!CreateFileW".into()),
            symbol_address: Some(0x140002010),
        }])
        .build()
        .expect("fixture should build");

    let snapshot =
        ProgramSnapshot::try_from_loaded_binary(&binary).expect("snapshot integrity passes");
    let overflow_fn = snapshot.function_at(0x1400010f0).expect("overflow fn");
    assert_eq!(overflow_fn.memory_block, None);

    let import_sym = snapshot
        .symbols()
        .iter()
        .find(|s| s.address == 0x140002010 && s.kind == SymbolKind::Import)
        .expect("import symbol");
    assert_eq!(import_sym.size, Some(8));
    assert!(
        !snapshot
            .symbols()
            .iter()
            .any(|s| s.address == 0x140002010 && s.kind == SymbolKind::RelocationTarget),
        "existing import symbol should not gain duplicate RelocationTarget"
    );
    assert_eq!(snapshot.relocations()[0].symbol, Some(import_sym.id));
}

fn reference_function_containing<'a>(
    snapshot: &'a ProgramSnapshot,
    address: u64,
) -> Option<&'a FunctionRecord> {
    let sized = snapshot
        .functions()
        .iter()
        .filter(|f| f.size > 0 && f.entry <= address && address < f.entry + f.size)
        .min_by_key(|f| (f.size, f.entry, f.id));
    sized.or_else(|| snapshot.functions().iter().find(|f| f.entry == address))
}

fn reference_memory_block_containing<'a>(
    snapshot: &'a ProgramSnapshot,
    address: u64,
) -> Option<&'a MemoryBlock> {
    snapshot
        .memory_blocks()
        .iter()
        .filter(|b| b.start <= address && address < b.start + b.size)
        .min_by_key(|b| (b.start, b.id))
}

fn assert_queries_match_reference_scan(snapshot: &ProgramSnapshot, probe_addrs: &[u64]) {
    assert!(
        snapshot.integrity_report().is_valid(),
        "snapshot must satisfy integrity contract: {:?}",
        snapshot.integrity_report().issues
    );
    for &addr in probe_addrs {
        assert_eq!(
            snapshot.function_at(addr),
            snapshot.functions().iter().find(|f| f.entry == addr),
            "function_at mismatch at 0x{addr:x}"
        );
        assert_eq!(
            snapshot.functions_at(addr).collect::<Vec<_>>(),
            snapshot
                .functions()
                .iter()
                .filter(|f| f.entry == addr)
                .collect::<Vec<_>>(),
            "functions_at mismatch at 0x{addr:x}"
        );
        assert_eq!(
            snapshot.function_containing(addr),
            reference_function_containing(snapshot, addr),
            "function_containing mismatch at 0x{addr:x}"
        );
        assert_eq!(
            snapshot.memory_block_containing(addr),
            reference_memory_block_containing(snapshot, addr),
            "memory_block_containing mismatch at 0x{addr:x}"
        );
        assert_eq!(
            snapshot.symbols_at(addr).collect::<Vec<_>>(),
            snapshot
                .symbols()
                .iter()
                .filter(|s| s.address == addr)
                .collect::<Vec<_>>(),
            "symbols_at mismatch at 0x{addr:x}"
        );
        assert_eq!(
            snapshot.relocations_at(addr).collect::<Vec<_>>(),
            snapshot
                .relocations()
                .iter()
                .filter(|r| r.address == addr)
                .collect::<Vec<_>>(),
            "relocations_at mismatch at 0x{addr:x}"
        );
    }
}

#[test]
fn stale_derived_index_is_detected_by_integrity_report() {
    let mut fn_corrupt = ProgramSnapshot::try_from_loaded_binary(&fixture(false)).expect("valid");
    // Keep canonical order intact (`first` stays ahead of `second` at 0x1010)
    // while breaking correspondence with the cached `function_intervals` index.
    fn_corrupt.functions[0].entry = 0x1004;
    let report = fn_corrupt.integrity_report();
    assert!(report.issues.iter().any(|issue| matches!(
        issue,
        SnapshotIntegrityIssue::DerivedIndexMismatch {
            table: SnapshotTable::Functions
        }
    )));

    let mut block_corrupt =
        ProgramSnapshot::try_from_loaded_binary(&fixture(false)).expect("valid");
    block_corrupt.memory_blocks[0].size = 0x200;
    let report = block_corrupt.integrity_report();
    assert!(report.issues.iter().any(|issue| matches!(
        issue,
        SnapshotIntegrityIssue::DerivedIndexMismatch {
            table: SnapshotTable::MemoryBlocks
        }
    )));
}

#[test]
fn typed_deltas_and_builder_mutations_stay_query_consistent_with_reference_scan() {
    let probes: Vec<u64> = (0x0ff0..=0x2100).step_by(4).collect();
    let snapshot = ProgramSnapshot::try_from_loaded_binary(&fixture(false)).expect("valid");
    assert_queries_match_reference_scan(&snapshot, &probes);

    // 1. Update function range and move entry past `second` (triggers re-sort + ID remap).
    let updated = snapshot
        .apply_delta(ProgramSnapshotDelta::UpdateFunctionRange {
            id: FunctionId(0),
            entry: 0x1020,
            size: 16,
        })
        .expect("range update should republish validly");
    assert_eq!(updated.functions()[0].name, "second");
    assert_eq!(updated.functions()[0].id, FunctionId(0));
    assert_eq!(updated.functions()[1].name, "first");
    assert_eq!(updated.functions()[1].id, FunctionId(1));
    assert_eq!(updated.function_containing(0x1004), None);
    assert_eq!(
        updated.function_containing(0x1024).map(|f| f.name.as_str()),
        Some("first")
    );
    assert_queries_match_reference_scan(&updated, &probes);

    // 2. Append a new block, function, symbol, and relocation via typed deltas.
    let with_append = updated
        .apply_deltas([
            ProgramSnapshotDelta::AddMemoryBlock(MemoryBlock {
                id: MemoryBlockId(99),
                name: ".extra".into(),
                start: 0x2000,
                size: 0x100,
                virtual_size: 0x100,
                file_offset: 0x400,
                file_size: 0x100,
                permissions: Permissions {
                    read: true,
                    write: false,
                    execute: true,
                },
                provenance: Provenance {
                    source: FactSource::StaticDiscovery,
                    confidence: FactConfidence::Medium,
                    detail: None,
                },
            }),
            ProgramSnapshotDelta::AddFunction(FunctionRecord {
                id: FunctionId(99),
                name: "appended_fn".into(),
                entry: 0x2010,
                size: 32,
                kind: FunctionKind::Discovered,
                is_import: false,
                is_export: false,
                is_thunk: false,
                thunk_target: None,
                memory_block: None,
                external_library: None,
                provenance: Provenance {
                    source: FactSource::StaticDiscovery,
                    confidence: FactConfidence::Medium,
                    detail: None,
                },
            }),
            ProgramSnapshotDelta::AddSymbol(SymbolRecord {
                id: SymbolId(99),
                name: "appended_sym".into(),
                address: 0x2010,
                kind: SymbolKind::Function,
                size: Some(32),
                version: None,
                provenance: Provenance {
                    source: FactSource::StaticDiscovery,
                    confidence: FactConfidence::Medium,
                    detail: None,
                },
            }),
            ProgramSnapshotDelta::AddRelocation(RelocationRecord {
                id: RelocationId(99),
                address: 0x2014,
                relocation_type: 1,
                size: 8,
                addend: 0,
                symbol: None,
                symbol_name: Some("appended_sym".into()),
                provenance: Provenance {
                    source: FactSource::RelocationTable,
                    confidence: FactConfidence::Proven,
                    detail: None,
                },
            }),
        ])
        .expect("appends should publish validly");
    assert_queries_match_reference_scan(&with_append, &probes);

    // 3. Reorder rows manually in builder, canonicalize, and publish.
    let mut reordered_builder = with_append.to_builder();
    reordered_builder.functions.reverse();
    reordered_builder.symbols.reverse();
    reordered_builder.relocations.reverse();
    let recanonical = reordered_builder.canonicalize().build().expect("valid");
    assert_queries_match_reference_scan(&recanonical, &probes);

    // 4. Delete rows via typed deltas and verify queries reflect deletions.
    let deleted = recanonical
        .apply_deltas([
            ProgramSnapshotDelta::RemoveRelocation(RelocationId(1)),
            ProgramSnapshotDelta::RemoveFunction(FunctionId(1)),
        ])
        .expect("deletions should publish validly");
    assert_eq!(deleted.function_containing(0x1024), None);
    assert_eq!(deleted.relocations_at(0x2014).count(), 0);
    assert_queries_match_reference_scan(&deleted, &probes);
}

#[test]
fn invalid_publication_is_rejected_and_surfaces_explicit_partial_status() {
    let valid = ProgramSnapshot::try_from_loaded_binary(&fixture(false)).expect("valid");

    // Unsorted functions without canonicalize fail publication cleanly and expose Partial.
    let mut unsorted = valid.to_builder();
    unsorted.functions.reverse();
    let pub_outcome = unsorted.clone().publish();
    assert!(!pub_outcome.is_valid());
    let SnapshotPublication::Partial(partial) = pub_outcome else {
        panic!("unsorted snapshot must surface Partial publication");
    };
    assert_eq!(partial.functions().len(), 2);
    assert!(
        partial
            .integrity_report()
            .issues
            .iter()
            .any(|issue| matches!(
                issue,
                SnapshotIntegrityIssue::NonCanonicalOrder {
                    table: SnapshotTable::Functions,
                    ..
                }
            ))
    );
    // Partial snapshot can still be repaired cleanly through canonicalize().
    assert!(partial.to_builder().canonicalize().build().is_ok());

    // Removing a referenced block or symbol without updating dependents fails with DanglingReference.
    let err = valid
        .apply_delta(ProgramSnapshotDelta::RemoveMemoryBlock(MemoryBlockId(0)))
        .expect_err("removing referenced block must fail validation");
    assert!(
        err.integrity_report()
            .expect("validation failure")
            .issues
            .iter()
            .any(|issue| matches!(
                issue,
                SnapshotIntegrityIssue::DanglingReference {
                    table: SnapshotTable::Functions,
                    target_table: SnapshotTable::MemoryBlocks,
                    ..
                }
            ))
    );

    let err = valid
        .apply_delta(ProgramSnapshotDelta::RemoveSymbol(
            valid.relocations()[0].symbol.expect("linked symbol"),
        ))
        .expect_err("removing referenced symbol must fail validation");
    assert!(
        err.integrity_report()
            .expect("validation failure")
            .issues
            .iter()
            .any(|issue| matches!(
                issue,
                SnapshotIntegrityIssue::DanglingReference {
                    table: SnapshotTable::Relocations,
                    target_table: SnapshotTable::Symbols,
                    ..
                }
            ))
    );

    // Shrinking a memory block past a function that points to it fails with FunctionOutsideMemoryBlock.
    let err = valid
        .apply_delta(ProgramSnapshotDelta::UpdateMemoryBlockRange {
            id: MemoryBlockId(0),
            start: 0x1000,
            size: 8,
        })
        .expect_err("shrinking block past functions must fail validation");
    assert!(
        err.integrity_report()
            .expect("validation failure")
            .issues
            .iter()
            .any(|issue| matches!(
                issue,
                SnapshotIntegrityIssue::FunctionOutsideMemoryBlock { .. }
            ))
    );

    // Schema mismatch is also rejected.
    let err = valid
        .to_builder()
        .with_schema("bad-schema")
        .build()
        .expect_err("wrong schema must fail");
    assert!(
        err.issues
            .iter()
            .any(|issue| matches!(issue, SnapshotIntegrityIssue::SchemaMismatch { .. }))
    );
}

#[test]
fn serialization_omits_ephemeral_indexes_and_deserialization_rebuilds_and_validates() {
    let mut ver_builder = ProgramSnapshot::try_from_loaded_binary(&fixture(false))
        .expect("valid")
        .to_builder();
    ver_builder
        .apply_delta(ProgramSnapshotDelta::AddFunction(FunctionRecord {
            id: FunctionId(0),
            name: "_alias".into(),
            entry: 0x1000,
            size: 0,
            kind: FunctionKind::Code,
            is_import: false,
            is_export: false,
            is_thunk: false,
            thunk_target: None,
            memory_block: Some(MemoryBlockId(0)),
            external_library: None,
            provenance: Provenance {
                source: FactSource::SymbolTable,
                confidence: FactConfidence::High,
                detail: None,
            },
        }))
        .expect("alias function is staged");
    let original = ver_builder.canonicalize().build().expect("valid");
    let mut value = serde_json::to_value(&original).expect("serialize snapshot");
    let obj = value.as_object().expect("JSON object");
    assert_eq!(obj.len(), 6);
    for key in [
        "schema",
        "binary",
        "memory_blocks",
        "functions",
        "symbols",
        "relocations",
    ] {
        assert!(obj.contains_key(key), "missing key {key}");
    }

    let roundtrip: ProgramSnapshot =
        serde_json::from_value(value.clone()).expect("valid JSON should rebuild indexes");
    assert_eq!(roundtrip, original);
    let probes: Vec<u64> = (0x0ff0..=0x1140).step_by(4).collect();
    assert_queries_match_reference_scan(&roundtrip, &probes);

    // Tampering serialized JSON rows out of order must be rejected on deserialization.
    let funcs = value
        .get_mut("functions")
        .and_then(|v| v.as_array_mut())
        .expect("functions array");
    funcs.swap(0, 2);
    assert!(serde_json::from_value::<ProgramSnapshot>(value.clone()).is_err());

    // Tampering schema in JSON must be rejected.
    value["schema"] = serde_json::json!("evil-schema");
    assert!(serde_json::from_value::<ProgramSnapshot>(value).is_err());
}

#[test]
fn canonicalize_handles_identity_dense_and_duplicate_staging_ids() {
    let mut binary = fixture(false);
    binary.iat_symbols.clear();
    let snap = ProgramSnapshot::try_from_loaded_binary(&binary).expect("fixture snapshot");

    // Identity path: already sorted and dense, preserves valid FKs and resolves dangling to UNRESOLVED_ID.
    let mut builder = snap.to_builder();
    let mut dangling_fn = snap.functions()[0].clone();
    dangling_fn.id = FunctionId(99);
    dangling_fn.entry = 0x1080;
    dangling_fn.size = 8;
    dangling_fn.name = "dangling_fn".into();
    dangling_fn.memory_block = Some(MemoryBlockId(999));
    builder.functions.push(dangling_fn);
    builder.dense_unique_ids[TABLE_FUNCTIONS] = false;
    let canonical = builder.canonicalize();
    assert_eq!(
        canonical.functions()[0].memory_block,
        Some(MemoryBlockId(0))
    );
    assert_eq!(
        canonical
            .functions()
            .iter()
            .find(|f| f.name == "dangling_fn")
            .unwrap()
            .memory_block,
        Some(MemoryBlockId(UNRESOLVED_ID))
    );

    // Dense-unsorted path: unsorted memory blocks and symbols with dense unique IDs 0..N.
    let mut blk0 = snap.memory_blocks()[0].clone();
    blk0.id = MemoryBlockId(0);
    blk0.start = 0x2000;
    let mut blk1 = snap.memory_blocks()[0].clone();
    blk1.id = MemoryBlockId(1);
    blk1.start = 0x1000;

    let mut sym0 = snap.symbols()[0].clone();
    sym0.id = SymbolId(0);
    sym0.address = 0x2020;
    let mut sym1 = snap.symbols()[0].clone();
    sym1.id = SymbolId(1);
    sym1.address = 0x1020;

    let mut fn_row = snap.functions()[0].clone();
    fn_row.id = FunctionId(0);
    fn_row.memory_block = Some(MemoryBlockId(0));

    let mut reloc_row = snap.relocations()[0].clone();
    reloc_row.id = RelocationId(0);
    reloc_row.symbol = Some(SymbolId(0));

    let dense_unsorted = ProgramSnapshotBuilder::from_raw_parts(
        PROGRAM_SNAPSHOT_SCHEMA.to_string(),
        snap.binary().clone(),
        vec![blk0.clone(), blk1.clone()],
        vec![fn_row.clone()],
        vec![sym0.clone(), sym1.clone()],
        vec![reloc_row.clone()],
    );
    let dense_canon = dense_unsorted.canonicalize();
    assert_eq!(dense_canon.memory_blocks()[0].start, 0x1000);
    assert_eq!(dense_canon.memory_blocks()[1].start, 0x2000);
    assert_eq!(
        dense_canon.functions()[0].memory_block,
        Some(MemoryBlockId(1))
    );
    assert_eq!(dense_canon.symbols()[0].address, 0x1020);
    assert_eq!(dense_canon.relocations()[0].symbol, Some(SymbolId(1)));

    // Duplicate staging IDs must remap to UNRESOLVED_ID rather than guessing.
    let mut dup_blk1 = blk1;
    dup_blk1.id = MemoryBlockId(0);
    let dup_builder = ProgramSnapshotBuilder::from_raw_parts(
        PROGRAM_SNAPSHOT_SCHEMA.to_string(),
        snap.binary().clone(),
        vec![blk0, dup_blk1],
        vec![fn_row],
        vec![sym0, sym1],
        vec![reloc_row],
    );
    let dup_canon = dup_builder.canonicalize();
    assert_eq!(
        dup_canon.functions()[0].memory_block,
        Some(MemoryBlockId(UNRESOLVED_ID))
    );
}

#[test]
fn build_symbols_preserves_precedence_and_relocation_lookup() {
    let functions = vec![FunctionInfo {
        name: "imp_fn".into(),
        address: 0x1000,
        size: 16,
        is_import: true,
        origin: Some("import_table".into()),
        kind: Some("import".into()),
        ..FunctionInfo::default()
    }];
    let sections = vec![SectionInfo {
        name: ".text".into(),
        virtual_address: 0x1000,
        virtual_size: 0x200,
        file_offset: 0x200,
        file_size: 0x200,
        is_executable: true,
        is_readable: true,
        is_writable: false,
    }];
    let bin = LoadedBinaryBuilder::new("precedence.bin".into(), DataBuffer::Heap(vec![0; 16]))
        .format("ELF")
        .image_base(0x1000)
        .entry_point(0x1000)
        .is_64bit(true)
        .add_functions(functions)
        .add_sections(sections)
        .add_iat_symbol(0x1000, "imp_fn".into())
        .add_iat_symbol(0x1040, "iat_only".into())
        .add_global_symbol(0x1080, "g_sym".into())
        .add_loader_symbols([fission_loader::loader::LoaderSymbolInfo {
            address: 0x1080,
            name: "g_sym".into(),
            kind: LoaderSymbolKind::Data,
            origin: "symtab".into(),
        }])
        .add_relocation_symbols(std::collections::HashMap::from([
            (0x1080, "g_sym".into()),
            (0x10c0, "reloc_only".into()),
        ]))
        .add_relocations([
            RelocationEntry {
                address: 0x1008,
                r_type: 7,
                size: 8,
                addend: 0,
                symbol_name: Some("reloc_only".into()),
                symbol_address: Some(0x10c0),
            },
            RelocationEntry {
                address: 0x1010,
                r_type: 7,
                size: 8,
                addend: 0,
                symbol_name: Some("g_sym".into()),
                symbol_address: None,
            },
        ])
        .build()
        .expect("binary should build");

    let snap = ProgramSnapshot::try_from_loaded_binary(&bin).expect("snapshot builds");
    // Function+IAT merge preserves function size on imp_fn.
    let imp = snap
        .symbols()
        .iter()
        .find(|s| s.address == 0x1000 && s.name == "imp_fn")
        .unwrap();
    assert_eq!(imp.kind, SymbolKind::Import);
    assert_eq!(imp.size, Some(16));

    // iat_only becomes Import.
    assert!(
        snap.symbols()
            .iter()
            .any(|s| s.address == 0x1040 && s.kind == SymbolKind::Import && s.name == "iat_only")
    );

    // g_sym already present at 0x1080 must NOT emit a duplicate RelocationTarget row.
    assert_eq!(
        snap.symbols()
            .iter()
            .filter(|s| s.address == 0x1080)
            .count(),
        1
    );

    // reloc_only becomes RelocationTarget and both relocations resolve their SymbolId.
    let reloc_sym = snap
        .symbols()
        .iter()
        .find(|s| s.address == 0x10c0 && s.name == "reloc_only")
        .unwrap();
    assert_eq!(reloc_sym.kind, SymbolKind::RelocationTarget);
    let g_sym = snap
        .symbols()
        .iter()
        .find(|s| s.address == 0x1080 && s.name == "g_sym")
        .unwrap();
    assert_eq!(snap.relocations()[0].symbol, Some(reloc_sym.id));
    assert_eq!(snap.relocations()[1].symbol, Some(g_sym.id));
}

#[test]
fn apply_delta_after_remove_and_add_maintains_id_lookup() {
    let snap = ProgramSnapshot::try_from_loaded_binary(&fixture(false)).expect("valid");
    let mut builder = snap.to_builder();
    let sym0_id = builder.symbols()[0].id;
    builder
        .apply_delta(ProgramSnapshotDelta::RemoveSymbol(sym0_id))
        .unwrap();
    let added_id = builder
        .add_symbol(SymbolRecord {
            id: SymbolId(0),
            name: "added_sym".into(),
            address: 0x1090,
            kind: SymbolKind::Data,
            size: Some(4),
            version: None,
            provenance: Provenance {
                source: FactSource::StaticDiscovery,
                confidence: FactConfidence::Low,
                detail: None,
            },
        })
        .unwrap();
    builder
        .apply_delta(ProgramSnapshotDelta::RenameSymbol {
            id: added_id,
            name: "renamed_added_sym".into(),
        })
        .unwrap();
    let published = builder
        .canonicalize()
        .publish()
        .into_result()
        .expect("publishes");
    assert!(
        published
            .symbols()
            .iter()
            .any(|s| s.name == "renamed_added_sym")
    );
}

mod constant_pool {
    use super::*;
    use fission_loader::loader::{PoolConstant, PoolKind, PoolRecord, PoolSpace};

    fn method(space: PoolSpace, token: u32, name: &str) -> PoolRecord {
        PoolRecord {
            space,
            token,
            kind: PoolKind::Method,
            owner: Some("LHello;".into()),
            name: Some(name.into()),
            descriptor: Some("(II)I".into()),
            value: None,
        }
    }

    fn string(token: u32, text: &str) -> PoolRecord {
        PoolRecord {
            space: PoolSpace::DexStrings,
            token,
            kind: PoolKind::String,
            owner: None,
            name: None,
            descriptor: None,
            value: Some(PoolConstant::String(text.into())),
        }
    }

    /// The fixture's loader facts, plus `records` as the loader would hand
    /// them over.
    fn with_pool(records: Vec<PoolRecord>) -> LoadedBinary {
        LoadedBinaryBuilder::new("pool.dex".into(), DataBuffer::Heap(vec![0; 16]))
            .format("DEX")
            .image_base(0x1000)
            .add_functions([FunctionInfo {
                name: "Hello.add".into(),
                address: 0x1000,
                size: 8,
                ..FunctionInfo::default()
            }])
            .add_sections([SectionInfo {
                name: ".code".into(),
                virtual_address: 0x1000,
                virtual_size: 0x100,
                file_offset: 0,
                file_size: 16,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            }])
            .add_pool_records(records)
            .build()
            .expect("fixture should build")
    }

    fn snapshot_of(records: Vec<PoolRecord>) -> ProgramSnapshot {
        ProgramSnapshot::try_from_loaded_binary(&with_pool(records)).expect("valid snapshot")
    }

    #[test]
    fn rows_are_keyed_by_space_and_token_with_loader_provenance() {
        let snapshot = snapshot_of(vec![
            string(30, "sum="),
            method(PoolSpace::DexMethods, 1, "add"),
            method(PoolSpace::DexMethods, 2, "loop"),
        ]);
        let pool = snapshot.constant_pool();
        assert_eq!(pool.len(), 3);
        assert!(
            pool.iter()
                .enumerate()
                .all(|(index, row)| row.id == ConstantPoolId(index as u32))
        );
        // Ordered by (space, token): methods come after strings in `PoolSpace`.
        assert_eq!(
            pool.iter().map(|r| (r.space, r.token)).collect::<Vec<_>>(),
            [
                (PoolSpace::DexStrings, 30),
                (PoolSpace::DexMethods, 1),
                (PoolSpace::DexMethods, 2)
            ]
        );
        let add = snapshot
            .constant_pool_entry(PoolSpace::DexMethods, 1)
            .expect("method@1");
        assert_eq!(add.name.as_deref(), Some("add"));
        assert_eq!(add.provenance.source, FactSource::ConstantPool);
        assert_eq!(add.provenance.confidence, FactConfidence::Proven);
        // The same number in another table is another (absent) entry.
        assert!(
            snapshot
                .constant_pool_entry(PoolSpace::DexFields, 1)
                .is_none()
        );
        assert!(
            snapshot
                .constant_pool_entry(PoolSpace::DexMethods, 3)
                .is_none()
        );
        assert_eq!(
            snapshot
                .constant_pool_entry(PoolSpace::DexStrings, 30)
                .and_then(|r| r.value.clone()),
            Some(PoolConstant::String("sum=".into()))
        );
    }

    #[test]
    fn inventory_counts_the_table_and_the_audit_passes() {
        let snapshot = snapshot_of(vec![string(1, "a"), string(2, "b")]);
        let inventory = snapshot.fact_inventory();
        assert_eq!(inventory.constant_pool, 2);
        assert_eq!(
            inventory.total,
            inventory.memory_blocks
                + inventory.functions
                + inventory.symbols
                + inventory.relocations
                + 2
        );
        assert_eq!(inventory.by_source.get(&FactSource::ConstantPool), Some(&2));
        assert!(snapshot.integrity_report().is_valid());
    }

    #[test]
    fn a_binary_without_a_pool_looks_as_before() {
        let snapshot = ProgramSnapshot::try_from_loaded_binary(&fixture(false)).expect("valid");
        assert!(snapshot.constant_pool().is_empty());
        assert_eq!(snapshot.fact_inventory().constant_pool, 0);
        let json = serde_json::to_value(&snapshot).expect("serialize");
        assert!(json.get("constant_pool").is_none(), "{json}");
    }

    #[test]
    fn the_pool_is_part_of_the_analysis_revision() {
        let one = snapshot_of(vec![string(1, "a")]);
        let same = snapshot_of(vec![string(1, "a")]);
        let other_text = snapshot_of(vec![string(1, "b")]);
        let other_token = snapshot_of(vec![string(2, "a")]);
        let none = snapshot_of(vec![]);
        let revision = |s: &ProgramSnapshot| s.identity().analysis_revision;
        assert_eq!(revision(&one), revision(&same));
        assert_ne!(revision(&one), revision(&other_text));
        assert_ne!(revision(&one), revision(&other_token));
        assert_ne!(revision(&one), revision(&none));
    }

    #[test]
    fn the_pool_survives_serde_and_deltas() {
        let snapshot = snapshot_of(vec![
            string(30, "sum="),
            method(PoolSpace::DexMethods, 1, "add"),
        ]);
        let json = serde_json::to_string(&snapshot).expect("serialize");
        let back: ProgramSnapshot = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, snapshot);
        assert_eq!(back.constant_pool(), snapshot.constant_pool());

        // A snapshot written before the table existed has no such key.
        let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
        value.as_object_mut().unwrap().remove("constant_pool");
        let old: ProgramSnapshot = serde_json::from_value(value).expect("old snapshot loads");
        assert!(old.constant_pool().is_empty());

        // A delta on another table republishes the pool unchanged.
        let renamed = snapshot
            .apply_delta(ProgramSnapshotDelta::RenameFunction {
                id: snapshot.functions()[0].id,
                name: "Hello.plus".into(),
            })
            .expect("delta applies");
        assert_eq!(renamed.constant_pool(), snapshot.constant_pool());
    }

    #[test]
    fn canonicalize_orders_and_numbers_staged_rows() {
        let staged = |id: u32, row: PoolRecord| ConstantPoolRecord {
            id: ConstantPoolId(id),
            space: row.space,
            token: row.token,
            kind: row.kind,
            owner: row.owner,
            name: row.name,
            descriptor: row.descriptor,
            value: row.value,
            provenance: Provenance {
                source: FactSource::ConstantPool,
                confidence: FactConfidence::Proven,
                detail: None,
            },
        };
        let builder = ProgramSnapshot::empty()
            .to_builder()
            .with_constant_pool(vec![
                staged(7, method(PoolSpace::DexMethods, 5, "b")),
                staged(3, method(PoolSpace::DexMethods, 2, "a")),
            ])
            .canonicalize();
        let rows: Vec<_> = builder
            .constant_pool
            .iter()
            .map(|r| (r.id.0, r.token))
            .collect();
        assert_eq!(rows, [(0, 2), (1, 5)]);
    }

    fn staged_rows(rows: &[(u32, PoolSpace, u32)]) -> Vec<ConstantPoolRecord> {
        rows.iter()
            .map(|&(id, space, token)| ConstantPoolRecord {
                id: ConstantPoolId(id),
                space,
                token,
                kind: PoolKind::Method,
                owner: None,
                name: None,
                descriptor: None,
                value: None,
                provenance: Provenance {
                    source: FactSource::ConstantPool,
                    confidence: FactConfidence::Proven,
                    detail: None,
                },
            })
            .collect()
    }

    fn issues_of(rows: Vec<ConstantPoolRecord>) -> Vec<SnapshotIntegrityIssue> {
        let mut builder = ProgramSnapshot::try_from_loaded_binary(&fixture(false))
            .expect("valid")
            .to_builder()
            .with_constant_pool(rows);
        builder.binary.content_hash = "h".into();
        builder.validate_tables().issues
    }

    #[test]
    fn integrity_reports_a_duplicate_key_a_wrong_order_and_a_bad_id() {
        use PoolSpace::{DexMethods, DexStrings};
        assert!(issues_of(staged_rows(&[(0, DexStrings, 1), (1, DexMethods, 1)])).is_empty());

        // The lookup key must be unique: an equal neighbour is a fault.
        assert_eq!(
            issues_of(staged_rows(&[(0, DexMethods, 4), (1, DexMethods, 4)])),
            [SnapshotIntegrityIssue::NonCanonicalOrder {
                table: SnapshotTable::ConstantPool,
                previous_index: 0,
                current_index: 1,
            }]
        );
        assert_eq!(
            issues_of(staged_rows(&[(0, DexMethods, 4), (1, DexStrings, 4)])),
            [SnapshotIntegrityIssue::NonCanonicalOrder {
                table: SnapshotTable::ConstantPool,
                previous_index: 0,
                current_index: 1,
            }]
        );
        assert_eq!(
            issues_of(staged_rows(&[(0, DexStrings, 1), (5, DexStrings, 2)])),
            [SnapshotIntegrityIssue::InvalidTableId {
                table: SnapshotTable::ConstantPool,
                index: 1,
                actual: 5,
            }]
        );
    }
    #[test]
    fn a_partial_snapshot_keeps_the_pool_for_diagnosis() {
        let rows = staged_rows(&[(0, PoolSpace::DexMethods, 4), (1, PoolSpace::DexMethods, 4)]);
        let mut builder = ProgramSnapshot::try_from_loaded_binary(&fixture(false))
            .expect("valid")
            .to_builder()
            .with_constant_pool(rows.clone());
        builder.binary.content_hash = "h".into();
        let SnapshotPublication::Partial(partial) = builder.publish() else {
            panic!("a duplicate pool key must not publish");
        };
        assert_eq!(partial.constant_pool(), rows.as_slice());
        assert_eq!(partial.fact_inventory().constant_pool, 2);
        assert_eq!(partial.to_builder().constant_pool, rows);
    }
}
