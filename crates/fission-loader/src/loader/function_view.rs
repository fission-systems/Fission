use super::{FunctionInfo, LoadedBinary};

fn is_generic_function_name(name: &str) -> bool {
    name.starts_with("FUN_") || name.starts_with("sub_")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanonicalViewCounts {
    pub functions: usize,
    pub imports: usize,
    pub exports: usize,
}

pub fn prefer_function_name(candidate: &str, current: &str) -> bool {
    let candidate_is_sub = candidate.starts_with("sub_");
    let current_is_sub = current.starts_with("sub_");
    if candidate_is_sub != current_is_sub {
        return !candidate_is_sub;
    }
    if is_generic_function_name(candidate) != is_generic_function_name(current) {
        return !is_generic_function_name(candidate);
    }
    candidate.len() > current.len()
}

pub fn function_provenance_rank(func: &FunctionInfo) -> u8 {
    if func.is_import || func.is_thunk_like {
        return 0;
    }
    match func.kind.as_deref() {
        Some("undefined_external" | "import" | "import_thunk") => 0,
        Some("debug_symbol") => 2,
        Some("entry" | "code") => 4,
        _ if func.is_export => 5,
        _ if is_generic_function_name(&func.name) => 1,
        _ => 3,
    }
}

/// Whether `candidate` should answer for an address `current` also claims.
///
/// Several entries can share an address -- an ELF symtab name and a discovered
/// code block, a PE export and its thunk. The canonical views resolve that in
/// [`dedupe_exact_functions`]; the by-address index used to keep whichever was
/// inserted last, so a lookup and a listing named the same address
/// differently. `abort` in an AArch64 binary listed as `abort` and
/// disassembled under a blank name.
pub fn prefers_function_entry(candidate: &FunctionInfo, current: &FunctionInfo) -> bool {
    let candidate_rank = function_provenance_rank(candidate);
    let current_rank = function_provenance_rank(current);
    candidate_rank > current_rank
        || (candidate_rank == current_rank && prefer_function_name(&candidate.name, &current.name))
}

/// Choose a single canonical entry per address from an address-sorted list.
/// This keeps import and synthetic entries when they are the only candidate.
pub fn dedupe_exact_functions<'a>(functions: Vec<&'a FunctionInfo>) -> Vec<&'a FunctionInfo> {
    let mut deduped: Vec<&'a FunctionInfo> = Vec::with_capacity(functions.len());
    for func in functions {
        match deduped.last_mut() {
            Some(current) if current.address == func.address => {
                let candidate_rank = function_provenance_rank(func);
                let current_rank = function_provenance_rank(current);
                if candidate_rank > current_rank
                    || (candidate_rank == current_rank
                        && prefer_function_name(&func.name, &current.name))
                {
                    *current = func;
                }
            }
            _ => deduped.push(func),
        }
    }
    deduped
}

fn should_filter_internal_candidate(
    func: &FunctionInfo,
    covering_end: u64,
    include_executable_thunks: bool,
) -> bool {
    if func.is_import
        || matches!(
            func.kind.as_deref(),
            Some("undefined_external" | "import" | "debug_symbol")
        )
    {
        return true;
    }
    let is_hidden_thunk = (func.is_thunk_like && !func.is_export)
        || matches!(func.kind.as_deref(), Some("import_thunk"));
    if is_hidden_thunk && !include_executable_thunks {
        return true;
    }
    if func.is_export || func.address >= covering_end {
        return false;
    }
    if !is_generic_function_name(&func.name) {
        return false;
    }
    let extent_end = func.address.saturating_add(func.size.max(1));
    extent_end <= covering_end
}

pub fn is_runtime_wrapper_zero_size(func: &FunctionInfo) -> bool {
    func.size == 0 && func.name == "register_frame_ctor"
}

/// Return the canonical user-facing function list shared by CLI and GUI.
///
/// This excludes true imports, undefined externals, import thunks, debug-only
/// symbols, and covered generic internal labels. It does not hide zero-size
/// runtime wrappers; batch decompile seed selection applies that final policy.
fn filtered_functions_sorted(
    binary: &LoadedBinary,
    include_executable_thunks: bool,
) -> Vec<&FunctionInfo> {
    let deduped = dedupe_exact_functions(binary.functions_sorted());
    let mut filtered = Vec::with_capacity(deduped.len());
    let mut covering_end = 0u64;

    for func in deduped {
        if should_filter_internal_candidate(func, covering_end, include_executable_thunks) {
            continue;
        }
        if !func.is_import && func.size > 0 {
            covering_end = covering_end.max(func.address.saturating_add(func.size));
        }
        filtered.push(func);
    }

    filtered
}

pub fn canonical_functions_sorted(binary: &LoadedBinary) -> Vec<&FunctionInfo> {
    filtered_functions_sorted(binary, false)
}

/// Return the complete executable function inventory for analysis tooling.
///
/// Unlike [`canonical_functions_sorted`], this retains validated executable
/// thunks while still excluding import-table entries, undefined externals,
/// debug-only symbols, and covered generic labels.
pub fn discovered_functions_sorted(binary: &LoadedBinary) -> Vec<&FunctionInfo> {
    filtered_functions_sorted(binary, true)
}

pub fn canonical_imports_sorted(binary: &LoadedBinary) -> Vec<&FunctionInfo> {
    binary.imports().collect()
}

pub fn canonical_exports_sorted(binary: &LoadedBinary) -> Vec<&FunctionInfo> {
    binary.exports().collect()
}

/// An export implemented in another module (a PE forwarder).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportForwarder<'a> {
    pub name: &'a str,
    /// Address of the forwarder string in this image.
    pub address: u64,
    /// `OTHERDLL.Function` or `OTHERDLL.#ordinal`, read from that string.
    pub target: String,
}

/// Every forwarded export, by address. They are exports of this image without
/// being functions of it, so [`canonical_exports_sorted`] (functions) leaves
/// them out and export listings add them from here.
pub fn canonical_export_forwarders(binary: &LoadedBinary) -> Vec<ExportForwarder<'_>> {
    /// Longer than any `module.symbol` a linker writes; the string is
    /// NUL-terminated and the read stops there.
    const MAX_FORWARDER: usize = 512;
    binary
        .loader_symbols
        .iter()
        .filter(|symbol| symbol.kind == super::LoaderSymbolKind::ExportForwarder)
        .map(|symbol| {
            // Cut short at the section's end rather than refused there.
            let available = binary
                .view_bytes(symbol.address, MAX_FORWARDER)
                .unwrap_or_default();
            let end = available
                .iter()
                .position(|b| *b == 0)
                .unwrap_or(available.len());
            ExportForwarder {
                name: &symbol.name,
                address: symbol.address,
                target: String::from_utf8_lossy(&available[..end]).into_owned(),
            }
        })
        .collect()
}

pub fn canonical_view_counts(binary: &LoadedBinary) -> CanonicalViewCounts {
    CanonicalViewCounts {
        functions: canonical_functions_sorted(binary).len(),
        imports: canonical_imports_sorted(binary).len(),
        exports: canonical_exports_sorted(binary).len() + canonical_export_forwarders(binary).len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::loader::{DataBuffer, LoadedBinaryBuilder, SectionInfo};

    fn func(
        name: &str,
        address: u64,
        size: u64,
        kind: Option<&str>,
        origin: Option<&str>,
    ) -> FunctionInfo {
        FunctionInfo {
            name: name.to_string(),
            address,
            size,
            is_export: false,
            is_import: false,
            origin: origin.map(str::to_string),
            kind: kind.map(str::to_string),
            source_section: Some(".text".to_string()),
            external_library: None,
            is_thunk_like: false,
            thunk_target: None,
        }
    }

    fn test_binary(functions: Vec<FunctionInfo>) -> LoadedBinary {
        LoadedBinaryBuilder::new("view.bin".to_string(), DataBuffer::Heap(vec![0x90; 0x100]))
            .format("TEST")
            .entry_point(0x1000)
            .image_base(0x1000)
            .is_64bit(true)
            .add_section(SectionInfo {
                name: ".text".to_string(),
                virtual_address: 0x1000,
                virtual_size: 0x100,
                file_offset: 0,
                file_size: 0x100,
                is_executable: true,
                is_readable: true,
                is_writable: false,
            })
            .add_functions(functions)
            .build()
            .expect("test binary builds")
    }

    /// A lookup by address and a listing must name the same function.
    ///
    /// Two entries can claim one address -- an ELF symtab symbol and a
    /// discovered code block. The listing resolves that by provenance and
    /// name; the by-address index used to keep whichever was inserted last, so
    /// `abort` in an AArch64 binary listed as `abort` and disassembled under a
    /// blank name, and every feature built on `function_at` inherited the
    /// disagreement.
    #[test]
    fn a_lookup_by_address_names_what_the_listing_names() {
        let named = func("abort", 0x1000, 0x40, Some("code"), Some("elf-symtab"));
        let discovered = func("", 0x1000, 0x40, Some("code"), Some("scan"));
        // The table sorts by address alone and the sort is stable, so this
        // insertion order leaves the blank entry last -- which is the one the
        // index used to keep.
        let binary = test_binary(vec![named.clone(), discovered]);

        let listed = canonical_functions_sorted(&binary);
        let listed_name = listed
            .iter()
            .find(|f| f.address == 0x1000)
            .map(|f| f.name.as_str())
            .expect("listed");
        let looked_up = binary
            .function_at_exact(0x1000)
            .map(|f| f.name.as_str())
            .expect("looked up");

        assert_eq!(listed_name, "abort");
        assert_eq!(looked_up, listed_name);
    }

    #[test]
    fn canonical_functions_exclude_import_external_thunk_and_debug_only_symbols() {
        let mut import = func(
            "KERNEL32!ExitProcess",
            0x5000,
            0,
            Some("import"),
            Some("pe-import-table"),
        );
        import.is_import = true;
        import.external_library = Some("KERNEL32.dll".to_string());

        let mut undefined_external = func(
            "puts",
            0x6000,
            0,
            Some("undefined_external"),
            Some("elf-dynsym"),
        );
        undefined_external.is_import = true;

        let mut thunk = func(
            "__stubs_printf",
            0x1010,
            6,
            Some("import_thunk"),
            Some("macho-indirect-symbols"),
        );
        thunk.is_thunk_like = true;

        let debug = func(
            "debug_only_label",
            0x1020,
            4,
            Some("debug_symbol"),
            Some("dwarf"),
        );
        let code = func(
            "real_function",
            0x1000,
            16,
            Some("code"),
            Some("elf-symtab"),
        );

        let binary = test_binary(vec![code, import, undefined_external, thunk, debug]);
        let functions = canonical_functions_sorted(&binary);

        assert_eq!(functions.len(), 1);
        assert_eq!(functions[0].name, "real_function");
        assert_eq!(canonical_imports_sorted(&binary).len(), 2);
        assert_eq!(canonical_exports_sorted(&binary).len(), 0);
    }

    #[test]
    fn discovered_functions_include_executable_thunks_but_not_import_entries() {
        let mut import = func(
            "KERNEL32!ExitProcess",
            0x5000,
            0,
            Some("import"),
            Some("pe-import-table"),
        );
        import.is_import = true;

        let mut thunk = func(
            "ExitProcess",
            0x1010,
            6,
            Some("validated_symbol"),
            Some("pe-coff-untyped-executable-symbol"),
        );
        thunk.is_thunk_like = true;

        let binary = test_binary(vec![import, thunk]);

        assert!(canonical_functions_sorted(&binary).is_empty());
        let discovered = discovered_functions_sorted(&binary);
        assert_eq!(discovered.len(), 1);
        assert_eq!(discovered[0].name, "ExitProcess");
    }

    #[test]
    fn canonical_functions_dedupe_same_address_by_provenance() {
        let generic = func("sub_1000", 0x1000, 8, Some("code"), Some("synthetic"));
        let named = func("named_symbol", 0x1000, 8, Some("code"), Some("elf-symtab"));
        let mut exported = func(
            "exported_api",
            0x1000,
            8,
            Some("export"),
            Some("pe-export-table"),
        );
        exported.is_export = true;

        let binary = test_binary(vec![generic, named, exported]);
        let functions = canonical_functions_sorted(&binary);

        assert_eq!(functions.len(), 1);
        assert_eq!(functions[0].name, "exported_api");
        assert!(functions[0].is_export);
    }

    #[test]
    fn canonical_view_counts_match_canonical_views() {
        let code = func(
            "real_function",
            0x1000,
            16,
            Some("code"),
            Some("elf-symtab"),
        );
        let mut import = func(
            "puts",
            0x6000,
            0,
            Some("undefined_external"),
            Some("elf-dynsym"),
        );
        import.is_import = true;
        let mut export = func("api", 0x1020, 8, Some("export"), Some("pe-export-table"));
        export.is_export = true;

        let binary = test_binary(vec![code, import, export]);
        let counts = canonical_view_counts(&binary);

        assert_eq!(counts.functions, canonical_functions_sorted(&binary).len());
        assert_eq!(counts.imports, canonical_imports_sorted(&binary).len());
        assert_eq!(counts.exports, canonical_exports_sorted(&binary).len());
        assert_eq!(
            counts,
            CanonicalViewCounts {
                functions: 2,
                imports: 1,
                exports: 1
            }
        );
    }
}
