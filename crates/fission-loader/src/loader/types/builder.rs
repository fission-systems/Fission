use super::{
    ArchitectureDescriptor, BinaryLoadSpec, FunctionInfo, LoadedBinary, LoadedBinaryBuilder,
    LoadedBinaryInner, LoaderSymbolInfo, PdbDebugInfo, PoolRecord, SectionInfo,
};
use crate::loader::strings::scan_ascii_strings_from_sections;
use crate::prelude::*;
use std::sync::Arc;

impl LoadedBinaryBuilder {
    pub fn new(path: String, data: super::DataBuffer) -> Self {
        let content_digest = fission_util::blake3::hash(data.as_slice());
        let hash = content_digest.to_hex();
        Self {
            path,
            hash,
            content_digest: content_digest.into(),
            data,
            arch_spec: "unknown".to_string(),
            load_spec: None,
            architecture: None,
            entry_point: 0,
            image_base: 0,
            functions: Vec::new(),
            sections: Vec::new(),
            is_64bit: false,
            format: "unknown".to_string(),
            iat_symbols: std::collections::HashMap::new(),
            global_symbols: std::collections::HashMap::new(),
            global_symbol_sizes: std::collections::HashMap::new(),
            loader_symbols: Vec::new(),
            relocation_symbols: std::collections::HashMap::new(),
            pool_records: Vec::new(),
            pdb_debug_info: None,
            relocations: Vec::new(),
            rich_header_records: None,
            symbol_versions: std::collections::HashMap::new(),
            symbol_version_names: std::collections::HashMap::new(),
            inferred_types: Vec::new(),
            cfg_label_leaders: Vec::new(),
            low_bit_mode_starts: Vec::new(),
            mapped_data_ranges: Vec::new(),
        }
    }

    pub fn arch_spec(mut self, arch_spec: impl Into<String>) -> Self {
        let arch_spec = arch_spec.into();
        self.load_spec = Some(BinaryLoadSpec::compatibility_from_language_id(
            self.format.clone(),
            self.image_base,
            arch_spec.clone(),
        ));
        self.arch_spec = arch_spec;
        self
    }

    pub fn load_spec(mut self, load_spec: BinaryLoadSpec) -> Self {
        self.arch_spec = load_spec.pair.language_id.as_str().to_string();
        self.load_spec = Some(load_spec);
        self
    }

    pub fn architecture(mut self, architecture: ArchitectureDescriptor) -> Self {
        self.is_64bit = architecture.bitness == 64;
        self.architecture = Some(architecture);
        self
    }

    pub fn entry_point(mut self, entry_point: u64) -> Self {
        self.entry_point = entry_point;
        self
    }

    pub fn image_base(mut self, image_base: u64) -> Self {
        self.image_base = image_base;
        if let Some(load_spec) = &mut self.load_spec {
            load_spec.image_base = image_base;
        }
        self
    }

    pub fn is_64bit(mut self, is_64bit: bool) -> Self {
        self.is_64bit = is_64bit;
        self
    }

    pub fn format(mut self, format: impl Into<String>) -> Self {
        self.format = format.into();
        if let Some(load_spec) = &mut self.load_spec {
            load_spec.format = self.format.clone();
        }
        self
    }

    pub fn add_function(mut self, function: FunctionInfo) -> Self {
        self.functions.push(function);
        self
    }

    pub fn add_functions(mut self, functions: impl IntoIterator<Item = FunctionInfo>) -> Self {
        self.functions.extend(functions);
        self
    }

    pub fn add_section(mut self, section: SectionInfo) -> Self {
        self.sections.push(section);
        self
    }

    pub fn add_sections(mut self, sections: impl IntoIterator<Item = SectionInfo>) -> Self {
        self.sections.extend(sections);
        self
    }

    pub fn add_iat_symbol(mut self, va: u64, name: String) -> Self {
        self.iat_symbols.insert(va, name);
        self
    }

    pub fn add_iat_symbols(mut self, symbols: std::collections::HashMap<u64, String>) -> Self {
        self.iat_symbols.extend(symbols);
        self
    }

    pub fn add_global_symbol(mut self, va: u64, name: String) -> Self {
        self.global_symbols.insert(va, name);
        self
    }

    pub fn add_global_symbols(mut self, symbols: std::collections::HashMap<u64, String>) -> Self {
        self.global_symbols.extend(symbols);
        self
    }

    pub fn add_global_symbol_sizes(mut self, sizes: std::collections::HashMap<u64, u64>) -> Self {
        self.global_symbol_sizes.extend(sizes);
        self
    }

    pub fn add_loader_symbols(
        mut self,
        symbols: impl IntoIterator<Item = LoaderSymbolInfo>,
    ) -> Self {
        self.loader_symbols.extend(symbols);
        self
    }

    pub fn add_relocation_symbols(
        mut self,
        symbols: std::collections::HashMap<u64, String>,
    ) -> Self {
        self.relocation_symbols.extend(symbols);
        self
    }

    pub fn add_pool_records(mut self, records: impl IntoIterator<Item = PoolRecord>) -> Self {
        self.pool_records.extend(records);
        self
    }

    pub fn pdb_debug_info(mut self, pdb_debug_info: Option<PdbDebugInfo>) -> Self {
        self.pdb_debug_info = pdb_debug_info;
        self
    }

    pub fn add_relocations(
        mut self,
        relocations: impl IntoIterator<Item = super::RelocationEntry>,
    ) -> Self {
        self.relocations.extend(relocations);
        self
    }

    pub fn rich_header_records(mut self, records: Vec<super::RichHeaderRecord>) -> Self {
        self.rich_header_records = Some(records);
        self
    }

    pub fn add_symbol_versions(mut self, versions: std::collections::HashMap<u64, String>) -> Self {
        self.symbol_versions.extend(versions);
        self
    }

    pub fn add_symbol_version_names(
        mut self,
        versions: std::collections::HashMap<String, String>,
    ) -> Self {
        self.symbol_version_names.extend(versions);
        self
    }

    pub fn add_inferred_types(
        mut self,
        types: impl IntoIterator<Item = super::InferredTypeInfo>,
    ) -> Self {
        self.inferred_types.extend(types);
        self
    }

    /// Entries of functions that run in the low-bit alternate code mode (Thumb).
    pub fn low_bit_mode_starts(mut self, starts: impl IntoIterator<Item = u64>) -> Self {
        self.low_bit_mode_starts
            .extend(starts.into_iter().map(|a| a & !1));
        self
    }

    /// `[start, end)` ranges the object file marks as data.
    pub fn mapped_data_ranges(mut self, ranges: impl IntoIterator<Item = (u64, u64)>) -> Self {
        self.mapped_data_ranges.extend(ranges);
        self
    }

    pub fn cfg_label_leaders(mut self, leaders: impl IntoIterator<Item = u64>) -> Self {
        self.cfg_label_leaders.extend(leaders);
        self
    }

    pub fn build(self) -> Result<LoadedBinary> {
        let mut functions = self.functions;
        functions.sort_by_key(|f| f.address);
        let mut sections = self.sections;
        sections.sort_by(|left, right| {
            left.virtual_address
                .cmp(&right.virtual_address)
                // Relocatable objects can have overlapping placeholder
                // addresses. Prefer executable blocks for instruction fetch.
                .then_with(|| right.is_executable.cmp(&left.is_executable))
                .then_with(|| left.file_offset.cmp(&right.file_offset))
                .then_with(|| left.name.cmp(&right.name))
        });

        let mut raw_symbol_names = Vec::new();
        raw_symbol_names.extend(
            functions
                .iter()
                .filter(|function| !function.name.is_empty())
                .map(|function| function.name.as_str()),
        );
        raw_symbol_names.extend(self.iat_symbols.values().map(String::as_str));
        raw_symbol_names.extend(self.global_symbols.values().map(String::as_str));
        raw_symbol_names.extend(
            self.loader_symbols
                .iter()
                .map(|symbol| symbol.name.as_str()),
        );
        raw_symbol_names.extend(self.relocation_symbols.values().map(String::as_str));
        let demangled_names = crate::loader::demangle::demangle_many(&raw_symbol_names);
        let demangled_by_name: std::collections::HashMap<String, String> = raw_symbol_names
            .into_iter()
            .zip(demangled_names)
            .map(|(raw, demangled)| (raw.to_string(), demangled))
            .collect();

        let mut function_addr_index = std::collections::HashMap::new();
        let mut function_name_index = std::collections::HashMap::new();
        // Collected first: choosing between two entries at one address needs
        // to read both, and the loop above holds a mutable borrow.
        let mut entry_order: Vec<(u64, usize)> = Vec::with_capacity(functions.len());
        for (idx, func) in functions.iter_mut().enumerate() {
            if !func.name.is_empty() {
                let demangled = demangled_by_name
                    .get(func.name.as_str())
                    .cloned()
                    .unwrap_or_else(|| func.name.clone());
                if demangled != func.name {
                    func.name = demangled;
                }
                function_name_index.insert(func.name.clone(), idx);
            }
            entry_order.push((func.address, idx));
        }
        for (address, idx) in entry_order {
            match function_addr_index.get(&address) {
                Some(&current)
                    if !crate::loader::function_view::prefers_function_entry(
                        &functions[idx],
                        &functions[current],
                    ) => {}
                _ => {
                    function_addr_index.insert(address, idx);
                }
            }
        }

        let mut iat_symbols = std::collections::HashMap::new();
        for (addr, name) in self.iat_symbols {
            let demangled = demangled_by_name
                .get(name.as_str())
                .cloned()
                .unwrap_or(name);
            iat_symbols.insert(addr, demangled);
        }

        let mut global_symbols = std::collections::HashMap::new();
        for (addr, name) in self.global_symbols {
            let demangled = demangled_by_name
                .get(name.as_str())
                .cloned()
                .unwrap_or(name);
            global_symbols.insert(addr, demangled);
        }

        let mut loader_symbols = self.loader_symbols;
        for symbol in &mut loader_symbols {
            symbol.name = demangled_by_name
                .get(symbol.name.as_str())
                .cloned()
                .unwrap_or_else(|| symbol.name.clone());
        }
        loader_symbols.sort_by(|left, right| {
            left.address
                .cmp(&right.address)
                .then_with(|| left.kind.cmp(&right.kind))
                .then_with(|| left.name.cmp(&right.name))
        });
        loader_symbols.dedup_by(|left, right| {
            left.address == right.address
                && left.kind == right.kind
                && left.name == right.name
                && left.origin == right.origin
        });

        let mut relocation_symbols = std::collections::HashMap::new();
        for (addr, name) in self.relocation_symbols {
            let demangled = demangled_by_name
                .get(name.as_str())
                .cloned()
                .unwrap_or(name);
            relocation_symbols.insert(addr, demangled);
        }

        let mut pool_records = self.pool_records;
        pool_records.sort_by(|a, b| (a.space, a.token).cmp(&(b.space, b.token)));
        pool_records.dedup_by(|a, b| a.space == b.space && a.token == b.token);

        let string_map = scan_ascii_strings_from_sections(self.data.as_slice(), &sections);

        let mut cfg_label_leaders = self.cfg_label_leaders;
        cfg_label_leaders.sort_unstable();
        cfg_label_leaders.dedup();
        let mut low_bit_mode_starts = self.low_bit_mode_starts;
        low_bit_mode_starts.sort_unstable();
        low_bit_mode_starts.dedup();
        let mut mapped_data_ranges = self.mapped_data_ranges;
        mapped_data_ranges.sort_unstable();
        mapped_data_ranges.dedup();

        // The builder hashed these bytes when it took them and nothing has
        // written to them since, so the state fingerprint need not hash the
        // image a second time.
        let data = Arc::new(self.data);
        super::fingerprint::seed_image_digest(&data, self.content_digest);
        let inner = LoadedBinaryInner {
            path: self.path,
            hash: self.hash,
            data,
            arch_spec: self.arch_spec,
            load_spec: self.load_spec,
            architecture: self.architecture,
            entry_point: self.entry_point,
            image_base: self.image_base,
            functions,
            sections,
            is_64bit: self.is_64bit,
            format: self.format,
            iat_symbols,
            global_symbols,
            global_symbol_sizes: self.global_symbol_sizes,
            loader_symbols,
            // Empty unless an analysis database supplies them after load.
            user_signatures: std::collections::HashMap::new(),
            user_comments: std::collections::HashMap::new(),
            user_breakpoints: Vec::new(),
            user_watchpoints: Vec::new(),
            relocation_symbols,
            pool_records,
            function_addr_index,
            function_name_index,
            functions_sorted: true,
            inferred_types: self.inferred_types,
            string_map,
            pdb_debug_info: self.pdb_debug_info,
            relocations: self.relocations,
            rich_header_records: self.rich_header_records,
            symbol_versions: self.symbol_versions,
            symbol_version_names: self.symbol_version_names,
            cfg_label_leaders,
            low_bit_mode_starts,
            mapped_data_ranges,
        };

        Ok(LoadedBinary::from_inner(inner))
    }
}
