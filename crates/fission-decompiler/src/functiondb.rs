//! Runtime consumer for native FunctionDB tables.
//!
//! Discovers `databases/functions/**/*.fpk` from the resolved resource bundle
//! or workspace, opens kind-20 FunctionDB packs, and matches a loaded function's
//! bytes against the stored code/[normalized] SHA-256 fingerprints.

use fission_core::resources::ResourceProvider;
use fission_loader::loader::LoadedBinary;
use fission_signatures::functiondb::{
    FunctionDatabase, FunctionDbRecord, discover_function_databases,
};

/// One FunctionDB match for a function in the loaded binary.
#[derive(Debug, Clone)]
pub struct FunctionDbIdentification {
    pub name: String,
    pub library_family: String,
    pub library_version: String,
    pub object: String,
    pub dataset: String,
    pub source_file: String,
    pub source_line: u32,
    pub binding: String,
    pub normalized_code_sha256: String,
}

impl From<&FunctionDbRecord> for FunctionDbIdentification {
    fn from(record: &FunctionDbRecord) -> Self {
        Self {
            name: record.symbol.clone(),
            library_family: record.library.name.clone(),
            library_version: record.library.version.clone(),
            object: record.object.clone(),
            dataset: record.dataset.clone(),
            source_file: record.source.file.clone(),
            source_line: record.source.line,
            binding: record.binding.clone(),
            normalized_code_sha256: record.normalized_code_sha256.clone(),
        }
    }
}

/// Loaded FunctionDB packs plus any per-file load errors.
pub struct FunctionDbIdentifier {
    databases: Vec<FunctionDatabase>,
    errors: Vec<(String, String)>,
}

impl FunctionDbIdentifier {
    pub fn load() -> Self {
        let paths = ResourceProvider::global()
            .paths()
            .all_function_database_paths();
        let (databases, errors) = discover_function_databases(&paths);
        Self {
            databases,
            errors: errors
                .into_iter()
                .map(|(path, error)| (path.display().to_string(), error.to_string()))
                .collect(),
        }
    }

    pub fn database_count(&self) -> usize {
        self.databases.len()
    }

    pub fn function_count(&self) -> usize {
        self.databases
            .iter()
            .map(FunctionDatabase::function_count)
            .sum()
    }

    pub fn errors(&self) -> &[(String, String)] {
        &self.errors
    }

    pub fn is_empty(&self) -> bool {
        self.databases.is_empty()
    }

    /// Match the function at `address` against every loaded FunctionDB pack.
    pub fn identify(&self, binary: &LoadedBinary, address: u64) -> Vec<FunctionDbIdentification> {
        let Some(&index) = binary.function_addr_index.get(&address) else {
            return Vec::new();
        };
        let function = &binary.functions[index];
        if function.is_import || function.size == 0 {
            return Vec::new();
        }
        let Ok(size) = usize::try_from(function.size) else {
            return Vec::new();
        };
        let Some(bytes) = binary.view_executable_bytes(address, size) else {
            return Vec::new();
        };
        if bytes.len() != size {
            return Vec::new();
        }
        let mut matches = Vec::new();
        for database in &self.databases {
            for record in database.identify_bytes(bytes) {
                let identification = FunctionDbIdentification::from(record);
                if !matches.iter().any(|existing: &FunctionDbIdentification| {
                    existing.dataset == identification.dataset
                        && existing.object == identification.object
                        && existing.name == identification.name
                }) {
                    matches.push(identification);
                }
            }
        }
        matches
    }
}
