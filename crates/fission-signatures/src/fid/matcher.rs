use crate::fidbf::{
    FidRelationContext, FidbfDatabase, FidbfFunction, FidbfMatch, FidbfParseError,
    fpk_store::LazyFidDatabase, parse_fidbf,
};
use fission_core::resources::ResourceProvider;
use std::path::PathBuf;

/// One database, however it was opened.
///
/// `Lazy` answers from the `.fpk` hash index without materialising anything;
/// `Eager` is the parsed `.fidbf`, still used where the packed tables are
/// absent or lack an index.
pub enum FidDatabase {
    /// A packed `.fpk` table answered from its hash index.
    Lazy(LazyFidDatabase),
    /// A parsed `.fidbf` table.
    Eager(Box<FidbfDatabase>),
}

impl FidDatabase {
    /// Return the matches for a full and specific hash.
    pub fn identify_by_hashes(&self, full_hash: u64, specific_hash: u64) -> Vec<FidbfMatch> {
        match self {
            Self::Lazy(db) => db.identify_by_hashes(full_hash, specific_hash),
            Self::Eager(db) => db.identify_by_hashes(full_hash, specific_hash),
        }
    }

    /// Whether any eligible candidate exists for the given hashes.
    pub fn has_eligible_candidate(&self, full_hash: u64, specific_hash: u64) -> bool {
        match self {
            Self::Lazy(db) => db.has_eligible_candidate(full_hash, specific_hash),
            Self::Eager(db) => db.has_eligible_candidate(full_hash, specific_hash),
        }
    }

    /// Return matches for the hashes, using the relation context to disambiguate.
    pub fn identify_by_hashes_with_relations(
        &self,
        full_hash: u64,
        specific_hash: u64,
        context: FidRelationContext<'_>,
    ) -> Vec<FidbfMatch> {
        match self {
            Self::Lazy(db) => {
                db.identify_by_hashes_with_relations(full_hash, specific_hash, context)
            }
            Self::Eager(db) => {
                db.identify_by_hashes_with_relations(full_hash, specific_hash, context)
            }
        }
    }

    pub fn source_path(&self) -> &str {
        match self {
            Self::Lazy(db) => db.source_path(),
            Self::Eager(db) => &db.source_path,
        }
    }

    pub fn function_count(&self) -> usize {
        match self {
            Self::Lazy(db) => db.function_count(),
            Self::Eager(db) => db.functions.len(),
        }
    }

    pub fn find_candidates_by_full_hash(&self, full_hash: u64) -> Vec<FidbfFunction> {
        match self {
            Self::Lazy(db) => db.find_candidates_by_full_hash(full_hash),
            Self::Eager(db) => db
                .find_by_full_hash(full_hash)
                .into_iter()
                .cloned()
                .collect(),
        }
    }
}

impl std::fmt::Debug for FidDatabase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never materialises: formatting one for a log should not decode a table.
        let kind = match self {
            Self::Lazy(_) => "lazy",
            Self::Eager(_) => "eager",
        };
        write!(f, "FidDatabase({kind}, {})", self.source_path())
    }
}

#[derive(Debug, Default)]
pub struct FidDatabaseSet {
    pub databases: Vec<FidDatabase>,
    pub errors: Vec<(PathBuf, FidbfParseError)>,
}

impl FidDatabaseSet {
    pub fn discover_for_load_spec(
        language_id: Option<&str>,
        compiler_id: Option<&str>,
        format: Option<&str>,
        is_64bit: bool,
        processor: Option<&str>,
    ) -> Self {
        let provider = ResourceProvider::global();
        let config = provider.paths();
        // The preferred names first, so a database chosen for this compiler
        // keeps its precedence, then everything else the bundle holds. The
        // language check below is what decides -- a name-based list could only
        // ever reach two of the fifty-seven databases that ship.
        let mut paths = config.get_preferred_fid_paths(is_64bit, format, compiler_id, processor);
        let mut seen: std::collections::HashSet<std::path::PathBuf> =
            paths.iter().cloned().collect();
        for path in config.all_fid_database_paths() {
            if seen.insert(path.clone()) {
                paths.push(path);
            }
        }
        let mut databases = Vec::new();
        let mut errors = Vec::new();
        for path in paths {
            // The packed tables answer `identify_by_hashes` from an index; the
            // `.fidbf` has to be decoded and indexed in full first, 65ms before
            // the first query. Language is checked the same way in both, from
            // library rows, which the lazy form reads once on open.
            match LazyFidDatabase::open_for_language(&path, language_id) {
                crate::fidbf::fpk_store::OpenFidOutcome::Opened(lazy) => {
                    databases.push(FidDatabase::Lazy(lazy));
                    continue;
                }
                crate::fidbf::fpk_store::OpenFidOutcome::SkippedLanguage => continue,
                crate::fidbf::fpk_store::OpenFidOutcome::Unavailable => {}
            }
            match parse_fidbf(&path) {
                Ok(database) => {
                    if let Some(language_id) = language_id {
                        let has_matching_language = database.libraries.iter().any(|library| {
                            library.language_id.is_empty() || library.language_id == language_id
                        });
                        if !has_matching_language {
                            continue;
                        }
                    }
                    databases.push(FidDatabase::Eager(Box::new(database)));
                }
                Err(error) => errors.push((path, error)),
            }
        }
        Self { databases, errors }
    }
}
