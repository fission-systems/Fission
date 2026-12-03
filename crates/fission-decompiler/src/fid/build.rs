//! Build a FID database from the user's own libraries.
//!
//! The databases that ship are Ghidra's: el6/el7-era glibc and 2012-2019
//! MSVC. They name little of a binary linked against anything newer, and no
//! amount of matching work changes that -- the library has to be in the
//! database. This module turns a static library, a relocatable object or an
//! unstripped executable into one.
//!
//! The hashes are computed by [`FidIdentifier::function_facts`], the very
//! decode and hash identification runs, so a record here is the hash a match
//! will look it up by; there is no second hasher to drift.
//!
//! What goes in:
//!
//! * every function a symbol table names -- defined, not an import or a
//!   thunk, with a non-empty name -- that the hasher accepts (too-short
//!   functions and unsupported operand shapes are counted, not recorded);
//! * a relation for every call between two recorded functions: `Superior`
//!   on the caller (`relation_smash(caller, callee_full_hash)`) and `Inferior`
//!   on the callee (`relation_smash(callee, caller_full_hash)`), which is what
//!   [`fission_signatures::fidbf::FidbfDatabase::identify_by_hashes_with_relations`]
//!   scores a candidate's children and parents against.
//!
//! In a relocatable object a call to a function in another member is a
//! relocation against its name, so callees are resolved by name across the
//! whole input set, the way a linker would: a definition in the same object
//! first, then the one global definition of that name. A name defined
//! globally more than once is left unresolved rather than guessed.
//!
//! Two flags are derived from the library itself, with the meaning Ghidra's
//! `building_fid.txt` gives them. A full hash that two *different* names
//! share cannot say which function it is -- a thin wrapper whose only
//! difference is the callee (`printf` and `wscanf` both forward to one
//! internal routine; the call target is masked out of the hash), or ifunc
//! resolvers that differ only in which table they read. Such records are
//! `force_specific` when their specific hash tells the names apart, and
//! `auto_fail` when it does not either, so a match is reported only when the
//! database can stand behind it. Auto-pass and force-relation remain
//! judgements over a curated corpus and are never set.

use super::{FidFunctionFacts, FidIdentifier};
use fission_loader::loader::containers::archive::{ArchiveMemberKind, archive_members};
use fission_loader::loader::{LoadedBinary, LoaderSymbolKind};
use fission_signatures::fidbf::{
    FidbfDatabase, FidbfFunction, FidbfLibrary, FidbfRelation, FidbfRelationType, relation_smash,
};
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Function origins that come from a symbol table, debug information or an
/// export directory: a name somebody gave the function. Discovery-inferred
/// functions, entry points and unwind records carry no such name.
const SYMBOL_ORIGINS: &[&str] = &[
    "elf-symtab",
    "elf-dynsym",
    "coff-symbol-table",
    "pe-coff-symbol-table",
    "pe-export-table",
    "macho-symtab",
    "pdb",
    "dwarf",
];

/// Who the library is, as the database's library record says.
#[derive(Debug, Clone, Default)]
pub struct FidLibraryIdentity {
    /// `family_name`: what a match reports as `library_family`.
    pub family: String,
    pub version: String,
    pub variant: String,
}

/// What became of one input file or archive member.
#[derive(Debug, Clone, Default, Serialize)]
pub struct FidInputReport {
    /// The file, or `archive(member)`.
    pub source: String,
    /// The SLEIGH language the functions were hashed under.
    pub language_id: Option<String>,
    /// Functions a symbol names.
    pub named_functions: usize,
    /// Of those, the ones recorded.
    pub hashed_functions: usize,
    /// Named functions the hasher declined: too short to identify, an operand
    /// shape it does not support, or a decode failure.
    pub not_hashed: usize,
    /// Further names of a recorded function's address -- a second function
    /// entry at the address, or an alias the loader kept. One record per
    /// function; the aliases only resolve calls.
    pub aliases: usize,
    /// Why nothing could be taken from this input, when that is the case.
    pub skipped: Option<String>,
}

/// Totals over a whole build.
#[derive(Debug, Clone, Default, Serialize)]
pub struct FidBuildSummary {
    pub inputs: usize,
    pub inputs_skipped: usize,
    pub named_functions: usize,
    pub functions: usize,
    pub not_hashed: usize,
    pub relations: usize,
    /// Calls to a name no input defines (another library, or the program).
    pub calls_to_undefined_names: usize,
    /// Calls to a name several inputs define globally.
    pub calls_to_ambiguous_names: usize,
    pub libraries: usize,
    /// Records whose full hash another name shares and whose specific hash
    /// tells them apart: matched only with the specific hash.
    pub force_specific: usize,
    /// Records whose full and specific hashes another name shares: never
    /// returned by a match.
    pub auto_fail: usize,
}

#[derive(Debug, Clone)]
enum Callee {
    /// Index into `FidDatabaseBuilder::functions`.
    Resolved(usize),
    /// A relocation's symbol name, resolved across the inputs at the end.
    Named(String),
}

#[derive(Debug, Clone)]
struct PendingFunction {
    record: FidbfFunction,
    /// Every name another object can link against: the function's own when
    /// it is global, and its global aliases.
    exported_names: Vec<String>,
    callees: Vec<Callee>,
}

/// Accumulates functions from any number of inputs into one database.
pub struct FidDatabaseBuilder {
    identity: FidLibraryIdentity,
    /// `(language_id, compiler_spec_id)` -> library key. One library record
    /// per pair, because `discover_for_load_spec` keeps a database by its
    /// library rows' language.
    libraries: BTreeMap<(String, String), i64>,
    functions: Vec<PendingFunction>,
    inputs: Vec<FidInputReport>,
}

impl FidDatabaseBuilder {
    pub fn new(identity: FidLibraryIdentity) -> Self {
        Self {
            identity,
            libraries: BTreeMap::new(),
            functions: Vec::new(),
            inputs: Vec::new(),
        }
    }

    /// The per-input reports so far, in the order the inputs were added.
    pub fn inputs(&self) -> &[FidInputReport] {
        &self.inputs
    }

    /// Add a file's bytes: an `ar` archive contributes each object member,
    /// anything else is loaded as one binary. `label` names it in reports and
    /// in the records' domain path.
    pub fn add_file_bytes(&mut self, bytes: Vec<u8>, label: &str) {
        match archive_members(&bytes) {
            Ok(None) => match LoadedBinary::from_bytes(bytes, label.to_string()) {
                Ok(binary) => self.add_binary(&binary, label),
                Err(error) => self.skip(label, format!("not loadable: {error}")),
            },
            Ok(Some(members)) => {
                for member in members {
                    let source = format!("{label}({})", member.name);
                    match &member.kind {
                        ArchiveMemberKind::Object(_) => {
                            let data = bytes[member.range()].to_vec();
                            match LoadedBinary::from_bytes(data, source.clone()) {
                                Ok(binary) => self.add_binary(&binary, &source),
                                Err(error) => self.skip(&source, format!("not loadable: {error}")),
                            }
                        }
                        // Bookkeeping members hold no code.
                        ArchiveMemberKind::SymbolIndex | ArchiveMemberKind::LongNames => {}
                        ArchiveMemberKind::ShortImport { .. } => {
                            self.skip(&source, "a short import object: no code".to_string())
                        }
                        ArchiveMemberKind::Other(what) => {
                            self.skip(&source, format!("not an object file ({what})"))
                        }
                    }
                }
            }
            Err(error) => self.skip(label, format!("malformed archive: {error}")),
        }
    }

    fn skip(&mut self, source: &str, why: String) {
        self.inputs.push(FidInputReport {
            source: source.to_string(),
            skipped: Some(why),
            ..FidInputReport::default()
        });
    }

    /// Add every symbol-named function of one loaded binary.
    pub fn add_binary(&mut self, binary: &LoadedBinary, source: &str) {
        let mut report = FidInputReport {
            source: source.to_string(),
            ..FidInputReport::default()
        };
        let Some(load_spec) = binary.load_spec() else {
            report.skipped = Some("no load spec: the processor is not known".to_string());
            self.inputs.push(report);
            return;
        };
        let language_id = load_spec.pair.language_id.as_str().to_string();
        report.language_id = Some(language_id.clone());
        let Some(identifier) = FidIdentifier::new(binary, &[]) else {
            report.skipped = Some(format!(
                "FID hashing is not available for {language_id} (no register model or SLEIGH frontend)"
            ));
            self.inputs.push(report);
            return;
        };

        let named: Vec<_> = binary
            .functions
            .iter()
            .filter(|f| {
                !f.is_import
                    && !f.is_thunk_like
                    && !f.name.is_empty()
                    && f.origin
                        .as_deref()
                        .is_some_and(|origin| SYMBOL_ORIGINS.contains(&origin))
            })
            .collect();
        report.named_functions = named.len();

        // Hash everything first: a call is resolved by address against the
        // functions of this same binary, so all of them must be known.
        let mut hashed: Vec<(&fission_loader::loader::FunctionInfo, FidFunctionFacts)> = Vec::new();
        let mut seen_addresses = HashSet::new();
        for function in named {
            if !seen_addresses.insert(function.address) {
                report.aliases += 1;
                continue;
            }
            match identifier.function_facts(function.address) {
                Some(facts) => hashed.push((function, facts)),
                None => report.not_hashed += 1,
            }
        }
        report.hashed_functions = hashed.len();

        let compiler_spec_id = binary
            .get_ghidra_compiler_id()
            .unwrap_or_else(|| "default".to_string());
        let next_library_key = self.libraries.len() as i64 + 1;
        let library_id = *self
            .libraries
            .entry((language_id, compiler_spec_id))
            .or_insert(next_library_key);

        let base = self.functions.len();
        let by_address: HashMap<u64, usize> = hashed
            .iter()
            .enumerate()
            .map(|(i, (function, _))| (function.address, base + i))
            .collect();
        // Code inside a library calls hidden aliases (`__GI_memcpy`), not the
        // name the function's own entry carries, so every name of a recorded
        // function's address resolves to it.
        let mut aliases: HashMap<u64, Vec<(&str, bool)>> = HashMap::new();
        for symbol in &binary.loader_symbols {
            if let LoaderSymbolKind::FunctionAlias { exported } = symbol.kind {
                if by_address.contains_key(&symbol.address) {
                    aliases
                        .entry(symbol.address)
                        .or_default()
                        .push((symbol.name.as_str(), exported));
                }
            }
        }
        report.aliases += aliases.values().map(Vec::len).sum::<usize>();
        let mut by_name: HashMap<&str, usize> = HashMap::new();
        for (i, (function, _)) in hashed.iter().enumerate() {
            by_name.entry(function.name.as_str()).or_insert(base + i);
        }
        for (address, names) in &aliases {
            for (name, _) in names {
                by_name.entry(name).or_insert(by_address[address]);
            }
        }

        for (function, facts) in &hashed {
            let callees = facts
                .calls
                .iter()
                .filter_map(|call| {
                    // A relocation inside the instruction names what it calls;
                    // its bytes may still point at the next instruction.
                    let relocated = (call.address..call.address.saturating_add(call.length))
                        .find_map(|site| binary.relocation_symbols.get(&site))
                        .filter(|name| !name.is_empty() && !name.starts_with('.'));
                    if let Some(name) = relocated {
                        return Some(match by_name.get(name.as_str()) {
                            Some(&index) => Callee::Resolved(index),
                            None => Callee::Named(name.clone()),
                        });
                    }
                    call.target
                        .and_then(|target| by_address.get(&target))
                        .map(|&index| Callee::Resolved(index))
                })
                .collect();
            self.functions.push(PendingFunction {
                record: FidbfFunction {
                    // Assigned in `finish`, once the order is final.
                    key: 0,
                    library_id,
                    name: function.name.clone(),
                    full_hash: facts.full_hash,
                    specific_hash: facts.specific_hash,
                    code_unit_size: u32::from(facts.code_unit_count),
                    entry_point: function.address,
                    has_terminator: true,
                    specific_hash_additional_size: facts.specific_additional_size,
                    domain_path: source.to_string(),
                    flags: 0,
                    auto_pass: false,
                    auto_fail: false,
                    force_specific: false,
                    force_relation: false,
                },
                exported_names: function
                    .is_export
                    .then(|| function.name.clone())
                    .into_iter()
                    .chain(
                        aliases
                            .get(&function.address)
                            .into_iter()
                            .flatten()
                            .filter(|(_, exported)| *exported)
                            .map(|(name, _)| name.to_string()),
                    )
                    .collect(),
                callees,
            });
        }
        self.inputs.push(report);
    }

    /// Resolve calls by name, assign keys and produce the database.
    pub fn finish(self, source_path: String) -> (FidbfDatabase, FidBuildSummary) {
        let Self {
            identity,
            libraries,
            mut functions,
            inputs,
        } = self;

        // Keys are positional and start at 1: deterministic for the same
        // inputs, and unique within the database, which is all a relation
        // smash needs.
        for (index, function) in functions.iter_mut().enumerate() {
            function.record.key = index as i64 + 1;
        }

        let (force_specific, auto_fail) = mark_collisions(&mut functions);

        let mut global_definitions: HashMap<&str, Vec<usize>> = HashMap::new();
        for (index, function) in functions.iter().enumerate() {
            for name in &function.exported_names {
                global_definitions
                    .entry(name.as_str())
                    .or_default()
                    .push(index);
            }
        }

        let mut summary = FidBuildSummary {
            inputs: inputs.len(),
            inputs_skipped: inputs.iter().filter(|i| i.skipped.is_some()).count(),
            named_functions: inputs.iter().map(|i| i.named_functions).sum(),
            not_hashed: inputs.iter().map(|i| i.not_hashed).sum(),
            functions: functions.len(),
            libraries: libraries.len(),
            force_specific,
            auto_fail,
            ..FidBuildSummary::default()
        };

        let mut relation_keys: HashSet<(u64, bool)> = HashSet::new();
        let mut relations = Vec::new();
        let mut add = |key: u64, superior: bool| {
            if relation_keys.insert((key, superior)) {
                relations.push(FidbfRelation {
                    key,
                    relation_type: if superior {
                        FidbfRelationType::Superior
                    } else {
                        FidbfRelationType::Inferior
                    },
                });
            }
        };
        for caller in &functions {
            for callee in &caller.callees {
                let callee = match callee {
                    Callee::Resolved(index) => *index,
                    Callee::Named(name) => match global_definitions.get(name.as_str()) {
                        Some(candidates) if candidates.len() == 1 => candidates[0],
                        Some(_) => {
                            summary.calls_to_ambiguous_names += 1;
                            continue;
                        }
                        None => {
                            summary.calls_to_undefined_names += 1;
                            continue;
                        }
                    },
                };
                let callee = &functions[callee].record;
                add(relation_smash(caller.record.key, callee.full_hash), true);
                add(relation_smash(callee.key, caller.record.full_hash), false);
            }
        }
        summary.relations = relations.len();

        let library_rows = libraries
            .into_iter()
            .map(|((language_id, compiler_spec_id), key)| FidbfLibrary {
                key,
                family_name: identity.family.clone(),
                version: identity.version.clone(),
                variant: identity.variant.clone(),
                ghidra_version: format!("fission {}", env!("CARGO_PKG_VERSION")),
                language_id,
                language_version: 0,
                language_minor_version: 0,
                compiler_spec_id,
            })
            .collect();
        let records = functions.into_iter().map(|f| f.record).collect();
        (
            FidbfDatabase::new(source_path, library_rows, records, relations),
            summary,
        )
    }
}

/// Flag the records a full hash cannot attribute to one name; returns how
/// many became `force_specific` and how many `auto_fail`.
fn mark_collisions(functions: &mut [PendingFunction]) -> (usize, usize) {
    let mut by_full: HashMap<u64, Vec<usize>> = HashMap::new();
    for (index, function) in functions.iter().enumerate() {
        by_full
            .entry(function.record.full_hash)
            .or_default()
            .push(index);
    }
    let (mut force_specific, mut auto_fail) = (0, 0);
    for members in by_full.values() {
        let names: HashSet<&str> = members
            .iter()
            .map(|&i| functions[i].record.name.as_str())
            .collect();
        if names.len() < 2 {
            continue;
        }
        let mut names_by_specific: HashMap<u64, HashSet<&str>> = HashMap::new();
        for &i in members {
            names_by_specific
                .entry(functions[i].record.specific_hash)
                .or_default()
                .insert(functions[i].record.name.as_str());
        }
        let ambiguous_specific: HashSet<u64> = names_by_specific
            .into_iter()
            .filter(|(_, names)| names.len() > 1)
            .map(|(specific, _)| specific)
            .collect();
        for &i in members {
            let record = &mut functions[i].record;
            if ambiguous_specific.contains(&record.specific_hash) {
                record.auto_fail = true;
                auto_fail += 1;
            } else {
                record.force_specific = true;
                force_specific += 1;
            }
        }
    }
    (force_specific, auto_fail)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fission_signatures::fid::FidDatabase;
    use fission_signatures::fidbf::fpk_store::{LazyFidDatabase, write_tables};
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    fn testdata(name: &str) -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("testdata")
            .join(name)
    }

    const LIBRARY_FUNCTIONS: [&str; 4] = [
        "fid_checksum",
        "fid_count_char",
        "fid_reverse",
        "fid_checksum_string",
    ];

    /// `build_fid_fixtures.sh`: the library's two members are relocatable
    /// objects, the program links them and is stripped, so only a database
    /// built from the archive can name the library code in it.
    #[test]
    fn a_database_built_from_an_archive_names_the_code_linked_from_it() {
        let mut builder = FidDatabaseBuilder::new(FidLibraryIdentity {
            family: "fidtest".to_string(),
            version: "1".to_string(),
            variant: String::new(),
        });
        let archive = std::fs::read(testdata("fid_library.a")).expect("read fixture archive");
        builder.add_file_bytes(archive, "fid_library.a");
        let reports = builder.inputs().to_vec();
        assert_eq!(
            reports.len(),
            2,
            "one report per object member: {reports:?}"
        );
        assert!(reports.iter().all(|r| r.skipped.is_none()), "{reports:?}");
        // `__fid_count_char_internal`, the hidden alias the other member calls.
        assert_eq!(reports.iter().map(|r| r.aliases).sum::<usize>(), 1);

        let (database, summary) = builder.finish("fid_library.fidbf".to_string());
        let recorded: BTreeSet<&str> = database.functions.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(recorded, LIBRARY_FUNCTIONS.into_iter().collect());
        assert_eq!(database.libraries.len(), 1);
        assert_eq!(database.libraries[0].language_id, "x86:LE:64:default");
        // `fid_checksum_string` calls into the other member by name, once
        // through a hidden alias: both calls resolve, each giving a superior
        // and an inferior relation.
        assert_eq!(summary.calls_to_undefined_names, 0, "{summary:?}");
        assert_eq!(summary.relations, 4, "{summary:?}");
        let caller = database
            .functions
            .iter()
            .find(|f| f.name == "fid_checksum_string")
            .unwrap();
        let callee = database
            .functions
            .iter()
            .find(|f| f.name == "fid_checksum")
            .unwrap();
        assert!(database.relations.iter().any(|r| {
            r.relation_type == FidbfRelationType::Superior
                && r.key == relation_smash(caller.key, callee.full_hash)
        }));

        // Through the pack writer and the reader `--signature-path` uses.
        let dir = std::env::temp_dir().join(format!("fission-fid-build-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        write_tables(&database, &dir, "fid_library").expect("write tables");
        let lazy = LazyFidDatabase::open(&dir.join("fid_library.fidbf"));
        std::fs::remove_dir_all(&dir).ok();
        let databases = vec![FidDatabase::Lazy(lazy.expect("written tables open"))];

        let mut program = LoadedBinary::from_file(testdata("fid_program_stripped.elf"))
            .expect("load fixture program");
        // Stripped: the functions are the ones discovery finds, as `identify` sees them.
        fission_static::analysis::discover_functions_with_runtime(&mut program);
        let identifier = FidIdentifier::new(&program, &databases).expect("identifier");
        let mut named = BTreeSet::new();
        let mut unnamed = Vec::new();
        for function in program.functions.iter().filter(|f| !f.is_import) {
            match identifier.identify(function.address) {
                Some(found) => {
                    assert_eq!(found.library_family, "fidtest");
                    assert!(
                        named.insert(found.name.clone()),
                        "{} named twice",
                        found.name
                    );
                }
                None => unnamed.push(function.address),
            }
        }
        assert_eq!(
            named,
            LIBRARY_FUNCTIONS.into_iter().map(str::to_string).collect(),
            "unnamed: {unnamed:x?}"
        );
        // `program_only` and `_start` are not in the library.
        assert_eq!(unnamed.len(), 2, "unnamed: {unnamed:x?}");
    }

    fn pending(name: &str, full_hash: u64, specific_hash: u64) -> PendingFunction {
        PendingFunction {
            record: FidbfFunction {
                key: 0,
                library_id: 1,
                name: name.to_string(),
                full_hash,
                specific_hash,
                code_unit_size: 20,
                entry_point: 0,
                has_terminator: true,
                specific_hash_additional_size: 0,
                domain_path: String::new(),
                flags: 0,
                auto_pass: false,
                auto_fail: false,
                force_specific: false,
                force_relation: false,
            },
            exported_names: vec![name.to_string()],
            callees: Vec::new(),
        }
    }

    /// A full hash two names share is no identification on its own: the
    /// specific hash decides when it differs, and nothing does when it
    /// does not. The same name twice is not a collision.
    #[test]
    fn a_full_hash_shared_by_two_names_is_not_an_identification() {
        let mut functions = vec![
            pending("same_name", 1, 10),
            pending("same_name", 1, 11),
            pending("printf", 2, 20),
            pending("wscanf", 2, 20),
            pending("strlen_ifunc", 3, 30),
            pending("strchr_ifunc", 3, 31),
            pending("alone", 4, 40),
        ];
        assert_eq!(mark_collisions(&mut functions), (2, 2));
        let flags = |name: &str| {
            functions
                .iter()
                .filter(|f| f.record.name == name)
                .map(|f| (f.record.force_specific, f.record.auto_fail))
                .collect::<Vec<_>>()
        };
        assert_eq!(flags("same_name"), [(false, false), (false, false)]);
        assert_eq!(flags("printf"), [(false, true)]);
        assert_eq!(flags("wscanf"), [(false, true)]);
        assert_eq!(flags("strlen_ifunc"), [(true, false)]);
        assert_eq!(flags("strchr_ifunc"), [(true, false)]);
        assert_eq!(flags("alone"), [(false, false)]);
    }

    #[test]
    fn an_input_that_holds_no_object_is_reported_not_dropped() {
        let mut builder = FidDatabaseBuilder::new(FidLibraryIdentity::default());
        builder.add_file_bytes(b"not a binary at all".to_vec(), "junk.bin");
        let reports = builder.inputs();
        assert_eq!(reports.len(), 1);
        assert!(reports[0].skipped.is_some(), "{reports:?}");
        let (database, summary) = builder.finish("empty.fidbf".to_string());
        assert!(database.functions.is_empty());
        assert_eq!(summary.inputs_skipped, 1);
    }
}
