//! `.fpk` representation of a parsed FID database.
//!
//! The original FID corpus occupied 254M in Ghidra containers, with B-tree
//! interior nodes, page padding and a record index keyed by database id.
//! `collect_records` walks the tree and discards every interior key on load.
//! `FidbfDatabase` then builds its own index keyed by `full_hash`,
//! which is what lookups actually use. The on-disk structure exists so Ghidra
//! can read and WRITE a database incrementally; Fission only ever reads one
//! whole.
//!
//! So the same content is written here as three sorted record tables, each an
//! `.fpk`. Measured over four representative databases, functions pack 4.9x and
//! relations 2.5x, taking the corpus from 254M to roughly 60M.
//! `scripts/install-resources.sh` installs the FID packs from
//! `fission-systems/fission-data`.
//!
//! Every field of every table is preserved. Dropping the relation table would
//! be a larger saving and would also quietly discard what `force_relation`
//! needs -- a full-hash match that is only valid when a parent or child also
//! matches -- and that flag is set on real functions by the database's own
//! build process.

use super::types::{
    FID_ACCEPT_THRESHOLD, FidRelationContext, FidbfDatabase, FidbfFunction, FidbfLibrary,
    FidbfMatch, FidbfRelation, FidbfRelationType, relation_smash,
};
use crate::fpk::{
    BLOCK_TARGET_BULK, CODEC_ZSTD_COLUMNAR, FpkError, FpkReader, HashEntry, append_hash_index,
    pack_with, pack_with_locators,
};
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

pub const KIND_FID_LIBRARY: u16 = 10;
pub const KIND_FID_FUNCTION: u16 = 11;
pub const KIND_FID_RELATION: u16 = 12;
pub const KIND_FID_DOMAIN_PATH: u16 = 13;

fn esc(text: &str) -> String {
    // `|` separates fields and `\n` separates records; a library or symbol name
    // containing either would otherwise shift every field after it.
    text.replace('\\', "\\\\")
        .replace('|', "\\p")
        .replace('\n', "\\n")
}

fn unesc(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('p') => out.push('|'),
            Some('n') => out.push('\n'),
            Some('\\') => out.push('\\'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

fn relation_code(kind: FidbfRelationType) -> String {
    match kind {
        FidbfRelationType::Call => "c".to_string(),
        FidbfRelationType::Jump => "j".to_string(),
        FidbfRelationType::Inferior => "i".to_string(),
        FidbfRelationType::Superior => "s".to_string(),
        // The raw value is kept so an unknown type round-trips as itself rather
        // than collapsing into a single "unknown".
        FidbfRelationType::Unknown(raw) => format!("u{raw}"),
    }
}

fn relation_kind(code: &str) -> FidbfRelationType {
    match code {
        "c" => FidbfRelationType::Call,
        "j" => FidbfRelationType::Jump,
        "i" => FidbfRelationType::Inferior,
        "s" => FidbfRelationType::Superior,
        other => FidbfRelationType::Unknown(
            other
                .strip_prefix('u')
                .and_then(|v| v.parse().ok())
                .unwrap_or(-1),
        ),
    }
}

/// The `.fpk` images for one database.
pub struct FidFpkImages {
    pub libraries: Vec<u8>,
    pub functions: Vec<u8>,
    pub relations: Vec<u8>,
    /// `domain_path` values, interned. In vs2015_x64 that field averages 177
    /// characters across 80,736 functions -- 14.3M of the record text -- but
    /// takes only 4,275 distinct values totalling 0.76M. Storing an index into
    /// this table instead of the string is what keeps the function table from
    /// being mostly build paths.
    pub domain_paths: Vec<u8>,
}

pub fn encode(db: &FidbfDatabase) -> FidFpkImages {
    // Keys lead every record: `pack` sorts on the text before the first `|`,
    // and zero-padded hex keeps that order numeric.
    let libraries: Vec<String> = db
        .libraries
        .iter()
        .map(|l| {
            format!(
                "{:016x}|{}|{}|{}|{}|{}|{}|{}|{}",
                l.key,
                esc(&l.family_name),
                esc(&l.version),
                esc(&l.variant),
                esc(&l.ghidra_version),
                esc(&l.language_id),
                l.language_version,
                l.language_minor_version,
                esc(&l.compiler_spec_id),
            )
        })
        .collect();

    // Interned in first-seen order; the id is what the function record carries.
    let mut domain_ids: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    let mut domain_list: Vec<&str> = Vec::new();
    for f in &db.functions {
        if !domain_ids.contains_key(f.domain_path.as_str()) {
            domain_ids.insert(f.domain_path.as_str(), domain_list.len());
            domain_list.push(f.domain_path.as_str());
        }
    }
    let domain_paths: Vec<String> = domain_list
        .iter()
        .enumerate()
        .map(|(id, path)| format!("{id:08x}|{}", esc(path)))
        .collect();

    let functions: Vec<String> = db
        .functions
        .iter()
        .map(|f| {
            format!(
                "{:016x}|{}|{:x}|{:x}|{:x}|{:x}|{:x}|{}|{}|{}|{}|{}|{}|{}",
                f.key,
                esc(&f.name),
                f.library_id,
                f.full_hash,
                f.specific_hash,
                f.code_unit_size,
                f.entry_point,
                u8::from(f.has_terminator),
                f.specific_hash_additional_size,
                domain_ids.get(f.domain_path.as_str()).copied().unwrap_or(0),
                f.flags,
                u8::from(f.auto_pass),
                u8::from(f.auto_fail),
                u8::from(f.force_specific) * 2 + u8::from(f.force_relation),
            )
        })
        .collect();

    let relations: Vec<String> = db
        .relations
        .iter()
        .map(|r| {
            format!(
                "{:016x}:{:016x}|{}",
                r.key,
                0,
                relation_code(r.relation_type)
            )
        })
        .collect();

    // Sorted by symbol name (column 1), not by database key. FID is always
    // read whole and indexed by hash afterwards, so the block index is not a
    // lookup path here -- and name order is what lets neighbouring records
    // share prefixes, which is worth more than every other choice combined.
    let bulk = |records: &Vec<String>, kind: u16, sort_field: usize| {
        pack_with(
            records,
            kind,
            CODEC_ZSTD_COLUMNAR,
            sort_field,
            BLOCK_TARGET_BULK,
        )
    };

    // The function table carries a `full_hash -> record` index so a match can
    // be answered without decoding the table. `functions[i]` was built from
    // `db.functions[i]`, so the locator and the hash line up by position.
    let (mut functions_image, locators) = pack_with_locators(
        &functions,
        KIND_FID_FUNCTION,
        CODEC_ZSTD_COLUMNAR,
        1,
        BLOCK_TARGET_BULK,
    );
    let entries: Vec<HashEntry> = db
        .functions
        .iter()
        .zip(&locators)
        .map(|(f, l)| HashEntry {
            key: f.full_hash,
            block: l.block,
            row: l.row,
        })
        .collect();
    append_hash_index(&mut functions_image, entries);

    FidFpkImages {
        libraries: bulk(&libraries, KIND_FID_LIBRARY, 1),
        functions: functions_image,
        relations: bulk(&relations, KIND_FID_RELATION, 0),
        domain_paths: bulk(&domain_paths, KIND_FID_DOMAIN_PATH, 1),
    }
}

/// The file names of one database's tables, in the order
/// `libraries, functions, relations, domain paths`: what
/// `PathConfig::fid_databases_in_dir` finds (`<stem>.fn.fpk`) and
/// [`LazyFidDatabase::open`] reads beside it.
pub fn table_file_names(stem: &str) -> [String; 4] {
    [
        format!("{stem}.lib.fpk"),
        format!("{stem}.fn.fpk"),
        format!("{stem}.rel.fpk"),
        format!("{stem}.dom.fpk"),
    ]
}

/// Encode `db` and write its four tables into `dir` as `<stem>.*.fpk`.
///
/// Each table is written to a temporary name and renamed into place, and the
/// function table -- the one discovery keys on -- last, so a reader never
/// sees a half-written set under the final names.
pub fn write_tables(
    db: &FidbfDatabase,
    dir: &Path,
    stem: &str,
) -> std::io::Result<[std::path::PathBuf; 4]> {
    let images = encode(db);
    let names = table_file_names(stem);
    let order = [
        (&names[0], &images.libraries),
        (&names[2], &images.relations),
        (&names[3], &images.domain_paths),
        (&names[1], &images.functions),
    ];
    for (name, bytes) in order {
        let final_path = dir.join(name);
        let temporary = dir.join(format!(".{name}.tmp"));
        std::fs::write(&temporary, bytes)?;
        std::fs::rename(&temporary, &final_path)?;
    }
    Ok(names.map(|name| dir.join(name)))
}

fn parse_u64_hex(text: &str) -> u64 {
    u64::from_str_radix(text, 16).unwrap_or(0)
}

fn parse_i64_hex(text: &str) -> i64 {
    u64::from_str_radix(text, 16).unwrap_or(0) as i64
}

/// Rebuild a database from the three images written by [`encode`].
pub fn decode(
    source_path: String,
    libraries_fpk: &Path,
    functions_fpk: &Path,
    relations_fpk: &Path,
    domain_paths_fpk: &Path,
) -> Result<FidbfDatabase, FpkError> {
    let mut domains: HashMap<usize, String> = HashMap::new();
    for line in FpkReader::open(domain_paths_fpk)?.read_all()? {
        let Some((id, path)) = line.split_once('|') else {
            continue;
        };
        let Ok(id) = usize::from_str_radix(id, 16) else {
            continue;
        };
        domains.insert(id, unesc(path));
    }

    let mut libraries = Vec::new();
    for line in FpkReader::open(libraries_fpk)?.read_all()? {
        let f: Vec<&str> = line.split('|').collect();
        if f.len() < 9 {
            continue;
        }
        libraries.push(FidbfLibrary {
            key: parse_i64_hex(f[0]),
            family_name: unesc(f[1]),
            version: unesc(f[2]),
            variant: unesc(f[3]),
            ghidra_version: unesc(f[4]),
            language_id: unesc(f[5]),
            language_version: f[6].parse().unwrap_or(0),
            language_minor_version: f[7].parse().unwrap_or(0),
            compiler_spec_id: unesc(f[8]),
        });
    }

    let mut functions = Vec::new();
    for line in FpkReader::open(functions_fpk)?.read_all()? {
        let f: Vec<&str> = line.split('|').collect();
        if f.len() < 14 {
            continue;
        }
        let forced: u8 = f[13].parse().unwrap_or(0);
        functions.push(FidbfFunction {
            key: parse_i64_hex(f[0]),
            name: unesc(f[1]),
            library_id: parse_i64_hex(f[2]),
            full_hash: parse_u64_hex(f[3]),
            specific_hash: parse_u64_hex(f[4]),
            code_unit_size: parse_u64_hex(f[5]) as u32,
            entry_point: parse_u64_hex(f[6]),
            has_terminator: f[7] == "1",
            specific_hash_additional_size: f[8].parse().unwrap_or(0),
            domain_path: f[9]
                .parse::<usize>()
                .ok()
                .and_then(|id| domains.get(&id).cloned())
                .unwrap_or_default(),
            flags: f[10].parse().unwrap_or(0),
            auto_pass: f[11] == "1",
            auto_fail: f[12] == "1",
            force_specific: forced & 2 != 0,
            force_relation: forced & 1 != 0,
        });
    }

    let mut relations = Vec::new();
    for line in FpkReader::open(relations_fpk)?.read_all()? {
        let Some((ids, code)) = line.split_once('|') else {
            continue;
        };
        let Some((function_id, _related_id)) = ids.split_once(':') else {
            continue;
        };
        relations.push(FidbfRelation {
            // Older packed tables wrote the raw smash key in the first field
            // and a placeholder zero in the second.  Keep accepting that
            // shape while treating the first field as the canonical key.
            key: parse_u64_hex(function_id),
            relation_type: relation_kind(code),
        });
    }

    Ok(FidbfDatabase::new(
        source_path,
        libraries,
        functions,
        relations,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The checkout's `utils/` tree, found from this crate rather than from
    /// whoever happens to have cloned it where.
    fn utils_dir() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../utils")
    }

    fn write(dir: &Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }

    /// Every field of every table has to survive, so this compares them all
    /// rather than a summary: a re-encoding that lost `auto_fail` would still
    /// match on counts and hashes.
    #[test]
    ///
    /// The original is the committed pack decoded, not the raw `.fidbf` it was
    /// packed from: that is not committed, and reading it made this test
    /// return before comparing anything in every checkout. Re-encoding what
    /// decoding produced still has to reproduce every field.
    fn a_real_database_round_trips_field_for_field() {
        let Some(dir) = fission_core::test_inputs::installed_fid_dir() else {
            return;
        };
        let stem = "libc-x86.LE.64.default";
        let table = |suffix: &str| dir.join(format!("{stem}.{suffix}.fpk"));
        let original = decode(
            dir.join(format!("{stem}.fidbf")).display().to_string(),
            &table("lib"),
            &table("fn"),
            &table("rel"),
            &table("dom"),
        )
        .expect("decode the committed libc FID pack");
        assert!(
            !original.functions.is_empty() && !original.relations.is_empty(),
            "the libc pack should carry functions and relations"
        );

        let images = encode(&original);
        let dir = std::env::temp_dir().join(format!("fidfpk_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let l = write(&dir, "lib.fpk", &images.libraries);
        let f = write(&dir, "fn.fpk", &images.functions);
        let r = write(&dir, "rel.fpk", &images.relations);
        let d = write(&dir, "dom.fpk", &images.domain_paths);

        let back = decode(original.source_path.clone(), &l, &f, &r, &d).unwrap();
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(back.libraries.len(), original.libraries.len());
        assert_eq!(back.functions.len(), original.functions.len());
        assert_eq!(back.relations.len(), original.relations.len());

        let mut a: Vec<String> = original
            .functions
            .iter()
            .map(|x| format!("{x:?}"))
            .collect();
        let mut b: Vec<String> = back.functions.iter().map(|x| format!("{x:?}")).collect();
        a.sort();
        b.sort();
        assert_eq!(a, b, "function fields differ");

        let mut a: Vec<String> = original
            .libraries
            .iter()
            .map(|x| format!("{x:?}"))
            .collect();
        let mut b: Vec<String> = back.libraries.iter().map(|x| format!("{x:?}")).collect();
        a.sort();
        b.sort();
        assert_eq!(a, b, "library fields differ");

        let mut a: Vec<String> = original
            .relations
            .iter()
            .map(|x| format!("{x:?}"))
            .collect();
        let mut b: Vec<String> = back.relations.iter().map(|x| format!("{x:?}")).collect();
        a.sort();
        b.sort();
        assert_eq!(a, b, "relation fields differ");
    }

    /// The two databases that an empty relation table used to reject.
    #[test]
    #[ignore = "needs raw Ghidra .fidbf databases, which are not committed (only their .fpk packs are); run with --ignored"]
    fn a_database_with_no_relations_parses() {
        for stem in ["gcc-MIPS.BE.32.default", "gcc-avr8.LE.16.extended"] {
            let path = utils_dir().join(format!("signatures/fid/{stem}.fidbf"));
            assert!(path.exists(), "raw database absent: {}", path.display());
            let db = crate::fidbf::parse_fidbf(&path)
                .unwrap_or_else(|e| panic!("{stem} should parse: {e}"));
            assert!(!db.functions.is_empty(), "{stem} has functions");
            assert!(
                db.relations.is_empty(),
                "{stem} is the empty-relations case"
            );
        }
    }

    #[test]
    fn separators_inside_names_survive() {
        // A symbol containing `|` or a newline would otherwise shift every
        // field after it, silently.
        for raw in [
            "plain",
            "has|pipe",
            "has\nnewline",
            "back\\slash",
            "all|of\nthem\\",
        ] {
            assert_eq!(unesc(&esc(raw)), raw, "escaping lost {raw:?}");
        }
    }

    #[test]
    fn packed_relation_smash_is_used_by_lazy_matching() {
        let candidate = FidbfFunction {
            key: 7,
            library_id: 1,
            name: "forced".to_string(),
            full_hash: 0xabc,
            specific_hash: 0xdef,
            code_unit_size: 20,
            entry_point: 0,
            has_terminator: true,
            specific_hash_additional_size: 0,
            domain_path: String::new(),
            flags: 0,
            auto_pass: false,
            auto_fail: false,
            force_specific: false,
            force_relation: true,
        };
        let child_hash = 0x1234_u64;
        let database = FidbfDatabase::new(
            "test".to_string(),
            vec![FidbfLibrary {
                key: 1,
                family_name: "TEST".to_string(),
                version: String::new(),
                variant: String::new(),
                ghidra_version: String::new(),
                language_id: String::new(),
                language_version: 0,
                language_minor_version: 0,
                compiler_spec_id: String::new(),
            }],
            vec![candidate],
            vec![FidbfRelation {
                key: relation_smash(7, child_hash),
                relation_type: FidbfRelationType::Superior,
            }],
        );
        let images = encode(&database);
        let dir = std::env::temp_dir().join(format!("fidfpk_relation_{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create test directory");
        write(&dir, "test.lib.fpk", &images.libraries);
        write(&dir, "test.fn.fpk", &images.functions);
        write(&dir, "test.rel.fpk", &images.relations);
        write(&dir, "test.dom.fpk", &images.domain_paths);

        let lazy = LazyFidDatabase::open(&dir.join("test.fidbf")).expect("open packed FID");
        assert!(lazy.identify_by_hashes(0xabc, 0xdef).is_empty());
        let context = FidRelationContext {
            children: &[(child_hash, 4)],
            parents: &[],
        };
        assert_eq!(
            lazy.identify_by_hashes_with_relations(0xabc, 0xdef, context)
                .len(),
            1
        );
        std::fs::remove_dir_all(&dir).expect("remove test directory");
    }

    #[test]
    fn huge_domain_id_does_not_resize_oom_or_panic() {
        let empty = pack_with(
            &[],
            KIND_FID_LIBRARY,
            CODEC_ZSTD_COLUMNAR,
            1,
            BLOCK_TARGET_BULK,
        );
        let dom = pack_with(
            &["ffffffffffffffff|/src/main.c".to_string()],
            KIND_FID_DOMAIN_PATH,
            CODEC_ZSTD_COLUMNAR,
            1,
            BLOCK_TARGET_BULK,
        );
        let dir = std::env::temp_dir().join(format!("fidfpk_hugedom_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let l = write(&dir, "lib.fpk", &empty);
        let f = write(&dir, "fn.fpk", &empty);
        let r = write(&dir, "rel.fpk", &empty);
        let d = write(&dir, "dom.fpk", &dom);
        let db =
            decode("test".to_string(), &l, &f, &r, &d).expect("sparse domain id decodes cleanly");
        assert!(db.functions.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }
}

// ── Lazy lookup ─────────────────────────────────────────────────────────────

/// A FID database answered from its `.fpk` tables without being built.
///
/// `identify_by_hashes` is the only question either caller asks, and the
/// function table's `full_hash` index answers it directly: a miss touches
/// mapped bytes and nothing else, a hit decodes the one block its candidates
/// live in. Building `FidbfDatabase` to answer the same question costs 65ms of
/// decode, parse and index rebuild, per process, before the first query.
///
/// Library rows are small and are read once, because a match needs its family
/// name. `domain_path` is not read at all: nothing outside the parser uses it.
pub struct LazyFidDatabase {
    candidates: MatchCandidateCache,
    functions: FpkReader,
    libraries: Vec<FidbfLibrary>,
    relations_path: std::path::PathBuf,
    relation_index: OnceLock<LazyRelationIndex>,
    source_path: String,
}

/// Positive immutable archive records, not context-dependent match decisions.
#[derive(Default)]
struct MatchCandidateCache(Mutex<HashMap<u64, Arc<[FidbfFunction]>>>);

impl MatchCandidateCache {
    fn get_or_load(
        &self,
        full_hash: u64,
        load: impl FnOnce() -> Result<Vec<String>, FpkError>,
    ) -> Result<Arc<[FidbfFunction]>, FpkError> {
        if let Ok(cache) = self.0.lock() {
            if let Some(hit) = cache.get(&full_hash) {
                return Ok(Arc::clone(hit));
            }
        }
        // Archive access/parsing never runs under the candidate-map mutex.
        let lines = load()?;
        let decoded: Arc<[FidbfFunction]> = lines
            .iter()
            .filter_map(|line| decode_function_for_match(line))
            .collect::<Vec<_>>()
            .into();
        if decoded.is_empty() {
            return Ok(decoded);
        }
        let chosen = if let Ok(mut cache) = self.0.lock() {
            Arc::clone(
                cache
                    .entry(full_hash)
                    .or_insert_with(|| Arc::clone(&decoded)),
            )
        } else {
            Arc::clone(&decoded)
        };
        // `decoded` (including any losing allocation) drops after the lock.
        Ok(chosen)
    }
}

#[derive(Debug, Default)]
struct LazyRelationIndex {
    inferior: HashSet<u64>,
    superior: HashSet<u64>,
}

/// Result of opening a packed FID database when filtering by language up front.
pub(crate) enum OpenFidOutcome {
    Opened(LazyFidDatabase),
    SkippedLanguage,
    Unavailable,
}

impl LazyFidDatabase {
    /// Open the tables beside `path`, or `None` when they are not all present.
    pub fn open(path: &Path) -> Option<Self> {
        match Self::open_for_language(path, None) {
            OpenFidOutcome::Opened(db) => Some(db),
            OpenFidOutcome::SkippedLanguage | OpenFidOutcome::Unavailable => None,
        }
    }

    /// Open `lib.fpk` first and skip opening/mmapping `fn.fpk` when the library
    /// table has no row for `language_id` (and `fn.fpk` exists, so behavior
    /// matches `open` + `has_language` identically). `rel.fpk` is opened lazily
    /// only if [`Self::relation_index`] is ever queried.
    pub(crate) fn open_for_language(path: &Path, language_id: Option<&str>) -> OpenFidOutcome {
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            return OpenFidOutcome::Unavailable;
        };
        let dir = path.parent().unwrap_or_else(|| Path::new("."));
        let table = |suffix: &str| dir.join(format!("{stem}.{suffix}.fpk"));
        let Ok(libraries_reader) = FpkReader::open(&table("lib")) else {
            return OpenFidOutcome::Unavailable;
        };
        let Ok(lib_lines) = libraries_reader.read_all() else {
            return OpenFidOutcome::Unavailable;
        };
        let mut libraries = Vec::with_capacity(lib_lines.len());
        for line in lib_lines {
            if let Some(library) = decode_library(&line) {
                libraries.push(library);
            }
        }
        let fn_path = table("fn");
        if let Some(id) = language_id {
            let matches = libraries
                .iter()
                .any(|l| l.language_id.is_empty() || l.language_id == id);
            if !matches {
                return if fn_path.is_file() {
                    OpenFidOutcome::SkippedLanguage
                } else {
                    OpenFidOutcome::Unavailable
                };
            }
        }
        let Ok(functions) = FpkReader::open(&fn_path) else {
            return OpenFidOutcome::Unavailable;
        };
        if !functions.has_hash_index() {
            return OpenFidOutcome::Unavailable;
        }
        OpenFidOutcome::Opened(Self {
            candidates: MatchCandidateCache::default(),
            functions,
            libraries,
            relations_path: table("rel"),
            relation_index: OnceLock::new(),
            source_path: path.display().to_string(),
        })
    }

    pub fn source_path(&self) -> &str {
        &self.source_path
    }

    pub fn function_count(&self) -> usize {
        self.functions.record_count() as usize
    }

    pub fn find_candidates_by_full_hash(&self, full_hash: u64) -> Vec<FidbfFunction> {
        let Ok(records) = self
            .candidates
            .get_or_load(full_hash, || self.functions.records_by_key(full_hash))
        else {
            return Vec::new();
        };
        records.to_vec()
    }

    /// Whether the database carries any library row at all.
    ///
    /// `libraries` is read once on open, so an empty vector means the `.lib`
    /// table was empty or unreadable -- a database that resolved but carries
    /// nothing.
    pub fn has_any_library(&self) -> bool {
        !self.libraries.is_empty()
    }

    /// Whether any library here matches `language_id`, the check
    /// `discover_for_load_spec` makes before keeping a database.
    pub fn has_language(&self, language_id: &str) -> bool {
        self.libraries
            .iter()
            .any(|l| l.language_id.is_empty() || l.language_id == language_id)
    }

    fn relation_index(&self) -> &LazyRelationIndex {
        self.relation_index.get_or_init(|| {
            let mut index = LazyRelationIndex::default();
            let Ok(reader) = FpkReader::open(&self.relations_path) else {
                return index;
            };
            let Ok(records) = reader.read_all() else {
                return index;
            };
            for line in records {
                let Some((ids, code)) = line.split_once('|') else {
                    continue;
                };
                let Some((key, _legacy_related_id)) = ids.split_once(':') else {
                    continue;
                };
                let Ok(key) = u64::from_str_radix(key, 16) else {
                    continue;
                };
                match relation_kind(code) {
                    FidbfRelationType::Inferior => {
                        index.inferior.insert(key);
                    }
                    FidbfRelationType::Superior => {
                        index.superior.insert(key);
                    }
                    FidbfRelationType::Call
                    | FidbfRelationType::Jump
                    | FidbfRelationType::Unknown(_) => {}
                }
            }
            index
        })
    }

    fn relation_scores(
        &self,
        function: &FidbfFunction,
        context: FidRelationContext<'_>,
    ) -> (u32, u32) {
        let index = self.relation_index();
        let mut child_hashes = HashSet::new();
        let child_score = context
            .children
            .iter()
            .filter(|(hash, _)| child_hashes.insert(*hash))
            .filter(|(hash, _)| {
                index
                    .superior
                    .contains(&relation_smash(function.key, *hash))
            })
            .map(|(_, code_units)| u32::from(*code_units))
            .sum();

        let parent_score = super::types::scored_parents(context.parents)
            .iter()
            .filter(|(hash, _)| {
                index
                    .inferior
                    .contains(&relation_smash(function.key, *hash))
            })
            .map(|(_, code_units)| u32::from(*code_units))
            .sum();

        (child_score, parent_score)
    }

    /// Same contract as [`FidbfDatabase::has_eligible_candidate`].
    pub fn has_eligible_candidate(&self, full_hash: u64, specific_hash: u64) -> bool {
        let Ok(records) = self
            .candidates
            .get_or_load(full_hash, || self.functions.records_by_key(full_hash))
        else {
            return false;
        };
        records.iter().any(|func| {
            !func.auto_fail && (!func.force_specific || func.specific_hash == specific_hash)
        })
    }

    /// Same contract as [`FidbfDatabase::identify_by_hashes`], including the
    /// auto_fail / auto_pass / force_specific / force_relation rules.
    pub fn identify_by_hashes(&self, full_hash: u64, specific_hash: u64) -> Vec<FidbfMatch> {
        self.identify_by_hashes_with_relations(
            full_hash,
            specific_hash,
            FidRelationContext::default(),
        )
    }

    pub fn identify_by_hashes_with_relations(
        &self,
        full_hash: u64,
        specific_hash: u64,
        context: FidRelationContext<'_>,
    ) -> Vec<FidbfMatch> {
        let Ok(records) = self
            .candidates
            .get_or_load(full_hash, || self.functions.records_by_key(full_hash))
        else {
            return Vec::new();
        };
        let mut results: Vec<FidbfMatch> = records
            .iter()
            .filter(|f| !f.auto_fail)
            .filter(|f| !f.force_specific || f.specific_hash == specific_hash)
            .filter_map(|f| {
                let (child_score, parent_score) = self.relation_scores(f, context);
                if f.force_relation && child_score == 0 {
                    return None;
                }
                let score = (f.code_unit_size as f32
                    + if f.specific_hash == specific_hash {
                        10.0
                    } else {
                        0.0
                    })
                    + child_score as f32
                    + parent_score as f32;
                let score = score.min(100.0);
                if !f.auto_pass && score < FID_ACCEPT_THRESHOLD {
                    return None;
                }
                let family = self
                    .libraries
                    .iter()
                    .find(|l| l.key == f.library_id)
                    .map(|l| l.family_name.clone())
                    .unwrap_or_default();
                Some(FidbfMatch {
                    name: f.name.clone(),
                    library_family: family,
                    score,
                    specific_matched: f.specific_hash == specific_hash,
                })
            })
            .collect();
        results.sort_by(|a, b| b.score.total_cmp(&a.score));
        results
    }
}

fn decode_library(line: &str) -> Option<FidbfLibrary> {
    let f: Vec<&str> = line.split('|').collect();
    if f.len() < 9 {
        return None;
    }
    Some(FidbfLibrary {
        key: parse_i64_hex(f[0]),
        family_name: unesc(f[1]),
        version: unesc(f[2]),
        variant: unesc(f[3]),
        ghidra_version: unesc(f[4]),
        language_id: unesc(f[5]),
        language_version: f[6].parse().unwrap_or(0),
        language_minor_version: f[7].parse().unwrap_or(0),
        compiler_spec_id: unesc(f[8]),
    })
}

/// The fields a match needs. `domain_path` stays an id: resolving it would mean
/// opening another table for something no caller reads.
fn decode_function_for_match(line: &str) -> Option<FidbfFunction> {
    let f: Vec<&str> = line.split('|').collect();
    if f.len() < 14 {
        return None;
    }
    let forced: u8 = f[13].parse().unwrap_or(0);
    Some(FidbfFunction {
        key: parse_i64_hex(f[0]),
        name: unesc(f[1]),
        library_id: parse_i64_hex(f[2]),
        full_hash: parse_u64_hex(f[3]),
        specific_hash: parse_u64_hex(f[4]),
        code_unit_size: parse_u64_hex(f[5]) as u32,
        entry_point: parse_u64_hex(f[6]),
        has_terminator: f[7] == "1",
        specific_hash_additional_size: f[8].parse().unwrap_or(0),
        domain_path: String::new(),
        flags: f[10].parse().unwrap_or(0),
        auto_pass: f[11] == "1",
        auto_fail: f[12] == "1",
        force_specific: forced & 2 != 0,
        force_relation: forced & 1 != 0,
    })
}

#[cfg(test)]
mod candidate_cache_tests;
