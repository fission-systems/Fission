//! API type signatures loaded from the resolved signatures corpus (`ResourceProvider`).

use fission_core::resources::ResourceProvider;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fs;
use std::hash::{BuildHasherDefault, Hasher};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock, RwLock};
use thiserror::Error;

/// Fast non-cryptographic 64-bit FNV-1a hasher for internal lookup tables
/// (avoids per-lookup SipHash overhead without external crate dependencies).
#[derive(Default)]
pub(crate) struct FnvHasher(u64);

impl Hasher for FnvHasher {
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut hash = if self.0 == 0 {
            0xcbf2_9ce4_8422_2325
        } else {
            self.0
        };
        for &b in bytes {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        self.0 = hash;
    }
}

type FastHashMap<K, V> = HashMap<K, V, BuildHasherDefault<FnvHasher>>;

/// Error type for failures while loading API signature data.
#[derive(Debug, Error)]
pub enum ApiTypeError {
    /// No API signature file was found.
    #[error("api signature file was not found")]
    NotFound,
    /// An API signature file could not be read.
    #[error("failed to read api signature file {path}: {source}")]
    Read {
        /// Path of the file that could not be read.
        path: PathBuf,
        /// Underlying I/O error.
        source: std::io::Error,
    },
    /// An API signature could not be parsed.
    #[error("invalid api signature at {path}:{line}: {reason}")]
    Parse {
        /// Path of the file being parsed.
        path: PathBuf,
        /// Line number of the invalid signature.
        line: usize,
        /// Description of the parse failure.
        reason: String,
    },
}

/// Parameter type information with optional enum group for context-aware constant resolution.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ParamInfo {
    /// Parameter name.
    pub name: String,
    /// Parameter type name.
    pub type_name: String,
    /// Optional enum group used for constant resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enum_group: Option<String>,
}

/// Whether a signature type string names a type, or is the extractor's
/// placeholder for "nothing was recovered".
///
/// The GDT extractor resolves a type ID only when it lands in the built-in
/// table, so an unresolved typedef, composite or pointer is written `int`. That
/// makes `int` ambiguous in this data: it is either a recovered `int` or a lost
/// `FILE *`. Treating it as absent costs nothing for the former, because `int`
/// is where inference lands anyway.
pub fn type_name_is_informative(type_name: &str) -> bool {
    !matches!(type_name.trim(), "" | "int" | "long" | "void")
}

/// Whether a parameter declared with `type_name` and passed by value fits
/// one `slot_size`-byte stack slot, judged by the name alone.
///
/// `Some(false)` for a name known to be wider: a 64-bit integer or `double`
/// on a 32-bit target, `long double`, a Windows by-value aggregate (`RECT`,
/// `GUID`, `LARGE_INTEGER`), or anything spelled `struct`/`union`/`class`.
/// `Some(true)` for pointers, arrays (which decay), functions and the C
/// scalar types that fit. `None` for any other name -- a typedef, or a
/// debug-info aggregate named by its bare tag -- whose size the name does not
/// give. A caller with a typed size should use that instead.
pub fn by_value_type_stack_fit(type_name: &str, slot_size: u32) -> Option<bool> {
    let name = type_name.trim();
    if name.is_empty() {
        return None;
    }
    if name.contains(['*', '&', '[', '(']) {
        return Some(true);
    }
    let words = name
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .filter(|word| !matches!(word.as_str(), "const" | "volatile" | "restrict"))
        .collect::<Vec<_>>();
    if matches!(
        words.first().map(String::as_str),
        Some("struct" | "union" | "class")
    ) {
        return Some(false);
    }
    let size: u32 = match words.join(" ").as_str() {
        "char" | "signed char" | "unsigned char" | "_bool" | "bool" | "int8_t" | "uint8_t" => 1,
        "short" | "short int" | "signed short" | "unsigned short" | "short unsigned int"
        | "short signed int" | "unsigned short int" | "wchar_t" | "char16_t" | "int16_t"
        | "uint16_t" => 2,
        "int" | "signed int" | "signed" | "unsigned" | "unsigned int" | "float" | "char32_t"
        | "int32_t" | "uint32_t" => 4,
        "long double" => 12,
        "double"
        | "long long"
        | "long long int"
        | "long long unsigned int"
        | "long long signed int"
        | "unsigned long long"
        | "unsigned long long int"
        | "signed long long"
        | "__int64"
        | "unsigned __int64"
        | "int64"
        | "uint64"
        | "int64_t"
        | "uint64_t"
        | "__u64"
        | "__s64"
        | "u64"
        | "s64"
        | "intmax_t"
        | "uintmax_t"
        | "longlong"
        | "ulonglong"
        | "dword64"
        | "dwordlong"
        | "qword"
        | "ulong64"
        | "long64"
        | "large_integer"
        | "ularge_integer"
        | "filetime"
        | "point"
        | "pointl"
        | "size"
        | "sizel"
        | "luid"
        | "cy"
        | "currency"
        | "date"
        | "__m64"
        | "off64_t"
        | "loff_t" => 8,
        "rect" | "rectl" | "guid" | "iid" | "clsid" | "variant" | "decimal" | "__m128" => 16,
        _ => return None,
    };
    Some(size <= slot_size)
}

/// Whether a by-value parameter of `type_name` is known, by its name, to take
/// more than one `slot_size`-byte stack slot ([`by_value_type_stack_fit`] says
/// `Some(false)`). An unrecognised name is not counted: in the bundled
/// signature data a name alone does not prove width, and the extractor
/// writes an unresolved type as `int` anyway (see [`type_name_is_informative`]).
pub fn by_value_type_exceeds_stack_slot(type_name: &str, slot_size: u32) -> bool {
    by_value_type_stack_fit(type_name, slot_size) == Some(false)
}

/// Whether a rendered pointer surface carries declaration information beyond
/// the structural integer-pointer lattice.
///
/// Character pointers retain source-relevant signedness and named/aggregate
/// pointers retain a declaration identity. Width-only primitive spellings do
/// neither; transporting e.g. `longlong **` from an isolated decompilation can
/// turn a caller's aggregate pointer into an invented extra indirection.
pub fn pointer_surface_type_name_is_specific(type_name: &str) -> bool {
    if !type_name.trim_end().ends_with('*') {
        return false;
    }
    let compact = type_name
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .flat_map(char::to_lowercase)
        .collect::<String>();
    let mut base = compact.trim_end_matches('*');
    loop {
        let stripped = ["const", "volatile", "restrict"]
            .into_iter()
            .find_map(|qualifier| base.strip_prefix(qualifier));
        match stripped {
            Some(rest) => base = rest,
            None => break,
        }
    }
    !matches!(
        base,
        "" | "void"
            | "lpvoid"
            | "pvoid"
            | "bool"
            | "_bool"
            | "byte"
            | "word"
            | "dword"
            | "qword"
            | "short"
            | "ushort"
            | "signedshort"
            | "unsignedshort"
            | "int"
            | "uint"
            | "signedint"
            | "unsignedint"
            | "long"
            | "ulong"
            | "signedlong"
            | "unsignedlong"
            | "longlong"
            | "ulonglong"
            | "signedlonglong"
            | "unsignedlonglong"
            | "int8_t"
            | "uint8_t"
            | "int16_t"
            | "uint16_t"
            | "int32_t"
            | "uint32_t"
            | "int64_t"
            | "uint64_t"
            | "intptr_t"
            | "uintptr_t"
            | "size_t"
            | "ssize_t"
    )
}

/// Function signature with parameter and return types.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ApiSignature {
    /// Function name.
    pub name: String,
    /// Function return type.
    pub return_type: String,
    /// Function parameters.
    pub params: Vec<ParamInfo>,
    #[serde(default)]
    /// Whether the function takes a variable number of arguments.
    pub is_variadic: bool,
    /// Whether this record came from a C-header-derived table (such as
    /// `generic_clib*.fpk`) where bare `int`/`long` are real declarations
    /// rather than GDT unresolved-type placeholders.
    #[serde(skip)]
    pub scalar_int_is_informative: bool,
}

/// Whether `name` denotes a runtime entry whose signature record contains
/// only the fixed prefix of a variadic declaration.
///
/// The packed signature format intentionally stores typed parameters and
/// discards the `...` marker while parsing. Keep the small symbol-family fact
/// next to that data owner so consumers do not independently mistake the
/// stored prefix length for an exact call arity.
pub fn canonical_variadic_runtime_symbol(name: &str) -> String {
    let lowered = name
        .rsplit_once('!')
        .map(|(_, symbol)| symbol)
        .unwrap_or(name)
        .trim()
        .to_ascii_lowercase();
    let mut symbol = lowered.as_str();

    loop {
        if let Some(stripped) = symbol
            .strip_prefix("__imp_")
            .or_else(|| symbol.strip_prefix("__mingw_"))
            .or_else(|| symbol.strip_prefix("__isoc99_"))
            .or_else(|| symbol.strip_prefix("isoc99_"))
            .or_else(|| symbol.strip_prefix("isoc23_"))
            .or_else(|| symbol.strip_prefix('_'))
        {
            symbol = stripped;
            continue;
        }
        break;
    }

    symbol.to_string()
}

/// Zero-based format-string argument for runtime entries whose variadic
/// suffix follows printf conversion rules.
///
/// This is signature metadata rather than a normalize policy: the packed API
/// records retain only the fixed prefix and cannot encode either `...` or the
/// distinguished format slot themselves.
pub fn printf_style_format_string_arg_index(name: &str) -> Option<usize> {
    match canonical_variadic_runtime_symbol(name).as_str() {
        "printf" | "printf_s" => Some(0),
        "fprintf" | "fprintf_s" | "sprintf" => Some(1),
        "sprintf_s" | "snprintf" | "snprintf_s" => Some(2),
        "printf_chk" => Some(1),
        "fprintf_chk" => Some(2),
        "sprintf_chk" => Some(3),
        "snprintf_chk" => Some(4),
        "error" => Some(2),
        "error_at_line" => Some(4),
        "syslog" => Some(1),
        "wsprintf" | "wsprintfa" | "wsprintfw" => Some(1),
        _ => None,
    }
}

/// Zero-based format-string argument for runtime entries whose variadic
/// suffix is one pointer per scanf conversion. The secure-CRT entries are left
/// out: their `%s`, `%c` and `%[` also take a buffer size.
pub fn scanf_style_format_string_arg_index(name: &str) -> Option<usize> {
    match canonical_variadic_runtime_symbol(name).as_str() {
        "scanf" => Some(0),
        "fscanf" | "sscanf" => Some(1),
        _ => None,
    }
}

/// Apply source-level qualifiers implied by a known runtime API contract to
/// one stored parameter type. The packed GDT signature tables sometimes lose
/// `const` from formatted-I/O declarations; C requires their format argument
/// to be read-only, and definitions must agree with standard-library
/// prototypes when emitted alongside the corresponding headers.
pub fn runtime_api_parameter_surface_type(name: &str, index: usize, type_name: &str) -> String {
    let type_name = type_name.trim();
    let compact = type_name
        .chars()
        .filter(|ch| !ch.is_whitespace())
        .collect::<String>();
    if printf_style_format_string_arg_index(name) == Some(index) && compact == "char*" {
        "const char*".to_string()
    } else {
        type_name.to_string()
    }
}

/// Whether `name` names a known variadic runtime symbol, including the
/// printf-style and scanf-style families.
pub fn is_known_variadic_runtime_symbol(name: &str) -> bool {
    printf_style_format_string_arg_index(name).is_some()
        || matches!(
            canonical_variadic_runtime_symbol(name).as_str(),
            "scanf"
                | "fscanf"
                | "sscanf"
                | "wprintf"
                | "fwprintf"
                | "swprintf"
                | "snwprintf"
                | "wscanf"
                | "fwscanf"
                | "swscanf"
                | "wscanf_s"
                | "fwscanf_s"
                | "swscanf_s"
                | "wsprintf"
                | "wsprintfw"
                | "wsprintfa"
                | "wvsprintf"
                | "wvsprintfa"
                | "wvsprintfw"
                | "scanf_s"
                | "fscanf_s"
                | "sscanf_s"
                | "swprintf_s"
                | "snwprintf_s"
                | "fwprintf_s"
                | "wprintf_s"
                | "open"
                | "openat"
                | "fcntl"
                | "ioctl"
                | "syscall"
                | "syslog"
                | "execl"
                | "execle"
                | "execlp"
                | "sem_open"
        )
}

impl ApiSignature {
    /// Whether `type_name` carries usable type information given this
    /// signature's table provenance.
    ///
    /// Windows/GDT tables write an unresolved type ID as `int` or `long`, so
    /// those names are filtered out unless the record comes from a C-header
    /// table where `int` and `long` are genuine declarations.
    pub fn type_name_is_informative(&self, type_name: &str) -> bool {
        if self.scalar_int_is_informative {
            !matches!(type_name.trim(), "" | "void")
        } else {
            type_name_is_informative(type_name)
        }
    }

    /// How many of this entry's type strings actually name a type.
    ///
    /// Used to order two entries for the same function: the one that says more
    /// wins, so a file full of placeholders cannot erase a recovered signature.
    pub fn informative_type_count(&self) -> usize {
        usize::from(self.type_name_is_informative(&self.return_type))
            + self
                .params
                .iter()
                .filter(|p| self.type_name_is_informative(&p.type_name))
                .count()
    }
}

fn split_parameters(text: &str) -> Vec<&str> {
    let mut result = Vec::new();
    let mut start = 0;
    let mut depth: u32 = 0;

    for (idx, ch) in text.char_indices() {
        match ch {
            '(' | '[' | '<' => depth += 1,
            ')' | ']' | '>' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                result.push(&text[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if start < text.len() {
        result.push(&text[start..]);
    }
    result
}

/// One `name|return_type|param:type,...` record.
fn parse_record(line: &str) -> Result<ApiSignature, String> {
    let parts: Vec<&str> = line.split('|').collect();
    if parts.len() != 3 {
        return Err("expected name|return_type|params".to_string());
    }
    let name = parts[0].trim();
    let return_type = parts[1].trim();
    if name.is_empty() || return_type.is_empty() {
        return Err("name and return type must be non-empty".to_string());
    }
    let mut params = Vec::new();
    let mut is_variadic = false;
    let params_text = parts[2].trim();
    if !params_text.is_empty() && params_text != "void" {
        for param in split_parameters(params_text) {
            let param = param.trim();
            if param.is_empty() {
                continue;
            }
            if param == "..." {
                is_variadic = true;
                continue;
            }
            let Some((param_name, type_name)) = param.split_once(':') else {
                return Err(format!("invalid parameter '{param}'"));
            };
            params.push(ParamInfo {
                name: param_name.trim().to_string(),
                type_name: type_name.trim().to_string(),
                enum_group: None,
            });
        }
    }
    Ok(ApiSignature {
        name: name.to_string(),
        return_type: return_type.to_string(),
        params,
        is_variadic,
        scalar_int_is_informative: false,
    })
}

/// Merge one record under the rule the whole database uses.
///
/// Sources are consulted in a fixed order and an entry is replaced only by one
/// with at least as many informative type strings. Ties go to the later source,
/// which is what keeps the 64-bit C library winning over the 32-bit one on the
/// 30,998 names they share; only strictly-less-informative overwrites are
/// refused. Before this, `mac_osx_signatures` -- 3,801 entries, not one of them
/// carrying a type -- merged last and erased 302 signatures that did.
fn merge_into(into: &mut FastHashMap<String, ApiSignature>, candidate: ApiSignature) {
    match into.entry(candidate.name.clone()) {
        Entry::Occupied(mut slot) => {
            if candidate.informative_type_count() >= slot.get().informative_type_count() {
                slot.insert(candidate);
            }
        }
        Entry::Vacant(slot) => {
            slot.insert(candidate);
        }
    }
}

/// Pick the winner among candidates offered in source order.
fn merge_candidates(candidates: Vec<ApiSignature>) -> Option<ApiSignature> {
    let mut best: Option<ApiSignature> = None;
    for candidate in candidates {
        match &best {
            Some(current)
                if candidate.informative_type_count() < current.informative_type_count() => {}
            _ => best = Some(candidate),
        }
    }
    best
}

/// A database of API function signatures merged from one or more tables.
pub struct ApiTypeDatabase {
    /// Records from sources that had no `.fpk`, merged eagerly.
    signatures: FastHashMap<String, ApiSignature>,
    /// Packed sources, in merge order, read one block at a time, paired with
    /// whether bare `int`/`long` in that table are genuine C declarations.
    packed: Vec<(crate::fpk::FpkReader, bool)>,
    /// Heap allocations owned by this database instance, freed on drop.
    arena: Mutex<Vec<Box<ApiSignature>>>,
    /// Names already resolved against `packed`. Pointers point to allocations in `arena`.
    resolved: RwLock<FastHashMap<String, Option<*const ApiSignature>>>,
    /// Everything, materialised only if someone iterates.
    materialised: OnceLock<FastHashMap<String, ApiSignature>>,
}

// SAFETY: the only field that is not `Send + Sync` by itself is `resolved`,
// whose `*const ApiSignature` values point into `arena`. They are only ever
// created while holding both `resolved`'s write lock and `arena`'s mutex, the
// pointee is a `Box` that is never moved out of, mutated, or removed from the
// arena until the database is dropped (the arena only grows), and `ApiSignature`
// is itself `Send + Sync`. Sharing or sending the database therefore shares
// only immutable, database-owned allocations, behind locks.
unsafe impl Send for ApiTypeDatabase {}
// SAFETY: see the `Send` impl above.
unsafe impl Sync for ApiTypeDatabase {}

impl Default for ApiTypeDatabase {
    fn default() -> Self {
        Self {
            signatures: FastHashMap::default(),
            packed: Vec::new(),
            arena: Mutex::new(Vec::new()),
            resolved: RwLock::new(FastHashMap::default()),
            materialised: OnceLock::new(),
        }
    }
}

impl std::fmt::Debug for ApiTypeDatabase {
    /// Deliberately does not materialise: formatting a database for a log
    /// should not decompress every table.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiTypeDatabase")
            .field("eager_entries", &self.signatures.len())
            .field("packed_tables", &self.packed.len())
            .field("materialised", &self.materialised.get().is_some())
            .finish()
    }
}

impl ApiTypeDatabase {
    /// Build a database from the resource signature tables for 64-bit targets.
    pub fn from_utils_signatures() -> Result<Self, ApiTypeError> {
        Self::from_utils_signatures_for_bitness(true)
    }

    /// Build a database from the resource signature tables, selecting the
    /// 64-bit table when `is_64bit` is true.
    pub fn from_utils_signatures_for_bitness(is_64bit: bool) -> Result<Self, ApiTypeError> {
        // Merge order matters: a later table wins a tie (see `merge_candidates`).
        let mut tables = vec![
            ("typeinfo/win32/win_api_signatures.fpk", false),
            ("typeinfo/win32/ntoskrnl_signatures.fpk", false),
            ("typeinfo/win32/wdk_signatures.fpk", false),
            ("typeinfo/generic/generic_clib_signatures.fpk", true),
        ];
        if is_64bit {
            tables.push(("typeinfo/generic/generic_clib_64_signatures.fpk", true));
        }
        tables.push(("typeinfo/mac_10.9/mac_osx_signatures.fpk", false));

        let resources = ResourceProvider::global();
        let mut db = Self::default();
        for (table, scalar_int_is_informative) in tables {
            if let Some(file) = resources.signature_file(table) {
                db.merge_resource_with_provenance(&file, scalar_int_is_informative)?;
            }
        }
        Ok(db)
    }

    /// Merge a packed table from a bundle or from the binary.
    pub fn merge_resource(
        &mut self,
        file: &fission_core::resources::ResourceFile,
    ) -> Result<(), ApiTypeError> {
        self.merge_resource_with_provenance(file, false)
    }

    /// Merge a packed table, recording whether bare `int`/`long` entries in
    /// the table are real C declarations rather than GDT placeholders.
    pub fn merge_resource_with_provenance(
        &mut self,
        file: &fission_core::resources::ResourceFile,
        scalar_int_is_informative: bool,
    ) -> Result<(), ApiTypeError> {
        let reader =
            crate::fpk::FpkReader::open_resource(file).map_err(|e| ApiTypeError::Read {
                path: PathBuf::from(file.describe()),
                source: std::io::Error::other(e.to_string()),
            })?;
        // Kept unread, as in `merge_path`: a lookup decodes one block.
        self.packed.push((reader, scalar_int_is_informative));
        Ok(())
    }

    /// Load a database from a single signature table at `path`.
    pub fn from_path(path: &Path) -> Result<Self, ApiTypeError> {
        let mut db = Self::default();
        db.merge_path(path)?;
        Ok(db)
    }

    /// Merge a signature table, preferring the `.fpk` beside it.
    ///
    /// The packed form holds the same records -- block payloads are the
    /// original text -- so this is a change of container, not of content. It is
    /// preferred rather than required: a checkout with only the `.txt` present
    /// still loads, which is what keeps the two forms interchangeable while the
    /// bundle carries both.
    /// Merge a signature table, preferring the `.fpk` for it.
    ///
    /// `path` names the `.txt` the table was built from. That text moved to
    /// `utils/source/` and is normally absent, so a missing `.txt` with a
    /// present `.fpk` is the expected shape rather than an error.
    pub fn merge_path(&mut self, path: &Path) -> Result<(), ApiTypeError> {
        let packed_path = path.with_extension("fpk");
        if packed_path.exists()
            && let Ok(reader) = crate::fpk::FpkReader::open(&packed_path)
        {
            // Kept unread. A lookup decompresses the one block that could hold
            // the name; building the map here would spend 64.6ms to answer
            // questions that may never be asked.
            self.packed.push((reader, false));
            return Ok(());
        }
        let content = fs::read_to_string(path).map_err(|source| ApiTypeError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        self.merge_pipe_text(path, &content)
    }

    fn merge_pipe_text(&mut self, path: &Path, content: &str) -> Result<(), ApiTypeError> {
        for (line_idx, raw_line) in content.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let candidate = parse_record(line).map_err(|reason| ApiTypeError::Parse {
                path: path.to_path_buf(),
                line: line_idx + 1,
                reason,
            })?;
            merge_into(&mut self.signatures, candidate);
        }
        Ok(())
    }

    /// Look up a signature by name, consulting the eager and packed sources.
    pub fn get(&self, name: &str) -> Option<&ApiSignature> {
        if self.packed.is_empty() {
            return self.signatures.get(name);
        }
        if let Ok(cache) = self.resolved.read()
            && let Some(&hit) = cache.get(name)
        {
            // SAFETY: every pointer in `resolved` points to a `Box<ApiSignature>`
            // in `self.arena`, which is never shrunk or mutated while `self`
            // lives; the returned borrow is tied to `&self`, so it cannot
            // outlive the arena.
            return hit.map(|ptr| unsafe { &*ptr });
        }
        let mut candidates: Vec<ApiSignature> = Vec::new();
        if let Some(eager) = self.signatures.get(name) {
            candidates.push(eager.clone());
        }
        for (reader, scalar_int_is_informative) in &self.packed {
            let Ok(Some(line)) = reader.first_record_for(name) else {
                continue;
            };
            if let Ok(mut record) = parse_record(&line) {
                record.scalar_int_is_informative = *scalar_int_is_informative;
                candidates.push(record);
            }
        }

        let mut resolved = self.resolved.write().ok()?;
        if let Some(&hit) = resolved.get(name) {
            // SAFETY: as for the cache hit above.
            return hit.map(|ptr| unsafe { &*ptr });
        }
        let ptr = if let Some(winner) = merge_candidates(candidates) {
            let Ok(mut arena) = self.arena.lock() else {
                return None;
            };
            let boxed = Box::new(winner);
            let ptr: *const ApiSignature = &*boxed;
            arena.push(boxed);
            Some(ptr)
        } else {
            None
        };
        resolved.insert(name.to_string(), ptr);
        // SAFETY: `ptr` was taken above from a `Box` just pushed onto
        // `self.arena`; as for the cache hit, the arena keeps it alive and
        // unmoved for as long as `&self`.
        ptr.map(|p| unsafe { &*p })
    }

    /// Everything the sources hold, merged. Only for callers that genuinely
    /// need the whole table -- a lookup should use [`ApiTypeDatabase::get`].
    fn all(&self) -> &FastHashMap<String, ApiSignature> {
        if self.packed.is_empty() {
            return &self.signatures;
        }
        self.materialised.get_or_init(|| {
            let mut merged = self.signatures.clone();
            for (reader, scalar_int_is_informative) in &self.packed {
                let Ok(records) = reader.read_all() else {
                    continue;
                };
                for line in records {
                    if let Ok(mut record) = parse_record(&line) {
                        record.scalar_int_is_informative = *scalar_int_is_informative;
                        merge_into(&mut merged, record);
                    }
                }
            }
            merged
        })
    }

    /// Iterate over every signature, materialising the packed tables.
    pub fn iter(&self) -> impl Iterator<Item = &ApiSignature> {
        self.all().values()
    }

    /// Number of signatures in the database.
    pub fn len(&self) -> usize {
        self.all().len()
    }

    /// Whether the database holds no signatures.
    pub fn is_empty(&self) -> bool {
        self.all().is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn merged(files: &[&str]) -> ApiTypeDatabase {
        let mut db = ApiTypeDatabase::default();
        for (i, text) in files.iter().enumerate() {
            db.merge_pipe_text(Path::new(&format!("f{i}")), text)
                .expect("parse");
        }
        db
    }

    #[test]
    fn by_value_width_counts_wide_scalars_and_aggregates_but_not_pointers() {
        for wide in [
            "double",
            "ULONGLONG",
            "const LONGLONG",
            "unsigned long long",
            "Int64",
            "LARGE_INTEGER",
            "RECT",
            "struct node",
            "long double",
        ] {
            assert!(by_value_type_exceeds_stack_slot(wide, 4), "{wide}");
        }
        for narrow in [
            "int", "DWORD", "HANDLE", "float", "LPCSTR", "double *", "RECT*", "char[16]", "COORD",
            "",
        ] {
            assert!(!by_value_type_exceeds_stack_slot(narrow, 4), "{narrow}");
        }
        assert!(by_value_type_exceeds_stack_slot(
            "long long unsigned int",
            4
        ));
        assert!(by_value_type_exceeds_stack_slot("u64", 4));
        assert_eq!(by_value_type_stack_fit("node", 4), None, "bare tag");
        assert_eq!(by_value_type_stack_fit("unsigned int", 4), Some(true));
        // Eight bytes fit a 64-bit slot; an aggregate still may not.
        assert!(!by_value_type_exceeds_stack_slot("double", 8));
        assert!(by_value_type_exceeds_stack_slot("GUID", 8));
    }

    #[test]
    fn a_typeless_entry_does_not_erase_a_typed_one() {
        // The shape that cost 302 signatures: mac_osx_signatures.txt carries no
        // types at all and merges last.
        let db = merged(&[
            "fopen|FILE*|__filename:char*,__modes:char*\n",
            "fopen|int|__filename:int,__modes:int\n",
        ]);
        let sig = db.get("fopen").expect("fopen");
        assert_eq!(sig.return_type, "FILE*");
        assert_eq!(sig.params[0].type_name, "char*");
    }

    #[test]
    fn a_typed_entry_replaces_a_typeless_one_whichever_order() {
        let db = merged(&[
            "fopen|int|__filename:int,__modes:int\n",
            "fopen|FILE*|__filename:char*,__modes:char*\n",
        ]);
        assert_eq!(db.get("fopen").expect("fopen").return_type, "FILE*");
    }

    #[test]
    fn equally_informative_entries_still_take_the_later_file() {
        // 30,998 names are shared by the 32- and 64-bit C library files; the
        // 64-bit one merges second and must keep winning.
        let db = merged(&["size_t|int|void\n", "size_t|long long|void\n"]);
        assert_eq!(db.get("size_t").expect("size_t").return_type, "long long");
    }

    #[test]
    fn parse_record_preserves_variadic_status() {
        let sig = parse_record("wsprintfA|INT|pszDest:PSTR,pszFmt:PCSTR,...").expect("parse");
        assert!(sig.is_variadic);
        assert_eq!(sig.params.len(), 2);

        let non_var = parse_record("puts|int|str:char*").expect("parse");
        assert!(!non_var.is_variadic);
    }

    #[test]
    fn posix_and_isoc99_variadic_symbols_are_recognized() {
        assert!(is_known_variadic_runtime_symbol("open"));
        assert!(is_known_variadic_runtime_symbol("fcntl"));
        assert!(is_known_variadic_runtime_symbol("ioctl"));
        assert!(is_known_variadic_runtime_symbol("__isoc99_scanf"));
        assert!(is_known_variadic_runtime_symbol("isoc99_sscanf"));
        assert!(is_known_variadic_runtime_symbol("wsprintfA"));
    }

    #[test]
    fn informative_type_count_ignores_placeholders() {
        let db = merged(&["f|int|a:char*,b:int,c:FILE*\n"]);
        assert_eq!(db.get("f").expect("f").informative_type_count(), 2);
    }

    #[test]
    fn scalar_int_provenance_distinguishes_c_headers_from_gdt_placeholders() {
        let mut gdt = parse_record("close|int|_FileHandle:int").expect("parse");
        assert!(!gdt.type_name_is_informative("int"));
        assert!(!gdt.type_name_is_informative("long"));
        assert_eq!(gdt.informative_type_count(), 0);

        let mut clib = parse_record("close|int|__fd:int").expect("parse");
        clib.scalar_int_is_informative = true;
        assert!(clib.type_name_is_informative("int"));
        assert!(clib.type_name_is_informative("long"));
        assert!(!clib.type_name_is_informative("void"));
        assert_eq!(clib.informative_type_count(), 2);

        gdt.scalar_int_is_informative = false;
        let winner = merge_candidates(vec![gdt, clib]).expect("winner");
        assert!(winner.scalar_int_is_informative);
        assert_eq!(winner.params[0].name, "__fd");

        let db = ApiTypeDatabase::from_utils_signatures().expect("bundled db");
        let close = db.get("close").expect("close");
        assert!(close.scalar_int_is_informative);
        assert_eq!(close.return_type, "int");
        assert_eq!(close.params[0].type_name, "int");

        let pipe = db.get("pipe").expect("pipe");
        assert_eq!(pipe.params[0].type_name, "int*");
        let socketpair = db.get("socketpair").expect("socketpair");
        assert_eq!(socketpair.params[3].type_name, "int*");
        let futimens = db.get("futimens").expect("futimens");
        assert_eq!(futimens.params[1].type_name, "timespec*");
        let longjmp = db.get("longjmp").expect("longjmp");
        assert_eq!(longjmp.params[0].type_name, "__jmp_buf_tag*");
    }

    #[test]
    fn specific_pointer_surfaces_keep_declarations_not_width_spellings() {
        assert!(pointer_surface_type_name_is_specific("char **"));
        assert!(pointer_surface_type_name_is_specific("FILE*"));
        assert!(pointer_surface_type_name_is_specific("struct record *"));
        assert!(!pointer_surface_type_name_is_specific("void *"));
        assert!(!pointer_surface_type_name_is_specific("longlong **"));
        assert!(!pointer_surface_type_name_is_specific(
            "const unsigned long *"
        ));
    }

    #[test]
    fn printf_style_runtime_metadata_keeps_fixed_prefixes_variadic() {
        assert_eq!(printf_style_format_string_arg_index("printf"), Some(0));
        assert_eq!(
            printf_style_format_string_arg_index("__fprintf_chk"),
            Some(2)
        );
        assert_eq!(printf_style_format_string_arg_index("error"), Some(2));
        assert_eq!(
            printf_style_format_string_arg_index("error_at_line"),
            Some(4)
        );
        assert_eq!(printf_style_format_string_arg_index("syslog"), Some(1));
        assert_eq!(printf_style_format_string_arg_index("wsprintfA"), Some(1));
        assert_eq!(printf_style_format_string_arg_index("wsprintfW"), Some(1));
        assert!(is_known_variadic_runtime_symbol("__imp___printf_chk"));
        assert!(is_known_variadic_runtime_symbol("error"));
        assert!(is_known_variadic_runtime_symbol("syslog"));
        assert!(is_known_variadic_runtime_symbol("wsprintfA"));
        assert!(is_known_variadic_runtime_symbol("wsprintfW"));
        assert_eq!(printf_style_format_string_arg_index("fputs"), None);
    }

    #[test]
    fn posix_and_c99_variadic_symbols_are_recognized() {
        assert_eq!(
            canonical_variadic_runtime_symbol("__isoc99_sscanf"),
            "sscanf"
        );
        assert_eq!(canonical_variadic_runtime_symbol("__isoc99_scanf"), "scanf");
        assert_eq!(
            canonical_variadic_runtime_symbol("__isoc23_fscanf"),
            "fscanf"
        );
        assert!(is_known_variadic_runtime_symbol("__isoc99_sscanf"));
        assert!(is_known_variadic_runtime_symbol("__isoc99_scanf"));
        assert!(is_known_variadic_runtime_symbol("__isoc23_fscanf"));

        assert!(is_known_variadic_runtime_symbol("open"));
        assert!(is_known_variadic_runtime_symbol("openat"));
        assert!(is_known_variadic_runtime_symbol("fcntl"));
        assert!(is_known_variadic_runtime_symbol("ioctl"));
        assert!(is_known_variadic_runtime_symbol("syscall"));
        assert!(is_known_variadic_runtime_symbol("execl"));
        assert!(is_known_variadic_runtime_symbol("execle"));
        assert!(is_known_variadic_runtime_symbol("execlp"));
        assert!(is_known_variadic_runtime_symbol("sem_open"));

        assert!(!is_known_variadic_runtime_symbol("close"));
        assert!(!is_known_variadic_runtime_symbol("read"));
        assert!(!is_known_variadic_runtime_symbol("write"));
    }

    #[test]
    fn scanf_format_index_is_known_for_the_plain_entries_only() {
        assert_eq!(scanf_style_format_string_arg_index("scanf"), Some(0));
        assert_eq!(
            scanf_style_format_string_arg_index("__isoc99_sscanf"),
            Some(1)
        );
        assert_eq!(
            scanf_style_format_string_arg_index("__isoc23_fscanf"),
            Some(1)
        );
        assert_eq!(scanf_style_format_string_arg_index("sscanf_s"), None);
        assert_eq!(scanf_style_format_string_arg_index("wscanf"), None);
        assert_eq!(scanf_style_format_string_arg_index("printf"), None);
    }

    #[test]
    fn formatted_runtime_parameter_surface_is_const_without_changing_other_slots() {
        assert_eq!(
            runtime_api_parameter_surface_type("fprintf", 1, "char *"),
            "const char*"
        );
        assert_eq!(
            runtime_api_parameter_surface_type("printf", 0, "const char *"),
            "const char *"
        );
        assert_eq!(
            runtime_api_parameter_surface_type("fprintf", 0, "FILE*"),
            "FILE*"
        );
        assert_eq!(
            runtime_api_parameter_surface_type("fputs", 0, "char*"),
            "char*"
        );
    }

    #[test]
    fn loads_utils_win_api_signatures() {
        let db = ApiTypeDatabase::from_utils_signatures().expect("load utils api signatures");
        assert!(db.get("CloseHandle").is_some());
        assert!(db.get("VirtualAlloc").is_some());
        assert!(db.get("BCryptOpenAlgorithmProvider").is_some());
        assert!(db.get("GetClientRect").is_some());
        assert!(db.get("GetWindowRect").is_some());
        assert!(db.get("GetMessageW").is_some());
        assert!(db.len() > 100);
    }

    #[test]
    fn msvc_pe_image_helpers_keep_their_pointer_contracts() {
        let db = ApiTypeDatabase::from_utils_signatures().expect("load utils api signatures");

        let validate = db
            .get("_ValidateImageBase")
            .expect("_ValidateImageBase signature");
        assert_eq!(validate.return_type, "int");
        assert_eq!(validate.params.len(), 1);
        assert_eq!(validate.params[0].name, "pImageBase");
        assert_eq!(validate.params[0].type_name, "unsigned char*");

        let find_section = db.get("_FindPESection").expect("_FindPESection signature");
        assert_eq!(find_section.return_type, "PIMAGE_SECTION_HEADER");
        assert_eq!(find_section.params.len(), 2);
        assert_eq!(find_section.params[0].name, "pImageBase");
        assert_eq!(find_section.params[0].type_name, "unsigned char*");
        assert_eq!(find_section.params[1].name, "rva");
        assert_eq!(find_section.params[1].type_name, "DWORD_PTR");
    }

    #[test]
    fn loads_ntoskrnl_signatures_with_correct_arity() {
        let db = ApiTypeDatabase::from_utils_signatures().expect("load utils api signatures");
        let ps_lookup = db
            .get("PsLookupProcessByProcessId")
            .expect("PsLookupProcessByProcessId");
        assert_eq!(ps_lookup.params.len(), 2);
        let zw_term = db.get("ZwTerminateProcess").expect("ZwTerminateProcess");
        assert_eq!(zw_term.params.len(), 2);
        let ke_attach = db
            .get("KeStackAttachProcess")
            .expect("KeStackAttachProcess");
        assert_eq!(ke_attach.params.len(), 2);
        let ke_detach = db
            .get("KeUnstackDetachProcess")
            .expect("KeUnstackDetachProcess");
        assert_eq!(ke_detach.params.len(), 1);
        let obf_deref = db
            .get("ObfDereferenceObject")
            .expect("ObfDereferenceObject");
        assert_eq!(obf_deref.params.len(), 1);
        let mm_copy = db.get("MmCopyVirtualMemory").expect("MmCopyVirtualMemory");
        assert_eq!(mm_copy.params.len(), 7);
        let ob_reg = db.get("ObRegisterCallbacks").expect("ObRegisterCallbacks");
        assert_eq!(ob_reg.params.len(), 2);
    }

    #[test]
    fn posix_multi_argument_contracts_are_not_void() {
        let db = ApiTypeDatabase::from_utils_signatures().expect("load utils api signatures");

        let stat = db.get("stat").expect("stat");
        assert_eq!(stat.params.len(), 2);
        assert_eq!(stat.params[0].type_name, "char*");
        assert_eq!(stat.params[1].type_name, "stat*");

        let sigaction = db.get("sigaction").expect("sigaction");
        assert_eq!(sigaction.params.len(), 3);
        assert_eq!(sigaction.params[1].type_name, "sigaction*");
        assert_eq!(sigaction.params[2].type_name, "sigaction*");

        let wait = db.get("wait").expect("wait");
        assert_eq!(wait.params.len(), 1);
        assert_eq!(wait.params[0].type_name, "int*");

        assert!(db.get("getpid").expect("getpid").params.is_empty());
    }

    #[test]
    fn gettext_contracts_are_available() {
        let db = ApiTypeDatabase::from_utils_signatures().expect("load utils api signatures");

        let gettext = db.get("gettext").expect("gettext");
        assert_eq!(gettext.return_type, "char*");
        assert_eq!(gettext.params.len(), 1);
        assert_eq!(gettext.params[0].type_name, "char*");

        let dcgettext = db.get("dcgettext").expect("dcgettext");
        assert_eq!(dcgettext.return_type, "char*");
        assert_eq!(dcgettext.params.len(), 3);
        assert_eq!(dcgettext.params[0].type_name, "char*");
        assert_eq!(dcgettext.params[1].type_name, "char*");
        assert_eq!(dcgettext.params[2].type_name, "int");
    }

    #[test]
    fn translated_format_runtime_contracts_are_available() {
        let db = ApiTypeDatabase::from_utils_signatures().expect("load utils api signatures");

        let error = db.get("error").expect("error");
        assert_eq!(error.return_type, "void");
        assert_eq!(error.params.len(), 3);
        assert_eq!(error.params[2].type_name, "char*");

        let error_at_line = db.get("error_at_line").expect("error_at_line");
        assert_eq!(error_at_line.params.len(), 5);
        assert_eq!(error_at_line.params[4].type_name, "char*");

        let fprintf_chk = db.get("__fprintf_chk").expect("__fprintf_chk");
        assert_eq!(fprintf_chk.params.len(), 3);
        assert_eq!(fprintf_chk.params[0].type_name, "FILE*");
        assert_eq!(fprintf_chk.params[2].type_name, "char*");
    }

    #[test]
    fn parse_record_handles_function_pointer_callbacks_with_multiple_parameters() {
        let line = "EnumWindows|BOOL|lpEnumFunc:BOOL (*)(HWND, LPARAM), lParam:LPARAM";
        let sig = parse_record(line).expect("parse EnumWindows");
        assert_eq!(sig.name, "EnumWindows");
        assert_eq!(sig.return_type, "BOOL");
        assert_eq!(sig.params.len(), 2);
        assert_eq!(sig.params[0].name, "lpEnumFunc");
        assert_eq!(sig.params[0].type_name, "BOOL (*)(HWND, LPARAM)");
        assert_eq!(sig.params[1].name, "lParam");
        assert_eq!(sig.params[1].type_name, "LPARAM");
    }

    #[test]
    fn get_returns_none_without_caching_dangling_ptr_when_arena_is_poisoned() {
        let mut db = ApiTypeDatabase::default();
        let bytes = crate::fpk::pack(&["foo_poison|int|x:int".to_string()], 1);
        let path =
            std::env::temp_dir().join(format!("api_types_poison_{}.fpk", std::process::id()));
        std::fs::write(&path, bytes).expect("write test fpk");
        let reader = crate::fpk::FpkReader::open(&path).expect("open test fpk");
        db.packed.push((reader, false));

        let db = std::sync::Arc::new(db);
        let db_poison = std::sync::Arc::clone(&db);
        let _ = std::thread::spawn(move || {
            let _guard = db_poison.arena.lock().unwrap();
            panic!("poison arena mutex intentionally");
        })
        .join();

        assert!(db.arena.is_poisoned());
        assert!(db.get("foo_poison").is_none());
        assert!(!db.resolved.read().unwrap().contains_key("foo_poison"));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn fast_hash_and_rwlock_cache_hits_handle_concurrent_readers() {
        assert!(!pointer_surface_type_name_is_specific("int"));
        assert!(!pointer_surface_type_name_is_specific("void *"));
        assert!(pointer_surface_type_name_is_specific("struct Foo *"));
        assert_eq!(canonical_variadic_runtime_symbol("__imp__printf"), "printf");
        assert_eq!(
            canonical_variadic_runtime_symbol("libc.so.6!__isoc99_sscanf"),
            "sscanf"
        );

        let db = std::sync::Arc::new(
            ApiTypeDatabase::from_utils_signatures().expect("load utils api signatures"),
        );
        let handles: Vec<_> = (0..4)
            .map(|_| {
                let db = std::sync::Arc::clone(&db);
                std::thread::spawn(move || {
                    for _ in 0..32 {
                        let sig = db.get("fopen").expect("fopen");
                        assert_eq!(sig.return_type, "FILE*");
                        assert!(db.get("definitely_missing_api_symbol_xyz").is_none());
                    }
                })
            })
            .collect();
        for h in handles {
            h.join().expect("reader thread");
        }
    }

    /// `get` searches each packed block instead of scanning it, which is only
    /// right while every shipped table is sorted by name inside its blocks.
    /// Checks that order, and the search against a scan, on the real packs.
    #[test]
    fn shipped_packs_answer_lookups_like_a_block_scan() {
        let db = ApiTypeDatabase::from_utils_signatures().expect("bundled signatures load");
        assert!(
            db.packed.len() >= 5,
            "expected the bundled packed tables, found {}",
            db.packed.len()
        );
        let mut probed = 0usize;
        for (reader, _) in &db.packed {
            for index in 0..reader.block_count() {
                let block = reader.block_at(index).unwrap();
                let lines: Vec<&str> = block.lines().collect();
                let key_of = |line: &str| line.split('|').next().unwrap_or(line).to_owned();
                for pair in lines.windows(2) {
                    assert!(
                        key_of(pair[0]) <= key_of(pair[1]),
                        "block {index} is out of order: {:?} then {:?}",
                        pair[0],
                        pair[1]
                    );
                }
                // A sorted block lets one pass give every present key's answer.
                let mut first_by_key: HashMap<String, &str> = HashMap::new();
                for line in &lines {
                    if line.contains('|') {
                        first_by_key.entry(key_of(line)).or_insert(line);
                    }
                }
                for (row, line) in lines.iter().enumerate() {
                    let key = key_of(line);
                    assert_eq!(
                        reader.first_record_for(&key).unwrap().as_deref(),
                        first_by_key.get(&key).copied(),
                        "key {key:?}"
                    );
                    probed += 1;
                    if row % 16 != 0 {
                        continue;
                    }
                    let mut absent = vec![format!("{key}_"), format!("{key}~")];
                    if key.len() > 1 && key.is_char_boundary(key.len() - 1) {
                        absent.push(key[..key.len() - 1].to_owned());
                    }
                    for probe in absent {
                        let scanned = reader.block_for(&probe).unwrap().and_then(|b| {
                            b.lines()
                                .find(|l| {
                                    l.strip_prefix(probe.as_str())
                                        .is_some_and(|rest| rest.starts_with('|'))
                                })
                                .map(str::to_owned)
                        });
                        assert_eq!(
                            reader.first_record_for(&probe).unwrap(),
                            scanned,
                            "probe {probe:?}"
                        );
                        probed += 1;
                    }
                }
            }
        }
        assert!(probed > 10_000, "only {probed} probes ran");
    }
}
