//! Ghidra-style `.ldefs` index builder.
//!
//! Ghidra resolves a `.cspec` file via `(language_id, compiler_spec_id)`:
//!
//! ```xml
//! <language id="x86:LE:64:default">
//!   <compiler id="windows" spec="x86-64-win.cspec"/>
//!   <compiler id="gcc"     spec="x86-64-gcc.cspec"/>
//! </language>
//! ```
//!
//! This module scans all `.ldefs` files under `languages_root` and builds a flat
//! `HashMap<(language_id, compiler_spec_id), cspec_filename>` index.  The index is
//! computed once and cached globally, together with the `language_id` -> `.slaspec`
//! index that the same files give: one pass over the tree fills both.
//!
//! Unlike the previous stem-guessing approach, this gives us **exact** file names for
//! every `(language_id, compiler_spec_id)` pair supported by Ghidra — including all
//! AArch64 variants, ARM, MIPS, PowerPC, RISC-V, Sparc, LoongArch, etc.

use crate::HashMap;
use fission_core::resource_fs as rfs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, RwLock};

/// `(language_id, compiler_spec_id)` → relative `.cspec` filename stem (no extension).
///
/// Key:   `("x86:LE:64:default", "gcc")` → `"x86-64-gcc"`
/// Value: the stem used to load `<language_dir>/<stem>.cspec`.
pub type LdefsIndex = HashMap<(String, String), LdefsEntry>;

/// One resolved entry from the .ldefs index.
#[derive(Debug, Clone)]
pub struct LdefsEntry {
    /// Absolute path to the directory that contains the `.cspec` file.
    pub language_dir: PathBuf,
    /// `.cspec` filename including extension, e.g. `"x86-64-gcc.cspec"`.
    pub cspec_filename: String,
    /// `.pspec` filename from `processorspec="..."` on `<language>`, if present.
    /// e.g. `"x86-64.pspec"`, `"AARCH64.pspec"`, `"ARMCortex.pspec"`.
    pub pspec_filename: Option<String>,
    /// `.dwarf` filename from
    /// `<external_name tool="DWARF.register.mapping.file" name="..."/>` inside
    /// `<language>`, if present. e.g. `"x86-64.dwarf"`, `"AARCH64.dwarf"`.
    /// Unlike `pspec_filename` this is a *child element*, not a `<language>`
    /// attribute, and Ghidra's real `.ldefs` files declare it after the
    /// `<compiler>` children — so the parser buffers compiler entries and
    /// backfills this at `</language>` rather than capturing it inline.
    pub dwarf_mapping_filename: Option<String>,
}

impl LdefsEntry {
    /// Absolute path to the `.cspec` file.
    pub fn cspec_path(&self) -> PathBuf {
        self.language_dir.join(&self.cspec_filename)
    }

    /// Absolute path to the `.pspec` file, or `None` if no `processorspec` was declared.
    pub fn pspec_path(&self) -> Option<PathBuf> {
        self.pspec_filename
            .as_deref()
            .map(|name| self.language_dir.join(name))
    }

    /// Absolute path to the `.dwarf` register mapping file, or `None` if the
    /// language declares no `DWARF.register.mapping.file` external name.
    pub fn dwarf_mapping_path(&self) -> Option<PathBuf> {
        self.dwarf_mapping_filename
            .as_deref()
            .map(|name| self.language_dir.join(name))
    }
}

// ── Global per-root cache ────────────────────────────────────────────────────

/// `language_id` → absolute path to the checked-in `.slaspec` entry file.
pub type LanguageSlaspecIndex = HashMap<String, PathBuf>;

/// Both indexes of one `languages_root`. A half with no entry is one the
/// cache does not hold.
#[derive(Clone, Default)]
struct SharedIndexes {
    ldefs: Arc<LdefsIndex>,
    slaspec: Arc<LanguageSlaspecIndex>,
}

static LANGUAGE_INDEX_CACHE: OnceLock<RwLock<HashMap<PathBuf, SharedIndexes>>> = OnceLock::new();
/// Held across a scan, so that callers arriving together read the tree once.
static LANGUAGE_INDEX_SCAN: Mutex<()> = Mutex::new(());

/// Return (or build and cache) the global `language_id` → `.slaspec` index for `languages_root`.
///
/// Keyed by canonical `languages_root` path; non-existent directories and empty scans
/// are not cached so transient path mistakes never poison later calls.
pub fn global_language_slaspec_index(languages_root: &Path) -> Arc<LanguageSlaspecIndex> {
    shared_indexes(languages_root, |found| !found.slaspec.is_empty()).slaspec
}

/// Return (or build and cache) the global `.ldefs` index for `languages_root`.
///
/// Keyed by canonical `languages_root` path; non-existent directories and empty scans
/// are not cached so subsequent calls with a valid `languages_root` succeed cleanly.
pub fn global_ldefs_index(languages_root: &Path) -> Arc<LdefsIndex> {
    shared_indexes(languages_root, |found| !found.ldefs.is_empty()).ldefs
}

/// The indexes of `languages_root`, from the cache when it holds the half
/// `holds_wanted` asks about and from one scan of the tree otherwise.
///
/// Both indexes come from the same `.ldefs` files, so the scan that answers
/// the first question about a root also answers the other one: a process
/// lists the tree and reads each file once, whichever index it asks for
/// first. Each half is kept from the first scan that finds an entry for it
/// and is never replaced afterwards.
fn shared_indexes(
    languages_root: &Path,
    holds_wanted: fn(&SharedIndexes) -> bool,
) -> SharedIndexes {
    let Ok(canonical) = rfs::canonicalize(languages_root) else {
        return SharedIndexes::default();
    };
    if !rfs::is_dir(&canonical) {
        return SharedIndexes::default();
    }
    let cache = LANGUAGE_INDEX_CACHE.get_or_init(|| RwLock::new(HashMap::default()));
    let cached = || {
        let guard = cache.read().ok()?;
        guard
            .get(&canonical)
            .filter(|found| holds_wanted(found))
            .cloned()
    };
    if let Some(hit) = cached() {
        return hit;
    }
    // Whoever waited here for another caller's scan finds its result.
    let _scan = LANGUAGE_INDEX_SCAN
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(hit) = cached() {
        return hit;
    }
    let (ldefs, slaspec) = build_language_indexes(&canonical);
    let built = SharedIndexes {
        ldefs: Arc::new(ldefs),
        slaspec: Arc::new(slaspec),
    };
    if built.ldefs.is_empty() && built.slaspec.is_empty() {
        return built;
    }
    let Ok(mut guard) = cache.write() else {
        return built;
    };
    let kept = guard.entry(canonical).or_default();
    if kept.ldefs.is_empty() {
        kept.ldefs = built.ldefs;
    }
    if kept.slaspec.is_empty() {
        kept.slaspec = built.slaspec;
    }
    kept.clone()
}

// ── Builder ───────────────────────────────────────────────────────────────────

/// Scan `languages_root` for all `.ldefs` files and return the full index.
pub fn build_ldefs_index(languages_root: &Path) -> LdefsIndex {
    let mut index = HashMap::default();
    for_each_ldefs_file(languages_root, &mut |contents, dir| {
        parse_ldefs_into_index(contents, dir, &mut index);
    });
    index
}

/// Scan processor subdirectories under `languages_root` and index each `.ldefs` language ID
/// to its `.slaspec` file path.
pub fn build_language_slaspec_index(languages_root: &Path) -> LanguageSlaspecIndex {
    let mut index = HashMap::default();
    for_each_ldefs_file(languages_root, &mut |contents, dir| {
        parse_ldefs_slaspec_into_index(contents, dir, &mut index);
    });
    index
}

/// [`build_ldefs_index`] and [`build_language_slaspec_index`] from one pass
/// over the tree: every `.ldefs` file is listed and read once and feeds both.
fn build_language_indexes(languages_root: &Path) -> (LdefsIndex, LanguageSlaspecIndex) {
    let mut ldefs = HashMap::default();
    let mut slaspec = HashMap::default();
    for_each_ldefs_file(languages_root, &mut |contents, dir| {
        parse_ldefs_into_index(contents, dir, &mut ldefs);
        parse_ldefs_slaspec_into_index(contents, dir, &mut slaspec);
    });
    (ldefs, slaspec)
}

/// Call `visit` with the contents and the directory of every `.ldefs` file
/// in a processor directory of `languages_root`, at any depth, in path order.
///
/// A file directly in `languages_root` belongs to no processor and is not
/// visited. The order is part of the result: a language ID that two files
/// declare resolves to the later one.
///
/// The kind of an entry comes with its directory's listing
/// (`read_dir_kinds`), so the walk asks the file system once per directory
/// rather than once more per entry.
fn for_each_ldefs_file(languages_root: &Path, visit: &mut dyn FnMut(&str, &Path)) {
    #[cfg(test)]
    tests::record_scan(languages_root);
    let Ok(entries) = rfs::read_dir_kinds(languages_root) else {
        return;
    };
    for (dir, is_dir) in entries {
        if is_dir {
            visit_processor_dir(&dir, visit);
        }
    }
}

fn visit_processor_dir(dir: &Path, visit: &mut dyn FnMut(&str, &Path)) {
    let Ok(entries) = rfs::read_dir_kinds(dir) else {
        return;
    };
    for (path, is_dir) in entries {
        if is_dir {
            // Recurse into subdirectories (e.g. Toy/old/v01stuff/)
            visit_processor_dir(&path, visit);
        } else if path.extension().and_then(|e| e.to_str()) == Some("ldefs") {
            if let Ok(contents) = rfs::read_to_string(&path) {
                visit(&contents, dir);
            }
        }
    }
}

fn parse_ldefs_slaspec_into_index(contents: &str, dir: &Path, index: &mut LanguageSlaspecIndex) {
    let mut rest = contents;
    loop {
        let Some(lt) = rest.find('<') else { break };
        rest = &rest[lt + 1..];
        if rest.starts_with("!--") {
            if let Some(end) = rest.find("-->") {
                rest = &rest[end + 3..];
            } else {
                break;
            }
            continue;
        }
        let tag_end = rest
            .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
            .unwrap_or(rest.len());
        let tag = &rest[..tag_end];
        if tag == "language" {
            let close = find_tag_close(rest);
            let segment = &rest[..close];
            if let (Some(language_id), Some(slafile)) = (
                extract_attr(segment, "id"),
                extract_attr(segment, "slafile"),
            ) {
                let slaspec = slafile_to_slaspec_path(dir, slafile);
                index.insert(language_id.to_string(), slaspec);
            }
            if close < rest.len() {
                rest = &rest[close + 1..];
            } else {
                break;
            }
        } else {
            let close = find_tag_close(rest);
            if close < rest.len() {
                rest = &rest[close + 1..];
            } else {
                break;
            }
        }
    }
}

fn slafile_to_slaspec_path(dir: &Path, slafile: &str) -> PathBuf {
    let stem = slafile.strip_suffix(".sla").unwrap_or(slafile);
    dir.join(format!("{stem}.slaspec"))
}

/// State machine parser for a single `.ldefs` file.
///
/// Ghidra's `.ldefs` XML looks like:
/// ```xml
/// <language_definitions>
///   <language ... id="x86:LE:64:default">
///     <compiler id="windows" spec="x86-64-win.cspec"/>
///     <compiler id="gcc"     spec="x86-64-gcc.cspec"/>
///   </language>
/// </language_definitions>
/// ```
///
/// We use a minimal hand-written state machine — no XML library dependency.
///
/// `<compiler>` entries are buffered per-`<language>` block and only inserted
/// into `index` at `</language>`, because `<external_name
/// tool="DWARF.register.mapping.file">` is a child element that Ghidra's real
/// `.ldefs` files declare *after* the `<compiler>` children — capturing it
/// inline (like the `processorspec` attribute) would miss it.
fn parse_ldefs_into_index(contents: &str, dir: &Path, index: &mut LdefsIndex) {
    let mut current_language_id: Option<String> = None;
    // `processorspec` attribute from `<language>` — shared by all `<compiler>` children.
    let mut current_pspec_filename: Option<String> = None;
    let mut current_dwarf_filename: Option<String> = None;
    let mut pending_compilers: Vec<(String, String)> = Vec::new();

    let commit_current = |lang_id: Option<String>,
                          pspec: Option<String>,
                          dwarf: Option<String>,
                          compilers: &mut Vec<(String, String)>,
                          index: &mut LdefsIndex| {
        if let Some(id) = lang_id {
            if compilers.is_empty() {
                let default_cspec = pspec
                    .as_deref()
                    .and_then(|p| p.strip_suffix(".pspec"))
                    .map(|stem| format!("{stem}.cspec"))
                    .unwrap_or_default();
                index.insert(
                    (id, "default".to_string()),
                    LdefsEntry {
                        language_dir: dir.to_path_buf(),
                        cspec_filename: default_cspec,
                        pspec_filename: pspec,
                        dwarf_mapping_filename: dwarf,
                    },
                );
            } else {
                for (compiler_id, cspec_filename) in compilers.drain(..) {
                    index.insert(
                        (id.clone(), compiler_id),
                        LdefsEntry {
                            language_dir: dir.to_path_buf(),
                            cspec_filename,
                            pspec_filename: pspec.clone(),
                            dwarf_mapping_filename: dwarf.clone(),
                        },
                    );
                }
            }
        }
    };

    let mut rest = contents;
    loop {
        // Find the next '<'
        let Some(lt) = rest.find('<') else { break };
        rest = &rest[lt + 1..];

        // Skip comments
        if rest.starts_with("!--") {
            if let Some(end) = rest.find("-->") {
                rest = &rest[end + 3..];
            } else {
                break;
            }
            continue;
        }

        // Read tag name. A leading '/' (closing tag, e.g. `</language>`) must
        // stay part of the name -- scanning for the name-terminator has to
        // start *after* it, or `</language>` reads as an empty tag and the
        // "/language" arm below never fires.
        let tag_start = usize::from(rest.starts_with('/'));
        let tag_end = rest[tag_start..]
            .find(|c: char| c.is_ascii_whitespace() || c == '>' || c == '/')
            .map(|pos| pos + tag_start)
            .unwrap_or(rest.len());
        let tag = &rest[..tag_end];

        match tag {
            "language" => {
                // If a previous language was not explicitly closed by </language>, commit it now.
                commit_current(
                    current_language_id.take(),
                    current_pspec_filename.take(),
                    current_dwarf_filename.take(),
                    &mut pending_compilers,
                    index,
                );

                let close = find_tag_close(rest);
                let segment = &rest[..close];
                let is_self_closing = segment.trim_end().ends_with('/');

                let lang_id = extract_attr(segment, "id").map(str::to_string);
                let pspec = extract_attr(segment, "processorspec").map(str::to_string);
                let dwarf = None;

                if let Some(spec) =
                    extract_attr(segment, "spec").or_else(|| extract_attr(segment, "cspec"))
                {
                    let compiler_id = extract_attr(segment, "compiler")
                        .unwrap_or("default")
                        .to_string();
                    pending_compilers.push((compiler_id, spec.to_string()));
                }

                if is_self_closing {
                    commit_current(lang_id, pspec, dwarf, &mut pending_compilers, index);
                    current_language_id = None;
                    current_pspec_filename = None;
                    current_dwarf_filename = None;
                } else {
                    current_language_id = lang_id;
                    current_pspec_filename = pspec;
                    current_dwarf_filename = dwarf;
                }

                if close < rest.len() {
                    rest = &rest[close + 1..];
                } else {
                    break;
                }
            }
            "/language" => {
                commit_current(
                    current_language_id.take(),
                    current_pspec_filename.take(),
                    current_dwarf_filename.take(),
                    &mut pending_compilers,
                    index,
                );
                current_pspec_filename = None;
                current_dwarf_filename = None;
                let close = find_tag_close(rest);
                if close < rest.len() {
                    rest = &rest[close + 1..];
                } else {
                    break;
                }
            }
            "compiler" => {
                let close = find_tag_close(rest);
                let segment = &rest[..close];
                if current_language_id.is_some() {
                    if let (Some(compiler_id), Some(spec)) =
                        (extract_attr(segment, "id"), extract_attr(segment, "spec"))
                    {
                        pending_compilers.push((compiler_id.to_string(), spec.to_string()));
                    }
                }
                if close < rest.len() {
                    rest = &rest[close + 1..];
                } else {
                    break;
                }
            }
            "external_name" => {
                let close = find_tag_close(rest);
                let segment = &rest[..close];
                if current_language_id.is_some() {
                    if extract_attr(segment, "tool") == Some("DWARF.register.mapping.file") {
                        current_dwarf_filename = extract_attr(segment, "name").map(str::to_string);
                    }
                }
                if close < rest.len() {
                    rest = &rest[close + 1..];
                } else {
                    break;
                }
            }
            _ => {
                let close = find_tag_close(rest);
                if close < rest.len() {
                    rest = &rest[close + 1..];
                } else {
                    break;
                }
            }
        }
    }

    commit_current(
        current_language_id.take(),
        current_pspec_filename.take(),
        current_dwarf_filename.take(),
        &mut pending_compilers,
        index,
    );
}

/// Find the byte offset of the closing `>` for an XML tag, skipping any `>`
/// characters inside quoted attribute values (`"..."` or `'...'`).
fn find_tag_close(s: &str) -> usize {
    let mut in_quote = None;
    for (i, c) in s.char_indices() {
        match in_quote {
            Some(q) => {
                if c == q {
                    in_quote = None;
                }
            }
            None => {
                if c == '"' || c == '\'' {
                    in_quote = Some(c);
                } else if c == '>' {
                    return i;
                }
            }
        }
    }
    s.len()
}

fn extract_attr<'a>(segment: &'a str, key: &str) -> Option<&'a str> {
    crate::xml_scan::extract_attr(segment, key)
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The root of every walk [`for_each_ldefs_file`] made in this process.
    static SCANS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

    pub(super) fn record_scan(languages_root: &Path) {
        SCANS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(languages_root.to_path_buf());
    }

    /// How many times the tree under `languages_root` has been walked.
    fn scans_of(languages_root: &Path) -> usize {
        let wanted = std::fs::canonicalize(languages_root).unwrap();
        SCANS
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .filter(|root| std::fs::canonicalize(root).ok().as_deref() == Some(wanted.as_path()))
            .count()
    }

    /// A directory of its own for one test, removed when the test ends.
    struct ScratchTree(PathBuf);

    impl ScratchTree {
        fn new(tag: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!(
                "fission-cspec-ldefs-{tag}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self, relative: &str) -> PathBuf {
            self.0.join(relative)
        }

        fn write(&self, relative: &str, contents: impl AsRef<[u8]>) {
            let path = self.path(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, contents).unwrap();
        }
    }

    impl Drop for ScratchTree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// One `<language>` with a `.sla` image and a gcc compiler spec.
    fn language_ldefs(language_id: &str, stem: &str) -> String {
        format!(
            r#"<language_definitions>
  <language id="{language_id}" processorspec="{stem}.pspec" slafile="{stem}.sla">
    <compiler name="gcc" spec="{stem}.cspec" id="gcc"/>
  </language>
</language_definitions>"#
        )
    }

    /// The walk as each index made it on its own before the two were merged:
    /// a listing, then one `is_dir` question per entry.
    fn reference_walk(languages_root: &Path, visit: &mut dyn FnMut(&str, &Path)) {
        fn scan(dir: &Path, visit: &mut dyn FnMut(&str, &Path)) {
            let Ok(entries) = rfs::read_dir(dir) else {
                return;
            };
            for path in entries {
                if rfs::is_dir(&path) {
                    scan(&path, visit);
                } else if path.extension().and_then(|e| e.to_str()) == Some("ldefs") {
                    if let Ok(contents) = rfs::read_to_string(&path) {
                        visit(&contents, dir);
                    }
                }
            }
        }
        if let Ok(entries) = rfs::read_dir(languages_root) {
            for dir in entries {
                if rfs::is_dir(&dir) {
                    scan(&dir, visit);
                }
            }
        }
    }

    fn reference_ldefs_index(languages_root: &Path) -> LdefsIndex {
        let mut index = HashMap::default();
        reference_walk(languages_root, &mut |contents, dir| {
            parse_ldefs_into_index(contents, dir, &mut index);
        });
        index
    }

    fn reference_slaspec_index(languages_root: &Path) -> LanguageSlaspecIndex {
        let mut index = HashMap::default();
        reference_walk(languages_root, &mut |contents, dir| {
            parse_ldefs_slaspec_into_index(contents, dir, &mut index);
        });
        index
    }

    type LdefsRow = (
        String,
        String,
        PathBuf,
        String,
        Option<String>,
        Option<String>,
    );

    /// Every field of every entry, in key order.
    fn ldefs_rows(index: &LdefsIndex) -> Vec<LdefsRow> {
        let mut rows: Vec<LdefsRow> = index
            .iter()
            .map(|((language_id, compiler_id), entry)| {
                (
                    language_id.clone(),
                    compiler_id.clone(),
                    entry.language_dir.clone(),
                    entry.cspec_filename.clone(),
                    entry.pspec_filename.clone(),
                    entry.dwarf_mapping_filename.clone(),
                )
            })
            .collect();
        rows.sort();
        rows
    }

    fn slaspec_rows(index: &LanguageSlaspecIndex) -> Vec<(String, PathBuf)> {
        let mut rows: Vec<(String, PathBuf)> = index
            .iter()
            .map(|(language_id, slaspec)| (language_id.clone(), slaspec.clone()))
            .collect();
        rows.sort();
        rows
    }

    fn ldefs_key(language_id: &str, compiler_id: &str) -> (String, String) {
        (language_id.to_string(), compiler_id.to_string())
    }

    /// A file a link points at, or nothing where links cannot be made.
    fn link(target: &Path, link: &Path) -> bool {
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(target, link).unwrap();
            true
        }
        #[cfg(not(unix))]
        {
            let _ = (target, link);
            false
        }
    }

    /// The merged walk visits the files the two separate walks visited, in
    /// their order: nested directories and links are followed, a file beside
    /// the processor directories and a file that is not text are left out,
    /// and of two files declaring one language the later path wins.
    #[test]
    fn one_walk_builds_the_indexes_the_two_separate_walks_built() {
        let tree = ScratchTree::new("differential");
        let root = tree.path("languages");
        tree.write(
            "languages/top.ldefs",
            language_ldefs("Top:LE:32:default", "top"),
        );
        tree.write(
            "languages/Alpha/alpha.ldefs",
            language_ldefs("Dup:LE:32:default", "alpha"),
        );
        tree.write(
            "languages/Beta/beta.ldefs",
            language_ldefs("Dup:LE:32:default", "beta"),
        );
        tree.write(
            "languages/Beta/old/v1/nested.ldefs",
            language_ldefs("Nested:BE:16:default", "nested"),
        );
        tree.write(
            "languages/Beta/notes.txt",
            language_ldefs("Txt:LE:8:default", "txt"),
        );
        tree.write("languages/Gamma/binary.ldefs", [0xff_u8, 0xfe, 0x00, 0x80]);
        tree.write("languages/Gamma/empty.ldefs", "");
        tree.write(
            "outside/Delta/delta.ldefs",
            language_ldefs("LinkedDir:LE:32:default", "delta"),
        );
        tree.write(
            "outside/epsilon.ldefs",
            language_ldefs("LinkedFile:LE:32:default", "epsilon"),
        );
        let linked = link(&tree.path("outside/Delta"), &root.join("Linked"))
            && link(
                &tree.path("outside/epsilon.ldefs"),
                &root.join("Alpha/epsilon.ldefs"),
            );

        let ldefs = build_ldefs_index(&root);
        let slaspec = build_language_slaspec_index(&root);
        assert_eq!(
            ldefs_rows(&ldefs),
            ldefs_rows(&reference_ldefs_index(&root))
        );
        assert_eq!(
            slaspec_rows(&slaspec),
            slaspec_rows(&reference_slaspec_index(&root))
        );
        let (both_ldefs, both_slaspec) = build_language_indexes(&root);
        assert_eq!(ldefs_rows(&both_ldefs), ldefs_rows(&ldefs));
        assert_eq!(slaspec_rows(&both_slaspec), slaspec_rows(&slaspec));

        let mut languages: Vec<&str> = slaspec.keys().map(String::as_str).collect();
        languages.sort_unstable();
        let mut expected = vec!["Dup:LE:32:default", "Nested:BE:16:default"];
        if linked {
            expected.extend(["LinkedDir:LE:32:default", "LinkedFile:LE:32:default"]);
            expected.sort_unstable();
        }
        assert_eq!(languages, expected);
        assert_eq!(ldefs.len(), expected.len());

        assert_eq!(
            ldefs[&ldefs_key("Dup:LE:32:default", "gcc")].cspec_path(),
            root.join("Beta/beta.cspec"),
            "of two files declaring one language, the later path wins"
        );
        assert_eq!(slaspec["Dup:LE:32:default"], root.join("Beta/beta.slaspec"));
        assert_eq!(
            slaspec["Nested:BE:16:default"],
            root.join("Beta/old/v1/nested.slaspec")
        );
        if linked {
            assert_eq!(
                slaspec["LinkedDir:LE:32:default"],
                root.join("Linked/delta.slaspec")
            );
            assert_eq!(
                slaspec["LinkedFile:LE:32:default"],
                root.join("Alpha/epsilon.slaspec")
            );
        }
    }

    /// On the spec tree the crate ships, the merged walk gives both indexes
    /// exactly as the two separate walks gave them.
    #[test]
    fn one_walk_agrees_with_the_two_separate_walks_on_the_spec_tree() {
        let languages_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .unwrap()
            .join("crates/fission-sleigh/specs/languages");
        assert!(
            languages_root.is_dir(),
            "{} is committed under crates/fission-sleigh/specs; a missing copy is a broken checkout",
            languages_root.display()
        );

        let (ldefs, slaspec) = build_language_indexes(&languages_root);
        assert!(ldefs.len() > 50, "{} ldefs entries", ldefs.len());
        assert!(slaspec.len() > 50, "{} slaspec entries", slaspec.len());
        assert_eq!(
            ldefs_rows(&ldefs),
            ldefs_rows(&reference_ldefs_index(&languages_root))
        );
        assert_eq!(
            slaspec_rows(&slaspec),
            slaspec_rows(&reference_slaspec_index(&languages_root))
        );
        assert_eq!(
            ldefs_rows(&build_ldefs_index(&languages_root)),
            ldefs_rows(&ldefs)
        );
        assert_eq!(
            slaspec_rows(&build_language_slaspec_index(&languages_root)),
            slaspec_rows(&slaspec)
        );
    }

    /// Whichever global index a process asks for first, the scan that
    /// answers it also fills the other one: the tree is walked once.
    #[test]
    fn one_scan_answers_both_global_indexes() {
        let ldefs_first = ScratchTree::new("ldefs-first");
        ldefs_first.write("Toy/toy.ldefs", language_ldefs("Toy:LE:32:first", "toy"));
        let root = &ldefs_first.0;
        assert_eq!(scans_of(root), 0);
        let ldefs = global_ldefs_index(root);
        assert_eq!(scans_of(root), 1);
        let slaspec = global_language_slaspec_index(root);
        assert_eq!(scans_of(root), 1, "the second index walked the tree again");
        let canonical = std::fs::canonicalize(root).unwrap();
        assert_eq!(
            ldefs[&ldefs_key("Toy:LE:32:first", "gcc")].cspec_path(),
            canonical.join("Toy/toy.cspec")
        );
        assert_eq!(
            slaspec["Toy:LE:32:first"],
            canonical.join("Toy/toy.slaspec")
        );
        assert!(Arc::ptr_eq(&ldefs, &global_ldefs_index(root)));
        assert!(Arc::ptr_eq(&slaspec, &global_language_slaspec_index(root)));
        assert_eq!(scans_of(root), 1);

        let slaspec_first = ScratchTree::new("slaspec-first");
        slaspec_first.write("Toy/toy.ldefs", language_ldefs("Toy:LE:32:second", "toy"));
        let root = &slaspec_first.0;
        let slaspec = global_language_slaspec_index(root);
        assert_eq!(scans_of(root), 1);
        let ldefs = global_ldefs_index(root);
        assert_eq!(scans_of(root), 1, "the second index walked the tree again");
        assert!(slaspec.contains_key("Toy:LE:32:second"));
        assert!(ldefs.contains_key(&ldefs_key("Toy:LE:32:second", "gcc")));
        assert!(!ldefs.contains_key(&ldefs_key("Toy:LE:32:first", "gcc")));
    }

    /// A half that came back with no entry is not kept, so a later call
    /// scans again and sees the tree as it is then; a half that is kept is
    /// not replaced by that later scan.
    #[test]
    fn a_half_with_no_entry_is_scanned_for_again_and_a_kept_half_stays() {
        let tree = ScratchTree::new("empty-half");
        // No `slafile`: an entry for the ldefs index, none for the other.
        tree.write(
            "Toy/toy.ldefs",
            r#"<language_definitions><language id="Toy:LE:32:bare" processorspec="toy.pspec" spec="toy.cspec"/></language_definitions>"#,
        );
        let root = &tree.0;

        let first = global_ldefs_index(root);
        assert!(first.contains_key(&ldefs_key("Toy:LE:32:bare", "default")));
        assert_eq!(scans_of(root), 1);
        assert!(global_language_slaspec_index(root).is_empty());
        assert_eq!(scans_of(root), 2);
        assert!(global_language_slaspec_index(root).is_empty());
        assert_eq!(scans_of(root), 3, "an index with no entry was kept");

        tree.write("Toy/zed.ldefs", language_ldefs("Zed:LE:32:late", "zed"));
        let slaspec = global_language_slaspec_index(root);
        assert!(slaspec.contains_key("Zed:LE:32:late"));
        assert_eq!(scans_of(root), 4);
        assert!(Arc::ptr_eq(&slaspec, &global_language_slaspec_index(root)));
        assert_eq!(scans_of(root), 4);

        let second = global_ldefs_index(root);
        assert!(
            Arc::ptr_eq(&first, &second),
            "a later scan replaced the index callers already hold"
        );
        assert!(!second.contains_key(&ldefs_key("Zed:LE:32:late", "gcc")));
        assert_eq!(scans_of(root), 4);
    }

    /// Threads that ask for the indexes of one root at the same moment get
    /// the result of a single scan.
    #[test]
    fn callers_that_arrive_together_scan_the_tree_once() {
        const THREADS: usize = 8;
        let tree = ScratchTree::new("together");
        for processor in 0..48 {
            tree.write(
                &format!("P{processor:02}/p.ldefs"),
                language_ldefs(&format!("P{processor:02}:LE:32:default"), "p"),
            );
        }
        let root = &tree.0;

        let barrier = Barrier::new(THREADS);
        let (ldefs, slaspec) = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..THREADS)
                .map(|thread| {
                    let barrier = &barrier;
                    scope.spawn(move || {
                        barrier.wait();
                        if thread % 2 == 0 {
                            (Some(global_ldefs_index(root)), None)
                        } else {
                            (None, Some(global_language_slaspec_index(root)))
                        }
                    })
                })
                .collect();
            let mut ldefs = Vec::new();
            let mut slaspec = Vec::new();
            for handle in handles {
                let (one_ldefs, one_slaspec) = handle.join().unwrap();
                ldefs.extend(one_ldefs);
                slaspec.extend(one_slaspec);
            }
            (ldefs, slaspec)
        });

        assert_eq!(scans_of(root), 1);
        assert_eq!(ldefs.len() + slaspec.len(), THREADS);
        assert_eq!(ldefs[0].len(), 48);
        assert_eq!(slaspec[0].len(), 48);
        assert!(ldefs.iter().all(|index| Arc::ptr_eq(index, &ldefs[0])));
        assert!(slaspec.iter().all(|index| Arc::ptr_eq(index, &slaspec[0])));
    }

    #[test]
    fn parse_aarch64_ldefs() {
        let xml = r#"<?xml version="1.1" encoding="UTF-8"?>
<language_definitions>
   <language processor="AARCH64"
             endian="little"
             size="64"
             id="AARCH64:LE:64:v8A">
     <compiler name="default" spec="AARCH64.cspec" id="default"/>
     <compiler name="Visual Studio" spec="AARCH64_win.cspec" id="windows"/>
     <compiler name="golang" spec="AARCH64_golang.cspec" id="golang"/>
   </language>
</language_definitions>"#;

        use std::path::PathBuf;
        let dir = PathBuf::from("/tmp/AARCH64");
        let mut index = HashMap::default();
        parse_ldefs_into_index(xml, &dir, &mut index);

        let key_default = ("AARCH64:LE:64:v8A".to_string(), "default".to_string());
        let key_win = ("AARCH64:LE:64:v8A".to_string(), "windows".to_string());
        let key_go = ("AARCH64:LE:64:v8A".to_string(), "golang".to_string());

        assert_eq!(
            index.get(&key_default).map(|e| e.cspec_filename.as_str()),
            Some("AARCH64.cspec")
        );
        assert_eq!(
            index.get(&key_win).map(|e| e.cspec_filename.as_str()),
            Some("AARCH64_win.cspec")
        );
        assert_eq!(
            index.get(&key_go).map(|e| e.cspec_filename.as_str()),
            Some("AARCH64_golang.cspec")
        );
    }

    #[test]
    fn parse_x86_ldefs_multiblock() {
        let xml = r#"<language_definitions>
  <language id="x86:LE:32:default">
    <compiler id="windows" spec="x86win.cspec"/>
    <compiler id="gcc"     spec="x86gcc.cspec"/>
  </language>
  <language id="x86:LE:64:default">
    <compiler id="windows" spec="x86-64-win.cspec"/>
    <compiler id="gcc"     spec="x86-64-gcc.cspec"/>
    <compiler id="golang"  spec="x86-64-golang.cspec"/>
    <compiler id="swift"   spec="x86-64-swift.cspec"/>
  </language>
</language_definitions>"#;

        use std::path::PathBuf;
        let dir = PathBuf::from("/tmp/x86");
        let mut index = HashMap::default();
        parse_ldefs_into_index(xml, &dir, &mut index);

        assert_eq!(
            index
                .get(&("x86:LE:64:default".to_string(), "windows".to_string()))
                .map(|e| e.cspec_filename.as_str()),
            Some("x86-64-win.cspec")
        );
        assert_eq!(
            index
                .get(&("x86:LE:64:default".to_string(), "gcc".to_string()))
                .map(|e| e.cspec_filename.as_str()),
            Some("x86-64-gcc.cspec")
        );
        assert_eq!(
            index
                .get(&("x86:LE:32:default".to_string(), "gcc".to_string()))
                .map(|e| e.cspec_filename.as_str()),
            Some("x86gcc.cspec")
        );
    }
    /// Integration test: build the real index from `crates/fission-sleigh/specs/languages`.
    ///
    /// Validates canonical Ghidra pairs that every Fission target depends on.
    #[test]
    fn real_ldefs_index_covers_canonical_pairs() {
        // Navigate to the repo root relative to this crate's CARGO_MANIFEST_DIR.
        let repo_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2) // crates/fission-pcode → repo root
            .unwrap()
            .to_path_buf();
        let languages_root = repo_root.join("crates/fission-sleigh/specs/languages");

        assert!(
            languages_root.exists(),
            "{} is committed under crates/fission-sleigh/specs; a missing copy is a broken checkout",
            languages_root.display()
        );

        let index = build_ldefs_index(&languages_root);

        // x86-64
        let got = index
            .get(&("x86:LE:64:default".to_string(), "gcc".to_string()))
            .map(|e| e.cspec_filename.as_str());
        assert_eq!(got, Some("x86-64-gcc.cspec"), "x86-64 gcc cspec");

        let got = index
            .get(&("x86:LE:64:default".to_string(), "windows".to_string()))
            .map(|e| e.cspec_filename.as_str());
        assert_eq!(got, Some("x86-64-win.cspec"), "x86-64 windows cspec");

        let got = index
            .get(&("x86:LE:64:default".to_string(), "swift".to_string()))
            .map(|e| e.cspec_filename.as_str());
        assert_eq!(got, Some("x86-64-swift.cspec"), "x86-64 swift cspec");

        // x86-32
        let got = index
            .get(&("x86:LE:32:default".to_string(), "windows".to_string()))
            .map(|e| e.cspec_filename.as_str());
        assert_eq!(got, Some("x86win.cspec"), "x86-32 windows cspec");

        // AARCH64
        let got = index
            .get(&("AARCH64:LE:64:v8A".to_string(), "default".to_string()))
            .map(|e| e.cspec_filename.as_str());
        assert_eq!(got, Some("AARCH64.cspec"), "AARCH64 default cspec");

        let got = index
            .get(&("AARCH64:LE:64:v8A".to_string(), "windows".to_string()))
            .map(|e| e.cspec_filename.as_str());
        assert_eq!(got, Some("AARCH64_win.cspec"), "AARCH64 windows cspec");

        // ARM 32-bit
        let got = index
            .get(&("ARM:LE:32:v7".to_string(), "default".to_string()))
            .map(|e| e.cspec_filename.as_str());
        assert!(
            got.map_or(false, |f| f.ends_with(".cspec")),
            "ARM:LE:32:v7 default should map to some cspec, got: {got:?}"
        );
    }

    /// Index must not be empty when the real sleigh-specs tree is present.
    #[test]
    fn real_ldefs_index_is_non_empty() {
        let repo_root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .unwrap()
            .to_path_buf();
        let languages_root = repo_root.join("crates/fission-sleigh/specs/languages");
        assert!(
            languages_root.exists(),
            "{} is committed under crates/fission-sleigh/specs; a missing copy is a broken checkout",
            languages_root.display()
        );
        let index = build_ldefs_index(&languages_root);
        assert!(
            index.len() > 50,
            "expected > 50 (language_id, compiler_spec_id) pairs, got {}",
            index.len()
        );
    }

    #[test]
    fn extract_attr_rejects_substring_keys() {
        let segment = r#"language processorspec="x86.pspec" external_id="ext123""#;
        // "spec" must not match inside "processorspec"
        assert_eq!(extract_attr(segment, "spec"), None);
        // "id" must not match inside "external_id"
        assert_eq!(extract_attr(segment, "id"), None);
        // Full keys must match
        assert_eq!(extract_attr(segment, "processorspec"), Some("x86.pspec"));
        assert_eq!(extract_attr(segment, "external_id"), Some("ext123"));
    }

    #[test]
    fn extract_attr_supports_single_quotes_and_whitespace() {
        let segment =
            r#"compiler id = 'windows' spec= "x86win.cspec" name ='Default Compiler' opt = 'val'"#;
        assert_eq!(extract_attr(segment, "id"), Some("windows"));
        assert_eq!(extract_attr(segment, "spec"), Some("x86win.cspec"));
        assert_eq!(extract_attr(segment, "name"), Some("Default Compiler"));
        assert_eq!(extract_attr(segment, "opt"), Some("val"));
    }

    #[test]
    fn find_tag_close_ignores_greater_than_inside_quotes() {
        let tag_inner = r#"compiler name="condition > 5" spec="test.cspec" id="test"/>rest"#;
        let close = find_tag_close(tag_inner);
        assert_eq!(
            &tag_inner[..close],
            r#"compiler name="condition > 5" spec="test.cspec" id="test"/"#
        );
    }

    #[test]
    fn parse_ldefs_handles_self_closing_language_tags() {
        let xml = r#"<language_definitions>
  <language id="ARM:LE:32:v8" processorspec="ARM.pspec" spec="ARM.cspec"/>
  <language id="ARM:LE:64:v8A" processorspec="AARCH64.pspec"/>
</language_definitions>"#;

        use std::path::PathBuf;
        let dir = PathBuf::from("/tmp/arm");
        let mut index = HashMap::default();
        parse_ldefs_into_index(xml, &dir, &mut index);

        let entry32 = index.get(&("ARM:LE:32:v8".to_string(), "default".to_string()));
        assert!(entry32.is_some());
        assert_eq!(entry32.unwrap().cspec_filename, "ARM.cspec");
        assert_eq!(
            entry32.unwrap().pspec_filename.as_deref(),
            Some("ARM.pspec")
        );

        let entry64 = index.get(&("ARM:LE:64:v8A".to_string(), "default".to_string()));
        assert!(entry64.is_some());
        assert_eq!(entry64.unwrap().cspec_filename, "AARCH64.cspec");
        assert_eq!(
            entry64.unwrap().pspec_filename.as_deref(),
            Some("AARCH64.pspec")
        );
    }

    #[test]
    fn parse_ldefs_handles_unclosed_language_tags() {
        let xml = r#"<language_definitions>
  <language id="x86:LE:32:default">
    <compiler id="windows" spec="x86win.cspec"/>
    <compiler id="gcc"     spec="x86gcc.cspec"/>
  <language id="x86:LE:64:default">
    <compiler id="windows" spec="x86-64-win.cspec"/>
</language_definitions>"#;

        use std::path::PathBuf;
        let dir = PathBuf::from("/tmp/x86");
        let mut index = HashMap::default();
        parse_ldefs_into_index(xml, &dir, &mut index);

        assert_eq!(
            index
                .get(&("x86:LE:32:default".to_string(), "windows".to_string()))
                .map(|e| e.cspec_filename.as_str()),
            Some("x86win.cspec")
        );
        assert_eq!(
            index
                .get(&("x86:LE:32:default".to_string(), "gcc".to_string()))
                .map(|e| e.cspec_filename.as_str()),
            Some("x86gcc.cspec")
        );
        assert_eq!(
            index
                .get(&("x86:LE:64:default".to_string(), "windows".to_string()))
                .map(|e| e.cspec_filename.as_str()),
            Some("x86-64-win.cspec")
        );
    }

    #[test]
    fn failed_or_nonexistent_root_does_not_poison_global_ldefs_and_slaspec_caches() {
        let missing = Path::new("/nonexistent/fission-cspec-ldefs-missing-root");
        assert!(global_ldefs_index(missing).is_empty());
        assert!(global_language_slaspec_index(missing).is_empty());

        let repo_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .unwrap();
        let valid = repo_root.join("crates/fission-sleigh/specs/languages");
        if valid.is_dir() {
            assert!(
                !global_ldefs_index(&valid).is_empty(),
                "earlier missing root call must not cache an empty ldefs index forever"
            );
            assert!(
                !global_language_slaspec_index(&valid).is_empty(),
                "earlier missing root call must not cache an empty slaspec index forever"
            );
        }

        // Distinct custom roots stay isolated.
        let tmp = std::env::temp_dir().join(format!(
            "fission-cspec-ldefs-cache-test-{}",
            std::process::id()
        ));
        let lang_dir = tmp.join("Toy");
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&lang_dir).unwrap();
        std::fs::write(
            lang_dir.join("toy.ldefs"),
            r#"<language_definitions><language id="Toy:LE:32:test" processorspec="toy.pspec" slafile="toy.sla" spec="toy.cspec"/></language_definitions>"#,
        )
        .unwrap();
        std::fs::write(lang_dir.join("toy.slaspec"), "define endian=little;\n").unwrap();

        let custom_ldefs = global_ldefs_index(&tmp);
        let custom_sla = global_language_slaspec_index(&tmp);
        assert!(
            custom_ldefs
                .get(&("Toy:LE:32:test".to_string(), "default".to_string()))
                .is_some()
        );
        assert!(custom_sla.contains_key("Toy:LE:32:test"));
        if valid.is_dir() {
            assert!(
                global_ldefs_index(&valid)
                    .get(&("Toy:LE:32:test".to_string(), "default".to_string()))
                    .is_none()
            );
        }
        let _ = std::fs::remove_dir_all(&tmp);
    }
}
